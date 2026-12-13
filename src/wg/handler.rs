//! Per-identity WireGuard state machine.
//!
//! A [`Handler`] owns one private key, the table of authorized peers, the set
//! of pending handshakes, the active keypairs (indexed by local sender), and
//! the per-peer sessions. It is the synchronous core of the implementation —
//! all I/O happens in [`super::server::Server`].

use crate::time::Instant;
use std::collections::{BTreeSet, HashMap, VecDeque};

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime};

use crate::Result;
use crate::wg::constants::{
    CHACHAPOLY_KEY_SIZE, DEFAULT_LOAD_THRESHOLD, MIN_INITIATION_INTERVAL, NoisePresharedKey,
    NoisePrivateKey, NoisePublicKey, REJECT_AFTER_TIME, TAI64N_TIMESTAMP_SIZE,
};
use crate::wg::crypto::x25519_public;
use crate::wg::handshake::Handshake;
use crate::wg::replay::SlidingWindow;
use crate::wg::timers::{KEEPALIVE_TIMEOUT, PeerTimers, REKEY_TIMEOUT, TimerAction, earliest};
use crate::wg::transport::EncryptError;

/// How long a peer taken from `on_unknown_peer` stays in the table past its
/// [expiry](Handler::set_peer_expiry) before [`Handler::maintenance`] drops
/// it. Its sessions stop at expiry; until then it is still reported
/// ([`Handler::get_peer_info`]) and a refresh keeps its replay state.
pub(crate) const EXPIRED_PEER_GRACE: Duration = REJECT_AFTER_TIME;

/// Removed peers whose last initiation timestamp is remembered. A handful
/// of bytes each; past this many the one removed longest ago is forgotten.
const MAX_TOMBSTONES: usize = 4096;

/// The last initiation timestamps of peers recently removed from the table.
/// A peer authorized again starts from its old one, as it would had it never
/// left: from zero, any initiation it ever sent, recorded by anyone on the
/// path, would be accepted once, and the server would move the peer's
/// endpoint to wherever the replay came from until the peer next
/// authenticated. The reference forgets on removal too; being told to
/// forget a key is no reason to accept its old handshakes.
#[derive(Default)]
struct Tombstones {
    last: HashMap<NoisePublicKey, [u8; TAI64N_TIMESTAMP_SIZE]>,
    /// First removals, oldest first, for eviction.
    order: VecDeque<NoisePublicKey>,
}

impl Tombstones {
    fn record(&mut self, p: &PeerEntry) {
        if !p.has_timestamp {
            return;
        }
        if let Some(ts) = self.last.get_mut(&p.public_key) {
            if p.last_timestamp > *ts {
                *ts = p.last_timestamp;
            }
            return;
        }
        if self.last.len() >= MAX_TOMBSTONES
            && let Some(old) = self.order.pop_front()
        {
            self.last.remove(&old);
        }
        self.last.insert(p.public_key, p.last_timestamp);
        self.order.push_back(p.public_key);
    }

    fn restore(&self, p: &mut PeerEntry) {
        if let Some(ts) = self.last.get(&p.public_key) {
            p.last_timestamp = *ts;
            p.has_timestamp = true;
        }
    }
}

thread_local! {
    /// Set while [`Handler::accept_unknown_peer`] (or the adapter's) re-runs
    /// an initiation that already went through the under-load checks when
    /// it arrived, and was charged for there.
    static REPLAYING_ACCEPTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` as the re-run of an accepted unknown peer's initiation: see
/// [`replaying_accepted`].
pub(crate) fn replay_accepted<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            REPLAYING_ACCEPTED.with(|r| r.set(self.0));
        }
    }
    let _restore = Restore(REPLAYING_ACCEPTED.with(|r| r.replace(true)));
    f()
}

/// Whether this thread is re-running an accepted unknown peer's
/// initiation. It was counted towards the load, and charged to its source's
/// rate limit, when it arrived; the re-run is the caller's decision, not
/// more traffic, and is charged nothing.
pub(crate) fn replaying_accepted() -> bool {
    REPLAYING_ACCEPTED.with(std::cell::Cell::get)
}

/// Callback invoked when a handshake arrives from a peer not in the authorized
/// list. The packet slice is only valid for the call; the callback must copy
/// it if it needs to keep the data (e.g. for later `accept_unknown_peer`).
pub type UnknownPeerFn = Arc<dyn Fn(NoisePublicKey, SocketAddr, &[u8]) + Send + Sync + 'static>;

/// Told which peers a handler has just dropped from its table, and by
/// which handler. What a `Server` or
/// `Adapter` keeps per peer has to go with them: a
/// handler also drops peers by itself (expired ones, in maintenance or to
/// make room for a newcomer), and without being told, those two kept an
/// endpoint and a device for every key ever accepted.
pub(crate) type PeerRemovedFn = dyn Fn(&Handler, &[NoisePublicKey]) + Send + Sync;

/// Told when a peer's next timer comes due sooner. A driver sleeping until
/// later has to wake and ask [`Handler::next_timer_deadline`] again.
pub(crate) type TimersChangedFn = dyn Fn(Instant) + Send + Sync;

/// Per-handler configuration.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Config {
    /// Local static private key. If zero, a fresh key is generated.
    pub private_key: NoisePrivateKey,

    /// Optional callback for unauthorized peers.
    pub on_unknown_peer: Option<UnknownPeerFn>,

    /// Handshake initiations per second allowed before MAC2 cookie
    /// validation kicks in (whitepaper §5.3). `None` uses the default
    /// (1000); `Some(n)` sets it exactly, so `Some(0)` makes every
    /// initiation under-load (useful in tests to force the cookie path).
    pub load_threshold: Option<usize>,

    /// Peers [`Handler::accept_unknown_peer`] (and
    /// `Adapter::accept_unknown_peer`)
    /// will take the handler to: past this many authorized peers, a new one
    /// is refused. An `on_unknown_peer` that accepts every key would
    /// otherwise let anyone grow the peer table without end, one fresh key
    /// per initiation. Peers added with [`Handler::add_peer`] are not
    /// limited, but count. `None` uses the default (10000).
    ///
    /// A peer holds at most one session, three keypairs and one pending
    /// handshake, so this also bounds the session state unknown peers can
    /// make the handler keep. There is no separate cap on sessions or
    /// keypairs that they could fill: a peer in the table, the operator's
    /// above all, can always rekey.
    pub unknown_peer_limit: Option<usize>,
}

setters! {
    Config {
        set private_key: NoisePrivateKey;
        some on_unknown_peer: UnknownPeerFn;
        some load_threshold: usize;
        some unknown_peer_limit: usize;
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("private_key", &self.private_key)
            .field("on_unknown_peer", &self.on_unknown_peer.is_some())
            .field("load_threshold", &self.load_threshold)
            .field("unknown_peer_limit", &self.unknown_peer_limit)
            .finish()
    }
}

/// Outcome of feeding one incoming WireGuard packet into [`Handler::process_packet`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PacketResult {
    /// What the packet was, and so which of the other fields are set.
    pub ty: PacketType,
    /// Bytes to send back to the peer (handshake response or cookie reply).
    pub response: Vec<u8>,
    /// Decrypted plaintext, valid for `TransportData`.
    pub data: Vec<u8>,
    /// Identifies which peer the packet belongs to.
    pub peer_key: NoisePublicKey,
}

/// Classifies the result of decoding an incoming packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    /// A successfully built handshake response (responder side) or a
    /// freshly generated keepalive (initiator side after receiving response).
    HandshakeResponse,
    /// A cookie reply (DoS mitigation) the caller should send back.
    CookieReply,
    /// A decrypted transport data packet.
    TransportData,
    /// A keepalive (empty transport data).
    Keepalive,
    /// A cookie reply was *received*; nothing to send. Retry the handshake.
    CookieReceived,
}

/// Public summary of a peer's session state, from
/// [`Handler::get_peer_info`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PeerInfo {
    /// The peer's static public key.
    pub public_key: NoisePublicKey,
    /// Whether handshakes with the peer mix in a preshared key.
    pub has_psk: bool,
    /// When the peer was first authorized.
    pub created_at: Instant,
    /// When its authorization lapses, if it does
    /// ([`Handler::set_peer_expiry`]).
    pub expires_at: Option<Instant>,
    /// When a handshake with it last went through (an initiation from it
    /// accepted, or its response to ours), if one has.
    pub last_handshake: Option<Instant>,
    /// The same moment on the wall clock, read when the handshake went
    /// through: what `wg show` reports as "latest handshake", and what can
    /// be shown to a user or compared with times outside the process. Not
    /// derived from [`last_handshake`](Self::last_handshake), so a clock
    /// stepped since does not move it.
    pub last_handshake_time: Option<SystemTime>,
    /// Bytes received from the peer: the size of each authenticated
    /// WireGuard message, as the UDP payload it arrived in (transport
    /// data, keepalives included, and the handshake initiations and
    /// responses that went through). This is what the Linux kernel counts
    /// and `wg show` reports as "transfer ... received". Packets that fail
    /// authentication, replays, and cookie replies are not counted.
    pub rx_bytes: u64,
    /// Bytes sent to the peer, counted as [`rx_bytes`](Self::rx_bytes) is:
    /// the size of each WireGuard message built for it ([`Handler::encrypt`],
    /// keepalives, handshake initiations and responses). Counted when the
    /// message is built, as the handler does no I/O: one the caller then
    /// fails to send is counted all the same.
    pub tx_bytes: u64,
    /// Messages counted in [`rx_bytes`](Self::rx_bytes).
    pub rx_packets: u64,
    /// Messages counted in [`tx_bytes`](Self::tx_bytes).
    pub tx_packets: u64,
}

/// A peer's traffic counters. Relaxed: they are statistics, ordered with
/// nothing else.
#[derive(Default)]
struct PeerCounters {
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
}

impl PeerCounters {
    fn count_rx(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
    }

    fn count_tx(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
    }
}

/// The key breaks ties when many peers share a deadline. There is at
/// most one entry per peer, even when its timers change on every packet.
type PeerTimes = BTreeSet<(Instant, [u8; crate::wg::constants::NOISE_PUBLIC_KEY_SIZE])>;

/// Internal per-peer record.
struct PeerEntry {
    public_key: NoisePublicKey,
    preshared_key: NoisePresharedKey,
    has_psk: bool,
    created_at: Instant,
    expires_at: Option<Instant>,
    last_handshake: Option<Instant>,
    last_handshake_time: Option<SystemTime>,
    /// Survive a refresh (add_peer on a known key), not a removal.
    counters: PeerCounters,
    last_timestamp: [u8; TAI64N_TIMESTAMP_SIZE],
    has_timestamp: bool,
    /// When an initiation from the peer was last accepted.
    last_initiation_consumed: Option<Instant>,
    /// Authorized through [`Handler::accept_unknown_peer`] and never by the
    /// operator since. Only such a peer may the handler drop by itself:
    /// the operator's own go only when the operator says, and with their
    /// preshared key, which a later refresh cannot restore.
    accepted_unknown: bool,
    /// Initiator-side cookie state: writes MAC1/MAC2 on outgoing handshakes.
    cookie_gen: Mutex<crate::wg::cookie::CookieGenerator>,
    timers: Mutex<PeerTimers>,
}

impl PeerEntry {
    fn authorized(&self, now: Instant) -> bool {
        self.expires_at.is_none_or(|expiry| now <= expiry)
    }

    fn new(key: NoisePublicKey, psk: NoisePresharedKey, has_psk: bool) -> PeerEntry {
        PeerEntry {
            public_key: key,
            preshared_key: psk,
            has_psk,
            created_at: Instant::now(),
            expires_at: None,
            last_handshake: None,
            last_handshake_time: None,
            counters: PeerCounters::default(),
            last_timestamp: [0u8; TAI64N_TIMESTAMP_SIZE],
            has_timestamp: false,
            last_initiation_consumed: None,
            accepted_unknown: false,
            cookie_gen: Mutex::new(crate::wg::cookie::CookieGenerator::new(&key)),
            timers: Mutex::new(PeerTimers::default()),
        }
    }
}

#[derive(Default)]
struct LoadMeter {
    window_start: Option<Instant>,
    count: usize,
    until: Option<Instant>,
}

/// A derived transport keypair (rotates on each handshake completion).
pub(crate) struct Keypair {
    pub send_key: [u8; CHACHAPOLY_KEY_SIZE],
    pub receive_key: [u8; CHACHAPOLY_KEY_SIZE],
    pub send_counter: AtomicU64,
    pub created: Instant,
    pub local_index: u32,
    pub remote_index: u32,
    pub peer_key: NoisePublicKey,
    pub is_initiator: bool,
    pub replay_filter: SlidingWindow,
}

impl Drop for Keypair {
    fn drop(&mut self) {
        // Forward secrecy is only as good as the old keys' disappearance.
        crate::zeroize::zeroize(&mut self.send_key);
        crate::zeroize::zeroize(&mut self.receive_key);
    }
}

/// A peer's session: the keypairs of its last three handshakes, as in the
/// reference implementation (whitepaper §5.4.6).
///
/// - `keypair_next`: derived by us as responder, not yet confirmed. The
///   initiator may never have received our response, so we must not send
///   with it; the first transport packet that authenticates under it
///   promotes it to current.
/// - `keypair_current`: the one we send with.
/// - `keypair_prev`: the one before, still accepted on receive so packets in
///   flight across a rekey are not lost.
pub(crate) struct Session {
    pub keypair_current: Option<Arc<Keypair>>,
    pub keypair_prev: Option<Arc<Keypair>>,
    pub keypair_next: Option<Arc<Keypair>>,
    pub last_received: Instant,
    pub last_sent: Instant,
    pub peer_key: NoisePublicKey,
    /// The age indexed for cleanup. A session with no keys can be touched
    /// by an in-flight packet after cleanup. That can postpone its next
    /// expiry, so always check the actual activity before dropping it.
    cleanup: Option<Instant>,
}

impl Session {
    fn keys(&self) -> impl Iterator<Item = &Arc<Keypair>> {
        [
            &self.keypair_current,
            &self.keypair_prev,
            &self.keypair_next,
        ]
        .into_iter()
        .flatten()
    }

    fn schedule_cleanup(&mut self, ages: &mut PeerTimes) {
        let inactive = (self.keypair_current.is_none() && self.keypair_next.is_none())
            .then(|| self.last_received.max(self.last_sent));
        let first_key = self.keys().map(|kp| kp.created).min();
        let next = earliest(inactive, first_key).expect("session has keys or is inactive");
        if let Some(old) = self.cleanup.replace(next) {
            if old == next {
                return;
            }
            ages.remove(&(old, self.peer_key.0));
        }
        ages.insert((next, self.peer_key.0));
    }
}

/// One pending initiation per peer, also indexed by creation time so that
/// neither a retry nor a cleanup walks every other pending initiation.
#[derive(Default)]
struct Pending {
    by_index: HashMap<u32, Handshake>,
    by_peer: HashMap<NoisePublicKey, u32>,
    created: BTreeSet<(Instant, u32)>,
}

impl Pending {
    fn insert(&mut self, index: u32, hs: Handshake) {
        self.remove_peer(&hs.remote_static);
        self.created.insert((hs.created, index));
        self.by_peer.insert(hs.remote_static, index);
        self.by_index.insert(index, hs);
    }

    fn remove_peer(&mut self, peer: &NoisePublicKey) {
        if let Some(&idx) = self.by_peer.get(peer) {
            self.remove(idx);
        }
    }

    fn remove(&mut self, idx: u32) -> bool {
        let Some(hs) = self.by_index.remove(&idx) else {
            return false;
        };
        self.by_peer.remove(&hs.remote_static);
        self.created.remove(&(hs.created, idx));
        true
    }
}

/// The full WireGuard state machine for one identity.
pub struct Handler {
    private_key: NoisePrivateKey,
    public_key: NoisePublicKey,

    peers: RwLock<HashMap<NoisePublicKey, PeerEntry>>,

    handshakes: Mutex<Pending>,
    /// Only unknown peers with an expiry. Taken after the peers lock.
    peer_expiry: Mutex<PeerTimes>,
    /// One age per session, taken after sessions and keypairs.
    session_ages: Mutex<PeerTimes>,
    pub(crate) keypairs: RwLock<HashMap<u32, Arc<Keypair>>>,
    pub(crate) sessions: RwLock<HashMap<NoisePublicKey, Session>>,

    on_unknown_peer: Mutex<Option<UnknownPeerFn>>,
    unknown_peer_limit: usize,
    load_threshold: usize,
    /// Initiations seen in the current one-second window, and when being
    /// under load lapses. Initiations are processed inline, so the
    /// reference's measure (the depth of a handshake queue) has no
    /// equivalent here; their rate is what costs CPU.
    load: Mutex<LoadMeter>,
    /// Responder-side cookie validator + reply generator.
    cookie_checker: Mutex<crate::wg::cookie::CookieChecker>,
    /// Handshakes per source address, limited under load.
    ratelimiter: Mutex<crate::wg::ratelimiter::RateLimiter>,
    /// The multiplexer this handler is a member of, if any. Its members
    /// share one UDP port and a packet is routed to them by receiver index,
    /// so an index has to be unique across all of them, not only here.
    group: RwLock<Weak<crate::wg::MultiHandler>>,
    /// Who to tell when peers leave the table. Held weakly, so a server or
    /// adapter that goes away stops being told without having to unregister.
    removal_hooks: Mutex<Vec<Weak<PeerRemovedFn>>>,
    /// Taken after `peers`, never before.
    tombstones: Mutex<Tombstones>,
    /// Who to tell when timers change, held weakly as `removal_hooks` are.
    /// The flag spares the transport path the lock while nobody listens.
    timer_hooks: Mutex<Arc<Vec<Weak<TimersChangedFn>>>>,
    has_timer_hooks: AtomicBool,
    /// Taken last, after peers and the individual peer's timers. A poll
    /// snapshots only due keys and drops this lock before calling out.
    timers: Mutex<PeerTimes>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handler")
            .field("public_key", &self.public_key)
            .field("load_threshold", &self.load_threshold)
            .finish()
    }
}

impl Handler {
    /// Build a handler from `cfg`. Generates a fresh private key if
    /// `cfg.private_key` is zero.
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        let priv_key = if cfg.private_key.is_zero() {
            crate::wg::crypto::generate_private_key()?
        } else {
            cfg.private_key
        };
        let pub_key = x25519_public(&priv_key);

        let lt = cfg.load_threshold.unwrap_or(DEFAULT_LOAD_THRESHOLD);

        Ok(Arc::new(Handler {
            private_key: priv_key,
            public_key: pub_key,
            peers: RwLock::new(HashMap::new()),
            handshakes: Mutex::default(),
            peer_expiry: Mutex::default(),
            session_ages: Mutex::default(),
            keypairs: RwLock::new(HashMap::new()),
            sessions: RwLock::new(HashMap::new()),
            on_unknown_peer: Mutex::new(cfg.on_unknown_peer),
            unknown_peer_limit: cfg
                .unknown_peer_limit
                .unwrap_or(crate::wg::constants::DEFAULT_UNKNOWN_PEER_LIMIT),
            load_threshold: lt,
            load: Mutex::new(LoadMeter::default()),
            cookie_checker: Mutex::new(crate::wg::cookie::CookieChecker::new(&pub_key)),
            ratelimiter: Mutex::default(),
            group: RwLock::new(Weak::new()),
            removal_hooks: Mutex::default(),
            tombstones: Mutex::default(),
            timer_hooks: Mutex::default(),
            timers: Mutex::default(),
            has_timer_hooks: AtomicBool::new(false),
        }))
    }

    /// This identity's public key.
    #[inline]
    pub fn public_key(&self) -> NoisePublicKey {
        self.public_key
    }

    #[inline]
    pub(crate) fn private_key(&self) -> &NoisePrivateKey {
        &self.private_key
    }

    /// Add (or refresh) an authorized peer with no preshared key.
    ///
    /// Refreshing a known peer clears any [expiry](Self::set_peer_expiry),
    /// so a peer that lapsed can be authorized again. A preshared key it
    /// already has is kept: dropping it here would quietly weaken the
    /// handshake, and `Adapter::add_peer`
    /// calls this on every identity. Use [`remove_peer`](Self::remove_peer)
    /// first to take the key away.
    ///
    /// A peer added (or refreshed) here stays in the table until
    /// [`remove_peer`](Self::remove_peer), expired or not: only peers taken
    /// with [`accept_unknown_peer`](Self::accept_unknown_peer) are dropped
    /// by the handler itself.
    pub fn add_peer(&self, peer_key: NoisePublicKey) {
        let due = self.add_peer_locked(
            &mut self.peers.write().expect("peers lock"),
            peer_key,
            false,
        );
        self.notify_timer(due);
    }

    fn add_peer_locked(
        &self,
        peers: &mut HashMap<NoisePublicKey, PeerEntry>,
        peer_key: NoisePublicKey,
        accepted_unknown: bool,
    ) -> Option<Instant> {
        match peers.get_mut(&peer_key) {
            // Update in place, as add_peer_with_psk does, to keep the replay
            // state. Accepting a peer the operator added does not hand it
            // over to the handler's own pruning.
            Some(p) => {
                p.accepted_unknown &= accepted_unknown;
                self.update_expiry(p, None)
            }
            None => {
                let mut p = self.new_entry(peer_key, NoisePresharedKey::zero(), false);
                p.accepted_unknown = accepted_unknown;
                peers.insert(peer_key, p);
                None
            }
        }
    }

    /// A fresh table entry, carrying over the replay state of a key removed
    /// before.
    fn new_entry(&self, key: NoisePublicKey, psk: NoisePresharedKey, has_psk: bool) -> PeerEntry {
        let mut p = PeerEntry::new(key, psk, has_psk);
        self.tombstones
            .lock()
            .expect("tombstones lock")
            .restore(&mut p);
        p
    }

    /// Take `key` out of the table, remembering its replay state.
    fn take_peer_locked(
        &self,
        peers: &mut HashMap<NoisePublicKey, PeerEntry>,
        key: &NoisePublicKey,
    ) {
        if let Some(p) = peers.remove(key) {
            if let Some(d) = p.timers.lock().expect("timers lock").scheduled {
                self.timers.lock().expect("timer index").remove(&(d, key.0));
            }
            if p.accepted_unknown
                && let Some(at) = p.expires_at
            {
                self.peer_expiry
                    .lock()
                    .expect("peer expiry")
                    .remove(&(at, key.0));
            }
            self.tombstones.lock().expect("tombstones lock").record(&p);
        }
        // All lookups are now by peer, so we can finish removal before
        // letting another thread authorize the key again. A new session
        // or initiation for it must not get swept up with the old one.
        self.handshakes
            .lock()
            .expect("handshakes lock")
            .remove_peer(key);
        let mut sess = self.sessions.write().expect("sessions lock");
        if let Some(s) = sess.remove(key) {
            let mut kps = self.keypairs.write().expect("keypairs lock");
            for kp in s.keys() {
                kps.remove(&kp.local_index);
            }
            if let Some(at) = s.cleanup {
                self.session_ages
                    .lock()
                    .expect("session ages")
                    .remove(&(at, key.0));
            }
        }
    }

    /// Install (or replace) the callback invoked when a handshake arrives from
    /// an unauthorized peer. Lets callers set the hook after construction —
    /// notably the `Adapter` applies it to every handler
    /// in multi-handler mode.
    pub fn set_on_unknown_peer(&self, cb: UnknownPeerFn) {
        *self.on_unknown_peer.lock().expect("unknown lock") = Some(cb);
    }

    /// Add (or refresh) an authorized peer with a preshared key. Refreshing
    /// a known peer replaces its key and clears any expiry. Like
    /// [`add_peer`](Self::add_peer), the peer stays until removed.
    pub fn add_peer_with_psk(&self, peer_key: NoisePublicKey, psk: NoisePresharedKey) {
        let mut peers = self.peers.write().expect("peers lock");
        let due = match peers.get_mut(&peer_key) {
            // Update in place: replacing the entry would forget the peer's
            // last initiation timestamp, and a captured initiation could
            // then be replayed once.
            Some(p) => {
                p.preshared_key = psk;
                p.has_psk = true;
                p.accepted_unknown = false;
                self.update_expiry(p, None)
            }
            None => {
                let p = self.new_entry(peer_key, psk, true);
                peers.insert(peer_key, p);
                None
            }
        };
        drop(peers);
        self.notify_timer(due);
    }

    /// Remove a peer and tear down all session state belonging to it,
    /// including initiations still waiting for an answer: a response to one
    /// would otherwise install a session for the revoked key, even after the
    /// peer is authorized again under new terms. Its last initiation
    /// timestamp is remembered (for the last few thousand keys removed), so
    /// an initiation recorded before cannot be replayed once it is back.
    pub fn remove_peer(&self, peer_key: &NoisePublicKey) {
        self.take_peer_locked(&mut self.peers.write().expect("peers lock"), peer_key);
        self.notify_removals(std::slice::from_ref(peer_key));
    }

    /// Call `hook` whenever peers leave the table, for as long as it is
    /// alive. It runs with none of the handler's locks held.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    pub(crate) fn watch_removals(&self, hook: &Arc<PeerRemovedFn>) {
        let mut hooks = self.removal_hooks.lock().expect("hooks lock");
        hooks.retain(|w| w.strong_count() > 0);
        if !hooks
            .iter()
            .any(|w| std::ptr::addr_eq(w.as_ptr(), Arc::as_ptr(hook)))
        {
            hooks.push(Arc::downgrade(hook));
        }
    }

    /// Call `hook` whenever a peer's next timer moves earlier, for as long
    /// as it is alive, with the peer's new deadline. It runs
    /// with none of the handler's locks held.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    pub(crate) fn watch_timers(&self, hook: &Arc<TimersChangedFn>) {
        let mut hooks = self.timer_hooks.lock().expect("hooks lock");
        let hooks = Arc::make_mut(&mut hooks);
        hooks.retain(|w| w.strong_count() > 0);
        if !hooks
            .iter()
            .any(|w| std::ptr::addr_eq(w.as_ptr(), Arc::as_ptr(hook)))
        {
            hooks.push(Arc::downgrade(hook));
        }
        self.has_timer_hooks.store(true, Ordering::Release);
    }

    fn notify_removals(&self, gone: &[NoisePublicKey]) {
        if gone.is_empty() {
            return;
        }
        // Outside every lock: the hooks take their owners' locks and run
        // connector cleanups, caller code that may call back in here.
        let hooks: Vec<Arc<PeerRemovedFn>> = {
            let mut g = self.removal_hooks.lock().expect("hooks lock");
            g.retain(|w| w.strong_count() > 0);
            g.iter().filter_map(Weak::upgrade).collect()
        };
        for hook in hooks {
            hook(self, gone);
        }
    }

    /// Whether `peer_key` is in the table, expired or not.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    pub(crate) fn has_peer(&self, peer_key: &NoisePublicKey) -> bool {
        self.peers
            .read()
            .expect("peers lock")
            .contains_key(peer_key)
    }

    /// True if the peer is in the authorized table and (if `expires_at` is
    /// set) the deadline has not passed.
    pub fn is_authorized_peer(&self, peer_key: &NoisePublicKey) -> bool {
        let peers = self.peers.read().expect("peers lock");
        let Some(p) = peers.get(peer_key) else {
            return false;
        };
        p.expires_at.is_none_or(|expiry| Instant::now() <= expiry)
    }

    /// Set an expiry time on an existing peer. No effect if the peer is unknown.
    ///
    /// Past `at` the peer counts as unauthorized: its handshakes are refused
    /// (or handed to the unknown-peer callback), and sessions already
    /// established stop at once, both ways -- [`encrypt`](Self::encrypt)
    /// refuses them and its transport packets are refused -- rather than
    /// running on until they expire by themselves. Until
    /// [`add_peer`](Self::add_peer) or
    /// [`add_peer_with_psk`](Self::add_peer_with_psk) clears the expiry and
    /// authorizes it again, it stays in the table. A peer taken with
    /// [`accept_unknown_peer`](Self::accept_unknown_peer) (and not added by
    /// the operator since) stays only for a grace period (three minutes),
    /// after which [`maintenance`](Self::maintenance) removes it as
    /// [`remove_peer`](Self::remove_peer) would; it may also be removed
    /// sooner to make room for another such peer. One added with
    /// [`add_peer`](Self::add_peer) or
    /// [`add_peer_with_psk`](Self::add_peer_with_psk) is only removed by
    /// [`remove_peer`](Self::remove_peer).
    pub fn set_peer_expiry(&self, peer_key: &NoisePublicKey, at: Instant) {
        let mut peers = self.peers.write().expect("peers lock");
        let due = peers
            .get_mut(peer_key)
            .and_then(|p| self.update_expiry(p, Some(at)));
        drop(peers);
        self.notify_timer(due);
    }

    /// A lapsed peer cannot start a handshake for persistent keepalive.
    /// Reauthorizing it can therefore bring a deadline forward.
    fn update_expiry(&self, p: &mut PeerEntry, at: Option<Instant>) -> Option<Instant> {
        if p.expires_at == at {
            return None;
        }
        {
            let mut expiry = self.peer_expiry.lock().expect("peer expiry");
            if let Some(old) = p.expires_at {
                expiry.remove(&(old, p.public_key.0));
            }
            p.expires_at = at;
            if p.accepted_unknown
                && let Some(new) = at
            {
                expiry.insert((new, p.public_key.0));
            }
        }
        let mut t = p.timers.lock().expect("timers lock");
        let old = t.scheduled;
        self.reschedule(p, &mut t, old, Instant::now())
    }

    /// List authorized peer keys.
    pub fn peers(&self) -> Vec<NoisePublicKey> {
        self.peers
            .read()
            .expect("peers lock")
            .keys()
            .copied()
            .collect()
    }

    /// What the handler knows about an authorized peer, or `None` if the
    /// key is not in its table. An expired peer is still reported, with its
    /// [`expires_at`](PeerInfo::expires_at).
    pub fn get_peer_info(&self, peer_key: &NoisePublicKey) -> Option<PeerInfo> {
        let peers = self.peers.read().expect("peers lock");
        peers.get(peer_key).map(|p| PeerInfo {
            public_key: p.public_key,
            has_psk: p.has_psk,
            created_at: p.created_at,
            expires_at: p.expires_at,
            last_handshake: p.last_handshake,
            last_handshake_time: p.last_handshake_time,
            rx_bytes: p.counters.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: p.counters.tx_bytes.load(Ordering::Relaxed),
            rx_packets: p.counters.rx_packets.load(Ordering::Relaxed),
            tx_packets: p.counters.tx_packets.load(Ordering::Relaxed),
        })
    }

    /// Count an authenticated message of `bytes` bytes from `peer_key`.
    pub(crate) fn count_rx(&self, peer_key: &NoisePublicKey, bytes: usize) {
        if let Some(p) = self.peers.read().expect("peers lock").get(peer_key) {
            p.counters.count_rx(bytes);
        }
    }

    /// Count a message of `bytes` bytes built for `peer_key`.
    pub(crate) fn count_tx(&self, peer_key: &NoisePublicKey, bytes: usize) {
        if let Some(p) = self.peers.read().expect("peers lock").get(peer_key) {
            p.counters.count_tx(bytes);
        }
    }

    /// Return the preshared key for `peer_key`, or zero if none.
    pub(crate) fn preshared_key(&self, peer_key: &NoisePublicKey) -> NoisePresharedKey {
        let peers = self.peers.read().expect("peers lock");
        match peers.get(peer_key) {
            Some(p) if p.has_psk => p.preshared_key.clone(),
            _ => NoisePresharedKey::zero(),
        }
    }

    /// Accept an initiation from `peer_key` carrying timestamp `ts`,
    /// arriving at `now`, and record it; false to refuse it. Refused are a
    /// timestamp not strictly greater than the last accepted (a replay), and,
    /// as in the reference's wg_noise_handshake_consume_initiation, any
    /// initiation within MIN_INITIATION_INTERVAL of the last accepted: a peer
    /// (or anyone replaying its fresh initiations faster than it rekeys) could
    /// otherwise make us run the responder's DH work and replace its session
    /// as fast as it could send.
    pub(crate) fn accept_peer_initiation(
        &self,
        peer_key: &NoisePublicKey,
        ts: &[u8],
        now: Instant,
    ) -> Result<()> {
        let mut peers = self.peers.write().expect("peers lock");
        let Some(p) = peers.get_mut(peer_key) else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unauthorized peer",
            ));
        };
        if p.has_timestamp && ts <= &p.last_timestamp[..] {
            return Err(io::Error::other("replayed handshake timestamp"));
        }
        if p.last_initiation_consumed
            .is_some_and(|t| now.saturating_duration_since(t) < MIN_INITIATION_INTERVAL)
        {
            return Err(io::Error::other("handshake initiations too frequent"));
        }
        let n = ts.len().min(TAI64N_TIMESTAMP_SIZE);
        p.last_timestamp[..n].copy_from_slice(&ts[..n]);
        p.has_timestamp = true;
        // Never moved back, as in the reference, should `now` be older.
        if p.last_initiation_consumed.is_none_or(|t| t < now) {
            p.last_initiation_consumed = Some(now);
        }
        p.last_handshake = Some(now);
        p.last_handshake_time = Some(crate::time::system_now());
        Ok(())
    }

    pub(crate) fn touch_peer_handshake(&self, peer_key: &NoisePublicKey) {
        let mut peers = self.peers.write().expect("peers lock");
        if let Some(p) = peers.get_mut(peer_key) {
            p.last_handshake = Some(Instant::now());
            p.last_handshake_time = Some(crate::time::system_now());
        }
    }

    pub(crate) fn notify_unknown_peer(
        &self,
        peer_key: &NoisePublicKey,
        addr: &SocketAddr,
        packet: &[u8],
    ) {
        // Clone the callback out and release the lock before calling it: in
        // edition 2024 an `if let` scrutinee's guard lives through the
        // block, and a callback that calls set_on_unknown_peer would wait
        // on itself.
        let cb = self.on_unknown_peer.lock().expect("unknown lock").clone();
        let Some(cb) = cb else { return };
        // The callback is expected to authorize the peer and feed the packet
        // back in. If that still leaves it unauthorized (it expired again,
        // was removed meanwhile, or the callback re-feeds without
        // authorizing), calling back again from inside the call recurses
        // until the stack runs out. The packet is refused either way.
        thread_local! {
            static IN_UNKNOWN_PEER_CB: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        if IN_UNKNOWN_PEER_CB.with(|f| f.replace(true)) {
            return;
        }
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                IN_UNKNOWN_PEER_CB.with(|f| f.set(false));
            }
        }
        let _reset = Reset;
        cb(*peer_key, *addr, packet);
    }

    /// Process one incoming UDP datagram. Dispatches on the WireGuard type byte.
    pub fn process_packet(&self, data: &[u8], remote_addr: &SocketAddr) -> Result<PacketResult> {
        if data.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet too short",
            ));
        }
        let msg_type = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        use crate::wg::constants::{
            MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_TYPE,
            MESSAGE_TRANSPORT_TYPE,
        };
        match msg_type {
            MESSAGE_INITIATION_TYPE => {
                crate::wg::handshake::process_handshake_initiation(self, data, remote_addr)
            }
            MESSAGE_RESPONSE_TYPE => crate::wg::handshake::process_handshake_response(self, data),
            MESSAGE_COOKIE_REPLY_TYPE => crate::wg::handshake::process_cookie_reply(self, data),
            MESSAGE_TRANSPORT_TYPE => crate::wg::transport::process_data_packet(self, data),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown message type: {}", other),
            )),
        }
    }

    /// Encrypt `data` for `peer_key`. Empty `data` produces a keepalive.
    pub fn encrypt(&self, data: &[u8], peer_key: &NoisePublicKey) -> Result<Vec<u8>> {
        match crate::wg::transport::encrypt_data_packet(self, data, peer_key) {
            Ok(v) => Ok(v),
            Err(EncryptError::RekeyRequired(v)) => Ok(v),
            Err(e) => Err(e.into()),
        }
    }

    /// Generate a keepalive packet.
    pub fn generate_keepalive(&self, peer_key: &NoisePublicKey) -> Result<Vec<u8>> {
        self.encrypt(&[], peer_key)
    }

    /// Initiate a handshake to a peer. The peer must be authorized first.
    ///
    /// A responder, this one included, accepts at most 50 initiations a
    /// second from one peer and only with a newer timestamp than the last,
    /// and timestamps are only precise to about 17 ms: of two initiations
    /// made within 20 ms of each other, the second is refused if the first
    /// was accepted.
    pub fn initiate_handshake(&self, peer_key: &NoisePublicKey) -> Result<Vec<u8>> {
        crate::wg::handshake::initiate_handshake(self, peer_key)
    }

    /// True if `peer_key` has a current keypair that can still send: one
    /// past `REJECT_AFTER_TIME` or `REJECT_AFTER_MESSAGES` stays installed
    /// until the next [`maintenance`](Self::maintenance), but
    /// [`encrypt`](Self::encrypt) refuses it. The same goes for every
    /// keypair of a peer past its [expiry](Self::set_peer_expiry).
    pub fn has_session(&self, peer_key: &NoisePublicKey) -> bool {
        self.is_authorized_peer(peer_key) && self.can_send(peer_key)
    }

    /// Whether there is a usable keypair, independent of authorization.
    fn can_send(&self, peer_key: &NoisePublicKey) -> bool {
        self.sessions
            .read()
            .expect("sessions lock")
            .get(peer_key)
            .and_then(|s| s.keypair_current.as_ref())
            .is_some_and(|kp| {
                kp.created.elapsed() <= REJECT_AFTER_TIME
                    && kp.send_counter.load(std::sync::atomic::Ordering::Relaxed)
                        < crate::wg::constants::REJECT_AFTER_MESSAGES
            })
    }

    /// Keep sending keepalives to `peer_key` whenever nothing else has gone
    /// to it for `interval`, so a NAT or stateful firewall between the two
    /// keeps its mapping (whitepaper §6.5). `None` turns it off, and so
    /// does a zero interval, as in `wg(8)`: taken literally, it asked for a
    /// keepalive on every poll, and a driver sleeping until
    /// [`next_timer_deadline`](Self::next_timer_deadline) would never sleep.
    pub fn set_persistent_keepalive(&self, peer_key: &NoisePublicKey, interval: Option<Duration>) {
        let interval = interval.filter(|i| !i.is_zero());
        self.with_timers(peer_key, |t| t.persistent_keepalive = interval);
    }

    /// Run the protocol timers (whitepaper §6) and return what they want
    /// sent: handshake retries and rekeys, keepalives, and notice of
    /// handshakes abandoned after `REKEY_ATTEMPT_TIME`. Call it when
    /// [`next_timer_deadline`](Self::next_timer_deadline) comes due, or
    /// every 100 ms or so: called early, it does nothing.
    /// `Server` does it for you; without one, the
    /// caller sends each packet to the peer's endpoint.
    pub fn poll_timers(&self) -> Vec<TimerAction> {
        self.poll_timers_at(Instant::now())
    }

    pub(crate) fn poll_timers_at(&self, now: Instant) -> Vec<TimerAction> {
        // Keep due entries indexed until the peer's timers are locked and
        // advanced. A concurrent reader must still see an imminent deadline.
        let peers: Vec<_> = self
            .timers
            .lock()
            .expect("timer index")
            .iter()
            .take_while(|(d, _)| *d <= now)
            .map(|(_, key)| NoisePublicKey(*key))
            .collect();
        let mut out = Vec::new();
        for peer in peers {
            // Claim the initiation under the timers lock, where it is
            // decided: initiate_handshake records it only after its DH
            // work, and a concurrent poll (the maintenance thread and an
            // inline one from a send) would otherwise send a second, which
            // supersedes the first (whitepaper §6.1).
            let Some((due, keepalive)) = self.with_timers(&peer, |t| {
                // The snapshot may predate a cancellation, another poll,
                // or removal followed by a new authorization for this key.
                if t.scheduled.is_none_or(|d| d > now) {
                    return (Some(false), false);
                }
                let due = t.handshake_due(now);
                if due == Some(true) {
                    t.initiation_sent(now);
                }
                (due, t.keepalive_due(now))
            }) else {
                continue;
            };
            match due {
                None => out.push(TimerAction::HandshakeFailed { peer }),
                Some(true) => match crate::wg::handshake::initiate_handshake_at(self, &peer, now) {
                    Ok(packet) => out.push(TimerAction::SendHandshake { peer, packet }),
                    // Nothing can answer an initiation that never went out,
                    // so what waits on this handshake would wait in vain.
                    Err(_) => out.push(TimerAction::HandshakeFailed { peer }),
                },
                Some(false) => {}
            }
            if keepalive {
                if self.has_session(&peer) {
                    if let Ok(packet) = self.encrypt(&[], &peer) {
                        out.push(TimerAction::SendKeepalive { peer, packet });
                    }
                } else {
                    // A keepalive needs a keypair; get one. The passive
                    // keepalive fires once, as the reference's one-shot
                    // timer does: left pending, it asked for a new handshake
                    // on every poll, each abandoned attempt was followed at
                    // once by another, and an offline peer drew initiations
                    // forever. A peer no longer authorized gets none at all:
                    // its initiation cannot even be built, and asking would
                    // only report the handshake failed on every poll.
                    let authorized = self.is_authorized_peer(&peer);
                    self.with_timers(&peer, |t| {
                        t.keepalive_due_since = None;
                        if authorized {
                            t.want_handshake = true;
                        }
                    });
                }
            }
        }
        out
    }

    /// The earliest instant at which [`poll_timers`](Self::poll_timers) or
    /// [`maintenance`](Self::maintenance) has something to do for any peer:
    /// a handshake to retry, give up on (`HandshakeFailed`) or start for a
    /// rekey, a keepalive (passive or persistent) to send, a keypair,
    /// handshake or long-expired peer to drop. `None` if nothing is
    /// pending. A deadline already past is due now.
    ///
    /// A driver can sleep until the earlier of this and its next I/O
    /// instead of polling, then call both `poll_timers` and `maintenance`.
    /// The deadline is never later than the timer it stands for. It may be
    /// earlier (an authorization can lapse before its keepalive), and
    /// then those calls do nothing and the next deadline moves on.
    ///
    /// Only calls into the handler move it earlier: sending data (which
    /// starts the timer for a reply) and receiving it (which starts the one
    /// for a keepalive confirming it), through [`encrypt`](Self::encrypt)
    /// and [`process_packet`](Self::process_packet), and
    /// [`initiate_handshake`](Self::initiate_handshake) and
    /// [`set_persistent_keepalive`](Self::set_persistent_keepalive), or
    /// changing a peer's authorization or expiry. A
    /// driver making those calls on its own thread recomputes the deadline
    /// after each; one making them elsewhere has to wake the sleeper, as
    /// `Server` does.
    pub fn next_timer_deadline(&self) -> Option<Instant> {
        earliest(self.timers_deadline(), self.maintenance_deadline())
    }

    /// When [`poll_timers`](Self::poll_timers) next has work to do.
    pub(crate) fn timers_deadline(&self) -> Option<Instant> {
        self.timers
            .lock()
            .expect("timer index")
            .first()
            .map(|(d, _)| *d)
    }

    /// When [`maintenance`](Self::maintenance) next drops something. It
    /// drops what is past its time (compared with `>`), so the deadline is
    /// the moment after.
    fn maintenance_deadline(&self) -> Option<Instant> {
        let after = |t: Instant, d: Duration| t.checked_add(d + Duration::from_nanos(1));
        let peer = self
            .peer_expiry
            .lock()
            .expect("peer expiry")
            .first()
            .and_then(|(t, _)| after(*t, EXPIRED_PEER_GRACE));
        let handshake = self
            .handshakes
            .lock()
            .expect("handshakes lock")
            .created
            .first()
            .and_then(|(t, _)| after(*t, REJECT_AFTER_TIME));
        let session = self
            .session_ages
            .lock()
            .expect("session ages")
            .first()
            .and_then(|(t, _)| after(*t, REJECT_AFTER_TIME));
        earliest(peer, earliest(handshake, session))
    }

    pub(crate) fn with_timers<R>(
        &self,
        peer_key: &NoisePublicKey,
        f: impl FnOnce(&mut PeerTimers) -> R,
    ) -> Option<R> {
        self.with_peer_timers(peer_key, |_, t, _| f(t))
    }

    /// Reuse the peer lookup and clock reading for transport accounting.
    fn with_peer_timers<R>(
        &self,
        peer_key: &NoisePublicKey,
        f: impl FnOnce(&PeerCounters, &mut PeerTimers, Instant) -> R,
    ) -> Option<R> {
        let (r, due) = {
            let peers = self.peers.read().expect("peers lock");
            let p = peers.get(peer_key)?;
            let mut t = p.timers.lock().expect("timers lock");
            let old = t.scheduled;
            let now = Instant::now();
            let r = f(&p.counters, &mut t, now);
            (r, self.reschedule(p, &mut t, old, now))
        };
        self.notify_timer(due);
        Some(r)
    }

    /// Called with peers and this peer's timers locked. Return a deadline
    /// to announce to sleepers only if their previous wakeup may be late.
    fn reschedule(
        &self,
        p: &PeerEntry,
        t: &mut PeerTimers,
        old: Option<Instant>,
        now: Instant,
    ) -> Option<Instant> {
        // An immediate request stays due even if packets continue to
        // arrive between a poll reading the clock and locking the timers.
        let immediate = old.map_or(now, |d| d.min(now));
        let new = t.deadline(immediate, p.authorized(now), || {
            self.can_send(&p.public_key)
        });
        t.scheduled = new;
        if old == new {
            return None;
        }
        let mut timers = self.timers.lock().expect("timer index");
        if let Some(d) = old {
            timers.remove(&(d, p.public_key.0));
        }
        if let Some(d) = new {
            timers.insert((d, p.public_key.0));
        }
        new.filter(|d| old.is_none_or(|o| *d < o))
    }

    /// Outside the locks, as the removal hooks are called. Registering
    /// hooks is rare, so share the snapshot across timer changes.
    fn notify_timer(&self, due: Option<Instant>) {
        if let Some(due) = due
            && self.has_timer_hooks.load(Ordering::Acquire)
        {
            let hooks = self.timer_hooks.lock().expect("hooks lock").clone();
            for hook in hooks.iter().filter_map(Weak::upgrade) {
                hook(due);
            }
        }
    }

    /// Run periodic cleanup: drop peers taken with
    /// [`accept_unknown_peer`](Self::accept_unknown_peer) long past their
    /// [expiry](Self::set_peer_expiry), stale handshakes and inactive
    /// sessions.
    pub fn maintenance(&self) {
        let now = Instant::now();
        if self.maintenance_deadline().is_some_and(|d| d <= now) {
            self.prune_expired_peers(now);
            self.cleanup_handshakes(now);
            self.cleanup_sessions(now);
        }
    }

    /// Only peers taken from `on_unknown_peer` may be pruned. Under the
    /// peers lock, the earliest expiry is also the first possible eviction.
    fn oldest_expired(&self, now: Instant, grace: Duration) -> Option<NoisePublicKey> {
        self.peer_expiry
            .lock()
            .expect("peer expiry")
            .first()
            .filter(|(t, _)| now.saturating_duration_since(*t) > grace)
            .map(|(_, key)| NoisePublicKey(*key))
    }

    fn prune_expired_peers(&self, now: Instant) {
        let mut gone = Vec::new();
        {
            let mut peers = self.peers.write().expect("peers lock");
            while let Some(key) = self.oldest_expired(now, EXPIRED_PEER_GRACE) {
                self.take_peer_locked(&mut peers, &key);
                gone.push(key);
            }
        }
        self.notify_removals(&gone);
    }

    fn cleanup_handshakes(&self, now: Instant) {
        let mut hs = self.handshakes.lock().expect("handshakes lock");
        while let Some(&(created, idx)) = hs.created.first() {
            if now.saturating_duration_since(created) <= REJECT_AFTER_TIME {
                break;
            }
            hs.remove(idx);
        }
    }

    fn cleanup_sessions(&self, now: Instant) {
        let mut sess = self.sessions.write().expect("sessions lock");
        let mut kps = self.keypairs.write().expect("keypairs lock");
        let mut ages = self.session_ages.lock().expect("session ages");
        let expired = |at| now.saturating_duration_since(at) > REJECT_AFTER_TIME;
        while let Some(&(first, key)) = ages.first() {
            if !expired(first) {
                break;
            }
            ages.pop_first();
            let peer = NoisePublicKey(key);
            let s = sess.get_mut(&peer).expect("indexed session");
            s.cleanup = None;
            for slot in [
                &mut s.keypair_current,
                &mut s.keypair_prev,
                &mut s.keypair_next,
            ] {
                if slot.as_ref().is_some_and(|kp| expired(kp.created)) {
                    kps.remove(&slot.take().unwrap().local_index);
                }
            }
            if s.keypair_current.is_none()
                && s.keypair_next.is_none()
                && expired(s.last_received.max(s.last_sent))
            {
                // A previous key may have been installed after the current
                // one in simultaneous handshakes. Retire its index too.
                for kp in s.keys() {
                    kps.remove(&kp.local_index);
                }
                sess.remove(&peer);
            } else {
                s.schedule_cleanup(&mut ages);
            }
        }
    }

    /// Drop connection state and cancel handshake retries. Authorizations
    /// and persistent keepalive intervals survive. A configured keepalive
    /// will restart the connection after its interval if polling continues.
    pub fn close(&self) -> Result<()> {
        *self.handshakes.lock().expect("handshakes lock") = Pending::default();
        {
            let mut sess = self.sessions.write().expect("sessions lock");
            self.keypairs.write().expect("keypairs lock").clear();
            self.session_ages.lock().expect("session ages").clear();
            sess.clear();
        }
        let now = Instant::now();
        for peer in self.peers() {
            self.with_timers(&peer, |t| {
                *t = PeerTimers {
                    persistent_keepalive: t.persistent_keepalive,
                    last_sent: t.persistent_keepalive.map(|_| now),
                    ..PeerTimers::default()
                };
            });
        }
        Ok(())
    }

    // --- Handshake-table accessors used by handshake.rs ------------------

    pub(crate) fn set_group(&self, group: Weak<crate::wg::MultiHandler>) {
        *self.group.write().expect("group lock") = group;
    }

    /// Leave `group`, unless the handler has joined another since.
    pub(crate) fn leave_group(&self, group: &Weak<crate::wg::MultiHandler>) {
        let mut g = self.group.write().expect("group lock");
        if Weak::ptr_eq(&g, group) {
            *g = Weak::new();
        }
    }

    /// Draw a fresh, non-zero local index that no pending handshake or
    /// keypair uses, as the reference's index hashtable does. A random u32
    /// alone could repeat one in use and replace another peer's entry.
    ///
    /// In a [`MultiHandler`](crate::wg::MultiHandler) the index must also be
    /// free in every other member: packets are routed to the first member
    /// that owns their receiver index, so one index held by two members
    /// sends one member's traffic to the other, where it fails to decrypt.
    /// With enough sessions per member, a draw checked only locally does
    /// that routinely.
    pub(crate) fn allocate_index(&self) -> Result<u32> {
        self.allocate_index_with(|| {
            let mut buf = [0u8; 4];
            crate::wg::crypto::fill_random(&mut buf)?;
            Ok(u32::from_le_bytes(buf))
        })
    }

    fn allocate_index_with(&self, mut draw: impl FnMut() -> Result<u32>) -> Result<u32> {
        let group = self.group.read().expect("group lock").upgrade();
        let members = group.map(|mh| mh.members());
        // Each table is looked at under its own lock, one at a time: two
        // members allocating at once would otherwise each hold their own
        // while waiting for the other's. The tables are bounded far below
        // 2^32, so this ends quickly.
        let in_use = |h: &Handler, idx| h.has_handshake_index(idx) || h.has_keypair_index(idx);
        loop {
            let idx = draw()?;
            if idx != 0
                && !in_use(self, idx)
                && members.as_ref().is_none_or(|list| {
                    !list
                        .iter()
                        .any(|m| !std::ptr::eq(&**m, self) && in_use(m, idx))
                })
            {
                return Ok(idx);
            }
        }
    }

    pub(crate) fn insert_handshake(&self, idx: u32, hs: Handshake) -> Result<()> {
        // Hold authorization through publication, as for install(). A
        // peer removed while the initiation was being built cannot leave
        // a pending handshake behind the removal sweep.
        let peers = self.peers.read().expect("peers lock");
        let mut g = self.handshakes.lock().expect("handshakes lock");
        if !peers
            .get(&hs.remote_static)
            .is_some_and(|p| p.authorized(Instant::now()))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer not authorized",
            ));
        }
        // allocate_index handed out a free index, but another handshake may
        // have drawn the same one since: refuse rather than replace it.
        if g.by_index.contains_key(&idx) || self.has_keypair_index(idx) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "local index in use",
            ));
        }
        g.insert(idx, hs);
        Ok(())
    }

    /// A copy of the pending handshake at `idx`. The entry stays in place
    /// until [`complete_handshake`](Self::complete_handshake), so a forged
    /// response that fails authentication cannot discard it.
    pub(crate) fn peek_handshake(&self, idx: u32) -> Option<Handshake> {
        self.handshakes
            .lock()
            .expect("handshakes lock")
            .by_index
            .get(&idx)
            .cloned()
    }

    /// Remove the pending handshake at `idx` once a response for it has
    /// authenticated. False if it is already gone: another copy of the same
    /// response completed it first.
    pub(crate) fn complete_handshake(&self, idx: u32) -> bool {
        self.handshakes.lock().expect("handshakes lock").remove(idx)
    }

    pub(crate) fn has_handshake_index(&self, idx: u32) -> bool {
        self.handshakes
            .lock()
            .expect("handshakes lock")
            .by_index
            .contains_key(&idx)
    }

    pub(crate) fn lookup_keypair(&self, idx: u32) -> Option<Arc<Keypair>> {
        self.keypairs
            .read()
            .expect("keypairs lock")
            .get(&idx)
            .cloned()
    }

    pub(crate) fn has_keypair_index(&self, idx: u32) -> bool {
        self.keypairs
            .read()
            .expect("keypairs lock")
            .contains_key(&idx)
    }

    /// Index `kp` and give it a slot in `peer_key`'s session, via `place`,
    /// which returns the keypairs it displaced; their index entries go too.
    /// Everything is checked before anything is touched, so a refusal
    /// leaves no orphan entry behind.
    ///
    /// There is no table-wide cap: every indexed keypair sits in one of its
    /// peer's three slots, and the peer table bounds the peers (the unknown
    /// ones by [`unknown_peer_limit`](Config::unknown_peer_limit)). A shared
    /// cap of 10000 keypairs let unknown peers accepted up to the limit, or
    /// some 3400 ordinary ones at steady state, fill it, after which every
    /// peer's rekey failed and its session died at REJECT_AFTER_TIME.
    fn install(
        &self,
        peer_key: NoisePublicKey,
        kp: Arc<Keypair>,
        place: impl FnOnce(&mut Session, Arc<Keypair>) -> Vec<Arc<Keypair>>,
    ) -> Result<()> {
        // The timer path can look for a usable session under the peers
        // lock, so acquire peers first. Keep authorization locked through
        // installation: concurrent removal must either run afterwards and
        // sweep the session, or finish before we check authorization.
        let peers = self.peers.read().expect("peers lock");
        let mut sess = self.sessions.write().expect("sessions lock");
        let mut kps = self.keypairs.write().expect("keypairs lock");
        if !peers
            .get(&peer_key)
            .is_some_and(|p| p.authorized(Instant::now()))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer not authorized",
            ));
        }
        // The index was free when allocated; one drawn again meanwhile must
        // not take over another keypair's entry.
        if kps.contains_key(&kp.local_index) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "local index in use",
            ));
        }
        kps.insert(kp.local_index, kp.clone());
        let s = sess.entry(peer_key).or_insert_with(|| Session {
            keypair_current: None,
            keypair_prev: None,
            keypair_next: None,
            last_received: Instant::now(),
            last_sent: Instant::now(),
            peer_key,
            cleanup: None,
        });
        for old in place(s, kp) {
            kps.remove(&old.local_index);
        }
        s.schedule_cleanup(&mut self.session_ages.lock().expect("session ages"));
        debug_assert!(s.keys().count() <= crate::wg::constants::MAX_KEYPAIRS_PER_PEER);
        Ok(())
    }

    /// Install the keypair from a handshake we initiated. The response
    /// proved the peer holds it, so it becomes current at once.
    ///
    /// An unconfirmed next keypair means both ends initiated at once and we
    /// answered the peer's too. The peer, once our response reaches it,
    /// sends with that one, so it is kept as previous (in place of current,
    /// which it supersedes), as the reference's add_new_keypair does.
    /// Dropping it cut traffic from the peer until the next rekey.
    pub(crate) fn install_initiator_keypair(
        &self,
        peer_key: NoisePublicKey,
        kp: Arc<Keypair>,
    ) -> Result<()> {
        self.install(peer_key, kp, |s, kp| {
            let mut gone: Vec<_> = s.keypair_prev.take().into_iter().collect();
            s.keypair_prev = match s.keypair_next.take() {
                Some(next) => {
                    gone.extend(s.keypair_current.take());
                    Some(next)
                }
                None => s.keypair_current.take(),
            };
            s.keypair_current = Some(kp);
            gone
        })
    }

    /// Install the keypair from a handshake we answered. Held as next until
    /// the initiator's first transport packet shows it got our response.
    pub(crate) fn install_responder_keypair(
        &self,
        peer_key: NoisePublicKey,
        kp: Arc<Keypair>,
    ) -> Result<()> {
        self.install(peer_key, kp, |s, kp| {
            s.keypair_next.replace(kp).into_iter().collect()
        })
    }

    /// Record an authenticated transport packet. As with installation,
    /// take the session lock under the peer lock, once for both promotion
    /// and activity tracking.
    pub(crate) fn received_with_keypair(&self, kp: &Arc<Keypair>, bytes: usize, data: bool) {
        self.with_peer_timers(&kp.peer_key, |counters, t, now| {
            counters.count_rx(bytes);
            let mut sess = self.sessions.write().expect("sessions lock");
            let Some(s) = sess.get_mut(&kp.peer_key) else {
                return;
            };
            s.last_received = s.last_received.max(now);
            if s.keypair_next.as_ref().is_some_and(|n| Arc::ptr_eq(n, kp)) {
                // Only an authenticated packet proves that the initiator
                // got our response. Promote its key and end any concurrent
                // attempt of our own so it stops retrying.
                let next = s.keypair_next.take();
                let old_prev = std::mem::replace(&mut s.keypair_prev, s.keypair_current.take());
                s.keypair_current = next;
                if let Some(old) = old_prev {
                    self.keypairs
                        .write()
                        .expect("keypairs lock")
                        .remove(&old.local_index);
                }
                s.schedule_cleanup(&mut self.session_ages.lock().expect("session ages"));
                t.handshake_complete();
            }
            t.packet_received(now, data);
            // Whitepaper §6.2: an initiator with a one-way flow needs a
            // rekey before expiry even if it only receives.
            if kp.is_initiator
                && now.duration_since(kp.created)
                    >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
                && s.keypair_current
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(c, kp))
            {
                t.want_handshake = true;
            }
        });
    }

    pub(crate) fn transport_sent(
        &self,
        peer: &NoisePublicKey,
        bytes: usize,
        data: bool,
        rekey: bool,
    ) {
        self.with_peer_timers(peer, |counters, t, now| {
            counters.count_tx(bytes);
            t.packet_sent(now, data);
            t.want_handshake |= rekey;
        });
    }

    /// Snapshot of `(last_received, last_sent)` for `peer_key`.
    pub fn session_info(&self, peer_key: &NoisePublicKey) -> Option<(Instant, Instant)> {
        self.sessions
            .read()
            .expect("sessions lock")
            .get(peer_key)
            .map(|s| (s.last_received, s.last_sent))
    }

    /// Return the current keypair and its age, recording the send under
    /// the same lock. The Arc keeps the keypair alive during encryption.
    pub(crate) fn with_current_keypair(
        &self,
        peer_key: &NoisePublicKey,
    ) -> Option<(Arc<Keypair>, Duration)> {
        let mut sessions = self.sessions.write().expect("sessions lock");
        let s = sessions.get_mut(peer_key)?;
        let kp = s.keypair_current.as_ref()?;
        s.last_sent = Instant::now();
        Some((kp.clone(), s.last_sent.duration_since(kp.created)))
    }

    /// Count one incoming initiation and say whether we are under load, the
    /// trigger for requiring a valid MAC2. As in the reference, being under
    /// load lasts a second past the last time the threshold was exceeded,
    /// so a flood does not flicker between the two paths.
    pub(crate) fn note_initiation_under_load(&self) -> bool {
        self.under_load(true)
    }

    /// Whether we are under load, without counting an initiation.
    pub(crate) fn is_under_load(&self) -> bool {
        self.under_load(false)
    }

    fn under_load(&self, count: bool) -> bool {
        let now = Instant::now();
        let mut m = self.load.lock().expect("load lock");
        if m.window_start
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1))
        {
            m.window_start = Some(now);
            m.count = 0;
        }
        if count {
            m.count = m.count.saturating_add(1);
            if m.count > self.load_threshold {
                m.until = Some(now + Duration::from_secs(1));
            }
        }
        m.until.is_some_and(|u| now < u)
    }

    // --- cookie integration ------------------------------------------------

    /// Validate MAC1 on an incoming handshake against our own public key.
    pub(crate) fn cookie_check_mac1(&self, data: &[u8]) -> bool {
        self.cookie_checker
            .lock()
            .expect("cookie lock")
            .check_mac1(data)
    }

    /// Validate MAC2 (under-load path).
    pub(crate) fn cookie_check_mac2(&self, data: &[u8], src: &[u8]) -> bool {
        self.cookie_checker
            .lock()
            .expect("cookie lock")
            .check_mac2(data, src)
    }

    /// Whether a handshake from `ip` may be processed now, under load and
    /// with a valid MAC2.
    pub(crate) fn ratelimit_allow(&self, ip: std::net::IpAddr) -> bool {
        self.ratelimiter
            .lock()
            .expect("ratelimiter lock")
            .allow(ip, Instant::now())
    }

    /// Mint a cookie-reply message for a requester.
    pub(crate) fn cookie_generate_reply(
        &self,
        src: &[u8],
        receiver_idx: u32,
        init_mac1: &[u8],
    ) -> Result<Vec<u8>> {
        self.cookie_checker
            .lock()
            .expect("cookie lock")
            .generate_reply(src, receiver_idx, init_mac1)
    }

    /// Write MAC1 (+ MAC2 if a cookie is held) into an outgoing handshake for
    /// `peer`. Falls back to a plain MAC1 if the peer is unknown.
    pub(crate) fn cookie_add_macs(&self, peer: &NoisePublicKey, pkt: &mut [u8]) {
        let peers = self.peers.read().expect("peers lock");
        if let Some(entry) = peers.get(peer) {
            entry
                .cookie_gen
                .lock()
                .expect("cookie_gen lock")
                .add_macs(pkt);
        } else {
            // Unknown peer: still write a valid MAC1.
            let n = pkt.len();
            if n >= crate::wg::constants::BLAKE2S_128_SIZE * 2 {
                let smac2 = n - crate::wg::constants::BLAKE2S_128_SIZE;
                let smac1 = smac2 - crate::wg::constants::BLAKE2S_128_SIZE;
                let key = crate::wg::crypto::calculate_mac1_key(peer);
                let mac1 = crate::wg::crypto::blake2s_mac_128(&key, &pkt[..smac1]);
                pkt[smac1..smac2].copy_from_slice(&mac1);
            }
        }
    }

    /// Look up the peer static key associated with a pending handshake by its
    /// (our) local sender index.
    pub(crate) fn handshake_remote_static(&self, idx: u32) -> Option<NoisePublicKey> {
        self.handshakes
            .lock()
            .expect("handshakes lock")
            .by_index
            .get(&idx)
            .map(|hs| hs.remote_static)
    }

    /// Decrypt and store a cookie received in a reply, for `peer`.
    pub(crate) fn peer_consume_cookie(
        &self,
        peer: &NoisePublicKey,
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<()> {
        let peers = self.peers.read().expect("peers lock");
        let entry = match peers.get(peer) {
            Some(e) => e,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no peer for cookie reply",
                ));
            }
        };

        entry
            .cookie_gen
            .lock()
            .expect("cookie_gen lock")
            .consume_reply(nonce, ct)
    }

    /// [`add_peer`](Self::add_peer) for a peer accepted from
    /// `on_unknown_peer`: if it is new and the table already holds
    /// [`unknown_peer_limit`](Config::unknown_peer_limit) peers, the
    /// accepted-unknown peer expired longest makes room for it, and without
    /// one it is refused.
    pub(crate) fn add_unknown_peer(&self, peer_key: NoisePublicKey) -> Result<()> {
        let (evicted, due) = {
            let mut peers = self.peers.write().expect("peers lock");
            let mut evicted = None;
            if !peers.contains_key(&peer_key) && peers.len() >= self.unknown_peer_limit {
                // Before, expired peers kept their places until someone
                // removed them, and once they filled the table no newcomer
                // was ever taken again.
                let victim = self
                    .oldest_expired(Instant::now(), Duration::ZERO)
                    .ok_or_else(|| io::Error::other("peer table full"))?;
                self.take_peer_locked(&mut peers, &victim);
                evicted = Some(victim);
            }
            let due = self.add_peer_locked(&mut peers, peer_key, true);
            (evicted, due)
        };
        self.notify_timer(due);
        if let Some(victim) = evicted {
            self.notify_removals(&[victim]);
        }
        Ok(())
    }

    /// Authorize a previously unknown peer and complete its handshake by
    /// re-running the initiation through the responder path. Returns the
    /// raw response bytes the caller should send back to `remote_addr`.
    ///
    /// A new peer is refused once the handler has
    /// [`unknown_peer_limit`](Config::unknown_peer_limit) peers, none of
    /// those taken this way past its [expiry](Self::set_peer_expiry): the
    /// one expired longest is otherwise removed to make room. A peer taken
    /// this way is dropped by the handler once long expired; one the
    /// operator has also added keeps its place.
    pub fn accept_unknown_peer(
        &self,
        peer_key: NoisePublicKey,
        initiation_packet: &[u8],
        remote_addr: &SocketAddr,
    ) -> Result<Vec<u8>> {
        self.add_unknown_peer(peer_key)?;
        // Re-running an initiation from a peer still unauthorized would only
        // be refused again, after invoking on_unknown_peer once more.
        if !self.is_authorized_peer(&peer_key) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer not authorized after adding it",
            ));
        }
        let res = replay_accepted(|| self.process_packet(initiation_packet, remote_addr))?;
        Ok(res.response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::SocketAddrV4;

    fn loopback() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 51820))
    }

    #[test]
    fn handler_roundtrip_handshake_and_transport() {
        // Build two handlers: A initiates to B.
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());

        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let addr = loopback();
        let resp = b.process_packet(&init, &addr).unwrap();
        assert_eq!(resp.ty, PacketType::HandshakeResponse);
        assert_eq!(resp.peer_key, a.public_key());

        // A processes the response; should produce a keepalive.
        let res = a.process_packet(&resp.response, &addr).unwrap();
        assert_eq!(res.ty, PacketType::HandshakeResponse);
        assert!(!res.response.is_empty(), "expect keepalive ciphertext");

        // B decodes the keepalive.
        let kp_res = b.process_packet(&res.response, &addr).unwrap();
        assert_eq!(kp_res.ty, PacketType::Keepalive);
        assert!(kp_res.data.is_empty());

        // Now A sends a real payload to B.
        let pt = b"hello over wg";
        let enc = a.encrypt(pt, &b.public_key()).unwrap();
        let dec = b.process_packet(&enc, &addr).unwrap();
        assert_eq!(dec.ty, PacketType::TransportData);
        assert_eq!(dec.data, pt);
    }

    #[test]
    fn encrypting_does_not_leak_the_keypair() {
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());
        let addr = loopback();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let resp = b.process_packet(&init, &addr).unwrap();
        a.process_packet(&resp.response, &addr).unwrap();

        let kp = a.sessions.read().unwrap()[&b.public_key()]
            .keypair_current
            .clone()
            .unwrap();
        let before = Arc::strong_count(&kp);
        for _ in 0..100 {
            a.encrypt(b"x", &b.public_key()).unwrap();
        }
        assert_eq!(
            Arc::strong_count(&kp),
            before,
            "each encrypt leaked a reference"
        );
    }

    /// Full handshake a→b, returning the keepalive a sent. Returns only
    /// once another initiation from a would be accepted.
    fn handshake(a: &Handler, b: &Handler) -> Vec<u8> {
        let addr = loopback();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let resp = b.process_packet(&init, &addr).unwrap();
        let ka = a.process_packet(&resp.response, &addr).unwrap();
        b.process_packet(&ka.response, &addr).unwrap();
        pace();
        ka.response
    }

    /// Wait until a responder takes another initiation from the same peer:
    /// it refuses one within MIN_INITIATION_INTERVAL of the last, and the
    /// timestamps of two made closer together than that may be equal.
    fn pace() {
        std::thread::sleep(MIN_INITIATION_INTERVAL + Duration::from_millis(5));
    }

    /// As the reference does, a peer's initiations are accepted at most
    /// INITIATIONS_PER_SECOND times a second, each with a timestamp newer
    /// than the last. Before, any newer timestamp was taken at once, so a
    /// peer could have the responder redo its DH work and replace the
    /// session as fast as it could send.
    #[test]
    fn a_peers_initiations_are_accepted_at_most_50_a_second() {
        let (a, b) = pair();
        let peer = b.public_key();
        let ts = |n: u32| crate::wg::time::encode_tai64n(1_000, n << 24);
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        assert!(a.accept_peer_initiation(&peer, &ts(1), at(0)).is_ok());
        assert!(a.accept_peer_initiation(&peer, &ts(2), at(10)).is_err());
        assert!(a.accept_peer_initiation(&peer, &ts(2), at(19)).is_err());
        assert!(a.accept_peer_initiation(&peer, &ts(2), at(20)).is_ok());
        // The replay check still stands on its own.
        assert!(a.accept_peer_initiation(&peer, &ts(2), at(100)).is_err());
        assert!(a.accept_peer_initiation(&peer, &ts(3), at(100)).is_ok());

        // End to end: an initiation right after an accepted one is refused.
        handshake(&a, &b);
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        b.process_packet(&init, &loopback()).unwrap();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        assert!(b.process_packet(&init, &loopback()).is_err());
    }

    fn pair() -> (Arc<Handler>, Arc<Handler>) {
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());
        (a, b)
    }

    /// The responder must not send with a keypair the initiator may never
    /// have derived (whitepaper §5.4.6): if the response is lost, traffic
    /// from the responder has to keep working on the old keypair.
    #[test]
    fn responder_keeps_sending_on_the_old_keypair_until_confirmed() {
        let (a, b) = pair();
        let addr = loopback();
        handshake(&a, &b);

        // Rekey, but the response never reaches a.
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let _lost = b.process_packet(&init, &addr).unwrap();
        let pkt = b.encrypt(b"still here", &a.public_key()).unwrap();
        let got = a.process_packet(&pkt, &addr).unwrap();
        assert_eq!(got.data, b"still here");

        // First handshake: nothing to send with until a confirms.
        let (c, d) = pair();
        let init = c.initiate_handshake(&d.public_key()).unwrap();
        let resp = d.process_packet(&init, &addr).unwrap();
        assert!(!d.has_session(&c.public_key()));
        let ka = c.process_packet(&resp.response, &addr).unwrap();
        d.process_packet(&ka.response, &addr).unwrap();
        assert!(d.has_session(&c.public_key()), "confirmed by c's keepalive");
    }

    /// Handshake after handshake, each side indexes at most its three
    /// keypairs (previous, current, next) for the peer.
    #[test]
    fn rekeying_does_not_grow_the_keypair_table() {
        let (a, b) = pair();
        for i in 0..20 {
            if i % 2 == 0 {
                handshake(&a, &b);
            } else {
                handshake(&b, &a);
            }
        }
        assert!(
            a.keypairs.read().unwrap().len() <= 3,
            "{}",
            a.keypairs.read().unwrap().len()
        );
        assert!(
            b.keypairs.read().unwrap().len() <= 3,
            "{}",
            b.keypairs.read().unwrap().len()
        );
        let pkt = a.encrypt(b"after", &b.public_key()).unwrap();
        assert_eq!(b.process_packet(&pkt, &loopback()).unwrap().data, b"after");
    }

    /// A forged response with the right receiver index and a valid MAC1
    /// (both computable from public information) must not cost the initiator
    /// its pending handshake.
    #[test]
    fn forged_response_does_not_discard_the_pending_handshake() {
        use crate::wg::constants::MESSAGE_RESPONSE_SIZE;
        let (a, b) = pair();
        let addr = loopback();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let resp = b.process_packet(&init, &addr).unwrap();

        let mut forged = resp.response.clone();
        forged[12..MESSAGE_RESPONSE_SIZE - 32].fill(0x42);
        let mac1_key = crate::wg::crypto::calculate_mac1_key(&a.public_key());
        let mac1 =
            crate::wg::crypto::blake2s_mac_128(&mac1_key, &forged[..MESSAGE_RESPONSE_SIZE - 32]);
        forged[MESSAGE_RESPONSE_SIZE - 32..MESSAGE_RESPONSE_SIZE - 16].copy_from_slice(&mac1);
        assert!(a.process_packet(&forged, &addr).is_err());

        let ka = a.process_packet(&resp.response, &addr).unwrap();
        assert_eq!(ka.ty, PacketType::HandshakeResponse);
    }

    /// A small-order peer key makes the static-static DH zero on both sides
    /// and so known to anyone; the handshake must refuse it.
    #[test]
    fn small_order_peer_keys_are_refused() {
        let a = Handler::new(Config::default()).unwrap();
        let zero = NoisePublicKey::zero();
        a.add_peer(zero);
        assert!(a.initiate_handshake(&zero).is_err());
    }

    /// Re-adding a peer with a PSK keeps its last initiation timestamp, so a
    /// captured initiation still cannot be replayed.
    #[test]
    fn re_adding_a_peer_keeps_its_replay_state() {
        let (a, b) = pair();
        let addr = loopback();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        b.process_packet(&init, &addr).unwrap();
        b.add_peer_with_psk(a.public_key(), NoisePresharedKey::zero());
        assert!(
            b.process_packet(&init, &addr).is_err(),
            "replayed initiation accepted"
        );
    }

    #[test]
    fn handshake_messages_must_be_exact_size() {
        let (a, b) = pair();
        let mut init = a.initiate_handshake(&b.public_key()).unwrap();
        init.push(0);
        assert!(b.process_packet(&init, &loopback()).is_err());
    }

    /// Under load, a source holding a valid cookie is still held to its
    /// share of handshakes (20 a second, 5 at once), as in the reference.
    /// Before, a cookie let one host have us do DH work as fast as it sent.
    #[test]
    fn under_load_handshakes_are_rate_limited_per_source() {
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default().load_threshold(0)).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());
        let with_cookie = |addr: &SocketAddr| {
            let init = a.initiate_handshake(&b.public_key()).unwrap();
            let reply = b.process_packet(&init, addr).unwrap();
            assert_eq!(reply.ty, PacketType::CookieReply);
            let got = a.process_packet(&reply.response, addr).unwrap();
            assert_eq!(got.ty, PacketType::CookieReceived);
            a.initiate_handshake(&b.public_key()).unwrap()
        };
        let here = loopback();
        let init = with_cookie(&here);
        for _ in 0..5 {
            b.ratelimit_allow(here.ip());
        }
        let err = b.process_packet(&init, &here).unwrap_err();
        assert!(err.to_string().contains("rate limited"), "{err}");

        // Another address has its own allowance.
        let there: SocketAddr = "127.0.0.2:51820".parse().unwrap();
        let init = with_cookie(&there);
        assert_eq!(
            b.process_packet(&init, &there).unwrap().ty,
            PacketType::HandshakeResponse
        );
    }

    /// Past the threshold of initiations per second, MAC2 is demanded. With
    /// inline processing a count of concurrent handshakes never passed 1, so
    /// the cookie defence never engaged.
    #[test]
    fn an_initiation_burst_triggers_the_cookie_path() {
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default().load_threshold(3)).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());
        let tys: Vec<PacketType> = (0..5)
            .map(|_| {
                pace();
                let init = a.initiate_handshake(&b.public_key()).unwrap();
                b.process_packet(&init, &loopback()).unwrap().ty
            })
            .collect();
        assert_eq!(tys[..3], [PacketType::HandshakeResponse; 3]);
        assert_eq!(tys[3..], [PacketType::CookieReply; 2]);
    }

    fn timer_actions(h: &Handler) -> Vec<&'static str> {
        h.poll_timers()
            .iter()
            .map(|a| match a {
                TimerAction::SendHandshake { .. } => "handshake",
                TimerAction::SendKeepalive { .. } => "keepalive",
                TimerAction::HandshakeFailed { .. } => "failed",
            })
            .collect()
    }

    fn rewind(h: &Handler, peer: &NoisePublicKey, by: Duration) {
        h.with_timers(peer, |t| {
            let back = |x: &mut Option<Instant>| {
                if let Some(v) = x {
                    *v = v.checked_sub(by).unwrap();
                }
            };
            back(&mut t.attempt_started);
            back(&mut t.last_initiation);
            back(&mut t.keepalive_due_since);
            back(&mut t.reply_due_since);
            back(&mut t.last_sent);
        });
    }

    #[test]
    fn close_cancels_retries_and_preserves_persistent_keepalive() {
        let (a, b) = pair();
        let peer = b.public_key();
        a.initiate_handshake(&peer).unwrap();
        let due = a.next_timer_deadline().unwrap();
        a.close().unwrap();
        assert_eq!(a.next_timer_deadline(), None);
        assert!(a.poll_timers_at(due).is_empty());
        assert!(a.is_authorized_peer(&peer));

        let every = Duration::from_secs(30);
        a.set_persistent_keepalive(&peer, Some(every));
        a.initiate_handshake(&peer).unwrap();
        let before = Instant::now();
        a.close().unwrap();
        let next = a.next_timer_deadline().unwrap();
        assert!(next >= before + every);
        assert!(next <= Instant::now() + every);
    }

    #[test]
    fn an_unanswered_initiation_is_sent_again() {
        let (a, b) = pair();
        a.initiate_handshake(&b.public_key()).unwrap();
        assert!(timer_actions(&a).is_empty());
        rewind(&a, &b.public_key(), Duration::from_secs(6));
        assert_eq!(timer_actions(&a), ["handshake"]);
        a.with_timers(&b.public_key(), |t| {
            t.attempts = crate::wg::timers::MAX_TIMER_HANDSHAKES + 1;
        });
        rewind(&a, &b.public_key(), Duration::from_secs(6));
        assert_eq!(timer_actions(&a), ["failed"]);
    }

    /// Past REKEY_AFTER_MESSAGES the next send starts a new handshake:
    /// before, the rekey signal was dropped and the tunnel ran into the
    /// hard limits.
    #[test]
    fn sending_past_the_rekey_limit_starts_a_handshake() {
        let (a, b) = pair();
        handshake(&a, &b);
        rewind(&a, &b.public_key(), Duration::from_secs(6));
        assert!(timer_actions(&a).is_empty());
        let kp = a.sessions.read().unwrap()[&b.public_key()]
            .keypair_current
            .clone()
            .unwrap();
        kp.send_counter.store(
            crate::wg::constants::REKEY_AFTER_MESSAGES,
            std::sync::atomic::Ordering::SeqCst,
        );
        a.encrypt(b"x", &b.public_key()).unwrap();
        assert_eq!(timer_actions(&a), ["handshake"]);
    }

    /// Data received and nothing sent back for KEEPALIVE_TIMEOUT: send a
    /// keepalive, so the sender knows the session is alive.
    #[test]
    fn received_data_is_answered_with_a_keepalive() {
        let (a, b) = pair();
        handshake(&a, &b);
        let pkt = a.encrypt(b"ping", &b.public_key()).unwrap();
        b.process_packet(&pkt, &loopback()).unwrap();
        assert!(timer_actions(&b).is_empty());
        rewind(&b, &a.public_key(), crate::wg::timers::KEEPALIVE_TIMEOUT);
        assert_eq!(timer_actions(&b), ["keepalive"]);
    }

    #[test]
    fn receipt_is_published_before_the_confirmation_timer_wakes() {
        let (a, b) = pair();
        handshake(&a, &b);
        let peer = a.public_key();
        let before = b.get_peer_info(&peer).unwrap().rx_packets;
        let handler = b.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let hook: Arc<TimersChangedFn> = Arc::new(move |due| {
            let (received, _) = handler.session_info(&peer).unwrap();
            assert_eq!(due, received + KEEPALIVE_TIMEOUT);
            assert_eq!(handler.get_peer_info(&peer).unwrap().rx_packets, before + 1);
            tx.send(due).unwrap();
        });
        b.watch_timers(&hook);
        let packet = a.encrypt(b"ping", &b.public_key()).unwrap();
        b.process_packet(&packet, &loopback()).unwrap();
        let due = rx.try_recv().unwrap();
        assert!(b.process_packet(&packet, &loopback()).is_err());
        assert_eq!(b.get_peer_info(&peer).unwrap().rx_packets, before + 1);
        assert_eq!(b.timers_deadline(), Some(due));
        assert!(rx.try_recv().is_err());
    }

    /// Whitepaper §6.1: at most one initiation per REKEY_TIMEOUT. The
    /// server polls the timers from its maintenance thread and inline from
    /// send; two polls that both saw a handshake due each sent one, and
    /// the second superseded the first.
    #[test]
    fn concurrent_timer_polls_send_one_initiation() {
        let (a, b) = pair();
        for _ in 0..5 {
            a.with_timers(&b.public_key(), |t| {
                *t = PeerTimers::default();
                t.want_handshake = true;
            });
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let sent: usize = (0..8)
                .map(|_| {
                    let (a, barrier) = (a.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        a.poll_timers()
                            .iter()
                            .filter(|x| matches!(x, TimerAction::SendHandshake { .. }))
                            .count()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| t.join().unwrap())
                .sum();
            assert_eq!(sent, 1);
        }
    }

    /// Both ends initiate at once and ours is lost. The peer's handshake,
    /// once its first packet confirms it, is a completed handshake for us
    /// too (the reference calls wg_timers_handshake_complete there): our
    /// own attempt must stop, not keep retrying and rotating keys.
    #[test]
    fn a_confirmed_responder_handshake_ends_our_attempt() {
        let (a, b) = pair();
        let addr = loopback();
        let _lost = a.initiate_handshake(&b.public_key()).unwrap();
        let init = b.initiate_handshake(&a.public_key()).unwrap();
        let resp = a.process_packet(&init, &addr).unwrap();
        let ka = b.process_packet(&resp.response, &addr).unwrap();
        a.process_packet(&ka.response, &addr).unwrap();
        assert!(a.has_session(&b.public_key()));
        rewind(&a, &b.public_key(), Duration::from_secs(6));
        assert!(timer_actions(&a).is_empty(), "still retrying");
    }

    /// A local index names one handshake or keypair: one drawn again must
    /// not replace another peer's entry, which would hand that peer's
    /// traffic to the wrong keypair and cut off the peer it belonged to.
    #[test]
    fn a_local_index_in_use_is_not_taken_over() {
        let (a, b) = pair();
        let (_, c) = pair();
        a.add_peer(c.public_key());
        handshake(&a, &b);
        let kp_idx = *a.keypairs.read().unwrap().keys().next().unwrap();
        a.initiate_handshake(&c.public_key()).unwrap();
        let hs_idx = *a.handshakes.lock().unwrap().by_index.keys().next().unwrap();

        // Allocation skips both tables (and zero).
        let mut draws = [0, kp_idx, hs_idx, 7].into_iter();
        let got = a.allocate_index_with(|| Ok(draws.next().unwrap())).unwrap();
        assert_eq!(got, 7);

        // And an index that is taken anyway, by a race, is refused.
        let hs = |idx| {
            let mut h = a.handshakes.lock().unwrap().by_index[&hs_idx].clone();
            h.remote_static = b.public_key();
            h.local_index = idx;
            h
        };
        assert!(a.insert_handshake(kp_idx, hs(kp_idx)).is_err());
        assert!(a.insert_handshake(hs_idx, hs(hs_idx)).is_err());
        assert_eq!(
            a.handshakes.lock().unwrap().by_index[&hs_idx].remote_static,
            c.public_key()
        );
        let old = a.keypairs.read().unwrap()[&kp_idx].clone();
        let kp = Arc::new(Keypair {
            send_key: [0; CHACHAPOLY_KEY_SIZE],
            receive_key: [0; CHACHAPOLY_KEY_SIZE],
            send_counter: AtomicU64::new(0),
            created: Instant::now(),
            local_index: kp_idx,
            remote_index: 1,
            peer_key: c.public_key(),
            is_initiator: true,
            replay_filter: SlidingWindow::new(),
        });
        assert!(a.install_initiator_keypair(c.public_key(), kp).is_err());
        assert!(Arc::ptr_eq(&a.keypairs.read().unwrap()[&kp_idx], &old));
        assert!(!a.sessions.read().unwrap().contains_key(&c.public_key()));
    }

    /// Members of a MultiHandler draw indexes no other member uses: the
    /// multiplexer routes by index to the first member owning it, so a
    /// shared one sent a member's traffic to another.
    #[test]
    fn a_local_index_is_unique_across_a_multihandler() {
        let (a, b) = pair();
        let c = Handler::new(Config::default()).unwrap();
        handshake(&a, &b);
        let kp_idx = *a.keypairs.read().unwrap().keys().next().unwrap();
        a.add_peer(c.public_key());
        a.initiate_handshake(&c.public_key()).unwrap();
        let hs_idx = *a.handshakes.lock().unwrap().by_index.keys().next().unwrap();
        let other = Handler::new(Config::default()).unwrap();
        let mh = crate::wg::MultiHandler::new(vec![a.clone(), other.clone()]).unwrap();

        let mut draws = [kp_idx, hs_idx, 7].into_iter();
        let got = other
            .allocate_index_with(|| Ok(draws.next().unwrap()))
            .unwrap();
        assert_eq!(got, 7);

        // Once out of the multiplexer, only its own tables count.
        mh.remove_handler(&other.public_key()).unwrap();
        let got = other.allocate_index_with(|| Ok(kp_idx)).unwrap();
        assert_eq!(got, kp_idx);
        // And a handler added later joins in.
        mh.add_handler(other.clone()).unwrap();
        let mut draws = [kp_idx, 9].into_iter();
        let got = other
            .allocate_index_with(|| Ok(draws.next().unwrap()))
            .unwrap();
        assert_eq!(got, 9);
    }

    /// Both ends initiate at once and both handshakes complete. Each side
    /// then sends with the keypair from its own initiation, which the other
    /// holds as the one it answered: that one must still decrypt.
    #[test]
    fn crossing_handshakes_leave_traffic_flowing_both_ways() {
        let (a, b) = pair();
        let addr = loopback();
        let init_a = a.initiate_handshake(&b.public_key()).unwrap();
        let init_b = b.initiate_handshake(&a.public_key()).unwrap();
        let resp_a = a.process_packet(&init_b, &addr).unwrap();
        let resp_b = b.process_packet(&init_a, &addr).unwrap();
        let ka_a = a.process_packet(&resp_b.response, &addr).unwrap();
        let ka_b = b.process_packet(&resp_a.response, &addr).unwrap();
        assert_eq!(
            b.process_packet(&ka_a.response, &addr).unwrap().ty,
            PacketType::Keepalive
        );
        assert_eq!(
            a.process_packet(&ka_b.response, &addr).unwrap().ty,
            PacketType::Keepalive
        );
        for _ in 0..3 {
            let pkt = a.encrypt(b"a to b", &b.public_key()).unwrap();
            assert_eq!(b.process_packet(&pkt, &addr).unwrap().data, b"a to b");
            let pkt = b.encrypt(b"b to a", &a.public_key()).unwrap();
            assert_eq!(a.process_packet(&pkt, &addr).unwrap().data, b"b to a");
        }
    }

    /// A response to an initiation made before the peer was removed must not
    /// bring it back: it would install a session for a revoked key, and a
    /// server would report the peer connected again.
    #[test]
    fn a_removed_peer_cannot_return_through_a_late_response() {
        let (a, b) = pair();
        let addr = loopback();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        a.remove_peer(&b.public_key());
        let resp = b.process_packet(&init, &addr).unwrap();
        assert!(a.process_packet(&resp.response, &addr).is_err());
        assert!(!a.has_session(&b.public_key()));
        assert!(a.sessions.read().unwrap().is_empty());
        assert!(a.keypairs.read().unwrap().is_empty());

        // Nor once it is authorized again: that handshake belonged to the
        // authorization that was revoked.
        let (a, b) = pair();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        a.remove_peer(&b.public_key());
        a.add_peer(b.public_key());
        let resp = b.process_packet(&init, &addr).unwrap();
        assert!(a.process_packet(&resp.response, &addr).is_err());
        assert!(!a.has_session(&b.public_key()));
    }

    /// Past its expiry a peer's session is unusable at once, both ways, not
    /// only once maintenance gets round to it.
    #[test]
    fn an_expired_peer_can_neither_send_nor_receive() {
        let (a, b) = pair();
        let addr = loopback();
        handshake(&a, &b);
        let from_b = b.encrypt(b"late", &a.public_key()).unwrap();
        a.set_peer_expiry(&b.public_key(), Instant::now() - Duration::from_secs(1));
        assert!(!a.has_session(&b.public_key()));
        assert!(a.encrypt(b"x", &b.public_key()).is_err());
        assert!(a.process_packet(&from_b, &addr).is_err());
    }

    /// The unknown-peer callback may replace itself: it must not run under
    /// the lock that set_on_unknown_peer takes.
    #[test]
    fn unknown_peer_callback_may_replace_itself() {
        use std::sync::Weak;
        let slot: Arc<Mutex<Option<Weak<Handler>>>> = Arc::new(Mutex::new(None));
        let s = slot.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Mutex::new(tx);
        let cb: UnknownPeerFn = Arc::new(move |_, _, _| {
            let h = s.lock().unwrap().as_ref().and_then(Weak::upgrade);
            if let Some(h) = h {
                h.set_on_unknown_peer(Arc::new(|_, _, _| {}));
            }
            let _ = tx.lock().unwrap().send(());
        });
        let b = Handler::new(Config::default().on_unknown_peer(cb)).unwrap();
        *slot.lock().unwrap() = Some(Arc::downgrade(&b));
        let a = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let b2 = b.clone();
        std::thread::spawn(move || {
            let _ = b2.process_packet(&init, &loopback());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("deadlocked in the unknown-peer callback");
    }

    /// "Add (or refresh)": adding an expired peer again authorizes it
    /// again, whichever way it is added. Before, both left the expiry in
    /// place and the peer could never come back short of remove_peer.
    #[test]
    fn re_adding_an_expired_peer_authorizes_it_again() {
        let a = Handler::new(Config::default()).unwrap();
        let k = NoisePublicKey([7; 32]);
        let past = Instant::now() - Duration::from_secs(1);
        a.add_peer(k);
        a.set_peer_expiry(&k, past);
        a.add_peer(k);
        assert!(a.is_authorized_peer(&k));
        a.set_peer_expiry(&k, past);
        a.add_peer_with_psk(k, NoisePresharedKey([1; 32]));
        assert!(a.is_authorized_peer(&k));
        // add_peer keeps the preshared key it already had.
        a.add_peer(k);
        assert!(a.get_peer_info(&k).unwrap().has_psk);
    }

    /// An expired peer's initiation, accepted from the unknown-peer callback
    /// as documented, completes the handshake. Before, the peer stayed
    /// unauthorized, the re-fed initiation invoked the callback again, and
    /// the two recursed until the stack overflowed.
    #[test]
    fn accepting_an_expired_peer_from_the_callback_completes() {
        use std::sync::Weak;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let slot: Arc<Mutex<Option<Weak<Handler>>>> = Arc::default();
        let (c, s) = (calls.clone(), slot.clone());
        let resp: Arc<Mutex<Option<Result<Vec<u8>>>>> = Arc::default();
        let r = resp.clone();
        let b = Handler::new(Config::default().on_unknown_peer(Arc::new(
            move |k, addr, pkt: &[u8]| {
                // Bail out well before the stack would overflow.
                if c.fetch_add(1, Ordering::SeqCst) > 20 {
                    return;
                }
                let h = s.lock().unwrap().as_ref().and_then(Weak::upgrade);
                if let Some(h) = h {
                    let got = h.accept_unknown_peer(k, pkt, &addr);
                    r.lock().unwrap().get_or_insert(got);
                }
            },
        )))
        .unwrap();
        *slot.lock().unwrap() = Some(Arc::downgrade(&b));
        let a = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());
        b.set_peer_expiry(&a.public_key(), Instant::now() - Duration::from_secs(1));

        let init = a.initiate_handshake(&b.public_key()).unwrap();
        assert!(b.process_packet(&init, &loopback()).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let resp = resp.lock().unwrap().take().unwrap().unwrap();
        assert_eq!(
            a.process_packet(&resp, &loopback()).unwrap().ty,
            PacketType::HandshakeResponse
        );
    }

    /// A callback that re-feeds the initiation without authorizing the peer
    /// is not invoked again from inside itself.
    #[test]
    fn the_unknown_peer_callback_does_not_recurse() {
        use std::sync::Weak;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let slot: Arc<Mutex<Option<Weak<Handler>>>> = Arc::default();
        let (c, s) = (calls.clone(), slot.clone());
        let b = Handler::new(Config::default().on_unknown_peer(Arc::new(
            move |_, addr, pkt: &[u8]| {
                if c.fetch_add(1, Ordering::SeqCst) > 20 {
                    return;
                }
                let h = s.lock().unwrap().as_ref().and_then(Weak::upgrade);
                if let Some(h) = h {
                    assert!(h.process_packet(pkt, &addr).is_err());
                }
            },
        )))
        .unwrap();
        *slot.lock().unwrap() = Some(Arc::downgrade(&b));
        let a = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        for _ in 0..2 {
            let init = a.initiate_handshake(&b.public_key()).unwrap();
            assert!(b.process_packet(&init, &loopback()).is_err());
        }
        // Once per packet: the guard is released between them.
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Tally what the timers of `h` do over `secs` seconds from `t0`,
    /// polled every 100 ms: (initiations, failures, and when each
    /// initiation went out).
    fn run_timers(h: &Handler, t0: Instant, secs: u64) -> (usize, usize, Vec<Duration>) {
        let (mut inits, mut failed, mut at) = (0, 0, Vec::new());
        for i in 0..secs * 10 {
            let off = Duration::from_millis(100 * i);
            for act in h.poll_timers_at(t0 + off) {
                match act {
                    TimerAction::SendHandshake { .. } => {
                        inits += 1;
                        at.push(off);
                    }
                    TimerAction::HandshakeFailed { .. } => failed += 1,
                    TimerAction::SendKeepalive { .. } => {}
                }
            }
        }
        (inits, failed, at)
    }

    /// A keepalive that comes due with no session starts one handshake
    /// attempt, which gives up like any other. It stayed pending, so every
    /// abandoned attempt was followed at once by the next: an offline peer
    /// drew some 690 initiations an hour, for ever.
    #[test]
    fn a_keepalive_due_without_a_session_is_one_attempt() {
        let (a, b) = pair();
        let t0 = Instant::now();
        a.with_timers(&b.public_key(), |t| t.keepalive_due_since = Some(t0));
        let (inits, failed, _) = run_timers(&a, t0, 3600);
        assert_eq!(inits, crate::wg::timers::MAX_TIMER_HANDSHAKES as usize + 2);
        assert_eq!(failed, 1);
    }

    /// Nor does a keepalive due for a peer whose authorization lapsed ask
    /// for a handshake, which could never be built: that reported
    /// HandshakeFailed on every poll.
    #[test]
    fn a_keepalive_due_for_an_expired_peer_asks_for_nothing() {
        let (a, b) = pair();
        let t0 = Instant::now();
        a.with_timers(&b.public_key(), |t| t.keepalive_due_since = Some(t0));
        a.set_peer_expiry(&b.public_key(), t0 - Duration::from_secs(1));
        assert_eq!(run_timers(&a, t0, 600), (0, 0, Vec::new()));
    }

    /// Persistent keepalive keeps trying an unreachable peer, as the
    /// reference does, but each new attempt waits an interval after the
    /// last initiation rather than following the one given up at once.
    #[test]
    fn persistent_keepalive_retries_an_unreachable_peer_an_interval_apart() {
        let (a, b) = pair();
        let every = Duration::from_secs(25);
        a.set_persistent_keepalive(&b.public_key(), Some(every));
        let (inits, failed, at) = run_timers(&a, Instant::now(), 600);
        assert!(failed >= 2, "gave up {failed} times");
        assert!(inits > 20, "stopped after {inits} initiations");
        assert!(
            at.windows(2)
                .all(|w| w[1] - w[0] >= crate::wg::timers::REKEY_TIMEOUT),
            "{at:?}"
        );
        // Each give-up is followed by one wait of at least the interval --
        // except one so close to the end of the run that the next attempt
        // falls outside it.
        let gaps = at.windows(2).filter(|w| w[1] - w[0] >= every).count();
        let tail = Duration::from_secs(600) - *at.last().unwrap();
        let last_gap_in_run = tail >= every + crate::wg::timers::REKEY_TIMEOUT * 2;
        assert!(
            gaps == failed || (gaps + 1 == failed && !last_gap_in_run),
            "{gaps} long gaps for {failed} give-ups: {at:?}"
        );
    }

    /// Drive the timers of `h` for `secs` seconds from `t0` the way a
    /// driver sleeping until `timers_deadline` does, and check at each
    /// deadline that nothing would have acted a moment sooner. Returns
    /// when each action came, by kind.
    fn drive_by_deadline(h: &Handler, t0: Instant, secs: u64) -> Vec<(Duration, &'static str)> {
        let end = t0 + Duration::from_secs(secs);
        let (mut now, mut out, mut idle) = (t0, Vec::new(), 0);
        while let Some(d) = h.timers_deadline() {
            let d = d.max(now);
            if d > end {
                break;
            }
            // Not late: a poll just before the deadline does nothing, and
            // leaves it where it was.
            if let Some(early) = d.checked_sub(Duration::from_millis(1))
                && early >= now
            {
                assert!(h.poll_timers_at(early).is_empty(), "late at {:?}", d - t0);
                assert_eq!(h.timers_deadline(), Some(d));
            }
            let acts = h.poll_timers_at(d);
            // Nor spinning: a poll at the deadline acts, or at worst only
            // changes state, once.
            idle = if acts.is_empty() { idle + 1 } else { 0 };
            assert!(idle <= 1, "nothing happened at {:?}, twice", d - t0);
            for a in acts {
                out.push((
                    d - t0,
                    match a {
                        TimerAction::SendHandshake { .. } => "handshake",
                        TimerAction::SendKeepalive { .. } => "keepalive",
                        TimerAction::HandshakeFailed { .. } => "failed",
                    },
                ));
            }
            now = d;
        }
        out
    }

    /// With no peer, or peers but nothing under way, there is no deadline.
    #[test]
    fn no_timer_is_pending_until_something_starts_one() {
        let h = Handler::new(Config::default()).unwrap();
        assert_eq!(h.next_timer_deadline(), None);
        let (a, b) = pair();
        assert_eq!(a.next_timer_deadline(), None);
        assert_eq!(b.next_timer_deadline(), None);
        // A persistent keepalive set to zero is off, as in wg(8).
        a.set_persistent_keepalive(&b.public_key(), Some(Duration::ZERO));
        assert_eq!(a.next_timer_deadline(), None);
    }

    #[test]
    fn equal_deadlines_move_and_cancel_independently() {
        use crate::wg::timers::KEEPALIVE_TIMEOUT;
        let h = Handler::new(Config::default()).unwrap();
        let a = NoisePublicKey([1; 32]);
        let b = NoisePublicKey([2; 32]);
        let now = Instant::now();
        for peer in [a, b] {
            h.add_peer(peer);
            h.with_timers(&peer, |t| t.packet_received(now, true));
        }
        let due = now + KEEPALIVE_TIMEOUT;
        assert_eq!(h.timers_deadline(), Some(due));
        for i in 1..=100 {
            h.with_timers(&a, |t| {
                t.keepalive_due_since = Some(now + Duration::from_secs(i));
            });
            assert_eq!(h.timers.lock().unwrap().len(), 2);
            assert_eq!(h.timers_deadline(), Some(due));
        }
        h.with_timers(&b, |t| t.packet_sent(now, false));
        assert_eq!(h.timers_deadline(), Some(due + Duration::from_secs(100)));
        h.remove_peer(&a);
        h.add_peer(a);
        assert_eq!(h.timers_deadline(), None);
        assert!(h.poll_timers_at(due + Duration::from_secs(101)).is_empty());
        assert_eq!(h.timers_deadline(), None);
    }

    #[test]
    fn renewal_rearms_persistent_keepalive_outside_the_peer_lock() {
        let (a, b) = pair();
        let peer = b.public_key();
        let past = Instant::now() - Duration::from_secs(1);
        a.set_peer_expiry(&peer, past);
        a.set_persistent_keepalive(&peer, Some(Duration::from_secs(25)));
        assert_eq!(a.timers_deadline(), None);
        let handler = a.clone();
        let fired = Arc::new(AtomicBool::new(false));
        let flag = fired.clone();
        let hook: Arc<TimersChangedFn> = Arc::new(move |due| {
            assert_eq!(handler.timers_deadline(), Some(due));
            assert!(handler.is_authorized_peer(&peer));
            handler.set_persistent_keepalive(&peer, None);
            flag.store(true, Ordering::Release);
        });
        a.watch_timers(&hook);
        a.add_peer(peer);
        assert!(fired.load(Ordering::Acquire));
        assert_eq!(a.timers_deadline(), None);
    }

    /// After a handshake with persistent keepalive on, the next deadline
    /// is an interval after the last packet sent, and a poll there sends
    /// the keepalive.
    #[test]
    fn the_deadline_is_the_next_persistent_keepalive() {
        let (a, b) = pair();
        let peer = b.public_key();
        handshake(&a, &b);
        let every = Duration::from_secs(25);
        a.set_persistent_keepalive(&peer, Some(every));
        let last_sent = a.with_timers(&peer, |t| t.last_sent).flatten().unwrap();
        let d = a.next_timer_deadline().unwrap();
        assert_eq!(d, last_sent + every);
        assert!(a.poll_timers_at(d - Duration::from_millis(1)).is_empty());
        assert!(matches!(
            a.poll_timers_at(d)[..],
            [TimerAction::SendKeepalive { .. }]
        ));
        // Which moves it on by an interval from that send.
        let last_sent = a.with_timers(&peer, |t| t.last_sent).flatten().unwrap();
        assert_eq!(a.next_timer_deadline(), Some(last_sent + every));
    }

    /// With no timer running, a session still has a deadline: its
    /// keypair's expiry, when maintenance drops it.
    #[test]
    fn the_deadline_covers_key_expiry() {
        let (a, b) = pair();
        let before = Instant::now();
        handshake(&a, &b);
        let after = Instant::now();
        assert_eq!(a.timers_deadline(), None);
        let d = a.next_timer_deadline().unwrap();
        assert!(
            d > before + REJECT_AFTER_TIME
                && d <= after + REJECT_AFTER_TIME + Duration::from_nanos(1),
            "{d:?}"
        );
        // Data sent and not answered starts the timer that rekeys for it.
        let t = Instant::now();
        a.encrypt(b"ping", &b.public_key()).unwrap();
        let d = a.next_timer_deadline().unwrap();
        let rekey = crate::wg::timers::KEEPALIVE_TIMEOUT + crate::wg::timers::REKEY_TIMEOUT;
        assert!(d >= t + rekey && d <= Instant::now() + rekey, "{d:?}");
        // And the peer's for confirming it with a keepalive.
        let ct = a.encrypt(b"pong", &b.public_key()).unwrap();
        let t = Instant::now();
        b.process_packet(&ct, &loopback()).unwrap();
        let d = b.next_timer_deadline().unwrap();
        let confirm = crate::wg::timers::KEEPALIVE_TIMEOUT;
        assert!(d >= t + confirm && d <= Instant::now() + confirm, "{d:?}");
    }

    #[test]
    fn a_replaced_handshake_has_only_one_expiry() {
        let (a, b) = pair();
        let peer = b.public_key();
        for _ in 0..3 {
            a.initiate_handshake(&peer).unwrap();
        }
        let (created, idx) = {
            let pending = a.handshakes.lock().unwrap();
            assert_eq!(pending.by_index.len(), 1);
            assert_eq!(pending.by_peer.len(), 1);
            assert_eq!(pending.created.len(), 1);
            *pending.created.first().unwrap()
        };
        let last = created + REJECT_AFTER_TIME;
        let due = last + Duration::from_nanos(1);
        assert_eq!(a.maintenance_deadline(), Some(due));
        a.cleanup_handshakes(last);
        assert!(a.has_handshake_index(idx));
        a.cleanup_handshakes(due);
        assert!(!a.has_handshake_index(idx));
        assert!(!a.handshakes.lock().unwrap().by_peer.contains_key(&peer));
        assert_eq!(a.maintenance_deadline(), None);
    }

    #[test]
    fn promotion_and_cleanup_advance_the_oldest_session_key() {
        let (a, b) = pair();
        let peer = b.public_key();
        let base = Instant::now();
        let tick = Duration::from_nanos(1);
        for i in 1..=3 {
            let kp = Arc::new(Keypair {
                send_key: [0; CHACHAPOLY_KEY_SIZE],
                receive_key: [0; CHACHAPOLY_KEY_SIZE],
                send_counter: AtomicU64::new(0),
                created: base + Duration::from_secs(i),
                local_index: i as u32,
                remote_index: 1,
                peer_key: peer,
                is_initiator: false,
                replay_filter: SlidingWindow::new(),
            });
            a.install_responder_keypair(peer, kp.clone()).unwrap();
            a.received_with_keypair(&kp, 32, false);
        }
        assert!(!a.has_keypair_index(1));
        let last = base + Duration::from_secs(2) + REJECT_AFTER_TIME;
        assert_eq!(a.maintenance_deadline(), Some(last + tick));
        a.cleanup_sessions(last);
        assert!(a.has_keypair_index(2));
        a.cleanup_sessions(last + tick);
        assert!(!a.has_keypair_index(2));
        let due = last + Duration::from_secs(1) + tick;
        assert_eq!(a.maintenance_deadline(), Some(due));
        assert!(a.has_keypair_index(3));
        // Data just before expiry keeps the empty session until it goes
        // idle, without postponing removal of its last key.
        a.sessions
            .write()
            .unwrap()
            .get_mut(&peer)
            .unwrap()
            .last_sent = last;
        a.cleanup_sessions(due);
        assert!(!a.has_keypair_index(3));
        let idle = last + REJECT_AFTER_TIME + tick;
        assert_eq!(a.maintenance_deadline(), Some(idle));
        a.cleanup_sessions(idle);
        assert!(a.session_info(&peer).is_none());
        assert_eq!(a.maintenance_deadline(), None);
    }

    #[test]
    fn only_an_expiring_unknown_peer_has_a_pruning_deadline() {
        let h = Handler::new(Config::default()).unwrap();
        let key = NoisePublicKey([1; 32]);
        let at = Instant::now();
        h.add_unknown_peer(key).unwrap();
        h.set_peer_expiry(&key, at);
        let due = at + EXPIRED_PEER_GRACE + Duration::from_nanos(1);
        assert_eq!(h.next_timer_deadline(), Some(due));
        h.set_peer_expiry(&key, at + Duration::from_secs(1));
        h.prune_expired_peers(due);
        assert!(h.has_peer(&key));
        assert_eq!(h.next_timer_deadline(), Some(due + Duration::from_secs(1)));
        h.add_peer_with_psk(key, NoisePresharedKey::zero());
        h.set_peer_expiry(&key, at);
        h.prune_expired_peers(due + Duration::from_secs(2));
        assert!(h.has_peer(&key));
        assert_eq!(h.next_timer_deadline(), None);
    }

    /// Sent data that draws no reply asks for a handshake exactly
    /// KEEPALIVE_TIMEOUT + REKEY_TIMEOUT later; one never answered is
    /// retried, then abandoned, each at its deadline.
    #[test]
    fn driving_by_the_deadline_misses_no_timer() {
        let (a, b) = pair();
        let t0 = Instant::now();
        a.with_timers(&b.public_key(), |t| t.packet_sent(t0, true));
        let acts = drive_by_deadline(&a, t0, 3600);
        let rekey = crate::wg::timers::KEEPALIVE_TIMEOUT + crate::wg::timers::REKEY_TIMEOUT;
        assert_eq!(acts[0], (rekey, "handshake"));
        let inits = acts.iter().filter(|a| a.1 == "handshake").count();
        assert_eq!(inits, crate::wg::timers::MAX_TIMER_HANDSHAKES as usize + 2);
        assert_eq!(acts.last().unwrap().1, "failed");
        assert_eq!(acts.iter().filter(|a| a.1 == "failed").count(), 1);

        // A keepalive due with no session: one attempt, as when polled.
        let (a, b) = pair();
        a.with_timers(&b.public_key(), |t| t.keepalive_due_since = Some(t0));
        let acts = drive_by_deadline(&a, t0, 3600);
        assert_eq!(acts[0], (crate::wg::timers::KEEPALIVE_TIMEOUT, "handshake"));
        assert_eq!(acts.iter().filter(|a| a.1 == "failed").count(), 1);

        // Persistent keepalive to a peer that never answers keeps trying,
        // an interval after each attempt gives up, without spinning while
        // the keepalive stays due with no session to send it on.
        let (a, b) = pair();
        let every = Duration::from_secs(25);
        a.set_persistent_keepalive(&b.public_key(), Some(every));
        let acts = drive_by_deadline(&a, t0, 1200);
        let failed = acts.iter().filter(|a| a.1 == "failed").count();
        assert!(failed >= 2, "gave up {failed} times");
        let inits: Vec<Duration> = acts
            .iter()
            .filter(|a| a.1 == "handshake")
            .map(|a| a.0)
            .collect();
        assert!(
            inits
                .windows(2)
                .all(|w| w[1] - w[0] >= crate::wg::timers::REKEY_TIMEOUT),
            "{inits:?}"
        );
        assert!(inits.windows(2).filter(|w| w[1] - w[0] >= every).count() >= failed - 1);

        // A peer whose authorization lapsed draws nothing at all.
        let (a, b) = pair();
        a.set_persistent_keepalive(&b.public_key(), Some(every));
        a.with_timers(&b.public_key(), |t| t.keepalive_due_since = Some(t0));
        a.set_peer_expiry(&b.public_key(), t0 - Duration::from_secs(1));
        assert_eq!(drive_by_deadline(&a, t0, 600), []);
    }

    #[test]
    fn sending_with_no_session_asks_for_a_handshake() {
        let (a, b) = pair();
        assert!(a.encrypt(b"x", &b.public_key()).is_err());
        assert_eq!(timer_actions(&a), ["handshake"]);
    }

    /// Accepting unknown peers stops at the configured limit: an
    /// on_unknown_peer that takes every key let anyone grow the peer table
    /// without end, one fresh key per initiation.
    #[test]
    fn accepting_unknown_peers_stops_at_the_limit() {
        let b = Handler::new(Config::default().unknown_peer_limit(3)).unwrap();
        b.add_peer(NoisePublicKey([1; 32]));
        let accept = |a: &Handler| {
            a.add_peer(b.public_key());
            let init = a.initiate_handshake(&b.public_key()).unwrap();
            b.accept_unknown_peer(a.public_key(), &init, &loopback())
        };
        let (a1, a2, a3) = (pair().0, pair().0, pair().0);
        assert!(accept(&a1).is_ok());
        assert!(accept(&a2).is_ok());
        assert!(accept(&a3).is_err(), "grew past the limit");
        assert_eq!(b.peers().len(), 3);
        // A peer already there is still refreshed: an expired one can be
        // accepted again.
        b.set_peer_expiry(&a1.public_key(), Instant::now() - Duration::from_secs(1));
        pace();
        assert!(accept(&a1).is_ok());
        // Explicit authorization is the caller's call and is not limited.
        b.add_peer(a3.public_key());
        assert_eq!(b.peers().len(), 4);
    }

    #[test]
    fn unknown_peer_rejected() {
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        // Note: B does NOT add A as authorized.

        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let addr = loopback();
        let err = b.process_packet(&init, &addr).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn transport_counter_advances_and_replays_blocked() {
        let a = Handler::new(Config::default()).unwrap();
        let b = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        b.add_peer(a.public_key());

        // Drive handshake.
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let addr = loopback();
        let resp = b.process_packet(&init, &addr).unwrap();
        let _ = a.process_packet(&resp.response, &addr).unwrap();

        // Two distinct payloads should produce two distinct ciphertexts
        // (counters differ).
        let c1 = a.encrypt(b"one", &b.public_key()).unwrap();
        let c2 = a.encrypt(b"two", &b.public_key()).unwrap();
        assert_ne!(c1, c2);
        assert_eq!(crate::wg::transport::encrypted_size(3), c1.len());

        // Receive c1, then a replay of c1 should be rejected.
        let r1 = b.process_packet(&c1, &addr).unwrap();
        assert_eq!(r1.data, b"one");
        let err = b.process_packet(&c1, &addr).unwrap_err();
        assert!(err.to_string().contains("replay"), "got: {}", err);
    }

    /// Anything the handler holds for `peer`: its session, keypairs, or a
    /// handshake of ours waiting for its answer.
    fn holds_state_for(h: &Handler, peer: &NoisePublicKey) -> bool {
        h.sessions.read().unwrap().contains_key(peer)
            || h.keypairs
                .read()
                .unwrap()
                .values()
                .any(|kp| kp.peer_key == *peer)
            || h.handshakes
                .lock()
                .unwrap()
                .by_index
                .values()
                .any(|hs| hs.remote_static == *peer)
    }

    /// A peer with a session, and a handshake of `b`'s waiting for its
    /// answer, authorized on `b` through the unknown-peer path.
    fn accepted_unknown(b: &Handler) -> Arc<Handler> {
        let a = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let resp = b
            .accept_unknown_peer(a.public_key(), &init, &loopback())
            .unwrap();
        let ka = a.process_packet(&resp, &loopback()).unwrap();
        b.process_packet(&ka.response, &loopback()).unwrap();
        b.initiate_handshake(&a.public_key()).unwrap();
        assert!(holds_state_for(b, &a.public_key()));
        a
    }

    /// A table full of peers whose authorization has lapsed must not lock
    /// newcomers out for good: an expired peer makes room, and goes with
    /// all its state, as remove_peer would take it. Only a table full of
    /// peers still authorized refuses.
    #[test]
    fn an_expired_peer_makes_room_for_an_unknown_one() {
        let b = Handler::new(Config::default().unknown_peer_limit(2)).unwrap();
        let (a1, a2) = (accepted_unknown(&b), accepted_unknown(&b));
        b.set_peer_expiry(&a1.public_key(), Instant::now() - Duration::from_secs(1));
        let a3 = accepted_unknown(&b);
        let mut peers = b.peers();
        peers.sort_by_key(|k| k.0);
        let mut want = vec![a2.public_key(), a3.public_key()];
        want.sort_by_key(|k| k.0);
        assert_eq!(peers, want);
        assert!(!holds_state_for(&b, &a1.public_key()));
        assert!(holds_state_for(&b, &a2.public_key()));

        let a4 = Handler::new(Config::default()).unwrap();
        a4.add_peer(b.public_key());
        let init = a4.initiate_handshake(&b.public_key()).unwrap();
        assert!(
            b.accept_unknown_peer(a4.public_key(), &init, &loopback())
                .is_err(),
            "no peer has expired: the table is full"
        );
    }

    /// maintenance() drops peers expired past a grace period, with all
    /// their state; one only just expired, or never, stays.
    #[test]
    fn maintenance_drops_peers_long_expired() {
        let b = Handler::new(Config::default()).unwrap();
        let (old, recent, never) = (
            accepted_unknown(&b),
            accepted_unknown(&b),
            accepted_unknown(&b),
        );
        let now = Instant::now();
        b.set_peer_expiry(
            &old.public_key(),
            now - EXPIRED_PEER_GRACE - Duration::from_secs(1),
        );
        b.set_peer_expiry(&recent.public_key(), now - Duration::from_secs(1));
        b.maintenance();
        assert!(b.get_peer_info(&old.public_key()).is_none());
        assert!(!holds_state_for(&b, &old.public_key()));
        assert!(b.get_peer_info(&recent.public_key()).is_some());
        assert!(b.get_peer_info(&never.public_key()).is_some());
        assert!(holds_state_for(&b, &never.public_key()));
    }

    /// A recorded initiation replayed after its peer was removed and added
    /// again is refused, however the peer went and came back. Before, the
    /// new entry started with no timestamp, the replay was consumed, and
    /// the server moved the peer's endpoint to wherever it came from until
    /// the peer next authenticated.
    #[test]
    fn a_removed_peers_initiation_cannot_be_replayed_after_re_adding_it() {
        let (a, b) = pair();
        let (good, evil) = (loopback(), "6.6.6.6:6".parse().unwrap());
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        b.process_packet(&init, &good).unwrap();
        b.remove_peer(&a.public_key());
        pace();
        b.add_peer(a.public_key());
        assert!(b.process_packet(&init, &evil).is_err(), "via add_peer");

        b.remove_peer(&a.public_key());
        let err = b.accept_unknown_peer(a.public_key(), &init, &evil);
        assert!(err.is_err(), "via accept_unknown_peer");
        // Pruned, then taken again.
        let long_ago = Instant::now() - EXPIRED_PEER_GRACE - Duration::from_secs(1);
        b.set_peer_expiry(&a.public_key(), long_ago);
        b.maintenance();
        assert!(!b.has_peer(&a.public_key()));
        let err = b.accept_unknown_peer(a.public_key(), &init, &evil);
        assert!(err.is_err(), "after pruning");

        // The peer's own next initiation still goes through.
        let fresh = a.initiate_handshake(&b.public_key()).unwrap();
        assert!(b.accept_unknown_peer(a.public_key(), &fresh, &good).is_ok());
    }

    /// A keypair for `peer`, indexed nowhere yet, without a handshake.
    fn stub_keypair(h: &Handler, peer: NoisePublicKey) -> Arc<Keypair> {
        Arc::new(Keypair {
            send_key: [1; CHACHAPOLY_KEY_SIZE],
            receive_key: [2; CHACHAPOLY_KEY_SIZE],
            send_counter: AtomicU64::new(0),
            created: Instant::now(),
            local_index: h.allocate_index().unwrap(),
            remote_index: 1,
            peer_key: peer,
            is_initiator: true,
            replay_filter: SlidingWindow::new(),
        })
    }

    /// Unknown peers accepted up to the limit, each with a session, must
    /// not keep a peer that already has one from rekeying. Before, one
    /// table-wide cap of 10000 keypairs was shared by every peer: filled,
    /// every rekey failed ("keypair table full") and each session died at
    /// REJECT_AFTER_TIME.
    #[test]
    fn unknown_peers_cannot_block_a_rekey() {
        let b = Handler::new(Config::default()).unwrap();
        let l = Handler::new(Config::default()).unwrap();
        l.add_peer(b.public_key());
        b.add_peer(l.public_key());
        handshake(&l, &b);
        for i in 0u32.. {
            let mut k = [0x55; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            let k = NoisePublicKey(k);
            if b.add_unknown_peer(k).is_err() {
                break;
            }
            b.install_responder_keypair(k, stub_keypair(&b, k)).unwrap();
        }
        handshake(&l, &b);
        handshake(&b, &l);
        let pkt = l.encrypt(b"after", &b.public_key()).unwrap();
        assert_eq!(b.process_packet(&pkt, &loopback()).unwrap().data, b"after");
    }

    /// Nor may ordinary peers at steady state, each holding its current,
    /// previous and next keypairs: 3334 of them were enough before.
    #[test]
    fn peers_at_steady_state_can_all_rekey() {
        let b = Handler::new(Config::default()).unwrap();
        let keys: Vec<NoisePublicKey> = (0u32..4000)
            .map(|i| {
                let mut k = [0x66; 32];
                k[..4].copy_from_slice(&i.to_le_bytes());
                NoisePublicKey(k)
            })
            .collect();
        for &k in &keys {
            b.add_peer(k);
            for _ in 0..2 {
                b.install_initiator_keypair(k, stub_keypair(&b, k)).unwrap();
            }
            b.install_responder_keypair(k, stub_keypair(&b, k)).unwrap();
        }
        for &k in &keys {
            b.install_responder_keypair(k, stub_keypair(&b, k)).unwrap();
            b.install_initiator_keypair(k, stub_keypair(&b, k)).unwrap();
        }
        assert!(b.keypairs.read().unwrap().len() <= 3 * keys.len());
    }

    /// Only peers taken from on_unknown_peer are dropped by the handler
    /// itself. One the operator added keeps its place, and its preshared
    /// key, however long it has been expired: pruned and then renewed with
    /// add_peer, as Adapter::add_peer documents, it came back without its
    /// PSK, and evicted for a newcomer it lost it the same way.
    #[test]
    fn operator_added_peers_are_never_pruned_or_evicted() {
        let b = Handler::new(Config::default().unknown_peer_limit(1)).unwrap();
        let k = x25519_public(&NoisePrivateKey([7; 32]));
        b.add_peer_with_psk(k, NoisePresharedKey([9; 32]));
        let long_ago = Instant::now() - EXPIRED_PEER_GRACE - Duration::from_secs(1);
        b.set_peer_expiry(&k, long_ago);
        b.maintenance();
        assert!(b.has_peer(&k), "pruned");
        assert!(b.add_unknown_peer(NoisePublicKey([3; 32])).is_err());
        assert!(b.has_peer(&k), "evicted");
        b.add_peer(k);
        assert!(b.get_peer_info(&k).unwrap().has_psk, "PSK silently dropped");
        assert!(b.is_authorized_peer(&k));

        // A plain operator peer is kept the same way, and so is one taken
        // as unknown that the operator has added since.
        let b = Handler::new(Config::default().unknown_peer_limit(2)).unwrap();
        let (op, taken) = (NoisePublicKey([4; 32]), NoisePublicKey([5; 32]));
        b.add_peer(op);
        b.add_unknown_peer(taken).unwrap();
        b.add_peer(taken);
        b.set_peer_expiry(&op, long_ago);
        b.set_peer_expiry(&taken, long_ago);
        b.maintenance();
        assert!(b.has_peer(&op) && b.has_peer(&taken));
    }

    /// An unknown peer's initiation is charged to its source's under-load
    /// allowance when it arrives. Accepting the peer later -- the callback
    /// kept the packet and a decision came afterwards -- re-runs it, which
    /// must not charge the source a second time: with its allowance spent
    /// meanwhile, the peer the caller accepted was refused.
    #[test]
    fn accepting_an_unknown_peer_charges_its_source_once() {
        let stash: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
        let st = stash.clone();
        let b = Handler::new(
            Config::default()
                .load_threshold(0)
                .on_unknown_peer(Arc::new(move |_, _, pkt: &[u8]| {
                    *st.lock().unwrap() = Some(pkt.to_vec());
                })),
        )
        .unwrap();
        let a = Handler::new(Config::default()).unwrap();
        a.add_peer(b.public_key());
        let here = loopback();
        // Under load: a cookie first, for the initiation to pass MAC2.
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        let reply = b.process_packet(&init, &here).unwrap();
        assert_eq!(reply.ty, PacketType::CookieReply);
        a.process_packet(&reply.response, &here).unwrap();
        let init = a.initiate_handshake(&b.public_key()).unwrap();
        assert!(b.process_packet(&init, &here).is_err(), "unknown peer");
        let pkt = stash.lock().unwrap().take().expect("callback not invoked");
        // The source spends the rest of its allowance.
        while b.ratelimit_allow(here.ip()) {}
        let resp = b
            .accept_unknown_peer(a.public_key(), &pkt, &here)
            .expect("the accepted initiation was charged again");
        assert_eq!(
            a.process_packet(&resp, &here).unwrap().ty,
            PacketType::HandshakeResponse
        );
    }

    #[test]
    fn peer_lookup_smoke() {
        let h = Handler::new(Config::default()).unwrap();
        let k1 = NoisePublicKey([1u8; 32]);
        let k2 = NoisePublicKey([2u8; 32]);
        assert!(!h.is_authorized_peer(&k1));
        h.add_peer(k1);
        assert!(h.is_authorized_peer(&k1));
        assert!(!h.is_authorized_peer(&k2));
        let list = h.peers();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0], k1);

        h.remove_peer(&k1);
        assert!(!h.is_authorized_peer(&k1));
    }

    fn traffic(h: &Handler, peer: &NoisePublicKey) -> (u64, u64, u64, u64) {
        let i = h.get_peer_info(peer).unwrap();
        (i.rx_packets, i.rx_bytes, i.tx_packets, i.tx_bytes)
    }

    /// Both ends count every WireGuard message of a round trip at its wire
    /// size, as the kernel does: the initiation and response, the
    /// confirming keepalive, and the data, each once on each side.
    #[test]
    fn a_round_trip_is_counted_at_wire_size_on_both_ends() {
        use crate::wg::constants::{MESSAGE_INITIATION_SIZE, MESSAGE_RESPONSE_SIZE};
        use crate::wg::transport::encrypted_size;
        let (a, b) = pair();
        let (ak, bk) = (a.public_key(), b.public_key());
        assert_eq!(traffic(&a, &bk), (0, 0, 0, 0));
        let addr = loopback();

        let init = a.initiate_handshake(&bk).unwrap();
        let resp = b.process_packet(&init, &addr).unwrap();
        let ka = a.process_packet(&resp.response, &addr).unwrap();
        b.process_packet(&ka.response, &addr).unwrap();
        let ping = a.encrypt(b"ping", &bk).unwrap();
        assert_eq!(b.process_packet(&ping, &addr).unwrap().data, b"ping");
        let pong = b.encrypt(b"pong!", &ak).unwrap();
        assert_eq!(a.process_packet(&pong, &addr).unwrap().data, b"pong!");

        let (init, resp) = (MESSAGE_INITIATION_SIZE as u64, MESSAGE_RESPONSE_SIZE as u64);
        let ka = encrypted_size(0) as u64;
        let (ping, pong) = (encrypted_size(4) as u64, encrypted_size(5) as u64);
        assert_eq!(traffic(&a, &bk), (2, resp + pong, 3, init + ka + ping));
        assert_eq!(traffic(&b, &ak), (3, init + ka + ping, 2, resp + pong));
    }

    /// A packet that does not authenticate, or authenticates but is a
    /// replay, was not the peer's traffic and is not counted; nor is a
    /// response for a handshake no longer pending.
    #[test]
    fn forged_and_replayed_packets_are_not_counted() {
        let (a, b) = pair();
        let (ak, bk) = (a.public_key(), b.public_key());
        let addr = loopback();
        let init = a.initiate_handshake(&bk).unwrap();
        let resp = b.process_packet(&init, &addr).unwrap().response;

        let mut forged_resp = resp.clone();
        forged_resp[44] ^= 1;
        assert!(a.process_packet(&forged_resp, &addr).is_err());
        assert_eq!(traffic(&a, &bk).0, 0);
        let ka = a.process_packet(&resp, &addr).unwrap().response;
        assert_eq!(traffic(&a, &bk).0, 1);
        // The same response again: authentic, but its handshake is done.
        assert!(a.process_packet(&resp, &addr).is_err());
        assert_eq!(traffic(&a, &bk).0, 1);

        b.process_packet(&ka, &addr).unwrap();
        let before = traffic(&b, &ak);
        assert!(b.process_packet(&ka, &addr).is_err(), "replay accepted");
        let mut forged = a.encrypt(b"data", &bk).unwrap();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(
            b.process_packet(&forged, &addr).is_err(),
            "forgery accepted"
        );
        // A replayed initiation, refused on its timestamp.
        pace();
        assert!(b.process_packet(&init, &addr).is_err());
        assert_eq!(traffic(&b, &ak), before);
    }

    /// The wall-clock handshake time is read when the handshake goes
    /// through, on both ends, and the counters outlive a refresh of the
    /// peer but not its removal.
    #[test]
    fn the_last_handshake_is_also_on_the_wall_clock() {
        let (a, b) = pair();
        let (ak, bk) = (a.public_key(), b.public_key());
        assert!(a.get_peer_info(&bk).unwrap().last_handshake_time.is_none());
        let before = crate::time::system_now();
        handshake(&a, &b);
        let after = crate::time::system_now();
        for (h, k) in [(&a, &bk), (&b, &ak)] {
            let info = h.get_peer_info(k).unwrap();
            assert!(info.last_handshake.is_some());
            let t = info.last_handshake_time.expect("no wall-clock handshake");
            assert!(before <= t && t <= after);
        }

        let counted = traffic(&b, &ak);
        assert_ne!(counted, (0, 0, 0, 0));
        b.add_peer(ak);
        assert_eq!(traffic(&b, &ak), counted);
        b.remove_peer(&ak);
        b.add_peer(ak);
        assert_eq!(traffic(&b, &ak), (0, 0, 0, 0));
        assert!(b.get_peer_info(&ak).unwrap().last_handshake_time.is_none());
    }
}
