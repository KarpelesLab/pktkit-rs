//! The sans-I/O IPsec client: IKEv1 phase 1 and Quick Mode as the
//! initiator (and Quick Mode responder for server-started rekeys), the ESP
//! SAs they produce, and the timers that keep them alive.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::consts::*;
use super::crypto::{CipherKey, Dh, ct_eq, invalid, wipe};
use super::esp::{EspIn, EspKeys, EspOut, parse_udp, udp_datagram};
use super::keys::{self, Phase1Keys};
use super::payload::{
    self, Attr, Header, Payload, Proposal, Transform, build_chain, find, parse_chain,
};
use super::{Cipher, Config, DhGroup, HashAlg, Identity, Integrity, State};
use crate::time::Instant;

/// Nonce length: RFC 2409 allows 8..=256 bytes; 32 matches the strongest PRF.
const NONCE_LEN: usize = 32;
/// How long a superseded ESP SA keeps accepting packets after a rekey, for
/// those the server sent before it switched.
const REKEY_OVERLAP: Duration = Duration::from_secs(10);
/// Back-off before retrying a failed rekey while the old SA still works.
const REKEY_RETRY: Duration = Duration::from_secs(30);
/// How long to answer a retransmitted final Quick Mode message.
const QM_LINGER: Duration = Duration::from_secs(30);

/// A datagram for the caller to send.
#[derive(Clone, PartialEq, Eq)]
pub struct Transmit {
    /// Where to send it: the server's IKE port or its NAT-T port.
    pub dst: SocketAddr,
    /// The UDP payload.
    pub data: Vec<u8>,
}

impl fmt::Debug for Transmit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transmit")
            .field("dst", &self.dst)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Why a session went down.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DownReason {
    /// Closed locally.
    Closed,
    /// The server deleted the ESP SA.
    PeerDeleted,
    /// The server stopped answering Dead Peer Detection.
    DeadPeer,
    /// The ESP SA expired and could not be replaced.
    Expired,
    /// Negotiation failed; the text says why.
    Failed(String),
}

impl fmt::Display for DownReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownReason::Closed => f.write_str("closed"),
            DownReason::PeerDeleted => f.write_str("deleted by the server"),
            DownReason::DeadPeer => f.write_str("server stopped responding (DPD)"),
            DownReason::Expired => f.write_str("SA expired without a replacement"),
            DownReason::Failed(s) => write!(f, "negotiation failed: {s}"),
        }
    }
}

/// Something the session reports to its driver.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The first ESP SA is up: [`Session::send_udp`] now works.
    Up,
    /// A UDP datagram arrived through the ESP SA.
    Udp {
        /// Source port in the inner UDP header (the server's).
        src_port: u16,
        /// Destination port in the inner UDP header (ours).
        dst_port: u16,
        /// The UDP payload.
        payload: Vec<u8>,
    },
    /// The session is down for good.
    Down(DownReason),
}

/// How a message handler failed: unauthenticated garbage is dropped, a
/// definitive negotiation failure ends the exchange.
enum Fail {
    Ignore,
    Fatal(String),
}

impl From<io::Error> for Fail {
    fn from(_: io::Error) -> Self {
        Fail::Ignore
    }
}

type Rng = Box<dyn FnMut(&mut [u8]) + Send>;

/// The NAT-T dialect the server speaks, which fixes the payload numbers and
/// encapsulation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Natt {
    Rfc,
    Draft,
}

impl Natt {
    fn natd(self) -> u8 {
        match self {
            Natt::Rfc => PL_NATD_RFC,
            Natt::Draft => PL_NATD_DRAFT,
        }
    }

    fn natoa(self) -> u8 {
        match self {
            Natt::Rfc => PL_NATOA_RFC,
            Natt::Draft => PL_NATOA_DRAFT,
        }
    }

    fn encap(self) -> u16 {
        match self {
            Natt::Rfc => ENCAP_UDP_TRANSPORT_RFC,
            Natt::Draft => ENCAP_UDP_TRANSPORT_DRAFT,
        }
    }
}

/// A retransmitted request.
/// How soon the first Quick Mode message after Aggressive Mode is repeated.
const AM_QUICK_RETRY: Duration = Duration::from_millis(250);

struct Retx {
    dst: SocketAddr,
    data: Vec<u8>,
    next: Instant,
    interval: Duration,
    tries: u32,
}

#[derive(Clone, Copy, Debug)]
struct IkeSuite {
    cipher: Cipher,
    hash: HashAlg,
    group: DhGroup,
    lifetime: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum P1Step {
    /// Main Mode: sent message 1, waiting for the SA reply.
    MainSa,
    /// Main Mode: sent message 3, waiting for KE/Nr.
    MainKe,
    /// Main Mode: sent message 5, waiting for IDir/HASH_R.
    MainId,
    /// Aggressive Mode: sent message 1, waiting for message 2.
    Aggressive,
}

/// A phase 1 exchange in progress.
struct Phase1 {
    step: P1Step,
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    sa_i_b: Vec<u8>,
    id_i_b: Vec<u8>,
    suite: Option<IkeSuite>,
    natt: Option<Natt>,
    peer_dpd: bool,
    dh: Option<Dh>,
    ni: Vec<u8>,
    ke_r: Vec<u8>,
    keys: Option<Phase1Keys>,
    enc: Option<CipherKey>,
    /// Aggressive Mode's final message, unframed.
    am3: Option<Vec<u8>>,
    iv: Vec<u8>,
    retx: Retx,
    /// Why the last authenticated-looking reply was rejected, reported if
    /// the exchange then times out (typically a wrong PSK).
    last_error: Option<String>,
}

impl Drop for Phase1 {
    fn drop(&mut self) {
        wipe(&mut self.ni);
    }
}

/// An established ISAKMP SA.
struct IkeSa {
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    hash: HashAlg,
    block: usize,
    skeyid_d: Vec<u8>,
    skeyid_a: Vec<u8>,
    enc: CipherKey,
    /// The last CBC block of phase 1, seed of every later exchange's IV.
    last_iv: Vec<u8>,
    natt: Natt,
    peer_dpd: bool,
    expires: Instant,
    /// Aggressive Mode's final message, re-sent if the server repeats its
    /// reply because ours was lost.
    am3: Option<Vec<u8>>,
}

impl Drop for IkeSa {
    fn drop(&mut self) {
        wipe(&mut self.skeyid_d);
        wipe(&mut self.skeyid_a);
    }
}

impl IkeSa {
    fn cookies(&self) -> [u8; 16] {
        let mut c = [0u8; 16];
        c[..8].copy_from_slice(&self.cky_i);
        c[8..].copy_from_slice(&self.cky_r);
        c
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EspSuite {
    cipher: Cipher,
    integrity: Integrity,
    lifetime: Duration,
    life_kb: Option<u64>,
}

/// A Quick Mode exchange in progress.
struct QuickMode {
    mid: u32,
    iv: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    dh: Option<Dh>,
    gxy: Option<Vec<u8>>,
    my_spi: u32,
    peer_spi: u32,
    suite: Option<EspSuite>,
    retx: Retx,
}

impl Drop for QuickMode {
    fn drop(&mut self) {
        wipe(&mut self.ni);
        wipe(&mut self.nr);
        if let Some(g) = &mut self.gxy {
            wipe(g);
        }
    }
}

/// An installed ESP SA pair.
struct ChildSa {
    out: EspOut,
    inp: EspIn,
    suite: EspSuite,
    expires: Instant,
    rekey_at: Instant,
    rekey_started: bool,
}

/// An outstanding DPD R-U-THERE.
struct DpdProbe {
    seq: u32,
    first: Instant,
    sent: Instant,
    tries: u32,
}

/// The IPsec client protocol as a sans-I/O state machine.
///
/// Feed it every datagram that arrives from the server with
/// [`handle_datagram`](Self::handle_datagram), call
/// [`handle_timeout`](Self::handle_timeout) when
/// [`next_timeout`](Self::next_timeout) comes due, and after each call send
/// what [`poll_transmit`](Self::poll_transmit) returns and act on what
/// [`poll_event`](Self::poll_event) returns. Creating the session queues the
/// first IKE message.
pub struct Session {
    cfg: Config,
    local: IpAddr,
    natt_dst: SocketAddr,
    rng: Rng,
    state: State,
    p1: Option<Phase1>,
    ike: Option<IkeSa>,
    qm_init: Option<QuickMode>,
    qm_resp: Option<QuickMode>,
    /// The final Quick Mode message we sent, answered again if the server
    /// repeats the message before it.
    qm_last: Option<(u32, Vec<u8>, Instant)>,
    esp: Option<ChildSa>,
    old_esp: Option<(ChildSa, Instant)>,
    floated: bool,
    transmits: VecDeque<Transmit>,
    events: VecDeque<Event>,
    deadline: Instant,
    last_rx: Instant,
    last_tx_natt: Instant,
    dpd: Option<DpdProbe>,
    dpd_seq: u32,
    ike_rekey_at: Option<Instant>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("server", &self.cfg.server)
            .field("local", &self.local)
            .field("state", &self.state)
            .field("floated", &self.floated)
            .field("esp_out_spi", &self.esp.as_ref().map(|e| e.out.spi))
            .field("esp_in_spi", &self.esp.as_ref().map(|e| e.inp.spi))
            .finish()
    }
}

impl Session {
    /// Start a session to `cfg.server` from local address `local`, the
    /// address our packets leave from (it goes into our identity and the
    /// traffic selectors). Queues the first phase 1 message.
    pub fn new(cfg: Config, local: IpAddr, now: Instant) -> crate::Result<Self> {
        Self::with_rng(
            cfg,
            local,
            now,
            Box::new(|b: &mut [u8]| {
                purecrypto::rng::RngCore::fill_bytes(&mut purecrypto::rng::OsRng, b)
            }),
        )
    }

    pub(crate) fn with_rng(
        cfg: Config,
        local: IpAddr,
        now: Instant,
        rng: Rng,
    ) -> crate::Result<Self> {
        cfg.validate()?;
        let natt_dst = SocketAddr::new(cfg.server.ip(), cfg.natt_port);
        let mut s = Session {
            deadline: now + cfg.handshake_timeout,
            cfg,
            local,
            natt_dst,
            rng,
            state: State::Phase1,
            p1: None,
            ike: None,
            qm_init: None,
            qm_resp: None,
            qm_last: None,
            esp: None,
            old_esp: None,
            floated: false,
            transmits: VecDeque::new(),
            events: VecDeque::new(),
            last_rx: now,
            last_tx_natt: now,
            dpd: None,
            dpd_seq: 0,
            ike_rekey_at: None,
        };
        let mut seq = [0u8; 4];
        (s.rng)(&mut seq);
        // RFC 3706 §7: start the DPD sequence at a random point.
        s.dpd_seq = u32::from_be_bytes(seq) & 0x7FFF_FFFF;
        s.start_phase1(now).map_err(|e| match e {
            Fail::Fatal(m) => io::Error::new(io::ErrorKind::InvalidInput, m),
            Fail::Ignore => invalid("cannot build phase 1"),
        })?;
        Ok(s)
    }

    /// Where the session is.
    pub fn state(&self) -> State {
        self.state
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When [`handle_timeout`](Self::handle_timeout) next needs calling.
    pub fn next_timeout(&self) -> Option<Instant> {
        if self.state == State::Closed {
            return None;
        }
        let mut t: Option<Instant> = None;
        let mut at = |i: Instant| t = Some(t.map_or(i, |c| c.min(i)));
        if self.state != State::Established {
            at(self.deadline);
        }
        if let Some(p1) = &self.p1 {
            at(p1.retx.next);
        }
        for q in [&self.qm_init, &self.qm_resp].into_iter().flatten() {
            at(q.retx.next);
        }
        if let Some((_, _, until)) = &self.qm_last {
            at(*until);
        }
        if let Some(e) = &self.esp {
            at(e.expires);
            if !e.rekey_started {
                at(e.rekey_at);
            }
        }
        if let Some((_, until)) = &self.old_esp {
            at(*until);
        }
        if let Some(r) = self.ike_rekey_at {
            at(r);
        }
        if let Some(ike) = &self.ike {
            at(ike.expires);
        }
        if self.floated
            && let Some(k) = self.cfg.keepalive_interval
        {
            at(self.last_tx_natt + k);
        }
        if let Some(d) = self.dpd_due() {
            at(d);
        }
        t
    }

    /// Process a datagram received from `from`.
    pub fn handle_datagram(&mut self, from: SocketAddr, data: &[u8], now: Instant) {
        if self.state == State::Closed || from.ip() != self.cfg.server.ip() {
            return;
        }
        if from.port() == self.cfg.server.port() {
            self.handle_ike(data, now);
        } else if data == [0xFF] {
            // A NAT keepalive from the server; nothing to do.
        } else if data.len() >= 4 && data[..4] == [0, 0, 0, 0] {
            self.handle_ike(&data[4..], now);
        } else {
            self.handle_esp(data, now);
        }
    }

    /// Send `payload` from inner UDP port `src_port` to the server's
    /// `dst_port` through the ESP SA.
    pub fn send_udp(
        &mut self,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
    ) -> crate::Result<()> {
        if self.state != State::Established {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ipsec: no ESP SA",
            ));
        }
        // The server's policy drops anything outside the selectors we
        // negotiated; fail here, where the caller can see why.
        let (lp, rp) = (self.cfg.local_protected_port, self.cfg.protected_port);
        if (lp != 0 && src_port != lp) || (rp != 0 && dst_port != rp) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ipsec: UDP {src_port} -> {dst_port} is outside the SA's selectors ({lp} -> {rp})"
                ),
            ));
        }
        let Some(esp) = self.esp.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ipsec: no ESP SA",
            ));
        };
        let udp = udp_datagram(
            self.local,
            self.cfg.server.ip(),
            src_port,
            dst_port,
            payload,
        )?;
        let mut iv = [0u8; 16];
        let iv = &mut iv[..esp.suite.cipher.block_len()];
        (self.rng)(iv);
        let pkt = esp.out.seal(IPPROTO_UDP, &udp, iv)?;
        self.transmits.push_back(Transmit {
            dst: self.natt_dst,
            data: pkt,
        });
        self.last_tx_natt = now;
        self.check_rekey(now);
        Ok(())
    }

    /// Tear the session down, telling the server with DELETEs.
    pub fn close(&mut self, now: Instant) {
        if self.state == State::Closed {
            return;
        }
        self.send_deletes(true, now);
        self.shutdown(DownReason::Closed);
    }

    /// Run the timers due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.state == State::Closed {
            return;
        }
        if self.state != State::Established && now >= self.deadline {
            let why = self
                .p1
                .as_ref()
                .and_then(|p| p.last_error.clone())
                .unwrap_or_else(|| "timed out".into());
            return self.shutdown(DownReason::Failed(why));
        }
        self.run_retransmits(now);
        if self.state == State::Closed {
            return;
        }
        if let Some((_, _, until)) = &self.qm_last
            && now >= *until
        {
            self.qm_last = None;
        }
        // A superseded SA: tell the server we are done with it.
        if let Some((_, until)) = &self.old_esp
            && now >= *until
        {
            let (old, _) = self.old_esp.take().unwrap();
            self.send_esp_delete(old.inp.spi, now);
        }
        if let Some(e) = &self.esp
            && now >= e.expires
        {
            return self.shutdown(DownReason::Expired);
        }
        if let Some(ike) = &self.ike
            && now >= ike.expires
        {
            self.ike = None;
            self.dpd = None;
        }
        if let Some(at) = self.ike_rekey_at
            && now >= at
            && self.p1.is_none()
        {
            self.ike_rekey_at = None;
            if self.start_phase1(now).is_err() {
                self.ike_rekey_at = Some(now + REKEY_RETRY);
            }
        }
        self.check_rekey(now);
        self.run_dpd(now);
        if self.state == State::Closed {
            return;
        }
        if self.floated
            && let Some(k) = self.cfg.keepalive_interval
            && now >= self.last_tx_natt + k
        {
            self.transmits.push_back(Transmit {
                dst: self.natt_dst,
                data: vec![0xFF],
            });
            self.last_tx_natt = now;
        }
    }

    // --- plumbing -----------------------------------------------------------

    fn random(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        (self.rng)(&mut v);
        v
    }

    fn random_u32(&mut self, min: u32) -> u32 {
        loop {
            let mut b = [0u8; 4];
            (self.rng)(&mut b);
            let v = u32::from_be_bytes(b);
            if v >= min {
                return v;
            }
        }
    }

    fn cookie(&mut self) -> [u8; 8] {
        loop {
            let mut c = [0u8; 8];
            (self.rng)(&mut c);
            if c != [0; 8] {
                return c;
            }
        }
    }

    /// Where IKE goes now: port 500 until the float, then the NAT-T port.
    fn ike_dst(&self) -> SocketAddr {
        if self.floated {
            self.natt_dst
        } else {
            self.cfg.server
        }
    }

    /// Frame an IKE message for `dst`: on the NAT-T port it needs the
    /// four-byte non-ESP marker (RFC 3948 §2.2).
    fn frame(&self, dst: SocketAddr, msg: Vec<u8>) -> Vec<u8> {
        if dst == self.natt_dst {
            let mut v = Vec::with_capacity(msg.len() + 4);
            v.extend_from_slice(&[0, 0, 0, 0]);
            v.extend_from_slice(&msg);
            v
        } else {
            msg
        }
    }

    fn push_ike(&mut self, msg: Vec<u8>, now: Instant) -> Retx {
        let dst = self.ike_dst();
        let data = self.frame(dst, msg);
        if dst == self.natt_dst {
            self.last_tx_natt = now;
        }
        self.transmits.push_back(Transmit {
            dst,
            data: data.clone(),
        });
        Retx {
            dst,
            data,
            next: now + self.cfg.retransmit_interval,
            interval: self.cfg.retransmit_interval,
            tries: 0,
        }
    }

    fn shutdown(&mut self, why: DownReason) {
        self.state = State::Closed;
        self.p1 = None;
        self.ike = None;
        self.qm_init = None;
        self.qm_resp = None;
        self.qm_last = None;
        self.esp = None;
        self.old_esp = None;
        self.dpd = None;
        self.events.push_back(Event::Down(why));
    }

    /// Retransmit what is due; give up on exchanges out of tries.
    fn run_retransmits(&mut self, now: Instant) {
        let tries = self.cfg.retransmit_tries;
        let mut resend = Vec::new();
        let mut tick = |r: &mut Retx| -> bool {
            if now < r.next {
                return true;
            }
            if r.tries >= tries {
                return false;
            }
            r.tries += 1;
            r.interval *= 2;
            r.next = now + r.interval;
            resend.push(Transmit {
                dst: r.dst,
                data: r.data.clone(),
            });
            true
        };
        let p1_alive = self.p1.as_mut().is_none_or(|p| tick(&mut p.retx));
        let qi_alive = self.qm_init.as_mut().is_none_or(|q| tick(&mut q.retx));
        let qr_alive = self.qm_resp.as_mut().is_none_or(|q| tick(&mut q.retx));
        for t in resend {
            if t.dst == self.natt_dst {
                self.last_tx_natt = now;
            }
            self.transmits.push_back(t);
        }
        if !qr_alive {
            self.qm_resp = None;
        }
        if !p1_alive {
            let why = self
                .p1
                .take()
                .and_then(|p| p.last_error.clone())
                .unwrap_or_else(|| "phase 1 timed out".into());
            return self.phase1_failed(why, now);
        }
        if !qi_alive {
            self.qm_init = None;
            if self.esp.is_none() {
                return self.shutdown(DownReason::Failed("Quick Mode timed out".into()));
            }
            self.retry_rekey_later(now);
        }
    }

    /// A phase 1 gave up. Fatal before the first ESP SA, and once the
    /// ISAKMP SA is gone too (nothing would authenticate the server any
    /// more); otherwise the current ISAKMP SA carries on and we retry.
    fn phase1_failed(&mut self, why: String, now: Instant) {
        if self.esp.is_none() || self.ike.is_none() {
            self.shutdown(DownReason::Failed(why));
        } else {
            self.ike_rekey_at = Some(now + REKEY_RETRY);
        }
    }

    fn retry_rekey_later(&mut self, now: Instant) {
        if let Some(e) = self.esp.as_mut() {
            e.rekey_started = false;
            e.rekey_at = now + REKEY_RETRY;
        }
    }

    // --- phase 1 ------------------------------------------------------------

    fn local_id_body(&self) -> Vec<u8> {
        let id = self
            .cfg
            .local_id
            .clone()
            .unwrap_or(Identity::Address(self.local));
        let (kind, data) = payload::identity_parts(&id);
        // RFC 2407 §4.6.2: phase 1 IDs carry protocol and port 0 (or UDP/500,
        // which a floated session could not honestly claim).
        payload::encode_id(kind, 0, 0, &data)
    }

    fn p1_transforms(&self) -> Vec<Transform> {
        let mut out = Vec::new();
        for p in &self.cfg.ike_proposals {
            for g in &self.cfg.dh_groups {
                let mut attrs = vec![Attr::new(P1_ENC, p.cipher.ike_id().into())];
                if let Some(bits) = p.cipher.key_bits_attr() {
                    attrs.push(Attr::new(P1_KEY_LEN, bits.into()));
                }
                attrs.extend([
                    Attr::new(P1_HASH, p.hash.ike_id().into()),
                    Attr::new(P1_AUTH, P1_AUTH_PSK.into()),
                    Attr::new(P1_GROUP, g.ike_id().into()),
                    Attr::new(P1_LIFE_TYPE, LIFE_SECONDS.into()),
                    Attr::new(P1_LIFE_DURATION, self.cfg.ike_lifetime.as_secs()),
                ]);
                out.push(Transform {
                    num: (out.len() + 1) as u8,
                    id: KEY_IKE,
                    attrs,
                });
            }
        }
        out
    }

    fn start_phase1(&mut self, now: Instant) -> Result<(), Fail> {
        let cky_i = self.cookie();
        let sa_i_b = payload::encode_sa(&[Proposal {
            num: 1,
            protocol: PROTO_ISAKMP,
            spi: Vec::new(),
            transforms: self.p1_transforms(),
        }])?;
        let id_i_b = self.local_id_body();
        let vids: [&[u8]; 5] = [
            &VID_NATT_RFC3947,
            &VID_NATT_DRAFT_03,
            &VID_NATT_DRAFT_02N,
            &VID_NATT_DRAFT_02,
            &VID_DPD,
        ];
        let (step, exchange, dh, ni, chain) = if self.cfg.aggressive {
            let dh = Dh::generate(self.cfg.dh_groups[0], &mut self.rng)
                .map_err(|e| Fail::Fatal(e.to_string()))?;
            let ni = self.random(NONCE_LEN);
            let mut pl: Vec<(u8, &[u8])> = vec![
                (PL_SA, &sa_i_b),
                (PL_KE, dh.public()),
                (PL_NONCE, &ni),
                (PL_ID, &id_i_b),
            ];
            pl.extend(vids.iter().map(|v| (PL_VID, *v)));
            let chain = build_chain(&pl)?;
            (P1Step::Aggressive, EXCH_AGGRESSIVE, Some(dh), ni, chain)
        } else {
            let mut pl: Vec<(u8, &[u8])> = vec![(PL_SA, &sa_i_b)];
            pl.extend(vids.iter().map(|v| (PL_VID, *v)));
            let chain = build_chain(&pl)?;
            (P1Step::MainSa, EXCH_MAIN, None, Vec::new(), chain)
        };
        let msg = plain_message(cky_i, [0; 8], exchange, 0, chain);
        let retx = self.push_ike(msg, now);
        self.p1 = Some(Phase1 {
            step,
            cky_i,
            cky_r: [0; 8],
            sa_i_b,
            id_i_b,
            suite: None,
            natt: None,
            peer_dpd: false,
            dh,
            ni,
            ke_r: Vec::new(),
            keys: None,
            enc: None,
            am3: None,
            iv: Vec::new(),
            retx,
            last_error: None,
        });
        Ok(())
    }

    fn handle_ike(&mut self, data: &[u8], now: Instant) {
        let Ok(hdr) = Header::parse(data) else { return };
        let data = &data[..hdr.len as usize];
        if let Some(p1) = &self.p1
            && hdr.cky_i == p1.cky_i
            && (p1.cky_r == [0; 8] || hdr.cky_r == p1.cky_r)
        {
            let mut p1 = self.p1.take().unwrap();
            let res = self.phase1_message(&mut p1, &hdr, data, now);
            match res {
                Ok(true) => self.phase1_done(p1, now),
                Ok(false) => self.p1 = Some(p1),
                Err(Fail::Ignore) => self.p1 = Some(p1),
                Err(Fail::Fatal(why)) => self.phase1_failed(why, now),
            }
            return;
        }
        let Some(ike) = &self.ike else { return };
        if hdr.cky_i != ike.cky_i || hdr.cky_r != ike.cky_r {
            return;
        }
        if hdr.exchange == EXCH_AGGRESSIVE && hdr.flags & FLAG_ENCRYPTED == 0 {
            // Our Aggressive Mode final message was lost; the server repeats
            // its reply.
            if let Some(am3) = ike.am3.clone() {
                let dst = self.ike_dst();
                let data = self.frame(dst, am3);
                self.transmits.push_back(Transmit { dst, data });
            }
            return;
        }
        if hdr.flags & FLAG_ENCRYPTED == 0 {
            // Anything after phase 1 must be encrypted; the rest is spoofable.
            return;
        }
        match hdr.exchange {
            EXCH_QUICK => self.handle_quick(&hdr, data, now),
            EXCH_INFO => self.handle_info(&hdr, data, now),
            _ => {}
        }
    }

    /// One phase 1 message. `Ok(true)` when phase 1 is complete.
    fn phase1_message(
        &mut self,
        p1: &mut Phase1,
        hdr: &Header,
        data: &[u8],
        now: Instant,
    ) -> Result<bool, Fail> {
        if hdr.exchange == EXCH_INFO {
            return self.phase1_info(p1, hdr, data);
        }
        let expect = if p1.step == P1Step::Aggressive {
            EXCH_AGGRESSIVE
        } else {
            EXCH_MAIN
        };
        if hdr.exchange != expect || hdr.mid != 0 {
            return Err(Fail::Ignore);
        }
        match p1.step {
            P1Step::MainSa => {
                if hdr.flags & FLAG_ENCRYPTED != 0 || hdr.cky_r == [0; 8] {
                    return Err(Fail::Ignore);
                }
                let chain = parse_chain(hdr.next, &data[HEADER_LEN..])?;
                let sa = find(&chain, PL_SA).ok_or(Fail::Ignore)?;
                p1.cky_r = hdr.cky_r;
                self.p1_reply_sa(p1, &chain, sa)?;
                let suite = p1.suite.unwrap();
                let natt = p1.natt.unwrap();
                let dh = Dh::generate(suite.group, &mut self.rng)
                    .map_err(|e| Fail::Fatal(e.to_string()))?;
                p1.ni = self.random(NONCE_LEN);
                let remote = keys::natd_hash(suite.hash, &p1.cky_i, &p1.cky_r, self.ike_dst());
                let fake = self.fake_natd(suite.hash);
                let chain = build_chain(&[
                    (PL_KE, dh.public()),
                    (PL_NONCE, &p1.ni),
                    (natt.natd(), &remote),
                    (natt.natd(), &fake),
                ])?;
                p1.dh = Some(dh);
                let msg = plain_message(p1.cky_i, p1.cky_r, EXCH_MAIN, 0, chain);
                p1.retx = self.push_ike(msg, now);
                p1.step = P1Step::MainKe;
                Ok(false)
            }
            P1Step::MainKe => {
                if hdr.flags & FLAG_ENCRYPTED != 0 {
                    return Err(Fail::Ignore);
                }
                let chain = parse_chain(hdr.next, &data[HEADER_LEN..])?;
                let ke_r = find(&chain, PL_KE).ok_or(Fail::Ignore)?.body;
                let nr = find(&chain, PL_NONCE).ok_or(Fail::Ignore)?.body;
                let natt = p1.natt.unwrap();
                if find(&chain, natt.natd()).is_none() {
                    return Err(Fail::Fatal(
                        "server sent no NAT-D payloads; it will not encapsulate ESP".into(),
                    ));
                }
                self.p1_keys(p1, ke_r, nr)?;
                // RFC 3947 §4: change to port 4500 when sending the ID payload.
                self.floated = true;
                let suite = p1.suite.unwrap();
                let (ke_i, ke_r) = (p1.dh.as_ref().unwrap().public().to_vec(), ke_r.to_vec());
                let k = p1.keys.as_ref().unwrap();
                let h = keys::hash_i(
                    suite.hash, &k.skeyid, &ke_i, &ke_r, &p1.cky_i, &p1.cky_r, &p1.sa_i_b,
                    &p1.id_i_b,
                );
                let mut cookies = [0u8; 16];
                cookies[..8].copy_from_slice(&p1.cky_i);
                cookies[8..].copy_from_slice(&p1.cky_r);
                // INITIAL-CONTACT has the server drop SAs left over from an
                // earlier run of ours; never on re-authentication, where it
                // would drop the live ones.
                let ic = payload::encode_notify(PROTO_ISAKMP, N_INITIAL_CONTACT, &cookies, &[]);
                let mut pl: Vec<(u8, &[u8])> = vec![(PL_ID, &p1.id_i_b), (PL_HASH, &h)];
                if self.esp.is_none() {
                    pl.push((PL_NOTIFY, &ic));
                }
                let chain = build_chain(&pl)?;
                let enc = p1.enc.as_ref().unwrap();
                let msg =
                    encrypted_message(p1.cky_i, p1.cky_r, EXCH_MAIN, 0, chain, enc, &mut p1.iv)?;
                p1.retx = self.push_ike(msg, now);
                p1.step = P1Step::MainId;
                Ok(false)
            }
            P1Step::MainId => {
                if hdr.flags & FLAG_ENCRYPTED == 0 {
                    return Err(Fail::Ignore);
                }
                let enc = p1.enc.as_ref().unwrap();
                let Ok((pt, iv)) = decrypt_message(data, enc, &p1.iv) else {
                    return Err(Fail::Ignore);
                };
                let verdict = self.p1_verify_responder(p1, hdr.next, &pt);
                if let Err(Fail::Ignore) = &verdict {
                    p1.last_error = Some(
                        "cannot authenticate the server's reply (wrong pre-shared key?)".into(),
                    );
                }
                verdict?;
                p1.iv = iv;
                Ok(true)
            }
            P1Step::Aggressive => {
                if hdr.flags & FLAG_ENCRYPTED != 0 || hdr.cky_r == [0; 8] {
                    return Err(Fail::Ignore);
                }
                let chain = parse_chain(hdr.next, &data[HEADER_LEN..])?;
                let sa = find(&chain, PL_SA).ok_or(Fail::Ignore)?;
                let ke_r = find(&chain, PL_KE).ok_or(Fail::Ignore)?.body;
                let nr = find(&chain, PL_NONCE).ok_or(Fail::Ignore)?.body;
                p1.cky_r = hdr.cky_r;
                self.p1_reply_sa(p1, &chain, sa)?;
                if p1.suite.unwrap().group != self.cfg.dh_groups[0] {
                    return Err(Fail::Fatal(
                        "server chose a different DH group in Aggressive Mode".into(),
                    ));
                }
                let natt = p1.natt.unwrap();
                if find(&chain, natt.natd()).is_none() {
                    return Err(Fail::Fatal(
                        "server sent no NAT-D payloads; it will not encapsulate ESP".into(),
                    ));
                }
                self.p1_keys(p1, ke_r, nr)?;
                if let Err(e) = self.p1_verify_responder(p1, hdr.next, &data[HEADER_LEN..]) {
                    if let Fail::Ignore = e {
                        return Err(Fail::Fatal(
                            "HASH_R mismatch: wrong pre-shared key or identity".into(),
                        ));
                    }
                    return Err(e);
                }
                self.floated = true;
                let suite = p1.suite.unwrap();
                let k = p1.keys.as_ref().unwrap();
                let ke_i = p1.dh.as_ref().unwrap().public().to_vec();
                let h = keys::hash_i(
                    suite.hash, &k.skeyid, &ke_i, ke_r, &p1.cky_i, &p1.cky_r, &p1.sa_i_b,
                    &p1.id_i_b,
                );
                // Message 3 already goes to the NAT-T port, and the remote
                // NAT-D hashes the destination of the packet carrying it
                // (RFC 3947 §3.2). Hashing port 500 made strongSwan believe
                // it was behind a NAT itself.
                let remote = keys::natd_hash(suite.hash, &p1.cky_i, &p1.cky_r, self.natt_dst);
                let fake = self.fake_natd(suite.hash);
                let chain =
                    build_chain(&[(PL_HASH, &h), (natt.natd(), &remote), (natt.natd(), &fake)])?;
                // The final Aggressive Mode message goes encrypted, as
                // strongSwan and racoon send it; servers accept either.
                let enc = p1.enc.as_ref().unwrap();
                let msg = encrypted_message(
                    p1.cky_i,
                    p1.cky_r,
                    EXCH_AGGRESSIVE,
                    0,
                    chain,
                    enc,
                    &mut p1.iv,
                )?;
                p1.retx = self.push_ike(msg.clone(), now);
                p1.am3 = Some(msg);
                Ok(true)
            }
        }
    }

    /// An Informational exchange during phase 1: the server reporting why
    /// it refused us.
    fn phase1_info(&mut self, p1: &mut Phase1, hdr: &Header, data: &[u8]) -> Result<bool, Fail> {
        let pt;
        let body = if hdr.flags & FLAG_ENCRYPTED != 0 {
            let (Some(enc), Some(suite)) = (p1.enc.as_ref(), p1.suite) else {
                return Err(Fail::Ignore);
            };
            let iv = keys::phase2_iv(suite.hash, &p1.iv, hdr.mid, enc.block_len());
            pt = decrypt_message(data, enc, &iv)?.0;
            &pt[..]
        } else {
            &data[HEADER_LEN..]
        };
        let chain = parse_chain(hdr.next, body)?;
        for p in chain.iter().filter(|p| p.kind == PL_NOTIFY) {
            let n = payload::parse_notify(p.body)?;
            if n.kind <= N_ERROR_MAX {
                return Err(Fail::Fatal(format!(
                    "server sent {} ({})",
                    notify_name(n.kind),
                    n.kind
                )));
            }
        }
        Err(Fail::Ignore)
    }

    /// Check the server's phase 1 SA choice and VIDs.
    fn p1_reply_sa(
        &mut self,
        p1: &mut Phase1,
        chain: &[Payload<'_>],
        sa: Payload<'_>,
    ) -> Result<(), Fail> {
        let props = payload::parse_sa(sa.body)?;
        let t = props
            .first()
            .filter(|p| p.protocol == PROTO_ISAKMP)
            .and_then(|p| p.transforms.first())
            .ok_or_else(|| Fail::Fatal("server's SA reply holds no ISAKMP transform".into()))?;
        let suite = self
            .match_p1_transform(t)
            .ok_or_else(|| Fail::Fatal("server chose a transform we did not offer".into()))?;
        let mut natt = None;
        for v in chain.iter().filter(|p| p.kind == PL_VID) {
            if v.body == VID_NATT_RFC3947 {
                natt = Some(Natt::Rfc);
            } else if natt.is_none()
                && (v.body == VID_NATT_DRAFT_03
                    || v.body == VID_NATT_DRAFT_02N
                    || v.body == VID_NATT_DRAFT_02)
            {
                natt = Some(Natt::Draft);
            } else if v.body == VID_DPD {
                p1.peer_dpd = true;
            }
        }
        let Some(natt) = natt else {
            return Err(Fail::Fatal(
                "server does not support NAT-Traversal; raw ESP needs privileges we do not have"
                    .into(),
            ));
        };
        p1.natt = Some(natt);
        p1.suite = Some(suite);
        Ok(())
    }

    fn match_p1_transform(&self, t: &Transform) -> Option<IkeSuite> {
        if t.id != KEY_IKE || t.attr(P1_AUTH) != Some(P1_AUTH_PSK.into()) {
            return None;
        }
        let hash = HashAlg::from_ike_id(t.attr(P1_HASH)? as u16)?;
        let group = DhGroup::from_ike_id(t.attr(P1_GROUP)? as u16)?;
        let enc = t.attr(P1_ENC)?;
        let bits = t.attr(P1_KEY_LEN);
        let p = self.cfg.ike_proposals.iter().find(|p| {
            p.hash == hash
                && u64::from(p.cipher.ike_id()) == enc
                && p.cipher.key_bits_attr().map(u64::from) == bits
        })?;
        if !self.cfg.dh_groups.contains(&group) {
            return None;
        }
        let lifetime = negotiated_lifetime(
            &t.attrs,
            P1_LIFE_TYPE,
            P1_LIFE_DURATION,
            self.cfg.ike_lifetime,
        )
        .0;
        Some(IkeSuite {
            cipher: p.cipher,
            hash,
            group,
            lifetime,
        })
    }

    /// A NAT-D hash for our own side that cannot match, so the server
    /// believes we are behind a NAT and encapsulates ESP in UDP.
    fn fake_natd(&mut self, hash: HashAlg) -> Vec<u8> {
        self.random(hash.len())
    }

    /// Derive the phase 1 keys once both nonces and public values are known.
    fn p1_keys(&mut self, p1: &mut Phase1, ke_r: &[u8], nr: &[u8]) -> Result<(), Fail> {
        let suite = p1.suite.unwrap();
        let dh = p1.dh.as_ref().unwrap();
        let mut gxy = dh.shared(ke_r)?;
        let skeyid = keys::skeyid_psk(suite.hash, &self.cfg.psk, &p1.ni, nr);
        let k = keys::derive_phase1(
            suite.hash,
            skeyid,
            &gxy,
            &p1.cky_i,
            &p1.cky_r,
            suite.cipher.key_len(),
        );
        wipe(&mut gxy);
        p1.enc = Some(CipherKey::new(suite.cipher, &k.enc_key)?);
        p1.iv = keys::phase1_iv(suite.hash, dh.public(), ke_r, suite.cipher.block_len());
        p1.keys = Some(k);
        // HASH_R and HASH_I need g^xr again.
        p1.ke_r = ke_r.to_vec();
        Ok(())
    }

    /// Verify the responder's ID and HASH_R in a decrypted (Main Mode) or
    /// clear (Aggressive Mode) payload chain.
    fn p1_verify_responder(&self, p1: &Phase1, first: u8, body: &[u8]) -> Result<(), Fail> {
        let chain = parse_chain(first, body)?;
        let id = find(&chain, PL_ID).ok_or(Fail::Ignore)?;
        let h = find(&chain, PL_HASH).ok_or(Fail::Ignore)?;
        let suite = p1.suite.unwrap();
        let k = p1.keys.as_ref().unwrap();
        let ke_i = p1.dh.as_ref().unwrap().public();
        let want = keys::hash_r(
            suite.hash, &k.skeyid, ke_i, &p1.ke_r, &p1.cky_i, &p1.cky_r, &p1.sa_i_b, id.body,
        );
        if !ct_eq(&want, h.body) {
            return Err(Fail::Ignore);
        }
        if let Some(expect) = &self.cfg.remote_id {
            let got = payload::parse_id(id.body)?;
            let (kind, data) = payload::identity_parts(expect);
            if got.kind != kind || got.data != data {
                return Err(Fail::Fatal(
                    "server identity does not match remote_id".into(),
                ));
            }
        }
        Ok(())
    }

    fn phase1_done(&mut self, mut p1: Phase1, now: Instant) {
        let suite = p1.suite.unwrap();
        let k = p1.keys.take().unwrap();
        let am3 = p1.am3.take();
        let ike = IkeSa {
            cky_i: p1.cky_i,
            cky_r: p1.cky_r,
            hash: suite.hash,
            block: suite.cipher.block_len(),
            skeyid_d: k.skeyid_d.clone(),
            skeyid_a: k.skeyid_a.clone(),
            enc: p1.enc.take().unwrap(),
            last_iv: std::mem::take(&mut p1.iv),
            natt: p1.natt.unwrap(),
            peer_dpd: p1.peer_dpd,
            expires: now + suite.lifetime,
            am3,
        };
        // Re-authenticated: the old ISAKMP SA is redundant now.
        if self.ike.is_some() {
            self.send_isakmp_delete(now);
        }
        self.ike = Some(ike);
        self.dpd = None;
        let margin = self.rekey_margin(suite.lifetime);
        self.ike_rekey_at = Some(now + suite.lifetime - margin);
        if self.state == State::Phase1 {
            self.state = State::Phase2;
        }
        let need_qm = match &self.esp {
            None => true,
            Some(e) => e.rekey_started || now >= e.rekey_at,
        };
        if need_qm && self.qm_init.is_none() {
            self.start_quick(now);
        }
    }

    /// How long before `lifetime` runs out to replace an SA: the configured
    /// margin plus up to a fifth more at random, so that a server rekeying on
    /// the same schedule rarely collides with us, and never more than half
    /// the lifetime.
    fn rekey_margin(&mut self, lifetime: Duration) -> Duration {
        let base = self.cfg.rekey_margin.min(lifetime / 2);
        let jitter = base / 5;
        let r = f64::from(self.random_u32(0)) / f64::from(u32::MAX);
        (base + jitter.mul_f64(r)).min(lifetime / 2)
    }

    // --- quick mode ---------------------------------------------------------

    fn esp_transforms(&self, natt: Natt) -> Vec<Transform> {
        let mut out = Vec::new();
        for (i, p) in self.cfg.esp_proposals.iter().enumerate() {
            let mut attrs = vec![
                Attr::new(P2_LIFE_TYPE, LIFE_SECONDS.into()),
                Attr::new(P2_LIFE_DURATION, self.cfg.esp_lifetime.as_secs()),
                Attr::new(P2_ENCAP, natt.encap().into()),
                Attr::new(P2_AUTH, p.integrity.esp_id().into()),
            ];
            if let Some(bits) = p.cipher.key_bits_attr() {
                attrs.push(Attr::new(P2_KEY_LEN, bits.into()));
            }
            if let Some(g) = self.cfg.pfs {
                attrs.push(Attr::new(P2_GROUP, g.ike_id().into()));
            }
            out.push(Transform {
                num: (i + 1) as u8,
                id: p.cipher.esp_id(),
                attrs,
            });
        }
        out
    }

    fn start_quick(&mut self, now: Instant) {
        if let Err(Fail::Fatal(why)) = self.try_start_quick(now) {
            if self.esp.is_none() {
                self.shutdown(DownReason::Failed(why));
            } else {
                self.retry_rekey_later(now);
            }
        }
    }

    fn try_start_quick(&mut self, now: Instant) -> Result<(), Fail> {
        let Some(ike) = &self.ike else {
            return Err(Fail::Ignore);
        };
        let natt = ike.natt;
        let mid = self.random_u32(1);
        let my_spi = self.random_u32(0x100);
        let ni = self.random(NONCE_LEN);
        let dh = match self.cfg.pfs {
            Some(g) => {
                Some(Dh::generate(g, &mut self.rng).map_err(|e| Fail::Fatal(e.to_string()))?)
            }
            None => None,
        };
        let sa = payload::encode_sa(&[Proposal {
            num: 1,
            protocol: PROTO_ESP,
            spi: my_spi.to_be_bytes().to_vec(),
            transforms: self.esp_transforms(natt),
        }])?;
        let idci = payload::encode_addr_id(self.local, IPPROTO_UDP, self.cfg.local_protected_port);
        let idcr =
            payload::encode_addr_id(self.cfg.server.ip(), IPPROTO_UDP, self.cfg.protected_port);
        let oai = payload::encode_nat_oa(self.local);
        let oar = payload::encode_nat_oa(self.cfg.server.ip());
        let mut rest: Vec<(u8, &[u8])> = vec![(PL_SA, &sa), (PL_NONCE, &ni)];
        if let Some(dh) = &dh {
            rest.push((PL_KE, dh.public()));
        }
        rest.extend([
            (PL_ID, &idci[..]),
            (PL_ID, &idcr[..]),
            (natt.natoa(), &oai[..]),
        ]);
        // RFC 3947 §5.2 sends both original addresses; the drafts only the
        // initiator's.
        if natt == Natt::Rfc {
            rest.push((natt.natoa(), &oar));
        }
        let ike = self.ike.as_ref().unwrap();
        let (_, rest_bytes) = build_chain(&rest)?;
        let h1 = ike
            .hash
            .prf(&ike.skeyid_a, &[&mid.to_be_bytes(), &rest_bytes]);
        let mut all = vec![(PL_HASH, &h1[..])];
        all.extend(rest.iter().copied());
        let chain = build_chain(&all)?;
        let mut iv = keys::phase2_iv(ike.hash, &ike.last_iv, mid, ike.block);
        let msg = encrypted_message(
            ike.cky_i, ike.cky_r, EXCH_QUICK, mid, chain, &ike.enc, &mut iv,
        )?;
        let after_aggressive = ike.am3.is_some();
        let mut retx = self.push_ike(msg, now);
        // Nothing answers Aggressive Mode message 3, so the first Quick Mode
        // message follows it at once, and strongSwan's worker threads can
        // take it first ("ignoring QUICK_MODE request while phase 1 is
        // incomplete"). Repeat it soon rather than a whole interval later;
        // the back-off resumes from there.
        if self.esp.is_none() && after_aggressive {
            retx.next = now + AM_QUICK_RETRY.min(retx.interval);
            retx.interval /= 2;
        }
        if let Some(e) = self.esp.as_mut() {
            e.rekey_started = true;
        }
        self.qm_init = Some(QuickMode {
            mid,
            iv,
            ni,
            nr: Vec::new(),
            dh,
            gxy: None,
            my_spi,
            peer_spi: 0,
            suite: None,
            retx,
        });
        Ok(())
    }

    fn handle_quick(&mut self, hdr: &Header, data: &[u8], now: Instant) {
        if let Some(q) = &self.qm_init
            && q.mid == hdr.mid
        {
            let mut q = self.qm_init.take().unwrap();
            match self.quick_reply(&mut q, hdr, data, now) {
                Ok(()) => {}
                Err(Fail::Ignore) => self.qm_init = Some(q),
                Err(Fail::Fatal(why)) => {
                    if self.esp.is_none() {
                        self.shutdown(DownReason::Failed(why));
                    } else {
                        self.retry_rekey_later(now);
                    }
                }
            }
            return;
        }
        if let Some((mid, msg, _)) = &self.qm_last
            && *mid == hdr.mid
        {
            let dst = self.ike_dst();
            let data = self.frame(dst, msg.clone());
            self.transmits.push_back(Transmit { dst, data });
            return;
        }
        if let Some(q) = &self.qm_resp
            && q.mid == hdr.mid
        {
            let mut q = self.qm_resp.take().unwrap();
            if self.quick_final(&mut q, hdr, data, now).is_err() {
                self.qm_resp = Some(q);
            }
            return;
        }
        if self.qm_resp.is_none() {
            let _ = self.quick_respond(hdr, data, now);
        }
    }

    /// Quick Mode message 2, as the initiator.
    fn quick_reply(
        &mut self,
        q: &mut QuickMode,
        hdr: &Header,
        data: &[u8],
        now: Instant,
    ) -> Result<(), Fail> {
        let ike = self.ike.as_ref().ok_or(Fail::Ignore)?;
        let (pt, iv) = decrypt_message(data, &ike.enc, &q.iv)?;
        let chain = parse_chain(hdr.next, &pt)?;
        let (h, rest) = hash_first(&chain, &pt)?;
        let want = ike
            .hash
            .prf(&ike.skeyid_a, &[&hdr.mid.to_be_bytes(), &q.ni, rest]);
        if !ct_eq(&want, h) {
            return Err(Fail::Ignore);
        }
        // Authenticated from here on: a server refusal is definitive.
        for p in chain.iter().filter(|p| p.kind == PL_NOTIFY) {
            let n = payload::parse_notify(p.body)?;
            if n.kind <= N_ERROR_MAX {
                return Err(Fail::Fatal(format!(
                    "server sent {} ({})",
                    notify_name(n.kind),
                    n.kind
                )));
            }
        }
        let sa =
            find(&chain, PL_SA).ok_or_else(|| Fail::Fatal("Quick Mode reply without SA".into()))?;
        let props = payload::parse_sa(sa.body)?;
        let prop = props
            .iter()
            .find(|p| p.protocol == PROTO_ESP && p.spi.len() == 4)
            .ok_or_else(|| Fail::Fatal("Quick Mode reply has no ESP proposal".into()))?;
        let t = prop
            .transforms
            .first()
            .ok_or_else(|| Fail::Fatal("Quick Mode reply has no transform".into()))?;
        let mut suite = self
            .match_esp_transform(t, ike.natt)
            .ok_or_else(|| Fail::Fatal("server chose an ESP transform we did not offer".into()))?;
        if self.cfg.pfs.is_some() && t.attr(P2_GROUP) != self.cfg.pfs.map(|g| g.ike_id().into()) {
            return Err(Fail::Fatal("server declined PFS".into()));
        }
        for p in chain.iter().filter(|p| p.kind == PL_NOTIFY) {
            let n = payload::parse_notify(p.body)?;
            if n.kind == N_RESPONDER_LIFETIME {
                let attrs = payload::parse_attrs(&n.data)?;
                let (secs, kb) =
                    negotiated_lifetime(&attrs, P2_LIFE_TYPE, P2_LIFE_DURATION, suite.lifetime);
                suite.lifetime = secs;
                suite.life_kb = kb.or(suite.life_kb);
            }
        }
        q.peer_spi = u32::from_be_bytes(prop.spi[..].try_into().unwrap());
        q.nr = find(&chain, PL_NONCE).ok_or(Fail::Ignore)?.body.to_vec();
        if let Some(dh) = &q.dh {
            let ke =
                find(&chain, PL_KE).ok_or_else(|| Fail::Fatal("server declined PFS".into()))?;
            q.gxy = Some(dh.shared(ke.body)?);
        }
        q.suite = Some(suite);
        let h3 = ike
            .hash
            .prf(&ike.skeyid_a, &[&[0], &hdr.mid.to_be_bytes(), &q.ni, &q.nr]);
        let chain = build_chain(&[(PL_HASH, &h3)])?;
        let mut iv = iv;
        let msg = encrypted_message(
            ike.cky_i, ike.cky_r, EXCH_QUICK, hdr.mid, chain, &ike.enc, &mut iv,
        )?;
        let dst = self.ike_dst();
        let framed = self.frame(dst, msg.clone());
        self.transmits.push_back(Transmit { dst, data: framed });
        self.qm_last = Some((hdr.mid, msg, now + QM_LINGER));
        self.last_rx = now;
        self.install(q, now)
    }

    fn match_esp_transform(&self, t: &Transform, natt: Natt) -> Option<EspSuite> {
        let encap = t.attr(P2_ENCAP)?;
        if encap != u64::from(natt.encap()) {
            return None;
        }
        let auth = t.attr(P2_AUTH)?;
        let bits = t.attr(P2_KEY_LEN);
        let p = self.cfg.esp_proposals.iter().find(|p| {
            p.cipher.esp_id() == t.id
                && u64::from(p.integrity.esp_id()) == auth
                && p.cipher.key_bits_attr().map(u64::from) == bits
        })?;
        let (lifetime, life_kb) = negotiated_lifetime(
            &t.attrs,
            P2_LIFE_TYPE,
            P2_LIFE_DURATION,
            self.cfg.esp_lifetime,
        );
        Some(EspSuite {
            cipher: p.cipher,
            integrity: p.integrity,
            lifetime,
            life_kb,
        })
    }

    /// Quick Mode message 1 from the server: it is rekeying before us.
    fn quick_respond(&mut self, hdr: &Header, data: &[u8], now: Instant) -> Result<(), Fail> {
        let ike = self.ike.as_ref().ok_or(Fail::Ignore)?;
        let iv = keys::phase2_iv(ike.hash, &ike.last_iv, hdr.mid, ike.block);
        let (pt, iv) = decrypt_message(data, &ike.enc, &iv)?;
        let chain = parse_chain(hdr.next, &pt)?;
        let (h, rest) = hash_first(&chain, &pt)?;
        let want = ike.hash.prf(&ike.skeyid_a, &[&hdr.mid.to_be_bytes(), rest]);
        if !ct_eq(&want, h) {
            return Err(Fail::Ignore);
        }
        let sa = find(&chain, PL_SA).ok_or(Fail::Ignore)?;
        let ni = find(&chain, PL_NONCE).ok_or(Fail::Ignore)?.body.to_vec();
        let ke = find(&chain, PL_KE);
        let natt = ike.natt;
        let mut chosen = None;
        for p in payload::parse_sa(sa.body)? {
            if p.protocol != PROTO_ESP || p.spi.len() != 4 {
                continue;
            }
            for t in &p.transforms {
                let group = t
                    .attr(P2_GROUP)
                    .and_then(|g| DhGroup::from_ike_id(g as u16));
                let pfs_ok = match (ke.is_some(), group) {
                    (false, None) => self.cfg.pfs.is_none(),
                    (true, Some(g)) => {
                        self.cfg.pfs.is_none_or(|want| want == g) && self.group_allowed(g)
                    }
                    _ => false,
                };
                if pfs_ok && let Some(s) = self.match_esp_transform(t, natt) {
                    chosen = Some((
                        p.num,
                        u32::from_be_bytes(p.spi[..].try_into().unwrap()),
                        t.clone(),
                        s,
                        group,
                    ));
                    break;
                }
            }
            if chosen.is_some() {
                break;
            }
        }
        let Some((num, peer_spi, t, suite, group)) = chosen else {
            return Err(Fail::Ignore);
        };
        let my_spi = self.random_u32(0x100);
        let nr = self.random(NONCE_LEN);
        let (dh, gxy) = match (group, ke) {
            (Some(g), Some(ke)) => {
                let dh = Dh::generate(g, &mut self.rng)?;
                let gxy = dh.shared(ke.body)?;
                (Some(dh), Some(gxy))
            }
            _ => (None, None),
        };
        let sa = payload::encode_sa(&[Proposal {
            num,
            protocol: PROTO_ESP,
            spi: my_spi.to_be_bytes().to_vec(),
            transforms: vec![t],
        }])?;
        let mut out: Vec<(u8, &[u8])> = vec![(PL_SA, &sa), (PL_NONCE, &nr)];
        if let Some(dh) = &dh {
            out.push((PL_KE, dh.public()));
        }
        // Selectors are echoed as proposed (RFC 2409 §5.5).
        for p in chain.iter().filter(|p| p.kind == PL_ID) {
            out.push((PL_ID, p.body));
        }
        let ike = self.ike.as_ref().unwrap();
        let (_, rest_bytes) = build_chain(&out)?;
        let h2 = ike
            .hash
            .prf(&ike.skeyid_a, &[&hdr.mid.to_be_bytes(), &ni, &rest_bytes]);
        let mut all = vec![(PL_HASH, &h2[..])];
        all.extend(out.iter().copied());
        let chain = build_chain(&all)?;
        let mut iv = iv;
        let msg = encrypted_message(
            ike.cky_i, ike.cky_r, EXCH_QUICK, hdr.mid, chain, &ike.enc, &mut iv,
        )?;
        let retx = self.push_ike(msg, now);
        self.last_rx = now;
        self.qm_resp = Some(QuickMode {
            mid: hdr.mid,
            iv,
            ni,
            nr,
            dh,
            gxy,
            my_spi,
            peer_spi,
            suite: Some(suite),
            retx,
        });
        Ok(())
    }

    fn group_allowed(&self, g: DhGroup) -> bool {
        g != DhGroup::Modp1024 || self.cfg.allow_modp1024
    }

    /// Quick Mode message 3 from the server, completing its rekey.
    fn quick_final(
        &mut self,
        q: &mut QuickMode,
        hdr: &Header,
        data: &[u8],
        now: Instant,
    ) -> Result<(), Fail> {
        let ike = self.ike.as_ref().ok_or(Fail::Ignore)?;
        let (pt, _) = decrypt_message(data, &ike.enc, &q.iv)?;
        let chain = parse_chain(hdr.next, &pt)?;
        let h = find(&chain, PL_HASH).ok_or(Fail::Ignore)?;
        let want = ike
            .hash
            .prf(&ike.skeyid_a, &[&[0], &hdr.mid.to_be_bytes(), &q.ni, &q.nr]);
        if !ct_eq(&want, h.body) {
            return Err(Fail::Ignore);
        }
        self.last_rx = now;
        self.install(q, now)
    }

    /// Key and install the ESP SA pair a Quick Mode agreed on.
    fn install(&mut self, q: &mut QuickMode, now: Instant) -> Result<(), Fail> {
        let ike = self.ike.as_ref().ok_or(Fail::Ignore)?;
        let suite = q.suite.unwrap();
        let len = EspKeys::keymat_len(suite.cipher, suite.integrity);
        let gxy = q.gxy.as_deref();
        let mut kin = keys::qm_keymat(
            ike.hash,
            &ike.skeyid_d,
            gxy,
            PROTO_ESP,
            q.my_spi,
            &q.ni,
            &q.nr,
            len,
        );
        let mut kout = keys::qm_keymat(
            ike.hash,
            &ike.skeyid_d,
            gxy,
            PROTO_ESP,
            q.peer_spi,
            &q.ni,
            &q.nr,
            len,
        );
        let keys_in = EspKeys::from_keymat(suite.cipher, suite.integrity, &kin);
        let keys_out = EspKeys::from_keymat(suite.cipher, suite.integrity, &kout);
        wipe(&mut kin);
        wipe(&mut kout);
        let margin = self.rekey_margin(suite.lifetime);
        let child = ChildSa {
            out: EspOut::new(q.peer_spi, keys_out?),
            inp: EspIn::new(q.my_spi, keys_in?),
            suite,
            expires: now + suite.lifetime,
            rekey_at: now + suite.lifetime - margin,
            rekey_started: false,
        };
        if let Some(old) = self.esp.replace(child) {
            if let Some((older, _)) = self.old_esp.take() {
                self.send_esp_delete(older.inp.spi, now);
            }
            self.old_esp = Some((old, now + REKEY_OVERLAP));
        }
        if self.state != State::Established {
            self.state = State::Established;
            self.events.push_back(Event::Up);
        }
        Ok(())
    }

    /// Start a rekey when the current SA is near its time or byte limit.
    fn check_rekey(&mut self, now: Instant) {
        let Some(e) = &self.esp else { return };
        if e.rekey_started || self.qm_init.is_some() {
            return;
        }
        let by_bytes = e
            .suite
            .life_kb
            .is_some_and(|kb| e.out.bytes.max(e.inp.bytes) >= kb.saturating_mul(1024) / 10 * 9);
        if now < e.rekey_at && !by_bytes {
            return;
        }
        if self.ike.is_some() {
            self.start_quick(now);
        } else if self.p1.is_none() {
            // The ISAKMP SA is gone (expired, or deleted by the server):
            // a new phase 1 first, whose completion starts the Quick Mode.
            if let Some(e) = self.esp.as_mut() {
                e.rekey_started = true;
            }
            if self.start_phase1(now).is_err() {
                self.retry_rekey_later(now);
            }
        }
    }

    // --- informational ------------------------------------------------------

    fn handle_info(&mut self, hdr: &Header, data: &[u8], now: Instant) {
        let Some(ike) = &self.ike else { return };
        let iv = keys::phase2_iv(ike.hash, &ike.last_iv, hdr.mid, ike.block);
        let Ok((pt, _)) = decrypt_message(data, &ike.enc, &iv) else {
            return;
        };
        let Ok(chain) = parse_chain(hdr.next, &pt) else {
            return;
        };
        let Ok((h, rest)) = hash_first(&chain, &pt) else {
            return;
        };
        let want = ike.hash.prf(&ike.skeyid_a, &[&hdr.mid.to_be_bytes(), rest]);
        if !ct_eq(&want, h) {
            return;
        }
        self.last_rx = now;
        let cookies = ike.cookies();
        for p in &chain[1..] {
            match p.kind {
                PL_NOTIFY => {
                    let Ok(n) = payload::parse_notify(p.body) else {
                        continue;
                    };
                    match n.kind {
                        N_DPD_R_U_THERE if n.data.len() == 4 => {
                            let ack = payload::encode_notify(
                                PROTO_ISAKMP,
                                N_DPD_R_U_THERE_ACK,
                                &cookies,
                                &n.data,
                            );
                            self.send_info(&[(PL_NOTIFY, &ack)], now);
                        }
                        N_DPD_R_U_THERE_ACK if n.data.len() == 4 => {
                            let seq = u32::from_be_bytes(n.data[..].try_into().unwrap());
                            if self.dpd.as_ref().is_some_and(|d| d.seq == seq) {
                                self.dpd = None;
                            }
                        }
                        // A server refusing our first Quick Mode says why in
                        // a separate Informational; waiting out the
                        // retransmissions would only hide the reason. During
                        // a rekey the old SA still works, so we just retry.
                        k if k <= N_ERROR_MAX && self.esp.is_none() && self.qm_init.is_some() => {
                            return self.shutdown(DownReason::Failed(format!(
                                "server refused Quick Mode: {} ({k})",
                                notify_name(k)
                            )));
                        }
                        _ => {}
                    }
                }
                PL_DELETE => {
                    let Ok(d) = payload::parse_delete(p.body) else {
                        continue;
                    };
                    if d.protocol == PROTO_ISAKMP && d.spis.iter().any(|s| s[..] == cookies[..]) {
                        // The ESP SA outlives it, but without an ISAKMP SA we
                        // could neither authenticate a later DELETE nor run
                        // DPD or a rekey: negotiate a new one straight away.
                        // A server tearing everything down refuses it, and
                        // that failure takes the session down.
                        self.ike = None;
                        self.dpd = None;
                        if self.p1.is_none() && self.start_phase1(now).is_err() {
                            return self.shutdown(DownReason::Failed(
                                "ISAKMP SA deleted and a new one could not be started".into(),
                            ));
                        }
                    } else if d.protocol == PROTO_ESP {
                        for s in d.spis.iter().filter(|s| s.len() == 4) {
                            let spi = u32::from_be_bytes(s[..].try_into().unwrap());
                            if self.old_esp.as_ref().is_some_and(|(o, _)| o.out.spi == spi) {
                                self.old_esp = None;
                            }
                            if self.esp.as_ref().is_some_and(|e| e.out.spi == spi) {
                                self.send_isakmp_delete(now);
                                return self.shutdown(DownReason::PeerDeleted);
                            }
                        }
                    }
                }
                _ => {}
            }
            if self.state == State::Closed {
                return;
            }
        }
    }

    /// Send an Informational exchange: HASH(1) = prf(SKEYID_a, M-ID | N/D).
    fn send_info(&mut self, payloads: &[(u8, &[u8])], now: Instant) {
        let mid = self.random_u32(1);
        let Some(ike) = &self.ike else { return };
        let Ok((_, rest)) = build_chain(payloads) else {
            return;
        };
        let h = ike.hash.prf(&ike.skeyid_a, &[&mid.to_be_bytes(), &rest]);
        let mut all = vec![(PL_HASH, &h[..])];
        all.extend(payloads.iter().copied());
        let Ok(chain) = build_chain(&all) else { return };
        let mut iv = keys::phase2_iv(ike.hash, &ike.last_iv, mid, ike.block);
        let Ok(msg) = encrypted_message(
            ike.cky_i, ike.cky_r, EXCH_INFO, mid, chain, &ike.enc, &mut iv,
        ) else {
            return;
        };
        let dst = self.ike_dst();
        let data = self.frame(dst, msg);
        if dst == self.natt_dst {
            self.last_tx_natt = now;
        }
        self.transmits.push_back(Transmit { dst, data });
    }

    fn send_esp_delete(&mut self, inbound_spi: u32, now: Instant) {
        // A DELETE names the SPI the sender receives on (RFC 2408 §3.15).
        let spi = inbound_spi.to_be_bytes();
        let d = payload::encode_delete(PROTO_ESP, &[&spi]);
        self.send_info(&[(PL_DELETE, &d)], now);
    }

    fn send_isakmp_delete(&mut self, now: Instant) {
        let Some(ike) = &self.ike else { return };
        let cookies = ike.cookies();
        let d = payload::encode_delete(PROTO_ISAKMP, &[&cookies]);
        self.send_info(&[(PL_DELETE, &d)], now);
    }

    fn send_deletes(&mut self, isakmp: bool, now: Instant) {
        let spis: Vec<u32> = self
            .esp
            .iter()
            .map(|e| e.inp.spi)
            .chain(self.old_esp.iter().map(|(e, _)| e.inp.spi))
            .collect();
        for spi in spis {
            self.send_esp_delete(spi, now);
        }
        if isakmp {
            self.send_isakmp_delete(now);
        }
    }

    // --- DPD ----------------------------------------------------------------

    fn dpd_enabled(&self) -> Option<Duration> {
        let interval = self.cfg.dpd_interval?;
        let ike = self.ike.as_ref()?;
        (ike.peer_dpd && self.state == State::Established).then_some(interval)
    }

    fn dpd_retry(&self, tries: u32) -> Duration {
        let interval = self.cfg.dpd_interval.unwrap_or(Duration::from_secs(30));
        (self.cfg.retransmit_interval * 2u32.saturating_pow(tries.min(16))).min(interval)
    }

    fn dpd_due(&self) -> Option<Instant> {
        let interval = self.dpd_enabled()?;
        Some(match &self.dpd {
            Some(p) => (p.sent + self.dpd_retry(p.tries)).min(p.first + self.cfg.dpd_timeout),
            None => self.last_rx + interval,
        })
    }

    fn run_dpd(&mut self, now: Instant) {
        let Some(interval) = self.dpd_enabled() else {
            self.dpd = None;
            return;
        };
        let send = match &mut self.dpd {
            Some(p) if now >= p.first + self.cfg.dpd_timeout => {
                return self.shutdown(DownReason::DeadPeer);
            }
            Some(p) => {
                let due = p.sent
                    + (self.cfg.retransmit_interval * 2u32.saturating_pow(p.tries.min(16)))
                        .min(interval);
                if now >= due {
                    p.sent = now;
                    p.tries += 1;
                    Some(p.seq)
                } else {
                    None
                }
            }
            None if now >= self.last_rx + interval => {
                self.dpd_seq = self.dpd_seq.wrapping_add(1);
                self.dpd = Some(DpdProbe {
                    seq: self.dpd_seq,
                    first: now,
                    sent: now,
                    tries: 0,
                });
                Some(self.dpd_seq)
            }
            None => None,
        };
        if let Some(seq) = send {
            let cookies = self.ike.as_ref().unwrap().cookies();
            let n =
                payload::encode_notify(PROTO_ISAKMP, N_DPD_R_U_THERE, &cookies, &seq.to_be_bytes());
            self.send_info(&[(PL_NOTIFY, &n)], now);
        }
    }

    // --- ESP ----------------------------------------------------------------

    fn handle_esp(&mut self, data: &[u8], now: Instant) {
        if data.len() < 8 {
            return;
        }
        let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let sa = match (&mut self.esp, &mut self.old_esp) {
            (Some(e), _) if e.inp.spi == spi => &mut e.inp,
            (_, Some((o, _))) if o.inp.spi == spi => &mut o.inp,
            _ => return,
        };
        let Ok((next, inner)) = sa.open(data) else {
            return;
        };
        self.last_rx = now;
        self.dpd = None;
        if next == IPPROTO_NONE {
            return;
        }
        if let Some((src_port, dst_port, payload)) = parse_udp(next, &inner) {
            self.events.push_back(Event::Udp {
                src_port,
                dst_port,
                payload: payload.to_vec(),
            });
        }
        self.check_rekey(now);
    }
}

/// The lifetime an SA ends up with: the shorter of ours and what the
/// attributes say, which come in (type, duration) pairs; plus a kilobyte
/// limit if one is set.
fn negotiated_lifetime(
    attrs: &[Attr],
    type_attr: u16,
    dur_attr: u16,
    ours: Duration,
) -> (Duration, Option<u64>) {
    let mut secs = ours;
    let mut kb = None;
    let mut kind = None;
    for a in attrs {
        if a.kind == type_attr {
            kind = Some(a.value as u16);
        } else if a.kind == dur_attr {
            match kind {
                Some(LIFE_SECONDS) if a.value > 0 => secs = secs.min(Duration::from_secs(a.value)),
                Some(LIFE_KILOBYTES) if a.value > 0 => kb = Some(a.value),
                _ => {}
            }
        }
    }
    // A server proposing something absurdly short would have us rekeying in
    // a loop; one minute is the floor we accept for ourselves too.
    (secs.max(Duration::from_secs(60)), kb)
}

/// The HASH payload that must lead a Quick Mode or Informational message,
/// and the raw bytes of every payload after it, which it covers.
fn hash_first<'a>(chain: &[Payload<'_>], pt: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), Fail> {
    let h = chain
        .first()
        .filter(|p| p.kind == PL_HASH)
        .ok_or(Fail::Ignore)?;
    let end = chain.last().unwrap().end;
    Ok((&pt[h.start + 4..h.end], &pt[h.end..end]))
}

/// An unencrypted message.
fn plain_message(
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    exchange: u8,
    mid: u32,
    chain: (u8, Vec<u8>),
) -> Vec<u8> {
    let (next, body) = chain;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    Header {
        cky_i,
        cky_r,
        next,
        exchange,
        flags: 0,
        mid,
        len: (HEADER_LEN + body.len()) as u32,
    }
    .write(&mut out);
    out.extend_from_slice(&body);
    out
}

/// An encrypted message. The payloads are zero-padded to the block size,
/// which every implementation accepts, and `iv` advances to the last
/// ciphertext block for the next message of the exchange.
pub(crate) fn encrypted_message(
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    exchange: u8,
    mid: u32,
    chain: (u8, Vec<u8>),
    enc: &CipherKey,
    iv: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let (next, mut body) = chain;
    let bs = enc.block_len();
    let padded = body.len().div_ceil(bs) * bs;
    body.resize(padded, 0);
    enc.encrypt(iv, &mut body)?;
    iv.clear();
    iv.extend_from_slice(&body[padded - bs..]);
    let mut out = Vec::with_capacity(HEADER_LEN + padded);
    Header {
        cky_i,
        cky_r,
        next,
        exchange,
        flags: FLAG_ENCRYPTED,
        mid,
        len: (HEADER_LEN + padded) as u32,
    }
    .write(&mut out);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypt the body of an encrypted message (header included in `data`).
/// Returns the plaintext and the IV for the next message; the caller commits
/// that IV only once the contents authenticate.
pub(crate) fn decrypt_message(
    data: &[u8],
    enc: &CipherKey,
    iv: &[u8],
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let bs = enc.block_len();
    let ct = &data[HEADER_LEN..];
    if ct.is_empty() || !ct.len().is_multiple_of(bs) {
        return Err(invalid("encrypted message is not block aligned"));
    }
    let next_iv = ct[ct.len() - bs..].to_vec();
    let mut pt = ct.to_vec();
    enc.decrypt(iv, &mut pt)?;
    Ok((pt, next_iv))
}
