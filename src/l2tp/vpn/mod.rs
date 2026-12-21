//! The L2TP/IPsec VPN client: IPsec, L2TP and PPP as one L3 device. The
//! documentation is on [`Vpn`]; this module is private.

#[cfg(feature = "ipsec")]
mod transport;

// The spec builder's tests reuse the fake server.
#[cfg(test)]
pub(crate) mod tests;

#[cfg(feature = "ipsec")]
pub use transport::IpsecTransport;

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread::ThreadId;
use std::time::Duration;

use super::{Client, Config, State as L2tpState, UdpTransport};
use crate::iface::{L3Device, L3Handler, RouteChanges};
use crate::ppp::{LinkInfo, Ppp, PppConfig, PppState};
use crate::time::Instant;
use crate::{DeviceStats, IpPrefix, Packet, Result};

/// Configuration of a [`Vpn`].
///
/// [`VpnConfig::new`] takes the server and the PPP credentials; the rest
/// has defaults. Without an IPsec configuration (`psk`, `ipsec`: the
/// `ipsec` feature) L2TP runs over plain UDP.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VpnConfig {
    /// The server: a host name, resolved again on every attempt, or an IP
    /// address. No port: see [`l2tp_port`](Self::l2tp_port) and the IPsec
    /// configuration's.
    pub server: String,
    /// The server's L2TP UDP port for plain L2TP. Default 1701. Over IPsec
    /// the port is the SA's (`ipsec::Config::protected_port`).
    pub l2tp_port: u16,
    /// IPsec in front of L2TP. Its `server` address is replaced by the
    /// resolved [`server`](Self::server) on each attempt, keeping its port
    /// (500); everything else is used as given. `None` (the default) runs
    /// plain L2TP.
    #[cfg(feature = "ipsec")]
    pub ipsec: Option<crate::ipsec::Config>,
    /// The L2TP tunnel: host name, tunnel secret, timers.
    pub l2tp: Config,
    /// The PPP link: username, password, allowed authentication protocols.
    pub ppp: PppConfig,
    /// How long one attempt may take to bring PPP up, IPsec and L2TP
    /// included. Default 30 s.
    pub connect_timeout: Duration,
    /// Reconnect after the link goes down or an attempt fails. Default on.
    pub reconnect: bool,
    /// Wait before the first retry; doubles with each failure in a row.
    /// Default 1 s.
    pub backoff_min: Duration,
    /// Cap on the doubling wait. Default 60 s.
    pub backoff_max: Duration,
    /// How long IPCP may stay down on a link that was up before the link
    /// counts as failed: the stack is torn down and reconnected. The peer
    /// may close IPCP alone, to renumber us, say, and PPP negotiates it
    /// again; this bounds the wait for that. Default 10 s.
    pub ipcp_grace: Duration,
}

setters! {
    VpnConfig {
        into server: String;
        set l2tp_port: u16;
        set l2tp: Config;
        set ppp: PppConfig;
        set connect_timeout: Duration;
        set reconnect: bool;
        set backoff_min: Duration;
        set backoff_max: Duration;
        set ipcp_grace: Duration;
    }
}

#[cfg(feature = "ipsec")]
setters! {
    VpnConfig {
        some ipsec: crate::ipsec::Config;
    }
}

impl VpnConfig {
    /// A VPN to `server`, authenticating PPP as `username` with `password`.
    pub fn new(
        server: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        VpnConfig {
            server: server.into(),
            l2tp_port: super::DEFAULT_PORT,
            #[cfg(feature = "ipsec")]
            ipsec: None,
            l2tp: Config::new("pktkit"),
            ppp: PppConfig::new(username, password),
            connect_timeout: Duration::from_secs(30),
            reconnect: true,
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            ipcp_grace: Duration::from_secs(10),
        }
    }

    /// Run L2TP over IPsec authenticated with the pre-shared key `psk`:
    /// sets the key of the [`ipsec`](Self::ipsec) configuration, creating
    /// a default one if there is none.
    #[cfg(feature = "ipsec")]
    #[must_use]
    pub fn psk(mut self, psk: impl Into<Vec<u8>>) -> Self {
        let psk = psk.into();
        match &mut self.ipsec {
            Some(c) => c.psk = psk,
            None => {
                let placeholder = SocketAddr::from(([0, 0, 0, 0], 500));
                self.ipsec = Some(crate::ipsec::Config::new(placeholder, psk));
            }
        }
        self
    }
}

/// Where a [`Vpn`] stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VpnState {
    /// Not started.
    Idle,
    /// An attempt is under way: IPsec, L2TP or PPP negotiating.
    Connecting,
    /// PPP is open: IPv4 packets flow.
    Up,
    /// Waiting out the backoff before the next attempt.
    Waiting,
    /// Closed, or down for good with reconnecting off. Terminal.
    Closed,
}

type UpFn = Arc<dyn Fn(&LinkInfo) + Send + Sync>;
type DownFn = Arc<dyn Fn(&str) + Send + Sync>;

/// What carries L2TP for one attempt, so tear-down can close it.
enum Lower {
    Udp(Arc<UdpTransport>),
    #[cfg(feature = "ipsec")]
    Ipsec(Arc<crate::ipsec::Client>),
}

/// One attempt's L2TP client and what it runs over.
struct Session {
    generation: u64,
    l2tp: Arc<Client>,
    lower: Lower,
}

/// Where the current session lives. PPP's output finds it here, the
/// goodbyes of a session being torn down included, so tear-down can run on
/// a thread of its own without the VPN.
type Slot = Arc<Mutex<Option<Arc<Session>>>>;

/// The tear-downs still saying goodbye, on threads of their own.
#[derive(Debug, Default)]
struct Teardowns {
    running: Mutex<usize>,
    /// Signalled with `running` whenever one ends, and on `disconnect`.
    cv: Condvar,
}

impl Teardowns {
    fn idle(&self) -> bool {
        *lock(&self.running) == 0
    }

    /// Wait until none is running, or until `deadline`. Returns whether
    /// none is.
    fn wait_idle(&self, deadline: Instant) -> bool {
        let mut n = lock(&self.running);
        while *n > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            n = self
                .cv
                .wait_timeout(n, crate::time::wait_slice(deadline - now))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

/// A link change PPP reported, for the supervisor to pass on to the
/// callbacks.
#[derive(Debug)]
enum Event {
    Up(LinkInfo),
    Down(String),
}

#[derive(Debug)]
struct Ctl {
    state: VpnState,
    started: bool,
    closed: bool,
    /// Bumped for every attempt: callbacks from an older one are ignored.
    generation: u64,
    /// Why the current attempt's session ended, once it has.
    down: Option<String>,
    /// What PPP has, as soon as it has it.
    link: Option<LinkInfo>,
    last_error: Option<String>,
    /// Attempts that failed to bring the link up, for `connect`.
    failures: u64,
    /// The supervisor thread while it runs. User callbacks run there only,
    /// so a `disconnect` from it is one from a callback, which must not
    /// wait for the thread it is on.
    supervisor: Option<ThreadId>,
    /// Link changes not yet reported to the callbacks, oldest first.
    events: VecDeque<Event>,
    /// The link the callbacks were last told came up, until they are told
    /// it went down: every `on_up` is paired with one `on_down`.
    reported: Option<LinkInfo>,
    /// The supervisor is running user callbacks.
    dispatching: bool,
    /// Since when IPCP has been down on this attempt's link, after it was
    /// up: past [`VpnConfig::ipcp_grace`] the attempt has failed.
    ipcp_down_since: Option<Instant>,
}

/// An L2TP/IPsec (or plain L2TP) VPN client as one L3 device.
///
/// It stacks the three layers a VPN client needs: IPsec (with the `ipsec`
/// feature, when a PSK is configured), the L2TP tunnel and session, and
/// PPP. It runs them on a background thread, brings them back up after a
/// failure with exponential backoff, and implements [`L3Device`] over the
/// PPP link, so it plugs into a NAT, a hub or a `vclient` like any other
/// device. The device stays the same object across reconnections; only
/// the address IPCP assigns may change (see [`on_up`](Self::on_up)).
///
/// ```no_run
/// use pktkit::l2tp::{Vpn, VpnConfig};
/// use std::time::Duration;
/// # fn main() -> std::io::Result<()> {
/// // With the `ipsec` feature, `.psk("...")` runs L2TP over IPsec;
/// // without a PSK it is plain L2TP over UDP.
/// let cfg = VpnConfig::new("vpn.example.com", "alice", "password");
/// let vpn = Vpn::new(cfg);
/// vpn.on_up(|link| println!("up: {} (DNS {:?})", link.local, link.dns));
/// let link = vpn.connect(Duration::from_secs(30))?;
/// // ... connect `vpn` to the rest of the network ...
/// vpn.disconnect();
/// # Ok(()) }
/// ```
///
/// Tear-down runs both ways. When PPP ends (the server terminated it,
/// authentication failed, keepalives went unanswered) the L2TP tunnel is
/// closed and then the IPsec SA deleted; when IPsec or L2TP goes down, PPP
/// is told its lower layer is gone. Either way the next attempt starts
/// afresh from IPsec.
///
/// The background thread [`start`](Self::start) runs keeps the VPN alive
/// until [`disconnect`](Self::disconnect): dropping the last `Arc`
/// elsewhere does not stop it.
///
/// [`disconnect`](Self::disconnect) does not wait for the server to
/// acknowledge the goodbyes: those carry on in the background, retransmitted
/// for a few seconds at most, and the tunnel's resources go once they are
/// done. [`disconnect_and_wait`](Self::disconnect_and_wait) waits for them.
pub struct Vpn {
    cfg: VpnConfig,
    ppp: Arc<Ppp>,
    session: Slot,
    ctl: Mutex<Ctl>,
    /// Signalled with `ctl` on every change to it.
    cv: Condvar,
    up_fns: Mutex<Vec<UpFn>>,
    down_fns: Mutex<Vec<DownFn>>,
    /// Set by `disconnect`, for the IPsec handshake to give up on: it
    /// cannot wait on `ctl`.
    cancel: AtomicBool,
    teardowns: Arc<Teardowns>,
}

impl fmt::Debug for Vpn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = self.lock_ctl();
        f.debug_struct("Vpn")
            .field("server", &self.cfg.server)
            .field("state", &c.state)
            .field("link", &c.link)
            .field("last_error", &c.last_error)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// How long a graceful tear-down waits for each layer's goodbye to be
/// acknowledged before cutting it.
const GOODBYE_WAIT: Duration = Duration::from_secs(3);

impl Vpn {
    /// A VPN that has not started: register callbacks and connect it to
    /// the network, then [`start`](Self::start) or
    /// [`connect`](Self::connect).
    pub fn new(cfg: VpnConfig) -> Arc<Vpn> {
        let ppp = Ppp::new(cfg.ppp.clone());
        let vpn = Arc::new(Vpn {
            cfg,
            ppp,
            session: Slot::default(),
            ctl: Mutex::new(Ctl {
                state: VpnState::Idle,
                started: false,
                closed: false,
                generation: 0,
                down: None,
                link: None,
                last_error: None,
                failures: 0,
                supervisor: None,
                events: VecDeque::new(),
                reported: None,
                dispatching: false,
                ipcp_down_since: None,
            }),
            cv: Condvar::new(),
            up_fns: Mutex::new(Vec::new()),
            down_fns: Mutex::new(Vec::new()),
            cancel: AtomicBool::new(false),
            teardowns: Arc::default(),
        });
        vpn.wire_ppp();
        vpn
    }

    /// PPP outlives the sessions: its callbacks find the current one.
    fn wire_ppp(self: &Arc<Self>) {
        // The slot, not the VPN: a tear-down that outlives the VPN still
        // gets its LCP Terminate-Request out.
        let slot = self.session.clone();
        self.ppp.set_lower_output(move |frame| {
            let s = lock(&slot).clone();
            if let Some(s) = s {
                // A lost frame is PPP's to retransmit, or TCP's.
                let _ = s.l2tp.send_ppp(frame);
            }
        });
        // These run on whichever thread fed PPP, its own included; user
        // callbacks must not, as they may call back in (see `dispatch`), so
        // they queue the change for the supervisor.
        let w = Arc::downgrade(self);
        self.ppp.on_up(move |info| {
            let Some(v) = w.upgrade() else { return };
            let mut c = v.lock_ctl();
            c.link = Some(info.clone());
            c.ipcp_down_since = None;
            c.events.push_back(Event::Up(info.clone()));
            v.cv.notify_all();
        });
        let w = Arc::downgrade(self);
        self.ppp.on_down(move || {
            let Some(v) = w.upgrade() else { return };
            let reason = v.lock_ctl().down.clone();
            // Without a reason of its own, PPP's: an IPCP that closed alone
            // leaves none.
            let reason = reason
                .or_else(|| v.ppp.last_error())
                .unwrap_or_else(|| "ppp: IPCP down".to_string());
            let mut c = v.lock_ctl();
            c.link = None;
            if c.state == VpnState::Up {
                c.state = VpnState::Connecting;
            }
            c.ipcp_down_since.get_or_insert_with(Instant::now);
            c.events.push_back(Event::Down(reason));
            v.cv.notify_all();
        });
        let w = Arc::downgrade(self);
        self.ppp.on_finished(move || {
            let Some(v) = w.upgrade() else { return };
            let Some(s) = v.current() else { return };
            let why = v
                .ppp
                .last_error()
                .unwrap_or_else(|| "PPP link finished".to_string());
            v.signal_down(s.generation, format!("ppp: {why}"));
            // PPP is over, so is the call that carried it; the IPsec SA
            // goes once L2TP has said goodbye (see `teardown`).
            let _ = s.l2tp.close();
        });
    }

    fn lock_ctl(&self) -> MutexGuard<'_, Ctl> {
        lock(&self.ctl)
    }

    fn current(&self) -> Option<Arc<Session>> {
        lock(&self.session).clone()
    }

    /// Record that attempt `generation` lost its session, keeping the
    /// first reason.
    fn signal_down(&self, generation: u64, why: String) {
        let mut c = self.lock_ctl();
        if c.generation == generation && c.down.is_none() {
            c.down = Some(why);
            self.cv.notify_all();
        }
    }

    /// Call `f` each time the link comes up, with the address, peer, DNS
    /// servers and MTU IPCP settled on. Callbacks accumulate; if the link
    /// is up already, `f` is also called at once, on the caller's thread.
    ///
    /// Otherwise callbacks run on the VPN's background thread, one at a
    /// time and in order, before [`connect`](Self::connect) or
    /// [`wait_up`](Self::wait_up) return the link: what they set up (a
    /// NAT's address, DNS servers) is in place by then. Keep them short:
    /// the VPN waits for them. They may call anything on the VPN, including
    /// [`disconnect`](Self::disconnect), which from a callback returns at
    /// once and leaves the tear-down to the background thread for when the
    /// callback returns. Every `on_up` call is followed by one to the
    /// [`on_down`](Self::on_down) callbacks once that link is gone, even if
    /// the VPN was closed meanwhile; no `on_up` callback starts after
    /// `disconnect` was called.
    pub fn on_up(&self, f: impl Fn(&LinkInfo) + Send + Sync + 'static) {
        let f: UpFn = Arc::new(f);
        // Registration and `report_up` both hold `up_fns` while they look
        // at `reported`: a callback registered meanwhile runs exactly once,
        // from here or from there.
        let link = {
            let mut fns = lock(&self.up_fns);
            fns.push(f.clone());
            self.lock_ctl().reported.clone()
        };
        if let Some(link) = link {
            f(&link);
        }
    }

    /// Call `f` with a reason each time a link that was up goes down, IPCP
    /// alone included: the address is no longer valid. Callbacks
    /// accumulate; they run like [`on_up`](Self::on_up)'s.
    pub fn on_down(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        lock(&self.down_fns).push(Arc::new(f));
    }

    /// Where the VPN stands.
    pub fn state(&self) -> VpnState {
        self.lock_ctl().state
    }

    /// The link's configuration while it is up.
    pub fn link_info(&self) -> Option<LinkInfo> {
        self.lock_ctl().link.clone()
    }

    /// Why the last attempt failed or the last session ended.
    pub fn last_error(&self) -> Option<String> {
        self.lock_ctl().last_error.clone()
    }

    /// The PPP link the device sends on.
    pub fn ppp(&self) -> &Arc<Ppp> {
        &self.ppp
    }

    /// The current session's L2TP client, while there is one.
    pub fn l2tp(&self) -> Option<Arc<Client>> {
        self.current().map(|s| s.l2tp.clone())
    }

    /// The current session's IPsec client, while there is one.
    #[cfg(feature = "ipsec")]
    pub fn ipsec(&self) -> Option<Arc<crate::ipsec::Client>> {
        match &self.current()?.lower {
            Lower::Ipsec(c) => Some(c.clone()),
            Lower::Udp(_) => None,
        }
    }

    /// Start connecting on a background thread, and keep reconnecting
    /// (unless [`VpnConfig::reconnect`] is off) until
    /// [`disconnect`](Self::disconnect). Returns at once; watch
    /// [`on_up`](Self::on_up), or [`wait_up`](Self::wait_up). Calling it
    /// again does nothing.
    pub fn start(self: &Arc<Self>) -> Result<()> {
        {
            let mut c = self.lock_ctl();
            if c.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "vpn closed"));
            }
            if c.started {
                return Ok(());
            }
            c.started = true;
            c.state = VpnState::Connecting;
        }
        let me = self.clone();
        std::thread::Builder::new()
            .name("pktkit-vpn".into())
            .spawn(move || me.run())
            .map(|_| ())
            .inspect_err(|_| {
                let mut c = self.lock_ctl();
                c.started = false;
                c.state = VpnState::Idle;
            })
    }

    /// [`start`](Self::start), then wait for the link to come up. Fails
    /// with the reason if the first attempt that ends after the call
    /// fails (reconnecting, if on, carries on in the background), or with
    /// `TimedOut` after `timeout`.
    pub fn connect(self: &Arc<Self>, timeout: Duration) -> Result<LinkInfo> {
        let failures = self.lock_ctl().failures;
        self.start()?;
        self.wait(timeout, Some(failures))
    }

    /// Wait up to `timeout` for the link to be up, through as many attempts
    /// as that takes. Fails at once once the VPN is closed, or when called
    /// from an [`on_up`](Self::on_up) or [`on_down`](Self::on_down)
    /// callback, which the link waits for.
    pub fn wait_up(&self, timeout: Duration) -> Result<LinkInfo> {
        self.wait(timeout, None)
    }

    fn wait(&self, timeout: Duration, failures: Option<u64>) -> Result<LinkInfo> {
        let deadline = Instant::now() + timeout;
        let mut c = self.lock_ctl();
        if c.supervisor == Some(std::thread::current().id()) {
            // The link is up for `wait` only once the callbacks have
            // returned: from one, it would always time out.
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "waiting for the vpn from one of its callbacks",
            ));
        }
        loop {
            // Closed first: the link stays up for a moment after
            // `disconnect`, while the background thread gets to it.
            if c.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "vpn closed"));
            }
            if let (VpnState::Up, Some(link)) = (c.state, &c.link) {
                return Ok(link.clone());
            }
            if failures.is_some_and(|n| c.failures > n) || c.state == VpnState::Closed {
                let why = c.last_error.clone().unwrap_or_else(|| "vpn closed".into());
                return Err(io::Error::new(io::ErrorKind::NotConnected, why));
            }
            let now = Instant::now();
            if now >= deadline {
                let mut msg = "vpn not up in time".to_string();
                if let Some(e) = &c.last_error {
                    msg.push_str(&format!(" (last error: {e})"));
                }
                return Err(io::Error::new(io::ErrorKind::TimedOut, msg));
            }
            c = self
                .cv
                .wait_timeout(c, crate::time::wait_slice(deadline - now))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Close the link gracefully (LCP Terminate, then L2TP CDN and
    /// StopCCN, then the IPsec DELETEs) and stop reconnecting. Idempotent.
    ///
    /// Waits for the [`on_down`](Self::on_down) callbacks of a link that
    /// was up, and for the goodbyes to be sent, but not for the server to
    /// acknowledge them: a background thread retransmits them as the
    /// protocols want, for a few seconds at most, then closes the sockets
    /// and deletes the SAs (see
    /// [`disconnect_and_wait`](Self::disconnect_and_wait)). An attempt
    /// under way, IPsec handshake included, is cut short. No callback runs
    /// after it returns, and the [packet handler](L3Device::set_handler)
    /// is given no further packets. Called from a callback, it only asks
    /// for all that and returns at once.
    ///
    /// It is safe from the packet handler too, where it returns as
    /// promptly: the goodbyes' answers arrive on that handler's thread,
    /// which is why nothing here waits for them.
    ///
    /// [`L3Device::close`] does the same.
    pub fn disconnect(&self) {
        self.cancel.store(true, Ordering::Release);
        let mut c = self.lock_ctl();
        if !c.closed {
            c.closed = true;
            self.cv.notify_all();
            // The background thread may be waiting for a tear-down, which
            // it now leaves to finish alone.
            let _g = lock(&self.teardowns.running);
            self.teardowns.cv.notify_all();
            if !c.started {
                c.state = VpnState::Closed;
                return;
            }
        }
        if !c.started || c.supervisor == Some(std::thread::current().id()) {
            return;
        }
        if c.state == VpnState::Connecting {
            drop(c);
            // A tunnel still being set up would hold the background thread
            // until `connect_timeout`; closing it ends the wait at once. Once
            // established, the background thread says goodbye itself.
            if let Some(s) = self.current()
                && s.l2tp.state() != L2tpState::Established
            {
                let _ = s.l2tp.close();
            }
            c = self.lock_ctl();
        }
        // The background thread reports a link that was up as down as soon
        // as it sees `closed`; past this point no callback runs.
        while c.dispatching || c.reported.is_some() {
            c = self.cv.wait(c).unwrap_or_else(|e| e.into_inner());
        }
        // Then it hands the tear-down to a thread of its own and stops. Only
        // a host name being resolved could hold it up: bounded, all the
        // same.
        let deadline = Instant::now() + GOODBYE_WAIT * 3;
        while c.state != VpnState::Closed {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            c = self
                .cv
                .wait_timeout(c, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// [`disconnect`](Self::disconnect), then wait up to `timeout` for the
    /// goodbyes to be acknowledged (or given up on) and the tunnel's
    /// sockets and threads to be gone. Returns whether they are.
    ///
    /// A server that does not answer holds it for a few seconds: L2TP
    /// retransmits StopCCN for a while (RFC 2661 §5.7). It returns `false`
    /// at once from a callback, which the tear-down waits for; from the
    /// packet handler, whose thread carries the answers, it waits out
    /// `timeout` or the retransmissions.
    pub fn disconnect_and_wait(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        self.disconnect();
        {
            let c = self.lock_ctl();
            if c.started && (c.state != VpnState::Closed || c.supervisor.is_some()) {
                // From a callback: nothing has been torn down yet.
                return false;
            }
        }
        self.teardowns.wait_idle(deadline)
    }

    /// The background thread: attempt, hold, tear down, back off, again.
    fn run(self: Arc<Self>) {
        self.lock_ctl().supervisor = Some(std::thread::current().id());
        let mut delay = self.cfg.backoff_min;
        loop {
            let generation = {
                let mut c = self.lock_ctl();
                if c.closed {
                    break;
                }
                c.generation += 1;
                c.down = None;
                c.ipcp_down_since = None;
                c.state = VpnState::Connecting;
                self.cv.notify_all();
                c.generation
            };
            let mut graceful = false;
            match self.attempt(generation) {
                Ok(()) => {
                    delay = self.cfg.backoff_min;
                    graceful = self.hold();
                    let mut c = self.lock_ctl();
                    if let Some(why) = c.down.clone() {
                        c.last_error = Some(why);
                    }
                }
                Err(e) => {
                    // Recorded as the session's end too, so that a link
                    // coming up this late is not reported.
                    self.signal_down(generation, e.to_string());
                    let mut c = self.lock_ctl();
                    c.last_error = Some(e.to_string());
                    c.failures += 1;
                    self.cv.notify_all();
                }
            }
            // Users hear of the link's end before the goodbyes, which may
            // take seconds.
            self.end_reports();
            let closed = self.lock_ctl().closed;
            self.teardown(closed || graceful);
            // What tear-down queued: a down already reported.
            self.dispatch();
            let mut c = self.lock_ctl();
            if c.closed || !self.cfg.reconnect {
                break;
            }
            c.state = VpnState::Waiting;
            self.cv.notify_all();
            let deadline = Instant::now() + delay;
            while !c.closed {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                c = self
                    .cv
                    .wait_timeout(c, deadline - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            delay = (delay * 2).min(self.cfg.backoff_max.max(self.cfg.backoff_min));
        }
        let mut c = self.lock_ctl();
        c.state = VpnState::Closed;
        c.link = None;
        c.supervisor = None;
        self.cv.notify_all();
    }

    /// Supervisor: report queued link changes and wait until `step` is
    /// done, or until the time it names, then ask it again.
    fn supervise<R>(&self, mut step: impl FnMut(&mut Ctl, Instant) -> Step<R>) -> R {
        loop {
            self.dispatch();
            let mut c = self.lock_ctl();
            // Checked under the lock the queue is filled under: nothing is
            // missed between here and the wait.
            if !c.events.is_empty() {
                continue;
            }
            let now = Instant::now();
            match step(&mut c, now) {
                Step::Done(r) => return r,
                Step::Until(Some(t)) => {
                    let slice = crate::time::wait_slice(t.saturating_duration_since(now));
                    drop(self.cv.wait_timeout(c, slice));
                }
                Step::Until(None) => drop(self.cv.wait(c)),
            }
        }
    }

    /// Supervisor: hold the session while it is up, until it ends, the VPN
    /// is closed, or IPCP has been down longer than the grace period.
    /// Returns whether the session ended that last way: PPP is still up,
    /// worth a goodbye.
    fn hold(&self) -> bool {
        let grace = self.cfg.ipcp_grace;
        self.supervise(|c, now| {
            if c.closed || c.down.is_some() {
                return Step::Done(false);
            }
            let Some(since) = c.ipcp_down_since else {
                return Step::Until(None);
            };
            match since.checked_add(grace) {
                Some(end) if now >= end => {
                    c.down = Some(format!("ppp: IPCP down for more than {grace:?}"));
                    Step::Done(true)
                }
                end => Step::Until(end),
            }
        })
    }

    /// Supervisor: run the callbacks for the queued link changes.
    fn dispatch(&self) {
        loop {
            let ev = self.lock_ctl().events.pop_front();
            match ev {
                None => return,
                Some(Event::Up(info)) => self.report_up(info),
                Some(Event::Down(why)) => self.report_down(why),
            }
        }
    }

    /// Supervisor: the session is over; if the callbacks were told of a
    /// link, tell them it is gone.
    fn end_reports(&self) {
        self.dispatch();
        let why = {
            let c = self.lock_ctl();
            if c.reported.is_none() {
                return;
            }
            c.down.clone().unwrap_or_else(|| "closed locally".into())
        };
        self.report_down(why);
    }

    fn report_up(&self, info: LinkInfo) {
        let fns = {
            let fns = lock(&self.up_fns);
            let mut c = self.lock_ctl();
            // Up after the session ended, or after `disconnect`: the link is
            // as good as gone, and must not be announced.
            if c.closed || c.down.is_some() {
                return;
            }
            c.reported = Some(info.clone());
            c.dispatching = true;
            fns.clone()
        };
        let _done = Dispatching(self);
        for f in fns {
            // A panicking callback must not take the supervisor with it:
            // nothing would tear down or reconnect, and `disconnect` would
            // wait for a report that never comes.
            let _ = catch_unwind(AssertUnwindSafe(|| f(&info)));
        }
        // Only now is the link up for `connect`: what the callbacks set up
        // is in place when it returns.
        let mut c = self.lock_ctl();
        if !c.closed && c.down.is_none() && c.link.is_some() {
            c.state = VpnState::Up;
        }
    }

    fn report_down(&self, why: String) {
        let fns = {
            let fns = lock(&self.down_fns);
            let mut c = self.lock_ctl();
            // PPP's down after the supervisor already reported the end,
            // or for a link never reported up.
            if c.reported.take().is_none() {
                return;
            }
            c.dispatching = true;
            fns.clone()
        };
        let _done = Dispatching(self);
        for f in fns {
            let _ = catch_unwind(AssertUnwindSafe(|| f(&why)));
        }
    }

    /// Bring up IPsec, L2TP and PPP. On success the session is installed
    /// and PPP is open; on failure whatever came up is left for `teardown`.
    fn attempt(self: &Arc<Self>, generation: u64) -> Result<()> {
        let deadline = Instant::now() + self.cfg.connect_timeout;
        let session = self.open_session(generation)?;
        *lock(&self.session) = Some(session.clone());
        // After installing the session: a `disconnect` either sees it, and
        // closes it, or set `closed` before this.
        if self.lock_ctl().closed {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "vpn closed"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        session.l2tp.connect(left)?;
        self.ppp.start();
        self.supervise(|c, now| {
            if c.closed {
                return Step::Done(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "vpn closed",
                )));
            }
            if let Some(why) = &c.down {
                return Step::Done(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    why.clone(),
                )));
            }
            // Up, and reported: the session holds from here on, through
            // an IPCP that may already have gone down again (see `hold`).
            if c.reported.is_some() || c.ipcp_down_since.is_some() {
                return Step::Done(Ok(()));
            }
            if now >= deadline {
                return Step::Done(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ppp: link not up in time",
                )));
            }
            Step::Until(Some(deadline))
        })
    }

    /// Resolve the server and set up what carries L2TP, IPsec included,
    /// with an L2TP client on it that has not started yet.
    fn open_session(self: &Arc<Self>, generation: u64) -> Result<Arc<Session>> {
        #[cfg(feature = "ipsec")]
        if let Some(icfg) = &self.cfg.ipsec {
            let ip = resolve(&self.cfg.server)?;
            let mut icfg = icfg.clone();
            icfg.server = SocketAddr::new(ip, icfg.server.port());
            let (local, remote) = IpsecTransport::ports_of(&icfg);
            let ipsec = crate::ipsec::Client::connect_cancellable(icfg, &self.cancel)?;
            let w = Arc::downgrade(self);
            ipsec.on_down(move |why| {
                if let Some(v) = w.upgrade() {
                    // The reason first, so that `on_down` callbacks get it.
                    v.signal_down(generation, format!("ipsec: {why}"));
                    v.ppp.lower_down();
                }
            });
            let transport = IpsecTransport::new(ipsec.clone(), local, remote);
            let l2tp = Client::new(self.cfg.l2tp.clone(), transport.clone());
            transport.attach(&l2tp);
            return Ok(self.wire_session(generation, l2tp, Lower::Ipsec(ipsec)));
        }
        let ip = resolve(&self.cfg.server)?;
        let server = SocketAddr::new(ip, self.cfg.l2tp_port);
        let local = self.cfg.l2tp.local_addr.unwrap_or(match server {
            SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        });
        let transport = UdpTransport::bind(local, server)?;
        let l2tp = Client::new(self.cfg.l2tp.clone(), transport.clone());
        transport.spawn_reader(&l2tp)?;
        Ok(self.wire_session(generation, l2tp, Lower::Udp(transport)))
    }

    fn wire_session(
        self: &Arc<Self>,
        generation: u64,
        l2tp: Arc<Client>,
        lower: Lower,
    ) -> Arc<Session> {
        let ppp: Weak<Ppp> = Arc::downgrade(&self.ppp);
        l2tp.set_ppp_handler(move |frame| {
            if let Some(p) = ppp.upgrade() {
                p.input_frame(frame);
            }
        });
        let w = Arc::downgrade(self);
        l2tp.set_on_down(move |why| {
            if let Some(v) = w.upgrade() {
                v.signal_down(generation, format!("l2tp: {why}"));
                v.ppp.lower_down();
            }
        });
        Arc::new(Session {
            generation,
            l2tp,
            lower,
        })
    }

    /// Take the current session down, top to bottom. `graceful` says
    /// goodbye at each layer first; otherwise only what is still alive
    /// below gets one.
    ///
    /// The goodbyes run on a thread of their own, as their answers may
    /// arrive on the thread of a packet handler that is waiting in
    /// `disconnect`. Reconnecting waits for them, as PPP is shared and must
    /// be down before the next attempt; a closed VPN leaves them be.
    fn teardown(&self, graceful: bool) {
        let ppp_goodbye = graceful && !matches!(self.ppp.state(), PppState::Dead);
        // Either way IP stops flowing here, before `disconnect` returns.
        if ppp_goodbye {
            Ppp::close(&self.ppp);
        } else {
            self.ppp.lower_down();
        }
        let bye = Goodbye {
            ppp: self.ppp.clone(),
            slot: self.session.clone(),
            session: self.current(),
            ppp_goodbye,
            teardowns: self.teardowns.clone(),
        };
        *lock(&self.teardowns.running) += 1;
        let job = bye.clone();
        let spawned = std::thread::Builder::new()
            .name("pktkit-vpn-bye".into())
            .spawn(move || job.run());
        match spawned {
            Ok(_) => loop {
                if self.teardowns.idle() || self.lock_ctl().closed {
                    break;
                }
                // `disconnect` signals this condvar too, but not under the
                // lock the check above took: wait in slices.
                let n = lock(&self.teardowns.running);
                if *n > 0 {
                    drop(self.teardowns.cv.wait_timeout(n, Duration::from_millis(20)));
                }
            },
            Err(_) => bye.run(),
        }
        self.lock_ctl().link = None;
    }
}

/// One session's goodbyes, and the release of what carried it. Holds
/// nothing of the VPN's but PPP and the session slot, so a VPN dropped
/// meanwhile is freed.
#[derive(Clone)]
struct Goodbye {
    ppp: Arc<Ppp>,
    slot: Slot,
    session: Option<Arc<Session>>,
    /// PPP was sent an LCP Terminate-Request: wait for its answer.
    ppp_goodbye: bool,
    teardowns: Arc<Teardowns>,
}

impl Goodbye {
    fn run(self) {
        // Counted down however this ends.
        struct Done(Arc<Teardowns>);
        impl Drop for Done {
            fn drop(&mut self) {
                *lock(&self.0.running) -= 1;
                self.0.cv.notify_all();
            }
        }
        let _done = Done(self.teardowns.clone());
        if self.ppp_goodbye {
            wait_for(GOODBYE_WAIT, || self.ppp.state() == PppState::Dead);
        }
        self.ppp.lower_down();
        let Some(s) = self.session else { return };
        let lower_alive = match &s.lower {
            Lower::Udp(_) => true,
            #[cfg(feature = "ipsec")]
            Lower::Ipsec(c) => c.state() != crate::ipsec::State::Closed,
        };
        let _ = s.l2tp.close();
        if lower_alive {
            // RFC 2661 §5.7: StopCCN is retransmitted until acknowledged;
            // L2TP's own timer does that meanwhile.
            wait_for(GOODBYE_WAIT, || {
                matches!(s.l2tp.state(), L2tpState::Closed | L2tpState::Idle)
            });
        }
        match &s.lower {
            Lower::Udp(t) => t.close(),
            #[cfg(feature = "ipsec")]
            Lower::Ipsec(c) => c.close(),
        }
        let mut slot = lock(&self.slot);
        if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &s)) {
            *slot = None;
        }
    }
}

/// What a [`Vpn::supervise`] step decided.
enum Step<R> {
    Done(R),
    /// Ask again once something changes, or at this time.
    Until(Option<Instant>),
}

/// Clears [`Ctl::dispatching`] when the callbacks are done, panicking or
/// not.
struct Dispatching<'a>(&'a Vpn);

impl Drop for Dispatching<'_> {
    fn drop(&mut self) {
        self.0.lock_ctl().dispatching = false;
        self.0.cv.notify_all();
    }
}

/// Poll `done` until it holds or `limit` passes.
fn wait_for(limit: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The server's address: an IP literal as is, otherwise the first IPv4
/// address the host resolver gives (L2TP/IPsec servers are overwhelmingly
/// IPv4), or the first of any family.
fn resolve(host: &str) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let addrs: Vec<SocketAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|e| io::Error::new(e.kind(), format!("resolving {host}: {e}")))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .map(SocketAddr::ip)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("resolving {host}: no addresses"),
            )
        })
}

impl Drop for Vpn {
    fn drop(&mut self) {
        // Only reached once the background thread is done with the VPN (it
        // holds an `Arc`), or if it never ran: nothing left to stop but
        // PPP's timer, and nothing to wait for. The last `Arc` may well be
        // the background thread's own, dropped on its way out. A tear-down
        // still running takes PPP down itself, once its goodbye is done.
        if self.teardowns.idle() {
            self.ppp.lower_down();
        }
    }
}

impl L3Device for Vpn {
    fn set_handler(&self, h: L3Handler) {
        self.ppp.set_handler(h);
    }

    /// Send an IPv4 packet into the tunnel. Fails with `NotConnected`
    /// while the link is down.
    fn send(&self, packet: &Packet) -> Result<()> {
        self.ppp.send(packet)
    }

    /// The address IPCP assigned, as a /32; unspecified while down.
    fn addr(&self) -> IpPrefix {
        self.ppp.addr()
    }

    fn route_changes(&self) -> Option<&RouteChanges> {
        self.ppp.route_changes()
    }

    /// The address comes from IPCP; it cannot be set from outside.
    fn set_addr(&self, _prefix: IpPrefix) -> Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the VPN's address is assigned by the server",
        ))
    }

    /// [`disconnect`](Vpn::disconnect), so equally safe from a callback.
    fn close(&self) -> Result<()> {
        self.disconnect();
        Ok(())
    }

    fn stats(&self) -> Option<&DeviceStats> {
        self.ppp.stats()
    }
}
