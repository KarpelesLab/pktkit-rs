//! The L2TP/IPsec VPN client: IPsec, L2TP and PPP as one L3 device. The
//! documentation is on [`Vpn`]; this module is private.

#[cfg(feature = "ipsec")]
mod transport;

// The spec builder's tests reuse the fake server.
#[cfg(test)]
pub(crate) mod tests;

#[cfg(feature = "ipsec")]
pub use transport::IpsecTransport;

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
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

#[derive(Debug)]
struct Ctl {
    state: VpnState,
    started: bool,
    closed: bool,
    /// Bumped for every attempt: callbacks from an older one are ignored.
    generation: u64,
    /// Why the current attempt's session ended, once it has.
    down: Option<String>,
    link: Option<LinkInfo>,
    last_error: Option<String>,
    /// Attempts that failed to bring the link up, for `connect`.
    failures: u64,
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
pub struct Vpn {
    cfg: VpnConfig,
    ppp: Arc<Ppp>,
    session: Mutex<Option<Arc<Session>>>,
    ctl: Mutex<Ctl>,
    /// Signalled with `ctl` on every change to it.
    cv: Condvar,
    up_fns: Mutex<Vec<UpFn>>,
    down_fns: Mutex<Vec<DownFn>>,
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
            session: Mutex::new(None),
            ctl: Mutex::new(Ctl {
                state: VpnState::Idle,
                started: false,
                closed: false,
                generation: 0,
                down: None,
                link: None,
                last_error: None,
                failures: 0,
            }),
            cv: Condvar::new(),
            up_fns: Mutex::new(Vec::new()),
            down_fns: Mutex::new(Vec::new()),
        });
        vpn.wire_ppp();
        vpn
    }

    /// PPP outlives the sessions: its callbacks find the current one.
    fn wire_ppp(self: &Arc<Self>) {
        let w = Arc::downgrade(self);
        self.ppp.set_lower_output(move |frame| {
            if let Some(s) = w.upgrade().and_then(|v| v.current()) {
                // A lost frame is PPP's to retransmit, or TCP's.
                let _ = s.l2tp.send_ppp(frame);
            }
        });
        let w = Arc::downgrade(self);
        self.ppp.on_up(move |info| {
            let Some(v) = w.upgrade() else { return };
            // The snapshot and the link change together under `up_fns`, so
            // a callback registered meanwhile runs exactly once: from here,
            // or from `on_up` seeing the link.
            let fns = {
                let fns = lock(&v.up_fns);
                v.lock_ctl().link = Some(info.clone());
                fns.clone()
            };
            for f in fns {
                f(info);
            }
            // Only now is the link up for `connect`: what the callbacks set
            // up (a NAT's address, DNS) is in place when it returns.
            let mut c = v.lock_ctl();
            if !c.closed && c.link.is_some() {
                c.state = VpnState::Up;
            }
            v.cv.notify_all();
        });
        let w = Arc::downgrade(self);
        self.ppp.on_down(move || {
            let Some(v) = w.upgrade() else { return };
            let reason = {
                let mut c = v.lock_ctl();
                c.link = None;
                if c.state == VpnState::Up {
                    c.state = VpnState::Connecting;
                }
                v.cv.notify_all();
                c.down.clone()
            };
            let reason = reason
                .or_else(|| v.ppp.last_error())
                .unwrap_or_else(|| "link down".to_string());
            let fns = lock(&v.down_fns).clone();
            for f in fns {
                f(&reason);
            }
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
    /// is up already, `f` is also called at once. They run on the thread
    /// that delivered the last negotiation packet: keep them short, and do
    /// not call [`disconnect`](Self::disconnect) from one.
    pub fn on_up(&self, f: impl Fn(&LinkInfo) + Send + Sync + 'static) {
        let f: UpFn = Arc::new(f);
        let link = {
            let mut fns = lock(&self.up_fns);
            fns.push(f.clone());
            self.lock_ctl().link.clone()
        };
        if let Some(link) = link {
            f(&link);
        }
    }

    /// Call `f` with a reason each time a link that was up goes down.
    /// Callbacks accumulate; the same rules as [`on_up`](Self::on_up).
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
    /// as that takes.
    pub fn wait_up(&self, timeout: Duration) -> Result<LinkInfo> {
        self.wait(timeout, None)
    }

    fn wait(&self, timeout: Duration, failures: Option<u64>) -> Result<LinkInfo> {
        let deadline = Instant::now() + timeout;
        let mut c = self.lock_ctl();
        loop {
            if let (VpnState::Up, Some(link)) = (c.state, &c.link) {
                return Ok(link.clone());
            }
            let failed = failures.is_some_and(|n| c.failures > n);
            if failed || c.state == VpnState::Closed {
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
    /// StopCCN, then the IPsec DELETEs) and stop reconnecting. Waits a few
    /// seconds at most for the goodbyes. Idempotent.
    ///
    /// [`L3Device::close`] does the same.
    pub fn disconnect(&self) {
        let mut c = self.lock_ctl();
        if c.closed {
            return;
        }
        c.closed = true;
        self.cv.notify_all();
        if !c.started {
            c.state = VpnState::Closed;
            return;
        }
        // The background thread tears down; give it the time the goodbyes
        // take, and a little more.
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

    /// The background thread: attempt, hold, tear down, back off, again.
    fn run(self: Arc<Self>) {
        let mut delay = self.cfg.backoff_min;
        loop {
            let generation = {
                let mut c = self.lock_ctl();
                if c.closed {
                    break;
                }
                c.generation += 1;
                c.down = None;
                c.state = VpnState::Connecting;
                self.cv.notify_all();
                c.generation
            };
            match self.attempt(generation) {
                Ok(()) => {
                    delay = self.cfg.backoff_min;
                    let mut c = self.lock_ctl();
                    while c.down.is_none() && !c.closed {
                        c = self.cv.wait(c).unwrap_or_else(|e| e.into_inner());
                    }
                    if let Some(why) = c.down.clone() {
                        c.last_error = Some(why);
                    }
                }
                Err(e) => {
                    let mut c = self.lock_ctl();
                    c.last_error = Some(e.to_string());
                    c.failures += 1;
                    self.cv.notify_all();
                }
            }
            let closed = self.lock_ctl().closed;
            self.teardown(closed);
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
        self.cv.notify_all();
    }

    /// Bring up IPsec, L2TP and PPP. On success the session is installed
    /// and PPP is open; on failure whatever came up is left for `teardown`.
    fn attempt(self: &Arc<Self>, generation: u64) -> Result<()> {
        let deadline = Instant::now() + self.cfg.connect_timeout;
        let session = self.open_session(generation)?;
        *lock(&self.session) = Some(session.clone());
        let left = deadline.saturating_duration_since(Instant::now());
        session.l2tp.connect(left)?;
        self.ppp.start();
        let mut c = self.lock_ctl();
        loop {
            if c.closed {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "vpn closed"));
            }
            if let Some(why) = &c.down {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    why.clone(),
                ));
            }
            if c.state == VpnState::Up && c.link.is_some() {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ppp: link not up in time",
                ));
            }
            c = self
                .cv
                .wait_timeout(c, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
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
            let ipsec = crate::ipsec::Client::connect(icfg)?;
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
    fn teardown(&self, graceful: bool) {
        let session = self.current();
        if graceful && !matches!(self.ppp.state(), PppState::Dead) {
            Ppp::close(&self.ppp);
            wait_for(GOODBYE_WAIT, || self.ppp.state() == PppState::Dead);
        }
        self.ppp.lower_down();
        if let Some(s) = session {
            let lower_alive = match &s.lower {
                Lower::Udp(_) => true,
                #[cfg(feature = "ipsec")]
                Lower::Ipsec(c) => c.state() != crate::ipsec::State::Closed,
            };
            let _ = s.l2tp.close();
            if lower_alive {
                wait_for(GOODBYE_WAIT, || {
                    matches!(s.l2tp.state(), L2tpState::Closed | L2tpState::Idle)
                });
            }
            match &s.lower {
                Lower::Udp(t) => t.close(),
                #[cfg(feature = "ipsec")]
                Lower::Ipsec(c) => c.close(),
            }
        }
        *lock(&self.session) = None;
        self.lock_ctl().link = None;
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
        // Only reached once the background thread is gone (it holds an
        // `Arc`), or if it never ran: nothing left to stop but PPP's timer.
        self.ppp.lower_down();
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

    /// [`disconnect`](Vpn::disconnect).
    fn close(&self) -> Result<()> {
        self.disconnect();
        Ok(())
    }

    fn stats(&self) -> Option<&DeviceStats> {
        self.ppp.stats()
    }
}
