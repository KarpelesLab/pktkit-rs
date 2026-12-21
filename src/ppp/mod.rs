//! PPP (RFC 1661) over a packet transport, as an [`L3Device`].
//!
//! [`Ppp`] is the client end of a PPP link whose frames travel over
//! something that already delimits packets, such as an L2TP session
//! (RFC 2661): there is no HDLC framing, FCS or byte stuffing. It negotiates
//! LCP, authenticates to the peer with PAP, CHAP-MD5 or MS-CHAPv2, then runs
//! IPCP to learn its IPv4 address and DNS servers (RFC 1332, RFC 1877).
//! Once IPCP is open, IPv4 packets pass through the [`L3Device`] interface.
//!
//! The transport is wired in with two calls:
//!
//! ```text
//! let ppp = Ppp::new(PppConfig::new("user", "secret"));
//! ppp.set_lower_output(move |frame| session.send(frame));   // PPP -> wire
//! session.on_receive(move |frame| ppp.input_frame(frame));  // wire -> PPP
//! ppp.start();
//! ```
//!
//! Outgoing frames start with Address/Control (`FF 03`) unless the peer
//! agreed to ACFC, then the Protocol field (one octet if it agreed to PFC).
//! Received frames are accepted in any of those forms.
//!
//! [`Ppp::on_up`] fires each time IPCP opens and [`Ppp::on_down`] each time
//! it closes; [`Ppp::on_finished`] when the link as a whole has ended, which
//! is the transport's cue to go. They differ because a peer may terminate
//! IPCP alone, to renumber us, say: LCP stays up and IPCP negotiates again.
//!
//! Only IPv4 is carried. IPV6CP, CCP and other protocols the peer offers
//! are declined with Protocol-Reject, so there is no MPPE encryption: L2TP
//! under IPsec does not need it. [`mschap`] still has the RFC 3079 MPPE key
//! derivation, with the direction of each key fixed by an explicit
//! [`mschap::Role`].
//!
//! Restart timers and LCP keepalives run on a background thread, except on
//! `wasm32` targets, which have none: there, call [`Ppp::tick`] a few times a
//! second.

mod auth;
mod engine;
mod fsm;
mod ipcp;
mod lcp;
pub mod mschap;
mod wire;

#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(not(target_family = "wasm"))]
use std::sync::Weak;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::iface::{L3Device, L3Handler, RouteChanges};
use crate::time::Instant;
use crate::{DeviceStats, IpPrefix, Packet, Result};
use engine::{Engine, Note, Output};

pub use auth::chap_md5;

/// An authentication protocol the peer may require of us.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthProtocol {
    /// Password Authentication Protocol (RFC 1334): the password in clear.
    Pap,
    /// CHAP with MD5 (RFC 1994).
    ChapMd5,
    /// Microsoft CHAP version 2 (RFC 2759), with mutual authentication.
    MsChapV2,
}

/// Where the link stands (the phases of RFC 1661 §3.2, with the Network
/// phase split by whether IPCP has opened).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PppState {
    /// Not started, or finished.
    Dead,
    /// LCP is negotiating.
    Establish,
    /// LCP is open; proving our identity to the peer.
    Authenticate,
    /// Authenticated; IPCP is negotiating.
    Network,
    /// IPCP is open: IPv4 packets flow.
    Opened,
    /// LCP is closing the link.
    Terminating,
}

/// The link's IPv4 configuration, learnt through IPCP.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkInfo {
    /// Our address, as the peer assigned it.
    pub local: Ipv4Addr,
    /// The peer's address, if it told us.
    pub peer: Option<Ipv4Addr>,
    /// DNS servers, primary first (RFC 1877); empty if the peer gave none.
    pub dns: Vec<Ipv4Addr>,
    /// The largest packet the peer accepts (its MRU).
    pub mtu: u16,
}

/// Configuration for a [`Ppp`] link.
#[derive(Clone)]
#[non_exhaustive]
pub struct PppConfig {
    /// Name to authenticate as.
    pub username: String,
    /// Password or CHAP secret.
    pub password: String,
    /// Our MRU. Requested only if it differs from the default of 1500.
    pub mru: u16,
    /// Offer to receive compressed Protocol fields (RFC 1661 §6.5).
    pub pfc: bool,
    /// Offer to receive frames without Address/Control (RFC 1661 §6.6).
    pub acfc: bool,
    /// Negotiate a Magic-Number, for loop detection (RFC 1661 §6.4).
    pub magic: bool,
    /// Accept PAP if the peer asks for it. It sends the password in clear.
    pub allow_pap: bool,
    /// Accept CHAP-MD5 if the peer asks for it.
    pub allow_chap_md5: bool,
    /// Accept MS-CHAPv2 if the peer asks for it.
    pub allow_mschapv2: bool,
    /// If the peer asks for another allowed protocol, Nak once toward this
    /// one before going along with the peer's choice.
    pub preferred_auth: Option<AuthProtocol>,
    /// Address to ask for; 0.0.0.0 (the default) asks the peer to assign
    /// one.
    pub requested_addr: Ipv4Addr,
    /// Ask the peer for DNS servers (RFC 1877).
    pub request_dns: bool,
    /// Restart timer (RFC 1661 §4.6). Default 3 s.
    pub restart_timer: Duration,
    /// Configure-Requests sent before giving up. Default 10.
    pub max_configure: u32,
    /// Terminate-Requests sent before giving up. Default 2.
    pub max_terminate: u32,
    /// Configure-Naks sent before rejecting instead. Default 5.
    pub max_failure: u32,
    /// Interval between LCP Echo-Requests once the link is up; zero turns
    /// keepalives off. Default 30 s.
    pub echo_interval: Duration,
    /// Unanswered Echo-Requests after which the peer is declared gone and
    /// the link closed. Default 4.
    pub echo_failures: u32,
    /// How long the peer may take to authenticate us. Default 30 s.
    pub auth_timeout: Duration,
}

setters! {
    PppConfig {
        set mru: u16;
        set pfc: bool;
        set acfc: bool;
        set magic: bool;
        set allow_pap: bool;
        set allow_chap_md5: bool;
        set allow_mschapv2: bool;
        some preferred_auth: AuthProtocol;
        set requested_addr: Ipv4Addr;
        set request_dns: bool;
        set restart_timer: Duration;
        set max_configure: u32;
        set max_terminate: u32;
        set max_failure: u32;
        set echo_interval: Duration;
        set echo_failures: u32;
        set auth_timeout: Duration;
    }
}

impl PppConfig {
    /// A link authenticating as `username` with `password`, everything else
    /// at its default.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> PppConfig {
        PppConfig {
            username: username.into(),
            password: password.into(),
            mru: lcp::DEFAULT_MRU,
            pfc: true,
            acfc: true,
            magic: true,
            allow_pap: true,
            allow_chap_md5: true,
            allow_mschapv2: true,
            preferred_auth: None,
            requested_addr: Ipv4Addr::UNSPECIFIED,
            request_dns: true,
            restart_timer: Duration::from_secs(3),
            max_configure: 10,
            max_terminate: 2,
            max_failure: 5,
            echo_interval: Duration::from_secs(30),
            echo_failures: 4,
            auth_timeout: Duration::from_secs(30),
        }
    }
}

impl fmt::Debug for PppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PppConfig")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("mru", &self.mru)
            .field("pfc", &self.pfc)
            .field("acfc", &self.acfc)
            .field("magic", &self.magic)
            .field("allow_pap", &self.allow_pap)
            .field("allow_chap_md5", &self.allow_chap_md5)
            .field("allow_mschapv2", &self.allow_mschapv2)
            .field("preferred_auth", &self.preferred_auth)
            .field("requested_addr", &self.requested_addr)
            .field("request_dns", &self.request_dns)
            .field("restart_timer", &self.restart_timer)
            .field("max_configure", &self.max_configure)
            .field("max_terminate", &self.max_terminate)
            .field("max_failure", &self.max_failure)
            .field("echo_interval", &self.echo_interval)
            .field("echo_failures", &self.echo_failures)
            .field("auth_timeout", &self.auth_timeout)
            .finish()
    }
}

type LowerOutput = Arc<dyn Fn(&[u8]) + Send + Sync + 'static>;
type UpFn = Arc<dyn Fn(&LinkInfo) + Send + Sync + 'static>;
type EventFn = Arc<dyn Fn() + Send + Sync + 'static>;

/// A PPP link. See the [module docs](self).
pub struct Ppp {
    engine: Mutex<Engine>,
    lower: Arc<Mutex<Option<LowerOutput>>>,
    handler: Arc<Mutex<Option<L3Handler>>>,
    on_up: Arc<Mutex<Option<UpFn>>>,
    on_down: Arc<Mutex<Option<EventFn>>>,
    on_finished: Arc<Mutex<Option<EventFn>>>,
    stats: DeviceStats,
    routes: RouteChanges,
    /// Wakes the timer thread early (`kick`) or ends it (`stop`).
    #[cfg(not(target_family = "wasm"))]
    timer: Arc<(Mutex<TimerCtl>, std::sync::Condvar)>,
    #[cfg(not(target_family = "wasm"))]
    weak_self: Weak<Ppp>,
}

#[cfg(not(target_family = "wasm"))]
#[derive(Debug, Default)]
struct TimerCtl {
    /// Whether this link runs a timer thread at all (tests drive time
    /// themselves).
    enabled: bool,
    /// A thread is running. It exits once the link is dead with nothing
    /// left to time, and `kick` starts another when there is again.
    running: bool,
    stop: bool,
    kick: bool,
}

impl fmt::Debug for Ppp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ppp")
            .field("state", &self.state())
            .field("link", &self.link_info())
            .finish()
    }
}

impl Ppp {
    /// A link that has not started yet: set the lower output, then
    /// [`start`](Self::start) it.
    pub fn new(cfg: PppConfig) -> Arc<Ppp> {
        Self::build(cfg, cfg!(not(target_family = "wasm")))
    }

    /// `timer` starts the background thread; tests leave it out and drive
    /// time themselves.
    pub(crate) fn build(cfg: PppConfig, timer: bool) -> Arc<Ppp> {
        #[cfg_attr(target_family = "wasm", allow(unused_variables))]
        let p = Arc::new_cyclic(|weak_self| Ppp {
            engine: Mutex::new(Engine::new(cfg)),
            lower: Arc::default(),
            handler: Arc::default(),
            on_up: Arc::default(),
            on_down: Arc::default(),
            on_finished: Arc::default(),
            stats: DeviceStats::new(),
            routes: RouteChanges::default(),
            #[cfg(not(target_family = "wasm"))]
            timer: Arc::new((
                Mutex::new(TimerCtl {
                    enabled: timer,
                    ..TimerCtl::default()
                }),
                std::sync::Condvar::new(),
            )),
            #[cfg(not(target_family = "wasm"))]
            weak_self: weak_self.clone(),
        });
        let _ = timer;
        p
    }

    /// Where outgoing frames go: the transport's send function.
    pub fn set_lower_output(&self, f: impl Fn(&[u8]) + Send + Sync + 'static) {
        *self.lower.lock().unwrap() = Some(Arc::new(f));
    }

    /// Called with the link's configuration each time IPCP opens.
    pub fn on_up(&self, f: impl Fn(&LinkInfo) + Send + Sync + 'static) {
        *self.on_up.lock().unwrap() = Some(Arc::new(f));
    }

    /// Called each time IPCP closes after having been open. That need not
    /// end the link: if the peer terminated IPCP alone, LCP stays up and
    /// IPCP negotiates again, so [`on_up`](Self::on_up) may follow without
    /// [`on_finished`](Self::on_finished) in between.
    pub fn on_down(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.on_down.lock().unwrap() = Some(Arc::new(f));
    }

    /// Called when a started link has ended, whoever ended it and however
    /// far it got: the transport can be torn down.
    /// [`last_error`](Self::last_error) says why.
    pub fn on_finished(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.on_finished.lock().unwrap() = Some(Arc::new(f));
    }

    /// Begin LCP negotiation. Does nothing if the link is already up or
    /// coming up; a finished link starts afresh.
    pub fn start(&self) {
        let out = self.engine.lock().unwrap().start(Instant::now());
        self.emit(out);
        self.kick();
    }

    /// Close the link gracefully: LCP Terminate-Request, then Dead once the
    /// peer acknowledges or the retries run out.
    pub fn close(&self) {
        let out = self
            .engine
            .lock()
            .unwrap()
            .close(Instant::now(), "closed locally");
        self.emit(out);
        self.kick();
    }

    /// Tell the link its transport is gone. It goes straight to Dead,
    /// sending nothing.
    pub fn lower_down(&self) {
        let out = self.engine.lock().unwrap().lower_down(Instant::now());
        self.emit(out);
    }

    /// Feed one frame received from the transport.
    pub fn input_frame(&self, frame: &[u8]) {
        let Some((proto, info)) = wire::decode(frame) else {
            self.stats.record_rx_drop();
            return;
        };
        if proto == wire::IPV4 {
            return self.deliver(info);
        }
        let out = self
            .engine
            .lock()
            .unwrap()
            .input(Instant::now(), proto, info);
        self.emit(out);
        self.kick();
    }

    fn deliver(&self, pkt: &[u8]) {
        if !self.engine.lock().unwrap().ipv4_open() {
            self.stats.record_rx_drop();
            return;
        }
        let h = self.handler.lock().unwrap().clone();
        match h {
            Some(h) => {
                self.stats.record_rx(pkt.len());
                if h(Packet::from_slice(pkt)).is_err() {
                    self.stats.record_error();
                }
            }
            None => self.stats.record_rx_drop(),
        }
    }

    /// Run the restart, authentication and keepalive timers. The background
    /// thread does this by itself; only targets without threads (`wasm32`)
    /// need to call it, a few times a second.
    pub fn tick(&self) {
        self.tick_at(Instant::now());
    }

    pub(crate) fn tick_at(&self, now: Instant) {
        let out = self.engine.lock().unwrap().timers(now);
        self.emit(out);
    }

    /// Where the link stands.
    pub fn state(&self) -> PppState {
        self.engine.lock().unwrap().state()
    }

    /// The IPv4 configuration, while IPCP is open.
    pub fn link_info(&self) -> Option<LinkInfo> {
        self.engine.lock().unwrap().link.clone()
    }

    /// Our IPv4 address, while IPCP is open.
    pub fn local_addr(&self) -> Option<Ipv4Addr> {
        self.engine.lock().unwrap().link.as_ref().map(|l| l.local)
    }

    /// The peer's IPv4 address, while IPCP is open and if it gave one.
    pub fn peer_addr(&self) -> Option<Ipv4Addr> {
        self.engine.lock().unwrap().peer_addr()
    }

    /// DNS servers from IPCP, primary first; empty if none.
    pub fn dns_servers(&self) -> Vec<Ipv4Addr> {
        self.engine
            .lock()
            .unwrap()
            .link
            .as_ref()
            .map(|l| l.dns.clone())
            .unwrap_or_default()
    }

    /// The largest packet [`send`](L3Device::send) accepts: the peer's MRU
    /// (1500 unless it declared otherwise).
    pub fn mtu(&self) -> usize {
        self.engine.lock().unwrap().mtu() as usize
    }

    /// The protocol we authenticated with, while LCP is open.
    pub fn auth_protocol(&self) -> Option<AuthProtocol> {
        self.engine.lock().unwrap().auth_protocol()
    }

    /// Why the link last went down or failed to come up, if it did.
    pub fn last_error(&self) -> Option<String> {
        self.engine.lock().unwrap().last_error.clone()
    }

    /// The earliest timer due, for callers driving [`tick`](Self::tick)
    /// themselves.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.engine.lock().unwrap().next_deadline()
    }

    /// Send the frames and run the callbacks a step produced. Called with no
    /// lock held, so any of them may call back into the link.
    fn emit(&self, out: Output) {
        if !out.frames.is_empty() {
            let lower = self.lower.lock().unwrap().clone();
            if let Some(lower) = lower {
                for f in &out.frames {
                    lower(f);
                }
            }
        }
        for n in out.notes {
            match n {
                Note::Up(info) => {
                    self.routes.changed();
                    let cb = self.on_up.lock().unwrap().clone();
                    if let Some(cb) = cb {
                        cb(&info);
                    }
                }
                Note::Down => {
                    self.routes.changed();
                    let cb = self.on_down.lock().unwrap().clone();
                    if let Some(cb) = cb {
                        cb();
                    }
                }
                Note::Finished => {
                    let cb = self.on_finished.lock().unwrap().clone();
                    if let Some(cb) = cb {
                        cb();
                    }
                }
            }
        }
    }

    /// A deadline may have moved earlier: wake the timer thread, or start
    /// one if none is running.
    #[cfg(not(target_family = "wasm"))]
    fn kick(&self) {
        let (ctl, wake) = &*self.timer;
        let mut c = ctl.lock().unwrap();
        if !c.enabled || c.stop {
            return;
        }
        if c.running {
            c.kick = true;
            wake.notify_all();
        } else {
            c.running = true;
            drop(c);
            spawn_timer(self.weak_self.clone(), self.timer.clone());
        }
    }

    #[cfg(target_family = "wasm")]
    fn kick(&self) {}
}

impl Drop for Ppp {
    fn drop(&mut self) {
        #[cfg(not(target_family = "wasm"))]
        {
            let (ctl, wake) = &*self.timer;
            ctl.lock().unwrap_or_else(|e| e.into_inner()).stop = true;
            wake.notify_all();
        }
    }
}

/// Run the link's timers until it is dead with nothing left to time, or
/// dropped. The thread holds only a weak reference, so it never keeps the
/// link alive.
#[cfg(not(target_family = "wasm"))]
fn spawn_timer(weak: Weak<Ppp>, timer: Arc<(Mutex<TimerCtl>, std::sync::Condvar)>) {
    // Long enough to cost nothing while idle; a new deadline kicks the
    // thread anyway.
    const IDLE: Duration = Duration::from_secs(5);
    std::thread::spawn(move || {
        let (ctl, wake) = &*timer;
        loop {
            let Some(p) = weak.upgrade() else { return };
            let now = Instant::now();
            let next = p.next_deadline();
            if next.is_some_and(|d| d <= now) {
                p.tick_at(now);
                continue;
            }
            let idle = next.is_none() && p.state() == PppState::Dead;
            // Dropped before taking the control lock: if this was the last
            // reference, `Drop` takes that lock itself.
            drop(p);
            let c = ctl.lock().unwrap();
            if c.stop {
                return;
            }
            // `kick` sets its flag after the engine changes, under this
            // lock: either we see it here, or it sees `running` cleared and
            // starts a fresh thread.
            if idle && !c.kick {
                let mut c = c;
                c.running = false;
                return;
            }
            let wait = next.map_or(IDLE, |d| crate::time::wait_slice(d - now).min(IDLE));
            let (mut c, _) = wake
                .wait_timeout_while(c, wait, |c| !c.stop && !c.kick)
                .unwrap();
            if c.stop {
                return;
            }
            c.kick = false;
        }
    });
}

impl L3Device for Ppp {
    fn set_handler(&self, h: L3Handler) {
        *self.handler.lock().unwrap() = Some(h);
    }

    /// Send an IPv4 packet to the peer. Fails with `NotConnected` until
    /// IPCP is open, and with `InvalidInput` for IPv6 (no IPV6CP) or a
    /// packet larger than the peer's MRU.
    fn send(&self, packet: &Packet) -> Result<()> {
        if packet.version() != 4 {
            self.stats.record_tx_drop();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PPP link carries IPv4 only",
            ));
        }
        let frame = {
            let e = self.engine.lock().unwrap();
            if !e.ipv4_open() {
                drop(e);
                self.stats.record_tx_drop();
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "PPP link is not open",
                ));
            }
            e.encap_ipv4(packet.as_bytes())
        };
        let Some(frame) = frame else {
            self.stats.record_tx_drop();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds the peer's MRU",
            ));
        };
        let lower = self.lower.lock().unwrap().clone();
        match lower {
            Some(lower) => {
                lower(&frame);
                self.stats.record_tx(packet.len());
                Ok(())
            }
            None => {
                self.stats.record_tx_drop();
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "PPP link has no lower output",
                ))
            }
        }
    }

    fn addr(&self) -> IpPrefix {
        match self.local_addr() {
            Some(a) => IpPrefix::new(IpAddr::V4(a), 32),
            None => IpPrefix::default(),
        }
    }

    fn route_changes(&self) -> Option<&RouteChanges> {
        Some(&self.routes)
    }

    /// The address comes from IPCP; it cannot be set from outside.
    fn set_addr(&self, _prefix: IpPrefix) -> Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "PPP addresses are negotiated by IPCP",
        ))
    }

    fn close(&self) -> Result<()> {
        Ppp::close(self);
        Ok(())
    }

    fn stats(&self) -> Option<&DeviceStats> {
        Some(&self.stats)
    }
}
