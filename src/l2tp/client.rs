//! The LAC side of one tunnel carrying one incoming call.

use std::fmt;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
#[cfg(not(target_family = "wasm"))]
use std::time::Duration;

use super::reliable::{Received, Reliable};
use super::wire::{self, ControlBuilder, ControlMsg, ResultCode, avp, msg, result};
use super::{Config, Transport};
use crate::Result;
use crate::time::Instant;

/// Where a [`Client`] is in establishing its tunnel and call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum State {
    /// Created, [`Client::start`] not yet called.
    Idle,
    /// SCCRQ sent, waiting for the LNS's SCCRP.
    WaitTunnel,
    /// Tunnel up, ICRQ sent, waiting for ICRP.
    WaitSession,
    /// ICCN sent: PPP frames flow.
    Established,
    /// StopCCN sent, waiting for the LNS to acknowledge it.
    Closing,
    /// Torn down; see [`Client::down_reason`].
    Closed,
}

/// Why a [`Client`] went down.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DownReason {
    /// [`Client::close`] was called, or the client was dropped.
    Local,
    /// The LNS cleared the control connection with StopCCN.
    PeerStopCcn(ResultCode),
    /// The LNS disconnected the call with CDN.
    PeerCdn(ResultCode),
    /// A control message went unacknowledged through every retransmission.
    Timeout,
    /// Tunnel authentication failed, in either direction.
    AuthFailed,
    /// We tore the tunnel down over a protocol violation: an unknown
    /// mandatory AVP, an unsupported version, a missing required AVP.
    Protocol(String),
}

impl fmt::Display for DownReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rc = |f: &mut fmt::Formatter<'_>, what: &str, r: &ResultCode| {
            write!(f, "{what} (result {}", r.result)?;
            if let Some(e) = r.error {
                write!(f, ", error {e}")?;
            }
            if !r.message.is_empty() {
                write!(f, ": {}", r.message)?;
            }
            f.write_str(")")
        };
        match self {
            DownReason::Local => f.write_str("closed locally"),
            DownReason::PeerStopCcn(r) => rc(f, "LNS sent StopCCN", r),
            DownReason::PeerCdn(r) => rc(f, "LNS sent CDN", r),
            DownReason::Timeout => f.write_str("control channel timed out"),
            DownReason::AuthFailed => f.write_str("tunnel authentication failed"),
            DownReason::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

impl From<&DownReason> for io::Error {
    fn from(reason: &DownReason) -> io::Error {
        let kind = match reason {
            DownReason::Timeout => io::ErrorKind::TimedOut,
            DownReason::AuthFailed => io::ErrorKind::PermissionDenied,
            DownReason::Local => io::ErrorKind::NotConnected,
            DownReason::Protocol(_) => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::ConnectionReset,
        };
        io::Error::new(kind, reason.to_string())
    }
}

type PppHandler = Arc<dyn Fn(&[u8]) + Send + Sync>;
type DownHandler = Arc<dyn Fn(&DownReason) + Send + Sync>;

struct Inner {
    cfg: Config,
    state: State,
    /// What callers see: `state` once the messages that went with the
    /// change are sent. Otherwise a caller seeing `Established` could get
    /// a PPP frame to the LNS ahead of our ICCN, and have it dropped.
    published: State,
    local_tunnel: u16,
    peer_tunnel: u16,
    local_session: u16,
    peer_session: u16,
    call_serial: u32,
    rel: Reliable,
    /// The challenge we put in SCCRQ, which SCCRP must answer.
    our_challenge: Option<[u8; 16]>,
    last_rx: Instant,
    /// Number our data messages, and check the LNS's.
    data_seq: bool,
    data_ns: u16,
    /// Ns expected on the next sequenced data message from the LNS.
    data_nr: Option<u16>,
    down: Option<DownReason>,
    /// `on_down` has been called.
    down_reported: bool,
}

/// Side effects of handling an event, carried out once the lock is gone:
/// the transport and the callbacks may re-enter the client.
#[derive(Default)]
struct Effects {
    out: Vec<Vec<u8>>,
    /// The client went down during this event.
    down: Option<DownReason>,
    /// A timer may now be due sooner than the timer thread thinks.
    wake: bool,
}

#[derive(Debug, Default)]
struct TimerCtl {
    stop: bool,
    wake: bool,
    // Only the native timer thread reads it.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    running: bool,
}

/// An L2TPv2 LAC: one control connection to an LNS with one incoming call
/// carrying PPP.
///
/// Received datagrams are handed to [`input`](Self::input) by whoever owns
/// the transport; [`UdpTransport`](super::UdpTransport) does that from its
/// reader thread. Timers run on a background thread started by
/// [`start`](Self::start) on native targets; on WebAssembly the embedder
/// calls [`tick`](Self::tick) instead.
pub struct Client {
    inner: Mutex<Inner>,
    /// Signalled, with `inner`, on every state change.
    state_cv: Condvar,
    transport: Arc<dyn Transport>,
    ppp_handler: Arc<Mutex<Option<PppHandler>>>,
    on_down: Arc<Mutex<Option<DownHandler>>>,
    timer: Arc<(Mutex<TimerCtl>, Condvar)>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.lock();
        f.debug_struct("Client")
            .field("state", &g.state)
            .field("local_tunnel", &g.local_tunnel)
            .field("peer_tunnel", &g.peer_tunnel)
            .field("local_session", &g.local_session)
            .field("peer_session", &g.peer_session)
            .field("data_sequencing", &g.data_seq)
            .field("down", &g.down)
            .finish_non_exhaustive()
    }
}

fn nonzero_u16() -> u16 {
    loop {
        let v = crate::rand::unpredictable_u32() as u16;
        if v != 0 {
            return v;
        }
    }
}

impl Client {
    /// A client that will talk to the LNS through `transport`. Nothing is
    /// sent until [`start`](Self::start).
    pub fn new(cfg: Config, transport: Arc<dyn Transport>) -> Arc<Client> {
        let rel = Reliable::new(
            cfg.receive_window,
            cfg.retransmit_initial,
            cfg.retransmit_max,
            cfg.max_retransmits,
        );
        let data_seq = cfg.data_sequencing;
        Arc::new(Client {
            inner: Mutex::new(Inner {
                cfg,
                state: State::Idle,
                published: State::Idle,
                // Random IDs keep a restarted client from being mistaken
                // for its predecessor by an LNS still holding old state.
                local_tunnel: nonzero_u16(),
                peer_tunnel: 0,
                local_session: nonzero_u16(),
                peer_session: 0,
                call_serial: crate::rand::unpredictable_u32(),
                rel,
                our_challenge: None,
                last_rx: Instant::now(),
                data_seq,
                data_ns: 0,
                data_nr: None,
                down: None,
                down_reported: false,
            }),
            state_cv: Condvar::new(),
            transport,
            ppp_handler: Arc::new(Mutex::new(None)),
            on_down: Arc::new(Mutex::new(None)),
            timer: Arc::new((Mutex::new(TimerCtl::default()), Condvar::new())),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Send SCCRQ and, on native targets, start the timer thread. Returns
    /// immediately; watch [`state`](Self::state), or use
    /// [`connect`](Self::connect) to wait.
    pub fn start(self: &Arc<Self>) -> Result<()> {
        self.begin(Instant::now())?;
        #[cfg(not(target_family = "wasm"))]
        self.spawn_timer();
        Ok(())
    }

    /// Start without a timer thread: tests and WebAssembly drive `tick`.
    pub(crate) fn begin(&self, now: Instant) -> Result<()> {
        let mut fx = Effects::default();
        {
            let mut g = self.lock();
            if g.state != State::Idle {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "l2tp client already started",
                ));
            }
            g.last_rx = now;
            g.send_sccrq(now, &mut fx);
            g.state = State::WaitTunnel;
        }
        self.apply(fx);
        Ok(())
    }

    /// Start (unless already started) and block until the call is
    /// established, the client goes down, or `timeout` passes.
    #[cfg(not(target_family = "wasm"))]
    pub fn connect(self: &Arc<Self>, timeout: Duration) -> Result<()> {
        if self.state() == State::Idle {
            self.start()?;
        }
        let deadline = Instant::now() + timeout;
        let mut g = self.lock();
        loop {
            match g.published {
                State::Established => return Ok(()),
                State::Closing | State::Closed => {
                    return Err(g
                        .down
                        .as_ref()
                        .map(io::Error::from)
                        .unwrap_or_else(|| io::ErrorKind::NotConnected.into()));
                }
                _ => {}
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "l2tp session not established in time",
                ));
            }
            g = self
                .state_cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Bind a [`UdpTransport`](super::UdpTransport) to `server` (normally
    /// port 1701), wire its reader to a new client and start it. Returns
    /// once SCCRQ is sent; call [`connect`](Self::connect) to wait for the
    /// session.
    #[cfg(not(target_family = "wasm"))]
    pub fn connect_udp(cfg: Config, server: std::net::SocketAddr) -> Result<Arc<Client>> {
        let local = cfg.local_addr.unwrap_or(match server {
            std::net::SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            std::net::SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        });
        let transport = super::UdpTransport::bind(local, server)?;
        let client = Client::new(cfg, transport.clone());
        transport.spawn_reader(&client)?;
        client.start()?;
        Ok(client)
    }

    /// Current state.
    // The published state, not the internal one, is deliberate: see
    // `Inner::published`.
    #[allow(clippy::misnamed_getters)]
    pub fn state(&self) -> State {
        self.lock().published
    }

    /// Why the client went down, once it has.
    pub fn down_reason(&self) -> Option<DownReason> {
        self.lock().down.clone()
    }

    /// Whether data messages are sequenced, by our choice or the LNS's.
    pub fn data_sequencing(&self) -> bool {
        self.lock().data_seq
    }

    /// Set the callback for received PPP frames, replacing any previous one.
    /// Frames are passed exactly as carried (normally starting `FF 03`).
    pub fn set_ppp_handler(&self, f: impl Fn(&[u8]) + Send + Sync + 'static) {
        *self.ppp_handler.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(f));
    }

    /// Set the callback run once when the client goes down, for whatever
    /// reason, including [`close`](Self::close).
    pub fn set_on_down(&self, f: impl Fn(&DownReason) + Send + Sync + 'static) {
        *self.on_down.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(f));
    }

    /// Send one PPP frame to the LNS in a data message.
    pub fn send_ppp(&self, frame: &[u8]) -> Result<()> {
        let dgram = {
            let mut g = self.lock();
            if g.state != State::Established || g.published != State::Established {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "l2tp session not established",
                ));
            }
            let seq = g.data_seq.then(|| {
                let ns = g.data_ns;
                g.data_ns = ns.wrapping_add(1);
                ns
            });
            wire::build_data(g.peer_tunnel, g.peer_session, seq, g.cfg.data_length, frame)
        };
        self.transport.send(&dgram)
    }

    /// Hand the client one datagram received from the LNS.
    pub fn input(&self, datagram: &[u8]) {
        self.input_at(datagram, Instant::now());
    }

    pub(crate) fn input_at(&self, datagram: &[u8], now: Instant) {
        let Some((hdr, body)) = wire::parse_header(datagram) else {
            return;
        };
        if hdr.control {
            let mut fx = Effects::default();
            self.lock().on_control(hdr, body, now, &mut fx);
            self.apply(fx);
        } else {
            let deliver = {
                let mut g = self.lock();
                g.on_data(hdr, now)
            };
            if deliver {
                let h = self
                    .ppp_handler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(h) = h {
                    h(body);
                }
            }
        }
    }

    /// Run due timers: retransmission, HELLO and the end of closing. The
    /// timer thread does this on native targets; call it periodically
    /// (every 100 ms or so) on WebAssembly.
    pub fn tick(&self) {
        self.tick_at(Instant::now());
    }

    /// Returns when the next timer is due, and whether any timer work can
    /// still arise.
    pub(crate) fn tick_at(&self, now: Instant) -> (bool, Option<Instant>) {
        let mut fx = Effects::default();
        let (alive, next) = {
            let mut g = self.lock();
            g.on_tick(now, &mut fx);
            let alive = !(g.state == State::Closed && g.rel.idle()) && g.state != State::Idle;
            (alive, g.next_deadline())
        };
        self.apply(fx);
        (alive, next)
    }

    /// Tear down gracefully: CDN for the call if it is up, then StopCCN.
    /// Returns once they are queued; the client reaches
    /// [`State::Closed`] when the LNS acknowledges, or retransmission gives
    /// up.
    pub fn close(&self) -> Result<()> {
        let mut fx = Effects::default();
        {
            let mut g = self.lock();
            let now = Instant::now();
            match g.state {
                State::Idle => {
                    g.state = State::Closed;
                    g.set_down(DownReason::Local, &mut fx);
                }
                State::Closing | State::Closed => return Ok(()),
                _ => g.teardown(
                    DownReason::Local,
                    ResultCode::new(result::CDN_ADMIN, None, ""),
                    ResultCode::new(result::STOPCCN_CLEAR, None, ""),
                    now,
                    &mut fx,
                ),
            }
        }
        self.apply(fx);
        Ok(())
    }

    fn apply(&self, fx: Effects) {
        for d in &fx.out {
            // A lost send is the retransmission timer's problem.
            let _ = self.transport.send(d);
        }
        {
            let mut g = self.lock();
            if g.published != g.state {
                g.published = g.state;
                self.state_cv.notify_all();
            }
        }
        if fx.wake {
            let (m, cv) = &*self.timer;
            m.lock().unwrap_or_else(|e| e.into_inner()).wake = true;
            cv.notify_all();
        }
        if let Some(reason) = fx.down {
            let h = self
                .on_down
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(h) = h {
                h(&reason);
            }
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn spawn_timer(self: &Arc<Self>) {
        {
            let mut t = self.timer.0.lock().unwrap_or_else(|e| e.into_inner());
            if t.running {
                return;
            }
            t.running = true;
        }
        let weak = Arc::downgrade(self);
        let timer = self.timer.clone();
        let spawned = std::thread::Builder::new()
            .name("l2tp-timer".into())
            .spawn(move || {
                // Without timers due, look again now and then anyway: cheap,
                // and it bounds how long a missed wakeup could cost.
                const IDLE: Duration = Duration::from_secs(1);
                loop {
                    let (alive, next) = match weak.upgrade() {
                        Some(c) => c.tick_at(Instant::now()),
                        None => return,
                    };
                    if !alive {
                        return;
                    }
                    let now = Instant::now();
                    let deadline = next.map_or(now + IDLE, |d| d.min(now + IDLE));
                    let (m, cv) = &*timer;
                    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if g.stop {
                            return;
                        }
                        if g.wake {
                            g.wake = false;
                            break;
                        }
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        g = cv
                            .wait_timeout(g, crate::time::wait_slice(deadline - now))
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                }
            });
        if spawned.is_err() {
            self.timer
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .running = false;
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        {
            let (m, cv) = &*self.timer;
            m.lock().unwrap_or_else(|e| e.into_inner()).stop = true;
            cv.notify_all();
        }
        // Nobody is left to retransmit, so send the goodbyes once and hope:
        // an LNS that misses them times the tunnel out with HELLO.
        let mut fx = Effects::default();
        {
            let g = self.inner.get_mut().unwrap_or_else(|e| e.into_inner());
            if matches!(
                g.state,
                State::WaitTunnel | State::WaitSession | State::Established
            ) {
                g.teardown(
                    DownReason::Local,
                    ResultCode::new(result::CDN_ADMIN, None, ""),
                    ResultCode::new(result::STOPCCN_CLEAR, None, ""),
                    Instant::now(),
                    &mut fx,
                );
            }
        }
        for d in &fx.out {
            let _ = self.transport.send(d);
        }
    }
}

impl Inner {
    fn hide_secret(&self) -> Option<&[u8]> {
        if self.cfg.hide_avps {
            self.cfg.secret_bytes()
        } else {
            None
        }
    }

    fn send_control(&mut self, m: Vec<u8>, now: Instant, fx: &mut Effects) {
        self.rel.send(m, now, &mut fx.out);
        fx.wake = true;
    }

    fn send_sccrq(&mut self, now: Instant, fx: &mut Effects) {
        let challenge = self.cfg.secret_bytes().map(|_| {
            let mut c = [0u8; 16];
            c[..8].copy_from_slice(&crate::rand::unpredictable_u64().to_be_bytes());
            c[8..].copy_from_slice(&crate::rand::unpredictable_u64().to_be_bytes());
            c
        });
        self.our_challenge = challenge;
        let hide = self.hide_secret();
        let mut b = ControlBuilder::new(0, 0, hide);
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCRQ)
            .avp(true, avp::PROTOCOL_VERSION, &[1, 0])
            .avp(true, avp::HOST_NAME, self.cfg.hostname.as_bytes())
            .avp_h_u32(true, avp::FRAMING_CAPABILITIES, self.cfg.framing_caps)
            .avp_h_u16(true, avp::ASSIGNED_TUNNEL_ID, self.local_tunnel)
            .avp_u16(
                true,
                avp::RECEIVE_WINDOW_SIZE,
                self.cfg.receive_window.max(1),
            );
        if self.cfg.bearer_caps != 0 {
            b.avp_h_u32(true, avp::BEARER_CAPABILITIES, self.cfg.bearer_caps);
        }
        if let Some(c) = &challenge {
            b.avp_h(true, avp::CHALLENGE, c);
        }
        if !self.cfg.vendor_name.is_empty() {
            b.avp_h(false, avp::VENDOR_NAME, self.cfg.vendor_name.as_bytes());
        }
        let m = b.finish();
        self.send_control(m, now, fx);
    }

    fn send_stopccn(&mut self, rc: &ResultCode, now: Instant, fx: &mut Effects) {
        let mut b = ControlBuilder::new(self.peer_tunnel, 0, self.hide_secret());
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::STOPCCN)
            .avp_h_u16(true, avp::ASSIGNED_TUNNEL_ID, self.local_tunnel)
            .avp_h(true, avp::RESULT_CODE, &rc.encode());
        let m = b.finish();
        self.send_control(m, now, fx);
    }

    fn send_cdn(&mut self, rc: &ResultCode, now: Instant, fx: &mut Effects) {
        let mut b = ControlBuilder::new(self.peer_tunnel, self.peer_session, self.hide_secret());
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::CDN)
            .avp_h(true, avp::RESULT_CODE, &rc.encode())
            .avp_h_u16(true, avp::ASSIGNED_SESSION_ID, self.local_session);
        let m = b.finish();
        self.send_control(m, now, fx);
    }

    fn set_state(&mut self, s: State) {
        self.state = s;
    }

    fn set_down(&mut self, reason: DownReason, fx: &mut Effects) {
        if self.down.is_none() {
            self.down = Some(reason);
        }
        if !self.down_reported {
            self.down_reported = true;
            fx.down = self.down.clone();
        }
    }

    /// Clear the call (if any) and the tunnel, then wait in `Closing` for
    /// the StopCCN to be acknowledged.
    fn teardown(
        &mut self,
        reason: DownReason,
        cdn: ResultCode,
        stop: ResultCode,
        now: Instant,
        fx: &mut Effects,
    ) {
        // A call is only worth clearing once the LNS knows of it.
        if matches!(self.state, State::Established | State::WaitSession) && self.peer_session != 0 {
            self.send_cdn(&cdn, now, fx);
        }
        self.send_stopccn(&stop, now, fx);
        self.set_state(State::Closing);
        self.set_down(reason, fx);
    }

    /// Clear the tunnel with a general-error StopCCN.
    fn fail(&mut self, reason: DownReason, rc: ResultCode, now: Instant, fx: &mut Effects) {
        // The session is going with the tunnel; StopCCN implies it (§5.7).
        self.send_stopccn(&rc, now, fx);
        self.set_state(State::Closing);
        self.set_down(reason, fx);
    }

    fn next_deadline(&self) -> Option<Instant> {
        let hello = (!self.cfg.hello_interval.is_zero()
            && matches!(self.state, State::Established | State::WaitSession)
            && self.rel.idle())
        .then(|| self.last_rx + self.cfg.hello_interval);
        match (self.rel.deadline(), hello) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn on_tick(&mut self, now: Instant, fx: &mut Effects) {
        if matches!(self.state, State::Idle | State::Closed) && self.rel.idle() {
            return;
        }
        if self.rel.tick(now, &mut fx.out).is_err() {
            self.rel.abandon();
            let was_closing = self.state == State::Closing;
            self.set_state(State::Closed);
            if !was_closing {
                self.set_down(DownReason::Timeout, fx);
            }
            return;
        }
        if !self.cfg.hello_interval.is_zero()
            && matches!(self.state, State::Established | State::WaitSession)
            && self.rel.idle()
            && now.saturating_duration_since(self.last_rx) >= self.cfg.hello_interval
        {
            let mut b = ControlBuilder::new(self.peer_tunnel, 0, None);
            b.avp_u16(true, avp::MESSAGE_TYPE, msg::HELLO);
            let m = b.finish();
            self.send_control(m, now, fx);
            // The HELLO itself is now what times a dead peer out; restart
            // the idle clock so the next one waits a full interval.
            self.last_rx = now;
        }
    }

    /// Data message: whether to hand the payload to PPP.
    fn on_data(&mut self, hdr: wire::Header, now: Instant) -> bool {
        if self.state != State::Established
            || hdr.tunnel_id != self.local_tunnel
            || hdr.session_id != self.local_session
        {
            return false;
        }
        self.last_rx = now;
        if let Some((ns, _)) = hdr.seq {
            // §5.4: a peer sending sequence numbers wants them back.
            self.data_seq = true;
            if let Some(exp) = self.data_nr
                && wire::seq_lt(ns, exp)
            {
                // PPP copes with loss but not with reordering: drop late
                // and duplicated frames.
                return false;
            }
            self.data_nr = Some(ns.wrapping_add(1));
        }
        true
    }

    fn on_control(&mut self, hdr: wire::Header, body: &[u8], now: Instant, fx: &mut Effects) {
        // Replies to SCCRQ already carry our tunnel ID; anything else is
        // for some other tunnel.
        if hdr.tunnel_id != self.local_tunnel || self.state == State::Idle {
            return;
        }
        let Some((ns, nr)) = hdr.seq else { return };
        // Reject malformed messages before acknowledging anything: an ack
        // would tell the LNS we accepted it.
        let secret = self.cfg.secret_bytes().map(<[u8]>::to_vec);
        if wire::decode_control(body, secret.as_deref()).is_err() {
            return;
        }
        self.last_rx = now;
        self.rel.on_ack(nr, now, &mut fx.out);
        if !body.is_empty() {
            match self.rel.on_message(ns, body) {
                Received::Deliver(bodies) => {
                    for b in bodies {
                        // Already validated, or validated when queued.
                        if let Ok(m) = wire::decode_control(&b, secret.as_deref()) {
                            self.dispatch(m, now, fx);
                        }
                    }
                }
                Received::Held => {}
            }
        }
        if let Some(zlb) = self.rel.take_ack(self.peer_tunnel) {
            fx.out.push(zlb);
        }
        if self.state == State::Closing && self.rel.idle() {
            self.set_state(State::Closed);
        }
    }

    fn dispatch(&mut self, m: ControlMsg, now: Instant, fx: &mut Effects) {
        let Some(t) = m.msg_type else { return };
        if !msg::is_known(t) {
            if m.type_mandatory && !matches!(self.state, State::Closing | State::Closed) {
                self.fail(
                    DownReason::Protocol(format!("unknown mandatory message type {t}")),
                    ResultCode::new(
                        result::GENERAL_ERROR,
                        Some(result::ERR_UNKNOWN_MANDATORY),
                        "unknown message type",
                    ),
                    now,
                    fx,
                );
            }
            return;
        }
        // After StopCCN, in either direction, there is nothing left to do
        // but acknowledge.
        if matches!(self.state, State::Closing | State::Closed) {
            return;
        }
        if t == msg::STOPCCN {
            self.rel.abandon();
            self.set_state(State::Closed);
            self.set_down(DownReason::PeerStopCcn(m.result.unwrap_or_default()), fx);
            return;
        }
        if let Some(attr) = m.unknown_mandatory {
            let rc = ResultCode::new(
                result::GENERAL_ERROR,
                Some(result::ERR_UNKNOWN_MANDATORY),
                "unknown mandatory AVP",
            );
            let reason = DownReason::Protocol(format!("unknown mandatory AVP {attr}"));
            // §4.1: in a call message it clears the call, else the tunnel.
            // Our tunnel has only the one call, so it goes either way.
            if msg::is_session(t) && self.state != State::WaitTunnel {
                if self.peer_session == 0 {
                    self.peer_session = m.assigned_session_id.unwrap_or(0);
                }
                self.send_cdn(&rc, now, fx);
                self.fail(
                    reason,
                    ResultCode::new(result::STOPCCN_CLEAR, None, ""),
                    now,
                    fx,
                );
            } else {
                self.fail(reason, rc, now, fx);
            }
            return;
        }
        if m.sequencing_required {
            self.data_seq = true;
        }
        match (t, self.state) {
            (msg::SCCRP, State::WaitTunnel) => self.on_sccrp(m, now, fx),
            (msg::ICRP, State::WaitSession) => self.on_icrp(m, now, fx),
            (msg::CDN, State::WaitSession | State::Established) => {
                // Our only call is gone; the tunnel has no further use.
                let rc = m.result.unwrap_or_default();
                self.send_stopccn(&ResultCode::new(result::STOPCCN_CLEAR, None, ""), now, fx);
                self.set_state(State::Closing);
                self.set_down(DownReason::PeerCdn(rc), fx);
            }
            // HELLO needs only its acknowledgement; WEN and SLI carry
            // nothing a synchronous PPP link needs. Anything else is out of
            // place for a LAC and ignored rather than escalated.
            _ => {}
        }
    }

    fn on_sccrp(&mut self, m: ControlMsg, now: Instant, fx: &mut Effects) {
        let missing = |what: &str| DownReason::Protocol(format!("SCCRP without {what}"));
        let bad = ResultCode::new(
            result::GENERAL_ERROR,
            Some(result::ERR_OUT_OF_RANGE),
            "missing AVP",
        );
        let Some(peer_tunnel) = m.assigned_tunnel_id.filter(|&t| t != 0) else {
            return self.fail(missing("Assigned Tunnel ID"), bad, now, fx);
        };
        self.peer_tunnel = peer_tunnel;
        match m.protocol_version {
            Some((1, 0)) => {}
            Some(_) => {
                return self.fail(
                    DownReason::Protocol("unsupported protocol version".into()),
                    ResultCode::new(result::STOPCCN_BAD_VERSION, None, ""),
                    now,
                    fx,
                );
            }
            None => return self.fail(missing("Protocol Version"), bad, now, fx),
        }
        if m.host_name.is_none() {
            return self.fail(missing("Host Name"), bad, now, fx);
        }
        if m.framing_caps.is_none() {
            return self.fail(missing("Framing Capabilities"), bad, now, fx);
        }
        let not_auth = || ResultCode::new(result::STOPCCN_NOT_AUTHORIZED, None, "");
        if let Some(ours) = self.our_challenge {
            let expected = self
                .cfg
                .secret_bytes()
                .map(|s| wire::challenge_response(msg::SCCRP, s, &ours));
            let ok = match (&m.challenge_response, expected) {
                (Some(got), Some(want)) => ct_eq(got, &want),
                _ => false,
            };
            if !ok {
                return self.fail(DownReason::AuthFailed, not_auth(), now, fx);
            }
        }
        let response = match (&m.challenge, self.cfg.secret_bytes()) {
            (Some(c), Some(s)) => Some(wire::challenge_response(msg::SCCCN, s, c)),
            (Some(_), None) => return self.fail(DownReason::AuthFailed, not_auth(), now, fx),
            (None, _) => None,
        };
        if let Some(w) = m.receive_window {
            self.rel.set_peer_window(w);
        }

        let mut b = ControlBuilder::new(self.peer_tunnel, 0, self.hide_secret());
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCCN);
        if let Some(r) = &response {
            b.avp_h(true, avp::CHALLENGE_RESPONSE, r);
        }
        let sccn = b.finish();
        self.send_control(sccn, now, fx);

        let mut b = ControlBuilder::new(self.peer_tunnel, 0, self.hide_secret());
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::ICRQ)
            .avp_h_u16(true, avp::ASSIGNED_SESSION_ID, self.local_session)
            .avp_h_u32(true, avp::CALL_SERIAL_NUMBER, self.call_serial);
        if self.cfg.bearer_type != 0 {
            b.avp_h_u32(true, avp::BEARER_TYPE, self.cfg.bearer_type);
        }
        if let Some(n) = &self.cfg.called_number {
            b.avp_h(true, avp::CALLED_NUMBER, n.as_bytes());
        }
        if let Some(n) = &self.cfg.calling_number {
            b.avp_h(true, avp::CALLING_NUMBER, n.as_bytes());
        }
        let icrq = b.finish();
        self.send_control(icrq, now, fx);
        self.set_state(State::WaitSession);
    }

    fn on_icrp(&mut self, m: ControlMsg, now: Instant, fx: &mut Effects) {
        let Some(peer_session) = m.assigned_session_id.filter(|&s| s != 0) else {
            return self.fail(
                DownReason::Protocol("ICRP without Assigned Session ID".into()),
                ResultCode::new(
                    result::GENERAL_ERROR,
                    Some(result::ERR_OUT_OF_RANGE),
                    "missing AVP",
                ),
                now,
                fx,
            );
        };
        self.peer_session = peer_session;
        let mut b = ControlBuilder::new(self.peer_tunnel, self.peer_session, self.hide_secret());
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::ICCN)
            .avp_h_u32(true, avp::TX_CONNECT_SPEED, self.cfg.connect_speed)
            .avp_h_u32(true, avp::FRAMING_TYPE, self.cfg.framing_type);
        if self.data_seq {
            b.avp(true, avp::SEQUENCING_REQUIRED, &[]);
        }
        let iccn = b.finish();
        self.send_control(iccn, now, fx);
        self.set_state(State::Established);
    }
}

/// Compare without an early exit, so timing does not leak how much of a
/// forged Challenge Response was right.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
