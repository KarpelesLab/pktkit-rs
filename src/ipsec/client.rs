//! [`Client`]: a [`Session`] driven over a host UDP socket.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use super::session::{DownReason, Event, Session};
use super::{Config, State};
use crate::time::Instant;

type UdpHandler = Arc<dyn Fn(u16, u16, &[u8]) + Send + Sync>;
type DownHandler = Arc<dyn Fn(&DownReason) + Send + Sync>;

/// The longest the reader thread blocks, so it notices `close` promptly.
const MAX_WAIT: Duration = Duration::from_millis(250);

/// The longest [`Client::connect_cancellable`] blocks between looks at its
/// cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(50);

struct Inner {
    socket: UdpSocket,
    session: Mutex<Session>,
    udp_handler: Arc<Mutex<Option<UdpHandler>>>,
    down_handler: Arc<Mutex<Option<DownHandler>>>,
    closed: AtomicBool,
    local_addr: SocketAddr,
}

/// An IPsec client connection: phase 1 and the first Quick Mode run inside
/// [`connect`](Self::connect); after that a background thread receives,
/// answers DPD, rekeys and sends keepalives.
///
/// Dropping the client (or calling [`close`](Self::close)) deletes the SAs
/// on the server. Handlers run on the background thread; a handler that
/// holds the last `Arc<Client>` must not expect `close` to wait for that
/// thread.
pub struct Client {
    inner: Arc<Inner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("local_addr", &self.inner.local_addr)
            .field("state", &self.state())
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Client {
    /// Bind a UDP socket, negotiate phase 1 and an ESP SA with
    /// `cfg.server`, and start the background thread. Blocks until the SA is
    /// up or [`Config::handshake_timeout`] passes.
    pub fn connect(cfg: Config) -> crate::Result<Arc<Client>> {
        Self::connect_cancellable(cfg, &AtomicBool::new(false))
    }

    /// [`connect`](Self::connect), giving up as soon as `cancel` is set:
    /// another thread sets it to abandon the handshake, which then fails
    /// with `Interrupted` within 50 ms or so. Whatever was
    /// already negotiated with the server is deleted, as by
    /// [`close`](Self::close).
    pub fn connect_cancellable(cfg: Config, cancel: &AtomicBool) -> crate::Result<Arc<Client>> {
        cfg.validate()?;
        let unspecified = match cfg.server {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let bind = cfg.local_bind.unwrap_or(SocketAddr::new(unspecified, 0));
        let socket = UdpSocket::bind(bind)?;
        // Our identity and selectors name the address our packets leave
        // from; for an unspecified bind, ask the routing table by connecting
        // a throwaway socket (UDP connect sends nothing).
        let local_ip = if bind.ip().is_unspecified() {
            let probe = UdpSocket::bind(SocketAddr::new(unspecified, 0))?;
            probe.connect(cfg.server)?;
            probe.local_addr()?.ip()
        } else {
            bind.ip()
        };
        let local_addr = SocketAddr::new(local_ip, socket.local_addr()?.port());
        let session = Session::new(cfg, local_ip, Instant::now())?;
        let inner = Arc::new(Inner {
            socket,
            session: Mutex::new(session),
            udp_handler: Arc::new(Mutex::new(None)),
            down_handler: Arc::new(Mutex::new(None)),
            closed: AtomicBool::new(false),
            local_addr,
        });
        inner.handshake(cancel)?;
        let worker = inner.clone();
        let thread = std::thread::Builder::new()
            .name("pktkit-ipsec".into())
            .spawn(move || worker.run())?;
        Ok(Arc::new(Client {
            inner,
            thread: Mutex::new(Some(thread)),
        }))
    }

    /// Send `payload` as UDP from `src_port` to the server's `dst_port`
    /// through the ESP SA. The inner UDP checksum is 0 over IPv4; see the
    /// module docs.
    pub fn send_udp(&self, src_port: u16, dst_port: u16, payload: &[u8]) -> crate::Result<()> {
        let mut s = lock(&self.inner.session);
        s.send_udp(src_port, dst_port, payload, Instant::now())?;
        self.inner.flush(&mut s)
    }

    /// Set the handler for decrypted inbound UDP: `(src_port, dst_port,
    /// payload)`. It runs on the background thread.
    pub fn set_udp_handler(&self, f: impl Fn(u16, u16, &[u8]) + Send + Sync + 'static) {
        *lock(&self.inner.udp_handler) = Some(Arc::new(f));
    }

    /// Set the handler called once when the session goes down: deleted by
    /// the server, dead peer, expiry, or [`close`](Self::close).
    pub fn on_down(&self, f: impl Fn(&DownReason) + Send + Sync + 'static) {
        *lock(&self.inner.down_handler) = Some(Arc::new(f));
    }

    /// Where the session is.
    pub fn state(&self) -> State {
        lock(&self.inner.session).state()
    }

    /// Our address: the local IP our packets leave from and the bound port.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Delete the SAs on the server and stop the background thread.
    pub fn close(&self) {
        if self.inner.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let events = {
            let mut s = lock(&self.inner.session);
            s.close(Instant::now());
            let _ = self.inner.flush(&mut s);
            drain(&mut s)
        };
        self.inner.dispatch(events);
        if let Some(t) = lock(&self.thread).take()
            && t.thread().id() != std::thread::current().id()
        {
            let _ = t.join();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

fn drain(s: &mut Session) -> Vec<Event> {
    std::iter::from_fn(|| s.poll_event()).collect()
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

impl Inner {
    fn flush(&self, s: &mut Session) -> crate::Result<()> {
        let mut res = Ok(());
        while let Some(t) = s.poll_transmit() {
            if let Err(e) = self.socket.send_to(&t.data, t.dst) {
                res = Err(e);
            }
        }
        res
    }

    /// How long to block in `recv_from` before a timer is due.
    fn wait(&self, s: &Session, cap: Duration) -> Duration {
        let now = Instant::now();
        s.next_timeout()
            .map_or(cap, |t| t.saturating_duration_since(now))
            .clamp(Duration::from_millis(1), cap)
    }

    /// Receive one datagram (or time out) and run due timers.
    fn step(&self, buf: &mut [u8], cap: Duration) -> crate::Result<Vec<Event>> {
        let wait = self.wait(&lock(&self.session), cap);
        self.socket.set_read_timeout(Some(wait))?;
        let got = match self.socket.recv_from(buf) {
            Ok(r) => Some(r),
            // Windows reports an ICMP unreachable for an earlier send this
            // way, even on an unconnected socket; retransmission handles it.
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::ConnectionReset => None,
            Err(e) => return Err(e),
        };
        let mut s = lock(&self.session);
        let now = Instant::now();
        if let Some((n, from)) = got {
            s.handle_datagram(from, &buf[..n], now);
        }
        if s.next_timeout().is_some_and(|t| t <= now) {
            s.handle_timeout(now);
        }
        // A send failure is transient (no route yet, buffer full); the
        // protocol's own retransmissions recover from it.
        let _ = self.flush(&mut s);
        Ok(drain(&mut s))
    }

    fn handshake(&self, cancel: &AtomicBool) -> crate::Result<()> {
        {
            let mut s = lock(&self.session);
            self.flush(&mut s)?;
        }
        let mut buf = vec![0u8; 65536];
        loop {
            if cancel.load(Ordering::Acquire) {
                // Phase 1 may be up already: the server should not keep
                // an SA nobody will use until it times out.
                let mut s = lock(&self.session);
                s.close(Instant::now());
                let _ = self.flush(&mut s);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "ipsec: connect cancelled",
                ));
            }
            for e in self.step(&mut buf, CANCEL_POLL)? {
                match e {
                    Event::Up => return Ok(()),
                    Event::Down(why) => {
                        let kind = match why {
                            DownReason::Failed(ref m) if m.contains("timed out") => {
                                io::ErrorKind::TimedOut
                            }
                            _ => io::ErrorKind::ConnectionRefused,
                        };
                        return Err(io::Error::new(kind, format!("ipsec: {why}")));
                    }
                    _ => {}
                }
            }
        }
    }

    fn dispatch(&self, events: Vec<Event>) {
        for e in events {
            match e {
                Event::Udp {
                    src_port,
                    dst_port,
                    payload,
                } => {
                    let h = lock(&self.udp_handler).clone();
                    if let Some(h) = h {
                        h(src_port, dst_port, &payload);
                    }
                }
                Event::Down(why) => {
                    let h = lock(&self.down_handler).take();
                    if let Some(h) = h {
                        h(&why);
                    }
                }
                _ => {}
            }
        }
    }

    fn run(&self) {
        let mut buf = vec![0u8; 65536];
        while !self.closed.load(Ordering::Acquire) {
            match self.step(&mut buf, MAX_WAIT) {
                Ok(events) => self.dispatch(events),
                Err(_) => {
                    // The socket itself failed; nothing more can be sent or
                    // received.
                    let events = {
                        let mut s = lock(&self.session);
                        s.close(Instant::now());
                        drain(&mut s)
                    };
                    self.dispatch(events);
                    return;
                }
            }
            if lock(&self.session).state() == State::Closed {
                return;
            }
        }
    }
}
