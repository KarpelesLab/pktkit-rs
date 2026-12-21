//! The SOCKS server: a host TCP listener whose outbound side is a [`Dialer`].

use super::codec::{
    self, Command, Method, Reply, SOCKS4_VERSION, SOCKS5_VERSION, Socks4Request, Socks5Request,
    TargetAddr, UdpHeader, UserPass,
};
use super::dialer::{DatagramSocket, Dialer, Stream, host_resolve};
use crate::Result;
use crate::time::Instant;
use std::collections::HashMap;
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// How often a blocked thread looks up to check for shutdown and idleness.
/// Every socket read and write is bounded by it, so it is also how long
/// [`Server::close`] takes to reach an established connection.
const POLL: Duration = Duration::from_millis(200);

/// Handshake bytes a client may send ahead of what the server has parsed.
/// The largest legitimate message is a SOCKS4a request (two 255-byte
/// fields) or an RFC 1929 request (two 255-byte fields).
const MAX_HANDSHAKE: usize = 4096;

/// Of the addresses a name resolves to, how many a CONNECT tries in turn.
const MAX_DIAL_ATTEMPTS: usize = 4;

/// Destinations one UDP association takes replies from: those the client
/// has sent to most recently. Past this the least recently used is
/// forgotten, and its replies dropped until the client sends to it again.
const MAX_UDP_PEERS: usize = 256;

/// Hostnames one UDP association keeps resolved.
const MAX_UDP_NAMES: usize = 64;

/// Decides whether an RFC 1929 username and password are good.
pub type CredentialCheck = Arc<dyn Fn(&[u8], &[u8]) -> bool + Send + Sync>;

/// Knobs for [`Server`].
///
/// ```no_run
/// use pktkit::socks::{HostDialer, Server, ServerConfig};
/// use std::sync::Arc;
/// # fn main() -> std::io::Result<()> {
/// let cfg = ServerConfig::new("127.0.0.1:1080".parse().unwrap())
///     .credentials([("alice", "s3cret")])
///     .max_connections(64);
/// let server = Server::bind(cfg, Arc::new(HostDialer))?;
/// server.serve()
/// # }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct ServerConfig {
    /// The host address to listen on.
    pub listen: SocketAddr,
    /// Accept SOCKS4 and SOCKS4a requests. On by default. SOCKS4 has no
    /// passwords, so it is refused whenever [`auth`](Self::auth) is set.
    pub socks4: bool,
    /// Accept SOCKS5 requests. On by default.
    pub socks5: bool,
    /// Require RFC 1929 username/password authentication, checked by this.
    /// `None` (the default) offers only NO AUTHENTICATION REQUIRED.
    pub auth: Option<CredentialCheck>,
    /// Serve SOCKS5 UDP ASSOCIATE. On by default.
    pub udp: bool,
    /// The host address the UDP relay socket binds and announces. By
    /// default it is the address the client reached the server on.
    pub udp_addr: Option<IpAddr>,
    /// Resolve requested hostnames with the host's resolver instead of the
    /// dialer's. Off by default: the point of dialing through a virtual
    /// network is usually that names resolve there too, and leak nothing
    /// to the host's DNS.
    pub resolve_on_host: bool,
    /// How long one outbound connect may take. 10 s by default.
    pub connect_timeout: Duration,
    /// How long a client has to complete negotiation and send its request.
    /// 10 s by default.
    pub handshake_timeout: Duration,
    /// Close a relayed connection after this long with nothing moving in
    /// either direction. 5 minutes by default; `None` never.
    pub idle_timeout: Option<Duration>,
    /// The most client connections served at once, UDP associations'
    /// control connections included; more are accepted and closed at once.
    /// 1024 by default.
    pub max_connections: usize,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("socks::ServerConfig")
            .field("listen", &self.listen)
            .field("socks4", &self.socks4)
            .field("socks5", &self.socks5)
            .field("auth", &self.auth.as_ref().map(|_| "<credential check>"))
            .field("udp", &self.udp)
            .field("udp_addr", &self.udp_addr)
            .field("resolve_on_host", &self.resolve_on_host)
            .field("connect_timeout", &self.connect_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

impl ServerConfig {
    /// Defaults, listening on `listen`.
    pub fn new(listen: SocketAddr) -> ServerConfig {
        ServerConfig {
            listen,
            socks4: true,
            socks5: true,
            auth: None,
            udp: true,
            udp_addr: None,
            resolve_on_host: false,
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Some(Duration::from_secs(300)),
            max_connections: 1024,
        }
    }

    /// Require username/password authentication, judged by `check`.
    #[must_use]
    pub fn auth(mut self, check: impl Fn(&[u8], &[u8]) -> bool + Send + Sync + 'static) -> Self {
        self.auth = Some(Arc::new(check));
        self
    }

    /// Require username/password authentication against a fixed list of
    /// `(username, password)` pairs.
    #[must_use]
    pub fn credentials<U, P>(self, list: impl IntoIterator<Item = (U, P)>) -> Self
    where
        U: AsRef<[u8]>,
        P: AsRef<[u8]>,
    {
        let list: Vec<(Vec<u8>, Vec<u8>)> = list
            .into_iter()
            .map(|(u, p)| (u.as_ref().to_vec(), p.as_ref().to_vec()))
            .collect();
        self.auth(move |user, pass| {
            // Every entry is compared in full, so the time taken does not
            // say which user exists or how much of a password matched.
            list.iter()
                .fold(false, |ok, (u, p)| ok | (ct_eq(u, user) & ct_eq(p, pass)))
        })
    }
}

setters! {
    ServerConfig {
        set listen: SocketAddr;
        set socks4: bool;
        set socks5: bool;
        set udp: bool;
        some udp_addr: IpAddr;
        set resolve_on_host: bool;
        set connect_timeout: Duration;
        set handshake_timeout: Duration;
        set idle_timeout: Option<Duration>;
        set max_connections: usize;
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// State shared by the accept loop and every connection thread.
struct Inner {
    cfg: ServerConfig,
    dialer: Arc<dyn Dialer>,
    stop: AtomicBool,
    active: AtomicUsize,
}

/// A SOCKS4/4a/5 proxy server listening on a host TCP port.
///
/// Each client connection gets its own thread, and one more for the second
/// direction of a relayed stream. Connection threads are detached: after
/// [`close`](Self::close) they notice within a fraction of a second and
/// wind down on their own, closing their sockets; a connect still in
/// progress finishes (or times out) first and its result is discarded.
/// [`active_connections`](Self::active_connections) counts them.
pub struct Server {
    inner: Arc<Inner>,
    local: SocketAddr,
    /// Taken by whichever of `serve` or `spawn` runs the accept loop, so
    /// that the port is released as soon as that loop ends.
    listener: Mutex<Option<TcpListener>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("socks::Server")
            .field("local_addr", &self.local)
            .field("active", &self.active_connections())
            .field("closed", &self.inner.stop.load(Ordering::Relaxed))
            .finish()
    }
}

impl Server {
    /// Bind the listening socket. Nothing is accepted until
    /// [`serve`](Self::serve) or [`spawn`](Self::spawn).
    pub fn bind(cfg: ServerConfig, dialer: Arc<dyn Dialer>) -> Result<Arc<Server>> {
        let listener = TcpListener::bind(cfg.listen)?;
        let local = listener.local_addr()?;
        Ok(Arc::new(Server {
            inner: Arc::new(Inner {
                cfg,
                dialer,
                stop: AtomicBool::new(false),
                active: AtomicUsize::new(0),
            }),
            local,
            listener: Mutex::new(Some(listener)),
            thread: Mutex::new(None),
        }))
    }

    /// The address the server listens on, with the port the OS picked if
    /// the configuration asked for port 0.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Client connections being served now.
    pub fn active_connections(&self) -> usize {
        self.inner.active.load(Ordering::Acquire)
    }

    fn take_listener(&self) -> Result<TcpListener> {
        if self.inner.stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "server closed"));
        }
        self.listener.lock().unwrap().take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AlreadyExists, "server is already serving")
        })
    }

    /// Accept and serve clients on this thread until [`close`](Self::close).
    pub fn serve(&self) -> Result<()> {
        let listener = self.take_listener()?;
        accept_loop(&self.inner, listener);
        Ok(())
    }

    /// Accept and serve clients on a background thread until
    /// [`close`](Self::close), which joins it.
    pub fn spawn(&self) -> Result<()> {
        let listener = self.take_listener()?;
        let inner = self.inner.clone();
        let handle = thread::Builder::new()
            .name("socks-accept".into())
            .spawn(move || accept_loop(&inner, listener))?;
        *self.thread.lock().unwrap() = Some(handle);
        Ok(())
    }

    /// Stop accepting and tell every connection to wind down. Returns once
    /// the listening socket is closed when the loop runs on
    /// [`spawn`](Self::spawn)'s thread; a [`serve`](Self::serve) on another
    /// thread returns shortly after. Idempotent; dropping the server
    /// does the same.
    pub fn close(&self) {
        if !self.inner.stop.swap(true, Ordering::AcqRel) {
            // Not serving: the socket can go now.
            drop(self.listener.lock().unwrap().take());
            // `accept` cannot be interrupted portably; a connection of our
            // own wakes it to see the flag.
            let mut wake = self.local;
            if wake.ip().is_unspecified() {
                wake.set_ip(match wake {
                    SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
                    SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
                });
            }
            let _ = TcpStream::connect_timeout(&wake, Duration::from_secs(1));
        }
        if let Some(h) = self.thread.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.close();
    }
}

/// Counts a connection for as long as it lives.
struct Active(Arc<Inner>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(inner: &Arc<Inner>, listener: TcpListener) {
    loop {
        let accepted = listener.accept();
        if inner.stop.load(Ordering::Acquire) {
            return;
        }
        let (stream, peer) = match accepted {
            Ok(a) => a,
            // Out of descriptors or a similar transient fault: back off
            // rather than spin on an error that will repeat at once.
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        if inner.active.load(Ordering::Acquire) >= inner.cfg.max_connections {
            continue;
        }
        inner.active.fetch_add(1, Ordering::AcqRel);
        let guard = Active(inner.clone());
        // On a failed spawn the closure, and the guard in it, drop here.
        let _ = thread::Builder::new()
            .name("socks-conn".into())
            .spawn(move || {
                let inner = guard.0.clone();
                let _ = Conn {
                    inner: &inner,
                    client: stream,
                    peer,
                    buf: Vec::new(),
                }
                .run();
                drop(guard);
            });
    }
}

fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Compare endpoints alike whether they arrived on an IPv4 socket or as
/// IPv4-mapped addresses on a dual-stack one.
fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

fn unspecified_v4() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
}

/// One client connection, from greeting to teardown.
struct Conn<'a> {
    inner: &'a Arc<Inner>,
    client: TcpStream,
    peer: SocketAddr,
    /// Bytes read from the client and not yet parsed. What is left after
    /// the request is the start of the client's data, sent before it saw
    /// our reply, and goes upstream first.
    buf: Vec<u8>,
}

impl Conn<'_> {
    fn stopped(&self) -> bool {
        self.inner.stop.load(Ordering::Acquire)
    }

    fn run(mut self) -> Result<()> {
        let _ = self.client.set_nodelay(true);
        self.client
            .set_write_timeout(Some(self.inner.cfg.handshake_timeout))?;
        // A timeout past what an Instant can hold would panic when added;
        // a year is as good as for ever here.
        let limit = self
            .inner
            .cfg
            .handshake_timeout
            .min(Duration::from_secs(365 * 86400));
        let deadline = Instant::now() + limit;
        let version = self.read_msg(deadline, |b| Ok(b.first().map(|&v| (v, 0))))?;
        match version {
            SOCKS4_VERSION if self.inner.cfg.socks4 => self.socks4(deadline),
            SOCKS5_VERSION if self.inner.cfg.socks5 => self.socks5(deadline),
            _ => Ok(()),
        }
    }

    /// Read until `parse` finds a whole message in the buffer, consume it
    /// and return it.
    fn read_msg<T>(
        &mut self,
        deadline: Instant,
        parse: impl Fn(&[u8]) -> Result<Option<(T, usize)>>,
    ) -> Result<T> {
        loop {
            if let Some((v, n)) = parse(&self.buf)? {
                self.buf.drain(..n);
                return Ok(v);
            }
            if self.buf.len() > MAX_HANDSHAKE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "handshake too long",
                ));
            }
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "handshake timeout"))?;
            self.client.set_read_timeout(Some(left.min(POLL)))?;
            let mut tmp = [0u8; 512];
            match io::Read::read(&mut self.client, &mut tmp) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if timed_out(&e) => {
                    if self.stopped() {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "server closed"));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        io::Write::write_all(&mut self.client, bytes)
    }

    fn socks4(mut self, deadline: Instant) -> Result<()> {
        let req = self.read_msg(deadline, Socks4Request::parse)?;
        let reject = codec::encode_socks4_reply(false, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        // SOCKS4 can carry no password, and BIND is not offered.
        if self.inner.cfg.auth.is_some() || req.command != Command::CONNECT {
            return self.send(&reject);
        }
        let upstream = match self.connect(&req.target) {
            Ok(s) => s,
            Err(_) => return self.send(&reject),
        };
        // DSTIP and DSTPORT are ignored by clients on CONNECT; zeros are
        // what most servers send.
        self.send(&codec::encode_socks4_reply(
            true,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        ))?;
        self.relay(upstream)
    }

    fn socks5(mut self, deadline: Instant) -> Result<()> {
        let methods = self.read_msg(deadline, codec::parse_greeting)?;
        let want = if self.inner.cfg.auth.is_some() {
            Method::USER_PASS
        } else {
            Method::NO_AUTH
        };
        if !methods.contains(&want) {
            return self.send(&[SOCKS5_VERSION, Method::NO_ACCEPTABLE.0]);
        }
        self.send(&[SOCKS5_VERSION, want.0])?;
        if let Some(check) = self.inner.cfg.auth.clone() {
            let creds = self.read_msg(deadline, UserPass::parse)?;
            let ok = check(&creds.username, &creds.password);
            self.send(&codec::encode_user_pass_reply(ok))?;
            if !ok {
                return Ok(());
            }
        }
        let req = match self.read_msg(deadline, Socks5Request::parse) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                return self.reply5(Reply::ADDRESS_TYPE_NOT_SUPPORTED, unspecified_v4());
            }
            Err(e) => return Err(e),
        };
        match req.command {
            Command::CONNECT => match self.connect(&req.target) {
                Ok(upstream) => {
                    let bound = upstream.local_addr().unwrap_or_else(|_| unspecified_v4());
                    self.reply5(Reply::SUCCEEDED, bound)?;
                    self.relay(upstream)
                }
                Err(e) => self.reply5(Reply::from_io_error(&e), unspecified_v4()),
            },
            Command::UDP_ASSOCIATE if self.inner.cfg.udp => self.associate(req.target),
            _ => self.reply5(Reply::COMMAND_NOT_SUPPORTED, unspecified_v4()),
        }
    }

    fn reply5(&mut self, reply: Reply, bound: SocketAddr) -> Result<()> {
        self.send(&codec::encode_socks5_reply(reply, bound))
    }

    /// Resolve `target` and connect to the first address that answers.
    fn connect(&self, target: &TargetAddr) -> Result<Box<dyn Stream>> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no addresses");
        for addr in resolve(self.inner, target)?
            .into_iter()
            .take(MAX_DIAL_ATTEMPTS)
        {
            if self.stopped() {
                break;
            }
            match self
                .inner
                .dialer
                .dial_tcp(addr, self.inner.cfg.connect_timeout)
            {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Pipe bytes both ways between the client and `upstream` until both
    /// sides have finished, one fails, or the link goes idle.
    fn relay(self, upstream: Box<dyn Stream>) -> Result<()> {
        let client: Arc<dyn Stream> = Arc::new(self.client);
        let upstream: Arc<dyn Stream> = Arc::from(upstream);
        for s in [&client, &upstream] {
            s.set_read_timeout(Some(POLL))?;
            s.set_write_timeout(Some(POLL))?;
        }
        let link = Arc::new(Link {
            inner: self.inner.clone(),
            epoch: Instant::now(),
            last: AtomicU64::new(0),
            dead: AtomicBool::new(false),
        });
        if !self.buf.is_empty() && !link.write_all(&*upstream, &self.buf) {
            return Ok(());
        }
        let back = {
            let (link, client, upstream) = (link.clone(), client.clone(), upstream.clone());
            thread::Builder::new()
                .name("socks-pipe".into())
                .spawn(move || link.pump(&*upstream, &*client))?
        };
        link.pump(&*client, &*upstream);
        let _ = back.join();
        Ok(())
    }

    fn associate(mut self, announced: TargetAddr) -> Result<()> {
        let ip = match self.inner.cfg.udp_addr {
            Some(ip) => ip,
            None => self.client.local_addr()?.ip(),
        };
        let relay = match UdpSocket::bind((ip, 0)).and_then(|s| {
            s.set_read_timeout(Some(POLL))?;
            Ok((s.local_addr()?, s))
        }) {
            Ok((bound, s)) => {
                self.reply5(Reply::SUCCEEDED, bound)?;
                s
            }
            Err(e) => return self.reply5(Reply::from_io_error(&e), unspecified_v4()),
        };
        let assoc = Arc::new(Assoc {
            inner: self.inner.clone(),
            relay,
            control_ip: self.peer.ip().to_canonical(),
            announced_port: announced.port(),
            client: Mutex::new(None),
            out: Mutex::new([None, None]),
            peers: Mutex::new(HashMap::new()),
            names: Mutex::new(HashMap::new()),
            readers: Mutex::new(Vec::new()),
            done: AtomicBool::new(false),
        });
        let relay_thread = {
            let assoc = assoc.clone();
            thread::Builder::new()
                .name("socks-udp".into())
                .spawn(move || assoc.relay_loop())?
        };
        // The association lasts as long as the control connection
        // (RFC 1928 §7): wait for it to close, ignoring anything sent on it.
        let _ = self.client.set_read_timeout(Some(POLL));
        let mut tmp = [0u8; 256];
        while !self.stopped() {
            match io::Read::read(&mut self.client, &mut tmp) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if timed_out(&e) => {}
                Err(_) => break,
            }
        }
        assoc.done.store(true, Ordering::Release);
        let _ = relay_thread.join();
        // The relay thread, the only one to start readers, has ended.
        let readers = std::mem::take(&mut *assoc.readers.lock().unwrap());
        for h in readers {
            let _ = h.join();
        }
        Ok(())
    }
}

/// Resolve a target to the addresses to try, preferred first.
fn resolve(inner: &Inner, target: &TargetAddr) -> Result<Vec<SocketAddr>> {
    let (host, port) = match target {
        TargetAddr::Ip(a) => return Ok(vec![*a]),
        TargetAddr::Domain(h, p) => (h.as_str(), *p),
    };
    // A literal needs no resolver; SOCKS4a and SOCKS5 clients send them
    // as names often enough.
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let ips = if inner.cfg.resolve_on_host {
        host_resolve(host)?
    } else {
        inner.dialer.resolve(host)?
    };
    if ips.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no addresses"));
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// The two directions of one relayed stream.
struct Link {
    inner: Arc<Inner>,
    epoch: Instant,
    /// When data last moved either way, in ms since `epoch`.
    last: AtomicU64,
    /// Set when either direction fails or the link idles out, to bring the
    /// other one down too.
    dead: AtomicBool,
}

impl Link {
    fn touch(&self) {
        let ms = self.epoch.elapsed().as_millis() as u64;
        self.last.store(ms, Ordering::Relaxed);
    }

    /// Whether to give up: the server is closing, the other direction
    /// failed, or nothing has moved for the idle timeout.
    fn should_stop(&self) -> bool {
        if self.dead.load(Ordering::Acquire) || self.inner.stop.load(Ordering::Acquire) {
            return true;
        }
        if let Some(idle) = self.inner.cfg.idle_timeout {
            let quiet = (self.epoch.elapsed().as_millis() as u64)
                .saturating_sub(self.last.load(Ordering::Relaxed));
            if quiet >= idle.as_millis() as u64 {
                self.dead.store(true, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Write all of `buf`, riding out write timeouts while the link lives.
    fn write_all(&self, dst: &dyn Stream, mut buf: &[u8]) -> bool {
        while !buf.is_empty() {
            match dst.write(buf) {
                Ok(0) => break,
                Ok(n) => {
                    buf = &buf[n..];
                    self.touch();
                }
                Err(e) if timed_out(&e) => {
                    if self.should_stop() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if !buf.is_empty() {
            self.dead.store(true, Ordering::Release);
        }
        buf.is_empty()
    }

    /// Copy `src` to `dst` until `src` ends, then pass the end on as a
    /// half-close so the other direction can still finish.
    fn pump(&self, src: &dyn Stream, dst: &dyn Stream) {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) => {
                    let _ = dst.shutdown_write();
                    return;
                }
                Ok(n) => {
                    self.touch();
                    if !self.write_all(dst, &buf[..n]) {
                        return;
                    }
                }
                Err(e) if timed_out(&e) => {
                    if self.should_stop() {
                        return;
                    }
                }
                Err(_) => {
                    self.dead.store(true, Ordering::Release);
                    return;
                }
            }
        }
    }
}

/// A UDP ASSOCIATE: the host relay socket the client talks to, and the
/// dialer's sockets the datagrams go on to their destinations from.
struct Assoc {
    inner: Arc<Inner>,
    relay: UdpSocket,
    /// Datagrams are taken only from the control connection's peer...
    control_ip: IpAddr,
    /// ...and from the port it announced, unless it announced 0.
    announced_port: u16,
    /// The client's UDP endpoint, pinned by its first valid datagram:
    /// where replies go, and the only source taken after.
    client: Mutex<Option<SocketAddr>>,
    /// The outbound sockets, IPv4's then IPv6's, each opened when the
    /// client first sends to that family, or both the same dual-stack
    /// socket. One for every destination, so that all see the same source
    /// port, as from the client's own socket.
    out: Mutex<[Option<Arc<dyn DatagramSocket>>; 2]>,
    /// The endpoints the client has sent to, and when it last did. Replies
    /// from anyone else are dropped, as a NAT with address and port
    /// dependent filtering (RFC 4787 §5) drops them: a relay that passed
    /// on whatever reached its port would let anyone who learnt it send to
    /// the client.
    peers: Mutex<HashMap<SocketAddr, Instant>>,
    names: Mutex<HashMap<(String, u16), SocketAddr>>,
    /// The outbound sockets' readers, joined at teardown.
    readers: Mutex<Vec<JoinHandle<()>>>,
    done: AtomicBool,
}

impl Assoc {
    fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire) || self.inner.stop.load(Ordering::Acquire)
    }

    fn relay_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; 65536];
        while !self.finished() {
            // Timeouts, and errors such as an ICMP refusal of an earlier
            // reply to the client, leave the relay running.
            if let Ok((n, src)) = self.relay.recv_from(&mut buf) {
                self.from_client(&buf[..n], src);
            }
        }
    }

    fn source_allowed(&self, src: SocketAddr) -> bool {
        match *self.client.lock().unwrap() {
            Some(pinned) => canonical(pinned) == canonical(src),
            None => {
                src.ip().to_canonical() == self.control_ip
                    && (self.announced_port == 0 || src.port() == self.announced_port)
            }
        }
    }

    fn from_client(self: &Arc<Self>, dgram: &[u8], src: SocketAddr) {
        if !self.source_allowed(src) {
            return;
        }
        let Ok((hdr, off)) = UdpHeader::parse(dgram) else {
            return;
        };
        // Reassembly is optional (RFC 1928 §7) and nobody fragments; a
        // fragment is dropped.
        if hdr.frag != 0 {
            return;
        }
        // An IPv4-mapped destination is sent to as IPv4, so that it needs
        // no dual-stack socket, and its replies match it.
        let Some(dst) = self.resolve(&hdr.target).map(canonical) else {
            return;
        };
        self.client.lock().unwrap().get_or_insert(src);
        let Some(sock) = self.outbound(dst.is_ipv6()) else {
            return;
        };
        self.allow(dst);
        let _ = sock.send_to(&dgram[off..], dst);
    }

    /// Take replies from `dst` from now on.
    fn allow(&self, dst: SocketAddr) {
        let mut peers = self.peers.lock().unwrap();
        let oldest = (peers.len() >= MAX_UDP_PEERS && !peers.contains_key(&dst))
            .then(|| peers.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k))
            .flatten();
        if let Some(oldest) = oldest {
            peers.remove(&oldest);
        }
        peers.insert(dst, Instant::now());
    }

    fn resolve(&self, target: &TargetAddr) -> Option<SocketAddr> {
        let TargetAddr::Domain(host, port) = target else {
            return resolve(&self.inner, target).ok()?.first().copied();
        };
        let key = (host.clone(), *port);
        if let Some(a) = self.names.lock().unwrap().get(&key) {
            return Some(*a);
        }
        let a = *resolve(&self.inner, target).ok()?.first()?;
        let mut names = self.names.lock().unwrap();
        // A client sending to ever new names must not grow this without
        // bound.
        if names.len() >= MAX_UDP_NAMES {
            names.clear();
        }
        names.insert(key, a);
        Some(a)
    }

    /// The outbound socket for one family, opening it (and its reader) on
    /// first use. Only the relay thread calls this.
    fn outbound(self: &Arc<Self>, v6: bool) -> Option<Arc<dyn DatagramSocket>> {
        let mut out = self.out.lock().unwrap();
        if let Some(s) = &out[usize::from(v6)] {
            return Some(s.clone());
        }
        // On the association's first datagram, one socket for both
        // families if the dialer has one, so that a peer reached over IPv4
        // and over IPv6 sees one source port.
        if out.iter().all(Option::is_none)
            && let Some(sock) = self.inner.dialer.bind_udp_dual()
        {
            let sock = self.start_reader(Arc::from(sock))?;
            *out = [Some(sock.clone()), Some(sock.clone())];
            return Some(sock);
        }
        let any: IpAddr = if v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        let sock = self.start_reader(Arc::from(self.inner.dialer.bind_udp(any).ok()?))?;
        out[usize::from(v6)] = Some(sock.clone());
        Some(sock)
    }

    /// Start the thread passing `sock`'s replies to the client.
    fn start_reader(
        self: &Arc<Self>,
        sock: Arc<dyn DatagramSocket>,
    ) -> Option<Arc<dyn DatagramSocket>> {
        sock.set_read_timeout(Some(POLL)).ok()?;
        let reader = {
            let (assoc, sock) = (self.clone(), sock.clone());
            thread::Builder::new()
                .name("socks-udp-out".into())
                .spawn(move || assoc.read_replies(&*sock))
                .ok()?
        };
        self.readers.lock().unwrap().push(reader);
        Some(sock)
    }

    /// Forward what the destinations send back to the client, each headed
    /// with its sender's address.
    fn read_replies(&self, sock: &dyn DatagramSocket) {
        let mut buf = vec![0u8; 65536];
        let mut out = Vec::with_capacity(65536 + 22);
        while !self.finished() {
            let (n, src) = match sock.recv_from(&mut buf) {
                Ok(r) => r,
                // A refusal of an earlier datagram (Windows reports one on
                // an unconnected socket as a reset) concerns one
                // destination; the socket carries on for the rest.
                Err(e)
                    if timed_out(&e)
                        || matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                        ) =>
                {
                    continue;
                }
                Err(_) => return,
            };
            let src = canonical(src);
            if !self.peers.lock().unwrap().contains_key(&src) {
                continue;
            }
            let Some(client) = *self.client.lock().unwrap() else {
                continue;
            };
            out.clear();
            let hdr = UdpHeader {
                frag: 0,
                target: TargetAddr::Ip(src),
            };
            if hdr.encode(&mut out).is_ok() {
                out.extend_from_slice(&buf[..n]);
                let _ = self.relay.send_to(&out, client);
            }
        }
    }
}
