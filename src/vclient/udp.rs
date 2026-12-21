//! UDP over the virtual network.
//!
//! A [`UdpConn`] is a connected UDP socket: it sends datagrams to a fixed
//! remote and receives datagrams from that remote. A [`UdpSocket`] is an
//! unconnected one: bound to a local port, it sends to any remote and
//! receives from any. Both frame their datagrams as IP packets pushed
//! through the owning [`Client`](super::Client)'s L3 handler. Inbound UDP
//! packets the client receives go to the connected socket whose 4-tuple
//! matches exactly, and failing that to the unconnected socket bound to
//! their destination port, as a kernel's lookup prefers the more specific
//! socket. DNS does not use either: [`Resolver`](super::Resolver) queries
//! its servers from the host's own sockets.

use super::next_ipv4_id;
use super::tcp::pick_port;
use crate::time::Instant;
use crate::{IpPrefix, Packet, Protocol, checksum};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// 4-tuple key for a connected UDP socket, from the client's point of view.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub(crate) struct UdpKey {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
}

pub(crate) struct UdpState {
    /// For an unconnected socket only `local_port` means anything.
    key: UdpKey,
    rx: Mutex<RxQueue>,
    signal: Condvar,
    sink: Arc<dyn Fn(&[u8]) + Send + Sync>,
    /// Set when the owning client closes.
    closed: AtomicBool,
    /// The remote's port refused a datagram (an ICMP port unreachable came
    /// back): the next `send` or `recv` reports it, once, as a connected
    /// socket's pending error (`sk_err` on Linux) is. Never set on an
    /// unconnected socket, which Linux does not tell of refusals either
    /// (short of `IP_RECVERR`): one refusing peer must not fail the
    /// exchanges with every other.
    refused: AtomicBool,
}

/// Bytes a socket holds for its reader before further datagrams are
/// dropped, as a kernel socket's receive buffer bounds it.
const RX_BUF_BYTES: usize = 256 * 1024;

/// What each queued datagram is charged on top of its payload, for its
/// queue slot and allocation, as a kernel charges an skb's truesize rather
/// than its payload. Counting payload alone, empty datagrams cost nothing
/// and could be queued without limit.
const DATAGRAM_OVERHEAD: usize = 64;

/// Datagrams a socket queues for its reader, whatever their size.
const RX_QUEUE_MAX: usize = 1024;

/// Datagrams waiting to be read, each with its sender, and what they are
/// charged in all.
#[derive(Default)]
struct RxQueue {
    q: VecDeque<(SocketAddr, Vec<u8>)>,
    bytes: usize,
}

fn charge(d: &[u8]) -> usize {
    d.len() + DATAGRAM_OVERHEAD
}

impl RxQueue {
    fn pop_front(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        let d = self.q.pop_front()?;
        self.bytes -= charge(&d.1);
        Some(d)
    }
}

fn client_closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "client is closed")
}

impl UdpState {
    fn new(key: UdpKey, sink: Arc<dyn Fn(&[u8]) + Send + Sync>) -> Arc<UdpState> {
        Arc::new(UdpState {
            key,
            rx: Mutex::new(RxQueue::default()),
            signal: Condvar::new(),
            sink,
            closed: AtomicBool::new(false),
            refused: AtomicBool::new(false),
        })
    }

    /// Take the refusal the remote reported, if one is pending.
    fn take_refusal(&self) -> io::Result<()> {
        if self.refused.swap(false, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "the remote port refused a datagram",
            ));
        }
        Ok(())
    }

    /// Queue a datagram from `src` for the reader. When the reader has
    /// fallen behind and the buffer is full, the datagram is dropped, as UDP
    /// allows: an unread socket must not grow without bound.
    fn deliver(&self, src: SocketAddr, payload: &[u8]) {
        let mut rx = self.rx.lock().unwrap();
        // One datagram always fits, whatever its size, as with a kernel
        // socket's receive buffer.
        if !rx.q.is_empty()
            && (rx.bytes + charge(payload) > RX_BUF_BYTES || rx.q.len() >= RX_QUEUE_MAX)
        {
            return;
        }
        rx.bytes += charge(payload);
        rx.q.push_back((src, payload.to_vec()));
        drop(rx);
        self.signal.notify_all();
    }

    /// Take the next datagram, waiting for one as `timeout` and
    /// `nonblocking` allow. Shared by both kinds of socket.
    fn recv(
        &self,
        buf: &mut [u8],
        timeout: Option<Duration>,
        nonblocking: bool,
    ) -> io::Result<(usize, SocketAddr)> {
        let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        let mut rx = self.rx.lock().unwrap();
        loop {
            // Ahead of what is queued, as Linux checks sk_err first.
            self.take_refusal()?;
            if let Some((src, dgram)) = rx.pop_front() {
                let n = dgram.len().min(buf.len());
                buf[..n].copy_from_slice(&dgram[..n]);
                return Ok((n, src));
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(client_closed());
            }
            // Without threads nothing could deliver a datagram while we wait.
            if cfg!(target_family = "wasm") || nonblocking {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "no datagram queued",
                ));
            }
            match deadline {
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return Err(io::Error::new(io::ErrorKind::WouldBlock, "recv timeout"));
                    }
                    let (g, _) = self.signal.wait_timeout(rx, d - now).unwrap();
                    rx = g;
                }
                None => rx = self.signal.wait(rx).unwrap(),
            }
        }
    }

    /// Frame `buf` from `local` to `remote` and send it, unless the client
    /// has closed or it is too large to frame.
    fn send(&self, local: SocketAddr, remote: SocketAddr, buf: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(client_closed());
        }
        // The IPv4 total length and the UDP / IPv6 payload lengths are 16
        // bits: past these, they would wrap and describe another datagram.
        let max = if remote.is_ipv4() {
            65535 - 20 - 8
        } else {
            65535 - 8
        };
        if buf.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too large",
            ));
        }
        let pkt = wrap_udp(local.ip(), local.port(), remote.ip(), remote.port(), buf);
        (self.sink)(&pkt);
        Ok(buf.len())
    }
}

/// A connected UDP socket over the virtual network.
pub struct UdpConn {
    state: Arc<UdpState>,
    read_timeout: Mutex<Option<Duration>>,
    nonblocking: AtomicBool,
    stack: Arc<UdpStack>,
}

impl core::fmt::Debug for UdpConn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("vclient::UdpConn")
            .field("key", &self.state.key)
            .finish()
    }
}

impl UdpConn {
    /// Local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::new(self.state.key.local_ip, self.state.key.local_port)
    }

    /// The remote this socket is connected to.
    pub fn peer_addr(&self) -> SocketAddr {
        SocketAddr::new(self.state.key.remote, self.state.key.remote_port)
    }

    /// Bound how long a blocking [`recv`](Self::recv) waits; it then fails with
    /// `WouldBlock`. `None`, the default, waits for ever.
    pub fn set_read_timeout(&self, t: Option<Duration>) {
        *self.read_timeout.lock().unwrap() = t;
    }

    /// Switch between blocking and non-blocking [`recv`](Self::recv). On
    /// `wasm32` it never waits, whatever this is set to.
    pub fn set_nonblocking(&self, nonblocking: bool) {
        self.nonblocking.store(nonblocking, Ordering::Relaxed);
    }

    /// Send a datagram to the connected remote.
    ///
    /// If the remote refused an earlier datagram (an ICMP port unreachable
    /// came back) and no `send` or [`recv`](Self::recv) has reported it
    /// yet, this fails with `ConnectionRefused` instead of sending, as a
    /// connected socket does on Linux. The socket stays open: the next
    /// call sends.
    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        if self.state.closed.load(Ordering::Acquire) {
            return Err(client_closed());
        }
        self.state.take_refusal()?;
        self.state.send(self.local_addr(), self.peer_addr(), buf)
    }

    /// Receive the next datagram from the connected remote, blocking until one
    /// arrives or the read timeout elapses. In non-blocking mode, returns
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) when none is queued.
    ///
    /// A refusal from the remote not yet reported (see [`send`](Self::send))
    /// is reported first, as `ConnectionRefused`, and wakes a blocked
    /// `recv`: without it, a request to a closed port would wait out the
    /// whole timeout for an answer that is never coming.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = *self.read_timeout.lock().unwrap();
        let nonblocking = self.nonblocking.load(Ordering::Relaxed);
        Ok(self.state.recv(buf, timeout, nonblocking)?.0)
    }
}

impl Drop for UdpConn {
    fn drop(&mut self) {
        let mut socks = self.stack.socks.lock().unwrap();
        // Only our own entry, never a later socket's on the same 4-tuple.
        if socks
            .connected
            .get(&self.state.key)
            .is_some_and(|s| Arc::ptr_eq(s, &self.state))
        {
            socks.connected.remove(&self.state.key);
        }
    }
}

/// An unconnected UDP socket over the virtual network, from
/// [`Client::bind_udp`](super::Client::bind_udp).
///
/// It is bound to one port at every address of the client, in both
/// families, and follows changes made with
/// [`L3Device::set_addr`](crate::L3Device::set_addr), as a socket bound to
/// the wildcard address does. Each datagram leaves from the client's address
/// in the destination's family, so every peer sees the same source port.
/// A datagram for its port that a [`UdpConn`] matches exactly goes to that
/// `UdpConn` instead.
///
/// Dropping it, or the client closing, releases the port.
pub struct UdpSocket {
    state: Arc<UdpState>,
    read_timeout: Mutex<Option<Duration>>,
    nonblocking: AtomicBool,
    stack: Arc<UdpStack>,
    /// The client's primary address, shared so that a change is seen here.
    addr: Arc<Mutex<IpPrefix>>,
    secondary: Option<IpPrefix>,
}

impl core::fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("vclient::UdpSocket")
            .field("local_addr", &self.local_addr())
            .finish()
    }
}

impl UdpSocket {
    /// The client's current primary address and the port this socket is
    /// bound to. It receives at the secondary address too.
    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::new(self.addr.lock().unwrap().addr(), self.state.key.local_port)
    }

    /// Bound how long a blocking [`recv_from`](Self::recv_from) waits; it
    /// then fails with `WouldBlock`. `None`, the default, waits for ever.
    pub fn set_read_timeout(&self, t: Option<Duration>) {
        *self.read_timeout.lock().unwrap() = t;
    }

    /// Switch between blocking and non-blocking
    /// [`recv_from`](Self::recv_from). On `wasm32` it never waits, whatever
    /// this is set to.
    pub fn set_nonblocking(&self, nonblocking: bool) {
        self.nonblocking.store(nonblocking, Ordering::Relaxed);
    }

    /// Send a datagram to `addr`, from the client's address in its family.
    ///
    /// Fails with `InvalidInput` when the client has no address in that
    /// family, `addr` has port 0, or the datagram is too large for one IP
    /// packet.
    pub fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        // An IPv4-mapped destination is the IPv4 host, as on a dual-stack
        // kernel socket; framed as IPv6 it would go nowhere.
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot send to port 0",
            ));
        }
        let primary = *self.addr.lock().unwrap();
        let local = source_ip(primary, self.secondary, addr.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "no local address in the right family for this destination",
            )
        })?;
        self.state
            .send(SocketAddr::new(local, self.state.key.local_port), addr, buf)
    }

    /// Receive the next datagram and who sent it, blocking until one
    /// arrives or the read timeout elapses. In non-blocking mode, returns
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) when none is queued. A
    /// datagram longer than `buf` is cut short, the rest lost.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let timeout = *self.read_timeout.lock().unwrap();
        let nonblocking = self.nonblocking.load(Ordering::Relaxed);
        self.state.recv(buf, timeout, nonblocking)
    }

    /// Release the port now rather than at drop. Datagrams already queued
    /// can still be read; nothing more arrives.
    pub fn close(&self) {
        let mut socks = self.stack.socks.lock().unwrap();
        let port = self.state.key.local_port;
        // Only our own entry, never a later socket's on the same port.
        if socks
            .bound
            .get(&port)
            .is_some_and(|s| Arc::ptr_eq(s, &self.state))
        {
            socks.bound.remove(&port);
        }
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        self.close();
    }
}

/// The client's address to send to `remote` from: the primary one if the
/// families match, else the secondary one if that does.
fn source_ip(primary: IpPrefix, secondary: Option<IpPrefix>, remote: IpAddr) -> Option<IpAddr> {
    if primary.is_v4() == remote.is_ipv4() {
        return Some(primary.addr());
    }
    secondary
        .filter(|p| p.is_v4() == remote.is_ipv4())
        .map(IpPrefix::addr)
}

/// A client's open UDP sockets, both kinds under one lock so that a port
/// is checked and claimed against both at once.
#[derive(Default)]
struct Sockets {
    connected: HashMap<UdpKey, Arc<UdpState>>,
    /// Unconnected sockets by local port.
    bound: HashMap<u16, Arc<UdpState>>,
}

/// Per-client UDP socket registry.
pub(crate) struct UdpStack {
    socks: Mutex<Sockets>,
    sink: Arc<dyn Fn(&[u8]) + Send + Sync>,
    next_port: Mutex<u16>,
    closed: AtomicBool,
}

impl UdpStack {
    pub fn new(sink: Arc<dyn Fn(&[u8]) + Send + Sync>) -> Arc<UdpStack> {
        Arc::new(UdpStack {
            socks: Mutex::new(Sockets::default()),
            sink,
            next_port: Mutex::new(0),
            closed: AtomicBool::new(false),
        })
    }

    /// Open a connected UDP socket to `remote` from `local_ip`.
    pub fn dial(self: &Arc<Self>, local_ip: IpAddr, remote: SocketAddr) -> io::Result<UdpConn> {
        // Picked and registered under the one lock (see the TCP dial).
        let mut socks = self.socks.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(client_closed());
        }
        // A bound socket's port is left alone: the dial's exact match would
        // take that socket's datagrams from this remote.
        let local_port = pick_port(&mut self.next_port.lock().unwrap(), local_ip, remote, |p| {
            socks.bound.contains_key(&p)
                || socks.connected.contains_key(&UdpKey {
                    local_ip,
                    local_port: p,
                    remote: remote.ip(),
                    remote_port: remote.port(),
                })
        })?;
        let key = UdpKey {
            local_ip,
            local_port,
            remote: remote.ip(),
            remote_port: remote.port(),
        };
        let state = UdpState::new(key, self.sink.clone());
        socks.connected.insert(key, state.clone());
        Ok(UdpConn {
            state,
            read_timeout: Mutex::new(None),
            nonblocking: AtomicBool::new(false),
            stack: self.clone(),
        })
    }

    /// Open an unconnected UDP socket on `port` at the client's addresses,
    /// `addr` (shared with the client) and `secondary`; port 0 picks a free
    /// ephemeral one. A port a connected socket uses is taken, as without
    /// `SO_REUSEADDR`.
    pub fn bind(
        self: &Arc<Self>,
        port: u16,
        addr: Arc<Mutex<IpPrefix>>,
        secondary: Option<IpPrefix>,
    ) -> io::Result<UdpSocket> {
        let mut socks = self.socks.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(client_closed());
        }
        let in_use = |socks: &Sockets, p: u16| {
            socks.bound.contains_key(&p) || socks.connected.keys().any(|k| k.local_port == p)
        };
        let port = if port == 0 {
            let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            pick_port(
                &mut self.next_port.lock().unwrap(),
                any,
                SocketAddr::new(any, 0),
                |p| in_use(&socks, p),
            )?
        } else if in_use(&socks, port) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "UDP port already in use",
            ));
        } else {
            port
        };
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let key = UdpKey {
            local_ip: any,
            local_port: port,
            remote: any,
            remote_port: 0,
        };
        let state = UdpState::new(key, self.sink.clone());
        socks.bound.insert(port, state.clone());
        Ok(UdpSocket {
            state,
            read_timeout: Mutex::new(None),
            nonblocking: AtomicBool::new(false),
            stack: self.clone(),
            addr,
            secondary,
        })
    }

    /// Close every socket and wake its readers; no new ones can be opened.
    pub fn shutdown(&self) {
        let mut socks = self.socks.lock().unwrap();
        self.closed.store(true, Ordering::Release);
        let Sockets { connected, bound } = &mut *socks;
        for s in connected
            .drain()
            .map(|(_, s)| s)
            .chain(bound.drain().map(|(_, s)| s))
        {
            // Under the rx lock, so a reader between its checks and its wait
            // cannot miss the wakeup.
            let _rx = s.rx.lock().unwrap();
            s.closed.store(true, Ordering::Release);
            s.signal.notify_all();
        }
    }

    /// Demultiplex an inbound UDP packet: to the connected socket that
    /// matches its 4-tuple, else to the unconnected socket bound to its
    /// destination port if it is addressed to `ours`, the client's address
    /// in its family. Returns `true` if it was consumed.
    pub fn handle_inbound(&self, pkt: &Packet, ours: IpAddr) -> bool {
        if pkt.ip_protocol() != Protocol::UDP {
            return false;
        }
        let (src, dst) = match (pkt.src_addr(), pkt.dst_addr()) {
            (Some(s), Some(d)) => (s, d),
            _ => return false,
        };
        let udp = pkt.payload();
        if udp.len() < 8 {
            return false;
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if len < 8 || udp.len() < len {
            return false;
        }
        // A damaged datagram is dropped (RFC 768). Over IPv4 a zero
        // checksum means the sender computed none; over IPv6 the checksum
        // is mandatory and a zero one is invalid (RFC 8200 §8.1).
        let sum = u16::from_be_bytes([udp[6], udp[7]]);
        let valid = if sum == 0 {
            src.is_ipv4()
        } else {
            checksum::raw_transport_sum(Protocol::UDP, src, dst, &udp[..len]) == 0xFFFF
        };
        if !valid {
            return false;
        }
        let payload = &udp[8..len];
        // Inbound: packet src=remote, dst=us. Key by remote = src.
        let key = UdpKey {
            local_ip: dst,
            local_port: dst_port,
            remote: src,
            remote_port: src_port,
        };
        let state = {
            let socks = self.socks.lock().unwrap();
            match socks.connected.get(&key) {
                Some(s) => s.clone(),
                None if dst == ours => match socks.bound.get(&dst_port) {
                    Some(s) => s.clone(),
                    None => return false,
                },
                None => return false,
            }
        };
        state.deliver(SocketAddr::new(src, src_port), payload);
        true
    }

    /// Take an ICMP error about a datagram we sent: an ICMPv4 port
    /// unreachable (type 3 code 3) or ICMPv6 one (type 1 code 4) quoting a
    /// datagram of a connected socket marks the socket refused (see
    /// [`UdpConn::send`]). Returns `true` if the message was one of those,
    /// whether or not it was acted on.
    ///
    /// Nothing on the path is authenticated, so the quote has to match (RFC
    /// 5927 §4.1 asks as much of TCP): a valid checksum, and a quoted
    /// datagram from our address to a socket's remote, between its ports.
    pub fn handle_icmp(&self, pkt: &Packet) -> bool {
        let v6 = match (pkt.version(), pkt.ip_protocol()) {
            (4, Protocol::ICMP) => false,
            (6, Protocol::ICMPV6) => true,
            _ => return false,
        };
        let msg = pkt.payload();
        if msg.len() < 8 {
            return false;
        }
        match (v6, msg[0], msg[1]) {
            (false, 3, 3) | (true, 1, 4) => {}
            _ => return false,
        }
        if pkt.verify_transport_checksum() != Some(true) {
            return true;
        }
        let inner = Packet::from_slice(&msg[8..]);
        if inner.version() != pkt.version() || inner.ip_protocol() != Protocol::UDP {
            return true;
        }
        let off = inner.transport_offset();
        let (Some(ours), Some(remote), Some(udp)) = (
            inner.src_addr(),
            inner.dst_addr(),
            inner.as_bytes().get(off..off + 4),
        ) else {
            return true;
        };
        if pkt.dst_addr() != Some(ours) {
            return true;
        }
        let key = UdpKey {
            local_ip: ours,
            local_port: u16::from_be_bytes([udp[0], udp[1]]),
            remote,
            remote_port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let Some(state) = self.socks.lock().unwrap().connected.get(&key).cloned() else {
            return true;
        };
        // Under the rx lock, so a reader between its checks and its wait
        // cannot miss the wakeup.
        let _rx = state.rx.lock().unwrap();
        state.refused.store(true, Ordering::Release);
        state.signal.notify_all();
        true
    }
}

// --- IP/UDP framing ---------------------------------------------------------

fn wrap_udp(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => wrap_udp_v4(s, src_port, d, dst_port, payload),
        (IpAddr::V6(s), IpAddr::V6(d)) => wrap_udp_v6(s, src_port, d, dst_port, payload),
        _ => Vec::new(),
    }
}

fn wrap_udp_v4(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut ip = Vec::with_capacity(total);
    ip.resize(20, 0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&next_ipv4_id().to_be_bytes());
    ip[8] = 64;
    ip[9] = Protocol::UDP.as_u8();
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ipcs = checksum::checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ipcs.to_be_bytes());
    crate::build::append_udp(&mut ip, src.into(), dst.into(), sp, dp, payload);
    ip
}

fn wrap_udp_v6(src: Ipv6Addr, sp: u16, dst: Ipv6Addr, dp: u16, payload: &[u8]) -> Vec<u8> {
    let total = 40 + 8 + payload.len();
    let mut ip = Vec::with_capacity(total);
    ip.resize(40, 0);
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
    ip[6] = Protocol::UDP.as_u8();
    ip[7] = 64;
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());
    crate::build::append_udp(&mut ip, src.into(), dst.into(), sp, dp, payload);
    ip
}

#[cfg(test)]
mod tests {
    use super::*;

    /// For tests of connected sockets alone, which match whatever this is.
    const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    #[test]
    fn udp_v4_checksum_validates_at_receiver() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let pkt = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            1234,
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            b"hi",
        );
        // IP header checksum folds to zero.
        assert_eq!(checksum::checksum(&pkt[..20]), 0);
        let udp = &pkt[20..];
        // pseudo + full UDP folds to 0xFFFF (i.e. complement is 0).
        let pseudo = checksum::pseudo_header_checksum(Protocol::UDP, src, dst, udp.len() as u16);
        let body = !checksum::checksum(udp);
        assert_eq!(checksum::combine_checksums(pseudo, body), 0xFFFF);
    }

    #[test]
    fn udp_in_ip_matches_standalone_datagram() {
        for (src, dst, header) in [("10.0.0.1", "10.0.0.2", 20), ("fd00::1", "fd00::2", 40)] {
            let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
            for n in [0, 1, 1401, if header == 20 { 65507 } else { 65527 }] {
                let data = vec![0xa5; n];
                let packet = wrap_udp(src, 1234, dst, 53, &data);
                assert_eq!(packet.len(), header + 8 + n);
                assert_eq!(
                    &packet[header..],
                    crate::build::build_udp(src, dst, 1234, 53, &data)
                );
                assert_eq!(
                    Packet::from_slice(&packet).verify_transport_checksum(),
                    Some(true)
                );
            }
        }
    }

    #[test]
    fn dial_then_inbound_demux_delivers() {
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let cc = captured.clone();
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> =
            Arc::new(move |b: &[u8]| cc.lock().unwrap().push(b.to_vec()));
        let stack = UdpStack::new(sink);

        let conn = stack
            .dial(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SocketAddr::from(([10, 0, 0, 1], 53)),
            )
            .unwrap();
        conn.send(b"query").unwrap();
        assert_eq!(captured.lock().unwrap().len(), 1);

        // A valid checksum and matching ports do not make a datagram
        // addressed to another host ours.
        let other = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 3),
            conn.local_addr().port(),
            b"wrong host",
        );
        assert!(!stack.handle_inbound(Packet::from_slice(&other), ANY));

        // Craft an inbound reply 10.0.0.1:53 -> 10.0.0.2:<local>.
        let reply = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            conn.local_addr().port(),
            b"answer",
        );
        assert!(stack.handle_inbound(Packet::from_slice(&reply), ANY));

        conn.set_read_timeout(Some(Duration::from_secs(1)));
        let mut buf = [0u8; 16];
        let n = conn.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"answer");
    }

    #[test]
    fn a_huge_read_timeout_means_no_deadline() {
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(|_b: &[u8]| {});
        let stack = UdpStack::new(sink);
        let conn = stack
            .dial(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SocketAddr::from(([10, 0, 0, 1], 53)),
            )
            .unwrap();
        conn.set_read_timeout(Some(Duration::MAX));
        conn.set_nonblocking(true);
        let err = conn.recv(&mut [0; 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn datagrams_with_a_bad_checksum_are_dropped() {
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(|_b: &[u8]| {});
        let stack = UdpStack::new(sink);
        let (us4, peer4) = (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let (us6, peer6): (Ipv6Addr, Ipv6Addr) =
            ("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap());
        let v4 = stack
            .dial(IpAddr::V4(us4), SocketAddr::from((peer4, 53)))
            .unwrap();
        let v6 = stack
            .dial(IpAddr::V6(us6), SocketAddr::from((peer6, 53)))
            .unwrap();
        let reply4 = wrap_udp_v4(peer4, 53, us4, v4.local_addr().port(), b"answer");
        let reply6 = wrap_udp_v6(peer6, 53, us6, v6.local_addr().port(), b"answer");

        for (reply, at) in [(&reply4, 20), (&reply6, 40)] {
            let mut bad = reply.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(!stack.handle_inbound(Packet::from_slice(&bad), ANY));
            // No checksum at all: none needed over IPv4, invalid over IPv6.
            let mut none = reply.clone();
            none[at + 6..at + 8].copy_from_slice(&[0, 0]);
            assert_eq!(
                stack.handle_inbound(Packet::from_slice(&none), ANY),
                at == 20
            );
            assert!(stack.handle_inbound(Packet::from_slice(reply), ANY));
        }
        assert_eq!(v4.state.rx.lock().unwrap().q.len(), 2);
        assert_eq!(v6.state.rx.lock().unwrap().q.len(), 1);
    }

    #[test]
    fn oversized_datagrams_are_refused_and_ids_vary() {
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let s = sent.clone();
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> =
            Arc::new(move |b: &[u8]| s.lock().unwrap().push(b.to_vec()));
        let stack = UdpStack::new(sink);
        let v4 = stack
            .dial(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SocketAddr::from(([10, 0, 0, 1], 53)),
            )
            .unwrap();
        let err = v4.send(&vec![0u8; 65508]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(sent.lock().unwrap().is_empty());
        v4.send(&vec![0u8; 65507]).unwrap();
        v4.send(b"x").unwrap();
        {
            let sent = sent.lock().unwrap();
            assert_eq!(u16::from_be_bytes([sent[0][2], sent[0][3]]), 65535);
            assert_eq!(sent[0].len(), 65535);
            // Fragmentable datagrams, so each needs its own ID (RFC 6864).
            assert_ne!(sent[0][4..6], sent[1][4..6]);
        }

        let v6 = stack
            .dial(
                IpAddr::V6("fd00::2".parse().unwrap()),
                SocketAddr::from(("fd00::1".parse::<Ipv6Addr>().unwrap(), 53)),
            )
            .unwrap();
        assert!(v6.send(&vec![0u8; 65528]).is_err());
        v6.send(&vec![0u8; 65527]).unwrap();
    }

    #[test]
    fn port_wrap_skips_sockets_still_open() {
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(|_b: &[u8]| {});
        let stack = UdpStack::new(sink);
        let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let remote = SocketAddr::from(([10, 0, 0, 1], 53));
        let before = *stack.next_port.lock().unwrap();
        let first = stack.dial(local, remote).unwrap();
        // Wind the counter back: the port `first` still holds comes round.
        *stack.next_port.lock().unwrap() = before;
        let second = stack.dial(local, remote).unwrap();
        assert_ne!(second.local_addr().port(), first.local_addr().port());

        drop(first);
        // `second` still receives.
        let reply = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            second.local_addr().port(),
            b"answer",
        );
        assert!(stack.handle_inbound(Packet::from_slice(&reply), ANY));
    }

    #[test]
    fn fragmented_reply_is_reassembled() {
        use crate::L3Device;
        use crate::fragment::{Fragmentation, fragment_ipv4};

        let client = super::super::Client::new(super::super::ClientConfig::default().prefix(
            crate::IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 24),
        ));
        let conn = client
            .dial_udp(SocketAddr::from(([10, 0, 0, 1], 53)))
            .unwrap();
        conn.set_nonblocking(true);
        let port = conn.local_addr().port();
        // Where the second fragment's data starts, the payload looks like a
        // UDP header for this socket: read as one, it would be delivered.
        let mut payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let at = 1480 - 8;
        payload[at..at + 2].copy_from_slice(&53u16.to_be_bytes());
        payload[at + 2..at + 4].copy_from_slice(&port.to_be_bytes());
        payload[at + 4..at + 6].copy_from_slice(&16u16.to_be_bytes());
        payload[at + 6..at + 8].copy_from_slice(&[0, 0]);
        let mut reply = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            port,
            &payload,
        );
        reply[4..6].copy_from_slice(&0x77u16.to_be_bytes());
        let Fragmentation::Fragments(frags) = fragment_ipv4(Packet::from_slice(&reply), 1500)
        else {
            panic!("expected fragments");
        };

        let mut buf = vec![0u8; 8192];
        client.send(Packet::from_slice(&frags[1])).unwrap();
        assert!(conn.recv(&mut buf).is_err(), "a fragment read as UDP");
        for f in frags.iter().rev() {
            client.send(Packet::from_slice(f)).unwrap();
        }
        let n = conn.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &payload[..]);
    }

    #[test]
    fn receive_queue_is_bounded() {
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(|_b: &[u8]| {});
        let stack = UdpStack::new(sink);
        let conn = stack
            .dial(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SocketAddr::from(([10, 0, 0, 1], 53)),
            )
            .unwrap();
        let payload = vec![0u8; 1000];
        let reply = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            conn.local_addr().port(),
            &payload,
        );
        for _ in 0..1000 {
            stack.handle_inbound(Packet::from_slice(&reply), ANY);
        }
        let rx = conn.state.rx.lock().unwrap();
        assert!(rx.bytes <= RX_BUF_BYTES);
        assert_eq!(rx.q.len(), RX_BUF_BYTES / (1000 + DATAGRAM_OVERHEAD));
    }

    /// Empty datagrams cost their queue slot, not nothing: a peer sending
    /// only those must not grow an unread socket's queue without bound.
    #[test]
    fn empty_datagrams_are_bounded_too() {
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(|_b: &[u8]| {});
        let stack = UdpStack::new(sink);
        let conn = stack
            .dial(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SocketAddr::from(([10, 0, 0, 1], 53)),
            )
            .unwrap();
        let reply = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            conn.local_addr().port(),
            &[],
        );
        for _ in 0..10_000 {
            stack.handle_inbound(Packet::from_slice(&reply), ANY);
        }
        assert_eq!(conn.state.rx.lock().unwrap().q.len(), RX_QUEUE_MAX);
        // Small ones stop at the queue's length, before its bytes.
        let mut buf = [0; 4];
        conn.set_nonblocking(true);
        for _ in 0..RX_QUEUE_MAX {
            assert_eq!(conn.recv(&mut buf).unwrap(), 0);
        }
        assert_eq!(conn.state.rx.lock().unwrap().bytes, 0);
    }

    /// A port unreachable quoting one of a socket's datagrams fails its next
    /// `send` or `recv`, once, with `ConnectionRefused`; the socket stays
    /// open. One that does not match the socket changes nothing.
    #[test]
    fn port_unreachable_is_reported_once() {
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let s = sent.clone();
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> =
            Arc::new(move |b: &[u8]| s.lock().unwrap().push(b.to_vec()));
        let stack = UdpStack::new(sink);
        let (us4, peer4) = (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let (us6, peer6): (Ipv6Addr, Ipv6Addr) =
            ("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap());
        for (us, peer) in [
            (IpAddr::V4(us4), IpAddr::V4(peer4)),
            (us6.into(), peer6.into()),
        ] {
            let conn = stack.dial(us, SocketAddr::new(peer, 53)).unwrap();
            conn.set_nonblocking(true);
            conn.send(b"query").unwrap();
            let dgram = sent.lock().unwrap().pop().unwrap();
            let unreachable = crate::icmp::port_unreachable(Packet::from_slice(&dgram), peer)
                .expect("an ICMP error");
            let refused = |r: io::Result<usize>| {
                r.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
            };

            let mut corrupt = unreachable.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            let mut other_port = dgram.clone();
            let at = Packet::from_slice(&dgram).transport_offset();
            other_port[at + 2..at + 4].copy_from_slice(&54u16.to_be_bytes());
            Packet::from_mut(&mut other_port).recompute_transport_checksum();
            let other_port =
                crate::icmp::port_unreachable(Packet::from_slice(&other_port), peer).unwrap();
            for bogus in [&corrupt, &other_port] {
                assert!(stack.handle_icmp(Packet::from_slice(bogus)));
                assert!(!refused(conn.recv(&mut [0; 16])), "bogus error reported");
            }

            // Reported by `recv`, ahead of a datagram already queued.
            let reply = wrap_udp(peer, 53, us, conn.local_addr().port(), b"answer");
            assert!(stack.handle_inbound(Packet::from_slice(&reply), ANY));
            assert!(stack.handle_icmp(Packet::from_slice(&unreachable)));
            assert!(refused(conn.recv(&mut [0; 16])));
            assert_eq!(conn.recv(&mut [0; 16]).unwrap(), 6);
            assert!(conn.send(b"again").is_ok());

            // Or by `send`, which then sends nothing.
            sent.lock().unwrap().clear();
            assert!(stack.handle_icmp(Packet::from_slice(&unreachable)));
            assert!(refused(conn.send(b"lost")));
            assert!(sent.lock().unwrap().is_empty());
            assert!(!refused(conn.recv(&mut [0; 16])));
            assert!(conn.send(b"sent").is_ok());
            assert_eq!(sent.lock().unwrap().len(), 1);
        }
    }

    /// A refusal wakes a `recv` blocked waiting for the answer.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn port_unreachable_wakes_a_blocked_recv() {
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let s = sent.clone();
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> =
            Arc::new(move |b: &[u8]| s.lock().unwrap().push(b.to_vec()));
        let stack = UdpStack::new(sink);
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let conn = stack
            .dial(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SocketAddr::new(peer, 53),
            )
            .unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)));
        conn.send(b"query").unwrap();
        let dgram = sent.lock().unwrap().pop().unwrap();
        let unreachable = crate::icmp::port_unreachable(Packet::from_slice(&dgram), peer).unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            stack.handle_icmp(Packet::from_slice(&unreachable));
        });
        let start = Instant::now();
        let err = conn.recv(&mut [0; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(start.elapsed() < Duration::from_secs(5));
        t.join().unwrap();
    }

    // --- Unconnected sockets -------------------------------------------------

    use super::super::{Client, ClientConfig};
    use crate::L3Device;

    /// Two clients wired back to back. Delivery through `connect_l3` is
    /// synchronous, so a datagram sent is already queued at the far end
    /// and the sockets can be read without blocking, on every target.
    fn pair() -> (Arc<Client>, Arc<Client>) {
        let client = |v4: &str, v6: &str| {
            Client::new(
                ClientConfig::default()
                    .prefix(v4.parse().unwrap())
                    .secondary_prefix(v6.parse().unwrap()),
            )
        };
        let a = client("10.0.0.1/24", "fd00::1/64");
        let b = client("10.0.0.2/24", "fd00::2/64");
        crate::connect_l3(a.clone(), b.clone());
        (a, b)
    }

    fn bound(c: &Client, port: u16) -> UdpSocket {
        let s = c.bind_udp(port).unwrap();
        s.set_nonblocking(true);
        s
    }

    fn recv_from(s: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = [0u8; 2048];
        let (n, from) = s.recv_from(&mut buf).ok()?;
        Some((buf[..n].to_vec(), from))
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bound_sockets_exchange_datagrams_both_ways() {
        let (a, b) = pair();
        let sa = bound(&a, 0);
        let sb = bound(&b, 5353);
        let port = sa.local_addr().port();
        assert!(port >= 1024, "{port}");
        assert_eq!(sa.local_addr().ip(), addr("10.0.0.1:1").ip());
        assert_eq!(sb.local_addr(), addr("10.0.0.2:5353"));

        assert_eq!(sa.send_to(b"ping", addr("10.0.0.2:5353")).unwrap(), 4);
        let (data, from) = recv_from(&sb).expect("nothing arrived");
        assert_eq!((&data[..], from), (&b"ping"[..], sa.local_addr()));
        sb.send_to(b"pong", from).unwrap();
        assert_eq!(
            recv_from(&sa),
            Some((b"pong".to_vec(), addr("10.0.0.2:5353")))
        );
        assert_eq!(recv_from(&sa), None);

        // Over IPv6, from the secondary address, on the same port; and an
        // IPv4-mapped destination is the IPv4 host.
        sa.send_to(b"six", addr("[fd00::2]:5353")).unwrap();
        let from6 = SocketAddr::new(addr("[fd00::1]:1").ip(), port);
        assert_eq!(recv_from(&sb), Some((b"six".to_vec(), from6)));
        sa.send_to(b"mapped", addr("[::ffff:10.0.0.2]:5353"))
            .unwrap();
        assert_eq!(recv_from(&sb), Some((b"mapped".to_vec(), sa.local_addr())));

        assert_eq!(
            sa.send_to(b"x", addr("10.0.0.2:0")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(sa.send_to(&[0; 65508], addr("10.0.0.2:5353")).is_err());
    }

    #[test]
    fn one_socket_serves_many_peers_from_one_port() {
        let (a, b) = pair();
        let server = bound(&b, 7);
        // Three peers on `a`: two unconnected sockets and a connected one.
        let p1 = bound(&a, 0);
        let p2 = bound(&a, 0);
        let p3 = a.dial_udp(addr("10.0.0.2:7")).unwrap();
        p3.set_nonblocking(true);
        assert_ne!(p1.local_addr(), p2.local_addr());
        p1.send_to(b"one", addr("10.0.0.2:7")).unwrap();
        p2.send_to(b"two", addr("10.0.0.2:7")).unwrap();
        p3.send(b"three").unwrap();
        // An echo: each answer goes back to whoever asked, from port 7.
        let mut seen = Vec::new();
        while let Some((data, from)) = recv_from(&server) {
            server.send_to(&data, from).unwrap();
            seen.push(from);
        }
        assert_eq!(seen, [p1.local_addr(), p2.local_addr(), p3.local_addr()]);
        let seven = addr("10.0.0.2:7");
        assert_eq!(recv_from(&p1), Some((b"one".to_vec(), seven)));
        assert_eq!(recv_from(&p2), Some((b"two".to_vec(), seven)));
        let mut buf = [0u8; 16];
        let n = p3.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"three");
    }

    #[test]
    fn connected_and_unconnected_sockets_share_the_port_space() {
        let (a, b) = pair();
        let open = bound(&b, 9000);
        let conn = b.dial_udp(addr("10.0.0.1:53")).unwrap();
        conn.set_nonblocking(true);
        assert_ne!(conn.local_addr().port(), 9000);
        // One port, one socket, whichever kind holds it.
        let taken = |port| b.bind_udp(port).unwrap_err().kind() == io::ErrorKind::AddrInUse;
        assert!(taken(9000));
        assert!(taken(conn.local_addr().port()));

        // The connected socket takes its remote's datagrams, the unconnected
        // one its port's; neither sees the other's.
        let dns = bound(&a, 53);
        conn.send(b"query").unwrap();
        let (_, from) = recv_from(&dns).unwrap();
        assert_eq!(from, conn.local_addr());
        dns.send_to(b"answer", from).unwrap();
        dns.send_to(b"hello", addr("10.0.0.2:9000")).unwrap();
        let mut buf = [0u8; 16];
        let n = conn.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"answer");
        assert!(conn.recv(&mut buf).is_err());
        assert_eq!(
            recv_from(&open),
            Some((b"hello".to_vec(), addr("10.0.0.1:53")))
        );
        assert_eq!(recv_from(&open), None);

        // A datagram from another remote to the connected socket's port has
        // no socket to go to.
        let other = bound(&a, 54);
        other.send_to(b"stray", conn.local_addr()).unwrap();
        assert!(conn.recv(&mut buf).is_err());
    }

    #[test]
    fn a_bound_socket_takes_only_datagrams_for_the_client() {
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(|_b: &[u8]| {});
        let stack = UdpStack::new(sink);
        let ours = Ipv4Addr::new(10, 0, 0, 2);
        let prefix = Arc::new(Mutex::new(IpPrefix::new(ours.into(), 24)));
        let sock = stack.bind(7, prefix, None).unwrap();
        let to = |dst: Ipv4Addr| wrap_udp_v4(Ipv4Addr::new(10, 0, 0, 1), 9, dst, 7, b"x");
        let other = to(Ipv4Addr::new(10, 0, 0, 3));
        assert!(!stack.handle_inbound(Packet::from_slice(&other), ours.into()));
        assert!(stack.handle_inbound(Packet::from_slice(&to(ours)), ours.into()));
        assert_eq!(sock.state.rx.lock().unwrap().q.len(), 1);
    }

    #[test]
    fn the_port_is_released_on_drop_and_close() {
        let (a, b) = pair();
        let peer = bound(&a, 0);
        let first = bound(&b, 4000);
        drop(first);
        let second = bound(&b, 4000);
        second.close();
        // Closed: nothing more arrives, and the port can be bound again.
        peer.send_to(b"late", addr("10.0.0.2:4000")).unwrap();
        assert_eq!(recv_from(&second), None);
        let third = bound(&b, 4000);
        // The old handle's drop must not unbind the new socket.
        drop(second);
        peer.send_to(b"new", addr("10.0.0.2:4000")).unwrap();
        assert_eq!(recv_from(&third).unwrap().0, b"new");
    }

    #[test]
    fn closing_the_client_closes_bound_sockets() {
        let (a, _b) = pair();
        let s = bound(&a, 0);
        a.close().unwrap();
        let err = s.recv_from(&mut [0; 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(s.send_to(b"x", addr("10.0.0.2:7")).is_err());
        assert!(a.bind_udp(0).is_err());
    }

    /// A blocked `recv_from` wakes for a datagram, and its timeout expires.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn recv_from_blocks_until_a_datagram_or_the_timeout() {
        let (a, b) = pair();
        let sa = a.bind_udp(0).unwrap();
        let sb = b.bind_udp(7).unwrap();
        sb.set_read_timeout(Some(Duration::from_millis(50)));
        let err = sb.recv_from(&mut [0; 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        sb.set_read_timeout(Some(Duration::from_secs(10)));
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            sa.send_to(b"wake", addr("10.0.0.2:7")).unwrap();
        });
        let mut buf = [0u8; 8];
        let (n, _) = sb.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"wake");
        t.join().unwrap();
    }
}
