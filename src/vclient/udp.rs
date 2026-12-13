//! Connected UDP over the virtual network.
//!
//! A [`UdpConn`] is a connected UDP socket: it sends datagrams to a fixed
//! remote and receives datagrams from that remote, all framed as IP packets
//! pushed through the owning [`Client`](super::Client)'s L3 handler. Inbound
//! UDP packets the client receives are demultiplexed to the matching
//! `UdpConn` by 4-tuple. DNS does not use it: [`Resolver`](super::Resolver)
//! queries its servers from the host's own sockets.

use super::next_ipv4_id;
use super::tcp::pick_port;
use crate::time::Instant;
use crate::{Packet, Protocol, checksum};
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
    key: UdpKey,
    rx: Mutex<RxQueue>,
    signal: Condvar,
    sink: Arc<dyn Fn(&[u8]) + Send + Sync>,
    /// Set when the owning client closes.
    closed: AtomicBool,
    /// The remote's port refused a datagram (an ICMP port unreachable came
    /// back): the next `send` or `recv` reports it, once, as a connected
    /// socket's pending error (`sk_err` on Linux) is.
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

/// Datagrams waiting to be read, and what they are charged in all.
#[derive(Default)]
struct RxQueue {
    q: VecDeque<Vec<u8>>,
    bytes: usize,
}

fn charge(d: &[u8]) -> usize {
    d.len() + DATAGRAM_OVERHEAD
}

impl RxQueue {
    fn pop_front(&mut self) -> Option<Vec<u8>> {
        let d = self.q.pop_front()?;
        self.bytes -= charge(&d);
        Some(d)
    }
}

fn client_closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "client is closed")
}

impl UdpState {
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
}

impl UdpState {
    /// Queue a datagram for the reader. When the reader has fallen behind
    /// and the buffer is full, the datagram is dropped, as UDP allows: an
    /// unread socket must not grow without bound.
    fn deliver(&self, payload: &[u8]) {
        let mut rx = self.rx.lock().unwrap();
        // One datagram always fits, whatever its size, as with a kernel
        // socket's receive buffer.
        if !rx.q.is_empty()
            && (rx.bytes + charge(payload) > RX_BUF_BYTES || rx.q.len() >= RX_QUEUE_MAX)
        {
            return;
        }
        rx.bytes += charge(payload);
        rx.q.push_back(payload.to_vec());
        drop(rx);
        self.signal.notify_all();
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
        // The IPv4 total length and the UDP / IPv6 payload lengths are 16
        // bits: past these, they would wrap and describe another datagram.
        let max = if self.state.key.remote.is_ipv4() {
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
        let pkt = wrap_udp(
            self.state.key.local_ip,
            self.state.key.local_port,
            self.state.key.remote,
            self.state.key.remote_port,
            buf,
        );
        (self.state.sink)(&pkt);
        Ok(buf.len())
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
        let deadline = self
            .read_timeout
            .lock()
            .unwrap()
            .and_then(|t| Instant::now().checked_add(t));
        let mut rx = self.state.rx.lock().unwrap();
        loop {
            // Ahead of what is queued, as Linux checks sk_err first.
            self.state.take_refusal()?;
            if let Some(dgram) = rx.pop_front() {
                let n = dgram.len().min(buf.len());
                buf[..n].copy_from_slice(&dgram[..n]);
                return Ok(n);
            }
            if self.state.closed.load(Ordering::Acquire) {
                return Err(client_closed());
            }
            // Without threads nothing could deliver a datagram while we wait.
            if cfg!(target_family = "wasm") || self.nonblocking.load(Ordering::Relaxed) {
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
                    let (g, _) = self.state.signal.wait_timeout(rx, d - now).unwrap();
                    rx = g;
                }
                None => rx = self.state.signal.wait(rx).unwrap(),
            }
        }
    }
}

impl Drop for UdpConn {
    fn drop(&mut self) {
        let mut conns = self.stack.conns.lock().unwrap();
        // Only our own entry, never a later socket's on the same 4-tuple.
        if conns
            .get(&self.state.key)
            .is_some_and(|s| Arc::ptr_eq(s, &self.state))
        {
            conns.remove(&self.state.key);
        }
    }
}

/// Per-client UDP connection registry.
pub(crate) struct UdpStack {
    conns: Mutex<HashMap<UdpKey, Arc<UdpState>>>,
    sink: Arc<dyn Fn(&[u8]) + Send + Sync>,
    next_port: Mutex<u16>,
    closed: AtomicBool,
}

impl UdpStack {
    pub fn new(sink: Arc<dyn Fn(&[u8]) + Send + Sync>) -> Arc<UdpStack> {
        Arc::new(UdpStack {
            conns: Mutex::new(HashMap::new()),
            sink,
            next_port: Mutex::new(0),
            closed: AtomicBool::new(false),
        })
    }

    /// Open a connected UDP socket to `remote` from `local_ip`.
    pub fn dial(self: &Arc<Self>, local_ip: IpAddr, remote: SocketAddr) -> io::Result<UdpConn> {
        // Picked and registered under the one lock (see the TCP dial).
        let mut conns = self.conns.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(client_closed());
        }
        let local_port = pick_port(&mut self.next_port.lock().unwrap(), local_ip, remote, |p| {
            conns.contains_key(&UdpKey {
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
        let state = Arc::new(UdpState {
            key,
            rx: Mutex::new(RxQueue::default()),
            signal: Condvar::new(),
            sink: self.sink.clone(),
            closed: AtomicBool::new(false),
            refused: AtomicBool::new(false),
        });
        conns.insert(key, state.clone());
        Ok(UdpConn {
            state,
            read_timeout: Mutex::new(None),
            nonblocking: AtomicBool::new(false),
            stack: self.clone(),
        })
    }

    /// Close every socket and wake its readers; no new ones can be opened.
    pub fn shutdown(&self) {
        let mut conns = self.conns.lock().unwrap();
        self.closed.store(true, Ordering::Release);
        for (_, s) in conns.drain() {
            // Under the rx lock, so a reader between its checks and its wait
            // cannot miss the wakeup.
            let _rx = s.rx.lock().unwrap();
            s.closed.store(true, Ordering::Release);
            s.signal.notify_all();
        }
    }

    /// Demultiplex an inbound UDP packet to the matching connection. Returns
    /// `true` if it was consumed.
    pub fn handle_inbound(&self, pkt: &Packet) -> bool {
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
        let state = match self.conns.lock().unwrap().get(&key) {
            Some(s) => s.clone(),
            None => return false,
        };
        state.deliver(payload);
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
        let Some(state) = self.conns.lock().unwrap().get(&key).cloned() else {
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

fn udp_header(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum placeholder
    udp.extend_from_slice(payload);
    udp
}

fn udp_checksum(src: IpAddr, dst: IpAddr, udp: &[u8]) -> u16 {
    let pseudo = checksum::pseudo_header_checksum(Protocol::UDP, src, dst, udp.len() as u16);
    let body = !checksum::checksum(udp);
    let cs = !checksum::combine_checksums(pseudo, body);
    // RFC 768: a 0 checksum is transmitted as 0xFFFF.
    if cs == 0 { 0xFFFF } else { cs }
}

fn wrap_udp_v4(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = udp_header(sp, dp, payload);
    let cs = udp_checksum(IpAddr::V4(src), IpAddr::V4(dst), &udp);
    udp[6..8].copy_from_slice(&cs.to_be_bytes());

    let total = 20 + udp.len();
    let mut ip = vec![0u8; total];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&next_ipv4_id().to_be_bytes());
    ip[8] = 64;
    ip[9] = Protocol::UDP.as_u8();
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ipcs = checksum::checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ipcs.to_be_bytes());
    ip[20..].copy_from_slice(&udp);
    ip
}

fn wrap_udp_v6(src: Ipv6Addr, sp: u16, dst: Ipv6Addr, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = udp_header(sp, dp, payload);
    let cs = udp_checksum(IpAddr::V6(src), IpAddr::V6(dst), &udp);
    udp[6..8].copy_from_slice(&cs.to_be_bytes());

    let total = 40 + udp.len();
    let mut ip = vec![0u8; total];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(udp.len() as u16).to_be_bytes());
    ip[6] = Protocol::UDP.as_u8();
    ip[7] = 64;
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());
    ip[40..].copy_from_slice(&udp);
    ip
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!stack.handle_inbound(Packet::from_slice(&other)));

        // Craft an inbound reply 10.0.0.1:53 -> 10.0.0.2:<local>.
        let reply = wrap_udp_v4(
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            conn.local_addr().port(),
            b"answer",
        );
        assert!(stack.handle_inbound(Packet::from_slice(&reply)));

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
            assert!(!stack.handle_inbound(Packet::from_slice(&bad)));
            // No checksum at all: none needed over IPv4, invalid over IPv6.
            let mut none = reply.clone();
            none[at + 6..at + 8].copy_from_slice(&[0, 0]);
            assert_eq!(stack.handle_inbound(Packet::from_slice(&none)), at == 20);
            assert!(stack.handle_inbound(Packet::from_slice(reply)));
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
        assert!(stack.handle_inbound(Packet::from_slice(&reply)));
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
            stack.handle_inbound(Packet::from_slice(&reply));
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
            stack.handle_inbound(Packet::from_slice(&reply));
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
            assert!(stack.handle_inbound(Packet::from_slice(&reply)));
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
}
