//! High-level virtual client built on top of [`vtcp`](crate::vtcp).
//!
//! `Client` implements [`L3Device`], so it plugs into `slirp::Stack`,
//! `wg::Adapter`, or any [`L3Connector`](crate::L3Connector). Outbound TCP
//! connections opened via [`Client::dial_tcp`] are driven by a per-client
//! [`TcpStack`](super::tcp); inbound IP packets the client receives are
//! demultiplexed to the matching connection.
//!
//! On `wasm32` there are no threads to wait on or to run timers from: the
//! blocking calls are absent, the handles never block, and the caller runs
//! the timers with [`Client::tick`].

use super::tcp::{self, TcpConn, TcpStack};
use super::udp::{UdpConn, UdpSocket, UdpStack};
use crate::defrag::Reassembler;
use crate::time::Instant;
use crate::vtcp::Tuning;
use crate::{IpPrefix, L3Device, L3Handler, Packet, Result};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
#[cfg(not(target_family = "wasm"))]
use std::time::Duration;

/// Knobs for [`Client`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ClientConfig {
    /// Primary IPv4 or IPv6 address and network of the client.
    pub prefix: Option<IpPrefix>,
    /// Optional address in the other IP family, for dual-stack TCP and UDP.
    /// [`L3Device::set_addr`] changes only the primary address. While both
    /// prefixes have the same family, only the primary one is used.
    ///
    /// ```
    /// use pktkit::vclient::{Client, ClientConfig};
    /// let client = Client::new(ClientConfig::default()
    ///     .prefix("192.0.2.2/24".parse().unwrap())
    ///     .secondary_prefix("2001:db8::2/64".parse().unwrap()));
    /// ```
    pub secondary_prefix: Option<IpPrefix>,
    /// DNS servers queried by `Client::resolve` and the HTTP client.
    /// The client learns none by itself; empty means `resolve` fails.
    pub dns: Vec<IpAddr>,
    /// Send DNS queries and any TCP retries over the virtual network.
    /// By default the host's UDP and TCP sockets are used. When this is
    /// enabled, DNS failures never cause fallback to the host network.
    pub virtual_dns: bool,
    /// Trusted root certificates for HTTPS, one DER-encoded X.509 certificate
    /// per entry. The `https` feature requires explicit trust anchors. With
    /// this list empty, HTTPS requests fail before DNS or TCP is attempted.
    ///
    /// ```no_run
    /// use pktkit::vclient::{Client, ClientConfig};
    /// # fn example() -> std::io::Result<()> {
    /// let client = Client::new(ClientConfig::default()
    ///     .prefix("192.0.2.1/24".parse().unwrap())
    ///     .tls_roots(vec![std::fs::read("ca.der")?]));
    /// // Connect the client to a virtual network before sending the request.
    /// let response = client.http_get("https://192.0.2.2/")?;
    /// # Ok(()) }
    /// ```
    #[cfg(all(feature = "https", not(target_family = "wasm")))]
    pub tls_roots: Vec<Vec<u8>>,
    /// The MTU of the link the client sends on, 1500 when unset. TCP sizes
    /// its segments for it: the MSS a connection advertises, and the most
    /// it sends with, is this less 40 bytes of IPv4 and TCP headers (60
    /// over IPv6). Set it for a narrower link, such as a tunnel, so that
    /// full-size segments are not fragmented or dropped on the way. Path
    /// MTU discovery can lower it further for one connection (ICMP
    /// Fragmentation Needed / Packet Too Big), never raise it.
    pub mtu: Option<u32>,
    /// TCP settings for the connections the client dials and accepts: the
    /// congestion controller, ECN, pacing, how far the buffers may grow,
    /// Fast Open and PLPMTUD. vtcp's defaults by default.
    ///
    /// With [`fast_open`](Tuning::fast_open) on, the client takes Fast
    /// Open (RFC 7413) on both sides: its listeners take the data of a SYN
    /// with a valid cookie before the handshake completes, and
    /// `Client::dial_tcp_with_data` sends its first data in the SYN to a
    /// server that has given it a cookie. A request then gets its answer in
    /// one round trip, not two.
    pub tcp: Tuning,
}

setters! {
    ClientConfig {
        some prefix: IpPrefix;
        some secondary_prefix: IpPrefix;
        set dns: Vec<IpAddr>;
        set virtual_dns: bool;
        some mtu: u32;
        set tcp: Tuning;
    }
}

#[cfg(all(feature = "https", not(target_family = "wasm")))]
setters! {
    ClientConfig {
        set tls_roots: Vec<Vec<u8>>;
    }
}

/// A virtual network client. Implements [`L3Device`].
///
/// Dropping the last `Arc` tears the client down as
/// [`close`](L3Device::close) does: its connections are reset, its listeners
/// and UDP sockets closed, and a thread blocked on any of their handles,
/// which outlive the client, wakes with an error.
pub struct Client {
    cfg: Mutex<ClientConfig>,
    pub(super) handler: Arc<Mutex<Option<L3Handler>>>,
    /// Shared with the listeners bound to the client's own address, so that
    /// they report it as it is now, not as it was when they were opened.
    addr: Arc<Mutex<IpPrefix>>,
    routes: crate::RouteChanges,
    secondary: Option<IpPrefix>,
    pub(super) tcp: Arc<TcpStack>,
    udp: Arc<UdpStack>,
    /// Inbound fragments awaiting the rest of their datagram.
    defrag: Mutex<Reassembler>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("vclient::Client")
            .field("addr", &self.addr())
            .finish()
    }
}

impl Client {
    /// Build a new client.
    pub fn new(cfg: ClientConfig) -> Arc<Client> {
        let addr = cfg.prefix.or(cfg.secondary_prefix).unwrap_or_default();
        let handler: Arc<Mutex<Option<L3Handler>>> = Arc::new(Mutex::new(None));

        // The TCP stack pushes fully-framed IP packets back out the client's
        // installed L3 handler.
        //
        // Every packet the client sends goes through here, from the caller's
        // thread and from the tick thread alike, so a panic in the handler
        // is contained here: unwinding into the tick thread would end it, and
        // with it every connection's timers, and unwinding out of
        // `handle_inbound` would skip the wakeups its readers wait on. One
        // packet the handler could not take is lost, as on a lossy link.
        let h = handler.clone();
        let sink: Arc<dyn Fn(&[u8]) + Send + Sync> = Arc::new(move |bytes: &[u8]| {
            let handler = h.lock().unwrap().clone();
            if let Some(handler) = handler {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(Packet::from_slice(bytes))
                }));
            }
        });
        let tcp = TcpStack::with_config(
            sink.clone(),
            cfg.mtu.unwrap_or(tcp::DEFAULT_MTU),
            cfg.tcp.clone(),
        );
        let udp = UdpStack::new(sink);

        Arc::new(Client {
            secondary: cfg.secondary_prefix.filter(|p| p.is_valid()),
            cfg: Mutex::new(cfg),
            handler,
            addr: Arc::new(Mutex::new(addr)),
            routes: crate::RouteChanges::default(),
            tcp,
            udp,
            defrag: Mutex::new(Reassembler::default()),
        })
    }

    /// Listen on `port` at the client's current addresses in both families.
    /// The listener follows changes made with [`L3Device::set_addr`].
    /// [`Listener::accept`](super::Listener::accept) yields each connection
    /// once its handshake completes. [`TcpConn::local_addr`] reports which
    /// address the peer used.
    pub fn listen_tcp(&self, port: u16) -> Result<super::Listener> {
        self.tcp.listen(self.addr.clone(), port)
    }

    /// Open a connected UDP socket to `addr` over the virtual network.
    pub fn dial_udp(&self, addr: SocketAddr) -> Result<UdpConn> {
        let local_ip = self.local_ip_for(addr)?;
        self.udp.dial(local_ip, addr)
    }

    /// Open an unconnected UDP socket on `port` at the client's addresses
    /// in both families; 0 picks a free ephemeral port. It sends to any
    /// remote from that one port, and receives what any remote sends there
    /// (bar a datagram a [`UdpConn`] matches exactly). Fails with
    /// `AddrInUse` when another UDP socket of the client holds the port.
    pub fn bind_udp(&self, port: u16) -> Result<UdpSocket> {
        self.udp.bind(port, self.addr.clone(), self.secondary)
    }

    /// Open a TCP connection to `addr` without waiting for the handshake.
    ///
    /// The returned [`TcpConn`] is in non-blocking mode; check
    /// [`TcpConn::poll_connect`] (or just try to write) to find out when it is
    /// up. This is how to connect on `wasm32`, where
    /// `dial_tcp` is not available.
    pub fn dial_tcp_nonblocking(&self, addr: SocketAddr) -> Result<TcpConn> {
        let local_ip = self.local_ip_for(addr)?;
        self.tcp.dial_nonblocking(local_ip, addr)
    }

    /// Run the TCP timers (retransmission, delayed ACK, persist,
    /// keepalive, FIN-WAIT-2 and TIME-WAIT), and send any segment a
    /// connection has queued, such as the window update a read leaves
    /// behind.
    ///
    /// Where threads exist a background thread already does this as each
    /// timer comes due, and calling it as well is harmless. On `wasm32`
    /// nothing else will: call it when [`next_timer`](Self::next_timer)
    /// says, and after handing the client packets or using its
    /// connections, since those move the timers. A timer fires only as
    /// precisely as this is called: polled every 100 ms, a retransmission
    /// or a delayed ACK waits up to 100 ms more.
    pub fn tick(&self) {
        self.tcp.tick_all();
    }

    /// When [`tick`](Self::tick) next has work to do, or `None` if no TCP
    /// timer is running. It may already have passed. Anything that sends
    /// or receives on a connection can move it, so read it again after.
    pub fn next_timer(&self) -> Option<Instant> {
        self.tcp.next_deadline()
    }

    pub(super) fn source_ip(&self, remote: IpAddr) -> Option<IpAddr> {
        let primary = self.addr();
        if primary.is_v4() == remote.is_ipv4() {
            return Some(primary.addr());
        }
        self.secondary
            .filter(|p| p.is_v4() == remote.is_ipv4())
            .map(IpPrefix::addr)
    }

    pub(super) fn local_ip_for(&self, addr: SocketAddr) -> Result<IpAddr> {
        self.source_ip(addr.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "no local address in the right family for this destination",
            )
        })
    }

    /// Open a TCP connection to `addr`, blocking until the handshake
    /// completes or 10 seconds pass; [`dial_tcp_timeout`](Self::dial_tcp_timeout)
    /// takes another limit.
    #[cfg(not(target_family = "wasm"))]
    pub fn dial_tcp(&self, addr: SocketAddr) -> Result<TcpConn> {
        self.dial_tcp_timeout(addr, Duration::from_secs(10))
    }

    /// Like [`dial_tcp`](Self::dial_tcp) with an explicit connect timeout.
    #[cfg(not(target_family = "wasm"))]
    pub fn dial_tcp_timeout(&self, addr: SocketAddr, timeout: Duration) -> Result<TcpConn> {
        let local_ip = self.local_ip_for(addr)?;
        self.tcp.dial(local_ip, addr, timeout, None)
    }

    /// Open a TCP connection to `addr` and send `data`, as
    /// [`dial_tcp`](Self::dial_tcp) followed by a write of all of it, but
    /// with TCP Fast Open (RFC 7413) when [`ClientConfig::tcp`] turns it
    /// on: the data then rides in the SYN, and the server can answer
    /// before the handshake completes, a round trip sooner. Linux's
    /// `sendto` with `MSG_FASTOPEN` does the same.
    ///
    /// The first connection to a server asks it for a cookie, which the
    /// client keeps for the next ones; until then, and whenever the server
    /// does not take the data (it does not do Fast Open, or its cookie has
    /// aged out), the data goes after the handshake, as without. After a
    /// SYN with data goes unanswered, as it does through middleboxes that
    /// drop such SYNs, the client leaves Fast Open to that server alone for
    /// a while.
    ///
    /// The data may reach the server twice (RFC 7413 §6): a SYN can be
    /// duplicated on the way. Send only what is safe to repeat, such as an
    /// idempotent request, or a TLS ClientHello.
    #[cfg(not(target_family = "wasm"))]
    pub fn dial_tcp_with_data(&self, addr: SocketAddr, data: &[u8]) -> Result<TcpConn> {
        let local_ip = self.local_ip_for(addr)?;
        self.tcp
            .dial(local_ip, addr, Duration::from_secs(10), Some(data))
    }

    #[cfg(all(feature = "https", not(target_family = "wasm")))]
    pub(super) fn tls_roots(&self) -> Vec<Vec<u8>> {
        self.cfg.lock().unwrap().tls_roots.clone()
    }

    /// Replace the DNS servers `resolve` queries.
    pub fn set_dns(&self, dns: Vec<IpAddr>) {
        self.cfg.lock().unwrap().dns = dns;
    }

    /// Resolve `host` over the configured DNS servers. An IP literal is
    /// returned as is. Enable [`ClientConfig::virtual_dns`] for servers
    /// reachable through this client. Absent on `wasm32`.
    #[cfg(not(target_family = "wasm"))]
    pub fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let (dns, virtual_dns) = {
            let cfg = self.cfg.lock().unwrap();
            (cfg.dns.clone(), cfg.virtual_dns)
        };
        let resolver = super::Resolver::from_servers(dns);
        if virtual_dns {
            resolver.resolve_via(self, host)
        } else {
            resolver.resolve(host)
        }
    }
}

impl L3Device for Client {
    fn set_handler(&self, h: L3Handler) {
        *self.handler.lock().unwrap() = Some(h);
    }
    fn send(&self, pkt: &Packet) -> Result<()> {
        // Fragments are put back together before anything reads a transport
        // header: past the first fragment there is none, only data.
        let whole = self
            .defrag
            .lock()
            .unwrap()
            .reassemble(Instant::now(), 0, pkt.as_bytes());
        let Some(whole) = whole else {
            return Ok(());
        };
        let pkt = Packet::from_slice(&whole);
        // Inbound from the L3 network: demux to a TCP connection, then a UDP
        // socket. ICMP is only read for path MTU discovery and for a UDP
        // socket's refused datagrams; the rest is dropped.
        // The listener and closed-port reset paths check this address.
        // Existing flows still use their original endpoints after a change.
        let ours = pkt
            .dst_addr()
            .and_then(|dst| self.source_ip(dst))
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        if self.tcp.handle_inbound(pkt, ours)
            || self.tcp.handle_icmp(pkt)
            || self.udp.handle_icmp(pkt)
        {
            return Ok(());
        }
        let _ = self.udp.handle_inbound(pkt, ours);
        Ok(())
    }
    fn addr(&self) -> IpPrefix {
        *self.addr.lock().unwrap()
    }
    fn for_each_addr(&self, f: &mut dyn FnMut(IpPrefix)) {
        let primary = self.addr();
        if primary.is_valid() {
            f(primary);
        }
        if let Some(other) = self.secondary.filter(|p| p.is_v4() != primary.is_v4()) {
            f(other);
        }
    }
    fn route_changes(&self) -> Option<&crate::RouteChanges> {
        Some(&self.routes)
    }
    fn set_addr(&self, p: IpPrefix) -> Result<()> {
        let mut addr = self.addr.lock().unwrap();
        if *addr != p {
            *addr = p;
            self.routes.changed();
        }
        Ok(())
    }
    /// Close the client: every connection is reset, listeners and UDP
    /// sockets are closed, blocked calls on any of them return an error, and
    /// nothing new can be opened.
    fn close(&self) -> Result<()> {
        self.tcp.shutdown();
        self.udp.shutdown();
        Ok(())
    }
}

impl Drop for Client {
    /// The last reference is gone, so nothing can deliver another packet to
    /// a connection, listener or UDP socket: their handles outlive the
    /// client, and a thread blocked on one without a timeout would wait for
    /// ever. Closing wakes them with an error, resets the peers rather than
    /// leaving them talking to no one, and stops the tick thread, as
    /// `close` does.
    fn drop(&mut self) {
        let _ = L3Device::close(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Handles outlive the client, and a thread blocked on one must not wait
    /// for ever once nothing is left to wake it.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn dropping_the_client_wakes_blocked_handles() {
        let client = Client::new(
            ClientConfig::default()
                .prefix(IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 24)),
        );
        let peer = SocketAddr::from(([10, 0, 0, 1], 53));
        let listener = client.listen_tcp(80).unwrap();
        let udp = client.dial_udp(peer).unwrap();
        let tcp = client.dial_tcp_nonblocking(peer).unwrap();
        tcp.set_nonblocking(false);

        let (tx, rx) = std::sync::mpsc::channel();
        let t = tx.clone();
        std::thread::spawn(move || t.send(("accept", listener.accept().is_err())).unwrap());
        let t = tx.clone();
        std::thread::spawn(move || t.send(("recv", udp.recv(&mut [0; 16]).is_err())).unwrap());
        std::thread::spawn(move || tx.send(("read", tcp.read(&mut [0; 16]).is_err())).unwrap());
        std::thread::sleep(Duration::from_millis(50));
        drop(client);
        for _ in 0..3 {
            let (what, failed) = rx
                .recv_timeout(Duration::from_secs(10))
                .expect("a handle stayed blocked");
            assert!(failed, "{what} returned success");
        }
    }

    /// A handler that panics costs the packet it was handed, not the tick
    /// thread: the SYN's retransmissions keep coming after one of them
    /// panicked there.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn a_panicking_handler_does_not_kill_the_tick_thread() {
        let client = Client::new(
            ClientConfig::default()
                .prefix(IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 24)),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Mutex::new(tx);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        client.set_handler(Arc::new(move |_: &Packet| {
            // The first call is the SYN, sent from `dial`; the second, the
            // first retransmission, comes from the tick thread.
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = tx.lock().unwrap().send(n);
            if n == 1 {
                panic!("handler panics on the tick thread");
            }
            Ok(())
        }));
        let _conn = client
            .dial_tcp_nonblocking(SocketAddr::from(([10, 0, 0, 1], 80)))
            .unwrap();
        for want in 0..3 {
            let n = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the tick thread stopped sending");
            assert_eq!(n, want);
        }
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn established_tcp_connections_match_the_local_address() {
        let a = Client::new(ClientConfig::default().prefix("10.0.0.1/24".parse().unwrap()));
        let b = Client::new(ClientConfig::default().prefix("10.0.0.2/24".parse().unwrap()));
        crate::connect_l3(a.clone(), b.clone());
        let listener = b.listen_tcp(80).unwrap();
        let conn = a.dial_tcp("10.0.0.2:80".parse().unwrap()).unwrap();
        let accepted = listener.accept().unwrap();
        accepted.set_nonblocking(true);

        // An established flow remains bound to the old address after
        // renumbering. Send a valid segment to the new address.
        let new: IpPrefix = "10.0.0.3/24".parse().unwrap();
        b.set_addr(new).unwrap();
        a.set_handler(Arc::new(move |p| {
            let mut bytes = p.to_vec();
            let other = Packet::from_mut(&mut bytes);
            other.set_dst_addr(new.addr());
            other.recompute_checksums();
            b.send(other)
        }));
        conn.write(b"test").unwrap();
        assert_eq!(
            accepted.read(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn indexed_routes_follow_a_change_of_primary_family() {
        use crate::{L3Hub, PipeL3, Protocol, build::build_ipv6};
        let client = Client::new(
            ClientConfig::default()
                .prefix("192.0.2.1/24".parse().unwrap())
                .secondary_prefix("2001:db8:1::1/64".parse().unwrap()),
        );
        let hub = Arc::new(L3Hub::new());
        let src = Arc::new(PipeL3::new("fd00::1/64".parse().unwrap()));
        let _ports = [
            hub.connect(src.clone()),
            hub.connect(client.clone()),
            hub.connect(PipeL3::new(IpPrefix::default())),
            hub.connect(PipeL3::new(IpPrefix::default())),
        ];
        let send = |dst: &str| {
            let bytes = build_ipv6(
                "fd00::1".parse().unwrap(),
                dst.parse().unwrap(),
                Protocol::UDP,
                64,
                &[0; 8],
            );
            src.inject(Packet::from_slice(&bytes)).unwrap();
        };
        send("2001:db8:1::1");
        assert_eq!(hub.stats().forwarded, 1);
        client
            .set_addr("2001:db8:2::1/64".parse().unwrap())
            .unwrap();
        send("2001:db8:1::1");
        assert_eq!(hub.stats().dropped, 1);
        send("2001:db8:2::1");
        assert_eq!(hub.stats().forwarded, 2);
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn dual_stack_listener_and_dials_follow_both_addresses() {
        let client = |first: &str, other: &str| {
            Client::new(
                ClientConfig::default()
                    .prefix(first.parse().unwrap())
                    .secondary_prefix(other.parse().unwrap()),
            )
        };
        let a = client("192.0.2.1/24", "2001:db8::1/64");
        let b = client("2001:db8::2/64", "192.0.2.2/24");
        crate::connect_l3(a.clone(), b.clone());
        let listener = b.listen_tcp(80).unwrap();
        let mut conns = Vec::new();
        for (local, remote) in [
            ("192.0.2.1", "192.0.2.2:80"),
            ("2001:db8::1", "[2001:db8::2]:80"),
        ] {
            let remote = remote.parse().unwrap();
            let local: IpAddr = local.parse().unwrap();
            let udp = a.dial_udp(remote).unwrap();
            assert_eq!(udp.local_addr().ip(), local);
            let tcp = a.dial_tcp_timeout(remote, Duration::from_secs(1)).unwrap();
            let peer = listener.accept().unwrap();
            assert_eq!(peer.local_addr(), remote);
            assert_eq!(peer.peer_addr().ip(), local);
            conns.push((tcp, peer));
        }
        a.set_addr("192.0.2.3/24".parse().unwrap()).unwrap();
        let mut addrs = Vec::new();
        a.for_each_addr(&mut |p| addrs.push(p.to_string()));
        assert_eq!(addrs, ["192.0.2.3/24", "2001:db8::1/64"]);
        for (conn, peer) in conns {
            conn.write(b"test").unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buf = [0; 4];
            assert_eq!(peer.read(&mut buf).unwrap(), 4);
            assert_eq!(&buf, b"test");
        }
    }

    /// A listener on the client's own address follows it when it changes.
    #[test]
    fn listener_follows_the_clients_address() {
        use crate::vtcp::segment::{Segment, flags};
        let (old, new) = (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3));
        let client = Client::new(ClientConfig::default().prefix(IpPrefix::new(old.into(), 24)));
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let s = sent.clone();
        client.set_handler(Arc::new(move |p: &Packet| {
            s.lock().unwrap().push(p.as_bytes().to_vec());
            Ok(())
        }));
        let listener = client.listen_tcp(80).unwrap();
        client.set_addr(IpPrefix::new(new.into(), 24)).unwrap();
        assert_eq!(listener.local_addr(), SocketAddr::from((new, 80)));

        // Replies to a SYN from port `src_port` to `dst`:80.
        let syn = |dst: Ipv4Addr, src_port: u16| {
            let seg = Segment {
                src_port,
                dst_port: 80,
                seq: 1,
                flags: flags::SYN,
                ..Default::default()
            };
            let mut ip = crate::build::build_ipv4(
                Ipv4Addr::new(10, 0, 0, 1),
                dst,
                crate::Protocol::TCP,
                64,
                &seg.marshal(),
            );
            Packet::from_mut(&mut ip).recompute_transport_checksum();
            sent.lock().unwrap().clear();
            client.send(Packet::from_slice(&ip)).unwrap();
            let replies = sent.lock().unwrap().clone();
            replies
                .iter()
                .map(|p| {
                    let p = Packet::from_slice(p);
                    (
                        p.src_addr().unwrap(),
                        Segment::parse(p.payload()).unwrap().flags,
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(syn(new, 4000), [(IpAddr::V4(new), flags::SYN | flags::ACK)]);
        // The old address is no longer the client's to answer for.
        assert!(syn(old, 4001).is_empty());
    }
}
