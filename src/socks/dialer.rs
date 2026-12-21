//! The outbound side of the proxy: where CONNECT and UDP ASSOCIATE go.

use crate::Result;
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV6, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::time::Duration;

/// A connected byte stream the proxy pipes to and from.
///
/// Every method takes `&self` so one handle can be shared by the two
/// threads that pump each direction. A read or write that runs into its
/// timeout returns [`WouldBlock`](io::ErrorKind::WouldBlock) or
/// [`TimedOut`](io::ErrorKind::TimedOut); the proxy uses that to check for
/// idleness and shutdown, so implementations must honour the timeouts.
pub trait Stream: Send + Sync {
    /// Read into `buf`; 0 at end of stream.
    fn read(&self, buf: &mut [u8]) -> Result<usize>;
    /// Write some of `buf`, returning how much was taken.
    fn write(&self, buf: &[u8]) -> Result<usize>;
    /// Send end-of-stream (a TCP FIN) while still reading.
    fn shutdown_write(&self) -> Result<()>;
    /// Bound how long [`read`](Self::read) blocks.
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()>;
    /// Bound how long [`write`](Self::write) blocks.
    fn set_write_timeout(&self, t: Option<Duration>) -> Result<()>;
    /// The local endpoint, reported to the client as BND.ADDR.
    fn local_addr(&self) -> Result<SocketAddr>;
}

/// An unconnected UDP socket, as the proxy relays one UDP association
/// through: every destination the client names is sent to from it, so all
/// of them see the same source address and port, as they would from the
/// client's own socket. A receive that runs into its timeout returns
/// `WouldBlock` or `TimedOut`.
pub trait DatagramSocket: Send + Sync {
    /// Send one datagram to `addr`.
    fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize>;
    /// Receive one datagram and who sent it.
    fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)>;
    /// Bound how long [`recv_from`](Self::recv_from) blocks.
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()>;
    /// The local endpoint.
    fn local_addr(&self) -> Result<SocketAddr>;
}

/// Opens the proxy's outbound connections.
pub trait Dialer: Send + Sync {
    /// Open a TCP connection to `addr`, giving up after `timeout`.
    fn dial_tcp(&self, addr: SocketAddr, timeout: Duration) -> Result<Box<dyn Stream>>;
    /// Resolve `host` to addresses, preferred first.
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>>;
    /// Open an unconnected UDP socket on `local`, on a port of the dialer's
    /// choosing. The proxy passes the unspecified address (`0.0.0.0` or
    /// `::`) of the family it is about to send to, and opens at most one
    /// socket per family for each UDP association. A socket that can reach
    /// both families may be returned for either.
    fn bind_udp(&self, local: IpAddr) -> Result<Box<dyn DatagramSocket>>;
    /// Open one unconnected UDP socket that sends to and receives from both
    /// families, on a port of the dialer's choosing, or `None` if the
    /// dialer cannot (the default).
    ///
    /// The proxy asks for one when a UDP association first sends, so that
    /// destinations reached over IPv4 and over IPv6 see the same source
    /// port; on `None` it falls back to [`bind_udp`](Self::bind_udp), one
    /// socket per family. The socket must accept plain IPv4 destinations
    /// in [`send_to`](DatagramSocket::send_to); senders it reports may be
    /// IPv4-mapped IPv6 addresses, which the proxy turns back into IPv4.
    fn bind_udp_dual(&self) -> Option<Box<dyn DatagramSocket>> {
        None
    }
}

impl Stream for TcpStream {
    fn read(&self, buf: &mut [u8]) -> Result<usize> {
        io::Read::read(&mut &*self, buf)
    }
    fn write(&self, buf: &[u8]) -> Result<usize> {
        io::Write::write(&mut &*self, buf)
    }
    fn shutdown_write(&self) -> Result<()> {
        self.shutdown(Shutdown::Write)
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
        TcpStream::set_read_timeout(self, t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> Result<()> {
        TcpStream::set_write_timeout(self, t)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        TcpStream::local_addr(self)
    }
}

impl DatagramSocket for UdpSocket {
    fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
        UdpSocket::send_to(self, buf, addr)
    }
    fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf)
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
        UdpSocket::set_read_timeout(self, t)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }
}

/// Dials with the host's own sockets and resolver: a plain SOCKS server.
///
/// [`bind_udp_dual`](Dialer::bind_udp_dual) binds `[::]:0` and keeps the
/// socket only if the OS lets it reach IPv4 too, which std cannot ask for
/// (it has no setter for `IPV6_V6ONLY`), so it rests on the platform's
/// default:
///
/// - Linux: dual-stack, unless `net.ipv6.bindv6only` is 1 or IPv6 is off.
/// - macOS: dual-stack (`net.inet6.ip6.v6only` is 0 by default).
/// - Windows, FreeBSD and OpenBSD: IPv6-only sockets, so a UDP association
///   uses one socket per family and shows IPv4 and IPv6 destinations
///   different source ports.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostDialer;

impl Dialer for HostDialer {
    fn dial_tcp(&self, addr: SocketAddr, timeout: Duration) -> Result<Box<dyn Stream>> {
        let s = TcpStream::connect_timeout(&addr, timeout)?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s))
    }

    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        host_resolve(host)
    }

    fn bind_udp(&self, local: IpAddr) -> Result<Box<dyn DatagramSocket>> {
        Ok(Box::new(UdpSocket::bind((local, 0))?))
    }

    fn bind_udp_dual(&self) -> Option<Box<dyn DatagramSocket>> {
        Some(Box::new(DualStackUdp::bind()?))
    }
}

/// An IPv6 socket at `[::]` that the OS also lets reach IPv4, through
/// IPv4-mapped addresses: it speaks plain IPv4 addresses to its user.
#[derive(Debug)]
struct DualStackUdp(UdpSocket);

impl DualStackUdp {
    /// How long the probe may take to come back over loopback.
    const PROBE_WAIT: Duration = Duration::from_millis(100);

    fn bind() -> Option<Self> {
        let s = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
        // An IPv6-only socket refuses a mapped destination outright; a
        // dual-stack one delivers this to itself over IPv4 loopback. The
        // OS default is all std lets us go by, so it is tested rather than
        // assumed.
        let port = s.local_addr().ok()?.port();
        let me = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
        let probe = b"pktkit-socks-dual-stack-probe";
        s.send_to(probe, to_v6(me)).ok()?;
        s.set_read_timeout(Some(Self::PROBE_WAIT)).ok()?;
        let mut buf = [0u8; 64];
        // Nobody else knows the port yet, so the first datagram is ours;
        // drained here, it never reaches the association's reader.
        let (n, from) = s.recv_from(&mut buf).ok()?;
        if &buf[..n] != probe || canonical(from) != me {
            return None;
        }
        s.set_read_timeout(None).ok()?;
        Some(Self(s))
    }
}

fn to_v6(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V4(v4) => SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0).into(),
        v6 => v6,
    }
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl DatagramSocket for DualStackUdp {
    fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
        self.0.send_to(buf, to_v6(addr))
    }
    fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (n, from) = self.0.recv_from(buf)?;
        Ok((n, canonical(from)))
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
        self.0.set_read_timeout(t)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.0.local_addr()
    }
}

/// Resolve with the host's resolver (getaddrinfo).
pub(super) fn host_resolve(host: &str) -> Result<Vec<IpAddr>> {
    let mut ips: Vec<IpAddr> = Vec::new();
    for a in (host, 0).to_socket_addrs()? {
        if !ips.contains(&a.ip()) {
            ips.push(a.ip());
        }
    }
    if ips.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no addresses"));
    }
    Ok(ips)
}

#[cfg(feature = "vclient")]
mod virt {
    use super::*;
    use crate::vclient::{Client, TcpConn};

    impl Stream for TcpConn {
        fn read(&self, buf: &mut [u8]) -> Result<usize> {
            TcpConn::read(self, buf)
        }
        fn write(&self, buf: &[u8]) -> Result<usize> {
            TcpConn::write(self, buf)
        }
        fn shutdown_write(&self) -> Result<()> {
            // A half-close: the FIN goes out, reading carries on.
            self.close()
        }
        fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
            TcpConn::set_read_timeout(self, t);
            Ok(())
        }
        fn set_write_timeout(&self, t: Option<Duration>) -> Result<()> {
            TcpConn::set_write_timeout(self, t);
            Ok(())
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(TcpConn::local_addr(self))
        }
    }

    impl DatagramSocket for crate::vclient::UdpSocket {
        fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
            crate::vclient::UdpSocket::send_to(self, buf, addr)
        }
        fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            crate::vclient::UdpSocket::recv_from(self, buf)
        }
        fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
            crate::vclient::UdpSocket::set_read_timeout(self, t);
            Ok(())
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(crate::vclient::UdpSocket::local_addr(self))
        }
    }

    /// Dial through the virtual network. Names resolve with
    /// [`Client::resolve`], so enable
    /// [`ClientConfig::virtual_dns`](crate::vclient::ClientConfig::virtual_dns)
    /// for the queries themselves to stay on the virtual network too.
    impl Dialer for Client {
        fn dial_tcp(&self, addr: SocketAddr, timeout: Duration) -> Result<Box<dyn Stream>> {
            let c = self.dial_tcp_timeout(addr, timeout)?;
            let _ = c.set_nodelay(true);
            Ok(Box::new(c))
        }
        fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
            Client::resolve(self, host)
        }
        /// The socket is bound at every address of the client, so one
        /// serves both families; an address that is not the client's own is
        /// refused.
        fn bind_udp(&self, local: IpAddr) -> Result<Box<dyn DatagramSocket>> {
            let mut ours = local.is_unspecified();
            crate::L3Device::for_each_addr(self, &mut |p| ours |= p.addr() == local);
            if !ours {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "not an address of the client",
                ));
            }
            Ok(Box::new(Client::bind_udp(self, 0)?))
        }
        /// Always available: the client's socket serves both families from
        /// one port.
        fn bind_udp_dual(&self) -> Option<Box<dyn DatagramSocket>> {
            Some(Box::new(Client::bind_udp(self, 0).ok()?))
        }
    }
}
