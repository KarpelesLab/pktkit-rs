//! The outbound side of the proxy: where CONNECT and UDP ASSOCIATE go.

use crate::Result;
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket,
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

/// A UDP socket connected to one remote, as the proxy uses for each
/// destination of a UDP association. A receive that runs into its timeout
/// returns `WouldBlock` or `TimedOut`.
pub trait Datagram: Send + Sync {
    /// Send one datagram to the connected remote.
    fn send(&self, buf: &[u8]) -> Result<usize>;
    /// Receive one datagram from the connected remote.
    fn recv(&self, buf: &mut [u8]) -> Result<usize>;
    /// Bound how long [`recv`](Self::recv) blocks.
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()>;
}

/// Opens the proxy's outbound connections.
///
/// A dialer per destination rather than one unconnected UDP socket, since
/// that is what a virtual stack such as `vclient` offers,
/// and it filters replies to the destination for free.
pub trait Dialer: Send + Sync {
    /// Open a TCP connection to `addr`, giving up after `timeout`.
    fn dial_tcp(&self, addr: SocketAddr, timeout: Duration) -> Result<Box<dyn Stream>>;
    /// Resolve `host` to addresses, preferred first.
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>>;
    /// Open a UDP socket connected to `addr`.
    fn dial_udp(&self, addr: SocketAddr) -> Result<Box<dyn Datagram>>;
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

impl Datagram for UdpSocket {
    fn send(&self, buf: &[u8]) -> Result<usize> {
        UdpSocket::send(self, buf)
    }
    fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        UdpSocket::recv(self, buf)
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
        UdpSocket::set_read_timeout(self, t)
    }
}

/// Dials with the host's own sockets and resolver: a plain SOCKS server.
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

    fn dial_udp(&self, addr: SocketAddr) -> Result<Box<dyn Datagram>> {
        let any: IpAddr = if addr.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let s = UdpSocket::bind((any, 0))?;
        s.connect(addr)?;
        Ok(Box::new(s))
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
    use crate::vclient::{Client, TcpConn, UdpConn};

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

    impl Datagram for UdpConn {
        fn send(&self, buf: &[u8]) -> Result<usize> {
            UdpConn::send(self, buf)
        }
        fn recv(&self, buf: &mut [u8]) -> Result<usize> {
            UdpConn::recv(self, buf)
        }
        fn set_read_timeout(&self, t: Option<Duration>) -> Result<()> {
            UdpConn::set_read_timeout(self, t);
            Ok(())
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
        fn dial_udp(&self, addr: SocketAddr) -> Result<Box<dyn Datagram>> {
            Ok(Box::new(Client::dial_udp(self, addr)?))
        }
    }
}
