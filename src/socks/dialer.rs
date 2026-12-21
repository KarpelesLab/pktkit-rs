//! The outbound side of the proxy: where CONNECT and UDP ASSOCIATE go.

use crate::Result;
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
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
    }
}
