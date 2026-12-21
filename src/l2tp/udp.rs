//! L2TP over a host UDP socket.

use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{Client, Transport};
use crate::Result;

/// The well-known L2TP port.
pub const DEFAULT_PORT: u16 = 1701;

/// A [`Transport`] over a host UDP socket.
///
/// Many LNS implementations answer SCCRQ from a fresh ephemeral port and
/// expect the rest of the tunnel there, so the socket is not `connect`ed
/// (the kernel would drop that reply). The first datagram from the
/// server's IP address, whatever its port, fixes where everything after it
/// is sent; from then on only that address is listened to.
pub struct UdpTransport {
    socket: UdpSocket,
    server: SocketAddr,
    peer: Mutex<SocketAddr>,
    locked: AtomicBool,
    closed: AtomicBool,
}

impl fmt::Debug for UdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpTransport")
            .field("local", &self.socket.local_addr().ok())
            .field("server", &self.server)
            .field("peer", &self.peer_addr())
            .field("locked", &self.locked.load(Ordering::Relaxed))
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl UdpTransport {
    /// Bind `local` and address the LNS at `server` (port
    /// [`DEFAULT_PORT`] normally).
    pub fn bind(local: SocketAddr, server: SocketAddr) -> Result<Arc<Self>> {
        let socket = UdpSocket::bind(local)?;
        // The reader polls so it notices close() and a dropped client.
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        Ok(Arc::new(UdpTransport {
            socket,
            server,
            peer: Mutex::new(server),
            locked: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }))
    }

    /// The bound local address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Where datagrams go now: the configured server until the LNS has
    /// answered, then the address it answered from.
    pub fn peer_addr(&self) -> SocketAddr {
        *self.peer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start a thread feeding received datagrams to `client`. It exits on
    /// [`close`](Self::close) or once the client is dropped.
    pub fn spawn_reader(self: &Arc<Self>, client: &Arc<Client>) -> Result<()> {
        let me = self.clone();
        let weak = Arc::downgrade(client);
        std::thread::Builder::new()
            .name("l2tp-udp".into())
            .spawn(move || {
                let mut buf = vec![0u8; 65536];
                while !me.closed.load(Ordering::Relaxed) {
                    match me.socket.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            if !me.accept_from(from) {
                                continue;
                            }
                            match weak.upgrade() {
                                Some(c) => c.input(&buf[..n]),
                                None => return,
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                                    // An ICMP unreachable from an earlier
                                    // send; the control channel retries.
                                    | io::ErrorKind::ConnectionRefused
                                    | io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            if weak.strong_count() == 0 {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            })?;
        Ok(())
    }

    /// Whether a datagram from `from` is the LNS's, locking onto its
    /// address on the first reply.
    pub(crate) fn accept_from(&self, from: SocketAddr) -> bool {
        let mut peer = self.peer.lock().unwrap_or_else(|e| e.into_inner());
        if self.locked.load(Ordering::Relaxed) {
            return from == *peer;
        }
        if from.ip() != self.server.ip() {
            return false;
        }
        *peer = from;
        self.locked.store(true, Ordering::Relaxed);
        true
    }

    /// Stop the reader thread. Sends fail afterwards.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

impl Transport for UdpTransport {
    fn send(&self, datagram: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "l2tp transport closed",
            ));
        }
        let peer = self.peer_addr();
        self.socket.send_to(datagram, peer).map(|_| ())
    }
}
