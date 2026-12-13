//! Per-stream checkpoints for virtual TCP clients.

use super::{Conn, ConnKey, ConnState, TcpConn, would_block};
use crate::L3Device;
use crate::time::Instant;
use crate::vclient::Client;
use crate::vtcp::snapshot::{Reader, invalid};
use std::io::{self, ErrorKind};
use std::sync::{Arc, TryLockError, atomic::Ordering};

const MAGIC: &[u8; 4] = b"VTCS";

impl TcpConn {
    /// Save this stream for [`Client::restore_tcp`], without closing it.
    ///
    /// This includes pending connects, unread and unacknowledged data, TCP
    /// timers, read and write timeouts, nonblocking mode, EOF and reset state.
    /// Stop application I/O and packet delivery around the checkpoint. An
    /// outgoing packet still being handed to the link returns `WouldBlock`.
    /// Use [`Client::with_tcp_timers_paused`] for a group of streams.
    ///
    /// Store this image securely with the VM. It contains plaintext and
    /// connection secrets. Save the guest's file-to-stream mapping, bytes
    /// already read from each handle, and packets on the link separately.
    /// Dropping this handle normally still sends FIN or RST. To retire its
    /// client after migration, call [`Client::close_silently`] first.
    pub fn snapshot(&self) -> io::Result<Vec<u8>> {
        let cs = &self.state;
        let conn = cs.conn.lock().unwrap();
        let out = cs.outbox.lock().unwrap();
        if out.emitting || !out.queue.is_empty() {
            return Err(would_block("TCP packets are still being delivered"));
        }
        let mut w = conn.snapshot_writer(MAGIC, Instant::now());
        w.put(&cs.opened);
        w.put(&cs.registration.lock().unwrap().time_wait_since);
        w.put(&cs.connected.load(Ordering::Acquire));
        let status: u8 = match *cs.error.lock().unwrap() {
            None => 0,
            Some(ErrorKind::ConnectionReset) => 1,
            Some(ErrorKind::TimedOut) => 2,
            Some(ErrorKind::ConnectionAborted) => 3,
            Some(_) => return Err(invalid()),
        };
        w.put(&status);
        w.put(&*self.read_timeout.lock().unwrap());
        w.put(&*self.write_timeout.lock().unwrap());
        w.put(&self.nonblocking.load(Ordering::Relaxed));
        // The CRC only reads our private copy. Don't hold up the stack
        // while checksumming a potentially large stream.
        drop(out);
        drop(conn);
        Ok(w.finish())
    }
}

impl Client {
    /// Restore a dialed or accepted [`TcpConn`] saved by [`TcpConn::snapshot`].
    ///
    /// Use a client with the same addresses, MTU and link configuration.
    /// A mismatched address returns `AddrNotAvailable`. A live connection
    /// occupying the same pair of endpoints returns `AddrInUse`. A finished
    /// stream can still have readable bytes, but takes no place in the table.
    ///
    /// Only restore trusted images. The format and clock rules are those of
    /// [`Conn::restore`](crate::vtcp::Conn::restore). There is no new SYN.
    /// The same TCP peer has to exist with compatible sequence numbers.
    /// Recreate listeners separately. UDP, IP fragments, unaccepted backlog,
    /// socket handles on the host and packets on the link are outside this image.
    pub fn restore_tcp(&self, image: &[u8]) -> io::Result<TcpConn> {
        let mut r = Reader::new(MAGIC, image, Instant::now())?;
        r.fast_open_gate = Some(&self.tcp.fast_open_gate);
        let conn = Conn::load_from(&mut r)?;
        let local = conn.local_addr().ok_or_else(invalid)?;
        let remote = conn.remote_addr().ok_or_else(invalid)?;
        if self.source_ip(remote.ip()) != Some(local.ip()) {
            return Err(io::Error::new(
                ErrorKind::AddrNotAvailable,
                "saved local TCP address is not assigned to this client",
            ));
        }
        let key = ConnKey {
            local_ip: local.ip(),
            local_port: local.port(),
            remote: remote.ip(),
            remote_port: remote.port(),
        };
        let closed = conn.is_closed();
        let stack = &self.tcp;
        let mut state = ConnState::new(key, conn, stack, None);
        let cs = Arc::get_mut(&mut state).unwrap();
        cs.opened = r.get()?;
        cs.registration.get_mut().unwrap().time_wait_since = r.get()?;
        *cs.connected.get_mut() = r.get()?;
        *cs.error.get_mut().unwrap() = match r.get::<u8>()? {
            0 => None,
            1 => Some(ErrorKind::ConnectionReset),
            2 => Some(ErrorKind::TimedOut),
            3 => Some(ErrorKind::ConnectionAborted),
            _ => return Err(invalid()),
        };
        let read_timeout = r.get()?;
        let write_timeout = r.get()?;
        let nonblocking = r.get()?;
        r.finish()?;

        // Register only a completely validated stream. A temporary TcpConn
        // here would emit a FIN or RST from Drop on a failed registration.
        let mut conns = stack.conns.lock().unwrap();
        stack.check_open()?;
        if !closed {
            if conns.contains_key(&key) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            conns.insert(key, state.clone());
            state.schedule(&state.conn.lock().unwrap());
        } else {
            state.retire();
        }
        let stream = TcpConn::new(state);
        stream.set_read_timeout(read_timeout);
        stream.set_write_timeout(write_timeout);
        stream.set_nonblocking(nonblocking);
        Ok(stream)
    }

    /// Prevent timer processing on this client while saving or restoring
    /// several streams. The caller must pause application I/O and the link
    /// separately. A tick already in progress or a nested call returns
    /// `WouldBlock` without running `f`. Retry after that tick completes.
    ///
    /// This pauses dispatch, not the underlying clock. Keep the callback
    /// short, and do disk I/O after it returns. On WebAssembly, resume
    /// driving [`tick`](Self::tick) as usual after restoring the link.
    pub fn with_tcp_timers_paused<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let guard = match self.tcp.tick_lock.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(would_block("TCP timers are busy")),
        };
        let result = f();
        drop(guard);
        // A wakeup could have been consumed by a skipped tick.
        #[cfg(not(target_family = "wasm"))]
        self.tcp.alarm.ring();
        result
    }

    /// Permanently retire this client without sending FINs or resets.
    ///
    /// After saving all streams, with packet delivery stopped and before
    /// dropping any handles, use this to relinquish ownership of the flows.
    /// This also closes UDP sockets and listeners and removes the L3 handler.
    /// Already dispatched callbacks must have returned before retiring the link.
    pub fn close_silently(&self) -> io::Result<()> {
        let handler = self.handler.lock().unwrap().take();
        drop(handler);
        self.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IpPrefix;
    use crate::vclient::ClientConfig;
    use std::time::Duration;

    fn client(ip: &str) -> Arc<Client> {
        Client::new(ClientConfig::default().prefix(IpPrefix::new(ip.parse().unwrap(), 24)))
    }

    fn wire(a: &Arc<Client>, b: &Arc<Client>) {
        let b = Arc::downgrade(b);
        a.set_handler(Arc::new(move |pkt| b.upgrade().unwrap().send(pkt)));
    }

    fn save(c: &Client, stream: &TcpConn) -> Vec<u8> {
        for _ in 0..1000 {
            match c.with_tcp_timers_paused(|| {
                let image = stream.snapshot()?;
                c.close_silently()?;
                Ok(image)
            }) {
                Ok(image) => return image,
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(e) => panic!("{e}"),
            }
        }
        panic!("could not pause timers");
    }

    #[test]
    fn snapshot_migrates_both_live_streams_without_reset_or_redial() {
        for (local, remote, addr) in [
            ("10.0.0.1", "10.0.0.2", "10.0.0.2:4242"),
            ("fd00::1", "fd00::2", "[fd00::2]:4242"),
        ] {
            let (a, b) = (client(local), client(remote));
            wire(&a, &b);
            wire(&b, &a);
            let listener = b.listen_tcp(4242).unwrap();
            listener.set_nonblocking(true);
            let tx = a.dial_tcp_nonblocking(addr.parse().unwrap()).unwrap();
            let rx = listener.accept().unwrap();
            tx.set_nodelay(true).unwrap();
            tx.set_write_timeout(Some(Duration::from_secs(5)));
            rx.set_nonblocking(true);
            rx.set_read_timeout(Some(Duration::from_secs(2)));
            assert_eq!(tx.write(b"hello").unwrap(), 5);
            let endpoint = tx.local_addr();
            let a_image = save(&a, &tx);
            drop(tx);
            drop(a);
            let b_image = save(&b, &rx);
            drop(rx);
            drop(listener);
            drop(b);

            let (a, b) = (client(local), client(remote));
            assert_eq!(
                b.restore_tcp(&a_image).unwrap_err().kind(),
                ErrorKind::AddrNotAvailable
            );
            let tx = a.restore_tcp(&a_image).unwrap();
            assert_eq!(
                a.restore_tcp(&a_image).unwrap_err().kind(),
                ErrorKind::AddrInUse
            );
            let rx = b.restore_tcp(&b_image).unwrap();
            wire(&a, &b);
            wire(&b, &a);
            assert!(tx.poll_connect().unwrap());
            assert!(tx.nodelay().unwrap());
            assert_eq!(tx.local_addr(), endpoint);
            assert_eq!(rx.peer_addr(), endpoint);
            assert_eq!(
                *tx.write_timeout.lock().unwrap(),
                Some(Duration::from_secs(5))
            );
            assert_eq!(
                *rx.read_timeout.lock().unwrap(),
                Some(Duration::from_secs(2))
            );
            let mut buf = [0; 5];
            assert_eq!(rx.read(&mut buf).unwrap(), 5);
            assert_eq!(&buf, b"hello");
            assert_eq!(rx.read(&mut buf).unwrap_err().kind(), ErrorKind::WouldBlock);
            rx.write(b"reply").unwrap();
            assert_eq!(tx.read(&mut buf).unwrap(), 5);
            assert_eq!(&buf, b"reply");
            tx.close().unwrap();
            assert_eq!(rx.read(&mut buf).unwrap(), 0);
            rx.close().unwrap();
            assert_eq!(tx.read(&mut buf).unwrap(), 0);
            a.close_silently().unwrap();
            b.close_silently().unwrap();
        }
    }

    #[test]
    fn snapshot_reacquires_the_destination_fast_open_slot() {
        use crate::vtcp::{Segment, Tuning, fastopen, flags};

        let cfg = ClientConfig::default()
            .prefix("10.0.0.1/24".parse().unwrap())
            .tcp(Tuning::default().fast_open(true));
        let a = Client::new(cfg.clone());
        let listener = a.listen_tcp(80).unwrap();
        listener.set_nonblocking(true);
        let src = "10.0.0.2".parse().unwrap();
        let dst = a.addr().addr();
        let cookie = fastopen::cookie(0, dst, src);
        let syn = Segment {
            src_port: 1234,
            dst_port: 80,
            flags: flags::SYN,
            seq: 123,
            window: 65535,
            options: vec![fastopen::option(&cookie)],
            payload: b"early".to_vec(),
            ..Default::default()
        };
        let pkt = super::super::wrap_segment(src, dst, &syn.marshal(), false);
        a.send(crate::Packet::from_slice(&pkt)).unwrap();
        let early = listener.accept().unwrap();
        assert_eq!(a.tcp.fast_open_gate.pending(), 1);
        let image = save(&a, &early);
        assert_eq!(a.tcp.fast_open_gate.pending(), 0);
        let b = Client::new(cfg);
        let held: Vec<_> = (0..fastopen::MAX_PENDING)
            .map(|_| b.tcp.fast_open_gate.take().unwrap())
            .collect();
        assert_eq!(
            b.restore_tcp(&image).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        drop(held);
        let stream = b.restore_tcp(&image).unwrap();
        assert_eq!(b.tcp.fast_open_gate.pending(), 1);
        assert_eq!(stream.info().state, crate::vtcp::State::SynReceived);
        let mut buf = [0; 5];
        assert_eq!(stream.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"early");
        b.close_silently().unwrap();
        assert_eq!(b.tcp.fast_open_gate.pending(), 0);
    }

    #[test]
    fn snapshot_waits_for_outbound_delivery_and_preserves_a_reset_after_data() {
        let (a, b) = (client("10.0.0.1"), client("10.0.0.2"));
        wire(&a, &b);
        wire(&b, &a);
        let listener = b.listen_tcp(8080).unwrap();
        listener.set_nonblocking(true);
        let tx = Arc::new(
            a.dial_tcp_nonblocking("10.0.0.2:8080".parse().unwrap())
                .unwrap(),
        );
        let rx = listener.accept().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let weak = Arc::downgrade(&tx);
        let dest = Arc::downgrade(&b);
        a.set_handler(Arc::new(move |pkt| {
            let s = weak.upgrade().unwrap();
            let result = s.snapshot().map_err(|e| e.kind());
            send.send(result).unwrap();
            dest.upgrade().unwrap().send(pkt)
        }));
        tx.write(b"received before reset").unwrap();
        assert_eq!(recv.try_recv().unwrap(), Err(ErrorKind::WouldBlock));
        assert!(tx.snapshot().is_ok());
        a.close().unwrap();
        let img = rx.snapshot().unwrap();
        let dest = client("10.0.0.2");
        let rx = dest.restore_tcp(&img).unwrap();
        assert!(dest.tcp.conns.lock().unwrap().is_empty());
        let mut buf = [0; 32];
        let n = rx.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"received before reset");
        assert_eq!(
            rx.read(&mut buf).unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn snapshot_keeps_pending_dials_and_rejects_corrupt_streams() {
        let a = client("10.0.0.1");
        let tx = a
            .dial_tcp_nonblocking("10.0.0.2:80".parse().unwrap())
            .unwrap();
        let image = save(&a, &tx);
        assert!(a.restore_tcp(&image).is_err());
        let a = client("10.0.0.1");
        assert!(a.restore_tcp(&image[..image.len() - 1]).is_err());
        let stream = a.restore_tcp(&image).unwrap();
        assert!(!stream.poll_connect().unwrap());
        assert_eq!(stream.info().state, crate::vtcp::State::SynSent);
        assert!(a.next_timer().is_some());
        let _guard = a.tcp.tick_lock.lock().unwrap();
        assert_eq!(
            a.with_tcp_timers_paused(|| Ok(())).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }
}
