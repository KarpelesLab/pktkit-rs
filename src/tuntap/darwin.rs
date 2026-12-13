//! macOS and iOS TUN via the `utun` kernel control (`AF_SYSTEM` /
//! `SYSPROTO_CONTROL`), or over a utun fd opened elsewhere
//! ([`Tun::from_fd`]).
//!
//! utun frames carry a 4-byte protocol-family header (`AF_INET` / `AF_INET6`)
//! ahead of the IP packet; we strip it on read and prepend it on write.
//!
//! TAP mode has no macOS kernel driver, so [`Tap::open`] returns
//! `ErrorKind::Unsupported`.
//!
//! This module is compiled for `target_os = "macos"` and `"ios"`, and
//! type-checked for both Apple targets in CI, but the live device paths
//! require a real macOS host + root and are marked
//! `// TODO(tuntap): needs macOS to verify`.

use super::reader::{DevFd, HandlerSlot, MAX_MTU, deliver, is_whole, msg_buffer, read_or_record};
use crate::{
    DeviceStats, Frame, IpPrefix, L2Device, L2Handler, L3Device, L3Handler, MacAddr, Packet, Result,
};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

#[cfg(target_os = "macos")]
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
const UTUN_OPT_IFNAME: libc::c_int = 2;

/// Knobs for opening a utun device.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TuntapConfig {
    /// Ignored by [`Tun::open`] (the kernel assigns `utunN`); present for API
    /// parity with the Linux backend. [`Tun::from_fd`] reports it only if the
    /// fd cannot name itself.
    pub name: String,
}

/// macOS/iOS TUN device — raw IPv4/IPv6 packets.
///
/// Dropping it closes the device, as [`L3Device::close`] does.
pub struct Tun {
    dev: Arc<DevFd>,
    name: String,
    handler: Arc<HandlerSlot<L3Handler>>,
    addr: Mutex<IpPrefix>,
    stats: Arc<DeviceStats>,
}

impl core::fmt::Debug for Tun {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("tuntap::Tun")
            .field("name", &self.name)
            .finish()
    }
}

impl Tun {
    /// Open a utun device. Requires root. On iOS, where an app may not create
    /// one, this fails with [`io::ErrorKind::Unsupported`]; use
    /// [`Tun::from_fd`].
    pub fn open(_cfg: TuntapConfig) -> Result<Tun> {
        let (fd, name) = open_utun()?;
        Tun::adopt(fd, name)
    }

    /// Run over a utun fd that is already open and connected, such as the
    /// one behind an iOS or macOS Packet Tunnel extension's
    /// `NEPacketTunnelFlow`. Both blocking and non-blocking fds work.
    /// Adoption sets `O_NONBLOCK`, which also affects duplicates of the fd.
    /// Leave that flag set until this device is closed.
    ///
    /// Packets keep the utun framing: a 4-byte protocol-family header is
    /// stripped from each read and put in front of each write.
    ///
    /// The name is asked of the fd (`UTUN_OPT_IFNAME`, else the unit it is
    /// connected to); `cfg.name` stands in when it cannot say.
    ///
    /// The `Tun` owns the fd from here on: closing or dropping it closes the
    /// fd, and the interface goes once its last fd is closed. An fd number
    /// found behind `NEPacketTunnelFlow` is not the app's to close, so pass
    /// a duplicate of it
    /// ([`BorrowedFd::try_clone_to_owned`](std::os::fd::BorrowedFd::try_clone_to_owned)).
    pub fn from_fd(fd: OwnedFd, cfg: TuntapConfig) -> Result<Tun> {
        let raw = fd.as_raw_fd();
        // Only a kernel-control socket may be asked for UTUN_OPT_IFNAME:
        // other protocols do not check the level, and a Unix socket reads
        // optname 2 as LOCAL_PEERPID and hands back the peer's pid as a
        // "name".
        let name = peer_unit(raw)
            .and_then(|unit| getsockopt_ifname(raw).or_else(|| utun_name(unit)))
            .unwrap_or(cfg.name);
        Tun::adopt(fd, name)
    }

    fn adopt(fd: OwnedFd, name: String) -> Result<Tun> {
        let dev = Arc::new(DevFd::new(fd)?);
        let handler: Arc<HandlerSlot<L3Handler>> = Arc::new(HandlerSlot::new());
        let stats = Arc::new(DeviceStats::new());

        let dev_t = dev.clone();
        let handler_t = handler.clone();
        let stats_t = stats.clone();
        std::thread::spawn(move || read_loop(dev_t, handler_t, stats_t));

        Ok(Tun {
            dev,
            name,
            handler,
            addr: Mutex::new(IpPrefix::default()),
            stats,
        })
    }

    /// OS interface name (e.g. `utun3`).
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl L3Device for Tun {
    fn set_handler(&self, h: L3Handler) {
        self.handler.set(h);
    }
    fn send(&self, pkt: &Packet) -> Result<()> {
        let bytes = pkt.as_bytes();
        if bytes.is_empty() {
            return Ok(());
        }
        // Prepend the 4-byte protocol-family header.
        let proto: u32 = match bytes[0] >> 4 {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            _ => {
                self.stats.record_tx_drop();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown IP version",
                ));
            }
        };
        let mut framed = Vec::with_capacity(4 + bytes.len());
        framed.extend_from_slice(&proto.to_be_bytes());
        framed.extend_from_slice(bytes);
        match self.dev.write_all(&framed) {
            Ok(()) => {
                self.stats.record_tx(bytes.len());
                Ok(())
            }
            Err(e) => {
                self.stats.record_error();
                self.stats.record_tx_drop();
                Err(e)
            }
        }
    }
    fn addr(&self) -> IpPrefix {
        *self.addr.lock().unwrap()
    }
    fn set_addr(&self, p: IpPrefix) -> Result<()> {
        *self.addr.lock().unwrap() = p;
        Ok(())
    }
    /// Close the fd, which removes the utun interface, and stop the reader
    /// thread.
    fn close(&self) -> Result<()> {
        if self.dev.close() {
            self.handler.wake();
        }
        Ok(())
    }
    fn stats(&self) -> Option<&DeviceStats> {
        Some(&self.stats)
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        let _ = L3Device::close(self);
    }
}

/// macOS/iOS TAP placeholder — no kernel driver exists, so this always fails.
#[derive(Debug)]
pub struct Tap {
    _private: (),
}

impl Tap {
    /// Always returns `ErrorKind::Unsupported` on macOS and iOS.
    pub fn open(_cfg: TuntapConfig) -> Result<Tap> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TAP mode is not supported on macOS or iOS",
        ))
    }

    /// OS interface name. Never reached: [`open`](Self::open) always fails.
    pub fn name(&self) -> &str {
        ""
    }

    /// Always returns `ErrorKind::Unsupported` on macOS and iOS.
    pub fn kernel_hw_addr(&self) -> Result<MacAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TAP mode is not supported on macOS or iOS",
        ))
    }
}

impl L2Device for Tap {
    fn set_handler(&self, _h: L2Handler) {}
    fn send(&self, _f: &Frame) -> Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TAP mode is not supported on macOS or iOS",
        ))
    }
    fn hw_addr(&self) -> MacAddr {
        MacAddr::zero()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

// --- syscalls --------------------------------------------------------------

/// An iOS app cannot make a utun (the sandbox keeps it from the kernel
/// control), and has one handed to it instead: [`Tun::from_fd`].
#[cfg(not(target_os = "macos"))]
fn open_utun() -> Result<(OwnedFd, String)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "utun: creating one is not supported here; adopt the system's with Tun::from_fd",
    ))
}

#[cfg(target_os = "macos")]
fn open_utun() -> Result<(OwnedFd, String)> {
    // socket(AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
    let fd = unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh fd nothing else owns.
    let owned: OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
    // macOS has no SOCK_CLOEXEC, so this is as early as it can be set. A
    // child that inherited the fd would keep the interface alive after we
    // close it.
    // SAFETY: plain fcntl on an fd we own.
    if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // ioctl(CTLIOCGINFO) to resolve the utun control id by name.
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    let n = UTUN_CONTROL_NAME.len().min(info.ctl_name.len() - 1);
    for (i, &b) in UTUN_CONTROL_NAME[..n].iter().enumerate() {
        info.ctl_name[i] = b as libc::c_char;
    }
    let r = unsafe { libc::ioctl(owned.as_raw_fd(), libc::CTLIOCGINFO, &mut info) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }

    // sc_unit 0 lets the kernel pick the first free unit; asking for unit
    // N+1 would instead name utunN, and fail if that one is taken.
    let mut addr: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
    addr.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as u8;
    addr.sc_family = libc::AF_SYSTEM as u8;
    addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
    addr.sc_id = info.ctl_id;
    addr.sc_unit = 0;
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // getsockopt(UTUN_OPT_IFNAME) for the assigned name; failing that, derive
    // it from the unit the kernel picked, which the peer address reports.
    let name = getsockopt_ifname(owned.as_raw_fd())
        .or_else(|| peer_unit(owned.as_raw_fd()).and_then(utun_name))
        .ok_or_else(|| io::Error::other("utun: cannot learn interface name"))?;

    Ok((owned, name))
}

/// The interface a utun control unit is: `sc_unit` N is `utun(N-1)`, since
/// unit 0 in a connect means "any". `None` for 0.
fn utun_name(sc_unit: u32) -> Option<String> {
    sc_unit.checked_sub(1).map(|n| format!("utun{n}"))
}

// The libc crate binds the kernel-control ABI for macOS only, though iOS has
// the same one (`<sys/sys_domain.h>`, `<sys/kern_control.h>`) and an adopted
// utun fd there needs it to name itself. So the little that naming takes is
// spelled out here, and checked against libc's on macOS.
const AF_SYSTEM: u8 = 32;
const SYSPROTO_CONTROL: libc::c_int = 2;
const AF_SYS_CONTROL: u16 = 2;

/// `struct sockaddr_ctl`. Only filled in by the kernel and partly read, but
/// every field is there for the layout.
#[repr(C)]
#[allow(dead_code)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

#[cfg(target_os = "macos")]
const _: () = {
    assert!(AF_SYSTEM as libc::c_int == libc::AF_SYSTEM);
    assert!(SYSPROTO_CONTROL == libc::SYSPROTO_CONTROL);
    assert!(AF_SYS_CONTROL as libc::c_int == libc::AF_SYS_CONTROL);
    assert!(std::mem::size_of::<SockaddrCtl>() == std::mem::size_of::<libc::sockaddr_ctl>());
    assert!(
        std::mem::offset_of!(SockaddrCtl, sc_unit)
            == std::mem::offset_of!(libc::sockaddr_ctl, sc_unit)
    );
};

/// The `sc_unit` the control socket `fd` is connected to.
fn peer_unit(fd: i32) -> Option<u32> {
    // SAFETY: all-zero is a valid value of this plain-integer struct.
    let mut addr: SockaddrCtl = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<SockaddrCtl>() as libc::socklen_t;
    // SAFETY: `addr` is writable for `len` bytes, which caps what is copied.
    let r = unsafe { libc::getpeername(fd, &mut addr as *mut _ as *mut libc::sockaddr, &mut len) };
    // An adopted fd need not be a control socket at all.
    if r < 0
        || (len as usize) < std::mem::size_of::<SockaddrCtl>()
        || addr.sc_family != AF_SYSTEM
        || addr.ss_sysaddr != AF_SYS_CONTROL
    {
        return None;
    }
    Some(addr.sc_unit)
}

fn getsockopt_ifname(fd: i32) -> Option<String> {
    let mut buf = [0u8; 64];
    let mut len = buf.len() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if r < 0 || len == 0 {
        return None;
    }
    // The returned name is NUL-terminated.
    let end = buf[..len as usize]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(len as usize);
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

fn read_loop(dev: Arc<DevFd>, handler: Arc<HandlerSlot<L3Handler>>, stats: Arc<DeviceStats>) {
    // TODO(tuntap): needs macOS to verify the live read path.
    // The 4-byte protocol-family header, then the packet.
    let mut buf = msg_buffer(4 + MAX_MTU);
    while let Some(n) = read_or_record(&dev, &mut buf, &stats) {
        // Nothing past the header is no packet; a read that filled the buffer
        // is the front of one too long for it.
        if n <= 4 || !is_whole(n, &buf) {
            stats.record_rx_drop();
            continue;
        }
        stats.record_rx(n - 4);
        let Some(h) = handler.wait(dev.closed()) else {
            return;
        };
        // Strip the 4-byte protocol-family header.
        deliver(&h, Packet::from_slice(&buf[4..n]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handler that panics costs its packet, not the reader thread.
    #[test]
    fn a_panicking_handler_does_not_stop_the_reader() {
        use std::os::unix::net::UnixDatagram;
        let (dev, peer) = UnixDatagram::pair().unwrap();
        let dev = Arc::new(DevFd::new(OwnedFd::from(dev)).unwrap());
        let slot: Arc<HandlerSlot<L3Handler>> = Arc::new(HandlerSlot::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Mutex::new(tx);
        slot.set(Arc::new(move |p: &Packet| {
            assert_ne!(p.as_bytes(), b"boom", "handler panics");
            let _ = tx.lock().unwrap().send(p.as_bytes().to_vec());
            Ok(())
        }));
        let (d, s) = (dev.clone(), slot.clone());
        let reader = std::thread::spawn(move || read_loop(d, s, Arc::new(DeviceStats::new())));
        peer.send(b"\0\0\0\x02boom").unwrap();
        peer.send(b"\0\0\0\x02next").unwrap();
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the reader stopped");
        assert_eq!(got, b"next");
        dev.close();
        slot.wake();
        reader.join().unwrap();
    }

    /// A datagram socket pair stands in for the utun fd: the header is
    /// stripped on the way in and put back on the way out.
    #[test]
    fn from_fd_keeps_the_utun_framing() {
        use std::os::unix::net::UnixDatagram;
        let (dev, peer) = UnixDatagram::pair().unwrap();
        dev.set_nonblocking(true).unwrap();
        let tun = Tun::from_fd(OwnedFd::from(dev), TuntapConfig::new("utun7")).unwrap();
        // Not a control socket, so the configured name stands.
        assert_eq!(tun.name(), "utun7");

        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Mutex::new(tx);
        tun.set_handler(Arc::new(move |p: &Packet| {
            let _ = tx.lock().unwrap().send(p.as_bytes().to_vec());
            Ok(())
        }));
        let mut framed = (libc::AF_INET as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&[0x45; 20]);
        peer.send(&framed).unwrap();
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("nothing delivered");
        assert_eq!(got, [0x45; 20]);

        let v6 = [0x60_u8; 40];
        tun.send(Packet::from_slice(&v6)).unwrap();
        let mut buf = [0u8; 128];
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..4], (libc::AF_INET6 as u32).to_be_bytes());
        assert_eq!(&buf[4..n], v6);

        drop(tun);
        assert!(peer.send(&framed).is_err(), "drop left the fd open");
    }

    #[test]
    fn utun_unit_n_is_interface_n_minus_one() {
        assert_eq!(utun_name(1).as_deref(), Some("utun0"));
        assert_eq!(utun_name(4).as_deref(), Some("utun3"));
        // 0 asks the kernel to pick; it names no interface.
        assert_eq!(utun_name(0), None);
    }
}
