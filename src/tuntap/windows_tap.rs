//! Ethernet I/O for an installed TAP-Windows6 adapter. The device path and
//! [control codes](https://github.com/OpenVPN/tap-windows6/blob/master/src/tap-windows.h)
//! are supplied by the TAP-Windows6 driver.

use super::TuntapConfig;
use super::handler::{HandlerSlot, deliver};
use crate::{DeviceStats, Frame, L2Device, L2Handler, MacAddr, Result};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

// CTL_CODE(FILE_DEVICE_UNKNOWN, request, METHOD_BUFFERED, FILE_ANY_ACCESS)
const GET_MAC: u32 = (0x22 << 16) | (1 << 2);
const SET_MEDIA_STATUS: u32 = (0x22 << 16) | (6 << 2);
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const ERROR_IO_PENDING: i32 = 997;
const MAX_FRAME: usize = 65535 + 14 + 4; // MTU, Ethernet header, VLAN tag

// The OVERLAPPED union is two DWORD offsets or one pointer. Offsets
// are always zero for a TAP device.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: [u32; 2],
    event: RawHandle,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attr: RawHandle, manual: i32, initial: i32, name: *const u16) -> RawHandle;
    fn SetEvent(event: RawHandle) -> i32;
    fn WaitForMultipleObjects(n: u32, handles: *const RawHandle, all: i32, millis: u32) -> u32;
    fn ReadFile(
        file: RawHandle,
        buf: *mut u8,
        len: u32,
        read: *mut u32,
        op: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        file: RawHandle,
        buf: *const u8,
        len: u32,
        sent: *mut u32,
        op: *mut Overlapped,
    ) -> i32;
    fn DeviceIoControl(
        file: RawHandle,
        request: u32,
        input: *const u8,
        in_len: u32,
        output: *mut u8,
        out_len: u32,
        returned: *mut u32,
        op: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: RawHandle,
        op: *mut Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: RawHandle, op: *mut Overlapped) -> i32;
}

fn event() -> Result<OwnedHandle> {
    // SAFETY: unnamed manual-reset event, initially clear. Success
    // transfers ownership of a new kernel handle to this function.
    let h = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

fn path(name: &str) -> Result<String> {
    // Accept a bare adapter GUID or the braced form in Windows' device
    // configuration. Never accept a path to an arbitrary device.
    let guid = name
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(name);
    if guid.len() != 36
        || !guid.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TAP-Windows6 requires an adapter GUID",
        ));
    }
    Ok(format!(r"\\.\Global\{{{guid}}}.tap"))
}

enum Request<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
    Control(u32, &'a [u8], &'a mut [u8]),
}

struct Device {
    file: RwLock<Option<File>>,
    stop: OwnedHandle,
    closed: AtomicBool,
    handler: HandlerSlot<L2Handler>,
    stats: DeviceStats,
}

impl Device {
    fn new(file: File) -> Result<Self> {
        Ok(Self {
            file: RwLock::new(Some(file)),
            stop: event()?,
            closed: AtomicBool::new(false),
            handler: HandlerSlot::new(),
            stats: DeviceStats::new(),
        })
    }

    /// Each concurrent request has its own completion event. A single
    /// manual-reset stop event covers *all* requests, even one submitted
    /// just as close is running.
    fn io(&self, request: Request<'_>) -> Result<usize> {
        let guard = self.file.read().unwrap();
        let file = guard
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .as_raw_handle();
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let ready = event()?;
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: [0; 2],
            event: ready.as_raw_handle(),
        };
        let op = &raw mut overlapped;
        // SAFETY: this read lock keeps the handle open. All buffers belong
        // to the caller and are borrowed for this operation. The lengths
        // are bounded by MAX_FRAME + 1 or a fixed-size ioctl buffer. Once
        // submitted, no code may release the buffers, event or OVERLAPPED
        // until GetOverlappedResult reports completion, even on cancellation.
        let complete = unsafe {
            match request {
                Request::Read(buf) => {
                    ReadFile(file, buf.as_mut_ptr(), buf.len() as u32, null_mut(), op)
                }
                Request::Write(buf) => {
                    WriteFile(file, buf.as_ptr(), buf.len() as u32, null_mut(), op)
                }
                Request::Control(code, input, output) => DeviceIoControl(
                    file,
                    code,
                    if input.is_empty() {
                        null()
                    } else {
                        input.as_ptr()
                    },
                    input.len() as u32,
                    output.as_mut_ptr(),
                    output.len() as u32,
                    null_mut(),
                    op,
                ),
            }
        };
        let mut interrupted = false;
        if complete == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING) {
                return Err(err);
            }
            let events = [self.stop.as_raw_handle(), ready.as_raw_handle()];
            // SAFETY: both event owners remain live throughout the wait.
            if unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, u32::MAX) } != 1 {
                interrupted = true;
                // SAFETY: op identifies just this live request. The driver
                // might already have completed it, so always drain below.
                unsafe { CancelIoEx(file, op) };
            }
        }
        let mut len = 0;
        // SAFETY: these are the original request and device handles, and
        // wait=TRUE keeps the buffers alive until the driver has finished.
        let ok = unsafe { GetOverlappedResult(file, op, &mut len, 1) };
        if interrupted {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(len as usize)
    }

    fn mac(&self) -> Result<MacAddr> {
        let mut bytes = [0; 6];
        if self.io(Request::Control(GET_MAC, &[], &mut bytes))? != bytes.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(MacAddr(bytes))
    }

    fn write(&self, frame: &[u8]) -> Result<()> {
        if !(14..=MAX_FRAME).contains(&frame.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.io(Request::Write(frame))? != frame.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    fn run(&self) {
        let mut buf = vec![0; MAX_FRAME + 1];
        while !self.closed.load(Ordering::Acquire) {
            let n = match self.io(Request::Read(&mut buf)) {
                Ok(n) if n > 0 => n,
                _ => {
                    if !self.closed.load(Ordering::Acquire) {
                        self.stats.record_error();
                        let _ = self.close();
                    }
                    return;
                }
            };
            if !(14..=MAX_FRAME).contains(&n) {
                self.stats.record_rx_drop();
                continue;
            }
            self.stats.record_rx(n);
            let Some(handler) = self.handler.wait(&self.closed) else {
                return;
            };
            deliver(&handler, Frame::from_slice(&buf[..n]));
        }
    }

    fn close(&self) -> Result<()> {
        // SAFETY: stop is owned by the device. Set it before acquiring
        // the write lock, so in-flight reads and writes can finish.
        self.closed.store(true, Ordering::Release);
        if unsafe { SetEvent(self.stop.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.handler.wake();
        self.file.write().unwrap().take();
        Ok(())
    }
}

/// An Ethernet device backed by an installed TAP-Windows6 adapter.
pub struct Tap {
    dev: Arc<Device>,
    name: String,
    mac: MacAddr,
}

impl std::fmt::Debug for Tap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tap")
            .field("name", &self.name)
            .field("mac", &self.mac)
            .finish()
    }
}

impl Tap {
    /// Open an existing TAP-Windows6 adapter by its interface GUID, with
    /// or without braces. The driver must already be installed and the
    /// adapter available for exclusive access. Find its GUID with
    /// `Get-NetAdapter | Select-Object Name, InterfaceGuid` in PowerShell.
    ///
    /// Opening reports the link up. Closing releases the device handle,
    /// leaving the installed adapter in place.
    pub fn open(cfg: TuntapConfig) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(path(&cfg.name)?)?;
        let dev = Arc::new(Device::new(file)?);
        let kernel = dev.mac()?;
        let mut mac = MacAddr::random_local_unicast();
        while mac == kernel {
            mac = MacAddr::random_local_unicast();
        }
        dev.io(Request::Control(
            SET_MEDIA_STATUS,
            &1u32.to_le_bytes(),
            &mut [0; 4],
        ))?;
        let reader = dev.clone();
        std::thread::Builder::new()
            .name("tap-windows6".into())
            .spawn(move || reader.run())?;
        Ok(Self {
            dev,
            name: cfg.name,
            mac,
        })
    }

    /// The adapter GUID supplied at open.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Current MAC address of the Windows network interface, distinct
    /// from the local station returned by [`L2Device::hw_addr`].
    pub fn kernel_hw_addr(&self) -> Result<MacAddr> {
        self.dev.mac()
    }
}

impl L2Device for Tap {
    fn set_handler(&self, h: L2Handler) {
        self.dev.handler.set(h);
    }

    fn send(&self, frame: &Frame) -> Result<()> {
        match self.dev.write(frame.as_bytes()) {
            Ok(()) => {
                self.dev.stats.record_tx(frame.len());
                Ok(())
            }
            Err(e) => {
                self.dev.stats.record_tx_drop();
                self.dev.stats.record_error();
                Err(e)
            }
        }
    }

    fn hw_addr(&self) -> MacAddr {
        self.mac
    }

    fn close(&self) -> Result<()> {
        self.dev.close()
    }

    fn stats(&self) -> Option<&DeviceStats> {
        Some(&self.dev.stats)
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        let _ = self.dev.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn accepts_only_adapter_guids() {
        let id = "01234567-89ab-CDEF-0123-456789abcdef";
        let expected = r"\\.\Global\{01234567-89ab-CDEF-0123-456789abcdef}.tap";
        assert_eq!(path(id).unwrap(), expected);
        assert_eq!(path(&format!("{{{id}}}")).unwrap(), expected);
        for invalid in [
            "",
            "Ethernet",
            expected,
            &id[1..],
            &id.replace('-', "/"),
            &id.replace('a', "x"),
        ] {
            assert_eq!(
                path(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    // A duplex pipe exercises the same overlapped I/O without a driver or
    // administrative privileges. Its peer behaves like the kernel.
    fn pipe() -> (Arc<Device>, File) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateNamedPipeW(
                name: *const u16,
                open_mode: u32,
                pipe_mode: u32,
                instances: u32,
                out_size: u32,
                in_size: u32,
                timeout: u32,
                attr: RawHandle,
            ) -> RawHandle;
        }
        let name = format!(
            r"\\.\pipe\pktkit-tap-{}-{}",
            std::process::id(),
            crate::rand::u32()
        );
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        // SAFETY: name is NUL-terminated, default security attributes.
        // PIPE_ACCESS_DUPLEX, FILE_FLAG_FIRST_PIPE_INSTANCE and overlapped.
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                3 | 0x80000 | FILE_FLAG_OVERLAPPED,
                8,
                1,
                4096,
                4096,
                0,
                null_mut(),
            )
        };
        assert_ne!(handle as isize, -1, "{}", io::Error::last_os_error());
        // SAFETY: a successful CreateNamedPipeW returns an owned file handle.
        let file = unsafe { File::from_raw_handle(handle) };
        let peer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .unwrap();
        (Arc::new(Device::new(file).unwrap()), peer)
    }

    #[test]
    fn frames_cross_the_device_and_close_interrupts_an_idle_read() {
        let (dev, mut peer) = pipe();
        let (tx, rx) = mpsc::channel();
        dev.handler.set(Arc::new(move |frame| {
            tx.send(frame.as_bytes().to_vec()).unwrap();
            Ok(())
        }));
        let reader = {
            let dev = dev.clone();
            std::thread::spawn(move || dev.run())
        };
        peer.write_all(&[1; 60]).unwrap();
        let timeout = Duration::from_secs(5);
        assert_eq!(rx.recv_timeout(timeout).unwrap(), [1; 60]);
        dev.write(&[2; 60]).unwrap();
        let mut buf = [0; 60];
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [2; 60]);

        // Ensure a reader is holding the device open with no more data.
        let start = Instant::now();
        while dev.file.try_write().is_ok() {
            assert!(
                start.elapsed() < timeout,
                "reader did not start another read"
            );
            std::thread::yield_now();
        }
        let (tx, rx) = mpsc::channel();
        let closer = dev.clone();
        std::thread::spawn(move || tx.send(closer.close()).unwrap());
        rx.recv_timeout(timeout)
            .expect("close blocked by read")
            .unwrap();
        reader.join().unwrap();
        dev.close().unwrap();
        assert_eq!(
            dev.write(&[3; 60]).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[test]
    fn close_interrupts_writes_to_a_full_pipe() {
        let (dev, _idle_peer) = pipe();
        let sender = dev.clone();
        let writer = std::thread::spawn(move || {
            let frame = [1; 1500];
            loop {
                if let Err(e) = sender.write(&frame) {
                    return e.kind();
                }
            }
        });
        let timeout = Duration::from_secs(5);
        let start = Instant::now();
        while dev.file.try_write().is_ok() {
            assert!(start.elapsed() < timeout, "writer did not start");
            std::thread::yield_now();
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(dev.close()).unwrap());
        rx.recv_timeout(timeout)
            .expect("close blocked by write")
            .unwrap();
        assert_eq!(writer.join().unwrap(), io::ErrorKind::NotConnected);
    }

    #[test]
    #[ignore = "requires an available TAP-Windows6 adapter named by PKTKIT_TAP_GUID"]
    fn tap_windows6_lifecycle() {
        let guid = std::env::var("PKTKIT_TAP_GUID").expect("set PKTKIT_TAP_GUID");
        for _ in 0..2 {
            let tap = Tap::open(TuntapConfig::new(&guid)).unwrap();
            assert_eq!(tap.name(), guid);
            assert_ne!(tap.kernel_hw_addr().unwrap(), tap.hw_addr());
            tap.set_handler(Arc::new(|_| Ok(())));
            tap.close().unwrap();
            assert_eq!(
                tap.kernel_hw_addr().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
    }
}
