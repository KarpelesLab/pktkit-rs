//! Wintun packet I/O. See the [driver ABI](https://github.com/WireGuard/wintun/blob/master/api/wintun.h).

use super::handler::{HandlerSlot, deliver};
use crate::{DeviceStats, IpPrefix, L3Device, L3Handler, Packet, Result};
use std::ffi::{c_char, c_void};
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Settings for a Windows TUN or TAP device.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TuntapConfig {
    /// Wintun adapter name (empty selects `pktkit`), or the GUID of an
    /// installed TAP-Windows6 adapter for [`Tap`](super::Tap).
    pub name: String,
}

type Handle = *mut c_void;
const ERROR_NO_MORE_ITEMS: i32 = 259;
const ERROR_BUFFER_OVERFLOW: i32 = 111;
const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x200;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetProcAddress(module: Handle, name: *const c_char) -> *mut c_void;
    fn CreateEventW(attr: Handle, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn SetEvent(event: Handle) -> i32;
    fn WaitForMultipleObjects(n: u32, handles: *const Handle, all: i32, millis: u32) -> u32;
}

struct Library(Handle);
impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the module stays loaded until the session and adapter close.
        unsafe { FreeLibrary(self.0) };
    }
}

struct Session {
    _library: Library,
    adapter: Handle,
    session: Handle,
    close: unsafe extern "system" fn(Handle),
    end: unsafe extern "system" fn(Handle),
    ready: unsafe extern "system" fn(Handle) -> Handle,
    receive: unsafe extern "system" fn(Handle, *mut u32) -> *const u8,
    release: unsafe extern "system" fn(Handle, *const u8),
    allocate: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    submit: unsafe extern "system" fn(Handle, *const u8),
}

// SAFETY: Wintun handles have no thread affinity. Its ring operations are
// thread-safe. The owning lock excludes session teardown during any call.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner. No packet or read event escapes
        // the read lock, so both handles can now be released, in order.
        unsafe {
            (self.end)(self.session);
            (self.close)(self.adapter);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

impl Session {
    fn open(name: &str) -> Result<Self> {
        if name.contains('\0') || name.encode_utf16().count() >= 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Wintun name",
            ));
        }
        // SAFETY: terminated UTF-16 path, no file handle. Exclude the
        // current working directory and PATH from DLL lookup.
        let module = unsafe {
            LoadLibraryExW(
                wide("wintun.dll").as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let library = Library(module);
        macro_rules! resolve {
            ($name:literal, $ty:ty) => {{
                // SAFETY: library is live and each symbol below names its
                // corresponding WINAPI function type from api/wintun.h.
                let p = unsafe {
                    GetProcAddress(module, concat!("Wintun", $name, "\0").as_ptr().cast())
                };
                if p.is_null() {
                    return Err(io::Error::last_os_error());
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        // Resolve the entire API before allocating any driver resources.
        let create = resolve!(
            "CreateAdapter",
            unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> Handle
        );
        let open = resolve!(
            "OpenAdapter",
            unsafe extern "system" fn(*const u16) -> Handle
        );
        let close = resolve!("CloseAdapter", unsafe extern "system" fn(Handle));
        let start = resolve!(
            "StartSession",
            unsafe extern "system" fn(Handle, u32) -> Handle
        );
        let end = resolve!("EndSession", unsafe extern "system" fn(Handle));
        let ready = resolve!(
            "GetReadWaitEvent",
            unsafe extern "system" fn(Handle) -> Handle
        );
        let receive = resolve!(
            "ReceivePacket",
            unsafe extern "system" fn(Handle, *mut u32) -> *const u8
        );
        let release = resolve!(
            "ReleaseReceivePacket",
            unsafe extern "system" fn(Handle, *const u8)
        );
        let allocate = resolve!(
            "AllocateSendPacket",
            unsafe extern "system" fn(Handle, u32) -> *mut u8
        );
        let submit = resolve!("SendPacket", unsafe extern "system" fn(Handle, *const u8));
        let name = wide(name);
        // SAFETY: name and tunnel type are terminated UTF-16, the optional
        // GUID is null and a 4 MiB ring is within Wintun's supported range.
        let mut adapter = unsafe { open(name.as_ptr()) };
        if adapter.is_null() {
            let err = io::Error::last_os_error();
            // ERROR_FILE_NOT_FOUND or ERROR_NOT_FOUND.
            if !matches!(err.raw_os_error(), Some(2 | 1168)) {
                return Err(err);
            }
            adapter = unsafe { create(name.as_ptr(), wide("pktkit").as_ptr(), null()) };
            if adapter.is_null() {
                return Err(io::Error::last_os_error());
            }
        }
        let session = unsafe { start(adapter, 1 << 22) };
        if session.is_null() {
            let e = io::Error::last_os_error();
            unsafe { close(adapter) };
            return Err(e);
        }
        Ok(Self {
            _library: library,
            adapter,
            session,
            close,
            end,
            ready,
            receive,
            release,
            allocate,
            submit,
        })
    }

    fn write(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > u16::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: the live session reserves exactly data.len() exclusive
        // bytes, which we fill once before handing the packet back.
        let slot = unsafe { (self.allocate)(self.session, data.len() as u32) };
        if slot.is_null() {
            let e = io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW) {
                io::ErrorKind::WouldBlock.into()
            } else {
                e
            });
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), slot, data.len());
            (self.submit)(self.session, slot);
        }
        Ok(())
    }

    fn read(&self, stop: &OwnedHandle, buf: &mut [u8]) -> Result<Option<usize>> {
        // SAFETY: ready is borrowed for the session's lifetime and stop
        // remains owned by the reader. Neither is closed during this wait.
        let events = [stop.as_raw_handle(), unsafe { (self.ready)(self.session) }];
        loop {
            let mut len = 0;
            // SAFETY: a non-null result is owned until release. Copy while
            // holding the session lock and release before invoking user code,
            // which may close this device from inside the callback.
            let p = unsafe { (self.receive)(self.session, &mut len) };
            if !p.is_null() {
                let n = len as usize;
                if n <= buf.len() {
                    unsafe { std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), n) };
                }
                unsafe { (self.release)(self.session, p) };
                if n == 0 || n > buf.len() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(Some(n));
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_NO_MORE_ITEMS) {
                return Err(e);
            }
            match unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, u32::MAX) } {
                0 => return Ok(None),
                1 => continue,
                _ => return Err(io::Error::last_os_error()),
            }
        }
    }
}

struct Device {
    session: RwLock<Option<Session>>,
    stop: OwnedHandle,
    closed: AtomicBool,
    handler: HandlerSlot<L3Handler>,
    stats: DeviceStats,
}

impl Device {
    fn run(&self) {
        let mut buf = vec![0; u16::MAX as usize];
        while let Some(h) = self.handler.wait(&self.closed) {
            let received = {
                let guard = self.session.read().unwrap();
                let Some(s) = guard.as_ref() else {
                    break;
                };
                s.read(&self.stop, &mut buf)
            };
            match received {
                Ok(Some(n)) => {
                    self.stats.record_rx(n);
                    deliver(&h, Packet::from_slice(&buf[..n]));
                }
                Ok(None) => break,
                Err(_) => {
                    self.stats.record_error();
                    let _ = self.close();
                    break;
                }
            }
        }
    }

    fn close(&self) -> Result<()> {
        // SAFETY: stop is a manual-reset event owned until all users exit.
        if unsafe { SetEvent(self.stop.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.closed.store(true, Ordering::Release);
        self.handler.wake();
        self.session.write().unwrap().take();
        Ok(())
    }
}

/// An IP interface backed by the Windows Wintun driver.
pub struct Tun {
    name: String,
    dev: Arc<Device>,
    addr: Mutex<IpPrefix>,
}

impl core::fmt::Debug for Tun {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("tuntap::Tun")
            .field("name", &self.name)
            .finish()
    }
}

impl Tun {
    /// Open a named Wintun adapter, creating it if absent. Provide the
    /// matching-architecture `wintun.dll` beside your executable or in
    /// System32. Driver installation and adapter management require elevation.
    /// Configure host IP addresses and routes through Windows separately.
    pub fn open(cfg: TuntapConfig) -> Result<Self> {
        let name = if cfg.name.is_empty() {
            "pktkit".into()
        } else {
            cfg.name
        };
        let session = Session::open(&name)?;
        // SAFETY: unnamed, manual-reset event. A successful call transfers
        // ownership of the fresh handle to us.
        let event = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let dev = Arc::new(Device {
            session: RwLock::new(Some(session)),
            stop: unsafe { OwnedHandle::from_raw_handle(event) },
            closed: AtomicBool::new(false),
            handler: HandlerSlot::new(),
            stats: DeviceStats::new(),
        });
        let reader = dev.clone();
        std::thread::Builder::new()
            .name("pktkit-wintun".into())
            .spawn(move || reader.run())?;
        Ok(Self {
            name,
            dev,
            addr: Mutex::default(),
        })
    }

    /// Requested adapter name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl L3Device for Tun {
    fn set_handler(&self, h: L3Handler) {
        self.dev.handler.set(h);
    }
    fn send(&self, pkt: &Packet) -> Result<()> {
        let guard = self.dev.session.read().unwrap();
        let result = match guard.as_ref() {
            Some(s) => s.write(pkt.as_bytes()),
            None => Err(io::ErrorKind::NotConnected.into()),
        };
        if result.is_ok() {
            self.dev.stats.record_tx(pkt.len());
        } else {
            self.dev.stats.record_tx_drop();
            self.dev.stats.record_error();
        }
        result
    }
    fn addr(&self) -> IpPrefix {
        *self.addr.lock().unwrap()
    }
    fn set_addr(&self, p: IpPrefix) -> Result<()> {
        *self.addr.lock().unwrap() = p;
        Ok(())
    }
    fn close(&self) -> Result<()> {
        self.dev.close()
    }
    fn stats(&self) -> Option<&DeviceStats> {
        Some(&self.dev.stats)
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        let _ = self.dev.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_name_rejected_before_loading_driver() {
        assert_eq!(
            Tun::open(TuntapConfig::new("a\0b")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    #[ignore = "needs Wintun and an elevated process"]
    fn wintun_lifecycle() {
        let name = format!("pktkit-test-{}", std::process::id());
        for _ in 0..2 {
            let tun = Tun::open(TuntapConfig::new(&name)).unwrap();
            tun.set_handler(Arc::new(|_| Ok(())));
            tun.close().unwrap();
            assert_eq!(
                tun.send(Packet::from_slice(&[0x45; 20]))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
        }
    }
}
