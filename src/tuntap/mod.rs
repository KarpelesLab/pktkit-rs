//! OS-level TUN and TAP devices.
//!
//! - [`Tun`] is an L3 device that reads/writes raw IP packets.
//! - [`Tap`] is an L2 device that reads/writes Ethernet frames.
//!
//! Both spawn a background reader thread which invokes the installed handler
//! for each received message. Until a handler is installed the reader waits
//! for one rather than discarding what arrives, so the first packets the
//! kernel sends on a fresh interface (router solicitations, MLD reports,
//! DHCP) are not lost; meanwhile the kernel queues, and drops once its queue
//! is full.
//!
//! Closing or dropping the device releases the OS handle and stops the reader.
//! Non-persistent interfaces disappear when their final handle closes.
//!
//! A [`Tap`] is two stations on one wire: the kernel interface, and the
//! holder of the fd. `hw_addr` is the latter's, a locally administered MAC of
//! its own; the kernel side's is [`Tap::kernel_hw_addr`].
//!
//! `Tun::from_fd` adopts a TUN fd someone else opened instead: on a phone
//! the OS creates the interface and hands the app its fd, Android's
//! `VpnService.Builder.establish()` and the utun of an iOS Packet Tunnel
//! extension.
//!
//! Platform support:
//! - **Linux, Android**: TUN and TAP via `/dev/net/tun`. On Android opening
//!   one needs root like anywhere else; an app gets its TUN fd from
//!   `VpnService` and adopts it with `Tun::from_fd`.
//! - **macOS, iOS**: TUN via the `utun` kernel control. TAP is not available
//!   (the OS has no kernel TAP driver); [`Tap::open`] returns
//!   `ErrorKind::Unsupported`. An iOS app may not create a utun itself, so
//!   there [`Tun::open`] returns `ErrorKind::Unsupported` too and
//!   `Tun::from_fd` is the way in. The ignored `tuntap_device` integration
//!   test exercises a live macOS interface on a privileged worker.
//! - **Windows** uses Wintun for IP and an existing TAP-Windows6 adapter
//!   for Ethernet. See the Windows implementations of [`Tun::open`] and
//!   [`Tap::open`] for driver requirements.
//! - **Everywhere else**: the types compile but [`Tun::open`] and [`Tap::open`]
//!   return `ErrorKind::Unsupported`.

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
))]
mod handler;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::{Tun, TuntapConfig};
#[cfg(target_os = "windows")]
mod windows_tap;
#[cfg(target_os = "windows")]
pub use windows_tap::Tap;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
mod reader;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{Tap, Tun, TuntapConfig};

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod darwin;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use darwin::{Tap, Tun, TuntapConfig};

// Everywhere else the types still exist so that `full` -- and any
// cross-platform code naming them -- compiles; opening one reports
// `Unsupported` rather than failing the build.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
mod unsupported;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
pub use unsupported::{Tap, Tun, TuntapConfig};

setters! {
    TuntapConfig {
        into name: String;
    }
}

impl TuntapConfig {
    /// Ask for the device `name`. On Linux, empty lets the kernel pick one. For
    /// `Tun::from_fd`, the name to report if the fd cannot say its own.
    pub fn new(name: impl Into<String>) -> TuntapConfig {
        TuntapConfig::default().name(name)
    }
}
