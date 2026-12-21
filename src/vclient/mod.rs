//! High-level virtual network client.
//!
//! [`Client`] implements [`L3Device`](crate::L3Device), so it plugs into a
//! `slirp::Stack`, a `wg::Adapter`, or any [`L3Connector`](crate::L3Connector).
//! Layered on top of [`vtcp`](crate::vtcp), it provides:
//!
//! - [`Client::dial_tcp_nonblocking`] opens a [`TcpConn`].
//! - [`Client::listen_tcp`] returns a [`Listener`] whose [`accept`](Listener::accept)
//!   yields inbound [`TcpConn`]s.
//! - [`Client::dial_udp`] opens a connected [`UdpConn`], and
//!   [`Client::bind_udp`] an unconnected [`UdpSocket`].
#![cfg_attr(
    not(target_family = "wasm"),
    doc = "- [`Client::dial_tcp`] blocks until connected, with timers on a per-client tick thread.
- [`Resolver`] and [`Client::resolve`] query A and AAAA records over host or virtual sockets.
- [`Client::http_get`] and [`Client::http`] exchange HTTP/1.1 [`Request`]s and [`Response`]s."
)]
#![cfg_attr(
    all(feature = "https", not(target_family = "wasm")),
    doc = "- With the `https` feature, supply DER certificates in [`ClientConfig::tls_roots`] to authenticate HTTPS servers."
)]
//!
//! # wasm32
//!
//! Without threads nothing may block, so on `wasm32` the handles never wait
//! (they return [`WouldBlock`](std::io::ErrorKind::WouldBlock) instead),
//! connections are opened with [`Client::dial_tcp_nonblocking`], and the
//! caller drives the TCP timers with [`Client::tick`]. DNS and HTTP require
//! blocking reads and are unavailable there.

mod client;
pub(crate) mod dns;
#[cfg(not(target_family = "wasm"))]
mod http;
mod tcp;
mod udp;

pub use client::{Client, ClientConfig};
#[cfg(not(target_family = "wasm"))]
pub use dns::{RecordType, Resolver, ResolverConfig};
#[cfg(not(target_family = "wasm"))]
pub use http::{DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_BODY, Request, Response};
pub use tcp::{Listener, TcpConn};
pub use udp::{UdpConn, UdpSocket};

/// What is left before `deadline`, as a socket timeout: `None` (wait for
/// ever) when there is no deadline, which is what a timeout too long for an
/// `Instant` to reach gives, and `TimedOut` with `what` once it has passed.
/// Sockets refuse a zero timeout, so the last instant counts as passed.
#[cfg(not(target_family = "wasm"))]
fn time_left(
    deadline: Option<crate::time::Instant>,
    what: &'static str,
) -> std::io::Result<Option<std::time::Duration>> {
    let Some(deadline) = deadline else {
        return Ok(None);
    };
    deadline
        .checked_duration_since(crate::time::Instant::now())
        .filter(|d| !d.is_zero())
        .map(Some)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, what))
}

/// Identification for the IPv4 datagrams the client sends without DF.
/// These may be fragmented on the way, and the ID is what
/// tells one datagram's fragments from another's: it must differ between
/// datagrams of one source, destination and protocol in flight together
/// (RFC 6864 §4.1). One counter for every client covers that.
fn next_ipv4_id() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}
