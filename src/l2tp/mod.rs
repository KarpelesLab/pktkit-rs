//! L2TPv2 client (RFC 2661): the LAC side used by L2TP VPN clients.
//!
//! A [`Client`] opens a control connection to an LNS (SCCRQ, SCCRP,
//! SCCCN), places one incoming call on it (ICRQ, ICRP, ICCN) and carries
//! PPP frames in data messages. The control channel is the RFC's reliable
//! one: Ns/Nr sequencing, ZLB acknowledgements, retransmission with
//! exponential backoff, the peer's receive window and reordering. HELLO
//! keeps an idle tunnel alive; CDN and StopCCN tear it down.
//!
//! The client does not own a socket. It sends through a [`Transport`] and
//! is fed received datagrams through [`Client::input`], so the same client
//! runs over a plain UDP socket ([`UdpTransport`], or the
//! [`Client::connect_udp`] shortcut) or inside an IPsec ESP channel.
//!
//! PPP itself is the caller's: [`Client::send_ppp`] carries a frame to the
//! LNS and [`Client::set_ppp_handler`] receives them.
//!
//! With a [secret](Config::secret), tunnel authentication (Challenge and
//! Challenge Response AVPs) runs both ways, and hidden AVPs can be sent
//! ([`Config::hide_avps`]) and are always understood.

mod client;
mod config;
mod reliable;
#[cfg(not(target_family = "wasm"))]
mod udp;
mod wire;

pub use client::{Client, DownReason, State};
pub use config::{BEARER_ANALOG, BEARER_DIGITAL, Config, FRAMING_ASYNC, FRAMING_SYNC};
#[cfg(not(target_family = "wasm"))]
pub use udp::{DEFAULT_PORT, UdpTransport};
pub use wire::ResultCode;

use crate::Result;

/// The datagram service below L2TP: a host UDP socket, or an IPsec
/// channel carrying UDP to port 1701.
pub trait Transport: Send + Sync {
    /// Send one L2TP datagram to the LNS (UDP payload).
    fn send(&self, datagram: &[u8]) -> Result<()>;
}

#[cfg(test)]
mod tests;
