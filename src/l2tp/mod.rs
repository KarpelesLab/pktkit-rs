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
//! runs over a plain UDP socket (`UdpTransport`, or the
//! `Client::connect_udp` shortcut, to port 1701 by default) or inside an
//! IPsec ESP channel (`IpsecTransport`, with the `ipsec` and `ppp`
//! features), where it must send from port 1701 because the SA's traffic
//! selectors name that port. `UdpTransport` follows an LNS that answers
//! from a port other than the one it was sent to, as RFC 2661 allows.
//!
//! PPP itself is the caller's: [`Client::send_ppp`] carries a frame to the
//! LNS and [`Client::set_ppp_handler`] receives them.
//!
//! With a [secret](Config::secret), tunnel authentication (Challenge and
//! Challenge Response AVPs) runs both ways, and hidden AVPs can be sent
//! ([`Config::hide_avps`]) and are always understood.
//!
//! With the `ppp` feature on as well (and not on `wasm32`), `Vpn` puts the
//! whole client together: IPsec when the `ipsec` feature is on and a PSK is
//! given, L2TP, and PPP, as one L3 device that reconnects by itself. The
//! `l2tp-vpn` feature turns on all three.

mod client;
mod config;
mod reliable;
#[cfg(not(target_family = "wasm"))]
mod udp;
#[cfg(all(feature = "ppp", not(target_family = "wasm")))]
pub(crate) mod vpn;
mod wire;

pub use client::{Client, DownReason, State};
pub use config::{BEARER_ANALOG, BEARER_DIGITAL, Config, FRAMING_ASYNC, FRAMING_SYNC};
#[cfg(not(target_family = "wasm"))]
pub use udp::{DEFAULT_PORT, UdpTransport};
#[cfg(all(feature = "ppp", feature = "ipsec", not(target_family = "wasm")))]
pub use vpn::IpsecTransport;
#[cfg(all(feature = "ppp", not(target_family = "wasm")))]
pub use vpn::{Vpn, VpnConfig, VpnState};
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
