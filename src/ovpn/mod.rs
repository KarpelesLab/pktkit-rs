//! OpenVPN server.
//!
//! The control channel runs a purecrypto TLS server connection *inside*
//! OpenVPN's own reliable transport (no TCP socket under the TLS); the data
//! channel uses purecrypto's AEAD and AES-CBC + HMAC ciphers.
//!
//! What works:
//! - The options string (`V4,dev-type tun,…`), parsed and rendered.
//! - TLS control channel over the reliable layer, with sessions routed by
//!   session id as in OpenVPN's `ssl.c`.
//! - Key-method 2 key exchange and TLS-1.0 PRF key derivation.
//! - Renegotiation (soft reset) from either side, with the previous key's
//!   data channel kept for the transition window.
//! - P_DATA_V1 and P_DATA_V2 with negotiated peer ids. The server verifies
//!   the peer id within the current endpoint. Endpoint migration is unsupported.
//! - Data ciphers include AES-256/128-GCM, ChaCha20-Poly1305 and AES-CBC + HMAC.
//! - Replay window, PKCS#7 padding, control-packet framing.
//! - [`PeerConfig`] pushes net30 or subnet addressing, routes, and DNS.
//! - On native targets, a UDP and TCP `Server` and a per-peer `Adapter`
//!   over an `L3Connector` (tun) or `L2Connector` (tap).
//!
//! Timers -- control-packet retransmission, handshake window, keepalive,
//! renegotiation -- are driven by [`Peer::tick`] (wired into the
//! `Server`'s maintenance loop), and peer-info / repeated `PUSH_REQUEST`
//! control messages are handled after authentication.
//!
//! Optional [`ControlProtection`] applies `tls-auth` or `tls-crypt` v1 to
//! all control packets, including stateless UDP resets. Without protection
//! (the default), anyone can send an unauthenticated reset. See [`Peer`]
//! for how such resets are kept from disturbing an established session.

#[cfg(not(target_family = "wasm"))]
mod adapter;
mod addr;
mod consts;
#[cfg(not(target_family = "wasm"))]
mod cookie;
mod data;
mod keys;
mod opcode;
mod options;
pub(crate) mod packet_ctrl;
mod peer;
mod pkcs5;
mod prf;
mod protection;
mod reliable;
#[cfg(not(target_family = "wasm"))]
mod server;
#[cfg(test)]
mod tests;
mod window;

#[cfg(not(target_family = "wasm"))]
pub use adapter::{Adapter, AdapterConfig, Connector};
pub use addr::{PeerKey, Transport};
pub(crate) use consts::{CipherBlockMethod, CipherCryptoAlg, GCM};
pub(crate) use opcode::Opcode;
// For the fuzz body, which parses the options string on its own.
pub use options::AuthHash;
#[cfg(feature = "fuzzing")]
pub(crate) use options::Options;
pub use peer::{AuthInfo, AuthRequest, OnAuth, Peer, PeerConfig, PeerOutput, PeerTimers, Topology};
pub use protection::{ControlProtection, StaticKey};
#[cfg(not(target_family = "wasm"))]
pub use server::{OnConnect, OnData, OnDisconnect, Server, ServerConfig};
