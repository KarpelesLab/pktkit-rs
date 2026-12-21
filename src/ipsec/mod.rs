//! IPsec client for L2TP/IPsec (RFC 3193): IKEv1 with pre-shared keys and
//! ESP transport mode, always encapsulated in UDP.
//!
//! The goal is the client half of "L2TP over IPsec" against the servers that
//! are actually deployed (strongSwan, libreswan, Windows RRAS, MikroTik,
//! commercial VPN services), from an unprivileged process. That rules out raw
//! ESP (IP protocol 50), so every SA is UDP encapsulated (RFC 3948) on port
//! 4500. A server only encapsulates when it believes a NAT sits between the
//! peers, so like strongSwan's `encap=yes` we send a NAT-D hash for our own
//! side that cannot match: the server then sees a NAT whether there is one or
//! not, and both sides float to port 4500 after the NAT-D exchange
//! (RFC 3947). Servers that only speak the pre-RFC drafts are recognised by
//! their vendor IDs; with them the draft payload numbers and encapsulation
//! mode 61444 are used instead of the RFC's mode 4.
//!
//! # Pieces
//!
//! - Phase 1: IKEv1 Main Mode (RFC 2409), or Aggressive Mode when
//!   [`Config::aggressive`] is set, authenticated with a pre-shared key.
//!   AES-128/256-CBC or 3DES, SHA-1 or SHA2-256 as hash and PRF, MODP groups
//!   14, 15 and 16. MODP-1024 (group 2) is still the only group some old
//!   servers offer; it is weak, so it is accepted only with
//!   [`Config::allow_modp1024`].
//! - Phase 2: Quick Mode for ESP in UDP-encapsulated transport mode, with
//!   traffic selectors for UDP from our port 1701 to the server's
//!   ([`Config::local_protected_port`], [`Config::protected_port`]): L2TP
//!   servers expect a client to use 1701 too, so the L2TP layer sends from
//!   it. NAT-OA payloads, optional PFS, rekeying before the SA expires, and
//!   answering a rekey the server starts itself.
//! - ESP (RFC 4303) in UDP (RFC 3948): AES-CBC or 3DES with HMAC-SHA1-96 or
//!   HMAC-SHA2-256-128 (RFC 4868), a 128-packet anti-replay window, NAT
//!   keepalives, and the non-ESP marker for IKE on port 4500.
//! - The UDP header inside ESP carries checksum 0 over IPv4, as RFC 3948
//!   §3.1.2 allows: its pseudo-header holds the outer addresses a NAT
//!   rewrites, so the receiver could not verify a real one without NAT-OA
//!   fix-ups, and the ESP ICV already covers every byte. Over IPv6, where 0
//!   is not allowed, it is computed. Inbound checksums are not verified, for
//!   the same reason.
//! - Liveness: Dead Peer Detection (RFC 3706) and Informational DELETE.
//!
//! [`Session`] is the whole protocol as a sans-I/O state machine: feed it
//! datagrams and the clock, and it hands back datagrams to send and events.
//! It builds on every target, WebAssembly included. On native targets
//! `Client` drives a `Session` over a host UDP socket and a background
//! thread.
//!
//! # Not covered
//!
//! - Certificates, XAUTH and Mode Config: L2TP/IPsec authenticates the user
//!   inside PPP, so the IPsec layer only needs the machine PSK.
//! - IKEv2, tunnel mode, raw (unencapsulated) ESP.
//! - A server-initiated phase 1 (re-authentication). We start a new phase 1
//!   ourselves before our ISAKMP SA expires.

#[cfg(not(target_family = "wasm"))]
mod client;
mod consts;
mod crypto;
mod esp;
mod keys;
mod payload;
mod session;

// The L2TP VPN's tests run L2TP over the responder here.
#[cfg(test)]
pub(crate) mod tests;

#[cfg(not(target_family = "wasm"))]
pub use client::Client;
pub use session::{DownReason, Event, Session, Transmit};

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Encryption algorithm, for phase 1 and for ESP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Cipher {
    /// AES-128 in CBC mode.
    Aes128Cbc,
    /// AES-256 in CBC mode.
    Aes256Cbc,
    /// Triple DES (EDE3) in CBC mode. Legacy, but still what some servers
    /// offer first.
    TripleDesCbc,
}

/// Phase 1 hash algorithm. The IKEv1 PRF is HMAC over the same hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-1.
    Sha1,
    /// SHA2-256.
    Sha256,
}

/// ESP integrity algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Integrity {
    /// HMAC-SHA1 truncated to 96 bits (RFC 2404).
    HmacSha1_96,
    /// HMAC-SHA2-256 truncated to 128 bits (RFC 4868).
    HmacSha256_128,
}

/// Diffie-Hellman group (the IKE "Group Description").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DhGroup {
    /// MODP-1024, group 2 (RFC 2409 §6.2). Weak; refused unless
    /// [`Config::allow_modp1024`] is set.
    Modp1024,
    /// MODP-2048, group 14 (RFC 3526).
    Modp2048,
    /// MODP-3072, group 15 (RFC 3526).
    Modp3072,
    /// MODP-4096, group 16 (RFC 3526).
    Modp4096,
}

/// One phase 1 transform we offer, combined with each of
/// [`Config::dh_groups`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct IkeProposal {
    /// Encryption algorithm.
    pub cipher: Cipher,
    /// Hash and PRF.
    pub hash: HashAlg,
}

impl IkeProposal {
    /// A proposal of `cipher` with `hash`.
    pub fn new(cipher: Cipher, hash: HashAlg) -> Self {
        IkeProposal { cipher, hash }
    }
}

/// One ESP transform we offer in Quick Mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct EspProposal {
    /// Encryption algorithm.
    pub cipher: Cipher,
    /// Integrity algorithm.
    pub integrity: Integrity,
}

impl EspProposal {
    /// A proposal of `cipher` with `integrity`.
    pub fn new(cipher: Cipher, integrity: Integrity) -> Self {
        EspProposal { cipher, integrity }
    }
}

/// An IKE identity, as carried in an ID payload.
#[derive(Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Identity {
    /// `ID_IPV4_ADDR` or `ID_IPV6_ADDR`.
    Address(IpAddr),
    /// `ID_FQDN`, e.g. `vpn.example.com`.
    Fqdn(String),
    /// `ID_USER_FQDN`, e.g. `user@example.com`.
    UserFqdn(String),
    /// `ID_KEY_ID`: opaque bytes, which some servers use to pick the PSK in
    /// Aggressive Mode.
    KeyId(Vec<u8>),
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Identity::Address(a) => write!(f, "Address({a})"),
            Identity::Fqdn(s) => write!(f, "Fqdn({s:?})"),
            Identity::UserFqdn(s) => write!(f, "UserFqdn({s:?})"),
            Identity::KeyId(k) => write!(f, "KeyId({} bytes)", k.len()),
        }
    }
}

/// Where a [`Session`] or `Client` is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum State {
    /// Negotiating the ISAKMP SA (phase 1).
    Phase1,
    /// Negotiating the first ESP SA (Quick Mode).
    Phase2,
    /// An ESP SA is up; traffic flows. Rekeying happens in this state.
    Established,
    /// Torn down: closed locally, deleted by the peer, the peer stopped
    /// answering, or negotiation failed. Terminal.
    Closed,
}

/// Configuration for a [`Session`] or `Client`.
///
/// Only the server and the pre-shared key are required; the defaults offer
/// what current servers accept (AES-256/AES-128/3DES with SHA2-256/SHA-1 and
/// MODP-2048) and protect UDP to and from port 1701.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// The server's IKE address, normally port 500. ESP and the rest of IKE
    /// move to port 4500 on the same address.
    pub server: SocketAddr,
    /// The pre-shared key. Never printed by `Debug`.
    pub psk: Vec<u8>,
    /// Our phase 1 identity. `None` sends our local IP address
    /// (`ID_IPV4_ADDR`): behind a NAT that is the private address, which is
    /// what servers expect from a NATed client.
    pub local_id: Option<Identity>,
    /// The identity the server must present. `None` accepts any: the PSK
    /// already authenticates it.
    pub remote_id: Option<Identity>,
    /// Phase 1 transforms, in order of preference.
    pub ike_proposals: Vec<IkeProposal>,
    /// ESP transforms, in order of preference.
    pub esp_proposals: Vec<EspProposal>,
    /// Diffie-Hellman groups offered in phase 1, in order of preference.
    /// Aggressive Mode sends its key exchange in the first message, so it
    /// needs exactly one.
    pub dh_groups: Vec<DhGroup>,
    /// Accept [`DhGroup::Modp1024`] in `dh_groups` and `pfs`. Off by default:
    /// a 1024-bit group is within reach of well-funded attackers.
    pub allow_modp1024: bool,
    /// Perfect forward secrecy for phase 2: a fresh Diffie-Hellman exchange
    /// in each Quick Mode, in this group. `None` derives ESP keys from the
    /// phase 1 secret alone.
    pub pfs: Option<DhGroup>,
    /// Lifetime proposed for the ISAKMP SA.
    pub ike_lifetime: Duration,
    /// Lifetime proposed for each ESP SA.
    pub esp_lifetime: Duration,
    /// How long before an SA expires to replace it.
    pub rekey_margin: Duration,
    /// Use Aggressive Mode instead of Main Mode for phase 1. It exposes the
    /// identities and an offline-crackable PSK hash; only use it when the
    /// server requires it (typically to pick a PSK by identity).
    pub aggressive: bool,
    /// The server's UDP port the ESP SA protects: L2TP's 1701. Sending to
    /// another port is refused.
    pub protected_port: u16,
    /// Our UDP port in the traffic selector: 1701, which nearly every
    /// L2TP/IPsec client uses, so the L2TP layer must send from it. 0
    /// proposes any port.
    pub local_protected_port: u16,
    /// Local address to bind. `None` binds an ephemeral port on the
    /// unspecified address of the server's family.
    pub local_bind: Option<SocketAddr>,
    /// Initial IKE retransmission interval; doubles on each retry.
    pub retransmit_interval: Duration,
    /// IKE retransmissions before an exchange is abandoned.
    pub retransmit_tries: u32,
    /// Give up on phase 1 plus phase 2 after this long.
    pub handshake_timeout: Duration,
    /// NAT keepalive interval (RFC 3948 §4); `None` disables it.
    pub keepalive_interval: Option<Duration>,
    /// Send a DPD R-U-THERE after this long without hearing from the
    /// server, if it supports DPD; `None` disables DPD.
    pub dpd_interval: Option<Duration>,
    /// Declare the server dead after this long without an answer to DPD.
    pub dpd_timeout: Duration,
    /// NAT-T port. Always 4500 on the wire; only tests move it, so they can
    /// run a responder on loopback without privileges.
    pub(crate) natt_port: u16,
}

setters! {
    Config {
        some local_id: Identity;
        some remote_id: Identity;
        set ike_proposals: Vec<IkeProposal>;
        set esp_proposals: Vec<EspProposal>;
        set dh_groups: Vec<DhGroup>;
        set allow_modp1024: bool;
        some pfs: DhGroup;
        set ike_lifetime: Duration;
        set esp_lifetime: Duration;
        set rekey_margin: Duration;
        set aggressive: bool;
        set protected_port: u16;
        set local_protected_port: u16;
        some local_bind: SocketAddr;
        set retransmit_interval: Duration;
        set retransmit_tries: u32;
        set handshake_timeout: Duration;
        set keepalive_interval: Option<Duration>;
        set dpd_interval: Option<Duration>;
        set dpd_timeout: Duration;
    }
}

impl Config {
    /// Configuration for `server` (normally port 500) authenticated with
    /// `psk`.
    pub fn new(server: SocketAddr, psk: impl Into<Vec<u8>>) -> Self {
        Config {
            server,
            psk: psk.into(),
            local_id: None,
            remote_id: None,
            ike_proposals: vec![
                IkeProposal::new(Cipher::Aes256Cbc, HashAlg::Sha256),
                IkeProposal::new(Cipher::Aes128Cbc, HashAlg::Sha256),
                IkeProposal::new(Cipher::Aes256Cbc, HashAlg::Sha1),
                IkeProposal::new(Cipher::Aes128Cbc, HashAlg::Sha1),
                IkeProposal::new(Cipher::TripleDesCbc, HashAlg::Sha1),
            ],
            esp_proposals: vec![
                EspProposal::new(Cipher::Aes256Cbc, Integrity::HmacSha256_128),
                EspProposal::new(Cipher::Aes128Cbc, Integrity::HmacSha256_128),
                EspProposal::new(Cipher::Aes256Cbc, Integrity::HmacSha1_96),
                EspProposal::new(Cipher::Aes128Cbc, Integrity::HmacSha1_96),
                EspProposal::new(Cipher::TripleDesCbc, Integrity::HmacSha1_96),
            ],
            dh_groups: vec![DhGroup::Modp2048],
            allow_modp1024: false,
            pfs: None,
            // Windows' defaults: servers configured for Windows clients
            // accept them, and stricter servers answer with their own.
            ike_lifetime: Duration::from_secs(8 * 3600),
            esp_lifetime: Duration::from_secs(3600),
            rekey_margin: Duration::from_secs(9 * 60),
            aggressive: false,
            protected_port: 1701,
            local_protected_port: 1701,
            local_bind: None,
            retransmit_interval: Duration::from_secs(2),
            retransmit_tries: 5,
            handshake_timeout: Duration::from_secs(30),
            keepalive_interval: Some(Duration::from_secs(20)),
            dpd_interval: Some(Duration::from_secs(30)),
            dpd_timeout: Duration::from_secs(150),
            natt_port: crate::ipsec::consts::NATT_PORT,
        }
    }

    /// Use a single Diffie-Hellman group for phase 1.
    #[must_use]
    pub fn dh_group(mut self, group: DhGroup) -> Self {
        self.dh_groups = vec![group];
        self
    }

    /// Check the configuration is usable before any packet is sent.
    pub(crate) fn validate(&self) -> crate::Result<()> {
        let bad = |msg: &str| {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("ipsec: {msg}"),
            ))
        };
        if self.psk.is_empty() {
            return bad("empty pre-shared key");
        }
        if self.ike_proposals.is_empty() || self.esp_proposals.is_empty() {
            return bad("no IKE or ESP proposals");
        }
        if self.dh_groups.is_empty() {
            return bad("no Diffie-Hellman group");
        }
        if self.aggressive && self.dh_groups.len() != 1 {
            return bad("Aggressive Mode needs exactly one Diffie-Hellman group");
        }
        let weak =
            self.dh_groups.contains(&DhGroup::Modp1024) || self.pfs == Some(DhGroup::Modp1024);
        if weak && !self.allow_modp1024 {
            return bad("MODP-1024 requires allow_modp1024");
        }
        if self.ike_lifetime < Duration::from_secs(60)
            || self.esp_lifetime < Duration::from_secs(60)
        {
            return bad("SA lifetimes must be at least 60 seconds");
        }
        if self.server.port() == 0 {
            return bad("server port is 0");
        }
        Ok(())
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("psk", &"<redacted>")
            .field("local_id", &self.local_id)
            .field("remote_id", &self.remote_id)
            .field("ike_proposals", &self.ike_proposals)
            .field("esp_proposals", &self.esp_proposals)
            .field("dh_groups", &self.dh_groups)
            .field("allow_modp1024", &self.allow_modp1024)
            .field("pfs", &self.pfs)
            .field("ike_lifetime", &self.ike_lifetime)
            .field("esp_lifetime", &self.esp_lifetime)
            .field("rekey_margin", &self.rekey_margin)
            .field("aggressive", &self.aggressive)
            .field("protected_port", &self.protected_port)
            .field("local_protected_port", &self.local_protected_port)
            .field("local_bind", &self.local_bind)
            .field("retransmit_interval", &self.retransmit_interval)
            .field("retransmit_tries", &self.retransmit_tries)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("dpd_interval", &self.dpd_interval)
            .field("dpd_timeout", &self.dpd_timeout)
            .finish()
    }
}
