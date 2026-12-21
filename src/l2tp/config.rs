//! Client configuration.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

/// Framing Capabilities / Framing Type bit: synchronous framing.
pub const FRAMING_SYNC: u32 = 0x1;
/// Framing Capabilities / Framing Type bit: asynchronous framing.
pub const FRAMING_ASYNC: u32 = 0x2;
/// Bearer Capabilities / Bearer Type bit: digital access.
pub const BEARER_DIGITAL: u32 = 0x1;
/// Bearer Capabilities / Bearer Type bit: analog access.
pub const BEARER_ANALOG: u32 = 0x2;

/// Configuration of an L2TP [`Client`](super::Client).
///
/// Built with [`Config::new`] and the chainable setters; the defaults match
/// what xl2tpd and the Windows client send.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// Host Name AVP sent in SCCRQ. Required by the RFC; LNS servers often
    /// key the tunnel secret on it.
    pub hostname: String,
    /// Vendor Name AVP; empty to omit it. Default `"pktkit"`.
    pub vendor_name: String,
    /// Shared tunnel secret. When set, SCCRQ carries a Challenge the LNS
    /// must answer and an LNS challenge is answered; hidden AVPs from the
    /// LNS are revealed with it. `None` (the default) means no tunnel
    /// authentication, which is what most IPsec-protected setups use.
    pub secret: Option<Vec<u8>>,
    /// Hide the AVPs RFC 2661 allows hidden (§4.3) in the messages we send.
    /// Needs [`secret`](Self::secret). Default `false`.
    pub hide_avps: bool,
    /// Receive Window Size we advertise: how many control messages the LNS
    /// may have unacknowledged towards us. Default 4, the RFC's default.
    pub receive_window: u16,
    /// Send HELLO after this long without hearing from the LNS. Zero
    /// disables keepalives. Default 60 s (§6.5).
    pub hello_interval: Duration,
    /// First control-message retransmission timeout. Default 1 s.
    pub retransmit_initial: Duration,
    /// Cap on the doubling retransmission timeout. Default 8 s, the
    /// minimum cap §5.8 allows.
    pub retransmit_max: Duration,
    /// Retransmissions of an unacknowledged control message before the
    /// tunnel is declared dead. Default 5.
    pub max_retransmits: u32,
    /// Framing Capabilities AVP. Default sync | async.
    pub framing_caps: u32,
    /// Bearer Capabilities AVP. Default 0 (none: we only place incoming
    /// calls).
    pub bearer_caps: u32,
    /// Framing Type AVP in ICCN. Default sync, as PPP over L2TP is.
    pub framing_type: u32,
    /// Bearer Type AVP in ICRQ; 0 omits it. Default 0.
    pub bearer_type: u32,
    /// (Tx) Connect Speed AVP in ICCN, in bits per second. Default 100 Mb/s.
    pub connect_speed: u32,
    /// Called Number AVP in ICRQ, if any.
    pub called_number: Option<String>,
    /// Calling Number AVP in ICRQ, if any.
    pub calling_number: Option<String>,
    /// Ask for sequenced data messages (Sequencing Required in ICCN) and
    /// number ours. The LNS can turn sequencing on regardless, by sending
    /// Sequencing Required or a sequenced data message. Default `false`.
    pub data_sequencing: bool,
    /// Put the optional Length field in data messages. Default `false`.
    pub data_length: bool,
    /// Local address for [`Client::connect_udp`](super::Client::connect_udp).
    /// `None` binds the unspecified address of the server's family, port 0.
    pub local_addr: Option<SocketAddr>,
}

impl Config {
    /// A configuration announcing `hostname`, with every other field at its
    /// default.
    pub fn new(hostname: impl Into<String>) -> Self {
        Config {
            hostname: hostname.into(),
            vendor_name: "pktkit".to_string(),
            secret: None,
            hide_avps: false,
            receive_window: 4,
            hello_interval: Duration::from_secs(60),
            retransmit_initial: Duration::from_secs(1),
            retransmit_max: Duration::from_secs(8),
            max_retransmits: 5,
            framing_caps: FRAMING_SYNC | FRAMING_ASYNC,
            bearer_caps: 0,
            framing_type: FRAMING_SYNC,
            bearer_type: 0,
            connect_speed: 100_000_000,
            called_number: None,
            calling_number: None,
            data_sequencing: false,
            data_length: false,
            local_addr: None,
        }
    }

    /// Set the shared tunnel secret.
    #[must_use]
    pub fn secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    /// Set the Called Number AVP.
    #[must_use]
    pub fn called_number(mut self, number: impl Into<String>) -> Self {
        self.called_number = Some(number.into());
        self
    }

    /// Set the Calling Number AVP.
    #[must_use]
    pub fn calling_number(mut self, number: impl Into<String>) -> Self {
        self.calling_number = Some(number.into());
        self
    }

    /// The secret, if non-empty: an empty one cannot authenticate anything.
    pub(crate) fn secret_bytes(&self) -> Option<&[u8]> {
        self.secret.as_deref().filter(|s| !s.is_empty())
    }
}

setters! {
    Config {
        into hostname: String;
        into vendor_name: String;
        set hide_avps: bool;
        set receive_window: u16;
        set hello_interval: Duration;
        set retransmit_initial: Duration;
        set retransmit_max: Duration;
        set max_retransmits: u32;
        set framing_caps: u32;
        set bearer_caps: u32;
        set framing_type: u32;
        set bearer_type: u32;
        set connect_speed: u32;
        set data_sequencing: bool;
        set data_length: bool;
        some local_addr: SocketAddr;
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("hostname", &self.hostname)
            .field("vendor_name", &self.vendor_name)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("hide_avps", &self.hide_avps)
            .field("receive_window", &self.receive_window)
            .field("hello_interval", &self.hello_interval)
            .field("retransmit_initial", &self.retransmit_initial)
            .field("retransmit_max", &self.retransmit_max)
            .field("max_retransmits", &self.max_retransmits)
            .field("framing_caps", &self.framing_caps)
            .field("bearer_caps", &self.bearer_caps)
            .field("framing_type", &self.framing_type)
            .field("bearer_type", &self.bearer_type)
            .field("connect_speed", &self.connect_speed)
            .field("called_number", &self.called_number)
            .field("calling_number", &self.calling_number)
            .field("data_sequencing", &self.data_sequencing)
            .field("data_length", &self.data_length)
            .field("local_addr", &self.local_addr)
            .finish()
    }
}
