//! SOCKS4, SOCKS4a and SOCKS5 wire formats.
//!
//! Pure byte-slice codecs with no I/O, so they build everywhere, `wasm32`
//! included. A parser for a message read off a stream returns
//! `Ok(Some((message, consumed)))` once `buf` holds all of it, `Ok(None)`
//! while more bytes are needed, and an error for bytes no amount of extra
//! input would make valid. Leaving the stream framing to the caller lets it
//! keep whatever a pipelining client sent after the message.

use crate::Result;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

/// Protocol version byte of SOCKS4 and SOCKS4a requests.
pub const SOCKS4_VERSION: u8 = 0x04;
/// Protocol version byte of SOCKS5 messages.
pub const SOCKS5_VERSION: u8 = 0x05;
/// Version byte of the RFC 1929 username/password sub-negotiation.
pub const USER_PASS_VERSION: u8 = 0x01;

/// SOCKS5 address types (RFC 1928 §5).
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// SOCKS4 caps its user ID and SOCKS4a hostname at no fixed length; this is
/// where a server stops waiting for the NUL, so a client cannot make it
/// buffer without bound.
const SOCKS4_MAX_FIELD: usize = 255;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// A request command (RFC 1928 §4; SOCKS4 uses the same first two).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Command(pub u8);

impl Command {
    /// Open a TCP connection to the target.
    pub const CONNECT: Command = Command(0x01);
    /// Accept one inbound TCP connection on the client's behalf.
    pub const BIND: Command = Command(0x02);
    /// Relay UDP datagrams (SOCKS5 only).
    pub const UDP_ASSOCIATE: Command = Command(0x03);
}

/// A SOCKS5 authentication method (RFC 1928 §3).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Method(pub u8);

impl Method {
    /// No authentication required.
    pub const NO_AUTH: Method = Method(0x00);
    /// GSSAPI (RFC 1961).
    pub const GSSAPI: Method = Method(0x01);
    /// Username/password (RFC 1929).
    pub const USER_PASS: Method = Method(0x02);
    /// The server's answer when none of the offered methods is acceptable.
    pub const NO_ACCEPTABLE: Method = Method(0xFF);
}

/// A SOCKS5 reply code (RFC 1928 §6).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reply(pub u8);

impl Reply {
    /// Succeeded.
    pub const SUCCEEDED: Reply = Reply(0x00);
    /// General SOCKS server failure.
    pub const GENERAL_FAILURE: Reply = Reply(0x01);
    /// Connection not allowed by ruleset.
    pub const NOT_ALLOWED: Reply = Reply(0x02);
    /// Network unreachable.
    pub const NETWORK_UNREACHABLE: Reply = Reply(0x03);
    /// Host unreachable.
    pub const HOST_UNREACHABLE: Reply = Reply(0x04);
    /// Connection refused.
    pub const CONNECTION_REFUSED: Reply = Reply(0x05);
    /// TTL expired.
    pub const TTL_EXPIRED: Reply = Reply(0x06);
    /// Command not supported.
    pub const COMMAND_NOT_SUPPORTED: Reply = Reply(0x07);
    /// Address type not supported.
    pub const ADDRESS_TYPE_NOT_SUPPORTED: Reply = Reply(0x08);

    /// The reply that best describes a failed connect or resolve.
    ///
    /// A timeout reports the host unreachable rather than TTL expired:
    /// that is what clients (curl, browsers) expect and show sensibly, and
    /// a connect timing out says nothing about hop limits.
    pub fn from_io_error(err: &io::Error) -> Reply {
        use io::ErrorKind as K;
        match err.kind() {
            K::ConnectionRefused => Reply::CONNECTION_REFUSED,
            K::NetworkUnreachable | K::NetworkDown => Reply::NETWORK_UNREACHABLE,
            K::HostUnreachable | K::TimedOut | K::WouldBlock | K::AddrNotAvailable => {
                Reply::HOST_UNREACHABLE
            }
            // Name resolution failures surface as NotFound (or, from
            // getaddrinfo, as an uncategorised error with no better kind).
            K::NotFound => Reply::HOST_UNREACHABLE,
            K::PermissionDenied => Reply::NOT_ALLOWED,
            K::Unsupported => Reply::ADDRESS_TYPE_NOT_SUPPORTED,
            _ => Reply::GENERAL_FAILURE,
        }
    }
}

/// The SOCKS4 reply code for a granted request.
pub const SOCKS4_GRANTED: u8 = 0x5A;
/// The SOCKS4 reply code for a rejected or failed request.
pub const SOCKS4_REJECTED: u8 = 0x5B;

/// A destination: an IP endpoint, or a hostname left for the proxy to
/// resolve (SOCKS4a, and SOCKS5 ATYP DOMAINNAME).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    /// An IPv4 or IPv6 address and port.
    Ip(SocketAddr),
    /// A hostname of 1 to 255 bytes, and port.
    Domain(String, u16),
}

impl TargetAddr {
    /// The port.
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(a) => a.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }

    /// Parse a SOCKS5 address: ATYP, DST.ADDR and DST.PORT. An unknown
    /// ATYP fails with [`Unsupported`](io::ErrorKind::Unsupported), which a
    /// server answers with [`Reply::ADDRESS_TYPE_NOT_SUPPORTED`].
    pub fn parse(buf: &[u8]) -> Result<Option<(TargetAddr, usize)>> {
        let Some(&atyp) = buf.first() else {
            return Ok(None);
        };
        let (len, addr_at) = match atyp {
            ATYP_IPV4 => (4, 1),
            ATYP_IPV6 => (16, 1),
            ATYP_DOMAIN => match buf.get(1) {
                None => return Ok(None),
                Some(0) => return Err(invalid("empty domain name")),
                Some(&n) => (n as usize, 2),
            },
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unknown address type",
                ));
            }
        };
        let end = addr_at + len + 2;
        if buf.len() < end {
            return Ok(None);
        }
        let raw = &buf[addr_at..addr_at + len];
        let port = u16::from_be_bytes([buf[end - 2], buf[end - 1]]);
        let target = match atyp {
            ATYP_IPV4 => {
                let o: [u8; 4] = raw.try_into().unwrap();
                TargetAddr::Ip(SocketAddr::new(Ipv4Addr::from(o).into(), port))
            }
            ATYP_IPV6 => {
                let o: [u8; 16] = raw.try_into().unwrap();
                TargetAddr::Ip(SocketAddr::new(Ipv6Addr::from(o).into(), port))
            }
            _ => TargetAddr::Domain(domain(raw)?, port),
        };
        Ok(Some((target, end)))
    }

    /// Append the SOCKS5 encoding (ATYP, address, port) to `out`. A domain
    /// longer than 255 bytes fails with `InvalidInput`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            TargetAddr::Ip(SocketAddr::V4(a)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&a.ip().octets());
            }
            TargetAddr::Ip(SocketAddr::V6(a)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&a.ip().octets());
            }
            TargetAddr::Domain(d, _) => {
                let len = u8::try_from(d.len())
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "domain must be 1-255 bytes")
                    })?;
                out.push(ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(d.as_bytes());
            }
        }
        out.extend_from_slice(&self.port().to_be_bytes());
        Ok(())
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(a: SocketAddr) -> Self {
        TargetAddr::Ip(a)
    }
}

impl core::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TargetAddr::Ip(a) => a.fmt(f),
            TargetAddr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// Hostnames are ASCII on the wire (IDNs travel as punycode); anything
/// else, or a NUL that would truncate it in a C resolver, is refused rather
/// than passed on.
fn domain(raw: &[u8]) -> Result<String> {
    if raw.is_empty() || raw.iter().any(|&b| b == 0 || !b.is_ascii()) {
        return Err(invalid("domain name is not ASCII"));
    }
    Ok(String::from_utf8(raw.to_vec()).unwrap())
}

/// A SOCKS4 or SOCKS4a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks4Request {
    /// [`Command::CONNECT`] or [`Command::BIND`].
    pub command: Command,
    /// The destination: a [`TargetAddr::Domain`] for SOCKS4a.
    pub target: TargetAddr,
    /// The user ID, without its terminating NUL.
    pub user_id: Vec<u8>,
}

impl Socks4Request {
    /// Parse a request, starting at its version byte.
    ///
    /// A destination of `0.0.0.x` with `x` non-zero is the SOCKS4a marker:
    /// a NUL-terminated hostname follows the user ID.
    pub fn parse(buf: &[u8]) -> Result<Option<(Socks4Request, usize)>> {
        if buf.len() < 8 {
            if buf.first().is_some_and(|&v| v != SOCKS4_VERSION) {
                return Err(invalid("not a SOCKS4 request"));
            }
            return Ok(None);
        }
        if buf[0] != SOCKS4_VERSION {
            return Err(invalid("not a SOCKS4 request"));
        }
        let command = Command(buf[1]);
        let port = u16::from_be_bytes([buf[2], buf[3]]);
        let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
        let Some((user_id, mut at)) = nul_terminated(buf, 8)? else {
            return Ok(None);
        };
        let o = ip.octets();
        let target = if o[..3] == [0, 0, 0] && o[3] != 0 {
            let Some((host, end)) = nul_terminated(buf, at)? else {
                return Ok(None);
            };
            at = end;
            TargetAddr::Domain(domain(host)?, port)
        } else {
            TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        };
        let request = Socks4Request {
            command,
            target,
            user_id: user_id.to_vec(),
        };
        Ok(Some((request, at)))
    }

    /// Append the wire encoding to `out`. An IPv6 target cannot be carried
    /// and fails with `InvalidInput`; a domain uses the SOCKS4a form.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.push(SOCKS4_VERSION);
        out.push(self.command.0);
        out.extend_from_slice(&self.target.port().to_be_bytes());
        match &self.target {
            TargetAddr::Ip(SocketAddr::V4(a)) => out.extend_from_slice(&a.ip().octets()),
            TargetAddr::Ip(SocketAddr::V6(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS4 cannot carry IPv6",
                ));
            }
            TargetAddr::Domain(..) => out.extend_from_slice(&[0, 0, 0, 1]),
        }
        out.extend_from_slice(&self.user_id);
        out.push(0);
        if let TargetAddr::Domain(d, _) = &self.target {
            out.extend_from_slice(d.as_bytes());
            out.push(0);
        }
        Ok(())
    }
}

/// The bytes of `buf[from..]` up to the next NUL, and the offset just
/// past it.
fn nul_terminated(buf: &[u8], from: usize) -> Result<Option<(&[u8], usize)>> {
    let rest = &buf[from..];
    match rest.iter().position(|&b| b == 0) {
        Some(n) if n <= SOCKS4_MAX_FIELD => Ok(Some((&rest[..n], from + n + 1))),
        Some(_) => Err(invalid("SOCKS4 field too long")),
        None if rest.len() > SOCKS4_MAX_FIELD => Err(invalid("SOCKS4 field too long")),
        None => Ok(None),
    }
}

/// Encode a SOCKS4 reply. `bound` fills DSTPORT and DSTIP, which clients
/// ignore for CONNECT; zeros are customary.
pub fn encode_socks4_reply(granted: bool, bound: SocketAddrV4) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[1] = if granted {
        SOCKS4_GRANTED
    } else {
        SOCKS4_REJECTED
    };
    out[2..4].copy_from_slice(&bound.port().to_be_bytes());
    out[4..8].copy_from_slice(&bound.ip().octets());
    out
}

/// Parse a SOCKS5 method-selection message (version, count, methods).
pub fn parse_greeting(buf: &[u8]) -> Result<Option<(Vec<Method>, usize)>> {
    match buf {
        [] => Ok(None),
        [v, ..] if *v != SOCKS5_VERSION => Err(invalid("not a SOCKS5 greeting")),
        [_] => Ok(None),
        [_, 0, ..] => Err(invalid("greeting offers no methods")),
        [_, n, rest @ ..] => {
            let n = *n as usize;
            if rest.len() < n {
                return Ok(None);
            }
            Ok(Some((
                rest[..n].iter().map(|&m| Method(m)).collect(),
                2 + n,
            )))
        }
    }
}

/// Encode a SOCKS5 greeting offering `methods` (at most 255).
pub fn encode_greeting(methods: &[Method]) -> Vec<u8> {
    let methods = &methods[..methods.len().min(255)];
    let mut out = vec![SOCKS5_VERSION, methods.len() as u8];
    out.extend(methods.iter().map(|m| m.0));
    out
}

/// RFC 1929 username/password credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct UserPass {
    /// The username, 1 to 255 bytes.
    pub username: Vec<u8>,
    /// The password, 1 to 255 bytes.
    pub password: Vec<u8>,
}

impl core::fmt::Debug for UserPass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserPass")
            .field("username", &String::from_utf8_lossy(&self.username))
            .field("password", &"<redacted>")
            .finish()
    }
}

impl UserPass {
    /// Parse a username/password request (RFC 1929 §2).
    ///
    /// RFC 1929 gives both fields a length of 1 to 255, but some clients
    /// send an empty password; it is accepted here and left for the
    /// credential check to judge.
    pub fn parse(buf: &[u8]) -> Result<Option<(UserPass, usize)>> {
        let Some(&ver) = buf.first() else {
            return Ok(None);
        };
        if ver != USER_PASS_VERSION {
            return Err(invalid("bad username/password version"));
        }
        let Some(&ulen) = buf.get(1) else {
            return Ok(None);
        };
        let ulen = ulen as usize;
        let Some(&plen) = buf.get(2 + ulen) else {
            return Ok(None);
        };
        let end = 3 + ulen + plen as usize;
        if buf.len() < end {
            return Ok(None);
        }
        let creds = UserPass {
            username: buf[2..2 + ulen].to_vec(),
            password: buf[3 + ulen..end].to_vec(),
        };
        Ok(Some((creds, end)))
    }

    /// Append the request encoding to `out`. Fields longer than 255 bytes
    /// fail with `InvalidInput`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let too_long = || io::Error::new(io::ErrorKind::InvalidInput, "credential longer than 255");
        let ulen = u8::try_from(self.username.len()).map_err(|_| too_long())?;
        let plen = u8::try_from(self.password.len()).map_err(|_| too_long())?;
        out.push(USER_PASS_VERSION);
        out.push(ulen);
        out.extend_from_slice(&self.username);
        out.push(plen);
        out.extend_from_slice(&self.password);
        Ok(())
    }
}

/// The username/password status reply: 0 is success, anything else
/// failure (RFC 1929 §2).
pub fn encode_user_pass_reply(ok: bool) -> [u8; 2] {
    [USER_PASS_VERSION, if ok { 0x00 } else { 0x01 }]
}

/// A SOCKS5 request (RFC 1928 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Request {
    /// What the client asks for.
    pub command: Command,
    /// DST.ADDR and DST.PORT.
    pub target: TargetAddr,
}

impl Socks5Request {
    /// Parse a request. The command is not checked, so that a server can
    /// answer an unknown one with [`Reply::COMMAND_NOT_SUPPORTED`].
    pub fn parse(buf: &[u8]) -> Result<Option<(Socks5Request, usize)>> {
        match buf {
            [v, ..] if *v != SOCKS5_VERSION => Err(invalid("not a SOCKS5 request")),
            [_, _, rsv, ..] if *rsv != 0 => Err(invalid("reserved byte not zero")),
            [_, cmd, _, rest @ ..] => Ok(TargetAddr::parse(rest)?.map(|(target, n)| {
                let request = Socks5Request {
                    command: Command(*cmd),
                    target,
                };
                (request, 3 + n)
            })),
            _ => Ok(None),
        }
    }

    /// Append the wire encoding to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&[SOCKS5_VERSION, self.command.0, 0]);
        self.target.encode(out)
    }
}

/// Encode a SOCKS5 reply with BND.ADDR and BND.PORT set to `bound`.
pub fn encode_socks5_reply(reply: Reply, bound: SocketAddr) -> Vec<u8> {
    let mut out = vec![SOCKS5_VERSION, reply.0, 0];
    // An IP target always encodes.
    TargetAddr::Ip(bound).encode(&mut out).unwrap();
    out
}

/// The header in front of every datagram relayed under UDP ASSOCIATE
/// (RFC 1928 §7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    /// Fragment number; 0 for a whole datagram.
    pub frag: u8,
    /// Where the datagram goes (client to relay) or came from (relay to
    /// client).
    pub target: TargetAddr,
}

impl UdpHeader {
    /// Parse the header at the start of a datagram, returning it and the
    /// offset of the payload. A datagram is whole or nothing, so a short
    /// one is an error, not a request for more.
    pub fn parse(dgram: &[u8]) -> Result<(UdpHeader, usize)> {
        if dgram.len() < 4 {
            return Err(invalid("short UDP request header"));
        }
        if dgram[..2] != [0, 0] {
            return Err(invalid("reserved bytes not zero"));
        }
        let (target, n) =
            TargetAddr::parse(&dgram[3..])?.ok_or_else(|| invalid("short UDP request header"))?;
        Ok((
            UdpHeader {
                frag: dgram[2],
                target,
            },
            3 + n,
        ))
    }

    /// Append the header to `out`; the payload follows it.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&[0, 0, self.frag]);
        self.target.encode(out)
    }
}
