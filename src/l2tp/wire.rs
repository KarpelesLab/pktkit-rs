//! L2TPv2 header and AVP codec (RFC 2661 §3 and §4).

use purecrypto::hash::{Digest, Md5};

pub(crate) const T_BIT: u16 = 0x8000;
pub(crate) const L_BIT: u16 = 0x4000;
pub(crate) const S_BIT: u16 = 0x0800;
pub(crate) const O_BIT: u16 = 0x0200;
pub(crate) const P_BIT: u16 = 0x0100;
pub(crate) const VER_MASK: u16 = 0x000f;
pub(crate) const VERSION: u16 = 2;

/// Flags word of every control message: T, L and S set, version 2.
pub(crate) const CONTROL_FLAGS: u16 = T_BIT | L_BIT | S_BIT | VERSION;

const AVP_M: u16 = 0x8000;
const AVP_H: u16 = 0x4000;
const AVP_RESERVED: u16 = 0x3c00;
const AVP_LEN_MASK: u16 = 0x03ff;
pub(crate) const AVP_HEADER_LEN: usize = 6;

/// Control message types (RFC 2661 §3.2). Only the ones this client sends
/// or acts on are named.
pub(crate) mod msg {
    pub const SCCRQ: u16 = 1;
    pub const SCCRP: u16 = 2;
    pub const SCCCN: u16 = 3;
    pub const STOPCCN: u16 = 4;
    pub const HELLO: u16 = 6;
    pub const OCRQ: u16 = 7;
    pub const OCRP: u16 = 8;
    pub const OCCN: u16 = 9;
    pub const ICRQ: u16 = 10;
    pub const ICRP: u16 = 11;
    pub const ICCN: u16 = 12;
    pub const CDN: u16 = 14;
    pub const WEN: u16 = 15;
    pub const SLI: u16 = 16;

    /// Whether a message type belongs to a call rather than the tunnel,
    /// which decides whether an error in it tears down a session or the
    /// whole control connection (§4.1).
    pub fn is_session(t: u16) -> bool {
        matches!(t, OCRQ | OCRP | OCCN | ICRQ | ICRP | ICCN | CDN | WEN | SLI)
    }

    /// Whether a message type is one RFC 2661 defines at all.
    pub fn is_known(t: u16) -> bool {
        matches!(t, 1..=4 | 6..=12 | 14..=16)
    }
}

/// AVP attribute types (RFC 2661 §4.4).
pub(crate) mod avp {
    pub const MESSAGE_TYPE: u16 = 0;
    pub const RESULT_CODE: u16 = 1;
    pub const PROTOCOL_VERSION: u16 = 2;
    pub const FRAMING_CAPABILITIES: u16 = 3;
    pub const BEARER_CAPABILITIES: u16 = 4;
    pub const HOST_NAME: u16 = 7;
    pub const VENDOR_NAME: u16 = 8;
    pub const ASSIGNED_TUNNEL_ID: u16 = 9;
    pub const RECEIVE_WINDOW_SIZE: u16 = 10;
    pub const CHALLENGE: u16 = 11;
    pub const CHALLENGE_RESPONSE: u16 = 13;
    pub const ASSIGNED_SESSION_ID: u16 = 14;
    pub const CALL_SERIAL_NUMBER: u16 = 15;
    pub const BEARER_TYPE: u16 = 18;
    pub const FRAMING_TYPE: u16 = 19;
    pub const CALLED_NUMBER: u16 = 21;
    pub const CALLING_NUMBER: u16 = 22;
    pub const TX_CONNECT_SPEED: u16 = 24;
    pub const RANDOM_VECTOR: u16 = 36;
    pub const SEQUENCING_REQUIRED: u16 = 39;

    /// Highest attribute RFC 2661 defines; anything above it from vendor 0
    /// is unrecognised.
    pub const MAX_KNOWN: u16 = 39;
}

/// Result codes (RFC 2661 §4.4.2).
pub(crate) mod result {
    /// StopCCN: general request to clear the control connection.
    pub const STOPCCN_CLEAR: u16 = 1;
    /// StopCCN and CDN: general error, see the error code.
    pub const GENERAL_ERROR: u16 = 2;
    /// StopCCN: requester is not authorized.
    pub const STOPCCN_NOT_AUTHORIZED: u16 = 4;
    /// StopCCN: protocol version not supported.
    pub const STOPCCN_BAD_VERSION: u16 = 5;
    /// CDN: call disconnected for administrative reasons.
    pub const CDN_ADMIN: u16 = 3;

    /// Error code: a field is out of range or a reserved field was non-zero.
    pub const ERR_OUT_OF_RANGE: u16 = 3;
    /// Error code: unknown mandatory AVP received.
    pub const ERR_UNKNOWN_MANDATORY: u16 = 8;
}

/// The parsed fixed part of an L2TP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub control: bool,
    pub length: Option<u16>,
    pub tunnel_id: u16,
    pub session_id: u16,
    /// Ns and Nr, present when the S bit is set.
    pub seq: Option<(u16, u16)>,
}

/// Split a datagram into its header and payload, or `None` if it is not a
/// well-formed L2TPv2 message. The Length field, when present, trims
/// trailing bytes a lower layer may have padded on.
pub(crate) fn parse_header(buf: &[u8]) -> Option<(Header, &[u8])> {
    let u16_at = |off: usize| -> Option<u16> {
        buf.get(off..off + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let flags = u16_at(0)?;
    if flags & VER_MASK != VERSION {
        return None;
    }
    let control = flags & T_BIT != 0;
    let mut off = 2;
    let length = if flags & L_BIT != 0 {
        let l = u16_at(off)?;
        off += 2;
        Some(l)
    } else {
        None
    };
    let tunnel_id = u16_at(off)?;
    let session_id = u16_at(off + 2)?;
    off += 4;
    let seq = if flags & S_BIT != 0 {
        let s = (u16_at(off)?, u16_at(off + 2)?);
        off += 4;
        Some(s)
    } else {
        None
    };
    if control {
        // §3.1: control messages carry Length and sequence numbers, and
        // never an offset or the priority bit.
        if length.is_none() || seq.is_none() || flags & (O_BIT | P_BIT) != 0 {
            return None;
        }
    } else if flags & O_BIT != 0 {
        let size = u16_at(off)? as usize;
        off += 2 + size;
    }
    let end = match length {
        Some(l) => l as usize,
        None => buf.len(),
    };
    if end > buf.len() || off > end {
        return None;
    }
    Some((
        Header {
            control,
            length,
            tunnel_id,
            session_id,
            seq,
        },
        &buf[off..end],
    ))
}

/// Write a data message header for `payload` and append the payload.
pub(crate) fn build_data(
    tunnel_id: u16,
    session_id: u16,
    seq: Option<u16>,
    with_length: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut flags = VERSION;
    if with_length {
        flags |= L_BIT;
    }
    if seq.is_some() {
        flags |= S_BIT;
    }
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&flags.to_be_bytes());
    if with_length {
        out.extend_from_slice(&[0, 0]);
    }
    out.extend_from_slice(&tunnel_id.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    if let Some(ns) = seq {
        // Nr is reserved in data messages (§3.1).
        out.extend_from_slice(&ns.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
    }
    out.extend_from_slice(payload);
    if with_length {
        let len = out.len() as u16;
        out[2..4].copy_from_slice(&len.to_be_bytes());
    }
    out
}

/// Stamp Ns and Nr into an encoded control message.
#[inline]
pub(crate) fn set_ns_nr(msg: &mut [u8], ns: u16, nr: u16) {
    msg[8..10].copy_from_slice(&ns.to_be_bytes());
    msg[10..12].copy_from_slice(&nr.to_be_bytes());
}

/// Overwrite only Nr, for retransmissions, which carry the current Nr.
#[inline]
pub(crate) fn set_nr(msg: &mut [u8], nr: u16) {
    msg[10..12].copy_from_slice(&nr.to_be_bytes());
}

/// Read Ns of an encoded control message.
#[inline]
pub(crate) fn get_ns(msg: &[u8]) -> u16 {
    u16::from_be_bytes([msg[8], msg[9]])
}

/// A zero-length body acknowledgement (§5.8).
pub(crate) fn build_zlb(tunnel_id: u16, ns: u16, nr: u16) -> Vec<u8> {
    let mut b = ControlBuilder::new(tunnel_id, 0, None);
    let mut m = b.finish();
    set_ns_nr(&mut m, ns, nr);
    m
}

/// Builds one control message, hiding AVPs when given a secret.
pub(crate) struct ControlBuilder<'a> {
    buf: Vec<u8>,
    hide: Option<&'a [u8]>,
    rv: Option<[u8; 16]>,
}

impl<'a> ControlBuilder<'a> {
    /// Start a message to the peer's `tunnel_id` / `session_id`. With
    /// `hide`, [`avp_h`](Self::avp_h) hides its value under that secret.
    pub(crate) fn new(tunnel_id: u16, session_id: u16, hide: Option<&'a [u8]>) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&CONTROL_FLAGS.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&tunnel_id.to_be_bytes());
        buf.extend_from_slice(&session_id.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]);
        ControlBuilder {
            buf,
            hide,
            rv: None,
        }
    }

    fn raw(&mut self, flags: u16, attr: u16, value: &[u8]) {
        let len = (AVP_HEADER_LEN + value.len()) as u16;
        debug_assert!(len <= AVP_LEN_MASK);
        self.buf
            .extend_from_slice(&(flags | (len & AVP_LEN_MASK)).to_be_bytes());
        self.buf.extend_from_slice(&0u16.to_be_bytes());
        self.buf.extend_from_slice(&attr.to_be_bytes());
        self.buf.extend_from_slice(value);
    }

    /// Append a plain AVP.
    pub(crate) fn avp(&mut self, mandatory: bool, attr: u16, value: &[u8]) -> &mut Self {
        self.raw(if mandatory { AVP_M } else { 0 }, attr, value);
        self
    }

    pub(crate) fn avp_u16(&mut self, mandatory: bool, attr: u16, v: u16) -> &mut Self {
        self.avp(mandatory, attr, &v.to_be_bytes())
    }

    /// Append an AVP the RFC allows hidden, hiding it if this builder has
    /// a secret. The Random Vector it is hidden under goes in first, once.
    pub(crate) fn avp_h(&mut self, mandatory: bool, attr: u16, value: &[u8]) -> &mut Self {
        let Some(secret) = self.hide else {
            return self.avp(mandatory, attr, value);
        };
        let rv = match self.rv {
            Some(rv) => rv,
            None => {
                let mut rv = [0u8; 16];
                rv[..8].copy_from_slice(&crate::rand::unpredictable_u64().to_be_bytes());
                rv[8..].copy_from_slice(&crate::rand::unpredictable_u64().to_be_bytes());
                self.avp(true, avp::RANDOM_VECTOR, &rv);
                self.rv = Some(rv);
                rv
            }
        };
        let hidden = hide_value(attr, secret, &rv, value);
        let flags = AVP_H | if mandatory { AVP_M } else { 0 };
        self.raw(flags, attr, &hidden);
        self
    }

    pub(crate) fn avp_h_u16(&mut self, mandatory: bool, attr: u16, v: u16) -> &mut Self {
        self.avp_h(mandatory, attr, &v.to_be_bytes())
    }

    pub(crate) fn avp_h_u32(&mut self, mandatory: bool, attr: u16, v: u32) -> &mut Self {
        self.avp_h(mandatory, attr, &v.to_be_bytes())
    }

    /// Fill in Length and return the message, with Ns and Nr still zero.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.buf);
        let len = buf.len() as u16;
        buf[2..4].copy_from_slice(&len.to_be_bytes());
        buf
    }
}

/// The MD5 keystream block that hides the block after `prev`: the first
/// block's covers the attribute type and Random Vector, later ones the
/// previous ciphertext block (§4.3).
fn hide_block(first: Option<(u16, &[u8])>, secret: &[u8], prev: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    if let Some((attr, rv)) = first {
        h.update(&attr.to_be_bytes());
        h.update(secret);
        h.update(rv);
    } else {
        h.update(secret);
        h.update(prev);
    }
    h.finalize()
}

/// Hide `value` as attribute `attr` under `secret` and Random Vector `rv`.
pub(crate) fn hide_value(attr: u16, secret: &[u8], rv: &[u8], value: &[u8]) -> Vec<u8> {
    // The hidden sub-format prefixes the original length so a receiver can
    // strip padding; we add none, the length is not secret here.
    let mut out = Vec::with_capacity(2 + value.len());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let mut i = 0;
    while i < out.len() {
        let key = if i == 0 {
            hide_block(Some((attr, rv)), secret, &[])
        } else {
            hide_block(None, secret, &out[i - 16..i])
        };
        let end = (i + 16).min(out.len());
        for (b, k) in out[i..end].iter_mut().zip(key.iter()) {
            *b ^= k;
        }
        i += 16;
    }
    out
}

/// Recover the value of a hidden AVP, or `None` if the embedded length does
/// not fit (wrong secret or Random Vector, most likely).
pub(crate) fn unhide_value(attr: u16, secret: &[u8], rv: &[u8], hidden: &[u8]) -> Option<Vec<u8>> {
    let mut out = hidden.to_vec();
    let mut i = 0;
    while i < out.len() {
        // Keyed by the previous *ciphertext* block, so read it from the
        // input, not the partly decoded output.
        let key = if i == 0 {
            hide_block(Some((attr, rv)), secret, &[])
        } else {
            hide_block(None, secret, &hidden[i - 16..i])
        };
        let end = (i + 16).min(out.len());
        for (b, k) in out[i..end].iter_mut().zip(key.iter()) {
            *b ^= k;
        }
        i += 16;
    }
    if out.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([out[0], out[1]]) as usize;
    if 2 + len > out.len() {
        return None;
    }
    out.truncate(2 + len);
    out.drain(..2);
    Some(out)
}

/// Challenge Response per §4.4.3: CHAP's MD5 over the identifier (the low
/// byte of the type of the message carrying the response), the secret and
/// the challenge.
pub(crate) fn challenge_response(msg_type: u16, secret: &[u8], challenge: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(&[msg_type as u8]);
    h.update(secret);
    h.update(challenge);
    h.finalize()
}

/// A Result Code AVP (§4.4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResultCode {
    /// The result code proper; its meaning depends on the message type.
    pub result: u16,
    /// The error code, when `result` is "general error" or the sender
    /// added one anyway.
    pub error: Option<u16>,
    /// The optional human-readable message.
    pub message: String,
}

impl ResultCode {
    pub(crate) fn new(result: u16, error: Option<u16>, message: &str) -> Self {
        ResultCode {
            result,
            error,
            message: message.to_string(),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut v = self.result.to_be_bytes().to_vec();
        if self.error.is_some() || !self.message.is_empty() {
            v.extend_from_slice(&self.error.unwrap_or(0).to_be_bytes());
            v.extend_from_slice(self.message.as_bytes());
        }
        v
    }

    fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 2 || v.len() == 3 {
            return None;
        }
        Some(ResultCode {
            result: u16::from_be_bytes([v[0], v[1]]),
            error: (v.len() >= 4).then(|| u16::from_be_bytes([v[2], v[3]])),
            message: v
                .get(4..)
                .map(|m| String::from_utf8_lossy(m).into_owned())
                .unwrap_or_default(),
        })
    }
}

/// The AVPs of one received control message this client understands.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ControlMsg {
    /// `None` for a ZLB acknowledgement.
    pub msg_type: Option<u16>,
    /// The M bit of the Message Type AVP: an unknown type with it set
    /// clears the tunnel, without it the message is ignored.
    pub type_mandatory: bool,
    pub result: Option<ResultCode>,
    pub protocol_version: Option<(u8, u8)>,
    pub framing_caps: Option<u32>,
    pub host_name: Option<Vec<u8>>,
    pub assigned_tunnel_id: Option<u16>,
    pub assigned_session_id: Option<u16>,
    pub receive_window: Option<u16>,
    pub challenge: Option<Vec<u8>>,
    pub challenge_response: Option<Vec<u8>>,
    pub sequencing_required: bool,
    /// The first mandatory AVP we could not act on: unknown, vendor
    /// specific, reserved bits set, or hidden without a way to reveal it.
    pub unknown_mandatory: Option<u16>,
}

/// Why a control message was rejected outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

fn be16(v: &[u8]) -> Result<u16, Malformed> {
    <[u8; 2]>::try_from(v)
        .map(u16::from_be_bytes)
        .map_err(|_| Malformed)
}

fn be32(v: &[u8]) -> Result<u32, Malformed> {
    <[u8; 4]>::try_from(v)
        .map(u32::from_be_bytes)
        .map_err(|_| Malformed)
}

/// Decode the AVPs of a control message body. Hidden AVPs are revealed
/// with `secret` under the most recent Random Vector.
pub(crate) fn decode_control(body: &[u8], secret: Option<&[u8]>) -> Result<ControlMsg, Malformed> {
    let mut m = ControlMsg::default();
    let mut rv: Option<Vec<u8>> = None;
    let mut rest = body;
    let mut first = true;
    while !rest.is_empty() {
        if rest.len() < AVP_HEADER_LEN {
            return Err(Malformed);
        }
        let flags = u16::from_be_bytes([rest[0], rest[1]]);
        let len = (flags & AVP_LEN_MASK) as usize;
        if len < AVP_HEADER_LEN || len > rest.len() {
            return Err(Malformed);
        }
        let vendor = u16::from_be_bytes([rest[2], rest[3]]);
        let attr = u16::from_be_bytes([rest[4], rest[5]]);
        let raw = &rest[AVP_HEADER_LEN..len];
        rest = &rest[len..];
        let mandatory = flags & AVP_M != 0;
        let hidden = flags & AVP_H != 0;

        // §4.4.1: the Message Type AVP is always first and never hidden.
        if first {
            first = false;
            if vendor != 0 || attr != avp::MESSAGE_TYPE || hidden {
                return Err(Malformed);
            }
            m.msg_type = Some(be16(raw)?);
            m.type_mandatory = mandatory;
            continue;
        }

        // §4.1: reserved bits set, a vendor AVP or an unknown attribute is
        // "unrecognised": fatal with M set, skipped otherwise.
        let recognised =
            flags & AVP_RESERVED == 0 && vendor == 0 && attr <= avp::MAX_KNOWN && attr != 20;
        if !recognised {
            if mandatory && m.unknown_mandatory.is_none() {
                m.unknown_mandatory = Some(attr);
            }
            continue;
        }

        let revealed;
        let v: &[u8] = if hidden {
            match (secret, rv.as_deref()) {
                (Some(s), Some(r)) => match unhide_value(attr, s, r, raw) {
                    Some(v) => {
                        revealed = v;
                        &revealed
                    }
                    None => return Err(Malformed),
                },
                _ => {
                    if mandatory && m.unknown_mandatory.is_none() {
                        m.unknown_mandatory = Some(attr);
                    }
                    continue;
                }
            }
        } else {
            raw
        };

        match attr {
            avp::RANDOM_VECTOR => rv = Some(v.to_vec()),
            avp::RESULT_CODE => m.result = Some(ResultCode::decode(v).ok_or(Malformed)?),
            avp::PROTOCOL_VERSION => {
                if v.len() != 2 {
                    return Err(Malformed);
                }
                m.protocol_version = Some((v[0], v[1]));
            }
            avp::FRAMING_CAPABILITIES => m.framing_caps = Some(be32(v)?),
            avp::HOST_NAME => m.host_name = Some(v.to_vec()),
            avp::ASSIGNED_TUNNEL_ID => m.assigned_tunnel_id = Some(be16(v)?),
            avp::ASSIGNED_SESSION_ID => m.assigned_session_id = Some(be16(v)?),
            avp::RECEIVE_WINDOW_SIZE => m.receive_window = Some(be16(v)?),
            avp::CHALLENGE => m.challenge = Some(v.to_vec()),
            avp::CHALLENGE_RESPONSE => {
                if v.len() != 16 {
                    return Err(Malformed);
                }
                m.challenge_response = Some(v.to_vec());
            }
            avp::SEQUENCING_REQUIRED => m.sequencing_required = true,
            // Everything else defined by the RFC is recognised but carries
            // nothing this client acts on.
            _ => {}
        }
    }
    Ok(m)
}

/// `a` precedes `b` in 16-bit sequence space.
#[inline]
pub(crate) fn seq_lt(a: u16, b: u16) -> bool {
    (a.wrapping_sub(b) as i16) < 0
}
