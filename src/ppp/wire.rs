//! PPP frame and control-packet codecs.
//!
//! Frames here are what a packet transport such as L2TP carries: optional
//! Address/Control, Protocol, Information. There are no flags, FCS or
//! byte stuffing (RFC 2661 §2 leaves those to HDLC links).

/// Link Control Protocol.
pub const LCP: u16 = 0xc021;
/// Password Authentication Protocol.
pub const PAP: u16 = 0xc023;
/// Challenge Handshake Authentication Protocol (MD5 and MS-CHAPv2).
pub const CHAP: u16 = 0xc223;
/// IP Control Protocol.
pub const IPCP: u16 = 0x8021;
/// IPv4 datagrams.
pub const IPV4: u16 = 0x0021;

/// Split a received frame into protocol and information field.
///
/// Address/Control and the compressed Protocol field are accepted whether
/// or not they were negotiated, as RFC 1661 §6.5-6.6 recommends. A
/// Protocol field must be odd in its last octet and even in its first
/// (RFC 1661 §2): anything else is not PPP and is dropped.
pub fn decode(frame: &[u8]) -> Option<(u16, &[u8])> {
    let f = frame.strip_prefix(&[0xff, 0x03]).unwrap_or(frame);
    let first = *f.first()?;
    if first & 1 == 1 {
        return Some((first as u16, &f[1..]));
    }
    let second = *f.get(1)?;
    if second & 1 == 0 {
        return None;
    }
    Some((u16::from_be_bytes([first, second]), &f[2..]))
}

/// Encode a frame. `acfc` and `pfc` say whether the peer agreed to receive
/// the compressed forms; the caller has already excluded LCP, which is never
/// compressed (RFC 1661 §6.5-6.6).
pub fn encode(proto: u16, info: &[u8], acfc: bool, pfc: bool) -> Vec<u8> {
    let mut f = Vec::with_capacity(info.len() + 4);
    if !acfc {
        f.extend_from_slice(&[0xff, 0x03]);
    }
    if pfc && proto < 0x100 {
        f.push(proto as u8);
    } else {
        f.extend_from_slice(&proto.to_be_bytes());
    }
    f.extend_from_slice(info);
    f
}

/// A control packet (RFC 1661 §5): Code, Identifier, Length, Data. LCP, IPCP,
/// PAP and CHAP all share this header.
pub fn ctl(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let len = (data.len() + 4).min(u16::MAX as usize) as u16;
    let mut p = Vec::with_capacity(len as usize);
    p.push(code);
    p.push(id);
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&data[..len as usize - 4]);
    p
}

/// Parse a control packet. Octets beyond Length are padding and ignored;
/// a Length beyond the packet means it is truncated and is dropped
/// (RFC 1661 §5).
pub fn parse_ctl(info: &[u8]) -> Option<(u8, u8, &[u8])> {
    if info.len() < 4 {
        return None;
    }
    let len = u16::from_be_bytes([info[2], info[3]]) as usize;
    if len < 4 || len > info.len() {
        return None;
    }
    Some((info[0], info[1], &info[4..len]))
}

/// One configuration option: type, value, and the whole raw option (for
/// echoing back in a Nak or Reject).
#[derive(Debug, Clone, Copy)]
pub struct Opt<'a> {
    pub ty: u8,
    pub val: &'a [u8],
    pub raw: &'a [u8],
}

/// Split an option list (RFC 1661 §6). `None` if any option's Length is
/// below 2 or runs past the end: the packet is malformed and is dropped
/// rather than guessed at.
pub fn options(mut data: &[u8]) -> Option<Vec<Opt<'_>>> {
    let mut v = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 {
            return None;
        }
        let len = data[1] as usize;
        if len < 2 || len > data.len() {
            return None;
        }
        let (raw, rest) = data.split_at(len);
        v.push(Opt {
            ty: raw[0],
            val: &raw[2..],
            raw,
        });
        data = rest;
    }
    Some(v)
}

/// Append one option.
pub fn put_opt(out: &mut Vec<u8>, ty: u8, val: &[u8]) {
    out.push(ty);
    out.push((val.len() + 2) as u8);
    out.extend_from_slice(val);
}
