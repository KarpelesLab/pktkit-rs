//! ISAKMP message codec (RFC 2408 §3): the fixed header, the generic payload
//! chain, and the payload bodies IKEv1 with PSK needs.

use std::io;
use std::net::IpAddr;

use super::Identity;
use super::consts::*;
use super::crypto::invalid;

/// The fixed 28-byte ISAKMP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) cky_i: [u8; 8],
    pub(crate) cky_r: [u8; 8],
    pub(crate) next: u8,
    pub(crate) exchange: u8,
    pub(crate) flags: u8,
    pub(crate) mid: u32,
    pub(crate) len: u32,
}

impl Header {
    pub(crate) fn parse(data: &[u8]) -> io::Result<Header> {
        if data.len() < HEADER_LEN {
            return Err(invalid("short ISAKMP header"));
        }
        if data[17] >> 4 != 1 {
            return Err(invalid("not ISAKMP version 1"));
        }
        let len = u32::from_be_bytes(data[24..28].try_into().unwrap());
        if (len as usize) < HEADER_LEN || len as usize > data.len() {
            return Err(invalid("ISAKMP length field out of range"));
        }
        Ok(Header {
            cky_i: data[0..8].try_into().unwrap(),
            cky_r: data[8..16].try_into().unwrap(),
            next: data[16],
            exchange: data[18],
            flags: data[19],
            mid: u32::from_be_bytes(data[20..24].try_into().unwrap()),
            len,
        })
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.cky_i);
        out.extend_from_slice(&self.cky_r);
        out.push(self.next);
        out.push(ISAKMP_VERSION);
        out.push(self.exchange);
        out.push(self.flags);
        out.extend_from_slice(&self.mid.to_be_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
    }
}

/// One payload of a parsed chain. `start..end` locate it, generic header
/// included, in the buffer it came from: Quick Mode hashes cover raw
/// payload bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Payload<'a> {
    pub(crate) kind: u8,
    pub(crate) body: &'a [u8],
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// Walk a payload chain starting with type `first`. Bytes after the last
/// payload are encryption padding and are ignored.
pub(crate) fn parse_chain(first: u8, data: &[u8]) -> io::Result<Vec<Payload<'_>>> {
    let mut out = Vec::new();
    let mut kind = first;
    let mut off = 0;
    while kind != PL_NONE {
        if data.len() - off < 4 {
            return Err(invalid("truncated payload header"));
        }
        let next = data[off];
        let len = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if len < 4 || len > data.len() - off {
            return Err(invalid("payload length out of range"));
        }
        out.push(Payload {
            kind,
            body: &data[off + 4..off + len],
            start: off,
            end: off + len,
        });
        if out.len() > 64 {
            return Err(invalid("too many payloads"));
        }
        off += len;
        kind = next;
    }
    Ok(out)
}

/// Serialise `(type, body)` payloads as a chain; returns the first type (for
/// the header's next-payload field) and the bytes.
pub(crate) fn build_chain(payloads: &[(u8, &[u8])]) -> io::Result<(u8, Vec<u8>)> {
    let mut out = Vec::with_capacity(payloads.iter().map(|p| p.1.len() + 4).sum());
    for (i, (_, body)) in payloads.iter().enumerate() {
        let next = payloads.get(i + 1).map_or(PL_NONE, |p| p.0);
        let len = u16::try_from(body.len() + 4).map_err(|_| invalid("payload too large"))?;
        out.push(next);
        out.push(0);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
    }
    Ok((payloads.first().map_or(PL_NONE, |p| p.0), out))
}

/// Find the first payload of a kind.
pub(crate) fn find<'a>(chain: &[Payload<'a>], kind: u8) -> Option<Payload<'a>> {
    chain.iter().copied().find(|p| p.kind == kind)
}

/// A data attribute (RFC 2408 §3.3). Values of fixed attributes fit in 16
/// bits; life durations may be longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Attr {
    pub(crate) kind: u16,
    pub(crate) value: u64,
}

impl Attr {
    pub(crate) fn new(kind: u16, value: u64) -> Attr {
        Attr { kind, value }
    }
}

pub(crate) fn encode_attrs(attrs: &[Attr], out: &mut Vec<u8>) {
    for a in attrs {
        if a.value <= 0xFFFF {
            // TV form: the AF bit and a 16-bit value.
            out.extend_from_slice(&(0x8000 | a.kind).to_be_bytes());
            out.extend_from_slice(&(a.value as u16).to_be_bytes());
        } else {
            let v = a.value.to_be_bytes();
            let skip = if a.value <= 0xFFFF_FFFF { 4 } else { 0 };
            out.extend_from_slice(&a.kind.to_be_bytes());
            out.extend_from_slice(&((8 - skip) as u16).to_be_bytes());
            out.extend_from_slice(&v[skip..]);
        }
    }
}

pub(crate) fn parse_attrs(mut data: &[u8]) -> io::Result<Vec<Attr>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 4 {
            return Err(invalid("truncated attribute"));
        }
        let t = u16::from_be_bytes([data[0], data[1]]);
        let v = u16::from_be_bytes([data[2], data[3]]);
        if t & 0x8000 != 0 {
            out.push(Attr::new(t & 0x7FFF, u64::from(v)));
            data = &data[4..];
        } else {
            let len = v as usize;
            if data.len() - 4 < len {
                return Err(invalid("truncated attribute value"));
            }
            let val = &data[4..4 + len];
            // Longer values (none we use) would not fit; strip leading
            // zeros so a padded number still reads.
            let mut n: u64 = 0;
            for (i, b) in val.iter().enumerate() {
                if val.len() - i > 8 && *b != 0 {
                    return Err(invalid("attribute value too large"));
                }
                n = (n << 8) | u64::from(*b);
            }
            out.push(Attr::new(t, n));
            data = &data[4 + len..];
        }
    }
    Ok(out)
}

/// A transform payload's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Transform {
    pub(crate) num: u8,
    pub(crate) id: u8,
    pub(crate) attrs: Vec<Attr>,
}

impl Transform {
    pub(crate) fn attr(&self, kind: u16) -> Option<u64> {
        self.attrs.iter().find(|a| a.kind == kind).map(|a| a.value)
    }
}

/// A proposal payload's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proposal {
    pub(crate) num: u8,
    pub(crate) protocol: u8,
    pub(crate) spi: Vec<u8>,
    pub(crate) transforms: Vec<Transform>,
}

/// Body of an SA payload: IPsec DOI, identity-only situation, proposals.
pub(crate) fn encode_sa(proposals: &[Proposal]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&DOI_IPSEC.to_be_bytes());
    out.extend_from_slice(&SIT_IDENTITY_ONLY.to_be_bytes());
    for (pi, p) in proposals.iter().enumerate() {
        let mut body = vec![
            p.num,
            p.protocol,
            p.spi.len() as u8,
            u8::try_from(p.transforms.len()).map_err(|_| invalid("too many transforms"))?,
        ];
        body.extend_from_slice(&p.spi);
        for (ti, t) in p.transforms.iter().enumerate() {
            let mut tb = vec![t.num, t.id, 0, 0];
            encode_attrs(&t.attrs, &mut tb);
            let next = if ti + 1 < p.transforms.len() {
                PL_TRANSFORM
            } else {
                PL_NONE
            };
            push_generic(&mut body, next, &tb)?;
        }
        let next = if pi + 1 < proposals.len() {
            PL_PROPOSAL
        } else {
            PL_NONE
        };
        push_generic(&mut out, next, &body)?;
    }
    Ok(out)
}

fn push_generic(out: &mut Vec<u8>, next: u8, body: &[u8]) -> io::Result<()> {
    let len = u16::try_from(body.len() + 4).map_err(|_| invalid("payload too large"))?;
    out.push(next);
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

pub(crate) fn parse_sa(body: &[u8]) -> io::Result<Vec<Proposal>> {
    if body.len() < 8 {
        return Err(invalid("short SA payload"));
    }
    if u32::from_be_bytes(body[0..4].try_into().unwrap()) != DOI_IPSEC {
        return Err(invalid("SA payload is not for the IPsec DOI"));
    }
    let mut out = Vec::new();
    for p in parse_chain(PL_PROPOSAL, &body[8..])? {
        if p.kind != PL_PROPOSAL {
            return Err(invalid("SA payload holds a non-proposal"));
        }
        let b = p.body;
        if b.len() < 4 || b.len() < 4 + b[2] as usize {
            return Err(invalid("short proposal payload"));
        }
        let spi_len = b[2] as usize;
        let count = b[3] as usize;
        let mut transforms = Vec::new();
        if count > 0 {
            for t in parse_chain(PL_TRANSFORM, &b[4 + spi_len..])? {
                if t.kind != PL_TRANSFORM || t.body.len() < 4 {
                    return Err(invalid("bad transform payload"));
                }
                transforms.push(Transform {
                    num: t.body[0],
                    id: t.body[1],
                    attrs: parse_attrs(&t.body[4..])?,
                });
            }
        }
        out.push(Proposal {
            num: b[0],
            protocol: b[1],
            spi: b[4..4 + spi_len].to_vec(),
            transforms,
        });
    }
    Ok(out)
}

/// The type and data of an identity, as an ID payload carries them.
pub(crate) fn identity_parts(id: &Identity) -> (u8, Vec<u8>) {
    match id {
        Identity::Address(IpAddr::V4(a)) => (ID_IPV4_ADDR, a.octets().to_vec()),
        Identity::Address(IpAddr::V6(a)) => (ID_IPV6_ADDR, a.octets().to_vec()),
        Identity::Fqdn(s) => (ID_FQDN, s.as_bytes().to_vec()),
        Identity::UserFqdn(s) => (ID_USER_FQDN, s.as_bytes().to_vec()),
        Identity::KeyId(k) => (ID_KEY_ID, k.clone()),
    }
}

/// Body of an ID payload: type, protocol, port, data.
pub(crate) fn encode_id(kind: u8, protocol: u8, port: u16, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, protocol];
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Body of an address ID payload, for Quick Mode traffic selectors.
pub(crate) fn encode_addr_id(addr: IpAddr, protocol: u8, port: u16) -> Vec<u8> {
    let (kind, data) = identity_parts(&Identity::Address(addr));
    encode_id(kind, protocol, port, &data)
}

/// A parsed ID payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdPayload {
    pub(crate) kind: u8,
    pub(crate) protocol: u8,
    pub(crate) port: u16,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn parse_id(body: &[u8]) -> io::Result<IdPayload> {
    if body.len() < 4 {
        return Err(invalid("short ID payload"));
    }
    Ok(IdPayload {
        kind: body[0],
        protocol: body[1],
        port: u16::from_be_bytes([body[2], body[3]]),
        data: body[4..].to_vec(),
    })
}

/// Body of a NAT-OA payload (RFC 3947 §5.2): ID type, 3 reserved, address.
pub(crate) fn encode_nat_oa(addr: IpAddr) -> Vec<u8> {
    let (kind, data) = identity_parts(&Identity::Address(addr));
    let mut out = vec![kind, 0, 0, 0];
    out.extend_from_slice(&data);
    out
}

/// A parsed notification payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Notify {
    pub(crate) protocol: u8,
    pub(crate) kind: u16,
    pub(crate) spi: Vec<u8>,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn encode_notify(protocol: u8, kind: u16, spi: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + spi.len() + data.len());
    out.extend_from_slice(&DOI_IPSEC.to_be_bytes());
    out.push(protocol);
    out.push(spi.len() as u8);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(spi);
    out.extend_from_slice(data);
    out
}

pub(crate) fn parse_notify(body: &[u8]) -> io::Result<Notify> {
    if body.len() < 8 || body.len() < 8 + body[5] as usize {
        return Err(invalid("short notify payload"));
    }
    let spi_len = body[5] as usize;
    Ok(Notify {
        protocol: body[4],
        kind: u16::from_be_bytes([body[6], body[7]]),
        spi: body[8..8 + spi_len].to_vec(),
        data: body[8 + spi_len..].to_vec(),
    })
}

/// A parsed delete payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Delete {
    pub(crate) protocol: u8,
    pub(crate) spis: Vec<Vec<u8>>,
}

pub(crate) fn encode_delete(protocol: u8, spis: &[&[u8]]) -> Vec<u8> {
    let spi_len = spis.first().map_or(0, |s| s.len());
    let mut out = Vec::new();
    out.extend_from_slice(&DOI_IPSEC.to_be_bytes());
    out.push(protocol);
    out.push(spi_len as u8);
    out.extend_from_slice(&(spis.len() as u16).to_be_bytes());
    for s in spis {
        out.extend_from_slice(s);
    }
    out
}

pub(crate) fn parse_delete(body: &[u8]) -> io::Result<Delete> {
    if body.len() < 8 {
        return Err(invalid("short delete payload"));
    }
    let spi_len = body[5] as usize;
    let count = u16::from_be_bytes([body[6], body[7]]) as usize;
    let rest = &body[8..];
    if spi_len == 0 || rest.len() < spi_len * count {
        return Err(invalid("truncated delete payload"));
    }
    Ok(Delete {
        protocol: body[4],
        spis: rest
            .chunks_exact(spi_len)
            .take(count)
            .map(<[u8]>::to_vec)
            .collect(),
    })
}
