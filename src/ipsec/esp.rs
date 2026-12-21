//! ESP (RFC 4303) with CBC ciphers and truncated HMACs, as carried in UDP
//! (RFC 3948): the packet is the UDP payload, starting at the SPI.

use std::io;

use super::consts::IPPROTO_UDP;
use super::crypto::{CipherKey, IntegKey, invalid};
use super::{Cipher, Integrity};

const SEQ_LEN: usize = 8;

/// An anti-replay window (RFC 4303 §3.4.3) over the last 128 sequence
/// numbers. Without extended sequence numbers, which IKEv1 does not
/// negotiate, the counter is 32 bits.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReplayWindow {
    /// Highest sequence number accepted so far (0 before the first).
    top: u32,
    /// Bit `i` set: `top - i` was received.
    bits: u128,
}

impl ReplayWindow {
    const SIZE: u32 = 128;

    /// Whether `seq` would be accepted. Checked before the (costly)
    /// decryption, committed with [`accept`](Self::accept) only once the ICV
    /// verifies, so forged packets cannot move the window.
    pub(crate) fn check(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.top {
            return true;
        }
        let off = self.top - seq;
        off < Self::SIZE && self.bits & (1u128 << off) == 0
    }

    pub(crate) fn accept(&mut self, seq: u32) {
        if seq > self.top {
            let shift = seq - self.top;
            self.bits = if shift >= Self::SIZE {
                0
            } else {
                self.bits << shift
            };
            self.bits |= 1;
            self.top = seq;
        } else {
            self.bits |= 1u128 << (self.top - seq);
        }
    }
}

/// Keys and algorithms for one direction of an ESP SA.
#[derive(Clone)]
pub(crate) struct EspKeys {
    cipher: CipherKey,
    integ: IntegKey,
}

impl EspKeys {
    /// Split KEYMAT into the cipher key (first) and the integrity key, the
    /// order RFC 2409 §5.5 leaves to the DOI and every implementation uses.
    pub(crate) fn from_keymat(cipher: Cipher, integ: Integrity, keymat: &[u8]) -> io::Result<Self> {
        let ek = cipher.key_len();
        if keymat.len() < ek + integ.key_len() {
            return Err(invalid("short KEYMAT"));
        }
        Ok(EspKeys {
            cipher: CipherKey::new(cipher, &keymat[..ek])?,
            integ: IntegKey::new(integ, &keymat[ek..ek + integ.key_len()]),
        })
    }

    pub(crate) fn keymat_len(cipher: Cipher, integ: Integrity) -> usize {
        cipher.key_len() + integ.key_len()
    }
}

/// The sending half of an ESP SA.
#[derive(Clone)]
pub(crate) struct EspOut {
    pub(crate) spi: u32,
    /// Last sequence number used.
    seq: u32,
    keys: EspKeys,
    pub(crate) bytes: u64,
}

impl EspOut {
    pub(crate) fn new(spi: u32, keys: EspKeys) -> Self {
        EspOut {
            spi,
            seq: 0,
            keys,
            bytes: 0,
        }
    }

    /// Encapsulate `payload` with next header `next`. `iv` must be fresh and
    /// unpredictable for every packet: CBC needs it (RFC 3602 §3).
    pub(crate) fn seal(&mut self, next: u8, payload: &[u8], iv: &[u8]) -> io::Result<Vec<u8>> {
        let bs = self.keys.cipher.block_len();
        if iv.len() != bs {
            return Err(invalid("ESP IV length"));
        }
        // Without ESN the counter must not wrap (RFC 4303 §3.3.3); the SA is
        // rekeyed long before, so reaching it is an error, not a wrap.
        let seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("ESP sequence number exhausted"))?;
        // Payload, then 1..=255 pad bytes 1, 2, 3, ..., the pad length and the
        // next header, ending on a cipher block boundary.
        let pad = (bs - (payload.len() + 2) % bs) % bs;
        let ct_len = payload.len() + pad + 2;
        let icv_len = self.keys.integ.icv_len();
        let mut out = Vec::with_capacity(SEQ_LEN + bs + ct_len + icv_len);
        out.extend_from_slice(&self.spi.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(iv);
        out.extend_from_slice(payload);
        out.extend(1..=pad as u8);
        out.push(pad as u8);
        out.push(next);
        let body = SEQ_LEN + bs;
        self.keys.cipher.encrypt(iv, &mut out[body..])?;
        let mac_end = out.len();
        out.resize(mac_end + icv_len, 0);
        let (signed, icv) = out.split_at_mut(mac_end);
        self.keys.integ.compute(signed, icv);
        self.seq = seq;
        self.bytes += payload.len() as u64;
        Ok(out)
    }
}

/// The receiving half of an ESP SA.
#[derive(Clone)]
pub(crate) struct EspIn {
    pub(crate) spi: u32,
    replay: ReplayWindow,
    keys: EspKeys,
    pub(crate) bytes: u64,
}

impl EspIn {
    pub(crate) fn new(spi: u32, keys: EspKeys) -> Self {
        EspIn {
            spi,
            replay: ReplayWindow::default(),
            keys,
            bytes: 0,
        }
    }

    /// Authenticate, replay-check and decrypt `packet` (starting at the
    /// SPI). Returns the next header and the inner payload.
    pub(crate) fn open(&mut self, packet: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let bs = self.keys.cipher.block_len();
        let icv_len = self.keys.integ.icv_len();
        if packet.len() < SEQ_LEN + bs + bs + icv_len {
            return Err(invalid("short ESP packet"));
        }
        let spi = u32::from_be_bytes(packet[0..4].try_into().unwrap());
        if spi != self.spi {
            return Err(invalid("ESP SPI mismatch"));
        }
        let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        if !self.replay.check(seq) {
            return Err(invalid("ESP replay"));
        }
        let (signed, icv) = packet.split_at(packet.len() - icv_len);
        if !self.keys.integ.verify(signed, icv) {
            return Err(invalid("ESP integrity check failed"));
        }
        let iv = &signed[SEQ_LEN..SEQ_LEN + bs];
        let mut pt = signed[SEQ_LEN + bs..].to_vec();
        if !pt.len().is_multiple_of(bs) {
            return Err(invalid("ESP ciphertext is not block aligned"));
        }
        self.keys.cipher.decrypt(iv, &mut pt)?;
        self.replay.accept(seq);
        let next = pt[pt.len() - 1];
        let pad = pt[pt.len() - 2] as usize;
        if pad + 2 > pt.len() {
            return Err(invalid("ESP pad length out of range"));
        }
        pt.truncate(pt.len() - 2 - pad);
        self.bytes += pt.len() as u64;
        Ok((next, pt))
    }
}

/// A UDP header plus `payload`, to go inside transport-mode ESP.
///
/// Over IPv4 the checksum is left 0, "no checksum": the outer addresses a NAT
/// rewrites are part of the pseudo-header, so a NATed receiver could not
/// verify a real one without NAT-OA fix-ups anyway, RFC 3948 §3.1.2 lets the
/// sender zero it, and the ESP ICV already covers the bytes. Over IPv6, where
/// 0 is not allowed, it is computed over the addresses the selectors name.
pub(crate) fn udp_datagram(
    src: std::net::IpAddr,
    dst: std::net::IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len() + 8).map_err(|_| invalid("UDP payload too large"))?;
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    if let (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) = (src, dst) {
        let mut c = crate::transport_checksum(crate::Protocol::UDP, src, dst, &out);
        if c == 0 {
            c = 0xFFFF;
        }
        out[6..8].copy_from_slice(&c.to_be_bytes());
    }
    Ok(out)
}

/// Split a decrypted ESP payload with next header UDP into ports and data.
/// The checksum is not verified, as RFC 3948 §3.1.2 allows for transport
/// mode: the outer NAT has made it unverifiable, and the ICV has already
/// authenticated every byte.
pub(crate) fn parse_udp(next: u8, inner: &[u8]) -> Option<(u16, u16, &[u8])> {
    if next != IPPROTO_UDP || inner.len() < 8 {
        return None;
    }
    let len = u16::from_be_bytes([inner[4], inner[5]]) as usize;
    if len < 8 || len > inner.len() {
        return None;
    }
    let src = u16::from_be_bytes([inner[0], inner[1]]);
    let dst = u16::from_be_bytes([inner[2], inner[3]]);
    Some((src, dst, &inner[8..len]))
}
