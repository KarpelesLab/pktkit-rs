//! IKEv1 key derivation (RFC 2409 §5, §5.5 and Appendix B) and the NAT-D
//! hash (RFC 3947 §3.2). Pure functions of their inputs, so the known-answer
//! tests can pin each step.

use std::net::{IpAddr, SocketAddr};

use super::HashAlg;
use super::crypto::wipe;

/// The phase 1 keying material.
pub(crate) struct Phase1Keys {
    pub(crate) skeyid: Vec<u8>,
    pub(crate) skeyid_d: Vec<u8>,
    pub(crate) skeyid_a: Vec<u8>,
    pub(crate) skeyid_e: Vec<u8>,
    /// The cipher key, `skeyid_e` stretched or cut to the cipher's size.
    pub(crate) enc_key: Vec<u8>,
}

impl Drop for Phase1Keys {
    fn drop(&mut self) {
        wipe(&mut self.skeyid);
        wipe(&mut self.skeyid_d);
        wipe(&mut self.skeyid_a);
        wipe(&mut self.skeyid_e);
        wipe(&mut self.enc_key);
    }
}

/// SKEYID for pre-shared-key authentication: prf(PSK, Ni_b | Nr_b).
pub(crate) fn skeyid_psk(hash: HashAlg, psk: &[u8], ni: &[u8], nr: &[u8]) -> Vec<u8> {
    hash.prf(psk, &[ni, nr])
}

/// The SKEYID_d/a/e chain and the cipher key from SKEYID:
///
/// ```text
/// SKEYID_d = prf(SKEYID, g^xy | CKY-I | CKY-R | 0)
/// SKEYID_a = prf(SKEYID, SKEYID_d | g^xy | CKY-I | CKY-R | 1)
/// SKEYID_e = prf(SKEYID, SKEYID_a | g^xy | CKY-I | CKY-R | 2)
/// ```
pub(crate) fn derive_phase1(
    hash: HashAlg,
    skeyid: Vec<u8>,
    gxy: &[u8],
    cky_i: &[u8; 8],
    cky_r: &[u8; 8],
    enc_key_len: usize,
) -> Phase1Keys {
    let skeyid_d = hash.prf(&skeyid, &[gxy, cky_i, cky_r, &[0]]);
    let skeyid_a = hash.prf(&skeyid, &[&skeyid_d, gxy, cky_i, cky_r, &[1]]);
    let skeyid_e = hash.prf(&skeyid, &[&skeyid_a, gxy, cky_i, cky_r, &[2]]);
    let enc_key = cipher_key(hash, &skeyid_e, enc_key_len);
    Phase1Keys {
        skeyid,
        skeyid_d,
        skeyid_a,
        skeyid_e,
        enc_key,
    }
}

/// The phase 1 cipher key (RFC 2409 Appendix B). When SKEYID_e is long
/// enough its leading bytes are the key; otherwise it is stretched as
/// `Ka = K1 | K2 | ...` with `K1 = prf(SKEYID_e, 0)` (one zero octet) and
/// `Kn = prf(SKEYID_e, Kn-1)`.
pub(crate) fn cipher_key(hash: HashAlg, skeyid_e: &[u8], len: usize) -> Vec<u8> {
    if skeyid_e.len() >= len {
        return skeyid_e[..len].to_vec();
    }
    let mut out = Vec::with_capacity(len + hash.len());
    let mut k = hash.prf(skeyid_e, &[&[0]]);
    out.extend_from_slice(&k);
    while out.len() < len {
        let next = hash.prf(skeyid_e, &[&k]);
        wipe(&mut k);
        k = next;
        out.extend_from_slice(&k);
    }
    wipe(&mut k);
    wipe(&mut out[len..]);
    out.truncate(len);
    out
}

/// The first phase 1 IV: hash(g^xi | g^xr), cut to the cipher block.
pub(crate) fn phase1_iv(hash: HashAlg, gxi: &[u8], gxr: &[u8], block: usize) -> Vec<u8> {
    let mut iv = hash.digest(&[gxi, gxr]);
    iv.truncate(block);
    iv
}

/// The first IV of a Quick Mode or Informational exchange:
/// hash(last phase 1 CBC block | M-ID), cut to the cipher block.
pub(crate) fn phase2_iv(hash: HashAlg, last_p1_block: &[u8], mid: u32, block: usize) -> Vec<u8> {
    let mut iv = hash.digest(&[last_p1_block, &mid.to_be_bytes()]);
    iv.truncate(block);
    iv
}

/// HASH_I = prf(SKEYID, g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b).
pub(crate) fn hash_i(
    hash: HashAlg,
    skeyid: &[u8],
    gxi: &[u8],
    gxr: &[u8],
    cky_i: &[u8; 8],
    cky_r: &[u8; 8],
    sai_b: &[u8],
    idii_b: &[u8],
) -> Vec<u8> {
    hash.prf(skeyid, &[gxi, gxr, cky_i, cky_r, sai_b, idii_b])
}

/// HASH_R = prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi_b | IDir_b).
pub(crate) fn hash_r(
    hash: HashAlg,
    skeyid: &[u8],
    gxi: &[u8],
    gxr: &[u8],
    cky_i: &[u8; 8],
    cky_r: &[u8; 8],
    sai_b: &[u8],
    idir_b: &[u8],
) -> Vec<u8> {
    hash.prf(skeyid, &[gxr, gxi, cky_r, cky_i, sai_b, idir_b])
}

/// Quick Mode KEYMAT for one direction (RFC 2409 §5.5):
///
/// ```text
/// KEYMAT = K1 | K2 | ...
/// K1 = prf(SKEYID_d, [g(qm)^xy |] protocol | SPI | Ni_b | Nr_b)
/// Kn = prf(SKEYID_d, Kn-1 | [g(qm)^xy |] protocol | SPI | Ni_b | Nr_b)
/// ```
///
/// `spi` is the SPI of the SA being keyed, i.e. the receiver's.
pub(crate) fn qm_keymat(
    hash: HashAlg,
    skeyid_d: &[u8],
    gxy: Option<&[u8]>,
    protocol: u8,
    spi: u32,
    ni: &[u8],
    nr: &[u8],
    len: usize,
) -> Vec<u8> {
    let spi = spi.to_be_bytes();
    let gxy = gxy.unwrap_or(&[]);
    let mut out: Vec<u8> = Vec::with_capacity(len + hash.len());
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let k = hash.prf(skeyid_d, &[&prev, gxy, &[protocol], &spi, ni, nr]);
        out.extend_from_slice(&k);
        wipe(&mut prev);
        prev = k;
    }
    wipe(&mut prev);
    wipe(&mut out[len..]);
    out.truncate(len);
    out
}

/// NAT-D = HASH(CKY-I | CKY-R | IP | Port), the bare negotiated hash.
pub(crate) fn natd_hash(
    hash: HashAlg,
    cky_i: &[u8; 8],
    cky_r: &[u8; 8],
    addr: SocketAddr,
) -> Vec<u8> {
    let port = addr.port().to_be_bytes();
    match addr.ip() {
        IpAddr::V4(ip) => hash.digest(&[cky_i, cky_r, &ip.octets(), &port]),
        IpAddr::V6(ip) => hash.digest(&[cky_i, cky_r, &ip.octets(), &port]),
    }
}
