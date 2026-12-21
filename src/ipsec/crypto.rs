//! The algorithms IKEv1 and ESP negotiate, mapped onto `purecrypto`.

use std::io;

use purecrypto::bignum::BoxedUint;
use purecrypto::cipher::{Aes128, Aes256, Cbc, Cbc64, TdesEde3};
use purecrypto::ct::ConstantTimeEq;
use purecrypto::dh::{DhPrivateKey, DhPublicKey};
use purecrypto::hash::{Digest, Hmac, Sha1, Sha256};

use super::consts::*;
use super::{Cipher, DhGroup, HashAlg, Integrity};

pub(crate) fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("ipsec: {}", msg.into()))
}

/// Overwrite key material that is about to be dropped.
pub(crate) fn wipe(buf: &mut [u8]) {
    purecrypto::zeroize::Zeroize::zeroize(buf);
}

impl HashAlg {
    pub(crate) fn len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
        }
    }

    pub(crate) fn ike_id(self) -> u16 {
        match self {
            HashAlg::Sha1 => P1_HASH_SHA1,
            HashAlg::Sha256 => P1_HASH_SHA256,
        }
    }

    pub(crate) fn from_ike_id(id: u16) -> Option<Self> {
        match id {
            P1_HASH_SHA1 => Some(HashAlg::Sha1),
            P1_HASH_SHA256 => Some(HashAlg::Sha256),
            _ => None,
        }
    }

    /// The bare hash over the concatenation of `parts`: IKEv1 uses it for the
    /// phase 1 IV and for NAT-D, where no key is involved.
    pub(crate) fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            d.finalize().as_ref().to_vec()
        }
        match self {
            HashAlg::Sha1 => run::<Sha1>(parts),
            HashAlg::Sha256 => run::<Sha256>(parts),
        }
    }

    /// The negotiated PRF: HMAC with this hash (RFC 2409 §4, absent a PRF
    /// attribute, which no deployed server sends).
    pub(crate) fn prf(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = Hmac::<D>::new(key);
            for p in parts {
                m.update(p);
            }
            m.finalize().as_ref().to_vec()
        }
        match self {
            HashAlg::Sha1 => run::<Sha1>(key, parts),
            HashAlg::Sha256 => run::<Sha256>(key, parts),
        }
    }
}

impl Cipher {
    pub(crate) fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Cbc => 16,
            Cipher::Aes256Cbc => 32,
            Cipher::TripleDesCbc => 24,
        }
    }

    pub(crate) fn block_len(self) -> usize {
        match self {
            Cipher::Aes128Cbc | Cipher::Aes256Cbc => 16,
            Cipher::TripleDesCbc => 8,
        }
    }

    pub(crate) fn ike_id(self) -> u16 {
        match self {
            Cipher::Aes128Cbc | Cipher::Aes256Cbc => P1_ENC_AES,
            Cipher::TripleDesCbc => P1_ENC_3DES,
        }
    }

    pub(crate) fn esp_id(self) -> u8 {
        match self {
            Cipher::Aes128Cbc | Cipher::Aes256Cbc => ESP_AES,
            Cipher::TripleDesCbc => ESP_3DES,
        }
    }

    /// The Key Length attribute in bits; AES has variable key sizes and needs
    /// it, 3DES must not carry it.
    pub(crate) fn key_bits_attr(self) -> Option<u16> {
        match self {
            Cipher::Aes128Cbc => Some(128),
            Cipher::Aes256Cbc => Some(256),
            Cipher::TripleDesCbc => None,
        }
    }
}

/// An expanded cipher key, ready for CBC in either direction.
#[derive(Clone)]
pub(crate) enum CipherKey {
    Aes128(Aes128),
    Aes256(Aes256),
    Tdes(TdesEde3),
}

impl CipherKey {
    pub(crate) fn new(cipher: Cipher, key: &[u8]) -> io::Result<Self> {
        let bad = || invalid("cipher key length");
        Ok(match cipher {
            Cipher::Aes128Cbc => CipherKey::Aes128(Aes128::new(key.try_into().map_err(|_| bad())?)),
            Cipher::Aes256Cbc => CipherKey::Aes256(Aes256::new(key.try_into().map_err(|_| bad())?)),
            Cipher::TripleDesCbc => {
                CipherKey::Tdes(TdesEde3::new(key.try_into().map_err(|_| bad())?))
            }
        })
    }

    pub(crate) fn block_len(&self) -> usize {
        match self {
            CipherKey::Aes128(_) | CipherKey::Aes256(_) => 16,
            CipherKey::Tdes(_) => 8,
        }
    }

    /// CBC-encrypt `data` (a whole number of blocks) in place.
    pub(crate) fn encrypt(&self, iv: &[u8], data: &mut [u8]) -> io::Result<()> {
        let r = match self {
            CipherKey::Aes128(k) => Cbc::new(k.clone(), iv16(iv)?).encrypt(data),
            CipherKey::Aes256(k) => Cbc::new(k.clone(), iv16(iv)?).encrypt(data),
            CipherKey::Tdes(k) => Cbc64::new(k.clone(), iv8(iv)?).encrypt(data),
        };
        r.map_err(|_| invalid("ciphertext is not a whole number of blocks"))
    }

    /// CBC-decrypt `data` (a whole number of blocks) in place.
    pub(crate) fn decrypt(&self, iv: &[u8], data: &mut [u8]) -> io::Result<()> {
        let r = match self {
            CipherKey::Aes128(k) => Cbc::new(k.clone(), iv16(iv)?).decrypt(data),
            CipherKey::Aes256(k) => Cbc::new(k.clone(), iv16(iv)?).decrypt(data),
            CipherKey::Tdes(k) => Cbc64::new(k.clone(), iv8(iv)?).decrypt(data),
        };
        r.map_err(|_| invalid("ciphertext is not a whole number of blocks"))
    }
}

fn iv16(iv: &[u8]) -> io::Result<&[u8; 16]> {
    iv.try_into().map_err(|_| invalid("IV length"))
}

fn iv8(iv: &[u8]) -> io::Result<&[u8; 8]> {
    iv.try_into().map_err(|_| invalid("IV length"))
}

impl Integrity {
    pub(crate) fn key_len(self) -> usize {
        match self {
            Integrity::HmacSha1_96 => 20,
            Integrity::HmacSha256_128 => 32,
        }
    }

    pub(crate) fn esp_id(self) -> u16 {
        match self {
            Integrity::HmacSha1_96 => P2_AUTH_HMAC_SHA1,
            Integrity::HmacSha256_128 => P2_AUTH_HMAC_SHA256,
        }
    }
}

/// A keyed HMAC, cloned per packet so the key schedule is paid once per SA.
#[derive(Clone)]
pub(crate) enum IntegKey {
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
}

impl IntegKey {
    pub(crate) fn new(alg: Integrity, key: &[u8]) -> Self {
        match alg {
            Integrity::HmacSha1_96 => IntegKey::Sha1(Hmac::new(key)),
            Integrity::HmacSha256_128 => IntegKey::Sha256(Hmac::new(key)),
        }
    }

    pub(crate) fn icv_len(&self) -> usize {
        match self {
            IntegKey::Sha1(_) => 12,
            IntegKey::Sha256(_) => 16,
        }
    }

    /// The truncated ICV over `data`, written to `out` (`icv_len` bytes).
    pub(crate) fn compute(&self, data: &[u8], out: &mut [u8]) {
        match self {
            IntegKey::Sha1(m) => {
                let mut m = m.clone();
                m.update(data);
                let mut tag = m.finalize();
                out.copy_from_slice(&tag[..out.len()]);
                wipe(&mut tag);
            }
            IntegKey::Sha256(m) => {
                let mut m = m.clone();
                m.update(data);
                let mut tag = m.finalize();
                out.copy_from_slice(&tag[..out.len()]);
                wipe(&mut tag);
            }
        }
    }

    /// Constant-time check of a received ICV.
    pub(crate) fn verify(&self, data: &[u8], icv: &[u8]) -> bool {
        let mut want = [0u8; 16];
        let want = &mut want[..self.icv_len()];
        self.compute(data, want);
        icv.len() == want.len() && bool::from(want.ct_eq(icv))
    }
}

/// Constant-time equality of two byte strings of public length.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

impl DhGroup {
    pub(crate) fn ike_id(self) -> u16 {
        match self {
            DhGroup::Modp1024 => 2,
            DhGroup::Modp2048 => 14,
            DhGroup::Modp3072 => 15,
            DhGroup::Modp4096 => 16,
        }
    }

    pub(crate) fn from_ike_id(id: u16) -> Option<Self> {
        match id {
            2 => Some(DhGroup::Modp1024),
            14 => Some(DhGroup::Modp2048),
            15 => Some(DhGroup::Modp3072),
            16 => Some(DhGroup::Modp4096),
            _ => None,
        }
    }

    pub(crate) fn group(self) -> io::Result<purecrypto::dh::DhGroup> {
        Ok(match self {
            // RFC 2409 §6.2 is not in purecrypto's named groups. It is a
            // published safe prime, so skipping the (slow, and for a known
            // constant pointless) primality validation loses nothing; the
            // peer value is still range checked and, for a custom group,
            // also subgroup checked.
            DhGroup::Modp1024 => purecrypto::dh::DhGroup::from_custom_unchecked(
                BoxedUint::from_be_bytes(&MODP1024_P),
                BoxedUint::from_u64(2),
                256,
            )
            .map_err(|_| invalid("MODP-1024 group"))?,
            DhGroup::Modp2048 => purecrypto::dh::group14(),
            DhGroup::Modp3072 => purecrypto::dh::group15(),
            DhGroup::Modp4096 => purecrypto::dh::group16(),
        })
    }
}

/// One side of a finite-field Diffie-Hellman exchange.
pub(crate) struct Dh {
    group: purecrypto::dh::DhGroup,
    key: DhPrivateKey,
    public: Vec<u8>,
}

impl Dh {
    /// A fresh key pair, its exponent drawn from `rng`.
    pub(crate) fn generate(group: DhGroup, rng: &mut dyn FnMut(&mut [u8])) -> io::Result<Self> {
        let group = group.group()?;
        let mut x = vec![0u8; group.priv_bits().div_ceil(8)];
        rng(&mut x);
        // A full-width exponent: never zero, and its size is not secret.
        x[0] |= 0x80;
        let key = DhPrivateKey::from_bytes(group.clone(), &x).map_err(|_| invalid("DH exponent"));
        wipe(&mut x);
        let key = key?;
        let public = key.public_key().to_bytes();
        Ok(Dh { group, key, public })
    }

    /// Our public value, left-padded to the prime's length as the KE payload
    /// carries it.
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    /// g^xy, left-padded to the prime's length (RFC 2409 §5 hashes it at that
    /// width).
    pub(crate) fn shared(&self, peer: &[u8]) -> io::Result<Vec<u8>> {
        if peer.len() != self.group.byte_size() {
            return Err(invalid("key exchange payload has the wrong length"));
        }
        let peer = DhPublicKey::from_bytes(self.group.clone(), peer)
            .map_err(|_| invalid("invalid Diffie-Hellman public value"))?;
        let s = self
            .key
            .shared_secret(&peer)
            .map_err(|_| invalid("Diffie-Hellman failed"))?;
        Ok(s.into_bytes())
    }
}

/// RFC 2409 §6.2: 2^1024 - 2^960 - 1 + 2^64 * { [2^894 pi] + 129093 }.
const MODP1024_P: [u8; 128] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

#[cfg(test)]
pub(crate) fn modp1024_prime() -> &'static [u8] {
    &MODP1024_P
}
