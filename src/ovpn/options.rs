//! Parse and render the OpenVPN options string,
//! e.g. `V4,dev-type tun,link-mtu 1570,tun-mtu 1500,proto UDPv4,cipher AES-128-CBC,…`.

use super::consts::{CipherBlockMethod, CipherCryptoAlg};
use core::fmt;

/// Hash algorithm for the OpenVPN HMAC auth.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum AuthHash {
    #[default]
    None,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    /// A digest this crate does not implement. A client may still name one:
    /// AEAD ciphers never use it, so it matters only if CBC is negotiated,
    /// and the data channel refuses it then.
    Unsupported,
}

impl AuthHash {
    fn from_str(s: &str) -> Result<AuthHash, String> {
        match s {
            "[null-digest]" => Ok(AuthHash::None),
            "SHA1" => Ok(AuthHash::Sha1),
            "SHA224" => Ok(AuthHash::Sha224),
            "SHA256" => Ok(AuthHash::Sha256),
            "SHA384" => Ok(AuthHash::Sha384),
            "SHA512" => Ok(AuthHash::Sha512),
            "" => Err("empty auth digest".into()),
            _ => Ok(AuthHash::Unsupported),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            AuthHash::None => "[null-digest]",
            AuthHash::Sha1 => "SHA1",
            AuthHash::Sha224 => "SHA224",
            AuthHash::Sha256 => "SHA256",
            AuthHash::Sha384 => "SHA384",
            AuthHash::Sha512 => "SHA512",
            AuthHash::Unsupported => "[unsupported]",
        }
    }

    /// HMAC output size in bytes for this hash (0 for the null digest).
    pub fn size(self) -> usize {
        match self {
            AuthHash::None => 0,
            AuthHash::Sha1 => 20,
            AuthHash::Sha224 => 28,
            AuthHash::Sha256 => 32,
            AuthHash::Sha384 => 48,
            AuthHash::Sha512 => 64,
            AuthHash::Unsupported => 0,
        }
    }
}

/// Parsed and renderable OpenVPN options string.
///
/// The default constructor mirrors the upstream's `NewOptions()`:
/// AES-128-CBC + SHA256, tun, UDPv4, LZO.
///
/// `#[non_exhaustive]`, so an option can be added without breaking anyone:
/// build one from [`Default`] or [`parse`](Self::parse) and set its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Options string format version: the `V4` it starts with.
    pub version: u32,
    /// Rendered as `tls-server` rather than `tls-client`.
    pub is_server: bool,
    /// `dev-type`: `"tun"`, `"tap"` or `"null"`.
    pub dev_type: String,
    /// `link-mtu`.
    pub link_mtu: u64,
    /// `tun-mtu`.
    pub tun_mtu: u64,
    /// `proto`, e.g. `UDPv4`.
    pub proto: String,
    /// `"lzo"` if a compression context is active (`comp-lzo`), else
    /// `"none"`.
    pub compression: String,
    /// The data cipher's algorithm (`cipher`).
    pub cipher_crypto: CipherCryptoAlg,
    /// The data cipher's key size in bits.
    pub cipher_size: u32,
    /// The data cipher's mode.
    pub cipher_block: CipherBlockMethod,
    /// `auth`: the HMAC digest for CBC.
    pub auth: AuthHash,
    /// `keysize`, in bits.
    pub key_size: u64,
    /// `key-method`.
    pub key_method: u64,
    /// Negotiated separately via peer-info and PUSH_REPLY. Absent for V1.
    pub(super) peer_id: Option<[u8; 3]>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            version: 4,
            is_server: true,
            dev_type: "tun".to_string(),
            link_mtu: 1500,
            tun_mtu: 1500 - 70,
            proto: "UDPv4".to_string(),
            compression: "lzo".to_string(),
            cipher_crypto: CipherCryptoAlg::Aes,
            cipher_size: 128,
            cipher_block: CipherBlockMethod::Cbc,
            auth: AuthHash::Sha256,
            key_size: 128,
            key_method: 2,
            peer_id: None,
        }
    }
}

impl Options {
    /// Parse an `V4,…` options string (the format OpenVPN exchanges during
    /// negotiation). A malformed one is an [`InvalidData`] error; options
    /// this crate does not know are ignored.
    ///
    /// [`InvalidData`]: std::io::ErrorKind::InvalidData
    pub fn parse(s: &str) -> crate::Result<Options> {
        Self::parse_str(s).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    fn parse_str(s: &str) -> Result<Options, String> {
        // `,comp-lzo` says a compression context is active, whatever the
        // algorithm (options_string.c); without it there is none.
        let mut o = Options {
            compression: "none".into(),
            ..Options::default()
        };
        let mut parts = s.split(',');
        let first = parts.next().ok_or("empty options")?;
        if first != "V4" {
            return Err("expected V4 options string".into());
        }
        for part in parts {
            let (k, v) = match part.find(' ') {
                Some(i) => (&part[..i], &part[i + 1..]),
                None => (part, ""),
            };
            match k {
                "dev-type" => match v {
                    "tun" | "tap" | "null" => o.dev_type = v.into(),
                    _ => return Err(format!("invalid dev-type {v:?}")),
                },
                "link-mtu" => o.link_mtu = v.parse().map_err(|e| format!("link-mtu: {e}"))?,
                "tun-mtu" => o.tun_mtu = v.parse().map_err(|e| format!("tun-mtu: {e}"))?,
                "proto" => o.proto = v.into(),
                "cipher" => o.parse_cipher(v)?,
                "auth" => o.auth = AuthHash::from_str(v)?,
                "keysize" => o.key_size = v.parse().map_err(|e| format!("keysize: {e}"))?,
                "key-method" => o.key_method = v.parse().map_err(|e| format!("key-method: {e}"))?,
                "comp-lzo" => o.compression = "lzo".into(),
                _ => {} // ignore unknown options for forward-compat
            }
        }
        Ok(o)
    }

    /// Whether data-channel packets carry the one-byte compression header
    /// (`0xfa` for an uncompressed packet). Encrypt and decrypt both go by
    /// this, so the two directions cannot disagree.
    pub(crate) fn compression_framing(&self) -> bool {
        !self.compression.is_empty() && self.compression != "none"
    }

    /// Set the cipher from its OpenVPN name (`AES-256-GCM`, ...).
    pub(crate) fn set_cipher(&mut self, c: &str) -> Result<(), String> {
        self.parse_cipher(c)
    }

    fn parse_cipher(&mut self, c: &str) -> Result<(), String> {
        if c == "[null-cipher]" {
            self.cipher_crypto = CipherCryptoAlg::None;
            return Ok(());
        }
        if c == "CHACHA20-POLY1305" {
            self.cipher_crypto = CipherCryptoAlg::ChaCha20;
            self.cipher_size = 256;
            self.cipher_block = CipherBlockMethod::Poly1305;
            return Ok(());
        }
        let parts: Vec<&str> = c.split('-').collect();
        if parts.len() != 3 {
            return Err("invalid cipher format, expected ALG-SIZE-MODE".into());
        }
        if parts[0] != "AES" {
            return Err("unsupported cipher algorithm".into());
        }
        self.cipher_crypto = CipherCryptoAlg::Aes;
        self.cipher_size = match parts[1] {
            "128" => 128,
            "256" => 256,
            other => return Err(format!("invalid cipher block size {other:?}")),
        };
        self.cipher_block = match parts[2] {
            "CBC" => CipherBlockMethod::Cbc,
            "GCM" => CipherBlockMethod::Gcm,
            other => return Err(format!("invalid cipher block mode {other:?}")),
        };
        Ok(())
    }
}

impl fmt::Display for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "V{},dev-type {},link-mtu {},tun-mtu {},proto {}",
            self.version, self.dev_type, self.link_mtu, self.tun_mtu, self.proto
        )?;
        if self.compression != "none" {
            f.write_str(",comp-lzo")?;
        }
        if self.cipher_crypto == CipherCryptoAlg::None {
            f.write_str(",cipher [null-cipher]")?;
        } else if self.cipher_crypto == CipherCryptoAlg::ChaCha20 {
            f.write_str(",cipher CHACHA20-POLY1305")?;
        } else {
            write!(
                f,
                ",cipher {}-{}-{}",
                self.cipher_crypto, self.cipher_size, self.cipher_block
            )?;
        }
        write!(f, ",auth {}", self.auth.as_str())?;
        write!(f, ",keysize {}", self.key_size)?;
        write!(f, ",key-method {}", self.key_method)?;
        if self.is_server {
            f.write_str(",tls-server")?;
        } else {
            f.write_str(",tls-client")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_roundtrip() {
        let o = Options::default();
        let s = o.to_string();
        assert!(s.starts_with("V4,dev-type tun,"));
        assert!(s.contains(",cipher AES-128-CBC,"));
        assert!(s.contains(",auth SHA256,"));
        assert!(s.ends_with(",tls-server"));
    }

    #[test]
    fn parse_basic() {
        let s = "V4,dev-type tun,link-mtu 1570,tun-mtu 1500,proto UDPv4,comp-lzo,\
                 cipher AES-256-GCM,auth SHA256,keysize 256,key-method 2,tls-client";
        let o = Options::parse(s).unwrap();
        assert_eq!(o.dev_type, "tun");
        assert_eq!(o.link_mtu, 1570);
        assert_eq!(o.cipher_size, 256);
        assert_eq!(o.cipher_block, CipherBlockMethod::Gcm);
    }

    /// `,comp-lzo` in an options string means a compression context is
    /// active (options_string.c); its absence means there is none.
    #[test]
    fn parse_reads_compression() {
        let with = Options::parse("V4,dev-type tun,comp-lzo,cipher AES-256-GCM").unwrap();
        assert_eq!(with.compression, "lzo");
        let without = Options::parse("V4,dev-type tun,cipher AES-256-GCM").unwrap();
        assert_eq!(without.compression, "none");
        assert!(!without.to_string().contains("comp-lzo"));
    }

    #[test]
    fn rejects_non_v4_header() {
        let e = Options::parse("V3,…").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_malformed_cipher() {
        assert!(Options::parse("V4,cipher AES-128").is_err());
        assert!(Options::parse("V4,cipher DES-128-CBC").is_err());
    }
}
