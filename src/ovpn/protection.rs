//! OpenVPN static-key control protection. The outer packet id is
//! independent of the reliable stream's id. A retransmission gets a
//! new outer id while the inner packet stays unchanged.

use std::io;
use std::str::FromStr;
use std::sync::Arc;

use purecrypto::cipher::{Aes256, Ctr};
use purecrypto::ct::ConstantTimeEq;

use super::data::hmac_compute;
use super::window::Window;
use super::{AuthHash, Peer};

const HEADER: usize = 9; // opcode/key id and session id
const ID: usize = 8; // sequence and Unix timestamp

/// The 256 bytes of an OpenVPN Static key V1 file. Parse the file with
/// `text.parse::<StaticKey>()` or use `StaticKey::from(raw_bytes)`.
/// This type wipes its own storage when dropped.
pub struct StaticKey([u8; 256]);

impl From<[u8; 256]> for StaticKey {
    fn from(bytes: [u8; 256]) -> Self {
        Self(bytes)
    }
}

impl FromStr for StaticKey {
    type Err = io::Error;

    fn from_str(text: &str) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid OpenVPN static key");
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        if lines.next() != Some("-----BEGIN OpenVPN Static key V1-----") {
            return Err(invalid());
        }
        let mut key = StaticKey([0; 256]);
        let mut count = 0;
        while let Some(line) = lines.next() {
            if line == "-----END OpenVPN Static key V1-----" {
                return if count == key.0.len() && lines.next().is_none() {
                    Ok(key)
                } else {
                    Err(invalid())
                };
            }
            if !line.bytes().all(|b| b.is_ascii_hexdigit()) || !line.len().is_multiple_of(2) {
                return Err(invalid());
            }
            for i in (0..line.len()).step_by(2) {
                *key.0.get_mut(count).ok_or_else(invalid)? =
                    u8::from_str_radix(&line[i..i + 2], 16).map_err(|_| invalid())?;
                count += 1;
            }
        }
        Err(invalid())
    }
}

impl Drop for StaticKey {
    fn drop(&mut self) {
        crate::zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticKey(<redacted>)")
    }
}

/// Optional authentication or encryption of *all* OpenVPN control
/// packets, including resets and ACKs. Configure the same key and mode
/// on both ends. Set this on `ServerConfig`, `AdapterConfig` or a standalone
/// [`Peer`] via [`Peer::with_control_protection`].
///
/// ```no_run
/// # fn load() -> std::io::Result<()> {
/// use pktkit::ovpn::{ControlProtection, StaticKey};
/// let text = std::fs::read_to_string("ta.key")?;
/// let key: StaticKey = text.parse()?;
/// let protection = ControlProtection::tls_crypt(key);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ControlProtection {
    key: Arc<StaticKey>,
    hash: AuthHash,
    encrypt: bool,
    send: usize,
    receive: usize,
}

impl ControlProtection {
    /// `tls-auth` with the client's `auth` digest. Use `Some(0)` for
    /// server direction 0 (client direction 1), `Some(1)` for the reverse
    /// or `None` if both peers omit the direction.
    pub fn tls_auth(key: StaticKey, hash: AuthHash, direction: Option<u8>) -> io::Result<Self> {
        if hash.size() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tls-auth requires an HMAC digest",
            ));
        }
        let (send, receive) = match direction {
            None => (0, 0),
            Some(0) => (0, 128),
            Some(1) => (128, 0),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid tls-auth direction",
                ));
            }
        };
        Ok(Self {
            key: Arc::new(key),
            hash,
            encrypt: false,
            send,
            receive,
        })
    }

    /// `tls-crypt` v1 (AES-256-CTR and HMAC-SHA256, server direction).
    pub fn tls_crypt(key: StaticKey) -> Self {
        Self {
            key: Arc::new(key),
            hash: AuthHash::Sha256,
            encrypt: true,
            send: 0,
            receive: 128,
        }
    }

    /// Authenticate a protected reset and apply [`Peer::is_session_start`]
    /// to its contents. Pass the original wire bytes to [`Peer::handle_packet`].
    pub fn is_session_start(&self, wire: &[u8]) -> bool {
        self.open(wire)
            .is_some_and(|(packet, _)| Peer::is_session_start(&packet))
    }

    // Each 128-byte direction has a 64-byte cipher key slot followed
    // by a 64-byte HMAC key slot. tls-auth signs id || header || body,
    // tls-crypt signs header || id || plaintext.
    fn tag(&self, direction: usize, packet: &[u8], id: &[u8]) -> [u8; 64] {
        let mut input = Vec::with_capacity(ID + packet.len());
        if self.encrypt {
            input.extend_from_slice(&packet[..HEADER]);
            input.extend_from_slice(id);
            input.extend_from_slice(&packet[HEADER..]);
        } else {
            input.extend_from_slice(id);
            input.extend_from_slice(packet);
        }
        let start = direction + 64;
        hmac_compute(
            self.hash,
            &self.key.0[start..start + self.hash.size()],
            &input,
        )
    }

    fn crypt(&self, direction: usize, tag: &[u8], payload: &mut [u8]) {
        let key = &self.key.0[direction..direction + 32];
        let cipher = Aes256::new(key.try_into().unwrap());
        // The IV is the first half of the SHA-256 authentication tag.
        Ctr::new(cipher, tag[..16].try_into().unwrap()).apply_keystream(payload);
    }

    pub(super) fn seal(&self, packet: &[u8], id: PacketId) -> Vec<u8> {
        let id = id.bytes();
        let tag = self.tag(self.send, packet, &id);
        let tag = &tag[..self.hash.size()];
        let mut out = Vec::with_capacity(packet.len() + ID + tag.len());
        out.extend_from_slice(&packet[..HEADER]);
        if self.encrypt {
            out.extend_from_slice(&id);
            out.extend_from_slice(tag);
        } else {
            out.extend_from_slice(tag);
            out.extend_from_slice(&id);
        }
        let offset = out.len();
        out.extend_from_slice(&packet[HEADER..]);
        if self.encrypt {
            self.crypt(self.send, tag, &mut out[offset..]);
        }
        out
    }

    pub(super) fn open(&self, wire: &[u8]) -> Option<(Vec<u8>, PacketId)> {
        let n = self.hash.size();
        let offset = HEADER + ID + n;
        // An incoming packet may contain 255 ACKs plus a control payload.
        if wire.len() <= offset
            || wire.len() > offset + 1 + 255 * 4 + 8 + 4 + super::consts::MAX_CONTROL_PAYLOAD
        {
            return None;
        }
        let rest = &wire[HEADER..offset];
        let (id, tag) = if self.encrypt {
            rest.split_at(ID)
        } else {
            let (tag, id) = rest.split_at(n);
            (id, tag)
        };
        let mut packet = Vec::with_capacity(wire.len() - ID - n);
        packet.extend_from_slice(&wire[..HEADER]);
        packet.extend_from_slice(&wire[offset..]);
        if self.encrypt {
            self.crypt(self.receive, tag, &mut packet[HEADER..]);
        }
        let expected = self.tag(self.receive, &packet, id);
        if !bool::from(expected[..n].ct_eq(tag)) {
            return None;
        }
        let id = PacketId {
            sequence: u32::from_be_bytes(id[..4].try_into().unwrap()),
            epoch: u32::from_be_bytes(id[4..].try_into().unwrap()),
        };
        (id.sequence != 0).then_some((packet, id))
    }
}

/// Long-form packet id. The timestamp changes when the 32-bit sequence
/// counter rolls over, not on each transmission.
#[derive(Clone, Copy, Default)]
pub(super) struct PacketId {
    sequence: u32,
    epoch: u32,
}

impl PacketId {
    pub(super) fn next(&mut self) -> Self {
        if self.sequence == 0 {
            self.epoch = crate::time::unix_now().as_secs() as u32;
        }
        self.sequence = self.sequence.wrapping_add(1);
        if self.sequence == 0 {
            self.epoch = self.epoch.wrapping_add(1);
            self.sequence = 1;
        }
        *self
    }

    fn bytes(self) -> [u8; 8] {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[4..].copy_from_slice(&self.epoch.to_be_bytes());
        bytes
    }
}

#[derive(Default)]
pub(super) struct Replay {
    epoch: u32,
    window: Window,
}

impl Replay {
    pub(super) fn accept(&mut self, id: PacketId) -> bool {
        if id.epoch > self.epoch {
            self.epoch = id.epoch;
            self.window = Window::new();
        }
        id.epoch == self.epoch && self.window.check(id.sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ovpn::Opcode;
    use crate::ovpn::packet_ctrl::ControlPacket;

    fn key() -> StaticKey {
        StaticKey::from(std::array::from_fn(|i| i as u8))
    }

    fn reset() -> Vec<u8> {
        let mut reset = ControlPacket::new(
            Opcode::CONTROL_HARD_RESET_CLIENT_V2,
            0,
            *b"CLIENTID",
            [0; 8],
        );
        reset.set_pid(0);
        reset.to_bytes(&[])
    }

    #[test]
    fn parse_static_key_and_reject_malformed_inputs() {
        let prefix = "# OpenVPN key\n-----BEGIN OpenVPN Static key V1-----\n";
        let suffix = "\n-----END OpenVPN Static key V1-----\n";
        let text = format!("{prefix}{}{suffix}", "aa".repeat(256));
        let parsed: StaticKey = text.parse().unwrap();
        assert_eq!(parsed.0, [0xaa; 256]);
        assert!(!format!("{parsed:?}").contains("170"));
        for n in [0, 128, 255, 257] {
            let text = format!("{prefix}{}{suffix}", "bb".repeat(n));
            assert!(text.parse::<StaticKey>().is_err());
        }
        assert!(text.replace('a', "z").parse::<StaticKey>().is_err());
        assert!(text.trim_end_matches(suffix).parse::<StaticKey>().is_err());
        assert!(ControlProtection::tls_auth(key(), AuthHash::None, None).is_err());
        assert!(ControlProtection::tls_auth(key(), AuthHash::Sha1, Some(2)).is_err());
    }

    #[test]
    fn control_packets_match_independent_hmac_and_aes_ctr_vectors() {
        // Expected client packets generated with Python hmac.digest and
        // OpenSSL enc -aes-256-ctr. Use distinct keys in both directions.
        let mut packet = reset();
        packet.extend(1..=51);
        let id = PacketId {
            sequence: 1,
            epoch: 0x44556677,
        };
        let auth = ControlProtection::tls_auth(key(), AuthHash::Sha256, Some(0)).unwrap();
        let crypt = ControlProtection::tls_crypt(key());
        for (server, expected) in [
            (
                auth,
                concat!(
                    "38434c49454e54494493f68272d5aba0867ea1c0703c747b107c7deb66bc8a73685941bf15cbc5af05",
                    "000000014455667700000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c",
                    "1d1e1f202122232425262728292a2b2c2d2e2f30313233",
                ),
            ),
            (
                crypt,
                concat!(
                    "38434c49454e5449440000000144556677fab4d5d40564ec04c2ea41e9221eb4fa397bde0eed3df0b4",
                    "ed2c5a59b643e399868132b592c5757be4736f3d9ff27367c54269e3320b18d2a9f3a4513bef025857",
                    "095fa97eacb45a829eb499071f6959690583c5a2e7a9e4",
                ),
            ),
        ] {
            let mut client = server.clone();
            std::mem::swap(&mut client.send, &mut client.receive);
            let wire = client.seal(&packet, id);
            let reference: Vec<u8> = (0..expected.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&expected[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(wire, reference);
            assert_eq!(server.open(&wire).unwrap().0, packet);
            assert!(client.open(&wire).is_none());
            for i in 0..wire.len() {
                let mut altered = wire.clone();
                altered[i] ^= 1;
                assert!(server.open(&altered).is_none());
                assert!(server.open(&wire[..i]).is_none());
            }
        }
    }

    #[test]
    fn retransmitted_control_packets_require_a_fresh_outer_id() {
        let protection = ControlProtection::tls_auth(key(), AuthHash::Sha512, None).unwrap();
        let mut peer = Peer::new(
            crate::ovpn::tests::server_config(),
            *b"SERVERID",
            Arc::new(|_| panic!("no key exchange")),
        )
        .unwrap()
        .with_control_protection(protection.clone());
        let mut sent = PacketId::default();
        let packet = reset();
        let first = protection.seal(&packet, sent.next());
        assert!(protection.is_session_start(&first));
        assert!(!protection.is_session_start(&packet));
        assert!(peer.handle_packet(&packet).is_err());
        let reset_response = peer.handle_packet(&first).unwrap().send.remove(0);
        let (inner, first_id) = protection.open(&reset_response).unwrap();
        assert_eq!(
            ControlPacket::parse(&inner).unwrap().opcode,
            Opcode::CONTROL_HARD_RESET_SERVER_V2
        );
        assert!(peer.handle_packet(&first).is_err());
        let retry = protection.seal(&packet, sent.next());
        let ack = peer.handle_packet(&retry).unwrap().send.remove(0);
        let (inner, second_id) = protection.open(&ack).unwrap();
        assert_eq!(ControlPacket::parse(&inner).unwrap().opcode, Opcode::ACK_V1);
        assert!(second_id.sequence > first_id.sequence);
    }
}
