//! MS-CHAPv2 (RFC 2759) and the MPPE key derivation built on it (RFC 3079).
//!
//! The function names follow the pseudocode of RFC 2759 §8 so each can be
//! checked against the RFC side by side; the known-answer vectors of
//! RFC 2759 §9.2 and RFC 3079 §3.5.3 are in the tests.

use purecrypto::cipher::{BlockCipher64, Des};
use purecrypto::hash::{Digest, Sha1, md4};

/// RFC 2759 §8.7, `Magic1`.
const AUTH_MAGIC1: &[u8] = b"Magic server to client signing constant";
/// RFC 2759 §8.7, `Magic2`.
const AUTH_MAGIC2: &[u8] = b"Pad to make it do more than one iteration";

/// The user name as it enters the challenge hash: RFC 2759 §8.2 drops any
/// `DOMAIN\` prefix, which Windows peers send in the Name field.
pub fn strip_domain(user: &str) -> &str {
    user.rsplit_once('\\').map_or(user, |(_, u)| u)
}

/// `NtPasswordHash` (RFC 2759 §8.3): MD4 of the UTF-16LE password.
pub fn nt_password_hash(password: &str) -> [u8; 16] {
    let mut buf: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let hash = md4(&buf);
    // The UTF-16 copy is as good as the password; do not leave it on the heap.
    buf.fill(0);
    std::hint::black_box(&buf);
    hash
}

/// `HashNtPasswordHash` (RFC 2759 §8.4).
pub fn hash_nt_password_hash(hash: &[u8; 16]) -> [u8; 16] {
    md4(hash)
}

/// `ChallengeHash` (RFC 2759 §8.2). `user` must already be stripped of any
/// domain (see [`strip_domain`]).
pub fn challenge_hash(peer_challenge: &[u8; 16], auth_challenge: &[u8; 16], user: &str) -> [u8; 8] {
    let mut h = Sha1::new();
    h.update(peer_challenge);
    h.update(auth_challenge);
    h.update(user.as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// `DesEncrypt` (RFC 2759 §8.6): the 56 key bits are spread over eight bytes
/// whose low bit is parity, which DES ignores.
fn des_encrypt(clear: &[u8; 8], key7: &[u8]) -> [u8; 8] {
    let k = key7;
    let key = [
        k[0],
        (k[0] << 7) | (k[1] >> 1),
        (k[1] << 6) | (k[2] >> 2),
        (k[2] << 5) | (k[3] >> 3),
        (k[3] << 4) | (k[4] >> 4),
        (k[4] << 3) | (k[5] >> 5),
        (k[5] << 2) | (k[6] >> 6),
        k[6] << 1,
    ];
    let mut block = *clear;
    Des::new(&key).encrypt_block(&mut block);
    block
}

/// `ChallengeResponse` (RFC 2759 §8.5).
pub fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; 24] {
    let mut z = [0u8; 21];
    z[..16].copy_from_slice(password_hash);
    let mut out = [0u8; 24];
    for i in 0..3 {
        out[i * 8..i * 8 + 8].copy_from_slice(&des_encrypt(challenge, &z[i * 7..i * 7 + 7]));
    }
    out
}

/// `GenerateNTResponse` (RFC 2759 §8.1).
pub fn generate_nt_response(
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    user: &str,
    password: &str,
) -> [u8; 24] {
    let ch = challenge_hash(peer_challenge, auth_challenge, strip_domain(user));
    challenge_response(&ch, &nt_password_hash(password))
}

/// `GenerateAuthenticatorResponse` (RFC 2759 §8.7), the 20-byte digest the
/// authenticator proves knowledge of the password with. On the wire it is
/// `S=` followed by these bytes in upper-case hex.
pub fn generate_authenticator_response(
    password: &str,
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    user: &str,
) -> [u8; 20] {
    let hh = hash_nt_password_hash(&nt_password_hash(password));
    let mut h = Sha1::new();
    h.update(&hh);
    h.update(nt_response);
    h.update(AUTH_MAGIC1);
    let digest = h.finalize();
    let ch = challenge_hash(peer_challenge, auth_challenge, strip_domain(user));
    let mut h = Sha1::new();
    h.update(&digest);
    h.update(&ch);
    h.update(AUTH_MAGIC2);
    h.finalize()
}

/// The `S=` string of [`generate_authenticator_response`].
pub fn authenticator_response_string(digest: &[u8; 20]) -> String {
    let mut s = String::with_capacity(42);
    s.push_str("S=");
    for b in digest {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

/// Check the `S=` field of an MS-CHAPv2 Success message (RFC 2759 §5) against
/// the expected digest. The message may carry ` M=...` text after it.
pub(crate) fn verify_success_message(msg: &[u8], expected: &[u8; 20]) -> bool {
    let Some(pos) = msg.windows(2).position(|w| w == b"S=") else {
        return false;
    };
    let hex = &msg[pos + 2..];
    if hex.len() < 40 {
        return false;
    }
    let mut diff = 0u8;
    for (i, e) in expected.iter().enumerate() {
        let (Some(hi), Some(lo)) = (nibble(hex[2 * i]), nibble(hex[2 * i + 1])) else {
            return false;
        };
        diff |= ((hi << 4) | lo) ^ e;
    }
    diff == 0
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `GetMasterKey` (RFC 3079 §3.4).
pub fn mppe_master_key(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 16] {
    let mut h = Sha1::new();
    h.update(password_hash_hash);
    h.update(nt_response);
    h.update(b"This is the MPPE Master Key");
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// `GetAsymmetricStartKey` (RFC 3079 §3.4) for the client side, 128-bit
/// keys: returns `(send_key, receive_key)`.
pub fn mppe_client_keys(master_key: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    const SEND: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const RECV: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";
    let derive = |magic: &[u8]| {
        let mut h = Sha1::new();
        h.update(master_key);
        h.update(&[0u8; 40]);
        h.update(magic);
        h.update(&[0xf2u8; 40]);
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    };
    (derive(SEND), derive(RECV))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const AUTH_CH: &str = "5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28";
    const PEER_CH: &str = "21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E";
    const NT_RESP: &str = "82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF";

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }

    /// RFC 2759 §9.2.
    #[test]
    fn rfc2759_known_answer() {
        let auth: [u8; 16] = arr(AUTH_CH);
        let peer: [u8; 16] = arr(PEER_CH);
        let pw_hash = nt_password_hash("clientPass");
        assert_eq!(
            pw_hash.to_vec(),
            hex("44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE")
        );
        assert_eq!(
            challenge_hash(&peer, &auth, "User").to_vec(),
            hex("D0 2E 43 86 BC E9 12 26")
        );
        let nt = generate_nt_response(&auth, &peer, "User", "clientPass");
        assert_eq!(nt.to_vec(), hex(NT_RESP));
        assert_eq!(
            hash_nt_password_hash(&pw_hash).to_vec(),
            hex("41 C0 0C 58 4B D2 D9 1C 40 17 A2 A1 2F A5 9F 3F")
        );
        let ar = generate_authenticator_response("clientPass", &nt, &peer, &auth, "User");
        assert_eq!(
            authenticator_response_string(&ar),
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        assert!(verify_success_message(
            b"S=407a5589115fd0d6209f510fe9c04566932cda56 M=welcome",
            &ar
        ));
        assert!(!verify_success_message(
            b"S=407A5589115FD0D6209F510FE9C04566932CDA57",
            &ar
        ));
        assert!(!verify_success_message(b"S=407A", &ar));
        // The domain never enters the hash.
        assert_eq!(
            generate_nt_response(&auth, &peer, "CORP\\User", "clientPass"),
            nt
        );
    }

    /// RFC 3079 §3.5.3.
    #[test]
    fn rfc3079_master_key() {
        let nt: [u8; 24] = arr(NT_RESP);
        let hh = hash_nt_password_hash(&nt_password_hash("clientPass"));
        let mk = mppe_master_key(&hh, &nt);
        assert_eq!(
            mk.to_vec(),
            hex("FD EC E3 71 7A 8C 83 8C B3 88 E5 27 AE 3C DD 31")
        );
        // The RFC's "SendStartKey128" sample is the authenticator's send
        // key (Magic3 in §3.4), so it is what the client receives with.
        let (send, recv) = mppe_client_keys(&mk);
        assert_eq!(
            recv.to_vec(),
            hex("8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB")
        );
        assert_ne!(send, recv);
    }
}
