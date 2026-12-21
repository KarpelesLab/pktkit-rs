//! MS-CHAPv2 (RFC 2759) and the MPPE key derivation built on it (RFC 3079).
//!
//! The function names follow the pseudocode of RFC 2759 §8 and RFC 3079
//! §3.4 so each can be checked against the RFC side by side; the
//! known-answer vectors of RFC 2759 §9.2 and RFC 3079 §2.5 and §3.5 are in
//! the tests. MPPE keys are per [`Role`]: one end's send key is the other's
//! receive key.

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

/// RFC 3079 §3.4, `Magic1`.
const MPPE_MAGIC1: &[u8] = b"This is the MPPE Master Key";
/// RFC 3079 §3.4, `Magic2`: the client's send key, the server's receive key.
const MPPE_MAGIC2: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
/// RFC 3079 §3.4, `Magic3`: the client's receive key, the server's send key.
const MPPE_MAGIC3: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";
/// RFC 3079 §3.4 `SHSpad1` and `SHSpad2` (RFC 3078 §7.3 `SHApad1`/`SHApad2`).
const SHS_PAD1: [u8; 40] = [0x00; 40];
const SHS_PAD2: [u8; 40] = [0xf2; 40];

/// `GetMasterKey` (RFC 3079 §3.4). Both ends derive the same master key:
/// `password_hash_hash` is [`hash_nt_password_hash`] of the client's
/// password hash, `nt_response` the NT-Response of the first MS-CHAPv2
/// Response.
pub fn mppe_master_key(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 16] {
    let mut h = Sha1::new();
    h.update(password_hash_hash);
    h.update(nt_response);
    h.update(MPPE_MAGIC1);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Which end of the link MPPE keys are derived for. RFC 3079 calls the
/// authenticator the server and the peer that authenticates the client,
/// whichever placed the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The authenticating peer: the end that sent the MS-CHAPv2 Response.
    Client,
    /// The authenticator: the end that sent the Challenge.
    Server,
}

/// `GetAsymetricStartKey` (RFC 3079 §3.4), 16 bytes of it. A 40- or 56-bit
/// session uses the first 8.
///
/// The send key of one end is the receive key of the other: the client
/// sends with `Magic2` and receives with `Magic3`, the server the reverse,
/// as the constants' own text says, and as Linux pppd (`mppe_set_chapv2`,
/// called with `IsServer` set only when authenticating the peer) does.
pub fn get_asymmetric_start_key(master_key: &[u8; 16], is_send: bool, is_server: bool) -> [u8; 16] {
    let magic = if is_send == is_server {
        MPPE_MAGIC3
    } else {
        MPPE_MAGIC2
    };
    let mut h = Sha1::new();
    h.update(master_key);
    h.update(&SHS_PAD1);
    h.update(magic);
    h.update(&SHS_PAD2);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// The two master session keys of one end of the link (RFC 3079 §3.1–3.3,
/// `MasterSendKey` and `MasterReceiveKey`): 16 bytes each, of which a 40-
/// or 56-bit session uses the first 8.
#[derive(Clone, PartialEq, Eq)]
pub struct MppeStartKeys {
    /// What this end encrypts with: the other end's `recv`.
    pub send: [u8; 16],
    /// What this end decrypts with: the other end's `send`.
    pub recv: [u8; 16],
}

impl core::fmt::Debug for MppeStartKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Key material stays out of logs.
        f.debug_struct("MppeStartKeys").finish_non_exhaustive()
    }
}

/// The master send and receive keys for `role`.
///
/// RFC 3079 §3.1–3.3 spell the derivation out for the server alone
/// (`IsServer` is `TRUE` in each call), and its §3.5 samples follow suit:
/// their `SendStartKey` is the server's send key, which is the client's
/// receive key.
pub fn mppe_start_keys(master_key: &[u8; 16], role: Role) -> MppeStartKeys {
    let server = role == Role::Server;
    MppeStartKeys {
        send: get_asymmetric_start_key(master_key, true, server),
        recv: get_asymmetric_start_key(master_key, false, server),
    }
}

/// An MPPE session key strength (RFC 3078 §2, the L, M and S bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MppeStrength {
    /// 40-bit: an 8-byte key with its first three bytes fixed.
    Bits40,
    /// 56-bit: an 8-byte key with its first byte fixed.
    Bits56,
    /// 128-bit: a 16-byte key.
    Bits128,
}

impl MppeStrength {
    /// The key length in bytes: 8, or 16 for 128-bit.
    pub fn key_len(self) -> usize {
        match self {
            MppeStrength::Bits40 | MppeStrength::Bits56 => 8,
            MppeStrength::Bits128 => 16,
        }
    }
}

/// `GetNewKeyFromSHA` (RFC 3078 §7.3): SHA-1 over the start key and the
/// current session key, each padded, truncated to `out`'s length, which
/// must be no longer than either key.
pub fn get_new_key_from_sha(start_key: &[u8], session_key: &[u8], out: &mut [u8]) {
    let n = out.len();
    let mut h = Sha1::new();
    h.update(&start_key[..n]);
    h.update(&SHS_PAD1);
    h.update(&session_key[..n]);
    h.update(&SHS_PAD2);
    out.copy_from_slice(&h.finalize()[..n]);
}

/// Weaken a 40- or 56-bit key to its nominal strength by fixing its
/// leading bytes (RFC 3079 §3.1, §3.2; RFC 3078 §7.3 does the same after
/// each rekey). A 128-bit key is left alone.
pub fn reduce_session_key(key: &mut [u8], strength: MppeStrength) {
    match strength {
        MppeStrength::Bits40 => key[..3].copy_from_slice(&[0xd1, 0x26, 0x9e]),
        MppeStrength::Bits56 => key[0] = 0xd1,
        MppeStrength::Bits128 => {}
    }
}

/// The initial session key for one direction (RFC 3079 §3.1–3.3):
/// `GetNewKeyFromSHA` of the master key for that direction with itself,
/// reduced to `strength`. `start_key` is a [`MppeStartKeys`] field; the
/// result is [`MppeStrength::key_len`] bytes, the RC4 key.
pub fn mppe_initial_session_key(start_key: &[u8; 16], strength: MppeStrength) -> Vec<u8> {
    let mut key = vec![0u8; strength.key_len()];
    get_new_key_from_sha(start_key, start_key, &mut key);
    reduce_session_key(&mut key, strength);
    key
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

    /// RC4, only to check the RFC 3079 sample ciphertexts with: MPPE's
    /// cipher is out of scope here, and purecrypto has none.
    fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut st: Vec<u8> = (0..=255).collect();
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(st[i]).wrapping_add(key[i % key.len()]);
            st.swap(i, j as usize);
        }
        let (mut i, mut j) = (0u8, 0u8);
        data.iter()
            .map(|b| {
                i = i.wrapping_add(1);
                j = j.wrapping_add(st[i as usize]);
                st.swap(i as usize, j as usize);
                b ^ st[st[i as usize].wrapping_add(st[j as usize]) as usize]
            })
            .collect()
    }

    /// RFC 3079 §3.5's `SendStartKey128`, whose first 8 bytes are also its
    /// `SendStartKey40` and `SendStartKey56`.
    const SERVER_SEND_START: &str = "8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB";

    /// RFC 3079 §3.5.1–3.5.3, from the master key to the sample
    /// ciphertexts, for every strength.
    ///
    /// The samples give one direction: §3.1–3.3 derive the keys with
    /// `IsServer = TRUE`, so `SendStartKey` is the server's send key, and
    /// by the swap in `GetAsymetricStartKey` the client's receive key. The
    /// other direction has no sample; it is checked against the same
    /// pseudocode with the roles reversed, and against `Magic2` directly.
    #[test]
    fn rfc3079_known_answers() {
        let nt: [u8; 24] = arr(NT_RESP);
        let hh = hash_nt_password_hash(&nt_password_hash("clientPass"));
        let mk = mppe_master_key(&hh, &nt);
        assert_eq!(
            mk.to_vec(),
            hex("FD EC E3 71 7A 8C 83 8C B3 88 E5 27 AE 3C DD 31")
        );

        let server = mppe_start_keys(&mk, Role::Server);
        let client = mppe_start_keys(&mk, Role::Client);
        assert_eq!(server.send.to_vec(), hex(SERVER_SEND_START));
        assert_eq!(client.recv.to_vec(), hex(SERVER_SEND_START));
        // The unsampled direction: the client's send key is the server's
        // receive key, Magic2's digest, and not the sampled one.
        assert_eq!(client.send, server.recv);
        assert_ne!(client.send, server.send);
        let mut h = Sha1::new();
        h.update(&mk);
        h.update(&[0u8; 40]);
        h.update(
            b"On the client side, this is the send key; on the server side, it is the receive key.",
        );
        h.update(&[0xf2u8; 40]);
        assert_eq!(client.send[..], h.finalize()[..16]);
        // The RFC's four calls, by their flags.
        assert_eq!(get_asymmetric_start_key(&mk, true, true), server.send);
        assert_eq!(get_asymmetric_start_key(&mk, false, true), server.recv);
        assert_eq!(get_asymmetric_start_key(&mk, true, false), client.send);
        assert_eq!(get_asymmetric_start_key(&mk, false, false), client.recv);

        // Step 5 and the sample message of each section. §3.5.2 labels its
        // message `rc4(SendSessionKey40, ...)`, but it is the 56-bit key
        // that produces it, and its last byte is printed as 58 where RC4
        // gives B8 (PyCryptodome's ARC4 agrees; the RFC has no erratum
        // for it). The session key itself matches the RFC exactly.
        for (strength, session, cipher) in [
            (
                MppeStrength::Bits40,
                "D1 26 9E C4 9F A6 2E 3E",
                "92 91 37 91 7E 58 03 D6 68 D7 58 98",
            ),
            (
                MppeStrength::Bits56,
                "D1 5C 00 C4 9F A6 2E 3E",
                "3F 10 68 33 FA 44 8D A8 42 BC 57 B8",
            ),
            (
                MppeStrength::Bits128,
                "40 5C B2 24 7A 79 56 E6 E2 11 00 7A E2 7B 22 D4",
                "81 84 83 17 DF 68 84 62 72 FB 5A BE",
            ),
        ] {
            let key = mppe_initial_session_key(&server.send, strength);
            assert_eq!(key, hex(session), "{strength:?}");
            assert_eq!(mppe_initial_session_key(&client.recv, strength), key);
            assert_eq!(rc4(&key, b"test message"), hex(cipher), "{strength:?}");
        }
    }

    /// RFC 3079 §2.5.1 and §2.5.2 reduce one LM-derived key to 40 and 56
    /// bits, which checks the reduction on a key of its own.
    #[test]
    fn rfc3079_key_reduction() {
        let get_key = hex("d8 08 01 53 8c ec 4a 08");
        let mut k40 = get_key.clone();
        reduce_session_key(&mut k40, MppeStrength::Bits40);
        assert_eq!(k40, hex("d1 26 9e 53 8c ec 4a 08"));
        let mut k56 = get_key.clone();
        reduce_session_key(&mut k56, MppeStrength::Bits56);
        assert_eq!(k56, hex("d1 08 01 53 8c ec 4a 08"));
        let mut k128 = get_key.clone();
        reduce_session_key(&mut k128, MppeStrength::Bits128);
        assert_eq!(k128, get_key);
    }
}
