//! Tests for the IPsec client.
//!
//! The known-answer vectors were produced by an independent reference
//! written from RFC 2409/3947/4303 in Python with `hashlib`/`hmac` and pyca
//! `cryptography` (sharing no code with this module), and the MODP-1024
//! prime by evaluating RFC 2409's formula with a Machin computation of pi.
//! The exchange tests then run the client against a minimal PSK responder
//! written here, which derives its hashes with explicit PRF calls rather
//! than through `keys`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::consts::*;
use super::crypto::{CipherKey, Dh};
use super::esp::{EspIn, EspKeys, EspOut, ReplayWindow, parse_udp, udp_datagram};
use super::keys;
use super::payload::{self, Attr, Header, Proposal, Transform, build_chain, find, parse_chain};
use super::session::{decrypt_message, encrypted_message};
use super::*;
use crate::time::Instant;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn pattern(n: usize, a: usize, b: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * a + b) & 0xff) as u8).collect()
}

// --- known answers ----------------------------------------------------------

struct KatInputs {
    psk: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    gxy: Vec<u8>,
    gxi: Vec<u8>,
    gxr: Vec<u8>,
    sai_b: Vec<u8>,
    idii_b: Vec<u8>,
    idir_b: Vec<u8>,
}

fn kat_inputs() -> KatInputs {
    KatInputs {
        psk: b"test-psk-0123".to_vec(),
        ni: (0x10..0x30).collect(),
        nr: (0x40..0x60).collect(),
        cky_i: [1, 2, 3, 4, 5, 6, 7, 8],
        cky_r: [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
        gxy: pattern(256, 7, 3),
        gxi: pattern(256, 11, 1),
        gxr: pattern(256, 13, 5),
        sai_b: pattern(52, 3, 9),
        idii_b: vec![1, 0, 0, 0, 192, 168, 1, 10],
        idir_b: vec![1, 0, 0, 0, 203, 0, 113, 5],
    }
}

struct P1Kat {
    hash: HashAlg,
    key_len: usize,
    block: usize,
    skeyid: &'static str,
    d: &'static str,
    a: &'static str,
    e: &'static str,
    key: &'static str,
    iv: &'static str,
    hash_i: &'static str,
    hash_r: &'static str,
}

const SHA1_SKEYID: &str = "121ef8497dce459524491e2d326c04895a90b8c5";
const SHA1_D: &str = "653bd2c95e8f5f80a4c3bc531112617b1676021d";
const SHA1_A: &str = "ae2731dcd3f81b570990bcb97f2b55e73531872a";
const SHA1_E: &str = "eba3d6d9d34a4be2ba788a3f94edf16307a35aaa";
const SHA1_HI: &str = "b60d74f85dce62d302c195ca2f580741f2e7b1fd";
const SHA1_HR: &str = "5bdb9030fa25fc2a8e13ae648fa7cc2b13b8c5b1";
const SHA256_SKEYID: &str = "7c1610bdfa97d21478876051d263c92359c648dbe5be0d9c2691651939f7b6e5";
const SHA256_D: &str = "40abec3275ac188155e14517d06af41ef3ba33be153ba2567d6e95df477cc49d";
const SHA256_A: &str = "db9ef6d4f639169b2490758712d7541d6b713a03750076421e040d837018a4c0";
const SHA256_E: &str = "565650cf0a5bbcc768724ce6ae5570d9b62dcfca9dc95679c44b33a8d7d28e79";
const SHA256_HI: &str = "912889d4d1d69fda105839eae4e2b100ce975a379d8c02ba54f1bd98476c9121";
const SHA256_HR: &str = "12a0a067e780a176d931ab1a45d4e26892aac259ad2395d13a2c702f39872996";

const P1_KATS: &[P1Kat] = &[
    // 3DES with SHA-1: SKEYID_e (20 bytes) is stretched to 24.
    P1Kat {
        hash: HashAlg::Sha1,
        key_len: 24,
        block: 8,
        skeyid: SHA1_SKEYID,
        d: SHA1_D,
        a: SHA1_A,
        e: SHA1_E,
        key: "b5a74a820e149a2f573c648d62a93eae878bc0a4328e6019",
        iv: "8760a2cedc959fe8",
        hash_i: SHA1_HI,
        hash_r: SHA1_HR,
    },
    // AES-256 with SHA-1: two rounds of the Appendix B expansion.
    P1Kat {
        hash: HashAlg::Sha1,
        key_len: 32,
        block: 16,
        skeyid: SHA1_SKEYID,
        d: SHA1_D,
        a: SHA1_A,
        e: SHA1_E,
        key: "b5a74a820e149a2f573c648d62a93eae878bc0a4328e6019762c4bf146b5f413",
        iv: "8760a2cedc959fe8d75a1426999b6680",
        hash_i: SHA1_HI,
        hash_r: SHA1_HR,
    },
    // AES-128 with SHA-256: SKEYID_e is cut, not stretched.
    P1Kat {
        hash: HashAlg::Sha256,
        key_len: 16,
        block: 16,
        skeyid: SHA256_SKEYID,
        d: SHA256_D,
        a: SHA256_A,
        e: SHA256_E,
        key: "565650cf0a5bbcc768724ce6ae5570d9",
        iv: "ccc4a9aac1d393264c2a83baf3777411",
        hash_i: SHA256_HI,
        hash_r: SHA256_HR,
    },
    P1Kat {
        hash: HashAlg::Sha256,
        key_len: 32,
        block: 16,
        skeyid: SHA256_SKEYID,
        d: SHA256_D,
        a: SHA256_A,
        e: SHA256_E,
        key: "565650cf0a5bbcc768724ce6ae5570d9b62dcfca9dc95679c44b33a8d7d28e79",
        iv: "ccc4a9aac1d393264c2a83baf3777411",
        hash_i: SHA256_HI,
        hash_r: SHA256_HR,
    },
];

#[test]
fn phase1_key_derivation_known_answers() {
    let k = kat_inputs();
    for kat in P1_KATS {
        let skeyid = keys::skeyid_psk(kat.hash, &k.psk, &k.ni, &k.nr);
        assert_eq!(skeyid, hex(kat.skeyid));
        let p1 = keys::derive_phase1(kat.hash, skeyid, &k.gxy, &k.cky_i, &k.cky_r, kat.key_len);
        assert_eq!(p1.skeyid_d, hex(kat.d), "{:?}", kat.hash);
        assert_eq!(p1.skeyid_a, hex(kat.a));
        assert_eq!(p1.skeyid_e, hex(kat.e));
        assert_eq!(p1.enc_key, hex(kat.key), "{:?}/{}", kat.hash, kat.key_len);
        assert_eq!(
            keys::phase1_iv(kat.hash, &k.gxi, &k.gxr, kat.block),
            hex(kat.iv)
        );
        let hi = keys::hash_i(
            kat.hash, &p1.skeyid, &k.gxi, &k.gxr, &k.cky_i, &k.cky_r, &k.sai_b, &k.idii_b,
        );
        assert_eq!(hi, hex(kat.hash_i));
        let hr = keys::hash_r(
            kat.hash, &p1.skeyid, &k.gxi, &k.gxr, &k.cky_i, &k.cky_r, &k.sai_b, &k.idir_b,
        );
        assert_eq!(hr, hex(kat.hash_r));
    }
}

#[test]
fn quick_mode_keymat_known_answers() {
    let k = kat_inputs();
    let gqm = pattern(256, 17, 9);
    let d1 = hex(SHA1_D);
    let d256 = hex(SHA256_D);
    assert_eq!(
        keys::qm_keymat(
            HashAlg::Sha1,
            &d1,
            None,
            PROTO_ESP,
            0x12345678,
            &k.ni,
            &k.nr,
            64
        ),
        hex(
            "1d472263856d9c53a1d1a3e93e7d3f7fee7c1a85c07d95122e419bdc8cebea97e8271f9908ed6803a0f23ec578f66d034fbbc5fff847c47e416aa3fab9118dac"
        )
    );
    assert_eq!(
        keys::qm_keymat(
            HashAlg::Sha1,
            &d1,
            Some(&gqm),
            PROTO_ESP,
            0x12345678,
            &k.ni,
            &k.nr,
            64
        ),
        hex(
            "193162789edc0e7a716c946833b58d63e8992e8b9ed10ab30d55cee8584722ad16b11a006ac46446998a2ee821430c11e063443a034785d800e2d0d8b6e77f7f"
        )
    );
    assert_eq!(
        keys::qm_keymat(
            HashAlg::Sha256,
            &d256,
            None,
            PROTO_ESP,
            0x12345678,
            &k.ni,
            &k.nr,
            36
        ),
        hex("970682546abb0e78b5dd73c39022eec7fa9fe3f6ca26cac717ffe9c5a4a2c7a2d9713cdb")
    );
}

/// The NAT-D hash strongSwan 5.9.13 expected for itself in Aggressive Mode
/// message 3, from its debug log: it hashes the NAT-T port the message
/// arrived on, not 500.
#[test]
fn natd_aggressive_mode_strongswan_capture() {
    let cky_i = [0x00, 0x12, 0x67, 0x01, 0xa1, 0xe3, 0xad, 0xe6];
    let cky_r = [0x4e, 0xa6, 0x95, 0x29, 0x16, 0x89, 0x19, 0x57];
    assert_eq!(
        keys::natd_hash(
            HashAlg::Sha1,
            &cky_i,
            &cky_r,
            "10.99.0.2:4500".parse().unwrap()
        ),
        hex("55f60da53e4540f1eb6241d9fa9598674c210f73")
    );
}

#[test]
fn natd_and_phase2_iv_known_answers() {
    let k = kat_inputs();
    assert_eq!(
        keys::natd_hash(
            HashAlg::Sha1,
            &k.cky_i,
            &k.cky_r,
            "198.51.100.7:500".parse().unwrap()
        ),
        hex("c976c162c65968d5db6d65c0be81abc67f5b937e")
    );
    assert_eq!(
        keys::natd_hash(
            HashAlg::Sha256,
            &k.cky_i,
            &k.cky_r,
            "[2001:db8::1]:4500".parse().unwrap()
        ),
        hex("f26bded36c9c6218f5e43c19352fb1c2561482db7b298a81f617ff223923e39e")
    );
    assert_eq!(
        keys::phase2_iv(HashAlg::Sha1, &hex("0011223344556677"), 0xdeadbeef, 8),
        hex("971bc852b4f03dab")
    );
    let last: Vec<u8> = (0..16).collect();
    assert_eq!(
        keys::phase2_iv(HashAlg::Sha256, &last, 0x01020304, 16),
        hex("76e6a0745829ba68200a947256cd8438")
    );
}

#[test]
fn natt_vendor_ids_are_md5_of_their_names() {
    use purecrypto::hash::md5;
    assert_eq!(md5(b"RFC 3947"), VID_NATT_RFC3947);
    assert_eq!(md5(b"draft-ietf-ipsec-nat-t-ike-03"), VID_NATT_DRAFT_03);
    assert_eq!(md5(b"draft-ietf-ipsec-nat-t-ike-02\n"), VID_NATT_DRAFT_02N);
    assert_eq!(md5(b"draft-ietf-ipsec-nat-t-ike-02"), VID_NATT_DRAFT_02);
}

#[test]
fn modp1024_prime_matches_rfc2409_formula() {
    let want = hex(concat!(
        "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74",
        "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437",
        "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
        "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff"
    ));
    assert_eq!(super::crypto::modp1024_prime(), &want[..]);
}

/// An RNG that hands out a fixed byte string, for pinning a DH exponent.
fn fixed_rng(bytes: Vec<u8>) -> impl FnMut(&mut [u8]) {
    move |b: &mut [u8]| b.copy_from_slice(&bytes[..b.len()])
}

#[test]
fn diffie_hellman_known_answers() {
    let mut x = vec![0x80 | 0x15];
    x.extend(pattern(31, 5, 2));
    let mut y = vec![0x80 | 0x2a];
    y.extend(pattern(31, 9, 4));
    let cases = [
        (
            DhGroup::Modp1024,
            "fb91bada475e98a4f88204c304ebf3eaa0feffa14a159f28fa9833d102c05f8c6886338f1007257b26c9036d8ba698ec22e4448c9d0538691f9f54e35b719200b5e6a8fa9b8d83c267f295649b1920b34769d179aff640bf81135f042dce10b69d8e1197d2e0730a92f5e6dc7155724d8785bc72954506d10966c235d48d6622",
            "c5955ec6952d8fddf419558d70b1e4916108427dbc9b026b067b533cd133c71e5eb3b4a96138956e7cdd21c6f4c5eb4ffa94e3b23111262127930287f913ad09720d67b5547caca3138c00ad85015e6eb59c2a040f2df09b54b957a64423506c018c4ffc4ba8e2a9b8e75a9382c8602dab3bc23175721c23eb9158236786d085",
            "8a5fe6c2526377fe49dc42dea90d114cba85ea83db023740bf59d1440b0997f3272a11ea16880d3b874922cc79b76924171e90f8b94217ced7fe66a239e7455e47a3f7b061b16e506a7770ac530b999e471586685a2058446019bea10cd1903a3d2ef9165febff8eb31432012c97f584a3ba1b7528c56c6f0bcba361194ddc4e",
        ),
        (
            DhGroup::Modp2048,
            "199bf04f7c445ea5a8b1f6b1d67f78888cc5f2c19c40428831be85ac2441b698e92bc569e8e0880df9aedc70734c5446dc5a6dfc97311851f65a232ee360198bb6974650be494481b8b4c35c6f78dd87fe668c5f01a97d223f2201c296ffc5ad28b71c63702ba6ce25c01f48ebdb92c88cdc6a772ba7e481f4ff8581df2b3db6f46b8f9ac8b38876770d5d5df10b8b2ff26233456ae824407380cfc2ce43e3ddf358586ed2ef1f85ef2e86cbbe1a41b1b61b2f495e92bb6fb5726a2e2ef81bd1b081b0bc33fa41f10425b2c202b41b622207ad21df99a61030f4396ff17ea8fb8d79b837cbdfc61334f2f4e35a25c054881cef096eaf421396ffaf0b3c0c0631",
            "587f5cbaa9d29979ade3cd43276d06f41962dc4241c23620efc261f82b3ece48d35cf7220cb7f34783b4ceff5e32e860edc1092556cd679ccd340ff9bbf419606fd2fd6c1626a441e205f1c8f2c072ac04b5ccd2ae600282424bf27f7c3e5d953e050cf780fc4d89530e9cb089df7f097f1b8e249714e04c7b6074116b1b1b70782121f74081b2c1ae91f38c8b3d610b91b10ce3d8c9fd2b1b8ae32643ddf22567a5c4c118f4ddad397a4f49b11c9b68f3517232d9f8c69ae232c583590fbed4c70fc3bfa00acbb27e8735e70d22b22fe311a4cb8a1f91496d6c96a7b2c72d7cfd4ea5ada879af302221a535922cbe1f3bc979c53806fb71d5dfb35717c7ec2f",
            "fd7a3ca55f6ee3aed8b74600a0517a1ab38e9bbf3174252dae1e7cd8b43a2cc92b57ae77d9ce3ab862c50acc1f745e248bb35125c947c5a3201199c94778186f2e1a6928f1dfbe9e0f49f60b062e6957225ab3a2ac1ea9549bdf769f5a801cb5a99ce6009aa35e9a3f3d35d1f1e515a919509a86cc96f7eb3217808bdbce21dea5028ec208a5723d8b7c0a1cc16d4cdc27d76f63453857b63c24b08d12843fd68c9ed0b7a7a95f1e486ab6e468327d198f875f4c8f002f0320b2f7234652373f73c52593c5738154db004085109cefe7dc295686ae493035e19f5339e4815c81e0edb6eec1bb0df63eddabca30512994dabab7782623133df4b951f4287a1eee",
        ),
    ];
    for (group, gx, gy, gxy) in cases {
        let a = Dh::generate(group, &mut fixed_rng(x.clone())).unwrap();
        assert_eq!(a.public(), &hex(gx)[..], "{group:?}");
        let b = Dh::generate(group, &mut fixed_rng(y.clone())).unwrap();
        assert_eq!(b.public(), &hex(gy)[..]);
        assert_eq!(a.shared(b.public()).unwrap(), hex(gxy));
        assert_eq!(b.shared(a.public()).unwrap(), hex(gxy));
        // Wrong width and degenerate values are refused.
        assert!(a.shared(&hex(gy)[1..]).is_err());
        let mut one = vec![0u8; hex(gy).len()];
        *one.last_mut().unwrap() = 1;
        assert!(a.shared(&one).is_err());
    }
}

/// The inner datagram of the ESP vectors: UDP 1701 -> 1701, "hello l2tp".
fn kat_udp() -> Vec<u8> {
    let mut v = vec![0x06, 0xa5, 0x06, 0xa5, 0x00, 0x12, 0x00, 0x00];
    v.extend_from_slice(b"hello l2tp");
    v
}

#[test]
fn esp_known_answers() {
    let udp = kat_udp();
    assert_eq!(
        udp_datagram(
            Ipv4Addr::new(192, 168, 1, 10).into(),
            Ipv4Addr::new(203, 0, 113, 5).into(),
            1701,
            1701,
            b"hello l2tp"
        )
        .unwrap(),
        udp
    );

    // AES-128-CBC + HMAC-SHA1-96.
    let mut km: Vec<u8> = (0..16).collect();
    km.extend(0x20..0x34);
    let keys = EspKeys::from_keymat(Cipher::Aes128Cbc, Integrity::HmacSha1_96, &km).unwrap();
    let mut out = EspOut::new(0xC0FFEE01, keys.clone());
    let iv: Vec<u8> = (0xA0..0xB0).collect();
    let pkt = out.seal(IPPROTO_UDP, &udp, &iv).unwrap();
    let want = hex(
        "c0ffee0100000001a0a1a2a3a4a5a6a7a8a9aaabacadaeaf1e9932e6517247d40450d2328f99598b48be829ae018116156c10b492d38f1f61b3d4a815bfc30f81916bbeb",
    );
    assert_eq!(pkt, want);
    let mut inp = EspIn::new(0xC0FFEE01, keys);
    let (next, inner) = inp.open(&want).unwrap();
    assert_eq!((next, &inner[..]), (IPPROTO_UDP, &udp[..]));
    assert_eq!(
        parse_udp(next, &inner),
        Some((1701, 1701, &b"hello l2tp"[..]))
    );

    // 3DES-CBC + HMAC-SHA2-256-128, sequence number 7.
    let mut km: Vec<u8> = (0x30..0x48).collect();
    km.extend(0x50..0x70);
    let keys = EspKeys::from_keymat(Cipher::TripleDesCbc, Integrity::HmacSha256_128, &km).unwrap();
    let mut out = EspOut::new(0x0F00, keys.clone());
    let iv: Vec<u8> = (0xC0..0xC8).collect();
    let mut pkt = Vec::new();
    for _ in 0..7 {
        pkt = out.seal(IPPROTO_UDP, &udp, &iv).unwrap();
    }
    let want = hex(
        "00000f0000000007c0c1c2c3c4c5c6c7a5bf246af16e6d49c2d858c702c83408b0fd81cb0842b6ec417678c1da0f180dbdb18c0f8f027188",
    );
    assert_eq!(pkt, want);
    let mut inp = EspIn::new(0x0F00, keys);
    assert_eq!(inp.open(&want).unwrap().1, udp);
}

#[test]
fn encrypted_main_mode_message_known_answer() {
    let k = kat_inputs();
    let kat = &P1_KATS[0];
    let enc = CipherKey::new(Cipher::TripleDesCbc, &hex(kat.key)).unwrap();
    let mut iv = hex(kat.iv);
    let hi = hex(kat.hash_i);
    let chain = build_chain(&[(PL_ID, &k.idii_b), (PL_HASH, &hi)]).unwrap();
    let msg = encrypted_message(k.cky_i, k.cky_r, EXCH_MAIN, 0, chain, &enc, &mut iv).unwrap();
    assert_eq!(
        msg,
        hex(
            "01020304050607081112131415161718051002010000000000000044b64485d9ff9d97b4a918f27bbf7c620542913b82cfb657874d10995637e9ef034b4c21e76fded0a4"
        )
    );
    assert_eq!(iv, hex("4b4c21e76fded0a4"));
    let (pt, next) = decrypt_message(&msg, &enc, &hex(kat.iv)).unwrap();
    assert_eq!(next, iv);
    let chain = parse_chain(PL_ID, &pt).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1].body, &hi[..]);
}

// --- codec ------------------------------------------------------------------

#[test]
fn sa_payload_encoding_matches_rfc_layout() {
    // One ISAKMP proposal, one transform: AES-128, SHA-1, PSK, group 14,
    // 28800 seconds (fits TV form).
    let sa = payload::encode_sa(&[Proposal {
        num: 1,
        protocol: PROTO_ISAKMP,
        spi: vec![],
        transforms: vec![Transform {
            num: 1,
            id: KEY_IKE,
            attrs: vec![
                Attr::new(P1_ENC, 7),
                Attr::new(P1_KEY_LEN, 128),
                Attr::new(P1_HASH, 2),
                Attr::new(P1_AUTH, 1),
                Attr::new(P1_GROUP, 14),
                Attr::new(P1_LIFE_TYPE, 1),
                Attr::new(P1_LIFE_DURATION, 28800),
            ],
        }],
    }])
    .unwrap();
    #[rustfmt::skip]
    let want = [
        0, 0, 0, 1,             // DOI: IPsec
        0, 0, 0, 1,             // situation: identity only
        0, 0, 0, 44,            // proposal: last, length 4 + 4 + 36
        1, 1, 0, 1,             // #1, PROTO_ISAKMP, no SPI, 1 transform
        0, 0, 0, 36,            // transform: last, length 4 + 4 + 7 * 4
        1, 1, 0, 0,             // #1, KEY_IKE
        0x80, 1, 0, 7,          // encryption: AES-CBC
        0x80, 14, 0, 128,       // key length
        0x80, 2, 0, 2,          // hash: SHA
        0x80, 3, 0, 1,          // auth: PSK
        0x80, 4, 0, 14,         // group 14
        0x80, 11, 0, 1,         // life type: seconds
        0x80, 12, 0x70, 0x80,   // 28800
    ];
    assert_eq!(sa, want);
    let back = payload::parse_sa(&sa).unwrap();
    assert_eq!(back[0].transforms[0].attr(P1_GROUP), Some(14));
}

#[test]
fn long_attributes_use_tlv_form() {
    let mut out = Vec::new();
    payload::encode_attrs(&[Attr::new(P2_LIFE_DURATION, 86400 * 2)], &mut out);
    assert_eq!(out, [0x00, 0x02, 0x00, 0x04, 0x00, 0x02, 0xA3, 0x00]);
    assert_eq!(
        payload::parse_attrs(&out).unwrap(),
        [Attr::new(P2_LIFE_DURATION, 172800)]
    );
    // A value wider than eight bytes is refused rather than truncated.
    assert!(payload::parse_attrs(&[0, 2, 0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    // Truncated forms.
    assert!(payload::parse_attrs(&[0x80, 1, 0]).is_err());
    assert!(payload::parse_attrs(&[0, 2, 0, 4, 1]).is_err());
}

#[test]
fn payload_chain_bounds() {
    let (first, bytes) = build_chain(&[(PL_NONCE, b"abc"), (PL_VID, b"")]).unwrap();
    assert_eq!(first, PL_NONCE);
    assert_eq!(bytes, [PL_VID, 0, 0, 7, b'a', b'b', b'c', 0, 0, 0, 4]);
    let chain = parse_chain(first, &bytes).unwrap();
    assert_eq!((chain[0].start, chain[0].end, chain[1].end), (0, 7, 11));
    // Trailing bytes are padding.
    let mut padded = bytes.clone();
    padded.extend([0, 0, 0]);
    assert_eq!(parse_chain(first, &padded).unwrap().len(), 2);
    // A length past the end, or below the header size, is malformed.
    let mut bad = bytes.clone();
    bad[3] = 50;
    assert!(parse_chain(first, &bad).is_err());
    bad[3] = 3;
    assert!(parse_chain(first, &bad).is_err());
    assert!(parse_chain(first, &bytes[..9]).is_err());
    assert!(Header::parse(&[0u8; 27]).is_err());
}

#[test]
fn notify_and_delete_roundtrip() {
    let n = payload::encode_notify(PROTO_ISAKMP, N_DPD_R_U_THERE, &[7; 16], &[0, 0, 0, 9]);
    let p = payload::parse_notify(&n).unwrap();
    assert_eq!(
        (p.protocol, p.kind, p.spi, p.data),
        (PROTO_ISAKMP, N_DPD_R_U_THERE, vec![7; 16], vec![0, 0, 0, 9])
    );
    let d = payload::encode_delete(PROTO_ESP, &[&[1, 2, 3, 4], &[5, 6, 7, 8]]);
    assert_eq!(d, [0, 0, 0, 1, 3, 4, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8]);
    let p = payload::parse_delete(&d).unwrap();
    assert_eq!(p.spis, vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);
    assert!(payload::parse_delete(&d[..12]).is_err());
}

// --- ESP --------------------------------------------------------------------

#[test]
fn replay_window() {
    let mut w = ReplayWindow::default();
    assert!(!w.check(0));
    for s in [1, 2, 5, 4] {
        assert!(w.check(s));
        w.accept(s);
    }
    assert!(!w.check(5) && !w.check(4) && !w.check(1));
    assert!(w.check(3));
    w.accept(200);
    // 200 - 128 = 72 is the oldest still tracked.
    assert!(!w.check(72));
    assert!(w.check(73));
    assert!(!w.check(200));
    w.accept(73);
    assert!(!w.check(73));
    // A jump past the whole window clears it.
    w.accept(1000);
    assert!(w.check(999) && !w.check(1000) && !w.check(872));
    w.accept(u32::MAX);
    assert!(!w.check(u32::MAX) && w.check(u32::MAX - 1));
}

fn esp_pair() -> (EspOut, EspIn) {
    let km = pattern(64, 3, 1);
    let k = EspKeys::from_keymat(Cipher::Aes256Cbc, Integrity::HmacSha256_128, &km).unwrap();
    (EspOut::new(0x1234, k.clone()), EspIn::new(0x1234, k))
}

#[test]
fn esp_rejects_tampering_and_replay() {
    let (mut out, mut inp) = esp_pair();
    let iv = [9u8; 16];
    for len in [0usize, 1, 13, 14, 15, 16, 17, 1400] {
        let data = pattern(len, 5, 1);
        let p = out.seal(IPPROTO_UDP, &data, &iv).unwrap();
        // Payload + pad + 2 trailer bytes fill whole blocks.
        assert_eq!((p.len() - 8 - 16 - 16) % 16, 0);
        assert_eq!(inp.open(&p).unwrap().1, data);
        assert!(inp.open(&p).is_err(), "replayed");
    }
    let p = out.seal(IPPROTO_UDP, b"x", &iv).unwrap();
    for i in [0, 5, 10, 30, p.len() - 1] {
        let mut bad = p.clone();
        bad[i] ^= 1;
        assert!(inp.open(&bad).is_err(), "byte {i}");
    }
    // The forgeries did not consume the sequence number.
    assert!(inp.open(&p).is_ok());
    assert!(inp.open(&p[..20]).is_err());
}

// --- a minimal responder ----------------------------------------------------

const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 500);
const SERVER_NATT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 4500);
const CLIENT_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
/// The client as the server sees it, through a NAT.
const CLIENT_SEEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 61000);

fn counter_rng(seed: u8) -> Box<dyn FnMut(&mut [u8]) + Send> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seed);
    Box::new(move |b: &mut [u8]| {
        for x in b.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *x = state as u8;
        }
    })
}

struct RespQm {
    iv: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    my_spi: u32,
    peer_spi: u32,
    cipher: Cipher,
    integ: Integrity,
    gxy: Option<Vec<u8>>,
    /// We started this exchange (a server-side rekey).
    initiator: bool,
}

/// What the responder saw, for assertions.
#[derive(Default, Debug)]
pub(crate) struct Seen {
    natd_remote_ok: bool,
    natd_local_mismatch: bool,
    initial_contact: bool,
    mm5_on_natt: bool,
    qm_ids: Vec<payload::IdPayload>,
    nat_oa: usize,
    encap: Vec<u64>,
    pub(crate) udp: Vec<(u16, u16, Vec<u8>)>,
    pub(crate) deletes: Vec<(u8, Vec<Vec<u8>>)>,
    dpd_acks: Vec<u32>,
    dpd_probes: Vec<u32>,
    keepalives: usize,
    am3_encrypted: bool,
    main_modes: usize,
    /// Informational messages under an ISAKMP SA we no longer hold.
    stale_info: usize,
}

pub(crate) struct Responder {
    psk: Vec<u8>,
    rfc: bool,
    natt_vid: bool,
    dpd_vid: bool,
    silent: bool,
    pfs_group: Option<DhGroup>,
    /// Answer Quick Mode with this error notify instead.
    refuse_qm: Option<u16>,
    rng: Box<dyn FnMut(&mut [u8]) + Send>,
    cky_i: [u8; 8],
    cky_r: [u8; 8],
    hash: HashAlg,
    cipher: Cipher,
    group: DhGroup,
    sa_i_b: Vec<u8>,
    dh: Option<Dh>,
    ke_i: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    skeyid: Vec<u8>,
    skeyid_d: Vec<u8>,
    skeyid_a: Vec<u8>,
    enc: Option<CipherKey>,
    iv: Vec<u8>,
    established: bool,
    qms: HashMap<u32, RespQm>,
    esp_in: Vec<EspIn>,
    esp_out: Option<EspOut>,
    esp_block: usize,
    pub(crate) seen: Seen,
}

fn natt_frame(mut msg: Vec<u8>) -> Vec<u8> {
    msg.splice(0..0, [0, 0, 0, 0]);
    msg
}

impl Responder {
    pub(crate) fn new(psk: &[u8]) -> Self {
        Responder {
            psk: psk.to_vec(),
            rfc: true,
            natt_vid: true,
            dpd_vid: true,
            silent: false,
            pfs_group: None,
            refuse_qm: None,
            rng: counter_rng(200),
            cky_i: [0; 8],
            cky_r: [0; 8],
            hash: HashAlg::Sha1,
            cipher: Cipher::Aes128Cbc,
            group: DhGroup::Modp2048,
            sa_i_b: vec![],
            dh: None,
            ke_i: vec![],
            ni: vec![],
            nr: vec![],
            skeyid: vec![],
            skeyid_d: vec![],
            skeyid_a: vec![],
            enc: None,
            iv: vec![],
            established: false,
            qms: HashMap::new(),
            esp_in: vec![],
            esp_out: None,
            esp_block: 16,
            seen: Seen::default(),
        }
    }

    fn random(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        (self.rng)(&mut v);
        v
    }

    fn prf(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        self.hash.prf(key, parts)
    }

    /// Handle one datagram; returns `(to_natt_port, datagram)` replies.
    pub(crate) fn handle(&mut self, natt: bool, data: &[u8]) -> Vec<(bool, Vec<u8>)> {
        if self.silent {
            return vec![];
        }
        let msg = if natt {
            if data == [0xFF] {
                self.seen.keepalives += 1;
                return vec![];
            }
            if data[..4] != [0, 0, 0, 0] {
                self.esp(data);
                return vec![];
            }
            &data[4..]
        } else {
            data
        };
        let hdr = Header::parse(msg).expect("valid ISAKMP header");
        let replies = match hdr.exchange {
            EXCH_MAIN => self.main_mode(natt, &hdr, msg),
            EXCH_AGGRESSIVE => self.aggressive(natt, &hdr, msg),
            EXCH_QUICK => self.quick(&hdr, msg),
            EXCH_INFO => self.info(&hdr, msg),
            x => panic!("unexpected exchange {x}"),
        };
        replies
            .into_iter()
            .map(|m| {
                if natt {
                    (true, natt_frame(m))
                } else {
                    (false, m)
                }
            })
            .collect()
    }

    fn choose_p1(&mut self, sa_body: &[u8]) -> Transform {
        let props = payload::parse_sa(sa_body).unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].protocol, PROTO_ISAKMP);
        let t = props[0].transforms[0].clone();
        self.hash = HashAlg::from_ike_id(t.attr(P1_HASH).unwrap() as u16).unwrap();
        self.group = DhGroup::from_ike_id(t.attr(P1_GROUP).unwrap() as u16).unwrap();
        self.cipher = match (t.attr(P1_ENC).unwrap() as u16, t.attr(P1_KEY_LEN)) {
            (P1_ENC_AES, Some(128)) => Cipher::Aes128Cbc,
            (P1_ENC_AES, Some(256)) => Cipher::Aes256Cbc,
            (P1_ENC_3DES, None) => Cipher::TripleDesCbc,
            x => panic!("unexpected cipher {x:?}"),
        };
        assert_eq!(t.attr(P1_AUTH), Some(1));
        self.sa_i_b = sa_body.to_vec();
        t
    }

    fn vids(&self) -> Vec<&'static [u8]> {
        let mut v: Vec<&'static [u8]> = vec![];
        if self.natt_vid {
            v.push(if self.rfc {
                &VID_NATT_RFC3947
            } else {
                &VID_NATT_DRAFT_02N
            });
        }
        if self.dpd_vid {
            v.push(&VID_DPD);
        }
        v
    }

    fn natd(&self) -> u8 {
        if self.rfc { PL_NATD_RFC } else { PL_NATD_DRAFT }
    }

    fn check_natd(&mut self, chain: &[payload::Payload<'_>], server: SocketAddr) {
        let natd: Vec<_> = chain.iter().filter(|p| p.kind == self.natd()).collect();
        assert_eq!(natd.len(), 2, "two NAT-D payloads");
        let remote = keys::natd_hash(self.hash, &self.cky_i, &self.cky_r, server);
        let local = keys::natd_hash(self.hash, &self.cky_i, &self.cky_r, CLIENT_SEEN);
        self.seen.natd_remote_ok = natd[0].body == &remote[..];
        self.seen.natd_local_mismatch = natd[1].body != &local[..];
    }

    fn derive(&mut self, ke_i: &[u8], ni: &[u8]) {
        let dh = Dh::generate(self.group, &mut self.rng).unwrap();
        let gxy = dh.shared(ke_i).unwrap();
        self.ke_i = ke_i.to_vec();
        self.ni = ni.to_vec();
        self.nr = self.random(24);
        self.skeyid = self.prf(&self.psk, &[&self.ni, &self.nr]);
        let (ci, cr) = (self.cky_i, self.cky_r);
        self.skeyid_d = self.prf(&self.skeyid, &[&gxy, &ci, &cr, &[0]]);
        self.skeyid_a = self.prf(&self.skeyid, &[&self.skeyid_d, &gxy, &ci, &cr, &[1]]);
        let e = self.prf(&self.skeyid, &[&self.skeyid_a, &gxy, &ci, &cr, &[2]]);
        let key = keys::cipher_key(self.hash, &e, self.cipher.key_len());
        self.enc = Some(CipherKey::new(self.cipher, &key).unwrap());
        let mut iv = self.hash.digest(&[ke_i, dh.public()]);
        iv.truncate(self.cipher.block_len());
        self.iv = iv;
        self.dh = Some(dh);
    }

    fn gxr(&self) -> Vec<u8> {
        self.dh.as_ref().unwrap().public().to_vec()
    }

    fn id_r(&self) -> Vec<u8> {
        payload::encode_addr_id(SERVER.ip(), 0, 0)
    }

    fn hash_r(&self, id_r: &[u8]) -> Vec<u8> {
        let gxr = self.gxr();
        self.prf(
            &self.skeyid,
            &[
                &gxr,
                &self.ke_i,
                &self.cky_r,
                &self.cky_i,
                &self.sa_i_b,
                id_r,
            ],
        )
    }

    fn check_hash_i(&self, chain: &[payload::Payload<'_>]) -> bool {
        let id = find(chain, PL_ID).unwrap().body;
        let h = find(chain, PL_HASH).unwrap().body;
        let gxr = self.gxr();
        let want = self.prf(
            &self.skeyid,
            &[&self.ke_i, &gxr, &self.cky_i, &self.cky_r, &self.sa_i_b, id],
        );
        h == &want[..]
    }

    fn plain(&self, exch: u8, payloads: &[(u8, &[u8])]) -> Vec<u8> {
        let (next, body) = build_chain(payloads).unwrap();
        let mut out = vec![];
        Header {
            cky_i: self.cky_i,
            cky_r: self.cky_r,
            next,
            exchange: exch,
            flags: 0,
            mid: 0,
            len: (HEADER_LEN + body.len()) as u32,
        }
        .write(&mut out);
        out.extend(body);
        out
    }

    fn main_mode(&mut self, natt: bool, hdr: &Header, msg: &[u8]) -> Vec<Vec<u8>> {
        if hdr.flags & FLAG_ENCRYPTED == 0 {
            let chain = parse_chain(hdr.next, &msg[HEADER_LEN..]).unwrap();
            if hdr.cky_r == [0; 8] {
                // Message 1.
                self.seen.main_modes += 1;
                self.established = false;
                self.cky_i = hdr.cky_i;
                self.cky_r = self.random(8).try_into().unwrap();
                let t = self.choose_p1(find(&chain, PL_SA).unwrap().body);
                let sa = payload::encode_sa(&[Proposal {
                    num: 1,
                    protocol: PROTO_ISAKMP,
                    spi: vec![],
                    transforms: vec![t],
                }])
                .unwrap();
                let vids = self.vids();
                let mut pl: Vec<(u8, &[u8])> = vec![(PL_SA, &sa)];
                pl.extend(vids.iter().map(|v| (PL_VID, *v)));
                return vec![self.plain(EXCH_MAIN, &pl)];
            }
            // Message 3.
            let ke = find(&chain, PL_KE).unwrap().body.to_vec();
            let ni = find(&chain, PL_NONCE).unwrap().body.to_vec();
            self.check_natd(&chain, SERVER);
            self.derive(&ke, &ni);
            let (a, b) = (
                keys::natd_hash(self.hash, &self.cky_i, &self.cky_r, CLIENT_SEEN),
                keys::natd_hash(self.hash, &self.cky_i, &self.cky_r, SERVER),
            );
            let (gxr, nr, natd) = (self.gxr(), self.nr.clone(), self.natd());
            return vec![self.plain(
                EXCH_MAIN,
                &[(PL_KE, &gxr), (PL_NONCE, &nr), (natd, &a), (natd, &b)],
            )];
        }
        // Message 5.
        self.seen.mm5_on_natt = natt;
        let enc = self.enc.clone().unwrap();
        let (pt, iv) = decrypt_message(msg, &enc, &self.iv).unwrap();
        self.iv = iv;
        let chain = parse_chain(hdr.next, &pt).unwrap();
        assert!(self.check_hash_i(&chain), "HASH_I verifies");
        self.seen.initial_contact = chain.iter().any(|p| {
            p.kind == PL_NOTIFY && payload::parse_notify(p.body).unwrap().kind == N_INITIAL_CONTACT
        });
        let id = self.id_r();
        let h = self.hash_r(&id);
        let chain = build_chain(&[(PL_ID, &id), (PL_HASH, &h)]).unwrap();
        let out = encrypted_message(
            self.cky_i,
            self.cky_r,
            EXCH_MAIN,
            0,
            chain,
            &enc,
            &mut self.iv,
        )
        .unwrap();
        self.established = true;
        vec![out]
    }

    fn aggressive(&mut self, natt: bool, hdr: &Header, msg: &[u8]) -> Vec<Vec<u8>> {
        if hdr.cky_r == [0; 8] {
            let chain = parse_chain(hdr.next, &msg[HEADER_LEN..]).unwrap();
            self.cky_i = hdr.cky_i;
            self.cky_r = self.random(8).try_into().unwrap();
            let t = self.choose_p1(find(&chain, PL_SA).unwrap().body);
            let ke = find(&chain, PL_KE).unwrap().body.to_vec();
            let ni = find(&chain, PL_NONCE).unwrap().body.to_vec();
            self.derive(&ke, &ni);
            let sa = payload::encode_sa(&[Proposal {
                num: 1,
                protocol: PROTO_ISAKMP,
                spi: vec![],
                transforms: vec![t],
            }])
            .unwrap();
            let id = self.id_r();
            let h = self.hash_r(&id);
            let (a, b) = (
                keys::natd_hash(self.hash, &self.cky_i, &self.cky_r, CLIENT_SEEN),
                keys::natd_hash(self.hash, &self.cky_i, &self.cky_r, SERVER),
            );
            let (gxr, nr, natd, vids) = (self.gxr(), self.nr.clone(), self.natd(), self.vids());
            let mut pl: Vec<(u8, &[u8])> = vec![
                (PL_SA, &sa),
                (PL_KE, &gxr),
                (PL_NONCE, &nr),
                (PL_ID, &id),
                (PL_HASH, &h),
            ];
            pl.extend(vids.iter().map(|v| (PL_VID, *v)));
            pl.extend([(natd, &a[..]), (natd, &b[..])]);
            return vec![self.plain(EXCH_AGGRESSIVE, &pl)];
        }
        assert!(natt, "Aggressive Mode message 3 is sent after floating");
        let body = if hdr.flags & FLAG_ENCRYPTED != 0 {
            self.seen.am3_encrypted = true;
            let (pt, iv) = decrypt_message(msg, self.enc.as_ref().unwrap(), &self.iv).unwrap();
            self.iv = iv;
            pt
        } else {
            msg[HEADER_LEN..].to_vec()
        };
        let chain = parse_chain(hdr.next, &body).unwrap();
        // RFC 3947 §3.2: the first NAT-D hashes "the destination address of
        // the UDP packet", and message 3 goes to the NAT-T port.
        self.check_natd(&chain, SERVER_NATT);
        let h = find(&chain, PL_HASH).unwrap().body;
        let gxr = self.gxr();
        let id_i = payload::encode_addr_id(CLIENT_LOCAL, 0, 0);
        let want = self.prf(
            &self.skeyid,
            &[
                &self.ke_i,
                &gxr,
                &self.cky_i,
                &self.cky_r,
                &self.sa_i_b,
                &id_i,
            ],
        );
        assert_eq!(h, &want[..], "Aggressive Mode HASH_I");
        self.established = true;
        vec![]
    }

    fn qm_iv(&self, mid: u32) -> Vec<u8> {
        let mut iv = self.hash.digest(&[&self.iv, &mid.to_be_bytes()]);
        iv.truncate(self.cipher.block_len());
        iv
    }

    fn encap(&self) -> u64 {
        if self.rfc { 4 } else { 61444 }
    }

    fn encrypt(&self, exch: u8, mid: u32, payloads: &[(u8, &[u8])], iv: &mut Vec<u8>) -> Vec<u8> {
        let chain = build_chain(payloads).unwrap();
        encrypted_message(
            self.cky_i,
            self.cky_r,
            exch,
            mid,
            chain,
            self.enc.as_ref().unwrap(),
            iv,
        )
        .unwrap()
    }

    /// `HASH | rest` with the hash over `prefix | rest`.
    fn hashed(&self, prefix: &[&[u8]], rest: &[(u8, &[u8])]) -> (Vec<u8>, Vec<u8>) {
        let (_, bytes) = build_chain(rest).unwrap();
        let mut parts = prefix.to_vec();
        parts.push(&bytes);
        (self.prf(&self.skeyid_a, &parts), bytes)
    }

    fn quick(&mut self, hdr: &Header, msg: &[u8]) -> Vec<Vec<u8>> {
        assert!(self.established);
        let mid = hdr.mid;
        let iv = self
            .qms
            .get(&mid)
            .map_or_else(|| self.qm_iv(mid), |q| q.iv.clone());
        let enc = self.enc.clone().unwrap();
        let (pt, iv) = decrypt_message(msg, &enc, &iv).unwrap();
        let chain = parse_chain(hdr.next, &pt).unwrap();
        assert_eq!(chain[0].kind, PL_HASH);
        let rest = &pt[chain[0].end..chain.last().unwrap().end];
        let midb = mid.to_be_bytes();
        match self.qms.remove(&mid) {
            None => {
                // Message 1 from the client.
                let want = self.prf(&self.skeyid_a, &[&midb, rest]);
                assert_eq!(chain[0].body, &want[..], "HASH(1)");
                if let Some(code) = self.refuse_qm {
                    let n = payload::encode_notify(PROTO_ESP, code, &[], &[]);
                    return vec![self.info_msg(&[(PL_NOTIFY, &n)])];
                }
                let props = payload::parse_sa(find(&chain, PL_SA).unwrap().body).unwrap();
                let p = &props[0];
                assert_eq!((p.protocol, p.spi.len()), (PROTO_ESP, 4));
                let t = p.transforms[0].clone();
                for t in &p.transforms {
                    self.seen.encap.push(t.attr(P2_ENCAP).unwrap());
                }
                let peer_spi = u32::from_be_bytes(p.spi[..].try_into().unwrap());
                let (cipher, integ) = esp_suite(&t);
                let ni = find(&chain, PL_NONCE).unwrap().body.to_vec();
                self.seen.qm_ids = chain
                    .iter()
                    .filter(|p| p.kind == PL_ID)
                    .map(|p| payload::parse_id(p.body).unwrap())
                    .collect();
                let oa = if self.rfc {
                    PL_NATOA_RFC
                } else {
                    PL_NATOA_DRAFT
                };
                self.seen.nat_oa = chain.iter().filter(|p| p.kind == oa).count();
                let nr = self.random(16);
                let my_spi = u32::from_be_bytes(self.random(4).try_into().unwrap()) | 0x1000;
                let (gxy, ke_r) = match find(&chain, PL_KE) {
                    Some(ke) => {
                        let g = DhGroup::from_ike_id(t.attr(P2_GROUP).unwrap() as u16).unwrap();
                        assert_eq!(Some(g), self.pfs_group);
                        let dh = Dh::generate(g, &mut self.rng).unwrap();
                        (
                            Some(dh.shared(ke.body).unwrap()),
                            Some(dh.public().to_vec()),
                        )
                    }
                    None => (None, None),
                };
                let sa = payload::encode_sa(&[Proposal {
                    num: p.num,
                    protocol: PROTO_ESP,
                    spi: my_spi.to_be_bytes().to_vec(),
                    transforms: vec![t],
                }])
                .unwrap();
                let ids: Vec<&[u8]> = chain
                    .iter()
                    .filter(|p| p.kind == PL_ID)
                    .map(|p| p.body)
                    .collect();
                let mut out: Vec<(u8, &[u8])> = vec![(PL_SA, &sa), (PL_NONCE, &nr)];
                if let Some(k) = &ke_r {
                    out.push((PL_KE, k));
                }
                out.extend(ids.iter().map(|i| (PL_ID, *i)));
                let (h2, _) = self.hashed(&[&midb, &ni], &out);
                let mut all = vec![(PL_HASH, &h2[..])];
                all.extend(out.iter().copied());
                let mut iv = iv;
                let m = self.encrypt(EXCH_QUICK, mid, &all, &mut iv);
                self.qms.insert(
                    mid,
                    RespQm {
                        iv,
                        ni,
                        nr,
                        my_spi,
                        peer_spi,
                        cipher,
                        integ,
                        gxy,
                        initiator: false,
                    },
                );
                vec![m]
            }
            Some(q) if !q.initiator => {
                // Message 3 from the client.
                let want = self.prf(&self.skeyid_a, &[&[0], &midb, &q.ni, &q.nr]);
                assert_eq!(chain[0].body, &want[..], "HASH(3)");
                self.install(&q);
                vec![]
            }
            Some(mut q) => {
                // Message 2 of our own rekey.
                let want = self.prf(&self.skeyid_a, &[&midb, &q.ni, rest]);
                assert_eq!(chain[0].body, &want[..], "HASH(2)");
                let props = payload::parse_sa(find(&chain, PL_SA).unwrap().body).unwrap();
                q.peer_spi = u32::from_be_bytes(props[0].spi[..].try_into().unwrap());
                (q.cipher, q.integ) = esp_suite(&props[0].transforms[0]);
                q.nr = find(&chain, PL_NONCE).unwrap().body.to_vec();
                let h3 = self.prf(&self.skeyid_a, &[&[0], &midb, &q.ni, &q.nr]);
                let mut iv = iv;
                let m = self.encrypt(EXCH_QUICK, mid, &[(PL_HASH, &h3)], &mut iv);
                self.install(&q);
                vec![m]
            }
        }
    }

    fn install(&mut self, q: &RespQm) {
        let len = EspKeys::keymat_len(q.cipher, q.integ);
        let km = |spi: u32| {
            let mut out = vec![];
            let mut prev = vec![];
            while out.len() < len {
                let mut parts: Vec<&[u8]> = vec![&prev];
                if let Some(g) = &q.gxy {
                    parts.push(g);
                }
                let spi = spi.to_be_bytes();
                let p = [&[PROTO_ESP][..], &spi, &q.ni, &q.nr];
                parts.extend(p);
                prev = self.prf(&self.skeyid_d, &parts);
                out.extend(&prev);
            }
            out.truncate(len);
            out
        };
        let kin = EspKeys::from_keymat(q.cipher, q.integ, &km(q.my_spi)).unwrap();
        let kout = EspKeys::from_keymat(q.cipher, q.integ, &km(q.peer_spi)).unwrap();
        self.esp_in.push(EspIn::new(q.my_spi, kin));
        self.esp_out = Some(EspOut::new(q.peer_spi, kout));
        self.esp_block = q.cipher.block_len();
    }

    /// Start a Quick Mode ourselves, as a server rekeying first would.
    fn start_rekey(&mut self) -> Vec<u8> {
        let mid = u32::from_be_bytes(self.random(4).try_into().unwrap()) | 1;
        let my_spi = u32::from_be_bytes(self.random(4).try_into().unwrap()) | 0x1000;
        let ni = self.random(20);
        let t = Transform {
            num: 1,
            id: ESP_AES,
            attrs: vec![
                Attr::new(P2_LIFE_TYPE, 1),
                Attr::new(P2_LIFE_DURATION, 3600),
                Attr::new(P2_ENCAP, self.encap()),
                Attr::new(P2_AUTH, P2_AUTH_HMAC_SHA1.into()),
                Attr::new(P2_KEY_LEN, 128),
            ],
        };
        let sa = payload::encode_sa(&[Proposal {
            num: 1,
            protocol: PROTO_ESP,
            spi: my_spi.to_be_bytes().to_vec(),
            transforms: vec![t],
        }])
        .unwrap();
        let idi = payload::encode_addr_id(SERVER.ip(), IPPROTO_UDP, 1701);
        let idr = payload::encode_addr_id(CLIENT_LOCAL, IPPROTO_UDP, 1701);
        let rest: Vec<(u8, &[u8])> =
            vec![(PL_SA, &sa), (PL_NONCE, &ni), (PL_ID, &idi), (PL_ID, &idr)];
        let midb = mid.to_be_bytes();
        let (h1, _) = self.hashed(&[&midb], &rest);
        let mut all = vec![(PL_HASH, &h1[..])];
        all.extend(rest.iter().copied());
        let mut iv = self.qm_iv(mid);
        let m = self.encrypt(EXCH_QUICK, mid, &all, &mut iv);
        self.qms.insert(
            mid,
            RespQm {
                iv,
                ni,
                nr: vec![],
                my_spi,
                peer_spi: 0,
                cipher: Cipher::Aes128Cbc,
                integ: Integrity::HmacSha1_96,
                gxy: None,
                initiator: true,
            },
        );
        natt_frame(m)
    }

    fn info(&mut self, hdr: &Header, msg: &[u8]) -> Vec<Vec<u8>> {
        if (hdr.cky_i, hdr.cky_r) != (self.cky_i, self.cky_r) {
            self.seen.stale_info += 1;
            return vec![];
        }
        let iv = self.qm_iv(hdr.mid);
        let (pt, _) = decrypt_message(msg, self.enc.as_ref().unwrap(), &iv).unwrap();
        let chain = parse_chain(hdr.next, &pt).unwrap();
        let rest = &pt[chain[0].end..chain.last().unwrap().end];
        let want = self.prf(&self.skeyid_a, &[&hdr.mid.to_be_bytes(), rest]);
        assert_eq!(chain[0].body, &want[..], "informational HASH(1)");
        let mut out = vec![];
        for p in &chain[1..] {
            match p.kind {
                PL_DELETE => {
                    let d = payload::parse_delete(p.body).unwrap();
                    self.seen.deletes.push((d.protocol, d.spis));
                }
                PL_NOTIFY => {
                    let n = payload::parse_notify(p.body).unwrap();
                    let seq = u32::from_be_bytes(n.data[..4].try_into().unwrap());
                    if n.kind == N_DPD_R_U_THERE {
                        self.seen.dpd_probes.push(seq);
                        let mut cookies = self.cky_i.to_vec();
                        cookies.extend(self.cky_r);
                        let ack = payload::encode_notify(
                            PROTO_ISAKMP,
                            N_DPD_R_U_THERE_ACK,
                            &cookies,
                            &n.data,
                        );
                        out.push(self.info_msg(&[(PL_NOTIFY, &ack)]));
                    } else if n.kind == N_DPD_R_U_THERE_ACK {
                        self.seen.dpd_acks.push(seq);
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn info_msg(&mut self, payloads: &[(u8, &[u8])]) -> Vec<u8> {
        let mid = u32::from_be_bytes(self.random(4).try_into().unwrap()) | 1;
        let midb = mid.to_be_bytes();
        let (h, _) = self.hashed(&[&midb], payloads);
        let mut all = vec![(PL_HASH, &h[..])];
        all.extend(payloads.iter().copied());
        let mut iv = self.qm_iv(mid);
        self.encrypt(EXCH_INFO, mid, &all, &mut iv)
    }

    fn esp(&mut self, data: &[u8]) {
        let spi = u32::from_be_bytes(data[..4].try_into().unwrap());
        let sa = self
            .esp_in
            .iter_mut()
            .find(|s| s.spi == spi)
            .expect("known SPI");
        let (next, inner) = sa.open(data).unwrap();
        let (s, d, p) = parse_udp(next, &inner).unwrap();
        // Transport mode over NAT-T: checksum 0 (RFC 3948 §3.1.2).
        assert_eq!(&inner[6..8], &[0, 0]);
        self.seen.udp.push((s, d, p.to_vec()));
    }

    pub(crate) fn send_udp(&mut self, src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
        let udp = udp_datagram(SERVER.ip(), CLIENT_LOCAL, src, dst, payload).unwrap();
        let iv = self.random(self.esp_block);
        self.esp_out
            .as_mut()
            .unwrap()
            .seal(IPPROTO_UDP, &udp, &iv)
            .unwrap()
    }
}

fn esp_suite(t: &Transform) -> (Cipher, Integrity) {
    let cipher = match (t.id, t.attr(P2_KEY_LEN)) {
        (ESP_AES, Some(128)) => Cipher::Aes128Cbc,
        (ESP_AES, Some(256)) => Cipher::Aes256Cbc,
        (ESP_3DES, None) => Cipher::TripleDesCbc,
        x => panic!("unexpected ESP cipher {x:?}"),
    };
    let integ = match t.attr(P2_AUTH).unwrap() as u16 {
        P2_AUTH_HMAC_SHA1 => Integrity::HmacSha1_96,
        P2_AUTH_HMAC_SHA256 => Integrity::HmacSha256_128,
        x => panic!("unexpected auth {x}"),
    };
    (cipher, integ)
}

/// Shuttle datagrams between the session and the responder until both are
/// quiet.
fn pump(c: &mut Session, r: &mut Responder, now: Instant) {
    for _ in 0..100 {
        let Some(t) = c.poll_transmit() else { return };
        let natt = t.dst == SERVER_NATT;
        assert!(natt || t.dst == SERVER, "sent to {}", t.dst);
        for (to_natt, reply) in r.handle(natt, &t.data) {
            c.handle_datagram(if to_natt { SERVER_NATT } else { SERVER }, &reply, now);
        }
    }
    panic!("no quiescence");
}

fn deliver(c: &mut Session, natt_datagram: Vec<u8>, now: Instant) {
    c.handle_datagram(SERVER_NATT, &natt_datagram, now);
}

fn events(c: &mut Session) -> Vec<Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

fn config() -> Config {
    Config::new(SERVER, "shared secret")
}

fn connect(cfg: Config, r: &mut Responder, now: Instant) -> Session {
    let mut c = Session::with_rng(cfg, CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    assert_eq!(c.state(), State::Phase1);
    pump(&mut c, r, now);
    assert_eq!(c.state(), State::Established, "{:?}", events(&mut c));
    assert_eq!(events(&mut c), [Event::Up]);
    c
}

#[test]
fn main_mode_and_quick_mode_end_to_end() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c = connect(config(), &mut r, now);
    // The default proposal order puts AES-256/SHA2-256 first.
    assert_eq!(
        (r.cipher, r.hash, r.group),
        (Cipher::Aes256Cbc, HashAlg::Sha256, DhGroup::Modp2048)
    );
    assert!(r.seen.natd_remote_ok, "remote NAT-D hash is genuine");
    assert!(r.seen.natd_local_mismatch, "local NAT-D hash forces NAT-T");
    assert!(r.seen.mm5_on_natt, "floated to 4500 for message 5");
    assert!(r.seen.initial_contact);
    assert!(
        r.seen.encap.iter().all(|&e| e == 4),
        "RFC 3947 UDP-encapsulated transport"
    );
    assert_eq!(r.seen.nat_oa, 2, "NAT-OAi and NAT-OAr");
    let ids = &r.seen.qm_ids;
    assert_eq!(ids.len(), 2);
    assert_eq!(
        (ids[0].kind, ids[0].protocol, ids[0].port),
        (ID_IPV4_ADDR, 17, 1701)
    );
    assert_eq!(ids[0].data, [192, 168, 1, 10]);
    assert_eq!(
        (ids[1].protocol, ids[1].port, &ids[1].data[..]),
        (17, 1701, &[198, 51, 100, 1][..])
    );

    // Traffic both ways.
    c.send_udp(1701, 1701, b"SCCRQ", now).unwrap();
    pump(&mut c, &mut r, now);
    assert_eq!(r.seen.udp, [(1701, 1701, b"SCCRQ".to_vec())]);
    let pkt = r.send_udp(1701, 1701, b"SCCRP");
    deliver(&mut c, pkt.clone(), now);
    assert_eq!(
        events(&mut c),
        [Event::Udp {
            src_port: 1701,
            dst_port: 1701,
            payload: b"SCCRP".to_vec()
        }]
    );
    // Only the negotiated selectors may be used.
    assert_eq!(
        c.send_udp(1702, 1701, b"x", now).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(c.send_udp(1701, 53, b"x", now).is_err());
    // A replay is dropped silently.
    deliver(&mut c, pkt, now);
    assert!(events(&mut c).is_empty());

    // Close sends DELETEs for the ESP SA and the ISAKMP SA.
    c.close(now);
    pump(&mut c, &mut r, now);
    assert_eq!(events(&mut c), [Event::Down(DownReason::Closed)]);
    assert_eq!(r.seen.deletes.len(), 2);
    assert_eq!(r.seen.deletes[0].0, PROTO_ESP);
    assert_eq!(r.seen.deletes[1].0, PROTO_ISAKMP);
    assert_eq!(c.state(), State::Closed);
    assert!(c.send_udp(1, 1, b"x", now).is_err());
}

#[test]
fn every_algorithm_combination_negotiates() {
    let now = Instant::now();
    for cipher in [Cipher::Aes128Cbc, Cipher::Aes256Cbc, Cipher::TripleDesCbc] {
        for hash in [HashAlg::Sha1, HashAlg::Sha256] {
            let integ = if hash == HashAlg::Sha1 {
                Integrity::HmacSha1_96
            } else {
                Integrity::HmacSha256_128
            };
            let cfg = config()
                .ike_proposals(vec![IkeProposal::new(cipher, hash)])
                .esp_proposals(vec![EspProposal::new(cipher, integ)]);
            let mut r = Responder::new(b"shared secret");
            let mut c = connect(cfg, &mut r, now);
            assert_eq!((r.cipher, r.hash), (cipher, hash));
            c.send_udp(1701, 1701, b"ping", now).unwrap();
            pump(&mut c, &mut r, now);
            assert_eq!(r.seen.udp.len(), 1, "{cipher:?}/{hash:?}");
            let pkt = r.send_udp(1701, 1701, b"pong");
            deliver(&mut c, pkt, now);
            assert_eq!(events(&mut c).len(), 1);
        }
    }
}

#[test]
fn modp1024_needs_opt_in() {
    let now = Instant::now();
    let err = Session::new(config().dh_group(DhGroup::Modp1024), CLIENT_LOCAL, now).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let mut r = Responder::new(b"shared secret");
    connect(
        config().dh_group(DhGroup::Modp1024).allow_modp1024(true),
        &mut r,
        now,
    );
    assert_eq!(r.group, DhGroup::Modp1024);
}

#[test]
fn draft_natt_server_gets_draft_numbers() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    r.rfc = false;
    connect(config(), &mut r, now);
    assert!(r.seen.encap.iter().all(|&e| e == 61444));
    assert_eq!(r.seen.nat_oa, 1, "drafts carry only NAT-OAi");
}

#[test]
fn pfs_quick_mode() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    r.pfs_group = Some(DhGroup::Modp2048);
    let mut c = connect(config().pfs(DhGroup::Modp2048), &mut r, now);
    c.send_udp(1701, 1701, b"pfs", now).unwrap();
    pump(&mut c, &mut r, now);
    assert_eq!(r.seen.udp.len(), 1);
}

#[test]
fn aggressive_mode_end_to_end() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c = connect(config().aggressive(true), &mut r, now);
    assert!(r.seen.am3_encrypted);
    assert!(r.seen.natd_remote_ok && r.seen.natd_local_mismatch);
    c.send_udp(1701, 1701, b"am", now).unwrap();
    pump(&mut c, &mut r, now);
    assert_eq!(r.seen.udp.len(), 1);
}

/// strongSwan can process our first Quick Mode message before the
/// Aggressive Mode message 3 sent just ahead of it, and drops it. The
/// client repeats it within a quarter second instead of the full interval.
#[test]
fn aggressive_mode_repeats_an_early_quick_mode_soon() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c =
        Session::with_rng(config().aggressive(true), CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    let am1 = c.poll_transmit().unwrap();
    for (n, reply) in r.handle(am1.dst == SERVER_NATT, &am1.data) {
        c.handle_datagram(if n { SERVER_NATT } else { SERVER }, &reply, now);
    }
    let am3 = c.poll_transmit().unwrap();
    assert!(r.handle(true, &am3.data).is_empty());
    let dropped_qm1 = c.poll_transmit().unwrap();
    assert!(c.poll_transmit().is_none());
    let later = now + Duration::from_millis(250);
    assert!(c.next_timeout().unwrap() <= later);
    c.handle_timeout(later);
    let again = c.poll_transmit().unwrap();
    assert_eq!(again.data, dropped_qm1.data);
    for (n, reply) in r.handle(true, &again.data) {
        c.handle_datagram(if n { SERVER_NATT } else { SERVER }, &reply, later);
    }
    pump(&mut c, &mut r, later);
    assert_eq!(c.state(), State::Established);
}

#[test]
fn wrong_psk_fails_with_a_reason() {
    let now = Instant::now();
    let mut r = Responder::new(b"another secret");
    let mut c = Session::with_rng(config(), CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    // Messages 1-4 go through; message 5 cannot verify on the server side,
    // so drive by hand and let the server stay silent after it.
    for _ in 0..2 {
        let t = c.poll_transmit().unwrap();
        for (n, reply) in r.handle(t.dst == SERVER_NATT, &t.data) {
            c.handle_datagram(if n { SERVER_NATT } else { SERVER }, &reply, now);
        }
    }
    // Message 5 is encrypted under a key the server does not share. Fake a
    // server reply with its own keys to show the client rejects HASH_R.
    let t = c.poll_transmit().unwrap();
    assert_eq!(t.dst, SERVER_NATT);
    let enc = r.enc.clone().unwrap();
    let id = r.id_r();
    let h = r.hash_r(&id);
    let chain = build_chain(&[(PL_ID, &id), (PL_HASH, &h)]).unwrap();
    let mut iv = r.iv.clone();
    let reply = encrypted_message(r.cky_i, r.cky_r, EXCH_MAIN, 0, chain, &enc, &mut iv).unwrap();
    c.handle_datagram(SERVER_NATT, &natt_frame(reply), now);
    assert_eq!(c.state(), State::Phase1);
    let mut t = now;
    while c.state() != State::Closed {
        t += Duration::from_secs(1);
        c.handle_timeout(t);
        while c.poll_transmit().is_some() {}
    }
    match &events(&mut c)[..] {
        [Event::Down(DownReason::Failed(why))] => assert!(why.contains("pre-shared key"), "{why}"),
        e => panic!("{e:?}"),
    }
}

#[test]
fn server_without_natt_is_refused() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    r.natt_vid = false;
    let mut c = Session::with_rng(config(), CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    pump(&mut c, &mut r, now);
    assert_eq!(c.state(), State::Closed);
    match &events(&mut c)[..] {
        [Event::Down(DownReason::Failed(why))] => assert!(why.contains("NAT-Traversal"), "{why}"),
        e => panic!("{e:?}"),
    }
}

#[test]
fn unauthenticated_error_notify_aborts_phase1() {
    let now = Instant::now();
    let mut c = Session::with_rng(config(), CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    let t = c.poll_transmit().unwrap();
    let hdr = Header::parse(&t.data).unwrap();
    let n = payload::encode_notify(PROTO_ISAKMP, 14, &[], &[]);
    let (next, body) = build_chain(&[(PL_NOTIFY, &n)]).unwrap();
    let mut msg = vec![];
    Header {
        cky_i: hdr.cky_i,
        cky_r: [9; 8],
        next,
        exchange: EXCH_INFO,
        flags: 0,
        mid: 0,
        len: (HEADER_LEN + body.len()) as u32,
    }
    .write(&mut msg);
    msg.extend(body);
    c.handle_datagram(SERVER, &msg, now);
    match &events(&mut c)[..] {
        [Event::Down(DownReason::Failed(why))] => {
            assert!(why.contains("NO-PROPOSAL-CHOSEN"), "{why}")
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn garbage_and_foreign_datagrams_are_ignored() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c = connect(config(), &mut r, now);
    let other: SocketAddr = "198.51.100.99:4500".parse().unwrap();
    let pkt = r.send_udp(1701, 1701, b"spoof");
    c.handle_datagram(other, &pkt, now);
    for junk in [
        &[][..],
        &[0xFF],
        &[0, 0, 0, 0],
        &[0, 0, 0, 0, 1, 2, 3],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
    ] {
        c.handle_datagram(SERVER_NATT, junk, now);
        c.handle_datagram(SERVER, junk, now);
    }
    assert!(events(&mut c).is_empty());
    assert_eq!(c.state(), State::Established);
}

#[test]
fn retransmits_then_times_out() {
    let now = Instant::now();
    let cfg = config()
        .retransmit_interval(Duration::from_secs(1))
        .retransmit_tries(3)
        .handshake_timeout(Duration::from_secs(60));
    let mut c = Session::with_rng(cfg, CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    let first = c.poll_transmit().unwrap();
    let mut sent = 1;
    let mut t = now;
    while c.state() != State::Closed {
        t = c.next_timeout().unwrap();
        c.handle_timeout(t);
        while let Some(x) = c.poll_transmit() {
            assert_eq!(x, first, "retransmissions are byte-identical");
            sent += 1;
        }
    }
    assert_eq!(sent, 4);
    // 1 + 2 + 4 seconds of back-off, then one more interval to give up.
    assert_eq!(t - now, Duration::from_secs(15));
    assert!(matches!(
        &events(&mut c)[..],
        [Event::Down(DownReason::Failed(_))]
    ));
}

#[test]
fn answers_dpd_and_probes_an_idle_server() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let cfg = config()
        .dpd_interval(Some(Duration::from_secs(30)))
        .dpd_timeout(Duration::from_secs(60));
    let mut c = connect(cfg, &mut r, now);

    // The server asks; we answer with the same sequence number.
    let mut cookies = r.cky_i.to_vec();
    cookies.extend(r.cky_r);
    let probe = payload::encode_notify(PROTO_ISAKMP, N_DPD_R_U_THERE, &cookies, &[0, 0, 0, 42]);
    let m = r.info_msg(&[(PL_NOTIFY, &probe)]);
    deliver(&mut c, natt_frame(m), now);
    pump(&mut c, &mut r, now);
    assert_eq!(r.seen.dpd_acks, [42]);

    // Idle past the keepalive interval: a 0xFF keeps the NAT mapping.
    let t0 = now + Duration::from_secs(21);
    c.handle_timeout(t0);
    pump(&mut c, &mut r, t0);
    assert_eq!(r.seen.keepalives, 1);

    // Idle for the interval: we probe, the server acks, nothing breaks.
    let t1 = now + Duration::from_secs(31);
    c.handle_timeout(t1);
    pump(&mut c, &mut r, t1);
    assert_eq!(r.seen.dpd_probes.len(), 1);
    assert_eq!(c.state(), State::Established);

    // Now the server goes silent: after the timeout the session is dead.
    r.silent = true;
    let mut t = t1;
    while c.state() == State::Established {
        t = c.next_timeout().unwrap();
        c.handle_timeout(t);
        pump(&mut c, &mut r, t);
    }
    assert!(t - t1 <= Duration::from_secs(30 + 60 + 1), "{:?}", t - t1);
    assert_eq!(events(&mut c), [Event::Down(DownReason::DeadPeer)]);
}

#[test]
fn server_delete_takes_the_session_down() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c = connect(config(), &mut r, now);
    let spi = r.esp_in[0].spi.to_be_bytes();
    let d = payload::encode_delete(PROTO_ESP, &[&spi]);
    let m = r.info_msg(&[(PL_DELETE, &d)]);
    deliver(&mut c, natt_frame(m), now);
    assert_eq!(events(&mut c), [Event::Down(DownReason::PeerDeleted)]);
    assert_eq!(c.state(), State::Closed);
}

#[test]
fn rekeys_before_expiry_and_retires_the_old_sa() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let cfg = config()
        .esp_lifetime(Duration::from_secs(120))
        .rekey_margin(Duration::from_secs(30))
        .dpd_interval(None);
    let mut c = connect(cfg, &mut r, now);
    let first_out = r.esp_in[0].spi;
    // Before the margin: nothing. Then the rekey starts.
    c.handle_timeout(now + Duration::from_secs(60));
    assert!(c.poll_transmit().is_none_or(|t| t.data == [0xFF]));
    let t = now + Duration::from_secs(91);
    c.handle_timeout(t);
    pump(&mut c, &mut r, t);
    assert_eq!(r.esp_in.len(), 2, "a second SA was negotiated");
    assert_eq!(c.state(), State::Established);
    assert!(events(&mut c).is_empty(), "no second Up");
    // New traffic uses the new SA.
    c.send_udp(1701, 1701, b"after", t).unwrap();
    let pkt = c.poll_transmit().unwrap();
    assert_eq!(
        u32::from_be_bytes(pkt.data[..4].try_into().unwrap()),
        r.esp_in[1].spi
    );
    assert_ne!(r.esp_in[1].spi, first_out);
    // The old inbound SA still accepts during the overlap, then is deleted.
    let t2 = t + Duration::from_secs(11);
    c.handle_timeout(t2);
    pump(&mut c, &mut r, t2);
    assert!(r.seen.deletes.iter().any(|(p, _)| *p == PROTO_ESP));
    // Past the first SA's hard expiry the session lives on.
    let t3 = now + Duration::from_secs(130);
    c.handle_timeout(t3);
    pump(&mut c, &mut r, t3);
    assert_eq!(c.state(), State::Established);
}

#[test]
fn expiry_without_rekey_goes_down() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let cfg = config()
        .esp_lifetime(Duration::from_secs(120))
        .dpd_interval(None);
    let mut c = connect(cfg, &mut r, now);
    r.silent = true;
    let mut t = now;
    while c.state() == State::Established {
        t = c.next_timeout().unwrap();
        c.handle_timeout(t);
        pump(&mut c, &mut r, t);
    }
    assert_eq!(t - now, Duration::from_secs(120));
    assert_eq!(events(&mut c), [Event::Down(DownReason::Expired)]);
}

#[test]
fn answers_a_server_started_rekey() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c = connect(config(), &mut r, now);
    let m = r.start_rekey();
    deliver(&mut c, m, now);
    pump(&mut c, &mut r, now);
    assert_eq!(r.esp_in.len(), 2);
    // We answered with QM2 and the server's QM3 completed it; the new SA
    // carries traffic both ways.
    c.send_udp(1701, 1701, b"new", now).unwrap();
    pump(&mut c, &mut r, now);
    assert_eq!(r.seen.udp.last().unwrap().2, b"new");
    let pkt = r.send_udp(1701, 1701, b"back");
    deliver(&mut c, pkt, now);
    assert_eq!(events(&mut c).len(), 1);
}

#[test]
fn config_debug_hides_the_psk() {
    let s = format!("{:?}", config());
    assert!(!s.contains("shared secret"));
    assert!(s.contains("redacted"));
    assert!(
        config()
            .aggressive(true)
            .dh_groups(vec![DhGroup::Modp2048, DhGroup::Modp3072])
            .validate()
            .is_err()
    );
    assert!(Config::new(SERVER, "").validate().is_err());
}

// --- the host driver --------------------------------------------------------

#[cfg(not(target_family = "wasm"))]
#[test]
fn client_over_loopback_sockets() {
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    let ike = UdpSocket::bind("127.0.0.1:0").unwrap();
    let natt = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ike_addr = ike.local_addr().unwrap();
    let natt_addr = natt.local_addr().unwrap();
    for s in [&ike, &natt] {
        s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let deletes = Arc::new(Mutex::new(0usize));
    let server = {
        let (stop, seen, deletes) = (stop.clone(), seen.clone(), deletes.clone());
        std::thread::spawn(move || {
            let mut r = Responder::new(b"loopback psk");
            let mut buf = [0u8; 65536];
            while !stop.load(Ordering::Relaxed) {
                for (sock, is_natt) in [(&ike, false), (&natt, true)] {
                    let Ok((n, from)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    // The loopback "NAT" is real here: NAT-D uses the test's
                    // fixed addresses, so only the exchange itself is checked.
                    for (to_natt, reply) in r.handle(is_natt, &buf[..n]) {
                        let s = if to_natt { &natt } else { &ike };
                        s.send_to(&reply, from).unwrap();
                    }
                    let udp = std::mem::take(&mut r.seen.udp);
                    for (_, _, p) in udp {
                        let echo = r.send_udp(1701, 1701, &[b"echo:", &p[..]].concat());
                        natt.send_to(&echo, from).unwrap();
                        seen.lock().unwrap().push(p);
                    }
                    *deletes.lock().unwrap() = r.seen.deletes.len();
                }
            }
        })
    };

    let mut cfg = Config::new(ike_addr, "loopback psk");
    cfg.natt_port = natt_addr.port();
    let client = Client::connect(cfg).unwrap();
    assert_eq!(client.state(), State::Established);
    assert_eq!(client.local_addr().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    client.set_udp_handler(move |s, d, p| tx.lock().unwrap().send((s, d, p.to_vec())).unwrap());
    let (dtx, drx) = mpsc::channel();
    let dtx = Mutex::new(dtx);
    client.on_down(move |why| dtx.lock().unwrap().send(why.clone()).unwrap());
    client.send_udp(1701, 1701, b"hello").unwrap();
    let got = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(got, (1701, 1701, b"echo:hello".to_vec()));
    assert_eq!(seen.lock().unwrap().as_slice(), [b"hello".to_vec()]);
    client.close();
    assert_eq!(
        drx.recv_timeout(Duration::from_secs(1)).unwrap(),
        DownReason::Closed
    );
    assert_eq!(client.state(), State::Closed);
    let t0 = std::time::Instant::now();
    while *deletes.lock().unwrap() < 2 && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(*deletes.lock().unwrap(), 2);
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn connect_cancellable_gives_up_when_told() {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Nothing answers: the handshake would wait out its whole timeout.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let cfg = Config::new(silent.local_addr().unwrap(), "loopback psk")
        .handshake_timeout(Duration::from_secs(30));
    let cancel = Arc::new(AtomicBool::new(false));
    let t = {
        let cancel = cancel.clone();
        std::thread::spawn(move || Client::connect_cancellable(cfg, &cancel))
    };
    // The first Main Mode message is out: the handshake is under way.
    let mut buf = [0u8; 2048];
    silent.recv_from(&mut buf).unwrap();
    let t0 = std::time::Instant::now();
    cancel.store(true, Ordering::Release);
    let e = t.join().unwrap().unwrap_err();
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    assert_eq!(e.kind(), std::io::ErrorKind::Interrupted, "{e}");
}

#[test]
fn reauthenticates_phase1_before_it_expires() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let cfg = config()
        .ike_lifetime(Duration::from_secs(300))
        .esp_lifetime(Duration::from_secs(600))
        .rekey_margin(Duration::from_secs(60))
        .dpd_interval(None);
    let mut c = connect(cfg, &mut r, now);
    let first_cookies = (r.cky_i, r.cky_r);
    let mut t = now;
    while t < now + Duration::from_secs(250) {
        t += Duration::from_secs(5);
        c.handle_timeout(t);
        pump(&mut c, &mut r, t);
    }
    assert_eq!(r.seen.main_modes, 2, "a second phase 1 ran");
    assert_ne!((r.cky_i, r.cky_r), first_cookies);
    assert!(
        !r.seen.initial_contact,
        "no INITIAL-CONTACT on re-authentication"
    );
    assert_eq!(r.seen.stale_info, 1, "the old ISAKMP SA was deleted");
    assert_eq!(r.esp_in.len(), 1, "the ESP SA was left alone");
    // The ESP rekey then runs under the new ISAKMP SA.
    while t < now + Duration::from_secs(560) {
        t += Duration::from_secs(5);
        c.handle_timeout(t);
        pump(&mut c, &mut r, t);
    }
    assert_eq!(r.esp_in.len(), 2);
    assert_eq!(c.state(), State::Established);
    assert!(events(&mut c).is_empty());
}

#[test]
fn rekey_after_the_server_deleted_phase1_runs_a_new_one() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let cfg = config()
        .esp_lifetime(Duration::from_secs(120))
        .rekey_margin(Duration::from_secs(30))
        .dpd_interval(None);
    let mut c = connect(cfg, &mut r, now);
    let mut cookies = r.cky_i.to_vec();
    cookies.extend(r.cky_r);
    let d = payload::encode_delete(PROTO_ISAKMP, &[&cookies]);
    let m = r.info_msg(&[(PL_DELETE, &d)]);
    deliver(&mut c, natt_frame(m), now);
    assert_eq!(c.state(), State::Established, "ESP outlives the ISAKMP SA");
    // A replacement ISAKMP SA is negotiated at once, on the NAT-T port.
    let t = c.poll_transmit().unwrap();
    assert_eq!(t.dst, SERVER_NATT);
    for (_, reply) in r.handle(true, &t.data) {
        deliver(&mut c, reply, now);
    }
    pump(&mut c, &mut r, now);
    assert_eq!(r.seen.main_modes, 2);
    assert_eq!(r.esp_in.len(), 1);
    // The ESP rekey then runs under it.
    let t = now + Duration::from_secs(95);
    c.handle_timeout(t);
    pump(&mut c, &mut r, t);
    assert_eq!(r.esp_in.len(), 2);
    c.send_udp(1701, 1701, b"still here", t).unwrap();
    pump(&mut c, &mut r, t);
    assert_eq!(r.seen.udp.last().unwrap().2, b"still here");
}

#[test]
fn quick_mode_refusal_reports_the_notify() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    r.refuse_qm = Some(18);
    let mut c = Session::with_rng(config(), CLIENT_LOCAL, now, counter_rng(1)).unwrap();
    pump(&mut c, &mut r, now);
    assert_eq!(c.state(), State::Closed);
    match &events(&mut c)[..] {
        [Event::Down(DownReason::Failed(why))] => {
            assert!(why.contains("INVALID-ID-INFORMATION"), "{why}")
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn losing_phase1_for_good_takes_the_session_down() {
    let now = Instant::now();
    let mut r = Responder::new(b"shared secret");
    let mut c = connect(config().dpd_interval(None), &mut r, now);
    let mut cookies = r.cky_i.to_vec();
    cookies.extend(r.cky_r);
    let d = payload::encode_delete(PROTO_ISAKMP, &[&cookies]);
    let m = r.info_msg(&[(PL_DELETE, &d)]);
    r.silent = true;
    deliver(&mut c, natt_frame(m), now);
    let mut t = now;
    while c.state() == State::Established {
        t = c.next_timeout().unwrap();
        c.handle_timeout(t);
        pump(&mut c, &mut r, t);
    }
    // Five retransmissions with doubling back-off: 2 + 4 + 8 + 16 + 32 + 64.
    assert_eq!(t - now, Duration::from_secs(126));
    assert!(matches!(
        &events(&mut c)[..],
        [Event::Down(DownReason::Failed(_))]
    ));
}

/// Interop against an external responder, run by hand:
///
/// ```text
/// PKTKIT_IPSEC_SERVER=203.0.113.5:500 PKTKIT_IPSEC_PSK=secret \
///     cargo test --features ipsec --lib ipsec::tests::interop -- --ignored
/// ```
///
/// `PKTKIT_IPSEC_NATT_PORT` moves the NAT-T port off 4500 (for a test
/// responder on loopback); `PKTKIT_IPSEC_ALGS=3des-sha1-2` offers only that
/// cipher, hash and group. With `PKTKIT_IPSEC_ECHO=1` the server is expected
/// to answer UDP to port 1701 with `echo:` and the payload; otherwise only
/// the SAs coming up is checked. `PKTKIT_IPSEC_AGGRESSIVE=1` uses Aggressive
/// Mode. `interop/l2tp/server.sh` sets up strongSwan for this.
#[cfg(not(target_family = "wasm"))]
#[test]
#[ignore = "needs an external IKEv1 server"]
fn interop() {
    use std::sync::{Mutex, mpsc};
    let server = std::env::var("PKTKIT_IPSEC_SERVER").expect("PKTKIT_IPSEC_SERVER");
    let psk = std::env::var("PKTKIT_IPSEC_PSK").expect("PKTKIT_IPSEC_PSK");
    let mut cfg = Config::new(server.parse().unwrap(), psk);
    if let Ok(p) = std::env::var("PKTKIT_IPSEC_NATT_PORT") {
        cfg.natt_port = p.parse().unwrap();
    }
    // Pin one algorithm set, e.g. PKTKIT_IPSEC_ALGS=3des-sha1-2.
    if let Ok(algs) = std::env::var("PKTKIT_IPSEC_ALGS") {
        let parts: Vec<&str> = algs.split('-').collect();
        let cipher = match parts[0] {
            "aes128" => Cipher::Aes128Cbc,
            "aes256" => Cipher::Aes256Cbc,
            "3des" => Cipher::TripleDesCbc,
            c => panic!("cipher {c}"),
        };
        let (hash, integ) = match parts[1] {
            "sha1" => (HashAlg::Sha1, Integrity::HmacSha1_96),
            "sha256" => (HashAlg::Sha256, Integrity::HmacSha256_128),
            h => panic!("hash {h}"),
        };
        let group = DhGroup::from_ike_id(parts[2].parse().unwrap()).expect("group");
        cfg = cfg
            .ike_proposals(vec![IkeProposal::new(cipher, hash)])
            .esp_proposals(vec![EspProposal::new(cipher, integ)])
            .dh_group(group)
            .allow_modp1024(group == DhGroup::Modp1024);
    }
    if std::env::var("PKTKIT_IPSEC_AGGRESSIVE").is_ok_and(|v| v == "1") {
        cfg = cfg.aggressive(true);
    }
    let client = Client::connect(cfg).unwrap();
    assert_eq!(client.state(), State::Established);
    if std::env::var("PKTKIT_IPSEC_ECHO").is_ok_and(|v| v == "1") {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        client.set_udp_handler(move |s, d, p| tx.lock().unwrap().send((s, d, p.to_vec())).unwrap());
        // The responder installs its inbound SA only after our last Quick
        // Mode message, so a datagram sent at once can beat it and be
        // dropped (strongSwan takes most of a second). Retry, as L2TP's own
        // retransmission does.
        let mut got = None;
        for _ in 0..5 {
            client.send_udp(1701, 1701, b"interop").unwrap();
            if let Ok(r) = rx.recv_timeout(Duration::from_secs(1)) {
                got = Some(r);
                break;
            }
        }
        assert_eq!(got, Some((1701, 1701, b"echo:interop".to_vec())));
    }
    client.close();
}
