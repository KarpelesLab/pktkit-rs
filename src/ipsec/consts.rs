//! Protocol numbers from RFC 2407, 2408, 2409, 3706, 3947 and the IANA
//! "Internet Key Exchange (IKE) Attributes" registry.

/// The NAT-T port both sides float to (RFC 3947 §4).
pub(crate) const NATT_PORT: u16 = 4500;

/// ISAKMP version 1.0: major 1 in the high nibble.
pub(crate) const ISAKMP_VERSION: u8 = 0x10;
pub(crate) const HEADER_LEN: usize = 28;

// Exchange types (RFC 2408 §3.1, RFC 2409 §9).
pub(crate) const EXCH_MAIN: u8 = 2;
pub(crate) const EXCH_AGGRESSIVE: u8 = 4;
pub(crate) const EXCH_INFO: u8 = 5;
pub(crate) const EXCH_QUICK: u8 = 32;

// Header flags.
pub(crate) const FLAG_ENCRYPTED: u8 = 0x01;

// Payload types (RFC 2408 §3.1, RFC 3947 §3.2 and §5.2).
pub(crate) const PL_NONE: u8 = 0;
pub(crate) const PL_SA: u8 = 1;
pub(crate) const PL_PROPOSAL: u8 = 2;
pub(crate) const PL_TRANSFORM: u8 = 3;
pub(crate) const PL_KE: u8 = 4;
pub(crate) const PL_ID: u8 = 5;
pub(crate) const PL_HASH: u8 = 8;
pub(crate) const PL_NONCE: u8 = 10;
pub(crate) const PL_NOTIFY: u8 = 11;
pub(crate) const PL_DELETE: u8 = 12;
pub(crate) const PL_VID: u8 = 13;
pub(crate) const PL_NATD_RFC: u8 = 20;
pub(crate) const PL_NATOA_RFC: u8 = 21;
// draft-ietf-ipsec-nat-t-ike-02/03 used private-range numbers.
pub(crate) const PL_NATD_DRAFT: u8 = 130;
pub(crate) const PL_NATOA_DRAFT: u8 = 131;

// Domain of interpretation and situation (RFC 2407 §4.2).
pub(crate) const DOI_IPSEC: u32 = 1;
pub(crate) const SIT_IDENTITY_ONLY: u32 = 1;

// Protocol IDs (RFC 2407 §4.4.1).
pub(crate) const PROTO_ISAKMP: u8 = 1;
pub(crate) const PROTO_ESP: u8 = 3;

// Transform IDs.
pub(crate) const KEY_IKE: u8 = 1;
pub(crate) const ESP_3DES: u8 = 3;
pub(crate) const ESP_AES: u8 = 12;

// Phase 1 attributes (RFC 2409 Appendix A).
pub(crate) const P1_ENC: u16 = 1;
pub(crate) const P1_HASH: u16 = 2;
pub(crate) const P1_AUTH: u16 = 3;
pub(crate) const P1_GROUP: u16 = 4;
pub(crate) const P1_LIFE_TYPE: u16 = 11;
pub(crate) const P1_LIFE_DURATION: u16 = 12;
pub(crate) const P1_KEY_LEN: u16 = 14;

pub(crate) const P1_ENC_3DES: u16 = 5;
pub(crate) const P1_ENC_AES: u16 = 7;
pub(crate) const P1_HASH_SHA1: u16 = 2;
pub(crate) const P1_HASH_SHA256: u16 = 4;
pub(crate) const P1_AUTH_PSK: u16 = 1;

// Life types, shared by phase 1 and phase 2.
pub(crate) const LIFE_SECONDS: u16 = 1;
pub(crate) const LIFE_KILOBYTES: u16 = 2;

// Phase 2 (IPsec DOI) attributes (RFC 2407 §4.5).
pub(crate) const P2_LIFE_TYPE: u16 = 1;
pub(crate) const P2_LIFE_DURATION: u16 = 2;
pub(crate) const P2_GROUP: u16 = 3;
pub(crate) const P2_ENCAP: u16 = 4;
pub(crate) const P2_AUTH: u16 = 5;
pub(crate) const P2_KEY_LEN: u16 = 6;

pub(crate) const P2_AUTH_HMAC_SHA1: u16 = 2;
pub(crate) const P2_AUTH_HMAC_SHA256: u16 = 5;

// Encapsulation modes for UDP-encapsulated transport: RFC 3947 §5.3.1
// registered 4; the drafts used 61444 from the private range (61443 is the
// tunnel-mode counterpart, which we never propose).
pub(crate) const ENCAP_UDP_TRANSPORT_RFC: u16 = 4;
pub(crate) const ENCAP_UDP_TRANSPORT_DRAFT: u16 = 61444;

// ID types (RFC 2407 §4.6.2.1).
pub(crate) const ID_IPV4_ADDR: u8 = 1;
pub(crate) const ID_FQDN: u8 = 2;
pub(crate) const ID_USER_FQDN: u8 = 3;
pub(crate) const ID_IPV6_ADDR: u8 = 5;
pub(crate) const ID_KEY_ID: u8 = 11;

// Notify message types (RFC 2408 §3.14.1, RFC 2407 §4.6.3, RFC 3706).
pub(crate) const N_RESPONDER_LIFETIME: u16 = 24576;
pub(crate) const N_INITIAL_CONTACT: u16 = 24578;
pub(crate) const N_DPD_R_U_THERE: u16 = 36136;
pub(crate) const N_DPD_R_U_THERE_ACK: u16 = 36137;

/// Notify types below this are errors (RFC 2408 §3.14.1).
pub(crate) const N_ERROR_MAX: u16 = 8191;

pub(crate) const IPPROTO_UDP: u8 = 17;
/// ESP next header for a dummy (traffic-flow confidentiality) packet.
pub(crate) const IPPROTO_NONE: u8 = 59;

// Vendor IDs. The NAT-T ones are MD5 digests of the names below (checked
// by a test); DPD's is a fixed value from RFC 3706 §3.1.
pub(crate) const VID_NATT_RFC3947: [u8; 16] = hex16(b"4a131c81070358455c5728f20e95452f");
pub(crate) const VID_NATT_DRAFT_03: [u8; 16] = hex16(b"7d9419a65310ca6f2c179d9215529d56");
pub(crate) const VID_NATT_DRAFT_02N: [u8; 16] = hex16(b"90cb80913ebb696e086381b5ec427b1f");
pub(crate) const VID_NATT_DRAFT_02: [u8; 16] = hex16(b"cd60464335df21f87cfdb2fc68b6a448");
pub(crate) const VID_DPD: [u8; 16] = hex16(b"afcad71368a1f1c96b8696fc77570100");

const fn hex16(s: &[u8; 32]) -> [u8; 16] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nib(s[2 * i]) << 4) | nib(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// A readable name for the notify types a server is likely to fail with.
pub(crate) fn notify_name(t: u16) -> &'static str {
    match t {
        1 => "INVALID-PAYLOAD-TYPE",
        2 => "DOI-NOT-SUPPORTED",
        3 => "SITUATION-NOT-SUPPORTED",
        4 => "INVALID-COOKIE",
        5 => "INVALID-MAJOR-VERSION",
        7 => "INVALID-EXCHANGE-TYPE",
        8 => "INVALID-FLAGS",
        9 => "INVALID-MESSAGE-ID",
        10 => "INVALID-PROTOCOL-ID",
        11 => "INVALID-SPI",
        12 => "INVALID-TRANSFORM-ID",
        13 => "ATTRIBUTES-NOT-SUPPORTED",
        14 => "NO-PROPOSAL-CHOSEN",
        15 => "BAD-PROPOSAL-SYNTAX",
        16 => "PAYLOAD-MALFORMED",
        17 => "INVALID-KEY-INFORMATION",
        18 => "INVALID-ID-INFORMATION",
        23 => "INVALID-HASH-INFORMATION",
        24 => "AUTHENTICATION-FAILED",
        _ => "error",
    }
}
