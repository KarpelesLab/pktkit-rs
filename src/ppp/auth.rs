//! Client (peer) side of PAP (RFC 1334 §2), CHAP-MD5 (RFC 1994) and
//! MS-CHAPv2 (RFC 2759): we prove our identity to the authenticator; we
//! never ask the authenticator to prove its own, except for MS-CHAPv2's
//! mutual authentication, which is checked.

use std::time::Duration;

use purecrypto::hash::{Digest, Md5};
use purecrypto::rng::{OsRng, RngCore};

use super::AuthProtocol;
use super::fsm::Out;
use super::mschap;
use super::wire::{self, CHAP, PAP};
use crate::time::Instant;

const PAP_REQ: u8 = 1;
const PAP_ACK: u8 = 2;
const PAP_NAK: u8 = 3;

const CHAP_CHALLENGE: u8 = 1;
const CHAP_RESPONSE: u8 = 2;
const CHAP_SUCCESS: u8 = 3;
const CHAP_FAILURE: u8 = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthEvent {
    Nothing,
    Success,
    Failure(String),
}

/// The CHAP response sent last, kept to answer retransmitted challenges and
/// to check the MS-CHAPv2 Success message.
#[derive(Debug)]
struct ChapSent {
    id: u8,
    /// `(nt_response, peer_challenge, auth_challenge)` for MS-CHAPv2.
    ms: Option<([u8; 24], [u8; 16], [u8; 16])>,
}

#[derive(Debug, Default)]
pub struct AuthClient {
    proto: Option<AuthProtocol>,
    pub done: bool,
    pap_id: u8,
    pap_left: u32,
    pap_deadline: Option<Instant>,
    /// Give up if the authenticator never decides.
    deadline: Option<Instant>,
    chap: Option<ChapSent>,
}

/// The credentials and timers the client needs from the config.
#[derive(Clone, Copy)]
pub struct Creds<'a> {
    pub user: &'a str,
    pub password: &'a str,
    pub restart: Duration,
    pub max_configure: u32,
    pub timeout: Duration,
}

/// CHAP-MD5 response value (RFC 1994 §4.1): MD5 over Identifier, secret
/// and challenge.
pub fn chap_md5(id: u8, secret: &[u8], challenge: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(&[id]);
    h.update(secret);
    h.update(challenge);
    h.finalize()
}

impl AuthClient {
    pub fn reset(&mut self) {
        *self = AuthClient::default();
    }

    pub fn pending(&self) -> bool {
        self.proto.is_some() && !self.done
    }

    pub fn deadline(&self) -> Option<Instant> {
        if !self.pending() {
            return None;
        }
        match (self.deadline, self.pap_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn start(&mut self, proto: AuthProtocol, c: Creds<'_>, out: &mut Out) {
        self.reset();
        self.proto = Some(proto);
        self.deadline = Some(out.now + c.timeout);
        if proto == AuthProtocol::Pap {
            // The peer speaks first in PAP (RFC 1334 §2.1); with CHAP we
            // wait for the challenge.
            self.pap_id = (crate::rand::unpredictable_u32() & 0xff) as u8;
            self.pap_left = c.max_configure;
            self.send_pap(c, out);
        }
    }

    fn send_pap(&mut self, c: Creds<'_>, out: &mut Out) {
        self.pap_id = self.pap_id.wrapping_add(1);
        self.pap_left = self.pap_left.saturating_sub(1);
        let (u, p) = (c.user.as_bytes(), c.password.as_bytes());
        let mut d = Vec::with_capacity(2 + u.len() + p.len());
        // Both fields have one-octet lengths.
        d.push(u.len().min(255) as u8);
        d.extend_from_slice(&u[..u.len().min(255)]);
        d.push(p.len().min(255) as u8);
        d.extend_from_slice(&p[..p.len().min(255)]);
        out.packets.push((PAP, wire::ctl(PAP_REQ, self.pap_id, &d)));
        d.fill(0);
        self.pap_deadline = Some(out.now + c.restart);
    }

    pub fn timeout(&mut self, c: Creds<'_>, out: &mut Out) -> AuthEvent {
        if !self.pending() {
            return AuthEvent::Nothing;
        }
        if self.deadline.is_some_and(|d| out.now >= d) {
            return AuthEvent::Failure("authentication timed out".into());
        }
        if self.pap_deadline.is_some_and(|d| out.now >= d) {
            if self.pap_left == 0 {
                return AuthEvent::Failure("PAP: no response from authenticator".into());
            }
            self.send_pap(c, out);
        }
        AuthEvent::Nothing
    }

    /// Handle a PAP or CHAP packet. CHAP is still answered once the link is
    /// up: RFC 1994 §2 lets the authenticator challenge again at any time.
    pub fn input(&mut self, proto: u16, info: &[u8], c: Creds<'_>, out: &mut Out) -> AuthEvent {
        let Some((code, id, data)) = wire::parse_ctl(info) else {
            return AuthEvent::Nothing;
        };
        let msg = |d: &[u8]| String::from_utf8_lossy(d).into_owned();
        match (self.proto, proto) {
            (Some(AuthProtocol::Pap), PAP) => {
                if self.done || id != self.pap_id {
                    return AuthEvent::Nothing;
                }
                // Data is Msg-Length, Message (RFC 1334 §2.2.2).
                let text = data
                    .split_first()
                    .map(|(&n, rest)| msg(&rest[..rest.len().min(n as usize)]))
                    .unwrap_or_default();
                match code {
                    PAP_ACK => {
                        self.done = true;
                        AuthEvent::Success
                    }
                    PAP_NAK => AuthEvent::Failure(format!("PAP rejected: {text}")),
                    _ => AuthEvent::Nothing,
                }
            }
            (Some(p @ (AuthProtocol::ChapMd5 | AuthProtocol::MsChapV2)), CHAP) => match code {
                CHAP_CHALLENGE => {
                    self.challenge(p, id, data, c, out);
                    AuthEvent::Nothing
                }
                CHAP_SUCCESS => {
                    let Some(sent) = self.chap.as_ref().filter(|s| s.id == id) else {
                        return AuthEvent::Nothing;
                    };
                    if let Some((nt, peer, auth)) = &sent.ms {
                        // Mutual authentication: the authenticator must
                        // know the password too (RFC 2759 §5).
                        let want = mschap::generate_authenticator_response(
                            c.password, nt, peer, auth, c.user,
                        );
                        if !mschap::verify_success_message(data, &want) {
                            return AuthEvent::Failure(
                                "MS-CHAPv2: bad authenticator response".into(),
                            );
                        }
                    }
                    if self.done {
                        return AuthEvent::Nothing;
                    }
                    self.done = true;
                    AuthEvent::Success
                }
                CHAP_FAILURE => {
                    if self.chap.as_ref().is_none_or(|s| s.id != id) {
                        return AuthEvent::Nothing;
                    }
                    AuthEvent::Failure(format!("CHAP rejected: {}", msg(data)))
                }
                _ => AuthEvent::Nothing,
            },
            _ => AuthEvent::Nothing,
        }
    }

    fn challenge(&mut self, p: AuthProtocol, id: u8, data: &[u8], c: Creds<'_>, out: &mut Out) {
        // Value-Size, Value, Name (RFC 1994 §4.1).
        let Some((&n, rest)) = data.split_first() else {
            return;
        };
        let Some(value) = rest.get(..n as usize) else {
            return;
        };
        let user = c.user.as_bytes();
        let mut d = Vec::new();
        let ms = if p == AuthProtocol::MsChapV2 {
            let Ok(auth) = <[u8; 16]>::try_from(value) else {
                return;
            };
            // A retransmitted challenge gets the same answer, so whichever
            // copy the authenticator replies to still matches.
            let mut peer = [0u8; 16];
            match &self.chap {
                Some(ChapSent {
                    id: last,
                    ms: Some((_, pc, ac)),
                }) if *last == id && *ac == auth => peer = *pc,
                _ => OsRng.fill_bytes(&mut peer),
            }
            let nt = mschap::generate_nt_response(&auth, &peer, c.user, c.password);
            // Peer-Challenge, 8 reserved zero octets, NT-Response, Flags
            // (RFC 2759 §4).
            d.push(49);
            d.extend_from_slice(&peer);
            d.extend_from_slice(&[0; 8]);
            d.extend_from_slice(&nt);
            d.push(0);
            Some((nt, peer, auth))
        } else {
            d.push(16);
            d.extend_from_slice(&chap_md5(id, c.password.as_bytes(), value));
            None
        };
        d.extend_from_slice(user);
        out.packets.push((CHAP, wire::ctl(CHAP_RESPONSE, id, &d)));
        self.chap = Some(ChapSent { id, ms });
    }
}
