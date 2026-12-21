//! LCP configuration options (RFC 1661 §6) and the authentication-protocol
//! choice (RFC 1334 §3.1, RFC 1994 §3, RFC 2759 §2).

use super::AuthProtocol;
use super::fsm::{CONF_ACK, CONF_NAK, CONF_REJ, Options};
use super::wire::{self, put_opt};

pub const OPT_MRU: u8 = 1;
pub const OPT_ACCM: u8 = 2;
pub const OPT_AUTH: u8 = 3;
pub const OPT_MAGIC: u8 = 5;
pub const OPT_PFC: u8 = 7;
pub const OPT_ACFC: u8 = 8;

pub const PROTO_REJ: u8 = 8;
pub const ECHO_REQ: u8 = 9;
pub const ECHO_REP: u8 = 10;
pub const DISCARD_REQ: u8 = 11;

pub const DEFAULT_MRU: u16 = 1500;
/// The smallest MRU we let the peer declare; the value pppd enforces.
const MIN_MRU: u16 = 128;

const CHAP_MD5: u8 = 5;
const CHAP_MSV2: u8 = 0x81;

/// What the peer asked for in the request we acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerOpts {
    pub mru: u16,
    pub pfc: bool,
    pub acfc: bool,
    pub magic: u32,
    pub auth: Option<AuthProtocol>,
}

impl Default for PeerOpts {
    fn default() -> Self {
        PeerOpts {
            mru: DEFAULT_MRU,
            pfc: false,
            acfc: false,
            magic: 0,
            auth: None,
        }
    }
}

#[derive(Debug)]
pub struct Lcp {
    // Policy, from the config.
    want_mru: u16,
    want_pfc: bool,
    want_acfc: bool,
    want_magic: bool,
    /// Acceptable auth protocols, strongest first.
    allowed: Vec<AuthProtocol>,
    preferred: Option<AuthProtocol>,

    // Our current request.
    req_mru: Option<u16>,
    pub magic: Option<u32>,
    req_pfc: bool,
    req_acfc: bool,

    /// Committed only when we Ack.
    pub peer: PeerOpts,
    /// Naks we sent steering the peer toward `preferred`; after one, any
    /// allowed protocol is taken so the two sides cannot argue forever.
    auth_naks: u32,
    /// Requests that carried our own Magic-Number: a looped-back link
    /// (RFC 1661 §6.4).
    pub loops: u32,
}

impl Lcp {
    pub fn new(
        mru: u16,
        pfc: bool,
        acfc: bool,
        magic: bool,
        allowed: Vec<AuthProtocol>,
        preferred: Option<AuthProtocol>,
    ) -> Lcp {
        Lcp {
            want_mru: mru,
            want_pfc: pfc,
            want_acfc: acfc,
            want_magic: magic,
            allowed,
            preferred,
            req_mru: None,
            magic: None,
            req_pfc: false,
            req_acfc: false,
            peer: PeerOpts::default(),
            auth_naks: 0,
            loops: 0,
        }
    }

    /// The Magic-Number to put in Echo packets: ours if negotiated, else
    /// zero (RFC 1661 §5.8).
    pub fn echo_magic(&self) -> u32 {
        self.magic.unwrap_or(0)
    }

    fn best_allowed(&self) -> Option<AuthProtocol> {
        self.preferred
            .filter(|p| self.allowed.contains(p))
            .or_else(|| self.allowed.first().copied())
    }

    /// Judge an Authentication-Protocol option. `Ok` accepts it; `Err(Some)`
    /// Naks toward another; `Err(None)` Rejects it.
    fn judge_auth(&mut self, val: &[u8]) -> Result<AuthProtocol, Option<AuthProtocol>> {
        let asked = match val {
            [0xc0, 0x23] => Some(AuthProtocol::Pap),
            [0xc2, 0x23, CHAP_MD5] => Some(AuthProtocol::ChapMd5),
            [0xc2, 0x23, CHAP_MSV2] => Some(AuthProtocol::MsChapV2),
            _ => None,
        };
        match asked {
            Some(a) if self.allowed.contains(&a) => {
                if let Some(p) = self.best_allowed()
                    && p != a
                    && self.preferred.is_some()
                    && self.auth_naks == 0
                {
                    self.auth_naks += 1;
                    return Err(Some(p));
                }
                Ok(a)
            }
            _ => Err(self.best_allowed()),
        }
    }

    fn new_magic(&self) -> u32 {
        loop {
            let m = crate::rand::unpredictable_u32();
            if m != 0 && Some(m) != self.magic {
                return m;
            }
        }
    }
}

pub fn auth_option(p: AuthProtocol) -> Vec<u8> {
    match p {
        AuthProtocol::Pap => vec![0xc0, 0x23],
        AuthProtocol::ChapMd5 => vec![0xc2, 0x23, CHAP_MD5],
        AuthProtocol::MsChapV2 => vec![0xc2, 0x23, CHAP_MSV2],
    }
}

impl Options for Lcp {
    fn reset(&mut self) {
        self.req_mru = (self.want_mru != DEFAULT_MRU).then_some(self.want_mru);
        self.magic = self.want_magic.then(|| self.new_magic());
        self.req_pfc = self.want_pfc;
        self.req_acfc = self.want_acfc;
        self.auth_naks = 0;
    }

    fn build_req(&mut self) -> Vec<u8> {
        let mut o = Vec::new();
        if let Some(m) = self.req_mru {
            put_opt(&mut o, OPT_MRU, &m.to_be_bytes());
        }
        if let Some(m) = self.magic {
            put_opt(&mut o, OPT_MAGIC, &m.to_be_bytes());
        }
        if self.req_pfc {
            put_opt(&mut o, OPT_PFC, &[]);
        }
        if self.req_acfc {
            put_opt(&mut o, OPT_ACFC, &[]);
        }
        o
    }

    fn rcv_req(&mut self, data: &[u8], allow_nak: bool) -> Option<(u8, Vec<u8>)> {
        let opts = wire::options(data)?;
        let mut peer = PeerOpts::default();
        let (mut nak, mut rej) = (Vec::new(), Vec::new());
        for o in opts {
            // What to Nak with, if the value is unacceptable.
            let mut suggest: Option<Vec<u8>> = None;
            // Loop detection only works while Magic-Numbers keep being
            // exchanged, so a collision is always Nak'd, Max-Failure or not.
            let mut must_nak = false;
            match (o.ty, o.val.len()) {
                (OPT_MRU, 2) => {
                    let m = u16::from_be_bytes([o.val[0], o.val[1]]);
                    if m < MIN_MRU {
                        suggest = Some(MIN_MRU.to_be_bytes().to_vec());
                    } else {
                        peer.mru = m;
                    }
                }
                // Meaningless without HDLC framing, but harmless to accept:
                // some LNSes insist on it.
                (OPT_ACCM, 4) => {}
                (OPT_AUTH, n) if n >= 2 => match self.judge_auth(o.val) {
                    Ok(a) => peer.auth = Some(a),
                    Err(Some(p)) => suggest = Some(auth_option(p)),
                    Err(None) => rej.extend_from_slice(o.raw),
                },
                (OPT_MAGIC, 4) => {
                    let m = u32::from_be_bytes([o.val[0], o.val[1], o.val[2], o.val[3]]);
                    if m == 0 || Some(m) == self.magic {
                        // Our own number back is a sign of a loop. Suggest
                        // another and change ours too, so two peers that
                        // merely collided move apart (RFC 1661 §6.4).
                        if m != 0 {
                            self.loops += 1;
                            self.magic = Some(self.new_magic());
                        }
                        suggest = Some(self.new_magic().to_be_bytes().to_vec());
                        must_nak = true;
                    } else {
                        peer.magic = m;
                    }
                }
                (OPT_PFC, 0) => peer.pfc = true,
                (OPT_ACFC, 0) => peer.acfc = true,
                _ => rej.extend_from_slice(o.raw),
            }
            if let Some(v) = suggest {
                if allow_nak || must_nak {
                    put_opt(&mut nak, o.ty, &v);
                } else {
                    rej.extend_from_slice(o.raw);
                }
            }
        }
        // RFC 1661 §5.3-5.4: Reject wins over Nak, Nak over Ack.
        Some(if !rej.is_empty() {
            (CONF_REJ, rej)
        } else if !nak.is_empty() {
            (CONF_NAK, nak)
        } else {
            self.peer = peer;
            (CONF_ACK, data.to_vec())
        })
    }

    fn rcv_nak(&mut self, data: &[u8]) -> bool {
        let Some(opts) = wire::options(data) else {
            return false;
        };
        for o in opts {
            match (o.ty, o.val.len()) {
                (OPT_MRU, 2) => {
                    let m = u16::from_be_bytes([o.val[0], o.val[1]]);
                    self.req_mru = Some(m.max(MIN_MRU));
                }
                (OPT_MAGIC, 4) => self.magic = Some(self.new_magic()),
                // Nothing else we send has a value to change, and hints about
                // options we did not ask for are not taken.
                _ => {}
            }
        }
        true
    }

    fn rcv_rej(&mut self, data: &[u8]) -> bool {
        let Some(opts) = wire::options(data) else {
            return false;
        };
        for o in opts {
            match o.ty {
                OPT_MRU => self.req_mru = None,
                OPT_MAGIC => self.magic = None,
                OPT_PFC => self.req_pfc = false,
                OPT_ACFC => self.req_acfc = false,
                _ => {}
            }
        }
        true
    }
}
