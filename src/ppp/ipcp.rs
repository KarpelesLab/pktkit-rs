//! IPCP configuration options: IP-Address (RFC 1332 §3.3) and the DNS
//! server addresses of RFC 1877 §1.1/§1.3.

use std::net::Ipv4Addr;

use super::fsm::{CONF_ACK, CONF_REJ, Options};
use super::wire::{self, put_opt};

pub const OPT_ADDR: u8 = 3;
pub const OPT_DNS1: u8 = 129;
pub const OPT_DNS2: u8 = 131;

#[derive(Debug)]
pub struct Ipcp {
    want_addr: Ipv4Addr,
    want_dns: bool,
    /// Our request. `None` once the peer has rejected the option.
    pub addr: Option<Ipv4Addr>,
    pub dns1: Option<Ipv4Addr>,
    pub dns2: Option<Ipv4Addr>,
    /// The peer's address, from the request we acknowledged.
    pub peer_addr: Option<Ipv4Addr>,
}

fn ip(v: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(v).ok().map(Ipv4Addr::from)
}

impl Ipcp {
    pub fn new(want_addr: Ipv4Addr, want_dns: bool) -> Ipcp {
        Ipcp {
            want_addr,
            want_dns,
            addr: None,
            dns1: None,
            dns2: None,
            peer_addr: None,
        }
    }

    /// The local address, once acknowledged; 0.0.0.0 means none was
    /// assigned.
    pub fn local(&self) -> Option<Ipv4Addr> {
        self.addr.filter(|a| !a.is_unspecified())
    }

    pub fn dns(&self) -> Vec<Ipv4Addr> {
        [self.dns1, self.dns2]
            .into_iter()
            .flatten()
            .filter(|a| !a.is_unspecified())
            .collect()
    }
}

impl Options for Ipcp {
    fn reset(&mut self) {
        // 0.0.0.0 asks the peer to assign us one (RFC 1332 §3.3).
        self.addr = Some(self.want_addr);
        let dns = self.want_dns.then_some(Ipv4Addr::UNSPECIFIED);
        self.dns1 = dns;
        self.dns2 = dns;
    }

    fn build_req(&mut self) -> Vec<u8> {
        let mut o = Vec::new();
        for (ty, v) in [
            (OPT_ADDR, self.addr),
            (OPT_DNS1, self.dns1),
            (OPT_DNS2, self.dns2),
        ] {
            if let Some(a) = v {
                put_opt(&mut o, ty, &a.octets());
            }
        }
        o
    }

    fn rcv_req(&mut self, data: &[u8], _allow_nak: bool) -> Option<(u8, Vec<u8>)> {
        let opts = wire::options(data)?;
        let mut peer = None;
        let mut rej = Vec::new();
        for o in opts {
            match (o.ty, ip(o.val)) {
                // We have no address to hand out, so a peer asking for one
                // (0.0.0.0) has the option rejected and goes without.
                (OPT_ADDR, Some(a)) if !a.is_unspecified() => peer = Some(a),
                // VJ compression (2), the deprecated IP-Addresses (1), and a
                // peer asking *us* for DNS servers are all declined.
                _ => rej.extend_from_slice(o.raw),
            }
        }
        Some(if !rej.is_empty() {
            (CONF_REJ, rej)
        } else {
            self.peer_addr = peer;
            (CONF_ACK, data.to_vec())
        })
    }

    fn rcv_nak(&mut self, data: &[u8]) -> bool {
        let Some(opts) = wire::options(data) else {
            return false;
        };
        for o in opts {
            let Some(a) = ip(o.val) else { continue };
            // The peer names the value it will accept: take it, but only
            // for options we are still asking for (a Nak may also hint at
            // options we never sent).
            let slot = match o.ty {
                OPT_ADDR => &mut self.addr,
                OPT_DNS1 => &mut self.dns1,
                OPT_DNS2 => &mut self.dns2,
                _ => continue,
            };
            if slot.is_some() {
                *slot = Some(a);
            }
        }
        true
    }

    fn rcv_rej(&mut self, data: &[u8]) -> bool {
        let Some(opts) = wire::options(data) else {
            return false;
        };
        // Servers without DNS to offer reject 129/131 (RFC 1877 §1): drop
        // them and carry on.
        for o in opts {
            match o.ty {
                OPT_ADDR => self.addr = None,
                OPT_DNS1 => self.dns1 = None,
                OPT_DNS2 => self.dns2 = None,
                _ => {}
            }
        }
        true
    }
}
