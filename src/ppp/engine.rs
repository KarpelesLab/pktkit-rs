//! The PPP link: phases (RFC 1661 §3.2), LCP, authentication and IPCP wired
//! together. Pure state machine: it is handed time and frames and returns
//! frames and notifications, so [`Ppp`](super::Ppp) can run every callback
//! without holding its lock.

use std::net::Ipv4Addr;

use super::auth::{AuthClient, AuthEvent, Creds};
use super::fsm::{Fsm, Layer, Out, State, Timers};
use super::ipcp::Ipcp;
use super::lcp::{self, Lcp};
use super::wire::{self, CHAP, IPCP, IPV4, LCP, PAP};
use super::{AuthProtocol, LinkInfo, PppConfig, PppState};
use crate::time::Instant;

/// Requests carrying our own Magic-Number before the link is declared
/// looped back; pppd's `lcp-max-loopback` default.
const LOOPBACK_FAIL: u32 = 10;

fn creds(cfg: &PppConfig) -> Creds<'_> {
    Creds {
        user: &cfg.username,
        password: &cfg.password,
        restart: cfg.restart_timer,
        max_configure: cfg.max_configure.max(1),
        timeout: cfg.auth_timeout,
    }
}

#[derive(Debug)]
pub enum Note {
    Up(LinkInfo),
    Down,
    Finished,
}

/// What one step produced, for the caller to act on after unlocking.
#[derive(Debug, Default)]
pub struct Output {
    pub frames: Vec<Vec<u8>>,
    pub notes: Vec<Note>,
}

#[derive(Debug)]
pub struct Engine {
    cfg: PppConfig,
    lcp: Fsm,
    lcp_o: Lcp,
    ipcp: Fsm,
    ipcp_o: Ipcp,
    auth: AuthClient,
    /// Authentication done, or not asked for: the link is in (or past) the
    /// Network phase while LCP is open.
    authed: bool,
    started: bool,
    /// The peer terminated an open IPCP: once the Terminate-Ack has had
    /// its restart period, IPCP negotiates again instead of the link
    /// closing for want of a network protocol.
    ipcp_restart: bool,
    echo_next: Option<Instant>,
    echo_pending: u32,
    // What the peer agreed to receive, valid while LCP is open.
    tx_pfc: bool,
    tx_acfc: bool,
    peer_mru: u16,
    pub link: Option<LinkInfo>,
    pub last_error: Option<String>,
    notes: Vec<Note>,
}

impl Engine {
    pub fn new(cfg: PppConfig) -> Engine {
        let t = Timers {
            restart: cfg.restart_timer,
            max_configure: cfg.max_configure.max(1),
            max_terminate: cfg.max_terminate.max(1),
            max_failure: cfg.max_failure,
        };
        // Strongest first: it is what we Nak toward when the peer asks for
        // something we do not do.
        let allowed = [
            (cfg.allow_mschapv2, AuthProtocol::MsChapV2),
            (cfg.allow_chap_md5, AuthProtocol::ChapMd5),
            (cfg.allow_pap, AuthProtocol::Pap),
        ]
        .into_iter()
        .filter_map(|(on, p)| on.then_some(p))
        .collect();
        Engine {
            lcp: Fsm::new(LCP, t),
            lcp_o: Lcp::new(
                cfg.mru,
                cfg.pfc,
                cfg.acfc,
                cfg.magic,
                allowed,
                cfg.preferred_auth,
            ),
            ipcp: Fsm::new(IPCP, t),
            ipcp_o: Ipcp::new(cfg.requested_addr, cfg.request_dns),
            auth: AuthClient::default(),
            authed: false,
            started: false,
            ipcp_restart: false,
            echo_next: None,
            echo_pending: 0,
            tx_pfc: false,
            tx_acfc: false,
            peer_mru: lcp::DEFAULT_MRU,
            link: None,
            last_error: None,
            notes: Vec::new(),
            cfg,
        }
    }

    pub fn state(&self) -> PppState {
        match self.lcp.state() {
            State::Opened if !self.authed => PppState::Authenticate,
            State::Opened if self.link.is_some() => PppState::Opened,
            State::Opened => PppState::Network,
            State::ReqSent | State::AckRcvd | State::AckSent => PppState::Establish,
            State::Closing | State::Stopping => PppState::Terminating,
            State::Starting if self.started => PppState::Establish,
            _ => PppState::Dead,
        }
    }

    /// The largest information field the peer accepts.
    pub fn mtu(&self) -> u16 {
        self.peer_mru
    }

    pub fn auth_protocol(&self) -> Option<AuthProtocol> {
        (self.lcp.state() == State::Opened)
            .then_some(self.lcp_o.peer.auth)
            .flatten()
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        [
            self.lcp.deadline(),
            self.ipcp.deadline(),
            self.auth.deadline(),
            self.echo_next,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Run `f`, then everything the layer events it raised lead to, and
    /// encode what is to be sent.
    fn step(&mut self, now: Instant, f: impl FnOnce(&mut Engine, &mut Out)) -> Output {
        let mut out = Out::new(now);
        f(self, &mut out);
        self.drain(&mut out);
        let frames = out
            .packets
            .iter()
            .map(|(proto, pkt)| self.encode(*proto, pkt))
            .collect();
        Output {
            frames,
            notes: std::mem::take(&mut self.notes),
        }
    }

    fn encode(&self, proto: u16, info: &[u8]) -> Vec<u8> {
        // LCP always goes out in full (RFC 1661 §6.5-6.6), so a peer that
        // lost its state can still read it.
        let lcp = proto == LCP;
        wire::encode(proto, info, self.tx_acfc && !lcp, self.tx_pfc && !lcp)
    }

    /// Encapsulate an IPv4 datagram, if IPCP is open.
    pub fn encap_ipv4(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if self.link.is_none() || pkt.len() > self.peer_mru as usize {
            return None;
        }
        Some(self.encode(IPV4, pkt))
    }

    pub fn ipv4_open(&self) -> bool {
        self.link.is_some()
    }

    // --- Administrative events --------------------------------------------

    pub fn start(&mut self, now: Instant) -> Output {
        self.step(now, |e, out| {
            if e.started {
                return;
            }
            e.started = true;
            e.ipcp_restart = false;
            e.last_error = None;
            e.lcp_o.loops = 0;
            // The transport is there already: Open and Up together.
            e.lcp.open(&mut e.lcp_o, out);
            e.lcp.up(&mut e.lcp_o, out);
        })
    }

    pub fn close(&mut self, now: Instant, why: &str) -> Output {
        self.step(now, |e, out| e.close_link(why, out))
    }

    fn close_link(&mut self, why: &str, out: &mut Out) {
        if self.last_error.is_none() {
            self.last_error = Some(why.to_string());
        }
        self.lcp.close(out);
    }

    /// The transport went away: nothing more can be sent, so skip
    /// Terminate-Request and go straight down.
    pub fn lower_down(&mut self, now: Instant) -> Output {
        self.step(now, |e, out| {
            if e.last_error.is_none() {
                e.last_error = Some("lower layer down".into());
            }
            e.lcp.down(out);
            e.lcp.close(out);
            // Down from Closing lands in Initial without a Finished event;
            // the link is over all the same.
            if e.started && e.lcp.state() == State::Initial {
                out.events.push_back((LCP, Layer::Finished));
            }
        })
    }

    pub fn timers(&mut self, now: Instant) -> Output {
        self.step(now, |e, out| {
            let negotiating = matches!(
                e.lcp.state(),
                State::ReqSent | State::AckRcvd | State::AckSent
            );
            if e.lcp.timeout(&mut e.lcp_o, out) && negotiating {
                e.last_error
                    .get_or_insert_with(|| "LCP: peer not responding".into());
            }
            if e.ipcp.timeout(&mut e.ipcp_o, out) {
                e.last_error
                    .get_or_insert_with(|| "IPCP: negotiation timed out".into());
            }
            let ev = e.auth.timeout(creds(&e.cfg), out);
            e.auth_event(ev, out);
            e.echo(out);
        })
    }

    fn echo(&mut self, out: &mut Out) {
        let Some(next) = self.echo_next else { return };
        if out.now < next || self.lcp.state() != State::Opened {
            return;
        }
        if self.echo_pending >= self.cfg.echo_failures.max(1) {
            self.echo_next = None;
            return self.close_link("LCP: no echo reply from peer", out);
        }
        self.echo_pending += 1;
        let id = self.lcp.next_id();
        let magic = self.lcp_o.echo_magic().to_be_bytes();
        self.lcp.send_raw(out, lcp::ECHO_REQ, id, &magic);
        self.echo_next = Some(out.now + self.cfg.echo_interval);
    }

    // --- Received frames ----------------------------------------------------

    /// Handle a control frame (anything but IP data).
    pub fn input(&mut self, now: Instant, proto: u16, info: &[u8]) -> Output {
        self.step(now, |e, out| e.input_inner(proto, info, out))
    }

    fn input_inner(&mut self, proto: u16, info: &[u8], out: &mut Out) {
        let lcp_open = self.lcp.state() == State::Opened;
        match proto {
            LCP => self.input_lcp(info, out),
            // Authentication packets outside the Authenticate phase are
            // dropped (RFC 1661 §3.5), except CHAP re-challenges later on.
            PAP | CHAP if lcp_open => {
                let ev = self.auth.input(proto, info, creds(&self.cfg), out);
                self.auth_event(ev, out);
            }
            PAP | CHAP => {}
            // NCP packets before the Network phase are silently discarded
            // (RFC 1661 §3.6).
            IPCP if lcp_open && self.authed => {
                let Some((code, id, data)) = wire::parse_ctl(info) else {
                    return;
                };
                // RFC 1661 §3.7 lets the peer close one NCP and leave the
                // link up, as servers do to renumber a client: we want IP,
                // so we ask for it again (see `drain`).
                if code == super::fsm::TERM_REQ && self.ipcp.state() == State::Opened {
                    self.ipcp_restart = true;
                }
                if !self.ipcp.input(&mut self.ipcp_o, code, id, data, out) {
                    self.ipcp
                        .send_code_reject(info, self.peer_mru as usize, out);
                }
            }
            IPCP | IPV4 => {}
            // RFC 1661 §5.7: an unknown protocol is Protocol-Rejected, which
            // is also how IPV6CP, CCP and the like are declined.
            _ if lcp_open => {
                let mut d = proto.to_be_bytes().to_vec();
                let room = (self.peer_mru as usize).saturating_sub(6);
                d.extend_from_slice(&info[..info.len().min(room)]);
                let id = self.lcp.next_id();
                self.lcp.send_raw(out, lcp::PROTO_REJ, id, &d);
            }
            _ => {}
        }
    }

    fn input_lcp(&mut self, info: &[u8], out: &mut Out) {
        let Some((code, id, data)) = wire::parse_ctl(info) else {
            return;
        };
        if code == super::fsm::TERM_REQ && self.lcp.state() == State::Opened {
            self.last_error
                .get_or_insert_with(|| "LCP: terminated by peer".into());
        }
        if self.lcp.input(&mut self.lcp_o, code, id, data, out) {
            if self.lcp_o.loops >= LOOPBACK_FAIL {
                self.lcp_o.loops = 0;
                self.close_link("LCP: link looped back", out);
            }
            return;
        }
        let open = self.lcp.state() == State::Opened;
        let ours = self.lcp_o.magic.filter(|&m| m != 0);
        let theirs = data
            .get(..4)
            .map(|m| u32::from_be_bytes([m[0], m[1], m[2], m[3]]));
        match code {
            // These are only meaningful in the Opened state (RFC 1661 §5.7-5.9).
            lcp::PROTO_REJ if open => {
                if theirs.is_none() {
                    return;
                }
                match u16::from_be_bytes([data[0], data[1]]) {
                    // Not a pause the peer may end: no restart.
                    IPCP => {
                        self.ipcp_restart = false;
                        self.ipcp.rxj(false, out);
                    }
                    // We stop sending datagrams the peer cannot take, which
                    // closing IPCP achieves.
                    IPV4 => {
                        self.ipcp_restart = false;
                        self.ipcp.close(out);
                    }
                    _ => {}
                }
            }
            lcp::ECHO_REQ if open => {
                // Our own magic coming back is a loop, not a peer.
                if theirs.is_none() || (ours.is_some() && theirs == ours) {
                    return;
                }
                let mut d = self.lcp_o.echo_magic().to_be_bytes().to_vec();
                d.extend_from_slice(&data[4..]);
                d.truncate((self.peer_mru as usize).saturating_sub(4));
                self.lcp.send_raw(out, lcp::ECHO_REP, id, &d);
            }
            lcp::ECHO_REP if open => {
                if theirs.is_none() || (ours.is_some() && theirs == ours) {
                    return;
                }
                self.echo_pending = 0;
            }
            lcp::PROTO_REJ | lcp::ECHO_REQ | lcp::ECHO_REP | lcp::DISCARD_REQ => {}
            _ => self.lcp.send_code_reject(info, self.peer_mru as usize, out),
        }
    }

    fn auth_event(&mut self, ev: AuthEvent, out: &mut Out) {
        match ev {
            AuthEvent::Nothing => {}
            AuthEvent::Success => {
                if !self.authed {
                    self.enter_network(out);
                }
            }
            AuthEvent::Failure(why) => self.close_link(&why, out),
        }
    }

    // --- Layer events -------------------------------------------------------

    fn drain(&mut self, out: &mut Out) {
        while let Some((proto, ev)) = out.events.pop_front() {
            match (proto, ev) {
                (LCP, Layer::Up) => self.lcp_up(out),
                (LCP, Layer::Down) => self.lcp_down(out),
                (LCP, Layer::Finished) => self.finish(out),
                (IPCP, Layer::Up) => self.ipcp_up(),
                (IPCP, Layer::Down) => {
                    if self.link.take().is_some() {
                        self.notes.push(Note::Down);
                    }
                }
                // Once per peer Terminate: a restarted negotiation that
                // fails in turn ends the link below.
                (IPCP, Layer::Finished)
                    if self.lcp.state() == State::Opened && self.ipcp_restart =>
                {
                    self.ipcp_restart = false;
                    // Stopped -> Closed -> Req-Sent: a fresh Configure-Request.
                    self.ipcp.close(out);
                    self.ipcp.open(&mut self.ipcp_o, out);
                }
                // With no network protocol left the link has no purpose
                // (RFC 1661 §3.7).
                (IPCP, Layer::Finished) if self.lcp.state() == State::Opened => {
                    self.close_link("IPCP: negotiation failed", out)
                }
                _ => {}
            }
        }
    }

    fn lcp_up(&mut self, out: &mut Out) {
        let peer = self.lcp_o.peer;
        self.tx_pfc = peer.pfc;
        self.tx_acfc = peer.acfc;
        self.peer_mru = peer.mru;
        self.echo_pending = 0;
        self.echo_next =
            (!self.cfg.echo_interval.is_zero()).then(|| out.now + self.cfg.echo_interval);
        match peer.auth {
            Some(p) => {
                self.authed = false;
                self.auth.start(p, creds(&self.cfg), out);
            }
            None => self.enter_network(out),
        }
    }

    fn enter_network(&mut self, out: &mut Out) {
        self.authed = true;
        self.ipcp.open(&mut self.ipcp_o, out);
        self.ipcp.up(&mut self.ipcp_o, out);
    }

    fn lcp_down(&mut self, out: &mut Out) {
        self.tx_pfc = false;
        self.tx_acfc = false;
        self.peer_mru = lcp::DEFAULT_MRU;
        self.echo_next = None;
        self.auth.reset();
        self.authed = false;
        self.ipcp_restart = false;
        self.ipcp.down(out);
    }

    /// LCP gave up or finished terminating: the link is dead. A client does
    /// not wait passively in Stopped for the peer to try again; it returns to
    /// Initial so a later [`start`](Self::start) begins afresh.
    fn finish(&mut self, out: &mut Out) {
        self.lcp.close(out);
        self.lcp.down(out);
        self.ipcp.down(out);
        self.ipcp.close(out);
        self.echo_next = None;
        if self.started {
            self.started = false;
            self.notes.push(Note::Finished);
        }
    }

    fn ipcp_up(&mut self) {
        let Some(local) = self.ipcp_o.local() else {
            // An address is the point of IPCP for us; without one there is
            // nothing to route. Stay in the Network phase, reported as such.
            self.last_error = Some("IPCP: no address assigned".into());
            return;
        };
        let info = LinkInfo {
            local,
            peer: self.ipcp_o.peer_addr,
            dns: self.ipcp_o.dns(),
            mtu: self.peer_mru,
        };
        self.link = Some(info.clone());
        self.notes.push(Note::Up(info));
    }

    pub fn peer_addr(&self) -> Option<Ipv4Addr> {
        self.link.as_ref().and_then(|l| l.peer)
    }
}
