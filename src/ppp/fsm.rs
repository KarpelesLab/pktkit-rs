//! The option negotiation automaton of RFC 1661 §4, shared by LCP and IPCP.
//!
//! Transitions follow the state table of §4.1 cell by cell; the comments
//! name the RFC's events (RCR+, RXJ-, TO+ ...) and actions (tlu, scr, ...).
//! The `r` (restart) and `p` (passive) options are not implemented: this
//! engine is a client that always opens actively.

use std::collections::VecDeque;
use std::time::Duration;

use super::wire;
use crate::time::Instant;

pub const CONF_REQ: u8 = 1;
pub const CONF_ACK: u8 = 2;
pub const CONF_NAK: u8 = 3;
pub const CONF_REJ: u8 = 4;
pub const TERM_REQ: u8 = 5;
pub const TERM_ACK: u8 = 6;
pub const CODE_REJ: u8 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Initial,
    Starting,
    Closed,
    Stopped,
    Closing,
    Stopping,
    ReqSent,
    AckRcvd,
    AckSent,
    Opened,
}

impl State {
    /// The states in which the restart timer runs (RFC 1661 §4.6).
    fn timed(self) -> bool {
        matches!(
            self,
            State::Closing | State::Stopping | State::ReqSent | State::AckRcvd | State::AckSent
        )
    }
}

/// The "this layer" actions, reported to the engine that owns the layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    Up,
    Down,
    Started,
    Finished,
}

/// The protocol-specific half of a negotiation: what to ask for and how to
/// answer what the peer asks for.
pub trait Options {
    /// Start a fresh negotiation: our request goes back to the configured
    /// wishes (RFC 1661 §4.1 `irc` + the first `scr`).
    fn reset(&mut self);
    /// The options of our next Configure-Request.
    fn build_req(&mut self) -> Vec<u8>;
    /// Judge the peer's Configure-Request: `(code, options)` to reply with,
    /// or `None` to drop it as malformed. With `allow_nak` false, Max-Failure
    /// has been reached and what would be Nak'd is Rejected (RFC 1661 §4.6).
    /// The peer's values are kept only if the answer is an Ack.
    fn rcv_req(&mut self, opts: &[u8], allow_nak: bool) -> Option<(u8, Vec<u8>)>;
    /// Our request was acknowledged, as sent.
    fn rcv_ack(&mut self, _opts: &[u8]) {}
    /// Adjust our request after a Nak; `false` drops it as malformed.
    fn rcv_nak(&mut self, opts: &[u8]) -> bool;
    /// Adjust our request after a Reject; `false` drops it as malformed.
    fn rcv_rej(&mut self, opts: &[u8]) -> bool;
}

/// The counters and timer of RFC 1661 §4.6.
#[derive(Clone, Copy, Debug)]
pub struct Timers {
    pub restart: Duration,
    pub max_configure: u32,
    pub max_terminate: u32,
    pub max_failure: u32,
}

/// What a step produced: control packets to send and layer events for the
/// engine to act on, in order.
#[derive(Debug)]
pub struct Out {
    pub now: Instant,
    pub packets: Vec<(u16, Vec<u8>)>,
    pub events: VecDeque<(u16, Layer)>,
}

impl Out {
    pub fn new(now: Instant) -> Out {
        Out {
            now,
            packets: Vec::new(),
            events: VecDeque::new(),
        }
    }
}

#[derive(Debug)]
pub struct Fsm {
    proto: u16,
    state: State,
    t: Timers,
    restart: u32,
    /// Configure-Naks sent since the last Configure-Ack (Max-Failure).
    naks: u32,
    deadline: Option<Instant>,
    next_id: u8,
    req_id: u8,
    /// Our last request's options: an Ack must repeat them exactly
    /// (RFC 1661 §5.2).
    sent: Vec<u8>,
    /// The last request already had its answer; later duplicates of it are
    /// ignored rather than restarting the negotiation.
    answered: bool,
}

impl Fsm {
    pub fn new(proto: u16, t: Timers) -> Fsm {
        Fsm {
            proto,
            state: State::Initial,
            t,
            restart: 0,
            naks: 0,
            deadline: None,
            next_id: (crate::rand::unpredictable_u32() & 0xff) as u8,
            req_id: 0,
            sent: Vec::new(),
            answered: true,
        }
    }

    #[inline]
    pub fn state(&self) -> State {
        self.state
    }

    #[inline]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub fn next_id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    fn set(&mut self, s: State) {
        self.state = s;
        if !s.timed() {
            self.deadline = None;
        }
    }

    fn ev(&self, out: &mut Out, l: Layer) {
        out.events.push_back((self.proto, l));
    }

    fn send(&self, out: &mut Out, code: u8, id: u8, data: &[u8]) {
        out.packets.push((self.proto, wire::ctl(code, id, data)));
    }

    fn arm(&mut self, now: Instant) {
        self.deadline = Some(now + self.t.restart);
    }

    /// `irc` for a negotiation, plus going back to the configured options.
    fn fresh(&mut self, o: &mut dyn Options) {
        o.reset();
        self.naks = 0;
        self.restart = self.t.max_configure;
    }

    fn scr(&mut self, o: &mut dyn Options, out: &mut Out) {
        self.restart = self.restart.saturating_sub(1);
        self.req_id = self.next_id();
        self.sent = o.build_req();
        self.answered = false;
        self.send(out, CONF_REQ, self.req_id, &self.sent);
        self.arm(out.now);
    }

    fn str(&mut self, out: &mut Out) {
        self.restart = self.restart.saturating_sub(1);
        let id = self.next_id();
        self.send(out, TERM_REQ, id, &[]);
        self.arm(out.now);
    }

    fn sta(&self, out: &mut Out, id: u8) {
        self.send(out, TERM_ACK, id, &[]);
    }

    // --- Administrative and lower-layer events -----------------------------

    pub fn up(&mut self, o: &mut dyn Options, out: &mut Out) {
        match self.state {
            State::Initial => self.set(State::Closed),
            State::Starting => {
                self.fresh(o);
                self.scr(o, out);
                self.set(State::ReqSent);
            }
            _ => {}
        }
    }

    pub fn down(&mut self, out: &mut Out) {
        match self.state {
            State::Closed | State::Closing => self.set(State::Initial),
            State::Stopped => {
                self.ev(out, Layer::Started);
                self.set(State::Starting);
            }
            State::Stopping | State::ReqSent | State::AckRcvd | State::AckSent => {
                self.set(State::Starting)
            }
            State::Opened => {
                self.ev(out, Layer::Down);
                self.set(State::Starting);
            }
            State::Initial | State::Starting => {}
        }
    }

    pub fn open(&mut self, o: &mut dyn Options, out: &mut Out) {
        match self.state {
            State::Initial => {
                self.ev(out, Layer::Started);
                self.set(State::Starting);
            }
            State::Closed => {
                self.fresh(o);
                self.scr(o, out);
                self.set(State::ReqSent);
            }
            State::Closing => self.set(State::Stopping),
            _ => {}
        }
    }

    pub fn close(&mut self, out: &mut Out) {
        match self.state {
            State::Starting => {
                self.ev(out, Layer::Finished);
                self.set(State::Initial);
            }
            State::Stopped => self.set(State::Closed),
            State::Stopping => self.set(State::Closing),
            State::ReqSent | State::AckRcvd | State::AckSent => {
                self.restart = self.t.max_terminate;
                self.str(out);
                self.set(State::Closing);
            }
            State::Opened => {
                self.ev(out, Layer::Down);
                self.restart = self.t.max_terminate;
                self.str(out);
                self.set(State::Closing);
            }
            State::Initial | State::Closed | State::Closing => {}
        }
    }

    /// Run the restart timer. Returns `true` on TO-, when the counter ran
    /// out and the layer gave up.
    pub fn timeout(&mut self, o: &mut dyn Options, out: &mut Out) -> bool {
        match self.deadline {
            Some(d) if out.now >= d => {}
            _ => return false,
        }
        self.deadline = None;
        if self.restart > 0 {
            // TO+
            match self.state {
                State::Closing | State::Stopping => self.str(out),
                State::ReqSent | State::AckSent => self.scr(o, out),
                State::AckRcvd => {
                    self.scr(o, out);
                    self.set(State::ReqSent);
                }
                _ => {}
            }
            false
        } else {
            // TO-
            match self.state {
                State::Closing => {
                    self.ev(out, Layer::Finished);
                    self.set(State::Closed);
                }
                State::Stopping | State::ReqSent | State::AckRcvd | State::AckSent => {
                    self.ev(out, Layer::Finished);
                    self.set(State::Stopped);
                }
                _ => return false,
            }
            true
        }
    }

    // --- Received packets ---------------------------------------------------

    /// Handle a received control packet. Returns `false` for a code this
    /// automaton does not know, which the caller either handles itself (LCP's
    /// Echo and friends) or answers with a Code-Reject.
    pub fn input(
        &mut self,
        o: &mut dyn Options,
        code: u8,
        id: u8,
        data: &[u8],
        out: &mut Out,
    ) -> bool {
        // The table has no entries for these: the lower layer is not up, so
        // nothing should have arrived.
        if matches!(self.state, State::Initial | State::Starting) {
            return true;
        }
        match code {
            CONF_REQ => self.rcr(o, id, data, out),
            CONF_ACK => self.rca(o, id, data, out),
            CONF_NAK | CONF_REJ => self.rcn(o, code, id, data, out),
            TERM_REQ => self.rtr(id, out),
            TERM_ACK => self.rta(o, out),
            CODE_REJ => {
                // Rejecting a code the negotiation itself needs is fatal
                // (RXJ-); anything else, such as LCP's Echo, is not (RXJ+).
                let fatal = data.first().is_none_or(|c| (1..=7).contains(c));
                self.rxj(!fatal, out);
            }
            _ => return false,
        }
        true
    }

    fn rcr(&mut self, o: &mut dyn Options, id: u8, data: &[u8], out: &mut Out) {
        match self.state {
            State::Closed => return self.sta(out, id),
            State::Closing | State::Stopping => return,
            _ => {}
        }
        let Some((code, resp)) = o.rcv_req(data, self.naks < self.t.max_failure) else {
            return;
        };
        let good = code == CONF_ACK;
        let prev = self.state;
        match prev {
            State::Stopped => {
                self.fresh(o);
                self.scr(o, out);
            }
            State::Opened => {
                self.ev(out, Layer::Down);
                self.fresh(o);
                self.scr(o, out);
            }
            _ => {}
        }
        if good {
            self.naks = 0;
        } else if code == CONF_NAK {
            self.naks += 1;
        }
        self.send(out, code, id, &resp);
        let next = match (prev, good) {
            (State::AckRcvd, true) => {
                self.ev(out, Layer::Up);
                State::Opened
            }
            (State::AckRcvd, false) => State::AckRcvd,
            (_, true) => State::AckSent,
            (_, false) => State::ReqSent,
        };
        self.set(next);
    }

    fn rca(&mut self, o: &mut dyn Options, id: u8, data: &[u8], out: &mut Out) {
        match self.state {
            State::Closed | State::Stopped => return self.sta(out, id),
            State::Closing | State::Stopping => return,
            _ => {}
        }
        if self.answered || id != self.req_id || data != self.sent.as_slice() {
            return;
        }
        self.answered = true;
        o.rcv_ack(data);
        match self.state {
            State::ReqSent => {
                self.restart = self.t.max_configure;
                self.set(State::AckRcvd);
            }
            State::AckRcvd => {
                // Crossed connection.
                self.scr(o, out);
                self.set(State::ReqSent);
            }
            State::AckSent => {
                self.restart = self.t.max_configure;
                self.set(State::Opened);
                self.ev(out, Layer::Up);
            }
            State::Opened => {
                self.ev(out, Layer::Down);
                self.fresh(o);
                self.scr(o, out);
                self.set(State::ReqSent);
            }
            _ => {}
        }
    }

    fn rcn(&mut self, o: &mut dyn Options, code: u8, id: u8, data: &[u8], out: &mut Out) {
        match self.state {
            State::Closed | State::Stopped => return self.sta(out, id),
            State::Closing | State::Stopping => return,
            _ => {}
        }
        if self.answered || id != self.req_id {
            return;
        }
        if self.state == State::Opened {
            self.answered = true;
            self.ev(out, Layer::Down);
            self.fresh(o);
            self.scr(o, out);
            self.set(State::ReqSent);
            return;
        }
        let ok = if code == CONF_NAK {
            o.rcv_nak(data)
        } else {
            o.rcv_rej(data)
        };
        if !ok {
            return;
        }
        self.answered = true;
        match self.state {
            State::ReqSent => {
                self.restart = self.t.max_configure;
                self.scr(o, out);
            }
            State::AckRcvd => {
                self.scr(o, out);
                self.set(State::ReqSent);
            }
            State::AckSent => {
                self.restart = self.t.max_configure;
                self.scr(o, out);
            }
            _ => {}
        }
    }

    fn rtr(&mut self, id: u8, out: &mut Out) {
        match self.state {
            State::Opened => {
                self.ev(out, Layer::Down);
                // zrc: wait one restart period for the peer to see the Ack
                // before declaring the layer finished.
                self.restart = 0;
                self.sta(out, id);
                self.arm(out.now);
                self.set(State::Stopping);
            }
            State::AckRcvd | State::AckSent => {
                self.sta(out, id);
                self.set(State::ReqSent);
            }
            _ => self.sta(out, id),
        }
    }

    fn rta(&mut self, o: &mut dyn Options, out: &mut Out) {
        match self.state {
            State::Closing => {
                self.ev(out, Layer::Finished);
                self.set(State::Closed);
            }
            State::Stopping => {
                self.ev(out, Layer::Finished);
                self.set(State::Stopped);
            }
            State::AckRcvd => self.set(State::ReqSent),
            State::Opened => {
                self.ev(out, Layer::Down);
                self.fresh(o);
                self.scr(o, out);
                self.set(State::ReqSent);
            }
            _ => {}
        }
    }

    /// RXJ+ (`ok`) or RXJ-: a Code-Reject, or for an NCP, an LCP
    /// Protocol-Reject naming it.
    pub fn rxj(&mut self, ok: bool, out: &mut Out) {
        if ok {
            if self.state == State::AckRcvd {
                self.set(State::ReqSent);
            }
            return;
        }
        match self.state {
            State::Closed | State::Closing => {
                self.ev(out, Layer::Finished);
                self.set(State::Closed);
            }
            State::Stopped | State::Stopping | State::ReqSent | State::AckRcvd | State::AckSent => {
                self.ev(out, Layer::Finished);
                self.set(State::Stopped);
            }
            State::Opened => {
                self.ev(out, Layer::Down);
                self.restart = self.t.max_terminate;
                self.str(out);
                self.set(State::Stopping);
            }
            State::Initial | State::Starting => {}
        }
    }

    /// Send a Code-Reject for `pkt`, cut to fit the peer's MRU.
    pub fn send_code_reject(&mut self, pkt: &[u8], mru: usize, out: &mut Out) {
        if matches!(self.state, State::Initial | State::Starting) {
            return;
        }
        let id = self.next_id();
        let n = pkt.len().min(mru.saturating_sub(4));
        self.send(out, CODE_REJ, id, &pkt[..n]);
    }

    /// Send an arbitrary packet of this protocol (LCP's Echo, Protocol-Reject).
    pub fn send_raw(&self, out: &mut Out, code: u8, id: u8, data: &[u8]) {
        self.send(out, code, id, data);
    }
}
