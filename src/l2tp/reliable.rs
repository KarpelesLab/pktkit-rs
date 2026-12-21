//! The reliable control channel of RFC 2661 §5.8, without I/O: Ns/Nr
//! sequencing, acknowledgement, retransmission with exponential backoff,
//! the peer's receive window and in-order delivery of what arrives early.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use super::wire;
use crate::time::Instant;

/// What happened to a received, sequenced control message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Received {
    /// It and possibly queued successors are now in order: process these
    /// bodies, oldest first.
    Deliver(Vec<Vec<u8>>),
    /// A duplicate or an early arrival held back; only an ack is due.
    Held,
}

#[derive(Debug)]
pub(crate) struct Reliable {
    /// Ns the next new message gets.
    next_ns: u16,
    /// Our Nr: the Ns we expect next from the peer.
    expected: u16,
    /// Sent and not yet acknowledged, oldest first.
    inflight: VecDeque<Vec<u8>>,
    /// Numbered but held back by the peer's window.
    queued: VecDeque<Vec<u8>>,
    peer_window: u16,
    local_window: u16,
    /// Early arrivals, keyed by distance ahead of `expected`.
    early: BTreeMap<u16, Vec<u8>>,
    retries: u32,
    deadline: Option<Instant>,
    rto_initial: Duration,
    rto_max: Duration,
    max_retries: u32,
    /// A received message has not yet been acknowledged by anything sent.
    ack_pending: bool,
}

/// Retransmission gave up: the peer is unreachable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

impl Reliable {
    pub(crate) fn new(
        local_window: u16,
        rto_initial: Duration,
        rto_max: Duration,
        max_retries: u32,
    ) -> Self {
        Reliable {
            next_ns: 0,
            expected: 0,
            inflight: VecDeque::new(),
            queued: VecDeque::new(),
            // Until SCCRP tells us otherwise only SCCRQ is outstanding, and
            // §5.8 makes 4 the window of a peer that sends no AVP.
            peer_window: 4,
            local_window: local_window.max(1),
            early: BTreeMap::new(),
            retries: 0,
            deadline: None,
            rto_initial,
            rto_max: rto_max.max(rto_initial),
            max_retries,
            ack_pending: false,
        }
    }

    pub(crate) fn set_peer_window(&mut self, w: u16) {
        // A window of zero would deadlock the channel; §4.4.3 forbids it.
        self.peer_window = w.max(1);
    }

    /// Nothing sent is left unacknowledged or waiting for the window.
    pub(crate) fn idle(&self) -> bool {
        self.inflight.is_empty() && self.queued.is_empty()
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Number `msg`, queue it, and push onto `out` whatever the window
    /// lets go now.
    pub(crate) fn send(&mut self, mut msg: Vec<u8>, now: Instant, out: &mut Vec<Vec<u8>>) {
        wire::set_ns_nr(&mut msg, self.next_ns, self.expected);
        self.next_ns = self.next_ns.wrapping_add(1);
        self.queued.push_back(msg);
        self.flush(now, out);
    }

    fn flush(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        while self.inflight.len() < self.peer_window as usize {
            let Some(mut m) = self.queued.pop_front() else {
                break;
            };
            wire::set_nr(&mut m, self.expected);
            out.push(m.clone());
            self.inflight.push_back(m);
            self.ack_pending = false;
            if self.deadline.is_none() {
                self.deadline = Some(now + self.rto_initial);
            }
        }
    }

    /// Process the peer's Nr: everything we sent below it is acknowledged.
    pub(crate) fn on_ack(&mut self, nr: u16, now: Instant, out: &mut Vec<Vec<u8>>) {
        let Some(front) = self.inflight.front() else {
            return;
        };
        let acked = nr.wrapping_sub(wire::get_ns(front)) as usize;
        // An Nr acknowledging something never sent is stale or forged.
        if acked == 0 || acked > self.inflight.len() {
            return;
        }
        self.inflight.drain(..acked);
        self.retries = 0;
        self.deadline = (!self.inflight.is_empty()).then(|| now + self.rto_initial);
        self.flush(now, out);
    }

    /// Accept a non-ZLB message numbered `ns`.
    pub(crate) fn on_message(&mut self, ns: u16, body: &[u8]) -> Received {
        // Every non-ZLB message must be acknowledged, duplicates included:
        // their ack was probably what got lost.
        self.ack_pending = true;
        let ahead = ns.wrapping_sub(self.expected);
        if ahead == 0 {
            let mut bodies = vec![body.to_vec()];
            self.expected = self.expected.wrapping_add(1);
            // Shift the early arrivals down one slot, releasing any that
            // are now in order.
            let mut early = std::mem::take(&mut self.early);
            while let Some(b) = early.remove(&1) {
                bodies.push(b);
                self.expected = self.expected.wrapping_add(1);
                early = early.into_iter().map(|(k, v)| (k - 1, v)).collect();
            }
            self.early = early.into_iter().map(|(k, v)| (k - 1, v)).collect();
            return Received::Deliver(bodies);
        }
        if (ahead as i16) > 0 && ahead < self.local_window {
            self.early.entry(ahead).or_insert_with(|| body.to_vec());
        }
        Received::Held
    }

    /// A ZLB carrying our current Nr, if a received message still owes one.
    pub(crate) fn take_ack(&mut self, tunnel_id: u16) -> Option<Vec<u8>> {
        if !self.ack_pending {
            return None;
        }
        self.ack_pending = false;
        // A ZLB carries the Ns the next message sent will have.
        let ns = self
            .queued
            .front()
            .map(|m| wire::get_ns(m))
            .unwrap_or(self.next_ns);
        Some(wire::build_zlb(tunnel_id, ns, self.expected))
    }

    /// Retransmit on timeout. Every unacknowledged message is resent with
    /// the current Nr, and the timeout doubles up to the cap.
    pub(crate) fn tick(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) -> Result<(), Exhausted> {
        let Some(d) = self.deadline else {
            return Ok(());
        };
        if now < d {
            return Ok(());
        }
        self.retries += 1;
        if self.retries > self.max_retries {
            self.deadline = None;
            return Err(Exhausted);
        }
        for m in self.inflight.iter_mut() {
            wire::set_nr(m, self.expected);
            out.push(m.clone());
        }
        self.ack_pending = false;
        let rto = self
            .rto_initial
            .checked_mul(1u32 << self.retries.min(16))
            .unwrap_or(self.rto_max)
            .min(self.rto_max);
        self.deadline = Some(now + rto);
        Ok(())
    }

    /// Forget everything unsent and stop retransmitting.
    pub(crate) fn abandon(&mut self) {
        self.inflight.clear();
        self.queued.clear();
        self.deadline = None;
    }
}
