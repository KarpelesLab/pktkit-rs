//! Each live stream has at most one entry in each index. Updates happen
//! under the connection lock, before releasing its output to the link. The
//! tick thread takes only the due streams, releasing the index before
//! touching any connection or calling out to the link.

use super::{Conn, ConnState, Instant, MAX_TIME_WAIT, SYN_RECEIVED_TIMEOUT, State};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

// The address only breaks ties. The weak reference keeps the allocation
// unique for as long as it is indexed, even across reuse of the 4-tuple.
type Index = BTreeMap<(Instant, usize), Weak<ConnState>>;

#[derive(Default)]
pub(super) struct Timers {
    due: Index,
    waiting: Index,
}

#[derive(Default)]
pub(super) struct Registration {
    at: Option<Instant>,
    pub(super) time_wait_since: Option<Instant>,
    retired: bool,
}

impl Timers {
    pub(super) fn next(&self) -> Option<Instant> {
        if self.waiting.len() > MAX_TIME_WAIT {
            return Some(Instant::now());
        }
        self.due.first_key_value().map(|(&(at, _), _)| at)
    }

    pub(super) fn has_work(&self, now: Instant) -> bool {
        self.waiting.len() > MAX_TIME_WAIT
            || self
                .due
                .first_key_value()
                .is_some_and(|(&(at, _), _)| at <= now)
    }

    pub(super) fn ready(&self, now: Instant) -> Vec<Arc<ConnState>> {
        self.due
            .range(..=(now, usize::MAX))
            .filter_map(|(_, cs)| cs.upgrade())
            .collect()
    }

    pub(super) fn excess(&self) -> Vec<Arc<ConnState>> {
        self.waiting
            .values()
            .take(self.waiting.len().saturating_sub(MAX_TIME_WAIT))
            .filter_map(Weak::upgrade)
            .collect()
    }
}

impl ConnState {
    pub(super) fn schedule(self: &Arc<Self>, conn: &Conn) {
        let mut r = self.registration.lock().unwrap();
        if r.retired {
            return;
        }
        let mut at = conn.next_deadline();
        if conn.is_closed() {
            // Even a reset without any remaining TCP timers needs reaping.
            at = Some(Instant::now());
        } else if conn.state() == State::SynReceived
            && let Some(expiry) = self.opened.checked_add(SYN_RECEIVED_TIMEOUT)
        {
            at = Some(at.map_or(expiry, |d| d.min(expiry)));
        }
        let waiting = conn.state() == State::TimeWait;
        if r.at == at && !waiting {
            return;
        }
        let id = Arc::as_ptr(self) as usize;
        let mut timers = self.timers.lock().unwrap();
        if let Some(old) = r.at {
            timers.due.remove(&(old, id));
        }
        r.at = at;
        if let Some(d) = at {
            timers.due.insert((d, id), Arc::downgrade(self));
        }
        if waiting {
            // Retain the age of a restored TIME-WAIT stream.
            let since = *r.time_wait_since.get_or_insert_with(Instant::now);
            timers.waiting.insert((since, id), Arc::downgrade(self));
            if timers.waiting.len() > MAX_TIME_WAIT {
                at = Some(Instant::now());
            }
        }
        drop(timers);
        self.alarm.arm(at);
    }

    // A detached handle can still be read or dropped. It must never put
    // itself back into the index or cancel a successor's timer.
    pub(super) fn retire(self: &Arc<Self>) {
        let mut r = self.registration.lock().unwrap();
        r.retired = true;
        let id = Arc::as_ptr(self) as usize;
        let mut timers = self.timers.lock().unwrap();
        if let Some(at) = r.at.take() {
            timers.due.remove(&(at, id));
        }
        if let Some(since) = r.time_wait_since {
            timers.waiting.remove(&(since, id));
        }
    }
}
