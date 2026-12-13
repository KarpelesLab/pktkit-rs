//! An ordered set of live TCP deadlines. No table or timer lock crosses
//! into vtcp, a listener, a socket or a packet callback.

use super::tcp_stream::ConnState;
use crate::time::Instant;
use crate::vtcp::alarm::Alarm;
use crate::vtcp::{Conn, State};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub(super) const HOUSEKEEPING: Duration = Duration::from_millis(100);

pub(super) struct Timers {
    pub(super) alarm: Alarm,
    due: Mutex<BTreeMap<(Instant, usize), Weak<ConnState>>>,
    // Only changes to the bridge population require recounting the
    // global and per-namespace TIME-WAIT limits. A newly started handshake
    // also needs checking even if vtcp has backed off past its deadline.
    inspect: Mutex<Option<Instant>>,
}

impl Timers {
    pub(super) fn new() -> Self {
        Self {
            alarm: Alarm::new(),
            due: Mutex::default(),
            inspect: Mutex::default(),
        }
    }

    pub(super) fn ready(&self, now: Instant) -> Vec<Arc<ConnState>> {
        self.due
            .lock()
            .unwrap()
            .range(..=(now, usize::MAX))
            .filter_map(|(_, state)| state.upgrade())
            .collect()
    }

    pub(super) fn rearm(&self) {
        let next = self
            .due
            .lock()
            .unwrap()
            .first_key_value()
            .map(|(&(at, _), _)| at);
        self.alarm.arm(next);
    }

    pub(super) fn inspect_at(&self, at: Instant) {
        let mut next = self.inspect.lock().unwrap();
        *next = Some(next.map_or(at, |old| old.min(at)));
    }

    pub(super) fn take_inspection(&self, now: Instant) -> bool {
        self.inspect
            .lock()
            .unwrap()
            .take_if(|t| *t <= now)
            .is_some()
    }
}

#[derive(Default)]
struct Slot {
    at: Option<Instant>,
    // A full accept queue must be retried even if no new packet arrives.
    retry: Option<Instant>,
    retired: bool,
}

pub(super) struct Timer {
    pub(super) timers: Arc<Timers>,
    owner: Weak<ConnState>,
    pub(super) outbound: bool,
    slot: Mutex<Slot>,
}

impl Timer {
    pub(super) fn new(timers: Arc<Timers>, state: &Arc<ConnState>, outbound: bool) -> Self {
        Self {
            timers,
            owner: Arc::downgrade(state),
            outbound,
            slot: Mutex::default(),
        }
    }

    // Called before initial output and again by tick_conn before it
    // emits. Packet traffic between ticks must not postpone this check.
    pub(super) fn retry_accept(&self, pending: bool) {
        self.slot.lock().unwrap().retry = pending.then(|| Instant::now() + HOUSEKEEPING);
    }

    // Called with the connection locked, in the order in which the
    // engine changed the deadline.
    pub(super) fn schedule(&self, conn: &Conn) {
        let mut slot = self.slot.lock().unwrap();
        if slot.retired {
            return;
        }
        let mut at = conn.next_deadline();
        if let Some(retry) = slot.retry {
            at = Some(at.map_or(retry, |t| t.min(retry)));
        }
        if self.outbound {
            if conn.is_closed() || matches!(conn.state(), State::Closed | State::TimeWait) {
                self.timers.inspect_at(Instant::now());
            }
        } else if conn.is_closed() {
            at = Some(Instant::now());
        }
        self.replace(&mut slot, at);
    }

    fn replace(&self, slot: &mut Slot, at: Option<Instant>) {
        if slot.at == at {
            return;
        }
        // A weak reference keeps this address unique across tuple reuse.
        let id = self.owner.as_ptr() as usize;
        let mut due = self.timers.due.lock().unwrap();
        if let Some(old) = slot.at {
            due.remove(&(old, id));
        }
        slot.at = at;
        if let Some(d) = at {
            due.insert((d, id), self.owner.clone());
        }
        drop(due);
        self.timers.alarm.arm(at);
    }

    pub(super) fn retire(&self) {
        let mut slot = self.slot.lock().unwrap();
        slot.retired = true;
        self.replace(&mut slot, None);
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.retire();
    }
}
