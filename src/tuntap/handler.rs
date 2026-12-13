//! Reader callbacks shared by all platform backends.

use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// Hand one message to the handler, containing a panic in it.
///
/// This runs on the reader thread, which nothing joins or watches: a panic
/// that unwound out of it would end receive for good, silently, while the
/// device still looked open and `send` still worked. One bad message should
/// cost that message, not the device.
pub(super) fn deliver<T: ?Sized>(h: &Arc<dyn Fn(&T) -> Result<()> + Send + Sync>, msg: &T) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(msg)));
}

/// A handler the reader thread can wait for.
///
/// Until one is installed, the reader holds on to the message it has and
/// stops reading, so the kernel queues what follows (and drops once its queue
/// is full, as for a NIC with no driver bound) instead of the device throwing
/// away what the kernel sends first: router and neighbor solicitations, MLD
/// reports, DHCP.
pub(super) struct HandlerSlot<H> {
    handler: Mutex<Option<H>>,
    ready: Condvar,
}

impl<H: Clone> HandlerSlot<H> {
    pub(super) fn new() -> HandlerSlot<H> {
        HandlerSlot {
            handler: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    pub(super) fn set(&self, h: H) {
        *self.handler.lock().unwrap() = Some(h);
        self.ready.notify_all();
    }

    /// The handler, waiting for one if none is installed yet. `None` once
    /// `closed` is set and [`HandlerSlot::wake`] has been called.
    pub(super) fn wait(&self, closed: &AtomicBool) -> Option<H> {
        let mut h = self.handler.lock().unwrap();
        loop {
            // Checked under the lock `wake` takes, so a close cannot slip in
            // between this and the wait.
            if closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(h) = h.as_ref() {
                return Some(h.clone());
            }
            h = self.ready.wait(h).unwrap();
        }
    }

    /// Wake a reader waiting in [`HandlerSlot::wait`], after `closed` is set.
    pub(super) fn wake(&self) {
        let _guard = self.handler.lock().unwrap();
        self.ready.notify_all();
    }
}
