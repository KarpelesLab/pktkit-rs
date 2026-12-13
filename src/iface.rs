use crate::{DeviceStats, DoneSignal, Frame, IpPrefix, MacAddr, Packet, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// A frame handler: invoked synchronously by an [`L2Device`] when a frame is
/// received. The `&Frame` borrow is valid only for the duration of the call;
/// callers that need to retain the bytes must copy them.
pub type L2Handler = Arc<dyn Fn(&Frame) -> Result<()> + Send + Sync + 'static>;

/// A packet handler: invoked synchronously by an [`L3Device`] when a packet is
/// received. The `&Packet` borrow is valid only for the duration of the call.
pub type L3Handler = Arc<dyn Fn(&Packet) -> Result<()> + Send + Sync + 'static>;

/// A generic handler over any borrowed message type.
///
/// Most users will want [`L2Handler`] or [`L3Handler`] instead.
pub type Handler<T> = Arc<dyn Fn(&T) -> Result<()> + Send + Sync + 'static>;

/// A Layer 2 (Ethernet) network device.
///
/// Implementors must call the handler set by [`set_handler`](Self::set_handler)
/// whenever a frame is received. [`send`](Self::send) may be invoked from any
/// thread; implementations are responsible for any internal synchronization.
///
/// The `&Frame` passed to either method is only valid for the duration of the
/// call — clone the bytes if you need to keep them.
pub trait L2Device: Send + Sync {
    /// Install or replace the handler invoked on every received frame.
    fn set_handler(&self, h: L2Handler);

    /// Transmit a frame on the device.
    fn send(&self, frame: &Frame) -> Result<()>;

    /// The device's hardware address.
    fn hw_addr(&self) -> MacAddr;

    /// Release any resources held by the device.
    fn close(&self) -> Result<()>;

    /// Traffic counters, if the device keeps any.
    ///
    /// Defaults to `None` so existing implementors are unaffected; a device
    /// opts in by holding a [`DeviceStats`] and returning a reference to it.
    /// This is the first thing to reach for when a packet goes missing inside a
    /// topology.
    fn stats(&self) -> Option<&DeviceStats> {
        None
    }

    /// A way to wait for the device's connection to end, for a device that
    /// has one, such as a socket to a VM. [`serve`](crate::serve) waits on
    /// it to detach the device once the peer is gone. Defaults to `None`:
    /// the device has no connection of its own to lose.
    fn done_signal(&self) -> Option<Arc<dyn DoneSignal + Send + Sync>> {
        None
    }
}

/// Signals changes to a device's local addresses and advertised routes.
///
/// A device can let [routing hubs](crate::L3Hub) index its routes by storing
/// one of these, returning it from [`L3Device::route_changes`] and calling
/// [`changed`](Self::changed) whenever either list changes. No hub is kept
/// alive and no callback runs on the thread that makes the change.
#[derive(Default, Debug)]
pub struct RouteChanges(Mutex<Vec<Weak<AtomicBool>>>);

impl RouteChanges {
    /// Invalidate all route indexes using this device. Call this after
    /// updating the addresses or routes, before releasing their write lock.
    /// The next lookup will read the new values.
    pub fn changed(&self) {
        for observer in self.0.lock().unwrap().drain(..) {
            if let Some(stale) = observer.upgrade() {
                stale.store(true, Ordering::Release);
            }
        }
    }

    pub(crate) fn watch(&self, stale: &Arc<AtomicBool>) {
        let mut observers = self.0.lock().unwrap();
        // Old indexes can disappear without the device ever changing.
        observers.retain(|w| w.strong_count() != 0);
        let observer = Arc::downgrade(stale);
        if !observers.iter().any(|w| w.ptr_eq(&observer)) {
            observers.push(observer);
        }
    }
}

/// A Layer 3 (IP) network device.
///
/// [`addr`](Self::addr) returns the device's current IP prefix;
/// [`set_addr`](Self::set_addr) updates it, typically from a DHCP client or
/// other source of dynamic configuration.
pub trait L3Device: Send + Sync {
    /// Install or replace the handler invoked on every received packet.
    fn set_handler(&self, h: L3Handler);

    /// Transmit a packet on the device.
    fn send(&self, packet: &Packet) -> Result<()>;

    /// The device's primary address and the prefix of its network.
    fn addr(&self) -> IpPrefix;

    /// Visit each local address and its network, for example the IPv4 and
    /// IPv6 addresses of a dual-stack host. By default this visits
    /// [`addr`](Self::addr) unless it is an unspecified /0.
    fn for_each_addr(&self, f: &mut dyn FnMut(IpPrefix)) {
        let prefix = self.addr();
        if prefix.is_valid() {
            f(prefix);
        }
    }

    /// Visit all prefixes reachable through this device, including its
    /// [local addresses](Self::for_each_addr). Override this to advertise
    /// additional networks to [`L3Hub`](crate::L3Hub). An explicitly visited
    /// /0 is a route for its entire address family.
    fn for_each_route(&self, f: &mut dyn FnMut(IpPrefix)) {
        self.for_each_addr(f);
    }

    /// Optionally allow [`L3Hub`](crate::L3Hub) to cache this device's
    /// addresses and routes. Return the same [`RouteChanges`] for the
    /// lifetime of the device and signal every change to the results of
    /// [`for_each_addr`](Self::for_each_addr) or
    /// [`for_each_route`](Self::for_each_route), including changes made
    /// outside [`set_addr`](Self::set_addr). The default keeps lookups live.
    fn route_changes(&self) -> Option<&RouteChanges> {
        None
    }

    // Preserve identity when L3Hub::connect wraps an already-shared device.
    #[doc(hidden)]
    fn device_identity(&self) -> *const () {
        std::ptr::from_ref(self).cast()
    }

    /// Change the device's address, as a DHCP client or other dynamic
    /// configuration does.
    fn set_addr(&self, prefix: IpPrefix) -> Result<()>;

    /// Release any resources held by the device.
    fn close(&self) -> Result<()>;

    /// Traffic counters, if the device keeps any. See [`L2Device::stats`].
    fn stats(&self) -> Option<&DeviceStats> {
        None
    }
}

// Blanket impls so callers can share devices through Arc.

impl<T: L2Device + ?Sized> L2Device for Arc<T> {
    #[inline]
    fn set_handler(&self, h: L2Handler) {
        (**self).set_handler(h)
    }
    #[inline]
    fn send(&self, f: &Frame) -> Result<()> {
        (**self).send(f)
    }
    #[inline]
    fn hw_addr(&self) -> MacAddr {
        (**self).hw_addr()
    }
    #[inline]
    fn close(&self) -> Result<()> {
        (**self).close()
    }
    #[inline]
    fn stats(&self) -> Option<&DeviceStats> {
        (**self).stats()
    }
    #[inline]
    fn done_signal(&self) -> Option<Arc<dyn DoneSignal + Send + Sync>> {
        (**self).done_signal()
    }
}

impl<T: L3Device + ?Sized> L3Device for Arc<T> {
    #[inline]
    fn set_handler(&self, h: L3Handler) {
        (**self).set_handler(h)
    }
    #[inline]
    fn send(&self, p: &Packet) -> Result<()> {
        (**self).send(p)
    }
    #[inline]
    fn addr(&self) -> IpPrefix {
        (**self).addr()
    }
    #[inline]
    fn for_each_addr(&self, f: &mut dyn FnMut(IpPrefix)) {
        (**self).for_each_addr(f)
    }
    #[inline]
    fn for_each_route(&self, f: &mut dyn FnMut(IpPrefix)) {
        (**self).for_each_route(f)
    }
    #[inline]
    fn route_changes(&self) -> Option<&RouteChanges> {
        (**self).route_changes()
    }
    #[inline]
    fn device_identity(&self) -> *const () {
        (**self).device_identity()
    }
    #[inline]
    fn set_addr(&self, p: IpPrefix) -> Result<()> {
        (**self).set_addr(p)
    }
    #[inline]
    fn close(&self) -> Result<()> {
        (**self).close()
    }
    #[inline]
    fn stats(&self) -> Option<&DeviceStats> {
        (**self).stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_changes_notify_all_hubs_and_prune_obsolete_indexes() {
        let routes = RouteChanges::default();
        let held = Arc::new(AtomicBool::new(false));
        for _ in 0..1000 {
            routes.watch(&held);
            routes.watch(&Arc::new(AtomicBool::new(false)));
        }
        let next = Arc::new(AtomicBool::new(false));
        routes.watch(&next);
        assert_eq!(routes.0.lock().unwrap().len(), 2);
        routes.changed();
        assert!(held.load(Ordering::Acquire));
        assert!(next.load(Ordering::Acquire));
        assert!(routes.0.lock().unwrap().is_empty());
    }
}
