mod index;

use crate::icmp::{self, RateLimiter};
use crate::l2hub::DepthGuard;
use crate::{Cleanup, HubCounters, HubStats, L3Device, L3Handler, Packet, Result};
use index::{Index, PortTable};
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// RFC 4443 §2.4(f) wants generated errors rate-limited; this is a modest
/// ceiling for a software router.
const ICMP_RATE: u32 = 100;
const ICMP_BURST: u32 = 50;

thread_local! {
    // A forwarder must leave its caller's packet intact. Keep just one
    // bounded scratch buffer across all hubs on this thread. Taking the
    // buffer out before sending lets a synchronous reply re-enter freely.
    static FORWARD_BUF: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

struct Port {
    dev: Arc<dyn L3Device>,
    id: u64,
    /// See [`L3Hub::set_strict_rpf`].
    strict_rpf: AtomicBool,
}

static PORT_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

#[inline]
fn next_port_id() -> u64 {
    PORT_ID_COUNTER.fetch_add(1, Ordering::Relaxed) + 1
}

/// A routing hub that forwards IP packets between connected devices.
///
/// Devices advertise their [local addresses](L3Device::for_each_addr)
/// and [routes](L3Device::for_each_route). By default [`addr`](L3Device::addr)
/// is both the device's own address and the network it is on. A unicast
/// packet goes to exactly one device, chosen by its destination:
///
/// 1. The device whose own address it is gets it, whatever prefixes other
///    devices have. Several hosts can share one subnet this way, each
///    reached at its own address.
/// 2. Otherwise the device with the longest prefix containing the
///    destination, so a narrower network inside a wider one is reachable
///    whatever order the devices were attached in. Between equally long
///    prefixes, the device attached first.
/// 3. If that longest prefix is the sender's own network (or one as long),
///    the destination is on the sender's side, and no other device on it
///    owns the address. Handing the packet to a device with a wider network
///    would leak it there, so it goes to the default route, the gateway
///    for what nobody here owns.
/// 4. If no prefix contains the destination, the default route.
///
/// The unspecified `0.0.0.0/0` or `::/0` of an unconfigured device is
/// ignored. A device explicitly advertising either as a route matches its
/// entire address family. A packet is never sent back to
/// the device it came from: one that would be, or that has nowhere to go
/// (no default route set), is dropped, and [`stats`](Self::stats) is where
/// that shows up.
///
/// Routing uses a shared snapshot of the attached ports. A device that
/// supplies [`route_changes`](L3Device::route_changes) can have its local
/// addresses and networks indexed. Other devices are queried on every
/// lookup. Both participate in the same attachment order.
///
/// Broadcast and multicast are flooded to every port except the source.
///
/// Like a router, the hub decrements the TTL / hop limit of every packet it
/// routes to one port and drops those that run out, answering with ICMP Time
/// Exceeded once [`set_icmp_source`](Self::set_icmp_source) gives it an
/// address. Flooded broadcast and multicast pass unchanged, as on a link.
pub struct L3Hub {
    // Forwarding takes one reference and releases the lock before any
    // device callback. Copy only when a membership change races a reader.
    ports: RwLock<Arc<PortTable>>,
    default_route: Mutex<Option<u64>>,
    stats: HubStats,
    icmp_source: Mutex<(Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    icmp_limit: RateLimiter,
}

impl Default for L3Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for L3Hub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = self.ports.read().map(|p| p.list.len()).unwrap_or(0);
        f.debug_struct("L3Hub").field("ports", &n).finish()
    }
}

impl L3Hub {
    /// Create an empty L3 routing hub.
    pub fn new() -> L3Hub {
        L3Hub {
            ports: RwLock::default(),
            default_route: Mutex::new(None),
            stats: HubStats::new(),
            icmp_source: Mutex::new((None, None)),
            icmp_limit: RateLimiter::new(ICMP_RATE, ICMP_BURST),
        }
    }

    /// Routing counters — received, forwarded, flooded and dropped.
    pub fn stats(&self) -> HubCounters {
        self.stats.snapshot()
    }

    /// Attach a device, installing its handler to route via the hub.
    pub fn connect<D>(self: &Arc<Self>, dev: D) -> L3HubHandle
    where
        D: L3Device + 'static,
    {
        self.connect_arc(Arc::new(dev))
    }

    /// Same as [`connect`](Self::connect) for already-shared devices.
    pub fn connect_arc(self: &Arc<Self>, dev: Arc<dyn L3Device>) -> L3HubHandle {
        let id = next_port_id();
        let port = Arc::new(Port {
            dev: dev.clone(),
            id,
            strict_rpf: AtomicBool::new(false),
        });
        {
            let mut guard = self.ports.write().unwrap();
            let ports = Arc::make_mut(&mut guard);
            ports.index = None;
            ports.list.push(port);
        }

        let hub = Arc::downgrade(self);
        let h: L3Handler = Arc::new(move |p: &Packet| {
            if let Some(hub) = hub.upgrade() {
                hub.route(p, id);
            }
            Ok(())
        });
        dev.set_handler(h);

        L3HubHandle {
            hub: Arc::downgrade(self),
            id,
        }
    }

    /// Designate `dev` as the default route: the gateway for unicast that no
    /// other device here owns. Following the rules in the [type's
    /// documentation](L3Hub), that is a destination no device's prefix
    /// contains, and one whose longest matching prefix is the sender's own
    /// network (or as long as it), since no device on the sender's side has
    /// the address. A packet the default route sent itself is never handed
    /// back to it, but dropped.
    ///
    /// Returns `true` if the device was attached via [`connect`](Self::connect)
    /// or [`connect_arc`](Self::connect_arc). Otherwise returns `false` and
    /// leaves the default unchanged. A later successful call replaces the
    /// default, and detaching the device clears it. For a device connected
    /// by value, use [`set_default_route_port`](Self::set_default_route_port).
    pub fn set_default_route(&self, dev: &Arc<dyn L3Device>) -> bool {
        let identity = dev.device_identity();
        let ports = self.ports.read().unwrap();
        for p in &ports.list {
            if p.dev.device_identity() == identity {
                *self.default_route.lock().unwrap() = Some(p.id);
                return true;
            }
        }
        false
    }

    /// Set the [default route](Self::set_default_route) by port handle.
    /// Returns `false` without changing the route if the port has detached
    /// or belongs to another hub.
    pub fn set_default_route_port(&self, handle: &L3HubHandle) -> bool {
        let ports = self.ports.read().unwrap();
        if ports.get(handle.id).is_none() {
            return false;
        }
        *self.default_route.lock().unwrap() = Some(handle.id);
        true
    }

    /// Check the source address of what arrives on a port: strict unicast
    /// reverse-path forwarding (RFC 3704 §2.2). Off by default.
    ///
    /// The hub routes on destination alone, so by default a device may send
    /// from any address it likes -- another device's, or one nobody has --
    /// and its packets are delivered, and answered, as though they were
    /// that address's. With the check on, a packet from this port is
    /// dropped unless the hub would route its source address back to this
    /// same port:
    ///
    /// - an address some device has as its own belongs to that device;
    /// - otherwise, it must be inside one of the longest prefixes that
    ///   contain it, and this port's is one of those;
    /// - an address no device's prefix contains belongs to the
    ///   [default route](Self::set_default_route).
    ///
    /// Unspecified and link-local sources are link-scoped, not routed, and
    /// pass (a DHCP DISCOVER is sent from 0.0.0.0, Neighbor Discovery from
    /// fe80::/10).
    ///
    /// Being strict, it also drops what it cannot tell from spoofing:
    /// asymmetric paths, and a station on a network several devices share
    /// that is reached through the default route (the third rule in the
    /// type's documentation) sending from its own address, which the check
    /// attributes to whichever sharing device was attached first. Turn it
    /// on for edge ports, whose addresses are known, rather than for the
    /// default route or a device with networks of its own behind it.
    ///
    /// A port that is not attached is left alone.
    pub fn set_strict_rpf(&self, handle: &L3HubHandle, on: bool) {
        let ports = self.ports.read().unwrap();
        if let Some(i) = ports.get(handle.id) {
            ports.list[i].strict_rpf.store(on, Ordering::Relaxed);
        }
    }

    /// Source address for the ICMP Time Exceeded the hub sends when a
    /// packet's TTL / hop limit runs out in it, one per address family.
    ///
    /// The hub owns no address of its own, so until one is set here an
    /// expiring packet is dropped without a word: `traceroute` then sees a
    /// silent hop rather than a reply from an address nobody configured.
    pub fn set_icmp_source(&self, addr: IpAddr) {
        let mut src = self.icmp_source.lock().unwrap();
        match addr {
            IpAddr::V4(a) => src.0 = Some(a),
            IpAddr::V6(a) => src.1 = Some(a),
        }
    }

    // Rebuild lazily so attaching a batch of devices needs only one
    // pass. Calls into devices run outside the table lock, even when
    // two lookups race to populate the same index.
    fn snapshot(&self) -> Arc<PortTable> {
        let mut ports = self.ports.read().unwrap().clone();
        // A direct scan beats hashing the ingress id, local address
        // and network on the common two-device link.
        if ports.list.len() < 4 || ports.index.as_ref().is_some_and(|index| !index.stale()) {
            return ports;
        }

        let index = Index::build(&ports.list);
        let mut current = self.ports.write().unwrap();
        if !Arc::ptr_eq(&ports, &current) {
            // A concurrent publication won. Finish this packet against
            // the original membership without publishing over newer data.
            drop(current);
            if ports.index.is_some() {
                Arc::make_mut(&mut ports).index = None;
            }
            return ports;
        }
        drop(ports);
        // Changes during construction fall back to a live lookup for
        // this packet. Never spin waiting for configuration to settle.
        Arc::make_mut(&mut current).index = (!index.stale()).then(|| Arc::new(index));
        current.clone()
    }

    fn route(&self, pkt: &Packet, source_id: u64) {
        self.stats.record_received();

        // Forwarding is a synchronous call chain, so a routing loop between
        // hubs is recursion. The TTL bounds it too, but only at up to 255
        // frames deep, which is enough to overflow a small thread stack. The
        // hub has no limit of its own: it lets a chain run as deep as any
        // L2Hub on it was allowed to.
        let _depth = match DepthGuard::enter_shared() {
            Some(g) => g,
            None => {
                self.stats.record_dropped();
                return;
            }
        };

        if !pkt.is_valid() {
            self.stats.record_dropped();
            return;
        }
        let dst = match pkt.dst_addr() {
            Some(d) => d,
            None => {
                self.stats.record_dropped();
                return;
            }
        };

        let ports = self.snapshot();

        // A detached device may still hold the handler it was given; what
        // it sends is no longer the hub's to route.
        let Some(from) = ports.get(source_id) else {
            self.stats.record_dropped();
            return;
        };

        if ports.list[from].strict_rpf.load(Ordering::Relaxed)
            && !pkt
                .src_addr()
                .is_some_and(|src| self.reverse_path_ok(&ports, from, src))
        {
            self.stats.record_dropped();
            return;
        }

        // Flooding makes the hub the ports' shared link, not a router
        // between them: broadcast and multicast go out as they came in. A
        // decrement would break Neighbor Discovery, which insists on hop
        // limit 255 (RFC 4861 §7.1), and drop everything sent with TTL 1
        // to stay on the link (IGMP, OSPF hellos). The depth guard above
        // still ends a flooding loop.
        if pkt.is_broadcast() || pkt.is_multicast() {
            let mut sent = 0u64;
            for p in &ports.list {
                if p.id != source_id && self.stats.sent(p.dev.send(pkt)) {
                    sent += 1;
                }
            }
            if sent == 0 {
                self.stats.record_dropped();
            } else {
                self.stats.record_flooded();
            }
            return;
        }

        let out = match ports.select(from, dst) {
            Route::Port(p) => Some(p),
            Route::SenderNetwork | Route::Default => {
                // Copied out rather than matched on the guard: the send below
                // may re-enter this hub, which would then deadlock on the lock.
                let default_route = *self.default_route.lock().unwrap();
                default_route
                    .and_then(|d| ports.get(d))
                    .map(|i| &ports.list[i])
            }
        };
        // Never back where it came from, the default route included.
        let Some(out) = out.filter(|p| p.id != source_id) else {
            // Nowhere to send it: the sender itself, or no usable default
            // route.
            self.stats.record_dropped();
            return;
        };

        // RFC 1812 §5.3.1 / RFC 8200 §3: a router decrements the TTL / hop
        // limit of what it forwards, and discards what reaches zero -- that
        // is what finally ends a routing loop.
        let ttl = pkt.hop_limit();
        if ttl <= 1 {
            self.stats.record_dropped();
            self.time_exceeded(pkt, &ports.list[from]);
            return;
        }
        // A device can still send from a thread-local destructor.
        let mut buf = FORWARD_BUF.try_with(Cell::take).unwrap_or_default();
        buf.extend_from_slice(pkt.as_bytes());
        let fwd = Packet::from_mut(&mut buf);
        fwd.set_hop_limit(ttl - 1);
        if self.stats.sent(out.dev.send(fwd)) {
            self.stats.record_forwarded(1);
        } else {
            self.stats.record_dropped();
        }
        if buf.capacity() <= crate::DEFAULT_MAX_BUF_CAPACITY {
            buf.clear();
            let _ = FORWARD_BUF.try_with(|slot| slot.set(buf));
        }
    }

    /// Whether the hub would route `src` back to port `from`; see
    /// [`set_strict_rpf`](Self::set_strict_rpf).
    fn reverse_path_ok(&self, ports: &PortTable, from: usize, src: IpAddr) -> bool {
        let link_scoped = match src {
            IpAddr::V4(a) => a.is_unspecified() || a.is_link_local(),
            IpAddr::V6(a) => a.is_unspecified() || a.is_unicast_link_local(),
        };
        if link_scoped {
            return true;
        }
        match ports.select(from, src) {
            Route::Port(p) => p.id == ports.list[from].id,
            Route::SenderNetwork => true,
            Route::Default => *self.default_route.lock().unwrap() == Some(ports.list[from].id),
        }
    }

    /// Tell the sender of an expired packet, if the hub has an address to
    /// speak from. `icmp::time_exceeded` refuses the cases RFC 1812 §4.3.2.7
    /// and RFC 4443 §2.4 forbid (errors about errors, multicast, ...).
    fn time_exceeded(&self, orig: &Packet, source: &Port) {
        let src = *self.icmp_source.lock().unwrap();
        let from: IpAddr = match orig.version() {
            4 => match src.0 {
                Some(a) => a.into(),
                None => return,
            },
            _ => match src.1 {
                Some(a) => a.into(),
                None => return,
            },
        };
        let Some(reply) = icmp::time_exceeded(orig, from) else {
            return;
        };
        if !self.icmp_limit.allow() {
            return;
        }
        self.stats.sent(source.dev.send(Packet::from_slice(&reply)));
    }

    fn disconnect(&self, id: u64) {
        // A client's destructor may emit a TCP reset through the installed
        // handler, which needs to read the ports again. Retire the port
        // under the locks but release the device after both are gone.
        let removed = {
            let mut ports = self.ports.write().unwrap();
            let Some(index) = ports.get(id) else {
                return;
            };
            let mut dr = self.default_route.lock().unwrap();
            if *dr == Some(id) {
                *dr = None;
            }
            let table = Arc::make_mut(&mut ports);
            table.index = None;
            table.list.remove(index)
        };
        drop(removed);
    }
}

enum Route<'a> {
    Port(&'a Arc<Port>),
    SenderNetwork,
    Default,
}

/// `L3Connector` impl: every device is added to the hub; cleanup detaches it.
impl crate::L3Connector for Arc<L3Hub> {
    fn connect_l3(&self, dev: Arc<dyn L3Device>) -> Result<Cleanup> {
        let handle = self.connect_arc(dev);
        Ok(Box::new(move || {
            handle.close();
            Ok(())
        }))
    }
}

/// Returned by [`L3Hub::connect`]; dropping or calling [`close`](Self::close)
/// detaches the device.
pub struct L3HubHandle {
    hub: std::sync::Weak<L3Hub>,
    id: u64,
}

impl core::fmt::Debug for L3HubHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("L3HubHandle").field("id", &self.id).finish()
    }
}

impl L3HubHandle {
    /// Detach the device from the hub (and clear the default route, if it
    /// was the one). Idempotent; dropping the handle does the same.
    pub fn close(&self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.disconnect(self.id);
        }
    }
}

impl Drop for L3HubHandle {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpPrefix, L3Handler, PipeL3};
    use std::sync::Mutex;

    #[derive(Default, Clone)]
    struct Sink {
        inner: Arc<Mutex<Vec<Vec<u8>>>>,
        prefix: Arc<Mutex<IpPrefix>>,
        secondary: Option<IpPrefix>,
        routes: Vec<IpPrefix>,
        changes: Option<Arc<crate::RouteChanges>>,
    }
    impl L3Device for Sink {
        fn set_handler(&self, _h: L3Handler) {}
        fn send(&self, p: &Packet) -> Result<()> {
            self.inner.lock().unwrap().push(p.as_bytes().to_vec());
            Ok(())
        }
        fn addr(&self) -> IpPrefix {
            *self.prefix.lock().unwrap()
        }
        fn for_each_addr(&self, f: &mut dyn FnMut(IpPrefix)) {
            let primary = self.addr();
            if primary.is_valid() {
                f(primary);
            }
            if let Some(secondary) = self.secondary {
                f(secondary);
            }
        }
        fn for_each_route(&self, f: &mut dyn FnMut(IpPrefix)) {
            self.for_each_addr(f);
            self.routes.iter().copied().for_each(f);
        }
        fn route_changes(&self) -> Option<&crate::RouteChanges> {
            self.changes.as_deref()
        }
        fn set_addr(&self, p: IpPrefix) -> Result<()> {
            let mut prefix = self.prefix.lock().unwrap();
            *prefix = p;
            if let Some(changes) = &self.changes {
                changes.changed();
            }
            Ok(())
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    fn v4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&20u16.to_be_bytes());
        p[8] = 64;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    #[test]
    fn flood_keeps_its_port_snapshot_across_reentrant_detach() {
        let hub = Arc::new(L3Hub::new());
        let source = hub.connect(sink("10.0.0.1/24"));
        let first = Arc::new(PipeL3::new("10.0.0.2/24".parse().unwrap()));
        let _first = hub.connect(first.clone());
        let last = sink("10.0.0.3/24");
        let handle = hub.connect(last.clone());
        first.set_handler(Arc::new(move |_| {
            handle.close();
            Ok(())
        }));
        let buf = v4([10, 0, 0, 1], [255; 4]);
        hub.route(Packet::from_slice(&buf), source.id);
        hub.route(Packet::from_slice(&buf), source.id);
        assert_eq!(count(&last), 1);
    }

    #[test]
    fn disconnect_allows_the_last_owner_to_send_from_drop() {
        struct Client(Arc<L3Hub>, Mutex<Option<L3Handler>>);
        impl L3Device for Client {
            fn set_handler(&self, h: L3Handler) {
                *self.1.lock().unwrap() = Some(h);
            }
            fn send(&self, _: &Packet) -> Result<()> {
                Ok(())
            }
            fn addr(&self) -> IpPrefix {
                IpPrefix::default()
            }
            fn set_addr(&self, _: IpPrefix) -> Result<()> {
                Ok(())
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }
        impl Drop for Client {
            fn drop(&mut self) {
                // Fail immediately instead of hanging on a regression.
                assert!(self.0.ports.try_read().unwrap().list.is_empty());
                assert!(self.0.default_route.try_lock().unwrap().is_none());
                let handler = self.1.get_mut().unwrap().take().unwrap();
                handler(Packet::from_slice(&v4([10, 0, 0, 1], [10, 0, 0, 2]))).unwrap();
            }
        }
        let hub = Arc::new(L3Hub::new());
        let dev: Arc<dyn L3Device> = Arc::new(Client(hub.clone(), Mutex::new(None)));
        let handle = hub.connect_arc(dev.clone());
        hub.set_default_route(&dev);
        drop(dev);
        handle.close();
        handle.close();
        assert_eq!(hub.stats().dropped, 1);
    }

    #[test]
    fn routes_by_prefix() {
        let hub = Arc::new(L3Hub::new());
        let a = Arc::new(PipeL3::new("10.0.0.1/24".parse().unwrap()));
        let b_sink = Sink::default();
        b_sink.set_addr("10.0.1.1/24".parse().unwrap()).unwrap();

        let _ha = hub.connect_arc(a.clone() as Arc<dyn L3Device>);
        let _hb = hub.connect(b_sink.clone());

        // a sends to 10.0.1.5 (in b's prefix)
        let buf = v4([10, 0, 0, 1], [10, 0, 1, 5]);
        a.inject(Packet::from_slice(&buf)).unwrap();
        assert_eq!(b_sink.inner.lock().unwrap().len(), 1);
    }

    fn sink(prefix: &str) -> Sink {
        let s = Sink::default();
        s.set_addr(prefix.parse().unwrap()).unwrap();
        s
    }

    fn count(s: &Sink) -> usize {
        s.inner.lock().unwrap().len()
    }

    #[test]
    fn mixing_indexed_and_live_devices_preserves_attachment_order_and_sender_ties() {
        let mut dual = sink("10.0.0.1/8");
        dual.secondary = Some("fd00::1/64".parse().unwrap());
        dual.routes = vec![
            "10.1.0.0/16".parse().unwrap(),
            "fd01::/32".parse().unwrap(),
            IpPrefix::default(),
        ];
        let mut other = sink("10.1.0.2/16");
        other.routes = vec!["::/0".parse().unwrap(), "fd01::/64".parse().unwrap()];
        let devices = [
            dual,
            other,
            sink("10.1.0.1/16"),
            sink("10.1.0.2/24"),
            sink("fd00::2/64"),
        ];
        for mask in 0..(1 << devices.len()) {
            let hub = Arc::new(L3Hub::new());
            let _ports: Vec<_> = devices
                .iter()
                .cloned()
                .enumerate()
                .map(|(i, mut dev)| {
                    if mask & (1 << i) != 0 {
                        dev.changes = Some(Arc::default());
                    }
                    hub.connect(Arc::new(dev))
                })
                .collect();
            let indexed = hub.snapshot();
            assert!(indexed.index.is_some());
            let live = PortTable {
                list: indexed.list.clone(),
                index: None,
            };
            let result = |route| match route {
                Route::Port(p) => Ok(p.id),
                Route::SenderNetwork => Err(true),
                Route::Default => Err(false),
            };
            for from in 0..devices.len() {
                for addr in [
                    "10.0.0.1",
                    "10.1.0.0",
                    "10.1.0.1",
                    "10.1.0.2",
                    "10.1.0.99",
                    "10.1.1.1",
                    "10.2.3.4",
                    "203.0.113.3",
                    "fd00::1",
                    "fd00::2",
                    "fd00::3",
                    "fd01::",
                    "fd01::8",
                    "fd01:0:1::5",
                    "2001:db8::1",
                ] {
                    let dst = addr.parse().unwrap();
                    assert_eq!(
                        result(indexed.select(from, dst)),
                        result(live.select(from, dst)),
                        "mask {mask}, source {from}, destination {dst}"
                    );
                }
            }
        }
    }

    #[test]
    fn indexed_addresses_refresh_for_forward_and_reverse_paths() {
        let hub = Arc::new(L3Hub::new());
        let a = Arc::new(PipeL3::new("10.1.0.1/24".parse().unwrap()));
        let ha = hub.connect(a.clone());
        hub.set_strict_rpf(&ha, true);
        let b = sink("10.2.0.1/24");
        let hb = hub.connect(b.clone());
        let _extra = [hub.connect(Sink::default()), hub.connect(Sink::default())];
        a.set_handler(Arc::new(|_| Ok(())));
        let send = |h: &L3HubHandle, src, dst| {
            hub.route(Packet::from_slice(&v4(src, dst)), h.id);
        };
        let old = [10, 1, 0, 1];
        let new = [10, 3, 0, 1];
        let peer = [10, 2, 0, 1];
        send(&ha, old, peer);
        send(&hb, peer, old);
        let before = hub.snapshot();
        a.set_addr("10.3.0.1/24".parse().unwrap()).unwrap();
        send(&ha, old, peer);
        send(&hb, peer, old);
        send(&ha, new, peer);
        send(&hb, peer, new);
        let after = hub.snapshot();
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!((hub.stats().forwarded, hub.stats().dropped), (4, 2));
        assert_eq!(count(&b), 2);
        b.set_addr("10.4.0.1/24".parse().unwrap()).unwrap();
        send(&ha, new, peer);
        send(&ha, new, [10, 4, 0, 1]);
        assert_eq!(count(&b), 3);
        assert!(
            Arc::ptr_eq(&after, &hub.snapshot()),
            "live devices need no rebuild"
        );
        hb.close();
        send(&ha, new, [10, 4, 0, 1]);
        assert_eq!(count(&b), 3);
    }

    #[test]
    fn change_during_index_build_falls_back_without_retrying() {
        struct Moving(PipeL3, AtomicBool);
        impl L3Device for Moving {
            fn set_handler(&self, h: L3Handler) {
                self.0.set_handler(h)
            }
            fn send(&self, _: &Packet) -> Result<()> {
                Ok(())
            }
            fn addr(&self) -> IpPrefix {
                self.0.addr()
            }
            fn route_changes(&self) -> Option<&crate::RouteChanges> {
                self.0.route_changes()
            }
            fn set_addr(&self, prefix: IpPrefix) -> Result<()> {
                self.0.set_addr(prefix)
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
            fn for_each_route(&self, f: &mut dyn FnMut(IpPrefix)) {
                f(self.addr());
                if self.1.swap(false, Ordering::Relaxed) {
                    self.set_addr("10.3.0.1/24".parse().unwrap()).unwrap();
                }
            }
        }
        let hub = Arc::new(L3Hub::new());
        let from = hub.connect(sink("10.1.0.1/24"));
        let _moving = hub.connect(Moving(
            PipeL3::new("10.2.0.1/24".parse().unwrap()),
            AtomicBool::new(true),
        ));
        let _extra = [hub.connect(Sink::default()), hub.connect(Sink::default())];
        let buf = v4([10, 1, 0, 1], [10, 3, 0, 1]);
        hub.route(Packet::from_slice(&buf), from.id);
        assert!(hub.ports.read().unwrap().index.is_none());
        hub.route(Packet::from_slice(&buf), from.id);
        assert!(hub.ports.read().unwrap().index.is_some());
        assert_eq!(hub.stats().forwarded, 2);
    }

    #[test]
    fn failed_copies_count_separately_from_dropped_packets() {
        let hub = Arc::new(L3Hub::new());
        let source = hub.connect(sink("10.0.0.1/24"));
        let port = Arc::new(PipeL3::new("10.0.0.2/24".parse().unwrap()));
        let _failed = hub.connect(port.clone());
        port.set_handler(Arc::new(|_| Err(std::io::ErrorKind::NotConnected.into())));
        let send = |dst| hub.route(Packet::from_slice(&v4([10, 0, 0, 1], dst)), source.id);
        send([10, 0, 0, 2]);
        send([255; 4]);
        let _another = hub.connect(Sink::default());
        send([255; 4]);
        let s = hub.stats();
        assert_eq!(
            (s.forwarded, s.flooded, s.dropped, s.send_errors),
            (0, 1, 2, 3)
        );
    }

    #[test]
    fn default_route_accepts_a_shared_device_or_port_handle() {
        let hub = Arc::new(L3Hub::new());
        let source = hub.connect(sink("10.0.0.1/24"));
        let gateway = sink("172.16.0.1/16");
        let dev: Arc<dyn L3Device> = Arc::new(gateway.clone());
        assert!(!hub.set_default_route(&dev));
        let port = hub.connect(dev.clone());
        assert!(hub.set_default_route(&dev));
        let buf = v4([10, 0, 0, 1], [8, 8, 8, 8]);
        hub.route(Packet::from_slice(&buf), source.id);
        assert_eq!(count(&gateway), 1);
        let other = sink("192.168.0.1/24");
        let second = hub.connect(other.clone());
        assert!(hub.set_default_route_port(&second));
        assert!(!L3Hub::new().set_default_route_port(&second));
        port.close();
        assert!(!hub.set_default_route(&dev));
        assert!(!hub.set_default_route_port(&port));
        hub.route(Packet::from_slice(&buf), source.id);
        assert_eq!(count(&other), 1);
    }

    #[test]
    fn all_routes_participate_in_forward_and_reverse_lookup() {
        let hub = Arc::new(L3Hub::new());
        let dst = sink("192.168.0.1/24");
        let hd = hub.connect(dst.clone());
        let mut gateway = sink("fd00::1/64");
        gateway.secondary = Some("10.1.0.1/8".parse().unwrap());
        gateway.routes = vec!["172.16.0.0/16".parse().unwrap(), IpPrefix::default()];
        let hg = hub.connect(Arc::new(gateway.clone()));
        let narrow = sink("10.1.0.2/24");
        let _hn = hub.connect(narrow.clone());
        let narrower = sink("172.16.0.1/24");
        let _hn2 = hub.connect(narrower.clone());
        let host = [192, 168, 0, 1];
        hub.set_strict_rpf(&hg, true);
        for ip in [[10, 1, 0, 1], [172, 16, 1, 9], [8, 8, 8, 8]] {
            hub.route(Packet::from_slice(&v4(host, ip)), hd.id);
            hub.route(Packet::from_slice(&v4(ip, host)), hg.id);
        }
        assert_eq!((count(&gateway), count(&dst)), (3, 3));
        // The base address of a routed prefix is not a local address.
        for ip in [[10, 1, 0, 3], [172, 16, 0, 0]] {
            hub.route(Packet::from_slice(&v4(host, ip)), hd.id);
            hub.route(Packet::from_slice(&v4(ip, host)), hg.id);
        }
        assert_eq!((count(&narrow), count(&narrower)), (1, 1));
        assert_eq!(count(&dst), 3);
        assert_eq!(hub.stats().dropped, 2);
    }

    #[test]
    fn default_route_catches_misses() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let ha = hub.connect(a.clone());
        // Unconfigured: owns no prefix, so it must not look like a /0.
        let unconfigured = Sink::default();
        let _hu = hub.connect(unconfigured.clone());
        let gw = sink("172.16.0.1/16");
        let gw_arc: Arc<dyn L3Device> = Arc::new(gw.clone());
        let _hg = hub.connect_arc(gw_arc.clone());
        hub.set_default_route(&gw_arc);

        let buf = v4([10, 0, 0, 1], [8, 8, 8, 8]);
        hub.route(Packet::from_slice(&buf), ha.id);
        assert_eq!(
            count(&gw),
            1,
            "the default route takes what nothing else owns"
        );
        assert_eq!(count(&unconfigured), 0);
    }

    #[test]
    fn the_longest_matching_prefix_wins() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("192.168.0.1/24");
        let wide = sink("10.0.0.1/8");
        let narrow = sink("10.1.0.1/16");
        let ha = hub.connect(a.clone());
        let _hw = hub.connect(wide.clone());
        let _hn = hub.connect(narrow.clone());

        let buf = v4([192, 168, 0, 1], [10, 1, 0, 9]);
        hub.route(Packet::from_slice(&buf), ha.id);
        assert_eq!((count(&wide), count(&narrow)), (0, 1));

        let buf = v4([192, 168, 0, 1], [10, 2, 0, 9]);
        hub.route(Packet::from_slice(&buf), ha.id);
        assert_eq!((count(&wide), count(&narrow)), (1, 1));
    }

    #[test]
    fn the_senders_own_network_is_not_routed_elsewhere() {
        let hub = Arc::new(L3Hub::new());
        let narrow = sink("10.1.0.1/16");
        let wide = sink("10.0.0.1/8");
        let hn = hub.connect(narrow.clone());
        let _hw = hub.connect(wide.clone());

        // 10.1.0.9 is on the sender's own /16: not the /8's, and not
        // echoed back either. With no default route it has nowhere to go.
        let buf = v4([10, 1, 0, 1], [10, 1, 0, 9]);
        hub.route(Packet::from_slice(&buf), hn.id);
        assert_eq!((count(&narrow), count(&wide)), (0, 0));
        assert_eq!(hub.stats().dropped, 1);

        // With one, it goes there: the gateway for what nobody here owns.
        let gw = sink("172.16.0.1/16");
        let gw_arc: Arc<dyn L3Device> = Arc::new(gw.clone());
        let _hg = hub.connect_arc(gw_arc.clone());
        hub.set_default_route(&gw_arc);
        hub.route(Packet::from_slice(&buf), hn.id);
        assert_eq!((count(&narrow), count(&wide), count(&gw)), (0, 0, 1));

        // Elsewhere in the /8 still goes to the /8.
        let buf = v4([10, 1, 0, 1], [10, 2, 0, 9]);
        hub.route(Packet::from_slice(&buf), hn.id);
        assert_eq!(count(&wide), 1);

        // Hosts sharing one subnet still reach each other.
        let peer = sink("10.1.0.2/16");
        let _hp = hub.connect(peer.clone());
        let buf = v4([10, 1, 0, 1], [10, 1, 0, 2]);
        hub.route(Packet::from_slice(&buf), hn.id);
        assert_eq!(count(&peer), 1);

        // And the /8's own address is the /8's, though the /16 is longer.
        let buf = v4([10, 1, 0, 2], [10, 0, 0, 1]);
        hub.route(Packet::from_slice(&buf), _hp.id);
        assert_eq!(count(&wide), 2);
    }

    /// Several hosts on one subnet: each gets what is addressed to it. The
    /// longest-prefix tie used to go to the last host attached, whoever the
    /// packet was for.
    #[test]
    fn hosts_sharing_a_subnet_get_their_own_packets() {
        let hub = Arc::new(L3Hub::new());
        let hosts: Vec<Sink> = (1..=3).map(|i| sink(&format!("10.0.0.{i}/24"))).collect();
        let handles: Vec<_> = hosts.iter().map(|h| hub.connect(h.clone())).collect();
        for (from, h) in handles.iter().enumerate() {
            for to in 0..3 {
                let buf = v4([10, 0, 0, from as u8 + 1], [10, 0, 0, to as u8 + 1]);
                hub.route(Packet::from_slice(&buf), h.id);
            }
        }
        // Each got one from each other host; none its own.
        for h in &hosts {
            assert_eq!(count(h), 2);
        }
        // Nobody's address, on everyone's subnet, no default route: dropped.
        let before = hub.stats().dropped;
        let buf = v4([10, 0, 0, 1], [10, 0, 0, 77]);
        hub.route(Packet::from_slice(&buf), handles[0].id);
        assert_eq!(hub.stats().dropped, before + 1);
        assert!(hosts.iter().all(|h| count(h) == 2));
    }

    /// A host on a /24 and a default route through a device with a /32:
    /// what the host sends to its own subnet that nobody here owns goes to
    /// the default route, as it did before routing by longest prefix, and
    /// the gateway's own address still reaches the gateway.
    #[test]
    fn the_default_route_serves_the_senders_own_subnet() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let ha = hub.connect(a.clone());
        let gw = sink("10.0.0.254/32");
        let gw_arc: Arc<dyn L3Device> = Arc::new(gw.clone());
        let hg = hub.connect_arc(gw_arc.clone());
        hub.set_default_route(&gw_arc);

        for dst in [[10, 0, 0, 77], [10, 0, 0, 254], [8, 8, 8, 8]] {
            let buf = v4([10, 0, 0, 1], dst);
            hub.route(Packet::from_slice(&buf), ha.id);
        }
        assert_eq!((count(&a), count(&gw)), (0, 3));

        // The other way the host's /24 is the only match.
        let buf = v4([8, 8, 8, 8], [10, 0, 0, 1]);
        hub.route(Packet::from_slice(&buf), hg.id);
        let buf = v4([8, 8, 8, 8], [10, 0, 0, 77]);
        hub.route(Packet::from_slice(&buf), hg.id);
        assert_eq!(count(&a), 2);
        // Nor does the default route get its own packets back.
        let buf = v4([8, 8, 8, 8], [1, 1, 1, 1]);
        hub.route(Packet::from_slice(&buf), hg.id);
        assert_eq!(count(&gw), 3);
    }

    /// Between equally long prefixes on other ports, the first attached
    /// wins, not whichever was attached last.
    #[test]
    fn an_equal_prefix_tie_goes_to_the_first_attached() {
        let hub = Arc::new(L3Hub::new());
        let src = sink("192.168.0.1/24");
        let first = sink("10.0.0.2/24");
        let second = sink("10.0.0.3/24");
        let hs = hub.connect(src.clone());
        let _h1 = hub.connect(first.clone());
        let _h2 = hub.connect(second.clone());
        let buf = v4([192, 168, 0, 1], [10, 0, 0, 77]);
        hub.route(Packet::from_slice(&buf), hs.id);
        assert_eq!((count(&first), count(&second)), (1, 0));
    }

    #[test]
    fn a_detached_port_cannot_inject() {
        let hub = Arc::new(L3Hub::new());
        let a = Arc::new(PipeL3::new("10.0.0.1/24".parse().unwrap()));
        let b = sink("10.0.1.1/24");
        let ha = hub.connect_arc(a.clone() as Arc<dyn L3Device>);
        let _hb = hub.connect(b.clone());
        ha.close();

        // The device still holds the handler the hub gave it.
        let buf = v4([10, 0, 0, 1], [10, 0, 1, 5]);
        a.inject(Packet::from_slice(&buf)).unwrap();
        assert_eq!(count(&b), 0);
    }

    #[test]
    fn disconnect_removes_port() {
        let hub = Arc::new(L3Hub::new());
        let a = Arc::new(PipeL3::new("10.0.0.1/24".parse().unwrap()));
        let b = Sink::default();
        b.set_addr("10.0.1.1/24".parse().unwrap()).unwrap();
        let _ha = hub.connect_arc(a.clone() as Arc<dyn L3Device>);
        let hb = hub.connect(b.clone());
        hb.close();

        let buf = v4([10, 0, 0, 1], [10, 0, 1, 5]);
        a.inject(Packet::from_slice(&buf)).unwrap();
        assert_eq!(b.inner.lock().unwrap().len(), 0);
    }

    #[test]
    fn stats_count_an_unroutable_packet_as_dropped() {
        let hub = Arc::new(L3Hub::new());
        let a = Sink::default();
        a.set_addr("10.0.0.1/24".parse().unwrap()).unwrap();
        let ha = hub.connect(a.clone());

        // Nothing owns 192.0.2.1 and no default route is set.
        let pkt = crate::build::build_ipv4(
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv4Addr::new(192, 0, 2, 1),
            crate::Protocol::UDP,
            64,
            &[0; 8],
        );
        hub.route(Packet::from_slice(&pkt), ha.id);

        let s = hub.stats();
        assert_eq!(s.received, 1);
        assert_eq!(s.forwarded, 0);
        assert_eq!(s.dropped, 1, "no route and no default route");
    }

    #[test]
    fn stats_count_a_routed_packet_as_forwarded() {
        // A `Sink` rather than a `PipeL3`: a pipe loops whatever the hub sends
        // it straight back into the hub's own handler, which would count the
        // packet twice.
        let hub = Arc::new(L3Hub::new());
        let a = Sink::default();
        a.set_addr("10.0.0.1/24".parse().unwrap()).unwrap();
        let b = Sink::default();
        b.set_addr("192.0.2.1/24".parse().unwrap()).unwrap();
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());

        let pkt = crate::build::build_ipv4(
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv4Addr::new(192, 0, 2, 9),
            crate::Protocol::UDP,
            64,
            &[0; 8],
        );
        hub.route(Packet::from_slice(&pkt), ha.id);

        let s = hub.stats();
        assert_eq!((s.received, s.forwarded, s.dropped), (1, 1, 0));
        assert_eq!(b.inner.lock().unwrap().len(), 1);
    }

    /// One end of a cable between two hubs: what it is asked to send comes out
    /// of the other end's handler, synchronously, as a link between two
    /// in-process routers does.
    #[derive(Default)]
    struct CableEnd {
        handler: Mutex<Option<L3Handler>>,
        peer: Mutex<std::sync::Weak<CableEnd>>,
        sent: AtomicU64,
    }
    impl L3Device for CableEnd {
        fn set_handler(&self, h: L3Handler) {
            *self.handler.lock().unwrap() = Some(h);
        }
        fn send(&self, p: &Packet) -> Result<()> {
            self.sent.fetch_add(1, Ordering::Relaxed);
            let peer = self.peer.lock().unwrap().upgrade();
            let h = peer.and_then(|p| p.handler.lock().unwrap().clone());
            if let Some(h) = h {
                h(p)?;
            }
            Ok(())
        }
        fn addr(&self) -> IpPrefix {
            IpPrefix::default()
        }
        fn set_addr(&self, _p: IpPrefix) -> Result<()> {
            Ok(())
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    fn cable() -> (Arc<CableEnd>, Arc<CableEnd>) {
        let a = Arc::new(CableEnd::default());
        let b = Arc::new(CableEnd::default());
        *a.peer.lock().unwrap() = Arc::downgrade(&b);
        *b.peer.lock().unwrap() = Arc::downgrade(&a);
        (a, b)
    }

    fn udp4(src: [u8; 4], dst: [u8; 4], ttl: u8) -> Vec<u8> {
        let (s, d) = (std::net::Ipv4Addr::from(src), std::net::Ipv4Addr::from(dst));
        let udp = crate::build::build_udp(s.into(), d.into(), 1, 2, b"x");
        crate::build::build_ipv4(s, d, crate::Protocol::UDP, ttl, &udp)
    }

    #[test]
    fn reentrant_unicast_preserves_the_outer_packet_and_bounds_scratch_space() {
        let hub = Arc::new(L3Hub::new());
        let source = Arc::new(PipeL3::new("10.0.0.1/24".parse().unwrap()));
        let first = Arc::new(PipeL3::new("10.0.0.2/24".parse().unwrap()));
        let last = sink("10.0.0.3/24");
        let _ports = [
            hub.connect(source.clone()),
            hub.connect(first.clone()),
            hub.connect(last.clone()),
        ];
        let nested = source.clone();
        first.set_handler(Arc::new(move |p| {
            let before = p.to_vec();
            assert_eq!(p.hop_limit(), 63);
            let reply = udp4([10, 0, 0, 1], [10, 0, 0, 3], 5);
            nested.inject(Packet::from_slice(&reply))?;
            assert_eq!(p.as_bytes(), before);
            Ok(())
        }));
        let outer = udp4([10, 0, 0, 1], [10, 0, 0, 2], 64);
        source.inject(Packet::from_slice(&outer)).unwrap();
        assert_eq!(Packet::from_slice(&outer).hop_limit(), 64);
        assert_eq!(
            Packet::from_slice(&last.inner.lock().unwrap()[0]).hop_limit(),
            4
        );
        let buf = FORWARD_BUF.take();
        assert!(buf.is_empty());
        assert!(buf.capacity() >= outer.len());
        FORWARD_BUF.set(buf);

        let mut large = udp4([10, 0, 0, 1], [10, 0, 0, 3], 5);
        large.resize(crate::DEFAULT_MAX_BUF_CAPACITY + 1, 0);
        source.inject(Packet::from_slice(&large)).unwrap();
        assert_eq!(FORWARD_BUF.take().capacity(), 0);
    }

    #[test]
    fn two_hubs_defaulting_to_each_other_do_not_loop_forever() {
        let h1 = Arc::new(L3Hub::new());
        let h2 = Arc::new(L3Hub::new());
        // Two links, each hub defaulting out a different one, so no hub ever
        // sends a packet back out the port it came in on.
        let (e1, e2) = cable();
        let (f1, f2) = cable();
        let e1d: Arc<dyn L3Device> = e1.clone();
        let f2d: Arc<dyn L3Device> = f2.clone();
        let _c1 = h1.connect_arc(e1d.clone());
        let _c2 = h2.connect_arc(e2.clone() as Arc<dyn L3Device>);
        let _c3 = h1.connect_arc(f1.clone() as Arc<dyn L3Device>);
        let _c4 = h2.connect_arc(f2d.clone());
        h1.set_default_route(&e1d);
        h2.set_default_route(&f2d);
        let host = Arc::new(PipeL3::new("10.0.0.1/24".parse().unwrap()));
        let _ch = h1.connect_arc(host.clone() as Arc<dyn L3Device>);

        // TTL 255 is the worst case: without a decrement or a depth bound
        // this recurses until the stack overflows.
        let buf = udp4([10, 0, 0, 1], [8, 8, 8, 8], 255);
        host.inject(Packet::from_slice(&buf)).unwrap();

        let hops = e1.sent.load(Ordering::Relaxed) + e2.sent.load(Ordering::Relaxed);
        assert!(hops < 64, "the packet bounced {hops} times");
    }

    /// A chain an L2Hub was allowed to run deeper than 16 is not cut off
    /// where it crosses an L3Hub, which used to hold to 16.
    #[test]
    fn routing_honours_a_raised_hub_depth() {
        crate::L2Hub::new().set_max_forward_depth(24);
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let b = sink("10.0.1.1/24");
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        // As if 20 hubs deep already.
        let _deep: Vec<_> = (0..20)
            .map(|_| DepthGuard::enter(u32::MAX).unwrap())
            .collect();
        hub.route(Packet::from_slice(&v4([10, 0, 0, 1], [10, 0, 1, 9])), ha.id);
        assert_eq!(count(&b), 1);
    }

    #[test]
    fn forwarding_decrements_ttl_and_expiry_answers_time_exceeded() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let b = sink("10.0.1.1/24");
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        hub.set_icmp_source("10.0.0.254".parse().unwrap());

        let pkt = udp4([10, 0, 0, 1], [10, 0, 1, 9], 64);
        hub.route(Packet::from_slice(&pkt), ha.id);
        let got = b.inner.lock().unwrap()[0].clone();
        let got = Packet::from_slice(&got);
        assert_eq!(got.ipv4_ttl(), 63);
        assert!(got.verify_ipv4_checksum());

        // TTL 1 must not be forwarded; the sender hears Time Exceeded.
        let expiring = udp4([10, 0, 0, 1], [10, 0, 1, 9], 1);
        hub.route(Packet::from_slice(&expiring), ha.id);
        assert_eq!(count(&b), 1, "an expiring packet is not forwarded");
        let replies = a.inner.lock().unwrap().clone();
        assert_eq!(replies.len(), 1);
        let r = Packet::from_slice(&replies[0]);
        assert_eq!(r.transport_protocol(), crate::Protocol::ICMP);
        assert_eq!(r.src_addr(), Some("10.0.0.254".parse().unwrap()));
        assert_eq!(r.transport_payload()[0], crate::l4::icmpv4::TIME_EXCEEDED);
    }

    #[test]
    fn ipv6_forwarding_decrements_hop_limit() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("2001:db8::1/64");
        let b = sink("2001:db8:1::1/64");
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        let (s, d): (std::net::Ipv6Addr, std::net::Ipv6Addr) = (
            "2001:db8::1".parse().unwrap(),
            "2001:db8:1::9".parse().unwrap(),
        );
        let udp = crate::build::build_udp(s.into(), d.into(), 1, 2, b"x");
        let pkt = crate::build::build_ipv6(s, d, crate::Protocol::UDP, 1, &udp);
        hub.route(Packet::from_slice(&pkt), ha.id);
        assert_eq!(count(&b), 0, "hop limit 1 expires here");
        // No ICMP source configured: dropped quietly.
        assert_eq!(count(&a), 0);
    }

    #[test]
    fn flooded_packets_keep_their_ttl() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let b = sink("10.0.1.1/24");
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        hub.set_icmp_source("10.0.0.254".parse().unwrap());

        // TTL 1 multicast is meant to stay on the link, which the flood is.
        let mcast = udp4([10, 0, 0, 1], [224, 0, 0, 251], 1);
        hub.route(Packet::from_slice(&mcast), ha.id);
        let bcast = udp4([10, 0, 0, 1], [255, 255, 255, 255], 64);
        hub.route(Packet::from_slice(&bcast), ha.id);
        assert_eq!(*b.inner.lock().unwrap(), vec![mcast, bcast]);
        assert_eq!(count(&a), 0, "no Time Exceeded for a flood");

        // Neighbor Discovery needs hop limit 255 on arrival.
        let (s, d): (std::net::Ipv6Addr, std::net::Ipv6Addr) =
            ("fe80::1".parse().unwrap(), "ff02::1".parse().unwrap());
        let udp = crate::build::build_udp(s.into(), d.into(), 1, 2, b"x");
        let nd = crate::build::build_ipv6(s, d, crate::Protocol::UDP, 255, &udp);
        hub.route(Packet::from_slice(&nd), ha.id);
        assert_eq!(b.inner.lock().unwrap()[2], nd);
    }

    #[test]
    fn strict_rpf_drops_spoofed_sources() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let b = sink("10.0.1.1/24");
        let gw = sink("172.16.0.1/16");
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        let gw_arc: Arc<dyn L3Device> = Arc::new(gw.clone());
        let hg = hub.connect_arc(gw_arc.clone());
        hub.set_default_route(&gw_arc);
        hub.set_strict_rpf(&ha, true);
        hub.set_strict_rpf(&hg, true);

        // `a` claiming `b`'s own address, an address in `b`'s network, and
        // one only the default route would lead to.
        for src in [[10, 0, 1, 1], [10, 0, 1, 5], [8, 8, 8, 8]] {
            hub.route(Packet::from_slice(&v4(src, [10, 0, 1, 1])), ha.id);
        }
        assert_eq!(count(&b), 0, "spoofed sources were routed");

        // Its own address, and others in its own network, pass.
        for src in [[10, 0, 0, 1], [10, 0, 0, 9]] {
            hub.route(Packet::from_slice(&v4(src, [10, 0, 1, 1])), ha.id);
        }
        assert_eq!(count(&b), 2);

        // The default route may send from anywhere nobody here has, but
        // not as `a`.
        hub.route(Packet::from_slice(&v4([8, 8, 8, 8], [10, 0, 1, 1])), hg.id);
        hub.route(Packet::from_slice(&v4([10, 0, 0, 1], [10, 0, 1, 1])), hg.id);
        assert_eq!(count(&b), 3);

        // Link-scoped sources are not routed, and pass.
        hub.route(
            Packet::from_slice(&v4([0, 0, 0, 0], [255, 255, 255, 255])),
            ha.id,
        );
        assert_eq!(count(&b), 4, "a DHCP DISCOVER was dropped");
    }

    #[test]
    fn source_addresses_are_not_checked_by_default() {
        let hub = Arc::new(L3Hub::new());
        let a = sink("10.0.0.1/24");
        let b = sink("10.0.1.1/24");
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        hub.route(Packet::from_slice(&v4([10, 0, 1, 1], [10, 0, 1, 1])), ha.id);
        hub.route(Packet::from_slice(&v4([10, 0, 2, 9], [10, 0, 1, 5])), ha.id);
        assert_eq!(count(&b), 2);
    }
}
