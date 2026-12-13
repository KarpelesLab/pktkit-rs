use crate::time::Instant;
use crate::{Frame, HubCounters, HubStats, L2Device, Result};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// How long a learned address survives without being seen again.
const MAC_AGING: Duration = Duration::from_secs(5 * 60);

/// Total entries across all ports, a backstop on memory.
const MAC_TABLE_MAX_SIZE: usize = 8192;

/// Default per-port cap on learned addresses. An edge port carries one station
/// (or a handful, for a VM with several interfaces), so this is generous; the
/// point is that a port spraying random source addresses exhausts its own
/// budget instead of the whole table. Ports marked as uplinks are exempt --
/// see [`L2Hub::set_port_mac_limit`].
const DEFAULT_PORT_MAC_LIMIT: usize = 1024;

/// Maximum depth of nested forwarding on one thread.
///
/// Forwarding is a synchronous call chain: a hub calls `send` on a port, whose
/// handler may be another hub, which calls `send` again. A cycle in the
/// topology is therefore unbounded *recursion*, not a broadcast storm -- it
/// overflows the stack and aborts the process rather than merely wasting
/// bandwidth. This bounds the chain instead.
pub(crate) const DEFAULT_MAX_FORWARD_DEPTH: u32 = 16;

/// The deepest any [`L2Hub`] has been allowed to forward, and never less
/// than the default.
///
/// The depth is counted across every hop on the thread, but only `L2Hub`
/// has a limit of its own. The hops without one (`L3Hub`, `connect_l2`,
/// `connect_l3`) check against this: a fixed 16 there cut off a chain that
/// an `L2Hub` had been told to let run deeper, while this still bounds a
/// loop made of those hops alone.
static SHARED_MAX_FORWARD_DEPTH: AtomicU32 = AtomicU32::new(DEFAULT_MAX_FORWARD_DEPTH);

static PORT_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

#[inline]
fn next_port_id() -> u64 {
    PORT_ID_COUNTER.fetch_add(1, Ordering::Relaxed) + 1
}

thread_local! {
    /// Nested forwarding depth for the current thread, across every hub.
    ///
    /// Global rather than per-hub on purpose: a loop that runs A -> B -> A is
    /// caught by the same counter as one that runs A -> B -> C -> A. `L3Hub`
    /// shares it too, so a loop through a mix of L2 and L3 hubs is bounded.
    static FORWARD_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// Increments the thread's forwarding depth and restores it on drop, so a
/// panicking handler cannot leave the counter stuck high.
pub(crate) struct DepthGuard;

impl DepthGuard {
    /// Enter one level of forwarding, or `None` if `max` is already reached.
    pub(crate) fn enter(max: u32) -> Option<DepthGuard> {
        FORWARD_DEPTH.with(|d| {
            if d.get() >= max {
                None
            } else {
                d.set(d.get() + 1);
                Some(DepthGuard)
            }
        })
    }
}

impl DepthGuard {
    /// [`enter`](Self::enter) for a hop with no limit of its own; see
    /// [`SHARED_MAX_FORWARD_DEPTH`].
    pub(crate) fn enter_shared() -> Option<DepthGuard> {
        Self::enter(SHARED_MAX_FORWARD_DEPTH.load(Ordering::Relaxed))
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        FORWARD_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// A set of VLAN identifiers.
///
/// Backed by a 4096-bit bitmap, so membership is a shift and a mask rather
/// than a hash — this is consulted once per port per flooded frame.
#[derive(Clone, PartialEq, Eq)]
pub struct VlanSet(VlanSetInner);

/// The bitmap is boxed so that "every VLAN" -- much the commonest setting --
/// costs a discriminant rather than 512 bytes, and so [`PortMode`] stays small
/// enough to store inline in every port.
#[derive(Clone, PartialEq, Eq)]
enum VlanSetInner {
    All,
    Bits(Box<[u64; 64]>),
}

impl VlanSet {
    /// Every VLAN, 0 through 4095.
    pub fn all() -> VlanSet {
        VlanSet(VlanSetInner::All)
    }

    /// No VLANs.
    pub fn none() -> VlanSet {
        VlanSet(VlanSetInner::Bits(Box::new([0; 64])))
    }

    /// The bitmap, replacing an `All` set with an explicit full one so that a
    /// removal has something to clear.
    fn bits_mut(&mut self) -> &mut [u64; 64] {
        if matches!(self.0, VlanSetInner::All) {
            let mut bits = Box::new([0u64; 64]);
            // 0..=4095 is every representable id.
            bits.fill(u64::MAX);
            self.0 = VlanSetInner::Bits(bits);
        }
        match &mut self.0 {
            VlanSetInner::Bits(b) => b,
            VlanSetInner::All => unreachable!("just replaced"),
        }
    }

    /// The given VLAN ids. Values above 4095 are not valid 802.1Q identifiers
    /// and are ignored.
    pub fn from_ids(ids: impl IntoIterator<Item = u16>) -> VlanSet {
        let mut set = VlanSet::none();
        for id in ids {
            set.insert(id);
        }
        set
    }

    /// Add one VLAN. Ids above 4095 are ignored.
    pub fn insert(&mut self, vlan: u16) {
        if vlan > 4095 {
            return;
        }
        self.bits_mut()[(vlan / 64) as usize] |= 1 << (vlan % 64);
    }

    /// Remove one VLAN. Ids above 4095 are ignored.
    pub fn remove(&mut self, vlan: u16) {
        if vlan > 4095 {
            return;
        }
        self.bits_mut()[(vlan / 64) as usize] &= !(1 << (vlan % 64));
    }

    /// True if `vlan` is in the set.
    #[inline]
    pub fn contains(&self, vlan: u16) -> bool {
        if vlan > 4095 {
            return false;
        }
        match &self.0 {
            VlanSetInner::All => true,
            VlanSetInner::Bits(b) => b[(vlan / 64) as usize] & (1 << (vlan % 64)) != 0,
        }
    }
}

impl core::fmt::Debug for VlanSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if matches!(self.0, VlanSetInner::All) {
            return f.write_str("VlanSet(all)");
        }
        let ids: Vec<u16> = (0u16..=4095).filter(|v| self.contains(*v)).collect();
        write!(f, "VlanSet({ids:?})")
    }
}

/// How a port treats VLAN tags on the way in and on the way out.
///
/// The default is [`PortMode::transparent`]: every VLAN passes and tags are
/// left exactly as they arrived, which is how the switch behaves before any
/// port is configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortMode {
    /// An edge port belonging to a single VLAN.
    ///
    /// Frames arriving untagged, or priority-tagged (VID 0), belong to
    /// `vlan`. A frame carrying a VLAN tag is dropped, even one naming `vlan`
    /// itself: this is 802.1Q's "admit only untagged and priority-tagged
    /// frames". A station behind an access port has no business tagging, and
    /// a frame tagged with its port's own VLAN is the first step of double
    /// tagging, where a second tag behind it would be exposed wherever the
    /// outer one is popped and carry the frame into another VLAN. Frames
    /// leaving are always untagged, so the station behind the port never
    /// sees 802.1Q at all.
    Access {
        /// The port's VLAN ID.
        vlan: u16,
    },
    /// An uplink carrying several VLANs, tagged.
    ///
    /// A frame arriving tagged is accepted if its VLAN is in `allowed`.
    /// A frame arriving untagged belongs to `native`, if set, and is dropped
    /// otherwise. On the way out, frames are tagged, except those on the
    /// native VLAN which leave untagged.
    ///
    /// A frame that would leave untagged but still carries a VLAN tag once
    /// its own is removed -- one tagged twice, arriving on the native VLAN
    /// -- is dropped rather than sent: the next switch would read the inner
    /// tag as the frame's VLAN, which is how double tagging hops VLANs. The
    /// same holds for access ports, which send everything untagged.
    Trunk {
        /// The VLANs the port carries tagged.
        allowed: VlanSet,
        /// The VLAN untagged frames belong to; `None` drops them.
        native: Option<u16>,
    },
}

impl PortMode {
    /// Pass every VLAN through untouched, treating untagged frames as VLAN 0.
    ///
    /// This is the default, and it makes the switch behave as though VLANs
    /// were not modelled at all.
    pub fn transparent() -> PortMode {
        PortMode::Trunk {
            allowed: VlanSet::all(),
            native: Some(0),
        }
    }

    /// The VLAN a frame arriving on this port belongs to, or `None` if the
    /// port should not have received it.
    fn ingress_vlan(&self, tagged: Option<u16>) -> Option<u16> {
        // VID 0 marks a priority-tagged frame: it carries a PCP but no VLAN,
        // and belongs to the port's own VLAN like an untagged one (802.1Q).
        let tagged = tagged.filter(|&t| t != 0);
        match (self, tagged) {
            (PortMode::Access { vlan }, None) => Some(*vlan),
            // Even a tag naming the port's own VLAN: see `Access`.
            (PortMode::Access { .. }, Some(_)) => None,
            (PortMode::Trunk { allowed, .. }, Some(t)) if allowed.contains(t) => Some(t),
            (PortMode::Trunk { .. }, Some(_)) => None,
            (PortMode::Trunk { allowed, native }, None) => native.filter(|n| allowed.contains(*n)),
        }
    }

    /// How a frame on `vlan` should leave this port, or `None` if it must not.
    fn egress(&self, vlan: u16) -> Option<TagAction> {
        match self {
            PortMode::Access { vlan: v } if *v == vlan => Some(TagAction::Untagged),
            PortMode::Access { .. } => None,
            PortMode::Trunk { allowed, native } => {
                if !allowed.contains(vlan) {
                    return None;
                }
                if *native == Some(vlan) {
                    Some(TagAction::Untagged)
                } else {
                    Some(TagAction::Tagged(vlan))
                }
            }
        }
    }
}

impl Default for PortMode {
    fn default() -> PortMode {
        PortMode::transparent()
    }
}

/// What a frame's tag should look like leaving a port.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum TagAction {
    Untagged,
    Tagged(u16),
}

/// The forms of one frame needed on the way out, each built at most once.
///
/// A flood to twenty access ports on the same VLAN strips the tag once, not
/// twenty times; a frame that already has the right shape is passed through
/// untouched and stays zero-copy.
struct Egress<'a> {
    original: &'a Frame,
    pcp: u8,
    untagged: Option<Vec<u8>>,
    tagged: Option<(u16, Vec<u8>)>,
}

impl<'a> Egress<'a> {
    fn new(original: &'a Frame) -> Egress<'a> {
        Egress {
            pcp: original.vlan_pcp(),
            original,
            untagged: None,
            tagged: None,
        }
    }

    /// The frame to send for `action`, or `None` if it must not leave.
    fn apply(&mut self, action: TagAction) -> Option<&Frame> {
        match action {
            TagAction::Untagged => {
                if !self.original.has_vlan() {
                    return Some(self.original);
                }
                let buf = self
                    .untagged
                    .get_or_insert_with(|| crate::build::pop_vlan(self.original));
                let out = Frame::from_slice(buf);
                // Tagged twice: sent untagged, the inner tag would become
                // the frame's VLAN at the next switch (see PortMode::Trunk).
                (!out.has_vlan()).then_some(out)
            }
            TagAction::Tagged(vlan) => {
                if self.original.has_vlan() && self.original.vlan_id() == vlan {
                    return Some(self.original);
                }
                if !matches!(&self.tagged, Some((v, _)) if *v == vlan) {
                    // Build from the untagged form so a re-tag replaces rather
                    // than stacks.
                    let base = if self.original.has_vlan() {
                        crate::build::pop_vlan(self.original)
                    } else {
                        self.original.to_vec()
                    };
                    // Still tagged underneath (a priority tag over a VLAN
                    // tag): push_vlan would leave the inner tag outermost,
                    // making it the frame's VLAN.
                    if Frame::from_slice(&base).has_vlan() {
                        return None;
                    }
                    let out = crate::build::push_vlan(Frame::from_slice(&base), vlan, self.pcp);
                    self.tagged = Some((vlan, out));
                }
                let (_, buf) = self.tagged.as_ref().expect("just built");
                Some(Frame::from_slice(buf))
            }
        }
    }
}

/// A connected device and the policy applied to it.
///
/// Immutable once published, so the forwarding path reads a port's mode with
/// no lock and no refcounting. Changing a port's configuration publishes a
/// whole new [`PortTable`].
struct Port {
    dev: Arc<dyn L2Device>,
    id: u64,
    /// `None` means unlimited -- the right setting for an uplink to another
    /// switch, which has an unknowable number of stations behind it.
    mac_limit: Option<usize>,
    mode: PortMode,
    /// See [`L2Hub::set_port_secure`].
    secure: bool,
}

/// The configurable half of a [`Port`], handed to [`L2Hub::reconfigure`].
struct PortSettings {
    mac_limit: Option<usize>,
    mode: PortMode,
    secure: bool,
}

/// The connected ports, in both the shapes the forwarding path needs.
///
/// Published as a single immutable `Arc`, so a frame pays one lock and one
/// refcount for its whole journey: the list drives flooding, and the index
/// resolves the ingress port and learned destinations in O(1). Resolving by
/// id rather than by holding a `Weak<Port>` means reconfiguring a port cannot
/// leave a stale reference behind.
struct PortTable {
    list: Vec<Arc<Port>>,
    by_id: HashMap<u64, Arc<Port>>,
}

impl PortTable {
    fn from_list(list: Vec<Arc<Port>>) -> Arc<PortTable> {
        let by_id = list.iter().map(|p| (p.id, p.clone())).collect();
        Arc::new(PortTable { list, by_id })
    }

    #[inline]
    fn get(&self, id: u64) -> Option<&Arc<Port>> {
        self.by_id.get(&id)
    }
}

#[derive(Clone)]
struct MacEntry {
    /// The port the address was learned on, resolved through
    /// [`PortTable::get`]. That index is what makes a known unicast O(1): the
    /// original design scanned the port list to turn this id into something
    /// sendable, which cost time proportional to the number of ports the frame
    /// was *not* going to.
    port_id: u64,
    expires: Instant,
}

/// Where a unicast frame goes, per the learning table.
enum Dest<'a> {
    Port(&'a Arc<Port>),
    /// Learned on the port the frame arrived on.
    Ingress,
    /// Not learned: flood.
    Unknown,
}

/// MAC table key. The VLAN identifier is part of it so the same address seen
/// on two VLANs is learned as two separate stations rather than one that keeps
/// moving ports. Untagged frames use VLAN 0.
type MacKey = (u16, [u8; 6]);

/// The learning table and the per-port counts that bound it, under one lock so
/// they cannot disagree.
#[derive(Default)]
struct MacTable {
    entries: HashMap<MacKey, MacEntry>,
    per_port: HashMap<u64, usize>,
    /// No entry expires before this, so sweeping any sooner would find
    /// nothing. Keeps a port hammering at its limit from paying a full sweep
    /// per frame.
    prune_after: Option<Instant>,
}

impl MacTable {
    fn insert(&mut self, key: MacKey, entry: MacEntry) {
        let new_port = entry.port_id;
        if let Some(old) = self.entries.insert(key, entry) {
            decrement(&mut self.per_port, old.port_id);
        }
        *self.per_port.entry(new_port).or_insert(0) += 1;
    }

    fn remove(&mut self, key: &MacKey) {
        if let Some(old) = self.entries.remove(key) {
            decrement(&mut self.per_port, old.port_id);
        }
    }

    /// Drop every entry pointing at `port_id`.
    fn purge_port(&mut self, port_id: u64) {
        self.entries.retain(|_, e| e.port_id != port_id);
        self.per_port.remove(&port_id);
    }

    fn port_count(&self, port_id: u64) -> usize {
        self.per_port.get(&port_id).copied().unwrap_or(0)
    }

    /// Drop every expired entry. Expired entries are otherwise only removed
    /// when looked up by their exact key, and until then they hold their
    /// place against both learning limits.
    fn prune_expired(&mut self, now: Instant) {
        if self.prune_after.is_some_and(|t| now < t) {
            return;
        }
        self.entries.retain(|_, e| e.expires > now);
        self.per_port.clear();
        for e in self.entries.values() {
            *self.per_port.entry(e.port_id).or_insert(0) += 1;
        }
        self.prune_after = self.entries.values().map(|e| e.expires).min();
    }
}

fn decrement(counts: &mut HashMap<u64, usize>, port_id: u64) {
    if let Some(n) = counts.get_mut(&port_id) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            counts.remove(&port_id);
        }
    }
}

/// A learning Ethernet switch.
///
/// `L2Hub` forwards Ethernet frames between connected devices: it learns
/// source MAC addresses, sends unicast frames only to the port associated with
/// the destination MAC, and floods unknown unicast / broadcast / multicast to
/// every port except the source.
///
/// # Learning
///
/// There is no way to enumerate what sits behind a port -- least of all behind
/// an uplink to another switch -- so learning from source addresses is the only
/// discovery mechanism there is, and flooding on a miss is how the switch finds
/// something rather than a fallback for when it fails. Entries are keyed on
/// (VLAN id, MAC), so one address appearing on two VLANs is two stations rather
/// than one that keeps moving.
///
/// # VLANs
///
/// Ports start [`transparent`](PortMode::transparent) -- every VLAN passes and
/// tags are untouched -- so a switch that is never configured behaves as though
/// VLANs were not modelled. Give a port a [`PortMode`] and they become real:
/// an [`Access`](PortMode::Access) port belongs to one VLAN and never sees a
/// tag, a [`Trunk`](PortMode::Trunk) carries several and tags them, flooding
/// reaches only the ports that carry the frame's VLAN, and a learned address is
/// only a hit on the VLAN it was learned on.
///
/// Tagging is applied lazily and at most once per form, so a flood to twenty
/// access ports on one VLAN strips the tag once. A frame that already has the
/// shape a port needs is passed through untouched and stays zero-copy.
///
/// # Topologies
///
/// A port may be another switch, and hubs nest to any depth. Two consequences
/// are worth knowing about:
///
/// - An uplink port has an unknowable number of stations behind it, so the
///   per-port learning limit that protects against address flooding would
///   eventually strangle it. Lift it with
///   [`set_port_mac_limit(handle, None)`](Self::set_port_mac_limit).
/// - Forwarding is a synchronous call chain, so a **cycle in the topology is
///   unbounded recursion**, which overflows the stack rather than merely
///   flooding. The chain is bounded at [`max_forward_depth`](Self::set_max_forward_depth)
///   levels and frames beyond it are dropped and counted by
///   [`loop_drops`](Self::loop_drops). That contains the damage; it does not
///   make a looped topology work.
///
/// # Aging and limits
///
/// Entries age out after five minutes without traffic, and are refreshed once
/// they are more than halfway there -- so a busy station stays learned without
/// taking the table's write lock on every frame. The table holds at most 8192
/// entries overall and, by default, 1024 per port. A full table learns
/// nothing new until entries age out, and it evicts nothing to make room:
/// traffic for a station it could not learn is flooded, which a station
/// able to fill the table can then overhear. Lower the per-port limit on
/// edge ports, and see [`set_port_secure`](Self::set_port_secure), which
/// also stops a port claiming an address learned on another.
///
/// [`stats`](Self::stats) reports what the hub did with each frame.
///
/// ```
/// # use std::sync::Arc;
/// # use pktkit::{L2Hub, PipeL2, MacAddr};
/// let hub = Arc::new(L2Hub::new());
/// let a = Arc::new(PipeL2::new("02:00:00:00:00:01".parse().unwrap()));
/// let _h = hub.connect(a.clone());
/// ```
pub struct L2Hub {
    /// The port list is swapped wholesale rather than mutated, so the
    /// forwarding path clones one `Arc` instead of copying a vector and
    /// touching every port's refcount.
    ports: RwLock<Arc<PortTable>>,
    /// `RwLock` rather than `Mutex`: the common case is an address that is
    /// already learned and has not moved, which needs no write at all.
    mac_table: RwLock<MacTable>,
    stats: HubStats,
    loop_drops: AtomicU64,
    max_depth: AtomicUsize,
}

impl Default for L2Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for L2Hub {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = self.ports.read().map(|p| p.list.len()).unwrap_or(0);
        f.debug_struct("L2Hub").field("ports", &n).finish()
    }
}

impl L2Hub {
    /// Create an empty learning switch.
    pub fn new() -> L2Hub {
        L2Hub {
            ports: RwLock::new(PortTable::from_list(Vec::new())),
            mac_table: RwLock::new(MacTable::default()),
            stats: HubStats::new(),
            loop_drops: AtomicU64::new(0),
            max_depth: AtomicUsize::new(DEFAULT_MAX_FORWARD_DEPTH as usize),
        }
    }

    /// Forwarding counters — received, forwarded, flooded and dropped.
    pub fn stats(&self) -> HubCounters {
        self.stats.snapshot()
    }

    /// Frames dropped because the forwarding chain was already
    /// [`max_forward_depth`](Self::set_max_forward_depth) levels deep.
    ///
    /// Any non-zero value means there is a cycle in the topology: without the
    /// depth bound those frames would have recursed until the stack ran out.
    pub fn loop_drops(&self) -> u64 {
        self.loop_drops.load(Ordering::Relaxed)
    }

    /// Set how deeply frames may be forwarded through nested hubs on one
    /// thread before being dropped. See [`loop_drops`](Self::loop_drops).
    ///
    /// Raise this only if a legitimate topology is genuinely deeper than the
    /// default of 16 switches.
    ///
    /// The depth is counted per thread across every hop, whatever hub or
    /// wiring it is: [`L3Hub`](crate::L3Hub)s and
    /// [`connect_l2`](crate::connect_l2) / [`connect_l3`](crate::connect_l3)
    /// links count too. Those have no limit of their own and let a chain run
    /// as deep as the largest this has been set to on any hub in the
    /// process (16 until then), so raising it here is not undone by them.
    /// Lowering it binds only this hub.
    pub fn set_max_forward_depth(&self, depth: u32) {
        let depth = depth.max(1);
        self.max_depth.store(depth as usize, Ordering::Relaxed);
        SHARED_MAX_FORWARD_DEPTH.fetch_max(depth, Ordering::Relaxed);
    }

    /// Cap how many addresses may be learned on one port; `None` lifts the cap.
    ///
    /// Lift it for uplinks to other switches. There is no way to enumerate
    /// what is behind a port — learning from source addresses is the only
    /// discovery mechanism there is — so an uplink's true station count is
    /// unknowable in advance and any fixed cap would eventually truncate it.
    /// Leave the cap in place on edge ports, where it bounds what a single
    /// misbehaving station can do to the table.
    pub fn set_port_mac_limit(&self, handle: &L2HubHandle, limit: Option<usize>) {
        self.reconfigure(handle.id, |p| p.mac_limit = limit);
    }

    /// Turn port security on or off for a port. Off by default.
    ///
    /// A switch learns from whatever source address a frame carries, so by
    /// default any port may claim any address: a station that sends one
    /// frame from its neighbour's MAC has the neighbour's traffic
    /// delivered to it until the neighbour speaks again. And a port at its
    /// [MAC limit](Self::set_port_mac_limit), or a full table, still has
    /// its frames forwarded, just not learned.
    ///
    /// On a secure port:
    ///
    /// - the addresses it learns are held there: a frame from another port
    ///   claiming one is dropped, and the address does not move, until it
    ///   ages out (five minutes without traffic) or the port is
    ///   disconnected;
    /// - a frame whose source address it cannot learn -- the port is at its
    ///   limit, the table is full, or another secure port holds the
    ///   address -- is dropped instead of forwarded.
    ///
    /// Combined with a small limit (one, for a port with a single station
    /// behind it), this is the sticky port security of hardware switches:
    /// the port speaks for the stations it first saw and nobody else, and
    /// cannot help fill the table. Filling the table matters because a
    /// station that cannot be learned has its traffic flooded to every
    /// port, which is inherent to a learning switch; the per-port limits
    /// are what keep a few ports from doing it.
    ///
    /// Leave it off on uplinks to other switches, and wherever a station
    /// may legitimately move between ports faster than it ages out.
    /// Changing the setting keeps what the port has learned.
    pub fn set_port_secure(&self, handle: &L2HubHandle, secure: bool) {
        self.reconfigure(handle.id, |p| p.secure = secure);
    }

    /// Set how a port handles VLAN tags. See [`PortMode`].
    ///
    /// Ports start [`transparent`](PortMode::transparent), passing every VLAN
    /// through with tags untouched. Addresses already learned against this
    /// port are forgotten, since the VLAN they were learned under may no
    /// longer apply; they are relearned from the next frame.
    pub fn set_port_mode(&self, handle: &L2HubHandle, mode: PortMode) {
        self.reconfigure(handle.id, |p| p.mode = mode);
        // The addresses on this port were learned under the VLAN mapping that
        // just changed, so they no longer mean what they did.
        self.mac_table.write().unwrap().purge_port(handle.id);
    }

    /// The VLAN configuration of a port, or `None` if it is not connected.
    pub fn port_mode(&self, handle: &L2HubHandle) -> Option<PortMode> {
        self.ports().get(handle.id).map(|p| p.mode.clone())
    }

    /// Publish a new port table with one port's configuration changed.
    ///
    /// Ports are immutable so that reading one costs nothing on the hot path;
    /// the price is paid here instead, on an operation that happens once per
    /// configuration change rather than once per frame.
    fn reconfigure(&self, port_id: u64, edit: impl FnOnce(&mut PortSettings)) {
        let mut guard = self.ports.write().unwrap();
        let mut list = guard.list.clone();
        let mut edit = Some(edit);
        for slot in list.iter_mut() {
            if slot.id != port_id {
                continue;
            }
            let mut cfg = PortSettings {
                mac_limit: slot.mac_limit,
                mode: slot.mode.clone(),
                secure: slot.secure,
            };
            if let Some(edit) = edit.take() {
                edit(&mut cfg);
            }
            *slot = Arc::new(Port {
                dev: slot.dev.clone(),
                id: slot.id,
                mac_limit: cfg.mac_limit,
                mode: cfg.mode,
                secure: cfg.secure,
            });
            break;
        }
        *guard = PortTable::from_list(list);
    }

    /// Number of live entries in the MAC table. Useful as a gauge next to
    /// [`stats`](Self::stats); expired entries are counted until they are
    /// looked up and evicted.
    pub fn mac_table_len(&self) -> usize {
        self.mac_table.read().unwrap().entries.len()
    }

    /// Attach a device to the switch. The device's handler is installed to
    /// route received frames through the switch's learning logic. Returns a
    /// handle whose [`L2HubHandle::close`] disconnects the device.
    pub fn connect<D>(self: &Arc<Self>, dev: D) -> L2HubHandle
    where
        D: L2Device + 'static,
    {
        self.connect_arc(Arc::new(dev))
    }

    /// Same as [`connect`](Self::connect) but for devices already wrapped in `Arc`.
    pub fn connect_arc(self: &Arc<Self>, dev: Arc<dyn L2Device>) -> L2HubHandle {
        let id = next_port_id();
        {
            let mut guard = self.ports.write().unwrap();
            let mut list = guard.list.clone();
            list.push(Arc::new(Port {
                dev: dev.clone(),
                id,
                mac_limit: Some(DEFAULT_PORT_MAC_LIMIT),
                mode: PortMode::transparent(),
                secure: false,
            }));
            *guard = PortTable::from_list(list);
        }

        // The handler carries only the port id: it is resolved through the
        // table's index, which is O(1) and always current, so reconfiguring a
        // port cannot leave the handler pointing at a stale copy.
        let hub = Arc::downgrade(self);
        dev.set_handler(Arc::new(move |f: &Frame| {
            if let Some(hub) = hub.upgrade() {
                hub.forward(f, id);
            }
            Ok(())
        }));

        L2HubHandle {
            hub: Arc::downgrade(self),
            id,
        }
    }

    /// Snapshot the port table. One refcount bump, no allocation.
    #[inline]
    fn ports(&self) -> Arc<PortTable> {
        self.ports.read().unwrap().clone()
    }

    fn forward(&self, f: &Frame, source_id: u64) {
        self.stats.record_received();

        // Bound the call chain before doing anything else: past this depth the
        // topology has a cycle and continuing would grow the stack.
        let max = self.max_depth.load(Ordering::Relaxed) as u32;
        let _depth = match DepthGuard::enter(max) {
            Some(g) => g,
            None => {
                self.loop_drops.fetch_add(1, Ordering::Relaxed);
                self.stats.record_dropped();
                return;
            }
        };

        let bytes = f.as_bytes();
        if bytes.len() < 14 {
            self.stats.record_dropped();
            return;
        }

        // One snapshot serves the whole frame: the ingress port, the learned
        // destination, and the flood list all come out of it.
        let ports = self.ports();
        let Some(source) = ports.get(source_id) else {
            self.stats.record_dropped();
            return;
        };

        // Which VLAN this frame belongs to is a property of the port it
        // arrived on, not only of the tag it carries.
        let tag = f.has_vlan().then(|| f.vlan_id());
        let Some(vlan) = source.mode.ingress_vlan(tag) else {
            self.stats.record_dropped();
            return;
        };

        // A group address is never a station's own (802.1Q §8.8): learning
        // one would pin the whole group's traffic to one port.
        if bytes[6] & 1 == 0 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&bytes[6..12]);
            if !self.learn(&ports, (vlan, mac), source) {
                self.stats.record_dropped();
                return;
            }
        }

        let mut egress = Egress::new(f);

        // Broadcast / multicast → flood to every port that carries this VLAN.
        if bytes[0] & 1 != 0 {
            self.flood(&ports, &mut egress, vlan, source_id);
            return;
        }

        let mut dst_mac = [0u8; 6];
        dst_mac.copy_from_slice(&bytes[0..6]);
        match self.lookup(&ports, (vlan, dst_mac), source_id) {
            Dest::Port(dst) => {
                // The destination is known, but it still has to be reachable
                // on this VLAN — a learned address on another VLAN is not a
                // hit.
                if let Some(action) = dst.mode.egress(vlan)
                    && let Some(out) = egress.apply(action)
                    && self.stats.sent(dst.dev.send(out))
                {
                    self.stats.record_forwarded(1);
                } else {
                    self.stats.record_dropped();
                }
            }
            // The destination sits behind the port the frame came in on, so
            // it has the frame already; 802.1D filters it rather than send
            // it anywhere else.
            Dest::Ingress => self.stats.record_dropped(),
            Dest::Unknown => self.flood(&ports, &mut egress, vlan, source_id),
        }
    }

    /// Record that `key` lives on `source`. False if the frame it came in
    /// must be dropped, under [port security](Self::set_port_secure).
    ///
    /// The fast path takes only a read lock: an address that is already
    /// learned, has not moved, and is not near expiry needs no write at all,
    /// which is the overwhelmingly common case on a busy link.
    fn learn(&self, ports: &PortTable, key: MacKey, source: &Arc<Port>) -> bool {
        let now = Instant::now();
        // Held by another, secure, port: not ours to claim. Checked under
        // the read lock too, so a station repeating the claim does not
        // take the write lock for every frame.
        let held = |e: &MacEntry| {
            e.port_id != source.id
                && e.expires > now
                && ports.get(e.port_id).is_some_and(|p| p.secure)
        };
        {
            let table = self.mac_table.read().unwrap();
            if let Some(e) = table.entries.get(&key) {
                if e.port_id == source.id
                    && e.expires.saturating_duration_since(now) > MAC_AGING / 2
                {
                    return true;
                }
                if held(e) {
                    return false;
                }
            }
        }

        // Either new, moved, or past halfway to expiry: take the write lock.
        let mut table = self.mac_table.write().unwrap();
        if table.entries.get(&key).is_some_and(held) {
            return false;
        }
        let known = table.entries.get(&key).map(|e| e.port_id);
        if known != Some(source.id) {
            // A new address has to fit both budgets, and one moving here has
            // to fit this port's. The per-port limit is what keeps one port
            // spraying random sources from crowding every other port out of
            // the table -- and a port could otherwise fill itself past it by
            // claiming addresses first learned elsewhere.
            let full = |t: &MacTable| {
                (known.is_none() && t.entries.len() >= MAC_TABLE_MAX_SIZE)
                    || source
                        .mac_limit
                        .is_some_and(|l| t.port_count(source.id) >= l)
            };
            if full(&table) {
                table.prune_expired(now);
                if full(&table) {
                    // The station has left the port it was learned on, so
                    // that entry is wrong now; forget it and let frames for
                    // it flood until it can be learned again.
                    table.remove(&key);
                    return !source.secure;
                }
            }
        }
        table.insert(
            key,
            MacEntry {
                port_id: source.id,
                expires: now + MAC_AGING,
            },
        );
        true
    }

    /// Resolve `key` to where a frame for it goes.
    fn lookup<'a>(&self, ports: &'a PortTable, key: MacKey, source_id: u64) -> Dest<'a> {
        let now = Instant::now();
        let stale = {
            let table = self.mac_table.read().unwrap();
            match table.entries.get(&key) {
                Some(e) if e.expires <= now => true,
                Some(e) if e.port_id == source_id => return Dest::Ingress,
                Some(e) => match ports.get(e.port_id) {
                    Some(port) => return Dest::Port(port),
                    // The port is gone; so is the entry.
                    None => true,
                },
                None => false,
            }
        };
        if stale {
            self.mac_table.write().unwrap().remove(&key);
        }
        Dest::Unknown
    }

    /// Send out every port that carries `vlan`, except the source.
    ///
    /// A flood with nowhere to go is a drop: it means the hub is holding the
    /// only copy.
    fn flood(&self, ports: &PortTable, egress: &mut Egress<'_>, vlan: u16, source_id: u64) {
        let mut sent = 0u64;
        for p in ports.list.iter() {
            if p.id == source_id {
                continue;
            }
            if let Some(action) = p.mode.egress(vlan)
                && let Some(out) = egress.apply(action)
                && self.stats.sent(p.dev.send(out))
            {
                sent += 1;
            }
        }
        if sent == 0 {
            self.stats.record_dropped();
        } else {
            self.stats.record_flooded();
        }
    }

    /// Drive a frame in as though it arrived on `port_id`. Tests only: the
    /// real entry point is the handler installed by `connect_arc`, which
    /// already holds the port.
    #[cfg(test)]
    fn forward_from(&self, f: &Frame, port_id: u64) {
        self.forward(f, port_id);
    }

    fn disconnect(&self, id: u64) {
        // A device can invoke the hub's handler from Drop. Keep the old
        // table alive until neither lock is held.
        let old = {
            let mut guard = self.ports.write().unwrap();
            if guard.get(id).is_none() {
                return;
            }
            let mut list = guard.list.clone();
            list.retain(|p| p.id != id);
            std::mem::replace(&mut *guard, PortTable::from_list(list))
        };
        self.mac_table.write().unwrap().purge_port(id);
        drop(old);
    }
}

/// Implements [`L2Connector`](crate::L2Connector). Devices attached this way
/// always join the shared hub; the returned cleanup detaches them.
impl crate::L2Connector for Arc<L2Hub> {
    fn connect_l2(&self, dev: Arc<dyn L2Device>) -> Result<crate::Cleanup> {
        let handle = self.connect_arc(dev);
        let mut taken = Some(handle);
        Ok(Box::new(move || {
            if let Some(h) = taken.take() {
                h.close();
            }
            Ok(())
        }))
    }
}

/// Returned by [`L2Hub::connect`]; dropping or calling [`close`](Self::close)
/// detaches the device.
pub struct L2HubHandle {
    hub: std::sync::Weak<L2Hub>,
    id: u64,
}

impl core::fmt::Debug for L2HubHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("L2HubHandle").field("id", &self.id).finish()
    }
}

impl L2HubHandle {
    /// Detach the device from the hub. Idempotent.
    pub fn close(&self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.disconnect(self.id);
        }
    }
}

impl Drop for L2HubHandle {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EtherType, L2Handler, MacAddr, build_frame};
    use std::sync::Mutex;

    #[derive(Default, Clone)]
    struct Sink {
        inner: Arc<Mutex<Vec<Vec<u8>>>>,
        mac: MacAddr,
    }
    impl L2Device for Sink {
        fn set_handler(&self, _h: L2Handler) {}
        fn send(&self, f: &Frame) -> Result<()> {
            self.inner.lock().unwrap().push(f.as_bytes().to_vec());
            Ok(())
        }
        fn hw_addr(&self) -> MacAddr {
            self.mac
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn disconnect_drops_the_device_outside_hub_locks() {
        struct Probe(Arc<L2Hub>);
        impl L2Device for Probe {
            fn set_handler(&self, _: L2Handler) {}
            fn send(&self, _: &Frame) -> Result<()> {
                Ok(())
            }
            fn hw_addr(&self) -> MacAddr {
                MacAddr::default()
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                assert!(self.0.ports.try_read().unwrap().list.is_empty());
                assert!(self.0.mac_table.try_write().is_ok());
                self.0.forward(Frame::from_slice(&[0; 14]), 0);
            }
        }
        let hub = Arc::new(L2Hub::new());
        let handle = hub.connect(Probe(hub.clone()));
        handle.close();
        handle.close();
        assert_eq!(hub.stats().dropped, 1);
    }

    #[test]
    fn failed_copies_count_separately_from_dropped_frames() {
        let hub = Arc::new(L2Hub::new());
        let a = MacAddr([2, 0, 0, 0, 0, 1]);
        let b = MacAddr([2, 0, 0, 0, 0, 2]);
        let source = hub.connect(Sink::default());
        let port = Arc::new(crate::PipeL2::new(b));
        let failed = hub.connect(port.clone());
        port.set_handler(Arc::new(|_| Err(std::io::ErrorKind::NotConnected.into())));
        let send = |dst, src, id| {
            let frame = build_frame(dst, src, EtherType::IPV4, &[0; 20]);
            hub.forward_from(Frame::from_slice(&frame), id);
        };
        send(a, b, failed.id); // Learn B while successfully flooding to A.
        send(b, a, source.id);
        send(MacAddr::broadcast(), a, source.id);
        let _another = hub.connect(Sink::default());
        send(MacAddr::broadcast(), a, source.id);
        let s = hub.stats();
        assert_eq!(
            (s.forwarded, s.flooded, s.dropped, s.send_errors),
            (0, 2, 2, 3)
        );
    }

    #[test]
    fn broadcast_floods_to_all_except_source() {
        let hub = Arc::new(L2Hub::new());
        let a_mac: MacAddr = "02:00:00:00:00:01".parse().unwrap();
        let b = Sink {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let c = Sink {
            mac: "02:00:00:00:00:03".parse().unwrap(),
            ..Default::default()
        };

        let a = Arc::new(crate::PipeL2::new(a_mac));
        let _ha = hub.connect_arc(a.clone() as Arc<dyn L2Device>);
        let _hb = hub.connect(b.clone());
        let _hc = hub.connect(c.clone());

        let buf = build_frame(MacAddr::broadcast(), a_mac, EtherType::IPV4, &[1, 2, 3]);
        a.inject(Frame::from_slice(&buf)).unwrap();

        assert_eq!(b.inner.lock().unwrap().len(), 1);
        assert_eq!(c.inner.lock().unwrap().len(), 1);
    }

    // A spy is a Sink-like device that we can also "inject" frames into — the
    // injection calls whatever handler the hub installed on this port, while
    // `send` just records (without firing the handler). This mirrors the Go
    // `l2Spy` pattern and avoids the mutual recursion you'd get from wiring
    // two PipeL2s into a hub.
    #[derive(Default, Clone)]
    struct Spy {
        inner: Arc<Mutex<Vec<Vec<u8>>>>,
        handler: Arc<Mutex<Option<L2Handler>>>,
        mac: MacAddr,
    }
    impl L2Device for Spy {
        fn set_handler(&self, h: L2Handler) {
            *self.handler.lock().unwrap() = Some(h);
        }
        fn send(&self, f: &Frame) -> Result<()> {
            self.inner.lock().unwrap().push(f.as_bytes().to_vec());
            Ok(())
        }
        fn hw_addr(&self) -> MacAddr {
            self.mac
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }
    impl Spy {
        fn inject(&self, f: &Frame) {
            let h = self.handler.lock().unwrap().clone();
            if let Some(h) = h {
                let _ = h(f);
            }
        }
        fn count(&self) -> usize {
            self.inner.lock().unwrap().len()
        }
    }

    #[test]
    fn learned_unicast_goes_to_one_port() {
        let hub = Arc::new(L2Hub::new());
        let a_mac: MacAddr = "02:00:00:00:00:01".parse().unwrap();
        let b_mac: MacAddr = "02:00:00:00:00:02".parse().unwrap();
        let c_mac: MacAddr = "02:00:00:00:00:03".parse().unwrap();

        let a = Spy {
            mac: a_mac,
            ..Default::default()
        };
        let b = Spy {
            mac: b_mac,
            ..Default::default()
        };
        let c = Spy {
            mac: c_mac,
            ..Default::default()
        };

        let _ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        let _hc = hub.connect(c.clone());

        // Teach the hub where b is by having b inject a frame.
        let bf = build_frame(MacAddr::broadcast(), b_mac, EtherType::IPV4, &[0]);
        b.inject(Frame::from_slice(&bf));
        assert_eq!(c.count(), 1);
        assert_eq!(a.count(), 1);

        // a → b directly — only b's port should receive.
        let ab = build_frame(b_mac, a_mac, EtherType::IPV4, &[1]);
        a.inject(Frame::from_slice(&ab));
        assert_eq!(b.count(), 1);
        assert_eq!(c.count(), 1); // unchanged
    }

    #[test]
    fn disconnect_removes_port() {
        let hub = Arc::new(L2Hub::new());
        let a = Arc::new(crate::PipeL2::new("02:00:00:00:00:01".parse().unwrap()));
        let b = Sink {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let _ha = hub.connect_arc(a.clone() as Arc<dyn L2Device>);
        let hb = hub.connect(b.clone());
        hb.close();

        // Broadcast from a should now have no recipients.
        let bf = build_frame(MacAddr::broadcast(), MacAddr::zero(), EtherType::IPV4, &[]);
        a.inject(Frame::from_slice(&bf)).unwrap();
        assert_eq!(b.inner.lock().unwrap().len(), 0);
    }

    #[test]
    fn stats_track_flood_forward_and_drop() {
        let hub = Arc::new(L2Hub::new());
        let a_mac: MacAddr = "02:00:00:00:00:01".parse().unwrap();
        let b_mac: MacAddr = "02:00:00:00:00:02".parse().unwrap();
        let a = Sink {
            mac: a_mac,
            ..Default::default()
        };
        let b = Sink {
            mac: b_mac,
            ..Default::default()
        };
        let ha = hub.connect(a.clone());
        let hb = hub.connect(b.clone());

        // A broadcast from A floods to B.
        let bcast = build_frame(MacAddr::broadcast(), a_mac, EtherType::IPV4, &[0; 20]);
        hub.forward_from(Frame::from_slice(&bcast), ha.id);
        let s = hub.stats();
        assert_eq!((s.received, s.flooded, s.forwarded), (1, 1, 0));

        // B answers A. A's MAC was learned from the broadcast, so this is a
        // targeted forward rather than a flood.
        let unicast = build_frame(a_mac, b_mac, EtherType::IPV4, &[0; 20]);
        hub.forward_from(Frame::from_slice(&unicast), hb.id);
        let s = hub.stats();
        assert_eq!((s.received, s.flooded, s.forwarded), (2, 1, 1));

        // A runt is dropped outright.
        hub.forward_from(Frame::from_slice(&[0u8; 4]), ha.id);
        assert_eq!(hub.stats().dropped, 1);
    }

    #[test]
    fn learning_is_vlan_aware() {
        let hub = Arc::new(L2Hub::new());
        let station: MacAddr = "02:00:00:00:00:aa".parse().unwrap();
        let other: MacAddr = "02:00:00:00:00:bb".parse().unwrap();
        let a = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let b = Sink {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let ha = hub.connect(a.clone());
        let hb = hub.connect(b.clone());
        let (a_id, b_id) = (ha.id, hb.id);

        // The station is untagged on port A...
        let untagged = build_frame(other, station, EtherType::IPV4, &[0; 20]);
        hub.forward_from(Frame::from_slice(&untagged), a_id);

        // ...and the same MAC appears on VLAN 5 on port B. Without VLAN-aware
        // keys this would look like the station moving ports.
        let tagged = crate::build::push_vlan(Frame::from_slice(&untagged), 5, 0);
        hub.forward_from(Frame::from_slice(&tagged), b_id);

        assert_eq!(hub.mac_table_len(), 2, "two VLANs, two entries");

        // An untagged frame for the station must still go to port A only.
        a.inner.lock().unwrap().clear();
        b.inner.lock().unwrap().clear();
        let reply = build_frame(station, other, EtherType::IPV4, &[0; 20]);
        hub.forward_from(Frame::from_slice(&reply), b_id);
        assert_eq!(a.inner.lock().unwrap().len(), 1);
        assert_eq!(b.inner.lock().unwrap().len(), 0);

        // A tagged frame for the station goes to port B only.
        let tagged_reply = crate::build::push_vlan(Frame::from_slice(&reply), 5, 0);
        a.inner.lock().unwrap().clear();
        hub.forward_from(Frame::from_slice(&tagged_reply), a_id);
        assert_eq!(a.inner.lock().unwrap().len(), 0);
        assert_eq!(b.inner.lock().unwrap().len(), 1);
    }

    // --- Nested switches ---------------------------------------------------

    /// A patch cable between two hubs: whatever is sent into one end comes out
    /// of the other end's handler, which is how a real uplink behaves and how
    /// a topology gets more than one switch deep.
    #[derive(Default)]
    struct Cable {
        handler: Mutex<Option<L2Handler>>,
        peer: Mutex<Option<Arc<Cable>>>,
        mac: MacAddr,
    }

    impl Cable {
        fn pair() -> (Arc<Cable>, Arc<Cable>) {
            let a = Arc::new(Cable {
                mac: "02:00:00:00:0c:01".parse().unwrap(),
                ..Default::default()
            });
            let b = Arc::new(Cable {
                mac: "02:00:00:00:0c:02".parse().unwrap(),
                ..Default::default()
            });
            *a.peer.lock().unwrap() = Some(b.clone());
            *b.peer.lock().unwrap() = Some(a.clone());
            (a, b)
        }
    }

    impl L2Device for Cable {
        fn set_handler(&self, h: L2Handler) {
            *self.handler.lock().unwrap() = Some(h);
        }
        fn send(&self, f: &Frame) -> Result<()> {
            // Deliver out the far end, synchronously — this is the call chain
            // that a topology cycle turns into recursion.
            let peer = self.peer.lock().unwrap().clone();
            if let Some(peer) = peer {
                let h = peer.handler.lock().unwrap().clone();
                if let Some(h) = h {
                    let _ = h(f);
                }
            }
            Ok(())
        }
        fn hw_addr(&self) -> MacAddr {
            self.mac
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn frames_cross_a_chain_of_switches() {
        // A -- B -- C, with a station at each end. Nothing here is a loop, so
        // the depth guard must stay out of the way.
        let (a, b, c) = (
            Arc::new(L2Hub::new()),
            Arc::new(L2Hub::new()),
            Arc::new(L2Hub::new()),
        );
        let (ab, ba) = Cable::pair();
        let (bc, cb) = Cable::pair();
        let _h1 = a.connect_arc(ab);
        let _h2 = b.connect_arc(ba);
        let _h3 = b.connect_arc(bc);
        let _h4 = c.connect_arc(cb);

        let left = Sink {
            mac: "02:00:00:00:00:0a".parse().unwrap(),
            ..Default::default()
        };
        let right = Sink {
            mac: "02:00:00:00:00:0c".parse().unwrap(),
            ..Default::default()
        };
        let hl = a.connect(left.clone());
        let hr = c.connect(right.clone());

        // Right announces itself so every hub learns where it lives.
        let announce = build_frame(MacAddr::broadcast(), right.mac, EtherType::IPV4, &[0; 40]);
        c.forward_from(Frame::from_slice(&announce), hr.id);
        assert!(
            !left.inner.lock().unwrap().is_empty(),
            "a broadcast must reach across three switches"
        );

        // Now a unicast the other way, which each hub should forward rather
        // than flood.
        right.inner.lock().unwrap().clear();
        let unicast = build_frame(right.mac, left.mac, EtherType::IPV4, &[0; 40]);
        a.forward_from(Frame::from_slice(&unicast), hl.id);
        assert_eq!(right.inner.lock().unwrap().len(), 1);

        assert_eq!(a.loop_drops(), 0, "a chain is not a loop");
        assert_eq!(b.loop_drops(), 0);
        assert_eq!(c.loop_drops(), 0);
    }

    #[test]
    fn a_topology_cycle_is_bounded_instead_of_overflowing_the_stack() {
        // Two hubs joined by *two* cables: a broadcast entering one goes round
        // and round. Forwarding is a synchronous call chain, so without a
        // bound this recurses until the stack is gone and the process aborts.
        let (a, b) = (Arc::new(L2Hub::new()), Arc::new(L2Hub::new()));
        for _ in 0..2 {
            let (x, y) = Cable::pair();
            let _hx = a.connect_arc(x);
            let _hy = b.connect_arc(y);
            std::mem::forget((_hx, _hy));
        }

        let victim = Sink {
            mac: "02:00:00:00:00:99".parse().unwrap(),
            ..Default::default()
        };
        let hv = a.connect(victim.clone());

        let bcast = build_frame(MacAddr::broadcast(), victim.mac, EtherType::IPV4, &[0; 40]);
        // Terminates. Before the depth bound this was a stack overflow: raising
        // the bound to 400 still hits it, so the cycle really is unbounded.
        a.forward_from(Frame::from_slice(&bcast), hv.id);

        assert!(
            a.loop_drops() + b.loop_drops() > 0,
            "the cycle should have been detected and cut"
        );
    }

    #[test]
    fn forward_depth_is_configurable_and_restored_after_each_frame() {
        let hub = Arc::new(L2Hub::new());
        hub.set_max_forward_depth(1);
        let s = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let h = hub.connect(s.clone());
        let f = build_frame(MacAddr::broadcast(), s.mac, EtherType::IPV4, &[0; 40]);

        // Depth is per-frame, so consecutive frames each get a fresh budget.
        for _ in 0..3 {
            hub.forward_from(Frame::from_slice(&f), h.id);
        }
        assert_eq!(hub.loop_drops(), 0, "a depth of one is enough for one hop");
    }

    // --- Learning limits ---------------------------------------------------

    fn spray(hub: &Arc<L2Hub>, port: u64, n: u16) {
        for i in 0..n {
            let b = i.to_be_bytes();
            let src = MacAddr::new([0x02, 0xff, 0, 0, b[0], b[1]]);
            let f = build_frame(MacAddr::broadcast(), src, EtherType::IPV4, &[0; 40]);
            hub.forward_from(Frame::from_slice(&f), port);
        }
    }

    #[test]
    fn one_port_flooding_addresses_cannot_starve_another() {
        let hub = Arc::new(L2Hub::new());
        let noisy = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let quiet = Sink {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let hn = hub.connect(noisy.clone());
        let hq = hub.connect(quiet.clone());

        // The noisy port invents far more addresses than its budget allows.
        spray(&hub, hn.id, 4000);
        let after_spray = hub.mac_table_len();
        assert!(
            after_spray <= DEFAULT_PORT_MAC_LIMIT + 1,
            "the per-port cap should have held the table to ~{DEFAULT_PORT_MAC_LIMIT}, got {after_spray}"
        );

        // The quiet port can still be learned, which is the whole point: with
        // only a global cap, the noisy port would have taken every slot.
        let f = build_frame(MacAddr::broadcast(), quiet.mac, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&f), hq.id);

        let unicast = build_frame(quiet.mac, noisy.mac, EtherType::IPV4, &[0; 40]);
        quiet.inner.lock().unwrap().clear();
        hub.forward_from(Frame::from_slice(&unicast), hn.id);
        assert_eq!(
            quiet.inner.lock().unwrap().len(),
            1,
            "the quiet station was never learned"
        );
        assert_eq!(hub.stats().forwarded, 1, "should be a forward, not a flood");
    }

    #[test]
    fn an_uplink_can_learn_without_limit() {
        // An uplink has every downstream station behind it, so the per-port cap
        // has to be liftable or a nested topology stops working.
        let hub = Arc::new(L2Hub::new());
        let uplink = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let h = hub.connect(uplink.clone());
        hub.set_port_mac_limit(&h, None);

        spray(&hub, h.id, 3000);
        assert!(
            hub.mac_table_len() > DEFAULT_PORT_MAC_LIMIT,
            "an unlimited port should learn past the per-port cap, got {}",
            hub.mac_table_len()
        );
    }

    #[test]
    fn disconnecting_a_port_drops_its_learned_addresses() {
        let hub = Arc::new(L2Hub::new());
        let a = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let b = Sink {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());

        spray(&hub, ha.id, 50);
        assert!(hub.mac_table_len() >= 50);
        ha.close();
        assert_eq!(
            hub.mac_table_len(),
            0,
            "entries pointing at a removed port must go with it"
        );
    }

    #[test]
    fn a_station_that_moves_ports_is_relearned() {
        let hub = Arc::new(L2Hub::new());
        let left = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let right = Sink {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let observer = Sink {
            mac: "02:00:00:00:00:03".parse().unwrap(),
            ..Default::default()
        };
        let hl = hub.connect(left.clone());
        let hr = hub.connect(right.clone());
        let ho = hub.connect(observer.clone());

        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let announce = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);

        // Seen on the left, then the same address appears on the right.
        hub.forward_from(Frame::from_slice(&announce), hl.id);
        hub.forward_from(Frame::from_slice(&announce), hr.id);
        assert_eq!(hub.mac_table_len(), 1, "a move replaces, it does not add");

        // Traffic for it now goes right, not left.
        left.inner.lock().unwrap().clear();
        right.inner.lock().unwrap().clear();
        let to_station = build_frame(station, observer.mac, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&to_station), ho.id);
        assert_eq!(right.inner.lock().unwrap().len(), 1);
        assert_eq!(left.inner.lock().unwrap().len(), 0);
    }

    #[test]
    fn a_frame_is_never_sent_back_out_of_the_port_it_arrived_on() {
        let hub = Arc::new(L2Hub::new());
        let a = Sink {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let ha = hub.connect(a.clone());

        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let announce = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&announce), ha.id);

        // The station is learned on port A; a frame for it arriving on A must
        // not be hairpinned straight back.
        a.inner.lock().unwrap().clear();
        let f = build_frame(station, MacAddr::broadcast(), EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&f), ha.id);
        assert_eq!(a.inner.lock().unwrap().len(), 0);
    }

    // --- VLANs -------------------------------------------------------------

    fn access(vlan: u16) -> PortMode {
        PortMode::Access { vlan }
    }

    fn trunk(ids: &[u16], native: Option<u16>) -> PortMode {
        PortMode::Trunk {
            allowed: VlanSet::from_ids(ids.iter().copied()),
            native,
        }
    }

    /// Connect `n` sinks and return them with their handles.
    fn sinks(hub: &Arc<L2Hub>, n: u16) -> Vec<(Sink, L2HubHandle)> {
        (0..n)
            .map(|i| {
                let b = i.to_be_bytes();
                let s = Sink {
                    mac: MacAddr::new([0x02, 0, 0, 0, b[0], b[1]]),
                    ..Default::default()
                };
                let h = hub.connect(s.clone());
                (s, h)
            })
            .collect()
    }

    #[test]
    fn vlan_set_membership() {
        let all = VlanSet::all();
        assert!(all.contains(0) && all.contains(4095));
        assert!(!all.contains(4096), "4095 is the largest 802.1Q id");

        let mut set = VlanSet::from_ids([1, 100, 4095]);
        assert!(set.contains(1) && set.contains(100) && set.contains(4095));
        assert!(!set.contains(2) && !set.contains(0));
        set.remove(100);
        assert!(!set.contains(100));
        // Out-of-range ids are ignored rather than corrupting a neighbour.
        set.insert(9999);
        assert!(!set.contains(9999 & 4095));

        // Removing from an "all" set materialises it rather than silently
        // doing nothing.
        let mut all = VlanSet::all();
        all.remove(7);
        assert!(!all.contains(7));
        assert!(all.contains(6) && all.contains(8) && all.contains(4095));
    }

    #[test]
    fn access_ports_on_different_vlans_are_isolated() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 3);
        hub.set_port_mode(&ports[0].1, access(10));
        hub.set_port_mode(&ports[1].1, access(10));
        hub.set_port_mode(&ports[2].1, access(20));

        let f = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);

        assert_eq!(
            ports[1].0.inner.lock().unwrap().len(),
            1,
            "same VLAN should receive"
        );
        assert_eq!(
            ports[2].0.inner.lock().unwrap().len(),
            0,
            "a different VLAN must not"
        );
    }

    #[test]
    fn an_access_port_receives_untagged_and_a_trunk_receives_tagged() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 3);
        hub.set_port_mode(&ports[0].1, access(10));
        hub.set_port_mode(&ports[1].1, access(10));
        hub.set_port_mode(&ports[2].1, trunk(&[10, 20], None));

        let f = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);

        let at_access = ports[1].0.inner.lock().unwrap()[0].clone();
        let seen = Frame::from_slice(&at_access);
        assert!(!seen.has_vlan(), "an access port must never see a tag");
        assert_eq!(seen.ether_type(), EtherType::IPV4);
        assert_eq!(seen.payload(), &[0u8; 40]);

        let at_trunk = ports[2].0.inner.lock().unwrap()[0].clone();
        let seen = Frame::from_slice(&at_trunk);
        assert!(seen.has_vlan(), "a trunk carries the tag");
        assert_eq!(seen.vlan_id(), 10);
        assert_eq!(seen.ether_type(), EtherType::IPV4);
        assert_eq!(seen.payload(), &[0u8; 40]);
    }

    #[test]
    fn a_trunk_drops_vlans_it_does_not_carry() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        hub.set_port_mode(&ports[0].1, trunk(&[10, 20], None));
        hub.set_port_mode(&ports[1].1, trunk(&[10], None));

        let base = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        let on_20 = crate::build::push_vlan(Frame::from_slice(&base), 20, 0);
        hub.forward_from(Frame::from_slice(&on_20), ports[0].1.id);
        assert_eq!(
            ports[1].0.inner.lock().unwrap().len(),
            0,
            "VLAN 20 is not allowed on that trunk"
        );

        let on_10 = crate::build::push_vlan(Frame::from_slice(&base), 10, 0);
        hub.forward_from(Frame::from_slice(&on_10), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 1);
    }

    #[test]
    fn untagged_frames_on_a_trunk_need_a_native_vlan() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        hub.set_port_mode(&ports[1].1, access(10));

        // No native VLAN: an untagged frame has no VLAN to belong to.
        hub.set_port_mode(&ports[0].1, trunk(&[10], None));
        let f = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 0);
        assert!(hub.stats().dropped >= 1);

        // With native 10 it belongs to VLAN 10 and reaches the access port.
        hub.set_port_mode(&ports[0].1, trunk(&[10], Some(10)));
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 1);

        // And a frame for the native VLAN leaves the trunk untagged again.
        let back = build_frame(
            MacAddr::broadcast(),
            ports[1].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        hub.forward_from(Frame::from_slice(&back), ports[1].1.id);
        let at_trunk = ports[0].0.inner.lock().unwrap().last().unwrap().clone();
        assert!(
            !Frame::from_slice(&at_trunk).has_vlan(),
            "native is untagged"
        );
    }

    #[test]
    fn an_access_port_rejects_a_foreign_tag() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        hub.set_port_mode(&ports[0].1, access(10));
        hub.set_port_mode(&ports[1].1, trunk(&[10, 20], None));

        let base = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        let tagged_20 = crate::build::push_vlan(Frame::from_slice(&base), 20, 0);
        hub.forward_from(Frame::from_slice(&tagged_20), ports[0].1.id);
        assert_eq!(
            ports[1].0.inner.lock().unwrap().len(),
            0,
            "an access port claiming VLAN 10 cannot inject VLAN 20"
        );

        // Nor is its own VLAN tagged: an access port admits only untagged
        // and priority-tagged frames (802.1Q).
        let tagged_10 = crate::build::push_vlan(Frame::from_slice(&base), 10, 0);
        hub.forward_from(Frame::from_slice(&tagged_10), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 0);
        hub.forward_from(Frame::from_slice(&base), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 1);
    }

    /// A frame tagged twice, `outer` first. `push_vlan` does not stack.
    fn double_tagged(src: MacAddr, outer: u16, inner: u16) -> Vec<u8> {
        let mut f = MacAddr::broadcast().octets().to_vec();
        f.extend_from_slice(&src.octets());
        for vid in [outer, inner] {
            f.extend_from_slice(&[0x81, 0x00]);
            f.extend_from_slice(&vid.to_be_bytes());
        }
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&[0; 40]);
        f
    }

    #[test]
    fn double_tagging_cannot_hop_vlans() {
        // The classic attack: a station in VLAN 10, which is also the
        // trunk's native VLAN, sends [10][20]. Popping the outer tag for
        // the native VLAN would put the frame on the trunk tagged 20, and
        // the switch at the far end would deliver it into VLAN 20.
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 3);
        hub.set_port_mode(&ports[0].1, access(10));
        hub.set_port_mode(&ports[1].1, trunk(&[10, 20], Some(10)));
        hub.set_port_mode(&ports[2].1, access(10));
        let f = double_tagged(ports[0].0.mac, 10, 20);
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        assert!(
            ports[1].0.inner.lock().unwrap().is_empty(),
            "the inner tag reached the trunk"
        );
        assert!(ports[2].0.inner.lock().unwrap().is_empty());

        // Priority-tagged outside (VID 0, which an access port admits):
        // retagging for the trunk must not leave the inner tag outermost.
        hub.set_port_mode(&ports[1].1, trunk(&[10, 20], None));
        let f = double_tagged(ports[0].0.mac, 0, 20);
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        let out = ports[1].0.inner.lock().unwrap();
        assert!(
            out.iter().all(|f| Frame::from_slice(f).vlan_id() != 20),
            "the inner tag became the frame's VLAN on the trunk"
        );
        drop(out);
        assert!(ports[2].0.inner.lock().unwrap().is_empty());

        // The same frame arriving on a trunk, tagged with the native VLAN
        // of another trunk (or an access port's VLAN), must not leave
        // there with the inner tag exposed either.
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 3);
        hub.set_port_mode(&ports[0].1, trunk(&[10, 20], None));
        hub.set_port_mode(&ports[1].1, trunk(&[10, 20], Some(10)));
        hub.set_port_mode(&ports[2].1, access(10));
        let f = double_tagged(ports[0].0.mac, 10, 20);
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        for (s, _) in &ports[1..] {
            let out = s.inner.lock().unwrap();
            assert!(
                out.iter().all(|f| !Frame::from_slice(f).has_vlan()),
                "an untagged egress exposed the inner tag"
            );
            assert!(out.is_empty());
        }
    }

    #[test]
    fn a_single_tag_still_crosses_to_the_native_vlan() {
        // What the double-tag check must not break: a frame tagged once
        // with the native VLAN leaves the native trunk untagged.
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        hub.set_port_mode(&ports[0].1, trunk(&[10], None));
        hub.set_port_mode(&ports[1].1, trunk(&[10], Some(10)));
        let base = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        let tagged = crate::build::push_vlan(Frame::from_slice(&base), 10, 0);
        hub.forward_from(Frame::from_slice(&tagged), ports[0].1.id);
        let out = ports[1].0.inner.lock().unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], base);
    }

    #[test]
    fn two_switches_trunked_together_keep_vlans_apart() {
        // The topology this is all for: two switches joined by one trunk,
        // each with an access port in VLAN 10 and one in VLAN 20. Traffic
        // must cross the trunk and still stay inside its VLAN.
        let (left, right) = (Arc::new(L2Hub::new()), Arc::new(L2Hub::new()));
        let (cable_l, cable_r) = Cable::pair();
        let hl_trunk = left.connect_arc(cable_l);
        let hr_trunk = right.connect_arc(cable_r);
        left.set_port_mode(&hl_trunk, trunk(&[10, 20], None));
        right.set_port_mode(&hr_trunk, trunk(&[10, 20], None));
        // An uplink has an unknowable number of stations behind it.
        left.set_port_mac_limit(&hl_trunk, None);
        right.set_port_mac_limit(&hr_trunk, None);

        let l10 = Sink {
            mac: "02:00:00:00:10:01".parse().unwrap(),
            ..Default::default()
        };
        let r10 = Sink {
            mac: "02:00:00:00:10:02".parse().unwrap(),
            ..Default::default()
        };
        let r20 = Sink {
            mac: "02:00:00:00:20:02".parse().unwrap(),
            ..Default::default()
        };
        let h_l10 = left.connect(l10.clone());
        let h_r10 = right.connect(r10.clone());
        let h_r20 = right.connect(r20.clone());
        left.set_port_mode(&h_l10, access(10));
        right.set_port_mode(&h_r10, access(10));
        right.set_port_mode(&h_r20, access(20));

        let f = build_frame(MacAddr::broadcast(), l10.mac, EtherType::IPV4, &[0; 40]);
        left.forward_from(Frame::from_slice(&f), h_l10.id);

        // Crossed the trunk, arrived untagged at the far access port...
        assert_eq!(r10.inner.lock().unwrap().len(), 1, "VLAN 10 must cross");
        let arrived = r10.inner.lock().unwrap()[0].clone();
        assert!(!Frame::from_slice(&arrived).has_vlan());
        // ...and did not leak into VLAN 20.
        assert_eq!(
            r20.inner.lock().unwrap().len(),
            0,
            "VLAN 20 must not see it"
        );

        // The far switch learned the station through its trunk, so the reply
        // is forwarded rather than flooded.
        r10.inner.lock().unwrap().clear();
        let reply = build_frame(l10.mac, r10.mac, EtherType::IPV4, &[0; 40]);
        let before = right.stats().forwarded;
        right.forward_from(Frame::from_slice(&reply), h_r10.id);
        assert_eq!(
            right.stats().forwarded,
            before + 1,
            "the trunk should be a learned destination, not a flood"
        );
        assert_eq!(l10.inner.lock().unwrap().len(), 1, "the reply came back");
    }

    #[test]
    fn the_same_address_on_two_vlans_is_two_stations() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 4);
        hub.set_port_mode(&ports[0].1, access(10));
        hub.set_port_mode(&ports[1].1, access(20));
        hub.set_port_mode(&ports[2].1, access(10));
        hub.set_port_mode(&ports[3].1, access(20));

        // One address, announced on both VLANs from different ports.
        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let announce = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&announce), ports[0].1.id);
        hub.forward_from(Frame::from_slice(&announce), ports[1].1.id);
        assert_eq!(hub.mac_table_len(), 2, "one per VLAN, not a port flap");

        // Traffic on VLAN 10 goes to the VLAN 10 port, and vice versa.
        for (sender, expect, other) in [(2usize, 0usize, 1usize), (3, 1, 0)] {
            for (s, _) in ports.iter() {
                s.inner.lock().unwrap().clear();
            }
            let f = build_frame(station, ports[sender].0.mac, EtherType::IPV4, &[0; 40]);
            hub.forward_from(Frame::from_slice(&f), ports[sender].1.id);
            assert_eq!(ports[expect].0.inner.lock().unwrap().len(), 1);
            assert_eq!(ports[other].0.inner.lock().unwrap().len(), 0);
        }
    }

    #[test]
    fn transparent_ports_pass_tags_through_untouched() {
        // The default, and what every pre-VLAN caller relies on.
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        assert_eq!(hub.port_mode(&ports[0].1), Some(PortMode::transparent()));

        let base = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        let tagged = crate::build::push_vlan(Frame::from_slice(&base), 77, 5);
        hub.forward_from(Frame::from_slice(&tagged), ports[0].1.id);

        let out = ports[1].0.inner.lock().unwrap()[0].clone();
        assert_eq!(out, tagged, "byte-identical, tag and priority included");

        // And an untagged frame stays untagged.
        hub.forward_from(Frame::from_slice(&base), ports[0].1.id);
        let out = ports[1].0.inner.lock().unwrap()[1].clone();
        assert_eq!(out, base);
    }

    #[test]
    fn a_reconfigured_port_still_forwards() {
        // Regression: configuration used to be applied by publishing a
        // replacement `Arc<Port>`, which dangled the `Weak<Port>` held by the
        // device's handler. The port then went silently dead — it accepted
        // frames and forwarded nothing, with no error anywhere.
        let hub = Arc::new(L2Hub::new());
        let a = Spy {
            mac: "02:00:00:00:00:01".parse().unwrap(),
            ..Default::default()
        };
        let b = Spy {
            mac: "02:00:00:00:00:02".parse().unwrap(),
            ..Default::default()
        };
        let ha = hub.connect(a.clone());
        let hb = hub.connect(b.clone());
        hub.set_port_mode(&ha, access(10));
        hub.set_port_mode(&hb, access(10));
        hub.set_port_mac_limit(&ha, None);

        // Inject through the device's own handler — the path the dangling weak
        // reference broke — rather than the test-only entry point.
        let f = build_frame(MacAddr::broadcast(), a.mac, EtherType::IPV4, &[0; 40]);
        a.inject(Frame::from_slice(&f));
        assert_eq!(
            b.count(),
            1,
            "a port that has been reconfigured must still forward"
        );
    }

    #[test]
    fn changing_a_port_mode_forgets_what_it_learned() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        let f = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        assert_eq!(hub.mac_table_len(), 1);

        // The VLAN those addresses were learned under no longer applies.
        hub.set_port_mode(&ports[0].1, access(10));
        assert_eq!(hub.mac_table_len(), 0);
        assert_eq!(hub.port_mode(&ports[0].1), Some(access(10)));
    }

    /// Let every learned address run out, as if MAC_AGING had passed.
    fn age_out(hub: &L2Hub) {
        let mut t = hub.mac_table.write().unwrap();
        let now = Instant::now();
        for e in t.entries.values_mut() {
            e.expires = now;
        }
        t.prune_after = None;
    }

    #[test]
    fn expired_addresses_free_the_per_port_budget() {
        let hub = Arc::new(L2Hub::new());
        let (a, ha) = sinks(&hub, 1).pop().unwrap();
        spray(&hub, ha.id, DEFAULT_PORT_MAC_LIMIT as u16);
        age_out(&hub);

        // A new station behind the port, long after the old ones went quiet.
        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let f = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&f), ha.id);
        let t = hub.mac_table.read().unwrap();
        assert!(
            t.entries.contains_key(&(0, station.octets())),
            "not learned"
        );
        assert_eq!(t.port_count(ha.id), 1, "expired entries still counted");
        drop(a);
    }

    #[test]
    fn expired_addresses_free_the_table() {
        let hub = Arc::new(L2Hub::new());
        let (_a, ha) = sinks(&hub, 1).pop().unwrap();
        hub.set_port_mac_limit(&ha, None);
        spray(&hub, ha.id, MAC_TABLE_MAX_SIZE as u16);
        assert_eq!(hub.mac_table_len(), MAC_TABLE_MAX_SIZE);
        age_out(&hub);

        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let f = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&f), ha.id);
        assert_eq!(hub.mac_table_len(), 1);
    }

    #[test]
    fn a_frame_for_a_station_on_its_own_port_is_filtered_not_flooded() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let announce = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&announce), ports[0].1.id);
        ports[1].0.inner.lock().unwrap().clear();

        // A neighbour on the same segment talking to the station: the
        // station already has it, the rest of the switch must not.
        let f = build_frame(station, ports[0].0.mac, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 0);
        assert_eq!(ports[0].0.inner.lock().unwrap().len(), 0);
    }

    #[test]
    fn priority_tagged_frames_belong_to_the_port_vlan() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 3);
        hub.set_port_mode(&ports[0].1, access(10));
        hub.set_port_mode(&ports[1].1, access(10));
        hub.set_port_mode(&ports[2].1, trunk(&[10, 20], Some(20)));

        // VID 0 carries a priority only (802.1Q): the frame is untagged as
        // far as VLANs go.
        let base = build_frame(
            MacAddr::broadcast(),
            ports[0].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        let prio = crate::build::push_vlan(Frame::from_slice(&base), 0, 5);
        hub.forward_from(Frame::from_slice(&prio), ports[0].1.id);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 1, "access drop");
        let at_trunk = ports[2].0.inner.lock().unwrap().pop().expect("trunk drop");
        let f = Frame::from_slice(&at_trunk);
        assert!(f.has_vlan());
        assert_eq!((f.vlan_id(), f.vlan_pcp()), (10, 5));

        // On a trunk it joins the native VLAN, not VLAN 0.
        ports[1].0.inner.lock().unwrap().clear();
        let base = build_frame(
            MacAddr::broadcast(),
            ports[2].0.mac,
            EtherType::IPV4,
            &[0; 40],
        );
        let prio = crate::build::push_vlan(Frame::from_slice(&base), 0, 0);
        hub.forward_from(Frame::from_slice(&prio), ports[2].1.id);
        assert!(
            hub.mac_table
                .read()
                .unwrap()
                .entries
                .contains_key(&(20, ports[2].0.mac.octets()))
        );
    }

    #[test]
    fn group_source_addresses_are_not_learned() {
        let hub = Arc::new(L2Hub::new());
        let a = Sink::default();
        let b = Sink::default();
        let ha = hub.connect(a.clone());
        let _hb = hub.connect(b.clone());
        // No station sends from a group address (802.1Q §8.8); learning one
        // would steer that group's traffic to a single port.
        let group = MacAddr([0x01, 0x00, 0x5e, 0, 0, 1]);
        let f = build_frame(MacAddr::broadcast(), group, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&f), ha.id);
        let f = build_frame(
            MacAddr::broadcast(),
            MacAddr::broadcast(),
            EtherType::IPV4,
            &[0; 40],
        );
        hub.forward_from(Frame::from_slice(&f), ha.id);
        assert_eq!(hub.mac_table_len(), 0);
    }

    #[test]
    fn an_address_moving_onto_a_full_port_respects_its_limit() {
        let hub = Arc::new(L2Hub::new());
        let a = Sink::default();
        let b = Sink::default();
        let ha = hub.connect(a.clone());
        let hb = hub.connect(b.clone());
        hub.set_port_mac_limit(&hb, Some(2));

        let from = |src: u8, port: u64| {
            let mac = MacAddr([2, 0, 0, 0, 0, src]);
            let f = build_frame(MacAddr::broadcast(), mac, EtherType::IPV4, &[0; 40]);
            hub.forward_from(Frame::from_slice(&f), port);
        };
        from(1, hb.id);
        from(2, hb.id);
        from(3, ha.id);
        // Station 3 turns up behind B, which is at its limit.
        from(3, hb.id);
        let t = hub.mac_table.read().unwrap();
        assert_eq!(t.port_count(hb.id), 2, "moved past the per-port limit");
        assert!(
            t.entries
                .get(&(0, [2, 0, 0, 0, 0, 3]))
                .is_none_or(|e| e.port_id != ha.id),
            "left pointing at the port it moved away from"
        );
    }

    // --- Port security -----------------------------------------------------

    #[test]
    fn a_secure_port_drops_frames_from_sources_it_cannot_learn() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        hub.set_port_mac_limit(&ports[0].1, Some(2));
        hub.set_port_secure(&ports[0].1, true);
        let from = |src: u8| {
            let mac = MacAddr([2, 0, 0, 0, 0xaa, src]);
            let f = build_frame(MacAddr::broadcast(), mac, EtherType::IPV4, &[0; 40]);
            hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        };
        from(1);
        from(2);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 2);
        // A third station behind a port allowed two: not learned, and on a
        // secure port not forwarded either.
        from(3);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 2, "forwarded");
        assert_eq!(hub.mac_table_len(), 2);
        // The two it knows still get through.
        from(1);
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 3);
    }

    #[test]
    fn an_address_on_a_secure_port_cannot_be_taken_over() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 3);
        let (victim, thief, peer) = (&ports[0], &ports[1], &ports[2]);
        hub.set_port_secure(&victim.1, true);
        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let announce = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&announce), victim.1.id);

        // Another port claims the address: the frame goes nowhere, and the
        // address stays where it was learned.
        peer.0.inner.lock().unwrap().clear();
        thief.0.inner.lock().unwrap().clear();
        hub.forward_from(Frame::from_slice(&announce), thief.1.id);
        assert!(peer.0.inner.lock().unwrap().is_empty(), "spoof forwarded");
        let to_station = build_frame(station, peer.0.mac, EtherType::IPV4, &[0; 40]);
        victim.0.inner.lock().unwrap().clear();
        hub.forward_from(Frame::from_slice(&to_station), peer.1.id);
        assert!(thief.0.inner.lock().unwrap().is_empty(), "traffic stolen");
        assert_eq!(victim.0.inner.lock().unwrap().len(), 1);

        // Once the address ages out it may move, as a station that really
        // changed ports does.
        age_out(&hub);
        hub.forward_from(Frame::from_slice(&announce), thief.1.id);
        hub.forward_from(Frame::from_slice(&to_station), peer.1.id);
        assert_eq!(
            thief.0.inner.lock().unwrap().len(),
            1,
            "no move after aging"
        );
    }

    #[test]
    fn a_secure_port_that_leaves_frees_its_addresses() {
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 1);
        let hv = hub.connect(Sink::default());
        hub.set_port_secure(&hv, true);
        let station: MacAddr = "02:00:00:00:aa:aa".parse().unwrap();
        let announce = build_frame(MacAddr::broadcast(), station, EtherType::IPV4, &[0; 40]);
        hub.forward_from(Frame::from_slice(&announce), hv.id);
        hv.close();
        hub.forward_from(Frame::from_slice(&announce), ports[0].1.id);
        let t = hub.mac_table.read().unwrap();
        assert_eq!(
            t.entries.get(&(0, station.octets())).map(|e| e.port_id),
            Some(ports[0].1.id)
        );
    }

    #[test]
    fn without_port_security_a_station_may_still_move() {
        // The default is unchanged: an address follows the last port it was
        // seen on (see a_station_that_moves_ports_is_relearned), and a port
        // at its limit still forwards.
        let hub = Arc::new(L2Hub::new());
        let ports = sinks(&hub, 2);
        hub.set_port_mac_limit(&ports[0].1, Some(1));
        for src in [1u8, 2] {
            let mac = MacAddr([2, 0, 0, 0, 0xaa, src]);
            let f = build_frame(MacAddr::broadcast(), mac, EtherType::IPV4, &[0; 40]);
            hub.forward_from(Frame::from_slice(&f), ports[0].1.id);
        }
        assert_eq!(ports[1].0.inner.lock().unwrap().len(), 2);
    }
}
