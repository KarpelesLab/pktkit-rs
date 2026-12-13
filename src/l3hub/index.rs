//! Index the ports that signal address and route changes. The remaining
//! ports take part in every lookup, in their original attachment order.

use super::{Port, Route};
use crate::IpPrefix;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default, Clone)]
pub(super) struct PortTable {
    pub list: Vec<Arc<Port>>,
    pub index: Option<Arc<Index>>,
}

impl PortTable {
    pub fn get(&self, id: u64) -> Option<usize> {
        match &self.index {
            Some(index) => index.by_id.get(&id).copied(),
            None => self.list.iter().position(|p| p.id == id),
        }
    }

    pub fn select(&self, from: usize, dst: IpAddr) -> Route<'_> {
        match &self.index {
            Some(index) => {
                let exact = index.local.get(&dst).copied();
                let best = if exact.is_some() {
                    None
                } else {
                    index.longest(from, dst)
                };
                self.scan(index.dynamic.iter().copied(), from, dst, exact, best)
            }
            None => self.scan(0..self.list.len(), from, dst, None, None),
        }
    }

    fn scan(
        &self,
        dynamic: impl Iterator<Item = usize>,
        from: usize,
        dst: IpAddr,
        exact: Option<usize>,
        mut best: Option<Match>,
    ) -> Route<'_> {
        for i in dynamic {
            if exact.is_some_and(|first| i >= first) {
                break;
            }
            let p = &self.list[i];
            let mut longest = None;
            let mut base = false;
            p.dev.for_each_route(&mut |prefix| {
                if prefix.contains(dst) {
                    longest = longest.max(Some(prefix.bits()));
                    base |= prefix.addr() == dst;
                }
            });
            let Some(bits) = longest else {
                continue;
            };
            if base {
                // Only an actual local address takes precedence over a
                // longer prefix, even at the base of a routed network.
                let mut local = false;
                p.dev
                    .for_each_addr(&mut |prefix| local |= prefix.addr() == dst);
                if local {
                    return Route::Port(p);
                }
            }
            match &mut best {
                Some(m) if m.bits > bits => {}
                Some(m) if m.bits == bits => {
                    m.first = m.first.min(i);
                    m.sender_side |= i == from;
                }
                _ => {
                    best = Some(Match {
                        bits,
                        first: i,
                        sender_side: i == from,
                    })
                }
            }
        }
        if let Some(i) = exact {
            return Route::Port(&self.list[i]);
        }
        match best {
            Some(m) if m.sender_side => Route::SenderNetwork,
            Some(m) => Route::Port(&self.list[m.first]),
            None => Route::Default,
        }
    }
}

struct Match {
    bits: u8,
    first: usize,
    sender_side: bool,
}

struct Network {
    first: usize,
    // Also remember the other ports on this network. A tie involving
    // the sender determines both gateway fallback and strict RPF.
    others: Vec<usize>,
}

#[derive(Default)]
pub(super) struct Index {
    stale: Arc<AtomicBool>,
    by_id: HashMap<u64, usize>,
    dynamic: Vec<usize>,
    local: HashMap<IpAddr, usize>,
    networks: HashMap<IpPrefix, Network>,
    v4_lengths: Vec<u8>,
    v6_lengths: Vec<u8>,
}

impl Index {
    pub fn stale(&self) -> bool {
        self.stale.load(Ordering::Acquire)
    }

    pub fn build(ports: &[Arc<Port>]) -> Self {
        let mut index = Self::default();
        index.by_id.reserve(ports.len());
        for (i, p) in ports.iter().enumerate() {
            index.by_id.insert(p.id, i);
            let Some(changes) = p.dev.route_changes() else {
                index.dynamic.push(i);
                continue;
            };
            // Subscribe before reading. A change between the two visits
            // makes this whole index unusable, even during construction.
            changes.watch(&index.stale);
            p.dev.for_each_addr(&mut |prefix| {
                index.local.entry(prefix.addr()).or_insert(i);
            });
            p.dev.for_each_route(&mut |prefix| {
                let lengths = if prefix.is_v4() {
                    &mut index.v4_lengths
                } else {
                    &mut index.v6_lengths
                };
                if !lengths.contains(&prefix.bits()) {
                    lengths.push(prefix.bits());
                }
                let net = index
                    .networks
                    .entry(prefix.masked())
                    .or_insert_with(|| Network {
                        first: i,
                        others: Vec::new(),
                    });
                if i != net.first && net.others.last() != Some(&i) {
                    net.others.push(i);
                }
            });
        }
        index.v4_lengths.sort_unstable_by(|a, b| b.cmp(a));
        index.v6_lengths.sort_unstable_by(|a, b| b.cmp(a));
        index
    }

    fn longest(&self, from: usize, dst: IpAddr) -> Option<Match> {
        // One lookup per advertised prefix length, regardless of how
        // many hosts or networks have been advertised at that length.
        let lengths = if dst.is_ipv4() {
            &self.v4_lengths
        } else {
            &self.v6_lengths
        };
        for &bits in lengths {
            let key = IpPrefix::new(dst, bits).masked();
            if let Some(net) = self.networks.get(&key) {
                return Some(Match {
                    bits,
                    first: net.first,
                    sender_side: net.first == from || net.others.binary_search(&from).is_ok(),
                });
            }
        }
        None
    }
}
