//! Turning a checked [`Spec`] into running devices.
//!
//! Devices are built in dependency order, then every link is wired, then
//! the services start. Everything built is owned by the [`Topology`]:
//! dropping it (or calling [`Topology::close`]) detaches the links and
//! closes the devices.

use super::model::{Plan, Spec};
use super::schema::{Endpoint, Key32};
use super::secret::{Secret, SecretString};
use super::toml::error_at;
use crate::{Cleanup, L2Acceptor, L2Connector, L2Device, L3Connector, L3Device, Result};
use std::any::Any;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Something built that others can link to.
#[derive(Clone)]
pub(crate) enum Node {
    L2(Arc<dyn L2Device>),
    L3(Arc<dyn L3Device>),
    L2Hub(Arc<dyn L2Connector + Send + Sync>),
    L3Hub(Arc<dyn L3Connector + Send + Sync>),
}

impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Node::L2(_) => "Node::L2",
            Node::L3(_) => "Node::L3",
            Node::L2Hub(_) => "Node::L2Hub",
            Node::L3Hub(_) => "Node::L3Hub",
        })
    }
}

/// How to wrap an L3 device in an implicit `l2adapter` when a link puts it
/// on an L2 network. Types with an L3 uplink take these from their own keys.
#[derive(Debug, Clone, Default)]
pub(crate) struct AdapterHint {
    pub mac: Option<crate::MacAddr>,
    pub gateway_v4: Option<Ipv4Addr>,
    pub gateway_v6: Option<Ipv6Addr>,
    /// Run a DHCP client on the adapter for the device's address.
    pub dhcp: bool,
}

/// What a builder hands back.
pub(crate) struct Built {
    /// The main object, for [`Topology::get`].
    pub object: Arc<dyn Any + Send + Sync>,
    /// The device itself under `""`, and its named ports.
    pub ports: Vec<(&'static str, Node)>,
    /// For `Uplink::Accept`: what accepts the connections.
    pub acceptor: Option<Arc<dyn L2Acceptor + Send + Sync>>,
    pub hint: AdapterHint,
    /// Anything else that must live as long as the topology.
    pub keep: Vec<Box<dyn Any + Send>>,
    /// Run when the topology closes, after the links are detached.
    pub on_close: Vec<Box<dyn FnOnce() + Send>>,
}

impl Built {
    /// A device that is its own object and its own `""` port.
    pub fn new(object: Arc<dyn Any + Send + Sync>, node: Node) -> Built {
        Built {
            object,
            ports: vec![("", node)],
            acceptor: None,
            hint: AdapterHint::default(),
            keep: Vec::new(),
            on_close: Vec::new(),
        }
    }

    /// Something with no ports (a service, a consumer like `wg`).
    pub fn bare(object: Arc<dyn Any + Send + Sync>) -> Built {
        Built {
            object,
            ports: Vec::new(),
            acceptor: None,
            hint: AdapterHint::default(),
            keep: Vec::new(),
            on_close: Vec::new(),
        }
    }

    pub fn port(mut self, name: &'static str, node: Node) -> Built {
        self.ports.push((name, node));
        self
    }

    fn node(&self, port: &str) -> Option<&Node> {
        self.ports.iter().find(|(p, _)| *p == port).map(|(_, n)| n)
    }
}

/// What a builder can see: the devices built so far, and a log.
pub(crate) struct Ctx<'a> {
    spec: &'a Spec,
    built: &'a [Option<Built>],
    /// The device or service being built.
    pub name: &'a str,
    log: &'a mut dyn FnMut(&str),
}

#[allow(dead_code)] // which helpers are used depends on the enabled types
impl Ctx<'_> {
    /// The node a reference resolves to. Dependencies are built first, so
    /// it is there.
    pub fn node(&self, ep: &Endpoint) -> Result<Node> {
        let (i, _) = self
            .spec
            .device(&ep.device)
            .ok_or_else(|| error_at(ep.pos, format!("no device named `{}`", ep.device)))?;
        self.built[i]
            .as_ref()
            .and_then(|b| b.node(ep.port.as_deref().unwrap_or("")))
            .cloned()
            .ok_or_else(|| error_at(ep.pos, format!("`{ep}` is not built yet")))
    }

    /// The object of a referenced device, as its concrete type.
    pub fn object<T: Any + Send + Sync>(&self, ep: &Endpoint) -> Result<Arc<T>> {
        let (i, _) = self
            .spec
            .device(&ep.device)
            .ok_or_else(|| error_at(ep.pos, format!("no device named `{}`", ep.device)))?;
        self.built[i]
            .as_ref()
            .and_then(|b| b.object.clone().downcast::<T>().ok())
            .ok_or_else(|| error_at(ep.pos, format!("`{ep}` is not the expected type")))
    }

    /// The implicit-adapter settings of a referenced device, for a wrapper
    /// to pass on: wrapping a device does not change how it joins L2.
    pub fn hint(&self, ep: &Endpoint) -> AdapterHint {
        self.spec
            .device(&ep.device)
            .and_then(|(i, _)| self.built[i].as_ref())
            .map(|b| b.hint.clone())
            .unwrap_or_default()
    }

    /// A secret's value: inline, or read now from its file (relative to
    /// the spec's directory) or environment variable.
    pub fn secret(&self, s: &Secret) -> Result<SecretString> {
        s.read(self.spec.dir())
    }

    /// A secret 32-byte base64 key (a `Kind::SecretKey`), read as
    /// [`secret`](Self::secret) does.
    pub fn secret_key(&self, s: &Secret) -> Result<Key32> {
        s.read_key(self.spec.dir())
    }

    pub fn log(&mut self, msg: &str) {
        (self.log)(&format!("{}: {msg}", self.name));
    }
}

/// A running topology. Dropping it detaches every link, closes every
/// device and joins the accept loops (a QEMU listener's), freeing their
/// ports.
pub struct Topology {
    /// Device names, in declaration order, and what each built.
    names: Vec<String>,
    devices: Vec<Option<Built>>,
    /// Build order, indices into `devices`.
    order: Vec<usize>,
    service_names: Vec<String>,
    services: Vec<Built>,
    cleanups: Vec<Cleanup>,
    /// Implicit adapters, held for as long as their links.
    keep: Vec<Box<dyn Any + Send>>,
    closed: bool,
}

impl core::fmt::Debug for Topology {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Topology")
            .field("devices", &self.names)
            .field("services", &self.service_names)
            .field("closed", &self.closed)
            .finish()
    }
}

impl Topology {
    /// The object built for the device or service `name`, as its concrete
    /// type: `topology.get::<pktkit::vclient::Client>("client")`. What each
    /// type builds is listed in `docs/spec.md`.
    pub fn get<T: Any + Send + Sync>(&self, name: &str) -> Option<Arc<T>> {
        let b = match self.names.iter().position(|n| n == name) {
            Some(i) => self.devices[i].as_ref()?,
            None => {
                let i = self.service_names.iter().position(|n| n == name)?;
                &self.services[i]
            }
        };
        b.object.clone().downcast::<T>().ok()
    }

    /// The names of the devices, then of the services.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names
            .iter()
            .chain(&self.service_names)
            .map(String::as_str)
    }

    /// Detach every link and close every device. Idempotent; also run by
    /// drop.
    pub fn close(&mut self) {
        if std::mem::replace(&mut self.closed, true) {
            return;
        }
        for c in self.cleanups.drain(..).rev() {
            let _ = c();
        }
        self.keep.clear();
        // Services first, then devices in reverse build order: a wrapper
        // before what it wraps.
        for b in self.services.iter_mut().rev() {
            close_built(b);
        }
        for &i in self.order.iter().rev() {
            if let Some(b) = self.devices[i].as_mut() {
                close_built(b);
            }
        }
    }
}

fn close_built(b: &mut Built) {
    for f in b.on_close.drain(..) {
        f();
    }
    for (_, node) in &b.ports {
        match node {
            Node::L2(d) => {
                let _ = d.close();
            }
            Node::L3(d) => {
                let _ = d.close();
            }
            Node::L2Hub(_) | Node::L3Hub(_) => {}
        }
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        self.close();
    }
}

impl Spec {
    /// Build and start everything the spec describes.
    pub fn build(&self) -> Result<Topology> {
        self.build_with_log(&mut |_| {})
    }

    /// [`build`](Self::build), reporting each step to `log`.
    ///
    /// Lines starting `warning: ` deserve showing even when the steps are
    /// not: secrets that other users can read (see
    /// [`permission_warnings`](Spec::permission_warnings)). On error,
    /// whatever was already built is closed again.
    pub fn build_with_log(&self, log: &mut dyn FnMut(&str)) -> Result<Topology> {
        for w in self.permission_warnings() {
            log(&format!("warning: {w}"));
        }
        let mut topo = Topology {
            names: self.devices.iter().map(|d| d.name.clone()).collect(),
            devices: (0..self.devices.len()).map(|_| None).collect(),
            order: self.order.clone(),
            service_names: Vec::new(),
            services: Vec::new(),
            cleanups: Vec::new(),
            keep: Vec::new(),
            closed: false,
        };
        for &i in &self.order {
            let d = &self.devices[i];
            let mut ctx = Ctx {
                spec: self,
                built: &topo.devices,
                name: &d.name,
                log,
            };
            let b = (d.ty.build)(&mut ctx, &d.fields)
                .map_err(|e| prefix(e, &format!("{}: building `{}`", d.pos, d.name)))?;
            log(&format!("{}: built {}", d.name, d.ty.name));
            topo.devices[i] = Some(b);
        }

        for l in &self.links {
            let from = &self.devices[l.from];
            let to = &self.devices[l.to];
            let src = topo.devices[l.from].as_ref().expect("built");
            let dst = topo.devices[l.to].as_ref().expect("built");
            let dst_node = dst.node(&l.to_port).expect("target port built").clone();
            let wired = match l.plan {
                Plan::Accept => {
                    let acceptor = src.acceptor.clone().expect("listener has an acceptor");
                    let Node::L2Hub(hub) = dst_node else {
                        unreachable!("planned as an L2 hub")
                    };
                    let name = from.name.clone();
                    let closing = Arc::new(AtomicBool::new(false));
                    let quiet = closing.clone();
                    std::thread::Builder::new()
                        .name(format!("pktkit-{name}"))
                        .spawn(move || {
                            // Ends when the device's own `on_close` closes
                            // the listener, or if it fails for good.
                            match crate::serve(&*acceptor, &*hub) {
                                Err(e) if !quiet.load(Ordering::Acquire) => {
                                    eprintln!("pktkit: {name}: accept loop ended: {e}");
                                }
                                _ => {}
                            }
                        })
                        .map(|t| {
                            // Around the device's own close hooks: flagged
                            // before, so the loop ending is not reported as a
                            // failure, and joined after, once it has ended.
                            let b = topo.devices[l.from].as_mut().expect("built");
                            b.on_close.insert(
                                0,
                                Box::new(move || closing.store(true, Ordering::Release)),
                            );
                            b.on_close.push(Box::new(move || {
                                let _ = t.join();
                            }));
                        })
                }
                _ => {
                    let src_node = src.node(l.from_port).expect("uplink port built").clone();
                    let (src_hint, dst_hint) = (src.hint.clone(), dst.hint.clone());
                    wire(
                        l.plan,
                        src_node,
                        &src_hint,
                        dst_node,
                        &dst_hint,
                        &mut topo.cleanups,
                        &mut topo.keep,
                    )
                }
            };
            wired.map_err(|e| {
                prefix(
                    e,
                    &format!("{}: connecting `{}` to `{}`", l.pos, from.name, to.name),
                )
            })?;
            let how = if matches!(l.plan, Plan::AdaptSource { .. } | Plan::AdaptTarget) {
                " through an implicit l2adapter"
            } else {
                ""
            };
            log(&format!("{}: connected to {}{how}", from.name, to.name));
        }

        for s in &self.services {
            let mut ctx = Ctx {
                spec: self,
                built: &topo.devices,
                name: &s.name,
                log,
            };
            let b = (s.ty.build)(&mut ctx, &s.fields)
                .map_err(|e| prefix(e, &format!("{}: starting `{}`", s.pos, s.name)))?;
            log(&format!("{}: started {}", s.name, s.ty.name));
            topo.service_names.push(s.name.clone());
            topo.services.push(b);
        }
        Ok(topo)
    }
}

fn prefix(e: std::io::Error, what: &str) -> std::io::Error {
    std::io::Error::new(e.kind(), format!("{what}: {e}"))
}

#[cfg(feature = "l2adapter")]
pub(crate) fn adapter_config(hint: &AdapterHint) -> crate::L2AdapterConfig {
    crate::L2AdapterConfig {
        mac: hint.mac,
        gateway_v4: hint.gateway_v4,
        gateway_v6: hint.gateway_v6,
    }
}

#[cfg(feature = "l2adapter")]
fn adapt(dev: Arc<dyn L3Device>, hint: &AdapterHint) -> Arc<dyn L2Device> {
    let adapter = crate::L2Adapter::new_arc(dev, adapter_config(hint));
    #[cfg(feature = "dhcp")]
    if hint.dhcp {
        adapter.start_dhcp();
    }
    adapter
}

#[cfg(not(feature = "l2adapter"))]
fn adapt(_: Arc<dyn L3Device>, _: &AdapterHint) -> Arc<dyn L2Device> {
    unreachable!("validation refuses implicit adapters without the l2adapter feature")
}

fn wire(
    plan: Plan,
    src: Node,
    src_hint: &AdapterHint,
    dst: Node,
    dst_hint: &AdapterHint,
    cleanups: &mut Vec<Cleanup>,
    keep: &mut Vec<Box<dyn Any + Send>>,
) -> Result<()> {
    // Turn the adapting plans into plain L2 ones. `connect_l2` holds its
    // second device only weakly, so the topology keeps each adapter.
    let (src, dst) = match (plan, src, dst) {
        (Plan::AdaptSource { .. }, Node::L3(s), d) => {
            let a = adapt(s, src_hint);
            keep.push(Box::new(a.clone()));
            (Node::L2(a), d)
        }
        (Plan::AdaptTarget, s, Node::L3(d)) => {
            let a = adapt(d, dst_hint);
            keep.push(Box::new(a.clone()));
            (s, Node::L2(a))
        }
        (_, s, d) => (s, d),
    };
    match (src, dst) {
        (Node::L2(s), Node::L2(d)) => crate::connect_l2(s, d),
        (Node::L2(s), Node::L2Hub(h)) => cleanups.push(h.connect_l2(s)?),
        (Node::L3(s), Node::L3(d)) => crate::connect_l3(s, d),
        (Node::L3(s), Node::L3Hub(h)) => cleanups.push(h.connect_l3(s)?),
        (s, d) => unreachable!("validation planned {plan:?} for {s:?} -> {d:?}"),
    }
    Ok(())
}
