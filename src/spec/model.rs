//! The checked topology: devices, the links between them and the services
//! on top, with every reference resolved and every layer matched.

use super::schema::{
    Class, Endpoint, Fields, Want, check_table, collect_secrets, did_you_mean, is_name,
};
use super::secret::Secret;
use super::toml::{self, Pos, Table, Value, error_at};
use super::types::{self, Export, KNOWN, Section, Shape, TypeInfo, Uplink};
use crate::Result;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// A parsed and validated spec file. Build it with
/// `build` (not on wasm), or print it to see the resolved
/// graph.
pub struct Spec {
    pub(crate) devices: Vec<Decl>,
    pub(crate) services: Vec<Decl>,
    pub(crate) links: Vec<Link>,
    /// Indices into `devices`, dependencies first.
    pub(crate) order: Vec<usize>,
    /// The file it was read from, if any: checked for inline secrets that
    /// others can read.
    pub(crate) path: Option<PathBuf>,
    /// What relative `{ file = ... }` secrets resolve against: the spec
    /// file's directory, or the working directory.
    pub(crate) dir: Option<PathBuf>,
}

impl fmt::Debug for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Decls hold keys a type may treat as secret (WireGuard keys); the
        // Fields' own Debug redacts them, but names say all a reader needs.
        f.debug_struct("Spec")
            .field(
                "devices",
                &self.devices.iter().map(|d| &d.name).collect::<Vec<_>>(),
            )
            .field(
                "services",
                &self.services.iter().map(|d| &d.name).collect::<Vec<_>>(),
            )
            .field("links", &self.links.len())
            .finish()
    }
}

/// One `[[device]]` or `[[service]]`.
#[derive(Debug)]
pub(crate) struct Decl {
    pub name: String,
    pub name_pos: Pos,
    pub pos: Pos,
    pub ty: &'static TypeInfo,
    pub fields: Fields,
    pub shape: Shape,
    /// What the bare name reaches, `Inherit` resolved.
    pub class: Option<Class>,
}

impl Decl {
    /// The class of `port` (`""` for the device itself).
    pub fn port_class(&self, port: &str) -> Option<Class> {
        if port.is_empty() {
            self.class
        } else {
            self.shape
                .ports
                .iter()
                .find(|(p, _)| *p == port)
                .map(|(_, c)| *c)
        }
    }

    /// The key holding the device's `Want::Link`, if it has one set.
    pub fn link_field(&self) -> Option<(&'static str, &Endpoint)> {
        self.ty.fields.iter().find_map(|f| match f.kind {
            super::schema::Kind::Ref(Want::Link) => {
                self.fields.endpoint(f.name).map(|e| (f.name, e))
            }
            _ => None,
        })
    }
}

/// How a link is wired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plan {
    /// `connect_l2` between two single L2 devices.
    L2Pair,
    /// An L2 device joins an L2 hub.
    L2Join,
    /// `connect_l3` between two single L3 devices.
    L3Pair,
    /// An L3 device joins an L3 hub (in its own namespace, where it has them).
    L3Join,
    /// The source is L3 and the target L2: the source is wrapped in an
    /// implicit `l2adapter` first. `join` says whether the target is a hub.
    AdaptSource { join: bool },
    /// The source is L2 and the target a single L3 device: the target is
    /// wrapped in an implicit `l2adapter`.
    AdaptTarget,
    /// A listener joins every connection it accepts to the target L2 hub.
    Accept,
}

/// A `connect` from one device to another.
#[derive(Debug)]
pub(crate) struct Link {
    pub from: usize,
    /// The source port the link wires (`""` for the device itself).
    pub from_port: &'static str,
    pub to: usize,
    pub to_port: String,
    pub plan: Plan,
    pub pos: Pos,
}

impl Spec {
    /// Parse and validate a spec. Errors are `InvalidData`, with the line
    /// and column of the offending key or value.
    pub fn parse(src: &str) -> Result<Spec> {
        let root = toml::parse(src)?;
        let mut devices = Vec::new();
        let mut services = Vec::new();
        for e in &root.entries {
            let section = match e.key.as_str() {
                "device" => Section::Device,
                "service" => Section::Service,
                other => {
                    let mut msg = format!("unknown top-level key `{other}`");
                    match did_you_mean(other, ["device", "service"]) {
                        Some(s) => msg.push_str(&format!("; did you mean `[[{s}]]`?")),
                        None => msg.push_str(" (expected `[[device]]` or `[[service]]` tables)"),
                    }
                    return Err(error_at(e.key_pos, msg));
                }
            };
            let Value::Array(a) = &e.item.value else {
                return Err(error_at(
                    e.key_pos,
                    format!(
                        "`{}` must be an array of tables: write `[[{}]]`",
                        e.key, e.key
                    ),
                ));
            };
            for item in &a.items {
                let Value::Table(t) = &item.value else {
                    return Err(error_at(
                        item.pos,
                        format!("each `{}` must be a table", e.key),
                    ));
                };
                let decl = parse_decl(t, item.pos, section)?;
                match section {
                    Section::Device => devices.push(decl),
                    Section::Service => services.push(decl),
                }
            }
        }

        let mut spec = Spec {
            devices,
            services,
            links: Vec::new(),
            order: Vec::new(),
            path: None,
            dir: None,
        };
        spec.check_names()?;
        spec.check_refs()?;
        spec.resolve_classes()?;
        spec.plan_links()?;
        spec.check_uses()?;
        spec.order = spec.build_order()?;
        Ok(spec)
    }

    /// Read and parse a spec file. Errors name the file:
    /// `path:line:col: message`.
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Spec> {
        let path = path.as_ref();
        let src = std::fs::read_to_string(path)
            .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        let mut spec = Spec::parse(&src)
            .map_err(|e| std::io::Error::new(e.kind(), format!("{}:{e}", path.display())))?;
        spec.path = Some(path.to_path_buf());
        spec.dir = Some(match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        });
        Ok(spec)
    }

    /// Resolve relative `{ file = "..." }` secrets against `dir` rather
    /// than the working directory. [`from_file`](Self::from_file) sets it
    /// to the spec file's directory.
    pub fn set_dir(&mut self, dir: impl Into<PathBuf>) {
        self.dir = Some(dir.into());
    }

    pub(crate) fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Every secret, named `device.key` (`socks.users[1].password`).
    pub(crate) fn secrets(&self) -> Vec<(String, &Secret)> {
        let mut out = Vec::new();
        for d in self.devices.iter().chain(&self.services) {
            collect_secrets(&format!("{}.", d.name), &d.fields, &mut out);
        }
        out
    }

    /// What `pktkit check` warns about, without reading any secret: a
    /// `{ file = ... }` that does not exist and a `{ env = ... }` that is
    /// not set (the build would fail), and, on unix, secrets that other
    /// users can read (see [`permission_warnings`](Self::permission_warnings)).
    /// Each is `[file:]line:col: message`.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (_, s) in self.secrets() {
            if let Some(why) = s.unavailable(self.dir()) {
                out.push(self.at(s.pos, &format!("`{}`: {why}", s.key)));
            }
        }
        out.extend(self.permission_warnings());
        out
    }

    /// On unix, secrets that other users can read: inline ones in a spec
    /// file that is group- or world-readable, and `{ file = ... }` secrets
    /// in such files. Empty elsewhere. The build reports these through its
    /// log, as `warning: ...` lines.
    pub fn permission_warnings(&self) -> Vec<String> {
        #[allow(unused_mut)] // nothing to report off unix
        let mut out = Vec::new();
        #[cfg(unix)]
        {
            let secrets = self.secrets();
            let inline: Vec<String> = secrets
                .iter()
                .filter(|(_, s)| matches!(s.source, super::secret::Source::Inline(_)))
                .map(|(name, s)| format!("`{name}` at {}", s.pos))
                .collect();
            if let Some(path) = &self.path
                && !inline.is_empty()
                && let Some(mode) = super::secret::loose_mode(path)
            {
                out.push(format!(
                    "{}: holds inline secrets ({}) and is readable by other users (mode {mode:03o}); \
                     `chmod 600` it, or give them as {{ file = \"...\" }} or {{ env = \"...\" }}",
                    path.display(),
                    inline.join(", "),
                ));
            }
            for (_, s) in &secrets {
                if let Some((file, mode)) = s.loose_file(self.dir()) {
                    out.push(self.at(
                        s.pos,
                        &format!(
                            "`{}`: secret file {} is readable by other users (mode {mode:03o}); \
                             `chmod 600` it",
                            s.key,
                            file.display()
                        ),
                    ));
                }
            }
        }
        out
    }

    /// `msg` at `pos`, prefixed with the spec file when there is one.
    fn at(&self, pos: Pos, msg: &str) -> String {
        match &self.path {
            Some(p) => format!("{}:{pos}: {msg}", p.display()),
            None => format!("{pos}: {msg}"),
        }
    }

    /// The device names, in the order they are built.
    pub fn device_names(&self) -> impl Iterator<Item = &str> {
        self.order.iter().map(|&i| self.devices[i].name.as_str())
    }

    /// The service names, in the order they are started.
    pub fn service_names(&self) -> impl Iterator<Item = &str> {
        self.services.iter().map(|s| s.name.as_str())
    }

    pub(crate) fn device(&self, name: &str) -> Option<(usize, &Decl)> {
        self.devices
            .iter()
            .enumerate()
            .find(|(_, d)| d.name == name)
    }

    fn check_names(&self) -> Result<()> {
        let mut seen: HashMap<&str, Pos> = HashMap::new();
        for d in self.devices.iter().chain(&self.services) {
            if let Some(first) = seen.insert(&d.name, d.pos) {
                return Err(error_at(
                    d.name_pos,
                    format!("duplicate name `{}` (first used at {first})", d.name),
                ));
            }
        }
        Ok(())
    }

    /// Every reference names an existing device, and a port it has.
    fn check_refs(&self) -> Result<()> {
        for d in self.devices.iter().chain(&self.services) {
            let mut refs = Vec::new();
            d.fields.refs(d.ty.fields, &mut refs);
            for (ep, want) in refs {
                let Some((_, target)) = self.device(&ep.device) else {
                    let mut msg = if self.services.iter().any(|s| s.name == ep.device) {
                        format!(
                            "`{}` is a service; only devices can be referenced",
                            ep.device
                        )
                    } else {
                        format!("no device named `{}`", ep.device)
                    };
                    let names = self.devices.iter().map(|d| d.name.as_str());
                    if let Some(s) = did_you_mean(&ep.device, names) {
                        msg.push_str(&format!("; did you mean `{s}`?"));
                    }
                    return Err(error_at(ep.pos, msg));
                };
                if target.name == d.name && !matches!(d.ty.section, Section::Service) {
                    return Err(error_at(
                        ep.pos,
                        format!("`{}` cannot reference itself", d.name),
                    ));
                }
                if let Some(port) = &ep.port {
                    if !target.shape.ports.iter().any(|(p, _)| p == port) {
                        let ports: Vec<&str> = target.shape.ports.iter().map(|(p, _)| *p).collect();
                        let mut msg = format!(
                            "`{}` ({}) has no port `{port}`",
                            target.name, target.ty.name
                        );
                        if ports.is_empty() {
                            msg.push_str("; it has no named ports");
                        } else if let Some(s) = did_you_mean(port, ports.iter().copied()) {
                            msg.push_str(&format!("; did you mean `{}.{s}`?", target.name));
                        } else {
                            msg.push_str(&format!("; its ports are: {}", ports.join(", ")));
                        }
                        return Err(error_at(ep.pos, msg));
                    }
                } else if matches!(target.shape.exports, Export::None) {
                    return Err(error_at(
                        ep.pos,
                        format!(
                            "`{}` ({}) cannot be connected to by name{}",
                            target.name,
                            target.ty.name,
                            port_hint(target)
                        ),
                    ));
                }
                if let Want::Type(t) = want
                    && (target.ty.name != t || ep.port.is_some())
                {
                    return Err(error_at(
                        ep.pos,
                        format!(
                            "`{ep}` must be a `{t}` device; it is a `{}`",
                            target.ty.name
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Resolve `Export::Inherit` through wrap chains.
    fn resolve_classes(&mut self) -> Result<()> {
        for i in 0..self.devices.len() {
            let class = self.class_of(i, 0)?;
            self.devices[i].class = class;
        }
        Ok(())
    }

    fn class_of(&self, i: usize, depth: usize) -> Result<Option<Class>> {
        let d = &self.devices[i];
        match d.shape.exports {
            Export::None => Ok(None),
            Export::Class(c) => Ok(Some(c)),
            Export::Inherit(key) => {
                if depth > self.devices.len() {
                    return Err(error_at(
                        d.pos,
                        format!("`{}` wraps itself through a cycle of `{key}`s", d.name),
                    ));
                }
                let ep = d
                    .fields
                    .endpoint(key)
                    .expect("an inheriting type requires its wrap key");
                let (ti, target) = self.device(&ep.device).expect("refs checked");
                let class = match &ep.port {
                    Some(p) => target.port_class(p),
                    None => self.class_of(ti, depth + 1)?,
                };
                match class {
                    Some(c) if c.is_device() => Ok(Some(c)),
                    Some(c) => Err(error_at(
                        ep.pos,
                        format!(
                            "`{}` ({}) can only wrap a single device, and `{ep}` is an {c}",
                            d.name, d.ty.name
                        ),
                    )),
                    None => Err(error_at(ep.pos, format!("`{ep}` cannot be wrapped"))),
                }
            }
        }
    }

    fn target_class(&self, ep: &Endpoint) -> (usize, Option<Class>) {
        let (ti, target) = self.device(&ep.device).expect("refs checked");
        (ti, target.port_class(ep.port.as_deref().unwrap_or("")))
    }

    fn plan_links(&mut self) -> Result<()> {
        let mut links = Vec::new();
        for (i, d) in self.devices.iter().enumerate() {
            // Dependencies and wraps must reach the class they ask for.
            let mut refs = Vec::new();
            d.fields.refs(d.ty.fields, &mut refs);
            for (ep, want) in &refs {
                let (_, class) = self.target_class(ep);
                match want {
                    Want::Dep(need) if class != Some(*need) => {
                        return Err(error_at(
                            ep.pos,
                            format!(
                                "`{}` ({}) needs an {need} here, and `{ep}` is {}{}",
                                d.name,
                                d.ty.name,
                                describe(class),
                                dep_hint(*need)
                            ),
                        ));
                    }
                    Want::Wrap if !class.is_some_and(Class::is_device) => {
                        return Err(error_at(
                            ep.pos,
                            format!(
                                "`{}` ({}) wraps a single device, and `{ep}` is {}",
                                d.name,
                                d.ty.name,
                                describe(class)
                            ),
                        ));
                    }
                    _ => {}
                }
            }

            let Some((key, ep)) = d.link_field() else {
                continue;
            };
            let (to, dst) = self.target_class(ep);
            let dst = dst.expect("refs checked: the target exports something");
            let to_desc = format!("`{ep}` ({}, an {dst})", self.devices[to].ty.name);
            let (from_port, plan) = match d.shape.uplink {
                Uplink::None => {
                    return Err(error_at(
                        d.fields.pos_of(key),
                        format!("`{}` ({}) has nothing to connect", d.name, d.ty.name),
                    ));
                }
                Uplink::Accept => {
                    if dst != Class::L2Hub {
                        return Err(error_at(
                            ep.pos,
                            format!(
                                "`{}` accepts any number of connections, so it must connect to \
                                 an L2 hub; {to_desc} is not. Put an l2hub in between",
                                d.name
                            ),
                        ));
                    }
                    ("", Plan::Accept)
                }
                Uplink::Port(p) => {
                    let src = d.port_class(p).expect("uplink port exists");
                    let plan = match (src, dst) {
                        (Class::L2Device, Class::L2Device) => Plan::L2Pair,
                        (Class::L2Device, Class::L2Hub) => Plan::L2Join,
                        (Class::L3Device, Class::L3Device) => Plan::L3Pair,
                        (Class::L3Device, Class::L3Hub) => Plan::L3Join,
                        (Class::L3Device, Class::L2Device) => Plan::AdaptSource { join: false },
                        (Class::L3Device, Class::L2Hub) => Plan::AdaptSource { join: true },
                        (Class::L2Device, Class::L3Device) => Plan::AdaptTarget,
                        (Class::L2Device, Class::L3Hub) => {
                            let target = &self.devices[to];
                            return Err(error_at(
                                ep.pos,
                                format!(
                                    "layer mismatch: `{}` is an L2 device and {to_desc} only \
                                     takes L3 devices{}",
                                    d.name,
                                    port_hint(target)
                                ),
                            ));
                        }
                        (s, _) => unreachable!("uplink ports are single devices, not {s}"),
                    };
                    if matches!(plan, Plan::AdaptSource { .. } | Plan::AdaptTarget)
                        && !cfg!(feature = "l2adapter")
                    {
                        return Err(error_at(
                            ep.pos,
                            format!(
                                "`{}` ({src}) meets {to_desc}: joining an L3 device to L2 \
                                 needs the `l2adapter` cargo feature",
                                d.name
                            ),
                        ));
                    }
                    (p, plan)
                }
            };
            links.push(Link {
                from: i,
                from_port,
                to,
                to_port: ep.port.clone().unwrap_or_default(),
                plan,
                pos: ep.pos,
            });
        }
        self.links = links;
        Ok(())
    }

    /// A single device links to exactly one thing.
    fn check_uses(&self) -> Result<()> {
        let mut used: HashMap<(usize, String), String> = HashMap::new();
        let mut take = |dev: usize, port: &str, by: String, pos: Pos| -> Result<()> {
            let d = &self.devices[dev];
            let class = d.port_class(port);
            if !class.is_some_and(Class::is_device) {
                return Ok(());
            }
            let ep = if port.is_empty() {
                d.name.clone()
            } else {
                format!("{}.{port}", d.name)
            };
            if let Some(first) = used.get(&(dev, port.to_string())) {
                let hub = if class == Some(Class::L2Device) {
                    "an l2hub"
                } else {
                    "an l3hub"
                };
                return Err(error_at(
                    pos,
                    format!(
                        "`{ep}` is a single {} and is already used ({first}); it is {by} \
                         too. Join them through {hub} instead",
                        class.expect("checked"),
                    ),
                ));
            }
            used.insert((dev, port.to_string()), format!("{by} at {pos}"));
            Ok(())
        };
        for l in &self.links {
            let from = &self.devices[l.from];
            if l.plan != Plan::Accept {
                take(
                    l.from,
                    l.from_port,
                    format!("connected by `{}`", from.name),
                    l.pos,
                )?;
            }
            take(
                l.to,
                &l.to_port,
                format!("the target of `{}`'s connect", from.name),
                l.pos,
            )?;
        }
        for d in self.devices.iter().chain(&self.services) {
            let mut refs = Vec::new();
            d.fields.refs(d.ty.fields, &mut refs);
            for (ep, want) in refs {
                let by = match want {
                    Want::Wrap => format!("wrapped by `{}`", d.name),
                    Want::Dep(_) => format!("attached by `{}`", d.name),
                    Want::Link | Want::Type(_) => continue,
                };
                let (ti, _) = self.target_class(ep);
                take(ti, ep.port.as_deref().unwrap_or(""), by, ep.pos)?;
            }
        }
        Ok(())
    }

    /// Dependencies first, otherwise in declaration order.
    fn build_order(&self) -> Result<Vec<usize>> {
        let n = self.devices.len();
        let deps: Vec<Vec<usize>> = self
            .devices
            .iter()
            .map(|d| {
                let mut refs = Vec::new();
                d.fields.refs(d.ty.fields, &mut refs);
                refs.into_iter()
                    .filter(|(_, w)| !matches!(w, Want::Link))
                    .map(|(ep, _)| self.device(&ep.device).expect("refs checked").0)
                    .collect()
            })
            .collect();
        let mut done = vec![false; n];
        let mut order = Vec::with_capacity(n);
        while order.len() < n {
            let next = (0..n).find(|&i| !done[i] && deps[i].iter().all(|&j| done[j]));
            match next {
                Some(i) => {
                    done[i] = true;
                    order.push(i);
                }
                None => {
                    let stuck: Vec<&str> = (0..n)
                        .filter(|&i| !done[i])
                        .map(|i| self.devices[i].name.as_str())
                        .collect();
                    let first = (0..n).find(|&i| !done[i]).expect("some are left");
                    return Err(error_at(
                        self.devices[first].pos,
                        format!(
                            "these devices depend on each other in a cycle: {}",
                            stuck.join(", ")
                        ),
                    ));
                }
            }
        }
        Ok(order)
    }
}

fn parse_decl(t: &Table, pos: Pos, section: Section) -> Result<Decl> {
    let what = match section {
        Section::Device => "device",
        Section::Service => "service",
    };
    let name_entry = t
        .get("name")
        .ok_or_else(|| error_at(pos, format!("{what} is missing the required key `name`")))?;
    let name = match &name_entry.item.value {
        Value::String(s) if is_name(s) => s.clone(),
        Value::String(s) => {
            return Err(error_at(
                name_entry.item.pos,
                format!(
                    "{what} name {s:?} may only contain letters, digits, `_` and `-` \
                     (`.` separates a device from its port)"
                ),
            ));
        }
        v => {
            return Err(error_at(
                name_entry.item.pos,
                format!("`name` must be a string, not a {}", v.type_name()),
            ));
        }
    };
    let type_entry = t.get("type").ok_or_else(|| {
        error_at(
            pos,
            format!("{what} `{name}` is missing the required key `type`"),
        )
    })?;
    let ty_name = match &type_entry.item.value {
        Value::String(s) => s.as_str(),
        v => {
            return Err(error_at(
                type_entry.item.pos,
                format!("`type` must be a string, not a {}", v.type_name()),
            ));
        }
    };
    let ty = types::lookup(ty_name, section)
        .ok_or_else(|| unknown_type(ty_name, section, type_entry.item.pos))?;
    let fields = check_table(
        t,
        pos,
        ty.fields,
        &["name", "type"],
        &format!("{what} `{name}` ({ty_name})"),
    )?;
    (ty.check)(&fields)?;
    let shape = (ty.shape)(&fields);
    Ok(Decl {
        name,
        name_pos: name_entry.item.pos,
        pos,
        ty,
        fields,
        shape,
        class: None,
    })
}

fn unknown_type(name: &str, section: Section, pos: Pos) -> std::io::Error {
    let other = match section {
        Section::Device => Section::Service,
        Section::Service => Section::Device,
    };
    if types::lookup(name, other).is_some() {
        let (is, goes) = match other {
            Section::Service => ("a service", "[[service]]"),
            Section::Device => ("a device", "[[device]]"),
        };
        return error_at(
            pos,
            format!("`{name}` is {is} type; declare it under `{goes}`"),
        );
    }
    if let Some((_, feature)) = KNOWN.iter().find(|(n, _)| *n == name) {
        return error_at(
            pos,
            format!(
                "type `{name}` needs pktkit's `{feature}` cargo feature, which this build lacks"
            ),
        );
    }
    let names = types::REGISTRY
        .iter()
        .filter(|t| t.section == section)
        .map(|t| t.name);
    let mut msg = format!("unknown type `{name}`");
    if let Some(s) = did_you_mean(name, names.clone()) {
        msg.push_str(&format!("; did you mean `{s}`?"));
    } else {
        msg.push_str(&format!(
            " (known: {})",
            names.collect::<Vec<_>>().join(", ")
        ));
    }
    error_at(pos, msg)
}

fn describe(class: Option<Class>) -> String {
    match class {
        Some(c) => format!("an {c}"),
        None => "not something that can be connected".into(),
    }
}

fn dep_hint(need: Class) -> &'static str {
    match need {
        Class::L3Hub => " (an l3hub, slirp or nat); put an l3hub in between",
        Class::L2Hub => " (an l2hub); put an l2hub in between",
        _ => "",
    }
}

/// Suggest a device's L3 ports, for an L2 device that tried its L3 hub.
fn port_hint(target: &Decl) -> String {
    let ports: Vec<String> = target
        .shape
        .ports
        .iter()
        .map(|(p, c)| format!("`{}.{p}` ({c})", target.name))
        .collect();
    if ports.is_empty() {
        String::new()
    } else {
        format!("; its ports are {}", ports.join(", "))
    }
}

impl fmt::Display for Spec {
    /// The resolved graph, as `pktkit check` prints it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let width = self
            .devices
            .iter()
            .chain(&self.services)
            .map(|d| d.name.len())
            .max()
            .unwrap_or(0);
        writeln!(f, "devices (in build order):")?;
        for &i in &self.order {
            let d = &self.devices[i];
            write!(f, "  {:width$}  {:12}", d.name, d.ty.name)?;
            match d.class {
                Some(c) => write!(f, "{c}")?,
                None => write!(f, "-")?,
            }
            if !d.shape.ports.is_empty() {
                let ports: Vec<String> = d
                    .shape
                    .ports
                    .iter()
                    .map(|(p, c)| format!("{p} ({c})"))
                    .collect();
                write!(f, "; ports: {}", ports.join(", "))?;
            }
            let mut refs = Vec::new();
            d.fields.refs(d.ty.fields, &mut refs);
            for (ep, want) in refs {
                match want {
                    Want::Wrap => write!(f, "; wraps {ep}")?,
                    Want::Dep(_) => write!(f, "; attaches to {ep}")?,
                    Want::Type(_) => write!(f, "; uses {ep}")?,
                    Want::Link => {}
                }
            }
            writeln!(f)?;
        }
        if !self.links.is_empty() {
            writeln!(f, "links:")?;
        }
        for l in &self.links {
            let from = &self.devices[l.from];
            let to = &self.devices[l.to];
            let src = if l.from_port.is_empty() {
                from.name.clone()
            } else {
                format!("{}.{}", from.name, l.from_port)
            };
            let dst = if l.to_port.is_empty() {
                to.name.clone()
            } else {
                format!("{}.{}", to.name, l.to_port)
            };
            let how = match l.plan {
                Plan::L2Pair => "L2 point-to-point",
                Plan::L2Join => "joins L2 hub",
                Plan::L3Pair => "L3 point-to-point",
                Plan::L3Join => "joins L3 hub",
                Plan::AdaptSource { join: true } => "joins L2 hub through an implicit l2adapter",
                Plan::AdaptSource { join: false } => {
                    "L2 point-to-point through an implicit l2adapter on the source"
                }
                Plan::AdaptTarget => {
                    "L2 point-to-point through an implicit l2adapter on the target"
                }
                Plan::Accept => "every accepted connection joins L2 hub",
            };
            writeln!(f, "  {src} -> {dst}: {how}")?;
        }
        if !self.services.is_empty() {
            writeln!(f, "services:")?;
        }
        for s in &self.services {
            write!(f, "  {:width$}  {:12}", s.name, s.ty.name)?;
            let mut refs = Vec::new();
            s.fields.refs(s.ty.fields, &mut refs);
            let uses: Vec<String> = refs.iter().map(|(ep, _)| ep.to_string()).collect();
            if !uses.is_empty() {
                write!(f, "uses {}", uses.join(", "))?;
            }
            writeln!(f)?;
        }
        // Where each comes from, never its value: what `check` can confirm
        // without reading them.
        let secrets = self.secrets();
        if !secrets.is_empty() {
            writeln!(f, "secrets:")?;
        }
        let width = secrets.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
        for (name, s) in secrets {
            writeln!(f, "  {name:width$}  {s}")?;
        }
        Ok(())
    }
}
