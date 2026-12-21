//! The device and service types a spec can name: the registry.
//!
//! # Adding a type
//!
//! 1. Create `src/spec/types/<name>.rs` with a `pub(crate) static TYPE:
//!    TypeInfo`. Declare its keys as `Field`s (the framework checks them and
//!    reports unknown keys, missing ones and wrong kinds), its `shape` (what
//!    it exports to the devices that reference it, which named ports it
//!    has, and which port its `connect` wires) and, under
//!    `#[cfg(not(target_family = "wasm"))]`, its `build` function.
//! 2. Add the module and its `&name::TYPE` entry to [`REGISTRY`] below,
//!    both behind the cargo feature(s) the builder needs, and add the name
//!    and feature to [`KNOWN`] so that a build without the feature tells the
//!    user which one to enable.
//! 3. Add it to `docs/spec.md`.
//!
//! References to other devices are `Kind::Ref(Want)` fields: `Want::Link`
//! for the generic uplink (the framework wires it after every device is
//! built, inserting an `l2adapter` where an L3 device meets an L2 one),
//! `Want::Dep(class)` for a device the builder wires itself, `Want::Wrap`
//! for a device this one wraps, and `Want::Type("vclient")` for a service
//! that needs a particular type. Dependencies are built first; cycles are
//! reported with the names involved.
//!
//! Passwords and keys are `Kind::Secret` (text) or `Kind::SecretKey` (a
//! base64 WireGuard key), never `Kind::Str`: they then take
//! `{ file = ... }` and `{ env = ... }` as well as an inline string, and
//! are redacted everywhere. Read one in `build` with
//! `ctx.secret(f.secret("password").expect("required"))?`, which reads a
//! file or variable only then.

use super::schema::{Class, Field, Fields};
use crate::Result;

#[cfg(not(target_family = "wasm"))]
use super::build::{Built, Ctx};

#[cfg(feature = "dhcp")]
mod dhcp;
#[cfg(feature = "impair")]
mod impair;
#[cfg(feature = "l2adapter")]
mod l2adapter;
mod l2hub;
#[cfg(all(feature = "l2tp", feature = "ppp"))]
mod l2tp;
mod l3hub;
#[cfg(feature = "nat")]
mod nat;
#[cfg(feature = "pcap")]
mod pcap;
#[cfg(feature = "qemu")]
mod qemu;
#[cfg(feature = "slirp")]
mod slirp;
#[cfg(all(feature = "socks", feature = "vclient"))]
mod socks5;
#[cfg(feature = "vclient")]
mod tcp_forward;
#[cfg(feature = "tuntap")]
mod tuntap;
#[cfg(feature = "vclient")]
mod vclient;
#[cfg(feature = "wg")]
mod wg;

/// Whether a type goes in `[[device]]` or `[[service]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Device,
    Service,
}

/// What a device looks like to the rest of the graph.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Shape {
    /// What a reference to the device by its bare name reaches.
    pub exports: Export,
    /// Named ports, reached as `"device.port"`.
    pub ports: &'static [(&'static str, Class)],
    /// What the device's `Want::Link` key wires.
    pub uplink: Uplink,
}

impl Shape {
    pub const NONE: Shape = Shape {
        exports: Export::None,
        ports: &[],
        uplink: Uplink::None,
    };

    /// A single device whose `connect` wires the device itself.
    pub const fn device(class: Class) -> Shape {
        Shape {
            exports: Export::Class(class),
            ports: &[],
            uplink: Uplink::Port(""),
        }
    }

    /// A hub others join; it has no uplink of its own.
    pub const fn hub(class: Class) -> Shape {
        Shape {
            exports: Export::Class(class),
            ports: &[],
            uplink: Uplink::None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Export {
    /// Nothing may reference the device by its bare name.
    None,
    Class(Class),
    /// Whatever the device referenced by this (`Want::Wrap`) key exports.
    Inherit(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Uplink {
    /// The type has no `Want::Link` key.
    None,
    /// The link wires this port; `""` is the device itself.
    Port(&'static str),
    /// The device accepts connections (a QEMU listener) and joins each to
    /// the target, which must be an L2 hub.
    Accept,
}

/// One type a spec may name.
pub(crate) struct TypeInfo {
    pub name: &'static str,
    pub section: Section,
    /// One line for `pktkit types`.
    pub summary: &'static str,
    pub fields: &'static [Field],
    /// The device's shape, which may depend on its keys (`qemu` listening
    /// or dialing, for one).
    pub shape: fn(&Fields) -> Shape,
    /// Checks across keys that the field list cannot express ("`listen` or
    /// `dial`, not both"). Errors carry their own position.
    pub check: fn(&Fields) -> Result<()>,
    #[cfg(not(target_family = "wasm"))]
    pub build: fn(&mut Ctx<'_>, &Fields) -> Result<Built>,
}

impl core::fmt::Debug for TypeInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypeInfo")
            .field("name", &self.name)
            .field("section", &self.section)
            .finish_non_exhaustive()
    }
}

/// For `check`: nothing beyond the field list.
pub(crate) fn no_check(_: &Fields) -> Result<()> {
    Ok(())
}

/// Every type this build can construct.
pub(crate) static REGISTRY: &[&TypeInfo] = &[
    &l2hub::TYPE,
    &l3hub::TYPE,
    #[cfg(feature = "l2adapter")]
    &l2adapter::TYPE,
    #[cfg(feature = "slirp")]
    &slirp::TYPE,
    #[cfg(feature = "vclient")]
    &vclient::TYPE,
    #[cfg(feature = "nat")]
    &nat::TYPE,
    #[cfg(feature = "tuntap")]
    &tuntap::TUN,
    #[cfg(feature = "tuntap")]
    &tuntap::TAP,
    #[cfg(feature = "wg")]
    &wg::TYPE,
    #[cfg(feature = "qemu")]
    &qemu::TYPE,
    #[cfg(feature = "pcap")]
    &pcap::TYPE,
    #[cfg(feature = "dhcp")]
    &dhcp::TYPE,
    #[cfg(feature = "impair")]
    &impair::TYPE,
    #[cfg(feature = "vclient")]
    &tcp_forward::TYPE,
    #[cfg(all(feature = "l2tp", feature = "ppp"))]
    &l2tp::TYPE,
    #[cfg(all(feature = "socks", feature = "vclient"))]
    &socks5::TYPE,
];

/// Every type name there is, with the cargo feature that provides it, so
/// that naming one this build lacks says what to enable.
pub(crate) const KNOWN: &[(&str, &str)] = &[
    ("l2hub", "spec"),
    ("l3hub", "spec"),
    ("l2adapter", "l2adapter"),
    ("slirp", "slirp"),
    ("vclient", "vclient"),
    ("nat", "nat"),
    ("tun", "tuntap"),
    ("tap", "tuntap"),
    ("wg", "wg"),
    ("qemu", "qemu"),
    ("pcap", "pcap"),
    ("dhcp", "dhcp"),
    ("impair", "impair"),
    ("tcp-forward", "vclient"),
    ("l2tp", "l2tp-vpn"),
    // Both are needed; naming the pair reads fine in the message.
    ("socks5", "socks` and `vclient"),
];

pub(crate) fn lookup(name: &str, section: Section) -> Option<&'static TypeInfo> {
    REGISTRY
        .iter()
        .copied()
        .find(|t| t.name == name && t.section == section)
}

// Keys shared by every type whose L3 uplink may be put on an L2 network by
// an implicit `l2adapter`, and by the explicit `l2adapter` itself.
pub(crate) const F_MAC: Field = Field::opt(
    "mac",
    super::schema::Kind::Mac,
    "MAC of the l2adapter put in front of the device on an L2 network",
);
pub(crate) const F_GATEWAY: Field = Field::opt(
    "gateway",
    super::schema::Kind::Ip,
    "next hop for off-subnet destinations on an L2 network (IPv4 or IPv6)",
);
pub(crate) const F_GATEWAY6: Field = Field::opt(
    "gateway6",
    super::schema::Kind::Ip,
    "IPv6 next hop, when `gateway` is IPv4",
);
pub(crate) const F_DHCP: Field = Field::opt(
    "dhcp",
    super::schema::Kind::Bool,
    "get the address by DHCP on an L2 network (needs the `dhcp` feature)",
);

/// `check` for types with the adapter keys.
pub(crate) fn check_adapter_keys(f: &Fields) -> Result<()> {
    use super::toml::error_at;
    use std::net::IpAddr;
    if f.bool("dhcp") == Some(true) && !cfg!(feature = "dhcp") {
        return Err(error_at(
            f.pos_of("dhcp"),
            "`dhcp = true` needs pktkit's `dhcp` cargo feature",
        ));
    }
    if let (Some(IpAddr::V6(_)), Some(_)) = (f.ip("gateway"), f.ip("gateway6")) {
        return Err(error_at(
            f.pos_of("gateway6"),
            "`gateway` is already IPv6; `gateway6` is for an IPv6 next hop beside an IPv4 one",
        ));
    }
    if let Some(IpAddr::V4(_)) = f.ip("gateway6") {
        return Err(error_at(
            f.pos_of("gateway6"),
            "`gateway6` must be an IPv6 address",
        ));
    }
    Ok(())
}

/// The implicit adapter's settings from the adapter keys.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn adapter_hint(f: &Fields) -> super::build::AdapterHint {
    use std::net::IpAddr;
    let mut h = super::build::AdapterHint {
        mac: f.mac("mac"),
        dhcp: f.bool("dhcp").unwrap_or(false),
        ..Default::default()
    };
    for ip in [f.ip("gateway"), f.ip("gateway6")].into_iter().flatten() {
        match ip {
            IpAddr::V4(a) => h.gateway_v4 = Some(a),
            IpAddr::V6(a) => h.gateway_v6 = Some(a),
        }
    }
    h
}
