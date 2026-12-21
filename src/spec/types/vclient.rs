//! `vclient`: a virtual host with its own TCP/IP stack, which services
//! (and library users, through `Topology::get`) dial out of.

use super::{F_DHCP, F_GATEWAY, F_GATEWAY6, F_MAC, Section, Shape, TypeInfo, check_adapter_keys};
use crate::spec::schema::{Class, Field, Fields, Kind, Want};
use crate::spec::toml::error_at;

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "vclient",
    section: Section::Device,
    summary: "virtual host with its own TCP/IP stack (L3 device)",
    fields: &[
        Field::opt(
            "address",
            Kind::Prefix,
            "address and network, e.g. \"10.0.2.15/24\" (or set `dhcp`)",
        ),
        Field::opt(
            "address6",
            Kind::Prefix,
            "an address in the other IP family, for dual stack",
        ),
        Field::opt("dns", Kind::List(&Kind::Ip), "DNS servers for name lookups"),
        Field::opt(
            "virtual_dns",
            Kind::Bool,
            "send DNS over the virtual network rather than the host's sockets",
        ),
        Field::opt(
            "mtu",
            Kind::Int {
                min: 576,
                max: 65535,
            },
            "MTU TCP sizes its segments for (default 1500)",
        ),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "the device or hub to join (L2 targets get an implicit l2adapter)",
        ),
        F_MAC,
        F_GATEWAY,
        F_GATEWAY6,
        F_DHCP,
    ],
    shape: |_| Shape::device(Class::L3Device),
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn check(f: &Fields) -> crate::Result<()> {
    check_adapter_keys(f)?;
    if !f.has("address") && f.bool("dhcp") != Some(true) {
        return Err(error_at(
            f.pos,
            "a vclient needs an `address`, or `dhcp = true` on an L2 network",
        ));
    }
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn build(
    _: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::{Built, Node};
    use crate::vclient::{Client, ClientConfig};
    let mut cfg = ClientConfig::default()
        .dns(f.ips("dns"))
        .virtual_dns(f.bool("virtual_dns").unwrap_or(false));
    if let Some(p) = f.prefix("address") {
        cfg = cfg.prefix(p);
    }
    if let Some(p) = f.prefix("address6") {
        cfg = cfg.secondary_prefix(p);
    }
    if let Some(m) = f.int("mtu") {
        cfg = cfg.mtu(m as u32);
    }
    let client = Client::new(cfg);
    let mut built = Built::new(client.clone(), Node::L3(client));
    built.hint = super::adapter_hint(f);
    Ok(built)
}
