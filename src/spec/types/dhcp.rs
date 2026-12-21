//! `dhcp`: a DHCP server station on an L2 network.

use super::{Section, Shape, TypeInfo};
use crate::spec::schema::{Class, Field, Fields, Kind, Want};
use crate::spec::toml::error_at;
use std::net::{IpAddr, Ipv4Addr};

const STATIC_LEASE: &[Field] = &[
    Field::req("mac", Kind::Mac, "the client's MAC"),
    Field::req("ip", Kind::Ip, "the address reserved for it"),
];

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "dhcp",
    section: Section::Device,
    summary: "DHCP server (L2 device); join it to the l2hub it serves",
    fields: &[
        Field::req(
            "address",
            Kind::Prefix,
            "the server's address and the network it hands out, e.g. \"10.0.0.1/24\"",
        ),
        Field::req("range_start", Kind::Ip, "first address of the pool"),
        Field::req("range_end", Kind::Ip, "last address of the pool"),
        Field::opt("router", Kind::Ip, "default gateway handed to clients"),
        Field::opt(
            "dns",
            Kind::List(&Kind::Ip),
            "DNS servers handed to clients",
        ),
        Field::opt("lease_time", Kind::Duration, "lease length (default 1h)"),
        Field::opt("mac", Kind::Mac, "the server's MAC"),
        Field::opt(
            "static_lease",
            Kind::Tables(STATIC_LEASE),
            "reservations: [[device.static_lease]] mac, ip",
        ),
        Field::opt("connect", Kind::Ref(Want::Link), "the l2hub to serve"),
    ],
    shape: |_| Shape::device(Class::L2Device),
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn v4(f: &Fields, key: &str) -> crate::Result<Option<Ipv4Addr>> {
    match f.ip(key) {
        None => Ok(None),
        Some(IpAddr::V4(a)) => Ok(Some(a)),
        Some(IpAddr::V6(_)) => Err(error_at(
            f.pos_of(key),
            format!("`{key}` must be IPv4: DHCP is IPv4 only"),
        )),
    }
}

fn check(f: &Fields) -> crate::Result<()> {
    let net = f.prefix("address").expect("required");
    if !net.is_v4() {
        return Err(error_at(f.pos_of("address"), "`address` must be IPv4"));
    }
    for key in ["range_start", "range_end", "router"] {
        if let Some(a) = v4(f, key)?
            && key != "router"
            && !net.contains(IpAddr::V4(a))
        {
            return Err(error_at(
                f.pos_of(key),
                format!("`{key}` {a} is outside {net}"),
            ));
        }
    }
    let (s, e) = (v4(f, "range_start")?, v4(f, "range_end")?);
    if s > e {
        return Err(error_at(
            f.pos_of("range_end"),
            "`range_end` comes before `range_start`",
        ));
    }
    for v in f.list("dns") {
        if matches!(v, crate::spec::schema::Val::Ip(IpAddr::V6(_))) {
            return Err(error_at(f.pos_of("dns"), "`dns` entries must be IPv4"));
        }
    }
    for l in f.tables("static_lease") {
        v4(l, "ip")?;
    }
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::dhcp::{Server, ServerConfig};
    use crate::spec::build::{Built, Node};
    use std::sync::Arc;
    let net = f.prefix("address").expect("required");
    let IpAddr::V4(server_ip) = net.addr() else {
        unreachable!("checked IPv4")
    };
    let bits = u32::from(net.bits());
    let mask = Ipv4Addr::from(u32::MAX.checked_shl(32 - bits).unwrap_or(0));
    let start = v4(f, "range_start")?.expect("required");
    let end = v4(f, "range_end")?.expect("required");
    let mut cfg = ServerConfig::new(server_ip, start, end).subnet_mask(mask);
    if let Some(r) = v4(f, "router")? {
        cfg = cfg.router(r);
    }
    cfg = cfg.dns(
        f.ips("dns")
            .into_iter()
            .filter_map(|a| match a {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            })
            .collect(),
    );
    if let Some(d) = f.duration("lease_time") {
        cfg = cfg.lease_time(d);
    }
    if let Some(m) = f.mac("mac") {
        cfg = cfg.mac(m);
    }
    for l in f.tables("static_lease") {
        let ip = v4(l, "ip")?.expect("required");
        cfg.static_leases
            .insert(l.mac("mac").expect("required"), ip);
    }
    ctx.log(&format!("serving {start}..{end}"));
    let server = Arc::new(Server::new(cfg));
    Ok(Built::new(server.clone(), Node::L2(server)))
}
