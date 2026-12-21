//! `nat`: IPv4 NAT between an inside and an outside network.

use super::{Export, Section, Shape, TypeInfo, Uplink};
use crate::spec::schema::{Class, Field, Fields, Kind, Want};
use crate::spec::toml::error_at;

const FORWARD: &[Field] = &[
    Field::req("proto", Kind::Choice(&["tcp", "udp"]), "\"tcp\" or \"udp\""),
    Field::req(
        "port",
        Kind::Int { min: 1, max: 65535 },
        "port on the outside address",
    ),
    Field::req(
        "to",
        Kind::SocketAddr,
        "inside host and port, on the `inside` port's network",
    ),
];

const ALGS: &[&str] = &["ftp", "tftp", "sip", "irc", "h323", "pptp"];

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "nat",
    section: Section::Device,
    summary: "IPv4 NAT; inside devices join it, `connect` wires the outside",
    fields: &[
        Field::req(
            "inside",
            Kind::Prefix,
            "inside address and network, e.g. \"192.168.1.1/24\"",
        ),
        Field::req(
            "outside",
            Kind::Prefix,
            "outside address and network, e.g. \"10.0.2.15/24\"",
        ),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "where the outside goes (a slirp, an l3hub, an L2 network...)",
        ),
        Field::opt(
            "defrag",
            Kind::Bool,
            "reassemble IPv4 fragments before translating",
        ),
        Field::opt(
            "alg",
            Kind::List(&Kind::Choice(ALGS)),
            "application-level gateways to run, e.g. [\"ftp\", \"sip\"]",
        ),
        Field::opt(
            "port_forward",
            Kind::Tables(FORWARD),
            "static forwards: [[device.port_forward]] proto, port, to",
        ),
    ],
    shape: |_| Shape {
        exports: Export::Class(Class::L3Hub),
        ports: &[("inside", Class::L3Device), ("outside", Class::L3Device)],
        uplink: Uplink::Port("outside"),
    },
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn check(f: &Fields) -> crate::Result<()> {
    for key in ["inside", "outside"] {
        if !f.prefix(key).expect("required").is_v4() {
            return Err(error_at(f.pos_of(key), format!("`{key}` must be IPv4")));
        }
    }
    for fwd in f.tables("port_forward") {
        if !fwd.socket_addr("to").expect("required").is_ipv4() {
            return Err(error_at(fwd.pos_of("to"), "`to` must be an IPv4 address"));
        }
    }
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::nat::{
        FtpHelper, H323Helper, IrcHelper, Nat, PortForward, PptpHelper, SipHelper, TftpHelper,
    };
    use crate::spec::build::{Built, Node};
    use crate::spec::schema::Val;
    use std::net::SocketAddr;
    use std::sync::Arc;
    let nat = Nat::new(
        f.prefix("inside").expect("required"),
        f.prefix("outside").expect("required"),
    );
    if f.bool("defrag") == Some(true) {
        nat.enable_defrag();
    }
    for v in f.list("alg") {
        let Val::Str(alg) = v else { continue };
        match alg.as_str() {
            "ftp" => nat.add_packet_helper(Arc::new(FtpHelper::new())),
            "tftp" => nat.add_packet_helper(Arc::new(TftpHelper::new())),
            "sip" => nat.add_packet_helper(Arc::new(SipHelper::new())),
            "irc" => nat.add_packet_helper(Arc::new(IrcHelper::new(&[6667]))),
            "h323" => nat.add_packet_helper(Arc::new(H323Helper::new())),
            "pptp" => nat.add_packet_helper(Arc::new(PptpHelper::new())),
            _ => unreachable!("validated choice"),
        }
    }
    for fwd in f.tables("port_forward") {
        let proto = match fwd.str("proto") {
            Some("tcp") => 6,
            _ => 17,
        };
        let port = fwd.int("port").expect("required") as u16;
        let SocketAddr::V4(to) = fwd.socket_addr("to").expect("required") else {
            unreachable!("checked IPv4")
        };
        nat.add_port_forward(PortForward::new(proto, port, *to.ip(), to.port()))
            .map_err(|e| error_at(fwd.pos, e))?;
        ctx.log(&format!(
            "forwarding {} port {port} to {to}",
            fwd.str("proto").unwrap_or("")
        ));
    }
    Ok(Built::new(nat.clone(), Node::L3Hub(nat.clone()))
        .port("inside", Node::L3(nat.inside()))
        .port("outside", Node::L3(nat.outside())))
}
