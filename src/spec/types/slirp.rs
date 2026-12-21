//! `slirp`: a NAT onto the host's own sockets. Each device joining it gets
//! a namespace of its own.

use super::{Export, Section, Shape, TypeInfo, Uplink, no_check};
use crate::spec::schema::{Class, Field, Kind};

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "slirp",
    section: Section::Device,
    summary: "user-mode NAT to the host's sockets; L3 devices join it, each in its own namespace",
    fields: &[
        Field::req(
            "address",
            Kind::Prefix,
            "the stack's own address and network, e.g. \"10.0.2.2/24\"",
        ),
        Field::opt(
            "mtu",
            Kind::Int {
                min: 576,
                max: 65535,
            },
            "MTU of the link to the guests (default 1500)",
        ),
        Field::opt(
            "deny",
            Kind::List(&Kind::Prefix),
            "host destinations guests may not reach, e.g. [\"127.0.0.0/8\"]",
        ),
    ],
    shape: |_| Shape {
        exports: Export::Class(Class::L3Hub),
        // The stack as one L3 device, for an l3hub's default route or a
        // single L2 peer through an l2adapter.
        ports: &[("device", Class::L3Device)],
        uplink: Uplink::None,
    },
    check: no_check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::L3Device;
    use crate::slirp::Stack;
    use crate::spec::build::{Built, Node};
    use std::sync::Arc;
    let stack = Stack::new();
    stack.set_addr(f.prefix("address").expect("required"))?;
    if let Some(mtu) = f.int("mtu") {
        stack.set_mtu(mtu as u32)?;
    }
    let deny = f.prefixes("deny");
    if !deny.is_empty() {
        ctx.log(&format!("denying {} destination prefixes", deny.len()));
        stack.set_dest_filter(Some(Arc::new(
            move |dst: std::net::SocketAddr, _: crate::Protocol| {
                !deny.iter().any(|p| p.contains(dst.ip()))
            },
        )));
    }
    Ok(Built::new(stack.clone(), Node::L3Hub(stack.clone())).port("device", Node::L3(stack)))
}
