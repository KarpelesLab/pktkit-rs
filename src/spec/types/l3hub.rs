//! `l3hub`: a prefix-routing hub any number of L3 devices join.

use super::{Section, Shape, TypeInfo, no_check};
use crate::spec::schema::{Class, Field, Kind, Want};

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "l3hub",
    section: Section::Device,
    summary: "IP router between L3 devices, by longest prefix; L3 devices join it",
    fields: &[
        Field::opt(
            "default_route",
            Kind::Ref(Want::Dep(Class::L3Device)),
            "L3 device to attach as the route for addresses no device owns",
        ),
        Field::opt(
            "icmp_source",
            Kind::Ip,
            "source address of the hub's ICMP Time Exceeded messages",
        ),
    ],
    shape: |_| Shape::hub(Class::L3Hub),
    check: no_check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::{Built, Node};
    use std::sync::Arc;
    let hub = Arc::new(crate::L3Hub::new());
    if let Some(ip) = f.ip("icmp_source") {
        hub.set_icmp_source(ip);
    }
    let mut built = Built::new(hub.clone(), Node::L3Hub(Arc::new(hub.clone())));
    if let Some(ep) = f.endpoint("default_route") {
        let Node::L3(dev) = ctx.node(ep)? else {
            unreachable!("validated as an L3 device")
        };
        let handle = hub.connect_arc(dev);
        hub.set_default_route_port(&handle);
        // The handle detaches the port when dropped.
        built.keep.push(Box::new(handle));
        ctx.log(&format!("default route via {ep}"));
    }
    Ok(built)
}
