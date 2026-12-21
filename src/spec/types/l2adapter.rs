//! `l2adapter`: put an L3 device on an L2 network explicitly (ARP, NDP,
//! gateway routing, optional DHCP client).
//!
//! Links add one implicitly wherever an L3 device meets an L2 one; this
//! type is for the cases a link cannot express, such as a NAT's inside
//! (`wrap = "nat.inside"`) on a LAN.

use super::{F_DHCP, F_GATEWAY, F_GATEWAY6, F_MAC, Section, Shape, TypeInfo, check_adapter_keys};
use crate::spec::schema::{Class, Field, Kind, Want};

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "l2adapter",
    section: Section::Device,
    summary: "puts an L3 device on an L2 network (ARP/NDP, gateway, optional DHCP)",
    fields: &[
        Field::req(
            "wrap",
            Kind::Ref(Want::Dep(Class::L3Device)),
            "the L3 device to put on the L2 network",
        ),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "the L2 device or hub to join",
        ),
        F_MAC,
        F_GATEWAY,
        F_GATEWAY6,
        F_DHCP,
    ],
    shape: |_| Shape::device(Class::L2Device),
    check: check_adapter_keys,
    #[cfg(not(target_family = "wasm"))]
    build,
};

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::{Built, Node};
    let ep = f.endpoint("wrap").expect("required");
    let Node::L3(dev) = ctx.node(ep)? else {
        unreachable!("validated as an L3 device")
    };
    let h = super::adapter_hint(f);
    let adapter = crate::L2Adapter::new_arc(dev, crate::spec::build::adapter_config(&h));
    ctx.log(&format!("MAC {}", adapter.hw_addr()));
    #[cfg(feature = "dhcp")]
    if h.dhcp {
        adapter.start_dhcp();
    }
    Ok(Built::new(adapter.clone(), Node::L2(adapter)))
}
