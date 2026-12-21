//! `l2hub`: a MAC-learning switch any number of L2 devices join.

use super::{Section, Shape, TypeInfo, no_check};
use crate::spec::schema::{Class, Field, Kind};

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "l2hub",
    section: Section::Device,
    summary: "MAC-learning Ethernet switch; L2 devices join it",
    fields: &[Field::opt(
        "max_forward_depth",
        Kind::Int { min: 1, max: 1024 },
        "how many hubs deep a frame may be forwarded synchronously",
    )],
    shape: |_| Shape::hub(Class::L2Hub),
    check: no_check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

#[cfg(not(target_family = "wasm"))]
fn build(
    _: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::{Built, Node};
    use std::sync::Arc;
    let hub = Arc::new(crate::L2Hub::new());
    if let Some(d) = f.int("max_forward_depth") {
        hub.set_max_forward_depth(d as u32);
    }
    Ok(Built::new(hub.clone(), Node::L2Hub(Arc::new(hub))))
}
