//! `pcap`: capture what crosses a device to a `.pcap` file.

use super::{Export, Section, Shape, TypeInfo, Uplink, no_check};
use crate::spec::schema::{Field, Kind, Want};

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "pcap",
    section: Section::Device,
    summary: "wraps a device and writes everything crossing it to a pcap file",
    fields: &[
        Field::req("wrap", Kind::Ref(Want::Wrap), "the device to capture"),
        Field::req("file", Kind::Str, "the pcap file to write (truncated)"),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "where the wrapped device's link goes (the wrapped device has no `connect` of its own)",
        ),
    ],
    shape: |_| Shape {
        exports: Export::Inherit("wrap"),
        ports: &[],
        uplink: Uplink::Port(""),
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
    use crate::pcap::{TapL2, TapL3};
    use crate::spec::build::{Built, Node};
    let ep = f.endpoint("wrap").expect("required");
    let path = f.str("file").expect("required");
    // Unbuffered: the binary runs until it is killed, and a buffered
    // capture would lose its tail then.
    let file = std::fs::File::create(path)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{path}: {e}")))?;
    let mut built = match ctx.node(ep)? {
        Node::L2(dev) => {
            let tap = TapL2::new(dev, file)?;
            Built::new(tap.clone(), Node::L2(tap))
        }
        Node::L3(dev) => {
            let tap = TapL3::new(dev, file)?;
            Built::new(tap.clone(), Node::L3(tap))
        }
        _ => unreachable!("validated as a single device"),
    };
    built.hint = ctx.hint(ep);
    ctx.log(&format!("capturing {ep} to {path}"));
    Ok(built)
}
