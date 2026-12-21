//! `impair`: put delay, jitter, loss, duplication, corruption or a rate
//! limit on a device's link.

use super::{Export, Section, Shape, TypeInfo, Uplink, no_check};
use crate::spec::schema::{Field, Kind, Want};

const PROBABILITY: Kind = Kind::Float { min: 0.0, max: 1.0 };

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "impair",
    section: Section::Device,
    summary: "wraps a device and impairs its traffic both ways (delay, loss, rate...)",
    fields: &[
        Field::req(
            "wrap",
            Kind::Ref(Want::Wrap),
            "the device whose link to impair",
        ),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "where the wrapped device's link goes (the wrapped device has no `connect` of its own)",
        ),
        Field::opt("delay", Kind::Duration, "one-way latency, e.g. \"50ms\""),
        Field::opt("jitter", Kind::Duration, "extra random latency up to this"),
        Field::opt("loss", PROBABILITY, "probability a packet is dropped"),
        Field::opt(
            "duplicate",
            PROBABILITY,
            "probability a packet is duplicated",
        ),
        Field::opt("corrupt", PROBABILITY, "probability a packet is corrupted"),
        Field::opt(
            "rate_bps",
            Kind::Int {
                min: 0,
                max: i64::MAX,
            },
            "link rate in bits per second (0: unlimited)",
        ),
        Field::opt(
            "queue_limit",
            Kind::Int {
                min: 1,
                max: 1 << 24,
            },
            "packets queued for the rate limit before drops",
        ),
        Field::opt(
            "ecn_mark",
            PROBABILITY,
            "probability an ECN-capable packet is marked CE",
        ),
        Field::opt(
            "seed",
            Kind::Int {
                min: 0,
                max: i64::MAX,
            },
            "random seed, for reproducible runs",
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
    use crate::impair::{ImpairL2, ImpairL3, Impairment};
    use crate::spec::build::{Built, Node};
    let mut cfg = Impairment::default();
    if let Some(d) = f.duration("delay") {
        cfg.delay = d;
    }
    if let Some(d) = f.duration("jitter") {
        cfg.jitter = d;
    }
    cfg.loss = f.float("loss").unwrap_or(0.0);
    cfg.duplicate = f.float("duplicate").unwrap_or(0.0);
    cfg.corrupt = f.float("corrupt").unwrap_or(0.0);
    cfg.ecn_mark = f.float("ecn_mark").unwrap_or(0.0);
    if let Some(r) = f.int("rate_bps") {
        cfg.rate_bps = r as u64;
    }
    if let Some(q) = f.int("queue_limit") {
        cfg.queue_limit = q as usize;
    }
    if let Some(s) = f.int("seed") {
        cfg.seed = s as u64;
    }
    let ep = f.endpoint("wrap").expect("required");
    let mut built = match ctx.node(ep)? {
        Node::L2(dev) => {
            let d = ImpairL2::new(dev, cfg);
            Built::new(d.clone(), Node::L2(d))
        }
        Node::L3(dev) => {
            let d = ImpairL3::new(dev, cfg);
            Built::new(d.clone(), Node::L3(d))
        }
        _ => unreachable!("validated as a single device"),
    };
    built.hint = ctx.hint(ep);
    Ok(built)
}
