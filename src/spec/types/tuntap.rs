//! `tun` and `tap`: OS interfaces. Opening one needs privileges
//! (`CAP_NET_ADMIN` on Linux); pktkit does not configure the interface's
//! address or bring it up -- that stays with `ip` / `ifconfig`.

use super::{
    F_DHCP, F_GATEWAY, F_GATEWAY6, F_MAC, Section, Shape, TypeInfo, check_adapter_keys, no_check,
};
use crate::spec::schema::{Class, Field, Kind, Want};

const IFNAME: Field = Field::opt(
    "ifname",
    Kind::Str,
    "OS interface name; empty or unset lets the OS pick",
);

pub(crate) static TUN: TypeInfo = TypeInfo {
    name: "tun",
    section: Section::Device,
    summary: "OS TUN interface (L3 device); needs privileges",
    fields: &[
        IFNAME,
        Field::opt(
            "address",
            Kind::Prefix,
            "the address hubs route to this device (the OS side is configured separately)",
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
    check: check_adapter_keys,
    #[cfg(not(target_family = "wasm"))]
    build: build_tun,
};

pub(crate) static TAP: TypeInfo = TypeInfo {
    name: "tap",
    section: Section::Device,
    summary: "OS TAP interface (L2 device); needs privileges",
    fields: &[
        IFNAME,
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "the device or hub to join",
        ),
    ],
    shape: |_| Shape::device(Class::L2Device),
    check: no_check,
    #[cfg(not(target_family = "wasm"))]
    build: build_tap,
};

#[cfg(not(target_family = "wasm"))]
fn build_tun(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::L3Device;
    use crate::spec::build::{Built, Node};
    use crate::tuntap::{Tun, TuntapConfig};
    use std::sync::Arc;
    let tun = Arc::new(
        Tun::open(TuntapConfig::new(f.str("ifname").unwrap_or_default())).map_err(privileges)?,
    );
    if let Some(p) = f.prefix("address") {
        tun.set_addr(p)?;
    }
    ctx.log(&format!("opened TUN interface {}", tun.name()));
    let mut built = Built::new(tun.clone(), Node::L3(tun));
    built.hint = super::adapter_hint(f);
    Ok(built)
}

#[cfg(not(target_family = "wasm"))]
fn build_tap(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::{Built, Node};
    use crate::tuntap::{Tap, TuntapConfig};
    use std::sync::Arc;
    let tap = Arc::new(
        Tap::open(TuntapConfig::new(f.str("ifname").unwrap_or_default())).map_err(privileges)?,
    );
    ctx.log(&format!("opened TAP interface {}", tap.name()));
    Ok(Built::new(tap.clone(), Node::L2(tap)))
}

/// Say what is missing when the OS refuses.
#[cfg(not(target_family = "wasm"))]
fn privileges(e: std::io::Error) -> std::io::Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        std::io::Error::new(
            e.kind(),
            format!("{e} (TUN/TAP needs root or CAP_NET_ADMIN)"),
        )
    } else {
        e
    }
}
