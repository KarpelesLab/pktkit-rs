//! `qemu`: QEMU's `-netdev socket` protocol, listening for VMs or dialing
//! one. Addresses are `"host:port"` for TCP or `"unix:/path"`.

use super::{Export, Section, Shape, TypeInfo, Uplink};
use crate::spec::schema::{Class, Field, Fields, Kind, Want};
use crate::spec::toml::error_at;

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "qemu",
    section: Section::Device,
    summary: "QEMU socket netdev: `listen` for VMs (joined to an l2hub) or `dial` one (L2 device)",
    fields: &[
        Field::opt(
            "listen",
            Kind::Str,
            "accept VMs on \"host:port\" or \"unix:/path\"; each joins the `connect` hub",
        ),
        Field::opt(
            "dial",
            Kind::Str,
            "connect to a VM listening on \"host:port\" or \"unix:/path\"",
        ),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "where the VM traffic goes; with `listen`, an l2hub",
        ),
        Field::opt(
            "max_peers",
            Kind::Int {
                min: 1,
                max: 1 << 20,
            },
            "most VMs connected to a listener at once (default 1024)",
        ),
        Field::opt(
            "idle_timeout",
            Kind::Duration,
            "hang up on a VM that sends nothing for this long (listener)",
        ),
    ],
    shape: |f| {
        if f.has("listen") {
            Shape {
                exports: Export::None,
                ports: &[],
                uplink: Uplink::Accept,
            }
        } else {
            Shape::device(Class::L2Device)
        }
    },
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn check(f: &Fields) -> crate::Result<()> {
    match (f.str("listen"), f.str("dial")) {
        (Some(_), Some(_)) => Err(error_at(
            f.pos_of("dial"),
            "a qemu device either `listen`s or `dial`s, not both",
        )),
        (None, None) => Err(error_at(f.pos, "a qemu device needs `listen` or `dial`")),
        (Some(_), None) if !f.has("connect") => Err(error_at(
            f.pos_of("listen"),
            "a qemu listener needs `connect` naming the l2hub its VMs join",
        )),
        (None, Some(_)) if f.has("max_peers") || f.has("idle_timeout") => Err(error_at(
            f.pos_of(if f.has("max_peers") {
                "max_peers"
            } else {
                "idle_timeout"
            }),
            "`max_peers` and `idle_timeout` only apply to a listener",
        )),
        (Some(a), _) | (_, Some(a)) => {
            let key = if f.has("listen") { "listen" } else { "dial" };
            if a.strip_prefix("unix:").is_some_and(|p| !p.is_empty()) || a.contains(':') {
                Ok(())
            } else {
                Err(error_at(
                    f.pos_of(key),
                    format!("`{key}` must be \"host:port\" or \"unix:/path\", not {a:?}"),
                ))
            }
        }
    }
}

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::qemu::{Listener, ListenerConfig, dial_tcp, dial_unix};
    use crate::spec::build::{Built, Node};
    use std::sync::Arc;
    if let Some(addr) = f.str("listen") {
        let listener = match addr.strip_prefix("unix:") {
            Some(path) => Listener::bind_unix(path),
            None => Listener::bind_tcp(addr),
        }
        .map_err(|e| std::io::Error::new(e.kind(), format!("listen on {addr}: {e}")))?;
        let mut cfg = ListenerConfig::default();
        if let Some(n) = f.int("max_peers") {
            cfg.max_peers = n as usize;
        }
        if let Some(d) = f.duration("idle_timeout") {
            cfg.idle_timeout = Some(d);
        }
        let listener = Arc::new(listener.with_config(cfg));
        match listener.local_addr() {
            Ok(a) => ctx.log(&format!("listening on {a}")),
            Err(_) => ctx.log(&format!("listening on {addr}")),
        }
        let mut built = Built::bare(listener.clone());
        built.acceptor = Some(listener.clone());
        // Closing the listener frees the port and ends the accept loop;
        // the VMs it accepted belong to this topology too, and go with it
        // rather than linger on a hub nobody owns any more.
        built.on_close.push(Box::new(move || {
            listener.close();
            listener.close_peers();
        }));
        return Ok(built);
    }
    let addr = f.str("dial").expect("checked");
    let conn = match addr.strip_prefix("unix:") {
        Some(path) => dial_unix(path),
        None => dial_tcp(addr),
    }
    .map_err(|e| std::io::Error::new(e.kind(), format!("dial {addr}: {e}")))?;
    ctx.log(&format!("dialed {addr}"));
    Ok(Built::new(conn.clone(), Node::L2(conn)))
}

#[cfg(all(test, not(target_family = "wasm"), feature = "qemu"))]
mod tests {
    use crate::L2Device;
    use crate::spec::Spec;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Dropping a topology frees its listener's port at once, and hangs up
    /// the VMs it accepted, rather than leaving both to the accept thread
    /// until the process exits.
    #[test]
    fn dropping_the_topology_frees_the_port() {
        let spec = Spec::parse(
            "[[device]]\nname = 'lan'\ntype = 'l2hub'\n\n\
             [[device]]\nname = 'vms'\ntype = 'qemu'\nlisten = '127.0.0.1:0'\nconnect = 'lan'\n",
        )
        .unwrap();
        let topo = spec.build().unwrap();
        let addr = topo
            .get::<crate::qemu::Listener>("vms")
            .unwrap()
            .local_addr()
            .unwrap();
        let vm = crate::qemu::dial_tcp(addr).unwrap();
        vm.set_handler(std::sync::Arc::new(|_: &crate::Frame| Ok(())));
        // Accepted and attached, so the drop has a peer to hang up.
        std::thread::sleep(Duration::from_millis(100));

        drop(topo);
        drop(std::net::TcpListener::bind(addr).expect("port still held after drop"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            vm.wait_done();
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the VM was left connected");
    }
}
