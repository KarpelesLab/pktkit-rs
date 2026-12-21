//! `wg`: a WireGuard endpoint. Each peer that completes a handshake gets an
//! L3 device of its own, joined to the `connect` hub; a peer with an
//! `endpoint` is dialed, so the same type is a server, a client or both.

use super::{Section, Shape, TypeInfo};
use crate::spec::schema::{Class, Field, Fields, Kind, Want};
use crate::spec::toml::error_at;

const PEER: &[Field] = &[
    Field::req("public_key", Kind::Key, "the peer's public key (base64)"),
    Field::opt("preshared_key", Kind::SecretKey, "a preshared key (base64)"),
    Field::opt(
        "allowed_ips",
        Kind::List(&Kind::Prefix),
        "sources accepted from the peer, and routes advertised for it",
    ),
    Field::opt(
        "endpoint",
        Kind::HostPort,
        "\"host:port\" to dial: makes this side the initiator",
    ),
    Field::opt(
        "keepalive",
        Kind::Duration,
        "persistent keepalive interval, e.g. \"25s\"",
    ),
];

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "wg",
    section: Section::Device,
    summary: "WireGuard endpoint; each connected peer joins the `connect` L3 hub",
    fields: &[
        Field::req(
            "private_key",
            Kind::SecretKey,
            "this side's private key (base64)",
        ),
        Field::req(
            "address",
            Kind::Prefix,
            "address each peer device reports when it has no allowed_ips",
        ),
        Field::req(
            "connect",
            Kind::Ref(Want::Dep(Class::L3Hub)),
            "the L3 hub peers join (an l3hub, slirp or nat)",
        ),
        Field::opt(
            "listen",
            Kind::SocketAddr,
            "UDP address to listen on (default 0.0.0.0:0, any free port)",
        ),
        Field::opt(
            "require_allowed_ips",
            Kind::Bool,
            "drop traffic from peers without allowed_ips",
        ),
        Field::opt("peer", Kind::Tables(PEER), "peers: [[device.peer]]"),
    ],
    shape: |_| Shape::NONE,
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn check(f: &Fields) -> crate::Result<()> {
    let mut seen: Vec<&[u8; 32]> = Vec::new();
    for p in f.tables("peer") {
        let k = &p.key("public_key").expect("required").0;
        if seen.contains(&k) {
            return Err(error_at(
                p.pos_of("public_key"),
                "duplicate peer public key",
            ));
        }
        seen.push(k);
    }
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::{Built, Node};
    use crate::spec::schema::base64_encode;
    use crate::wg::{Adapter, AdapterConfig, NoisePresharedKey, NoisePrivateKey, NoisePublicKey};
    use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
    let Node::L3Hub(connector) = ctx.node(f.endpoint("connect").expect("required"))? else {
        unreachable!("validated as an L3 hub")
    };
    let private = NoisePrivateKey::from(
        ctx.secret_key(f.secret("private_key").expect("required"))?
            .0,
    );
    let mut cfg = AdapterConfig::new(private, connector, f.prefix("address").expect("required"));
    cfg.require_allowed_ips = f.bool("require_allowed_ips").unwrap_or(false);
    let adapter = Adapter::new(cfg)?;
    ctx.log(&format!(
        "public key {}",
        base64_encode(adapter.public_key().as_bytes())
    ));

    let mut dial: Vec<(NoisePublicKey, SocketAddr)> = Vec::new();
    for p in f.tables("peer") {
        let key = NoisePublicKey::from(p.key("public_key").expect("required").0);
        match p.secret("preshared_key") {
            Some(psk) => {
                let psk = NoisePresharedKey::from(ctx.secret_key(psk)?.0);
                adapter.add_peer_with_psk(key, psk)?
            }
            None => adapter.add_peer(key),
        }
        let allowed = p.prefixes("allowed_ips");
        if p.has("allowed_ips") {
            adapter.set_allowed_ips(&key, allowed);
        }
        if let (Some(h), Some(k)) = (adapter.handler(), p.duration("keepalive")) {
            h.set_persistent_keepalive(&key, Some(k));
        }
        if let Some(ep) = p.str("endpoint") {
            let addr = ep
                .to_socket_addrs()
                .map_err(|e| error_at(p.pos_of("endpoint"), format!("{ep}: {e}")))?
                .next()
                .ok_or_else(|| error_at(p.pos_of("endpoint"), format!("{ep}: no address")))?;
            dial.push((key, addr));
        }
    }

    let listen = f
        .socket_addr("listen")
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let sock = UdpSocket::bind(listen)
        .map_err(|e| std::io::Error::new(e.kind(), format!("listen on UDP {listen}: {e}")))?;
    ctx.log(&format!("listening on UDP {}", sock.local_addr()?));
    adapter.spawn_serve(sock);
    for (key, addr) in dial {
        // `serve` registers the socket on its own thread; until it has,
        // a dial reports NotConnected.
        let deadline = crate::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match adapter.connect(&key, addr) {
                Ok(()) => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotConnected
                        && crate::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        ctx.log(&format!("handshake sent to {addr}"));
    }
    let closer = adapter.clone();
    let mut built = Built::bare(adapter);
    built.on_close.push(Box::new(move || {
        let _ = closer.close();
    }));
    Ok(built)
}
