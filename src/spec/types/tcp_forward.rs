//! `tcp-forward` service: accept TCP connections on the host and carry each
//! one into the virtual network, dialed from a `vclient`.

use super::{Section, Shape, TypeInfo, no_check};
use crate::spec::schema::{Field, Kind, Want};

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "tcp-forward",
    section: Section::Service,
    summary: "host TCP listener; each connection is dialed onward from a vclient",
    fields: &[
        Field::req(
            "listen",
            Kind::SocketAddr,
            "host address to accept on, e.g. \"127.0.0.1:8080\"",
        ),
        Field::req(
            "via",
            Kind::Ref(Want::Type("vclient")),
            "the vclient that dials the target",
        ),
        Field::req(
            "target",
            Kind::SocketAddr,
            "where to dial in the virtual network, e.g. \"10.0.0.5:80\"",
        ),
        Field::opt(
            "connect_timeout",
            Kind::Duration,
            "how long a dial may take (default 10s)",
        ),
    ],
    shape: |_| Shape::NONE,
    check: no_check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &crate::spec::schema::Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::spec::build::Built;
    use crate::vclient::Client;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let client: Arc<Client> = ctx.object(f.endpoint("via").expect("required"))?;
    let target = f.socket_addr("target").expect("required");
    let timeout = f
        .duration("connect_timeout")
        .unwrap_or(Duration::from_secs(10));
    let listen = f.socket_addr("listen").expect("required");
    let listener = TcpListener::bind(listen)
        .map_err(|e| std::io::Error::new(e.kind(), format!("listen on {listen}: {e}")))?;
    let local = listener.local_addr()?;
    ctx.log(&format!("forwarding {local} to {target}"));
    let stop = Arc::new(AtomicBool::new(false));

    let accept = listener.try_clone()?;
    let stop_accept = stop.clone();
    let name = ctx.name.to_string();
    std::thread::Builder::new()
        .name(format!("pktkit-{name}"))
        .spawn(move || {
            for host in accept.incoming() {
                if stop_accept.load(Ordering::Acquire) {
                    return;
                }
                let Ok(host) = host else { continue };
                let client = client.clone();
                let name = name.clone();
                // Dial on the connection's own thread: a slow target must
                // not hold up the next accept.
                let _ = std::thread::Builder::new()
                    .name(format!("pktkit-{name}-conn"))
                    .spawn(move || {
                        if let Err(e) = relay(&client, host, target, timeout) {
                            eprintln!("pktkit: {name}: {target}: {e}");
                        }
                    });
            }
        })?;

    let mut built = Built::bare(Arc::new(listener));
    built.on_close.push(Box::new(move || {
        stop.store(true, Ordering::Release);
        // Wake the accept loop so that it sees `stop`.
        let _ = TcpStream::connect(local);
    }));
    return Ok(built);

    fn relay(
        client: &Client,
        host: TcpStream,
        target: std::net::SocketAddr,
        timeout: Duration,
    ) -> crate::Result<()> {
        use std::io::{Read, Write};
        let conn = Arc::new(client.dial_tcp_timeout(target, timeout)?);
        let (up_conn, mut up_host) = (conn.clone(), host.try_clone()?);
        let up = std::thread::Builder::new().spawn(move || {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = match up_host.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut off = 0;
                while off < n {
                    match up_conn.write(&buf[off..n]) {
                        Ok(w) => off += w,
                        Err(_) => {
                            let _ = up_host.shutdown(Shutdown::Both);
                            return;
                        }
                    }
                }
            }
            let _ = up_conn.close();
        })?;
        let mut host = host;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if host.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = host.shutdown(Shutdown::Both);
        let _ = conn.close();
        let _ = up.join();
        Ok(())
    }
}
