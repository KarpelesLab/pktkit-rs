//! `socks5` service: a SOCKS5 (and SOCKS4/4a) proxy on a host port whose
//! connections are dialed, and names resolved, from a `vclient`.

use super::{Section, Shape, TypeInfo};
use crate::spec::schema::{Field, Fields, Kind, Want};
use crate::spec::toml::error_at;

const USER: &[Field] = &[
    Field::req("username", Kind::Str, "user name"),
    Field::req("password", Kind::Secret, "password"),
];

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "socks5",
    section: Section::Service,
    summary: "SOCKS5/4 proxy on a host port; connections are dialed from a vclient",
    fields: &[
        Field::req(
            "listen",
            Kind::SocketAddr,
            "host address to accept on, e.g. \"127.0.0.1:1080\"",
        ),
        Field::req(
            "via",
            Kind::Ref(Want::Type("vclient")),
            "the vclient that dials out and resolves names",
        ),
        Field::opt(
            "users",
            Kind::Tables(USER),
            "require a login: [[service.users]] username, password",
        ),
        Field::opt(
            "socks4",
            Kind::Bool,
            "accept SOCKS4/4a too (default true; never with `users`)",
        ),
        Field::opt(
            "udp",
            Kind::Bool,
            "serve SOCKS5 UDP ASSOCIATE (default true)",
        ),
        Field::opt(
            "udp_addr",
            Kind::Ip,
            "host address the UDP relay binds and announces",
        ),
        Field::opt(
            "resolve_on_host",
            Kind::Bool,
            "resolve names with the host's resolver, not the vclient's DNS",
        ),
        Field::opt(
            "connect_timeout",
            Kind::Duration,
            "how long a dial may take (default 10s)",
        ),
        Field::opt(
            "idle_timeout",
            Kind::Duration,
            "close a relay idle this long (default 5m; \"0s\" never)",
        ),
        Field::opt(
            "max_connections",
            Kind::Int {
                min: 1,
                max: 1 << 20,
            },
            "client connections served at once (default 1024)",
        ),
    ],
    shape: |_| Shape::NONE,
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn check(f: &Fields) -> crate::Result<()> {
    if f.has("users") && f.tables("users").is_empty() {
        return Err(error_at(f.pos_of("users"), "`users` lists nobody"));
    }
    for u in f.tables("users") {
        if u.str("username") == Some("") {
            return Err(error_at(u.pos_of("username"), "`username` is empty"));
        }
    }
    if f.has("users") && f.bool("socks4") == Some(true) {
        return Err(error_at(
            f.pos_of("socks4"),
            "SOCKS4 has no passwords: it cannot be offered with `users`",
        ));
    }
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::socks::{Server, ServerConfig};
    use crate::spec::build::Built;
    use crate::vclient::Client;
    use std::sync::Arc;

    let client: Arc<Client> = ctx.object(f.endpoint("via").expect("required"))?;
    let listen = f.socket_addr("listen").expect("required");
    let mut cfg = ServerConfig::new(listen);
    let users: Vec<(String, String)> = f
        .tables("users")
        .iter()
        .map(|u| {
            let password = ctx.secret(u.secret("password").expect("required"))?;
            Ok((
                u.str("username").expect("required").to_string(),
                password.as_str().to_string(),
            ))
        })
        .collect::<crate::Result<_>>()?;
    if !users.is_empty() {
        cfg = cfg.credentials(users).socks4(false);
    }
    if let Some(b) = f.bool("socks4") {
        cfg = cfg.socks4(b);
    }
    if let Some(b) = f.bool("udp") {
        cfg = cfg.udp(b);
    }
    if let Some(a) = f.ip("udp_addr") {
        cfg = cfg.udp_addr(a);
    }
    if let Some(b) = f.bool("resolve_on_host") {
        cfg = cfg.resolve_on_host(b);
    }
    if let Some(d) = f.duration("connect_timeout") {
        cfg = cfg.connect_timeout(d);
    }
    if let Some(d) = f.duration("idle_timeout") {
        cfg = cfg.idle_timeout((!d.is_zero()).then_some(d));
    }
    if let Some(n) = f.int("max_connections") {
        cfg = cfg.max_connections(n as usize);
    }
    let auth = if f.has("users") {
        ", login required"
    } else {
        ""
    };
    let server = Server::bind(cfg, client)
        .map_err(|e| std::io::Error::new(e.kind(), format!("listen on {listen}: {e}")))?;
    server.spawn()?;
    ctx.log(&format!("SOCKS proxy on {}{auth}", server.local_addr()));
    let mut built = Built::bare(server.clone());
    built.on_close.push(Box::new(move || server.close()));
    Ok(built)
}

#[cfg(test)]
mod tests {
    use crate::spec::Spec;

    const HOST: &str = "[[device]]\nname = 'h'\ntype = 'vclient'\naddress = '10.0.0.2/24'\n";

    fn err(src: &str) -> String {
        match Spec::parse(src) {
            Ok(s) => panic!("expected an error, got:\n{s}\n---\n{src}"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn parses_and_checks() {
        let svc =
            "[[service]]\nname = 's'\ntype = 'socks5'\nlisten = '127.0.0.1:1080'\nvia = 'h'\n";
        Spec::parse(&format!(
            "{HOST}{svc}udp = false\nresolve_on_host = true\nidle_timeout = '0s'\n\
             [[service.users]]\nusername = 'me'\npassword = 'pw'\n"
        ))
        .unwrap();
        let e = err(&format!("{HOST}{svc}user = []\n"));
        assert!(e.contains("did you mean `users`?"), "{e}");
        let e = err(&format!("{HOST}{svc}users = []\n"));
        assert!(e.contains("`users` lists nobody"), "{e}");
        let e = err(&format!("{HOST}{svc}[[service.users]]\nusername = 'me'\n"));
        assert!(e.contains("missing the required key `password`"), "{e}");
        let e = err(&format!(
            "{HOST}{svc}socks4 = true\n[[service.users]]\nusername = 'me'\npassword = 'pw'\n"
        ));
        assert!(e.contains("SOCKS4 has no passwords"), "{e}");
        let e = err(&format!(
            "{HOST}[[service]]\nname = 's'\ntype = 'socks5'\nvia = 'h'\n"
        ));
        assert!(e.contains("missing the required key `listen`"), "{e}");
        let e = err(
            "[[device]]\nname = 'lan'\ntype = 'l2hub'\n[[service]]\nname = 's'\n\
             type = 'socks5'\nlisten = '127.0.0.1:0'\nvia = 'lan'\n",
        );
        assert!(e.contains("must be a `vclient` device"), "{e}");
    }

    /// A login is enforced: the wrong password is refused at negotiation.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn builds_with_users() {
        use std::io::{Read, Write};
        let src = format!(
            "{HOST}[[service]]\nname = 's'\ntype = 'socks5'\nlisten = '127.0.0.1:0'\nvia = 'h'\n\
             [[service.users]]\nusername = 'me'\npassword = 'pw'\n"
        );
        let mut topo = Spec::parse(&src).unwrap().build().unwrap();
        let server: std::sync::Arc<crate::socks::Server> = topo.get("s").unwrap();
        let mut s = std::net::TcpStream::connect(server.local_addr()).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        s.write_all(&[5, 1, 2]).unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [5, 2]);
        s.write_all(&[1, 2, b'm', b'e', 3, b'b', b'a', b'd'])
            .unwrap();
        s.read_exact(&mut m).unwrap();
        assert_eq!(m[0], 1);
        assert_ne!(m[1], 0);
        topo.close();
    }
}
