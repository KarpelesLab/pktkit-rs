use super::codec::*;
use super::*;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

// --- Codecs -----------------------------------------------------------------

/// Every strict prefix of a message asks for more; the whole of it parses.
fn check_prefixes<T: std::fmt::Debug>(
    msg: &[u8],
    parse: impl Fn(&[u8]) -> io::Result<Option<(T, usize)>>,
) -> T {
    for n in 0..msg.len() {
        assert!(
            parse(&msg[..n]).unwrap().is_none(),
            "prefix of {n} bytes parsed"
        );
    }
    let mut longer = msg.to_vec();
    longer.extend_from_slice(b"trailing");
    let (v, used) = parse(&longer).unwrap().unwrap();
    assert_eq!(used, msg.len());
    v
}

#[test]
fn socks4_request_from_spec() {
    // The SOCKS4 protocol document's example: CONNECT 66.102.7.99:80 as
    // user "Fred".
    let msg = [
        0x04, 0x01, 0x00, 0x50, 0x42, 0x66, 0x07, 0x63, 0x46, 0x72, 0x65, 0x64, 0x00,
    ];
    let req = check_prefixes(&msg, Socks4Request::parse);
    assert_eq!(req.command, Command::CONNECT);
    assert_eq!(
        req.target,
        TargetAddr::Ip("66.102.7.99:80".parse().unwrap())
    );
    assert_eq!(req.user_id, b"Fred");
    let mut out = Vec::new();
    req.encode(&mut out).unwrap();
    assert_eq!(out, msg);
}

#[test]
fn socks4a_request_carries_a_hostname() {
    let mut msg = vec![0x04, 0x01, 0x00, 0x50, 0, 0, 0, 0xFF];
    msg.extend_from_slice(b"Fred\0example.com\0");
    let req = check_prefixes(&msg, Socks4Request::parse);
    assert_eq!(req.target, TargetAddr::Domain("example.com".into(), 80));
    assert_eq!(req.user_id, b"Fred");
    // 0.0.0.0 is a plain (if useless) address, not the 4a marker.
    let plain = [0x04, 0x01, 0x00, 0x50, 0, 0, 0, 0, 0];
    let (req, _) = Socks4Request::parse(&plain).unwrap().unwrap();
    assert_eq!(req.target, TargetAddr::Ip("0.0.0.0:80".parse().unwrap()));
}

#[test]
fn socks4_rejects_garbage() {
    assert!(Socks4Request::parse(&[0x05]).is_err());
    let mut long = vec![0x04, 0x01, 0, 80, 1, 2, 3, 4];
    long.extend(std::iter::repeat_n(b'a', 300));
    assert!(Socks4Request::parse(&long).is_err());
}

#[test]
fn socks4_reply_layout() {
    assert_eq!(
        encode_socks4_reply(true, "1.2.3.4:258".parse().unwrap()),
        [0, 0x5A, 1, 2, 1, 2, 3, 4]
    );
    assert_eq!(
        encode_socks4_reply(false, "0.0.0.0:0".parse().unwrap())[1],
        0x5B
    );
}

#[test]
fn socks5_greeting() {
    let methods = check_prefixes(&[5, 2, 0, 2], parse_greeting);
    assert_eq!(methods, [Method::NO_AUTH, Method::USER_PASS]);
    assert_eq!(encode_greeting(&methods), [5, 2, 0, 2]);
    assert!(parse_greeting(&[4, 1, 0]).is_err());
    assert!(parse_greeting(&[5, 0]).is_err());
}

#[test]
fn rfc1929_request() {
    let mut msg = vec![1, 5];
    msg.extend_from_slice(b"alice");
    msg.push(6);
    msg.extend_from_slice(b"secret");
    let creds = check_prefixes(&msg, UserPass::parse);
    assert_eq!(creds.username, b"alice");
    assert_eq!(creds.password, b"secret");
    let mut out = Vec::new();
    creds.encode(&mut out).unwrap();
    assert_eq!(out, msg);
    let dbg = format!("{creds:?}");
    assert!(dbg.contains("alice") && !dbg.contains("secret"), "{dbg}");
    assert_eq!(encode_user_pass_reply(true), [1, 0]);
    assert_eq!(encode_user_pass_reply(false), [1, 1]);
    assert!(UserPass::parse(&[5, 1, b'a', 1, b'b']).is_err());
}

#[test]
fn socks5_requests_for_each_address_type() {
    let v4 = [5, 1, 0, 1, 127, 0, 0, 1, 0x1F, 0x90];
    let req = check_prefixes(&v4, Socks5Request::parse);
    assert_eq!(req.command, Command::CONNECT);
    assert_eq!(
        req.target,
        TargetAddr::Ip("127.0.0.1:8080".parse().unwrap())
    );

    let mut v6 = vec![5, 3, 0, 4];
    v6.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    v6.extend_from_slice(&[0, 53]);
    let req = check_prefixes(&v6, Socks5Request::parse);
    assert_eq!(req.command, Command::UDP_ASSOCIATE);
    assert_eq!(
        req.target,
        TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap())
    );

    let mut dom = vec![5, 1, 0, 3, 11];
    dom.extend_from_slice(b"example.com");
    dom.extend_from_slice(&[1, 187]);
    let req = check_prefixes(&dom, Socks5Request::parse);
    assert_eq!(req.target, TargetAddr::Domain("example.com".into(), 443));

    for req in [&v4[..], &v6, &dom] {
        let (parsed, _) = Socks5Request::parse(req).unwrap().unwrap();
        let mut out = Vec::new();
        parsed.encode(&mut out).unwrap();
        assert_eq!(out, req);
    }
}

#[test]
fn socks5_request_errors() {
    let err = Socks5Request::parse(&[5, 1, 0, 9, 0, 0]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(Socks5Request::parse(&[5, 1, 1, 1]).is_err());
    assert!(Socks5Request::parse(&[5, 1, 0, 3, 0, 0, 80]).is_err());
    assert!(Socks5Request::parse(&[5, 1, 0, 3, 1, 0xC3, 0, 80]).is_err());
}

#[test]
fn socks5_reply_layout() {
    assert_eq!(
        encode_socks5_reply(Reply::SUCCEEDED, "10.0.0.2:4660".parse().unwrap()),
        [5, 0, 0, 1, 10, 0, 0, 2, 0x12, 0x34]
    );
    let r = encode_socks5_reply(Reply::CONNECTION_REFUSED, "[::1]:1".parse().unwrap());
    assert_eq!(r.len(), 4 + 16 + 2);
    assert_eq!(&r[..4], [5, 5, 0, 4]);
}

#[test]
fn udp_header() {
    let mut dgram = vec![0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
    dgram.extend_from_slice(b"payload");
    let (hdr, off) = UdpHeader::parse(&dgram).unwrap();
    assert_eq!(hdr.frag, 0);
    assert_eq!(hdr.target, TargetAddr::Ip("192.0.2.1:53".parse().unwrap()));
    assert_eq!(&dgram[off..], b"payload");
    let mut out = Vec::new();
    hdr.encode(&mut out).unwrap();
    assert_eq!(out, dgram[..off]);

    assert!(UdpHeader::parse(&dgram[..6]).is_err());
    assert!(UdpHeader::parse(&[1, 0, 0, 1, 1, 2, 3, 4, 0, 1]).is_err());
    let (frag, _) = UdpHeader::parse(&[0, 0, 3, 1, 1, 2, 3, 4, 0, 1]).unwrap();
    assert_eq!(frag.frag, 3);
}

#[test]
fn reply_codes_from_io_errors() {
    use io::ErrorKind as K;
    for (kind, want) in [
        (K::ConnectionRefused, Reply::CONNECTION_REFUSED),
        (K::NetworkUnreachable, Reply::NETWORK_UNREACHABLE),
        (K::HostUnreachable, Reply::HOST_UNREACHABLE),
        (K::TimedOut, Reply::HOST_UNREACHABLE),
        (K::NotFound, Reply::HOST_UNREACHABLE),
        (K::PermissionDenied, Reply::NOT_ALLOWED),
        (K::Other, Reply::GENERAL_FAILURE),
    ] {
        assert_eq!(Reply::from_io_error(&kind.into()), want, "{kind:?}");
    }
}

// --- End to end over loopback -----------------------------------------------

const T: Duration = Duration::from_secs(5);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// A TCP echo server that half-closes after its peer does.
fn echo_server() -> SocketAddr {
    let l = TcpListener::bind(loopback()).unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
                let _ = s.shutdown(Shutdown::Write);
            });
        }
    });
    addr
}

fn udp_echo_server() -> SocketAddr {
    let s = UdpSocket::bind(loopback()).unwrap();
    let addr = s.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let _ = s.send_to(&buf[..n], from);
        }
    });
    addr
}

fn closed_port() -> SocketAddr {
    let l = TcpListener::bind(loopback()).unwrap();
    l.local_addr().unwrap()
}

fn start_with(cfg: ServerConfig, dialer: Arc<dyn Dialer>) -> Arc<Server> {
    let server = Server::bind(cfg, dialer).unwrap();
    server.spawn().unwrap();
    server
}

fn start(cfg: ServerConfig) -> Arc<Server> {
    start_with(cfg, Arc::new(HostDialer))
}

fn cfg() -> ServerConfig {
    ServerConfig::new(loopback())
}

fn dial(server: &Server) -> TcpStream {
    let s = TcpStream::connect(server.local_addr()).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    s
}

fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).unwrap();
    buf
}

/// Read a SOCKS5 reply, returning its code and BND address.
fn read_reply5(s: &mut TcpStream) -> (u8, SocketAddr) {
    let head = read_n(s, 4);
    assert_eq!(head[0], 5);
    let len = match head[3] {
        1 => 4,
        4 => 16,
        t => panic!("unexpected ATYP {t}"),
    };
    let mut rest = vec![head[3]];
    rest.extend(read_n(s, len + 2));
    let (TargetAddr::Ip(addr), _) = TargetAddr::parse(&rest).unwrap().unwrap() else {
        unreachable!()
    };
    (head[1], addr)
}

/// Negotiate (with `auth` credentials if given) and send `cmd` for
/// `target`. Returns the stream and the reply.
fn socks5(
    server: &Server,
    auth: Option<(&str, &str)>,
    cmd: Command,
    target: TargetAddr,
) -> (TcpStream, u8, SocketAddr) {
    let mut s = dial(server);
    let method = if auth.is_some() {
        Method::USER_PASS
    } else {
        Method::NO_AUTH
    };
    s.write_all(&encode_greeting(&[method])).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, method.0]);
    if let Some((u, p)) = auth {
        let mut out = Vec::new();
        UserPass {
            username: u.into(),
            password: p.into(),
        }
        .encode(&mut out)
        .unwrap();
        s.write_all(&out).unwrap();
        assert_eq!(read_n(&mut s, 2), [1, 0]);
    }
    let mut out = Vec::new();
    Socks5Request {
        command: cmd,
        target,
    }
    .encode(&mut out)
    .unwrap();
    s.write_all(&out).unwrap();
    let (code, bound) = read_reply5(&mut s);
    (s, code, bound)
}

fn assert_echo(s: &mut TcpStream, msg: &[u8]) {
    s.write_all(msg).unwrap();
    assert_eq!(read_n(s, msg.len()), msg);
}

/// After a half-close the echo server closes too, and the proxy passes
/// that back as EOF.
fn assert_half_close(mut s: TcpStream) {
    s.write_all(b"last words").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"last words");
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + T;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// The server has dropped the connection: EOF or a reset, not a timeout.
fn assert_closed(s: &mut TcpStream) {
    let mut buf = [0u8; 16];
    match s.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("unexpected {n} bytes"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ),
            "{e}"
        ),
    }
}

#[test]
fn socks4_connect() {
    let echo = echo_server();
    let server = start(cfg());
    let mut s = dial(&server);
    let mut req = Vec::new();
    Socks4Request {
        command: Command::CONNECT,
        target: TargetAddr::Ip(echo),
        user_id: b"me".to_vec(),
    }
    .encode(&mut req)
    .unwrap();
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[..2], [0, SOCKS4_GRANTED]);
    assert_echo(&mut s, b"hello over socks4");
    assert_half_close(s);
}

#[test]
fn socks4a_resolves_localhost() {
    let echo = echo_server();
    let server = start(cfg());
    let mut s = dial(&server);
    let mut req = Vec::new();
    Socks4Request {
        command: Command::CONNECT,
        target: TargetAddr::Domain("localhost".into(), echo.port()),
        user_id: Vec::new(),
    }
    .encode(&mut req)
    .unwrap();
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[..2], [0, SOCKS4_GRANTED]);
    assert_echo(&mut s, b"4a");
}

#[test]
fn socks4_refusals() {
    let server = start(cfg());
    // Nothing listening.
    let mut s = dial(&server);
    let mut req = Vec::new();
    Socks4Request {
        command: Command::CONNECT,
        target: TargetAddr::Ip(closed_port()),
        user_id: Vec::new(),
    }
    .encode(&mut req)
    .unwrap();
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], SOCKS4_REJECTED);
    assert_closed(&mut s);

    // BIND is not offered.
    let mut s = dial(&server);
    req[1] = Command::BIND.0;
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], SOCKS4_REJECTED);

    // Nor is SOCKS4 at all once passwords are required.
    let server = start(cfg().credentials([("u", "p")]));
    let mut s = dial(&server);
    req[1] = Command::CONNECT.0;
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], SOCKS4_REJECTED);
}

#[test]
fn socks5_connect_no_auth() {
    let echo = echo_server();
    let server = start(cfg());
    let (mut s, code, bound) = socks5(&server, None, Command::CONNECT, echo.into());
    assert_eq!(code, 0);
    assert_eq!(bound.ip(), IpAddr::from(Ipv4Addr::LOCALHOST));
    assert_ne!(bound.port(), 0);
    assert_echo(&mut s, b"hello over socks5");
    assert_half_close(s);
}

#[test]
fn socks5_pipelined_request_and_data() {
    let echo = echo_server();
    let server = start(cfg());
    let mut s = dial(&server);
    // Greeting, request and the first data in one segment, as clients
    // that skip waiting for replies send them.
    let mut all = encode_greeting(&[Method::NO_AUTH]);
    Socks5Request {
        command: Command::CONNECT,
        target: echo.into(),
    }
    .encode(&mut all)
    .unwrap();
    all.extend_from_slice(b"early data");
    s.write_all(&all).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 0]);
    assert_eq!(read_reply5(&mut s).0, 0);
    assert_eq!(read_n(&mut s, 10), b"early data");
}

#[test]
fn socks5_user_pass() {
    let echo = echo_server();
    let server = start(cfg().credentials([("alice", "s3cret"), ("bob", "hunter2")]));
    let (mut s, code, _) = socks5(
        &server,
        Some(("bob", "hunter2")),
        Command::CONNECT,
        echo.into(),
    );
    assert_eq!(code, 0);
    assert_echo(&mut s, b"authenticated");

    // Wrong password: status 1, then the connection closes.
    let mut s = dial(&server);
    s.write_all(&[5, 1, 2]).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 2]);
    s.write_all(&[
        1, 5, b'a', b'l', b'i', b'c', b'e', 6, b'h', b'u', b'n', b't', b'e', b'r',
    ])
    .unwrap();
    assert_eq!(read_n(&mut s, 2), [1, 1]);
    assert_closed(&mut s);

    // Offering only NO AUTH when a password is required.
    let mut s = dial(&server);
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 0xFF]);
    assert_closed(&mut s);
}

#[test]
fn socks5_closure_auth() {
    let echo = echo_server();
    let server = start(cfg().auth(|u, p| u == b"x" && p.len() == 3));
    let (_, code, _) = socks5(&server, Some(("x", "abc")), Command::CONNECT, echo.into());
    assert_eq!(code, 0);
}

#[test]
fn socks5_refused_port() {
    let server = start(cfg());
    let (mut s, code, _) = socks5(&server, None, Command::CONNECT, closed_port().into());
    assert_eq!(Reply(code), Reply::CONNECTION_REFUSED);
    assert_closed(&mut s);
}

#[test]
fn socks5_bind_and_unknown_commands() {
    let server = start(cfg());
    let (_, code, _) = socks5(&server, None, Command::BIND, loopback().into());
    assert_eq!(Reply(code), Reply::COMMAND_NOT_SUPPORTED);
    let (_, code, _) = socks5(&server, None, Command(9), loopback().into());
    assert_eq!(Reply(code), Reply::COMMAND_NOT_SUPPORTED);

    let mut s = dial(&server);
    s.write_all(&[5, 1, 0, 5, 1, 0, 9, 1, 2, 3, 4, 0, 80])
        .unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 0]);
    assert_eq!(
        Reply(read_reply5(&mut s).0),
        Reply::ADDRESS_TYPE_NOT_SUPPORTED
    );

    let server = start(cfg().udp(false));
    let (_, code, _) = socks5(&server, None, Command::UDP_ASSOCIATE, loopback().into());
    assert_eq!(Reply(code), Reply::COMMAND_NOT_SUPPORTED);
}

#[test]
fn socks5_disabled_versions_are_dropped() {
    let server = start(cfg().socks5(false));
    let mut s = dial(&server);
    s.write_all(&[5, 1, 0]).unwrap();
    assert_closed(&mut s);
}

/// Wraps the host dialer and counts the names resolved through it.
struct CountingDialer(AtomicUsize);

impl Dialer for CountingDialer {
    fn dial_tcp(&self, addr: SocketAddr, timeout: Duration) -> io::Result<Box<dyn Stream>> {
        HostDialer.dial_tcp(addr, timeout)
    }
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if host == "localhost" {
            Ok(vec![Ipv4Addr::LOCALHOST.into()])
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, "no such name"))
        }
    }
    fn bind_udp(&self, local: IpAddr) -> io::Result<Box<dyn DatagramSocket>> {
        HostDialer.bind_udp(local)
    }
}

#[test]
fn names_resolve_through_the_dialer_unless_told_otherwise() {
    let echo = echo_server();
    let localhost = TargetAddr::Domain("localhost".into(), echo.port());

    let dialer = Arc::new(CountingDialer(AtomicUsize::new(0)));
    let server = start_with(cfg(), dialer.clone());
    let (mut s, code, _) = socks5(&server, None, Command::CONNECT, localhost.clone());
    assert_eq!(code, 0);
    assert_echo(&mut s, b"virtual name");
    assert_eq!(dialer.0.load(Ordering::SeqCst), 1);
    // A failed lookup reports the host unreachable.
    let (_, code, _) = socks5(
        &server,
        None,
        Command::CONNECT,
        TargetAddr::Domain("nowhere.invalid".into(), 1),
    );
    assert_eq!(Reply(code), Reply::HOST_UNREACHABLE);
    // An IP literal sent as a name needs no lookup.
    let (_, code, _) = socks5(
        &server,
        None,
        Command::CONNECT,
        TargetAddr::Domain("127.0.0.1".into(), echo.port()),
    );
    assert_eq!(code, 0);
    assert_eq!(dialer.0.load(Ordering::SeqCst), 2);

    let dialer = Arc::new(CountingDialer(AtomicUsize::new(0)));
    let server = start_with(cfg().resolve_on_host(true), dialer.clone());
    let (mut s, code, _) = socks5(&server, None, Command::CONNECT, localhost);
    assert_eq!(code, 0);
    assert_echo(&mut s, b"host name");
    assert_eq!(dialer.0.load(Ordering::SeqCst), 0);
}

fn udp_request(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    UdpHeader {
        frag: 0,
        target: target.into(),
    }
    .encode(&mut out)
    .unwrap();
    out.extend_from_slice(payload);
    out
}

fn udp_client() -> UdpSocket {
    let s = UdpSocket::bind(loopback()).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    s
}

/// The next datagram, or `None` on a timeout or ICMP refusal.
fn udp_recv(s: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = [0u8; 2048];
    match s.recv_from(&mut buf) {
        Ok((n, _)) => Some(buf[..n].to_vec()),
        Err(_) => None,
    }
}

#[test]
fn udp_associate_round_trip_and_teardown() {
    let echo = udp_echo_server();
    // The host's resolver may well put ::1 first for "localhost"; this one
    // answers with the echo server's address.
    let server = start_with(cfg(), Arc::new(CountingDialer(AtomicUsize::new(0))));
    let (ctrl, code, relay) = socks5(&server, None, Command::UDP_ASSOCIATE, loopback().into());
    assert_eq!(code, 0);
    assert_eq!(relay.ip(), IpAddr::from(Ipv4Addr::LOCALHOST));

    let client = udp_client();
    client.send_to(&udp_request(echo, b"ping"), relay).unwrap();
    let reply = udp_recv(&client).expect("no echo through the relay");
    let (hdr, off) = UdpHeader::parse(&reply).unwrap();
    assert_eq!(hdr.target, TargetAddr::Ip(echo));
    assert_eq!(&reply[off..], b"ping");

    // A fragment is dropped.
    let mut frag = udp_request(echo, b"frag");
    frag[2] = 1;
    client.send_to(&frag, relay).unwrap();
    assert_eq!(udp_recv(&client), None);

    // So is anything from another port once the client is pinned.
    let other = udp_client();
    other
        .send_to(&udp_request(echo, b"intruder"), relay)
        .unwrap();
    assert_eq!(udp_recv(&other), None);

    // A name resolves too.
    let named = {
        let mut out = Vec::new();
        UdpHeader {
            frag: 0,
            target: TargetAddr::Domain("localhost".into(), echo.port()),
        }
        .encode(&mut out)
        .unwrap();
        out.extend_from_slice(b"named");
        out
    };
    client.send_to(&named, relay).unwrap();
    let reply = udp_recv(&client).expect("no echo for a named target");
    assert!(reply.ends_with(b"named"));

    // Closing the control connection ends the association.
    drop(ctrl);
    wait_until("the association to end", || {
        server.active_connections() == 0
    });
    client.send_to(&udp_request(echo, b"late"), relay).unwrap();
    assert_eq!(udp_recv(&client), None);
}

#[test]
fn udp_associate_honours_the_announced_port() {
    let echo = udp_echo_server();
    let server = start(cfg());
    let client = udp_client();
    let stranger = udp_client();
    let announced = client.local_addr().unwrap();
    let (_ctrl, code, relay) = socks5(&server, None, Command::UDP_ASSOCIATE, announced.into());
    assert_eq!(code, 0);
    stranger
        .send_to(&udp_request(echo, b"nope"), relay)
        .unwrap();
    assert_eq!(udp_recv(&stranger), None);
    client.send_to(&udp_request(echo, b"yes"), relay).unwrap();
    assert!(udp_recv(&client).unwrap().ends_with(b"yes"));
}

/// A UDP echo that appends the sender's address, as `|addr`.
fn udp_who_server() -> SocketAddr {
    udp_who_server_at(loopback())
}

fn udp_who_server_at(at: SocketAddr) -> SocketAddr {
    let s = UdpSocket::bind(at).unwrap();
    let addr = s.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let _ = s.send_to(&who_reply(&buf[..n], from), from);
        }
    });
    addr
}

fn who_reply(payload: &[u8], from: SocketAddr) -> Vec<u8> {
    let mut out = payload.to_vec();
    out.extend_from_slice(format!("|{from}").as_bytes());
    out
}

/// Send `payload` to `target` through the relay; return who the target
/// says sent it, after checking the reply's header names `target`.
fn relayed_source(
    client: &UdpSocket,
    relay: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> SocketAddr {
    client
        .send_to(&udp_request(target, payload), relay)
        .unwrap();
    let reply = udp_recv(client).expect("no answer through the relay");
    // ATYP: an IPv4 sender must not come back as an IPv4-mapped address.
    assert_eq!(reply[3], if target.is_ipv4() { 1 } else { 4 });
    let (hdr, off) = UdpHeader::parse(&reply).unwrap();
    assert_eq!(hdr.target, TargetAddr::Ip(target));
    let body = std::str::from_utf8(&reply[off..]).unwrap();
    let (echo, from) = body.split_once('|').unwrap();
    assert_eq!(echo.as_bytes(), payload);
    from.parse().unwrap()
}

/// Every destination of one association sees one source port, and only
/// destinations the client has sent to get through to it.
#[test]
fn udp_associate_relays_from_one_socket() {
    let (one, two) = (udp_who_server(), udp_who_server());
    let server = start(cfg());
    let (_ctrl, code, relay) = socks5(&server, None, Command::UDP_ASSOCIATE, loopback().into());
    assert_eq!(code, 0);
    let client = udp_client();
    let from_one = relayed_source(&client, relay, one, b"first");
    let from_two = relayed_source(&client, relay, two, b"second");
    assert_eq!(from_one, from_two);
    assert_eq!(relayed_source(&client, relay, one, b"again"), from_one);

    // A stranger who learns the outbound port cannot reach the client...
    let stranger = udp_client();
    stranger.send_to(b"unsolicited", from_one).unwrap();
    assert_eq!(udp_recv(&client), None);
    // ...until the client sends to it.
    let target = stranger.local_addr().unwrap();
    client
        .send_to(&udp_request(target, b"hello"), relay)
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, outbound) = stranger.recv_from(&mut buf).unwrap();
    assert_eq!((&buf[..n], outbound), (&b"hello"[..], from_one));
    stranger.send_to(b"welcome", outbound).unwrap();
    let reply = udp_recv(&client).expect("no reply from a destination");
    let (hdr, off) = UdpHeader::parse(&reply).unwrap();
    assert_eq!(hdr.target, TargetAddr::Ip(target));
    assert_eq!(&reply[off..], b"welcome");
}

/// Whether the host dialer should find a dual-stack socket here, or `None`
/// where IPv6 loopback is unavailable.
fn host_dual_stack_expected() -> Option<bool> {
    UdpSocket::bind("[::1]:0").ok()?;
    if cfg!(target_os = "linux") {
        // The default, unless the administrator turned it off.
        let v6only = std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only").ok()?;
        Some(v6only.trim() == "0")
    } else if cfg!(target_os = "macos") {
        Some(true)
    } else {
        // Windows and the BSDs make IPv6 sockets IPv6-only by default.
        Some(false)
    }
}

/// With the host dialer, an association sending to IPv4 and IPv6 loopback
/// shows one source port where the OS has dual-stack sockets, and replies
/// carry each sender's own family either way.
#[test]
fn udp_associate_host_dialer_across_families() {
    let Some(dual) = host_dual_stack_expected() else {
        eprintln!("no IPv6 loopback; skipped");
        return;
    };
    let sock = HostDialer.bind_udp_dual();
    assert_eq!(sock.is_some(), dual);
    if let Some(sock) = sock {
        // It speaks plain IPv4, both ways.
        let peer = udp_client();
        sock.send_to(b"v4", peer.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 8];
        let (n, from) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"v4");
        peer.send_to(b"back", from).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (n, back) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(
            (&buf[..n], back),
            (&b"back"[..], peer.local_addr().unwrap())
        );
    }

    let v4 = udp_who_server();
    let v6 = udp_who_server_at("[::1]:0".parse().unwrap());
    let server = start(cfg());
    let (_ctrl, code, relay) = socks5(&server, None, Command::UDP_ASSOCIATE, loopback().into());
    assert_eq!(code, 0);
    let client = udp_client();
    let from_v4 = relayed_source(&client, relay, v4, b"over v4");
    let from_v6 = relayed_source(&client, relay, v6, b"over v6");
    assert_eq!(from_v4.ip(), IpAddr::from(Ipv4Addr::LOCALHOST));
    assert_eq!(from_v6.ip(), "::1".parse::<IpAddr>().unwrap());
    if dual {
        assert_eq!(from_v4.port(), from_v6.port());
    }
    assert_eq!(relayed_source(&client, relay, v4, b"again"), from_v4);
}

#[test]
fn close_stops_everything() {
    let echo = echo_server();
    let server = start(cfg());
    let addr = server.local_addr();
    let (mut s, code, _) = socks5(&server, None, Command::CONNECT, echo.into());
    assert_eq!(code, 0);
    assert_echo(&mut s, b"before close");
    server.close();
    assert!(TcpStream::connect(addr).is_err());
    assert_closed(&mut s);
    wait_until("connections to wind down", || {
        server.active_connections() == 0
    });
    assert!(server.spawn().is_err());
}

#[test]
fn drop_closes() {
    let server = start(cfg());
    let addr = server.local_addr();
    drop(server);
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn serve_blocks_until_closed() {
    let server = Server::bind(cfg(), Arc::new(HostDialer)).unwrap();
    let echo = echo_server();
    let s2 = server.clone();
    let t = thread::spawn(move || s2.serve());
    let (mut s, code, _) = socks5(&server, None, Command::CONNECT, echo.into());
    assert_eq!(code, 0);
    assert_echo(&mut s, b"served");
    assert_eq!(
        server.serve().unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    server.close();
    t.join().unwrap().unwrap();
}

#[test]
fn max_connections() {
    let server = start(cfg().max_connections(1));
    let _first = dial(&server);
    wait_until("the first connection", || server.active_connections() == 1);
    let mut second = dial(&server);
    assert_closed(&mut second);
}

#[test]
fn idle_and_handshake_timeouts() {
    let echo = echo_server();
    let server = start(
        cfg()
            .idle_timeout(Some(Duration::from_millis(300)))
            .handshake_timeout(Duration::from_millis(300)),
    );
    let (mut s, code, _) = socks5(&server, None, Command::CONNECT, echo.into());
    assert_eq!(code, 0);
    let started = Instant::now();
    assert_closed(&mut s);
    assert!(started.elapsed() < Duration::from_secs(3));

    // A client that never finishes negotiating is dropped too.
    let mut s = dial(&server);
    s.write_all(&[5]).unwrap();
    assert_closed(&mut s);
}

#[test]
fn debug_hides_credentials() {
    let cfg = cfg().credentials([("alice", "s3cret")]);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("s3cret") && !dbg.contains("alice"), "{dbg}");
}

// --- Through a virtual network ----------------------------------------------

#[cfg(feature = "vclient")]
#[test]
fn connect_through_vclient() {
    use crate::vclient::{Client, ClientConfig};
    // `near` is the proxy's way in; `far` is a host on the virtual network
    // running an echo service, reachable only through `near`.
    let near = Client::new(ClientConfig::default().prefix("10.0.0.1/24".parse().unwrap()));
    let far = Client::new(ClientConfig::default().prefix("10.0.0.2/24".parse().unwrap()));
    crate::connect_l3(near.clone(), far.clone());
    let listener = far.listen_tcp(7).unwrap();
    thread::spawn(move || {
        while let Ok(conn) = listener.accept() {
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if conn.write(&buf[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
                let _ = conn.close();
            });
        }
    });

    let server = start_with(cfg(), near.clone());
    let target: SocketAddr = "10.0.0.2:7".parse().unwrap();
    let (mut s, code, bound) = socks5(&server, None, Command::CONNECT, target.into());
    assert_eq!(code, 0);
    assert_eq!(bound.ip(), "10.0.0.1".parse::<IpAddr>().unwrap());
    let big: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let mut writer = s.try_clone().unwrap();
    let send = big.clone();
    let w = thread::spawn(move || writer.write_all(&send).unwrap());
    assert_eq!(read_n(&mut s, big.len()), big);
    w.join().unwrap();
    assert_half_close(s);

    // Nothing listens on port 8 of the virtual host: it resets the SYN.
    let (_, code, _) = socks5(
        &server,
        None,
        Command::CONNECT,
        "10.0.0.2:8".parse::<SocketAddr>().unwrap().into(),
    );
    assert_eq!(Reply(code), Reply::CONNECTION_REFUSED);
}

/// UDP ASSOCIATE into a virtual network: a host client, the proxy, vclient
/// `near`, and on the far side vclient `far` running UDP echoes on two
/// ports. Both see the association's datagrams come from one port.
#[cfg(feature = "vclient")]
#[test]
fn udp_associate_through_vclient() {
    use crate::vclient::{Client, ClientConfig};
    let near = Client::new(ClientConfig::default().prefix("10.0.0.1/24".parse().unwrap()));
    let far = Client::new(ClientConfig::default().prefix("10.0.0.2/24".parse().unwrap()));
    crate::connect_l3(near.clone(), far.clone());
    for port in [7, 8] {
        let sock = far.bind_udp(port).unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&who_reply(&buf[..n], from), from);
            }
        });
    }

    let server = start_with(cfg(), near.clone());
    let (_ctrl, code, relay) = socks5(&server, None, Command::UDP_ASSOCIATE, loopback().into());
    assert_eq!(code, 0);
    let client = udp_client();
    let seven: SocketAddr = "10.0.0.2:7".parse().unwrap();
    let eight: SocketAddr = "10.0.0.2:8".parse().unwrap();
    let from_seven = relayed_source(&client, relay, seven, b"to seven");
    let from_eight = relayed_source(&client, relay, eight, b"to eight");
    assert_eq!(from_seven.ip(), "10.0.0.1".parse::<IpAddr>().unwrap());
    assert_eq!(from_seven, from_eight);

    // A virtual host the client never sent to cannot reach it.
    let stranger = far.bind_udp(9).unwrap();
    stranger.send_to(b"unsolicited", from_seven).unwrap();
    assert_eq!(udp_recv(&client), None);

    // An address that is not the client's own is refused as a bind.
    assert!(Dialer::bind_udp(&*near, "10.0.0.9".parse().unwrap()).is_err());
    assert!(Dialer::bind_udp(&*near, "10.0.0.1".parse().unwrap()).is_ok());
}

/// Through vclient, one association sending to an IPv4 and an IPv6
/// destination shows both the same source port, and each reply carries its
/// sender's family.
#[cfg(feature = "vclient")]
#[test]
fn udp_associate_through_vclient_across_families() {
    use crate::vclient::{Client, ClientConfig};
    let client_at = |v4: &str, v6: &str| {
        Client::new(
            ClientConfig::default()
                .prefix(v4.parse().unwrap())
                .secondary_prefix(v6.parse().unwrap()),
        )
    };
    let near = client_at("10.0.0.1/24", "fd00::1/64");
    let far = client_at("10.0.0.2/24", "fd00::2/64");
    crate::connect_l3(near.clone(), far.clone());
    let sock = far.bind_udp(7).unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&who_reply(&buf[..n], from), from);
        }
    });

    let server = start_with(cfg(), near.clone());
    let (_ctrl, code, relay) = socks5(&server, None, Command::UDP_ASSOCIATE, loopback().into());
    assert_eq!(code, 0);
    let client = udp_client();
    let v4: SocketAddr = "10.0.0.2:7".parse().unwrap();
    let v6: SocketAddr = "[fd00::2]:7".parse().unwrap();
    let from_v4 = relayed_source(&client, relay, v4, b"over v4");
    let from_v6 = relayed_source(&client, relay, v6, b"over v6");
    assert_eq!(from_v4.ip(), "10.0.0.1".parse::<IpAddr>().unwrap());
    assert_eq!(from_v6.ip(), "fd00::1".parse::<IpAddr>().unwrap());
    assert_eq!(from_v4.port(), from_v6.port());
    assert_eq!(relayed_source(&client, relay, v6, b"again"), from_v6);
    assert_eq!(relayed_source(&client, relay, v4, b"again"), from_v4);
}
