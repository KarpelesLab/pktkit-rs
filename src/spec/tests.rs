use super::*;
use std::io;

fn err(src: &str) -> String {
    match Spec::parse(src) {
        Ok(s) => panic!("expected an error, got:\n{s}\n---\n{src}"),
        Err(e) => {
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
            e.to_string()
        }
    }
}

fn ok(src: &str) -> Spec {
    Spec::parse(src).unwrap_or_else(|e| panic!("{e}\n---\n{src}"))
}

/// The hub types are core, so a spec naming only them parses with nothing
/// but `spec` enabled.
#[test]
fn core_types_parse_without_device_features() {
    let s = ok("[[device]]\nname = 'lan'\ntype = 'l2hub'\n\n\
                [[device]]\nname = 'core'\ntype = 'l3hub'\n");
    let text = s.to_string();
    assert!(text.contains("lan") && text.contains("core"), "{text}");
}

/// The runnable example shipped in `examples/topology/`.
#[cfg(all(feature = "slirp", feature = "vclient"))]
const SLIRP_EXAMPLE: &str = include_str!("../../examples/topology/vclient-slirp.toml");

#[test]
fn top_level_and_sections() {
    assert!(
        err("[[devices]]\nname = 'a'\ntype = 'l2hub'\n")
            .contains("1:3: unknown top-level key `devices`; did you mean `[[device]]`?")
    );
    assert!(err("[device]\nname = 'a'\n").contains("must be an array of tables"));
    assert!(
        err("[[device]]\ntype = 'l2hub'\n")
            .contains("1:1: device is missing the required key `name`")
    );
    assert!(err("[[device]]\nname = 'a'\n").contains("missing the required key `type`"));
    assert!(err("[[device]]\nname = 'a.b'\ntype = 'l2hub'\n").contains("2:8: device name \"a.b\""));
    assert!(err("[[device]]\nname = 1\ntype = 'l2hub'\n").contains("`name` must be a string"));
}

#[test]
fn unknown_types() {
    assert!(
        err("[[device]]\nname = 'a'\ntype = 'l2hb'\n")
            .contains("3:8: unknown type `l2hb`; did you mean `l2hub`?")
    );
    assert!(err("[[device]]\nname = 'a'\ntype = 'zzzzzz'\n").contains("(known: "));
    #[cfg(feature = "vclient")]
    assert!(
        err("[[device]]\nname = 'a'\ntype = 'tcp-forward'\n")
            .contains("is a service type; declare it under `[[service]]`")
    );
    assert!(
        err("[[service]]\nname = 'a'\ntype = 'l2hub'\n")
            .contains("is a device type; declare it under `[[device]]`")
    );
}

#[test]
fn unknown_keys_suggest() {
    let e = err("[[device]]\nname = 'a'\ntype = 'l3hub'\ndefault_rout = 'x'\n");
    assert!(
        e.contains(
            "4:1: unknown key `default_rout` in device `a` (l3hub); did you mean `default_route`?"
        ),
        "{e}"
    );
    let e = err("[[device]]\nname = 'a'\ntype = 'l2hub'\nqqqqqqqq = 1\n");
    assert!(e.contains("(expected one of: max_forward_depth)"), "{e}");
}

#[test]
fn value_kinds() {
    let e = err("[[device]]\nname = 'a'\ntype = 'l2hub'\nmax_forward_depth = 'x'\n");
    assert!(
        e.contains("4:21: `max_forward_depth` must be an integer, not a string"),
        "{e}"
    );
    let e = err("[[device]]\nname = 'a'\ntype = 'l2hub'\nmax_forward_depth = 0\n");
    assert!(e.contains("must be between 1 and 1024, not 0"), "{e}");
    let e = err("[[device]]\nname = 'a'\ntype = 'l3hub'\nicmp_source = '1.2.3'\n");
    assert!(
        e.contains("4:15: `icmp_source`: invalid IP address \"1.2.3\""),
        "{e}"
    );
}

#[test]
fn duplicate_names() {
    let e = err("[[device]]\nname = 'a'\ntype = 'l2hub'\n[[device]]\nname = 'a'\ntype = 'l3hub'\n");
    assert!(
        e.contains("5:8: duplicate name `a` (first used at 1:1)"),
        "{e}"
    );
}

#[test]
fn durations_and_base64() {
    use super::schema::{base64_decode, base64_encode, parse_duration};
    use std::time::Duration;
    assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
    assert_eq!(parse_duration("1.5s").unwrap(), Duration::from_millis(1500));
    assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
    assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
    assert_eq!(parse_duration("10us").unwrap(), Duration::from_micros(10));
    assert!(parse_duration("10").is_err());
    assert!(parse_duration("10d").is_err());
    assert!(parse_duration("ms").is_err());

    for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
        assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
    }
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert!(base64_decode("Zm8").is_err());
    assert!(base64_decode("Zm=v").is_err());
    assert!(base64_decode("Zm!v").is_err());
    assert!(base64_decode("Zg==Zm9v").is_err());
}

#[test]
fn did_you_mean() {
    use super::schema::did_you_mean;
    assert_eq!(
        did_you_mean("conect", ["connect", "address"]),
        Some("connect")
    );
    assert_eq!(
        did_you_mean("ADDRESS", ["connect", "address"]),
        Some("address")
    );
    assert_eq!(did_you_mean("xyz", ["connect", "address"]), None);
}

#[cfg(all(feature = "slirp", feature = "vclient"))]
mod graph {
    use super::*;

    #[test]
    fn example_parses() {
        let s = ok(SLIRP_EXAMPLE);
        let shown = s.to_string();
        assert!(shown.contains("client -> inet: joins L3 hub"), "{shown}");
        assert_eq!(s.device_names().collect::<Vec<_>>(), ["inet", "client"]);
    }

    #[test]
    fn dangling_references() {
        let e = err(
            "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                     [[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.2/24'\nconnect = 'inte'\n",
        );
        assert!(
            e.contains("9:11: no device named `inte`; did you mean `inet`?"),
            "{e}"
        );
        let e = err(
            "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                     [[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.2/24'\nconnect = 'inet.devic'\n",
        );
        assert!(
            e.contains("has no port `devic`; did you mean `inet.device`?"),
            "{e}"
        );
        let e = err(
            "[[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.2/24'\nconnect = 'c'\n",
        );
        assert!(e.contains("cannot reference itself"), "{e}");
    }

    #[test]
    fn single_devices_link_once() {
        let e = err(
            "[[device]]\nname = 'a'\ntype = 'vclient'\naddress = '10.0.0.1/24'\n\
                     [[device]]\nname = 'b'\ntype = 'vclient'\naddress = '10.0.0.2/24'\nconnect = 'a'\n\
                     [[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.3/24'\nconnect = 'a'\n",
        );
        assert!(
            e.contains("14:11: `a` is a single L3 device and is already used (the target of `b`'s connect at 9:11)"),
            "{e}"
        );
        assert!(e.contains("Join them through an l3hub instead"), "{e}");
    }

    #[test]
    fn service_references() {
        let e = err(
            "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                     [[service]]\nname = 'f'\ntype = 'tcp-forward'\nlisten = '127.0.0.1:0'\n\
                     via = 'inet'\ntarget = '10.0.0.1:80'\n",
        );
        assert!(
            e.contains("`inet` must be a `vclient` device; it is a `slirp`"),
            "{e}"
        );
    }

    #[test]
    fn layers() {
        // An L2 device cannot join an L3 hub, and the error points at the
        // stack's L3 port instead.
        #[cfg(feature = "dhcp")]
        {
            let e = err(
                "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                         [[device]]\nname = 'd'\ntype = 'dhcp'\naddress = '10.0.0.1/24'\n\
                         range_start = '10.0.0.10'\nrange_end = '10.0.0.20'\nconnect = 'inet'\n",
            );
            assert!(e.contains("layer mismatch: `d` is an L2 device"), "{e}");
            assert!(e.contains("`inet.device` (L3 device)"), "{e}");
        }
        // L3 to an L2 hub: an implicit adapter.
        let s = ok("[[device]]\nname = 'lan'\ntype = 'l2hub'\n\
                    [[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.2/24'\n\
                    gateway = '10.0.0.1'\nconnect = 'lan'\n");
        assert!(
            s.to_string()
                .contains("c -> lan: joins L2 hub through an implicit l2adapter")
        );
        // A hub as a dependency where a single device is wanted.
        let e = err("[[device]]\nname = 'lan'\ntype = 'l3hub'\n\
                     [[device]]\nname = 'h'\ntype = 'l3hub'\ndefault_route = 'lan'\n");
        assert!(
            e.contains("needs an L3 device here, and `lan` is an L3 hub"),
            "{e}"
        );
    }

    #[test]
    fn wraps_inherit_and_consume() {
        #[cfg(feature = "pcap")]
        {
            let s = ok(
                "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                        [[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.2/24'\n\
                        [[device]]\nname = 'cap'\ntype = 'pcap'\nwrap = 'c'\nfile = 'x.pcap'\nconnect = 'inet'\n",
            );
            let shown = s.to_string();
            assert!(shown.contains("cap -> inet: joins L3 hub"), "{shown}");
            assert!(shown.contains("wraps c"), "{shown}");
            // Wrapping is built first, whatever the declaration order.
            let names: Vec<_> = s.device_names().collect();
            assert!(names.iter().position(|n| *n == "c") < names.iter().position(|n| *n == "cap"));
            // The wrapped device is used up: it cannot link as well.
            let e = err(
                "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                         [[device]]\nname = 'c'\ntype = 'vclient'\naddress = '10.0.0.2/24'\nconnect = 'inet'\n\
                         [[device]]\nname = 'cap'\ntype = 'pcap'\nwrap = 'c'\nfile = 'x.pcap'\n",
            );
            assert!(
                e.contains("`c` is a single L3 device and is already used"),
                "{e}"
            );
            // Hubs cannot be wrapped.
            let e = err(
                "[[device]]\nname = 'inet'\ntype = 'slirp'\naddress = '10.0.0.1/24'\n\
                         [[device]]\nname = 'cap'\ntype = 'pcap'\nwrap = 'inet'\nfile = 'x.pcap'\n",
            );
            assert!(
                e.contains("can only wrap a single device, and `inet` is an L3 hub"),
                "{e}"
            );
        }
        #[cfg(all(feature = "pcap", feature = "impair"))]
        {
            let e = err(
                "[[device]]\nname = 'a'\ntype = 'pcap'\nwrap = 'b'\nfile = 'x'\n\
                         [[device]]\nname = 'b'\ntype = 'impair'\nwrap = 'a'\n",
            );
            assert!(e.contains("cycle"), "{e}");
        }
    }

    #[test]
    fn type_specific_checks() {
        #[cfg(feature = "qemu")]
        {
            let e = err(
                "[[device]]\nname = 'q'\ntype = 'qemu'\nlisten = '127.0.0.1:0'\ndial = 'x:1'\n",
            );
            assert!(
                e.contains("5:8: a qemu device either `listen`s or `dial`s, not both"),
                "{e}"
            );
            let e = err("[[device]]\nname = 'lan'\ntype = 'l3hub'\n\
                         [[device]]\nname = 'q'\ntype = 'qemu'\nlisten = '127.0.0.1:0'\nconnect = 'lan'\n");
            assert!(e.contains("must connect to an L2 hub"), "{e}");
        }
        #[cfg(feature = "wg")]
        {
            let e = err(
                "[[device]]\nname = 'w'\ntype = 'wg'\nprivate_key = 'c2hvcnQ='\n\
                         address = '10.9.0.1/24'\nconnect = 'x'\n",
            );
            assert!(e.contains("4:15: `private_key`: a key is 32 bytes"), "{e}");
            assert!(!e.contains("c2hvcnQ"), "the key must not be echoed: {e}");
        }
        #[cfg(feature = "nat")]
        {
            let e = err(
                "[[device]]\nname = 'n'\ntype = 'nat'\ninside = '10.0.0.1/24'\n\
                         outside = '10.0.2.15/24'\nalg = ['ftp', 'sipp']\n",
            );
            assert!(e.contains("must be one of"), "{e}");
            assert!(e.contains("did you mean \"sip\"?"), "{e}");
        }
    }

    /// The in-process end-to-end test: a spec builds a vclient behind a
    /// slirp, and a TCP connection from the vclient reaches a listener on
    /// the host's loopback, both ways.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn vclient_through_slirp_reaches_the_host() {
        use crate::vclient::Client;
        use std::io::{Read, Write};
        use std::time::Duration;

        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
        });

        let spec = ok(SLIRP_EXAMPLE);
        let mut log = Vec::new();
        let topo = spec
            .build_with_log(&mut |l| log.push(l.to_string()))
            .unwrap();
        assert!(
            log.iter().any(|l| l == "client: connected to inet"),
            "{log:?}"
        );
        let client: std::sync::Arc<Client> = topo.get("client").unwrap();
        assert!(topo.get::<crate::L2Hub>("client").is_none());

        let conn = client
            .dial_tcp_timeout(([127, 0, 0, 1], port).into(), Duration::from_secs(10))
            .unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)));
        assert_eq!(conn.write(b"hello").unwrap(), 5);
        let mut got = [0u8; 5];
        let mut n = 0;
        while n < 5 {
            let r = conn.read(&mut got[n..]).unwrap();
            assert!(r > 0, "connection closed early");
            n += r;
        }
        assert_eq!(&got, b"hello");
        echo.join().unwrap();
    }

    /// A tcp-forward service carries a host connection through the virtual
    /// network: host -> forward -> vclient -> slirp -> host listener.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn tcp_forward_service_round_trip() {
        use std::io::{Read, Write};
        use std::time::Duration;

        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            buf.reverse();
            s.write_all(&buf).unwrap();
        });

        let src = format!(
            "{SLIRP_EXAMPLE}\n[[service]]\nname = 'fwd'\ntype = 'tcp-forward'\n\
             listen = '127.0.0.1:0'\nvia = 'client'\ntarget = '127.0.0.1:{port}'\n"
        );
        let mut topo = ok(&src).build().unwrap();
        let listener: std::sync::Arc<std::net::TcpListener> = topo.get("fwd").unwrap();
        let mut s = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(b"abcd").unwrap();
        let mut got = [0u8; 4];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"dcba");
        topo.close();
    }
}

/// Building the remaining types needs no privileges: hubs, NAT, DHCP,
/// impairment, capture and a QEMU listener together.
#[cfg(all(
    not(target_family = "wasm"),
    feature = "l2adapter",
    feature = "nat",
    feature = "dhcp",
    feature = "impair",
    feature = "pcap",
    feature = "qemu",
    feature = "slirp",
    feature = "vclient",
    feature = "wg"
))]
#[test]
fn builds_every_unprivileged_type() {
    let dir = std::env::temp_dir().join(format!("pktkit-spec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cap = dir.join("lan.pcap");
    // A throwaway key, generated for this test only.
    let key = super::schema::base64_encode(&[7u8; 32]);
    let peer = super::schema::base64_encode(&[9u8; 32]);
    let src = format!(
        r#"
[[device]]
name = "inet"
type = "slirp"
address = "10.0.2.2/24"

[[device]]
name = "nat"
type = "nat"
inside = "192.168.1.1/24"
outside = "10.0.2.15/24"
connect = "inet"
alg = ["ftp"]
[[device.port_forward]]
proto = "tcp"
port = 8022
to = "192.168.1.10:22"

[[device]]
name = "lan"
type = "l2hub"

[[device]]
name = "gw"
type = "l2adapter"
wrap = "nat.inside"
connect = "lan"

[[device]]
name = "dhcpd"
type = "dhcp"
address = "192.168.1.1/24"
range_start = "192.168.1.100"
range_end = "192.168.1.200"
router = "192.168.1.1"
connect = "lan"

[[device]]
name = "host"
type = "vclient"
address = "192.168.1.10/24"
gateway = "192.168.1.1"

[[device]]
name = "slow"
type = "impair"
wrap = "host"
delay = "1ms"
loss = 0.0

[[device]]
name = "cap"
type = "pcap"
wrap = "slow"
file = "{cap}"
connect = "lan"

[[device]]
name = "vms"
type = "qemu"
listen = "127.0.0.1:0"
connect = "lan"

[[device]]
name = "core"
type = "l3hub"

[[device]]
name = "vpn"
type = "wg"
private_key = "{key}"
address = "10.9.0.1/24"
listen = "127.0.0.1:0"
connect = "core"
[[device.peer]]
public_key = "{peer}"
allowed_ips = ["10.9.0.2/32"]
"#,
        cap = cap.display()
    );
    let spec = ok(&src);
    let shown = spec.to_string();
    assert!(
        shown.contains("cap -> lan: joins L2 hub through an implicit l2adapter"),
        "{shown}"
    );
    let topo = spec.build().unwrap();
    assert!(topo.get::<crate::nat::Nat>("nat").is_some());
    assert!(topo.get::<crate::qemu::Listener>("vms").is_some());
    assert!(topo.get::<crate::wg::Adapter>("vpn").is_some());
    drop(topo);
    // The capture got its header at least.
    assert!(std::fs::metadata(&cap).unwrap().len() >= 24);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A [`Spec`]'s Debug output carries names, never keys.
#[cfg(feature = "wg")]
#[test]
fn debug_redacts_keys() {
    let key = super::schema::base64_encode(&[0x42u8; 32]);
    let src = format!(
        "[[device]]\nname = 'core'\ntype = 'l3hub'\n\
         [[device]]\nname = 'vpn'\ntype = 'wg'\nprivate_key = '{key}'\n\
         address = '10.9.0.1/24'\nconnect = 'core'\n"
    );
    let spec = ok(&src);
    let dbg = format!("{spec:?} {:?}", spec.devices);
    assert!(!dbg.contains(&key), "{dbg}");
    assert!(!dbg.contains("66, 66"), "{dbg}");
    assert!(dbg.contains("<inline secret>"), "{dbg}");
}
