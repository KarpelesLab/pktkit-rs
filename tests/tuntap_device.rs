//! Physical kernel TUN lifecycle. Run only on an isolated worker where
//! 192.0.2.1 and 192.0.2.2 are unused. See `docs/platform-tests.md`.
#![cfg(all(feature = "tuntap", any(target_os = "linux", target_os = "macos")))]

use pktkit::build::{build_ipv4, build_udp};
use pktkit::tuntap::{Tap, Tun, TuntapConfig};
use pktkit::{L3Device, Packet, Protocol};
use std::ffi::CString;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const PORT: u16 = 49022;
const WAIT: Duration = Duration::from_secs(10);

fn index(name: &str) -> u32 {
    let c = CString::new(name).unwrap();
    // SAFETY: the NUL-terminated interface name lives across this call.
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

fn wait_for_removal(name: &str, original: u32) {
    let start = Instant::now();
    while index(name) == original {
        assert!(
            start.elapsed() < WAIT,
            "{name} index {original} was not removed"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    eprintln!("removed {name} index={original}");
}

fn run(tool: &str, args: &[&str]) {
    let result = Command::new(tool)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("{tool}: {err}"));
    assert!(
        result.status.success(),
        "{tool} {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn configure(name: &str) {
    #[cfg(target_os = "linux")]
    {
        run(
            "ip",
            &[
                "address",
                "add",
                &HOST.to_string(),
                "peer",
                &format!("{PEER}/32"),
                "dev",
                name,
            ],
        );
        run("ip", &["link", "set", "dev", name, "up"]);
    }
    #[cfg(target_os = "macos")]
    run(
        "/sbin/ifconfig",
        &[
            name,
            "inet",
            &HOST.to_string(),
            &PEER.to_string(),
            "netmask",
            "255.255.255.255",
            "up",
        ],
    );
}

#[test]
#[ignore = "requires a privileged isolated Linux or macOS worker with 192.0.2.1 and 192.0.2.2 unused"]
fn tun_udp_round_trip_close_and_drop() {
    let tun = Tun::open(TuntapConfig::default()).expect("create a fresh kernel TUN or utun");
    let name = tun.name().to_owned();
    let original = index(&name);
    assert_ne!(original, 0);
    eprintln!(
        "created {name} index={original} on {}",
        std::env::consts::OS
    );
    configure(&name);
    let socket = UdpSocket::bind((HOST, 0)).expect("bind to the test interface");
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let host_port = socket.local_addr().unwrap().port();
    let (tx, rx) = mpsc::sync_channel(1);
    tun.set_handler(Arc::new(move |p| {
        if p.ipv4_src_addr() == Some(HOST)
            && p.ipv4_dst_addr() == Some(PEER)
            && let Some(udp) = p.udp()
            && udp.src_port() == host_port
            && udp.dst_port() == PORT
        {
            let _ = tx.try_send(udp.payload().to_vec());
        }
        Ok(())
    }));
    socket.send_to(b"kernel to device", (PEER, PORT)).unwrap();
    assert_eq!(
        rx.recv_timeout(WAIT)
            .expect("TUN reader did not receive UDP"),
        b"kernel to device"
    );

    let udp = build_udp(
        PEER.into(),
        HOST.into(),
        PORT,
        host_port,
        b"device to kernel",
    );
    let bytes = build_ipv4(PEER, HOST, Protocol::UDP, 64, &udp);
    let reply = Packet::from_slice(&bytes);
    tun.send(reply).expect("write reply into TUN");
    let mut buf = [0; 64];
    let (len, from) = socket
        .recv_from(&mut buf)
        .expect("receive the injected UDP reply");
    assert_eq!(from, SocketAddr::from((PEER, PORT)));
    assert_eq!(&buf[..len], b"device to kernel");
    drop(socket);
    let stats = tun.stats().unwrap().snapshot();
    eprintln!("{name} UDP round trip verified, counters={stats:?}");
    assert!(stats.rx_packets >= 1 && stats.tx_packets >= 1);

    tun.close().unwrap();
    tun.close().unwrap();
    assert_eq!(
        tun.send(reply).unwrap_err().kind(),
        std::io::ErrorKind::NotConnected
    );
    wait_for_removal(&name, original);

    // Drop while the reader is still waiting for its first handler.
    let reopened = Tun::open(TuntapConfig::default()).expect("create another TUN after close");
    let name = reopened.name().to_owned();
    let next = index(&name);
    assert_ne!(next, 0);
    drop(reopened);
    wait_for_removal(&name, next);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Linux /dev/net/tun and CAP_NET_ADMIN"]
fn tap_creation_and_removal() {
    use pktkit::L2Device;
    let tap = Tap::open(TuntapConfig::default()).expect("create a fresh TAP");
    let name = tap.name().to_owned();
    let original = index(&name);
    assert_ne!(original, 0);
    let kernel = tap.kernel_hw_addr().unwrap();
    eprintln!(
        "created {name} index={original} kernel={kernel} peer={}",
        tap.hw_addr()
    );
    assert_ne!(tap.hw_addr(), kernel);
    tap.close().unwrap();
    wait_for_removal(&name, original);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_tap_is_unsupported() {
    assert_eq!(
        Tap::open(TuntapConfig::default()).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}
