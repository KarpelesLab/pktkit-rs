//! Opt-in Linux NIC tests. See `docs/platform-tests.md` before selecting a
//! dedicated interface. No interface is chosen automatically.
#![cfg(all(feature = "afxdp", target_os = "linux", target_pointer_width = "64"))]

use pktkit::afxdp::{Config, Device, Zerocopy};
use pktkit::build::{build_ipv4, build_udp};
use pktkit::xdp::{Mode, Rule};
use pktkit::{EtherType, Frame, IpPrefix, L2Device, MacAddr, Protocol, build_frame};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const PORT: u16 = 49021;

fn check_nic(name: &str) {
    assert!(!name.is_empty() && !name.contains('/') && name != "." && name != "..");
    let dir = Path::new("/sys/class/net").join(name);
    assert!(
        dir.join("device").exists(),
        "{name}: need a dedicated hardware NIC with a sysfs device"
    );
    let driver = std::fs::read_link(dir.join("device/driver")).expect("NIC driver");
    eprintln!("AF_XDP interface={name} driver={}", driver.display());
}

fn check_rings(dev: &Device) {
    let stats = dev.statistics().expect("read XDP_STATISTICS");
    eprintln!("AF_XDP mac={} counters={stats:?}", dev.hw_addr());
    assert_eq!(stats.rx_invalid_descs, 0);
    assert_eq!(stats.tx_invalid_descs, 0);
}

fn transfer(sender: &Device, receiver: &Device, src: Ipv4Addr, dst: Ipv4Addr) {
    // Match a whole frame unique to this run. The channel stays bounded
    // even if several retries reach the receiver after link negotiation.
    let data = format!("pktkit hardware check {} {src} {dst}", std::process::id());
    let udp = build_udp(src.into(), dst.into(), PORT, PORT, data.as_bytes());
    let packet = build_ipv4(src, dst, Protocol::UDP, 1, &udp);
    let frame = build_frame(
        receiver.hw_addr(),
        sender.hw_addr(),
        EtherType::IPV4,
        &packet,
    );
    let expected = frame.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    receiver.set_handler(Arc::new(move |f| {
        if f.as_bytes().starts_with(&expected) {
            let _ = tx.try_send(());
        }
        Ok(())
    }));
    let prefix = IpPrefix::new(dst.into(), 32);
    let rule = Rule::Port(Protocol::UDP, PORT);
    receiver
        .capture_add_rule(prefix, rule)
        .expect("install test capture rule");
    let start = Instant::now();
    loop {
        sender
            .send(Frame::from_slice(&frame))
            .expect("queue test frame");
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(()) => break,
            Err(mpsc::RecvTimeoutError::Timeout) if start.elapsed() < Duration::from_secs(15) => {}
            Err(e) => {
                panic!("{src} to {dst}: no matching frame ({e}), check the isolated cable and link")
            }
        }
    }
    assert!(receiver.capture_remove_rule(prefix, rule).unwrap());
    eprintln!(
        "AF_XDP received {} bytes {src} -> {dst} in {:?}",
        frame.len(),
        start.elapsed()
    );
}

#[test]
#[ignore = "requires PKTKIT_XDP_IFACE, a dedicated Linux NIC with native XDP zero-copy, and privileges"]
fn hardware_zero_copy() {
    let nic = std::env::var("PKTKIT_XDP_IFACE")
        .expect("set PKTKIT_XDP_IFACE to a dedicated physical NIC");
    check_nic(&nic);
    let peer = std::env::var_os("PKTKIT_XDP_PEER").map(|p| p.into_string().unwrap());
    let mut config = Config::new(&nic)
        .mode(Mode::DRIVER)
        .zerocopy(Zerocopy::Require);
    if let Some(name) = &peer {
        assert_ne!(name, &nic, "the two ends must be distinct NICs");
        check_nic(name);
    } else {
        // A bind-only check needs one queue. With a peer, bind every RX
        // queue because RSS can deliver the test flow on any of them.
        config.queue_ids = vec![0];
    }
    let device = Device::open(config).expect("bind in native driver mode with zero-copy required");
    eprintln!(
        "AF_XDP mode={:?} queues={:?} zero-copy={}",
        device.mode(),
        device.queue_ids(),
        device.zerocopy()
    );
    assert_eq!(device.mode(), Some(Mode::DRIVER));
    assert!(!device.queue_ids().is_empty());
    assert!(
        device.zerocopy(),
        "kernel did not report XDP_OPTIONS_ZEROCOPY"
    );
    if let Some(name) = peer {
        // The second NIC only serves as a traffic source and receiver.
        let other = Device::open(
            Config::new(name)
                .mode(Mode::GENERIC)
                .zerocopy(Zerocopy::Off),
        )
        .expect("bind the peer NIC in copy mode");
        assert_ne!(device.hw_addr(), MacAddr::zero());
        assert_ne!(other.hw_addr(), MacAddr::zero());
        assert_ne!(device.hw_addr(), other.hw_addr());
        let a = Ipv4Addr::new(198, 51, 100, 21);
        let b = Ipv4Addr::new(198, 51, 100, 22);
        transfer(&device, &other, a, b);
        transfer(&other, &device, b, a);
        check_rings(&other);
        other.close().unwrap();
        eprintln!("AF_XDP bidirectional traffic verified");
    } else {
        eprintln!("AF_XDP bidirectional traffic NOT RUN (PKTKIT_XDP_PEER is unset), bind only");
    }
    check_rings(&device);
    device.close().unwrap();
}
