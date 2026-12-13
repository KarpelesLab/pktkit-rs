//! Keep setup outside the counted operations and check the outcomes so
//! a dropped packet or rejected handshake cannot look like a speedup.
use super::bench;
use pktkit::{
    L3Device, L3Hub, Packet, PipeL3, Protocol,
    build::{build_ipv4, build_udp},
    vclient::{Client, ClientConfig},
    vtcp::{Conn, ConnConfig, Segment, Tuning},
};
use std::{hint::black_box, net::Ipv4Addr, sync::Arc};
fn hub(n: usize) {
    let hub = Arc::new(L3Hub::new());
    let ip = |i: usize| Ipv4Addr::from(0x0a000001 + (i as u32) * 256);
    let ports: Vec<_> = (0..n)
        .map(|i| Arc::new(PipeL3::new(format!("{}/24", ip(i)).parse().unwrap())))
        .collect();
    let _handles: Vec<_> = ports.iter().map(|p| hub.connect_arc(p.clone())).collect();
    for p in &ports[1..] {
        p.set_handler(Arc::new(|_: &Packet| Ok(())));
    }
    for (what, b) in [
        ("exact2", ip(1)),
        ("prefix", Ipv4Addr::from(u32::from(ip(n - 1)) + 8)),
    ] {
        let a = ip(0);
        let udp = build_udp(a.into(), b.into(), 1, 2, &[0; 512]);
        let pkt = build_ipv4(a, b, Protocol::UDP, 64, &udp);
        let before = hub.stats().forwarded;
        let mut sent = 0;
        bench(&format!("l3/{what}/{n}"), 100_000, 512, || {
            ports[0]
                .inject(Packet::from_slice(black_box(&pkt)))
                .unwrap();
            sent += 1;
        });
        assert_eq!(hub.stats().forwarded - before, sent);
    }
}

fn snapshot(size: usize) {
    let config = |l, r| {
        ConnConfig::default()
            .local_port(l)
            .remote_port(r)
            .send_buf_size(2 << 20)
            .autotune(false)
            .pacing(false)
    };
    let mut a = Conn::new(config(54000, 80));
    let mut b = Conn::new(config(80, 54000));
    let syn = a.connect();
    let synack = b.accept_syn(&Segment::parse(&syn[0]).unwrap());
    let ack = a.handle_segment(&Segment::parse(&synack[0]).unwrap());
    b.handle_segment(&Segment::parse(&ack[0]).unwrap());
    assert!(a.is_established() && b.is_established());
    if size != 0 {
        let (n, _) = a.write(&vec![7; size]);
        assert_eq!(n, size);
    }
    let image = a.snapshot();

    let restored = Conn::restore(&image).unwrap();
    assert_eq!(
        restored.info().send_queued + restored.info().unacked as usize,
        size
    );
    assert!(restored.is_established());
    let n = (35_000_000 / image.len()).min(15000);
    bench(&format!("save/{size}"), n, image.len(), || {
        black_box(black_box(&a).snapshot());
    });
    bench(&format!("restore/{size}"), n, image.len(), || {
        black_box(Conn::restore(black_box(&image)).unwrap());
    });
}

fn clients() -> (Arc<Client>, Arc<Client>) {
    let client = |addr: &str| {
        Client::new(
            ClientConfig::default()
                .prefix(addr.parse().unwrap())
                .tcp(Tuning::default().pacing(false)),
        )
    };
    let (a, b) = (client("10.0.0.1/24"), client("10.0.0.2/24"));
    for (src, dst) in [(&a, &b), (&b, &a)] {
        let peer = Arc::downgrade(dst);
        src.set_handler(Arc::new(move |p| peer.upgrade().unwrap().send(p)));
    }
    (a, b)
}
// Each call sends a request and a reply over the same synchronous link.
// Only the first pair is active. The remaining pairs exercise timer scaling.
fn tcp() {
    let (a, b) = clients();
    let l = b.listen_tcp(80).unwrap();
    l.set_nonblocking(true);
    let mut pairs = vec![];
    for n in [1, 128, 1024, 4096] {
        while pairs.len() < n {
            let tx = a
                .dial_tcp_nonblocking("10.0.0.2:80".parse().unwrap())
                .unwrap();
            assert!(tx.poll_connect().unwrap());
            let rx = l.accept().unwrap();
            tx.set_nodelay(true).unwrap();
            rx.set_nodelay(true).unwrap();
            tx.set_nonblocking(true);
            rx.set_nonblocking(true);
            pairs.push((tx, rx));
        }
        let reps = 100_000;
        bench(&format!("tcp/next/{n}"), reps, 0, || {
            black_box(a.next_timer());
        });
        bench(&format!("tcp/tick/{n}"), reps, 0, || {
            a.tick();
        });
        if n == 1 || n == 1024 {
            let (tx, rx) = &pairs[0];
            for size in [64, 1400, 8192] {
                let data = vec![7; size];
                let mut buf = vec![0; size];
                bench(&format!("tcp/pingpong/{n}/{size}"), 12000, 2 * size, || {
                    for (x, y) in [(tx, rx), (rx, tx)] {
                        assert_eq!(x.write(black_box(&data)).unwrap(), size);
                        assert_eq!(y.read(&mut buf).unwrap(), size);
                        assert_eq!(black_box(buf[0]), 7);
                    }
                });
            }
        }
    }
    a.close_silently().unwrap();
    b.close_silently().unwrap();
}

fn udp() {
    let a = Client::new(ClientConfig::default().prefix("10.0.0.1/24".parse().unwrap()));
    a.set_handler(Arc::new(|p| {
        black_box(p);
        Ok(())
    }));
    let u = a.dial_udp("10.0.0.2:53".parse().unwrap()).unwrap();
    u.set_nonblocking(true);
    let (src, dst) = (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
    for size in [64, 1400] {
        let data = vec![7; size];
        let mut buf = vec![0; size];
        let udp = build_udp(src.into(), dst.into(), 53, u.local_addr().port(), &data);
        let pkt = build_ipv4(src, dst, Protocol::UDP, 64, &udp);
        bench(&format!("udp/send/{size}"), 120000, size, || {
            assert_eq!(u.send(black_box(&data)).unwrap(), size);
        });
        bench(&format!("udp/receive/{size}"), 120000, size, || {
            a.send(Packet::from_slice(black_box(&pkt))).unwrap();
            assert_eq!(u.recv(&mut buf).unwrap(), size);
            assert_eq!(black_box(buf[0]), 7);
        });
    }
}

fn nat() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let nat = pktkit::nat::Nat::new(
        "10.0.0.1/24".parse().unwrap(),
        "203.0.113.1/24".parse().unwrap(),
    );
    let inside = nat.inside();
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    nat.outside().set_handler(Arc::new(move |packet| {
        black_box(packet);
        count.fetch_add(1, Relaxed);
        Ok(())
    }));
    let src = Ipv4Addr::new(10, 0, 0, 5);
    let dst = Ipv4Addr::new(192, 0, 2, 1);
    let udp = build_udp(src.into(), dst.into(), 33333, 12345, &[7; 1400]);
    let packet = build_ipv4(src, dst, Protocol::UDP, 64, &udp);
    let mut requested = 0;
    bench("nat/outbound_udp/1400", 100_000, 1400, || {
        inside.send(Packet::from_slice(black_box(&packet))).unwrap();
        requested += 1;
    });
    assert_eq!(sent.load(Relaxed), requested);
}

fn wireguard() {
    use pktkit::wg::{Config, Handler, NoisePublicKey};
    let h = Handler::new(Config::default()).unwrap();
    let mut prev = 0;
    for n in [1, 128, 1024, 4096] {
        for i in prev..n {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            h.add_peer(NoisePublicKey::from(id));
        }
        prev = n;
        assert_eq!(h.peers().len(), n);
        bench(&format!("wg/next/{n}"), 100_000, 0, || {
            assert!(black_box(h.next_timer_deadline()).is_none());
        });
        bench(&format!("wg/poll/{n}"), 100_000, 0, || {
            assert!(black_box(h.poll_timers()).is_empty());
        });
    }
    // Finish the handshake before timing authenticated transport.
    let a = Handler::new(Config::default()).unwrap();
    let b = Handler::new(Config::default()).unwrap();
    let peer = b.public_key();
    a.add_peer(peer);
    b.add_peer(a.public_key());
    let addr = "127.0.0.1:51820".parse().unwrap();
    let init = a.initiate_handshake(&peer).unwrap();
    let reply = b.process_packet(&init, &addr).unwrap();
    let confirm = a.process_packet(&reply.response, &addr).unwrap();
    b.process_packet(&confirm.response, &addr).unwrap();
    let payload = [7; 1400];
    bench("wg/encrypt_decrypt/1400", 10_000, payload.len(), || {
        let packet = a.encrypt(black_box(&payload), &peer).unwrap();
        let result = b.process_packet(&packet, &addr).unwrap();
        assert_eq!(black_box(result.data.as_slice()), payload);
    });
}

pub(super) fn run() {
    for n in [2, 32, 128, 512] {
        hub(n);
    }
    for size in [0, 4096, 1 << 20] {
        snapshot(size);
    }
    udp();
    tcp();
    nat();
    wireguard();
}
