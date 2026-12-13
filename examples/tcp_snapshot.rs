//! Move one end of an established stream into a fresh virtual client.
//! Run with `cargo run --example tcp_snapshot --features vclient`.

use pktkit::connect_l3;
use pktkit::vclient::{Client, ClientConfig};
use std::io;

fn main() -> io::Result<()> {
    let cfg = ClientConfig::default().prefix("192.0.2.1/24".parse().unwrap());
    let source = Client::new(cfg.clone());
    let peer = Client::new(ClientConfig::default().prefix("192.0.2.2/24".parse().unwrap()));
    connect_l3(source.clone(), peer.clone());
    let listener = peer.listen_tcp(8080)?;
    listener.set_nonblocking(true);
    let stream = source.dial_tcp_nonblocking("192.0.2.2:8080".parse().unwrap())?;
    let other = listener.accept()?;
    other.write(b"before")?;

    // Both endpoints are idle and delivery is synchronous. A VM also has
    // to stop guest I/O and retain packets queued at its virtual interface.
    let image = loop {
        match source.with_tcp_timers_paused(|| {
            let image = stream.snapshot()?;
            source.close_silently()?;
            Ok(image)
        }) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
            result => break result?,
        }
    };
    drop(stream);
    drop(source);

    let destination = Client::new(cfg);
    let restored = loop {
        match destination.with_tcp_timers_paused(|| {
            let restored = destination.restore_tcp(&image)?;
            connect_l3(destination.clone(), peer.clone());
            Ok(restored)
        }) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
            result => break result?,
        }
    };
    assert_eq!(restored.local_addr(), other.peer_addr());
    let mut buf = [0; 6];
    assert_eq!(restored.read(&mut buf)?, 6);
    assert_eq!(&buf, b"before");
    assert_eq!(restored.write(b"after")?, 5);
    assert_eq!(other.read(&mut buf)?, 5);
    assert_eq!(&buf[..5], b"after");
    println!(
        "Resumed {} from {} bytes",
        restored.local_addr(),
        image.len()
    );
    Ok(())
}
