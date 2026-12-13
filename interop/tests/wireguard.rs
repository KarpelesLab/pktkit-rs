//! Run against an independent peer. See interop/README.md for prerequisites.

use pktkit::Protocol;
use pktkit::build::{build_ipv4, build_udp};
use pktkit::wg::{Config, Handler, NoisePublicKey, PacketType};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(text, "{b:02x}").unwrap();
    }
    text
}

fn packet(source: u8, destination: u8, data: &[u8; 4]) -> Vec<u8> {
    let src = Ipv4Addr::new(192, 0, 2, source);
    let dst = Ipv4Addr::new(192, 0, 2, destination);
    let udp = build_udp(src.into(), dst.into(), 8080, 8081, data);
    build_ipv4(src, dst, Protocol::UDP, 64, &udp)
}

fn send(input: &mut impl Write, datagram: &[u8]) {
    input
        .write_all(&u16::try_from(datagram.len()).unwrap().to_be_bytes())
        .unwrap();
    input.write_all(datagram).unwrap();
}

fn exchange(go_initiates: bool) {
    let handler = Handler::new(Config::default()).unwrap();
    let outgoing = packet(1, 2, b"rust");
    let incoming = packet(2, 1, b"go!!");
    let mut peer = Command::new("go")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/wireguard"))
        .args(["run", "-mod=readonly", "."])
        .arg(if go_initiates { "initiate" } else { "respond" })
        .arg(hex(handler.public_key().as_bytes()))
        .arg(hex(&outgoing))
        .arg(hex(&incoming))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("running this test needs Go 1.23.1 or later");
    let mut input = peer.stdin.take().unwrap();
    let mut output = peer.stdout.take().unwrap();
    let mut key = [0; 32];
    output.read_exact(&mut key).expect("wireguard-go startup");
    let public = NoisePublicKey::from(key);
    if go_initiates {
        handler.add_peer_with_psk(public, [0xab; 32].into());
    } else {
        handler.add_peer(public);
        send(&mut input, &handler.initiate_handshake(&public).unwrap());
    }
    let endpoint = SocketAddr::from(([127, 0, 0, 1], 51820));
    let mut handshake = false;
    loop {
        let mut len = [0; 2];
        output.read_exact(&mut len).expect("wireguard-go reply");
        let mut bytes = vec![0; u16::from_be_bytes(len).into()];
        output.read_exact(&mut bytes).unwrap();
        let result = handler.process_packet(&bytes, &endpoint).unwrap();
        assert_eq!(result.peer_key, public);
        match result.ty {
            PacketType::HandshakeResponse => {
                handshake = true;
                send(&mut input, &result.response);
                if !go_initiates {
                    send(&mut input, &handler.encrypt(&outgoing, &public).unwrap());
                }
            }
            PacketType::TransportData => {
                assert!(handshake && handler.has_session(&public));
                assert_eq!(result.data, incoming);
                if go_initiates {
                    send(&mut input, &handler.encrypt(&outgoing, &public).unwrap());
                }
                break;
            }
            PacketType::Keepalive => (),
            other => panic!("unexpected packet {other:?}"),
        }
    }
    if !go_initiates {
        drop(input);
    }
    assert!(
        peer.wait().unwrap().success(),
        "wireguard-go rejected our plaintext"
    );
}

#[test]
fn wireguard_go_interop() {
    exchange(false);
    exchange(true);
}
