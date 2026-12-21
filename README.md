# pktkit

[![CI](https://github.com/KarpelesLab/pktkit-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/pktkit-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/pktkit.svg)](https://crates.io/crates/pktkit)
[![docs.rs](https://img.shields.io/docsrs/pktkit)](https://docs.rs/pktkit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Zero-copy L2/L3 packet handling toolkit for Rust.

`pktkit` builds virtual networks with devices, hubs, adapters, NAT and
tunnels. Frame and packet views borrow their buffers. Some operations
need a copy. For example, `L3Hub` copies unicast packets before decrementing
their TTL or hop limit.

It began as a port of the Go [pktkit](https://github.com/KarpelesLab/pktkit)
library, which is being discontinued; this crate is where development continues.
Behaviour follows the kernel ABIs, RFCs and wire formats it implements rather
than the Go code, and the design is idiomatic Rust:

- `Frame` and `Packet` are `#[repr(transparent)]` newtypes around `[u8]`. You hold
  them as `&Frame` / `&mut Frame`, exactly like Go's `[]byte` alias, with no
  per-call allocation.
- Devices forward through synchronous callbacks such as
  `Arc<dyn Fn(&Frame) -> io::Result<()>>`.
- Everything beyond the core (`Frame`, `Packet`, `L2Hub`, `L3Hub`, `Pipe`, …)
  lives behind a Cargo feature so a user pulling only the core types pays
  nothing for crypto, OS FFI, or protocol stacks they don't use.

## Getting started

With Rust 1.89 or newer, add the features you need to `Cargo.toml`.

```toml
[dependencies]
pktkit = { git = "https://github.com/KarpelesLab/pktkit-rs", branch = "master", features = ["vclient"] }
```

This selects the development version, which has everything described here,
including the unreleased `socks`, `l2tp`, `ppp`, `ipsec`, `spec` and `cli`
features. The latest release is `pktkit = "0.1.14"`. The default feature set
has no dependencies.

## Features

### Core (always on)

- **Zero-copy types**: `Frame` (L2), `Packet` (L3), and the `l4` views
  `TcpSegment`, `UdpDatagram`, `IcmpMessage` — plus `TcpFlags`, `FiveTuple`,
  `EtherType`, `Protocol`, `MacAddr`, `IpPrefix`
- **Traits**: `L2Device`, `L3Device`, `L2Acceptor`, `L2Connector`, `L3Connector`
- **L2Hub**: MAC-learning switch with VLAN access/trunk ports, per-port
  learning limits, and bounded forwarding for looped topologies
- **L3Hub**: prefix-routing hub with default-route fallback
- **PipeL2 / PipeL3**: in-memory devices for testing
- **connect_l2 / connect_l3**: point-to-point wiring
- **serve**: accept loop, with auto-cleanup on `Done`
- **build**: constructors that fill in lengths and checksums, plus VLAN push/pop
- **icmp**: error generation with the RFC rules on when a reply is forbidden
- **fragment**: IPv4 fragmentation for the send path
- **checksum**: RFC 1071, pseudo-header, and RFC 1624 incremental update
- **DeviceStats / HubCounters**: rx/tx/drop counters, for when a packet vanishes

### Opt-in cargo features

| Feature      | What you get                                                                  |
| ------------ | ------------------------------------------------------------------------------ |
| `l2adapter`  | ARP, NDP, gateway routing, `L2Adapter` bridging an L3 device onto an L2 net   |
| `dhcp`       | DHCP client codec + `DHCPServer` (DISCOVER/OFFER/REQUEST/ACK/…)               |
| `qemu`       | QEMU userspace network socket protocol (listener + dialer)                    |
| `pcap`       | Mirror a device's traffic to a `.pcap` file (`TapL2` / `TapL3`)              |
| `impair`     | Delay, jitter, loss, duplication, corruption, rate limits, ECN marking      |
| `tuntap`     | TUN/TAP on Linux, Android and Windows, utun on macOS and iOS                  |
| `afpacket`   | Bind an L2 device to an existing interface (Linux `AF_PACKET`)               |
| `xdp`        | Linux XDP: load/attach eBPF on a device's RX path, capture chosen IP prefixes |
| `afxdp`      | Linux AF_XDP zero-copy sockets (builds on `xdp`)                             |
| `vtcp`       | Pure-Rust TCP engine: CUBIC/BBRv3, RACK-TLP, SACK, ECN, PLPMTUD, Fast Open ([below](#the-tcp-engine-vtcp)) |
| `slirp`      | Userspace NAT stack routing virtual traffic to real sockets                    |
| `vclient`    | Dual-stack virtual TCP/UDP, DNS, HTTP and stream snapshots                     |
| `https`      | TLS for the virtual HTTP client, with configured trust roots                   |
| `nat`        | Packet-level IPv4 NAT + NAT64 + ALGs (FTP, SIP, H.323, PPTP, TFTP, IRC)      |
| `wg`         | WireGuard tunnel (Noise IK + transport)                                       |
| `ovpn`       | OpenVPN server with TLS control, AES and ChaCha20-Poly1305                    |
| `socks`      | SOCKS4/4a/5 server on a host port, dialing out through a virtual network      |
| `l2tp`       | L2TPv2 client (LAC): control channel and one PPP session, over UDP or IPsec  |
| `ppp`        | PPP client (LCP, PAP/CHAP-MD5/MS-CHAPv2, IPCP) as an L3 device; MPPE keys     |
| `ipsec`      | IPsec client for L2TP/IPsec: IKEv1 PSK + ESP in UDP (NAT-T), userspace only   |
| `l2tp-vpn`   | `l2tp` + `ppp` + `ipsec`: `l2tp::Vpn`, the L2TP/IPsec client as one L3 device ([below](#l2tpipsec-vpn-client)) |
| `spec`       | TOML topology spec files: parse, validate, build ([below](#topology-spec-files-and-the-pktkit-binary)) |
| `cli`        | The `pktkit` binary: `spec` plus every device and service type it can build   |
| `full`       | All of the above (`fuzzing`, a test-only hook, is not included)               |

`full` builds on every platform. `xdp` and `afxdp` are Linux kernel interfaces
with no analogue elsewhere, so those two modules are simply absent off Linux
(and on 32-bit targets, whose syscall ABI they do not speak);
`tuntap` and `afpacket` keep their types everywhere and report
`ErrorKind::Unsupported` when opened on a platform that has no such device.

That includes [fullrust](https://github.com/KarpelesLab/fullrust)'s
`x86_64-unknown-linux-fullrust`, a Linux target with no libc. `xdp` and
`afxdp` work there too, making their syscalls directly; `tuntap` and
`afpacket` are the unsupported stubs.

### The TCP engine (`vtcp`)

A sans-I/O TCP (`vtcp::Conn`: feed it segments, drive its timers, send what
it returns) behind `vclient` and `slirp`, with what a modern Linux TCP does:

- **Handshake and state machine** (RFC 9293): window scaling and timestamps
  (RFC 7323: PAWS, an RTT sample from every ACK), SACK (RFC 2018), SYN
  cookies for listeners past their backlog (RFC 4987), keyed ISNs (RFC 6528),
  challenge ACKs against blind injection (RFC 5961), TIME-WAIT reuse by
  timestamps (RFC 6191), keepalives, zero-window probes, a FIN-WAIT-2
  timeout.
- **Loss recovery**: RACK-TLP (RFC 8985) finds losses by time and probes the
  tail of a flight; PRR (RFC 6937) spreads fast recovery's reduction over the
  round trip; RFC 6675's scoreboard, with NewReno partial ACKs (RFC 6582) and
  Limited Transmit (RFC 3042) against peers without SACK. D-SACK (RFC 2883),
  Eifel (RFC 3522) and F-RTO (RFC 5682) tell a spurious retransmission, and
  its window cut is undone (RFC 3708, RFC 4015).
- **Congestion control**: CUBIC with HyStart++ (RFC 9438, RFC 9406; the
  default), BBRv3 (draft-ietf-ccwg-bbr, over delivery rate estimation),
  NewReno (RFC 5681) and HighSpeed (RFC 3649); congestion window validation
  (RFC 7661) and restart after idle. Pacing, as Linux's: each round trip's
  data spread over it.
- **ECN**: classic (RFC 3168, with RFC 8511's gentler back-off) and accurate
  (RFC 9768, AccECN), negotiated in the handshake.
- **Buffers auto-tuned** as Linux's: the receive window follows what the
  application reads per round trip, the send buffer the congestion window.
  Delayed ACKs (RFC 1122, RFC 5681) with quick-ACK and ping-pong modes.
- **Path MTU**: ICMP Packet Too Big / Fragmentation Needed (RFC 1191, RFC
  8201), checked against what is in flight (RFC 5927); and where ICMP is
  filtered, PLPMTUD (RFC 4821): a black hole found from repeated timeouts,
  and the MTU searched for with probes, as Linux's `tcp_mtu_probing`.
- **TCP Fast Open** (RFC 7413), opt-in: data in the SYN, answered before the
  handshake completes, so a request takes one round trip instead of two.

Each connection is set up by a `vtcp::ConnConfig`; `vclient::ClientConfig::tcp`
and `slirp::Stack::set_tcp` take a `vtcp::Tuning` for the connections they
open:

```rust,ignore
// requires: --features "vclient"
use pktkit::vclient::{Client, ClientConfig};
use pktkit::vtcp::{CongestionKind, Tuning};

let client = Client::new(ClientConfig::default().tcp(
    Tuning::default().congestion(CongestionKind::Bbr).fast_open(true),
));
// With Fast Open, the request rides in the SYN once the server has given a
// cookie (the first connection asks for it).
let conn = client.dial_tcp_with_data("10.0.0.1:80".parse()?, b"GET / HTTP/1.0\r\n\r\n")?;
```

### TCP snapshots for VMs

Use `vtcp::Conn::snapshot` and `Conn::restore` when driving the TCP engine
directly. For a socket opened through `vclient`, save `stream.snapshot()?`
and use `client.restore_tcp(&image)?` on the destination. Both preserve
in-flight data and rebase timers to the destination clock.

See [the VM integration guide](docs/tcp-snapshots.md) for coordinating
timers, packet queues and peer state. Run the [working example](examples/tcp_snapshot.rs)
with `cargo run --features vclient --example tcp_snapshot`.

### WebAssembly

`full` also builds for `wasm32-unknown-unknown` (browsers, and hosts that
supply their own imports) and `wasm32-wasip1`. There are no threads or host
sockets there, so the crate works as a sans-I/O stack that the embedder drives:

- **Absent:** `slirp` and `qemu`, which are built on host sockets, and the
  socket-owning `wg::Server` / `wg::Adapter` and `ovpn::Server` /
  `ovpn::Adapter`. `vclient`'s `Resolver` and HTTP client are also absent, and
  so are `vclient`'s blocking `dial_tcp`, `dial_tcp_with_data` and
  `serve_with_done`. So are the SOCKS server and dialers (`socks::codec`
  stays), `l2tp::UdpTransport` and `l2tp::Vpn`, `ipsec::Client`, and
  `spec`'s builder (parsing and validating a spec still work). The sans-I/O
  cores (`wg::Handler`, `ovpn::Peer`, `ipsec::Session`, `l2tp::Client`,
  `ppp::Ppp`, `nat`, `vtcp`, the codecs) are all there.
- **Nothing blocks.** `vclient`'s `TcpConn`, `UdpConn`, `UdpSocket` and `Listener` return
  `ErrorKind::WouldBlock` where they would have waited. Open connections with
  `Client::dial_tcp_nonblocking` and check `TcpConn::poll_connect`.
- **You run the timers.** Work that a background thread does elsewhere is a
  method you call on a timer: `vclient::Client::tick` (TCP retransmits,
  delayed ACKs and keepalives, when `Client::next_timer` says),
  `ImpairL2::poll` / `ImpairL3::poll`
  (each returns when the next message is due), `dhcp::Client::tick` or
  `L2Adapter::tick` (DHCP retransmission, renewal and expiry),
  `wg::Handler::poll_timers` and `maintenance` (use `next_timer_deadline`),
  and `ovpn::Peer::tick` for control retransmissions, keepalives and rekeying.
  `l2tp::Client::tick` and `ppp::Ppp::tick` run the L2TP and PPP timers;
  `ipsec::Session` takes the time with every call.
  Drive `nat::Nat::tick` when `next_deadline` is due even on a quiet UPnP
  connection. Idle NAT mappings also expire as traffic passes through.

On `wasm32-unknown-unknown` the clock and the entropy come from the page.
Supply these imports when you instantiate the module (each one is only
required if the build uses it):

```js
const imports = {
  pktkit: {
    now_ms: () => performance.now(), // monotonic clock, used by every timer
    unix_ms: () => Date.now(),       // wall clock: pcap timestamps, WireGuard TAI64N, RNG seeding
  },
  purecrypto: {                      // `wg`, `ovpn`, `ppp` and `ipsec` only
    random_get: (ptr, len) =>
      crypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len)),
  },
};
```

WASI provides a clock and `random_get` natively, so nothing extra is needed
there.

`vtcp` keys its initial sequence numbers, SYN cookies and Fast Open cookies
with std's `RandomState`, which on `wasm32-unknown-unknown` has no entropy
source and can be guessed. Keep Fast Open off there if peers may be hostile:
a forged cookie would have the stack answer SYN data for an address the
sender does not own. `l2tp` draws its tunnel IDs and authentication
challenges from the same source.

### Dependency policy

The library uses the following dependencies.

- The Rust standard library
- `libc` (only when `tuntap`, `afpacket`, `xdp` or `afxdp` is enabled)
- [`purecrypto`](https://crates.io/crates/purecrypto) for every piece of
  cryptography including TLS, enabled by `wg`, `ovpn`, `https`, `ipsec`,
  `ppp` or `l2tp` (MD5, for tunnel authentication).

The all-feature dependency tree has two direct dependencies and no
transitive ones. The core, `pcap`, `impair`, `vtcp`, `vclient`, `socks` and
`spec` are std-only. CI checks the resolved default and all-feature trees and runs
`cargo-deny` for advisories, licences and source restrictions.

## Usage

### Point-to-point L3

Connect two endpoints with `connect_l3`. Keep the first endpoint alive
for the lifetime of the link. A `PipeL3` reflects packets to its handler,
so two directly connected pipes would form a loop.

```rust
// requires the vclient feature
use pktkit::connect_l3;
use pktkit::vclient::{Client, ClientConfig};

let a = Client::new(ClientConfig::default().prefix("192.0.2.1/24".parse().unwrap()));
let b = Client::new(ClientConfig::default().prefix("192.0.2.2/24".parse().unwrap()));
connect_l3(a.clone(), b.clone());
let listener = b.listen_tcp(8080).unwrap();
let tx = a.dial_tcp_nonblocking("192.0.2.2:8080".parse().unwrap()).unwrap();
let rx = listener.accept().unwrap();
assert_eq!(tx.write(b"hi").unwrap(), 2);
let mut buf = [0; 2];
assert_eq!(rx.read(&mut buf).unwrap(), 2);
assert_eq!(&buf, b"hi");
```

When using an `L3Hub`, keep each port handle alive. Select a gateway with
`hub.set_default_route_port(&handle)` and check the returned boolean. A
device may advertise several local addresses or routes, including all
allowed WireGuard prefixes.

For untrusted payload lengths, use the checked `build::try_build_*` packet
constructors. They return `InvalidInput` for oversize packets or incompatible
address families. The corresponding infallible builders panic on invalid input.
The IPv4 UDP payload limit with a standard header is 65,507 bytes.

### Virtual LAN with DHCP and NAT

```rust,ignore
// requires: --features "l2adapter dhcp slirp"
use std::net::Ipv4Addr;
use std::sync::Arc;
use pktkit::{L2Hub, L2Adapter, L2AdapterConfig, IpPrefix, L3Device};
use pktkit::dhcp::{Server as DhcpServer, ServerConfig as DhcpConfig};
use pktkit::slirp::Stack;

let hub = Arc::new(L2Hub::new());

// DHCP server handing out 192.168.0.10–100.
let dcfg = DhcpConfig::new(
    Ipv4Addr::new(192, 168, 0, 1),
    Ipv4Addr::new(192, 168, 0, 10),
    Ipv4Addr::new(192, 168, 0, 100),
)
.router(Ipv4Addr::new(192, 168, 0, 1))
.dns(vec![Ipv4Addr::new(1, 1, 1, 1)]);
let _dhcp_handle = hub.connect(DhcpServer::new(dcfg));

// NAT gateway: a slirp stack routing to the real network, bridged onto L2.
let stack = Stack::new();
stack.set_addr(IpPrefix::new(Ipv4Addr::new(192, 168, 0, 1).into(), 24)).unwrap();
let gw = L2Adapter::new_arc(stack.clone(), L2AdapterConfig::default());
let _gw_handle = hub.connect_arc(gw);
```

### Virtual client (TCP + HTTP over the virtual network)

TCP and UDP travel over the virtual link. DNS uses host sockets by default.
Set `ClientConfig::virtual_dns(true)` to send queries through the guest
network, including TCP retries after truncated UDP answers. Configure
`secondary_prefix` to give one client both IPv4 and IPv6 addresses.
For TCP path MTU discovery with IPv4 DF, pass
`Tuning::default().ipv4_dont_fragment(true)` to `ClientConfig::tcp` or
`slirp::Stack::set_tcp`.

```rust,ignore
// requires: --features "vclient"
use std::net::Ipv4Addr;
use pktkit::IpPrefix;
use pktkit::vclient::{Client, ClientConfig};

let client = Client::new(
    ClientConfig::default()
        .prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 2).into(), 24))
        .dns(vec![Ipv4Addr::new(1, 1, 1, 1).into()]),
);
// Wire `client` into an L3 network (slirp, wg, hub) via its L3Device impl,
// then:
let resp = client.http_get("http://example.com/")?;
println!("{} {}", resp.status, resp.text());
```

For HTTPS on native targets, enable `https` and supply trusted DER-encoded
X.509 roots using `ClientConfig::tls_roots(vec![std::fs::read("ca.der")?])`.
Call `http_get` with an `https://` URL. Certificate verification requires
an explicit trust store. The client does not load the host's CA bundle.

### SOCKS proxy into a virtual network

`socks::Server` listens on a host TCP port and dials out through any
`socks::Dialer`. With `vclient` enabled too, a `vclient::Client` is one, so
local applications reach the virtual network over SOCKS4, SOCKS4a or SOCKS5
(CONNECT and UDP ASSOCIATE, optional RFC 1929 username/password).
Hostnames resolve on the virtual side through `Client::resolve`; set
`virtual_dns(true)` on the client so the queries stay there too, or
`resolve_on_host(true)` on the server to use the host's resolver instead.
`socks::HostDialer` makes a plain SOCKS server out of the same code. A UDP
association relays from one outbound socket (`Client::bind_udp` on the
virtual side), so every destination sees the same source port.

```rust,ignore
// requires: --features "socks vclient"
use pktkit::socks::{Server, ServerConfig};

// `client` is a vclient::Client wired into the virtual network.
let cfg = ServerConfig::new("127.0.0.1:1080".parse()?)
    .credentials([("alice", "s3cret")]);
let server = Server::bind(cfg, client)?;
server.spawn()?; // accepts in the background until close() or drop
```

### L2TP/IPsec VPN client

`l2tp::Vpn` puts IPsec, L2TP and PPP together into one L3 device whose
address the server assigns, reconnecting with backoff when the link drops.
Plug it into a NAT to give a virtual network that server as its gateway:

```rust,ignore
// requires: --features "l2tp-vpn nat"
use pktkit::l2tp::{Vpn, VpnConfig};
use pktkit::nat::Nat;
use pktkit::{IpPrefix, connect_l3};

let vpn = Vpn::new(VpnConfig::new("vpn.example.com", "alice", "password").psk("shared key"));
let nat = Nat::new("192.168.77.1/24".parse()?, "0.0.0.0/32".parse()?);
connect_l3(nat.outside(), vpn.clone());
let n = nat.clone();
// The outside address is IPCP's, and may change on every reconnect.
vpn.on_up(move |link| n.set_outside_addr(IpPrefix::new(link.local.into(), 32)));
vpn.connect(std::time::Duration::from_secs(30))?; // keeps reconnecting after
```

Without `psk` (or without the `ipsec` feature) L2TP runs over plain UDP.
The spec file in
[`examples/topology/l2tp-socks.toml`](examples/topology/l2tp-socks.toml)
does the same with a SOCKS5 proxy on a host port as the way in, and names
resolved with the VPN's DNS servers through the tunnel.

### WireGuard server with per-peer isolation

```rust,ignore
// requires: --features "wg slirp"
use std::net::{Ipv4Addr, UdpSocket};
use pktkit::{IpPrefix, L3Device};
use pktkit::wg::{Adapter, AdapterConfig, NoisePublicKey, generate_private_key};
use pktkit::slirp::Stack;

// In practice, load both keys from your configuration: each is 32 raw bytes
// (`NoisePrivateKey::from([u8; 32])`, `NoisePublicKey::from([u8; 32])`).
let private_key = generate_private_key()?;
let client_public_key = NoisePublicKey::from([0u8; 32]);

let stack = Stack::new();
stack.set_addr(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 1).into(), 24)).unwrap();

let adapter = Adapter::new(AdapterConfig::new(
    private_key,                      // your server's WireGuard private key
    stack,                            // each peer gets isolated NAT via L3Connector
    IpPrefix::new(Ipv4Addr::new(10, 0, 0, 1).into(), 24),
))?;
adapter.add_peer(client_public_key);
// Like the kernel's AllowedIPs: only packets from these sources are taken
// from the peer. Without it any source is accepted, which is fine with one
// isolated stack per peer but not when peers share a routing hub
// (`AdapterConfig::require_allowed_ips` makes it mandatory).
adapter.set_allowed_ips(
    &client_public_key,
    vec![IpPrefix::new(Ipv4Addr::new(10, 0, 0, 2).into(), 32)],
);

if let Some(handler) = adapter.handler() {
    if let Some(peer) = handler.get_peer_info(&client_public_key) {
        println!("rx {} tx {} last handshake {:?}",
                 peer.rx_bytes, peer.tx_bytes, peer.last_handshake_time);
    }
    println!("next timer {:?}", handler.next_timer_deadline());
}
let udp = UdpSocket::bind("0.0.0.0:51820")?;
adapter.serve(udp)?;
```

### OpenVPN

The server supports P_DATA_V1 and P_DATA_V2 with negotiated peer IDs,
AES-GCM, AES-CBC with HMAC, and ChaCha20-Poly1305. Use
`PeerConfig` to push subnet or net30 addressing, routes and DNS.
The peer ID is checked within the current endpoint. Endpoint migration
is unsupported.

For a protected control channel, parse the shared static key as
`ovpn::StaticKey` and pass `ControlProtection::tls_crypt(key)` or
`ControlProtection::tls_auth(key, hash, direction)?` to
`ServerConfig::control_protection`, `AdapterConfig::control_protection`
or `Peer::with_control_protection`. Match the client's mode and key
direction. The default uses neither outer protection mode.

### TUN and TAP devices

- On Linux, open a kernel device with `Tun::open` or `Tap::open`.
  On Android transfer ownership of the `VpnService` descriptor to an
  `OwnedFd` and use `Tun::from_fd(fd, TuntapConfig::default())`.
  The Linux backend expects bare IP packets without PI or virtio headers.
- On macOS, `Tun::open` creates a utun. On iOS, adopt an existing utun
  descriptor with `Tun::from_fd` if your extension supplies one. The Darwin
  backend handles the four-byte family header. Apple platforms have no
  kernel TAP backend. Adoption sets `O_NONBLOCK` on the shared open file
  description, including duplicates, on both Linux and Apple platforms.
- On Windows, place the matching [Wintun DLL](https://github.com/WireGuard/wintun/blob/master/README.md)
  beside the executable or in System32. `Tun::open` opens or creates a
  named adapter. `Tap::open` takes the GUID of an installed TAP-Windows6
  adapter. Configure host addresses and routes separately.

### QEMU VM networking

Unix listeners refuse occupied paths. Remove stale sockets only after
checking that the previous listener has stopped.

```rust,ignore
// requires: --features "qemu"
use std::sync::Arc;
use pktkit::{L2Hub, serve};
use pktkit::qemu;

let listener = qemu::Listener::bind_unix("/tmp/qemu.sock")?;
let hub = Arc::new(L2Hub::new());
serve(&listener, &hub)?;  // accept loop: each VM joins the hub
```

### Reading and building packets

Typed views go all the way to L4, and the builders fill in every length and
checksum, so tests and protocol code never assemble headers by hand:

```rust
use pktkit::build::{build_ipv4, build_udp};
use pktkit::{Packet, Protocol};
use std::net::Ipv4Addr;

let (src, dst) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
let udp = build_udp(src.into(), dst.into(), 5000, 53, b"query");
let buf = build_ipv4(src, dst, Protocol::UDP, 64, &udp);

let pkt = Packet::from_slice(&buf);
assert!(pkt.verify_ipv4_checksum());
assert_eq!(pkt.udp().unwrap().dst_port(), 53);
assert_eq!(pkt.five_tuple().unwrap().dst_port, 53);
```

IPv6 extension headers are walked for you: `ip_protocol()` and `payload()`
report the real upper-layer protocol and where it starts, rather than whatever
the next-header field happens to say. `ipv6_next_header()` still gives you the
literal field when you want it.

### Forwarding a packet correctly

The pieces a forwarder owes its senders — expiry, MTU, and the ICMP that
explains both — are in the box:

```rust,ignore
use pktkit::fragment::{fragment, Fragmentation};
use pktkit::{icmp, Packet};

fn forward(pkt: &mut Packet, mtu: usize, me: std::net::IpAddr) -> Vec<Vec<u8>> {
    if !pkt.decrement_hop_limit() {
        // TTL hit zero. Without this, traceroute sees only timeouts.
        return icmp::time_exceeded(pkt, me).into_iter().collect();
    }
    match fragment(pkt, mtu) {
        Fragmentation::Fits => vec![pkt.to_vec()],
        Fragmentation::Fragments(parts) => parts,
        // Too big and DF set, or IPv6: path MTU discovery runs on this reply.
        _ => icmp::packet_too_big(pkt, me, mtu as u32).into_iter().collect(),
    }
}
```

### Routing with many devices

`L3Hub` shares a snapshot of the attached ports and lazily indexes local
addresses and reachable prefixes. Small hubs use a direct scan. Custom
`L3Device` implementations keep live route lookups by default and can
share a hub with indexed devices.

To opt in, store a `RouteChanges::default()` on the device and return a
reference to it from `L3Device::route_changes`. Call `changed()` after
updating addresses or routes, before releasing the write lock. Include
changes made through other handles, DHCP updates and any secondary routes.
The hub rebuilds its index on demand. If a device cannot signal every
change, keep the default implementation.

### Seeing what happened

Devices and hubs keep counters, and any device can be wrapped in a tap that
writes a `.pcap` Wireshark opens:

```rust,ignore
// requires: --features "pcap"
use pktkit::pcap::TapL2;

let tap = TapL2::to_file(device, "/tmp/capture.pcap")?;
// use `tap` in place of `device`; both directions are written as they pass

let s = hub.stats();
println!("received {} forwarded {} flooded {} dropped {}",
         s.received, s.forwarded, s.flooded, s.dropped);
```

### Testing against a bad link

```rust,ignore
// requires: --features "impair"
use pktkit::impair::{ImpairL2, Impairment};
use std::time::Duration;

let link = ImpairL2::new(
    device,
    Impairment::default()
        .delay(Duration::from_millis(50))
        .jitter(Duration::from_millis(10))
        .loss(0.02)
        .rate_bps(10_000_000)
        .seed(0x5EED), // same seed, same drops: a flake becomes a test case
);
```

### Capturing specific addresses with XDP

`xdp` attaches an eBPF program that redirects only the traffic belonging to a
set of IP prefixes and returns `XDP_PASS` for everything else, so a capture
device shares a live NIC with the host stack instead of black-holing it.

```rust
use pktkit::afxdp::{Config, Device};
use pktkit::{Frame, IpPrefix, L2Device};
use std::net::Ipv4Addr;
use std::sync::Arc;

// One AF_XDP socket per RX queue, native-mode attach, zero-copy if the
// driver supports it.
let dev = Device::open(Config::new("eth0"))?;

dev.set_handler(Arc::new(|frame: &Frame| {
    println!("{} bytes", frame.as_bytes().len());
    Ok(())
}));

// Nothing is diverted until an address is named. Takes effect immediately:
// the prefix goes into a map the running program reads.
dev.capture_add(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 7).into(), 32))?;

println!("zero-copy: {}, queues: {:?}", dev.zerocopy(), dev.queue_ids());
```

Matching is longest-prefix, so a `/24` captures a whole subnet. ARP for a
captured IPv4 address is captured too (otherwise nothing could resolve it), and
so is an IPv6 neighbour solicitation whose target is a captured address.

`capture_add` takes the whole address. To share one with the host stack, name
a protocol or a TCP/UDP port on it instead:

```rust
use pktkit::xdp::Rule;
use pktkit::Protocol;

let host = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 1).into(), 32);
// WireGuard on the host's own address. ICMP, SSH, ARP and everything else on
// 10.0.0.1 keep going to the kernel.
dev.capture_add_rule(host, Rule::Port(Protocol::UDP, 51820))?;
// Or a whole protocol.
dev.capture_add_rule(host, Rule::Proto(Protocol::GRE))?;
```

A prefix holds up to `max_rules_per_prefix` rules (default 8) and is captured
when any one of them matches. The port compared is the captured endpoint's —
the destination port when the destination address matched, the source port
when the source did. ARP and neighbour discovery are diverted only for a prefix
with a `Rule::Any`; a narrower rule means the host stack still owns the address
and keeps answering for it. A non-first IPv4 fragment carries no port and
matches only protocol rules; IPv6 extension headers are not walked.

**A capture can never widen into the whole interface.** `capture_add` refuses a
`/0` outright, refuses anything shorter than the configured per-family floor
(`min_prefix_v4` / `min_prefix_v6`), and refuses any addition that would leave
the set covering an entire address family — two `/1`s clear the floor
individually but not together. Both checks run before anything reaches the
kernel, so a refused call leaves the set unchanged. Traffic that matches nothing
returns `XDP_PASS` and goes to the host stack as usual.

**Staying up across restarts.** Many drivers (ixgbe among them) reset the NIC
whenever an interface goes between having an XDP program and having none, so a
plain restart takes the link down twice. Pinning the attachment keeps the
program on the interface after the process exits, and the next one swaps its own
program in place — once its sockets are bound and its starting rules are in the
maps — instead of attaching again:

```rust
use pktkit::afxdp::ProgramSource;
use pktkit::xdp::CaptureConfig;

let ccfg = CaptureConfig::default()
    .pin("/sys/fs/bpf/myapp/eth0")
    .rule(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 7).into(), 32), Rule::Any);
let dev = Device::open(Config::new("eth0").program(ProgramSource::Capture(ccfg)))?;
// Closing or dropping `dev`, or exiting, leaves the program attached. Taking
// it off is a separate, deliberate step:
pktkit::xdp::detach_pinned("/sys/fs/bpf/myapp/eth0")?;
```

Between the two processes, what the old program would capture goes to the host
stack, as it would with no program at all. Pinning needs Linux 5.9 and a bpf
filesystem at the path.

That uncaptured traffic is what the program is tuned for: a miss costs the
bounds checks, one key and one lookup, and the transport header is parsed only
after an address hit on a prefix with a narrow rule. `Capture::test_run` runs
the loaded program against a frame you supply and reports the verdict and the
mean nanoseconds per run, so the cost can be measured without traffic.

On the userspace side, three things are worth setting under load:

```rust
// One ring update and at most one wakeup syscall for the whole burst.
let sent = dev.send_batch(&frames)?;

let cfg = Config::new("eth0")
    // Re-check an empty RX ring this many times before blocking in poll().
    .rx_spin(2000)
    // RX thread i, serving the i'th bound queue, runs on rx_cpus[i].
    .rx_cpus(vec![2, 3]);
```

## Topology spec files and the `pktkit` binary

The `pktkit` binary (feature `cli`) builds a whole topology from a TOML file
and runs it until Ctrl-C, without writing Rust:

```toml
[[device]]
name = "inet"
type = "slirp"              # NAT onto the host's own sockets
address = "10.0.2.2/24"

[[device]]
name = "client"
type = "vclient"            # a virtual host with its own TCP/IP stack
address = "10.0.2.15/24"
connect = "inet"

[[service]]
name = "web"
type = "tcp-forward"        # host 127.0.0.1:8080 -> through client -> 127.0.0.1:8000
listen = "127.0.0.1:8080"
via = "client"
target = "127.0.0.1:8000"
```

```sh
cargo build --release --features cli
target/release/pktkit check topology.toml    # validate; print the resolved graph
target/release/pktkit run -v topology.toml   # run until Ctrl-C
target/release/pktkit types [TYPE]           # the types this build has, or one type's keys
```

Devices (`l2hub`, `l3hub`, `l2adapter`, `slirp`, `vclient`, `nat`, `tun`,
`tap`, `wg`, `qemu`, `pcap`, `dhcp`, `impair`, `l2tp`) link with `connect`;
services (`tcp-forward`, `socks5`) run on a `vclient`; an L3
device meeting an L2 one gets an `l2adapter` implicitly. The whole file is
checked before anything is built, and errors point at `line:column` with a
"did you mean" where one fits. The parser is hand-written, so the `spec`
feature adds no dependency. From Rust, `Spec::from_file(path)?.build()?`
(or `Spec::parse(src)?`) returns a `Topology` whose devices you can drive
directly.

Passwords and keys need not sit in the file: every secret key takes
`{ file = "path" }` (relative to the spec) or `{ env = "VAR" }` instead of
an inline string, read only when the topology is built, so `pktkit check`
works without them. Nothing printed shows a secret's value, and on unix
pktkit warns when a spec holding inline secrets, or a secret file, is
readable by other users.

The scenario the VPN and SOCKS pieces were built for is
[`examples/topology/l2tp-socks.toml`](examples/topology/l2tp-socks.toml):
an `l2tp` device dials an L2TP/IPsec server (IPsec, L2TP and PPP in
userspace, unprivileged), a `nat` takes the address the server assigns as
its outside, and a `socks5` service on `127.0.0.1:1080` dials from a
`vclient` behind that NAT, resolving names with the DNS servers the VPN
hands out, through the tunnel. `curl --socks5-hostname 127.0.0.1:1080 …`
then reaches the internet as the VPN's client, and QEMU VMs on the same LAN
get addresses by DHCP and the VPN as their gateway.

The format and every type's keys are in [`docs/spec.md`](docs/spec.md);
[`examples/topology/`](examples/topology) has runnable examples, including
a QEMU VM LAN with DHCP and NAT and a WireGuard server. The IPsec, L2TP
and PPP clients, `l2tp::Vpn`, and `pktkit run` on `l2tp-socks.toml` with
curl through its proxy are tested in CI
([`l2tp-interop.yml`](.github/workflows/l2tp-interop.yml)) against real
strongSwan, xl2tpd and pppd servers (PAP, CHAP-MD5 and MS-CHAPv2, Main and
Aggressive Mode, reconnects); [`interop/l2tp/`](interop/l2tp) has the
server setup.

## Measuring performance

Run the core microbenchmarks on a native build with `cargo bench --bench hot_path`.
The optional stack benchmarks exercise the same in-memory workloads in two
separate executables so counting allocations does not affect timings.

```sh
cargo bench --features vclient,nat,wg --bench stack
cargo bench --features vclient,nat,wg --bench allocations
```

The stack suite measures exact and prefix routing, TCP snapshot and restore,
idle timers, TCP request/reply, UDP send and receive, outbound NAT and an
established WireGuard tunnel. TCP uses a synchronous link with pacing
disabled and TCP_NODELAY enabled. Each exchange sends the listed number of
bytes **in each direction** on one active connection. The other connections
are idle. Rates count application payload bytes, or encoded image bytes
for snapshots. These measurements exclude physical links and disk I/O.

The allocation report counts requests on the calling thread after warmup.
Bytes include the new size of each reallocation and do not measure peak or
retained memory. Compare several runs on the same machine with the same
compiler, features and CPU settings.

## Status

The API is under active development.

- `slirp` uses SYN cookies when the half-open backlog is full. A full
  accept queue defers handshake completion until the peer retries.
- UPnP uses `vtcp` for persistent HTTP/1.1 control connections, pipelining
  and chunked requests. The request limit is 64 KiB including framing
  and the idle timeout is 30 seconds.
- CI checks AF_PACKET loopback, XDP verifier acceptance and copy-mode
  AF_XDP on veth. For real TUN devices and hardware zero-copy, see
  [platform tests](docs/platform-tests.md). `Device::zerocopy()` reports
  the negotiated mode.
- The [WireGuard interoperability test](interop/README.md) exchanges
  packets with wireguard-go in both directions, with and without a preshared key.
- The [L2TP/IPsec interop job](.github/workflows/l2tp-interop.yml) runs the
  `ipsec`, `l2tp` and `ppp` clients, `l2tp::Vpn` and the `pktkit` binary
  against strongSwan, xl2tpd and pppd on every push to master and pull
  request.
- With OpenVPN 2.6 installed, run
  `cargo test --features ovpn --lib openvpn_client_interop -- --ignored`
  to exercise all three control modes against an independent client.

## License

MIT — see [LICENSE](LICENSE).
