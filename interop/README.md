# Interoperability tests

## WireGuard against wireguard-go

From the repository root, with Go 1.23.1 or later on `PATH`, run

```sh
cargo test --manifest-path interop/Cargo.toml --features wireguard --test wireguard
```

The opt-in test launches the pinned wireguard-go peer in [wireguard/](wireguard/)
and pktkit's `wg::Handler` exchanges a handshake and encrypted IP packets
with it. Each side initiates once. The second run includes a preshared key.
Both sides check the decrypted packet byte for byte. Go may download modules
on the first run. The exchange uses pipes, an in-memory bind and a channel
TUN. It needs no root privileges, kernel module or QEMU guest.

## L2TP/IPsec against strongSwan, xl2tpd and pppd

The `ipsec`, `l2tp` and `ppp` clients, and the `l2tp::Vpn` that combines
them, were first tested against responders written alongside them, which
share their assumptions. This job runs them against the real servers
instead: strongSwan as the IKEv1 PSK responder, xl2tpd as the LNS and
pppd behind it, as root inside a network namespace that a veth pair joins
to the host. The clients stay unprivileged on the host side, as in an
application. The namespace keeps charon's xfrm policies from catching the
client's own ESP-in-UDP traffic.

[`l2tp/server.sh`](l2tp/server.sh) sets the servers up (`setup`, `ipsec`,
`xl2tpd`, `services`, `kick-ppp`, `logs`; see its header) and needs root, so
it runs in CI, in [`l2tp-interop.yml`](../.github/workflows/l2tp-interop.yml),
rather than on a developer machine. The job covers:

- IPsec alone: Main Mode with several proposals, and Aggressive Mode, carrying
  a UDP echo on port 1701 (`ipsec::tests::interop`).
- L2TP + PPP with PAP, CHAP-MD5 and MS-CHAPv2, over plain UDP and over IPsec
  (`tests/l2tp_interop.rs`).
- `l2tp::Vpn` over both, including reconnecting after pppd or xl2tpd goes
  away, with HTTP and DNS reached through the tunnel.
- [`l2tp/socks-e2e.sh`](l2tp/socks-e2e.sh): `pktkit run` on the shipped
  `examples/topology/l2tp-socks.toml`, then `curl --socks5-hostname` through
  it, before and after the server drops the PPP session.

The tests are `#[ignore]` and skip unless their environment variables
(`PKTKIT_L2TP_SERVER`, `PKTKIT_L2TP_IPSEC_SERVER`, `PKTKIT_IPSEC_PSK`, …) are
set; the workflow shows the full set.

## vtcp against Linux

Unit tests pit vtcp against itself, which proves it self-consistent and
nothing more. This suite runs it against the Linux kernel's TCP: a real
kernel, booted in QEMU, talking to a `vclient` (or a `slirp` stack) over
pktkit's own QEMU socket transport, through a link pktkit impairs.

```text
guest eth0 ── qemu::Conn ── ImpairL2 ── Narrow ── L2Hub ── Station ── L2Adapter ── vclient / slirp
   (Linux)     (-netdev stream)  delay, loss,  MTU clamp,          pcap per test,
                                 jitter, rate,  ICMP or            a fresh client
                                 ECN marking    black hole         per test
```

No root is needed, and nothing is installed in the guest: it boots directly
(`-kernel`/`-initrd`) into an initramfs with busybox, a handful of modules,
and the agent (`agent/`), a static musl binary that takes orders over a
virtio console and drives the kernel's TCP with plain sockets, reporting
`TCP_INFO` back. Both ends check every byte of every transfer against a
seeded stream (`src/pattern.rs`).

### Running

Needs QEMU (`qemu-system-aarch64` or `qemu-system-x86_64`), `curl`, `tar`
and `gzip`, and the Rust target for the guest:

```sh
rustup target add aarch64-unknown-linux-musl   # or x86_64-unknown-linux-musl
cd interop
cargo run --release                  # the full matrix, guest of the host's arch
cargo run --release -- --quick       # the CI subset
cargo run --release -- ecn fastopen  # tests whose names contain these
cargo run --release -- --list
```

Options: `--arch aarch64|x86_64`, `--accel hvf|kvm|tcg` (the fastest
available by default: HVF on macOS, KVM where `/dev/kvm` is usable, TCG
otherwise or for a foreign arch), `--kernel lts|stable`, `--keep-pcaps`,
`--deadline SECS` (the whole run's limit: 15 minutes for `--quick`, 90
otherwise).

The guest never outlives the harness: it is powered off at the end of the
run, killed on SIGINT, SIGTERM or SIGHUP, when a test overruns (10
minutes) or the run its deadline (exit status 124), and, on a Linux host,
by the kernel if the harness dies of anything else. On macOS a harness
killed with SIGKILL leaves QEMU behind; the next run finds it through
`target/qemu-<arch>.pid` and kills it. The exit status is 0 only if no
test failed; QEMU's own messages are in `qemu.log` beside the report.

The first run downloads Alpine's kernel and busybox into `interop/.cache`
(40 MB for `lts`); later runs reuse them, and refresh the package index
once a day. The agent is cross-built with the linker Rust ships
(`rust-lld`, see `.cargo/config.toml`), so no C toolchain for the guest is
needed. On macOS, if Homebrew's `cargo` shadows rustup's, run with rustup's
first on `PATH`: the nested agent build needs its musl target.

Results go to `interop/target/results/<arch>/`: `report.txt`, the guest's
`console.log`, and a pcap (headers only) of each test that failed, or of
every test with `--keep-pcaps`, captured at the vclient.

### Kernels

- `lts` (default, and CI): Alpine v3.24's `linux-virt`, Linux 6.18.
- `stable`: `linux-stable` from Alpine edge (7.x, 130 MB). Linux takes
  `tcp_ecn = 3` (AccECN) only from 7.0: 6.18 has the code but caps the
  sysctl at 2, so the AccECN tests skip on `lts`.

### What is tested

Each test runs with the guest's defaults (plus Fast Open on, and buffers
sized for the fast link), and a fresh vclient.

- Correctness: 64 MiB each way (16 in `--quick`), vtcp and Linux each as
  client and as server, with half-close (the server sends after the client's
  FIN); resets both ways; refused connections both ways; 200 short
  connections each way; slirp's virtual listener and its NAT to a socket on
  the host, with Linux as the client.
- Negotiation, read from both ends (vtcp's `TcpInfo`, Linux's `TCP_INFO`):
  MSS, window scaling (the shifts cross over, windows past 64 KiB), SACK,
  timestamps, and each switched off in the guest; a guest MTU of 1280; a
  1400-byte hop answering with ICMP (Linux lowers its path MTU; vtcp's IPv4
  segments go without DF, so the hop fragments them instead), and one that
  is a black hole (PLPMTUD, both senders); classic ECN and AccECN both ways,
  with CE marks fed back and acted on; TCP Fast Open both ways (a cookie,
  then data in the SYN, taken); BBR on either side.
- Impaired links, each way with CUBIC and with BBR: 50 ms round trip; 1%
  loss each way; reordering; 50 Mbit/s with CE marking past 10 ms of queue;
  50 Mbit/s with a 100-packet drop-tail queue. These report throughput and
  what held each sender back; they fail only if a transfer does.
- Slow start over long paths (`ramp_linux_cubic_sender`): Linux's CUBIC
  sending to vtcp, and vtcp's to Linux, at 10, 50 and 100 ms round trips,
  with Linux's HyStart counters (`TCPHystart*`) and how far vtcp's
  receive buffer grew.

## Findings

What running vtcp against Linux turned up, and where Linux itself is the
odd one out:

- AccECN's ACE counter (RFC 9768 §3.2.2.5.2): vtcp took every ACK covering
  more than seven packets to have wrapped the counter as often as it could.
  Linux acknowledges each batch GRO coalesced, often 8 to 45 packets, so an
  unmarked transfer read as marked throughout (643 CE marks read where Linux
  had counted 64). vtcp now assumes the worst for the marks such an ACK would
  carry at the prevailing marking rate, as the RFC's Appendix A.2.1 suggests.
- An abort (a vclient torn down) sent a reset from TIME-WAIT, LAST-ACK and
  CLOSING, where RFC 9293 §3.10.5 sends none.
- `ConnConfig::no_window_scaling` still offered window scaling (shift 0).
- `TcpInfo` gained what the handshake agreed on (`wscale`, `sack`,
  `timestamps`, `syn_data`), keeps `min_rtt` through TIME-WAIT, and reports
  `rcv_wnd` as advertised (at most 64 KiB unscaled).
- vtcp's IPv4 segments go without DF, by design (slirp's and vclient's
  framing): a narrower hop fragments them rather than send Fragmentation
  Needed, so ICMP-driven PMTUD never runs for IPv4. Linux sets DF and
  lowers its path MTU instead. Both get the data through.
- Linux 7.1 counts AccECN's CE marks only in ESTABLISHED
  (`tcp_rcv_established`): data a Linux client receives after its own
  half-close draws no feedback.
- Linux 7.0 changed the tail of `struct tcp_info` (`tcpi_ecn_mode`,
  `tcpi_accecn_opt_seen`, `tcpi_accecn_fail_mode` became bitfields) without
  changing its size; the agent reads it by kernel version.
- With CE marking at a 1-2 ms queue (L4S-style), Linux's CUBIC without `fq`
  sends each window as a burst, draws a mark every round trip and collapses
  (4 Mbit/s of 50) where vtcp, which paces, holds 39. Not a bug either side;
  the test marks at 10 ms, as a classic AQM would.
- On macOS, a Linux CUBIC sender left slow start at 56 to 336 segments
  without a loss, by HyStart's delay test, and sent to vtcp at 28 to 80
  Mbit/s over a 50 ms round trip. vtcp's ACKs were not to blame (every
  second segment, within microseconds, window growing to 16 MiB): the
  delay line was. macOS lets a timed wait run late by up to half its
  length, 10 ms at most, so the 25 ms each way wandered by as much from
  one round trip to the next, which HyStart takes for a queue building.
  vtcp's own timers ran late the same way (a 40 ms delayed ACK after 50).
  Both now wait in halving steps on Apple hosts, and wake within tens of
  microseconds; Linux then sends at slow start's bound (260 Mbit/s for
  16 MiB at 50 ms, 131 at 100).

## CI

The `interop` job in `.github/workflows/ci.yml` runs `--quick` with an
x86_64 guest under KVM on `ubuntu-latest`, caching `interop/.cache` by the
Alpine kernel version, and uploads the results directory when it fails.
