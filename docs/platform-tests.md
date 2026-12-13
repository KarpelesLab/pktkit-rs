# Verifying kernel and hardware devices

These tests need a dedicated worker with the relevant operating system,
permissions and hardware. Ordinary test runs list the device tests as
ignored. A successful cross-build verifies the API and target-specific
code, and runtime verification requires the observations below.

## Linux AF_XDP zero-copy

Use a 64-bit Linux host with AF_XDP enabled, a native XDP driver that
supports zero-copy, and permission to load BPF programs and bind raw
sockets. Use an isolated test NIC without another XDP program, host
services or management traffic. Bring the link up before testing. Allow
enough locked memory for the default 16 MiB UMEM per bound queue plus BPF
maps. A worker with a small number of RX queues is convenient.

For the traffic test, cable two dedicated ports on the **same host**
directly to each other. Substitute their interface names below. Run from
a privileged test environment.

```sh
PKTKIT_XDP_IFACE=enp1s0 PKTKIT_XDP_PEER=enp2s0 \
  cargo test --features afxdp --test afxdp_hardware -- --ignored --nocapture
```

The first port must attach in native driver mode and report zero-copy
through `XDP_OPTIONS` on **every** bound queue. The second port uses generic
XDP and copy mode. The test installs temporary UDP capture rules on port
49021 for `198.51.100.21/32` and `198.51.100.22/32`. It exchanges complete
Ethernet frames in both directions without assigning those IPs to the
host. Check for both frame receipts, zero invalid descriptors and
`AF_XDP bidirectional traffic verified`. Record the kernel, driver, queue
IDs and counters with the result. Device close removes the attachment.

With one port available, omit `PKTKIT_XDP_PEER` to check zero-copy binding
on queue 0. The log explicitly marks bidirectional traffic `NOT RUN`.
A missing primary NIC, a failed bind or a copy-mode fallback fails the test.
The ordinary `xdp_kernel` veth suite exercises the copy path separately.

## Linux TUN and TAP, macOS utun

Use an isolated Linux network namespace or a dedicated macOS worker.
The test configures a new, kernel-named point-to-point interface with
`192.0.2.1` and peer `192.0.2.2`. Reserve these addresses for the test.
Linux needs `/dev/net/tun`, `ip` from iproute2 and `CAP_NET_ADMIN`.
macOS needs permission to open a utun control socket and run
`/sbin/ifconfig`. Run in a privileged test environment.

```sh
cargo test --features tuntap --test tuntap_device -- \
  --ignored --nocapture --test-threads=1
```

To separate the build from the privileged run, build with
`cargo test --features tuntap --test tuntap_device --no-run` and use the
printed executable path. On Linux, for example, run
`sudo unshare --net /path/to/tuntap_device-HASH --ignored --nocapture --test-threads=1`.

Check for a UDP round trip between a real host socket and the device
handler, RX and TX counters, and interface removal both on explicit
close and on drop while waiting for a handler. Linux also checks TAP
creation, distinct kernel and peer MACs and removal. Apple platforms have
no supported TAP backend. A normal macOS test run checks that opening TAP
returns `Unsupported`.

## Android and iOS descriptor adoption

First check the library for both targets with the Rust target libraries
installed.

```sh
cargo check --features tuntap --target aarch64-linux-android
cargo check --features tuntap --target aarch64-apple-ios
```

Use a development VPN app or packet tunnel extension on the actual device
for the following lifecycle test. Route only a reserved test peer through
the tunnel. Keep the device's ordinary network routes unchanged.

1. On Android, obtain VPN permission, assign the tunnel address
   `192.0.2.1` and route `192.0.2.2/32` with `VpnService.Builder`. After
   `establish()` succeeds, transfer the bare-IP descriptor to Rust with
   `ParcelFileDescriptor.detachFd()`. Wrap the transferred descriptor in
   `OwnedFd` exactly once.
2. On iOS, apply the equivalent IPv4 settings from a provisioned Packet
   Tunnel extension. Only run the descriptor test if the OS integration
   supplies a utun descriptor that Rust may use. A packet-flow object by
   itself is insufficient. If only packet-flow callbacks are available,
   report descriptor adoption as **not run**. For a borrowed descriptor,
   transfer a duplicate made with `BorrowedFd::try_clone_to_owned`. Keep
   the OS-owned original with its owner. Use a single active reader.
3. Pass the owned descriptor to `Tun::from_fd(fd, TuntapConfig::default())`.
   Adoption sets nonblocking mode, which also affects duplicates. Install
   an `L3Device::set_handler` callback that records a test UDP datagram
   addressed to `192.0.2.2:49022`. Send the datagram from a client included
   in the VPN. Verify the handler sees a bare IPv4 packet with the original
   payload. The Darwin backend handles the utun family prefix.
4. Build a UDP reply with reversed addresses and ports using
   `build::try_build_udp` and `build::try_build_ipv4`. Write the IP packet
   with `L3Device::send`. Verify delivery on the original client and check
   that both packet counters advanced. Repeat with a test IPv6 route and
   `build::try_build_ipv6` when the integration supports IPv6.
5. Close twice, check that a subsequent send fails, and stop the OS VPN.
   Repeat with a fresh descriptor and drop the device while its reader is
   idle. Confirm that the OS VPN can start again, that the old reader
   receives no new packets and that the app's descriptor count returns to
   baseline. Record the OS version, device, ownership model and result for
   each step. Never reuse a transferred descriptor number after closing it.

## Windows adapters

Use an elevated PowerShell session on an isolated Windows worker. For
Wintun, provide the DLL matching the test executable's architecture in
its application directory or System32. The test opens, closes and reopens
an adapter named for the test process.

```powershell
cargo test --features tuntap --lib wintun_lifecycle -- --ignored
```

For TAP-Windows6, install a dedicated test adapter and identify its GUID.
The test brings the link up and requires exclusive access.

```powershell
Get-NetAdapter | Select-Object Name, InterfaceGuid
$env:PKTKIT_TAP_GUID = "<test adapter GUID>"
cargo test --features tuntap --lib tap_windows6_lifecycle -- --ignored
```

Verify that the Wintun test leaves no newly created adapter behind and
that TAP-Windows6 is available for reuse. The normal Windows test suite
also checks cancellation and bidirectional I/O using a named pipe without
requiring either driver.
