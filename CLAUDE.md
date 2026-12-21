# Design rules for pktkit-rs

Read this before touching any feature module.

pktkit-rs began as a port of the Go `pktkit` (`../pktkit/`), which is being
discontinued. This crate is the implementation going forward, and the source
of truth for behaviour is whatever the thing being implemented says: the
kernel ABI, the RFCs, the wire format of the peer on the other end. The Go
code is a historical reference — read it for what a feature was meant to do,
not as a specification, and do not fix things there. A faithful port carries
bugs over as faithfully as features: `Device::open` failed on every interface
until it stopped sizing the FILL and COMPLETION rings the way the Go code did.
Diverging from Go is not a defect; being wrong is.

Whatever you add, do not bloat the dependency footprint.

## Crate shape

- One crate, `pktkit`. What was a subpackage in Go is a Cargo *feature*, not a
  separate crate. The default build pulls in zero dependencies.
- Each feature module lives at `src/<feature>.rs` (single file) or
  `src/<feature>/mod.rs` + submodules.
- Feature is declared in `Cargo.toml`. All cryptography comes from
  `purecrypto`; nothing else is acceptable except `libc` (for OS FFI). The
  whole dependency tree is those two crates, with no transitive dependencies,
  and `cargo-deny` enforces it.
- Pub re-exports for the feature go in `src/lib.rs` under the `#[cfg(feature = "...")]` block.

## Type conventions

- Wire types are `#[repr(transparent)] pub struct Foo([u8]);` with
  `Foo::from_slice(&[u8]) -> &Foo` and `from_mut(&mut [u8]) -> &mut Foo`.
  Accessors are `&self`. See `Frame` / `Packet`.
- Owned buffers are `Vec<u8>`. Borrow as `&Foo` to use accessors.
- IP types come from `std::net` (`Ipv4Addr`, `Ipv6Addr`, `IpAddr`). Use
  `crate::IpPrefix` for CIDR. MAC is `crate::MacAddr` (6-byte newtype).
- Config structs (anything callers fill in: `*Config`, `Impairment`,
  `BusyPoll`, …) are `#[non_exhaustive]`, so adding a field is not a breaking
  change. Other crates then cannot use struct literals, so give each one
  chainable setters with the crate-internal `setters!` macro
  (`src/macros.rs`), plus a `new(...)` taking the required fields when
  `Default` cannot fill them in. Examples, README and `tests/` build them
  with setters: `Config::new("eth0").rx_spin(2000)`.
- Wrap raw u8/u16 enums as `#[repr(transparent)] pub struct Foo(pub u16)`
  with `pub const VARIANT: Foo = Foo(0x1234)` — extensible without
  exhaustiveness pain. See `EtherType` / `Protocol`.

## Concurrency

- No async. Devices are `Send + Sync` with synchronous callbacks.
- Handler storage: `Arc<Mutex<Option<HandlerType>>>` so background reader
  threads can clone-and-call without holding the lock.
- Background work uses `std::thread::spawn`. Stop it via an `AtomicBool`
  or by closing the underlying I/O.

## Devices

- `L2Device` / `L3Device` are object-safe. Implementors live in
  `Arc<Self>` typically — `pub fn new(...) -> Arc<Self>`.
- Hub-style attachers (`L2Hub`, `L3Hub`) take `D: L2Device + 'static`.
- Adapters that own L3 → L2 wiring set the L3 device's handler in their
  constructor (via `Arc::downgrade(&self)` to avoid a cycle).

## wasm

- The crate builds for `wasm32-unknown-unknown` and `wasm32-wasip1`, and CI
  checks both. Neither target has threads or host sockets, and on
  `wasm32-unknown-unknown` std's `Instant::now` / `SystemTime::now` panic.
- Read time through `crate::time`: `crate::time::Instant` (which is
  `std::time::Instant` everywhere else), and `crate::time::system_now()` /
  `unix_now()` instead of `SystemTime::now()`.
- Anything that would `thread::spawn`, sleep, or wait on a `Condvar` needs a
  path that works without threads, under `#[cfg(not(target_family =
  "wasm"))]`. Timers become a public `tick`/`poll` method that the caller
  drives. Blocking calls return `WouldBlock`. Code built on host sockets is
  compiled out on wasm.

## Error handling

- Use `crate::Result<T> = std::io::Result<T>` throughout. Map other
  errors with `io::Error::new(io::ErrorKind::InvalidData, ...)`.

## Testing

- Put `#[cfg(test)] mod tests` at the bottom of each file or in
  `src/<feature>/tests.rs`.
- Avoid OS-touching tests that need elevated privileges (TUN/TAP, raw
  sockets). Unit-test wire codecs and state machines on synthetic data.
- For network tests use loopback + ephemeral port (`127.0.0.1:0`).

## Style

- Comments explain *why*, not *what*. Match the surrounding density.
- `#[derive(Debug)]` on every public struct, or a manual `impl Debug`
  when the type contains non-`Debug` fields (Mutex<Box<dyn Write>>, etc.).
- Hot-path functions: `#[inline]` on tiny accessors.
- Re-export module-level types through `pub use` in `lib.rs` only when
  it makes the call site cleaner; the rest stays inside the module.

## Translating Go idioms

For reading the old code, and for the parts of it still worth bringing over.

| Go                                | Rust                                                |
| --------------------------------- | --------------------------------------------------- |
| `[]byte`                          | `&[u8]` or `Vec<u8>`; `&Foo` for typed wrappers     |
| `sync.Mutex`                      | `std::sync::Mutex`                                  |
| `sync/atomic`                     | `std::sync::atomic`                                 |
| `atomic.Pointer[func(...)]`       | `Arc<Mutex<Option<Handler>>>` (close enough)        |
| `chan struct{}`                   | `Arc<(Mutex<bool>, Condvar)>` or `AtomicBool`       |
| `time.Duration`                   | `std::time::Duration`                               |
| `time.Now()`                      | `crate::time::Instant::now()` (see *wasm*)          |
| `crypto/rand.Read`                | `purecrypto::rng::OsRng` (gated features)            |
| `math/rand.Uint32`                | `crate::rand::u32()` (non-crypto)                   |
| `net.IP`                          | `std::net::IpAddr`                                  |
| `netip.Prefix`                    | `crate::IpPrefix`                                   |
| `net.HardwareAddr`                | `crate::MacAddr`                                    |
| `error`                           | `crate::Result<T>` aka `std::io::Result<T>`         |
| `go func() { ... }`               | `std::thread::spawn(move \|\| { ... })`             |
| `defer x.Close()`                 | RAII via Drop                                       |
| `interface{}`                     | `&dyn Any` or a trait + `dyn Trait`                 |
| `sync.Pool`                       | `crate::BufferPool`                                 |

## What NOT to carry over from Go

- Go's per-CPU pools — `BufferPool` is enough.
- Go's `sync.Pool` finalizers — Rust's Drop handles cleanup deterministically.
- `unsafe` pointer aliasing for noescape — use Rust's borrow checker;
  the optimiser usually does the right thing.
- Test helpers that mock the entire net stack — favour smaller targeted
  unit tests over end-to-end harnesses.

## Per-feature notes

- **vtcp**: the TCP state machine includes CUBIC, BBR, recovery, SACK and
  versioned connection snapshots. Keep the wire layout in sync with state
  changes and test save/restore across controllers.
- **slirp**: each peer's TCP/UDP connections backed by `std::net::TcpStream`
  / `UdpSocket` from real OS sockets.
- **vclient**: HTTP/1.1 uses virtual TCP with optional purecrypto TLS.
  DNS supports host sockets and the virtual link. See docs/tcp-snapshots.md
  for stream checkpoints and driver responsibilities.
- **nat**: connection-tracking table keyed by 5-tuple. ALGs are independent
  stateless transforms applied at packet boundaries.
- **xdp / afxdp**: must also build for fullrust
  (`x86_64-unknown-linux-fullrust`): Linux kernel, no libc, `target_os =
  "fullrust"`, not `cfg(unix)`. Every syscall goes through `crate::syscall`,
  which uses libc's `syscall()` on Linux and the `syscall` instruction on
  fullrust. Don't call `libc::` directly in these modules, and don't use
  `std::os::unix` (`std::os::fd` is fine). Kernel structs are pktkit's own
  `#[repr(C)]` types with size asserts, not `libc::` ones.
- **wg**: Noise IK handshake — X25519, ChaCha20-Poly1305, BLAKE2s and HMAC
  all come from `purecrypto`. Don't roll your own primitives. Changes here
  must keep the RFC 7748 / RFC 7693 known-answer tests passing: a
  self-consistent round-trip proves nothing about interoperability.
- **ovpn**: hardest. Has a full TLS 1.2 handshake, run over OpenVPN's own
  reliable transport via `purecrypto::tls::Connection` (sans-I/O: `feed` /
  `pop` / `send` / `recv`). The TLS config is supplied by the caller and needs
  both an identity and an explicit `.rng(...)` entropy source.
- **socks**: pure std; the outbound side is always a `socks::Dialer`, so
  the server never touches host sockets for targets itself (`HostDialer` is
  just another dialer). A UDP association relays from *one* outbound socket
  (per family, or one for both via `bind_udp_dual`): never a socket per
  destination, which would change the source port DNS/QUIC/STUN rely on.
  Names resolve through the dialer by default; don't add host lookups.
- **ipsec**: client only, IKEv1 PSK + transport-mode ESP. It always forces
  NAT-T (a NAT-D hash for our side that cannot match) because userspace
  can't send raw ESP (IP proto 50); never add a non-encapsulated path. Both
  NAT-T dialects matter: RFC (encapsulation mode 4) and draft (61444),
  picked from the server's vendor IDs. The selectors are UDP 1701 on both
  sides. The inner UDP checksum is 0 over IPv4 on purpose (RFC 3948
  §3.1.2). `Session` is sans-I/O and builds on wasm; `Client` is the socket
  driver.
- **l2tp / ppp / Vpn**: `l2tp::Client` and `ppp::Ppp` don't own sockets;
  they're wired through `Transport` / `set_lower_output` so the same code
  runs over UDP or inside ESP. PPP is client-only, IPv4-only, no CCP/MPPE
  encryption (the `mschap` MPPE key helpers take an explicit `Role`; one
  end's send key is the other's receive key). `l2tp::Vpn` callbacks run on
  its supervisor thread and must be able to call `disconnect` or drop the
  last `Arc` without deadlocking: keep that property in any change.
- **Interop for ipsec/l2tp/ppp** is verified only in
  `.github/workflows/l2tp-interop.yml` against real strongSwan, xl2tpd and
  pppd (`interop/l2tp/`). The in-tree fake responders/LNS are for state
  machine tests: a fake that agrees with us proves nothing about
  interoperability. Wire-format changes need that job green, and new
  known-answer tests from the RFCs (2759, 3079) or an independent source,
  never vectors produced by our own code.
- **spec / cli**: the TOML parser is hand-written (no deps; don't add a
  TOML crate). One file per type in `src/spec/types/` plus a registry line;
  validation, hints and implicit `l2adapter`s come from the framework, so a
  type only declares keys and builds. Secret keys (`Kind::Secret` /
  `SecretKey`) take inline / `{ file }` / `{ env }` and are read at build
  time, never at parse time, so `pktkit check` works without them. Spec
  secrets never appear in output: errors, `Debug`, `Display` and `check`
  show only the source. When adding or changing keys, update
  `docs/spec.md` and check it against `pktkit types <TYPE>`.
