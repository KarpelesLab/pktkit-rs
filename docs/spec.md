# Topology spec files

A spec file describes a virtual network in TOML: the **devices** in it, the
**links** between them, and the **services** running on top. The `pktkit`
binary builds and runs one:

```sh
cargo install pktkit --features cli      # or: cargo build --release --features cli

pktkit check topology.toml     # validate, and print the resolved graph
pktkit run -v topology.toml    # build it and run until Ctrl-C
pktkit types                   # the types this build supports
pktkit types vclient           # the keys of one type
```

The same thing is available as a library with the `spec` feature (plus the
features of the types you use): `pktkit::spec::Spec::from_file(path)?.build()?`
(or `Spec::parse(src)?` for a spec held in a string) returns a `Topology`
that owns everything it built, and
`topology.get::<pktkit::vclient::Client>("client")` hands you a device to
drive from your own code.

Runnable examples live in [`examples/topology/`](../examples/topology).

## A first example

```toml
[[device]]
name = "inet"
type = "slirp"              # NAT onto the host's own sockets
address = "10.0.2.2/24"

[[device]]
name = "client"
type = "vclient"            # a virtual host with its own TCP/IP stack
address = "10.0.2.15/24"
connect = "inet"            # joins the slirp stack

[[service]]
name = "web"
type = "tcp-forward"        # host 127.0.0.1:8080 -> 127.0.0.1:8000, through the stack
listen = "127.0.0.1:8080"
via = "client"
target = "127.0.0.1:8000"
```

```text
$ pktkit check forward.toml
devices (in build order):
  inet    slirp       L3 hub; ports: device (L3 device)
  client  vclient     L3 device
links:
  client -> inet: joins L3 hub
services:
  web     tcp-forward uses client
forward.toml: ok
```

## The format

The file is TOML 1.0 (dates and times excepted: there is nothing in a
topology to put them in). It holds two arrays of tables:

- `[[device]]` — anything that moves frames or packets: hubs, NATs,
  virtual hosts, tunnels, OS interfaces, wrappers.
- `[[service]]` — something running on top of the devices, such as a
  forwarder listening on the host.

Every entry has a `name` (letters, digits, `_` and `-`; unique across the
file) and a `type`. The other keys depend on the type and are listed below.

Value kinds:

| kind | written as |
| --- | --- |
| prefix | `"10.0.0.1/24"`: an address and its network |
| IP | `"10.0.0.1"`, `"fd00::1"` |
| socket address | `"127.0.0.1:8080"`, `"[::1]:8080"` |
| host:port | `"vpn.example.com:51820"`, resolved when the topology is built |
| MAC | `"02:00:00:00:00:01"` |
| duration | `"250ms"`, `"1.5s"`, `"2m"`, `"1h"`, `"100us"` |
| key | 32 bytes in standard base64, as `wg genkey` prints them |
| secret | a string, `{ file = "path" }` or `{ env = "VAR" }`: see [Secrets](#secrets) |
| secret key | a key given as a secret |
| reference | the name of another device, or `"device.port"` |

Nested settings (WireGuard peers, NAT port forwards) are arrays of tables:
`[[device.peer]]` after the `[[device]]` they belong to, or inline as
`peer = [{ public_key = "...", allowed_ips = ["10.8.0.2/32"] }]`.

### Secrets

Passwords, pre-shared keys and private keys (every key marked *secret*
below, and in `pktkit types`) take one of three forms:

```toml
password = "correct horse battery staple"   # inline
password = { file = "vpn.password" }        # the contents of a file
password = { env = "VPN_PASSWORD" }         # an environment variable
```

- `{ file = "..." }` is read when the topology is built. A relative path
  is relative to the spec file's directory (from Rust: `Spec::from_file`
  does the same; a spec from `Spec::parse` uses the working directory
  unless `Spec::set_dir` names another). One trailing newline is dropped, so
  `echo secret > vpn.password` works; anything else in the file is part
  of the value. For a WireGuard key, the file `wg genkey` writes will do.
- `{ env = "..." }` is read when the topology is built; an unset variable
  is an error naming it and the key's `line:column`.
- Either may be written as a table, `[device.password]` with `file = ...`
  on the next line. Exactly one of `file` and `env`; an empty secret is
  an error.

Nothing pktkit prints shows a secret's value: errors, `Debug` output and
`pktkit check` show where it comes from instead. `pktkit check` lists the
secrets so you can confirm that:

```text
secrets:
  vpn.psk                  <secret from file vpn.psk>
  vpn.password             <secret from $VPN_PASSWORD>
  socks.users[1].password  <inline secret>
pktkit: warning: vpn.toml:6:7: `psk`: secret file ./vpn.psk: No such file or directory (os error 2)
```

`check` does not read secrets, so a spec checks on a machine without
them; it warns about a secret file that does not exist and a variable
that is not set, and `pktkit check --strict` makes every warning an
error. On unix, both `check` and `run` warn (on stderr, `run` even
without `-v`) when a spec file holding inline secrets, or a secret file,
is readable by its group or by everyone: `chmod 600` it.

### Errors

The whole file is checked before anything is built. Every error is
`file:line:column: message` and points at the key or value at fault:

```text
topology.toml:12:1: unknown key `adress` in device `client` (vclient); did you mean `address`?
topology.toml:14:11: no device named `inte`; did you mean `inet`?
topology.toml:20:11: layer mismatch: `dhcpd` is an L2 device and `inet` (slirp, an L3 hub) only takes L3 devices; its ports are `inet.device` (L3 device)
topology.toml:31:11: `client` is a single L3 device and is already used (connected by `client` at 9:11); it is the target of `other`'s connect too. Join them through an l3hub instead
topology.toml:7:15: `private_key`: a key is 32 bytes (44 base64 characters), this is 5 bytes
```

Errors never echo a key's or a secret's value.

## Devices, hubs and links

Each device is one of four **classes**:

| class | what it is | links |
| --- | --- | --- |
| L2 device | one Ethernet station (`tap`, `dhcp`, `qemu` dialing, `l2adapter`) | exactly one |
| L3 device | one IP endpoint (`vclient`, `tun`, `l2tp`) | exactly one |
| L2 hub | an Ethernet switch (`l2hub`) | any number of L2 devices join it |
| L3 hub | something L3 devices join (`l3hub`, `slirp`, `nat`) | any number of L3 devices join it |

A device's **`connect`** key links it to another device. What happens
depends on the classes at either end:

| from | to | wiring |
| --- | --- | --- |
| L2 device | L2 device | point-to-point |
| L2 device | L2 hub | joins the hub |
| L3 device | L3 device | point-to-point |
| L3 device | L3 hub | joins the hub (`slirp` and `nat` give each one a namespace of its own) |
| L3 device | L2 device or hub | through an **implicit `l2adapter`** (ARP, NDP, gateway) |
| L2 device | L3 device | through an implicit `l2adapter` on the target |
| L2 device | L3 hub | an error: connect to one of the hub's L3 ports instead |

The implicit adapter takes `mac`, `gateway`, `gateway6` and `dhcp` from
the L3 device's own keys (`vclient` and `tun` have them).

A single device links to exactly one thing: two devices connecting to the
same `vclient` is an error, and the fix is a hub between them. Hubs have no
`connect` of their own; others connect to them.

### Ports

Some devices have **named ports**, reached as `"device.port"`:

- `slirp`: `device`, the stack as one L3 device (for an `l3hub`'s
  `default_route`, or a single L2 peer through an adapter).
- `nat`: `inside` and `outside`, its two sides as L3 devices. Referencing
  the NAT by its bare name joins its inside in a namespace of its own;
  `nat.inside` is the single shared inside interface. Its `connect` wires
  `outside`.

### Wrappers

`pcap` and `impair` **wrap** another device: they take its class and its
place in the graph. The wrapped device has no `connect` of its own; the
wrapper's `connect` carries its link. Wrappers stack:

```toml
[[device]]
name = "host"
type = "vclient"
address = "192.168.1.10/24"
gateway = "192.168.1.1"

[[device]]
name = "slow"
type = "impair"
wrap = "host"
delay = "40ms"
loss = 0.01

[[device]]
name = "cap"
type = "pcap"
wrap = "slow"
file = "host.pcap"
connect = "lan"     # host -> impair -> capture -> implicit l2adapter -> lan
```

Devices are built dependencies first (what a device wraps or attaches to),
otherwise in file order; cycles are reported. Links are wired once every
device is built, then services start.

## Device types

Each type is available when pktkit is built with its feature; the `cli`
feature enables them all. `Topology::get::<T>(name)` returns the listed
object.

### `l2hub` — Ethernet switch

MAC-learning switch with aging. Object: `pktkit::L2Hub`.

| key | | |
| --- | --- | --- |
| `max_forward_depth` | optional | how many hubs deep a frame may be forwarded synchronously |

### `l3hub` — IP router

Routes between the L3 devices that join it by longest prefix match on the
addresses and routes they advertise. Object: `pktkit::L3Hub`.

| key | | |
| --- | --- | --- |
| `default_route` | optional | reference to an L3 device to attach as the route for addresses no device owns (e.g. `"inet.device"`) |
| `icmp_source` | optional | IP: source of the hub's ICMP Time Exceeded |

### `l2adapter` — put an L3 device on L2 (feature `l2adapter`)

Links add one implicitly; write one out when a link cannot express it,
e.g. a NAT's inside on a LAN. Object: `pktkit::L2Adapter`.

| key | | |
| --- | --- | --- |
| `wrap` | required | reference to the L3 device (e.g. `"nat.inside"`) |
| `connect` | optional | the L2 device or hub to join |
| `mac` | optional | the adapter's MAC (default: random, locally administered) |
| `gateway` | optional | IP: next hop for off-subnet destinations |
| `gateway6` | optional | IPv6 next hop beside an IPv4 `gateway` |
| `dhcp` | optional | run a DHCP client for the device's address (feature `dhcp`) |

### `slirp` — NAT to the host's sockets (feature `slirp`)

Packets from the virtual side become real `TcpStream`s and `UdpSocket`s on
the host: no privileges needed. An L3 hub; each device joining it gets its
own namespace. Port `device`. Object: `pktkit::slirp::Stack`.

| key | | |
| --- | --- | --- |
| `address` | required | prefix: the stack's address and network |
| `mtu` | optional | link MTU to the guests, 576–65535 (default 1500) |
| `deny` | optional | prefixes: host destinations guests may not reach |

### `vclient` — virtual host (feature `vclient`)

A TCP/IP stack of its own, for services and library code to dial from. An
L3 device. Object: `pktkit::vclient::Client`.

| key | | |
| --- | --- | --- |
| `address` | optional* | prefix; *required unless `dhcp = true` |
| `address6` | optional | prefix in the other IP family, for dual stack |
| `dns` | optional | IPs: DNS servers for name lookups |
| `dns_from` | optional | reference to an `l2tp` device: use the DNS servers it is assigned, replacing `dns` each time it comes up; implies `virtual_dns` unless that is set |
| `virtual_dns` | optional | send DNS over the virtual network, not the host's sockets |
| `mtu` | optional | MTU TCP sizes segments for (default 1500) |
| `connect` | optional | where it links |
| `mac`, `gateway`, `gateway6`, `dhcp` | optional | the implicit adapter's settings on an L2 link |

### `nat` — IPv4 NAT (feature `nat`)

An L3 hub on its inside; `connect` wires its outside. Ports `inside`,
`outside`. Object: `pktkit::nat::Nat`.

| key | | |
| --- | --- | --- |
| `inside` | required | IPv4 prefix of the inside interface |
| `outside` | one of | IPv4 prefix of the outside interface |
| `outside_from` | one of | reference to an `l2tp` device: the outside address is the one it is assigned, set again on every reconnect (mappings made under the old address are dropped) |
| `connect` | optional | where the outside links |
| `defrag` | optional | reassemble IPv4 fragments before translating |
| `alg` | optional | ALGs: any of `"ftp"`, `"tftp"`, `"sip"`, `"irc"`, `"h323"`, `"pptp"` |
| `port_forward` | optional | `[[device.port_forward]]` entries, below |

`port_forward` entries forward to the inside host with the `to` address:
a device that joined the NAT by name (the forward follows it into its
namespace), or else a host on the `nat.inside` interface:

| key | | |
| --- | --- | --- |
| `proto` | required | `"tcp"` or `"udp"` |
| `port` | required | port on the outside address |
| `to` | required | inside IPv4 socket address |

### `l2tp` — L2TP/IPsec VPN client (feature `l2tp-vpn`)

A VPN client as one L3 device, whose IPv4 address the server assigns over
PPP. It connects in the background when the topology starts and
reconnects with exponential backoff whenever the link drops; each up and
down is printed to stderr. Usually a `nat` connects to it, with
`outside_from` naming it, and `vclient`s take its DNS servers with
`dns_from`. Plain L2TP (no `psk`) needs only the `l2tp` and `ppp`
features. Closing the topology says goodbye to the server and waits a
few seconds at most for it to answer. Object: `pktkit::l2tp::Vpn`.

| key | | |
| --- | --- | --- |
| `server` | required | the server's host name (resolved on every attempt) or IP |
| `username` | required | PPP user name |
| `password` | required | secret: PPP password |
| `psk` | optional | secret: IPsec pre-shared key: L2TP/IPsec (feature `ipsec`); without it, plain L2TP over UDP |
| `ipsec` | optional | IPsec options table, below (needs `psk`) |
| `port` | optional | plain L2TP only: the server's UDP port (default 1701) |
| `hostname` | optional | Host Name sent to the LNS (default `"pktkit"`) |
| `secret` | optional | secret: L2TP tunnel secret, if the server uses one |
| `auth` | optional | PPP authentication to accept: any of `"pap"`, `"chap"`, `"mschapv2"` (default all) |
| `mru` | optional | PPP MRU to ask for, 576–1500 |
| `connect_timeout` | optional | duration one attempt may take to bring the link up (default 30s) |
| `reconnect` | optional | reconnect after the link drops (default true) |
| `reconnect_max` | optional | cap on the doubling wait between attempts (default 60s) |
| `ipcp_grace` | optional | how long IPCP may stay down on an up link, the server renegotiating it, before the VPN reconnects (default 10s) |
| `connect` | optional | where the tunnel's traffic goes, if not a NAT connecting here |

The `ipsec` table, as `[device.ipsec]` after the device or inline as
`ipsec = { ... }`; every key is optional and the defaults suit current
servers (strongSwan, libreswan, Windows RRAS, MikroTik):

| key | | |
| --- | --- | --- |
| `ike` | | phase 1 proposals in order: `"aes256-sha256"`, `"aes128-sha256"`, `"aes256-sha1"`, `"aes128-sha1"`, `"3des-sha256"`, `"3des-sha1"` |
| `esp` | | ESP proposals in order, same names (the hash is the HMAC) |
| `dh` | | phase 1 groups in order: `"modp2048"` (default), `"modp3072"`, `"modp4096"`, `"modp1024"` |
| `pfs` | | a group for perfect forward secrecy in phase 2 |
| `allow_modp1024` | | accept the weak `"modp1024"` in `dh` or `pfs` |
| `aggressive` | | Aggressive Mode (only if the server requires it; one `dh` group) |
| `local_id`, `remote_id` | | identities: an IP, a host name, or `user@host` |
| `port` | | the server's IKE port (default 500) |
| `ike_lifetime`, `esp_lifetime` | | durations, at least 60s (defaults 8h, 1h) |
| `dpd_interval`, `dpd_timeout` | | Dead Peer Detection (defaults 30s, 150s; `"0s"` interval: off) |
| `keepalive` | | NAT keepalive interval (default 20s; `"0s"`: off) |
| `handshake_timeout` | | give up on phases 1 and 2 after this long (default 30s) |

```toml
[[device]]
name = "vpn"
type = "l2tp"
server = "vpn.example.com"
psk = { file = "vpn.psk" }          # next to this file
username = "alice"
password = { env = "VPN_PASSWORD" }
ipsec = { ike = ["aes256-sha256", "3des-sha1"], dh = ["modp2048"] }

[[device]]
name = "nat"
type = "nat"
inside = "192.168.77.1/24"
outside_from = "vpn"        # the address the VPN is assigned
connect = "vpn"
```

Credentials given inline sit in the spec file in clear: prefer
`{ file = ... }` or `{ env = ... }` ([Secrets](#secrets)), or keep the file
readable by you alone.

### `tun` and `tap` — OS interfaces (feature `tuntap`)

Need root or `CAP_NET_ADMIN`. pktkit opens the interface; giving it an
address and bringing it up stays with `ip` / `ifconfig`. `tun` is an L3
device, `tap` an L2 device. Objects: `pktkit::tuntap::Tun`, `Tap`.

| key | | |
| --- | --- | --- |
| `ifname` | optional | interface name; unset lets the OS pick |
| `address` | optional | `tun` only: prefix hubs route to the device |
| `connect` | optional | where it links |
| `mac`, `gateway`, `gateway6`, `dhcp` | optional | `tun` only: implicit adapter settings |

### `wg` — WireGuard (feature `wg`)

Every peer that completes a handshake gets an L3 device of its own, joined
to the `connect` hub (an `l3hub` to route between peers, a `slirp` to give
each its own NAT to the internet). A peer with an `endpoint` is dialed, so
the same type serves as client, server or both. The build log prints the
public key. Object: `pktkit::wg::Adapter`.

| key | | |
| --- | --- | --- |
| `private_key` | required | secret key: this side's private key |
| `address` | required | prefix each peer device reports when it has no `allowed_ips` |
| `connect` | required | reference to the L3 hub peers join |
| `listen` | optional | UDP socket address (default `0.0.0.0:0`) |
| `require_allowed_ips` | optional | drop traffic from peers without `allowed_ips` |
| `peer` | optional | `[[device.peer]]` entries, below |

| peer key | | |
| --- | --- | --- |
| `public_key` | required | key: the peer's public key |
| `preshared_key` | optional | secret key: a preshared key |
| `allowed_ips` | optional | prefixes accepted from the peer and routed to it |
| `endpoint` | optional | host:port to dial |
| `keepalive` | optional | duration: persistent keepalive interval |

### `qemu` — QEMU socket netdev (feature `qemu`)

QEMU's `-netdev socket` framing over TCP or a Unix socket. With `listen`
it accepts any number of VMs and joins each to the `connect` L2 hub
(required); with `dial` it is one L2 device. Objects:
`pktkit::qemu::Listener`, `pktkit::qemu::Conn`.

| key | | |
| --- | --- | --- |
| `listen` | one of | `"host:port"` or `"unix:/path"` to accept on |
| `dial` | one of | `"host:port"` or `"unix:/path"` to connect to |
| `connect` | optional* | where the traffic goes; *required with `listen` |
| `max_peers` | optional | listener: most VMs at once (default 1024) |
| `idle_timeout` | optional | listener: hang up on a silent VM after this long |

### `pcap` — capture (feature `pcap`)

Wraps a device; everything crossing it is written to a pcap file
(Ethernet for an L2 device, raw IP for L3), unbuffered so a killed process
loses nothing. Object: `pktkit::pcap::TapL2` or `TapL3`.

| key | | |
| --- | --- | --- |
| `wrap` | required | reference to the device to capture |
| `file` | required | the file to write (truncated) |
| `connect` | optional | where the wrapped device links |

### `dhcp` — DHCP server (feature `dhcp`)

An L2 device: join it to the hub it serves. Object: `pktkit::dhcp::Server`.

| key | | |
| --- | --- | --- |
| `address` | required | IPv4 prefix: the server's address and the network handed out |
| `range_start`, `range_end` | required | the pool, inside `address`'s network |
| `router` | optional | default gateway handed to clients |
| `dns` | optional | IPv4 DNS servers handed to clients |
| `lease_time` | optional | duration (default 1h) |
| `mac` | optional | the server's MAC |
| `static_lease` | optional | `[[device.static_lease]]` entries with `mac` and `ip` |
| `connect` | optional | the hub to serve |

### `impair` — a bad link (feature `impair`)

Wraps a device and impairs its traffic in both directions. Object:
`pktkit::impair::ImpairL2` or `ImpairL3`.

| key | | |
| --- | --- | --- |
| `wrap` | required | reference to the device |
| `connect` | optional | where the wrapped device links |
| `delay`, `jitter` | optional | durations |
| `loss`, `duplicate`, `corrupt`, `ecn_mark` | optional | probabilities, 0.0–1.0 |
| `rate_bps` | optional | link rate in bits/s (0: unlimited) |
| `queue_limit` | optional | packets queued for the rate limit |
| `seed` | optional | random seed, for reproducible runs |

## Service types

### `tcp-forward` — host port into the virtual network (feature `vclient`)

Accepts TCP on the host; each connection is dialed onward from a `vclient`
and relayed both ways. Object: the host `std::net::TcpListener`.

| key | | |
| --- | --- | --- |
| `listen` | required | host socket address to accept on |
| `via` | required | reference to the `vclient` that dials |
| `target` | required | socket address to dial in the virtual network |
| `connect_timeout` | optional | duration (default 10s) |

### `socks5` — SOCKS proxy into the virtual network (features `socks`, `vclient`)

A SOCKS5 proxy on a host port (SOCKS4 and 4a too) whose connections are
dialed from a `vclient`, and whose host names that `vclient` resolves, so
they go wherever it routes, a VPN included. UDP ASSOCIATE relays over
virtual UDP. Object: `pktkit::socks::Server`.

| key | | |
| --- | --- | --- |
| `listen` | required | host socket address to accept on |
| `via` | required | reference to the `vclient` that dials and resolves |
| `users` | optional | `[[service.users]]` entries with `username` and `password` (a secret): require an RFC 1929 login |
| `socks4` | optional | accept SOCKS4/4a (default true; off, and not allowed, with `users`) |
| `udp` | optional | serve UDP ASSOCIATE (default true) |
| `udp_addr` | optional | IP: host address the UDP relay binds and announces |
| `resolve_on_host` | optional | resolve names with the host's resolver instead of the `vclient`'s DNS |
| `connect_timeout` | optional | duration a dial may take (default 10s) |
| `idle_timeout` | optional | close relays idle this long (default 5m; `"0s"`: never) |
| `max_connections` | optional | client connections at once (default 1024) |

For names to resolve through the virtual network, give the `vclient`
`dns` (or `dns_from`) and `virtual_dns = true`;
[`examples/topology/l2tp-socks.toml`](../examples/topology/l2tp-socks.toml)
puts it all together.

## Running

`pktkit run` builds the topology and then waits; stop it with Ctrl-C or
SIGTERM. `-v` logs every step to stderr (devices built, links wired, the
address each listener bound, WireGuard public keys). An error while
building closes what was already built and exits non-zero. Secrets given
as `{ file = ... }` or `{ env = ... }` are read at this point.

## Adding a type

Types are registered in `src/spec/types/`: one file per type declaring a
static `TypeInfo` (its keys, its shape — class, ports and what `connect`
wires — and a `build` function), plus one line in the registry in
`src/spec/types/mod.rs`. Validation, "did you mean" hints, reference
resolution, layer checks, build order and implicit adapters come from the
framework. The module documentation of `src/spec/types/mod.rs` walks
through it.
