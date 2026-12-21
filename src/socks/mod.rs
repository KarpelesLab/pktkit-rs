//! SOCKS4, SOCKS4a and SOCKS5 proxy server.
//!
//! The [`codec`] module, the wire formats alone, builds on every target.
//! The server and dialers need host sockets and threads, and are absent on
//! `wasm32`.
#![cfg_attr(
    not(target_family = "wasm"),
    doc = "
[`Server`] listens on a real host TCP port and opens its outbound
connections through a [`Dialer`]. Hand it a `vclient::Client` (with the
`vclient` feature on) and local applications reach a virtual network as if
it were theirs: CONNECT dials over virtual TCP, UDP ASSOCIATE relays over
virtual UDP, and hostnames resolve through the client (unless
[`ServerConfig::resolve_on_host`] is set), so with `virtual_dns` on the
client no query leaks to the host's DNS. [`HostDialer`] dials with the
host's own sockets instead, which makes a plain SOCKS server.

Supported:

- SOCKS4 CONNECT, and SOCKS4a hostnames. BIND is rejected.
- SOCKS5 (RFC 1928) with NO AUTHENTICATION REQUIRED, or RFC 1929
  username/password against [`ServerConfig::credentials`] or a closure
  given to [`ServerConfig::auth`]. CONNECT and UDP ASSOCIATE; BIND is
  answered with \"command not supported\".

A UDP association relays through one outbound socket, as a real SOCKS
server does: every destination sees the same source port, which DNS, QUIC,
STUN and games expect. The socket serves both address families when the
dialer offers one from [`Dialer::bind_udp_dual`] (`vclient::Client` always
does; [`HostDialer`] where the OS allows it), and is otherwise one per
family from [`Dialer::bind_udp`]. Replies are passed back only from the
endpoints the client has sent to, an IPv4 sender always as an IPv4 address.
"
)]
#![cfg_attr(
    all(feature = "vclient", not(target_family = "wasm")),
    doc = "
# Example

```no_run
use pktkit::socks::{Server, ServerConfig};
use pktkit::vclient::{Client, ClientConfig};
# fn main() -> std::io::Result<()> {
let client = Client::new(ClientConfig::default()
    .prefix(\"10.0.0.2/24\".parse().unwrap())
    .dns(vec![\"10.0.0.1\".parse().unwrap()])
    .virtual_dns(true));
// ... connect `client` to a virtual network ...
let server = Server::bind(ServerConfig::new(\"127.0.0.1:1080\".parse().unwrap()), client)?;
server.spawn()?;
# Ok(()) }
```
"
)]

pub mod codec;
#[cfg(not(target_family = "wasm"))]
mod dialer;
#[cfg(not(target_family = "wasm"))]
mod server;

pub use codec::{Command, Method, Reply, TargetAddr};
#[cfg(not(target_family = "wasm"))]
pub use dialer::{DatagramSocket, Dialer, HostDialer, Stream};
#[cfg(not(target_family = "wasm"))]
pub use server::{CredentialCheck, Server, ServerConfig};

#[cfg(all(test, not(target_family = "wasm")))]
mod tests;
