//! L2TP over an IPsec ESP channel.

use std::fmt;
use std::sync::Arc;

use super::super::{Client, Transport};
use crate::Result;
use crate::ipsec;

/// A [`Transport`] carrying L2TP inside an established
/// [`ipsec::Client`]'s ESP SA, as UDP between the two L2TP ports.
///
/// The SA's traffic selectors name those ports (1701 on both sides unless
/// the IPsec configuration says otherwise), and the IPsec client refuses
/// to send anything else, so the ports here must match them.
pub struct IpsecTransport {
    ipsec: Arc<ipsec::Client>,
    local_port: u16,
    remote_port: u16,
}

impl fmt::Debug for IpsecTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecTransport")
            .field("ipsec", &self.ipsec)
            .field("local_port", &self.local_port)
            .field("remote_port", &self.remote_port)
            .finish()
    }
}

impl IpsecTransport {
    /// Send from `local_port` to the server's `remote_port` through
    /// `ipsec`: normally 1701 and 1701.
    pub fn new(ipsec: Arc<ipsec::Client>, local_port: u16, remote_port: u16) -> Arc<Self> {
        Arc::new(IpsecTransport {
            ipsec,
            local_port,
            remote_port,
        })
    }

    /// The ports of a configuration's selectors: ours (1701 when it
    /// proposes any port, since L2TP servers expect that one) and the
    /// server's.
    pub fn ports_of(cfg: &ipsec::Config) -> (u16, u16) {
        let local = match cfg.local_protected_port {
            0 => super::super::DEFAULT_PORT,
            p => p,
        };
        (local, cfg.protected_port)
    }

    /// Route the server's decrypted L2TP datagrams to `client`, replacing
    /// the IPsec client's UDP handler. Holds the client weakly.
    pub fn attach(&self, client: &Arc<Client>) {
        let weak = Arc::downgrade(client);
        let remote = self.remote_port;
        self.ipsec.set_udp_handler(move |src, _dst, payload| {
            if src != remote {
                return;
            }
            if let Some(c) = weak.upgrade() {
                c.input(payload);
            }
        });
    }

    /// The IPsec client underneath.
    pub fn ipsec(&self) -> &Arc<ipsec::Client> {
        &self.ipsec
    }
}

impl Transport for IpsecTransport {
    fn send(&self, datagram: &[u8]) -> Result<()> {
        self.ipsec
            .send_udp(self.local_port, self.remote_port, datagram)
    }
}
