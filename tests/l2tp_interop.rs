//! L2TP + PPP (optionally inside IPsec) against real servers: xl2tpd with
//! pppd as the LNS, strongSwan as the IKEv1 responder. Every test is
//! `#[ignore]`d and skips itself unless its environment is set;
//! `interop/l2tp/` holds the server setup and `.github/workflows/
//! l2tp-interop.yml` runs it.
//!
//! - `PKTKIT_L2TP_SERVER=10.99.0.2:1701`: plain L2TP over UDP.
//! - `PKTKIT_L2TP_IPSEC_SERVER=10.99.0.2:500` and `PKTKIT_IPSEC_PSK`:
//!   L2TP inside an ESP transport-mode SA. `PKTKIT_IPSEC_AGGRESSIVE=1`
//!   uses Aggressive Mode.
//!
//! The PPP users are the ones `interop/l2tp/` provisions: `papuser` /
//! `pappass`, `chapuser` / `chappass`, `msuser` / `mspass`. Each test
//! allows only its own authentication protocol, so pppd (which offers
//! CHAP first) has to be steered to it by our LCP Naks. Once IPCP is up,
//! an ICMP echo to the pppd end of the link must come back.
//!
//! Run them one at a time (`--test-threads=1`): concurrent IPsec SAs from
//! one address would share the server's transport-mode policy.
#![cfg(all(
    feature = "ipsec",
    feature = "l2tp",
    feature = "ppp",
    not(target_family = "wasm")
))]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pktkit::ipsec;
use pktkit::l2tp::{self, Transport};
use pktkit::ppp::{AuthProtocol, Ppp, PppConfig, PppState};
use pktkit::{L3Device, Packet};

const TIMEOUT: Duration = Duration::from_secs(20);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn ppp_config(auth: AuthProtocol) -> PppConfig {
    let (user, pass) = match auth {
        AuthProtocol::Pap => ("papuser", "pappass"),
        AuthProtocol::ChapMd5 => ("chapuser", "chappass"),
        AuthProtocol::MsChapV2 => ("msuser", "mspass"),
        a => panic!("no test user for {a:?}"),
    };
    PppConfig::new(user, pass)
        .allow_pap(auth == AuthProtocol::Pap)
        .allow_chap_md5(auth == AuthProtocol::ChapMd5)
        .allow_mschapv2(auth == AuthProtocol::MsChapV2)
}

/// Wire PPP onto an L2TP client, establish the call and bring PPP up to
/// IPCP Opened. The handlers hold weak references so the two can be
/// dropped.
fn ppp_over_l2tp(l2tp: &Arc<l2tp::Client>, auth: AuthProtocol) -> Arc<Ppp> {
    let ppp = Ppp::new(ppp_config(auth));
    let weak_ppp = Arc::downgrade(&ppp);
    l2tp.set_ppp_handler(move |f| {
        if let Some(p) = weak_ppp.upgrade() {
            p.input_frame(f);
        }
    });
    let weak_l2tp = Arc::downgrade(l2tp);
    ppp.set_lower_output(move |f| {
        if let Some(l) = weak_l2tp.upgrade() {
            let _ = l.send_ppp(f);
        }
    });
    l2tp.connect(TIMEOUT)
        .unwrap_or_else(|e| panic!("L2TP session: {e} ({:?})", l2tp.down_reason()));
    eprintln!("L2TP session up, starting PPP ({auth:?})");
    ppp.start();
    let deadline = Instant::now() + TIMEOUT;
    while ppp.state() != PppState::Opened {
        assert!(
            Instant::now() < deadline,
            "PPP not open: state {:?}, last error {:?}",
            ppp.state(),
            ppp.last_error()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let info = ppp.link_info().expect("link info");
    eprintln!("PPP up: {info:?}");
    assert_eq!(ppp.auth_protocol(), Some(auth));
    assert!(!info.local.is_unspecified(), "no address assigned");
    assert!(!info.dns.is_empty(), "no DNS server from IPCP");
    if let Some(dns) = env("PKTKIT_PPP_DNS") {
        assert_eq!(info.dns[0], dns.parse::<Ipv4Addr>().unwrap());
    }
    ppp
}

fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let payload = b"pktkit l2tp interop";
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let c = pktkit::checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = (20 + icmp.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 1, 0, 0]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let c = pktkit::checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// Ping the pppd end of the link through PPP and wait for the reply.
fn ping_peer(ppp: &Arc<Ppp>) {
    let local = ppp.local_addr().unwrap();
    let peer = ppp.peer_addr().expect("pppd sent no address of its own");
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let tx = Mutex::new(tx);
    ppp.set_handler(Arc::new(move |p: &Packet| {
        let _ = tx.lock().unwrap().send(p.as_bytes().to_vec());
        Ok(())
    }));
    let id = 0x7070;
    for seq in 1..=5u16 {
        ppp.send(Packet::from_slice(&icmp_echo(local, peer, id, seq)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while let Ok(p) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            if p.len() >= ihl + 8
                && p[9] == 1
                && p[12..16] == peer.octets()
                && p[ihl] == 0
                && p[ihl + 4..ihl + 6] == id.to_be_bytes()
            {
                eprintln!("echo reply from {peer} (seq {seq})");
                return;
            }
        }
    }
    panic!("no ICMP echo reply from {peer}");
}

fn shutdown(l2tp: &Arc<l2tp::Client>, ppp: &Arc<Ppp>) {
    Ppp::close(ppp);
    let deadline = Instant::now() + Duration::from_secs(3);
    while ppp.state() != PppState::Dead && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = l2tp.close();
    let deadline = Instant::now() + Duration::from_secs(5);
    while l2tp.state() != l2tp::State::Closed && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn plain(auth: AuthProtocol) {
    let Some(server) = env("PKTKIT_L2TP_SERVER") else {
        eprintln!("skipped: PKTKIT_L2TP_SERVER is not set (see interop/l2tp/)");
        return;
    };
    let server: SocketAddr = server.parse().expect("PKTKIT_L2TP_SERVER");
    let l2tp = l2tp::Client::connect_udp(l2tp::Config::new("pktkit-interop"), server).unwrap();
    let ppp = ppp_over_l2tp(&l2tp, auth);
    ping_peer(&ppp);
    shutdown(&l2tp, &ppp);
}

/// L2TP datagrams as UDP 1701 <-> 1701 through the ESP SA.
struct IpsecTransport(Arc<ipsec::Client>);

impl Transport for IpsecTransport {
    fn send(&self, datagram: &[u8]) -> pktkit::Result<()> {
        self.0.send_udp(1701, 1701, datagram)
    }
}

fn over_ipsec(auth: AuthProtocol) {
    let (Some(server), Some(psk)) = (env("PKTKIT_L2TP_IPSEC_SERVER"), env("PKTKIT_IPSEC_PSK"))
    else {
        eprintln!(
            "skipped: PKTKIT_L2TP_IPSEC_SERVER / PKTKIT_IPSEC_PSK are not set (see interop/l2tp/)"
        );
        return;
    };
    let mut cfg = ipsec::Config::new(server.parse().expect("PKTKIT_L2TP_IPSEC_SERVER"), psk);
    if env("PKTKIT_IPSEC_AGGRESSIVE").is_some_and(|v| v == "1") {
        cfg = cfg.aggressive(true);
    }
    let sa = ipsec::Client::connect(cfg).expect("IPsec SA");
    eprintln!("IPsec SA up from {}", sa.local_addr());
    let l2tp = l2tp::Client::new(
        l2tp::Config::new("pktkit-interop"),
        Arc::new(IpsecTransport(sa.clone())),
    );
    let weak = Arc::downgrade(&l2tp);
    sa.set_udp_handler(move |src, _dst, d| {
        if src == 1701
            && let Some(l) = weak.upgrade()
        {
            l.input(d);
        }
    });
    let ppp = ppp_over_l2tp(&l2tp, auth);
    ping_peer(&ppp);
    shutdown(&l2tp, &ppp);
    assert_eq!(sa.state(), ipsec::State::Established);
    sa.close();
}

#[test]
#[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
fn l2tp_ppp_pap() {
    plain(AuthProtocol::Pap);
}

#[test]
#[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
fn l2tp_ppp_chap() {
    plain(AuthProtocol::ChapMd5);
}

#[test]
#[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
fn l2tp_ppp_mschapv2() {
    plain(AuthProtocol::MsChapV2);
}

#[test]
#[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
fn ipsec_l2tp_ppp_pap() {
    over_ipsec(AuthProtocol::Pap);
}

#[test]
#[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
fn ipsec_l2tp_ppp_chap() {
    over_ipsec(AuthProtocol::ChapMd5);
}

#[test]
#[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
fn ipsec_l2tp_ppp_mschapv2() {
    over_ipsec(AuthProtocol::MsChapV2);
}

/// `l2tp::Vpn`, the three layers as one reconnecting L3 device, against the
/// same servers. Besides the variables above:
///
/// - `PKTKIT_L2TP_HTTP=http://10.99.0.80/` and `PKTKIT_L2TP_HTTP_BODY`: an
///   HTTP server in the server's namespace, reached through the tunnel by a
///   `vclient` on the VPN; the body must contain the given text.
/// - `PKTKIT_L2TP_DNS_NAME=service.pktkit.test`: a name only the DNS server
///   pppd hands out knows; it must resolve, through the tunnel, to the HTTP
///   server's address.
/// - `PKTKIT_L2TP_CONTROL="sudo -n interop/l2tp/server.sh"`: how the
///   reconnect tests make the server drop the session (`kick-ppp`, then
///   `xl2tpd` to restart it).
#[cfg(all(feature = "l2tp-vpn", feature = "vclient"))]
mod vpn {
    use super::*;
    use pktkit::IpPrefix;
    use pktkit::l2tp::{Vpn, VpnConfig, VpnState};
    use pktkit::ppp::LinkInfo;
    use pktkit::vclient;
    use std::net::IpAddr;

    const CONNECT: Duration = Duration::from_secs(60);

    fn credentials(auth: AuthProtocol) -> (&'static str, &'static str) {
        match auth {
            AuthProtocol::Pap => ("papuser", "pappass"),
            AuthProtocol::ChapMd5 => ("chapuser", "chappass"),
            AuthProtocol::MsChapV2 => ("msuser", "mspass"),
            a => panic!("no test user for {a:?}"),
        }
    }

    /// A VPN configuration for the server under test, or `None` (the test
    /// skips) when its environment is not set.
    fn config(ipsec: bool, auth: AuthProtocol) -> Option<VpnConfig> {
        let (user, pass) = credentials(auth);
        let cfg = if ipsec {
            let (Some(server), Some(psk)) =
                (env("PKTKIT_L2TP_IPSEC_SERVER"), env("PKTKIT_IPSEC_PSK"))
            else {
                eprintln!("skipped: PKTKIT_L2TP_IPSEC_SERVER / PKTKIT_IPSEC_PSK are not set");
                return None;
            };
            let server: SocketAddr = server.parse().expect("PKTKIT_L2TP_IPSEC_SERVER");
            let mut cfg = VpnConfig::new(server.ip().to_string(), user, pass).psk(psk);
            let icfg = cfg.ipsec.as_mut().unwrap();
            icfg.server = SocketAddr::new(icfg.server.ip(), server.port());
            if env("PKTKIT_IPSEC_AGGRESSIVE").is_some_and(|v| v == "1") {
                icfg.aggressive = true;
            }
            cfg
        } else {
            let Some(server) = env("PKTKIT_L2TP_SERVER") else {
                eprintln!("skipped: PKTKIT_L2TP_SERVER is not set");
                return None;
            };
            let server: SocketAddr = server.parse().expect("PKTKIT_L2TP_SERVER");
            VpnConfig::new(server.ip().to_string(), user, pass).l2tp_port(server.port())
        };
        // Steered to one protocol, as the hand-wired tests are: the server
        // offers MS-CHAPv2 first and must accept our Nak.
        let ppp = cfg
            .ppp
            .clone()
            .allow_pap(auth == AuthProtocol::Pap)
            .allow_chap_md5(auth == AuthProtocol::ChapMd5)
            .allow_mschapv2(auth == AuthProtocol::MsChapV2);
        Some(
            cfg.ppp(ppp)
                .l2tp(l2tp::Config::new("pktkit-vpn-interop"))
                .reconnect(false)
                .connect_timeout(Duration::from_secs(30)),
        )
    }

    fn check_link(vpn: &Arc<Vpn>, link: &LinkInfo, auth: AuthProtocol) {
        eprintln!("VPN up: {link:?}");
        assert_eq!(vpn.state(), VpnState::Up);
        assert_eq!(vpn.link_info().as_ref(), Some(link));
        assert_eq!(vpn.ppp().auth_protocol(), Some(auth));
        assert!(!link.local.is_unspecified(), "no address assigned");
        assert!(link.peer.is_some(), "pppd sent no address of its own");
        assert!(!link.dns.is_empty(), "no DNS server from IPCP");
        if let Some(dns) = env("PKTKIT_PPP_DNS") {
            assert_eq!(link.dns[0], dns.parse::<Ipv4Addr>().unwrap());
        }
        // pppd runs with `mru 1400`.
        assert!(
            (576..=1500).contains(&link.mtu),
            "implausible MTU {}",
            link.mtu
        );
        assert_eq!(
            vpn.addr(),
            IpPrefix::new(IpAddr::V4(link.local), 32),
            "the device's address is not the one IPCP assigned"
        );
    }

    /// An ICMP echo to the pppd end through the device itself.
    fn ping_through(vpn: &Arc<Vpn>, link: &LinkInfo) {
        let peer = link.peer.unwrap();
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let tx = Mutex::new(tx);
        vpn.set_handler(Arc::new(move |p: &Packet| {
            let _ = tx.lock().unwrap().send(p.as_bytes().to_vec());
            Ok(())
        }));
        let id = 0x7171;
        for seq in 1..=5u16 {
            vpn.send(Packet::from_slice(&icmp_echo(link.local, peer, id, seq)))
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while let Ok(p) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                let ihl = usize::from(p[0] & 0x0f) * 4;
                if p.len() >= ihl + 8
                    && p[9] == 1
                    && p[12..16] == peer.octets()
                    && p[ihl] == 0
                    && p[ihl + 4..ihl + 6] == id.to_be_bytes()
                {
                    eprintln!("echo reply from {peer} through the Vpn (seq {seq})");
                    return;
                }
            }
        }
        panic!("no ICMP echo reply from {peer} through the Vpn");
    }

    /// A `vclient` on the VPN with the address and DNS servers IPCP gave:
    /// TCP to the HTTP server in the server's namespace, and a name only
    /// the tunnel's DNS server knows.
    fn services_through(vpn: &Arc<Vpn>, link: &LinkInfo) {
        let Some(url) = env("PKTKIT_L2TP_HTTP") else {
            eprintln!("no PKTKIT_L2TP_HTTP: not testing TCP through the tunnel");
            return;
        };
        let client = vclient::Client::new(
            vclient::ClientConfig::default()
                .prefix(IpPrefix::new(IpAddr::V4(link.local), 32))
                .mtu(u32::from(link.mtu))
                .dns(link.dns.iter().map(|&d| IpAddr::V4(d)).collect())
                .virtual_dns(true),
        );
        pktkit::connect_l3(client.clone(), vpn.clone());
        let want = env("PKTKIT_L2TP_HTTP_BODY");
        let get = |url: &str| {
            let r = client
                .http_get(url)
                .unwrap_or_else(|e| panic!("GET {url} through the tunnel: {e}"));
            eprintln!("GET {url}: {} ({} bytes)", r.status, r.body.len());
            assert_eq!(r.status, 200, "GET {url}");
            if let Some(want) = &want {
                assert!(r.text().contains(want.as_str()), "GET {url}: {}", r.text());
            }
        };
        get(&url);
        if let Some(name) = env("PKTKIT_L2TP_DNS_NAME") {
            let addrs = client
                .resolve(&name)
                .unwrap_or_else(|e| panic!("resolving {name} through the tunnel: {e}"));
            eprintln!("{name} -> {addrs:?}");
            let host = url
                .trim_start_matches("http://")
                .split(['/', ':'])
                .next()
                .unwrap();
            if let Ok(ip) = host.parse::<IpAddr>() {
                assert!(addrs.contains(&ip), "{name} resolved to {addrs:?}");
            }
            get(&url.replacen(host, &name, 1));
        }
        let _ = client.close();
    }

    fn up_and_through(ipsec: bool, auth: AuthProtocol) {
        let Some(cfg) = config(ipsec, auth) else {
            return;
        };
        let vpn = Vpn::new(cfg);
        let link = vpn
            .connect(CONNECT)
            .unwrap_or_else(|e| panic!("Vpn::connect: {e}"));
        check_link(&vpn, &link, auth);
        if ipsec {
            let sa = vpn.ipsec().expect("no IPsec SA under an IPsec VPN");
            assert_eq!(sa.state(), ipsec::State::Established);
        } else {
            assert!(vpn.ipsec().is_none());
        }
        ping_through(&vpn, &link);
        services_through(&vpn, &link);
        // A live server acknowledges every goodbye.
        assert!(
            vpn.disconnect_and_wait(Duration::from_secs(10)),
            "goodbyes not acknowledged"
        );
        assert_eq!(vpn.state(), VpnState::Closed);
        assert!(vpn.link_info().is_none());
        assert!(vpn.l2tp().is_none(), "session left behind after disconnect");
    }

    fn control(what: &str) -> bool {
        let Some(cmd) = env("PKTKIT_L2TP_CONTROL") else {
            return false;
        };
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{cmd} {what}"))
            .status()
            .unwrap_or_else(|e| panic!("{cmd} {what}: {e}"));
        assert!(status.success(), "{cmd} {what}: {status}");
        true
    }

    /// Wait for the link to go down (the server dropped it), then for the
    /// VPN to bring it back by itself, and pass traffic again.
    fn down_then_up(vpn: &Arc<Vpn>, downs: &mpsc::Receiver<String>, auth: AuthProtocol) {
        let why = downs
            .recv_timeout(Duration::from_secs(30))
            .expect("the link did not go down when the server dropped it");
        eprintln!("link down: {why}");
        let link = vpn
            .wait_up(CONNECT)
            .unwrap_or_else(|e| panic!("did not come back up: {e}"));
        check_link(vpn, &link, auth);
        ping_through(vpn, &link);
        services_through(vpn, &link);
    }

    fn reconnect(ipsec: bool) {
        let auth = AuthProtocol::MsChapV2;
        let Some(cfg) = config(ipsec, auth) else {
            return;
        };
        if env("PKTKIT_L2TP_CONTROL").is_none() {
            eprintln!("skipped: PKTKIT_L2TP_CONTROL is not set");
            return;
        }
        let vpn = Vpn::new(
            cfg.reconnect(true)
                .backoff_min(Duration::from_secs(1))
                .backoff_max(Duration::from_secs(4)),
        );
        let (tx, downs) = mpsc::channel::<String>();
        let tx = Mutex::new(tx);
        vpn.on_down(move |why| {
            let _ = tx.lock().unwrap().send(why.to_string());
        });
        let link = vpn
            .connect(CONNECT)
            .unwrap_or_else(|e| panic!("Vpn::connect: {e}"));
        check_link(&vpn, &link, auth);
        ping_through(&vpn, &link);

        // pppd goes away gracefully: LCP Terminate-Request, then xl2tpd
        // clears the call (CDN) and keeps the tunnel.
        eprintln!("--- server kills pppd");
        assert!(control("kick-ppp"));
        down_then_up(&vpn, &downs, auth);

        // xl2tpd restarts: the whole tunnel goes, and comes back.
        eprintln!("--- server restarts xl2tpd");
        assert!(control("xl2tpd"));
        down_then_up(&vpn, &downs, auth);

        assert!(vpn.disconnect_and_wait(Duration::from_secs(10)));
        assert_eq!(vpn.state(), VpnState::Closed);
    }

    #[test]
    #[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
    fn vpn_plain_mschapv2() {
        up_and_through(false, AuthProtocol::MsChapV2);
    }

    #[test]
    #[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
    fn vpn_plain_pap() {
        up_and_through(false, AuthProtocol::Pap);
    }

    #[test]
    #[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
    fn vpn_plain_chap() {
        up_and_through(false, AuthProtocol::ChapMd5);
    }

    #[test]
    #[ignore = "needs xl2tpd + pppd (interop/l2tp)"]
    fn vpn_plain_reconnect() {
        reconnect(false);
    }

    #[test]
    #[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
    fn vpn_ipsec_mschapv2() {
        up_and_through(true, AuthProtocol::MsChapV2);
    }

    #[test]
    #[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
    fn vpn_ipsec_pap() {
        up_and_through(true, AuthProtocol::Pap);
    }

    #[test]
    #[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
    fn vpn_ipsec_chap() {
        up_and_through(true, AuthProtocol::ChapMd5);
    }

    #[test]
    #[ignore = "needs strongSwan + xl2tpd + pppd (interop/l2tp)"]
    fn vpn_ipsec_reconnect() {
        reconnect(true);
    }
}
