//! The VPN against a fake server: an LNS, a PPP authenticator handing out
//! addresses and DNS servers, and whatever IP endpoint a test puts behind
//! it, over loopback UDP or (with `ipsec`) inside ESP.

use super::super::wire::{self, ControlBuilder, avp, msg};
use super::*;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

const PEER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);
const ASSIGNED: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);
const DNS1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 53);
const DNS2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 54);

const LCP: u16 = 0xc021;
const PAP: u16 = 0xc023;
const IPCP: u16 = 0x8021;
const IPV4: u16 = 0x0021;

fn ppp_frame(proto: u16, info: &[u8]) -> Vec<u8> {
    let mut f = vec![0xff, 0x03];
    f.extend_from_slice(&proto.to_be_bytes());
    f.extend_from_slice(info);
    f
}

/// Protocol and information field, whichever compressions were used.
fn ppp_decode(f: &[u8]) -> Option<(u16, &[u8])> {
    let f = f.strip_prefix(&[0xff, 0x03]).unwrap_or(f);
    if f.first()? & 1 == 1 {
        Some((u16::from(f[0]), &f[1..]))
    } else {
        Some((u16::from_be_bytes([f[0], *f.get(1)?]), &f[2..]))
    }
}

fn ctl(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut p = vec![code, id];
    p.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    p.extend_from_slice(data);
    p
}

/// The authenticator end of PPP: LCP asking for PAP, then IPCP handing
/// out `ASSIGNED` and two DNS servers.
struct PppPeer {
    user: String,
    password: String,
    id: u8,
    lcp_req_sent: bool,
    acked_client: bool,
    acked_by_client: bool,
    /// We terminated IPCP and have not negotiated it again.
    ipcp_terminated: bool,
    /// Answer IPCP Configure-Requests after a terminate with
    /// Terminate-Ack, as a peer whose IPCP stays closed does.
    refuse_ipcp: bool,
    /// Every control packet received, as (protocol, code).
    log: Vec<(u16, u8)>,
}

impl PppPeer {
    fn new() -> Self {
        PppPeer {
            user: "alice".into(),
            password: "s3cret".into(),
            id: 0,
            lcp_req_sent: false,
            acked_client: false,
            acked_by_client: false,
            ipcp_terminated: false,
            refuse_ipcp: false,
            log: Vec::new(),
        }
    }

    /// A new call: the link starts over, the knobs and log stay.
    fn reset(&mut self) {
        let log = std::mem::take(&mut self.log);
        let refuse_ipcp = self.refuse_ipcp;
        *self = PppPeer {
            log,
            refuse_ipcp,
            ..PppPeer::new()
        };
    }

    fn ipcp_req(&mut self) -> Vec<u8> {
        let id = self.next_id();
        let mut o = vec![3, 6];
        o.extend_from_slice(&PEER_ADDR.octets());
        ppp_frame(IPCP, &ctl(1, id, &o))
    }

    fn next_id(&mut self) -> u8 {
        self.id = self.id.wrapping_add(1);
        self.id
    }

    fn lcp_req(&mut self) -> Vec<u8> {
        let id = self.next_id();
        // Authentication-Protocol: PAP.
        ppp_frame(LCP, &ctl(1, id, &[3, 4, 0xc0, 0x23]))
    }

    /// Frames to send back, and an IPv4 packet if that is what came.
    fn handle(&mut self, frame: &[u8]) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
        let mut r = Vec::new();
        let Some((proto, info)) = ppp_decode(frame) else {
            return (r, None);
        };
        if proto == IPV4 {
            return (r, Some(info.to_vec()));
        }
        if info.len() < 4 {
            return (r, None);
        }
        let (code, id) = (info[0], info[1]);
        let len = (u16::from_be_bytes([info[2], info[3]]) as usize).min(info.len());
        let data = &info[4..len];
        self.log.push((proto, code));
        match (proto, code) {
            (LCP, 1) => {
                if !self.lcp_req_sent {
                    self.lcp_req_sent = true;
                    r.push(self.lcp_req());
                }
                r.push(ppp_frame(LCP, &ctl(2, id, data)));
                self.acked_client = true;
            }
            (LCP, 2) => self.acked_by_client = true,
            (LCP, 3 | 4) => r.push(self.lcp_req()),
            (LCP, 5) => {
                r.push(ppp_frame(LCP, &ctl(6, id, &[])));
                self.acked_client = false;
                self.acked_by_client = false;
                self.lcp_req_sent = false;
            }
            (LCP, 9) => {
                let mut d = vec![0; 4];
                d.extend_from_slice(data.get(4..).unwrap_or_default());
                r.push(ppp_frame(LCP, &ctl(10, id, &d)));
            }
            (PAP, 1) => {
                let ulen = data[0] as usize;
                let user = &data[1..1 + ulen];
                let plen = data[1 + ulen] as usize;
                let pw = &data[2 + ulen..2 + ulen + plen];
                if user == self.user.as_bytes() && pw == self.password.as_bytes() {
                    r.push(ppp_frame(PAP, &ctl(2, id, &[0])));
                    r.push(self.ipcp_req());
                } else {
                    r.push(ppp_frame(PAP, &ctl(3, id, b"\x03bad")));
                }
            }
            (IPCP, 1) if self.ipcp_terminated && self.refuse_ipcp => {
                r.push(ppp_frame(IPCP, &ctl(6, id, &[])));
            }
            (IPCP, 1) => {
                if std::mem::take(&mut self.ipcp_terminated) {
                    // The client asks again: we negotiate too.
                    r.push(self.ipcp_req());
                }
                let (mut nak, mut rej) = (Vec::new(), Vec::new());
                let mut o = data;
                while o.len() >= 2 && o[1] >= 2 && o.len() >= o[1] as usize {
                    let (opt, rest) = o.split_at(o[1] as usize);
                    o = rest;
                    let want = match opt[0] {
                        3 => ASSIGNED,
                        129 => DNS1,
                        131 => DNS2,
                        _ => {
                            rej.extend_from_slice(opt);
                            continue;
                        }
                    };
                    if opt[2..] != want.octets() {
                        nak.extend_from_slice(&[opt[0], 6]);
                        nak.extend_from_slice(&want.octets());
                    }
                }
                let (code, body) = if !rej.is_empty() {
                    (4, rej)
                } else if !nak.is_empty() {
                    (3, nak)
                } else {
                    (2, data.to_vec())
                };
                r.push(ppp_frame(IPCP, &ctl(code, id, &body)));
            }
            _ => {}
        }
        (r, None)
    }
}

/// The LNS: just enough of the control channel to set up one call, and
/// the PPP peer behind its session.
struct Lns {
    tid: u16,
    sid: u16,
    client_tid: u16,
    client_sid: u16,
    ns: u16,
    nr: u16,
    ppp: PppPeer,
    /// Message types received, in order.
    seen: Vec<u16>,
}

impl Lns {
    fn new() -> Self {
        Lns {
            tid: 0x0a0a,
            sid: 0x0b0b,
            client_tid: 0,
            client_sid: 0,
            ns: 0,
            nr: 0,
            ppp: PppPeer::new(),
            seen: Vec::new(),
        }
    }

    fn msg(&mut self, session: u16, f: impl FnOnce(&mut ControlBuilder<'_>)) -> Vec<u8> {
        let mut b = ControlBuilder::new(self.client_tid, session, None);
        f(&mut b);
        let mut m = b.finish();
        wire::set_ns_nr(&mut m, self.ns, self.nr);
        self.ns = self.ns.wrapping_add(1);
        m
    }

    fn zlb(&self) -> Vec<u8> {
        wire::build_zlb(self.client_tid, self.ns, self.nr)
    }

    fn data(&self, frame: &[u8]) -> Vec<u8> {
        wire::build_data(self.client_tid, self.client_sid, None, false, frame)
    }

    fn stopccn(&mut self) -> Vec<u8> {
        let rc = super::super::ResultCode::new(1, None, "").encode();
        let tid = self.tid;
        self.msg(0, |b| {
            b.avp_u16(true, avp::MESSAGE_TYPE, msg::STOPCCN)
                .avp_u16(true, avp::ASSIGNED_TUNNEL_ID, tid)
                .avp(true, avp::RESULT_CODE, &rc);
        })
    }

    /// Datagrams to send back, and IPv4 packets for the far end.
    fn handle(&mut self, d: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut out, mut ip) = (Vec::new(), Vec::new());
        let Some((h, body)) = wire::parse_header(d) else {
            return (out, ip);
        };
        if !h.control {
            if h.session_id == self.sid {
                let (frames, pkt) = self.ppp.handle(body);
                out.extend(frames.iter().map(|f| self.data(f)));
                ip.extend(pkt);
            }
            return (out, ip);
        }
        let Ok(c) = wire::decode_control(body, None) else {
            return (out, ip);
        };
        let Some(t) = c.msg_type else {
            return (out, ip);
        };
        let (ns, _) = h.seq.expect("control messages are sequenced");
        if t == msg::SCCRQ && ns == 0 && c.assigned_tunnel_id != Some(self.client_tid) {
            // A new tunnel, not a retransmission: start over.
            self.ns = 0;
            self.nr = 0;
            self.ppp.reset();
        }
        if ns != self.nr {
            // A retransmission: acknowledge again.
            out.push(self.zlb());
            return (out, ip);
        }
        self.nr = self.nr.wrapping_add(1);
        self.seen.push(t);
        match t {
            msg::SCCRQ => {
                self.client_tid = c.assigned_tunnel_id.expect("SCCRQ names its tunnel");
                let tid = self.tid;
                let m = self.msg(0, |b| {
                    b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCRP)
                        .avp(true, avp::PROTOCOL_VERSION, &[1, 0])
                        .avp(true, avp::HOST_NAME, b"lns")
                        .avp(true, avp::FRAMING_CAPABILITIES, &3u32.to_be_bytes())
                        .avp_u16(true, avp::ASSIGNED_TUNNEL_ID, tid);
                });
                out.push(m);
            }
            msg::ICRQ => {
                self.client_sid = c.assigned_session_id.expect("ICRQ names its session");
                let (sid, to) = (self.sid, self.client_sid);
                let m = self.msg(to, |b| {
                    b.avp_u16(true, avp::MESSAGE_TYPE, msg::ICRP).avp_u16(
                        true,
                        avp::ASSIGNED_SESSION_ID,
                        sid,
                    );
                });
                out.push(m);
            }
            _ => out.push(self.zlb()),
        }
        (out, ip)
    }
}

type Sink = Box<dyn Fn(&[u8]) + Send + Sync>;

/// The fake server's state and its two outputs: datagrams to the client,
/// and IP packets to whatever stands behind the PPP peer.
pub(crate) struct Server {
    lns: Mutex<Lns>,
    to_client: Mutex<Option<Sink>>,
    ip_out: Mutex<Option<Sink>>,
    /// Drop everything the client sends: a server gone silent.
    mute: AtomicBool,
}

impl Server {
    fn new() -> Arc<Server> {
        Arc::new(Server {
            lns: Mutex::new(Lns::new()),
            to_client: Mutex::new(None),
            ip_out: Mutex::new(None),
            mute: AtomicBool::new(false),
        })
    }

    /// Handle one datagram from the client. Nothing is locked while the
    /// outputs run: the far end may answer from inside its `send`.
    fn input(&self, d: &[u8]) {
        if self.mute.load(Ordering::SeqCst) {
            return;
        }
        let (out, ip) = self.lns.lock().unwrap().handle(d);
        self.send_client(&out);
        if let Some(f) = &*self.ip_out.lock().unwrap() {
            for p in ip {
                f(&p);
            }
        }
    }

    fn send_client(&self, out: &[Vec<u8>]) {
        if let Some(f) = &*self.to_client.lock().unwrap() {
            for d in out {
                f(d);
            }
        }
    }

    /// Send an IPv4 packet to the client through the tunnel.
    fn inject_ip(&self, pkt: &[u8]) {
        let d = self.lns.lock().unwrap().data(&ppp_frame(IPV4, pkt));
        self.send_client(&[d]);
    }

    fn stopccn(&self) {
        let d = self.lns.lock().unwrap().stopccn();
        self.send_client(&[d]);
    }

    /// The PPP peer closes IPCP, leaving LCP up.
    fn ipcp_terminate(&self) {
        let d = {
            let mut l = self.lns.lock().unwrap();
            l.ppp.ipcp_terminated = true;
            let id = l.ppp.next_id();
            l.data(&ppp_frame(IPCP, &ctl(5, id, &[])))
        };
        self.send_client(&[d]);
    }

    pub(crate) fn seen(&self) -> Vec<u16> {
        self.lns.lock().unwrap().seen.clone()
    }

    fn ppp_log(&self) -> Vec<(u16, u8)> {
        self.lns.lock().unwrap().ppp.log.clone()
    }

    /// Answer IP with IP: swap the addresses and send it back.
    fn reflect(self: &Arc<Self>) {
        let w = Arc::downgrade(self);
        *self.ip_out.lock().unwrap() = Some(Box::new(move |p| {
            let Some(s) = w.upgrade() else { return };
            let mut p = p.to_vec();
            let (src, dst) = (p[12..16].to_vec(), p[16..20].to_vec());
            p[12..16].copy_from_slice(&dst);
            p[16..20].copy_from_slice(&src);
            s.inject_ip(&p);
        }));
    }
}

/// The server on a loopback UDP socket, served by a thread until dropped.
pub(crate) struct UdpServer {
    pub(crate) server: Arc<Server>,
    pub(crate) addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl UdpServer {
    fn start(server: Arc<Server>) -> UdpServer {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let addr = sock.local_addr().unwrap();
        let peer = Arc::new(Mutex::new(None::<SocketAddr>));
        let (s2, p2) = (sock.clone(), peer.clone());
        *server.to_client.lock().unwrap() = Some(Box::new(move |d| {
            if let Some(to) = *p2.lock().unwrap() {
                let _ = s2.send_to(d, to);
            }
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (srv, st) = (server.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while !st.load(Ordering::Relaxed) {
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    *peer.lock().unwrap() = Some(from);
                    srv.input(&buf[..n]);
                }
            }
        });
        UdpServer {
            server,
            addr,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn plain_config(server: SocketAddr) -> VpnConfig {
    VpnConfig::new("127.0.0.1", "alice", "s3cret")
        .l2tp_port(server.port())
        .l2tp(
            Config::new("lac")
                .local_addr("127.0.0.1:0".parse().unwrap())
                .retransmit_initial(Duration::from_millis(200)),
        )
        .connect_timeout(Duration::from_secs(10))
        .backoff_min(Duration::from_millis(50))
}

fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let udp = crate::build::build_udp(src.into(), dst.into(), 4000, 7, payload);
    crate::build::build_ipv4(src, dst, crate::Protocol::UDP, 64, &udp)
}

fn wait_until(limit: Duration, what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + limit;
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn plain_udp_comes_up_carries_ip_and_closes_top_down() {
    let srv = Server::new();
    srv.reflect();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(plain_config(udp.addr));
    let ups = Arc::new(Mutex::new(Vec::new()));
    let u2 = ups.clone();
    vpn.on_up(move |l| u2.lock().unwrap().push(l.clone()));
    let downs = Arc::new(Mutex::new(Vec::new()));
    let d2 = downs.clone();
    vpn.on_down(move |why| d2.lock().unwrap().push(why.to_string()));

    let link = vpn.connect(Duration::from_secs(10)).unwrap();
    assert_eq!(link.local, ASSIGNED);
    assert_eq!(link.peer, Some(PEER_ADDR));
    assert_eq!(link.dns, [DNS1, DNS2]);
    assert_eq!(vpn.state(), VpnState::Up);
    assert_eq!(ups.lock().unwrap().len(), 1);
    assert_eq!(vpn.addr(), IpPrefix::new(IpAddr::V4(ASSIGNED), 32));
    assert!(vpn.l2tp().is_some());

    // IP both ways through the device.
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    vpn.set_handler(Arc::new(move |p| {
        let _ = tx.lock().unwrap().send(p.as_bytes().to_vec());
        Ok(())
    }));
    let pkt = ipv4_udp(ASSIGNED, Ipv4Addr::new(192, 0, 2, 9), b"ping");
    vpn.send(Packet::from_slice(&pkt)).unwrap();
    let back = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&back[12..16], &[192, 0, 2, 9]);
    assert_eq!(&back[16..20], &ASSIGNED.octets());
    assert!(back.ends_with(b"ping"));

    // A registration after the fact hears about the link at once.
    let late = Arc::new(Mutex::new(None));
    let l2 = late.clone();
    vpn.on_up(move |l| *l2.lock().unwrap() = Some(l.local));
    assert_eq!(*late.lock().unwrap(), Some(ASSIGNED));

    assert!(vpn.disconnect_and_wait(Duration::from_secs(10)));
    assert_eq!(vpn.state(), VpnState::Closed);
    // LCP said goodbye before L2TP did: CDN, then StopCCN.
    assert!(srv.ppp_log().contains(&(LCP, 5)), "{:?}", srv.ppp_log());
    let seen = srv.seen();
    let tail: Vec<u16> = seen
        .iter()
        .copied()
        .filter(|t| *t >= msg::STOPCCN)
        .collect();
    assert!(tail.ends_with(&[msg::CDN, msg::STOPCCN]), "{seen:?}");
    assert_eq!(downs.lock().unwrap().len(), 1);
    assert!(vpn.send(Packet::from_slice(&pkt)).is_err());
}

#[test]
fn wrong_password_fails_connect_and_stops_without_reconnect() {
    let udp = UdpServer::start(Server::new());
    let mut cfg = plain_config(udp.addr).reconnect(false);
    cfg.ppp = PppConfig::new("alice", "wrong");
    let vpn = Vpn::new(cfg);
    let e = vpn.connect(Duration::from_secs(10)).unwrap_err();
    assert!(e.to_string().contains("ppp"), "{e}");
    wait_until(Duration::from_secs(10), "closed", || {
        vpn.state() == VpnState::Closed
    });
    // PPP's failure took L2TP down with it.
    wait_until(Duration::from_secs(5), "StopCCN", || {
        udp.server.seen().contains(&msg::STOPCCN)
    });
    assert!(vpn.last_error().is_some());
}

#[test]
fn server_stopccn_takes_the_link_down_and_it_reconnects() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(plain_config(udp.addr));
    let downs = Arc::new(Mutex::new(Vec::new()));
    let d2 = downs.clone();
    vpn.on_down(move |why| d2.lock().unwrap().push(why.to_string()));
    let ups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let u2 = ups.clone();
    vpn.on_up(move |_| {
        u2.fetch_add(1, Ordering::SeqCst);
    });
    vpn.connect(Duration::from_secs(10)).unwrap();
    let first = vpn.l2tp().unwrap();

    // A fresh LNS for the next tunnel, then the old one hangs up.
    srv.stopccn();
    wait_until(Duration::from_secs(5), "down", || {
        !downs.lock().unwrap().is_empty()
    });
    assert!(downs.lock().unwrap()[0].contains("StopCCN"), "{downs:?}");
    *srv.lns.lock().unwrap() = Lns::new();
    // Up only once the callbacks have returned, a moment after they count.
    wait_until(Duration::from_secs(10), "back up", || {
        ups.load(Ordering::SeqCst) == 2 && vpn.state() == VpnState::Up
    });
    assert!(!Arc::ptr_eq(&first, &vpn.l2tp().unwrap()));
    assert_eq!(first.state(), L2tpState::Closed);
    vpn.disconnect();
}

#[test]
fn unreachable_server_backs_off_and_close_interrupts() {
    // Nothing answers here.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let cfg = plain_config(silent.local_addr().unwrap())
        .connect_timeout(Duration::from_millis(300))
        .backoff_min(Duration::from_secs(30));
    let vpn = Vpn::new(cfg);
    let e = vpn.connect(Duration::from_secs(5)).unwrap_err();
    assert!(e.to_string().contains("l2tp"), "{e}");
    wait_until(Duration::from_secs(5), "waiting", || {
        vpn.state() == VpnState::Waiting
    });
    let t0 = std::time::Instant::now();
    vpn.disconnect();
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(vpn.state(), VpnState::Closed);
    assert!(vpn.start().is_err());
}

/// Counts of the callbacks a VPN ran, and the reasons it went down.
#[derive(Clone, Default)]
struct Calls {
    ups: Arc<std::sync::atomic::AtomicUsize>,
    downs: Arc<Mutex<Vec<String>>>,
}

impl Calls {
    fn watch(vpn: &Vpn) -> Calls {
        let c = Calls::default();
        let ups = c.ups.clone();
        vpn.on_up(move |_| {
            ups.fetch_add(1, Ordering::SeqCst);
        });
        let downs = c.downs.clone();
        vpn.on_down(move |why| downs.lock().unwrap().push(why.to_string()));
        c
    }

    fn ups(&self) -> usize {
        self.ups.load(Ordering::SeqCst)
    }

    fn downs(&self) -> usize {
        self.downs.lock().unwrap().len()
    }
}

/// The background thread is gone once it has let go of its `Arc`.
fn wait_supervisor_gone(vpn: &Arc<Vpn>) {
    wait_until(Duration::from_secs(1), "supervisor exit", || {
        Arc::strong_count(vpn) == 1
    });
}

fn fast_ppp(cfg: VpnConfig) -> VpnConfig {
    cfg.ppp(PppConfig::new("alice", "s3cret").restart_timer(Duration::from_millis(100)))
}

#[test]
fn ipcp_terminated_alone_comes_back_on_the_same_tunnel() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(fast_ppp(plain_config(udp.addr)));
    let calls = Calls::watch(&vpn);
    vpn.connect(Duration::from_secs(10)).unwrap();
    let tunnel = vpn.l2tp().unwrap();

    srv.ipcp_terminate();
    // Down at once, so that users drop the old address...
    wait_until(Duration::from_secs(2), "down", || calls.downs() == 1);
    assert!(calls.downs.lock().unwrap()[0].contains("IPCP"));
    // ...and up again once PPP has renegotiated IPCP, LCP and the tunnel
    // untouched.
    wait_until(Duration::from_secs(5), "back up", || {
        calls.ups() == 2 && vpn.state() == VpnState::Up
    });
    assert!(Arc::ptr_eq(&tunnel, &vpn.l2tp().unwrap()));
    assert!(!srv.ppp_log().contains(&(LCP, 5)), "{:?}", srv.ppp_log());
    assert_eq!(vpn.link_info().unwrap().local, ASSIGNED);
    vpn.disconnect();
    assert_eq!((calls.ups(), calls.downs()), (2, 2));
}

#[test]
fn ipcp_down_past_the_grace_period_reconnects() {
    let srv = Server::new();
    srv.lns.lock().unwrap().ppp.refuse_ipcp = true;
    let udp = UdpServer::start(srv.clone());
    let cfg = fast_ppp(plain_config(udp.addr)).ipcp_grace(Duration::from_millis(300));
    let vpn = Vpn::new(cfg);
    let calls = Calls::watch(&vpn);
    vpn.connect(Duration::from_secs(10)).unwrap();
    let first = vpn.l2tp().unwrap();

    let t0 = std::time::Instant::now();
    srv.ipcp_terminate();
    wait_until(Duration::from_secs(2), "down", || calls.downs() == 1);
    wait_until(Duration::from_secs(10), "reconnected", || calls.ups() == 2);
    // The grace period, not PPP giving up on IPCP (10 tries of 100 ms).
    assert!(t0.elapsed() >= Duration::from_millis(300));
    assert!(!Arc::ptr_eq(&first, &vpn.l2tp().unwrap()));
    assert_eq!(first.state(), L2tpState::Closed);
    // PPP was still up: it got a goodbye before the tunnel went.
    assert!(srv.ppp_log().contains(&(LCP, 5)), "{:?}", srv.ppp_log());
    assert!(
        vpn.last_error().unwrap().contains("IPCP down"),
        "{:?} {:?} {:?} {:?}",
        vpn.last_error(),
        calls.downs.lock().unwrap(),
        t0.elapsed(),
        srv.ppp_log()
    );
    vpn.disconnect();
    assert_eq!((calls.ups(), calls.downs()), (2, 2));
}

#[test]
fn disconnect_from_on_up_returns_at_once_and_closes() {
    let udp = UdpServer::start(Server::new());
    let vpn = Vpn::new(plain_config(udp.addr));
    let calls = Calls::watch(&vpn);
    let took = Arc::new(Mutex::new(None));
    {
        let (w, took) = (Arc::downgrade(&vpn), took.clone());
        vpn.on_up(move |_| {
            let Some(v) = w.upgrade() else { return };
            let t0 = std::time::Instant::now();
            v.disconnect();
            *took.lock().unwrap() = Some(t0.elapsed());
            // Waiting from here would wait for this very callback.
            assert!(v.wait_up(Duration::from_secs(5)).is_err());
        });
    }
    let t0 = std::time::Instant::now();
    // The link was never up for `connect`: closed under it.
    assert!(vpn.connect(Duration::from_secs(10)).is_err());
    wait_until(Duration::from_secs(1), "closed", || {
        vpn.state() == VpnState::Closed
    });
    assert!(t0.elapsed() < Duration::from_secs(2));
    let took = took.lock().unwrap().expect("on_up ran");
    assert!(took < Duration::from_millis(100), "{took:?}");
    // Every callback of the batch ran, and the link's down followed.
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
    wait_supervisor_gone(&vpn);
    assert!(vpn.start().is_err());
}

#[test]
fn close_from_on_down_returns_at_once_and_stops_reconnecting() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(plain_config(udp.addr));
    let calls = Calls::watch(&vpn);
    let took = Arc::new(Mutex::new(None));
    {
        let (w, took) = (Arc::downgrade(&vpn), took.clone());
        vpn.on_down(move |_| {
            let Some(v) = w.upgrade() else { return };
            let t0 = std::time::Instant::now();
            L3Device::close(&*v).unwrap();
            *took.lock().unwrap() = Some(t0.elapsed());
        });
    }
    vpn.connect(Duration::from_secs(10)).unwrap();
    srv.stopccn();
    wait_until(Duration::from_secs(1), "closed", || {
        vpn.state() == VpnState::Closed
    });
    let took = took.lock().unwrap().expect("on_down ran");
    assert!(took < Duration::from_millis(100), "{took:?}");
    wait_supervisor_gone(&vpn);
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
}

#[test]
fn last_arc_dropped_in_a_callback() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(plain_config(udp.addr));
    let weak = Arc::downgrade(&vpn);
    vpn.connect(Duration::from_secs(10)).unwrap();
    let holder = Arc::new(Mutex::new(Some(vpn)));
    {
        let holder = holder.clone();
        weak.upgrade().unwrap().on_down(move |_| {
            if let Some(v) = holder.lock().unwrap().take() {
                v.disconnect();
            }
        });
    }
    srv.stopccn();
    // The background thread's own `Arc` is the last: `Drop` runs there, on
    // its way out, without waiting for itself.
    wait_until(Duration::from_secs(1), "dropped", || {
        weak.upgrade().is_none()
    });
    assert!(holder.lock().unwrap().is_none());
}

#[test]
fn lifecycle_connect_twice_and_nothing_after_disconnect() {
    let udp = UdpServer::start(Server::new());
    let vpn = Vpn::new(plain_config(udp.addr));
    let calls = Calls::watch(&vpn);
    let other = {
        let vpn = vpn.clone();
        std::thread::spawn(move || vpn.connect(Duration::from_secs(10)))
    };
    let a = vpn.connect(Duration::from_secs(10)).unwrap();
    let b = other.join().unwrap().unwrap();
    assert_eq!(a, b);
    assert_eq!(vpn.connect(Duration::from_secs(1)).unwrap(), a);
    assert_eq!(calls.ups(), 1, "one background thread, one link");

    vpn.disconnect();
    assert_eq!(vpn.state(), VpnState::Closed);
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
    let t0 = std::time::Instant::now();
    assert!(vpn.wait_up(Duration::from_secs(5)).is_err());
    assert!(vpn.connect(Duration::from_secs(5)).is_err());
    assert!(t0.elapsed() < Duration::from_millis(100));
    vpn.disconnect();
    wait_supervisor_gone(&vpn);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
}

#[test]
fn disconnect_while_the_tunnel_is_being_set_up() {
    // Nothing answers: the background thread sits in L2TP's connect.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let cfg = plain_config(silent.local_addr().unwrap()).connect_timeout(Duration::from_secs(30));
    let vpn = Vpn::new(cfg);
    let calls = Calls::watch(&vpn);
    vpn.start().unwrap();
    wait_until(Duration::from_secs(2), "tunnel", || vpn.l2tp().is_some());
    let t0 = std::time::Instant::now();
    vpn.disconnect();
    // Neither the connect timeout nor the unanswered StopCCN's wait.
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    assert_eq!(vpn.state(), VpnState::Closed);
    wait_supervisor_gone(&vpn);
    assert_eq!((calls.ups(), calls.downs()), (0, 0));
    assert!(vpn.disconnect_and_wait(Duration::from_secs(10)));
}

/// The tear-downs' threads are gone, and with them the last references
/// to the sessions.
fn wait_teardowns_gone(vpn: &Vpn) {
    assert!(
        vpn.teardowns
            .wait_idle(Instant::now() + Duration::from_secs(10)),
        "tear-down still running"
    );
    assert!(vpn.l2tp().is_none());
}

#[test]
fn disconnect_from_the_packet_handler_is_prompt() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(fast_ppp(plain_config(udp.addr)));
    let calls = Calls::watch(&vpn);
    vpn.connect(Duration::from_secs(10)).unwrap();
    let tunnel = vpn.l2tp().unwrap();
    let took = Arc::new(Mutex::new(None));
    {
        let (w, took) = (Arc::downgrade(&vpn), took.clone());
        // On the L2TP reader thread, which carries the goodbyes' answers.
        vpn.set_handler(Arc::new(move |_| {
            if let Some(v) = w.upgrade() {
                let t0 = std::time::Instant::now();
                v.disconnect();
                *took.lock().unwrap() = Some(t0.elapsed());
            }
            Ok(())
        }));
    }
    srv.inject_ip(&ipv4_udp(Ipv4Addr::new(192, 0, 2, 9), ASSIGNED, b"hang up"));
    wait_until(Duration::from_secs(5), "handler ran", || {
        took.lock().unwrap().is_some()
    });
    let took = took.lock().unwrap().unwrap();
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert_eq!(vpn.state(), VpnState::Closed);
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
    // The server answers, so the goodbyes complete in good order.
    assert!(vpn.disconnect_and_wait(Duration::from_secs(10)));
    assert_eq!(tunnel.state(), L2tpState::Closed);
    assert!(srv.ppp_log().contains(&(LCP, 5)), "{:?}", srv.ppp_log());
    assert!(srv.seen().ends_with(&[msg::CDN, msg::STOPCCN]));
    drop(tunnel);
    wait_teardowns_gone(&vpn);
    wait_supervisor_gone(&vpn);
}

#[test]
fn disconnect_from_a_silent_server_is_prompt_and_wait_waits() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(fast_ppp(plain_config(udp.addr)));
    let calls = Calls::watch(&vpn);
    vpn.connect(Duration::from_secs(10)).unwrap();
    let tunnel = Arc::downgrade(&vpn.l2tp().unwrap());
    srv.mute.store(true, Ordering::SeqCst);

    let t0 = std::time::Instant::now();
    vpn.disconnect();
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    assert_eq!(vpn.state(), VpnState::Closed);
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
    // Still retransmitting in the background: LCP's goodbye, then L2TP's.
    assert!(!vpn.disconnect_and_wait(Duration::from_millis(100)));
    assert!(vpn.disconnect_and_wait(Duration::from_secs(15)));
    // Both goodbyes were given up on, within their bounds.
    assert!(
        t0.elapsed() < GOODBYE_WAIT * 2 + Duration::from_secs(2),
        "{:?}",
        t0.elapsed()
    );
    wait_teardowns_gone(&vpn);
    wait_supervisor_gone(&vpn);
    // Nothing holds the tunnel any more: its threads are gone or going.
    wait_until(Duration::from_secs(2), "tunnel freed", || {
        tunnel.upgrade().is_none()
    });
    assert_eq!((calls.ups(), calls.downs()), (1, 1));
}

#[test]
fn dropping_the_vpn_while_the_goodbyes_run() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    let vpn = Vpn::new(fast_ppp(plain_config(udp.addr)));
    vpn.connect(Duration::from_secs(10)).unwrap();
    let tunnel = Arc::downgrade(&vpn.l2tp().unwrap());
    srv.mute.store(true, Ordering::SeqCst);
    vpn.disconnect();
    let weak = Arc::downgrade(&vpn);
    drop(vpn);
    // The tear-down holds no reference to the VPN...
    wait_until(Duration::from_secs(1), "vpn freed", || {
        weak.upgrade().is_none()
    });
    // ...and still frees the tunnel once its goodbyes are done.
    wait_until(Duration::from_secs(15), "tunnel freed", || {
        tunnel.upgrade().is_none()
    });
}

#[test]
fn disconnect_racing_reconnects() {
    let srv = Server::new();
    let udp = UdpServer::start(srv.clone());
    for i in 0..5u64 {
        let vpn = Vpn::new(plain_config(udp.addr).backoff_min(Duration::from_millis(1)));
        let calls = Calls::watch(&vpn);
        vpn.connect(Duration::from_secs(10)).unwrap();
        srv.stopccn();
        // Somewhere in tear-down, backoff or the next attempt.
        std::thread::sleep(Duration::from_millis(i * 7));
        vpn.disconnect();
        assert_eq!(vpn.state(), VpnState::Closed);
        let n = (calls.ups(), calls.downs());
        assert_eq!(n.0, n.1, "every up has its down");
        wait_supervisor_gone(&vpn);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!((calls.ups(), calls.downs()), n, "nothing after disconnect");
    }
}

#[test]
fn names_resolve_and_bad_ones_say_so() {
    assert_eq!(
        resolve("192.0.2.1").unwrap(),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    );
    assert!(resolve("localhost").unwrap().is_loopback());
    let e = resolve("no-such-host.invalid").unwrap_err();
    assert!(e.to_string().contains("no-such-host.invalid"), "{e}");
}

#[test]
fn config_debug_hides_secrets() {
    let cfg = VpnConfig::new("vpn.example.com", "alice", "hunter2")
        .l2tp(Config::new("lac").secret("tunnel-secret"));
    #[cfg(feature = "ipsec")]
    let cfg = cfg.psk("the-psk");
    let s = format!("{cfg:?}");
    for secret in ["hunter2", "tunnel-secret", "the-psk"] {
        assert!(!s.contains(secret), "{s}");
    }
    assert!(s.contains("vpn.example.com"));
}

/// The far end for the scenario tests: behind the fake server, a host at
/// 198.51.100.10 running a TCP echo on port 7, and DNS answering any A
/// query with it. Served on loopback UDP.
#[cfg(all(feature = "vclient", feature = "nat", feature = "socks"))]
pub(crate) fn echo_far_end() -> UdpServer {
    use crate::vclient::{Client as VClient, ClientConfig};

    const FAR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
    let far = VClient::new(ClientConfig::default().prefix("198.51.100.10/24".parse().unwrap()));
    let listener = far.listen_tcp(7).unwrap();
    std::thread::spawn(move || {
        while let Ok(conn) = listener.accept() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 || conn.write(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = conn.close();
            });
        }
    });
    let srv = Server::new();
    let w = Arc::downgrade(&srv);
    let far2 = far.clone();
    *srv.ip_out.lock().unwrap() = Some(Box::new(move |p| {
        if let Some(answer) = dns_answer(p, FAR) {
            if let Some(s) = w.upgrade() {
                s.inject_ip(&answer);
            }
            return;
        }
        let _ = far2.send(Packet::from_slice(p));
    }));
    let w = Arc::downgrade(&srv);
    far.set_handler(Arc::new(move |p| {
        if let Some(s) = w.upgrade() {
            s.inject_ip(p.as_bytes());
        }
        Ok(())
    }));
    UdpServer::start(srv)
}

/// Through the SOCKS5 proxy at `proxy`, without a login, CONNECT to
/// `name` port 7 by name and echo a message; returns what came back.
#[cfg(all(feature = "vclient", feature = "nat", feature = "socks"))]
pub(crate) fn socks5_echo(proxy: SocketAddr, name: &str, msg: &[u8]) -> Vec<u8> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).unwrap();
    assert_eq!(m, [5, 0]);
    let mut req = vec![5, 1, 0, 3, name.len() as u8];
    req.extend_from_slice(name.as_bytes());
    req.extend_from_slice(&7u16.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0, "SOCKS reply {rep:?}");
    s.write_all(msg).unwrap();
    let mut got = vec![0u8; msg.len()];
    s.read_exact(&mut got).unwrap();
    got
}

/// The whole scenario: a SOCKS5 client on the host reaches a TCP echo
/// server on the far side of the tunnel, through a vclient, a NAT whose
/// outside address IPCP assigned, and the VPN; the name it asks for
/// resolves through the tunnel with the DNS servers IPCP gave.
#[cfg(all(feature = "vclient", feature = "nat", feature = "socks"))]
#[test]
fn socks5_through_vclient_nat_and_vpn_reaches_the_far_side() {
    use crate::nat::Nat;
    use crate::vclient::{Client as VClient, ClientConfig};

    let udp = echo_far_end();
    // Our side: vclient -> NAT -> VPN, the NAT's outside from IPCP and the
    // vclient's DNS too.
    let vpn = Vpn::new(plain_config(udp.addr));
    let nat = Nat::new(
        "192.168.77.1/24".parse().unwrap(),
        "0.0.0.0/32".parse().unwrap(),
    );
    crate::connect_l3(nat.outside(), vpn.clone());
    let client = VClient::new(
        ClientConfig::default()
            .prefix("192.168.77.2/24".parse().unwrap())
            .virtual_dns(true),
    );
    let _attach = crate::L3Connector::connect_l3(&*nat, client.clone()).unwrap();
    {
        let nat = Arc::downgrade(&nat);
        let client = Arc::downgrade(&client);
        vpn.on_up(move |link| {
            if let Some(n) = nat.upgrade() {
                n.set_outside_addr(IpPrefix::new(IpAddr::V4(link.local), 32));
            }
            if let Some(c) = client.upgrade() {
                c.set_dns(link.dns.iter().map(|&a| IpAddr::V4(a)).collect());
            }
        });
    }
    vpn.connect(Duration::from_secs(10)).unwrap();
    assert_eq!(nat.outside_addr(), Some(ASSIGNED));

    let socks = crate::socks::Server::bind(
        crate::socks::ServerConfig::new("127.0.0.1:0".parse().unwrap()),
        client.clone(),
    )
    .unwrap();
    socks.spawn().unwrap();
    let got = socks5_echo(socks.local_addr(), "echo.test", b"hello through the tunnel");
    assert_eq!(&got, b"hello through the tunnel");
    socks.close();
    vpn.disconnect();
}

/// A DNS answer for a query in IPv4 packet `p` to port 53: `ip` for A,
/// nothing for anything else.
#[cfg(all(feature = "vclient", feature = "nat", feature = "socks"))]
fn dns_answer(p: &[u8], ip: Ipv4Addr) -> Option<Vec<u8>> {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if p[9] != 17 || p.len() < ihl + 8 + 12 {
        return None;
    }
    let udp = &p[ihl..];
    if u16::from_be_bytes([udp[2], udp[3]]) != 53 {
        return None;
    }
    let q = &udp[8..];
    // The question ends after the name's zero label and QTYPE/QCLASS.
    let mut i = 12;
    while q[i] != 0 {
        i += 1 + q[i] as usize;
    }
    let qend = i + 5;
    let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    let mut r = q[..qend].to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[6..12].copy_from_slice(&[0, u8::from(qtype == 1), 0, 0, 0, 0]);
    if qtype == 1 {
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&ip.octets());
    }
    let (src, dst) = (
        Ipv4Addr::new(p[16], p[17], p[18], p[19]),
        Ipv4Addr::new(p[12], p[13], p[14], p[15]),
    );
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let u = crate::build::build_udp(src.into(), dst.into(), 53, sport, &r);
    Some(crate::build::build_ipv4(
        src,
        dst,
        crate::Protocol::UDP,
        64,
        &u,
    ))
}

/// L2TP inside ESP: the IPsec test responder decrypts what the VPN sends
/// to UDP 1701 and hands it to the fake LNS, and encrypts the answers.
#[cfg(feature = "ipsec")]
#[test]
fn over_ipsec_l2tp_rides_esp_and_ip_flows() {
    use crate::ipsec::tests::Responder;

    let ike = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let natt = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    for s in [&ike, &natt] {
        s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    }
    let (ike_addr, natt_addr) = (ike.local_addr().unwrap(), natt.local_addr().unwrap());
    let resp = Arc::new(Mutex::new(Responder::new(b"loopback psk")));
    let client_at = Arc::new(Mutex::new(None::<SocketAddr>));
    let srv = Server::new();
    srv.reflect();
    {
        let (resp, natt, client_at) = (resp.clone(), natt.clone(), client_at.clone());
        *srv.to_client.lock().unwrap() = Some(Box::new(move |d| {
            let esp = resp.lock().unwrap().send_udp(1701, 1701, d);
            if let Some(to) = *client_at.lock().unwrap() {
                let _ = natt.send_to(&esp, to);
            }
        }));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let l2tp_datagrams = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let thread = {
        let (resp, srv, stop, client_at, count) = (
            resp.clone(),
            srv.clone(),
            stop.clone(),
            client_at.clone(),
            l2tp_datagrams.clone(),
        );
        std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while !stop.load(Ordering::Relaxed) {
                for (sock, is_natt) in [(&ike, false), (&natt, true)] {
                    let Ok((n, from)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    let (replies, udp) = {
                        let mut r = resp.lock().unwrap();
                        let replies = r.handle(is_natt, &buf[..n]);
                        (replies, std::mem::take(&mut r.seen.udp))
                    };
                    for (to_natt, reply) in replies {
                        let s = if to_natt { &natt } else { &ike };
                        let _ = s.send_to(&reply, from);
                    }
                    if is_natt {
                        *client_at.lock().unwrap() = Some(from);
                    }
                    for (sport, dport, payload) in udp {
                        assert_eq!((sport, dport), (1701, 1701));
                        count.fetch_add(1, Ordering::SeqCst);
                        srv.input(&payload);
                    }
                }
            }
        })
    };

    let mut icfg = crate::ipsec::Config::new(ike_addr, "loopback psk");
    icfg.natt_port = natt_addr.port();
    let cfg = VpnConfig::new("127.0.0.1", "alice", "s3cret")
        .ipsec(icfg)
        .connect_timeout(Duration::from_secs(20));
    let vpn = Vpn::new(cfg);
    let link = vpn.connect(Duration::from_secs(20)).unwrap();
    assert_eq!(link.local, ASSIGNED);
    assert_eq!(
        vpn.ipsec().unwrap().state(),
        crate::ipsec::State::Established
    );
    assert!(l2tp_datagrams.load(Ordering::SeqCst) >= 4);

    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    vpn.set_handler(Arc::new(move |p| {
        let _ = tx.lock().unwrap().send(p.as_bytes().to_vec());
        Ok(())
    }));
    let pkt = ipv4_udp(ASSIGNED, Ipv4Addr::new(192, 0, 2, 9), b"over esp");
    vpn.send(Packet::from_slice(&pkt)).unwrap();
    let back = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(back.ends_with(b"over esp"));

    assert!(vpn.disconnect_and_wait(Duration::from_secs(10)));
    assert_eq!(vpn.state(), VpnState::Closed);
    // The goodbyes went over ESP, then the SAs were deleted.
    assert!(
        srv.seen().ends_with(&[msg::CDN, msg::STOPCCN]),
        "{:?}",
        srv.seen()
    );
    wait_until(Duration::from_secs(5), "IPsec DELETEs", || {
        resp.lock().unwrap().seen.deletes.len() >= 2
    });
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();
}

/// Disconnecting while IPsec negotiates cuts the handshake short, where
/// it used to run until the handshake timed out.
#[cfg(feature = "ipsec")]
#[test]
fn disconnect_during_the_ipsec_handshake_is_prompt() {
    // Nothing answers: phase 1 retransmits until its timeout.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let icfg = crate::ipsec::Config::new(silent.local_addr().unwrap(), "psk")
        .handshake_timeout(Duration::from_secs(30));
    let cfg = VpnConfig::new("127.0.0.1", "alice", "s3cret")
        .ipsec(icfg)
        .connect_timeout(Duration::from_secs(30));
    let vpn = Vpn::new(cfg);
    let calls = Calls::watch(&vpn);
    vpn.start().unwrap();
    let mut buf = [0u8; 2048];
    silent.recv_from(&mut buf).unwrap();
    let t0 = std::time::Instant::now();
    vpn.disconnect();
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    assert_eq!(vpn.state(), VpnState::Closed);
    assert!(vpn.last_error().unwrap().contains("cancelled"));
    wait_supervisor_gone(&vpn);
    assert!(vpn.disconnect_and_wait(Duration::from_secs(5)));
    assert!(vpn.ipsec().is_none());
    assert_eq!((calls.ups(), calls.downs()), (0, 0));
}
