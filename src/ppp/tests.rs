//! Engine tests against a scripted authenticator.
//!
//! There is no server side to wire a second engine to, so `Server` plays
//! one: just enough LCP, PAP/CHAP and IPCP to answer the client, with knobs
//! to make it Nak, Reject, misbehave or go silent.

use super::wire::{self, CHAP, IPCP, IPV4, LCP, PAP};
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const SRV_MAGIC: u32 = 0x5eed_1234;

fn ctl(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    wire::encode(proto, &wire::ctl(code, id, data), false, false)
}

fn opts(list: &[(u8, &[u8])]) -> Vec<u8> {
    let mut o = Vec::new();
    for (t, v) in list {
        wire::put_opt(&mut o, *t, v);
    }
    o
}

fn find_opt(data: &[u8], ty: u8) -> Option<Vec<u8>> {
    wire::options(data)?
        .into_iter()
        .find(|o| o.ty == ty)
        .map(|o| o.val.to_vec())
}

struct Server {
    // Knobs.
    auth: Option<Vec<u8>>,
    user: String,
    password: String,
    /// Switch to whatever auth protocol the client Naks toward.
    follow_auth_nak: bool,
    nak_mru: Option<u16>,
    reject_pfc: bool,
    reject_dns: bool,
    bad_authenticator: bool,
    answer_echo: bool,
    silent: bool,
    /// Answer IPCP Configure-Requests with Terminate-Ack, as a peer whose
    /// IPCP is closed does.
    ipcp_closed: bool,
    /// Send everything but LCP compressed once LCP is open.
    compress: bool,
    assign: Ipv4Addr,
    addr: Ipv4Addr,
    dns: [Ipv4Addr; 2],

    // State.
    id: u8,
    lcp_sent: bool,
    acked_client: bool,
    acked_by_client: bool,
    lcp_open: bool,
    challenge: [u8; 16],
    chap_id: u8,
    /// Every control packet received, as (protocol, code, data).
    log: Vec<(u16, u8, Vec<u8>)>,
    /// Every IPv4 datagram received.
    data: Vec<Vec<u8>>,
    /// Raw frames, to check their header form.
    frames: Vec<Vec<u8>>,
}

impl Server {
    fn new(auth: Option<AuthProtocol>) -> Server {
        Server {
            auth: auth.map(super::lcp::auth_option),
            user: "alice".into(),
            password: "s3cret".into(),
            follow_auth_nak: true,
            nak_mru: None,
            reject_pfc: false,
            reject_dns: false,
            bad_authenticator: false,
            answer_echo: true,
            silent: false,
            ipcp_closed: false,
            compress: true,
            assign: Ipv4Addr::new(10, 0, 0, 2),
            addr: Ipv4Addr::new(10, 0, 0, 1),
            dns: [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)],
            id: 100,
            lcp_sent: false,
            acked_client: false,
            acked_by_client: false,
            lcp_open: false,
            challenge: *b"0123456789abcdef",
            chap_id: 0,
            log: Vec::new(),
            data: Vec::new(),
            frames: Vec::new(),
        }
    }

    fn next_id(&mut self) -> u8 {
        self.id = self.id.wrapping_add(1);
        self.id
    }

    fn out(&self, proto: u16, info: &[u8]) -> Vec<u8> {
        let c = self.compress && self.lcp_open && proto != LCP;
        wire::encode(proto, info, c, c)
    }

    fn pkt(&self, proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        self.out(proto, &wire::ctl(code, id, data))
    }

    fn lcp_req(&mut self) -> Vec<u8> {
        let mut o = opts(&[(1, &1400u16.to_be_bytes())]);
        if let Some(a) = &self.auth {
            wire::put_opt(&mut o, 3, a);
        }
        wire::put_opt(&mut o, 5, &SRV_MAGIC.to_be_bytes());
        wire::put_opt(&mut o, 7, &[]);
        wire::put_opt(&mut o, 8, &[]);
        let id = self.next_id();
        self.pkt(LCP, 1, id, &o)
    }

    fn handle(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        self.frames.push(frame.to_vec());
        if self.silent {
            return vec![];
        }
        let (proto, info) = wire::decode(frame).expect("client sent a bad frame");
        if proto == IPV4 {
            self.data.push(info.to_vec());
            return vec![];
        }
        let Some((code, id, data)) = wire::parse_ctl(info) else {
            panic!("bad control packet {info:x?}");
        };
        self.log.push((proto, code, data.to_vec()));
        let mut r = Vec::new();
        match (proto, code) {
            (LCP, 1) => {
                if !self.lcp_sent {
                    self.lcp_sent = true;
                    r.push(self.lcp_req());
                }
                if let Some(m) = self.nak_mru.take() {
                    r.push(self.pkt(LCP, 3, id, &opts(&[(1, &m.to_be_bytes())])));
                } else if self.reject_pfc && find_opt(data, 7).is_some() {
                    r.push(self.pkt(LCP, 4, id, &opts(&[(7, &[])])));
                } else {
                    r.push(self.pkt(LCP, 2, id, data));
                    self.acked_client = true;
                    self.check_open(&mut r);
                }
            }
            (LCP, 2) => {
                self.acked_by_client = true;
                self.check_open(&mut r);
            }
            (LCP, 3) => {
                if self.follow_auth_nak
                    && let Some(a) = find_opt(data, 3)
                {
                    self.auth = Some(a);
                }
                r.push(self.lcp_req());
            }
            (LCP, 5) => {
                self.lcp_open = false;
                r.push(self.pkt(LCP, 6, id, &[]));
            }
            (LCP, 9) if self.answer_echo => {
                let mut d = SRV_MAGIC.to_be_bytes().to_vec();
                d.extend_from_slice(&data[4..]);
                r.push(self.pkt(LCP, 10, id, &d));
            }
            (PAP, 1) => {
                let ulen = data[0] as usize;
                let user = &data[1..1 + ulen];
                let pw = &data[2 + ulen..2 + ulen + data[1 + ulen] as usize];
                if user == self.user.as_bytes() && pw == self.password.as_bytes() {
                    r.push(self.pkt(PAP, 2, id, b"\x02ok"));
                    self.start_ipcp(&mut r);
                } else {
                    r.push(self.pkt(PAP, 3, id, b"\x03bad"));
                }
            }
            (CHAP, 2) => self.chap_response(id, data, &mut r),
            (IPCP, 1) if self.ipcp_closed => r.push(self.pkt(IPCP, 6, id, &[])),
            (IPCP, 1) => {
                let mut nak = Vec::new();
                let mut rej = Vec::new();
                for o in wire::options(data).unwrap() {
                    let a = Ipv4Addr::from(<[u8; 4]>::try_from(o.val).unwrap());
                    match o.ty {
                        3 if a.is_unspecified() => {
                            wire::put_opt(&mut nak, 3, &self.assign.octets())
                        }
                        129 | 131 if self.reject_dns => rej.extend_from_slice(o.raw),
                        129 if a.is_unspecified() => {
                            wire::put_opt(&mut nak, 129, &self.dns[0].octets())
                        }
                        131 if a.is_unspecified() => {
                            wire::put_opt(&mut nak, 131, &self.dns[1].octets())
                        }
                        _ => {}
                    }
                }
                let (code, body) = if !rej.is_empty() {
                    (4, rej)
                } else if !nak.is_empty() {
                    (3, nak)
                } else {
                    (2, data.to_vec())
                };
                r.push(self.pkt(IPCP, code, id, &body));
            }
            _ => {}
        }
        r
    }

    fn check_open(&mut self, r: &mut Vec<Vec<u8>>) {
        if self.lcp_open || !self.acked_client || !self.acked_by_client {
            return;
        }
        self.lcp_open = true;
        match self.auth.as_deref() {
            Some([0xc2, 0x23, _]) => {
                self.chap_id = self.next_id();
                let mut d = vec![16];
                d.extend_from_slice(&self.challenge);
                d.extend_from_slice(b"lns");
                r.push(self.pkt(CHAP, 1, self.chap_id, &d));
            }
            Some(_) => {}
            None => self.start_ipcp(r),
        }
    }

    fn chap_response(&mut self, id: u8, data: &[u8], r: &mut Vec<Vec<u8>>) {
        assert_eq!(id, self.chap_id);
        let n = data[0] as usize;
        let value = &data[1..1 + n];
        let name = std::str::from_utf8(&data[1 + n..]).unwrap();
        assert_eq!(name, self.user);
        let ms = self.auth.as_deref() == Some(&[0xc2, 0x23, 0x81]);
        let (ok, msg) = if ms {
            assert_eq!(n, 49);
            let peer: [u8; 16] = value[..16].try_into().unwrap();
            let nt: [u8; 24] = value[24..48].try_into().unwrap();
            let want = mschap::generate_nt_response(&self.challenge, &peer, name, &self.password);
            let mut ar = mschap::generate_authenticator_response(
                &self.password,
                &nt,
                &peer,
                &self.challenge,
                name,
            );
            if self.bad_authenticator {
                ar[0] ^= 1;
            }
            let msg = format!("{} M=welcome", mschap::authenticator_response_string(&ar));
            (nt == want, msg.into_bytes())
        } else {
            assert_eq!(n, 16);
            let want = chap_md5(id, self.password.as_bytes(), &self.challenge);
            (value == want, b"welcome".to_vec())
        };
        if ok {
            r.push(self.pkt(CHAP, 3, id, &msg));
            self.start_ipcp(r);
        } else {
            r.push(self.pkt(CHAP, 4, id, b"E=691 R=0 V=3"));
        }
    }

    fn start_ipcp(&mut self, r: &mut Vec<Vec<u8>>) {
        let id = self.next_id();
        let o = opts(&[(3, &self.addr.octets())]);
        r.push(self.pkt(IPCP, 1, id, &o));
    }

    fn sent(&self, proto: u16, code: u8) -> usize {
        self.log
            .iter()
            .filter(|(p, c, _)| *p == proto && *c == code)
            .count()
    }
}

struct Harness {
    ppp: Arc<Ppp>,
    wire: Arc<Mutex<Vec<Vec<u8>>>>,
    srv: Server,
    now: Instant,
    ups: Arc<Mutex<Vec<LinkInfo>>>,
    downs: Arc<AtomicUsize>,
    finished: Arc<AtomicUsize>,
    rx: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Harness {
    fn new(cfg: PppConfig, srv: Server) -> Harness {
        let ppp = Ppp::build(cfg, false);
        let wire: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let w = wire.clone();
        ppp.set_lower_output(move |f| w.lock().unwrap().push(f.to_vec()));
        let ups: Arc<Mutex<Vec<LinkInfo>>> = Arc::default();
        let u = ups.clone();
        ppp.on_up(move |i| u.lock().unwrap().push(i.clone()));
        let downs = Arc::new(AtomicUsize::new(0));
        let d = downs.clone();
        ppp.on_down(move || {
            d.fetch_add(1, Ordering::SeqCst);
        });
        let finished = Arc::new(AtomicUsize::new(0));
        let f = finished.clone();
        ppp.on_finished(move || {
            f.fetch_add(1, Ordering::SeqCst);
        });
        let rx: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let r = rx.clone();
        ppp.set_handler(Arc::new(move |p: &Packet| {
            r.lock().unwrap().push(p.to_vec());
            Ok(())
        }));
        Harness {
            ppp,
            wire,
            srv,
            // Ahead of the real clock, which the engine reads for frames
            // fed outside `advance`: a deadline armed then is never later
            // than the harness believes.
            now: Instant::now() + Duration::from_millis(500),
            ups,
            downs,
            finished,
            rx,
        }
    }

    /// Exchange frames until both sides are quiet.
    fn pump(&mut self) {
        for _ in 0..1000 {
            let frames = std::mem::take(&mut *self.wire.lock().unwrap());
            if frames.is_empty() {
                return;
            }
            for f in frames {
                for resp in self.srv.handle(&f) {
                    self.ppp.input_frame(&resp);
                }
            }
        }
        panic!("the exchange never settled");
    }

    fn start(&mut self) {
        self.ppp.start();
        self.pump();
    }

    fn advance(&mut self, d: Duration) {
        self.now += d;
        self.ppp.tick_at(self.now);
        self.pump();
    }

    fn inject(&mut self, frame: &[u8]) {
        self.ppp.input_frame(frame);
        self.pump();
    }
}

fn cfg() -> PppConfig {
    PppConfig::new("alice", "s3cret")
}

fn ipv4_packet() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 0, 0, 2]);
    p[16..20].copy_from_slice(&[10, 0, 0, 1]);
    p
}

fn assert_up(h: &Harness) {
    assert_eq!(h.ppp.state(), PppState::Opened, "{:?}", h.ppp.last_error());
    assert_eq!(h.ppp.local_addr(), Some(Ipv4Addr::new(10, 0, 0, 2)));
    assert_eq!(h.ppp.peer_addr(), Some(Ipv4Addr::new(10, 0, 0, 1)));
}

#[test]
fn pap_happy_path_and_data() {
    let mut h = Harness::new(cfg(), Server::new(Some(AuthProtocol::Pap)));
    assert_eq!(h.ppp.state(), PppState::Dead);
    h.start();
    assert_up(&h);
    assert_eq!(
        h.ppp.dns_servers(),
        vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)]
    );
    assert_eq!(h.ppp.auth_protocol(), Some(AuthProtocol::Pap));
    assert_eq!(h.ppp.mtu(), 1400);
    assert_eq!(
        h.ppp.addr(),
        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 32)
    );
    let ups = h.ups.lock().unwrap().clone();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].local, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(ups[0].dns.len(), 2);
    assert_eq!(ups[0].mtu, 1400);

    // LCP went out uncompressed, with Address/Control.
    assert!(h.srv.frames.iter().all(|f| {
        let (p, _) = wire::decode(f).unwrap();
        p != LCP || f.starts_with(&[0xff, 0x03, 0xc0, 0x21])
    }));

    // The server agreed to PFC and ACFC: data goes out as `21 <ip>`.
    let pkt = ipv4_packet();
    h.ppp.send(Packet::from_slice(&pkt)).unwrap();
    h.pump();
    assert_eq!(h.srv.data, vec![pkt.clone()]);
    let last = h.srv.frames.last().unwrap();
    assert_eq!(last[0], 0x21);
    assert_eq!(&last[1..], &pkt[..]);

    // Received in every header form.
    h.inject(&[&[0x21][..], &pkt].concat());
    h.inject(&[&[0xff, 0x03, 0x00, 0x21][..], &pkt].concat());
    h.inject(&[&[0x00, 0x21][..], &pkt].concat());
    h.inject(&[&[0xff, 0x03, 0x21][..], &pkt].concat());
    assert_eq!(h.rx.lock().unwrap().len(), 4);

    // Too big for the peer's MRU.
    let mut big = ipv4_packet();
    big.resize(1401, 0);
    assert!(h.ppp.send(Packet::from_slice(&big)).is_err());

    Ppp::close(&h.ppp);
    h.pump();
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert_eq!(h.srv.sent(LCP, 5), 1);
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
    assert!(h.ppp.send(Packet::from_slice(&pkt)).is_err());
    assert_eq!(h.ppp.local_addr(), None);
}

#[test]
fn no_auth_and_restart() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    assert_up(&h);
    assert_eq!(h.ppp.auth_protocol(), None);
    Ppp::close(&h.ppp);
    h.pump();
    assert_eq!(h.ppp.state(), PppState::Dead);
    // A finished link starts again from scratch.
    h.srv = Server::new(None);
    h.start();
    assert_up(&h);
    assert_eq!(h.ups.lock().unwrap().len(), 2);
}

#[test]
fn pap_rejected() {
    let mut c = cfg();
    c.password = "wrong".into();
    let mut h = Harness::new(c, Server::new(Some(AuthProtocol::Pap)));
    h.start();
    assert!(h.ppp.last_error().unwrap().contains("PAP rejected"));
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert_eq!(h.srv.sent(LCP, 5), 1);
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
    assert_eq!(h.downs.load(Ordering::SeqCst), 0);
}

#[test]
fn chap_md5_happy_path() {
    let mut h = Harness::new(cfg(), Server::new(Some(AuthProtocol::ChapMd5)));
    h.start();
    assert_up(&h);
    assert_eq!(h.ppp.auth_protocol(), Some(AuthProtocol::ChapMd5));
}

#[test]
fn chap_md5_wrong_secret() {
    let mut c = cfg();
    c.password = "nope".into();
    let mut h = Harness::new(c, Server::new(Some(AuthProtocol::ChapMd5)));
    h.start();
    assert!(h.ppp.last_error().unwrap().contains("CHAP rejected"));
    assert_eq!(h.ppp.state(), PppState::Dead);
}

#[test]
fn mschapv2_happy_path() {
    let mut h = Harness::new(cfg(), Server::new(Some(AuthProtocol::MsChapV2)));
    h.start();
    assert_up(&h);
    assert_eq!(h.ppp.auth_protocol(), Some(AuthProtocol::MsChapV2));
}

#[test]
fn mschapv2_bad_authenticator_response() {
    let mut srv = Server::new(Some(AuthProtocol::MsChapV2));
    srv.bad_authenticator = true;
    let mut h = Harness::new(cfg(), srv);
    h.start();
    assert!(
        h.ppp
            .last_error()
            .unwrap()
            .contains("bad authenticator response")
    );
    assert_ne!(h.ppp.state(), PppState::Opened);
    assert_eq!(h.srv.sent(LCP, 5), 1);
    assert!(h.ups.lock().unwrap().is_empty());
}

#[test]
fn nak_toward_preferred_auth() {
    let c = cfg().preferred_auth(AuthProtocol::MsChapV2);
    let mut h = Harness::new(c, Server::new(Some(AuthProtocol::Pap)));
    h.start();
    assert_up(&h);
    assert_eq!(h.ppp.auth_protocol(), Some(AuthProtocol::MsChapV2));
    let nak = h
        .srv
        .log
        .iter()
        .find(|(p, c, _)| *p == LCP && *c == 3)
        .unwrap();
    assert_eq!(find_opt(&nak.2, 3).unwrap(), vec![0xc2, 0x23, 0x81]);
}

#[test]
fn preferred_auth_yields_to_insistent_peer() {
    let c = cfg().preferred_auth(AuthProtocol::MsChapV2);
    let mut srv = Server::new(Some(AuthProtocol::ChapMd5));
    srv.follow_auth_nak = false;
    let mut h = Harness::new(c, srv);
    h.start();
    assert_up(&h);
    assert_eq!(h.ppp.auth_protocol(), Some(AuthProtocol::ChapMd5));
}

#[test]
fn unsupported_auth_is_naked_to_best_allowed() {
    let mut srv = Server::new(None);
    srv.auth = Some(vec![0xc2, 0x27]); // EAP
    let c = cfg().allow_mschapv2(false);
    let mut h = Harness::new(c, srv);
    h.start();
    assert_up(&h);
    assert_eq!(h.ppp.auth_protocol(), Some(AuthProtocol::ChapMd5));
}

#[test]
fn lcp_nak_and_reject_adjust_request() {
    let mut srv = Server::new(None);
    srv.nak_mru = Some(1300);
    srv.reject_pfc = true;
    let mut h = Harness::new(cfg().mru(1400), srv);
    h.start();
    assert_up(&h);
    let reqs: Vec<_> = h
        .srv
        .log
        .iter()
        .filter(|(p, c, _)| *p == LCP && *c == 1)
        .map(|(_, _, d)| d.clone())
        .collect();
    assert_eq!(reqs.len(), 3);
    assert_eq!(find_opt(&reqs[0], 1).unwrap(), 1400u16.to_be_bytes());
    assert_eq!(find_opt(&reqs[1], 1).unwrap(), 1300u16.to_be_bytes());
    assert!(find_opt(&reqs[1], 7).is_some());
    assert!(find_opt(&reqs[2], 7).is_none());
    assert!(find_opt(&reqs[2], 8).is_some());
}

#[test]
fn ipcp_dns_rejected() {
    let mut srv = Server::new(Some(AuthProtocol::Pap));
    srv.reject_dns = true;
    let mut h = Harness::new(cfg(), srv);
    h.start();
    assert_up(&h);
    assert!(h.ppp.dns_servers().is_empty());
}

#[test]
fn ipcp_rejects_unknown_peer_options() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    assert_up(&h);
    // A re-negotiation asking for VJ compression: rejected, link drops to
    // Network until the peer asks again without it.
    let o = opts(&[(3, &[10, 0, 0, 1]), (2, &[0x00, 0x2d, 0x0f, 0x01])]);
    h.inject(&ctl(IPCP, 1, 7, &o));
    let (_, _, data) = h
        .srv
        .log
        .iter()
        .find(|(p, c, _)| *p == IPCP && *c == 4)
        .unwrap();
    assert_eq!(data, &opts(&[(2, &[0x00, 0x2d, 0x0f, 0x01])]));
    assert_eq!(h.ppp.state(), PppState::Network);
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    h.inject(&ctl(IPCP, 1, 8, &opts(&[(3, &[10, 0, 0, 1])])));
    assert_up(&h);
}

#[test]
fn echo_keepalive_timeout_brings_link_down() {
    let mut srv = Server::new(None);
    srv.answer_echo = false;
    let c = cfg()
        .echo_interval(Duration::from_secs(10))
        .echo_failures(3);
    let mut h = Harness::new(c, srv);
    h.start();
    assert_up(&h);
    for _ in 0..3 {
        h.advance(Duration::from_secs(10));
        assert_eq!(h.ppp.state(), PppState::Opened);
    }
    assert_eq!(h.srv.sent(LCP, 9), 3);
    h.advance(Duration::from_secs(10));
    assert_eq!(h.ppp.state(), PppState::Dead, "server acks the Terminate");
    assert!(h.ppp.last_error().unwrap().contains("echo"));
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
}

#[test]
fn echo_keepalive_answered_keeps_link() {
    let c = cfg()
        .echo_interval(Duration::from_secs(10))
        .echo_failures(2);
    let mut h = Harness::new(c, Server::new(None));
    h.start();
    for _ in 0..10 {
        h.advance(Duration::from_secs(10));
    }
    assert_up(&h);
    assert_eq!(h.srv.sent(LCP, 9), 10);
}

#[test]
fn dead_peer_times_out_terminate() {
    let mut srv = Server::new(None);
    srv.answer_echo = false;
    let c = cfg()
        .echo_interval(Duration::from_secs(10))
        .echo_failures(1);
    let mut h = Harness::new(c, srv);
    h.start();
    h.srv.silent = true;
    h.advance(Duration::from_secs(10));
    h.advance(Duration::from_secs(10));
    assert_eq!(h.ppp.state(), PppState::Terminating);
    // Max-Terminate (2) requests, 3 s apart, then give up.
    for _ in 0..3 {
        h.advance(Duration::from_secs(4));
    }
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
}

#[test]
fn lcp_gives_up_on_silent_peer() {
    let mut srv = Server::new(None);
    srv.silent = true;
    let mut h = Harness::new(cfg(), srv);
    h.start();
    assert_eq!(h.ppp.state(), PppState::Establish);
    for _ in 0..12 {
        h.advance(Duration::from_secs(4));
    }
    assert_eq!(h.ppp.state(), PppState::Dead);
    // Max-Configure Configure-Requests in all.
    assert_eq!(h.srv.frames.len(), 10);
    assert!(h.ppp.last_error().unwrap().contains("LCP"));
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
}

#[test]
fn unknown_protocol_is_protocol_rejected() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    // An IPV6CP Configure-Request: we do not speak it.
    let info = wire::ctl(1, 1, &opts(&[(1, &[1, 2, 3, 4, 5, 6, 7, 8])]));
    h.inject(&wire::encode(0x8057, &info, false, false));
    let (_, _, data) = h
        .srv
        .log
        .iter()
        .rev()
        .find(|(p, c, _)| *p == LCP && *c == 8)
        .unwrap();
    assert_eq!(&data[..2], &[0x80, 0x57]);
    assert_eq!(&data[2..], &info[..]);
    assert_up(&h);
}

#[test]
fn peer_protocol_rejects_ipcp() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    assert_up(&h);
    h.inject(&ctl(LCP, 8, 9, &[0x80, 0x21, 1, 1, 0, 4]));
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    assert_eq!(h.ppp.state(), PppState::Network);
    // IPCP's Terminate-Request goes unanswered; once it gives up, the link
    // has lost its reason to exist.
    for _ in 0..3 {
        h.advance(Duration::from_secs(4));
    }
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert!(h.ppp.last_error().unwrap().contains("IPCP"));
}

#[test]
fn peer_terminating_ipcp_alone_gets_it_renegotiated() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    assert_up(&h);
    let reqs = h.srv.sent(IPCP, 1);
    h.inject(&ctl(IPCP, 5, 40, b"renumber"));
    assert_eq!(h.srv.sent(IPCP, 6), 1, "Terminate-Ack");
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    assert_eq!(h.ppp.state(), PppState::Network);
    assert!(h.ppp.send(Packet::from_slice(&ipv4_packet())).is_err());
    // One restart period for the Ack to land, then we ask again.
    h.advance(Duration::from_secs(4));
    assert!(h.srv.sent(IPCP, 1) > reqs, "a fresh Configure-Request");
    // The peer's own request completes the negotiation.
    h.inject(&ctl(IPCP, 1, 41, &opts(&[(3, &[10, 0, 0, 1])])));
    assert_up(&h);
    assert_eq!(h.ups.lock().unwrap().len(), 2);
    assert_eq!(h.finished.load(Ordering::SeqCst), 0);
    assert_eq!(h.srv.sent(LCP, 5), 0, "LCP never closed");
}

#[test]
fn ipcp_restart_refused_ends_the_link() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    assert_up(&h);
    h.srv.ipcp_closed = true;
    let reqs = h.srv.sent(IPCP, 1);
    h.inject(&ctl(IPCP, 5, 40, &[]));
    // The restart is tried once; when it runs out of Configure-Requests
    // the link has no network protocol left and closes.
    for _ in 0..15 {
        h.advance(Duration::from_secs(4));
    }
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert!(h.ppp.last_error().unwrap().contains("IPCP"));
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    assert_eq!(h.srv.sent(IPCP, 1) - reqs, 10, "max_configure retries");
}

#[test]
fn unknown_lcp_code_is_code_rejected() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    h.inject(&ctl(LCP, 0x42, 3, b"hi"));
    let (_, _, data) = h
        .srv
        .log
        .iter()
        .rev()
        .find(|(p, c, _)| *p == LCP && *c == 7)
        .unwrap();
    assert_eq!(data, &wire::ctl(0x42, 3, b"hi"));
    assert_up(&h);
}

#[test]
fn echo_request_is_answered() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    let mut d = SRV_MAGIC.to_be_bytes().to_vec();
    d.extend_from_slice(b"ping");
    h.inject(&ctl(LCP, 9, 77, &d));
    let (_, _, data) = h
        .srv
        .log
        .iter()
        .rev()
        .find(|(p, c, _)| *p == LCP && *c == 10)
        .unwrap();
    assert_eq!(&data[4..], b"ping");
    assert_ne!(&data[..4], &[0, 0, 0, 0]);
}

#[test]
fn peer_terminate_request() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    h.inject(&ctl(LCP, 5, 50, b"bye"));
    assert_eq!(h.ppp.state(), PppState::Terminating);
    assert_eq!(h.srv.sent(LCP, 6), 1);
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    h.advance(Duration::from_secs(4));
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert!(h.ppp.last_error().unwrap().contains("terminated by peer"));
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
}

#[test]
fn looped_back_link_is_detected() {
    let ppp = Ppp::build(cfg(), false);
    let wire: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let w = wire.clone();
    ppp.set_lower_output(move |f| w.lock().unwrap().push(f.to_vec()));
    ppp.start();
    // Everything sent comes straight back.
    for _ in 0..200 {
        let frames = std::mem::take(&mut *wire.lock().unwrap());
        if frames.is_empty() {
            break;
        }
        for f in frames {
            ppp.input_frame(&f);
        }
    }
    assert!(ppp.last_error().unwrap().contains("looped back"));
    assert_ne!(ppp.state(), PppState::Opened);
}

#[test]
fn send_before_open_fails() {
    let h = Harness::new(cfg(), Server::new(None));
    let pkt = ipv4_packet();
    let e = h.ppp.send(Packet::from_slice(&pkt)).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotConnected);
    // IPv4 data before IPCP is open is dropped, not delivered.
    h.ppp.input_frame(&[&[0x21][..], &pkt].concat());
    assert!(h.rx.lock().unwrap().is_empty());
}

#[test]
fn lower_down_goes_dead() {
    let mut h = Harness::new(cfg(), Server::new(None));
    h.start();
    let before = h.srv.frames.len();
    h.ppp.lower_down();
    assert_eq!(h.ppp.state(), PppState::Dead);
    assert_eq!(h.downs.load(Ordering::SeqCst), 1);
    assert_eq!(h.finished.load(Ordering::SeqCst), 1);
    h.pump();
    assert_eq!(h.srv.frames.len(), before, "nothing sent");
}

#[test]
fn frame_codec() {
    assert_eq!(
        wire::decode(&[0xff, 0x03, 0xc0, 0x21, 1]),
        Some((LCP, &[1][..]))
    );
    assert_eq!(wire::decode(&[0xc0, 0x21, 1]), Some((LCP, &[1][..])));
    assert_eq!(wire::decode(&[0x21, 9]), Some((IPV4, &[9][..])));
    assert_eq!(wire::decode(&[0xff, 0x03, 0x21, 9]), Some((IPV4, &[9][..])));
    // Even last octet: not a valid protocol.
    assert_eq!(wire::decode(&[0xc0, 0x22]), None);
    assert_eq!(wire::decode(&[]), None);
    assert_eq!(wire::encode(IPV4, &[9], true, true), vec![0x21, 9]);
    assert_eq!(
        wire::encode(IPV4, &[9], false, false),
        vec![0xff, 3, 0, 0x21, 9]
    );
    assert_eq!(wire::encode(IPCP, &[9], true, true), vec![0x80, 0x21, 9]);
    // Padding after Length is ignored; a short packet is dropped.
    assert_eq!(
        wire::parse_ctl(&[1, 2, 0, 5, 7, 0, 0]),
        Some((1, 2, &[7][..]))
    );
    assert_eq!(wire::parse_ctl(&[1, 2, 0, 9, 7]), None);
    assert!(wire::options(&[1, 1]).is_none());
    assert!(wire::options(&[1, 4, 0]).is_none());
}

/// RFC 1994 §4.1: MD5 over Identifier, secret, challenge. Expected value
/// computed independently (Python `hashlib`).
#[test]
fn chap_md5_vector() {
    let challenge: Vec<u8> = (0..16).collect();
    let v = chap_md5(0x2a, b"secret", &challenge);
    let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "03dc98c5a832692b49df73cf48fcb4e9");
}

#[test]
fn config_debug_hides_password() {
    let s = format!("{:?}", cfg());
    assert!(s.contains("alice"));
    assert!(!s.contains("s3cret"));
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn timer_thread_retransmits_and_exits() {
    let c = cfg()
        .restart_timer(Duration::from_millis(20))
        .max_configure(3);
    let ppp = Ppp::new(c);
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    ppp.set_lower_output(move |_| {
        n2.fetch_add(1, Ordering::SeqCst);
    });
    let (tx, rx) = std::sync::mpsc::channel();
    ppp.on_finished(move || {
        let _ = tx.send(());
    });
    ppp.start();
    rx.recv_timeout(Duration::from_secs(10))
        .expect("LCP never gave up");
    assert_eq!(n.load(Ordering::SeqCst), 3);
    assert_eq!(ppp.state(), PppState::Dead);
}
