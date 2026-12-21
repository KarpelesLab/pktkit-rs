#[cfg(not(target_family = "wasm"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::wire::{self, ControlBuilder, ControlMsg, Header, avp, msg, result};
use super::*;
use crate::time::Instant;

// --- Codec ------------------------------------------------------------------

#[test]
fn zlb_header_bytes() {
    // T, L, S, version 2; Length 12; tunnel 0x1234; session 0; Ns 5; Nr 7.
    let zlb = wire::build_zlb(0x1234, 5, 7);
    assert_eq!(
        zlb,
        [
            0xc8, 0x02, 0x00, 0x0c, 0x12, 0x34, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07
        ]
    );
    let (h, body) = wire::parse_header(&zlb).unwrap();
    assert_eq!(
        h,
        Header {
            control: true,
            length: Some(12),
            tunnel_id: 0x1234,
            session_id: 0,
            seq: Some((5, 7)),
        }
    );
    assert!(body.is_empty());
}

#[test]
fn rejects_bad_headers() {
    // Version 1 (L2F).
    assert!(wire::parse_header(&[0xc8, 0x01, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0]).is_none());
    // Control without sequence numbers.
    assert!(wire::parse_header(&[0xc0, 0x02, 0, 8, 0, 1, 0, 0]).is_none());
    // Control with the offset bit.
    assert!(wire::parse_header(&[0xca, 0x02, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0]).is_none());
    // Length beyond the datagram.
    assert!(wire::parse_header(&[0xc8, 0x02, 0, 40, 0, 1, 0, 0, 0, 0, 0, 0]).is_none());
    // Truncated.
    assert!(wire::parse_header(&[0x00, 0x02, 0, 1]).is_none());
}

#[test]
fn data_header_variants() {
    // Plain: flags, tunnel, session, payload.
    let d = wire::build_data(0x0102, 0x0304, None, false, &[0xff, 0x03, 0xc0, 0x21]);
    assert_eq!(
        d,
        [0x00, 0x02, 0x01, 0x02, 0x03, 0x04, 0xff, 0x03, 0xc0, 0x21]
    );
    // Length and sequence numbers: L|S, Length 14, Ns 9, Nr 0.
    let d = wire::build_data(1, 2, Some(9), true, &[0xaa, 0xbb]);
    assert_eq!(
        d,
        [
            0x48, 0x02, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x02, 0x00, 0x09, 0x00, 0x00, 0xaa, 0xbb
        ]
    );
    let (h, p) = wire::parse_header(&d).unwrap();
    assert!(!h.control);
    assert_eq!(h.seq, Some((9, 0)));
    assert_eq!(p, [0xaa, 0xbb]);
    // Offset field with two pad bytes, and trailing padding Length trims.
    let d = [
        0x42, 0x02, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0xee, 0xee, 0x77, 0x00,
    ];
    let mut d = d.to_vec();
    d[3] = 13;
    let (_, p) = wire::parse_header(&d).unwrap();
    assert_eq!(p, [0x77]);
}

#[test]
fn avp_encoding_bytes() {
    let mut b = ControlBuilder::new(0x0011, 0x0022, None);
    b.avp_u16(true, avp::MESSAGE_TYPE, msg::HELLO);
    b.avp(false, avp::VENDOR_NAME, b"x");
    let m = b.finish();
    assert_eq!(
        m,
        [
            0xc8, 0x02, 0x00, 0x1b, 0x00, 0x11, 0x00, 0x22, 0, 0, 0, 0, // header
            0x80, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, // M, len 8, Message Type HELLO
            0x00, 0x07, 0x00, 0x00, 0x00, 0x08, b'x', // len 7, Vendor Name
        ]
    );
    let (_, body) = wire::parse_header(&m).unwrap();
    let c = wire::decode_control(body, None).unwrap();
    assert_eq!(c.msg_type, Some(msg::HELLO));
    assert!(c.type_mandatory);
}

#[test]
fn malformed_avps() {
    // Message Type not first.
    let body = [0x80, 0x08, 0, 0, 0, 9, 0, 1];
    assert!(wire::decode_control(&body, None).is_err());
    // AVP length shorter than its header.
    let body = [0x80, 0x08, 0, 0, 0, 0, 0, 1, 0x80, 0x04, 0, 0];
    assert!(wire::decode_control(&body, None).is_err());
    // AVP length past the end.
    let body = [0x80, 0x09, 0, 0, 0, 0, 0, 1];
    assert!(wire::decode_control(&body, None).is_err());
    // Assigned Tunnel ID of the wrong size.
    let body = [0x80, 0x08, 0, 0, 0, 0, 0, 2, 0x80, 0x07, 0, 0, 0, 9, 1];
    assert!(wire::decode_control(&body, None).is_err());
}

#[test]
fn unrecognised_avps() {
    let mut body = vec![0x80, 0x08, 0, 0, 0, 0, 0, 6];
    // Unknown, not mandatory: skipped.
    body.extend_from_slice(&[0x00, 0x07, 0, 0, 0x01, 0x00, 1]);
    let c = wire::decode_control(&body, None).unwrap();
    assert_eq!(c.unknown_mandatory, None);
    // Vendor-specific and mandatory.
    let mut v = body.clone();
    v.extend_from_slice(&[0x80, 0x06, 0x01, 0x37, 0x00, 0x01]);
    assert_eq!(
        wire::decode_control(&v, None).unwrap().unknown_mandatory,
        Some(1)
    );
    // Known attribute but reserved bits set, mandatory.
    let mut v = body.clone();
    v.extend_from_slice(&[0x88, 0x08, 0, 0, 0, 9, 0, 1]);
    assert_eq!(
        wire::decode_control(&v, None).unwrap().unknown_mandatory,
        Some(9)
    );
}

#[test]
fn result_code_round_trip() {
    for rc in [
        ResultCode::new(1, None, ""),
        ResultCode::new(2, Some(8), ""),
        ResultCode::new(2, Some(6), "boom"),
    ] {
        let mut b = ControlBuilder::new(1, 0, None);
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::STOPCCN)
            .avp(true, avp::RESULT_CODE, &rc.encode());
        let m = b.finish();
        let c = wire::decode_control(&m[12..], None).unwrap();
        assert_eq!(c.result, Some(rc));
    }
    // Result Code with a 3-byte value is malformed.
    let body = [
        0x80, 0x08, 0, 0, 0, 0, 0, 4, 0x80, 0x09, 0, 0, 0, 1, 0, 2, 0,
    ];
    assert!(wire::decode_control(&body, None).is_err());
}

const RV: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

#[test]
fn hidden_avp_known_answer() {
    // Computed independently: MD5(00 09 || "secret" || RV) XOR (00 02 12 34).
    let h = wire::hide_value(avp::ASSIGNED_TUNNEL_ID, b"secret", &RV, &[0x12, 0x34]);
    assert_eq!(h, [0xbe, 0x6a, 0x0f, 0xf3]);
    // Two blocks: the second is keyed by MD5("secret" || first ciphertext block).
    let h = wire::hide_value(avp::HOST_NAME, b"secret", &RV, b"a-rather-long-hostname");
    let want = [
        0x69, 0xd1, 0xee, 0xb2, 0xfd, 0xca, 0xae, 0x01, 0xb3, 0x48, 0x16, 0x8e, 0x66, 0x6d, 0x6d,
        0xa4, 0xb9, 0xc3, 0x5a, 0x97, 0xbd, 0x6b, 0xee, 0x2e,
    ];
    assert_eq!(h, want);
    assert_eq!(
        wire::unhide_value(avp::HOST_NAME, b"secret", &RV, &h).unwrap(),
        b"a-rather-long-hostname"
    );
    // The wrong secret gives garbage, which the length check usually catches.
    let bad = wire::unhide_value(avp::HOST_NAME, b"Secret", &RV, &h);
    assert_ne!(bad.as_deref(), Some(&b"a-rather-long-hostname"[..]));
}

#[test]
fn hidden_avp_in_message() {
    let mut b = ControlBuilder::new(1, 0, Some(b"secret"));
    b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCRQ)
        .avp_h_u16(true, avp::ASSIGNED_TUNNEL_ID, 0xbeef)
        .avp_h_u16(true, avp::ASSIGNED_SESSION_ID, 0x0102);
    let m = b.finish();
    // Message Type, then the Random Vector before the first hidden AVP.
    assert_eq!(&m[20..26], [0x80, 22, 0, 0, 0, 36]);
    // Hidden bit set on the next AVP.
    assert_eq!(m[42] & 0xc0, 0xc0);
    let c = wire::decode_control(&m[12..], Some(b"secret")).unwrap();
    assert_eq!(c.assigned_tunnel_id, Some(0xbeef));
    assert_eq!(c.assigned_session_id, Some(0x0102));
    // Without the secret a mandatory hidden AVP cannot be acted on.
    let c = wire::decode_control(&m[12..], None).unwrap();
    assert_eq!(c.unknown_mandatory, Some(avp::ASSIGNED_TUNNEL_ID));
}

#[test]
fn challenge_response_known_answer() {
    let challenge: Vec<u8> = (16..32).collect();
    // MD5(02 || "secret" || challenge), computed independently.
    assert_eq!(
        wire::challenge_response(msg::SCCRP, b"secret", &challenge),
        [
            0x83, 0xab, 0xc7, 0x67, 0x11, 0x86, 0x32, 0xbe, 0xb4, 0xd2, 0x1a, 0xbe, 0xf1, 0x05,
            0xde, 0x01
        ]
    );
}

#[test]
fn sequence_compare_wraps() {
    assert!(wire::seq_lt(1, 2));
    assert!(wire::seq_lt(0xffff, 0));
    assert!(!wire::seq_lt(0, 0xffff));
    assert!(!wire::seq_lt(5, 5));
}

#[test]
fn config_debug_hides_secret() {
    let c = Config::new("lac")
        .secret("hunter2")
        .hello_interval(Duration::ZERO);
    let s = format!("{c:?}");
    assert!(!s.contains("hunter2"));
    assert!(s.contains("redacted"));
}

// --- Scripted LNS -------------------------------------------------------------

#[derive(Default)]
struct Capture {
    sent: Mutex<Vec<Vec<u8>>>,
}

impl Transport for Capture {
    fn send(&self, d: &[u8]) -> crate::Result<()> {
        self.sent.lock().unwrap().push(d.to_vec());
        Ok(())
    }
}

impl Capture {
    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

/// The LNS end of the control channel, driven by hand.
struct Lns {
    tid: u16,
    sid: u16,
    client_tid: u16,
    client_sid: u16,
    ns: u16,
    nr: u16,
    secret: Option<Vec<u8>>,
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
            secret: None,
        }
    }

    /// Build the next message, numbered and acking what we have seen.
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

    /// Decode something the client sent, advancing Nr for in-order
    /// messages.
    fn recv(&mut self, d: &[u8]) -> (Header, ControlMsg) {
        let (h, body) = wire::parse_header(d).expect("valid header");
        assert!(h.control, "expected a control message");
        let c = wire::decode_control(body, self.secret.as_deref()).expect("valid AVPs");
        let (ns, _) = h.seq.unwrap();
        if c.msg_type.is_some() && ns == self.nr {
            self.nr = self.nr.wrapping_add(1);
        }
        (h, c)
    }

    fn sccrp(&mut self, extra: impl FnOnce(&mut ControlBuilder<'_>)) -> Vec<u8> {
        let tid = self.tid;
        self.msg(0, |b| {
            b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCRP)
                .avp(true, avp::PROTOCOL_VERSION, &[1, 0])
                .avp(true, avp::HOST_NAME, b"lns")
                .avp(true, avp::FRAMING_CAPABILITIES, &3u32.to_be_bytes())
                .avp_u16(true, avp::ASSIGNED_TUNNEL_ID, tid);
            extra(b);
        })
    }

    fn icrp(&mut self, extra: impl FnOnce(&mut ControlBuilder<'_>)) -> Vec<u8> {
        let sid = self.sid;
        let to = self.client_sid;
        self.msg(to, |b| {
            b.avp_u16(true, avp::MESSAGE_TYPE, msg::ICRP).avp_u16(
                true,
                avp::ASSIGNED_SESSION_ID,
                sid,
            );
            extra(b);
        })
    }

    fn hello(&mut self) -> Vec<u8> {
        self.msg(0, |b| {
            b.avp_u16(true, avp::MESSAGE_TYPE, msg::HELLO);
        })
    }
}

fn types(lns: &mut Lns, out: &[Vec<u8>]) -> Vec<Option<u16>> {
    out.iter().map(|d| lns.recv(d).1.msg_type).collect()
}

fn quiet(cfg: Config) -> Config {
    // Keep HELLO out of the way of tests that are not about it.
    cfg.hello_interval(Duration::ZERO)
}

struct Rig {
    client: Arc<Client>,
    cap: Arc<Capture>,
    lns: Lns,
    t0: Instant,
    downs: Arc<Mutex<Vec<DownReason>>>,
}

fn rig(cfg: Config) -> Rig {
    let cap = Arc::new(Capture::default());
    let client = Client::new(cfg, cap.clone());
    let downs = Arc::new(Mutex::new(Vec::new()));
    let d2 = downs.clone();
    client.set_on_down(move |r| d2.lock().unwrap().push(r.clone()));
    let t0 = Instant::now();
    client.begin(t0).unwrap();
    Rig {
        client,
        cap,
        lns: Lns::new(),
        t0,
        downs,
    }
}

impl Rig {
    /// Read the SCCRQ and learn the client's tunnel ID.
    fn read_sccrq(&mut self) -> ControlMsg {
        let out = self.cap.take();
        assert_eq!(out.len(), 1);
        let (h, c) = self.lns.recv(&out[0]);
        assert_eq!(h.tunnel_id, 0);
        assert_eq!(c.msg_type, Some(msg::SCCRQ));
        self.lns.client_tid = c.assigned_tunnel_id.unwrap();
        c
    }

    fn input(&self, d: &[u8]) {
        self.client.input_at(d, self.t0);
    }

    /// Drive SCCRQ through ICCN; the LNS acks ICCN last. Returns the SCCRQ.
    fn establish(&mut self) -> ControlMsg {
        let sccrq = self.read_sccrq();
        let sccrp = self.lns.sccrp(|_| {});
        self.input(&sccrp);
        let out = self.cap.take();
        assert_eq!(out.len(), 2);
        let (h, c) = self.lns.recv(&out[0]);
        assert_eq!(c.msg_type, Some(msg::SCCCN));
        assert_eq!(h.tunnel_id, self.lns.tid);
        let (_, c) = self.lns.recv(&out[1]);
        assert_eq!(c.msg_type, Some(msg::ICRQ));
        self.lns.client_sid = c.assigned_session_id.unwrap();
        assert_eq!(self.client.state(), State::WaitSession);
        let icrp = self.lns.icrp(|_| {});
        self.input(&icrp);
        let out = self.cap.take();
        assert_eq!(out.len(), 1);
        let (h, c) = self.lns.recv(&out[0]);
        assert_eq!(c.msg_type, Some(msg::ICCN));
        assert_eq!(h.session_id, self.lns.sid);
        assert_eq!(c.framing_caps, None);
        assert_eq!(self.client.state(), State::Established);
        let z = self.lns.zlb();
        self.input(&z);
        assert!(self.cap.take().is_empty());
        sccrq
    }
}

#[test]
fn establishes_tunnel_and_session() {
    let mut r = rig(quiet(Config::new("lac").called_number("1234")));
    let c = r.establish();
    assert_eq!(c.protocol_version, Some((1, 0)));
    assert_eq!(c.host_name.as_deref(), Some(&b"lac"[..]));
    assert_eq!(c.framing_caps, Some(FRAMING_SYNC | FRAMING_ASYNC));
    assert_eq!(c.receive_window, Some(4));
    assert_eq!(c.challenge, None);
    assert!(r.downs.lock().unwrap().is_empty());
}

#[test]
fn ppp_both_ways_unsequenced() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g2 = got.clone();
    r.client
        .set_ppp_handler(move |f| g2.lock().unwrap().push(f.to_vec()));

    let frame = [0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4];
    r.client.send_ppp(&frame).unwrap();
    let out = r.cap.take();
    assert_eq!(out.len(), 1);
    let (h, p) = wire::parse_header(&out[0]).unwrap();
    assert!(!h.control);
    assert_eq!(h.seq, None);
    assert_eq!(h.length, None);
    assert_eq!((h.tunnel_id, h.session_id), (r.lns.tid, r.lns.sid));
    assert_eq!(p, frame);

    let d = wire::build_data(r.lns.client_tid, r.lns.client_sid, None, false, &frame);
    r.input(&d);
    // Wrong session: ignored.
    let d = wire::build_data(r.lns.client_tid, r.lns.client_sid ^ 1, None, false, &frame);
    r.input(&d);
    assert_eq!(*got.lock().unwrap(), vec![frame.to_vec()]);
    assert!(!r.client.data_sequencing());
}

#[test]
fn ppp_sequenced_by_config() {
    let mut r = rig(quiet(
        Config::new("lac").data_sequencing(true).data_length(true),
    ));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|_| {});
    r.input(&sccrp);
    let out = r.cap.take();
    r.lns.recv(&out[0]);
    r.lns.client_sid = r.lns.recv(&out[1]).1.assigned_session_id.unwrap();
    let icrp = r.lns.icrp(|_| {});
    r.input(&icrp);
    let out = r.cap.take();
    let (_, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, Some(msg::ICCN));
    assert!(c.sequencing_required);

    for want in 0..3u16 {
        r.client.send_ppp(&[0xff, 0x03]).unwrap();
        let out = r.cap.take();
        let (h, p) = wire::parse_header(&out[0]).unwrap();
        assert_eq!(h.seq, Some((want, 0)));
        assert_eq!(h.length, Some(out[0].len() as u16));
        assert_eq!(p, [0xff, 0x03]);
    }
}

#[test]
fn lns_turns_sequencing_on_and_late_frames_drop() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g2 = got.clone();
    r.client
        .set_ppp_handler(move |f| g2.lock().unwrap().push(f[0]));
    let (t, s) = (r.lns.client_tid, r.lns.client_sid);
    for (ns, tag) in [(5u16, 1u8), (3, 2), (6, 3), (6, 4), (9, 5)] {
        r.input(&wire::build_data(t, s, Some(ns), false, &[tag]));
    }
    assert_eq!(*got.lock().unwrap(), vec![1, 3, 5]);
    assert!(r.client.data_sequencing());
    r.client.send_ppp(&[0xff, 0x03]).unwrap();
    let out = r.cap.take();
    let (h, _) = wire::parse_header(&out[0]).unwrap();
    assert_eq!(h.seq, Some((0, 0)));
}

#[test]
fn sequencing_required_avp_from_lns() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|_| {});
    r.input(&sccrp);
    let out = r.cap.take();
    r.lns.recv(&out[0]);
    r.lns.client_sid = r.lns.recv(&out[1]).1.assigned_session_id.unwrap();
    let icrp = r.lns.icrp(|b| {
        b.avp(true, avp::SEQUENCING_REQUIRED, &[]);
    });
    r.input(&icrp);
    let out = r.cap.take();
    assert!(r.lns.recv(&out[0]).1.sequencing_required);
    assert!(r.client.data_sequencing());
}

#[test]
fn sccrq_retransmits_with_backoff_then_times_out() {
    let mut r = rig(Config::new("lac").max_retransmits(3));
    let first = r.cap.take();
    let t0 = r.t0;
    let tick = |ms: u64| {
        r.client.tick_at(t0 + Duration::from_millis(ms));
        r.cap.take()
    };
    assert!(tick(999).is_empty());
    let again = tick(1000);
    assert_eq!(again, first, "same Ns and Nr on retransmission");
    // Backoff doubles: next at +2 s, then +4 s.
    assert!(tick(2999).is_empty());
    assert_eq!(tick(3000).len(), 1);
    assert!(tick(6999).is_empty());
    assert_eq!(tick(7000).len(), 1);
    assert_eq!(r.client.state(), State::WaitTunnel);
    // The fourth timeout exceeds max_retransmits.
    assert!(tick(15000).is_empty());
    assert_eq!(r.client.state(), State::Closed);
    assert_eq!(*r.downs.lock().unwrap(), vec![DownReason::Timeout]);
    // No further work, and on_down ran once.
    let (alive, next) = r.client.tick_at(t0 + Duration::from_secs(100));
    assert!(!alive);
    assert_eq!(next, None);
    assert_eq!(r.downs.lock().unwrap().len(), 1);
    r.lns.recv(&first[0]);
}

#[test]
fn backoff_is_capped() {
    let r = rig(Config::new("lac")
        .max_retransmits(10)
        .retransmit_max(Duration::from_secs(2)));
    r.cap.take();
    let mut at = 0u64;
    let mut gaps = Vec::new();
    let mut last = 0u64;
    while at < 20_000 {
        at += 100;
        r.client.tick_at(r.t0 + Duration::from_millis(at));
        if !r.cap.take().is_empty() {
            gaps.push(at - last);
            last = at;
        }
    }
    assert_eq!(&gaps[..4], [1000, 2000, 2000, 2000]);
}

#[test]
fn lost_sccrp_ack_and_duplicate_handling() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    // HELLO from the LNS is acknowledged with a ZLB.
    let hello = r.lns.hello();
    r.input(&hello);
    let out = r.cap.take();
    assert_eq!(out.len(), 1);
    let (h, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, None, "a ZLB");
    let nr = h.seq.unwrap().1;
    assert_eq!(nr, r.lns.ns);
    // The ZLB is "lost": the LNS retransmits, the client acks again and
    // does not process it twice.
    r.input(&hello);
    let out = r.cap.take();
    assert_eq!(out.len(), 1);
    let (h, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, None);
    assert_eq!(h.seq.unwrap().1, nr);
    assert_eq!(r.client.state(), State::Established);
}

#[test]
fn reordered_control_messages_are_delivered_in_order() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    // SCCRP (Ns 0) is delayed behind a HELLO (Ns 1).
    let sccrp = r.lns.sccrp(|_| {});
    let hello = r.lns.hello();
    r.input(&hello);
    let out = r.cap.take();
    assert_eq!(out.len(), 1);
    let (h, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, None);
    assert_eq!(h.seq.unwrap().1, 0, "still waiting for Ns 0");
    assert_eq!(r.client.state(), State::WaitTunnel);
    r.input(&sccrp);
    assert_eq!(r.client.state(), State::WaitSession);
    let out = r.cap.take();
    // SCCCN and ICRQ acknowledge both: Nr 2.
    assert_eq!(out.len(), 2);
    for d in &out {
        let (h, _) = wire::parse_header(d).unwrap();
        assert_eq!(h.seq.unwrap().1, 2);
    }
}

#[test]
fn messages_beyond_our_window_are_dropped() {
    let mut r = rig(quiet(Config::new("lac").receive_window(2)));
    r.read_sccrq();
    let _sccrp = r.lns.sccrp(|_| {});
    let _h1 = r.lns.hello();
    let h2 = r.lns.hello(); // Ns 2: two ahead, outside a window of 2.
    r.input(&h2);
    let out = r.cap.take();
    assert_eq!(out.len(), 1);
    assert_eq!(r.lns.recv(&out[0]).0.seq.unwrap().1, 0);
}

#[test]
fn peer_window_limits_inflight() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|b| {
        b.avp_u16(true, avp::RECEIVE_WINDOW_SIZE, 1);
    });
    r.input(&sccrp);
    // SCCCN acks the SCCRP; ICRQ waits for the window.
    let out = r.cap.take();
    assert_eq!(types(&mut r.lns, &out), vec![Some(msg::SCCCN)]);
    // Acking SCCRQ alone is not enough (Nr 1 was already acked by SCCRP).
    // Acking SCCCN (Nr 2) releases ICRQ.
    let z = r.lns.zlb();
    r.input(&z);
    let out = r.cap.take();
    assert_eq!(types(&mut r.lns, &out), vec![Some(msg::ICRQ)]);
}

#[test]
fn retransmission_of_lost_scccn() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|_| {});
    r.input(&sccrp);
    let out = r.cap.take();
    assert_eq!(out.len(), 2);
    // Both "lost". After the timeout both come back, still Ns 1 and 2.
    r.client.tick_at(r.t0 + Duration::from_secs(1));
    let again = r.cap.take();
    assert_eq!(again, out);
    // A partial ack (Nr 2) leaves only ICRQ to retransmit.
    types(&mut r.lns, &again[..1]);
    let z = r.lns.zlb();
    r.client.input_at(&z, r.t0 + Duration::from_millis(1500));
    assert!(r.cap.take().is_empty());
    r.client.tick_at(r.t0 + Duration::from_millis(2500));
    let again = r.cap.take();
    assert_eq!(types(&mut r.lns, &again), vec![Some(msg::ICRQ)]);
}

#[test]
fn hello_keepalive() {
    let mut r = rig(Config::new("lac").hello_interval(Duration::from_secs(10)));
    r.establish();
    r.client.tick_at(r.t0 + Duration::from_secs(9));
    assert!(r.cap.take().is_empty());
    r.client.tick_at(r.t0 + Duration::from_secs(10));
    let out = r.cap.take();
    assert_eq!(types(&mut r.lns, &out), vec![Some(msg::HELLO)]);
    let z = r.lns.zlb();
    r.client.input_at(&z, r.t0 + Duration::from_secs(10));
    // Acked: no retransmission, next HELLO a full interval later.
    r.client.tick_at(r.t0 + Duration::from_secs(19));
    assert!(r.cap.take().is_empty());
    r.client.tick_at(r.t0 + Duration::from_secs(20));
    assert_eq!(r.cap.take().len(), 1);
}

#[test]
fn unanswered_hello_takes_the_tunnel_down() {
    let mut r = rig(Config::new("lac")
        .hello_interval(Duration::from_secs(10))
        .max_retransmits(1));
    r.establish();
    r.client.tick_at(r.t0 + Duration::from_secs(10));
    r.client.tick_at(r.t0 + Duration::from_secs(11));
    r.client.tick_at(r.t0 + Duration::from_secs(13));
    assert_eq!(r.client.state(), State::Closed);
    assert_eq!(*r.downs.lock().unwrap(), vec![DownReason::Timeout]);
}

#[test]
fn lns_stopccn() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    let tid = r.lns.tid;
    let stop = r.lns.msg(0, |b| {
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::STOPCCN)
            .avp_u16(true, avp::ASSIGNED_TUNNEL_ID, tid)
            .avp(
                true,
                avp::RESULT_CODE,
                &ResultCode::new(6, None, "bye").encode(),
            );
    });
    r.input(&stop);
    assert_eq!(r.client.state(), State::Closed);
    let out = r.cap.take();
    assert_eq!(types(&mut r.lns, &out), vec![None], "StopCCN is acked");
    // A retransmitted StopCCN is acked again.
    r.input(&stop);
    assert_eq!(r.cap.take().len(), 1);
    assert_eq!(
        *r.downs.lock().unwrap(),
        vec![DownReason::PeerStopCcn(ResultCode::new(6, Some(0), "bye"))]
    );
    assert!(r.client.send_ppp(&[0xff, 0x03]).is_err());
}

#[test]
fn lns_cdn_closes_tunnel() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    let sid = r.lns.sid;
    let to = r.lns.client_sid;
    let cdn = r.lns.msg(to, |b| {
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::CDN)
            .avp(
                true,
                avp::RESULT_CODE,
                &ResultCode::new(1, None, "").encode(),
            )
            .avp_u16(true, avp::ASSIGNED_SESSION_ID, sid);
    });
    r.input(&cdn);
    assert_eq!(r.client.state(), State::Closing);
    let out = r.cap.take();
    let (_, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, Some(msg::STOPCCN));
    assert_eq!(c.result.unwrap().result, result::STOPCCN_CLEAR);
    let z = r.lns.zlb();
    r.input(&z);
    assert_eq!(r.client.state(), State::Closed);
    assert_eq!(
        *r.downs.lock().unwrap(),
        vec![DownReason::PeerCdn(ResultCode::new(1, None, ""))]
    );
}

#[test]
fn local_close_sends_cdn_and_stopccn() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    r.client.close().unwrap();
    assert_eq!(r.client.state(), State::Closing);
    let out = r.cap.take();
    assert_eq!(out.len(), 2);
    let (h, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, Some(msg::CDN));
    assert_eq!(h.session_id, r.lns.sid);
    assert_eq!(c.assigned_session_id, Some(r.lns.client_sid));
    let (h, c) = r.lns.recv(&out[1]);
    assert_eq!(c.msg_type, Some(msg::STOPCCN));
    assert_eq!(h.session_id, 0);
    assert_eq!(c.assigned_tunnel_id, Some(r.lns.client_tid));
    let z = r.lns.zlb();
    r.input(&z);
    assert_eq!(r.client.state(), State::Closed);
    assert_eq!(*r.downs.lock().unwrap(), vec![DownReason::Local]);
    // Idempotent.
    r.client.close().unwrap();
    assert!(r.cap.take().is_empty());
}

#[test]
fn close_gives_up_without_ack() {
    let mut r = rig(quiet(Config::new("lac").max_retransmits(1)));
    r.establish();
    r.client.close().unwrap();
    r.cap.take();
    // close() reads the real clock; tick well past its deadlines.
    r.client.tick_at(Instant::now() + Duration::from_secs(2));
    r.client.tick_at(Instant::now() + Duration::from_secs(10));
    assert_eq!(r.client.state(), State::Closed);
    assert_eq!(*r.downs.lock().unwrap(), vec![DownReason::Local]);
}

#[test]
fn drop_sends_goodbyes() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    let cap = r.cap.clone();
    let Rig {
        client, mut lns, ..
    } = r;
    drop(client);
    let out = cap.take();
    assert_eq!(
        types(&mut lns, &out),
        vec![Some(msg::CDN), Some(msg::STOPCCN)]
    );
}

#[test]
fn unknown_mandatory_avp_in_sccrp_clears_tunnel() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|b| {
        b.avp(true, 200, &[1, 2, 3]);
    });
    r.input(&sccrp);
    let out = r.cap.take();
    // The SCCRP is acked by the StopCCN itself.
    assert_eq!(out.len(), 1);
    let (h, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, Some(msg::STOPCCN));
    assert_eq!(h.seq.unwrap().1, 1);
    let rc = c.result.unwrap();
    assert_eq!(
        (rc.result, rc.error),
        (result::GENERAL_ERROR, Some(result::ERR_UNKNOWN_MANDATORY))
    );
    assert_eq!(r.client.state(), State::Closing);
    assert!(matches!(
        r.downs.lock().unwrap()[0],
        DownReason::Protocol(_)
    ));
}

#[test]
fn unknown_optional_avp_is_ignored() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|b| {
        b.avp(false, 200, &[1, 2, 3]);
        b.avp(false, avp::VENDOR_NAME, b"vendor");
    });
    r.input(&sccrp);
    assert_eq!(r.client.state(), State::WaitSession);
}

#[test]
fn unknown_mandatory_avp_in_icrp_clears_call() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|_| {});
    r.input(&sccrp);
    let out = r.cap.take();
    r.lns.recv(&out[0]);
    r.lns.client_sid = r.lns.recv(&out[1]).1.assigned_session_id.unwrap();
    let icrp = r.lns.icrp(|b| {
        b.avp(true, 250, &[]);
    });
    r.input(&icrp);
    let out = r.cap.take();
    assert_eq!(
        types(&mut r.lns, &out),
        vec![Some(msg::CDN), Some(msg::STOPCCN)]
    );
    let (h, c) = r.lns.recv(&out[0]);
    assert_eq!(h.session_id, r.lns.sid);
    assert_eq!(c.result.unwrap().error, Some(result::ERR_UNKNOWN_MANDATORY));
}

#[test]
fn unknown_message_type() {
    let mut r = rig(quiet(Config::new("lac")));
    r.establish();
    // Without M: acked and ignored.
    let m = r.lns.msg(0, |b| {
        b.avp_u16(false, avp::MESSAGE_TYPE, 99);
    });
    r.input(&m);
    assert_eq!(types(&mut r.lns, &r.cap.take()), vec![None]);
    assert_eq!(r.client.state(), State::Established);
    // With M: the tunnel goes.
    let m = r.lns.msg(0, |b| {
        b.avp_u16(true, avp::MESSAGE_TYPE, 99);
    });
    r.input(&m);
    assert_eq!(types(&mut r.lns, &r.cap.take()), vec![Some(msg::STOPCCN)]);
    assert_eq!(r.client.state(), State::Closing);
}

#[test]
fn bad_protocol_version() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let tid = r.lns.tid;
    let sccrp = r.lns.msg(0, |b| {
        b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCRP)
            .avp(true, avp::PROTOCOL_VERSION, &[2, 0])
            .avp(true, avp::HOST_NAME, b"lns")
            .avp(true, avp::FRAMING_CAPABILITIES, &3u32.to_be_bytes())
            .avp_u16(true, avp::ASSIGNED_TUNNEL_ID, tid);
    });
    r.input(&sccrp);
    let (_, c) = r.lns.recv(&r.cap.take()[0]);
    assert_eq!(c.result.unwrap().result, result::STOPCCN_BAD_VERSION);
}

#[test]
fn malformed_control_is_not_acked() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let mut sccrp = r.lns.sccrp(|_| {});
    // Corrupt the length of the second AVP so it runs past the end.
    sccrp[20] = 0x83;
    r.input(&sccrp);
    assert!(r.cap.take().is_empty());
    assert_eq!(r.client.state(), State::WaitTunnel);
}

#[test]
fn other_tunnel_ignored() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    r.lns.client_tid ^= 0x5555;
    let sccrp = r.lns.sccrp(|_| {});
    r.input(&sccrp);
    assert!(r.cap.take().is_empty());
}

fn auth_rig(lns_answer: impl FnOnce(&[u8]) -> [u8; 16]) -> (Rig, Vec<Vec<u8>>) {
    let mut r = rig(quiet(Config::new("lac").secret("s3cret")));
    let c = r.read_sccrq();
    let challenge = c.challenge.expect("SCCRQ challenges when a secret is set");
    assert_eq!(challenge.len(), 16);
    let answer = lns_answer(&challenge);
    let sccrp = r.lns.sccrp(|b| {
        b.avp(true, avp::CHALLENGE_RESPONSE, &answer)
            .avp(true, avp::CHALLENGE, b"lns-challenge");
    });
    r.input(&sccrp);
    let out = r.cap.take();
    (r, out)
}

#[test]
fn tunnel_authentication() {
    let (mut r, out) = auth_rig(|c| wire::challenge_response(msg::SCCRP, b"s3cret", c));
    assert_eq!(r.client.state(), State::WaitSession);
    let (_, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, Some(msg::SCCCN));
    assert_eq!(
        c.challenge_response.unwrap(),
        wire::challenge_response(msg::SCCCN, b"s3cret", b"lns-challenge")
    );
}

#[test]
fn tunnel_authentication_failure() {
    let (mut r, out) = auth_rig(|c| wire::challenge_response(msg::SCCRP, b"wrong", c));
    let (_, c) = r.lns.recv(&out[0]);
    assert_eq!(c.msg_type, Some(msg::STOPCCN));
    assert_eq!(c.result.unwrap().result, result::STOPCCN_NOT_AUTHORIZED);
    assert_eq!(*r.downs.lock().unwrap(), vec![DownReason::AuthFailed]);
}

#[test]
fn lns_challenge_without_secret() {
    let mut r = rig(quiet(Config::new("lac")));
    r.read_sccrq();
    let sccrp = r.lns.sccrp(|b| {
        b.avp(true, avp::CHALLENGE, b"x");
    });
    r.input(&sccrp);
    let (_, c) = r.lns.recv(&r.cap.take()[0]);
    assert_eq!(c.result.unwrap().result, result::STOPCCN_NOT_AUTHORIZED);
}

#[test]
fn hidden_avps_both_ways() {
    let mut r = rig(quiet(Config::new("lac").secret("s3cret").hide_avps(true)));
    r.lns.secret = Some(b"s3cret".to_vec());
    let out = r.cap.take();
    // Undecodable without the secret...
    let (_, body) = wire::parse_header(&out[0]).unwrap();
    let blind = wire::decode_control(body, None).unwrap();
    assert!(blind.unknown_mandatory.is_some());
    assert_eq!(blind.assigned_tunnel_id, None);
    // ...and fine with it.
    r.cap.sent.lock().unwrap().extend(out);
    let c = r.read_sccrq();
    let ours = c.challenge.unwrap();
    // The LNS hides its own AVPs too.
    let tid = r.lns.tid;
    let mut b = ControlBuilder::new(r.lns.client_tid, 0, Some(b"s3cret"));
    b.avp_u16(true, avp::MESSAGE_TYPE, msg::SCCRP)
        .avp(true, avp::PROTOCOL_VERSION, &[1, 0])
        .avp(true, avp::HOST_NAME, b"lns")
        .avp_h(true, avp::FRAMING_CAPABILITIES, &3u32.to_be_bytes())
        .avp_h_u16(true, avp::ASSIGNED_TUNNEL_ID, tid)
        .avp_h(
            true,
            avp::CHALLENGE_RESPONSE,
            &wire::challenge_response(msg::SCCRP, b"s3cret", &ours),
        );
    let mut m = b.finish();
    wire::set_ns_nr(&mut m, 0, 1);
    r.lns.ns = 1;
    r.input(&m);
    assert_eq!(r.client.state(), State::WaitSession);
    let out = r.cap.take();
    let (h, _) = r.lns.recv(&out[0]);
    assert_eq!(h.tunnel_id, tid, "hidden Assigned Tunnel ID was revealed");
    let (_, c) = r.lns.recv(&out[1]);
    assert_eq!(c.msg_type, Some(msg::ICRQ));
    assert!(c.assigned_session_id.is_some());
}

#[test]
fn send_before_established_fails() {
    let r = rig(quiet(Config::new("lac")));
    let e = r.client.send_ppp(&[0xff, 0x03]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotConnected);
    assert!(r.client.begin(r.t0).is_err(), "cannot start twice");
    assert!(format!("{:?}", r.client).contains("WaitTunnel"));
}

// --- Loopback UDP -----------------------------------------------------------

#[cfg(not(target_family = "wasm"))]
#[test]
fn udp_lns_replies_from_new_port() {
    use std::net::UdpSocket;

    let listen = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Many LNS servers answer from a fresh socket per tunnel.
    let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
    for s in [&listen, &tunnel] {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let server = listen.local_addr().unwrap();

    let frames = Arc::new(AtomicUsize::new(0));
    let lns = std::thread::spawn(move || {
        let mut lns = Lns::new();
        let mut buf = [0u8; 2048];
        let (n, client_addr) = listen.recv_from(&mut buf).unwrap();
        let (_, c) = lns.recv(&buf[..n]);
        assert_eq!(c.msg_type, Some(msg::SCCRQ));
        lns.client_tid = c.assigned_tunnel_id.unwrap();
        tunnel.send_to(&lns.sccrp(|_| {}), client_addr).unwrap();
        // Everything else must come to the new port.
        let mut seen = Vec::new();
        while seen.len() < 2 {
            let (n, from) = tunnel.recv_from(&mut buf).unwrap();
            assert_eq!(from, client_addr);
            let (_, c) = lns.recv(&buf[..n]);
            if let Some(t) = c.msg_type {
                if t == msg::ICRQ {
                    lns.client_sid = c.assigned_session_id.unwrap();
                }
                seen.push(t);
            }
        }
        assert_eq!(seen, [msg::SCCCN, msg::ICRQ]);
        tunnel.send_to(&lns.icrp(|_| {}), client_addr).unwrap();
        // ICCN, then a PPP frame from the client.
        let mut got_iccn = false;
        loop {
            let (n, _) = tunnel.recv_from(&mut buf).unwrap();
            let (h, body) = wire::parse_header(&buf[..n]).unwrap();
            if h.control {
                if lns.recv(&buf[..n]).1.msg_type == Some(msg::ICCN) {
                    got_iccn = true;
                    tunnel.send_to(&lns.zlb(), client_addr).unwrap();
                }
                continue;
            }
            assert!(got_iccn);
            assert_eq!(body, [0xff, 0x03, 0xc0, 0x21]);
            break;
        }
        let d = wire::build_data(
            lns.client_tid,
            lns.client_sid,
            None,
            false,
            &[0xff, 0x03, 0x80, 0x21],
        );
        tunnel.send_to(&d, client_addr).unwrap();
        // Graceful close: CDN and StopCCN, both acked.
        let mut seen = Vec::new();
        while seen.len() < 2 {
            let (n, _) = tunnel.recv_from(&mut buf).unwrap();
            if let Some(t) = lns.recv(&buf[..n]).1.msg_type {
                seen.push(t);
            }
        }
        assert_eq!(seen, [msg::CDN, msg::STOPCCN]);
        tunnel.send_to(&lns.zlb(), client_addr).unwrap();
    });

    let client = Client::connect_udp(
        Config::new("lac").local_addr("127.0.0.1:0".parse().unwrap()),
        server,
    )
    .unwrap();
    let f2 = frames.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    client.set_ppp_handler(move |f| {
        f2.fetch_add(1, Ordering::SeqCst);
        let _ = tx.lock().unwrap().send(f.to_vec());
    });
    client.connect(Duration::from_secs(5)).unwrap();
    assert_eq!(client.state(), State::Established);
    client.send_ppp(&[0xff, 0x03, 0xc0, 0x21]).unwrap();
    let f = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(f, [0xff, 0x03, 0x80, 0x21]);
    client.close().unwrap();
    lns.join().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while client.state() != State::Closed && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(client.state(), State::Closed);
    assert_eq!(frames.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn udp_transport_follows_reply_address() {
    use std::net::UdpSocket;

    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let t =
        UdpTransport::bind("127.0.0.1:0".parse().unwrap(), server.local_addr().unwrap()).unwrap();
    assert_eq!(t.peer_addr(), server.local_addr().unwrap());
    // First reply, from another port of the server's address, wins.
    assert!(t.accept_from(other.local_addr().unwrap()));
    assert_eq!(t.peer_addr(), other.local_addr().unwrap());
    // After that the original port is a stranger.
    assert!(!t.accept_from(server.local_addr().unwrap()));
    assert!(!t.accept_from("10.0.0.1:1701".parse().unwrap()));
    t.close();
    assert!(t.send(b"x").is_err());
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn connect_times_out_against_silent_lns() {
    use std::net::UdpSocket;
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = Client::connect_udp(
        Config::new("lac").local_addr("127.0.0.1:0".parse().unwrap()),
        silent.local_addr().unwrap(),
    )
    .unwrap();
    let e = client.connect(Duration::from_millis(200)).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
}
