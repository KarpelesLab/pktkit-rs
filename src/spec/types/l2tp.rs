//! `l2tp`: an L2TP/IPsec (or plain L2TP) VPN client, an L3 device whose
//! address the server assigns. It connects in the background and
//! reconnects by itself.

use super::{Section, Shape, TypeInfo};
use crate::spec::schema::{Class, Field, Fields, Kind, Want};
use crate::spec::toml::error_at;

/// `<cipher>-<hash>` for IKE and ESP proposals.
const SUITES: &[&str] = &[
    "aes256-sha256",
    "aes128-sha256",
    "aes256-sha1",
    "aes128-sha1",
    "3des-sha256",
    "3des-sha1",
];
const GROUPS: &[&str] = &["modp1024", "modp2048", "modp3072", "modp4096"];
const AUTH: &[&str] = &["pap", "chap", "mschapv2"];

const IPSEC: &[Field] = &[
    Field::opt(
        "ike",
        Kind::List(&Kind::Choice(SUITES)),
        "phase 1 proposals in order, e.g. [\"aes256-sha256\", \"3des-sha1\"]",
    ),
    Field::opt(
        "esp",
        Kind::List(&Kind::Choice(SUITES)),
        "ESP proposals in order (the hash is the HMAC)",
    ),
    Field::opt(
        "dh",
        Kind::List(&Kind::Choice(GROUPS)),
        "phase 1 Diffie-Hellman groups in order (default [\"modp2048\"])",
    ),
    Field::opt(
        "pfs",
        Kind::Choice(GROUPS),
        "perfect forward secrecy for phase 2 in this group",
    ),
    Field::opt(
        "allow_modp1024",
        Kind::Bool,
        "accept the weak MODP-1024 group in `dh` or `pfs`",
    ),
    Field::opt(
        "aggressive",
        Kind::Bool,
        "Aggressive Mode instead of Main Mode (only if the server requires it)",
    ),
    Field::opt(
        "local_id",
        Kind::Str,
        "our identity: an IP, a host name, or user@host (default: our IP)",
    ),
    Field::opt(
        "remote_id",
        Kind::Str,
        "the identity the server must present (default: any)",
    ),
    Field::opt(
        "port",
        Kind::Int { min: 1, max: 65535 },
        "the server's IKE port (default 500)",
    ),
    Field::opt(
        "ike_lifetime",
        Kind::Duration,
        "ISAKMP SA lifetime (default 8h)",
    ),
    Field::opt(
        "esp_lifetime",
        Kind::Duration,
        "ESP SA lifetime (default 1h)",
    ),
    Field::opt(
        "dpd_interval",
        Kind::Duration,
        "probe a quiet server this often (default 30s; \"0s\" turns DPD off)",
    ),
    Field::opt(
        "dpd_timeout",
        Kind::Duration,
        "declare a silent server dead after this long (default 150s)",
    ),
    Field::opt(
        "keepalive",
        Kind::Duration,
        "NAT keepalive interval (default 20s; \"0s\" turns them off)",
    ),
    Field::opt(
        "handshake_timeout",
        Kind::Duration,
        "give up on phase 1 and 2 after this long (default 30s)",
    ),
];

pub(crate) static TYPE: TypeInfo = TypeInfo {
    name: "l2tp",
    section: Section::Device,
    summary: "L2TP/IPsec VPN client; an L3 device with the address the server assigns",
    fields: &[
        Field::req(
            "server",
            Kind::Str,
            "the VPN server's host name or IP address",
        ),
        Field::req("username", Kind::Str, "PPP user name"),
        Field::req("password", Kind::Secret, "PPP password"),
        Field::opt(
            "psk",
            Kind::Secret,
            "IPsec pre-shared key; without one L2TP runs over plain UDP",
        ),
        Field::opt(
            "ipsec",
            Kind::Table(IPSEC),
            "IPsec options: [device.ipsec] or ipsec = { ... } (needs `psk`)",
        ),
        Field::opt(
            "port",
            Kind::Int { min: 1, max: 65535 },
            "the server's L2TP port for plain L2TP (default 1701)",
        ),
        Field::opt(
            "hostname",
            Kind::Str,
            "Host Name sent to the L2TP server (default \"pktkit\")",
        ),
        Field::opt(
            "secret",
            Kind::Secret,
            "L2TP tunnel secret, if the server wants one",
        ),
        Field::opt(
            "auth",
            Kind::List(&Kind::Choice(AUTH)),
            "PPP authentication protocols to accept (default all three)",
        ),
        Field::opt(
            "mru",
            Kind::Int {
                min: 576,
                max: 1500,
            },
            "PPP MRU to ask for (default 1500)",
        ),
        Field::opt(
            "connect_timeout",
            Kind::Duration,
            "how long one attempt may take to bring the link up (default 30s)",
        ),
        Field::opt(
            "reconnect",
            Kind::Bool,
            "reconnect after the link goes down (default true)",
        ),
        Field::opt(
            "reconnect_max",
            Kind::Duration,
            "cap on the doubling wait between attempts (default 60s)",
        ),
        Field::opt(
            "ipcp_grace",
            Kind::Duration,
            "how long IPCP may stay down, the server renegotiating it, before the VPN reconnects (default 10s)",
        ),
        Field::opt(
            "connect",
            Kind::Ref(Want::Link),
            "where the tunnel's traffic goes (usually a NAT connects here instead)",
        ),
    ],
    shape: |_| Shape::device(Class::L3Device),
    check,
    #[cfg(not(target_family = "wasm"))]
    build,
};

fn check(f: &Fields) -> crate::Result<()> {
    // Secrets are refused empty by their kind.
    for key in ["server", "username"] {
        if f.str(key) == Some("") {
            return Err(error_at(f.pos_of(key), format!("`{key}` is empty")));
        }
    }
    if f.has("psk") && !cfg!(feature = "ipsec") {
        return Err(error_at(
            f.pos_of("psk"),
            "`psk` (L2TP over IPsec) needs pktkit's `ipsec` cargo feature",
        ));
    }
    if f.has("ipsec") && !f.has("psk") {
        return Err(error_at(
            f.pos_of("ipsec"),
            "`ipsec` options need a `psk`; without one L2TP runs over plain UDP",
        ));
    }
    if f.has("ipsec") && f.has("port") {
        return Err(error_at(
            f.pos_of("port"),
            "`port` is plain L2TP's; over IPsec the L2TP port is the SA's (1701)",
        ));
    }
    if f.has("auth") && f.list("auth").is_empty() {
        return Err(error_at(f.pos_of("auth"), "`auth` allows nothing"));
    }
    if let Some(t) = f.table("ipsec") {
        for key in ["ike", "esp", "dh"] {
            if t.has(key) && t.list(key).is_empty() {
                return Err(error_at(t.pos_of(key), format!("`{key}` is empty")));
            }
        }
        if t.bool("aggressive") == Some(true) && t.list("dh").len() > 1 {
            return Err(error_at(
                t.pos_of("dh"),
                "Aggressive Mode sends its key exchange first: give one `dh` group",
            ));
        }
        let weak = t.strs("dh").contains(&"modp1024") || t.str("pfs") == Some("modp1024");
        if weak && t.bool("allow_modp1024") != Some(true) {
            return Err(error_at(
                t.pos,
                "MODP-1024 is weak; set `allow_modp1024 = true` if the server offers nothing better",
            ));
        }
        for key in ["ike_lifetime", "esp_lifetime"] {
            if t.duration(key)
                .is_some_and(|d| d < std::time::Duration::from_secs(60))
            {
                return Err(error_at(
                    t.pos_of(key),
                    format!("`{key}` must be at least 60s"),
                ));
            }
        }
    }
    Ok(())
}

/// The keys that set how the VPN connects and reconnects.
#[cfg(not(target_family = "wasm"))]
fn timers(cfg: &mut crate::l2tp::VpnConfig, f: &Fields) {
    if let Some(d) = f.duration("connect_timeout") {
        cfg.connect_timeout = d;
    }
    if let Some(r) = f.bool("reconnect") {
        cfg.reconnect = r;
    }
    if let Some(d) = f.duration("reconnect_max") {
        cfg.backoff_max = d;
    }
    if let Some(d) = f.duration("ipcp_grace") {
        cfg.ipcp_grace = d;
    }
}

#[cfg(not(target_family = "wasm"))]
fn build(
    ctx: &mut crate::spec::build::Ctx<'_>,
    f: &Fields,
) -> crate::Result<crate::spec::build::Built> {
    use crate::l2tp::{Config, Vpn, VpnConfig};
    use crate::spec::build::{Built, Node};

    let server = f.str("server").expect("required");
    let password = ctx.secret(f.secret("password").expect("required"))?;
    let mut cfg = VpnConfig::new(
        server,
        f.str("username").expect("required"),
        password.as_str(),
    );
    if let Some(p) = f.int("port") {
        cfg.l2tp_port = p as u16;
    }
    let mut l2tp = Config::new(f.str("hostname").unwrap_or("pktkit"));
    if let Some(s) = f.secret("secret") {
        l2tp = l2tp.secret(ctx.secret(s)?.as_str());
    }
    cfg.l2tp = l2tp;
    if f.has("auth") {
        let auth = f.strs("auth");
        cfg.ppp = cfg
            .ppp
            .allow_pap(auth.contains(&"pap"))
            .allow_chap_md5(auth.contains(&"chap"))
            .allow_mschapv2(auth.contains(&"mschapv2"));
    }
    if let Some(m) = f.int("mru") {
        cfg.ppp = cfg.ppp.mru(m as u16);
    }
    timers(&mut cfg, f);
    #[cfg(feature = "ipsec")]
    if let Some(psk) = f.secret("psk") {
        cfg.ipsec = Some(ipsec_config(ctx.secret(psk)?.as_str(), f.table("ipsec")));
    }
    let over = if f.has("psk") { "L2TP/IPsec" } else { "L2TP" };
    let vpn = Vpn::new(cfg);
    let name = ctx.name.to_string();
    vpn.on_up(move |link| {
        let dns: Vec<String> = link.dns.iter().map(|a| a.to_string()).collect();
        eprintln!(
            "pktkit: {name}: up, address {} (DNS {})",
            link.local,
            if dns.is_empty() {
                "none".to_string()
            } else {
                dns.join(", ")
            }
        );
    });
    let name = ctx.name.to_string();
    vpn.on_down(move |why| eprintln!("pktkit: {name}: down: {why}"));
    vpn.start()?;
    ctx.log(&format!("connecting to {server} ({over})"));
    let mut built = Built::new(vpn.clone(), Node::L3(vpn.clone()));
    // A topology closes on its way out of the process: let the server hear
    // the goodbyes, which `disconnect` alone leaves to a background thread.
    built.on_close.push(Box::new(move || {
        vpn.disconnect_and_wait(std::time::Duration::from_secs(8));
    }));
    Ok(built)
}

#[cfg(all(feature = "ipsec", not(target_family = "wasm")))]
fn ipsec_config(psk: &str, t: Option<&Fields>) -> crate::ipsec::Config {
    use crate::ipsec::{
        Cipher, Config, DhGroup, EspProposal, HashAlg, Identity, IkeProposal, Integrity,
    };
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    fn suite(s: &str) -> (Cipher, bool) {
        let (c, h) = s.split_once('-').expect("validated choice");
        let cipher = match c {
            "aes256" => Cipher::Aes256Cbc,
            "aes128" => Cipher::Aes128Cbc,
            _ => Cipher::TripleDesCbc,
        };
        (cipher, h == "sha256")
    }
    fn group(s: &str) -> DhGroup {
        match s {
            "modp1024" => DhGroup::Modp1024,
            "modp3072" => DhGroup::Modp3072,
            "modp4096" => DhGroup::Modp4096,
            _ => DhGroup::Modp2048,
        }
    }
    fn identity(s: &str) -> Identity {
        if let Ok(ip) = s.parse::<IpAddr>() {
            Identity::Address(ip)
        } else if s.contains('@') {
            Identity::UserFqdn(s.to_string())
        } else {
            Identity::Fqdn(s.to_string())
        }
    }
    // Off as "0s", as the keys document.
    fn interval(d: Duration) -> Option<Duration> {
        (!d.is_zero()).then_some(d)
    }

    let port = t.and_then(|t| t.int("port")).unwrap_or(500) as u16;
    // The address is the resolved `server`'s, filled in on each attempt.
    let mut c = Config::new(SocketAddr::from(([0, 0, 0, 0], port)), psk);
    let Some(t) = t else { return c };
    if t.has("ike") {
        c.ike_proposals = t
            .strs("ike")
            .into_iter()
            .map(|s| {
                let (cipher, sha256) = suite(s);
                let hash = if sha256 {
                    HashAlg::Sha256
                } else {
                    HashAlg::Sha1
                };
                IkeProposal::new(cipher, hash)
            })
            .collect();
    }
    if t.has("esp") {
        c.esp_proposals = t
            .strs("esp")
            .into_iter()
            .map(|s| {
                let (cipher, sha256) = suite(s);
                let integ = if sha256 {
                    Integrity::HmacSha256_128
                } else {
                    Integrity::HmacSha1_96
                };
                EspProposal::new(cipher, integ)
            })
            .collect();
    }
    if t.has("dh") {
        c.dh_groups = t.strs("dh").into_iter().map(group).collect();
    }
    if let Some(g) = t.str("pfs") {
        c.pfs = Some(group(g));
    }
    if let Some(b) = t.bool("allow_modp1024") {
        c.allow_modp1024 = b;
    }
    if let Some(b) = t.bool("aggressive") {
        c.aggressive = b;
    }
    if let Some(s) = t.str("local_id") {
        c.local_id = Some(identity(s));
    }
    if let Some(s) = t.str("remote_id") {
        c.remote_id = Some(identity(s));
    }
    if let Some(d) = t.duration("ike_lifetime") {
        c.ike_lifetime = d;
    }
    if let Some(d) = t.duration("esp_lifetime") {
        c.esp_lifetime = d;
    }
    if let Some(d) = t.duration("dpd_interval") {
        c.dpd_interval = interval(d);
    }
    if let Some(d) = t.duration("dpd_timeout") {
        c.dpd_timeout = d;
    }
    if let Some(d) = t.duration("keepalive") {
        c.keepalive_interval = interval(d);
    }
    if let Some(d) = t.duration("handshake_timeout") {
        c.handshake_timeout = d;
    }
    c
}

#[cfg(test)]
mod tests {
    use crate::spec::Spec;

    fn err(src: &str) -> String {
        match Spec::parse(src) {
            Ok(s) => panic!("expected an error, got:\n{s}\n---\n{src}"),
            Err(e) => e.to_string(),
        }
    }

    fn ok(src: &str) -> Spec {
        Spec::parse(src).unwrap_or_else(|e| panic!("{e}\n---\n{src}"))
    }

    const BASE: &str = "[[device]]\nname = 'vpn'\ntype = 'l2tp'\nserver = 'vpn.example.com'\n\
                        username = 'alice'\npassword = 'pw'\n";

    #[test]
    fn plain_l2tp_parses() {
        let s = ok(&format!(
            "{BASE}port = 1702\nhostname = 'lac'\nsecret = 's'\n\
                             auth = ['mschapv2']\nmru = 1400\nreconnect = false\n"
        ));
        assert_eq!(s.device_names().collect::<Vec<_>>(), ["vpn"]);
    }

    #[test]
    fn credentials_are_required() {
        let e = err("[[device]]\nname = 'vpn'\ntype = 'l2tp'\nserver = 'x'\nusername = 'a'\n");
        assert!(e.contains("missing the required key `password`"), "{e}");
        let e = err("[[device]]\nname = 'vpn'\ntype = 'l2tp'\nusername = 'a'\npassword = 'b'\n");
        assert!(e.contains("missing the required key `server`"), "{e}");
        let e = err(&BASE.replace("password = 'pw'", "password = ''"));
        assert!(e.contains("`password` is empty"), "{e}");
    }

    #[test]
    fn bad_keys_and_values() {
        let e = err(&format!("{BASE}usrname = 'x'\n"));
        assert!(e.contains("did you mean `username`?"), "{e}");
        let e = err(&format!("{BASE}auth = ['pap', 'eap']\n"));
        assert!(e.contains("`auth` must be one of"), "{e}");
        let e = err(&format!("{BASE}auth = []\n"));
        assert!(e.contains("`auth` allows nothing"), "{e}");
        let e = err(&format!("{BASE}mru = 9000\n"));
        assert!(e.contains("between 576 and 1500"), "{e}");
    }

    #[test]
    fn ipsec_options_need_a_psk() {
        let e = err(&format!("{BASE}[device.ipsec]\ndh = ['modp2048']\n"));
        assert!(e.contains("`ipsec` options need a `psk`"), "{e}");
    }

    #[cfg(feature = "ipsec")]
    #[test]
    fn ipsec_table() {
        ok(&format!(
            "{BASE}psk = 'k'\n[device.ipsec]\nike = ['aes256-sha256', '3des-sha1']\n\
             esp = ['aes128-sha1']\ndh = ['modp2048', 'modp3072']\npfs = 'modp2048'\n\
             local_id = 'me@example.com'\nremote_id = '192.0.2.1'\nport = 4501\n\
             dpd_interval = '0s'\nkeepalive = '10s'\n"
        ));
        let e = err(&format!(
            "{BASE}psk = 'k'\nipsec = {{ ik = ['aes256-sha256'] }}\n"
        ));
        assert!(
            e.contains("unknown key `ik` in `ipsec`; did you mean `ike`?"),
            "{e}"
        );
        let e = err(&format!(
            "{BASE}psk = 'k'\nipsec = {{ ike = ['aes-sha1'] }}\n"
        ));
        assert!(e.contains("`ike` must be one of"), "{e}");
        let e = err(&format!(
            "{BASE}psk = 'k'\nipsec = {{ dh = ['modp1024'] }}\n"
        ));
        assert!(e.contains("allow_modp1024"), "{e}");
        ok(&format!(
            "{BASE}psk = 'k'\nipsec = {{ dh = ['modp1024'], allow_modp1024 = true }}\n"
        ));
        let e = err(&format!(
            "{BASE}psk = 'k'\nipsec = {{ aggressive = true, dh = ['modp2048', 'modp3072'] }}\n"
        ));
        assert!(e.contains("give one `dh` group"), "{e}");
        let e = err(&format!("{BASE}psk = 'k'\nport = 1702\nipsec = {{}}\n"));
        assert!(e.contains("`port` is plain L2TP's"), "{e}");
        let e = err(&format!(
            "{BASE}psk = 'k'\nipsec = {{ esp_lifetime = '30s' }}\n"
        ));
        assert!(e.contains("at least 60s"), "{e}");
    }

    #[cfg(all(feature = "ipsec", not(target_family = "wasm")))]
    #[test]
    fn ipsec_config_from_keys() {
        use crate::ipsec::{Cipher, DhGroup, HashAlg, Identity, Integrity};
        let s = ok(&format!(
            "{BASE}psk = 'k'\nipsec = {{ ike = ['aes128-sha256'], esp = ['3des-sha1'], \
             dh = ['modp4096'], local_id = 'me@x', remote_id = 'vpn.x', port = 4501, \
             dpd_interval = '0s' }}\n"
        ));
        let f = &s.devices[0].fields;
        let c = super::ipsec_config("k", f.table("ipsec"));
        assert_eq!(c.server.port(), 4501);
        assert_eq!(c.psk, b"k");
        assert_eq!(c.ike_proposals[0].cipher, Cipher::Aes128Cbc);
        assert_eq!(c.ike_proposals[0].hash, HashAlg::Sha256);
        assert_eq!(c.esp_proposals[0].cipher, Cipher::TripleDesCbc);
        assert_eq!(c.esp_proposals[0].integrity, Integrity::HmacSha1_96);
        assert_eq!(c.dh_groups, [DhGroup::Modp4096]);
        assert_eq!(c.local_id, Some(Identity::UserFqdn("me@x".into())));
        assert_eq!(c.remote_id, Some(Identity::Fqdn("vpn.x".into())));
        assert_eq!(c.dpd_interval, None);
        // No table: the defaults, on port 500.
        assert_eq!(super::ipsec_config("k", None).server.port(), 500);
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn timers_from_keys() {
        use std::time::Duration;
        let s = ok(&format!(
            "{BASE}connect_timeout = '5s'\nreconnect = false\nreconnect_max = '2m'\n\
             ipcp_grace = '1500ms'\n"
        ));
        let mut cfg = crate::l2tp::VpnConfig::new("x", "a", "b");
        super::timers(&mut cfg, &s.devices[0].fields);
        assert_eq!(cfg.connect_timeout, Duration::from_secs(5));
        assert!(!cfg.reconnect);
        assert_eq!(cfg.backoff_max, Duration::from_secs(120));
        assert_eq!(cfg.ipcp_grace, Duration::from_millis(1500));
        // Absent keys keep the defaults.
        let s = ok(BASE);
        let mut cfg = crate::l2tp::VpnConfig::new("x", "a", "b");
        super::timers(&mut cfg, &s.devices[0].fields);
        assert_eq!(cfg.ipcp_grace, Duration::from_secs(10));
        let e = err(&format!("{BASE}ipcp_grace = 'soon'\n"));
        assert!(e.contains("ipcp_grace"), "{e}");
    }

    #[cfg(not(feature = "ipsec"))]
    #[test]
    fn psk_needs_the_ipsec_feature() {
        let e = err(&format!("{BASE}psk = 'k'\n"));
        assert!(e.contains("`ipsec` cargo feature"), "{e}");
    }

    #[cfg(all(feature = "nat", feature = "vclient"))]
    #[test]
    fn dynamic_outside_and_dns_must_name_an_l2tp_device() {
        let e = err(&format!(
            "{BASE}[[device]]\nname = 'h'\ntype = 'vclient'\naddress = '10.0.0.2/24'\n\
             [[device]]\nname = 'nat'\ntype = 'nat'\ninside = '10.0.0.1/24'\noutside_from = 'h'\n"
        ));
        assert!(e.contains("`h` must be a `l2tp` device"), "{e}");
        let e = err(&format!(
            "{BASE}[[device]]\nname = 'nat'\ntype = 'nat'\ninside = '10.0.0.1/24'\n\
             outside = '10.1.0.2/24'\noutside_from = 'vpn'\n"
        ));
        assert!(e.contains("not both"), "{e}");
        let e = err("[[device]]\nname = 'nat'\ntype = 'nat'\ninside = '10.0.0.1/24'\n");
        assert!(e.contains("`outside_from`"), "{e}");
    }

    /// The example in `examples/topology/` is valid.
    #[cfg(all(
        feature = "ipsec",
        feature = "nat",
        feature = "vclient",
        feature = "socks",
        feature = "l2adapter",
        feature = "dhcp",
        feature = "qemu"
    ))]
    #[test]
    fn example_parses() {
        let s = ok(include_str!("../../../examples/topology/l2tp-socks.toml"));
        let shown = s.to_string();
        assert!(
            shown.contains("nat.outside -> vpn: L3 point-to-point"),
            "{shown}"
        );
        assert!(shown.contains("proxy-host -> nat"), "{shown}");
    }

    /// The scenario from a spec: SOCKS5 -> vclient -> NAT -> l2tp, against
    /// the fake server, the NAT's outside address and the vclient's DNS
    /// taken from the VPN's IPCP.
    #[cfg(all(
        not(target_family = "wasm"),
        feature = "nat",
        feature = "vclient",
        feature = "socks"
    ))]
    #[test]
    fn builds_and_carries_socks_through_the_vpn() {
        use crate::l2tp::vpn::tests::{echo_far_end, socks5_echo};
        use std::time::Duration;

        let far = echo_far_end();
        let src = format!(
            "[[device]]\nname = 'vpn'\ntype = 'l2tp'\nserver = '127.0.0.1'\nport = {}\n\
             username = 'alice'\npassword = 's3cret'\nconnect_timeout = '10s'\n\
             [[device]]\nname = 'nat'\ntype = 'nat'\ninside = '192.168.77.1/24'\n\
             outside_from = 'vpn'\nconnect = 'vpn'\n\
             [[device]]\nname = 'host'\ntype = 'vclient'\naddress = '192.168.77.2/24'\n\
             dns_from = 'vpn'\nconnect = 'nat'\n\
             [[service]]\nname = 'socks'\ntype = 'socks5'\nlisten = '127.0.0.1:0'\nvia = 'host'\n",
            far.addr.port()
        );
        let mut topo = ok(&src).build().unwrap();
        let vpn: std::sync::Arc<crate::l2tp::Vpn> = topo.get("vpn").unwrap();
        let link = vpn.wait_up(Duration::from_secs(10)).unwrap();
        let nat: std::sync::Arc<crate::nat::Nat> = topo.get("nat").unwrap();
        assert_eq!(nat.outside_addr(), Some(link.local));
        let socks: std::sync::Arc<crate::socks::Server> = topo.get("socks").unwrap();
        let got = socks5_echo(socks.local_addr(), "echo.test", b"spec");
        assert_eq!(got, b"spec");
        topo.close();
        assert_eq!(vpn.state(), crate::l2tp::VpnState::Closed);
        // Closing the topology waits for the goodbyes.
        assert!(
            far.server.seen().ends_with(&[14, 4]),
            "{:?}",
            far.server.seen()
        );
    }
}
