//! What a device or service table may contain, and the typed values a valid
//! one turns into.
//!
//! Every type declares its keys as a static list of [`Field`]s. Checking a
//! table against that list is what gives every type, for free, the same
//! errors: unknown keys with a "did you mean" hint, missing required keys,
//! and values of the wrong kind, all pointed at their line and column.

use super::secret::{Secret, decode_key};
use super::toml::{Item, Pos, Table, Value, error_at};
use crate::{IpPrefix, MacAddr, Result};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// One key a table may hold.
#[derive(Debug)]
pub(crate) struct Field {
    pub name: &'static str,
    pub kind: Kind,
    pub required: bool,
    /// One line for `pktkit types`, and the docs.
    pub help: &'static str,
}

impl Field {
    pub const fn req(name: &'static str, kind: Kind, help: &'static str) -> Field {
        Field {
            name,
            kind,
            required: true,
            help,
        }
    }

    pub const fn opt(name: &'static str, kind: Kind, help: &'static str) -> Field {
        Field {
            name,
            kind,
            required: false,
            help,
        }
    }
}

/// The kind of value a key takes.
#[derive(Debug)]
pub(crate) enum Kind {
    Str,
    Bool,
    Int {
        min: i64,
        max: i64,
    },
    Float {
        min: f64,
        max: f64,
    },
    /// `"10.0.0.1/24"`, an address and its network.
    Prefix,
    Ip,
    /// `"1.2.3.4:56"`, `"[::1]:56"`.
    SocketAddr,
    /// `"host:port"`, resolved when the topology is built.
    HostPort,
    Mac,
    /// `"250ms"`, `"1.5s"`, `"2m"`, `"1h"`.
    Duration,
    /// A 32-byte key in standard base64, as `wg genkey` prints it. Not a
    /// secret (a public key); a private one is a `SecretKey`.
    Key,
    /// A password or pre-shared key: inline, `{ file = "..." }` or
    /// `{ env = "..." }`, read at build time (see `secret`).
    Secret,
    /// A `Key` given as a `Secret`.
    SecretKey,
    /// One of a fixed set of strings.
    Choice(&'static [&'static str]),
    List(&'static Kind),
    /// An inline or `[device.key]` table with its own keys: an option
    /// group, such as `l2tp`'s `ipsec = { ... }`.
    #[allow(dead_code)] // only built with the types that have one
    Table(&'static [Field]),
    /// An array of tables, `[[device.key]]` or `[{...}, {...}]`.
    Tables(&'static [Field]),
    /// The name of another device, optionally with a port: `"nat.outside"`.
    Ref(Want),
}

/// What a reference to another device is for, which decides what it may
/// point at and when the target must be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    /// The device's uplink: wired to the target after every device is built,
    /// adapting layers where needed (see `model`).
    Link,
    /// Built first and handed to the builder, which wires it itself. An L2
    /// or L3 device given this way is used up, as a link would use it.
    Dep(Class),
    /// A device this one wraps: built first, used up, and the wrapper takes
    /// its layer (`pcap`, `impair`) unless the type says otherwise.
    Wrap,
    /// A device of exactly this type, built first and not used up (a
    /// service running on a `vclient`).
    Type(&'static str),
}

/// What sits at the end of a reference: a single device, or a hub that any
/// number of devices may join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// One Ethernet device: it links to exactly one thing.
    L2Device,
    /// One IP device: it links to exactly one thing.
    L3Device,
    /// Something any number of L2 devices may join (an `l2hub`).
    L2Hub,
    /// Something any number of L3 devices may join, each in its own
    /// namespace where the type has them (`l3hub`, `slirp`, `nat`).
    L3Hub,
}

impl Class {
    /// Whether this is a single device rather than a hub.
    pub fn is_device(self) -> bool {
        matches!(self, Class::L2Device | Class::L3Device)
    }

    /// Whether this is layer 2.
    pub fn is_l2(self) -> bool {
        matches!(self, Class::L2Device | Class::L2Hub)
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Class::L2Device => "L2 device",
            Class::L3Device => "L3 device",
            Class::L2Hub => "L2 hub",
            Class::L3Hub => "L3 hub",
        })
    }
}

/// A 32-byte secret. Debug never shows it, and it is wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Key32(pub [u8; 32]);

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // Volatile so the wipe of a value about to be freed is not
            // optimised away.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// A reference to a device, or to one of its named ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub device: String,
    pub port: Option<String>,
    pub pos: Pos,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.port {
            Some(p) => write!(f, "{}.{p}", self.device),
            None => f.write_str(&self.device),
        }
    }
}

/// A checked value.
#[derive(Debug, Clone)]
pub(crate) enum Val {
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    Prefix(IpPrefix),
    Ip(IpAddr),
    SocketAddr(SocketAddr),
    Mac(MacAddr),
    Duration(Duration),
    Key(Key32),
    Secret(Secret),
    List(Vec<Val>),
    Table(Fields),
    Tables(Vec<Fields>),
    Ref(Endpoint),
}

/// The checked keys of a table.
#[derive(Debug, Clone, Default)]
pub(crate) struct Fields {
    pub pos: Pos,
    entries: Vec<(&'static str, Pos, Val)>,
}

// Accessors for builders. The table was checked against the type's fields,
// so a required key is present and every value has its declared kind: a
// `None` from these means an optional key was left out.
#[allow(dead_code)] // which accessors are used depends on the enabled types
impl Fields {
    pub fn get(&self, name: &str) -> Option<&Val> {
        self.entries
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, _, v)| v)
    }

    pub fn pos_of(&self, name: &str) -> Pos {
        self.entries
            .iter()
            .find(|(n, _, _)| *n == name)
            .map_or(self.pos, |(_, p, _)| *p)
    }

    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, Pos, &Val)> {
        self.entries.iter().map(|(n, p, v)| (*n, *p, v))
    }

    pub fn str(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn bool(&self, name: &str) -> Option<bool> {
        match self.get(name)? {
            Val::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            Val::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn float(&self, name: &str) -> Option<f64> {
        match self.get(name)? {
            Val::Float(f) => Some(*f),
            _ => None,
        }
    }

    pub fn prefix(&self, name: &str) -> Option<IpPrefix> {
        match self.get(name)? {
            Val::Prefix(p) => Some(*p),
            _ => None,
        }
    }

    pub fn ip(&self, name: &str) -> Option<IpAddr> {
        match self.get(name)? {
            Val::Ip(a) => Some(*a),
            _ => None,
        }
    }

    pub fn socket_addr(&self, name: &str) -> Option<SocketAddr> {
        match self.get(name)? {
            Val::SocketAddr(a) => Some(*a),
            _ => None,
        }
    }

    pub fn mac(&self, name: &str) -> Option<MacAddr> {
        match self.get(name)? {
            Val::Mac(m) => Some(*m),
            _ => None,
        }
    }

    pub fn duration(&self, name: &str) -> Option<Duration> {
        match self.get(name)? {
            Val::Duration(d) => Some(*d),
            _ => None,
        }
    }

    pub fn key(&self, name: &str) -> Option<&Key32> {
        match self.get(name)? {
            Val::Key(k) => Some(k),
            _ => None,
        }
    }

    /// A `Secret` or `SecretKey`; read it with the builder's `Ctx::secret`
    /// or `Ctx::secret_key`.
    pub fn secret(&self, name: &str) -> Option<&Secret> {
        match self.get(name)? {
            Val::Secret(s) => Some(s),
            _ => None,
        }
    }

    pub fn endpoint(&self, name: &str) -> Option<&Endpoint> {
        match self.get(name)? {
            Val::Ref(e) => Some(e),
            _ => None,
        }
    }

    pub fn table(&self, name: &str) -> Option<&Fields> {
        match self.get(name)? {
            Val::Table(t) => Some(t),
            _ => None,
        }
    }

    pub fn tables(&self, name: &str) -> &[Fields] {
        match self.get(name) {
            Some(Val::Tables(t)) => t,
            _ => &[],
        }
    }

    pub fn list(&self, name: &str) -> &[Val] {
        match self.get(name) {
            Some(Val::List(l)) => l,
            _ => &[],
        }
    }

    pub fn ips(&self, name: &str) -> Vec<IpAddr> {
        self.list(name)
            .iter()
            .filter_map(|v| match v {
                Val::Ip(a) => Some(*a),
                _ => None,
            })
            .collect()
    }

    pub fn prefixes(&self, name: &str) -> Vec<IpPrefix> {
        self.list(name)
            .iter()
            .filter_map(|v| match v {
                Val::Prefix(p) => Some(*p),
                _ => None,
            })
            .collect()
    }

    pub fn strs(&self, name: &str) -> Vec<&str> {
        self.list(name)
            .iter()
            .filter_map(|v| match v {
                Val::Str(s) => Some(s.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Every reference in these fields (nested tables included), with the
    /// field that holds it.
    pub fn refs<'f>(&'f self, fields: &'static [Field], out: &mut Vec<(&'f Endpoint, Want)>) {
        for (name, _, v) in &self.entries {
            let Some(field) = fields.iter().find(|f| f.name == *name) else {
                continue;
            };
            collect_refs(v, &field.kind, out);
        }
    }
}

/// Every secret in `f` (nested tables included), named by its path in the
/// spec: `password`, `users[1].password`.
pub(crate) fn collect_secrets<'f>(
    prefix: &str,
    f: &'f Fields,
    out: &mut Vec<(String, &'f Secret)>,
) {
    fn walk<'f>(path: String, v: &'f Val, out: &mut Vec<(String, &'f Secret)>) {
        match v {
            Val::Secret(s) => out.push((path, s)),
            Val::Table(t) => collect_secrets(&format!("{path}."), t, out),
            Val::Tables(ts) => {
                for (i, t) in ts.iter().enumerate() {
                    collect_secrets(&format!("{path}[{}].", i + 1), t, out);
                }
            }
            Val::List(items) => {
                for (i, v) in items.iter().enumerate() {
                    walk(format!("{path}[{}]", i + 1), v, out);
                }
            }
            _ => {}
        }
    }
    for (name, _, v) in &f.entries {
        walk(format!("{prefix}{name}"), v, out);
    }
}

fn collect_refs<'f>(v: &'f Val, kind: &Kind, out: &mut Vec<(&'f Endpoint, Want)>) {
    match (v, kind) {
        (Val::Ref(e), Kind::Ref(w)) => out.push((e, *w)),
        (Val::List(items), Kind::List(k)) => {
            for i in items {
                collect_refs(i, k, out);
            }
        }
        (Val::Table(t), Kind::Table(f)) => t.refs(f, out),
        (Val::Tables(ts), Kind::Tables(f)) => {
            for t in ts {
                t.refs(f, out);
            }
        }
        _ => {}
    }
}

/// Check `table` against `fields`, skipping the keys in `skip` (checked by
/// the caller), and convert it.
pub(crate) fn check_table(
    table: &Table,
    pos: Pos,
    fields: &'static [Field],
    skip: &[&str],
    what: &str,
) -> Result<Fields> {
    let mut out = Fields {
        pos,
        entries: Vec::new(),
    };
    for e in &table.entries {
        if skip.contains(&e.key.as_str()) {
            continue;
        }
        let Some(field) = fields.iter().find(|f| f.name == e.key) else {
            let names = fields.iter().map(|f| f.name).chain(skip.iter().copied());
            let mut msg = format!("unknown key `{}` in {what}", e.key);
            if let Some(s) = did_you_mean(&e.key, names) {
                msg.push_str(&format!("; did you mean `{s}`?"));
            } else {
                let all: Vec<_> = fields.iter().map(|f| f.name).collect();
                if !all.is_empty() {
                    msg.push_str(&format!(" (expected one of: {})", all.join(", ")));
                }
            }
            return Err(error_at(e.key_pos, msg));
        };
        let v = check_value(&e.item, &field.kind, &e.key)?;
        out.entries.push((field.name, e.item.pos, v));
    }
    for f in fields {
        if f.required && table.get(f.name).is_none() {
            return Err(error_at(
                pos,
                format!(
                    "{what} is missing the required key `{}` ({})",
                    f.name, f.help
                ),
            ));
        }
    }
    Ok(out)
}

fn wrong(item: &Item, key: &str, expected: &str) -> std::io::Error {
    error_at(
        item.pos,
        format!(
            "`{key}` must be {expected}, not a {}",
            item.value.type_name()
        ),
    )
}

fn check_value(item: &Item, kind: &Kind, key: &str) -> Result<Val> {
    let s = match &item.value {
        Value::String(s) => Some(s.as_str()),
        _ => None,
    };
    let bad = |what: &str, detail: &dyn fmt::Display| {
        error_at(
            item.pos,
            format!(
                "`{key}`: invalid {what} {:?}: {detail}",
                s.unwrap_or_default()
            ),
        )
    };
    Ok(match kind {
        Kind::Str => Val::Str(s.ok_or_else(|| wrong(item, key, "a string"))?.to_string()),
        Kind::Bool => match item.value {
            Value::Bool(b) => Val::Bool(b),
            _ => return Err(wrong(item, key, "true or false")),
        },
        Kind::Int { min, max } => match item.value {
            Value::Integer(i) if (*min..=*max).contains(&i) => Val::Int(i),
            Value::Integer(i) => {
                return Err(error_at(
                    item.pos,
                    format!("`{key}` must be between {min} and {max}, not {i}"),
                ));
            }
            _ => return Err(wrong(item, key, "an integer")),
        },
        Kind::Float { min, max } => {
            let f = match item.value {
                Value::Float(f) => f,
                Value::Integer(i) => i as f64,
                _ => return Err(wrong(item, key, "a number")),
            };
            if !(*min..=*max).contains(&f) {
                return Err(error_at(
                    item.pos,
                    format!("`{key}` must be between {min} and {max}, not {f}"),
                ));
            }
            Val::Float(f)
        }
        Kind::Prefix => {
            let s = s.ok_or_else(|| wrong(item, key, "a string like \"10.0.0.1/24\""))?;
            if !s.contains('/') {
                return Err(bad(
                    "prefix",
                    &"expected an address with its prefix length, like \"10.0.0.1/24\"",
                ));
            }
            Val::Prefix(s.parse().map_err(|e| bad("prefix", &e))?)
        }
        Kind::Ip => {
            let s = s.ok_or_else(|| wrong(item, key, "an IP address string"))?;
            Val::Ip(s.parse().map_err(|e| bad("IP address", &e))?)
        }
        Kind::SocketAddr => {
            let s = s.ok_or_else(|| wrong(item, key, "a string like \"127.0.0.1:8080\""))?;
            Val::SocketAddr(s.parse().map_err(|e| bad("socket address", &e))?)
        }
        Kind::HostPort => {
            let s = s.ok_or_else(|| wrong(item, key, "a string like \"host:51820\""))?;
            let port = s
                .rsplit_once(':')
                .and_then(|(h, p)| (!h.is_empty()).then_some(p))
                .ok_or_else(|| bad("address", &"expected host:port"))?;
            port.parse::<u16>()
                .map_err(|e| bad("address", &format!("bad port: {e}")))?;
            Val::Str(s.to_string())
        }
        Kind::Mac => {
            let s = s.ok_or_else(|| wrong(item, key, "a MAC address string"))?;
            Val::Mac(s.parse().map_err(|e| bad("MAC address", &e))?)
        }
        Kind::Duration => {
            let s = s.ok_or_else(|| wrong(item, key, "a duration string like \"250ms\""))?;
            Val::Duration(parse_duration(s).map_err(|e| bad("duration", &e))?)
        }
        Kind::Key => {
            let s = s.ok_or_else(|| wrong(item, key, "a base64 key string"))?;
            Val::Key(decode_key(s).map_err(|e| error_at(item.pos, format!("`{key}`: {e}")))?)
        }
        Kind::Secret => Val::Secret(Secret::parse(item, key, &|_| Ok(()))?),
        Kind::SecretKey => Val::Secret(Secret::parse(item, key, &|s| {
            decode_key(s)
                .map(drop)
                .map_err(|e| error_at(item.pos, format!("`{key}`: {e}")))
        })?),
        Kind::Choice(options) => {
            let s = s.ok_or_else(|| wrong(item, key, "a string"))?;
            if !options.contains(&s) {
                let mut msg = format!("`{key}` must be one of {}, not {s:?}", quoted(options));
                if let Some(d) = did_you_mean(s, options.iter().copied()) {
                    msg.push_str(&format!("; did you mean {d:?}?"));
                }
                return Err(error_at(item.pos, msg));
            }
            Val::Str(s.to_string())
        }
        Kind::List(inner) => match &item.value {
            Value::Array(a) if !a.is_array_of_tables() => Val::List(
                a.items
                    .iter()
                    .map(|i| check_value(i, inner, key))
                    .collect::<Result<_>>()?,
            ),
            _ => return Err(wrong(item, key, "an array")),
        },
        Kind::Table(fields) => match &item.value {
            Value::Table(t) => {
                Val::Table(check_table(t, item.pos, fields, &[], &format!("`{key}`"))?)
            }
            _ => return Err(wrong(item, key, "a table")),
        },
        Kind::Tables(fields) => match &item.value {
            Value::Array(a) => {
                let mut out = Vec::new();
                for (n, i) in a.items.iter().enumerate() {
                    let Value::Table(t) = &i.value else {
                        return Err(wrong(i, key, "a table"));
                    };
                    let what = format!("`{key}` entry {}", n + 1);
                    out.push(check_table(t, i.pos, fields, &[], &what)?);
                }
                Val::Tables(out)
            }
            _ => return Err(wrong(item, key, "an array of tables")),
        },
        Kind::Ref(_) => {
            let s = s.ok_or_else(|| wrong(item, key, "the name of a device"))?;
            let (device, port) = match s.split_once('.') {
                Some((d, p)) => (d, Some(p.to_string())),
                None => (s, None),
            };
            if !is_name(device) || port.as_deref().is_some_and(|p| !is_name(p)) {
                return Err(error_at(
                    item.pos,
                    format!("`{key}`: {s:?} is not a device name (or `device.port`)"),
                ));
            }
            Val::Ref(Endpoint {
                device: device.to_string(),
                port,
                pos: item.pos,
            })
        }
    })
}

/// Names of devices, services and ports: what a bare TOML key allows, so
/// that a name never needs quoting and `.` stays free to name a port.
pub(crate) fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn quoted(options: &[&str]) -> String {
    options
        .iter()
        .map(|o| format!("{o:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The candidate closest to `word`, if one is close enough to be a typo.
pub(crate) fn did_you_mean<'a>(
    word: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let limit = (word.chars().count() / 3).max(1);
    candidates
        .into_iter()
        .map(|c| (edit_distance(word, c), c))
        .filter(|(d, _)| *d <= limit)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c)
}

/// Edit distance counting a swap of neighbours as one edit (optimal string
/// alignment), case-insensitive: `inte` is one typo from `inet`.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().flat_map(char::to_lowercase).collect();
    let b: Vec<char> = b.chars().flat_map(char::to_lowercase).collect();
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[a.len()][b.len()]
}

/// `"250ms"`, `"1.5s"`, `"2m"`, `"1h"`, `"100us"`.
pub(crate) fn parse_duration(s: &str) -> std::result::Result<Duration, String> {
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .ok_or("missing a unit (us, ms, s, m or h)")?;
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().map_err(|_| format!("bad number {num:?}"))?;
    let secs = match unit {
        "us" | "µs" => n / 1e6,
        "ms" => n / 1e3,
        "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return Err(format!("unknown unit {unit:?} (use us, ms, s, m or h)")),
    };
    Duration::try_from_secs_f64(secs).map_err(|e| e.to_string())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, as WireGuard writes keys.
pub(crate) fn base64_decode(s: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let s = s.trim();
    if !s.len().is_multiple_of(4) {
        return Err("length is not a multiple of 4");
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let bytes = s.as_bytes();
    for (ci, chunk) in bytes.chunks(4).enumerate() {
        let last = (ci + 1) * 4 == bytes.len();
        let mut acc = 0u32;
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            let v = if c == b'=' && last && i >= 2 {
                pad += 1;
                0
            } else if pad > 0 {
                return Err("data after padding");
            } else {
                B64.iter()
                    .position(|&b| b == c)
                    .ok_or("invalid character")? as u32
            };
            acc = (acc << 6) | v;
        }
        let b = acc.to_be_bytes();
        out.extend_from_slice(&b[1..4 - pad]);
    }
    Ok(out)
}

/// Standard base64 with padding.
#[allow(dead_code)] // only the `wg` builder prints keys
pub(crate) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut b = [0u8; 3];
        b[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
