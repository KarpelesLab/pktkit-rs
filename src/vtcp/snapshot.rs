//! Binary checkpoints shared by the sans-I/O engine and the virtual client.
//!
//! The field lists next to the types define the v1 layout, independent of
//! Rust's memory layout. Keep field order and tags stable within a version.
//! Exhaustive constructors make adding a field a compile-time decision.
//! The caller authenticates the image. CRC-32 detects accidental damage.

use crate::time::Instant;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Result};
use std::net::{SocketAddr, SocketAddrV6};
use std::time::Duration;

const VERSION: u16 = 1;

pub(crate) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TCP checkpoint")
}

fn checksum(bytes: &[u8]) -> u32 {
    // Slicing-by-eight CRC-32. Lane k accounts for one byte followed
    // by k zero bytes, so the eight lookups can proceed independently.
    // This is the same reflected polynomial and byte order as v1.
    static TABLE: [[u32; 256]; 8] = {
        let mut table = [[0; 256]; 8];
        let mut n = 0;
        while n < 256 {
            let mut c = n as u32;
            let mut bit = 0;
            while bit < 8 {
                c = (c >> 1) ^ if c & 1 != 0 { 0xedb8_8320 } else { 0 };
                bit += 1;
            }
            table[0][n] = c;
            n += 1;
        }
        let mut k = 1;
        while k < 8 {
            let mut n = 0;
            while n < 256 {
                let c = table[k - 1][n];
                table[k][n] = (c >> 8) ^ table[0][c as u8 as usize];
                n += 1;
            }
            k += 1;
        }
        table
    };
    let (blocks, tail) = bytes.as_chunks::<8>();
    let mut crc = !0u32;
    for block in blocks {
        let [a, b, c, d, e, f, g, h] = (u64::from_le_bytes(*block) ^ u64::from(crc)).to_le_bytes();
        crc = TABLE[7][a as usize]
            ^ TABLE[6][b as usize]
            ^ TABLE[5][c as usize]
            ^ TABLE[4][d as usize]
            ^ TABLE[3][e as usize]
            ^ TABLE[2][f as usize]
            ^ TABLE[1][g as usize]
            ^ TABLE[0][h as usize];
    }
    for &byte in tail {
        crc = (crc >> 8) ^ TABLE[0][(crc as u8 ^ byte) as usize];
    }
    !crc
}

pub(crate) struct Writer {
    bytes: Vec<u8>,
    now: Instant,
}

impl Writer {
    pub(super) fn new(magic: &[u8; 4], now: Instant, capacity: usize) -> Self {
        let mut w = Self {
            bytes: Vec::with_capacity(capacity),
            now,
        };
        w.bytes.extend_from_slice(magic);
        w.put(&VERSION);
        w
    }

    pub(crate) fn put<T: Wire>(&mut self, value: &T) {
        value.encode(self)
    }

    pub(crate) fn bytes(&mut self, data: &[u8]) {
        self.put(&data.len());
        self.bytes.extend_from_slice(data);
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.put(&checksum(&self.bytes));
        self.bytes
    }
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    now: Instant,
    // A driver's pending Fast Open handshakes share its admission limit.
    pub(crate) fast_open_gate: Option<&'a std::sync::Arc<super::fastopen::Gate>>,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(magic: &[u8; 4], bytes: &'a [u8], now: Instant) -> Result<Self> {
        let (data, crc) = bytes.split_last_chunk::<4>().ok_or_else(invalid)?;
        if !data.starts_with(magic) || checksum(data) != u32::from_le_bytes(*crc) {
            return Err(invalid());
        }
        let mut r = Self {
            bytes: &data[4..],
            now,
            fast_open_gate: None,
        };
        if r.get::<u16>()? != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unknown TCP checkpoint version",
            ));
        }
        Ok(r)
    }

    pub(crate) fn get<T: Wire>(&mut self) -> Result<T> {
        T::decode(self)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.bytes.split_at_checked(n).ok_or_else(invalid)?;
        self.bytes = rest;
        Ok(value)
    }

    fn count(&mut self) -> Result<usize> {
        // Every element encodes at least one byte. Don't preallocate based
        // on the count alone, even after verifying the checksum.
        let n = self.get()?;
        if n > self.bytes.len() {
            return Err(invalid());
        }
        Ok(n)
    }

    pub(crate) fn finish(self) -> Result<()> {
        if !self.bytes.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(crate) trait Wire: Sized {
    fn encode(&self, w: &mut Writer);
    fn decode(r: &mut Reader<'_>) -> Result<Self>;

    fn encode_slice(slice: &[Self], w: &mut Writer) {
        for x in slice {
            w.put(x);
        }
    }

    fn decode_vec(r: &mut Reader<'_>, n: usize) -> Result<Vec<Self>> {
        (0..n).map(|_| r.get()).collect()
    }
}

macro_rules! wire_struct {
    ($name:ident { $($field:ident),+ $(,)? }
     $(skip { $($skip:ident: $init:expr),+ $(,)? })?
     $(check |$val:ident| $validate:expr)?) => {
        impl $crate::vtcp::snapshot::Wire for $name {
            fn encode(&self, w: &mut $crate::vtcp::snapshot::Writer) {
                $(w.put(&self.$field);)+
            }
            fn decode(r: &mut $crate::vtcp::snapshot::Reader<'_>) -> std::io::Result<Self> {
                let value = Self {
                    $($field: r.get()?,)+
                    $($($skip: $init,)+)?
                };
                $(let $val = &value;
                  if !($validate) { return Err($crate::vtcp::snapshot::invalid()); })?
                Ok(value)
            }
        }
    };
}

macro_rules! wire_enum {
    ($name:ident { $($tag:literal => $variant:ident $({ $($field:ident),+ })?),+ $(,)? }) => {
        impl $crate::vtcp::snapshot::Wire for $name {
            fn encode(&self, w: &mut $crate::vtcp::snapshot::Writer) {
                match self {
                    $(Self::$variant $({ $($field),+ })? => {
                        w.put(&($tag as u8));
                        $($(w.put($field);)+)?
                    })+
                }
            }
            fn decode(r: &mut $crate::vtcp::snapshot::Reader<'_>) -> std::io::Result<Self> {
                match r.get::<u8>()? {
                    $($tag => Ok(Self::$variant $({ $($field: r.get()?),+ })?),)+
                    _ => Err($crate::vtcp::snapshot::invalid()),
                }
            }
        }
    };
}

macro_rules! integer {
    ($($ty:ty),+) => {$(
        impl Wire for $ty {
            fn encode(&self, w: &mut Writer) {
                w.bytes.extend_from_slice(&self.to_le_bytes());
            }
            fn decode(r: &mut Reader<'_>) -> Result<Self> {
                Ok(Self::from_le_bytes(r.take(size_of::<Self>())?.try_into().unwrap()))
            }
        }
    )+};
}
integer!(u16, u32, u64);

impl Wire for u8 {
    fn encode(&self, w: &mut Writer) {
        w.bytes.push(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(r.take(1)?[0])
    }
    fn encode_slice(slice: &[Self], w: &mut Writer) {
        w.bytes.extend_from_slice(slice);
    }
    fn decode_vec(r: &mut Reader<'_>, n: usize) -> Result<Vec<Self>> {
        Ok(r.take(n)?.to_vec())
    }
}

impl Wire for usize {
    fn encode(&self, w: &mut Writer) {
        w.put(&(*self as u64));
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.get::<u64>()?.try_into().map_err(|_| invalid())
    }
}

impl Wire for f64 {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.to_bits());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let value = f64::from_bits(r.get()?);
        value.is_finite().then_some(value).ok_or_else(invalid)
    }
}

impl Wire for bool {
    fn encode(&self, w: &mut Writer) {
        w.put(&u8::from(*self));
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        match r.get::<u8>()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid()),
        }
    }
}

impl Wire for Duration {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.as_secs());
        w.put(&self.subsec_nanos());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let (secs, nanos) = r.get()?;
        if nanos >= 1_000_000_000 {
            return Err(invalid());
        }
        Ok(Self::new(secs, nanos))
    }
}

impl Wire for Instant {
    fn encode(&self, w: &mut Writer) {
        let future = *self > w.now;
        w.put(&future);
        w.put(&if future { *self - w.now } else { w.now - *self });
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let (future, delta) = r.get()?;
        if future {
            r.now.checked_add(delta)
        } else {
            r.now.checked_sub(delta)
        }
        .ok_or_else(invalid)
    }
}

impl Wire for SocketAddr {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.port());
        w.put(&self.is_ipv6());
        match self {
            Self::V4(a) => w.put(&a.ip().octets()),
            Self::V6(a) => {
                w.put(&a.ip().octets());
                w.put(&a.flowinfo());
                w.put(&a.scope_id());
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let port = r.get()?;
        Ok(if r.get()? {
            Self::V6(SocketAddrV6::new(
                r.get::<[u8; 16]>()?.into(),
                port,
                r.get()?,
                r.get()?,
            ))
        } else {
            Self::from((r.get::<[u8; 4]>()?, port))
        })
    }
}

impl<T: Wire> Wire for Option<T> {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.is_some());
        if let Some(x) = self {
            w.put(x);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.get::<bool>()?.then(|| r.get()).transpose()
    }
}
impl<A: Wire, B: Wire> Wire for (A, B) {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.0);
        w.put(&self.1);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok((r.get()?, r.get()?))
    }
}
impl<A: Wire, B: Wire, C: Wire> Wire for (A, B, C) {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.0);
        w.put(&self.1);
        w.put(&self.2);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok((r.get()?, r.get()?, r.get()?))
    }
}
impl<T: Wire, const N: usize> Wire for [T; N] {
    fn encode(&self, w: &mut Writer) {
        T::encode_slice(self, w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        // Fixed-size arrays in a checkpoint are small (addresses, rate
        // samples and counters). Decode them without a temporary Vec.
        let mut values = [const { None }; N];
        for slot in &mut values {
            *slot = Some(r.get()?);
        }
        Ok(values.map(Option::unwrap))
    }
}
impl<T: Wire> Wire for Vec<T> {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.len());
        T::encode_slice(self, w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let n = r.count()?;
        T::decode_vec(r, n)
    }
}
impl<T: Wire> Wire for VecDeque<T> {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.len());
        let (a, b) = self.as_slices();
        T::encode_slice(a, w);
        T::encode_slice(b, w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Vec::<T>::decode(r)?.into())
    }
}
impl<T: Wire + Ord> Wire for BTreeSet<T> {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.len());
        for x in self {
            w.put(x);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut set = Self::new();
        for _ in 0..r.count()? {
            if !set.insert(r.get()?) {
                return Err(invalid());
            }
        }
        Ok(set)
    }
}
impl<K: Wire + Ord, V: Wire> Wire for BTreeMap<K, V> {
    fn encode(&self, w: &mut Writer) {
        w.put(&self.len());
        for (k, v) in self {
            w.put(k);
            w.put(v);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut map = Self::new();
        for _ in 0..r.count()? {
            if map.insert(r.get()?, r.get()?).is_some() {
                return Err(invalid());
            }
        }
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vtcp::{Conn, ConnConfig};

    #[test]
    fn snapshot_crc_matches_v1_for_unaligned_input_and_every_tail() {
        let data: Vec<u8> = (0..=255).collect();
        for start in 0..8 {
            let mut crc = !0u32;
            for end in start..data.len() {
                assert_eq!(checksum(&data[start..end]), !crc);
                crc ^= u32::from(data[end]);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
                }
            }
        }
    }

    #[test]
    fn snapshot_checks_version_lengths_and_trailing_bytes() {
        assert_eq!(checksum(b"123456789"), 0xcbf4_3926);
        let mut w = Writer::new(b"VTCP", Instant::now(), 16);
        w.bytes[4] += 1;
        assert_eq!(
            Conn::restore(&w.finish()).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut w = Writer::new(b"VTCP", Instant::now(), 16);
        w.put(&u64::MAX);
        let b = w.finish();
        let mut r = Reader::new(b"VTCP", &b, Instant::now()).unwrap();
        assert!(r.get::<Vec<u8>>().is_err());
        let mut w = Conn::new(ConnConfig::default()).snapshot_writer(b"VTCP", Instant::now());
        w.put(&1u8);
        assert!(Conn::restore(&w.finish()).is_err());
    }
}
