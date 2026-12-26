//! Strict RFC 8949 §4.2.1 Core Deterministic CBOR encoder/decoder and ref-log hashing (§19.1).
//!
//! Enforced invariants:
//! - Definite lengths only (indefinite lengths `ai = 31` rejected)
//! - Shortest integer forms only (for all major types 0..5)
//! - No floating-point numbers, no `null`, no `undefined`, no CBOR semantic tags (major 6)
//! - Map keys sorted in strict RFC 8949 §4.2.1 bytewise lexicographical order of their deterministic encodings
//! - Duplicate or out-of-order map keys rejected on decode
//! - Trailing bytes rejected on decode

use std::collections::BTreeSet;

use sha2::{Digest as _, Sha256};
use thiserror::Error;
use wot_proto::Sha256Id;

/// Domain separation label for genesis ref-log entries (§19.1).
pub const REF_GENESIS_DOMAIN: &[u8] = b"wot-ref-genesis-v1";

/// Domain separation label for ref-log chain entries (§19.1).
pub const REF_LOG_DOMAIN: &[u8] = b"wot-ref-log-v1";

const MAX_CBOR_DEPTH: usize = 128;

/// Most items to reserve room for before reading them. The length in the input is only a claim, and
/// every nesting level can repeat it, so reserving all of it let 1 MiB of input request over 2 GiB.
const MAX_RESERVED_ITEMS: usize = 1024;

/// Errors returned during strict deterministic CBOR encoding or decoding.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CborError {
    /// Unexpected end of input while decoding CBOR.
    #[error("unexpected end of CBOR input")]
    UnexpectedEof,

    /// Indefinite-length array, map, bytes, or text encountered (forbidden by §4.2.1).
    #[error("indefinite-length CBOR items are forbidden in Core Deterministic CBOR")]
    IndefiniteLength,

    /// Non-shortest integer encoding (forbidden by §4.2.1).
    #[error("non-shortest CBOR integer encoding (ai={ai}, value={value})")]
    NonShortestInteger { ai: u8, value: u64 },

    /// Reserved additional information value (`28..=30`).
    #[error("invalid CBOR additional information {0}")]
    InvalidAdditionalInfo(u8),

    /// Floating-point value encountered (forbidden by §4.2 / §19.1).
    #[error("CBOR floating-point numbers are forbidden")]
    FloatsNotAllowed,

    /// CBOR `null` encountered (optional fields must be omitted, never `null`).
    #[error("CBOR null is forbidden; omit optional fields instead")]
    NullNotAllowed,

    /// Unsupported simple value (`major = 7`).
    #[error("unsupported CBOR simple value (ai={0})")]
    UnsupportedSimple(u8),

    /// CBOR semantic tag (`major = 6`) encountered (Wot uses tagged arrays `[tag_u8, ...]`).
    #[error("CBOR semantic tags (major 6) are not allowed")]
    UnsupportedTag,

    /// Text string (`major = 3`) was not valid UTF-8.
    #[error("invalid UTF-8 in CBOR text string")]
    InvalidUtf8,

    /// Map keys were not in strict RFC 8949 §4.2.1 bytewise lexicographical order.
    #[error("CBOR map keys out of canonical byte order")]
    UnsortedMapKeys,

    /// Duplicate key in CBOR map.
    #[error("duplicate key in CBOR map")]
    DuplicateMapKey,

    /// Trailing bytes remained after decoding a top-level CBOR item.
    #[error("trailing bytes after CBOR value")]
    TrailingBytes,

    /// Container nesting exceeded safety limit.
    #[error("CBOR nesting depth exceeded {MAX_CBOR_DEPTH}")]
    DepthExceeded,

    /// Integer overflow when building/extracting `CborInt`.
    #[error("CBOR integer out of range")]
    IntegerOutOfRange,
}

/// A CBOR major-0 or major-1 integer (`-(2^64) ..= 2^64 - 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CborInt(i128);

impl CborInt {
    /// Minimum representable CBOR major-1 negative integer (`-2^64`).
    pub const MIN_VALUE: i128 = -(1i128 << 64);
    /// Maximum representable CBOR major-0 unsigned integer (`2^64 - 1`).
    pub const MAX_VALUE: i128 = u64::MAX as i128;

    /// Construct from an `i128`, verifying it fits in CBOR major 0 or major 1 without bignums.
    pub fn from_i128(v: i128) -> Result<Self, CborError> {
        if (Self::MIN_VALUE..=Self::MAX_VALUE).contains(&v) {
            Ok(Self(v))
        } else {
            Err(CborError::IntegerOutOfRange)
        }
    }

    /// Return the underlying `i128` value.
    #[must_use]
    pub const fn as_i128(self) -> i128 {
        self.0
    }

    /// Encode directly using shortest-form CBOR major 0 or 1.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        if self.0 >= 0 {
            encode_head(0, self.0 as u64, out);
        } else {
            let n = (-1 - self.0) as u64;
            encode_head(1, n, out);
        }
    }
}

impl From<u8> for CborInt {
    fn from(v: u8) -> Self {
        Self(i128::from(v))
    }
}
impl From<u16> for CborInt {
    fn from(v: u16) -> Self {
        Self(i128::from(v))
    }
}
impl From<u32> for CborInt {
    fn from(v: u32) -> Self {
        Self(i128::from(v))
    }
}
impl From<u64> for CborInt {
    fn from(v: u64) -> Self {
        Self(i128::from(v))
    }
}
impl From<i8> for CborInt {
    fn from(v: i8) -> Self {
        Self(i128::from(v))
    }
}
impl From<i16> for CborInt {
    fn from(v: i16) -> Self {
        Self(i128::from(v))
    }
}
impl From<i32> for CborInt {
    fn from(v: i32) -> Self {
        Self(i128::from(v))
    }
}
impl From<i64> for CborInt {
    fn from(v: i64) -> Self {
        Self(i128::from(v))
    }
}

impl TryFrom<CborInt> for u8 {
    type Error = CborError;
    fn try_from(v: CborInt) -> Result<Self, Self::Error> {
        u8::try_from(v.0).map_err(|_| CborError::IntegerOutOfRange)
    }
}
impl TryFrom<CborInt> for u32 {
    type Error = CborError;
    fn try_from(v: CborInt) -> Result<Self, Self::Error> {
        u32::try_from(v.0).map_err(|_| CborError::IntegerOutOfRange)
    }
}
impl TryFrom<CborInt> for u64 {
    type Error = CborError;
    fn try_from(v: CborInt) -> Result<Self, Self::Error> {
        u64::try_from(v.0).map_err(|_| CborError::IntegerOutOfRange)
    }
}
impl TryFrom<CborInt> for i32 {
    type Error = CborError;
    fn try_from(v: CborInt) -> Result<Self, Self::Error> {
        i32::try_from(v.0).map_err(|_| CborError::IntegerOutOfRange)
    }
}
impl TryFrom<CborInt> for i64 {
    type Error = CborError;
    fn try_from(v: CborInt) -> Result<Self, Self::Error> {
        i64::try_from(v.0).map_err(|_| CborError::IntegerOutOfRange)
    }
}

/// Core Deterministic CBOR value representation (no floats, no `null`, no tags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Int(CborInt),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
}

impl CborValue {
    /// Construct an unsigned integer `CborValue`.
    #[must_use]
    pub fn uint(v: u64) -> Self {
        Self::Int(CborInt::from(v))
    }

    /// Construct a signed integer `CborValue`.
    #[must_use]
    pub fn sint(v: i64) -> Self {
        Self::Int(CborInt::from(v))
    }

    /// Construct a `CborValue::Bytes`.
    #[must_use]
    pub fn bytes(v: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(v.into())
    }

    /// Construct a `CborValue::Text`.
    #[must_use]
    pub fn text(v: impl Into<String>) -> Self {
        Self::Text(v.into())
    }

    /// Encode this value as RFC 8949 §4.2.1 Core Deterministic CBOR.
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Encode into an existing byte buffer.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), CborError> {
        self.encode_depth(out, 0)
    }

    fn encode_depth(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), CborError> {
        if depth >= MAX_CBOR_DEPTH {
            return Err(CborError::DepthExceeded);
        }
        match self {
            Self::Int(n) => {
                n.encode_into(out);
            }
            Self::Bytes(b) => {
                encode_head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Self::Text(s) => {
                encode_head(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Bool(false) => out.push(0xf4),
            Self::Bool(true) => out.push(0xf5),
            Self::Array(items) => {
                encode_head(4, items.len() as u64, out);
                for item in items {
                    item.encode_depth(out, depth + 1)?;
                }
            }
            Self::Map(entries) => {
                let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    let mut kb = Vec::new();
                    k.encode_depth(&mut kb, depth + 1)?;
                    let mut vb = Vec::new();
                    v.encode_depth(&mut vb, depth + 1)?;
                    encoded_pairs.push((kb, vb));
                }
                encoded_pairs.sort_by(|a, b| a.0.cmp(&b.0));
                for pair in encoded_pairs.windows(2) {
                    if pair[0].0 == pair[1].0 {
                        return Err(CborError::DuplicateMapKey);
                    }
                }
                encode_head(5, encoded_pairs.len() as u64, out);
                for (kb, vb) in encoded_pairs {
                    out.extend_from_slice(&kb);
                    out.extend_from_slice(&vb);
                }
            }
        }
        Ok(())
    }

    /// Decode strict RFC 8949 §4.2.1 Core Deterministic CBOR bytes.
    pub fn decode(input: &[u8]) -> Result<Self, CborError> {
        let mut dec = Decoder::new(input);
        let val = dec.decode_value(0)?;
        if dec.pos != input.len() {
            return Err(CborError::TrailingBytes);
        }
        Ok(val)
    }

    /// Extract as `u8`.
    pub fn as_u8(&self) -> Result<u8, CborError> {
        match self {
            Self::Int(n) => u8::try_from(*n),
            _ => Err(CborError::IntegerOutOfRange),
        }
    }

    /// Extract as `u32`.
    pub fn as_u32(&self) -> Result<u32, CborError> {
        match self {
            Self::Int(n) => u32::try_from(*n),
            _ => Err(CborError::IntegerOutOfRange),
        }
    }

    /// Extract as `u64`.
    pub fn as_u64(&self) -> Result<u64, CborError> {
        match self {
            Self::Int(n) => u64::try_from(*n),
            _ => Err(CborError::IntegerOutOfRange),
        }
    }

    /// Extract as `i32`.
    pub fn as_i32(&self) -> Result<i32, CborError> {
        match self {
            Self::Int(n) => i32::try_from(*n),
            _ => Err(CborError::IntegerOutOfRange),
        }
    }

    /// Extract as `i64`.
    pub fn as_i64(&self) -> Result<i64, CborError> {
        match self {
            Self::Int(n) => i64::try_from(*n),
            _ => Err(CborError::IntegerOutOfRange),
        }
    }
}

/// Encode a CBOR major type + definite shortest-form argument.
#[inline]
pub fn encode_head(major: u8, val: u64, out: &mut Vec<u8>) {
    debug_assert!(major <= 7);
    let prefix = major << 5;
    if val <= 23 {
        out.push(prefix | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Helper for constructing integer-keyed canonical CBOR maps (`0..N`).
#[derive(Debug, Default)]
pub struct IntKeyMap {
    entries: Vec<(u64, CborValue)>,
}

impl IntKeyMap {
    /// Create an empty integer-keyed map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a required key/value pair.
    pub fn insert(&mut self, key: u64, val: CborValue) {
        self.entries.push((key, val));
    }

    /// Insert an optional key/value pair only when `Some(val)`.
    pub fn insert_opt<T>(&mut self, key: u64, opt: Option<T>, f: impl FnOnce(T) -> CborValue) {
        if let Some(v) = opt {
            self.entries.push((key, f(v)));
        }
    }

    /// Convert into `CborValue::Map` (sorting happens canonically on encode, and here as well).
    #[must_use]
    pub fn into_value(self) -> CborValue {
        CborValue::Map(
            self.entries
                .into_iter()
                .map(|(k, v)| (CborValue::uint(k), v))
                .collect(),
        )
    }

    /// Encode this integer-keyed map directly to deterministic CBOR bytes.
    pub fn encode(self) -> Result<Vec<u8>, CborError> {
        self.into_value().encode()
    }
}

/// Strict parser view over an integer-keyed CBOR map rejecting unknown keys.
pub struct IntMapReader<'a> {
    entries: &'a [(CborValue, CborValue)],
    consumed: BTreeSet<u64>,
}

impl<'a> IntMapReader<'a> {
    /// Wrap a `CborValue::Map` ensuring every key is a non-negative `u64` with no duplicates.
    pub fn from_value(val: &'a CborValue) -> Result<Self, &'static str> {
        let CborValue::Map(entries) = val else {
            return Err("expected CBOR map");
        };
        let mut seen = BTreeSet::new();
        for (k, _) in entries {
            let key = k.as_u64().map_err(|_| "expected unsigned integer map key")?;
            if !seen.insert(key) {
                return Err("duplicate integer map key");
            }
        }
        Ok(Self {
            entries,
            consumed: BTreeSet::new(),
        })
    }

    /// Look up an optional key and mark it consumed.
    pub fn take_opt(&mut self, key: u64) -> Option<&'a CborValue> {
        self.consumed.insert(key);
        self.entries.iter().find_map(|(k, v)| {
            if k.as_u64().ok() == Some(key) {
                Some(v)
            } else {
                None
            }
        })
    }

    /// Look up a required key and mark it consumed.
    pub fn take_req(&mut self, key: u64) -> Result<&'a CborValue, String> {
        self.take_opt(key)
            .ok_or_else(|| format!("missing required CBOR map key {key}"))
    }

    /// Ensure no unexpected keys remain in the map.
    pub fn finish(self) -> Result<(), String> {
        for (k, _) in self.entries {
            let key = k.as_u64().map_err(|_| "non-integer key".to_owned())?;
            if !self.consumed.contains(&key) {
                return Err(format!("unexpected CBOR map key {key}"));
            }
        }
        Ok(())
    }
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }

    fn read_u8(&mut self) -> Result<u8, CborError> {
        let b = *self.input.get(self.pos).ok_or(CborError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CborError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CborError::UnexpectedEof)?;
        if end > self.input.len() {
            return Err(CborError::UnexpectedEof);
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, CborError> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => {
                let v = u64::from(self.read_u8()?);
                if v < 24 {
                    return Err(CborError::NonShortestInteger { ai, value: v });
                }
                Ok(v)
            }
            25 => {
                let bytes: [u8; 2] = self.read_exact(2)?.try_into().expect("2 bytes");
                let v = u64::from(u16::from_be_bytes(bytes));
                if v <= u64::from(u8::MAX) {
                    return Err(CborError::NonShortestInteger { ai, value: v });
                }
                Ok(v)
            }
            26 => {
                let bytes: [u8; 4] = self.read_exact(4)?.try_into().expect("4 bytes");
                let v = u64::from(u32::from_be_bytes(bytes));
                if v <= u64::from(u16::MAX) {
                    return Err(CborError::NonShortestInteger { ai, value: v });
                }
                Ok(v)
            }
            27 => {
                let bytes: [u8; 8] = self.read_exact(8)?.try_into().expect("8 bytes");
                let v = u64::from_be_bytes(bytes);
                if v <= u64::from(u32::MAX) {
                    return Err(CborError::NonShortestInteger { ai, value: v });
                }
                Ok(v)
            }
            28..=30 => Err(CborError::InvalidAdditionalInfo(ai)),
            31 => Err(CborError::IndefiniteLength),
            _ => unreachable!(),
        }
    }

    fn decode_value(&mut self, depth: usize) -> Result<CborValue, CborError> {
        if depth >= MAX_CBOR_DEPTH {
            return Err(CborError::DepthExceeded);
        }
        let ib = self.read_u8()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;

        match major {
            0 => {
                let v = self.read_arg(ai)?;
                Ok(CborValue::Int(CborInt::from(v)))
            }
            1 => {
                let n = self.read_arg(ai)?;
                let v = -1_i128 - i128::from(n);
                Ok(CborValue::Int(CborInt::from_i128(v)?))
            }
            2 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| CborError::UnexpectedEof)?;
                if len > self.remaining() {
                    return Err(CborError::UnexpectedEof);
                }
                let bytes = self.read_exact(len)?.to_vec();
                Ok(CborValue::Bytes(bytes))
            }
            3 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| CborError::UnexpectedEof)?;
                if len > self.remaining() {
                    return Err(CborError::UnexpectedEof);
                }
                let raw = self.read_exact(len)?;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| CborError::InvalidUtf8)?
                    .to_owned();
                Ok(CborValue::Text(text))
            }
            4 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| CborError::UnexpectedEof)?;
                if len > self.remaining() {
                    return Err(CborError::UnexpectedEof);
                }
                let mut items = Vec::with_capacity(len.min(MAX_RESERVED_ITEMS));
                for _ in 0..len {
                    items.push(self.decode_value(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| CborError::UnexpectedEof)?;
                if len.saturating_mul(2) > self.remaining() {
                    return Err(CborError::UnexpectedEof);
                }
                let mut entries = Vec::with_capacity(len.min(MAX_RESERVED_ITEMS));
                let mut prev_key_bytes: Option<&'a [u8]> = None;
                for _ in 0..len {
                    let key_start = self.pos;
                    let key = self.decode_value(depth + 1)?;
                    let key_end = self.pos;
                    let key_bytes = &self.input[key_start..key_end];
                    if let Some(prev) = prev_key_bytes {
                        match prev.cmp(key_bytes) {
                            std::cmp::Ordering::Equal => return Err(CborError::DuplicateMapKey),
                            std::cmp::Ordering::Greater => return Err(CborError::UnsortedMapKeys),
                            std::cmp::Ordering::Less => {}
                        }
                    }
                    prev_key_bytes = Some(key_bytes);
                    let val = self.decode_value(depth + 1)?;
                    entries.push((key, val));
                }
                Ok(CborValue::Map(entries))
            }
            6 => Err(CborError::UnsupportedTag),
            7 => match ai {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Err(CborError::NullNotAllowed),
                25..=27 => Err(CborError::FloatsNotAllowed),
                31 => Err(CborError::IndefiniteLength),
                other => Err(CborError::UnsupportedSimple(other)),
            },
            _ => unreachable!(),
        }
    }
}

/// Compute the §19.1 genesis ref-log SHA-256 hash:
/// `sha256("wot-ref-genesis-v1" || repo_id || ref_name)`.
#[must_use]
pub fn ref_genesis_sha256(repo_id: &str, ref_name: &str) -> Sha256Id {
    let mut hasher = Sha256::new();
    hasher.update(REF_GENESIS_DOMAIN);
    hasher.update(repo_id.as_bytes());
    hasher.update(ref_name.as_bytes());
    Sha256Id::from_bytes(hasher.finalize().into())
}

/// Compute a §19.1 ref-log entry SHA-256 hash:
/// `sha256("wot-ref-log-v1" || deterministic_cbor({0: seq, 1: prev_sha256, 2: who, 3: when_ns, 4: reason, 5: old_rev, 6: new_rev}))`.
pub fn ref_log_entry_sha256(
    seq: u64,
    prev_sha256: &Sha256Id,
    who: &str,
    when_ns: i64,
    reason: &str,
    old_rev: &[u8; 32],
    new_rev: &[u8; 32],
) -> Result<Sha256Id, CborError> {
    let mut map = IntKeyMap::new();
    map.insert(0, CborValue::uint(seq));
    map.insert(1, CborValue::bytes(prev_sha256.as_bytes().as_slice()));
    map.insert(2, CborValue::text(who));
    map.insert(3, CborValue::sint(when_ns));
    map.insert(4, CborValue::text(reason));
    map.insert(5, CborValue::bytes(old_rev.as_slice()));
    map.insert(6, CborValue::bytes(new_rev.as_slice()));
    let encoded = map.encode()?;

    let mut hasher = Sha256::new();
    hasher.update(REF_LOG_DOMAIN);
    hasher.update(&encoded);
    Ok(Sha256Id::from_bytes(hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8949_core_deterministic_rules_enforced() {
        // Non-shortest integer (0x18 0x05 instead of 0x05)
        assert_eq!(
            CborValue::decode(&[0x18, 0x05]),
            Err(CborError::NonShortestInteger { ai: 24, value: 5 })
        );
        // Non-shortest 2-byte integer (0x19 0x00 0x20 instead of 0x18 0x20)
        assert_eq!(
            CborValue::decode(&[0x19, 0x00, 0x20]),
            Err(CborError::NonShortestInteger { ai: 25, value: 32 })
        );
        // Indefinite array (0x9f ... 0xff)
        assert_eq!(
            CborValue::decode(&[0x9f, 0x01, 0xff]),
            Err(CborError::IndefiniteLength)
        );
        // Float (0xfb ...)
        assert_eq!(
            CborValue::decode(&[0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Err(CborError::FloatsNotAllowed)
        );
        // Null (0xf6)
        assert_eq!(CborValue::decode(&[0xf6]), Err(CborError::NullNotAllowed));
        // CBOR Tag (0xc0 ...)
        assert_eq!(
            CborValue::decode(&[0xc0, 0x60]),
            Err(CborError::UnsupportedTag)
        );
        // Unsorted map keys: {2: 1, 1: 2}
        assert_eq!(
            CborValue::decode(&[0xa2, 0x02, 0x01, 0x01, 0x02]),
            Err(CborError::UnsortedMapKeys)
        );
        // Duplicate map keys: {1: 1, 1: 2}
        assert_eq!(
            CborValue::decode(&[0xa2, 0x01, 0x01, 0x01, 0x02]),
            Err(CborError::DuplicateMapKey)
        );
        // Trailing bytes
        assert_eq!(
            CborValue::decode(&[0x01, 0x02]),
            Err(CborError::TrailingBytes)
        );

        // RFC 8949 §4.2.1 bytewise lexicographical ordering:
        // 24 -> [0x18, 0x18] sorts BEFORE -1 -> [0x20] because 0x18 < 0x20
        let map = CborValue::Map(vec![
            (CborValue::sint(-1), CborValue::text("neg")),
            (CborValue::uint(24), CborValue::text("pos24")),
            (CborValue::uint(10), CborValue::text("pos10")),
        ]);
        let enc = map.encode().unwrap();
        // Order must be: 10 (0x0a), 24 (0x18 0x18), -1 (0x20)
        assert_eq!(enc[0], 0xa3);
        assert_eq!(enc[1], 0x0a);
        let dec = CborValue::decode(&enc).unwrap();
        assert_eq!(
            dec,
            CborValue::Map(vec![
                (CborValue::uint(10), CborValue::text("pos10")),
                (CborValue::uint(24), CborValue::text("pos24")),
                (CborValue::sint(-1), CborValue::text("neg")),
            ])
        );
    }

    #[test]
    fn matches_ciborium_on_canonical_maps_and_arrays() {
        let mut map = IntKeyMap::new();
        map.insert(0, CborValue::uint(42));
        map.insert(1, CborValue::bytes([0xde, 0xad, 0xbe, 0xef]));
        map.insert(2, CborValue::text("hello"));
        map.insert(3, CborValue::sint(-123456));
        map.insert(24, CborValue::Bool(true));
        let val = map.into_value();
        let our_bytes = val.encode().unwrap();

        let cib_val = ciborium::Value::Map(vec![
            (0.into(), 42.into()),
            (1.into(), ciborium::Value::Bytes(vec![0xde, 0xad, 0xbe, 0xef])),
            (2.into(), "hello".into()),
            (3.into(), (-123456i64).into()),
            (24.into(), true.into()),
        ]);
        let mut cib_bytes = Vec::new();
        ciborium::ser::into_writer(&cib_val, &mut cib_bytes).unwrap();
        assert_eq!(our_bytes, cib_bytes);
    }

    #[test]
    fn ref_genesis_and_log_hashes_are_deterministic() {
        let g1 = ref_genesis_sha256("wot", "main");
        let g2 = ref_genesis_sha256("wot", "main");
        let g3 = ref_genesis_sha256("wot", "change/1");
        assert_eq!(g1, g2);
        assert_ne!(g1, g3);

        let e1 = ref_log_entry_sha256(
            1,
            &g1,
            "user:alice",
            1_700_000_000_000_000_000,
            "land",
            &[0u8; 32],
            &[1u8; 32],
        )
        .unwrap();
        let e2 = ref_log_entry_sha256(
            1,
            &g1,
            "user:alice",
            1_700_000_000_000_000_000,
            "land",
            &[0u8; 32],
            &[1u8; 32],
        )
        .unwrap();
        assert_eq!(e1, e2);
        assert_ne!(e1, g1);
    }
}
