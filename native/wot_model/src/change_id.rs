//! Random-first `k..z` change IDs backed by 128-bit UUIDv7 (§4.1, §19.1, §22.2 item 4).
//!
//! Bit permutation from UUIDv7 `[ts_48 | ver_4 | rand_a_12 | var_2 | rand_b_62]`
//! into the 128-bit display stream `[rand_b(62b) || rand_a(12b) || ver_var(6b) || reversed_ts(48b)]`.
//! Each 4-bit nibble maps to `['k','l','m','n','o','p','q','r','s','t','u','v','w','x','y','z']`.
//!
//! NOTE on `uuid 1.29.3`: `Uuid::now_v7()` uses `ContextV7` which seeds a 42-bit counter once per
//! millisecond with MSB=0 and increments within the same ms, which clusters same-millisecond prefixes.
//! `ChangeId::new_v7()` therefore constructs UUIDv7 with `uuid::NoContext` (pure random `rand_a` + `rand_b`)
//! so same-millisecond IDs remain uniformly spread across all 16 `k..z` symbols.

use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;
use uuid::{NoContext, Timestamp, Uuid};

/// Alphabet of 16 lowercase letters `k..z` representing nibbles `0..=15`.
pub const K_TO_Z_ALPHABET: [u8; 16] = *b"klmnopqrstuvwxyz";

/// Minimum displayed prefix length for `k..z` change IDs (§4.1, §19.1).
pub const MIN_DISPLAY_PREFIX_LEN: usize = 4;

/// Total length of a full `k..z` change ID.
pub const FULL_K_TO_Z_LEN: usize = 32;

/// Errors returned when parsing or resolving `ChangeId`s.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChangeIdError {
    /// Expected a 32-character `k..z` string.
    #[error("invalid k..z change ID length {0}, expected {FULL_K_TO_Z_LEN}")]
    InvalidLength(usize),

    /// Expected 16 raw UUID bytes.
    #[error("invalid ChangeId byte length {0}, expected 16")]
    InvalidByteLength(usize),

    /// Character outside `'k'..='z'`.
    #[error("invalid character `{0}` in k..z change ID")]
    InvalidChar(char),

    /// Invalid UUID format.
    #[error("invalid UUID: {0}")]
    InvalidUuid(String),
}

/// Prefix resolution failure (§22.2 item 4).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrefixResolveError {
    /// No change matched the prefix.
    #[error("no change matched prefix `{prefix}`")]
    NotFound { prefix: String },

    /// Prefix was malformed (empty, > 32 chars, or non `k..z`).
    #[error("invalid k..z prefix `{prefix}`")]
    InvalidPrefix { prefix: String },

    /// Multiple changes matched the prefix.
    #[error("ambiguous k..z prefix `{prefix}` matched {} changes", candidates.len())]
    Ambiguous {
        prefix: String,
        candidates: Vec<ChangeId>,
    },
}

/// A 128-bit UUIDv7 change identifier with random-first `k..z` display encoding.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChangeId(Uuid);

impl ChangeId {
    /// Generate a fresh UUIDv7 `ChangeId` with full random `rand_a` (12b) and `rand_b` (62b).
    #[must_use]
    pub fn new_v7() -> Self {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self::new_v7_at(dur.as_secs(), dur.subsec_nanos())
    }

    /// Generate a UUIDv7 `ChangeId` at a specific Unix `(seconds, subsec_nanos)` timestamp
    /// using pure CSPRNG random `rand_a` and `rand_b` (`NoContext`).
    #[must_use]
    pub fn new_v7_at(seconds: u64, subsec_nanos: u32) -> Self {
        let ts = Timestamp::from_unix(NoContext, seconds, subsec_nanos);
        Self(Uuid::new_v7(ts))
    }

    /// Wrap an existing `Uuid`.
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Wrap raw 16-byte UUID bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// Parse from a 16-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, ChangeIdError> {
        let bytes: [u8; 16] = slice
            .try_into()
            .map_err(|_| ChangeIdError::InvalidByteLength(slice.len()))?;
        Ok(Self::from_bytes(bytes))
    }

    /// Borrow the underlying 16 UUID bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Return the underlying `Uuid`.
    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Permute `[ts_48 | ver_4 | rand_a_12 | var_2 | rand_b_62]` into
    /// `[rand_b(62b) || rand_a(12b) || ver_var(6b) || reversed_ts(48b)]`.
    #[must_use]
    pub const fn display_u128(&self) -> u128 {
        let u = u128::from_be_bytes(*self.0.as_bytes());
        let ts_48 = ((u >> 80) & ((1u128 << 48) - 1)) as u64;
        let ver_4 = (u >> 76) & 0xf;
        let rand_a_12 = (u >> 64) & 0xfff;
        let var_2 = (u >> 62) & 0x3;
        let rand_b_62 = u & ((1u128 << 62) - 1);

        let ver_var_6 = (ver_4 << 2) | var_2;
        let reversed_ts = (ts_48.reverse_bits() >> 16) as u128;

        (rand_b_62 << 66) | (rand_a_12 << 54) | (ver_var_6 << 48) | reversed_ts
    }

    /// Invert `display_u128` back into the original 128-bit `ChangeId`.
    #[must_use]
    pub const fn from_display_u128(d: u128) -> Self {
        let rand_b_62 = d >> 66;
        let rand_a_12 = (d >> 54) & 0xfff;
        let ver_var_6 = (d >> 48) & 0x3f;
        let reversed_ts = (d & ((1u128 << 48) - 1)) as u64;

        let ver_4 = (ver_var_6 >> 2) & 0xf;
        let var_2 = ver_var_6 & 0x3;
        let ts_48 = (reversed_ts.reverse_bits() >> 16) as u128;

        let u = (ts_48 << 80) | (ver_4 << 76) | (rand_a_12 << 64) | (var_2 << 62) | rand_b_62;
        Self(Uuid::from_u128(u))
    }

    /// Return the 16-byte random-first `rand_k_z_bytes` key used in `change_ids` (§20.1).
    #[must_use]
    pub const fn display_bytes(&self) -> [u8; 16] {
        self.display_u128().to_be_bytes()
    }

    /// Reconstruct a `ChangeId` from its 16-byte `display_bytes`.
    #[must_use]
    pub const fn from_display_bytes(bytes: [u8; 16]) -> Self {
        Self::from_display_u128(u128::from_be_bytes(bytes))
    }

    /// Encode into the full 32-character `k..z` display string.
    #[must_use]
    pub fn to_k_to_z(&self) -> String {
        let bytes = self.display_bytes();
        let mut out = String::with_capacity(FULL_K_TO_Z_LEN);
        for b in bytes {
            out.push(K_TO_Z_ALPHABET[(b >> 4) as usize] as char);
            out.push(K_TO_Z_ALPHABET[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Parse a full 32-character `k..z` string back into a `ChangeId`.
    pub fn from_k_to_z(s: &str) -> Result<Self, ChangeIdError> {
        if s.len() != FULL_K_TO_Z_LEN {
            return Err(ChangeIdError::InvalidLength(s.len()));
        }
        let mut raw = [0u8; 16];
        let bytes = s.as_bytes();
        for (i, slot) in raw.iter_mut().enumerate() {
            let hi = decode_k_to_z_nibble(bytes[i * 2])?;
            let lo = decode_k_to_z_nibble(bytes[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self::from_display_bytes(raw))
    }
}

#[inline]
fn decode_k_to_z_nibble(b: u8) -> Result<u8, ChangeIdError> {
    if (b'k'..=b'z').contains(&b) {
        Ok(b - b'k')
    } else {
        Err(ChangeIdError::InvalidChar(b as char))
    }
}

/// Validate a `k..z` prefix string (`1..=32` chars in `'k'..='z'`).
#[must_use]
pub fn is_valid_k_to_z_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= FULL_K_TO_Z_LEN
        && prefix.bytes().all(|b| (b'k'..=b'z').contains(&b))
}

impl From<Uuid> for ChangeId {
    fn from(uuid: Uuid) -> Self {
        Self(uuid)
    }
}

impl From<ChangeId> for Uuid {
    fn from(id: ChangeId) -> Self {
        id.0
    }
}

impl fmt::Display for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_k_to_z())
    }
}

impl fmt::Debug for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChangeId({} / {})", self.to_k_to_z(), self.0)
    }
}

impl FromStr for ChangeId {
    type Err = ChangeIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() == FULL_K_TO_Z_LEN && s.bytes().all(|b| (b'k'..=b'z').contains(&b)) {
            return Self::from_k_to_z(s);
        }
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| ChangeIdError::InvalidUuid(e.to_string()))
    }
}

impl Serialize for ChangeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_k_to_z())
        } else {
            serializer.serialize_bytes(self.as_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for ChangeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_str(&s).map_err(de::Error::custom)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = ChangeId;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("16-byte UUIDv7 change id")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    ChangeId::from_slice(v).map_err(de::Error::custom)
                }
                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut buf = [0u8; 16];
                    for (i, slot) in buf.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &"16 bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(17, &"16 bytes"));
                    }
                    Ok(ChangeId::from_bytes(buf))
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// Count shared leading nibbles between two 16-byte `display_bytes` arrays (`0..=32`).
#[inline]
#[must_use]
pub fn common_nibble_prefix_len(a: &[u8; 16], b: &[u8; 16]) -> usize {
    for i in 0..16 {
        let diff = a[i] ^ b[i];
        if diff != 0 {
            return i * 2 + if (diff & 0xf0) == 0 { 1 } else { 0 };
        }
    }
    FULL_K_TO_Z_LEN
}

/// Sorted index of open `ChangeId`s supporting O(log N) shortest-unique-prefix computation
/// and prefix resolution (§4.1, §22.2 item 4).
#[derive(Debug, Clone, Default)]
pub struct OpenChangeIndex {
    /// Sorted by `display_bytes` (which matches lexicographical order of `k..z` strings).
    sorted: Vec<([u8; 16], ChangeId)>,
}

impl OpenChangeIndex {
    /// Build a sorted open-change index, deduplicating identical IDs.
    #[must_use]
    pub fn from_ids<I: IntoIterator<Item = ChangeId>>(ids: I) -> Self {
        let mut sorted: Vec<([u8; 16], ChangeId)> =
            ids.into_iter().map(|id| (id.display_bytes(), id)).collect();
        sorted.sort_unstable_by_key(|(bytes, _)| *bytes);
        sorted.dedup_by_key(|(bytes, _)| *bytes);
        Self { sorted }
    }

    /// Number of distinct open changes in the index.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sorted.len()
    }

    /// True if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sorted.is_empty()
    }

    /// Return the shortest unique prefix length (`>= min_len`, default `4`) for `id`
    /// among all entries in this index.
    #[must_use]
    pub fn unique_prefix_len(&self, id: ChangeId, min_len: usize) -> usize {
        let target = id.display_bytes();
        let min_len = min_len.clamp(1, FULL_K_TO_Z_LEN);
        match self.sorted.binary_search_by_key(&target, |(b, _)| *b) {
            Ok(idx) => {
                let mut lcp = 0usize;
                if idx > 0 {
                    lcp = lcp.max(common_nibble_prefix_len(&target, &self.sorted[idx - 1].0));
                }
                if idx + 1 < self.sorted.len() {
                    lcp = lcp.max(common_nibble_prefix_len(&target, &self.sorted[idx + 1].0));
                }
                (lcp + 1).clamp(min_len, FULL_K_TO_Z_LEN)
            }
            Err(ins) => {
                let mut lcp = 0usize;
                if ins > 0 {
                    lcp = lcp.max(common_nibble_prefix_len(&target, &self.sorted[ins - 1].0));
                }
                if ins < self.sorted.len() {
                    lcp = lcp.max(common_nibble_prefix_len(&target, &self.sorted[ins].0));
                }
                (lcp + 1).clamp(min_len, FULL_K_TO_Z_LEN)
            }
        }
    }

    /// Return the shortest unique `k..z` display prefix (`>= 4` chars) for `id`.
    #[must_use]
    pub fn display_prefix(&self, id: ChangeId) -> String {
        let len = self.unique_prefix_len(id, MIN_DISPLAY_PREFIX_LEN);
        let full = id.to_k_to_z();
        full[..len].to_owned()
    }

    /// Compute the shortest unique prefix lengths for every entry in $O(N)$ over the sorted slice.
    #[must_use]
    pub fn all_prefix_lengths(&self, min_len: usize) -> Vec<(ChangeId, usize)> {
        let min_len = min_len.clamp(1, FULL_K_TO_Z_LEN);
        let n = self.sorted.len();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let mut lcp = 0usize;
            if i > 0 {
                lcp = lcp.max(common_nibble_prefix_len(
                    &self.sorted[i].0,
                    &self.sorted[i - 1].0,
                ));
            }
            if i + 1 < n {
                lcp = lcp.max(common_nibble_prefix_len(
                    &self.sorted[i].0,
                    &self.sorted[i + 1].0,
                ));
            }
            out.push((self.sorted[i].1, (lcp + 1).clamp(min_len, FULL_K_TO_Z_LEN)));
        }
        out
    }

    /// Find all `ChangeId`s in this sorted index matching a `k..z` prefix via binary search.
    pub fn matching_prefix(&self, prefix: &str) -> Result<Vec<ChangeId>, PrefixResolveError> {
        if !is_valid_k_to_z_prefix(prefix) {
            return Err(PrefixResolveError::InvalidPrefix {
                prefix: prefix.to_owned(),
            });
        }
        let (low_bytes, high_bytes) = prefix_bounds(prefix);
        let start = self.sorted.partition_point(|(b, _)| *b < low_bytes);
        let mut matches = Vec::new();
        for (b, id) in &self.sorted[start..] {
            if *b > high_bytes {
                break;
            }
            matches.push(*id);
        }
        Ok(matches)
    }
}

/// Resolve a `k..z` prefix against open changes first, falling back to all stored changes (§22.2 item 4).
pub fn resolve_k_to_z_prefix(
    prefix: &str,
    open_index: &OpenChangeIndex,
    all_index: &OpenChangeIndex,
) -> Result<ChangeId, PrefixResolveError> {
    let open_matches = open_index.matching_prefix(prefix)?;
    match open_matches.len() {
        1 => return Ok(open_matches[0]),
        n if n > 1 => {
            return Err(PrefixResolveError::Ambiguous {
                prefix: prefix.to_owned(),
                candidates: open_matches,
            });
        }
        _ => {}
    }

    let all_matches = all_index.matching_prefix(prefix)?;
    match all_matches.len() {
        0 => Err(PrefixResolveError::NotFound {
            prefix: prefix.to_owned(),
        }),
        1 => Ok(all_matches[0]),
        _ => Err(PrefixResolveError::Ambiguous {
            prefix: prefix.to_owned(),
            candidates: all_matches,
        }),
    }
}

fn prefix_bounds(prefix: &str) -> ([u8; 16], [u8; 16]) {
    let mut low = [0x00u8; 16];
    let mut high = [0xffu8; 16];
    for (idx, b) in prefix.bytes().enumerate() {
        let nibble = b - b'k';
        let byte_idx = idx / 2;
        if idx % 2 == 0 {
            low[byte_idx] = nibble << 4;
            high[byte_idx] = (nibble << 4) | 0x0f;
        } else {
            low[byte_idx] = (low[byte_idx] & 0xf0) | nibble;
            high[byte_idx] = (high[byte_idx] & 0xf0) | nibble;
        }
    }
    (low, high)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k_to_z_permutation_is_exact_bijection() {
        for i in 0..512u32 {
            let id = ChangeId::new_v7_at(1_734_000_000 + u64::from(i / 10), (i % 10) * 1_000_000);
            let ktz = id.to_k_to_z();
            assert_eq!(ktz.len(), 32);
            assert!(ktz.bytes().all(|b| (b'k'..=b'z').contains(&b)));
            let parsed = ChangeId::from_k_to_z(&ktz).unwrap();
            assert_eq!(parsed, id);
            assert_eq!(ChangeId::from_str(&ktz).unwrap(), id);
            assert_eq!(ChangeId::from_str(&id.as_uuid().to_string()).unwrap(), id);
            assert_eq!(ChangeId::from_display_bytes(id.display_bytes()), id);
        }
    }

    #[test]
    fn same_millisecond_ids_chi_squared_uniformity() {
        // Generate 16,384 UUIDv7 IDs in the exact same millisecond.
        const N: usize = 16_384;
        let mut counts = [0usize; 16];
        for _ in 0..N {
            let id = ChangeId::new_v7_at(1_734_000_000, 123_000_000);
            let first_nibble = (id.display_bytes()[0] >> 4) as usize;
            counts[first_nibble] += 1;
        }

        // Expected count per bucket = N / 16 = 1024; 15 degrees of freedom.
        // Critical value at p = 0.0001 for df = 15 is ~44.26; chi2 < 45 guarantees strong uniformity.
        let expected = (N as f64) / 16.0;
        let chi2: f64 = counts
            .iter()
            .map(|&obs| {
                let diff = (obs as f64) - expected;
                (diff * diff) / expected
            })
            .sum();
        assert!(
            chi2 < 45.0,
            "same-ms prefix distribution skewed: counts={counts:?}, chi2={chi2:.2}"
        );
    }

    #[test]
    fn scale_1m_stored_with_1000_and_10000_open_changes_zero_ambiguity() {
        use rand::{RngExt as _, SeedableRng as _};
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x574f_545f_4730);

        // Synthesize 1,000,000 stored UUIDv7-shaped ChangeIds deterministically and fast.
        const TOTAL: usize = 1_000_000;
        let mut all_ids = Vec::with_capacity(TOTAL);
        for idx in 0..TOTAL {
            let ts_ms: u64 = 1_700_000_000_000 + (idx as u64 / 100);
            let r_a: u16 = rng.random::<u16>() & 0x0fff;
            let r_b: u64 = rng.random::<u64>() & ((1u64 << 62) - 1);
            let u = (u128::from(ts_ms) << 80)
                | (0x7u128 << 76)
                | (u128::from(r_a) << 64)
                | (0x2u128 << 62)
                | u128::from(r_b);
            all_ids.push(ChangeId::from_uuid(Uuid::from_u128(u)));
        }

        let all_index = OpenChangeIndex::from_ids(all_ids.iter().copied());
        assert_eq!(all_index.len(), TOTAL);

        for open_count in [1_000usize, 10_000usize] {
            let open_slice = &all_ids[TOTAL - open_count..];
            let open_index = OpenChangeIndex::from_ids(open_slice.iter().copied());
            let mut lengths: Vec<usize> = open_index
                .all_prefix_lengths(MIN_DISPLAY_PREFIX_LEN)
                .into_iter()
                .map(|(_, len)| len)
                .collect();

            // Verify 0 ambiguous resolutions for every open change's displayed prefix.
            for &cid in open_slice {
                let prefix = open_index.display_prefix(cid);
                assert!(prefix.len() >= MIN_DISPLAY_PREFIX_LEN);
                let resolved = resolve_k_to_z_prefix(&prefix, &open_index, &all_index).unwrap();
                assert_eq!(resolved, cid);
            }

            lengths.sort_unstable();
            let median = lengths[lengths.len() / 2];
            let max_len = *lengths.last().unwrap();
            eprintln!(
                "k..z scale test (stored={TOTAL}, open={open_count}): median_len={median}, max_len={max_len}"
            );
            assert!(
                median <= 5,
                "expected median prefix length <= 5 for open={open_count}, got {median}"
            );
        }

        // Also check fallback resolution of a historical (non-open) change via full ID / unique prefix
        let open_index = OpenChangeIndex::from_ids(all_ids[TOTAL - 1_000..].iter().copied());
        let old_id = all_ids[0];
        let full = old_id.to_k_to_z();
        assert_eq!(
            resolve_k_to_z_prefix(&full, &open_index, &all_index).unwrap(),
            old_id
        );
    }
}
