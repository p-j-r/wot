//! Content-addressed cryptographic digests (`blake3:` and `sha256:`).

use std::fmt;
use std::io::{self, Read};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

/// Prefix for canonical Wot BLAKE3 object identifiers.
pub const OBJECT_ID_PREFIX: &str = "blake3:";

/// Prefix for canonical Wot SHA-256 ref-log and SPKI identifiers.
pub const SHA256_ID_PREFIX: &str = "sha256:";

/// Errors returned when parsing or constructing a digest identifier.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DigestError {
    /// Input string lacked the expected prefix (`blake3:` or `sha256:`).
    #[error("missing expected digest prefix `{expected}`")]
    MissingPrefix { expected: &'static str },

    /// Hex portion had the wrong length or non-lowercase-hex characters.
    #[error("invalid 32-byte lowercase hex digest")]
    InvalidHex,

    /// Raw byte slice was not 32 bytes.
    #[error("expected 32 digest bytes, got {0}")]
    InvalidLength(usize),
}

/// A 32-byte BLAKE3 object identifier (`blake3:<64-lowercase-hex>`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ObjectId(pub [u8; 32]);

impl ObjectId {
    /// All-zero 32-byte object identifier (used as genesis ref head).
    pub const ZERO: Self = Self([0u8; 32]);

    /// Construct an `ObjectId` from raw 32-byte BLAKE3 digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Construct an `ObjectId` from a byte slice, checking length == 32.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DigestError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| DigestError::InvalidLength(bytes.len()))?;
        Ok(Self(arr))
    }

    /// Borrow the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the raw 32-byte digest by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Compute the BLAKE3 `ObjectId` of an in-memory byte slice.
    #[must_use]
    pub fn hash_bytes(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    /// Compute the BLAKE3 `ObjectId` over multiple ordered byte slices.
    #[must_use]
    pub fn hash_slices(parts: &[&[u8]]) -> Self {
        let mut hasher = blake3::Hasher::new();
        for part in parts {
            hasher.update(part);
        }
        Self(*hasher.finalize().as_bytes())
    }

    /// Compute the BLAKE3 `ObjectId` by streaming from a reader.
    pub fn hash_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(reader)?;
        Ok(Self(*hasher.finalize().as_bytes()))
    }

    /// Encode only the 64 lowercase hex characters (without `blake3:`).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Encode as `blake3:<64-lowercase-hex>`.
    #[must_use]
    pub fn to_prefixed_string(&self) -> String {
        format!("{OBJECT_ID_PREFIX}{}", self.to_hex())
    }

    /// Parse a bare 64-character lowercase hex string into an `ObjectId`.
    pub fn from_hex(s: &str) -> Result<Self, DigestError> {
        parse_lowercase_hex_32(s).map(Self)
    }
}

impl From<[u8; 32]> for ObjectId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<ObjectId> for [u8; 32] {
    fn from(id: ObjectId) -> Self {
        id.0
    }
}

impl From<blake3::Hash> for ObjectId {
    fn from(hash: blake3::Hash) -> Self {
        Self(*hash.as_bytes())
    }
}

impl From<ObjectId> for blake3::Hash {
    fn from(id: ObjectId) -> Self {
        blake3::Hash::from(id.0)
    }
}

impl AsRef<[u8]> for ObjectId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{OBJECT_ID_PREFIX}{}", hex::encode(self.0))
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({OBJECT_ID_PREFIX}{})", hex::encode(self.0))
    }
}

impl FromStr for ObjectId {
    type Err = DigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s
            .strip_prefix(OBJECT_ID_PREFIX)
            .ok_or(DigestError::MissingPrefix {
                expected: OBJECT_ID_PREFIX,
            })?;
        Self::from_hex(hex_part)
    }
}

impl Serialize for ObjectId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_prefixed_string())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for ObjectId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_str(&s).map_err(de::Error::custom)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = ObjectId;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("32-byte BLAKE3 object id")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    ObjectId::from_slice(v).map_err(de::Error::custom)
                }
                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut buf = [0u8; 32];
                    for (i, slot) in buf.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &"32 bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(33, &"32 bytes"));
                    }
                    Ok(ObjectId(buf))
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// A 32-byte SHA-256 digest identifier (`sha256:<64-lowercase-hex>`),
/// used for ref-log hash chains and SPKI fingerprints.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Sha256Id(pub [u8; 32]);

impl Sha256Id {
    /// All-zero 32-byte SHA-256 digest (used as genesis `prev_sha256`).
    pub const ZERO: Self = Self([0u8; 32]);

    /// Construct from raw 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Construct from a slice, checking length == 32.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DigestError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| DigestError::InvalidLength(bytes.len()))?;
        Ok(Self(arr))
    }

    /// Borrow the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the raw 32-byte digest by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Encode only the 64 lowercase hex characters (without `sha256:`).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse a bare 64-character lowercase hex string.
    pub fn from_hex(s: &str) -> Result<Self, DigestError> {
        parse_lowercase_hex_32(s).map(Self)
    }
}

impl From<[u8; 32]> for Sha256Id {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Sha256Id> for [u8; 32] {
    fn from(id: Sha256Id) -> Self {
        id.0
    }
}

impl fmt::Display for Sha256Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SHA256_ID_PREFIX}{}", hex::encode(self.0))
    }
}

impl fmt::Debug for Sha256Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Id({SHA256_ID_PREFIX}{})", hex::encode(self.0))
    }
}

impl FromStr for Sha256Id {
    type Err = DigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s
            .strip_prefix(SHA256_ID_PREFIX)
            .ok_or(DigestError::MissingPrefix {
                expected: SHA256_ID_PREFIX,
            })?;
        Self::from_hex(hex_part)
    }
}

impl Serialize for Sha256Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Sha256Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_str(&s).map_err(de::Error::custom)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = Sha256Id;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("32-byte SHA-256 digest")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    Sha256Id::from_slice(v).map_err(de::Error::custom)
                }
                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut buf = [0u8; 32];
                    for (i, slot) in buf.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &"32 bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(33, &"32 bytes"));
                    }
                    Ok(Sha256Id(buf))
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

fn parse_lowercase_hex_32(s: &str) -> Result<[u8; 32], DigestError> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DigestError::InvalidHex);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| DigestError::InvalidHex)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_display_parse_and_serde_roundtrip() {
        let id = ObjectId::hash_bytes(b"hello wot");
        let s = id.to_string();
        assert!(s.starts_with("blake3:"));
        assert_eq!(s.len(), 7 + 64);
        assert_eq!(ObjectId::from_str(&s).unwrap(), id);

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{s}\""));
        let decoded: ObjectId = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, id);
    }

    #[test]
    fn rejects_uppercase_or_bad_prefix() {
        let id = ObjectId::hash_bytes(b"test");
        let upper = format!("blake3:{}", id.to_hex().to_uppercase());
        assert_eq!(ObjectId::from_str(&upper), Err(DigestError::InvalidHex));
        assert!(matches!(
            ObjectId::from_str(&id.to_hex()),
            Err(DigestError::MissingPrefix { .. })
        ));
        assert_eq!(
            ObjectId::from_str("blake3:00"),
            Err(DigestError::InvalidHex)
        );
    }

    #[test]
    fn sha256_id_roundtrip() {
        let id = Sha256Id::from_bytes([0xab; 32]);
        let s = id.to_string();
        assert!(s.starts_with("sha256:"));
        assert_eq!(Sha256Id::from_str(&s).unwrap(), id);
    }
}
