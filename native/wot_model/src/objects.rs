//! Wot §19.1–§19.2 content-addressed objects, enum discriminants, deterministic CBOR codecs,
//! `canonical_git_extra`, and Ed25519 `ActionResult` signing.

use std::cmp::Ordering;

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wot_proto::ObjectId;

use crate::cbor::{CborError, CborValue, IntKeyMap, IntMapReader};
use crate::change_id::ChangeId;
use crate::fastcdc::{CHUNK_MIN_BYTES, FASTCDC_MAX_BYTES, MAX_BLOB_BYTES};
use crate::paths::MAX_TREE_ENTRIES;
use crate::principal::{ByChain, PrincipalError, PrincipalKind, ViaEntry};

/// Domain separation label for Ed25519 `ActionResult` signatures (§4.2, §19.2).
pub const ACTION_RESULT_SIGN_DOMAIN: &[u8] = b"wot-action-result-v1";

// ── Enum types (§19.1) ──────────────────────────────────────────────────────

macro_rules! impl_u8_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $val:expr),+ $(,)?
        }
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        $(#[$meta])*
        #[repr(u8)]
        pub enum $name {
            $($(#[$vmeta])* $variant = $val),+
        }

        impl $name {
            /// Numeric CBOR discriminant.
            #[must_use]
            pub const fn to_u8(self) -> u8 {
                self as u8
            }

            /// Parse from numeric CBOR discriminant.
            pub fn from_u8(v: u8) -> Result<Self, ObjectError> {
                match v {
                    $($val => Ok(Self::$variant),)+
                    other => Err(ObjectError::InvalidEnumValue {
                        enum_name: stringify!($name),
                        value: other,
                    }),
                }
            }
        }
    };
}

impl_u8_enum! {
    /// Tree entry kind (`0..=5`, §19.1).
    pub enum EntryKind {
        File = 0,
        Exec = 1,
        Symlink = 2,
        Tree = 3,
        Gitlink = 4,
        Conflict = 5,
    }
}

impl_u8_enum! {
    /// Revision changed-path operation (`0..=4`, §19.1).
    pub enum ChangedOp {
        Add = 0,
        Mod = 1,
        Del = 2,
        Mode = 3,
        Rename = 4,
    }
}

impl_u8_enum! {
    /// Conflict entry viewpoint-neutral side role (`0..=2`, §19.1).
    pub enum ConflictRole {
        Base = 0,
        RebasedChange = 1,
        OntoTarget = 2,
    }
}

impl_u8_enum! {
    /// Build/check action kind (`0..=3`, §19.1).
    pub enum ActionKind {
        Build = 0,
        Test = 1,
        DepFetch = 2,
        Lint = 3,
    }
}

impl_u8_enum! {
    /// Change lifecycle status (`0..=4`, §19.1).
    pub enum ChangeStatus {
        Open = 0,
        Landing = 1,
        Landed = 2,
        Dropped = 3,
        WaitingOnParent = 4,
    }
}

impl_u8_enum! {
    /// Review verdict (`0..=2`, §19.1).
    ///
    /// Serializes canonically as `snake_case` matching `wot_proto::WireVerdict`, while accepting
    /// legacy `PascalCase` and `"request-changes"` aliases on deserialization.
    #[serde(rename_all = "snake_case")]
    pub enum Verdict {
        #[serde(alias = "Approve")]
        Approve = 0,
        #[serde(alias = "Reject")]
        Reject = 1,
        #[serde(alias = "RequestChanges", alias = "request-changes")]
        RequestChanges = 2,
    }
}

impl_u8_enum! {
    /// Repository push policy (`0..=1`, §19.1).
    pub enum PushPolicy {
        ProtectedMain = 0,
        AllowDirectPush = 1,
    }
}

/// Top-level Wot object CBOR array tag (`0..=6`, §19.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectTag {
    Blob = 0,
    Chunk = 1,
    Tree = 2,
    Revision = 3,
    Conflict = 4,
    Action = 5,
    ActionResult = 6,
}

impl ObjectTag {
    /// Parse from numeric CBOR tag.
    pub fn from_u8(v: u8) -> Result<Self, ObjectError> {
        match v {
            0 => Ok(Self::Blob),
            1 => Ok(Self::Chunk),
            2 => Ok(Self::Tree),
            3 => Ok(Self::Revision),
            4 => Ok(Self::Conflict),
            5 => Ok(Self::Action),
            6 => Ok(Self::ActionResult),
            other => Err(ObjectError::UnknownObjectTag(other)),
        }
    }
}

/// Errors returned while validating, encoding, or decoding §19.2 Wot objects.
#[derive(Debug, Error)]
pub enum ObjectError {
    /// Underlying deterministic CBOR codec failure.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Unknown top-level object tag (`tag > 6`).
    #[error("unknown Wot object tag {0}")]
    UnknownObjectTag(u8),

    /// Unknown enum discriminant.
    #[error("invalid {enum_name} discriminant {value}")]
    InvalidEnumValue {
        enum_name: &'static str,
        value: u8,
    },

    /// Principal error.
    #[error("principal error: {0}")]
    Principal(#[from] PrincipalError),

    /// Structural or schema validation error.
    #[error("object schema error: {0}")]
    Schema(String),

    /// Ed25519 key or signature verification failed on `ActionResult`.
    #[error("ActionResult signature verification failed: {0}")]
    InvalidSignature(String),

    /// Invalid diagnostics JSON payload.
    #[error("invalid ActionResult diagnostics JSON: {0}")]
    InvalidDiagnosticsJson(String),
}

// ── Shared IDs & Helpers ────────────────────────────────────────────────────

/// Tree / Conflict / ChangedEntry target ID: 32-byte Wot `ObjectId` or 20/32-byte Git OID (for `Gitlink`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EntryId {
    Wot(ObjectId),
    GitOid([u8; 20]),
    GitSha256([u8; 32]),
}

impl EntryId {
    /// Return raw bytes (`32` for Wot objects or SHA-256 Gitlinks, `20` for SHA-1 Gitlinks).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Wot(id) => id.as_bytes(),
            Self::GitOid(oid) => oid,
            Self::GitSha256(oid) => oid,
        }
    }

    fn from_kind_bytes(kind: EntryKind, bytes: &[u8]) -> Result<Self, ObjectError> {
        match kind {
            EntryKind::Gitlink => match bytes.len() {
                20 => {
                    let mut arr = [0u8; 20];
                    arr.copy_from_slice(bytes);
                    Ok(Self::GitOid(arr))
                }
                32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(bytes);
                    Ok(Self::GitSha256(arr))
                }
                other => Err(ObjectError::Schema(format!(
                    "gitlink entry id must be 20 or 32 bytes, got {other}"
                ))),
            },
            _ => Ok(Self::Wot(ObjectId::from_slice(bytes).map_err(|e| {
                ObjectError::Schema(format!("entry id: {e}"))
            })?)),
        }
    }
}

fn as_bytes(val: &CborValue) -> Result<&[u8], ObjectError> {
    match val {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(ObjectError::Schema("expected CBOR bytes".to_owned())),
    }
}

fn as_text(val: &CborValue) -> Result<&str, ObjectError> {
    match val {
        CborValue::Text(s) => Ok(s),
        _ => Err(ObjectError::Schema("expected CBOR text".to_owned())),
    }
}

fn as_array(val: &CborValue) -> Result<&[CborValue], ObjectError> {
    match val {
        CborValue::Array(a) => Ok(a),
        _ => Err(ObjectError::Schema("expected CBOR array".to_owned())),
    }
}

fn as_object_id(val: &CborValue) -> Result<ObjectId, ObjectError> {
    ObjectId::from_slice(as_bytes(val)?).map_err(|e| ObjectError::Schema(e.to_string()))
}

fn as_change_id(val: &CborValue) -> Result<ChangeId, ObjectError> {
    ChangeId::from_slice(as_bytes(val)?).map_err(|e| ObjectError::Schema(e.to_string()))
}

fn as_nonempty_text(val: &CborValue, field: &str) -> Result<String, ObjectError> {
    let s = as_text(val)?;
    if s.is_empty() {
        return Err(ObjectError::Schema(format!(
            "optional text field `{field}` must be omitted when empty"
        )));
    }
    Ok(s.to_owned())
}

// ── Blob (tag = 0) & Chunk (tag = 1) ────────────────────────────────────────

/// Reference to a FastCDC `Chunk` object inside a chunked `Blob` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobChunkRef {
    pub chunk_id: ObjectId,
    pub chunk_len: u64,
}

/// `Blob` (`tag = 0`): `[0, { 0: mode_u8, 1: total_size_u64, 2: data_bstr | chunks }]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobObject {
    Inline(Vec<u8>),
    Chunked {
        total_size: u64,
        chunks: Vec<BlobChunkRef>,
    },
}

impl BlobObject {
    /// Total uncompressed payload length in bytes.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        match self {
            Self::Inline(data) => data.len() as u64,
            Self::Chunked { total_size, .. } => *total_size,
        }
    }

    /// Validate schema limits (`<= 4 MiB` inline, `<= 256 MiB` total, matching sums).
    pub fn validate(&self) -> Result<(), ObjectError> {
        match self {
            Self::Inline(data) => {
                if data.len() > CHUNK_MIN_BYTES {
                    return Err(ObjectError::Schema(format!(
                        "inline blob length {} exceeds CHUNK_MIN_BYTES ({CHUNK_MIN_BYTES})",
                        data.len()
                    )));
                }
            }
            Self::Chunked { total_size, chunks } => {
                if *total_size > MAX_BLOB_BYTES as u64 {
                    return Err(ObjectError::Schema(format!(
                        "chunked blob size {total_size} exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})"
                    )));
                }
                if chunks.is_empty() {
                    return Err(ObjectError::Schema(
                        "chunked blob must have at least one chunk".to_owned(),
                    ));
                }
                let mut sum = 0u64;
                for c in chunks {
                    if c.chunk_len == 0 || c.chunk_len > FASTCDC_MAX_BYTES as u64 {
                        return Err(ObjectError::Schema(format!(
                            "chunk length {} out of bounds (1..={FASTCDC_MAX_BYTES})",
                            c.chunk_len
                        )));
                    }
                    sum = sum
                        .checked_add(c.chunk_len)
                        .ok_or_else(|| ObjectError::Schema("chunk length sum overflow".to_owned()))?;
                }
                if sum != *total_size {
                    return Err(ObjectError::Schema(format!(
                        "chunked blob sum {sum} != total_size {total_size}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        self.validate()?;
        let mut map = IntKeyMap::new();
        match self {
            Self::Inline(data) => {
                map.insert(0, CborValue::uint(0));
                map.insert(1, CborValue::uint(data.len() as u64));
                map.insert(2, CborValue::bytes(data.as_slice()));
            }
            Self::Chunked { total_size, chunks } => {
                map.insert(0, CborValue::uint(1));
                map.insert(1, CborValue::uint(*total_size));
                let arr = chunks
                    .iter()
                    .map(|c| {
                        let mut cm = IntKeyMap::new();
                        cm.insert(0, CborValue::bytes(c.chunk_id.as_bytes().as_slice()));
                        cm.insert(1, CborValue::uint(c.chunk_len));
                        cm.into_value()
                    })
                    .collect();
                map.insert(2, CborValue::Array(arr));
            }
        }
        Ok(CborValue::Array(vec![CborValue::uint(0), map.into_value()]))
    }

    pub fn from_cbor_body(body: &CborValue) -> Result<Self, ObjectError> {
        let mut r = IntMapReader::from_value(body).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let mode = r
            .take_req(0)
            .map_err(ObjectError::Schema)?
            .as_u8()?;
        let total_size = r
            .take_req(1)
            .map_err(ObjectError::Schema)?
            .as_u64()?;
        let payload = r.take_req(2).map_err(ObjectError::Schema)?;
        r.finish().map_err(ObjectError::Schema)?;

        let blob = match mode {
            0 => {
                let data = as_bytes(payload)?.to_vec();
                if data.len() as u64 != total_size {
                    return Err(ObjectError::Schema(format!(
                        "inline blob total_size {total_size} != data.len() {}",
                        data.len()
                    )));
                }
                Self::Inline(data)
            }
            1 => {
                let items = as_array(payload)?;
                let mut chunks = Vec::with_capacity(items.len());
                for item in items {
                    let mut cr = IntMapReader::from_value(item)
                        .map_err(|e| ObjectError::Schema(e.to_owned()))?;
                    let chunk_id = as_object_id(cr.take_req(0).map_err(ObjectError::Schema)?)?;
                    let chunk_len = cr.take_req(1).map_err(ObjectError::Schema)?.as_u64()?;
                    cr.finish().map_err(ObjectError::Schema)?;
                    chunks.push(BlobChunkRef {
                        chunk_id,
                        chunk_len,
                    });
                }
                Self::Chunked { total_size, chunks }
            }
            other => {
                return Err(ObjectError::Schema(format!(
                    "invalid Blob mode {other}, expected 0 or 1"
                )));
            }
        };
        blob.validate()?;
        Ok(blob)
    }

    /// Encode to deterministic CBOR bytes and compute BLAKE3 `ObjectId`.
    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_value()?.encode()?))
    }
}

/// `Chunk` (`tag = 1`): `[1, raw_chunk_bstr]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkObject {
    pub data: Vec<u8>,
}

impl ChunkObject {
    pub fn validate(&self) -> Result<(), ObjectError> {
        if self.data.len() > FASTCDC_MAX_BYTES {
            return Err(ObjectError::Schema(format!(
                "chunk size {} exceeds FASTCDC_MAX_BYTES ({FASTCDC_MAX_BYTES})",
                self.data.len()
            )));
        }
        Ok(())
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        self.validate()?;
        Ok(CborValue::Array(vec![
            CborValue::uint(1),
            CborValue::bytes(self.data.as_slice()),
        ]))
    }

    pub fn from_cbor_body(body: &CborValue) -> Result<Self, ObjectError> {
        let obj = Self {
            data: as_bytes(body)?.to_vec(),
        };
        obj.validate()?;
        Ok(obj)
    }

    /// Encode to deterministic CBOR bytes and compute BLAKE3 `ObjectId`.
    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        let bytes = self.to_cbor_value()?.encode()?;
        Ok(ObjectId::hash_bytes(&bytes))
    }
}

// ── Tree (tag = 2) & canonical_git_extra ────────────────────────────────────

/// Single entry inside a `Tree` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    pub name: Vec<u8>,
    pub kind: EntryKind,
    pub id: EntryId,
    pub size: u64,
}

impl TreeEntry {
    /// Git tree sort key: `name_bytes || (kind == Tree ? "/" : "")` (§4.2, §19.2).
    #[must_use]
    pub fn sort_key(&self) -> Vec<u8> {
        let mut key = Vec::with_capacity(self.name.len() + usize::from(self.kind == EntryKind::Tree));
        key.extend_from_slice(&self.name);
        if self.kind == EntryKind::Tree {
            key.push(b'/');
        }
        key
    }

    /// Compare two `TreeEntry` items by canonical git tree order.
    #[must_use]
    pub fn cmp_git_order(a: &Self, b: &Self) -> Ordering {
        compare_tree_keys(&a.name, a.kind == EntryKind::Tree, &b.name, b.kind == EntryKind::Tree)
    }
}

fn compare_tree_keys(a_name: &[u8], a_is_tree: bool, b_name: &[u8], b_is_tree: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {
            let a_next = if a_name.len() > min_len {
                Some(a_name[min_len])
            } else if a_is_tree {
                Some(b'/')
            } else {
                None
            };
            let b_next = if b_name.len() > min_len {
                Some(b_name[min_len])
            } else if b_is_tree {
                Some(b'/')
            } else {
                None
            };
            match (a_next, b_next) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(x), Some(y)) => match x.cmp(&y) {
                    Ordering::Equal => {
                        // Only possible if one was exact prefix ending at min_len+1 == '/'
                        a_name.len().cmp(&b_name.len())
                    }
                    ord => ord,
                },
            }
        }
        ord => ord,
    }
}

/// `Tree` (`tag = 2`): `[2, { 0: entries [...], 1?: git_meta_hash_bstr(32) }]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeObject {
    pub entries: Vec<TreeEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_meta_hash: Option<ObjectId>,
}

impl TreeObject {
    /// Construct a `TreeObject`, sorting entries by git tree order and validating uniqueness/limits.
    pub fn new(
        mut entries: Vec<TreeEntry>,
        git_meta_hash: Option<ObjectId>,
    ) -> Result<Self, ObjectError> {
        entries.sort_by(TreeEntry::cmp_git_order);
        let tree = Self {
            entries,
            git_meta_hash,
        };
        tree.validate()?;
        Ok(tree)
    }

    pub fn validate(&self) -> Result<(), ObjectError> {
        if self.entries.len() > MAX_TREE_ENTRIES {
            return Err(ObjectError::Schema(format!(
                "tree entry count {} exceeds MAX_TREE_ENTRIES ({MAX_TREE_ENTRIES})",
                self.entries.len()
            )));
        }
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.name.is_empty()
                || entry.name == b"."
                || entry.name == b".."
                || entry.name.contains(&b'/')
                || entry.name.contains(&0)
            {
                return Err(ObjectError::Schema("invalid tree entry name".to_owned()));
            }
            match (entry.kind, &entry.id) {
                (EntryKind::Gitlink, EntryId::GitOid(_)) => {
                    if entry.size != 20 {
                        return Err(ObjectError::Schema(
                            "gitlink entry size must be 20".to_owned(),
                        ));
                    }
                }
                (EntryKind::Gitlink, EntryId::GitSha256(_)) => {
                    if entry.size != 32 {
                        return Err(ObjectError::Schema(
                            "sha256 gitlink entry size must be 32".to_owned(),
                        ));
                    }
                }
                (EntryKind::Gitlink, EntryId::Wot(_)) => {
                    return Err(ObjectError::Schema(
                        "gitlink entry must use 20-byte SHA-1 or 32-byte SHA-256 git OID"
                            .to_owned(),
                    ));
                }
                (_, EntryId::GitOid(_) | EntryId::GitSha256(_)) => {
                    return Err(ObjectError::Schema(
                        "non-gitlink entry must use 32-byte Wot ObjectId".to_owned(),
                    ));
                }
                (EntryKind::Conflict, EntryId::Wot(_)) => {
                    if entry.size != 0 {
                        return Err(ObjectError::Schema(
                            "conflict entry size must be 0".to_owned(),
                        ));
                    }
                }
                (_, EntryId::Wot(_)) => {}
            }
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                if prev.name == entry.name {
                    return Err(ObjectError::Schema("duplicate tree entry name".to_owned()));
                }
                if TreeEntry::cmp_git_order(prev, entry) != Ordering::Less {
                    return Err(ObjectError::Schema(
                        "tree entries are not sorted in canonical git order".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        self.validate()?;
        let mut map = IntKeyMap::new();
        let arr = self
            .entries
            .iter()
            .map(|e| {
                let mut em = IntKeyMap::new();
                em.insert(0, CborValue::bytes(e.name.as_slice()));
                em.insert(1, CborValue::uint(u64::from(e.kind.to_u8())));
                em.insert(2, CborValue::bytes(e.id.as_bytes()));
                em.insert(3, CborValue::uint(e.size));
                em.into_value()
            })
            .collect();
        map.insert(0, CborValue::Array(arr));
        map.insert_opt(1, self.git_meta_hash, |h| {
            CborValue::bytes(h.as_bytes().as_slice())
        });
        Ok(CborValue::Array(vec![CborValue::uint(2), map.into_value()]))
    }

    pub fn from_cbor_body(body: &CborValue) -> Result<Self, ObjectError> {
        let mut r = IntMapReader::from_value(body).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let raw_entries = as_array(r.take_req(0).map_err(ObjectError::Schema)?)?;
        let git_meta_hash = r.take_opt(1).map(as_object_id).transpose()?;
        r.finish().map_err(ObjectError::Schema)?;

        let mut entries = Vec::with_capacity(raw_entries.len());
        for item in raw_entries {
            let mut er =
                IntMapReader::from_value(item).map_err(|e| ObjectError::Schema(e.to_owned()))?;
            let name = as_bytes(er.take_req(0).map_err(ObjectError::Schema)?)?.to_vec();
            let kind = EntryKind::from_u8(er.take_req(1).map_err(ObjectError::Schema)?.as_u8()?)?;
            let id_bytes = as_bytes(er.take_req(2).map_err(ObjectError::Schema)?)?;
            let id = EntryId::from_kind_bytes(kind, id_bytes)?;
            let size = er.take_req(3).map_err(ObjectError::Schema)?.as_u64()?;
            er.finish().map_err(ObjectError::Schema)?;
            entries.push(TreeEntry {
                name,
                kind,
                id,
                size,
            });
        }
        let tree = Self {
            entries,
            git_meta_hash,
        };
        tree.validate()?;
        Ok(tree)
    }

    /// Encode to deterministic CBOR bytes and compute BLAKE3 `ObjectId`.
    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_value()?.encode()?))
    }
}

/// Raw Git header pair `{0: key_bstr, 1: val_bstr}` inside `canonical_git_extra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitExtraHeader {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Unusual Git tree entry mode `{0: path_bstr, 1: mode_u32}` inside `canonical_git_extra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitUnusualMode {
    pub path: Vec<u8>,
    pub mode: u32,
}

/// `canonical_git_extra` (`git_meta_hash` preimage, §22.2 item 9):
/// `{0?: raw_gpg_headers_bstr, 1?: non_utf8_encoding_tstr, 2: extra_headers, 3: unusual_modes, 4: empty_dir_paths}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalGitExtra {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_gpg_headers: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_utf8_encoding: Option<String>,
    pub extra_headers: Vec<GitExtraHeader>,
    pub unusual_modes: Vec<GitUnusualMode>,
    pub empty_dir_paths: Vec<Vec<u8>>,
}

impl CanonicalGitExtra {
    /// True if no extra git metadata is present (when true, `git_meta_hash` is omitted).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw_gpg_headers
            .as_ref()
            .is_none_or(Vec::is_empty)
            && self
                .non_utf8_encoding
                .as_ref()
                .is_none_or(String::is_empty)
            && self.extra_headers.is_empty()
            && self.unusual_modes.is_empty()
            && self.empty_dir_paths.is_empty()
    }

    /// Encode to deterministic CBOR bytes (returns error if empty, since empty metadata must be omitted).
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, ObjectError> {
        if self.is_empty() {
            return Err(ObjectError::Schema(
                "empty canonical_git_extra must be omitted, not serialized".to_owned(),
            ));
        }
        let mut map = IntKeyMap::new();
        map.insert_opt(
            0,
            self.raw_gpg_headers.as_ref().filter(|b| !b.is_empty()),
            |b| CborValue::bytes(b.as_slice()),
        );
        map.insert_opt(
            1,
            self.non_utf8_encoding.as_ref().filter(|s| !s.is_empty()),
            |s| CborValue::text(s.as_str()),
        );
        map.insert(
            2,
            CborValue::Array(
                self.extra_headers
                    .iter()
                    .map(|h| {
                        let mut hm = IntKeyMap::new();
                        hm.insert(0, CborValue::bytes(h.key.as_slice()));
                        hm.insert(1, CborValue::bytes(h.value.as_slice()));
                        hm.into_value()
                    })
                    .collect(),
            ),
        );
        map.insert(
            3,
            CborValue::Array(
                self.unusual_modes
                    .iter()
                    .map(|u| {
                        let mut um = IntKeyMap::new();
                        um.insert(0, CborValue::bytes(u.path.as_slice()));
                        um.insert(1, CborValue::uint(u.mode.into()));
                        um.into_value()
                    })
                    .collect(),
            ),
        );
        map.insert(
            4,
            CborValue::Array(
                self.empty_dir_paths
                    .iter()
                    .map(|p| CborValue::bytes(p.as_slice()))
                    .collect(),
            ),
        );
        Ok(map.encode()?)
    }

    /// Decode from deterministic CBOR bytes.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, ObjectError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let raw_gpg_headers = r
            .take_opt(0)
            .map(|v| {
                let b = as_bytes(v)?;
                if b.is_empty() {
                    return Err(ObjectError::Schema(
                        "optional raw_gpg_headers must be omitted when empty".to_owned(),
                    ));
                }
                Ok(b.to_vec())
            })
            .transpose()?;
        let non_utf8_encoding = r
            .take_opt(1)
            .map(|v| as_nonempty_text(v, "non_utf8_encoding"))
            .transpose()?;
        let extra_headers = as_array(r.take_req(2).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|item| {
                let mut hm = IntMapReader::from_value(item)
                    .map_err(|e| ObjectError::Schema(e.to_owned()))?;
                let key = as_bytes(hm.take_req(0).map_err(ObjectError::Schema)?)?.to_vec();
                let value = as_bytes(hm.take_req(1).map_err(ObjectError::Schema)?)?.to_vec();
                hm.finish().map_err(ObjectError::Schema)?;
                Ok(GitExtraHeader { key, value })
            })
            .collect::<Result<Vec<_>, ObjectError>>()?;
        let unusual_modes = as_array(r.take_req(3).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|item| {
                let mut um = IntMapReader::from_value(item)
                    .map_err(|e| ObjectError::Schema(e.to_owned()))?;
                let path = as_bytes(um.take_req(0).map_err(ObjectError::Schema)?)?.to_vec();
                let mode = um.take_req(1).map_err(ObjectError::Schema)?.as_u32()?;
                um.finish().map_err(ObjectError::Schema)?;
                Ok(GitUnusualMode { path, mode })
            })
            .collect::<Result<Vec<_>, ObjectError>>()?;
        let empty_dir_paths = as_array(r.take_req(4).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|v| Ok(as_bytes(v)?.to_vec()))
            .collect::<Result<Vec<_>, ObjectError>>()?;
        r.finish().map_err(ObjectError::Schema)?;

        let out = Self {
            raw_gpg_headers,
            non_utf8_encoding,
            extra_headers,
            unusual_modes,
            empty_dir_paths,
        };
        if out.is_empty() {
            return Err(ObjectError::Schema(
                "decoded canonical_git_extra is empty".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Compute `git_meta_hash` (`None` when empty, `Some(ObjectId)` when non-empty).
    pub fn git_meta_hash(&self) -> Result<Option<ObjectId>, ObjectError> {
        if self.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ObjectId::hash_bytes(&self.to_cbor_bytes()?)))
        }
    }
}

// ── Revision (tag = 3) ──────────────────────────────────────────────────────

/// Changed path entry inside `Revision` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedEntry {
    pub path: Vec<u8>,
    pub op: ChangedOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_kind: Option<EntryKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_kind: Option<EntryKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<Vec<u8>>,
}

/// Revision provenance metadata (§19.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
}

/// Author & commit timestamps inside `Revision` (§19.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timestamps {
    pub author_ns: i64,
    pub author_tz_min: i32,
    pub commit_ns: i64,
    pub commit_tz_min: i32,
}

/// Co-author credit entry inside `Revision.co_authors` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoAuthor {
    pub kind: PrincipalKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// `Revision` (`tag = 3`, §19.2): keys `0..=9, 11, 12` (key `10` NEVER used).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionObject {
    pub tree: ObjectId,
    pub parents: Vec<ObjectId>,
    pub changed: Vec<ChangedEntry>,
    pub change_id: ChangeId,
    pub description: String,
    pub by: ByChain,
    pub provenance: Provenance,
    pub timestamps: Timestamps,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_meta_hash: Option<ObjectId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub co_authors: Vec<CoAuthor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub predecessors: Vec<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_author: Option<String>,
}

impl RevisionObject {
    pub fn validate(&self) -> Result<(), ObjectError> {
        if self.by.user_id.is_empty() {
            return Err(ObjectError::Schema("Revision `by.user_id` cannot be empty".to_owned()));
        }
        for c in &self.changed {
            if c.path.is_empty() {
                return Err(ObjectError::Schema("changed entry path cannot be empty".to_owned()));
            }
            if let Some(op) = c.old_path.as_ref()
                && op.is_empty()
            {
                return Err(ObjectError::Schema("optional old_path cannot be empty".to_owned()));
            }
            if let (Some(kind), Some(id)) = (c.new_kind, c.new_id) {
                match (kind, id) {
                    (EntryKind::Gitlink, EntryId::Wot(_)) => {
                        return Err(ObjectError::Schema("gitlink changed entry needs 20-byte GitOid or 32-byte GitSha256".to_owned()));
                    }
                    (k, EntryId::GitOid(_) | EntryId::GitSha256(_)) if k != EntryKind::Gitlink => {
                        return Err(ObjectError::Schema("non-gitlink changed entry needs 32-byte ObjectId".to_owned()));
                    }
                    _ => {}
                }
            }
        }
        if self.provenance.goal_id.as_deref() == Some("")
            || self.provenance.session_id.as_deref() == Some("")
        {
            return Err(ObjectError::Schema(
                "optional provenance strings must be None when empty".to_owned(),
            ));
        }
        for ca in &self.co_authors {
            if ca.role.as_deref() == Some("") {
                return Err(ObjectError::Schema(
                    "optional co_author role must be None when empty".to_owned(),
                ));
            }
        }
        if self.git_author.as_deref() == Some("") {
            return Err(ObjectError::Schema(
                "optional git_author must be None when empty".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        self.validate()?;
        let mut map = IntKeyMap::new();
        map.insert(0, CborValue::bytes(self.tree.as_bytes().as_slice()));
        map.insert(
            1,
            CborValue::Array(
                self.parents
                    .iter()
                    .map(|p| CborValue::bytes(p.as_bytes().as_slice()))
                    .collect(),
            ),
        );
        map.insert(
            2,
            CborValue::Array(
                self.changed
                    .iter()
                    .map(|c| {
                        let mut cm = IntKeyMap::new();
                        cm.insert(0, CborValue::bytes(c.path.as_slice()));
                        cm.insert(1, CborValue::uint(u64::from(c.op.to_u8())));
                        cm.insert_opt(2, c.new_kind, |k| CborValue::uint(u64::from(k.to_u8())));
                        cm.insert_opt(3, c.new_id, |id| CborValue::bytes(id.as_bytes()));
                        cm.insert_opt(4, c.old_kind, |k| CborValue::uint(u64::from(k.to_u8())));
                        cm.insert_opt(5, c.old_path.as_ref().filter(|p| !p.is_empty()), |p| {
                            CborValue::bytes(p.as_slice())
                        });
                        cm.into_value()
                    })
                    .collect(),
            ),
        );
        map.insert(3, CborValue::bytes(self.change_id.as_bytes().as_slice()));
        map.insert(4, CborValue::text(self.description.as_str()));

        let mut by_map = IntKeyMap::new();
        by_map.insert(0, CborValue::text(self.by.user_id.as_str()));
        if !self.by.via.is_empty() {
            by_map.insert(
                1,
                CborValue::Array(
                    self.by
                        .via
                        .iter()
                        .map(|v| {
                            let mut vm = IntKeyMap::new();
                            vm.insert(0, CborValue::uint(u64::from(v.kind.to_u8())));
                            vm.insert(1, CborValue::text(v.id.as_str()));
                            vm.into_value()
                        })
                        .collect(),
                ),
            );
        }
        by_map.insert(2, CborValue::text(self.by.name.as_str()));
        by_map.insert(3, CborValue::text(self.by.email.as_str()));
        map.insert(5, by_map.into_value());

        let mut prov_map = IntKeyMap::new();
        prov_map.insert_opt(
            0,
            self.provenance.goal_id.as_ref().filter(|s| !s.is_empty()),
            |s| CborValue::text(s.as_str()),
        );
        prov_map.insert_opt(
            1,
            self.provenance.session_id.as_ref().filter(|s| !s.is_empty()),
            |s| CborValue::text(s.as_str()),
        );
        prov_map.insert_opt(2, self.provenance.turn, CborValue::uint);
        map.insert(6, prov_map.into_value());

        let mut ts_map = IntKeyMap::new();
        ts_map.insert(0, CborValue::sint(self.timestamps.author_ns));
        ts_map.insert(1, CborValue::sint(i64::from(self.timestamps.author_tz_min)));
        ts_map.insert(2, CborValue::sint(self.timestamps.commit_ns));
        ts_map.insert(3, CborValue::sint(i64::from(self.timestamps.commit_tz_min)));
        map.insert(7, ts_map.into_value());

        map.insert_opt(8, self.git_meta_hash, |h| {
            CborValue::bytes(h.as_bytes().as_slice())
        });
        if !self.co_authors.is_empty() {
            map.insert(
                9,
                CborValue::Array(
                    self.co_authors
                        .iter()
                        .map(|ca| {
                            let mut cm = IntKeyMap::new();
                            cm.insert(0, CborValue::uint(u64::from(ca.kind.to_u8())));
                            cm.insert(1, CborValue::text(ca.id.as_str()));
                            cm.insert_opt(
                                2,
                                ca.role.as_ref().filter(|s| !s.is_empty()),
                                |s| CborValue::text(s.as_str()),
                            );
                            cm.into_value()
                        })
                        .collect(),
                ),
            );
        }
        // Key 10 is NEVER used (was `delegated_by` in v4).
        if !self.predecessors.is_empty() {
            map.insert(
                11,
                CborValue::Array(
                    self.predecessors
                        .iter()
                        .map(|p| CborValue::bytes(p.as_bytes().as_slice()))
                        .collect(),
                ),
            );
        }
        map.insert_opt(
            12,
            self.git_author.as_ref().filter(|s| !s.is_empty()),
            |s| CborValue::text(s.as_str()),
        );

        Ok(CborValue::Array(vec![CborValue::uint(3), map.into_value()]))
    }

    pub fn from_cbor_body(body: &CborValue) -> Result<Self, ObjectError> {
        let mut r = IntMapReader::from_value(body).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let tree = as_object_id(r.take_req(0).map_err(ObjectError::Schema)?)?;
        let parents = as_array(r.take_req(1).map_err(ObjectError::Schema)?)?
            .iter()
            .map(as_object_id)
            .collect::<Result<Vec<_>, _>>()?;

        let changed = as_array(r.take_req(2).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|item| {
                let mut cr = IntMapReader::from_value(item)
                    .map_err(|e| ObjectError::Schema(e.to_owned()))?;
                let path = as_bytes(cr.take_req(0).map_err(ObjectError::Schema)?)?.to_vec();
                let op = ChangedOp::from_u8(
                    cr.take_req(1).map_err(ObjectError::Schema)?.as_u8()?,
                )?;
                let new_kind = cr
                    .take_opt(2)
                    .map(|v| EntryKind::from_u8(v.as_u8()?))
                    .transpose()?;
                let new_id = cr
                    .take_opt(3)
                    .map(|v| {
                        let b = as_bytes(v)?;
                        match new_kind {
                            Some(k) => EntryId::from_kind_bytes(k, b),
                            None => match b.len() {
                                20 => EntryId::from_kind_bytes(EntryKind::Gitlink, b),
                                32 => EntryId::from_kind_bytes(EntryKind::File, b),
                                other => Err(ObjectError::Schema(format!(
                                    "changed entry id must be 20 or 32 bytes, got {other}"
                                ))),
                            },
                        }
                    })
                    .transpose()?;
                let old_kind = cr
                    .take_opt(4)
                    .map(|v| EntryKind::from_u8(v.as_u8()?))
                    .transpose()?;
                let old_path = cr
                    .take_opt(5)
                    .map(|v| {
                        let b = as_bytes(v)?;
                        if b.is_empty() {
                            return Err(ObjectError::Schema(
                                "optional old_path must be omitted when empty".to_owned(),
                            ));
                        }
                        Ok(b.to_vec())
                    })
                    .transpose()?;
                cr.finish().map_err(ObjectError::Schema)?;
                Ok(ChangedEntry {
                    path,
                    op,
                    new_kind,
                    new_id,
                    old_kind,
                    old_path,
                })
            })
            .collect::<Result<Vec<_>, ObjectError>>()?;

        let change_id = as_change_id(r.take_req(3).map_err(ObjectError::Schema)?)?;
        let description = as_text(r.take_req(4).map_err(ObjectError::Schema)?)?.to_owned();

        // 5: by
        let by_val = r.take_req(5).map_err(ObjectError::Schema)?;
        let mut by_r =
            IntMapReader::from_value(by_val).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let user_id = as_text(by_r.take_req(0).map_err(ObjectError::Schema)?)?.to_owned();
        let via = if let Some(via_val) = by_r.take_opt(1) {
            let items = as_array(via_val)?;
            if items.is_empty() {
                return Err(ObjectError::Schema(
                    "optional by.via must be omitted when empty".to_owned(),
                ));
            }
            items
                .iter()
                .map(|v| {
                    let mut vr = IntMapReader::from_value(v)
                        .map_err(|e| ObjectError::Schema(e.to_owned()))?;
                    let kind = PrincipalKind::from_u8(
                        vr.take_req(0).map_err(ObjectError::Schema)?.as_u8()?,
                    )?;
                    let id = as_text(vr.take_req(1).map_err(ObjectError::Schema)?)?.to_owned();
                    vr.finish().map_err(ObjectError::Schema)?;
                    Ok(ViaEntry { kind, id })
                })
                .collect::<Result<Vec<_>, ObjectError>>()?
        } else {
            Vec::new()
        };
        let name = as_text(by_r.take_req(2).map_err(ObjectError::Schema)?)?.to_owned();
        let email = as_text(by_r.take_req(3).map_err(ObjectError::Schema)?)?.to_owned();
        by_r.finish().map_err(ObjectError::Schema)?;
        let by = ByChain {
            user_id,
            via,
            name,
            email,
        };

        // 6: provenance
        let prov_val = r.take_req(6).map_err(ObjectError::Schema)?;
        let mut pr =
            IntMapReader::from_value(prov_val).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let goal_id = pr
            .take_opt(0)
            .map(|v| as_nonempty_text(v, "provenance.goal_id"))
            .transpose()?;
        let session_id = pr
            .take_opt(1)
            .map(|v| as_nonempty_text(v, "provenance.session_id"))
            .transpose()?;
        let turn = pr.take_opt(2).map(|v| v.as_u64()).transpose()?;
        pr.finish().map_err(ObjectError::Schema)?;
        let provenance = Provenance {
            goal_id,
            session_id,
            turn,
        };

        // 7: timestamps
        let ts_val = r.take_req(7).map_err(ObjectError::Schema)?;
        let mut tr =
            IntMapReader::from_value(ts_val).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let author_ns = tr.take_req(0).map_err(ObjectError::Schema)?.as_i64()?;
        let author_tz_min = tr.take_req(1).map_err(ObjectError::Schema)?.as_i32()?;
        let commit_ns = tr.take_req(2).map_err(ObjectError::Schema)?.as_i64()?;
        let commit_tz_min = tr.take_req(3).map_err(ObjectError::Schema)?.as_i32()?;
        tr.finish().map_err(ObjectError::Schema)?;
        let timestamps = Timestamps {
            author_ns,
            author_tz_min,
            commit_ns,
            commit_tz_min,
        };

        // 8?: git_meta_hash
        let git_meta_hash = r.take_opt(8).map(as_object_id).transpose()?;

        // 9?: co_authors
        let co_authors = if let Some(ca_val) = r.take_opt(9) {
            let items = as_array(ca_val)?;
            if items.is_empty() {
                return Err(ObjectError::Schema(
                    "optional co_authors must be omitted when empty".to_owned(),
                ));
            }
            items
                .iter()
                .map(|v| {
                    let mut cr = IntMapReader::from_value(v)
                        .map_err(|e| ObjectError::Schema(e.to_owned()))?;
                    let kind = PrincipalKind::from_u8(
                        cr.take_req(0).map_err(ObjectError::Schema)?.as_u8()?,
                    )?;
                    let id = as_text(cr.take_req(1).map_err(ObjectError::Schema)?)?.to_owned();
                    let role = cr
                        .take_opt(2)
                        .map(|rv| as_nonempty_text(rv, "co_author.role"))
                        .transpose()?;
                    cr.finish().map_err(ObjectError::Schema)?;
                    Ok(CoAuthor { kind, id, role })
                })
                .collect::<Result<Vec<_>, ObjectError>>()?
        } else {
            Vec::new()
        };

        // Key 10 MUST NEVER be used.
        if r.take_opt(10).is_some() {
            return Err(ObjectError::Schema(
                "Revision key 10 is forbidden in v7".to_owned(),
            ));
        }

        // 11?: predecessors
        let predecessors = if let Some(pred_val) = r.take_opt(11) {
            let items = as_array(pred_val)?;
            if items.is_empty() {
                return Err(ObjectError::Schema(
                    "optional predecessors must be omitted when empty".to_owned(),
                ));
            }
            items
                .iter()
                .map(as_object_id)
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };

        // 12?: git_author
        let git_author = r
            .take_opt(12)
            .map(|v| as_nonempty_text(v, "git_author"))
            .transpose()?;

        r.finish().map_err(ObjectError::Schema)?;

        let rev = Self {
            tree,
            parents,
            changed,
            change_id,
            description,
            by,
            provenance,
            timestamps,
            git_meta_hash,
            co_authors,
            predecessors,
            git_author,
        };
        rev.validate()?;
        Ok(rev)
    }

    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_value()?.encode()?))
    }
}

// ── Conflict (tag = 4) ──────────────────────────────────────────────────────

/// One side of a `Conflict` (`removes` or `adds`) sorted by `(role_u8, kind_u8, id_bstr)` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictSide {
    pub kind: EntryKind,
    pub id: EntryId,
    pub role: ConflictRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<ChangeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_seq: Option<u64>,
}

impl ConflictSide {
    fn sort_cmp(a: &Self, b: &Self) -> Ordering {
        (
            a.role.to_u8(),
            a.kind.to_u8(),
            a.id.as_bytes(),
            a.change_id.map(|c| *c.as_bytes()),
            a.main_seq,
        )
            .cmp(&(
                b.role.to_u8(),
                b.kind.to_u8(),
                b.id.as_bytes(),
                b.change_id.map(|c| *c.as_bytes()),
                b.main_seq,
            ))
    }
}

/// `Conflict` (`tag = 4`): `[4, { 0: removes [...], 1: adds [...] }]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictObject {
    pub removes: Vec<ConflictSide>,
    pub adds: Vec<ConflictSide>,
}

impl ConflictObject {
    /// Construct a `ConflictObject`, sorting `removes` and `adds` by `(conflict_role_u8, entry_kind_u8, id_bstr)`.
    #[must_use]
    pub fn new(mut removes: Vec<ConflictSide>, mut adds: Vec<ConflictSide>) -> Self {
        removes.sort_by(ConflictSide::sort_cmp);
        adds.sort_by(ConflictSide::sort_cmp);
        Self { removes, adds }
    }

    pub fn validate(&self) -> Result<(), ObjectError> {
        for slice in [&self.removes, &self.adds] {
            for (idx, side) in slice.iter().enumerate() {
                match (side.kind, side.id) {
                    (EntryKind::Gitlink, EntryId::Wot(_)) => {
                        return Err(ObjectError::Schema(
                            "conflict gitlink side must have 20-byte GitOid or 32-byte GitSha256"
                                .to_owned(),
                        ));
                    }
                    (k, EntryId::GitOid(_) | EntryId::GitSha256(_)) if k != EntryKind::Gitlink => {
                        return Err(ObjectError::Schema(
                            "conflict non-gitlink side must have 32-byte ObjectId".to_owned(),
                        ));
                    }
                    _ => {}
                }
                if idx > 0 && ConflictSide::sort_cmp(&slice[idx - 1], side) == Ordering::Greater {
                    return Err(ObjectError::Schema(
                        "conflict sides must be sorted by (conflict_role_u8, entry_kind_u8, id_bstr)"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn encode_side(s: &ConflictSide) -> CborValue {
        let mut sm = IntKeyMap::new();
        sm.insert(0, CborValue::uint(u64::from(s.kind.to_u8())));
        sm.insert(1, CborValue::bytes(s.id.as_bytes()));
        sm.insert(2, CborValue::uint(u64::from(s.role.to_u8())));
        sm.insert_opt(3, s.change_id, |c| {
            CborValue::bytes(c.as_bytes().as_slice())
        });
        sm.insert_opt(4, s.main_seq, CborValue::uint);
        sm.into_value()
    }

    fn decode_side(val: &CborValue) -> Result<ConflictSide, ObjectError> {
        let mut sr =
            IntMapReader::from_value(val).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let kind = EntryKind::from_u8(sr.take_req(0).map_err(ObjectError::Schema)?.as_u8()?)?;
        let id = EntryId::from_kind_bytes(
            kind,
            as_bytes(sr.take_req(1).map_err(ObjectError::Schema)?)?,
        )?;
        let role = ConflictRole::from_u8(sr.take_req(2).map_err(ObjectError::Schema)?.as_u8()?)?;
        let change_id = sr.take_opt(3).map(as_change_id).transpose()?;
        let main_seq = sr.take_opt(4).map(|v| v.as_u64()).transpose()?;
        sr.finish().map_err(ObjectError::Schema)?;
        Ok(ConflictSide {
            kind,
            id,
            role,
            change_id,
            main_seq,
        })
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        self.validate()?;
        let mut map = IntKeyMap::new();
        map.insert(
            0,
            CborValue::Array(self.removes.iter().map(Self::encode_side).collect()),
        );
        map.insert(
            1,
            CborValue::Array(self.adds.iter().map(Self::encode_side).collect()),
        );
        Ok(CborValue::Array(vec![CborValue::uint(4), map.into_value()]))
    }

    pub fn from_cbor_body(body: &CborValue) -> Result<Self, ObjectError> {
        let mut r = IntMapReader::from_value(body).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let removes = as_array(r.take_req(0).map_err(ObjectError::Schema)?)?
            .iter()
            .map(Self::decode_side)
            .collect::<Result<Vec<_>, _>>()?;
        let adds = as_array(r.take_req(1).map_err(ObjectError::Schema)?)?
            .iter()
            .map(Self::decode_side)
            .collect::<Result<Vec<_>, _>>()?;
        r.finish().map_err(ObjectError::Schema)?;
        let conflict = Self { removes, adds };
        conflict.validate()?;
        Ok(conflict)
    }

    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_value()?.encode()?))
    }
}

// ── Action (tag = 5) ────────────────────────────────────────────────────────

/// Allowed execution platforms (§19.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Platform {
    #[serde(rename = "linux-x86_64")]
    LinuxX86_64,
    #[serde(rename = "linux-aarch64")]
    LinuxAarch64,
    #[serde(rename = "macos-aarch64")]
    MacosAarch64,
    #[serde(rename = "windows-x86_64")]
    WindowsX86_64,
    #[serde(rename = "windows-aarch64")]
    WindowsAarch64,
}

impl Platform {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::MacosAarch64 => "macos-aarch64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::WindowsAarch64 => "windows-aarch64",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, ObjectError> {
        match s {
            "linux-x86_64" => Ok(Self::LinuxX86_64),
            "linux-aarch64" => Ok(Self::LinuxAarch64),
            "macos-aarch64" => Ok(Self::MacosAarch64),
            "windows-x86_64" => Ok(Self::WindowsX86_64),
            "windows-aarch64" => Ok(Self::WindowsAarch64),
            other => Err(ObjectError::Schema(format!(
                "unsupported platform `{other}`"
            ))),
        }
    }
}

/// Environment variable `{0: key_tstr, 1: value_tstr}` in `Action.env` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ActionEnvVar {
    pub name: String,
    pub value: String,
}

/// Tool binary entry inside `ToolchainSpec` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ToolchainTool {
    pub tool_name: String,
    pub bin_blake3: ObjectId,
}

/// Toolchain descriptor used to derive `Action.toolchain_id` (§19.2):
/// `blake3` over `{0: platform_tstr, 1: [{0: tool_name_tstr, 1: bin_blake3_bstr(32)}]}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainSpec {
    pub platform: Platform,
    pub tools: Vec<ToolchainTool>,
}

impl ToolchainSpec {
    /// Construct a `ToolchainSpec`, sorting tools deterministically by `(tool_name, bin_blake3)`.
    #[must_use]
    pub fn new(platform: Platform, mut tools: Vec<ToolchainTool>) -> Self {
        tools.sort();
        Self { platform, tools }
    }

    /// Encode to deterministic CBOR and return `toolchain_id` (`ObjectId`).
    pub fn toolchain_id(&self) -> Result<ObjectId, ObjectError> {
        for pair in self.tools.windows(2) {
            if pair[0] > pair[1] {
                return Err(ObjectError::Schema(
                    "toolchain tools must be sorted".to_owned(),
                ));
            }
        }
        let mut map = IntKeyMap::new();
        map.insert(0, CborValue::text(self.platform.as_str()));
        map.insert(
            1,
            CborValue::Array(
                self.tools
                    .iter()
                    .map(|t| {
                        let mut tm = IntKeyMap::new();
                        tm.insert(0, CborValue::text(t.tool_name.as_str()));
                        tm.insert(1, CborValue::bytes(t.bin_blake3.as_bytes().as_slice()));
                        tm.into_value()
                    })
                    .collect(),
            ),
        );
        let bytes = map.encode()?;
        Ok(ObjectId::hash_bytes(&bytes))
    }
}

/// `Action` (`tag = 5`, §19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionObject {
    pub kind: ActionKind,
    pub argv: Vec<String>,
    pub env: Vec<ActionEnvVar>,
    pub relative_cwd: String,
    pub input_root: ObjectId,
    pub toolchain_id: ObjectId,
    pub platform: Platform,
    pub declared_outputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_allowlist: Vec<String>,
}

impl ActionObject {
    pub fn validate(&self) -> Result<(), ObjectError> {
        if self.argv.is_empty() {
            return Err(ObjectError::Schema("Action argv cannot be empty".to_owned()));
        }
        for pair in self.env.windows(2) {
            if pair[0].name >= pair[1].name {
                return Err(ObjectError::Schema(
                    "Action env must be strictly sorted by unique variable name".to_owned(),
                ));
            }
        }
        if !self.relative_cwd.is_empty() {
            if self.relative_cwd.contains('\\')
                || crate::paths::has_windows_drive_prefix(&self.relative_cwd)
            {
                return Err(ObjectError::Schema(
                    "Action relative_cwd must not contain backslashes or drive prefixes".to_owned(),
                ));
            }
            crate::paths::validate_repo_path(&self.relative_cwd).map_err(|e| {
                ObjectError::Schema(format!("Action relative_cwd invalid: {e}"))
            })?;
        }
        for out in &self.declared_outputs {
            if out.is_empty() {
                continue;
            }
            if out.contains('\\') || crate::paths::has_windows_drive_prefix(out) {
                return Err(ObjectError::Schema(format!(
                    "Action declared_output `{out}` must not contain backslashes or drive prefixes"
                )));
            }
            crate::paths::validate_repo_path(out).map_err(|e| {
                ObjectError::Schema(format!("Action declared_output `{out}` invalid: {e}"))
            })?;
        }
        Ok(())
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        self.validate()?;
        let mut map = IntKeyMap::new();
        map.insert(0, CborValue::uint(u64::from(self.kind.to_u8())));
        map.insert(
            1,
            CborValue::Array(self.argv.iter().map(|s| CborValue::text(s.as_str())).collect()),
        );
        map.insert(
            2,
            CborValue::Array(
                self.env
                    .iter()
                    .map(|e| {
                        let mut em = IntKeyMap::new();
                        em.insert(0, CborValue::text(e.name.as_str()));
                        em.insert(1, CborValue::text(e.value.as_str()));
                        em.into_value()
                    })
                    .collect(),
            ),
        );
        map.insert(3, CborValue::text(self.relative_cwd.as_str()));
        map.insert(4, CborValue::bytes(self.input_root.as_bytes().as_slice()));
        map.insert(5, CborValue::bytes(self.toolchain_id.as_bytes().as_slice()));
        map.insert(6, CborValue::text(self.platform.as_str()));
        map.insert(
            7,
            CborValue::Array(
                self.declared_outputs
                    .iter()
                    .map(|s| CborValue::text(s.as_str()))
                    .collect(),
            ),
        );
        if !self.registry_allowlist.is_empty() {
            map.insert(
                8,
                CborValue::Array(
                    self.registry_allowlist
                        .iter()
                        .map(|s| CborValue::text(s.as_str()))
                        .collect(),
                ),
            );
        }
        Ok(CborValue::Array(vec![CborValue::uint(5), map.into_value()]))
    }

    pub fn from_cbor_body(body: &CborValue) -> Result<Self, ObjectError> {
        let mut r = IntMapReader::from_value(body).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let kind = ActionKind::from_u8(r.take_req(0).map_err(ObjectError::Schema)?.as_u8()?)?;
        let argv = as_array(r.take_req(1).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|v| Ok(as_text(v)?.to_owned()))
            .collect::<Result<Vec<_>, ObjectError>>()?;
        let env = as_array(r.take_req(2).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|v| {
                let mut er =
                    IntMapReader::from_value(v).map_err(|e| ObjectError::Schema(e.to_owned()))?;
                let name = as_text(er.take_req(0).map_err(ObjectError::Schema)?)?.to_owned();
                let value = as_text(er.take_req(1).map_err(ObjectError::Schema)?)?.to_owned();
                er.finish().map_err(ObjectError::Schema)?;
                Ok(ActionEnvVar { name, value })
            })
            .collect::<Result<Vec<_>, ObjectError>>()?;
        let relative_cwd = as_text(r.take_req(3).map_err(ObjectError::Schema)?)?.to_owned();
        let input_root = as_object_id(r.take_req(4).map_err(ObjectError::Schema)?)?;
        let toolchain_id = as_object_id(r.take_req(5).map_err(ObjectError::Schema)?)?;
        let platform = Platform::parse_str(as_text(r.take_req(6).map_err(ObjectError::Schema)?)?)?;
        let declared_outputs = as_array(r.take_req(7).map_err(ObjectError::Schema)?)?
            .iter()
            .map(|v| Ok(as_text(v)?.to_owned()))
            .collect::<Result<Vec<_>, ObjectError>>()?;
        let registry_allowlist = if let Some(val) = r.take_opt(8) {
            let items = as_array(val)?;
            if items.is_empty() {
                return Err(ObjectError::Schema(
                    "optional registry_allowlist must be omitted when empty".to_owned(),
                ));
            }
            items
                .iter()
                .map(|v| Ok(as_text(v)?.to_owned()))
                .collect::<Result<Vec<_>, ObjectError>>()?
        } else {
            Vec::new()
        };
        r.finish().map_err(ObjectError::Schema)?;

        let action = Self {
            kind,
            argv,
            env,
            relative_cwd,
            input_root,
            toolchain_id,
            platform,
            declared_outputs,
            registry_allowlist,
        };
        action.validate()?;
        Ok(action)
    }

    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_value()?.encode()?))
    }
}

// ── ActionResult (tag = 6) & Diagnostics JSON ───────────────────────────────

/// Severity string in `ActionResult.diagnostics` JSON (§19.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

/// Structured diagnostic entry stored as UTF-8 JSON in `diagnostics_bstr` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticItem {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub severity: DiagnosticSeverity,
    pub rule_id: String,
    pub message: String,
}

/// Parse and validate §19.2 `ActionResult.diagnostics` UTF-8 JSON.
pub fn parse_diagnostics_json(bytes: &[u8]) -> Result<Vec<DiagnosticItem>, ObjectError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| ObjectError::InvalidDiagnosticsJson(format!("non-UTF-8 JSON: {e}")))?;
    let items: Vec<DiagnosticItem> = serde_json::from_str(text)
        .map_err(|e| ObjectError::InvalidDiagnosticsJson(e.to_string()))?;
    for item in &items {
        if item.end_line < item.start_line {
            return Err(ObjectError::InvalidDiagnosticsJson(format!(
                "end_line {} < start_line {} for {}",
                item.end_line, item.start_line, item.path
            )));
        }
    }
    Ok(items)
}

/// Serialize validated `DiagnosticItem`s to UTF-8 JSON.
pub fn serialize_diagnostics_json(items: &[DiagnosticItem]) -> Result<Vec<u8>, ObjectError> {
    for item in items {
        if item.end_line < item.start_line {
            return Err(ObjectError::InvalidDiagnosticsJson(format!(
                "end_line {} < start_line {} for {}",
                item.end_line, item.start_line, item.path
            )));
        }
    }
    serde_json::to_vec(items).map_err(|e| ObjectError::InvalidDiagnosticsJson(e.to_string()))
}

/// Signed `core_map` inside `ActionResult` (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResultCore {
    pub action_id: ObjectId,
    pub exit_code: i32,
    pub stdout: ObjectId,
    pub stderr: ObjectId,
    pub output_tree: ObjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<ObjectId>,
    pub produced_ns: i64,
}

impl ActionResultCore {
    /// Encode `core_map` to deterministic CBOR bytes.
    pub fn to_cbor_value(&self) -> CborValue {
        let mut map = IntKeyMap::new();
        map.insert(0, CborValue::bytes(self.action_id.as_bytes().as_slice()));
        map.insert(1, CborValue::sint(i64::from(self.exit_code)));
        map.insert(2, CborValue::bytes(self.stdout.as_bytes().as_slice()));
        map.insert(3, CborValue::bytes(self.stderr.as_bytes().as_slice()));
        map.insert(4, CborValue::bytes(self.output_tree.as_bytes().as_slice()));
        map.insert_opt(5, self.diagnostics, |d| {
            CborValue::bytes(d.as_bytes().as_slice())
        });
        map.insert(6, CborValue::sint(self.produced_ns));
        map.into_value()
    }

    /// Encode `core_map` to deterministic CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        self.to_cbor_value().encode()
    }

    /// Build the exact signed message `"wot-action-result-v1" || deterministic_cbor(core_map)`.
    pub fn signing_payload(&self) -> Result<Vec<u8>, CborError> {
        let core_bytes = self.to_cbor_bytes()?;
        let mut msg = Vec::with_capacity(ACTION_RESULT_SIGN_DOMAIN.len() + core_bytes.len());
        msg.extend_from_slice(ACTION_RESULT_SIGN_DOMAIN);
        msg.extend_from_slice(&core_bytes);
        Ok(msg)
    }

    /// Sign this `ActionResultCore` using an Ed25519 machine `SigningKey`.
    pub fn sign(
        &self,
        signing_key: &SigningKey,
        duration_ms: u64,
    ) -> Result<ActionResultObject, ObjectError> {
        let payload = self.signing_payload()?;
        let sig = signing_key.sign(&payload);
        Ok(ActionResultObject {
            core: self.clone(),
            executor_pubkey: signing_key.verifying_key().to_bytes(),
            ed25519_sig: sig.to_bytes(),
            duration_ms,
        })
    }

    pub fn from_cbor_value(val: &CborValue) -> Result<Self, ObjectError> {
        let mut r = IntMapReader::from_value(val).map_err(|e| ObjectError::Schema(e.to_owned()))?;
        let action_id = as_object_id(r.take_req(0).map_err(ObjectError::Schema)?)?;
        let exit_code = r.take_req(1).map_err(ObjectError::Schema)?.as_i32()?;
        let stdout = as_object_id(r.take_req(2).map_err(ObjectError::Schema)?)?;
        let stderr = as_object_id(r.take_req(3).map_err(ObjectError::Schema)?)?;
        let output_tree = as_object_id(r.take_req(4).map_err(ObjectError::Schema)?)?;
        let diagnostics = r.take_opt(5).map(as_object_id).transpose()?;
        let produced_ns = r.take_req(6).map_err(ObjectError::Schema)?.as_i64()?;
        r.finish().map_err(ObjectError::Schema)?;
        Ok(Self {
            action_id,
            exit_code,
            stdout,
            stderr,
            output_tree,
            diagnostics,
            produced_ns,
        })
    }
}

/// `ActionResult` (`tag = 6`, §19.2):
/// `[6, core_map, executor_pubkey_bstr(32), ed25519_sig_bstr(64), duration_ms_u64]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionResultObject {
    pub core: ActionResultCore,
    pub executor_pubkey: [u8; 32],
    pub ed25519_sig: [u8; 64],
    pub duration_ms: u64,
}

impl ActionResultObject {
    /// Verify the Ed25519 signature over `"wot-action-result-v1" || deterministic_cbor(core_map)`
    /// using strict RFC 8032 / ZIP-215 non-malleable verification (`verify_strict`).
    pub fn verify_signature(&self) -> Result<(), ObjectError> {
        let vk = VerifyingKey::from_bytes(&self.executor_pubkey)
            .map_err(|e| ObjectError::InvalidSignature(e.to_string()))?;
        let sig = Ed25519Signature::from_bytes(&self.ed25519_sig);
        let payload = self.core.signing_payload()?;
        vk.verify_strict(&payload, &sig)
            .map_err(|e| ObjectError::InvalidSignature(e.to_string()))
    }

    pub fn to_cbor_value(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(6),
            self.core.to_cbor_value(),
            CborValue::bytes(self.executor_pubkey.as_slice()),
            CborValue::bytes(self.ed25519_sig.as_slice()),
            CborValue::uint(self.duration_ms),
        ])
    }

    pub fn from_cbor_tail(tail: &[CborValue]) -> Result<Self, ObjectError> {
        if tail.len() != 4 {
            return Err(ObjectError::Schema(format!(
                "ActionResult array must have 5 elements (tag + 4), got {}",
                tail.len() + 1
            )));
        }
        let core = ActionResultCore::from_cbor_value(&tail[0])?;
        let executor_pubkey: [u8; 32] = as_bytes(&tail[1])?
            .try_into()
            .map_err(|_| ObjectError::Schema("executor_pubkey must be 32 bytes".to_owned()))?;
        let ed25519_sig: [u8; 64] = as_bytes(&tail[2])?
            .try_into()
            .map_err(|_| ObjectError::Schema("ed25519_sig must be 64 bytes".to_owned()))?;
        let duration_ms = tail[3].as_u64()?;
        Ok(Self {
            core,
            executor_pubkey,
            ed25519_sig,
            duration_ms,
        })
    }

    pub fn object_id(&self) -> Result<ObjectId, CborError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_value().encode()?))
    }
}

// ── Unified Tagged Object Enum (§19.2) ──────────────────────────────────────

/// Any of the 7 content-addressed Wot objects (`tag = 0..=6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WotObject {
    Blob(BlobObject),
    Chunk(ChunkObject),
    Tree(TreeObject),
    Revision(RevisionObject),
    Conflict(ConflictObject),
    Action(ActionObject),
    ActionResult(ActionResultObject),
}

impl WotObject {
    /// Return the §19.2 tag (`0..=6`).
    #[must_use]
    pub const fn tag(&self) -> ObjectTag {
        match self {
            Self::Blob(_) => ObjectTag::Blob,
            Self::Chunk(_) => ObjectTag::Chunk,
            Self::Tree(_) => ObjectTag::Tree,
            Self::Revision(_) => ObjectTag::Revision,
            Self::Conflict(_) => ObjectTag::Conflict,
            Self::Action(_) => ObjectTag::Action,
            Self::ActionResult(_) => ObjectTag::ActionResult,
        }
    }

    /// Convert to deterministic `CborValue` (`[tag_u8, ...]`).
    pub fn to_cbor_value(&self) -> Result<CborValue, ObjectError> {
        match self {
            Self::Blob(b) => b.to_cbor_value(),
            Self::Chunk(c) => c.to_cbor_value(),
            Self::Tree(t) => t.to_cbor_value(),
            Self::Revision(r) => r.to_cbor_value(),
            Self::Conflict(c) => c.to_cbor_value(),
            Self::Action(a) => a.to_cbor_value(),
            Self::ActionResult(ar) => Ok(ar.to_cbor_value()),
        }
    }

    /// Encode to strict RFC 8949 §4.2.1 Core Deterministic CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, ObjectError> {
        Ok(self.to_cbor_value()?.encode()?)
    }

    /// Compute the BLAKE3 `ObjectId` over `to_cbor_bytes()`.
    pub fn object_id(&self) -> Result<ObjectId, ObjectError> {
        Ok(ObjectId::hash_bytes(&self.to_cbor_bytes()?))
    }

    /// Decode strictly from RFC 8949 §4.2.1 Core Deterministic CBOR bytes.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, ObjectError> {
        let val = CborValue::decode(bytes)?;
        let arr = as_array(&val)?;
        if arr.is_empty() {
            return Err(ObjectError::Schema("empty object array".to_owned()));
        }
        let tag = ObjectTag::from_u8(arr[0].as_u8()?)?;
        match tag {
            ObjectTag::ActionResult => {
                Ok(Self::ActionResult(ActionResultObject::from_cbor_tail(&arr[1..])?))
            }
            _ => {
                if arr.len() != 2 {
                    return Err(ObjectError::Schema(format!(
                        "tagged object {:?} must be a 2-element array, got {}",
                        tag,
                        arr.len()
                    )));
                }
                let body = &arr[1];
                match tag {
                    ObjectTag::Blob => Ok(Self::Blob(BlobObject::from_cbor_body(body)?)),
                    ObjectTag::Chunk => Ok(Self::Chunk(ChunkObject::from_cbor_body(body)?)),
                    ObjectTag::Tree => Ok(Self::Tree(TreeObject::from_cbor_body(body)?)),
                    ObjectTag::Revision => Ok(Self::Revision(RevisionObject::from_cbor_body(body)?)),
                    ObjectTag::Conflict => Ok(Self::Conflict(ConflictObject::from_cbor_body(body)?)),
                    ObjectTag::Action => Ok(Self::Action(ActionObject::from_cbor_body(body)?)),
                    ObjectTag::ActionResult => unreachable!(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_object_id() -> impl Strategy<Value = ObjectId> {
        prop::array::uniform32(any::<u8>()).prop_map(ObjectId::from_bytes)
    }

    fn arb_entry_kind() -> impl Strategy<Value = EntryKind> {
        prop_oneof![
            Just(EntryKind::File),
            Just(EntryKind::Exec),
            Just(EntryKind::Symlink),
            Just(EntryKind::Tree),
            Just(EntryKind::Gitlink),
            Just(EntryKind::Conflict),
        ]
    }

    fn arb_principal_kind() -> impl Strategy<Value = PrincipalKind> {
        prop_oneof![
            Just(PrincipalKind::User),
            Just(PrincipalKind::AgentSession),
            Just(PrincipalKind::Machine),
        ]
    }

    fn arb_change_id() -> impl Strategy<Value = ChangeId> {
        prop::array::uniform16(any::<u8>()).prop_map(ChangeId::from_bytes)
    }

    fn arb_nonempty_ascii_name() -> impl Strategy<Value = Vec<u8>> {
        "[a-zA-Z0-9._-]{1,16}".prop_filter_map("valid name", |s| {
            if s == "." || s == ".." {
                None
            } else {
                Some(s.into_bytes())
            }
        })
    }

    fn arb_tree_entry() -> impl Strategy<Value = TreeEntry> {
        (arb_nonempty_ascii_name(), arb_entry_kind(), arb_object_id(), any::<u64>()).prop_map(
            |(name, kind, oid, size)| match kind {
                EntryKind::Gitlink => {
                    let mut git = [0u8; 20];
                    git.copy_from_slice(&oid.as_bytes()[..20]);
                    TreeEntry {
                        name,
                        kind,
                        id: EntryId::GitOid(git),
                        size: 20,
                    }
                }
                EntryKind::Conflict => TreeEntry {
                    name,
                    kind,
                    id: EntryId::Wot(oid),
                    size: 0,
                },
                _ => TreeEntry {
                    name,
                    kind,
                    id: EntryId::Wot(oid),
                    size,
                },
            },
        )
    }

    fn arb_tree() -> impl Strategy<Value = TreeObject> {
        (
            prop::collection::vec(arb_tree_entry(), 0..8),
            proptest::option::of(arb_object_id()),
        )
            .prop_map(|(mut entries, git_meta_hash)| {
                // Deduplicate by name before sorting so TreeObject::new always succeeds
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                entries.dedup_by(|a, b| a.name == b.name);
                TreeObject::new(entries, git_meta_hash).unwrap()
            })
    }

    fn arb_blob() -> impl Strategy<Value = BlobObject> {
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..512).prop_map(BlobObject::Inline),
            prop::collection::vec((arb_object_id(), 1u64..=8_388_608u64), 1..6).prop_map(|items| {
                let chunks: Vec<BlobChunkRef> = items
                    .into_iter()
                    .map(|(chunk_id, chunk_len)| BlobChunkRef {
                        chunk_id,
                        chunk_len,
                    })
                    .collect();
                let total_size = chunks.iter().map(|c| c.chunk_len).sum();
                BlobObject::Chunked { total_size, chunks }
            }),
        ]
    }

    fn arb_chunk() -> impl Strategy<Value = ChunkObject> {
        prop::collection::vec(any::<u8>(), 0..512).prop_map(|data| ChunkObject { data })
    }

    fn arb_revision() -> impl Strategy<Value = RevisionObject> {
        (
            arb_object_id(),
            prop::collection::vec(arb_object_id(), 0..3),
            arb_change_id(),
            "[a-zA-Z0-9 ]{0,24}",
            (
                "[a-z]{3,8}",
                prop::collection::vec((arb_principal_kind(), "[a-z0-9]{2,8}"), 0..3),
                "[A-Za-z ]{1,12}",
                "[a-z]+@[a-z]+\\.test",
            ),
            (
                proptest::option::of("[a-z0-9-]{2,8}"),
                proptest::option::of("[a-z0-9-]{2,8}"),
                proptest::option::of(any::<u64>()),
            ),
            (any::<i64>(), -720i32..=840i32, any::<i64>(), -720i32..=840i32),
            proptest::option::of(arb_object_id()),
            prop::collection::vec(
                (
                    arb_principal_kind(),
                    "[a-z0-9]{2,8}",
                    proptest::option::of("[a-z]{2,8}"),
                ),
                0..3,
            ),
            prop::collection::vec(arb_object_id(), 0..3),
            proptest::option::of("[A-Za-z ]{2,12}"),
        )
            .prop_map(
                |(
                    tree,
                    parents,
                    change_id,
                    description,
                    (user_id, via_raw, name, email),
                    (goal_id, session_id, turn),
                    (author_ns, author_tz_min, commit_ns, commit_tz_min),
                    git_meta_hash,
                    co_raw,
                    predecessors,
                    git_author,
                )| {
                    let via = via_raw
                        .into_iter()
                        .map(|(kind, id)| ViaEntry { kind, id })
                        .collect();
                    let co_authors = co_raw
                        .into_iter()
                        .map(|(kind, id, role)| CoAuthor { kind, id, role })
                        .collect();
                    RevisionObject {
                        tree,
                        parents,
                        changed: vec![ChangedEntry {
                            path: b"src/lib.rs".to_vec(),
                            op: ChangedOp::Mod,
                            new_kind: Some(EntryKind::File),
                            new_id: Some(EntryId::Wot(tree)),
                            old_kind: Some(EntryKind::File),
                            old_path: None,
                        }],
                        change_id,
                        description,
                        by: ByChain {
                            user_id,
                            via,
                            name,
                            email,
                        },
                        provenance: Provenance {
                            goal_id,
                            session_id,
                            turn,
                        },
                        timestamps: Timestamps {
                            author_ns,
                            author_tz_min,
                            commit_ns,
                            commit_tz_min,
                        },
                        git_meta_hash,
                        co_authors,
                        predecessors,
                        git_author,
                    }
                },
            )
    }

    fn arb_conflict_side() -> impl Strategy<Value = ConflictSide> {
        (
            arb_entry_kind(),
            arb_object_id(),
            prop_oneof![
                Just(ConflictRole::Base),
                Just(ConflictRole::RebasedChange),
                Just(ConflictRole::OntoTarget),
            ],
            proptest::option::of(arb_change_id()),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(kind, oid, role, change_id, main_seq)| {
                let id = match kind {
                    EntryKind::Gitlink => {
                        let mut g = [0u8; 20];
                        g.copy_from_slice(&oid.as_bytes()[..20]);
                        EntryId::GitOid(g)
                    }
                    _ => EntryId::Wot(oid),
                };
                ConflictSide {
                    kind,
                    id,
                    role,
                    change_id,
                    main_seq,
                }
            })
    }

    fn arb_conflict() -> impl Strategy<Value = ConflictObject> {
        (
            prop::collection::vec(arb_conflict_side(), 0..5),
            prop::collection::vec(arb_conflict_side(), 0..5),
        )
            .prop_map(|(removes, adds)| ConflictObject::new(removes, adds))
    }

    fn arb_action() -> impl Strategy<Value = ActionObject> {
        (
            prop_oneof![
                Just(ActionKind::Build),
                Just(ActionKind::Test),
                Just(ActionKind::DepFetch),
                Just(ActionKind::Lint),
            ],
            prop::collection::vec("[a-z0-9_-]{1,12}", 1..5),
            prop::collection::vec(("[A-Z_]{1,8}", "[a-z0-9]{0,8}"), 0..4),
            "[a-z0-9_]{1,6}(/[a-z0-9_]{1,6}){0,2}|",
            arb_object_id(),
            arb_object_id(),
            prop_oneof![
                Just(Platform::LinuxX86_64),
                Just(Platform::LinuxAarch64),
                Just(Platform::MacosAarch64),
                Just(Platform::WindowsX86_64),
                Just(Platform::WindowsAarch64),
            ],
            prop::collection::vec("[a-z0-9_]{1,6}(/[a-z0-9_]{1,6}){0,2}(\\.[a-z]{1,4})?", 0..4),
            prop::collection::vec("https://[a-z.]{4,16}", 0..3),
        )
            .prop_map(
                |(
                    kind,
                    argv,
                    mut env_raw,
                    relative_cwd,
                    input_root,
                    toolchain_id,
                    platform,
                    declared_outputs,
                    registry_allowlist,
                )| {
                    env_raw.sort_by(|a, b| a.0.cmp(&b.0));
                    env_raw.dedup_by(|a, b| a.0 == b.0);
                    let env = env_raw
                        .into_iter()
                        .map(|(name, value)| ActionEnvVar { name, value })
                        .collect();
                    ActionObject {
                        kind,
                        argv,
                        env,
                        relative_cwd,
                        input_root,
                        toolchain_id,
                        platform,
                        declared_outputs,
                        registry_allowlist,
                    }
                },
            )
    }

    fn arb_action_result() -> impl Strategy<Value = ActionResultObject> {
        (
            arb_object_id(),
            any::<i32>(),
            arb_object_id(),
            arb_object_id(),
            arb_object_id(),
            proptest::option::of(arb_object_id()),
            any::<i64>(),
            prop::array::uniform32(any::<u8>()),
            any::<u64>(),
        )
            .prop_map(
                |(
                    action_id,
                    exit_code,
                    stdout,
                    stderr,
                    output_tree,
                    diagnostics,
                    produced_ns,
                    seed,
                    duration_ms,
                )| {
                    let core = ActionResultCore {
                        action_id,
                        exit_code,
                        stdout,
                        stderr,
                        output_tree,
                        diagnostics,
                        produced_ns,
                    };
                    let sk = SigningKey::from_bytes(&seed);
                    core.sign(&sk, duration_ms).unwrap()
                },
            )
    }

    fn arb_wot_object() -> impl Strategy<Value = WotObject> {
        prop_oneof![
            arb_blob().prop_map(WotObject::Blob),
            arb_chunk().prop_map(WotObject::Chunk),
            arb_tree().prop_map(WotObject::Tree),
            arb_revision().prop_map(WotObject::Revision),
            arb_conflict().prop_map(WotObject::Conflict),
            arb_action().prop_map(WotObject::Action),
            arb_action_result().prop_map(WotObject::ActionResult),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]
        #[test]
        fn proptest_10000_cbor_roundtrips_and_no_nulls(obj in arb_wot_object()) {
            let bytes = obj.to_cbor_bytes().unwrap();
            let decoded = WotObject::from_cbor_bytes(&bytes).unwrap();
            prop_assert_eq!(&decoded, &obj);
            let reencoded = decoded.to_cbor_bytes().unwrap();
            prop_assert_eq!(reencoded, bytes);
            if let WotObject::ActionResult(ar) = &decoded {
                ar.verify_signature().unwrap();
            }
        }
    }

    #[test]
    fn all_8_enum_discriminants_match_spec() {
        assert_eq!(EntryKind::File.to_u8(), 0);
        assert_eq!(EntryKind::Conflict.to_u8(), 5);
        assert_eq!(ChangedOp::Add.to_u8(), 0);
        assert_eq!(ChangedOp::Rename.to_u8(), 4);
        assert_eq!(ConflictRole::Base.to_u8(), 0);
        assert_eq!(ConflictRole::OntoTarget.to_u8(), 2);
        assert_eq!(ActionKind::Build.to_u8(), 0);
        assert_eq!(ActionKind::Lint.to_u8(), 3);
        assert_eq!(ChangeStatus::Open.to_u8(), 0);
        assert_eq!(ChangeStatus::WaitingOnParent.to_u8(), 4);
        assert_eq!(Verdict::Approve.to_u8(), 0);
        assert_eq!(Verdict::RequestChanges.to_u8(), 2);
        assert_eq!(PushPolicy::ProtectedMain.to_u8(), 0);
        assert_eq!(PushPolicy::AllowDirectPush.to_u8(), 1);
        assert_eq!(PrincipalKind::User.to_u8(), 0);
        assert_eq!(PrincipalKind::Machine.to_u8(), 2);
    }

    #[test]
    fn tree_git_sort_order_distinguishes_files_and_trees() {
        // Git sorts `foo-bar` (0x2d) BEFORE `foo/` (0x2f), while `foo` (file) sorts BEFORE `foo-bar`!
        let id = ObjectId::hash_bytes(b"x");
        let e_file_dash = TreeEntry {
            name: b"foo-bar".to_vec(),
            kind: EntryKind::File,
            id: EntryId::Wot(id),
            size: 1,
        };
        let e_tree = TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Tree,
            id: EntryId::Wot(id),
            size: 1,
        };
        let tree = TreeObject::new(vec![e_tree.clone(), e_file_dash.clone()], None).unwrap();
        assert_eq!(tree.entries[0].name, b"foo-bar");
        assert_eq!(tree.entries[1].name, b"foo");
    }

    #[test]
    fn revision_rejects_key_10_and_null_and_empty_optional_fields() {
        // Key 10 in Revision must be rejected
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes([0u8; 32]));
        m.insert(1, CborValue::Array(vec![]));
        m.insert(2, CborValue::Array(vec![]));
        m.insert(3, CborValue::bytes([0u8; 16]));
        m.insert(4, CborValue::text("d"));
        let mut by = IntKeyMap::new();
        by.insert(0, CborValue::text("alice"));
        by.insert(2, CborValue::text("Alice"));
        by.insert(3, CborValue::text("a@b"));
        m.insert(5, by.into_value());
        m.insert(6, IntKeyMap::new().into_value());
        let mut ts = IntKeyMap::new();
        ts.insert(0, CborValue::sint(0));
        ts.insert(1, CborValue::sint(0));
        ts.insert(2, CborValue::sint(0));
        ts.insert(3, CborValue::sint(0));
        m.insert(7, ts.into_value());
        m.insert(10, CborValue::text("legacy_v4_delegated_by"));
        let bad = CborValue::Array(vec![CborValue::uint(3), m.into_value()])
            .encode()
            .unwrap();
        assert!(WotObject::from_cbor_bytes(&bad).is_err());
    }

    #[test]
    fn diagnostics_json_validation() {
        let diag = DiagnosticItem {
            path: "src/lib.rs".to_owned(),
            start_line: 10,
            end_line: 12,
            severity: DiagnosticSeverity::Warning,
            rule_id: "clippy::all".to_owned(),
            message: "unused".to_owned(),
        };
        let json = serialize_diagnostics_json(std::slice::from_ref(&diag)).unwrap();
        let parsed = parse_diagnostics_json(&json).unwrap();
        assert_eq!(parsed, vec![diag]);

        let bad_json = br#"[{"path":"a","start_line":5,"end_line":3,"severity":"error","rule_id":"r","message":"m"}]"#;
        assert!(parse_diagnostics_json(bad_json).is_err());
    }

    #[test]
    fn gitlink_sha1_and_sha256_cbor_roundtrip_and_validation() {
        let sha1_id = EntryId::GitOid([0x11; 20]);
        let sha256_id = EntryId::GitSha256([0x22; 32]);
        let tree = TreeObject::new(
            vec![
                TreeEntry {
                    name: b"sub1".to_vec(),
                    kind: EntryKind::Gitlink,
                    id: sha1_id,
                    size: 20,
                },
                TreeEntry {
                    name: b"sub256".to_vec(),
                    kind: EntryKind::Gitlink,
                    id: sha256_id,
                    size: 32,
                },
            ],
            None,
        )
        .unwrap();
        let bytes = WotObject::Tree(tree).to_cbor_bytes().unwrap();
        let WotObject::Tree(decoded_tree) = WotObject::from_cbor_bytes(&bytes).unwrap() else {
            panic!("expected Tree");
        };
        assert_eq!(decoded_tree.entries[0].id, sha1_id);
        assert_eq!(decoded_tree.entries[1].id, sha256_id);

        // Mismatched sizes must fail validation.
        assert!(
            TreeObject::new(
                vec![TreeEntry {
                    name: b"bad1".to_vec(),
                    kind: EntryKind::Gitlink,
                    id: sha1_id,
                    size: 32,
                }],
                None
            )
            .is_err()
        );
        assert!(
            TreeObject::new(
                vec![TreeEntry {
                    name: b"bad256".to_vec(),
                    kind: EntryKind::Gitlink,
                    id: sha256_id,
                    size: 20,
                }],
                None
            )
            .is_err()
        );

        let rev = RevisionObject {
            tree: ObjectId::hash_bytes(b"t"),
            parents: vec![],
            changed: vec![ChangedEntry {
                path: b"sub256".to_vec(),
                op: ChangedOp::Add,
                new_kind: Some(EntryKind::Gitlink),
                new_id: Some(sha256_id),
                old_kind: None,
                old_path: None,
            }],
            change_id: ChangeId::from_bytes([7u8; 16]),
            description: "gitlink256".to_owned(),
            by: ByChain {
                user_id: "u".to_owned(),
                via: vec![],
                name: "U".to_owned(),
                email: "u@e".to_owned(),
            },
            provenance: Provenance::default(),
            timestamps: Timestamps {
                author_ns: 1,
                author_tz_min: 0,
                commit_ns: 1,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors: vec![],
            predecessors: vec![],
            git_author: None,
        };
        let rbytes = WotObject::Revision(rev).to_cbor_bytes().unwrap();
        let WotObject::Revision(rdecoded) = WotObject::from_cbor_bytes(&rbytes).unwrap() else {
            panic!("expected Revision");
        };
        assert_eq!(rdecoded.changed[0].new_id, Some(sha256_id));

        let conflict = ConflictObject::new(
            vec![ConflictSide {
                kind: EntryKind::Gitlink,
                id: sha256_id,
                role: ConflictRole::Base,
                change_id: None,
                main_seq: None,
            }],
            vec![ConflictSide {
                kind: EntryKind::Gitlink,
                id: sha1_id,
                role: ConflictRole::OntoTarget,
                change_id: None,
                main_seq: None,
            }],
        );
        let cbytes = WotObject::Conflict(conflict).to_cbor_bytes().unwrap();
        let WotObject::Conflict(cdecoded) = WotObject::from_cbor_bytes(&cbytes).unwrap() else {
            panic!("expected Conflict");
        };
        assert_eq!(cdecoded.removes[0].id, sha256_id);
        assert_eq!(cdecoded.adds[0].id, sha1_id);
    }

    #[test]
    fn action_validate_rejects_traversal_and_unsafe_outputs() {
        let mut base = ActionObject {
            kind: ActionKind::Build,
            argv: vec!["cargo".to_owned(), "test".to_owned()],
            env: Vec::new(),
            relative_cwd: String::new(),
            input_root: ObjectId::hash_bytes(b"in"),
            toolchain_id: ObjectId::hash_bytes(b"tc"),
            platform: Platform::LinuxX86_64,
            declared_outputs: vec!["target/out.bin".to_owned(), String::new()],
            registry_allowlist: Vec::new(),
        };
        base.validate().unwrap();

        base.relative_cwd = "../etc".to_owned();
        assert!(base.validate().is_err());

        base.relative_cwd = "C:\\Windows".to_owned();
        assert!(base.validate().is_err());

        base.relative_cwd = "sub".to_owned();
        base.declared_outputs = vec!["../escape".to_owned()];
        assert!(base.validate().is_err());

        base.declared_outputs = vec!["/etc/passwd".to_owned()];
        assert!(base.validate().is_err());

        base.declared_outputs = vec![".WOT-WS/evil".to_owned()];
        assert!(base.validate().is_err());
    }

    #[test]
    fn verdict_serde_matches_wire_verdict_snake_case_and_accepts_pascal_aliases() {
        assert_eq!(serde_json::to_string(&Verdict::Approve).unwrap(), "\"approve\"");
        assert_eq!(serde_json::to_string(&Verdict::Reject).unwrap(), "\"reject\"");
        assert_eq!(
            serde_json::to_string(&Verdict::RequestChanges).unwrap(),
            "\"request_changes\""
        );

        for (raw, expected) in [
            ("\"approve\"", Verdict::Approve),
            ("\"Approve\"", Verdict::Approve),
            ("\"reject\"", Verdict::Reject),
            ("\"Reject\"", Verdict::Reject),
            ("\"request_changes\"", Verdict::RequestChanges),
            ("\"RequestChanges\"", Verdict::RequestChanges),
            ("\"request-changes\"", Verdict::RequestChanges),
        ] {
            let parsed: Verdict = serde_json::from_str(raw).unwrap();
            assert_eq!(parsed, expected);
        }
    }
}
