//! Storage backend trait, §20.1 KV partition identifiers, write batches, and store errors.

use std::fmt;
use std::io;
use std::path::Path;
use std::str::FromStr;

use thiserror::Error;
use wot_model::{CborError, CborValue, IntKeyMap, ObjectError, WotObject};
use wot_proto::{ObjectId, WireErrorCode};

/// All §20.1 brain and workstation `fjall`/KV partitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KvPartition {
    // ── Brain sharded partitions ──────────────────────────────────────────
    ObjIdx,
    BaoIdx,
    RefHeads,
    RefLogs,
    MainSeq,
    ChangeMeta,
    LandIntent,

    // ── Brain global partitions ───────────────────────────────────────────
    ChangeIds,
    GitMap,
    WsRec,
    Derived,
    Repos,
    Pins,
    Leases,
    ActionCache,
    ActionCacheLru,
    SccacheCache,
    SccacheLru,
    FlakyChecks,
    PurgeEpochs,
    ReapiDigestMap,
    Users,
    Sessions,
    Machines,
    ExportNames,
    ReviewComments,
    WebauthnCreds,
    ForgeItems,
    ForgePosts,
    ExternalMedia,

    // ── Workstation local partitions ──────────────────────────────────────
    LocalOps,
    WsState,
}

impl KvPartition {
    /// All 32 canonical partition variants.
    pub const ALL: [KvPartition; 32] = [
        Self::ObjIdx,
        Self::BaoIdx,
        Self::RefHeads,
        Self::RefLogs,
        Self::MainSeq,
        Self::ChangeMeta,
        Self::LandIntent,
        Self::ChangeIds,
        Self::GitMap,
        Self::WsRec,
        Self::Derived,
        Self::Repos,
        Self::Pins,
        Self::Leases,
        Self::ActionCache,
        Self::ActionCacheLru,
        Self::SccacheCache,
        Self::SccacheLru,
        Self::FlakyChecks,
        Self::PurgeEpochs,
        Self::ReapiDigestMap,
        Self::Users,
        Self::Sessions,
        Self::Machines,
        Self::ExportNames,
        Self::ReviewComments,
        Self::WebauthnCreds,
        Self::ForgeItems,
        Self::ForgePosts,
        Self::ExternalMedia,
        Self::LocalOps,
        Self::WsState,
    ];

    /// Canonical partition name matching §20.1 tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObjIdx => "obj_idx",
            Self::BaoIdx => "bao_idx",
            Self::RefHeads => "ref_heads",
            Self::RefLogs => "ref_logs",
            Self::MainSeq => "main_seq",
            Self::ChangeMeta => "change_meta",
            Self::LandIntent => "land_intent",
            Self::ChangeIds => "change_ids",
            Self::GitMap => "git_map",
            Self::WsRec => "ws_rec",
            Self::Derived => "derived",
            Self::Repos => "repos",
            Self::Pins => "pins",
            Self::Leases => "leases",
            Self::ActionCache => "action_cache",
            Self::ActionCacheLru => "action_cache_lru",
            Self::SccacheCache => "sccache_cache",
            Self::SccacheLru => "sccache_lru",
            Self::FlakyChecks => "flaky_checks",
            Self::PurgeEpochs => "purge_epochs",
            Self::ReapiDigestMap => "reapi_digest_map",
            Self::Users => "users",
            Self::Sessions => "sessions",
            Self::Machines => "machines",
            Self::ExportNames => "export_names",
            Self::ReviewComments => "review_comments",
            Self::WebauthnCreds => "webauthn_creds",
            Self::ForgeItems => "forge_items",
            Self::ForgePosts => "forge_posts",
            Self::ExternalMedia => "external_media",
            Self::LocalOps => "local_ops",
            Self::WsState => "ws_state",
        }
    }
}

impl fmt::Display for KvPartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KvPartition {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| StoreError::InvalidPartition(s.to_owned()))
    }
}

/// Errors returned by `StoreBackend` implementations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Object was not found in the store.
    #[error("missing object {0}")]
    NotFound(ObjectId),

    /// Object has been physically purged (`wot purge`, §5.3 / §15).
    #[error("object {0} has been purged")]
    Purged(ObjectId),

    /// Stored object bytes failed BLAKE3 integrity verification (§5.3 / §15).
    #[error("corrupt object {expected}: actual BLAKE3 was {actual}")]
    CorruptObject { expected: ObjectId, actual: ObjectId },

    /// Caller-supplied `expected_id` did not match bytes passed to `put_obj_verified`.
    #[error("object hash mismatch: expected {expected}, actual {actual}")]
    HashMismatch { expected: ObjectId, actual: ObjectId },

    /// Atomic KV compare-and-swap precondition failed.
    #[error("CAS mismatch in partition {partition}")]
    CasMismatch {
        partition: KvPartition,
        current: Option<Vec<u8>>,
    },

    /// Unknown KV partition name.
    #[error("unknown KV partition `{0}`")]
    InvalidPartition(String),

    /// Object model serialization/validation error.
    #[error("model error: {0}")]
    Model(#[from] ObjectError),

    /// CBOR codec error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Underlying filesystem or storage I/O failure.
    #[error("storage I/O error: {0}")]
    Io(#[from] io::Error),
}

impl StoreError {
    /// Map to §21.2 `WireErrorCode`.
    #[must_use]
    pub fn wire_error_code(&self) -> WireErrorCode {
        match self {
            Self::NotFound(_) | Self::CorruptObject { .. } => WireErrorCode::MissingObject,
            Self::Purged(_) => WireErrorCode::Purged,
            Self::HashMismatch { .. } => WireErrorCode::MissingObject,
            Self::CasMismatch { .. } => WireErrorCode::CasMismatch,
            Self::InvalidPartition(_) => WireErrorCode::NotFound,
            Self::Model(_) | Self::Cbor(_) => WireErrorCode::PathInvalid,
            Self::Io(e) if e.kind() == io::ErrorKind::InvalidData => WireErrorCode::PathInvalid,
            Self::Io(e) if e.kind() == io::ErrorKind::NotFound => WireErrorCode::NotFound,
            Self::Io(e) if e.kind() == io::ErrorKind::StorageFull => WireErrorCode::Enospc,
            Self::Io(_) => WireErrorCode::Enospc,
        }
    }
}

/// Recognized on-disk Wot store backend layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreBackendKind {
    /// Modern `fjall/` + `packs/` store (`FjallPackStore`).
    FjallPack,
    /// Legacy `objects/` + `kv/` store (`LooseStore`).
    Loose,
}

/// Detect which Wot store backend exists at `path`, failing closed on split-brain directories
/// that contain both `FjallPackStore` (`fjall`/`packs`) and `LooseStore` (`objects`/`kv`)
/// artifacts. Returns `Ok(None)` when `path` does not exist yet or contains neither layout.
pub fn detect_store_backend(path: &Path) -> Result<Option<StoreBackendKind>, StoreError> {
    let has_pack = path.join("fjall").exists() || path.join("packs").exists();
    let has_loose = path.join("objects").exists() || path.join("kv").exists();
    match (has_pack, has_loose) {
        (true, true) => Err(StoreError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "split-brain Wot store at {}: both FjallPackStore (fjall/packs) and legacy LooseStore (objects/kv) layouts exist; refusing to open to prevent silent data hiding",
                path.display()
            ),
        ))),
        (true, false) => Ok(Some(StoreBackendKind::FjallPack)),
        (false, true) => Ok(Some(StoreBackendKind::Loose)),
        (false, false) => Ok(None),
    }
}

/// Single operation inside an atomic `WriteBatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    Put {
        partition: KvPartition,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        partition: KvPartition,
        key: Vec<u8>,
    },
}

/// Atomic multi-partition key-value write batch (`kv_write_batch`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteBatch {
    pub ops: Vec<BatchOp>,
}

impl WriteBatch {
    /// Create an empty write batch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a `Put` operation.
    pub fn put(
        &mut self,
        partition: KvPartition,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) {
        self.ops.push(BatchOp::Put {
            partition,
            key: key.into(),
            value: value.into(),
        });
    }

    /// Append a `Delete` operation.
    pub fn delete(&mut self, partition: KvPartition, key: impl Into<Vec<u8>>) {
        self.ops.push(BatchOp::Delete {
            partition,
            key: key.into(),
        });
    }

    /// Number of operations in the batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// True if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// Build the §20.1 `purge_epochs` `"tomb"` key (`0x02 | blake3_raw(32)`).
#[must_use]
pub fn purge_tomb_key(id: &ObjectId) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[0] = 0x02;
    key[1..].copy_from_slice(id.as_bytes());
    key
}

/// Build the §20.1 `purge_epochs` `"epoch_tomb"` key (`0x01 | epoch_u64/big | blake3_raw(32)`).
#[must_use]
pub fn purge_epoch_tomb_key(epoch: u64, id: &ObjectId) -> [u8; 41] {
    let mut key = [0u8; 41];
    key[0] = 0x01;
    key[1..9].copy_from_slice(&epoch.to_be_bytes());
    key[9..].copy_from_slice(id.as_bytes());
    key
}

/// Single `(key, value)` entry returned by KV prefix scans.
pub type KvEntry = (Vec<u8>, Vec<u8>);

/// Core storage backend trait implemented by `LooseStore` (G0) and `FjallPackStore` (G1+).
pub trait StoreBackend: Send + Sync {
    /// Store raw CBOR-encoded object bytes and return its BLAKE3 `ObjectId`.
    /// Must reject with `StoreError::Purged` if the object ID has a purge tombstone.
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError>;

    /// Store raw object bytes verifying they hash to `expected_id`.
    fn put_obj_verified(&self, expected_id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        let actual = ObjectId::hash_bytes(bytes);
        if &actual != expected_id {
            return Err(StoreError::HashMismatch {
                expected: *expected_id,
                actual,
            });
        }
        self.put_obj(bytes)?;
        Ok(())
    }

    /// Retrieve raw object bytes by `ObjectId`.
    ///
    /// §5.3 / §15 invariant: MUST verify the BLAKE3 hash of the returned bytes unless the
    /// object has been purged (in which case it MUST return `Err(StoreError::Purged)`).
    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError>;

    /// Return whether a non-purged object with `id` exists in the store.
    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError>;

    /// Physically delete an object by `id`, returning `true` if it existed.
    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError>;

    /// List all stored `ObjectId`s in deterministic sorted order.
    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError>;

    /// Read a key from a KV partition.
    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Insert or overwrite a key in a KV partition.
    fn kv_put(&self, partition: KvPartition, key: &[u8], value: &[u8]) -> Result<(), StoreError>;

    /// Delete a key from a KV partition, returning `true` if it previously existed.
    fn kv_delete(&self, partition: KvPartition, key: &[u8]) -> Result<bool, StoreError>;

    /// Atomic compare-and-swap on a KV partition key.
    ///
    /// - `expected == None`: key must not currently exist.
    /// - `expected == Some(b)`: current value must equal `b`.
    /// - `new_value == Some(v)`: write `v`; `new_value == None`: delete key.
    fn kv_cas(
        &self,
        partition: KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), StoreError>;

    /// Scan all `(key, value)` entries in `partition` whose key starts with `prefix`,
    /// ordered lexicographically by key.
    fn kv_prefix_scan(
        &self,
        partition: KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<KvEntry>, StoreError>;

    /// Atomically apply a batch of puts and deletes across one or more partitions.
    fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError>;

    /// Check whether `id` has a §20.1 purge tombstone in `KvPartition::PurgeEpochs`.
    fn is_purged(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self
            .kv_get(KvPartition::PurgeEpochs, &purge_tomb_key(id))?
            .is_some())
    }

    /// Record §20.1 `purge_epochs` tombstones and physically delete the object (and any scrubbed chunks).
    fn purge_object(
        &self,
        id: &ObjectId,
        epoch: u64,
        scrubbed_chunks: &[ObjectId],
        purged_ns: i64,
    ) -> Result<(), StoreError> {
        record_purge_tombstones_and_delete(self, id, epoch, scrubbed_chunks, purged_ns)
    }

    /// Encode and store a typed `WotObject`, returning its `ObjectId`.
    fn put_model_object(&self, obj: &WotObject) -> Result<ObjectId, StoreError> {
        let bytes = obj.to_cbor_bytes()?;
        self.put_obj(&bytes)
    }

    /// Fetch, BLAKE3-verify, and strictly decode a typed `WotObject`.
    fn get_model_object(&self, id: &ObjectId) -> Result<WotObject, StoreError> {
        let bytes = self.get_obj(id)?;
        Ok(WotObject::from_cbor_bytes(&bytes)?)
    }
}

/// Write `purge_epochs` tombstone rows (`0x01` epoch log + `0x02` object/chunk tombstones) and
/// invoke `delete_obj` for `id` and every scrubbed chunk.
pub fn record_purge_tombstones_and_delete<S: StoreBackend + ?Sized>(
    store: &S,
    id: &ObjectId,
    epoch: u64,
    scrubbed_chunks: &[ObjectId],
    purged_ns: i64,
) -> Result<(), StoreError> {
    let mut epoch_val = IntKeyMap::new();
    epoch_val.insert(0, CborValue::bytes(id.as_bytes().as_slice()));
    epoch_val.insert(
        1,
        CborValue::Array(
            scrubbed_chunks
                .iter()
                .map(|c| CborValue::bytes(c.as_bytes().as_slice()))
                .collect(),
        ),
    );
    epoch_val.insert(2, CborValue::sint(purged_ns));
    let epoch_cbor = epoch_val.encode()?;

    let mut batch = WriteBatch::new();
    batch.put(
        KvPartition::PurgeEpochs,
        purge_epoch_tomb_key(epoch, id).to_vec(),
        epoch_cbor,
    );
    batch.put(
        KvPartition::PurgeEpochs,
        purge_tomb_key(id).to_vec(),
        epoch.to_be_bytes().to_vec(),
    );
    for chunk_id in scrubbed_chunks {
        batch.put(
            KvPartition::PurgeEpochs,
            purge_tomb_key(chunk_id).to_vec(),
            epoch.to_be_bytes().to_vec(),
        );
    }
    store.kv_write_batch(batch)?;

    let _ = store.delete_obj(id)?;
    for chunk_id in scrubbed_chunks {
        let _ = store.delete_obj(chunk_id)?;
    }
    Ok(())
}
