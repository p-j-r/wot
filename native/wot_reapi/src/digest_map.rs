//! `KvPartition::ReapiDigestMap` (`repo_len_u16 | repo | sha256(32) -> blake3_raw(32)`),
//! REAPI v2 <-> Wot object translation (`BlobObject`, `TreeObject`, `ActionObject`,
//! `ActionResultObject`), `acl_domain_hash` isolation, and `sign_results` provenance
//! verification (Plan v7 §§10, 19.2, 20.1, 22.2 item 10, 23 G8, 24.2 G8).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use sha2::{Digest as _, Sha256, Sha512};
use thiserror::Error;
use tonic::Status;
use tonic::metadata::MetadataMap;
use wot_model::{
    ActionEnvVar, ActionKind, ActionObject, ActionResultCore, ActionResultObject, BlobObject,
    CHUNK_MIN_BYTES, EntryId, EntryKind, MAX_BLOB_BYTES, ObjectError, Platform, ToolchainSpec,
    ToolchainTool, TreeEntry, TreeObject, WotObject, chunk_blob_bytes, validate_repo_path,
    validate_symlink_target,
};
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::fjall_kv::{action_cache_key, action_cache_lru_key, reapi_digest_key};
use wot_store::{CacheEntry, KvPartition, StoreBackend, StoreError, WriteBatch};
use wot_vcs::{KvPrincipalDirectory, PrincipalDirectory, VcsConfig, VcsError};

use crate::proto;

/// SHA-256 of the empty byte slice `""`.
pub const EMPTY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Raw 32-byte SHA-256 of the empty byte slice `""`.
pub const EMPTY_SHA256_BYTES: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// gRPC metadata header carrying the paired executor's 32-byte Ed25519 public key (64 hex chars).
pub const META_EXECUTOR_PUBKEY: &str = "x-wot-executor-pubkey";
/// gRPC metadata header carrying the 64-byte Ed25519 `ActionResult` signature (128 hex chars).
pub const META_ACTION_RESULT_SIG: &str = "x-wot-action-result-sig";
/// gRPC metadata header carrying `ActionResultCore.produced_ns` (`i64` decimal).
pub const META_PRODUCED_NS: &str = "x-wot-produced-ns";
/// gRPC metadata header carrying `ActionResultObject.duration_ms` (`u64` decimal).
pub const META_DURATION_MS: &str = "x-wot-duration-ms";

/// Synthetic `ToolchainTool` name preserving REAPI `Action.salt` inside `ActionObject.toolchain_id`.
const REAPI_SALT_TOOL_NAME: &str = "__reapi_salt__";
/// Synthetic `ToolchainTool` prefix preserving REAPI `Platform` properties inside `toolchain_id`.
const REAPI_PROP_TOOL_PREFIX: &str = "__reapi_prop__:";
/// Marker `ToolchainTool` distinguishing REAPI `Command.output_directories` from `output_files`.
const REAPI_OUTDIR_TOOL_PREFIX: &str = "__reapi_outdir__:";

/// Errors produced by `wot_reapi` digest mapping, object conversion, ACL checks, and provenance.
#[derive(Debug, Error)]
pub enum ReapiError {
    #[error("invalid REAPI digest: {0}")]
    InvalidDigest(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error(
        "digest mismatch: expected {expected_hash}/{expected_size}, got {actual_hash}/{actual_size}"
    )]
    DigestMismatch {
        expected_hash: String,
        expected_size: i64,
        actual_hash: String,
        actual_size: i64,
    },

    #[error("not found: {0}")]
    NotFound(String),

    #[error("out of range: {0}")]
    OutOfRange(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("unauthenticated: {0}")]
    Unauthenticated(String),

    #[error("failed precondition: {0}")]
    FailedPrecondition(String),

    #[error("resource exhausted: {0}")]
    ResourceExhausted(String),

    #[error("unimplemented: {0}")]
    Unimplemented(String),

    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),

    #[error("object model error: {0}")]
    Model(#[from] ObjectError),

    #[error("CBOR error: {0}")]
    Cbor(#[from] wot_model::CborError),

    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("VCS error: {0}")]
    Vcs(#[from] VcsError),
}

impl ReapiError {
    /// Convert to a `tonic::Status` following REAPI v2 gRPC status code conventions.
    #[must_use]
    pub fn into_status(self) -> Status {
        match self {
            Self::InvalidDigest(m) | Self::InvalidArgument(m) => Status::invalid_argument(m),
            Self::DigestMismatch { .. } => Status::invalid_argument(self.to_string()),
            Self::NotFound(m) => Status::not_found(m),
            Self::OutOfRange(m) => Status::out_of_range(m),
            Self::PermissionDenied(m) => Status::permission_denied(m),
            Self::Unauthenticated(m) => Status::unauthenticated(m),
            Self::FailedPrecondition(m) => Status::failed_precondition(m),
            Self::ResourceExhausted(m) => Status::resource_exhausted(m),
            Self::Unimplemented(m) => Status::unimplemented(m),
            Self::Decode(e) => Status::invalid_argument(format!("invalid protobuf payload: {e}")),
            Self::Model(e) => Status::invalid_argument(format!("invalid Wot object: {e}")),
            Self::Cbor(e) => Status::internal(format!("CBOR encoding error: {e}")),
            Self::Store(StoreError::NotFound(id)) => {
                Status::not_found(format!("missing object {id}"))
            }
            Self::Store(StoreError::Purged(id)) => {
                Status::permission_denied(format!("object {id} has been purged"))
            }
            Self::Store(StoreError::HashMismatch { expected, actual }) => Status::invalid_argument(
                format!("BLAKE3 mismatch: expected {expected}, actual {actual}"),
            ),
            Self::Store(e) => Status::internal(e.to_string()),
            Self::Vcs(e) => match e.code {
                WireErrorCode::Unauthenticated => Status::unauthenticated(e.msg),
                WireErrorCode::AclDenied
                | WireErrorCode::GrantDenied
                | WireErrorCode::CapabilityMissing
                | WireErrorCode::UserSessionRequired
                | WireErrorCode::HardwareKeyRequired
                | WireErrorCode::Purged
                | WireErrorCode::PurgedContentPresent => Status::permission_denied(e.msg),
                WireErrorCode::NotFound | WireErrorCode::MissingObject => Status::not_found(e.msg),
                WireErrorCode::SizeLimitExceeded | WireErrorCode::Enospc => {
                    Status::resource_exhausted(e.msg)
                }
                _ => Status::invalid_argument(e.msg),
            },
        }
    }

    /// Map this error to a wire-compatible `proto::RpcStatus` for `BatchUpdateBlobs` / `BatchReadBlobs`.
    #[must_use]
    pub fn into_rpc_status(self) -> proto::RpcStatus {
        let st = self.into_status();
        proto::RpcStatus {
            code: st.code() as i32,
            message: st.message().to_owned(),
        }
    }
}

impl From<ReapiError> for Status {
    fn from(e: ReapiError) -> Self {
        e.into_status()
    }
}

/// Signed provenance metadata required by `ActionCache::UpdateActionResult` (§10, §19.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionResultProvenance {
    pub executor_pubkey: [u8; 32],
    pub ed25519_sig: [u8; 64],
    pub produced_ns: i64,
    pub duration_ms: u64,
}

impl ActionResultProvenance {
    /// Extract provenance headers from incoming gRPC `MetadataMap`, returning `Ok(None)` when absent.
    pub fn from_metadata(meta: &MetadataMap) -> Result<Option<Self>, ReapiError> {
        let pk_val = meta.get(META_EXECUTOR_PUBKEY);
        let sig_val = meta.get(META_ACTION_RESULT_SIG);
        let (pk_val, sig_val) = match (pk_val, sig_val) {
            (None, None) => return Ok(None),
            (Some(p), Some(s)) => (p, s),
            _ => {
                return Err(ReapiError::PermissionDenied(format!(
                    "both `{META_EXECUTOR_PUBKEY}` and `{META_ACTION_RESULT_SIG}` headers are required"
                )));
            }
        };

        let pk_str = pk_val
            .to_str()
            .map_err(|_| ReapiError::InvalidArgument("non-ASCII executor pubkey header".into()))?;
        let sig_str = sig_val
            .to_str()
            .map_err(|_| ReapiError::InvalidArgument("non-ASCII signature header".into()))?;

        let pk_bytes = hex::decode(pk_str.trim()).map_err(|e| {
            ReapiError::InvalidArgument(format!("invalid `{META_EXECUTOR_PUBKEY}` hex: {e}"))
        })?;
        let executor_pubkey: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            ReapiError::InvalidArgument(format!("`{META_EXECUTOR_PUBKEY}` must be 32 bytes"))
        })?;

        let sig_bytes = hex::decode(sig_str.trim()).map_err(|e| {
            ReapiError::InvalidArgument(format!("invalid `{META_ACTION_RESULT_SIG}` hex: {e}"))
        })?;
        let ed25519_sig: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            ReapiError::InvalidArgument(format!("`{META_ACTION_RESULT_SIG}` must be 64 bytes"))
        })?;

        let produced_ns = match meta.get(META_PRODUCED_NS) {
            Some(v) => v
                .to_str()
                .map_err(|_| ReapiError::InvalidArgument("non-ASCII produced_ns header".into()))?
                .trim()
                .parse::<i64>()
                .map_err(|e| ReapiError::InvalidArgument(format!("invalid produced_ns: {e}")))?,
            None => 0,
        };
        let duration_ms = match meta.get(META_DURATION_MS) {
            Some(v) => v
                .to_str()
                .map_err(|_| ReapiError::InvalidArgument("non-ASCII duration_ms header".into()))?
                .trim()
                .parse::<u64>()
                .map_err(|e| ReapiError::InvalidArgument(format!("invalid duration_ms: {e}")))?,
            None => 0,
        };

        Ok(Some(Self {
            executor_pubkey,
            ed25519_sig,
            produced_ns,
            duration_ms,
        }))
    }

    /// Attach provenance headers onto an outgoing `tonic::Request`.
    pub fn apply_to_metadata(&self, meta: &mut MetadataMap) {
        if let Ok(v) = hex::encode(self.executor_pubkey).parse() {
            meta.insert(META_EXECUTOR_PUBKEY, v);
        }
        if let Ok(v) = hex::encode(self.ed25519_sig).parse() {
            meta.insert(META_ACTION_RESULT_SIG, v);
        }
        if let Ok(v) = self.produced_ns.to_string().parse() {
            meta.insert(META_PRODUCED_NS, v);
        }
        if let Ok(v) = self.duration_ms.to_string().parse() {
            meta.insert(META_DURATION_MS, v);
        }
    }
}

/// Extract optional bearer session token from `authorization: Bearer <token>` or `x-wot-token`.
pub fn extract_bearer_token(meta: &MetadataMap) -> Result<Option<String>, ReapiError> {
    if let Some(v) = meta.get("x-wot-token") {
        let s = v
            .to_str()
            .map_err(|_| ReapiError::Unauthenticated("non-ASCII x-wot-token header".into()))?
            .trim();
        if !s.is_empty() {
            return Ok(Some(s.to_owned()));
        }
    }
    if let Some(v) = meta.get("authorization") {
        let s = v
            .to_str()
            .map_err(|_| ReapiError::Unauthenticated("non-ASCII authorization header".into()))?
            .trim();
        if let Some(rest) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Ok(Some(tok.to_owned()));
            }
        }
    }
    Ok(None)
}

/// Compute standard REAPI v2 SHA-256 `Digest { hash, size_bytes }` over `bytes`.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> proto::Digest {
    let hash_bytes: [u8; 32] = Sha256::digest(bytes).into();
    proto::Digest {
        hash: hex::encode(hash_bytes),
        size_bytes: i64::try_from(bytes.len()).expect("slice len fits in i64"),
    }
}

/// Validate and parse a REAPI `Digest` into `(sha256_bytes, size_u64)`.
pub fn parse_reapi_digest(d: &proto::Digest) -> Result<([u8; 32], u64), ReapiError> {
    if d.size_bytes < 0 {
        return Err(ReapiError::InvalidDigest(format!(
            "negative size_bytes {}",
            d.size_bytes
        )));
    }
    let size = d.size_bytes as u64;
    if size > MAX_BLOB_BYTES as u64 {
        return Err(ReapiError::ResourceExhausted(format!(
            "digest size_bytes {size} exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})"
        )));
    }
    if d.hash.len() != 64 || !d.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ReapiError::InvalidDigest(format!(
            "expected 64-char hex SHA-256 digest, got `{}`",
            d.hash
        )));
    }
    let decoded = hex::decode(&d.hash)
        .map_err(|e| ReapiError::InvalidDigest(format!("invalid hex digest: {e}")))?;
    let arr: [u8; 32] = decoded.try_into().expect("64 hex chars = 32 bytes");
    if size == 0 && arr != EMPTY_SHA256_BYTES {
        return Err(ReapiError::InvalidDigest(format!(
            "0-byte digest must have empty SHA-256 {EMPTY_SHA256_HEX}, got {}",
            d.hash
        )));
    }
    Ok((arr, size))
}

/// Normalize an `instance_name` into a validated Wot `repo_id`.
pub fn resolve_repo_name(instance_name: &str, default_repo: &str) -> Result<String, ReapiError> {
    let trimmed = instance_name.trim_matches('/');
    let repo = if trimmed.is_empty() {
        default_repo
    } else {
        trimmed
    };
    validate_repo_id(repo)?;
    Ok(repo.to_owned())
}

/// Validate that `repo` can be encoded into §20.1 `repo_len_u16 | repo_tstr`.
pub fn validate_repo_id(repo: &str) -> Result<(), ReapiError> {
    if repo.is_empty() || repo.len() > usize::from(u16::MAX) || repo.contains('\0') {
        return Err(ReapiError::InvalidArgument(format!(
            "invalid repository / instance_name `{repo}`"
        )));
    }
    Ok(())
}

/// Build the §20.1 `KvPartition::ReapiDigestMap` key: `repo_len_u16_be | repo | sha256(32)`.
pub fn build_reapi_digest_key(repo: &str, sha256: &[u8; 32]) -> Result<Vec<u8>, ReapiError> {
    validate_repo_id(repo)?;
    Ok(reapi_digest_key(repo, sha256))
}

/// Imported REAPI `Action` + `Command` + `input_root` translated into Wot's object model.
#[derive(Debug, Clone)]
pub struct ImportedAction {
    pub reapi_action: proto::Action,
    pub reapi_command: proto::Command,
    pub action_obj: ActionObject,
    pub wot_action_id: ObjectId,
    pub input_root_id: ObjectId,
    pub input_paths: Vec<String>,
    pub declared_output_dirs: BTreeSet<String>,
}

/// REAPI v2 digest map & Wot content-addressed backing store.
pub struct ReapiDigestStore {
    store: Arc<dyn StoreBackend>,
    cfg: Mutex<VcsConfig>,
    last_ts: AtomicI64,
}

impl ReapiDigestStore {
    /// Construct a `ReapiDigestStore` over any [`StoreBackend`] and [`VcsConfig`].
    #[must_use]
    pub fn new(store: Arc<dyn StoreBackend>, cfg: VcsConfig) -> Self {
        Self {
            store,
            cfg: Mutex::new(cfg),
            last_ts: AtomicI64::new(0),
        }
    }

    /// Borrow the underlying [`StoreBackend`].
    #[must_use]
    pub fn backend(&self) -> &dyn StoreBackend {
        &*self.store
    }

    /// Clone the `Arc<dyn StoreBackend>`.
    #[must_use]
    pub fn shared_backend(&self) -> Arc<dyn StoreBackend> {
        Arc::clone(&self.store)
    }

    /// Snapshot current [`VcsConfig`].
    #[must_use]
    pub fn config(&self) -> VcsConfig {
        self.cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace [`VcsConfig`] dynamically (e.g., on `acls.toml` reload / `acl_epoch` bump).
    pub fn update_config(&self, new_cfg: VcsConfig) {
        *self
            .cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new_cfg;
    }

    fn monotonic_now_ns(&self) -> i64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        let mut prev = self.last_ts.load(Ordering::Relaxed);
        loop {
            let next = wall.max(prev.saturating_add(1));
            match self.last_ts.compare_exchange_weak(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(cur) => prev = cur,
            }
        }
    }

    // ── `KvPartition::ReapiDigestMap` Low-Level Accessors ───────────────────

    /// Look up `blake3_raw(32)` `ObjectId` for `(repo, sha256)` in `KvPartition::ReapiDigestMap`.
    pub fn lookup_wot_id(
        &self,
        repo: &str,
        sha256: &[u8; 32],
    ) -> Result<Option<ObjectId>, ReapiError> {
        let key = build_reapi_digest_key(repo, sha256)?;
        let Some(val) = self.store.kv_get(KvPartition::ReapiDigestMap, &key)? else {
            return Ok(None);
        };
        if val.len() != 32 {
            return Err(ReapiError::Store(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "corrupt reapi_digest_map value length {}, expected 32",
                    val.len()
                ),
            ))));
        }
        Ok(Some(ObjectId::from_slice(&val).expect("32 bytes")))
    }

    /// Record `(repo, sha256) -> blake3_raw(32)` in `KvPartition::ReapiDigestMap`.
    pub fn record_wot_id(
        &self,
        repo: &str,
        sha256: &[u8; 32],
        wot_id: &ObjectId,
    ) -> Result<(), ReapiError> {
        let key = build_reapi_digest_key(repo, sha256)?;
        self.store
            .kv_put(KvPartition::ReapiDigestMap, &key, wot_id.as_bytes())?;
        Ok(())
    }

    // ── CAS Blobs (`BlobObject` + FastCDC `ChunkObject`) ────────────────────

    fn store_raw_blob(&self, data: &[u8]) -> Result<ObjectId, ReapiError> {
        if data.len() > MAX_BLOB_BYTES {
            return Err(ReapiError::ResourceExhausted(format!(
                "blob length {} exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})",
                data.len()
            )));
        }
        if data.len() <= CHUNK_MIN_BYTES {
            let blob = WotObject::Blob(BlobObject::Inline(data.to_vec()));
            Ok(self.store.put_model_object(&blob)?)
        } else {
            let chunked = chunk_blob_bytes(data)
                .map_err(|e| ReapiError::InvalidArgument(format!("FastCDC error: {e}")))?;
            for chunk_obj in chunked.chunks {
                let _ = self.store.put_model_object(&WotObject::Chunk(chunk_obj))?;
            }
            Ok(self.store.put_model_object(&WotObject::Blob(chunked.blob))?)
        }
    }

    fn read_blob_by_wot_id(&self, blob_id: &ObjectId) -> Result<Vec<u8>, ReapiError> {
        match self.store.get_model_object(blob_id)? {
            WotObject::Blob(BlobObject::Inline(bytes)) => Ok(bytes),
            WotObject::Blob(BlobObject::Chunked { total_size, chunks }) => {
                let mut out = Vec::with_capacity(usize::try_from(total_size).unwrap_or(0));
                for c in chunks {
                    match self.store.get_model_object(&c.chunk_id)? {
                        WotObject::Chunk(ch) => out.extend_from_slice(&ch.data),
                        other => {
                            return Err(ReapiError::InvalidArgument(format!(
                                "expected Chunk for {}, got {:?}",
                                c.chunk_id,
                                other.tag()
                            )));
                        }
                    }
                }
                if out.len() as u64 != total_size {
                    return Err(ReapiError::InvalidArgument(format!(
                        "chunked blob {} length mismatch: got {}, expected {total_size}",
                        blob_id,
                        out.len()
                    )));
                }
                Ok(out)
            }
            other => Err(ReapiError::InvalidArgument(format!(
                "expected BlobObject at {blob_id}, got {:?}",
                other.tag()
            ))),
        }
    }

    /// Store `data` verifying it matches `expected` REAPI SHA-256 `Digest`, persisting both
    /// the Wot `BlobObject` and `KvPartition::ReapiDigestMap`.
    pub fn put_blob_verified(
        &self,
        repo: &str,
        expected: &proto::Digest,
        data: &[u8],
    ) -> Result<ObjectId, ReapiError> {
        let (expected_sha, expected_size) = parse_reapi_digest(expected)?;
        let actual_sha: [u8; 32] = Sha256::digest(data).into();
        let actual_size = data.len() as u64;
        if actual_size != expected_size || actual_sha != expected_sha {
            return Err(ReapiError::DigestMismatch {
                expected_hash: expected.hash.to_ascii_lowercase(),
                expected_size: expected.size_bytes,
                actual_hash: hex::encode(actual_sha),
                actual_size: i64::try_from(actual_size).unwrap_or(i64::MAX),
            });
        }
        let blob_id = self.store_raw_blob(data)?;
        self.record_wot_id(repo, &expected_sha, &blob_id)?;
        Ok(blob_id)
    }

    /// Store `data` in CAS, computing its SHA-256 `Digest` and recording it in `ReapiDigestMap`.
    pub fn put_blob(&self, repo: &str, data: &[u8]) -> Result<(proto::Digest, ObjectId), ReapiError> {
        let digest = sha256_digest(data);
        let id = self.put_blob_verified(repo, &digest, data)?;
        Ok((digest, id))
    }

    /// Check whether a CAS blob (or canonical `Directory`) for `digest` exists and is unpurged.
    pub fn has_blob(&self, repo: &str, digest: &proto::Digest) -> Result<bool, ReapiError> {
        let (sha, size) = parse_reapi_digest(digest)?;
        if size == 0 && sha == EMPTY_SHA256_BYTES {
            // Implicitly present per REAPI v2 spec; materialize into store if absent.
            if self.lookup_wot_id(repo, &EMPTY_SHA256_BYTES)?.is_none() {
                let id = self.store_raw_blob(&[])?;
                self.record_wot_id(repo, &EMPTY_SHA256_BYTES, &id)?;
            }
            return Ok(true);
        }
        let Some(id) = self.lookup_wot_id(repo, &sha)? else {
            return Ok(false);
        };
        if self.store.is_purged(&id)? {
            return Ok(false);
        }
        Ok(self.store.has_obj(&id)?)
    }

    /// Read and SHA-256-verify CAS bytes for `digest` (supporting both `BlobObject` and canonical `TreeObject`).
    pub fn get_blob_verified(
        &self,
        repo: &str,
        digest: &proto::Digest,
    ) -> Result<Option<Vec<u8>>, ReapiError> {
        let (sha, size) = parse_reapi_digest(digest)?;
        if size == 0 && sha == EMPTY_SHA256_BYTES {
            if self.lookup_wot_id(repo, &EMPTY_SHA256_BYTES)?.is_none() {
                let id = self.store_raw_blob(&[])?;
                self.record_wot_id(repo, &EMPTY_SHA256_BYTES, &id)?;
            }
            return Ok(Some(Vec::new()));
        }
        let Some(id) = self.lookup_wot_id(repo, &sha)? else {
            return Ok(None);
        };
        let obj = match self.store.get_model_object(&id) {
            Ok(o) => o,
            Err(StoreError::NotFound(_)) => return Ok(None),
            Err(StoreError::Purged(pid)) => {
                return Err(ReapiError::PermissionDenied(format!(
                    "object {pid} has been purged"
                )));
            }
            Err(e) => return Err(ReapiError::Store(e)),
        };

        let bytes = match obj {
            WotObject::Blob(_) => self.read_blob_by_wot_id(&id)?,
            WotObject::Tree(tree) => {
                let dir = self.tree_to_directory_proto(repo, &tree)?;
                dir.encode_to_vec()
            }
            other => {
                return Err(ReapiError::InvalidArgument(format!(
                    "digest {} points to non-CAS Wot object {:?}",
                    digest.hash,
                    other.tag()
                )));
            }
        };

        let actual_sha: [u8; 32] = Sha256::digest(&bytes).into();
        if bytes.len() as u64 != size || actual_sha != sha {
            return Err(ReapiError::DigestMismatch {
                expected_hash: digest.hash.to_ascii_lowercase(),
                expected_size: digest.size_bytes,
                actual_hash: hex::encode(actual_sha),
                actual_size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
            });
        }
        Ok(Some(bytes))
    }

    // ── Directory / Tree Translation (`TreeObject` <-> `proto::Directory`) ──

    fn tree_to_directory_proto(
        &self,
        repo: &str,
        tree: &TreeObject,
    ) -> Result<proto::Directory, ReapiError> {
        let mut files = Vec::new();
        let mut directories = Vec::new();
        let mut symlinks = Vec::new();

        for entry in &tree.entries {
            let name = String::from_utf8(entry.name.clone()).map_err(|_| {
                ReapiError::InvalidArgument("non-UTF-8 entry name in Wot TreeObject".into())
            })?;
            let EntryId::Wot(child_id) = entry.id else {
                return Err(ReapiError::InvalidArgument(
                    "gitlink entry cannot be exported to REAPI Directory".into(),
                ));
            };
            match entry.kind {
                EntryKind::File | EntryKind::Exec => {
                    let raw = self.read_blob_by_wot_id(&child_id)?;
                    let digest = sha256_digest(&raw);
                    let (sha, _) = parse_reapi_digest(&digest)?;
                    self.record_wot_id(repo, &sha, &child_id)?;
                    files.push(proto::FileNode {
                        name,
                        digest: Some(digest),
                        is_executable: entry.kind == EntryKind::Exec,
                        node_properties: None,
                    });
                }
                EntryKind::Symlink => {
                    let raw = self.read_blob_by_wot_id(&child_id)?;
                    let target = String::from_utf8(raw).map_err(|_| {
                        ReapiError::InvalidArgument("non-UTF-8 symlink target".into())
                    })?;
                    symlinks.push(proto::SymlinkNode {
                        name,
                        target,
                        node_properties: None,
                    });
                }
                EntryKind::Tree => {
                    let WotObject::Tree(sub_tree) = self.store.get_model_object(&child_id)? else {
                        return Err(ReapiError::InvalidArgument(format!(
                            "expected TreeObject at {child_id}"
                        )));
                    };
                    let sub_dir = self.tree_to_directory_proto(repo, &sub_tree)?;
                    let sub_bytes = sub_dir.encode_to_vec();
                    let sub_digest = sha256_digest(&sub_bytes);
                    let (sub_sha, _) = parse_reapi_digest(&sub_digest)?;
                    self.record_wot_id(repo, &sub_sha, &child_id)?;
                    directories.push(proto::DirectoryNode {
                        name,
                        digest: Some(sub_digest),
                    });
                }
                EntryKind::Conflict | EntryKind::Gitlink => {
                    return Err(ReapiError::InvalidArgument(format!(
                        "unsupported tree entry kind {:?} in REAPI Directory",
                        entry.kind
                    )));
                }
            }
        }

        files.sort_by(|a, b| a.name.cmp(&b.name));
        directories.sort_by(|a, b| a.name.cmp(&b.name));
        symlinks.sort_by(|a, b| a.name.cmp(&b.name));

        Ok(proto::Directory {
            files,
            directories,
            symlinks,
            node_properties: None,
        })
    }

    /// Export a Wot `TreeObject` hierarchy to REAPI `proto::Tree` + `ReapiDigestMap` entries.
    pub fn export_wot_tree(
        &self,
        repo: &str,
        tree_id: &ObjectId,
    ) -> Result<(proto::Digest, proto::Tree), ReapiError> {
        let mut children = Vec::new();
        let mut seen = HashSet::new();
        let root = self.export_wot_tree_inner(repo, tree_id, true, &mut seen, &mut children)?;
        let root_bytes = root.encode_to_vec();
        let root_digest = sha256_digest(&root_bytes);
        let (root_sha, _) = parse_reapi_digest(&root_digest)?;
        self.record_wot_id(repo, &root_sha, tree_id)?;
        Ok((root_digest, proto::Tree { root: Some(root), children }))
    }

    fn export_wot_tree_inner(
        &self,
        repo: &str,
        tree_id: &ObjectId,
        is_root: bool,
        seen: &mut HashSet<ObjectId>,
        children: &mut Vec<proto::Directory>,
    ) -> Result<proto::Directory, ReapiError> {
        let WotObject::Tree(tree) = self.store.get_model_object(tree_id)? else {
            return Err(ReapiError::InvalidArgument(format!(
                "expected TreeObject at {tree_id}"
            )));
        };
        let dir = self.tree_to_directory_proto(repo, &tree)?;
        for entry in &tree.entries {
            if entry.kind == EntryKind::Tree
                && let EntryId::Wot(sub_id) = entry.id
            {
                let sub_dir =
                    self.export_wot_tree_inner(repo, &sub_id, false, seen, children)?;
                if seen.insert(sub_id) {
                    children.push(sub_dir);
                }
            }
        }
        if !is_root {
            let bytes = dir.encode_to_vec();
            let digest = sha256_digest(&bytes);
            let (sha, _) = parse_reapi_digest(&digest)?;
            self.record_wot_id(repo, &sha, tree_id)?;
        }
        Ok(dir)
    }

    /// Import a REAPI `Directory` hierarchy from CAS into Wot `TreeObject`s, returning
    /// `(root_tree_id, sorted_relative_paths)`.
    pub fn import_directory_tree(
        &self,
        repo: &str,
        root_digest: &proto::Digest,
    ) -> Result<(ObjectId, Vec<String>), ReapiError> {
        let mut paths = BTreeSet::new();
        let mut stack = HashSet::new();
        let tree_id = self.import_directory_recursive(repo, root_digest, "", &mut stack, &mut paths)?;
        Ok((tree_id, paths.into_iter().collect()))
    }

    fn import_directory_recursive(
        &self,
        repo: &str,
        dir_digest: &proto::Digest,
        prefix: &str,
        active_ancestors: &mut HashSet<[u8; 32]>,
        paths: &mut BTreeSet<String>,
    ) -> Result<ObjectId, ReapiError> {
        let (dir_sha, _) = parse_reapi_digest(dir_digest)?;
        if !active_ancestors.insert(dir_sha) {
            return Err(ReapiError::InvalidArgument(format!(
                "cycle detected in REAPI Directory graph at {}",
                dir_digest.hash
            )));
        }

        let res = (|| -> Result<ObjectId, ReapiError> {
            let raw_bytes = self.get_blob_verified(repo, dir_digest)?.ok_or_else(|| {
                ReapiError::NotFound(format!(
                    "missing REAPI Directory blob {}/{}",
                    dir_digest.hash, dir_digest.size_bytes
                ))
            })?;
            let dir = proto::Directory::decode(raw_bytes.as_slice())?;
            let mut entries =
                Vec::with_capacity(dir.files.len() + dir.directories.len() + dir.symlinks.len());

            for file in &dir.files {
                validate_single_component(&file.name)?;
                let rel_path = join_rel(prefix, &file.name);
                validate_repo_path(&rel_path)
                    .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
                let fd = file.digest.as_ref().ok_or_else(|| {
                    ReapiError::InvalidArgument(format!("FileNode `{rel_path}` missing digest"))
                })?;
                let (f_sha, f_size) = parse_reapi_digest(fd)?;
                let blob_id = if f_size == 0 && f_sha == EMPTY_SHA256_BYTES {
                    let id = self.store_raw_blob(&[])?;
                    self.record_wot_id(repo, &EMPTY_SHA256_BYTES, &id)?;
                    id
                } else {
                    let id = self.lookup_wot_id(repo, &f_sha)?.ok_or_else(|| {
                        ReapiError::NotFound(format!(
                            "missing FileNode blob {}/{} for `{rel_path}`",
                            fd.hash, fd.size_bytes
                        ))
                    })?;
                    match self.store.get_model_object(&id)? {
                        WotObject::Blob(b) if b.total_size() == f_size => id,
                        WotObject::Blob(b) => {
                            return Err(ReapiError::InvalidArgument(format!(
                                "FileNode `{rel_path}` size {} != stored blob size {}",
                                f_size,
                                b.total_size()
                            )));
                        }
                        other => {
                            return Err(ReapiError::InvalidArgument(format!(
                                "FileNode `{rel_path}` digest maps to {:?}, expected Blob",
                                other.tag()
                            )));
                        }
                    }
                };
                paths.insert(rel_path);
                entries.push(TreeEntry {
                    name: file.name.as_bytes().to_vec(),
                    kind: if file.is_executable {
                        EntryKind::Exec
                    } else {
                        EntryKind::File
                    },
                    id: EntryId::Wot(blob_id),
                    size: f_size,
                });
            }

            for sym in &dir.symlinks {
                validate_single_component(&sym.name)?;
                let rel_path = join_rel(prefix, &sym.name);
                validate_repo_path(&rel_path)
                    .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
                validate_symlink_target(&rel_path, sym.target.as_bytes())
                    .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
                let sym_blob_id = self.store_raw_blob(sym.target.as_bytes())?;
                paths.insert(rel_path);
                entries.push(TreeEntry {
                    name: sym.name.as_bytes().to_vec(),
                    kind: EntryKind::Symlink,
                    id: EntryId::Wot(sym_blob_id),
                    size: sym.target.len() as u64,
                });
            }

            for sub in &dir.directories {
                validate_single_component(&sub.name)?;
                let rel_path = join_rel(prefix, &sub.name);
                validate_repo_path(&rel_path)
                    .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
                let sd = sub.digest.as_ref().ok_or_else(|| {
                    ReapiError::InvalidArgument(format!(
                        "DirectoryNode `{rel_path}` missing digest"
                    ))
                })?;
                let sub_tree_id = self.import_directory_recursive(
                    repo,
                    sd,
                    &rel_path,
                    active_ancestors,
                    paths,
                )?;
                entries.push(TreeEntry {
                    name: sub.name.as_bytes().to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(sub_tree_id),
                    size: 0,
                });
            }

            let tree_obj = TreeObject::new(entries, None)?;
            let tree_id = self.store.put_model_object(&WotObject::Tree(tree_obj.clone()))?;

            // If canonical re-encoding matches `raw_bytes` byte-for-byte, point `ReapiDigestMap`
            // directly at `TreeObject` (while keeping non-canonical `Directory` blobs untouched).
            if let Ok(reconstructed) = self.tree_to_directory_proto(repo, &tree_obj)
                && reconstructed.encode_to_vec() == raw_bytes
            {
                self.record_wot_id(repo, &dir_sha, &tree_id)?;
            }

            Ok(tree_id)
        })();

        active_ancestors.remove(&dir_sha);
        res
    }

    /// Traverse reachable `proto::Directory` nodes in BFS order for `ContentAddressableStorage::GetTree`.
    pub fn collect_directory_closure(
        &self,
        repo: &str,
        root_digest: &proto::Digest,
    ) -> Result<Vec<proto::Directory>, ReapiError> {
        let root_bytes = self.get_blob_verified(repo, root_digest)?.ok_or_else(|| {
            ReapiError::NotFound(format!(
                "root Directory {}/{} not found in CAS",
                root_digest.hash, root_digest.size_bytes
            ))
        })?;
        let root_dir = proto::Directory::decode(root_bytes.as_slice())?;

        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        let (root_sha, _) = parse_reapi_digest(root_digest)?;
        visited.insert(root_sha);
        queue.push_back(root_dir);

        while let Some(dir) = queue.pop_front() {
            for child in &dir.directories {
                if let Some(cd) = &child.digest
                    && let Ok((csha, _)) = parse_reapi_digest(cd)
                    && visited.insert(csha)
                    && let Ok(Some(cbytes)) = self.get_blob_verified(repo, cd)
                    && let Ok(cdir) = proto::Directory::decode(cbytes.as_slice())
                {
                    queue.push_back(cdir);
                }
            }
            out.push(dir);
        }
        Ok(out)
    }

    // ── Action Translation (`proto::Action` + `proto::Command` -> `ActionObject`) ─

    /// Import a REAPI `Action` + `Command` + `input_root` from CAS into a Wot `ActionObject`.
    pub fn import_action(
        &self,
        repo: &str,
        action_digest: &proto::Digest,
    ) -> Result<ImportedAction, ReapiError> {
        let action_bytes = self
            .get_blob_verified(repo, action_digest)?
            .ok_or_else(|| {
                ReapiError::NotFound(format!(
                    "Action blob {}/{} not found in CAS",
                    action_digest.hash, action_digest.size_bytes
                ))
            })?;
        let reapi_action = proto::Action::decode(action_bytes.as_slice())?;

        let cmd_digest = reapi_action
            .command_digest
            .as_ref()
            .ok_or_else(|| ReapiError::InvalidArgument("Action missing command_digest".into()))?;
        let cmd_bytes = self.get_blob_verified(repo, cmd_digest)?.ok_or_else(|| {
            ReapiError::NotFound(format!(
                "Command blob {}/{} not found in CAS",
                cmd_digest.hash, cmd_digest.size_bytes
            ))
        })?;
        let reapi_command = proto::Command::decode(cmd_bytes.as_slice())?;
        if reapi_command.arguments.is_empty() {
            return Err(ReapiError::InvalidArgument(
                "Command.arguments cannot be empty".into(),
            ));
        }

        let empty_digest = proto::Digest {
            hash: EMPTY_SHA256_HEX.to_owned(),
            size_bytes: 0,
        };
        let input_digest = reapi_action
            .input_root_digest
            .as_ref()
            .unwrap_or(&empty_digest);
        let (input_root_id, input_paths) = self.import_directory_tree(repo, input_digest)?;

        let mut env_map = BTreeMap::new();
        for ev in &reapi_command.environment_variables {
            env_map.insert(ev.name.clone(), ev.value.clone());
        }
        let env: Vec<ActionEnvVar> = env_map
            .into_iter()
            .map(|(name, value)| ActionEnvVar { name, value })
            .collect();

        let relative_cwd = normalize_rel_cwd(&reapi_command.working_directory)?;
        let (platform, mut tools) =
            extract_platform_and_tools(reapi_action.platform.as_ref(), reapi_command.platform.as_ref());

        if !reapi_action.salt.is_empty() {
            tools.push(ToolchainTool {
                tool_name: REAPI_SALT_TOOL_NAME.to_owned(),
                bin_blake3: ObjectId::hash_bytes(&reapi_action.salt),
            });
        }

        let mut declared_set = BTreeSet::new();
        let mut declared_output_dirs = BTreeSet::new();
        for p in &reapi_command.output_paths {
            let np = normalize_output_path(p)?;
            declared_set.insert(np);
        }
        for p in &reapi_command.output_files {
            let np = normalize_output_path(p)?;
            declared_set.insert(np);
        }
        for p in &reapi_command.output_directories {
            let np = normalize_output_path(p)?;
            declared_output_dirs.insert(np.clone());
            declared_set.insert(np.clone());
            tools.push(ToolchainTool {
                tool_name: format!("{REAPI_OUTDIR_TOOL_PREFIX}{np}"),
                bin_blake3: ObjectId::hash_bytes(np.as_bytes()),
            });
        }

        tools.sort_by(|a, b| a.tool_name.cmp(&b.tool_name));
        tools.dedup_by(|a, b| a.tool_name == b.tool_name);
        let toolchain_id = ToolchainSpec::new(platform, tools).toolchain_id()?;

        let action_obj = ActionObject {
            kind: ActionKind::Build,
            argv: reapi_command.arguments.clone(),
            env,
            relative_cwd,
            input_root: input_root_id,
            toolchain_id,
            platform,
            declared_outputs: declared_set.into_iter().collect(),
            registry_allowlist: Vec::new(),
        };
        let cbor_bytes = WotObject::Action(action_obj.clone()).to_cbor_bytes()?;
        let wot_action_id = self.store.put_obj(&cbor_bytes)?;
        let action_cbor_sha: [u8; 32] = Sha256::digest(&cbor_bytes).into();
        self.record_wot_id(repo, &action_cbor_sha, &wot_action_id)?;

        Ok(ImportedAction {
            reapi_action,
            reapi_command,
            action_obj,
            wot_action_id,
            input_root_id,
            input_paths,
            declared_output_dirs,
        })
    }

    // ── ACL Evaluation & `acl_domain_hash` Isolation (§10, §22.1) ───────────

    /// Enforce caller read permissions over `input_paths` and compute server-derived `acl_domain_hash`.
    pub fn resolve_acl_and_check_read(
        &self,
        repo: &str,
        caller_token: Option<&str>,
        input_paths: &[String],
    ) -> Result<[u8; 32], ReapiError> {
        let cfg = self.config();
        let now_ns = self.monotonic_now_ns();
        let dir = KvPrincipalDirectory::new(&*self.store);
        let repo_epoch = dir
            .repo(repo)?
            .map_or(cfg.acl_epoch, |r| r.acl_epoch.max(cfg.acl_epoch));

        let repo_has_acls = cfg
            .acls
            .repos
            .get(repo)
            .is_some_and(|rules| !rules.is_empty());

        match caller_token {
            Some(tok) => {
                let session = dir.resolve_token(tok, now_ns)?;
                if input_paths.is_empty() {
                    if !cfg.acls.can_session_read(repo, &session, "") {
                        return Err(ReapiError::PermissionDenied(format!(
                            "principal `{}` cannot read repository `{repo}`",
                            session.user_id
                        )));
                    }
                } else {
                    for p in input_paths {
                        if !cfg.acls.can_session_read(repo, &session, p) {
                            return Err(ReapiError::PermissionDenied(format!(
                                "principal `{}` is denied read access to input path `{p}` in `{repo}`",
                                session.user_id
                            )));
                        }
                    }
                }
            }
            None if repo_has_acls => {
                // Default-deny repository: allow anonymous access only if wildcard `*` covers all inputs.
                let anon_ok = if input_paths.is_empty() {
                    cfg.acls.can_read(repo, "", "")
                } else {
                    input_paths.iter().all(|p| cfg.acls.can_read(repo, "", p))
                };
                if !anon_ok {
                    return Err(ReapiError::PermissionDenied(format!(
                        "repository `{repo}` enforces ACL rules; bearer session token required"
                    )));
                }
            }
            None => {}
        }

        let domain_oid = if input_paths.is_empty() {
            cfg.acls.acl_domain_hash(repo, repo_epoch, "")
        } else {
            cfg.acls
                .acl_domain_hash_for_paths(repo, repo_epoch, input_paths.iter().map(String::as_str))
        };
        Ok(domain_oid.to_bytes())
    }

    // ── `ActionResult` Construction, Signing, Update & Lookup ───────────────

    fn resolve_stream_blob(
        &self,
        repo: &str,
        raw: &[u8],
        digest_opt: Option<&proto::Digest>,
        label: &str,
    ) -> Result<ObjectId, ReapiError> {
        match digest_opt {
            Some(d) => {
                let (sha, size) = parse_reapi_digest(d)?;
                if !raw.is_empty() {
                    self.put_blob_verified(repo, d, raw)
                } else if size == 0 && sha == EMPTY_SHA256_BYTES {
                    let id = self.store_raw_blob(&[])?;
                    self.record_wot_id(repo, &EMPTY_SHA256_BYTES, &id)?;
                    Ok(id)
                } else {
                    self.lookup_wot_id(repo, &sha)?.ok_or_else(|| {
                        ReapiError::NotFound(format!(
                            "missing {label} blob {}/{} in CAS",
                            d.hash, d.size_bytes
                        ))
                    })
                }
            }
            None => Ok(self.put_blob(repo, raw)?.1),
        }
    }

    fn import_output_directory(
        &self,
        repo: &str,
        od: &proto::OutputDirectory,
    ) -> Result<ObjectId, ReapiError> {
        if let Some(td) = &od.tree_digest {
            let tree_bytes = self.get_blob_verified(repo, td)?.ok_or_else(|| {
                ReapiError::NotFound(format!(
                    "missing OutputDirectory Tree blob {}/{} for `{}`",
                    td.hash, td.size_bytes, od.path
                ))
            })?;
            let proto_tree = proto::Tree::decode(tree_bytes.as_slice())?;
            let root_dir = proto_tree.root.ok_or_else(|| {
                ReapiError::InvalidArgument(format!(
                    "OutputDirectory `{}` Tree message missing root Directory",
                    od.path
                ))
            })?;
            for child_dir in &proto_tree.children {
                let cbytes = child_dir.encode_to_vec();
                let _ = self.put_blob(repo, &cbytes)?;
            }
            let root_bytes = root_dir.encode_to_vec();
            let (root_digest, _) = self.put_blob(repo, &root_bytes)?;
            let (tree_id, _) = self.import_directory_tree(repo, &root_digest)?;
            return Ok(tree_id);
        }
        if let Some(rd) = &od.root_directory_digest {
            let (tree_id, _) = self.import_directory_tree(repo, rd)?;
            return Ok(tree_id);
        }
        Err(ReapiError::InvalidArgument(format!(
            "OutputDirectory `{}` missing both tree_digest and root_directory_digest",
            od.path
        )))
    }

    fn build_output_tree(
        &self,
        repo: &str,
        reapi_result: &proto::ActionResult,
    ) -> Result<ObjectId, ReapiError> {
        let mut root_node = StagedDir::default();

        for of in &reapi_result.output_files {
            let norm = normalize_output_path(&of.path)?;
            let (blob_id, size) = match &of.digest {
                Some(d) => {
                    let (sha, sz) = parse_reapi_digest(d)?;
                    let id = if !of.contents.is_empty() || (sz == 0 && sha == EMPTY_SHA256_BYTES) {
                        self.put_blob_verified(repo, d, &of.contents)?
                    } else {
                        self.lookup_wot_id(repo, &sha)?.ok_or_else(|| {
                            ReapiError::NotFound(format!(
                                "missing OutputFile blob {}/{} for `{norm}`",
                                d.hash, d.size_bytes
                            ))
                        })?
                    };
                    (id, sz)
                }
                None => {
                    let (_, id) = self.put_blob(repo, &of.contents)?;
                    (id, of.contents.len() as u64)
                }
            };
            let kind = if of.is_executable {
                EntryKind::Exec
            } else {
                EntryKind::File
            };
            root_node.insert(&norm, StagedItem::Leaf { kind, id: blob_id, size })?;
        }

        for sym in reapi_result
            .output_symlinks
            .iter()
            .chain(reapi_result.output_file_symlinks.iter())
            .chain(reapi_result.output_directory_symlinks.iter())
        {
            let norm = normalize_output_path(&sym.path)?;
            validate_symlink_target(&norm, sym.target.as_bytes())
                .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
            let (_, sym_id) = self.put_blob(repo, sym.target.as_bytes())?;
            root_node.insert(
                &norm,
                StagedItem::Leaf {
                    kind: EntryKind::Symlink,
                    id: sym_id,
                    size: sym.target.len() as u64,
                },
            )?;
        }

        for od in &reapi_result.output_directories {
            let norm = normalize_output_path(&od.path)?;
            let sub_tree_id = self.import_output_directory(repo, od)?;
            root_node.insert(&norm, StagedItem::PrebuiltTree(sub_tree_id))?;
        }

        root_node.materialize(&*self.store)
    }

    /// Translate an incoming REAPI `(action_digest, ActionResult, produced_ns)` into a Wot
    /// [`ActionResultCore`] (used by both `UpdateActionResult` verification and paired executors).
    pub fn prepare_action_result_core(
        &self,
        repo: &str,
        action_digest: &proto::Digest,
        reapi_result: &proto::ActionResult,
        produced_ns: i64,
    ) -> Result<(ImportedAction, ActionResultCore), ReapiError> {
        let imported = self.import_action(repo, action_digest)?;
        if imported.reapi_action.do_not_cache {
            return Err(ReapiError::FailedPrecondition(
                "Action has do_not_cache = true; refusing to write shared ActionCache".into(),
            ));
        }
        let stdout = self.resolve_stream_blob(
            repo,
            &reapi_result.stdout_raw,
            reapi_result.stdout_digest.as_ref(),
            "stdout",
        )?;
        let stderr = self.resolve_stream_blob(
            repo,
            &reapi_result.stderr_raw,
            reapi_result.stderr_digest.as_ref(),
            "stderr",
        )?;
        let output_tree = self.build_output_tree(repo, reapi_result)?;

        let core = ActionResultCore {
            action_id: imported.wot_action_id,
            exit_code: reapi_result.exit_code,
            stdout,
            stderr,
            output_tree,
            diagnostics: None,
            produced_ns,
        };
        Ok((imported, core))
    }

    /// Verify `sign_results` provenance and `acl_domain_hash`, store `WotObject::ActionResult`,
    /// update `KvPartition::ActionCache` + `KvPartition::ReapiDigestMap`, and return the canonical
    /// REAPI `ActionResult`.
    pub fn update_action_result(
        &self,
        repo: &str,
        caller_token: Option<&str>,
        action_digest: &proto::Digest,
        reapi_result: &proto::ActionResult,
        provenance: Option<&ActionResultProvenance>,
    ) -> Result<(proto::ActionResult, ObjectId), ReapiError> {
        let prov = provenance.ok_or_else(|| {
            ReapiError::PermissionDenied(
                "ActionCache::UpdateActionResult requires Ed25519 sign_results provenance headers"
                    .into(),
            )
        })?;

        let (imported, core) =
            self.prepare_action_result_core(repo, action_digest, reapi_result, prov.produced_ns)?;
        let acl_domain_hash =
            self.resolve_acl_and_check_read(repo, caller_token, &imported.input_paths)?;

        let ar = ActionResultObject {
            core,
            executor_pubkey: prov.executor_pubkey,
            ed25519_sig: prov.ed25519_sig,
            duration_ms: prov.duration_ms,
        };
        ar.verify_signature().map_err(|e| {
            ReapiError::PermissionDenied(format!(
                "ActionResult Ed25519 signature verification failed: {e}"
            ))
        })?;

        let dir = KvPrincipalDirectory::new(&*self.store);
        let (machine_id, machine_rec) = dir
            .machine_by_pubkey(&ar.executor_pubkey)?
            .ok_or_else(|| {
                ReapiError::PermissionDenied(
                    "ActionResult signer is not a paired machine in `machines`".into(),
                )
            })?;
        if machine_rec.revoked {
            return Err(ReapiError::PermissionDenied(format!(
                "executor machine `{machine_id}` has been revoked"
            )));
        }
        if !machine_rec.can_sign_results() {
            return Err(ReapiError::PermissionDenied(format!(
                "executor machine `{machine_id}` lacks `sign_results` capability"
            )));
        }

        let ar_cbor = WotObject::ActionResult(ar.clone()).to_cbor_bytes()?;
        let result_id = self.store.put_obj(&ar_cbor)?;

        let normalized = self.reconstruct_reapi_action_result(
            repo,
            &imported,
            &ar,
            &machine_id,
            false,
            false,
            &BTreeSet::new(),
        )?;
        let norm_bytes = normalized.encode_to_vec();
        let norm_sha: [u8; 32] = Sha256::digest(&norm_bytes).into();
        self.record_wot_id(repo, &norm_sha, &result_id)?;

        let total_bytes = self.estimate_action_result_bytes(&ar, ar_cbor.len() as u64);
        let cache_key = action_cache_key(&imported.wot_action_id, &acl_domain_hash);
        let now = self.monotonic_now_ns();
        let mut batch = WriteBatch::new();
        if let Some(old_raw) = self.store.kv_get(KvPartition::ActionCache, &cache_key)?
            && let Ok(old) = CacheEntry::decode(&old_raw)
        {
            batch.delete(
                KvPartition::ActionCacheLru,
                action_cache_lru_key(old.last_used_ns, &imported.wot_action_id, &acl_domain_hash)
                    .to_vec(),
            );
        }
        let entry = CacheEntry {
            id: result_id,
            last_used_ns: now,
            bytes: total_bytes,
        };
        batch.put(
            KvPartition::ActionCache,
            cache_key.to_vec(),
            entry.encode().to_vec(),
        );
        batch.put(
            KvPartition::ActionCacheLru,
            action_cache_lru_key(now, &imported.wot_action_id, &acl_domain_hash).to_vec(),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.evict_action_cache_if_needed(&cache_key)?;

        Ok((normalized, result_id))
    }

    /// Look up a cached REAPI `ActionResult` respecting `acl_domain_hash`, caller `input_root`
    /// read permissions, and active `sign_results` machine status (§10, §24.2 G5/G8).
    pub fn get_action_result(
        &self,
        repo: &str,
        caller_token: Option<&str>,
        req: &proto::GetActionResultRequest,
    ) -> Result<Option<proto::ActionResult>, ReapiError> {
        let action_digest = req
            .action_digest
            .as_ref()
            .ok_or_else(|| ReapiError::InvalidArgument("missing action_digest".into()))?;
        let imported = match self.import_action(repo, action_digest) {
            Ok(imp) => imp,
            Err(ReapiError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let acl_domain_hash =
            self.resolve_acl_and_check_read(repo, caller_token, &imported.input_paths)?;

        let cache_key = action_cache_key(&imported.wot_action_id, &acl_domain_hash);
        let Some(raw_entry) = self.store.kv_get(KvPartition::ActionCache, &cache_key)? else {
            return Ok(None);
        };
        let entry = CacheEntry::decode(&raw_entry)?;
        let ar = match self.store.get_model_object(&entry.id) {
            Ok(WotObject::ActionResult(ar)) => ar,
            Ok(_) | Err(StoreError::NotFound(_) | StoreError::Purged(_)) => {
                self.drop_stale_cache_row(&cache_key, &entry, &imported.wot_action_id, &acl_domain_hash)?;
                return Ok(None);
            }
            Err(e) => return Err(ReapiError::Store(e)),
        };

        // Re-check signature and unrevoked `sign_results` capability (§24.2 G5: results signed by
        // a revoked machine are ignored).
        if ar.verify_signature().is_err() {
            return Ok(None);
        }
        let dir = KvPrincipalDirectory::new(&*self.store);
        let Some((machine_id, machine_rec)) = dir.machine_by_pubkey(&ar.executor_pubkey)? else {
            return Ok(None);
        };
        if !machine_rec.can_sign_results() {
            return Ok(None);
        }

        // Touch LRU timestamp.
        let now = self.monotonic_now_ns().max(entry.last_used_ns.saturating_add(1));
        let updated = CacheEntry {
            last_used_ns: now,
            ..entry
        };
        let mut batch = WriteBatch::new();
        batch.delete(
            KvPartition::ActionCacheLru,
            action_cache_lru_key(entry.last_used_ns, &imported.wot_action_id, &acl_domain_hash)
                .to_vec(),
        );
        batch.put(
            KvPartition::ActionCacheLru,
            action_cache_lru_key(now, &imported.wot_action_id, &acl_domain_hash).to_vec(),
            Vec::new(),
        );
        batch.put(
            KvPartition::ActionCache,
            cache_key.to_vec(),
            updated.encode().to_vec(),
        );
        self.store.kv_write_batch(batch)?;

        let inline_files: BTreeSet<String> = req
            .inline_output_files
            .iter()
            .filter_map(|p| normalize_output_path(p).ok())
            .collect();
        let out = self.reconstruct_reapi_action_result(
            repo,
            &imported,
            &ar,
            &machine_id,
            req.inline_stdout,
            req.inline_stderr,
            &inline_files,
        )?;
        Ok(Some(out))
    }

    fn drop_stale_cache_row(
        &self,
        cache_key: &[u8; 64],
        entry: &CacheEntry,
        action_id: &ObjectId,
        acl: &[u8; 32],
    ) -> Result<(), ReapiError> {
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ActionCache, cache_key.to_vec());
        batch.delete(
            KvPartition::ActionCacheLru,
            action_cache_lru_key(entry.last_used_ns, action_id, acl).to_vec(),
        );
        self.store.kv_write_batch(batch)?;
        Ok(())
    }

    fn estimate_action_result_bytes(&self, ar: &ActionResultObject, base_len: u64) -> u64 {
        let mut total = base_len;
        let mut seen = HashSet::new();
        let mut stack = vec![ar.core.stdout, ar.core.stderr, ar.core.output_tree];
        if let Some(d) = ar.core.diagnostics {
            stack.push(d);
        }
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Ok(raw) = self.store.get_obj(&id) {
                total = total.saturating_add(raw.len() as u64);
                if let Ok(obj) = WotObject::from_cbor_bytes(&raw) {
                    stack.extend(wot_store::object_children(&obj));
                }
            }
        }
        total
    }

    fn evict_action_cache_if_needed(&self, keep_key: &[u8; 64]) -> Result<(), ReapiError> {
        let max_bytes = self.config().action_cache_max_bytes;
        let mut total = 0u64;
        for (_, v) in self.store.kv_prefix_scan(KvPartition::ActionCache, &[])? {
            if let Ok(e) = CacheEntry::decode(&v) {
                total = total.saturating_add(e.bytes);
            }
        }
        if total <= max_bytes {
            return Ok(());
        }
        let mut batch = WriteBatch::new();
        for (lk, _) in self.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[])? {
            if total <= max_bytes {
                break;
            }
            if lk.len() != 72 {
                continue;
            }
            let ck: [u8; 64] = lk[8..72].try_into().expect("64 bytes");
            if &ck == keep_key {
                continue;
            }
            if let Some(cv) = self.store.kv_get(KvPartition::ActionCache, &ck)?
                && let Ok(ce) = CacheEntry::decode(&cv)
            {
                total = total.saturating_sub(ce.bytes);
                batch.delete(KvPartition::ActionCache, ck.to_vec());
            }
            batch.delete(KvPartition::ActionCacheLru, lk);
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn reconstruct_reapi_action_result(
        &self,
        repo: &str,
        imported: &ImportedAction,
        ar: &ActionResultObject,
        worker_machine_id: &str,
        inline_stdout: bool,
        inline_stderr: bool,
        inline_files: &BTreeSet<String>,
    ) -> Result<proto::ActionResult, ReapiError> {
        let stdout_bytes = self.read_blob_by_wot_id(&ar.core.stdout)?;
        let stdout_digest = sha256_digest(&stdout_bytes);
        let (out_sha, _) = parse_reapi_digest(&stdout_digest)?;
        self.record_wot_id(repo, &out_sha, &ar.core.stdout)?;

        let stderr_bytes = self.read_blob_by_wot_id(&ar.core.stderr)?;
        let stderr_digest = sha256_digest(&stderr_bytes);
        let (err_sha, _) = parse_reapi_digest(&stderr_digest)?;
        self.record_wot_id(repo, &err_sha, &ar.core.stderr)?;

        let mut output_files = Vec::new();
        let mut output_symlinks = Vec::new();
        let mut output_directories = Vec::new();

        // Collect all declared output directories (from `Command.output_directories` or `output_paths`
        // that resolved to a directory in `ar.core.output_tree`).
        let mut covered_dir_prefixes: Vec<String> = Vec::new();
        for decl in &imported.action_obj.declared_outputs {
            if let Some((EntryKind::Tree, sub_tree_id)) =
                self.lookup_in_tree(&ar.core.output_tree, decl)?
            {
                let (root_dir_digest, proto_tree) = self.export_wot_tree(repo, &sub_tree_id)?;
                let tree_bytes = proto_tree.encode_to_vec();
                let (tree_digest, _) = self.put_blob(repo, &tree_bytes)?;
                output_directories.push(proto::OutputDirectory {
                    path: decl.clone(),
                    tree_digest: Some(tree_digest),
                    is_topologically_sorted: true,
                    root_directory_digest: Some(root_dir_digest),
                });
                covered_dir_prefixes.push(decl.clone());
            }
        }

        // Walk remaining leaves in `ar.core.output_tree` not covered by an emitted `OutputDirectory`.
        self.collect_uncovered_output_leaves(
            repo,
            &ar.core.output_tree,
            "",
            &covered_dir_prefixes,
            inline_files,
            &mut output_files,
            &mut output_symlinks,
        )?;

        output_files.sort_by(|a, b| a.path.cmp(&b.path));
        output_symlinks.sort_by(|a, b| a.path.cmp(&b.path));
        output_directories.sort_by(|a, b| a.path.cmp(&b.path));

        Ok(proto::ActionResult {
            output_files,
            output_directories,
            exit_code: ar.core.exit_code,
            stdout_raw: if inline_stdout {
                stdout_bytes
            } else {
                Vec::new()
            },
            stdout_digest: Some(stdout_digest),
            stderr_raw: if inline_stderr {
                stderr_bytes
            } else {
                Vec::new()
            },
            stderr_digest: Some(stderr_digest),
            execution_metadata: Some(proto::ExecutedActionMetadata {
                worker: worker_machine_id.to_owned(),
            }),
            output_file_symlinks: Vec::new(),
            output_directory_symlinks: Vec::new(),
            output_symlinks,
        })
    }

    fn lookup_in_tree(
        &self,
        root_tree_id: &ObjectId,
        rel_path: &str,
    ) -> Result<Option<(EntryKind, ObjectId)>, ReapiError> {
        let mut cur_tree_id = *root_tree_id;
        let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Ok(Some((EntryKind::Tree, cur_tree_id)));
        }
        for (idx, comp) in parts.iter().enumerate() {
            let WotObject::Tree(tree) = self.store.get_model_object(&cur_tree_id)? else {
                return Ok(None);
            };
            let Some(entry) = tree.entries.iter().find(|e| e.name == comp.as_bytes()) else {
                return Ok(None);
            };
            let EntryId::Wot(oid) = entry.id else {
                return Ok(None);
            };
            if idx + 1 == parts.len() {
                return Ok(Some((entry.kind, oid)));
            }
            if entry.kind != EntryKind::Tree {
                return Ok(None);
            }
            cur_tree_id = oid;
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_uncovered_output_leaves(
        &self,
        repo: &str,
        tree_id: &ObjectId,
        prefix: &str,
        covered_dirs: &[String],
        inline_files: &BTreeSet<String>,
        output_files: &mut Vec<proto::OutputFile>,
        output_symlinks: &mut Vec<proto::OutputSymlink>,
    ) -> Result<(), ReapiError> {
        let WotObject::Tree(tree) = self.store.get_model_object(tree_id)? else {
            return Ok(());
        };
        for entry in &tree.entries {
            let name = String::from_utf8_lossy(&entry.name);
            let rel = join_rel(prefix, &name);
            if covered_dirs.iter().any(|d| {
                rel == *d || (rel.starts_with(d) && rel.as_bytes().get(d.len()) == Some(&b'/'))
            }) {
                continue;
            }
            let EntryId::Wot(child_id) = entry.id else {
                continue;
            };
            match entry.kind {
                EntryKind::Tree => {
                    self.collect_uncovered_output_leaves(
                        repo,
                        &child_id,
                        &rel,
                        covered_dirs,
                        inline_files,
                        output_files,
                        output_symlinks,
                    )?;
                }
                EntryKind::File | EntryKind::Exec => {
                    let raw = self.read_blob_by_wot_id(&child_id)?;
                    let digest = sha256_digest(&raw);
                    let (sha, _) = parse_reapi_digest(&digest)?;
                    self.record_wot_id(repo, &sha, &child_id)?;
                    let contents = if inline_files.contains(&rel) {
                        raw
                    } else {
                        Vec::new()
                    };
                    output_files.push(proto::OutputFile {
                        path: rel,
                        digest: Some(digest),
                        is_executable: entry.kind == EntryKind::Exec,
                        contents,
                        node_properties: None,
                    });
                }
                EntryKind::Symlink => {
                    let raw = self.read_blob_by_wot_id(&child_id)?;
                    let target = String::from_utf8_lossy(&raw).into_owned();
                    output_symlinks.push(proto::OutputSymlink {
                        path: rel,
                        target,
                        node_properties: None,
                    });
                }
                EntryKind::Conflict | EntryKind::Gitlink => {}
            }
        }
        Ok(())
    }
}

// ── Staged Output Tree Builder ───────────────────────────────────────────────

enum StagedItem {
    Leaf {
        kind: EntryKind,
        id: ObjectId,
        size: u64,
    },
    PrebuiltTree(ObjectId),
    Dir(StagedDir),
}

#[derive(Default)]
struct StagedDir {
    children: BTreeMap<String, StagedItem>,
}

impl StagedDir {
    fn insert(&mut self, rel_path: &str, item: StagedItem) -> Result<(), ReapiError> {
        let parts: Vec<&str> = rel_path.split('/').collect();
        self.insert_parts(&parts, rel_path, item)
    }

    fn insert_parts(
        &mut self,
        parts: &[&str],
        full_path: &str,
        item: StagedItem,
    ) -> Result<(), ReapiError> {
        let Some((first, rest)) = parts.split_first() else {
            return Err(ReapiError::InvalidArgument(format!(
                "empty output path `{full_path}`"
            )));
        };
        if rest.is_empty() {
            if self.children.contains_key(*first) {
                return Err(ReapiError::InvalidArgument(format!(
                    "conflicting duplicate output path `{full_path}`"
                )));
            }
            self.children.insert((*first).to_owned(), item);
            return Ok(());
        }
        let sub = self
            .children
            .entry((*first).to_owned())
            .or_insert_with(|| StagedItem::Dir(StagedDir::default()));
        match sub {
            StagedItem::Dir(d) => d.insert_parts(rest, full_path, item),
            _ => Err(ReapiError::InvalidArgument(format!(
                "output path `{full_path}` collides with non-directory ancestor `{first}`"
            ))),
        }
    }

    fn materialize(&self, store: &dyn StoreBackend) -> Result<ObjectId, ReapiError> {
        let mut entries = Vec::with_capacity(self.children.len());
        for (name, item) in &self.children {
            match item {
                StagedItem::Leaf { kind, id, size } => {
                    entries.push(TreeEntry {
                        name: name.as_bytes().to_vec(),
                        kind: *kind,
                        id: EntryId::Wot(*id),
                        size: *size,
                    });
                }
                StagedItem::PrebuiltTree(tree_id) => {
                    entries.push(TreeEntry {
                        name: name.as_bytes().to_vec(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(*tree_id),
                        size: 0,
                    });
                }
                StagedItem::Dir(sub_dir) => {
                    let sub_id = sub_dir.materialize(store)?;
                    entries.push(TreeEntry {
                        name: name.as_bytes().to_vec(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sub_id),
                        size: 0,
                    });
                }
            }
        }
        let tree = TreeObject::new(entries, None)?;
        Ok(store.put_model_object(&WotObject::Tree(tree))?)
    }
}

// ── Path & Platform Helpers ──────────────────────────────────────────────────

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn validate_single_component(name: &str) -> Result<(), ReapiError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(ReapiError::InvalidArgument(format!(
            "invalid Directory entry name `{name}`"
        )));
    }
    Ok(())
}

fn normalize_rel_cwd(cwd: &str) -> Result<String, ReapiError> {
    let trimmed = cwd.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(String::new());
    }
    validate_repo_path(trimmed).map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
    Ok(trimmed.to_owned())
}

fn normalize_output_path(path: &str) -> Result<String, ReapiError> {
    let stripped = path.strip_prefix("./").unwrap_or(path);
    validate_repo_path(stripped).map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
    Ok(stripped.to_owned())
}

fn default_host_platform() -> Platform {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Platform::MacosAarch64,
        ("linux", "aarch64") => Platform::LinuxAarch64,
        ("windows", "x86_64") => Platform::WindowsX86_64,
        ("windows", "aarch64") => Platform::WindowsAarch64,
        _ => Platform::LinuxX86_64,
    }
}

fn extract_platform_and_tools(
    action_plat: Option<&proto::Platform>,
    cmd_plat: Option<&proto::Platform>,
) -> (Platform, Vec<ToolchainTool>) {
    let mut props = BTreeMap::new();
    if let Some(cp) = cmd_plat {
        for p in &cp.properties {
            props.insert(p.name.clone(), p.value.clone());
        }
    }
    if let Some(ap) = action_plat {
        for p in &ap.properties {
            props.insert(p.name.clone(), p.value.clone());
        }
    }

    let mut resolved = None;
    if let Some(pstr) = props.get("platform").or_else(|| props.get("wot_platform"))
        && let Ok(p) = Platform::parse_str(pstr)
    {
        resolved = Some(p);
    }
    if resolved.is_none() {
        let os = props
            .get("OSFamily")
            .or_else(|| props.get("os"))
            .map(|s| s.to_ascii_lowercase());
        let arch = props
            .get("Arch")
            .or_else(|| props.get("cpu"))
            .or_else(|| props.get("arch"))
            .map(|s| s.to_ascii_lowercase());
        resolved = match (os.as_deref(), arch.as_deref()) {
            (Some("macos" | "darwin"), _) => Some(Platform::MacosAarch64),
            (Some("linux"), Some("aarch64" | "arm64")) => Some(Platform::LinuxAarch64),
            (Some("linux"), _) => Some(Platform::LinuxX86_64),
            (Some("windows"), Some("aarch64" | "arm64")) => Some(Platform::WindowsAarch64),
            (Some("windows"), _) => Some(Platform::WindowsX86_64),
            _ => None,
        };
    }

    let mut tools = Vec::new();
    for (k, v) in props {
        let mut h = blake3::Hasher::new();
        h.update(k.as_bytes());
        h.update(&[0]);
        h.update(v.as_bytes());
        tools.push(ToolchainTool {
            tool_name: format!("{REAPI_PROP_TOOL_PREFIX}{k}"),
            bin_blake3: ObjectId::from_bytes(*h.finalize().as_bytes()),
        });
    }

    (resolved.unwrap_or_else(default_host_platform), tools)
}

// ── Pure-Rust RFC 8032 Ed25519 Signer for `ActionResultCore` (§19.2) ─────────
//
// Produces deterministic RFC 8032 Ed25519 public keys and signatures using `sha2::Sha512`,
// verified at runtime against `wot_model::ActionResultObject::verify_signature` (`ed25519-dalek`
// `verify_strict`).

type GF = [i64; 16];

const GF_0: GF = [0; 16];
const GF_1: GF = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const GF_D: GF = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const GF_D2: GF = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const GF_BX: GF = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const GF_BY: GF = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];
const ED25519_L: [i64; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn gf_car(o: &mut GF) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn gf_add(a: &GF, b: &GF) -> GF {
    let mut o = GF_0;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &GF, b: &GF) -> GF {
    let mut o = GF_0;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &GF, b: &GF) -> GF {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = GF_0;
    o.copy_from_slice(&t[..16]);
    gf_car(&mut o);
    gf_car(&mut o);
    o
}

fn gf_sq(a: &GF) -> GF {
    gf_mul(a, a)
}

fn gf_inv(a: &GF) -> GF {
    let mut c = *a;
    for i in (0..=253).rev() {
        c = gf_sq(&c);
        if i != 2 && i != 4 {
            c = gf_mul(&c, a);
        }
    }
    c
}

fn gf_pack(n: &GF) -> [u8; 32] {
    let mut t = *n;
    gf_car(&mut t);
    gf_car(&mut t);
    gf_car(&mut t);
    let mut m = GF_0;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        let mask = -(1 - b);
        for i in 0..16 {
            t[i] ^= mask & (t[i] ^ m[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

#[derive(Clone, Copy)]
struct ExtPoint([GF; 4]);

fn pt_add(p: &mut ExtPoint, q: &ExtPoint) {
    let a = gf_mul(&gf_sub(&p.0[1], &p.0[0]), &gf_sub(&q.0[1], &q.0[0]));
    let b = gf_mul(&gf_add(&p.0[1], &p.0[0]), &gf_add(&q.0[1], &q.0[0]));
    let c = gf_mul(&gf_mul(&p.0[3], &q.0[3]), &GF_D2);
    let d = gf_mul(&p.0[2], &gf_add(&q.0[2], &q.0[2]));
    let e = gf_sub(&b, &a);
    let f = gf_sub(&d, &c);
    let g = gf_add(&d, &c);
    let h = gf_add(&b, &a);
    p.0[0] = gf_mul(&e, &f);
    p.0[1] = gf_mul(&h, &g);
    p.0[2] = gf_mul(&g, &f);
    p.0[3] = gf_mul(&e, &h);
}

fn scalar_base_pack(s: &[u8; 32]) -> [u8; 32] {
    let mut q = ExtPoint([GF_0, GF_1, GF_1, GF_0]);
    let mut p = ExtPoint([GF_BX, GF_BY, GF_1, gf_mul(&GF_BX, &GF_BY)]);
    for i in 0..=255 {
        let bit = (s[i >> 3] >> (i & 7)) & 1;
        if bit == 1 {
            pt_add(&mut q, &p);
        }
        let p_copy = p;
        pt_add(&mut p, &p_copy);
    }
    let zi = gf_inv(&q.0[2]);
    let tx = gf_pack(&gf_mul(&q.0[0], &zi));
    let mut ty = gf_pack(&gf_mul(&q.0[1], &zi));
    ty[31] ^= (tx[0] & 1) << 7;
    ty
}

fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..64).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * ED25519_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * ED25519_L[j];
        carry = x[j] >> 8;
        x[j] &= 0xff;
    }
    for j in 0..32 {
        x[j] -= carry * ED25519_L[j];
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        out[i] = (x[i] & 0xff) as u8;
    }
    let _ = GF_D; // keep constant referenced cleanly
    out
}

/// Derive the 32-byte RFC 8032 Ed25519 verifying public key from a 32-byte machine signing seed.
#[must_use]
pub fn ed25519_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let d: [u8; 64] = Sha512::digest(seed).into();
    let mut a = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    a[0] &= 248;
    a[31] = (a[31] & 127) | 64;
    scalar_base_pack(&a)
}

/// Sign raw `message` bytes with a 32-byte RFC 8032 Ed25519 seed, returning `(pubkey, signature)`.
#[must_use]
pub fn ed25519_sign_with_seed(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let d: [u8; 64] = Sha512::digest(seed).into();
    let mut a = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    a[0] &= 248;
    a[31] = (a[31] & 127) | 64;
    let pubkey = scalar_base_pack(&a);

    let mut r_hasher = Sha512::new();
    r_hasher.update(&d[32..64]);
    r_hasher.update(message);
    let r_digest: [u8; 64] = r_hasher.finalize().into();
    let mut r_wide = [0i64; 64];
    for i in 0..64 {
        r_wide[i] = i64::from(r_digest[i]);
    }
    let r_scalar = mod_l(&mut r_wide);
    let r_point = scalar_base_pack(&r_scalar);

    let mut k_hasher = Sha512::new();
    k_hasher.update(r_point);
    k_hasher.update(pubkey);
    k_hasher.update(message);
    let k_digest: [u8; 64] = k_hasher.finalize().into();
    let mut k_wide = [0i64; 64];
    for i in 0..64 {
        k_wide[i] = i64::from(k_digest[i]);
    }
    let k_scalar = mod_l(&mut k_wide);

    let mut s_wide = [0i64; 64];
    for i in 0..32 {
        s_wide[i] = i64::from(r_scalar[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            s_wide[i + j] += i64::from(k_scalar[i]) * i64::from(a[j]);
        }
    }
    let s_scalar = mod_l(&mut s_wide);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_point);
    sig[32..].copy_from_slice(&s_scalar);
    (pubkey, sig)
}

/// Sign a Wot [`ActionResultCore`] with a 32-byte machine Ed25519 seed and verify it with
/// [`ActionResultObject::verify_signature`] (`ed25519-dalek` strict check).
pub fn sign_action_result_core(
    core: &ActionResultCore,
    signing_seed: &[u8; 32],
    duration_ms: u64,
) -> Result<(ActionResultObject, ActionResultProvenance), ReapiError> {
    let payload = core.signing_payload()?;
    let (executor_pubkey, ed25519_sig) = ed25519_sign_with_seed(signing_seed, &payload);
    let ar = ActionResultObject {
        core: core.clone(),
        executor_pubkey,
        ed25519_sig,
        duration_ms,
    };
    ar.verify_signature()?;
    let prov = ActionResultProvenance {
        executor_pubkey,
        ed25519_sig,
        produced_ns: core.produced_ns,
        duration_ms,
    };
    Ok((ar, prov))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_signer_matches_golden_action_result_vector() {
        let seed = [0x42u8; 32];
        let pk = ed25519_pubkey_from_seed(&seed);
        assert_eq!(
            hex::encode(pk),
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
        );

        let core = ActionResultCore {
            action_id: "blake3:377a5e84c9b9ff5c69b81b16754197a90fb1da3eb161e53736df1588efa3c4fa"
                .parse()
                .unwrap(),
            exit_code: 0,
            stdout: "blake3:ee3dd7c0954914503e213b5e627052ef138ab4e18c572e92beebd88cd4f0dff1"
                .parse()
                .unwrap(),
            stderr: "blake3:0d44f862943ebe48337c29b8f156632f7bd85286892ee7037449daaf684bd728"
                .parse()
                .unwrap(),
            output_tree: "blake3:c89e85ddff5f52306f1a2206411157c765160f946107fe1ecaf8db2ae9adbd8d"
                .parse()
                .unwrap(),
            diagnostics: Some(
                "blake3:49917dc84ec47a17432b09c9b6095b144d11758603a9713e4e4c6ead41e41e22"
                    .parse()
                    .unwrap(),
            ),
            produced_ns: 1_734_000_010_000_000_000,
        };
        let (ar, _) = sign_action_result_core(&core, &seed, 1450).unwrap();
        assert_eq!(
            hex::encode(ar.ed25519_sig),
            "f8bd4d9d2185f7e9400e8a44aa040741b65dc1b6c5fe12ea090fe6d13f17f47aae5bb67c1c2894948946df6e3ddf8194e1bf2e10c9be88a20cc80ceba5f6a008"
        );
        assert_eq!(
            ar.object_id().unwrap().to_string(),
            "blake3:7dc724b7c714a2408b7c6268ce03de11e75a1bc913ef0fc12b1f27f5af80cfef"
        );
    }
}
