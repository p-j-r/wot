//! `KvPartition::ReapiDigestMap` (`repo_len_u16 | repo | sha256(32) -> blake3_raw(32)`),
//! REAPI v2 <-> Wot object translation (`BlobObject`, `TreeObject`, `ActionObject`,
//! `ActionResultObject`), `acl_domain_hash` isolation, and `sign_results` provenance
//! verification (Plan v7 §§10, 19.2, 20.1, 22.2 item 10, 23 G8, 24.2 G8).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use prost::Message;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tonic::Status;
use tonic::metadata::MetadataMap;
use wot_model::{
    ActionEnvVar, ActionKind, ActionObject, ActionResultCore, ActionResultObject, BlobObject,
    CHUNK_MIN_BYTES, EntryId, EntryKind, MAX_BLOB_BYTES, ObjectError, Platform,
    ProtectedPathMatcher, SessionContext, ToolchainSpec, ToolchainTool, TreeEntry, TreeObject,
    WotObject, chunk_blob_bytes, validate_repo_path, validate_symlink_target,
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
/// Marker `ToolchainTool` preserving REAPI `Command.output_node_properties` in `toolchain_id`.
const REAPI_OUTNODEPROP_TOOL_PREFIX: &str = "__reapi_outnodeprop__:";
/// Node property names supported in `Command.output_node_properties` and `NodeProperties`.
pub const SUPPORTED_NODE_PROPERTIES: &[&str] = &["mtime", "unix_mode"];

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
///
/// Fails closed if an `authorization` or `x-wot-token` header is present but empty or uses a
/// non-Bearer scheme.
pub fn extract_bearer_token(meta: &MetadataMap) -> Result<Option<String>, ReapiError> {
    if let Some(v) = meta.get("x-wot-token") {
        let s = v
            .to_str()
            .map_err(|_| ReapiError::Unauthenticated("non-ASCII x-wot-token header".into()))?
            .trim();
        if s.is_empty() {
            return Err(ReapiError::Unauthenticated(
                "empty x-wot-token header".into(),
            ));
        }
        return Ok(Some(s.to_owned()));
    }
    if let Some(v) = meta.get("authorization") {
        let s = v
            .to_str()
            .map_err(|_| ReapiError::Unauthenticated("non-ASCII authorization header".into()))?
            .trim();
        let (scheme, rest) = s.split_once(char::is_whitespace).ok_or_else(|| {
            ReapiError::Unauthenticated("authorization header must use Bearer scheme".into())
        })?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(ReapiError::Unauthenticated(
                "authorization header must use Bearer scheme".into(),
            ));
        }
        let tok = rest.trim();
        if tok.is_empty() {
            return Err(ReapiError::Unauthenticated("empty Bearer token".into()));
        }
        return Ok(Some(tok.to_owned()));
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
    let repo = if instance_name.is_empty() {
        default_repo
    } else {
        instance_name
    };
    validate_repo_id(repo)?;
    Ok(repo.to_owned())
}

/// Validate that `repo` satisfies [`wot_model::validate_repo_id`] (`^[A-Za-z0-9._-]{1,128}$`).
pub fn validate_repo_id(repo: &str) -> Result<(), ReapiError> {
    wot_model::validate_repo_id(repo).map_err(|e| ReapiError::InvalidArgument(e.to_string()))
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
    action_hits: AtomicU64,
    action_misses: AtomicU64,
}

/// `GetActionResult` totals since the store was opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActionCacheStats {
    /// Requests answered with a cached result.
    pub hits: u64,
    /// Permitted requests without a usable cached result.
    pub misses: u64,
}

impl ReapiDigestStore {
    /// Construct a `ReapiDigestStore` over any [`StoreBackend`] and [`VcsConfig`].
    #[must_use]
    pub fn new(store: Arc<dyn StoreBackend>, cfg: VcsConfig) -> Self {
        Self {
            store,
            cfg: Mutex::new(cfg),
            last_ts: AtomicI64::new(0),
            action_hits: AtomicU64::new(0),
            action_misses: AtomicU64::new(0),
        }
    }

    /// `GetActionResult` hit and miss totals.
    #[must_use]
    pub fn action_cache_stats(&self) -> ActionCacheStats {
        ActionCacheStats {
            hits: self.action_hits.load(Ordering::Relaxed),
            misses: self.action_misses.load(Ordering::Relaxed),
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

    // ── Auth & Repository ACL Enforcement (`BN-05`) ─────────────────────────

    /// Authenticate a required Bearer token via `KvPrincipalDirectory::resolve_token`.
    pub fn authenticate_token(&self, caller_token: Option<&str>) -> Result<SessionContext, ReapiError> {
        let tok = caller_token.ok_or_else(|| {
            ReapiError::Unauthenticated("missing Bearer session token".into())
        })?;
        let now_ns = self.monotonic_now_ns();
        let dir = KvPrincipalDirectory::new(&*self.store);
        Ok(dir.resolve_token(tok, now_ns)?)
    }

    /// Enforce repository-level CAS / ByteStream read access for an authenticated session.
    pub fn authorize_repo_read(
        &self,
        repo: &str,
        session: &SessionContext,
    ) -> Result<(), ReapiError> {
        validate_repo_id(repo)?;
        let cfg = self.config();
        if !cfg.acls.can_session_read(repo, session, "") {
            return Err(ReapiError::PermissionDenied(format!(
                "principal `{}` lacks read access to repository `{repo}`",
                session.user_id
            )));
        }
        Ok(())
    }

    /// Enforce repository-level CAS / ByteStream write access for an authenticated session.
    pub fn authorize_repo_write(
        &self,
        repo: &str,
        session: &SessionContext,
    ) -> Result<(), ReapiError> {
        validate_repo_id(repo)?;
        let cfg = self.config();
        let protected = ProtectedPathMatcher::default();
        if !cfg.acls.can_session_write(repo, session, "", &protected) {
            return Err(ReapiError::PermissionDenied(format!(
                "principal `{}` lacks write access to repository `{repo}`",
                session.user_id
            )));
        }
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
                let cap = usize::try_from(total_size).map_err(|_| {
                    ReapiError::ResourceExhausted(format!(
                        "chunked blob {blob_id} size {total_size} exceeds address space"
                    ))
                })?;
                let mut out = Vec::with_capacity(cap);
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

    fn verify_cas_blob_present(
        &self,
        repo: &str,
        digest: &proto::Digest,
        expected_id: Option<&ObjectId>,
        persist_empty: bool,
        label: &str,
    ) -> Result<ObjectId, ReapiError> {
        let (sha, size) = parse_reapi_digest(digest)?;
        if size == 0 && sha == EMPTY_SHA256_BYTES {
            let empty_id = if persist_empty {
                self.store_raw_blob(&[])?
            } else {
                let id = empty_blob_id()?;
                if self.store.is_purged(&id)? {
                    return Err(ReapiError::PermissionDenied(format!(
                        "object {id} has been purged"
                    )));
                }
                id
            };
            if let Some(exp) = expected_id
                && *exp != empty_id
            {
                return Err(ReapiError::InvalidArgument(format!(
                    "{label} empty blob id mismatch: expected {exp}, got {empty_id}"
                )));
            }
            return Ok(empty_id);
        }
        let id = self.lookup_wot_id(repo, &sha)?.ok_or_else(|| {
            ReapiError::NotFound(format!(
                "missing {label} blob {}/{} in CAS",
                digest.hash, digest.size_bytes
            ))
        })?;
        if let Some(exp) = expected_id
            && id != *exp
        {
            return Err(ReapiError::NotFound(format!(
                "{label} CAS digest map points to {id}, expected {exp}"
            )));
        }
        match self.store.get_model_object(&id)? {
            WotObject::Blob(b) if b.total_size() == size => Ok(id),
            WotObject::Blob(b) => Err(ReapiError::InvalidArgument(format!(
                "{label} size {} != stored blob size {}",
                size,
                b.total_size()
            ))),
            other => Err(ReapiError::InvalidArgument(format!(
                "{label} digest maps to {:?}, expected Blob",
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

    /// Check whether a CAS `BlobObject` for `digest` exists, matches size, and is unpurged.
    ///
    /// Strictly read-only: never mutates `store` or `ReapiDigestMap`.
    pub fn has_blob(&self, repo: &str, digest: &proto::Digest) -> Result<bool, ReapiError> {
        let (sha, size) = parse_reapi_digest(digest)?;
        if size == 0 && sha == EMPTY_SHA256_BYTES {
            let empty_id = empty_blob_id()?;
            return Ok(!self.store.is_purged(&empty_id)?);
        }
        let Some(id) = self.lookup_wot_id(repo, &sha)? else {
            return Ok(false);
        };
        if self.store.is_purged(&id)? {
            return Ok(false);
        }
        match self.store.get_model_object(&id) {
            Ok(WotObject::Blob(b)) => Ok(b.total_size() == size),
            Ok(_) | Err(StoreError::NotFound(_) | StoreError::Purged(_)) => Ok(false),
            Err(e) => Err(ReapiError::Store(e)),
        }
    }

    /// Read and SHA-256-verify CAS bytes for `digest` in $O(1)$ from `BlobObject`.
    ///
    /// Strictly read-only: never mutates `store` or `ReapiDigestMap`.
    pub fn get_blob_verified(
        &self,
        repo: &str,
        digest: &proto::Digest,
    ) -> Result<Option<Vec<u8>>, ReapiError> {
        let (sha, size) = parse_reapi_digest(digest)?;
        if size == 0 && sha == EMPTY_SHA256_BYTES {
            let empty_id = empty_blob_id()?;
            if self.store.is_purged(&empty_id)? {
                return Err(ReapiError::PermissionDenied(format!(
                    "object {empty_id} has been purged"
                )));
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

    /// Export a Wot `TreeObject` hierarchy in a single post-order DFS pass, storing each
    /// serialized `Directory` proto as a small `BlobObject` in CAS + `ReapiDigestMap` for
    /// $O(1)$ verified reads (`TRIZ #6`).
    pub fn export_tree_bottom_up(
        &self,
        repo: &str,
        tree_id: &ObjectId,
    ) -> Result<(proto::Digest, proto::Tree), ReapiError> {
        self.export_tree_bottom_up_with_opts(
            repo,
            tree_id,
            &OutputNodePropsConfig::default(),
            true,
            false,
        )
    }

    /// Export a Wot `TreeObject` hierarchy to REAPI `proto::Tree` + `Directory` `BlobObject`s.
    pub fn export_wot_tree(
        &self,
        repo: &str,
        tree_id: &ObjectId,
    ) -> Result<(proto::Digest, proto::Tree), ReapiError> {
        self.export_tree_bottom_up(repo, tree_id)
    }

    fn export_tree_bottom_up_with_opts(
        &self,
        repo: &str,
        tree_id: &ObjectId,
        node_props: &OutputNodePropsConfig,
        persist: bool,
        verify_cas: bool,
    ) -> Result<(proto::Digest, proto::Tree), ReapiError> {
        let mut dir_memo: HashMap<ObjectId, (proto::Directory, proto::Digest)> = HashMap::new();
        let mut blob_memo: HashMap<ObjectId, proto::Digest> = HashMap::new();
        let mut seen_children: HashSet<String> = HashSet::new();
        let mut active_stack: HashSet<ObjectId> = HashSet::new();
        let mut post_order_children: Vec<proto::Directory> = Vec::new();

        let (root_dir, root_digest) = self.export_tree_bottom_up_inner(
            repo,
            tree_id,
            true,
            node_props,
            persist,
            verify_cas,
            &mut dir_memo,
            &mut blob_memo,
            &mut seen_children,
            &mut active_stack,
            &mut post_order_children,
        )?;

        // Reverse post-order finishing list produces topological parent-before-child order.
        post_order_children.reverse();
        Ok((
            root_digest,
            proto::Tree {
                root: Some(root_dir),
                children: post_order_children,
            },
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn export_tree_bottom_up_inner(
        &self,
        repo: &str,
        tree_id: &ObjectId,
        is_root: bool,
        node_props: &OutputNodePropsConfig,
        persist: bool,
        verify_cas: bool,
        dir_memo: &mut HashMap<ObjectId, (proto::Directory, proto::Digest)>,
        blob_memo: &mut HashMap<ObjectId, proto::Digest>,
        seen_children: &mut HashSet<String>,
        active_stack: &mut HashSet<ObjectId>,
        post_order_children: &mut Vec<proto::Directory>,
    ) -> Result<(proto::Directory, proto::Digest), ReapiError> {
        if let Some(cached) = dir_memo.get(tree_id) {
            return Ok(cached.clone());
        }
        if !active_stack.insert(*tree_id) {
            return Err(ReapiError::InvalidArgument(format!(
                "cycle detected in Wot TreeObject graph at {tree_id}"
            )));
        }

        let res = (|| -> Result<(proto::Directory, proto::Digest), ReapiError> {
            let WotObject::Tree(tree) = self.store.get_model_object(tree_id)? else {
                return Err(ReapiError::InvalidArgument(format!(
                    "expected TreeObject at {tree_id}"
                )));
            };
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
                        let digest = if let Some(cached) = blob_memo.get(&child_id) {
                            cached.clone()
                        } else {
                            let raw = self.read_blob_by_wot_id(&child_id)?;
                            if raw.len() as u64 != entry.size {
                                return Err(ReapiError::InvalidArgument(format!(
                                    "TreeEntry `{name}` size {} != blob size {}",
                                    entry.size,
                                    raw.len()
                                )));
                            }
                            let d = sha256_digest(&raw);
                            if persist {
                                let (sha, _) = parse_reapi_digest(&d)?;
                                self.record_wot_id(repo, &sha, &child_id)?;
                            } else if verify_cas {
                                let _ = self.verify_cas_blob_present(
                                    repo,
                                    &d,
                                    Some(&child_id),
                                    false,
                                    &format!("FileNode `{name}`"),
                                )?;
                            }
                            blob_memo.insert(child_id, d.clone());
                            d
                        };
                        let is_exec = entry.kind == EntryKind::Exec;
                        files.push(proto::FileNode {
                            name,
                            digest: Some(digest),
                            is_executable: is_exec,
                            node_properties: node_props.for_mode(if is_exec { 0o755 } else { 0o644 }),
                        });
                    }
                    EntryKind::Symlink => {
                        let raw = self.read_blob_by_wot_id(&child_id)?;
                        if raw.len() as u64 != entry.size {
                            return Err(ReapiError::InvalidArgument(format!(
                                "Symlink TreeEntry `{name}` size {} != blob size {}",
                                entry.size,
                                raw.len()
                            )));
                        }
                        let target = String::from_utf8(raw).map_err(|_| {
                            ReapiError::InvalidArgument("non-UTF-8 symlink target".into())
                        })?;
                        symlinks.push(proto::SymlinkNode {
                            name,
                            target,
                            node_properties: node_props.for_mode(0o777),
                        });
                    }
                    EntryKind::Tree => {
                        let (_sub_dir, sub_digest) = self.export_tree_bottom_up_inner(
                            repo,
                            &child_id,
                            false,
                            node_props,
                            persist,
                            verify_cas,
                            dir_memo,
                            blob_memo,
                            seen_children,
                            active_stack,
                            post_order_children,
                        )?;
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

            let dir = proto::Directory {
                files,
                directories,
                symlinks,
                node_properties: node_props.for_mode(0o755),
            };
            let dir_bytes = dir.encode_to_vec();
            let dir_digest = sha256_digest(&dir_bytes);
            if persist {
                let _ = self.put_blob_verified(repo, &dir_digest, &dir_bytes)?;
            } else if verify_cas {
                let _ = self.verify_cas_blob_present(
                    repo,
                    &dir_digest,
                    None,
                    false,
                    "OutputDirectory node",
                )?;
            }

            dir_memo.insert(*tree_id, (dir.clone(), dir_digest.clone()));
            if !is_root && seen_children.insert(dir_digest.hash.clone()) {
                post_order_children.push(dir.clone());
            }
            Ok((dir, dir_digest))
        })();

        active_stack.remove(tree_id);
        res
    }

    /// Import a REAPI `Directory` hierarchy from CAS into Wot `TreeObject`s, returning
    /// `(root_tree_id, sorted_relative_paths)`.
    pub fn import_directory_tree(
        &self,
        repo: &str,
        root_digest: &proto::Digest,
    ) -> Result<(ObjectId, Vec<String>), ReapiError> {
        let (tree_id, _total_bytes, paths) =
            self.import_directory_tree_with_mode(repo, root_digest, true)?;
        Ok((tree_id, paths))
    }

    fn import_directory_tree_with_mode(
        &self,
        repo: &str,
        root_digest: &proto::Digest,
        persist: bool,
    ) -> Result<(ObjectId, u64, Vec<String>), ReapiError> {
        let mut paths = BTreeSet::new();
        let mut stack = HashSet::new();
        let (tree_id, total_bytes) = self.import_directory_recursive(
            repo,
            root_digest,
            "",
            &mut stack,
            &mut paths,
            persist,
        )?;
        Ok((tree_id, total_bytes, paths.into_iter().collect()))
    }

    fn import_directory_recursive(
        &self,
        repo: &str,
        dir_digest: &proto::Digest,
        prefix: &str,
        active_ancestors: &mut HashSet<[u8; 32]>,
        paths: &mut BTreeSet<String>,
        persist: bool,
    ) -> Result<(ObjectId, u64), ReapiError> {
        let (dir_sha, _) = parse_reapi_digest(dir_digest)?;
        if !active_ancestors.insert(dir_sha) {
            return Err(ReapiError::InvalidArgument(format!(
                "cycle detected in REAPI Directory graph at {}",
                dir_digest.hash
            )));
        }

        let res = (|| -> Result<(ObjectId, u64), ReapiError> {
            let raw_bytes = self.get_blob_verified(repo, dir_digest)?.ok_or_else(|| {
                ReapiError::NotFound(format!(
                    "missing REAPI Directory blob {}/{}",
                    dir_digest.hash, dir_digest.size_bytes
                ))
            })?;
            let dir = proto::Directory::decode(raw_bytes.as_slice())?;
            let mut entries =
                Vec::with_capacity(dir.files.len() + dir.directories.len() + dir.symlinks.len());
            let mut total_bytes = 0u64;

            for file in &dir.files {
                validate_single_component(&file.name)?;
                let rel_path = join_rel(prefix, &file.name);
                validate_repo_path(&rel_path)
                    .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
                if let Some(np) = &file.node_properties {
                    validate_node_properties(np)?;
                }
                let fd = file.digest.as_ref().ok_or_else(|| {
                    ReapiError::InvalidArgument(format!("FileNode `{rel_path}` missing digest"))
                })?;
                let (_, f_size) = parse_reapi_digest(fd)?;
                let blob_id = self.verify_cas_blob_present(
                    repo,
                    fd,
                    None,
                    persist,
                    &format!("FileNode `{rel_path}`"),
                )?;
                let is_exec = file.is_executable || node_props_has_exec(file.node_properties.as_ref());
                total_bytes = total_bytes
                    .checked_add(f_size)
                    .ok_or_else(|| ReapiError::ResourceExhausted("tree byte size overflow".into()))?;
                paths.insert(rel_path);
                entries.push(TreeEntry {
                    name: file.name.as_bytes().to_vec(),
                    kind: if is_exec {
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
                if let Some(np) = &sym.node_properties {
                    validate_node_properties(np)?;
                }
                let sym_blob_id = if persist {
                    self.store_raw_blob(sym.target.as_bytes())?
                } else {
                    compute_blob_id(sym.target.as_bytes())?
                };
                let sym_size = sym.target.len() as u64;
                total_bytes = total_bytes
                    .checked_add(sym_size)
                    .ok_or_else(|| ReapiError::ResourceExhausted("tree byte size overflow".into()))?;
                paths.insert(rel_path);
                entries.push(TreeEntry {
                    name: sym.name.as_bytes().to_vec(),
                    kind: EntryKind::Symlink,
                    id: EntryId::Wot(sym_blob_id),
                    size: sym_size,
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
                let (sub_tree_id, sub_total) = self.import_directory_recursive(
                    repo,
                    sd,
                    &rel_path,
                    active_ancestors,
                    paths,
                    persist,
                )?;
                total_bytes = total_bytes
                    .checked_add(sub_total)
                    .ok_or_else(|| ReapiError::ResourceExhausted("tree byte size overflow".into()))?;
                entries.push(TreeEntry {
                    name: sub.name.as_bytes().to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(sub_tree_id),
                    size: sub_total,
                });
            }

            let tree_obj = TreeObject::new(entries, None)?;
            let tree_id = if persist {
                self.store.put_model_object(&WotObject::Tree(tree_obj))?
            } else {
                tree_obj.object_id()?
            };

            Ok((tree_id, total_bytes))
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
                {
                    match self.get_blob_verified(repo, cd) {
                        Ok(Some(cbytes)) => {
                            if let Ok(cdir) = proto::Directory::decode(cbytes.as_slice()) {
                                queue.push_back(cdir);
                            }
                        }
                        Err(e @ ReapiError::PermissionDenied(_)) => return Err(e),
                        _ => {}
                    }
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
        self.import_action_with_persist(repo, action_digest, true)
    }

    fn import_action_with_persist(
        &self,
        repo: &str,
        action_digest: &proto::Digest,
        persist: bool,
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
        let (input_root_id, _input_total_bytes, input_paths) =
            self.import_directory_tree_with_mode(repo, input_digest, persist)?;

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

        for prop in &reapi_command.output_node_properties {
            if !SUPPORTED_NODE_PROPERTIES.contains(&prop.as_str()) {
                return Err(ReapiError::InvalidArgument(format!(
                    "unsupported Command.output_node_properties entry `{prop}`"
                )));
            }
            tools.push(ToolchainTool {
                tool_name: format!("{REAPI_OUTNODEPROP_TOOL_PREFIX}{prop}"),
                bin_blake3: ObjectId::hash_bytes(prop.as_bytes()),
            });
        }

        let mut declared_set = BTreeSet::new();
        let mut declared_output_dirs = BTreeSet::new();
        for p in &reapi_command.output_paths {
            let np = normalize_output_dir_path(p)?;
            declared_set.insert(np);
        }
        for p in &reapi_command.output_files {
            let np = normalize_output_path(p)?;
            declared_set.insert(np);
        }
        for p in &reapi_command.output_directories {
            let np = normalize_output_dir_path(p)?;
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
        let wot_action_id = if persist {
            self.store.put_model_object(&WotObject::Action(action_obj.clone()))?
        } else {
            action_obj.object_id()?
        };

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
                if !raw.is_empty() {
                    self.put_blob_verified(repo, d, raw)
                } else {
                    self.verify_cas_blob_present(repo, d, None, true, label)
                }
            }
            None => Ok(self.put_blob(repo, raw)?.1),
        }
    }

    fn import_output_directory(
        &self,
        repo: &str,
        od: &proto::OutputDirectory,
    ) -> Result<(ObjectId, u64), ReapiError> {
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
            if let Some(rd) = &od.root_directory_digest {
                let (expected_sha, expected_size) = parse_reapi_digest(rd)?;
                let (actual_sha, actual_size) = parse_reapi_digest(&root_digest)?;
                if actual_sha != expected_sha || actual_size != expected_size {
                    return Err(ReapiError::DigestMismatch {
                        expected_hash: rd.hash.to_ascii_lowercase(),
                        expected_size: rd.size_bytes,
                        actual_hash: root_digest.hash,
                        actual_size: root_digest.size_bytes,
                    });
                }
            }
            let (tree_id, total_bytes, _) =
                self.import_directory_tree_with_mode(repo, &root_digest, true)?;
            return Ok((tree_id, total_bytes));
        }
        if let Some(rd) = &od.root_directory_digest {
            let (tree_id, total_bytes, _) =
                self.import_directory_tree_with_mode(repo, rd, true)?;
            return Ok((tree_id, total_bytes));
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
        let mut root_od_tree: Option<ObjectId> = None;

        for od in &reapi_result.output_directories {
            let norm = normalize_output_dir_path(&od.path)?;
            let (sub_tree_id, sub_total) = self.import_output_directory(repo, od)?;
            if norm.is_empty() {
                if root_od_tree.is_some() {
                    return Err(ReapiError::InvalidArgument(
                        "duplicate root OutputDirectory ``".into(),
                    ));
                }
                root_od_tree = Some(sub_tree_id);
            } else {
                root_node.insert(
                    &*self.store,
                    &norm,
                    StagedItem::PrebuiltTree(sub_tree_id, sub_total),
                )?;
            }
        }

        if let Some(root_tid) = root_od_tree {
            if reapi_result.output_files.is_empty()
                && reapi_result.output_symlinks.is_empty()
                && reapi_result.output_file_symlinks.is_empty()
                && reapi_result.output_directory_symlinks.is_empty()
                && root_node.children.is_empty()
            {
                return Ok(root_tid);
            }
            root_node.seed_from_tree(&*self.store, &root_tid)?;
        }

        for of in &reapi_result.output_files {
            let norm = normalize_output_path(&of.path)?;
            if let Some(np) = &of.node_properties {
                validate_node_properties(np)?;
            }
            let (blob_id, size) = match &of.digest {
                Some(d) => {
                    let (_, sz) = parse_reapi_digest(d)?;
                    let id = if !of.contents.is_empty() {
                        self.put_blob_verified(repo, d, &of.contents)?
                    } else {
                        self.verify_cas_blob_present(
                            repo,
                            d,
                            None,
                            true,
                            &format!("OutputFile `{norm}`"),
                        )?
                    };
                    (id, sz)
                }
                None => {
                    let (_, id) = self.put_blob(repo, &of.contents)?;
                    (id, of.contents.len() as u64)
                }
            };
            let is_exec = of.is_executable || node_props_has_exec(of.node_properties.as_ref());
            let kind = if is_exec {
                EntryKind::Exec
            } else {
                EntryKind::File
            };
            root_node.insert(
                &*self.store,
                &norm,
                StagedItem::Leaf {
                    kind,
                    id: blob_id,
                    size,
                },
            )?;
        }

        for sym in reapi_result
            .output_symlinks
            .iter()
            .chain(reapi_result.output_file_symlinks.iter())
            .chain(reapi_result.output_directory_symlinks.iter())
        {
            let norm = normalize_output_path(&sym.path)?;
            if let Some(np) = &sym.node_properties {
                validate_node_properties(np)?;
            }
            validate_symlink_target(&norm, sym.target.as_bytes())
                .map_err(|e| ReapiError::InvalidArgument(e.to_string()))?;
            let (_, sym_id) = self.put_blob(repo, sym.target.as_bytes())?;
            root_node.insert(
                &*self.store,
                &norm,
                StagedItem::Leaf {
                    kind: EntryKind::Symlink,
                    id: sym_id,
                    size: sym.target.len() as u64,
                },
            )?;
        }

        let (root_id, _total) = root_node.materialize(&*self.store)?;
        Ok(root_id)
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
            true,
            false,
        )?;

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

    /// Look up a cached REAPI `ActionResult` respecting `do_not_cache`, `acl_domain_hash`,
    /// caller `input_root` read permissions, active `sign_results` machine status, and CAS
    /// output existence/size verification without mutating `store` or `ReapiDigestMap`.
    pub fn get_action_result(
        &self,
        repo: &str,
        caller_token: Option<&str>,
        req: &proto::GetActionResultRequest,
    ) -> Result<Option<proto::ActionResult>, ReapiError> {
        let found = self.lookup_action_result(repo, caller_token, req)?;
        let counter = if found.is_some() { &self.action_hits } else { &self.action_misses };
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(found)
    }

    fn lookup_action_result(
        &self,
        repo: &str,
        caller_token: Option<&str>,
        req: &proto::GetActionResultRequest,
    ) -> Result<Option<proto::ActionResult>, ReapiError> {
        let action_digest = req
            .action_digest
            .as_ref()
            .ok_or_else(|| ReapiError::InvalidArgument("missing action_digest".into()))?;
        let imported = match self.import_action_with_persist(repo, action_digest, false) {
            Ok(imp) => imp,
            Err(ReapiError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let acl_domain_hash =
            self.resolve_acl_and_check_read(repo, caller_token, &imported.input_paths)?;

        if imported.reapi_action.do_not_cache {
            return Ok(None);
        }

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

        let inline_files: BTreeSet<String> = req
            .inline_output_files
            .iter()
            .filter_map(|p| normalize_output_path(p).ok())
            .collect();
        let out = match self.reconstruct_reapi_action_result(
            repo,
            &imported,
            &ar,
            &machine_id,
            req.inline_stdout,
            req.inline_stderr,
            &inline_files,
            false,
            true,
        ) {
            Ok(res) => res,
            Err(
                ReapiError::NotFound(_)
                | ReapiError::PermissionDenied(_)
                | ReapiError::DigestMismatch { .. }
                | ReapiError::InvalidArgument(_)
                | ReapiError::Store(StoreError::NotFound(_) | StoreError::Purged(_)),
            ) => {
                self.drop_stale_cache_row(
                    &cache_key,
                    &entry,
                    &imported.wot_action_id,
                    &acl_domain_hash,
                )?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };

        // Touch LRU timestamp after verifying cached outputs exist in CAS.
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
        persist: bool,
        verify_cas: bool,
    ) -> Result<proto::ActionResult, ReapiError> {
        let stdout_bytes = self.read_blob_by_wot_id(&ar.core.stdout)?;
        let stdout_digest = sha256_digest(&stdout_bytes);
        if persist {
            let (out_sha, _) = parse_reapi_digest(&stdout_digest)?;
            self.record_wot_id(repo, &out_sha, &ar.core.stdout)?;
        } else if verify_cas {
            let _ = self.verify_cas_blob_present(
                repo,
                &stdout_digest,
                Some(&ar.core.stdout),
                false,
                "stdout",
            )?;
        }

        let stderr_bytes = self.read_blob_by_wot_id(&ar.core.stderr)?;
        let stderr_digest = sha256_digest(&stderr_bytes);
        if persist {
            let (err_sha, _) = parse_reapi_digest(&stderr_digest)?;
            self.record_wot_id(repo, &err_sha, &ar.core.stderr)?;
        } else if verify_cas {
            let _ = self.verify_cas_blob_present(
                repo,
                &stderr_digest,
                Some(&ar.core.stderr),
                false,
                "stderr",
            )?;
        }

        let node_props = OutputNodePropsConfig::from_command_and_ns(
            &imported.reapi_command,
            ar.core.produced_ns,
        );

        let mut output_files = Vec::new();
        let mut output_symlinks = Vec::new();
        let mut output_directories = Vec::new();

        // Collect all declared output directories (from `Command.output_directories` or `output_paths`
        // that resolved to a directory in `ar.core.output_tree`).
        let mut covered_dir_prefixes: Vec<String> = Vec::new();
        for decl in &imported.action_obj.declared_outputs {
            if is_covered_by_prefix(&covered_dir_prefixes, decl) {
                continue;
            }
            if let Some((EntryKind::Tree, sub_tree_id)) =
                self.lookup_in_tree(&ar.core.output_tree, decl)?
            {
                let (root_dir_digest, proto_tree) = self.export_tree_bottom_up_with_opts(
                    repo,
                    &sub_tree_id,
                    &node_props,
                    persist,
                    verify_cas,
                )?;
                let tree_bytes = proto_tree.encode_to_vec();
                let tree_digest = sha256_digest(&tree_bytes);
                if persist {
                    let _ = self.put_blob_verified(repo, &tree_digest, &tree_bytes)?;
                } else if verify_cas {
                    let _ = self.verify_cas_blob_present(
                        repo,
                        &tree_digest,
                        None,
                        false,
                        &format!("OutputDirectory `{decl}` Tree"),
                    )?;
                }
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
            &node_props,
            persist,
            verify_cas,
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
            let WotObject::Tree(_) = self.store.get_model_object(&cur_tree_id)? else {
                return Err(ReapiError::InvalidArgument(format!(
                    "expected TreeObject at {cur_tree_id}"
                )));
            };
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
        node_props: &OutputNodePropsConfig,
        persist: bool,
        verify_cas: bool,
        output_files: &mut Vec<proto::OutputFile>,
        output_symlinks: &mut Vec<proto::OutputSymlink>,
    ) -> Result<(), ReapiError> {
        let WotObject::Tree(tree) = self.store.get_model_object(tree_id)? else {
            return Err(ReapiError::InvalidArgument(format!(
                "expected TreeObject at {tree_id}"
            )));
        };
        if covered_dirs.iter().any(String::is_empty) {
            return Ok(());
        }
        for entry in &tree.entries {
            let name = String::from_utf8_lossy(&entry.name);
            let rel = join_rel(prefix, &name);
            if is_covered_by_prefix(covered_dirs, &rel) {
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
                        node_props,
                        persist,
                        verify_cas,
                        output_files,
                        output_symlinks,
                    )?;
                }
                EntryKind::File | EntryKind::Exec => {
                    let raw = self.read_blob_by_wot_id(&child_id)?;
                    if raw.len() as u64 != entry.size {
                        return Err(ReapiError::InvalidArgument(format!(
                            "OutputFile `{rel}` size {} != blob size {}",
                            entry.size,
                            raw.len()
                        )));
                    }
                    let digest = sha256_digest(&raw);
                    if persist {
                        let (sha, _) = parse_reapi_digest(&digest)?;
                        self.record_wot_id(repo, &sha, &child_id)?;
                    } else if verify_cas {
                        let _ = self.verify_cas_blob_present(
                            repo,
                            &digest,
                            Some(&child_id),
                            false,
                            &format!("OutputFile `{rel}`"),
                        )?;
                    }
                    let is_exec = entry.kind == EntryKind::Exec;
                    let contents = if inline_files.contains(&rel) {
                        raw
                    } else {
                        Vec::new()
                    };
                    output_files.push(proto::OutputFile {
                        path: rel,
                        digest: Some(digest),
                        is_executable: is_exec,
                        contents,
                        node_properties: node_props.for_mode(if is_exec { 0o755 } else { 0o644 }),
                    });
                }
                EntryKind::Symlink => {
                    let raw = self.read_blob_by_wot_id(&child_id)?;
                    if raw.len() as u64 != entry.size {
                        return Err(ReapiError::InvalidArgument(format!(
                            "OutputSymlink `{rel}` size {} != blob size {}",
                            entry.size,
                            raw.len()
                        )));
                    }
                    let target = String::from_utf8(raw).map_err(|_| {
                        ReapiError::InvalidArgument(format!(
                            "non-UTF-8 symlink target at `{rel}`"
                        ))
                    })?;
                    output_symlinks.push(proto::OutputSymlink {
                        path: rel,
                        target,
                        node_properties: node_props.for_mode(0o777),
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
    PrebuiltTree(ObjectId, u64),
    Dir(StagedDir),
}

#[derive(Default)]
struct StagedDir {
    children: BTreeMap<String, StagedItem>,
}

impl StagedDir {
    fn insert(
        &mut self,
        store: &dyn StoreBackend,
        rel_path: &str,
        item: StagedItem,
    ) -> Result<(), ReapiError> {
        let parts: Vec<&str> = rel_path.split('/').collect();
        self.insert_parts(store, &parts, rel_path, item)
    }

    fn seed_from_tree(
        &mut self,
        store: &dyn StoreBackend,
        tree_id: &ObjectId,
    ) -> Result<(), ReapiError> {
        let WotObject::Tree(tree) = store.get_model_object(tree_id)? else {
            return Err(ReapiError::InvalidArgument(format!(
                "expected TreeObject at {tree_id}"
            )));
        };
        for entry in tree.entries {
            let name = String::from_utf8(entry.name).map_err(|_| {
                ReapiError::InvalidArgument("non-UTF-8 entry name in OutputDirectory".into())
            })?;
            let EntryId::Wot(oid) = entry.id else {
                return Err(ReapiError::InvalidArgument(
                    "gitlink entry unsupported in OutputDirectory".into(),
                ));
            };
            let staged = match entry.kind {
                EntryKind::Tree => StagedItem::PrebuiltTree(oid, entry.size),
                EntryKind::File | EntryKind::Exec | EntryKind::Symlink => StagedItem::Leaf {
                    kind: entry.kind,
                    id: oid,
                    size: entry.size,
                },
                EntryKind::Conflict | EntryKind::Gitlink => {
                    return Err(ReapiError::InvalidArgument(
                        "unsupported entry kind in OutputDirectory".into(),
                    ));
                }
            };
            match self.children.get(&name) {
                Some(StagedItem::Leaf { kind, id, size })
                    if matches!(staged, StagedItem::Leaf { kind: k2, id: id2, size: s2 } if *kind == k2 && *id == id2 && *size == s2) => {}
                Some(StagedItem::Dir(_)) if matches!(staged, StagedItem::PrebuiltTree(_, _)) => {
                    let StagedItem::PrebuiltTree(sub_tid, _) = staged else {
                        unreachable!();
                    };
                    if let Some(StagedItem::Dir(existing_dir)) = self.children.get_mut(&name) {
                        existing_dir.seed_from_tree(store, &sub_tid)?;
                    }
                }
                Some(_) => {
                    return Err(ReapiError::InvalidArgument(format!(
                        "conflicting duplicate output entry `{name}`"
                    )));
                }
                None => {
                    self.children.insert(name, staged);
                }
            }
        }
        Ok(())
    }

    fn insert_parts(
        &mut self,
        store: &dyn StoreBackend,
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
            if let Some(existing) = self.children.get(*first) {
                match (existing, &item) {
                    (
                        StagedItem::Leaf {
                            kind: k1,
                            id: id1,
                            size: s1,
                        },
                        StagedItem::Leaf {
                            kind: k2,
                            id: id2,
                            size: s2,
                        },
                    ) if k1 == k2 && id1 == id2 && s1 == s2 => return Ok(()),
                    _ => {
                        return Err(ReapiError::InvalidArgument(format!(
                            "conflicting duplicate output path `{full_path}`"
                        )));
                    }
                }
            }
            self.children.insert((*first).to_owned(), item);
            return Ok(());
        }
        if matches!(self.children.get(*first), Some(StagedItem::PrebuiltTree(_, _))) {
            let Some(StagedItem::PrebuiltTree(sub_tid, _)) = self.children.remove(*first) else {
                unreachable!();
            };
            let mut expanded = StagedDir::default();
            expanded.seed_from_tree(store, &sub_tid)?;
            self.children
                .insert((*first).to_owned(), StagedItem::Dir(expanded));
        }
        let sub = self
            .children
            .entry((*first).to_owned())
            .or_insert_with(|| StagedItem::Dir(StagedDir::default()));
        match sub {
            StagedItem::Dir(d) => d.insert_parts(store, rest, full_path, item),
            _ => Err(ReapiError::InvalidArgument(format!(
                "output path `{full_path}` collides with non-directory ancestor `{first}`"
            ))),
        }
    }

    fn materialize(&self, store: &dyn StoreBackend) -> Result<(ObjectId, u64), ReapiError> {
        let mut entries = Vec::with_capacity(self.children.len());
        let mut total_bytes = 0u64;
        for (name, item) in &self.children {
            match item {
                StagedItem::Leaf { kind, id, size } => {
                    total_bytes = total_bytes.saturating_add(*size);
                    entries.push(TreeEntry {
                        name: name.as_bytes().to_vec(),
                        kind: *kind,
                        id: EntryId::Wot(*id),
                        size: *size,
                    });
                }
                StagedItem::PrebuiltTree(tree_id, sub_total) => {
                    total_bytes = total_bytes.saturating_add(*sub_total);
                    entries.push(TreeEntry {
                        name: name.as_bytes().to_vec(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(*tree_id),
                        size: *sub_total,
                    });
                }
                StagedItem::Dir(sub_dir) => {
                    let (sub_id, sub_total) = sub_dir.materialize(store)?;
                    total_bytes = total_bytes.saturating_add(sub_total);
                    entries.push(TreeEntry {
                        name: name.as_bytes().to_vec(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sub_id),
                        size: sub_total,
                    });
                }
            }
        }
        let tree = TreeObject::new(entries, None)?;
        let tree_id = store.put_model_object(&WotObject::Tree(tree))?;
        Ok((tree_id, total_bytes))
    }
}

// ── Path, NodeProperties & Platform Helpers ─────────────────────────────────

#[derive(Debug, Clone, Default)]
struct OutputNodePropsConfig {
    want_unix_mode: bool,
    mtime: Option<proto::Timestamp>,
}

impl OutputNodePropsConfig {
    fn from_command_and_ns(cmd: &proto::Command, produced_ns: i64) -> Self {
        let want_unix_mode = cmd.output_node_properties.iter().any(|p| p == "unix_mode");
        let want_mtime = cmd.output_node_properties.iter().any(|p| p == "mtime");
        let mtime = if want_mtime {
            Some(proto::Timestamp {
                seconds: produced_ns.div_euclid(1_000_000_000),
                nanos: produced_ns.rem_euclid(1_000_000_000) as i32,
            })
        } else {
            None
        };
        Self {
            want_unix_mode,
            mtime,
        }
    }

    fn is_active(&self) -> bool {
        self.want_unix_mode || self.mtime.is_some()
    }

    fn for_mode(&self, unix_mode: u32) -> Option<proto::NodeProperties> {
        if !self.is_active() {
            return None;
        }
        Some(proto::NodeProperties {
            properties: Vec::new(),
            mtime: self.mtime,
            unix_mode: self
                .want_unix_mode
                .then_some(proto::UInt32Value { value: unix_mode }),
        })
    }
}

fn validate_node_properties(np: &proto::NodeProperties) -> Result<(), ReapiError> {
    if let Some(ts) = &np.mtime
        && !(0..1_000_000_000).contains(&ts.nanos)
    {
        return Err(ReapiError::InvalidArgument(format!(
            "invalid NodeProperties.mtime nanos {}",
            ts.nanos
        )));
    }
    Ok(())
}

fn node_props_has_exec(np: Option<&proto::NodeProperties>) -> bool {
    np.and_then(|p| p.unix_mode.as_ref())
        .is_some_and(|m| (m.value & 0o111) != 0)
}

fn empty_blob_id() -> Result<ObjectId, ReapiError> {
    Ok(BlobObject::Inline(Vec::new()).object_id()?)
}

fn compute_blob_id(data: &[u8]) -> Result<ObjectId, ReapiError> {
    if data.len() > MAX_BLOB_BYTES {
        return Err(ReapiError::ResourceExhausted(format!(
            "blob length {} exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES})",
            data.len()
        )));
    }
    if data.len() <= CHUNK_MIN_BYTES {
        Ok(BlobObject::Inline(data.to_vec()).object_id()?)
    } else {
        let chunked = chunk_blob_bytes(data)
            .map_err(|e| ReapiError::InvalidArgument(format!("FastCDC error: {e}")))?;
        Ok(chunked.blob.object_id()?)
    }
}

fn is_covered_by_prefix(covered_dirs: &[String], rel: &str) -> bool {
    covered_dirs.iter().any(|d| {
        d.is_empty()
            || rel == *d
            || (rel.starts_with(d) && rel.as_bytes().get(d.len()) == Some(&b'/'))
    })
}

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

fn normalize_output_dir_path(path: &str) -> Result<String, ReapiError> {
    if path.is_empty() || path == "." || path == "./" {
        return Ok(String::new());
    }
    normalize_output_path(path)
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

// ── `ed25519-dalek` RFC 8032 Signer & Strict Verifier (`ActionResultCore`, §19.2) ─

/// Derive the 32-byte RFC 8032 Ed25519 verifying public key from a 32-byte machine signing seed.
#[must_use]
pub fn ed25519_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Sign raw `message` bytes with a 32-byte RFC 8032 Ed25519 seed, returning `(pubkey, signature)`.
#[must_use]
pub fn ed25519_sign_with_seed(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let signing_key = SigningKey::from_bytes(seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    let sig = signing_key.sign(message).to_bytes();
    (pubkey, sig)
}

/// Strictly verify an Ed25519 signature over `message` using `ed25519_dalek::VerifyingKey::verify_strict`.
pub fn ed25519_verify_strict(
    pubkey: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), ReapiError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| {
        ReapiError::PermissionDenied(format!("invalid Ed25519 public key: {e}"))
    })?;
    let sig = Ed25519Signature::from_bytes(signature);
    vk.verify_strict(message, &sig).map_err(|e| {
        ReapiError::PermissionDenied(format!("Ed25519 strict verification failed: {e}"))
    })
}

/// Sign a Wot [`ActionResultCore`] with a 32-byte machine Ed25519 seed and verify it with
/// `ed25519-dalek` `verify_strict` and [`ActionResultObject::verify_signature`].
pub fn sign_action_result_core(
    core: &ActionResultCore,
    signing_seed: &[u8; 32],
    duration_ms: u64,
) -> Result<(ActionResultObject, ActionResultProvenance), ReapiError> {
    let payload = core.signing_payload()?;
    let (executor_pubkey, ed25519_sig) = ed25519_sign_with_seed(signing_seed, &payload);
    ed25519_verify_strict(&executor_pubkey, &payload, &ed25519_sig)?;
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
