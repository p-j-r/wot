//! `wot-engine` request dispatcher (§5.2, §5.3, §15, §21.1–21.2).
//!
//! [`EngineDispatcher::handle_frame`] turns one decoded `wotd → wot-engine` frame into its reply
//! frames; [`run_frame_loop`] drives it over a byte stream (stdin/stdout in production, buffers in
//! tests). Framing errors that make the stream untrustworthy (ETF, oversized or inconsistent
//! lengths, truncation) produce exactly one error reply and abort the loop; a well-framed message
//! with a bad JSON header or an unknown op only gets an error reply.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::{Value, json};
use wot_derived::AclConfig;
use wot_model::{
    BlobObject, CborValue, ChangeId, IntKeyMap, IntMapReader, RESERVED_BRAIN_USER_ID, WotObject,
    validate_repo_id,
};
use wot_proto::bao::BaoError;
use wot_proto::ops::{BatchReadItem, MainAppendSpec};
use wot_proto::schema::{build_api_schema_ir, find_op_spec, validate_batch_plan, validate_field_mask};
use wot_proto::{
    BaoChunkPacket, BaoStreamVerifier, ERLANG_ETF_VERSION, Frame, FrameError, FrameLimits,
    MAX_STREAM_CHUNK, ObjectId, RefCommitUpdate, WIRE_PROTOCOL_VERSION, WireError, WireErrorCode,
    WireOp, WireRequest, read_frame,
};
use wot_store::fjall_kv::{
    action_cache_key, action_cache_lru_key, lease_key, main_seq_key, sccache_cache_key,
    sccache_lru_key,
};
use wot_store::{
    BaoObject, CacheEntry, FjallPackStore, GcConfig, KvEntry, KvPartition, LeaseEntry, LeaseKind,
    MainSeqEntry, SHARD_COUNT, StoreBackend, StoreError, WriteBatch, shard_for_ref, shard_of,
};
use wot_vcs::{
    AuditEvent, AuditEventSink, ChangeMeta, KvPrincipalDirectory, PrincipalDirectory, RefCas,
    RefCommitter, RefTxn, TrustedBrain, VcsConfig, VcsError, VcsResult, WotVcsEngine, main_shard,
    read_change_meta, read_ref_head, stage_change_meta,
};

/// Largest object / file content accepted by `put_obj_start` (`256 MiB`, §4.2).
pub const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum follow-up chunk frames on an inbound streamed request (`256` chunks / <=256 MiB).
const MAX_INBOUND_STREAM_CHUNKS: u64 = 256;
/// Maximum assembled bytes across a multi-frame inbound request (`256 MiB`).
const MAX_INBOUND_STREAM_BYTES: usize = 256 * 1024 * 1024;
/// Maximum simultaneous open `put_obj_*` uploads held in engine memory.
const MAX_CONCURRENT_UPLOADS: usize = 64;
/// Maximum total announced bytes held across simultaneous `put_obj_*` uploads (`1 GiB`).
const MAX_CONCURRENT_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024;

/// Header keys of the request envelope (stripped before handing a header to `wot_vcs`).
const ENVELOPE_KEYS: [&str; 5] = ["v", "req_id", "op", "token", "agent_token"];

/// Shared wall-clock execution budget across all sub-operations inside one `batch_read` request (`5 s`).
pub const BATCH_READ_DEADLINE: Duration = Duration::from_secs(5);

// ─────────────────────────────── wotd.toml parsing ─────────────────────────

#[derive(Default, Deserialize)]
struct RawWotdToml {
    #[serde(default)]
    server: RawServerSection,
    #[serde(default)]
    login: RawLoginSection,
    #[serde(default)]
    store: RawStoreSection,
    #[serde(default)]
    cache: RawCacheSection,
    #[serde(default)]
    landing: RawLandingSection,
    #[serde(default)]
    #[allow(dead_code)]
    refs: Option<toml::Value>,
    #[serde(default)]
    git_bridge: RawGitBridgeSection,
}

#[derive(Default, Deserialize)]
struct RawGitBridgeSection {
    #[serde(default)]
    #[allow(dead_code)]
    default_push_policy: Option<String>,
    #[serde(default)]
    mirror_roots: Vec<String>,
}

#[derive(Default, Deserialize)]
struct RawServerSection {
    brain_id: Option<String>,
    audit_dir: Option<String>,
    #[serde(default)]
    initial_brain_owners: Vec<String>,
    #[serde(default)]
    trusted_bundle_brains: Vec<String>,
    #[serde(default)]
    allowed_git_remote_hosts: Vec<String>,
}

#[derive(Default, Deserialize)]
struct RawLoginSection {
    hardware_key_for_owner_actions: Option<bool>,
    hardware_login_fresh_secs: Option<u64>,
}

#[derive(Default, Deserialize)]
struct RawStoreSection {
    max_blob_bytes: Option<u64>,
    max_tree_entries: Option<usize>,
    open_change_rev_cap: Option<usize>,
    upload_lease_secs: Option<u64>,
}

#[derive(Default, Deserialize)]
struct RawCacheSection {
    action_cache_max_bytes: Option<u64>,
    derive_fence_timeout_ms: Option<u64>,
}

#[derive(Default, Deserialize)]
struct RawLandingSection {
    radar_window_secs: Option<u64>,
}

fn parse_trusted_brain(spec: &str) -> Result<TrustedBrain, String> {
    let (brain_id, hex_key) = spec
        .split_once(':')
        .ok_or_else(|| format!("trusted_bundle_brains entry `{spec}` must be `brain_id:hex_pubkey`"))?;
    if brain_id.is_empty() {
        return Err(format!("trusted_bundle_brains entry `{spec}` has empty brain_id"));
    }
    let raw = hex::decode(hex_key.trim())
        .map_err(|e| format!("trusted_bundle_brains `{brain_id}` invalid hex pubkey: {e}"))?;
    let pubkey: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("trusted_bundle_brains `{brain_id}` pubkey must be 32 bytes"))?;
    Ok(TrustedBrain {
        brain_id: brain_id.to_owned(),
        pubkey,
    })
}

/// Parse `wotd.toml` into [`VcsConfig`] plus optional configured `[server].audit_dir`.
pub fn load_wotd_config(toml_text: &str) -> Result<(VcsConfig, Option<PathBuf>), String> {
    let raw: RawWotdToml =
        toml::from_str(toml_text).map_err(|e| format!("wotd.toml parse error: {e}"))?;
    let mut cfg = VcsConfig::default();
    if let Some(id) = raw.server.brain_id.filter(|s| !s.is_empty()) {
        cfg.brain_id = id;
    }
    cfg.brain_owners = raw.server.initial_brain_owners;
    cfg.trusted_bundle_brains = raw
        .server
        .trusted_bundle_brains
        .iter()
        .map(|s| parse_trusted_brain(s))
        .collect::<Result<Vec<_>, _>>()?;
    cfg.allowed_git_remote_hosts = raw
        .server
        .allowed_git_remote_hosts
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    let mut mirror_roots = Vec::with_capacity(raw.git_bridge.mirror_roots.len());
    for raw_root in raw.git_bridge.mirror_roots {
        let trimmed = raw_root.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(
                "git_bridge.mirror_roots entries must be non-empty paths without control characters"
                    .to_owned(),
            );
        }
        let p = Path::new(trimmed);
        if !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "git_bridge.mirror_roots entry `{trimmed}` must be an absolute path without `..`"
            ));
        }
        mirror_roots.push(p.to_path_buf());
    }
    cfg.git_mirror_roots = mirror_roots;

    let audit_dir = match raw.server.audit_dir {
        Some(dir) if dir.trim().is_empty() => {
            return Err("server.audit_dir must not be empty".to_owned());
        }
        Some(dir) => Some(PathBuf::from(dir)),
        None => None,
    };

    if let Some(v) = raw.login.hardware_key_for_owner_actions {
        cfg.hardware_key_for_owner_actions = v;
    }
    if let Some(v) = raw.login.hardware_login_fresh_secs {
        cfg.hardware_login_fresh_secs = v;
    }
    if let Some(v) = raw.store.max_blob_bytes {
        cfg.max_blob_bytes = v;
    }
    if let Some(v) = raw.store.max_tree_entries {
        cfg.max_tree_entries = v;
    }
    if let Some(v) = raw.store.open_change_rev_cap {
        cfg.open_change_rev_cap = v;
    }
    if let Some(v) = raw.store.upload_lease_secs {
        cfg.upload_lease_secs = v;
    }
    if let Some(v) = raw.cache.action_cache_max_bytes {
        cfg.action_cache_max_bytes = v;
    }
    if let Some(v) = raw.cache.derive_fence_timeout_ms {
        cfg.derive_fence_timeout_ms = v;
    }
    if let Some(v) = raw.landing.radar_window_secs {
        cfg.radar_window_secs = v;
    }
    Ok((cfg, audit_dir))
}

// ─────────────────────────────── fail-closed audit sink ───────────────────

/// Fail-closed JSON-line audit sink writing durable lines to `<audit_dir>/audit.log`.
pub struct FileAuditSink {
    audit_dir: PathBuf,
    write_lock: Mutex<()>,
}

impl FileAuditSink {
    #[must_use]
    pub fn new(audit_dir: PathBuf) -> Self {
        Self {
            audit_dir,
            write_lock: Mutex::new(()),
        }
    }
}

impl AuditEventSink for FileAuditSink {
    fn record(&self, event: &AuditEvent) -> VcsResult<()> {
        if self.audit_dir.as_os_str().is_empty() {
            return Err(VcsError::new(
                WireErrorCode::Enospc,
                "audit log directory is not configured (fail-closed)",
            ));
        }
        let _g = lock(&self.write_lock);
        fs::create_dir_all(&self.audit_dir).map_err(|e| {
            VcsError::new(
                WireErrorCode::Enospc,
                format!(
                    "audit log directory `{}` is not writable (fail-closed): {e}",
                    self.audit_dir.display()
                ),
            )
        })?;
        let mut line = serde_json::to_vec(event)
            .map_err(|e| VcsError::invalid(format!("audit event encode failed: {e}")))?;
        line.push(b'\n');
        let log_path = self.audit_dir.join("audit.log");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| {
                VcsError::new(
                    WireErrorCode::Enospc,
                    format!(
                        "audit log `{}` is not writable (fail-closed): {e}",
                        log_path.display()
                    ),
                )
            })?;
        file.write_all(&line).and_then(|()| file.sync_all()).map_err(|e| {
            VcsError::new(
                WireErrorCode::Enospc,
                format!(
                    "audit log `{}` write failed (fail-closed): {e}",
                    log_path.display()
                ),
            )
        })?;
        Ok(())
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ─────────────────────────────── errors ───────────────────────────────

/// A failed operation: §21.2 wire code, plain-English message and optional structured details.
#[derive(Debug, Clone)]
pub struct OpError {
    pub code: WireErrorCode,
    pub msg: String,
    pub details: Option<Value>,
}

impl OpError {
    fn new(code: WireErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            details: None,
        }
    }

    fn invalid(msg: impl Into<String>) -> Self {
        Self::new(WireErrorCode::PathInvalid, msg)
    }

    fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl From<StoreError> for OpError {
    fn from(e: StoreError) -> Self {
        let details = match &e {
            StoreError::CasMismatch { current, .. } => Some(json!({
                "current_b64": current.as_ref().map(|c| B64.encode(c)),
            })),
            _ => None,
        };
        Self {
            code: e.wire_error_code(),
            msg: e.to_string(),
            details,
        }
    }
}

impl From<VcsError> for OpError {
    fn from(e: VcsError) -> Self {
        Self {
            code: e.code,
            msg: e.msg,
            details: e.details,
        }
    }
}

impl From<WireError> for OpError {
    fn from(e: WireError) -> Self {
        Self::new(e.code, e.msg)
    }
}

type OpResult<T> = Result<T, OpError>;

// ─────────────────────────────── reply frames ───────────────────────────────

fn frame_from_value(header: &Value, payload: Vec<u8>) -> Frame {
    match Frame::from_header(header, payload, FrameLimits::default()) {
        Ok(f) => f,
        Err(e) => {
            let req_id = header.get("req_id").cloned().unwrap_or(Value::String(String::new()));
            let wire = e.to_wire_error();
            let fallback = json!({
                "v": WIRE_PROTOCOL_VERSION,
                "req_id": req_id,
                "ok": false,
                "err": {"code": wire.code, "msg": format!("reply could not be framed: {}", wire.msg)},
            });
            Frame {
                json_header: serde_json::to_vec(&fallback).unwrap_or_else(|_| b"{}".to_vec()),
                raw_payload: Vec::new(),
            }
        }
    }
}

fn try_frame_from_value(header: &Value, payload: Vec<u8>) -> OpResult<Frame> {
    Frame::from_header(header, payload, FrameLimits::default())
        .map_err(|e| OpError::from(e.to_wire_error()))
}

#[allow(dead_code)]
fn ok_frame(req_id: &str, data: Value) -> Frame {
    ok_frame_with_payload(req_id, data, Vec::new())
}

#[allow(dead_code)]
fn ok_frame_with_payload(req_id: &str, data: Value, payload: Vec<u8>) -> Frame {
    frame_from_value(
        &json!({"v": WIRE_PROTOCOL_VERSION, "req_id": req_id, "ok": true, "data": data}),
        payload,
    )
}

fn try_ok_frame(req_id: &str, data: Value) -> OpResult<Frame> {
    try_ok_frame_with_payload(req_id, data, Vec::new())
}

fn try_ok_frame_with_payload(req_id: &str, data: Value, payload: Vec<u8>) -> OpResult<Frame> {
    try_frame_from_value(
        &json!({"v": WIRE_PROTOCOL_VERSION, "req_id": req_id, "ok": true, "data": data}),
        payload,
    )
}

fn err_frame(req_id: &str, e: &OpError) -> Frame {
    let mut err = json!({"code": e.code, "msg": e.msg});
    if let Some(d) = &e.details {
        err["details"] = d.clone();
    }
    frame_from_value(
        &json!({"v": WIRE_PROTOCOL_VERSION, "req_id": req_id, "ok": false, "err": err}),
        Vec::new(),
    )
}

// ─────────────────────────────── committer ───────────────────────────────

/// `RefCommitter` that makes every `wot_vcs` ref batch durable objects-before-refs (§5.2).
pub struct DurableCommitter(pub Arc<FjallPackStore>);

impl RefCommitter for DurableCommitter {
    fn commit(&self, _store: &dyn StoreBackend, batch: WriteBatch) -> VcsResult<()> {
        Ok(self.0.commit_durable(&batch)?)
    }
}

struct RejectWriteCommitter;

impl RefCommitter for RejectWriteCommitter {
    fn commit(&self, _store: &dyn StoreBackend, _batch: WriteBatch) -> VcsResult<()> {
        Err(VcsError::new(
            WireErrorCode::GrantDenied,
            "ref mutations are forbidden on the read plane",
        ))
    }
}

struct StrictReadOnlyStore(Arc<FjallPackStore>);

impl StoreBackend for StrictReadOnlyStore {
    fn put_obj(&self, _bytes: &[u8]) -> Result<ObjectId, StoreError> {
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "put_obj is forbidden on the read plane",
        )))
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        self.0.get_obj(id)
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        self.0.has_obj(id)
    }

    fn delete_obj(&self, _id: &ObjectId) -> Result<bool, StoreError> {
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "delete_obj is forbidden on the read plane",
        )))
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        self.0.list_ids()
    }

    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.0.kv_get(partition, key)
    }

    fn kv_put(&self, _partition: KvPartition, _key: &[u8], _value: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "kv_put is forbidden on the read plane",
        )))
    }

    fn kv_delete(&self, _partition: KvPartition, _key: &[u8]) -> Result<bool, StoreError> {
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "kv_delete is forbidden on the read plane",
        )))
    }

    fn kv_cas(
        &self,
        _partition: KvPartition,
        _key: &[u8],
        _expected: Option<&[u8]>,
        _new_value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "kv_cas is forbidden on the read plane",
        )))
    }

    fn kv_prefix_scan(
        &self,
        partition: KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<KvEntry>, StoreError> {
        self.0.kv_prefix_scan(partition, prefix)
    }

    fn kv_write_batch(&self, _batch: WriteBatch) -> Result<(), StoreError> {
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "kv_write_batch is forbidden on the read plane",
        )))
    }
}

// ─────────────────────────────── dispatcher ───────────────────────────────

type UploadKey = (Option<String>, ObjectId);

/// An in-progress `put_obj_*` upload.
struct Upload {
    total_len: u64,
    verifier: BaoStreamVerifier,
    data: Vec<u8>,
    /// `Some` for agent/user file-content uploads (`put_obj_start.caller_principal`).
    caller_principal: Option<String>,
    /// Monotonic timestamp (ns) of start or last received chunk for idle TTL eviction.
    last_activity_ns: i64,
}

fn rw_read<T>(r: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    r.read().unwrap_or_else(PoisonError::into_inner)
}

fn rw_write<T>(r: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    r.write().unwrap_or_else(PoisonError::into_inner)
}

fn check_repo_id(repo: &str) -> OpResult<()> {
    validate_repo_id(repo).map_err(|e| OpError::invalid(e.to_string()))
}

fn optional_caller_principal(header: &Value) -> OpResult<Option<Option<String>>> {
    match header.get("caller_principal") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(s)) => Ok(Some(Some(s.clone()))),
        Some(_) => Err(OpError::invalid("`caller_principal` must be a string")),
    }
}

/// Dispatches `wotd → wot-engine` frames against one `FjallPackStore`.
pub struct EngineDispatcher {
    store: Arc<FjallPackStore>,
    read_only_store: StrictReadOnlyStore,
    cfg: RwLock<VcsConfig>,
    acls_path: RwLock<Option<PathBuf>>,
    audit_sink: RwLock<Arc<dyn AuditEventSink>>,
    uploads: Mutex<HashMap<UploadKey, Upload>>,
    downloads: Mutex<HashMap<ObjectId, BaoObject>>,
    last_ts: Mutex<i64>,
}

impl EngineDispatcher {
    #[must_use]
    pub fn new(store: Arc<FjallPackStore>, cfg: VcsConfig) -> Self {
        let default_audit_dir = store.root().join("audit");
        let read_only_store = StrictReadOnlyStore(Arc::clone(&store));
        Self {
            store,
            read_only_store,
            cfg: RwLock::new(cfg),
            acls_path: RwLock::new(None),
            audit_sink: RwLock::new(Arc::new(FileAuditSink::new(default_audit_dir))),
            uploads: Mutex::new(HashMap::new()),
            downloads: Mutex::new(HashMap::new()),
            last_ts: Mutex::new(0),
        }
    }

    #[must_use]
    pub fn with_audit_dir(self, dir: PathBuf) -> Self {
        *rw_write(&self.audit_sink) = Arc::new(FileAuditSink::new(dir));
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_audit_sink(self, sink: Arc<dyn AuditEventSink>) -> Self {
        *rw_write(&self.audit_sink) = sink;
        self
    }

    #[must_use]
    pub fn with_acls_path(self, path: PathBuf) -> Self {
        *rw_write(&self.acls_path) = Some(path);
        self
    }

    fn cfg_snapshot(&self) -> VcsConfig {
        rw_read(&self.cfg).clone()
    }

    fn record_audit(
        &self,
        kind: &str,
        repo: Option<&str>,
        principal: &str,
        detail: Value,
    ) -> OpResult<()> {
        let sink = Arc::clone(&*rw_read(&self.audit_sink));
        let event = AuditEvent {
            kind: kind.to_owned(),
            repo: repo.map(str::to_owned),
            principal: principal.to_owned(),
            detail,
            ts_ns: self.monotonic_now_ns(),
        };
        sink.record(&event).map_err(OpError::from)
    }

    fn monotonic_now_ns(&self) -> i64 {
        let mut last = lock(&self.last_ts);
        let now = now_ns().max(last.saturating_add(1));
        *last = now;
        now
    }

    fn backend(&self) -> &dyn StoreBackend {
        &*self.store
    }

    fn vcs(&self) -> WotVcsEngine<'_> {
        self.vcs_for_mode(false)
    }

    fn vcs_for_mode(&self, read_only: bool) -> WotVcsEngine<'_> {
        let audit = Arc::clone(&*rw_read(&self.audit_sink));
        if read_only {
            WotVcsEngine::new(&self.read_only_store, self.cfg_snapshot())
                .with_committer(Arc::new(RejectWriteCommitter))
                .with_audit(audit)
                .with_read_only(true)
        } else {
            WotVcsEngine::new(self.backend(), self.cfg_snapshot())
                .with_committer(Arc::new(DurableCommitter(self.store.clone())))
                .with_audit(audit)
        }
    }

    fn effective_agent_token(req: &WireRequest) -> Option<&str> {
        req.agent_token.as_deref().filter(|s| !s.is_empty())
    }

    /// Handle one request frame on the concurrent `--read-sock` plane, rejecting all mutations.
    pub fn handle_read_only_frame(&self, frame: &Frame) -> Vec<Frame> {
        self.handle_frame_inner(frame, &frame.raw_payload, true)
    }

    /// Handle one request frame and return its reply frames (never empty).
    #[allow(dead_code)]
    pub fn handle_frame(&self, frame: &Frame) -> Vec<Frame> {
        self.handle_frame_with_payload(frame, &frame.raw_payload)
    }

    /// Handle one request frame with an externally reassembled multi-frame payload.
    pub fn handle_frame_with_payload(&self, frame: &Frame, payload: &[u8]) -> Vec<Frame> {
        self.handle_frame_inner(frame, payload, false)
    }

    fn handle_frame_inner(&self, frame: &Frame, payload: &[u8], read_only: bool) -> Vec<Frame> {
        let header = match frame.header_value() {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                return vec![err_frame("", &OpError::invalid("JSON header must be an object"))];
            }
            Err(e) => return vec![err_frame("", &e.to_wire_error().into())],
        };
        let req_id = header
            .get("req_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if header.get("v").and_then(Value::as_u64) != Some(u64::from(WIRE_PROTOCOL_VERSION)) {
            return vec![err_frame(
                &req_id,
                &OpError::invalid("unsupported envelope version"),
            )];
        }
        let req: WireRequest = match serde_json::from_value(header.clone()) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("unknown variant") {
                    WireErrorCode::NotFound
                } else {
                    WireErrorCode::PathInvalid
                };
                return vec![err_frame(&req_id, &OpError::new(code, format!("invalid request: {msg}")))];
            }
        };
        if let Err(e) = req.validate() {
            return vec![err_frame(&req_id, &OpError::invalid(e.to_string()))];
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            if read_only {
                self.dispatch_read_only(&req, &header)
            } else {
                self.dispatch(&req, &header, payload)
            }
        }));
        match result {
            Ok(Ok(frames)) => frames,
            Ok(Err(e)) => vec![err_frame(&req_id, &e)],
            Err(panic) => Self::panic_reply(&req_id, panic),
        }
    }

    fn panic_reply(req_id: &str, panic: Box<dyn std::any::Any + Send>) -> Vec<Frame> {
        let what = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "unknown panic".to_owned());
        tracing::error!("wot-engine: handler panicked: {what}");
        vec![err_frame(
            req_id,
            &OpError::new(
                WireErrorCode::BrainUnreachable,
                format!("internal error: {what}"),
            ),
        )]
    }

    fn dispatch(&self, req: &WireRequest, header: &Value, payload: &[u8]) -> OpResult<Vec<Frame>> {
        let rid = req.req_id.as_str();
        let agent_tok = Self::effective_agent_token(req);
        let one = |v: OpResult<Value>| v.and_then(|d| try_ok_frame(rid, d).map(|f| vec![f]));
        match &req.op {
            WireOp::PutObjStart {
                id,
                total_len,
                caller_principal,
            } => {
                let effective_caller = match agent_tok {
                    Some(tok) => Some(format!("token:{tok}")),
                    None => caller_principal.clone(),
                };
                one(self.put_obj_start(*id, *total_len, effective_caller))
            }
            WireOp::PutObjChunk { id, chunk_idx } => {
                let caller = match agent_tok {
                    Some(tok) => Some(Some(format!("token:{tok}"))),
                    None => optional_caller_principal(header)?,
                };
                one(self.put_obj_chunk(*id, *chunk_idx, caller, payload))
            }
            WireOp::PutObjEnd { id } => {
                let caller = match agent_tok {
                    Some(tok) => Some(Some(format!("token:{tok}"))),
                    None => optional_caller_principal(header)?,
                };
                one(self.put_obj_end(*id, caller))
            }
            WireOp::GetObjStart { id } => one(self.get_obj_start(*id)),
            WireOp::GetObjChunk { id, chunk_idx } => self.get_obj_chunk(rid, *id, *chunk_idx),
            WireOp::GetObjEnd { id } => {
                let had = lock(&self.downloads).remove(id).is_some();
                one(Ok(json!({"released": had})))
            }
            WireOp::CasBatchRefCommit {
                shard,
                updates,
                main_append,
            } => one(self.cas_batch_ref_commit(*shard, updates, main_append.as_ref())),
            WireOp::ApiCall {
                method,
                caller_principal,
                args,
            } => {
                let agent_principal;
                let effective_principal = match agent_tok {
                    Some(tok) => {
                        agent_principal = format!("token:{tok}");
                        agent_principal.as_str()
                    }
                    None => caller_principal.as_str(),
                };
                self.api_call_with_mode(
                    rid,
                    method,
                    effective_principal,
                    args.clone(),
                    payload,
                    false,
                )
            }
            WireOp::MergeRebase { .. } => {
                let mut args = header.clone();
                if let Some(repo) = args.get("repo").and_then(Value::as_str) {
                    check_repo_id(repo)?;
                }
                if let Some(obj) = args.as_object_mut() {
                    for k in ENVELOPE_KEYS {
                        obj.remove(k);
                    }
                }
                one(self.vcs().merge_rebase_json(args).map_err(OpError::from))
            }
            WireOp::CheckGetRatified { repo, main_seq } => {
                check_repo_id(repo)?;
                one(self
                    .vcs()
                    .check_get_ratified(repo, *main_seq)
                    .map_err(OpError::from))
            }
            WireOp::DeriveStep { repo, main_seq } => {
                check_repo_id(repo)?;
                let seq = wot_derived::derive_step(self.backend(), repo, *main_seq)
                    .map_err(VcsError::from)?;
                one(Ok(json!({"repo": repo, "derived_seq": seq})))
            }
            WireOp::GcSweep {
                roots,
                lease_ids,
                min_gc_age_secs,
            } => one(self.gc_sweep(roots, lease_ids, *min_gc_age_secs)),
            WireOp::PurgeBlob {
                repo,
                blob_id,
                epoch,
                purged_ns,
            } => one(self.purge_blob(repo, *blob_id, *epoch, *purged_ns)),
            WireOp::StoreVerify {
                strict,
                unreachable,
                full,
                roots,
                overrides,
            } => one(self.store_verify(*strict, *unreachable, *full, roots, overrides)),
            WireOp::KvGet { part, key_b64 } => one(self.kv_get(part, key_b64)),
            WireOp::KvPut {
                part,
                key_b64,
                val_b64,
            } => one(self.kv_put(part, key_b64, val_b64)),
            WireOp::KvCas {
                part,
                key_b64,
                expected_b64,
                new_b64,
            } => one(self.kv_cas(part, key_b64, expected_b64.as_deref(), new_b64)),
            WireOp::KvDelete { part, key_b64 } => one(self.kv_delete(part, key_b64)),
            WireOp::KvScan {
                part,
                prefix_b64,
                limit,
                cursor_b64,
            } => one(self.kv_scan(part, prefix_b64, *limit, cursor_b64.as_deref())),
            WireOp::BatchRead { ops } => one(self.batch_read_with_budget(
                header,
                req.token.as_deref(),
                agent_tok,
                ops,
                BATCH_READ_DEADLINE,
                false,
            )),
            WireOp::StreamBlob {
                repo,
                id,
                offset,
                len,
                attachment_id,
            } => self.stream_blob(
                rid,
                header,
                req.token.as_deref(),
                agent_tok,
                repo.as_deref(),
                *id,
                *offset,
                *len,
                attachment_id.as_deref(),
            ),
            WireOp::ActionCacheLookup {
                action_id,
                acl_domain_hash,
            } => one(self.action_cache_lookup(action_id, acl_domain_hash)),
            WireOp::ActionCacheStore {
                action_id,
                acl_domain_hash,
                result_id,
            } => one(self.action_cache_store(action_id, acl_domain_hash, result_id)),
            WireOp::SshsigVerify {
                pubkey,
                namespace,
                message,
                sig,
            } => one(sshsig_verify(pubkey, namespace, message, sig)),
            WireOp::ReloadAcls { .. } => one(self.reload_acls(header)),
            WireOp::CollectGcRoots {} => one(self.collect_gc_roots()),
            WireOp::GitImport { .. }
            | WireOp::GitExport { .. }
            | WireOp::GitReadMap { .. }
            | WireOp::GitWriteMap { .. }
            | WireOp::GitCheckPush { .. } => one(self.git_op(header)),
            WireOp::SccacheGet {
                key_hex,
                input_root,
            } => self.sccache_get(rid, header, key_hex, *input_root),
            WireOp::SccachePut {
                key_hex,
                input_root,
                acl_domain_hash,
                repo,
                input_root_prefix,
                data_b64,
            } => one(self.sccache_put(
                header,
                key_hex,
                *input_root,
                *acl_domain_hash,
                repo.as_deref(),
                input_root_prefix.as_deref(),
                data_b64.as_deref(),
                payload,
            )),
            WireOp::Search { .. }
            | WireOp::Symbols { .. }
            | WireOp::SymbolsIngest { .. }
            | WireOp::Map { .. }
            | WireOp::Impact { .. } => self.dispatch_code_query_op(req, header, payload, false),
            other => {
                if let Some((method, allow_default_brain)) = Self::vcs_method_for_wire_op(other) {
                    return self.dispatch_direct_vcs_op(
                        rid,
                        method,
                        allow_default_brain,
                        req,
                        header,
                        payload,
                        false,
                    );
                }
                let name = serde_json::to_value(other)
                    .ok()
                    .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_default();
                Err(OpError::new(
                    WireErrorCode::NotFound,
                    format!("op `{name}` is not handled by wot-engine"),
                ))
            }
        }
    }

    // ───────────── objects: put ─────────────

    fn upload_idle_ttl_ns(&self) -> i64 {
        let secs = self.cfg_snapshot().upload_lease_secs.max(1);
        i64::try_from(secs.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX)
    }

    fn evict_expired_uploads_locked(
        uploads: &mut HashMap<UploadKey, Upload>,
        now_ns: i64,
        ttl_ns: i64,
    ) {
        uploads.retain(|_, up| now_ns.saturating_sub(up.last_activity_ns) < ttl_ns);
    }

    fn resolve_upload_key(
        uploads: &HashMap<UploadKey, Upload>,
        id: ObjectId,
        caller: Option<Option<String>>,
    ) -> OpResult<UploadKey> {
        if let Some(explicit) = caller {
            let key = (explicit, id);
            if uploads.contains_key(&key) {
                return Ok(key);
            }
            return Err(OpError::new(
                WireErrorCode::NotFound,
                format!("no upload of {id} in progress for caller; send put_obj_start first"),
            ));
        }
        let unauth_key = (None, id);
        if uploads.contains_key(&unauth_key) {
            return Ok(unauth_key);
        }
        let mut matches = uploads.keys().filter(|(_, oid)| *oid == id);
        match (matches.next(), matches.next()) {
            (Some(sole), None) => Ok(sole.clone()),
            (Some(_), Some(_)) => Err(OpError::invalid(format!(
                "multiple concurrent uploads of {id} in progress; specify `caller_principal`"
            ))),
            (None, _) => Err(OpError::new(
                WireErrorCode::NotFound,
                format!("no upload of {id} in progress; send put_obj_start first"),
            )),
        }
    }

    fn put_obj_start(&self, id: ObjectId, total_len: u64, caller: Option<String>) -> OpResult<Value> {
        let cfg = self.cfg_snapshot();
        let limit = if caller.is_some() {
            MAX_UPLOAD_BYTES.min(cfg.max_blob_bytes)
        } else {
            MAX_UPLOAD_BYTES
        };
        if total_len > limit {
            return Err(OpError::new(
                WireErrorCode::SizeLimitExceeded,
                format!("upload of {total_len} bytes exceeds the {limit}-byte limit"),
            ));
        }
        if self.store.is_purged(&id)? {
            return Err(OpError::new(
                WireErrorCode::Purged,
                format!("{id} has been purged and cannot be uploaded again"),
            ));
        }
        if let Some(p) = &caller {
            // Fail fast before accepting up to 256 MiB from an unknown caller.
            self.vcs().resolve_caller(p)?;
        }
        let now = self.monotonic_now_ns();
        let ttl_ns = self.upload_idle_ttl_ns();
        let expires_ns = now_ns().saturating_add(
            i64::try_from(cfg.upload_lease_secs.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX),
        );
        let key: UploadKey = (caller.clone(), id);
        let verifier = BaoStreamVerifier::new(id, total_len);
        let chunks = verifier.total_chunks();
        let initial = usize::try_from(total_len.min(4 * 1024 * 1024)).unwrap_or(0);

        {
            let mut uploads = lock(&self.uploads);
            Self::evict_expired_uploads_locked(&mut uploads, now, ttl_ns);
            let replacing = uploads.contains_key(&key);
            if !replacing && uploads.len() >= MAX_CONCURRENT_UPLOADS {
                return Err(OpError::new(
                    WireErrorCode::SizeLimitExceeded,
                    format!("too many concurrent uploads (maximum {MAX_CONCURRENT_UPLOADS})"),
                ));
            }
            let other_bytes: u64 = uploads
                .iter()
                .filter(|(k, _)| *k != &key)
                .map(|(_, u)| u.total_len)
                .fold(0u64, u64::saturating_add);
            if other_bytes.saturating_add(total_len) > MAX_CONCURRENT_UPLOAD_BYTES {
                return Err(OpError::new(
                    WireErrorCode::SizeLimitExceeded,
                    format!(
                        "total concurrent upload bytes would exceed {MAX_CONCURRENT_UPLOAD_BYTES}"
                    ),
                ));
            }
            let lease = LeaseEntry {
                expires_ns,
                shard: shard_of(&id),
                payload_hash: id.to_bytes(),
            };
            self.store.kv_put(
                KvPartition::Leases,
                &lease_key(LeaseKind::Upload, &format!("obj:{}", id.to_hex())),
                &lease.encode(),
            )?;
            uploads.insert(
                key,
                Upload {
                    total_len,
                    verifier,
                    data: Vec::with_capacity(initial),
                    caller_principal: caller,
                    last_activity_ns: now,
                },
            );
        }
        Ok(json!({"id": id, "total_len": total_len, "chunks": chunks, "lease_expires_ns": expires_ns}))
    }

    fn put_obj_chunk(
        &self,
        id: ObjectId,
        chunk_idx: u64,
        caller: Option<Option<String>>,
        payload: &[u8],
    ) -> OpResult<Value> {
        let now = self.monotonic_now_ns();
        let ttl_ns = self.upload_idle_ttl_ns();
        let mut uploads = lock(&self.uploads);
        Self::evict_expired_uploads_locked(&mut uploads, now, ttl_ns);
        let key = Self::resolve_upload_key(&uploads, id, caller)?;
        let Some(up) = uploads.get_mut(&key) else {
            return Err(OpError::new(
                WireErrorCode::NotFound,
                format!("no upload of {id} in progress; send put_obj_start first"),
            ));
        };
        let Upload {
            verifier,
            data,
            last_activity_ns,
            ..
        } = up;
        let res = BaoChunkPacket::decode(payload).and_then(|pkt| {
            if pkt.chunk_idx != chunk_idx {
                return Err(BaoError::UnexpectedChunkIndex {
                    expected: chunk_idx,
                    actual: pkt.chunk_idx,
                });
            }
            verifier.push_chunk(&pkt, data)
        });
        match res {
            Ok(()) => {
                *last_activity_ns = now;
                let next = verifier.next_chunk_idx();
                let total = verifier.total_chunks();
                Ok(json!({"chunk_idx": chunk_idx, "next_chunk_idx": next, "total_chunks": total}))
            }
            Err(e) => {
                uploads.remove(&key);
                Err(OpError::new(
                    WireErrorCode::MissingObject,
                    format!("chunk_idx {chunk_idx} of {id} failed verification ({e}); upload discarded"),
                )
                .with_details(json!({"chunk_idx": chunk_idx})))
            }
        }
    }

    fn put_obj_end(&self, id: ObjectId, caller: Option<Option<String>>) -> OpResult<Value> {
        let now = self.monotonic_now_ns();
        let ttl_ns = self.upload_idle_ttl_ns();
        let up = {
            let mut uploads = lock(&self.uploads);
            Self::evict_expired_uploads_locked(&mut uploads, now, ttl_ns);
            let key = Self::resolve_upload_key(&uploads, id, caller)?;
            uploads.remove(&key).ok_or_else(|| {
                OpError::new(
                    WireErrorCode::NotFound,
                    format!("no upload of {id} in progress; send put_obj_start first"),
                )
            })?
        };
        let Upload {
            total_len,
            verifier,
            data,
            caller_principal,
            ..
        } = up;
        verifier.finish().map_err(|e| {
            OpError::new(WireErrorCode::MissingObject, format!("upload of {id} incomplete: {e}"))
        })?;
        let actual = ObjectId::hash_bytes(&data);
        if actual != id || data.len() as u64 != total_len {
            return Err(OpError::new(
                WireErrorCode::MissingObject,
                format!("uploaded bytes hash to {actual}, expected {id}"),
            ));
        }
        if let Some(p) = caller_principal {
            let vcs = self.vcs();
            let ctx = vcs.resolve_caller(&p)?;
            let ticket = vcs.stage_upload(&ctx, &data)?;
            return serde_json::to_value(ticket).map_err(|e| OpError::invalid(e.to_string()));
        }
        let obj = WotObject::from_cbor_bytes(&data).map_err(|e| {
            OpError::invalid(format!("{id} is not a valid Wot object: {e}"))
        })?;
        let stored = self.store.put_obj(&data)?;
        debug_assert_eq!(stored, id);
        Ok(json!({"id": id, "total_len": total_len, "tag": obj.tag() as u8}))
    }

    // ───────────── objects: get ─────────────

    fn load_obj(store: &FjallPackStore, id: ObjectId) -> OpResult<BaoObject> {
        if store.is_purged(&id)? {
            return Err(OpError::new(WireErrorCode::Purged, format!("{id} has been purged")));
        }
        Ok(store.get_obj_with_bao(&id)?)
    }

    fn get_obj_start(&self, id: ObjectId) -> OpResult<Value> {
        let obj = Self::load_obj(&self.store, id)?;
        let total_len = obj.data.len() as u64;
        let chunks = obj.chunk_groups();
        lock(&self.downloads).insert(id, obj);
        Ok(json!({"id": id, "total_len": total_len, "chunks": chunks}))
    }

    fn get_obj_chunk(&self, rid: &str, id: ObjectId, chunk_idx: u64) -> OpResult<Vec<Frame>> {
        let mut downloads = lock(&self.downloads);
        // A purge that lands mid-download stops the stream (before any further data).
        if self.store.is_purged(&id)? {
            downloads.remove(&id);
            return Err(OpError::new(WireErrorCode::Purged, format!("{id} has been purged")));
        }
        let obj = match downloads.entry(id) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(Self::load_obj(&self.store, id)?),
        };
        let total = obj.chunk_groups();
        let packet = obj
            .chunk_packet(chunk_idx)
            .and_then(|p| p.encode())
            .map_err(|e| {
                OpError::invalid(format!("cannot encode chunk_idx {chunk_idx} of {id}: {e}"))
                    .with_details(json!({"chunk_idx": chunk_idx}))
            })?;
        Ok(vec![try_ok_frame_with_payload(
            rid,
            json!({"chunk_idx": chunk_idx, "total_chunks": total}),
            packet,
        )?])
    }

    // ───────────── refs ─────────────

    fn cas_batch_ref_commit(
        &self,
        shard: u8,
        updates: &[RefCommitUpdate],
        main_append: Option<&MainAppendSpec>,
    ) -> OpResult<Value> {
        if usize::from(shard) >= SHARD_COUNT {
            return Err(OpError::invalid(format!("shard {shard} out of range 0..{SHARD_COUNT}")));
        }
        let check_names = |repo: &str, ref_name: &str| -> OpResult<()> {
            check_repo_id(repo)?;
            if ref_name.is_empty() || ref_name.len() > usize::from(u16::MAX) || ref_name.contains('\0') {
                return Err(OpError::invalid(format!("invalid ref name `{ref_name}`")));
            }
            Ok(())
        };
        for u in updates {
            check_names(&u.repo, &u.ref_name)?;
            let s = shard_for_ref(&u.repo, &u.ref_name);
            if s != shard {
                return Err(OpError::invalid(format!(
                    "ref {}:{} lives in shard {s}, not {shard}",
                    u.repo, u.ref_name
                )));
            }
        }
        if let Some(m) = main_append {
            check_names(&m.repo, "main")?;
            let s = main_shard(&m.repo);
            if s != shard {
                return Err(OpError::invalid(format!(
                    "main_append for {} lives in shard {s}, not {shard}",
                    m.repo
                )));
            }
        }

        let mut txn = RefTxn::new(self.backend());
        let mut metas: Vec<(String, ChangeId, ChangeMeta)> = Vec::new();
        for u in updates {
            txn.cas(&RefCas {
                repo: u.repo.clone(),
                ref_name: u.ref_name.clone(),
                expected_seq: u.expected_seq,
                expected_head: u.expected_head,
                new_rev: u.new_rev,
                who: u.who.clone(),
                when_ns: u.when_ns,
                reason: u.reason.clone(),
            })?;
            if let Some(rest) = u.ref_name.strip_prefix("change/")
                && let Ok(cid) = ChangeId::from_str(rest)
            {
                let pos = match metas.iter().position(|(r, c, _)| r == &u.repo && *c == cid) {
                    Some(i) => Some(i),
                    None => read_change_meta(self.backend(), &u.repo, &cid)?.map(|m| {
                        metas.push((u.repo.clone(), cid, m));
                        metas.len() - 1
                    }),
                };
                if let Some(i) = pos {
                    let meta = &mut metas[i].2;
                    if meta.revisions.last() != Some(&u.new_rev) {
                        meta.revisions.push(u.new_rev);
                    }
                }
            }
        }
        for (repo, cid, meta) in &metas {
            stage_change_meta(&mut txn.batch, repo, cid, meta)?;
        }
        if let Some(m) = main_append {
            txn.main_append(
                &m.repo,
                m.main_seq,
                &MainSeqEntry {
                    revision: m.revision_id,
                    tree: m.tree_id,
                    landed_ns: m.landed_ns,
                },
            )?;
        }

        // Objects before refs (§5.2): `commit_durable` calls `flush_objects()` once, then writes
        // the ref rows with `SyncAll`.
        self.store.commit_durable(&txn.batch)?;

        let rows: Vec<Value> = txn
            .rows
            .iter()
            .map(|r| {
                json!({
                    "repo": r.repo,
                    "ref": r.ref_name,
                    "seq": r.seq,
                    "old_rev": r.old_rev,
                    "new_rev": r.new_rev,
                    "prev_sha256": r.prev_sha256,
                    "entry_sha256": r.entry_sha256,
                })
            })
            .collect();
        Ok(json!({
            "shard": shard,
            "rows": rows,
            "main_seq": main_append.map(|m| m.main_seq),
        }))
    }

    // ───────────── API ─────────────

    fn frame_api_reply(rid: &str, reply: wot_vcs::ApiReply) -> OpResult<Vec<Frame>> {
        let mut frames = Vec::with_capacity(1 + reply.payload_frames.len());
        frames.push(try_ok_frame(rid, reply.data)?);
        for (i, p) in reply.payload_frames.into_iter().enumerate() {
            frames.push(try_ok_frame_with_payload(rid, json!({"chunk_idx": i}), p)?);
        }
        Ok(frames)
    }

    fn api_call_with_mode(
        &self,
        rid: &str,
        method: &str,
        caller_principal: &str,
        args: Value,
        payload: &[u8],
        read_only: bool,
    ) -> OpResult<Vec<Frame>> {
        if let Some(repo) = args.get("repo").and_then(Value::as_str) {
            check_repo_id(repo)?;
        }
        let vcs = self.vcs_for_mode(read_only);
        let ctx = vcs.resolve_caller(caller_principal)?;
        let reply = vcs.api_call(method, &ctx, args, payload)?;
        Self::frame_api_reply(rid, reply)
    }

    // ───────────── Config / ACL reload & GC roots ─────────────

    fn reload_acls(&self, header: &Value) -> OpResult<Value> {
        let toml_text = if let Some(inline) = header.get("acls_toml").and_then(Value::as_str) {
            inline.to_owned()
        } else if let Some(path) = header
            .get("path")
            .or_else(|| header.get("acls_path"))
            .and_then(Value::as_str)
        {
            fs::read_to_string(path).map_err(|e| {
                OpError::invalid(format!("cannot read acls `{path}`: {e}"))
            })?
        } else if let Some(path) = rw_read(&self.acls_path).clone() {
            fs::read_to_string(&path).map_err(|e| {
                OpError::invalid(format!("cannot read acls `{}`: {e}", path.display()))
            })?
        } else {
            return Err(OpError::invalid(
                "reload_acls requires `acls_toml`, `path`, or configured `--acls`",
            ));
        };

        let acls = AclConfig::parse_toml(&toml_text)
            .map_err(|e| OpError::invalid(format!("invalid ACLs TOML: {e}")))?;

        let new_epoch = {
            let mut cfg = rw_write(&self.cfg);
            cfg.acls = acls;
            cfg.acl_epoch = cfg.acl_epoch.saturating_add(1);
            cfg.acl_epoch
        };

        let principal = header
            .get("caller_principal")
            .and_then(Value::as_str)
            .unwrap_or("@brain");
        self.record_audit(
            "reload_acls",
            None,
            principal,
            json!({"acl_epoch": new_epoch}),
        )?;

        Ok(json!({
            "ok": true,
            "acl_epoch": new_epoch,
        }))
    }

    fn collect_gc_roots(&self) -> OpResult<Value> {
        let roots = wot_store::collect_all_gc_roots(self.backend())?;
        Ok(json!({ "roots": roots }))
    }

    // ───────────── In-process wot_git bridge (TRIZ #2) ─────────────

    fn git_op(&self, header: &Value) -> OpResult<Value> {
        let op = header.get("op").and_then(Value::as_str).unwrap_or("");
        if let Some(repo) = header.get("repo").and_then(Value::as_str) {
            check_repo_id(repo)?;
        }
        let principal = header
            .get("caller_principal")
            .and_then(Value::as_str);
        let remote_api = header
            .get("remote_api")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || principal.is_some_and(|p| p != RESERVED_BRAIN_USER_ID);
        if remote_api && matches!(op, "git_import" | "git_export") {
            let field = if op == "git_import" { "url" } else { "target" };
            let target_url = header.get(field).and_then(Value::as_str).unwrap_or("");
            let cfg = self.cfg_snapshot();
            let mut sanitized_header;
            let effective_header = if target_url.starts_with("https://") {
                validate_remote_git_url(target_url, &cfg.allowed_git_remote_hosts)?;
                header
            } else {
                let resolved = validate_local_mirror_path(
                    target_url,
                    &cfg.git_mirror_roots,
                    op == "git_import",
                )?;
                sanitized_header = header.clone();
                if let Some(obj) = sanitized_header.as_object_mut() {
                    obj.insert(
                        field.to_owned(),
                        Value::String(resolved.to_string_lossy().into_owned()),
                    );
                }
                &sanitized_header
            };
            let data = wot_git::dispatch_git_op(self.backend(), effective_header)
                .map_err(op_err_from_git)?;
            return self.finish_git_op(op, effective_header, data);
        }
        let data = wot_git::dispatch_git_op(self.backend(), header).map_err(op_err_from_git)?;
        self.finish_git_op(op, header, data)
    }

    fn finish_git_op(&self, op: &str, header: &Value, data: Value) -> OpResult<Value> {
        if op == "git_import" {
            self.store.flush_objects()?;
            let repo = header.get("repo").and_then(Value::as_str).unwrap_or("");
            let last_seq = data
                .get("main_seq_last")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if last_seq > 0 && !repo.is_empty() {
                let last_rev = data
                    .get("main_entries")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.last())
                    .and_then(|item| item.get("rev"))
                    .and_then(|v| serde_json::from_value::<ObjectId>(v.clone()).ok())
                    .or_else(|| {
                        wot_git::import::read_main_seq(self.backend(), repo)
                            .ok()
                            .and_then(|rows| rows.last().map(|e| e.1))
                    });
                if let Some(new_rev) = last_rev {
                    let cur = read_ref_head(self.backend(), repo, "main")?;
                    if cur.is_none_or(|h| h.head != new_rev) {
                        let mut txn = RefTxn::new(self.backend());
                        txn.cas(&RefCas {
                            repo: repo.to_owned(),
                            ref_name: "main".to_owned(),
                            expected_seq: cur.map_or(0, |h| h.seq),
                            expected_head: cur.map(|h| h.head),
                            new_rev,
                            who: "@brain".to_owned(),
                            when_ns: self.monotonic_now_ns(),
                            reason: format!("git_import main@{last_seq}"),
                        })?;
                        self.store.commit_durable(&txn.batch)?;
                    }
                }
            }
            self.record_audit(
                "git_import",
                (!repo.is_empty()).then_some(repo),
                "@brain",
                json!({
                    "tip_rev": data.get("tip_rev"),
                    "main_seq_last": data.get("main_seq_last"),
                    "imported": data.get("imported"),
                }),
            )?;
        } else if op == "git_export" {
            let repo = header.get("repo").and_then(Value::as_str);
            self.record_audit(
                "git_export",
                repo,
                "@brain",
                json!({
                    "tip_rev": data.get("tip_rev"),
                    "tip_git_oid": data.get("tip_git_oid"),
                }),
            )?;
        }
        Ok(data)
    }

    // ───────────── sccache_get (server-side ACL domain hash) ─────────────

    fn sccache_get(
        &self,
        rid: &str,
        header: &Value,
        key_hex: &str,
        input_root: ObjectId,
    ) -> OpResult<Vec<Frame>> {
        if !(8..=128).contains(&key_hex.len())
            || !key_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(OpError::invalid("invalid sccache `key_hex`"));
        }
        if input_root != ObjectId::ZERO && self.store.is_purged(&input_root)? {
            return Err(OpError::new(
                WireErrorCode::Purged,
                format!("input_root {input_root} has been purged"),
            ));
        }
        let prefix = header
            .get("input_root_prefix")
            .and_then(Value::as_str)
            .or_else(|| header.get("path_prefix").and_then(Value::as_str))
            .unwrap_or("");
        let explicit_acl_hash = match header.get("acl_domain_hash") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                serde_json::from_value::<ObjectId>(v.clone())
                    .map_err(|e| OpError::invalid(format!("invalid `acl_domain_hash`: {e}")))?,
            ),
        };
        let explicit_repo = match header.get("repo") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                check_repo_id(s)?;
                Some(s.clone())
            }
            Some(_) => return Err(OpError::invalid("`repo` must be a string")),
        };

        if let Some(acl_hash) = explicit_acl_hash {
            if let Some(frame) = self.try_sccache_hit_by_acl_hash(
                rid,
                key_hex,
                acl_hash,
                explicit_repo.as_deref().unwrap_or(""),
            )? {
                return Ok(vec![frame]);
            }
            return Ok(vec![try_ok_frame(rid, json!({"hit": false}))?]);
        }

        let input_root_in_store =
            input_root != ObjectId::ZERO && self.store.has_obj(&input_root)?;
        if input_root != ObjectId::ZERO && !input_root_in_store && explicit_repo.is_none() {
            if let Some(frame) =
                self.try_sccache_hit_by_acl_hash(rid, key_hex, input_root, "")?
            {
                return Ok(vec![frame]);
            }
            return Ok(vec![try_ok_frame(rid, json!({"hit": false}))?]);
        }

        let cfg = self.cfg_snapshot();
        let all_known_repos = || -> OpResult<Vec<String>> {
            let mut repos = BTreeSet::new();
            for (k, _) in self.store.kv_prefix_scan(KvPartition::Repos, &[])? {
                if let Ok(r) = std::str::from_utf8(&k)
                    && validate_repo_id(r).is_ok()
                {
                    repos.insert(r.to_owned());
                }
            }
            for (k, _) in self.store.kv_prefix_scan(KvPartition::MainSeq, &[])? {
                if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 1)
                    && validate_repo_id(r).is_ok()
                {
                    repos.insert(r.to_owned());
                }
            }
            for (k, _) in self.store.kv_prefix_scan(KvPartition::RefHeads, &[])? {
                if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 1)
                    && validate_repo_id(r).is_ok()
                {
                    repos.insert(r.to_owned());
                }
            }
            repos.extend(cfg.acls.repos.keys().cloned());
            Ok(repos.into_iter().collect())
        };

        let candidates: Vec<String> = if let Some(r) = explicit_repo {
            if input_root_in_store {
                let known = all_known_repos()?;
                let r_owns = self.repo_owns_input_root(&r, &input_root)?;
                if !r_owns
                    && known
                        .iter()
                        .any(|other| other != &r && self.repo_owns_input_root(other, &input_root).unwrap_or(false))
                {
                    return Ok(vec![try_ok_frame(rid, json!({"hit": false}))?]);
                }
            }
            vec![r]
        } else if input_root_in_store {
            let known = all_known_repos()?;
            let mut matched = Vec::new();
            for r in &known {
                if self.repo_owns_input_root(r, &input_root)? {
                    matched.push(r.clone());
                }
            }
            if matched.is_empty() && known.is_empty() {
                vec![String::new()]
            } else {
                matched
            }
        } else {
            let known = all_known_repos()?;
            if known.is_empty() {
                vec![String::new()]
            } else {
                known
            }
        };

        let dir = KvPrincipalDirectory::new(self.backend());
        for r in candidates {
            let repo_epoch = if r.is_empty() {
                0
            } else {
                dir.repo(&r)?.map_or(0, |rec| rec.acl_epoch)
            };
            let effective_epoch = cfg.acl_epoch.max(repo_epoch);
            let acl_hash = cfg.acls.acl_domain_hash(&r, effective_epoch, prefix);
            if let Some(frame) =
                self.try_sccache_hit_by_acl_hash(rid, key_hex, acl_hash, &r)?
            {
                return Ok(vec![frame]);
            }
        }

        Ok(vec![try_ok_frame(rid, json!({"hit": false}))?])
    }

    fn try_sccache_hit_by_acl_hash(
        &self,
        rid: &str,
        key_hex: &str,
        acl_hash: ObjectId,
        repo_label: &str,
    ) -> OpResult<Option<Frame>> {
        let acl_bytes = acl_hash.to_bytes();
        let cache_key = sccache_cache_key(&acl_bytes, key_hex);
        let Some(v) = self
            .store
            .kv_get(KvPartition::SccacheCache, &cache_key)?
        else {
            return Ok(None);
        };
        let Ok(entry) = CacheEntry::decode(&v) else {
            self.store.kv_delete(KvPartition::SccacheCache, &cache_key)?;
            return Ok(None);
        };
        let bytes = match self.load_sccache_blob_bytes(&entry.id) {
            Ok(Some(b)) => b,
            Ok(None) | Err(_) => {
                let mut batch = WriteBatch::new();
                batch.delete(KvPartition::SccacheCache, cache_key);
                batch.delete(
                    KvPartition::SccacheLru,
                    sccache_lru_key(entry.last_used_ns, &acl_bytes, key_hex),
                );
                self.store.kv_write_batch(batch)?;
                return Ok(None);
            }
        };
        if bytes.len() > FrameLimits::default().max_stream_chunk {
            return Err(OpError::new(
                WireErrorCode::SizeLimitExceeded,
                format!(
                    "sccache entry {} ({} bytes) exceeds frame chunk limit",
                    entry.id,
                    bytes.len()
                ),
            ));
        }
        let now = self
            .monotonic_now_ns()
            .max(entry.last_used_ns.saturating_add(1));
        let updated = CacheEntry {
            last_used_ns: now,
            ..entry
        };
        let mut batch = WriteBatch::new();
        batch.delete(
            KvPartition::SccacheLru,
            sccache_lru_key(entry.last_used_ns, &acl_bytes, key_hex),
        );
        batch.put(
            KvPartition::SccacheLru,
            sccache_lru_key(now, &acl_bytes, key_hex),
            Vec::new(),
        );
        batch.put(
            KvPartition::SccacheCache,
            cache_key,
            updated.encode().to_vec(),
        );
        self.store.kv_write_batch(batch)?;

        Ok(Some(try_ok_frame_with_payload(
            rid,
            json!({
                "hit": true,
                "repo": repo_label,
                "blob_id": entry.id,
                "bytes": bytes.len(),
                "last_used_ns": now,
                "acl_domain_hash": acl_hash,
            }),
            bytes,
        )?))
    }

    fn repo_owns_input_root(&self, repo: &str, input_root: &ObjectId) -> OpResult<bool> {
        if repo.is_empty() {
            return Ok(false);
        }
        let mut target = HashSet::new();
        target.insert(*input_root);
        let full_key = main_seq_key(main_shard(repo), repo, 0);
        let prefix = &full_key[..full_key.len() - 8];
        let mut visited = HashSet::new();
        for (_, v) in self.store.kv_prefix_scan(KvPartition::MainSeq, prefix)? {
            if let Ok(entry) = MainSeqEntry::decode(&v)
                && (entry.tree == *input_root
                    || entry.revision == *input_root
                    || self.object_reaches_purged_with_visited(
                        entry.tree,
                        &target,
                        &mut visited,
                    ))
            {
                return Ok(true);
            }
        }
        for (k, v) in self.store.kv_prefix_scan(KvPartition::RefHeads, &[])? {
            let Some((r_name, _, _)) = parse_len_prefixed_repo(&k, 1) else {
                continue;
            };
            if r_name != repo {
                continue;
            }
            if let Ok(head) = wot_vcs::RefHead::decode(&v)
                && (head.head == *input_root
                    || self.object_reaches_purged_with_visited(
                        head.head,
                        &target,
                        &mut visited,
                    ))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn sccache_put(
        &self,
        header: &Value,
        key_hex: &str,
        input_root: Option<ObjectId>,
        acl_domain_hash: Option<ObjectId>,
        repo: Option<&str>,
        input_root_prefix: Option<&str>,
        data_b64: Option<&str>,
        payload: &[u8],
    ) -> OpResult<Value> {
        if !(8..=128).contains(&key_hex.len())
            || !key_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(OpError::invalid("invalid sccache `key_hex`"));
        }
        if let Some(root) = input_root
            && root != ObjectId::ZERO
            && self.store.is_purged(&root)?
        {
            return Err(OpError::new(
                WireErrorCode::Purged,
                format!("input_root {root} has been purged"),
            ));
        }
        let bytes = if !payload.is_empty() {
            payload.to_vec()
        } else if let Some(encoded) = data_b64 {
            b64(encoded, "data_b64")?
        } else {
            Vec::new()
        };
        if bytes.len() > FrameLimits::default().max_stream_chunk {
            return Err(OpError::new(
                WireErrorCode::SizeLimitExceeded,
                format!(
                    "sccache payload ({} bytes) exceeds frame chunk limit",
                    bytes.len()
                ),
            ));
        }
        let acl_hash = if let Some(h) = acl_domain_hash {
            h
        } else {
            let prefix = input_root_prefix
                .or_else(|| header.get("path_prefix").and_then(Value::as_str))
                .unwrap_or("");
            let r = if let Some(r_str) = repo {
                check_repo_id(r_str)?;
                r_str.to_owned()
            } else if let Some(root) = input_root
                && root != ObjectId::ZERO
                && self.store.has_obj(&root)?
            {
                let mut found = None;
                for (k, _) in self.store.kv_prefix_scan(KvPartition::Repos, &[])? {
                    if let Ok(cand) = std::str::from_utf8(&k)
                        && validate_repo_id(cand).is_ok()
                        && self.repo_owns_input_root(cand, &root)?
                    {
                        found = Some(cand.to_owned());
                        break;
                    }
                }
                found.unwrap_or_default()
            } else {
                String::new()
            };
            let cfg = self.cfg_snapshot();
            let dir = KvPrincipalDirectory::new(self.backend());
            let repo_epoch = if r.is_empty() {
                0
            } else {
                dir.repo(&r)?.map_or(0, |rec| rec.acl_epoch)
            };
            cfg.acls
                .acl_domain_hash(&r, cfg.acl_epoch.max(repo_epoch), prefix)
        };

        let cbor = WotObject::Blob(BlobObject::Inline(bytes.clone()))
            .to_cbor_bytes()
            .map_err(|e| OpError::invalid(format!("failed to encode sccache blob: {e}")))?;
        let expected_id = ObjectId::hash_bytes(&cbor);
        if self.store.is_purged(&expected_id)? {
            return Err(OpError::new(
                WireErrorCode::Purged,
                format!("sccache artifact blob {expected_id} has been purged"),
            ));
        }
        let blob_id = self.store.put_obj(&cbor)?;
        let acl_bytes = acl_hash.to_bytes();
        let cache_key = sccache_cache_key(&acl_bytes, key_hex);
        let now = self.monotonic_now_ns();
        let mut batch = WriteBatch::new();
        if let Some(old_raw) = self.store.kv_get(KvPartition::SccacheCache, &cache_key)?
            && let Ok(old) = CacheEntry::decode(&old_raw)
        {
            batch.delete(
                KvPartition::SccacheLru,
                sccache_lru_key(old.last_used_ns, &acl_bytes, key_hex),
            );
        }
        let entry = CacheEntry {
            id: blob_id,
            last_used_ns: now,
            bytes: bytes.len() as u64,
        };
        batch.put(
            KvPartition::SccacheCache,
            cache_key,
            entry.encode().to_vec(),
        );
        batch.put(
            KvPartition::SccacheLru,
            sccache_lru_key(now, &acl_bytes, key_hex),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;

        Ok(json!({
            "stored": true,
            "blob_id": blob_id,
            "bytes": bytes.len(),
            "last_used_ns": now,
            "acl_domain_hash": acl_hash,
        }))
    }

    fn load_sccache_blob_bytes(&self, id: &ObjectId) -> OpResult<Option<Vec<u8>>> {
        if self.store.is_purged(id)? || !self.store.has_obj(id)? {
            return Ok(None);
        }
        let obj = match self.store.get_model_object(id) {
            Ok(o) => o,
            Err(StoreError::NotFound(_) | StoreError::Purged(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let WotObject::Blob(blob) = obj else {
            return Err(OpError::invalid(format!(
                "sccache entry {id} is not a BlobObject"
            )));
        };
        match blob {
            BlobObject::Inline(b) => Ok(Some(b)),
            BlobObject::Chunked { total_size, chunks } => {
                if total_size > FrameLimits::default().max_stream_chunk as u64 {
                    return Ok(Some(vec![0u8; FrameLimits::default().max_stream_chunk + 1]));
                }
                let mut out = Vec::with_capacity(usize::try_from(total_size).unwrap_or(0));
                for c in chunks {
                    if self.store.is_purged(&c.chunk_id)? {
                        return Ok(None);
                    }
                    match self.store.get_model_object(&c.chunk_id) {
                        Ok(WotObject::Chunk(ch)) => out.extend_from_slice(&ch.data),
                        Ok(_) => {
                            return Err(OpError::invalid(format!(
                                "chunk {} is not a ChunkObject",
                                c.chunk_id
                            )));
                        }
                        Err(StoreError::NotFound(_) | StoreError::Purged(_)) => return Ok(None),
                        Err(e) => return Err(e.into()),
                    }
                }
                Ok(Some(out))
            }
        }
    }

    // ───────────── GC and purge ─────────────

    fn gc_sweep(&self, roots: &[ObjectId], lease_ids: &[ObjectId], min_gc_age_secs: u64) -> OpResult<Value> {
        let mut all_roots = roots.to_vec();
        all_roots.extend_from_slice(lease_ids);
        let cfg = GcConfig {
            now_ns: now_ns(),
            min_gc_age_secs,
            compact: true,
        };
        let rep = self.store.gc(&all_roots, &cfg)?;
        Ok(json!({
            "scanned": rep.scanned,
            "live": rep.live,
            "young_roots": rep.young_roots,
            "swept": rep.swept.iter().collect::<Vec<_>>(),
            "swept_raw_bytes": rep.swept_raw_bytes,
            "skipped_shards": rep.skipped_shards,
            "compactions": rep.compactions.len(),
        }))
    }

    fn collect_all_repos_with_derived(
        &self,
        seed_repo: &str,
        derived_entries: &[KvEntry],
    ) -> OpResult<(BTreeSet<String>, BTreeSet<String>)> {
        let mut repos = BTreeSet::new();
        let mut repos_with_trigram = BTreeSet::new();
        repos.insert(seed_repo.to_owned());
        for (k, _) in self.store.kv_prefix_scan(KvPartition::Repos, &[])? {
            if let Ok(r) = std::str::from_utf8(&k)
                && !r.is_empty()
            {
                repos.insert(r.to_owned());
            }
        }
        for (k, _) in derived_entries {
            if let Some((r, kind, _)) = parse_len_prefixed_repo(k, 0) {
                repos.insert(r.to_owned());
                if kind == wot_derived::DERIVED_KIND_TRIGRAM {
                    repos_with_trigram.insert(r.to_owned());
                }
            }
        }
        for (k, _) in self.store.kv_prefix_scan(KvPartition::MainSeq, &[])? {
            if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 1) {
                repos.insert(r.to_owned());
            }
        }
        for (k, _) in self.store.kv_prefix_scan(KvPartition::RefHeads, &[])? {
            if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 1) {
                repos.insert(r.to_owned());
            }
        }
        Ok((repos, repos_with_trigram))
    }

    fn repo_main_reaches_purged(
        &self,
        repo: &str,
        gone: &HashSet<ObjectId>,
        cache: &mut HashMap<String, bool>,
    ) -> bool {
        if let Some(&tainted) = cache.get(repo) {
            return tainted;
        }
        let full_key = main_seq_key(main_shard(repo), repo, 0);
        let prefix = &full_key[..full_key.len() - 8];
        let Ok(rows) = self.store.kv_prefix_scan(KvPartition::MainSeq, prefix) else {
            cache.insert(repo.to_owned(), true);
            return true;
        };
        let tainted = if rows.is_empty() {
            // No main_seq history in store (e.g. synthetic derived entry): fail safe and scrub.
            true
        } else {
            let mut visited = HashSet::new();
            let mut hit = false;
            for (_, v) in rows {
                if let Ok(entry) = MainSeqEntry::decode(&v) {
                    if self.object_reaches_purged_with_visited(entry.tree, gone, &mut visited)
                        || self.object_reaches_purged_with_visited(
                            entry.revision,
                            gone,
                            &mut visited,
                        )
                    {
                        hit = true;
                        break;
                    }
                } else {
                    hit = true;
                    break;
                }
            }
            hit
        };
        cache.insert(repo.to_owned(), tainted);
        tainted
    }

    fn purge_blob(&self, repo: &str, blob_id: ObjectId, epoch: u64, purged_ns: i64) -> OpResult<Value> {
        check_repo_id(repo)?;
        let rep = self.store.purge_blob_with_chunks(&blob_id, purged_ns)?;
        if epoch != 0 && epoch != rep.epoch {
            tracing::warn!(
                "purge_blob: wotd asked for epoch {epoch}, store assigned epoch {}",
                rep.epoch
            );
        }

        let mut gone = rep.scrubbed_chunks.clone();
        gone.push(blob_id);
        let gone_set: HashSet<ObjectId> = gone.iter().copied().collect();

        let derived_entries = self.store.kv_prefix_scan(KvPartition::Derived, &[])?;
        let (repos, repos_with_trigram) =
            self.collect_all_repos_with_derived(repo, &derived_entries)?;
        let mut derived_rows = 0usize;
        let mut blame_rows = 0usize;
        let mut batch = WriteBatch::new();
        let mut repo_tainted_cache: HashMap<String, bool> = HashMap::new();
        for (k, v) in derived_entries {
            let Some((r_name, kind, subkey)) = parse_len_prefixed_repo(&k, 0) else {
                continue;
            };
            match kind {
                wot_derived::DERIVED_KIND_BLAME => {
                    batch.delete(KvPartition::Derived, k);
                    blame_rows += 1;
                }
                wot_derived::DERIVED_KIND_SCIP => {
                    let rev_bytes = if subkey.len() == 32 {
                        Some(subkey)
                    } else if subkey.len() >= 33 && matches!(subkey[0], 0..=3) {
                        Some(&subkey[1..33])
                    } else {
                        None
                    };
                    let drop_row = if let Some(rb) = rev_bytes
                        && let Ok(rev_id) = ObjectId::from_slice(rb)
                    {
                        match self.store.get_model_object(&rev_id) {
                            Ok(_) => self.object_reaches_purged(rev_id, &gone_set),
                            Err(_) => true,
                        }
                    } else {
                        true
                    };
                    if drop_row {
                        batch.delete(KvPartition::Derived, k);
                        derived_rows += 1;
                    }
                }
                wot_derived::DERIVED_KIND_CHECK_RUNS => {
                    if self.check_run_row_reaches_purged(subkey, &v, &gone_set) {
                        batch.delete(KvPartition::Derived, k);
                        derived_rows += 1;
                    }
                }
                wot_derived::DERIVED_KIND_HISTORY
                | wot_derived::DERIVED_KIND_PKG_GRAPH
                | wot_derived::DERIVED_KIND_OWNERS
                    if self.repo_main_reaches_purged(r_name, &gone_set, &mut repo_tainted_cache) =>
                {
                    batch.delete(KvPartition::Derived, k);
                    derived_rows += 1;
                }
                _ => {}
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }

        let repo_vec: Vec<String> = repos.iter().cloned().collect();
        let cg_rep = wot_derived::purge_code_graph_and_scip_for_blobs(
            self.backend(),
            &repo_vec,
            &gone_set,
        )
        .map_err(VcsError::from)?;
        derived_rows +=
            cg_rep.kind3_dropped + cg_rep.kind6_dropped + cg_rep.kind8_dropped + cg_rep.kind8_rewritten;
        for r in &repos_with_trigram {
            wot_search::purge_trigram_blob(self.backend(), r, &blob_id).map_err(VcsError::from)?;
        }

        let reapi_rows = self.drop_reapi_digest_refs(&gone_set)?;
        let sccache_rows = self.drop_sccache_refs(&gone_set)?;
        let cache_rows = self.drop_action_cache_refs(&gone)?;
        let media_rows = self.mark_external_media_purged(&gone_set, rep.epoch, purged_ns)?;

        self.record_audit(
            "purge_blob",
            Some(repo),
            "@brain",
            json!({
                "blob_id": rep.blob_id,
                "epoch": rep.epoch,
                "repos_scrubbed": repos.len(),
                "derived_rows_dropped": derived_rows,
                "reapi_digest_rows_dropped": reapi_rows,
                "sccache_rows_dropped": sccache_rows,
                "action_cache_rows_dropped": cache_rows,
                "external_media_purged": media_rows,
            }),
        )?;

        Ok(json!({
            "epoch": rep.epoch,
            "requested_epoch": epoch,
            "blob_id": rep.blob_id,
            "scrubbed_chunks": rep.scrubbed_chunks,
            "shared_chunks_kept": rep.shared_chunks_kept,
            "shards_rewritten": rep.shards_rewritten,
            "segments_rewritten": rep.segments_rewritten,
            "blame_rows_dropped": blame_rows,
            "derived_rows_dropped": derived_rows,
            "reapi_digest_rows_dropped": reapi_rows,
            "sccache_rows_dropped": sccache_rows,
            "action_cache_rows_dropped": cache_rows,
            "external_media_purged": media_rows,
            "repos_scrubbed": repos.len(),
        }))
    }

    fn check_run_row_reaches_purged(
        &self,
        subkey: &[u8],
        val: &[u8],
        gone_set: &HashSet<ObjectId>,
    ) -> bool {
        let rev_bytes = if subkey.len() == 48 {
            Some(&subkey[16..48])
        } else if subkey.len() == 32 {
            Some(subkey)
        } else {
            None
        };
        if let Some(rb) = rev_bytes
            && let Ok(rev_id) = ObjectId::from_slice(rb)
            && self.object_reaches_purged(rev_id, gone_set)
        {
            return true;
        }
        let Ok(parsed) = serde_json::from_slice::<Value>(val) else {
            return true;
        };
        self.json_value_reaches_purged(&parsed, gone_set)
    }

    fn json_value_reaches_purged(&self, val: &Value, gone_set: &HashSet<ObjectId>) -> bool {
        match val {
            Value::String(s) => {
                let hex_part = s.strip_prefix("blake3:").unwrap_or(s.as_str());
                if hex_part.len() == 64
                    && let Ok(oid) = ObjectId::from_hex(hex_part)
                {
                    if gone_set.contains(&oid) || self.object_reaches_purged(oid, gone_set) {
                        return true;
                    }
                    if let Ok(WotObject::ActionResult(ar)) = self.store.get_model_object(&oid) {
                        let c = &ar.core;
                        if [
                            Some(c.action_id),
                            Some(c.stdout),
                            Some(c.stderr),
                            Some(c.output_tree),
                            c.diagnostics,
                        ]
                        .into_iter()
                        .flatten()
                        .any(|root| self.object_reaches_purged(root, gone_set))
                        {
                            return true;
                        }
                    }
                }
                false
            }
            Value::Array(items) => items
                .iter()
                .any(|item| self.json_value_reaches_purged(item, gone_set)),
            Value::Object(map) => map
                .values()
                .any(|item| self.json_value_reaches_purged(item, gone_set)),
            _ => false,
        }
    }

    fn drop_reapi_digest_refs(&self, gone_set: &HashSet<ObjectId>) -> OpResult<usize> {
        let mut batch = WriteBatch::new();
        let mut n = 0usize;
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ReapiDigestMap, &[])? {
            let refs_gone = match ObjectId::from_slice(&v) {
                Ok(oid) => {
                    gone_set.contains(&oid)
                        || self.store.is_purged(&oid)?
                        || self.object_reaches_purged(oid, gone_set)
                }
                Err(_) => true,
            };
            if refs_gone {
                batch.delete(KvPartition::ReapiDigestMap, k);
                n += 1;
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(n)
    }

    fn mark_external_media_purged(
        &self,
        gone_set: &HashSet<ObjectId>,
        epoch: u64,
        purged_ns: i64,
    ) -> OpResult<usize> {
        let mut batch = WriteBatch::new();
        let mut count = 0usize;
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ExternalMedia, &[0x01])? {
            let Ok(CborValue::Map(entries)) = CborValue::decode(&v) else {
                continue;
            };
            let cv = CborValue::Map(entries.clone());
            let Ok(mut r) = IntMapReader::from_value(&cv) else {
                continue;
            };
            let Some(att_val) = r.take_opt(0) else {
                continue;
            };
            let Ok(mut ar) = IntMapReader::from_value(att_val) else {
                continue;
            };
            if ar.take_opt(0).and_then(|x| x.as_u8().ok()) != Some(0) {
                continue;
            }
            let Some(CborValue::Bytes(blob_raw)) = ar.take_opt(3) else {
                continue;
            };
            let Ok(bid) = ObjectId::from_slice(blob_raw) else {
                continue;
            };
            if !gone_set.contains(&bid) {
                continue;
            }
            let mut updated = IntKeyMap::new();
            for (k_val, val) in entries {
                if let Ok(key_u64) = k_val.as_u64()
                    && key_u64 != 1
                    && key_u64 != 6
                {
                    updated.insert(key_u64, val);
                }
            }
            updated.insert(1, CborValue::uint(2)); // state_u8 = 2 (purged)
            let mut pmeta = IntKeyMap::new();
            pmeta.insert(0, CborValue::sint(purged_ns));
            pmeta.insert(1, CborValue::uint(epoch));
            updated.insert(6, pmeta.into_value());
            batch.put(
                KvPartition::ExternalMedia,
                k,
                updated.encode().map_err(StoreError::from)?,
            );
            count += 1;
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(count)
    }

    fn store_verify(
        &self,
        strict: bool,
        unreachable: bool,
        full: bool,
        roots: &[ObjectId],
        overrides: &std::collections::BTreeMap<String, String>,
    ) -> OpResult<Value> {
        let mut opts = wot_store::VerifyOptions {
            strict,
            unreachable,
            full,
            roots: roots.to_vec(),
            overrides: std::collections::BTreeMap::new(),
        };
        for (k, v) in overrides {
            opts.apply_override_str(&format!("{k}={v}"))
                .map_err(|e| OpError::invalid(e.to_string()))?;
        }
        let report = wot_store::verify_pack_store(&self.store, &opts)?;
        serde_json::to_value(&report)
            .map_err(|e| OpError::invalid(format!("failed to serialize verify report: {e}")))
    }

    /// Delete `action_cache` (+ LRU) rows whose result (or action inputs) reaches any of `gone`.
    fn drop_action_cache_refs(&self, gone: &[ObjectId]) -> OpResult<usize> {
        let gone_set: HashSet<ObjectId> = gone.iter().copied().collect();
        let mut batch = WriteBatch::new();
        let mut n = 0usize;
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ActionCache, &[])? {
            let Ok(entry) = CacheEntry::decode(&v) else { continue };
            let refs_gone = gone_set.contains(&entry.id)
                || match self.store.get_model_object(&entry.id) {
                    Ok(WotObject::ActionResult(ar)) => {
                        let c = &ar.core;
                        [
                            Some(c.action_id),
                            Some(c.stdout),
                            Some(c.stderr),
                            Some(c.output_tree),
                            c.diagnostics,
                        ]
                        .into_iter()
                        .flatten()
                        .any(|root| self.object_reaches_purged(root, &gone_set))
                    }
                    Ok(_) | Err(_) => true,
                };
            if refs_gone && k.len() == 64 {
                let action_id = ObjectId::from_slice(&k[..32]).map_err(|e| OpError::invalid(e.to_string()))?;
                let acl: [u8; 32] = k[32..].try_into().expect("32 bytes");
                batch.delete(KvPartition::ActionCache, k.clone());
                batch.delete(
                    KvPartition::ActionCacheLru,
                    action_cache_lru_key(entry.last_used_ns, &action_id, &acl).to_vec(),
                );
                n += 1;
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(n)
    }

    fn drop_sccache_refs(&self, gone_set: &HashSet<ObjectId>) -> OpResult<usize> {
        let mut batch = WriteBatch::new();
        let mut n = 0usize;
        for (k, v) in self.store.kv_prefix_scan(KvPartition::SccacheCache, &[])? {
            let entry_opt = CacheEntry::decode(&v).ok();
            let refs_gone = match entry_opt {
                Some(entry) => {
                    gone_set.contains(&entry.id)
                        || !self.store.has_obj(&entry.id)?
                        || self.object_reaches_purged(entry.id, gone_set)
                }
                None => true,
            };
            if refs_gone {
                batch.delete(KvPartition::SccacheCache, k.clone());
                if let Some(entry) = entry_opt
                    && k.len() > 32
                {
                    let acl: [u8; 32] = k[..32].try_into().expect("32 bytes");
                    let key_hex = String::from_utf8_lossy(&k[32..]);
                    batch.delete(
                        KvPartition::SccacheLru,
                        sccache_lru_key(entry.last_used_ns, &acl, &key_hex),
                    );
                }
                n += 1;
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(n)
    }

    fn object_reaches_purged(&self, root: ObjectId, gone: &HashSet<ObjectId>) -> bool {
        let mut visited = HashSet::new();
        self.object_reaches_purged_with_visited(root, gone, &mut visited)
    }

    fn object_reaches_purged_with_visited(
        &self,
        root: ObjectId,
        gone: &HashSet<ObjectId>,
        visited: &mut HashSet<ObjectId>,
    ) -> bool {
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            if gone.contains(&id) {
                return true;
            }
            match self.store.get_model_object(&id) {
                Ok(obj) => stack.extend(wot_store::object_children(&obj)),
                Err(StoreError::Purged(_)) => return true,
                Err(StoreError::NotFound(_)) => {}
                Err(_) => return true,
            }
        }
        false
    }

    // ───────────── key-value ─────────────

    fn kv_get(&self, part: &str, key_b64: &str) -> OpResult<Value> {
        let p = KvPartition::from_str(part)?;
        let key = b64(key_b64, "key_b64")?;
        let val = self.store.kv_get(p, &key)?;
        Ok(json!({"found": val.is_some(), "val_b64": val.map(|v| B64.encode(v))}))
    }

    fn kv_put(&self, part: &str, key_b64: &str, val_b64: &str) -> OpResult<Value> {
        let p = writable_partition(part)?;
        let key = b64(key_b64, "key_b64")?;
        let val = b64(val_b64, "val_b64")?;
        self.store.kv_put(p, &key, &val)?;
        Ok(json!({"ok": true}))
    }

    fn kv_cas(&self, part: &str, key_b64: &str, expected_b64: Option<&str>, new_b64: &str) -> OpResult<Value> {
        let p = writable_partition(part)?;
        let key = b64(key_b64, "key_b64")?;
        let expected = expected_b64.map(|e| b64(e, "expected_b64")).transpose()?;
        let new = b64(new_b64, "new_b64")?;
        self.store
            .kv_cas(p, &key, expected.as_deref(), Some(&new))?;
        Ok(json!({"ok": true}))
    }

    fn kv_delete(&self, part: &str, key_b64: &str) -> OpResult<Value> {
        let p = writable_partition(part)?;
        let key = b64(key_b64, "key_b64")?;
        let deleted = self.store.kv_delete(p, &key)?;
        Ok(json!({"deleted": deleted}))
    }

    fn kv_scan(
        &self,
        part: &str,
        prefix_b64: &str,
        limit: Option<usize>,
        cursor_b64: Option<&str>,
    ) -> OpResult<Value> {
        let p = KvPartition::from_str(part)?;
        let prefix = b64(prefix_b64, "prefix_b64")?;
        let cursor = cursor_b64.map(|c| b64(c, "cursor_b64")).transpose()?;
        let cap = limit.unwrap_or(200).clamp(1, 1000);
        let rows = self.store.kv_prefix_scan(p, &prefix)?;
        let mut out = Vec::with_capacity(cap.min(rows.len()));
        let mut has_more = false;
        for (k, v) in rows {
            if let Some(ref cur) = cursor
                && k <= *cur
            {
                continue;
            }
            if out.len() == cap {
                has_more = true;
                break;
            }
            out.push((k, v));
        }
        let next_cursor_b64 = if has_more {
            out.last().map(|(k, _)| B64.encode(k))
        } else {
            None
        };
        let entries: Vec<Value> = out
            .into_iter()
            .map(|(k, v)| {
                json!({
                    "key_b64": B64.encode(k),
                    "val_b64": B64.encode(v),
                })
            })
            .collect();
        Ok(json!({
            "entries": entries,
            "next_cursor_b64": next_cursor_b64,
        }))
    }

    fn dispatch_read_only(&self, req: &WireRequest, header: &Value) -> OpResult<Vec<Frame>> {
        let rid = req.req_id.as_str();
        let agent_tok = Self::effective_agent_token(req);
        let one = |v: OpResult<Value>| v.and_then(|d| try_ok_frame(rid, d).map(|f| vec![f]));
        match &req.op {
            WireOp::GetObjStart { id } => one(self.get_obj_start(*id)),
            WireOp::GetObjChunk { id, chunk_idx } => self.get_obj_chunk(rid, *id, *chunk_idx),
            WireOp::GetObjEnd { id } => {
                let had = lock(&self.downloads).remove(id).is_some();
                one(Ok(json!({"released": had})))
            }
            WireOp::ApiCall {
                method,
                caller_principal,
                args,
            } => {
                if !is_read_plane_method(method) {
                    return Err(OpError::new(
                        WireErrorCode::GrantDenied,
                        format!("method `{method}` is forbidden on the read plane"),
                    ));
                }
                let agent_principal;
                let effective_principal = match agent_tok {
                    Some(tok) => {
                        agent_principal = format!("token:{tok}");
                        agent_principal.as_str()
                    }
                    None => caller_principal.as_str(),
                };
                self.api_call_with_mode(rid, method, effective_principal, args.clone(), &[], true)
            }
            WireOp::BatchRead { ops } => one(self.batch_read_with_budget(
                header,
                req.token.as_deref(),
                agent_tok,
                ops,
                BATCH_READ_DEADLINE,
                true,
            )),
            WireOp::StreamBlob {
                repo,
                id,
                offset,
                len,
                attachment_id,
            } => self.stream_blob(
                rid,
                header,
                req.token.as_deref(),
                agent_tok,
                repo.as_deref(),
                *id,
                *offset,
                *len,
                attachment_id.as_deref(),
            ),
            WireOp::Search { .. }
            | WireOp::Symbols { .. }
            | WireOp::Map { .. }
            | WireOp::Impact { .. } => self.dispatch_code_query_op(req, header, &[], true),
            WireOp::SymbolsIngest { .. } => Err(OpError::new(
                WireErrorCode::GrantDenied,
                "op `symbols_ingest` is forbidden on the read plane",
            )),
            other => {
                if let Some((method, _)) = Self::vcs_method_for_wire_op(other)
                    && is_read_plane_method(method)
                {
                    return self.dispatch_direct_vcs_op(
                        rid, method, false, req, header, &[], true,
                    );
                }
                let name = serde_json::to_value(other)
                    .ok()
                    .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "unknown".to_owned());
                Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    format!("op `{name}` is forbidden on the read plane"),
                ))
            }
        }
    }

    fn vcs_method_for_wire_op(op: &WireOp) -> Option<(&'static str, bool)> {
        match op {
            WireOp::Read { .. } => Some(("read", false)),
            WireOp::List { .. } => Some(("list", false)),
            WireOp::Stat { .. } => Some(("stat", false)),
            WireOp::Diff { .. } => Some(("diff", false)),
            WireOp::Show { .. } => Some(("show", false)),
            WireOp::Log { .. } => Some(("log", false)),
            WireOp::Blame { .. } => Some(("blame", false)),
            WireOp::MergeBase { .. } => Some(("merge_base", false)),
            WireOp::ResolvePrefix { .. } => Some(("resolve_prefix", false)),
            WireOp::Findings { .. } => Some(("findings", false)),
            WireOp::Commit { .. } => Some(("commit", false)),
            WireOp::ChangeCreate { .. } => Some(("change_create", false)),
            WireOp::ChangeAmend { .. } => Some(("change_amend", false)),
            WireOp::MoveChange { .. } => Some(("move_change", false)),
            WireOp::SplitChange { .. } => Some(("split_change", false)),
            WireOp::SplitByOwner { .. } => Some(("split_by_owner", false)),
            WireOp::FoldChange { .. } => Some(("fold_change", false)),
            WireOp::Describe { .. } => Some(("describe", false)),
            WireOp::UndoChange { .. } => Some(("undo_change", false)),
            WireOp::ResolveConflict { .. } => Some(("resolve_conflict", false)),
            WireOp::DropChange { .. } => Some(("drop_change", false)),
            WireOp::ExportNameSet { .. } => Some(("export_name_set", false)),
            WireOp::ExportNameList { .. } => Some(("export_name_list", false)),
            WireOp::ExportNameDelete { .. } => Some(("export_name_delete", false)),
            WireOp::Handoff { .. } => Some(("handoff", false)),
            WireOp::Approve { .. } => Some(("approve", false)),
            WireOp::Comment { .. } => Some(("comment", false)),
            WireOp::Comments { .. } => Some(("comments", false)),
            WireOp::CommentResolve { .. } => Some(("comment_resolve", false)),
            WireOp::Check { .. } => Some(("check", false)),
            WireOp::Submit { .. } => Some(("submit", false)),
            WireOp::Land { .. } => Some(("land", false)),
            WireOp::Status { .. } => Some(("status", false)),
            WireOp::Radar { .. } => Some(("radar", false)),
            WireOp::Pin { .. } => Some(("pin", false)),
            WireOp::Unpin { .. } => Some(("unpin", false)),
            WireOp::ReleaseCreate { .. } => Some(("release_create", false)),
            WireOp::ReleaseCherryPick { .. } => Some(("release_cherry_pick", false)),
            WireOp::SyncPull { .. } => Some(("sync_pull", false)),
            WireOp::SyncPush { .. } => Some(("sync_push", false)),
            WireOp::BundleImport { .. } => Some(("bundle_import", false)),
            WireOp::ThreadCreate { .. } => Some(("thread_create", false)),
            WireOp::ThreadList { .. } => Some(("thread_list", false)),
            WireOp::ThreadGet { .. } => Some(("thread_get", false)),
            WireOp::ThreadEdit { .. } => Some(("thread_edit", false)),
            WireOp::ThreadPostCreate { .. } => Some(("thread_post_create", false)),
            WireOp::ThreadLinkChange { .. } => Some(("thread_link_change", false)),
            WireOp::ThreadClose { .. } => Some(("thread_close", false)),
            WireOp::ThreadReopen { .. } => Some(("thread_reopen", false)),
            WireOp::ThreadPromote { .. } => Some(("thread_promote", false)),
            WireOp::ThreadAcceptAnswer { .. } => Some(("thread_accept_answer", false)),
            WireOp::ThreadLock { .. } => Some(("thread_lock", false)),
            WireOp::AttachmentStage { .. } => Some(("attachment_stage", false)),
            WireOp::AttachmentInfo { .. } => Some(("attachment_info", false)),
            WireOp::AttachmentUploadInit { .. } => Some(("attachment_upload_init", false)),
            WireOp::AttachmentUploadChunk { .. } => Some(("attachment_upload_chunk", false)),
            WireOp::AttachmentUploadFinish { .. } => Some(("attachment_upload_finish", false)),
            WireOp::AttachmentS3Stage { .. } => Some(("attachment_s3_stage", true)),
            WireOp::AttachmentS3Complete { .. } => Some(("attachment_s3_complete", true)),
            WireOp::AttachmentS3ReadMeta { .. } => Some(("attachment_s3_read_meta", true)),
            WireOp::AttachmentS3Purge { .. } => Some(("attachment_s3_purge", true)),
            WireOp::AttachmentS3PurgeOutboxList {} => Some(("attachment_s3_purge_outbox_list", true)),
            WireOp::AttachmentS3PurgeOutboxAck { .. } => Some(("attachment_s3_purge_outbox_ack", true)),
            WireOp::AttachmentS3ListDeks { .. } => Some(("attachment_s3_list_deks", true)),
            WireOp::AttachmentS3Rewrap { .. } => Some(("attachment_s3_rewrap", true)),
            WireOp::AttachmentS3ReapOrphans { .. } => Some(("attachment_s3_reap_orphans", true)),
            WireOp::ForgeOnChangeLanded { .. } => Some(("forge_on_change_landed", true)),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_direct_vcs_op(
        &self,
        rid: &str,
        method: &str,
        allow_default_brain: bool,
        req: &WireRequest,
        header: &Value,
        payload: &[u8],
        read_only: bool,
    ) -> OpResult<Vec<Frame>> {
        let mut args = header.clone();
        if let Some(repo) = args.get("repo").and_then(Value::as_str) {
            check_repo_id(repo)?;
        }
        if let Some(obj) = args.as_object_mut() {
            for k in ENVELOPE_KEYS {
                obj.remove(k);
            }
            obj.remove("caller_principal");
        }
        let agent_tok = Self::effective_agent_token(req);
        let (vcs, ctx) = if let Some(principal) =
            self.resolve_optional_principal(header, req.token.as_deref(), agent_tok)
        {
            let vcs = self.vcs_for_mode(read_only);
            let ctx = vcs.resolve_caller(&principal)?;
            (vcs, ctx)
        } else if allow_default_brain && !read_only {
            let vcs = self.vcs_for_mode(false);
            let ctx = vcs.resolve_caller(RESERVED_BRAIN_USER_ID)?;
            (vcs, ctx)
        } else {
            return Err(OpError::new(
                WireErrorCode::Unauthenticated,
                "request requires caller_principal, token, or agent_token",
            ));
        };
        let reply = vcs.api_call(method, &ctx, args, payload)?;
        Self::frame_api_reply(rid, reply)
    }

    fn authenticate_request_caller(
        &self,
        header: &Value,
        req: &WireRequest,
        read_only: bool,
    ) -> OpResult<(WotVcsEngine<'_>, wot_model::SessionContext)> {
        let agent_tok = Self::effective_agent_token(req);
        let Some(principal) =
            self.resolve_optional_principal(header, req.token.as_deref(), agent_tok)
        else {
            return Err(OpError::new(
                WireErrorCode::Unauthenticated,
                "request requires caller_principal, token, or agent_token",
            ));
        };
        let vcs = self.vcs_for_mode(read_only);
        let ctx = vcs.resolve_caller(&principal)?;
        Ok((vcs, ctx))
    }

    fn dispatch_code_query_op(
        &self,
        req: &WireRequest,
        header: &Value,
        payload: &[u8],
        read_only: bool,
    ) -> OpResult<Vec<Frame>> {
        let rid = req.req_id.as_str();
        let (method, repo, mut args, op_overlay) = match &req.op {
            WireOp::Search {
                repo,
                regex,
                at,
                fixed_strings,
                paths,
                limit,
                cursor,
                overlay,
            } => (
                "search",
                repo.as_str(),
                json!({
                    "repo": repo,
                    "regex": regex,
                    "at": at.to_string(),
                    "fixed_strings": fixed_strings,
                    "paths": paths,
                    "limit": limit,
                    "cursor": cursor,
                }),
                overlay.as_ref(),
            ),
            WireOp::Symbols {
                repo,
                name,
                at,
                prefix,
                kind,
                role,
                paths,
                limit,
                cursor,
                overlay,
            } => (
                "symbols",
                repo.as_str(),
                json!({
                    "repo": repo,
                    "name": name,
                    "at": at.to_string(),
                    "prefix": prefix,
                    "kind": kind,
                    "role": role,
                    "paths": paths,
                    "limit": limit,
                    "cursor": cursor,
                }),
                overlay.as_ref(),
            ),
            WireOp::SymbolsIngest { repo, at, scip_b64 } => {
                if read_only {
                    return Err(OpError::new(
                        WireErrorCode::GrantDenied,
                        "op `symbols_ingest` is forbidden on the read plane",
                    ));
                }
                (
                    "symbols_ingest",
                    repo.as_str(),
                    json!({
                        "repo": repo,
                        "at": at.to_string(),
                        "scip_b64": scip_b64,
                    }),
                    None,
                )
            }
            WireOp::Map {
                repo,
                at,
                paths,
                depth,
                detail,
                budget_tokens,
                compare,
                refresh,
                overlay,
            } => (
                "map",
                repo.as_str(),
                json!({
                    "repo": repo,
                    "at": at.to_string(),
                    "paths": paths,
                    "depth": depth,
                    "detail": detail,
                    "budget_tokens": budget_tokens,
                    "compare": compare,
                    "refresh": refresh,
                }),
                overlay.as_ref(),
            ),
            WireOp::Impact {
                repo,
                at,
                symbols,
                paths,
                from,
                to,
                direction,
                depth,
                limit,
                cursor,
                budget_tokens,
                include_heuristic,
                cold_index,
                overlay,
            } => (
                "impact",
                repo.as_str(),
                json!({
                    "repo": repo,
                    "at": at.to_string(),
                    "symbols": symbols,
                    "paths": paths,
                    "from": from,
                    "to": to,
                    "direction": direction,
                    "depth": depth,
                    "limit": limit,
                    "cursor": cursor,
                    "budget_tokens": budget_tokens,
                    "include_heuristic": include_heuristic,
                    "cold_index": cold_index,
                }),
                overlay.as_ref(),
            ),
            _ => unreachable!("dispatch_code_query_op called with unexpected op"),
        };

        check_repo_id(repo)?;
        if let Some(obj) = args.as_object_mut() {
            if let Some(ov) = op_overlay.or_else(|| header.get("overlay")) {
                obj.insert("overlay".to_owned(), ov.clone());
            }
            if let Some(bb) = header.get("byte_budget") {
                obj.insert("byte_budget".to_owned(), bb.clone());
            }
        }
        let (vcs, ctx) = self.authenticate_request_caller(header, req, read_only)?;
        let reply = vcs.api_call(method, &ctx, args, payload)?;
        Self::frame_api_reply(rid, reply)
    }

    fn resolve_optional_principal(
        &self,
        header: &Value,
        token: Option<&str>,
        agent_token: Option<&str>,
    ) -> Option<String> {
        if let Some(tok) = agent_token.filter(|s| !s.is_empty()) {
            return Some(format!("token:{tok}"));
        }
        header
            .get("caller_principal")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| token.map(|t| format!("token:{t}")))
    }

    fn batch_read_with_budget(
        &self,
        header: &Value,
        token: Option<&str>,
        agent_token: Option<&str>,
        ops: &[BatchReadItem],
        budget: Duration,
        read_only: bool,
    ) -> OpResult<Value> {
        let Some(principal) = self.resolve_optional_principal(header, token, agent_token) else {
            return Err(OpError::new(
                WireErrorCode::Unauthenticated,
                "batch_read requires caller_principal, token, or agent_token",
            ));
        };
        let ir = build_api_schema_ir();
        let plan: Vec<(&str, Option<&[String]>)> = ops
            .iter()
            .map(|item| (item.method.as_str(), item.fields.as_deref()))
            .collect();
        if let Err((edge, msg)) = validate_batch_plan(&ir, &plan) {
            let code = if edge == "mutating_op_in_batch" {
                WireErrorCode::GrantDenied
            } else {
                WireErrorCode::PathInvalid
            };
            return Err(OpError::new(code, msg));
        }
        for item in ops {
            if !is_read_plane_method(&item.method) {
                return Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    format!("method `{}` is forbidden inside batch_read", item.method),
                ));
            }
        }

        let vcs = self.vcs_for_mode(read_only);
        let ctx = vcs.resolve_caller(&principal)?;
        let deadline = Instant::now() + budget;
        let mut results = Vec::with_capacity(ops.len());
        for (idx, item) in ops.iter().enumerate() {
            if Instant::now() >= deadline {
                for skipped in &ops[idx..] {
                    results.push(json!({
                        "id": skipped.id,
                        "ok": false,
                        "err": {
                            "code": WireErrorCode::BrainUnreachable,
                            "msg": "batch_read shared deadline exceeded",
                        },
                    }));
                }
                break;
            }
            if let Some(repo) = item.args.get("repo").and_then(Value::as_str)
                && let Err(e) = check_repo_id(repo)
            {
                results.push(json!({
                    "id": item.id,
                    "ok": false,
                    "err": {"code": e.code, "msg": e.msg},
                }));
                continue;
            }
            let spec = find_op_spec(&ir, &item.method);
            let field_mask = spec
                .and_then(|s| validate_field_mask(s, item.fields.as_deref()).ok());
            let item_res = if item.method == "read" {
                (|| -> VcsResult<Value> {
                    let repo = item
                        .args
                        .get("repo")
                        .and_then(Value::as_str)
                        .ok_or_else(|| VcsError::invalid("missing `repo`"))?;
                    let path = item
                        .args
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or_else(|| VcsError::invalid("missing `path`"))?;
                    let at_raw = item
                        .args
                        .get("at")
                        .and_then(Value::as_str)
                        .ok_or_else(|| VcsError::invalid("missing `at`"))?;
                    let at: wot_vcs::At = at_raw.parse()?;
                    let view = vcs.read(repo, path, &at, &ctx)?;
                    Ok(json!({
                        "path": view.path,
                        "at": at_raw,
                        "size": view.size,
                        "is_binary": view.bytes.contains(&0),
                        "content_b64": B64.encode(&view.bytes),
                    }))
                })()
            } else {
                vcs.api_call(&item.method, &ctx, item.args.clone(), &[])
                    .map(|r| r.data)
            };
            match item_res {
                Ok(mut data) => {
                    if item.fields.is_some()
                        && let Some(obj) = data.as_object_mut()
                        && let Some(allowed) = field_mask
                    {
                        obj.retain(|k, _| allowed.iter().any(|a| a == k));
                    }
                    results.push(json!({
                        "id": item.id,
                        "ok": true,
                        "data": data,
                    }));
                }
                Err(e) => {
                    results.push(json!({
                        "id": item.id,
                        "ok": false,
                        "err": {"code": e.code, "msg": e.msg},
                    }));
                }
            }
        }
        Ok(json!({ "results": results }))
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_blob(
        &self,
        rid: &str,
        header: &Value,
        token: Option<&str>,
        agent_token: Option<&str>,
        repo: Option<&str>,
        id: ObjectId,
        offset: Option<u64>,
        len: Option<u64>,
        attachment_id: Option<&str>,
    ) -> OpResult<Vec<Frame>> {
        let vcs = self.vcs_for_mode(true);
        let ctx = match agent_token.filter(|s| !s.is_empty()) {
            Some(tok) => vcs.resolve_caller(&format!("token:{tok}"))?,
            None => {
                let Some(principal) = self.resolve_optional_principal(header, token, None) else {
                    return Err(OpError::new(
                        WireErrorCode::Unauthenticated,
                        "stream_blob requires caller_principal, token, or agent_token",
                    ));
                };
                vcs.resolve_caller(&principal)?
            }
        };
        if let Some(r) = repo {
            check_repo_id(r)?;
        } else if agent_token.is_some_and(|s| !s.is_empty()) {
            return Err(OpError::new(
                WireErrorCode::GrantDenied,
                "agent_token stream_blob requires explicit `repo` scope",
            ));
        }
        vcs.authorize_stream_blob(&ctx, repo, &id, attachment_id)?;

        let (epoch, obj) = self
            .store
            .read_guarded_if_not_purged(&id, None, || self.store.get_model_object(&id))?;
        let WotObject::Blob(blob) = obj else {
            return Err(OpError::new(
                WireErrorCode::PathInvalid,
                format!("{id} is not a Blob object"),
            ));
        };
        let total_len = blob.total_size();
        let start = offset.unwrap_or(0).min(total_len);
        let max_rem = total_len - start;
        let req_len = len.map_or(max_rem, |l| l.min(max_rem));
        let end = start + req_len;

        if req_len == 0 {
            return Ok(vec![try_ok_frame_with_payload(
                rid,
                json!({
                    "id": id,
                    "offset": start,
                    "len": 0,
                    "total_len": total_len,
                    "purge_epoch": epoch,
                    "eof": true,
                }),
                Vec::new(),
            )?]);
        }

        let mut frames = Vec::new();
        let mut cur_offset = start;
        match blob {
            BlobObject::Inline(bytes) => {
                let slice = &bytes[start as usize..end as usize];
                for chunk in slice.chunks(MAX_STREAM_CHUNK) {
                    let (chunk_epoch, ()) = self.store.read_guarded_if_not_purged(
                        &id,
                        Some(epoch),
                        || Ok(()),
                    )?;
                    let clen = chunk.len() as u64;
                    let eof = cur_offset + clen == end;
                    frames.push(try_ok_frame_with_payload(
                        rid,
                        json!({
                            "id": id,
                            "offset": cur_offset,
                            "len": clen,
                            "total_len": total_len,
                            "purge_epoch": chunk_epoch,
                            "eof": eof,
                        }),
                        chunk.to_vec(),
                    )?);
                    cur_offset += clen;
                }
            }
            BlobObject::Chunked { chunks, .. } => {
                let mut pos: u64 = 0;
                let mut buf: Vec<u8> = Vec::with_capacity(MAX_STREAM_CHUNK);
                for cref in chunks {
                    let c_start = pos;
                    let c_end = pos + cref.chunk_len;
                    pos = c_end;
                    if c_end <= start {
                        continue;
                    }
                    if c_start >= end {
                        break;
                    }
                    let (_, chunk_obj) = self.store.read_guarded_if_not_purged(
                        &cref.chunk_id,
                        Some(epoch),
                        || {
                            if self.store.is_purged(&id)? {
                                return Err(StoreError::Purged(id));
                            }
                            self.store.get_model_object(&cref.chunk_id)
                        },
                    )?;
                    let WotObject::Chunk(chunk) = chunk_obj else {
                        return Err(OpError::new(
                            WireErrorCode::MissingObject,
                            format!("chunk {} has unexpected object type", cref.chunk_id),
                        ));
                    };
                    let slice_start = start.saturating_sub(c_start) as usize;
                    let slice_end = (end.min(c_end) - c_start) as usize;
                    if slice_end > chunk.data.len() {
                        return Err(OpError::new(
                            WireErrorCode::MissingObject,
                            format!("corrupt chunk length for {}", cref.chunk_id),
                        ));
                    }
                    let mut rem = &chunk.data[slice_start..slice_end];
                    while !rem.is_empty() {
                        let space = MAX_STREAM_CHUNK - buf.len();
                        let take = space.min(rem.len());
                        buf.extend_from_slice(&rem[..take]);
                        rem = &rem[take..];
                        if buf.len() == MAX_STREAM_CHUNK {
                            let clen = buf.len() as u64;
                            let eof = cur_offset + clen == end;
                            frames.push(try_ok_frame_with_payload(
                                rid,
                                json!({
                                    "id": id,
                                    "offset": cur_offset,
                                    "len": clen,
                                    "total_len": total_len,
                                    "purge_epoch": epoch,
                                    "eof": eof,
                                }),
                                std::mem::take(&mut buf),
                            )?);
                            cur_offset += clen;
                        }
                    }
                }
                if !buf.is_empty() {
                    let clen = buf.len() as u64;
                    frames.push(try_ok_frame_with_payload(
                        rid,
                        json!({
                            "id": id,
                            "offset": cur_offset,
                            "len": clen,
                            "total_len": total_len,
                            "purge_epoch": epoch,
                            "eof": true,
                        }),
                        buf,
                    )?);
                }
            }
        }
        Ok(frames)
    }

    // ───────────── action cache ─────────────

    fn action_cache_lookup(&self, action_id: &ObjectId, acl: &ObjectId) -> OpResult<Value> {
        let acl = acl.to_bytes();
        let key = action_cache_key(action_id, &acl);
        let Some(v) = self.store.kv_get(KvPartition::ActionCache, &key)? else {
            return Ok(json!({"hit": false}));
        };
        let entry = CacheEntry::decode(&v)?;
        if !self.store.has_obj(&entry.id)? {
            // Result vanished (purged / swept): drop the stale row.
            let mut batch = WriteBatch::new();
            batch.delete(KvPartition::ActionCache, key.to_vec());
            batch.delete(
                KvPartition::ActionCacheLru,
                action_cache_lru_key(entry.last_used_ns, action_id, &acl).to_vec(),
            );
            self.store.kv_write_batch(batch)?;
            return Ok(json!({"hit": false}));
        }
        let now = self.monotonic_now_ns().max(entry.last_used_ns.saturating_add(1));
        let updated = CacheEntry {
            last_used_ns: now,
            ..entry
        };
        let mut batch = WriteBatch::new();
        batch.delete(
            KvPartition::ActionCacheLru,
            action_cache_lru_key(entry.last_used_ns, action_id, &acl).to_vec(),
        );
        batch.put(KvPartition::ActionCacheLru, action_cache_lru_key(now, action_id, &acl).to_vec(), Vec::new());
        batch.put(KvPartition::ActionCache, key.to_vec(), updated.encode().to_vec());
        self.store.kv_write_batch(batch)?;
        Ok(json!({"hit": true, "result_id": entry.id, "bytes": entry.bytes, "last_used_ns": now}))
    }

    fn action_cache_store(&self, action_id: &ObjectId, acl: &ObjectId, result_id: &ObjectId) -> OpResult<Value> {
        let acl = acl.to_bytes();
        let bytes = self.store.get_obj(result_id)?;
        let WotObject::ActionResult(ar) = WotObject::from_cbor_bytes(&bytes)
            .map_err(|e| OpError::invalid(format!("{result_id} does not decode: {e}")))?
        else {
            return Err(OpError::invalid(format!("{result_id} is not an ActionResult")));
        };
        if ar.core.action_id != *action_id {
            return Err(OpError::invalid(format!(
                "ActionResult {result_id} is for action {}, not {action_id}",
                ar.core.action_id
            )));
        }
        ar.verify_signature().map_err(|e| {
            OpError::new(
                WireErrorCode::CapabilityMissing,
                format!("ActionResult {result_id} signature does not verify: {e}"),
            )
        })?;
        let machine = KvPrincipalDirectory::new(self.backend())
            .machine_by_pubkey(&ar.executor_pubkey)?
            .filter(|(_, rec)| rec.can_sign_results())
            .map(|(id, _)| id)
            .ok_or_else(|| {
                OpError::new(
                    WireErrorCode::CapabilityMissing,
                    "ActionResult was not signed by a paired, unrevoked machine with `sign_results`",
                )
            })?;

        let c = &ar.core;
        let mut seen = HashSet::new();
        let mut size = bytes.len() as u64;
        let mut stack: Vec<ObjectId> = [Some(c.stdout), Some(c.stderr), Some(c.output_tree), c.diagnostics]
            .into_iter()
            .flatten()
            .collect();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(meta) = self.store.obj_meta(&id)? {
                size = size.saturating_add(u64::from(meta.raw_len));
            }
            if let Ok(obj) = self.store.get_model_object(&id) {
                match obj {
                    WotObject::Tree(_) | WotObject::Blob(wot_model::BlobObject::Chunked { .. }) => {
                        stack.extend(wot_store::object_children(&obj));
                    }
                    _ => {}
                }
            }
        }

        let key = action_cache_key(action_id, &acl);
        let now = self.monotonic_now_ns();
        let mut batch = WriteBatch::new();
        if let Some(old) = self.store.kv_get(KvPartition::ActionCache, &key)? {
            let old = CacheEntry::decode(&old)?;
            batch.delete(
                KvPartition::ActionCacheLru,
                action_cache_lru_key(old.last_used_ns, action_id, &acl).to_vec(),
            );
        }
        let entry = CacheEntry {
            id: *result_id,
            last_used_ns: now,
            bytes: size,
        };
        batch.put(KvPartition::ActionCache, key.to_vec(), entry.encode().to_vec());
        batch.put(KvPartition::ActionCacheLru, action_cache_lru_key(now, action_id, &acl).to_vec(), Vec::new());
        self.store.kv_write_batch(batch)?;

        let evicted = self.evict_action_cache(&key)?;
        Ok(json!({
            "stored": true,
            "bytes": size,
            "executor_machine": machine,
            "evicted": evicted,
        }))
    }

    /// Evict least-recently-used rows (never `keep`) while the cache exceeds its byte cap.
    fn evict_action_cache(&self, keep: &[u8; 64]) -> OpResult<usize> {
        let max = self.cfg_snapshot().action_cache_max_bytes;
        let mut total: u64 = 0;
        for (_, v) in self.store.kv_prefix_scan(KvPartition::ActionCache, &[])? {
            if let Ok(e) = CacheEntry::decode(&v) {
                total = total.saturating_add(e.bytes);
            }
        }
        if total <= max {
            return Ok(0);
        }
        let mut batch = WriteBatch::new();
        let mut evicted = 0usize;
        for (lk, _) in self.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[])? {
            if total <= max {
                break;
            }
            if lk.len() != 72 {
                continue;
            }
            let ck = &lk[8..72];
            if ck == keep.as_slice() {
                continue;
            }
            batch.delete(KvPartition::ActionCacheLru, lk.clone());
            if let Some(v) = self.store.kv_get(KvPartition::ActionCache, ck)? {
                let e = CacheEntry::decode(&v)?;
                total = total.saturating_sub(e.bytes);
                batch.delete(KvPartition::ActionCache, ck.to_vec());
                evicted += 1;
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(evicted)
    }
}

fn parse_len_prefixed_repo(key: &[u8], offset: usize) -> Option<(&str, u8, &[u8])> {
    let hdr = key.get(offset..offset + 2)?;
    let rlen = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
    let r_start = offset + 2;
    let r_end = r_start.checked_add(rlen)?;
    let repo_bytes = key.get(r_start..r_end)?;
    let repo = std::str::from_utf8(repo_bytes).ok()?;
    let rest = key.get(r_end..)?;
    if let Some((&first, tail)) = rest.split_first() {
        Some((repo, first, tail))
    } else {
        Some((repo, 0, &[]))
    }
}

fn op_err_from_git(e: wot_git::GitError) -> OpError {
    let code = e.wire_code();
    let msg = e.to_string();
    match e {
        wot_git::GitError::Rejected(violations) => {
            let v: Vec<Value> = violations
                .iter()
                .map(wot_git::Violation::to_json)
                .collect();
            OpError::new(code, msg).with_details(json!({ "violations": v }))
        }
        _ => OpError::new(code, msg),
    }
}

fn b64(s: &str, field: &str) -> OpResult<Vec<u8>> {
    B64.decode(s)
        .map_err(|e| OpError::invalid(format!("`{field}` is not valid base64: {e}")))
}

fn writable_partition(part: &str) -> OpResult<KvPartition> {
    let p = KvPartition::from_str(part)?;
    if matches!(p, KvPartition::ObjIdx | KvPartition::BaoIdx) {
        return Err(OpError::new(
            WireErrorCode::GrantDenied,
            format!("partition `{part}` is written only by the object store"),
        ));
    }
    Ok(p)
}

fn sshsig_verify(pubkey: &str, namespace: &str, message: &str, sig: &str) -> OpResult<Value> {
    let msg = b64(message, "message")?;
    // `sig` is base64 of a raw SSHSIG blob or of an armored PEM (an armored PEM sent as plain text
    // is accepted too); `verify_sshsig` decodes all three forms itself.
    Ok(match wot_proto::verify_sshsig(pubkey, namespace, &msg, sig.as_bytes()) {
        Ok(r) => json!({
            "ok": true,
            "flags": r.hw_flags,
            "key_kind": format!("{:?}", r.key_kind),
            "sk_counter": r.sk_counter,
            "fingerprint_sha256": hex::encode(r.fingerprint_sha256),
        }),
        Err(e) => json!({"ok": false, "flags": 0, "error": e.to_string()}),
    })
}

// ─────────────────────────────── frame loop ───────────────────────────────

/// Outcome of reading one frame off the stream.
enum Incoming {
    Frame(Frame),
    /// Well-framed message whose JSON header is invalid (stream is still in sync).
    BadHeader(FrameError),
}

/// Read one frame. `Ok(None)` = clean EOF before a frame; `Err` = the stream must be aborted.
///
/// The `FrameLen` prefix is checked (ETF, `> 4 MiB`) before anything is allocated; the frame body
/// is then read in full and decoded with [`wot_proto::read_frame`], so a bad JSON header in a
/// correctly-framed message leaves the stream in sync.
fn read_incoming<R: Read>(r: &mut R, limits: FrameLimits) -> Result<Option<Incoming>, FrameError> {
    let mut prefix = [0u8; 4];
    let n = loop {
        match r.read(&mut prefix[..1]) {
            Ok(n) => break n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    };
    if n == 0 {
        return Ok(None);
    }
    if prefix[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    r.read_exact(&mut prefix[1..])?;
    let frame_len = u32::from_be_bytes(prefix) as usize;
    if frame_len > limits.max_control_frame {
        return Err(FrameError::FrameTooLarge {
            len: frame_len,
            max: limits.max_control_frame,
        });
    }
    if frame_len < 4 {
        return Err(FrameError::InvalidLength {
            frame_len: frame_len as u32,
            json_len: 0,
        });
    }
    let mut buf = Vec::with_capacity(4 + frame_len);
    buf.extend_from_slice(&prefix);
    buf.resize(4 + frame_len, 0);
    r.read_exact(&mut buf[4..])?;
    match read_frame(&mut Cursor::new(buf), limits) {
        Ok(Some(f)) => Ok(Some(Incoming::Frame(f))),
        Ok(None) => Err(FrameError::InvalidLength {
            frame_len: frame_len as u32,
            json_len: 0,
        }),
        Err(e @ FrameError::InvalidJsonHeader(_)) => Ok(Some(Incoming::BadHeader(e))),
        Err(e) => Err(e),
    }
}

fn write_wire_error<W: Write>(w: &mut W, err: WireError, limits: FrameLimits) -> Result<(), FrameError> {
    err_frame("", &err.into()).write_to(w, limits)?;
    w.flush()?;
    Ok(())
}

/// Write a single framed `WireErrorCode::BrainUnreachable` reply when the `--read-sock` bounded
/// worker queue is saturated.
pub(crate) fn write_read_plane_overload<W: Write>(w: &mut W) -> Result<(), FrameError> {
    write_wire_error(
        w,
        WireError {
            code: WireErrorCode::BrainUnreachable,
            msg: "read plane worker queue saturated; retry".to_owned(),
        },
        FrameLimits::default(),
    )
}

/// Serve frames from `r` until clean EOF (`Ok`) or a fatal framing error (`Err`, after writing
/// exactly one error reply with `req_id: ""`).
pub fn run_frame_loop<R: Read, W: Write>(
    disp: &EngineDispatcher,
    r: &mut R,
    w: &mut W,
) -> Result<(), FrameError> {
    run_frame_loop_with(r, w, true, |f, payload| {
        disp.handle_frame_with_payload(f, payload)
    })
}

/// Shared frame loop driving either the main write-enabled dispatcher or the `--read-sock` plane.
pub(crate) fn run_frame_loop_with<R: Read, W: Write, F>(
    r: &mut R,
    w: &mut W,
    allow_inbound_streams: bool,
    handle: F,
) -> Result<(), FrameError>
where
    F: Fn(&Frame, &[u8]) -> Vec<Frame>,
{
    let limits = FrameLimits::default();
    loop {
        match read_incoming(r, limits) {
            Ok(None) => {
                w.flush()?;
                return Ok(());
            }
            Ok(Some(Incoming::Frame(f))) => {
                let header_opt = f.header_value().ok();
                let req_id = header_opt
                    .as_ref()
                    .and_then(|v| v.get("req_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let stream_chunks = header_opt
                    .as_ref()
                    .and_then(|v| v.get("stream_chunks"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if stream_chunks == 0 {
                    for reply in handle(&f, &f.raw_payload) {
                        reply.write_to(w, limits)?;
                    }
                    w.flush()?;
                } else if !allow_inbound_streams {
                    err_frame(
                        &req_id,
                        &OpError::new(
                            WireErrorCode::GrantDenied,
                            "inbound streamed frames are forbidden on the read plane",
                        ),
                    )
                    .write_to(w, limits)?;
                    w.flush()?;
                    return Ok(());
                } else if stream_chunks > MAX_INBOUND_STREAM_CHUNKS {
                    err_frame(
                        &req_id,
                        &OpError::new(
                            WireErrorCode::SizeLimitExceeded,
                            format!(
                                "inbound stream_chunks {stream_chunks} exceeds max {MAX_INBOUND_STREAM_CHUNKS}"
                            ),
                        ),
                    )
                    .write_to(w, limits)?;
                    w.flush()?;
                    return Err(FrameError::FrameTooLarge {
                        len: usize::try_from(stream_chunks).unwrap_or(usize::MAX),
                        max: MAX_INBOUND_STREAM_CHUNKS as usize,
                    });
                } else {
                    let mut assembled = f.raw_payload.clone();
                    for expected_idx in 0..stream_chunks {
                        let chunk_frame = match read_incoming(r, limits) {
                            Ok(Some(Incoming::Frame(cf))) => cf,
                            Ok(None) => {
                                let err = FrameError::InvalidLength {
                                    frame_len: 0,
                                    json_len: 0,
                                };
                                err_frame(&req_id, &err.to_wire_error().into()).write_to(w, limits)?;
                                w.flush()?;
                                return Err(err);
                            }
                            Ok(Some(Incoming::BadHeader(e))) => {
                                err_frame(&req_id, &e.to_wire_error().into()).write_to(w, limits)?;
                                w.flush()?;
                                return Err(e);
                            }
                            Err(e) => {
                                let _ = write_wire_error(w, e.to_wire_error(), limits);
                                return Err(e);
                            }
                        };
                        let ch_hdr = match chunk_frame.header_value() {
                            Ok(v) => v,
                            Err(e) => {
                                err_frame(&req_id, &e.to_wire_error().into()).write_to(w, limits)?;
                                w.flush()?;
                                return Err(e);
                            }
                        };
                        let version_ok = ch_hdr.get("v").and_then(Value::as_u64)
                            == Some(u64::from(WIRE_PROTOCOL_VERSION));
                        let rid_ok =
                            ch_hdr.get("req_id").and_then(Value::as_str) == Some(req_id.as_str());
                        let idx_ok = ch_hdr.get("chunk_idx").and_then(Value::as_u64)
                            == Some(expected_idx);
                        if !version_ok || !rid_ok || !idx_ok {
                            let err = OpError::invalid(format!(
                                "invalid stream chunk {expected_idx} for req_id `{req_id}`"
                            ));
                            err_frame(&req_id, &err).write_to(w, limits)?;
                            w.flush()?;
                            return Err(FrameError::InvalidLength {
                                frame_len: 0,
                                json_len: 0,
                            });
                        }
                        if assembled
                            .len()
                            .checked_add(chunk_frame.raw_payload.len())
                            .is_none_or(|n| n > MAX_INBOUND_STREAM_BYTES)
                        {
                            err_frame(
                                &req_id,
                                &OpError::new(
                                    WireErrorCode::SizeLimitExceeded,
                                    format!(
                                        "assembled inbound stream exceeds max {MAX_INBOUND_STREAM_BYTES} bytes"
                                    ),
                                ),
                            )
                            .write_to(w, limits)?;
                            w.flush()?;
                            return Err(FrameError::FrameTooLarge {
                                len: MAX_INBOUND_STREAM_BYTES + 1,
                                max: MAX_INBOUND_STREAM_BYTES,
                            });
                        }
                        assembled.extend_from_slice(&chunk_frame.raw_payload);
                    }
                    for reply in handle(&f, &assembled) {
                        reply.write_to(w, limits)?;
                    }
                    w.flush()?;
                }
            }
            Ok(Some(Incoming::BadHeader(e))) => {
                write_wire_error(w, e.to_wire_error(), limits)?;
            }
            Err(e) => {
                if let Err(we) = write_wire_error(w, e.to_wire_error(), limits) {
                    tracing::warn!("wot-engine: could not write the abort reply: {we}");
                }
                return Err(e);
            }
        }
    }
}

fn is_read_plane_method(method: &str) -> bool {
    let canonical = match method {
        "change_comments" => "comments",
        "attachment_get" => "attachment_info",
        other => other,
    };
    if matches!(
        canonical,
        "thread_list" | "thread_get" | "attachment_info"
    ) {
        return true;
    }
    let ir = build_api_schema_ir();
    find_op_spec(&ir, canonical).is_some_and(|spec| !spec.mutating && spec.read_plane_eligible)
}

fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || oct[0] == 0
                // Shared Address Space / CGNAT 100.64.0.0/10
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 0b0100_0000)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique Local Address fc00::/7
                || (seg[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfe80
        }
    }
}

fn normalize_abs_mirror_path(path_str: &str) -> OpResult<PathBuf> {
    if path_str.is_empty() || path_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(OpError::new(
            WireErrorCode::PathInvalid,
            "invalid local mirror path",
        ));
    }
    let p = Path::new(path_str);
    if !p.is_absolute() {
        return Err(OpError::new(
            WireErrorCode::PathInvalid,
            "remote git_import/git_export local mirror path must be absolute",
        ));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                return Err(OpError::new(
                    WireErrorCode::PathInvalid,
                    "remote git_import/git_export local mirror path must not contain `..`",
                ));
            }
            Component::CurDir => {}
            other => clean.push(other.as_os_str()),
        }
    }
    Ok(clean)
}

fn verify_no_symlinks_to_root(
    start: &Path,
    canon_root: &Path,
    raw_roots: &[PathBuf],
) -> bool {
    let mut cur = start;
    loop {
        let Ok(meta) = fs::symlink_metadata(cur) else {
            return false;
        };
        let is_raw_root = raw_roots.iter().any(|r| r == cur);
        if meta.file_type().is_symlink() && !is_raw_root {
            return false;
        }
        if fs::canonicalize(cur).ok().as_deref() == Some(canon_root) {
            return true;
        }
        let Some(parent) = cur.parent() else {
            return false;
        };
        cur = parent;
    }
}

fn validate_local_mirror_path(
    raw: &str,
    mirror_roots: &[PathBuf],
    must_exist: bool,
) -> OpResult<PathBuf> {
    let path_str: &str = if let Some(rest) = raw.strip_prefix("file://") {
        if rest.is_empty() || rest.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(OpError::new(
                WireErrorCode::PathInvalid,
                "invalid file:// URL for git mirror",
            ));
        }
        #[cfg(windows)]
        {
            let bytes = rest.as_bytes();
            if bytes.first() == Some(&b'/')
                && bytes.get(1).is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(2) == Some(&b':')
            {
                &rest[1..]
            } else if bytes.first() == Some(&b'/') {
                rest
            } else {
                return Err(OpError::new(
                    WireErrorCode::PathInvalid,
                    "file:// mirror URL must use a local drive or absolute path",
                ));
            }
        }
        #[cfg(not(windows))]
        {
            if !rest.starts_with('/') {
                return Err(OpError::new(
                    WireErrorCode::PathInvalid,
                    "file:// mirror URL must start with `file:///`",
                ));
            }
            rest
        }
    } else if raw.contains("://") || raw.starts_with("git@") {
        return Err(OpError::new(
            WireErrorCode::PathInvalid,
            "remote git_import/git_export requires an https:// URL or a path under configured [git_bridge].mirror_roots (local/file/ssh/ext URLs rejected)",
        ));
    } else {
        raw
    };

    if mirror_roots.is_empty() {
        return Err(OpError::new(
            WireErrorCode::PathInvalid,
            "remote git_import/git_export requires an https:// URL or a path under configured [git_bridge].mirror_roots (local/file/ssh/ext URLs rejected)",
        ));
    }

    let clean_target = normalize_abs_mirror_path(path_str)?;

    let canon_roots: Vec<PathBuf> = mirror_roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok().filter(|c| c.is_dir()))
        .collect();
    if canon_roots.is_empty() {
        return Err(OpError::new(
            WireErrorCode::GrantDenied,
            "no configured [git_bridge].mirror_roots directory exists on disk",
        ));
    }

    match fs::symlink_metadata(&clean_target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    "symlink git mirror target is not allowed",
                ));
            }
            let canon_target = fs::canonicalize(&clean_target).map_err(|_| {
                OpError::new(
                    WireErrorCode::GrantDenied,
                    "cannot resolve git mirror target path",
                )
            })?;
            let Some(matched_root) = canon_roots.iter().find(|r| canon_target.starts_with(r))
            else {
                return Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    format!(
                        "git mirror path `{}` is outside configured [git_bridge].mirror_roots",
                        clean_target.display()
                    ),
                ));
            };
            if !verify_no_symlinks_to_root(&clean_target, matched_root, mirror_roots) {
                return Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    "symlink traversal inside [git_bridge].mirror_roots is not allowed",
                ));
            }
            Ok(canon_target)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut trailing_rev: Vec<std::ffi::OsString> = Vec::new();
            let mut cur = clean_target.as_path();
            let canon_anc = loop {
                match fs::symlink_metadata(cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(OpError::new(
                                WireErrorCode::GrantDenied,
                                "symlink parent inside git mirror path is not allowed",
                            ));
                        }
                        break fs::canonicalize(cur).map_err(|_| {
                            OpError::new(
                                WireErrorCode::GrantDenied,
                                "cannot resolve git mirror ancestor path",
                            )
                        })?;
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        let Some(name) = cur.file_name() else {
                            return Err(OpError::new(
                                WireErrorCode::GrantDenied,
                                "git mirror path has no existing root",
                            ));
                        };
                        trailing_rev.push(name.to_os_string());
                        let Some(parent) = cur.parent() else {
                            return Err(OpError::new(
                                WireErrorCode::GrantDenied,
                                "git mirror path has no existing parent",
                            ));
                        };
                        cur = parent;
                    }
                    Err(_) => {
                        return Err(OpError::new(
                            WireErrorCode::GrantDenied,
                            "cannot inspect git mirror path",
                        ));
                    }
                }
            };
            let Some(matched_root) = canon_roots.iter().find(|r| canon_anc.starts_with(r)) else {
                return Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    format!(
                        "git mirror path `{}` is outside configured [git_bridge].mirror_roots",
                        clean_target.display()
                    ),
                ));
            };
            if !verify_no_symlinks_to_root(cur, matched_root, mirror_roots) {
                return Err(OpError::new(
                    WireErrorCode::GrantDenied,
                    "symlink traversal inside [git_bridge].mirror_roots is not allowed",
                ));
            }
            if must_exist {
                return Err(OpError::new(
                    WireErrorCode::NotFound,
                    format!("git mirror path `{}` does not exist", clean_target.display()),
                ));
            }
            let mut out = canon_anc;
            for seg in trailing_rev.into_iter().rev() {
                out.push(seg);
            }
            Ok(out)
        }
        Err(_) => Err(OpError::new(
            WireErrorCode::GrantDenied,
            "cannot inspect git mirror target path",
        )),
    }
}

fn validate_remote_git_url(url: &str, allowed_hosts: &[String]) -> OpResult<()> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        OpError::new(
            WireErrorCode::PathInvalid,
            "remote git_import/git_export requires an https:// URL (local/file/ssh/ext URLs rejected)",
        )
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.starts_with('[') {
        return Err(OpError::new(
            WireErrorCode::PathInvalid,
            "invalid remote git URL authority",
        ));
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OpError::invalid("invalid port in remote git URL"));
            }
            h
        }
        None => authority,
    };
    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower.parse::<IpAddr>().is_ok()
    {
        return Err(OpError::new(
            WireErrorCode::GrantDenied,
            "SSRF protection blocked literal IP or local git remote host",
        ));
    }
    if allowed_hosts.is_empty() || !allowed_hosts.iter().any(|h| h == &host_lower) {
        return Err(OpError::new(
            WireErrorCode::GrantDenied,
            format!("host `{host}` is not in allowed_git_remote_hosts"),
        ));
    }
    let addrs = (host, 443)
        .to_socket_addrs()
        .map_err(|e| OpError::new(WireErrorCode::BrainUnreachable, format!("DNS resolution failed for `{host}`: {e}")))?;
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_forbidden_ssrf_ip(addr.ip()) {
            return Err(OpError::new(
                WireErrorCode::GrantDenied,
                format!("DNS for `{host}` resolved to a private/loopback/link-local IP"),
            ));
        }
    }
    if !saw_any {
        return Err(OpError::new(
            WireErrorCode::BrainUnreachable,
            format!("DNS returned no addresses for `{host}`"),
        ));
    }
    Ok(())
}

// ─────────────────────────────── tests ───────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use wot_model::{
        ActionResultCore, BlobObject, ByChain, ChangeStatus, EntryId, EntryKind, Provenance,
        RevisionObject, Timestamps, TreeEntry, TreeObject, ref_genesis_sha256,
    };
    use wot_proto::Sha256Id;
    use wot_store::DurabilityEvent;
    use wot_vcs::{
        MachineRecord, SessionRecord, UserRecord, login_key_fingerprint, read_ref_head,
        read_ref_log, verify_ref_chain,
    };

    fn setup_with(cfg: VcsConfig) -> (tempfile::TempDir, EngineDispatcher) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallPackStore::open(dir.path()).unwrap());
        (dir, EngineDispatcher::new(store, cfg))
    }

    fn setup() -> (tempfile::TempDir, EngineDispatcher) {
        setup_with(VcsConfig::default())
    }

    fn header(op: &str, fields: Value) -> Value {
        let mut h = json!({"v": 1, "req_id": format!("req-{op}"), "op": op});
        for (k, v) in fields.as_object().unwrap() {
            h[k] = v.clone();
        }
        h
    }

    fn call_raw(d: &EngineDispatcher, h: &Value, payload: Vec<u8>) -> Vec<(Value, Vec<u8>)> {
        let f = Frame::from_header(h, payload, FrameLimits::default()).unwrap();
        d.handle_frame(&f)
            .into_iter()
            .map(|r| (r.header_value().unwrap(), r.raw_payload))
            .collect()
    }

    fn call(d: &EngineDispatcher, op: &str, fields: Value) -> Vec<(Value, Vec<u8>)> {
        call_raw(d, &header(op, fields), Vec::new())
    }

    fn ok(replies: &[(Value, Vec<u8>)]) -> Value {
        let (h, _) = &replies[0];
        assert_eq!(h["ok"], true, "expected ok, got {h}");
        assert!(h["req_id"].as_str().unwrap().starts_with("req-"), "{h}");
        h["data"].clone()
    }

    fn err(replies: &[(Value, Vec<u8>)]) -> (String, String, Value) {
        assert_eq!(replies.len(), 1, "error replies are a single frame");
        let (h, p) = &replies[0];
        assert_eq!(h["ok"], false, "expected error, got {h}");
        assert!(p.is_empty(), "error replies carry no stream data");
        (
            h["err"]["code"].as_str().unwrap().to_owned(),
            h["err"]["msg"].as_str().unwrap().to_owned(),
            h["err"]["details"].clone(),
        )
    }

    fn blob_bytes(len: usize, seed: u8) -> Vec<u8> {
        let data: Vec<u8> = (0..len)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[0] ^ seed)
            .collect();
        WotObject::Blob(BlobObject::Inline(data)).to_cbor_bytes().unwrap()
    }

    /// Upload `bytes` through `put_obj_start/chunk/end`, returning the end reply.
    fn upload(d: &EngineDispatcher, bytes: &[u8], extra: Value) -> Vec<(Value, Vec<u8>)> {
        let (id, packets) = wot_proto::bao::encode_all_chunks(bytes).unwrap();
        let mut start = json!({"id": id, "total_len": bytes.len()});
        for (k, v) in extra.as_object().unwrap() {
            start[k] = v.clone();
        }
        let data = ok(&call(d, "put_obj_start", start));
        assert_eq!(data["chunks"], packets.len());
        for p in &packets {
            let r = call_raw(
                d,
                &header("put_obj_chunk", json!({"id": id, "chunk_idx": p.chunk_idx})),
                p.encode().unwrap(),
            );
            ok(&r);
        }
        call(d, "put_obj_end", json!({"id": id}))
    }

    fn download(d: &EngineDispatcher, id: ObjectId) -> Vec<u8> {
        let data = ok(&call(d, "get_obj_start", json!({"id": id})));
        let total = data["total_len"].as_u64().unwrap();
        let chunks = data["chunks"].as_u64().unwrap();
        let mut verifier = BaoStreamVerifier::new(id, total);
        let mut out = Vec::new();
        for i in 0..chunks {
            let r = call(d, "get_obj_chunk", json!({"id": id, "chunk_idx": i}));
            assert_eq!(ok(&r)["chunk_idx"], i);
            let pkt = BaoChunkPacket::decode(&r[0].1).unwrap();
            verifier.push_chunk(&pkt, &mut out).unwrap();
        }
        verifier.finish().unwrap();
        ok(&call(d, "get_obj_end", json!({"id": id})));
        out
    }

    fn update(repo: &str, r: &str, expected_seq: u64, expected_head: Option<ObjectId>, new_rev: ObjectId) -> Value {
        let mut u = json!({
            "repo": repo, "ref": r, "expected_seq": expected_seq, "new_rev": new_rev,
            "who": "user:alice", "when_ns": 1_700_000_000_000_000_000i64, "reason": "test",
        });
        if let Some(h) = expected_head {
            u["expected_head"] = json!(h);
        }
        u
    }

    // ───────────── objects ─────────────

    #[test]
    fn chunked_put_and_get_of_a_large_object_round_trip() {
        let (_dir, d) = setup();
        let bytes = blob_bytes(1_500_000, 3); // > 1 MiB → 23 chunk groups with proofs
        let id = ObjectId::hash_bytes(&bytes);
        let end = ok(&upload(&d, &bytes, json!({})));
        assert_eq!(end["id"], json!(id));
        assert_eq!(d.store.get_obj(&id).unwrap(), bytes);
        // Upload lease recorded at start.
        let lease = d
            .store
            .kv_get(KvPartition::Leases, &lease_key(LeaseKind::Upload, &format!("obj:{}", id.to_hex())))
            .unwrap()
            .expect("upload lease");
        let lease = LeaseEntry::decode(&lease).unwrap();
        assert_eq!(lease.payload_hash, id.to_bytes());
        assert!(lease.expires_ns > now_ns());
        assert_eq!(download(&d, id), bytes);
        // Small (single-chunk, data-only) objects too.
        let small = blob_bytes(100, 9);
        ok(&upload(&d, &small, json!({})));
        assert_eq!(download(&d, ObjectId::hash_bytes(&small)), small);
    }

    #[test]
    fn corrupt_chunk_is_rejected_at_its_exact_index_and_upload_discarded() {
        let (_dir, d) = setup();
        let bytes = blob_bytes(600_000, 5);
        let (id, packets) = wot_proto::bao::encode_all_chunks(&bytes).unwrap();
        ok(&call(&d, "put_obj_start", json!({"id": id, "total_len": bytes.len()})));
        for p in &packets[..3] {
            ok(&call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": p.chunk_idx})), p.encode().unwrap()));
        }
        let mut bad = packets[3].clone();
        bad.data[100] ^= 0xff;
        let r = call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": 3})), bad.encode().unwrap());
        let (code, msg, details) = err(&r);
        assert_eq!(code, "missing_object");
        assert!(msg.contains("chunk_idx 3"), "{msg}");
        assert_eq!(details["chunk_idx"], 3);
        // Upload discarded: further chunks / end are refused and nothing was stored.
        let r = call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": 4})), packets[4].encode().unwrap());
        assert_eq!(err(&r).0, "not_found");
        assert_eq!(err(&call(&d, "put_obj_end", json!({"id": id}))).0, "not_found");
        assert!(!d.store.has_obj(&id).unwrap());
    }

    #[test]
    fn upload_limits_and_non_objects_are_refused() {
        let (_dir, d) = setup();
        let id = ObjectId::hash_bytes(b"x");
        let r = call(&d, "put_obj_start", json!({"id": id, "total_len": MAX_UPLOAD_BYTES + 1}));
        assert_eq!(err(&r).0, "size_limit_exceeded");
        // Bytes that verify but are not a Wot object.
        let r = upload(&d, b"definitely not cbor", json!({}));
        assert_eq!(err(&r).0, "path_invalid");
        // Out-of-order chunk.
        let bytes = blob_bytes(200_000, 1);
        let (id, packets) = wot_proto::bao::encode_all_chunks(&bytes).unwrap();
        ok(&call(&d, "put_obj_start", json!({"id": id, "total_len": bytes.len()})));
        let r = call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": 1})), packets[1].encode().unwrap());
        assert_eq!(err(&r).2["chunk_idx"], 1);
        // Missing object.
        let r = call(&d, "get_obj_start", json!({"id": ObjectId::hash_bytes(b"nope")}));
        assert_eq!(err(&r).0, "missing_object");
    }

    #[test]
    fn purged_is_returned_outside_the_verified_stream() {
        let (_dir, d) = setup();
        let bytes = blob_bytes(300, 7);
        let id = ObjectId::hash_bytes(&bytes);
        ok(&upload(&d, &bytes, json!({})));
        ok(&call(&d, "get_obj_start", json!({"id": id})));
        let rep = ok(&call(&d, "purge_blob", json!({"repo": "r", "blob_id": id, "epoch": 1, "purged_ns": 42})));
        assert_eq!(rep["epoch"], 1);
        assert_eq!(rep["blob_id"], json!(id));
        for (op, fields) in [
            ("get_obj_start", json!({"id": id})),
            ("get_obj_chunk", json!({"id": id, "chunk_idx": 0})),
            ("put_obj_start", json!({"id": id, "total_len": bytes.len()})),
        ] {
            let r = call(&d, op, fields);
            assert_eq!(err(&r).0, "purged", "{op}");
        }
    }

    // ───────────── refs ─────────────

    #[test]
    fn cas_batch_writes_genesis_and_hash_chain_objects_before_refs() {
        let (_dir, d) = setup();
        let rev1 = ObjectId::hash_bytes(&blob_bytes(10, 1));
        ok(&upload(&d, &blob_bytes(10, 1), json!({})));
        let shard = shard_for_ref("repo1", "main");
        d.store.enable_durability_trace();
        let data = ok(&call(&d, "cas_batch_ref_commit", json!({
            "shard": shard,
            "updates": [update("repo1", "main", 0, None, rev1)],
            "main_append": {"repo": "repo1", "main_seq": 1, "revision_id": rev1, "tree_id": rev1, "landed_ns": 5},
        })));
        let trace = d.store.take_durability_trace();
        assert_eq!(trace.last(), Some(&DurabilityEvent::RefsCommit), "{trace:?}");
        assert_eq!(
            trace.iter().filter(|e| **e == DurabilityEvent::ObjIdxPersist).count(),
            1,
            "cas_batch_ref_commit must flush objects once without double flush: {trace:?}"
        );
        let fsync = trace.iter().position(|e| matches!(e, DurabilityEvent::PackFsync { .. })).expect("pack fsync");
        let persist = trace.iter().position(|e| *e == DurabilityEvent::ObjIdxPersist).expect("obj_idx persist");
        assert!(fsync < persist && persist < trace.len() - 1, "{trace:?}");

        let rows = data["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["seq"], 0);
        assert_eq!(rows[0]["prev_sha256"], json!(Sha256Id::ZERO));
        assert_eq!(rows[0]["entry_sha256"], json!(ref_genesis_sha256("repo1", "main")));
        assert_eq!(rows[1]["seq"], 1);
        assert_eq!(rows[1]["prev_sha256"], rows[0]["entry_sha256"]);
        assert!(verify_ref_chain(d.backend(), "repo1", "main").unwrap());
        assert_eq!(wot_vcs::main_entry(d.backend(), "repo1", 1).unwrap().unwrap().revision, rev1);

        // Second move chains onto the first.
        let rev2 = ObjectId::hash_bytes(b"rev2");
        let data = ok(&call(&d, "cas_batch_ref_commit", json!({
            "shard": shard, "updates": [update("repo1", "main", 1, Some(rev1), rev2)],
        })));
        assert_eq!(data["rows"][0]["seq"], 2);
        assert_eq!(data["rows"][0]["prev_sha256"], rows[1]["entry_sha256"]);
        assert!(verify_ref_chain(d.backend(), "repo1", "main").unwrap());
        assert_eq!(read_ref_head(d.backend(), "repo1", "main").unwrap().unwrap().head, rev2);
    }

    #[test]
    fn cas_mismatch_writes_nothing() {
        let (_dir, d) = setup();
        let shard = shard_for_ref("r", "main");
        let rev = ObjectId::hash_bytes(b"a");
        ok(&call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [update("r", "main", 0, None, rev)]})));
        let before_log = read_ref_log(d.backend(), "r", "main").unwrap();
        // Stale seq.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [update("r", "main", 0, None, rev)]}));
        assert_eq!(err(&r).0, "cas_mismatch");
        // Wrong head.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard,
            "updates": [update("r", "main", 1, Some(ObjectId::hash_bytes(b"zz")), rev)]}));
        assert_eq!(err(&r).0, "cas_mismatch");
        // A good update followed by a bad one in the same batch: neither lands.
        let other = (0..1000)
            .map(|i| format!("release/v{i}"))
            .find(|n| shard_for_ref("r", n) == shard)
            .unwrap();
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [
            update("r", &other, 0, None, rev),
            update("r", "main", 7, None, rev),
        ]}));
        assert_eq!(err(&r).0, "cas_mismatch");
        assert!(read_ref_head(d.backend(), "r", &other).unwrap().is_none());
        assert_eq!(read_ref_log(d.backend(), "r", "main").unwrap(), before_log);
        // main_append out of sequence.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [],
            "main_append": {"repo": "r", "main_seq": 3, "revision_id": rev, "tree_id": rev, "landed_ns": 1}}));
        assert_eq!(err(&r).0, "cas_mismatch");
        // Update routed to the wrong shard.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": (shard + 1) % 64,
            "updates": [update("r", "main", 1, None, rev)]}));
        assert_eq!(err(&r).0, "path_invalid");
    }

    #[test]
    fn change_ref_moves_update_change_meta_revisions() {
        let (_dir, d) = setup();
        let cid = ChangeId::new_v7();
        let meta = ChangeMeta {
            revisions: vec![],
            description: "d".into(),
            owner_user_id: "alice".into(),
            owner_via: vec![],
            approvals: vec![],
            split_parent: None,
            status: ChangeStatus::Open,
            imported_from: None,
        };
        let mut b = WriteBatch::new();
        stage_change_meta(&mut b, "r", &cid, &meta).unwrap();
        d.store.kv_write_batch(b).unwrap();
        let ref_name = format!("change/{}", cid);
        let shard = shard_for_ref("r", &ref_name);
        let (a, b2) = (ObjectId::hash_bytes(b"1"), ObjectId::hash_bytes(b"2"));
        ok(&call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [
            update("r", &ref_name, 0, None, a),
            update("r", &ref_name, 1, Some(a), b2),
        ]})));
        let m = read_change_meta(d.backend(), "r", &cid).unwrap().unwrap();
        assert_eq!(m.revisions, vec![a, b2]);
        assert_eq!(m.tip(), Some(b2));
    }

    // ───────────── kv ─────────────

    #[test]
    fn kv_get_put_cas() {
        let (_dir, d) = setup();
        let k = B64.encode(b"repo-x");
        let r = ok(&call(&d, "kv_get", json!({"part": "repos", "key_b64": k})));
        assert_eq!(r["found"], false);
        ok(&call(&d, "kv_put", json!({"part": "repos", "key_b64": k, "val_b64": B64.encode(b"v1")})));
        let r = ok(&call(&d, "kv_get", json!({"part": "repos", "key_b64": k})));
        assert_eq!(r["val_b64"], B64.encode(b"v1"));
        ok(&call(&d, "kv_cas", json!({"part": "repos", "key_b64": k,
            "expected_b64": B64.encode(b"v1"), "new_b64": B64.encode(b"v2")})));
        let r = call(&d, "kv_cas", json!({"part": "repos", "key_b64": k,
            "expected_b64": B64.encode(b"v1"), "new_b64": B64.encode(b"v3")}));
        let (code, _, details) = err(&r);
        assert_eq!(code, "cas_mismatch");
        assert_eq!(details["current_b64"], B64.encode(b"v2"));
        // expected absent = must not exist
        let r = call(&d, "kv_cas", json!({"part": "repos", "key_b64": k, "new_b64": B64.encode(b"v4")}));
        assert_eq!(err(&r).0, "cas_mismatch");
        let k2 = B64.encode(b"fresh");
        ok(&call(&d, "kv_cas", json!({"part": "repos", "key_b64": k2, "new_b64": B64.encode(b"n")})));
        // Refusals.
        for part in ["obj_idx", "bao_idx"] {
            let r = call(&d, "kv_put", json!({"part": part, "key_b64": k, "val_b64": k}));
            assert_eq!(err(&r).0, "grant_denied");
            let r = call(&d, "kv_cas", json!({"part": part, "key_b64": k, "new_b64": k}));
            assert_eq!(err(&r).0, "grant_denied");
        }
        assert_eq!(err(&call(&d, "kv_get", json!({"part": "nope", "key_b64": k}))).0, "not_found");
        assert_eq!(err(&call(&d, "kv_get", json!({"part": "repos", "key_b64": "!!"}))).0, "path_invalid");
    }

    // ───────────── action cache ─────────────

    fn signed_result(d: &EngineDispatcher, sk: &SigningKey, action_id: ObjectId, tamper: bool) -> ObjectId {
        let out = d.store.put_obj(&blob_bytes(1000, 2)).unwrap();
        let core = ActionResultCore {
            action_id,
            exit_code: 0,
            stdout: out,
            stderr: out,
            output_tree: out,
            diagnostics: None,
            produced_ns: 1,
        };
        let mut ar = core.sign(sk, 5).unwrap();
        if tamper {
            ar.ed25519_sig[0] ^= 1;
        }
        d.store
            .put_obj(&WotObject::ActionResult(ar).to_cbor_bytes().unwrap())
            .unwrap()
    }

    fn pair(d: &EngineDispatcher, id: &str, sk: &SigningKey, caps: &[&str], revoked: bool) {
        KvPrincipalDirectory::new(d.backend())
            .put_machine(id, &MachineRecord {
                device_pubkey: sk.verifying_key().to_bytes(),
                capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
                paired_by_user_id: "alice".into(),
                paired_ns: 0,
                revoked,
            })
            .unwrap();
    }

    #[test]
    fn action_cache_checks_signature_and_capability() {
        let (_dir, d) = setup();
        let acl = ObjectId::hash_bytes(b"acl");
        let good = SigningKey::from_bytes(&[1u8; 32]);
        let host_only = SigningKey::from_bytes(&[2u8; 32]);
        let revoked = SigningKey::from_bytes(&[3u8; 32]);
        let stranger = SigningKey::from_bytes(&[4u8; 32]);
        pair(&d, "m-good", &good, &["host", "sign_results"], false);
        pair(&d, "m-host", &host_only, &["host"], false);
        pair(&d, "m-rev", &revoked, &["sign_results"], true);

        let action = ObjectId::hash_bytes(b"action-1");
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": acl})))["hit"], false);
        for (sk, tamper) in [(&host_only, false), (&revoked, false), (&stranger, false), (&good, true)] {
            let rid = signed_result(&d, sk, action, tamper);
            let r = call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": rid}));
            assert_eq!(err(&r).0, "capability_missing");
        }
        // Result for another action is refused.
        let rid_other = signed_result(&d, &good, ObjectId::hash_bytes(b"other"), false);
        let r = call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": rid_other}));
        assert_eq!(err(&r).0, "path_invalid");
        // Not an ActionResult.
        let blob = d.store.put_obj(&blob_bytes(5, 5)).unwrap();
        let r = call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": blob}));
        assert_eq!(err(&r).0, "path_invalid");

        let rid = signed_result(&d, &good, action, false);
        let s = ok(&call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": rid})));
        assert_eq!(s["executor_machine"], "m-good");
        assert!(s["bytes"].as_u64().unwrap() > 1000);
        let l1 = ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": acl})));
        assert_eq!(l1["hit"], true);
        assert_eq!(l1["result_id"], json!(rid));
        let l2 = ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": acl})));
        assert!(l2["last_used_ns"].as_i64() > l1["last_used_ns"].as_i64());
        // Exactly one LRU row survives the touches.
        assert_eq!(d.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[]).unwrap().len(), 1);
        // A different ACL domain does not see it.
        let other_acl = ObjectId::hash_bytes(b"acl2");
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": other_acl})))["hit"], false);
    }

    #[test]
    fn action_cache_evicts_least_recently_used_over_the_cap() {
        let cfg = VcsConfig {
            action_cache_max_bytes: 1,
            ..VcsConfig::default()
        };
        let (_dir, d) = setup_with(cfg);
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        pair(&d, "m", &sk, &["sign_results"], false);
        let acl = ObjectId::hash_bytes(b"acl");
        let (a1, a2) = (ObjectId::hash_bytes(b"a1"), ObjectId::hash_bytes(b"a2"));
        let r1 = signed_result(&d, &sk, a1, false);
        let s1 = ok(&call(&d, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));
        assert_eq!(s1["evicted"], 0, "the row just stored is never evicted");
        let r2 = signed_result(&d, &sk, a2, false);
        let s2 = ok(&call(&d, "action_cache_store", json!({"action_id": a2, "acl_domain_hash": acl, "result_id": r2})));
        assert_eq!(s2["evicted"], 1);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a2, "acl_domain_hash": acl})))["hit"], true);
        assert_eq!(d.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[]).unwrap().len(), 1);
    }

    #[test]
    fn action_cache_eviction_preserves_most_recently_looked_up() {
        let (_dir, d0) = setup();
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        pair(&d0, "m", &sk, &["sign_results"], false);
        let acl = ObjectId::hash_bytes(b"acl");
        let (a1, a2, a3) = (
            ObjectId::hash_bytes(b"b1"),
            ObjectId::hash_bytes(b"b2"),
            ObjectId::hash_bytes(b"b3"),
        );
        let r1 = signed_result(&d0, &sk, a1, false);
        let s1 = ok(&call(&d0, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));
        let one_size = s1["bytes"].as_u64().unwrap();
        // Allow 2 entries, so storing a 3rd evicts the older unused one (a2 after a1 is touched).
        let cfg = VcsConfig {
            action_cache_max_bytes: one_size * 2 + 10,
            ..VcsConfig::default()
        };
        let (_dir, d) = setup_with(cfg);
        pair(&d, "m", &sk, &["sign_results"], false);
        let r1 = signed_result(&d, &sk, a1, false);
        let r2 = signed_result(&d, &sk, a2, false);
        let r3 = signed_result(&d, &sk, a3, false);
        ok(&call(&d, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));
        ok(&call(&d, "action_cache_store", json!({"action_id": a2, "acl_domain_hash": acl, "result_id": r2})));
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], true);
        let s3 = ok(&call(&d, "action_cache_store", json!({"action_id": a3, "acl_domain_hash": acl, "result_id": r3})));
        assert_eq!(s3["evicted"], 1);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], true);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a2, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a3, "acl_domain_hash": acl})))["hit"], true);
    }

    // ───────────── sshsig ─────────────

    fn ssh_string(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }

    /// Hand-built OpenSSH `SSHSIG` (ed25519, sha256) — `ssh-key` is not a dependency here.
    fn make_sshsig(seed: [u8; 32], namespace: &str, msg: &[u8]) -> (String, Vec<u8>) {
        let sk = SigningKey::from_bytes(&seed);
        let mut pk_blob = Vec::new();
        ssh_string(&mut pk_blob, b"ssh-ed25519");
        ssh_string(&mut pk_blob, &sk.verifying_key().to_bytes());
        let pubkey = format!("ssh-ed25519 {} test@wot", B64.encode(&pk_blob));
        let mut signed = b"SSHSIG".to_vec();
        ssh_string(&mut signed, namespace.as_bytes());
        ssh_string(&mut signed, b"");
        ssh_string(&mut signed, b"sha256");
        ssh_string(&mut signed, &Sha256::digest(msg));
        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, b"ssh-ed25519");
        ssh_string(&mut sig_blob, &sk.sign(&signed).to_bytes());
        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut out, &pk_blob);
        ssh_string(&mut out, namespace.as_bytes());
        ssh_string(&mut out, b"");
        ssh_string(&mut out, b"sha256");
        ssh_string(&mut out, &sig_blob);
        (pubkey, out)
    }

    #[test]
    fn sshsig_verify_accepts_valid_and_rejects_tampered() {
        let (_dir, d) = setup();
        let msg = b"wot-auth-v1 challenge";
        let (pubkey, sig) = make_sshsig([5u8; 32], "wot-login-v1", msg);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": pubkey, "namespace": "wot-login-v1",
            "message": B64.encode(msg), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["flags"], 0);
        // Wrong namespace, wrong message, wrong key.
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": pubkey, "namespace": "other",
            "message": B64.encode(msg), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], false);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": pubkey, "namespace": "wot-login-v1",
            "message": B64.encode(b"other"), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], false);
        let (other_pub, _) = make_sshsig([6u8; 32], "wot-login-v1", msg);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": other_pub, "namespace": "wot-login-v1",
            "message": B64.encode(msg), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], false);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": "garbage", "namespace": "wot-login-v1",
            "message": B64.encode(msg), "sig": "AAAA"})));
        assert_eq!(r["ok"], false);
    }

    fn make_sk_sshsig(seed: [u8; 32], app: &str, namespace: &str, msg: &[u8], flags: u8, counter: u32) -> (String, Vec<u8>) {
        let sk = SigningKey::from_bytes(&seed);
        let mut pk_blob = Vec::new();
        ssh_string(&mut pk_blob, b"sk-ssh-ed25519@openssh.com");
        ssh_string(&mut pk_blob, &sk.verifying_key().to_bytes());
        ssh_string(&mut pk_blob, app.as_bytes());
        let pubkey = format!("sk-ssh-ed25519@openssh.com {} fido2@wot", B64.encode(&pk_blob));

        let mut inner = b"SSHSIG".to_vec();
        ssh_string(&mut inner, namespace.as_bytes());
        ssh_string(&mut inner, b"");
        ssh_string(&mut inner, b"sha256");
        ssh_string(&mut inner, &Sha256::digest(msg));

        let mut sk_payload = Vec::new();
        sk_payload.extend_from_slice(&Sha256::digest(app.as_bytes()));
        sk_payload.push(flags);
        sk_payload.extend_from_slice(&counter.to_be_bytes());
        sk_payload.extend_from_slice(&Sha256::digest(&inner));

        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, b"sk-ssh-ed25519@openssh.com");
        ssh_string(&mut sig_blob, &sk.sign(&sk_payload).to_bytes());
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut out, &pk_blob);
        ssh_string(&mut out, namespace.as_bytes());
        ssh_string(&mut out, b"");
        ssh_string(&mut out, b"sha256");
        ssh_string(&mut out, &sig_blob);
        (pubkey, out)
    }

    #[test]
    fn sshsig_verify_extracts_hardware_flags_for_sk_ed25519() {
        let (_dir, d) = setup();
        let msg = b"hw-touch";
        let (pubkey, sig) = make_sk_sshsig([8u8; 32], "ssh:", "wot-login-v1", msg, 0x05, 42);
        let r = ok(&call(&d, "sshsig_verify", json!({
            "pubkey": pubkey, "namespace": "wot-login-v1", "message": B64.encode(msg), "sig": B64.encode(&sig)
        })));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["flags"], 0x05);
        assert_eq!(r["sk_counter"], 42);
    }

    // ───────────── agent upload, merge_rebase, checks, derive, gc, purge ─────────────

    fn seed_user_session(d: &EngineDispatcher, token: &str) {
        let dir = KvPrincipalDirectory::new(d.backend());
        let key = b"user-key";
        dir.put_user("alice", &UserRecord {
            display_name: "Alice".into(),
            email: "alice@example.com".into(),
            login_keys: vec![key.to_vec()],
            brain_owner: true,
            disabled: false,
        }).unwrap();
        dir.put_session(token, &SessionRecord {
            principal_kind: wot_model::PrincipalKind::User,
            user_id: "alice".into(),
            via: vec![],
            grant: None,
            expires_ns: now_ns() + 3_600_000_000_000,
            revoked: false,
            login_key_fp: login_key_fingerprint(key),
            login_ns: now_ns(),
            hw_flags: 0,
            auth_method_u8: 0,
            channel_u8: 0,
        }).unwrap();
    }

    #[test]
    fn agent_content_upload_stages_blob_and_returns_ticket() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        let raw = b"hello file content from agent".to_vec();
        let raw_id = ObjectId::hash_bytes(&raw);

        // Unknown caller rejected immediately at put_obj_start.
        let r = call(&d, "put_obj_start", json!({
            "id": raw_id, "total_len": raw.len(), "caller_principal": "token:bogus"
        }));
        assert_eq!(err(&r).0, "unauthenticated");

        // Non-string caller_principal rejected.
        let r = call(&d, "put_obj_start", json!({
            "id": raw_id, "total_len": raw.len(), "caller_principal": 123
        }));
        assert_eq!(err(&r).0, "path_invalid");

        // Valid content upload returns UploadTicket and stores BlobObject (not raw bytes).
        let ticket = ok(&upload(&d, &raw, json!({"caller_principal": "token:tok-alice"})));
        let blob_id: ObjectId = serde_json::from_value(ticket["blob_id"].clone()).unwrap();
        assert_ne!(blob_id, raw_id);
        assert!(!d.store.has_obj(&raw_id).unwrap());
        assert_eq!(ticket["size"], raw.len() as u64);
        assert!(ticket["upload_id"].as_str().unwrap().starts_with("user:alice/"));
        let obj = d.store.get_model_object(&blob_id).unwrap();
        assert_eq!(obj, WotObject::Blob(BlobObject::Inline(raw)));
    }

    #[test]
    fn api_call_commit_with_upload_id_uses_durable_committer_and_read_streams_bao_chunks() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        // Stream > 64 KiB so `read` produces multiple RawPayload bao_chunk frames.
        let content: Vec<u8> = (0..140_000).map(|i| (i % 251) as u8).collect();
        let ticket = ok(&upload(&d, &content, json!({"caller_principal": "token:tok-alice"})));
        let upload_id = ticket["upload_id"].as_str().unwrap().to_owned();

        d.store.enable_durability_trace();
        let commit_data = ok(&call(&d, "api_call", json!({
            "method": "commit",
            "caller_principal": "token:tok-alice",
            "args": {
                "repo": "r1",
                "edits": [{"kind": "write_bytes", "path": "big.bin", "upload_id": upload_id}],
                "description": "streamed upload"
            }
        })));
        let trace = d.store.take_durability_trace();
        assert_eq!(trace.last(), Some(&DurabilityEvent::RefsCommit), "{trace:?}");
        assert!(trace.contains(&DurabilityEvent::ObjIdxPersist), "{trace:?}");

        let change_id = commit_data["change_id"].as_str().unwrap();
        let frames = call(&d, "api_call", json!({
            "method": "read",
            "caller_principal": "token:tok-alice",
            "args": {
                "repo": "r1",
                "path": "big.bin",
                "at": format!("change:{change_id}")
            }
        }));
        assert!(frames.len() >= 4, "1 header + >=3 bao_chunk frames, got {}", frames.len());
        let head = ok(&frames);
        let root: ObjectId = serde_json::from_value(head["root"].clone()).unwrap();
        let chunks = head["chunks"].as_u64().unwrap();
        assert_eq!(frames.len(), 1 + chunks as usize);

        let mut verifier = BaoStreamVerifier::new(root, content.len() as u64);
        let mut reassembled = Vec::new();
        for (i, (h, raw_payload)) in frames[1..].iter().enumerate() {
            assert_eq!(h["v"], 1);
            assert_eq!(h["req_id"], "req-api_call");
            assert_eq!(h["ok"], true);
            assert_eq!(h["data"]["chunk_idx"], i);
            let pkt = BaoChunkPacket::decode(raw_payload).unwrap();
            verifier.push_chunk(&pkt, &mut reassembled).unwrap();
        }
        verifier.finish().unwrap();
        assert_eq!(reassembled, content);
    }

    fn put_tree(d: &EngineDispatcher, entries: Vec<TreeEntry>) -> ObjectId {
        let tree = TreeObject::new(entries, None).unwrap();
        d.store.put_model_object(&WotObject::Tree(tree)).unwrap()
    }

    fn put_blob(d: &EngineDispatcher, data: &[u8]) -> (ObjectId, u64) {
        let id = d.store.put_model_object(&WotObject::Blob(BlobObject::Inline(data.to_vec()))).unwrap();
        (id, data.len() as u64)
    }

    #[test]
    fn merge_rebase_check_get_ratified_and_derive_step_work_end_to_end() {
        let (_dir, d) = setup();
        let (check_id, check_sz) = put_blob(&d, b"name = \"unit\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\n");
        let wot_checks_tree = put_tree(&d, vec![TreeEntry {
            name: b"unit.toml".to_vec(), kind: EntryKind::File, id: EntryId::Wot(check_id), size: check_sz,
        }]);
        let wot_tree = put_tree(&d, vec![TreeEntry {
            name: b"checks".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_checks_tree), size: 0,
        }]);
        let (f1, s1) = put_blob(&d, b"v1\n");
        let base_tree = put_tree(&d, vec![
            TreeEntry { name: b".wot".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_tree), size: 0 },
            TreeEntry { name: b"a.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f1), size: s1 },
        ]);
        let ts = Timestamps { author_ns: 100, author_tz_min: 0, commit_ns: 100, commit_tz_min: 0 };
        let by = ByChain::user("alice", "Alice", "alice@example.com");
        let base_rev = d.store.put_model_object(&WotObject::Revision(RevisionObject {
            tree: base_tree, parents: vec![], changed: vec![], change_id: ChangeId::new_v7(),
            description: "base".into(), by: by.clone(), provenance: Provenance::default(),
            timestamps: ts, git_meta_hash: None, co_authors: vec![], predecessors: vec![], git_author: None,
        })).unwrap();

        let shard = shard_for_ref("repo", "main");
        ok(&call(&d, "cas_batch_ref_commit", json!({
            "shard": shard,
            "updates": [update("repo", "main", 0, None, base_rev)],
            "main_append": {"repo": "repo", "main_seq": 1, "revision_id": base_rev, "tree_id": base_tree, "landed_ns": 100},
        })));

        // Derive main@1 and read ratified checks.
        let derived = ok(&call(&d, "derive_step", json!({"repo": "repo", "main_seq": 1})));
        assert_eq!(derived["derived_seq"], 1);
        let checks = ok(&call(&d, "check_get_ratified", json!({"repo": "repo", "main_seq": 1})));
        assert_eq!(checks["main_seq"], 1);
        assert_eq!(checks["checks"].as_array().unwrap().len(), 1);
        assert_eq!(checks["checks"][0]["name"], "unit");

        // Create two divergent child revisions from base_rev and merge_rebase head onto onto.
        let (f_onto, s_onto) = put_blob(&d, b"v2-onto\n");
        let onto_tree = put_tree(&d, vec![
            TreeEntry { name: b".wot".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_tree), size: 0 },
            TreeEntry { name: b"a.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f_onto), size: s_onto },
        ]);
        let onto_rev = d.store.put_model_object(&WotObject::Revision(RevisionObject {
            tree: onto_tree, parents: vec![base_rev], changed: vec![], change_id: ChangeId::new_v7(),
            description: "onto".into(), by: by.clone(), provenance: Provenance::default(),
            timestamps: ts, git_meta_hash: None, co_authors: vec![], predecessors: vec![], git_author: None,
        })).unwrap();
        let (f_head, s_head) = put_blob(&d, b"side\n");
        let head_tree = put_tree(&d, vec![
            TreeEntry { name: b".wot".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_tree), size: 0 },
            TreeEntry { name: b"a.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f1), size: s1 },
            TreeEntry { name: b"b.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f_head), size: s_head },
        ]);
        let head_cid = ChangeId::new_v7();
        let head_rev = d.store.put_model_object(&WotObject::Revision(RevisionObject {
            tree: head_tree, parents: vec![base_rev], changed: vec![], change_id: head_cid,
            description: "head".into(), by: by.clone(), provenance: Provenance::default(),
            timestamps: ts, git_meta_hash: None, co_authors: vec![], predecessors: vec![], git_author: None,
        })).unwrap();

        let mr = ok(&call(&d, "merge_rebase", json!({
            "repo": "repo",
            "base_rev": base_rev,
            "head_rev": head_rev,
            "onto_rev": onto_rev,
            "change_id": head_cid.as_uuid(),
            "by": by,
            "description": "rebased",
            "provenance": {},
            "timestamps": ts,
        })));
        assert_eq!(mr["clean"], true);
        let merged_rev_id: ObjectId = serde_json::from_value(mr["rev_id"].clone()).unwrap();
        let WotObject::Revision(merged_rev) = d.store.get_model_object(&merged_rev_id).unwrap() else { panic!() };
        assert_eq!(merged_rev.parents, vec![onto_rev]);
        assert_eq!(merged_rev.predecessors, vec![head_rev]);
    }

    #[test]
    fn gc_sweep_respects_roots_and_sweeps_old_unreferenced_objects() {
        let (_dir, d) = setup();
        let old_ns = 1_000_000u64; // way in the past
        let keep_bytes = blob_bytes(50, 1);
        let lease_bytes = blob_bytes(50, 2);
        let drop_bytes = blob_bytes(50, 3);
        let keep_id = d.store.put_obj_at(&keep_bytes, old_ns).unwrap();
        let lease_id = d.store.put_obj_at(&lease_bytes, old_ns).unwrap();
        let drop_id = d.store.put_obj_at(&drop_bytes, old_ns).unwrap();

        let rep = ok(&call(&d, "gc_sweep", json!({
            "roots": [keep_id], "lease_ids": [lease_id], "min_gc_age_secs": 60
        })));
        let swept: Vec<ObjectId> = serde_json::from_value(rep["swept"].clone()).unwrap();
        assert_eq!(swept, vec![drop_id]);
        assert!(d.store.has_obj(&keep_id).unwrap());
        assert!(d.store.has_obj(&lease_id).unwrap());
        assert!(!d.store.has_obj(&drop_id).unwrap());
    }

    #[test]
    fn purge_blob_drops_referencing_action_cache_rows_and_keeps_unrelated() {
        let (_dir, d) = setup();
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        pair(&d, "m", &sk, &["sign_results"], false);
        let acl = ObjectId::hash_bytes(b"acl");

        let (secret, secret_sz) = put_blob(&d, b"secret");
        let (clean, _) = put_blob(&d, b"clean");
        let out_tree_with_secret = put_tree(&d, vec![TreeEntry {
            name: b"leak.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(secret), size: secret_sz,
        }]);
        let empty_tree = put_tree(&d, vec![]);

        // Action 1: references secret directly via stdout.
        let a1 = ObjectId::hash_bytes(b"act-direct");
        let r1 = d.store.put_model_object(&WotObject::ActionResult(ActionResultCore {
            action_id: a1, exit_code: 0, stdout: secret, stderr: clean, output_tree: empty_tree,
            diagnostics: None, produced_ns: 1,
        }.sign(&sk, 1).unwrap())).unwrap();
        ok(&call(&d, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));

        // Action 2: references secret inside output_tree.
        let a2 = ObjectId::hash_bytes(b"act-tree");
        let r2 = d.store.put_model_object(&WotObject::ActionResult(ActionResultCore {
            action_id: a2, exit_code: 0, stdout: clean, stderr: clean, output_tree: out_tree_with_secret,
            diagnostics: None, produced_ns: 1,
        }.sign(&sk, 1).unwrap())).unwrap();
        ok(&call(&d, "action_cache_store", json!({"action_id": a2, "acl_domain_hash": acl, "result_id": r2})));

        // Action 3: clean, unrelated.
        let a3 = ObjectId::hash_bytes(b"act-clean");
        let r3 = d.store.put_model_object(&WotObject::ActionResult(ActionResultCore {
            action_id: a3, exit_code: 0, stdout: clean, stderr: clean, output_tree: empty_tree,
            diagnostics: None, produced_ns: 1,
        }.sign(&sk, 1).unwrap())).unwrap();
        ok(&call(&d, "action_cache_store", json!({"action_id": a3, "acl_domain_hash": acl, "result_id": r3})));

        let rep = ok(&call(&d, "purge_blob", json!({"repo": "r", "blob_id": secret, "epoch": 1, "purged_ns": 99})));
        assert_eq!(rep["action_cache_rows_dropped"], 2);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a2, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a3, "acl_domain_hash": acl})))["hit"], true);
    }

    // ───────────── envelope / loop ─────────────

    #[test]
    fn bad_requests_get_error_replies() {
        let (_dir, d) = setup();
        let r = call_raw(&d, &json!({"v": 1, "req_id": "q1", "op": "no_such_op"}), Vec::new());
        assert_eq!(r[0].0["req_id"], "q1");
        assert_eq!(err(&r).0, "not_found");
        let r = call_raw(&d, &json!({"v": 1, "req_id": "q2", "op": "kv_get"}), Vec::new());
        assert_eq!(err(&r).0, "path_invalid");
        let r = call_raw(&d, &json!({"v": 2, "req_id": "q3", "op": "kv_get", "part": "repos", "key_b64": ""}), Vec::new());
        assert_eq!(err(&r).0, "path_invalid");
        let r = call_raw(&d, &json!({"v": 1, "req_id": "q4", "op": "frobnicate"}), Vec::new());
        assert_eq!(err(&r).0, "not_found");
        let r = call(&d, "git_import", json!({"repo": "r", "url": "u", "incremental": false}));
        assert_eq!(err(&r).0, "path_invalid");
    }

    fn encode(h: &Value, payload: &[u8]) -> Vec<u8> {
        Frame::from_header(h, payload.to_vec(), FrameLimits::default())
            .unwrap()
            .encode(FrameLimits::default())
            .unwrap()
    }

    fn decode_all(mut out: &[u8]) -> Vec<Value> {
        let mut v = Vec::new();
        while let Some(f) = read_frame(&mut out, FrameLimits::default()).unwrap() {
            v.push(f.header_value().unwrap());
        }
        v
    }

    #[test]
    fn frame_loop_continues_after_bad_json_and_aborts_on_etf_or_oversize() {
        let (_dir, d) = setup();
        let kv_get = header("kv_get", json!({"part": "repos", "key_b64": ""}));
        // Well-framed message whose header is not JSON, with a raw payload: stream stays in sync.
        let mut input = Vec::new();
        let junk = b"not json";
        input.extend_from_slice(&((4 + junk.len() + 3) as u32).to_be_bytes());
        input.extend_from_slice(&(junk.len() as u32).to_be_bytes());
        input.extend_from_slice(junk);
        input.extend_from_slice(b"xyz");
        input.extend(encode(&kv_get, b""));
        let mut out = Vec::new();
        run_frame_loop(&d, &mut input.as_slice(), &mut out).unwrap();
        let replies = decode_all(&out);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["ok"], false);
        assert_eq!(replies[1]["ok"], true);

        // ETF after a good frame: one reply for the good frame, one error, then abort.
        let mut input = encode(&kv_get, b"");
        input.extend_from_slice(&[131, 104, 2, 100, 0]);
        input.extend(encode(&kv_get, b""));
        let mut out = Vec::new();
        assert!(matches!(run_frame_loop(&d, &mut input.as_slice(), &mut out), Err(FrameError::ErlangEtf)));
        let replies = decode_all(&out);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[1]["req_id"], "");
        assert_eq!(replies[1]["err"]["code"], "brain_unreachable");

        // Oversized FrameLen.
        let mut input = ((5 * 1024 * 1024) as u32).to_be_bytes().to_vec();
        input.extend_from_slice(&[0u8; 16]);
        let mut out = Vec::new();
        assert!(matches!(run_frame_loop(&d, &mut input.as_slice(), &mut out), Err(FrameError::FrameTooLarge { .. })));
        let replies = decode_all(&out);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["err"]["code"], "frame_too_large");

        // Inconsistent JsonLen and truncated frames abort too.
        let mut input = 10u32.to_be_bytes().to_vec();
        input.extend_from_slice(&100u32.to_be_bytes());
        input.extend_from_slice(&[b'{'; 6]);
        let mut out = Vec::new();
        assert!(run_frame_loop(&d, &mut input.as_slice(), &mut out).is_err());
        assert_eq!(decode_all(&out).len(), 1);
        let input = encode(&kv_get, b"");
        let mut out = Vec::new();
        assert!(run_frame_loop(&d, &mut &input[..input.len() - 2], &mut out).is_err());
        assert_eq!(decode_all(&out).len(), 1);

        // Clean EOF.
        let mut out = Vec::new();
        run_frame_loop(&d, &mut [].as_slice(), &mut out).unwrap();
        assert!(out.is_empty());
    }

    fn seed_named_user_session(d: &EngineDispatcher, user: &str, token: &str) {
        let dir = KvPrincipalDirectory::new(d.backend());
        let key = format!("key-{user}").into_bytes();
        dir.put_user(
            user,
            &UserRecord {
                display_name: user.to_owned(),
                email: format!("{user}@example.com"),
                login_keys: vec![key.clone()],
                brain_owner: false,
                disabled: false,
            },
        )
        .unwrap();
        dir.put_session(
            token,
            &SessionRecord {
                principal_kind: wot_model::PrincipalKind::User,
                user_id: user.to_owned(),
                via: vec![],
                grant: None,
                expires_ns: now_ns() + 3_600_000_000_000,
                revoked: false,
                login_key_fp: login_key_fingerprint(&key),
                login_ns: now_ns(),
                hw_flags: 0,
                auth_method_u8: 0,
                channel_u8: 0,
            },
        )
        .unwrap();
    }

    #[test]
    fn reload_acls_swaps_rules_dynamically_and_validates_toml() {
        let (_dir, d) = setup();
        seed_named_user_session(&d, "alice", "tok-alice");
        seed_named_user_session(&d, "bob", "tok-bob");

        // Create a repo commit as alice.
        let raw = b"secret = 42\n".to_vec();
        let ticket = ok(&upload(&d, &raw, json!({"caller_principal": "token:tok-alice"})));
        let commit_data = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r1",
                    "edits": [{"kind": "write_bytes", "path": "secrets/key.txt", "upload_id": ticket["upload_id"]}],
                    "description": "seed secret"
                }
            }),
        ));
        let cid = commit_data["change_id"].as_str().unwrap().to_owned();

        // Initially no ACLs => bob can read `secrets/key.txt`.
        ok(&call(
            &d,
            "api_call",
            json!({
                "method": "read",
                "caller_principal": "token:tok-bob",
                "args": {"repo": "r1", "path": "secrets/key.txt", "at": format!("change:{cid}")}
            }),
        ));

        // Reload inline ACLs denying bob from `secrets/`.
        let acl1 = r#"
[groups]
owners = ["alice"]

[repos.r1]
rules = [
  { path_prefix = "secrets/", read = ["group:owners"], write = ["group:owners"] },
  { path_prefix = "", read = ["*"], write = ["*"] }
]
"#;
        let rep = ok(&call(&d, "reload_acls", json!({"acls_toml": acl1})));
        assert_eq!(rep["ok"], true);
        assert_eq!(rep["acl_epoch"], 1);

        let denied = call(
            &d,
            "api_call",
            json!({
                "method": "read",
                "caller_principal": "token:tok-bob",
                "args": {"repo": "r1", "path": "secrets/key.txt", "at": format!("change:{cid}")}
            }),
        );
        assert_eq!(err(&denied).0, "acl_denied");

        // Invalid TOML must fail and keep previous active ACLs (epoch stays 1).
        let bad = call(&d, "reload_acls", json!({"acls_toml": "not = [valid toml"}));
        assert_eq!(err(&bad).0, "path_invalid");
        let still_denied = call(
            &d,
            "api_call",
            json!({
                "method": "read",
                "caller_principal": "token:tok-bob",
                "args": {"repo": "r1", "path": "secrets/key.txt", "at": format!("change:{cid}")}
            }),
        );
        assert_eq!(err(&still_denied).0, "acl_denied");

        // Reload via `"path"` granting `bob` read access.
        let acl_file = _dir.path().join("acls.toml");
        std::fs::write(
            &acl_file,
            r#"
[repos.r1]
rules = [{ path_prefix = "", read = ["*"], write = ["*"] }]
"#,
        )
        .unwrap();
        let rep2 = ok(&call(&d, "reload_acls", json!({"path": acl_file})));
        assert_eq!(rep2["ok"], true);
        assert_eq!(rep2["acl_epoch"], 2);
        ok(&call(
            &d,
            "api_call",
            json!({
                "method": "read",
                "caller_principal": "token:tok-bob",
                "args": {"repo": "r1", "path": "secrets/key.txt", "at": format!("change:{cid}")}
            }),
        ));
    }

    #[test]
    fn collect_gc_roots_returns_store_roots() {
        let (_dir, d) = setup();
        let rev = ObjectId::hash_bytes(b"gc-root-rev");
        let shard = shard_for_ref("r1", "main");
        ok(&call(
            &d,
            "cas_batch_ref_commit",
            json!({
                "shard": shard,
                "updates": [update("r1", "main", 0, None, rev)],
                "main_append": {"repo": "r1", "main_seq": 1, "revision_id": rev, "tree_id": rev, "landed_ns": 5},
            }),
        ));
        let expected = wot_store::collect_all_gc_roots(d.backend()).unwrap();
        assert!(expected.contains(&rev));
        let res = ok(&call(&d, "collect_gc_roots", json!({})));
        let got: Vec<ObjectId> = serde_json::from_value(res["roots"].clone()).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn upload_isolation_by_caller_principal_ttl_and_capacity_bounds() {
        let (_dir, d) = setup();
        seed_named_user_session(&d, "alice", "tok-alice");
        seed_named_user_session(&d, "bob", "tok-bob");

        let raw = b"shared content uploaded concurrently by two callers".to_vec();
        let (id, packets) = wot_proto::bao::encode_all_chunks(&raw).unwrap();

        // Both Alice and Bob concurrently open uploads for the SAME ObjectId.
        ok(&call(
            &d,
            "put_obj_start",
            json!({"id": id, "total_len": raw.len(), "caller_principal": "token:tok-alice"}),
        ));
        ok(&call(
            &d,
            "put_obj_start",
            json!({"id": id, "total_len": raw.len(), "caller_principal": "token:tok-bob"}),
        ));

        // Explicit wrong/null caller cannot chunk or finalize Alice's or Bob's upload.
        let bad_null = call(&d, "put_obj_end", json!({"id": id, "caller_principal": Value::Null}));
        assert_eq!(err(&bad_null).0, "not_found");

        // Omitting caller_principal while two callers concurrently own `id` is refused as ambiguous.
        let ambig = call(&d, "put_obj_end", json!({"id": id}));
        assert_eq!(err(&ambig).0, "path_invalid");

        // Bob sends a corrupt chunk -> discards ONLY Bob's upload; Alice's remains intact!
        let mut corrupt = packets[0].clone();
        corrupt.data[0] ^= 0xff;
        let bob_err = call_raw(
            &d,
            &header(
                "put_obj_chunk",
                json!({"id": id, "chunk_idx": 0, "caller_principal": "token:tok-bob"}),
            ),
            corrupt.encode().unwrap(),
        );
        assert_eq!(err(&bob_err).0, "missing_object");
        let bob_end = call(
            &d,
            "put_obj_end",
            json!({"id": id, "caller_principal": "token:tok-bob"}),
        );
        assert_eq!(err(&bob_end).0, "not_found");

        for p in &packets {
            ok(&call_raw(
                &d,
                &header(
                    "put_obj_chunk",
                    json!({"id": id, "chunk_idx": p.chunk_idx, "caller_principal": "token:tok-alice"}),
                ),
                p.encode().unwrap(),
            ));
        }
        let ticket = ok(&call(
            &d,
            "put_obj_end",
            json!({"id": id, "caller_principal": "token:tok-alice"}),
        ));
        assert!(ticket["upload_id"].as_str().unwrap().starts_with("user:alice/"));

        // Idle TTL eviction cleans stale uploads when time passes beyond `upload_lease_secs`.
        let ttl_cfg = VcsConfig {
            upload_lease_secs: 5,
            ..VcsConfig::default()
        };
        let (_d2, d2) = setup_with(ttl_cfg);
        let stale_bytes = b"stale-upload".to_vec();
        let (stale_id, _) = wot_proto::bao::encode_all_chunks(&stale_bytes).unwrap();
        ok(&call(
            &d2,
            "put_obj_start",
            json!({"id": stale_id, "total_len": stale_bytes.len()}),
        ));
        {
            let mut ups = lock(&d2.uploads);
            let u = ups.get_mut(&(None, stale_id)).unwrap();
            u.last_activity_ns -= 10_000_000_000;
        }
        assert_eq!(err(&call(&d2, "put_obj_end", json!({"id": stale_id}))).0, "not_found");

        // Concurrent upload count cap rejects `(MAX_CONCURRENT_UPLOADS + 1)`-th open upload.
        for i in 0..MAX_CONCURRENT_UPLOADS {
            let b = format!("cap-item-{i}").into_bytes();
            let oid = ObjectId::hash_bytes(&b);
            ok(&call(&d2, "put_obj_start", json!({"id": oid, "total_len": b.len()})));
        }
        let over_b = b"over-cap".to_vec();
        let over_id = ObjectId::hash_bytes(&over_b);
        let over = call(
            &d2,
            "put_obj_start",
            json!({"id": over_id, "total_len": over_b.len()}),
        );
        assert_eq!(err(&over).0, "size_limit_exceeded");
    }

    #[test]
    fn multi_frame_api_call_frame_too_large_emits_single_error_without_trailing_frames() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        // 1. Direct frame_api_reply test: Frame 0 > 4 MiB + trailing payload_frames returns Err
        //    so caller never emits partial trailing frames.
        let err_rep = EngineDispatcher::frame_api_reply(
            "req-direct",
            wot_vcs::ApiReply {
                data: json!({"huge": "x".repeat(5 * 1024 * 1024)}),
                payload_frames: vec![b"trailing-chunk".to_vec()],
            },
        );
        assert!(matches!(
            err_rep,
            Err(OpError {
                code: WireErrorCode::FrameTooLarge,
                ..
            })
        ));

        // 2. End-to-end `sync_pull` over `run_frame_loop`: incompressible 1.2 MiB pack streams cleanly
        //    across `1 + N` chunked frames (`stream_chunks == 2`) without bloating Frame 0 JSON or
        //    desyncing the following `kv_put`.
        let mut big = Vec::with_capacity(1_200_000);
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        while big.len() < 1_200_000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            big.extend_from_slice(&s.to_le_bytes());
        }
        let ticket = ok(&upload(&d, &big, json!({"caller_principal": "token:tok-alice"})));
        let commit_data = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r1",
                    "edits": [{"kind": "write_bytes", "path": "huge.bin", "upload_id": ticket["upload_id"]}],
                    "description": "huge pull test"
                }
            }),
        ));
        let cid = commit_data["change_id"].as_str().unwrap().to_owned();

        let mut input = encode(
            &header(
                "api_call",
                json!({
                    "method": "sync_pull",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r1", "since_main_seq": 0, "change_ids": [cid]}
                }),
            ),
            b"",
        );
        let followup = header(
            "kv_put",
            json!({"part": "repos", "key_b64": B64.encode(b"sync"), "val_b64": B64.encode(b"ok")}),
        );
        input.extend(encode(&followup, b""));

        let mut out = Vec::new();
        run_frame_loop(&d, &mut input.as_slice(), &mut out).unwrap();
        let replies = decode_all(&out);
        assert_eq!(
            replies.len(),
            4,
            "1.2 MiB sync_pull must emit Frame 0 + 2 stream_chunks + next kv_put: {replies:?}"
        );
        assert_eq!(replies[0]["ok"], true);
        assert_eq!(replies[0]["data"]["stream_chunks"], 2);
        assert_eq!(replies[0]["data"]["pack_stream"], json!([]));
        assert_eq!(replies[1]["data"]["chunk_idx"], 0);
        assert_eq!(replies[2]["data"]["chunk_idx"], 1);
        assert_eq!(replies[3]["req_id"], "req-kv_put");
        assert_eq!(replies[3]["ok"], true);

        // 3. `run_frame_loop` with an oversized control reply (`FrameTooLarge`) keeps subsequent frames synced.
        let mut oversized_in = encode(
            &header(
                "api_call",
                json!({
                    "method": "echo_unknown_huge",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r1"}
                }),
            ),
            b"",
        );
        oversized_in.extend(encode(&followup, b""));
        let mut out2 = Vec::new();
        run_frame_loop(&d, &mut oversized_in.as_slice(), &mut out2).unwrap();
        let replies2 = decode_all(&out2);
        assert_eq!(replies2.len(), 2);
        assert_eq!(replies2[0]["ok"], false);
        assert_eq!(replies2[1]["req_id"], "req-kv_put");
        assert_eq!(replies2[1]["ok"], true);
    }

    #[test]
    fn git_import_in_engine_persists_and_updates_ref_heads_main() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test/fixtures/git/basic_history.bundle");
        if !bundle.exists() {
            return;
        }
        {
            let store = Arc::new(FjallPackStore::open(dir.path()).unwrap());
            let d = EngineDispatcher::new(store.clone(), VcsConfig::default());
            let imp = ok(&call(
                &d,
                "git_import",
                json!({"repo": "eng-git", "url": bundle, "incremental": true}),
            ));
            let last_seq = imp["main_seq_last"].as_u64().unwrap();
            assert!(last_seq > 0);
            let main_rows = wot_git::import::read_main_seq(d.backend(), "eng-git").unwrap();
            let expected_tip = main_rows.last().unwrap().1;
            let rh = read_ref_head(d.backend(), "eng-git", "main")
                .unwrap()
                .expect("ref_heads[\"main\"] must be populated after git_import");
            assert_eq!(rh.head, expected_tip);
            assert!(verify_ref_chain(d.backend(), "eng-git", "main").unwrap());
            assert!(wot_store::verify_pack_store(&d.store, &wot_store::VerifyOptions::default()).unwrap().ok);

            // git_read_map works in-process too.
            let tip_git = imp["tip_git_oid"].as_str().unwrap().to_owned();
            let map = ok(&call(&d, "git_read_map", json!({"repo": "eng-git", "git_oid": tip_git})));
            assert_eq!(map["found"], true);

            // git_export works in-process too.
            let export_dir = dir.path().join("out.git");
            let exp = ok(&call(
                &d,
                "git_export",
                json!({"repo": "eng-git", "target": export_dir, "force_with_lease": false}),
            ));
            assert_eq!(exp["tip_git_oid"], tip_git);
        }
        // Reopen store immediately and verify ref_heads["main"] persisted cleanly across restart.
        let reopened = FjallPackStore::open(dir.path()).unwrap();
        let main_rows = wot_git::import::read_main_seq(&reopened, "eng-git").unwrap();
        let rh = read_ref_head(&reopened, "eng-git", "main").unwrap().unwrap();
        assert_eq!(rh.head, main_rows.last().unwrap().1);
    }

    #[test]
    fn purge_blob_scrubs_all_repos_and_derived_indexes_and_sccache() {
        let (_dir, d) = setup();
        let secret = d
            .store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(
                b"top secret credential token".to_vec(),
            )))
            .unwrap();
        let clean = d
            .store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(b"clean\n".to_vec())))
            .unwrap();

        let make_tree = |entries: Vec<(String, ObjectId)>| {
            let mut tes: Vec<TreeEntry> = entries
                .into_iter()
                .map(|(n, id)| TreeEntry {
                    name: n.into_bytes(),
                    kind: EntryKind::File,
                    id: EntryId::Wot(id),
                    size: 10,
                })
                .collect();
            tes.sort_by(|a, b| a.name.cmp(&b.name));
            d.store
                .put_model_object(&WotObject::Tree(TreeObject::new(tes, None).unwrap()))
                .unwrap()
        };
        let make_rev = |tree: ObjectId, desc: &str| {
            d.store
                .put_model_object(&WotObject::Revision(RevisionObject {
                    tree,
                    parents: Vec::new(),
                    changed: Vec::new(),
                    change_id: ChangeId::new_v7(),
                    description: desc.to_owned(),
                    by: ByChain::user("alice", "Alice", "alice@example.com"),
                    provenance: Provenance::default(),
                    timestamps: Timestamps {
                        author_ns: 1,
                        author_tz_min: 0,
                        commit_ns: 1,
                        commit_tz_min: 0,
                    },
                    git_meta_hash: None,
                    co_authors: Vec::new(),
                    predecessors: Vec::new(),
                    git_author: None,
                }))
                .unwrap()
        };

        let t_secret1 = make_tree(vec![("secret.rs".into(), secret)]);
        let rev_secret1 = make_rev(t_secret1, "r1 secret");
        let t_secret2 = make_tree(vec![("other.rs".into(), secret)]);
        let rev_secret2 = make_rev(t_secret2, "r2 secret");
        let t_clean2 = make_tree(vec![("ok.rs".into(), clean)]);
        let rev_clean2 = make_rev(t_clean2, "r2 clean");

        // Land repo1 (seq 1) and repo2 (seq 1 tainted, seq 2 clean) so MainSeq exists.
        let mut b = WriteBatch::new();
        b.put(
            KvPartition::MainSeq,
            main_seq_key(main_shard("repo1"), "repo1", 1),
            MainSeqEntry { revision: rev_secret1, tree: t_secret1, landed_ns: 1 }.encode().to_vec(),
        );
        b.put(
            KvPartition::MainSeq,
            main_seq_key(main_shard("repo2"), "repo2", 1),
            MainSeqEntry { revision: rev_secret2, tree: t_secret2, landed_ns: 2 }.encode().to_vec(),
        );
        b.put(
            KvPartition::MainSeq,
            main_seq_key(main_shard("repo2"), "repo2", 2),
            MainSeqEntry { revision: rev_clean2, tree: t_clean2, landed_ns: 3 }.encode().to_vec(),
        );
        // Seed derived entries in BOTH repo1 and repo2: owners, pkg_graph, SCIP, blame.
        b.put(KvPartition::Derived, wot_derived::owners_map_key("repo1"), vec![1]);
        b.put(KvPartition::Derived, wot_derived::owners_map_key("repo2"), vec![2]);
        b.put(KvPartition::Derived, wot_derived::pkg_graph_key("repo1"), vec![3]);
        b.put(KvPartition::Derived, wot_derived::pkg_graph_key("repo2"), vec![4]);
        b.put(KvPartition::Derived, wot_derived::scip_index_key("repo1", &rev_secret1), vec![5]);
        b.put(KvPartition::Derived, wot_derived::scip_index_key("repo2", &rev_secret2), vec![6]);
        b.put(KvPartition::Derived, wot_derived::scip_index_key("repo2", &rev_clean2), vec![7]);
        b.put(KvPartition::Derived, wot_derived::blame_cache_key("repo2", "other.rs", 1), vec![8]);
        // Seed SccacheCache + SccacheLru (one secret, one clean).
        let acl_bytes = [0x11u8; 32];
        let sk_secret = sccache_cache_key(&acl_bytes, "aaaa000011112222");
        let ce_secret = CacheEntry { id: secret, last_used_ns: 10, bytes: 20 };
        b.put(KvPartition::SccacheCache, sk_secret.clone(), ce_secret.encode().to_vec());
        b.put(
            KvPartition::SccacheLru,
            sccache_lru_key(10, &acl_bytes, "aaaa000011112222"),
            Vec::new(),
        );
        let sk_clean = sccache_cache_key(&acl_bytes, "bbbb000011112222");
        let ce_clean = CacheEntry { id: clean, last_used_ns: 11, bytes: 6 };
        b.put(KvPartition::SccacheCache, sk_clean.clone(), ce_clean.encode().to_vec());
        b.put(
            KvPartition::SccacheLru,
            sccache_lru_key(11, &acl_bytes, "bbbb000011112222"),
            Vec::new(),
        );
        d.store.kv_write_batch(b).unwrap();

        // Derive repo2 seq 1 so a real trigram delta (`0x03 | seq`) indexes `secret`.
        ok(&call(&d, "derive_step", json!({"repo": "repo2", "main_seq": 1})));
        let trigram_delta_key = wot_search::trigram::build_derived_key(
            "repo2",
            3,
            &[0x03, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        let delta_before = d.backend().kv_get(KvPartition::Derived, &trigram_delta_key).unwrap().unwrap();
        assert!(delta_before.windows(32).any(|w| w == secret.as_bytes()));

        let rep = ok(&call(
            &d,
            "purge_blob",
            json!({"repo": "repo1", "blob_id": secret, "epoch": 1, "purged_ns": 999}),
        ));
        assert!(rep["repos_scrubbed"].as_u64().unwrap() >= 2);
        assert_eq!(rep["sccache_rows_dropped"], 1);

        // Both repo1 AND repo2 tainted derived rows must be gone; clean SCIP rev preserved.
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::owners_map_key("repo1")).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::owners_map_key("repo2")).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::pkg_graph_key("repo1")).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::pkg_graph_key("repo2")).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::scip_index_key("repo1", &rev_secret1)).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::scip_index_key("repo2", &rev_secret2)).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::scip_index_key("repo2", &rev_clean2)).unwrap().is_some());
        assert!(d.backend().kv_get(KvPartition::Derived, &wot_derived::blame_cache_key("repo2", "other.rs", 1)).unwrap().is_none());
        assert!(
            d.backend().kv_get(KvPartition::Derived, &trigram_delta_key).unwrap().is_none(),
            "tainted trigram delta must be dropped completely on purge"
        );

        // Tainted SccacheCache + LRU deleted; clean SccacheCache preserved.
        assert!(d.backend().kv_get(KvPartition::SccacheCache, &sk_secret).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::SccacheLru, &sccache_lru_key(10, &acl_bytes, "aaaa000011112222")).unwrap().is_none());
        assert!(d.backend().kv_get(KvPartition::SccacheCache, &sk_clean).unwrap().is_some());
    }

    #[test]
    fn sccache_get_computes_server_acl_domain_hash_and_returns_raw_payload() {
        let acls = AclConfig::parse_toml(
            r#"
[groups]
core = ["alice"]

[repos.repo1]
rules = [
  { path_prefix = "src/", read = ["group:core"], write = ["group:core"] },
  { path_prefix = "", read = ["*"], write = ["*"] }
]
"#,
        )
        .unwrap();
        let cfg = VcsConfig {
            acls: acls.clone(),
            ..VcsConfig::default()
        };
        let (_dir, d) = setup_with(cfg);

        let artifact = b"ELF-compiled-object-bytes-12345".to_vec();
        let blob_id = d
            .store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(artifact.clone())))
            .unwrap();
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expected_acl = acls.acl_domain_hash("repo1", 0, "");
        let cache_key = sccache_cache_key(expected_acl.as_bytes(), key_hex);
        let entry = CacheEntry {
            id: blob_id,
            last_used_ns: 5,
            bytes: artifact.len() as u64,
        };
        let mut b = WriteBatch::new();
        b.put(KvPartition::SccacheCache, cache_key, entry.encode().to_vec());
        b.put(
            KvPartition::SccacheLru,
            sccache_lru_key(5, expected_acl.as_bytes(), key_hex),
            Vec::new(),
        );
        d.store.kv_write_batch(b).unwrap();

        let hit = call(
            &d,
            "sccache_get",
            json!({"repo": "repo1", "key_hex": key_hex, "input_root": ObjectId::ZERO}),
        );
        assert_eq!(hit.len(), 1);
        assert_eq!(ok(&hit)["hit"], true);
        assert_eq!(ok(&hit)["acl_domain_hash"], json!(expected_acl));
        assert_eq!(hit[0].1, artifact);

        // Reloading ACLs bumps `acl_epoch` -> cache misses instead of serving stale domain bytes.
        ok(&call(
            &d,
            "reload_acls",
            json!({
                "acls_toml": r#"
[groups]
core = ["alice", "eve"]
[repos.repo1]
rules = [{ path_prefix = "", read = ["*"], write = ["*"] }]
"#
            }),
        ));
        let miss = call(
            &d,
            "sccache_get",
            json!({"repo": "repo1", "key_hex": key_hex, "input_root": ObjectId::ZERO}),
        );
        assert_eq!(ok(&miss)["hit"], false);
        assert!(miss[0].1.is_empty());
    }

    #[test]
    fn repo_id_validation_enforced_across_engine_boundaries() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        let oid = ObjectId::hash_bytes(b"z");
        for bad in ["", ".", "..", "../evil", "a/b", "a\\b", "bad:repo"] {
            assert_eq!(
                err(&call(&d, "derive_step", json!({"repo": bad, "main_seq": 1}))).0,
                "path_invalid",
                "derive_step accepted bad repo `{bad}`"
            );
            assert_eq!(
                err(&call(&d, "purge_blob", json!({"repo": bad, "blob_id": oid, "epoch": 1, "purged_ns": 1}))).0,
                "path_invalid",
                "purge_blob accepted bad repo `{bad}`"
            );
            assert_eq!(
                err(&call(&d, "git_read_map", json!({"repo": bad, "git_oid": "0000000000000000000000000000000000000001"}))).0,
                "path_invalid",
                "git_read_map accepted bad repo `{bad}`"
            );
            assert_eq!(
                err(&call(&d, "api_call", json!({"method": "list", "caller_principal": "token:tok-alice", "args": {"repo": bad, "dir": "", "at": "main@0"}}))).0,
                "path_invalid",
                "api_call accepted bad repo `{bad}`"
            );
        }
    }

    #[test]
    fn audit_sink_writes_durable_log_and_fails_closed() {
        let (dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        ok(&call(&d, "reload_acls", json!({"acls_toml": ""})));
        let log_path = dir.path().join("audit").join("audit.log");
        let text = std::fs::read_to_string(&log_path).expect("audit.log must be written");
        assert!(text.contains("\"kind\":\"reload_acls\""), "{text}");

        // Failing audit sink (`audit_dir` pointing at an existing file) MUST fail closed with `enospc`.
        let file_blocker = dir.path().join("not_a_dir");
        std::fs::write(&file_blocker, b"blocker").unwrap();
        let failing = EngineDispatcher::new(d.store.clone(), VcsConfig::default())
            .with_audit_dir(file_blocker);
        let res = call(&failing, "reload_acls", json!({"acls_toml": ""}));
        assert_eq!(err(&res).0, "enospc");

        // `with_audit_sink` custom sink is wired to `WotVcsEngine` too.
        struct RejectAudit;
        impl AuditEventSink for RejectAudit {
            fn record(&self, _event: &AuditEvent) -> VcsResult<()> {
                Err(VcsError::new(WireErrorCode::Enospc, "injected fail-closed"))
            }
        }
        let custom = EngineDispatcher::new(d.store.clone(), VcsConfig::default())
            .with_audit_sink(Arc::new(RejectAudit));
        let custom_res = call(&custom, "reload_acls", json!({"acls_toml": ""}));
        assert_eq!(err(&custom_res).0, "enospc");
    }

    #[test]
    fn kv_delete_and_paginated_kv_scan() {
        let (_dir, d) = setup();
        for k in ["k:01", "k:02", "k:03", "other:01"] {
            ok(&call(
                &d,
                "kv_put",
                json!({
                    "part": "derived",
                    "key_b64": B64.encode(k.as_bytes()),
                    "val_b64": B64.encode(format!("v-{k}").as_bytes()),
                }),
            ));
        }

        let p1 = ok(&call(
            &d,
            "kv_scan",
            json!({
                "part": "derived",
                "prefix_b64": B64.encode(b"k:"),
                "limit": 2,
            }),
        ));
        assert_eq!(p1["entries"].as_array().unwrap().len(), 2);
        let cursor = p1["next_cursor_b64"].as_str().unwrap().to_owned();

        let p2 = ok(&call(
            &d,
            "kv_scan",
            json!({
                "part": "derived",
                "prefix_b64": B64.encode(b"k:"),
                "limit": 2,
                "cursor_b64": cursor,
            }),
        ));
        assert_eq!(p2["entries"].as_array().unwrap().len(), 1);
        assert!(p2["next_cursor_b64"].is_null());

        let del = ok(&call(
            &d,
            "kv_delete",
            json!({
                "part": "derived",
                "key_b64": B64.encode(b"k:02"),
            }),
        ));
        assert_eq!(del["deleted"], true);

        let after = ok(&call(
            &d,
            "kv_scan",
            json!({
                "part": "derived",
                "prefix_b64": B64.encode(b"k:"),
            }),
        ));
        assert_eq!(after["entries"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn batch_read_enforces_limits_field_masks_and_rejects_mutations() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");

        let data = b"hello world\n".to_vec();
        let ticket = ok(&upload(&d, &data, json!({"caller_principal": "token:tok-alice"})));
        let c = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r",
                    "edits": [{"kind": "write_bytes", "path": "hello.txt", "upload_id": ticket["upload_id"]}],
                    "description": "init",
                }
            }),
        ));
        ok(&call(
            &d,
            "api_call",
            json!({
                "method": "land",
                "caller_principal": "token:tok-alice",
                "args": {"repo": "r", "change_id": c["change_id"]},
            }),
        ));

        // Field masking filters response keys cleanly.
        let batch_ok = ok(&call(
            &d,
            "batch_read",
            json!({
                "token": "tok-alice",
                "ops": [{
                    "id": "r1",
                    "method": "read",
                    "args": {"repo": "r", "path": "hello.txt", "at": "main@tip"},
                    "fields": ["size"],
                }]
            }),
        ));
        let item = &batch_ok["results"][0];
        assert_eq!(item["ok"], true);
        assert_eq!(item["data"]["size"], 12);
        assert!(item["data"].get("content_b64").is_none());

        // Mutation inside `batch_read` fails closed with `grant_denied`.
        let mut_res = call(
            &d,
            "batch_read",
            json!({
                "token": "tok-alice",
                "ops": [{"id": "m1", "method": "commit", "args": {"repo": "r"}}]
            }),
        );
        assert_eq!(err(&mut_res).0, "grant_denied");

        // Exceeding `MAX_BATCH_ITEMS` (32) fails closed with `path_invalid`.
        let too_many: Vec<Value> = (0..33)
            .map(|i| json!({"id": format!("i{i}"), "method": "list", "args": {"repo": "r", "dir": "", "at": "main@tip"}}))
            .collect();
        let cap_res = call(&d, "batch_read", json!({"token": "tok-alice", "ops": too_many}));
        assert_eq!(err(&cap_res).0, "path_invalid");
    }

    #[test]
    fn stream_blob_chunks_and_aborts_on_purge() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        let payload = vec![0x5Au8; 600_000];
        let (blob_id, _) = put_blob(&d, &payload);

        let frames = call(
            &d,
            "stream_blob",
            json!({
                "token": "tok-alice",
                "id": blob_id,
                "offset": 100,
                "len": 250_000,
            }),
        );
        assert_eq!(frames.len(), 1);
        assert_eq!(ok(&frames)["offset"], 100);
        assert_eq!(ok(&frames)["len"], 250_000);
        assert_eq!(ok(&frames)["total_len"], 600_000);
        assert_eq!(ok(&frames)["eof"], true);
        assert_eq!(frames[0].1, &payload[100..250_100]);

        ok(&call(
            &d,
            "purge_blob",
            json!({"repo": "r", "blob_id": blob_id, "epoch": 1, "purged_ns": 99}),
        ));
        let purged_frames = call(
            &d,
            "stream_blob",
            json!({
                "token": "tok-alice",
                "id": blob_id,
                "offset": 0,
                "len": 1024,
            }),
        );
        assert_eq!(err(&purged_frames).0, "purged");
    }

    #[test]
    fn read_plane_socket_serves_reads_and_denies_writes() {
        use interprocess::local_socket::traits::Stream as _;
        #[cfg(unix)]
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        #[cfg(windows)]
        use interprocess::local_socket::{GenericNamespaced, ToNsName};

        let (dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        let d_arc = Arc::new(d);
        #[cfg(unix)]
        let sock_path = dir.path().join("read.sock");
        #[cfg(windows)]
        let sock_path = PathBuf::from(format!(
            r"\\.\pipe\wot-read-test-{}-{}",
            std::process::id(),
            dir.path().file_name().unwrap().to_string_lossy()
        ));

        let _guard = crate::read_plane::spawn_read_plane(sock_path.clone(), Arc::clone(&d_arc)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "read socket must have 0600 permissions");
        }

        #[cfg(unix)]
        let stream = {
            let name = sock_path.to_fs_name::<GenericFilePath>().unwrap();
            interprocess::local_socket::Stream::connect(name).unwrap()
        };
        #[cfg(windows)]
        let stream = {
            let raw = sock_path.to_string_lossy();
            let pipe = raw.strip_prefix(r"\\.\pipe\").unwrap_or(&raw);
            let name = pipe.to_ns_name::<GenericNamespaced>().unwrap();
            interprocess::local_socket::Stream::connect(name).unwrap()
        };

        let mut writer = std::io::BufWriter::new(&stream);
        let mut reader = std::io::BufReader::new(&stream);

        // Read operation (`kv_scan` via `api_call` `list` or `batch_read` `list`) succeeds cleanly.
        let read_hdr = header(
            "batch_read",
            json!({
                "token": "tok-alice",
                "ops": [{"id": "l1", "method": "list", "args": {"repo": "r", "dir": "", "at": "main@0"}}]
            }),
        );
        Frame::from_header(&read_hdr, Vec::new(), FrameLimits::default())
            .unwrap()
            .write_to(&mut writer, FrameLimits::default())
            .unwrap();
        std::io::Write::flush(&mut writer).unwrap();
        let reply1 = read_frame(&mut reader, FrameLimits::default())
            .unwrap()
            .unwrap()
            .header_value()
            .unwrap();
        assert_eq!(reply1["ok"], true);

        // Write operations MUST be rejected fail-closed on the read plane.
        for write_hdr in [
            header("kv_put", json!({"part": "derived", "key_b64": "", "val_b64": ""})),
            header("kv_delete", json!({"part": "derived", "key_b64": ""})),
            header("api_call", json!({"method": "commit", "caller_principal": "token:tok-alice", "args": {"repo": "r"}})),
        ] {
            Frame::from_header(&write_hdr, Vec::new(), FrameLimits::default())
                .unwrap()
                .write_to(&mut writer, FrameLimits::default())
                .unwrap();
            std::io::Write::flush(&mut writer).unwrap();
            let reply = read_frame(&mut reader, FrameLimits::default())
                .unwrap()
                .unwrap()
                .header_value()
                .unwrap();
            assert_eq!(reply["ok"], false);
            assert_eq!(reply["err"]["code"], "grant_denied");
        }
    }

    #[test]
    fn remote_api_git_import_blocks_ssrf_and_unlisted_hosts() {
        let (_dir, d) = setup();
        for (bad_url, expected_code) in [
            ("http://127.0.0.1/repo.git", "path_invalid"),
            ("https://169.254.169.254/latest/meta-data", "grant_denied"),
            ("https://localhost/repo.git", "grant_denied"),
            ("file:///etc/passwd", "path_invalid"),
            ("https://github.com/org/repo.git", "grant_denied"),
        ] {
            let res = call(
                &d,
                "git_import",
                json!({
                    "repo": "r",
                    "url": bad_url,
                    "incremental": false,
                    "remote_api": true,
                }),
            );
            assert_eq!(
                err(&res).0,
                expected_code,
                "unexpected error code for remote_api git_import `{bad_url}`"
            );
        }
    }

    #[test]
    fn load_wotd_config_parses_and_validates_git_mirror_roots() {
        let abs = if cfg!(windows) {
            r"C:\wot\mirrors"
        } else {
            "/var/lib/wot/mirrors"
        };
        let toml_ok = format!(
            "[git_bridge]\ndefault_push_policy = \"protected_main\"\nmirror_roots = [\"{abs}\"]\n",
        )
        .replace('\\', "\\\\");
        let (cfg, _) = load_wotd_config(&toml_ok).unwrap();
        assert_eq!(cfg.git_mirror_roots, vec![PathBuf::from(abs)]);

        for bad in ["relative/dir", "", "   ", "/abs/../escape"] {
            let bad_toml = format!("[git_bridge]\nmirror_roots = [\"{bad}\"]\n");
            assert!(
                load_wotd_config(&bad_toml).is_err(),
                "expected invalid mirror_roots error for `{bad}`"
            );
        }
    }

    #[test]
    fn remote_api_git_import_and_export_allow_configured_mirror_roots_and_block_escapes() {
        use std::process::Command;

        let td = tempfile::tempdir().unwrap();
        let mirror_root = td.path().join("mirrors");
        let outside_root = td.path().join("outside");
        let sibling_root = td.path().join("mirrors-evil");
        fs::create_dir_all(&mirror_root).unwrap();
        fs::create_dir_all(&outside_root).unwrap();
        fs::create_dir_all(&sibling_root).unwrap();

        let src_bare = mirror_root.join("nyx-src.git");
        let src_work = td.path().join("work");
        assert!(Command::new("git").args(["init", "--bare"]).arg(&src_bare).output().unwrap().status.success());
        assert!(Command::new("git").args(["init"]).arg(&src_work).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&src_work).args(["config", "user.name", "Alice"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&src_work).args(["config", "user.email", "alice@example.com"]).output().unwrap().status.success());
        fs::write(src_work.join("README.md"), b"hello mirror\n").unwrap();
        assert!(Command::new("git").current_dir(&src_work).args(["add", "."]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&src_work).args(["commit", "-m", "init"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&src_work).args(["branch", "-M", "main"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&src_work).args(["push", src_bare.to_str().unwrap(), "main"]).output().unwrap().status.success());

        let store_dir = td.path().join("store");
        let store = Arc::new(FjallPackStore::open(&store_dir).unwrap());
        let cfg = VcsConfig {
            git_mirror_roots: vec![mirror_root.clone()],
            ..Default::default()
        };
        let d = EngineDispatcher::new(Arc::clone(&store), cfg);

        // Allowed plain path inside mirror_roots succeeds via remote_api=true.
        let imp = call(
            &d,
            "git_import",
            json!({
                "repo": "nyx",
                "url": src_bare.to_string_lossy(),
                "incremental": false,
                "remote_api": true,
            }),
        );
        let imp_data = ok(&imp);
        assert_eq!(imp_data["main_seq_last"], 1);

        // Allowed file:// URI inside mirror_roots succeeds.
        let file_url = if cfg!(windows) {
            format!("file:///{}", src_bare.to_string_lossy().replace('\\', "/"))
        } else {
            format!("file://{}", src_bare.to_string_lossy())
        };
        let imp2 = call(
            &d,
            "git_import",
            json!({
                "repo": "nyx_file",
                "url": file_url,
                "incremental": false,
                "remote_api": true,
            }),
        );
        assert_eq!(ok(&imp2)["main_seq_last"], 1);

        // Allowed git_export to a not-yet-existing bare target under mirror_roots succeeds.
        let dst_bare = mirror_root.join("nested").join("nyx-out.git");
        let exp = call(
            &d,
            "git_export",
            json!({
                "repo": "nyx",
                "target": dst_bare.to_string_lossy(),
                "force_with_lease": false,
                "remote_api": true,
            }),
        );
        assert!(ok(&exp)["tip_git_oid"].as_str().is_some());
        assert!(dst_bare.is_dir());

        // Fast-forward repeat export against existing target succeeds.
        let exp2 = call(
            &d,
            "git_export",
            json!({
                "repo": "nyx",
                "target": dst_bare.to_string_lossy(),
                "force_with_lease": false,
                "remote_api": true,
            }),
        );
        assert!(ok(&exp2)["tip_git_oid"].as_str().is_some());

        // Out-of-root, sibling-prefix, `..` traversal, missing inside root (import), and symlink escapes all fail.
        let outside_bare = outside_root.join("evil.git");
        let sibling_bare = sibling_root.join("evil.git");
        assert_eq!(
            err(&call(&d, "git_export", json!({
                "repo": "nyx", "target": outside_bare.to_string_lossy(), "force_with_lease": false, "remote_api": true
            }))).0,
            "grant_denied"
        );
        assert_eq!(
            err(&call(&d, "git_export", json!({
                "repo": "nyx", "target": sibling_bare.to_string_lossy(), "force_with_lease": false, "remote_api": true
            }))).0,
            "grant_denied"
        );
        assert_eq!(
            err(&call(&d, "git_export", json!({
                "repo": "nyx",
                "target": format!("{}/../outside/evil.git", mirror_root.display()),
                "force_with_lease": false,
                "remote_api": true
            }))).0,
            "path_invalid"
        );
        assert_eq!(
            err(&call(&d, "git_import", json!({
                "repo": "nyx",
                "url": mirror_root.join("missing.git").to_string_lossy(),
                "incremental": true,
                "remote_api": true
            }))).0,
            "not_found"
        );

        #[cfg(unix)]
        {
            let escape_link = mirror_root.join("escape_link");
            std::os::unix::fs::symlink(&outside_root, &escape_link).unwrap();
            assert_eq!(
                err(&call(&d, "git_export", json!({
                    "repo": "nyx",
                    "target": escape_link.join("evil.git").to_string_lossy(),
                    "force_with_lease": false,
                    "remote_api": true
                }))).0,
                "grant_denied"
            );

            let intra_dir = mirror_root.join("real_sub");
            fs::create_dir_all(&intra_dir).unwrap();
            let intra_link = mirror_root.join("intra_link");
            std::os::unix::fs::symlink(&intra_dir, &intra_link).unwrap();
            assert_eq!(
                err(&call(&d, "git_export", json!({
                    "repo": "nyx",
                    "target": intra_link.join("sub.git").to_string_lossy(),
                    "force_with_lease": false,
                    "remote_api": true
                }))).0,
                "grant_denied"
            );

            let loop_link = mirror_root.join("loop_link");
            std::os::unix::fs::symlink(&mirror_root, &loop_link).unwrap();
            assert_eq!(
                err(&call(&d, "git_export", json!({
                    "repo": "nyx",
                    "target": loop_link.join("loop.git").to_string_lossy(),
                    "force_with_lease": false,
                    "remote_api": true
                }))).0,
                "grant_denied"
            );
        }
    }

    #[test]
    fn agent_token_authenticates_fail_closed_and_prevents_escalation() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");

        // Seed narrow read-only agent session (`public/` only) + revoked agent session.
        let dir = KvPrincipalDirectory::new(d.backend());
        let ro_grant = wot_model::DelegationGrant {
            repos: wot_model::RepoScope::Allow(BTreeSet::from(["r".to_owned()])),
            ro_prefixes: BTreeSet::from(["public".to_owned()]),
            rw_prefixes: BTreeSet::new(),
            cli_allow: Some(BTreeSet::from(["read".to_owned(), "stat".to_owned(), "list".to_owned()])),
            allow_owners_approval: false,
            ..wot_model::DelegationGrant::full_user_grant()
        };
        dir.put_session(
            "tok-agent-ro",
            &SessionRecord {
                principal_kind: wot_model::PrincipalKind::AgentSession,
                user_id: "alice".into(),
                via: vec![wot_model::ViaEntry {
                    kind: wot_model::PrincipalKind::AgentSession,
                    id: "sess-ro".into(),
                }],
                grant: Some(ro_grant.clone()),
                expires_ns: now_ns() + 3_600_000_000_000,
                revoked: false,
                login_key_fp: login_key_fingerprint(b"user-key"),
                login_ns: now_ns(),
                hw_flags: 0,
                auth_method_u8: 0,
                channel_u8: 0,
            },
        )
        .unwrap();
        dir.put_session(
            "tok-agent-revoked",
            &SessionRecord {
                principal_kind: wot_model::PrincipalKind::AgentSession,
                user_id: "alice".into(),
                via: vec![wot_model::ViaEntry {
                    kind: wot_model::PrincipalKind::AgentSession,
                    id: "sess-rev".into(),
                }],
                grant: Some(ro_grant),
                expires_ns: now_ns() + 3_600_000_000_000,
                revoked: true,
                login_key_fp: login_key_fingerprint(b"user-key"),
                login_ns: now_ns(),
                hw_flags: 0,
                auth_method_u8: 0,
                channel_u8: 0,
            },
        )
        .unwrap();

        // Seed `public/ok.txt` and `secret/no.txt` via `alice` (when `agent_token` is omitted).
        let t1 = ok(&upload(&d, b"public-bytes", json!({"caller_principal": "token:tok-alice"})));
        let t2 = ok(&upload(&d, b"secret-bytes", json!({"caller_principal": "token:tok-alice"})));
        let committed = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r",
                    "edits": [
                        {"kind": "write_bytes", "path": "public/ok.txt", "upload_id": t1["upload_id"]},
                        {"kind": "write_bytes", "path": "secret/no.txt", "upload_id": t2["upload_id"]}
                    ],
                    "description": "seed",
                }
            }),
        ));
        ok(&call(
            &d,
            "api_call",
            json!({
                "method": "land",
                "caller_principal": "token:tok-alice",
                "args": {"repo": "r", "change_id": committed["change_id"]},
            }),
        ));
        let (pub_blob_id, _) = put_blob(&d, b"streamable");

        // 1. Invalid or revoked `agent_token` MUST fail closed with `unauthenticated` across
        //    `api_call`, `batch_read`, and `stream_blob`, NEVER falling back to `tok-alice`!
        for bad_tok in ["nonexistent-agent-tok", "tok-agent-revoked"] {
            assert_eq!(
                err(&call(
                    &d,
                    "api_call",
                    json!({
                        "token": "tok-alice",
                        "agent_token": bad_tok,
                        "method": "stat",
                        "caller_principal": "token:tok-alice",
                        "args": {"repo": "r", "path": "public/ok.txt", "at": "main@1"},
                    }),
                ))
                .0,
                "unauthenticated"
            );
            assert_eq!(
                err(&call(
                    &d,
                    "batch_read",
                    json!({
                        "token": "tok-alice",
                        "agent_token": bad_tok,
                        "caller_principal": "token:tok-alice",
                        "ops": [{"id": "s1", "method": "stat", "args": {"repo": "r", "path": "public/ok.txt", "at": "main@1"}}],
                    }),
                ))
                .0,
                "unauthenticated"
            );
            assert_eq!(
                err(&call(
                    &d,
                    "stream_blob",
                    json!({
                        "token": "tok-alice",
                        "agent_token": bad_tok,
                        "caller_principal": "token:tok-alice",
                        "repo": "r",
                        "id": pub_blob_id,
                    }),
                ))
                .0,
                "unauthenticated"
            );
        }

        // 2. Valid `agent_token` enforces narrow grant (`public/` allowed with `id` stripped; `secret/` & `commit` denied).
        let stat_ok = ok(&call(
            &d,
            "api_call",
            json!({
                "agent_token": "tok-agent-ro",
                "method": "stat",
                "caller_principal": "token:tok-alice",
                "args": {"repo": "r", "path": "public/ok.txt", "at": "main@1"},
            }),
        ));
        assert_eq!(stat_ok["size"], 12);
        assert!(stat_ok.get("id").is_none(), "agent session must omit raw object ID");

        assert_eq!(
            err(&call(
                &d,
                "api_call",
                json!({
                    "agent_token": "tok-agent-ro",
                    "method": "stat",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "path": "secret/no.txt", "at": "main@1"},
                }),
            ))
            .0,
            "grant_denied"
        );
        assert_eq!(
            err(&call(
                &d,
                "api_call",
                json!({
                    "agent_token": "tok-agent-ro",
                    "method": "commit",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "edits": [], "description": "blocked"},
                }),
            ))
            .0,
            "grant_denied"
        );

        let batch_ro = ok(&call(
            &d,
            "batch_read",
            json!({
                "token": "tok-alice",
                "agent_token": "tok-agent-ro",
                "ops": [
                    {"id": "ok1", "method": "read", "args": {"repo": "r", "path": "public/ok.txt", "at": "main@1"}},
                    {"id": "no1", "method": "read", "args": {"repo": "r", "path": "secret/no.txt", "at": "main@1"}}
                ]
            }),
        ));
        assert_eq!(batch_ro["results"][0]["ok"], true);
        assert_eq!(batch_ro["results"][1]["ok"], false);
        assert_eq!(batch_ro["results"][1]["err"]["code"], "grant_denied");
    }

    #[test]
    fn read_plane_performs_zero_kv_or_obj_writes_and_batch_read_enforces_shared_deadline() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");

        let src_bytes = b"pub struct PlaneSymbol {}\n".to_vec();
        let ticket = ok(&upload(&d, &src_bytes, json!({"caller_principal": "token:tok-alice"})));
        let c = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r",
                    "edits": [{"kind": "write_bytes", "path": "src/lib.rs", "upload_id": ticket["upload_id"]}],
                    "description": "init",
                }
            }),
        ));
        let landed = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "land",
                "caller_principal": "token:tok-alice",
                "args": {"repo": "r", "change_id": c["change_id"]},
            }),
        ));
        let rev_id: ObjectId = serde_json::from_value(landed["rev_id"].clone()).unwrap();

        // Seed dirty `WsRec` key `5` overlay.
        let mut ov = IntKeyMap::new();
        ov.insert(0, CborValue::uint(0));
        ov.insert(
            1,
            CborValue::bytes(b"pub struct DirtyPlaneSymbol {}\n".to_vec()),
        );
        let mut ws = IntKeyMap::new();
        ws.insert(0, CborValue::text("r"));
        ws.insert(1, CborValue::uint(0));
        ws.insert(3, CborValue::bytes(rev_id.as_bytes().to_vec()));
        ws.insert(
            5,
            CborValue::Map(vec![(CborValue::text("src/dirty.rs"), ov.into_value())]),
        );
        d.store
            .kv_put(KvPartition::WsRec, b"ws-plane", &ws.encode().unwrap())
            .unwrap();

        let objs_before = d.store.list_ids().unwrap();
        let derived_before = d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap();

        // Execute cold `symbols`, `blame`, `read`, `list`, `diff`, `search` strictly through `handle_read_only_frame`.
        for hdr in [
            header(
                "api_call",
                json!({
                    "method": "symbols",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "name": "PlaneSymbol", "at": "main@1"},
                }),
            ),
            header(
                "api_call",
                json!({
                    "method": "symbols",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "name": "DirtyPlaneSymbol", "at": "ws:ws-plane"},
                }),
            ),
            header(
                "api_call",
                json!({
                    "method": "blame",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "path": "src/lib.rs", "at": "main@1"},
                }),
            ),
            header(
                "api_call",
                json!({
                    "method": "read",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "path": "src/dirty.rs", "at": "ws:ws-plane"},
                }),
            ),
            header(
                "api_call",
                json!({
                    "method": "diff",
                    "caller_principal": "token:tok-alice",
                    "args": {"repo": "r", "a": "main@1", "b": "ws:ws-plane"},
                }),
            ),
        ] {
            let req_frame = Frame::from_header(&hdr, Vec::new(), FrameLimits::default()).unwrap();
            let replies = d.handle_read_only_frame(&req_frame);
            let first = replies[0].header_value().unwrap();
            assert_eq!(first["ok"], true, "read-plane call failed: {first}");
        }

        assert_eq!(
            d.store.list_ids().unwrap(),
            objs_before,
            "read-plane execution must write zero objects to FjallPackStore"
        );
        assert_eq!(
            d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap(),
            derived_before,
            "read-plane execution must write zero rows to KvPartition::Derived"
        );

        // Shared `Instant` deadline across `batch_read` sub-ops stops immediately on budget expiry.
        let ops = vec![
            BatchReadItem {
                id: "op1".into(),
                method: "list".into(),
                args: json!({"repo": "r", "dir": "", "at": "main@1"}),
                fields: None,
            },
            BatchReadItem {
                id: "op2".into(),
                method: "stat".into(),
                args: json!({"repo": "r", "path": "src/lib.rs", "at": "main@1"}),
                fields: None,
            },
        ];
        let expired = d
            .batch_read_with_budget(&json!({}), Some("tok-alice"), None, &ops, Duration::ZERO, true)
            .unwrap();
        let results = expired["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["id"], "op1");
        assert_eq!(results[0]["ok"], false);
        assert_eq!(results[0]["err"]["code"], "brain_unreachable");
        assert_eq!(results[1]["id"], "op2");
        assert_eq!(results[1]["ok"], false);
        assert_eq!(results[1]["err"]["code"], "brain_unreachable");
    }

    #[test]
    fn bounded_read_plane_worker_pool_sheds_overload_cleanly() {
        use interprocess::local_socket::traits::Stream as _;
        #[cfg(unix)]
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        #[cfg(windows)]
        use interprocess::local_socket::{GenericNamespaced, ToNsName};

        let (dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        let d_arc = Arc::new(d);
        #[cfg(unix)]
        let sock_path = dir.path().join("bounded-read.sock");
        #[cfg(windows)]
        let sock_path = PathBuf::from(format!(
            r"\\.\pipe\wot-bounded-read-{}-{}",
            std::process::id(),
            dir.path().file_name().unwrap().to_string_lossy()
        ));

        let cfg = crate::read_plane::ReadPlaneConfig {
            worker_threads: 2,
            queue_capacity: 1,
            enqueue_timeout: Duration::from_millis(15),
        };
        let _guard =
            crate::read_plane::spawn_read_plane_with_config(sock_path.clone(), Arc::clone(&d_arc), cfg)
                .unwrap();

        let connect_sock = || {
            #[cfg(unix)]
            {
                let name = sock_path.as_path().to_fs_name::<GenericFilePath>().unwrap();
                interprocess::local_socket::Stream::connect(name).unwrap()
            }
            #[cfg(windows)]
            {
                let raw = sock_path.to_string_lossy();
                let pipe = raw.strip_prefix(r"\\.\pipe\").unwrap_or(&raw);
                let name = pipe.to_ns_name::<GenericNamespaced>().unwrap();
                interprocess::local_socket::Stream::connect(name).unwrap()
            }
        };

        // Hold 2 active worker threads + 1 queued slot open (idle streams awaiting frame prefix).
        let held1 = connect_sock();
        let held2 = connect_sock();
        let held3 = connect_sock();
        std::thread::sleep(Duration::from_millis(30));

        // 4th connection saturates the bounded queue and receives a framed `brain_unreachable` error!
        let excess = connect_sock();
        let mut excess_reader = std::io::BufReader::new(&excess);
        let overload_reply = read_frame(&mut excess_reader, FrameLimits::default())
            .unwrap()
            .expect("expected framed overload error")
            .header_value()
            .unwrap();
        assert_eq!(overload_reply["ok"], false);
        assert_eq!(overload_reply["err"]["code"], "brain_unreachable");

        // Drop held streams so workers drain and recover immediately.
        drop(held1);
        drop(held2);
        drop(held3);
        std::thread::sleep(Duration::from_millis(30));

        let recovered = connect_sock();
        let mut writer = std::io::BufWriter::new(&recovered);
        let mut reader = std::io::BufReader::new(&recovered);
        let req_hdr = header(
            "batch_read",
            json!({
                "token": "tok-alice",
                "ops": [{"id": "l1", "method": "list", "args": {"repo": "r", "dir": "", "at": "main@0"}}]
            }),
        );
        Frame::from_header(&req_hdr, Vec::new(), FrameLimits::default())
            .unwrap()
            .write_to(&mut writer, FrameLimits::default())
            .unwrap();
        std::io::Write::flush(&mut writer).unwrap();
        let ok_reply = read_frame(&mut reader, FrameLimits::default())
            .unwrap()
            .unwrap()
            .header_value()
            .unwrap();
        assert_eq!(ok_reply["ok"], true);
    }

    #[test]
    fn wire_op_code_graph_ops_on_write_and_read_plane_with_zero_writes() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");

        let root_cargo = b"[workspace]\nmembers = [\"crates/a\"]\n";
        let a_cargo = b"[package]\nname = \"a\"\nversion = \"0.1.0\"\n";
        let a_lib = b"pub fn leaf_fn() -> u32 { 1 }\npub fn caller_fn() -> u32 { leaf_fn() }\n";

        let t1 = ok(&upload(&d, root_cargo, json!({"caller_principal": "token:tok-alice"})));
        let t2 = ok(&upload(&d, a_cargo, json!({"caller_principal": "token:tok-alice"})));
        let t3 = ok(&upload(&d, a_lib, json!({"caller_principal": "token:tok-alice"})));

        let c = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r",
                    "edits": [
                        {"kind": "write_bytes", "path": "Cargo.toml", "upload_id": t1["upload_id"]},
                        {"kind": "write_bytes", "path": "crates/a/Cargo.toml", "upload_id": t2["upload_id"]},
                        {"kind": "write_bytes", "path": "crates/a/src/lib.rs", "upload_id": t3["upload_id"]}
                    ],
                    "description": "seed"
                }
            }),
        ));
        ok(&call(
            &d,
            "api_call",
            json!({
                "method": "land",
                "caller_principal": "token:tok-alice",
                "args": {"repo": "r", "change_id": c["change_id"]}
            }),
        ));

        let scip_bytes = wot_derived::encode_scip_protobuf_ext(&[wot_derived::ScipExtProtoDoc {
            relative_path: "crates/a/src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            records: vec![wot_derived::ScipRecV2 {
                record: wot_derived::SymbolRecord {
                    name: "leaf_fn".to_owned(),
                    symbol: "wot rust crates/a/src/lib.rs leaf_fn().".to_owned(),
                    role: wot_derived::SymbolRole::Definition,
                    kind: wot_derived::SymbolKind::Function,
                    path: "crates/a/src/lib.rs".to_owned(),
                    line: 1,
                    column: 8,
                    end_line: 1,
                    end_column: 15,
                    language: "rust".to_owned(),
                },
                enclosing_start_line: Some(1),
                enclosing_end_line: Some(1),
                doc_byte_len: None,
            }],
            relationships: Vec::new(),
            documentation: std::collections::BTreeMap::new(),
        }]);
        let scip_b64 = B64.encode(&scip_bytes);

        // 1. `WireOp::SymbolsIngest` MUST be denied on the read plane (`handle_read_only_frame`).
        let ingest_hdr = header(
            "symbols_ingest",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "at": "main@1",
                "scip_b64": scip_b64
            }),
        );
        let ingest_frame = Frame::from_header(&ingest_hdr, Vec::new(), FrameLimits::default()).unwrap();
        let ro_ingest = d.handle_read_only_frame(&ingest_frame)[0].header_value().unwrap();
        assert_eq!(ro_ingest["ok"], false);
        assert_eq!(ro_ingest["err"]["code"], "grant_denied");

        // 2. Direct `WireOp::{Search, Symbols, Map, Impact}` on `--read-sock` write ZERO KV/blob bytes.
        let objs_before = d.store.list_ids().unwrap();
        let derived_before = d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap();

        for (op, body) in [
            (
                "search",
                json!({"token": "tok-alice", "repo": "r", "regex": "leaf_fn", "at": "main@1", "fixed_strings": true, "limit": 10}),
            ),
            (
                "symbols",
                json!({"token": "tok-alice", "repo": "r", "name": "leaf", "at": "main@1", "prefix": true, "kind": "function", "role": "def"}),
            ),
            (
                "map",
                json!({"token": "tok-alice", "repo": "r", "at": "main@1", "depth": 2, "detail": "brief"}),
            ),
            (
                "impact",
                json!({"token": "tok-alice", "repo": "r", "at": "main@1", "symbols": ["leaf_fn"], "direction": "callers", "depth": 2}),
            ),
        ] {
            let hdr = header(op, body);
            let f = Frame::from_header(&hdr, Vec::new(), FrameLimits::default()).unwrap();
            let rep = d.handle_read_only_frame(&f)[0].header_value().unwrap();
            assert_eq!(rep["ok"], true, "read-plane WireOp `{op}` failed: {rep}");
            assert_eq!(rep["data"]["schema_version"], 1);
        }

        assert_eq!(
            d.store.list_ids().unwrap(),
            objs_before,
            "direct WireOp reads on read plane must write zero objects"
        );
        assert_eq!(
            d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap(),
            derived_before,
            "direct WireOp reads on read plane must write zero KV rows"
        );

        // 3. `WireOp::SymbolsIngest` succeeds on write plane (`handle_frame`) and fails closed on bad `agent_token`.
        let bad_agent_hdr = header(
            "search",
            json!({
                "token": "tok-alice",
                "agent_token": "bogus-agent-tok",
                "repo": "r",
                "regex": "leaf_fn",
                "at": "main@1"
            }),
        );
        let bad_agent_frame = Frame::from_header(&bad_agent_hdr, Vec::new(), FrameLimits::default()).unwrap();
        let bad_rep = d.handle_frame(&bad_agent_frame)[0].header_value().unwrap();
        assert_eq!(bad_rep["ok"], false);
        assert_eq!(bad_rep["err"]["code"], "unauthenticated");

        let ok_ingest_rep = d.handle_frame(&ingest_frame)[0].header_value().unwrap();
        assert_eq!(ok_ingest_rep["ok"], true, "write-plane symbols_ingest failed: {ok_ingest_rep}");
        let ok_ingest = &ok_ingest_rep["data"];
        assert_eq!(ok_ingest["files_indexed"], 1);
        assert_eq!(ok_ingest["records_ingested"], 1);

        // Direct `WireOp::Impact` on write plane now sees `ast+scip`!
        let impact_w = ok(&call(
            &d,
            "impact",
            json!({"token": "tok-alice", "repo": "r", "at": "main@1", "symbols": ["leaf_fn"], "direction": "callers", "depth": 2}),
        ));
        assert_eq!(impact_w["index_tier"], "ast+scip");

        // 4. Direct `WireOp::{Search, Symbols, Map, Impact}` with inline `overlay` on read plane
        // sees dirty edits & deletions while writing ZERO KV/object bytes.
        let objs_before_ov = d.store.list_ids().unwrap();
        let derived_before_ov = d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap();
        let ov_payload = json!({
            "crates/a/src/lib.rs": {
                "content": "pub fn leaf_fn() -> u32 { 42 }\npub fn overlay_only_fn() -> u32 { 99 }\n",
                "executable": false
            }
        });
        let ov_search_f = Frame::from_header(
            &header(
                "search",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "regex": "overlay_only_fn",
                    "at": "main@1",
                    "fixed_strings": true,
                    "overlay": ov_payload.clone(),
                }),
            ),
            Vec::new(),
            FrameLimits::default(),
        )
        .unwrap();
        let ov_search_rep = d.handle_read_only_frame(&ov_search_f)[0].header_value().unwrap();
        assert_eq!(ov_search_rep["ok"], true, "overlay search failed: {ov_search_rep}");
        assert_eq!(ov_search_rep["data"]["total_hits"], 1);

        let ov_sym_f = Frame::from_header(
            &header(
                "symbols",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "name": "overlay_only_fn",
                    "at": "main@1",
                    "role": "def",
                    "overlay": ov_payload.clone(),
                }),
            ),
            Vec::new(),
            FrameLimits::default(),
        )
        .unwrap();
        let ov_sym_rep = d.handle_read_only_frame(&ov_sym_f)[0].header_value().unwrap();
        assert_eq!(ov_sym_rep["ok"], true, "overlay symbols failed: {ov_sym_rep}");
        assert!(
            ov_sym_rep["data"]["symbols"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|s| s["name"] == "overlay_only_fn")),
            "expected overlay_only_fn symbol in {ov_sym_rep}"
        );

        let ov_imp_f = Frame::from_header(
            &header(
                "impact",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "at": "main@1",
                    "direction": "callers",
                    "depth": 2,
                    "overlay": ov_payload,
                }),
            ),
            Vec::new(),
            FrameLimits::default(),
        )
        .unwrap();
        let ov_imp_rep = d.handle_read_only_frame(&ov_imp_f)[0].header_value().unwrap();
        assert_eq!(ov_imp_rep["ok"], true, "overlay impact failed: {ov_imp_rep}");
        assert_eq!(d.store.list_ids().unwrap(), objs_before_ov);
        assert_eq!(
            d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap(),
            derived_before_ov
        );
    }

    #[test]
    fn purge_blob_scrubs_derived_kinds_3_6_and_8_completely() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");

        let secret_src = b"pub fn UltraSecretPurgeToken() -> u32 { 777 }\n";
        let public_src = b"pub fn PublicKeepToken() -> u32 { 1 }\n";
        let t_sec = ok(&upload(&d, secret_src, json!({"caller_principal": "token:tok-alice"})));
        let t_pub = ok(&upload(&d, public_src, json!({"caller_principal": "token:tok-alice"})));

        let c = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "commit",
                "caller_principal": "token:tok-alice",
                "args": {
                    "repo": "r",
                    "edits": [
                        {"kind": "write_bytes", "path": "secret/vault.rs", "upload_id": t_sec["upload_id"]},
                        {"kind": "write_bytes", "path": "public/keep.rs", "upload_id": t_pub["upload_id"]}
                    ],
                    "description": "seed purge test"
                }
            }),
        ));
        let landed = ok(&call(
            &d,
            "api_call",
            json!({
                "method": "land",
                "caller_principal": "token:tok-alice",
                "args": {"repo": "r", "change_id": c["change_id"]}
            }),
        ));
        let rev_id: ObjectId = serde_json::from_value(landed["rev_id"].clone()).unwrap();
        let tree_id: ObjectId = serde_json::from_value(landed["tree_id"].clone()).unwrap();

        // Populate `kind = 3` (trigram) + `kind = 8` (`0x01`, `0x04`, `0x05`) via `derive_step`,
        // plus checkpoint `0x02`/`0x03`/`0x07` via `backfill_code_graph_checkpoint`.
        ok(&call(&d, "derive_step", json!({"repo": "r", "main_seq": 1})));
        wot_derived::backfill_code_graph_checkpoint(d.backend(), "r", 1, &tree_id).unwrap();

        // Populate `kind = 6` + `kind = 8 / 0x06` (`ScipExtShard`) via `WireOp::SymbolsIngest`.
        let scip_bytes = wot_derived::encode_scip_protobuf_ext(&[wot_derived::ScipExtProtoDoc {
            relative_path: "secret/vault.rs".to_owned(),
            language: "rust".to_owned(),
            records: vec![wot_derived::ScipRecV2 {
                record: wot_derived::SymbolRecord {
                    name: "UltraSecretPurgeToken".to_owned(),
                    symbol: "wot rust secret/vault.rs UltraSecretPurgeToken().".to_owned(),
                    role: wot_derived::SymbolRole::Definition,
                    kind: wot_derived::SymbolKind::Function,
                    path: "secret/vault.rs".to_owned(),
                    line: 1,
                    column: 8,
                    end_line: 1,
                    end_column: 29,
                    language: "rust".to_owned(),
                },
                enclosing_start_line: Some(1),
                enclosing_end_line: Some(1),
                doc_byte_len: None,
            }],
            relationships: Vec::new(),
            documentation: std::collections::BTreeMap::new(),
        }]);
        ok(&call(
            &d,
            "symbols_ingest",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "at": "main@1",
                "scip_b64": B64.encode(&scip_bytes)
            }),
        ));

        // Also seed a `kind = 6 / 0x03 | rev_id | path_id` row to verify subkey `0x03` scrubbing.
        let mut sub_03 = Vec::with_capacity(41);
        sub_03.push(0x03);
        sub_03.extend_from_slice(rev_id.as_bytes());
        sub_03.extend_from_slice(&wot_derived::blake3_trunc8(b"secret/vault.rs"));
        d.store
            .kv_put(
                KvPartition::Derived,
                &wot_derived::derived_key("r", wot_derived::DERIVED_KIND_SCIP, &sub_03),
                b"UltraSecretPurgeToken",
            )
            .unwrap();

        // Locate `secret/vault.rs` blob ObjectId and purge it.
        let secret_blob_id = {
            let WotObject::Tree(rt) = d.store.get_model_object(&tree_id).unwrap() else { panic!() };
            let sec_dir = match rt.entries.iter().find(|e| e.name == b"secret").unwrap().id {
                wot_model::EntryId::Wot(id) => id,
                _ => panic!(),
            };
            let WotObject::Tree(st) = d.store.get_model_object(&sec_dir).unwrap() else { panic!() };
            match st.entries.iter().find(|e| e.name == b"vault.rs").unwrap().id {
                wot_model::EntryId::Wot(id) => id,
                _ => panic!(),
            }
        };

        let purge_rep = ok(&call(
            &d,
            "purge_blob",
            json!({
                "repo": "r",
                "blob_id": secret_blob_id,
                "epoch": 0,
                "purged_ns": 123456
            }),
        ));
        assert!(
            purge_rep["derived_rows_dropped"].as_u64().unwrap() > 0,
            "expected derived rows dropped during purge: {purge_rep}"
        );

        // Verify ZERO purged identifiers, paths, or blob_id bytes survive in `kind = 3, 6, 8`!
        let remaining = d.store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap();
        for (k, v) in &remaining {
            let Some((_, kind, _)) = parse_len_prefixed_repo(k, 0) else {
                continue;
            };
            if matches!(
                kind,
                wot_derived::DERIVED_KIND_TRIGRAM
                    | wot_derived::DERIVED_KIND_SCIP
                    | wot_derived::DERIVED_KIND_CODE_GRAPH
            ) {
                assert!(
                    !k.windows(32).any(|w| w == secret_blob_id.as_bytes()),
                    "purged blob_id survived in Derived kind={kind} key"
                );
                assert!(
                    !v.windows(32).any(|w| w == secret_blob_id.as_bytes()),
                    "purged blob_id survived in Derived kind={kind} value"
                );
                let needle_ident = b"UltraSecretPurgeToken";
                assert!(
                    !v.windows(needle_ident.len()).any(|w| w == needle_ident),
                    "purged identifier survived in Derived kind={kind} value"
                );
                let needle_path = b"secret/vault.rs";
                assert!(
                    !v.windows(needle_path.len()).any(|w| w == needle_path),
                    "purged path survived in Derived kind={kind} value"
                );
            }
        }
    }

    #[test]
    fn run_frame_loop_reassembles_inbound_stream_chunks_and_read_plane_rejects_them() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");

        let big_bytes: Vec<u8> = (0..(2100 * 1024))
            .map(|i| ((i * 29 + (i >> 7)) & 0xff) as u8)
            .collect();
        let (blob_id, blob_sz) = put_blob(&d, &big_bytes);
        let tree_id = put_tree(
            &d,
            vec![TreeEntry {
                name: b"big.bin".to_vec(),
                kind: EntryKind::File,
                id: EntryId::Wot(blob_id),
                size: blob_sz,
            }],
        );
        let cid = ChangeId::new_v7();
        let ts = Timestamps {
            author_ns: 100,
            author_tz_min: 0,
            commit_ns: 100,
            commit_tz_min: 0,
        };
        let by = ByChain::user("alice", "Alice", "alice@example.com");
        let rev_id = d
            .store
            .put_model_object(&WotObject::Revision(RevisionObject {
                tree: tree_id,
                parents: vec![],
                changed: vec![wot_model::ChangedEntry {
                    path: b"big.bin".to_vec(),
                    old_path: None,
                    op: wot_model::ChangedOp::Add,
                    new_kind: Some(EntryKind::File),
                    new_id: Some(EntryId::Wot(blob_id)),
                    old_kind: None,
                }],
                change_id: cid,
                description: "big stream".into(),
                by,
                provenance: Provenance::default(),
                timestamps: ts,
                git_meta_hash: None,
                co_authors: vec![],
                predecessors: vec![],
                git_author: None,
            }))
            .unwrap();
        let objs = vec![
            d.store.get_obj(&blob_id).unwrap(),
            d.store.get_obj(&tree_id).unwrap(),
            d.store.get_obj(&rev_id).unwrap(),
        ];

        // Push those objects into a clean destination dispatcher `d2` across 3 inbound stream chunks.
        let (_dir2, d2) = setup();
        seed_user_session(&d2, "tok-alice");
        let pack_stream = wot_vcs::sync::encode_pack_stream(&objs);
        assert!(pack_stream.len() > 2 * MAX_STREAM_CHUNK);

        let chunks: Vec<&[u8]> = pack_stream.chunks(MAX_STREAM_CHUNK).collect();
        assert!(chunks.len() >= 3);

        let mut hdr = serde_json::to_value(WireRequest::new(
            "r-stream-in-1",
            None,
            WireOp::ApiCall {
                method: "sync_push".to_owned(),
                caller_principal: "token:tok-alice".to_owned(),
                args: json!({
                    "repo": "r",
                    "base_heads": [],
                    "changes": [{
                        "change_id": cid,
                        "head_rev": rev_id,
                        "description": "big stream",
                    }],
                    "pack_stream": [],
                    "rebase_onto_main": true
                }),
            },
        ))
        .unwrap();
        hdr.as_object_mut()
            .unwrap()
            .insert("stream_chunks".to_owned(), json!(chunks.len()));

        let limits = FrameLimits::default();
        let mut input = Vec::new();
        Frame::from_header(&hdr, Vec::new(), limits)
            .unwrap()
            .write_to(&mut input, limits)
            .unwrap();
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let ch_hdr = json!({
                "v": 1,
                "req_id": "r-stream-in-1",
                "chunk_idx": idx,
                "encoding": "raw",
            });
            Frame::from_header(&ch_hdr, chunk.to_vec(), limits)
                .unwrap()
                .write_to(&mut input, limits)
                .unwrap();
        }

        let mut output = Vec::new();
        run_frame_loop(&d2, &mut input.as_slice(), &mut output).unwrap();
        let mut cur = Cursor::new(output);
        let reply = read_frame(&mut cur, limits).unwrap().unwrap();
        let rep_val = reply.header_value().unwrap();
        assert_eq!(rep_val["ok"], true, "streamed sync_push failed: {rep_val}");
        assert!(d2.store.get_obj(&blob_id).is_ok());

        // Read plane MUST reject inbound `stream_chunks > 0` with `grant_denied`.
        let mut rp_hdr = serde_json::to_value(WireRequest::new(
            "r-rp-stream",
            None,
            WireOp::ApiCall {
                method: "stat".to_owned(),
                caller_principal: "token:tok-alice".to_owned(),
                args: json!({"repo": "r", "path": "x", "at": "main@tip"}),
            },
        ))
        .unwrap();
        rp_hdr
            .as_object_mut()
            .unwrap()
            .insert("stream_chunks".to_owned(), json!(1));
        let mut rp_in = Vec::new();
        Frame::from_header(&rp_hdr, Vec::new(), limits)
            .unwrap()
            .write_to(&mut rp_in, limits)
            .unwrap();
        let mut rp_out = Vec::new();
        run_frame_loop_with(&mut rp_in.as_slice(), &mut rp_out, false, |f, _p| {
            d2.handle_read_only_frame(f)
        })
        .unwrap();
        let rp_reply = read_frame(&mut Cursor::new(rp_out), limits).unwrap().unwrap();
        let rp_val = rp_reply.header_value().unwrap();
        assert_eq!(rp_val["ok"], false);
        assert_eq!(rp_val["err"]["code"], "grant_denied");
    }

    #[test]
    fn stream_blob_enforces_mandatory_auth_repo_scope_and_attachment_acls() {
        let acls = AclConfig::parse_toml(
            r#"
[[repos.r.rules]]
path_prefix = ""
read = ["alice", "bob"]
write = ["alice", "bob"]

[[repos.r.rules]]
path_prefix = "secret"
read = ["alice"]
write = ["alice"]
"#,
        )
        .unwrap();
        let cfg = VcsConfig {
            acls,
            ..VcsConfig::default()
        };
        let (_dir, d) = setup_with(cfg);
        let dir = KvPrincipalDirectory::new(d.backend());
        for (uid, name) in [("alice", "Alice"), ("bob", "Bob")] {
            let key = format!("k-{uid}").into_bytes();
            let fp = login_key_fingerprint(&key);
            dir.put_user(
                uid,
                &UserRecord {
                    display_name: name.into(),
                    email: format!("{uid}@example.com"),
                    login_keys: vec![key],
                    brain_owner: false,
                    disabled: false,
                },
            )
            .unwrap();
            dir.put_session(
                &format!("tok-{uid}"),
                &SessionRecord {
                    principal_kind: wot_model::PrincipalKind::User,
                    user_id: uid.into(),
                    via: Vec::new(),
                    grant: None,
                    expires_ns: i64::MAX / 2,
                    revoked: false,
                    login_key_fp: fp,
                    login_ns: 1,
                    hw_flags: 0,
                    auth_method_u8: 0,
                    channel_u8: 0,
                },
            )
            .unwrap();
        }
        // Agent token for alice WITHOUT `attachment:read` in `cli_allow`.
        let mut no_att_grant = wot_model::DelegationGrant::full_user_grant();
        no_att_grant.cli_allow = Some(BTreeSet::from(["read".to_owned(), "stat".to_owned()]));
        let alice_fp = login_key_fingerprint(b"k-alice");
        dir.put_session(
            "tok-agt-no-att",
            &SessionRecord {
                principal_kind: wot_model::PrincipalKind::AgentSession,
                user_id: "alice".into(),
                via: Vec::new(),
                grant: Some(no_att_grant),
                expires_ns: i64::MAX / 2,
                revoked: false,
                login_key_fp: alice_fp,
                login_ns: 1,
                hw_flags: 0,
                auth_method_u8: 0,
                channel_u8: 0,
            },
        )
        .unwrap();

        let secret_bytes = b"confidential attachment payload";
        let blob_id = d
            .store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(secret_bytes.to_vec())))
            .unwrap();

        // 1. Unauthenticated request with BOTH `repo: None` and `agent_token: None` MUST fail closed.
        let (code, _, _) = err(&call(
            &d,
            "stream_blob",
            json!({ "id": blob_id }),
        ));
        assert_eq!(code, "unauthenticated");

        // 2. Authenticated non-brain user omitting `repo` MUST be denied (`grant_denied`).
        let (code, _, _) = err(&call(
            &d,
            "stream_blob",
            json!({ "id": blob_id, "token": "tok-alice" }),
        ));
        assert_eq!(code, "grant_denied");

        // 3. Upload & attach `blob_id` to an issue scoped under `secret/doc.md`.
        let init_rep = ok(&call_raw(
            &d,
            &header(
                "attachment_stage",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "filename": "trace.txt",
                    "content_type": "text/plain",
                    "data_b64": B64.encode(secret_bytes)
                }),
            ),
            Vec::new(),
        ));
        let att_id = init_rep["upload_id"]
            .as_str()
            .or_else(|| init_rep["attachment_id"].as_str())
            .unwrap()
            .to_owned();
        let staged_blob_id: ObjectId = serde_json::from_value(init_rep["blob_id"].clone()).unwrap();

        let _issue = ok(&call(
            &d,
            "thread_create",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "kind": "issue",
                "title": "Secret bug",
                "body": "See attachment",
                "path_scope": "secret/doc.md",
                "upload_ids": [att_id]
            }),
        ));

        // 4. Bob lacks ACL read on `secret/**` -> denied whether passing `attachment_id` OR omitting it!
        let (code_bob_att, _, _) = err(&call(
            &d,
            "stream_blob",
            json!({
                "token": "tok-bob",
                "repo": "r",
                "id": staged_blob_id,
                "attachment_id": att_id
            }),
        ));
        assert!(
            matches!(code_bob_att.as_str(), "acl_denied" | "grant_denied"),
            "unexpected bob att code: {code_bob_att}"
        );

        let (code_bob_raw, _, _) = err(&call(
            &d,
            "stream_blob",
            json!({
                "token": "tok-bob",
                "repo": "r",
                "id": staged_blob_id
            }),
        ));
        assert!(
            matches!(code_bob_raw.as_str(), "acl_denied" | "grant_denied"),
            "unexpected bob raw code: {code_bob_raw}"
        );

        // 5. Agent lacking `attachment:read` grant scope -> denied!
        let (code_agt, _, _) = err(&call(
            &d,
            "stream_blob",
            json!({
                "agent_token": "tok-agt-no-att",
                "repo": "r",
                "id": staged_blob_id,
                "attachment_id": att_id
            }),
        ));
        assert_eq!(code_agt, "grant_denied");

        // 6. Unknown `attachment_id` -> `not_found`!
        let (code_missing, _, _) = err(&call(
            &d,
            "stream_blob",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "id": staged_blob_id,
                "attachment_id": "0193a8b2-ffff-7fff-8fff-ffffffffffff"
            }),
        ));
        assert_eq!(code_missing, "not_found");

        // 7. Authorized Alice succeeds and receives exact attachment bytes.
        let replies = call(
            &d,
            "stream_blob",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "id": staged_blob_id,
                "attachment_id": att_id
            }),
        );
        assert_eq!(replies[0].0["ok"], true);
        assert_eq!(replies[0].1, secret_bytes);
    }

    #[test]
    fn purge_blob_scrubs_reapi_digest_map_and_derived_check_runs_and_history() {
        let (_dir, d) = setup();
        let bad_blob = d
            .store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(b"leaked-secret".to_vec())))
            .unwrap();
        let good_blob = d
            .store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(b"safe-content".to_vec())))
            .unwrap();

        // Populate `KvPartition::ReapiDigestMap` for both `bad_blob` and `good_blob`.
        let sha_bad = [0xAAu8; 32];
        let sha_good = [0xBBu8; 32];
        let k_reapi_bad = wot_store::fjall_kv::reapi_digest_key("r", &sha_bad);
        let k_reapi_good = wot_store::fjall_kv::reapi_digest_key("r", &sha_good);
        d.store
            .kv_put(KvPartition::ReapiDigestMap, &k_reapi_bad, bad_blob.as_bytes())
            .unwrap();
        d.store
            .kv_put(KvPartition::ReapiDigestMap, &k_reapi_good, good_blob.as_bytes())
            .unwrap();

        // Populate `DERIVED_KIND_CHECK_RUNS` (`kind = 7`) JSON rows referencing `bad_blob` and `good_blob`.
        let cid_bad = ChangeId::new_v7();
        let cid_good = ChangeId::new_v7();
        let synthetic_rev_bad = ObjectId::hash_bytes(b"rev-bad");
        let synthetic_rev_good = ObjectId::hash_bytes(b"rev-good");
        let mut sub_bad = cid_bad.as_bytes().to_vec();
        sub_bad.extend_from_slice(synthetic_rev_bad.as_bytes());
        let mut sub_good = cid_good.as_bytes().to_vec();
        sub_good.extend_from_slice(synthetic_rev_good.as_bytes());
        let k_cr_bad =
            wot_store::fjall_kv::derived_key("r", wot_derived::DERIVED_KIND_CHECK_RUNS, &sub_bad);
        let k_cr_good =
            wot_store::fjall_kv::derived_key("r", wot_derived::DERIVED_KIND_CHECK_RUNS, &sub_good);

        let cr_bad_json = serde_json::to_vec(&json!([{
            "name": "lint",
            "passed": false,
            "exit_code": 1,
            "action_result_ids": [bad_blob],
            "cached": false
        }]))
        .unwrap();
        let cr_good_json = serde_json::to_vec(&json!([{
            "name": "lint",
            "passed": true,
            "exit_code": 0,
            "action_result_ids": [good_blob],
            "cached": false
        }]))
        .unwrap();
        d.store
            .kv_put(KvPartition::Derived, &k_cr_bad, &cr_bad_json)
            .unwrap();
        d.store
            .kv_put(KvPartition::Derived, &k_cr_good, &cr_good_json)
            .unwrap();

        // Populate `DERIVED_KIND_HISTORY` (`kind = 1`) row for synthetic repo `r`.
        let k_hist = wot_store::fjall_kv::derived_key(
            "r",
            wot_derived::DERIVED_KIND_HISTORY,
            &[1, 2, 3, 4, 5, 6, 7, 8],
        );
        d.store
            .kv_put(KvPartition::Derived, &k_hist, &[0, 0, 0, 1])
            .unwrap();

        let rep = ok(&call(
            &d,
            "purge_blob",
            json!({
                "repo": "r",
                "blob_id": bad_blob,
                "epoch": 0,
                "purged_ns": 123_456_789
            }),
        ));
        assert_eq!(rep["reapi_digest_rows_dropped"], 1);
        assert!(
            d.store
                .kv_get(KvPartition::ReapiDigestMap, &k_reapi_bad)
                .unwrap()
                .is_none(),
            "ReapiDigestMap row referencing purged blob must be scrubbed"
        );
        assert!(
            d.store
                .kv_get(KvPartition::ReapiDigestMap, &k_reapi_good)
                .unwrap()
                .is_some(),
            "unrelated ReapiDigestMap row must be preserved"
        );
        assert!(
            d.store
                .kv_get(KvPartition::Derived, &k_cr_bad)
                .unwrap()
                .is_none(),
            "DERIVED_KIND_CHECK_RUNS row referencing purged blob must be scrubbed"
        );
        assert!(
            d.store
                .kv_get(KvPartition::Derived, &k_cr_good)
                .unwrap()
                .is_some(),
            "unrelated DERIVED_KIND_CHECK_RUNS row must be preserved"
        );
        assert!(
            d.store
                .kv_get(KvPartition::Derived, &k_hist)
                .unwrap()
                .is_none(),
            "DERIVED_KIND_HISTORY row for tainted repo must be scrubbed"
        );
    }

    #[test]
    fn direct_wire_ops_sccache_put_get_and_comment_resolve_work() {
        let (_dir, d) = setup();
        let dir = KvPrincipalDirectory::new(d.backend());
        let key = b"k-alice".to_vec();
        let fp = login_key_fingerprint(&key);
        dir.put_user(
            "alice",
            &UserRecord {
                display_name: "Alice".into(),
                email: "alice@example.com".into(),
                login_keys: vec![key],
                brain_owner: true,
                disabled: false,
            },
        )
        .unwrap();
        dir.put_session(
            "tok-alice",
            &SessionRecord {
                principal_kind: wot_model::PrincipalKind::User,
                user_id: "alice".into(),
                via: Vec::new(),
                grant: None,
                expires_ns: i64::MAX / 2,
                revoked: false,
                login_key_fp: fp,
                login_ns: 1,
                hw_flags: wot_proto::SK_FLAG_USER_PRESENCE,
                auth_method_u8: 0,
                channel_u8: 0,
            },
        )
        .unwrap();

        // 1. Direct `reload_acls` & `collect_gc_roots` via WireRequest dispatch.
        let acl_rep = ok(&call(
            &d,
            "reload_acls",
            json!({ "acls_toml": "[[repos.r.rules]]\npath_prefix = \"\"\nread = [\"alice\"]\nwrite = [\"alice\"]\n" }),
        ));
        assert_eq!(acl_rep["ok"], true);
        let gc_rep = ok(&call(&d, "collect_gc_roots", json!({})));
        assert!(gc_rep["roots"].is_array());

        // 2. `sccache_put` & `sccache_get`: enforce 8..=128 hex key length and domain isolation.
        let domain_a = ObjectId::hash_bytes(b"domain-a");
        let domain_b = ObjectId::hash_bytes(b"domain-b");
        let (bad_key_code, _, _) = err(&call_raw(
            &d,
            &header(
                "sccache_put",
                json!({ "key_hex": "dead", "acl_domain_hash": domain_a }),
            ),
            b"obj-bytes".to_vec(),
        ));
        assert_eq!(bad_key_code, "path_invalid");

        let put_ok = ok(&call_raw(
            &d,
            &header(
                "sccache_put",
                json!({ "key_hex": "deadbeef01234567", "acl_domain_hash": domain_a }),
            ),
            b"compiled-artifact".to_vec(),
        ));
        assert_eq!(put_ok["stored"], true);

        let miss_other_domain = ok(&call(
            &d,
            "sccache_get",
            json!({ "key_hex": "deadbeef01234567", "input_root": domain_b }),
        ));
        assert_eq!(miss_other_domain["hit"], false);

        let hit_same_domain = call(
            &d,
            "sccache_get",
            json!({ "key_hex": "deadbeef01234567", "input_root": domain_a }),
        );
        assert_eq!(hit_same_domain[0].0["data"]["hit"], true);
        assert_eq!(hit_same_domain[0].1, b"compiled-artifact");

        // 3. Direct `commit`, `comment`, `comment_resolve`, `comments` WireOp dispatch.
        let ch = ok(&call_raw(
            &d,
            &header(
                "commit",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "base_rev": ObjectId::ZERO,
                    "edits": [{"kind": "write_bytes", "path": "a.txt", "total_bytes": 3}],
                    "description": "direct wire op change"
                }),
            ),
            b"hi\n".to_vec(),
        ));
        let cid = ch["change_id"].as_str().unwrap().to_owned();
        let rev_id = ch["rev_id"].clone();
        let cm = ok(&call(
            &d,
            "comment",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "change_id": cid,
                "revision_id": rev_id,
                "body": "Direct WireOp::Comment"
            }),
        ));
        let tid = cm["thread_id"].as_str().unwrap().to_owned();

        // Read plane rejects mutating `comment_resolve` with `grant_denied`.
        let ro_resolve_frame = Frame::from_header(
            &header(
                "comment_resolve",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "change_id": cid,
                    "thread_id": tid,
                    "resolved": true
                }),
            ),
            Vec::new(),
            FrameLimits::default(),
        )
        .unwrap();
        let ro_res = d.handle_read_only_frame(&ro_resolve_frame)[0]
            .header_value()
            .unwrap();
        assert_eq!(ro_res["ok"], false);
        assert_eq!(ro_res["err"]["code"], "grant_denied");

        // Write plane resolves thread, and read plane serves `comments` directly.
        let resolved_rep = ok(&call(
            &d,
            "comment_resolve",
            json!({
                "token": "tok-alice",
                "repo": "r",
                "change_id": cid,
                "thread_id": tid,
                "resolved": true
            }),
        ));
        assert_eq!(resolved_rep["resolved"], true);

        let ro_comments_frame = Frame::from_header(
            &header(
                "comments",
                json!({
                    "token": "tok-alice",
                    "repo": "r",
                    "change_id": cid
                }),
            ),
            Vec::new(),
            FrameLimits::default(),
        )
        .unwrap();
        let ro_comments = d.handle_read_only_frame(&ro_comments_frame)[0]
            .header_value()
            .unwrap();
        assert_eq!(ro_comments["ok"], true);
        assert_eq!(ro_comments["data"]["threads"][0]["resolved"], true);
    }
}
