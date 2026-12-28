//! Wire protocol envelopes, `AtSelector`, and §21.2 operations.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;
use uuid::Uuid;

use crate::digest::ObjectId;
use crate::errors::{WireError, WireErrorCode};

/// Protocol envelope version (`1`).
pub const WIRE_PROTOCOL_VERSION: u8 = 1;

/// Domain separation label for user auth challenge tuple (§21.1).
pub const AUTH_CHALLENGE_DOMAIN: &str = "wot-auth-v1";

/// Errors returned while parsing or validating wire operations / selectors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OpsError {
    /// Unknown or malformed `at` selector.
    #[error("invalid `at` selector `{0}`")]
    InvalidAtSelector(String),

    /// Unsupported envelope version (expected `1`).
    #[error("unsupported wire envelope version {0}, expected {WIRE_PROTOCOL_VERSION}")]
    UnsupportedVersion(u8),

    /// Reply invariant violated (`ok == true` with `err`, or `ok == false` without `err`).
    #[error("invalid wire reply state")]
    InvalidReplyState,

    /// Unknown review verdict string.
    #[error("invalid review verdict `{0}`")]
    InvalidVerdict(String),
}

/// Target revision/tree selector (§21.2):
/// `"main@<u64>" | "main@tip" | "rev:<blake3>" | "change:<uuid>" | "k_to_z:<prefix>" | "ws:<ws_id>"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AtSelector {
    /// Permanent main sequence entry `main@<u64>`.
    Main(u64),
    /// Current tip of `main` (`main@tip`).
    MainTip,
    /// Immutable revision `rev:blake3:<64-lowercase-hex>`.
    Rev(ObjectId),
    /// Change UUID `change:<uuid>`.
    Change(Uuid),
    /// Change `k..z` prefix `k_to_z:<prefix>`.
    KToZ(String),
    /// Workspace snapshot/working copy `ws:<ws_id>`.
    Ws(String),
}

impl fmt::Display for AtSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Main(seq) => write!(f, "main@{seq}"),
            Self::MainTip => f.write_str("main@tip"),
            Self::Rev(id) => write!(f, "rev:{id}"),
            Self::Change(uuid) => write!(f, "change:{uuid}"),
            Self::KToZ(prefix) => write!(f, "k_to_z:{prefix}"),
            Self::Ws(ws_id) => write!(f, "ws:{ws_id}"),
        }
    }
}

impl FromStr for AtSelector {
    type Err = OpsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "main@tip" {
            return Ok(Self::MainTip);
        }
        if let Some(seq_str) = s.strip_prefix("main@") {
            if seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OpsError::InvalidAtSelector(s.to_owned()));
            }
            let seq = seq_str
                .parse::<u64>()
                .map_err(|_| OpsError::InvalidAtSelector(s.to_owned()))?;
            return Ok(Self::Main(seq));
        }
        if let Some(rev_str) = s.strip_prefix("rev:") {
            let id = ObjectId::from_str(rev_str)
                .map_err(|_| OpsError::InvalidAtSelector(s.to_owned()))?;
            return Ok(Self::Rev(id));
        }
        if let Some(uuid_str) = s.strip_prefix("change:") {
            let uuid = Uuid::parse_str(uuid_str)
                .map_err(|_| OpsError::InvalidAtSelector(s.to_owned()))?;
            return Ok(Self::Change(uuid));
        }
        if let Some(prefix) = s.strip_prefix("k_to_z:") {
            if prefix.is_empty()
                || prefix.len() > 32
                || !prefix.bytes().all(|b| (b'k'..=b'z').contains(&b))
            {
                return Err(OpsError::InvalidAtSelector(s.to_owned()));
            }
            return Ok(Self::KToZ(prefix.to_owned()));
        }
        if let Some(ws_id) = s.strip_prefix("ws:") {
            if ws_id.is_empty() || ws_id.contains('\0') {
                return Err(OpsError::InvalidAtSelector(s.to_owned()));
            }
            return Ok(Self::Ws(ws_id.to_owned()));
        }
        Err(OpsError::InvalidAtSelector(s.to_owned()))
    }
}

impl Serialize for AtSelector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AtSelector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(de::Error::custom)
    }
}

/// Control-plane JSON request envelope (§21.1):
/// `{ "v": 1, "req_id": "<uuid>", "op": "<op>", "token"?: "<tok>", ... }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireRequest {
    /// Protocol version (always `1`).
    pub v: u8,
    /// Client-assigned request correlation ID (typically UUID).
    pub req_id: String,
    /// Optional bearer session token or local IPC cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional delegated agent session token (`WOT_AGENT_TOKEN`) forwarded over local daemon IPC
    /// so `wot _daemon` enforces the caller's `DelegationGrant` instead of the daemon user session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    /// Operation tag (`"op"`) and flattened operation arguments.
    #[serde(flatten)]
    pub op: WireOp,
}

impl WireRequest {
    /// Construct a `v = 1` request.
    #[must_use]
    pub fn new(req_id: impl Into<String>, token: Option<String>, op: WireOp) -> Self {
        Self {
            v: WIRE_PROTOCOL_VERSION,
            req_id: req_id.into(),
            token,
            agent_token: None,
            op,
        }
    }

    /// Attach an optional per-request agent session token (`WOT_AGENT_TOKEN`) for local daemon IPC.
    #[must_use]
    pub fn with_agent_token(mut self, agent_token: Option<String>) -> Self {
        self.agent_token = agent_token.filter(|s| !s.is_empty());
        self
    }

    /// Validate envelope invariants (`v == 1`).
    pub fn validate(&self) -> Result<(), OpsError> {
        if self.v != WIRE_PROTOCOL_VERSION {
            return Err(OpsError::UnsupportedVersion(self.v));
        }
        Ok(())
    }
}

/// Control-plane JSON reply envelope (§21.1):
/// `{ "v": 1, "req_id": "<uuid>", "ok": true|false, "data"?: ..., "err"?: { "code": "<enum>", "msg": "..." } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireReply<T = serde_json::Value> {
    /// Protocol version (always `1`).
    pub v: u8,
    /// Request correlation ID echoed from the request.
    pub req_id: String,
    /// Whether the request succeeded.
    pub ok: bool,
    /// Response payload when `ok == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    /// Error payload when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<WireError>,
}

impl<T> WireReply<T> {
    /// Build a successful reply (`ok: true`, `data: Some(...)`, `err: None`).
    #[must_use]
    pub fn ok(req_id: impl Into<String>, data: T) -> Self {
        Self {
            v: WIRE_PROTOCOL_VERSION,
            req_id: req_id.into(),
            ok: true,
            data: Some(data),
            err: None,
        }
    }

    /// Build an error reply (`ok: false`, `data: None`, `err: Some(...)`).
    #[must_use]
    pub fn err(req_id: impl Into<String>, err: WireError) -> Self {
        Self {
            v: WIRE_PROTOCOL_VERSION,
            req_id: req_id.into(),
            ok: false,
            data: None,
            err: Some(err),
        }
    }

    /// Build an error reply from code + message.
    #[must_use]
    pub fn err_code(req_id: impl Into<String>, code: WireErrorCode, msg: impl Into<String>) -> Self {
        Self::err(req_id, WireError::new(code, msg))
    }

    /// Validate envelope invariants (`v == 1` and consistent `ok`/`err`).
    pub fn validate(&self) -> Result<(), OpsError> {
        if self.v != WIRE_PROTOCOL_VERSION {
            return Err(OpsError::UnsupportedVersion(self.v));
        }
        if self.ok && self.err.is_some() {
            return Err(OpsError::InvalidReplyState);
        }
        if !self.ok && self.err.is_none() {
            return Err(OpsError::InvalidReplyState);
        }
        Ok(())
    }
}

/// One ref compare-and-swap update inside `cas_batch_ref_commit` (§21.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefCommitUpdate {
    /// Repository ID.
    pub repo: String,
    /// Ref name (e.g. `"main"`, `"change/<uuid>"`, `"release/v1"`).
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// Expected current ref log sequence (`0` for genesis).
    pub expected_seq: u64,
    /// Expected current head revision (omitted or all-zero at genesis).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_head: Option<ObjectId>,
    /// New revision ID.
    pub new_rev: ObjectId,
    /// Principal string (`"user:alice"` or `"session:s123<user:alice"`).
    pub who: String,
    /// Timestamp in nanoseconds since Unix epoch.
    pub when_ns: i64,
    /// Human/audit reason for the ref move.
    pub reason: String,
}

/// Optional `main_seq` append descriptor for `cas_batch_ref_commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainAppendSpec {
    /// Repository ID.
    pub repo: String,
    /// Expected next `main_seq`.
    pub main_seq: u64,
    /// Landed revision ID.
    pub revision_id: ObjectId,
    /// Root tree ID of the landed revision.
    pub tree_id: ObjectId,
    /// Landing timestamp in nanoseconds.
    pub landed_ns: i64,
}

/// Timestamp tuple used in `merge_rebase` (§19.2, §21.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTimestamps {
    pub author_ns: i64,
    pub author_tz_min: i32,
    pub commit_ns: i64,
    pub commit_tz_min: i32,
}

/// Machine capability strings (§9.1, §21.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineCapability {
    Host,
    SignResults,
}

/// Local workstation daemon `ws_cmd` subactions (§21.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsCmdAction {
    Open,
    Bundle,
    St,
    Diff,
    Graph,
    Start,
    Switch,
    Desc,
    Split,
    Fold,
    Move,
    Drop,
    Resolve,
    ResolveRef,
    Undo,
    Redo,
    History,
    Recover,
    Sync,
    Inspect,
    CheckpointCreate,
    CheckpointList,
    CheckpointShow,
    CheckpointRestore,
    CheckpointDelete,
    Search,
    Symbols,
    SymbolsIngest,
    Map,
    Impact,
    Check,
}

const fn default_true() -> bool {
    true
}

/// Review verdict string for §7 `approve`.
///
/// Serializes canonically as `snake_case` (`"approve" | "reject" | "request_changes"`),
/// while accepting `PascalCase` (`"Approve" | "Reject" | "RequestChanges"`) and
/// `"request-changes"` aliases on deserialization for cross-crate compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireVerdict {
    #[serde(alias = "Approve")]
    Approve,
    #[serde(alias = "Reject")]
    Reject,
    #[serde(alias = "RequestChanges", alias = "request-changes")]
    RequestChanges,
}

impl WireVerdict {
    /// Canonical `snake_case` wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::RequestChanges => "request_changes",
        }
    }
}

impl fmt::Display for WireVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WireVerdict {
    type Err = OpsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "approve" | "Approve" => Ok(Self::Approve),
            "reject" | "Reject" => Ok(Self::Reject),
            "request_changes" | "RequestChanges" | "request-changes" => Ok(Self::RequestChanges),
            other => Err(OpsError::InvalidVerdict(other.to_owned())),
        }
    }
}

/// File edit operations for §7 `commit` (§7, §21.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommitEdit {
    /// Write file bytes (large payloads streamed separately via `bao_chunk`).
    WriteBytes {
        path: String,
        total_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable: Option<bool>,
    },
    /// Change executable bit on an existing file.
    Chmod { path: String, executable: bool },
    /// Delete a path.
    Delete { path: String },
    /// Rename/move a path.
    Rename { old_path: String, new_path: String },
    /// Replace an exact substring in an existing UTF-8 file.
    ReplaceExact {
        path: String,
        old_text: String,
        new_text: String,
    },
}

/// Conflict resolution choices for §7 `resolve_conflict`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "choice", rename_all = "snake_case")]
pub enum ConflictChoice {
    KeepMine,
    KeepIncoming,
    KeepBase,
    ResolvedBytes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_b64: Option<String>,
    },
}

/// Sync change head entry for `sync_pull` / `sync_push`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChangeHead {
    pub change_id: Uuid,
    pub rev_id: ObjectId,
}

/// All §21.2 and §7 wire operations, tagged by `"op"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireOp {
    // ── wotd ⇄ wot-engine: Objects & Bao streaming ────────────────────────
    PutObjStart {
        id: ObjectId,
        total_len: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller_principal: Option<String>,
    },
    PutObjChunk {
        id: ObjectId,
        chunk_idx: u64,
    },
    PutObjEnd {
        id: ObjectId,
    },
    GetObjStart {
        id: ObjectId,
    },
    GetObjChunk {
        id: ObjectId,
        chunk_idx: u64,
    },
    GetObjEnd {
        id: ObjectId,
    },

    // ── wotd ⇄ wot-engine: Refs & Merges ──────────────────────────────────
    CasBatchRefCommit {
        shard: u8,
        updates: Vec<RefCommitUpdate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        main_append: Option<MainAppendSpec>,
    },
    ApiCall {
        method: String,
        caller_principal: String,
        args: serde_json::Value,
    },
    MergeRebase {
        repo: String,
        base_rev: ObjectId,
        head_rev: ObjectId,
        onto_rev: ObjectId,
        change_id: Uuid,
        by: serde_json::Value,
        description: String,
        provenance: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        co_authors: Option<Vec<serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        predecessors: Option<Vec<ObjectId>>,
        timestamps: WireTimestamps,
    },
    DeriveStep {
        repo: String,
        main_seq: u64,
    },
    GcSweep {
        roots: Vec<ObjectId>,
        lease_ids: Vec<ObjectId>,
        min_gc_age_secs: u64,
    },
    PurgeBlob {
        repo: String,
        blob_id: ObjectId,
        epoch: u64,
        purged_ns: i64,
    },
    StoreVerify {
        #[serde(default)]
        strict: bool,
        #[serde(default)]
        unreachable: bool,
        #[serde(default)]
        full: bool,
        #[serde(default)]
        roots: Vec<ObjectId>,
        #[serde(default)]
        overrides: BTreeMap<String, String>,
    },
    ReloadAcls {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acls_toml: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acls_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller_principal: Option<String>,
    },
    CollectGcRoots {},

    // ── wotd ⇄ wot-engine: Key-value, checks, action cache, sshsig ────────
    KvGet {
        part: String,
        key_b64: String,
    },
    KvPut {
        part: String,
        key_b64: String,
        val_b64: String,
    },
    KvCas {
        part: String,
        key_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_b64: Option<String>,
        new_b64: String,
    },
    KvDelete {
        part: String,
        key_b64: String,
    },
    KvScan {
        part: String,
        prefix_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor_b64: Option<String>,
    },
    CheckGetRatified {
        repo: String,
        main_seq: u64,
    },
    ActionCacheLookup {
        action_id: ObjectId,
        acl_domain_hash: ObjectId,
    },
    ActionCacheStore {
        action_id: ObjectId,
        acl_domain_hash: ObjectId,
        result_id: ObjectId,
    },
    SshsigVerify {
        pubkey: String,
        namespace: String,
        message: String,
        sig: String,
    },

    // ── wotd ⇄ wot-git ────────────────────────────────────────────────────
    GitImport {
        repo: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        incremental: bool,
    },
    GitExport {
        repo: String,
        target: String,
        force_with_lease: bool,
    },
    GitReadMap {
        repo: String,
        git_oid: String,
    },
    GitWriteMap {
        repo: String,
        git_oid: String,
        map_cbor_b64: String,
    },
    GitObjStream {
        repo: String,
        direction: String,
    },
    GitCheckPush {
        repo: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known_good: Option<String>,
    },

    // ── Machines & Build Nodes ──────────────────────────────────────────────
    MachineHello {
        machine_id: String,
        purge_epoch: u64,
        cache_free_bytes: u64,
    },
    FetchObj {
        id: ObjectId,
    },
    WsOpen {
        repo: String,
        base_rev: ObjectId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
        grant: serde_json::Value,
    },
    WsSnapshot {
        ws_id: String,
    },
    WsUsage {
        ws_id: String,
    },
    WsSleep {
        ws_id: String,
    },
    WsWake {
        ws_id: String,
    },
    WsSync {
        ws_id: String,
        target_rev: ObjectId,
    },
    WsClose {
        ws_id: String,
        discard: bool,
    },
    ExecRun {
        action_cbor: String,
        input_root: ObjectId,
        timeout_s: u64,
    },
    SccacheGet {
        key_hex: String,
        #[serde(default)]
        input_root: ObjectId,
    },
    SccachePut {
        key_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_root: Option<ObjectId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acl_domain_hash: Option<ObjectId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_root_prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_b64: Option<String>,
    },
    DiskStat {
        machine: String,
    },
    EvictCache {
        machine: String,
        target_bytes: u64,
    },

    // ── Auth, sessions, users, machines ───────────────────────────────────
    AuthChallenge {
        user_id: String,
        pubkey: String,
    },
    AuthVerify {
        challenge_id: String,
        pubkey: String,
        sig_b64: String,
    },
    SessionDelegate {
        grant_cbor: String,
        ttl_secs: u64,
    },
    UserAdd {
        user_id: String,
        display_name: String,
        email: String,
        login_key: String,
    },
    UserSetLoginKey {
        user_id: String,
        login_key: String,
    },
    UserDisable {
        user_id: String,
    },
    MachinePair {
        machine_id: String,
        device_pubkey: String,
        capabilities: Vec<MachineCapability>,
    },
    MachineRevoke {
        machine_id: String,
    },
    MachineList {},

    // ── Changes, export names, sync, bundles ──────────────────────────────
    ResolvePrefix {
        repo: String,
        k_to_z_prefix: String,
    },
    ExportNameSet {
        repo: String,
        name: String,
        change_id: Uuid,
    },
    ExportNameList {
        repo: String,
    },
    ExportNameDelete {
        repo: String,
        name: String,
    },
    Comment {
        repo: String,
        change_id: Uuid,
        revision_id: ObjectId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        line: Option<u32>,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        upload_ids: Vec<String>,
    },
    Comments {
        repo: String,
        change_id: Uuid,
    },
    CommentResolve {
        repo: String,
        change_id: Uuid,
        thread_id: Uuid,
        #[serde(default = "default_true")]
        resolved: bool,
    },
    Handoff {
        repo: String,
        change_id: Uuid,
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    SyncPull {
        repo: String,
        since_main_seq: u64,
        change_ids: Vec<Uuid>,
    },
    SyncPush {
        repo: String,
        base_heads: Vec<SyncChangeHead>,
        changes: Vec<serde_json::Value>,
        pack_stream: bool,
        #[serde(default = "default_true")]
        rebase_onto_main: bool,
    },
    BundleImport {
        repo: String,
        bundle_stream: bool,
    },

    // ── Workstation daemon (ws_daemon.sock / scm.sock) ────────────────────
    WsCmd {
        action: WsCmdAction,
        args: serde_json::Value,
    },
    ScmStatus {
        ws_root: String,
    },
    ScmHunkDiff {
        ws_root: String,
        path: String,
    },
    ScmRevertHunk {
        ws_root: String,
        path: String,
        hunk_idx: usize,
    },
    ScmBlame {
        ws_root: String,
        path: String,
    },

    // ── §7 Server API ─────────────────────────────────────────────────────
    Read {
        repo: String,
        path: String,
        at: AtSelector,
    },
    List {
        repo: String,
        #[serde(default)]
        dir: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<AtSelector>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    Stat {
        repo: String,
        path: String,
        at: AtSelector,
    },
    Diff {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        a: Option<AtSelector>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        b: Option<AtSelector>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<usize>,
    },
    Show {
        repo: String,
        rev: ObjectId,
    },
    Log {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revset_or_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    Blame {
        repo: String,
        path: String,
        at: AtSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_line: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_line: Option<u32>,
    },
    MergeBase {
        repo: String,
        a: AtSelector,
        b: AtSelector,
    },
    Search {
        repo: String,
        regex: String,
        at: AtSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fixed_strings: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay: Option<serde_json::Value>,
    },
    Findings {
        repo: String,
        change_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rev: Option<ObjectId>,
    },
    Symbols {
        repo: String,
        name: String,
        at: AtSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay: Option<serde_json::Value>,
    },
    SymbolsIngest {
        repo: String,
        at: AtSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scip_b64: Option<String>,
    },
    Map {
        repo: String,
        at: AtSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        depth: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        budget_tokens: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compare: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay: Option<serde_json::Value>,
    },
    Impact {
        repo: String,
        at: AtSelector,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direction: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        depth: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        budget_tokens: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include_heuristic: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cold_index: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overlay: Option<serde_json::Value>,
    },
    Commit {
        repo: String,
        base_rev: ObjectId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_change_rev: Option<ObjectId>,
        edits: Vec<CommitEdit>,
        description: String,
    },
    ChangeCreate {
        repo: String,
        ws_id: String,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<AtSelector>,
    },
    ChangeAmend {
        repo: String,
        ws_id: String,
        change_id: Uuid,
        expected_rev: ObjectId,
    },
    MoveChange {
        repo: String,
        change_id: Uuid,
        onto_rev: ObjectId,
    },
    SplitChange {
        repo: String,
        change_id: Uuid,
        paths_or_hunks: Vec<serde_json::Value>,
    },
    SplitByOwner {
        repo: String,
        change_id: Uuid,
    },
    FoldChange {
        repo: String,
        dst: Uuid,
        src: Uuid,
    },
    Describe {
        repo: String,
        change_id: Uuid,
        text: String,
    },
    UndoChange {
        repo: String,
        change_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_rev: Option<ObjectId>,
    },
    ResolveConflict {
        repo: String,
        change_id: Uuid,
        path: String,
        resolution: ConflictChoice,
    },
    DropChange {
        repo: String,
        change_id: Uuid,
    },
    Approve {
        repo: String,
        change_id: Uuid,
        revision_id: ObjectId,
        verdict: WireVerdict,
    },
    Check {
        repo: String,
        change_id: Uuid,
        affected: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dry_run: Option<bool>,
    },
    Submit {
        repo: String,
        change_id: Uuid,
        expected_revision_id: ObjectId,
        #[serde(default)]
        stack: bool,
    },
    Land {
        repo: String,
        change_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision_id: Option<ObjectId>,
    },
    Status {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    Radar {
        repo: String,
        #[serde(default)]
        paths: Vec<String>,
    },
    Pin {
        goal_id: String,
        target_ids: Vec<ObjectId>,
    },
    Unpin {
        goal_id: String,
    },
    Build {
        repo: String,
        #[serde(default)]
        rev: String,
    },
    FlakyClear {
        repo: String,
        check_name: String,
    },
    SetPushPolicy {
        repo: String,
        allow_direct_push: bool,
    },
    ReleaseCreate {
        repo: String,
        release_name: String,
        main_seq: u64,
    },
    ReleaseCherryPick {
        repo: String,
        release_name: String,
        main_seq: u64,
    },
    NotifyDirectPush {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_oid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head_oid: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        overtaken_changes: Vec<String>,
    },
    ForgeOnChangeLanded {
        repo: String,
        change_id: Uuid,
        main_seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        landed_ns: Option<i64>,
    },
    SubscribeEvents {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_seq: Option<u64>,
    },
    BatchRead {
        ops: Vec<BatchReadItem>,
    },
    StreamBlob {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        id: ObjectId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        len: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment_id: Option<String>,
    },

    // ── Web Gateway Auth & Resumable Event Catch-up ───────────────────────
    WebLoginMint {},
    WebLoginRedeem {
        code: String,
    },
    WebLogout {},
    WebLogoutAll {},
    AuthMe {},
    EventsSince {
        after_seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },

    // ── Unified Forge Threads & Attachments (§4, §5) ────────────────────────
    ThreadCreate {
        repo: String,
        kind: String,
        title: String,
        body: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        labels: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        assignees: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_scope: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        upload_ids: Vec<String>,
    },
    ThreadList {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    ThreadGet {
        repo: String,
        num: u64,
    },
    ThreadEdit {
        repo: String,
        num: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        labels: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assignees: Option<Vec<String>>,
    },
    ThreadPostCreate {
        repo: String,
        num: u64,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to_seq: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        upload_ids: Vec<String>,
    },
    ThreadLinkChange {
        repo: String,
        num: u64,
        change_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active: Option<bool>,
    },
    ThreadClose {
        repo: String,
        num: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    ThreadReopen {
        repo: String,
        num: u64,
    },
    ThreadPromote {
        repo: String,
        num: u64,
    },
    ThreadAcceptAnswer {
        repo: String,
        num: u64,
        post_seq: u32,
    },
    ThreadLock {
        repo: String,
        num: u64,
        #[serde(default)]
        locked: bool,
    },
    AttachmentStage {
        repo: String,
        filename: String,
        content_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_b64: Option<String>,
    },
    AttachmentInfo {
        repo: String,
        attachment_id: String,
    },
    AttachmentUploadInit {
        repo: String,
        filename: String,
        content_type: String,
        total_len: u64,
    },
    AttachmentUploadChunk {
        repo: String,
        stage_id: String,
        offset: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chunk_b64: Option<String>,
    },
    AttachmentUploadFinish {
        repo: String,
        stage_id: String,
    },
    AttachmentS3Stage {
        repo: String,
        filename: String,
        content_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        byte_len: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        s3_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        s3_prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        s3_enc_meta_b64: Option<String>,
    },
    AttachmentS3Complete {
        repo: String,
        attachment_id: String,
        byte_len: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        s3_enc_meta_b64: Option<String>,
    },
    AttachmentS3ReadMeta {
        repo: String,
        attachment_id: String,
    },
    AttachmentS3Purge {
        repo: String,
        attachment_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<u64>,
    },
    AttachmentS3PurgeOutboxList {},
    AttachmentS3PurgeOutboxAck {
        repo: String,
        attachment_id: String,
    },
    AttachmentS3ListDeks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old_kek_id: Option<u32>,
    },
    AttachmentS3Rewrap {
        repo: String,
        attachment_id: String,
        s3_enc_meta_b64: String,
    },
    AttachmentS3ReapOrphans {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_expired_age_secs: Option<u64>,
    },
    WebauthnCredPut {
        cred_id_sha256: String,
        cred_id_b64: String,
        cose_pubkey_b64: String,
        #[serde(default)]
        sign_count: u32,
        backup_eligible: bool,
        #[serde(default)]
        backup_state: bool,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aaguid_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        transports: Vec<String>,
    },
    WebauthnCredGet {
        cred_id_sha256: String,
    },
    WebauthnCredList {},
    WebauthnCredRevoke {
        cred_id_sha256: String,
    },
    WebauthnCredUpdateSignCount {
        cred_id_sha256: String,
        sign_count: u32,
        #[serde(default)]
        backup_state: bool,
    },
    WebauthnSessionMint {
        cred_id_sha256: String,
        hw_flags: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_note: Option<String>,
    },
    WebauthnStepupRecord {
        hw_flags: u8,
        action_digest: String,
    },
}

/// Single read-only sub-request inside [`WireOp::BatchRead`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchReadItem {
    /// Caller correlation ID echoed per batch result.
    pub id: String,
    /// Read-only RPC method name (validated against canonical schema).
    pub method: String,
    /// Method arguments object.
    #[serde(default)]
    pub args: serde_json::Value,
    /// Optional projection field mask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
}

// ── Structured responses (§21.2) ────────────────────────────────────────────

/// Response to `auth_challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthChallengeResp {
    pub challenge_id: String,
    pub nonce_b64: String,
    pub brain_spki_sha256: String,
}

/// Response to `auth_verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthVerifyResp {
    pub session_token: String,
    pub expires_ns: i64,
    pub hw_flags: u8,
}

/// Response to `sshsig_verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSigVerifyResp {
    pub ok: bool,
    pub flags: u8,
}

/// Response to `session_delegate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDelegateResp {
    pub session_token: String,
    pub session_id: String,
    #[serde(default)]
    pub expires_ns: i64,
}

/// Response to `flaky_clear`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlakyClearResp {
    pub repo: String,
    pub check_name: String,
    pub cleared: bool,
}

/// Response to `set_push_policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPushPolicyResp {
    pub repo: String,
    pub allow_direct_push: bool,
}

/// Purged blob tombstone entry sent during `machine_hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedTomb {
    pub epoch: u64,
    pub blob_id: ObjectId,
    pub scrubbed_chunks: Vec<ObjectId>,
}

/// Response to `machine_hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineHelloResp {
    pub brain_purge_epoch: u64,
    pub missed_tombs: Vec<MissedTomb>,
}

/// Response to `resolve_prefix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvePrefixResp {
    pub change_ids: Vec<Uuid>,
}

/// Response to `web_login_mint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebLoginMintResp {
    pub code: String,
    pub exp_ns: i64,
}

/// Response to `web_login_redeem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebLoginRedeemResp {
    pub session_token: String,
    pub expires_ns: i64,
    pub csrf_token: String,
    pub hw_flags: u8,
    pub user: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_selector_roundtrips_all_variants() {
        let rev = ObjectId::hash_bytes(b"rev1");
        let uuid = Uuid::parse_str("0193a8b2-1111-7222-8333-444455556666").unwrap();

        let cases = [
            (AtSelector::Main(4812), "main@4812"),
            (AtSelector::MainTip, "main@tip"),
            (AtSelector::Rev(rev), &format!("rev:{rev}")),
            (AtSelector::Change(uuid), "change:0193a8b2-1111-7222-8333-444455556666"),
            (AtSelector::KToZ("kmqw".to_owned()), "k_to_z:kmqw"),
            (AtSelector::Ws("ws-dev-01".to_owned()), "ws:ws-dev-01"),
        ];

        for (sel, text) in cases {
            assert_eq!(sel.to_string(), text);
            assert_eq!(AtSelector::from_str(text).unwrap(), sel);
            let json = serde_json::to_string(&sel).unwrap();
            let decoded: AtSelector = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, sel);
        }

        assert!(AtSelector::from_str("main@abc").is_err());
        assert!(AtSelector::from_str("k_to_z:abcd").is_err());
        assert!(AtSelector::from_str("k_to_z:").is_err());
        assert!(AtSelector::from_str("ws:").is_err());
        assert!(AtSelector::from_str("branch:main").is_err());
    }

    #[test]
    fn wire_request_and_reply_roundtrip_exact_json_shape() {
        let req = WireRequest::new(
            "req-123",
            Some("tok-abc".to_owned()),
            WireOp::Read {
                repo: "wot".to_owned(),
                path: "src/lib.rs".to_owned(),
                at: AtSelector::Main(42),
            },
        );
        let json: serde_json::Value = serde_json::to_value(&req).unwrap();
        assert_eq!(json["v"], 1);
        assert_eq!(json["req_id"], "req-123");
        assert_eq!(json["op"], "read");
        assert_eq!(json["token"], "tok-abc");
        assert_eq!(json["at"], "main@42");

        let parsed: WireRequest = serde_json::from_value(json).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed, req);

        // Unit-like struct variant MachineList {}
        let ml = WireRequest::new("req-2", None, WireOp::MachineList {});
        let ml_json = serde_json::to_string(&ml).unwrap();
        assert!(!ml_json.contains("\"token\""));
        let ml_back: WireRequest = serde_json::from_str(&ml_json).unwrap();
        assert_eq!(ml_back, ml);

        // Reply ok / err
        let ok_reply = WireReply::ok("req-123", serde_json::json!({"size": 100}));
        ok_reply.validate().unwrap();
        let err_reply: WireReply<serde_json::Value> =
            WireReply::err_code("req-123", WireErrorCode::HardwareKeyRequired, "touch key");
        err_reply.validate().unwrap();
        let err_json: serde_json::Value = serde_json::to_value(&err_reply).unwrap();
        assert_eq!(err_json["ok"], false);
        assert_eq!(err_json["err"]["code"], "hardware_key_required");

        // Backward-compatible `agent_token` round-trip
        let agent_req = WireRequest::new(
            "req-agent",
            Some("ipc-cookie".to_owned()),
            WireOp::WsCmd {
                action: WsCmdAction::CheckpointCreate,
                args: serde_json::json!({"name": "turn-1"}),
            },
        )
        .with_agent_token(Some("tok-agent-123".to_owned()));
        let agent_json: serde_json::Value = serde_json::to_value(&agent_req).unwrap();
        assert_eq!(agent_json["agent_token"], "tok-agent-123");
        assert_eq!(agent_json["action"], "checkpoint_create");
        let agent_back: WireRequest = serde_json::from_value(agent_json).unwrap();
        assert_eq!(agent_back, agent_req);

        for action in [
            WsCmdAction::CheckpointCreate,
            WsCmdAction::CheckpointList,
            WsCmdAction::CheckpointShow,
            WsCmdAction::CheckpointRestore,
            WsCmdAction::CheckpointDelete,
        ] {
            let s = serde_json::to_string(&action).unwrap();
            let back: WsCmdAction = serde_json::from_str(&s).unwrap();
            assert_eq!(back, action);
        }

        // Phase 0 new WireOp variants round-trip
        let new_ops = [
            WireOp::KvDelete {
                part: "sessions".to_owned(),
                key_b64: "dG9r".to_owned(),
            },
            WireOp::KvScan {
                part: "sessions".to_owned(),
                prefix_b64: "".to_owned(),
                limit: Some(50),
                cursor_b64: None,
            },
            WireOp::SubscribeEvents {
                repo: Some("wot".to_owned()),
                after_seq: Some(42),
            },
            WireOp::BatchRead {
                ops: vec![BatchReadItem {
                    id: "r1".to_owned(),
                    method: "stat".to_owned(),
                    args: serde_json::json!({"repo": "wot", "path": "README.md", "at": "main@tip"}),
                    fields: Some(vec!["kind".to_owned(), "size".to_owned()]),
                }],
            },
            WireOp::StreamBlob {
                repo: Some("wot".to_owned()),
                id: ObjectId::hash_bytes(b"blob1"),
                offset: Some(0),
                len: Some(1024),
                attachment_id: Some("att_01".to_owned()),
            },
            WireOp::WebLoginMint {},
            WireOp::WebLoginRedeem {
                code: "wcode_1234".to_owned(),
            },
            WireOp::WebLogout {},
            WireOp::WebLogoutAll {},
            WireOp::AuthMe {},
            WireOp::EventsSince {
                after_seq: 10,
                repo: Some("wot".to_owned()),
                limit: Some(100),
            },
            WireOp::ThreadCreate {
                repo: "wot".to_owned(),
                kind: "issue".to_owned(),
                title: "Bug in parser".to_owned(),
                body: "Steps to reproduce".to_owned(),
                labels: vec!["bug".to_owned()],
                assignees: vec!["alice".to_owned()],
                category: None,
                path_scope: None,
                upload_ids: vec!["att_01".to_owned()],
            },
            WireOp::ThreadList {
                repo: "wot".to_owned(),
                kind: Some("issue".to_owned()),
                status: Some("open".to_owned()),
                limit: Some(25),
            },
            WireOp::ThreadGet {
                repo: "wot".to_owned(),
                num: 42,
            },
            WireOp::ThreadEdit {
                repo: "wot".to_owned(),
                num: 42,
                title: Some("Updated title".to_owned()),
                body: None,
                labels: None,
                assignees: None,
            },
            WireOp::ThreadPostCreate {
                repo: "wot".to_owned(),
                num: 42,
                body: "Reply text".to_owned(),
                reply_to_seq: Some(1),
                upload_ids: Vec::new(),
            },
            WireOp::ThreadLinkChange {
                repo: "wot".to_owned(),
                num: 42,
                change_id: "0193a8b2-1111-7222-8333-444455556666".to_owned(),
                kind: Some("resolves".to_owned()),
                active: Some(true),
            },
            WireOp::ThreadClose {
                repo: "wot".to_owned(),
                num: 42,
                reason: Some("not_planned".to_owned()),
            },
            WireOp::ThreadReopen {
                repo: "wot".to_owned(),
                num: 42,
            },
            WireOp::ThreadPromote {
                repo: "wot".to_owned(),
                num: 42,
            },
            WireOp::ThreadAcceptAnswer {
                repo: "wot".to_owned(),
                num: 42,
                post_seq: 3,
            },
            WireOp::ThreadLock {
                repo: "wot".to_owned(),
                num: 42,
                locked: true,
            },
            WireOp::AttachmentStage {
                repo: "wot".to_owned(),
                filename: "shot.png".to_owned(),
                content_type: "image/png".to_owned(),
                data_b64: Some("iVBORw==".to_owned()),
            },
            WireOp::AttachmentInfo {
                repo: "wot".to_owned(),
                attachment_id: "0193a8b2-1111-7222-8333-444455556666".to_owned(),
            },
            WireOp::AttachmentUploadInit {
                repo: "wot".to_owned(),
                filename: "big.mp4".to_owned(),
                content_type: "video/mp4".to_owned(),
                total_len: 8_388_608,
            },
            WireOp::WebauthnSessionMint {
                cred_id_sha256: "00".repeat(32),
                hw_flags: 5,
                action_note: Some("passkey".to_owned()),
            },
            WireOp::AttachmentS3ListDeks {
                old_kek_id: Some(1),
            },
            WireOp::AttachmentS3Rewrap {
                repo: "wot".to_owned(),
                attachment_id: "0193a8b2-1111-7222-8333-444455556666".to_owned(),
                s3_enc_meta_b64: "AAAA".to_owned(),
            },
        ];
        for op in new_ops {
            let req = WireRequest::new("req-new", None, op);
            let encoded = serde_json::to_string(&req).unwrap();
            let decoded: WireRequest = serde_json::from_str(&encoded).unwrap();
            decoded.validate().unwrap();
            assert_eq!(decoded, req);
        }
    }

    #[test]
    fn code_graph_wire_ops_and_ws_cmd_actions_roundtrip_and_preserve_backcompat() {
        let ws_actions = [
            (WsCmdAction::Search, "\"search\""),
            (WsCmdAction::Symbols, "\"symbols\""),
            (WsCmdAction::SymbolsIngest, "\"symbols_ingest\""),
            (WsCmdAction::Map, "\"map\""),
            (WsCmdAction::Impact, "\"impact\""),
            (WsCmdAction::Check, "\"check\""),
        ];
        for (action, expected_json) in ws_actions {
            let encoded = serde_json::to_string(&action).unwrap();
            assert_eq!(encoded, expected_json);
            let decoded: WsCmdAction = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, action);

            let ws_req = WireRequest::new(
                "req-ws",
                None,
                WireOp::WsCmd {
                    action,
                    args: serde_json::json!({"repo": "wot"}),
                },
            );
            let ws_str = serde_json::to_string(&ws_req).unwrap();
            let ws_back: WireRequest = serde_json::from_str(&ws_str).unwrap();
            assert_eq!(ws_back, ws_req);
        }

        // Legacy JSON fixtures without optional v0.5.0 fields deserialize cleanly and omit Nones.
        let legacy_search: WireRequest = serde_json::from_value(serde_json::json!({
            "v": 1,
            "req_id": "legacy-s1",
            "op": "search",
            "repo": "wot",
            "regex": "fn main",
            "at": "main@tip"
        }))
        .unwrap();
        assert_eq!(
            legacy_search.op,
            WireOp::Search {
                repo: "wot".to_owned(),
                regex: "fn main".to_owned(),
                at: AtSelector::MainTip,
                fixed_strings: None,
                paths: None,
                limit: None,
                cursor: None,
                overlay: None,
            }
        );
        let legacy_search_val = serde_json::to_value(&legacy_search).unwrap();
        assert!(legacy_search_val.get("fixed_strings").is_none());
        assert!(legacy_search_val.get("limit").is_none());
        assert!(legacy_search_val.get("cursor").is_none());
        assert!(legacy_search_val.get("overlay").is_none());

        let legacy_symbols: WireRequest = serde_json::from_value(serde_json::json!({
            "v": 1,
            "req_id": "legacy-sym1",
            "op": "symbols",
            "repo": "wot",
            "name": "WotVcsEngine",
            "at": "main@10"
        }))
        .unwrap();
        assert_eq!(
            legacy_symbols.op,
            WireOp::Symbols {
                repo: "wot".to_owned(),
                name: "WotVcsEngine".to_owned(),
                at: AtSelector::Main(10),
                prefix: None,
                kind: None,
                role: None,
                paths: None,
                limit: None,
                cursor: None,
                overlay: None,
            }
        );
        let legacy_symbols_val = serde_json::to_value(&legacy_symbols).unwrap();
        assert!(legacy_symbols_val.get("prefix").is_none());
        assert!(legacy_symbols_val.get("kind").is_none());
        assert!(legacy_symbols_val.get("role").is_none());
        assert!(legacy_symbols_val.get("paths").is_none());
        assert!(legacy_symbols_val.get("overlay").is_none());

        let sample_overlay = serde_json::json!({
            "src/lib.rs": {"content": "pub fn overlaid() {}\n", "executable": false},
            "src/deleted.rs": {"deleted": true},
        });
        let check_uuid = Uuid::parse_str("0193a8b2-1111-7222-8333-444455556666").unwrap();

        let v05_ops = [
            (
                "search",
                WireOp::Search {
                    repo: "wot".to_owned(),
                    regex: "WireOp::Map".to_owned(),
                    at: AtSelector::Ws("ws-1".to_owned()),
                    fixed_strings: Some(true),
                    paths: Some(vec!["native/**/*.rs".to_owned()]),
                    limit: Some(50),
                    cursor: Some("cur_s1".to_owned()),
                    overlay: Some(sample_overlay.clone()),
                },
            ),
            (
                "symbols",
                WireOp::Symbols {
                    repo: "wot".to_owned(),
                    name: "WireOp".to_owned(),
                    at: AtSelector::MainTip,
                    prefix: Some(true),
                    kind: Some("enum".to_owned()),
                    role: Some("def".to_owned()),
                    paths: Some(vec!["native/wot_proto/**".to_owned()]),
                    limit: Some(25),
                    cursor: Some("cur_sym1".to_owned()),
                    overlay: Some(sample_overlay.clone()),
                },
            ),
            (
                "symbols_ingest",
                WireOp::SymbolsIngest {
                    repo: "wot".to_owned(),
                    at: AtSelector::Main(42),
                    scip_b64: Some("Cg==".to_owned()),
                },
            ),
            (
                "symbols_ingest",
                WireOp::SymbolsIngest {
                    repo: "wot".to_owned(),
                    at: AtSelector::MainTip,
                    scip_b64: None,
                },
            ),
            (
                "map",
                WireOp::Map {
                    repo: "wot".to_owned(),
                    at: AtSelector::Ws("ws-1".to_owned()),
                    paths: Some(vec!["native".to_owned()]),
                    depth: Some(2),
                    detail: Some("brief".to_owned()),
                    budget_tokens: Some(1500),
                    compare: Some("main@tip".to_owned()),
                    refresh: Some(false),
                    overlay: Some(sample_overlay.clone()),
                },
            ),
            (
                "impact",
                WireOp::Impact {
                    repo: "wot".to_owned(),
                    at: AtSelector::Ws("ws-1".to_owned()),
                    symbols: Some(vec!["build_api_schema_ir".to_owned()]),
                    paths: Some(vec!["native/wot_proto/src/schema.rs".to_owned()]),
                    from: Some("native/wot_proto/src/schema.rs".to_owned()),
                    to: Some("native/wot_web/src/routes.rs".to_owned()),
                    direction: Some("callers".to_owned()),
                    depth: Some(3),
                    limit: Some(200),
                    cursor: Some("cur_imp1".to_owned()),
                    budget_tokens: Some(1500),
                    include_heuristic: Some(false),
                    cold_index: Some(false),
                    overlay: Some(sample_overlay),
                },
            ),
            (
                "check",
                WireOp::Check {
                    repo: "wot".to_owned(),
                    change_id: check_uuid,
                    affected: true,
                    dry_run: Some(true),
                },
            ),
        ];

        for (expected_tag, op) in v05_ops {
            let req = WireRequest::new("req-050", None, op);
            let val = serde_json::to_value(&req).unwrap();
            assert_eq!(val["op"], expected_tag);
            let encoded = serde_json::to_string(&req).unwrap();
            let decoded: WireRequest = serde_json::from_str(&encoded).unwrap();
            decoded.validate().unwrap();
            assert_eq!(decoded, req);
        }
    }

    #[test]
    fn verdict_casing_aliases_and_new_wire_ops_roundtrip() {
        // WireVerdict always serializes as snake_case, while deserializing snake_case,
        // PascalCase (wot_model::Verdict), and kebab-case seamlessly.
        let cases = [
            (WireVerdict::Approve, "\"approve\"", &["\"approve\"", "\"Approve\""][..]),
            (WireVerdict::Reject, "\"reject\"", &["\"reject\"", "\"Reject\""][..]),
            (
                WireVerdict::RequestChanges,
                "\"request_changes\"",
                &["\"request_changes\"", "\"RequestChanges\"", "\"request-changes\""][..],
            ),
        ];
        for (verdict, canonical, accepted) in cases {
            assert_eq!(serde_json::to_string(&verdict).unwrap(), canonical);
            for raw in accepted {
                let parsed: WireVerdict = serde_json::from_str(raw).unwrap();
                assert_eq!(parsed, verdict);
                assert_eq!(raw.trim_matches('"').parse::<WireVerdict>().unwrap(), verdict);
            }
        }
        assert!("unknown".parse::<WireVerdict>().is_err());

        // SessionDelegateResp includes expires_ns and defaults to 0 for legacy payloads.
        let del = SessionDelegateResp {
            session_token: "wot_agt_1".to_owned(),
            session_id: "sess_1".to_owned(),
            expires_ns: 1_700_000_000_000_000_000,
        };
        let del_json = serde_json::to_value(&del).unwrap();
        assert_eq!(del_json["expires_ns"], 1_700_000_000_000_000_000i64);
        let del_back: SessionDelegateResp = serde_json::from_value(del_json).unwrap();
        assert_eq!(del_back, del);

        let cid = Uuid::parse_str("0193a8b2-1111-7222-8333-444455556666").unwrap();
        let tid = Uuid::parse_str("0193a8b2-aaaa-7bbb-8ccc-ddddeeeeffff").unwrap();
        let ops = [
            (
                "reload_acls",
                WireOp::ReloadAcls {
                    acls_toml: Some("[repos.wot]\n".to_owned()),
                    path: None,
                    acls_path: None,
                    caller_principal: Some("@brain".to_owned()),
                },
            ),
            ("collect_gc_roots", WireOp::CollectGcRoots {}),
            (
                "git_check_push",
                WireOp::GitCheckPush {
                    repo: "wot".to_owned(),
                    url: "/srv/git/wot.git".to_owned(),
                    branch: Some("main".to_owned()),
                    remote: None,
                    known_good: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
                },
            ),
            (
                "sccache_put",
                WireOp::SccachePut {
                    key_hex: "deadbeef00112233".to_owned(),
                    input_root: Some(ObjectId::ZERO),
                    acl_domain_hash: Some(ObjectId::hash_bytes(b"acl")),
                    repo: Some("wot".to_owned()),
                    input_root_prefix: None,
                    data_b64: None,
                },
            ),
            (
                "comment_resolve",
                WireOp::CommentResolve {
                    repo: "wot".to_owned(),
                    change_id: cid,
                    thread_id: tid,
                    resolved: true,
                },
            ),
            (
                "blame",
                WireOp::Blame {
                    repo: "wot".to_owned(),
                    path: "src/lib.rs".to_owned(),
                    at: AtSelector::MainTip,
                    start_line: Some(10),
                    end_line: Some(50),
                },
            ),
            (
                "list",
                WireOp::List {
                    repo: "wot".to_owned(),
                    dir: String::new(),
                    at: None,
                    cursor: Some("cur_l1".to_owned()),
                    limit: Some(100),
                },
            ),
            (
                "diff",
                WireOp::Diff {
                    repo: "wot".to_owned(),
                    a: None,
                    b: Some(AtSelector::Change(cid)),
                    paths: Some(vec!["src".to_owned()]),
                    cursor: Some("cur_d1".to_owned()),
                    max_bytes: Some(65_536),
                },
            ),
            (
                "log",
                WireOp::Log {
                    repo: "wot".to_owned(),
                    revset_or_path: None,
                    range: Some("1..20".to_owned()),
                    cursor: Some("cur_g1".to_owned()),
                    limit: Some(50),
                },
            ),
            (
                "status",
                WireOp::Status {
                    repo: "wot".to_owned(),
                    change_id: None,
                    revset: Some("conflicts()".to_owned()),
                    cursor: Some("cur_st1".to_owned()),
                    limit: Some(50),
                },
            ),
            (
                "attachment_s3_purge",
                WireOp::AttachmentS3Purge {
                    repo: "wot".to_owned(),
                    attachment_id: "0193a8b2-1111-7222-8333-444455556666".to_owned(),
                    epoch: Some(7),
                },
            ),
        ];

        for (expected_tag, op) in ops {
            let req = WireRequest::new("req-sync", None, op);
            let val = serde_json::to_value(&req).unwrap();
            assert_eq!(val["op"], expected_tag);
            let decoded: WireRequest = serde_json::from_value(val).unwrap();
            decoded.validate().unwrap();
            assert_eq!(decoded, req);
        }
    }
}
