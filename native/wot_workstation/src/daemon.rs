//! Single-writer `wot _daemon` managing `local_store` (`FjallPackStore`), `wot_cache_mount::ObjectCache`
//! (strictly `WorkspaceMode::UserWorkstation` -> NO `16 GiB` hard `killpg`!), **NO**
//! `exec_signing_key` / result-signing capability, and **NO** shared `action_cache`/`sccache` write
//! access (§5.1, §5.2, §8.1–8.3, §15, §17 Q11, §20.1).
//!
//! Responsibilities:
//! * Snapshots working copy into `@` by amending `@` in place before every command or `scm_status`
//!   request without consuming `open_change_rev_cap = 100`.
//! * Atomically writes `prompts/<ws_id>.bin` so `wot prompt` reads it in `<= 5 ms`.
//! * Manages `local_purge_epoch` and scrubs `local_store`, `ObjectCache`, and materialized
//!   checkouts on reconnect (`epoch_tomb`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::json;
use wot_cache_mount::cache::{CacheConfig, EpochTomb, ObjectCache, ScrubReport};
use wot_cache_mount::plain::{BaseEntry, ChangeKind};
use wot_cache_mount::quota::{QuotaConfig, QuotaMonitor, QuotaReport};
use wot_cache_mount::staging::FsyncMode;
use wot_cache_mount::{WorkspaceMode, now_ns};
use wot_merge::{
    CONFLICT_SIDECAR_PREFIX, compute_changed_entries, has_unresolved_conflict_markers, load_tree,
    tree_total_size, write_blob_bytes,
};
use wot_model::{
    ChangeId, ChangeStatus, EntryId, EntryKind, MAX_BLOB_BYTES, PrincipalKind,
    ProtectedPathMatcher, Provenance, RevisionObject, SENTINEL_WOT_WS, SessionContext, Timestamps,
    TreeEntry, TreeObject, WotObject, is_forbidden_git_component, is_forbidden_wot_ws_component,
    validate_repo_path,
};
use wot_proto::{ObjectId, WireErrorCode, WireOp, WsCmdAction};
use wot_store::fjall_kv::ws_rec_key;
use wot_store::{FjallPackStore, KvPartition, StoreBackend};
use wot_vcs::sync::SyncTomb;
use wot_vcs::traits::{KvPrincipalDirectory, PrincipalDirectory, VcsConfig};
use wot_vcs::{
    RefTxn, WotVcsEngine, change_ref_name, principal_of, read_change_meta, stage_change_meta,
};

use crate::ipc::{ActivityTracker, IpcPayloadHandler, IpcReplyFrame, IpcServer, IpcServerHandle};
use crate::local_ops::{WsStateRecord, read_ws_state, write_ws_state};
use crate::watcher::{
    WorkspaceLockRegistry, WorkspaceWatcher,
    path_has_unresolved_conflict_markers,
};
use crate::ws_sync::{RemoteBrain, handle_ws_cmd};
use crate::{Result, WorkstationConfig, WorkstationError};

/// One changed-path entry recorded in `<ws_root>/.wot-ws/shim-state.json` for `wot-git-shim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimStatusEntry {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub op: String,
    pub is_conflict: bool,
}

/// Lock-free workspace snapshot metadata written atomically to `<ws_root>/.wot-ws/shim-state.json`
/// so build scripts invoking `wot-git-shim` never contend on `fjall`'s single-writer lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimState {
    pub v: u8,
    pub rev_id_40: String,
    pub short_rev: String,
    pub change_id: String,
    pub change_prefix: String,
    pub description: String,
    pub author_name: String,
    pub author_email: String,
    pub commit_ns: i64,
    pub porcelain: Vec<ShimStatusEntry>,
}

/// Write `<ws_root>/.wot-ws/shim-state.json` atomically.
pub fn write_shim_state(ws_root: &Path, state: &ShimState) -> Result<()> {
    let sentinel = ws_root.join(wot_model::SENTINEL_WOT_WS);
    if !sentinel.is_dir() {
        return Ok(());
    }
    let dst = sentinel.join("shim-state.json");
    let tmp = sentinel.join(format!("shim-state.json.tmp.{}", std::process::id()));
    let encoded = serde_json::to_vec(state)?;
    fs::write(&tmp, encoded)?;
    fs::rename(&tmp, &dst)?;
    Ok(())
}

/// Static workspace base-revision marker written to `<ws_root>/.wot-ws/base-rev` only when its
/// bytes change, so build systems can watch it without rebuilding on dirty working-copy edits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseRevMarker {
    pub v: u8,
    pub base_rev: String,
    pub short_base_rev: String,
    pub change_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_revs: Vec<String>,
}

/// Write `<ws_root>/.wot-ws/base-rev` atomically ONLY when the serialized bytes differ from the
/// existing file, preserving exact mtime across dirty edits of the current `@`.
pub fn write_base_rev_if_changed(
    ws_root: &Path,
    base_rev_hex: &str,
    change_id: &str,
    parent_revs: &[String],
) -> Result<()> {
    let sentinel = ws_root.join(wot_model::SENTINEL_WOT_WS);
    if !sentinel.is_dir() {
        return Ok(());
    }
    let short_len = base_rev_hex.len().min(12);
    let marker = BaseRevMarker {
        v: 1,
        base_rev: base_rev_hex.to_owned(),
        short_base_rev: base_rev_hex[..short_len].to_owned(),
        change_id: change_id.to_owned(),
        parent_revs: parent_revs.to_vec(),
    };
    let mut encoded = serde_json::to_vec(&marker)?;
    encoded.push(b'\n');
    let dst = sentinel.join("base-rev");
    if let Ok(existing) = fs::read(&dst)
        && existing == encoded
    {
        return Ok(());
    }
    let tmp = sentinel.join(format!("base-rev.tmp.{}", std::process::id()));
    fs::write(&tmp, &encoded)?;
    fs::rename(&tmp, &dst)?;
    Ok(())
}

/// Validated `.wot/config.toml` workspace & check hints inspected from `<ws_root>/.wot/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoWorkspaceHints {
    pub scratch_paths: Vec<String>,
    pub warm_seed: Option<String>,
    pub disk_budget: Option<String>,
    pub disk_budget_bytes: Option<u64>,
    pub landing_mode: String,
    pub registry_allowlist: Vec<String>,
    pub warning: Option<String>,
}

/// Inspect `<ws_root>/.wot/config.toml` safely (refusing symlinks/reparse points), returning
/// merged `scratch_paths` alongside validated `warm_seed`, `disk_budget` (plus parsed bytes),
/// `landing_mode`, and `registry_allowlist`.
#[must_use]
pub fn load_repo_workspace_hints(ws_root: &Path) -> RepoWorkspaceHints {
    let fallback = |warning: Option<String>| RepoWorkspaceHints {
        scratch_paths: wot_derived::owners::default_scratch_paths(),
        warm_seed: None,
        disk_budget: None,
        disk_budget_bytes: None,
        landing_mode: wot_derived::owners::LandingMode::Train.as_str().to_owned(),
        registry_allowlist: Vec::new(),
        warning,
    };
    let wot_dir = ws_root.join(".wot");
    match fs::symlink_metadata(&wot_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fallback(None),
        Err(e) => {
            return fallback(Some(format!(
                "could not inspect .wot directory (falling back to default scratch_paths): {e}"
            )));
        }
        Ok(meta) => {
            if is_symlink_or_reparse_meta(&meta) {
                return fallback(Some(
                    "ignoring .wot/config.toml: .wot is a symlink (falling back to default scratch_paths)"
                        .to_owned(),
                ));
            }
            if !meta.is_dir() {
                return fallback(Some(
                    "ignoring .wot/config.toml: .wot is not a directory (falling back to default scratch_paths)"
                        .to_owned(),
                ));
            }
        }
    }

    let cfg_path = wot_dir.join("config.toml");
    match fs::symlink_metadata(&cfg_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fallback(None),
        Err(e) => fallback(Some(format!(
            "could not inspect .wot/config.toml (falling back to default scratch_paths): {e}"
        ))),
        Ok(cm) if is_symlink_or_reparse_meta(&cm) => fallback(Some(
            "ignoring .wot/config.toml: file is a symlink (falling back to default scratch_paths)"
                .to_owned(),
        )),
        Ok(_) => match read_file_nofollow(&cfg_path) {
            Err(e) => fallback(Some(format!(
                "could not read .wot/config.toml (falling back to default scratch_paths): {e}"
            ))),
            Ok(raw) => match std::str::from_utf8(&raw) {
                Err(e) => fallback(Some(format!(
                    "invalid UTF-8 in .wot/config.toml (falling back to default scratch_paths): {e}"
                ))),
                Ok(text) => match wot_derived::owners::RepoConfig::from_toml_layers(Some(text), None) {
                    Ok(repo_cfg) => {
                        let disk_budget_bytes =
                            repo_cfg.workspace.disk_budget_bytes().ok().flatten();
                        let scratch_paths = repo_cfg.workspace.effective_scratch_paths();
                        RepoWorkspaceHints {
                            scratch_paths,
                            warm_seed: repo_cfg.workspace.warm_seed,
                            disk_budget: repo_cfg.workspace.disk_budget,
                            disk_budget_bytes,
                            landing_mode: repo_cfg.checks.landing_mode,
                            registry_allowlist: repo_cfg.checks.registry_allowlist,
                            warning: None,
                        }
                    }
                    Err(e) => fallback(Some(format!(
                        "invalid .wot/config.toml (falling back to default scratch_paths): {e}"
                    ))),
                },
            },
        },
    }
}

/// Merge `DEFAULT_SCRATCH_PATHS` with any `[workspace].scratch_paths` declared in
/// `<ws_root>/.wot/config.toml` (deduplicated, preserving order), also returning an optional
/// human-readable warning when `.wot/config.toml` exists on disk but could not be parsed.
#[must_use]
pub fn load_repo_scratch_paths_with_warning(ws_root: &Path) -> (Vec<String>, Option<String>) {
    let hints = load_repo_workspace_hints(ws_root);
    (hints.scratch_paths, hints.warning)
}

fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Merge `DEFAULT_SCRATCH_PATHS` with any `[workspace].scratch_paths` declared in
/// `<ws_root>/.wot/config.toml` (deduplicated, preserving order).
#[must_use]
pub fn load_repo_scratch_paths(ws_root: &Path) -> Vec<String> {
    let (paths, warn) = load_repo_scratch_paths_with_warning(ws_root);
    if let Some(msg) = warn {
        tracing::warn!(ws_root = %ws_root.display(), "{msg}");
    }
    paths
}

pub(crate) fn merge_scratch_paths(
    first: impl IntoIterator<Item = String>,
    second: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let mut out = Vec::new();
    for p in first.into_iter().chain(second) {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Magic prefix of `prompts/<ws_id>.bin` (`WOTP` + version 1).
pub const PROMPT_MAGIC: &[u8; 4] = b"WOTP";
const PROMPT_VERSION: u8 = 1;

/// Compact binary prompt status written atomically to `prompts/<ws_id>.bin` so `wot prompt`
/// reads it in `<= 5 ms` without opening `fjall` or hitting the daemon socket (§5.1, §8.3, Q11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptStatus {
    pub ws_id: String,
    pub repo_id: String,
    pub change_id: ChangeId,
    pub change_prefix: String,
    pub description: String,
    pub dirty_count: u32,
    pub conflict_count: u32,
    pub unsynced_count: u32,
    pub main_seq: u64,
    pub connected: bool,
    pub updated_ns: i64,
}

impl PromptStatus {
    /// Encode into compact binary format:
    /// `WOTP (4B) | ver (1B) | change_id (16B) | dirty (u32) | conflict (u32) | unsynced (u32) |
    ///  main_seq (u64) | connected (1B) | updated_ns (i64) | len-prefixed strings...`
    #[must_use]
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(PROMPT_MAGIC);
        out.push(PROMPT_VERSION);
        out.extend_from_slice(self.change_id.as_bytes());
        out.extend_from_slice(&self.dirty_count.to_be_bytes());
        out.extend_from_slice(&self.conflict_count.to_be_bytes());
        out.extend_from_slice(&self.unsynced_count.to_be_bytes());
        out.extend_from_slice(&self.main_seq.to_be_bytes());
        out.push(u8::from(self.connected));
        out.extend_from_slice(&self.updated_ns.to_be_bytes());
        push_str16(&mut out, &self.ws_id);
        push_str16(&mut out, &self.repo_id);
        push_str16(&mut out, &self.change_prefix);
        push_str16(&mut out, &self.description);
        out
    }

    /// Decode from compact binary format.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 1 + 16 + 4 + 4 + 4 + 8 + 1 + 8 {
            return Err(WorkstationError::Model("truncated prompt status file".into()));
        }
        if &bytes[..4] != PROMPT_MAGIC || bytes[4] != PROMPT_VERSION {
            return Err(WorkstationError::Model("invalid prompt status header".into()));
        }
        let mut off = 5usize;
        let cid = ChangeId::from_slice(&bytes[off..off + 16])
            .map_err(|e| WorkstationError::Model(e.to_string()))?;
        off += 16;
        let dirty_count = take_u32(bytes, &mut off)?;
        let conflict_count = take_u32(bytes, &mut off)?;
        let unsynced_count = take_u32(bytes, &mut off)?;
        let main_seq = take_u64(bytes, &mut off)?;
        let connected = bytes[off] != 0;
        off += 1;
        let updated_ns = take_i64(bytes, &mut off)?;
        let ws_id = take_str16(bytes, &mut off)?;
        let repo_id = take_str16(bytes, &mut off)?;
        let change_prefix = take_str16(bytes, &mut off)?;
        let description = take_str16(bytes, &mut off)?;
        Ok(Self {
            ws_id,
            repo_id,
            change_id: cid,
            change_prefix,
            description,
            dirty_count,
            conflict_count,
            unsynced_count,
            main_seq,
            connected,
            updated_ns,
        })
    }
}

fn take_u32(bytes: &[u8], off: &mut usize) -> Result<u32> {
    let arr: [u8; 4] = bytes
        .get(*off..*off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| WorkstationError::Model("truncated u32 in prompt file".into()))?;
    *off += 4;
    Ok(u32::from_be_bytes(arr))
}

fn take_u64(bytes: &[u8], off: &mut usize) -> Result<u64> {
    let arr: [u8; 8] = bytes
        .get(*off..*off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| WorkstationError::Model("truncated u64 in prompt file".into()))?;
    *off += 8;
    Ok(u64::from_be_bytes(arr))
}

fn take_i64(bytes: &[u8], off: &mut usize) -> Result<i64> {
    let arr: [u8; 8] = bytes
        .get(*off..*off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| WorkstationError::Model("truncated i64 in prompt file".into()))?;
    *off += 8;
    Ok(i64::from_be_bytes(arr))
}

fn push_str16(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len().min(u16::MAX as usize)).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes[..len as usize]);
}

fn take_str16(bytes: &[u8], off: &mut usize) -> Result<String> {
    let len_bytes: [u8; 2] = bytes
        .get(*off..*off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| WorkstationError::Model("truncated string length in prompt file".into()))?;
    let len = u16::from_be_bytes(len_bytes) as usize;
    *off += 2;
    if *off + len > bytes.len() {
        return Err(WorkstationError::Model("truncated string payload in prompt file".into()));
    }
    let s = std::str::from_utf8(&bytes[*off..*off + len])
        .map_err(|e| WorkstationError::Model(e.to_string()))?
        .to_owned();
    *off += len;
    Ok(s)
}

/// Prompt status file path: `<prompts_dir>/<ws_id>.bin`.
#[must_use]
pub fn prompt_file_path(prompts_dir: &Path, ws_id: &str) -> PathBuf {
    let safe: String = ws_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    prompts_dir.join(format!("{safe}.bin"))
}

/// Atomically write `prompts/<ws_id>.bin` via temp file + rename (§5.1).
pub fn write_prompt_status(prompts_dir: &Path, status: &PromptStatus) -> Result<PathBuf> {
    fs::create_dir_all(prompts_dir)?;
    let dst = prompt_file_path(prompts_dir, &status.ws_id);
    let tmp = dst.with_extension(format!("bin.tmp.{}", std::process::id()));
    let encoded = status.encode_binary();
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&encoded)?;
    }
    fs::rename(&tmp, &dst)?;
    Ok(dst)
}

/// Read `prompts/<ws_id>.bin` directly without opening `fjall` or contacting the daemon (§8.3, Q11).
pub fn read_prompt_status(prompts_dir: &Path, ws_id: &str) -> Result<PromptStatus> {
    let path = prompt_file_path(prompts_dir, ws_id);
    let bytes = fs::read(&path)?;
    PromptStatus::decode_binary(&bytes)
}

// ─────────────────────────────── workspace runtime ───────────────────────────────

/// Registration descriptor for a user workstation checkout.
#[derive(Debug, Clone)]
pub struct WorkspaceRegistration {
    pub ws_id: String,
    pub repo_id: String,
    pub ws_root: PathBuf,
    pub sparse_paths: Option<Vec<String>>,
    pub unmounted_prefixes: Vec<String>,
    pub acl_deny_prefixes: Vec<String>,
    pub scratch_paths: Vec<String>,
    pub base_entries: BTreeMap<String, BaseEntry>,
    pub symlink_fallbacks: Vec<String>,
    pub main_seq: u64,
}

/// Runtime state held in memory by [`WorkstationDaemon`] per registered workspace.
pub struct WorkspaceRuntime {
    pub ws_id: String,
    pub repo_id: String,
    pub ws_root: PathBuf,
    pub sparse_paths: Option<Vec<String>>,
    pub unmounted_prefixes: Vec<String>,
    pub acl_deny_prefixes: Vec<String>,
    /// Shared, because a copy is expensive in a large workspace.
    pub base_entries: Arc<BTreeMap<String, BaseEntry>>,
    pub symlink_fallbacks: Vec<String>,
    pub main_seq: u64,
    pub watcher: Arc<WorkspaceWatcher>,
}

/// Workspace mode stored in `.wot-ws/workspace.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMarkerMode {
    #[default]
    LocalFull,
    Sparse,
    Plain,
}

/// Workspace metadata marker stored at `<ws_root>/.wot-ws/workspace.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceMarker {
    pub ws_id: String,
    pub repo_id: String,
    #[serde(default)]
    pub mode: WorkspaceMarkerMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brain_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_store_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sparse_paths: Vec<String>,
}

/// Read `<ws_root>/.wot-ws/workspace.toml` safely without following symlinked `.wot-ws` dirs.
#[must_use]
pub fn read_workspace_marker(ws_root: &Path) -> Option<WorkspaceMarker> {
    let sentinel = ws_root.join(SENTINEL_WOT_WS);
    let sm = fs::symlink_metadata(&sentinel).ok()?;
    if sm.file_type().is_symlink() || !sm.is_dir() {
        return None;
    }
    let text = fs::read_to_string(sentinel.join("workspace.toml")).ok()?;
    toml::from_str::<WorkspaceMarker>(&text).ok()
}

/// Resolve an agent session token from `KvPartition::Sessions` + `KvPartition::Users` (fail-closed:
/// expired, revoked, missing, or disabled user always returns an error and NEVER falls back to
/// `PrincipalKind::User`).
pub fn resolve_agent_session_from_store(
    store: &dyn StoreBackend,
    token: &str,
) -> Result<SessionContext> {
    if token.trim().is_empty() {
        return Err(WorkstationError::domain(
            WireErrorCode::Unauthenticated,
            "WOT_AGENT_TOKEN is empty",
        ));
    }
    let dir = KvPrincipalDirectory::new(store);
    let ctx = dir.resolve_token(token, now_ns())?;
    Ok(ctx)
}

/// Resolve an agent session token fail-closed: checks `local_store` first, and if unknown locally
/// while a central `brain` is configured, live-verifies the token via [`RemoteBrain::resolve_session`].
/// Never falls back to `User` when invalid, expired, revoked, or disconnected.
pub async fn resolve_agent_session(
    store: &dyn StoreBackend,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
) -> Result<SessionContext> {
    if token.trim().is_empty() {
        return Err(WorkstationError::domain(
            WireErrorCode::Unauthenticated,
            "WOT_AGENT_TOKEN is empty",
        ));
    }
    match resolve_agent_session_from_store(store, token) {
        Ok(ctx) => Ok(ctx),
        Err(local_err) => {
            let unknown_locally = local_err.wire_code() == WireErrorCode::Unauthenticated
                && local_err.to_string().contains("unknown session token");
            if unknown_locally
                && let Some(b) = brain
            {
                let ctx = b.resolve_session(token).await?;
                if ctx.revoked || now_ns() >= ctx.expires_ns {
                    return Err(WorkstationError::domain(
                        WireErrorCode::Unauthenticated,
                        "session is revoked or expired",
                    ));
                }
                return Ok(ctx);
            }
            Err(local_err)
        }
    }
}

/// Build [`ProtectedPathMatcher`] (`OWNERS`, `*/OWNERS`, `.wot/**`, plus `.wot/config.toml`
/// `protected_paths` at `main@tip`, falling back to built-in rules if no `main@tip` exists).
#[must_use]
pub fn protected_matcher_for_repo(store: &dyn StoreBackend, repo_id: &str) -> ProtectedPathMatcher {
    let eng = WotVcsEngine::new(store, VcsConfig::default());
    eng.protected_matcher(repo_id).unwrap_or_default()
}

/// Verify that `caller` is permitted to write/mutate `path` inside `repo_id` (enforcing
/// `OWNERS`, `*/OWNERS`, `.wot/**`, `.wot-ws/**`, `.git/**`, `protected_paths`, and `DelegationGrant`
/// read/write prefixes for non-`User` sessions).
pub fn check_agent_write_path(
    caller: &SessionContext,
    repo_id: &str,
    path: &str,
    protected: &ProtectedPathMatcher,
) -> Result<()> {
    if caller.revoked || now_ns() >= caller.expires_ns {
        return Err(WorkstationError::domain(
            WireErrorCode::Unauthenticated,
            "session is revoked or expired",
        ));
    }
    if caller.principal_kind == PrincipalKind::User {
        return Ok(());
    }
    if path
        .split('/')
        .any(|c| is_forbidden_git_component(c) || is_forbidden_wot_ws_component(c))
    {
        return Err(WorkstationError::domain(
            WireErrorCode::GrantDenied,
            format!("agent sessions cannot write control path `{path}`"),
        ));
    }
    if protected.is_protected(path) {
        return Err(WorkstationError::domain(
            WireErrorCode::GrantDenied,
            format!(
                "agent sessions cannot write protected file `{path}` (OWNERS, .wot/, protected_paths); ask a user to make this edit"
            ),
        ));
    }
    if !caller.grant.allows_write(repo_id, path, true, protected) {
        return Err(WorkstationError::domain(
            WireErrorCode::GrantDenied,
            format!("session delegation grant does not allow writing `{path}`"),
        ));
    }
    Ok(())
}

/// Result of [`WorkstationDaemon::snapshot_working_copy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOutcome {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
    pub tree_id: ObjectId,
    pub amended: bool,
    pub changed_files: Vec<String>,
    pub files_skipped: usize,
    pub open_conflicts: Vec<String>,
    pub symlink_fallbacks: Vec<String>,
}

const STAGED_UPLOAD_TTL_NS: i64 = 300 * 1_000_000_000;
const MAX_ACTIVE_STAGED_UPLOADS: usize = 128;

struct StagedUpload {
    owner_principal: String,
    bytes: Vec<u8>,
    total_expected: Option<u64>,
    last_touched_ns: i64,
}

/// A tree and the conflicted paths in it.
type TreeConflicts = (ObjectId, Arc<BTreeSet<String>>);

/// Single-writer user workstation daemon (`wot _daemon`, §5.1–5.3, §8.1–8.3).
///
/// Structural security properties:
/// * Strictly `WorkspaceMode::UserWorkstation` — never attaches a `16 GiB` hard `killpg`.
/// * Holds **no** `exec_signing_key` and **no** result-signing method.
/// * Has **no** write path to shared `action_cache` or `sccache_cache`.
pub struct WorkstationDaemon {
    config: WorkstationConfig,
    local_store: Arc<FjallPackStore>,
    object_cache: Arc<ObjectCache>,
    quota_monitor: Arc<QuotaMonitor>,
    locks: WorkspaceLockRegistry,
    workspaces: Mutex<BTreeMap<String, WorkspaceRuntime>>,
    prompts_dir: PathBuf,
    staged_uploads: Mutex<HashMap<String, StagedUpload>>,
    /// The conflicts in the tree each workspace was last on, so that a clean `wot st` does not
    /// have to load every directory of it.
    conflicts: Mutex<HashMap<String, TreeConflicts>>,
    /// Background `QuotaMonitor` poller (`UserWorkstation` soft warnings only, stopped on drop).
    quota_poller: Mutex<Option<wot_cache_mount::PollerHandle>>,
}

impl std::fmt::Debug for WorkstationDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkstationDaemon")
            .field("user_id", &self.config.user.user_id)
            .field("prompts_dir", &self.prompts_dir)
            .finish_non_exhaustive()
    }
}

impl WorkstationDaemon {
    /// Open `local_store` (`FjallPackStore`) and `ObjectCache` as a single writer.
    pub fn open(config: WorkstationConfig) -> Result<Self> {
        let store_dir = config.resolved_local_store_dir();
        let cache_dir = config.cache_dir();
        let staging_dir = config.staging_dir();
        let prompts_dir = config.prompts_dir();
        fs::create_dir_all(&store_dir)?;
        fs::create_dir_all(&cache_dir)?;
        fs::create_dir_all(&staging_dir)?;
        fs::create_dir_all(&prompts_dir)?;

        let local_store = Arc::new(FjallPackStore::open(&store_dir)?);
        let cache_cfg = CacheConfig::new(
            &cache_dir,
            &staging_dir,
            config.workstation.local_pack_cache_max_bytes,
        )
        .with_fsync_mode(FsyncMode::Fsync);
        let object_cache = Arc::new(ObjectCache::open(cache_cfg)?);
        // Strictly `UserWorkstation`: soft warning at 4 GiB, NEVER 16 GiB hard `killpg`.
        let quota_monitor = Arc::new(QuotaMonitor::new(QuotaConfig::default()));

        Ok(Self {
            config,
            local_store,
            object_cache,
            quota_monitor,
            locks: WorkspaceLockRegistry::new(),
            workspaces: Mutex::new(BTreeMap::new()),
            prompts_dir,
            staged_uploads: Mutex::new(HashMap::new()),
            conflicts: Mutex::new(HashMap::new()),
            quota_poller: Mutex::new(None),
        })
    }

    fn ensure_quota_poller(&self) {
        let mut guard = self
            .quota_poller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            let handle = self.quota_monitor.spawn_poller(|report| {
                if matches!(report.verdict, wot_cache_mount::QuotaVerdict::SoftExceeded) {
                    tracing::warn!(
                        ws_id = %report.ws_id,
                        used_bytes = report.used_bytes,
                        "workspace exceeded soft disk quota warning threshold"
                    );
                }
            });
            *guard = Some(handle);
        }
    }

    /// Workstation configuration.
    #[must_use]
    pub fn config(&self) -> &WorkstationConfig {
        &self.config
    }

    /// Single-writer `local_store` handle.
    #[must_use]
    pub fn local_store(&self) -> &Arc<FjallPackStore> {
        &self.local_store
    }

    /// `wot_cache_mount::ObjectCache` handle.
    #[must_use]
    pub fn object_cache(&self) -> &Arc<ObjectCache> {
        &self.object_cache
    }

    /// `prompts/` directory.
    #[must_use]
    pub fn prompts_dir(&self) -> &Path {
        &self.prompts_dir
    }

    /// Per-workspace mutation lock registry (`ws_lock`).
    #[must_use]
    pub fn locks(&self) -> &WorkspaceLockRegistry {
        &self.locks
    }

    /// Current `local_purge_epoch`.
    #[must_use]
    pub fn local_purge_epoch(&self) -> u64 {
        self.object_cache.local_purge_epoch()
    }

    /// Evaluate workspace disk usage strictly in [`WorkspaceMode::UserWorkstation`] (soft warnings
    /// only, **never** `HardExceeded` / `killpg`).
    pub fn check_workspace_quota(&self, ws_id: &str) -> Result<QuotaReport> {
        Ok(self.quota_monitor.poll_once(ws_id)?)
    }

    /// Register a materialized workspace with the daemon, cache purge registry, quota monitor,
    /// and `notify` dirty-hint watcher.
    pub fn register_workspace(&self, mut reg: WorkspaceRegistration) -> Result<()> {
        if let Ok(Some(saved)) =
            read_persisted_workspace_runtime(self.local_store.as_ref(), &reg.ws_id)
        {
            if reg.unmounted_prefixes.is_empty() && !saved.unmounted_prefixes.is_empty() {
                reg.unmounted_prefixes = saved.unmounted_prefixes;
            }
            if reg.acl_deny_prefixes.is_empty() && !saved.acl_deny_prefixes.is_empty() {
                reg.acl_deny_prefixes = saved.acl_deny_prefixes;
            }
            if reg.symlink_fallbacks.is_empty() && !saved.symlink_fallbacks.is_empty() {
                reg.symlink_fallbacks = saved.symlink_fallbacks;
            }
            if reg.sparse_paths.is_none() && saved.sparse_paths.is_some() {
                reg.sparse_paths = saved.sparse_paths;
            }
            if reg.scratch_paths.is_empty() && !saved.scratch_paths.is_empty() {
                reg.scratch_paths = saved.scratch_paths;
            }
            if reg.main_seq == 0 && saved.main_seq > 0 {
                reg.main_seq = saved.main_seq;
            }
        }
        if reg.base_entries.is_empty()
            && let Ok(hydrated) = scan_existing_base_entries(
                self.local_store.as_ref(),
                &reg.ws_id,
                &reg.repo_id,
                &reg.ws_root,
                reg.sparse_paths.as_deref(),
                &reg.unmounted_prefixes,
                &reg.acl_deny_prefixes,
            )
            && !hydrated.is_empty()
        {
            reg.base_entries = hydrated;
        }

        let repo_scratch = load_repo_scratch_paths(&reg.ws_root);
        let scratch = if reg.scratch_paths.is_empty() {
            repo_scratch
        } else {
            merge_scratch_paths(reg.scratch_paths, repo_scratch)
        };

        let manifest = file_manifest(&reg.base_entries);
        self.object_cache
            .register_workspace(wot_cache_mount::RegisteredWorkspace {
                ws_id: reg.ws_id.clone(),
                kind: wot_cache_mount::WorkspaceKind::Checkout,
                root: reg.ws_root.clone(),
                manifest,
            })?;

        self.quota_monitor.register(
            &reg.ws_id,
            WorkspaceMode::UserWorkstation,
            &reg.ws_root,
            None,
        );
        self.ensure_quota_poller();

        let lock = self.locks.get(&reg.ws_id);
        let watcher = WorkspaceWatcher::new(
            &reg.ws_id,
            &reg.ws_root,
            scratch.clone(),
            self.config.workstation.change_notify_hint,
            lock,
        );

        let persisted = PersistedWorkspaceRuntime {
            unmounted_prefixes: reg.unmounted_prefixes.clone(),
            acl_deny_prefixes: reg.acl_deny_prefixes.clone(),
            symlink_fallbacks: reg.symlink_fallbacks.clone(),
            sparse_paths: reg.sparse_paths.clone(),
            scratch_paths: scratch,
            main_seq: reg.main_seq,
            ws_root: Some(reg.ws_root.clone()),
        };

        let rt = WorkspaceRuntime {
            ws_id: reg.ws_id.clone(),
            repo_id: reg.repo_id,
            ws_root: reg.ws_root,
            sparse_paths: reg.sparse_paths,
            unmounted_prefixes: reg.unmounted_prefixes,
            acl_deny_prefixes: reg.acl_deny_prefixes,
            base_entries: Arc::new(reg.base_entries),
            symlink_fallbacks: reg.symlink_fallbacks,
            main_seq: reg.main_seq,
            watcher: Arc::new(watcher),
        };
        let ws_id = reg.ws_id;
        self.workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ws_id.clone(), rt);
        let _ = persist_workspace_runtime(self.local_store.as_ref(), &ws_id, &persisted);
        Ok(())
    }

    /// Look up `ws_id` by workspace root path (canonical or exact).
    pub fn find_workspace_by_root(&self, ws_root: &Path) -> Option<String> {
        let canon = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let map = self
            .workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.values()
            .find(|rt| {
                rt.ws_root == ws_root
                    || fs::canonicalize(&rt.ws_root).unwrap_or_else(|_| rt.ws_root.clone()) == canon
            })
            .map(|rt| rt.ws_id.clone())
    }

    /// Read a copy of the registered workspace's `base_entries`, `repo_id`, `ws_root`, `main_seq`,
    /// `unmounted_prefixes`, `acl_deny_prefixes`, `sparse_paths`, `symlink_fallbacks`.
    pub fn workspace_info(&self, ws_id: &str) -> Result<WorkspaceInfo> {
        let map = self
            .workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rt = map.get(ws_id).ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("workspace `{ws_id}` is not registered with wot _daemon; run 'wot open'"),
            )
        })?;
        Ok(WorkspaceInfo {
            ws_id: rt.ws_id.clone(),
            repo_id: rt.repo_id.clone(),
            ws_root: rt.ws_root.clone(),
            sparse_paths: rt.sparse_paths.clone(),
            unmounted_prefixes: rt.unmounted_prefixes.clone(),
            acl_deny_prefixes: rt.acl_deny_prefixes.clone(),
            base_entries: Arc::clone(&rt.base_entries),
            symlink_fallbacks: rt.symlink_fallbacks.clone(),
            main_seq: rt.main_seq,
            scratch_paths: rt.watcher.scratch_paths().to_vec(),
        })
    }

    /// Update the runtime metadata after `open`, `switch`, `sync`, or `undo`.
    pub fn update_workspace_runtime(
        &self,
        ws_id: &str,
        base_entries: BTreeMap<String, BaseEntry>,
        symlink_fallbacks: Vec<String>,
        main_seq: u64,
    ) -> Result<()> {
        let manifest = file_manifest(&base_entries);
        let persisted = {
            let mut map = self
                .workspaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rt = map.get_mut(ws_id).ok_or_else(|| {
                WorkstationError::domain(
                    WireErrorCode::NotFound,
                    format!("workspace `{ws_id}` is not registered"),
                )
            })?;
            rt.base_entries = Arc::new(base_entries);
            rt.symlink_fallbacks = symlink_fallbacks;
            rt.main_seq = main_seq;
            rt.watcher.force_full_scan();
            PersistedWorkspaceRuntime {
                unmounted_prefixes: rt.unmounted_prefixes.clone(),
                acl_deny_prefixes: rt.acl_deny_prefixes.clone(),
                symlink_fallbacks: rt.symlink_fallbacks.clone(),
                sparse_paths: rt.sparse_paths.clone(),
                scratch_paths: rt.watcher.scratch_paths().to_vec(),
                main_seq: rt.main_seq,
                ws_root: Some(rt.ws_root.clone()),
            }
        };
        let _ = self.object_cache.update_manifest(ws_id, manifest);
        let _ = persist_workspace_runtime(self.local_store.as_ref(), ws_id, &persisted);
        Ok(())
    }

    /// Apply `epoch_tomb` purge records received from the brain on reconnect (§5.3):
    /// physically scrubs `ObjectCache` tiers, staging, registered materialized checkouts (`[PURGED]`
    /// stubs), AND `local_store` packs + `fjall` derived indexes (`kind = 2, 3, 6, 8`).
    pub fn apply_purge_tombs(
        &self,
        brain_purge_epoch: u64,
        tombs: &[SyncTomb],
    ) -> Result<ScrubReport> {
        let epoch_tombs: Vec<EpochTomb> = tombs
            .iter()
            .map(|t| EpochTomb {
                epoch: t.epoch,
                blob_id: t.blob_id,
                scrubbed_chunks: t.scrubbed_chunks.clone(),
            })
            .collect();
        let report = self
            .object_cache
            .apply_epoch_tombs(brain_purge_epoch, &epoch_tombs)?;

        let ts = now_ns();
        for t in tombs {
            self.local_store
                .purge_object(&t.blob_id, t.epoch, &t.scrubbed_chunks, ts)?;
        }
        if !tombs.is_empty() {
            self.scrub_derived_for_purged_tombs(tombs)?;
        }
        Ok(report)
    }

    fn collect_all_local_repos(&self) -> Result<Vec<String>> {
        let mut repos = BTreeSet::new();
        {
            let map = self
                .workspaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for rt in map.values() {
                if !rt.repo_id.is_empty() {
                    repos.insert(rt.repo_id.clone());
                }
            }
        }
        for (k, _) in self.local_store.kv_prefix_scan(KvPartition::Repos, &[])? {
            if let Ok(r) = std::str::from_utf8(&k)
                && !r.is_empty()
            {
                repos.insert(r.to_owned());
            }
        }
        for (k, _) in self.local_store.kv_prefix_scan(KvPartition::Derived, &[])? {
            if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 0) {
                repos.insert(r.to_owned());
            }
        }
        for (k, _) in self.local_store.kv_prefix_scan(KvPartition::MainSeq, &[])? {
            if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 1) {
                repos.insert(r.to_owned());
            }
        }
        for (k, _) in self.local_store.kv_prefix_scan(KvPartition::RefHeads, &[])? {
            if let Some((r, _, _)) = parse_len_prefixed_repo(&k, 1) {
                repos.insert(r.to_owned());
            }
        }
        Ok(repos.into_iter().collect())
    }

    fn scrub_derived_for_purged_tombs(&self, tombs: &[SyncTomb]) -> Result<()> {
        let mut gone_set: HashSet<ObjectId> = HashSet::new();
        for t in tombs {
            gone_set.insert(t.blob_id);
            gone_set.extend(t.scrubbed_chunks.iter().copied());
        }
        let repos = self.collect_all_local_repos()?;

        // Run code-graph + SCIP + trigram checkpoint/delta purge BEFORE `purge_trigram_blob`
        // so purged paths are never left in `kind = 3` removals or `kind = 8` deltas.
        wot_derived::purge_code_graph_and_scip_for_blobs(
            self.local_store.as_ref(),
            &repos,
            &gone_set,
        )
        .map_err(wot_vcs::VcsError::from)?;

        for repo in &repos {
            for t in tombs {
                wot_search::purge_trigram_blob(self.local_store.as_ref(), repo, &t.blob_id)
                    .map_err(wot_vcs::VcsError::from)?;
            }
            let _ = wot_derived::purge_blame_cache(self.local_store.as_ref(), repo, None)
                .map_err(wot_vcs::VcsError::from)?;
        }
        Ok(())
    }

    /// Refresh `prompts/<ws_id>.bin` atomically from `local_store` and `ws_state`.
    pub fn refresh_prompt(&self, ws_id: &str, connected: bool) -> Result<PromptStatus> {
        let info = self.workspace_info(ws_id)?;
        let ws_rec = read_ws_change_and_base(self.local_store.as_ref(), ws_id)?;
        let cid = ws_rec.0.ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("workspace `{ws_id}` has no active @ change"),
            )
        })?;
        let meta = read_change_meta(self.local_store.as_ref(), &info.repo_id, &cid)?;
        let ws_state = read_ws_state(self.local_store.as_ref(), ws_id)?.unwrap_or_default();
        let prefix = short_k_to_z_prefix(
            self.local_store.as_ref(),
            &info.repo_id,
            cid,
            self.config.ui.short_change_prefix_min,
        );

        let (
            description,
            conflict_count,
            dirty_count,
            rev_id_40,
            author_name,
            author_email,
            commit_ns,
            porcelain,
            effective_base_rev,
            parent_revs,
        ) = if let Some(ref m) = meta
            && let Some(tip) = m.tip()
        {
            let rev = wot_merge::load_revision(self.local_store.as_ref(), &tip)?;
            let conflicts = rev
                .changed
                .iter()
                .filter(|c| c.new_kind == Some(EntryKind::Conflict))
                .count() as u32;
            let dirty = rev.changed.len() as u32;
            let rev_40 = tip.to_hex()[..40].to_owned();
            let por = rev
                .changed
                .iter()
                .map(|c| ShimStatusEntry {
                    path: String::from_utf8_lossy(&c.path).into_owned(),
                    old_path: c
                        .old_path
                        .as_ref()
                        .map(|op| String::from_utf8_lossy(op).into_owned()),
                    op: wot_vcs::changed_op_str(c.op).to_owned(),
                    is_conflict: c.new_kind == Some(EntryKind::Conflict),
                })
                .collect();
            let base_rev = rev.parents.first().copied().unwrap_or(ObjectId::ZERO);
            (
                m.description.clone(),
                conflicts,
                dirty,
                rev_40,
                rev.by.name,
                rev.by.email,
                rev.timestamps.commit_ns,
                por,
                base_rev,
                rev.parents,
            )
        } else {
            (
                String::new(),
                0,
                0,
                "0000000000000000000000000000000000000000".to_owned(),
                self.config.user.name.clone(),
                self.config.user.email.clone(),
                0,
                Vec::new(),
                ws_rec.1,
                Vec::new(),
            )
        };
        let status = PromptStatus {
            ws_id: ws_id.to_owned(),
            repo_id: info.repo_id,
            change_id: cid,
            change_prefix: prefix.clone(),
            description: description.clone(),
            dirty_count,
            conflict_count,
            unsynced_count: ws_state.unsynced_changes.len() as u32,
            main_seq: info.main_seq,
            connected,
            updated_ns: now_ns(),
        };
        write_prompt_status(&self.prompts_dir, &status)?;
        let cid_str = cid.to_string();
        let shim_state = ShimState {
            v: 1,
            short_rev: rev_id_40[..12].to_owned(),
            rev_id_40,
            change_id: cid_str.clone(),
            change_prefix: prefix,
            description,
            author_name,
            author_email,
            commit_ns,
            porcelain,
        };
        let _ = write_shim_state(&info.ws_root, &shim_state);
        let base_rev_hex = effective_base_rev.to_hex();
        let parent_rev_hexes: Vec<String> = parent_revs.iter().map(ObjectId::to_hex).collect();
        let _ = write_base_rev_if_changed(
            &info.ws_root,
            &base_rev_hex,
            &cid_str,
            &parent_rev_hexes,
        );
        Ok(status)
    }

    /// Snapshot the working copy into `@` by **amending `@` in place** (§5.2).
    ///
    /// Guarantees:
    /// * Acquires `ws_lock` so snapshots NEVER race `sync`/`switch`/`undo`/`resolve`.
    /// * Does NOT consume `open_change_rev_cap = 100` (amends the current unsynced tip slot in
    ///   place rather than appending a history entry on every snapshot).
    /// * NEVER overwrites open conflict markers or silently resolves an `EntryKind::Conflict`
    ///   while conflict markers or a `.wot-conflict.<name>` sidecar remain on disk.
    pub fn snapshot_working_copy(
        &self,
        ws_id: &str,
        caller: &SessionContext,
    ) -> Result<SnapshotOutcome> {
        let lock = self.locks.get(ws_id);
        let _guard = lock.lock();
        self.snapshot_working_copy_locked(ws_id, caller)
    }

    /// Conflicts in `tree`, and whether every directory of it could be read.
    fn conflicts_in_tree(
        &self,
        ws_id: &str,
        tree: &ObjectId,
    ) -> Result<(Arc<BTreeSet<String>>, bool)> {
        {
            let cache = self.conflicts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((cached, found)) = cache.get(ws_id)
                && cached == tree
            {
                return Ok((Arc::clone(found), true));
            }
        }
        let mut found = BTreeSet::new();
        let complete = collect_conflict_entries(self.local_store.as_ref(), tree, "", &mut found)?;
        let found = Arc::new(found);
        // A missing directory can arrive later under the same tree ID, so do not remember a partial
        // answer.
        if complete {
            self.remember_conflicts(ws_id, *tree, Arc::clone(&found));
        }
        Ok((found, complete))
    }

    fn remember_conflicts(&self, ws_id: &str, tree: ObjectId, found: Arc<BTreeSet<String>>) {
        self.conflicts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ws_id.to_owned(), (tree, found));
    }

    /// Record the new times of files that were touched but not changed, so that later scans need
    /// not read them again. Very recent times are left out: another write could still get the same
    /// time on a filesystem with coarse clocks.
    fn remember_settled_mtimes(
        &self,
        ws_id: &str,
        base: &Arc<BTreeMap<String, BaseEntry>>,
        scanned: &BTreeMap<String, BaseEntry>,
    ) {
        let settled_before = now_ns().saturating_sub(2_000_000_000);
        let settled: Vec<_> = scanned
            .iter()
            .filter(|(path, entry)| {
                matches!(entry, BaseEntry::File { mtime_ns: Some(t), .. } if *t < settled_before)
                    && base.get(*path).is_some_and(|old| old != *entry)
            })
            .collect();
        if settled.is_empty() {
            return;
        }
        let mut next = BTreeMap::clone(base);
        for (path, entry) in settled {
            next.insert(path.clone(), entry.clone());
        }
        let mut map = self.workspaces.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rt) = map.get_mut(ws_id)
            && Arc::ptr_eq(&rt.base_entries, base)
        {
            rt.base_entries = Arc::new(next);
        }
    }

    /// Internal snapshot entry point when caller ALREADY holds `ws_lock`.
    pub(crate) fn snapshot_working_copy_locked(
        &self,
        ws_id: &str,
        caller: &SessionContext,
    ) -> Result<SnapshotOutcome> {
        let (
            ws_root,
            repo_id,
            base_entries,
            unmounted_prefixes,
            symlink_fallbacks,
            main_seq,
            watcher,
        ) = {
            let map = self
                .workspaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rt = map.get(ws_id).ok_or_else(|| {
                WorkstationError::domain(
                    WireErrorCode::NotFound,
                    format!("workspace `{ws_id}` is not registered"),
                )
            })?;
            (
                rt.ws_root.clone(),
                rt.repo_id.clone(),
                Arc::clone(&rt.base_entries),
                rt.unmounted_prefixes.clone(),
                rt.symlink_fallbacks.clone(),
                rt.main_seq,
                Arc::clone(&rt.watcher),
            )
        };
        let scan = watcher.scan_workspace(&base_entries, &unmounted_prefixes, false)?;

        let (cid_opt, _base_rev) = read_ws_change_and_base(self.local_store.as_ref(), ws_id)?;
        let cid = cid_opt.ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("workspace `{ws_id}` has no active @ change"),
            )
        })?;
        let mut meta = read_change_meta(self.local_store.as_ref(), &repo_id, &cid)?
            .ok_or_else(|| {
                WorkstationError::domain(
                    WireErrorCode::NotFound,
                    format!("active change {} missing from local_store", cid.to_k_to_z()),
                )
            })?;
        let tip = meta.tip().ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "active change has no revisions")
        })?;
        let tip_rev = wot_merge::load_revision(self.local_store.as_ref(), &tip)?;

        // Collect existing conflict paths in `@` so we never overwrite or resolve open conflicts.
        let (existing_conflicts, conflicts_complete) = self.conflicts_in_tree(ws_id, &tip_rev.tree)?;

        // Check if any disk changes exist (excluding `.wot-conflict.*` sidecars, which are rendered artifacts).
        let mut disk_changes = Vec::new();
        for ch in &scan.changes {
            if is_conflict_sidecar_path(&ch.path) {
                continue;
            }
            disk_changes.push(ch.clone());
        }

        let disk_changes_empty_only_if_clean = disk_changes.is_empty();
        if !disk_changes_empty_only_if_clean && caller.principal_kind != PrincipalKind::User {
            if let wot_model::RepoScope::Allow(set) = &caller.grant.repos
                && !set.contains(&repo_id)
            {
                return Err(WorkstationError::domain(
                    WireErrorCode::GrantDenied,
                    format!("session delegation grant does not include repository `{repo_id}`"),
                ));
            }
            let protected = protected_matcher_for_repo(self.local_store.as_ref(), &repo_id);
            for ch in &disk_changes {
                check_agent_write_path(caller, &repo_id, &ch.path, &protected)?;
            }
        }

        let files_skipped = scan.scratch_skipped + scan.ignored_skipped;

        if disk_changes_empty_only_if_clean && scan.hashed > 0 {
            self.remember_settled_mtimes(ws_id, &base_entries, &scan.unchanged);
        }

        if disk_changes_empty_only_if_clean && existing_conflicts.is_empty() {
            return Ok(SnapshotOutcome {
                change_id: cid,
                rev_id: tip,
                tree_id: tip_rev.tree,
                amended: false,
                changed_files: Vec::new(),
                files_skipped,
                open_conflicts: Vec::new(),
                symlink_fallbacks,
            });
        }

        // Start from `tip_rev.tree`, applying disk changes while respecting open conflict guards.
        let mut next_base = if scan.unchanged.is_empty() && disk_changes.is_empty() {
            (*base_entries).clone()
        } else {
            scan.unchanged
        };
        // What to change in the tree: a new entry, or `None` to remove the path.
        let mut edits: BTreeMap<String, Option<TreeEntry>> = BTreeMap::new();
        let mut changed_files = Vec::new();
        let mut open_conflicts = Vec::new();

        for cpath in existing_conflicts.iter() {
            let sidecar_rel = sidecar_rel_path(cpath);
            let still_marked = path_has_unresolved_conflict_markers(&ws_root, cpath)
                || ws_root.join(&sidecar_rel).exists();
            if still_marked {
                open_conflicts.push(cpath.clone());
            }
        }

        // Keep any newly detected disk changes that aren't blocked by open conflict markers.
        for ch in &disk_changes {
            if open_conflicts.contains(&ch.path) {
                // Keep the `EntryKind::Conflict` in `@` and do not treat unresolved markers as a resolution.
                if let Some(prev) = base_entries.get(&ch.path) {
                    next_base.insert(ch.path.clone(), prev.clone());
                }
                continue;
            }
            // Also check if the user wrote conflict markers directly or if a symlink fallback is unmodified.
            if symlink_fallbacks.contains(&ch.path) && ch.kind != ChangeKind::Deleted {
                if let Some(prev) = base_entries.get(&ch.path) {
                    next_base.insert(ch.path.clone(), prev.clone());
                }
                continue;
            }
            match ch.kind {
                ChangeKind::Deleted => {
                    if existing_conflicts.contains(&ch.path) {
                        // User deleted the file and/or resolved away; if sidecar also gone, drop from tree.
                        edits.insert(ch.path.clone(), None);
                        changed_files.push(ch.path.clone());
                    } else if !is_under_any(&ch.path, &unmounted_prefixes) {
                        edits.insert(ch.path.clone(), None);
                        changed_files.push(ch.path.clone());
                    }
                }
                ChangeKind::Added | ChangeKind::Modified | ChangeKind::ModeChanged => {
                    if let Some(target) = &ch.symlink_target {
                        let (blob_id, size) =
                            write_blob_bytes(self.local_store.as_ref(), target.as_bytes())?;
                        let _ = self.object_cache.ingest_content(target.as_bytes());
                        edits.insert(
                            ch.path.clone(),
                            Some(TreeEntry {
                                name: Vec::new(),
                                kind: EntryKind::Symlink,
                                id: EntryId::Wot(blob_id),
                                size,
                            }),
                        );
                        next_base.insert(
                            ch.path.clone(),
                            BaseEntry::Symlink {
                                target: target.clone(),
                            },
                        );
                        changed_files.push(ch.path.clone());
                    } else {
                        let full = ws_root.join(&ch.path);
                        let bytes = read_file_nofollow(&full)?;
                        if existing_conflicts.contains(&ch.path)
                            && has_unresolved_conflict_markers(&bytes)
                        {
                            open_conflicts.push(ch.path.clone());
                            continue;
                        }
                        let (blob_id, size) =
                            write_blob_bytes(self.local_store.as_ref(), &bytes)?;
                        let _ = self.object_cache.ingest_content(&bytes);
                        let kind = if ch.exec {
                            EntryKind::Exec
                        } else {
                            EntryKind::File
                        };
                        edits.insert(
                            ch.path.clone(),
                            Some(TreeEntry {
                                name: Vec::new(),
                                kind,
                                id: EntryId::Wot(blob_id),
                                size,
                            }),
                        );
                        next_base.insert(
                            ch.path.clone(),
                            BaseEntry::File {
                                id: blob_id,
                                size,
                                exec: ch.exec,
                                mtime_ns: ch.mtime_ns,
                            },
                        );
                        changed_files.push(ch.path.clone());
                    }
                }
            }
        }

        if changed_files.is_empty() {
            return Ok(SnapshotOutcome {
                change_id: cid,
                rev_id: tip,
                tree_id: tip_rev.tree,
                amended: false,
                changed_files,
                files_skipped,
                open_conflicts,
                symlink_fallbacks,
            });
        }

        let new_tree = apply_tree_edits(self.local_store.as_ref(), &tip_rev.tree, &edits)?;
        if new_tree == tip_rev.tree {
            self.update_workspace_runtime(ws_id, next_base, symlink_fallbacks.clone(), main_seq)?;
            return Ok(SnapshotOutcome {
                change_id: cid,
                rev_id: tip,
                tree_id: tip_rev.tree,
                amended: false,
                changed_files: Vec::new(),
                files_skipped,
                open_conflicts,
                symlink_fallbacks,
            });
        }

        let parent_tree = match tip_rev.parents.first() {
            Some(p) => wot_merge::load_revision(self.local_store.as_ref(), p)?.tree,
            None => {
                let empty = TreeObject::new(Vec::new(), None)?;
                self.local_store
                    .put_model_object(&WotObject::Tree(empty))?
            }
        };
        let mut ws_state =
            read_ws_state(self.local_store.as_ref(), ws_id)?.unwrap_or_else(|| WsStateRecord {
                repo_id: repo_id.clone(),
                last_synced_heads: BTreeMap::new(),
                unsynced_changes: Vec::new(),
            });
        let tip_is_synced = ws_state.last_synced_heads.get(&cid) == Some(&tip);

        let changed = compute_changed_entries(self.local_store.as_ref(), parent_tree, new_tree)?;
        let now = now_ns();
        let predecessors = if tip_is_synced {
            vec![tip]
        } else {
            tip_rev.predecessors.clone()
        };
        let new_rev = RevisionObject {
            tree: new_tree,
            parents: tip_rev.parents.clone(),
            changed,
            change_id: cid,
            description: tip_rev.description.clone(),
            by: caller.to_by_chain(),
            provenance: Provenance::default(),
            timestamps: Timestamps {
                author_ns: tip_rev.timestamps.author_ns,
                author_tz_min: tip_rev.timestamps.author_tz_min,
                commit_ns: now,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors: tip_rev.co_authors.clone(),
            predecessors,
            git_author: None,
        };
        let new_rev_id = self
            .local_store
            .put_model_object(&WotObject::Revision(new_rev))?;

        // Amend `@` in place WITHOUT consuming `open_change_rev_cap = 100` (§5.2):
        // - If the current tip is already unsynced (the common case for repeated snapshots),
        //   overwrite the last slot of `meta.revisions` in place.
        // - If the current tip was synced on the brain, push one unsynced tip slot, and all
        //   subsequent snapshots amend that slot in place.
        if tip_is_synced || meta.revisions.is_empty() {
            meta.revisions.push(new_rev_id);
        } else if let Some(last) = meta.revisions.last_mut() {
            *last = new_rev_id;
        }
        ws_state.mark_unsynced(cid);

        let mut txn = RefTxn::new(self.local_store.as_ref());
        txn.advance(
            &repo_id,
            &change_ref_name(&cid),
            new_rev_id,
            &principal_of(caller),
            now,
            "snapshot_amend_in_place",
        )?;
        stage_change_meta(&mut txn.batch, &repo_id, &cid, &meta)?;
        self.local_store.kv_write_batch(txn.batch)?;
        write_ws_state(self.local_store.as_ref(), ws_id, &ws_state)?;

        let next_base = Arc::new(next_base);
        let manifest = file_manifest(&next_base);
        let main_seq = {
            let mut map = self
                .workspaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rt) = map.get_mut(ws_id) {
                rt.base_entries = Arc::clone(&next_base);
                rt.main_seq
            } else {
                0
            }
        };
        // A snapshot only writes files and symlinks, so it can resolve conflicts but not add any.
        if conflicts_complete {
            let mut left = Arc::unwrap_or_clone(existing_conflicts);
            // Drop conflicts at an edited path, under a directory replaced by a file, or replaced
            // by a directory containing an edited path.
            let edited: Vec<String> = edits.keys().cloned().collect();
            left.retain(|path| {
                !is_under_any(path, &edited)
                    && !edited
                        .iter()
                        .any(|e| is_under_any(e, std::slice::from_ref(path)))
            });
            self.remember_conflicts(ws_id, new_tree, Arc::new(left));
        }
        let _ = self.object_cache.update_manifest(ws_id, manifest);
        let _ = self.refresh_prompt(ws_id, false);
        let _ = main_seq;

        Ok(SnapshotOutcome {
            change_id: cid,
            rev_id: new_rev_id,
            tree_id: new_tree,
            amended: true,
            changed_files,
            files_skipped,
            open_conflicts,
            symlink_fallbacks,
        })
    }

    /// Register a workspace directly from a [`WorkspaceMarker`] and its `ws_root` on disk,
    /// hydrating runtime metadata and `base_entries` and defaulting `scratch_paths` to
    /// [`DEFAULT_SCRATCH_PATHS`].
    pub fn register_workspace_from_marker(
        &self,
        ws_root: &Path,
        marker: &WorkspaceMarker,
    ) -> Result<()> {
        let store = self.local_store.as_ref();
        let saved = read_persisted_workspace_runtime(store, &marker.ws_id)
            .ok()
            .flatten();
        let base_entries = scan_existing_base_entries(
            store,
            &marker.ws_id,
            &marker.repo_id,
            ws_root,
            None,
            &saved
                .as_ref()
                .map(|r| r.unmounted_prefixes.clone())
                .unwrap_or_default(),
            &saved
                .as_ref()
                .map(|r| r.acl_deny_prefixes.clone())
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        let main_seq = wot_vcs::main_tip(store, &marker.repo_id)
            .ok()
            .flatten()
            .map_or(0, |(seq, _)| seq)
            .max(saved.as_ref().map_or(0, |r| r.main_seq));
        let sparse_paths = if marker.mode == WorkspaceMarkerMode::Sparse
            && !marker.sparse_paths.is_empty()
        {
            Some(marker.sparse_paths.clone())
        } else {
            saved.as_ref().and_then(|r| r.sparse_paths.clone())
        };
        let scratch_paths = merge_scratch_paths(
            saved
                .as_ref()
                .map(|r| r.scratch_paths.clone())
                .unwrap_or_default(),
            load_repo_scratch_paths(ws_root),
        );
        self.register_workspace(WorkspaceRegistration {
            ws_id: marker.ws_id.clone(),
            repo_id: marker.repo_id.clone(),
            ws_root: ws_root.to_path_buf(),
            sparse_paths,
            unmounted_prefixes: saved
                .as_ref()
                .map(|r| r.unmounted_prefixes.clone())
                .unwrap_or_default(),
            acl_deny_prefixes: saved
                .as_ref()
                .map(|r| r.acl_deny_prefixes.clone())
                .unwrap_or_default(),
            scratch_paths,
            base_entries,
            symlink_fallbacks: saved
                .as_ref()
                .map(|r| r.symlink_fallbacks.clone())
                .unwrap_or_default(),
            main_seq,
        })
    }

    /// Start the local daemon IPC server (`ws_daemon.sock` / Windows named pipe) verified by
    /// peer UID/SID + `0600` cookie (§5.1, §21.2).
    pub async fn start_daemon_ipc(
        self: &Arc<Self>,
        caller: SessionContext,
        brain: Option<Arc<dyn RemoteBrain>>,
    ) -> Result<IpcServerHandle> {
        self.start_daemon_ipc_with_activity(caller, brain, None).await
    }

    /// Start the local daemon IPC server with optional monotonic idle [`ActivityTracker`],
    /// forwarding `agent_token` claims fail-closed, `WireOp::WsCmd`, `WireOp::ApiCall`,
    /// `raw_payload`, and multi-frame binary streams (`BaoChunkPacket` / `stage_upload*`).
    pub async fn start_daemon_ipc_with_activity(
        self: &Arc<Self>,
        caller: SessionContext,
        brain: Option<Arc<dyn RemoteBrain>>,
        activity: Option<Arc<ActivityTracker>>,
    ) -> Result<IpcServerHandle> {
        let endpoint = self.config.daemon_endpoint();
        let cookie_path = self.config.cookie_path();
        let daemon = Arc::clone(self);
        let handler: IpcPayloadHandler = Arc::new(move |_peer, req, raw_payload| {
            let d = Arc::clone(&daemon);
            let default_caller = caller.clone();
            let b = brain.clone();
            Box::pin(async move {
                let req_id = req.req_id.clone();
                let mut agent_tok_override: Option<String> = None;
                let effective_caller = match req.agent_token.as_deref().filter(|s| !s.is_empty()) {
                    Some(tok) => match resolve_agent_session(
                        d.local_store.as_ref(),
                        b.as_deref(),
                        tok,
                    )
                    .await
                    {
                        Ok(c) => {
                            agent_tok_override = Some(tok.to_owned());
                            c
                        }
                        Err(e) => return IpcReplyFrame::err(req_id, e.to_wire()),
                    },
                    None => default_caller,
                };
                match req.op {
                    WireOp::WsCmd { action, mut args } => {
                        if let Some(tok) = agent_tok_override {
                            match args.as_object_mut() {
                                Some(obj) => {
                                    obj.insert("token".to_owned(), serde_json::Value::String(tok));
                                }
                                None => {
                                    args = serde_json::json!({ "token": tok });
                                }
                            }
                        }
                        if action != WsCmdAction::Open
                            && action != WsCmdAction::CheckpointList
                            && action != WsCmdAction::CheckpointDelete
                        {
                            maybe_register_ws_from_args(&d, &args);
                        }
                        match dispatch_ws_cmd(&d, &effective_caller, b.as_deref(), action, args)
                            .await
                        {
                            Ok(data) => IpcReplyFrame::ok(req_id, data),
                            Err(e) => IpcReplyFrame::err(req_id, e.to_wire()),
                        }
                    }
                    WireOp::ApiCall {
                        method,
                        caller_principal: _,
                        args,
                    } => {
                        maybe_register_ws_from_args(&d, &args);
                        if method == "scm_describe" {
                            match crate::scm_server::scm_describe(
                                &d,
                                &effective_caller,
                                b.as_deref(),
                                &args,
                            )
                            .await
                            {
                                Ok(data) => IpcReplyFrame::ok(req_id, data),
                                Err(e) => IpcReplyFrame::err(req_id, e.to_wire()),
                            }
                        } else {
                            match dispatch_local_api_call(
                                &d,
                                &effective_caller,
                                &method,
                                args,
                                &raw_payload,
                            ) {
                                Ok((data, stream_chunks)) => IpcReplyFrame {
                                    reply: wot_proto::WireReply::ok(req_id, data),
                                    raw_payload: Vec::new(),
                                    stream_chunks,
                                },
                                Err(e) => IpcReplyFrame::err(req_id, e.to_wire()),
                            }
                        }
                    }
                    WireOp::StoreVerify {
                        strict,
                        unreachable,
                        full,
                        roots,
                        overrides,
                    } => {
                        if let Err(e) = check_api_cli_allow(&effective_caller, "verify") {
                            return IpcReplyFrame::err(req_id, e.to_wire());
                        }
                        let mut opts = wot_store::VerifyOptions {
                            strict,
                            unreachable,
                            full,
                            roots,
                            overrides: BTreeMap::new(),
                        };
                        for (k, v) in overrides {
                            if let Err(e) = opts.apply_override_str(&format!("{k}={v}")) {
                                return IpcReplyFrame::err_code(
                                    req_id,
                                    WireErrorCode::PathInvalid,
                                    format!("invalid verify override `{k}={v}`: {e}"),
                                );
                            }
                        }
                        let store = Arc::clone(&d.local_store);
                        match tokio::task::spawn_blocking(move || {
                            wot_store::verify_pack_store(store.as_ref(), &opts)
                        })
                        .await
                        {
                            Ok(Ok(report)) => match serde_json::to_value(&report) {
                                Ok(val) => IpcReplyFrame::ok(req_id, val),
                                Err(e) => IpcReplyFrame::err_code(
                                    req_id,
                                    WireErrorCode::BrainUnreachable,
                                    format!("failed to serialize verify report: {e}"),
                                ),
                            },
                            Ok(Err(e)) => {
                                IpcReplyFrame::err(req_id, WorkstationError::from(e).to_wire())
                            }
                            Err(e) => IpcReplyFrame::err_code(
                                req_id,
                                WireErrorCode::BrainUnreachable,
                                format!("store verify task aborted: {e}"),
                            ),
                        }
                    }
                    other => IpcReplyFrame::err_code(
                        req_id,
                        WireErrorCode::PathInvalid,
                        format!("unsupported operation on ws_daemon.sock: {other:?}"),
                    ),
                }
            })
        });
        IpcServer::start_with_payload_handler_and_activity(
            endpoint,
            cookie_path,
            crate::ipc::PeerPolicy::CurrentUser,
            false,
            activity,
            handler,
        )
        .await
    }
}

fn maybe_register_ws_from_args(daemon: &WorkstationDaemon, args: &serde_json::Value) {
    let Some(ws_id) = args.get("ws_id").and_then(|v| v.as_str()) else {
        return;
    };
    if daemon.workspace_info(ws_id).is_ok() {
        return;
    }
    let Some(ws_root_str) = args.get("ws_root").and_then(|v| v.as_str()) else {
        return;
    };
    let ws_root = Path::new(ws_root_str);
    if let Some(marker) = read_workspace_marker(ws_root)
        && marker.ws_id == ws_id
    {
        let _ = daemon.register_workspace_from_marker(ws_root, &marker);
    }
}

fn check_api_cli_allow(caller: &SessionContext, method: &str) -> Result<()> {
    if caller.principal_kind == PrincipalKind::User {
        return Ok(());
    }
    if let Some(allow) = &caller.grant.cli_allow {
        let allowed = match method {
            "stage_upload" | "stage_upload_start" | "stage_upload_chunk"
            | "stage_upload_finish" => allow.contains(method) || allow.contains("commit"),
            "checkpoint_create" | "checkpoint_list" | "checkpoint_show" | "checkpoint_restore"
            | "checkpoint_delete" => allow.contains(method) || allow.contains("checkpoint"),
            "ws_blame" => allow.contains(method) || allow.contains("blame"),
            "ws_revert" => allow.contains(method) || allow.contains("revert"),
            "scm_describe" => allow.contains(method) || allow.contains("desc"),
            other => allow.contains(other),
        };
        if !allowed {
            return Err(WorkstationError::domain(
                WireErrorCode::GrantDenied,
                format!("method `{method}` is not in this session's cli_allow grant"),
            ));
        }
    }
    Ok(())
}

fn format_upload_ticket_json(
    ticket: wot_vcs::UploadTicket,
    agent: bool,
) -> serde_json::Value {
    if agent {
        json!({
            "upload_id": ticket.upload_id,
            "size": ticket.size,
            "expires_ns": ticket.expires_ns,
        })
    } else {
        json!({
            "upload_id": ticket.upload_id,
            "blob_id": ticket.blob_id,
            "size": ticket.size,
            "expires_ns": ticket.expires_ns,
        })
    }
}

fn dispatch_local_api_call(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    method: &str,
    args: serde_json::Value,
    raw_payload: &[u8],
) -> Result<(serde_json::Value, Vec<Vec<u8>>)> {
    if caller.revoked || now_ns() >= caller.expires_ns {
        return Err(WorkstationError::domain(
            WireErrorCode::Unauthenticated,
            "session is revoked or expired",
        ));
    }
    check_api_cli_allow(caller, method)?;

    let agent = caller.principal_kind != PrincipalKind::User;
    let vcs = WotVcsEngine::new(daemon.local_store.as_ref(), VcsConfig::default());
    let now = now_ns();
    let owner = principal_of(caller);

    match method {
        "stage_upload" => {
            let ticket = vcs.stage_upload(caller, raw_payload)?;
            Ok((format_upload_ticket_json(ticket, agent), Vec::new()))
        }
        "stage_upload_start" => {
            let total_expected = args.get("total_bytes").and_then(|v| v.as_u64());
            if let Some(tot) = total_expected
                && tot > MAX_BLOB_BYTES as u64
            {
                return Err(WorkstationError::domain(
                    WireErrorCode::SizeLimitExceeded,
                    format!("total_bytes {tot} exceeds max_blob_bytes ({MAX_BLOB_BYTES})"),
                ));
            }
            let nonce: [u8; 16] = rand::random();
            let upload_id = format!("{owner}/{}", hex::encode(nonce));
            let cap = usize::try_from(total_expected.unwrap_or(0).min(1024 * 1024)).unwrap_or(0);
            let mut map = daemon
                .staged_uploads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.retain(|_, v| now.saturating_sub(v.last_touched_ns) <= STAGED_UPLOAD_TTL_NS);
            if map.len() >= MAX_ACTIVE_STAGED_UPLOADS {
                return Err(WorkstationError::domain(
                    WireErrorCode::Enospc,
                    "too many concurrent staged uploads in workstation daemon",
                ));
            }
            map.insert(
                upload_id.clone(),
                StagedUpload {
                    owner_principal: owner,
                    bytes: Vec::with_capacity(cap),
                    total_expected,
                    last_touched_ns: now,
                },
            );
            Ok((json!({ "upload_id": upload_id }), Vec::new()))
        }
        "stage_upload_chunk" => {
            let upload_id = args
                .get("upload_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    WorkstationError::domain(WireErrorCode::PathInvalid, "missing `upload_id`")
                })?;
            let mut map = daemon
                .staged_uploads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = map.get_mut(upload_id).ok_or_else(|| {
                WorkstationError::domain(
                    WireErrorCode::LeaseRejected,
                    format!("unknown or expired staged upload `{upload_id}`"),
                )
            })?;
            if entry.owner_principal != owner {
                return Err(WorkstationError::domain(
                    WireErrorCode::GrantDenied,
                    "staged upload belongs to another session",
                ));
            }
            let new_len = entry
                .bytes
                .len()
                .checked_add(raw_payload.len())
                .ok_or_else(|| {
                    WorkstationError::domain(WireErrorCode::SizeLimitExceeded, "upload overflow")
                })?;
            if new_len > MAX_BLOB_BYTES {
                return Err(WorkstationError::domain(
                    WireErrorCode::SizeLimitExceeded,
                    format!("staged upload exceeds max_blob_bytes ({MAX_BLOB_BYTES})"),
                ));
            }
            if let Some(exp) = entry.total_expected
                && (new_len as u64) > exp
            {
                return Err(WorkstationError::domain(
                    WireErrorCode::SizeLimitExceeded,
                    format!("staged upload chunks ({new_len}) exceeded declared total_bytes ({exp})"),
                ));
            }
            entry.bytes.extend_from_slice(raw_payload);
            entry.last_touched_ns = now;
            Ok((
                json!({
                    "upload_id": upload_id,
                    "received_bytes": entry.bytes.len() as u64,
                }),
                Vec::new(),
            ))
        }
        "stage_upload_finish" => {
            let upload_id = args
                .get("upload_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    WorkstationError::domain(WireErrorCode::PathInvalid, "missing `upload_id`")
                })?;
            let entry = {
                let mut map = daemon
                    .staged_uploads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(peek) = map.get(upload_id) else {
                    return Err(WorkstationError::domain(
                        WireErrorCode::LeaseRejected,
                        format!("unknown or expired staged upload `{upload_id}`"),
                    ));
                };
                if peek.owner_principal != owner {
                    return Err(WorkstationError::domain(
                        WireErrorCode::GrantDenied,
                        "staged upload belongs to another session",
                    ));
                }
                map.remove(upload_id).expect("checked above")
            };
            if let Some(exp) = entry.total_expected
                && (entry.bytes.len() as u64) != exp
            {
                return Err(WorkstationError::domain(
                    WireErrorCode::MissingObject,
                    format!(
                        "staged upload `{upload_id}` length {} does not match expected {exp}",
                        entry.bytes.len()
                    ),
                ));
            }
            let ticket = vcs.stage_upload(caller, &entry.bytes)?;
            Ok((format_upload_ticket_json(ticket, agent), Vec::new()))
        }
        "checkpoint_create" => {
            let ws_id = args
                .get("ws_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let desc = args.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            let meta = crate::checkpoints::checkpoint_create(daemon, caller, ws_id, name, desc, force)?;
            Ok((serde_json::to_value(meta)?, Vec::new()))
        }
        "checkpoint_list" => {
            let prefix = args.get("prefix").and_then(|v| v.as_str());
            let items = crate::checkpoints::checkpoint_list(daemon, caller, prefix)?;
            Ok((json!({ "checkpoints": items }), Vec::new()))
        }
        "checkpoint_show" => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let ws_id_opt = args.get("ws_id").and_then(|v| v.as_str());
            let include_diff = args
                .get("diff")
                .or_else(|| args.get("include_diff"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let detail = crate::checkpoints::checkpoint_show(
                daemon,
                caller,
                ws_id_opt,
                name,
                include_diff,
            )?;
            Ok((serde_json::to_value(detail)?, Vec::new()))
        }
        "checkpoint_restore" => {
            let ws_id = args
                .get("ws_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let rep = crate::checkpoints::checkpoint_restore(daemon, caller, ws_id, name, dry_run)?;
            Ok((serde_json::to_value(rep)?, Vec::new()))
        }
        "checkpoint_delete" => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let deleted = crate::checkpoints::checkpoint_delete(daemon, caller, name)?;
            Ok((json!({ "name": name, "deleted": deleted }), Vec::new()))
        }
        "ws_blame" => {
            let ws_root = if let Some(r) = args
                .get("ws_root")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                PathBuf::from(r)
            } else {
                let ws_id = args.get("ws_id").and_then(|v| v.as_str()).unwrap_or("default");
                daemon.workspace_info(ws_id)?.ws_root
            };
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `path`"))?;
            let rev = args.get("rev").and_then(|v| v.as_str());
            let start_line = args
                .get("start_line")
                .and_then(|v| v.as_u64())
                .map(|n| {
                    u32::try_from(n).map_err(|_| {
                        WorkstationError::domain(WireErrorCode::PathInvalid, "invalid `start_line`")
                    })
                })
                .transpose()?;
            let end_line = args
                .get("end_line")
                .and_then(|v| v.as_u64())
                .map(|n| {
                    u32::try_from(n).map_err(|_| {
                        WorkstationError::domain(WireErrorCode::PathInvalid, "invalid `end_line`")
                    })
                })
                .transpose()?;
            let lines = crate::scm_server::scm_blame_at(
                daemon, caller, &ws_root, path, rev, start_line, end_line,
            )?;
            let first_ln = start_line.or_else(|| lines.first().map(|l| l.line_no));
            let last_ln = end_line.or_else(|| lines.last().map(|l| l.line_no));
            Ok((
                json!({
                    "path": path,
                    "rev": rev.unwrap_or("@"),
                    "start_line": first_ln,
                    "end_line": last_ln,
                    "lines": lines,
                }),
                Vec::new(),
            ))
        }
        "ws_revert" => {
            let ws_root = if let Some(r) = args
                .get("ws_root")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                PathBuf::from(r)
            } else {
                let ws_id = args.get("ws_id").and_then(|v| v.as_str()).unwrap_or("default");
                daemon.workspace_info(ws_id)?.ws_root
            };
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `path`"))?;
            let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            let hunk_idx = args
                .get("hunk_idx")
                .and_then(|v| v.as_u64())
                .map(|n| {
                    usize::try_from(n).map_err(|_| {
                        WorkstationError::domain(WireErrorCode::PathInvalid, "invalid `hunk_idx`")
                    })
                })
                .transpose()?;
            if all || hunk_idx.is_none() {
                let rep = crate::scm_server::scm_revert_file(daemon, caller, &ws_root, path)?;
                Ok((serde_json::to_value(rep)?, Vec::new()))
            } else if let Some(idx) = hunk_idx {
                let rep = crate::scm_server::scm_revert_hunk(daemon, caller, &ws_root, path, idx)?;
                Ok((serde_json::to_value(rep)?, Vec::new()))
            } else {
                unreachable!()
            }
        }
        _ => {
            let _ws_guard = args
                .get("ws_id")
                .and_then(|v| v.as_str())
                .map(|id| daemon.locks().get(id));
            let _locked = _ws_guard.as_ref().map(|l| l.lock());
            let reply = vcs.api_call(method, caller, args, raw_payload)?;
            Ok((reply.data, reply.payload_frames))
        }
    }
}

async fn dispatch_ws_cmd(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    action: WsCmdAction,
    args: serde_json::Value,
) -> Result<serde_json::Value> {
    handle_ws_cmd(daemon, caller, brain, action, args).await
}

/// Snapshot of workspace metadata returned by [`WorkstationDaemon::workspace_info`].
#[derive(Debug, Clone)]
pub struct WorkspaceInfo {
    pub ws_id: String,
    pub repo_id: String,
    pub ws_root: PathBuf,
    pub sparse_paths: Option<Vec<String>>,
    pub unmounted_prefixes: Vec<String>,
    pub acl_deny_prefixes: Vec<String>,
    pub base_entries: Arc<BTreeMap<String, BaseEntry>>,
    pub symlink_fallbacks: Vec<String>,
    pub main_seq: u64,
    pub scratch_paths: Vec<String>,
}

/// Persisted workspace runtime metadata stored in keys `6..=12` of `KvPartition::WsRec` so
/// daemon restarts preserve `unmounted_prefixes`, `acl_deny_prefixes`, `symlink_fallbacks`,
/// `sparse_paths`, `scratch_paths`, and `main_seq` (`CW-18`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedWorkspaceRuntime {
    pub unmounted_prefixes: Vec<String>,
    pub acl_deny_prefixes: Vec<String>,
    pub symlink_fallbacks: Vec<String>,
    pub sparse_paths: Option<Vec<String>>,
    pub scratch_paths: Vec<String>,
    pub main_seq: u64,
    pub ws_root: Option<PathBuf>,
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

fn cbor_string_list(items: &[String]) -> wot_model::CborValue {
    wot_model::CborValue::Array(
        items
            .iter()
            .map(|s| wot_model::CborValue::text(s.as_str()))
            .collect(),
    )
}

fn read_cbor_string_list(val: Option<&wot_model::CborValue>) -> Result<Vec<String>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let wot_model::CborValue::Array(arr) = v else {
        return Err(WorkstationError::Model(
            "expected CBOR array of strings in ws_rec".into(),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let wot_model::CborValue::Text(s) = item else {
            return Err(WorkstationError::Model(
                "expected text string in ws_rec list".into(),
            ));
        };
        out.push(s.clone());
    }
    Ok(out)
}

/// Read persisted workstation runtime metadata from `KvPartition::WsRec` (`CW-18`).
pub fn read_persisted_workspace_runtime(
    store: &dyn StoreBackend,
    ws_id: &str,
) -> Result<Option<PersistedWorkspaceRuntime>> {
    let Some(raw) = store.kv_get(KvPartition::WsRec, &ws_rec_key(ws_id))? else {
        return Ok(None);
    };
    let val = wot_model::CborValue::decode(&raw)?;
    let mut r = wot_model::IntMapReader::from_value(&val)
        .map_err(|e| WorkstationError::Model(e.to_owned()))?;
    let unmounted_prefixes = read_cbor_string_list(r.take_opt(6))?;
    let acl_deny_prefixes = read_cbor_string_list(r.take_opt(7))?;
    let symlink_fallbacks = read_cbor_string_list(r.take_opt(8))?;
    let ws_root = match r.take_opt(9) {
        Some(wot_model::CborValue::Text(s)) if !s.is_empty() => Some(PathBuf::from(s)),
        _ => None,
    };
    let sparse_paths = match r.take_opt(10) {
        Some(wot_model::CborValue::Array(_)) => Some(read_cbor_string_list(r.take_opt(10))?),
        _ => None,
    };
    let scratch_paths = read_cbor_string_list(r.take_opt(11))?;
    let main_seq = match r.take_opt(12) {
        Some(v) => v.as_u64().unwrap_or(0),
        None => 0,
    };
    Ok(Some(PersistedWorkspaceRuntime {
        unmounted_prefixes,
        acl_deny_prefixes,
        symlink_fallbacks,
        sparse_paths,
        scratch_paths,
        main_seq,
        ws_root,
    }))
}

/// Persist workstation runtime metadata into keys `6..=12` of an existing `KvPartition::WsRec`
/// row, preserving existing `0..=5` keys cleanly.
pub fn persist_workspace_runtime(
    store: &dyn StoreBackend,
    ws_id: &str,
    runtime: &PersistedWorkspaceRuntime,
) -> Result<()> {
    let key = ws_rec_key(ws_id);
    let Some(raw) = store.kv_get(KvPartition::WsRec, &key)? else {
        return Ok(());
    };
    let val = wot_model::CborValue::decode(&raw)?;
    let wot_model::CborValue::Map(mut entries) = val else {
        return Err(WorkstationError::Model("ws_rec must be a CBOR map".into()));
    };
    entries.retain(|(k, _)| {
        !matches!(k.as_u64().ok(), Some(6..=12))
    });
    entries.push((
        wot_model::CborValue::uint(6),
        cbor_string_list(&runtime.unmounted_prefixes),
    ));
    entries.push((
        wot_model::CborValue::uint(7),
        cbor_string_list(&runtime.acl_deny_prefixes),
    ));
    entries.push((
        wot_model::CborValue::uint(8),
        cbor_string_list(&runtime.symlink_fallbacks),
    ));
    if let Some(root) = &runtime.ws_root {
        entries.push((
            wot_model::CborValue::uint(9),
            wot_model::CborValue::text(root.to_string_lossy().as_ref()),
        ));
    }
    if let Some(sparse) = &runtime.sparse_paths {
        entries.push((wot_model::CborValue::uint(10), cbor_string_list(sparse)));
    }
    entries.push((
        wot_model::CborValue::uint(11),
        cbor_string_list(&runtime.scratch_paths),
    ));
    entries.push((
        wot_model::CborValue::uint(12),
        wot_model::CborValue::uint(runtime.main_seq),
    ));
    entries.sort_by_key(|(k, _)| k.as_u64().unwrap_or(u64::MAX));
    store.kv_put(KvPartition::WsRec, &key, &wot_model::CborValue::Map(entries).encode()?)?;
    Ok(())
}

/// Reconstruct [`BaseEntry`] baseline metadata on daemon startup from `@`'s tip tree in
/// `local_store` (`CW-18`).
///
/// Uses `mtime_ns: None` so the first `scan_workspace` hashes live working-copy files once to
/// detect both offline edits and offline deletions cleanly, while skipping `unmounted_prefixes`,
/// `acl_deny_prefixes`, and paths outside `sparse_paths`.
pub fn scan_existing_base_entries(
    store: &dyn StoreBackend,
    ws_id: &str,
    repo_id: &str,
    _ws_root: &Path,
    sparse_paths: Option<&[String]>,
    unmounted_prefixes: &[String],
    acl_deny_prefixes: &[String],
) -> Result<BTreeMap<String, BaseEntry>> {
    let (cid_opt, _) = read_ws_change_and_base(store, ws_id)?;
    let Some(cid) = cid_opt else {
        return Ok(BTreeMap::new());
    };
    let Some(meta) = read_change_meta(store, repo_id, &cid)? else {
        return Ok(BTreeMap::new());
    };
    let Some(tip) = meta.tip() else {
        return Ok(BTreeMap::new());
    };
    let tip_rev = wot_merge::load_revision(store, &tip)?;
    let flat = flatten_tree_entries(store, &tip_rev.tree, "")?;
    let mut out = BTreeMap::new();
    for (rel, entry) in flat {
        if is_under_any(&rel, unmounted_prefixes) || is_under_any(&rel, acl_deny_prefixes) {
            continue;
        }
        if let Some(sparse) = sparse_paths
            && !sparse.is_empty()
            && !is_under_any(&rel, sparse)
        {
            continue;
        }
        let EntryId::Wot(oid) = entry.id else {
            continue;
        };
        match entry.kind {
            EntryKind::File | EntryKind::Exec => {
                out.insert(
                    rel,
                    BaseEntry::File {
                        id: oid,
                        size: entry.size,
                        exec: entry.kind == EntryKind::Exec,
                        mtime_ns: None,
                    },
                );
            }
            EntryKind::Symlink => {
                if let Ok(bytes) = wot_merge::read_blob_bytes(store, &oid) {
                    let target = String::from_utf8_lossy(&bytes).into_owned();
                    out.insert(rel, BaseEntry::Symlink { target });
                }
            }
            EntryKind::Tree | EntryKind::Gitlink | EntryKind::Conflict => {}
        }
    }
    Ok(out)
}

pub(crate) fn read_ws_change_and_base(
    store: &dyn StoreBackend,
    ws_id: &str,
) -> Result<(Option<ChangeId>, ObjectId)> {
    let Some(raw) = store.kv_get(KvPartition::WsRec, &ws_rec_key(ws_id))? else {
        return Ok((None, ObjectId::ZERO));
    };
    let val = wot_model::CborValue::decode(&raw)?;
    let mut r = wot_model::IntMapReader::from_value(&val)
        .map_err(|e| WorkstationError::Model(e.to_owned()))?;
    let cid = match r.take_opt(2) {
        Some(wot_model::CborValue::Bytes(b)) => Some(
            ChangeId::from_slice(b).map_err(|e| WorkstationError::Model(e.to_string()))?,
        ),
        _ => None,
    };
    let base = match r.take_opt(3) {
        Some(wot_model::CborValue::Bytes(b)) => {
            ObjectId::from_slice(b).map_err(|e| WorkstationError::Model(e.to_string()))?
        }
        _ => ObjectId::ZERO,
    };
    Ok((cid, base))
}

pub(crate) fn read_change_tip(
    store: &dyn StoreBackend,
    repo: &str,
    cid: &ChangeId,
) -> Result<(wot_vcs::ChangeMeta, ObjectId)> {
    let meta = read_change_meta(store, repo, cid)?.ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("change {} not found in `{repo}`", cid.to_k_to_z()),
        )
    })?;
    let tip = meta.tip().ok_or_else(|| {
        WorkstationError::domain(WireErrorCode::NotFound, "change has no revisions")
    })?;
    Ok((meta, tip))
}

pub(crate) fn short_k_to_z_prefix(
    store: &dyn StoreBackend,
    repo: &str,
    cid: ChangeId,
    min_len: usize,
) -> String {
    let mut ids = Vec::new();
    if let Ok(all) = wot_vcs::scan_change_metas(store, repo) {
        for (id, meta) in all {
            if matches!(
                meta.status,
                ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent
            ) {
                ids.push(id);
            }
        }
    }
    ids.push(cid);
    let index = wot_model::OpenChangeIndex::from_ids(ids);
    let prefix = index.display_prefix(cid);
    if prefix.len() >= min_len {
        prefix
    } else {
        let full = cid.to_k_to_z();
        full[..min_len.min(full.len())].to_owned()
    }
}

pub(crate) fn is_conflict_sidecar_path(rel_path: &str) -> bool {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    base.as_bytes().starts_with(CONFLICT_SIDECAR_PREFIX)
}

pub(crate) fn sidecar_rel_path(rel_path: &str) -> String {
    let sidecar_name = wot_merge::conflict_sidecar_filename(rel_path.as_bytes());
    let sidecar_str = String::from_utf8_lossy(&sidecar_name);
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/{sidecar_str}"),
        None => sidecar_str.into_owned(),
    }
}

fn is_under_any(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| {
        let p = p.trim_end_matches('/');
        !p.is_empty() && (path == p || path.starts_with(&format!("{p}/")))
    })
}

pub(crate) fn read_file_nofollow(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let mut f = opts.open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Add the conflicted paths below `tree_id` to `found`. Returns `false` if a directory could not be read,
/// for example because access rules keep it out of `local_store`.
fn collect_conflict_entries(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    found: &mut BTreeSet<String>,
) -> Result<bool> {
    let mut complete = true;
    for e in load_tree(store, tree_id)?.entries {
        if !matches!(e.kind, EntryKind::Conflict | EntryKind::Tree) {
            continue;
        }
        let path = join_path(prefix, &String::from_utf8_lossy(&e.name));
        match e.id {
            _ if e.kind == EntryKind::Conflict => {
                found.insert(path);
            }
            EntryId::Wot(sub) => {
                complete &= collect_conflict_entries(store, &sub, &path, found).unwrap_or(false);
            }
            _ => {}
        }
    }
    Ok(complete)
}

fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") }
}

/// Repository path to blob ID, for the files in `base`.
fn file_manifest(base: &BTreeMap<String, BaseEntry>) -> BTreeMap<String, ObjectId> {
    base.iter()
        .filter_map(|(path, entry)| match entry {
            BaseEntry::File { id, .. } => Some((path.clone(), *id)),
            BaseEntry::Symlink { .. } => None,
        })
        .collect()
}

/// Edits below one directory, grouped by the name they start with.
#[derive(Default)]
struct DirEdits<'a> {
    here: BTreeMap<&'a [u8], Option<&'a TreeEntry>>,
    below: BTreeMap<&'a [u8], DirEdits<'a>>,
}

/// Apply `edits` (a new entry, or `None` to remove the path) to `tree`, and return the new tree.
///
/// Only the directories that contain an edit are read and written. A directory left without entries
/// is removed. Fails if an edit is below a directory that is not in `store`, because writing that
/// directory would drop everything else in it.
pub(crate) fn apply_tree_edits(
    store: &dyn StoreBackend,
    tree: &ObjectId,
    edits: &BTreeMap<String, Option<TreeEntry>>,
) -> Result<ObjectId> {
    fn write_dir(
        store: &dyn StoreBackend,
        old: Option<&ObjectId>,
        path: &str,
        edits: &DirEdits<'_>,
    ) -> Result<TreeObject> {
        let mut entries: BTreeMap<Vec<u8>, TreeEntry> = match old {
            Some(id) => load_tree(store, id)
                .map_err(|e| {
                    WorkstationError::Model(format!(
                        "cannot record changes in `{path}/`: its other files are not available here ({e})"
                    ))
                })?
                .entries
                .into_iter()
                .map(|e| (e.name.clone(), e))
                .collect(),
            None => BTreeMap::new(),
        };
        for (name, edit) in &edits.here {
            match edit {
                Some(entry) => {
                    let mut entry = (*entry).clone();
                    entry.name = name.to_vec();
                    entries.insert(name.to_vec(), entry);
                }
                None => {
                    entries.remove(*name);
                }
            }
        }
        for (name, below) in &edits.below {
            let old = match entries.get(*name) {
                Some(TreeEntry { kind: EntryKind::Tree, id: EntryId::Wot(id), .. }) => Some(*id),
                _ => None,
            };
            let sub_path = join_path(path, &String::from_utf8_lossy(name));
            let sub = write_dir(store, old.as_ref(), &sub_path, below)?;
            if sub.entries.is_empty() {
                // Removing paths below a file that replaced their directory must not remove the file.
                if old.is_some() {
                    entries.remove(*name);
                }
                continue;
            }
            let size = tree_total_size(&sub);
            let id = store.put_model_object(&WotObject::Tree(sub))?;
            entries.insert(
                name.to_vec(),
                TreeEntry { name: name.to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(id), size },
            );
        }
        Ok(TreeObject::new(entries.into_values().collect(), None)?)
    }

    let mut root = DirEdits::default();
    for (path, edit) in edits {
        let comps = validate_repo_path(path)?;
        let Some((name, dirs)) = comps.split_last() else { continue };
        let mut dir = &mut root;
        for d in dirs {
            dir = dir.below.entry(d.as_bytes()).or_default();
        }
        dir.here.insert(name.as_bytes(), edit.as_ref());
    }
    let new_root = write_dir(store, Some(tree), "", &root)?;
    Ok(store.put_model_object(&WotObject::Tree(new_root))?)
}

pub(crate) fn flatten_tree_entries(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
) -> Result<BTreeMap<String, TreeEntry>> {
    let mut out = BTreeMap::new();
    let tree = load_tree(store, tree_id)?;
    for e in tree.entries {
        let name = String::from_utf8_lossy(&e.name);
        let rel = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if e.kind == EntryKind::Tree
            && let EntryId::Wot(sub_id) = e.id
        {
            match flatten_tree_entries(store, &sub_id, &rel) {
                Ok(sub) if !sub.is_empty() => {
                    out.extend(sub);
                }
                Ok(_) => {
                    // Preserve empty directory entry.
                    out.insert(rel, e);
                }
                Err(_) => {
                    // Opaque ACL subtree missing from local_store: keep opaque Tree entry intact!
                    out.insert(rel, e);
                }
            }
        } else {
            out.insert(rel, e);
        }
    }
    Ok(out)
}

pub(crate) fn build_tree_from_flat(
    store: &dyn StoreBackend,
    flat: &BTreeMap<String, TreeEntry>,
) -> Result<ObjectId> {
    #[derive(Default)]
    struct DirNode {
        leaves: BTreeMap<Vec<u8>, TreeEntry>,
        subdirs: BTreeMap<Vec<u8>, DirNode>,
    }

    fn insert_path(node: &mut DirNode, comps: &[&str], entry: TreeEntry) {
        if comps.len() == 1 {
            let mut e = entry;
            e.name = comps[0].as_bytes().to_vec();
            if e.kind == EntryKind::Tree {
                // Keep empty/opaque dir entry unless populated by children.
                node.leaves.insert(e.name.clone(), e);
            } else {
                node.leaves.insert(e.name.clone(), e);
            }
            return;
        }
        let dir_name = comps[0].as_bytes().to_vec();
        let child = node.subdirs.entry(dir_name).or_default();
        insert_path(child, &comps[1..], entry);
    }

    fn write_dir(store: &dyn StoreBackend, node: &DirNode) -> Result<(ObjectId, u64)> {
        let mut entries = Vec::new();
        let mut covered: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (name, sub) in &node.subdirs {
            covered.insert(name.clone());
            let (sub_id, sub_size) = write_dir(store, sub)?;
            entries.push(TreeEntry {
                name: name.clone(),
                kind: EntryKind::Tree,
                id: EntryId::Wot(sub_id),
                size: sub_size,
            });
        }
        for (name, leaf) in &node.leaves {
            if !covered.contains(name) {
                entries.push(leaf.clone());
            }
        }
        let tree = TreeObject::new(entries, None)?;
        let total = tree_total_size(&tree);
        let id = store.put_model_object(&WotObject::Tree(tree))?;
        Ok((id, total))
    }

    let mut root = DirNode::default();
    for (path, entry) in flat {
        let comps = validate_repo_path(path)?;
        insert_path(&mut root, &comps, entry.clone());
    }
    let (id, _) = write_dir(store, &root)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use wot_cache_mount::plain::{ScanOptions, scan_workspace_changes};
    use wot_cache_mount::quota::QuotaVerdict;
    use wot_model::{ByChain, DelegationGrant, PrincipalKind};
    use wot_store::fjall_kv::ws_rec_key;
    use wot_vcs::{ChangeMeta, stage_change_meta};

    fn test_config(dir: &Path) -> WorkstationConfig {
        let mut cfg = WorkstationConfig::default();
        cfg.user.user_id = "alice".into();
        cfg.user.name = "Alice".into();
        cfg.user.email = "alice@example.com".into();
        cfg.workstation.local_store_dir = dir.join("local_store").to_string_lossy().into_owned();
        cfg.workstation.change_notify_hint = false;
        cfg
    }

    fn alice() -> SessionContext {
        SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: "alice".into(),
            user_name: "Alice".into(),
            user_email: "alice@example.com".into(),
            via: Vec::new(),
            grant: DelegationGrant::full_user_grant(),
            expires_ns: i64::MAX,
            revoked: false,
            login_key_fp: [1u8; 32],
            login_ns: 1,
            hw_flags: 0,
        }
    }

    #[test]
    fn prompt_bin_atomic_write_and_read_benchmark_under_5ms_p99() {
        let td = tempfile::tempdir().unwrap();
        let prompts_dir = td.path().join("prompts");
        let cid = ChangeId::new_v7();
        let status = PromptStatus {
            ws_id: "ws-bench".into(),
            repo_id: "wot".into(),
            change_id: cid,
            change_prefix: cid.to_k_to_z()[..4].to_owned(),
            description: "implement workstation daemon".into(),
            dirty_count: 3,
            conflict_count: 0,
            unsynced_count: 1,
            main_seq: 4812,
            connected: false,
            updated_ns: 123456789,
        };
        write_prompt_status(&prompts_dir, &status).unwrap();

        let mut latencies_us = Vec::with_capacity(200);
        for _ in 0..200 {
            let t0 = Instant::now();
            let got = read_prompt_status(&prompts_dir, "ws-bench").unwrap();
            latencies_us.push(t0.elapsed().as_micros());
            assert_eq!(got, status);
        }
        latencies_us.sort_unstable();
        let p99_us = latencies_us[(latencies_us.len() * 99) / 100];
        println!("prompt read p99 = {p99_us} us");
        if std::env::var_os("CI").is_some() {
            if p99_us > 5_000 {
                eprintln!("CI jitter note: p99 prompt latency {p99_us}us exceeded 5ms");
            }
            assert!(
                p99_us <= 2_000_000,
                "p99 prompt latency {p99_us}us exceeded 2s CI sanity ceiling"
            );
        } else {
            assert!(p99_us <= 5_000, "p99 prompt latency {p99_us}us exceeded 5ms");
        }
    }

    #[test]
    fn daemon_amends_at_in_place_without_exhausting_rev_cap_and_no_16gib_killpg() {
        let td = tempfile::tempdir().unwrap();
        let cfg = test_config(td.path());
        let daemon = WorkstationDaemon::open(cfg).unwrap();
        let caller = alice();

        let ws_root = td.path().join("checkout");
        fs::create_dir_all(&ws_root).unwrap();

        let empty_tree = daemon
            .local_store
            .put_model_object(&WotObject::Tree(TreeObject::new(vec![], None).unwrap()))
            .unwrap();
        let cid = ChangeId::new_v7();
        let init_rev = RevisionObject {
            tree: empty_tree,
            parents: vec![],
            changed: vec![],
            change_id: cid,
            description: "work".into(),
            by: ByChain::user("alice", "Alice", "alice@example.com"),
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
        let init_rev_id = daemon
            .local_store
            .put_model_object(&WotObject::Revision(init_rev))
            .unwrap();
        let meta = ChangeMeta {
            revisions: vec![init_rev_id],
            description: "work".into(),
            owner_user_id: "alice".into(),
            owner_via: vec![],
            approvals: vec![],
            split_parent: None,
            status: ChangeStatus::Open,
            imported_from: None,
        };
        let mut txn = RefTxn::new(daemon.local_store.as_ref());
        txn.advance("repo", &change_ref_name(&cid), init_rev_id, "user:alice", 1, "init")
            .unwrap();
        stage_change_meta(&mut txn.batch, "repo", &cid, &meta).unwrap();

        let mut ws_rec = wot_model::IntKeyMap::new();
        ws_rec.insert(0, wot_model::CborValue::text("repo"));
        ws_rec.insert(1, wot_model::CborValue::uint(1));
        ws_rec.insert(2, wot_model::CborValue::bytes(cid.as_bytes().to_vec()));
        ws_rec.insert(3, wot_model::CborValue::bytes(ObjectId::ZERO.as_bytes().to_vec()));
        txn.batch
            .put(KvPartition::WsRec, ws_rec_key("ws1"), ws_rec.encode().unwrap());
        daemon.local_store.kv_write_batch(txn.batch).unwrap();

        daemon
            .register_workspace(WorkspaceRegistration {
                ws_id: "ws1".into(),
                repo_id: "repo".into(),
                ws_root: ws_root.clone(),
                sparse_paths: None,
                unmounted_prefixes: vec![],
                acl_deny_prefixes: vec![],
                scratch_paths: vec!["target/".into()],
                base_entries: BTreeMap::new(),
                symlink_fallbacks: vec![],
                main_seq: 0,
            })
            .unwrap();

        // 130 consecutive edits + snapshots -> must amend `@` in place without hitting cap 100!
        for i in 0..130 {
            fs::write(ws_root.join("note.txt"), format!("edit {i}\n")).unwrap();
            let snap = daemon.snapshot_working_copy("ws1", &caller).unwrap();
            assert!(snap.amended);
        }
        let final_meta = read_change_meta(daemon.local_store.as_ref(), "repo", &cid)
            .unwrap()
            .unwrap();
        assert_eq!(
            final_meta.revisions.len(),
            1,
            "in-place amend must keep revisions length = 1"
        );

        // UserWorkstation quota monitor NEVER returns HardExceeded even above 16 GiB.
        let report = daemon
            .quota_monitor
            .check_with_usage("ws1", 32 * 1024 * 1024 * 1024, 0)
            .unwrap();
        assert_eq!(report.mode, WorkspaceMode::UserWorkstation);
        assert_eq!(report.verdict, QuotaVerdict::SoftExceeded);
    }

    #[test]
    fn unchanged_snapshot_preserves_main_seq_and_restart_persists_runtime_metadata() {
        let td = tempfile::tempdir().unwrap();
        let cfg = test_config(td.path());
        let ws_root = td.path().join("ws-cw11");
        fs::create_dir_all(ws_root.join("src")).unwrap();
        fs::write(ws_root.join("src/kept.txt"), b"v1\n").unwrap();
        fs::write(ws_root.join("src/deleted_offline.txt"), b"bye\n").unwrap();

        let caller = alice();
        let cid = ChangeId::new_v7();
        {
            let daemon = WorkstationDaemon::open(cfg.clone()).unwrap();
            let (kept_id, kept_sz) = write_blob_bytes(daemon.local_store.as_ref(), b"v1\n").unwrap();
            let (del_id, del_sz) =
                write_blob_bytes(daemon.local_store.as_ref(), b"bye\n").unwrap();
            let src_tree = TreeObject::new(
                vec![
                    TreeEntry {
                        name: b"deleted_offline.txt".to_vec(),
                        kind: EntryKind::File,
                        id: EntryId::Wot(del_id),
                        size: del_sz,
                    },
                    TreeEntry {
                        name: b"kept.txt".to_vec(),
                        kind: EntryKind::File,
                        id: EntryId::Wot(kept_id),
                        size: kept_sz,
                    },
                ],
                None,
            )
            .unwrap();
            let src_tree_id = daemon
                .local_store
                .put_model_object(&WotObject::Tree(src_tree))
                .unwrap();
            let root_tree = TreeObject::new(
                vec![TreeEntry {
                    name: b"src".to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(src_tree_id),
                    size: kept_sz + del_sz,
                }],
                None,
            )
            .unwrap();
            let root_tree_id = daemon
                .local_store
                .put_model_object(&WotObject::Tree(root_tree))
                .unwrap();
            let init_rev = RevisionObject {
                tree: root_tree_id,
                parents: vec![],
                changed: vec![],
                change_id: cid,
                description: "work".into(),
                by: caller.to_by_chain(),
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
            let rev_id = daemon
                .local_store
                .put_model_object(&WotObject::Revision(init_rev))
                .unwrap();
            let meta = ChangeMeta {
                revisions: vec![rev_id],
                description: "work".into(),
                owner_user_id: "alice".into(),
                owner_via: vec![],
                approvals: vec![],
                split_parent: None,
                status: ChangeStatus::Open,
                imported_from: None,
            };
            let mut txn = RefTxn::new(daemon.local_store.as_ref());
            txn.advance("repo", &change_ref_name(&cid), rev_id, "user:alice", 1, "init")
                .unwrap();
            stage_change_meta(&mut txn.batch, "repo", &cid, &meta).unwrap();
            let mut ws_rec = wot_model::IntKeyMap::new();
            ws_rec.insert(0, wot_model::CborValue::text("repo"));
            ws_rec.insert(1, wot_model::CborValue::uint(1));
            ws_rec.insert(2, wot_model::CborValue::bytes(cid.as_bytes().to_vec()));
            ws_rec.insert(
                3,
                wot_model::CborValue::bytes(ObjectId::ZERO.as_bytes().to_vec()),
            );
            txn.batch
                .put(KvPartition::WsRec, ws_rec_key("ws-cw"), ws_rec.encode().unwrap());
            daemon.local_store.kv_write_batch(txn.batch).unwrap();

            let mut base_entries = BTreeMap::new();
            base_entries.insert(
                "src/kept.txt".into(),
                BaseEntry::File {
                    id: kept_id,
                    size: kept_sz,
                    exec: false,
                    mtime_ns: None,
                },
            );
            base_entries.insert(
                "src/deleted_offline.txt".into(),
                BaseEntry::File {
                    id: del_id,
                    size: del_sz,
                    exec: false,
                    mtime_ns: None,
                },
            );
            daemon
                .register_workspace(WorkspaceRegistration {
                    ws_id: "ws-cw".into(),
                    repo_id: "repo".into(),
                    ws_root: ws_root.clone(),
                    sparse_paths: None,
                    unmounted_prefixes: vec!["restricted/".into()],
                    acl_deny_prefixes: vec!["secret/".into()],
                    scratch_paths: vec!["target/".into()],
                    base_entries,
                    symlink_fallbacks: vec!["link.txt".into()],
                    main_seq: 42,
                })
                .unwrap();

            // `mtime_ns` is None -> `snapshot_working_copy` rehashes unchanged files and hits
            // `new_tree == tip_rev.tree`. Must still preserve `main_seq == 42` (`CW-11`).
            let snap = daemon.snapshot_working_copy("ws-cw", &caller).unwrap();
            assert!(!snap.amended);
            assert_eq!(daemon.workspace_info("ws-cw").unwrap().main_seq, 42);
        }

        // Delete a file while daemon is offline, then restart daemon and register with empty
        // runtime lists / `main_seq: 0` / empty `base_entries` (`CW-18`).
        fs::remove_file(ws_root.join("src/deleted_offline.txt")).unwrap();
        let daemon2 = WorkstationDaemon::open(cfg).unwrap();
        daemon2
            .register_workspace(WorkspaceRegistration {
                ws_id: "ws-cw".into(),
                repo_id: "repo".into(),
                ws_root: ws_root.clone(),
                sparse_paths: None,
                unmounted_prefixes: vec![],
                acl_deny_prefixes: vec![],
                scratch_paths: vec![],
                base_entries: BTreeMap::new(),
                symlink_fallbacks: vec![],
                main_seq: 0,
            })
            .unwrap();
        let info2 = daemon2.workspace_info("ws-cw").unwrap();
        assert_eq!(info2.main_seq, 42);
        assert_eq!(info2.unmounted_prefixes, vec!["restricted/".to_string()]);
        assert_eq!(info2.acl_deny_prefixes, vec!["secret/".to_string()]);
        assert_eq!(info2.symlink_fallbacks, vec!["link.txt".to_string()]);
        assert!(info2.base_entries.contains_key("src/deleted_offline.txt"));

        // Next snapshot must detect the offline deletion because `scan_existing_base_entries`
        // hydrated the baseline from `@`.
        let snap2 = daemon2.snapshot_working_copy("ws-cw", &caller).unwrap();
        assert!(snap2.amended);
        assert!(
            snap2
                .changed_files
                .iter()
                .any(|p| p == "src/deleted_offline.txt")
        );
        assert_eq!(daemon2.workspace_info("ws-cw").unwrap().main_seq, 42);
    }

    /// Random edits, including files that become directories and the reverse, must give the same
    /// tree as rebuilding everything from the flat list.
    #[test]
    fn tree_edits_match_a_full_rebuild() {
        let td = tempfile::tempdir().unwrap();
        let daemon = WorkstationDaemon::open(test_config(td.path())).unwrap();
        let store = daemon.local_store().as_ref();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };

        let mut flat: BTreeMap<String, TreeEntry> = BTreeMap::new();
        let mut tree = build_tree_from_flat(store, &flat).unwrap();
        for round in 0..400 {
            let mut edits: BTreeMap<String, Option<TreeEntry>> = BTreeMap::new();
            for _ in 0..=random(6) {
                let depth = 1 + random(4);
                let path = (0..depth)
                    .map(|_| ["a", "a.b", "b", "c"][random(4) as usize])
                    .collect::<Vec<_>>()
                    .join("/");
                if random(3) == 0 {
                    if flat.remove(&path).is_some() {
                        edits.insert(path, None);
                    }
                    continue;
                }
                // As on disk, a new file replaces a directory, and a new directory replaces a file.
                let in_the_way: Vec<String> = flat
                    .keys()
                    .filter(|p| p.starts_with(&format!("{path}/")) || path.starts_with(&format!("{p}/")))
                    .cloned()
                    .collect();
                for p in in_the_way {
                    flat.remove(&p);
                    edits.insert(p, None);
                }
                let (id, size) = write_blob_bytes(store, format!("{}", random(50)).as_bytes()).unwrap();
                let entry = TreeEntry {
                    name: Vec::new(),
                    kind: if random(4) == 0 { EntryKind::Exec } else { EntryKind::File },
                    id: EntryId::Wot(id),
                    size,
                };
                flat.insert(path.clone(), entry.clone());
                edits.insert(path, Some(entry));
            }
            tree = apply_tree_edits(store, &tree, &edits).unwrap();
            assert_eq!(tree, build_tree_from_flat(store, &flat).unwrap(), "round {round}: {edits:?}");
        }
        assert!(flat.len() > 5, "the test must not run on an almost empty tree");
    }

    #[test]
    fn tree_edits_never_drop_a_directory_that_is_not_available() {
        let td = tempfile::tempdir().unwrap();
        let daemon = WorkstationDaemon::open(test_config(td.path())).unwrap();
        let store = daemon.local_store().as_ref();
        let (id, size) = write_blob_bytes(store, b"x").unwrap();
        let file = TreeEntry { name: b"f".to_vec(), kind: EntryKind::File, id: EntryId::Wot(id), size };
        let hidden = TreeEntry {
            name: b"hidden".to_vec(),
            kind: EntryKind::Tree,
            id: EntryId::Wot(ObjectId::hash_bytes(b"not in this store")),
            size: 7,
        };
        let root = store
            .put_model_object(&WotObject::Tree(TreeObject::new(vec![file.clone(), hidden.clone()], None).unwrap()))
            .unwrap();

        // An edit elsewhere keeps it as it is.
        let next = apply_tree_edits(store, &root, &BTreeMap::from([("f".to_owned(), None)])).unwrap();
        assert_eq!(load_tree(store, &next).unwrap().entries, vec![hidden]);

        let inside = BTreeMap::from([("hidden/new".to_owned(), Some(file))]);
        let err = apply_tree_edits(store, &root, &inside).unwrap_err().to_string();
        assert!(err.contains("`hidden/`"), "{err}");

        // Its conflicts are unknown, so the answer must not be remembered.
        assert!(!daemon.conflicts_in_tree("ws", &root).unwrap().1);
        assert!(daemon.conflicts.lock().unwrap().is_empty());
    }

    async fn open_plain(daemon: &WorkstationDaemon, dir: &Path) {
        crate::ws_sync::open_workspace_plain(
            daemon,
            &test_user(),
            crate::ws_sync::OpenWorkspaceRequest {
                ws_id: "ws".into(),
                repo: "repo".into(),
                dir: dir.to_path_buf(),
                mode: crate::ws_sync::OpenWorkspaceMode::LocalFull,
                acl_deny_prefixes: Vec::new(),
                scratch_paths: Vec::new(),
                clone_policy: wot_cache_mount::cow::ClonePolicy::Auto,
                symlink_mode: wot_cache_mount::cow::SymlinkMode::Native,
            },
        )
        .await
        .unwrap();
    }

    fn test_user() -> SessionContext {
        SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: "alice".into(),
            user_name: "Alice".into(),
            user_email: "alice@example.com".into(),
            via: vec![],
            grant: DelegationGrant::full_user_grant(),
            expires_ns: i64::MAX,
            revoked: false,
            login_key_fp: [1; 32],
            login_ns: 1,
            hw_flags: 0,
        }
    }

    #[tokio::test]
    async fn a_touched_file_is_read_again_only_until_its_time_has_settled() {
        let td = tempfile::tempdir().unwrap();
        let daemon = WorkstationDaemon::open(test_config(td.path())).unwrap();
        let ws = td.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "same").unwrap();
        open_plain(&daemon, &ws).await;
        daemon.snapshot_working_copy("ws", &test_user()).unwrap();

        let touch = |age_secs: u64| {
            let file = fs::OpenOptions::new().write(true).open(ws.join("a.txt")).unwrap();
            let time = std::time::SystemTime::now() - std::time::Duration::from_secs(age_secs);
            file.set_modified(time).unwrap();
        };
        let files_read = || {
            let info = daemon.workspace_info("ws").unwrap();
            let opts = ScanOptions::default();
            scan_workspace_changes(&ws, &info.base_entries, &opts).unwrap().hashed
        };

        touch(60);
        assert_eq!(files_read(), 1);
        assert!(!daemon.snapshot_working_copy("ws", &test_user()).unwrap().amended);
        assert_eq!(files_read(), 0, "the new time is remembered");

        // A write in the same clock tick would not change the time again, so keep reading the file.
        touch(0);
        assert!(!daemon.snapshot_working_copy("ws", &test_user()).unwrap().amended);
        assert_eq!(files_read(), 1);
    }

    #[tokio::test]
    async fn remembered_conflicts_match_the_new_tree_after_edits() {
        let td = tempfile::tempdir().unwrap();
        let daemon = WorkstationDaemon::open(test_config(td.path())).unwrap();
        let store = daemon.local_store().as_ref();
        let ws = td.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "a").unwrap();
        open_plain(&daemon, &ws).await;
        daemon.snapshot_working_copy("ws", &test_user()).unwrap();

        // Put conflicts in the tree of `@`.
        let info = daemon.workspace_info("ws").unwrap();
        let cid = read_ws_change_and_base(store, "ws").unwrap().0.unwrap();
        let mut meta = read_change_meta(store, "repo", &cid).unwrap().unwrap();
        let mut rev = wot_merge::load_revision(store, &meta.tip().unwrap()).unwrap();
        let conflict = |path: &str| {
            let entry = TreeEntry {
                name: Vec::new(),
                kind: EntryKind::Conflict,
                id: EntryId::Wot(ObjectId::hash_bytes(path.as_bytes())),
                size: 0,
            };
            (path.to_owned(), Some(entry))
        };
        let paths = ["dir/one", "dir2/two", "three", "conflict_file"];
        rev.tree = apply_tree_edits(store, &rev.tree, &paths.map(conflict).into()).unwrap();
        let rev_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
        meta.revisions = vec![rev_id];
        let mut txn = RefTxn::new(store);
        txn.advance(&info.repo_id, &change_ref_name(&cid), rev_id, "user:alice", 1, "test").unwrap();
        stage_change_meta(&mut txn.batch, "repo", &cid, &meta).unwrap();
        store.kv_write_batch(txn.batch).unwrap();

        // `dir` becomes a file, `three` is resolved, `conflict_file` becomes a directory, and
        // `dir2/two` is not touched.
        fs::write(ws.join("dir"), "now a file").unwrap();
        fs::write(ws.join("three"), "resolved").unwrap();
        fs::create_dir_all(ws.join("conflict_file")).unwrap();
        fs::write(ws.join("conflict_file/child.txt"), "child under dir").unwrap();
        let snap = daemon.snapshot_working_copy("ws", &test_user()).unwrap();
        assert!(snap.amended);
        assert!(
            !snap.open_conflicts.iter().any(|p| p == "conflict_file"),
            "open_conflicts must drop conflict_file replaced by a directory: {:?}",
            snap.open_conflicts
        );

        let mut in_tree = BTreeSet::new();
        assert!(collect_conflict_entries(store, &snap.tree_id, "", &mut in_tree).unwrap());
        assert_eq!(in_tree, BTreeSet::from(["dir2/two".to_owned()]));
        let (tree, remembered) = daemon.conflicts.lock().unwrap()["ws"].clone();
        assert_eq!((tree, &*remembered), (snap.tree_id, &in_tree));
    }

    #[tokio::test]
    async fn base_rev_marker_preserves_mtime_across_dirty_edits_and_updates_on_start_and_switch() {
        let td = tempfile::tempdir().unwrap();
        let daemon = WorkstationDaemon::open(test_config(td.path())).unwrap();
        let ws = td.path().join("ws");
        fs::create_dir_all(ws.join(SENTINEL_WOT_WS)).unwrap();
        fs::write(ws.join("a.txt"), "v1\n").unwrap();
        open_plain(&daemon, &ws).await;

        let marker_path = ws.join(SENTINEL_WOT_WS).join("base-rev");
        let initial_bytes = fs::read(&marker_path).expect("base-rev written on open");
        let initial_marker: BaseRevMarker = serde_json::from_slice(&initial_bytes).unwrap();
        assert_eq!(initial_marker.v, 1);
        assert_eq!(initial_marker.short_base_rev.len(), 12);

        // Set mtime 60s in the past so any rewrite is unambiguously detectable.
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        fs::OpenOptions::new()
            .write(true)
            .open(&marker_path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let pinned_mtime = fs::metadata(&marker_path).unwrap().modified().unwrap();

        // Dirty edits + snapshots must NOT rewrite `.wot-ws/base-rev` (bytes and mtime identical).
        for i in 0..3 {
            fs::write(ws.join("a.txt"), format!("dirty edit {i}\n")).unwrap();
            let snap = daemon.snapshot_working_copy("ws", &test_user()).unwrap();
            assert!(snap.amended);
            assert_eq!(fs::read(&marker_path).unwrap(), initial_bytes);
            assert_eq!(
                fs::metadata(&marker_path).unwrap().modified().unwrap(),
                pinned_mtime,
                "dirty edit must preserve .wot-ws/base-rev mtime"
            );
        }

        // `start_change` advances `@` and its parent base revision -> `.wot-ws/base-rev` updates.
        let first_cid = initial_marker.change_id.clone();
        let second_cid =
            crate::ws_sync::start_change(&daemon, &test_user(), "ws", None, "stacked").unwrap();
        let after_start_bytes = fs::read(&marker_path).unwrap();
        assert_ne!(after_start_bytes, initial_bytes);
        let after_start: BaseRevMarker = serde_json::from_slice(&after_start_bytes).unwrap();
        assert_eq!(after_start.change_id, second_cid.to_string());
        assert_ne!(after_start.base_rev, initial_marker.base_rev);
        assert_eq!(after_start.parent_revs.len(), 1);
        assert_eq!(after_start.parent_revs[0], after_start.base_rev);

        // Dirty edits on the stacked change again leave `.wot-ws/base-rev` bytes + mtime unchanged.
        fs::OpenOptions::new()
            .write(true)
            .open(&marker_path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let pinned_mtime2 = fs::metadata(&marker_path).unwrap().modified().unwrap();
        fs::write(ws.join("b.txt"), "stacked edit\n").unwrap();
        assert!(daemon.snapshot_working_copy("ws", &test_user()).unwrap().amended);
        assert_eq!(fs::read(&marker_path).unwrap(), after_start_bytes);
        assert_eq!(
            fs::metadata(&marker_path).unwrap().modified().unwrap(),
            pinned_mtime2
        );

        // `switch_change` back to first change updates `.wot-ws/base-rev` back to original marker.
        crate::ws_sync::switch_change(&daemon, &test_user(), "ws", &first_cid).unwrap();
        let after_switch_bytes = fs::read(&marker_path).unwrap();
        assert_eq!(after_switch_bytes, initial_bytes);
    }

    #[tokio::test]
    async fn repo_config_scratch_paths_are_merged_and_honored_during_snapshot_and_status() {
        let td = tempfile::tempdir().unwrap();
        let daemon = WorkstationDaemon::open(test_config(td.path())).unwrap();
        let ws = td.path().join("ws");
        fs::create_dir_all(ws.join(".wot")).unwrap();
        fs::write(
            ws.join(".wot/config.toml"),
            "[workspace]\nscratch_paths = [\"formal/math/.lake/\", \"target/\"]\n",
        )
        .unwrap();
        fs::create_dir_all(ws.join("formal/math/.lake/build")).unwrap();
        fs::write(ws.join("formal/math/.lake/build/out.olean"), b"scratch artifact").unwrap();
        fs::write(ws.join("src_ok.txt"), b"tracked content\n").unwrap();

        let loaded = load_repo_scratch_paths(&ws);
        assert!(loaded.contains(&"formal/math/.lake/".to_owned()));
        assert_eq!(
            loaded.iter().filter(|p| p.as_str() == "target/").count(),
            1,
            "duplicate scratch_paths must be deduplicated"
        );

        open_plain(&daemon, &ws).await;
        let info = daemon.workspace_info("ws").unwrap();
        assert!(info.scratch_paths.contains(&"formal/math/.lake/".to_owned()));

        let snap = daemon.snapshot_working_copy("ws", &test_user()).unwrap();
        assert!(snap.changed_files.contains(&"src_ok.txt".to_owned()));
        assert!(
            !snap
                .changed_files
                .iter()
                .any(|p| p.starts_with("formal/math/.lake")),
            "custom scratch_paths must be excluded from snapshots: {:?}",
            snap.changed_files
        );

        let st = crate::ws_sync::status_report(&daemon, &test_user(), None, None, "ws")
            .await
            .unwrap();
        assert!(st.files.iter().any(|f| f.path == "src_ok.txt"));
        assert!(
            !st.files
                .iter()
                .any(|f| f.path.starts_with("formal/math/.lake")),
            "custom scratch_paths must be excluded from status_report: {:?}",
            st.files
        );
        assert!(st.warnings.is_empty());

        // Invalid `.wot/config.toml` falls back to DEFAULT_SCRATCH_PATHS AND surfaces a diagnostic warning.
        fs::write(
            ws.join(".wot/config.toml"),
            "[workspace]\nscratch_paths = [\"formal/[unclosed/target/\"]\n",
        )
        .unwrap();
        let (fallback_paths, cfg_warn) = load_repo_scratch_paths_with_warning(&ws);
        assert_eq!(
            fallback_paths,
            wot_derived::owners::default_scratch_paths()
        );
        assert!(
            cfg_warn
                .as_deref()
                .is_some_and(|w| w.contains("invalid .wot/config.toml")),
            "expected warning for invalid glob in .wot/config.toml, got {cfg_warn:?}"
        );
        let warned_st = crate::ws_sync::status_report(&daemon, &test_user(), None, None, "ws")
            .await
            .unwrap();
        assert_eq!(warned_st.warnings.len(), 1);
        assert!(warned_st.warnings[0].contains("invalid .wot/config.toml"));
    }
}
