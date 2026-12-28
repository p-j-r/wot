//! `wot_workstation` — User workstation daemon (`wot _daemon`), local store & CoW/plain
//! checkout management, `local_ops` undo/redo journal, `notify` dirty-hint watcher, local IPC
//! (`ws_daemon.sock` / `scm.sock` / Windows named pipes), `GRVBNDL1` bundles, TLS 1.3 brain
//! client (`tokio-rustls` pinned to `brain_ed25519_pubkey`), and `scm-server`.
//!
//! Plan references: §4.1–4.4, §5.1–5.3, §8.1–8.3, §9.1–9.2, §13, §15, §16, §17 (Q11, Q12),
//! §20.1, §21.2, §22.1, §22.2 item 3, §23 (G2, G4b), §24.2.
//!
//! Invariants enforced here:
//! * Strictly `WorkspaceMode::UserWorkstation`: **never** enforces a `16 GiB` hard `killpg`.
//! * **No** `exec_signing_key` or result-signing capability.
//! * **No** shared `action_cache` or `sccache` write access.
//! * Single-writer `local_store` (`FjallPackStore`) accessed only through `wot _daemon`.
//! * Never creates hardlinks; never overwrites open conflict markers; never uses git verbs or
//!   `"ours"`/`"theirs"` labels.

use std::fmt;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wot_cache_mount::CacheMountError;
use wot_merge::MergeError;
use wot_model::{CborError, ObjectError, PathValidationError};
use wot_proto::{BaoError, DigestError, FrameError, WireError, WireErrorCode};
use wot_revset::RevsetError;
use wot_store::StoreError;
use wot_vcs::VcsError;

pub mod bundle;
pub mod checkpoints;
pub mod daemon;
pub mod ipc;
pub mod local_ops;
pub mod scm_server;
pub mod watcher;
pub mod ws_sync;

pub use bundle::{
    BundleCreateReport, BundleImportReport, create_bundle_file, create_bundle_file_with_opts,
    create_bundle_from_revset, create_bundle_from_revset_with_ctx,
    create_bundle_from_revset_with_opts, import_bundle_file, import_bundle_file_with_opts,
};
pub use checkpoints::{
    CheckpointDetail, CheckpointDiffEntry, CheckpointMeta, CheckpointRestoreReport,
    CheckpointTreeItem, checkpoint_create, checkpoint_delete, checkpoint_list,
    checkpoint_restore, checkpoint_show, validate_checkpoint_name,
};
pub use daemon::{
    BaseRevMarker, PROMPT_MAGIC, PersistedWorkspaceRuntime, PromptStatus, ShimState,
    ShimStatusEntry, WorkspaceMarker, WorkspaceMarkerMode, WorkspaceRegistration,
    WorkstationDaemon, check_agent_write_path, load_repo_scratch_paths,
    load_repo_scratch_paths_with_warning, persist_workspace_runtime,
    protected_matcher_for_repo, read_persisted_workspace_runtime, read_prompt_status,
    read_workspace_marker, resolve_agent_session, resolve_agent_session_from_store,
    scan_existing_base_entries, write_base_rev_if_changed, write_prompt_status, write_shim_state,
};
pub use ipc::{
    ActivityGuard, ActivityTracker, IpcClient, IpcEndpoint, IpcPayloadHandler, IpcReplyFrame,
    IpcServer, IpcServerHandle, PeerIdentity, generate_and_write_cookie, is_endpoint_reachable,
    read_cookie_file,
};
#[cfg(windows)]
pub use ipc::spawn_detached_no_inherit;
pub use local_ops::{
    ChangeSnapshotState, LocalOpEntry, LocalOpRow, LocalRestoreOutcome, UndoRedoDryRunReport,
    WsStateRecord, WsStateSnapshot, apply_redo, apply_redo_with_live, apply_restore,
    apply_restore_with_live, apply_undo, apply_undo_with_live, collect_all_local_ops_roots,
    expected_snapshot_at_cursor, list_history, read_active_op_seq, read_cursor_snapshot,
    read_ws_state, record_op, snapshots_differ, write_cursor_snapshot, write_ws_state,
};
pub use scm_server::{
    BlameLineInfo, DiffHunk, HunkDiffReport, RadarWarning, RevertFileReport, RevertHunkReport,
    ScmChangedFile, ScmServer, ScmStatusReport, handle_scm_op, scm_blame, scm_blame_at,
    scm_describe, scm_hunk_diff, scm_revert_file, scm_revert_hunk, scm_status,
};
pub use watcher::{DirtyHintBatch, WorkspaceLockRegistry, WorkspaceWatcher, WsLock, WsLockGuard};
pub use ws_sync::{
    LoopbackBrainClient, OpenWorkspaceMode, OpenWorkspaceRequest, OpenWorkspaceReport,
    RecoverApplyReport, RecoverCandidate, RemoteBrain, StatusFileEntry, SyncDryRunReport,
    SyncReport, SyncRequest, TlsBrainClient, TlsBrainServer, WorkstationStatusReport,
    drop_change_with_brain, drop_change_with_opts, list_conflict_items, list_split_items,
    open_workspace_plain, plan_affected_local, preview_redo_workspace,
    preview_restore_workspace_history, preview_undo_workspace, recover_list, recover_revision,
    resolve_ref_for_ws, split_change_with_contents, sync_workspace_with_opts,
};

/// Boxed `Send` future for async [`RemoteBrain`] trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Workstation crate result alias.
pub type Result<T> = std::result::Result<T, WorkstationError>;

/// Errors returned by `wot_workstation`.
#[derive(Debug, Error)]
pub enum WorkstationError {
    /// Brain is unreachable (`WireErrorCode::BrainUnreachable`). No offline queue is maintained.
    #[error("brain unreachable: {0}")]
    BrainUnreachable(String),

    /// VCS engine error with §21.2 wire error code.
    #[error("{0}")]
    Vcs(#[from] VcsError),

    /// Storage backend error.
    #[error("local store error: {0}")]
    Store(#[from] StoreError),

    /// Cache / CoW materialization error.
    #[error("cache/mount error: {0}")]
    CacheMount(#[from] CacheMountError),

    /// Merge / conflict resolution error.
    #[error("merge error: {0}")]
    Merge(#[from] MergeError),

    /// Revset evaluation error.
    #[error("revset error: {0}")]
    Revset(#[from] RevsetError),

    /// Local IPC / authentication error.
    #[error("ipc error ({code:?}): {msg}")]
    Ipc { code: WireErrorCode, msg: String },

    /// Wire framing error.
    #[error("wire frame error: {0}")]
    Frame(#[from] FrameError),

    /// TLS / certificate pinning error.
    #[error("tls error: {0}")]
    Tls(String),

    /// Configuration error.
    #[error("workstation config error: {0}")]
    Config(String),

    /// CBOR / model / path validation error.
    #[error("model/path error: {0}")]
    Model(String),

    /// Domain or state error with a wire error code and actionable hint.
    #[error("{msg}")]
    Domain { code: WireErrorCode, msg: String },

    /// Filesystem I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl WorkstationError {
    /// Construct a `BrainUnreachable` error with a plain-English retry hint (§5.2, §8.3).
    #[must_use]
    pub fn brain_unreachable(action: &str, detail: &str) -> Self {
        Self::BrainUnreachable(format!(
            "Cannot reach the Wot brain to run '{action}' ({detail}). Retry once connected — your local changes stay safe in local_store."
        ))
    }

    /// Construct a domain error with explicit wire code and actionable message.
    #[must_use]
    pub fn domain(code: WireErrorCode, msg: impl Into<String>) -> Self {
        Self::Domain {
            code,
            msg: msg.into(),
        }
    }

    /// Map to §21.2 `WireErrorCode`.
    #[must_use]
    pub fn wire_code(&self) -> WireErrorCode {
        match self {
            Self::BrainUnreachable(_) => WireErrorCode::BrainUnreachable,
            Self::Vcs(e) => e.code,
            Self::Store(e) => e.wire_error_code(),
            Self::CacheMount(e) => e.wire_code(),
            Self::Merge(e) => e.wire_error_code(),
            Self::Revset(e) => e.wire_error_code(),
            Self::Ipc { code, .. } | Self::Domain { code, .. } => *code,
            Self::Frame(f) => f.to_wire_error().code,
            Self::Tls(_) => WireErrorCode::Unauthenticated,
            Self::Config(_) | Self::Model(_) => WireErrorCode::PathInvalid,
            Self::Io(e) => match e.kind() {
                std::io::ErrorKind::StorageFull => WireErrorCode::Enospc,
                std::io::ErrorKind::NotFound => WireErrorCode::NotFound,
                std::io::ErrorKind::PermissionDenied => WireErrorCode::GrantDenied,
                std::io::ErrorKind::AlreadyExists => WireErrorCode::CasMismatch,
                std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe => WireErrorCode::BrainUnreachable,
                _ => WireErrorCode::PathInvalid,
            },
        }
    }

    /// Convert to wire error envelope payload.
    #[must_use]
    pub fn to_wire(&self) -> WireError {
        WireError::new(self.wire_code(), self.to_string())
    }
}

impl From<CborError> for WorkstationError {
    fn from(e: CborError) -> Self {
        Self::Model(e.to_string())
    }
}

impl From<ObjectError> for WorkstationError {
    fn from(e: ObjectError) -> Self {
        Self::Model(e.to_string())
    }
}

impl From<PathValidationError> for WorkstationError {
    fn from(e: PathValidationError) -> Self {
        Self::Domain {
            code: e.wire_error_code(),
            msg: e.to_string(),
        }
    }
}

impl From<serde_json::Error> for WorkstationError {
    fn from(e: serde_json::Error) -> Self {
        Self::Model(e.to_string())
    }
}

impl From<BaoError> for WorkstationError {
    fn from(e: BaoError) -> Self {
        Self::Ipc {
            code: WireErrorCode::BrainUnreachable,
            msg: e.to_string(),
        }
    }
}

impl From<DigestError> for WorkstationError {
    fn from(e: DigestError) -> Self {
        Self::Model(e.to_string())
    }
}

// ─────────────────────────────── workstation.toml (§22.1) ───────────────────────────────

/// `[user]` section of `~/.config/wot/workstation.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSection {
    #[serde(default = "default_user_id")]
    pub user_id: String,
    #[serde(default = "default_user_name")]
    pub name: String,
    #[serde(default = "default_user_email")]
    pub email: String,
    #[serde(default = "default_login_key_path")]
    pub login_key_path: String,
    #[serde(default)]
    pub brain_ed25519_pubkey: String,
}

fn default_user_id() -> String {
    "user".to_owned()
}
fn default_user_name() -> String {
    "Wot User".to_owned()
}
fn default_user_email() -> String {
    "user@example.com".to_owned()
}
fn default_login_key_path() -> String {
    "~/.ssh/id_ed25519".to_owned()
}

impl Default for UserSection {
    fn default() -> Self {
        Self {
            user_id: default_user_id(),
            name: default_user_name(),
            email: default_user_email(),
            login_key_path: default_login_key_path(),
            brain_ed25519_pubkey: String::new(),
        }
    }
}

/// Open mode in `workstation.toml` (`"local_full"` | `"sparse"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigOpenMode {
    #[default]
    LocalFull,
    Sparse,
}

/// `[workstation]` section of `~/.config/wot/workstation.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkstationSection {
    #[serde(default)]
    pub open_mode: ConfigOpenMode,
    #[serde(default = "default_true")]
    pub change_notify_hint: bool,
    #[serde(default = "default_local_store_dir_str")]
    pub local_store_dir: String,
    #[serde(default = "default_local_pack_cache_max_bytes")]
    pub local_pack_cache_max_bytes: u64,
    #[serde(default)]
    pub brain_addr: Option<String>,
}

const fn default_true() -> bool {
    true
}

const fn default_local_pack_cache_max_bytes() -> u64 {
    21_474_836_480 // 20 GiB
}

fn default_local_store_dir_str() -> String {
    if cfg!(windows) {
        "%LOCALAPPDATA%\\wot\\local_store".to_owned()
    } else {
        "~/.local/state/wot/local_store".to_owned()
    }
}

impl Default for WorkstationSection {
    fn default() -> Self {
        Self {
            open_mode: ConfigOpenMode::LocalFull,
            change_notify_hint: true,
            local_store_dir: default_local_store_dir_str(),
            local_pack_cache_max_bytes: default_local_pack_cache_max_bytes(),
            brain_addr: None,
        }
    }
}

/// Validated `[ui].color` terminal color output mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiColorMode {
    #[default]
    Auto,
    Always,
    Never,
}

impl UiColorMode {
    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" | "true" | "on" | "yes" => Ok(Self::Always),
            "never" | "false" | "off" | "no" | "none" => Ok(Self::Never),
            other => Err(WorkstationError::Config(format!(
                "invalid `ui.color` `{other}`, expected `auto`, `always`, or `never`"
            ))),
        }
    }

    #[must_use]
    pub const fn should_colorize(self, stdout_is_tty: bool, no_color_env: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => stdout_is_tty && !no_color_env,
        }
    }
}

/// Validated `[ui].diff_algorithm` unified diff engine selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiDiffAlgorithm {
    #[default]
    Histogram,
    Patience,
    Myers,
    Lcs,
}

impl UiDiffAlgorithm {
    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "histogram" => Ok(Self::Histogram),
            "patience" => Ok(Self::Patience),
            "myers" => Ok(Self::Myers),
            "lcs" => Ok(Self::Lcs),
            other => Err(WorkstationError::Config(format!(
                "invalid `ui.diff_algorithm` `{other}`, expected `histogram`, `patience`, `myers`, or `lcs`"
            ))),
        }
    }

    #[must_use]
    pub const fn to_similar(self) -> similar::Algorithm {
        match self {
            Self::Histogram | Self::Patience => similar::Algorithm::Patience,
            Self::Myers => similar::Algorithm::Myers,
            Self::Lcs => similar::Algorithm::Lcs,
        }
    }
}

/// `[ui]` section of `~/.config/wot/workstation.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSection {
    #[serde(default = "default_editor")]
    pub editor: String,
    #[serde(default = "default_pager")]
    pub pager: String,
    #[serde(default = "default_merge_tool")]
    pub merge_tool: String,
    #[serde(default = "default_diff_algorithm")]
    pub diff_algorithm: String,
    #[serde(default = "default_short_prefix_min")]
    pub short_change_prefix_min: usize,
    #[serde(default = "default_color")]
    pub color: String,
}

fn default_editor() -> String {
    "$EDITOR".to_owned()
}
fn default_pager() -> String {
    "less -FRX".to_owned()
}
fn default_merge_tool() -> String {
    "builtin_tui".to_owned()
}
fn default_diff_algorithm() -> String {
    "histogram".to_owned()
}
const fn default_short_prefix_min() -> usize {
    4
}
fn default_color() -> String {
    "auto".to_owned()
}

impl Default for UiSection {
    fn default() -> Self {
        Self {
            editor: default_editor(),
            pager: default_pager(),
            merge_tool: default_merge_tool(),
            diff_algorithm: default_diff_algorithm(),
            short_change_prefix_min: default_short_prefix_min(),
            color: default_color(),
        }
    }
}

impl UiSection {
    /// Parse and validate `self.color`.
    pub fn color_mode(&self) -> Result<UiColorMode> {
        UiColorMode::parse_str(&self.color)
    }

    /// Evaluate whether ANSI colors should be emitted given `stdout_is_tty` and `NO_COLOR`.
    pub fn should_use_color(&self, stdout_is_tty: bool, no_color_env: bool) -> Result<bool> {
        Ok(self
            .color_mode()?
            .should_colorize(stdout_is_tty, no_color_env))
    }

    /// Parse and validate `self.diff_algorithm`.
    pub fn parsed_diff_algorithm(&self) -> Result<UiDiffAlgorithm> {
        UiDiffAlgorithm::parse_str(&self.diff_algorithm)
    }

    /// Resolve `self.diff_algorithm` to a `similar::Algorithm`.
    pub fn similar_algorithm(&self) -> Result<similar::Algorithm> {
        Ok(self.parsed_diff_algorithm()?.to_similar())
    }

    /// Validate `self.pager` and split into `(program, args)` (`None` when paging is disabled via
    /// `""`, `"none"`, `"off"`, `"false"`, or `"cat"`).
    pub fn parsed_pager_argv(&self) -> Result<Option<Vec<String>>> {
        if self
            .pager
            .chars()
            .any(|c| c.is_control() && c != '\t')
        {
            return Err(WorkstationError::Config(
                "`ui.pager` must not contain control characters or newlines".to_owned(),
            ));
        }
        let trimmed = self.pager.trim();
        if trimmed.is_empty()
            || matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "none" | "off" | "false" | "cat"
            )
        {
            return Ok(None);
        }
        let parts: Vec<String> = trimmed.split_whitespace().map(str::to_owned).collect();
        Ok((!parts.is_empty()).then_some(parts))
    }

    /// Validate all `[ui]` configuration fields (`color`, `diff_algorithm`, `pager`,
    /// `short_change_prefix_min`).
    pub fn validate(&self) -> Result<()> {
        let _ = self.color_mode()?;
        let _ = self.parsed_diff_algorithm()?;
        let _ = self.parsed_pager_argv()?;
        if self.short_change_prefix_min == 0 || self.short_change_prefix_min > 32 {
            return Err(WorkstationError::Config(format!(
                "`ui.short_change_prefix_min` must be in 1..=32, got {}",
                self.short_change_prefix_min
            )));
        }
        Ok(())
    }
}

/// Complete `~/.config/wot/workstation.toml` configuration (§22.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkstationConfig {
    #[serde(default)]
    pub user: UserSection,
    #[serde(default)]
    pub workstation: WorkstationSection,
    #[serde(default)]
    pub ui: UiSection,
}

impl WorkstationConfig {
    /// Parse and validate a `workstation.toml` string.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).map_err(|e| WorkstationError::Config(e.to_string()))?;
        cfg.ui.validate()?;
        Ok(cfg)
    }

    /// Load `workstation.toml` from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|e| WorkstationError::Config(format!("{}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Expand `~` or `%LOCALAPPDATA%` in `local_store_dir`.
    #[must_use]
    pub fn resolved_local_store_dir(&self) -> PathBuf {
        expand_user_path(&self.workstation.local_store_dir)
    }

    /// Base state directory (parent of `local_store_dir`, e.g. `~/.local/state/wot`).
    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        let store = self.resolved_local_store_dir();
        store
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| store.join("state"))
    }

    /// `prompts/` directory holding `prompts/<ws_id>.bin`.
    #[must_use]
    pub fn prompts_dir(&self) -> PathBuf {
        self.state_dir().join("prompts")
    }

    /// `cache/` directory for `wot_cache_mount::ObjectCache`.
    #[must_use]
    pub fn cache_dir(&self) -> PathBuf {
        self.state_dir().join("cache")
    }

    /// `staging/` directory for `wot_cache_mount::ObjectCache`.
    #[must_use]
    pub fn staging_dir(&self) -> PathBuf {
        self.state_dir().join("staging")
    }

    /// Path to `ws_daemon.sock` (or pipe name on Windows).
    #[must_use]
    pub fn daemon_endpoint(&self) -> IpcEndpoint {
        IpcEndpoint::for_daemon(&self.state_dir(), &self.user.user_id)
    }

    /// Path to `scm.sock` (or pipe name on Windows).
    #[must_use]
    pub fn scm_endpoint(&self) -> IpcEndpoint {
        IpcEndpoint::for_scm(&self.state_dir(), &self.user.user_id)
    }

    /// Path to the local IPC cookie file (`0600`).
    #[must_use]
    pub fn cookie_path(&self) -> PathBuf {
        self.state_dir().join("daemon.cookie")
    }

    /// Parse `user.brain_ed25519_pubkey` (64-char hex or base64).
    pub fn pinned_brain_pubkey(&self) -> Result<[u8; 32]> {
        parse_ed25519_pubkey(&self.user.brain_ed25519_pubkey)
    }
}

/// Expand leading `~/`/`~\` or `%LOCALAPPDATA%` / `%APPDATA%` / `%USERPROFILE%` in a config path.
#[must_use]
pub fn expand_user_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        return PathBuf::from(home).join(rest);
    }
    if let Some(rest) = raw
        .strip_prefix("%LOCALAPPDATA%\\")
        .or_else(|| raw.strip_prefix("%LOCALAPPDATA%/"))
        && let Some(dir) = std::env::var_os("LOCALAPPDATA")
    {
        return PathBuf::from(dir).join(rest);
    }
    if let Some(rest) = raw
        .strip_prefix("%APPDATA%\\")
        .or_else(|| raw.strip_prefix("%APPDATA%/"))
        && let Some(dir) = std::env::var_os("APPDATA")
    {
        return PathBuf::from(dir).join(rest);
    }
    if let Some(rest) = raw
        .strip_prefix("%USERPROFILE%\\")
        .or_else(|| raw.strip_prefix("%USERPROFILE%/"))
        && let Some(dir) = std::env::var_os("USERPROFILE")
    {
        return PathBuf::from(dir).join(rest);
    }
    PathBuf::from(raw)
}

/// Parse a 32-byte Ed25519 public key from 64 hex chars or standard base64.
pub fn parse_ed25519_pubkey(s: &str) -> Result<[u8; 32]> {
    use base64::Engine as _;
    let t = s.trim();
    if t.is_empty() {
        return Err(WorkstationError::Config(
            "brain_ed25519_pubkey is empty".into(),
        ));
    }
    if let Ok(raw) = hex::decode(t)
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        ed25519_dalek::VerifyingKey::from_bytes(&arr)
            .map_err(|e| WorkstationError::Config(format!("invalid ed25519 pubkey: {e}")))?;
        return Ok(arr);
    }
    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(t)
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        ed25519_dalek::VerifyingKey::from_bytes(&arr)
            .map_err(|e| WorkstationError::Config(format!("invalid ed25519 pubkey: {e}")))?;
        return Ok(arr);
    }
    Err(WorkstationError::Config(
        "expected 64-char hex or base64 32-byte Ed25519 public key".into(),
    ))
}

/// Current wall-clock nanoseconds since Unix epoch.
#[must_use]
pub fn now_ns() -> i64 {
    wot_cache_mount::now_ns()
}

impl fmt::Display for ConfigOpenMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalFull => f.write_str("local_full"),
            Self::Sparse => f.write_str("sparse"),
        }
    }
}

#[cfg(test)]
mod config_ui_tests {
    use super::*;

    #[test]
    fn workstation_config_validates_ui_pager_diff_algorithm_and_color() {
        let example = include_str!("../../../config/workstation.toml.example");
        let parsed = WorkstationConfig::from_toml_str(example).expect("example workstation.toml");
        assert_eq!(parsed.ui.color_mode().unwrap(), UiColorMode::Auto);
        assert!(parsed.ui.should_use_color(true, false).unwrap());
        assert!(!parsed.ui.should_use_color(true, true).unwrap());
        assert!(!parsed.ui.should_use_color(false, false).unwrap());
        assert_eq!(
            parsed.ui.parsed_diff_algorithm().unwrap(),
            UiDiffAlgorithm::Histogram
        );
        assert_eq!(
            parsed.ui.similar_algorithm().unwrap(),
            similar::Algorithm::Patience
        );
        assert_eq!(
            parsed.ui.parsed_pager_argv().unwrap(),
            Some(vec!["less".to_owned(), "-FRX".to_owned()])
        );

        let custom = WorkstationConfig::from_toml_str(
            r#"
[ui]
pager = "none"
diff_algorithm = "myers"
color = "always"
"#,
        )
        .expect("valid custom ui");
        assert_eq!(custom.ui.parsed_pager_argv().unwrap(), None);
        assert_eq!(
            custom.ui.similar_algorithm().unwrap(),
            similar::Algorithm::Myers
        );
        assert!(custom.ui.should_use_color(false, true).unwrap());

        assert!(WorkstationConfig::from_toml_str("[ui]\ncolor = \"rainbow\"\n").is_err());
        assert!(WorkstationConfig::from_toml_str("[ui]\ndiff_algorithm = \"bogus\"\n").is_err());
        assert!(WorkstationConfig::from_toml_str("[ui]\npager = \"less\\nrm\"\n").is_err());
    }

    #[test]
    fn load_repo_workspace_hints_exposes_warm_seed_disk_budget_and_default_scratch_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let wot_dir = tmp.path().join(".wot");
        fs::create_dir_all(&wot_dir).expect("mkdir .wot");
        fs::write(
            wot_dir.join("config.toml"),
            r#"
[workspace]
scratch_paths = ["bazel-out/"]
warm_seed = "cargo build --workspace"
disk_budget = "24GiB"

[checks]
landing_mode = "train"
registry_allowlist = ["https://crates.io"]
"#,
        )
        .expect("write .wot/config.toml");

        let hints = crate::daemon::load_repo_workspace_hints(tmp.path());
        assert!(hints.warning.is_none());
        assert_eq!(
            hints.warm_seed.as_deref(),
            Some("cargo build --workspace")
        );
        assert_eq!(hints.disk_budget.as_deref(), Some("24GiB"));
        assert_eq!(hints.disk_budget_bytes, Some(24 * 1024 * 1024 * 1024));
        assert_eq!(hints.landing_mode, "train");
        assert_eq!(hints.registry_allowlist, vec!["https://crates.io".to_owned()]);
        assert!(hints.scratch_paths.contains(&"target/".to_owned()));
        assert!(hints.scratch_paths.contains(&"bazel-out/".to_owned()));
    }
}
