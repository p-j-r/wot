//! `wot_cli` — User command line (`wot`), local workstation daemon (`wot _daemon`),
//! standalone plain local mode, and read-only git stand-in (`wot-git-shim`).
//!
//! Plan references: §8.2, §8.3, §9.1, §13, §18.1, §21.3, §22.1, §23, §24.2.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wot_model::{DelegationGrant, PrincipalKind, SENTINEL_WOT_WS, SessionContext};
use wot_proto::{ExitCode, WireErrorCode};
use wot_vcs::VcsError;
use wot_workstation::{WorkstationConfig, WorkstationError, expand_user_path};

pub mod auth;
pub mod commands;
pub mod completions;
pub mod daemon_client;
pub mod editor;
pub mod local_mode;
pub mod manpages;
pub mod overview;
pub mod prompt;
pub mod schema;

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

/// Entry persisted in `<state_dir>/workspaces.json` so `wot _daemon` re-registers workspaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedWorkspaceEntry {
    pub ws_id: String,
    pub repo_id: String,
    pub ws_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse_paths: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scratch_paths: Vec<String>,
    #[serde(default)]
    pub main_seq: u64,
}

/// Plain-English 3-part CLI error with exact §21.3 exit code (`0..=5`) and §8.3 formatting:
/// 1. Plain-English reason
/// 2. `k..z` IDs and paths with origin labels (never `"ours"`/`"theirs"`)
/// 3. Exact command to run next
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub exit_code: ExitCode,
    pub wire_code: Option<WireErrorCode>,
    pub reason: String,
    pub context: Vec<String>,
    pub next_cmd: String,
}

impl CliError {
    /// Construct a new 3-part [`CliError`].
    #[must_use]
    pub fn new(
        exit_code: ExitCode,
        reason: impl Into<String>,
        context: Vec<String>,
        next_cmd: impl Into<String>,
    ) -> Self {
        Self {
            exit_code,
            wire_code: None,
            reason: reason.into(),
            context,
            next_cmd: next_cmd.into(),
        }
    }

    /// Construct a [`CliError`] backed by a §21.2 [`WireErrorCode`].
    #[must_use]
    pub fn from_wire(
        code: WireErrorCode,
        reason: impl Into<String>,
        context: Vec<String>,
        next_cmd: impl Into<String>,
    ) -> Self {
        Self {
            exit_code: code.exit_code(),
            wire_code: Some(code),
            reason: reason.into(),
            context,
            next_cmd: next_cmd.into(),
        }
    }

    /// Construct a syntax error (exit code `2`).
    #[must_use]
    pub fn syntax(reason: impl Into<String>, next_cmd: impl Into<String>) -> Self {
        Self::new(ExitCode::CliSyntax, reason, Vec::new(), next_cmd)
    }

    /// Construct a domain error (exit code `1`).
    #[must_use]
    pub fn domain(
        reason: impl Into<String>,
        context: Vec<String>,
        next_cmd: impl Into<String>,
    ) -> Self {
        Self::new(ExitCode::DomainError, reason, context, next_cmd)
    }

    /// Construct a permission error (exit code `3`).
    #[must_use]
    pub fn permission(
        code: WireErrorCode,
        reason: impl Into<String>,
        context: Vec<String>,
        next_cmd: impl Into<String>,
    ) -> Self {
        Self {
            exit_code: ExitCode::PermissionDenied,
            wire_code: Some(code),
            reason: reason.into(),
            context,
            next_cmd: next_cmd.into(),
        }
    }

    /// Format the 3-part plain-English message (§8.3 item 4).
    #[must_use]
    pub fn format_three_part(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.reason);
        for item in &self.context {
            out.push('\n');
            out.push_str("  ");
            out.push_str(item);
        }
        if !self.next_cmd.trim().is_empty() {
            out.push('\n');
            out.push_str("Run: ");
            out.push_str(self.next_cmd.trim());
        }
        out
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_three_part())
    }
}

impl std::error::Error for CliError {}

impl From<WorkstationError> for CliError {
    fn from(err: WorkstationError) -> Self {
        let code = err.wire_code();
        let exit = code.exit_code();
        let msg = err.to_string();
        let next_cmd = suggested_next_command(code, &msg);
        Self {
            exit_code: exit,
            wire_code: Some(code),
            reason: msg,
            context: Vec::new(),
            next_cmd,
        }
    }
}

impl From<VcsError> for CliError {
    fn from(err: VcsError) -> Self {
        let next_cmd = suggested_next_command(err.code, &err.msg);
        Self {
            exit_code: err.code.exit_code(),
            wire_code: Some(err.code),
            reason: err.msg,
            context: Vec::new(),
            next_cmd,
        }
    }
}

impl From<wot_merge::MergeError> for CliError {
    fn from(err: wot_merge::MergeError) -> Self {
        let code = err.wire_error_code();
        let msg = err.to_string();
        let next_cmd = suggested_next_command(code, &msg);
        Self {
            exit_code: code.exit_code(),
            wire_code: Some(code),
            reason: msg,
            context: Vec::new(),
            next_cmd,
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(err: std::io::Error) -> Self {
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::StorageFull => Self::from_wire(
                WireErrorCode::Enospc,
                format!("Disk space or storage quota exhausted: {err}"),
                Vec::new(),
                "Free disk space and retry your command.",
            ),
            ErrorKind::PermissionDenied => Self::from_wire(
                WireErrorCode::AclDenied,
                format!("Filesystem permission denied: {err}"),
                Vec::new(),
                "Check file permissions or run 'wot auth status'.",
            ),
            ErrorKind::TimedOut | ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => {
                Self::from_wire(
                    WireErrorCode::BrainUnreachable,
                    format!("Transport connection failed: {err}"),
                    Vec::new(),
                    "wot _daemon",
                )
            }
            _ => Self::domain(
                format!("I/O error: {err}"),
                Vec::new(),
                "wot st",
            ),
        }
    }
}

/// Suggest an actionable next command for a [`WireErrorCode`] (§8.3 item 4).
#[must_use]
pub fn suggested_next_command(code: WireErrorCode, msg: &str) -> String {
    if msg.contains("wot resolve") {
        return "wot resolve".to_owned();
    }
    if msg.contains("wot undo") {
        return "wot undo".to_owned();
    }
    match code {
        WireErrorCode::BrainUnreachable | WireErrorCode::FrameTooLarge => {
            "Retry once connected (e.g. 'wot sync'), or run 'wot _daemon' / 'wot --plain'.".to_owned()
        }
        WireErrorCode::Unauthenticated => "wot auth login".to_owned(),
        WireErrorCode::HardwareKeyRequired => {
            "wot auth login --ssh-key ~/.ssh/id_ed25519_sk".to_owned()
        }
        WireErrorCode::UserSessionRequired => {
            "Run this owner command from your own workstation shell (without EH_TOKEN).".to_owned()
        }
        WireErrorCode::GrantDenied | WireErrorCode::AclDenied | WireErrorCode::CapabilityMissing => {
            "wot auth status".to_owned()
        }
        WireErrorCode::AmbiguousPrefix => "wot graph".to_owned(),
        WireErrorCode::CasMismatch => "wot sync".to_owned(),
        WireErrorCode::WaitingOnParent => "wot graph".to_owned(),
        WireErrorCode::CheckFailed => "wot check".to_owned(),
        WireErrorCode::OwnersApprovalMissing => "wot review".to_owned(),
        WireErrorCode::Enospc => "Free disk space and retry your command.".to_owned(),
        WireErrorCode::NotFound => "wot st".to_owned(),
        WireErrorCode::Purged | WireErrorCode::PurgedContentPresent => "wot sync".to_owned(),
        WireErrorCode::PathInvalid
        | WireErrorCode::CaseCollision
        | WireErrorCode::WindowsUnsafePath
        | WireErrorCode::SizeLimitExceeded => "wot st".to_owned(),
        _ => "wot st".to_owned(),
    }
}

/// Default config path (`~/.config/wot/workstation.toml` or `WOT_CONFIG`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("WOT_CONFIG").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(home)
            .join(".config")
            .join("wot")
            .join("workstation.toml");
    }
    PathBuf::from("workstation.toml")
}

/// Load [`WorkstationConfig`] from explicit path, `WOT_CONFIG`, or `~/.config/wot/workstation.toml`.
pub fn load_workstation_config(explicit: Option<&Path>) -> Result<WorkstationConfig, CliError> {
    let mut cfg = if let Some(p) = explicit {
        if !p.exists() {
            return Err(CliError::syntax(
                format!("Config file not found: {}", p.display()),
                "wot --config ~/.config/wot/workstation.toml st",
            ));
        }
        WorkstationConfig::from_toml_file(p)?
    } else {
        let p = default_config_path();
        if p.exists() {
            WorkstationConfig::from_toml_file(&p)?
        } else {
            WorkstationConfig::default()
        }
    };

    if let Some(store_override) =
        std::env::var_os("WOT_LOCAL_STORE_DIR").filter(|v| !v.is_empty())
    {
        cfg.workstation.local_store_dir = store_override.to_string_lossy().into_owned();
    } else if let Some(state_override) =
        std::env::var_os("WOT_STATE_DIR").filter(|v| !v.is_empty())
    {
        cfg.workstation.local_store_dir = PathBuf::from(state_override)
            .join("local_store")
            .to_string_lossy()
            .into_owned();
    }
    if let Some(brain_override) = std::env::var_os("WOT_BRAIN_ADDR").filter(|v| !v.is_empty()) {
        cfg.workstation.brain_addr = Some(brain_override.to_string_lossy().into_owned());
    }
    if let Some(pk) = std::env::var_os("WOT_BRAIN_PUBKEY").filter(|v| !v.is_empty()) {
        cfg.user.brain_ed25519_pubkey = pk.to_string_lossy().into_owned();
    }
    if let Some(uid) = std::env::var_os("WOT_USER_ID").filter(|v| !v.is_empty()) {
        cfg.user.user_id = uid.to_string_lossy().into_owned();
    }
    Ok(cfg)
}

/// Walk upward from `start` to locate `<ws_root>/.wot-ws/workspace.toml`.
#[must_use]
pub fn find_workspace_root(start: &Path) -> Option<(PathBuf, WorkspaceMarker)> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        let marker_path = cur.join(SENTINEL_WOT_WS).join("workspace.toml");
        if marker_path.is_file()
            && let Ok(text) = fs::read_to_string(&marker_path)
            && let Ok(marker) = toml::from_str::<WorkspaceMarker>(&text)
        {
            return Some((cur, marker));
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// Write `<ws_root>/.wot-ws/workspace.toml` atomically.
pub fn write_workspace_marker(ws_root: &Path, marker: &WorkspaceMarker) -> Result<(), CliError> {
    let sentinel_dir = ws_root.join(SENTINEL_WOT_WS);
    fs::create_dir_all(&sentinel_dir)?;
    let dst = sentinel_dir.join("workspace.toml");
    let tmp = sentinel_dir.join("workspace.toml.tmp");
    let body = toml::to_string_pretty(marker).map_err(|e| {
        CliError::domain(
            format!("failed to serialize workspace marker: {e}"),
            vec![dst.display().to_string()],
            "wot st",
        )
    })?;
    fs::write(&tmp, body)?;
    fs::rename(&tmp, &dst)?;
    Ok(())
}

/// Path to persisted workspace registry (`<state_dir>/workspaces.json`).
#[must_use]
pub fn workspace_registry_path(cfg: &WorkstationConfig) -> PathBuf {
    cfg.state_dir().join("workspaces.json")
}

/// Load persisted workspace registrations.
pub fn load_workspace_registry(cfg: &WorkstationConfig) -> Vec<PersistedWorkspaceEntry> {
    let p = workspace_registry_path(cfg);
    let Ok(text) = fs::read_to_string(&p) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Save/upsert a workspace entry in `<state_dir>/workspaces.json`.
pub fn upsert_workspace_registry(
    cfg: &WorkstationConfig,
    entry: PersistedWorkspaceEntry,
) -> Result<(), CliError> {
    let mut list = load_workspace_registry(cfg);
    if let Some(existing) = list.iter_mut().find(|e| e.ws_id == entry.ws_id) {
        *existing = entry;
    } else {
        list.push(entry);
    }
    let p = workspace_registry_path(cfg);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = p.with_extension("json.tmp");
    let encoded = serde_json::to_string_pretty(&list).map_err(|e| {
        CliError::domain(
            format!("failed to serialize workspace registry: {e}"),
            Vec::new(),
            "wot st",
        )
    })?;
    fs::write(&tmp, encoded)?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

/// Build a [`SessionContext`] from workstation config and optional stored session.
#[must_use]
pub fn build_caller_session(
    cfg: &WorkstationConfig,
    stored: Option<&auth::StoredSession>,
) -> SessionContext {
    let (user_id, hw_flags, login_ns) = match stored {
        Some(s) => (s.user_id.clone(), s.hw_flags, s.login_ns),
        None => (cfg.user.user_id.clone(), 0, 1),
    };
    let fp = stored
        .and_then(|s| <[u8; 32]>::try_from(hex::decode(&s.key_fp_hex).ok()?.as_slice()).ok())
        .unwrap_or([1u8; 32]);
    SessionContext {
        principal_kind: PrincipalKind::User,
        user_id,
        user_name: cfg.user.name.clone(),
        user_email: cfg.user.email.clone(),
        via: Vec::new(),
        grant: DelegationGrant::full_user_grant(),
        expires_ns: i64::MAX,
        revoked: false,
        login_key_fp: fp,
        login_ns,
        hw_flags,
    }
}

/// Expand user path helper re-exported cleanly for CLI internals.
#[must_use]
pub fn resolve_user_path(raw: &str) -> PathBuf {
    expand_user_path(raw)
}
