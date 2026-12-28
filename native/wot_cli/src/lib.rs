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
pub use wot_workstation::{WorkspaceMarker, WorkspaceMarkerMode, read_workspace_marker};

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmounted_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_deny_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symlink_fallbacks: Vec<String>,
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

    /// Format this error as a single structured JSON object for `--json` stderr output.
    #[must_use]
    pub fn to_json_error(&self) -> serde_json::Value {
        let exit_name = match self.exit_code {
            ExitCode::Ok => "ok",
            ExitCode::DomainError => "domain_error",
            ExitCode::CliSyntax => "cli_syntax",
            ExitCode::PermissionDenied => "permission_denied",
            ExitCode::BudgetOrQuota => "budget_or_quota",
            ExitCode::TimeoutOrTransport => "timeout_or_transport",
        };
        let error_name = self
            .wire_code
            .map_or(exit_name, WireErrorCode::as_str);
        let requires_human_stepup = matches!(
            self.wire_code,
            Some(WireErrorCode::HardwareKeyRequired | WireErrorCode::UserSessionRequired)
        );
        serde_json::json!({
            "ok": false,
            "exit_code": self.exit_code.as_u8(),
            "error_name": error_name,
            "wire_code": self.wire_code.map(WireErrorCode::as_str),
            "requires_human_stepup": requires_human_stepup,
            "reason": self.reason,
            "context": self.context,
            "next_cmd": self.next_cmd.trim(),
        })
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_three_part())
    }
}

impl std::error::Error for CliError {}

/// Split an embedded 3-part error string (`reason\n  context...\nRun: <cmd>`) so callers
/// never duplicate `Run:` lines when wrapping errors from `wot_vcs` / `wot_workstation`.
#[must_use]
pub fn split_embedded_three_part(raw_msg: &str) -> (String, Vec<String>, Option<String>) {
    let mut reason = String::new();
    let mut context = Vec::new();
    let mut embedded_next = None;
    for raw_line in raw_msg.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(cmd) = trimmed.strip_prefix("Run:") {
            let cmd = cmd.trim();
            if !cmd.is_empty() {
                embedded_next = Some(cmd.to_owned());
            }
            continue;
        }
        if reason.is_empty() {
            reason = trimmed.to_owned();
        } else {
            context.push(trimmed.to_owned());
        }
    }
    if reason.is_empty() {
        reason = raw_msg.trim().to_owned();
    }
    (reason, context, embedded_next)
}

impl From<WorkstationError> for CliError {
    fn from(err: WorkstationError) -> Self {
        let code = err.wire_code();
        let exit = code.exit_code();
        let msg = err.to_string();
        let (reason, context, embedded_next) = split_embedded_three_part(&msg);
        let next_cmd = embedded_next.unwrap_or_else(|| suggested_next_command(code, &msg));
        Self {
            exit_code: exit,
            wire_code: Some(code),
            reason,
            context,
            next_cmd,
        }
    }
}

impl From<VcsError> for CliError {
    fn from(err: VcsError) -> Self {
        let (reason, context, embedded_next) = split_embedded_three_part(&err.msg);
        let next_cmd = embedded_next.unwrap_or_else(|| suggested_next_command(err.code, &err.msg));
        Self {
            exit_code: err.code.exit_code(),
            wire_code: Some(err.code),
            reason,
            context,
            next_cmd,
        }
    }
}

impl From<wot_merge::MergeError> for CliError {
    fn from(err: wot_merge::MergeError) -> Self {
        let code = err.wire_error_code();
        let msg = err.to_string();
        let (reason, context, embedded_next) = split_embedded_three_part(&msg);
        let next_cmd = embedded_next.unwrap_or_else(|| suggested_next_command(code, &msg));
        Self {
            exit_code: code.exit_code(),
            wire_code: Some(code),
            reason,
            context,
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
                "wot verify --local",
            ),
            ErrorKind::NotFound => Self::from_wire(
                WireErrorCode::NotFound,
                format!("File or path not found: {err}"),
                Vec::new(),
                "wot st",
            ),
            ErrorKind::PermissionDenied => Self::from_wire(
                WireErrorCode::GrantDenied,
                format!("Filesystem permission denied: {err}"),
                Vec::new(),
                "wot auth status",
            ),
            ErrorKind::AlreadyExists => Self::from_wire(
                WireErrorCode::CasMismatch,
                format!("File or path already exists: {err}"),
                Vec::new(),
                "wot st",
            ),
            ErrorKind::TimedOut
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe => Self::from_wire(
                WireErrorCode::BrainUnreachable,
                format!("Transport connection failed: {err}"),
                Vec::new(),
                "wot _daemon",
            ),
            _ => Self::from_wire(
                WireErrorCode::PathInvalid,
                format!("I/O error: {err}"),
                Vec::new(),
                "wot st",
            ),
        }
    }
}

/// Inspect raw process arguments (prior to full Clap subcommand parsing) to determine whether
/// top-level `--json` error output was requested, stopping at `--` and skipping value tokens of
/// value-taking flags so `-m "--json"` or `-- --json` never triggers JSON error mode.
pub fn raw_argv_requests_json<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut iter = args.into_iter();
    let _ = iter.next(); // skip argv[0]
    while let Some(arg) = iter.next() {
        let Some(s) = arg.as_ref().to_str() else {
            continue;
        };
        if s == "--" {
            break;
        }
        if s == "--json" || s == "--json=true" || s == "--json=1" {
            return true;
        }
        if flag_consumes_next_value(s) {
            let _ = iter.next();
        }
    }
    false
}

fn flag_consumes_next_value(flag: &str) -> bool {
    matches!(
        flag,
        "-m" | "--message"
            | "-e"
            | "--regex"
            | "--first-message"
            | "--second-message"
            | "-b"
            | "--body"
            | "-t"
            | "--title"
            | "--desc"
            | "--description"
            | "--reason"
            | "--config"
            | "--ws"
            | "--repo"
            | "--fields"
            | "-r"
            | "--rev"
            | "--revset"
            | "-p"
            | "--path"
            | "--paths"
            | "-s"
            | "--symbol"
            | "-o"
            | "--out"
            | "--file"
            | "--onto"
            | "--from"
            | "--into"
            | "--to"
            | "--compare"
            | "--cursor"
            | "--limit"
            | "--depth"
            | "--detail"
            | "--direction"
            | "--kind"
            | "--role"
            | "-l"
            | "--label"
            | "-a"
            | "--assignee"
            | "-c"
            | "--category"
            | "--origin"
            | "--ssh-key"
            | "--user"
            | "--brain"
            | "--store"
            | "--check"
            | "--prefix"
            | "--restore"
            | "--ingest"
            | "--expected-rev"
            | "--verdict"
            | "--thread"
            | "--line"
            | "--attach"
            | "--upload-id"
            | "--filename"
            | "--path-scope"
            | "--reply-to"
            | "--for"
            | "--grant"
            | "--ttl-secs"
            | "--old-kek-id"
            | "--base"
            | "--budget-tokens"
            | "--plain-ws"
            | "--idle-timeout-secs"
            | "--until"
            | "--owner"
            | "--owner-name"
            | "--owner-email"
            | "--ref"
            | "--at"
            | "--expect"
            | "--object-format"
            | "--start-line"
            | "--end-line"
            | "--hunk"
    )
}

/// Suggest an actionable next command for a [`WireErrorCode`] (§8.3 item 4, §7.4).
#[must_use]
pub fn suggested_next_command(code: WireErrorCode, msg: &str) -> String {
    if msg.contains("wot resolve") {
        return "wot resolve".to_owned();
    }
    if msg.contains("wot undo") {
        return "wot undo".to_owned();
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("fence") || (lower.contains("derived") && lower.contains("timeout")) {
        return "wot inspect --map --refresh".to_owned();
    }
    if lower.contains("locked") || lower.contains("database lock") || lower.contains("store lock") {
        return "wot _daemon".to_owned();
    }
    if lower.contains("both `from` and `to`") || (lower.contains("--from") && lower.contains("--to")) {
        return "wot inspect --impact --from <TARGET> --to <TARGET>".to_owned();
    }
    if lower.contains("depth") && lower.contains("out of bounds") {
        return if lower.contains("map") {
            "wot inspect --map --depth 6".to_owned()
        } else {
            "wot inspect --impact --depth 6".to_owned()
        };
    }
    match code {
        WireErrorCode::BrainUnreachable | WireErrorCode::FrameTooLarge => "wot st".to_owned(),
        WireErrorCode::Unauthenticated => "wot auth login".to_owned(),
        WireErrorCode::HardwareKeyRequired => {
            "wot auth login --ssh-key ~/.ssh/id_ed25519_sk".to_owned()
        }
        WireErrorCode::UserSessionRequired => "env -u WOT_AGENT_TOKEN wot auth status".to_owned(),
        WireErrorCode::GrantDenied | WireErrorCode::AclDenied | WireErrorCode::CapabilityMissing => {
            "wot auth status".to_owned()
        }
        WireErrorCode::AmbiguousPrefix => "wot graph".to_owned(),
        WireErrorCode::CasMismatch | WireErrorCode::MissingObject => "wot sync".to_owned(),
        WireErrorCode::WaitingOnParent => "wot graph".to_owned(),
        WireErrorCode::CheckFailed => "wot check".to_owned(),
        WireErrorCode::OwnersApprovalMissing => "wot review".to_owned(),
        WireErrorCode::Enospc => "wot verify --local".to_owned(),
        WireErrorCode::NotFound => "wot st".to_owned(),
        WireErrorCode::Purged | WireErrorCode::PurgedContentPresent => {
            if msg.contains("recover") {
                "wot recover --list".to_owned()
            } else {
                "wot sync".to_owned()
            }
        }
        WireErrorCode::PathInvalid
        | WireErrorCode::CaseCollision
        | WireErrorCode::WindowsUnsafePath
        | WireErrorCode::SizeLimitExceeded => "wot st".to_owned(),
        _ => "wot st".to_owned(),
    }
}

/// Default config path (`~/.config/wot/workstation.toml`, `%APPDATA%\wot\workstation.toml` on
/// Windows if no `~/.config/wot/workstation.toml` exists, or `WOT_CONFIG`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("WOT_CONFIG").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let dot_cfg = PathBuf::from(home)
                .join(".config")
                .join("wot")
                .join("workstation.toml");
            if dot_cfg.exists() {
                return dot_cfg;
            }
            if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
                return PathBuf::from(appdata).join("wot").join("workstation.toml");
            }
            return dot_cfg;
        }
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(appdata).join("wot").join("workstation.toml");
        }
    }
    #[cfg(not(windows))]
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
    if let Some(uname) = std::env::var_os("WOT_USER_NAME").filter(|v| !v.is_empty()) {
        cfg.user.name = uname.to_string_lossy().into_owned();
    }
    if let Some(uemail) = std::env::var_os("WOT_USER_EMAIL").filter(|v| !v.is_empty()) {
        cfg.user.email = uemail.to_string_lossy().into_owned();
    }
    Ok(cfg)
}

#[derive(Debug, Default)]
struct ExplicitUserFlags {
    user_id: bool,
    name: bool,
    email: bool,
}

fn detect_explicit_user_flags(explicit: Option<&Path>) -> ExplicitUserFlags {
    let mut flags = ExplicitUserFlags {
        user_id: std::env::var_os("WOT_USER_ID").is_some_and(|v| !v.is_empty()),
        name: std::env::var_os("WOT_USER_NAME").is_some_and(|v| !v.is_empty()),
        email: std::env::var_os("WOT_USER_EMAIL").is_some_and(|v| !v.is_empty()),
    };
    let path = explicit.map(Path::to_path_buf).unwrap_or_else(default_config_path);
    if path.is_file()
        && let Ok(raw) = fs::read_to_string(&path)
        && let Ok(val) = toml::from_str::<toml::Value>(&raw)
        && let Some(tbl) = val.get("user").and_then(toml::Value::as_table)
    {
        if tbl.contains_key("user_id") {
            flags.user_id = true;
        }
        if tbl.contains_key("name") {
            flags.name = true;
        }
        if tbl.contains_key("email") {
            flags.email = true;
        }
    }
    flags
}

/// Apply git `[user]` name/email fallback (from `<ws_root>/.git/config` or user `~/.gitconfig`)
/// strictly for `[user]` fields not explicitly set via `workstation.toml` or `WOT_USER_*` env
/// vars. Never reads `/etc/gitconfig` and never spawns `git`.
pub fn apply_git_identity_fallback(
    cfg: &mut WorkstationConfig,
    explicit: Option<&Path>,
    ws_root: Option<&Path>,
) {
    let flags = detect_explicit_user_flags(explicit);
    if flags.user_id && flags.name && flags.email {
        return;
    }
    let (git_name, git_email) = read_git_user_identity(ws_root);
    if !flags.name
        && let Some(n) = git_name
        && !n.is_empty()
    {
        cfg.user.name = n;
    }
    if !flags.email
        && let Some(e) = git_email
        && !e.is_empty()
    {
        if !flags.user_id
            && let Some(local_part) = e.split('@').next()
        {
            let sanitized: String = local_part
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect();
            if !sanitized.is_empty() {
                cfg.user.user_id = sanitized;
            }
        }
        cfg.user.email = e;
    }
}

fn read_small_file_nofollow(path: &Path) -> Option<String> {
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
    let mut f = opts.open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    f.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_git_ini_value(raw: &str) -> String {
    let mut s = String::new();
    let mut in_quotes = false;
    let mut escape = false;
    for ch in raw.chars() {
        if escape {
            match ch {
                'n' => s.push('\n'),
                't' => s.push('\t'),
                other => s.push(other),
            }
            escape = false;
            continue;
        }
        if ch == '\\' {
            escape = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && (ch == '#' || ch == ';') {
            break;
        }
        s.push(ch);
    }
    s.trim().to_owned()
}

fn parse_git_user_from_file(
    path: &Path,
    depth: usize,
    name_out: &mut Option<String>,
    email_out: &mut Option<String>,
) {
    if depth > 3 {
        return;
    }
    let Some(text) = read_small_file_nofollow(path) else {
        return;
    };
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut section = String::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[')
            && let Some(end) = trimmed.find(']')
        {
            section = trimmed[1..end].trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = parse_git_ini_value(v);
            if val.is_empty() {
                continue;
            }
            if section == "user" {
                match key.as_str() {
                    "name" => *name_out = Some(val),
                    "email" => *email_out = Some(val),
                    _ => {}
                }
            } else if section == "include" && key == "path" {
                let inc_path = if let Some(rest) = val.strip_prefix("~/") {
                    std::env::var_os("HOME")
                        .or_else(|| std::env::var_os("USERPROFILE"))
                        .map_or_else(|| PathBuf::from(&val), |h| PathBuf::from(h).join(rest))
                } else {
                    let p = PathBuf::from(&val);
                    if p.is_absolute() {
                        p
                    } else {
                        base_dir.join(p)
                    }
                };
                parse_git_user_from_file(&inc_path, depth + 1, name_out, email_out);
            }
        }
    }
}

/// Pure-Rust `O_NOFOLLOW` reader for git `[user] name` and `email` from user config
/// (`$GIT_CONFIG_GLOBAL`, `$XDG_CONFIG_HOME/git/config`, `$HOME/.gitconfig`) and repo
/// `<ws_root>/.git/config`. Never reads `/etc/gitconfig` and never spawns `git`.
#[must_use]
pub fn read_git_user_identity(ws_root: Option<&Path>) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut email = None;

    if let Some(global_cfg) = std::env::var_os("GIT_CONFIG_GLOBAL").filter(|v| !v.is_empty()) {
        parse_git_user_from_file(Path::new(&global_cfg), 0, &mut name, &mut email);
    } else {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(xdg).join("git").join("config");
            parse_git_user_from_file(&p, 0, &mut name, &mut email);
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            if std::env::var_os("XDG_CONFIG_HOME").is_none_or(|v| v.is_empty()) {
                let xdg_def = PathBuf::from(&home).join(".config").join("git").join("config");
                parse_git_user_from_file(&xdg_def, 0, &mut name, &mut email);
            }
            let dot_cfg = PathBuf::from(home).join(".gitconfig");
            parse_git_user_from_file(&dot_cfg, 0, &mut name, &mut email);
        }
    }

    if let Some(root) = ws_root {
        let git_dir = root.join(".git");
        if fs::symlink_metadata(&git_dir).is_ok_and(|m| m.file_type().is_dir()) {
            parse_git_user_from_file(&git_dir.join("config"), 0, &mut name, &mut email);
        }
    }

    (name, email)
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

/// Write `<ws_root>/.wot-ws/workspace.toml` and `.wot-ws/.gitignore` (`*`) atomically.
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

    // Hide `.wot-ws/` from `git status` when coexisting alongside a Git repo.
    let gitignore_dst = sentinel_dir.join(".gitignore");
    let gitignore_tmp = sentinel_dir.join(".gitignore.tmp");
    fs::write(&gitignore_tmp, "*\n")?;
    fs::rename(&gitignore_tmp, &gitignore_dst)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn partial_user_config_and_git_identity_fallback() {
        let _g = env_lock().lock().unwrap();
        let td = tempfile::tempdir().unwrap();
        let gitconfig = td.path().join(".gitconfig");
        fs::write(
            &gitconfig,
            "[user]\n\tname = Git Name\n\temail = git@example.com\n",
        )
        .unwrap();

        let cfg_file = td.path().join("workstation.toml");
        fs::write(&cfg_file, "[user]\nname = \"Custom Only\"\n").unwrap();
        let mut cfg = WorkstationConfig::from_toml_file(&cfg_file).unwrap();
        assert_eq!(cfg.user.name, "Custom Only");
        assert_eq!(cfg.user.email, "user@example.com");

        let old_name = env::var_os("WOT_USER_NAME");
        let old_email = env::var_os("WOT_USER_EMAIL");
        let old_git_global = env::var_os("GIT_CONFIG_GLOBAL");
        unsafe {
            env::remove_var("WOT_USER_NAME");
            env::remove_var("WOT_USER_EMAIL");
            env::set_var("GIT_CONFIG_GLOBAL", &gitconfig);
        }
        apply_git_identity_fallback(&mut cfg, Some(&cfg_file), None);
        assert_eq!(cfg.user.name, "Custom Only");
        assert_eq!(cfg.user.email, "git@example.com");

        unsafe {
            env::set_var("WOT_USER_NAME", "Env Override");
            env::set_var("WOT_USER_EMAIL", "env@example.com");
        }
        let cfg_env = load_workstation_config(Some(&cfg_file)).unwrap();
        assert_eq!(cfg_env.user.name, "Env Override");
        assert_eq!(cfg_env.user.email, "env@example.com");

        unsafe {
            if let Some(v) = old_name {
                env::set_var("WOT_USER_NAME", v);
            } else {
                env::remove_var("WOT_USER_NAME");
            }
            if let Some(v) = old_email {
                env::set_var("WOT_USER_EMAIL", v);
            } else {
                env::remove_var("WOT_USER_EMAIL");
            }
            if let Some(v) = old_git_global {
                env::set_var("GIT_CONFIG_GLOBAL", v);
            } else {
                env::remove_var("GIT_CONFIG_GLOBAL");
            }
        }
    }

    #[test]
    fn suggested_next_command_never_emits_prose_or_alternatives() {
        let codes = [
            WireErrorCode::BrainUnreachable,
            WireErrorCode::FrameTooLarge,
            WireErrorCode::Unauthenticated,
            WireErrorCode::HardwareKeyRequired,
            WireErrorCode::UserSessionRequired,
            WireErrorCode::GrantDenied,
            WireErrorCode::AclDenied,
            WireErrorCode::CapabilityMissing,
            WireErrorCode::AmbiguousPrefix,
            WireErrorCode::CasMismatch,
            WireErrorCode::WaitingOnParent,
            WireErrorCode::CheckFailed,
            WireErrorCode::OwnersApprovalMissing,
            WireErrorCode::Enospc,
            WireErrorCode::NotFound,
            WireErrorCode::Purged,
            WireErrorCode::PurgedContentPresent,
            WireErrorCode::PathInvalid,
        ];
        for code in codes {
            let cmd = suggested_next_command(code, "generic");
            assert!(
                cmd.starts_with("wot ") || cmd.starts_with("env "),
                "non-command Run hint for {code:?}: {cmd}"
            );
            assert!(
                !cmd.contains("  OR  ") && !cmd.contains("Retry ") && !cmd.contains("Configure "),
                "prose found in Run hint for {code:?}: {cmd}"
            );
        }
        assert_eq!(
            suggested_next_command(WireErrorCode::Purged, "recover target purged"),
            "wot recover --list"
        );
        assert_eq!(
            suggested_next_command(WireErrorCode::BrainUnreachable, "derived index fence timeout"),
            "wot inspect --map --refresh"
        );
        assert_eq!(
            suggested_next_command(WireErrorCode::MissingObject, "sparse workspace unmounted"),
            "wot sync"
        );
        assert_eq!(
            suggested_next_command(WireErrorCode::NotFound, "Database is locked by another process"),
            "wot _daemon"
        );
        assert_eq!(
            suggested_next_command(WireErrorCode::PathInvalid, "depth 7 out of bounds"),
            "wot inspect --impact --depth 6"
        );
        let (r, ctx, next) = split_embedded_three_part(
            "Sparse workspace offline\n  unmounted: apps/\nRun: wot sync",
        );
        assert_eq!(r, "Sparse workspace offline");
        assert_eq!(ctx, vec!["unmounted: apps/"]);
        assert_eq!(next.as_deref(), Some("wot sync"));
    }
}
