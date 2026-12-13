//! Fast shell prompt helper (`wot prompt`).
//!
//! Reads `prompts/<ws_id>.bin` directly in `<= 5 ms` WITHOUT opening `fjall` or contacting
//! the daemon socket (§5.1, §8.3, Q11, §24.2).

use std::path::{Path, PathBuf};

use wot_workstation::{PromptStatus, WorkstationConfig, read_prompt_status};

use crate::{CliError, WorkspaceMarker, find_workspace_root, load_workstation_config};

/// Locate `(ws_id, prompts_dir)` without opening `fjall` or touching IPC sockets.
fn resolve_prompt_target(
    ws_arg: Option<&str>,
    config_arg: Option<&Path>,
) -> Option<(String, PathBuf)> {
    let cwd = std::env::current_dir().ok();
    let mut marker_found: Option<(PathBuf, WorkspaceMarker)> = None;

    let ws_id = if let Some(arg) = ws_arg {
        let p = Path::new(arg);
        if p.exists() {
            if let Some(found) = find_workspace_root(p) {
                let id = found.1.ws_id.clone();
                marker_found = Some(found);
                id
            } else {
                arg.to_owned()
            }
        } else {
            arg.to_owned()
        }
    } else if let Some(env_id) = std::env::var("WOT_WS_ID")
        .ok()
        .filter(|s| !s.is_empty())
    {
        if let Some(ref c) = cwd {
            marker_found = find_workspace_root(c);
        }
        env_id
    } else if let Some(env_ws) = std::env::var("WOT_WORKSPACE")
        .ok()
        .filter(|s| !s.is_empty())
    {
        let p = Path::new(&env_ws);
        if let Some(found) = find_workspace_root(p) {
            let id = found.1.ws_id.clone();
            marker_found = Some(found);
            id
        } else {
            env_ws
        }
    } else if let Some(ref c) = cwd
        && let Some(found) = find_workspace_root(c)
    {
        let id = found.1.ws_id.clone();
        marker_found = Some(found);
        id
    } else {
        return None;
    };

    let prompts_dir = if let Some(env_dir) = std::env::var_os("WOT_PROMPTS_DIR")
        .filter(|v| !v.is_empty())
    {
        PathBuf::from(env_dir)
    } else if let Some((_, ref marker)) = marker_found
        && let Some(ref p) = marker.prompts_dir
    {
        PathBuf::from(p)
    } else if let Some(state_dir) = std::env::var_os("WOT_STATE_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(state_dir).join("prompts")
    } else if let Ok(cfg) = load_workstation_config(config_arg) {
        cfg.prompts_dir()
    } else {
        WorkstationConfig::default().prompts_dir()
    };

    Some((ws_id, prompts_dir))
}

/// Directly read `prompts/<ws_id>.bin` without opening `fjall` (§8.3).
pub fn read_prompt_fast(prompts_dir: &Path, ws_id: &str) -> Result<PromptStatus, CliError> {
    read_prompt_status(prompts_dir, ws_id).map_err(CliError::from)
}

/// Format a compact shell prompt string from [`PromptStatus`].
#[must_use]
pub fn format_prompt_line(status: &PromptStatus) -> String {
    let mut parts = vec![format!(
        "wot:{}:{}@main#{}",
        status.repo_id, status.change_prefix, status.main_seq
    )];
    let mut badges = String::new();
    if status.dirty_count > 0 {
        badges.push_str(&format!("*{}", status.dirty_count));
    }
    if status.conflict_count > 0 {
        if !badges.is_empty() {
            badges.push(' ');
        }
        badges.push_str(&format!("!{}", status.conflict_count));
    }
    if status.unsynced_count > 0 {
        if !badges.is_empty() {
            badges.push(' ');
        }
        badges.push_str(&format!("↑{}", status.unsynced_count));
    }
    if !status.connected {
        if !badges.is_empty() {
            badges.push(' ');
        }
        badges.push_str("offline");
    }
    if !badges.is_empty() {
        parts.push(format!("[{badges}]"));
    }
    parts.join(" ")
}

/// Execute `wot prompt [--ws <dir_or_id>]`.
///
/// Returns empty string when outside a workspace or when `prompts/<ws_id>.bin` does not yet
/// exist so shell `PS1`/`PROMPT` integrations never fail noisily.
pub fn run_prompt(ws_arg: Option<&str>, config_arg: Option<&Path>) -> Result<String, CliError> {
    let Some((ws_id, prompts_dir)) = resolve_prompt_target(ws_arg, config_arg) else {
        return Ok(String::new());
    };
    match read_prompt_fast(&prompts_dir, &ws_id) {
        Ok(status) => Ok(format_prompt_line(&status)),
        Err(_) => Ok(String::new()),
    }
}
