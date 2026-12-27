//! Fast shell prompt helper (`wot prompt`).
//!
//! Reads `prompts/<ws_id>.bin` directly in `<= 5 ms` WITHOUT opening `fjall` or contacting
//! the daemon socket (§5.1, §8.3, Q11, §24.2).

use std::path::{Path, PathBuf};

use wot_model::SENTINEL_WOT_WS;
use wot_workstation::{PromptStatus, WorkstationConfig, expand_user_path, read_prompt_status};

use crate::{CliError, WorkspaceMarker, WorkspaceMarkerMode, find_workspace_root, load_workstation_config};

fn push_unique_dir(dirs: &mut Vec<PathBuf>, cand: PathBuf) {
    if !cand.as_os_str().is_empty() && !dirs.contains(&cand) {
        dirs.push(cand);
    }
}

/// Locate `(ws_id, candidate_prompts_dirs)` without opening `fjall` or touching IPC sockets.
fn resolve_prompt_candidates(
    ws_arg: Option<&str>,
    config_arg: Option<&Path>,
) -> Option<(String, Vec<PathBuf>)> {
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

    let mut dirs = Vec::new();
    if let Some(env_dir) = std::env::var_os("WOT_PROMPTS_DIR").filter(|v| !v.is_empty()) {
        push_unique_dir(&mut dirs, PathBuf::from(env_dir));
    }
    if let Some((ref ws_root, ref marker)) = marker_found {
        if let Some(ref p) = marker.prompts_dir {
            let pb = PathBuf::from(p);
            let resolved = if pb.is_absolute() { pb } else { ws_root.join(pb) };
            push_unique_dir(&mut dirs, resolved);
        }
        if marker.mode == WorkspaceMarkerMode::Plain {
            push_unique_dir(&mut dirs, ws_root.join(SENTINEL_WOT_WS).join("prompts"));
        }
    }
    if let Some(raw_store) = std::env::var("WOT_LOCAL_STORE_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        let expanded = expand_user_path(&raw_store);
        let abs_store = if expanded.is_absolute() {
            expanded
        } else if let Some(ref c) = cwd {
            c.join(expanded)
        } else {
            expanded
        };
        if let Some(parent) = abs_store.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_unique_dir(&mut dirs, parent.join("prompts"));
        }
    }
    if let Some(state_dir) = std::env::var_os("WOT_STATE_DIR").filter(|v| !v.is_empty()) {
        push_unique_dir(&mut dirs, PathBuf::from(state_dir).join("prompts"));
    }
    if let Ok(cfg) = load_workstation_config(config_arg) {
        push_unique_dir(&mut dirs, cfg.prompts_dir());
    } else {
        push_unique_dir(&mut dirs, WorkstationConfig::default().prompts_dir());
    }
    if let Some((ref ws_root, _)) = marker_found {
        push_unique_dir(&mut dirs, ws_root.join(SENTINEL_WOT_WS).join("prompts"));
    }

    Some((ws_id, dirs))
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

/// Directly read `prompts/<ws_id>.bin` and return [`PromptStatus`] when available.
///
/// Returns `Ok(None)` when outside a workspace or when `prompts/<ws_id>.bin` does not yet exist.
pub fn read_prompt_for_cli(
    ws_arg: Option<&str>,
    config_arg: Option<&Path>,
) -> Result<Option<PromptStatus>, CliError> {
    let Some((ws_id, candidates)) = resolve_prompt_candidates(ws_arg, config_arg) else {
        return Ok(None);
    };
    for prompts_dir in candidates {
        if let Ok(status) = read_prompt_fast(&prompts_dir, &ws_id) {
            return Ok(Some(status));
        }
    }
    Ok(None)
}

/// Execute `wot prompt [--ws <dir_or_id>]`.
///
/// Returns empty string when outside a workspace or when `prompts/<ws_id>.bin` does not yet
/// exist so shell `PS1`/`PROMPT` integrations never fail noisily.
pub fn run_prompt(ws_arg: Option<&str>, config_arg: Option<&Path>) -> Result<String, CliError> {
    Ok(read_prompt_for_cli(ws_arg, config_arg)?
        .map(|status| format_prompt_line(&status))
        .unwrap_or_default())
}
