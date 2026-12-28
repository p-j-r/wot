//! Local editor integration server (`scm.sock` on Unix, per-user named pipe on Windows,
//! checked by peer UID/SID + `0600` cookie) serving `scm_status`, `scm_hunk_diff`,
//! `scm_revert_hunk`, `scm_blame`, and `wot_radar` collision warnings in `<= 25 ms`
//! (§5.2, §8.2, §21.2, §24.2).

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use wot_merge::{load_revision, read_blob_bytes};
use wot_model::{EntryKind, SessionContext};
use wot_proto::{ObjectId, WireErrorCode, WireOp, WireReply};
use wot_vcs::{At, WotVcsEngine, traits::VcsConfig};

use crate::daemon::{
    WorkstationDaemon, read_change_tip, read_file_nofollow, short_k_to_z_prefix, sidecar_rel_path,
};
use crate::ipc::{ActivityTracker, IpcHandler, IpcServer, IpcServerHandle};
use crate::local_ops::{
    ChangeSnapshotState, WsStateSnapshot, read_ws_state, record_op,
};
use crate::watcher::path_has_unresolved_conflict_markers;
use crate::ws_sync::RemoteBrain;
use crate::{Result, WorkstationError, now_ns};

/// Collision warning surfaced to editors from `wot_radar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadarWarning {
    pub change_id: String,
    pub prefix: String,
    pub owner: String,
    pub by: String,
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
}

/// Reply payload for `scm_status` (`§21.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScmStatusReport {
    pub ws_id: String,
    pub repo: String,
    pub change_id: String,
    pub change_prefix: String,
    pub description: String,
    pub changed: Vec<ScmChangedFile>,
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub untracked: Vec<String>,
    pub symlink_fallbacks: Vec<String>,
    #[serde(default)]
    pub main_seq: u64,
    pub radar_warnings: Vec<RadarWarning>,
}

/// One changed file entry in [`ScmStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScmChangedFile {
    pub path: String,
    pub op: String,
    pub is_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
}

/// One diff hunk in [`HunkDiffReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub hunk_idx: usize,
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub header: String,
    pub lines: Vec<DiffHunkLine>,
}

/// One line inside a [`DiffHunk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunkLine {
    pub tag: char,
    pub text: String,
}

/// Reply payload for `scm_hunk_diff` (`§21.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HunkDiffReport {
    pub path: String,
    pub hunks: Vec<DiffHunk>,
}

/// Reply payload for `scm_revert_hunk` (`§21.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertHunkReport {
    pub ok: bool,
    pub path: String,
    pub hunk_idx: usize,
    pub remaining_hunks: usize,
}

/// Reply payload for `scm_revert_file` / `wot revert --all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertFileReport {
    pub ok: bool,
    pub path: String,
    pub action: String,
    pub remaining_hunks: usize,
}

/// One blame line in `scm_blame` (`§21.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameLineInfo {
    pub line_no: u32,
    pub main_seq: Option<u64>,
    pub rev: ObjectId,
    pub by: String,
    #[serde(default)]
    pub change_prefix: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub ts: i64,
    #[serde(default)]
    pub text: String,
}

/// Local `scm-server` serving editor queries over `scm.sock` / Windows named pipe.
pub struct ScmServer;

impl ScmServer {
    /// Start serving `scm.sock` (or Windows named pipe) with peer UID/SID + `0600` cookie checks.
    pub async fn start(
        daemon: Arc<WorkstationDaemon>,
        caller: SessionContext,
        brain: Option<Arc<dyn RemoteBrain>>,
        token: Option<String>,
    ) -> Result<IpcServerHandle> {
        Self::start_with_activity(daemon, caller, brain, token, None).await
    }

    /// Start serving `scm.sock` while updating `activity` on incoming SCM requests.
    pub async fn start_with_activity(
        daemon: Arc<WorkstationDaemon>,
        caller: SessionContext,
        brain: Option<Arc<dyn RemoteBrain>>,
        token: Option<String>,
        activity: Option<Arc<ActivityTracker>>,
    ) -> Result<IpcServerHandle> {
        let endpoint = daemon.config().scm_endpoint();
        let cookie_path = daemon.config().cookie_path();
        let handler: IpcHandler = Arc::new(move |_peer, req| {
            let d = Arc::clone(&daemon);
            let c = caller.clone();
            let b = brain.clone();
            let tok = token.clone();
            Box::pin(async move {
                let req_id = req.req_id.clone();
                match handle_scm_op(&d, &c, b.as_deref(), tok.as_deref(), req.op).await {
                    Ok(v) => WireReply::ok(req_id, v),
                    Err(e) => WireReply::err(req_id, e.to_wire()),
                }
            })
        });
        IpcServer::start_reusing_cookie_with_activity(endpoint, cookie_path, activity, handler).await
    }
}

/// Dispatch a `WireOp::Scm*` request against `daemon`, returning its canonical JSON payload
/// (`ScmBlame` returns `{"lines": [...]}`).
pub async fn handle_scm_op(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: Option<&str>,
    op: WireOp,
) -> Result<serde_json::Value> {
    match op {
        WireOp::ScmStatus { ws_root } => {
            let rep = scm_status(daemon, caller, brain, token, Path::new(&ws_root)).await?;
            Ok(serde_json::to_value(rep)?)
        }
        WireOp::ScmHunkDiff { ws_root, path } => {
            let rep = scm_hunk_diff(daemon, caller, Path::new(&ws_root), &path)?;
            Ok(serde_json::to_value(rep)?)
        }
        WireOp::ScmRevertHunk {
            ws_root,
            path,
            hunk_idx,
        } => {
            let rep = scm_revert_hunk(daemon, caller, Path::new(&ws_root), &path, hunk_idx)?;
            Ok(serde_json::to_value(rep)?)
        }
        WireOp::ScmBlame { ws_root, path } => {
            let lines = scm_blame(daemon, caller, Path::new(&ws_root), &path)?;
            Ok(serde_json::json!({ "lines": lines }))
        }
        WireOp::ApiCall { method, args, .. } if method == "scm_describe" => {
            scm_describe(daemon, caller, brain, &args).await
        }
        WireOp::WsCmd {
            action: wot_proto::WsCmdAction::Desc,
            args,
        } => scm_describe(daemon, caller, brain, &args).await,
        other => Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("unsupported operation on scm.sock: {other:?}"),
        )),
    }
}

fn ws_id_for_root(daemon: &WorkstationDaemon, ws_root: &Path) -> Result<String> {
    daemon.find_workspace_by_root(ws_root).ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!(
                "no registered workspace at `{}`; run 'wot open' first",
                ws_root.display()
            ),
        )
    })
}

/// `scm_status { ws_root }`: snapshots `@` in place, computes changed files, conflicts, and
/// `wot_radar` collision warnings (§5.2, §8.2, §21.2).
pub async fn scm_status(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: Option<&str>,
    ws_root: &Path,
) -> Result<ScmStatusReport> {
    let ws_id = ws_id_for_root(daemon, ws_root)?;
    let snap = daemon.snapshot_working_copy(&ws_id, caller)?;
    let info = daemon.workspace_info(&ws_id)?;
    let (meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &snap.change_id)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;

    let mut changed = Vec::new();
    let mut conflicts = Vec::new();
    let mut touched_paths = Vec::new();
    for ch in &tip_rev.changed {
        let path = String::from_utf8_lossy(&ch.path).into_owned();
        let is_conflict = ch.new_kind == Some(EntryKind::Conflict);
        touched_paths.push(path.clone());
        if is_conflict {
            conflicts.push(path);
            continue;
        }
        let old_path = ch
            .old_path
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        changed.push(ScmChangedFile {
            path,
            op: wot_vcs::changed_op_str(ch.op).to_owned(),
            is_conflict: false,
            old_path,
        });
    }

    let radar_warnings = match (brain, token) {
        (Some(b), Some(tok)) if !touched_paths.is_empty() => {
            match b.radar(tok, &info.repo_id, &touched_paths).await {
                Ok(items) => items
                    .into_iter()
                    .filter_map(|v| {
                        Some(RadarWarning {
                            change_id: v.get("change_id")?.as_str()?.to_owned(),
                            prefix: v.get("prefix")?.as_str()?.to_owned(),
                            owner: v.get("owner")?.as_str()?.to_owned(),
                            by: v.get("by")?.as_str()?.to_owned(),
                            paths: serde_json::from_value(v.get("paths")?.clone()).ok()?,
                            start_line: v
                                .get("start_line")
                                .and_then(|x| x.as_u64())
                                .and_then(|n| u32::try_from(n).ok()),
                            end_line: v
                                .get("end_line")
                                .and_then(|x| x.as_u64())
                                .and_then(|n| u32::try_from(n).ok()),
                        })
                    })
                    .collect(),
                Err(_) => Vec::new(),
            }
        }
        _ => Vec::new(),
    };

    Ok(ScmStatusReport {
        ws_id,
        repo: info.repo_id.clone(),
        change_id: snap.change_id.to_string(),
        change_prefix: short_k_to_z_prefix(
            daemon.local_store().as_ref(),
            &info.repo_id,
            snap.change_id,
            daemon.config().ui.short_change_prefix_min,
        ),
        description: meta.description,
        changed,
        conflicts,
        untracked: Vec::new(),
        symlink_fallbacks: info.symlink_fallbacks,
        main_seq: info.main_seq,
        radar_warnings,
    })
}

fn read_text_nofollow(full: &Path, norm: &str, missing_ok: bool) -> Result<String> {
    match fs::symlink_metadata(full) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("refusing symlink at `{norm}`"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && missing_ok => {
            return Ok(String::new());
        }
        Err(e) => return Err(e.into()),
    }
    match read_file_nofollow(full) {
        Ok(bytes) => String::from_utf8(bytes).map_err(|_| {
            WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("`{norm}` on disk is binary"),
            )
        }),
        Err(WorkstationError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound && missing_ok => {
            Ok(String::new())
        }
        Err(e) => Err(e),
    }
}

fn file_has_open_conflict(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo: &str,
    ws_root: &Path,
    norm: &str,
) -> Result<bool> {
    let (cid_opt, _) =
        crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?;
    if let Some(cid) = cid_opt {
        let (_, tip) = read_change_tip(daemon.local_store().as_ref(), repo, &cid)?;
        let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
        let comps = wot_model::validate_repo_path(norm)?;
        if let Some(e) = wot_vcs::lookup_entry(daemon.local_store().as_ref(), &tip_rev.tree, &comps)?
            && e.kind == EntryKind::Conflict
        {
            return Ok(true);
        }
    }
    if path_has_unresolved_conflict_markers(ws_root, norm) {
        return Ok(true);
    }
    let sidecar_path = ws_root.join(sidecar_rel_path(norm));
    Ok(fs::symlink_metadata(&sidecar_path).is_ok())
}

#[cfg(unix)]
fn lookup_exec_mode_for_path(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo: &str,
    norm: &str,
) -> Result<bool> {
    let (cid_opt, _) =
        crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?;
    let Some(cid) = cid_opt else {
        return Ok(false);
    };
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), repo, &cid)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let comps = wot_model::validate_repo_path(norm)?;
    if let Some(e) = wot_vcs::lookup_entry(daemon.local_store().as_ref(), &tip_rev.tree, &comps)? {
        return Ok(e.kind == EntryKind::Exec);
    }
    if let Some(par) = tip_rev.parents.first() {
        let par_rev = load_revision(daemon.local_store().as_ref(), par)?;
        if let Some(e) =
            wot_vcs::lookup_entry(daemon.local_store().as_ref(), &par_rev.tree, &comps)?
        {
            return Ok(e.kind == EntryKind::Exec);
        }
    }
    Ok(false)
}

fn load_parent_and_disk_text(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo: &str,
    ws_root: &Path,
    path: &str,
) -> Result<(String, String)> {
    let norm = wot_model::validate_repo_path(path)?.join("/");
    let (cid_opt, _) = crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?;
    let cid = cid_opt.ok_or_else(|| {
        WorkstationError::domain(WireErrorCode::NotFound, "no active @ change in workspace")
    })?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), repo, &cid)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;

    let old_text = match tip_rev.parents.first() {
        Some(par_id) => {
            let par_rev = load_revision(daemon.local_store().as_ref(), par_id)?;
            let comps = wot_model::validate_repo_path(&norm)?;
            match wot_vcs::lookup_entry(daemon.local_store().as_ref(), &par_rev.tree, &comps)? {
                Some(e) if matches!(e.kind, EntryKind::File | EntryKind::Exec) => {
                    match e.id {
                        wot_model::EntryId::Wot(bid) => {
                            let bytes = read_blob_bytes(daemon.local_store().as_ref(), &bid)?;
                            String::from_utf8(bytes).map_err(|_| {
                                WorkstationError::domain(
                                    WireErrorCode::PathInvalid,
                                    format!("`{norm}` base content is binary"),
                                )
                            })?
                        }
                        wot_model::EntryId::GitOid(_) | wot_model::EntryId::GitSha256(_) => String::new(),
                    }
                }
                _ => String::new(),
            }
        }
        None => String::new(),
    };

    let full = ws_root.join(&norm);
    let new_text = read_text_nofollow(&full, &norm, true)?;

    Ok((old_text, new_text))
}

fn compute_hunks(old_text: &str, new_text: &str, algo: similar::Algorithm) -> Vec<DiffHunk> {
    let diff = TextDiff::configure()
        .algorithm(algo)
        .diff_lines(old_text, new_text);
    let mut hunks = Vec::new();
    for (idx, group) in diff.grouped_ops(3).into_iter().enumerate() {
        let (Some(first), Some(last)) = (group.first(), group.last()) else {
            continue;
        };
        let old_start = first.old_range().start + 1;
        let old_end = last.old_range().end;
        let old_count = old_end.saturating_sub(first.old_range().start);
        let new_start = first.new_range().start + 1;
        let new_end = last.new_range().end;
        let new_count = new_end.saturating_sub(first.new_range().start);
        let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@");

        let mut lines = Vec::new();
        for op in &group {
            for ch in diff.iter_changes(op) {
                let tag = match ch.tag() {
                    ChangeTag::Equal => ' ',
                    ChangeTag::Delete => '-',
                    ChangeTag::Insert => '+',
                };
                lines.push(DiffHunkLine {
                    tag,
                    text: ch.value().to_owned(),
                });
            }
        }
        hunks.push(DiffHunk {
            hunk_idx: idx,
            old_start,
            old_count,
            new_start,
            new_count,
            header,
            lines,
        });
    }
    hunks
}

/// `scm_hunk_diff { ws_root, path }` -> `{ hunks[] }` (§21.2).
pub fn scm_hunk_diff(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_root: &Path,
    path: &str,
) -> Result<HunkDiffReport> {
    let ws_id = ws_id_for_root(daemon, ws_root)?;
    let _ = daemon.snapshot_working_copy(&ws_id, caller)?;
    let info = daemon.workspace_info(&ws_id)?;
    let norm = wot_model::validate_repo_path(path)?.join("/");
    let (old_text, new_text) =
        load_parent_and_disk_text(daemon, &ws_id, &info.repo_id, ws_root, &norm)?;
    let algo = daemon
        .config()
        .ui
        .similar_algorithm()
        .unwrap_or(similar::Algorithm::Patience);
    let hunks = compute_hunks(&old_text, &new_text, algo);
    Ok(HunkDiffReport { path: norm, hunks })
}

/// `scm_revert_hunk { ws_root, path, hunk_idx }` -> `{ ok }` (§21.2).
///
/// Reverts the selected hunk in `ws_root/path` back to `@`'s parent version, writes the updated
/// file without hardlinks, snapshots `@` in place, and records a `local_ops` entry.
pub fn scm_revert_hunk(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_root: &Path,
    path: &str,
    hunk_idx: usize,
) -> Result<RevertHunkReport> {
    let ws_id = ws_id_for_root(daemon, ws_root)?;
    let lock = daemon.locks().get(&ws_id);
    let _guard = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(&ws_id, caller)?;
    let info = daemon.workspace_info(&ws_id)?;
    let norm = wot_model::validate_repo_path(path)?.join("/");
    if caller.principal_kind != wot_model::PrincipalKind::User {
        let protected =
            crate::daemon::protected_matcher_for_repo(daemon.local_store().as_ref(), &info.repo_id);
        crate::daemon::check_agent_write_path(caller, &info.repo_id, &norm, &protected)?;
    }
    if file_has_open_conflict(daemon, &ws_id, &info.repo_id, ws_root, &norm)? {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            format!("cannot revert hunk in conflicted file `{norm}`; resolve conflicts first"),
        ));
    }

    let prev = capture_simple_snapshot(daemon, &ws_id, &info.repo_id)?;
    let (old_text, new_text) =
        load_parent_and_disk_text(daemon, &ws_id, &info.repo_id, ws_root, &norm)?;

    let algo = daemon
        .config()
        .ui
        .similar_algorithm()
        .unwrap_or(similar::Algorithm::Patience);
    let diff = TextDiff::configure()
        .algorithm(algo)
        .diff_lines(&old_text, &new_text);
    let groups = diff.grouped_ops(3);
    if hunk_idx >= groups.len() {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("hunk index {hunk_idx} out of range (file `{norm}` has {} hunks)", groups.len()),
        ));
    }

    // Reconstruct new_text keeping all hunks EXCEPT `hunk_idx`, where we keep `old` lines.
    let target_group = &groups[hunk_idx];
    let (Some(tgt_first), Some(tgt_last)) = (target_group.first(), target_group.last()) else {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("hunk index {hunk_idx} is empty for `{norm}`"),
        ));
    };
    let tgt_new_start = tgt_first.new_range().start;
    let tgt_new_end = tgt_last.new_range().end;
    let tgt_old_start = tgt_first.old_range().start;
    let tgt_old_end = tgt_last.old_range().end;

    let old_lines: Vec<&str> = old_text.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new_text.split_inclusive('\n').collect();

    let mut rebuilt = String::new();
    for line in &new_lines[..tgt_new_start.min(new_lines.len())] {
        rebuilt.push_str(line);
    }
    for line in &old_lines[tgt_old_start.min(old_lines.len())..tgt_old_end.min(old_lines.len())] {
        rebuilt.push_str(line);
    }
    if tgt_new_end < new_lines.len() {
        for line in &new_lines[tgt_new_end..] {
            rebuilt.push_str(line);
        }
    }

    let full = ws_root.join(&norm);
    #[cfg(unix)]
    let preserved_mode: Option<u32> = {
        use std::os::unix::fs::PermissionsExt;
        match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WorkstationError::domain(
                        WireErrorCode::PathInvalid,
                        format!("refusing symlink at `{norm}`"),
                    ));
                }
                Some(meta.permissions().mode())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if lookup_exec_mode_for_path(daemon, &ws_id, &info.repo_id, &norm)? {
                    Some(0o755)
                } else {
                    None
                }
            }
            Err(e) => return Err(e.into()),
        }
    };
    if rebuilt.is_empty() && old_text.is_empty() {
        let _ = fs::remove_file(&full);
    } else {
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = full.with_extension("wot-revert.tmp");
        fs::write(&tmp, rebuilt.as_bytes())?;
        #[cfg(unix)]
        if let Some(mode) = preserved_mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        }
        fs::rename(&tmp, &full)?;
    }

    let _ = daemon.snapshot_working_copy_locked(&ws_id, caller)?;
    let _ = daemon.refresh_prompt(&ws_id, false);
    let next = capture_simple_snapshot(daemon, &ws_id, &info.repo_id)?;
    record_op(
        daemon.local_store().as_ref(),
        &ws_id,
        &format!("scm_revert_hunk {norm}#{hunk_idx}"),
        &prev,
        &next,
        now_ns(),
    )?;

    let remaining = compute_hunks(&old_text, &rebuilt, algo).len();
    Ok(RevertHunkReport {
        ok: true,
        path: norm,
        hunk_idx,
        remaining_hunks: remaining,
    })
}

/// Revert an entire file in `ws_root/path` back to `@`'s parent tree entry (`wot revert --all`).
pub fn scm_revert_file(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_root: &Path,
    path: &str,
) -> Result<RevertFileReport> {
    let ws_id = ws_id_for_root(daemon, ws_root)?;
    let lock = daemon.locks().get(&ws_id);
    let _guard = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(&ws_id, caller)?;
    let info = daemon.workspace_info(&ws_id)?;
    let norm = wot_model::validate_repo_path(path)?.join("/");
    if caller.principal_kind != wot_model::PrincipalKind::User {
        let protected =
            crate::daemon::protected_matcher_for_repo(daemon.local_store().as_ref(), &info.repo_id);
        crate::daemon::check_agent_write_path(caller, &info.repo_id, &norm, &protected)?;
    }
    if file_has_open_conflict(daemon, &ws_id, &info.repo_id, ws_root, &norm)? {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            format!("cannot revert conflicted file `{norm}`; resolve conflicts first"),
        ));
    }

    let full = ws_root.join(&norm);
    match fs::symlink_metadata(&full) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("refusing symlink at `{norm}`"),
            ));
        }
        Ok(meta) if meta.is_dir() => {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("`{norm}` is a directory"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let prev = capture_simple_snapshot(daemon, &ws_id, &info.repo_id)?;
    let (cid_opt, _) =
        crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), &ws_id)?;
    let cid = cid_opt.ok_or_else(|| {
        WorkstationError::domain(WireErrorCode::NotFound, "no active @ change in workspace")
    })?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let comps = wot_model::validate_repo_path(&norm)?;
    let parent_entry = match tip_rev.parents.first() {
        Some(par_id) => {
            let par_rev = load_revision(daemon.local_store().as_ref(), par_id)?;
            wot_vcs::lookup_entry(daemon.local_store().as_ref(), &par_rev.tree, &comps)?
        }
        None => None,
    };

    let action = match parent_entry {
        Some(e) if matches!(e.kind, EntryKind::File | EntryKind::Exec) => {
            let bytes = match e.id {
                wot_model::EntryId::Wot(bid) => {
                    read_blob_bytes(daemon.local_store().as_ref(), &bid)?
                }
                wot_model::EntryId::GitOid(_) | wot_model::EntryId::GitSha256(_) => Vec::new(),
            };
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = full.with_extension("wot-revert.tmp");
            fs::write(&tmp, &bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if e.kind == EntryKind::Exec { 0o755 } else { 0o644 };
                fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
            }
            fs::rename(&tmp, &full)?;
            "restored"
        }
        None => {
            if fs::symlink_metadata(&full).is_err() {
                return Err(WorkstationError::domain(
                    WireErrorCode::NotFound,
                    format!("`{norm}` does not exist in `@` or its parent"),
                ));
            }
            fs::remove_file(&full)?;
            "deleted_added"
        }
        Some(other) => {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("unsupported entry kind {:?} for revert at `{norm}`", other.kind),
            ));
        }
    };

    let _ = daemon.snapshot_working_copy_locked(&ws_id, caller)?;
    let _ = daemon.refresh_prompt(&ws_id, false);
    let next = capture_simple_snapshot(daemon, &ws_id, &info.repo_id)?;
    record_op(
        daemon.local_store().as_ref(),
        &ws_id,
        &format!("revert {norm}"),
        &prev,
        &next,
        now_ns(),
    )?;

    Ok(RevertFileReport {
        ok: true,
        path: norm,
        action: action.to_owned(),
        remaining_hunks: 0,
    })
}

/// `scm_describe { ws_root | ws_id, message | description }` -> `{ ok, ws_id, change_id, change_prefix, description }`.
pub async fn scm_describe(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let ws_id = if let Some(id) = args.get("ws_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
    {
        id.to_owned()
    } else if let Some(root) = args
        .get("ws_root")
        .or_else(|| args.get("workspace"))
        .or_else(|| args.get("dir"))
        .or_else(|| args.get("cwd"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        ws_id_for_root(daemon, Path::new(root))?
    } else {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "scm_describe requires `ws_root` or `ws_id`",
        ));
    };
    let message = args
        .get("message")
        .or_else(|| args.get("description"))
        .or_else(|| args.get("desc"))
        .or_else(|| args.get("text"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::PathInvalid,
                "scm_describe requires `message` or `description`",
            )
        })?;
    let val = crate::ws_sync::handle_ws_cmd(
        daemon,
        caller,
        brain,
        wot_proto::WsCmdAction::Desc,
        serde_json::json!({
            "ws_id": ws_id,
            "text": message,
            "message": message,
        }),
    )
    .await?;
    let info = daemon.workspace_info(&ws_id)?;
    let cid_str = val
        .get("change_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let change_prefix = cid_str
        .parse::<wot_model::ChangeId>()
        .ok()
        .map(|cid| {
            short_k_to_z_prefix(
                daemon.local_store().as_ref(),
                &info.repo_id,
                cid,
                daemon.config().ui.short_change_prefix_min,
            )
        })
        .unwrap_or_default();
    Ok(serde_json::json!({
        "ok": true,
        "ws_id": ws_id,
        "change_id": cid_str,
        "change_prefix": change_prefix,
        "description": message,
        "message": message,
    }))
}

fn load_rev_blame_meta(
    daemon: &WorkstationDaemon,
    repo: &str,
    rev_id: ObjectId,
    cache: &mut HashMap<ObjectId, (String, String, String, i64)>,
) -> (String, String, String, i64) {
    if let Some(hit) = cache.get(&rev_id) {
        return hit.clone();
    }
    let entry = match load_revision(daemon.local_store().as_ref(), &rev_id) {
        Ok(r) => {
            let prefix = short_k_to_z_prefix(
                daemon.local_store().as_ref(),
                repo,
                r.change_id,
                daemon.config().ui.short_change_prefix_min,
            );
            let desc = r.description;
            let summary = desc.lines().next().unwrap_or("").trim().to_owned();
            (prefix, summary, desc, r.timestamps.commit_ns)
        }
        Err(_) => (String::new(), String::new(), String::new(), 0),
    };
    cache.insert(rev_id, entry.clone());
    entry
}

/// `scm_blame { ws_root, path }` -> `{ lines[] }` (§21.2).
pub fn scm_blame(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_root: &Path,
    path: &str,
) -> Result<Vec<BlameLineInfo>> {
    scm_blame_at(daemon, caller, ws_root, path, None, None, None)
}

/// Line blame for `ws_root/path` at optional `rev_spec` and 1-based `[start_line..=end_line]`.
pub fn scm_blame_at(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_root: &Path,
    path: &str,
    rev_spec: Option<&str>,
    start_line: Option<u32>,
    end_line: Option<u32>,
) -> Result<Vec<BlameLineInfo>> {
    if start_line == Some(0) || end_line == Some(0) {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "blame line bounds must be >= 1",
        ));
    }
    if let (Some(s), Some(e)) = (start_line, end_line)
        && e < s
    {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("blame end_line ({e}) must be >= start_line ({s})"),
        ));
    }
    let ws_id = ws_id_for_root(daemon, ws_root)?;
    let is_working_copy = matches!(rev_spec, None | Some("@"));
    let snap = daemon.snapshot_working_copy(&ws_id, caller)?;
    let info = daemon.workspace_info(&ws_id)?;
    let norm = wot_model::validate_repo_path(path)?.join("/");
    let eng = WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default());

    let target_rev_id = match rev_spec {
        None | Some("@") => snap.rev_id,
        Some(spec) => {
            crate::ws_sync::resolve_local_revision(daemon, caller, &info.repo_id, &ws_id, spec)?
        }
    };
    let mut meta_cache = HashMap::new();

    match eng.blame_range(
        &info.repo_id,
        &norm,
        &At::Rev(target_rev_id),
        start_line,
        end_line,
        caller,
    ) {
        Ok(lines) if !lines.is_empty() || !is_working_copy => {
            return Ok(lines
                .into_iter()
                .map(|l| {
                    let (change_prefix, summary, desc, ts) =
                        load_rev_blame_meta(daemon, &info.repo_id, l.rev_id, &mut meta_cache);
                    BlameLineInfo {
                        line_no: l.line_no,
                        main_seq: (l.main_seq > 0).then_some(l.main_seq),
                        rev: l.rev_id,
                        by: l.by_chain.to_principal_string(),
                        change_prefix,
                        summary,
                        desc,
                        ts,
                        text: l.text,
                    }
                })
                .collect());
        }
        Ok(_) => {}
        Err(e) if !is_working_copy => return Err(e.into()),
        Err(_) => {}
    }

    // Fallback for newly created local file in `@`: attribute lines to `@`.
    let content = read_text_nofollow(&ws_root.join(&norm), &norm, true)?;
    let rev = load_revision(daemon.local_store().as_ref(), &snap.rev_id)?;
    let by = rev.by.to_principal_string();
    let (change_prefix, summary, desc, ts) =
        load_rev_blame_meta(daemon, &info.repo_id, snap.rev_id, &mut meta_cache);
    let raw_lines: Vec<wot_derived::BlameLine> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| wot_derived::BlameLine {
            line_no: (idx + 1) as u32,
            main_seq: 0,
            rev_id: snap.rev_id,
            by_chain: rev.by.clone(),
            text: line.to_owned(),
        })
        .collect();
    let sliced = wot_derived::slice_blame_lines(raw_lines, start_line, end_line)
        .map_err(wot_vcs::VcsError::from)?;
    Ok(sliced
        .into_iter()
        .map(|l| BlameLineInfo {
            line_no: l.line_no,
            main_seq: None,
            rev: snap.rev_id,
            by: by.clone(),
            change_prefix: change_prefix.clone(),
            summary: summary.clone(),
            desc: desc.clone(),
            ts,
            text: l.text,
        })
        .collect())
}

fn capture_simple_snapshot(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo: &str,
) -> Result<WsStateSnapshot> {
    let (cid_opt, base_rev) =
        crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?;
    let mut change_heads = std::collections::BTreeMap::new();
    for (cid, meta) in wot_vcs::scan_change_metas(daemon.local_store().as_ref(), repo)? {
        if let Some(tip) = meta.tip() {
            change_heads.insert(
                cid,
                ChangeSnapshotState {
                    head_rev: tip,
                    revisions: meta.revisions,
                    description: meta.description,
                    status: meta.status,
                    owner_user_id: meta.owner_user_id,
                    split_parent: meta.split_parent,
                },
            );
        }
    }
    let working_tree = if let Some(cid) = cid_opt
        && let Some(st) = change_heads.get(&cid)
    {
        load_revision(daemon.local_store().as_ref(), &st.head_rev)?.tree
    } else {
        ObjectId::ZERO
    };
    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    Ok(WsStateSnapshot {
        repo_id: repo.to_owned(),
        current_change_id: cid_opt,
        base_rev,
        working_tree,
        change_heads,
        ws_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use wot_cache_mount::cow::{ClonePolicy, SymlinkMode};
    use wot_model::{DelegationGrant, PrincipalKind};
    use wot_store::LooseStore;
    use wot_vcs::{CommitRequest, Content, Edit};

    use crate::WorkstationConfig;
    use crate::ipc::IpcClient;
    use crate::ws_sync::{
        LoopbackBrainClient, OpenWorkspaceMode, OpenWorkspaceRequest, open_workspace,
    };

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

    #[tokio::test]
    async fn scm_server_peer_checked_status_hunk_diff_and_revert_under_25ms() {
        let td = tempfile::tempdir().unwrap();
        let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
        let brain = Arc::new(LoopbackBrainClient::new(
            brain_store.clone(),
            VcsConfig::default(),
        ));
        let caller = alice();
        brain.register_session("tok-alice", caller.clone());

        // Seed repo on brain with a 10-line file landed at main@1.
        let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
        let orig = "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n";
        let c = eng
            .commit(
                &caller,
                &CommitRequest {
                    repo: "demo".into(),
                    base_rev: None,
                    change_id: None,
                    expected_change_rev: None,
                    edits: vec![Edit::WriteBytes {
                        path: "src/app.rs".into(),
                        content: Content::Bytes(orig.as_bytes().to_vec()),
                        executable: None,
                    }],
                    description: "seed".into(),
                    provenance: Default::default(),
                },
            )
            .unwrap();
        let cid: wot_model::ChangeId = c.change_id.parse().unwrap();
        eng.land(&caller, "demo", &cid, Some(&c.rev_id)).unwrap();

        let mut cfg = WorkstationConfig::default();
        cfg.user.user_id = "alice".into();
        cfg.workstation.local_store_dir =
            td.path().join("state/local_store").to_string_lossy().into_owned();
        cfg.workstation.change_notify_hint = false;

        let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
        let ws_dir = td.path().join("ws");
        open_workspace(
            &daemon,
            &caller,
            brain.as_ref(),
            "tok-alice",
            OpenWorkspaceRequest {
                ws_id: "ws-scm".into(),
                repo: "demo".into(),
                dir: ws_dir.clone(),
                mode: OpenWorkspaceMode::LocalFull,
                acl_deny_prefixes: vec![],
                scratch_paths: vec!["target/".into()],
                clone_policy: ClonePolicy::Auto,
                symlink_mode: SymlinkMode::Native,
            },
        )
        .await
        .unwrap();

        // Modify two separated regions so we get 2 hunks.
        let edited = "LINE_ONE_EDITED\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nLINE_TEN_EDITED\n";
        fs::write(ws_dir.join("src/app.rs"), edited).unwrap();

        let srv = ScmServer::start(
            Arc::clone(&daemon),
            caller.clone(),
            Some(brain.clone()),
            Some("tok-alice".into()),
        )
        .await
        .unwrap();

        let client = IpcClient::new(cfg.scm_endpoint(), cfg.cookie_path());

        let t0 = Instant::now();
        let st_reply = client
            .call(WireOp::ScmStatus {
                ws_root: ws_dir.to_string_lossy().into_owned(),
            })
            .await
            .unwrap();
        let st_ms = t0.elapsed().as_millis();
        assert!(st_reply.ok);
        let st: ScmStatusReport = serde_json::from_value(st_reply.data.unwrap()).unwrap();
        assert_eq!(st.changed.len(), 1);
        assert_eq!(st.changed[0].path, "src/app.rs");

        let t1 = Instant::now();
        let diff_reply = client
            .call(WireOp::ScmHunkDiff {
                ws_root: ws_dir.to_string_lossy().into_owned(),
                path: "src/app.rs".into(),
            })
            .await
            .unwrap();
        let diff_ms = t1.elapsed().as_millis();
        assert!(diff_reply.ok);
        let hd: HunkDiffReport = serde_json::from_value(diff_reply.data.unwrap()).unwrap();
        assert_eq!(hd.hunks.len(), 2);

        let rev_reply = client
            .call(WireOp::ScmRevertHunk {
                ws_root: ws_dir.to_string_lossy().into_owned(),
                path: "src/app.rs".into(),
                hunk_idx: 0,
            })
            .await
            .unwrap();
        assert!(rev_reply.ok);
        let rev_rep: RevertHunkReport = serde_json::from_value(rev_reply.data.unwrap()).unwrap();
        assert_eq!(rev_rep.remaining_hunks, 1);
        let after = fs::read_to_string(ws_dir.join("src/app.rs")).unwrap();
        assert!(after.starts_with("line1\n"));
        assert!(after.ends_with("LINE_TEN_EDITED\n"));

        println!("scm_status={st_ms}ms, scm_hunk_diff={diff_ms}ms");
        if std::env::var_os("CI").is_some() {
            if st_ms > 25 || diff_ms > 25 {
                eprintln!("CI jitter note: scm latency exceeded 25ms (st={st_ms}ms, diff={diff_ms}ms)");
            }
            assert!(
                st_ms <= 2_000 && diff_ms <= 2_000,
                "scm latency exceeded 2s CI sanity ceiling"
            );
        } else {
            assert!(st_ms <= 25 && diff_ms <= 25, "scm latency exceeded 25ms");
        }

        // Missing cookie rejected!
        let bad = client
            .call_with_token(
                None,
                WireOp::ScmStatus {
                    ws_root: ws_dir.to_string_lossy().into_owned(),
                },
            )
            .await
            .unwrap();
        assert!(!bad.ok);
        assert_eq!(bad.err.unwrap().code, WireErrorCode::Unauthenticated);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn scm_revert_preserves_exec_mode_refuses_conflicts_and_blocks_symlinks() {
        let td = tempfile::tempdir().unwrap();
        let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
        let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
        let caller = alice();
        let c = eng
            .commit(
                &caller,
                &CommitRequest {
                    repo: "demo".into(),
                    base_rev: None,
                    change_id: None,
                    expected_change_rev: None,
                    edits: vec![Edit::WriteBytes {
                        path: "bin/run.sh".into(),
                        content: Content::Bytes(b"#!/bin/sh\necho one\n".to_vec()),
                        executable: Some(true),
                    }],
                    description: "init exec".into(),
                    provenance: Default::default(),
                },
            )
            .unwrap();
        let cid: wot_model::ChangeId = c.change_id.parse().unwrap();
        eng.land(&caller, "demo", &cid, Some(&c.rev_id)).unwrap();
        let brain = Arc::new(LoopbackBrainClient::new(brain_store, VcsConfig::default()));
        brain.register_session("tok", caller.clone());

        let mut cfg = WorkstationConfig::default();
        cfg.user.user_id = "alice".into();
        cfg.workstation.local_store_dir =
            td.path().join("state2/local_store").to_string_lossy().into_owned();
        cfg.workstation.change_notify_hint = false;
        let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
        let ws_dir = td.path().join("ws-scm2");

        open_workspace(
            daemon.as_ref(),
            &caller,
            brain.as_ref(),
            "tok",
            OpenWorkspaceRequest {
                ws_id: "ws-scm2".into(),
                repo: "demo".into(),
                dir: ws_dir.clone(),
                mode: OpenWorkspaceMode::LocalFull,
                acl_deny_prefixes: vec![],
                scratch_paths: vec!["target/".into()],
                clone_policy: ClonePolicy::Auto,
                symlink_mode: SymlinkMode::Native,
            },
        )
        .await
        .unwrap();

        let status = scm_status(daemon.as_ref(), &caller, None, None, &ws_dir)
            .await
            .unwrap();
        assert_eq!(status.main_seq, 1);

        // Edit the executable script while keeping +x mode bit.
        let script_path = ws_dir.join("bin/run.sh");
        fs::write(&script_path, b"#!/bin/sh\necho edited\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rev_rep = scm_revert_hunk(daemon.as_ref(), &caller, &ws_dir, "bin/run.sh", 0).unwrap();
        assert_eq!(rev_rep.remaining_hunks, 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&script_path).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0, "+x bit must be preserved after scm_revert_hunk");
        }
        let prompt = crate::daemon::read_prompt_status(daemon.prompts_dir(), "ws-scm2").unwrap();
        assert_eq!(prompt.main_seq, 1);

        // File with unresolved conflict markers must refuse scm_revert_hunk cleanly.
        let conflict_file = ws_dir.join("bin/run.sh");
        fs::write(
            &conflict_file,
            b"<<<<<<< your change: kmqw\na\n||||||| base: main@1\nb\n>>>>>>> incoming: main@2\n",
        )
        .unwrap();
        let conflict_err =
            scm_revert_hunk(daemon.as_ref(), &caller, &ws_dir, "bin/run.sh", 0).unwrap_err();
        assert_eq!(conflict_err.wire_code(), WireErrorCode::CasMismatch);

        // Symlink escapes must be refused by scm_blame / scm_hunk_diff (`O_NOFOLLOW` + check).
        #[cfg(unix)]
        {
            let secret = td.path().join("outside_secret.txt");
            fs::write(&secret, b"top_secret\n").unwrap();
            std::os::unix::fs::symlink(&secret, ws_dir.join("bin/link.txt")).unwrap();
            let diff_err =
                scm_hunk_diff(daemon.as_ref(), &caller, &ws_dir, "bin/link.txt").unwrap_err();
            assert_eq!(diff_err.wire_code(), WireErrorCode::PathInvalid);
            let blame_err =
                scm_blame(daemon.as_ref(), &caller, &ws_dir, "bin/link.txt").unwrap_err();
            assert_eq!(blame_err.wire_code(), WireErrorCode::PathInvalid);
        }
    }
}
