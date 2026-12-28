//! Standalone G1 plain local repository mode (`local_mode.rs`, §8.2, §23 G1).
//!
//! Runs local Wot commands (`open`, `start`, `switch`, `st`, `diff`, `graph`, `desc`, `split`,
//! `fold`, `move`, `drop`, `resolve`, `undo`, `redo`, `history`, `bundle`) against a local plain
//! workspace stored under `.wot-ws/` without requiring a remote brain or background daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;

use wot_cache_mount::cow::{ClonePolicy, SymlinkMode};
use wot_model::{
    CborValue, ChangeId, ChangeStatus, DelegationGrant, IntKeyMap, PrincipalKind, Provenance,
    RepoScope, RevisionObject, SENTINEL_WOT_WS, SessionContext, Timestamps, TreeObject, ViaEntry,
    WotObject,
};
use wot_proto::{WireErrorCode, WsCmdAction};
use wot_store::fjall_kv::{MainSeqEntry, main_seq_key, ws_rec_key};
use wot_store::{KvPartition, StoreBackend, shard_for_ref};
use wot_vcs::traits::{CHANNEL_AGENT, SessionRecord, UserRecord, token_sha256};
use wot_vcs::{ChangeMeta, RefTxn, change_ref_name, principal_of, read_change_meta, stage_change_meta};
use wot_workstation::daemon::resolve_agent_session_from_store;
use wot_workstation::ws_sync::handle_ws_cmd;
use wot_workstation::{
    ChangeSnapshotState, OpenWorkspaceMode, OpenWorkspaceReport, OpenWorkspaceRequest,
    WorkstationConfig, WorkstationDaemon, WsStateSnapshot, now_ns, open_workspace_plain,
    read_ws_state, write_cursor_snapshot, write_ws_state,
    local_ops::WsStateRecord,
};

use crate::{
    CliError, WorkspaceMarker, WorkspaceMarkerMode, write_workspace_marker,
};

/// Build a [`WorkstationConfig`] scoped to a local plain workspace under `<ws_root>/.wot-ws/`.
#[must_use]
pub fn plain_config_for_workspace(
    base_cfg: &WorkstationConfig,
    ws_root: &Path,
    marker: Option<&WorkspaceMarker>,
) -> WorkstationConfig {
    let mut cfg = base_cfg.clone();
    let sentinel = ws_root.join(SENTINEL_WOT_WS);
    let store_dir = marker
        .and_then(|m| m.local_store_dir.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            let p = Path::new(raw);
            if p.is_relative() {
                ws_root.join(p)
            } else {
                p.to_path_buf()
            }
        })
        .unwrap_or_else(|| sentinel.join("local_store"));
    cfg.workstation.local_store_dir = store_dir.to_string_lossy().into_owned();
    cfg.workstation.change_notify_hint = false;
    cfg.workstation.brain_addr = None;
    cfg
}

fn portable_marker_subpath(ws_root: &Path, default_path: &Path, actual_path: &Path) -> Option<String> {
    if actual_path == default_path {
        return None;
    }
    if let Ok(rel) = actual_path.strip_prefix(ws_root) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !rel_str.is_empty() {
            return Some(rel_str);
        }
    }
    Some(actual_path.to_string_lossy().into_owned())
}

fn resolve_or_seed_plain_agent_caller(
    daemon: &WorkstationDaemon,
    repo_id: &str,
    caller: &SessionContext,
) -> Result<SessionContext, CliError> {
    let Some(tok) = env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty()) else {
        return Ok(caller.clone());
    };
    let store = daemon.local_store().as_ref();
    let existing_sessions = store
        .kv_prefix_scan(KvPartition::Sessions, &[])
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;
    if !existing_sessions.is_empty() {
        return Ok(resolve_agent_session_from_store(store, &tok)?);
    }

    if store
        .kv_get(KvPartition::Users, caller.user_id.as_bytes())
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?
        .is_none()
    {
        let user_rec = UserRecord {
            display_name: caller.user_name.clone(),
            email: caller.user_email.clone(),
            login_keys: Vec::new(),
            brain_owner: false,
            disabled: false,
        };
        let encoded_user = user_rec
            .encode()
            .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;
        store
            .kv_put(KvPartition::Users, caller.user_id.as_bytes(), &encoded_user)
            .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;
    }

    let grant = DelegationGrant {
        repos: RepoScope::Allow([repo_id.to_owned()].into_iter().collect()),
        ro_prefixes: [String::new()].into_iter().collect(),
        rw_prefixes: [String::new()].into_iter().collect(),
        deny_prefixes: BTreeSet::new(),
        cli_allow: None,
        allow_owners_approval: false,
    };
    let sess_rec = SessionRecord {
        principal_kind: PrincipalKind::AgentSession,
        user_id: caller.user_id.clone(),
        via: vec![ViaEntry {
            kind: PrincipalKind::AgentSession,
            id: "plain-agent".to_owned(),
        }],
        grant: Some(grant),
        expires_ns: i64::MAX,
        revoked: false,
        login_key_fp: [0u8; 32],
        login_ns: now_ns(),
        hw_flags: 0,
        auth_method_u8: 0,
        channel_u8: CHANNEL_AGENT,
    };
    let encoded_sess = sess_rec
        .encode()
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;
    store
        .kv_put(KvPartition::Sessions, &token_sha256(&tok), &encoded_sess)
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;

    Ok(resolve_agent_session_from_store(store, &tok)?)
}

/// Initialize a fresh G1 plain local workspace at `ws_root` without a brain, preserving and
/// materializing pre-imported `main` history (`MainSeq`) when present in `local_store`.
pub async fn init_plain_workspace(
    base_cfg: &WorkstationConfig,
    ws_root: &Path,
    repo_id: &str,
    ws_id: &str,
    caller: &SessionContext,
) -> Result<OpenWorkspaceReport, CliError> {
    fs::create_dir_all(ws_root)?;
    let ws_root_abs = fs::canonicalize(ws_root).unwrap_or_else(|_| {
        std::env::current_dir().map_or_else(|_| ws_root.to_path_buf(), |cwd| cwd.join(ws_root))
    });
    let cfg = plain_config_for_workspace(base_cfg, &ws_root_abs, None);
    let daemon = WorkstationDaemon::open(cfg.clone())?;
    let effective_caller = resolve_or_seed_plain_agent_caller(&daemon, repo_id, caller)?;
    let caller = &effective_caller;

    if wot_vcs::main_tip(daemon.local_store().as_ref(), repo_id)
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?
        .is_some()
    {
        let req = OpenWorkspaceRequest {
            ws_id: ws_id.to_owned(),
            repo: repo_id.to_owned(),
            dir: ws_root_abs.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::default(),
        };
        let mut rep = open_workspace_plain(&daemon, caller, req).await?;
        let default_store = ws_root_abs.join(SENTINEL_WOT_WS).join("local_store");
        let default_prompts = ws_root_abs.join(SENTINEL_WOT_WS).join("prompts");
        let actual_store = cfg.resolved_local_store_dir();
        let actual_prompts = cfg.prompts_dir();
        let marker = WorkspaceMarker {
            ws_id: ws_id.to_owned(),
            repo_id: repo_id.to_owned(),
            mode: WorkspaceMarkerMode::Plain,
            brain_addr: None,
            local_store_dir: portable_marker_subpath(&ws_root_abs, &default_store, &actual_store),
            prompts_dir: portable_marker_subpath(&ws_root_abs, &default_prompts, &actual_prompts),
            sparse_paths: Vec::new(),
        };
        write_workspace_marker(&ws_root_abs, &marker)?;
        let _ = daemon.refresh_prompt(ws_id, false);
        rep.mode = "plain".to_owned();
        rep.fallback_to_plain = false;
        return Ok(rep);
    }

    let empty_tree = daemon
        .local_store()
        .put_model_object(&WotObject::Tree(TreeObject::new(Vec::new(), None).map_err(|e| {
            CliError::domain(format!("Failed to create empty tree: {e}"), Vec::new(), "wot st")
        })?))
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;

    let now = now_ns();
    // Seed an empty genesis main@1 revision so `wot diff`, `wot split`, and `wot graph`
    // always have a base parent revision on `main`.
    let main_cid = ChangeId::new_v7();
    let main_rev = RevisionObject {
        tree: empty_tree,
        parents: Vec::new(),
        changed: Vec::new(),
        change_id: main_cid,
        description: "genesis".to_owned(),
        by: caller.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: now,
            author_tz_min: 0,
            commit_ns: now,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    let main_rev_id = daemon
        .local_store()
        .put_model_object(&WotObject::Revision(main_rev))
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;

    let cid = ChangeId::new_v7();
    let rev = RevisionObject {
        tree: empty_tree,
        parents: vec![main_rev_id],
        changed: Vec::new(),
        change_id: cid,
        description: String::new(),
        by: caller.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: now,
            author_tz_min: 0,
            commit_ns: now,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    let rev_id = daemon
        .local_store()
        .put_model_object(&WotObject::Revision(rev))
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;

    let meta = ChangeMeta {
        revisions: vec![rev_id],
        description: String::new(),
        owner_user_id: caller.user_id.clone(),
        owner_via: caller.via.clone(),
        approvals: Vec::new(),
        split_parent: None,
        status: ChangeStatus::Open,
        imported_from: None,
    };
    let mut txn = RefTxn::new(daemon.local_store().as_ref());
    txn.advance(
        repo_id,
        "main",
        main_rev_id,
        &principal_of(caller),
        now,
        "genesis",
    )?;
    let ms_entry = MainSeqEntry {
        revision: main_rev_id,
        tree: empty_tree,
        landed_ns: now,
    };
    txn.batch.put(
        KvPartition::MainSeq,
        main_seq_key(shard_for_ref(repo_id, "main"), repo_id, 1),
        ms_entry.encode().to_vec(),
    );
    txn.advance(
        repo_id,
        &change_ref_name(&cid),
        rev_id,
        &principal_of(caller),
        now,
        "open_plain",
    )?;
    stage_change_meta(&mut txn.batch, repo_id, &cid, &meta)
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;

    let mut ws_rec = IntKeyMap::new();
    ws_rec.insert(0, CborValue::text(repo_id));
    ws_rec.insert(1, CborValue::uint(1)); // UserWorkstation
    ws_rec.insert(2, CborValue::bytes(cid.as_bytes().to_vec()));
    ws_rec.insert(3, CborValue::bytes(main_rev_id.as_bytes().to_vec()));
    let encoded_rec = ws_rec
        .encode()
        .map_err(|e| CliError::domain(format!("CBOR encode failed: {e}"), Vec::new(), "wot st"))?;
    txn.batch
        .put(KvPartition::WsRec, ws_rec_key(ws_id), encoded_rec);
    daemon
        .local_store()
        .kv_write_batch(txn.batch)
        .map_err(|e| CliError::from(wot_workstation::WorkstationError::from(e)))?;

    let ws_state = WsStateRecord {
        repo_id: repo_id.to_owned(),
        last_synced_heads: BTreeMap::new(),
        unsynced_changes: vec![cid],
    };
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let default_store = ws_root_abs.join(SENTINEL_WOT_WS).join("local_store");
    let default_prompts = ws_root_abs.join(SENTINEL_WOT_WS).join("prompts");
    let actual_store = cfg.resolved_local_store_dir();
    let actual_prompts = cfg.prompts_dir();
    let marker = WorkspaceMarker {
        ws_id: ws_id.to_owned(),
        repo_id: repo_id.to_owned(),
        mode: WorkspaceMarkerMode::Plain,
        brain_addr: None,
        local_store_dir: portable_marker_subpath(&ws_root_abs, &default_store, &actual_store),
        prompts_dir: portable_marker_subpath(&ws_root_abs, &default_prompts, &actual_prompts),
        sparse_paths: Vec::new(),
    };
    write_workspace_marker(&ws_root_abs, &marker)?;

    register_plain_workspace(&daemon, &ws_root_abs, &marker)?;
    let snap = daemon.snapshot_working_copy(ws_id, caller)?;
    let mut change_heads = BTreeMap::new();
    if let Ok(Some(tip_meta)) = read_change_meta(daemon.local_store().as_ref(), repo_id, &cid)
        && let Some(tip) = tip_meta.tip()
    {
        change_heads.insert(
            cid,
            ChangeSnapshotState {
                head_rev: tip,
                revisions: tip_meta.revisions,
                description: tip_meta.description,
                status: tip_meta.status,
                owner_user_id: tip_meta.owner_user_id,
                split_parent: tip_meta.split_parent,
            },
        );
    }
    let baseline = WsStateSnapshot {
        repo_id: repo_id.to_owned(),
        current_change_id: Some(cid),
        base_rev: main_rev_id,
        working_tree: snap.tree_id,
        change_heads,
        ws_state,
    };
    write_cursor_snapshot(daemon.local_store().as_ref(), ws_id, &baseline)?;
    let _ = daemon.refresh_prompt(ws_id, false);
    let prefix = cid.to_k_to_z()[..cfg.ui.short_change_prefix_min.min(32)].to_owned();

    Ok(OpenWorkspaceReport {
        ws_id: ws_id.to_owned(),
        repo: repo_id.to_owned(),
        dir: ws_root_abs,
        main_seq: 1,
        current_change_id: cid,
        change_prefix: prefix,
        files_written: snap.changed_files.len(),
        files_skipped: snap.files_skipped,
        mode: "plain".to_owned(),
        fallback_to_plain: false,
        opaque_subtrees: Vec::new(),
        refused_paths: Vec::new(),
        symlink_fallbacks: snap.symlink_fallbacks,
    })
}

/// Execute one [`WsCmdAction`] directly in-process against a local plain workspace.
///
/// Enforces `WOT_AGENT_TOKEN` fail-closed against `KvPartition::Sessions` / `Users` so plain mode
/// never elevates an agent process to full user privileges (`WOT-BUG-1`).
pub async fn run_plain_ws_cmd(
    base_cfg: &WorkstationConfig,
    ws_root: &Path,
    marker: &WorkspaceMarker,
    caller: &SessionContext,
    action: WsCmdAction,
    mut args: serde_json::Value,
) -> Result<serde_json::Value, CliError> {
    let cfg = plain_config_for_workspace(base_cfg, ws_root, Some(marker));
    let daemon = WorkstationDaemon::open(cfg)?;
    let effective_caller = match env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty()) {
        Some(tok) => resolve_agent_session_from_store(daemon.local_store().as_ref(), &tok)?,
        None => caller.clone(),
    };
    register_plain_workspace(&daemon, ws_root, marker)?;

    if let Some(obj) = args.as_object_mut() {
        obj.entry("ws_id")
            .or_insert_with(|| serde_json::Value::String(marker.ws_id.clone()));
    }

    let val = handle_ws_cmd(&daemon, &effective_caller, None, action, args).await?;
    Ok(val)
}

/// Register a local workspace with `daemon`, hydrating `base_entries` from the stored tip tree
/// and persisted runtime (defaulting `scratch_paths` to `DEFAULT_SCRATCH_PATHS`).
pub fn register_plain_workspace(
    daemon: &WorkstationDaemon,
    ws_root: &Path,
    marker: &WorkspaceMarker,
) -> Result<(), CliError> {
    daemon.register_workspace_from_marker(ws_root, marker)?;
    let _ = read_ws_state(daemon.local_store().as_ref(), &marker.ws_id);
    Ok(())
}

/// Refuse brain-only commands in standalone plain mode with `BrainUnreachable` (exit 5).
#[must_use]
pub fn plain_brain_unreachable_err(action: &str) -> CliError {
    let next_cmd = match action {
        "sync" | "submit" | "handoff" => "wot bundle create @ -o changes.wotbundle",
        _ => "wot verify --local",
    };
    CliError::from_wire(
        WireErrorCode::BrainUnreachable,
        format!(
            "Cannot run 'wot {action}' in standalone plain mode because no Wot brain is connected."
        ),
        vec![
            "Configure workstation.brain_addr in ~/.config/wot/workstation.toml to connect to a brain."
                .to_owned(),
            "For offline sharing in plain mode, export changes with 'wot bundle create'."
                .to_owned(),
        ],
        next_cmd,
    )
}
