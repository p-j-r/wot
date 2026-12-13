//! Standalone G1 plain local repository mode (`local_mode.rs`, §8.2, §23 G1).
//!
//! Runs local Wot commands (`open`, `start`, `switch`, `st`, `diff`, `graph`, `desc`, `split`,
//! `fold`, `move`, `drop`, `resolve`, `undo`, `redo`, `history`, `bundle`) against a local plain
//! workspace stored under `.wot-ws/` without requiring a remote brain or background daemon.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use wot_cache_mount::plain::BaseEntry;
use wot_merge::load_revision;
use wot_model::{
    CborValue, ChangeId, ChangeStatus, EntryId, EntryKind, IntKeyMap, IntMapReader, Provenance,
    RevisionObject, SENTINEL_WOT_WS, SessionContext, Timestamps, TreeObject, WotObject,
};
use wot_proto::{ObjectId, WireErrorCode, WsCmdAction};
use wot_store::fjall_kv::{MainSeqEntry, main_seq_key, ws_rec_key};
use wot_store::{KvPartition, StoreBackend, shard_for_ref};
use wot_vcs::{ChangeMeta, RefTxn, change_ref_name, principal_of, read_change_meta, stage_change_meta};
use wot_workstation::ws_sync::handle_ws_cmd;
use wot_workstation::{
    ChangeSnapshotState, OpenWorkspaceReport, WorkstationConfig, WorkstationDaemon,
    WorkspaceRegistration, WsStateSnapshot, now_ns, read_ws_state, write_cursor_snapshot,
    write_ws_state, local_ops::WsStateRecord,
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
        .map(Path::new)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| sentinel.join("local_store"));
    cfg.workstation.local_store_dir = store_dir.to_string_lossy().into_owned();
    cfg.workstation.change_notify_hint = false;
    cfg.workstation.brain_addr = None;
    cfg
}

/// Initialize a fresh G1 plain local workspace at `ws_root` without a brain.
pub fn init_plain_workspace(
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

    let marker = WorkspaceMarker {
        ws_id: ws_id.to_owned(),
        repo_id: repo_id.to_owned(),
        mode: WorkspaceMarkerMode::Plain,
        brain_addr: None,
        local_store_dir: Some(cfg.resolved_local_store_dir().to_string_lossy().into_owned()),
        prompts_dir: Some(cfg.prompts_dir().to_string_lossy().into_owned()),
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

/// Execute one [`WsCmdAction`] against a local plain workspace without a daemon or brain.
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
    register_plain_workspace(&daemon, ws_root, marker)?;

    if let Some(obj) = args.as_object_mut() {
        obj.entry("ws_id")
            .or_insert_with(|| serde_json::Value::String(marker.ws_id.clone()));
    }

    let val = handle_ws_cmd(&daemon, caller, None, action, args).await?;
    Ok(val)
}

/// Register a local workspace with `daemon`, hydrating `base_entries` from the stored tip tree
/// and on-disk mtimes so unchanged files are not re-hashed on every invocation.
pub fn register_plain_workspace(
    daemon: &WorkstationDaemon,
    ws_root: &Path,
    marker: &WorkspaceMarker,
) -> Result<(), CliError> {
    let store = daemon.local_store().as_ref();
    let base_entries = hydrate_base_entries(store, &marker.ws_id, &marker.repo_id);
    let main_seq = wot_vcs::main_tip(store, &marker.repo_id)
        .ok()
        .flatten()
        .map_or(0, |(seq, _)| seq);
    let sparse_paths = if marker.mode == WorkspaceMarkerMode::Sparse && !marker.sparse_paths.is_empty() {
        Some(marker.sparse_paths.clone())
    } else {
        None
    };

    daemon.register_workspace(WorkspaceRegistration {
        ws_id: marker.ws_id.clone(),
        repo_id: marker.repo_id.clone(),
        ws_root: ws_root.to_path_buf(),
        sparse_paths,
        unmounted_prefixes: Vec::new(),
        acl_deny_prefixes: Vec::new(),
        scratch_paths: Vec::new(),
        base_entries,
        symlink_fallbacks: Vec::new(),
        main_seq,
    })?;
    let _ = read_ws_state(store, &marker.ws_id);
    Ok(())
}

fn hydrate_base_entries(
    store: &dyn StoreBackend,
    ws_id: &str,
    repo_id: &str,
) -> BTreeMap<String, BaseEntry> {
    let mut out = BTreeMap::new();
    let Ok(Some(raw)) = store.kv_get(KvPartition::WsRec, &ws_rec_key(ws_id)) else {
        return out;
    };
    let Ok(val) = CborValue::decode(&raw) else {
        return out;
    };
    let Ok(mut r) = IntMapReader::from_value(&val) else {
        return out;
    };
    let cid = match r.take_opt(2) {
        Some(CborValue::Bytes(b)) => match ChangeId::from_slice(b) {
            Ok(c) => c,
            Err(_) => return out,
        },
        _ => return out,
    };
    let Ok(Some(meta)) = read_change_meta(store, repo_id, &cid) else {
        return out;
    };
    let Some(tip) = meta.tip() else {
        return out;
    };
    let Ok(rev) = load_revision(store, &tip) else {
        return out;
    };
    collect_base_from_tree(store, &rev.tree, "", &mut out);
    out
}

fn collect_base_from_tree(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, BaseEntry>,
) {
    let Ok(tree) = wot_merge::load_tree(store, tree_id) else {
        return;
    };
    for e in tree.entries {
        let name = String::from_utf8_lossy(&e.name);
        let rel = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let EntryId::Wot(eid) = e.id else { continue };
        match e.kind {
            EntryKind::Tree => collect_base_from_tree(store, &eid, &rel, out),
            EntryKind::File | EntryKind::Exec => {
                out.insert(
                    rel,
                    BaseEntry::File {
                        id: eid,
                        size: e.size,
                        exec: e.kind == EntryKind::Exec,
                        mtime_ns: None,
                    },
                );
            }
            EntryKind::Symlink => {
                if let Ok(bytes) = wot_merge::read_blob_bytes(store, &eid) {
                    let target = String::from_utf8_lossy(&bytes).into_owned();
                    out.insert(rel, BaseEntry::Symlink { target });
                }
            }
            EntryKind::Conflict | EntryKind::Gitlink => {}
        }
    }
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
