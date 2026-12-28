//! Non-destructive, multi-session named tree checkpoints backed by `KvPartition::Pins`
//! (`WOT-FEAT-2`).
//!
//! Each checkpoint stores an immutable CAS `TreeObject` reference keyed by caller-chosen name
//! (e.g. `<namespace>/<turn_id>`) in `KvPartition::Pins` (`checkpoint:<name>`) with key `0`
//! encoded as a single-element `[Bytes(tree_id)]` array so existing GC root scanners retain every
//! reachable object automatically. Creating or restoring a checkpoint never mutates `@`,
//! `RefHeads`, `ChangeMeta`, or `LocalOps` history (so it works seamlessly even when `@` is
//! clean or landed), preserves `.wotignore` / `.gitignore` ignored build artifacts (`WOT-BUG-5`),
//! and fails closed on purged blobs without writing placeholder stubs.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use wot_cache_mount::WorkspaceIgnoreMatcher;
use wot_cache_mount::cow::{ClonePolicy, HostFs, clone_file_with};
use wot_cache_mount::plain::{BaseEntry, ChangeKind, ScanOptions, content_blob_id, scan_workspace_changes};
use wot_merge::{read_blob_bytes, write_blob_bytes};
use wot_model::{
    CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, PrincipalKind, ScratchPathMatcher,
    TreeEntry, TreeObject, WotObject, check_windows_unsafe, detect_case_collisions,
    is_forbidden_git_component, is_forbidden_wot_ws_component, validate_repo_path,
    validate_symlink_target,
};
use wot_model::SessionContext;
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::{KvPartition, StoreBackend};
use wot_vcs::{principal_of, read_change_meta};

use crate::daemon::{
    WorkstationDaemon, build_tree_from_flat, check_agent_write_path, flatten_tree_entries,
    is_conflict_sidecar_path, protected_matcher_for_repo, read_file_nofollow,
    read_ws_change_and_base,
};
use crate::ws_sync::{
    create_native_symlink, inspect_tree_purge_and_missing, is_opaque_subtree, set_exec_mode,
    under_prefix,
};
use crate::{Result, WorkstationError, now_ns};

const CHECKPOINT_PIN_PREFIX: &str = "checkpoint:";
const MAX_CHECKPOINT_NAME_LEN: usize = 128;

/// Metadata describing a named checkpoint stored in `KvPartition::Pins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointMeta {
    pub name: String,
    pub repo_id: String,
    pub ws_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_id: Option<ObjectId>,
    pub created_ns: i64,
    pub description: String,
    pub created_by: String,
    pub entry_count: u64,
}

/// One path entry inside [`CheckpointDetail`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointTreeItem {
    pub path: String,
    pub kind: String,
    pub size: u64,
}

/// One path difference between the current live working copy and a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointDiffEntry {
    pub path: String,
    /// `"in_checkpoint_only"` | `"in_workspace_only"` | `"modified"`
    pub status: String,
}

/// Detailed view returned by [`checkpoint_show`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointDetail {
    pub meta: CheckpointMeta,
    pub entries: Vec<CheckpointTreeItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<Vec<CheckpointDiffEntry>>,
}

fn default_checkpoint_restore_action() -> String {
    "checkpoint_restore".to_owned()
}

/// Result returned by [`checkpoint_restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRestoreReport {
    pub dry_run: bool,
    #[serde(default = "default_checkpoint_restore_action")]
    pub action: String,
    #[serde(default)]
    pub would_mutate: bool,
    #[serde(default)]
    pub summary: String,
    pub name: String,
    pub ws_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_id: Option<ObjectId>,
    pub written: Vec<String>,
    pub deleted: Vec<String>,
    pub unchanged_count: usize,
    pub ignored_preserved_count: usize,
    pub symlink_fallbacks: Vec<String>,
}

/// Validate a caller-supplied checkpoint name (`<namespace>/<id>`, ASCII safe, no traversal).
pub fn validate_checkpoint_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_CHECKPOINT_NAME_LEN {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!(
                "checkpoint name must be 1..={MAX_CHECKPOINT_NAME_LEN} bytes (got {})",
                name.len()
            ),
        ));
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("//") {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("invalid checkpoint name `{name}`: empty or trailing slash"),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!(
                "invalid checkpoint name `{name}`: allowed characters are ASCII letters, digits, `.`, `_`, `-`, `/`"
            ),
        ));
    }
    for seg in name.split('/') {
        if seg == "." || seg == ".." || seg.is_empty() {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("invalid checkpoint name `{name}`: `.` or `..` segments are forbidden"),
            ));
        }
    }
    Ok(())
}

fn checkpoint_pin_key(name: &str) -> Vec<u8> {
    format!("{CHECKPOINT_PIN_PREFIX}{name}").into_bytes()
}

struct DecodedPin {
    tree_id: ObjectId,
    meta: CheckpointMeta,
}

fn encode_checkpoint_pin(tree_id: ObjectId, meta: &CheckpointMeta) -> Result<Vec<u8>> {
    let mut m = IntKeyMap::new();
    // Key 0 matches `collect_live_roots` and `wot_store::verify` format (`Array([Bytes(id)])`).
    m.insert(
        0,
        CborValue::Array(vec![CborValue::bytes(tree_id.as_bytes().to_vec())]),
    );
    m.insert(1, CborValue::text(meta.name.clone()));
    m.insert(2, CborValue::text(meta.repo_id.clone()));
    m.insert(3, CborValue::text(meta.ws_id.clone()));
    m.insert(4, CborValue::uint(u64::try_from(meta.created_ns).unwrap_or(0)));
    m.insert(5, CborValue::text(meta.description.clone()));
    m.insert(6, CborValue::text(meta.created_by.clone()));
    m.insert(7, CborValue::uint(meta.entry_count));
    Ok(m.encode()?)
}

fn decode_checkpoint_pin(key: &[u8], raw: &[u8], redact_tree_id: bool) -> Result<DecodedPin> {
    let key_name = std::str::from_utf8(key)
        .ok()
        .and_then(|s| s.strip_prefix(CHECKPOINT_PIN_PREFIX))
        .ok_or_else(|| WorkstationError::Model("invalid checkpoint pin key".into()))?;
    let cv = CborValue::decode(raw)?;
    let mut r = IntMapReader::from_value(&cv)
        .map_err(|e| WorkstationError::Model(format!("invalid checkpoint record: {e}")))?;
    let tree_arr = r
        .take_req(0)
        .map_err(|e| WorkstationError::Model(format!("checkpoint missing root array: {e}")))?;
    let CborValue::Array(items) = tree_arr else {
        return Err(WorkstationError::Model("checkpoint key 0 must be array".into()));
    };
    let Some(CborValue::Bytes(tb)) = items.first() else {
        return Err(WorkstationError::Model("checkpoint root array empty".into()));
    };
    let tree_id = ObjectId::from_slice(tb)?;
    let name = match r.take_opt(1) {
        Some(CborValue::Text(s)) => s.clone(),
        _ => key_name.to_owned(),
    };
    let repo_id = match r.take_opt(2) {
        Some(CborValue::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let ws_id = match r.take_opt(3) {
        Some(CborValue::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let created_ns = match r.take_opt(4) {
        Some(v) => v.as_i64().unwrap_or(0),
        None => 0,
    };
    let description = match r.take_opt(5) {
        Some(CborValue::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let created_by = match r.take_opt(6) {
        Some(CborValue::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let entry_count = match r.take_opt(7) {
        Some(v) => v.as_u64().unwrap_or(0),
        None => 0,
    };
    Ok(DecodedPin {
        tree_id,
        meta: CheckpointMeta {
            name,
            repo_id,
            ws_id,
            tree_id: (!redact_tree_id).then_some(tree_id),
            created_ns,
            description,
            created_by,
            entry_count,
        },
    })
}

fn is_agent(caller: &SessionContext) -> bool {
    caller.principal_kind != PrincipalKind::User
}

fn check_repo_scope(caller: &SessionContext, repo_id: &str) -> Result<()> {
    if caller.revoked || now_ns() >= caller.expires_ns {
        return Err(WorkstationError::domain(
            WireErrorCode::Unauthenticated,
            "session is revoked or expired",
        ));
    }
    if let wot_model::RepoScope::Allow(set) = &caller.grant.repos
        && !set.contains(repo_id)
    {
        return Err(WorkstationError::domain(
            WireErrorCode::GrantDenied,
            format!("session grant does not include repository `{repo_id}`"),
        ));
    }
    Ok(())
}

fn effective_scratch_paths(scratch_paths: &[String]) -> Vec<String> {
    if scratch_paths.is_empty() {
        wot_derived::owners::default_scratch_paths()
    } else {
        scratch_paths.to_vec()
    }
}

fn current_ws_base_tree(store: &dyn StoreBackend, ws_id: &str, repo_id: &str) -> Result<ObjectId> {
    let (cid_opt, base_rev) = read_ws_change_and_base(store, ws_id)?;
    if let Some(cid) = cid_opt
        && let Some(meta) = read_change_meta(store, repo_id, &cid)?
        && let Some(tip) = meta.tip()
        && let Ok(rev) = wot_merge::load_revision(store, &tip)
    {
        return Ok(rev.tree);
    }
    if base_rev != ObjectId::ZERO
        && let Ok(rev) = wot_merge::load_revision(store, &base_rev)
    {
        return Ok(rev.tree);
    }
    let empty = TreeObject::new(Vec::new(), None)?;
    Ok(store.put_model_object(&WotObject::Tree(empty))?)
}

fn verify_tree_clean_and_present(
    daemon: &WorkstationDaemon,
    tree_id: ObjectId,
) -> Result<BTreeMap<String, TreeEntry>> {
    let store = daemon.local_store().as_ref();
    let cache = daemon.object_cache();
    let (purged, missing) = inspect_tree_purge_and_missing(store, tree_id)?;
    if let Some(purged_oid) = purged {
        return Err(WorkstationError::domain(
            WireErrorCode::Purged,
            format!("checkpoint references purged object {purged_oid}"),
        ));
    }
    if cache.is_purged(&tree_id) {
        return Err(WorkstationError::domain(
            WireErrorCode::Purged,
            format!("checkpoint root tree {tree_id} was purged"),
        ));
    }
    if missing > 0 {
        return Err(WorkstationError::domain(
            WireErrorCode::MissingObject,
            format!("checkpoint tree {tree_id} is missing {missing} object(s) from local_store"),
        ));
    }

    let flat = flatten_tree_entries(store, &tree_id, "")?;
    for entry in flat.values() {
        if let EntryId::Wot(oid) = entry.id {
            if store.is_purged(&oid)? || cache.is_purged(&oid) {
                return Err(WorkstationError::domain(
                    WireErrorCode::Purged,
                    format!("checkpoint references purged object {oid}"),
                ));
            }
            if matches!(
                entry.kind,
                EntryKind::File | EntryKind::Exec | EntryKind::Symlink | EntryKind::Conflict
            ) && !store.has_obj(&oid)?
            {
                return Err(WorkstationError::domain(
                    WireErrorCode::MissingObject,
                    format!("checkpoint references missing object {oid}"),
                ));
            }
            if matches!(entry.kind, EntryKind::File | EntryKind::Exec)
                && let Ok(raw) = store.get_obj(&oid)
                && let Ok(WotObject::Blob(wot_model::BlobObject::Chunked { chunks, .. })) =
                    WotObject::from_cbor_bytes(&raw)
            {
                for ch in chunks {
                    if store.is_purged(&ch.chunk_id)? || cache.is_purged(&ch.chunk_id) {
                        return Err(WorkstationError::domain(
                            WireErrorCode::Purged,
                            format!("checkpoint references purged blob chunk {}", ch.chunk_id),
                        ));
                    }
                    if !store.has_obj(&ch.chunk_id)? {
                        return Err(WorkstationError::domain(
                            WireErrorCode::MissingObject,
                            format!("checkpoint references missing blob chunk {}", ch.chunk_id),
                        ));
                    }
                }
            }
        }
    }
    Ok(flat)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LiveEntry {
    File { id: ObjectId, exec: bool },
    Symlink { id: ObjectId },
}

fn collect_live_workspace_map(
    daemon: &WorkstationDaemon,
    ws_id: &str,
) -> Result<(BTreeMap<String, LiveEntry>, usize)> {
    let info = daemon.workspace_info(ws_id)?;
    let scan_opts = ScanOptions {
        scratch_paths: effective_scratch_paths(&info.scratch_paths),
        unmounted_prefixes: info.unmounted_prefixes.clone(),
        force_rehash: false,
    };
    let scan = scan_workspace_changes(&info.ws_root, &info.base_entries, &scan_opts)?;

    let mut live = BTreeMap::new();
    for (p, be) in &scan.unchanged {
        if is_conflict_sidecar_path(p) {
            continue;
        }
        match be {
            BaseEntry::File { id, exec, .. } => {
                live.insert(p.clone(), LiveEntry::File { id: *id, exec: *exec });
            }
            BaseEntry::Symlink { target } => {
                live.insert(
                    p.clone(),
                    LiveEntry::Symlink {
                        id: content_blob_id(target.as_bytes())?,
                    },
                );
            }
        }
    }
    for ch in &scan.changes {
        if is_conflict_sidecar_path(&ch.path) {
            continue;
        }
        match ch.kind {
            ChangeKind::Deleted => {
                live.remove(&ch.path);
            }
            ChangeKind::Added | ChangeKind::Modified | ChangeKind::ModeChanged => {
                if let Some(target) = &ch.symlink_target {
                    live.insert(
                        ch.path.clone(),
                        LiveEntry::Symlink {
                            id: content_blob_id(target.as_bytes())?,
                        },
                    );
                } else if let Some(id) = ch.new_id {
                    live.insert(ch.path.clone(), LiveEntry::File { id, exec: ch.exec });
                }
            }
        }
    }
    Ok((live, scan.ignored_skipped))
}

fn prune_empty_parent_dirs(
    ws_root: &Path,
    rel_file: &str,
    ignore_matcher: &WorkspaceIgnoreMatcher,
    scratch_matcher: &ScratchPathMatcher,
) {
    let Some(rel_parent) = Path::new(rel_file).parent() else {
        return;
    };
    let mut cur_rel = rel_parent.to_string_lossy().replace('\\', "/");
    while !cur_rel.is_empty() {
        if scratch_matcher.is_match(&cur_rel)
            || ignore_matcher.is_ignored_path(&cur_rel, true)
            || cur_rel
                .split('/')
                .any(|c| is_forbidden_git_component(c) || is_forbidden_wot_ws_component(c))
        {
            break;
        }
        let full_dir = ws_root.join(&cur_rel);
        if fs::remove_dir(&full_dir).is_err() {
            break;
        }
        if let Some(idx) = cur_rel.rfind('/') {
            cur_rel.truncate(idx);
        } else {
            cur_rel.clear();
        }
    }
}

/// Create (or overwrite with `force = true`) a named working-tree checkpoint in `KvPartition::Pins`.
///
/// Captures the live working tree without mutating `@`, `RefHeads`, `ChangeMeta`, or `LocalOps`.
pub fn checkpoint_create(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    name: &str,
    description: &str,
    force: bool,
) -> Result<CheckpointMeta> {
    validate_checkpoint_name(name)?;
    let lock = daemon.locks().get(ws_id);
    let _guard = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    check_repo_scope(caller, &info.repo_id)?;

    let store = daemon.local_store().as_ref();
    let pin_key = checkpoint_pin_key(name);
    if !force && store.kv_get(KvPartition::Pins, &pin_key)?.is_some() {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            format!("checkpoint `{name}` already exists (pass force=true to overwrite)"),
        ));
    }

    let scan_opts = ScanOptions {
        scratch_paths: effective_scratch_paths(&info.scratch_paths),
        unmounted_prefixes: info.unmounted_prefixes.clone(),
        force_rehash: false,
    };
    let scan = scan_workspace_changes(&info.ws_root, &info.base_entries, &scan_opts)?;
    if is_agent(caller) {
        let protected = protected_matcher_for_repo(store, &info.repo_id);
        for ch in &scan.changes {
            if is_conflict_sidecar_path(&ch.path) {
                continue;
            }
            check_agent_write_path(caller, &info.repo_id, &ch.path, &protected)?;
        }
    }

    let base_tree_id = current_ws_base_tree(store, ws_id, &info.repo_id)?;
    let mut tree_map = flatten_tree_entries(store, &base_tree_id, "")?;

    for ch in &scan.changes {
        if is_conflict_sidecar_path(&ch.path) {
            continue;
        }
        match ch.kind {
            ChangeKind::Deleted => {
                if !info.unmounted_prefixes.iter().any(|p| under_prefix(&ch.path, p)) {
                    tree_map.remove(&ch.path);
                }
            }
            ChangeKind::Added | ChangeKind::Modified | ChangeKind::ModeChanged => {
                if let Some(target) = &ch.symlink_target {
                    let (blob_id, size) = write_blob_bytes(store, target.as_bytes())?;
                    let _ = daemon.object_cache().ingest_content(target.as_bytes());
                    tree_map.insert(
                        ch.path.clone(),
                        TreeEntry {
                            name: Vec::new(),
                            kind: EntryKind::Symlink,
                            id: EntryId::Wot(blob_id),
                            size,
                        },
                    );
                } else {
                    let full = info.ws_root.join(&ch.path);
                    let bytes = read_file_nofollow(&full)?;
                    let (blob_id, size) = write_blob_bytes(store, &bytes)?;
                    let _ = daemon.object_cache().ingest_content(&bytes);
                    let kind = if ch.exec {
                        EntryKind::Exec
                    } else {
                        EntryKind::File
                    };
                    tree_map.insert(
                        ch.path.clone(),
                        TreeEntry {
                            name: Vec::new(),
                            kind,
                            id: EntryId::Wot(blob_id),
                            size,
                        },
                    );
                }
            }
        }
    }

    let tree_id = build_tree_from_flat(store, &tree_map)?;
    let entry_count = u64::try_from(tree_map.len()).unwrap_or(u64::MAX);
    let agent = is_agent(caller);
    let stored_meta = CheckpointMeta {
        name: name.to_owned(),
        repo_id: info.repo_id.clone(),
        ws_id: ws_id.to_owned(),
        tree_id: (!agent).then_some(tree_id),
        created_ns: now_ns(),
        description: description.to_owned(),
        created_by: principal_of(caller),
        entry_count,
    };
    let encoded = encode_checkpoint_pin(tree_id, &stored_meta)?;
    store.kv_put(KvPartition::Pins, &pin_key, &encoded)?;
    Ok(stored_meta)
}

/// List stored checkpoints from `KvPartition::Pins`, optionally filtered by `prefix`.
pub fn checkpoint_list(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    prefix: Option<&str>,
) -> Result<Vec<CheckpointMeta>> {
    let store = daemon.local_store().as_ref();
    let agent = is_agent(caller);
    let scan_prefix = match prefix.filter(|p| !p.is_empty()) {
        Some(p) => format!("{CHECKPOINT_PIN_PREFIX}{}", p.trim_start_matches('/')).into_bytes(),
        None => CHECKPOINT_PIN_PREFIX.as_bytes().to_vec(),
    };
    let mut out = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::Pins, &scan_prefix)? {
        let Ok(decoded) = decode_checkpoint_pin(&k, &v, agent) else {
            continue;
        };
        if let wot_model::RepoScope::Allow(set) = &caller.grant.repos
            && !decoded.meta.repo_id.is_empty()
            && !set.contains(&decoded.meta.repo_id)
        {
            continue;
        }
        out.push(decoded.meta);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.created_ns.cmp(&b.created_ns)));
    Ok(out)
}

/// Inspect a stored checkpoint and optionally diff its tree against the live workspace.
pub fn checkpoint_show(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id_override: Option<&str>,
    name: &str,
    include_diff: bool,
) -> Result<CheckpointDetail> {
    validate_checkpoint_name(name)?;
    let store = daemon.local_store().as_ref();
    let pin_key = checkpoint_pin_key(name);
    let raw = store.kv_get(KvPartition::Pins, &pin_key)?.ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("checkpoint `{name}` not found"),
        )
    })?;
    let agent = is_agent(caller);
    let decoded = decode_checkpoint_pin(&pin_key, &raw, agent)?;
    if !decoded.meta.repo_id.is_empty() {
        check_repo_scope(caller, &decoded.meta.repo_id)?;
    }

    let flat = verify_tree_clean_and_present(daemon, decoded.tree_id)?;
    let mut entries = Vec::new();
    for (path, entry) in &flat {
        if agent && !caller.grant.allows_read(&decoded.meta.repo_id, path) {
            continue;
        }
        let kind = match entry.kind {
            EntryKind::File => "file",
            EntryKind::Exec => "exec",
            EntryKind::Symlink => "symlink",
            EntryKind::Tree => "tree",
            EntryKind::Gitlink => "gitlink",
            EntryKind::Conflict => "conflict",
        };
        entries.push(CheckpointTreeItem {
            path: path.clone(),
            kind: kind.to_owned(),
            size: entry.size,
        });
    }

    let diff = if include_diff {
        let target_ws = ws_id_override.unwrap_or(&decoded.meta.ws_id);
        let lock = daemon.locks().get(target_ws);
        let _guard = lock.lock();
        let (live, _) = collect_live_workspace_map(daemon, target_ws)?;
        let mut all_paths = BTreeSet::new();
        for p in flat.keys() {
            if !agent || caller.grant.allows_read(&decoded.meta.repo_id, p) {
                all_paths.insert(p.clone());
            }
        }
        for p in live.keys() {
            if !agent || caller.grant.allows_read(&decoded.meta.repo_id, p) {
                all_paths.insert(p.clone());
            }
        }
        let mut diffs = Vec::new();
        for p in all_paths {
            match (flat.get(&p), live.get(&p)) {
                (Some(_), None) => diffs.push(CheckpointDiffEntry {
                    path: p,
                    status: "in_checkpoint_only".to_owned(),
                }),
                (None, Some(_)) => diffs.push(CheckpointDiffEntry {
                    path: p,
                    status: "in_workspace_only".to_owned(),
                }),
                (Some(ce), Some(le)) => {
                    let same = match (ce.kind, ce.id, le) {
                        (EntryKind::File, EntryId::Wot(cid), LiveEntry::File { id, exec: false })
                            if cid == *id =>
                        {
                            true
                        }
                        (EntryKind::Exec, EntryId::Wot(cid), LiveEntry::File { id, exec: true })
                            if cid == *id =>
                        {
                            true
                        }
                        (EntryKind::Symlink, EntryId::Wot(cid), LiveEntry::Symlink { id })
                            if cid == *id =>
                        {
                            true
                        }
                        _ => false,
                    };
                    if !same {
                        diffs.push(CheckpointDiffEntry {
                            path: p,
                            status: "modified".to_owned(),
                        });
                    }
                }
                (None, None) => {}
            }
        }
        Some(diffs)
    } else {
        None
    };

    Ok(CheckpointDetail {
        meta: decoded.meta,
        entries,
        diff,
    })
}

/// Non-destructively restore working-tree differences from checkpoint `name` onto `ws_id`,
/// preserving `.wotignore` / `.gitignore` ignored artifacts and never mutating `@`, `RefHeads`,
/// `ChangeMeta`, or `LocalOps`.
pub fn checkpoint_restore(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    name: &str,
    dry_run: bool,
) -> Result<CheckpointRestoreReport> {
    validate_checkpoint_name(name)?;
    let lock = daemon.locks().get(ws_id);
    let _guard = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    check_repo_scope(caller, &info.repo_id)?;

    let store = daemon.local_store().as_ref();
    let pin_key = checkpoint_pin_key(name);
    let raw = store.kv_get(KvPartition::Pins, &pin_key)?.ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("checkpoint `{name}` not found"),
        )
    })?;
    let agent = is_agent(caller);
    let decoded = decode_checkpoint_pin(&pin_key, &raw, agent)?;
    if !decoded.meta.repo_id.is_empty() && decoded.meta.repo_id != info.repo_id {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            format!(
                "checkpoint `{name}` belongs to repository `{}`, not `{}`",
                decoded.meta.repo_id, info.repo_id
            ),
        ));
    }

    // Fail closed BEFORE touching any files on disk if any object in the checkpoint was purged or missing.
    let flat = verify_tree_clean_and_present(daemon, decoded.tree_id)?;
    let host = HostFs::detect(&info.ws_root);
    let mut colliding = HashSet::new();
    if host.case_insensitive {
        let raw_keys: Vec<&[u8]> = flat.keys().map(String::as_bytes).collect();
        for c in detect_case_collisions(raw_keys) {
            if let wot_model::CaseCollision::FoldCollision { paths, .. } = c {
                colliding.extend(paths);
            }
        }
    }

    let mut desired: BTreeMap<String, TreeEntry> = BTreeMap::new();
    for (path, entry) in &flat {
        if validate_repo_path(path).is_err()
            || colliding.contains(path)
            || (host.windows_rules && check_windows_unsafe(path).is_some())
            || info.acl_deny_prefixes.iter().any(|p| under_prefix(path, p))
            || info.unmounted_prefixes.iter().any(|p| under_prefix(path, p))
            || info
                .sparse_paths
                .as_ref()
                .is_some_and(|sp| !sp.iter().any(|p| under_prefix(path, p)))
        {
            continue;
        }
        if entry.kind == EntryKind::Tree && is_opaque_subtree(store, &entry.id) {
            continue;
        }
        desired.insert(path.clone(), entry.clone());
    }

    let (live, ignored_preserved_count) = collect_live_workspace_map(daemon, ws_id)?;
    let scratch_paths = effective_scratch_paths(&info.scratch_paths);
    let scratch_matcher = ScratchPathMatcher::from_lossy(&scratch_paths);
    let ignore_matcher = WorkspaceIgnoreMatcher::from_workspace(&info.ws_root);

    let mut to_delete: Vec<String> = Vec::new();
    for live_path in live.keys() {
        if !desired.contains_key(live_path)
            && !scratch_matcher.is_match(live_path)
            && !info.unmounted_prefixes.iter().any(|p| under_prefix(live_path, p))
            && !ignore_matcher.is_ignored_path(live_path, false)
        {
            to_delete.push(live_path.clone());
        }
    }

    let mut to_write: Vec<(String, TreeEntry)> = Vec::new();
    let mut unchanged_count = 0usize;
    for (path, entry) in &desired {
        if entry.kind == EntryKind::Conflict {
            continue;
        }
        let disk_exists = fs::symlink_metadata(info.ws_root.join(path)).is_ok();
        let unchanged = disk_exists
            && live.get(path).is_some_and(|le| match (entry.kind, entry.id, le) {
                (EntryKind::File, EntryId::Wot(cid), LiveEntry::File { id, exec: false }) => {
                    cid == *id
                }
                (EntryKind::Exec, EntryId::Wot(cid), LiveEntry::File { id, exec: true }) => {
                    cid == *id
                }
                (EntryKind::Symlink, EntryId::Wot(cid), LiveEntry::Symlink { id }) => cid == *id,
                _ => false,
            });
        if unchanged {
            unchanged_count += 1;
        } else {
            to_write.push((path.clone(), entry.clone()));
        }
    }

    if agent {
        let protected = protected_matcher_for_repo(store, &info.repo_id);
        for (path, _) in &to_write {
            check_agent_write_path(caller, &info.repo_id, path, &protected)?;
        }
        for path in &to_delete {
            check_agent_write_path(caller, &info.repo_id, path, &protected)?;
        }
    }

    let written_paths: Vec<String> = to_write.iter().map(|(p, _)| p.clone()).collect();
    let mut symlink_fallbacks = Vec::new();

    if !dry_run {
        for del_path in &to_delete {
            let full = info.ws_root.join(del_path);
            let _ = fs::remove_file(&full);
            prune_empty_parent_dirs(&info.ws_root, del_path, &ignore_matcher, &scratch_matcher);
        }
        for (path, entry) in &to_write {
            let dst = info.ws_root.join(path);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            match (entry.kind, entry.id) {
                (EntryKind::Tree, _) => {
                    fs::create_dir_all(&dst)?;
                }
                (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                    let exec = entry.kind == EntryKind::Exec;
                    let _ = fs::remove_file(&dst);
                    let cache_path = match daemon.object_cache().content_path(&blob_id) {
                        Ok(p) => p,
                        Err(_) => {
                            let bytes = read_blob_bytes(store, &blob_id)?;
                            let ingested = daemon.object_cache().ingest_content(&bytes)?;
                            daemon.object_cache().content_path(&ingested)?
                        }
                    };
                    clone_file_with(&cache_path, &dst, ClonePolicy::Auto)?;
                    set_exec_mode(&dst, exec)?;
                }
                (EntryKind::Symlink, EntryId::Wot(blob_id)) => {
                    let target_bytes = read_blob_bytes(store, &blob_id)?;
                    let target = String::from_utf8_lossy(&target_bytes).into_owned();
                    validate_symlink_target(path, target.as_bytes())?;
                    let _ = fs::remove_file(&dst);
                    if create_native_symlink(&target, &dst).is_err() {
                        fs::write(&dst, target.as_bytes())?;
                        symlink_fallbacks.push(path.clone());
                    }
                }
                _ => {}
            }
        }
    }

    let would_mutate = !written_paths.is_empty() || !to_delete.is_empty();
    let summary = if dry_run {
        format!(
            "would restore checkpoint `{name}` ({} written, {} deleted)",
            written_paths.len(),
            to_delete.len()
        )
    } else {
        format!(
            "restored checkpoint `{name}` ({} written, {} deleted)",
            written_paths.len(),
            to_delete.len()
        )
    };

    Ok(CheckpointRestoreReport {
        dry_run,
        action: "checkpoint_restore".to_owned(),
        would_mutate,
        summary,
        name: name.to_owned(),
        ws_id: ws_id.to_owned(),
        tree_id: (!agent).then_some(decoded.tree_id),
        written: written_paths,
        deleted: to_delete,
        unchanged_count,
        ignored_preserved_count,
        symlink_fallbacks,
    })
}

/// Delete a named checkpoint from `KvPartition::Pins` (returns `true` if one existed).
pub fn checkpoint_delete(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    name: &str,
) -> Result<bool> {
    validate_checkpoint_name(name)?;
    let store = daemon.local_store().as_ref();
    let pin_key = checkpoint_pin_key(name);
    if let Some(raw) = store.kv_get(KvPartition::Pins, &pin_key)? {
        let decoded = decode_checkpoint_pin(&pin_key, &raw, false)?;
        if !decoded.meta.repo_id.is_empty() {
            check_repo_scope(caller, &decoded.meta.repo_id)?;
        }
        return Ok(store.kv_delete(KvPartition::Pins, &pin_key)?);
    }
    Ok(false)
}
