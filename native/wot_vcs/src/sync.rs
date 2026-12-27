//! Brain/workstation sync (`sync_pull`, `sync_push`) and offline bundles (`GRVBNDL1`, §8.1, §9.1,
//! §21.2, §22.2 item 3 & 5).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::RwLock;

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wot_merge::{
    MergeBaseSpec, MergeContext, RevisionOrTree, SideOrigin, compute_changed_entries,
    load_conflict, load_revision, load_tree, three_way_merge_trees,
};
use wot_model::{
    ByChain, CborValue, ChangeId, ChangeStatus, EntryId, EntryKind, IntKeyMap,
    IntMapReader, PrincipalKind, RevisionObject, TreeObject, ViaEntry, WotObject,
    is_forbidden_git_component, validate_raw_repo_path_bytes, validate_symlink_target,
    verify_attribution,
};
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::api::{WotVcsEngine, cid_str, principal_of};
use crate::traits::{
    Approval, ChangeMeta, ImportedFrom, RefTxn, VcsError, VcsResult, change_ref_name,
    main_entries_since, main_tip, read_change_meta, stage_change_meta,
};

/// Magic prefix of a Wot bundle (`GRVBNDL1`, §8.1).
pub const BUNDLE_MAGIC: &[u8; 8] = b"GRVBNDL1";
/// Domain label signed by a brain when creating a verified bundle.
pub const BUNDLE_SIGN_DOMAIN: &[u8] = b"wot-bundle-v1";
/// Magic prefix of an encoded sync object stream.
pub const SYNC_PACK_MAGIC: &[u8; 8] = b"WOTSYNC1";

// ─────────────────────────────── wire types ───────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMainEntry {
    pub main_seq: u64,
    pub revision_id: ObjectId,
    pub tree_id: ObjectId,
    pub landed_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChangeHead {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
    pub status: ChangeStatus,
    pub description: String,
    pub owner_user_id: String,
    pub owner_via: Vec<ViaEntry>,
    pub approvals: Vec<Approval>,
    pub split_parent: Option<ChangeId>,
    pub imported_from: Option<ImportedFrom>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTomb {
    pub epoch: u64,
    pub blob_id: ObjectId,
    pub scrubbed_chunks: Vec<ObjectId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPullResponse {
    pub repo: String,
    pub main_tip_seq: u64,
    pub main_entries: Vec<SyncMainEntry>,
    pub change_heads: Vec<SyncChangeHead>,
    pub brain_purge_epoch: u64,
    pub missed_tombs: Vec<SyncTomb>,
    /// Verified object closure (unreadable ACL subtrees omitted so opaque tree IDs remain valid).
    pub objects: Vec<Vec<u8>>,
    /// Encoded `WOTSYNC1` stream of `objects`.
    pub pack_stream: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChangeHeadRef {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPushChange {
    pub change_id: ChangeId,
    pub head_rev: ObjectId,
    #[serde(default)]
    pub base_rev: Option<ObjectId>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub split_parent: Option<ChangeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPushRequest {
    pub repo: String,
    #[serde(default)]
    pub base_heads: Vec<SyncChangeHeadRef>,
    pub changes: Vec<SyncPushChange>,
    #[serde(default)]
    pub objects: Vec<Vec<u8>>,
    #[serde(default)]
    pub pack_stream: Vec<u8>,
    #[serde(default = "default_true")]
    pub rebase_onto_main: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedChange {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
    pub moved: bool,
    pub merged_with_remote: bool,
    pub approvals_preserved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedConflict {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
    pub onto_rev: ObjectId,
    pub conflict_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUpdate {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
    pub status: ChangeStatus,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPushResponse {
    pub synced: Vec<SyncedChange>,
    pub moved_conflicts: Vec<MovedConflict>,
    pub remote_updates: Vec<RemoteUpdate>,
    pub main_tip_seq: u64,
    pub main_tip_rev: Option<ObjectId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedChangeResult {
    pub change_id: ChangeId,
    pub rev_id: ObjectId,
    pub by: ByChain,
    pub imported_from: ImportedFrom,
}

// ─────────────────────────────── overlay store ───────────────────────────────

/// Read-through, buffered `StoreBackend` so incoming objects and merge products are validated
/// completely before any bytes enter the real store.
struct OverlayStore<'a> {
    base: &'a dyn StoreBackend,
    pending: RwLock<BTreeMap<ObjectId, Vec<u8>>>,
}

impl<'a> OverlayStore<'a> {
    fn new(base: &'a dyn StoreBackend) -> Self {
        Self {
            base,
            pending: RwLock::new(BTreeMap::new()),
        }
    }

    fn insert_validated(&self, bytes: Vec<u8>, max_blob_bytes: u64) -> VcsResult<ObjectId> {
        let obj = WotObject::from_cbor_bytes(&bytes)?;
        match &obj {
            WotObject::Blob(b) if b.total_size() > max_blob_bytes => {
                return Err(VcsError::new(
                    WireErrorCode::SizeLimitExceeded,
                    format!("blob size {} exceeds max_blob_bytes ({max_blob_bytes})", b.total_size()),
                ));
            }
            WotObject::Tree(t) => validate_tree_entries(t)?,
            _ => {}
        }
        let id = ObjectId::hash_bytes(&bytes);
        if self.base.is_purged(&id)? {
            return Err(VcsError::new(
                WireErrorCode::Purged,
                format!("object {id} has been purged and cannot be re-uploaded"),
            ));
        }
        if !self.base.has_obj(&id)? {
            self.pending
                .write()
                .expect("overlay lock")
                .insert(id, bytes);
        }
        Ok(id)
    }

    fn flush_to_base(&self) -> VcsResult<()> {
        let map = self.pending.read().expect("overlay lock");
        for bytes in map.values() {
            self.base.put_obj(bytes)?;
        }
        Ok(())
    }
}

impl StoreBackend for OverlayStore<'_> {
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        let id = ObjectId::hash_bytes(bytes);
        if self.base.is_purged(&id)? {
            return Err(StoreError::Purged(id));
        }
        if !self.base.has_obj(&id)? {
            self.pending
                .write()
                .expect("overlay lock")
                .insert(id, bytes.to_vec());
        }
        Ok(id)
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        if self.base.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        if let Some(b) = self.pending.read().expect("overlay lock").get(id) {
            return Ok(b.clone());
        }
        self.base.get_obj(id)
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.base.is_purged(id)? {
            return Ok(false);
        }
        if self.pending.read().expect("overlay lock").contains_key(id) {
            return Ok(true);
        }
        self.base.has_obj(id)
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self.pending.write().expect("overlay lock").remove(id).is_some())
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        let mut ids: BTreeSet<ObjectId> = self.base.list_ids()?.into_iter().collect();
        ids.extend(self.pending.read().expect("overlay lock").keys().copied());
        Ok(ids.into_iter().collect())
    }

    fn kv_get(&self, p: KvPartition, k: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.base.kv_get(p, k)
    }
    fn kv_put(&self, p: KvPartition, k: &[u8], v: &[u8]) -> Result<(), StoreError> {
        self.base.kv_put(p, k, v)
    }
    fn kv_delete(&self, p: KvPartition, k: &[u8]) -> Result<bool, StoreError> {
        self.base.kv_delete(p, k)
    }
    fn kv_cas(&self, p: KvPartition, k: &[u8], e: Option<&[u8]>, n: Option<&[u8]>) -> Result<(), StoreError> {
        self.base.kv_cas(p, k, e, n)
    }
    fn kv_prefix_scan(&self, p: KvPartition, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        self.base.kv_prefix_scan(p, prefix)
    }
    fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.base.kv_write_batch(batch)
    }
}

fn validate_tree_entries(tree: &TreeObject) -> VcsResult<()> {
    for e in &tree.entries {
        validate_raw_repo_path_bytes(&e.name)?;
        let lossy = String::from_utf8_lossy(&e.name);
        if is_forbidden_git_component(&lossy) || e.name == wot_model::SENTINEL_WOT_WS.as_bytes() {
            return Err(VcsError::new(
                WireErrorCode::PathInvalid,
                format!("forbidden tree entry name `{lossy}`"),
            ));
        }
    }
    Ok(())
}

// ─────────────────────────────── pack stream codec ───────────────────────────────

/// Encode a slice of CBOR objects into a BLAKE3-verified `WOTSYNC1` stream.
#[must_use]
pub fn encode_pack_stream(objects: &[Vec<u8>]) -> Vec<u8> {
    let total_payload: usize = objects.iter().map(|o| 4 + o.len()).sum();
    let mut out = Vec::with_capacity(8 + 4 + total_payload + 32);
    out.extend_from_slice(SYNC_PACK_MAGIC);
    out.extend_from_slice(&(u32::try_from(objects.len()).unwrap_or(u32::MAX)).to_be_bytes());
    for obj in objects {
        out.extend_from_slice(&(u32::try_from(obj.len()).unwrap_or(u32::MAX)).to_be_bytes());
        out.extend_from_slice(obj);
    }
    let root = blake3::hash(&out);
    out.extend_from_slice(root.as_bytes());
    out
}

/// Decode and verify a `WOTSYNC1` stream.
pub fn decode_pack_stream(bytes: &[u8]) -> VcsResult<Vec<Vec<u8>>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() < 8 + 4 + 32 || &bytes[..8] != SYNC_PACK_MAGIC {
        return Err(VcsError::invalid("malformed sync pack stream header"));
    }
    let (body, tail) = bytes.split_at(bytes.len() - 32);
    if blake3::hash(body).as_bytes() != tail {
        return Err(VcsError::new(
            WireErrorCode::MissingObject,
            "sync pack stream failed BLAKE3 integrity check",
        ));
    }
    let count = u32::from_be_bytes(body[8..12].try_into().expect("4")) as usize;
    let mut off = 12usize;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        if off + 4 > body.len() {
            return Err(VcsError::invalid("truncated sync pack stream object length"));
        }
        let len = u32::from_be_bytes(body[off..off + 4].try_into().expect("4")) as usize;
        off += 4;
        if off + len > body.len() {
            return Err(VcsError::invalid("truncated sync pack stream object payload"));
        }
        out.push(body[off..off + len].to_vec());
        off += len;
    }
    if off != body.len() {
        return Err(VcsError::invalid("trailing bytes in sync pack stream"));
    }
    Ok(out)
}

// ─────────────────────────────── object closure ───────────────────────────────

fn push_raw_object(
    store: &dyn StoreBackend,
    seen: &mut HashSet<ObjectId>,
    out: &mut Vec<Vec<u8>>,
    id: &ObjectId,
) -> VcsResult<Option<Vec<u8>>> {
    if *id == ObjectId::ZERO || !seen.insert(*id) {
        return Ok(None);
    }
    match store.get_obj(id) {
        Ok(raw) => {
            out.push(raw.clone());
            Ok(Some(raw))
        }
        Err(StoreError::Purged(_)) => Ok(None),
        Err(e) => Err(VcsError::from(e)),
    }
}

fn collect_blob_and_chunks(
    store: &dyn StoreBackend,
    seen: &mut HashSet<ObjectId>,
    out: &mut Vec<Vec<u8>>,
    blob_id: &ObjectId,
) -> VcsResult<()> {
    let Some(raw) = push_raw_object(store, seen, out, blob_id)? else {
        return Ok(());
    };
    if let Ok(WotObject::Blob(wot_model::BlobObject::Chunked { chunks, .. })) =
        WotObject::from_cbor_bytes(&raw)
    {
        for c in chunks {
            let _ = push_raw_object(store, seen, out, &c.chunk_id)?;
        }
    }
    Ok(())
}

fn collect_tree_acl(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    tree_id: &ObjectId,
    prefix: &str,
    seen: &mut HashSet<ObjectId>,
    out: &mut Vec<Vec<u8>>,
) -> VcsResult<()> {
    if push_raw_object(engine.store, seen, out, tree_id)?.is_none() {
        return Ok(());
    }
    let tree = load_tree(engine.store, tree_id)?;
    for e in &tree.entries {
        let name = String::from_utf8_lossy(&e.name);
        let child = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let EntryId::Wot(eid) = e.id else {
            continue;
        };
        let readable = engine.can_read(caller, repo, &child);
        match e.kind {
            EntryKind::Tree => {
                if readable || engine.may_read_below(caller, repo, &child) {
                    collect_tree_acl(engine, caller, repo, &eid, &child, seen, out)?;
                }
            }
            EntryKind::File | EntryKind::Exec | EntryKind::Symlink => {
                if readable {
                    collect_blob_and_chunks(engine.store, seen, out, &eid)?;
                }
            }
            EntryKind::Conflict => {
                if readable
                    && push_raw_object(engine.store, seen, out, &eid)?.is_some()
                    && let Ok(c) = load_conflict(engine.store, &eid)
                {
                    for side in c.removes.iter().chain(c.adds.iter()) {
                        if let EntryId::Wot(sid) = side.id
                            && matches!(side.kind, EntryKind::File | EntryKind::Exec | EntryKind::Symlink)
                        {
                            collect_blob_and_chunks(engine.store, seen, out, &sid)?;
                        }
                    }
                }
            }
            EntryKind::Gitlink => {}
        }
    }
    Ok(())
}

fn mark_tree_oids_seen(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
    seen: &mut HashSet<ObjectId>,
) -> VcsResult<()> {
    let mut stack = vec![*root_tree_id];
    while let Some(tree_id) = stack.pop() {
        if tree_id == ObjectId::ZERO || !seen.insert(tree_id) {
            continue;
        }
        let tree = match load_tree(store, &tree_id) {
            Ok(t) => t,
            Err(wot_merge::MergeError::Store(StoreError::Purged(_) | StoreError::NotFound(_))) => {
                continue;
            }
            Err(e) => return Err(VcsError::from(e)),
        };
        for e in &tree.entries {
            let EntryId::Wot(eid) = e.id else {
                continue;
            };
            match e.kind {
                EntryKind::Tree => {
                    if !seen.contains(&eid) {
                        stack.push(eid);
                    }
                }
                EntryKind::File | EntryKind::Exec | EntryKind::Symlink | EntryKind::Conflict => {
                    seen.insert(eid);
                }
                EntryKind::Gitlink => {}
            }
        }
    }
    Ok(())
}

fn collect_revision_closure(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    root_revs: &[ObjectId],
    follow_ancestors: bool,
) -> VcsResult<Vec<Vec<u8>>> {
    collect_revision_closure_with_stops(
        engine,
        caller,
        repo,
        root_revs,
        follow_ancestors,
        &HashSet::new(),
    )
}

fn collect_revision_closure_with_stops(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    root_revs: &[ObjectId],
    follow_ancestors: bool,
    stop_revs: &HashSet<ObjectId>,
) -> VcsResult<Vec<Vec<u8>>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut q: VecDeque<ObjectId> = root_revs.iter().copied().collect();
    let mut visited_revs = HashSet::new();

    if stop_revs.is_empty() {
        while let Some(rev_id) = q.pop_front() {
            if rev_id == ObjectId::ZERO || !visited_revs.insert(rev_id) {
                continue;
            }
            let _ = push_raw_object(engine.store, &mut seen, &mut out, &rev_id)?;
            let rev = match load_revision(engine.store, &rev_id) {
                Ok(r) => r,
                Err(wot_merge::MergeError::Store(StoreError::Purged(_))) => continue,
                Err(e) => return Err(VcsError::from(e)),
            };
            collect_tree_acl(engine, caller, repo, &rev.tree, "", &mut seen, &mut out)?;
            if follow_ancestors {
                for &p in rev.parents.iter().chain(rev.predecessors.iter()) {
                    if !visited_revs.contains(&p) {
                        q.push_back(p);
                    }
                }
            }
        }
        return Ok(out);
    }

    let mut included_revs: Vec<(ObjectId, RevisionObject)> = Vec::new();
    let mut boundary_stops: Vec<ObjectId> = Vec::new();
    let mut seen_stops = HashSet::new();

    while let Some(rev_id) = q.pop_front() {
        if rev_id == ObjectId::ZERO {
            continue;
        }
        if stop_revs.contains(&rev_id) {
            if seen_stops.insert(rev_id) {
                boundary_stops.push(rev_id);
            }
            continue;
        }
        if !visited_revs.insert(rev_id) {
            continue;
        }
        let rev = match load_revision(engine.store, &rev_id) {
            Ok(r) => r,
            Err(wot_merge::MergeError::Store(StoreError::Purged(_))) => continue,
            Err(e) => return Err(VcsError::from(e)),
        };
        if follow_ancestors {
            for &p in rev.parents.iter().chain(rev.predecessors.iter()) {
                if !visited_revs.contains(&p) {
                    q.push_back(p);
                }
            }
        }
        included_revs.push((rev_id, rev));
    }

    for stop_id in boundary_stops {
        seen.insert(stop_id);
        match load_revision(engine.store, &stop_id) {
            Ok(stop_rev) => mark_tree_oids_seen(engine.store, &stop_rev.tree, &mut seen)?,
            Err(wot_merge::MergeError::Store(StoreError::Purged(_) | StoreError::NotFound(_))) => {}
            Err(e) => return Err(VcsError::from(e)),
        }
    }

    for (rev_id, rev) in included_revs {
        let _ = push_raw_object(engine.store, &mut seen, &mut out, &rev_id)?;
        collect_tree_acl(engine, caller, repo, &rev.tree, "", &mut seen, &mut out)?;
    }
    Ok(out)
}

fn read_purge_tombs(store: &dyn StoreBackend) -> VcsResult<(u64, Vec<SyncTomb>)> {
    let mut max_epoch = 0u64;
    let mut tombs = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::PurgeEpochs, &[0x01])? {
        if k.len() != 41 {
            continue;
        }
        let epoch = u64::from_be_bytes(k[1..9].try_into().expect("8"));
        max_epoch = max_epoch.max(epoch);
        let val = CborValue::decode(&v)?;
        let mut r = IntMapReader::from_value(&val).map_err(|e| VcsError::invalid(e.to_owned()))?;
        let blob_bytes = match r.take_req(0).map_err(VcsError::invalid)? {
            CborValue::Bytes(b) => b.clone(),
            _ => return Err(VcsError::invalid("epoch_tomb blob_id must be bytes")),
        };
        let blob_id = ObjectId::from_slice(&blob_bytes).map_err(|e| VcsError::invalid(e.to_string()))?;
        let mut scrubbed = Vec::new();
        if let Some(CborValue::Array(arr)) = r.take_opt(1) {
            for item in arr {
                if let CborValue::Bytes(cb) = item {
                    scrubbed.push(ObjectId::from_slice(cb).map_err(|e| VcsError::invalid(e.to_string()))?);
                }
            }
        }
        tombs.push(SyncTomb {
            epoch,
            blob_id,
            scrubbed_chunks: scrubbed,
        });
    }
    Ok((max_epoch, tombs))
}

// ─────────────────────────────── sync_pull ───────────────────────────────

/// Pull `main@N` entries since `since_main_seq`, requested `change_heads` (or caller's open
/// changes if empty), purge tombstones, and the ACL-filtered object closure (§21.2, §22.2 item 3).
pub fn sync_pull(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    since_main_seq: u64,
    change_ids: &[ChangeId],
) -> VcsResult<SyncPullResponse> {
    engine.check_repo(caller, repo)?;
    let main_rows = main_entries_since(engine.store, repo, since_main_seq)?;
    let main_tip_seq = main_tip(engine.store, repo)?.map_or(0, |(s, _)| s);

    let main_entries: Vec<SyncMainEntry> = main_rows
        .iter()
        .map(|(seq, e)| SyncMainEntry {
            main_seq: *seq,
            revision_id: e.revision,
            tree_id: e.tree,
            landed_ns: e.landed_ns,
        })
        .collect();

    let mut heads = Vec::new();
    let mut rev_roots: Vec<ObjectId> = main_rows.iter().map(|(_, e)| e.revision).collect();

    if change_ids.is_empty() {
        for (cid, meta) in crate::traits::scan_change_metas(engine.store, repo)? {
            if meta.owner_user_id == caller.user_id
                && matches!(
                    meta.status,
                    ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent
                )
                && let Some(tip) = meta.tip()
            {
                rev_roots.push(tip);
                heads.push(SyncChangeHead {
                    change_id: cid,
                    rev_id: tip,
                    status: meta.status,
                    description: meta.description,
                    owner_user_id: meta.owner_user_id,
                    owner_via: meta.owner_via,
                    approvals: meta.approvals,
                    split_parent: meta.split_parent,
                    imported_from: meta.imported_from,
                });
            }
        }
    } else {
        for cid in change_ids {
            if let Some(meta) = read_change_meta(engine.store, repo, cid)?
                && let Some(tip) = meta.tip()
            {
                if caller.user_id != wot_model::RESERVED_BRAIN_USER_ID
                    && meta.owner_user_id != caller.user_id
                    && let Ok(rev) = load_revision(engine.store, &tip)
                    && let Ok(parent_tree) = engine.parent_tree(&rev)
                {
                    let touched = compute_changed_entries(engine.store, parent_tree, rev.tree)
                        .map(|entries| crate::api::changed_paths(&entries))
                        .unwrap_or_default();
                    if !touched.is_empty() && !touched.iter().any(|p| engine.can_read(caller, repo, p)) {
                        continue;
                    }
                }
                rev_roots.push(tip);
                heads.push(SyncChangeHead {
                    change_id: *cid,
                    rev_id: tip,
                    status: meta.status,
                    description: meta.description,
                    owner_user_id: meta.owner_user_id,
                    owner_via: meta.owner_via,
                    approvals: meta.approvals,
                    split_parent: meta.split_parent,
                    imported_from: meta.imported_from,
                });
            }
        }
    }

    let objects = collect_revision_closure(engine, caller, repo, &rev_roots, true)?;
    let pack_stream = encode_pack_stream(&objects);
    let (brain_purge_epoch, missed_tombs) = read_purge_tombs(engine.store)?;

    Ok(SyncPullResponse {
        repo: repo.to_owned(),
        main_tip_seq,
        main_entries,
        change_heads: heads,
        brain_purge_epoch,
        missed_tombs,
        objects,
        pack_stream,
    })
}

// ─────────────────────────────── sync_push ───────────────────────────────

fn is_ancestor_with_preds(store: &dyn StoreBackend, anc: ObjectId, start: ObjectId) -> VcsResult<bool> {
    if anc == start {
        return Ok(true);
    }
    let mut seen = HashSet::new();
    let mut q = VecDeque::new();
    seen.insert(start);
    q.push_back(start);
    while let Some(cur) = q.pop_front() {
        let rev = load_revision(store, &cur)?;
        for &next in rev.parents.iter().chain(rev.predecessors.iter()) {
            if next == anc {
                return Ok(true);
            }
            if seen.insert(next) {
                q.push_back(next);
            }
        }
    }
    Ok(false)
}

fn verify_revision_tree_and_writes(
    engine: &WotVcsEngine<'_>,
    store: &dyn StoreBackend,
    caller: &wot_model::SessionContext,
    repo: &str,
    rev: &RevisionObject,
    protected: &wot_model::ProtectedPathMatcher,
) -> VcsResult<()> {
    let parent_tree = match rev.parents.first() {
        Some(p) => load_revision(store, p)?.tree,
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            store.put_model_object(&WotObject::Tree(empty))?
        }
    };
    let changed = compute_changed_entries(store, parent_tree, rev.tree)?;
    for c in &changed {
        if c.new_kind == Some(EntryKind::Symlink)
            && let Some(EntryId::Wot(blob_id)) = c.new_id
        {
            let target = wot_merge::read_blob_bytes(store, &blob_id)?;
            validate_symlink_target(&String::from_utf8_lossy(&c.path), &target)?;
        }
    }
    engine.check_changed_writable(caller, repo, &changed, protected)?;
    Ok(())
}

fn verify_pushed_attribution(
    base_store: &dyn StoreBackend,
    overlay: &OverlayStore<'_>,
    caller_by: &ByChain,
    rev: &RevisionObject,
) -> VcsResult<()> {
    if &rev.by == caller_by {
        return Ok(());
    }
    // Any non-caller `by` MUST trace via `predecessors` to a revision already persisted on the
    // brain (`base_store`) with the same `by` (prevents forging a fake predecessor inside the pack).
    let mut trusted_pred_bys = Vec::new();
    let mut seen = HashSet::new();
    let mut q: VecDeque<ObjectId> = rev.predecessors.iter().copied().collect();
    while let Some(pid) = q.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        if base_store.has_obj(&pid)? {
            trusted_pred_bys.push(load_revision(base_store, &pid)?.by);
        } else if overlay.has_obj(&pid)? {
            let pred = load_revision(overlay, &pid)?;
            q.extend(pred.predecessors);
        }
    }
    let pred_refs: Vec<&ByChain> = trusted_pred_bys.iter().collect();
    verify_attribution(&rev.by, caller_by, &pred_refs)?;
    Ok(())
}

/// Topologically sort pushed changes so parents in the same push are processed before dependents.
fn topo_order_pushed(store: &dyn StoreBackend, changes: &[SyncPushChange]) -> Vec<usize> {
    let rev_to_idx: HashMap<ObjectId, usize> = changes
        .iter()
        .enumerate()
        .map(|(i, c)| (c.head_rev, i))
        .collect();
    let mut indeg = vec![0usize; changes.len()];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); changes.len()];
    for (i, c) in changes.iter().enumerate() {
        if let Ok(rev) = load_revision(store, &c.head_rev) {
            for p in &rev.parents {
                if let Some(&pi) = rev_to_idx.get(p)
                    && pi != i
                {
                    adj[pi].push(i);
                    indeg[i] += 1;
                }
            }
        }
    }
    let mut q: VecDeque<usize> = indeg
        .iter()
        .enumerate()
        .filter_map(|(i, &d)| (d == 0).then_some(i))
        .collect();
    let mut order = Vec::with_capacity(changes.len());
    while let Some(u) = q.pop_front() {
        order.push(u);
        for &v in &adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    for i in 0..changes.len() {
        if !order.contains(&i) {
            order.push(i);
        }
    }
    order
}

/// Push offline/local changes onto the brain (`sync_push`, §21.2, §22.2 item 3):
/// - validates object integrity, §4.3 path/symlink rules, protected paths, ACLs, and `by` attribution;
/// - merges concurrent remote/agent edits on the same `change_id` via `three_way_merge_trees` +
///   `Revision.predecessors`;
/// - performs server-side `move_change` onto `main@tip` (preserving stack order) and returns
///   `synced`, `moved_conflicts`, and `remote_updates`.
pub fn sync_push(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    req: &SyncPushRequest,
) -> VcsResult<SyncPushResponse> {
    let repo = req.repo.as_str();
    engine.check_repo(caller, repo)?;
    let _g = engine.lock();
    let tc = engine.tip_config(repo)?;

    let overlay = OverlayStore::new(engine.store);
    for raw in &req.objects {
        overlay.insert_validated(raw.clone(), engine.cfg.max_blob_bytes)?;
    }
    for raw in decode_pack_stream(&req.pack_stream)? {
        overlay.insert_validated(raw, engine.cfg.max_blob_bytes)?;
    }

    let caller_by = caller.to_by_chain();
    let who = principal_of(caller);
    let base_map: HashMap<ChangeId, ObjectId> = req
        .base_heads
        .iter()
        .map(|h| (h.change_id, h.rev_id))
        .collect();
    let pushed_cids: HashSet<ChangeId> = req.changes.iter().map(|c| c.change_id).collect();

    let main_seqs = main_entries_since(engine.store, repo, 0)?;
    let main_rev_to_seq: HashMap<ObjectId, u64> = main_seqs
        .iter()
        .map(|(s, e)| (e.revision, *s))
        .collect();
    let main_tip_seq = main_seqs.last().map_or(0, |(s, _)| *s);
    let main_tip_rev = main_seqs.last().map(|(_, e)| e.revision);

    let order = topo_order_pushed(&overlay, &req.changes);
    let mut txn = RefTxn::new(engine.store);
    let mut moved_stack_map: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut synced = Vec::new();
    let mut moved_conflicts = Vec::new();
    let mut remote_updates = Vec::new();

    for idx in order {
        let p = &req.changes[idx];
        let pushed_rev = load_revision(&overlay, &p.head_rev)?;
        if pushed_rev.change_id != p.change_id {
            return Err(VcsError::invalid(format!(
                "pushed revision {} carries change_id {}, expected {}",
                p.head_rev,
                pushed_rev.change_id.to_k_to_z(),
                p.change_id.to_k_to_z()
            )));
        }

        // Strict attribution & write checks BEFORE moving anything.
        verify_pushed_attribution(engine.store, &overlay, &caller_by, &pushed_rev)?;
        verify_revision_tree_and_writes(engine, &overlay, caller, repo, &pushed_rev, &tc.protected)?;

        let existing = read_change_meta(engine.store, repo, &p.change_id)?;
        let (mut meta, current_remote_tip, mut cur_rev_id, mut cur_rev, merged_with_remote) =
            if let Some(meta) = existing {
                let remote_tip = meta
                    .tip()
                    .ok_or_else(|| VcsError::not_found("remote change has no revisions"))?;
                if matches!(meta.status, ChangeStatus::Landed | ChangeStatus::Dropped) {
                    remote_updates.push(RemoteUpdate {
                        change_id: p.change_id,
                        rev_id: remote_tip,
                        status: meta.status,
                        reason: if meta.status == ChangeStatus::Landed {
                            "already_landed".to_owned()
                        } else {
                            "dropped".to_owned()
                        },
                    });
                    continue;
                }
                if meta.status == ChangeStatus::Landing {
                    remote_updates.push(RemoteUpdate {
                        change_id: p.change_id,
                        rev_id: remote_tip,
                        status: meta.status,
                        reason: "currently_landing".to_owned(),
                    });
                    continue;
                }
                let remote_rev = load_revision(&overlay, &remote_tip)?;
                if caller.user_id != meta.owner_user_id {
                    let handed = remote_rev.co_authors.iter().any(|a| {
                        a.role.as_deref() == Some("handoff_to")
                            && a.kind == PrincipalKind::User
                            && a.id == caller.user_id
                    });
                    if !handed {
                        return Err(VcsError::new(
                            WireErrorCode::AclDenied,
                            format!("change {} belongs to {}", cid_str(&p.change_id), meta.owner_user_id),
                        ));
                    }
                }
                if remote_tip == p.head_rev
                    || is_ancestor_with_preds(&overlay, remote_tip, p.head_rev)?
                {
                    (meta, Some(remote_tip), p.head_rev, pushed_rev.clone(), false)
                } else if p.base_rev.is_none_or(|b| b != remote_tip)
                    && base_map.get(&p.change_id).is_none_or(|b| *b != remote_tip)
                    && is_ancestor_with_preds(&overlay, p.head_rev, remote_tip)?
                {
                    remote_updates.push(RemoteUpdate {
                        change_id: p.change_id,
                        rev_id: remote_tip,
                        status: meta.status,
                        reason: "remote_ahead".to_owned(),
                    });
                    continue;
                } else {
                    // Concurrent divergence on the same `change_id` (e.g. laptop vs agent):
                    // merge using `Revision.predecessors` to find the real common ancestor.
                    let ctx = MergeContext {
                        base: SideOrigin::default(),
                        rebased: SideOrigin {
                            change_id: Some(p.change_id),
                            main_seq: None,
                        },
                        onto: SideOrigin {
                            change_id: Some(p.change_id),
                            main_seq: None,
                        },
                    };
                    let merged = three_way_merge_trees(
                        &overlay,
                        MergeBaseSpec::Auto,
                        RevisionOrTree::Revision(p.head_rev),
                        RevisionOrTree::Revision(remote_tip),
                        ctx,
                    )?;
                    let mut co = remote_rev.co_authors.clone();
                    for ca in &pushed_rev.co_authors {
                        if !co.iter().any(|x| x.kind == ca.kind && x.id == ca.id) {
                            co.push(ca.clone());
                        }
                    }
                    let mrev = RevisionObject {
                        tree: merged.root_tree_id,
                        parents: remote_rev.parents.clone(),
                        changed: compute_changed_entries(
                            &overlay,
                            match remote_rev.parents.first() {
                                Some(rp) => load_revision(&overlay, rp)?.tree,
                                None => {
                                    let empty = TreeObject::new(Vec::new(), None)?;
                                    overlay.put_model_object(&WotObject::Tree(empty))?
                                }
                            },
                            merged.root_tree_id,
                        )?,
                        change_id: p.change_id,
                        description: if pushed_rev.description.is_empty() {
                            remote_rev.description.clone()
                        } else {
                            pushed_rev.description.clone()
                        },
                        by: pushed_rev.by.clone(),
                        provenance: pushed_rev.provenance.clone(),
                        timestamps: wot_model::Timestamps {
                            author_ns: pushed_rev.timestamps.author_ns,
                            author_tz_min: pushed_rev.timestamps.author_tz_min,
                            commit_ns: engine.now(),
                            commit_tz_min: 0,
                        },
                        git_meta_hash: None,
                        co_authors: co,
                        predecessors: vec![remote_tip, p.head_rev],
                        git_author: None,
                    };
                    verify_revision_tree_and_writes(engine, &overlay, caller, repo, &mrev, &tc.protected)?;
                    let mid = overlay.put_model_object(&WotObject::Revision(mrev.clone()))?;
                    (meta, Some(remote_tip), mid, mrev, true)
                }
            } else {
                let meta = ChangeMeta {
                    revisions: Vec::new(),
                    description: p
                        .description
                        .clone()
                        .unwrap_or_else(|| pushed_rev.description.clone()),
                    owner_user_id: caller.user_id.clone(),
                    owner_via: caller.via.clone(),
                    approvals: Vec::new(),
                    split_parent: p.split_parent,
                    status: ChangeStatus::Open,
                    imported_from: None,
                };
                (meta, None, p.head_rev, pushed_rev.clone(), false)
            };

        // Determine if this change needs a server-side `move_change` onto a moved stack parent or `main@tip`.
        let desired_onto = match cur_rev.parents.first().copied() {
            Some(par) if moved_stack_map.contains_key(&par) => Some(moved_stack_map[&par]),
            Some(par) => {
                // Only rebase onto `main@tip` if parent is on `main` (and behind `main@tip`) or
                // is an ancestor that landed, and not an unpushed/unlanded stack parent.
                if req.rebase_onto_main
                    && let Some(tip_rev) = main_tip_rev
                    && par != tip_rev
                    && (main_rev_to_seq.contains_key(&par)
                        || !read_change_is_open(&overlay, repo, &par)?)
                {
                    Some(tip_rev)
                } else {
                    None
                }
            }
            None if req.rebase_onto_main => main_tip_rev,
            None => None,
        };

        let mut moved = false;
        let mut approvals_preserved = false;
        let mut had_conflicts = cur_rev
            .changed
            .iter()
            .filter(|c| c.new_kind == Some(EntryKind::Conflict))
            .map(|c| String::from_utf8_lossy(&c.path).into_owned())
            .collect::<Vec<_>>();
        let mut onto_used = cur_rev.parents.first().copied().unwrap_or(ObjectId::ZERO);

        if let Some(onto) = desired_onto
            && cur_rev.parents.first() != Some(&onto)
        {
            onto_used = onto;
            let old_base = cur_rev.parents.first().copied();
            let base_spec = match old_base {
                Some(b) => MergeBaseSpec::Revision(b),
                None => {
                    let empty = TreeObject::new(Vec::new(), None)?;
                    MergeBaseSpec::Tree(overlay.put_model_object(&WotObject::Tree(empty))?)
                }
            };
            let ctx = MergeContext {
                base: SideOrigin {
                    change_id: None,
                    main_seq: old_base.and_then(|b| main_rev_to_seq.get(&b).copied()),
                },
                rebased: SideOrigin {
                    change_id: Some(p.change_id),
                    main_seq: None,
                },
                onto: SideOrigin {
                    change_id: None,
                    main_seq: main_rev_to_seq.get(&onto).copied(),
                },
            };
            let merged = three_way_merge_trees(
                &overlay,
                base_spec,
                RevisionOrTree::Revision(cur_rev_id),
                RevisionOrTree::Revision(onto),
                ctx,
            )?;
            let onto_tree = load_revision(&overlay, &onto)?.tree;
            let rebased_changed = compute_changed_entries(&overlay, onto_tree, merged.root_tree_id)?;
            engine.check_changed_writable(caller, repo, &rebased_changed, &tc.protected)?;
            let rebased_rev = RevisionObject {
                tree: merged.root_tree_id,
                parents: vec![onto],
                changed: rebased_changed.clone(),
                change_id: p.change_id,
                description: cur_rev.description.clone(),
                by: cur_rev.by.clone(),
                provenance: cur_rev.provenance.clone(),
                timestamps: wot_model::Timestamps {
                    author_ns: cur_rev.timestamps.author_ns,
                    author_tz_min: cur_rev.timestamps.author_tz_min,
                    commit_ns: engine.now(),
                    commit_tz_min: 0,
                },
                git_meta_hash: None,
                co_authors: cur_rev.co_authors.clone(),
                predecessors: vec![cur_rev_id],
                git_author: None,
            };
            let rebased_id = overlay.put_model_object(&WotObject::Revision(rebased_rev.clone()))?;
            let old_parent_tree = match old_base {
                Some(b) => load_revision(&overlay, &b)?.tree,
                None => {
                    let empty = TreeObject::new(Vec::new(), None)?;
                    overlay.put_model_object(&WotObject::Tree(empty))?
                }
            };
            let protected_touched = rebased_changed
                .iter()
                .any(|e| tc.protected.is_protected(&String::from_utf8_lossy(&e.path)));
            let preserved = merged.is_clean()
                && !protected_touched
                && !merged_with_remote
                && crate::api::patch_id_in(&overlay, &old_parent_tree, &cur_rev.tree)?
                    == crate::api::patch_id_in(&overlay, &onto_tree, &rebased_rev.tree)?;
            if preserved {
                let carried: Vec<Approval> = meta
                    .approvals
                    .iter()
                    .filter(|a| a.rev == cur_rev_id)
                    .map(|a| Approval { rev: rebased_id, ..a.clone() })
                    .collect();
                approvals_preserved = !carried.is_empty();
                meta.approvals.extend(carried);
            }
            had_conflicts = merged
                .conflicts
                .iter()
                .map(|c| String::from_utf8_lossy(&c.path).into_owned())
                .collect();
            moved = true;
            cur_rev_id = rebased_id;
            cur_rev = rebased_rev;
        }

        moved_stack_map.insert(p.head_rev, cur_rev_id);
        if current_remote_tip != Some(cur_rev_id) {
            txn.advance(
                repo,
                &change_ref_name(&p.change_id),
                cur_rev_id,
                &who,
                engine.now(),
                "sync_push",
            )?;
            meta.revisions.push(cur_rev_id);
            meta.description = cur_rev.description.clone();
            stage_change_meta(&mut txn.batch, repo, &p.change_id, &meta)?;
        }

        if had_conflicts.is_empty() {
            synced.push(SyncedChange {
                change_id: p.change_id,
                rev_id: cur_rev_id,
                moved,
                merged_with_remote,
                approvals_preserved,
            });
        } else {
            moved_conflicts.push(MovedConflict {
                change_id: p.change_id,
                rev_id: cur_rev_id,
                onto_rev: onto_used,
                conflict_paths: had_conflicts,
            });
        }
    }

    // Any base_head that wasn't pushed and moved on the server is reported as a `remote_update`.
    for bh in &req.base_heads {
        if pushed_cids.contains(&bh.change_id) {
            continue;
        }
        if let Some(meta) = read_change_meta(engine.store, repo, &bh.change_id)?
            && let Some(tip) = meta.tip()
            && (tip != bh.rev_id || meta.status != ChangeStatus::Open)
        {
            remote_updates.push(RemoteUpdate {
                change_id: bh.change_id,
                rev_id: tip,
                status: meta.status,
                reason: "changed_on_server".to_owned(),
            });
        }
    }

    // Objects before refs (§5.2).
    overlay.flush_to_base()?;
    engine.commit_txn(txn)?;
    engine.audit(
        "sync_push",
        Some(repo),
        caller,
        json!({
            "synced": synced.len(),
            "conflicts": moved_conflicts.len(),
            "remote_updates": remote_updates.len(),
        }),
    )?;

    Ok(SyncPushResponse {
        synced,
        moved_conflicts,
        remote_updates,
        main_tip_seq,
        main_tip_rev,
    })
}

fn read_change_is_open(store: &dyn StoreBackend, repo: &str, rev_id: &ObjectId) -> VcsResult<bool> {
    let Ok(rev) = load_revision(store, rev_id) else {
        return Ok(false);
    };
    Ok(read_change_meta(store, repo, &rev.change_id)?
        .is_some_and(|m| matches!(m.status, ChangeStatus::Open | ChangeStatus::Landing)))
}

// ─────────────────────────────── bundles (`GRVBNDL1`) ───────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct BundleChangeEntry {
    change_id: ChangeId,
    revisions: Vec<ObjectId>,
    description: String,
    owner_user_id: String,
    split_parent: Option<ChangeId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BundleManifest {
    source_brain_id: String,
    created_ns: i64,
    main_range: (u64, u64),
    changes: Vec<BundleChangeEntry>,
    pack_blake3: ObjectId,
    repo_id: Option<String>,
}

impl BundleManifest {
    fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(self.source_brain_id.as_str()));
        m.insert(1, CborValue::sint(self.created_ns));
        m.insert(
            2,
            CborValue::Array(vec![
                CborValue::uint(self.main_range.0),
                CborValue::uint(self.main_range.1),
            ]),
        );
        m.insert(
            3,
            CborValue::Array(
                self.changes
                    .iter()
                    .map(|c| {
                        let mut cm = IntKeyMap::new();
                        cm.insert(0, CborValue::bytes(c.change_id.as_bytes().to_vec()));
                        cm.insert(
                            1,
                            CborValue::Array(
                                c.revisions
                                    .iter()
                                    .map(|r| CborValue::bytes(r.as_bytes().to_vec()))
                                    .collect(),
                            ),
                        );
                        cm.insert(2, CborValue::text(c.description.as_str()));
                        cm.insert(3, CborValue::text(c.owner_user_id.as_str()));
                        if let Some(sp) = &c.split_parent {
                            cm.insert(4, CborValue::bytes(sp.as_bytes().to_vec()));
                        }
                        cm.into_value()
                    })
                    .collect(),
            ),
        );
        m.insert(4, CborValue::bytes(self.pack_blake3.as_bytes().to_vec()));
        if let Some(repo_id) = &self.repo_id {
            m.insert(5, CborValue::text(repo_id.as_str()));
        }
        Ok(m.encode()?)
    }

    fn decode(bytes: &[u8]) -> VcsResult<Self> {
        use crate::traits::{bytes as c_bytes, oid as c_oid, reader, req, text};
        let v = CborValue::decode(bytes)?;
        let mut r = reader(&v)?;
        let source_brain_id = text(req(&mut r, 0)?)?;
        let created_ns = req(&mut r, 1)?.as_i64()?;
        let main_range = match req(&mut r, 2)? {
            CborValue::Array(a) if a.len() == 2 => (a[0].as_u64()?, a[1].as_u64()?),
            _ => return Err(VcsError::invalid("bundle main_range must be [min, max]")),
        };
        let changes = match req(&mut r, 3)? {
            CborValue::Array(arr) => arr
                .iter()
                .map(|x| {
                    let mut cr = reader(x)?;
                    let cid = ChangeId::from_slice(&c_bytes(req(&mut cr, 0)?)?)
                        .map_err(|e| VcsError::invalid(e.to_string()))?;
                    let revs = match req(&mut cr, 1)? {
                        CborValue::Array(ra) => ra.iter().map(c_oid).collect::<VcsResult<Vec<_>>>()?,
                        _ => return Err(VcsError::invalid("bundle change revisions must be array")),
                    };
                    let description = text(req(&mut cr, 2)?)?;
                    let owner_user_id = text(req(&mut cr, 3)?)?;
                    let split_parent = cr
                        .take_opt(4)
                        .map(|sp| {
                            c_bytes(sp).and_then(|b| {
                                ChangeId::from_slice(&b).map_err(|e| VcsError::invalid(e.to_string()))
                            })
                        })
                        .transpose()?;
                    Ok(BundleChangeEntry {
                        change_id: cid,
                        revisions: revs,
                        description,
                        owner_user_id,
                        split_parent,
                    })
                })
                .collect::<VcsResult<Vec<_>>>()?,
            _ => return Err(VcsError::invalid("bundle changes must be array")),
        };
        let pack_blake3 = c_oid(req(&mut r, 4)?)?;
        let repo_id = r.take_opt(5).map(text).transpose()?;
        Ok(Self {
            source_brain_id,
            created_ns,
            main_range,
            changes,
            pack_blake3,
            repo_id,
        })
    }
}

/// Options controlling what ancestors and shared base objects a `GRVBNDL1` bundle omits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleCreateOptions {
    /// Stop ancestor traversal at any revision in `main` and omit objects already present in
    /// those `main` boundary trees (produces compact bundles for peers sharing `main`).
    pub exclude_main: bool,
    /// Explicit base revisions whose ancestors and boundary tree objects are omitted.
    pub base_revs: Vec<ObjectId>,
}

/// Create a `GRVBNDL1` bundle of `change_ids` (optionally signed with the source brain's Ed25519
/// key so trusted importing brains mark foreign `by` chains `verified: true`).
pub fn bundle_create(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    change_ids: &[ChangeId],
    signing_key: Option<&SigningKey>,
) -> VcsResult<Vec<u8>> {
    bundle_create_with_opts(
        engine,
        caller,
        repo,
        change_ids,
        signing_key,
        &BundleCreateOptions::default(),
    )
}

/// Like [`bundle_create`], with `opts` controlling shallow/`--base` ancestor and base-tree pruning.
pub fn bundle_create_with_opts(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    change_ids: &[ChangeId],
    signing_key: Option<&SigningKey>,
    opts: &BundleCreateOptions,
) -> VcsResult<Vec<u8>> {
    engine.check_repo(caller, repo)?;
    let main_rev_seq: HashMap<ObjectId, u64> = main_entries_since(engine.store, repo, 0)?
        .into_iter()
        .map(|(s, e)| (e.revision, s))
        .collect();

    let mut entries = Vec::with_capacity(change_ids.len());
    let mut rev_roots = Vec::new();
    let mut min_seq = u64::MAX;
    let mut max_seq = 0u64;

    for cid in change_ids {
        let meta = read_change_meta(engine.store, repo, cid)?
            .ok_or_else(|| VcsError::not_found(format!("change {} not found", cid.to_k_to_z())))?;
        let tip = meta
            .tip()
            .ok_or_else(|| VcsError::not_found("change has no revisions"))?;
        let tip_rev = load_revision(engine.store, &tip)?;
        for p in &tip_rev.parents {
            if let Some(&s) = main_rev_seq.get(p) {
                min_seq = min_seq.min(s);
                max_seq = max_seq.max(s);
            }
        }
        rev_roots.push(tip);
        entries.push(BundleChangeEntry {
            change_id: *cid,
            revisions: vec![tip],
            description: meta.description,
            owner_user_id: meta.owner_user_id,
            split_parent: meta.split_parent,
        });
    }
    if min_seq == u64::MAX {
        min_seq = 0;
    }

    let mut stop_revs: HashSet<ObjectId> = HashSet::new();
    if opts.exclude_main {
        stop_revs.extend(main_rev_seq.keys().copied());
    }
    if !opts.base_revs.is_empty() {
        let mut q: VecDeque<ObjectId> = opts.base_revs.iter().copied().collect();
        while let Some(rid) = q.pop_front() {
            if rid == ObjectId::ZERO || !stop_revs.insert(rid) {
                continue;
            }
            match load_revision(engine.store, &rid) {
                Ok(rev) => {
                    for p in rev.parents {
                        if !stop_revs.contains(&p) {
                            q.push_back(p);
                        }
                    }
                }
                Err(wot_merge::MergeError::Store(
                    StoreError::Purged(_) | StoreError::NotFound(_),
                )) => {}
                Err(e) => return Err(VcsError::from(e)),
            }
        }
    }
    for root in &rev_roots {
        stop_revs.remove(root);
    }

    let objects =
        collect_revision_closure_with_stops(engine, caller, repo, &rev_roots, true, &stop_revs)?;
    let pack = encode_pack_stream(&objects);
    let manifest = BundleManifest {
        source_brain_id: engine.cfg.brain_id.clone(),
        created_ns: engine.now(),
        main_range: (min_seq, max_seq),
        changes: entries,
        pack_blake3: ObjectId::hash_bytes(&pack),
        repo_id: Some(repo.to_owned()),
    };
    let manifest_bytes = manifest.encode()?;

    let sig_bytes: Vec<u8> = match signing_key {
        Some(sk) => {
            let mut msg = Vec::with_capacity(BUNDLE_SIGN_DOMAIN.len() + manifest_bytes.len());
            msg.extend_from_slice(BUNDLE_SIGN_DOMAIN);
            msg.extend_from_slice(&manifest_bytes);
            sk.sign(&msg).to_bytes().to_vec()
        }
        None => Vec::new(),
    };

    let mut out = Vec::with_capacity(
        8 + 4 + manifest_bytes.len() + 2 + sig_bytes.len() + 8 + pack.len() + 32,
    );
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&sig_bytes);
    out.extend_from_slice(&(pack.len() as u64).to_be_bytes());
    out.extend_from_slice(&pack);
    let root = blake3::hash(&out);
    out.extend_from_slice(root.as_bytes());
    Ok(out)
}

/// Import a `GRVBNDL1` bundle into `repo` as open changes (NEVER directly onto `main`),
/// preserving foreign `by` chains without rewriting their hashes and setting
/// `change_meta.imported_from { source_brain_id, importer_user_id, verified }` (§8.1, §9.1, §22.2 item 5).
pub fn bundle_import_changes(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    bundle_bytes: &[u8],
) -> VcsResult<Vec<ImportedChangeResult>> {
    bundle_import_changes_with_opts(engine, caller, repo, bundle_bytes, false)
}

/// Like [`bundle_import_changes`], with `allow_unrelated` controlling whether bundles created from
/// a different repository are accepted (`false` rejects cross-repo bundles with `CasMismatch`).
pub fn bundle_import_changes_with_opts(
    engine: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    bundle_bytes: &[u8],
    allow_unrelated: bool,
) -> VcsResult<Vec<ImportedChangeResult>> {
    engine.check_repo(caller, repo)?;
    if caller.grant.rw_prefixes.is_empty() {
        return Err(VcsError::new(
            WireErrorCode::GrantDenied,
            "this session is read-only and cannot import bundles",
        ));
    }
    if bundle_bytes.len() < 8 + 4 + 2 + 8 + 32 || &bundle_bytes[..8] != BUNDLE_MAGIC {
        return Err(VcsError::invalid("invalid bundle header (expected GRVBNDL1)"));
    }
    let (body, root_tail) = bundle_bytes.split_at(bundle_bytes.len() - 32);
    if blake3::hash(body).as_bytes() != root_tail {
        return Err(VcsError::new(
            WireErrorCode::MissingObject,
            "bundle failed root BLAKE3 verification",
        ));
    }
    let mut off = 8usize;
    let mlen = u32::from_be_bytes(body[off..off + 4].try_into().expect("4")) as usize;
    off += 4;
    if off + mlen + 2 > body.len() {
        return Err(VcsError::invalid("truncated bundle manifest"));
    }
    let manifest_bytes = &body[off..off + mlen];
    off += mlen;
    let manifest = BundleManifest::decode(manifest_bytes)?;
    if !allow_unrelated
        && let Some(src_repo) = &manifest.repo_id
        && src_repo != repo
    {
        return Err(VcsError::new(
            WireErrorCode::CasMismatch,
            format!(
                "bundle was created from repository `{src_repo}`, but this workspace belongs to `{repo}`; pass `--allow-unrelated` to import anyway"
            ),
        ));
    }

    let slen = u16::from_be_bytes(body[off..off + 2].try_into().expect("2")) as usize;
    off += 2;
    if off + slen + 8 > body.len() {
        return Err(VcsError::invalid("truncated bundle signature"));
    }
    let sig_bytes = &body[off..off + slen];
    off += slen;

    let plen = u64::from_be_bytes(body[off..off + 8].try_into().expect("8"));
    off += 8;
    let pack = &body[off..];
    if plen != pack.len() as u64 {
        return Err(VcsError::invalid("truncated or padded bundle pack segment"));
    }
    if ObjectId::hash_bytes(pack) != manifest.pack_blake3 {
        return Err(VcsError::new(
            WireErrorCode::MissingObject,
            "bundle pack_blake3 mismatch",
        ));
    }

    let verified = if sig_bytes.len() == 64 {
        if let Some(trusted) = engine
            .cfg
            .trusted_bundle_brains
            .iter()
            .find(|b| b.brain_id == manifest.source_brain_id)
        {
            let sig_arr: [u8; 64] = sig_bytes.try_into().expect("64");
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            let mut msg = Vec::with_capacity(BUNDLE_SIGN_DOMAIN.len() + manifest_bytes.len());
            msg.extend_from_slice(BUNDLE_SIGN_DOMAIN);
            msg.extend_from_slice(manifest_bytes);
            VerifyingKey::from_bytes(&trusted.pubkey)
                .is_ok_and(|vk| vk.verify_strict(&msg, &sig).is_ok())
        } else {
            false
        }
    } else {
        false
    };

    let _g = engine.lock();
    let tc = engine.tip_config(repo)?;
    let overlay = OverlayStore::new(engine.store);
    for raw in decode_pack_stream(pack)? {
        overlay.insert_validated(raw, engine.cfg.max_blob_bytes)?;
    }

    let imported_from = ImportedFrom {
        source_brain_id: manifest.source_brain_id.clone(),
        importer_user_id: caller.user_id.clone(),
        verified,
    };

    let mut txn = RefTxn::new(engine.store);
    let mut results = Vec::with_capacity(manifest.changes.len());
    let who = principal_of(caller);

    for entry in &manifest.changes {
        let tip = *entry
            .revisions
            .last()
            .ok_or_else(|| VcsError::invalid("bundle change entry has no revisions"))?;
        let rev = load_revision(&overlay, &tip)?;
        if rev.change_id != entry.change_id {
            return Err(VcsError::invalid(format!(
                "bundle revision {tip} carries change_id {}, expected {}",
                rev.change_id.to_k_to_z(),
                entry.change_id.to_k_to_z()
            )));
        }
        for parent in &rev.parents {
            if !overlay.has_obj(parent)? {
                return Err(VcsError::new(
                    WireErrorCode::MissingObject,
                    format!(
                        "bundle revision {tip} requires parent revision {parent} which is not in this store; import into a workspace sharing that base or recreate the bundle without --shallow/--base"
                    ),
                ));
            }
        }
        // Intentionally skip `verify_attribution` (§9.1 / §22.2 item 5): foreign `by` is preserved.
        verify_revision_tree_and_writes(engine, &overlay, caller, repo, &rev, &tc.protected)?;

        let mut meta = match read_change_meta(engine.store, repo, &entry.change_id)? {
            Some(mut existing) => {
                if !matches!(existing.status, ChangeStatus::Open | ChangeStatus::WaitingOnParent) {
                    return Err(VcsError::new(
                        WireErrorCode::CasMismatch,
                        format!(
                            "change {} has status {:?} and cannot be overwritten by bundle import",
                            cid_str(&entry.change_id),
                            existing.status
                        ),
                    ));
                }
                let existing_tip = existing
                    .tip()
                    .ok_or_else(|| VcsError::not_found("existing change has no revisions"))?;
                let existing_tip_rev = load_revision(&overlay, &existing_tip)?;
                engine.ensure_change_writer(caller, &existing, &existing_tip_rev, &entry.change_id)?;
                existing.imported_from = Some(imported_from.clone());
                existing
            }
            None => ChangeMeta {
                revisions: Vec::new(),
                description: entry.description.clone(),
                owner_user_id: caller.user_id.clone(),
                owner_via: caller.via.clone(),
                approvals: Vec::new(),
                split_parent: entry.split_parent,
                status: ChangeStatus::Open,
                imported_from: Some(imported_from.clone()),
            },
        };

        if meta.tip() != Some(tip) {
            txn.advance(
                repo,
                &change_ref_name(&entry.change_id),
                tip,
                &who,
                engine.now(),
                &format!("bundle_import from {}", manifest.source_brain_id),
            )?;
            meta.revisions.push(tip);
        }
        stage_change_meta(&mut txn.batch, repo, &entry.change_id, &meta)?;
        results.push(ImportedChangeResult {
            change_id: entry.change_id,
            rev_id: tip,
            by: rev.by,
            imported_from: imported_from.clone(),
        });
    }

    overlay.flush_to_base()?;
    engine.commit_txn(txn)?;
    engine.audit(
        "bundle_import",
        Some(repo),
        caller,
        json!({
            "source_brain_id": manifest.source_brain_id,
            "verified": verified,
            "changes": results.len(),
        }),
    )?;

    Ok(results)
}

#[cfg(test)]
mod untrusted_input_tests {
    use super::*;
    use proptest::prelude::*;

    fn seal(body: &[u8]) -> Vec<u8> {
        [body, blake3::hash(body).as_bytes()].concat()
    }

    fn manifest() -> BundleManifest {
        BundleManifest {
            source_brain_id: "brain".to_owned(),
            created_ns: 1_700_000_000_000_000_000,
            main_range: (1, 9),
            changes: vec![BundleChangeEntry {
                change_id: ChangeId::from_slice(&[3; 16]).unwrap(),
                revisions: vec![ObjectId::hash_bytes(b"rev")],
                description: "change".to_owned(),
                owner_user_id: "alice".to_owned(),
                split_parent: Some(ChangeId::from_slice(&[4; 16]).unwrap()),
            }],
            pack_blake3: ObjectId::hash_bytes(b"pack"),
            repo_id: Some("repo".to_owned()),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        #[test]
        fn pack_streams_round_trip(objects in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..32), 0..6)) {
            prop_assert_eq!(decode_pack_stream(&encode_pack_stream(&objects)).unwrap(), objects);
        }

        /// The checksum only proves the sender computed it, so the lengths inside stay untrusted.
        #[test]
        fn pack_streams_with_a_valid_checksum_and_bad_lengths(
            count in prop_oneof![0..4_u32, any::<u32>()],
            tail in proptest::collection::vec(prop_oneof![3 => Just(0_u8), 1 => any::<u8>()], 0..48),
        ) {
            let bytes = seal(&[SYNC_PACK_MAGIC.as_slice(), &count.to_be_bytes(), &tail].concat());
            if let Ok(objects) = decode_pack_stream(&bytes) {
                prop_assert_eq!(encode_pack_stream(&objects), bytes);
            }
        }

        #[test]
        fn damaged_bundle_manifests(edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4)) {
            let mut bytes = manifest().encode().unwrap();
            for (at, value) in &edits {
                let i = at.index(bytes.len());
                bytes[i] = *value;
            }
            let decoded = BundleManifest::decode(&bytes);
            if edits.is_empty() {
                prop_assert_eq!(decoded.unwrap(), manifest());
            } else if let Ok(m) = decoded {
                prop_assert_eq!(BundleManifest::decode(&m.encode().unwrap()).unwrap(), m);
            }
        }
    }
}
