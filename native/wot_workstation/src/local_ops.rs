//! Per-workspace undo/redo/history journal (`KvPartition::LocalOps`) and sync-head ledger
//! (`KvPartition::WsState`) per §5.2, §20.1, §22.2 item 3, and §24.2.
//!
//! Layout (§20.1):
//! * `local_ops`:
//!   - Operation row: `0x01 | ws_len_u16 | ws_id_tstr | op_seq_u64`
//!     -> CBOR `{0: op_id(16), 1: cmd_tstr, 2: prev_ws_state_cbor, 3: new_ws_state_cbor, 4: ts_ns_i64}`
//!   - Cursor: `0x02 | ws_len_u16 | ws_id_tstr` -> `active_op_seq_u64` (big-endian 8 B)
//! * `ws_state`:
//!   - `ws_len_u16 | ws_id_tstr`
//!     -> CBOR `{0: repo_id, 1: last_synced_heads {change_id -> rev_id}, 2: unsynced_changes [change_id_bstr(16)]}`
//!
//! Semantics:
//! * Pre-sync `undo`/`redo`/`history --restore` restore exact working-tree + `@` + stack states
//!   locally without touching shared refs.
//! * Post-sync `undo`: emits compensating forward revisions on `change/<id>` and **refuses** silent
//!   rollback of changes that have already landed as `main@N`.

use std::collections::{BTreeMap, BTreeSet};

use wot_merge::{compute_changed_entries, load_revision};
use wot_model::{
    CborValue, ChangeId, ChangeStatus, ChangedOp, IntKeyMap, IntMapReader,
    RevisionObject, SessionContext, Timestamps, WotObject,
};
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::fjall_kv::{
    local_ops_cursor_key, local_ops_cursor_snapshot_key, local_ops_row_key, ws_rec_key,
    ws_state_key,
};
use wot_store::{KvPartition, StoreBackend, WriteBatch};
use wot_vcs::{
    ChangeMeta, RefTxn, change_ref_name, main_entries_since, principal_of, read_change_meta,
    stage_change_meta,
};

use crate::{Result, WorkstationError};

// ─────────────────────────────── ws_state (§20.1) ───────────────────────────────

/// §20.1 `KvPartition::WsState` record:
/// `{0: repo_id, 1: last_synced_heads {change_id -> rev_id}, 2: unsynced_changes [change_id_bstr(16)]}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WsStateRecord {
    pub repo_id: String,
    pub last_synced_heads: BTreeMap<ChangeId, ObjectId>,
    pub unsynced_changes: Vec<ChangeId>,
}

impl WsStateRecord {
    /// Encode as deterministic CBOR matching §20.1.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(self.repo_id.as_str()));
        let heads: Vec<(CborValue, CborValue)> = self
            .last_synced_heads
            .iter()
            .map(|(cid, rev)| {
                (
                    CborValue::bytes(cid.as_bytes().to_vec()),
                    CborValue::bytes(rev.as_bytes().to_vec()),
                )
            })
            .collect();
        m.insert(1, CborValue::Map(heads));
        let unsynced: Vec<CborValue> = self
            .unsynced_changes
            .iter()
            .map(|cid| CborValue::bytes(cid.as_bytes().to_vec()))
            .collect();
        m.insert(2, CborValue::Array(unsynced));
        Ok(m.encode()?)
    }

    /// Decode from deterministic CBOR.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let val = CborValue::decode(bytes)?;
        let mut r = IntMapReader::from_value(&val)
            .map_err(|e| WorkstationError::Model(e.to_owned()))?;
        let repo_id = match r.take_req(0).map_err(WorkstationError::Model)? {
            CborValue::Text(s) => s.clone(),
            _ => return Err(WorkstationError::Model("ws_state.repo_id must be text".into())),
        };
        let mut last_synced_heads = BTreeMap::new();
        if let Some(CborValue::Map(pairs)) = r.take_opt(1) {
            for (k, v) in pairs {
                let CborValue::Bytes(kb) = k else {
                    return Err(WorkstationError::Model(
                        "ws_state.last_synced_heads key must be bytes".into(),
                    ));
                };
                let CborValue::Bytes(vb) = v else {
                    return Err(WorkstationError::Model(
                        "ws_state.last_synced_heads value must be bytes".into(),
                    ));
                };
                let cid = ChangeId::from_slice(kb)
                    .map_err(|e| WorkstationError::Model(e.to_string()))?;
                let rev = ObjectId::from_slice(vb)
                    .map_err(|e| WorkstationError::Model(e.to_string()))?;
                last_synced_heads.insert(cid, rev);
            }
        }
        let mut unsynced_changes = Vec::new();
        if let Some(CborValue::Array(arr)) = r.take_opt(2) {
            for item in arr {
                let CborValue::Bytes(cb) = item else {
                    return Err(WorkstationError::Model(
                        "ws_state.unsynced_changes item must be bytes".into(),
                    ));
                };
                unsynced_changes.push(
                    ChangeId::from_slice(cb)
                        .map_err(|e| WorkstationError::Model(e.to_string()))?,
                );
            }
        }
        Ok(Self {
            repo_id,
            last_synced_heads,
            unsynced_changes,
        })
    }

    /// Mark `cid` as having local unsynced edits (deduplicated, order preserved).
    pub fn mark_unsynced(&mut self, cid: ChangeId) {
        if !self.unsynced_changes.contains(&cid) {
            self.unsynced_changes.push(cid);
        }
    }

    /// Remove `cid` from `unsynced_changes`.
    pub fn clear_unsynced(&mut self, cid: &ChangeId) {
        self.unsynced_changes.retain(|c| c != cid);
    }
}

/// Read `KvPartition::WsState` for `ws_id`.
pub fn read_ws_state(store: &dyn StoreBackend, ws_id: &str) -> Result<Option<WsStateRecord>> {
    match store.kv_get(KvPartition::WsState, &ws_state_key(ws_id))? {
        Some(bytes) => Ok(Some(WsStateRecord::decode(&bytes)?)),
        None => Ok(None),
    }
}

/// Write `KvPartition::WsState` for `ws_id`.
pub fn write_ws_state(store: &dyn StoreBackend, ws_id: &str, state: &WsStateRecord) -> Result<()> {
    store.kv_put(KvPartition::WsState, &ws_state_key(ws_id), &state.encode()?)?;
    Ok(())
}

// ─────────────────────────────── WsStateSnapshot (embedded in local_ops) ───────────────────────────────

/// Snapshot of a single change inside [`WsStateSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeSnapshotState {
    pub head_rev: ObjectId,
    pub revisions: Vec<ObjectId>,
    pub description: String,
    pub status: ChangeStatus,
    pub owner_user_id: String,
    pub split_parent: Option<ChangeId>,
}

impl ChangeSnapshotState {
    fn to_cbor(&self) -> CborValue {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(self.head_rev.as_bytes().to_vec()));
        m.insert(
            1,
            CborValue::Array(
                self.revisions
                    .iter()
                    .map(|r| CborValue::bytes(r.as_bytes().to_vec()))
                    .collect(),
            ),
        );
        m.insert(2, CborValue::text(self.description.as_str()));
        m.insert(3, CborValue::uint(u64::from(self.status.to_u8())));
        m.insert(4, CborValue::text(self.owner_user_id.as_str()));
        if let Some(sp) = self.split_parent {
            m.insert(5, CborValue::bytes(sp.as_bytes().to_vec()));
        }
        m.into_value()
    }

    fn from_cbor(val: &CborValue) -> Result<Self> {
        let mut r = IntMapReader::from_value(val)
            .map_err(|e| WorkstationError::Model(e.to_owned()))?;
        let head_rev = oid_from_val(r.take_req(0).map_err(WorkstationError::Model)?)?;
        let revisions = match r.take_req(1).map_err(WorkstationError::Model)? {
            CborValue::Array(arr) => arr.iter().map(oid_from_val).collect::<Result<Vec<_>>>()?,
            _ => return Err(WorkstationError::Model("change snapshot revisions must be array".into())),
        };
        let description = text_from_val(r.take_req(2).map_err(WorkstationError::Model)?)?;
        let status_u8 = r
            .take_req(3)
            .map_err(WorkstationError::Model)?
            .as_u8()
            .map_err(WorkstationError::from)?;
        let status = ChangeStatus::from_u8(status_u8)?;
        let owner_user_id = text_from_val(r.take_req(4).map_err(WorkstationError::Model)?)?;
        let split_parent = r
            .take_opt(5)
            .map(cid_from_val)
            .transpose()?;
        Ok(Self {
            head_rev,
            revisions,
            description,
            status,
            owner_user_id,
            split_parent,
        })
    }
}

/// Complete serializable workspace state stored as `prev_ws_state_cbor` / `new_ws_state_cbor`
/// in `KvPartition::LocalOps` so `undo`/`redo`/`history --restore` reproduce byte-identical
/// working-tree + `@` + stack states (§5.2, §20.1, §24.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsStateSnapshot {
    pub repo_id: String,
    pub current_change_id: Option<ChangeId>,
    pub base_rev: ObjectId,
    pub working_tree: ObjectId,
    pub change_heads: BTreeMap<ChangeId, ChangeSnapshotState>,
    pub ws_state: WsStateRecord,
}

impl WsStateSnapshot {
    /// Encode to deterministic CBOR bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(self.repo_id.as_str()));
        if let Some(cid) = self.current_change_id {
            m.insert(1, CborValue::bytes(cid.as_bytes().to_vec()));
        }
        m.insert(2, CborValue::bytes(self.base_rev.as_bytes().to_vec()));
        m.insert(3, CborValue::bytes(self.working_tree.as_bytes().to_vec()));
        let ch_map: Vec<(CborValue, CborValue)> = self
            .change_heads
            .iter()
            .map(|(cid, st)| (CborValue::bytes(cid.as_bytes().to_vec()), st.to_cbor()))
            .collect();
        m.insert(4, CborValue::Map(ch_map));
        m.insert(5, CborValue::bytes(self.ws_state.encode()?));
        Ok(m.encode()?)
    }

    /// Decode from deterministic CBOR bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let val = CborValue::decode(bytes)?;
        let mut r = IntMapReader::from_value(&val)
            .map_err(|e| WorkstationError::Model(e.to_owned()))?;
        let repo_id = text_from_val(r.take_req(0).map_err(WorkstationError::Model)?)?;
        let current_change_id = r.take_opt(1).map(cid_from_val).transpose()?;
        let base_rev = oid_from_val(r.take_req(2).map_err(WorkstationError::Model)?)?;
        let working_tree = oid_from_val(r.take_req(3).map_err(WorkstationError::Model)?)?;
        let mut change_heads = BTreeMap::new();
        if let Some(CborValue::Map(pairs)) = r.take_opt(4) {
            for (k, v) in pairs {
                let cid = cid_from_val(k)?;
                let st = ChangeSnapshotState::from_cbor(v)?;
                change_heads.insert(cid, st);
            }
        }
        let ws_state_bytes = bytes_from_val(r.take_req(5).map_err(WorkstationError::Model)?)?;
        let ws_state = WsStateRecord::decode(&ws_state_bytes)?;
        Ok(Self {
            repo_id,
            current_change_id,
            base_rev,
            working_tree,
            change_heads,
            ws_state,
        })
    }
}

// ─────────────────────────────── local_ops (§20.1) ───────────────────────────────

/// §20.1 `local_ops` operation row:
/// CBOR `{0: op_id(16), 1: cmd_tstr, 2: prev_ws_state_cbor, 3: new_ws_state_cbor, 4: ts_ns_i64}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOpRow {
    pub op_seq: u64,
    pub op_id: [u8; 16],
    pub cmd: String,
    pub prev_ws_state_cbor: Vec<u8>,
    pub new_ws_state_cbor: Vec<u8>,
    pub ts_ns: i64,
}

impl LocalOpRow {
    /// Encode value payload as deterministic CBOR (§20.1).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(self.op_id.to_vec()));
        m.insert(1, CborValue::text(self.cmd.as_str()));
        m.insert(2, CborValue::bytes(self.prev_ws_state_cbor.clone()));
        m.insert(3, CborValue::bytes(self.new_ws_state_cbor.clone()));
        m.insert(4, CborValue::sint(self.ts_ns));
        Ok(m.encode()?)
    }

    /// Decode from deterministic CBOR value bytes.
    pub fn decode(op_seq: u64, bytes: &[u8]) -> Result<Self> {
        let val = CborValue::decode(bytes)?;
        let mut r = IntMapReader::from_value(&val)
            .map_err(|e| WorkstationError::Model(e.to_owned()))?;
        let id_bytes = bytes_from_val(r.take_req(0).map_err(WorkstationError::Model)?)?;
        let op_id: [u8; 16] = id_bytes.try_into().map_err(|_| {
            WorkstationError::Model("local_ops op_id must be exactly 16 bytes".into())
        })?;
        let cmd = text_from_val(r.take_req(1).map_err(WorkstationError::Model)?)?;
        let prev_ws_state_cbor =
            bytes_from_val(r.take_req(2).map_err(WorkstationError::Model)?)?;
        let new_ws_state_cbor =
            bytes_from_val(r.take_req(3).map_err(WorkstationError::Model)?)?;
        let ts_ns = r
            .take_req(4)
            .map_err(WorkstationError::Model)?
            .as_i64()
            .map_err(WorkstationError::from)?;
        Ok(Self {
            op_seq,
            op_id,
            cmd,
            prev_ws_state_cbor,
            new_ws_state_cbor,
            ts_ns,
        })
    }

    /// Decode `prev_ws_state_cbor`.
    pub fn prev_snapshot(&self) -> Result<WsStateSnapshot> {
        WsStateSnapshot::decode(&self.prev_ws_state_cbor)
    }

    /// Decode `new_ws_state_cbor`.
    pub fn new_snapshot(&self) -> Result<WsStateSnapshot> {
        WsStateSnapshot::decode(&self.new_ws_state_cbor)
    }

    /// Hex-encoded 16-byte `op_id`.
    #[must_use]
    pub fn op_id_hex(&self) -> String {
        hex::encode(self.op_id)
    }
}

/// Summary view returned by `wot history` (`list_history`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalOpEntry {
    pub op_seq: u64,
    pub op_id: String,
    pub cmd: String,
    pub ts_ns: i64,
    pub active: bool,
    pub is_current: bool,
}

/// Outcome of `undo`, `redo`, or `history --restore`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalRestoreOutcome {
    /// Resulting `active_op_seq` cursor position after the operation.
    pub active_op_seq: u64,
    /// The `op_seq` of the operation that was undone, redone, or restored.
    #[serde(default)]
    pub target_op_seq: u64,
    pub op_id: String,
    pub cmd: String,
    /// Command description at the new cursor position (`None` at cursor `#0`).
    #[serde(default)]
    pub cursor_after_cmd: Option<String>,
    /// Set to `Some(seq)` if a lazy working-copy snapshot op was recorded before undo.
    #[serde(default)]
    pub recorded_snapshot_op: Option<u64>,
    pub restored_change_id: Option<ChangeId>,
    pub restored_tree: ObjectId,
    pub forward_compensating_revs: Vec<(ChangeId, ObjectId)>,
    #[serde(default)]
    pub moved_at: Option<(String, String)>,
    #[serde(default)]
    pub files_written: Vec<String>,
    #[serde(default)]
    pub files_removed: Vec<String>,
}

fn default_dry_run_true() -> bool {
    true
}

/// Zero-mutation preview returned by `wot undo --dry-run` / `wot redo --dry-run` / `wot history --restore --dry-run`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UndoRedoDryRunReport {
    #[serde(default = "default_dry_run_true")]
    pub dry_run: bool,
    pub action: String,
    pub would_mutate: bool,
    pub summary: String,
    pub target_op_seq: u64,
    pub target_op_id: String,
    pub target_cmd: String,
    pub cursor_before: u64,
    pub cursor_after: u64,
    pub snapshot_op_required: bool,
    pub at_will_move: bool,
    pub at_from_prefix: Option<String>,
    pub at_to_prefix: Option<String>,
    pub files_to_write: Vec<String>,
    pub files_to_remove: Vec<String>,
    pub post_sync_compensating: bool,
}

/// Compare two [`WsStateSnapshot`] values across state that affects `@` and tracked changes.
#[must_use]
pub fn snapshots_differ(a: &WsStateSnapshot, b: &WsStateSnapshot) -> bool {
    if a.repo_id != b.repo_id
        || a.current_change_id != b.current_change_id
        || a.base_rev != b.base_rev
        || a.working_tree != b.working_tree
    {
        return true;
    }
    for (cid, st_a) in &a.change_heads {
        match b.change_heads.get(cid) {
            Some(st_b) if st_a == st_b => {}
            Some(_) => return true,
            // An undone newly-created change remains in ChangeMeta with status Dropped;
            // treat Dropped-only-on-one-side as absent so `undo(start)` -> `redo` matches cleanly.
            None if st_a.status == ChangeStatus::Dropped => {}
            None => return true,
        }
    }
    for (cid, st_b) in &b.change_heads {
        if !a.change_heads.contains_key(cid) && st_b.status != ChangeStatus::Dropped {
            return true;
        }
    }
    false
}

/// Read the exact expected [`WsStateSnapshot`] for the current cursor (`0x03 | ws_len | ws_id`).
pub fn read_cursor_snapshot(
    store: &dyn StoreBackend,
    ws_id: &str,
) -> Result<Option<WsStateSnapshot>> {
    match store.kv_get(KvPartition::LocalOps, &local_ops_cursor_snapshot_key(ws_id))? {
        Some(bytes) => Ok(Some(WsStateSnapshot::decode(&bytes)?)),
        None => Ok(None),
    }
}

/// Persist the exact [`WsStateSnapshot`] corresponding to the current cursor (`0x03`).
pub fn write_cursor_snapshot(
    store: &dyn StoreBackend,
    ws_id: &str,
    snap: &WsStateSnapshot,
) -> Result<()> {
    store.kv_put(
        KvPartition::LocalOps,
        &local_ops_cursor_snapshot_key(ws_id),
        &snap.encode()?,
    )?;
    Ok(())
}

/// Resolve the expected [`WsStateSnapshot`] at the current `local_ops` cursor (`0x03` first, then
/// `row[active].new_snapshot()` or `row[1].prev_snapshot()` for legacy stores).
pub fn expected_snapshot_at_cursor(
    store: &dyn StoreBackend,
    ws_id: &str,
) -> Result<Option<WsStateSnapshot>> {
    if let Some(snap) = read_cursor_snapshot(store, ws_id)? {
        return Ok(Some(snap));
    }
    let active = read_active_op_seq(store, ws_id)?;
    if active > 0 {
        if let Some(raw) = store.kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, active))? {
            let row = LocalOpRow::decode(active, &raw)?;
            return Ok(Some(row.new_snapshot()?));
        }
        return Ok(None);
    }
    if let Some(raw) = store.kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, 1))? {
        let row = LocalOpRow::decode(1, &raw)?;
        return Ok(Some(row.prev_snapshot()?));
    }
    Ok(None)
}

/// Collect all object IDs referenced by `local_ops` rows (`0x01`) and cursor snapshot (`0x03`)
/// across all workspaces in `store`.
pub fn collect_all_local_ops_roots(store: &dyn StoreBackend) -> Result<Vec<ObjectId>> {
    let mut roots = BTreeSet::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::LocalOps, &[0x01])? {
        if k.len() < 11 {
            continue;
        }
        let Ok(seq_bytes): std::result::Result<[u8; 8], _> = k[k.len() - 8..].try_into() else {
            continue;
        };
        let seq = u64::from_be_bytes(seq_bytes);
        if let Ok(row) = LocalOpRow::decode(seq, &v) {
            if let Ok(prev) = row.prev_snapshot() {
                push_snapshot_roots(&prev, &mut roots);
            }
            if let Ok(next) = row.new_snapshot() {
                push_snapshot_roots(&next, &mut roots);
            }
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::LocalOps, &[0x03])? {
        if let Ok(snap) = WsStateSnapshot::decode(&v) {
            push_snapshot_roots(&snap, &mut roots);
        }
    }
    Ok(roots.into_iter().collect())
}

fn push_snapshot_roots(snap: &WsStateSnapshot, out: &mut BTreeSet<ObjectId>) {
    if snap.base_rev != ObjectId::ZERO {
        out.insert(snap.base_rev);
    }
    if snap.working_tree != ObjectId::ZERO {
        out.insert(snap.working_tree);
    }
    for st in snap.change_heads.values() {
        if st.head_rev != ObjectId::ZERO {
            out.insert(st.head_rev);
        }
        for &r in &st.revisions {
            if r != ObjectId::ZERO {
                out.insert(r);
            }
        }
    }
}

/// Read `active_op_seq_u64` cursor (`0x02 | ws_len_u16 | ws_id`) for `ws_id` (`0` if absent).
pub fn read_active_op_seq(store: &dyn StoreBackend, ws_id: &str) -> Result<u64> {
    match store.kv_get(KvPartition::LocalOps, &local_ops_cursor_key(ws_id))? {
        Some(bytes) => {
            let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                WorkstationError::Model("local_ops cursor must be 8 bytes".into())
            })?;
            Ok(u64::from_be_bytes(arr))
        }
        None => Ok(0),
    }
}

fn scan_op_rows(store: &dyn StoreBackend, ws_id: &str) -> Result<Vec<LocalOpRow>> {
    let prefix_full = local_ops_row_key(ws_id, 0);
    let prefix = &prefix_full[..prefix_full.len() - 8];
    let mut rows = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::LocalOps, prefix)? {
        if k.len() != prefix.len() + 8 {
            continue;
        }
        let seq_bytes: [u8; 8] = k[prefix.len()..].try_into().map_err(|_| {
            WorkstationError::Model("local_ops row key suffix must be 8 bytes".into())
        })?;
        let seq = u64::from_be_bytes(seq_bytes);
        rows.push(LocalOpRow::decode(seq, &v)?);
    }
    rows.sort_by_key(|r| r.op_seq);
    Ok(rows)
}

/// Record a new local operation in `KvPartition::LocalOps` and advance `active_op_seq`.
///
/// Any undone redoable rows above the previous cursor are pruned so undo/redo stays linear.
pub fn record_op(
    store: &dyn StoreBackend,
    ws_id: &str,
    cmd: &str,
    prev: &WsStateSnapshot,
    next: &WsStateSnapshot,
    ts_ns: i64,
) -> Result<LocalOpRow> {
    let active = read_active_op_seq(store, ws_id)?;
    let existing = scan_op_rows(store, ws_id)?;
    let next_seq = active + 1;
    let op_id: [u8; 16] = ChangeId::new_v7().display_bytes();
    let row = LocalOpRow {
        op_seq: next_seq,
        op_id,
        cmd: cmd.to_owned(),
        prev_ws_state_cbor: prev.encode()?,
        new_ws_state_cbor: next.encode()?,
        ts_ns,
    };
    let mut batch = WriteBatch::new();
    for old in existing {
        if old.op_seq > active {
            batch.delete(
                KvPartition::LocalOps,
                local_ops_row_key(ws_id, old.op_seq),
            );
        }
    }
    let encoded_row = row.encode()?;
    let next_snapshot_cbor = row.new_ws_state_cbor.clone();
    batch.put(
        KvPartition::LocalOps,
        local_ops_row_key(ws_id, next_seq),
        encoded_row,
    );
    batch.put(
        KvPartition::LocalOps,
        local_ops_cursor_key(ws_id),
        next_seq.to_be_bytes().to_vec(),
    );
    batch.put(
        KvPartition::LocalOps,
        local_ops_cursor_snapshot_key(ws_id),
        next_snapshot_cbor,
    );
    store.kv_write_batch(batch)?;
    Ok(row)
}

/// Read the next redoable op row above the active cursor without mutating state.
pub fn peek_redo_row(store: &dyn StoreBackend, ws_id: &str) -> Result<Option<(u64, LocalOpRow)>> {
    let active = read_active_op_seq(store, ws_id)?;
    let next_seq = active + 1;
    let Some(raw) = store.kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, next_seq))? else {
        return Ok(None);
    };
    Ok(Some((active, LocalOpRow::decode(next_seq, &raw)?)))
}

/// Read the current active op row without mutating state.
pub fn peek_undo_row(store: &dyn StoreBackend, ws_id: &str) -> Result<Option<LocalOpRow>> {
    let active = read_active_op_seq(store, ws_id)?;
    if active == 0 {
        return Ok(None);
    }
    let Some(raw) = store.kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, active))? else {
        return Ok(None);
    };
    Ok(Some(LocalOpRow::decode(active, &raw)?))
}

/// Look up an operation row by ID or unambiguous prefix without mutating state.
pub fn find_op_row_by_prefix(
    store: &dyn StoreBackend,
    ws_id: &str,
    op_id_or_prefix: &str,
) -> Result<(u64, Vec<LocalOpRow>, LocalOpRow)> {
    let rows = scan_op_rows(store, ws_id)?;
    let active = read_active_op_seq(store, ws_id)?;
    let needle = op_id_or_prefix.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            "provide an operation id from 'wot history'",
        ));
    }
    let matches: Vec<LocalOpRow> = rows
        .iter()
        .filter(|r| r.op_id_hex().starts_with(&needle))
        .cloned()
        .collect();
    if matches.len() > 1 {
        return Err(WorkstationError::domain(
            WireErrorCode::AmbiguousPrefix,
            format!("operation prefix `{op_id_or_prefix}` matches multiple entries; provide more characters"),
        ));
    }
    let matched = matches.into_iter().next().ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("operation `{op_id_or_prefix}` not found; run 'wot history' to list operations"),
        )
    })?;
    Ok((active, rows, matched))
}

/// List recorded `local_ops` history entries for `ws_id`.
pub fn list_history(store: &dyn StoreBackend, ws_id: &str) -> Result<Vec<LocalOpEntry>> {
    let active = read_active_op_seq(store, ws_id)?;
    let rows = scan_op_rows(store, ws_id)?;
    Ok(rows
        .into_iter()
        .map(|r| LocalOpEntry {
            op_seq: r.op_seq,
            op_id: r.op_id_hex(),
            cmd: r.cmd,
            ts_ns: r.ts_ns,
            active: r.op_seq <= active,
            is_current: r.op_seq == active,
        })
        .collect())
}

/// Step backwards by one operation (`wot undo`).
pub fn apply_undo(
    store: &dyn StoreBackend,
    ws_id: &str,
    caller: &SessionContext,
    now_ns: i64,
) -> Result<LocalRestoreOutcome> {
    apply_undo_with_live(store, ws_id, None, None, caller, now_ns)
}

/// Step backwards by one operation using `live_current` when provided so working-copy edits
/// between ops are cleanly accounted for.
pub fn apply_undo_with_live(
    store: &dyn StoreBackend,
    ws_id: &str,
    live_current: Option<&WsStateSnapshot>,
    recorded_snapshot_op: Option<u64>,
    caller: &SessionContext,
    now_ns: i64,
) -> Result<LocalRestoreOutcome> {
    let active = read_active_op_seq(store, ws_id)?;
    if active == 0 {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            "nothing to undo in this workspace (cursor is at op #0); run 'wot history' to inspect recorded operations",
        ));
    }
    let raw = store
        .kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, active))?
        .ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("local_ops entry {active} is missing"),
            )
        })?;
    let row = LocalOpRow::decode(active, &raw)?;
    let target = row.prev_snapshot()?;
    let current = match live_current {
        Some(c) => c.clone(),
        None => row.new_snapshot()?,
    };
    let new_cursor = active - 1;
    let (forward_revs, restored_tree) =
        restore_snapshot(store, ws_id, &current, &target, new_cursor, caller, now_ns, "undo")?;
    build_restore_outcome(
        store,
        ws_id,
        new_cursor,
        active,
        row.op_id_hex(),
        row.cmd,
        recorded_snapshot_op,
        &current,
        &target,
        restored_tree,
        forward_revs,
    )
}

/// Step forwards by one previously undone operation (`wot redo`).
pub fn apply_redo(
    store: &dyn StoreBackend,
    ws_id: &str,
    caller: &SessionContext,
    now_ns: i64,
) -> Result<LocalRestoreOutcome> {
    apply_redo_with_live(store, ws_id, None, caller, now_ns)
}

/// Step forwards by one previously undone operation using `live_current` when provided.
pub fn apply_redo_with_live(
    store: &dyn StoreBackend,
    ws_id: &str,
    live_current: Option<&WsStateSnapshot>,
    caller: &SessionContext,
    now_ns: i64,
) -> Result<LocalRestoreOutcome> {
    let active = read_active_op_seq(store, ws_id)?;
    let next_seq = active + 1;
    let raw = store
        .kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, next_seq))?
        .ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("nothing to redo in this workspace (cursor is at op #{active})"),
            )
        })?;
    let row = LocalOpRow::decode(next_seq, &raw)?;
    let target = row.new_snapshot()?;
    let current = match live_current {
        Some(c) => c.clone(),
        None => row.prev_snapshot()?,
    };
    let (forward_revs, restored_tree) =
        restore_snapshot(store, ws_id, &current, &target, next_seq, caller, now_ns, "redo")?;
    build_restore_outcome(
        store,
        ws_id,
        next_seq,
        next_seq,
        row.op_id_hex(),
        row.cmd,
        None,
        &current,
        &target,
        restored_tree,
        forward_revs,
    )
}

/// Restore the state immediately after `op_id` (`wot history --restore <op_id>`).
pub fn apply_restore(
    store: &dyn StoreBackend,
    ws_id: &str,
    op_id_or_prefix: &str,
    caller: &SessionContext,
    now_ns: i64,
) -> Result<LocalRestoreOutcome> {
    apply_restore_with_live(store, ws_id, op_id_or_prefix, None, caller, now_ns)
}

/// Restore the state immediately after `op_id` using `live_current` when provided.
pub fn apply_restore_with_live(
    store: &dyn StoreBackend,
    ws_id: &str,
    op_id_or_prefix: &str,
    live_current: Option<&WsStateSnapshot>,
    caller: &SessionContext,
    now_ns: i64,
) -> Result<LocalRestoreOutcome> {
    let (active, rows, row) = find_op_row_by_prefix(store, ws_id, op_id_or_prefix)?;

    let current = if let Some(c) = live_current {
        c.clone()
    } else if active > 0 {
        match rows.iter().find(|r| r.op_seq == active) {
            Some(r) => r.new_snapshot()?,
            None => row.prev_snapshot()?,
        }
    } else {
        match rows.first() {
            Some(r) => r.prev_snapshot()?,
            None => row.prev_snapshot()?,
        }
    };

    let target = row.new_snapshot()?;
    let (forward_revs, restored_tree) = restore_snapshot(
        store,
        ws_id,
        &current,
        &target,
        row.op_seq,
        caller,
        now_ns,
        "history_restore",
    )?;
    build_restore_outcome(
        store,
        ws_id,
        row.op_seq,
        row.op_seq,
        row.op_id_hex(),
        row.cmd,
        None,
        &current,
        &target,
        restored_tree,
        forward_revs,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_restore_outcome(
    store: &dyn StoreBackend,
    ws_id: &str,
    new_cursor: u64,
    target_op_seq: u64,
    op_id: String,
    cmd: String,
    recorded_snapshot_op: Option<u64>,
    current: &WsStateSnapshot,
    target: &WsStateSnapshot,
    restored_tree: ObjectId,
    forward_compensating_revs: Vec<(ChangeId, ObjectId)>,
) -> Result<LocalRestoreOutcome> {
    let cursor_after_cmd = if new_cursor > 0 {
        store
            .kv_get(KvPartition::LocalOps, &local_ops_row_key(ws_id, new_cursor))?
            .and_then(|raw| LocalOpRow::decode(new_cursor, &raw).ok())
            .map(|r| r.cmd)
    } else {
        None
    };
    let moved_at = match (current.current_change_id, target.current_change_id) {
        (Some(from), Some(to)) if from != to => {
            Some((from.to_k_to_z()[..4].to_owned(), to.to_k_to_z()[..4].to_owned()))
        }
        _ => None,
    };
    let (files_written, files_removed) =
        diff_trees_written_removed(store, current.working_tree, restored_tree)?;

    Ok(LocalRestoreOutcome {
        active_op_seq: new_cursor,
        target_op_seq,
        op_id,
        cmd,
        cursor_after_cmd,
        recorded_snapshot_op,
        restored_change_id: target.current_change_id,
        restored_tree,
        forward_compensating_revs,
        moved_at,
        files_written,
        files_removed,
    })
}

/// Classify `files_written` and `files_removed` when moving from `from_tree` to `to_tree`.
pub fn diff_trees_written_removed(
    store: &dyn StoreBackend,
    from_tree: ObjectId,
    to_tree: ObjectId,
) -> Result<(Vec<String>, Vec<String>)> {
    if from_tree == to_tree || from_tree == ObjectId::ZERO || to_tree == ObjectId::ZERO {
        return Ok((Vec::new(), Vec::new()));
    }
    let changed = compute_changed_entries(store, from_tree, to_tree)?;
    let mut written = Vec::new();
    let mut removed = Vec::new();
    for ch in changed {
        let p = String::from_utf8_lossy(&ch.path).into_owned();
        match ch.op {
            ChangedOp::Del => removed.push(p),
            ChangedOp::Rename => {
                if let Some(old_p) = ch.old_path {
                    removed.push(String::from_utf8_lossy(&old_p).into_owned());
                }
                written.push(p);
            }
            ChangedOp::Add | ChangedOp::Mod | ChangedOp::Mode => written.push(p),
        }
    }
    Ok((written, removed))
}

/// Check whether transitioning between `current` and `target` would touch a landed `main@N`
/// change (refusing silent rollback) or require post-sync compensating forward revisions.
pub fn check_restore_constraints(
    store: &dyn StoreBackend,
    ws_id: &str,
    current: &WsStateSnapshot,
    target: &WsStateSnapshot,
) -> Result<bool> {
    let repo = &target.repo_id;
    let current_ws = read_ws_state(store, ws_id)?.unwrap_or_else(|| current.ws_state.clone());
    let main_revs: BTreeMap<ObjectId, u64> = main_entries_since(store, repo, 0)?
        .into_iter()
        .map(|(seq, e)| (e.revision, seq))
        .collect();
    let mut touched_cids: BTreeSet<ChangeId> = BTreeSet::new();
    touched_cids.extend(current.change_heads.keys().copied());
    touched_cids.extend(target.change_heads.keys().copied());

    let mut post_sync = false;
    for cid in &touched_cids {
        let live_meta = read_change_meta(store, repo, cid)?;
        let cur_st = current.change_heads.get(cid);
        let tgt_st = target.change_heads.get(cid);
        if cur_st == tgt_st {
            continue;
        }
        if let Some(meta) = &live_meta
            && meta.status == ChangeStatus::Landed
        {
            let landed_seq = meta
                .tip()
                .and_then(|t| main_revs.get(&t).copied())
                .map_or_else(|| "main@?".to_owned(), |s| format!("main@{s}"));
            return Err(WorkstationError::domain(
                WireErrorCode::CasMismatch,
                format!(
                    "change {} already landed as {landed_seq}; cannot silently roll back landed main history. Start a new change with 'wot start' to revert it.",
                    &cid.to_k_to_z()[..8]
                ),
            ));
        }
        if let Some(st) = cur_st
            && let Some(seq) = main_revs.get(&st.head_rev)
        {
            return Err(WorkstationError::domain(
                WireErrorCode::CasMismatch,
                format!(
                    "change {} already landed as main@{seq}; cannot silently roll back landed main history. Start a new change with 'wot start' to revert it.",
                    &cid.to_k_to_z()[..8]
                ),
            ));
        }
        if current_ws.last_synced_heads.contains_key(cid) {
            post_sync = true;
        }
    }
    Ok(post_sync)
}

#[allow(clippy::too_many_arguments)]
fn restore_snapshot(
    store: &dyn StoreBackend,
    ws_id: &str,
    current: &WsStateSnapshot,
    target: &WsStateSnapshot,
    new_cursor: u64,
    caller: &SessionContext,
    now_ns: i64,
    reason: &str,
) -> Result<(Vec<(ChangeId, ObjectId)>, ObjectId)> {
    let repo = &target.repo_id;
    let current_ws = read_ws_state(store, ws_id)?.unwrap_or_else(|| current.ws_state.clone());

    // Build lookup of landed revisions on `main_seq`.
    let main_revs: BTreeMap<ObjectId, u64> = main_entries_since(store, repo, 0)?
        .into_iter()
        .map(|(seq, e)| (e.revision, seq))
        .collect();

    // All change IDs touched between `current` and `target`.
    let mut touched_cids: BTreeSet<ChangeId> = BTreeSet::new();
    touched_cids.extend(current.change_heads.keys().copied());
    touched_cids.extend(target.change_heads.keys().copied());

    // 1. Refuse silent rollback of any change that has already landed as `main@N` (§5.2).
    for cid in &touched_cids {
        let live_meta = read_change_meta(store, repo, cid)?;
        let cur_st = current.change_heads.get(cid);
        let tgt_st = target.change_heads.get(cid);
        if cur_st == tgt_st {
            continue;
        }
        if let Some(meta) = &live_meta
            && meta.status == ChangeStatus::Landed
        {
            let landed_seq = meta
                .tip()
                .and_then(|t| main_revs.get(&t).copied())
                .map_or_else(|| "main@?".to_owned(), |s| format!("main@{s}"));
            return Err(WorkstationError::domain(
                WireErrorCode::CasMismatch,
                format!(
                    "change {} already landed as {landed_seq}; cannot silently roll back landed main history. Start a new change with 'wot start' to revert it.",
                    &cid.to_k_to_z()[..8]
                ),
            ));
        }
        if let Some(st) = cur_st
            && let Some(seq) = main_revs.get(&st.head_rev)
        {
            return Err(WorkstationError::domain(
                WireErrorCode::CasMismatch,
                format!(
                    "change {} already landed as main@{seq}; cannot silently roll back landed main history. Start a new change with 'wot start' to revert it.",
                    &cid.to_k_to_z()[..8]
                ),
            ));
        }
    }

    let mut txn = RefTxn::new(store);
    let mut next_ws_state = target.ws_state.clone();
    // Preserve synced heads knowledge from live ws_state so we never forget what was already pushed!
    for (cid, rev) in &current_ws.last_synced_heads {
        next_ws_state.last_synced_heads.entry(*cid).or_insert(*rev);
    }

    let mut forward_compensating_revs = Vec::new();
    let who = principal_of(caller);

    for cid in &touched_cids {
        let cur_st = current.change_heads.get(cid);
        let tgt_st = target.change_heads.get(cid);
        if cur_st == tgt_st {
            continue;
        }
        let live_meta = read_change_meta(store, repo, cid)?;
        let was_synced = current_ws.last_synced_heads.contains_key(cid);

        if was_synced {
            // Post-sync undo/restore: emit a new compensating forward revision on `change/<id>` (§5.2).
            let mut meta = live_meta.ok_or_else(|| {
                WorkstationError::domain(
                    WireErrorCode::NotFound,
                    format!("synced change {} missing from local_store", &cid.to_k_to_z()[..8]),
                )
            })?;
            let current_tip = meta.tip().ok_or_else(|| {
                WorkstationError::domain(WireErrorCode::NotFound, "change has no tip revision")
            })?;
            let current_tip_rev = load_revision(store, &current_tip)?;

            let (desired_tree, desired_parents, desired_desc, desired_status, target_rev_opt) =
                match tgt_st {
                    Some(ts) => {
                        let trev = load_revision(store, &ts.head_rev)?;
                        (
                            trev.tree,
                            trev.parents,
                            ts.description.clone(),
                            ts.status,
                            Some(ts.head_rev),
                        )
                    }
                    None => {
                        // Change did not exist before op; compensate by dropping it or emptying.
                        (
                            current_tip_rev.tree,
                            current_tip_rev.parents.clone(),
                            current_tip_rev.description.clone(),
                            ChangeStatus::Dropped,
                            None,
                        )
                    }
                };

            let parent_tree = match desired_parents.first() {
                Some(p) => load_revision(store, p)?.tree,
                None => {
                    let empty = wot_model::TreeObject::new(Vec::new(), None)?;
                    store.put_model_object(&WotObject::Tree(empty))?
                }
            };
            let changed = compute_changed_entries(store, parent_tree, desired_tree)?;
            let mut predecessors = vec![current_tip];
            if let Some(tr) = target_rev_opt
                && tr != current_tip
            {
                predecessors.push(tr);
            }
            let comp_rev = RevisionObject {
                tree: desired_tree,
                parents: desired_parents,
                changed,
                change_id: *cid,
                description: desired_desc.clone(),
                by: current_tip_rev.by.clone(),
                provenance: current_tip_rev.provenance.clone(),
                timestamps: Timestamps {
                    author_ns: current_tip_rev.timestamps.author_ns,
                    author_tz_min: current_tip_rev.timestamps.author_tz_min,
                    commit_ns: now_ns,
                    commit_tz_min: 0,
                },
                git_meta_hash: None,
                co_authors: current_tip_rev.co_authors.clone(),
                predecessors,
                git_author: None,
            };
            let comp_id = store.put_model_object(&WotObject::Revision(comp_rev))?;
            txn.advance(
                repo,
                &change_ref_name(cid),
                comp_id,
                &who,
                now_ns,
                &format!("post_sync_{reason}"),
            )?;
            meta.revisions.push(comp_id);
            meta.description = desired_desc;
            meta.status = desired_status;
            stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
            next_ws_state.mark_unsynced(*cid);
            forward_compensating_revs.push((*cid, comp_id));
        } else {
            // Unsynced local change: restore exact local state directly.
            match tgt_st {
                Some(ts) => {
                    let owner_via = live_meta
                        .as_ref()
                        .map(|m| m.owner_via.clone())
                        .unwrap_or_else(|| caller.via.clone());
                    let approvals = live_meta
                        .as_ref()
                        .map(|m| m.approvals.clone())
                        .unwrap_or_default();
                    let restored_meta = ChangeMeta {
                        revisions: ts.revisions.clone(),
                        description: ts.description.clone(),
                        owner_user_id: ts.owner_user_id.clone(),
                        owner_via,
                        approvals,
                        split_parent: ts.split_parent,
                        status: ts.status,
                        imported_from: None,
                    };
                    txn.advance(
                        repo,
                        &change_ref_name(cid),
                        ts.head_rev,
                        &who,
                        now_ns,
                        reason,
                    )?;
                    stage_change_meta(&mut txn.batch, repo, cid, &restored_meta)?;
                }
                None => {
                    // Change was created by the undone op; mark Dropped locally so no dangling open change remains.
                    if let Some(mut meta) = live_meta {
                        meta.status = ChangeStatus::Dropped;
                        stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
                    }
                    next_ws_state.clear_unsynced(cid);
                }
            }
        }
    }

    // Update `ws_rec.current_change_id` and `base_rev` if present in local_store.
    update_ws_rec_for_restore(
        store,
        &mut txn.batch,
        ws_id,
        target.current_change_id,
        target.base_rev,
    )?;

    // Update `ws_state`, `local_ops` cursor, and `0x03` cursor snapshot atomically in the same batch!
    txn.batch
        .put(KvPartition::WsState, ws_state_key(ws_id), next_ws_state.encode()?);
    txn.batch.put(
        KvPartition::LocalOps,
        local_ops_cursor_key(ws_id),
        new_cursor.to_be_bytes().to_vec(),
    );
    txn.batch.put(
        KvPartition::LocalOps,
        local_ops_cursor_snapshot_key(ws_id),
        target.encode()?,
    );
    store.kv_write_batch(txn.batch)?;

    Ok((forward_compensating_revs, target.working_tree))
}

fn update_ws_rec_for_restore(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    ws_id: &str,
    current_cid: Option<ChangeId>,
    base_rev: ObjectId,
) -> Result<()> {
    let key = ws_rec_key(ws_id);
    let Some(raw) = store.kv_get(KvPartition::WsRec, &key)? else {
        return Ok(());
    };
    let val = CborValue::decode(&raw)?;
    let CborValue::Map(mut entries) = val else {
        return Ok(());
    };
    let mut has_cid = false;
    let mut has_base = false;
    for (k, v) in &mut entries {
        match k.as_u64().ok() {
            Some(2) => {
                has_cid = true;
                if let Some(cid) = current_cid {
                    *v = CborValue::bytes(cid.as_bytes().to_vec());
                }
            }
            Some(3) => {
                has_base = true;
                *v = CborValue::bytes(base_rev.as_bytes().to_vec());
            }
            _ => {}
        }
    }
    if !has_cid && let Some(cid) = current_cid {
        entries.push((CborValue::uint(2), CborValue::bytes(cid.as_bytes().to_vec())));
    }
    if !has_base {
        entries.push((CborValue::uint(3), CborValue::bytes(base_rev.as_bytes().to_vec())));
    }
    batch.put(KvPartition::WsRec, key, CborValue::Map(entries).encode()?);
    Ok(())
}

fn bytes_from_val(v: &CborValue) -> Result<Vec<u8>> {
    match v {
        CborValue::Bytes(b) => Ok(b.clone()),
        _ => Err(WorkstationError::Model("expected CBOR bytes".into())),
    }
}

fn text_from_val(v: &CborValue) -> Result<String> {
    match v {
        CborValue::Text(s) => Ok(s.clone()),
        _ => Err(WorkstationError::Model("expected CBOR text".into())),
    }
}

fn oid_from_val(v: &CborValue) -> Result<ObjectId> {
    let b = bytes_from_val(v)?;
    ObjectId::from_slice(&b).map_err(|e| WorkstationError::Model(e.to_string()))
}

fn cid_from_val(v: &CborValue) -> Result<ChangeId> {
    let b = bytes_from_val(v)?;
    ChangeId::from_slice(&b).map_err(|e| WorkstationError::Model(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wot_merge::write_blob_bytes;
    use wot_model::{ByChain, DelegationGrant, EntryId, EntryKind, PrincipalKind, TreeEntry, TreeObject};
    use wot_store::LooseStore;
    use wot_store::fjall_kv::MainSeqEntry;
    use wot_vcs::stage_change_meta;

    fn alice_session() -> SessionContext {
        SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: "alice".to_owned(),
            user_name: "Alice".to_owned(),
            user_email: "alice@example.com".to_owned(),
            via: Vec::new(),
            grant: DelegationGrant::full_user_grant(),
            expires_ns: i64::MAX,
            revoked: false,
            login_key_fp: [1u8; 32],
            login_ns: 1,
            hw_flags: 0,
        }
    }

    fn make_rev(
        store: &dyn StoreBackend,
        cid: ChangeId,
        parents: Vec<ObjectId>,
        content: &[u8],
        desc: &str,
        ts: i64,
    ) -> (ObjectId, ObjectId) {
        let (blob_id, size) = write_blob_bytes(store, content).unwrap();
        let tree = TreeObject::new(
            vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                id: EntryId::Wot(blob_id),
                size,
            }],
            None,
        )
        .unwrap();
        let tree_id = store.put_model_object(&WotObject::Tree(tree)).unwrap();
        let rev = RevisionObject {
            tree: tree_id,
            parents,
            changed: Vec::new(),
            change_id: cid,
            description: desc.to_owned(),
            by: ByChain::user("alice", "Alice", "alice@example.com"),
            provenance: wot_model::Provenance::default(),
            timestamps: Timestamps {
                author_ns: ts,
                author_tz_min: 0,
                commit_ns: ts,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors: Vec::new(),
            predecessors: Vec::new(),
            git_author: None,
        };
        let rev_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
        (rev_id, tree_id)
    }

    #[test]
    fn local_ops_undo_redo_and_restore_roundtrip() {
        let td = tempfile::tempdir().unwrap();
        let store = LooseStore::open(td.path()).unwrap();
        let caller = alice_session();
        let cid = ChangeId::new_v7();
        let (r0, t0) = make_rev(&store, cid, vec![], b"v0", "init", 10);
        let (r1, t1) = make_rev(&store, cid, vec![], b"v1", "step 1", 20);
        let (r2, t2) = make_rev(&store, cid, vec![], b"v2", "step 2", 30);

        let meta0 = ChangeMeta {
            revisions: vec![r0],
            description: "init".into(),
            owner_user_id: "alice".into(),
            owner_via: vec![],
            approvals: vec![],
            split_parent: None,
            status: ChangeStatus::Open,
            imported_from: None,
        };
        let mut txn = RefTxn::new(&store);
        txn.advance("repo", &change_ref_name(&cid), r0, "user:alice", 10, "init")
            .unwrap();
        stage_change_meta(&mut txn.batch, "repo", &cid, &meta0).unwrap();
        store.kv_write_batch(txn.batch).unwrap();

        let snap0 = WsStateSnapshot {
            repo_id: "repo".into(),
            current_change_id: Some(cid),
            base_rev: ObjectId::ZERO,
            working_tree: t0,
            change_heads: BTreeMap::from([(
                cid,
                ChangeSnapshotState {
                    head_rev: r0,
                    revisions: vec![r0],
                    description: "init".into(),
                    status: ChangeStatus::Open,
                    owner_user_id: "alice".into(),
                    split_parent: None,
                },
            )]),
            ws_state: WsStateRecord {
                repo_id: "repo".into(),
                last_synced_heads: BTreeMap::new(),
                unsynced_changes: vec![cid],
            },
        };
        let snap1 = WsStateSnapshot {
            working_tree: t1,
            change_heads: BTreeMap::from([(
                cid,
                ChangeSnapshotState {
                    head_rev: r1,
                    revisions: vec![r0, r1],
                    description: "step 1".into(),
                    status: ChangeStatus::Open,
                    owner_user_id: "alice".into(),
                    split_parent: None,
                },
            )]),
            ..snap0.clone()
        };
        let snap2 = WsStateSnapshot {
            working_tree: t2,
            change_heads: BTreeMap::from([(
                cid,
                ChangeSnapshotState {
                    head_rev: r2,
                    revisions: vec![r0, r1, r2],
                    description: "step 2".into(),
                    status: ChangeStatus::Open,
                    owner_user_id: "alice".into(),
                    split_parent: None,
                },
            )]),
            ..snap0.clone()
        };

        let op1 = record_op(&store, "ws1", "edit 1", &snap0, &snap1, 20).unwrap();
        let op2 = record_op(&store, "ws1", "edit 2", &snap1, &snap2, 30).unwrap();
        assert_eq!(read_active_op_seq(&store, "ws1").unwrap(), 2);

        let u1 = apply_undo(&store, "ws1", &caller, 40).unwrap();
        assert_eq!(u1.restored_tree, t1);
        assert_eq!(u1.active_op_seq, 1);
        assert!(u1.forward_compensating_revs.is_empty());

        let r_out = apply_redo(&store, "ws1", &caller, 50).unwrap();
        assert_eq!(r_out.restored_tree, t2);
        assert_eq!(r_out.active_op_seq, 2);

        let hist = list_history(&store, "ws1").unwrap();
        assert_eq!(hist.len(), 2);
        assert!(hist[1].is_current);

        let rest = apply_restore(&store, "ws1", &op1.op_id_hex()[..8], &caller, 60).unwrap();
        assert_eq!(rest.restored_tree, t1);
        assert_eq!(rest.active_op_seq, 1);
        assert_eq!(op2.op_seq, 2);
    }

    #[test]
    fn post_sync_undo_emits_forward_revision_and_refuses_landed() {
        let td = tempfile::tempdir().unwrap();
        let store = LooseStore::open(td.path()).unwrap();
        let caller = alice_session();
        let cid = ChangeId::new_v7();
        let (r0, t0) = make_rev(&store, cid, vec![], b"v0", "init", 10);
        let (r1, t1) = make_rev(&store, cid, vec![], b"v1", "step 1", 20);

        let meta1 = ChangeMeta {
            revisions: vec![r0, r1],
            description: "step 1".into(),
            owner_user_id: "alice".into(),
            owner_via: vec![],
            approvals: vec![],
            split_parent: None,
            status: ChangeStatus::Open,
            imported_from: None,
        };
        let mut txn = RefTxn::new(&store);
        txn.advance("repo", &change_ref_name(&cid), r1, "user:alice", 20, "step 1")
            .unwrap();
        stage_change_meta(&mut txn.batch, "repo", &cid, &meta1).unwrap();
        store.kv_write_batch(txn.batch).unwrap();

        let ws_synced = WsStateRecord {
            repo_id: "repo".into(),
            last_synced_heads: BTreeMap::from([(cid, r1)]),
            unsynced_changes: Vec::new(),
        };
        write_ws_state(&store, "ws1", &ws_synced).unwrap();

        let snap0 = WsStateSnapshot {
            repo_id: "repo".into(),
            current_change_id: Some(cid),
            base_rev: ObjectId::ZERO,
            working_tree: t0,
            change_heads: BTreeMap::from([(
                cid,
                ChangeSnapshotState {
                    head_rev: r0,
                    revisions: vec![r0],
                    description: "init".into(),
                    status: ChangeStatus::Open,
                    owner_user_id: "alice".into(),
                    split_parent: None,
                },
            )]),
            ws_state: ws_synced.clone(),
        };
        let snap1 = WsStateSnapshot {
            working_tree: t1,
            change_heads: BTreeMap::from([(
                cid,
                ChangeSnapshotState {
                    head_rev: r1,
                    revisions: vec![r0, r1],
                    description: "step 1".into(),
                    status: ChangeStatus::Open,
                    owner_user_id: "alice".into(),
                    split_parent: None,
                },
            )]),
            ..snap0.clone()
        };
        record_op(&store, "ws1", "step 1", &snap0, &snap1, 20).unwrap();

        // Post-sync undo must emit a new compensating forward revision on change/<id>.
        let out = apply_undo(&store, "ws1", &caller, 30).unwrap();
        assert_eq!(out.forward_compensating_revs.len(), 1);
        let (comp_cid, comp_rev_id) = out.forward_compensating_revs[0];
        assert_eq!(comp_cid, cid);
        assert_ne!(comp_rev_id, r0);
        assert_ne!(comp_rev_id, r1);
        let comp_rev = load_revision(&store, &comp_rev_id).unwrap();
        assert_eq!(comp_rev.tree, t0);
        assert!(comp_rev.predecessors.contains(&r1));
        let meta_after = read_change_meta(&store, "repo", &cid).unwrap().unwrap();
        assert_eq!(meta_after.revisions.len(), 3);
        assert_eq!(meta_after.tip(), Some(comp_rev_id));

        // Now mark change as landed on main@1 and verify undo refuses silent rollback.
        let (r2, t2) = make_rev(&store, cid, vec![], b"v2", "step 2", 40);
        let snap2 = WsStateSnapshot {
            working_tree: t2,
            change_heads: BTreeMap::from([(
                cid,
                ChangeSnapshotState {
                    head_rev: r2,
                    revisions: vec![r0, r1, comp_rev_id, r2],
                    description: "step 2".into(),
                    status: ChangeStatus::Landed,
                    owner_user_id: "alice".into(),
                    split_parent: None,
                },
            )]),
            ..snap1.clone()
        };
        record_op(&store, "ws1", "step 2", &snap1, &snap2, 40).unwrap();
        let mut landed_meta = meta_after;
        landed_meta.revisions.push(r2);
        landed_meta.status = ChangeStatus::Landed;
        let mut txn = RefTxn::new(&store);
        stage_change_meta(&mut txn.batch, "repo", &cid, &landed_meta).unwrap();
        txn.main_append(
            "repo",
            1,
            &MainSeqEntry {
                revision: r2,
                tree: t2,
                landed_ns: 40,
            },
        )
        .unwrap();
        store.kv_write_batch(txn.batch).unwrap();

        let err = apply_undo(&store, "ws1", &caller, 50).unwrap_err();
        assert_eq!(err.wire_code(), WireErrorCode::CasMismatch);
        assert!(err.to_string().contains("main@1"));
    }
}
