//! Incremental per-path landing history (`KvPartition::Derived`, `kind = 1`):
//! `(repo, path_id = blake3_trunc8(path)) -> [main_seq_u64]` (§6, §20.1).
//!
//! Uses `Revision.changed` for single-parent landings and diffs against **all parents**
//! on merge landings so paths changed relative to either parent are recorded accurately.

use std::collections::{BTreeMap, BTreeSet};

use wot_model::{CborError, CborValue, ChangedOp, EntryId, EntryKind, RevisionObject, WotObject};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::{DERIVED_KIND_HISTORY, DerivedError, derived_key};

/// Compute the §20.1 8-byte truncated BLAKE3 `path_id` (`blake3_trunc8(path)`).
#[must_use]
pub fn blake3_trunc8(path: &[u8]) -> [u8; 8] {
    let hash = blake3::hash(path);
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash.as_bytes()[..8]);
    out
}

/// Build the `KvPartition::Derived` path-history key (`kind = 1, subkey = path_id(8)`).
#[must_use]
pub fn history_key(repo: &str, path: &[u8]) -> Vec<u8> {
    let pid = blake3_trunc8(path);
    derived_key(repo, DERIVED_KIND_HISTORY, &pid)
}

/// Encode a sorted, deduplicated `[main_seq_u64]` history slice as deterministic CBOR.
pub fn encode_history_seqs(seqs: &[u64]) -> Result<Vec<u8>, CborError> {
    let arr = seqs.iter().map(|&s| CborValue::uint(s)).collect();
    CborValue::Array(arr).encode()
}

/// Decode a `[main_seq_u64]` history slice from deterministic CBOR.
pub fn decode_history_seqs(bytes: &[u8]) -> Result<Vec<u64>, DerivedError> {
    let val = CborValue::decode(bytes)?;
    let CborValue::Array(items) = val else {
        return Err(DerivedError::CorruptData(
            "path history value must be CBOR array".to_owned(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(item.as_u64()?);
    }
    Ok(out)
}

/// Query all landed `main@N` sequence numbers that touched `path` in `repo`, sorted ascending.
pub fn get_path_history(
    store: &dyn StoreBackend,
    repo: &str,
    path: &str,
) -> Result<Vec<u64>, DerivedError> {
    let key = history_key(repo, path.as_bytes());
    match store.kv_get(KvPartition::Derived, &key)? {
        Some(bytes) => decode_history_seqs(&bytes),
        None => Ok(Vec::new()),
    }
}

/// Compute the exact set of raw file paths touched by `rev`:
/// - Root commit (`parents.is_empty()`): union of `rev.changed` and all paths in `rev.tree`.
/// - Single-parent landing (`parents.len() == 1`): `rev.changed` (including `old_path` on `Rename`),
///   falling back to a structural tree diff against `parents[0]` if `rev.changed` is empty while trees differ.
/// - Multi-parent merge landing (`parents.len() >= 2`): union of `rev.changed` AND structural tree
///   diffs of `rev.tree` against **every** parent (`diff(P1, M) ∪ diff(P2, M) ∪ ...`) per §6!
pub fn compute_touched_paths_for_landing(
    store: &dyn StoreBackend,
    rev: &RevisionObject,
) -> Result<BTreeSet<Vec<u8>>, DerivedError> {
    let mut touched: BTreeSet<Vec<u8>> = BTreeSet::new();

    for entry in &rev.changed {
        touched.insert(entry.path.clone());
        if entry.op == ChangedOp::Rename
            && let Some(ref old_p) = entry.old_path
        {
            touched.insert(old_p.clone());
        }
    }

    match rev.parents.len() {
        0 => {
            // Root landing: ensure every initial path in `rev.tree` is recorded at this genesis landing.
            diff_raw_trees(store, None, Some(&rev.tree), &[], &mut touched)?;
        }
        1 => {
            if touched.is_empty() {
                let p_tree = load_rev_tree(store, &rev.parents[0])?;
                if p_tree != rev.tree {
                    diff_raw_trees(store, Some(&p_tree), Some(&rev.tree), &[], &mut touched)?;
                }
            }
        }
        _ => {
            // Merge landing: diff `rev.tree` against BOTH / ALL parents!
            for parent_id in &rev.parents {
                let p_tree = load_rev_tree(store, parent_id)?;
                diff_raw_trees(store, Some(&p_tree), Some(&rev.tree), &[], &mut touched)?;
            }
        }
    }

    Ok(touched)
}

/// Stage path-history updates for `(repo, main_seq, rev)` into `batch`.
pub fn stage_history_for_landing(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    main_seq: u64,
    rev: &RevisionObject,
) -> Result<BTreeSet<Vec<u8>>, DerivedError> {
    let mut pending = BTreeMap::new();
    let touched = accumulate_history_for_landing(store, &mut pending, repo, main_seq, rev)?;
    for (key, seqs) in pending {
        batch.put(KvPartition::Derived, key, encode_history_seqs(&seqs)?);
    }
    Ok(touched)
}

/// Accumulate path-history updates across multiple landings in memory before flushing once to `WriteBatch`.
pub fn accumulate_history_for_landing(
    store: &dyn StoreBackend,
    pending_history: &mut BTreeMap<Vec<u8>, Vec<u64>>,
    repo: &str,
    main_seq: u64,
    rev: &RevisionObject,
) -> Result<BTreeSet<Vec<u8>>, DerivedError> {
    let touched = compute_touched_paths_for_landing(store, rev)?;

    let mut pid_keys: BTreeMap<[u8; 8], Vec<u8>> = BTreeMap::new();
    for raw_path in &touched {
        let pid = blake3_trunc8(raw_path);
        pid_keys
            .entry(pid)
            .or_insert_with(|| derived_key(repo, DERIVED_KIND_HISTORY, &pid));
    }

    for key in pid_keys.into_values() {
        if !pending_history.contains_key(&key) {
            let initial = match store.kv_get(KvPartition::Derived, &key)? {
                Some(existing) => decode_history_seqs(&existing)?,
                None => Vec::new(),
            };
            pending_history.insert(key.clone(), initial);
        }
        let seqs = pending_history.get_mut(&key).expect("inserted above");
        if let Err(ins) = seqs.binary_search(&main_seq) {
            seqs.insert(ins, main_seq);
        }
    }

    Ok(touched)
}

fn load_rev_tree(store: &dyn StoreBackend, rev_id: &ObjectId) -> Result<ObjectId, DerivedError> {
    let obj = store.get_model_object(rev_id)?;
    let WotObject::Revision(rev) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Revision at {rev_id}, got {:?}",
            obj.tag()
        )));
    };
    Ok(rev.tree)
}

type RawTreeMap = BTreeMap<Vec<u8>, (EntryKind, EntryId)>;

fn load_raw_tree_entries(
    store: &dyn StoreBackend,
    tree_id: Option<&ObjectId>,
) -> Result<RawTreeMap, DerivedError> {
    let Some(id) = tree_id else {
        return Ok(BTreeMap::new());
    };
    let obj = match store.get_model_object(id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(BTreeMap::new()),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Tree at {id}, got {:?}",
            obj.tag()
        )));
    };
    Ok(tree
        .entries
        .into_iter()
        .map(|e| (e.name, (e.kind, e.id)))
        .collect())
}

fn diff_raw_trees(
    store: &dyn StoreBackend,
    old_tree: Option<&ObjectId>,
    new_tree: Option<&ObjectId>,
    prefix: &[u8],
    touched: &mut BTreeSet<Vec<u8>>,
) -> Result<(), DerivedError> {
    if old_tree == new_tree {
        return Ok(());
    }
    let old_map = load_raw_tree_entries(store, old_tree)?;
    let new_map = load_raw_tree_entries(store, new_tree)?;

    let mut names: Vec<&Vec<u8>> = old_map.keys().chain(new_map.keys()).collect();
    names.sort();
    names.dedup();

    for name in names {
        let mut full = Vec::with_capacity(prefix.len() + usize::from(!prefix.is_empty()) + name.len());
        if !prefix.is_empty() {
            full.extend_from_slice(prefix);
            full.push(b'/');
        }
        full.extend_from_slice(name);

        let old_e = old_map.get(name);
        let new_e = new_map.get(name);
        if old_e == new_e {
            continue;
        }
        match (old_e, new_e) {
            (
                Some((EntryKind::Tree, EntryId::Wot(old_sub))),
                Some((EntryKind::Tree, EntryId::Wot(new_sub))),
            ) => {
                diff_raw_trees(store, Some(old_sub), Some(new_sub), &full, touched)?;
            }
            (Some((EntryKind::Tree, EntryId::Wot(old_sub))), other_new) => {
                diff_raw_trees(store, Some(old_sub), None, &full, touched)?;
                if other_new.is_some() {
                    touched.insert(full);
                }
            }
            (other_old, Some((EntryKind::Tree, EntryId::Wot(new_sub)))) => {
                if other_old.is_some() {
                    touched.insert(full.clone());
                }
                diff_raw_trees(store, None, Some(new_sub), &full, touched)?;
            }
            _ => {
                touched.insert(full);
            }
        }
    }
    Ok(())
}
