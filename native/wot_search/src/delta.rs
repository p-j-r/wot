//! Incremental `main@C+1..tip` persisted trigram deltas and in-memory pending-change / workspace
//! overlay deltas (§6, §20.1, §22.2 item 7).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wot_model::{CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, WotObject};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, WriteBatch};

use crate::trigram::{
    CHECKPOINT_INTERVAL, SearchError, SUBKEY_DELTA_PREFIX, as_indexable_utf8, extract_trigrams,
    load_searchable_blob, pack_trigrams, stage_checkpoint, trigram_key, unpack_trigrams,
};

/// Build the `0x03 | main_seq_u64_be(8)` subkey under `KvPartition::Derived` (`kind = 3`).
#[must_use]
pub fn delta_key(repo: &str, main_seq: u64) -> Vec<u8> {
    let be = main_seq.to_be_bytes();
    let mut sub = [0u8; 9];
    sub[0] = SUBKEY_DELTA_PREFIX;
    sub[1..].copy_from_slice(&be);
    trigram_key(repo, &sub)
}

/// One added or modified searchable UTF-8 file in a persisted `main@seq` delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaUpsert {
    pub path: String,
    pub blob_id: ObjectId,
    /// Packed sorted unique `[u8; 3]` trigrams (`3 * k` bytes).
    pub packed_trigrams: Vec<u8>,
}

/// Persisted incremental trigram delta for a single landing `main@seq` (`seq > C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTrigramDelta {
    pub main_seq: u64,
    pub rev_id: ObjectId,
    pub upserts: Vec<DeltaUpsert>,
    /// Paths deleted or converted to non-searchable entries (binary, `> 1 MiB`, symlink, conflict).
    pub removals: Vec<String>,
}

impl PersistedTrigramDelta {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(self.main_seq));
        m.insert(1, CborValue::bytes(self.rev_id.as_bytes().as_slice()));
        m.insert(
            2,
            CborValue::Array(
                self.upserts
                    .iter()
                    .map(|u| {
                        let mut um = IntKeyMap::new();
                        um.insert(0, CborValue::text(u.path.as_str()));
                        um.insert(1, CborValue::bytes(u.blob_id.as_bytes().as_slice()));
                        um.insert(2, CborValue::bytes(u.packed_trigrams.as_slice()));
                        um.into_value()
                    })
                    .collect(),
            ),
        );
        m.insert(
            3,
            CborValue::Array(
                self.removals
                    .iter()
                    .map(|p| CborValue::text(p.as_str()))
                    .collect(),
            ),
        );
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, SearchError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
        let main_seq = r
            .take_req(0)
            .map_err(SearchError::CorruptIndex)?
            .as_u64()?;
        let rev_bytes = match r.take_req(1).map_err(SearchError::CorruptIndex)? {
            CborValue::Bytes(b) => b.as_slice(),
            _ => {
                return Err(SearchError::CorruptIndex(
                    "delta rev_id must be CBOR bytes".to_owned(),
                ));
            }
        };
        let rev_id = ObjectId::from_slice(rev_bytes)
            .map_err(|e| SearchError::CorruptIndex(e.to_string()))?;

        let CborValue::Array(raw_upserts) = r.take_req(2).map_err(SearchError::CorruptIndex)?
        else {
            return Err(SearchError::CorruptIndex(
                "delta upserts must be CBOR array".to_owned(),
            ));
        };
        let mut upserts = Vec::with_capacity(raw_upserts.len());
        for item in raw_upserts {
            let mut ur =
                IntMapReader::from_value(item).map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
            let path = match ur.take_req(0).map_err(SearchError::CorruptIndex)? {
                CborValue::Text(s) => s.clone(),
                _ => {
                    return Err(SearchError::CorruptIndex(
                        "upsert path must be CBOR text".to_owned(),
                    ));
                }
            };
            let id_b = match ur.take_req(1).map_err(SearchError::CorruptIndex)? {
                CborValue::Bytes(b) => b.as_slice(),
                _ => {
                    return Err(SearchError::CorruptIndex(
                        "upsert blob_id must be CBOR bytes".to_owned(),
                    ));
                }
            };
            let blob_id =
                ObjectId::from_slice(id_b).map_err(|e| SearchError::CorruptIndex(e.to_string()))?;
            let packed_trigrams = match ur.take_req(2).map_err(SearchError::CorruptIndex)? {
                CborValue::Bytes(b) => b.clone(),
                _ => {
                    return Err(SearchError::CorruptIndex(
                        "upsert packed_trigrams must be CBOR bytes".to_owned(),
                    ));
                }
            };
            if !packed_trigrams.len().is_multiple_of(3) {
                return Err(SearchError::CorruptIndex(
                    "packed_trigrams length not divisible by 3".to_owned(),
                ));
            }
            ur.finish().map_err(SearchError::CorruptIndex)?;
            upserts.push(DeltaUpsert {
                path,
                blob_id,
                packed_trigrams,
            });
        }

        let CborValue::Array(raw_removals) = r.take_req(3).map_err(SearchError::CorruptIndex)?
        else {
            return Err(SearchError::CorruptIndex(
                "delta removals must be CBOR array".to_owned(),
            ));
        };
        let mut removals = Vec::with_capacity(raw_removals.len());
        for item in raw_removals {
            match item {
                CborValue::Text(s) => removals.push(s.clone()),
                _ => {
                    return Err(SearchError::CorruptIndex(
                        "delta removal must be CBOR text".to_owned(),
                    ));
                }
            }
        }
        r.finish().map_err(SearchError::CorruptIndex)?;

        Ok(Self {
            main_seq,
            rev_id,
            upserts,
            removals,
        })
    }
}

/// Read persisted deltas in `(after_seq ..= up_to_seq]` for `repo`.
/// Returns `Ok(None)` if any sequence number in `(after_seq ..= up_to_seq]` is missing from `Derived`.
pub fn read_persisted_deltas_range(
    store: &dyn StoreBackend,
    repo: &str,
    after_seq: u64,
    up_to_seq: u64,
) -> Result<Option<Vec<PersistedTrigramDelta>>, SearchError> {
    if up_to_seq <= after_seq {
        return Ok(Some(Vec::new()));
    }
    let prefix = trigram_key(repo, &[SUBKEY_DELTA_PREFIX]);
    let entries = store.kv_prefix_scan(KvPartition::Derived, &prefix)?;
    let mut by_seq = BTreeMap::new();
    for (k, v) in entries {
        if k.len() != prefix.len() + 8 {
            continue;
        }
        let seq_bytes: [u8; 8] = k[prefix.len()..].try_into().expect("8-byte seq");
        let seq = u64::from_be_bytes(seq_bytes);
        if seq > after_seq && seq <= up_to_seq {
            by_seq.insert(seq, PersistedTrigramDelta::from_cbor_bytes(&v)?);
        }
    }

    let mut ordered = Vec::with_capacity((up_to_seq - after_seq) as usize);
    for expected in (after_seq + 1)..=up_to_seq {
        let Some(delta) = by_seq.remove(&expected) else {
            return Ok(None);
        };
        ordered.push(delta);
    }
    Ok(Some(ordered))
}

/// Fast $O(\text{changed subtrees})$ structural diff between `old_tree` (if any) and `new_tree`,
/// skipping identical `ObjectId` subtrees in $O(1)$.
///
/// Yields `(path -> Some(new_blob_id))` for added/modified `File`/`Exec` entries and
/// `(path -> None)` for deleted files or files converted to non-file kinds (`Symlink`, `Gitlink`, `Conflict`).
pub fn diff_trees_for_search(
    store: &dyn StoreBackend,
    old_tree_id: Option<&ObjectId>,
    new_tree_id: &ObjectId,
) -> Result<BTreeMap<String, Option<ObjectId>>, SearchError> {
    let mut changes = BTreeMap::new();
    diff_trees_inner(store, old_tree_id, Some(new_tree_id), "", &mut changes)?;
    Ok(changes)
}

fn load_tree_map(
    store: &dyn StoreBackend,
    tree_id: Option<&ObjectId>,
) -> Result<BTreeMap<String, (EntryKind, EntryId)>, SearchError> {
    let Some(id) = tree_id else {
        return Ok(BTreeMap::new());
    };
    let obj = match store.get_model_object(id) {
        Ok(o) => o,
        Err(wot_store::StoreError::Purged(_)) => return Ok(BTreeMap::new()),
        Err(e) => return Err(SearchError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Err(SearchError::CorruptIndex(format!(
            "expected Tree at {id}, got {:?}",
            obj.tag()
        )));
    };
    let mut map = BTreeMap::new();
    for e in tree.entries {
        if let Ok(name) = String::from_utf8(e.name) {
            map.insert(name, (e.kind, e.id));
        }
    }
    Ok(map)
}

fn diff_trees_inner(
    store: &dyn StoreBackend,
    old_tree_id: Option<&ObjectId>,
    new_tree_id: Option<&ObjectId>,
    prefix: &str,
    out: &mut BTreeMap<String, Option<ObjectId>>,
) -> Result<(), SearchError> {
    if old_tree_id == new_tree_id {
        return Ok(());
    }
    let old_map = load_tree_map(store, old_tree_id)?;
    let new_map = load_tree_map(store, new_tree_id)?;

    let mut all_names: Vec<&String> = old_map.keys().chain(new_map.keys()).collect();
    all_names.sort();
    all_names.dedup();

    for name in all_names {
        let full_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let old_entry = old_map.get(name);
        let new_entry = new_map.get(name);
        if old_entry == new_entry {
            continue;
        }
        match (old_entry, new_entry) {
            (
                Some((EntryKind::Tree, EntryId::Wot(old_sub))),
                Some((EntryKind::Tree, EntryId::Wot(new_sub))),
            ) => {
                diff_trees_inner(store, Some(old_sub), Some(new_sub), &full_path, out)?;
            }
            (Some((EntryKind::Tree, EntryId::Wot(old_sub))), other_new) => {
                // Old subtree was replaced by a non-tree or deleted: mark all old subtree files removed.
                diff_trees_inner(store, Some(old_sub), None, &full_path, out)?;
                if let Some((EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id))) = other_new
                {
                    out.insert(full_path, Some(*blob_id));
                }
            }
            (other_old, Some((EntryKind::Tree, EntryId::Wot(new_sub)))) => {
                if let Some((EntryKind::File | EntryKind::Exec, _)) = other_old {
                    out.insert(full_path.clone(), None);
                }
                diff_trees_inner(store, None, Some(new_sub), &full_path, out)?;
            }
            (_, Some((EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)))) => {
                out.insert(full_path, Some(*blob_id));
            }
            (Some(_), _) => {
                out.insert(full_path, None);
            }
            (None, _) => {}
        }
    }
    Ok(())
}

/// Build a `PersistedTrigramDelta` from a precomputed structural `(path -> Option<blob_id>)` diff.
pub fn build_landing_delta_from_diff(
    store: &dyn StoreBackend,
    main_seq: u64,
    rev_id: ObjectId,
    changes: &BTreeMap<String, Option<ObjectId>>,
) -> Result<PersistedTrigramDelta, SearchError> {
    let mut upserts = Vec::new();
    let mut removals = Vec::new();

    for (path, target) in changes {
        match target {
            Some(blob_id) => match load_searchable_blob(store, blob_id)? {
                Some(text) => {
                    let tris = extract_trigrams(text.as_bytes());
                    upserts.push(DeltaUpsert {
                        path: path.clone(),
                        blob_id: *blob_id,
                        packed_trigrams: pack_trigrams(&tris),
                    });
                }
                None => {
                    // Non-UTF-8, > 1 MiB, or contains NUL: shadow any earlier indexed copy!
                    removals.push(path.clone());
                }
            },
            None => {
                removals.push(path.clone());
            }
        }
    }

    Ok(PersistedTrigramDelta {
        main_seq,
        rev_id,
        upserts,
        removals,
    })
}

/// Build a `PersistedTrigramDelta` comparing `prev_main_tree_id` (if `main_seq > 1`) with `new_tree_id`.
pub fn build_landing_delta(
    store: &dyn StoreBackend,
    main_seq: u64,
    rev_id: ObjectId,
    prev_main_tree_id: Option<&ObjectId>,
    new_tree_id: &ObjectId,
) -> Result<PersistedTrigramDelta, SearchError> {
    let changes = diff_trees_for_search(store, prev_main_tree_id, new_tree_id)?;
    build_landing_delta_from_diff(store, main_seq, rev_id, &changes)
}

/// Stage a landing's trigram update into `batch` from a precomputed structural `diff`:
/// - Writes a full checkpoint at `main@C` whenever `main_seq % checkpoint_interval == 0`
///   (`checkpoint_interval = 100` by default, retaining up to `MAX_RETAINED_CHECKPOINTS = 4`);
/// - Otherwise writes an incremental delta `0x03 | main_seq_u64` into `KvPartition::Derived`.
#[allow(clippy::too_many_arguments)]
pub fn stage_landing_trigram_with_diff(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    main_seq: u64,
    rev_id: ObjectId,
    new_tree_id: &ObjectId,
    diff: &BTreeMap<String, Option<ObjectId>>,
    checkpoint_interval: u64,
) -> Result<(), SearchError> {
    let interval = if checkpoint_interval == 0 {
        CHECKPOINT_INTERVAL
    } else {
        checkpoint_interval
    };
    if main_seq > 0 && main_seq.is_multiple_of(interval) {
        stage_checkpoint(store, batch, repo, main_seq, rev_id, new_tree_id)?;
    } else {
        let delta = build_landing_delta_from_diff(store, main_seq, rev_id, diff)?;
        batch.put(
            KvPartition::Derived,
            delta_key(repo, main_seq),
            delta.to_cbor_bytes()?,
        );
    }
    Ok(())
}

/// Canonical `main@main_seq` trigram indexer entry point shared by `wot_derived::derive_step`
/// and standalone search indexers (`CHECKPOINT_INTERVAL = 100`, `MAX_RETAINED_CHECKPOINTS = 4`).
pub fn index_main_seq(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    main_seq: u64,
    rev_id: ObjectId,
    new_tree_id: &ObjectId,
    diff: &BTreeMap<String, Option<ObjectId>>,
) -> Result<(), SearchError> {
    stage_landing_trigram_with_diff(
        store,
        batch,
        repo,
        main_seq,
        rev_id,
        new_tree_id,
        diff,
        CHECKPOINT_INTERVAL,
    )
}

/// Stage a landing's trigram update into `batch`:
/// - Writes a full checkpoint at `main@C` whenever `main_seq % checkpoint_interval == 0` (`checkpoint_interval = 100` by default);
/// - Otherwise writes an incremental delta `0x03 | main_seq_u64` into `KvPartition::Derived`.
#[allow(clippy::too_many_arguments)]
pub fn stage_landing_trigram_step(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    main_seq: u64,
    rev_id: ObjectId,
    prev_main_tree_id: Option<&ObjectId>,
    new_tree_id: &ObjectId,
    checkpoint_interval: u64,
) -> Result<(), SearchError> {
    let interval = if checkpoint_interval == 0 {
        CHECKPOINT_INTERVAL
    } else {
        checkpoint_interval
    };
    if main_seq > 0 && main_seq.is_multiple_of(interval) {
        stage_checkpoint(store, batch, repo, main_seq, rev_id, new_tree_id)?;
    } else {
        let delta =
            build_landing_delta(store, main_seq, rev_id, prev_main_tree_id, new_tree_id)?;
        batch.put(
            KvPartition::Derived,
            delta_key(repo, main_seq),
            delta.to_cbor_bytes()?,
        );
    }
    Ok(())
}

/// Atomically index a single `main@main_seq` landing using the standard 100-landing checkpoint schedule.
pub fn index_main_landing(
    store: &dyn StoreBackend,
    repo: &str,
    main_seq: u64,
    rev_id: ObjectId,
    prev_main_tree_id: Option<&ObjectId>,
    new_tree_id: &ObjectId,
) -> Result<(), SearchError> {
    let mut batch = WriteBatch::new();
    stage_landing_trigram_step(
        store,
        &mut batch,
        repo,
        main_seq,
        rev_id,
        prev_main_tree_id,
        new_tree_id,
        CHECKPOINT_INTERVAL,
    )?;
    store.kv_write_batch(batch)?;
    Ok(())
}

// ── In-Memory Overlay Deltas (Pending Changes & Workspaces) ─────────────────

/// Backing content source for a live candidate document after delta + overlay merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateBlobSource {
    /// Stored `Blob` object in `StoreBackend`.
    StoredBlob(ObjectId),
    /// Uncommitted in-memory UTF-8 text from a workspace overlay.
    InlineText(String),
}

/// One path mutation inside an in-memory `OverlayDelta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayFileState {
    /// Searchable UTF-8 file (`<= 1 MiB`, no `0x00` bytes) with pre-extracted sorted unique trigrams.
    Searchable {
        source: CandidateBlobSource,
        trigrams: Vec<[u8; 3]>,
    },
    /// Path deleted or overwritten with a non-searchable file (binary, `> 1 MiB`, symlink, conflict).
    Removed,
}

/// In-memory overlay delta representing a pending change or live workspace working copy
/// layered on top of `main@tip` or any base revision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverlayDelta {
    pub entries: BTreeMap<String, OverlayFileState>,
}

impl OverlayDelta {
    /// Create an empty overlay delta.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True if the overlay contains no path modifications.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record raw working-copy file bytes in the overlay.
    /// Automatically classifies `<= 1 MiB` non-NUL valid UTF-8 as searchable, and binary/`> 1 MiB`
    /// as `Removed` (shadowing any older searchable version at the same path).
    pub fn upsert_bytes(&mut self, path: impl Into<String>, bytes: &[u8]) {
        let path = path.into();
        if let Some(text) = as_indexable_utf8(bytes) {
            let trigrams = extract_trigrams(text.as_bytes());
            self.entries.insert(
                path,
                OverlayFileState::Searchable {
                    source: CandidateBlobSource::InlineText(text.to_owned()),
                    trigrams,
                },
            );
        } else {
            self.entries.insert(path, OverlayFileState::Removed);
        }
    }

    /// Record a stored `Blob` `ObjectId` at `path` in the overlay.
    pub fn upsert_blob(
        &mut self,
        store: &dyn StoreBackend,
        path: impl Into<String>,
        blob_id: ObjectId,
    ) -> Result<(), SearchError> {
        let path = path.into();
        match load_searchable_blob(store, &blob_id)? {
            Some(text) => {
                let trigrams = extract_trigrams(text.as_bytes());
                self.entries.insert(
                    path,
                    OverlayFileState::Searchable {
                        source: CandidateBlobSource::StoredBlob(blob_id),
                        trigrams,
                    },
                );
            }
            None => {
                self.entries.insert(path, OverlayFileState::Removed);
            }
        }
        Ok(())
    }

    /// Mark `path` deleted in the overlay.
    pub fn remove(&mut self, path: impl Into<String>) {
        self.entries.insert(path.into(), OverlayFileState::Removed);
    }

    /// Compute an in-memory `OverlayDelta` between `base_tree_id` and `target_tree_id`.
    pub fn from_tree_diff(
        store: &dyn StoreBackend,
        base_tree_id: &ObjectId,
        target_tree_id: &ObjectId,
    ) -> Result<Self, SearchError> {
        let mut overlay = Self::new();
        let diff = diff_trees_for_search(store, Some(base_tree_id), target_tree_id)?;
        for (path, opt_blob) in diff {
            match opt_blob {
                Some(blob_id) => overlay.upsert_blob(store, path, blob_id)?,
                None => overlay.remove(path),
            }
        }
        Ok(overlay)
    }

    /// Layer `newer` on top of `self`, returning a combined `OverlayDelta`.
    #[must_use]
    pub fn merged_with(&self, newer: &Self) -> Self {
        let mut entries = self.entries.clone();
        for (k, v) in &newer.entries {
            entries.insert(k.clone(), v.clone());
        }
        Self { entries }
    }
}

/// Merge persisted `main@C+1..N` deltas and an optional in-memory `OverlayDelta` into a single
/// path override map layered over checkpoint `main@C`.
pub fn merge_deltas_and_overlay(
    persisted: &[PersistedTrigramDelta],
    overlay: Option<&OverlayDelta>,
) -> Result<BTreeMap<String, OverlayFileState>, SearchError> {
    let mut merged: BTreeMap<String, OverlayFileState> = BTreeMap::new();

    for delta in persisted {
        for rem in &delta.removals {
            merged.insert(rem.clone(), OverlayFileState::Removed);
        }
        for up in &delta.upserts {
            let trigrams = unpack_trigrams(&up.packed_trigrams)?;
            merged.insert(
                up.path.clone(),
                OverlayFileState::Searchable {
                    source: CandidateBlobSource::StoredBlob(up.blob_id),
                    trigrams,
                },
            );
        }
    }

    if let Some(ov) = overlay {
        for (path, state) in &ov.entries {
            merged.insert(path.clone(), state.clone());
        }
    }

    Ok(merged)
}
