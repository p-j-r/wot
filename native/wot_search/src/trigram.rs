//! Trigram extraction, conservative regex trigram query planner, and `main@C` checkpointing
//! in `KvPartition::Derived` (`repo_len_u16 | repo | 3 | subkey`, §20.1, §22.2 item 7).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wot_model::{BlobObject, CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, WotObject};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

/// Maximum size of a blob eligible for trigram indexing and text code search (`1 MiB`, §22.2 item 7).
pub const MAX_INDEXABLE_BLOB_BYTES: usize = 1_048_576;

/// Default landing interval between full trigram checkpoints (`main@C` every 100 landings, §22.2 item 7).
pub const CHECKPOINT_INTERVAL: u64 = 100;

/// Maximum number of full trigram checkpoints retained per repository (`4`).
pub const MAX_RETAINED_CHECKPOINTS: usize = 4;

/// `KvPartition::Derived` kind discriminant for trigram search (`3`, §20.1).
pub const DERIVED_KIND_TRIGRAM: u8 = 3;

/// Subkey prefix `0x00` for checkpoint metadata (`{0: seq_u64, 1: rev_bstr(32), 2: doc_count_u32}`).
pub const SUBKEY_CHECKPOINT_META: u8 = 0x00;

/// Subkey prefix `0x01 | tri(3)` for checkpoint trigram postings `[doc_u32]` (§20.1).
pub const SUBKEY_POSTINGS_PREFIX: u8 = 0x01;

/// Subkey prefix `0x02 | doc_u32` for checkpoint document path table (§20.1).
pub const SUBKEY_DOCTABLE_PREFIX: u8 = 0x02;

/// Subkey prefix `0x03 | main_seq_u64` for incremental `main@C+1..tip` deltas.
pub const SUBKEY_DELTA_PREFIX: u8 = 0x03;

/// Subkey prefix `0x04 | checkpoint_seq_u64` for retained checkpoint history metadata (capped at [`MAX_RETAINED_CHECKPOINTS`]).
pub const SUBKEY_CHECKPOINT_HISTORY_PREFIX: u8 = 0x04;

/// Errors returned by trigram indexing and code search operations.
#[derive(Debug, Error)]
pub enum SearchError {
    /// Underlying store error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Deterministic CBOR encoding/decoding error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Invalid regular expression supplied to `search`.
    #[error("invalid regex `{pattern}`: {err}")]
    InvalidRegex { pattern: String, err: String },

    /// Requested `at` target (`main@N`, `rev`, `change`, `k..z`, `ws`) was not found.
    #[error("target not found: {0}")]
    NotFound(String),

    /// Ambiguous `k..z` change-ID prefix.
    #[error("ambiguous `k..z` prefix `{prefix}` matched {} candidates", candidates.len())]
    AmbiguousPrefix {
        prefix: String,
        candidates: Vec<String>,
    },

    /// Corrupt derived index metadata or payload.
    #[error("corrupt search index data: {0}")]
    CorruptIndex(String),

    /// Search exceeded configured time or resource ceiling (§3.1).
    #[error("search budget exceeded: {0}")]
    BudgetExceeded(String),
}

/// Build a §20.1 `KvPartition::Derived` key: `repo_len_u16_be | repo_bytes | kind_u8 | subkey`.
#[must_use]
pub fn build_derived_key(repo: &str, kind: u8, subkey: &[u8]) -> Vec<u8> {
    let repo_bytes = repo.as_bytes();
    let repo_len = u16::try_from(repo_bytes.len()).expect("repo id length fits in u16");
    let mut key = Vec::with_capacity(2 + repo_bytes.len() + 1 + subkey.len());
    key.extend_from_slice(&repo_len.to_be_bytes());
    key.extend_from_slice(repo_bytes);
    key.push(kind);
    key.extend_from_slice(subkey);
    key
}

/// Build a `KvPartition::Derived` key for trigram search (`kind = 3`).
#[must_use]
pub fn trigram_key(repo: &str, subkey: &[u8]) -> Vec<u8> {
    build_derived_key(repo, DERIVED_KIND_TRIGRAM, subkey)
}

/// Build the `0x01 | tri(3)` posting-list key under `KvPartition::Derived`.
#[must_use]
pub fn posting_key(repo: &str, tri: [u8; 3]) -> Vec<u8> {
    trigram_key(repo, &[SUBKEY_POSTINGS_PREFIX, tri[0], tri[1], tri[2]])
}

/// Build the `0x02 | doc_u32` document-table key under `KvPartition::Derived`.
#[must_use]
pub fn doc_table_key(repo: &str, doc_id: u32) -> Vec<u8> {
    let be = doc_id.to_be_bytes();
    trigram_key(
        repo,
        &[SUBKEY_DOCTABLE_PREFIX, be[0], be[1], be[2], be[3]],
    )
}

/// Check §22.2 item 7 eligibility: `<= 1 MiB`, no `0x00` byte, and valid UTF-8.
#[must_use]
pub fn as_indexable_utf8(bytes: &[u8]) -> Option<&str> {
    if bytes.len() > MAX_INDEXABLE_BLOB_BYTES || bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

/// Extract sorted, deduplicated 3-byte overlapping sliding-window trigrams from eligible bytes.
#[must_use]
pub fn extract_trigrams(bytes: &[u8]) -> Vec<[u8; 3]> {
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut tris: Vec<[u8; 3]> = bytes
        .windows(3)
        .map(|w| [w[0], w[1], w[2]])
        .collect();
    tris.sort_unstable();
    tris.dedup();
    tris
}

/// Pack sorted unique `[u8; 3]` trigrams into a contiguous byte buffer (`3 * N` bytes).
#[must_use]
pub fn pack_trigrams(tris: &[[u8; 3]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tris.len() * 3);
    for tri in tris {
        out.extend_from_slice(tri);
    }
    out
}

/// Unpack a contiguous `3 * N` byte buffer back into sorted `[u8; 3]` trigrams.
pub fn unpack_trigrams(packed: &[u8]) -> Result<Vec<[u8; 3]>, SearchError> {
    if !packed.len().is_multiple_of(3) {
        return Err(SearchError::CorruptIndex(format!(
            "packed trigram buffer length {} is not a multiple of 3",
            packed.len()
        )));
    }
    let (chunks, _) = packed.as_chunks::<3>();
    Ok(chunks.to_vec())
}

/// Load a `Blob` (`Inline` or `Chunked`) only if its total size is `<= MAX_INDEXABLE_BLOB_BYTES`,
/// contains no `0x00` bytes, and is valid UTF-8.
///
/// Purged blobs (`StoreError::Purged`) are treated as non-searchable (`Ok(None)`) so purged
/// content never surfaces in search or indexing.
pub fn load_searchable_blob(
    store: &dyn StoreBackend,
    blob_id: &ObjectId,
) -> Result<Option<String>, SearchError> {
    let obj = match store.get_model_object(blob_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(None),
        Err(e) => return Err(SearchError::Store(e)),
    };
    let WotObject::Blob(blob) = obj else {
        return Ok(None);
    };
    if blob.total_size() > MAX_INDEXABLE_BLOB_BYTES as u64 {
        return Ok(None);
    }
    let raw = match blob {
        BlobObject::Inline(data) => data,
        BlobObject::Chunked { total_size, chunks } => {
            let mut buf = Vec::with_capacity(total_size as usize);
            for cref in chunks {
                match store.get_model_object(&cref.chunk_id) {
                    Ok(WotObject::Chunk(chunk)) => buf.extend_from_slice(&chunk.data),
                    Err(StoreError::Purged(_)) => return Ok(None),
                    Ok(other) => {
                        return Err(SearchError::CorruptIndex(format!(
                            "expected Chunk object, got {:?}",
                            other.tag()
                        )));
                    }
                    Err(e) => return Err(SearchError::Store(e)),
                }
            }
            buf
        }
    };
    Ok(as_indexable_utf8(&raw).map(str::to_owned))
}

/// Recursively collect all searchable (`File` or `Exec`) entries `(path, blob_id)` under `tree_id`.
///
/// Non-UTF-8 path entries (from raw git imports) are skipped safely.
pub fn collect_tree_file_blobs(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
) -> Result<BTreeMap<String, ObjectId>, SearchError> {
    let mut out = BTreeMap::new();
    collect_tree_inner(store, tree_id, "", &mut out)?;
    Ok(out)
}

fn collect_tree_inner(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, ObjectId>,
) -> Result<(), SearchError> {
    let obj = match store.get_model_object(tree_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(()),
        Err(e) => return Err(SearchError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Err(SearchError::CorruptIndex(format!(
            "expected Tree object at {tree_id}, got {:?}",
            obj.tag()
        )));
    };
    for entry in &tree.entries {
        let Ok(name_str) = std::str::from_utf8(&entry.name) else {
            continue;
        };
        let full_path = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        match (entry.kind, entry.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                collect_tree_inner(store, &sub_id, &full_path, out)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                out.insert(full_path, blob_id);
            }
            _ => {}
        }
    }
    Ok(())
}

// ── Checkpoint Metadata & Persistence (`kind = 3`) ──────────────────────────

/// Persisted trigram checkpoint metadata at `main@C` (`subkey = [0x00]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointMeta {
    pub checkpoint_seq: u64,
    pub checkpoint_rev: ObjectId,
    pub doc_count: u32,
}

impl CheckpointMeta {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(self.checkpoint_seq));
        m.insert(1, CborValue::bytes(self.checkpoint_rev.as_bytes().as_slice()));
        m.insert(2, CborValue::uint(u64::from(self.doc_count)));
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, SearchError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
        let checkpoint_seq = r
            .take_req(0)
            .map_err(SearchError::CorruptIndex)?
            .as_u64()?;
        let rev_bytes = match r.take_req(1).map_err(SearchError::CorruptIndex)? {
            CborValue::Bytes(b) => b.as_slice(),
            _ => {
                return Err(SearchError::CorruptIndex(
                    "checkpoint_rev must be CBOR bytes".to_owned(),
                ));
            }
        };
        let checkpoint_rev = ObjectId::from_slice(rev_bytes)
            .map_err(|e| SearchError::CorruptIndex(e.to_string()))?;
        let doc_count = r
            .take_req(2)
            .map_err(SearchError::CorruptIndex)?
            .as_u32()?;
        r.finish().map_err(SearchError::CorruptIndex)?;
        Ok(Self {
            checkpoint_seq,
            checkpoint_rev,
            doc_count,
        })
    }
}

/// Checkpoint document table entry (`subkey = 0x02 | doc_u32_be(4)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointDoc {
    pub path: String,
    pub blob_id: ObjectId,
}

impl CheckpointDoc {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(self.path.as_str()));
        m.insert(1, CborValue::bytes(self.blob_id.as_bytes().as_slice()));
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, SearchError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
        let path = match r.take_req(0).map_err(SearchError::CorruptIndex)? {
            CborValue::Text(s) => s.clone(),
            _ => {
                return Err(SearchError::CorruptIndex(
                    "doc path must be CBOR text".to_owned(),
                ));
            }
        };
        let id_bytes = match r.take_req(1).map_err(SearchError::CorruptIndex)? {
            CborValue::Bytes(b) => b.as_slice(),
            _ => {
                return Err(SearchError::CorruptIndex(
                    "doc blob_id must be CBOR bytes".to_owned(),
                ));
            }
        };
        let blob_id =
            ObjectId::from_slice(id_bytes).map_err(|e| SearchError::CorruptIndex(e.to_string()))?;
        r.finish().map_err(SearchError::CorruptIndex)?;
        Ok(Self { path, blob_id })
    }
}

/// Encode a sorted `[doc_u32]` posting list as deterministic CBOR.
pub fn encode_posting_list(docs: &[u32]) -> Result<Vec<u8>, CborError> {
    let arr = docs
        .iter()
        .map(|&d| CborValue::uint(u64::from(d)))
        .collect();
    CborValue::Array(arr).encode()
}

/// Decode a sorted `[doc_u32]` posting list from deterministic CBOR.
pub fn decode_posting_list(bytes: &[u8]) -> Result<Vec<u32>, SearchError> {
    let val = CborValue::decode(bytes)?;
    let CborValue::Array(items) = val else {
        return Err(SearchError::CorruptIndex(
            "posting list must be CBOR array".to_owned(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(item.as_u32()?);
    }
    Ok(out)
}

/// Read the current persisted trigram checkpoint metadata for `repo`, if any.
pub fn read_checkpoint_meta(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Option<CheckpointMeta>, SearchError> {
    let key = trigram_key(repo, &[SUBKEY_CHECKPOINT_META]);
    match store.kv_get(KvPartition::Derived, &key)? {
        Some(bytes) => Ok(Some(CheckpointMeta::from_cbor_bytes(&bytes)?)),
        None => Ok(None),
    }
}

/// Read a single `0x01 | tri(3)` posting list `[doc_u32]` from `KvPartition::Derived`.
pub fn read_posting_list(
    store: &dyn StoreBackend,
    repo: &str,
    tri: [u8; 3],
) -> Result<Vec<u32>, SearchError> {
    let key = posting_key(repo, tri);
    match store.kv_get(KvPartition::Derived, &key)? {
        Some(bytes) => decode_posting_list(&bytes),
        None => Ok(Vec::new()),
    }
}

/// Read a single `0x02 | doc_u32` entry from `KvPartition::Derived`.
pub fn read_checkpoint_doc(
    store: &dyn StoreBackend,
    repo: &str,
    doc_id: u32,
) -> Result<Option<CheckpointDoc>, SearchError> {
    let key = doc_table_key(repo, doc_id);
    match store.kv_get(KvPartition::Derived, &key)? {
        Some(bytes) => Ok(Some(CheckpointDoc::from_cbor_bytes(&bytes)?)),
        None => Ok(None),
    }
}

/// Read all `0x02 | doc_u32` entries in the current checkpoint for `repo`.
pub fn read_all_checkpoint_docs(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<BTreeMap<u32, CheckpointDoc>, SearchError> {
    let prefix = trigram_key(repo, &[SUBKEY_DOCTABLE_PREFIX]);
    let entries = store.kv_prefix_scan(KvPartition::Derived, &prefix)?;
    let mut docs = BTreeMap::new();
    for (k, v) in entries {
        if k.len() != prefix.len() + 4 {
            continue;
        }
        let doc_bytes: [u8; 4] = k[prefix.len()..].try_into().expect("4-byte doc_u32");
        let doc_id = u32::from_be_bytes(doc_bytes);
        docs.insert(doc_id, CheckpointDoc::from_cbor_bytes(&v)?);
    }
    Ok(docs)
}

/// Build the `0x04 | checkpoint_seq_u64_be(8)` checkpoint history key under `KvPartition::Derived` (`kind = 3`).
#[must_use]
pub fn checkpoint_history_key(repo: &str, checkpoint_seq: u64) -> Vec<u8> {
    let mut sub = [0u8; 9];
    sub[0] = SUBKEY_CHECKPOINT_HISTORY_PREFIX;
    sub[1..].copy_from_slice(&checkpoint_seq.to_be_bytes());
    trigram_key(repo, &sub)
}

/// Read all retained checkpoint metadata rows (`0x04 | checkpoint_seq_u64`) for `repo` in ascending sequence order.
pub fn read_retained_checkpoint_history(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Vec<CheckpointMeta>, SearchError> {
    let prefix = trigram_key(repo, &[SUBKEY_CHECKPOINT_HISTORY_PREFIX]);
    let mut out = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::Derived, &prefix)? {
        if k.len() == prefix.len() + 8 {
            out.push(CheckpointMeta::from_cbor_bytes(&v)?);
        }
    }
    out.sort_by_key(|m| m.checkpoint_seq);
    Ok(out)
}

/// Stage a full `main@C` trigram checkpoint into `batch`, deleting old postings, doc entries,
/// deltas with `main_seq <= checkpoint_seq` (both persisted and earlier in `batch`), and pruning
/// checkpoint history (`0x04|*`) to at most [`MAX_RETAINED_CHECKPOINTS`].
pub fn stage_checkpoint(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    checkpoint_seq: u64,
    checkpoint_rev: ObjectId,
    tree_id: &ObjectId,
) -> Result<CheckpointMeta, SearchError> {
    let meta_key = trigram_key(repo, &[SUBKEY_CHECKPOINT_META]);
    let postings_prefix = trigram_key(repo, &[SUBKEY_POSTINGS_PREFIX]);
    let docs_prefix = trigram_key(repo, &[SUBKEY_DOCTABLE_PREFIX]);
    let deltas_prefix = trigram_key(repo, &[SUBKEY_DELTA_PREFIX]);
    let history_prefix = trigram_key(repo, &[SUBKEY_CHECKPOINT_HISTORY_PREFIX]);

    // Drop any earlier trigram puts (`0x00`, `0x01|*`, `0x02|*`, or `0x03|s` with `s <= checkpoint_seq`)
    // already staged in this same `WriteBatch` (e.g. during multi-step `derive_step`).
    batch.ops.retain(|op| match op {
        wot_store::BatchOp::Put {
            partition: KvPartition::Derived,
            key,
            ..
        } => {
            if *key == meta_key
                || key.starts_with(&postings_prefix)
                || key.starts_with(&docs_prefix)
            {
                return false;
            }
            if key.starts_with(&deltas_prefix) && key.len() == deltas_prefix.len() + 8 {
                let s =
                    u64::from_be_bytes(key[deltas_prefix.len()..].try_into().expect("8-byte seq"));
                return s > checkpoint_seq;
            }
            true
        }
        _ => true,
    });

    // Remove previous persisted checkpoint postings (0x01|*) and doc table (0x02|*), plus deltas <= checkpoint_seq (0x03|*).
    for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &postings_prefix)? {
        batch.delete(KvPartition::Derived, k);
    }
    for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &docs_prefix)? {
        batch.delete(KvPartition::Derived, k);
    }
    for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &deltas_prefix)? {
        if k.len() == deltas_prefix.len() + 8 {
            let seq_bytes: [u8; 8] = k[deltas_prefix.len()..].try_into().expect("8-byte seq");
            let seq = u64::from_be_bytes(seq_bytes);
            if seq <= checkpoint_seq {
                batch.delete(KvPartition::Derived, k);
            }
        }
    }

    // Walk tree and index all eligible UTF-8 blobs <= 1 MiB without NUL bytes.
    let files = collect_tree_file_blobs(store, tree_id)?;
    let mut postings: BTreeMap<[u8; 3], Vec<u32>> = BTreeMap::new();
    let mut doc_id: u32 = 0;

    for (path, blob_id) in files {
        let Some(text) = load_searchable_blob(store, &blob_id)? else {
            continue;
        };
        let cur_id = doc_id;
        doc_id = doc_id
            .checked_add(1)
            .ok_or_else(|| SearchError::CorruptIndex("doc_u32 overflow".to_owned()))?;

        let doc = CheckpointDoc { path, blob_id };
        batch.put(
            KvPartition::Derived,
            doc_table_key(repo, cur_id),
            doc.to_cbor_bytes()?,
        );

        for tri in extract_trigrams(text.as_bytes()) {
            postings.entry(tri).or_default().push(cur_id);
        }
    }

    for (tri, doc_ids) in postings {
        batch.put(
            KvPartition::Derived,
            posting_key(repo, tri),
            encode_posting_list(&doc_ids)?,
        );
    }

    let meta = CheckpointMeta {
        checkpoint_seq,
        checkpoint_rev,
        doc_count: doc_id,
    };
    let meta_bytes = meta.to_cbor_bytes()?;
    batch.put(KvPartition::Derived, meta_key, meta_bytes.clone());
    batch.put(
        KvPartition::Derived,
        checkpoint_history_key(repo, checkpoint_seq),
        meta_bytes,
    );

    // Prune retained checkpoint history (`0x04|*`) across persisted rows + in-batch ops to `MAX_RETAINED_CHECKPOINTS`.
    let mut retained_seqs = BTreeSet::new();
    for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &history_prefix)? {
        if k.len() == history_prefix.len() + 8 {
            let seq =
                u64::from_be_bytes(k[history_prefix.len()..].try_into().expect("8-byte seq"));
            retained_seqs.insert(seq);
        }
    }
    for op in &batch.ops {
        match op {
            wot_store::BatchOp::Put {
                partition: KvPartition::Derived,
                key,
                ..
            } if key.starts_with(&history_prefix) && key.len() == history_prefix.len() + 8 => {
                let seq = u64::from_be_bytes(
                    key[history_prefix.len()..].try_into().expect("8-byte seq"),
                );
                retained_seqs.insert(seq);
            }
            wot_store::BatchOp::Delete {
                partition: KvPartition::Derived,
                key,
            } if key.starts_with(&history_prefix) && key.len() == history_prefix.len() + 8 => {
                let seq = u64::from_be_bytes(
                    key[history_prefix.len()..].try_into().expect("8-byte seq"),
                );
                retained_seqs.remove(&seq);
            }
            _ => {}
        }
    }
    if retained_seqs.len() > MAX_RETAINED_CHECKPOINTS {
        let excess = retained_seqs.len() - MAX_RETAINED_CHECKPOINTS;
        let evict_seqs: Vec<u64> = retained_seqs.into_iter().take(excess).collect();
        for evict_seq in evict_seqs {
            let evict_key = checkpoint_history_key(repo, evict_seq);
            batch.ops.retain(|op| {
                !matches!(
                    op,
                    wot_store::BatchOp::Put {
                        partition: KvPartition::Derived,
                        key,
                        ..
                    } if *key == evict_key
                )
            });
            batch.delete(KvPartition::Derived, evict_key);
        }
    }

    Ok(meta)
}

/// Build and atomically persist a full `main@C` trigram checkpoint.
pub fn write_checkpoint(
    store: &dyn StoreBackend,
    repo: &str,
    checkpoint_seq: u64,
    checkpoint_rev: ObjectId,
    tree_id: &ObjectId,
) -> Result<CheckpointMeta, SearchError> {
    let mut batch = WriteBatch::new();
    let meta = stage_checkpoint(
        store,
        &mut batch,
        repo,
        checkpoint_seq,
        checkpoint_rev,
        tree_id,
    )?;
    store.kv_write_batch(batch)?;
    Ok(meta)
}

/// Immediately scrub all trigram checkpoint and delta references to a purged `blob_id` (§5.3).
pub fn purge_trigram_blob(
    store: &dyn StoreBackend,
    repo: &str,
    purged_blob_id: &ObjectId,
) -> Result<(), SearchError> {
    let mut batch = WriteBatch::new();
    let mut removed_doc_ids = BTreeSet::new();

    for (doc_id, doc) in read_all_checkpoint_docs(store, repo)? {
        if &doc.blob_id == purged_blob_id {
            removed_doc_ids.insert(doc_id);
            batch.delete(KvPartition::Derived, doc_table_key(repo, doc_id));
        }
    }

    if !removed_doc_ids.is_empty() {
        let postings_prefix = trigram_key(repo, &[SUBKEY_POSTINGS_PREFIX]);
        for (k, v) in store.kv_prefix_scan(KvPartition::Derived, &postings_prefix)? {
            let mut list = decode_posting_list(&v)?;
            let before = list.len();
            list.retain(|id| !removed_doc_ids.contains(id));
            if list.len() != before {
                if list.is_empty() {
                    batch.delete(KvPartition::Derived, k);
                } else {
                    batch.put(KvPartition::Derived, k, encode_posting_list(&list)?);
                }
            }
        }
    }

    // Also scrub deltas referencing `purged_blob_id` by converting matching upserts into removals.
    let deltas_prefix = trigram_key(repo, &[SUBKEY_DELTA_PREFIX]);
    for (k, v) in store.kv_prefix_scan(KvPartition::Derived, &deltas_prefix)? {
        let mut delta = crate::delta::PersistedTrigramDelta::from_cbor_bytes(&v)?;
        let mut newly_removed = Vec::new();
        delta.upserts.retain(|u| {
            if &u.blob_id == purged_blob_id {
                newly_removed.push(u.path.clone());
                false
            } else {
                true
            }
        });
        if !newly_removed.is_empty() {
            for p in newly_removed {
                if !delta.removals.contains(&p) {
                    delta.removals.push(p);
                }
            }
            delta.removals.sort();
            batch.put(KvPartition::Derived, k, delta.to_cbor_bytes()?);
        }
    }

    if !batch.is_empty() {
        store.kv_write_batch(batch)?;
    }
    Ok(())
}

// ── Sound Regex Trigram Query Planner ───────────────────────────────────────

/// Monotonic boolean trigram filter extracted conservatively from a regular expression.
///
/// Soundness invariant: for every single-line string `s`, if `Regex::new(pat).is_match(s)` is `true`,
/// then `extract_trigram_query(pat)` MUST evaluate to `true` on `extract_trigrams(s.as_bytes())`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrigramQuery {
    /// No trigram constraint could be proven; every live indexable document is a candidate.
    All,
    /// Unsatisfiable query (matches zero documents).
    None,
    /// Document must contain this exact 3-byte UTF-8 sequence.
    Term([u8; 3]),
    /// Document must satisfy every sub-query.
    And(Vec<TrigramQuery>),
    /// Document must satisfy at least one sub-query.
    Or(Vec<TrigramQuery>),
}

impl TrigramQuery {
    /// Algebraically simplify nested `And`/`Or`/`All`/`None` nodes.
    #[must_use]
    pub fn simplify(self) -> Self {
        match self {
            Self::All | Self::None | Self::Term(_) => self,
            Self::And(items) => {
                let mut flat = Vec::new();
                for item in items {
                    match item.simplify() {
                        Self::All => {}
                        Self::None => return Self::None,
                        Self::And(sub) => flat.extend(sub),
                        other => {
                            if !flat.contains(&other) {
                                flat.push(other);
                            }
                        }
                    }
                }
                match flat.len() {
                    0 => Self::All,
                    1 => flat.pop().expect("1 element"),
                    _ => Self::And(flat),
                }
            }
            Self::Or(items) => {
                let mut flat = Vec::new();
                for item in items {
                    match item.simplify() {
                        Self::All => return Self::All,
                        Self::None => {}
                        Self::Or(sub) => {
                            for s in sub {
                                if !flat.contains(&s) {
                                    flat.push(s);
                                }
                            }
                        }
                        other => {
                            if !flat.contains(&other) {
                                flat.push(other);
                            }
                        }
                    }
                }
                match flat.len() {
                    0 => Self::None,
                    1 => flat.pop().expect("1 element"),
                    _ => Self::Or(flat),
                }
            }
        }
    }

    /// Check whether a document's sorted `[u8; 3]` trigram slice satisfies this query.
    #[must_use]
    pub fn matches_sorted_trigrams(&self, sorted_tris: &[[u8; 3]]) -> bool {
        match self {
            Self::All => true,
            Self::None => false,
            Self::Term(tri) => sorted_tris.binary_search(tri).is_ok(),
            Self::And(children) => children
                .iter()
                .all(|c| c.matches_sorted_trigrams(sorted_tris)),
            Self::Or(children) => children
                .iter()
                .any(|c| c.matches_sorted_trigrams(sorted_tris)),
        }
    }

    /// Evaluate this query against the persisted `main@C` checkpoint postings, returning sorted `doc_u32`s.
    pub fn eval_checkpoint(
        &self,
        store: &dyn StoreBackend,
        repo: &str,
        doc_count: u32,
    ) -> Result<Vec<u32>, SearchError> {
        match self {
            Self::All => Ok((0..doc_count).collect()),
            Self::None => Ok(Vec::new()),
            Self::Term(tri) => read_posting_list(store, repo, *tri),
            Self::And(children) => {
                let mut lists = Vec::with_capacity(children.len());
                for child in children {
                    if matches!(child, Self::All) {
                        continue;
                    }
                    let list = child.eval_checkpoint(store, repo, doc_count)?;
                    if list.is_empty() {
                        return Ok(Vec::new());
                    }
                    lists.push(list);
                }
                if lists.is_empty() {
                    return Ok((0..doc_count).collect());
                }
                lists.sort_by_key(Vec::len);
                let mut acc = lists.remove(0);
                for other in &lists {
                    acc = intersect_sorted(&acc, other);
                    if acc.is_empty() {
                        break;
                    }
                }
                Ok(acc)
            }
            Self::Or(children) => {
                let mut acc = Vec::new();
                for child in children {
                    if matches!(child, Self::All) {
                        return Ok((0..doc_count).collect());
                    }
                    let list = child.eval_checkpoint(store, repo, doc_count)?;
                    acc = union_sorted(&acc, &list);
                }
                Ok(acc)
            }
        }
    }
}

fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn union_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    if i < a.len() {
        out.extend_from_slice(&a[i..]);
    }
    if j < b.len() {
        out.extend_from_slice(&b[j..]);
    }
    out
}

/// Extract a sound, conservative `TrigramQuery` from a `regex` pattern string.
#[must_use]
pub fn extract_trigram_query(pattern: &str) -> TrigramQuery {
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = RegexTriParser {
        chars: &chars,
        pos: 0,
    };
    match parser.parse_alternation(false) {
        Some(q) if parser.pos == chars.len() => q.simplify(),
        _ => TrigramQuery::All,
    }
}

#[derive(Debug)]
enum Atom {
    /// Exact non-newline character guaranteed to match verbatim under default flags.
    Literal(char),
    /// Sub-query from a capturing or `(?:...)` group.
    Group(TrigramQuery),
    /// Any construct that might match arbitrary characters or zero-width assertions.
    Wildcard,
}

#[derive(Debug, Clone, Copy)]
enum Quantifier {
    /// No quantifier (exact count 1).
    ExactOne,
    /// Exact count `m` (`{m}`).
    Exact(usize),
    /// At least `m` (`+` => `AtLeast(1)`, `{m,}` / `{m,n}` with `m >= 1` => `AtLeast(m)`).
    AtLeast(usize),
    /// Zero or more / optional (`*`, `?`, `{0,...}`).
    Zeroable,
}

struct RegexTriParser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl<'a> RegexTriParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    /// Parse `branch ('|' branch)*` up to `)` (when `in_group == true`) or end-of-pattern.
    /// Returns `None` if unexpected structure is encountered (caller falls back to `All`).
    fn parse_alternation(&mut self, in_group: bool) -> Option<TrigramQuery> {
        let mut branches = Vec::new();
        let mut saw_scoped_flag = false;

        loop {
            let (branch_q, hit_scoped_flag) = self.parse_concat(in_group)?;
            if hit_scoped_flag {
                saw_scoped_flag = true;
            }
            branches.push(branch_q);

            match self.peek() {
                Some('|') => {
                    self.pos += 1;
                }
                Some(')') if in_group => {
                    self.pos += 1;
                    break;
                }
                Some(')') => return None,
                None if !in_group => break,
                None => return None,
                _ => return None,
            }
        }

        if saw_scoped_flag {
            // Standalone inline flags like `(?i)` or `(?x)` alter matching semantics for the
            // enclosing group scope; conservatively return `All` for this scope.
            return Some(TrigramQuery::All);
        }

        Some(TrigramQuery::Or(branches).simplify())
    }

    /// Parse a single concatenation branch up to `|`, `)` (if `in_group`), or EOF.
    /// Returns `(branch_query, hit_scoped_flag)`.
    fn parse_concat(&mut self, in_group: bool) -> Option<(TrigramQuery, bool)> {
        let mut required: Vec<TrigramQuery> = Vec::new();
        let mut lit_buf: Vec<u8> = Vec::new();
        let mut hit_scoped_flag = false;

        let flush_lit = |buf: &mut Vec<u8>, req: &mut Vec<TrigramQuery>| {
            if buf.len() >= 3 {
                for tri in extract_trigrams(buf) {
                    req.push(TrigramQuery::Term(tri));
                }
            }
            buf.clear();
        };

        while let Some(ch) = self.peek() {
            if ch == '|' || (ch == ')' && in_group) {
                break;
            }
            if ch == ')' {
                return None;
            }

            let (atom, scoped_flag) = self.parse_atom()?;
            if scoped_flag {
                hit_scoped_flag = true;
            }
            let quant = self.parse_quantifier()?;

            if hit_scoped_flag {
                // Once a scoped flag like `(?i)` or `(?x)` has been seen in this group, stop
                // extracting literal bytes in this group while still consuming syntax cleanly.
                lit_buf.clear();
                continue;
            }

            const MAX_UNROLL: usize = 16;

            match (atom, quant) {
                (_, Quantifier::Zeroable) | (Atom::Wildcard, _) | (_, Quantifier::Exact(0)) | (_, Quantifier::AtLeast(0)) => {
                    flush_lit(&mut lit_buf, &mut required);
                }
                (Atom::Literal(c), Quantifier::ExactOne) => {
                    let mut utf8 = [0u8; 4];
                    lit_buf.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
                }
                (Atom::Literal(c), Quantifier::Exact(m)) => {
                    let mut utf8 = [0u8; 4];
                    let bytes = c.encode_utf8(&mut utf8).as_bytes();
                    if m <= MAX_UNROLL {
                        for _ in 0..m {
                            lit_buf.extend_from_slice(bytes);
                        }
                    } else {
                        for _ in 0..MAX_UNROLL {
                            lit_buf.extend_from_slice(bytes);
                        }
                        flush_lit(&mut lit_buf, &mut required);
                        for _ in 0..MAX_UNROLL {
                            lit_buf.extend_from_slice(bytes);
                        }
                    }
                }
                (Atom::Literal(c), Quantifier::AtLeast(m)) => {
                    // `c` occurs at least `m` times (`m >= 1`), possibly more.
                    // `lit_before || c^m` is guaranteed, and `c^m || lit_after` is guaranteed,
                    // whereas `lit_before || c^m || lit_after` is NOT guaranteed if `c` repeats `> m` times!
                    let count = m.min(MAX_UNROLL);
                    let mut utf8 = [0u8; 4];
                    let bytes = c.encode_utf8(&mut utf8).as_bytes();
                    for _ in 0..count {
                        lit_buf.extend_from_slice(bytes);
                    }
                    flush_lit(&mut lit_buf, &mut required);
                    for _ in 0..count {
                        lit_buf.extend_from_slice(bytes);
                    }
                }
                (Atom::Group(gq), Quantifier::ExactOne | Quantifier::Exact(_) | Quantifier::AtLeast(_)) => {
                    flush_lit(&mut lit_buf, &mut required);
                    required.push(gq);
                }
            }
        }

        flush_lit(&mut lit_buf, &mut required);
        if hit_scoped_flag {
            Some((TrigramQuery::All, true))
        } else {
            Some((TrigramQuery::And(required).simplify(), false))
        }
    }

    fn parse_atom(&mut self) -> Option<(Atom, bool)> {
        let ch = self.next_char()?;
        match ch {
            '.' | '^' | '$' => Some((Atom::Wildcard, false)),
            '\\' => self.parse_escape().map(|a| (a, false)),
            '[' => {
                self.skip_char_class()?;
                Some((Atom::Wildcard, false))
            }
            '(' => self.parse_group(),
            '*' | '+' | '?' => None,
            '\n' | '\r' => Some((Atom::Wildcard, false)),
            c => Some((Atom::Literal(c), false)),
        }
    }

    fn parse_escape(&mut self) -> Option<Atom> {
        let esc = self.next_char()?;
        match esc {
            // Word boundaries, char classes, anchors -> Wildcard
            'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'b' | 'B' | 'A' | 'z' | 'n' | 'r' | 'v' | 'f'
            | 'a' => Some(Atom::Wildcard),
            't' => Some(Atom::Literal('\t')),
            'p' | 'P' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    while let Some(c) = self.next_char() {
                        if c == '}' {
                            break;
                        }
                    }
                } else {
                    let _ = self.next_char();
                }
                Some(Atom::Wildcard)
            }
            'x' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    while let Some(c) = self.next_char() {
                        if c == '}' {
                            break;
                        }
                    }
                    Some(Atom::Wildcard)
                } else {
                    let h1 = self.next_char()?;
                    let h2 = self.next_char()?;
                    let hex_str: String = [h1, h2].iter().collect();
                    if let Ok(byte) = u8::from_str_radix(&hex_str, 16)
                        && byte != 0
                        && byte <= 0x7f
                        && byte != b'\n'
                        && byte != b'\r'
                    {
                        Some(Atom::Literal(byte as char))
                    } else {
                        Some(Atom::Wildcard)
                    }
                }
            }
            'u' | 'U' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    while let Some(c) = self.next_char() {
                        if c == '}' {
                            break;
                        }
                    }
                } else {
                    let count = if esc == 'u' { 4 } else { 8 };
                    for _ in 0..count {
                        let _ = self.next_char();
                    }
                }
                Some(Atom::Wildcard)
            }
            '0'..='7' => {
                // Octal escape: consume up to 2 more octal digits conservatively.
                for _ in 0..2 {
                    if matches!(self.peek(), Some('0'..='7')) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Some(Atom::Wildcard)
            }
            // Escaped punctuation/metacharacter is an exact literal character.
            other if !other.is_ascii_alphanumeric() => Some(Atom::Literal(other)),
            _ => Some(Atom::Wildcard),
        }
    }

    /// Skip a `[...]` character class, handling initial `]`, `\x` escapes, POSIX `[:...:]`,
    /// and nested `[...]` set intersections/differences supported by `regex`.
    fn skip_char_class(&mut self) -> Option<()> {
        let mut depth = 1usize;
        let mut at_class_start = true;
        if self.peek() == Some('^') {
            self.pos += 1;
        }
        while depth > 0 {
            let c = self.next_char()?;
            match c {
                '\\' => {
                    let _ = self.next_char()?;
                    at_class_start = false;
                }
                ']' if at_class_start => {
                    // `[]...]` or `[^]...]`: leading `]` is a literal member of the class.
                    at_class_start = false;
                }
                ']' => {
                    depth -= 1;
                    at_class_start = false;
                }
                '[' => {
                    if self.peek() == Some(':') {
                        // POSIX character class `[:alpha:]`
                        self.pos += 1;
                        if self.peek() == Some('^') {
                            self.pos += 1;
                        }
                        loop {
                            let pc = self.next_char()?;
                            if pc == ':' && self.peek() == Some(']') {
                                self.pos += 1;
                                break;
                            }
                        }
                        at_class_start = false;
                    } else {
                        // Nested character class in `regex` (e.g. `[[a-z]--[aeiou]]`)
                        depth += 1;
                        at_class_start = true;
                        if self.peek() == Some('^') {
                            self.pos += 1;
                        }
                    }
                }
                _ => {
                    at_class_start = false;
                }
            }
        }
        Some(())
    }

    fn parse_group(&mut self) -> Option<(Atom, bool)> {
        if self.peek() != Some('?') {
            let inner = self.parse_alternation(true)?;
            return Some((Atom::Group(inner), false));
        }

        // Consume '?'
        self.pos += 1;
        match self.peek()? {
            ':' => {
                // Non-capturing group `(?:...)`
                self.pos += 1;
                let inner = self.parse_alternation(true)?;
                Some((Atom::Group(inner), false))
            }
            'P' => {
                // Named capture `(?P<name>...)`
                self.pos += 1;
                if self.next_char()? != '<' {
                    return None;
                }
                while let Some(c) = self.next_char() {
                    if c == '>' {
                        break;
                    }
                }
                let inner = self.parse_alternation(true)?;
                Some((Atom::Group(inner), false))
            }
            '<' => {
                // Named capture `(?<name>...)`
                self.pos += 1;
                while let Some(c) = self.next_char() {
                    if c == '>' {
                        break;
                    }
                }
                let inner = self.parse_alternation(true)?;
                Some((Atom::Group(inner), false))
            }
            _ => {
                // Flag directive: either `(?flags)` (scoped to enclosing group)
                // or `(?flags:subexpr)` (scoped only to `subexpr`).
                loop {
                    match self.next_char()? {
                        ')' => {
                            // Standalone `(?flags)` affecting the rest of the enclosing group!
                            return Some((Atom::Wildcard, true));
                        }
                        ':' => {
                            // Flag-scoped group `(?flags:subexpr)` — skip to matching `)` and treat as Wildcard.
                            self.skip_until_group_close()?;
                            return Some((Atom::Wildcard, false));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn skip_until_group_close(&mut self) -> Option<()> {
        let mut depth = 1usize;
        while depth > 0 {
            match self.next_char()? {
                '\\' => {
                    let _ = self.next_char()?;
                }
                '[' => {
                    self.skip_char_class()?;
                }
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
        }
        Some(())
    }

    fn parse_quantifier(&mut self) -> Option<Quantifier> {
        let q = match self.peek() {
            Some('*' | '?') => {
                self.pos += 1;
                Quantifier::Zeroable
            }
            Some('+') => {
                self.pos += 1;
                Quantifier::AtLeast(1)
            }
            Some('{') => {
                let saved = self.pos;
                self.pos += 1;
                if let Some(rep) = self.try_parse_brace_rep() {
                    rep
                } else {
                    // Literal `{` (not a repetition quantifier)
                    self.pos = saved;
                    return Some(Quantifier::ExactOne);
                }
            }
            _ => return Some(Quantifier::ExactOne),
        };
        // Optional lazy modifier `?` after quantifier (e.g. `*?`, `+?`, `??`, `{1,3}?`)
        if self.peek() == Some('?') {
            self.pos += 1;
        }
        Some(q)
    }

    fn try_parse_brace_rep(&mut self) -> Option<Quantifier> {
        let min = self.read_decimal()?;
        match self.next_char()? {
            '}' => Some(if min == 0 {
                Quantifier::Zeroable
            } else {
                Quantifier::Exact(min)
            }),
            ',' => {
                if self.peek() == Some('}') {
                    self.pos += 1;
                    Some(if min == 0 {
                        Quantifier::Zeroable
                    } else {
                        Quantifier::AtLeast(min)
                    })
                } else {
                    let _max = self.read_decimal()?;
                    if self.next_char()? != '}' {
                        return None;
                    }
                    Some(if min == 0 {
                        Quantifier::Zeroable
                    } else {
                        Quantifier::AtLeast(min)
                    })
                }
            }
            _ => None,
        }
    }

    fn read_decimal(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val: usize = 0;
        while let Some(c) = self.peek() {
            if let Some(d) = c.to_digit(10) {
                self.pos += 1;
                val = val.saturating_mul(10).saturating_add(d as usize);
            } else {
                break;
            }
        }
        (self.pos > start).then_some(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility_enforces_1mib_no_nul_and_valid_utf8() {
        assert_eq!(as_indexable_utf8(b"hello world"), Some("hello world"));
        assert_eq!(as_indexable_utf8(b"has\0nul"), None);
        assert_eq!(as_indexable_utf8(&[0xff, 0xfe]), None);
        let exact_1mib = vec![b'a'; MAX_INDEXABLE_BLOB_BYTES];
        assert!(as_indexable_utf8(&exact_1mib).is_some());
        let over_1mib = vec![b'a'; MAX_INDEXABLE_BLOB_BYTES + 1];
        assert!(as_indexable_utf8(&over_1mib).is_none());
    }

    #[test]
    fn trigram_sliding_window_and_packing_roundtrip() {
        assert!(extract_trigrams(b"ab").is_empty());
        let tris = extract_trigrams(b"ababa");
        assert_eq!(tris, vec![*b"aba", *b"bab"]);
        let packed = pack_trigrams(&tris);
        assert_eq!(packed.len(), 6);
        assert_eq!(unpack_trigrams(&packed).unwrap(), tris);
    }

    #[test]
    fn regex_trigram_planner_handles_quantifiers_alternations_and_flags() {
        // `xyab+czw` must NOT falsely require `abc` (since `xyabbczw` matches!)
        let q = extract_trigram_query("xyab+czw");
        let doc_tris = extract_trigrams(b"xyabbczw");
        assert!(q.matches_sorted_trigrams(&doc_tris));

        // Case-insensitive flag `(?i)` conservatively falls back to `All`
        assert_eq!(extract_trigram_query("(?i)TreeObject"), TrigramQuery::All);

        // Alternation with `< 3` byte branch simplifies to `All`
        assert_eq!(extract_trigram_query("TreeObject|ab"), TrigramQuery::All);

        // Alternation of two `>= 3` byte branches preserves `Or`
        let q_or = extract_trigram_query("foo_one|bar_two");
        assert!(q_or.matches_sorted_trigrams(&extract_trigrams(b"prefix bar_two suffix")));
        assert!(!q_or.matches_sorted_trigrams(&extract_trigrams(b"unrelated text")));
    }
}
