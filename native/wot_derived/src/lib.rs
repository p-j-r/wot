//! Wot incremental derived data engine (`wot_derived`, §§6, 9.2, 10, 14.3, 20.1, 22.1, 22.2):
//! - `kind = 0` (`ancestry`): DAG generation numbers & power-of-2 binary-lifting skip lists
//! - `kind = 1` (`history`): `(repo, blake3_trunc8(path)) -> [main_seq_u64]` (diffing all parents on merges)
//! - `kind = 2` (`blame`): Lazy on-first-request `--first-parent` line blame cached at `path_id(8)|seq(8)`
//! - `kind = 3` (trigram search sync): Byte-identical `wot_search` `0x00`/`0x01`/`0x02`/`0x03` checkpoints & deltas
//! - `kind = 4` (`pkg_graph`): G3 root manifests + G5 lockfiles (`--affected` with 0 false negatives & minimal `input_root`)
//! - `kind = 5` (`owners`): `OWNERS` prefix tree, `.wot/config.toml` settings, `acls.toml`
//! - `kind = 6` (`scip`): Structured G8 SCIP symbol index (Rust & TypeScript extractor + `.scip` binary protobuf ingestion)
//! - `kind = 7` (`check_runs`): Stored check run outcomes keyed by `change_id(16) | rev(32)`
//! - `kind = 8` (`code_graph`): Structural code graph fragments, checkpoints, deltas, and snapshots
//! - `kind = 255` (`"seq"`): Atomic `derived_seq_u64` watermark & `derive_fence_timeout_ms = 250` fence helpers

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use thiserror::Error;
use wot_model::{
    BlobObject, CborError, CborValue, ChangeId, EntryId, EntryKind, IntKeyMap, IntMapReader,
    OpenChangeIndex, PrefixResolveError, WotObject,
};
use wot_proto::{AtSelector, ObjectId};
use wot_store::{BatchOp, KvPartition, StoreBackend, StoreError, WriteBatch};

pub mod ancestry;
pub mod blame;
pub mod code_graph;
pub mod history;
pub mod lang_scan;
pub mod owners;
pub mod pkg_graph;
pub mod scip;

pub use ancestry::{
    AncestryRecord, ancestry_key, index_revision_ancestry, is_ancestor, merge_base, merge_bases,
    read_ancestry_record, stage_ancestry_for_revision,
};
pub use blame::{
    BlameLine, MAX_BLAME_FILE_BYTES, MAX_BLAME_RANGE_LINES, blame_at_main_seq,
    blame_at_main_seq_with_mode, blame_at_revision, blame_at_revision_with_mode, blame_cache_key,
    purge_blame_cache, slice_blame_lines,
};
pub use code_graph::{
    CODE_GRAPH_CHECKPOINT_INTERVAL, CODE_GRAPH_SCHEMA_VER, COLD_INDEX_DEADLINE_MS, CanonicalNodeId,
    DEFAULT_BUDGET_TOKENS, DEFAULT_DEADLINE_MS, DEFAULT_IMPACT_DEPTH, DEFAULT_MAP_DEPTH,
    DEFAULT_MAX_NODES, DirLanguageCensus, DirLanguageCensusEntry, EdgeConfidence, FileGraphBucket,
    FileGraphEntry, GraphLandingDelta, GraphMeta, HARD_MAX_BUDGET_TOKENS, HARD_MAX_NODES,
    HUB_DAMPEN_THRESHOLD, ImpactDirection, ImpactEdge, ImpactNode, ImpactOptions, ImpactPath,
    ImpactResult, MAX_EDGES_PER_NODE, MAX_IMPORT_CHAIN_DEPTH, MAX_TRAVERSAL_DEPTH, MapCheckSummary,
    MapDetail, MapHubEntry, MapOwnersSummary, MapPackageSummary, MapStructuralDiff, NodeKind,
    PkgOwnersSnapshot, PurgeDerivedReport, REF_TOKEN_HUB_CAP, RefTokenBucket, RefTokenEntry,
    RepoMapOptions, RepoMapResult, SAME_PKG_CANDIDATE_CAP, backfill_code_graph_checkpoint,
    blob_fragment_key, build_repo_map, compute_impact, compute_manifest_tree_hash,
    file_graph_bucket_key, file_graph_bucket_key_by_hash, file_graph_ckpt_prefix,
    graph_landing_delta_key, graph_meta_key, is_snapshot_input_path,
    load_or_build_pkg_owners_snapshot, object_reaches_purged, pkg_owners_snapshot_key,
    purge_code_graph_and_scip_for_blobs, read_graph_meta, ref_token_bucket_key,
    ref_token_bucket_key_by_hash, ref_token_ckpt_prefix, tightest_package_for_path,
};
pub use history::{
    blake3_trunc8, compute_touched_paths_for_landing, decode_history_seqs, encode_history_seqs,
    get_path_history, history_key, stage_history_for_landing,
};
pub use lang_scan::{
    BLOB_FRAGMENT_SCHEMA_VER, BlobFragment, DefFrag, EdgeKind, ImportFrag, ImportItem, ImportKind,
    LangId, MAX_AVG_LINE_LEN, MAX_BLOB_SCAN_MS, MAX_GRAPH_BLOB_BYTES, MAX_NESTING_DEPTH,
    ParseStatus, RefFrag, RefKind, RelFrag, SKIP_DIRS, Visibility, hydrate_signature_span,
    is_skip_dir_name, path_in_skip_dir, scan_blob_fragment, scan_blob_fragment_with_cap,
};
pub use owners::{
    AccessSection, AclConfig, AclRule, AutoApprovePolicy, ChecksSection, OwnersDecision, OwnersMap,
    OwnersRule, RepoConfig, WorkspaceSection, is_owners_or_config_path, owners_map_key,
    parse_owners_toml, read_owners_map, stage_owners_map,
};
pub use pkg_graph::{
    AffectedPlan, CheckSpec, LockPackage, PackageAdapter, PackageGraph, WorkspacePackage,
    compute_affected_checks, compute_minimal_input_root, is_manifest_or_lockfile_path,
    parse_check_toml, pkg_graph_key, read_checks_from_tree, read_pkg_graph,
    read_ratified_checks_at_main_tip, resolve_check_target_packages, stage_pkg_graph,
};
pub use scip::{
    ParsedScipExt, SCIP_EXT_SCHEMA_VER, SCIP_ROLE_DEFINITION_BIT, ScipExtFileEntry,
    ScipExtProtoDoc, ScipExtShard, ScipIngestReport, ScipRecV2, ScipRelEdge, ScipRevIndex,
    SymbolHit, SymbolKind, SymbolQueryOptions, SymbolQueryResult, SymbolRecord, SymbolRole,
    build_scip_index_from_sources, build_scip_index_from_tree,
    build_scip_index_from_tree_filtered, encode_scip_protobuf_bytes, encode_scip_protobuf_ext,
    hydrate_symbol_signature, ingest_scip_binary_for_rev, ingest_scip_ext_for_rev,
    load_or_build_scip_index, load_or_build_scip_index_with_mode, parse_scip_protobuf_bytes,
    parse_scip_protobuf_ext, query_symbols_extended, scip_ext_shard_key,
    scip_ext_shard_key_by_hash, scip_ext_shard_prefix, scip_file_shard_key, scip_index_key,
    scip_manifest_key, scip_symbol_shard_key, symbols, symbols_with_acl, symbols_with_filter,
};

// ── §20.1 `KvPartition::Derived` Kind Discriminants & Constants ─────────────

/// `kind = 0` (`subkey = rev(32)`): ancestry generation & power-of-2 skip list.
pub const DERIVED_KIND_ANCESTRY: u8 = 0;
/// `kind = 1` (`subkey = path_id(8)`): `[main_seq_u64]` path history.
pub const DERIVED_KIND_HISTORY: u8 = 1;
/// `kind = 2` (`subkey = path_id(8)|seq(8)`): cached line blame spans.
pub const DERIVED_KIND_BLAME: u8 = 2;
/// `kind = 3` (`0x00` meta, `0x01|tri(3)` postings, `0x02|doc_u32` path, `0x03|seq_u64` delta): trigram search.
pub const DERIVED_KIND_TRIGRAM: u8 = 3;
/// `kind = 4` (`subkey = "g"`): `pkg_graph`.
pub const DERIVED_KIND_PKG_GRAPH: u8 = 4;
/// `kind = 5` (`subkey = "o"`): `owners_map`.
pub const DERIVED_KIND_OWNERS: u8 = 5;
/// `kind = 6` (`subkey = rev(32)`): `.scip` symbol index.
pub const DERIVED_KIND_SCIP: u8 = 6;
/// `kind = 7` (`subkey = change_id(16) | rev(32)`): stored check run outcomes.
pub const DERIVED_KIND_CHECK_RUNS: u8 = 7;
/// `kind = 8` (`0x01..0x07` subkeys): structural code graph & `.scip` extension shards.
pub const DERIVED_KIND_CODE_GRAPH: u8 = 8;
/// `kind = 255` (`subkey = "seq"`): `derived_seq_u64` watermark.
pub const DERIVED_KIND_SEQ: u8 = 255;

/// Default derived-data consistency fence timeout (`250 ms`, §6, §22.1).
pub const DERIVE_FENCE_TIMEOUT_MS: u64 = 250;

/// Trigram checkpoint interval (`main@C` every 100 landings, §22.2 item 7).
pub const TRIGRAM_CHECKPOINT_INTERVAL: u64 = 100;

/// Maximum UTF-8 blob size indexed for trigram search (`1 MiB`, §22.2 item 7).
const MAX_TRIGRAM_BLOB_BYTES: usize = 1_048_576;

/// Errors returned by `wot_derived` operations.
#[derive(Debug, Error)]
pub enum DerivedError {
    /// Underlying storage backend error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Deterministic CBOR encoding/decoding error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Requested revision, landing, change, or path was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Ambiguous `k..z` change-ID prefix.
    #[error("ambiguous `k..z` prefix `{prefix}` ({} candidates)", candidates.len())]
    AmbiguousPrefix {
        prefix: String,
        candidates: Vec<String>,
    },

    /// Malformed TOML/JSON/YAML/manifest configuration file.
    #[error("config parse error: {0}")]
    ConfigParse(String),

    /// Corrupt serialized derived-data payload.
    #[error("corrupt derived data: {0}")]
    CorruptData(String),

    /// Input blob or requested slice exceeds configured safety cap.
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),
}

/// Build a §20.1 `KvPartition::Derived` key: `repo_len_u16_be | repo_tstr | kind_u8 | subkey`.
#[must_use]
pub fn derived_key(repo: &str, kind: u8, subkey: &[u8]) -> Vec<u8> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo length fits in u16");
    let mut key = Vec::with_capacity(2 + rb.len() + 1 + subkey.len());
    key.extend_from_slice(&rlen.to_be_bytes());
    key.extend_from_slice(rb);
    key.push(kind);
    key.extend_from_slice(subkey);
    key
}

/// Build the §20.1 `kind = 255, subkey = "seq"` watermark key.
#[must_use]
pub fn derived_seq_key(repo: &str) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_SEQ, b"seq")
}

/// Read the current `derived_seq_u64` watermark for `repo` (`0` when no landings are derived yet).
pub fn get_derived_seq(store: &dyn StoreBackend, repo: &str) -> Result<u64, DerivedError> {
    let Some(bytes) = store.kv_get(KvPartition::Derived, &derived_seq_key(repo))? else {
        return Ok(0);
    };
    if bytes.len() == 8 {
        return Ok(u64::from_be_bytes(bytes.try_into().expect("8 bytes")));
    }
    let val = CborValue::decode(&bytes)?;
    Ok(val.as_u64()?)
}

// ── Derived Sequence Fence & Atomic Incremental `derive_step` ───────────────

/// Outcome of waiting on the `derived_seq >= target_seq` consistency fence (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeriveFenceStatus {
    /// `derived_seq` reached or exceeded `target_seq`.
    Ready { derived_seq: u64 },
    /// `timeout_ms` elapsed while `derived_seq` was still `< target_seq`.
    TimedOut { current_seq: u64, target_seq: u64 },
}

impl DeriveFenceStatus {
    /// True if `derived_seq >= target_seq` was reached before timeout.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
}

/// Wait up to `timeout_ms` (`DERIVE_FENCE_TIMEOUT_MS = 250` ms by default) for `derived_seq >= target_seq` (§6, §22.1).
pub fn wait_for_derived_seq(
    store: &dyn StoreBackend,
    repo: &str,
    target_seq: u64,
    timeout_ms: u64,
) -> Result<DeriveFenceStatus, DerivedError> {
    let cur = get_derived_seq(store, repo)?;
    if cur >= target_seq {
        return Ok(DeriveFenceStatus::Ready { derived_seq: cur });
    }
    if timeout_ms == 0 {
        return Ok(DeriveFenceStatus::TimedOut {
            current_seq: cur,
            target_seq,
        });
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut sleep_ms = 1u64;
    loop {
        let now = Instant::now();
        if now >= deadline {
            let latest = get_derived_seq(store, repo)?;
            return if latest >= target_seq {
                Ok(DeriveFenceStatus::Ready {
                    derived_seq: latest,
                })
            } else {
                Ok(DeriveFenceStatus::TimedOut {
                    current_seq: latest,
                    target_seq,
                })
            };
        }
        let rem = deadline.saturating_duration_since(now);
        std::thread::sleep(rem.min(Duration::from_millis(sleep_ms)));
        sleep_ms = (sleep_ms * 2).min(10);

        let latest = get_derived_seq(store, repo)?;
        if latest >= target_seq {
            return Ok(DeriveFenceStatus::Ready {
                derived_seq: latest,
            });
        }
    }
}

/// Wait up to `timeout_ms` for `derived_seq >= target_seq`, and if still behind while `MainSeq`
/// already holds `target_seq`, catch up synchronously via `derive_step` (§6).
pub fn wait_or_derive_up_to(
    store: &dyn StoreBackend,
    repo: &str,
    target_seq: u64,
    timeout_ms: u64,
) -> Result<u64, DerivedError> {
    match wait_for_derived_seq(store, repo, target_seq, timeout_ms)? {
        DeriveFenceStatus::Ready { derived_seq } => Ok(derived_seq),
        DeriveFenceStatus::TimedOut { .. } => derive_step(store, repo, target_seq),
    }
}

/// Incrementally derive all data up through `main@target_main_seq` (`ancestry`, `history`,
/// trigram delta/checkpoint `kind = 3`, `pkg_graph`, `owners_map`, and `derived_seq`),
/// committing each landing step **atomically** in `StoreBackend::kv_write_batch` (§6, §20.1, §21.2).
pub fn derive_step(
    store: &dyn StoreBackend,
    repo: &str,
    target_main_seq: u64,
) -> Result<u64, DerivedError> {
    let current = get_derived_seq(store, repo)?;
    if current >= target_main_seq {
        return Ok(current);
    }

    let mut prev_tree_opt = if current > 0 {
        lookup_main_seq(store, repo, current)?.map(|e| e.tree_id)
    } else {
        None
    };

    let mut batch = WriteBatch::new();
    let mut ancestry_cache: HashMap<ObjectId, AncestryRecord> = HashMap::new();
    let mut frag_cache: HashMap<ObjectId, BlobFragment> = HashMap::new();
    let mut pending_history: BTreeMap<Vec<u8>, Vec<u64>> = BTreeMap::new();
    let mut need_pkg_graph = current == 0
        || store
            .kv_get(KvPartition::Derived, &pkg_graph_key(repo))?
            .is_none();
    let mut need_owners_map = current == 0
        || store
            .kv_get(KvPartition::Derived, &owners_map_key(repo))?
            .is_none();
    let mut need_pkg_owners_snapshot = current == 0 || need_pkg_graph || need_owners_map;
    let mut last_tree_id: Option<ObjectId> = None;

    for seq in (current + 1)..=target_main_seq {
        let Some(entry) = lookup_main_seq(store, repo, seq)? else {
            return Err(DerivedError::NotFound(format!(
                "cannot derive `{repo}` main@{seq}: missing MainSeq entry"
            )));
        };
        let obj = store.get_model_object(&entry.revision_id)?;
        let WotObject::Revision(rev) = obj else {
            return Err(DerivedError::CorruptData(format!(
                "expected Revision at {}",
                entry.revision_id
            )));
        };

        // 1. Ancestry (`kind = 0`, reusing `ancestry_cache` across catch-up steps)
        ancestry::stage_ancestry_with_cache(
            store,
            &mut batch,
            repo,
            entry.revision_id,
            Some(seq),
            &mut ancestry_cache,
        )?;

        // 2. Path history (`kind = 1`, accumulated in memory across catch-up steps)
        let touched = history::accumulate_history_for_landing(
            store,
            &mut pending_history,
            repo,
            seq,
            &rev,
        )?;

        if touched.iter().any(|p| is_manifest_or_lockfile_path(p)) {
            need_pkg_graph = true;
            need_pkg_owners_snapshot = true;
        }
        if touched.iter().any(|p| is_owners_or_config_path(p)) {
            need_owners_map = true;
            need_pkg_owners_snapshot = true;
        }
        if touched
            .iter()
            .any(|p| std::str::from_utf8(p).is_ok_and(code_graph::is_snapshot_input_path))
        {
            need_pkg_owners_snapshot = true;
        }

        // Compute structural blob diff ONCE per landing for both `kind = 3` (trigram) and `kind = 8` (code graph).
        let mut blob_diff = BTreeMap::new();
        diff_tree_blobs(store, prev_tree_opt.as_ref(), Some(&entry.tree_id), "", &mut blob_diff)?;

        // 3. Trigram search delta / every-100-landings checkpoint (`kind = 3`)
        stage_trigram_sync_step(
            store,
            &mut batch,
            repo,
            seq,
            entry.revision_id,
            &entry.tree_id,
            &blob_diff,
        )?;

        // 4. Structural code graph incremental delta / checkpoint (`kind = 8`: `0x01`, `0x02`, `0x03`, `0x04`, `0x07`)
        if code_graph::stage_code_graph_step(
            store,
            &mut batch,
            repo,
            seq,
            prev_tree_opt.as_ref(),
            &entry.tree_id,
            &blob_diff,
            &mut frag_cache,
        )? {
            need_pkg_owners_snapshot = true;
        }

        prev_tree_opt = Some(entry.tree_id);
        last_tree_id = Some(entry.tree_id);
    }

    for (hkey, seqs) in pending_history {
        batch.put(KvPartition::Derived, hkey, encode_history_seqs(&seqs)?);
    }

    if let Some(final_tree) = last_tree_id {
        if need_pkg_graph {
            stage_pkg_graph(store, &mut batch, repo, &final_tree)?;
        }
        if need_owners_map {
            stage_owners_map(store, &mut batch, repo, &final_tree)?;
        }
        if need_pkg_owners_snapshot {
            code_graph::stage_pkg_owners_snapshot(store, &mut batch, repo, &final_tree)?;
        }
    }

    // 6. Derived sequence watermark (`kind = 255, subkey = "seq"`)
    batch.put(
        KvPartition::Derived,
        derived_seq_key(repo),
        target_main_seq.to_be_bytes().to_vec(),
    );

    store.kv_write_batch(batch)?;
    Ok(target_main_seq)
}

// ── Byte-Identical `kind = 3` Trigram Writer for `derive_step` ──────────────

fn stage_trigram_sync_step(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    main_seq: u64,
    rev_id: ObjectId,
    new_tree_id: &ObjectId,
    diff: &BTreeMap<String, Option<ObjectId>>,
) -> Result<(), DerivedError> {
    if main_seq > 0 && main_seq.is_multiple_of(TRIGRAM_CHECKPOINT_INTERVAL) {
        // Drop any earlier trigram ops (`0x00`/`0x01`/`0x02`, or `0x03|s` with `s <= main_seq`) staged
        // in this same in-memory `WriteBatch` before building the fresh checkpoint at `main@C`!
        let tri_root_prefix = derived_key(repo, DERIVED_KIND_TRIGRAM, &[]);
        let delta_prefix = derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x03]);
        batch.ops.retain(|op| match op {
            BatchOp::Put {
                partition: KvPartition::Derived,
                key,
                ..
            } if key.starts_with(&tri_root_prefix) => {
                if key.starts_with(&delta_prefix) && key.len() == delta_prefix.len() + 8 {
                    let s =
                        u64::from_be_bytes(key[delta_prefix.len()..].try_into().expect("8 bytes"));
                    s > main_seq
                } else {
                    false
                }
            }
            _ => true,
        });

        // Full checkpoint at `main@C`: prune old persisted postings (`0x01|*`), doc table (`0x02|*`), and deltas `<= C` (`0x03|*`).
        let p_prefix = derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x01]);
        for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &p_prefix)? {
            batch.delete(KvPartition::Derived, k);
        }
        let d_prefix = derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x02]);
        for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &d_prefix)? {
            batch.delete(KvPartition::Derived, k);
        }
        for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &delta_prefix)? {
            if k.len() == delta_prefix.len() + 8 {
                let s = u64::from_be_bytes(k[delta_prefix.len()..].try_into().expect("8 bytes"));
                if s <= main_seq {
                    batch.delete(KvPartition::Derived, k);
                }
            }
        }

        let mut files = BTreeMap::new();
        collect_utf8_tree_blobs(store, new_tree_id, "", &mut files)?;

        let mut postings: BTreeMap<[u8; 3], Vec<u32>> = BTreeMap::new();
        let mut doc_id: u32 = 0;

        for (path, blob_id) in files {
            let Some(text) = load_trigram_eligible_blob(store, &blob_id)? else {
                continue;
            };
            let cur = doc_id;
            doc_id = doc_id
                .checked_add(1)
                .ok_or_else(|| DerivedError::CorruptData("trigram doc_u32 overflow".to_owned()))?;

            let mut doc_map = IntKeyMap::new();
            doc_map.insert(0, CborValue::text(path.as_str()));
            doc_map.insert(1, CborValue::bytes(blob_id.as_bytes().as_slice()));
            let mut doc_sub = [0u8; 5];
            doc_sub[0] = 0x02;
            doc_sub[1..].copy_from_slice(&cur.to_be_bytes());
            batch.put(
                KvPartition::Derived,
                derived_key(repo, DERIVED_KIND_TRIGRAM, &doc_sub),
                doc_map.encode()?,
            );

            for tri in extract_sorted_trigrams(text.as_bytes()) {
                postings.entry(tri).or_default().push(cur);
            }
        }

        for (tri, ids) in postings {
            let cbor_list = CborValue::Array(
                ids.into_iter()
                    .map(|id| CborValue::uint(u64::from(id)))
                    .collect(),
            )
            .encode()?;
            batch.put(
                KvPartition::Derived,
                derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x01, tri[0], tri[1], tri[2]]),
                cbor_list,
            );
        }

        let mut meta = IntKeyMap::new();
        meta.insert(0, CborValue::uint(main_seq));
        meta.insert(1, CborValue::bytes(rev_id.as_bytes().as_slice()));
        meta.insert(2, CborValue::uint(u64::from(doc_id)));
        batch.put(
            KvPartition::Derived,
            derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x00]),
            meta.encode()?,
        );
    } else {
        // Incremental delta `0x03 | main_seq_u64_be(8)`
        let mut upserts = Vec::new();
        let mut removals = Vec::new();
        for (path, opt_blob) in diff {
            match opt_blob {
                Some(blob_id) => match load_trigram_eligible_blob(store, blob_id)? {
                    Some(text) => {
                        let tris = extract_sorted_trigrams(text.as_bytes());
                        let mut packed = Vec::with_capacity(tris.len() * 3);
                        for t in &tris {
                            packed.extend_from_slice(t);
                        }
                        let mut um = IntKeyMap::new();
                        um.insert(0, CborValue::text(path.as_str()));
                        um.insert(1, CborValue::bytes(blob_id.as_bytes().as_slice()));
                        um.insert(2, CborValue::bytes(packed));
                        upserts.push(um.into_value());
                    }
                    None => removals.push(CborValue::text(path.as_str())),
                },
                None => removals.push(CborValue::text(path.as_str())),
            }
        }

        let mut dm = IntKeyMap::new();
        dm.insert(0, CborValue::uint(main_seq));
        dm.insert(1, CborValue::bytes(rev_id.as_bytes().as_slice()));
        dm.insert(2, CborValue::Array(upserts));
        dm.insert(3, CborValue::Array(removals));

        let mut sub = [0u8; 9];
        sub[0] = 0x03;
        sub[1..].copy_from_slice(&main_seq.to_be_bytes());
        batch.put(
            KvPartition::Derived,
            derived_key(repo, DERIVED_KIND_TRIGRAM, &sub),
            dm.encode()?,
        );
    }
    Ok(())
}

fn extract_sorted_trigrams(bytes: &[u8]) -> Vec<[u8; 3]> {
    if bytes.len() < 3 {
        return Vec::new();
    }
    let mut tris: Vec<[u8; 3]> = bytes.windows(3).map(|w| [w[0], w[1], w[2]]).collect();
    tris.sort_unstable();
    tris.dedup();
    tris
}

fn load_trigram_eligible_blob(
    store: &dyn StoreBackend,
    blob_id: &ObjectId,
) -> Result<Option<String>, DerivedError> {
    let obj = match store.get_model_object(blob_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(None),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Blob(blob) = obj else {
        return Ok(None);
    };
    if blob.total_size() > MAX_TRIGRAM_BLOB_BYTES as u64 {
        return Ok(None);
    }
    let raw = match blob {
        BlobObject::Inline(b) => b,
        BlobObject::Chunked { total_size, chunks } => {
            let mut out = Vec::with_capacity(total_size as usize);
            for c in chunks {
                match store.get_model_object(&c.chunk_id) {
                    Ok(WotObject::Chunk(ch)) => out.extend_from_slice(&ch.data),
                    Err(StoreError::Purged(_)) => return Ok(None),
                    Ok(_) => return Ok(None),
                    Err(e) => return Err(DerivedError::Store(e)),
                }
            }
            out
        }
    };
    if raw.len() > MAX_TRIGRAM_BLOB_BYTES || raw.contains(&0) {
        return Ok(None);
    }
    Ok(String::from_utf8(raw).ok())
}

fn collect_utf8_tree_blobs(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, ObjectId>,
) -> Result<(), DerivedError> {
    let obj = match store.get_model_object(tree_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(()),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Ok(());
    };
    for e in tree.entries {
        let Ok(name) = std::str::from_utf8(&e.name) else {
            continue;
        };
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match (e.kind, e.id) {
            (EntryKind::Tree, EntryId::Wot(sub)) => {
                collect_utf8_tree_blobs(store, &sub, &full, out)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(bid)) => {
                out.insert(full, bid);
            }
            _ => {}
        }
    }
    Ok(())
}

fn load_utf8_tree_map(
    store: &dyn StoreBackend,
    tree_id: Option<&ObjectId>,
) -> Result<BTreeMap<String, (EntryKind, EntryId)>, DerivedError> {
    let Some(id) = tree_id else {
        return Ok(BTreeMap::new());
    };
    let obj = match store.get_model_object(id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(BTreeMap::new()),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Ok(BTreeMap::new());
    };
    let mut map = BTreeMap::new();
    for e in tree.entries {
        if let Ok(name) = String::from_utf8(e.name) {
            map.insert(name, (e.kind, e.id));
        }
    }
    Ok(map)
}

fn diff_tree_blobs(
    store: &dyn StoreBackend,
    old_tree: Option<&ObjectId>,
    new_tree: Option<&ObjectId>,
    prefix: &str,
    out: &mut BTreeMap<String, Option<ObjectId>>,
) -> Result<(), DerivedError> {
    if old_tree == new_tree {
        return Ok(());
    }
    let old_map = load_utf8_tree_map(store, old_tree)?;
    let new_map = load_utf8_tree_map(store, new_tree)?;

    let mut names: Vec<&String> = old_map.keys().chain(new_map.keys()).collect();
    names.sort();
    names.dedup();

    for name in names {
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let oe = old_map.get(name);
        let ne = new_map.get(name);
        if oe == ne {
            continue;
        }
        match (oe, ne) {
            (
                Some((EntryKind::Tree, EntryId::Wot(os))),
                Some((EntryKind::Tree, EntryId::Wot(ns))),
            ) => {
                diff_tree_blobs(store, Some(os), Some(ns), &full, out)?;
            }
            (Some((EntryKind::Tree, EntryId::Wot(os))), other_new) => {
                diff_tree_blobs(store, Some(os), None, &full, out)?;
                if let Some((EntryKind::File | EntryKind::Exec, EntryId::Wot(bid))) = other_new {
                    out.insert(full, Some(*bid));
                }
            }
            (other_old, Some((EntryKind::Tree, EntryId::Wot(ns)))) => {
                if let Some((EntryKind::File | EntryKind::Exec, _)) = other_old {
                    out.insert(full.clone(), None);
                }
                diff_tree_blobs(store, None, Some(ns), &full, out)?;
            }
            (_, Some((EntryKind::File | EntryKind::Exec, EntryId::Wot(bid)))) => {
                out.insert(full, Some(*bid));
            }
            (Some(_), _) => {
                out.insert(full, None);
            }
            (None, _) => {}
        }
    }
    Ok(())
}

// ── Shared `MainSeq` & `AtSelector` Helpers ─────────────────────────────────

/// Decoded 72-byte §20.1 `main_seq` record (`revision_bstr(32) | tree_bstr(32) | landed_ns_i64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainSeqRecord {
    pub main_seq: u64,
    pub revision_id: ObjectId,
    pub tree_id: ObjectId,
    pub landed_ns: i64,
}

/// Canonical shard hash (`0..63`) for `(repo, ref_name)`, delegating to `wot_store::shard_for_ref`.
#[must_use]
pub fn default_ref_shard(repo: &str, ref_name: &str) -> u8 {
    wot_store::shard_for_ref(repo, ref_name)
}

/// Build a §20.1 `main_seq` key (`shard_u8 | repo_len_u16_be | repo | main_seq_u64_be`).
#[must_use]
pub fn encode_main_seq_key(shard: u8, repo: &str, main_seq: u64) -> Vec<u8> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut key = Vec::with_capacity(1 + 2 + rb.len() + 8);
    key.push(shard & 63);
    key.extend_from_slice(&rlen.to_be_bytes());
    key.extend_from_slice(rb);
    key.extend_from_slice(&main_seq.to_be_bytes());
    key
}

/// Write a 72-byte `main_seq` entry into `KvPartition::MainSeq`.
pub fn put_main_seq_entry(
    store: &dyn StoreBackend,
    repo: &str,
    main_seq: u64,
    revision_id: &ObjectId,
    tree_id: &ObjectId,
    landed_ns: i64,
) -> Result<(), DerivedError> {
    let shard = default_ref_shard(repo, "main");
    let key = encode_main_seq_key(shard, repo, main_seq);
    let mut val = [0u8; 72];
    val[0..32].copy_from_slice(revision_id.as_bytes());
    val[32..64].copy_from_slice(tree_id.as_bytes());
    val[64..72].copy_from_slice(&landed_ns.to_be_bytes());
    store.kv_put(KvPartition::MainSeq, &key, &val)?;
    Ok(())
}

fn decode_main_seq_record(main_seq: u64, bytes: &[u8]) -> Result<MainSeqRecord, DerivedError> {
    if bytes.len() != 72 {
        return Err(DerivedError::CorruptData(format!(
            "expected 72-byte MainSeq value, got {}",
            bytes.len()
        )));
    }
    Ok(MainSeqRecord {
        main_seq,
        revision_id: ObjectId::from_slice(&bytes[0..32]).expect("32 bytes"),
        tree_id: ObjectId::from_slice(&bytes[32..64]).expect("32 bytes"),
        landed_ns: i64::from_be_bytes(bytes[64..72].try_into().expect("8 bytes")),
    })
}

/// Look up `(repo, main_seq)` across any shard (`0..64`) in `KvPartition::MainSeq`.
pub fn lookup_main_seq(
    store: &dyn StoreBackend,
    repo: &str,
    main_seq: u64,
) -> Result<Option<MainSeqRecord>, DerivedError> {
    let preferred = default_ref_shard(repo, "main");
    if let Some(val) = store.kv_get(
        KvPartition::MainSeq,
        &encode_main_seq_key(preferred, repo, main_seq),
    )? {
        return Ok(Some(decode_main_seq_record(main_seq, &val)?));
    }
    for shard in 0..64u8 {
        if shard == preferred {
            continue;
        }
        if let Some(val) = store.kv_get(
            KvPartition::MainSeq,
            &encode_main_seq_key(shard, repo, main_seq),
        )? {
            return Ok(Some(decode_main_seq_record(main_seq, &val)?));
        }
    }
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut unsharded = Vec::with_capacity(2 + rb.len() + 8);
    unsharded.extend_from_slice(&rlen.to_be_bytes());
    unsharded.extend_from_slice(rb);
    unsharded.extend_from_slice(&main_seq.to_be_bytes());
    if let Some(val) = store.kv_get(KvPartition::MainSeq, &unsharded)? {
        return Ok(Some(decode_main_seq_record(main_seq, &val)?));
    }
    Ok(None)
}

/// Scan all `MainSeqRecord` entries for `repo` across all 64 shards.
pub fn scan_repo_main_seqs(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<BTreeMap<u64, MainSeqRecord>, DerivedError> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut out = BTreeMap::new();
    for shard in 0..64u8 {
        let mut prefix = Vec::with_capacity(1 + 2 + rb.len());
        prefix.push(shard);
        prefix.extend_from_slice(&rlen.to_be_bytes());
        prefix.extend_from_slice(rb);
        for (k, v) in store.kv_prefix_scan(KvPartition::MainSeq, &prefix)? {
            if k.len() == prefix.len() + 8 && v.len() == 72 {
                let seq = u64::from_be_bytes(k[prefix.len()..].try_into().expect("8 bytes"));
                out.insert(seq, decode_main_seq_record(seq, &v)?);
            }
        }
    }
    Ok(out)
}

/// Dirty workspace overlay entry from `KvPartition::WsRec` key `5` (evaluated strictly in memory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsOverlayFile {
    /// File or executable entry backed by an existing non-purged CAS `ObjectId`.
    Blob { kind: EntryKind, blob_id: ObjectId },
    /// File or executable entry holding uncommitted inline bytes.
    Inline { kind: EntryKind, bytes: Vec<u8> },
}

/// Resolved base revision (`None` for `main@0` or `ws` with `base_rev == ObjectId::ZERO`)
/// plus any uncommitted `WsRec` key `5` dirty overlays (`path -> Some(WsOverlayFile)` or `None` tombstone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAtOverlay {
    pub base_rev: Option<ObjectId>,
    pub overlay: BTreeMap<String, Option<WsOverlayFile>>,
}

/// Resolve an `AtSelector` alongside uncommitted `WsRec` key `5` dirty overlays without writing to `store`.
pub fn resolve_at_with_overlay(
    store: &dyn StoreBackend,
    repo: &str,
    at: &AtSelector,
) -> Result<ResolvedAtOverlay, DerivedError> {
    match at {
        AtSelector::Main(0) => Ok(ResolvedAtOverlay {
            base_rev: None,
            overlay: BTreeMap::new(),
        }),
        AtSelector::Main(seq) => {
            let rev = lookup_main_seq(store, repo, *seq)?
                .map(|e| e.revision_id)
                .ok_or_else(|| DerivedError::NotFound(format!("main@{seq}")))?;
            Ok(ResolvedAtOverlay {
                base_rev: Some(rev),
                overlay: BTreeMap::new(),
            })
        }
        AtSelector::MainTip => {
            let rev = scan_repo_main_seqs(store, repo)?
                .values()
                .next_back()
                .map(|e| e.revision_id)
                .ok_or_else(|| DerivedError::NotFound("main@tip".to_owned()))?;
            Ok(ResolvedAtOverlay {
                base_rev: Some(rev),
                overlay: BTreeMap::new(),
            })
        }
        AtSelector::Rev(rev_id) => Ok(ResolvedAtOverlay {
            base_rev: Some(*rev_id),
            overlay: BTreeMap::new(),
        }),
        AtSelector::Change(uuid) => {
            let rev = resolve_change_bytes(store, repo, uuid.as_bytes(), &at.to_string())?;
            Ok(ResolvedAtOverlay {
                base_rev: Some(rev),
                overlay: BTreeMap::new(),
            })
        }
        AtSelector::KToZ(prefix) => {
            let cid = resolve_k_to_z_prefix_in_store(store, repo, prefix)?;
            let rev = resolve_change_bytes(store, repo, cid.as_bytes(), &at.to_string())?;
            Ok(ResolvedAtOverlay {
                base_rev: Some(rev),
                overlay: BTreeMap::new(),
            })
        }
        AtSelector::Ws(ws_id) => {
            let Some(bytes) = store.kv_get(KvPartition::WsRec, ws_id.as_bytes())? else {
                return Err(DerivedError::NotFound(format!("ws:{ws_id}")));
            };
            let val = CborValue::decode(&bytes)?;
            let mut r = IntMapReader::from_value(&val)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            if let Some(repo_val) = r.take_opt(0) {
                match repo_val {
                    CborValue::Text(ws_repo) if ws_repo == repo => {}
                    CborValue::Text(_) => {
                        return Err(DerivedError::NotFound(format!(
                            "workspace `{ws_id}` belongs to another repository"
                        )));
                    }
                    _ => {
                        return Err(DerivedError::CorruptData(
                            "ws_rec repo_id must be text".to_owned(),
                        ));
                    }
                }
            }
            let _ = r.take_opt(1);
            let _ = r.take_opt(2);
            let base = match r.take_req(3).map_err(DerivedError::CorruptData)? {
                CborValue::Bytes(b) => {
                    ObjectId::from_slice(b).map_err(|e| DerivedError::CorruptData(e.to_string()))?
                }
                _ => {
                    return Err(DerivedError::CorruptData(
                        "ws_rec base_rev must be 32-byte bstr".to_owned(),
                    ));
                }
            };
            let _ = r.take_opt(4);
            let mut overlay = BTreeMap::new();
            if let Some(CborValue::Map(entries)) = r.take_opt(5) {
                for (k, v) in entries {
                    let CborValue::Text(raw_path) = k else {
                        continue;
                    };
                    let norm_path = wot_model::validate_strict_api_path(raw_path, false)
                        .map_err(|e| DerivedError::CorruptData(e.to_string()))?;
                    let mut er = IntMapReader::from_value(v)
                        .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
                    let kind_u8 = er
                        .take_req(0)
                        .map_err(DerivedError::CorruptData)?
                        .as_u8()?;
                    let payload_opt = er.take_opt(1);
                    match (kind_u8, payload_opt) {
                        (0 | 1, Some(CborValue::Bytes(b))) => {
                            let ek = if kind_u8 == 1 {
                                EntryKind::Exec
                            } else {
                                EntryKind::File
                            };
                            if b.len() == 32
                                && let Ok(oid) = ObjectId::from_slice(b)
                            {
                                if store.is_purged(&oid)? {
                                    overlay.insert(norm_path, None);
                                } else if store.has_obj(&oid)? {
                                    overlay.insert(
                                        norm_path,
                                        Some(WsOverlayFile::Blob {
                                            kind: ek,
                                            blob_id: oid,
                                        }),
                                    );
                                } else {
                                    overlay.insert(
                                        norm_path,
                                        Some(WsOverlayFile::Inline {
                                            kind: ek,
                                            bytes: b.clone(),
                                        }),
                                    );
                                }
                            } else {
                                overlay.insert(
                                    norm_path,
                                    Some(WsOverlayFile::Inline {
                                        kind: ek,
                                        bytes: b.clone(),
                                    }),
                                );
                            }
                        }
                        (0 | 1, Some(CborValue::Text(t))) => {
                            let ek = if kind_u8 == 1 {
                                EntryKind::Exec
                            } else {
                                EntryKind::File
                            };
                            overlay.insert(
                                norm_path,
                                Some(WsOverlayFile::Inline {
                                    kind: ek,
                                    bytes: t.as_bytes().to_vec(),
                                }),
                            );
                        }
                        _ => {
                            overlay.insert(norm_path, None);
                        }
                    }
                }
            }
            Ok(ResolvedAtOverlay {
                base_rev: (base != ObjectId::ZERO).then_some(base),
                overlay,
            })
        }
    }
}

/// Resolve an `AtSelector` (`main@<u64>`, `rev:<blake3>`, `change:<uuid>`, `k_to_z:<prefix>`, `ws:<ws_id>`)
/// to its backing `Revision` `ObjectId`.
pub fn resolve_at_to_revision(
    store: &dyn StoreBackend,
    repo: &str,
    at: &AtSelector,
) -> Result<ObjectId, DerivedError> {
    match at {
        AtSelector::Main(seq) => lookup_main_seq(store, repo, *seq)?
            .map(|e| e.revision_id)
            .ok_or_else(|| DerivedError::NotFound(format!("main@{seq}"))),
        AtSelector::MainTip => scan_repo_main_seqs(store, repo)?
            .values()
            .next_back()
            .map(|e| e.revision_id)
            .ok_or_else(|| DerivedError::NotFound("main@tip".to_owned())),
        AtSelector::Rev(rev_id) => Ok(*rev_id),
        AtSelector::Change(uuid) => resolve_change_bytes(store, repo, uuid.as_bytes(), &at.to_string()),
        AtSelector::KToZ(prefix) => {
            let cid = resolve_k_to_z_prefix_in_store(store, repo, prefix)?;
            resolve_change_bytes(store, repo, cid.as_bytes(), &at.to_string())
        }
        AtSelector::Ws(ws_id) => {
            let Some(bytes) = store.kv_get(KvPartition::WsRec, ws_id.as_bytes())? else {
                return Err(DerivedError::NotFound(format!("ws:{ws_id}")));
            };
            let val = CborValue::decode(&bytes)?;
            let mut r = IntMapReader::from_value(&val)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            if let Some(repo_val) = r.take_opt(0) {
                match repo_val {
                    CborValue::Text(ws_repo) if ws_repo == repo => {}
                    CborValue::Text(_) => {
                        return Err(DerivedError::NotFound(format!(
                            "workspace `{ws_id}` belongs to another repository"
                        )));
                    }
                    _ => {
                        return Err(DerivedError::CorruptData(
                            "ws_rec repo_id must be text".to_owned(),
                        ));
                    }
                }
            }
            let _ = r.take_opt(1);
            let _ = r.take_opt(2);
            match r.take_req(3).map_err(DerivedError::CorruptData)? {
                CborValue::Bytes(b) => {
                    ObjectId::from_slice(b).map_err(|e| DerivedError::CorruptData(e.to_string()))
                }
                _ => Err(DerivedError::CorruptData(
                    "ws_rec base_rev must be 32-byte bstr".to_owned(),
                )),
            }
        }
    }
}

fn resolve_change_bytes(
    store: &dyn StoreBackend,
    repo: &str,
    cid_bytes: &[u8; 16],
    label: &str,
) -> Result<ObjectId, DerivedError> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    for shard in 0..64u8 {
        let mut key = Vec::with_capacity(1 + 2 + rb.len() + 16);
        key.push(shard);
        key.extend_from_slice(&rlen.to_be_bytes());
        key.extend_from_slice(rb);
        key.extend_from_slice(cid_bytes);
        if let Some(val) = store.kv_get(KvPartition::ChangeMeta, &key)? {
            let cbor = CborValue::decode(&val)?;
            let mut r = IntMapReader::from_value(&cbor)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            if let Ok(CborValue::Array(revs)) = r.take_req(0)
                && let Some(CborValue::Bytes(last)) = revs.last()
            {
                return ObjectId::from_slice(last)
                    .map_err(|e| DerivedError::CorruptData(e.to_string()));
            }
        }
    }
    Err(DerivedError::NotFound(label.to_owned()))
}

fn resolve_k_to_z_prefix_in_store(
    store: &dyn StoreBackend,
    repo: &str,
    prefix_str: &str,
) -> Result<ChangeId, DerivedError> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut all_ids = Vec::new();
    let mut open_ids = Vec::new();

    for shard in 0..64u8 {
        let mut prefix = Vec::with_capacity(1 + 2 + rb.len());
        prefix.push(shard);
        prefix.extend_from_slice(&rlen.to_be_bytes());
        prefix.extend_from_slice(rb);
        for (k, v) in store.kv_prefix_scan(KvPartition::ChangeMeta, &prefix)? {
            if k.len() == prefix.len() + 16 {
                let cid = ChangeId::from_slice(&k[prefix.len()..])
                    .map_err(|e| DerivedError::CorruptData(e.to_string()))?;
                all_ids.push(cid);
                if let Ok(cbor) = CborValue::decode(&v)
                    && let Ok(mut r) = IntMapReader::from_value(&cbor)
                    && let Ok(st) = r.take_req(5)
                    && matches!(st.as_u8(), Ok(0 | 1 | 4))
                {
                    open_ids.push(cid);
                }
            }
        }
    }

    let open_idx = OpenChangeIndex::from_ids(open_ids);
    let all_idx = OpenChangeIndex::from_ids(all_ids);
    match wot_model::resolve_k_to_z_prefix(prefix_str, &open_idx, &all_idx) {
        Ok(cid) => Ok(cid),
        Err(PrefixResolveError::Ambiguous { prefix, candidates }) => {
            Err(DerivedError::AmbiguousPrefix {
                prefix,
                candidates: candidates.into_iter().map(|c| c.to_k_to_z()).collect(),
            })
        }
        Err(e) => Err(DerivedError::NotFound(format!("k_to_z:{prefix_str} ({e})"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_key_encoding_matches_section_20_1() {
        let key = derived_key("wot", DERIVED_KIND_SEQ, b"seq");
        assert_eq!(key, vec![0x00, 0x03, b'w', b'o', b't', 255, b's', b'e', b'q']);

        let pg_key = pkg_graph_key("wot");
        assert_eq!(pg_key, vec![0x00, 0x03, b'w', b'o', b't', 4, b'g']);

        let ow_key = owners_map_key("wot");
        assert_eq!(ow_key, vec![0x00, 0x03, b'w', b'o', b't', 5, b'o']);
    }

    #[test]
    fn derived_cbor_records_roundtrip_deterministically() {
        let id1 = ObjectId::hash_bytes(b"r1");
        let id2 = ObjectId::hash_bytes(b"r2");
        let anc = AncestryRecord {
            generation: 42,
            parents: vec![id1],
            first_parent_skips: vec![id1, id2],
            main_seq: Some(42),
            nearest_merge_ancestor: Some(id2),
        };
        let anc_bytes = anc.to_cbor_bytes().unwrap();
        assert_eq!(AncestryRecord::from_cbor_bytes(&anc_bytes).unwrap(), anc);

        let om = OwnersMap::default();
        let om_bytes = om.to_cbor_bytes().unwrap();
        assert_eq!(OwnersMap::from_cbor_bytes(&om_bytes).unwrap(), om);

        let pg = PackageGraph::default();
        let pg_bytes = pg.to_cbor_bytes().unwrap();
        assert_eq!(PackageGraph::from_cbor_bytes(&pg_bytes).unwrap(), pg);

        let scip = ScipRevIndex::default();
        let scip_bytes = scip.to_cbor_bytes().unwrap();
        assert_eq!(ScipRevIndex::from_cbor_bytes(&scip_bytes).unwrap(), scip);
    }
}
