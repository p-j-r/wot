//! Wot trigram code search (`wot_search`):
//! - 3-byte sliding-window trigram indexer for valid UTF-8 blobs `<= 1 MiB` containing no `0x00` bytes (§22.2 item 7)
//! - Checkpoint persistence at `main@C` (every 100 landings) in `KvPartition::Derived` (`kind = 3`)
//! - Incremental `main@C+1..tip` deltas + live in-memory pending-change / workspace overlays
//! - Regex-confirmed candidate evaluation with historical `main@N < C` tree-scan fallback
//! - Strict pre-ranking, pre-counting, pre-truncation ACL enforcement (§6, §24.2)

pub mod delta;
pub mod query;
pub mod trigram;

pub use delta::{
    CandidateBlobSource, DeltaUpsert, OverlayDelta, OverlayFileState, PersistedTrigramDelta,
    build_landing_delta, build_landing_delta_from_diff, delta_key, diff_trees_for_search,
    index_main_landing, index_main_seq, merge_deltas_and_overlay, read_persisted_deltas_range,
    stage_landing_trigram_step, stage_landing_trigram_with_diff,
};
pub use query::{
    AclEvaluator, AclPathRule, AclRules, DEFAULT_SEARCH_DEADLINE, MAX_LINE_TEXT_BYTES,
    MAX_REGEX_DFA_BYTES, MAX_REGEX_SIZE_BYTES, MAX_SEARCH_LIMIT, MainSeqEntry, SearchHit,
    SearchOutput, SearchPrincipal, default_ref_shard, encode_main_seq_key, encode_main_seq_value,
    lookup_main_seq, naive_tree_scan_search, put_main_seq_entry, search, search_bounded,
    search_with_options,
};
pub use trigram::{
    CHECKPOINT_INTERVAL, CheckpointDoc, CheckpointMeta, DERIVED_KIND_TRIGRAM,
    MAX_INDEXABLE_BLOB_BYTES, MAX_RETAINED_CHECKPOINTS, SUBKEY_CHECKPOINT_HISTORY_PREFIX,
    SUBKEY_CHECKPOINT_META, SUBKEY_DELTA_PREFIX, SUBKEY_DOCTABLE_PREFIX, SUBKEY_POSTINGS_PREFIX,
    SearchError, TrigramQuery, as_indexable_utf8, build_derived_key, checkpoint_history_key,
    collect_tree_file_blobs, decode_posting_list, doc_table_key, encode_posting_list,
    extract_trigram_query, extract_trigrams, load_searchable_blob, pack_trigrams, posting_key,
    purge_trigram_blob, read_all_checkpoint_docs, read_checkpoint_doc, read_checkpoint_meta,
    read_posting_list, read_retained_checkpoint_history, stage_checkpoint, trigram_key,
    unpack_trigrams, write_checkpoint,
};
