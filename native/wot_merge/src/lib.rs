//! Project Wot 3-way line and tree merge, `Revision.predecessors` ancestor discovery,
//! viewpoint-neutral `ConflictObject` origin labels, jj-style conflict markers,
//! `.wot-conflict.<name>` sidecars, and conflict resolution (§4.2, §8.1, §8.3, §17 Q1, §22.2).

pub mod conflict;
pub mod three_way;

pub use conflict::{
    CONFLICT_SIDECAR_PREFIX, RenderedConflict, ResolveChoice, ResolvedEntry, SidecarConflictKind,
    ViewerContext, ViewerKind, conflict_sidecar_filename, format_conflict_side_label,
    has_unresolved_conflict_markers, render_conflict, resolve_conflict, resolve_conflict_in_tree,
    resolve_conflict_object,
};
pub use three_way::{
    MergeBaseSpec, MergeContext, MergeError, MergeHunk, MergedConflictRecord, RevisionOrTree,
    SideOrigin, TextMergeOutcome, TreeMergeResult, compute_changed_entries, compute_entry_size,
    find_common_base, is_binary_bytes, load_conflict, load_revision, load_tree, read_blob_bytes,
    split_lines_bytes, three_way_merge_text, three_way_merge_trees, tree_total_size,
    write_blob_bytes,
};
