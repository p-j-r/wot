//! Deterministic 3-way text and tree merge (`three_way.rs`, §4.2, §17 Q1, §22.2 item 1).
//!
//! Uses `similar::TextDiff` (Histogram diff with indent heuristics on UTF-8 text and
//! slice diff fallback on non-UTF-8 non-binary text), traverses `Revision.parents` and
//! `Revision.predecessors` to find the true lowest common ancestor across moves/amends,
//! flattens nested `ConflictObject`s algebraically, handles exact and similarity renames,
//! mode changes, binary blobs, symlinks, gitlinks, and computes `Revision.changed`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Range;

use similar::{Algorithm, DiffOp, TextDiff};
use thiserror::Error;
use wot_model::{
    BlobObject, ChangeId, ChangedEntry, ChangedOp, ConflictObject, ConflictRole, ConflictSide,
    EntryId, EntryKind, FastCdcError, ObjectError, ObjectTag, RevisionObject, TreeEntry,
    TreeObject, WotObject, chunk_blob_bytes,
};
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::{StoreBackend, StoreError};

/// Errors produced during 3-way merge, conflict rendering, or conflict resolution.
#[derive(Debug, Error)]
pub enum MergeError {
    /// Underlying storage error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Underlying data model validation or encoding error.
    #[error("model error: {0}")]
    Model(#[from] ObjectError),

    /// Underlying FastCDC blob chunking error.
    #[error("blob chunking error: {0}")]
    FastCdc(#[from] FastCdcError),

    /// Referenced object had a different tag than expected.
    #[error("expected {expected} object at {id}, found tag {actual:?}")]
    UnexpectedObjectTag {
        id: ObjectId,
        expected: &'static str,
        actual: ObjectTag,
    },

    /// Requested path was not found in the target tree.
    #[error("path `{0}` not found in tree")]
    PathNotFound(String),

    /// Requested conflict resolution target path is not a `Conflict` entry.
    #[error("path `{path}` is not conflicted (found {actual_kind:?})")]
    NotAConflict { path: String, actual_kind: EntryKind },

    /// Shorthand resolution choice (`--keep-mine`, `--keep-incoming`, `--keep-base`) used on a
    /// multi-sided conflict with `> 2` non-base sides (or `> 1` base sides for `--keep-base`).
    #[error(
        "conflict has {non_base_sides} active sides and {base_sides} base sides; specify an explicit side index or resolved content"
    )]
    TooManyConflictSides {
        non_base_sides: usize,
        base_sides: usize,
    },

    /// Explicit side index was out of range.
    #[error("conflict side index {index} out of range (len {len})")]
    ConflictSideIndexOutOfBounds { index: usize, len: usize },

    /// Invalid repository-relative path.
    #[error("invalid repository path `{0}`")]
    InvalidPath(String),
}

impl MergeError {
    /// Map this error to a §21.2 `WireErrorCode`.
    #[must_use]
    pub fn wire_error_code(&self) -> WireErrorCode {
        match self {
            Self::Store(e) => e.wire_error_code(),
            Self::Model(_) | Self::InvalidPath(_) => WireErrorCode::PathInvalid,
            Self::FastCdc(_) => WireErrorCode::SizeLimitExceeded,
            Self::UnexpectedObjectTag { .. } => WireErrorCode::MissingObject,
            Self::PathNotFound(_) | Self::NotAConflict { .. } => WireErrorCode::NotFound,
            Self::TooManyConflictSides { .. } | Self::ConflictSideIndexOutOfBounds { .. } => {
                WireErrorCode::ExactMatchAmbiguous
            }
        }
    }
}

// ── Binary / Blob / Tree Store Helpers ──────────────────────────────────────

/// Return `true` if `bytes` contains a `0x00` (`NUL`) byte (treated as binary, §22.2).
#[inline]
#[must_use]
pub fn is_binary_bytes(bytes: &[u8]) -> bool {
    bytes.contains(&0)
}

/// Read the full uncompressed byte payload of a `Blob` (`Inline` or FastCDC `Chunked`).
pub fn read_blob_bytes(store: &dyn StoreBackend, id: &ObjectId) -> Result<Vec<u8>, MergeError> {
    match store.get_model_object(id)? {
        WotObject::Blob(BlobObject::Inline(data)) => Ok(data),
        WotObject::Blob(BlobObject::Chunked { total_size, chunks }) => {
            let cap = usize::try_from(total_size).unwrap_or(0);
            let mut out = Vec::with_capacity(cap);
            for c_ref in &chunks {
                match store.get_model_object(&c_ref.chunk_id)? {
                    WotObject::Chunk(chunk) => out.extend_from_slice(&chunk.data),
                    other => {
                        return Err(MergeError::UnexpectedObjectTag {
                            id: c_ref.chunk_id,
                            expected: "Chunk",
                            actual: other.tag(),
                        });
                    }
                }
            }
            Ok(out)
        }
        other => Err(MergeError::UnexpectedObjectTag {
            id: *id,
            expected: "Blob",
            actual: other.tag(),
        }),
    }
}

/// Store raw bytes as a `Blob` (`Inline` `<= 4 MiB`, FastCDC `Chunked` `> 4 MiB`),
/// returning `(blob_object_id, byte_len)`.
pub fn write_blob_bytes(
    store: &dyn StoreBackend,
    data: &[u8],
) -> Result<(ObjectId, u64), MergeError> {
    let chunked = chunk_blob_bytes(data)?;
    for chunk in chunked.chunks {
        store.put_model_object(&WotObject::Chunk(chunk))?;
    }
    let id = store.put_model_object(&WotObject::Blob(chunked.blob))?;
    Ok((id, data.len() as u64))
}

/// Fetch and decode a `TreeObject` from `store`.
pub fn load_tree(store: &dyn StoreBackend, id: &ObjectId) -> Result<TreeObject, MergeError> {
    match store.get_model_object(id)? {
        WotObject::Tree(t) => Ok(t),
        other => Err(MergeError::UnexpectedObjectTag {
            id: *id,
            expected: "Tree",
            actual: other.tag(),
        }),
    }
}

/// Fetch and decode a `RevisionObject` from `store`.
pub fn load_revision(
    store: &dyn StoreBackend,
    id: &ObjectId,
) -> Result<RevisionObject, MergeError> {
    match store.get_model_object(id)? {
        WotObject::Revision(r) => Ok(r),
        other => Err(MergeError::UnexpectedObjectTag {
            id: *id,
            expected: "Revision",
            actual: other.tag(),
        }),
    }
}

/// Fetch and decode a `ConflictObject` from `store`.
pub fn load_conflict(
    store: &dyn StoreBackend,
    id: &ObjectId,
) -> Result<ConflictObject, MergeError> {
    match store.get_model_object(id)? {
        WotObject::Conflict(c) => Ok(c),
        other => Err(MergeError::UnexpectedObjectTag {
            id: *id,
            expected: "Conflict",
            actual: other.tag(),
        }),
    }
}

/// Compute the §4.2 aggregate byte size of a `TreeObject`.
#[must_use]
pub fn tree_total_size(tree: &TreeObject) -> u64 {
    tree.entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size))
}

// ── 3-Way Line Text Merge (`similar::TextDiff`) ─────────────────────────────

/// One resolved or conflicted region in a 3-way text merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeHunk {
    /// Non-conflicting merged byte span.
    Clean(Vec<u8>),
    /// Conflicting region keeping the viewpoint-neutral `base`, `rebased`, and `onto` spans.
    Conflict {
        base: Vec<u8>,
        rebased: Vec<u8>,
        onto: Vec<u8>,
    },
}

/// Outcome of `three_way_merge_text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextMergeOutcome {
    /// Cleanly merged bytes with zero conflicts.
    Clean(Vec<u8>),
    /// Structured hunks containing at least one `MergeHunk::Conflict`.
    Conflicted { hunks: Vec<MergeHunk> },
}

impl TextMergeOutcome {
    /// True if any hunk conflicted.
    #[must_use]
    pub fn is_conflicted(&self) -> bool {
        matches!(self, Self::Conflicted { .. })
    }
}

#[derive(Debug, Clone)]
struct SideEdit {
    base: Range<usize>,
    side: Range<usize>,
}

/// Split a byte slice into lines, keeping trailing `\n` attached to each line.
#[must_use]
pub fn split_lines_bytes(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            out.push(&bytes[start..=i]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}

fn capture_line_edits(base_lines: &[&[u8]], side_lines: &[&[u8]]) -> Vec<SideEdit> {
    let base_strs: Option<Vec<&str>> = base_lines
        .iter()
        .map(|l| std::str::from_utf8(l).ok())
        .collect();
    let side_strs: Option<Vec<&str>> = side_lines
        .iter()
        .map(|l| std::str::from_utf8(l).ok())
        .collect();

    let ops: Vec<DiffOp> = if let (Some(b_str), Some(s_str)) = (base_strs, side_strs) {
        TextDiff::configure()
            .algorithm(Algorithm::Histogram)
            .diff_slices(&b_str, &s_str)
            .ops()
            .to_vec()
    } else {
        similar::capture_diff_slices(Algorithm::Histogram, base_lines, side_lines)
    };

    let mut edits: Vec<SideEdit> = Vec::new();
    for op in ops {
        if matches!(op, DiffOp::Equal { .. }) {
            continue;
        }
        let edit = SideEdit {
            base: op.old_range(),
            side: op.new_range(),
        };
        if let Some(prev) = edits.last_mut()
            && prev.base.end == edit.base.start
            && prev.side.end == edit.side.start
        {
            prev.base.end = edit.base.end;
            prev.side.end = edit.side.end;
            continue;
        }
        edits.push(edit);
    }
    edits
}

#[inline]
fn edits_overlap(a: &SideEdit, b: &SideEdit) -> bool {
    if !a.base.is_empty() && !b.base.is_empty() {
        a.base.start < b.base.end && b.base.start < a.base.end
    } else {
        a.base.start <= b.base.end && b.base.start <= a.base.end
    }
}

#[inline]
fn overlaps_cluster(
    edit: &SideEdit,
    cluster_start: usize,
    cluster_end: usize,
    touch_end: bool,
) -> bool {
    if cluster_start == cluster_end || edit.base.is_empty() || touch_end {
        edit.base.start <= cluster_end && cluster_start <= edit.base.end
    } else {
        edit.base.start < cluster_end && cluster_start < edit.base.end
    }
}

#[inline]
fn edit_is_before(a: &SideEdit, b: &SideEdit) -> bool {
    if a.base.end != b.base.start {
        a.base.start < b.base.start
    } else {
        true
    }
}

fn first_edit_at_or_after(edits: &[SideEdit], position: usize) -> usize {
    edits.partition_point(|edit| edit.base.start < position)
}

fn map_boundary(edits: &[SideEdit], index: usize, position: usize) -> usize {
    match index.checked_sub(1).map(|idx| &edits[idx]) {
        None => position,
        Some(edit) if position < edit.base.end => edit.side.start,
        Some(edit) => edit.side.end + (position - edit.base.end),
    }
}

fn boundary_before(edits: &[SideEdit], position: usize) -> usize {
    map_boundary(edits, first_edit_at_or_after(edits, position), position)
}

fn boundary_after_insertions(edits: &[SideEdit], position: usize) -> usize {
    let index = first_edit_at_or_after(edits, position);
    let mapped = map_boundary(edits, index, position);
    match edits.get(index) {
        Some(edit) if edit.base.is_empty() && edit.base.start == position => {
            mapped.max(edit.side.end)
        }
        _ => mapped,
    }
}

fn cluster_side_range(
    edits: &[SideEdit],
    selected: Range<usize>,
    base_range: Range<usize>,
) -> Range<usize> {
    if !base_range.is_empty() {
        return boundary_before(edits, base_range.start)
            ..boundary_after_insertions(edits, base_range.end);
    }
    let slice = &edits[selected];
    slice
        .first()
        .zip(slice.last())
        .map(|(first, last)| first.side.start..last.side.end)
        .unwrap_or_else(|| {
            let pos = boundary_before(edits, base_range.start);
            pos..pos
        })
}

fn concat_lines(lines: &[&[u8]]) -> Vec<u8> {
    let cap: usize = lines.iter().map(|l| l.len()).sum();
    let mut out = Vec::with_capacity(cap);
    for l in lines {
        out.extend_from_slice(l);
    }
    out
}

fn push_clean_bytes(hunks: &mut Vec<MergeHunk>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    if let Some(MergeHunk::Clean(existing)) = hunks.last_mut() {
        existing.extend_from_slice(bytes);
    } else {
        hunks.push(MergeHunk::Clean(bytes.to_vec()));
    }
}

fn push_clean_lines(hunks: &mut Vec<MergeHunk>, lines: &[&[u8]]) {
    for line in lines {
        push_clean_bytes(hunks, line);
    }
}

/// Deterministic 3-way line merge built on `similar::TextDiff`.
///
/// - Non-overlapping edits on `rebased` and `onto` combine cleanly.
/// - Identical simultaneous edits or insertions converge cleanly.
/// - Binary inputs (containing `0x00`) that differ on both sides return a single whole-file
///   `MergeHunk::Conflict` rather than corrupting binary bytes.
#[must_use]
pub fn three_way_merge_text(base: &[u8], rebased: &[u8], onto: &[u8]) -> TextMergeOutcome {
    if rebased == onto {
        return TextMergeOutcome::Clean(rebased.to_vec());
    }
    if base == rebased {
        return TextMergeOutcome::Clean(onto.to_vec());
    }
    if base == onto {
        return TextMergeOutcome::Clean(rebased.to_vec());
    }
    if is_binary_bytes(base) || is_binary_bytes(rebased) || is_binary_bytes(onto) {
        return TextMergeOutcome::Conflicted {
            hunks: vec![MergeHunk::Conflict {
                base: base.to_vec(),
                rebased: rebased.to_vec(),
                onto: onto.to_vec(),
            }],
        };
    }

    let base_lines = split_lines_bytes(base);
    let rebased_lines = split_lines_bytes(rebased);
    let onto_lines = split_lines_bytes(onto);

    let r_edits = capture_line_edits(&base_lines, &rebased_lines);
    let o_edits = capture_line_edits(&base_lines, &onto_lines);

    let mut hunks: Vec<MergeHunk> = Vec::new();
    let mut has_conflict = false;
    let mut r_idx = 0usize;
    let mut o_idx = 0usize;
    let mut base_cursor = 0usize;

    while r_idx < r_edits.len() || o_idx < o_edits.len() {
        match (r_edits.get(r_idx), o_edits.get(o_idx)) {
            (Some(re), Some(oe)) if edits_overlap(re, oe) => {
                let pre_end = re.base.start.min(oe.base.start);
                if base_cursor < pre_end {
                    push_clean_lines(&mut hunks, &base_lines[base_cursor..pre_end]);
                }

                let r_begin = r_idx;
                let o_begin = o_idx;
                let mut cluster_start = pre_end;
                let mut cluster_end = re.base.end.max(oe.base.end);
                let mut touch_end = (re.base.is_empty() && re.base.end == cluster_end)
                    || (oe.base.is_empty() && oe.base.end == cluster_end);
                r_idx += 1;
                o_idx += 1;

                loop {
                    let mut grown = false;
                    if let Some(next_r) = r_edits
                        .get(r_idx)
                        .filter(|e| overlaps_cluster(e, cluster_start, cluster_end, touch_end))
                    {
                        cluster_start = cluster_start.min(next_r.base.start);
                        if next_r.base.end > cluster_end {
                            cluster_end = next_r.base.end;
                            touch_end = false;
                        }
                        if next_r.base.is_empty() && next_r.base.end == cluster_end {
                            touch_end = true;
                        }
                        r_idx += 1;
                        grown = true;
                    }
                    if let Some(next_o) = o_edits
                        .get(o_idx)
                        .filter(|e| overlaps_cluster(e, cluster_start, cluster_end, touch_end))
                    {
                        cluster_start = cluster_start.min(next_o.base.start);
                        if next_o.base.end > cluster_end {
                            cluster_end = next_o.base.end;
                            touch_end = false;
                        }
                        if next_o.base.is_empty() && next_o.base.end == cluster_end {
                            touch_end = true;
                        }
                        o_idx += 1;
                        grown = true;
                    }
                    if !grown {
                        break;
                    }
                }

                let b_range = cluster_start..cluster_end;
                let r_range = cluster_side_range(&r_edits, r_begin..r_idx, b_range.clone());
                let o_range = cluster_side_range(&o_edits, o_begin..o_idx, b_range.clone());

                let mut b_slice = &base_lines[b_range.clone()];
                let mut r_slice = &rebased_lines[r_range];
                let mut o_slice = &onto_lines[o_range];

                if r_slice == o_slice {
                    push_clean_lines(&mut hunks, r_slice);
                } else if r_slice == b_slice {
                    push_clean_lines(&mut hunks, o_slice);
                } else if o_slice == b_slice {
                    push_clean_lines(&mut hunks, r_slice);
                } else {
                    // Trim unchanged prefix/suffix lines where all 3 sides match so conflict
                    // hunks stay minimal.
                    while !b_slice.is_empty()
                        && !r_slice.is_empty()
                        && !o_slice.is_empty()
                        && b_slice[0] == r_slice[0]
                        && b_slice[0] == o_slice[0]
                    {
                        push_clean_bytes(&mut hunks, b_slice[0]);
                        b_slice = &b_slice[1..];
                        r_slice = &r_slice[1..];
                        o_slice = &o_slice[1..];
                    }
                    let mut trailing_clean: Vec<&[u8]> = Vec::new();
                    while !b_slice.is_empty()
                        && !r_slice.is_empty()
                        && !o_slice.is_empty()
                        && b_slice.last() == r_slice.last()
                        && b_slice.last() == o_slice.last()
                    {
                        trailing_clean.push(b_slice[b_slice.len() - 1]);
                        b_slice = &b_slice[..b_slice.len() - 1];
                        r_slice = &r_slice[..r_slice.len() - 1];
                        o_slice = &o_slice[..o_slice.len() - 1];
                    }

                    if r_slice == o_slice {
                        push_clean_lines(&mut hunks, r_slice);
                    } else {
                        has_conflict = true;
                        hunks.push(MergeHunk::Conflict {
                            base: concat_lines(b_slice),
                            rebased: concat_lines(r_slice),
                            onto: concat_lines(o_slice),
                        });
                    }

                    for line in trailing_clean.into_iter().rev() {
                        push_clean_bytes(&mut hunks, line);
                    }
                }
                base_cursor = base_cursor.max(b_range.end);
            }
            (Some(re), Some(oe)) => {
                if edit_is_before(re, oe) {
                    if base_cursor < re.base.start {
                        push_clean_lines(&mut hunks, &base_lines[base_cursor..re.base.start]);
                    }
                    push_clean_lines(&mut hunks, &rebased_lines[re.side.clone()]);
                    base_cursor = base_cursor.max(re.base.end);
                    r_idx += 1;
                } else {
                    if base_cursor < oe.base.start {
                        push_clean_lines(&mut hunks, &base_lines[base_cursor..oe.base.start]);
                    }
                    push_clean_lines(&mut hunks, &onto_lines[oe.side.clone()]);
                    base_cursor = base_cursor.max(oe.base.end);
                    o_idx += 1;
                }
            }
            (Some(re), None) => {
                if base_cursor < re.base.start {
                    push_clean_lines(&mut hunks, &base_lines[base_cursor..re.base.start]);
                }
                push_clean_lines(&mut hunks, &rebased_lines[re.side.clone()]);
                base_cursor = base_cursor.max(re.base.end);
                r_idx += 1;
            }
            (None, Some(oe)) => {
                if base_cursor < oe.base.start {
                    push_clean_lines(&mut hunks, &base_lines[base_cursor..oe.base.start]);
                }
                push_clean_lines(&mut hunks, &onto_lines[oe.side.clone()]);
                base_cursor = base_cursor.max(oe.base.end);
                o_idx += 1;
            }
            (None, None) => break,
        }
    }

    if base_cursor < base_lines.len() {
        push_clean_lines(&mut hunks, &base_lines[base_cursor..]);
    }

    if !has_conflict {
        let out = match hunks.into_iter().next() {
            Some(MergeHunk::Clean(bytes)) => bytes,
            None => Vec::new(),
            Some(MergeHunk::Conflict { .. }) => unreachable!(),
        };
        TextMergeOutcome::Clean(out)
    } else {
        TextMergeOutcome::Conflicted { hunks }
    }
}

// ── Ancestry & Predecessors Common-Base Discovery ───────────────────────────

/// Discover the lowest common ancestor revision across `Revision.parents` AND
/// `Revision.predecessors` (§4.2, §22.2 item 1).
///
/// Traversing both `parents` and `predecessors` ensures that rebases of changes that were
/// previously moved, amended, or rebased (or diverged between a disconnected laptop and an
/// agent) find their true shared ancestor rather than falling back to an older `main@N` base.
pub fn find_common_base(
    store: &dyn StoreBackend,
    rev_a: ObjectId,
    rev_b: ObjectId,
) -> Result<Option<ObjectId>, MergeError> {
    if rev_a == rev_b {
        return Ok(Some(rev_a));
    }

    let mut rev_cache: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut get_edges = |id: ObjectId| -> Result<Vec<ObjectId>, MergeError> {
        if let Some(edges) = rev_cache.get(&id) {
            return Ok(edges.clone());
        }
        let rev = load_revision(store, &id)?;
        let mut edges = Vec::with_capacity(rev.parents.len() + rev.predecessors.len());
        edges.extend_from_slice(&rev.parents);
        for pred in &rev.predecessors {
            if !edges.contains(pred) {
                edges.push(*pred);
            }
        }
        rev_cache.insert(id, edges.clone());
        Ok(edges)
    };

    let bfs = |start: ObjectId,
               get_edges: &mut dyn FnMut(ObjectId) -> Result<Vec<ObjectId>, MergeError>|
     -> Result<HashMap<ObjectId, usize>, MergeError> {
        let mut dist = HashMap::new();
        let mut q = VecDeque::new();
        dist.insert(start, 0usize);
        q.push_back((start, 0usize));
        while let Some((cur, d)) = q.pop_front() {
            for next in get_edges(cur)? {
                if let std::collections::hash_map::Entry::Vacant(e) = dist.entry(next) {
                    e.insert(d + 1);
                    q.push_back((next, d + 1));
                }
            }
        }
        Ok(dist)
    };

    let dist_a = bfs(rev_a, &mut get_edges)?;
    let dist_b = bfs(rev_b, &mut get_edges)?;

    let common: HashSet<ObjectId> = dist_a
        .keys()
        .filter(|id| dist_b.contains_key(id))
        .copied()
        .collect();
    if common.is_empty() {
        return Ok(None);
    }

    // Filter out any common ancestor that is strictly dominated (reachable via >= 1 edge)
    // from another common ancestor so we always pick a lowest common ancestor.
    let mut dominated: HashSet<ObjectId> = HashSet::new();
    for &cand in &common {
        let mut q = VecDeque::new();
        let mut seen = HashSet::new();
        for next in get_edges(cand)? {
            if seen.insert(next) {
                q.push_back(next);
            }
        }
        while let Some(anc) = q.pop_front() {
            if common.contains(&anc) {
                dominated.insert(anc);
            }
            for next in get_edges(anc)? {
                if seen.insert(next) {
                    q.push_back(next);
                }
            }
        }
    }

    let best = common
        .into_iter()
        .filter(|id| !dominated.contains(id))
        .min_by_key(|id| {
            let da = dist_a[id];
            let db = dist_b[id];
            (da + db, da.max(db), *id)
        });
    Ok(best)
}

// ── 3-Way Tree Merge ────────────────────────────────────────────────────────

/// Viewpoint-neutral provenance metadata recorded onto `ConflictSide` entries (§4.2, §19.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SideOrigin {
    pub change_id: Option<ChangeId>,
    pub main_seq: Option<u64>,
}

/// Origin metadata for all three roles in a 3-way merge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeContext {
    pub base: SideOrigin,
    pub rebased: SideOrigin,
    pub onto: SideOrigin,
}

fn is_rev_descendant_of(
    store: &dyn StoreBackend,
    start: ObjectId,
    ancestor: ObjectId,
) -> Result<bool, MergeError> {
    if start == ancestor {
        return Ok(true);
    }
    let mut visited = HashSet::new();
    let mut q = VecDeque::new();
    visited.insert(start);
    q.push_back(start);
    while let Some(cur) = q.pop_front() {
        let rev = load_revision(store, &cur)?;
        for &next in rev.parents.iter().chain(rev.predecessors.iter()) {
            if next == ancestor {
                return Ok(true);
            }
            if visited.insert(next) {
                q.push_back(next);
            }
        }
    }
    Ok(false)
}

/// Base specification passed to `three_way_merge_trees`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeBaseSpec {
    /// Discover the common base revision automatically via `parents` + `predecessors`
    /// (falling back to the canonical empty tree when histories have no common revision).
    Auto,
    /// Use an explicit base `Revision` ID (or traverse `predecessors` if `rebased_rev` was moved).
    Revision(ObjectId),
    /// Use an explicit base root `Tree` ID directly.
    Tree(ObjectId),
}

/// Target passed for `rebased` or `onto` in `three_way_merge_trees`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionOrTree {
    Revision(ObjectId),
    Tree(ObjectId),
}

/// Conflicted path summary produced by `three_way_merge_trees`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedConflictRecord {
    pub path: Vec<u8>,
    pub conflict_id: ObjectId,
    pub conflict: ConflictObject,
}

/// Result of `three_way_merge_trees`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMergeResult {
    /// Root `Tree` object ID stored in `wot_store`.
    pub root_tree_id: ObjectId,
    /// Common base revision discovered (if revision inputs were supplied).
    pub base_rev_id: Option<ObjectId>,
    /// Common base root `Tree` object ID used for the 3-way diff.
    pub base_tree_id: ObjectId,
    /// Changed path list relative to `onto` (first parent of a rebased revision, §4.2).
    pub changed: Vec<ChangedEntry>,
    /// All conflicted paths recorded as `ConflictObject`s (`tag = 4`) inside `root_tree_id`.
    pub conflicts: Vec<MergedConflictRecord>,
}

impl TreeMergeResult {
    /// True if the merged root tree contains zero conflicts.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

/// Merge `(base, rebased, onto)` trees recursively, storing new `Blob`, `Conflict`, and `Tree`
/// objects in `store` and computing `Revision.changed` relative to `onto`.
pub fn three_way_merge_trees(
    store: &dyn StoreBackend,
    base_spec: MergeBaseSpec,
    rebased: RevisionOrTree,
    onto: RevisionOrTree,
    mut context: MergeContext,
) -> Result<TreeMergeResult, MergeError> {
    let empty_tree = TreeObject::new(Vec::new(), None)?;
    let empty_tree_id = store.put_model_object(&WotObject::Tree(empty_tree))?;

    let (rebased_tree_id, rebased_rev_opt) = match rebased {
        RevisionOrTree::Revision(rid) => {
            let rev = load_revision(store, &rid)?;
            if context.rebased.change_id.is_none() {
                context.rebased.change_id = Some(rev.change_id);
            }
            (rev.tree, Some((rid, rev)))
        }
        RevisionOrTree::Tree(tid) => (tid, None),
    };

    let (onto_tree_id, onto_rev_opt) = match onto {
        RevisionOrTree::Revision(oid) => {
            let rev = load_revision(store, &oid)?;
            if context.onto.change_id.is_none() && context.onto.main_seq.is_none() {
                context.onto.change_id = Some(rev.change_id);
            }
            (rev.tree, Some((oid, rev)))
        }
        RevisionOrTree::Tree(tid) => (tid, None),
    };

    let (base_rev_id, base_tree_id) = match base_spec {
        MergeBaseSpec::Tree(tid) => (None, tid),
        MergeBaseSpec::Revision(bid) => {
            // If both sides are revisions and `rebased` has predecessors, advance `bid` ONLY if
            // `find_common_base` finds a strictly closer descendant of `bid`.
            let chosen_bid = if let (Some((r_id, r_rev)), Some((o_id, o_rev))) =
                (&rebased_rev_opt, &onto_rev_opt)
                && (!r_rev.predecessors.is_empty() || !o_rev.predecessors.is_empty())
                && let Some(lca) = find_common_base(store, *r_id, *o_id)?
                && lca != bid
                && is_rev_descendant_of(store, lca, bid)?
            {
                lca
            } else {
                bid
            };
            let b_rev = load_revision(store, &chosen_bid)?;
            if context.base.change_id.is_none() && context.base.main_seq.is_none() {
                context.base.change_id = Some(b_rev.change_id);
            }
            (Some(chosen_bid), b_rev.tree)
        }
        MergeBaseSpec::Auto => match (&rebased_rev_opt, &onto_rev_opt) {
            (Some((r_id, _)), Some((o_id, _))) => match find_common_base(store, *r_id, *o_id)? {
                Some(bid) => {
                    let b_rev = load_revision(store, &bid)?;
                    if context.base.change_id.is_none() && context.base.main_seq.is_none() {
                        context.base.change_id = Some(b_rev.change_id);
                    }
                    (Some(bid), b_rev.tree)
                }
                None => (None, empty_tree_id),
            },
            _ => (None, empty_tree_id),
        },
    };

    // Fast tree-identity checks before walking leaves.
    if rebased_tree_id == onto_tree_id {
        let conflicts = collect_existing_conflicts(store, rebased_tree_id)?;
        return Ok(TreeMergeResult {
            root_tree_id: rebased_tree_id,
            base_rev_id,
            base_tree_id,
            changed: Vec::new(),
            conflicts,
        });
    }
    if base_tree_id == rebased_tree_id {
        let conflicts = collect_existing_conflicts(store, onto_tree_id)?;
        return Ok(TreeMergeResult {
            root_tree_id: onto_tree_id,
            base_rev_id,
            base_tree_id,
            changed: Vec::new(),
            conflicts,
        });
    }
    if base_tree_id == onto_tree_id {
        let changed = compute_changed_entries(store, onto_tree_id, rebased_tree_id)?;
        let conflicts = collect_existing_conflicts(store, rebased_tree_id)?;
        return Ok(TreeMergeResult {
            root_tree_id: rebased_tree_id,
            base_rev_id,
            base_tree_id,
            changed,
            conflicts,
        });
    }

    // Pre-check for file-level renames only when one side has both additions and deletions
    // relative to `base_tree_id`. Unchanged subtrees are skipped in O(1).
    let rebased_diff = collect_leaf_changes(store, base_tree_id, rebased_tree_id)?;
    let onto_diff = collect_leaf_changes(store, base_tree_id, onto_tree_id)?;

    let mut conflicts = Vec::new();
    let root_tree_id = if rebased_diff.has_potential_renames() || onto_diff.has_potential_renames()
    {
        merge_trees_with_renames(
            store,
            base_tree_id,
            rebased_tree_id,
            onto_tree_id,
            empty_tree_id,
            &context,
            &rebased_diff,
            &onto_diff,
            &mut conflicts,
        )?
    } else {
        let (tid, _) = merge_tree_dir(
            store,
            Some(base_tree_id),
            Some(rebased_tree_id),
            Some(onto_tree_id),
            empty_tree_id,
            &[],
            &context,
            &mut conflicts,
        )?;
        tid
    };

    conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    let changed = compute_changed_entries(store, onto_tree_id, root_tree_id)?;

    Ok(TreeMergeResult {
        root_tree_id,
        base_rev_id,
        base_tree_id,
        changed,
        conflicts,
    })
}

fn collect_existing_conflicts(
    store: &dyn StoreBackend,
    tree_id: ObjectId,
) -> Result<Vec<MergedConflictRecord>, MergeError> {
    let mut out = Vec::new();
    collect_conflicts_rec(store, tree_id, &[], &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn collect_conflicts_rec(
    store: &dyn StoreBackend,
    tree_id: ObjectId,
    prefix: &[u8],
    out: &mut Vec<MergedConflictRecord>,
) -> Result<(), MergeError> {
    let tree = load_tree(store, &tree_id)?;
    for entry in &tree.entries {
        let path = join_path(prefix, &entry.name);
        match (entry.kind, entry.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                collect_conflicts_rec(store, sub_id, &path, out)?;
            }
            (EntryKind::Conflict, EntryId::Wot(cid)) => {
                let conflict = load_conflict(store, &cid)?;
                out.push(MergedConflictRecord {
                    path,
                    conflict_id: cid,
                    conflict,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn join_path(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut p = Vec::with_capacity(prefix.len() + 1 + name.len());
        p.extend_from_slice(prefix);
        p.push(b'/');
        p.extend_from_slice(name);
        p
    }
}

fn entry_map(tree: &TreeObject) -> BTreeMap<Vec<u8>, TreeEntry> {
    tree.entries
        .iter()
        .map(|e| (e.name.clone(), e.clone()))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn merge_tree_dir(
    store: &dyn StoreBackend,
    base_tid: Option<ObjectId>,
    rebased_tid: Option<ObjectId>,
    onto_tid: Option<ObjectId>,
    empty_tree_id: ObjectId,
    prefix: &[u8],
    context: &MergeContext,
    conflicts: &mut Vec<MergedConflictRecord>,
) -> Result<(ObjectId, u64), MergeError> {
    if rebased_tid == onto_tid
        && let Some(tid) = rebased_tid
    {
        let t = load_tree(store, &tid)?;
        collect_conflicts_rec(store, tid, prefix, conflicts)?;
        return Ok((tid, tree_total_size(&t)));
    }
    if base_tid == rebased_tid
        && let Some(tid) = onto_tid
    {
        let t = load_tree(store, &tid)?;
        collect_conflicts_rec(store, tid, prefix, conflicts)?;
        return Ok((tid, tree_total_size(&t)));
    }
    if base_tid == onto_tid
        && let Some(tid) = rebased_tid
    {
        let t = load_tree(store, &tid)?;
        collect_conflicts_rec(store, tid, prefix, conflicts)?;
        return Ok((tid, tree_total_size(&t)));
    }

    let base_map = match base_tid {
        Some(id) if id != empty_tree_id => entry_map(&load_tree(store, &id)?),
        _ => BTreeMap::new(),
    };
    let rebased_map = match rebased_tid {
        Some(id) if id != empty_tree_id => entry_map(&load_tree(store, &id)?),
        _ => BTreeMap::new(),
    };
    let onto_map = match onto_tid {
        Some(id) if id != empty_tree_id => entry_map(&load_tree(store, &id)?),
        _ => BTreeMap::new(),
    };

    let mut all_names = BTreeSet::new();
    all_names.extend(base_map.keys().cloned());
    all_names.extend(rebased_map.keys().cloned());
    all_names.extend(onto_map.keys().cloned());

    let mut merged_entries = Vec::with_capacity(all_names.len());
    for name in all_names {
        let b_ent = base_map.get(&name);
        let r_ent = rebased_map.get(&name);
        let o_ent = onto_map.get(&name);
        let path = join_path(prefix, &name);

        if let Some(entry) = merge_single_entry(
            store,
            &name,
            &path,
            b_ent,
            r_ent,
            o_ent,
            empty_tree_id,
            context,
            conflicts,
        )? {
            merged_entries.push(entry);
        }
    }

    let tree = TreeObject::new(merged_entries, None)?;
    let size = tree_total_size(&tree);
    let id = store.put_model_object(&WotObject::Tree(tree))?;
    Ok((id, size))
}

#[allow(clippy::too_many_arguments)]
fn merge_single_entry(
    store: &dyn StoreBackend,
    name: &[u8],
    path: &[u8],
    b_ent: Option<&TreeEntry>,
    r_ent: Option<&TreeEntry>,
    o_ent: Option<&TreeEntry>,
    empty_tree_id: ObjectId,
    context: &MergeContext,
    conflicts: &mut Vec<MergedConflictRecord>,
) -> Result<Option<TreeEntry>, MergeError> {
    // O(1) unchanged / single-side fast paths.
    if same_entry(b_ent, r_ent) {
        if let Some(e) = o_ent {
            record_if_existing_conflict(store, path, e, conflicts)?;
            return Ok(Some(e.clone()));
        }
        return Ok(None);
    }
    if same_entry(b_ent, o_ent) {
        if let Some(e) = r_ent {
            record_if_existing_conflict(store, path, e, conflicts)?;
            return Ok(Some(e.clone()));
        }
        return Ok(None);
    }
    if same_entry(r_ent, o_ent) {
        if let Some(e) = r_ent {
            record_if_existing_conflict(store, path, e, conflicts)?;
            return Ok(Some(e.clone()));
        }
        return Ok(None);
    }

    // Directory recursion when trees are involved without file-vs-directory collision.
    let any_tree = [b_ent, r_ent, o_ent]
        .into_iter()
        .flatten()
        .any(|e| e.kind == EntryKind::Tree);
    let any_non_tree = [b_ent, r_ent, o_ent]
        .into_iter()
        .flatten()
        .any(|e| e.kind != EntryKind::Tree);

    if any_tree && !any_non_tree {
        let b_tid = b_ent.and_then(as_wot_id);
        let r_tid = r_ent.and_then(as_wot_id);
        let o_tid = o_ent.and_then(as_wot_id);
        let explicit_empty_kept =
            r_tid == Some(empty_tree_id) || o_tid == Some(empty_tree_id);

        let (sub_tid, sub_size) = merge_tree_dir(
            store,
            b_tid,
            r_tid,
            o_tid,
            empty_tree_id,
            path,
            context,
            conflicts,
        )?;
        if sub_tid == empty_tree_id && !explicit_empty_kept {
            return Ok(None);
        }
        return Ok(Some(TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::Tree,
            id: EntryId::Wot(sub_tid),
            size: sub_size,
        }));
    }

    // Leaf or file-vs-dir / nested-conflict algebraic merge.
    merge_leaf_entries(store, name, path, b_ent, r_ent, o_ent, context, conflicts)
}

fn same_entry(a: Option<&TreeEntry>, b: Option<&TreeEntry>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.kind == y.kind && x.id == y.id,
        _ => false,
    }
}

fn as_wot_id(entry: &TreeEntry) -> Option<ObjectId> {
    match entry.id {
        EntryId::Wot(id) => Some(id),
        EntryId::GitOid(_) | EntryId::GitSha256(_) => None,
    }
}

fn record_if_existing_conflict(
    store: &dyn StoreBackend,
    path: &[u8],
    entry: &TreeEntry,
    conflicts: &mut Vec<MergedConflictRecord>,
) -> Result<(), MergeError> {
    if entry.kind == EntryKind::Conflict
        && let EntryId::Wot(cid) = entry.id
    {
        let conflict = load_conflict(store, &cid)?;
        conflicts.push(MergedConflictRecord {
            path: path.to_vec(),
            conflict_id: cid,
            conflict,
        });
    } else if entry.kind == EntryKind::Tree
        && let EntryId::Wot(tid) = entry.id
    {
        collect_conflicts_rec(store, tid, path, conflicts)?;
    }
    Ok(())
}

/// Compute entry `size` from `StoreBackend` when reconstructing a `TreeEntry` from a `ConflictSide`.
pub fn compute_entry_size(
    store: &dyn StoreBackend,
    kind: EntryKind,
    id: EntryId,
) -> Result<u64, MergeError> {
    match (kind, id) {
        (EntryKind::Gitlink, EntryId::GitOid(_)) => Ok(20),
        (EntryKind::Gitlink, EntryId::GitSha256(_)) => Ok(32),
        (EntryKind::Gitlink, EntryId::Wot(_)) => Ok(20),
        (EntryKind::Conflict, _) => Ok(0),
        (EntryKind::Tree, EntryId::Wot(tid)) => {
            let t = load_tree(store, &tid)?;
            Ok(tree_total_size(&t))
        }
        (EntryKind::File | EntryKind::Exec | EntryKind::Symlink, EntryId::Wot(bid)) => {
            match store.get_model_object(&bid)? {
                WotObject::Blob(b) => Ok(b.total_size()),
                other => Err(MergeError::UnexpectedObjectTag {
                    id: bid,
                    expected: "Blob",
                    actual: other.tag(),
                }),
            }
        }
        (_, EntryId::GitOid(_)) => Ok(20),
        (_, EntryId::GitSha256(_)) => Ok(32),
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_leaf_entries(
    store: &dyn StoreBackend,
    name: &[u8],
    path: &[u8],
    b_ent: Option<&TreeEntry>,
    r_ent: Option<&TreeEntry>,
    o_ent: Option<&TreeEntry>,
    context: &MergeContext,
    conflicts: &mut Vec<MergedConflictRecord>,
) -> Result<Option<TreeEntry>, MergeError> {
    // Expand `rebased - base + onto` flattening any existing `EntryKind::Conflict` objects!
    let mut adds: Vec<ConflictSide> = Vec::new();
    let mut removes: Vec<ConflictSide> = Vec::new();

    expand_positive_entry(
        store,
        r_ent,
        ConflictRole::RebasedChange,
        context.rebased,
        &mut adds,
        &mut removes,
    )?;
    expand_positive_entry(
        store,
        o_ent,
        ConflictRole::OntoTarget,
        context.onto,
        &mut adds,
        &mut removes,
    )?;
    expand_negative_base_entry(store, b_ent, context.base, &mut adds, &mut removes)?;

    // Multiset cancellation: cancel matching `(kind, id)` pairs between `adds` and `removes`.
    let mut rem_used = vec![false; removes.len()];
    let mut filtered_adds = Vec::with_capacity(adds.len());
    for add in adds {
        if let Some(pos) = removes
            .iter()
            .enumerate()
            .position(|(i, r)| !rem_used[i] && r.kind == add.kind && r.id == add.id)
        {
            rem_used[pos] = true;
        } else {
            filtered_adds.push(add);
        }
    }
    let filtered_removes: Vec<ConflictSide> = removes
        .into_iter()
        .enumerate()
        .filter_map(|(i, r)| (!rem_used[i]).then_some(r))
        .collect();

    let adds = filtered_adds;
    let removes = filtered_removes;

    // Trivial algebraic simplifications.
    if adds.is_empty() && removes.is_empty() {
        return Ok(None);
    }
    if adds.len() == 1 && removes.is_empty() {
        let s = &adds[0];
        let size = compute_entry_size(store, s.kind, s.id)?;
        return Ok(Some(TreeEntry {
            name: name.to_vec(),
            kind: s.kind,
            id: s.id,
            size,
        }));
    }
    // Identical simultaneous convergence across all positive sides (e.g. `[X, X] - [B]`).
    if !adds.is_empty()
        && adds.len() == removes.len() + 1
        && adds
            .iter()
            .all(|s| s.kind == adds[0].kind && s.id == adds[0].id)
    {
        let s = &adds[0];
        let size = compute_entry_size(store, s.kind, s.id)?;
        return Ok(Some(TreeEntry {
            name: name.to_vec(),
            kind: s.kind,
            id: s.id,
            size,
        }));
    }

    // Standard 2-add + (0 or 1)-remove file/exec merge (mode + 3-way text merge).
    if adds.len() == 2
        && removes.len() <= 1
        && adds
            .iter()
            .all(|s| matches!(s.kind, EntryKind::File | EntryKind::Exec))
        && removes
            .iter()
            .all(|s| matches!(s.kind, EntryKind::File | EntryKind::Exec))
    {
        let merged_kind = resolve_file_mode(
            removes.first().map(|s| s.kind),
            adds[0].kind,
            adds[1].kind,
        );
        if let Some(kind) = merged_kind {
            // Check mode-only vs content-only clean merge when base exists.
            if let Some(base_s) = removes.first() {
                if adds[0].id == base_s.id {
                    let size = compute_entry_size(store, kind, adds[1].id)?;
                    return Ok(Some(TreeEntry {
                        name: name.to_vec(),
                        kind,
                        id: adds[1].id,
                        size,
                    }));
                }
                if adds[1].id == base_s.id {
                    let size = compute_entry_size(store, kind, adds[0].id)?;
                    return Ok(Some(TreeEntry {
                        name: name.to_vec(),
                        kind,
                        id: adds[0].id,
                        size,
                    }));
                }
            }
            if adds[0].id == adds[1].id {
                let size = compute_entry_size(store, kind, adds[0].id)?;
                return Ok(Some(TreeEntry {
                    name: name.to_vec(),
                    kind,
                    id: adds[0].id,
                    size,
                }));
            }

            let base_bytes = match removes.first() {
                Some(ConflictSide {
                    id: EntryId::Wot(bid),
                    ..
                }) => read_blob_bytes(store, bid)?,
                _ => Vec::new(),
            };
            if let (EntryId::Wot(id0), EntryId::Wot(id1)) = (adds[0].id, adds[1].id) {
                let bytes0 = read_blob_bytes(store, &id0)?;
                let bytes1 = read_blob_bytes(store, &id1)?;
                if !is_binary_bytes(&base_bytes)
                    && !is_binary_bytes(&bytes0)
                    && !is_binary_bytes(&bytes1)
                    && let TextMergeOutcome::Clean(merged_bytes) =
                        three_way_merge_text(&base_bytes, &bytes0, &bytes1)
                {
                    let (blob_id, size) = write_blob_bytes(store, &merged_bytes)?;
                    return Ok(Some(TreeEntry {
                        name: name.to_vec(),
                        kind,
                        id: EntryId::Wot(blob_id),
                        size,
                    }));
                }
            }
        }
    }

    // Record viewpoint-neutral `ConflictObject` (`tag = 4`) in `store`.
    let conflict = ConflictObject::new(removes, adds);
    let conflict_id = store.put_model_object(&WotObject::Conflict(conflict.clone()))?;
    conflicts.push(MergedConflictRecord {
        path: path.to_vec(),
        conflict_id,
        conflict,
    });
    Ok(Some(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Conflict,
        id: EntryId::Wot(conflict_id),
        size: 0,
    }))
}

fn resolve_file_mode(
    base_kind: Option<EntryKind>,
    kind_a: EntryKind,
    kind_b: EntryKind,
) -> Option<EntryKind> {
    if kind_a == kind_b {
        return Some(kind_a);
    }
    match base_kind {
        Some(bk) if bk == kind_a => Some(kind_b),
        Some(bk) if bk == kind_b => Some(kind_a),
        _ => None,
    }
}

fn expand_positive_entry(
    store: &dyn StoreBackend,
    entry: Option<&TreeEntry>,
    default_role: ConflictRole,
    origin: SideOrigin,
    adds: &mut Vec<ConflictSide>,
    removes: &mut Vec<ConflictSide>,
) -> Result<(), MergeError> {
    let Some(e) = entry else {
        return Ok(());
    };
    if e.kind == EntryKind::Conflict
        && let EntryId::Wot(cid) = e.id
    {
        let c = load_conflict(store, &cid)?;
        for mut side in c.adds {
            // Preserve original provenance; if rebase role is OntoTarget vs RebasedChange,
            // keep existing side role unless it was Base.
            if side.role == ConflictRole::Base {
                side.role = default_role;
            }
            if side.change_id.is_none() && side.main_seq.is_none() {
                side.change_id = origin.change_id;
                side.main_seq = origin.main_seq;
            }
            adds.push(side);
        }
        for mut side in c.removes {
            side.role = ConflictRole::Base;
            removes.push(side);
        }
        return Ok(());
    }
    adds.push(ConflictSide {
        kind: e.kind,
        id: e.id,
        role: default_role,
        change_id: origin.change_id,
        main_seq: origin.main_seq,
    });
    Ok(())
}

fn expand_negative_base_entry(
    store: &dyn StoreBackend,
    entry: Option<&TreeEntry>,
    origin: SideOrigin,
    adds: &mut Vec<ConflictSide>,
    removes: &mut Vec<ConflictSide>,
) -> Result<(), MergeError> {
    let Some(e) = entry else {
        return Ok(());
    };
    if e.kind == EntryKind::Conflict
        && let EntryId::Wot(cid) = e.id
    {
        let c = load_conflict(store, &cid)?;
        for mut side in c.adds {
            side.role = ConflictRole::Base;
            removes.push(side);
        }
        for mut side in c.removes {
            if side.role == ConflictRole::Base {
                side.role = ConflictRole::OntoTarget;
            }
            adds.push(side);
        }
        return Ok(());
    }
    removes.push(ConflictSide {
        kind: e.kind,
        id: e.id,
        role: ConflictRole::Base,
        change_id: origin.change_id,
        main_seq: origin.main_seq,
    });
    Ok(())
}

// ── Rename-Aware Tree Merge & `Revision.changed` Computation ────────────────

#[derive(Default)]
struct LeafDiff {
    added: BTreeMap<Vec<u8>, TreeEntry>,
    deleted: BTreeMap<Vec<u8>, TreeEntry>,
    modified: BTreeMap<Vec<u8>, (TreeEntry, TreeEntry)>,
}

impl LeafDiff {
    fn has_potential_renames(&self) -> bool {
        !self.added.is_empty() && !self.deleted.is_empty()
    }
}

fn collect_leaf_changes(
    store: &dyn StoreBackend,
    old_tree_id: ObjectId,
    new_tree_id: ObjectId,
) -> Result<LeafDiff, MergeError> {
    let mut diff = LeafDiff::default();
    diff_trees_rec(store, Some(old_tree_id), Some(new_tree_id), &[], &mut diff)?;
    Ok(diff)
}

fn diff_trees_rec(
    store: &dyn StoreBackend,
    old_tid: Option<ObjectId>,
    new_tid: Option<ObjectId>,
    prefix: &[u8],
    diff: &mut LeafDiff,
) -> Result<(), MergeError> {
    if old_tid == new_tid {
        return Ok(());
    }
    let old_map = match old_tid {
        Some(id) => entry_map(&load_tree(store, &id)?),
        None => BTreeMap::new(),
    };
    let new_map = match new_tid {
        Some(id) => entry_map(&load_tree(store, &id)?),
        None => BTreeMap::new(),
    };

    let mut names = BTreeSet::new();
    names.extend(old_map.keys().cloned());
    names.extend(new_map.keys().cloned());

    for name in names {
        let path = join_path(prefix, &name);
        match (old_map.get(&name), new_map.get(&name)) {
            (Some(o), Some(n)) if o.kind == n.kind && o.id == n.id => {}
            (Some(o), Some(n)) if o.kind == EntryKind::Tree && n.kind == EntryKind::Tree => {
                diff_trees_rec(store, as_wot_id(o), as_wot_id(n), &path, diff)?;
            }
            (Some(o), None) if o.kind == EntryKind::Tree => {
                diff_trees_rec(store, as_wot_id(o), None, &path, diff)?;
            }
            (None, Some(n)) if n.kind == EntryKind::Tree => {
                diff_trees_rec(store, None, as_wot_id(n), &path, diff)?;
            }
            (Some(o), Some(n)) if o.kind == EntryKind::Tree => {
                diff_trees_rec(store, as_wot_id(o), None, &path, diff)?;
                diff.added.insert(path, n.clone());
            }
            (Some(o), Some(n)) if n.kind == EntryKind::Tree => {
                diff.deleted.insert(path.clone(), o.clone());
                diff_trees_rec(store, None, as_wot_id(n), &path, diff)?;
            }
            (Some(o), None) => {
                diff.deleted.insert(path, o.clone());
            }
            (None, Some(n)) => {
                diff.added.insert(path, n.clone());
            }
            (Some(o), Some(n)) => {
                diff.modified.insert(path, (o.clone(), n.clone()));
            }
            (None, None) => {}
        }
    }
    Ok(())
}

/// Detect unique `(old_path -> new_path)` renames inside a `LeafDiff`.
///
/// 1. Exact `EntryId` match where a deleted `EntryId` uniquely matches an added `EntryId`.
/// 2. For remaining small text files (`<= 32` candidates, `<= 128 KiB`), unique best `similar`
///    line similarity `>= 0.60`.
fn detect_renames(
    store: &dyn StoreBackend,
    diff: &LeafDiff,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, MergeError> {
    let mut renames: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    if !diff.has_potential_renames() {
        return Ok(renames);
    }

    let mut del_by_id: HashMap<EntryId, Vec<&Vec<u8>>> = HashMap::new();
    for (p, e) in &diff.deleted {
        if e.kind != EntryKind::Conflict && e.kind != EntryKind::Tree {
            del_by_id.entry(e.id).or_default().push(p);
        }
    }
    let mut add_by_id: HashMap<EntryId, Vec<&Vec<u8>>> = HashMap::new();
    for (p, e) in &diff.added {
        if e.kind != EntryKind::Conflict && e.kind != EntryKind::Tree {
            add_by_id.entry(e.id).or_default().push(p);
        }
    }

    let mut matched_adds: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (id, del_paths) in &del_by_id {
        if del_paths.len() == 1
            && let Some(add_paths) = add_by_id.get(id)
            && add_paths.len() == 1
        {
            let old_p = del_paths[0].clone();
            let new_p = add_paths[0].clone();
            if compatible_rename_kinds(diff.deleted[&old_p].kind, diff.added[&new_p].kind) {
                matched_adds.insert(new_p.clone());
                renames.insert(old_p, new_p);
            }
        }
    }

    // Similarity matching for renamed+edited text files when candidate set is small.
    let rem_dels: Vec<(&Vec<u8>, &TreeEntry)> = diff
        .deleted
        .iter()
        .filter(|(p, e)| {
            !renames.contains_key(*p)
                && matches!(e.kind, EntryKind::File | EntryKind::Exec)
                && e.size <= 128 * 1024
        })
        .collect();
    let rem_adds: Vec<(&Vec<u8>, &TreeEntry)> = diff
        .added
        .iter()
        .filter(|(p, e)| {
            !matched_adds.contains(*p)
                && matches!(e.kind, EntryKind::File | EntryKind::Exec)
                && e.size <= 128 * 1024
        })
        .collect();

    if !rem_dels.is_empty() && !rem_adds.is_empty() && rem_dels.len() * rem_adds.len() <= 256 {
        let mut del_texts = Vec::with_capacity(rem_dels.len());
        for (_, e) in &rem_dels {
            if let EntryId::Wot(bid) = e.id {
                let bytes = read_blob_bytes(store, &bid)?;
                del_texts.push((!is_binary_bytes(&bytes)).then_some(bytes));
            } else {
                del_texts.push(None);
            }
        }
        let mut add_texts = Vec::with_capacity(rem_adds.len());
        for (_, e) in &rem_adds {
            if let EntryId::Wot(bid) = e.id {
                let bytes = read_blob_bytes(store, &bid)?;
                add_texts.push((!is_binary_bytes(&bytes)).then_some(bytes));
            } else {
                add_texts.push(None);
            }
        }

        for (di, (old_p, _)) in rem_dels.iter().enumerate() {
            let Some(ref d_bytes) = del_texts[di] else {
                continue;
            };
            let d_lines = split_lines_bytes(d_bytes);
            if d_lines.is_empty() {
                continue;
            }
            let mut best: Option<(usize, f32)> = None;
            let mut tied = false;
            for (ai, (new_p, _)) in rem_adds.iter().enumerate() {
                if matched_adds.contains(*new_p) {
                    continue;
                }
                let Some(ref a_bytes) = add_texts[ai] else {
                    continue;
                };
                let a_lines = split_lines_bytes(a_bytes);
                let ops = similar::capture_diff_slices(Algorithm::Histogram, &d_lines, &a_lines);
                let ratio = similar::diff_ratio(&ops, d_lines.len(), a_lines.len());
                if ratio >= 0.60 {
                    match best {
                        None => best = Some((ai, ratio)),
                        Some((_, prev_r)) if (ratio - prev_r).abs() < 1e-6 => tied = true,
                        Some((_, prev_r)) if ratio > prev_r => {
                            best = Some((ai, ratio));
                            tied = false;
                        }
                        _ => {}
                    }
                }
            }
            if !tied
                && let Some((ai, _)) = best
            {
                let new_p = (*rem_adds[ai].0).clone();
                matched_adds.insert(new_p.clone());
                renames.insert((*old_p).clone(), new_p);
            }
        }
    }

    Ok(renames)
}

fn compatible_rename_kinds(a: EntryKind, b: EntryKind) -> bool {
    match (a, b) {
        (EntryKind::File | EntryKind::Exec, EntryKind::File | EntryKind::Exec) => true,
        _ => a == b,
    }
}

fn get_tree_leaf(
    store: &dyn StoreBackend,
    mut tree_id: ObjectId,
    path: &[u8],
) -> Result<Option<TreeEntry>, MergeError> {
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    for (idx, &part) in parts.iter().enumerate() {
        let tree = load_tree(store, &tree_id)?;
        let Some(entry) = tree.entries.into_iter().find(|e| e.name.as_slice() == part) else {
            return Ok(None);
        };
        if idx + 1 == parts.len() {
            return Ok((entry.kind != EntryKind::Tree).then_some(entry));
        }
        match (entry.kind, entry.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => tree_id = sub_id,
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn can_place_tree_leaf(
    store: &dyn StoreBackend,
    mut tree_id: ObjectId,
    path: &[u8],
) -> Result<bool, MergeError> {
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    for (idx, &part) in parts.iter().enumerate() {
        let tree = load_tree(store, &tree_id)?;
        let Some(entry) = tree.entries.into_iter().find(|e| e.name.as_slice() == part) else {
            return Ok(true);
        };
        if idx + 1 == parts.len() {
            return Ok(false);
        }
        match (entry.kind, entry.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => tree_id = sub_id,
            _ => return Ok(false),
        }
    }
    Ok(false)
}

fn set_or_remove_tree_leaf(
    store: &dyn StoreBackend,
    tree_id: ObjectId,
    empty_tree_id: ObjectId,
    path: &[u8],
    replacement: Option<TreeEntry>,
) -> Result<ObjectId, MergeError> {
    let parts: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    let (opt_id, _) =
        set_or_remove_rec(store, Some(tree_id), empty_tree_id, &parts, replacement)?;
    Ok(opt_id.unwrap_or(empty_tree_id))
}

fn set_or_remove_rec(
    store: &dyn StoreBackend,
    tree_id_opt: Option<ObjectId>,
    empty_tree_id: ObjectId,
    parts: &[&[u8]],
    replacement: Option<TreeEntry>,
) -> Result<(Option<ObjectId>, u64), MergeError> {
    let mut tree = match tree_id_opt {
        Some(tid) if tid != empty_tree_id => load_tree(store, &tid)?,
        _ => TreeObject::new(Vec::new(), None)?,
    };
    let name = parts[0];
    let pos = tree
        .entries
        .iter()
        .position(|e| e.name.as_slice() == name);

    if parts.len() == 1 {
        match (pos, replacement) {
            (Some(i), Some(mut entry)) => {
                entry.name = name.to_vec();
                tree.entries[i] = entry;
            }
            (None, Some(mut entry)) => {
                entry.name = name.to_vec();
                tree.entries.push(entry);
            }
            (Some(i), None) => {
                tree.entries.remove(i);
            }
            (None, None) => {}
        }
    } else {
        let existing_sub = pos.and_then(|i| match (tree.entries[i].kind, tree.entries[i].id) {
            (EntryKind::Tree, EntryId::Wot(sub)) => Some(sub),
            _ => None,
        });
        match set_or_remove_rec(store, existing_sub, empty_tree_id, &parts[1..], replacement)? {
            (Some(sub_id), sub_size) => {
                let entry = TreeEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(sub_id),
                    size: sub_size,
                };
                if let Some(i) = pos {
                    tree.entries[i] = entry;
                } else {
                    tree.entries.push(entry);
                }
            }
            (None, _) => {
                if let Some(i) = pos {
                    tree.entries.remove(i);
                }
            }
        }
    }

    if tree.entries.is_empty() {
        return Ok((None, 0));
    }
    let rebuilt = TreeObject::new(tree.entries, tree.git_meta_hash)?;
    let size = tree_total_size(&rebuilt);
    let id = store.put_model_object(&WotObject::Tree(rebuilt))?;
    Ok((Some(id), size))
}

fn record_rename_conflict_entry(
    store: &dyn StoreBackend,
    removes: Vec<ConflictSide>,
    adds: Vec<ConflictSide>,
) -> Result<TreeEntry, MergeError> {
    let conflict = ConflictObject::new(removes, adds);
    let conflict_id = store.put_model_object(&WotObject::Conflict(conflict))?;
    Ok(TreeEntry {
        name: Vec::new(),
        kind: EntryKind::Conflict,
        id: EntryId::Wot(conflict_id),
        size: 0,
    })
}

fn side_from_entry(entry: &TreeEntry, role: ConflictRole, origin: SideOrigin) -> ConflictSide {
    ConflictSide {
        kind: entry.kind,
        id: entry.id,
        role,
        change_id: origin.change_id,
        main_seq: origin.main_seq,
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_trees_with_renames(
    store: &dyn StoreBackend,
    base_tree_id: ObjectId,
    rebased_tree_id: ObjectId,
    onto_tree_id: ObjectId,
    empty_tree_id: ObjectId,
    context: &MergeContext,
    rebased_diff: &LeafDiff,
    onto_diff: &LeafDiff,
    conflicts: &mut Vec<MergedConflictRecord>,
) -> Result<ObjectId, MergeError> {
    let r_renames = detect_renames(store, rebased_diff)?;
    let o_renames = detect_renames(store, onto_diff)?;

    let mut patched_base = base_tree_id;
    let mut patched_rebased = rebased_tree_id;
    let mut patched_onto = onto_tree_id;

    let mut handled_sources: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (old_p, new_r_p) in &r_renames {
        if let Some(new_o_p) = o_renames.get(old_p) {
            if new_r_p == new_o_p {
                if let Some(b_e) = get_tree_leaf(store, patched_base, old_p)?
                    && can_place_tree_leaf(store, patched_base, new_r_p)?
                {
                    patched_base =
                        set_or_remove_tree_leaf(store, patched_base, empty_tree_id, old_p, None)?;
                    patched_base = set_or_remove_tree_leaf(
                        store,
                        patched_base,
                        empty_tree_id,
                        new_r_p,
                        Some(b_e),
                    )?;
                }
            } else if let Some(b_e) = get_tree_leaf(store, patched_base, old_p)?
                && let Some(r_e) = get_tree_leaf(store, patched_rebased, new_r_p)?
                && let Some(o_e) = get_tree_leaf(store, patched_onto, new_o_p)?
                && can_place_tree_leaf(store, patched_base, new_r_p)?
                && can_place_tree_leaf(store, patched_base, new_o_p)?
            {
                // Divergent rename (`old_p -> new_r_p` vs `old_p -> new_o_p`):
                // remove `old_p` from base and place a conflict preserving both sides
                // at each destination so neither side is silently deleted.
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, old_p, None)?;
                let conflict_entry = record_rename_conflict_entry(
                    store,
                    vec![side_from_entry(&b_e, ConflictRole::Base, context.base)],
                    vec![
                        side_from_entry(&r_e, ConflictRole::RebasedChange, context.rebased),
                        side_from_entry(&o_e, ConflictRole::OntoTarget, context.onto),
                    ],
                )?;
                patched_rebased = set_or_remove_tree_leaf(
                    store,
                    patched_rebased,
                    empty_tree_id,
                    new_r_p,
                    Some(conflict_entry.clone()),
                )?;
                patched_onto = set_or_remove_tree_leaf(
                    store,
                    patched_onto,
                    empty_tree_id,
                    new_o_p,
                    Some(conflict_entry),
                )?;
            }
            handled_sources.insert(old_p.clone());
        } else if can_place_tree_leaf(store, patched_onto, new_r_p)?
            && can_place_tree_leaf(store, patched_base, new_r_p)?
            && let Some(b_e) = get_tree_leaf(store, patched_base, old_p)?
        {
            if let Some(o_e) = get_tree_leaf(store, patched_onto, old_p)? {
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, old_p, None)?;
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, new_r_p, Some(b_e))?;
                patched_onto =
                    set_or_remove_tree_leaf(store, patched_onto, empty_tree_id, old_p, None)?;
                patched_onto =
                    set_or_remove_tree_leaf(store, patched_onto, empty_tree_id, new_r_p, Some(o_e))?;
                handled_sources.insert(old_p.clone());
            } else if let Some(r_e) = get_tree_leaf(store, patched_rebased, new_r_p)? {
                // Rename-vs-delete (`rebased` renamed `old_p -> new_r_p`, `onto` deleted `old_p`):
                // raise a rename/delete conflict at `new_r_p` instead of dropping the deletion.
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, old_p, None)?;
                let conflict_entry = record_rename_conflict_entry(
                    store,
                    vec![side_from_entry(&b_e, ConflictRole::Base, context.base)],
                    vec![side_from_entry(&r_e, ConflictRole::RebasedChange, context.rebased)],
                )?;
                patched_rebased = set_or_remove_tree_leaf(
                    store,
                    patched_rebased,
                    empty_tree_id,
                    new_r_p,
                    Some(conflict_entry),
                )?;
                handled_sources.insert(old_p.clone());
            }
        }
    }

    for (old_p, new_o_p) in &o_renames {
        if handled_sources.contains(old_p) {
            continue;
        }
        if can_place_tree_leaf(store, patched_rebased, new_o_p)?
            && can_place_tree_leaf(store, patched_base, new_o_p)?
            && let Some(b_e) = get_tree_leaf(store, patched_base, old_p)?
        {
            if let Some(r_e) = get_tree_leaf(store, patched_rebased, old_p)? {
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, old_p, None)?;
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, new_o_p, Some(b_e))?;
                patched_rebased =
                    set_or_remove_tree_leaf(store, patched_rebased, empty_tree_id, old_p, None)?;
                patched_rebased = set_or_remove_tree_leaf(
                    store,
                    patched_rebased,
                    empty_tree_id,
                    new_o_p,
                    Some(r_e),
                )?;
            } else if let Some(o_e) = get_tree_leaf(store, patched_onto, new_o_p)? {
                // Rename-vs-delete (`onto` renamed `old_p -> new_o_p`, `rebased` deleted `old_p`).
                patched_base =
                    set_or_remove_tree_leaf(store, patched_base, empty_tree_id, old_p, None)?;
                let conflict_entry = record_rename_conflict_entry(
                    store,
                    vec![side_from_entry(&b_e, ConflictRole::Base, context.base)],
                    vec![side_from_entry(&o_e, ConflictRole::OntoTarget, context.onto)],
                )?;
                patched_onto = set_or_remove_tree_leaf(
                    store,
                    patched_onto,
                    empty_tree_id,
                    new_o_p,
                    Some(conflict_entry),
                )?;
            }
        }
    }

    let (tid, _) = merge_tree_dir(
        store,
        Some(patched_base),
        Some(patched_rebased),
        Some(patched_onto),
        empty_tree_id,
        &[],
        context,
        conflicts,
    )?;
    Ok(tid)
}

/// Compute `Revision.changed` (`Vec<ChangedEntry>`) between `parent_tree_id` and `new_tree_id`,
/// classifying `Add`, `Mod`, `Del`, `Mode`, and `Rename` (§4.2, §19.2).
pub fn compute_changed_entries(
    store: &dyn StoreBackend,
    parent_tree_id: ObjectId,
    new_tree_id: ObjectId,
) -> Result<Vec<ChangedEntry>, MergeError> {
    if parent_tree_id == new_tree_id {
        return Ok(Vec::new());
    }
    let diff = collect_leaf_changes(store, parent_tree_id, new_tree_id)?;
    let renames = detect_renames(store, &diff)?;
    let renamed_targets: BTreeMap<&Vec<u8>, &Vec<u8>> =
        renames.iter().map(|(old_p, new_p)| (new_p, old_p)).collect();

    let mut out = Vec::new();

    for (old_p, old_e) in &diff.deleted {
        if renames.contains_key(old_p) {
            continue;
        }
        out.push(ChangedEntry {
            path: old_p.clone(),
            op: ChangedOp::Del,
            new_kind: None,
            new_id: None,
            old_kind: Some(old_e.kind),
            old_path: None,
        });
    }

    for (new_p, new_e) in &diff.added {
        if let Some(&old_p) = renamed_targets.get(new_p) {
            let old_e = &diff.deleted[old_p];
            out.push(ChangedEntry {
                path: new_p.clone(),
                op: ChangedOp::Rename,
                new_kind: Some(new_e.kind),
                new_id: Some(new_e.id),
                old_kind: Some(old_e.kind),
                old_path: Some(old_p.clone()),
            });
        } else {
            out.push(ChangedEntry {
                path: new_p.clone(),
                op: ChangedOp::Add,
                new_kind: Some(new_e.kind),
                new_id: Some(new_e.id),
                old_kind: None,
                old_path: None,
            });
        }
    }

    for (path, (old_e, new_e)) in &diff.modified {
        let op = if old_e.id == new_e.id && old_e.kind != new_e.kind {
            ChangedOp::Mode
        } else {
            ChangedOp::Mod
        };
        out.push(ChangedEntry {
            path: path.clone(),
            op,
            new_kind: Some(new_e.kind),
            new_id: Some(new_e.id),
            old_kind: Some(old_e.kind),
            old_path: None,
        });
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}
