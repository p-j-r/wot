//! Lazy on-first-request line blame (`KvPartition::Derived`, `kind = 2`, `subkey = path_id(8)|seq(8)`),
//! implementing `git blame --first-parent` linear history attribution semantics (§6, §20.1, §24.2).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use wot_model::{
    BlobObject, ByChain, CborError, CborValue, ChangedOp, EntryId, EntryKind, IntKeyMap,
    IntMapReader, PrincipalKind, RevisionObject, ViaEntry, WotObject,
};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::ancestry::read_ancestry_record;
use crate::history::blake3_trunc8;
use crate::{DERIVED_KIND_BLAME, DerivedError, derived_key, lookup_main_seq, scan_repo_main_seqs};

/// Single attributed line returned by `blame` (§6, §22.2 item 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameLine {
    /// 1-based line number in the target file.
    pub line_no: u32,
    /// Landed `main@N` sequence number that introduced or last modified this line (`0` if unlanded).
    pub main_seq: u64,
    /// Revision `ObjectId` that introduced or last modified this line.
    pub rev_id: ObjectId,
    /// Brain-stamped author attribution chain (`user_id`, `via`, `name`, `email`).
    pub by_chain: ByChain,
    /// Line text (without trailing newline).
    pub text: String,
}

/// Maximum target/parent file size allowed for line blame (`2 MiB`, §7 / Phase 3).
pub const MAX_BLAME_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum lines returned in one range-sliced blame call (`5,000`, §7 / Phase 3).
pub const MAX_BLAME_RANGE_LINES: u32 = 5_000;

/// Build the §20.1 `kind = 2` blame cache key: `repo_len_u16 | repo | 2 | path_id(8) | seq_u64_be(8)`.
#[must_use]
pub fn blame_cache_key(repo: &str, path: &str, main_seq: u64) -> Vec<u8> {
    let pid = blake3_trunc8(path.as_bytes());
    let mut sub = [0u8; 16];
    sub[..8].copy_from_slice(&pid);
    sub[8..].copy_from_slice(&main_seq.to_be_bytes());
    derived_key(repo, DERIVED_KIND_BLAME, &sub)
}

/// Immediately invalidate cached blame entries for `repo` (or a specific path) on `wot purge` (§5.3).
pub fn purge_blame_cache(
    store: &dyn StoreBackend,
    repo: &str,
    path_opt: Option<&str>,
) -> Result<usize, DerivedError> {
    let prefix = match path_opt {
        Some(p) => {
            let pid = blake3_trunc8(p.as_bytes());
            derived_key(repo, DERIVED_KIND_BLAME, &pid)
        }
        None => derived_key(repo, DERIVED_KIND_BLAME, &[]),
    };
    let entries = store.kv_prefix_scan(KvPartition::Derived, &prefix)?;
    let count = entries.len();
    if count > 0 {
        let mut batch = WriteBatch::new();
        for (k, _) in entries {
            batch.delete(KvPartition::Derived, k);
        }
        store.kv_write_batch(batch)?;
    }
    Ok(count)
}

/// Compute or load cached line blame for `(repo, path, main@main_seq)` using `--first-parent`
/// linear history semantics (following renames recorded in `Revision.changed`).
pub fn blame_at_main_seq(
    store: &dyn StoreBackend,
    repo: &str,
    path: &str,
    main_seq: u64,
) -> Result<Vec<BlameLine>, DerivedError> {
    blame_at_main_seq_with_mode(store, repo, path, main_seq, false)
}

/// Read-only-aware variant of [`blame_at_main_seq`]; skips `kv_put` caching when `read_only == true`.
pub fn blame_at_main_seq_with_mode(
    store: &dyn StoreBackend,
    repo: &str,
    path: &str,
    main_seq: u64,
    read_only: bool,
) -> Result<Vec<BlameLine>, DerivedError> {
    let cache_key = blame_cache_key(store_repo_norm(repo), path, main_seq);
    if let Some(cached_bytes) = store.kv_get(KvPartition::Derived, &cache_key)?
        && let Some(lines) = decode_cached_blame(store, &cached_bytes, path)?
    {
        return Ok(lines);
    }

    let Some(entry) = lookup_main_seq(store, repo, main_seq)? else {
        return Err(DerivedError::NotFound(format!("main@{main_seq}")));
    };

    let (lines, target_blob_id) =
        compute_blame_first_parent(store, repo, path, entry.revision_id, Some(main_seq))?;

    if !read_only {
        // Persist span metadata + `blob_id` in `KvPartition::Derived` (`kind = 2`).
        // Plaintext file contents are NEVER written to `fjall` (hydrated from pack CAS on read).
        let encoded = encode_cached_blame(path, &lines, &target_blob_id)?;
        store.kv_put(KvPartition::Derived, &cache_key, &encoded)?;
    }
    Ok(lines)
}

/// Compute line blame starting from an arbitrary revision `start_rev_id` (caching automatically
/// if `start_rev_id` corresponds to a landed `main@N`).
pub fn blame_at_revision(
    store: &dyn StoreBackend,
    repo: &str,
    path: &str,
    start_rev_id: ObjectId,
) -> Result<Vec<BlameLine>, DerivedError> {
    blame_at_revision_with_mode(store, repo, path, start_rev_id, false)
}

/// Read-only-aware variant of [`blame_at_revision`]; skips `kv_put` caching when `read_only == true`.
pub fn blame_at_revision_with_mode(
    store: &dyn StoreBackend,
    repo: &str,
    path: &str,
    start_rev_id: ObjectId,
    read_only: bool,
) -> Result<Vec<BlameLine>, DerivedError> {
    let rev_to_seq = build_rev_to_main_seq_map(store, repo)?;
    if let Some(&seq) = rev_to_seq.get(&start_rev_id) {
        return blame_at_main_seq_with_mode(store, repo, path, seq, read_only);
    }
    let (lines, _) = compute_blame_first_parent(store, repo, path, start_rev_id, None)?;
    Ok(lines)
}

/// Validate and slice attributed lines to an optional 1-based inclusive `[start_line..=end_line]` range
/// capped at [`MAX_BLAME_RANGE_LINES`].
pub fn slice_blame_lines(
    lines: Vec<BlameLine>,
    start_line: Option<u32>,
    end_line: Option<u32>,
) -> Result<Vec<BlameLine>, DerivedError> {
    if start_line.is_none() && end_line.is_none() {
        return Ok(lines);
    }
    let start = start_line.unwrap_or(1);
    if start == 0 {
        return Err(DerivedError::ConfigParse(
            "blame start_line must be >= 1".to_owned(),
        ));
    }
    if let Some(end) = end_line {
        if end < start {
            return Err(DerivedError::ConfigParse(format!(
                "blame end_line ({end}) must be >= start_line ({start})"
            )));
        }
        if end - start + 1 > MAX_BLAME_RANGE_LINES {
            return Err(DerivedError::LimitExceeded(format!(
                "blame line span ({}) exceeds max {} lines",
                end - start + 1,
                MAX_BLAME_RANGE_LINES
            )));
        }
    }
    let cap_end = end_line.unwrap_or_else(|| start.saturating_add(MAX_BLAME_RANGE_LINES - 1));
    Ok(lines
        .into_iter()
        .filter(|l| l.line_no >= start && l.line_no <= cap_end)
        .collect())
}

fn store_repo_norm(repo: &str) -> &str {
    repo
}

fn build_rev_to_main_seq_map(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<HashMap<ObjectId, u64>, DerivedError> {
    let entries = scan_repo_main_seqs(store, repo)?;
    Ok(entries
        .into_iter()
        .map(|(seq, e)| (e.revision_id, seq))
        .collect())
}

fn resolve_rev_main_seq(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    rev_to_seq: &HashMap<ObjectId, u64>,
) -> Result<u64, DerivedError> {
    if let Some(&seq) = rev_to_seq.get(rev_id) {
        return Ok(seq);
    }
    if let Some(anc) = read_ancestry_record(store, repo, rev_id)?
        && let Some(seq) = anc.main_seq
    {
        return Ok(seq);
    }
    Ok(0)
}

fn compute_blame_first_parent(
    store: &dyn StoreBackend,
    repo: &str,
    initial_path: &str,
    start_rev_id: ObjectId,
    start_seq_hint: Option<u64>,
) -> Result<(Vec<BlameLine>, ObjectId), DerivedError> {
    let rev_to_seq = build_rev_to_main_seq_map(store, repo)?;
    let start_rev = load_revision(store, &start_rev_id)?;

    let Some(start_blob_id) = lookup_file_blob_in_tree(store, &start_rev.tree, initial_path)?
    else {
        return Err(DerivedError::NotFound(format!(
            "path `{initial_path}` at {start_rev_id}"
        )));
    };

    let target_bytes = load_full_blob_bytes(store, &start_blob_id)?;
    let target_lines = split_lines_lossy(&target_bytes);
    if target_lines.is_empty() {
        return Ok((Vec::new(), start_blob_id));
    }

    let n_lines = target_lines.len();
    let mut attributions: Vec<Option<(u64, ObjectId, ByChain)>> = vec![None; n_lines];
    // `(orig_target_idx, current_line_idx_in_curr_file)`
    let mut active: Vec<(usize, usize)> = (0..n_lines).map(|i| (i, i)).collect();

    let mut curr_rev_id = start_rev_id;
    let mut curr_rev = start_rev;
    let mut curr_blob_id = start_blob_id;
    let mut curr_lines = target_lines.clone();
    let mut curr_path = initial_path.to_owned();
    let mut curr_seq = match start_seq_hint {
        Some(s) => s,
        None => resolve_rev_main_seq(store, repo, &curr_rev_id, &rev_to_seq)?,
    };

    while !active.is_empty() {
        let Some(&parent_rev_id) = curr_rev.parents.first() else {
            // Reached root commit along `--first-parent`: attribute all remaining lines here.
            for (orig_idx, _) in active.drain(..) {
                attributions[orig_idx] =
                    Some((curr_seq, curr_rev_id, curr_rev.by.clone()));
            }
            break;
        };

        // Follow file rename along first-parent if recorded in `curr_rev.changed`.
        let parent_path = find_rename_old_path(&curr_rev, &curr_path)
            .unwrap_or_else(|| curr_path.clone());

        let parent_rev = load_revision(store, &parent_rev_id)?;
        let parent_seq = resolve_rev_main_seq(store, repo, &parent_rev_id, &rev_to_seq)?;

        let Some(parent_blob_id) = lookup_file_blob_in_tree(store, &parent_rev.tree, &parent_path)?
        else {
            // File did not exist in `parent_rev`: introduced in `curr_rev`!
            for (orig_idx, _) in active.drain(..) {
                attributions[orig_idx] =
                    Some((curr_seq, curr_rev_id, curr_rev.by.clone()));
            }
            break;
        };

        if parent_blob_id == curr_blob_id {
            // Identical blob hash -> zero lines changed in `curr_rev`; fast-skip blob read & diff!
            curr_rev_id = parent_rev_id;
            curr_rev = parent_rev;
            curr_seq = parent_seq;
            curr_path = parent_path;
            continue;
        }

        let parent_bytes = match load_full_blob_bytes(store, &parent_blob_id) {
            Ok(b) => b,
            Err(DerivedError::Store(StoreError::Purged(_))) => {
                // Historical ancestor was purged: attribute remaining unresolved lines to `curr_rev`.
                for (orig_idx, _) in active.drain(..) {
                    attributions[orig_idx] =
                        Some((curr_seq, curr_rev_id, curr_rev.by.clone()));
                }
                break;
            }
            Err(e) => return Err(e),
        };
        let parent_lines = split_lines_lossy(&parent_bytes);

        // Compute line-to-line correspondence (`curr_idx -> Option<parent_idx>`) via anchored Myers/LCS.
        let curr_to_parent = match_unchanged_lines(&parent_lines, &curr_lines);

        let mut next_active = Vec::with_capacity(active.len());
        for (orig_idx, curr_line_idx) in active {
            if let Some(parent_line_idx) = curr_to_parent[curr_line_idx] {
                next_active.push((orig_idx, parent_line_idx));
            } else {
                attributions[orig_idx] =
                    Some((curr_seq, curr_rev_id, curr_rev.by.clone()));
            }
        }

        active = next_active;
        curr_rev_id = parent_rev_id;
        curr_rev = parent_rev;
        curr_seq = parent_seq;
        curr_blob_id = parent_blob_id;
        curr_lines = parent_lines;
        curr_path = parent_path;
    }

    let mut out = Vec::with_capacity(n_lines);
    for (idx, text) in target_lines.into_iter().enumerate() {
        let (seq, rev_id, by_chain) = attributions[idx]
            .take()
            .expect("every line attributed during first-parent walk");
        out.push(BlameLine {
            line_no: u32::try_from(idx + 1).unwrap_or(u32::MAX),
            main_seq: seq,
            rev_id,
            by_chain,
            text,
        });
    }
    Ok((out, start_blob_id))
}

fn find_rename_old_path(rev: &RevisionObject, curr_path: &str) -> Option<String> {
    for c in &rev.changed {
        if c.op == ChangedOp::Rename
            && c.path == curr_path.as_bytes()
            && let Some(ref old_p) = c.old_path
            && let Ok(s) = std::str::from_utf8(old_p)
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn load_revision(
    store: &dyn StoreBackend,
    rev_id: &ObjectId,
) -> Result<RevisionObject, DerivedError> {
    let obj = store.get_model_object(rev_id)?;
    match obj {
        WotObject::Revision(r) => Ok(r),
        other => Err(DerivedError::CorruptData(format!(
            "expected Revision at {rev_id}, got {:?}",
            other.tag()
        ))),
    }
}

fn lookup_file_blob_in_tree(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
    path: &str,
) -> Result<Option<ObjectId>, DerivedError> {
    let norm = path.trim_matches('/');
    if norm.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = norm.split('/').collect();
    let mut curr_tree_id = *root_tree_id;

    for (i, comp) in parts.iter().enumerate() {
        let obj = store.get_model_object(&curr_tree_id)?;
        let WotObject::Tree(tree) = obj else {
            return Err(DerivedError::CorruptData(format!(
                "expected Tree at {curr_tree_id}"
            )));
        };
        let Some(entry) = tree.entries.iter().find(|e| e.name == comp.as_bytes()) else {
            return Ok(None);
        };
        let is_last = i + 1 == parts.len();
        if is_last {
            return match (entry.kind, entry.id) {
                (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => Ok(Some(blob_id)),
                _ => Ok(None),
            };
        } else {
            match (entry.kind, entry.id) {
                (EntryKind::Tree, EntryId::Wot(sub_id)) => curr_tree_id = sub_id,
                _ => return Ok(None),
            }
        }
    }
    Ok(None)
}

fn load_full_blob_bytes(
    store: &dyn StoreBackend,
    blob_id: &ObjectId,
) -> Result<Vec<u8>, DerivedError> {
    let obj = store.get_model_object(blob_id)?;
    let WotObject::Blob(blob) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Blob at {blob_id}, got {:?}",
            obj.tag()
        )));
    };
    if blob.total_size() > MAX_BLAME_FILE_BYTES as u64 {
        return Err(DerivedError::LimitExceeded(format!(
            "file size {} bytes exceeds blame cap of {} bytes",
            blob.total_size(),
            MAX_BLAME_FILE_BYTES
        )));
    }
    match blob {
        BlobObject::Inline(data) => Ok(data),
        BlobObject::Chunked { total_size, chunks } => {
            let mut out = Vec::with_capacity(total_size as usize);
            for c in chunks {
                match store.get_model_object(&c.chunk_id)? {
                    WotObject::Chunk(chunk) => out.extend_from_slice(&chunk.data),
                    other => {
                        return Err(DerivedError::CorruptData(format!(
                            "expected Chunk at {}, got {:?}",
                            c.chunk_id,
                            other.tag()
                        )));
                    }
                }
            }
            Ok(out)
        }
    }
}

fn split_lines_lossy(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let cow = String::from_utf8_lossy(bytes);
    cow.lines().map(str::to_owned).collect()
}

/// Map each line index in `new_lines` to `Some(old_line_idx)` when unchanged from `old_lines`,
/// or `None` when added/modified in `new_lines`.
///
/// Uses common prefix/suffix trimming + unique-line patience anchors + LCS dynamic programming
/// so both normal edits and large files attribute unchanged lines accurately.
fn match_unchanged_lines(old_lines: &[String], new_lines: &[String]) -> Vec<Option<usize>> {
    let mut mapping = vec![None; new_lines.len()];
    match_slice_range(old_lines, 0, old_lines.len(), new_lines, 0, new_lines.len(), &mut mapping);
    mapping
}

fn run_dp_lcs(
    old_lines: &[String],
    old_start: usize,
    m0: usize,
    new_lines: &[String],
    new_start: usize,
    n0: usize,
    mapping: &mut [Option<usize>],
) {
    let cols = n0 + 1;
    let mut dp = vec![0u32; (m0 + 1) * cols];
    for i in (0..m0).rev() {
        for j in (0..n0).rev() {
            dp[i * cols + j] = if old_lines[old_start + i] == new_lines[new_start + j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < m0 && j < n0 {
        if old_lines[old_start + i] == new_lines[new_start + j] {
            mapping[new_start + j] = Some(old_start + i);
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
}

fn match_slice_range(
    old_lines: &[String],
    mut old_start: usize,
    mut old_end: usize,
    new_lines: &[String],
    mut new_start: usize,
    mut new_end: usize,
    mapping: &mut [Option<usize>],
) {
    // 1. Trim identical leading lines first (preserves earliest natural matches).
    while old_start < old_end
        && new_start < new_end
        && old_lines[old_start] == new_lines[new_start]
    {
        mapping[new_start] = Some(old_start);
        old_start += 1;
        new_start += 1;
    }

    let mut m0 = old_end - old_start;
    let mut n0 = new_end - new_start;
    if m0 == 0 || n0 == 0 {
        return;
    }

    // 2. Direct DP LCS when subproblem fits comfortably in memory (`m * n <= 250_000`),
    //    preserving earliest natural line matches (so closing braces stay bound to their original function).
    if m0.saturating_mul(n0) <= 250_000 {
        run_dp_lcs(
            old_lines,
            old_start,
            m0,
            new_lines,
            new_start,
            n0,
            mapping,
        );
        return;
    }

    // 3. For oversized hunks (`m * n > 250_000`), trim matching suffix borders too so
    //    large insertions in the middle can still shrink into DP budget.
    while old_start < old_end
        && new_start < new_end
        && old_lines[old_end - 1] == new_lines[new_end - 1]
    {
        mapping[new_end - 1] = Some(old_end - 1);
        old_end -= 1;
        new_end -= 1;
    }

    m0 = old_end - old_start;
    n0 = new_end - new_start;
    if m0 == 0 || n0 == 0 {
        return;
    }
    if m0.saturating_mul(n0) <= 250_000 {
        run_dp_lcs(
            old_lines,
            old_start,
            m0,
            new_lines,
            new_start,
            n0,
            mapping,
        );
        return;
    }

    // 4. Patience unique-line anchor LIS splitting for huge files (`m * n > 250_000`).
    let mut old_counts: HashMap<&str, Option<usize>> = HashMap::new();
    for (idx, line) in old_lines.iter().enumerate().take(old_end).skip(old_start) {
        old_counts
            .entry(line.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(idx));
    }
    let mut new_counts: HashMap<&str, Option<usize>> = HashMap::new();
    for (idx, line) in new_lines.iter().enumerate().take(new_end).skip(new_start) {
        new_counts
            .entry(line.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(idx));
    }

    // Collect `(old_idx, new_idx)` pairs for lines appearing uniquely in both slices.
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (idx, line) in new_lines.iter().enumerate().take(new_end).skip(new_start) {
        let s = line.as_str();
        if let (Some(Some(o_idx)), Some(Some(n_idx))) = (old_counts.get(s), new_counts.get(s))
            && *n_idx == idx
        {
            pairs.push((*o_idx, idx));
        }
    }

    if !pairs.is_empty() {
        // Longest Increasing Subsequence over `old_idx` (since `new_idx` is strictly increasing).
        let mut tails: Vec<usize> = Vec::new();
        let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
        for i in 0..pairs.len() {
            let pos = tails.partition_point(|&t_idx| pairs[t_idx].0 < pairs[i].0);
            if pos > 0 {
                prev[i] = Some(tails[pos - 1]);
            }
            if pos == tails.len() {
                tails.push(i);
            } else {
                tails[pos] = i;
            }
        }
        let mut anchors = Vec::with_capacity(tails.len());
        let mut cur = tails.last().copied();
        while let Some(idx) = cur {
            anchors.push(pairs[idx]);
            cur = prev[idx];
        }
        anchors.reverse();

        let mut prev_o = old_start;
        let mut prev_n = new_start;
        for (ao, an) in anchors {
            match_slice_range(old_lines, prev_o, ao, new_lines, prev_n, an, mapping);
            mapping[an] = Some(ao);
            prev_o = ao + 1;
            prev_n = an + 1;
        }
        match_slice_range(old_lines, prev_o, old_end, new_lines, prev_n, new_end, mapping);
    } else {
        // Monotonic in-order greedy fallback for huge repetitive slices with no unique anchors.
        let mut pos_by_line: HashMap<&str, Vec<usize>> = HashMap::new();
        for (idx, line) in old_lines.iter().enumerate().take(old_end).skip(old_start) {
            pos_by_line.entry(line.as_str()).or_default().push(idx);
        }
        let mut min_old = old_start;
        for (new_idx, line) in new_lines.iter().enumerate().take(new_end).skip(new_start) {
            if let Some(positions) = pos_by_line.get(line.as_str()) {
                let p = positions.partition_point(|&o| o < min_old);
                if let Some(&o_idx) = positions.get(p) {
                    mapping[new_idx] = Some(o_idx);
                    min_old = o_idx + 1;
                }
            }
        }
    }
}

// ── Deterministic CBOR Encoding for Cached Blame Spans (`kind = 2`) ─────────

fn encode_cached_blame(
    path: &str,
    lines: &[BlameLine],
    blob_id: &ObjectId,
) -> Result<Vec<u8>, CborError> {
    // Encode span metadata WITHOUT plaintext lines so `fjall` never stores file content (§5.2):
    // `{ 0: path_tstr, 1: revisions [{0: main_seq, 1: rev_id, 2: by}], 2: spans [{0: start_line, 1: count, 2: rev_table_idx}], 3: blob_id_bstr(32) }`.
    let mut rev_table: Vec<(u64, ObjectId, ByChain)> = Vec::new();
    let mut spans: Vec<(u32, u32, u32)> = Vec::new();

    for line in lines {
        let key = (line.main_seq, line.rev_id, line.by_chain.clone());
        let r_idx = if let Some(pos) = rev_table.iter().position(|r| r == &key) {
            pos as u32
        } else {
            let idx = rev_table.len() as u32;
            rev_table.push(key);
            idx
        };
        if let Some(last) = spans.last_mut()
            && last.2 == r_idx
            && last.0 + last.1 == line.line_no
        {
            last.1 += 1;
        } else {
            spans.push((line.line_no, 1, r_idx));
        }
    }

    let rev_arr = rev_table
        .into_iter()
        .map(|(seq, rev_id, by)| {
            let mut rm = IntKeyMap::new();
            rm.insert(0, CborValue::uint(seq));
            rm.insert(1, CborValue::bytes(rev_id.as_bytes().as_slice()));
            rm.insert(2, encode_by_chain(&by));
            rm.into_value()
        })
        .collect();

    let span_arr = spans
        .into_iter()
        .map(|(start, count, r_idx)| {
            let mut sm = IntKeyMap::new();
            sm.insert(0, CborValue::uint(u64::from(start)));
            sm.insert(1, CborValue::uint(u64::from(count)));
            sm.insert(2, CborValue::uint(u64::from(r_idx)));
            sm.into_value()
        })
        .collect();

    let mut root = IntKeyMap::new();
    root.insert(0, CborValue::text(path));
    root.insert(1, CborValue::Array(rev_arr));
    root.insert(2, CborValue::Array(span_arr));
    root.insert(3, CborValue::bytes(blob_id.as_bytes().as_slice()));
    root.encode()
}

fn decode_cached_blame(
    store: &dyn StoreBackend,
    bytes: &[u8],
    expected_path: &str,
) -> Result<Option<Vec<BlameLine>>, DerivedError> {
    let val = CborValue::decode(bytes)?;
    let mut r =
        IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
    let CborValue::Text(stored_path) = r.take_req(0).map_err(DerivedError::CorruptData)? else {
        return Err(DerivedError::CorruptData(
            "blame path must be CBOR text".to_owned(),
        ));
    };
    if stored_path != expected_path {
        // Guard against an 8-byte `blake3_trunc8` path_id collision: recompute cleanly on mismatch.
        return Ok(None);
    }
    let CborValue::Array(raw_revs) = r.take_req(1).map_err(DerivedError::CorruptData)? else {
        return Err(DerivedError::CorruptData(
            "blame rev_table must be CBOR array".to_owned(),
        ));
    };
    let mut rev_table = Vec::with_capacity(raw_revs.len());
    for item in raw_revs {
        let mut rr =
            IntMapReader::from_value(item).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let seq = rr
            .take_req(0)
            .map_err(DerivedError::CorruptData)?
            .as_u64()?;
        let CborValue::Bytes(id_b) = rr.take_req(1).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "blame rev_id must be bytes".to_owned(),
            ));
        };
        let rev_id =
            ObjectId::from_slice(id_b).map_err(|e| DerivedError::CorruptData(e.to_string()))?;
        let by = decode_by_chain(rr.take_req(2).map_err(DerivedError::CorruptData)?)?;
        rr.finish().map_err(DerivedError::CorruptData)?;
        rev_table.push((seq, rev_id, by));
    }

    let CborValue::Array(raw_spans) = r.take_req(2).map_err(DerivedError::CorruptData)? else {
        return Err(DerivedError::CorruptData(
            "blame spans must be CBOR array".to_owned(),
        ));
    };
    let blob_id = match r.take_req(3).map_err(DerivedError::CorruptData)? {
        CborValue::Bytes(id_b) if id_b.len() == 32 => {
            ObjectId::from_slice(id_b).map_err(|e| DerivedError::CorruptData(e.to_string()))?
        }
        // Legacy cached entries storing inline texts array: treat as miss and recompute without plaintext in KV.
        CborValue::Array(_) => return Ok(None),
        _ => {
            return Err(DerivedError::CorruptData(
                "blame blob_id must be 32-byte bytes".to_owned(),
            ));
        }
    };
    r.finish().map_err(DerivedError::CorruptData)?;

    // Hydrate plaintext lines on demand from pack CAS (enforces `StoreError::Purged` fail-closed).
    let raw_bytes = load_full_blob_bytes(store, &blob_id)?;
    let raw_lines = split_lines_lossy(&raw_bytes);

    let total_span_lines: usize = raw_spans
        .iter()
        .filter_map(|sp| IntMapReader::from_value(sp).ok()?.take_req(1).ok()?.as_u32().ok())
        .map(|c| c as usize)
        .sum();
    if total_span_lines != raw_lines.len() {
        return Ok(None);
    }

    let mut out = Vec::with_capacity(raw_lines.len());
    let mut line_iter = raw_lines.into_iter();
    for sp in raw_spans {
        let mut sr =
            IntMapReader::from_value(sp).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let start = sr
            .take_req(0)
            .map_err(DerivedError::CorruptData)?
            .as_u32()?;
        let count = sr
            .take_req(1)
            .map_err(DerivedError::CorruptData)?
            .as_u32()?;
        let r_idx = sr
            .take_req(2)
            .map_err(DerivedError::CorruptData)?
            .as_u32()? as usize;
        sr.finish().map_err(DerivedError::CorruptData)?;

        let Some((seq, rev_id, by)) = rev_table.get(r_idx) else {
            return Err(DerivedError::CorruptData(
                "blame span rev_table index out of bounds".to_owned(),
            ));
        };
        for offset in 0..count {
            let Some(t) = line_iter.next() else {
                return Ok(None);
            };
            out.push(BlameLine {
                line_no: start + offset,
                main_seq: *seq,
                rev_id: *rev_id,
                by_chain: by.clone(),
                text: t,
            });
        }
    }

    Ok(Some(out))
}

fn encode_by_chain(by: &ByChain) -> CborValue {
    let mut m = IntKeyMap::new();
    m.insert(0, CborValue::text(by.user_id.as_str()));
    if !by.via.is_empty() {
        m.insert(
            1,
            CborValue::Array(
                by.via
                    .iter()
                    .map(|v| {
                        let mut vm = IntKeyMap::new();
                        vm.insert(0, CborValue::uint(u64::from(v.kind.to_u8())));
                        vm.insert(1, CborValue::text(v.id.as_str()));
                        vm.into_value()
                    })
                    .collect(),
            ),
        );
    }
    m.insert(2, CborValue::text(by.name.as_str()));
    m.insert(3, CborValue::text(by.email.as_str()));
    m.into_value()
}

fn decode_by_chain(val: &CborValue) -> Result<ByChain, DerivedError> {
    let mut r =
        IntMapReader::from_value(val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
    let CborValue::Text(user_id) = r.take_req(0).map_err(DerivedError::CorruptData)? else {
        return Err(DerivedError::CorruptData(
            "by.user_id must be text".to_owned(),
        ));
    };
    let via = if let Some(CborValue::Array(items)) = r.take_opt(1) {
        let mut v = Vec::with_capacity(items.len());
        for item in items {
            let mut vr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let kind = PrincipalKind::from_u8(
                vr.take_req(0)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )
            .map_err(|e| DerivedError::CorruptData(e.to_string()))?;
            let CborValue::Text(id) = vr.take_req(1).map_err(DerivedError::CorruptData)? else {
                return Err(DerivedError::CorruptData("via.id must be text".to_owned()));
            };
            vr.finish().map_err(DerivedError::CorruptData)?;
            v.push(ViaEntry {
                kind,
                id: id.clone(),
            });
        }
        v
    } else {
        Vec::new()
    };
    let CborValue::Text(name) = r.take_req(2).map_err(DerivedError::CorruptData)? else {
        return Err(DerivedError::CorruptData("by.name must be text".to_owned()));
    };
    let CborValue::Text(email) = r.take_req(3).map_err(DerivedError::CorruptData)? else {
        return Err(DerivedError::CorruptData(
            "by.email must be text".to_owned(),
        ));
    };
    r.finish().map_err(DerivedError::CorruptData)?;
    Ok(ByChain {
        user_id: user_id.clone(),
        via,
        name: name.clone(),
        email: email.clone(),
    })
}
