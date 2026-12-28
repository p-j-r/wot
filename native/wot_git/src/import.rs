//! Import from a local repository, bare repository or `git bundle` into the Wot store.
//!
//! Order of operations (so that a rejected import has **no side effects**):
//!
//! 1. discover the not-yet-imported commits (parents first),
//! 2. run the §4.3 sanitizer over every one of their trees (reads only),
//! 3. convert blobs → trees → revisions and write them (objects before `git_map`/`main_seq`),
//! 4. append the first-parent line of the new commits to `main_seq`.
//!
//! Imported revisions are stamped with `by = root owner via machine wot-git`, carry the git author
//! text in `git_author`, and the metadata Wot does not model (GPG headers, extra headers, committer
//! identity, unusual modes, empty directories, non-UTF-8 messages) in `git_meta_hash` +
//! `git_map`, so [`crate::export`] reproduces the original SHA-1.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use serde_json::{Value, json};
use wot_model::{
    BlobObject, CHUNK_MIN_BYTES, CborValue, ChangeId, ChunkObject, EntryId, EntryKind,
    GitUnusualMode, IntKeyMap, IntMapReader, MAX_TREE_ENTRIES, Provenance, RevisionObject,
    Timestamps, TreeEntry, TreeObject, WotObject, chunk_blob_bytes, ref_genesis_sha256,
    ref_log_entry_sha256, validate_repo_id,
};
use wot_proto::{ObjectId, Sha256Id};
use wot_store::fjall_kv::{change_ids_fwd_key, change_ids_rev_key, ref_heads_key, ref_logs_key};
use wot_store::{KvPartition, StoreBackend, WriteBatch, shard_for_ref};

use crate::changes::{TreeCache, diff_trees};
use crate::meta::{
    GIT_KIND_COMMIT, GIT_MAP_REVERSE_PRESENCE, GitMapEntry, ImportIdentity, ObjKind,
    canonical_extra_for_commit, classify_mode, derive_change_id, encode_commit, git_hash_for,
    git_map_forward_key, git_map_reverse_key, is_lfs_pointer, main_seq_key, main_seq_prefix,
    main_seq_value, parse_commit, parse_ident, parse_main_seq_value, parse_tree_with,
};
use crate::sanitize::{MAX_TREE_DEPTH, Mode, Sanitizer, Warnings};
use crate::source::{GitSource, ObjectSource};
use crate::{GitError, GitHashKind, GitOid, Result, oid_hex, parse_oid};

/// Import parameters.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Wot repository ID (`git_map` / `main_seq` are keyed by it).
    pub repo_id: String,
    /// Branch / ref to import (short or full name); default `HEAD`, `main`, `master`.
    pub branch: Option<String>,
    /// Skip commits already present in `git_map` (and anything below them).
    pub incremental: bool,
    /// Import only up to this commit (hex), instead of the branch tip.
    pub until: Option<String>,
    /// Attribution of imported revisions.
    pub identity: ImportIdentity,
    /// Fixed `landed_ns` for every `main_seq` row (default: each commit's committer time).
    pub landed_ns_override: Option<i64>,
    /// Append the first-parent line to `main_seq` (default `true`).
    pub assign_main_seq: bool,
    /// Permit importing when `main` rewound or diverged onto an already-known commit (default `false`).
    pub allow_diverged: bool,
}

impl ImportOptions {
    /// Defaults for `repo_id`.
    #[must_use]
    pub fn new(repo_id: impl Into<String>) -> Self {
        Self {
            repo_id: repo_id.into(),
            branch: None,
            incremental: true,
            until: None,
            identity: ImportIdentity::default(),
            landed_ns_override: None,
            assign_main_seq: true,
            allow_diverged: false,
        }
    }
}

/// The host history no longer extends Wot's `main` (a direct push overtook an export).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// Revision of the host tip (imported, but **not** appended to `main_seq`).
    pub host_tip_rev: ObjectId,
    /// `main_seq` of the last revision both histories share, if any.
    pub base_main_seq: Option<u64>,
    /// Current `main@tip` sequence and revision.
    pub main_tip_seq: u64,
    pub main_tip_rev: ObjectId,
}

/// What an import did.
#[derive(Debug, Clone)]
pub struct ImportReport {
    pub object_format: GitHashKind,
    pub source_ref: String,
    pub tip_git_oid: GitOid,
    pub tip_rev: ObjectId,
    /// Commits converted by this run.
    pub imported: usize,
    /// Commits skipped because `git_map` already knew them (incremental mode).
    pub already_known: usize,
    /// New `main_seq` rows `(seq, revision)`.
    pub main_entries: Vec<(u64, ObjectId)>,
    /// `(git oid, revision)` for every commit converted by this run, parents first.
    pub commits: Vec<(GitOid, ObjectId)>,
    /// Non-blocking `case_collisions` / `windows_unsafe` findings.
    pub warnings: Warnings,
    /// Number of LFS pointer files kept verbatim (never fetched).
    pub lfs_pointers: usize,
    /// Commits carrying unusual modes / empty directories.
    pub commits_with_unusual_modes: usize,
    pub diverged: Option<Divergence>,
}

impl ImportReport {
    /// JSON form for the wire.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "object_format": self.object_format.as_str(),
            "source_ref": self.source_ref,
            "tip_git_oid": oid_hex(&self.tip_git_oid),
            "tip_rev": self.tip_rev.to_prefixed_string(),
            "imported": self.imported,
            "already_known": self.already_known,
            "main_seq_first": self.main_entries.first().map(|e| e.0),
            "main_seq_last": self.main_entries.last().map(|e| e.0),
            "main_entries": self.main_entries.iter().map(|(s, r)| json!({"seq": s, "rev": r.to_prefixed_string()})).collect::<Vec<_>>(),
            "commits": self.commits.iter().map(|(g, r)| json!({"git": oid_hex(g), "rev": r.to_prefixed_string()})).collect::<Vec<_>>(),
            "warnings": self.warnings.to_json(),
            "lfs_pointers": self.lfs_pointers,
            "commits_with_unusual_modes": self.commits_with_unusual_modes,
            "diverged": self.diverged.as_ref().map(|d| json!({
                "host_tip_rev": d.host_tip_rev.to_prefixed_string(),
                "base_main_seq": d.base_main_seq,
                "main_tip_seq": d.main_tip_seq,
                "main_tip_rev": d.main_tip_rev.to_prefixed_string(),
            })),
        })
    }
}

// ── git_map helpers ─────────────────────────────────────────────────────────

/// Look up the forward `git_map` entry of a git commit.
pub fn read_map_entry(
    store: &dyn StoreBackend,
    repo: &str,
    oid: &GitOid,
) -> Result<Option<GitMapEntry>> {
    match store.kv_get(KvPartition::GitMap, &git_map_forward_key(repo, oid)?)? {
        Some(v) => Ok(Some(GitMapEntry::from_cbor_bytes(&v)?)),
        None => Ok(None),
    }
}

/// Queue the forward + reverse `git_map` rows for `oid` in `batch`.
pub fn queue_map_entry(
    batch: &mut WriteBatch,
    repo: &str,
    oid: &GitOid,
    entry: &GitMapEntry,
) -> Result<()> {
    batch.put(
        KvPartition::GitMap,
        git_map_forward_key(repo, oid)?,
        entry.to_cbor_bytes()?,
    );
    batch.put(
        KvPartition::GitMap,
        git_map_reverse_key(repo, &entry.wot_id, oid)?,
        GIT_MAP_REVERSE_PRESENCE.to_vec(),
    );
    Ok(())
}

/// All `main_seq` rows of `repo`, ascending: `(seq, revision, tree, landed_ns)`.
pub fn read_main_seq(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Vec<(u64, ObjectId, ObjectId, i64)>> {
    let prefix = main_seq_prefix(repo)?;
    let mut out = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::MainSeq, &prefix)? {
        let Some(seq_bytes) = k.get(prefix.len()..).filter(|s| s.len() == 8) else {
            continue;
        };
        let mut b = [0u8; 8];
        b.copy_from_slice(seq_bytes);
        let (rev, tree, ns) = parse_main_seq_value(&v)?;
        out.push((u64::from_be_bytes(b), rev, tree, ns));
    }
    out.sort_by_key(|e| e.0);
    Ok(out)
}

// ── blob / tree conversion ──────────────────────────────────────────────────

#[derive(Clone)]
struct TreeConv {
    id: ObjectId,
    size: u64,
    expanded_entries: u64,
    is_empty: bool,
    /// Unusual modes below this tree, paths relative to it.
    unusual: Rc<Vec<(Vec<u8>, u32)>>,
    /// Empty directories below this tree, paths relative to it.
    empties: Rc<Vec<Vec<u8>>>,
}

struct Converter<'a> {
    store: &'a dyn StoreBackend,
    src: &'a dyn ObjectSource,
    blobs: HashMap<GitOid, (ObjectId, u64)>,
    trees: HashMap<GitOid, TreeConv>,
    lfs_pointers: usize,
}

fn prefixed(prefix: &[u8], rel: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(prefix.len() + 1 + rel.len());
    p.extend_from_slice(prefix);
    p.push(b'/');
    p.extend_from_slice(rel);
    p
}

impl<'a> Converter<'a> {
    fn blob(&mut self, oid: &GitOid, count_lfs: bool) -> Result<(ObjectId, u64)> {
        if let Some(x) = self.blobs.get(oid) {
            return Ok(*x);
        }
        let (kind, data) = self.src.read(oid)?;
        if kind != ObjKind::Blob {
            return Err(GitError::Repo(format!("{} is not a blob", oid_hex(oid))));
        }
        if count_lfs && is_lfs_pointer(&data) {
            self.lfs_pointers += 1;
        }
        let size = data.len() as u64;
        let id = if data.len() <= CHUNK_MIN_BYTES {
            self.store
                .put_model_object(&WotObject::Blob(BlobObject::Inline(data)))?
        } else {
            let cb = chunk_blob_bytes(&data)
                .map_err(|e| GitError::Invalid(format!("chunking {}: {e}", oid_hex(oid))))?;
            for c in cb.chunks {
                self.store
                    .put_model_object(&WotObject::Chunk(ChunkObject { data: c.data }))?;
            }
            self.store.put_model_object(&WotObject::Blob(cb.blob))?
        };
        self.blobs.insert(*oid, (id, size));
        Ok((id, size))
    }

    fn tree(&mut self, oid: &GitOid) -> Result<TreeConv> {
        self.tree_at(oid, 0)
    }

    fn tree_at(&mut self, oid: &GitOid, depth: usize) -> Result<TreeConv> {
        if depth > MAX_TREE_DEPTH {
            return Err(GitError::Invalid(format!(
                "directory nesting exceeds maximum depth {MAX_TREE_DEPTH}"
            )));
        }
        if let Some(t) = self.trees.get(oid) {
            return Ok(t.clone());
        }
        let (kind, data) = self.src.read(oid)?;
        if kind != ObjKind::Tree {
            return Err(GitError::Repo(format!("{} is not a tree", oid_hex(oid))));
        }
        let raw = parse_tree_with(&data, oid.kind())?;
        if raw.len() > MAX_TREE_ENTRIES {
            return Err(GitError::Invalid(format!(
                "tree has {} entries, maximum is {MAX_TREE_ENTRIES}",
                raw.len()
            )));
        }
        let mut entries = Vec::with_capacity(raw.len());
        let mut unusual: Vec<(Vec<u8>, u32)> = Vec::new();
        let mut empties: Vec<Vec<u8>> = Vec::new();
        let mut total = 0u64;
        let mut expanded_entries = raw.len() as u64;
        for e in &raw {
            let (ek, is_unusual) = classify_mode(e.mode)
                .ok_or_else(|| GitError::Repo(format!("unsupported tree mode {:o}", e.mode)))?;
            if is_unusual {
                unusual.push((e.name.clone(), e.mode));
            }
            let (id, size) = match ek {
                EntryKind::Tree => {
                    let sub = self.tree_at(&e.oid, depth + 1)?;
                    expanded_entries = expanded_entries
                        .checked_add(sub.expanded_entries)
                        .filter(|&n| n <= MAX_TREE_ENTRIES as u64)
                        .ok_or_else(|| {
                            GitError::Invalid(format!(
                                "expanded tree entries exceed maximum {MAX_TREE_ENTRIES}"
                            ))
                        })?;
                    if sub.is_empty {
                        empties.push(e.name.clone());
                    }
                    for (p, m) in sub.unusual.iter() {
                        unusual.push((prefixed(&e.name, p), *m));
                    }
                    for p in sub.empties.iter() {
                        empties.push(prefixed(&e.name, p));
                    }
                    (EntryId::Wot(sub.id), sub.size)
                }
                EntryKind::File | EntryKind::Exec => {
                    let (id, size) = self.blob(&e.oid, true)?;
                    (EntryId::Wot(id), size)
                }
                EntryKind::Symlink => {
                    let (id, size) = self.blob(&e.oid, false)?;
                    (EntryId::Wot(id), size)
                }
                EntryKind::Gitlink => match e.oid {
                    GitOid::Sha1(arr) => (EntryId::GitOid(arr), 20),
                    GitOid::Sha256(arr) => (EntryId::GitSha256(arr), 32),
                },
                EntryKind::Conflict => {
                    return Err(GitError::Repo("conflict entry in git tree".into()));
                }
            };
            total = total
                .checked_add(size)
                .ok_or_else(|| GitError::Invalid("tree byte size overflow".into()))?;
            entries.push(TreeEntry {
                name: e.name.clone(),
                kind: ek,
                id,
                size,
            });
        }
        let is_empty = entries.is_empty();
        let tree = TreeObject::new(entries, None)?;
        let id = self.store.put_model_object(&WotObject::Tree(tree))?;
        let conv = TreeConv {
            id,
            size: total,
            expanded_entries,
            is_empty,
            unusual: Rc::new(unusual),
            empties: Rc::new(empties),
        };
        self.trees.insert(*oid, conv.clone());
        Ok(conv)
    }
}

struct Discovered {
    oid: GitOid,
    tree: GitOid,
    first_parent: Option<GitOid>,
}

fn secs_to_ns(secs: i64) -> i64 {
    secs.saturating_mul(1_000_000_000)
}

// ── the import ──────────────────────────────────────────────────────────────

fn verify_known_commit(
    store: &dyn StoreBackend,
    src: &dyn ObjectSource,
    oid: &GitOid,
    entry: &GitMapEntry,
) -> Result<()> {
    let (kind, raw) = src.read(oid)?;
    if kind != ObjKind::Commit {
        return Err(GitError::Repo(format!("{} is not a commit", oid_hex(oid))));
    }
    let actual_blake3 = ObjectId::hash_bytes(&raw);
    if let Some(expected) = entry.raw_commit_blake3 {
        if actual_blake3 != expected {
            return Err(GitError::Collision {
                oid: oid_hex(oid),
                why: format!(
                    "incremental import commit {} has BLAKE3 {} but git_map recorded {} (possible collision / split-view substitution)",
                    oid_hex(oid),
                    actual_blake3,
                    expected,
                ),
            });
        }
    } else {
        let pc = parse_commit(&raw)?;
        let rev = match store.get_model_object(&entry.wot_id)? {
            WotObject::Revision(r) => r,
            other => {
                return Err(GitError::Invalid(format!(
                    "{} is a {:?}, not a revision",
                    entry.wot_id,
                    other.tag()
                )));
            }
        };
        let expected_msg = entry
            .raw_message
            .as_deref()
            .unwrap_or(rev.description.as_bytes());
        if pc.raw_headers != entry.raw_headers
            || pc.message != expected_msg
            || pc.parents.len() != rev.parents.len()
        {
            return Err(GitError::Collision {
                oid: oid_hex(oid),
                why: format!(
                    "incremental import commit {} headers/message/parents differ from legacy git_map entry",
                    oid_hex(oid)
                ),
            });
        }
    }
    Ok(())
}

/// Import `path` (work tree, bare repository, or bundle file).
pub fn import_path(
    store: &dyn StoreBackend,
    path: &Path,
    opts: &ImportOptions,
) -> Result<ImportReport> {
    let src = GitSource::open(path)?;
    import(store, &src, opts)
}

/// Import from an opened [`GitSource`].
#[allow(clippy::too_many_lines)]
pub fn import(
    store: &dyn StoreBackend,
    src: &GitSource,
    opts: &ImportOptions,
) -> Result<ImportReport> {
    let repo = opts.repo_id.as_str();
    validate_repo_id(repo).map_err(|e| GitError::Invalid(e.to_string()))?;
    let (source_ref, tip) = match &opts.until {
        Some(u) => (format!("until:{u}"), src.peel_to_commit(parse_oid(u)?)?),
        None => src.pick_tip(opts.branch.as_deref())?,
    };

    // 1. discover (parents first) ------------------------------------------------------------
    let mut known: HashMap<GitOid, ObjectId> = HashMap::new();
    let lookup_known = |oid: &GitOid| -> Result<Option<ObjectId>> {
        match read_map_entry(store, repo, oid)? {
            Some(e) => {
                verify_known_commit(store, src, oid, &e)?;
                Ok(Some(e.wot_id))
            }
            None => Ok(None),
        }
    };
    let mut order: Vec<Discovered> = Vec::new();
    let mut visited: HashSet<GitOid> = HashSet::new();
    visited.insert(tip);
    let tip_known = if opts.incremental {
        lookup_known(&tip)?
    } else {
        None
    };
    if let Some(rev) = tip_known {
        known.insert(tip, rev);
    } else {
        struct Frame {
            oid: GitOid,
            tree: GitOid,
            parents: Vec<GitOid>,
            next: usize,
        }
        let load = |oid: &GitOid| -> Result<Frame> {
            let (kind, data) = src.read(oid)?;
            if kind != ObjKind::Commit {
                return Err(GitError::Repo(format!("{} is not a commit", oid_hex(oid))));
            }
            let pc = parse_commit(&data).map_err(|e| GitError::RoundTrip {
                oid: oid_hex(oid),
                why: e.to_string(),
            })?;
            Ok(Frame {
                oid: *oid,
                tree: pc.tree,
                parents: pc.parents,
                next: 0,
            })
        };
        let mut stack = vec![load(&tip)?];
        while let Some(top) = stack.last_mut() {
            if top.next < top.parents.len() {
                let p = top.parents[top.next];
                top.next += 1;
                if !visited.insert(p) {
                    continue;
                }
                if opts.incremental
                    && let Some(rev) = lookup_known(&p)?
                {
                    known.insert(p, rev);
                    continue;
                }
                stack.push(load(&p)?);
            } else {
                let f = stack.pop().unwrap_or_else(|| unreachable!());
                order.push(Discovered {
                    oid: f.oid,
                    tree: f.tree,
                    first_parent: f.parents.first().copied(),
                });
            }
        }
    }
    let already_known = known.len();

    // 2. sanitize everything before the first write ------------------------------------------
    let mut san = Sanitizer::new(src, Mode::FailFast);
    for d in &order {
        san.scan_commit(&d.oid, &d.tree)?;
    }
    let warnings = san.warnings.clone();
    drop(san);

    // 3. convert + write ---------------------------------------------------------------------
    let mut conv = Converter {
        store,
        src,
        blobs: HashMap::new(),
        trees: HashMap::new(),
        lfs_pointers: 0,
    };
    let mut trees = TreeCache::new(store);
    let by = opts.identity.by_chain();
    let mut done: HashMap<GitOid, (ObjectId, ObjectId, i64)> = HashMap::new(); // rev, tree, landed_ns
    let mut commits = Vec::with_capacity(order.len());
    let mut commits_with_unusual = 0usize;
    for d in &order {
        let (_, raw) = src.read(&d.oid)?;
        let pc = parse_commit(&raw)?;
        let tree = conv.tree(&pc.tree)?;

        let unusual: Vec<GitUnusualMode> = tree
            .unusual
            .iter()
            .map(|(p, m)| GitUnusualMode {
                path: p.clone(),
                mode: *m,
            })
            .collect();
        let extra = canonical_extra_for_commit(&pc, &unusual, &tree.empties);
        if !extra.unusual_modes.is_empty() || !extra.empty_dir_paths.is_empty() {
            commits_with_unusual += 1;
        }
        let git_meta_hash = extra.git_meta_hash()?;

        let mut parents = Vec::with_capacity(pc.parents.len());
        for p in &pc.parents {
            let rev = done
                .get(p)
                .map(|x| x.0)
                .or_else(|| known.get(p).copied())
                .map_or_else(|| lookup_known(p), |r| Ok(Some(r)))?
                .ok_or_else(|| GitError::NotFound(format!("parent {} not imported", oid_hex(p))))?;
            parents.push(rev);
        }

        let author = pc.header(b"author").map(parse_ident).unwrap_or_default();
        let committer = pc.header(b"committer").map(parse_ident);
        let (cs, ctz) = committer
            .as_ref()
            .filter(|c| c.ok)
            .map_or((author.secs, author.tz_min), |c| (c.secs, c.tz_min));
        let timestamps = Timestamps {
            author_ns: secs_to_ns(author.secs),
            author_tz_min: author.tz_min,
            commit_ns: secs_to_ns(cs),
            commit_tz_min: ctz,
        };
        let (description, raw_message) = match String::from_utf8(pc.message.clone()) {
            Ok(s) => (s, None),
            Err(_) => (
                String::from_utf8_lossy(&pc.message).into_owned(),
                Some(pc.message.clone()),
            ),
        };
        let git_author = {
            let s = String::from_utf8_lossy(&author.name_email).into_owned();
            (!s.is_empty()).then_some(s)
        };

        let parent_tree = match parents.first() {
            Some(pr) => match store.get_model_object(pr)? {
                WotObject::Revision(r) => Some(r.tree),
                _ => return Err(GitError::Invalid(format!("{pr} is not a revision"))),
            },
            None => None,
        };
        let changed = diff_trees(&mut trees, parent_tree.as_ref(), &tree.id)?;

        let change_id = derive_change_id(repo, &d.oid, cs);
        let revision = RevisionObject {
            tree: tree.id,
            parents,
            changed,
            change_id,
            description,
            by: by.clone(),
            provenance: Provenance::default(),
            timestamps,
            git_meta_hash,
            co_authors: Vec::new(),
            predecessors: Vec::new(),
            git_author,
        };
        let rev_id = store.put_model_object(&WotObject::Revision(revision))?;

        let entry = GitMapEntry {
            wot_id: rev_id,
            git_kind: GIT_KIND_COMMIT,
            raw_headers: pc.raw_headers.clone(),
            unusual_modes: extra.unusual_modes.clone(),
            empty_dirs: extra.empty_dir_paths.clone(),
            raw_message,
            raw_commit_blake3: Some(ObjectId::hash_bytes(&raw)),
        };
        // Exactness guard: the bytes we can rebuild must hash to the commit's own git OID.
        let msg: &[u8] = entry
            .raw_message
            .as_deref()
            .unwrap_or(pc.message.as_slice());
        let rebuilt = encode_commit(&pc.tree, &pc.parents, &entry.raw_headers, msg);
        if git_hash_for(d.oid.kind(), ObjKind::Commit, &rebuilt)? != d.oid {
            return Err(GitError::RoundTrip {
                oid: oid_hex(&d.oid),
                why: "rebuilt commit does not hash to the original git OID".into(),
            });
        }
        let mut batch = WriteBatch::new();
        queue_map_entry(&mut batch, repo, &d.oid, &entry)?;
        stage_change_id_index(&mut batch, repo, &change_id);
        store.kv_write_batch(batch)?;

        let landed = opts.landed_ns_override.unwrap_or_else(|| secs_to_ns(cs));
        done.insert(d.oid, (rev_id, tree.id, landed));
        commits.push((d.oid, rev_id));
    }

    // 4. main_seq: the first-parent line of the new commits ----------------------------------
    let tip_rev = done
        .get(&tip)
        .map(|x| x.0)
        .or_else(|| known.get(&tip).copied())
        .ok_or_else(|| GitError::NotFound("tip commit was not imported".into()))?;
    let mut main_entries: Vec<(u64, ObjectId)> = Vec::new();
    let mut diverged = None;
    if opts.assign_main_seq {
        let existing = read_main_seq(store, repo)?;
        let is_main_target = opts.until.is_none()
            && matches!(
                opts.branch.as_deref(),
                None | Some("HEAD" | "main" | "refs/heads/main" | "master" | "refs/heads/master")
            );
        if done.is_empty() {
            if let Some((seq, rev, _, _)) = existing.last()
                && tip_rev != *rev
            {
                let base_seq = existing.iter().find(|e| e.1 == tip_rev).map(|e| e.0);
                let is_rewind = base_seq.is_some();
                if !opts.allow_diverged && (is_rewind || is_main_target) {
                    return Err(GitError::LeaseRejected(format!(
                        "ref `{source_ref}` at {} {} main@{seq} ({rev})",
                        tip_rev,
                        if is_rewind { "rewinds" } else { "diverges from" },
                    )));
                }
                diverged = Some(Divergence {
                    host_tip_rev: tip_rev,
                    base_main_seq: base_seq,
                    main_tip_seq: *seq,
                    main_tip_rev: *rev,
                });
            }
        } else {
            let first_parent_of: HashMap<GitOid, Option<GitOid>> =
                order.iter().map(|d| (d.oid, d.first_parent)).collect();
            let mut chain: Vec<GitOid> = Vec::new();
            let mut base: Option<GitOid> = None;
            let mut cur = Some(tip);
            while let Some(c) = cur {
                if let Some(fp) = first_parent_of.get(&c) {
                    chain.push(c);
                    cur = *fp;
                } else {
                    base = Some(c);
                    break;
                }
            }
            chain.reverse();
            let base_rev =
                base.and_then(|b| known.get(&b).copied().or_else(|| done.get(&b).map(|x| x.0)));
            let chain_revs: Vec<(GitOid, ObjectId)> =
                chain.iter().map(|g| (*g, done[g].0)).collect();
            let mut assign_from: Option<(usize, u64)> = None; // (index into chain_revs, first seq)
            match existing.last() {
                None => assign_from = Some((0, 1)),
                Some((seq, rev, _, _)) => {
                    if let Some(pos) = chain_revs.iter().position(|(_, r)| r == rev) {
                        assign_from = Some((pos + 1, seq + 1));
                    } else if base_rev == Some(*rev) {
                        assign_from = Some((0, seq + 1));
                    } else if tip_rev != *rev {
                        let existing_pos = existing.iter().find(|e| e.1 == tip_rev).map(|e| e.0);
                        if existing_pos.is_some() && !opts.allow_diverged {
                            return Err(GitError::LeaseRejected(format!(
                                "ref `{source_ref}` at {tip_rev} rewinds main@{seq} ({rev})"
                            )));
                        }
                        let base_seq = base_rev
                            .and_then(|b| existing.iter().find(|e| e.1 == b))
                            .map(|e| e.0);
                        diverged = Some(Divergence {
                            host_tip_rev: tip_rev,
                            base_main_seq: base_seq,
                            main_tip_seq: *seq,
                            main_tip_rev: *rev,
                        });
                    }
                }
            }
            if let Some((idx, first_seq)) = assign_from {
                let mut batch = WriteBatch::new();
                let mut last_landed_ns = 0i64;
                for (seq, (g, rev)) in (first_seq..).zip(chain_revs.iter().skip(idx)) {
                    let (_, tree, landed) = done[g];
                    last_landed_ns = landed;
                    batch.put(
                        KvPartition::MainSeq,
                        main_seq_key(repo, seq)?,
                        main_seq_value(rev, &tree, landed),
                    );
                    main_entries.push((seq, *rev));
                }
                if let Some(&(last_seq, last_rev)) = main_entries.last() {
                    stage_advance_main_ref(
                        store,
                        &mut batch,
                        repo,
                        last_rev,
                        last_landed_ns,
                        &format!("git_import main@{last_seq}"),
                    )?;
                }
                stage_ensure_repo_record(store, &mut batch, repo)?;
                if !batch.is_empty() {
                    store.kv_write_batch(batch)?;
                }
            }
        }
    }

    if store.kv_get(KvPartition::Repos, repo.as_bytes())?.is_none() {
        let mut repo_batch = WriteBatch::new();
        stage_ensure_repo_record(store, &mut repo_batch, repo)?;
        if !repo_batch.is_empty() {
            store.kv_write_batch(repo_batch)?;
        }
    }

    Ok(ImportReport {
        object_format: src.hash_kind(),
        source_ref,
        tip_git_oid: tip,
        tip_rev,
        imported: done.len(),
        already_known,
        main_entries,
        commits,
        warnings,
        lfs_pointers: conv.lfs_pointers,
        commits_with_unusual_modes: commits_with_unusual,
        diverged,
    })
}

pub(crate) fn stage_change_id_index(batch: &mut WriteBatch, repo: &str, cid: &ChangeId) {
    let disp = cid.display_bytes();
    batch.put(
        KvPartition::ChangeIds,
        change_ids_fwd_key(repo, &disp),
        cid.as_bytes().to_vec(),
    );
    batch.put(
        KvPartition::ChangeIds,
        change_ids_rev_key(&disp),
        repo.as_bytes().to_vec(),
    );
}

pub(crate) fn stage_ensure_repo_record(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
) -> Result<()> {
    if store.kv_get(KvPartition::Repos, repo.as_bytes())?.is_none() {
        let mut m = IntKeyMap::new();
        m.insert(1, CborValue::uint(0));
        m.insert(2, CborValue::uint(0));
        m.insert(3, CborValue::sint(0));
        m.insert(4, CborValue::uint(0));
        let encoded = m
            .encode()
            .map_err(|e| GitError::Invalid(format!("repo record encode failed: {e}")))?;
        batch.put(KvPartition::Repos, repo.as_bytes().to_vec(), encoded);
    }
    Ok(())
}

pub(crate) fn stage_advance_main_ref(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    new_rev: ObjectId,
    when_ns: i64,
    reason: &str,
) -> Result<()> {
    let ref_name = "main";
    let shard = shard_for_ref(repo, ref_name);
    let head_key = ref_heads_key(shard, repo, ref_name);
    let (prev_sha, old_rev, next_seq) = match store.kv_get(KvPartition::RefHeads, &head_key)? {
        Some(raw) => {
            let v = CborValue::decode(&raw)
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads: {e}")))?;
            let mut r = IntMapReader::from_value(&v)
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads map: {e}")))?;
            let cur_head_bytes = match r
                .take_req(0)
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads head: {e}")))?
            {
                CborValue::Bytes(b) => b.as_slice(),
                _ => return Err(GitError::Invalid("corrupt ref_heads head type".into())),
            };
            let cur_head = ObjectId::from_slice(cur_head_bytes)
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads oid: {e}")))?;
            if cur_head == new_rev {
                return Ok(());
            }
            let cur_seq = r
                .take_req(1)
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads seq: {e}")))?
                .as_u64()
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads seq u64: {e}")))?;
            let tip_bytes: [u8; 32] = match r
                .take_req(2)
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads log_tip: {e}")))?
            {
                CborValue::Bytes(b) => b
                    .as_slice()
                    .try_into()
                    .map_err(|_| GitError::Invalid("corrupt ref_heads log_tip len".into()))?,
                _ => return Err(GitError::Invalid("corrupt ref_heads log_tip type".into())),
            };
            r.finish()
                .map_err(|e| GitError::Invalid(format!("corrupt ref_heads trailing keys: {e}")))?;
            (Sha256Id::from_bytes(tip_bytes), cur_head, cur_seq + 1)
        }
        None => {
            let genesis_sha = ref_genesis_sha256(repo, ref_name);
            let mut gm = IntKeyMap::new();
            gm.insert(0, CborValue::bytes(Sha256Id::ZERO.as_bytes().to_vec()));
            gm.insert(1, CborValue::text("@brain"));
            gm.insert(2, CborValue::sint(when_ns));
            gm.insert(3, CborValue::text("genesis"));
            gm.insert(4, CborValue::bytes(ObjectId::ZERO.as_bytes().to_vec()));
            gm.insert(5, CborValue::bytes(ObjectId::ZERO.as_bytes().to_vec()));
            gm.insert(6, CborValue::bytes(genesis_sha.as_bytes().to_vec()));
            let g_bytes = gm
                .encode()
                .map_err(|e| GitError::Invalid(format!("genesis ref_log encode: {e}")))?;
            batch.put(
                KvPartition::RefLogs,
                ref_logs_key(shard, repo, ref_name, 0),
                g_bytes,
            );
            (genesis_sha, ObjectId::ZERO, 1)
        }
    };
    let who = "@brain";
    let entry_sha = ref_log_entry_sha256(
        next_seq,
        &prev_sha,
        who,
        when_ns,
        reason,
        old_rev.as_bytes(),
        new_rev.as_bytes(),
    )
    .map_err(|e| GitError::Invalid(format!("ref_log_entry_sha256: {e}")))?;

    let mut rm = IntKeyMap::new();
    rm.insert(0, CborValue::bytes(prev_sha.as_bytes().to_vec()));
    rm.insert(1, CborValue::text(who));
    rm.insert(2, CborValue::sint(when_ns));
    rm.insert(3, CborValue::text(reason));
    rm.insert(4, CborValue::bytes(old_rev.as_bytes().to_vec()));
    rm.insert(5, CborValue::bytes(new_rev.as_bytes().to_vec()));
    rm.insert(6, CborValue::bytes(entry_sha.as_bytes().to_vec()));
    let r_bytes = rm
        .encode()
        .map_err(|e| GitError::Invalid(format!("ref_log encode: {e}")))?;
    batch.put(
        KvPartition::RefLogs,
        ref_logs_key(shard, repo, ref_name, next_seq),
        r_bytes,
    );

    let mut hm = IntKeyMap::new();
    hm.insert(0, CborValue::bytes(new_rev.as_bytes().to_vec()));
    hm.insert(1, CborValue::uint(next_seq));
    hm.insert(2, CborValue::bytes(entry_sha.as_bytes().to_vec()));
    let h_bytes = hm
        .encode()
        .map_err(|e| GitError::Invalid(format!("ref_head encode: {e}")))?;
    batch.put(KvPartition::RefHeads, head_key, h_bytes);
    Ok(())
}
