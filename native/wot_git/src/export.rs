//! Export Wot revisions to git.
//!
//! * **Imported** revisions (those with a `git_map` entry) are rebuilt from the stored
//!   `raw_headers` / message / unusual modes and therefore get their **original SHA-1** back.
//!   The rebuilt commit's hash and its `git_meta_hash` are both verified.
//! * **Native** revisions get a deterministic commit: `by.name/email` as author and committer,
//!   the recorded timestamps, and `Co-authored-by:` (one per `co_authors` entry) plus
//!   `Wot-Session:` (and opt-in `Wot-Rev:`) trailers appended to the description.
//! * Refs are only ever moved with a compare-and-swap (`--force-with-lease` semantics).
//! * [`reconcile_direct_push`] implements the `allow_direct_push` forward merge.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use serde_json::{Value, json};
use wot_model::{
    BlobObject, ByChain, CborValue, ChangeId, EntryId, EntryKind, IntMapReader, PrincipalKind,
    RevisionObject, Timestamps, TreeObject, WotObject, validate_repo_id,
};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, WriteBatch};

use crate::changes::{TreeCache, diff_trees};
use crate::import::{
    read_main_seq, read_map_entry, stage_advance_main_ref, stage_change_id_index,
    stage_ensure_repo_record,
};
use crate::meta::{
    ObjKind, RawTreeEntry, canonical_extra_for_commit, default_mode, derive_change_id_from,
    encode_commit, encode_tree, format_message_with_trailers, format_name_email, format_tz,
    git_hash_for, git_map_reverse_prefix, main_seq_key, main_seq_value, parse_commit,
};
use crate::source::{GitSink, ObjectSource};
use crate::{GitError, GitHashKind, GitOid, Result, oid_hex};

/// Resolves a principal to the `Name <email>` used in a `Co-authored-by:` trailer.
pub trait IdentityResolver {
    /// Display name and email of `(kind, id)`.
    fn resolve(&self, kind: PrincipalKind, id: &str) -> (String, String);
}

/// Resolver backed by the `users` partition (`{0: display_name, 1: email, ..}`), with
/// deterministic synthetic identities for unknown users, agent sessions and machines.
pub struct StoreIdentityResolver<'a>(pub &'a dyn StoreBackend);

impl IdentityResolver for StoreIdentityResolver<'_> {
    fn resolve(&self, kind: PrincipalKind, id: &str) -> (String, String) {
        if kind == PrincipalKind::User
            && let Ok(Some(v)) = self.0.kv_get(KvPartition::Users, id.as_bytes())
            && let Ok(val) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&val)
        {
            let name = match r.take_opt(0) {
                Some(CborValue::Text(t)) if !t.is_empty() => Some(t.clone()),
                _ => None,
            };
            let email = match r.take_opt(1) {
                Some(CborValue::Text(t)) if !t.is_empty() => Some(t.clone()),
                _ => None,
            };
            if let (Some(n), Some(e)) = (name, email) {
                return (n, e);
            }
        }
        match kind {
            PrincipalKind::User => (id.to_owned(), format!("{id}@users.wot.invalid")),
            PrincipalKind::AgentSession => (
                format!("agent session {id}"),
                format!("{id}@sessions.wot.invalid"),
            ),
            PrincipalKind::Machine => (
                format!("machine {id}"),
                format!("{id}@machines.wot.invalid"),
            ),
        }
    }
}

/// Which revision to export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportAt {
    /// `main@tip`.
    Tip,
    /// `main@N`.
    Seq(u64),
    /// An explicit revision.
    Rev(ObjectId),
}

/// Compare-and-swap rule for moving the target ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefLease {
    /// The ref must not exist yet.
    Create,
    /// `--force-with-lease=<ref>:<oid>`: the ref must currently be exactly this (may rewind).
    Expect(GitOid),
    /// `--force-with-lease` without an explicit old OID: allows creating or fast-forwarding, or
    /// non-fast-forward updating only when the target ref currently sits at a git OID known to Wot
    /// for this repository (`GitMap` or an exported `MainSeq` revision).
    ForceWithLease,
    /// Plain safe push: the current value must be an ancestor of the new tip.
    FastForward,
}

/// Export parameters.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub repo_id: String,
    /// Full ref to move, e.g. `refs/heads/main`.
    pub ref_name: String,
    pub at: ExportAt,
    /// `None` writes objects only and leaves every ref alone.
    pub lease: Option<RefLease>,
    /// Target git object format when initializing or validating a target repository.
    /// `None` auto-detects from `git_map` (defaulting to SHA-1 for native history).
    pub object_format: Option<GitHashKind>,
    /// Append a `Wot-Rev: blake3:<hex>` trailer to synthesized native commits (default `false`).
    /// Imported commits rebuilt from `git_map` are never modified.
    pub include_wot_rev_trailer: bool,
}

impl ExportOptions {
    /// `main@tip` onto `refs/heads/main`, fast-forward only.
    #[must_use]
    pub fn new(repo_id: impl Into<String>) -> Self {
        Self {
            repo_id: repo_id.into(),
            ref_name: "refs/heads/main".into(),
            at: ExportAt::Tip,
            lease: Some(RefLease::FastForward),
            object_format: None,
            include_wot_rev_trailer: false,
        }
    }
}

/// A completed ref move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    pub name: String,
    pub old: Option<GitOid>,
    pub new: GitOid,
}

/// What an export did.
#[derive(Debug, Clone)]
pub struct ExportReport {
    pub tip_rev: ObjectId,
    pub tip_git_oid: GitOid,
    /// Commits rebuilt byte-exactly from `git_map` (imported history).
    pub reused_imported: usize,
    /// Commits synthesized for native Wot revisions.
    pub synthesized: usize,
    /// Imported commits that were already in the target and therefore not rebuilt.
    pub skipped_existing: usize,
    pub ref_update: Option<RefUpdate>,
}

impl ExportReport {
    /// JSON form for the wire.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "tip_rev": self.tip_rev.to_prefixed_string(),
            "tip_git_oid": oid_hex(&self.tip_git_oid),
            "reused_imported": self.reused_imported,
            "synthesized": self.synthesized,
            "skipped_existing": self.skipped_existing,
            "ref_update": self.ref_update.as_ref().map(|u| json!({
                "name": u.name, "old": u.old.as_ref().map(oid_hex), "new": oid_hex(&u.new),
            })),
        })
    }
}

fn load_revision(store: &dyn StoreBackend, id: &ObjectId) -> Result<RevisionObject> {
    match store.get_model_object(id)? {
        WotObject::Revision(r) => Ok(r),
        other => Err(GitError::Invalid(format!(
            "{id} is a {:?}, not a revision",
            other.tag()
        ))),
    }
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut p = prefix.to_vec();
        p.push(b'/');
        p.extend_from_slice(name);
        p
    }
}

fn has_unusual_under(prefix: &[u8], unusual: &BTreeMap<Vec<u8>, u32>) -> bool {
    if unusual.is_empty() {
        return false;
    }
    if prefix.is_empty() {
        return true;
    }
    let mut lo = prefix.to_vec();
    lo.push(b'/');
    let mut hi = prefix.to_vec();
    hi.push(b'0'); // '/' + 1
    unusual.range(lo..hi).next().is_some()
}

/// Rebuilds git objects from Wot objects (optionally writing them to a [`GitSink`]).
pub struct Exporter<'a> {
    store: &'a dyn StoreBackend,
    repo: &'a str,
    sink: Option<&'a GitSink>,
    resolver: &'a dyn IdentityResolver,
    hash_kind: GitHashKind,
    include_wot_rev_trailer: bool,
    commits: HashMap<ObjectId, GitOid>,
    blobs: HashMap<ObjectId, GitOid>,
    trees: HashMap<ObjectId, GitOid>,
    /// Commits rebuilt from `git_map`.
    pub reused_imported: usize,
    /// Commits synthesized.
    pub synthesized: usize,
    /// Imported commits already present in the target repository (their closure is not re-hashed).
    pub skipped_existing: usize,
}

impl<'a> Exporter<'a> {
    /// `sink == None` computes SHA-1 OIDs without writing anything (use [`Self::with_hash_kind`]
    /// for SHA-256 dry runs).
    #[must_use]
    pub fn new(
        store: &'a dyn StoreBackend,
        repo: &'a str,
        sink: Option<&'a GitSink>,
        resolver: &'a dyn IdentityResolver,
    ) -> Self {
        let hash_kind = sink.map_or(GitHashKind::Sha1, GitSink::hash_kind);
        Self {
            store,
            repo,
            sink,
            resolver,
            hash_kind,
            include_wot_rev_trailer: false,
            commits: HashMap::new(),
            blobs: HashMap::new(),
            trees: HashMap::new(),
            reused_imported: 0,
            synthesized: 0,
            skipped_existing: 0,
        }
    }

    /// Construct an [`Exporter`] pinned to an explicit hash format.
    pub fn with_hash_kind(
        store: &'a dyn StoreBackend,
        repo: &'a str,
        sink: Option<&'a GitSink>,
        resolver: &'a dyn IdentityResolver,
        hash_kind: GitHashKind,
    ) -> Result<Self> {
        if let Some(s) = sink
            && s.hash_kind() != hash_kind
        {
            return Err(GitError::Unsupported(format!(
                "target git repository is `{}` but requested `{}`",
                s.hash_kind().as_str(),
                hash_kind.as_str()
            )));
        }
        Ok(Self {
            store,
            repo,
            sink,
            resolver,
            hash_kind,
            include_wot_rev_trailer: false,
            commits: HashMap::new(),
            blobs: HashMap::new(),
            trees: HashMap::new(),
            reused_imported: 0,
            synthesized: 0,
            skipped_existing: 0,
        })
    }

    /// Include a `Wot-Rev: blake3:<hex>` trailer on synthesized native commits.
    ///
    /// Imported commits rebuilt from `git_map` are never modified.
    #[must_use]
    pub const fn with_wot_rev_trailer(mut self, include: bool) -> Self {
        self.include_wot_rev_trailer = include;
        self
    }

    /// An imported commit the target repository already holds is reused as is (git writes a
    /// commit only after its trees and blobs, so its presence implies its closure).
    fn present_in_sink(&mut self, rev: &ObjectId) -> Result<bool> {
        let Some(sink) = self.sink else {
            return Ok(false);
        };
        for g in self.mapped_git_oids(rev)? {
            if sink.has(&g) {
                self.commits.insert(*rev, g);
                self.skipped_existing += 1;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn emit(&self, kind: ObjKind, data: &[u8]) -> Result<GitOid> {
        match self.sink {
            Some(s) => s.write(kind, data),
            None => git_hash_for(self.hash_kind, kind, data),
        }
    }

    fn blob_oid(&mut self, id: &ObjectId) -> Result<GitOid> {
        if let Some(g) = self.blobs.get(id) {
            return Ok(*g);
        }
        let data = match self.store.get_model_object(id)? {
            WotObject::Blob(BlobObject::Inline(d)) => d,
            WotObject::Blob(BlobObject::Chunked { total_size, chunks }) => {
                let mut out = Vec::with_capacity(usize::try_from(total_size).unwrap_or(0));
                for c in chunks {
                    match self.store.get_model_object(&c.chunk_id)? {
                        WotObject::Chunk(ch) => out.extend_from_slice(&ch.data),
                        other => {
                            return Err(GitError::Invalid(format!(
                                "chunk {} is a {:?}",
                                c.chunk_id,
                                other.tag()
                            )));
                        }
                    }
                }
                out
            }
            other => {
                return Err(GitError::Invalid(format!(
                    "{id} is a {:?}, not a blob",
                    other.tag()
                )));
            }
        };
        let g = self.emit(ObjKind::Blob, &data)?;
        self.blobs.insert(*id, g);
        Ok(g)
    }

    fn tree_oid(
        &mut self,
        id: &ObjectId,
        prefix: &[u8],
        unusual: &BTreeMap<Vec<u8>, u32>,
    ) -> Result<GitOid> {
        let memoizable = !has_unusual_under(prefix, unusual);
        if memoizable && let Some(g) = self.trees.get(id) {
            return Ok(*g);
        }
        let tree: TreeObject = match self.store.get_model_object(id)? {
            WotObject::Tree(t) => t,
            other => {
                return Err(GitError::Invalid(format!(
                    "{id} is a {:?}, not a tree",
                    other.tag()
                )));
            }
        };
        let mut raw = Vec::with_capacity(tree.entries.len());
        for e in &tree.entries {
            let full = join(prefix, &e.name);
            let (mode, oid) = match (e.kind, e.id) {
                (EntryKind::Tree, EntryId::Wot(sub)) => {
                    (0o040_000, self.tree_oid(&sub, &full, unusual)?)
                }
                (EntryKind::File | EntryKind::Exec | EntryKind::Symlink, EntryId::Wot(b)) => {
                    let mode = unusual
                        .get(&full)
                        .copied()
                        .or_else(|| default_mode(e.kind))
                        .ok_or_else(|| GitError::Unsupported("entry has no git mode".into()))?;
                    (mode, self.blob_oid(&b)?)
                }
                (EntryKind::Gitlink, EntryId::GitOid(o)) => {
                    if self.hash_kind != GitHashKind::Sha1 {
                        return Err(GitError::Unsupported(
                            "cannot export 20-byte SHA-1 gitlink into a SHA-256 git repository"
                                .into(),
                        ));
                    }
                    (0o160_000, GitOid::Sha1(o))
                }
                (EntryKind::Gitlink, EntryId::GitSha256(o)) => {
                    if self.hash_kind != GitHashKind::Sha256 {
                        return Err(GitError::Unsupported(
                            "cannot export 32-byte SHA-256 gitlink into a SHA-1 git repository"
                                .into(),
                        ));
                    }
                    (0o160_000, GitOid::Sha256(o))
                }
                (EntryKind::Conflict, _) => {
                    return Err(GitError::Unsupported(format!(
                        "cannot export a conflicted tree (entry `{}`)",
                        String::from_utf8_lossy(&full)
                    )));
                }
                _ => return Err(GitError::Invalid("tree entry kind/id mismatch".into())),
            };
            raw.push(RawTreeEntry {
                mode,
                name: e.name.clone(),
                oid,
            });
        }
        let g = self.emit(ObjKind::Tree, &encode_tree(&raw))?;
        if memoizable {
            self.trees.insert(*id, g);
        }
        Ok(g)
    }

    /// Git commit for `tip`, exporting its not-yet-exported ancestors first (iteratively).
    pub fn export_revision(&mut self, tip: &ObjectId) -> Result<GitOid> {
        if let Some(g) = self.commits.get(tip) {
            return Ok(*g);
        }
        if self.present_in_sink(tip)? {
            return Ok(self.commits[tip]);
        }
        let mut stack: Vec<(ObjectId, RevisionObject, usize)> =
            vec![(*tip, load_revision(self.store, tip)?, 0)];
        while let Some(top) = stack.last_mut() {
            if top.2 < top.1.parents.len() {
                let p = top.1.parents[top.2];
                top.2 += 1;
                if !self.commits.contains_key(&p) && !self.present_in_sink(&p)? {
                    let r = load_revision(self.store, &p)?;
                    stack.push((p, r, 0));
                }
            } else if let Some((id, rev, _)) = stack.pop() {
                let g = self.export_one(&id, &rev)?;
                self.commits.insert(id, g);
            }
        }
        self.commits
            .get(tip)
            .copied()
            .ok_or_else(|| GitError::Invalid("export produced no commit".into()))
    }

    /// Every git OID Wot associates with `rev` matching `self.hash_kind`, ascending.
    fn mapped_git_oids(&self, rev: &ObjectId) -> Result<Vec<GitOid>> {
        let prefix = git_map_reverse_prefix(self.repo, rev)?;
        let rows = self.store.kv_prefix_scan(KvPartition::GitMap, &prefix)?;
        let want_len = self.hash_kind.len_bytes();
        Ok(rows
            .into_iter()
            .filter_map(|(k, _)| {
                let tail = k.get(prefix.len()..)?;
                (tail.len() == want_len)
                    .then(|| GitOid::from_slice(tail).ok())
                    .flatten()
            })
            .collect())
    }

    fn export_one(&mut self, id: &ObjectId, rev: &RevisionObject) -> Result<GitOid> {
        let parent_oids: Vec<GitOid> = rev
            .parents
            .iter()
            .map(|p| {
                self.commits
                    .get(p)
                    .copied()
                    .ok_or_else(|| GitError::NotFound(format!("parent {p} not exported")))
            })
            .collect::<Result<_>>()?;

        // Imported revision: rebuild from git_map. If several git commits map to this revision
        // (a hand-written alias row), use the one whose rebuilt bytes hash back to it.
        let candidates = self.mapped_git_oids(id)?;
        for mapped in &candidates {
            let Some(entry) = read_map_entry(self.store, self.repo, mapped)? else {
                continue;
            };
            let unusual: BTreeMap<Vec<u8>, u32> = entry
                .unusual_modes
                .iter()
                .map(|u| (u.path.clone(), u.mode))
                .collect();
            let tree_oid = self.tree_oid(&rev.tree, b"", &unusual)?;
            let message: Vec<u8> = entry
                .raw_message
                .clone()
                .unwrap_or_else(|| rev.description.clone().into_bytes());
            let bytes = encode_commit(&tree_oid, &parent_oids, &entry.raw_headers, &message);
            if git_hash_for(self.hash_kind, ObjKind::Commit, &bytes)? != *mapped {
                continue;
            }
            // The stored git_meta_hash must describe exactly what we just rebuilt.
            let pc = parse_commit(&bytes)?;
            let extra = canonical_extra_for_commit(&pc, &entry.unusual_modes, &entry.empty_dirs);
            if extra.git_meta_hash()? != rev.git_meta_hash {
                return Err(GitError::RoundTrip {
                    oid: oid_hex(mapped),
                    why: "git_meta_hash does not match the git_map entry".into(),
                });
            }
            let oid = self.emit(ObjKind::Commit, &bytes)?;
            self.reused_imported += 1;
            return Ok(oid);
        }
        if let Some(first) = candidates.first() {
            return Err(GitError::RoundTrip {
                oid: oid_hex(first),
                why: "no git_map entry rebuilds to its recorded git OID".into(),
            });
        }

        // Native revision.
        let tree_oid = self.tree_oid(&rev.tree, b"", &BTreeMap::new())?;
        let bytes = self.synthesize_commit(id, &tree_oid, &parent_oids, rev);
        let oid = self.emit(ObjKind::Commit, &bytes)?;
        self.synthesized += 1;
        Ok(oid)
    }

    /// Deterministic commit bytes for a native revision.
    fn synthesize_commit(
        &self,
        id: &ObjectId,
        tree: &GitOid,
        parents: &[GitOid],
        rev: &RevisionObject,
    ) -> Vec<u8> {
        let ident = format_name_email(&rev.by.name, &rev.by.email);
        let t = &rev.timestamps;
        let a_secs = t.author_ns.div_euclid(1_000_000_000);
        let c_secs = t.commit_ns.div_euclid(1_000_000_000);
        let headers = format!(
            "author {ident} {a_secs} {}\ncommitter {ident} {c_secs} {}\n",
            format_tz(t.author_tz_min),
            format_tz(t.commit_tz_min)
        );
        let mut trailers: Vec<(String, String)> = Vec::new();
        for ca in &rev.co_authors {
            let (n, e) = self.resolver.resolve(ca.kind, &ca.id);
            trailers.push(("Co-authored-by".into(), format_name_email(&n, &e)));
        }
        let session = rev.provenance.session_id.clone().or_else(|| {
            rev.by
                .via
                .iter()
                .find(|v| v.kind == PrincipalKind::AgentSession)
                .map(|v| v.id.clone())
        });
        if let Some(s) = session {
            trailers.push(("Wot-Session".into(), s));
        }
        if self.include_wot_rev_trailer {
            trailers.push(("Wot-Rev".into(), id.to_prefixed_string()));
        }
        let message = format_message_with_trailers(&rev.description, &trailers);
        encode_commit(tree, parents, headers.as_bytes(), message.as_bytes())
    }
}

/// Resolve `at` to a revision (and its `main_seq`, when it has one).
pub fn resolve_at(
    store: &dyn StoreBackend,
    repo: &str,
    at: &ExportAt,
) -> Result<(ObjectId, Option<u64>)> {
    match at {
        ExportAt::Rev(r) => Ok((*r, None)),
        ExportAt::Tip => read_main_seq(store, repo)?
            .last()
            .map(|e| (e.1, Some(e.0)))
            .ok_or_else(|| GitError::NotFound(format!("repo `{repo}` has no main_seq entries"))),
        ExportAt::Seq(n) => read_main_seq(store, repo)?
            .into_iter()
            .find(|e| e.0 == *n)
            .map(|e| (e.1, Some(e.0)))
            .ok_or_else(|| GitError::NotFound(format!("main@{n} not found"))),
    }
}

/// Detect the git hash format (`sha1` vs `sha256`) of `repo` by scanning reverse `git_map`
/// entries across `tip_rev` and its ancestor revisions (first-parent chain prioritized,
/// without an arbitrary hop cap so `> 64` native commits atop imported SHA-256 history resolve
/// accurately).
pub fn detect_repo_hash_kind(
    store: &dyn StoreBackend,
    repo: &str,
    tip_rev: &ObjectId,
) -> Result<GitHashKind> {
    validate_repo_id(repo).map_err(|e| GitError::Invalid(e.to_string()))?;
    let mut stack = vec![*tip_rev];
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut saw_sha1 = false;
    let mut saw_sha256 = false;
    while let Some(rev_id) = stack.pop() {
        if !seen.insert(rev_id) {
            continue;
        }
        let prefix = git_map_reverse_prefix(repo, &rev_id)?;
        for (k, _) in store.kv_prefix_scan(KvPartition::GitMap, &prefix)? {
            match k.len().checked_sub(prefix.len()) {
                Some(20) => saw_sha1 = true,
                Some(32) => saw_sha256 = true,
                _ => {}
            }
        }
        if saw_sha1 || saw_sha256 {
            break;
        }
        let Ok(rev) = load_revision(store, &rev_id) else {
            continue;
        };
        // Push parents in reverse order so `parents[0]` (first parent) is popped next.
        for p in rev.parents.into_iter().rev() {
            if !seen.contains(&p) {
                stack.push(p);
            }
        }
    }
    if saw_sha256 && !saw_sha1 {
        Ok(GitHashKind::Sha256)
    } else {
        Ok(GitHashKind::Sha1)
    }
}

/// The git OID `rev` would export to under auto-detected hash format, without writing anything.
pub fn compute_git_oid(store: &dyn StoreBackend, repo: &str, rev: &ObjectId) -> Result<GitOid> {
    validate_repo_id(repo).map_err(|e| GitError::Invalid(e.to_string()))?;
    let hash_kind = detect_repo_hash_kind(store, repo, rev)?;
    compute_git_oid_with_hash(store, repo, rev, hash_kind)
}

/// The git OID `rev` would export to under `hash_kind`, without writing anything.
pub fn compute_git_oid_with_hash(
    store: &dyn StoreBackend,
    repo: &str,
    rev: &ObjectId,
    hash_kind: GitHashKind,
) -> Result<GitOid> {
    validate_repo_id(repo).map_err(|e| GitError::Invalid(e.to_string()))?;
    let resolver = StoreIdentityResolver(store);
    Exporter::with_hash_kind(store, repo, None, &resolver, hash_kind)?.export_revision(rev)
}

/// The git OID `rev` would export to under `opts` (respecting `object_format` and
/// `include_wot_rev_trailer`), without writing anything.
pub fn compute_git_oid_for_options(
    store: &dyn StoreBackend,
    opts: &ExportOptions,
    rev: &ObjectId,
) -> Result<GitOid> {
    validate_repo_id(&opts.repo_id).map_err(|e| GitError::Invalid(e.to_string()))?;
    let hash_kind = match opts.object_format {
        Some(k) => k,
        None => detect_repo_hash_kind(store, &opts.repo_id, rev)?,
    };
    let resolver = StoreIdentityResolver(store);
    Exporter::with_hash_kind(store, &opts.repo_id, None, &resolver, hash_kind)?
        .with_wot_rev_trailer(opts.include_wot_rev_trailer)
        .export_revision(rev)
}

/// Is `anc` reachable from `desc` through commit parents?
pub fn is_git_ancestor(src: &dyn ObjectSource, anc: &GitOid, desc: &GitOid) -> Result<bool> {
    let mut seen = HashSet::new();
    let mut stack = vec![*desc];
    while let Some(c) = stack.pop() {
        if c == *anc {
            return Ok(true);
        }
        if !seen.insert(c) {
            continue;
        }
        let (kind, data) = src.read(&c)?;
        if kind != ObjKind::Commit {
            continue;
        }
        stack.extend(parse_commit(&data)?.parents);
    }
    Ok(false)
}

/// Export `opts.at` into the git repository at `target` (created bare if missing) and move
/// `opts.ref_name` with the configured lease.
pub fn export(
    store: &dyn StoreBackend,
    opts: &ExportOptions,
    target: &Path,
) -> Result<ExportReport> {
    validate_repo_id(&opts.repo_id).map_err(|e| GitError::Invalid(e.to_string()))?;
    let (tip_rev, _) = resolve_at(store, &opts.repo_id, &opts.at)?;
    let init_hash = match opts.object_format {
        Some(k) => k,
        None => detect_repo_hash_kind(store, &opts.repo_id, &tip_rev)?,
    };
    let sink = GitSink::open_or_init_with_hash(target, init_hash)?;
    if let Some(req_fmt) = opts.object_format
        && req_fmt != sink.hash_kind()
    {
        return Err(GitError::Unsupported(format!(
            "target git repository is `{}` but requested `{}`",
            sink.hash_kind().as_str(),
            req_fmt.as_str()
        )));
    }
    if let Some(RefLease::Expect(want)) = &opts.lease
        && want.kind() != sink.hash_kind()
    {
        return Err(GitError::Invalid(format!(
            "lease expected OID {} ({}) does not match target format `{}`",
            oid_hex(want),
            want.kind().as_str(),
            sink.hash_kind().as_str()
        )));
    }
    let resolver = StoreIdentityResolver(store);
    let mut ex = Exporter::new(store, &opts.repo_id, Some(&sink), &resolver)
        .with_wot_rev_trailer(opts.include_wot_rev_trailer);
    let tip_git_oid = ex.export_revision(&tip_rev)?;
    let (reused_imported, synthesized, skipped_existing) =
        (ex.reused_imported, ex.synthesized, ex.skipped_existing);

    let mut ref_update = None;
    if let Some(lease) = &opts.lease {
        let current = sink.ref_value(&opts.ref_name)?;
        let describe = |c: &Option<GitOid>| c.as_ref().map_or("<absent>".to_owned(), oid_hex);
        let expected: Option<GitOid> = match lease {
            RefLease::Create => {
                if current.is_some() {
                    return Err(GitError::LeaseRejected(format!(
                        "{} already exists at {}",
                        opts.ref_name,
                        describe(&current)
                    )));
                }
                None
            }
            RefLease::Expect(want) => {
                if current != Some(*want) {
                    return Err(GitError::LeaseRejected(format!(
                        "{} is at {} but the lease expected {}",
                        opts.ref_name,
                        describe(&current),
                        oid_hex(want)
                    )));
                }
                Some(*want)
            }
            RefLease::ForceWithLease => {
                if let Some(cur) = current
                    && cur != tip_git_oid
                    && !is_git_ancestor(&sink.reader(), &cur, &tip_git_oid)?
                {
                    let known_to_repo = read_map_entry(store, &opts.repo_id, &cur)?.is_some()
                        || read_main_seq(store, &opts.repo_id)?.into_iter().any(|(_, rev, _, _)| {
                            compute_git_oid_for_options(store, opts, &rev).ok() == Some(cur)
                                || compute_git_oid_for_options(
                                    store,
                                    &ExportOptions {
                                        include_wot_rev_trailer: !opts.include_wot_rev_trailer,
                                        ..opts.clone()
                                    },
                                    &rev,
                                )
                                .ok()
                                    == Some(cur)
                        });
                    if !known_to_repo {
                        return Err(GitError::LeaseRejected(format!(
                            "{} is at unseen commit {} (not known to `{}`); fetch/import before --force-with-lease",
                            opts.ref_name,
                            oid_hex(&cur),
                            opts.repo_id
                        )));
                    }
                }
                current
            }
            RefLease::FastForward => {
                if let Some(cur) = current
                    && cur != tip_git_oid
                    && !is_git_ancestor(&sink.reader(), &cur, &tip_git_oid)?
                {
                    return Err(GitError::LeaseRejected(format!(
                        "{} at {} is not an ancestor of {}: the host moved; reconcile first",
                        opts.ref_name,
                        oid_hex(&cur),
                        oid_hex(&tip_git_oid)
                    )));
                }
                current
            }
        };
        if expected != Some(tip_git_oid) {
            sink.update_ref(&opts.ref_name, expected, &tip_git_oid)?;
        }
        ref_update = Some(RefUpdate {
            name: opts.ref_name.clone(),
            old: expected,
            new: tip_git_oid,
        });
    }
    Ok(ExportReport {
        tip_rev,
        tip_git_oid,
        reused_imported,
        synthesized,
        skipped_existing,
        ref_update,
    })
}

// ── allow_direct_push forward reconciliation ───────────────────────────────

/// Is revision `anc` reachable from `desc` through `parents`?
pub fn is_rev_ancestor(store: &dyn StoreBackend, anc: &ObjectId, desc: &ObjectId) -> Result<bool> {
    let mut seen = HashSet::new();
    let mut stack = vec![*desc];
    while let Some(c) = stack.pop() {
        if c == *anc {
            return Ok(true);
        }
        if !seen.insert(c) {
            continue;
        }
        stack.extend(load_revision(store, &c)?.parents);
    }
    Ok(false)
}

/// A reconciliation merge that became `main@(G+1)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcilePlan {
    pub merge_rev: ObjectId,
    pub main_seq: u64,
    /// Parent 1: the directly pushed host commit `H`.
    pub host_rev: ObjectId,
    /// Parent 2: the previous `main@G`.
    pub main_tip_rev: ObjectId,
    /// The overtaken changes the caller must reopen.
    pub reopened_changes: Vec<ChangeId>,
}

/// Result of [`reconcile_direct_push`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// `main@tip` is an ancestor of `H`: `H` simply becomes the next `main@N` (import does this).
    FastForward,
    /// `H` is already contained in `main`; nothing to do.
    AlreadyContained,
    /// A 2-parent merge `[H, main@G]` was written as `main@(G+1)`.
    Merged(ReconcilePlan),
}

/// `allow_direct_push` (§12): Wot exported while someone pushed `H` directly, so history forked.
/// Reconcile **forward** — never rewrite `main`: write a 2-parent merge revision
/// `parents = [H, main@G]` with the already-merged `merged_tree` (computed by the 3-way merger)
/// as `main@(G+1)`, and hand back the overtaken changes to reopen.
pub fn reconcile_direct_push(
    store: &dyn StoreBackend,
    repo: &str,
    host_rev: &ObjectId,
    merged_tree: &ObjectId,
    overtaken: &[ChangeId],
    now_ns: i64,
) -> Result<ReconcileOutcome> {
    validate_repo_id(repo).map_err(|e| GitError::Invalid(e.to_string()))?;
    let main = read_main_seq(store, repo)?;
    let (g, main_tip, _, _) = *main
        .last()
        .ok_or_else(|| GitError::NotFound(format!("repo `{repo}` has no main_seq entries")))?;
    if is_rev_ancestor(store, &main_tip, host_rev)? {
        return Ok(ReconcileOutcome::FastForward);
    }
    if is_rev_ancestor(store, host_rev, &main_tip)? {
        return Ok(ReconcileOutcome::AlreadyContained);
    }
    let host = load_revision(store, host_rev)?;
    let mut trees = TreeCache::new(store);
    let changed = diff_trees(&mut trees, Some(&host.tree), merged_tree)?;
    let mut seed = host_rev.as_bytes().to_vec();
    seed.extend_from_slice(main_tip.as_bytes());
    let secs = now_ns.div_euclid(1_000_000_000);
    let merge_cid = derive_change_id_from(&seed);
    let merge = RevisionObject {
        tree: *merged_tree,
        parents: vec![*host_rev, main_tip],
        changed,
        change_id: merge_cid,
        description: format!(
            "Reconcile direct push into main@{g}\n\nParent 1 is the host push; the overtaken change(s) were reopened.\n"
        ),
        by: ByChain::brain(),
        provenance: wot_model::Provenance::default(),
        timestamps: Timestamps {
            author_ns: secs.saturating_mul(1_000_000_000),
            author_tz_min: 0,
            commit_ns: secs.saturating_mul(1_000_000_000),
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    let merge_rev = store.put_model_object(&WotObject::Revision(merge))?;
    let seq = g + 1;
    let mut batch = WriteBatch::new();
    batch.put(
        KvPartition::MainSeq,
        main_seq_key(repo, seq)?,
        main_seq_value(&merge_rev, merged_tree, now_ns),
    );
    stage_change_id_index(&mut batch, repo, &merge_cid);
    stage_advance_main_ref(
        store,
        &mut batch,
        repo,
        merge_rev,
        now_ns,
        &format!("reconcile_direct_push main@{seq}"),
    )?;
    stage_ensure_repo_record(store, &mut batch, repo)?;
    store.kv_write_batch(batch)?;
    Ok(ReconcileOutcome::Merged(ReconcilePlan {
        merge_rev,
        main_seq: seq,
        host_rev: *host_rev,
        main_tip_rev: main_tip,
        reopened_changes: overtaken.to_vec(),
    }))
}
