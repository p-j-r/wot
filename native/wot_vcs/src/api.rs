//! §7 / §21.2 Version Control Server API (`WotVcsEngine`) over any [`StoreBackend`].
//!
//! Security invariants enforced here (§5.1, §9.1, §9.2, §15):
//! - every call checks the caller's session (active, repository scope) and path ACLs while
//!   walking trees; agents can never fetch an object by `blake3:` ID (no such method exists, and
//!   object IDs are stripped from replies to agent sessions);
//! - every write handler refuses agent-session writes to protected paths (`(^|.*/)OWNERS$`,
//!   `.wot/**`, `protected_paths` at `main@tip`) with `grant_denied`;
//! - new revisions get `by` stamped from the session; rewrites (move, fold, split, resolve, …)
//!   keep a predecessor's `by` (`verify_attribution`);
//! - owner actions (`approve` where an owner is needed, `release_cherry_pick`, …) need a user's own
//!   session (`user_session_required`) and optionally a fresh hardware-key touch;
//! - check definitions are read **only** from `main@tip`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use globset::{Glob, GlobBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use wot_derived::{
    AutoApprovePolicy, CheckSpec, OwnersMap, PackageGraph, compute_affected_checks,
    compute_minimal_input_root, read_checks_from_tree,
};
use wot_merge::{
    MergeBaseSpec, MergeContext, ResolveChoice, RevisionOrTree, SideOrigin,
    compute_changed_entries, load_revision, load_tree, read_blob_bytes, three_way_merge_trees,
    write_blob_bytes,
};
use wot_model::{
    ByChain, ChangeId, ChangeStatus, ChangedEntry, ChangedOp, CoAuthor, EntryId, EntryKind,
    OpenChangeIndex, PrincipalKind, ProtectedPathMatcher, Provenance, RESERVED_BRAIN_USER_ID,
    RevisionObject, SessionContext, Timestamps, TreeEntry, TreeObject, Verdict, WotObject,
    check_owner_action, chunk_blob_bytes, is_forbidden_git_component,
    is_forbidden_wot_ws_component, parse_diagnostics_json, validate_repo_path,
    validate_strict_api_path,
};
use wot_proto::{AtSelector, ObjectId, WireErrorCode};
use wot_store::fjall_kv::{MainSeqEntry, export_names_key, review_comments_key};
use wot_store::{KvEntry, KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::traits::{
    Approval, AuditEvent, AuditEventSink, ChangeMeta, CheckExecutor, CheckOutcome,
    KvPrincipalDirectory, NullAuditSink, PlainCommitter, PrincipalDirectory, RefCommitter, RefTxn,
    SystemClock, UploadTicket, VcsClock, VcsConfig, VcsError, VcsResult, change_ref_name,
    main_entry, main_tip, put_upload_lease, read_change_meta, read_ref_head, scan_change_metas,
    stage_change_meta, take_upload_lease, upload_lease_id,
};

/// Serializes all ref-moving writes made through `WotVcsEngine` in this process (the brain's
/// per-ref `wot_ref` processes serialize them again on the Erlang side).
static WRITE_LOCK: Mutex<()> = Mutex::new(());

/// `derived` partition kind used for stored check runs (`subkey = change_id(16) | rev(32)`),
/// centralized in and re-exported from [`wot_derived`].
pub use wot_derived::DERIVED_KIND_CHECK_RUNS;

// ─────────────────────────────── selectors ───────────────────────────────

/// `at` selector (§21.2) extended with `main@tip`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum At {
    MainSeq(u64),
    MainTip,
    Rev(ObjectId),
    Change(ChangeId),
    KToZ(String),
    Ws(String),
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MainSeq(n) => write!(f, "main@{n}"),
            Self::MainTip => f.write_str("main@tip"),
            Self::Rev(id) => write!(f, "rev:{id}"),
            Self::Change(c) => write!(f, "change:{}", c.as_uuid()),
            Self::KToZ(p) => write!(f, "k_to_z:{p}"),
            Self::Ws(w) => write!(f, "ws:{w}"),
        }
    }
}

impl From<AtSelector> for At {
    fn from(a: AtSelector) -> Self {
        match a {
            AtSelector::Main(n) => Self::MainSeq(n),
            AtSelector::MainTip => Self::MainTip,
            AtSelector::Rev(id) => Self::Rev(id),
            AtSelector::Change(u) => Self::Change(ChangeId::from(u)),
            AtSelector::KToZ(p) => Self::KToZ(p),
            AtSelector::Ws(w) => Self::Ws(w),
        }
    }
}

impl FromStr for At {
    type Err = VcsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "main@tip" | "main" | "tip" => Ok(Self::MainTip),
            _ => AtSelector::from_str(s)
                .map(Self::from)
                .map_err(|e| VcsError::invalid(e.to_string())),
        }
    }
}

impl Serialize for At {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for At {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Uncommitted workspace overlay entry payload (`WsRec` key `5`) evaluated purely in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayPayload {
    /// Existing non-purged CAS blob `ObjectId` with its byte length.
    StoredBlob { id: ObjectId, size: u64 },
    /// Raw inline file bytes kept in memory without writing to `store`.
    InlineBytes(Vec<u8>),
}

/// File or executable overlay entry inside [`ReadOnlyOverlay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayEntry {
    pub kind: EntryKind,
    pub payload: OverlayPayload,
}

/// Strictly non-mutating in-memory overlay view over a base `TreeObject` (or empty root).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadOnlyOverlay {
    /// Base root `TreeObject` ID (`None` when the base is the empty root tree).
    pub base_tree: Option<ObjectId>,
    /// Dirty overlay entries (`norm_path -> Some(OverlayEntry)` upsert, or `None` tombstone).
    pub entries: BTreeMap<String, Option<OverlayEntry>>,
    /// Ephemeral content-addressed CBOR objects materialized only in memory.
    ephemeral_objs: BTreeMap<ObjectId, Vec<u8>>,
}

impl ReadOnlyOverlay {
    #[must_use]
    pub fn from_base_tree(base_tree: ObjectId) -> Self {
        Self {
            base_tree: Some(base_tree),
            entries: BTreeMap::new(),
            ephemeral_objs: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.ephemeral_objs.is_empty()
    }
}

/// A resolved `at` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Revision (absent for `main@tip` of an empty repository; for `ws:` it is the base revision).
    pub rev: Option<ObjectId>,
    /// Root tree to read from (for `ws:` the overlay is applied in memory via `overlay`).
    pub tree: ObjectId,
    pub main_seq: Option<u64>,
    pub change_id: Option<ChangeId>,
    /// Write-free in-memory overlay holding any uncommitted `WsRec` key `5` edits or empty root tree.
    pub overlay: ReadOnlyOverlay,
}

// ─────────────────────────────── public views ───────────────────────────────

/// Reply of [`WotVcsEngine::api_call`]: JSON `data` plus raw `RawPayload` frames to stream after it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApiReply {
    pub data: Value,
    /// Encoded `bao_chunk` packets (`RawPayload`), one per follow-up frame.
    pub payload_frames: Vec<Vec<u8>>,
}

impl ApiReply {
    fn json(data: Value) -> Self {
        Self {
            data,
            payload_frames: Vec::new(),
        }
    }
}

/// One directory entry (`list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntryView {
    pub name: String,
    pub kind: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
}

/// `stat` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatView {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
}

/// `read` result (`bytes` travel as `RawPayload`, never base64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadView {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub executable: bool,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    /// For conflicted paths: the origin-labelled sides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<Value>,
}

/// A changed path (`diff`, `show`, commit results).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedView {
    pub path: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified: Option<String>,
}

/// `show` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevisionView {
    pub id: ObjectId,
    pub change_id: String,
    pub change_prefix: String,
    pub parents: Vec<ObjectId>,
    pub predecessors: Vec<ObjectId>,
    pub description: String,
    pub by: String,
    pub by_name: String,
    pub by_email: String,
    pub co_authors: Vec<String>,
    pub author_ns: i64,
    pub commit_ns: i64,
    pub changed: Vec<ChangedView>,
}

/// `log` entry (§22.2 item 6 `LogEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    pub seq: Option<u64>,
    pub rev: ObjectId,
    pub change_id: String,
    pub change_prefix: String,
    pub parents: Vec<ObjectId>,
    pub parent_change_ids: Vec<String>,
    pub is_current: bool,
    pub has_conflicts: bool,
    pub unsynced: bool,
    pub by: String,
    pub by_name: String,
    pub by_email: String,
    pub desc: String,
    pub ts: i64,
    pub status: String,
}

/// One file edit of an atomic `commit` (§7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    WriteBytes {
        path: String,
        content: Content,
        executable: Option<bool>,
    },
    Chmod {
        path: String,
        executable: bool,
    },
    Delete {
        path: String,
    },
    Rename {
        old_path: String,
        new_path: String,
    },
    ReplaceExact {
        path: String,
        old_text: String,
        new_text: String,
    },
}

/// Content of a `write_bytes` edit: bytes streamed in this call, or an engine-verified upload
/// staged earlier **by the same session** (never a caller-supplied hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Bytes(Vec<u8>),
    Upload(String),
}

/// `commit(repo, base_rev, change_id?, expected_change_rev?, edits[], description)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRequest {
    pub repo: String,
    /// `None` = `main@tip`; `Some(ZERO)` = the empty root.
    pub base_rev: Option<ObjectId>,
    pub change_id: Option<ChangeId>,
    pub expected_change_rev: Option<ObjectId>,
    pub edits: Vec<Edit>,
    pub description: String,
    pub provenance: Provenance,
}

/// Result of every operation that writes a change revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeWrite {
    pub change_id: String,
    pub change_prefix: String,
    pub rev_id: ObjectId,
    pub tree_id: ObjectId,
    pub changed: Vec<ChangedView>,
    pub conflicts: Vec<String>,
    pub approvals_preserved: bool,
}

/// `status` result (`ChangeStatus {status, rev_id, conflicts}` plus readiness).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChangeStatusView {
    pub change_id: String,
    pub change_prefix: String,
    pub status: String,
    pub rev_id: ObjectId,
    pub description: String,
    pub owner: String,
    pub conflicts: Vec<String>,
    pub approvals: Vec<Approval>,
    pub approvals_satisfied: bool,
    pub missing_approvals: Vec<Value>,
    pub checks: Vec<CheckOutcome>,
    pub split_parent: Option<String>,
    pub imported_from: Option<crate::traits::ImportedFrom>,
    pub revisions: usize,
}

/// `check` result (`CheckRun {passed, action_result_ids}`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckRunView {
    pub passed: bool,
    pub ran: bool,
    pub ratified_at_main_seq: u64,
    pub checks: Vec<CheckOutcome>,
    pub action_result_ids: Vec<ObjectId>,
}

/// Dry-run preview of affected packages and ratified checks (`wot check --affected --dry-run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedCheckPlan {
    pub change_id: String,
    pub rev_id: ObjectId,
    pub ratified_at_main_seq: u64,
    pub affected: bool,
    pub dry_run: bool,
    pub changed_paths: Vec<String>,
    pub affected_packages: Vec<String>,
    pub affected_targets: Vec<String>,
    pub checks: Vec<CheckSpec>,
    pub passed: bool,
    pub ran: bool,
}

/// Default deterministic JSON response byte budget (`16 KiB`, §7.2).
pub const DEFAULT_V2_BYTE_BUDGET: usize = 16_384;

/// Hard maximum JSON response byte budget (`256 KiB`, §7.2).
pub const MAX_V2_BYTE_BUDGET: usize = 262_144;

/// Extended v2 options for [`WotVcsEngine::search_v2`].
#[derive(Debug, Clone, Default)]
pub struct SearchV2Options {
    pub fixed_strings: bool,
    pub paths: Option<Vec<String>>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub byte_budget: Option<usize>,
    pub overlay: Option<BTreeMap<String, Option<wot_derived::WsOverlayFile>>>,
}

/// Extended v2 options for [`WotVcsEngine::symbols_v2`].
#[derive(Debug, Clone, Default)]
pub struct SymbolsV2Options {
    pub prefix: bool,
    pub kind: Option<String>,
    pub role: Option<String>,
    pub paths: Option<Vec<String>>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub byte_budget: Option<usize>,
    pub overlay: Option<BTreeMap<String, Option<wot_derived::WsOverlayFile>>>,
}

/// Options for [`WotVcsEngine::map_v2`].
#[derive(Debug, Clone, Default)]
pub struct MapV2Options {
    pub paths: Option<Vec<String>>,
    pub depth: Option<usize>,
    pub detail: Option<String>,
    pub budget_tokens: Option<usize>,
    pub byte_budget: Option<usize>,
    pub compare: Option<String>,
    pub refresh: bool,
    pub overlay: Option<BTreeMap<String, Option<wot_derived::WsOverlayFile>>>,
}

/// Options for [`WotVcsEngine::impact_v2`].
#[derive(Debug, Clone, Default)]
pub struct ImpactV2Options {
    pub symbols: Vec<String>,
    pub paths: Vec<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub direction: Option<String>,
    pub depth: Option<usize>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub budget_tokens: Option<usize>,
    pub byte_budget: Option<usize>,
    pub include_heuristic: bool,
    pub cold_index: bool,
    pub overlay: Option<BTreeMap<String, Option<wot_derived::WsOverlayFile>>>,
}

/// Result of [`WotVcsEngine::symbols_ingest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolsIngestReport {
    pub repo: String,
    pub rev_id: ObjectId,
    pub records_ingested: usize,
    pub files_indexed: usize,
}

/// `land` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LandResult {
    pub main_seq: u64,
    pub rev_id: ObjectId,
    pub tree_id: ObjectId,
}

// ─────────────────────────────── small helpers ───────────────────────────────

#[must_use]
pub fn entry_kind_str(k: EntryKind) -> &'static str {
    match k {
        EntryKind::File => "file",
        EntryKind::Exec => "exec",
        EntryKind::Symlink => "symlink",
        EntryKind::Tree => "tree",
        EntryKind::Gitlink => "gitlink",
        EntryKind::Conflict => "conflict",
    }
}

#[must_use]
pub fn changed_op_str(op: ChangedOp) -> &'static str {
    match op {
        ChangedOp::Add => "add",
        ChangedOp::Mod => "mod",
        ChangedOp::Del => "del",
        ChangedOp::Mode => "mode",
        ChangedOp::Rename => "rename",
    }
}

#[must_use]
pub fn cid_str(c: &ChangeId) -> String {
    c.as_uuid().hyphenated().to_string()
}

fn utf8(p: &[u8]) -> String {
    String::from_utf8_lossy(p).into_owned()
}

pub(crate) fn is_agent(c: &SessionContext) -> bool {
    c.principal_kind == PrincipalKind::AgentSession
        || c.via.iter().any(|v| v.kind == PrincipalKind::AgentSession)
}

/// Canonical principal string of a session (`user:alice`, `session:s1<user:alice`).
#[must_use]
pub fn principal_of(c: &SessionContext) -> String {
    c.to_by_chain().to_principal_string()
}

pub(crate) fn entry_oid(e: &TreeEntry) -> Option<ObjectId> {
    match e.id {
        EntryId::Wot(id) => Some(id),
        EntryId::GitOid(_) | EntryId::GitSha256(_) => None,
    }
}

pub(crate) fn changed_paths(changed: &[ChangedEntry]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for c in changed {
        out.insert(utf8(&c.path));
        if let Some(op) = &c.old_path {
            out.insert(utf8(op));
        }
    }
    out.into_iter().collect()
}

fn conflict_paths(changed: &[ChangedEntry]) -> Vec<String> {
    changed
        .iter()
        .filter(|c| c.new_kind == Some(EntryKind::Conflict))
        .map(|c| utf8(&c.path))
        .collect()
}

pub(crate) fn status_str(s: ChangeStatus) -> &'static str {
    match s {
        ChangeStatus::Open => "open",
        ChangeStatus::Landing => "landing",
        ChangeStatus::Landed => "landed",
        ChangeStatus::Dropped => "dropped",
        ChangeStatus::WaitingOnParent => "waiting_on_parent",
    }
}

fn rev_has_conflicts(store: &dyn StoreBackend, rev: &RevisionObject) -> bool {
    if !conflict_paths(&rev.changed).is_empty() {
        return true;
    }
    matches!(
        walk_leaves(store, &rev.tree, "", &mut |_, e| Ok(e.kind != EntryKind::Conflict)),
        Ok(false)
    )
}

fn prune_revisions(meta: &mut ChangeMeta, cap: usize) {
    let cap = cap.max(1);
    while meta.revisions.len() > cap {
        let keep: BTreeSet<ObjectId> = meta.approvals.iter().map(|a| a.rev).collect();
        let last = meta.revisions.len() - 1;
        let Some(idx) = (0..last).find(|&i| !keep.contains(&meta.revisions[i])) else {
            break;
        };
        meta.revisions.remove(idx);
    }
}

/// Walk every non-tree entry under `tree_id`, calling `f(path, entry)`; `f` returns `false` to stop.
pub fn walk_leaves(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    f: &mut dyn FnMut(&str, &TreeEntry) -> VcsResult<bool>,
) -> VcsResult<bool> {
    let tree = load_tree(store, tree_id)?;
    for e in &tree.entries {
        let name = utf8(&e.name);
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if e.kind == EntryKind::Tree {
            if let Some(id) = entry_oid(e)
                && !walk_leaves(store, &id, &path, f)?
            {
                return Ok(false);
            }
        } else if !f(&path, e)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Find the entry at `comps` under `root` (`None` if absent). The root itself is a synthetic tree entry.
pub fn lookup_entry(
    store: &dyn StoreBackend,
    root: &ObjectId,
    comps: &[&str],
) -> VcsResult<Option<TreeEntry>> {
    let mut cur = TreeEntry {
        name: Vec::new(),
        kind: EntryKind::Tree,
        id: EntryId::Wot(*root),
        size: 0,
    };
    for comp in comps {
        if cur.kind != EntryKind::Tree {
            return Ok(None);
        }
        let Some(id) = entry_oid(&cur) else {
            return Ok(None);
        };
        let tree = load_tree(store, &id)?;
        match tree.entries.into_iter().find(|e| e.name == comp.as_bytes()) {
            Some(e) => cur = e,
            None => return Ok(None),
        }
    }
    if comps.is_empty() {
        cur.size = load_tree(store, root)?.entries.iter().map(|e| e.size).sum();
    }
    Ok(Some(cur))
}

fn split_path(path: &str) -> VcsResult<Vec<&str>> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    Ok(validate_repo_path(path)?)
}

// ─────────────────────────────── tree editor ───────────────────────────────

enum Slot {
    Entry(TreeEntry),
    Dir(Box<EditDir>),
}

#[derive(Default)]
struct EditDir {
    entries: BTreeMap<Vec<u8>, Slot>,
    touched: bool,
}

/// Lazy, copy-on-write editor over a stored root tree.
pub(crate) struct TreeEditor<'a> {
    store: &'a dyn StoreBackend,
    root: EditDir,
}

enum Found {
    Leaf(TreeEntry),
    Dir,
}

impl<'a> TreeEditor<'a> {
    fn new(store: &'a dyn StoreBackend, root: &ObjectId) -> VcsResult<Self> {
        Ok(Self {
            store,
            root: Self::load_dir(store, root)?,
        })
    }

    fn load_dir(store: &dyn StoreBackend, id: &ObjectId) -> VcsResult<EditDir> {
        let tree = load_tree(store, id)?;
        Ok(EditDir {
            entries: tree
                .entries
                .into_iter()
                .map(|e| (e.name.clone(), Slot::Entry(e)))
                .collect(),
            touched: false,
        })
    }

    fn descend<'d>(
        store: &dyn StoreBackend,
        dir: &'d mut EditDir,
        comps: &[&str],
        create: bool,
    ) -> VcsResult<Option<&'d mut EditDir>> {
        let Some((first, rest)) = comps.split_first() else {
            return Ok(Some(dir));
        };
        let key = first.as_bytes().to_vec();
        let need_load = match dir.entries.get(&key) {
            None => {
                if !create {
                    return Ok(None);
                }
                dir.touched = true;
                dir.entries.insert(
                    key.clone(),
                    Slot::Dir(Box::new(EditDir {
                        entries: BTreeMap::new(),
                        touched: true,
                    })),
                );
                None
            }
            Some(Slot::Entry(e)) if e.kind == EntryKind::Tree => entry_oid(e),
            Some(Slot::Entry(_)) => {
                return Err(VcsError::invalid(format!(
                    "`{first}` is a file, not a directory"
                )));
            }
            Some(Slot::Dir(_)) => None,
        };
        if let Some(id) = need_load {
            let loaded = Self::load_dir(store, &id)?;
            dir.entries.insert(key.clone(), Slot::Dir(Box::new(loaded)));
        }
        match dir.entries.get_mut(&key) {
            Some(Slot::Dir(d)) => Self::descend(store, d, rest, create),
            _ => Ok(None),
        }
    }

    fn get(&mut self, path: &str) -> VcsResult<Option<Found>> {
        let comps = split_path(path)?;
        let Some((last, parents)) = comps.split_last() else {
            return Ok(Some(Found::Dir));
        };
        let Some(dir) = Self::descend(self.store, &mut self.root, parents, false)? else {
            return Ok(None);
        };
        Ok(match dir.entries.get(last.as_bytes()) {
            None => None,
            Some(Slot::Dir(_)) => Some(Found::Dir),
            Some(Slot::Entry(e)) if e.kind == EntryKind::Tree => Some(Found::Dir),
            Some(Slot::Entry(e)) => Some(Found::Leaf(e.clone())),
        })
    }

    fn set(&mut self, path: &str, mut entry: TreeEntry) -> VcsResult<()> {
        let comps = split_path(path)?;
        let Some((last, parents)) = comps.split_last() else {
            return Err(VcsError::invalid("cannot write the repository root"));
        };
        let dir = Self::descend(self.store, &mut self.root, parents, true)?
            .ok_or_else(|| VcsError::invalid(format!("cannot create parent of `{path}`")))?;
        match dir.entries.get(last.as_bytes()) {
            Some(Slot::Dir(_)) => {
                return Err(VcsError::invalid(format!("`{path}` is a directory")));
            }
            Some(Slot::Entry(e)) if e.kind == EntryKind::Tree && entry.kind != EntryKind::Tree => {
                return Err(VcsError::invalid(format!("`{path}` is a directory")));
            }
            _ => {}
        }
        entry.name = last.as_bytes().to_vec();
        dir.touched = true;
        dir.entries.insert(entry.name.clone(), Slot::Entry(entry));
        Ok(())
    }

    fn remove(&mut self, path: &str) -> VcsResult<Option<Slot>> {
        let comps = split_path(path)?;
        let Some((last, parents)) = comps.split_last() else {
            return Err(VcsError::invalid("cannot remove the repository root"));
        };
        let Some(dir) = Self::descend(self.store, &mut self.root, parents, false)? else {
            return Ok(None);
        };
        let removed = dir.entries.remove(last.as_bytes());
        if removed.is_some() {
            dir.touched = true;
        }
        Ok(removed)
    }

    fn insert_slot(&mut self, path: &str, slot: Slot) -> VcsResult<()> {
        let comps = split_path(path)?;
        let Some((last, parents)) = comps.split_last() else {
            return Err(VcsError::invalid("cannot write the repository root"));
        };
        let dir = Self::descend(self.store, &mut self.root, parents, true)?
            .ok_or_else(|| VcsError::invalid(format!("cannot create parent of `{path}`")))?;
        if dir.entries.contains_key(last.as_bytes()) {
            return Err(VcsError::invalid(format!("`{path}` already exists")));
        }
        let slot = match slot {
            Slot::Entry(mut e) => {
                e.name = last.as_bytes().to_vec();
                Slot::Entry(e)
            }
            d @ Slot::Dir(_) => d,
        };
        dir.touched = true;
        dir.entries.insert(last.as_bytes().to_vec(), slot);
        Ok(())
    }

    /// Every leaf path inside a removed slot (for permission checks on directory deletes/renames).
    fn slot_leaves(store: &dyn StoreBackend, slot: &Slot, prefix: &str, out: &mut Vec<String>) -> VcsResult<()> {
        match slot {
            Slot::Entry(e) if e.kind == EntryKind::Tree => {
                if let Some(id) = entry_oid(e) {
                    walk_leaves(store, &id, prefix, &mut |p, _| {
                        out.push(p.to_owned());
                        Ok(true)
                    })?;
                }
            }
            Slot::Entry(_) => out.push(prefix.to_owned()),
            Slot::Dir(d) => {
                for (name, s) in &d.entries {
                    Self::slot_leaves(store, s, &format!("{prefix}/{}", utf8(name)), out)?;
                }
            }
        }
        Ok(())
    }

    fn write_dir(store: &dyn StoreBackend, dir: EditDir, is_root: bool) -> VcsResult<Option<(ObjectId, u64)>> {
        let mut entries = Vec::with_capacity(dir.entries.len());
        for (name, slot) in dir.entries {
            match slot {
                Slot::Entry(e) => entries.push(e),
                Slot::Dir(d) => {
                    if let Some((id, size)) = Self::write_dir(store, *d, false)? {
                        entries.push(TreeEntry {
                            name,
                            kind: EntryKind::Tree,
                            id: EntryId::Wot(id),
                            size,
                        });
                    }
                }
            }
        }
        if entries.is_empty() && dir.touched && !is_root {
            return Ok(None);
        }
        let size = entries.iter().map(|e| e.size).sum();
        let tree = TreeObject::new(entries, None)?;
        let id = store.put_model_object(&WotObject::Tree(tree))?;
        Ok(Some((id, size)))
    }

    fn write(self) -> VcsResult<ObjectId> {
        Ok(Self::write_dir(self.store, self.root, true)?
            .expect("root is always written")
            .0)
    }
}

// ─────────────────────────────── engine ───────────────────────────────

macro_rules! impl_overlay_store_backend {
    ($ty:ident) => {
        impl StoreBackend for $ty<'_> {
            fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
                self.overlay.put_obj(bytes)
            }
            fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
                self.overlay.get_obj(id)
            }
            fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
                self.overlay.has_obj(id)
            }
            fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
                self.overlay.delete_obj(id)
            }
            fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
                self.overlay.list_ids()
            }
            fn kv_get(
                &self,
                partition: KvPartition,
                key: &[u8],
            ) -> Result<Option<Vec<u8>>, StoreError> {
                self.overlay.kv_get(partition, key)
            }
            fn kv_put(
                &self,
                partition: KvPartition,
                key: &[u8],
                value: &[u8],
            ) -> Result<(), StoreError> {
                self.overlay.kv_put(partition, key, value)
            }
            fn kv_delete(&self, partition: KvPartition, key: &[u8]) -> Result<bool, StoreError> {
                self.overlay.kv_delete(partition, key)
            }
            fn kv_cas(
                &self,
                partition: KvPartition,
                key: &[u8],
                expected: Option<&[u8]>,
                new_value: Option<&[u8]>,
            ) -> Result<(), StoreError> {
                self.overlay.kv_cas(partition, key, expected, new_value)
            }
            fn kv_prefix_scan(
                &self,
                partition: KvPartition,
                prefix: &[u8],
            ) -> Result<Vec<KvEntry>, StoreError> {
                self.overlay.kv_prefix_scan(partition, prefix)
            }
            fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
                self.overlay.kv_write_batch(batch)
            }
        }
    };
}

struct EphemeralOverlayBuilder<'a> {
    overlay: wot_store::MemoryOverlayStore<'a>,
}

impl<'a> EphemeralOverlayBuilder<'a> {
    fn new(inner: &'a dyn StoreBackend) -> Self {
        Self {
            overlay: wot_store::MemoryOverlayStore::stage_objects_only(inner),
        }
    }

    fn into_ephemeral_map(self) -> BTreeMap<ObjectId, Vec<u8>> {
        self.overlay.into_staged_objects()
    }

    fn stage_inline_blob(&self, data: &[u8]) -> VcsResult<(ObjectId, u64)> {
        let chunked = chunk_blob_bytes(data).map_err(wot_merge::MergeError::from)?;
        for chunk in chunked.chunks {
            self.put_model_object(&WotObject::Chunk(chunk))?;
        }
        let id = self.put_model_object(&WotObject::Blob(chunked.blob))?;
        Ok((id, data.len() as u64))
    }
}

impl_overlay_store_backend!(EphemeralOverlayBuilder);

struct OverlayReadStore<'a> {
    overlay: wot_store::MemoryOverlayStore<'a>,
}

impl<'a> OverlayReadStore<'a> {
    fn new(inner: &'a dyn StoreBackend, overlays: &'a [&'a ReadOnlyOverlay]) -> Self {
        let overlay =
            wot_store::MemoryOverlayStore::new(inner, wot_store::OverlayWritePolicy::ReadOnly);
        for ov in overlays.iter().rev() {
            overlay.extend_staged_objects(
                ov.ephemeral_objs
                    .iter()
                    .map(|(id, bytes)| (*id, bytes.clone())),
            );
        }
        Self { overlay }
    }
}

impl_overlay_store_backend!(OverlayReadStore);

/// Read-only `StoreBackend` wrapper injecting one synthetic `WsRec` entry in memory
/// via [`wot_store::MemoryOverlayStore`] (used when sparse callers forward inline `@` overlays).
struct SyntheticWsOverlayStore<'a> {
    overlay: wot_store::MemoryOverlayStore<'a>,
}

impl<'a> SyntheticWsOverlayStore<'a> {
    fn new(
        inner: &'a dyn StoreBackend,
        ws_id: &str,
        repo: &str,
        base_rev: Option<ObjectId>,
        ws_overlay: &BTreeMap<String, Option<wot_derived::WsOverlayFile>>,
    ) -> VcsResult<Self> {
        let mut entries = Vec::with_capacity(ws_overlay.len());
        for (path, ov) in ws_overlay {
            let mut em = wot_model::IntKeyMap::new();
            match ov {
                None => {
                    em.insert(0, wot_model::CborValue::uint(2));
                }
                Some(wot_derived::WsOverlayFile::Blob { kind, blob_id }) => {
                    let k = u64::from(*kind == EntryKind::Exec);
                    em.insert(0, wot_model::CborValue::uint(k));
                    em.insert(1, wot_model::CborValue::bytes(blob_id.as_bytes().to_vec()));
                }
                Some(wot_derived::WsOverlayFile::Inline { kind, bytes }) => {
                    let k = u64::from(*kind == EntryKind::Exec);
                    em.insert(0, wot_model::CborValue::uint(k));
                    em.insert(1, wot_model::CborValue::bytes(bytes.clone()));
                }
            }
            entries.push((wot_model::CborValue::text(path.as_str()), em.into_value()));
        }
        let mut ws = wot_model::IntKeyMap::new();
        ws.insert(0, wot_model::CborValue::text(repo));
        ws.insert(1, wot_model::CborValue::uint(0));
        ws.insert(
            3,
            wot_model::CborValue::bytes(base_rev.unwrap_or(ObjectId::ZERO).as_bytes().to_vec()),
        );
        ws.insert(5, wot_model::CborValue::Map(entries));
        let overlay =
            wot_store::MemoryOverlayStore::new(inner, wot_store::OverlayWritePolicy::ReadOnly);
        overlay.insert_staged_kv(KvPartition::WsRec, ws_id.as_bytes().to_vec(), ws.encode()?);
        Ok(Self { overlay })
    }
}

impl_overlay_store_backend!(SyntheticWsOverlayStore);

/// The shared VCS engine over any `StoreBackend` (brain `wot-engine` and offline workstation).
pub struct WotVcsEngine<'s> {
    pub store: &'s dyn StoreBackend,
    pub cfg: VcsConfig,
    pub clock: Arc<dyn VcsClock>,
    pub audit: Arc<dyn AuditEventSink>,
    pub committer: Arc<dyn RefCommitter>,
    pub checks: Option<Arc<dyn CheckExecutor>>,
    /// When `true` (e.g. `--read-sock` read plane), derived fences and lazy caches (`scip`, `blame`)
    /// evaluate strictly in memory without writing to `store`.
    pub read_only: bool,
}

/// Owner/config snapshot read from `main@tip` (never from candidate changes).
pub(crate) struct TipConfig {
    pub(crate) tip: Option<(u64, MainSeqEntry)>,
    pub(crate) owners: OwnersMap,
    pub(crate) protected: ProtectedPathMatcher,
}

impl<'s> WotVcsEngine<'s> {
    #[must_use]
    pub fn new(store: &'s dyn StoreBackend, cfg: VcsConfig) -> Self {
        Self {
            store,
            cfg,
            clock: Arc::new(SystemClock),
            audit: Arc::new(NullAuditSink),
            committer: Arc::new(PlainCommitter),
            checks: None,
            read_only: false,
        }
    }

    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn VcsClock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_audit(mut self, audit: Arc<dyn AuditEventSink>) -> Self {
        self.audit = audit;
        self
    }

    #[must_use]
    pub fn with_committer(mut self, committer: Arc<dyn RefCommitter>) -> Self {
        self.committer = committer;
        self
    }

    #[must_use]
    pub fn with_check_executor(mut self, checks: Arc<dyn CheckExecutor>) -> Self {
        self.checks = Some(checks);
        self
    }

    pub(crate) fn now(&self) -> i64 {
        self.clock.now_ns()
    }

    pub(crate) fn audit(&self, kind: &str, repo: Option<&str>, c: &SessionContext, detail: Value) -> VcsResult<()> {
        self.audit.record(&AuditEvent {
            kind: kind.to_owned(),
            repo: repo.map(str::to_owned),
            principal: principal_of(c),
            detail,
            ts_ns: self.now(),
        })
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'static, ()> {
        WRITE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // ── principals & access ─────────────────────────────────────────────

    /// Resolve `api_call.caller_principal`:
    /// - `token:<bearer>` → `sessions[sha256(bearer)]` (revocation, expiry, disabled users, replaced keys);
    /// - `token_sha256:<hex>` → same, by hash;
    /// - a JSON `SessionContext` object, pre-authenticated by `wotd` on the trusted port channel.
    pub fn resolve_caller(&self, caller_principal: &str) -> VcsResult<SessionContext> {
        let dir = KvPrincipalDirectory::new(self.store);
        let now = self.now();
        let ctx = if let Some(tok) = caller_principal.strip_prefix("token:") {
            dir.resolve_token(tok, now)?
        } else if let Some(h) = caller_principal.strip_prefix("token_sha256:") {
            let raw: [u8; 32] = hex::decode(h)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| VcsError::new(WireErrorCode::Unauthenticated, "bad token hash"))?;
            let rec = dir
                .session(&raw)?
                .ok_or_else(|| VcsError::new(WireErrorCode::Unauthenticated, "unknown session"))?;
            dir.session_context(&rec, now)?
        } else if caller_principal.trim_start().starts_with('{') {
            let mut ctx: SessionContext = serde_json::from_str(caller_principal)
                .map_err(|e| VcsError::new(WireErrorCode::Unauthenticated, e.to_string()))?;
            if ctx.principal_kind != PrincipalKind::User || !ctx.via.is_empty() {
                ctx.grant.allow_owners_approval = false;
            }
            ctx
        } else {
            return Err(VcsError::new(
                WireErrorCode::Unauthenticated,
                "caller_principal must be `token:…`, `token_sha256:…` or a session object",
            ));
        };
        self.ensure_active(&ctx)?;
        Ok(ctx)
    }

    pub(crate) fn ensure_active(&self, c: &SessionContext) -> VcsResult<()> {
        if c.revoked || self.now() >= c.expires_ns {
            return Err(VcsError::new(
                WireErrorCode::Unauthenticated,
                "session is revoked or expired; sign in again with `wot auth login`",
            ));
        }
        Ok(())
    }

    pub fn check_repo(&self, c: &SessionContext, repo: &str) -> VcsResult<()> {
        self.ensure_active(c)?;
        if repo.is_empty() || repo.len() > 1024 || repo.contains('\0') {
            return Err(VcsError::invalid("invalid repository id"));
        }
        if c.user_id != RESERVED_BRAIN_USER_ID {
            if let wot_model::RepoScope::Allow(set) = &c.grant.repos
                && !set.contains(repo)
            {
                return Err(VcsError::new(
                    WireErrorCode::GrantDenied,
                    format!("this session's grant does not include repository `{repo}`"),
                ));
            }
            if !self.cfg.acls.has_repo_access(repo, &c.user_id) {
                return Err(VcsError::new(
                    WireErrorCode::AclDenied,
                    format!("access lists do not allow `{}` to access repository `{repo}`", c.user_id),
                ));
            }
        }
        Ok(())
    }

    /// Whether `c` may read `path` (grant ∩ `acls.toml`).
    #[must_use]
    pub fn can_read(&self, c: &SessionContext, repo: &str, path: &str) -> bool {
        c.grant.allows_read(repo, path) && self.cfg.acls.can_read(repo, &c.user_id, path)
    }

    pub(crate) fn check_read(&self, c: &SessionContext, repo: &str, path: &str) -> VcsResult<()> {
        if !c.grant.allows_read(repo, path) {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                format!("your session's grant does not allow reading `{path}`"),
            ));
        }
        if !self.cfg.acls.can_read(repo, &c.user_id, path) {
            return Err(VcsError::new(
                WireErrorCode::AclDenied,
                format!("access lists do not allow `{}` to read `{path}`", c.user_id),
            ));
        }
        Ok(())
    }

    fn check_write(&self, c: &SessionContext, repo: &str, path: &str, protected: &ProtectedPathMatcher) -> VcsResult<()> {
        let agent = is_agent(c);
        if agent && protected.is_protected(path) {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                format!(
                    "agent sessions can only read protected file `{path}` (OWNERS, .wot/, protected_paths); ask a user to make this edit"
                ),
            ));
        }
        if !c.grant.allows_write(repo, path, agent, protected) {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                format!("your session's grant does not allow writing `{path}`"),
            ));
        }
        if !self.cfg.acls.can_write(repo, &c.user_id, path) {
            return Err(VcsError::new(
                WireErrorCode::AclDenied,
                format!("access lists do not allow `{}` to write `{path}`", c.user_id),
            ));
        }
        Ok(())
    }

    pub(crate) fn check_changed_writable(&self, c: &SessionContext, repo: &str, changed: &[ChangedEntry], protected: &ProtectedPathMatcher) -> VcsResult<()> {
        for p in changed_paths(changed) {
            let strict = norm_path(&p)?;
            self.check_write(c, repo, &strict, protected)?;
        }
        Ok(())
    }

    /// True if some readable path exists at or below `dir` (so listing `dir` is allowed).
    pub(crate) fn may_read_below(&self, c: &SessionContext, repo: &str, dir: &str) -> bool {
        if self.can_read(c, repo, dir) {
            return true;
        }
        let under = |p: &str| dir.is_empty() || p == dir || p.starts_with(&format!("{dir}/"));
        let mut candidates: Vec<String> = Vec::new();
        if let Some(rules) = self.cfg.acls.repos.get(repo) {
            candidates.extend(rules.iter().map(|r| r.path_prefix.clone()));
        }
        candidates.extend(c.grant.ro_prefixes.iter().cloned());
        candidates.extend(c.grant.rw_prefixes.iter().cloned());
        candidates
            .iter()
            .map(|p| p.trim_matches('/').to_owned())
            .filter(|p| !p.is_empty() && under(p))
            .any(|p| self.can_read(c, repo, &p))
    }

    pub(crate) fn brain_owners(&self) -> VcsResult<Vec<String>> {
        let mut out: BTreeSet<String> = self.cfg.brain_owners.iter().cloned().collect();
        out.extend(KvPrincipalDirectory::new(self.store).brain_owners()?);
        Ok(out.into_iter().collect())
    }

    pub(crate) fn tip_config(&self, repo: &str) -> VcsResult<TipConfig> {
        let tip = main_tip(self.store, repo)?;
        let owners = match &tip {
            Some((seq, e)) => {
                if wot_derived::get_derived_seq(self.store, repo).ok() == Some(*seq)
                    && let Ok(Some(snap)) =
                        wot_derived::read_latest_pkg_owners_snapshot(self.store, repo)
                {
                    snap.owners_map
                } else {
                    OwnersMap::build_from_tree(self.store, &e.tree)?
                }
            }
            None => OwnersMap::default(),
        };
        let protected = owners.config.protected_matcher()?;
        Ok(TipConfig {
            tip,
            owners,
            protected,
        })
    }

    /// Build the active [`ProtectedPathMatcher`] (`OWNERS`, `.wot/**`, `protected_paths` at `main@tip`).
    pub fn protected_matcher(&self, repo: &str) -> VcsResult<ProtectedPathMatcher> {
        Ok(self.tip_config(repo)?.protected)
    }

    fn hw_required(&self, tc: &TipConfig) -> bool {
        self.cfg.hardware_key_for_owner_actions || tc.owners.config.access.hardware_key_for_owner_actions
    }

    pub(crate) fn is_root_owner(&self, tc: &TipConfig, user: &str) -> VcsResult<bool> {
        Ok(tc
            .owners
            .is_root_owner(user, Some(&self.cfg.acls.groups), &self.brain_owners()?))
    }

    // ── objects ──────────────────────────────────────────────────────────

    pub(crate) fn empty_tree(&self) -> VcsResult<ObjectId> {
        Ok(self
            .store
            .put_model_object(&WotObject::Tree(TreeObject::new(Vec::new(), None)?))?)
    }

    fn empty_tree_readonly(&self) -> VcsResult<(ObjectId, ReadOnlyOverlay)> {
        let empty_obj = WotObject::Tree(TreeObject::new(Vec::new(), None)?);
        let bytes = empty_obj.to_cbor_bytes()?;
        let id = ObjectId::hash_bytes(&bytes);
        let mut ephemeral_objs = BTreeMap::new();
        if !self.store.has_obj(&id)? {
            ephemeral_objs.insert(id, bytes);
        }
        Ok((
            id,
            ReadOnlyOverlay {
                base_tree: None,
                entries: BTreeMap::new(),
                ephemeral_objs,
            },
        ))
    }

    pub(crate) fn rev(&self, id: &ObjectId) -> VcsResult<RevisionObject> {
        Ok(load_revision(self.store, id)?)
    }

    pub(crate) fn parent_tree(&self, rev: &RevisionObject) -> VcsResult<ObjectId> {
        match rev.parents.first() {
            Some(p) => Ok(self.rev(p)?.tree),
            None => self.empty_tree(),
        }
    }

    /// Write-free parent tree lookup (`None` for root revisions, avoiding `empty_tree()` writes).
    pub(crate) fn parent_tree_opt(&self, rev: &RevisionObject) -> VcsResult<Option<ObjectId>> {
        match rev.parents.first() {
            Some(p) => Ok(Some(self.rev(p)?.tree)),
            None => Ok(None),
        }
    }

    pub(crate) fn open_index(&self, repo: &str) -> VcsResult<OpenChangeIndex> {
        Ok(OpenChangeIndex::from_ids(
            scan_change_metas(self.store, repo)?
                .into_iter()
                .filter(|(_, m)| {
                    matches!(
                        m.status,
                        ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent
                    )
                })
                .map(|(c, _)| c),
        ))
    }

    pub(crate) fn prefix_of(&self, repo: &str, cid: &ChangeId) -> String {
        self.open_index(repo)
            .map(|i| i.display_prefix(*cid))
            .unwrap_or_else(|_| cid.to_k_to_z()[..4].to_owned())
    }

    pub(crate) fn changed_views(&self, c: &SessionContext, repo: &str, changed: &[ChangedEntry]) -> Vec<ChangedView> {
        changed
            .iter()
            .filter(|e| {
                self.can_read(c, repo, &utf8(&e.path))
                    && e.old_path.as_ref().is_none_or(|o| self.can_read(c, repo, &utf8(o)))
            })
            .map(|e| ChangedView {
                path: utf8(&e.path),
                op: changed_op_str(e.op).to_owned(),
                old_path: e.old_path.as_deref().map(utf8),
                old_kind: e.old_kind.map(|k| entry_kind_str(k).to_owned()),
                new_kind: e.new_kind.map(|k| entry_kind_str(k).to_owned()),
                unified: None,
            })
            .collect()
    }

    // ── selectors ────────────────────────────────────────────────────────

    /// Parse a change reference: a UUID, or a `k..z` prefix (open changes first, §4.1).
    pub fn parse_change(&self, repo: &str, s: &str) -> VcsResult<ChangeId> {
        let s = s.strip_prefix("change:").unwrap_or(s);
        if let Ok(u) = Uuid::parse_str(s) {
            return Ok(ChangeId::from(u));
        }
        let p = s.strip_prefix("k_to_z:").unwrap_or(s);
        if p.is_empty() || !p.bytes().all(|b| (b'k'..=b'z').contains(&b)) {
            return Err(VcsError::invalid(format!("`{s}` is not a change id or k..z prefix")));
        }
        self.resolve_k_to_z(repo, p)
    }

    fn resolve_k_to_z(&self, repo: &str, prefix: &str) -> VcsResult<ChangeId> {
        let all = scan_change_metas(self.store, repo)?;
        let open = OpenChangeIndex::from_ids(
            all.iter()
                .filter(|(_, m)| matches!(m.status, ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent))
                .map(|(c, _)| *c),
        );
        let every = OpenChangeIndex::from_ids(all.iter().map(|(c, _)| *c));
        wot_model::resolve_k_to_z_prefix(prefix, &open, &every).map_err(|e| match e {
            wot_model::PrefixResolveError::Ambiguous { prefix, candidates } => VcsError::new(
                WireErrorCode::AmbiguousPrefix,
                format!("`{prefix}` matches {} changes; type more letters", candidates.len()),
            )
            .with_details(json!({
                "candidates": candidates.iter().map(|c| c.to_k_to_z()).collect::<Vec<_>>()
            })),
            other => VcsError::not_found(other.to_string()),
        })
    }

    pub(crate) fn change_tip(&self, repo: &str, cid: &ChangeId) -> VcsResult<(ChangeMeta, ObjectId)> {
        let meta = read_change_meta(self.store, repo, cid)?
            .ok_or_else(|| VcsError::not_found(format!("change {} not found", cid.to_k_to_z())))?;
        let tip = meta
            .tip()
            .ok_or_else(|| VcsError::not_found("change has no revisions"))?;
        Ok((meta, tip))
    }

    /// Resolve `main@<N>`, `main@tip`, `rev:`, `change:`, `k_to_z:` and `ws:` selectors (§21.2)
    /// strictly without writing any objects or KV entries to `self.store`.
    pub fn resolve_at(&self, repo: &str, at: &At, caller: &SessionContext) -> VcsResult<Resolved> {
        self.check_repo(caller, repo)?;
        match at {
            At::MainTip => match main_tip(self.store, repo)? {
                Some((seq, e)) => Ok(Resolved {
                    rev: Some(e.revision),
                    tree: e.tree,
                    main_seq: Some(seq),
                    change_id: None,
                    overlay: ReadOnlyOverlay::from_base_tree(e.tree),
                }),
                None => {
                    let (tree, overlay) = self.empty_tree_readonly()?;
                    Ok(Resolved {
                        rev: None,
                        tree,
                        main_seq: Some(0),
                        change_id: None,
                        overlay,
                    })
                }
            },
            At::MainSeq(0) => {
                let (tree, overlay) = self.empty_tree_readonly()?;
                Ok(Resolved {
                    rev: None,
                    tree,
                    main_seq: Some(0),
                    change_id: None,
                    overlay,
                })
            }
            At::MainSeq(n) => {
                let e = main_entry(self.store, repo, *n)?
                    .ok_or_else(|| VcsError::not_found(format!("main@{n} does not exist yet")))?;
                Ok(Resolved {
                    rev: Some(e.revision),
                    tree: e.tree,
                    main_seq: Some(*n),
                    change_id: None,
                    overlay: ReadOnlyOverlay::from_base_tree(e.tree),
                })
            }
            At::Rev(id) => {
                let r = self.rev(id)?;
                self.ensure_not_foreign_rev(repo, id, &r)?;
                Ok(Resolved {
                    rev: Some(*id),
                    tree: r.tree,
                    main_seq: None,
                    change_id: Some(r.change_id),
                    overlay: ReadOnlyOverlay::from_base_tree(r.tree),
                })
            }
            At::Change(cid) => self.resolve_change_at(repo, cid),
            At::KToZ(p) => {
                let cid = self.resolve_k_to_z(repo, p)?;
                self.resolve_change_at(repo, &cid)
            }
            At::Ws(ws) => self.resolve_ws_readonly(repo, ws),
        }
    }

    /// Materializing variant of [`Self::resolve_at`] used only by mutating operations
    /// (`change_create`) that persist a new `RevisionObject` referencing `Resolved.tree` in `store`.
    fn resolve_at_mut(&self, repo: &str, at: &At, caller: &SessionContext) -> VcsResult<Resolved> {
        self.check_repo(caller, repo)?;
        match at {
            At::MainTip => match main_tip(self.store, repo)? {
                Some((seq, e)) => Ok(Resolved {
                    rev: Some(e.revision),
                    tree: e.tree,
                    main_seq: Some(seq),
                    change_id: None,
                    overlay: ReadOnlyOverlay::from_base_tree(e.tree),
                }),
                None => {
                    let tree = self.empty_tree()?;
                    Ok(Resolved {
                        rev: None,
                        tree,
                        main_seq: Some(0),
                        change_id: None,
                        overlay: ReadOnlyOverlay::from_base_tree(tree),
                    })
                }
            },
            At::MainSeq(0) => {
                let tree = self.empty_tree()?;
                Ok(Resolved {
                    rev: None,
                    tree,
                    main_seq: Some(0),
                    change_id: None,
                    overlay: ReadOnlyOverlay::from_base_tree(tree),
                })
            }
            At::Ws(ws) => self.resolve_ws_mut(repo, ws),
            other => self.resolve_at(repo, other, caller),
        }
    }

    fn resolve_change_at(&self, repo: &str, cid: &ChangeId) -> VcsResult<Resolved> {
        let (_, tip) = self.change_tip(repo, cid)?;
        let tree = self.rev(&tip)?.tree;
        Ok(Resolved {
            rev: Some(tip),
            tree,
            main_seq: None,
            change_id: Some(*cid),
            overlay: ReadOnlyOverlay::from_base_tree(tree),
        })
    }

    /// Strictly write-free `ws:<ws_id>` resolution using [`ReadOnlyOverlay`] in memory.
    fn resolve_ws_readonly(&self, repo: &str, ws: &str) -> VcsResult<Resolved> {
        use crate::traits::{bytes, oid, reader, req, text};
        let raw = self
            .store
            .kv_get(KvPartition::WsRec, &wot_store::fjall_kv::ws_rec_key(ws))?
            .ok_or_else(|| VcsError::not_found(format!("workspace `{ws}` not found")))?;
        let v = wot_model::CborValue::decode(&raw)?;
        let mut r = reader(&v)?;
        if text(req(&mut r, 0)?)? != repo {
            return Err(VcsError::not_found(format!(
                "workspace `{ws}` belongs to another repository"
            )));
        }
        let change_id = r
            .take_opt(2)
            .and_then(|x| bytes(x).ok())
            .and_then(|b| ChangeId::from_slice(&b).ok());
        let base = oid(req(&mut r, 3)?)?;

        let builder = EphemeralOverlayBuilder::new(self.store);
        let (base_tree, base_tree_opt) = if base == ObjectId::ZERO {
            let empty_id =
                builder.put_model_object(&WotObject::Tree(TreeObject::new(Vec::new(), None)?))?;
            (empty_id, None)
        } else {
            let t = self.rev(&base)?.tree;
            (t, Some(t))
        };

        let mut overlay_entries: BTreeMap<String, Option<OverlayEntry>> = BTreeMap::new();
        let mut tree = base_tree;
        if let Some(wot_model::CborValue::Map(entries)) = r.take_opt(5)
            && !entries.is_empty()
        {
            let mut ed = TreeEditor::new(&builder, &base_tree)?;
            for (k, val) in entries {
                let wot_model::CborValue::Text(path) = k else {
                    continue;
                };
                let path = norm_path(path)?;
                let mut er = reader(val)?;
                let kind = req(&mut er, 0)?.as_u8()?;
                match (kind, er.take_opt(1)) {
                    (0 | 1, Some(wot_model::CborValue::Bytes(b))) => {
                        let ek = if kind == 1 {
                            EntryKind::Exec
                        } else {
                            EntryKind::File
                        };
                        let (id, size, payload) = if b.len() == 32
                            && let Ok(id) = ObjectId::from_slice(b)
                        {
                            if self.store.is_purged(&id)? {
                                (id, 0, OverlayPayload::StoredBlob { id, size: 0 })
                            } else if self.store.has_obj(&id)? {
                                let sz =
                                    wot_merge::compute_entry_size(self.store, ek, EntryId::Wot(id))?;
                                (id, sz, OverlayPayload::StoredBlob { id, size: sz })
                            } else {
                                let (staged_id, staged_sz) = builder.stage_inline_blob(b)?;
                                (staged_id, staged_sz, OverlayPayload::InlineBytes(b.clone()))
                            }
                        } else {
                            let (staged_id, staged_sz) = builder.stage_inline_blob(b)?;
                            (staged_id, staged_sz, OverlayPayload::InlineBytes(b.clone()))
                        };
                        overlay_entries
                            .insert(path.clone(), Some(OverlayEntry { kind: ek, payload }));
                        ed.set(
                            &path,
                            TreeEntry {
                                name: Vec::new(),
                                kind: ek,
                                id: EntryId::Wot(id),
                                size,
                            },
                        )?;
                    }
                    (0 | 1, Some(wot_model::CborValue::Text(t))) => {
                        let ek = if kind == 1 {
                            EntryKind::Exec
                        } else {
                            EntryKind::File
                        };
                        let raw_bytes = t.as_bytes().to_vec();
                        let (staged_id, staged_sz) = builder.stage_inline_blob(&raw_bytes)?;
                        overlay_entries.insert(
                            path.clone(),
                            Some(OverlayEntry {
                                kind: ek,
                                payload: OverlayPayload::InlineBytes(raw_bytes),
                            }),
                        );
                        ed.set(
                            &path,
                            TreeEntry {
                                name: Vec::new(),
                                kind: ek,
                                id: EntryId::Wot(staged_id),
                                size: staged_sz,
                            },
                        )?;
                    }
                    _ => {
                        overlay_entries.insert(path.clone(), None);
                        ed.remove(&path)?;
                    }
                }
            }
            tree = ed.write()?;
        }

        let ephemeral_objs = builder.into_ephemeral_map();
        Ok(Resolved {
            rev: (base != ObjectId::ZERO).then_some(base),
            tree,
            main_seq: None,
            change_id,
            overlay: ReadOnlyOverlay {
                base_tree: base_tree_opt,
                entries: overlay_entries,
                ephemeral_objs,
            },
        })
    }

    /// Mutating `ws:<ws_id>` materializer used ONLY by [`Self::change_amend`] and [`Self::change_create`].
    fn resolve_ws_mut(&self, repo: &str, ws: &str) -> VcsResult<Resolved> {
        use crate::traits::{bytes, oid, reader, req, text};
        let raw = self
            .store
            .kv_get(KvPartition::WsRec, &wot_store::fjall_kv::ws_rec_key(ws))?
            .ok_or_else(|| VcsError::not_found(format!("workspace `{ws}` not found")))?;
        let v = wot_model::CborValue::decode(&raw)?;
        let mut r = reader(&v)?;
        if text(req(&mut r, 0)?)? != repo {
            return Err(VcsError::not_found(format!(
                "workspace `{ws}` belongs to another repository"
            )));
        }
        let change_id = r
            .take_opt(2)
            .and_then(|x| bytes(x).ok())
            .and_then(|b| ChangeId::from_slice(&b).ok());
        let base = oid(req(&mut r, 3)?)?;
        let base_tree = if base == ObjectId::ZERO {
            self.empty_tree()?
        } else {
            self.rev(&base)?.tree
        };
        let mut tree = base_tree;
        if let Some(wot_model::CborValue::Map(entries)) = r.take_opt(5)
            && !entries.is_empty()
        {
            let mut ed = TreeEditor::new(self.store, &base_tree)?;
            for (k, val) in entries {
                let wot_model::CborValue::Text(path) = k else {
                    continue;
                };
                let path = norm_path(path)?;
                let mut er = reader(val)?;
                let kind = req(&mut er, 0)?.as_u8()?;
                match (kind, er.take_opt(1)) {
                    (0 | 1, Some(wot_model::CborValue::Bytes(b))) => {
                        let ek = if kind == 1 {
                            EntryKind::Exec
                        } else {
                            EntryKind::File
                        };
                        let (id, size) = if b.len() == 32
                            && let Ok(id) = ObjectId::from_slice(b)
                            && self.store.has_obj(&id)?
                        {
                            (
                                id,
                                wot_merge::compute_entry_size(self.store, ek, EntryId::Wot(id))?,
                            )
                        } else {
                            write_blob_bytes(self.store, b)?
                        };
                        ed.set(
                            &path,
                            TreeEntry {
                                name: Vec::new(),
                                kind: ek,
                                id: EntryId::Wot(id),
                                size,
                            },
                        )?;
                    }
                    (0 | 1, Some(wot_model::CborValue::Text(t))) => {
                        let ek = if kind == 1 {
                            EntryKind::Exec
                        } else {
                            EntryKind::File
                        };
                        let (id, size) = write_blob_bytes(self.store, t.as_bytes())?;
                        ed.set(
                            &path,
                            TreeEntry {
                                name: Vec::new(),
                                kind: ek,
                                id: EntryId::Wot(id),
                                size,
                            },
                        )?;
                    }
                    _ => {
                        ed.remove(&path)?;
                    }
                }
            }
            tree = ed.write()?;
        }
        Ok(Resolved {
            rev: (base != ObjectId::ZERO).then_some(base),
            tree,
            main_seq: None,
            change_id,
            overlay: ReadOnlyOverlay::from_base_tree(tree),
        })
    }

    /// Wait up to `derive_fence_timeout_ms` for `derived_seq >= N`, deriving synchronously only when
    /// `!self.read_only` (§6).
    fn fence(&self, repo: &str, seq: u64) -> VcsResult<()> {
        if seq > 0 {
            if self.read_only {
                let _ = wot_derived::wait_for_derived_seq(
                    self.store,
                    repo,
                    seq,
                    self.cfg.derive_fence_timeout_ms,
                )?;
            } else {
                wot_derived::wait_or_derive_up_to(
                    self.store,
                    repo,
                    seq,
                    self.cfg.derive_fence_timeout_ms,
                )?;
            }
        }
        Ok(())
    }

    fn at_selector(&self, repo: &str, at: &At, r: &Resolved) -> AtSelector {
        match (at, r.main_seq, r.rev) {
            (At::Ws(w), _, _) => AtSelector::Ws(w.clone()),
            (_, Some(n), _) => AtSelector::Main(n),
            (_, None, Some(rev)) => AtSelector::Rev(rev),
            _ => {
                let _ = repo;
                AtSelector::Main(0)
            }
        }
    }
}

/// `acls.toml` adapter for `wot_search`.
struct AclAdapter<'a>(&'a wot_derived::AclConfig);

impl wot_search::AclEvaluator for AclAdapter<'_> {
    fn can_read(&self, repo: &str, user_id: &str, path: &str) -> bool {
        self.0.can_read(repo, user_id, path)
    }
}

fn unified_diff(old: &[u8], new: &[u8], path: &str) -> Option<String> {
    if old.contains(&0) || new.contains(&0) || old.len() > (1 << 20) || new.len() > (1 << 20) {
        return None;
    }
    let (Ok(o), Ok(n)) = (std::str::from_utf8(old), std::str::from_utf8(new)) else {
        return None;
    };
    let diff = similar::TextDiff::from_lines(o, n);
    Some(
        diff.unified_diff()
            .context_radius(3)
            .header(&format!("a/{path}"), &format!("b/{path}"))
            .to_string(),
    )
}

// ─────────────────────────────── read APIs ───────────────────────────────

impl WotVcsEngine<'_> {
    fn blob_at_in(store: &dyn StoreBackend, tree: &ObjectId, path: &str) -> VcsResult<Option<Vec<u8>>> {
        let comps = split_path(path)?;
        match lookup_entry(store, tree, &comps)? {
            Some(e) if matches!(e.kind, EntryKind::File | EntryKind::Exec | EntryKind::Symlink) => {
                match entry_oid(&e) {
                    Some(id) => Ok(Some(read_blob_bytes(store, &id)?)),
                    None => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    /// `read(repo, path, at)`: ACL-checked before the tree walk; never by object ID.
    pub fn read(&self, repo: &str, path: &str, at: &At, c: &SessionContext) -> VcsResult<ReadView> {
        self.check_repo(c, repo)?;
        let norm = norm_path(path)?;
        let comps: Vec<&str> = norm.split('/').collect();
        self.check_read(c, repo, &norm)?;
        let r = self.resolve_at(repo, at, c)?;
        let overlays = [&r.overlay];
        let view_store = OverlayReadStore::new(self.store, &overlays);
        let e = lookup_entry(&view_store, &r.tree, &comps)?
            .ok_or_else(|| VcsError::not_found(format!("`{norm}` does not exist at {at}")))?;
        let mut view = ReadView {
            path: norm.clone(),
            kind: entry_kind_str(e.kind).to_owned(),
            size: e.size,
            executable: e.kind == EntryKind::Exec,
            bytes: Vec::new(),
            conflict: None,
        };
        match (e.kind, entry_oid(&e)) {
            (EntryKind::Tree, _) => {
                return Err(VcsError::invalid(format!("`{norm}` is a directory; use `list`")));
            }
            (EntryKind::File | EntryKind::Exec | EntryKind::Symlink, Some(id)) => {
                view.bytes = read_blob_bytes(&view_store, &id)?;
            }
            (EntryKind::Conflict, Some(id)) => {
                let conflict = wot_merge::load_conflict(&view_store, &id)?;
                let idx = self.open_index(repo)?;
                let ctx = wot_merge::ViewerContext {
                    viewer_change_id: r.change_id,
                    viewer_kind: if is_agent(c) {
                        wot_merge::ViewerKind::Agent
                    } else {
                        wot_merge::ViewerKind::User
                    },
                    open_changes: Some(&idx),
                    agent_authored_changes: None,
                };
                let labels: Vec<String> = conflict
                    .removes
                    .iter()
                    .chain(conflict.adds.iter())
                    .map(|s| wot_merge::format_conflict_side_label(s, &ctx))
                    .collect();
                match wot_merge::render_conflict(&view_store, norm.as_bytes(), &conflict, &ctx)? {
                    wot_merge::RenderedConflict::InlineMarkers { content, executable } => {
                        view.bytes = content;
                        view.executable = executable;
                        view.conflict = Some(json!({"labels": labels, "rendering": "inline"}));
                    }
                    wot_merge::RenderedConflict::Sidecar { kind, sidecar_name, sidecar_bytes } => {
                        view.bytes = sidecar_bytes;
                        view.conflict = Some(json!({
                            "labels": labels,
                            "rendering": "sidecar",
                            "sidecar": utf8(&sidecar_name),
                            "kind": format!("{kind:?}"),
                        }));
                    }
                }
            }
            _ => {}
        }
        view.size = view.bytes.len() as u64;
        Ok(view)
    }

    /// `read` as a verified stream: `RawPayload` `bao_chunk` packets (64 KiB groups).
    pub fn read_streamed(&self, repo: &str, path: &str, at: &At, c: &SessionContext) -> VcsResult<ApiReply> {
        let view = self.read(repo, path, at, c)?;
        let (root, packets) = wot_proto::bao::encode_all_chunks(&view.bytes)
            .map_err(|e| VcsError::invalid(e.to_string()))?;
        let mut frames = Vec::with_capacity(packets.len());
        for p in packets {
            frames.push(p.encode().map_err(|e| VcsError::invalid(e.to_string()))?);
        }
        let mut data = serde_json::to_value(&view)?;
        data["root"] = json!(root);
        data["chunks"] = json!(frames.len());
        Ok(ApiReply {
            data,
            payload_frames: frames,
        })
    }

    /// `list(repo, dir, at)`: entries the caller may not read are skipped.
    pub fn list(&self, repo: &str, dir: &str, at: &At, c: &SessionContext) -> VcsResult<Vec<DirEntryView>> {
        self.check_repo(c, repo)?;
        let norm = norm_dir_path(dir)?;
        let comps: Vec<&str> = if norm.is_empty() { Vec::new() } else { norm.split('/').collect() };
        if !self.may_read_below(c, repo, &norm) {
            self.check_read(c, repo, &norm)?;
        }
        let r = self.resolve_at(repo, at, c)?;
        let overlays = [&r.overlay];
        let view_store = OverlayReadStore::new(self.store, &overlays);
        let e = lookup_entry(&view_store, &r.tree, &comps)?
            .ok_or_else(|| VcsError::not_found(format!("`{norm}` does not exist at {at}")))?;
        if e.kind != EntryKind::Tree {
            return Err(VcsError::invalid(format!("`{norm}` is not a directory")));
        }
        let tree = load_tree(&view_store, &entry_oid(&e).unwrap_or(r.tree))?;
        let agent = is_agent(c);
        let mut out = Vec::new();
        for ent in tree.entries {
            let name = utf8(&ent.name);
            let child = if norm.is_empty() { name.clone() } else { format!("{norm}/{name}") };
            let readable = self.can_read(c, repo, &child);
            if !(readable || ent.kind == EntryKind::Tree && self.may_read_below(c, repo, &child)) {
                continue;
            }
            out.push(DirEntryView {
                name,
                kind: entry_kind_str(ent.kind).to_owned(),
                size: if readable { ent.size } else { 0 },
                id: if agent || !readable { None } else { entry_oid(&ent) },
            });
        }
        Ok(out)
    }

    /// `stat(repo, path, at)`.
    pub fn stat(&self, repo: &str, path: &str, at: &At, c: &SessionContext) -> VcsResult<StatView> {
        self.check_repo(c, repo)?;
        let norm = norm_dir_path(path)?;
        let comps: Vec<&str> = if norm.is_empty() { Vec::new() } else { norm.split('/').collect() };
        if !(comps.is_empty() && self.may_read_below(c, repo, "")) {
            self.check_read(c, repo, &norm)?;
        }
        let r = self.resolve_at(repo, at, c)?;
        let overlays = [&r.overlay];
        let view_store = OverlayReadStore::new(self.store, &overlays);
        let e = lookup_entry(&view_store, &r.tree, &comps)?
            .ok_or_else(|| VcsError::not_found(format!("`{norm}` does not exist at {at}")))?;
        Ok(StatView {
            path: norm,
            kind: entry_kind_str(e.kind).to_owned(),
            size: e.size,
            executable: e.kind == EntryKind::Exec,
            id: if is_agent(c) { None } else { entry_oid(&e) },
        })
    }

    /// `diff(repo, a, b, paths?)` with access filtering before anything is counted.
    pub fn diff(&self, repo: &str, a: &At, b: &At, paths: Option<&[String]>, c: &SessionContext) -> VcsResult<Vec<ChangedView>> {
        let ra = self.resolve_at(repo, a, c)?;
        let rb = self.resolve_at(repo, b, c)?;
        let norm_filters = paths
            .map(|ps| ps.iter().map(|f| norm_filter_path(f)).collect::<VcsResult<Vec<String>>>())
            .transpose()?;
        let overlays = [&ra.overlay, &rb.overlay];
        let view_store = OverlayReadStore::new(self.store, &overlays);
        let changed = compute_changed_entries(&view_store, ra.tree, rb.tree)?;
        let selected = |p: &str| {
            norm_filters.as_ref().is_none_or(|ps| {
                ps.iter().any(|f| {
                    f.is_empty() || p == f || p.starts_with(&format!("{f}/"))
                })
            })
        };
        let mut out = Vec::new();
        for mut v in self.changed_views(c, repo, &changed) {
            if !selected(&v.path) && !v.old_path.as_deref().is_some_and(selected) {
                continue;
            }
            let old_path = v.old_path.clone().unwrap_or_else(|| v.path.clone());
            let old = Self::blob_at_in(&view_store, &ra.tree, &old_path)?.unwrap_or_default();
            let new = Self::blob_at_in(&view_store, &rb.tree, &v.path)?.unwrap_or_default();
            v.unified = unified_diff(&old, &new, &v.path);
            out.push(v);
        }
        Ok(out)
    }

    /// Reject revisions that explicitly belong to another repository via `change_ids`.
    pub(crate) fn ensure_not_foreign_rev(&self, repo: &str, rev_id: &ObjectId, rev: &RevisionObject) -> VcsResult<()> {
        if self.rev_in_repo(repo, rev_id, rev)? {
            return Ok(());
        }
        if let Some(owner_repo) = self.store.kv_get(
            KvPartition::ChangeIds,
            &wot_store::fjall_kv::change_ids_rev_key(&rev.change_id.display_bytes()),
        )? && owner_repo.as_slice() != repo.as_bytes()
        {
            return Err(VcsError::not_found(format!("revision {rev_id} is not in `{repo}`")));
        }
        Ok(())
    }

    pub(crate) fn rev_in_repo(&self, repo: &str, rev_id: &ObjectId, rev: &RevisionObject) -> VcsResult<bool> {
        if let Some(meta) = read_change_meta(self.store, repo, &rev.change_id)? {
            if meta.revisions.contains(rev_id) {
                return Ok(true);
            }
            // Pruned or predecessor revisions of the same change still belong to the repository.
            return Ok(true);
        }
        Ok(crate::traits::main_entries_since(self.store, repo, 0)?
            .iter()
            .any(|(_, e)| &e.revision == rev_id))
    }

    /// `show(repo, rev)`: only revisions that belong to `repo`; changed paths filtered by ACL.
    pub fn show(&self, repo: &str, rev_id: &ObjectId, c: &SessionContext) -> VcsResult<RevisionView> {
        self.check_repo(c, repo)?;
        let rev = self.rev(rev_id)?;
        if !self.rev_in_repo(repo, rev_id, &rev)? {
            return Err(VcsError::not_found(format!("revision {rev_id} is not in `{repo}`")));
        }
        Ok(RevisionView {
            id: *rev_id,
            change_id: cid_str(&rev.change_id),
            change_prefix: self.prefix_of(repo, &rev.change_id),
            parents: rev.parents.clone(),
            predecessors: rev.predecessors.clone(),
            description: rev.description.clone(),
            by: rev.by.to_principal_string(),
            by_name: rev.by.name.clone(),
            by_email: rev.by.email.clone(),
            co_authors: rev
                .co_authors
                .iter()
                .map(|a| format!("{}:{}", match a.kind {
                    PrincipalKind::User => "user",
                    PrincipalKind::AgentSession => "session",
                    PrincipalKind::Machine => "machine",
                }, a.id))
                .collect(),
            author_ns: rev.timestamps.author_ns,
            commit_ns: rev.timestamps.commit_ns,
            changed: self.changed_views(c, repo, &rev.changed),
        })
    }

    fn log_entry(
        &self,
        repo: &str,
        rev_id: ObjectId,
        seq: Option<u64>,
        at_change: Option<ChangeId>,
    ) -> VcsResult<(LogEntry, RevisionObject)> {
        let rev = self.rev(&rev_id)?;
        let change_prefix = self.prefix_of(repo, &rev.change_id);
        let meta = read_change_meta(self.store, repo, &rev.change_id)?;
        let status = meta
            .as_ref()
            .map(|m| status_str(m.status).to_owned())
            .unwrap_or_else(|| {
                if seq.is_some() {
                    "landed".to_owned()
                } else {
                    "open".to_owned()
                }
            });
        let parent_change_ids = rev
            .parents
            .iter()
            .filter_map(|p| self.rev(p).ok().map(|pr| cid_str(&pr.change_id)))
            .collect();
        let is_current = seq.is_none() && at_change == Some(rev.change_id);
        let has_conflicts = rev_has_conflicts(self.store, &rev);
        Ok((
            LogEntry {
                seq,
                rev: rev_id,
                change_id: cid_str(&rev.change_id),
                change_prefix,
                parents: rev.parents.clone(),
                parent_change_ids,
                is_current,
                has_conflicts,
                unsynced: false,
                by: rev.by.to_principal_string(),
                by_name: rev.by.name.clone(),
                by_email: rev.by.email.clone(),
                desc: rev.description.clone(),
                ts: rev.timestamps.commit_ns,
                status,
            },
            rev,
        ))
    }

    /// `log(repo, revset_or_path, range?)`: a revset, or else a path's landing history.
    /// `range` is `"N..M"` (main sequence bounds) or a result limit.
    pub fn log(&self, repo: &str, revset_or_path: &str, range: Option<&str>, c: &SessionContext) -> VcsResult<Vec<LogEntry>> {
        self.log_with_at(repo, revset_or_path, range, None, c)
    }

    /// Variant of [`Self::log`] that binds `@` to `current_change` when evaluating revsets.
    pub fn log_with_at(
        &self,
        repo: &str,
        revset_or_path: &str,
        range: Option<&str>,
        current_change: Option<ChangeId>,
        c: &SessionContext,
    ) -> VcsResult<Vec<LogEntry>> {
        self.check_repo(c, repo)?;
        let mains = crate::traits::main_entries_since(self.store, repo, 0)?;
        let rev_seq: HashMap<ObjectId, u64> = mains.iter().map(|(s, e)| (e.revision, *s)).collect();
        if let Some((seq, _)) = mains.last() {
            self.fence(repo, *seq)?;
        }
        let can_read_fn = |p: &str| self.can_read(c, repo, p);
        let mut ctx = wot_revset::EvalContext::new(repo)
            .with_user(&c.user_id)
            .with_acl_filter(&can_read_fn);
        if let Some(cid) = current_change {
            ctx = ctx.with_current_change(cid);
        }
        let mut out = Vec::new();
        match wot_revset::eval_revset(self.store, &ctx, revset_or_path) {
            Ok(revs) => {
                for id in revs {
                    let (entry, rev) = self.log_entry(repo, id, rev_seq.get(&id).copied(), current_change)?;
                    let paths = changed_paths(&rev.changed);
                    if !paths.is_empty() && !paths.iter().any(|p| self.can_read(c, repo, p)) {
                        continue;
                    }
                    out.push(entry);
                }
            }
            Err(revset_err) => {
                if matches!(revset_err, wot_revset::RevsetError::BudgetExceeded(_)) {
                    return Err(VcsError::from(revset_err));
                }
                let norm = norm_path(revset_or_path).map_err(|_| VcsError::from(revset_err))?;
                self.check_read(c, repo, &norm)?;
                let mut seqs = wot_derived::get_path_history(self.store, repo, &norm)?;
                seqs.sort_unstable_by(|a, b| b.cmp(a));
                for s in seqs {
                    if let Some(e) = main_entry(self.store, repo, s)? {
                        out.push(self.log_entry(repo, e.revision, Some(s), current_change)?.0);
                    }
                }
            }
        }
        if let Some(range) = range {
            apply_log_range_filter(&mut out, range);
        }
        Ok(out)
    }

    /// `blame(repo, path, at)`.
    pub fn blame(&self, repo: &str, path: &str, at: &At, c: &SessionContext) -> VcsResult<Vec<wot_derived::BlameLine>> {
        self.blame_range(repo, path, at, None, None, c)
    }

    /// `blame_range(repo, path, at, start_line, end_line)` enforcing file size and span caps.
    pub fn blame_range(
        &self,
        repo: &str,
        path: &str,
        at: &At,
        start_line: Option<u32>,
        end_line: Option<u32>,
        c: &SessionContext,
    ) -> VcsResult<Vec<wot_derived::BlameLine>> {
        self.check_repo(c, repo)?;
        let norm = norm_path(path)?;
        self.check_read(c, repo, &norm)?;
        let r = self.resolve_at(repo, at, c)?;
        if matches!(r.overlay.entries.get(&norm), Some(None)) {
            return Err(VcsError::not_found(format!("`{norm}` does not exist at {at}")));
        }
        let lines = match (r.main_seq, r.rev) {
            (Some(n), Some(_)) if n > 0 => {
                self.fence(repo, n)?;
                wot_derived::blame_at_main_seq_with_mode(
                    self.store,
                    repo,
                    &norm,
                    n,
                    self.read_only,
                )?
            }
            (_, Some(rev)) => wot_derived::blame_at_revision_with_mode(
                self.store,
                repo,
                &norm,
                rev,
                self.read_only,
            )?,
            _ => return Err(VcsError::not_found(format!("`{norm}` has no history at {at}"))),
        };
        Ok(wot_derived::slice_blame_lines(lines, start_line, end_line)?)
    }

    /// `merge_base(repo, a, b)`: unified `parents ∪ predecessors` LCA (§4.2, §22.2 item 1).
    pub fn merge_base(&self, repo: &str, a: &At, b: &At, c: &SessionContext) -> VcsResult<Option<ObjectId>> {
        let ra = self.resolve_at(repo, a, c)?.rev;
        let rb = self.resolve_at(repo, b, c)?.rev;
        let (Some(ra), Some(rb)) = (ra, rb) else {
            return Ok(None);
        };
        Ok(wot_merge::find_common_base(self.store, ra, rb)?)
    }

    /// `resolve_prefix(repo, k_to_z_prefix)` → candidate change IDs (open changes first).
    pub fn resolve_prefix(&self, repo: &str, prefix: &str, c: &SessionContext) -> VcsResult<Vec<Value>> {
        self.check_repo(c, repo)?;
        let p = prefix.trim();
        if p.is_empty() || !p.bytes().all(|b| (b'k'..=b'z').contains(&b)) {
            return Err(VcsError::invalid("a k..z prefix uses only the letters k to z"));
        }
        let all = scan_change_metas(self.store, repo)?;
        let idx = self.open_index(repo)?;
        let readable_change = |m: &ChangeMeta| -> bool {
            if c.user_id == RESERVED_BRAIN_USER_ID || m.owner_user_id == c.user_id {
                return true;
            }
            let Some(tip) = m.tip() else { return true };
            let Ok(rev) = self.rev(&tip) else { return false };
            let ps = changed_paths(&rev.changed);
            ps.is_empty() || ps.iter().any(|path| self.can_read(c, repo, path))
        };
        let matches = |c: &ChangeId| c.to_k_to_z().starts_with(p);
        let open: Vec<&(ChangeId, ChangeMeta)> = all
            .iter()
            .filter(|(cid, m)| matches(cid) && matches!(m.status, ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent) && readable_change(m))
            .collect();
        let chosen: Vec<&(ChangeId, ChangeMeta)> = if open.is_empty() {
            all.iter().filter(|(cid, m)| matches(cid) && readable_change(m)).collect()
        } else {
            open
        };
        Ok(chosen
            .into_iter()
            .map(|(cid, m)| {
                json!({
                    "change_id": cid_str(cid),
                    "prefix": idx.display_prefix(*cid),
                    "status": status_str(m.status),
                    "description": m.description,
                })
            })
            .collect())
    }

    /// `search(repo, regex, at, paths?)`: ACL filtering happens before ranking/counting.
    pub fn search(&self, repo: &str, regex: &str, at: &At, paths: Option<&[String]>, c: &SessionContext) -> VcsResult<Vec<wot_search::SearchHit>> {
        Ok(self.search_bounded(repo, regex, at, paths, None, c)?.hits)
    }

    /// Bounded search (`limit <= 200` with early-stop and `truncated` flag, §3.1).
    pub fn search_bounded(
        &self,
        repo: &str,
        regex: &str,
        at: &At,
        paths: Option<&[String]>,
        limit: Option<usize>,
        c: &SessionContext,
    ) -> VcsResult<wot_search::SearchOutput> {
        let norm_paths = paths
            .map(|ps| {
                ps.iter()
                    .map(|p| norm_filter_glob(p))
                    .collect::<VcsResult<Vec<String>>>()
            })
            .transpose()?;
        let r = self.resolve_at(repo, at, c)?;
        if let Some(n) = r.main_seq {
            self.fence(repo, n)?;
        }
        let sel = self.at_selector(repo, at, &r);
        Ok(wot_search::search_bounded(
            self.store,
            &AclAdapter(&self.cfg.acls),
            c,
            repo,
            regex,
            &sel,
            norm_paths.as_deref(),
            limit,
            None,
        )?)
    }

    fn check_runs_key(repo: &str, cid: &ChangeId, rev: &ObjectId) -> Vec<u8> {
        let mut sub = cid.as_bytes().to_vec();
        sub.extend_from_slice(rev.as_bytes());
        wot_store::fjall_kv::derived_key(repo, DERIVED_KIND_CHECK_RUNS, &sub)
    }

    fn stored_check_runs(&self, repo: &str, cid: &ChangeId, rev: &ObjectId) -> VcsResult<Vec<CheckOutcome>> {
        match self.store.kv_get(KvPartition::Derived, &Self::check_runs_key(repo, cid, rev))? {
            Some(b) => Ok(serde_json::from_slice(&b)?),
            None => Ok(Vec::new()),
        }
    }

    /// `findings(repo, change_id, rev?)`: diagnostics of the change's check results, ACL-filtered.
    pub fn findings(&self, repo: &str, cid: &ChangeId, rev: Option<ObjectId>, c: &SessionContext) -> VcsResult<Vec<wot_model::DiagnosticItem>> {
        self.check_repo(c, repo)?;
        let (_, tip) = self.change_tip(repo, cid)?;
        let rev = rev.unwrap_or(tip);
        let mut out = Vec::new();
        for run in self.stored_check_runs(repo, cid, &rev)? {
            for rid in run.action_result_ids {
                let WotObject::ActionResult(res) = self.store.get_model_object(&rid)? else {
                    continue;
                };
                let Some(diag) = res.core.diagnostics else { continue };
                let items = parse_diagnostics_json(&read_blob_bytes(self.store, &diag)?)?;
                out.extend(items.into_iter().filter(|d| self.can_read(c, repo, &d.path)));
            }
        }
        Ok(out)
    }

    /// `symbols(repo, name, at)` [G8].
    pub fn symbols(&self, repo: &str, name: &str, at: &At, c: &SessionContext) -> VcsResult<Vec<wot_derived::SymbolRecord>> {
        let r = self.resolve_at(repo, at, c)?;
        if let Some(n) = r.main_seq {
            self.fence(repo, n)?;
        }
        let sel = self.at_selector(repo, at, &r);
        let can_see = |p: &str| self.can_read(c, repo, p);
        Ok(wot_derived::symbols_with_filter(
            self.store,
            repo,
            name,
            &sel,
            Some(&can_see),
            self.read_only,
        )?)
    }

    // ── v2 Code Search, Symbols, Architecture Map & Blast-Radius Impact ───

    /// Extended v2 code search returning the §7.2 deterministic JSON envelope.
    pub fn search_v2(
        &self,
        repo: &str,
        pattern: &str,
        at: &At,
        opts: &SearchV2Options,
        c: &SessionContext,
    ) -> VcsResult<Value> {
        let norm_paths = opts
            .paths
            .as_ref()
            .map(|ps| {
                ps.iter()
                    .map(|p| norm_filter_glob(p))
                    .collect::<VcsResult<Vec<String>>>()
            })
            .transpose()?;
        let offset = parse_offset_cursor(opts.cursor.as_deref())?;
        let eff_limit = opts
            .limit
            .unwrap_or(wot_search::MAX_SEARCH_LIMIT)
            .clamp(1, wot_search::MAX_SEARCH_LIMIT);
        let byte_budget = resolve_v2_byte_budget(opts.byte_budget);
        let effective_regex = if opts.fixed_strings {
            regex::escape(pattern)
        } else {
            pattern.to_owned()
        };

        let r = self.resolve_at(repo, at, c)?;
        if let Some(n) = r.main_seq {
            self.fence(repo, n)?;
        }

        let ws_overlay = resolve_overlay_map(&r.overlay, opts.overlay.as_ref());
        let search_overlay = if ws_overlay.is_empty() {
            None
        } else {
            Some(overlay_map_to_search_delta(self.store, &ws_overlay)?)
        };
        let base_sel = match at {
            At::Ws(_) => match r.rev {
                Some(rev) => AtSelector::Rev(rev),
                None => AtSelector::Main(0),
            },
            _ => self.at_selector(repo, at, &r),
        };

        let fetch_cap = offset.saturating_add(eff_limit);
        let raw = wot_search::search_with_options(
            self.store,
            &AclAdapter(&self.cfg.acls),
            c,
            repo,
            &effective_regex,
            &base_sel,
            norm_paths.as_deref(),
            Some(fetch_cap),
            search_overlay.as_ref(),
        )?;
        let mut page_hits: Vec<wot_search::SearchHit> = raw
            .hits
            .into_iter()
            .skip(offset)
            .take(eff_limit)
            .collect();
        let total_hits = raw.total_hits;
        let indexed = raw.used_trigram_index;

        let mut truncated = offset.saturating_add(page_hits.len()) < total_hits;
        let mut truncation_reason: Option<String> = truncated.then(|| "limit".to_owned());

        let mut env = build_v2_envelope_base(
            repo,
            at,
            r.rev,
            "trigram",
            "ok",
            byte_budget,
            truncated,
            truncation_reason.clone(),
            None,
            None,
        );
        env.insert("hits".to_owned(), serde_json::to_value(&page_hits)?);
        env.insert("total_hits".to_owned(), json!(total_hits));
        env.insert("indexed".to_owned(), json!(indexed));

        // Enforce deterministic `byte_budget` without cutting JSON mid-object.
        loop {
            let next_cursor = truncated.then(|| (offset + page_hits.len()).to_string());
            let next_cmd = next_cursor
                .as_ref()
                .map(|cur| format!("wot search {} --cursor {cur}", quote_cmd_hint(pattern)));
            env.insert("truncated".to_owned(), json!(truncated));
            env.insert("truncation_reason".to_owned(), json!(truncation_reason));
            env.insert("next_cursor".to_owned(), json!(next_cursor));
            env.insert("next_cmd".to_owned(), json!(next_cmd));
            env.insert("hits".to_owned(), serde_json::to_value(&page_hits)?);
            finalize_v2_envelope(&mut env);
            let bytes_ret = env
                .get("bytes_returned")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            if bytes_ret <= byte_budget || page_hits.is_empty() {
                break;
            }
            let new_len = if page_hits.len() > 8 {
                page_hits.len() / 2
            } else {
                page_hits.len() - 1
            };
            page_hits.truncate(new_len);
            truncated = true;
            truncation_reason = Some("budget".to_owned());
        }

        Ok(Value::Object(env))
    }

    /// Extended v2 symbols query returning the §7.2 deterministic JSON envelope.
    pub fn symbols_v2(
        &self,
        repo: &str,
        name: &str,
        at: &At,
        opts: &SymbolsV2Options,
        c: &SessionContext,
    ) -> VcsResult<Value> {
        let norm_paths = opts
            .paths
            .as_ref()
            .map(|ps| {
                ps.iter()
                    .map(|p| norm_filter_glob(p))
                    .collect::<VcsResult<Vec<String>>>()
            })
            .transpose()?
            .unwrap_or_default();
        let offset = parse_offset_cursor(opts.cursor.as_deref())?;
        let kind = opts
            .kind
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(wot_derived::SymbolKind::parse_str)
            .transpose()?;
        let role = match opts.role.as_deref().map(str::trim) {
            None | Some("") | Some("all") | Some("ALL") => None,
            Some(other) => Some(wot_derived::SymbolRole::parse_str(other)?),
        };
        let eff_limit = opts.limit.unwrap_or(100).clamp(1, 1000);
        let byte_budget = resolve_v2_byte_budget(opts.byte_budget);

        let r = self.resolve_at(repo, at, c)?;
        if let Some(n) = r.main_seq {
            self.fence(repo, n)?;
        }

        let query_opts = wot_derived::SymbolQueryOptions {
            query: name.to_owned(),
            prefix: opts.prefix,
            kind,
            role,
            paths: norm_paths,
            cursor: opts.cursor.clone(),
            limit: eff_limit,
            include_signatures: true,
        };
        let can_see = |p: &str| self.can_read(c, repo, p);

        let res = if let Some(ref extra_ov) = opts.overlay
            && !extra_ov.is_empty()
        {
            let merged_ov = resolve_overlay_map(&r.overlay, Some(extra_ov));
            let synth_id = "__wot_sparse_overlay__";
            let ov_store =
                SyntheticWsOverlayStore::new(self.store, synth_id, repo, r.rev, &merged_ov)?;
            wot_derived::query_symbols_extended(
                &ov_store,
                repo,
                &AtSelector::Ws(synth_id.to_owned()),
                &query_opts,
                Some(&can_see),
                true,
            )?
        } else {
            let sel = self.at_selector(repo, at, &r);
            wot_derived::query_symbols_extended(
                self.store,
                repo,
                &sel,
                &query_opts,
                Some(&can_see),
                self.read_only,
            )?
        };

        let mut symbols = res.symbols;
        let mut truncated = res.truncated;
        let mut truncation_reason: Option<String> = truncated.then(|| "limit".to_owned());

        let mut env = build_v2_envelope_base(
            repo,
            at,
            r.rev,
            &res.index_tier,
            "ok",
            byte_budget,
            truncated,
            truncation_reason.clone(),
            res.next_cursor.clone(),
            None,
        );

        loop {
            let next_cursor = truncated.then(|| (offset + symbols.len()).to_string());
            let next_cmd = next_cursor.as_ref().map(|cur| {
                if name.is_empty() {
                    format!("wot symbols --cursor {cur}")
                } else {
                    format!("wot symbols {} --cursor {cur}", quote_cmd_hint(name))
                }
            });
            env.insert("truncated".to_owned(), json!(truncated));
            env.insert("truncation_reason".to_owned(), json!(truncation_reason));
            env.insert("next_cursor".to_owned(), json!(next_cursor));
            env.insert("next_cmd".to_owned(), json!(next_cmd));
            env.insert("symbols".to_owned(), serde_json::to_value(&symbols)?);
            finalize_v2_envelope(&mut env);
            let bytes_ret = env
                .get("bytes_returned")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            if bytes_ret <= byte_budget || symbols.is_empty() {
                break;
            }
            let new_len = if symbols.len() > 8 {
                symbols.len() / 2
            } else {
                symbols.len() - 1
            };
            symbols.truncate(new_len);
            truncated = true;
            truncation_reason = Some("budget".to_owned());
        }

        Ok(Value::Object(env))
    }

    /// Ingest compiler-exact `.scip` binary protobuf metadata onto a target revision (mutating op).
    pub fn symbols_ingest(
        &self,
        c: &SessionContext,
        repo: &str,
        at: &At,
        scip_bytes: &[u8],
    ) -> VcsResult<SymbolsIngestReport> {
        if self.read_only {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                "symbols_ingest is forbidden on a read-only engine",
            ));
        }
        self.check_repo(c, repo)?;
        if c.grant.rw_prefixes.is_empty() {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                "read-only session grant cannot ingest SCIP symbols",
            ));
        }
        if scip_bytes.is_empty() {
            return Err(VcsError::invalid(
                "symbols_ingest requires non-empty SCIP protobuf bytes",
            ));
        }

        // Pre-parse and enforce ACL + grant read/write checks on every path BEFORE mutating KV.
        let parsed = wot_derived::parse_scip_protobuf_ext(scip_bytes)
            .map_err(|e| VcsError::invalid(format!("invalid SCIP protobuf payload: {e}")))?;
        let tc = self.tip_config(repo)?;
        for raw_path in parsed.by_path.keys() {
            let norm = norm_path(raw_path)?;
            self.check_read(c, repo, &norm)?;
            self.check_write(c, repo, &norm, &tc.protected)?;
        }

        let r = self.resolve_at(repo, at, c)?;
        let rev_id = r.rev.ok_or_else(|| {
            VcsError::not_found(format!(
                "cannot ingest SCIP symbols into empty revision `{at}`"
            ))
        })?;

        let _g = self.lock();
        let rep = wot_derived::ingest_scip_ext_for_rev(self.store, repo, &rev_id, scip_bytes)?;
        self.audit(
            "symbols_ingested",
            Some(repo),
            c,
            json!({
                "rev_id": rev_id,
                "records_ingested": rep.records_ingested,
                "files_indexed": rep.files_ingested,
            }),
        )?;
        Ok(SymbolsIngestReport {
            repo: repo.to_owned(),
            rev_id,
            records_ingested: rep.records_ingested,
            files_indexed: rep.files_ingested,
        })
    }

    /// Repository architecture map (`wot inspect --map`) returning the §7.2 deterministic JSON envelope.
    pub fn map_v2(
        &self,
        repo: &str,
        at: &At,
        opts: &MapV2Options,
        c: &SessionContext,
    ) -> VcsResult<Value> {
        let norm_paths = opts
            .paths
            .as_ref()
            .map(|ps| {
                ps.iter()
                    .map(|p| norm_filter_glob(p))
                    .collect::<VcsResult<Vec<String>>>()
            })
            .transpose()?
            .unwrap_or_default();
        let depth = opts.depth.unwrap_or(wot_derived::DEFAULT_MAP_DEPTH);
        if depth == 0 || depth > wot_derived::MAX_TRAVERSAL_DEPTH {
            return Err(VcsError::new(
                WireErrorCode::PathInvalid,
                format!(
                    "depth {depth} out of bounds (allowed 1..={})\n  Map depth is capped at {} levels.\nRun: wot inspect --map --depth {}",
                    wot_derived::MAX_TRAVERSAL_DEPTH,
                    wot_derived::MAX_TRAVERSAL_DEPTH,
                    wot_derived::MAX_TRAVERSAL_DEPTH
                ),
            ));
        }
        let detail = opts
            .detail
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(wot_derived::MapDetail::parse_str)
            .transpose()?
            .unwrap_or_default();
        let budget_tokens = opts
            .budget_tokens
            .unwrap_or(wot_derived::DEFAULT_BUDGET_TOKENS)
            .clamp(128, wot_derived::HARD_MAX_BUDGET_TOKENS);
        let byte_budget = resolve_v2_byte_budget(opts.byte_budget);

        let r = self.resolve_at(repo, at, c)?;
        if let Some(n) = r.main_seq {
            self.fence(repo, n)?;
        }

        let compare_tree = match opts.compare.as_deref().filter(|s| !s.is_empty()) {
            Some(cmp_raw) => {
                let cmp_at: At = cmp_raw.parse()?;
                let cmp_res = self.resolve_at(repo, &cmp_at, c)?;
                if let Some(n) = cmp_res.main_seq {
                    self.fence(repo, n)?;
                }
                cmp_res.overlay.base_tree
            }
            None => None,
        };

        let ws_overlay = resolve_overlay_map(&r.overlay, opts.overlay.as_ref());
        let map_opts = wot_derived::RepoMapOptions {
            paths: norm_paths,
            depth,
            detail,
            budget_tokens,
            compare_tree,
            refresh: !self.read_only && opts.refresh,
        };
        let can_see = |p: &str| self.can_read(c, repo, p);
        let mut res = wot_derived::build_repo_map(
            self.store,
            repo,
            r.overlay.base_tree.as_ref(),
            &ws_overlay,
            Some(&can_see),
            self.read_only,
            &map_opts,
        )
        .map_err(map_depth_or_derived_err_for_map)?;

        let mut env = build_v2_envelope_base(
            repo,
            at,
            r.rev,
            &res.index_tier,
            "ok",
            byte_budget,
            res.truncated,
            res.truncation_reason.clone(),
            None,
            None,
        );

        loop {
            let next_cmd = res
                .truncated
                .then(|| "wot inspect --map --detail brief".to_owned());
            env.insert("truncated".to_owned(), json!(res.truncated));
            env.insert("truncation_reason".to_owned(), json!(res.truncation_reason));
            env.insert("next_cmd".to_owned(), json!(next_cmd));
            env.insert("graph_indexed".to_owned(), json!(res.graph_indexed));
            env.insert("total_files".to_owned(), json!(res.total_files));
            env.insert("packages".to_owned(), serde_json::to_value(&res.packages)?);
            env.insert(
                "directories".to_owned(),
                serde_json::to_value(&res.directories)?,
            );
            env.insert("hubs".to_owned(), serde_json::to_value(&res.hubs)?);
            env.insert("owners".to_owned(), serde_json::to_value(&res.owners)?);
            env.insert("checks".to_owned(), serde_json::to_value(&res.checks)?);
            env.insert(
                "compare_diff".to_owned(),
                serde_json::to_value(&res.compare)?,
            );
            env.insert("tokens_approx".to_owned(), json!(res.tokens_approx));
            finalize_v2_envelope(&mut env);

            let bytes_ret = env
                .get("bytes_returned")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            if bytes_ret <= byte_budget {
                break;
            }
            res.truncated = true;
            res.truncation_reason = Some("budget".to_owned());
            if !res.hubs.is_empty() {
                res.hubs.truncate(res.hubs.len() / 2);
            } else if !res.directories.is_empty() {
                res.directories.truncate(res.directories.len() / 2);
            } else if !res.packages.is_empty() {
                res.packages.truncate(res.packages.len() / 2);
            } else if !res.owners.is_empty() {
                res.owners.truncate(res.owners.len() / 2);
            } else if !res.checks.is_empty() {
                res.checks.truncate(res.checks.len() / 2);
            } else {
                break;
            }
        }

        Ok(Value::Object(env))
    }

    /// Blast-radius and shortest-path traversal (`wot inspect --impact`) returning the §7.2 JSON envelope.
    pub fn impact_v2(
        &self,
        repo: &str,
        at: &At,
        opts: &ImpactV2Options,
        c: &SessionContext,
    ) -> VcsResult<Value> {
        let norm_paths: Vec<String> = opts
            .paths
            .iter()
            .map(|p| norm_filter_glob(p))
            .collect::<VcsResult<Vec<String>>>()?;
        if opts.from.is_some() != opts.to.is_some() {
            return Err(VcsError::new(
                WireErrorCode::PathInvalid,
                "both `from` and `to` must be specified for shortest-path impact queries\n  Provide both start and destination targets.\nRun: wot inspect --impact --from <TARGET> --to <TARGET>",
            ));
        }
        let depth = opts.depth.unwrap_or(wot_derived::DEFAULT_IMPACT_DEPTH);
        if depth == 0 || depth > wot_derived::MAX_TRAVERSAL_DEPTH {
            return Err(VcsError::new(
                WireErrorCode::PathInvalid,
                format!(
                    "depth {depth} out of bounds (allowed 1..={})\n  Impact traversal depth is capped at {} hops.\nRun: wot inspect --impact --depth {}",
                    wot_derived::MAX_TRAVERSAL_DEPTH,
                    wot_derived::MAX_TRAVERSAL_DEPTH,
                    wot_derived::MAX_TRAVERSAL_DEPTH
                ),
            ));
        }
        let direction = opts
            .direction
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(wot_derived::ImpactDirection::parse_str)
            .transpose()?
            .unwrap_or_default();
        let max_nodes = opts
            .limit
            .unwrap_or(wot_derived::DEFAULT_MAX_NODES)
            .clamp(1, wot_derived::HARD_MAX_NODES);
        let budget_tokens = opts
            .budget_tokens
            .unwrap_or(wot_derived::DEFAULT_BUDGET_TOKENS)
            .clamp(128, wot_derived::HARD_MAX_BUDGET_TOKENS);
        let byte_budget = resolve_v2_byte_budget(opts.byte_budget);

        let r = self.resolve_at(repo, at, c)?;
        if let Some(n) = r.main_seq {
            self.fence(repo, n)?;
        }

        let ws_overlay = resolve_overlay_map(&r.overlay, opts.overlay.as_ref());

        // Resolve parent tree for default diff targeting without ever mutating `self.store`:
        // - Dirty `@`/workspace with no open change compares `(base_tree + overlay)` against `base_tree`.
        // - `main@seq` (with `seq > 1`) compares against `main@(seq-1)`.
        // - Open changes / revs / workspaces attached to a change compare against first parent's tree.
        let parent_tree = if !ws_overlay.is_empty() && r.change_id.is_none() {
            r.overlay.base_tree
        } else if let Some(seq) = r.main_seq
            && seq > 1
        {
            main_entry(self.store, repo, seq - 1)?.map(|e| e.tree)
        } else if let Some(rev_id) = r.rev {
            self.parent_tree_opt(&self.rev(&rev_id)?)?
        } else {
            None
        };

        let impact_opts = wot_derived::ImpactOptions {
            symbols: opts.symbols.clone(),
            paths: norm_paths,
            from: opts.from.clone(),
            to: opts.to.clone(),
            direction,
            depth,
            max_nodes,
            budget_tokens,
            include_heuristic: opts.include_heuristic,
            cold_index: opts.cold_index,
            deadline_ms: None,
            cursor: opts.cursor.clone(),
            parent_tree,
        };
        let can_see = |p: &str| self.can_read(c, repo, p);
        let mut res = wot_derived::compute_impact(
            self.store,
            repo,
            r.rev.as_ref(),
            r.overlay.base_tree.as_ref(),
            &ws_overlay,
            Some(&can_see),
            self.read_only,
            &impact_opts,
        )
        .map_err(map_depth_or_derived_err_for_impact)?;

        // Fuse ACL-filtered open-change radar warnings for unique visible impacted paths.
        let impacted_paths: Vec<String> = res
            .nodes
            .iter()
            .map(|n| n.path.as_str())
            .filter(|p| !p.is_empty() && self.can_read(c, repo, p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let radar_warnings = if impacted_paths.is_empty() {
            Vec::new()
        } else {
            self.radar(c, repo, &impacted_paths).unwrap_or_default()
        };

        let mut env = build_v2_envelope_base(
            repo,
            at,
            r.rev,
            &res.index_tier,
            "ok",
            byte_budget,
            res.truncated,
            res.truncation_reason.clone(),
            res.next_cursor.clone(),
            None,
        );

        loop {
            let needs_cold_index_hint = (res.truncated
                && !opts.cold_index
                && (!res.graph_indexed || res.truncation_reason.as_deref() == Some("deadline")))
                || (!res.graph_indexed
                    && res.seeds.is_empty()
                    && !opts.cold_index
                    && (!opts.symbols.is_empty() || !opts.paths.is_empty()));
            let next_cmd = if needs_cold_index_hint {
                Some("wot inspect --impact --cold-index".to_owned())
            } else if res.truncated {
                if let Some(ref cur) = res.next_cursor {
                    Some(format!(
                        "wot inspect --impact --depth {} --cursor {cur}",
                        depth.min(2)
                    ))
                } else {
                    Some(format!("wot inspect --impact --depth {}", depth.min(2)))
                }
            } else {
                None
            };
            env.insert("graph_indexed".to_owned(), json!(res.graph_indexed));
            env.insert("truncated".to_owned(), json!(res.truncated));
            env.insert("truncation_reason".to_owned(), json!(res.truncation_reason));
            env.insert("next_cursor".to_owned(), json!(res.next_cursor));
            env.insert("next_cmd".to_owned(), json!(next_cmd));
            env.insert("seeds".to_owned(), serde_json::to_value(&res.seeds)?);
            env.insert("nodes".to_owned(), serde_json::to_value(&res.nodes)?);
            env.insert("edges".to_owned(), serde_json::to_value(&res.edges)?);
            env.insert("paths_found".to_owned(), serde_json::to_value(&res.paths)?);
            env.insert(
                "affected_packages".to_owned(),
                serde_json::to_value(&res.affected_packages)?,
            );
            env.insert(
                "affected_checks".to_owned(),
                serde_json::to_value(&res.affected_checks)?,
            );
            env.insert("owners".to_owned(), serde_json::to_value(&res.affected_owners)?);
            env.insert(
                "radar_warnings".to_owned(),
                serde_json::to_value(&radar_warnings)?,
            );
            env.insert(
                "suppressed_ambiguous_count".to_owned(),
                json!(res.suppressed_ambiguous_count),
            );
            env.insert("hub_dampened".to_owned(), json!(res.hub_dampened_nodes > 0));
            env.insert("hub_dampened_nodes".to_owned(), json!(res.hub_dampened_nodes));
            env.insert("tokens_approx".to_owned(), json!(res.tokens_approx));
            finalize_v2_envelope(&mut env);

            let bytes_ret = env
                .get("bytes_returned")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            if bytes_ret <= byte_budget {
                break;
            }
            res.truncated = true;
            res.truncation_reason = Some("budget".to_owned());
            let min_keep = res.seeds.len().max(1);
            if res.nodes.len() > min_keep {
                let target = (res.nodes.len() / 2).max(min_keep);
                res.nodes.truncate(target);
                let kept = res.nodes.len();
                res.edges.retain(|e| e.from < kept && e.to < kept);
                res.paths
                    .retain(|p| p.node_indices.iter().all(|&ni| ni < kept));
                res.next_cursor = Some(format!("nodes:{kept}"));
            } else if !res.edges.is_empty() {
                res.edges.truncate(res.edges.len() / 2);
            } else {
                break;
            }
        }

        Ok(Value::Object(env))
    }
}

fn resolve_v2_byte_budget(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_V2_BYTE_BUDGET)
        .clamp(1, MAX_V2_BYTE_BUDGET)
}

#[allow(clippy::too_many_arguments)]
fn build_v2_envelope_base(
    repo: &str,
    at: &At,
    rev_id: Option<ObjectId>,
    index_tier: &str,
    radar_status: &str,
    byte_budget: usize,
    truncated: bool,
    truncation_reason: Option<String>,
    next_cursor: Option<String>,
    next_cmd: Option<String>,
) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("schema_version".to_owned(), json!(1u32));
    m.insert("repo".to_owned(), json!(repo));
    m.insert(
        "at".to_owned(),
        json!({
            "selector": at.to_string(),
            "rev_id": rev_id,
        }),
    );
    m.insert("coverage".to_owned(), json!("full"));
    m.insert("unmounted_prefixes".to_owned(), json!([]));
    m.insert("index_tier".to_owned(), json!(index_tier));
    m.insert("radar_status".to_owned(), json!(radar_status));
    m.insert("byte_budget".to_owned(), json!(byte_budget));
    m.insert("bytes_returned".to_owned(), json!(0u64));
    m.insert("truncated".to_owned(), json!(truncated));
    m.insert("truncation_reason".to_owned(), json!(truncation_reason));
    m.insert("next_cursor".to_owned(), json!(next_cursor));
    m.insert("next_cmd".to_owned(), json!(next_cmd));
    m
}

fn finalize_v2_envelope(obj: &mut serde_json::Map<String, Value>) {
    obj.insert("bytes_returned".to_owned(), json!(0u64));
    let mut len = serde_json::to_string(&Value::Object(obj.clone()))
        .map(|s| s.len() as u64)
        .unwrap_or(0);
    for _ in 0..3 {
        obj.insert("bytes_returned".to_owned(), json!(len));
        let next = serde_json::to_string(&Value::Object(obj.clone()))
            .map(|s| s.len() as u64)
            .unwrap_or(len);
        if next == len {
            break;
        }
        len = next;
    }
}

fn parse_offset_cursor(cursor: Option<&str>) -> VcsResult<usize> {
    match cursor.map(str::trim) {
        None | Some("") => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| VcsError::invalid(format!("invalid pagination cursor `{raw}`"))),
    }
}

fn quote_cmd_hint(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':'))
        && !s.is_empty()
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn map_depth_or_derived_err_for_map(err: wot_derived::DerivedError) -> VcsError {
    match err {
        wot_derived::DerivedError::LimitExceeded(msg) => VcsError::new(
            WireErrorCode::PathInvalid,
            format!(
                "{msg}\n  Map depth is capped at {} levels.\nRun: wot inspect --map --depth {}",
                wot_derived::MAX_TRAVERSAL_DEPTH,
                wot_derived::MAX_TRAVERSAL_DEPTH
            ),
        ),
        other => VcsError::from(other),
    }
}

fn map_depth_or_derived_err_for_impact(err: wot_derived::DerivedError) -> VcsError {
    match err {
        wot_derived::DerivedError::LimitExceeded(msg) => VcsError::new(
            WireErrorCode::PathInvalid,
            format!(
                "{msg}\n  Impact traversal depth is capped at {} hops.\nRun: wot inspect --impact --depth {}",
                wot_derived::MAX_TRAVERSAL_DEPTH,
                wot_derived::MAX_TRAVERSAL_DEPTH
            ),
        ),
        other => VcsError::from(other),
    }
}

fn resolve_overlay_map(
    ro: &ReadOnlyOverlay,
    extra: Option<&BTreeMap<String, Option<wot_derived::WsOverlayFile>>>,
) -> BTreeMap<String, Option<wot_derived::WsOverlayFile>> {
    let mut out = BTreeMap::new();
    for (path, entry_opt) in &ro.entries {
        let converted = entry_opt.as_ref().map(|entry| match &entry.payload {
            OverlayPayload::StoredBlob { id, .. } => wot_derived::WsOverlayFile::Blob {
                kind: entry.kind,
                blob_id: *id,
            },
            OverlayPayload::InlineBytes(bytes) => wot_derived::WsOverlayFile::Inline {
                kind: entry.kind,
                bytes: bytes.clone(),
            },
        });
        out.insert(path.clone(), converted);
    }
    if let Some(ext) = extra {
        for (path, entry_opt) in ext {
            out.insert(path.clone(), entry_opt.clone());
        }
    }
    out
}

fn overlay_map_to_search_delta(
    store: &dyn StoreBackend,
    overlay: &BTreeMap<String, Option<wot_derived::WsOverlayFile>>,
) -> VcsResult<wot_search::OverlayDelta> {
    let mut delta = wot_search::OverlayDelta::new();
    for (path, entry_opt) in overlay {
        match entry_opt {
            None => {
                delta.remove(path.clone());
            }
            Some(wot_derived::WsOverlayFile::Blob { blob_id, .. }) => {
                if store.is_purged(blob_id)? {
                    delta.remove(path.clone());
                } else {
                    delta.upsert_blob(store, path.clone(), *blob_id)?;
                }
            }
            Some(wot_derived::WsOverlayFile::Inline { bytes, .. }) => {
                delta.upsert_bytes(path.clone(), bytes);
            }
        }
    }
    Ok(delta)
}

fn parse_inline_overlay_arg(
    args: &Value,
) -> VcsResult<Option<BTreeMap<String, Option<wot_derived::WsOverlayFile>>>> {
    let Some(raw) = args.get("overlay") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let mut out = BTreeMap::new();
    match raw {
        Value::Object(map) => {
            for (raw_path, val) in map {
                let path = norm_path(raw_path)?;
                out.insert(path, parse_overlay_value(val)?);
            }
        }
        Value::Array(items) => {
            for item in items {
                let raw_path = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| VcsError::invalid("overlay array item missing `path`"))?;
                let path = norm_path(raw_path)?;
                out.insert(path, parse_overlay_value(item)?);
            }
        }
        _ => {
            return Err(VcsError::invalid(
                "`overlay` must be a JSON object or array",
            ));
        }
    }
    Ok(Some(out))
}

fn parse_overlay_value(val: &Value) -> VcsResult<Option<wot_derived::WsOverlayFile>> {
    match val {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(wot_derived::WsOverlayFile::Inline {
            kind: EntryKind::File,
            bytes: text.as_bytes().to_vec(),
        })),
        Value::Object(obj) => {
            if obj.get("deleted").and_then(Value::as_bool) == Some(true) {
                return Ok(None);
            }
            let kind = if obj.get("executable").and_then(Value::as_bool) == Some(true) {
                EntryKind::Exec
            } else {
                EntryKind::File
            };
            if let Some(b64) = obj.get("content_b64").and_then(Value::as_str) {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|_| VcsError::invalid("invalid base64 in overlay `content_b64`"))?;
                return Ok(Some(wot_derived::WsOverlayFile::Inline { kind, bytes }));
            }
            if let Some(text) = obj
                .get("content")
                .or_else(|| obj.get("text"))
                .and_then(Value::as_str)
            {
                return Ok(Some(wot_derived::WsOverlayFile::Inline {
                    kind,
                    bytes: text.as_bytes().to_vec(),
                }));
            }
            if let Some(bid_val) = obj.get("blob_id") {
                let blob_id: ObjectId = serde_json::from_value(bid_val.clone())?;
                return Ok(Some(wot_derived::WsOverlayFile::Blob { kind, blob_id }));
            }
            Err(VcsError::invalid(
                "overlay entry requires `deleted: true`, `content`, `content_b64`, or `blob_id`",
            ))
        }
        _ => Err(VcsError::invalid(
            "overlay entry must be null, string, or object",
        )),
    }
}

// ─────────────────────────────── write helpers ───────────────────────────────

pub(crate) fn norm_path(path: &str) -> VcsResult<String> {
    Ok(validate_strict_api_path(path, false)?)
}

fn norm_dir_path(dir: &str) -> VcsResult<String> {
    Ok(validate_strict_api_path(dir, true)?)
}

fn norm_filter_path(path: &str) -> VcsResult<String> {
    if path.is_empty() || path == "/" {
        return Ok(String::new());
    }
    let trimmed = if path.len() > 1 && path.ends_with('/') {
        &path[..path.len() - 1]
    } else {
        path
    };
    Ok(validate_strict_api_path(trimmed, false)?)
}

/// Validate a repository-relative filter glob or literal prefix (`search.paths`), keeping strict
/// rejection of leading `/`, `\`, Windows drive prefixes, NUL/control characters, `.` / `..`
/// traversal segments, `.git`/`.wot-ws` sentinels, and malformed `globset` syntax (`PathInvalid`).
pub fn norm_filter_glob(pattern: &str) -> VcsResult<String> {
    if pattern.contains('\0')
        || pattern
            .chars()
            .any(|ch| (ch as u32) < 0x20 || ch == '\x7f')
    {
        return Err(VcsError::invalid(
            "control characters and NUL bytes are forbidden in path filters",
        ));
    }
    let bytes = pattern.as_bytes();
    if pattern.starts_with('/')
        || pattern.contains('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    {
        return Err(VcsError::invalid(format!(
            "invalid path filter `{pattern}`: leading `/`, backslashes, and drive prefixes are forbidden"
        )));
    }
    if pattern.is_empty() {
        return Ok(String::new());
    }
    let trimmed = if pattern.len() > 1 && pattern.ends_with('/') {
        &pattern[..pattern.len() - 1]
    } else {
        pattern
    };
    if trimmed.is_empty() || trimmed.ends_with('/') || trimmed.contains("//") {
        return Err(VcsError::invalid(format!(
            "invalid path filter `{pattern}`: empty path segments are forbidden"
        )));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(VcsError::invalid(format!(
                "invalid path filter `{pattern}`: `.` and `..` segments are forbidden"
            )));
        }
        if seg
            .split(['{', '}', ','])
            .any(|sub| sub == ".." || sub == ".")
        {
            return Err(VcsError::invalid(format!(
                "invalid path filter `{pattern}`: `.` and `..` traversal in brace groups is forbidden"
            )));
        }
        if is_forbidden_git_component(seg) || is_forbidden_wot_ws_component(seg) {
            return Err(VcsError::invalid(format!(
                "invalid path filter `{pattern}`: forbidden sentinel component `{seg}`"
            )));
        }
    }
    let _ = Glob::new(trimmed)
        .and_then(|_| GlobBuilder::new(trimmed).literal_separator(true).build())
        .map_err(|e| VcsError::invalid(format!("invalid path filter glob `{pattern}`: {e}")))?;
    Ok(trimmed.to_owned())
}

fn count_overlapping(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > hay.len() {
        return 0;
    }
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

fn provenance_for(c: &SessionContext, mut p: Provenance) -> Provenance {
    if p.session_id.is_none()
        && let Some(v) = c.via.iter().rev().find(|v| v.kind == PrincipalKind::AgentSession)
    {
        p.session_id = Some(v.id.clone());
    }
    p
}

fn caller_co_author(c: &SessionContext, role: &str) -> CoAuthor {
    match c.via.iter().rev().find(|v| v.kind == PrincipalKind::AgentSession) {
        Some(v) => CoAuthor {
            kind: PrincipalKind::AgentSession,
            id: v.id.clone(),
            role: Some(role.to_owned()),
        },
        None => CoAuthor {
            kind: PrincipalKind::User,
            id: c.user_id.clone(),
            role: Some(role.to_owned()),
        },
    }
}

fn push_co_author(list: &mut Vec<CoAuthor>, a: CoAuthor) {
    if !list.iter().any(|x| x.kind == a.kind && x.id == a.id) {
        list.push(a);
    }
}

fn mutable_status(meta: &ChangeMeta, cid: &ChangeId) -> VcsResult<()> {
    let short = &cid.to_k_to_z()[..8];
    match meta.status {
        ChangeStatus::Open | ChangeStatus::WaitingOnParent => Ok(()),
        ChangeStatus::Landing => Err(VcsError::new(
            WireErrorCode::CasMismatch,
            format!("change {short} is landing; cancel the submission before amending it"),
        )),
        ChangeStatus::Landed => Err(VcsError::new(
            WireErrorCode::CasMismatch,
            format!("change {short} already landed; start a new change with `wot start`"),
        )),
        ChangeStatus::Dropped => Err(VcsError::new(
            WireErrorCode::CasMismatch,
            format!("change {short} was dropped; run `wot undo` to restore it"),
        )),
    }
}

impl WotVcsEngine<'_> {
    /// Stage engine-verified `write_bytes` content for a later `commit` by the **same** session.
    pub fn stage_upload(&self, c: &SessionContext, data: &[u8]) -> VcsResult<UploadTicket> {
        self.ensure_active(c)?;
        if data.len() as u64 > self.cfg.max_blob_bytes {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                format!("file is {} bytes; the limit is {}", data.len(), self.cfg.max_blob_bytes),
            ));
        }
        let (blob_id, size) = write_blob_bytes(self.store, data)?;
        let nonce: [u8; 16] = rand::random();
        let upload_id = upload_lease_id(&principal_of(c), &nonce);
        let expires_ns = self.now().saturating_add(
            i64::try_from(self.cfg.upload_lease_secs).unwrap_or(600).saturating_mul(1_000_000_000),
        );
        put_upload_lease(self.store, &upload_id, &blob_id, expires_ns)?;
        Ok(UploadTicket {
            upload_id,
            blob_id,
            size,
            expires_ns,
        })
    }

    pub(crate) fn ensure_change_writer(&self, c: &SessionContext, meta: &ChangeMeta, tip_rev: &RevisionObject, cid: &ChangeId) -> VcsResult<()> {
        if c.user_id == meta.owner_user_id {
            return Ok(());
        }
        let last_session = c
            .via
            .iter()
            .rev()
            .find(|v| v.kind == PrincipalKind::AgentSession)
            .map(|v| v.id.as_str());
        let handed = tip_rev.co_authors.iter().any(|a| {
            a.role.as_deref() == Some("handoff_to")
                && ((a.kind == PrincipalKind::User && a.id == c.user_id)
                    || (a.kind == PrincipalKind::AgentSession && Some(a.id.as_str()) == last_session))
        });
        if handed {
            return Ok(());
        }
        Err(VcsError::new(
            WireErrorCode::AclDenied,
            format!(
                "change {} belongs to {}; ask them to `wot handoff` it to you",
                &cid.to_k_to_z()[..8],
                meta.owner_user_id
            ),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_rev(
        &self,
        tree: ObjectId,
        parents: Vec<ObjectId>,
        cid: ChangeId,
        description: String,
        by: ByChain,
        provenance: Provenance,
        predecessors: Vec<ObjectId>,
        co_authors: Vec<CoAuthor>,
        author_ns: Option<i64>,
    ) -> VcsResult<RevisionObject> {
        let parent_tree = match parents.first() {
            Some(p) => self.rev(p)?.tree,
            None => self.empty_tree()?,
        };
        let changed = compute_changed_entries(self.store, parent_tree, tree)?;
        let now = self.now();
        let rev = RevisionObject {
            tree,
            parents,
            changed,
            change_id: cid,
            description,
            by,
            provenance,
            timestamps: Timestamps {
                author_ns: author_ns.unwrap_or(now),
                author_tz_min: 0,
                commit_ns: now,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors,
            predecessors,
            git_author: None,
        };
        rev.validate()?;
        Ok(rev)
    }

    /// Store `rev`, CAS `change/<id>` and stage `change_meta` (with the rev cap) into `txn`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_change_rev(
        &self,
        txn: &mut RefTxn<'_>,
        repo: &str,
        cid: &ChangeId,
        meta: &mut ChangeMeta,
        expected_tip: Option<ObjectId>,
        rev: &RevisionObject,
        who: &str,
        reason: &str,
    ) -> VcsResult<ObjectId> {
        let rev_id = self.store.put_model_object(&WotObject::Revision(rev.clone()))?;
        let ref_name = change_ref_name(cid);
        if let (Some(h), Some(exp)) = (txn.head(repo, &ref_name)?, expected_tip)
            && h.head != exp
        {
            return Err(VcsError::new(
                WireErrorCode::CasMismatch,
                format!("change moved: expected {exp}, it is now at {}; re-read and retry", h.head),
            ));
        }
        txn.advance(repo, &ref_name, rev_id, who, self.now(), reason)?;
        meta.revisions.push(rev_id);
        prune_revisions(meta, self.cfg.open_change_rev_cap);
        stage_change_meta(&mut txn.batch, repo, cid, meta)?;
        Ok(rev_id)
    }

    pub(crate) fn commit_txn(&self, mut txn: RefTxn<'_>) -> VcsResult<Vec<crate::traits::RefLogRow>> {
        let batch = std::mem::take(&mut txn.batch);
        self.committer.commit(self.store, batch)?;
        Ok(txn.rows)
    }

    fn change_write(&self, c: &SessionContext, repo: &str, cid: &ChangeId, rev_id: ObjectId, rev: &RevisionObject, preserved: bool) -> ChangeWrite {
        ChangeWrite {
            change_id: cid_str(cid),
            change_prefix: self.prefix_of(repo, cid),
            rev_id,
            tree_id: rev.tree,
            changed: self.changed_views(c, repo, &rev.changed),
            conflicts: conflict_paths(&rev.changed),
            approvals_preserved: preserved,
        }
    }

    fn apply_edit(&self, c: &SessionContext, repo: &str, protected: &ProtectedPathMatcher, ed: &mut TreeEditor<'_>, edit: &Edit) -> VcsResult<()> {
        match edit {
            Edit::WriteBytes { path, content, executable } => {
                let norm = norm_path(path)?;
                self.check_write(c, repo, &norm, protected)?;
                let (blob, size) = match content {
                    Content::Bytes(b) => {
                        if b.len() as u64 > self.cfg.max_blob_bytes {
                            return Err(VcsError::new(
                                WireErrorCode::SizeLimitExceeded,
                                format!("`{norm}` is {} bytes; the limit is {}", b.len(), self.cfg.max_blob_bytes),
                            ));
                        }
                        write_blob_bytes(self.store, b)?
                    }
                    Content::Upload(id) => {
                        let blob = take_upload_lease(self.store, id, &principal_of(c), self.now())?;
                        let WotObject::Blob(b) = self.store.get_model_object(&blob)? else {
                            return Err(VcsError::new(WireErrorCode::LeaseRejected, "upload is not a blob"));
                        };
                        (blob, b.total_size())
                    }
                };
                let existing = ed.get(&norm)?;
                if matches!(existing, Some(Found::Dir)) {
                    return Err(VcsError::invalid(format!("`{norm}` is a directory")));
                }
                let kind = match (executable, &existing) {
                    (Some(true), _) => EntryKind::Exec,
                    (Some(false), _) => EntryKind::File,
                    (None, Some(Found::Leaf(e))) if e.kind == EntryKind::Exec => EntryKind::Exec,
                    _ => EntryKind::File,
                };
                ed.set(&norm, TreeEntry { name: Vec::new(), kind, id: EntryId::Wot(blob), size })
            }
            Edit::Chmod { path, executable } => {
                let norm = norm_path(path)?;
                self.check_write(c, repo, &norm, protected)?;
                match ed.get(&norm)? {
                    Some(Found::Leaf(mut e)) if matches!(e.kind, EntryKind::File | EntryKind::Exec) => {
                        e.kind = if *executable { EntryKind::Exec } else { EntryKind::File };
                        ed.set(&norm, e)
                    }
                    Some(_) => Err(VcsError::invalid(format!("`{norm}` is not a regular file"))),
                    None => Err(VcsError::not_found(format!("`{norm}` does not exist"))),
                }
            }
            Edit::Delete { path } => {
                let norm = norm_path(path)?;
                self.check_write(c, repo, &norm, protected)?;
                let slot = ed
                    .remove(&norm)?
                    .ok_or_else(|| VcsError::not_found(format!("`{norm}` does not exist")))?;
                let mut leaves = Vec::new();
                TreeEditor::slot_leaves(self.store, &slot, &norm, &mut leaves)?;
                for p in leaves {
                    self.check_write(c, repo, &p, protected)?;
                }
                Ok(())
            }
            Edit::Rename { old_path, new_path } => {
                let old = norm_path(old_path)?;
                let new = norm_path(new_path)?;
                self.check_write(c, repo, &old, protected)?;
                self.check_write(c, repo, &new, protected)?;
                if new == old || new.starts_with(&format!("{old}/")) {
                    return Err(VcsError::invalid(format!("cannot move `{old}` into itself")));
                }
                let slot = ed
                    .remove(&old)?
                    .ok_or_else(|| VcsError::not_found(format!("`{old}` does not exist")))?;
                let mut leaves = Vec::new();
                TreeEditor::slot_leaves(self.store, &slot, &old, &mut leaves)?;
                for p in leaves {
                    self.check_write(c, repo, &p, protected)?;
                    let moved = format!("{new}{}", &p[old.len()..]);
                    self.check_write(c, repo, &moved, protected)?;
                }
                ed.insert_slot(&new, slot)
            }
            Edit::ReplaceExact { path, old_text, new_text } => {
                let norm = norm_path(path)?;
                self.check_write(c, repo, &norm, protected)?;
                if old_text.is_empty() {
                    return Err(VcsError::invalid("replace_exact needs a non-empty old_text"));
                }
                let Some(Found::Leaf(e)) = ed.get(&norm)? else {
                    return Err(VcsError::not_found(format!("`{norm}` does not exist")));
                };
                if !matches!(e.kind, EntryKind::File | EntryKind::Exec) {
                    return Err(VcsError::invalid(format!("`{norm}` is not a regular file")));
                }
                let bytes = read_blob_bytes(self.store, &entry_oid(&e).unwrap_or(ObjectId::ZERO))?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| VcsError::invalid(format!("`{norm}` is not UTF-8 text")))?;
                match count_overlapping(text.as_bytes(), old_text.as_bytes()) {
                    0 => Err(VcsError::new(
                        WireErrorCode::ExactMatchMissing,
                        format!("old_text was not found in `{norm}`; re-read the file and retry"),
                    )),
                    1 => {
                        let updated = text.replacen(old_text.as_str(), new_text, 1);
                        let (id, size) = write_blob_bytes(self.store, updated.as_bytes())?;
                        ed.set(&norm, TreeEntry { name: Vec::new(), kind: e.kind, id: EntryId::Wot(id), size })
                    }
                    n => Err(VcsError::new(
                        WireErrorCode::ExactMatchAmbiguous,
                        format!("old_text occurs {n} times in `{norm}`; include more surrounding text"),
                    )),
                }
            }
        }
    }

    /// Atomic multi-file `commit` (§7): all edits apply together or not at all.
    pub fn commit(&self, c: &SessionContext, req: &CommitRequest) -> VcsResult<ChangeWrite> {
        let repo = req.repo.as_str();
        self.check_repo(c, repo)?;
        if req.edits.is_empty() {
            return Err(VcsError::invalid("commit needs at least one edit"));
        }
        if req.edits.len() > self.cfg.max_tree_entries {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                format!("edit count {} exceeds max_tree_entries {}", req.edits.len(), self.cfg.max_tree_entries),
            ));
        }
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let existing = match req.change_id {
            Some(cid) => read_change_meta(self.store, repo, &cid)?.map(|m| (cid, m)),
            None => None,
        };
        let (cid, mut meta, parents, base_tree, predecessors, co_authors, prev_desc, expected_tip) =
            if let Some((cid, meta)) = existing {
                mutable_status(&meta, &cid)?;
                let tip = meta.tip().ok_or_else(|| VcsError::not_found("change has no revisions"))?;
                let tip_rev = self.rev(&tip)?;
                self.ensure_change_writer(c, &meta, &tip_rev, &cid)?;
                if let Some(exp) = req.expected_change_rev
                    && exp != tip
                {
                    return Err(VcsError::new(
                        WireErrorCode::CasMismatch,
                        format!("change moved: expected {exp}, it is now at {tip}; re-read and retry"),
                    ));
                }
                if let Some(b) = req.base_rev {
                    let matches_parent = if b == ObjectId::ZERO {
                        tip_rev.parents.is_empty()
                    } else {
                        tip_rev.parents.first() == Some(&b)
                    };
                    if b != tip && !matches_parent {
                        return Err(VcsError::new(
                            WireErrorCode::CasMismatch,
                            format!("base {b} is neither the change tip nor its parent; re-read and retry"),
                        ));
                    }
                }
                let desc = tip_rev.description.clone();
                (cid, meta, tip_rev.parents.clone(), tip_rev.tree, vec![tip], tip_rev.co_authors.clone(), desc, Some(tip))
            } else {
                let cid = req.change_id.unwrap_or_else(ChangeId::new_v7);
                let base = match req.base_rev {
                    None => tc.tip.as_ref().map(|(_, e)| e.revision),
                    Some(z) if z == ObjectId::ZERO => None,
                    Some(b) => Some(b),
                };
                let (parents, base_tree) = match base {
                    Some(b) => {
                        let brev = self.rev(&b)?;
                        self.ensure_not_foreign_rev(repo, &b, &brev)?;
                        (vec![b], brev.tree)
                    }
                    None => (Vec::new(), self.empty_tree()?),
                };
                let meta = ChangeMeta {
                    revisions: Vec::new(),
                    description: req.description.clone(),
                    owner_user_id: c.user_id.clone(),
                    owner_via: c.via.clone(),
                    approvals: Vec::new(),
                    split_parent: None,
                    status: ChangeStatus::Open,
                    imported_from: None,
                };
                (cid, meta, parents, base_tree, Vec::new(), Vec::new(), String::new(), None)
            };

        let mut ed = TreeEditor::new(self.store, &base_tree)?;
        for edit in &req.edits {
            self.apply_edit(c, repo, &tc.protected, &mut ed, edit)?;
        }
        let tree = ed.write()?;
        if self.cfg.max_tree_entries < wot_model::MAX_TREE_ENTRIES {
            let mut count = 0usize;
            walk_leaves(self.store, &tree, "", &mut |_, _| {
                count += 1;
                Ok(count <= self.cfg.max_tree_entries)
            })?;
            if count > self.cfg.max_tree_entries {
                return Err(VcsError::new(
                    WireErrorCode::SizeLimitExceeded,
                    format!("tree entries exceed max_tree_entries ({})", self.cfg.max_tree_entries),
                ));
            }
        }
        let description = if req.description.is_empty() { prev_desc.clone() } else { req.description.clone() };
        if let Some(tip) = expected_tip
            && tree == base_tree
            && description == prev_desc
        {
            let rev = self.rev(&tip)?;
            return Ok(self.change_write(c, repo, &cid, tip, &rev, true));
        }
        let rev = self.build_rev(
            tree,
            parents,
            cid,
            description.clone(),
            c.to_by_chain(),
            provenance_for(c, req.provenance.clone()),
            predecessors,
            co_authors,
            None,
        )?;
        meta.description = description;
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, &cid, &mut meta, expected_tip, &rev, &principal_of(c), "commit")?;
        self.commit_txn(txn)?;
        self.audit("commit", Some(repo), c, json!({"change_id": cid_str(&cid), "rev": rev_id}))?;
        Ok(self.change_write(c, repo, &cid, rev_id, &rev, false))
    }

    /// `change_create(repo, ws_id, description, base?)`: an empty change on `base` (default `main@tip`).
    pub fn change_create(&self, c: &SessionContext, repo: &str, ws_id: &str, description: &str, base: Option<&At>) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let r = self.resolve_at_mut(repo, base.unwrap_or(&At::MainTip), c)?;
        let cid = ChangeId::new_v7();
        let rev = self.build_rev(
            r.tree,
            r.rev.into_iter().collect(),
            cid,
            description.to_owned(),
            c.to_by_chain(),
            provenance_for(c, Provenance::default()),
            Vec::new(),
            Vec::new(),
            None,
        )?;
        let mut meta = ChangeMeta {
            revisions: Vec::new(),
            description: description.to_owned(),
            owner_user_id: c.user_id.clone(),
            owner_via: c.via.clone(),
            approvals: Vec::new(),
            split_parent: None,
            status: ChangeStatus::Open,
            imported_from: None,
        };
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, &cid, &mut meta, None, &rev, &principal_of(c), "change_create")?;
        if !ws_id.is_empty() {
            self.stage_ws_change(&mut txn, repo, ws_id, &cid)?;
        }
        self.commit_txn(txn)?;
        self.audit("change_create", Some(repo), c, json!({"change_id": cid_str(&cid)}))?;
        Ok(self.change_write(c, repo, &cid, rev_id, &rev, false))
    }

    /// Point `ws_rec.current_change_id` (key 2) at `cid` when the workspace exists.
    fn stage_ws_change(&self, txn: &mut RefTxn<'_>, repo: &str, ws_id: &str, cid: &ChangeId) -> VcsResult<()> {
        let key = wot_store::fjall_kv::ws_rec_key(ws_id);
        let Some(raw) = self.store.kv_get(KvPartition::WsRec, &key)? else {
            return Ok(());
        };
        let v = wot_model::CborValue::decode(&raw)?;
        let wot_model::CborValue::Map(mut entries) = v else {
            return Err(VcsError::invalid("ws_rec is not a map"));
        };
        let repo_ok = entries.iter().any(|(k, val)| {
            k.as_u64().ok() == Some(0) && *val == wot_model::CborValue::text(repo)
        });
        if !repo_ok {
            return Err(VcsError::not_found(format!("workspace `{ws_id}` belongs to another repository")));
        }
        let mut updated = false;
        for (k, val) in &mut entries {
            if k.as_u64().ok() == Some(2) {
                *val = wot_model::CborValue::bytes(cid.as_bytes().to_vec());
                updated = true;
            }
        }
        if !updated {
            entries.push((
                wot_model::CborValue::uint(2),
                wot_model::CborValue::bytes(cid.as_bytes().to_vec()),
            ));
            entries.sort_by_key(|(k, _)| k.as_u64().unwrap_or(u64::MAX));
        }
        txn.batch.put(KvPartition::WsRec, key, wot_model::CborValue::Map(entries).encode()?);
        Ok(())
    }

    /// `change_amend(repo, ws_id, change_id, expected_rev)`: snapshot the workspace into the change.
    pub fn change_amend(&self, c: &SessionContext, repo: &str, ws_id: &str, cid: &ChangeId, expected_rev: &ObjectId) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        if *expected_rev != tip {
            return Err(VcsError::new(
                WireErrorCode::CasMismatch,
                format!("change moved: expected {expected_rev}, it is now at {tip}"),
            ));
        }
        let ws = self.resolve_ws_mut(repo, ws_id)?;
        let delta = compute_changed_entries(self.store, tip_rev.tree, ws.tree)?;
        self.check_changed_writable(c, repo, &delta, &tc.protected)?;
        if delta.is_empty() {
            return Ok(self.change_write(c, repo, cid, tip, &tip_rev, true));
        }
        let rev = self.build_rev(
            ws.tree,
            tip_rev.parents.clone(),
            *cid,
            tip_rev.description.clone(),
            c.to_by_chain(),
            provenance_for(c, Provenance::default()),
            vec![tip],
            tip_rev.co_authors.clone(),
            None,
        )?;
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &principal_of(c), "change_amend")?;
        self.commit_txn(txn)?;
        Ok(self.change_write(c, repo, cid, rev_id, &rev, false))
    }

    fn seq_of(&self, repo: &str, rev: &ObjectId) -> VcsResult<Option<u64>> {
        Ok(crate::traits::main_entries_since(self.store, repo, 0)?
            .into_iter()
            .find(|(_, e)| &e.revision == rev)
            .map(|(s, _)| s))
    }

    /// Normalized diff identity (`patch_id`, §9.2): paths, ops and changed line content only, so a
    /// clean rebase onto a moved base keeps the same id.
    pub fn patch_id(&self, parent_tree: &ObjectId, tree: &ObjectId) -> VcsResult<ObjectId> {
        patch_id_in(self.store, parent_tree, tree)
    }
}

pub(crate) fn patch_id_in(store: &dyn StoreBackend, parent_tree: &ObjectId, tree: &ObjectId) -> VcsResult<ObjectId> {
    let changed = compute_changed_entries(store, *parent_tree, *tree)?;
    let mut h = blake3::Hasher::new();
    for e in &changed {
        h.update(&e.path);
        h.update(&[0, e.op.to_u8()]);
        if let Some(op) = &e.old_path {
            h.update(op);
        }
        h.update(&[0, e.new_kind.map_or(255, EntryKind::to_u8)]);
        let path = utf8(&e.path);
        let old_path = e.old_path.as_deref().map_or_else(|| path.clone(), utf8);
        let blob_at_in = |tid: &ObjectId, p: &str| -> VcsResult<Option<Vec<u8>>> {
            let comps = split_path(p)?;
            match lookup_entry(store, tid, &comps)? {
                Some(ent) if matches!(ent.kind, EntryKind::File | EntryKind::Exec | EntryKind::Symlink) => {
                    match entry_oid(&ent) {
                        Some(id) => Ok(Some(read_blob_bytes(store, &id)?)),
                        None => Ok(None),
                    }
                }
                _ => Ok(None),
            }
        };
        let old = blob_at_in(parent_tree, &old_path)?.unwrap_or_default();
        let new = if e.op == ChangedOp::Del {
            Vec::new()
        } else {
            blob_at_in(tree, &path)?.unwrap_or_default()
        };
        match (std::str::from_utf8(&old), std::str::from_utf8(&new)) {
            (Ok(o), Ok(n)) if !o.contains('\0') && !n.contains('\0') => {
                let diff = similar::TextDiff::from_lines(o, n);
                for ch in diff.iter_all_changes() {
                    match ch.tag() {
                        similar::ChangeTag::Equal => {}
                        similar::ChangeTag::Delete => {
                            h.update(b"-");
                            h.update(ch.value().as_bytes());
                        }
                        similar::ChangeTag::Insert => {
                            h.update(b"+");
                            h.update(ch.value().as_bytes());
                        }
                    }
                }
            }
            _ => {
                h.update(blake3::hash(&new).as_bytes());
            }
        }
        h.update(&[0xff]);
    }
    Ok(ObjectId::from_bytes(*h.finalize().as_bytes()))
}

impl WotVcsEngine<'_> {

    pub(crate) fn merge_context(&self, repo: &str, base: Option<&ObjectId>, cid: &ChangeId, onto: &ObjectId) -> VcsResult<MergeContext> {
        let onto_seq = self.seq_of(repo, onto)?;
        Ok(MergeContext {
            base: SideOrigin {
                change_id: None,
                main_seq: match base {
                    Some(b) => self.seq_of(repo, b)?,
                    None => None,
                },
            },
            rebased: SideOrigin {
                change_id: Some(*cid),
                main_seq: None,
            },
            onto: SideOrigin {
                change_id: if onto_seq.is_none() { Some(self.rev(onto)?.change_id) } else { None },
                main_seq: onto_seq,
            },
        })
    }

    /// Rebase a change tip onto `onto` (3-way, predecessors-aware) without writing refs.
    /// Returns `(new_rev, clean, approvals_preserved)`.
    pub(crate) fn rebase_rev(&self, repo: &str, cid: &ChangeId, tip: &ObjectId, tip_rev: &RevisionObject, onto: &ObjectId, protected: &ProtectedPathMatcher) -> VcsResult<(RevisionObject, bool, bool)> {
        let old_base = tip_rev.parents.first().copied();
        let base_spec = match old_base {
            Some(b) => MergeBaseSpec::Revision(b),
            None => MergeBaseSpec::Tree(self.empty_tree()?),
        };
        let ctx = self.merge_context(repo, old_base.as_ref(), cid, onto)?;
        let merged = three_way_merge_trees(self.store, base_spec, RevisionOrTree::Revision(*tip), RevisionOrTree::Revision(*onto), ctx)?;
        let rev = self.build_rev(
            merged.root_tree_id,
            vec![*onto],
            *cid,
            tip_rev.description.clone(),
            tip_rev.by.clone(),
            tip_rev.provenance.clone(),
            vec![*tip],
            tip_rev.co_authors.clone(),
            Some(tip_rev.timestamps.author_ns),
        )?;
        wot_model::verify_attribution(&rev.by, &tip_rev.by, &[&tip_rev.by])?;
        let clean = merged.is_clean();
        let protected_touched = changed_paths(&rev.changed).iter().any(|p| protected.is_protected(p))
            || changed_paths(&tip_rev.changed).iter().any(|p| protected.is_protected(p));
        let preserved = clean && !protected_touched && {
            let old_parent_tree = self.parent_tree(tip_rev)?;
            let onto_tree = self.rev(onto)?.tree;
            self.patch_id(&old_parent_tree, &tip_rev.tree)? == self.patch_id(&onto_tree, &rev.tree)?
        };
        Ok((rev, clean, preserved))
    }

    /// `move_change(repo, change_id, onto_rev)` (§9.2, §22.2 item 1). Earlier approvals survive only
    /// a conflict-free move with an unchanged normalized `patch_id` and no protected-file edits.
    pub fn move_change(&self, c: &SessionContext, repo: &str, cid: &ChangeId, onto: &ObjectId) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        self.move_change_locked(c, repo, cid, onto, "move")
    }

    pub(crate) fn move_change_locked(&self, c: &SessionContext, repo: &str, cid: &ChangeId, onto: &ObjectId, reason: &str) -> VcsResult<ChangeWrite> {
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        if tip_rev.parents.first() == Some(onto) {
            return Ok(self.change_write(c, repo, cid, tip, &tip_rev, true));
        }
        let onto_rev = self.rev(onto)?;
        if !self.rev_in_repo(repo, onto, &onto_rev)? {
            return Err(VcsError::not_found(format!("revision {onto} is not in `{repo}`")));
        }
        let (rev, _clean, preserved) = self.rebase_rev(repo, cid, &tip, &tip_rev, onto, &tc.protected)?;
        self.check_changed_writable(c, repo, &rev.changed, &tc.protected)?;
        let new_id = WotObject::Revision(rev.clone()).object_id()?;
        if preserved {
            let carried: Vec<Approval> = meta
                .approvals
                .iter()
                .filter(|a| a.rev == tip)
                .map(|a| Approval { rev: new_id, ..a.clone() })
                .collect();
            meta.approvals.extend(carried);
        }
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &principal_of(c), reason)?;
        self.commit_txn(txn)?;
        let has_approvals = meta.approvals.iter().any(|a| a.rev == rev_id);
        Ok(self.change_write(c, repo, cid, rev_id, &rev, preserved && has_approvals))
    }

    /// Apply `entries` (taken from `source_tree`) on top of `base_tree`.
    fn apply_changes(&self, base_tree: &ObjectId, entries: &[ChangedEntry], source_tree: &ObjectId) -> VcsResult<ObjectId> {
        let mut ed = TreeEditor::new(self.store, base_tree)?;
        for e in entries {
            let path = utf8(&e.path);
            if let Some(op) = &e.old_path {
                ed.remove(&utf8(op))?;
            }
            if e.op == ChangedOp::Del {
                ed.remove(&path)?;
                continue;
            }
            let comps = split_path(&path)?;
            let Some(src) = lookup_entry(self.store, source_tree, &comps)? else {
                continue;
            };
            ed.remove(&path)?;
            ed.insert_slot(&path, Slot::Entry(src))?;
        }
        ed.write()
    }

    fn new_meta_like(meta: &ChangeMeta, description: String, split_parent: Option<ChangeId>) -> ChangeMeta {
        ChangeMeta {
            revisions: Vec::new(),
            description,
            owner_user_id: meta.owner_user_id.clone(),
            owner_via: meta.owner_via.clone(),
            approvals: Vec::new(),
            split_parent,
            status: ChangeStatus::Open,
            imported_from: None,
        }
    }

    /// `split_change(repo, change_id, paths[])`: the selected paths move into a new change based on
    /// the original parent; the original change keeps the rest, stacked on top (tree unchanged).
    pub fn split_change(&self, c: &SessionContext, repo: &str, cid: &ChangeId, selectors: &[String]) -> VcsResult<Value> {
        self.split_change_with_messages(c, repo, cid, selectors, None, None)
    }

    /// Like [`Self::split_change`], allowing explicit descriptions for the split-out (`first_desc`,
    /// defaulting to empty instead of duplicating the original) and remaining (`second_desc`) halves.
    pub fn split_change_with_messages(
        &self,
        c: &SessionContext,
        repo: &str,
        cid: &ChangeId,
        selectors: &[String],
        first_desc: Option<&str>,
        second_desc: Option<&str>,
    ) -> VcsResult<Value> {
        let items: Vec<SplitItemSelector> = selectors
            .iter()
            .map(|s| SplitItemSelector::Path(s.clone()))
            .collect();
        self.split_change_with_selectors(c, repo, cid, &items, first_desc, second_desc)
    }

    fn split_change_with_selectors(
        &self,
        c: &SessionContext,
        repo: &str,
        cid: &ChangeId,
        selectors: &[SplitItemSelector],
        first_desc: Option<&str>,
        second_desc: Option<&str>,
    ) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let parent_tree = self.parent_tree(&tip_rev)?;
        let changed = compute_changed_entries(self.store, parent_tree, tip_rev.tree)?;
        self.check_changed_writable(c, repo, &changed, &tc.protected)?;

        let mut path_selectors = Vec::new();
        let mut hunk_selectors: BTreeMap<String, Vec<SplitHunkRange>> = BTreeMap::new();
        for sel in selectors {
            match sel {
                SplitItemSelector::Path(s) => {
                    path_selectors.push(norm_filter_path(s)?);
                }
                SplitItemSelector::Hunks { path, hunks } => {
                    let norm = norm_path(path)?;
                    hunk_selectors.entry(norm).or_default().extend(hunks.iter().cloned());
                }
            }
        }

        let matches_path = |p: &[u8]| {
            let p = utf8(p);
            path_selectors.iter().any(|s| {
                !s.is_empty() && (p == *s || p.starts_with(&format!("{s}/")))
            })
        };
        let selected_whole: Vec<ChangedEntry> = changed
            .iter()
            .filter(|e| {
                let p = utf8(&e.path);
                !hunk_selectors.contains_key(&p)
                    && (matches_path(&e.path) || e.old_path.as_deref().is_some_and(matches_path))
            })
            .cloned()
            .collect();

        let mut first_tree = if selected_whole.is_empty() {
            parent_tree
        } else {
            self.apply_changes(&parent_tree, &selected_whole, &tip_rev.tree)?
        };

        if !hunk_selectors.is_empty() {
            let mut ed = TreeEditor::new(self.store, &first_tree)?;
            for (norm, ranges) in &hunk_selectors {
                if ranges.is_empty() {
                    continue;
                }
                let Some(ch) = changed.iter().find(|e| utf8(&e.path) == *norm) else {
                    return Err(VcsError::not_found(format!(
                        "`{norm}` is not modified in change {}",
                        cid.to_k_to_z()
                    )));
                };
                let old_path = ch.old_path.as_deref().map_or_else(|| norm.clone(), utf8);
                let old_bytes = Self::blob_at_in(self.store, &parent_tree, &old_path)?.unwrap_or_default();
                let new_bytes = if ch.op == ChangedOp::Del {
                    Vec::new()
                } else {
                    Self::blob_at_in(self.store, &tip_rev.tree, norm)?.unwrap_or_default()
                };
                if old_bytes.contains(&0) || new_bytes.contains(&0) {
                    return Err(VcsError::invalid(format!(
                        "cannot split binary file `{norm}` by hunks"
                    )));
                }
                let old_str = std::str::from_utf8(&old_bytes)
                    .map_err(|_| VcsError::invalid(format!("cannot split non-UTF-8 file `{norm}` by hunks")))?;
                let new_str = std::str::from_utf8(&new_bytes)
                    .map_err(|_| VcsError::invalid(format!("cannot split non-UTF-8 file `{norm}` by hunks")))?;

                let partial = apply_selected_hunk_ranges(norm, old_str, new_str, ranges)?;
                if partial.as_bytes() == old_bytes.as_slice() {
                    continue;
                }
                let comps = split_path(norm)?;
                let tip_entry = lookup_entry(self.store, &tip_rev.tree, &comps)?;
                let par_entry = lookup_entry(self.store, &parent_tree, &comps)?;
                if ch.op == ChangedOp::Del && partial.is_empty() {
                    ed.remove(norm)?;
                } else {
                    if let Some(op) = &ch.old_path
                        && utf8(op) != *norm
                        && selected_whole.iter().all(|w| w.path != *op)
                    {
                        // Rename + partial hunk split: keep original old_path only if remaining change removes it,
                        // or move it in the first half so the second half cleanly finishes the remaining hunks.
                        ed.remove(&utf8(op))?;
                    }
                    let ek = tip_entry
                        .or(par_entry)
                        .map(|e| e.kind)
                        .filter(|k| matches!(k, EntryKind::File | EntryKind::Exec))
                        .unwrap_or(EntryKind::File);
                    let (blob_id, size) = write_blob_bytes(self.store, partial.as_bytes())?;
                    ed.set(
                        norm,
                        TreeEntry {
                            name: Vec::new(),
                            kind: ek,
                            id: EntryId::Wot(blob_id),
                            size,
                        },
                    )?;
                }
            }
            first_tree = ed.write()?;
        }

        if first_tree == parent_tree || first_tree == tip_rev.tree {
            return Err(VcsError::invalid(
                "choose some, but not all, of the change's paths/hunks to split out",
            ));
        }

        let new_cid = ChangeId::new_v7();
        let first_desc_str = first_desc.unwrap_or("").to_owned();
        let second_desc_str = second_desc
            .map(str::to_owned)
            .unwrap_or_else(|| tip_rev.description.clone());
        let rev1 = self.build_rev(
            first_tree,
            tip_rev.parents.clone(),
            new_cid,
            first_desc_str.clone(),
            tip_rev.by.clone(),
            tip_rev.provenance.clone(),
            vec![tip],
            tip_rev.co_authors.clone(),
            Some(tip_rev.timestamps.author_ns),
        )?;
        let who = principal_of(c);
        let mut txn = RefTxn::new(self.store);
        let mut meta1 = Self::new_meta_like(&meta, first_desc_str, None);
        let rev1_id = self.stage_change_rev(&mut txn, repo, &new_cid, &mut meta1, None, &rev1, &who, "split")?;
        meta.description = second_desc_str.clone();
        let rev2 = self.build_rev(
            tip_rev.tree,
            vec![rev1_id],
            *cid,
            second_desc_str,
            tip_rev.by.clone(),
            tip_rev.provenance.clone(),
            vec![tip],
            tip_rev.co_authors.clone(),
            Some(tip_rev.timestamps.author_ns),
        )?;
        let rev2_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev2, &who, "split")?;
        self.commit_txn(txn)?;
        Ok(json!({
            "first": self.change_write(c, repo, &new_cid, rev1_id, &rev1, false),
            "rest": self.change_write(c, repo, cid, rev2_id, &rev2, false),
            "split_change_id": cid_str(&new_cid),
            "primary_change_id": cid_str(cid),
        }))
    }

    /// `split_by_owner(repo, change_id)` [G8, §9.3]: one linked change per `OWNERS` group, each
    /// recording `split_parent`; the original change becomes the (dropped) split parent record.
    pub fn split_by_owner(&self, c: &SessionContext, repo: &str, cid: &ChangeId) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let parent_tree = self.parent_tree(&tip_rev)?;
        let changed = compute_changed_entries(self.store, parent_tree, tip_rev.tree)?;
        self.check_changed_writable(c, repo, &changed, &tc.protected)?;
        let brain_owners = self.brain_owners()?;
        let mut groups: BTreeMap<BTreeSet<String>, (BTreeSet<String>, Vec<ChangedEntry>)> = BTreeMap::new();
        for e in &changed {
            let d = tc.owners.resolve(&utf8(&e.path), Some(&self.cfg.acls.groups), &brain_owners)?;
            let dir_label = if d.matched_dir.is_empty() {
                "(root)".to_owned()
            } else {
                d.matched_dir
            };
            let slot = groups.entry(d.required_approvers).or_default();
            slot.0.insert(dir_label);
            slot.1.push(e.clone());
        }
        if groups.len() <= 1 {
            return Ok(json!({
                "split_parent": cid_str(cid),
                "parts": [self.change_write(c, repo, cid, tip, &tip_rev, true)],
                "split": false,
            }));
        }
        let who = principal_of(c);
        let mut txn = RefTxn::new(self.store);
        let mut parts = Vec::new();
        for (owners, (dirs, entries)) in &groups {
            let tree = self.apply_changes(&parent_tree, entries, &tip_rev.tree)?;
            let part_cid = ChangeId::new_v7();
            let dirs_vec: Vec<String> = dirs.iter().cloned().collect();
            let label = dirs_vec.join(", ");
            let desc = format!("{} [{label}]", tip_rev.description);
            let rev = self.build_rev(
                tree,
                tip_rev.parents.clone(),
                part_cid,
                desc.clone(),
                tip_rev.by.clone(),
                tip_rev.provenance.clone(),
                vec![tip],
                tip_rev.co_authors.clone(),
                Some(tip_rev.timestamps.author_ns),
            )?;
            let mut pm = Self::new_meta_like(&meta, desc, Some(*cid));
            let rev_id = self.stage_change_rev(&mut txn, repo, &part_cid, &mut pm, None, &rev, &who, "split_by_owner")?;
            parts.push((part_cid, rev_id, rev, dirs_vec, owners.clone()));
        }
        meta.status = ChangeStatus::Dropped;
        stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
        self.commit_txn(txn)?;
        self.audit("split_by_owner", Some(repo), c, json!({"change_id": cid_str(cid), "parts": parts.len()}))?;
        let parts_json: Vec<Value> = parts
            .iter()
            .map(|(pc, id, rev, dirs, owners)| {
                let mut v = serde_json::to_value(self.change_write(c, repo, pc, *id, rev, false)).unwrap_or(Value::Null);
                v["owners_dir"] = json!(dirs.first().cloned().unwrap_or_default());
                v["owners_dirs"] = json!(dirs);
                v["owners"] = json!(owners);
                v
            })
            .collect();
        Ok(json!({"split_parent": cid_str(cid), "parts": parts_json, "split": true}))
    }

    /// `fold_change(repo, dst, src)`: squash `src`'s diff into `dst`; `src` is dropped.
    ///
    /// When `src` is a direct parent of `dst`, `dst` is reparented onto `src`'s parents so `dst`
    /// never remains stacked on a `Dropped` change and `rev.changed` preserves every file modified
    /// in either `src` or `dst`.
    pub fn fold_change(&self, c: &SessionContext, repo: &str, dst: &ChangeId, src: &ChangeId) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        if dst == src {
            return Err(VcsError::invalid("cannot fold a change into itself"));
        }
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut dmeta, dtip) = self.change_tip(repo, dst)?;
        let (mut smeta, stip) = self.change_tip(repo, src)?;
        mutable_status(&dmeta, dst)?;
        mutable_status(&smeta, src)?;
        let drev = self.rev(&dtip)?;
        let srev = self.rev(&stip)?;
        self.ensure_change_writer(c, &dmeta, &drev, dst)?;
        self.ensure_change_writer(c, &smeta, &srev, src)?;

        let belongs_to_src = |p: &ObjectId| -> bool {
            *p == stip
                || smeta.revisions.contains(p)
                || self.rev(p).ok().is_some_and(|r| r.change_id == *src)
        };
        let belongs_to_dst = |p: &ObjectId| -> bool {
            *p == dtip
                || dmeta.revisions.contains(p)
                || self.rev(p).ok().is_some_and(|r| r.change_id == *dst)
        };

        let ctx = MergeContext {
            base: SideOrigin::default(),
            rebased: SideOrigin { change_id: Some(*src), main_seq: None },
            onto: SideOrigin { change_id: Some(*dst), main_seq: None },
        };

        let (merged_tree_id, new_parents) = if let Some(&src_parent_in_dst) =
            drev.parents.iter().find(|p| belongs_to_src(p))
        {
            let mut reparented = Vec::new();
            for p in &drev.parents {
                if belongs_to_src(p) {
                    for sp in &srev.parents {
                        if !belongs_to_dst(sp) && !reparented.contains(sp) {
                            reparented.push(*sp);
                        }
                    }
                } else if !reparented.contains(p) {
                    reparented.push(*p);
                }
            }
            let tree_id = if src_parent_in_dst == stip {
                drev.tree
            } else {
                three_way_merge_trees(
                    self.store,
                    MergeBaseSpec::Revision(src_parent_in_dst),
                    RevisionOrTree::Revision(stip),
                    RevisionOrTree::Revision(dtip),
                    ctx,
                )?
                .root_tree_id
            };
            (tree_id, reparented)
        } else if let Some(&dst_parent_in_src) =
            srev.parents.iter().find(|p| belongs_to_dst(p))
        {
            let tree_id = if dst_parent_in_src == dtip {
                srev.tree
            } else {
                three_way_merge_trees(
                    self.store,
                    MergeBaseSpec::Revision(dst_parent_in_src),
                    RevisionOrTree::Revision(stip),
                    RevisionOrTree::Revision(dtip),
                    ctx,
                )?
                .root_tree_id
            };
            let kept_parents: Vec<ObjectId> = drev
                .parents
                .iter()
                .copied()
                .filter(|p| !belongs_to_src(p))
                .collect();
            (tree_id, kept_parents)
        } else {
            let base_spec = match srev.parents.first() {
                Some(b) => MergeBaseSpec::Revision(*b),
                None => MergeBaseSpec::Tree(self.empty_tree()?),
            };
            let merged = three_way_merge_trees(
                self.store,
                base_spec,
                RevisionOrTree::Revision(stip),
                RevisionOrTree::Revision(dtip),
                ctx,
            )?;
            (merged.root_tree_id, drev.parents.clone())
        };

        let mut co = drev.co_authors.clone();
        if srev.by != drev.by {
            push_co_author(&mut co, CoAuthor { kind: PrincipalKind::User, id: srev.by.user_id.clone(), role: Some("folded".to_owned()) });
        }
        let desc = if srev.description.is_empty() || srev.description == drev.description {
            drev.description.clone()
        } else if drev.description.is_empty() {
            srev.description.clone()
        } else {
            format!("{}\n\n{}", drev.description, srev.description)
        };
        let rev = self.build_rev(
            merged_tree_id,
            new_parents,
            *dst,
            desc.clone(),
            drev.by.clone(),
            drev.provenance.clone(),
            vec![dtip, stip],
            co,
            Some(drev.timestamps.author_ns),
        )?;
        self.check_changed_writable(c, repo, &rev.changed, &tc.protected)?;
        dmeta.description = desc;
        let who = principal_of(c);
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, dst, &mut dmeta, Some(dtip), &rev, &who, "fold")?;
        smeta.status = ChangeStatus::Dropped;
        stage_change_meta(&mut txn.batch, repo, src, &smeta)?;
        self.commit_txn(txn)?;
        Ok(self.change_write(c, repo, dst, rev_id, &rev, false))
    }

    /// `describe(repo, change_id, text)`: new revision, same tree; approvals carry over.
    pub fn describe(&self, c: &SessionContext, repo: &str, cid: &ChangeId, text: &str) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let rev = self.build_rev(
            tip_rev.tree,
            tip_rev.parents.clone(),
            *cid,
            text.to_owned(),
            tip_rev.by.clone(),
            tip_rev.provenance.clone(),
            vec![tip],
            tip_rev.co_authors.clone(),
            Some(tip_rev.timestamps.author_ns),
        )?;
        let new_id = WotObject::Revision(rev.clone()).object_id()?;
        let carried: Vec<Approval> = meta.approvals.iter().filter(|a| a.rev == tip).map(|a| Approval { rev: new_id, ..a.clone() }).collect();
        meta.approvals.extend(carried);
        meta.description = text.to_owned();
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &principal_of(c), "describe")?;
        self.commit_txn(txn)?;
        Ok(self.change_write(c, repo, cid, rev_id, &rev, true))
    }

    /// `undo_change(repo, change_id, target_rev?)`: a forward revision restoring an earlier one.
    /// Refuses to roll back a change that already landed as `main@N`.
    pub fn undo_change(&self, c: &SessionContext, repo: &str, cid: &ChangeId, target: Option<ObjectId>) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        if meta.status == ChangeStatus::Landed {
            return Err(VcsError::new(
                WireErrorCode::CasMismatch,
                "this change already landed on main; start a new change that reverts it instead",
            ));
        }
        let was_dropped = meta.status == ChangeStatus::Dropped;
        if was_dropped {
            meta.status = ChangeStatus::Open;
        }
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let target = match target {
            Some(t) => t,
            None if meta.revisions.len() >= 2 => meta.revisions[meta.revisions.len() - 2],
            None => {
                if was_dropped {
                    // Undo of a drop only.
                    let mut txn = RefTxn::new(self.store);
                    stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
                    self.commit_txn(txn)?;
                    return Ok(self.change_write(c, repo, cid, tip, &tip_rev, true));
                }
                return Err(VcsError::not_found("nothing to undo"));
            }
        };
        if !meta.revisions.contains(&target) && !tip_rev.predecessors.contains(&target) {
            return Err(VcsError::not_found(format!("{target} is not a revision of this change")));
        }
        let trev = self.rev(&target)?;
        let delta = compute_changed_entries(self.store, tip_rev.tree, trev.tree)?;
        self.check_changed_writable(c, repo, &delta, &tc.protected)?;
        let rev = self.build_rev(
            trev.tree,
            trev.parents.clone(),
            *cid,
            trev.description.clone(),
            trev.by.clone(),
            trev.provenance.clone(),
            vec![tip, target],
            trev.co_authors.clone(),
            Some(trev.timestamps.author_ns),
        )?;
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &principal_of(c), "undo")?;
        self.commit_txn(txn)?;
        Ok(self.change_write(c, repo, cid, rev_id, &rev, false))
    }

    /// `resolve_conflict(repo, change_id, path, choice)`.
    pub fn resolve_conflict(&self, c: &SessionContext, repo: &str, cid: &ChangeId, path: &str, choice: ResolveChoice) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let norm = norm_path(path)?;
        self.check_write(c, repo, &norm, &tc.protected)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let new_tree = wot_merge::resolve_conflict_in_tree(self.store, tip_rev.tree, &norm, choice)?;
        let mut co = tip_rev.co_authors.clone();
        if c.user_id != tip_rev.by.user_id {
            push_co_author(&mut co, caller_co_author(c, "resolved"));
        }
        let rev = self.build_rev(
            new_tree,
            tip_rev.parents.clone(),
            *cid,
            tip_rev.description.clone(),
            tip_rev.by.clone(),
            tip_rev.provenance.clone(),
            vec![tip],
            co,
            Some(tip_rev.timestamps.author_ns),
        )?;
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &principal_of(c), "resolve")?;
        self.commit_txn(txn)?;
        Ok(self.change_write(c, repo, cid, rev_id, &rev, false))
    }

    /// `drop_change(repo, change_id)`.
    pub fn drop_change(&self, c: &SessionContext, repo: &str, cid: &ChangeId) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        meta.status = ChangeStatus::Dropped;
        let mut txn = RefTxn::new(self.store);
        stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
        self.commit_txn(txn)?;
        self.audit("drop_change", Some(repo), c, json!({"change_id": cid_str(cid)}))?;
        Ok(json!({"change_id": cid_str(cid), "status": "dropped"}))
    }
}

// ─────────────────────────────── collaboration, review, checks, landing ───────────────────────────────

fn validate_export_name(name: &str) -> VcsResult<()> {
    let ok = !name.is_empty()
        && name.len() <= 200
        && !name.starts_with(['/', '-', '.'])
        && !name.ends_with(['/', '.'])
        && !name.contains("..")
        && !name.contains("//")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
    if ok {
        Ok(())
    } else {
        Err(VcsError::invalid(format!(
            "`{name}` is not a valid export name (letters, digits, - _ . / only)"
        )))
    }
}

/// Approval readiness of a change tip.
struct ApprovalState {
    satisfied: bool,
    missing: Vec<Value>,
}

impl WotVcsEngine<'_> {
    fn require_repo_writer(&self, c: &SessionContext, repo: &str) -> VcsResult<()> {
        self.check_repo(c, repo)?;
        if c.grant.rw_prefixes.is_empty() {
            return Err(VcsError::new(WireErrorCode::GrantDenied, "this session is read-only"));
        }
        Ok(())
    }

    /// `export_name_set(repo, name, change_id)`.
    pub fn export_name_set(&self, c: &SessionContext, repo: &str, name: &str, cid: &ChangeId) -> VcsResult<Value> {
        self.require_repo_writer(c, repo)?;
        validate_export_name(name)?;
        let (_, tip) = self.change_tip(repo, cid)?;
        wot_revset::put_export_name_entry(self.store, repo, name, *cid, tip, &principal_of(c), self.now())?;
        Ok(json!({"name": name, "change_id": cid_str(cid), "rev": tip}))
    }

    /// `export_name_list(repo)`.
    pub fn export_name_list(&self, c: &SessionContext, repo: &str, ) -> VcsResult<Vec<Value>> {
        use crate::traits::{bytes, finish, oid, reader, req, text};
        self.check_repo(c, repo)?;
        let prefix = export_names_key(repo, "");
        let mut out = Vec::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ExportNames, &prefix)? {
            let name = utf8(&k[prefix.len()..]);
            let val = wot_model::CborValue::decode(&v)?;
            let mut r = reader(&val)?;
            let cid = ChangeId::from_slice(&bytes(req(&mut r, 0)?)?).map_err(|e| VcsError::invalid(e.to_string()))?;
            let rev = oid(req(&mut r, 1)?)?;
            let updated_by = text(req(&mut r, 2)?)?;
            let updated_ns = req(&mut r, 3)?.as_i64()?;
            finish(r)?;
            if c.user_id != RESERVED_BRAIN_USER_ID
                && let Ok(Some(meta)) = read_change_meta(self.store, repo, &cid)
                && meta.owner_user_id != c.user_id
                && let Some(tip) = meta.tip()
                && let Ok(rev_obj) = self.rev(&tip)
            {
                let ps = changed_paths(&rev_obj.changed);
                if !ps.is_empty() && !ps.iter().any(|p| self.can_read(c, repo, p)) {
                    continue;
                }
            }
            out.push(json!({
                "name": name,
                "change_id": cid_str(&cid),
                "rev": rev,
                "updated_by": updated_by,
                "updated_ns": updated_ns,
            }));
        }
        Ok(out)
    }

    /// `export_name_delete(repo, name)`.
    pub fn export_name_delete(&self, c: &SessionContext, repo: &str, name: &str) -> VcsResult<Value> {
        self.require_repo_writer(c, repo)?;
        validate_export_name(name)?;
        if !self.store.kv_delete(KvPartition::ExportNames, &export_names_key(repo, name))? {
            return Err(VcsError::not_found(format!("export name `{name}` does not exist")));
        }
        Ok(json!({"name": name, "deleted": true}))
    }

    fn approver_ids_for_dir(meta: &ChangeMeta, rev: &ObjectId, matched_dir: &str) -> (BTreeSet<String>, bool, bool) {
        let mut users = BTreeSet::new();
        let mut agent_approval = false;
        let mut blocked = false;
        for a in meta.approvals.iter().filter(|a| &a.rev == rev) {
            match a.verdict {
                Verdict::Approve => {
                    let dir_covered =
                        a.approved_dirs.is_empty() || a.approved_dirs.iter().any(|d| d == matched_dir);
                    if !dir_covered {
                        continue;
                    }
                    if let Some(u) = a.by_principal.strip_prefix("user:")
                        && !u.contains('<')
                    {
                        users.insert(u.to_owned());
                    } else {
                        agent_approval = true;
                    }
                }
                Verdict::Reject | Verdict::RequestChanges => blocked = true,
            }
        }
        (users, agent_approval, blocked)
    }

    fn approval_state(
        &self,
        repo: &str,
        tc: &TipConfig,
        change: (&ChangeId, &ChangeMeta),
        tip: (&ObjectId, &RevisionObject),
        submitter: Option<&SessionContext>,
    ) -> VcsResult<ApprovalState> {
        let (cid, meta) = change;
        let (tip, tip_rev) = tip;
        let brain_owners = self.brain_owners()?;
        let checks_passed = {
            let runs = self.stored_check_runs(repo, cid, tip)?;
            !runs.is_empty() && runs.iter().all(|r| r.passed)
        };
        let mut any_blocked = meta
            .approvals
            .iter()
            .any(|a| &a.rev == tip && matches!(a.verdict, Verdict::Reject | Verdict::RequestChanges));
        let mut missing = Vec::new();
        let parent_tree = self.parent_tree(tip_rev)?;
        let changed = compute_changed_entries(self.store, parent_tree, tip_rev.tree)?;
        for path in changed_paths(&changed) {
            let d = tc.owners.resolve(&path, Some(&self.cfg.acls.groups), &brain_owners)?;
            let (approvers, agent_approval, blocked) = Self::approver_ids_for_dir(meta, tip, &d.matched_dir);
            if blocked {
                any_blocked = true;
            }
            let owner_ok = d.required_approvers.is_empty() || d.required_approvers.iter().any(|o| approvers.contains(o));
            let auto_ok = match d.auto_approve_if {
                AutoApprovePolicy::None => false,
                AutoApprovePolicy::ChecksPass => checks_passed,
                AutoApprovePolicy::Coordinator => agent_approval,
            };
            let self_ok = submitter.is_some_and(|s| {
                wot_model::can_self_approve(&tip_rev.by, s, d.required_approvers.contains(&s.user_id), d.self_approve)
            });
            if !(owner_ok || auto_ok || self_ok) {
                missing.push(json!({
                    "path": path,
                    "required_owners": d.required_approvers,
                    "protected": d.is_protected,
                    "root_owner": d.requires_root_owner,
                }));
            }
        }
        Ok(ApprovalState {
            satisfied: !any_blocked && missing.is_empty(),
            missing,
        })
    }

    /// `approve(repo, change_id, revision_id, verdict)` (§9.1, §9.2, §22.2 item 5).
    pub fn approve(&self, c: &SessionContext, repo: &str, cid: &ChangeId, revision: &ObjectId, verdict: Verdict) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, _) = self.change_tip(repo, cid)?;
        if !meta.revisions.contains(revision) {
            return Err(VcsError::not_found(format!("{revision} is not a revision of this change")));
        }
        if matches!(meta.status, ChangeStatus::Landed | ChangeStatus::Dropped) {
            return Err(VcsError::new(WireErrorCode::CasMismatch, "change is no longer open"));
        }
        let rev = self.rev(revision)?;
        let parent_tree = self.parent_tree(&rev)?;
        let changed = compute_changed_entries(self.store, parent_tree, rev.tree)?;
        let paths = changed_paths(&changed);
        for p in &paths {
            if !self.can_read(c, repo, p) {
                return Err(VcsError::new(WireErrorCode::AclDenied, format!("you cannot read `{p}` in this change")));
            }
        }
        let mut approved_dirs = Vec::new();
        if verdict == Verdict::Approve {
            let brain_owners = self.brain_owners()?;
            let mut decisions = Vec::new();
            if paths.is_empty() {
                decisions.push(tc.owners.resolve("", Some(&self.cfg.acls.groups), &brain_owners)?);
            } else {
                for p in &paths {
                    decisions.push(tc.owners.resolve(p, Some(&self.cfg.acls.groups), &brain_owners)?);
                }
            }
            let agent_like = is_agent(c) || !c.is_user_own_session() || !c.grant.allow_owners_approval;
            if agent_like {
                let coordinator_ok = !decisions.is_empty()
                    && decisions.iter().all(|d| d.auto_approve_if == AutoApprovePolicy::Coordinator && !d.is_protected);
                if !coordinator_ok {
                    return Err(VcsError::new(
                        WireErrorCode::UserSessionRequired,
                        "this approval needs an owner, from the owner's own session (agent sessions and tokens cannot approve)",
                    ));
                }
                approved_dirs = decisions
                    .iter()
                    .map(|d| d.matched_dir.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
            } else {
                let any_explicit_required = decisions.iter().any(|d| !d.required_approvers.is_empty());
                let owned: BTreeSet<String> = if any_explicit_required {
                    decisions
                        .iter()
                        .filter(|d| d.required_approvers.contains(&c.user_id))
                        .map(|d| d.matched_dir.clone())
                        .collect()
                } else {
                    decisions.iter().map(|d| d.matched_dir.clone()).collect()
                };
                let has_permission = !owned.is_empty();
                check_owner_action(c, has_permission, self.hw_required(&tc), self.cfg.hardware_login_fresh_secs, self.now())?;
                approved_dirs = owned.into_iter().collect();
            }
        }
        let approval = Approval {
            rev: *revision,
            by_principal: principal_of(c),
            verdict,
            ts_ns: self.now(),
            hw_key: c.hw_flags & wot_proto::SK_FLAG_USER_PRESENCE != 0,
            approved_dirs,
        };
        meta.approvals.retain(|a| !(a.rev == *revision && a.by_principal == approval.by_principal));
        meta.approvals.push(approval.clone());
        let mut txn = RefTxn::new(self.store);
        stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
        self.commit_txn(txn)?;
        self.audit("approve", Some(repo), c, json!({"change_id": cid_str(cid), "rev": revision, "verdict": format!("{verdict:?}")}))?;
        Ok(json!({"change_id": cid_str(cid), "approval": approval}))
    }

    /// `comment(repo, change_id, revision_id, path?, line?, body, thread_id?)`. Threads are keyed by
    /// change, so they survive moves and amends.
    #[allow(clippy::too_many_arguments)]
    pub fn comment(&self, c: &SessionContext, repo: &str, cid: &ChangeId, revision: &ObjectId, path: Option<&str>, line: Option<u32>, body: &str, thread: Option<Uuid>) -> VcsResult<Value> {
        self.comment_with_attachments(c, repo, cid, revision, path, line, body, thread, &[])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn comment_with_attachments(&self, c: &SessionContext, repo: &str, cid: &ChangeId, revision: &ObjectId, path: Option<&str>, line: Option<u32>, body: &str, thread: Option<Uuid>, upload_ids: &[String]) -> VcsResult<Value> {
        use crate::forge::{MediaOwnerKind, consume_attachment_leases, encode_attachment_refs_array};
        use crate::traits::{bytes, reader};
        self.check_repo(c, repo)?;
        let (meta, _) = self.change_tip(repo, cid)?;
        if !meta.revisions.contains(revision) {
            return Err(VcsError::not_found(format!(
                "{revision} is not a revision of change {}",
                cid_str(cid)
            )));
        }
        let norm = match path {
            Some(p) => {
                let n = norm_path(p)?;
                self.check_read(c, repo, &n)?;
                Some(n)
            }
            None => None,
        };
        if body.trim().is_empty() && upload_ids.is_empty() {
            return Err(VcsError::invalid("a comment needs a body"));
        }
        let _g = self.lock();
        let thread_bytes: [u8; 16] = match thread {
            Some(t) => *t.as_bytes(),
            None => rand::random(),
        };
        let base = review_comments_key(repo, cid.as_bytes(), &thread_bytes, 0);
        let prefix = &base[..base.len() - 4];
        let existing_entries = self.store.kv_prefix_scan(KvPartition::ReviewComments, prefix)?;
        let existing = existing_entries.len();
        let mut inherited_root_path: Option<String> = None;
        let mut thread_status_u8: u8 = 0;
        if thread.is_some() {
            if existing == 0 {
                return Err(VcsError::not_found("review thread not found"));
            }
            let mut decoded = Vec::with_capacity(existing_entries.len());
            for (k, v) in &existing_entries {
                if k.len() == prefix.len() + 4 {
                    let seq_num = u32::from_be_bytes(k[prefix.len()..].try_into().expect("4"));
                    let val = wot_model::CborValue::decode(v)?;
                    let mut r = reader(&val)?;
                    let p = r.take_opt(1).map(bytes).transpose()?.map(|b| utf8(&b));
                    let st = r
                        .take_opt(5)
                        .and_then(|sv| sv.as_u8().ok())
                        .unwrap_or(0);
                    decoded.push((seq_num, p, st));
                }
            }
            decoded.sort_by_key(|(s, _, _)| *s);
            if let Some((_, root_p, st)) = decoded.first() {
                thread_status_u8 = *st;
                if let Some(rp) = root_p {
                    self.check_read(c, repo, rp)?;
                    inherited_root_path = Some(rp.clone());
                }
            }
        }
        let seq = u32::try_from(existing).unwrap_or(u32::MAX);
        let now_ns = self.now();
        let comment_key = review_comments_key(repo, cid.as_bytes(), &thread_bytes, seq);
        let mut batch = WriteBatch::new();
        let effective_acl_path = norm.as_deref().or(inherited_root_path.as_deref());
        let attachments = consume_attachment_leases(
            self.store,
            repo,
            &principal_of(c),
            MediaOwnerKind::ReviewComment,
            comment_key.clone(),
            effective_acl_path,
            upload_ids,
            now_ns,
            &mut batch,
        )?;
        let mut m = wot_model::IntKeyMap::new();
        m.insert(0, wot_model::CborValue::bytes(revision.as_bytes().to_vec()));
        if let Some(n) = &norm {
            m.insert(1, wot_model::CborValue::bytes(n.as_bytes().to_vec()));
        }
        if let Some(l) = line {
            m.insert(2, wot_model::CborValue::uint(u64::from(l)));
        }
        m.insert(3, wot_model::CborValue::text(principal_of(c)));
        m.insert(4, wot_model::CborValue::text(body));
        m.insert(5, wot_model::CborValue::uint(u64::from(thread_status_u8)));
        m.insert(6, wot_model::CborValue::sint(now_ns));
        if !attachments.is_empty() {
            m.insert(7, encode_attachment_refs_array(&attachments));
        }
        batch.put(KvPartition::ReviewComments, comment_key, m.encode()?);
        self.store.kv_write_batch(batch)?;
        let thread_id = Uuid::from_bytes(thread_bytes);
        self.audit("review_commented", Some(repo), c, json!({"change_id": cid_str(cid), "thread_id": thread_id.to_string()}))?;
        Ok(json!({
            "thread_id": thread_id.to_string(),
            "comment_seq": seq,
            "comment_id": format!("{}:{seq}", thread_id),
            "created_ns": now_ns,
        }))
    }

    /// `comment_resolve(repo, change_id, thread_id, resolved)`: persist resolved status (`0` = open,
    /// `1` = resolved) on CBOR key `5` across the review comment thread.
    pub fn comment_resolve(
        &self,
        c: &SessionContext,
        repo: &str,
        cid: &ChangeId,
        thread_id: &Uuid,
        resolved: bool,
    ) -> VcsResult<Value> {
        use crate::traits::{bytes, reader};
        self.check_repo(c, repo)?;
        let _ = self.change_tip(repo, cid)?;
        let _g = self.lock();
        let thread_bytes = *thread_id.as_bytes();
        let base = review_comments_key(repo, cid.as_bytes(), &thread_bytes, 0);
        let prefix = &base[..base.len() - 4];
        let existing_entries = self.store.kv_prefix_scan(KvPartition::ReviewComments, prefix)?;
        type RawCommentMapRow = (u32, Vec<u8>, Vec<(wot_model::CborValue, wot_model::CborValue)>);
        let mut rows: Vec<RawCommentMapRow> = Vec::new();
        for (k, v) in existing_entries {
            if k.len() != prefix.len() + 4 {
                continue;
            }
            let seq_num = u32::from_be_bytes(k[prefix.len()..].try_into().expect("4"));
            let val = wot_model::CborValue::decode(&v)?;
            let wot_model::CborValue::Map(entries) = val else {
                return Err(crate::traits::corrupt("review comment must be CBOR map"));
            };
            rows.push((seq_num, k, entries));
        }
        if rows.is_empty() {
            return Err(VcsError::not_found("review thread not found"));
        }
        rows.sort_by_key(|(s, _, _)| *s);
        {
            let first_val = wot_model::CborValue::Map(rows[0].2.clone());
            let mut r = reader(&first_val)?;
            if let Some(root_p) = r.take_opt(1).map(bytes).transpose()?.map(|b| utf8(&b)) {
                self.check_read(c, repo, &root_p)?;
            }
        }
        let status_u8: u64 = u64::from(u8::from(resolved));
        let status_label = if resolved { "resolved" } else { "open" };
        let mut batch = WriteBatch::new();
        for (_, key, entries) in rows {
            let mut updated = wot_model::IntKeyMap::new();
            for (k_val, v_val) in entries {
                let k_int = k_val
                    .as_u64()
                    .map_err(|e| crate::traits::corrupt(e.to_string()))?;
                if k_int != 5 {
                    updated.insert(k_int, v_val);
                }
            }
            updated.insert(5, wot_model::CborValue::uint(status_u8));
            batch.put(KvPartition::ReviewComments, key, updated.encode()?);
        }
        self.store.kv_write_batch(batch)?;
        let now_ns = self.now();
        self.audit(
            "review_comment_resolved",
            Some(repo),
            c,
            json!({
                "change_id": cid_str(cid),
                "thread_id": thread_id.to_string(),
                "resolved": resolved,
            }),
        )?;
        Ok(json!({
            "repo": repo,
            "change_id": cid_str(cid),
            "thread_id": thread_id.to_string(),
            "resolved": resolved,
            "status": status_label,
            "updated_ns": now_ns,
        }))
    }

    /// `comments(repo, change_id)`: threads, with comments on unreadable paths (and replies on
    /// threads whose root path is unreadable) filtered out.
    pub fn comments(&self, c: &SessionContext, repo: &str, cid: &ChangeId) -> VcsResult<Vec<Value>> {
        use crate::traits::{bytes, finish, oid, reader, req, text};
        self.check_repo(c, repo)?;
        let base = review_comments_key(repo, cid.as_bytes(), &[0u8; 16], 0);
        let prefix = &base[..base.len() - 20];
        type ThreadCommentRow = (u32, Option<String>, bool, Value);
        let mut raw_threads: BTreeMap<[u8; 16], Vec<ThreadCommentRow>> = BTreeMap::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ReviewComments, prefix)? {
            if k.len() != prefix.len() + 20 {
                continue;
            }
            let thread: [u8; 16] = k[prefix.len()..prefix.len() + 16].try_into().expect("16");
            let seq = u32::from_be_bytes(k[prefix.len() + 16..].try_into().expect("4"));
            let val = wot_model::CborValue::decode(&v)?;
            let mut r = reader(&val)?;
            let rev = oid(req(&mut r, 0)?)?;
            let path = r.take_opt(1).map(bytes).transpose()?.map(|b| utf8(&b));
            let line = r.take_opt(2).map(wot_model::CborValue::as_u32).transpose()?;
            let by = text(req(&mut r, 3)?)?;
            let body = text(req(&mut r, 4)?)?;
            let is_resolved = req(&mut r, 5)?.as_u8()? != 0;
            let ts_ns = req(&mut r, 6)?.as_i64()?;
            let attachments = match r.take_opt(7) {
                Some(v) => {
                    let refs = crate::forge::decode_attachment_refs_array(v)?;
                    refs.iter()
                        .map(|a| crate::forge::attachment_json_with_live_purge(self.store, repo, a))
                        .collect::<Vec<_>>()
                }
                None => Vec::new(),
            };
            finish(r)?;
            let entry = json!({
                "seq": seq,
                "rev": rev,
                "path": path,
                "line": line,
                "by": by,
                "body": body,
                "status": if is_resolved { "resolved" } else { "open" },
                "resolved": is_resolved,
                "ts_ns": ts_ns,
                "attachments": attachments,
            });
            raw_threads.entry(thread).or_default().push((seq, path, is_resolved, entry));
        }
        let mut out = Vec::new();
        for (t, mut entries) in raw_threads {
            entries.sort_by_key(|(seq, _, _, _)| *seq);
            if let Some((_, Some(root_p), _, _)) = entries.first()
                && !self.can_read(c, repo, root_p)
            {
                continue;
            }
            let thread_resolved = entries.first().is_some_and(|(_, _, res, _)| *res);
            let cs: Vec<Value> = entries
                .into_iter()
                .filter(|(_, path_opt, _, _)| {
                    path_opt.as_ref().is_none_or(|p| self.can_read(c, repo, p))
                })
                .map(|(_, _, _, val)| val)
                .collect();
            if !cs.is_empty() {
                out.push(json!({
                    "thread_id": Uuid::from_bytes(t).to_string(),
                    "resolved": thread_resolved,
                    "status": if thread_resolved { "resolved" } else { "open" },
                    "comments": cs,
                }));
            }
        }
        Ok(out)
    }

    /// Parse a handoff target: `user:<id>`, a bare user id, `session:<id>`, `token:<tok>`, or
    /// `token_sha256:<hex>`.
    fn handoff_target(&self, target: &str) -> VcsResult<SessionContext> {
        let dir = KvPrincipalDirectory::new(self.store);
        if let Some(h) = target.strip_prefix("token_sha256:") {
            let raw: [u8; 32] = hex::decode(h)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| VcsError::invalid("bad session hash"))?;
            let rec = dir.session(&raw)?.ok_or_else(|| VcsError::not_found("unknown target session"))?;
            return dir.session_context(&rec, self.now());
        }
        if let Some(tok) = target.strip_prefix("token:") {
            return dir.resolve_token(tok, self.now());
        }
        if let Some(sid) = target.strip_prefix("session:") {
            let now = self.now();
            for (_, v) in self.store.kv_prefix_scan(KvPartition::Sessions, &[])? {
                if let Ok(rec) = crate::traits::SessionRecord::decode(&v)
                    && !rec.revoked
                    && now < rec.expires_ns
                    && rec.via.last().is_some_and(|h| h.kind == PrincipalKind::AgentSession && h.id == sid)
                {
                    return dir.session_context(&rec, now);
                }
            }
            return Err(VcsError::not_found(format!("agent session `{sid}` not found")));
        }
        let uid = target.strip_prefix("user:").unwrap_or(target);
        if uid == RESERVED_BRAIN_USER_ID {
            return Err(VcsError::invalid("cannot hand off a change to internal `@brain` principal"));
        }
        let user = dir
            .user(uid)?
            .ok_or_else(|| VcsError::not_found(format!("user `{uid}` does not exist")))?;
        if user.disabled {
            return Err(VcsError::invalid(format!("user `{uid}` is disabled")));
        }
        Ok(SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: uid.to_owned(),
            user_name: user.display_name,
            user_email: user.email,
            via: Vec::new(),
            grant: wot_model::DelegationGrant::full_user_grant(),
            expires_ns: i64::MAX,
            revoked: false,
            login_key_fp: [0u8; 32],
            login_ns: 0,
            hw_flags: 0,
        })
    }

    /// `handoff(repo, change_id, target_principal, note?)`: the receiver must be able to read and
    /// write every changed path; both principals are recorded in `co_authors`.
    pub fn handoff(&self, c: &SessionContext, repo: &str, cid: &ChangeId, target: &str, note: Option<&str>) -> VcsResult<ChangeWrite> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let t = self.handoff_target(target)?;
        self.check_repo(&t, repo)?;
        let parent_tree = self.parent_tree(&tip_rev)?;
        let changed = compute_changed_entries(self.store, parent_tree, tip_rev.tree)?;
        for p in changed_paths(&changed) {
            if !self.can_read(&t, repo, &p) || self.check_write(&t, repo, &p, &tc.protected).is_err() {
                return Err(VcsError::new(
                    WireErrorCode::AclDenied,
                    format!("{} cannot read and write `{p}`, so the change cannot be handed to them", principal_of(&t)),
                )
                .with_details(json!({"path": p})));
            }
        }
        let mut co = tip_rev.co_authors.clone();
        push_co_author(&mut co, caller_co_author(c, "handoff_from"));
        push_co_author(&mut co, caller_co_author(&t, "handoff_to"));
        let rev = self.build_rev(
            tip_rev.tree,
            tip_rev.parents.clone(),
            *cid,
            tip_rev.description.clone(),
            tip_rev.by.clone(),
            tip_rev.provenance.clone(),
            vec![tip],
            co,
            Some(tip_rev.timestamps.author_ns),
        )?;
        meta.owner_user_id = t.user_id.clone();
        meta.owner_via = t.via.clone();
        let mut txn = RefTxn::new(self.store);
        let rev_id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &principal_of(c), "handoff")?;
        self.commit_txn(txn)?;
        self.audit(
            "handoff_requested",
            Some(repo),
            c,
            json!({"change_id": cid_str(cid), "from_principal": principal_of(c), "to_principal": principal_of(&t), "note": note}),
        )?;
        Ok(self.change_write(c, repo, cid, rev_id, &rev, false))
    }

    /// Ratified checks: `.wot/checks/*.toml` read **strictly** from `main@tip` (never a candidate).
    pub fn ratified_checks(&self, repo: &str) -> VcsResult<(u64, Vec<CheckSpec>)> {
        match main_tip(self.store, repo)? {
            Some((seq, e)) => Ok((seq, read_checks_from_tree(self.store, &e.tree)?)),
            None => Ok((0, Vec::new())),
        }
    }

    fn plan_affected_internal(
        &self,
        c: &SessionContext,
        repo: &str,
        cid: &ChangeId,
        affected: bool,
    ) -> VcsResult<(AffectedCheckPlan, Option<PackageGraph>, ObjectId, ObjectId)> {
        self.check_repo(c, repo)?;
        let (_, tip) = self.change_tip(repo, cid)?;
        let tip_rev = self.rev(&tip)?;
        let (tip_seq, checks) = self.ratified_checks(repo)?;
        let main_tree = main_tip(self.store, repo)?.map(|(_, e)| e.tree);

        let changed = match self.parent_tree_opt(&tip_rev)? {
            Some(parent_tree) => {
                changed_paths(&compute_changed_entries(self.store, parent_tree, tip_rev.tree)?)
            }
            None => {
                let (empty_id, empty_ov) = self.empty_tree_readonly()?;
                let overlays = [&empty_ov];
                let view_store = OverlayReadStore::new(self.store, &overlays);
                changed_paths(&compute_changed_entries(&view_store, empty_id, tip_rev.tree)?)
            }
        };

        let target_graph = wot_derived::load_or_build_pkg_owners_snapshot(
            self.store,
            repo,
            Some(&tip_rev.tree),
            &BTreeMap::new(),
            self.read_only,
        )
        .ok()
        .map(|s| s.pkg_graph);
        let (selected, raw_affected_packages): (Vec<CheckSpec>, Vec<String>) =
            match (&target_graph, affected) {
                (Some(tg), true) => {
                    let base_graph = main_tree.as_ref().and_then(|mt| {
                        wot_derived::load_or_build_pkg_owners_snapshot(
                            self.store,
                            repo,
                            Some(mt),
                            &BTreeMap::new(),
                            self.read_only,
                        )
                        .ok()
                        .map(|s| s.pkg_graph)
                    });
                    match compute_affected_checks(base_graph.as_ref(), tg, &checks, &changed) {
                        Ok(plan) => (
                            plan.affected_checks,
                            plan.affected_package_ids.into_iter().collect(),
                        ),
                        Err(_) => (
                            checks.clone(),
                            tg.packages.keys().cloned().collect(),
                        ),
                    }
                }
                (Some(tg), false) => (checks.clone(), tg.packages.keys().cloned().collect()),
                (None, _) => (checks.clone(), Vec::new()),
            };

        let visible_changed_paths: Vec<String> = changed
            .into_iter()
            .filter(|p| self.can_read(c, repo, p))
            .collect();
        let visible_packages: Vec<String> = raw_affected_packages
            .into_iter()
            .filter(|pid| {
                target_graph
                    .as_ref()
                    .and_then(|tg| tg.packages.get(pid))
                    .is_none_or(|pkg| self.can_read(c, repo, &pkg.manifest_path))
            })
            .collect();
        let visible_checks: Vec<CheckSpec> = selected
            .iter()
            .filter(|ch| self.can_read(c, repo, &format!(".wot/checks/{}.toml", ch.name)))
            .cloned()
            .collect();
        let affected_targets: Vec<String> = visible_checks.iter().map(|ch| ch.name.clone()).collect();

        let plan = AffectedCheckPlan {
            change_id: cid_str(cid),
            rev_id: tip,
            ratified_at_main_seq: tip_seq,
            affected,
            dry_run: true,
            changed_paths: visible_changed_paths,
            affected_packages: visible_packages,
            affected_targets,
            checks: visible_checks,
            passed: true,
            ran: false,
        };
        Ok((plan, target_graph, tip_rev.tree, tip))
    }

    /// Preview affected packages and ratified checks without executing commands or mutating `store`.
    pub fn plan_affected(
        &self,
        c: &SessionContext,
        repo: &str,
        cid: &ChangeId,
        affected: bool,
    ) -> VcsResult<AffectedCheckPlan> {
        Ok(self.plan_affected_internal(c, repo, cid, affected)?.0)
    }

    /// Strictly non-mutating dry-run variant of [`Self::check`].
    pub fn check_dry_run(
        &self,
        c: &SessionContext,
        repo: &str,
        cid: &ChangeId,
        affected: bool,
    ) -> VcsResult<AffectedCheckPlan> {
        self.plan_affected(c, repo, cid, affected)
    }

    /// `check(repo, change_id, affected=true)`.
    pub fn check(&self, c: &SessionContext, repo: &str, cid: &ChangeId, affected: bool) -> VcsResult<CheckRunView> {
        let (plan, target_graph, tip_tree, tip) = self.plan_affected_internal(c, repo, cid, affected)?;
        let selected = &plan.checks;
        let tip_seq = plan.ratified_at_main_seq;
        let mut outcomes = Vec::new();
        let mut ran = self.checks.is_some();
        for check in selected {
            let input_root = target_graph
                .as_ref()
                .and_then(|g| compute_minimal_input_root(self.store, &tip_tree, g, check).ok())
                .unwrap_or(tip_tree);
            match &self.checks {
                Some(exec) => outcomes.push(exec.run_check(repo, check, &input_root, &tip)?),
                None => {
                    ran = false;
                    outcomes.push(CheckOutcome {
                        name: check.name.clone(),
                        passed: false,
                        exit_code: -1,
                        action_result_ids: Vec::new(),
                        cached: false,
                    });
                }
            }
        }
        if ran {
            self.store.kv_put(
                KvPartition::Derived,
                &Self::check_runs_key(repo, cid, &tip),
                &serde_json::to_vec(&outcomes)?,
            )?;
        }
        let ids: Vec<ObjectId> = outcomes.iter().flat_map(|o| o.action_result_ids.clone()).collect();
        Ok(CheckRunView {
            passed: ran && outcomes.iter().all(|o| o.passed),
            ran,
            ratified_at_main_seq: tip_seq,
            checks: outcomes,
            action_result_ids: ids,
        })
    }

    /// `status(repo, change_id)`.
    pub fn status(&self, c: &SessionContext, repo: &str, cid: &ChangeId) -> VcsResult<ChangeStatusView> {
        self.check_repo(c, repo)?;
        let (meta, tip) = self.change_tip(repo, cid)?;
        let tip_rev = self.rev(&tip)?;
        let changed = compute_changed_entries(self.store, self.parent_tree(&tip_rev)?, tip_rev.tree)?;
        let ps = changed_paths(&changed);
        if !ps.is_empty()
            && meta.owner_user_id != c.user_id
            && c.user_id != RESERVED_BRAIN_USER_ID
            && !ps.iter().any(|p| self.can_read(c, repo, p))
        {
            return Err(VcsError::new(
                WireErrorCode::AclDenied,
                "you cannot read any paths in this change",
            ));
        }
        let tc = self.tip_config(repo)?;
        let state = self.approval_state(repo, &tc, (cid, &meta), (&tip, &tip_rev), None)?;
        let missing_approvals: Vec<Value> = state
            .missing
            .into_iter()
            .filter(|m| {
                m.get("path")
                    .and_then(Value::as_str)
                    .is_none_or(|p| self.can_read(c, repo, p))
            })
            .collect();
        Ok(ChangeStatusView {
            change_id: cid_str(cid),
            change_prefix: self.prefix_of(repo, cid),
            status: status_str(meta.status).to_owned(),
            rev_id: tip,
            description: meta.description.clone(),
            owner: meta.owner_user_id.clone(),
            conflicts: conflict_paths(&tip_rev.changed)
                .into_iter()
                .filter(|p| self.can_read(c, repo, p))
                .collect(),
            approvals: meta.approvals.iter().filter(|a| a.rev == tip).cloned().collect(),
            approvals_satisfied: state.satisfied,
            missing_approvals,
            checks: self.stored_check_runs(repo, cid, &tip)?,
            split_parent: meta.split_parent.as_ref().map(cid_str),
            imported_from: meta.imported_from.clone(),
            revisions: meta.revisions.len(),
        })
    }

    /// `submit(repo, change_id, expected_revision_id, stack)`: lock the change (and unlanded
    /// stack ancestors when `stack == true`) for landing.
    pub fn submit(&self, c: &SessionContext, repo: &str, cid: &ChangeId, expected: &ObjectId, stack: bool) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        mutable_status(&meta, cid)?;
        if *expected != tip {
            return Err(VcsError::new(WireErrorCode::CasMismatch, format!("change moved: expected {expected}, it is now at {tip}")));
        }
        let tip_rev = self.rev(&tip)?;
        self.ensure_change_writer(c, &meta, &tip_rev, cid)?;
        let parent_tree = self.parent_tree(&tip_rev)?;
        let changed = compute_changed_entries(self.store, parent_tree, tip_rev.tree)?;
        self.check_changed_writable(c, repo, &changed, &tc.protected)?;
        let conflicts = conflict_paths(&tip_rev.changed);
        if !conflicts.is_empty() {
            return Err(VcsError::new(WireErrorCode::CheckFailed, format!("resolve conflicts first: {}", conflicts.join(", ")))
                .with_details(json!({"conflicts": conflicts})));
        }

        let mut stack_updates: Vec<(ChangeId, ChangeMeta, ObjectId)> = Vec::new();
        if stack {
            let mut visited = HashSet::new();
            visited.insert(*cid);
            let mut cursor_rev = tip_rev.clone();
            while let Some(parent_rev_id) = cursor_rev.parents.first().copied() {
                let parent_rev = self.rev(&parent_rev_id)?;
                let p_cid = parent_rev.change_id;
                if !visited.insert(p_cid) {
                    break;
                }
                let Some(mut p_meta) = read_change_meta(self.store, repo, &p_cid)? else {
                    break;
                };
                match p_meta.status {
                    ChangeStatus::Landed => break,
                    ChangeStatus::Landing => {
                        cursor_rev = parent_rev;
                        continue;
                    }
                    ChangeStatus::Dropped => {
                        return Err(VcsError::new(
                            WireErrorCode::CasMismatch,
                            format!(
                                "ancestor change {} in stack was dropped; restore or rebase before submitting stack",
                                &p_cid.to_k_to_z()[..8]
                            ),
                        ));
                    }
                    ChangeStatus::Open | ChangeStatus::WaitingOnParent => {}
                }
                let p_tip = p_meta
                    .tip()
                    .ok_or_else(|| VcsError::not_found("ancestor change has no revisions"))?;
                if p_tip != parent_rev_id {
                    return Err(VcsError::new(
                        WireErrorCode::CasMismatch,
                        format!(
                            "ancestor change {} moved to {p_tip} while child is based on {parent_rev_id}; rebase before submitting stack",
                            &p_cid.to_k_to_z()[..8]
                        ),
                    ));
                }
                self.ensure_change_writer(c, &p_meta, &parent_rev, &p_cid)?;
                let p_parent_tree = self.parent_tree(&parent_rev)?;
                let p_changed = compute_changed_entries(self.store, p_parent_tree, parent_rev.tree)?;
                self.check_changed_writable(c, repo, &p_changed, &tc.protected)?;
                let p_conflicts = conflict_paths(&parent_rev.changed);
                if !p_conflicts.is_empty() {
                    return Err(VcsError::new(
                        WireErrorCode::CheckFailed,
                        format!(
                            "resolve conflicts in stack ancestor {} first: {}",
                            &p_cid.to_k_to_z()[..8],
                            p_conflicts.join(", ")
                        ),
                    )
                    .with_details(json!({"conflicts": p_conflicts})));
                }
                p_meta.status = ChangeStatus::Landing;
                stack_updates.push((p_cid, p_meta, p_tip));
                cursor_rev = parent_rev;
            }
            stack_updates.reverse();
        }

        meta.status = ChangeStatus::Landing;
        let mut txn = RefTxn::new(self.store);
        let mut submitted_stack = Vec::with_capacity(stack_updates.len() + 1);
        for (a_cid, a_meta, a_tip) in &stack_updates {
            stage_change_meta(&mut txn.batch, repo, a_cid, a_meta)?;
            submitted_stack.push(json!({"change_id": cid_str(a_cid), "rev": a_tip}));
        }
        stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
        submitted_stack.push(json!({"change_id": cid_str(cid), "rev": tip}));
        self.commit_txn(txn)?;

        for (a_cid, _, a_tip) in &stack_updates {
            self.audit("submit", Some(repo), c, json!({"change_id": cid_str(a_cid), "rev": a_tip, "stack_target": cid_str(cid)}))?;
        }
        self.audit("submit", Some(repo), c, json!({"change_id": cid_str(cid), "rev": tip, "stack": stack}))?;
        Ok(json!({
            "state": "landing",
            "change_id": cid_str(cid),
            "rev": tip,
            "submitted_stack": submitted_stack
        }))
    }

    /// Land a change as the next `main@N` (in-process lander used by workstations, tests and
    /// single-machine brains; the brain's `wot_land` train calls the same pieces). Requires owner
    /// approvals (or self-approval / `auto_approve_if`), no conflicts, and a clean move onto `main@tip`.
    pub fn land(&self, c: &SessionContext, repo: &str, cid: &ChangeId, expected: Option<&ObjectId>) -> VcsResult<LandResult> {
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let tc = self.tip_config(repo)?;
        let (mut meta, tip) = self.change_tip(repo, cid)?;
        if !matches!(meta.status, ChangeStatus::Open | ChangeStatus::Landing) {
            return Err(VcsError::new(WireErrorCode::CasMismatch, format!("change is {}", status_str(meta.status))));
        }
        if let Some(e) = expected
            && *e != tip
        {
            return Err(VcsError::new(WireErrorCode::CasMismatch, format!("change moved: expected {e}, it is now at {tip}")));
        }
        let tip_rev = self.rev(&tip)?;
        let conflicts = conflict_paths(&tip_rev.changed);
        if !conflicts.is_empty() {
            return Err(VcsError::new(WireErrorCode::CheckFailed, format!("resolve conflicts first: {}", conflicts.join(", "))));
        }
        let state = self.approval_state(repo, &tc, (cid, &meta), (&tip, &tip_rev), Some(c))?;
        if !state.satisfied {
            return Err(VcsError::new(
                WireErrorCode::OwnersApprovalMissing,
                "owner approval is missing; ask an owner to run `wot review`",
            )
            .with_details(json!({"missing": state.missing})));
        }
        let main_rev = tc.tip.as_ref().map(|(_, e)| e.revision);
        let mut txn = RefTxn::new(self.store);
        let who = principal_of(c);
        let (final_id, final_rev) = match main_rev {
            Some(m) if tip_rev.parents.first() != Some(&m) => {
                let (rev, clean, preserved) = self.rebase_rev(repo, cid, &tip, &tip_rev, &m, &tc.protected)?;
                if !clean {
                    return Err(VcsError::new(WireErrorCode::CheckFailed, "the change conflicts with main@tip; run `wot sync` and resolve"));
                }
                let new_id = WotObject::Revision(rev.clone()).object_id()?;
                if preserved {
                    let carried: Vec<Approval> = meta.approvals.iter().filter(|a| a.rev == tip).map(|a| Approval { rev: new_id, ..a.clone() }).collect();
                    meta.approvals.extend(carried);
                }
                let id = self.stage_change_rev(&mut txn, repo, cid, &mut meta, Some(tip), &rev, &who, "land_move")?;
                (id, rev)
            }
            _ => (tip, tip_rev),
        };
        let seq = tc.tip.as_ref().map_or(0, |(s, _)| *s) + 1;
        let landed_ns = self.now();
        txn.advance(repo, "main", final_id, &who, landed_ns, &format!("land {}", cid_str(cid)))?;
        txn.main_append(repo, seq, &MainSeqEntry { revision: final_id, tree: final_rev.tree, landed_ns })?;
        meta.status = ChangeStatus::Landed;
        stage_change_meta(&mut txn.batch, repo, cid, &meta)?;
        self.commit_txn(txn)?;
        let closed_issues = self.on_change_landed_auto_close_issues(repo, cid, seq, landed_ns)?;
        self.audit("change_landed", Some(repo), c, json!({"change_id": cid_str(cid), "main_seq": seq, "rev": final_id}))?;
        for num in closed_issues {
            self.audit(
                "issue_updated",
                Some(repo),
                c,
                json!({
                    "num": num,
                    "status": "closed",
                    "reason": "landed",
                    "main_seq": seq,
                    "change_id": cid_str(cid),
                }),
            )?;
        }
        Ok(LandResult { main_seq: seq, rev_id: final_id, tree_id: final_rev.tree })
    }

    /// `radar(repo, paths[])`: open changes touching the paths within `radar_window`.
    pub fn radar(&self, c: &SessionContext, repo: &str, paths: &[String]) -> VcsResult<Vec<Value>> {
        self.check_repo(c, repo)?;
        let cutoff = self.now().saturating_sub(
            i64::try_from(self.cfg.radar_window_secs).unwrap_or(3600).saturating_mul(1_000_000_000),
        );
        let wanted: Vec<String> = paths
            .iter()
            .map(|p| norm_filter_path(p))
            .collect::<VcsResult<Vec<_>>>()?;
        let overlaps = |p: &str| {
            wanted.is_empty()
                || wanted.iter().any(|w| w.is_empty() || p == w || p.starts_with(&format!("{w}/")) || w.starts_with(&format!("{p}/")))
        };
        let idx = self.open_index(repo)?;
        let mut out = Vec::new();
        for (cid, meta) in scan_change_metas(self.store, repo)? {
            if !matches!(meta.status, ChangeStatus::Open | ChangeStatus::Landing) {
                continue;
            }
            let Some(tip) = meta.tip() else { continue };
            let rev = self.rev(&tip)?;
            if rev.timestamps.commit_ns < cutoff {
                continue;
            }
            let hits: Vec<String> = changed_paths(&rev.changed)
                .into_iter()
                .filter(|p| overlaps(p) && self.can_read(c, repo, p))
                .collect();
            if !hits.is_empty() {
                out.push(json!({
                    "change_id": cid_str(&cid),
                    "prefix": idx.display_prefix(cid),
                    "owner": meta.owner_user_id,
                    "by": rev.by.to_principal_string(),
                    "paths": hits,
                    "last_ns": rev.timestamps.commit_ns,
                }));
            }
        }
        Ok(out)
    }

    /// `pin(goal_id, target_ids[])`: GC roots for a goal.
    pub fn pin(&self, c: &SessionContext, goal_id: &str, targets: &[ObjectId]) -> VcsResult<Value> {
        self.ensure_active(c)?;
        if goal_id.is_empty() {
            return Err(VcsError::invalid("pin needs a goal id"));
        }
        let mut m = wot_model::IntKeyMap::new();
        m.insert(0, wot_model::CborValue::Array(targets.iter().map(|t| wot_model::CborValue::bytes(t.as_bytes().to_vec())).collect()));
        self.store.kv_put(KvPartition::Pins, goal_id.as_bytes(), &m.encode()?)?;
        Ok(json!({"goal_id": goal_id, "pinned": targets.len()}))
    }

    /// `unpin(goal_id)`.
    pub fn unpin(&self, c: &SessionContext, goal_id: &str) -> VcsResult<Value> {
        self.ensure_active(c)?;
        let removed = self.store.kv_delete(KvPartition::Pins, goal_id.as_bytes())?;
        Ok(json!({"goal_id": goal_id, "removed": removed}))
    }

    fn release_owner_check(&self, c: &SessionContext, repo: &str) -> VcsResult<TipConfig> {
        let tc = self.tip_config(repo)?;
        let has = self.is_root_owner(&tc, &c.user_id)?;
        check_owner_action(c, has, self.hw_required(&tc), self.cfg.hardware_login_fresh_secs, self.now())?;
        Ok(tc)
    }

    /// Start `release/<name>` at `main@N` (release owner = root owner, own session).
    pub fn release_create(&self, c: &SessionContext, repo: &str, name: &str, main_seq: u64) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        validate_export_name(name)?;
        let _g = self.lock();
        self.release_owner_check(c, repo)?;
        let e = main_entry(self.store, repo, main_seq)?.ok_or_else(|| VcsError::not_found(format!("main@{main_seq} does not exist")))?;
        let ref_name = format!("release/{name}");
        let mut txn = RefTxn::new(self.store);
        txn.cas(&crate::traits::RefCas {
            repo: repo.to_owned(),
            ref_name: ref_name.clone(),
            expected_seq: 0,
            expected_head: None,
            new_rev: e.revision,
            who: principal_of(c),
            when_ns: self.now(),
            reason: format!("release from main@{main_seq}"),
        })?;
        self.commit_txn(txn)?;
        self.audit("release_create", Some(repo), c, json!({"release": name, "main_seq": main_seq}))?;
        Ok(json!({"release": ref_name, "rev": e.revision}))
    }

    /// `release_cherry_pick(repo, release_name, main_seq)`: owner action; must merge cleanly.
    pub fn release_cherry_pick(&self, c: &SessionContext, repo: &str, name: &str, main_seq: u64) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        validate_export_name(name)?;
        let _g = self.lock();
        self.release_owner_check(c, repo)?;
        let ref_name = format!("release/{name}");
        let head = read_ref_head(self.store, repo, &ref_name)?
            .ok_or_else(|| VcsError::not_found(format!("{ref_name} does not exist; create it first")))?;
        let e = main_entry(self.store, repo, main_seq)?.ok_or_else(|| VcsError::not_found(format!("main@{main_seq} does not exist")))?;
        let src = self.rev(&e.revision)?;
        let base_spec = match src.parents.first() {
            Some(p) => MergeBaseSpec::Revision(*p),
            None => MergeBaseSpec::Tree(self.empty_tree()?),
        };
        let ctx = MergeContext {
            base: SideOrigin { change_id: None, main_seq: main_seq.checked_sub(1) },
            rebased: SideOrigin { change_id: None, main_seq: Some(main_seq) },
            onto: SideOrigin { change_id: None, main_seq: None },
        };
        let merged = three_way_merge_trees(self.store, base_spec, RevisionOrTree::Revision(e.revision), RevisionOrTree::Revision(head.head), ctx)?;
        if !merged.is_clean() {
            return Err(VcsError::new(WireErrorCode::CheckFailed, format!("main@{main_seq} does not apply cleanly to {ref_name}")));
        }
        let rev = self.build_rev(
            merged.root_tree_id,
            vec![head.head],
            src.change_id,
            src.description.clone(),
            src.by.clone(),
            src.provenance.clone(),
            vec![e.revision],
            src.co_authors.clone(),
            Some(src.timestamps.author_ns),
        )?;
        let rev_id = self.store.put_model_object(&WotObject::Revision(rev))?;
        let mut txn = RefTxn::new(self.store);
        txn.advance(repo, &ref_name, rev_id, &principal_of(c), self.now(), &format!("cherry-pick main@{main_seq}"))?;
        self.commit_txn(txn)?;
        self.audit("release_cherry_pick", Some(repo), c, json!({"release": name, "main_seq": main_seq, "rev": rev_id}))?;
        Ok(json!({"release": ref_name, "rev": rev_id}))
    }

    /// `merge_rebase {repo, base_rev, head_rev, onto_rev, change_id, by, description, provenance,
    /// co_authors?, predecessors?, timestamps}` (§21.2): stores the merged objects, moves no refs.
    pub fn merge_rebase_json(&self, args: Value) -> VcsResult<Value> {
        #[derive(Deserialize)]
        struct Req {
            #[allow(dead_code)]
            repo: String,
            base_rev: ObjectId,
            head_rev: ObjectId,
            onto_rev: ObjectId,
            change_id: Uuid,
            by: ByChain,
            description: String,
            #[serde(default)]
            provenance: Option<Provenance>,
            #[serde(default)]
            co_authors: Option<Vec<CoAuthor>>,
            #[serde(default)]
            predecessors: Option<Vec<ObjectId>>,
            timestamps: Timestamps,
        }
        let r: Req = serde_json::from_value(args)?;
        let cid = ChangeId::from(r.change_id);
        let base_spec = if r.base_rev == ObjectId::ZERO {
            MergeBaseSpec::Tree(self.empty_tree()?)
        } else {
            MergeBaseSpec::Revision(r.base_rev)
        };
        let ctx = self.merge_context(&r.repo, Some(&r.base_rev), &cid, &r.onto_rev)?;
        let merged = three_way_merge_trees(self.store, base_spec, RevisionOrTree::Revision(r.head_rev), RevisionOrTree::Revision(r.onto_rev), ctx)?;
        let rev = RevisionObject {
            tree: merged.root_tree_id,
            parents: vec![r.onto_rev],
            changed: merged.changed.clone(),
            change_id: cid,
            description: r.description,
            by: r.by,
            provenance: r.provenance.unwrap_or_default(),
            timestamps: r.timestamps,
            git_meta_hash: None,
            co_authors: r.co_authors.unwrap_or_default(),
            predecessors: r.predecessors.unwrap_or_else(|| vec![r.head_rev]),
            git_author: None,
        };
        let head_by = self.rev(&r.head_rev)?.by;
        wot_model::verify_attribution(&rev.by, &head_by, &[&head_by])?;
        let rev_id = self.store.put_model_object(&WotObject::Revision(rev))?;
        Ok(json!({
            "rev_id": rev_id,
            "tree_id": merged.root_tree_id,
            "clean": merged.is_clean(),
            "conflicts": merged.conflicts.iter().map(|c| utf8(&c.path)).collect::<Vec<_>>(),
        }))
    }

    /// `check_get_ratified {repo, main_seq}`: checks and config strictly from `main@tip`.
    pub fn check_get_ratified(&self, repo: &str, main_seq: u64) -> VcsResult<Value> {
        let (tip_seq, checks) = self.ratified_checks(repo)?;
        let tc = self.tip_config(repo)?;
        Ok(json!({
            "main_seq": tip_seq,
            "requested_main_seq": main_seq,
            "stale_request": main_seq != 0 && main_seq != tip_seq,
            "checks": checks,
            "landing_mode": tc.owners.config.checks.landing_mode,
            "registry_allowlist": tc.owners.config.checks.registry_allowlist,
        }))
    }
}

// ─────────────────────────────── `api_call` JSON dispatch ───────────────────────────────

fn req_str<'a>(args: &'a Value, key: &str) -> VcsResult<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| VcsError::invalid(format!("missing string field `{key}`")))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn req_from<T: serde::de::DeserializeOwned>(args: &Value, key: &str) -> VcsResult<T> {
    let v = args
        .get(key)
        .ok_or_else(|| VcsError::invalid(format!("missing field `{key}`")))?;
    Ok(serde_json::from_value(v.clone())?)
}

fn opt_from<T: serde::de::DeserializeOwned>(args: &Value, key: &str) -> VcsResult<Option<T>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(serde_json::from_value(v.clone())?)),
    }
}

fn parse_verdict(s: &str) -> VcsResult<Verdict> {
    match s {
        "approve" | "Approve" => Ok(Verdict::Approve),
        "reject" | "Reject" => Ok(Verdict::Reject),
        "request_changes" | "RequestChanges" | "request-changes" => Ok(Verdict::RequestChanges),
        other => Err(VcsError::invalid(format!("invalid verdict `{other}`"))),
    }
}

#[derive(Debug, Clone)]
enum SplitItemSelector {
    Path(String),
    Hunks {
        path: String,
        hunks: Vec<SplitHunkRange>,
    },
}

#[derive(Debug, Clone)]
enum SplitHunkRange {
    GroupIndex(usize),
    LineSpan {
        start_line: usize,
        end_line: usize,
    },
    UnifiedCoords {
        old_start: Option<usize>,
        old_count: Option<usize>,
        new_start: Option<usize>,
        new_count: Option<usize>,
    },
}

fn parse_split_item_selectors(raw: &[Value]) -> VcsResult<Vec<SplitItemSelector>> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        if let Some(s) = item.as_str() {
            out.push(SplitItemSelector::Path(s.to_owned()));
            continue;
        }
        let Some(obj) = item.as_object() else {
            return Err(VcsError::invalid(
                "split selector must be a path string or `{path, hunks?}` object",
            ));
        };
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| VcsError::invalid("split selector object missing string `path`"))?
            .to_owned();
        match obj.get("hunks") {
            None | Some(Value::Null) => {
                out.push(SplitItemSelector::Path(path));
            }
            Some(Value::Array(arr)) => {
                let mut hunks = Vec::with_capacity(arr.len());
                for h in arr {
                    if let Some(idx) = h.as_u64() {
                        let idx_usize = usize::try_from(idx)
                            .map_err(|_| VcsError::invalid("hunk index overflow"))?;
                        hunks.push(SplitHunkRange::GroupIndex(idx_usize));
                    } else if let Some(pair) = h.as_array() {
                        if pair.len() != 2 {
                            return Err(VcsError::invalid(
                                "array hunk selector must be `[start_line, end_line]`",
                            ));
                        }
                        let s = pair[0]
                            .as_u64()
                            .and_then(|n| usize::try_from(n).ok())
                            .filter(|&n| n >= 1)
                            .ok_or_else(|| VcsError::invalid("hunk `start_line` must be >= 1"))?;
                        let e = pair[1]
                            .as_u64()
                            .and_then(|n| usize::try_from(n).ok())
                            .filter(|&n| n >= s)
                            .ok_or_else(|| {
                                VcsError::invalid("hunk `end_line` must be >= `start_line`")
                            })?;
                        hunks.push(SplitHunkRange::LineSpan {
                            start_line: s,
                            end_line: e,
                        });
                    } else if let Some(hobj) = h.as_object() {
                        if hobj.get("selected").and_then(Value::as_bool) == Some(false) {
                            continue;
                        }
                        if let Some(idx) = hobj
                            .get("index")
                            .or_else(|| hobj.get("hunk"))
                            .or_else(|| hobj.get("hunk_idx"))
                            .and_then(Value::as_u64)
                        {
                            let idx_usize = usize::try_from(idx)
                                .map_err(|_| VcsError::invalid("hunk index overflow"))?;
                            hunks.push(SplitHunkRange::GroupIndex(idx_usize));
                        } else if hobj.contains_key("start_line")
                            || hobj.contains_key("end_line")
                            || hobj.contains_key("start")
                            || hobj.contains_key("end")
                        {
                            let s = hobj
                                .get("start_line")
                                .or_else(|| hobj.get("start"))
                                .and_then(Value::as_u64)
                                .and_then(|n| usize::try_from(n).ok())
                                .filter(|&n| n >= 1)
                                .ok_or_else(|| {
                                    VcsError::invalid("hunk `start_line` must be >= 1")
                                })?;
                            let e = hobj
                                .get("end_line")
                                .or_else(|| hobj.get("end"))
                                .and_then(Value::as_u64)
                                .and_then(|n| usize::try_from(n).ok())
                                .filter(|&n| n >= s)
                                .ok_or_else(|| {
                                    VcsError::invalid("hunk `end_line` must be >= `start_line`")
                                })?;
                            hunks.push(SplitHunkRange::LineSpan {
                                start_line: s,
                                end_line: e,
                            });
                        } else if hobj.contains_key("old_start") || hobj.contains_key("new_start") {
                            let parse_opt = |k: &str| {
                                hobj.get(k)
                                    .and_then(Value::as_u64)
                                    .and_then(|n| usize::try_from(n).ok())
                            };
                            hunks.push(SplitHunkRange::UnifiedCoords {
                                old_start: parse_opt("old_start"),
                                old_count: parse_opt("old_count"),
                                new_start: parse_opt("new_start"),
                                new_count: parse_opt("new_count"),
                            });
                        } else {
                            return Err(VcsError::invalid(
                                "hunk selector object must specify `index`, `start_line`/`end_line`, or `old_start`/`new_start`",
                            ));
                        }
                    } else {
                        return Err(VcsError::invalid(
                            "hunk selector must be an index integer, `[start, end]` pair, or range object",
                        ));
                    }
                }
                out.push(SplitItemSelector::Hunks { path, hunks });
            }
            Some(_) => {
                return Err(VcsError::invalid("`hunks` must be an array"));
            }
        }
    }
    Ok(out)
}

fn apply_selected_hunk_ranges(
    path: &str,
    old_str: &str,
    new_str: &str,
    ranges: &[SplitHunkRange],
) -> VcsResult<String> {
    let diff = similar::TextDiff::from_lines(old_str, new_str);
    let groups = diff.grouped_ops(3);
    if groups.is_empty() {
        return Ok(old_str.to_owned());
    }
    for r in ranges {
        if let SplitHunkRange::GroupIndex(idx) = r
            && *idx >= groups.len()
        {
            return Err(VcsError::invalid(format!(
                "hunk index {idx} out of range for `{path}` ({} hunks)",
                groups.len()
            )));
        }
    }

    let mut selected_group_indices = BTreeSet::new();
    let mut line_spans = Vec::new();
    for r in ranges {
        match r {
            SplitHunkRange::GroupIndex(idx) => {
                selected_group_indices.insert(*idx);
            }
            SplitHunkRange::LineSpan {
                start_line,
                end_line,
            } => {
                line_spans.push((*start_line, *end_line));
            }
            SplitHunkRange::UnifiedCoords {
                old_start,
                old_count,
                new_start,
                new_count,
            } => {
                let mut matched_group = false;
                for (gi, group) in groups.iter().enumerate() {
                    let (Some(first), Some(last)) = (group.first(), group.last()) else {
                        continue;
                    };
                    let g_old_start = first.old_range().start + 1;
                    let g_old_count = last.old_range().end.saturating_sub(first.old_range().start);
                    let g_new_start = first.new_range().start + 1;
                    let g_new_count = last.new_range().end.saturating_sub(first.new_range().start);
                    let old_ok = old_start.is_none_or(|s| s == g_old_start)
                        && old_count.is_none_or(|c| c == g_old_count);
                    let new_ok = new_start.is_none_or(|s| s == g_new_start)
                        && new_count.is_none_or(|c| c == g_new_count);
                    if old_ok && new_ok {
                        selected_group_indices.insert(gi);
                        matched_group = true;
                    }
                }
                if !matched_group {
                    if let Some(ns) = new_start {
                        let nc = new_count.unwrap_or(1).max(1);
                        line_spans.push((*ns, ns + nc - 1));
                    } else if let Some(os) = old_start {
                        let oc = old_count.unwrap_or(1).max(1);
                        line_spans.push((*os, os + oc - 1));
                    }
                }
            }
        }
    }

    let mut selected_op_ranges: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> = Vec::new();
    for &gi in &selected_group_indices {
        for op in &groups[gi] {
            if !matches!(op, similar::DiffOp::Equal { .. }) {
                selected_op_ranges.push((op.old_range(), op.new_range()));
            }
        }
    }

    let mut out = String::with_capacity(new_str.len());
    for op in diff.ops() {
        let op_in_selected_group = !matches!(op, similar::DiffOp::Equal { .. })
            && selected_op_ranges
                .iter()
                .any(|(or, nr)| *or == op.old_range() && *nr == op.new_range());
        let anchor_new_line = op.new_range().start + 1;
        for ch in diff.iter_changes(op) {
            match ch.tag() {
                similar::ChangeTag::Equal => {
                    out.push_str(ch.value());
                }
                similar::ChangeTag::Insert => {
                    let new_ln = ch.new_index().map_or(anchor_new_line, |i| i + 1);
                    let take = op_in_selected_group
                        || line_spans.iter().any(|&(s, e)| new_ln >= s && new_ln <= e);
                    if take {
                        out.push_str(ch.value());
                    }
                }
                similar::ChangeTag::Delete => {
                    let old_ln = ch.old_index().map_or(1, |i| i + 1);
                    let drop_line = op_in_selected_group
                        || line_spans.iter().any(|&(s, e)| {
                            (old_ln >= s && old_ln <= e)
                                || (anchor_new_line >= s && anchor_new_line <= e)
                        });
                    if !drop_line {
                        out.push_str(ch.value());
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_log_range_seq_bound(raw: &str, empty_default: u64) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(empty_default);
    }
    if matches!(trimmed, "main@tip" | "main" | "tip") {
        return Some(u64::MAX);
    }
    trimmed
        .strip_prefix("main@")
        .unwrap_or(trimmed)
        .parse::<u64>()
        .ok()
}

fn apply_log_range_filter(out: &mut Vec<LogEntry>, range: &str) -> bool {
    if let Some((lo_raw, hi_raw)) = range.split_once("..") {
        if let (Some(lo), Some(hi)) = (
            parse_log_range_seq_bound(lo_raw, 0),
            parse_log_range_seq_bound(hi_raw, u64::MAX),
        ) {
            out.retain(|e| e.seq.is_some_and(|s| s >= lo && s <= hi));
            return true;
        }
        return false;
    }
    if let Ok(lim) = range.trim().trim_start_matches("limit:").parse::<usize>() {
        out.truncate(lim);
        return true;
    }
    false
}

fn parse_page_offset_cursor(cursor: Option<&str>, total: usize) -> VcsResult<usize> {
    let Some(raw) = cursor.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    let num_str = raw.strip_prefix("offset:").unwrap_or(raw);
    let idx: usize = num_str
        .parse()
        .map_err(|_| VcsError::invalid(format!("invalid pagination cursor `{raw}`")))?;
    Ok(idx.min(total))
}

fn parse_commit_edits(raw: &Value, payload: &[u8]) -> VcsResult<Vec<Edit>> {
    let arr = raw
        .as_array()
        .ok_or_else(|| VcsError::invalid("commit `edits` must be an array"))?;
    let mut edits = Vec::with_capacity(arr.len());
    let mut offset = 0usize;
    let mut used_payload = false;

    for item in arr {
        let kind = req_str(item, "kind")?;
        match kind {
            "write_bytes" => {
                if item.get("data_b64").is_some() || item.get("content_b64").is_some() {
                    return Err(VcsError::invalid(
                        "commit `write_bytes` must pass bytes via RawPayload or `upload_id`, never base64",
                    ));
                }
                let path = req_str(item, "path")?.to_owned();
                let executable = opt_from(item, "executable")?;
                let content = if let Some(uid) = opt_str(item, "upload_id") {
                    Content::Upload(uid.to_owned())
                } else {
                    let len = match item.get("total_bytes").and_then(Value::as_u64) {
                        Some(n) => usize::try_from(n).map_err(|_| {
                            VcsError::new(WireErrorCode::SizeLimitExceeded, "total_bytes too large")
                        })?,
                        None if arr.len() == 1 => payload.len(),
                        None => return Err(VcsError::invalid("write_bytes requires `total_bytes` or `upload_id`")),
                    };
                    let end = offset.checked_add(len).ok_or_else(|| {
                        VcsError::new(WireErrorCode::SizeLimitExceeded, "payload slice overflow")
                    })?;
                    if end > payload.len() {
                        return Err(VcsError::new(
                            WireErrorCode::MissingObject,
                            format!(
                                "commit write_bytes for `{path}` expected {len} payload bytes, only {} available",
                                payload.len().saturating_sub(offset)
                            ),
                        ));
                    }
                    used_payload = true;
                    let slice = payload[offset..end].to_vec();
                    offset = end;
                    Content::Bytes(slice)
                };
                edits.push(Edit::WriteBytes {
                    path,
                    content,
                    executable,
                });
            }
            "chmod" => {
                let path = req_str(item, "path")?.to_owned();
                let executable = req_from(item, "executable")?;
                edits.push(Edit::Chmod { path, executable });
            }
            "delete" => {
                edits.push(Edit::Delete {
                    path: req_str(item, "path")?.to_owned(),
                });
            }
            "rename" => {
                edits.push(Edit::Rename {
                    old_path: req_str(item, "old_path")?.to_owned(),
                    new_path: req_str(item, "new_path")?.to_owned(),
                });
            }
            "replace_exact" => {
                edits.push(Edit::ReplaceExact {
                    path: req_str(item, "path")?.to_owned(),
                    old_text: req_str(item, "old_text")?.to_owned(),
                    new_text: req_str(item, "new_text")?.to_owned(),
                });
            }
            other => {
                return Err(VcsError::invalid(format!("unknown commit edit kind `{other}`")));
            }
        }
    }

    if used_payload && offset != payload.len() {
        return Err(VcsError::invalid(format!(
            "commit payload length mismatch: consumed {offset} bytes, received {}",
            payload.len()
        )));
    }
    Ok(edits)
}

impl WotVcsEngine<'_> {
    /// Dispatch a §7 / §21.2 method from `wotd → wot-engine` `api_call` (`args` JSON + `payload`).
    pub fn api_call(
        &self,
        method: &str,
        c: &SessionContext,
        args: Value,
        payload: &[u8],
    ) -> VcsResult<ApiReply> {
        self.ensure_active(c)?;
        let canonical = canonicalize_api_method(method);
        if let Some(allow) = &c.grant.cli_allow
            && !api_method_allowed(allow, method)
            && !api_method_allowed(allow, canonical)
        {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                format!("method `{method}` is not in this session's cli_allow grant"),
            ));
        }
        match canonical {
            "read" => {
                let repo = req_str(&args, "repo")?;
                let path = req_str(&args, "path")?;
                let at: At = req_from(&args, "at")?;
                self.read_streamed(repo, path, &at, c)
            }
            "list" => {
                let repo = req_str(&args, "repo")?;
                let dir = opt_str(&args, "dir")
                    .or_else(|| opt_str(&args, "path"))
                    .unwrap_or("");
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let cursor = opt_str(&args, "cursor");
                let limit: Option<usize> = opt_from(&args, "limit")?;
                let all_entries = self.list(repo, dir, &at, c)?;
                let start = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
                    None => 0,
                    Some(cur) => {
                        if let Some(num) = cur.strip_prefix("offset:") {
                            num.parse::<usize>()
                                .map_err(|_| VcsError::invalid(format!("invalid cursor `{cur}`")))?
                                .min(all_entries.len())
                        } else if let Some(pos) = all_entries.iter().position(|e| e.name.as_str() > cur) {
                            pos
                        } else if let Ok(idx) = cur.parse::<usize>() {
                            idx.min(all_entries.len())
                        } else {
                            all_entries.len()
                        }
                    }
                };
                let sliced = &all_entries[start..];
                let (entries, next_cursor) = match limit {
                    Some(lim) => {
                        let cap = lim.clamp(1, 500);
                        if sliced.len() > cap {
                            let page = sliced[..cap].to_vec();
                            let next = page.last().map(|e| e.name.clone());
                            (page, next)
                        } else {
                            (sliced.to_vec(), None)
                        }
                    }
                    None if cursor.is_some() => {
                        let cap = 500usize;
                        if sliced.len() > cap {
                            let page = sliced[..cap].to_vec();
                            let next = page.last().map(|e| e.name.clone());
                            (page, next)
                        } else {
                            (sliced.to_vec(), None)
                        }
                    }
                    None => (all_entries, None),
                };
                Ok(ApiReply::json(json!({
                    "dir": norm_dir_path(dir)?,
                    "at": at,
                    "entries": entries,
                    "next_cursor": next_cursor,
                })))
            }
            "stat" => {
                let repo = req_str(&args, "repo")?;
                let path = req_str(&args, "path")?;
                let at: At = req_from(&args, "at")?;
                Ok(ApiReply::json(serde_json::to_value(self.stat(repo, path, &at, c)?)?))
            }
            "diff" => {
                let repo = req_str(&args, "repo")?;
                let a: At = opt_from(&args, "a")?.unwrap_or(At::MainTip);
                let b: At = opt_from(&args, "b")?.unwrap_or(At::MainTip);
                let paths: Option<Vec<String>> = opt_from(&args, "paths")?;
                let cursor = opt_str(&args, "cursor");
                let max_bytes: Option<usize> = opt_from(&args, "max_bytes")?;
                let all_changes = self.diff(repo, &a, &b, paths.as_deref(), c)?;
                let start = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
                    None => 0,
                    Some(cur) => {
                        if let Some(num) = cur.strip_prefix("offset:") {
                            num.parse::<usize>()
                                .map_err(|_| VcsError::invalid(format!("invalid cursor `{cur}`")))?
                                .min(all_changes.len())
                        } else if let Some(pos) = all_changes.iter().position(|ch| ch.path.as_str() > cur) {
                            pos
                        } else if let Ok(idx) = cur.parse::<usize>() {
                            idx.min(all_changes.len())
                        } else {
                            all_changes.len()
                        }
                    }
                };
                let mut page = Vec::new();
                let mut truncated = false;
                let mut next_cursor = None;
                if let Some(budget) = max_bytes {
                    let budget = budget.max(1);
                    let mut used = 0usize;
                    for (rel_idx, ch) in all_changes[start..].iter().enumerate() {
                        let item_bytes = ch.path.len()
                            + ch.op.len()
                            + ch.unified.as_ref().map_or(0, String::len)
                            + 32;
                        if !page.is_empty() && used.saturating_add(item_bytes) > budget {
                            truncated = true;
                            next_cursor = Some(format!("offset:{}", start + rel_idx));
                            break;
                        }
                        let mut item = ch.clone();
                        if let Some(u) = &item.unified
                            && used.saturating_add(item_bytes) > budget
                        {
                            let overhead = ch.path.len() + ch.op.len() + 32;
                            let keep = budget.saturating_sub(used).saturating_sub(overhead);
                            let mut boundary = keep.min(u.len());
                            while boundary > 0 && !u.is_char_boundary(boundary) {
                                boundary -= 1;
                            }
                            item.unified = Some(u[..boundary].to_owned());
                            page.push(item);
                            truncated = true;
                            if start + rel_idx + 1 < all_changes.len() {
                                next_cursor = Some(format!("offset:{}", start + rel_idx + 1));
                            }
                            break;
                        }
                        used = used.saturating_add(item_bytes);
                        page.push(item);
                    }
                } else {
                    page.extend_from_slice(&all_changes[start..]);
                }
                Ok(ApiReply::json(json!({
                    "a": a,
                    "b": b,
                    "changes": page,
                    "files": page,
                    "truncated": truncated,
                    "next_cursor": next_cursor,
                })))
            }
            "show" => {
                let repo = req_str(&args, "repo")?;
                let rev: ObjectId = req_from(&args, "rev")?;
                Ok(ApiReply::json(serde_json::to_value(self.show(repo, &rev, c)?)?))
            }
            "log" => {
                let repo = req_str(&args, "repo")?;
                let target = opt_str(&args, "revset_or_path")
                    .or_else(|| opt_str(&args, "revset"))
                    .or_else(|| opt_str(&args, "path"))
                    .filter(|s| !s.trim().is_empty());
                let range: Option<String> = opt_from(&args, "range")?;
                let cursor = opt_str(&args, "cursor");
                let limit: Option<usize> = opt_from(&args, "limit")?;
                let all_entries = match target {
                    Some(t) => self.log(repo, t, range.as_deref(), c)?,
                    None => {
                        self.check_repo(c, repo)?;
                        let mut mains = crate::traits::main_entries_since(self.store, repo, 0)?;
                        if mains.is_empty() {
                            match range.as_deref() {
                                Some(rng) => self.log(repo, rng, None, c).or_else(|_| {
                                    self.log(repo, "all()", Some(rng), c)
                                })?,
                                None => self.log(repo, "all()", None, c)?,
                            }
                        } else {
                            mains.reverse();
                            let mut out = Vec::with_capacity(mains.len());
                            for (seq, e) in mains {
                                let (entry, rev) =
                                    self.log_entry(repo, e.revision, Some(seq), None)?;
                                let ps = changed_paths(&rev.changed);
                                if !ps.is_empty() && !ps.iter().any(|p| self.can_read(c, repo, p)) {
                                    continue;
                                }
                                out.push(entry);
                            }
                            if let Some(ref rng) = range
                                && !apply_log_range_filter(&mut out, rng)
                            {
                                out = self.log(repo, rng, None, c)?;
                            }
                            out
                        }
                    }
                };
                let start = parse_page_offset_cursor(cursor, all_entries.len())?;
                let sliced = &all_entries[start..];
                let (entries, next_cursor) = match limit {
                    Some(lim) => {
                        let cap = lim.clamp(1, 200);
                        if sliced.len() > cap {
                            (
                                sliced[..cap].to_vec(),
                                Some(format!("offset:{}", start + cap)),
                            )
                        } else {
                            (sliced.to_vec(), None)
                        }
                    }
                    None if cursor.is_some() => {
                        let cap = 50usize;
                        if sliced.len() > cap {
                            (
                                sliced[..cap].to_vec(),
                                Some(format!("offset:{}", start + cap)),
                            )
                        } else {
                            (sliced.to_vec(), None)
                        }
                    }
                    None => (all_entries, None),
                };
                let truncated = next_cursor.is_some();
                Ok(ApiReply::json(json!({
                    "entries": entries,
                    "items": entries,
                    "truncated": truncated,
                    "next_cursor": next_cursor,
                })))
            }
            "blame" => {
                let repo = req_str(&args, "repo")?;
                let path = req_str(&args, "path")?;
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let start_line: Option<u32> = opt_from(&args, "start_line")?;
                let end_line: Option<u32> = opt_from(&args, "end_line")?;
                let lines = self.blame_range(repo, path, &at, start_line, end_line, c)?;
                let first_ln = start_line.or_else(|| lines.first().map(|l| l.line_no));
                let last_ln = end_line.or_else(|| lines.last().map(|l| l.line_no));
                Ok(ApiReply::json(json!({
                    "path": path,
                    "at": at,
                    "lines": lines,
                    "start_line": first_ln,
                    "end_line": last_ln,
                })))
            }
            "merge_base" => {
                let repo = req_str(&args, "repo")?;
                let a: At = req_from(&args, "a")?;
                let b: At = req_from(&args, "b")?;
                let mb = self.merge_base(repo, &a, &b, c)?;
                let main_seq = match mb {
                    Some(ref id) => self.seq_of(repo, id)?,
                    None => None,
                };
                Ok(ApiReply::json(json!({
                    "merge_base": mb,
                    "rev": mb,
                    "main_seq": main_seq,
                })))
            }
            "resolve_prefix" => {
                let repo = req_str(&args, "repo")?;
                let prefix = opt_str(&args, "k_to_z_prefix")
                    .or_else(|| opt_str(&args, "prefix"))
                    .ok_or_else(|| VcsError::invalid("missing `k_to_z_prefix`"))?;
                Ok(ApiReply::json(json!({"change_ids": self.resolve_prefix(repo, prefix, c)?})))
            }
            "search" => {
                let repo = req_str(&args, "repo")?;
                let regex = req_str(&args, "regex")?;
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let opts = SearchV2Options {
                    fixed_strings: opt_from(&args, "fixed_strings")?.unwrap_or(false),
                    paths: opt_from(&args, "paths")?,
                    limit: opt_from(&args, "limit")?,
                    cursor: opt_from(&args, "cursor")?,
                    byte_budget: opt_from(&args, "byte_budget")?,
                    overlay: parse_inline_overlay_arg(&args)?,
                };
                Ok(ApiReply::json(self.search_v2(repo, regex, &at, &opts, c)?))
            }
            "findings" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let rev: Option<ObjectId> = opt_from(&args, "rev")?;
                Ok(ApiReply::json(json!({"findings": self.findings(repo, &cid, rev, c)?})))
            }
            "symbols" => {
                let repo = req_str(&args, "repo")?;
                let name = opt_str(&args, "name").unwrap_or("");
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let opts = SymbolsV2Options {
                    prefix: opt_from(&args, "prefix")?.unwrap_or(false),
                    kind: opt_from(&args, "kind")?,
                    role: opt_from(&args, "role")?,
                    paths: opt_from(&args, "paths")?,
                    limit: opt_from(&args, "limit")?,
                    cursor: opt_from(&args, "cursor")?,
                    byte_budget: opt_from(&args, "byte_budget")?,
                    overlay: parse_inline_overlay_arg(&args)?,
                };
                Ok(ApiReply::json(self.symbols_v2(repo, name, &at, &opts, c)?))
            }
            "symbols_ingest" => {
                let repo = req_str(&args, "repo")?;
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let decoded;
                let scip_bytes = if !payload.is_empty() {
                    payload
                } else if let Some(b64) = opt_from::<String>(&args, "scip_b64")? {
                    decoded = base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| VcsError::invalid("invalid base64 in `scip_b64`"))?;
                    decoded.as_slice()
                } else {
                    return Err(VcsError::invalid(
                        "symbols_ingest requires raw payload bytes or `scip_b64`",
                    ));
                };
                Ok(ApiReply::json(serde_json::to_value(
                    self.symbols_ingest(c, repo, &at, scip_bytes)?,
                )?))
            }
            "map" => {
                let repo = req_str(&args, "repo")?;
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let opts = MapV2Options {
                    paths: opt_from(&args, "paths")?,
                    depth: opt_from(&args, "depth")?,
                    detail: opt_from(&args, "detail")?,
                    budget_tokens: opt_from(&args, "budget_tokens")?,
                    byte_budget: opt_from(&args, "byte_budget")?,
                    compare: opt_from(&args, "compare")?,
                    refresh: opt_from(&args, "refresh")?.unwrap_or(false),
                    overlay: parse_inline_overlay_arg(&args)?,
                };
                Ok(ApiReply::json(self.map_v2(repo, &at, &opts, c)?))
            }
            "impact" => {
                let repo = req_str(&args, "repo")?;
                let at: At = opt_from(&args, "at")?.unwrap_or(At::MainTip);
                let opts = ImpactV2Options {
                    symbols: opt_from(&args, "symbols")?.unwrap_or_default(),
                    paths: opt_from(&args, "paths")?.unwrap_or_default(),
                    from: opt_from(&args, "from")?,
                    to: opt_from(&args, "to")?,
                    direction: opt_from(&args, "direction")?,
                    depth: opt_from(&args, "depth")?,
                    limit: opt_from(&args, "limit")?,
                    cursor: opt_from(&args, "cursor")?,
                    budget_tokens: opt_from(&args, "budget_tokens")?,
                    byte_budget: opt_from(&args, "byte_budget")?,
                    include_heuristic: opt_from(&args, "include_heuristic")?.unwrap_or(false),
                    cold_index: opt_from(&args, "cold_index")?.unwrap_or(false),
                    overlay: parse_inline_overlay_arg(&args)?,
                };
                Ok(ApiReply::json(self.impact_v2(repo, &at, &opts, c)?))
            }
            "commit" => {
                let repo = req_str(&args, "repo")?.to_owned();
                let base_rev: Option<ObjectId> = opt_from(&args, "base_rev")?;
                let change_id = opt_str(&args, "change_id")
                    .map(|s| self.parse_change(&repo, s))
                    .transpose()?;
                let expected_change_rev: Option<ObjectId> = opt_from(&args, "expected_change_rev")?;
                let edits_val = args
                    .get("edits")
                    .ok_or_else(|| VcsError::invalid("missing `edits`"))?;
                let edits = parse_commit_edits(edits_val, payload)?;
                let description = opt_str(&args, "description").unwrap_or("").to_owned();
                let provenance: Provenance = opt_from(&args, "provenance")?.unwrap_or_default();
                let res = self.commit(
                    c,
                    &CommitRequest {
                        repo,
                        base_rev,
                        change_id,
                        expected_change_rev,
                        edits,
                        description,
                        provenance,
                    },
                )?;
                Ok(ApiReply::json(serde_json::to_value(res)?))
            }
            "change_create" => {
                let repo = req_str(&args, "repo")?;
                let ws_id = opt_str(&args, "ws_id").unwrap_or("");
                let desc = opt_str(&args, "description").unwrap_or("");
                let base: Option<At> = opt_from(&args, "base")?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.change_create(c, repo, ws_id, desc, base.as_ref())?,
                )?))
            }
            "change_amend" => {
                let repo = req_str(&args, "repo")?;
                let ws_id = req_str(&args, "ws_id")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let expected_rev: ObjectId = req_from(&args, "expected_rev")?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.change_amend(c, repo, ws_id, &cid, &expected_rev)?,
                )?))
            }
            "move_change" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let onto: ObjectId = if let Some(v) = args.get("onto_rev") {
                    if let Some(s) = v.as_str()
                        && let Ok(at) = At::from_str(s)
                    {
                        self.resolve_at(repo, &at, c)?
                            .rev
                            .ok_or_else(|| VcsError::not_found("target revision does not exist"))?
                    } else {
                        serde_json::from_value(v.clone())?
                    }
                } else if let Some(at) = opt_from::<At>(&args, "onto")? {
                    self.resolve_at(repo, &at, c)?
                        .rev
                        .ok_or_else(|| VcsError::not_found("target revision does not exist"))?
                } else {
                    return Err(VcsError::invalid("missing `onto_rev`"));
                };
                Ok(ApiReply::json(serde_json::to_value(
                    self.move_change(c, repo, &cid, &onto)?,
                )?))
            }
            "split_change" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let raw = args
                    .get("paths_or_hunks")
                    .or_else(|| args.get("paths"))
                    .and_then(Value::as_array)
                    .ok_or_else(|| VcsError::invalid("missing `paths_or_hunks` array"))?;
                let selectors = parse_split_item_selectors(raw)?;
                let first_desc = args.get("first_description").and_then(Value::as_str);
                let second_desc = args.get("second_description").and_then(Value::as_str);
                Ok(ApiReply::json(self.split_change_with_selectors(
                    c,
                    repo,
                    &cid,
                    &selectors,
                    first_desc,
                    second_desc,
                )?))
            }
            "split_by_owner" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                Ok(ApiReply::json(self.split_by_owner(c, repo, &cid)?))
            }
            "fold_change" => {
                let repo = req_str(&args, "repo")?;
                let dst = self.parse_change(repo, req_str(&args, "dst")?)?;
                let src = self.parse_change(repo, req_str(&args, "src")?)?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.fold_change(c, repo, &dst, &src)?,
                )?))
            }
            "describe" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let text = req_str(&args, "text")?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.describe(c, repo, &cid, text)?,
                )?))
            }
            "undo_change" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let target: Option<ObjectId> = opt_from(&args, "target_rev")?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.undo_change(c, repo, &cid, target)?,
                )?))
            }
            "resolve_conflict" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let path = req_str(&args, "path")?;
                let res_val = args
                    .get("resolution")
                    .ok_or_else(|| VcsError::invalid("missing `resolution`"))?;
                let wire: wot_proto::ConflictChoice = serde_json::from_value(res_val.clone())?;
                let choice = ResolveChoice::from_wire(&wire, (!payload.is_empty()).then_some(payload))?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.resolve_conflict(c, repo, &cid, path, choice)?,
                )?))
            }
            "drop_change" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                Ok(ApiReply::json(self.drop_change(c, repo, &cid)?))
            }
            "export_name_set" => {
                let repo = req_str(&args, "repo")?;
                let name = req_str(&args, "name")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                Ok(ApiReply::json(self.export_name_set(c, repo, name, &cid)?))
            }
            "export_name_list" => {
                let repo = req_str(&args, "repo")?;
                Ok(ApiReply::json(json!({"export_names": self.export_name_list(c, repo)?})))
            }
            "export_name_delete" => {
                let repo = req_str(&args, "repo")?;
                let name = req_str(&args, "name")?;
                Ok(ApiReply::json(self.export_name_delete(c, repo, name)?))
            }
            "handoff" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let target = opt_str(&args, "target")
                    .or_else(|| opt_str(&args, "target_principal"))
                    .ok_or_else(|| VcsError::invalid("missing `target`"))?;
                let note: Option<String> = opt_from(&args, "note")?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.handoff(c, repo, &cid, target, note.as_deref())?,
                )?))
            }
            "approve" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let rev: ObjectId = req_from(&args, "revision_id")?;
                let verdict = parse_verdict(req_str(&args, "verdict")?)?;
                Ok(ApiReply::json(self.approve(c, repo, &cid, &rev, verdict)?))
            }
            "comment" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let rev: ObjectId = match opt_from(&args, "revision_id")? {
                    Some(r) => r,
                    None => self.change_tip(repo, &cid)?.1,
                };
                let path: Option<String> = opt_from(&args, "path")?;
                let line: Option<u32> = opt_from(&args, "line")?;
                let body: Option<String> = opt_from(&args, "body")?;
                let thread: Option<Uuid> = opt_from(&args, "thread_id")?;
                let upload_ids: Vec<String> = opt_from(&args, "upload_ids")?.unwrap_or_default();
                Ok(ApiReply::json(self.comment_with_attachments(
                    c,
                    repo,
                    &cid,
                    &rev,
                    path.as_deref(),
                    line,
                    body.as_deref().unwrap_or(""),
                    thread,
                    &upload_ids,
                )?))
            }
            "comments" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let cursor = opt_str(&args, "cursor");
                let limit: Option<usize> = opt_from(&args, "limit")?;
                let all_threads = self.comments(c, repo, &cid)?;
                let start = parse_page_offset_cursor(cursor, all_threads.len())?;
                let sliced = &all_threads[start..];
                let (threads, next_cursor) = match limit {
                    Some(lim) => {
                        let cap = lim.clamp(1, 200);
                        if sliced.len() > cap {
                            (
                                sliced[..cap].to_vec(),
                                Some(format!("offset:{}", start + cap)),
                            )
                        } else {
                            (sliced.to_vec(), None)
                        }
                    }
                    None => (sliced.to_vec(), None),
                };
                Ok(ApiReply::json(json!({
                    "change_id": cid_str(&cid),
                    "threads": threads,
                    "next_cursor": next_cursor,
                })))
            }
            "comment_resolve" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let thread_id: Uuid = req_from(&args, "thread_id")?;
                let resolved = opt_from(&args, "resolved")?.unwrap_or(true);
                Ok(ApiReply::json(
                    self.comment_resolve(c, repo, &cid, &thread_id, resolved)?,
                ))
            }
            "check" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let affected = opt_from(&args, "affected")?.unwrap_or(true);
                let dry_run = opt_from(&args, "dry_run")?.unwrap_or(false);
                if dry_run {
                    Ok(ApiReply::json(serde_json::to_value(
                        self.check_dry_run(c, repo, &cid, affected)?,
                    )?))
                } else {
                    Ok(ApiReply::json(serde_json::to_value(
                        self.check(c, repo, &cid, affected)?,
                    )?))
                }
            }
            "submit" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let exp: ObjectId = req_from(&args, "expected_revision_id")?;
                let stack = opt_from(&args, "stack")?.unwrap_or(false);
                Ok(ApiReply::json(self.submit(c, repo, &cid, &exp, stack)?))
            }
            "land" => {
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let exp: Option<ObjectId> = opt_from(&args, "expected_revision_id")?;
                Ok(ApiReply::json(serde_json::to_value(
                    self.land(c, repo, &cid, exp.as_ref())?,
                )?))
            }
            "status" => {
                let repo = req_str(&args, "repo")?;
                if let Some(cid_raw) = opt_str(&args, "change_id").filter(|s| !s.trim().is_empty()) {
                    let cid = self.parse_change(repo, cid_raw)?;
                    Ok(ApiReply::json(serde_json::to_value(self.status(c, repo, &cid)?)?))
                } else {
                    self.check_repo(c, repo)?;
                    let main_seq = main_tip(self.store, repo)?.map_or(0, |(s, _)| s);
                    let revset = opt_str(&args, "revset").filter(|s| !s.trim().is_empty());
                    let cursor = opt_str(&args, "cursor");
                    let limit: Option<usize> = opt_from(&args, "limit")?;
                    let candidate_cids: Vec<ChangeId> = if let Some(expr) = revset {
                        let can_read_fn = |p: &str| self.can_read(c, repo, p);
                        let ctx = wot_revset::EvalContext::new(repo)
                            .with_user(&c.user_id)
                            .with_acl_filter(&can_read_fn);
                        let revs = wot_revset::eval_revset(self.store, &ctx, expr)?;
                        let mut seen = HashSet::new();
                        let mut out = Vec::new();
                        for rid in revs {
                            if let Ok(r) = self.rev(&rid)
                                && seen.insert(r.change_id)
                            {
                                out.push(r.change_id);
                            }
                        }
                        out
                    } else {
                        let mut active: Vec<(i64, String, ChangeId)> = Vec::new();
                        for (cid, meta) in scan_change_metas(self.store, repo)? {
                            if !matches!(
                                meta.status,
                                ChangeStatus::Open
                                    | ChangeStatus::Landing
                                    | ChangeStatus::WaitingOnParent
                            ) {
                                continue;
                            }
                            let ts = meta
                                .tip()
                                .and_then(|t| self.rev(&t).ok())
                                .map_or(0, |r| r.timestamps.commit_ns);
                            active.push((ts, cid_str(&cid), cid));
                        }
                        active.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                        active.into_iter().map(|(_, _, cid)| cid).collect()
                    };

                    let mut views = Vec::new();
                    for cid in candidate_cids {
                        match self.status(c, repo, &cid) {
                            Ok(v) => views.push(v),
                            Err(VcsError {
                                code:
                                    WireErrorCode::AclDenied
                                    | WireErrorCode::GrantDenied
                                    | WireErrorCode::NotFound,
                                ..
                            }) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    let start = parse_page_offset_cursor(cursor, views.len())?;
                    let sliced = &views[start..];
                    let cap = limit.unwrap_or(50).clamp(1, 200);
                    let (page, next_cursor) = if sliced.len() > cap {
                        (
                            sliced[..cap].to_vec(),
                            Some(format!("offset:{}", start + cap)),
                        )
                    } else {
                        (sliced.to_vec(), None)
                    };
                    Ok(ApiReply::json(json!({
                        "repo": repo,
                        "main_seq": main_seq,
                        "changes": page,
                        "open_changes": page,
                        "next_cursor": next_cursor,
                    })))
                }
            }
            "radar" => {
                let repo = req_str(&args, "repo")?;
                let paths: Vec<String> = opt_from(&args, "paths")?.unwrap_or_default();
                Ok(ApiReply::json(json!({"active": self.radar(c, repo, &paths)?})))
            }
            "pin" => {
                let goal_id = req_str(&args, "goal_id")?;
                let targets: Vec<ObjectId> = req_from(&args, "target_ids")?;
                Ok(ApiReply::json(self.pin(c, goal_id, &targets)?))
            }
            "unpin" => {
                let goal_id = req_str(&args, "goal_id")?;
                Ok(ApiReply::json(self.unpin(c, goal_id)?))
            }
            "release_create" => {
                let repo = req_str(&args, "repo")?;
                let name = req_str(&args, "release_name")?;
                let main_seq: u64 = req_from(&args, "main_seq")?;
                Ok(ApiReply::json(self.release_create(c, repo, name, main_seq)?))
            }
            "release_cherry_pick" => {
                let repo = req_str(&args, "repo")?;
                let name = req_str(&args, "release_name")?;
                let main_seq: u64 = req_from(&args, "main_seq")?;
                Ok(ApiReply::json(self.release_cherry_pick(c, repo, name, main_seq)?))
            }
            "sync_pull" => {
                let repo = req_str(&args, "repo")?;
                let since: u64 = opt_from(&args, "since_main_seq")?.unwrap_or(0);
                let cids: Vec<Uuid> = opt_from(&args, "change_ids")?.unwrap_or_default();
                let cids: Vec<ChangeId> = cids.into_iter().map(ChangeId::from).collect();
                let mut resp = crate::sync::sync_pull(self, c, repo, since, &cids)?;
                let pack = std::mem::take(&mut resp.pack_stream);
                resp.objects.clear();
                let payload_frames: Vec<Vec<u8>> = if pack.is_empty() {
                    Vec::new()
                } else {
                    pack.chunks(wot_proto::MAX_STREAM_CHUNK)
                        .map(<[u8]>::to_vec)
                        .collect()
                };
                let mut val = serde_json::to_value(resp)?;
                val["stream_chunks"] = json!(payload_frames.len());
                Ok(ApiReply {
                    data: val,
                    payload_frames,
                })
            }
            "sync_push" => {
                let mut req: crate::sync::SyncPushRequest = serde_json::from_value(args)?;
                if req.pack_stream.is_empty() && !payload.is_empty() {
                    req.pack_stream = payload.to_vec();
                }
                Ok(ApiReply::json(serde_json::to_value(
                    crate::sync::sync_push(self, c, &req)?,
                )?))
            }
            "bundle_import" => {
                let repo = req_str(&args, "repo")?;
                let allow_unrelated = args
                    .get("allow_unrelated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let res = crate::sync::bundle_import_changes_with_opts(
                    self,
                    c,
                    repo,
                    payload,
                    allow_unrelated,
                )?;
                Ok(ApiReply::json(json!({"changes": res})))
            }
            "thread_create" => {
                let repo = req_str(&args, "repo")?;
                let kind_str: Option<String> = opt_from(&args, "kind")?;
                let kind = crate::forge::ForgeKind::from_str_arg(kind_str.as_deref().unwrap_or("issue"))?;
                let title = req_str(&args, "title")?;
                let body: Option<String> = opt_from(&args, "body")?;
                let labels: Vec<String> = opt_from(&args, "labels")?.unwrap_or_default();
                let assignees: Vec<String> = opt_from(&args, "assignees")?.unwrap_or_default();
                let category: Option<String> = opt_from(&args, "category")?;
                let path_scope: Option<String> = opt_from(&args, "path_scope")?;
                let upload_ids: Vec<String> = opt_from(&args, "upload_ids")?.unwrap_or_default();
                Ok(ApiReply::json(self.thread_create(
                    c,
                    repo,
                    kind,
                    title,
                    body.as_deref().unwrap_or(""),
                    labels,
                    assignees,
                    category.as_deref(),
                    path_scope.as_deref(),
                    &upload_ids,
                )?))
            }
            "thread_list" => {
                let repo = req_str(&args, "repo")?;
                let kind_str: Option<String> = opt_from(&args, "kind")?;
                let kind = kind_str.as_deref().map(crate::forge::ForgeKind::from_str_arg).transpose()?;
                let status_str: Option<String> = opt_from(&args, "status")?;
                let status = status_str.as_deref().map(crate::forge::ForgeStatus::from_str_arg).transpose()?;
                let limit: Option<usize> = opt_from(&args, "limit")?;
                Ok(ApiReply::json(self.thread_list(c, repo, kind, status, limit)?))
            }
            "thread_get" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                Ok(ApiReply::json(self.thread_get(c, repo, num)?))
            }
            "thread_edit" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                let title: Option<String> = opt_from(&args, "title")?;
                let body: Option<String> = opt_from(&args, "body")?;
                let labels: Option<Vec<String>> = opt_from(&args, "labels")?;
                let assignees: Option<Vec<String>> = opt_from(&args, "assignees")?;
                Ok(ApiReply::json(self.thread_edit(
                    c,
                    repo,
                    num,
                    title.as_deref(),
                    body.as_deref(),
                    labels,
                    assignees,
                )?))
            }
            "thread_post_create" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                let body: Option<String> = opt_from(&args, "body")?;
                let reply_to_seq: Option<u32> = opt_from(&args, "reply_to_seq")?;
                let upload_ids: Vec<String> = opt_from(&args, "upload_ids")?.unwrap_or_default();
                Ok(ApiReply::json(self.thread_post_create(
                    c,
                    repo,
                    num,
                    body.as_deref().unwrap_or(""),
                    reply_to_seq,
                    &upload_ids,
                )?))
            }
            "thread_link_change" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let kind_str: Option<String> = opt_from(&args, "kind")?;
                let edge_kind = crate::forge::ChangeEdgeKind::from_str_arg(
                    kind_str.as_deref().unwrap_or("resolves"),
                )?;
                let active = opt_from(&args, "active")?.unwrap_or(true);
                Ok(ApiReply::json(
                    self.thread_link_change(c, repo, num, &cid, edge_kind, active)?,
                ))
            }
            "thread_close" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                let reason_str: Option<String> = opt_from(&args, "reason")?;
                let reason = crate::forge::CloseReason::from_str_arg(
                    reason_str.as_deref().unwrap_or("not_planned"),
                )?;
                Ok(ApiReply::json(self.thread_close(c, repo, num, reason)?))
            }
            "thread_reopen" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                Ok(ApiReply::json(self.thread_reopen(c, repo, num)?))
            }
            "thread_promote" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                Ok(ApiReply::json(self.thread_promote(c, repo, num)?))
            }
            "thread_accept_answer" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                let post_seq: u32 = req_from(&args, "post_seq")?;
                Ok(ApiReply::json(self.thread_accept_answer(c, repo, num, post_seq)?))
            }
            "thread_lock" => {
                let repo = req_str(&args, "repo")?;
                let num: u64 = req_from(&args, "num")?;
                let locked = opt_from(&args, "locked")?.unwrap_or(true);
                Ok(ApiReply::json(self.thread_lock(c, repo, num, locked)?))
            }
            "attachment_stage" => {
                let repo = req_str(&args, "repo")?;
                let filename = req_str(&args, "filename")?;
                let content_type = req_str(&args, "content_type")?;
                let owned_bytes;
                let data = if !payload.is_empty() {
                    payload
                } else if let Some(b64) = opt_from::<String>(&args, "data_b64")? {
                    owned_bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| VcsError::invalid("invalid base64 in `data_b64`"))?;
                    owned_bytes.as_slice()
                } else {
                    payload
                };
                Ok(ApiReply::json(
                    self.attachment_stage(c, repo, filename, content_type, data)?,
                ))
            }
            "attachment_info" => {
                let repo = req_str(&args, "repo")?;
                let att_id = req_str(&args, "attachment_id")?;
                Ok(ApiReply::json(self.attachment_info(c, repo, att_id)?))
            }
            "attachment_upload_init" => {
                let repo = req_str(&args, "repo")?;
                let filename = req_str(&args, "filename")?;
                let content_type = req_str(&args, "content_type")?;
                let total_len: u64 = req_from(&args, "total_len")?;
                Ok(ApiReply::json(self.attachment_upload_init(
                    c,
                    repo,
                    filename,
                    content_type,
                    total_len,
                )?))
            }
            "attachment_upload_chunk" => {
                let repo = req_str(&args, "repo")?;
                let stage_id = req_str(&args, "stage_id")?;
                let offset: u64 = req_from(&args, "offset")?;
                let owned_bytes;
                let data = if !payload.is_empty() {
                    payload
                } else if let Some(b64) = opt_from::<String>(&args, "chunk_b64")? {
                    owned_bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| VcsError::invalid("invalid base64 in `chunk_b64`"))?;
                    owned_bytes.as_slice()
                } else {
                    payload
                };
                Ok(ApiReply::json(
                    self.attachment_upload_chunk(c, repo, stage_id, offset, data)?,
                ))
            }
            "attachment_upload_finish" => {
                let repo = req_str(&args, "repo")?;
                let stage_id = req_str(&args, "stage_id")?;
                Ok(ApiReply::json(
                    self.attachment_upload_finish(c, repo, stage_id)?,
                ))
            }
            "attachment_s3_stage" => {
                let repo = req_str(&args, "repo")?;
                let filename = req_str(&args, "filename")?;
                let content_type = req_str(&args, "content_type")?;
                let byte_len: u64 = opt_from(&args, "byte_len")?.unwrap_or(0);
                let sha256_hex: Option<String> = opt_from(&args, "sha256")?;
                let s3_key: Option<String> = opt_from(&args, "s3_key")?;
                let s3_prefix: Option<String> = opt_from(&args, "s3_prefix")?;
                let decoded_meta: Option<Vec<u8>> = opt_from::<String>(&args, "s3_enc_meta_b64")?
                    .map(|b64| {
                        use base64::Engine as _;
                        base64::engine::general_purpose::STANDARD
                            .decode(b64.as_bytes())
                            .map_err(|_| VcsError::invalid("invalid base64 in `s3_enc_meta_b64`"))
                    })
                    .transpose()?;
                let meta_slice = if !payload.is_empty() {
                    Some(payload)
                } else {
                    decoded_meta.as_deref()
                };
                Ok(ApiReply::json(self.attachment_s3_stage(
                    c,
                    repo,
                    filename,
                    content_type,
                    byte_len,
                    sha256_hex.as_deref(),
                    s3_key.as_deref(),
                    s3_prefix.as_deref(),
                    meta_slice,
                )?))
            }
            "attachment_s3_complete" => {
                let repo = req_str(&args, "repo")?;
                let att_id = req_str(&args, "attachment_id")?;
                let byte_len: u64 = req_from(&args, "byte_len")?;
                let sha256_hex: Option<String> = opt_from(&args, "sha256")?;
                let decoded_meta: Vec<u8> = if !payload.is_empty() {
                    payload.to_vec()
                } else {
                    use base64::Engine as _;
                    let b64 = req_str(&args, "s3_enc_meta_b64")?;
                    base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| VcsError::invalid("invalid base64 in `s3_enc_meta_b64`"))?
                };
                Ok(ApiReply::json(self.attachment_s3_complete(
                    c,
                    repo,
                    att_id,
                    byte_len,
                    sha256_hex.as_deref(),
                    &decoded_meta,
                )?))
            }
            "attachment_s3_read_meta" => {
                let repo = req_str(&args, "repo")?;
                let att_id = req_str(&args, "attachment_id")?;
                Ok(ApiReply::json(
                    self.attachment_s3_read_meta(c, repo, att_id)?,
                ))
            }
            "attachment_s3_purge" => {
                let repo = req_str(&args, "repo")?;
                let att_id = req_str(&args, "attachment_id")?;
                let epoch_opt: Option<u64> = opt_from(&args, "epoch")?;
                Ok(ApiReply::json(
                    self.attachment_s3_purge(c, repo, att_id, epoch_opt)?,
                ))
            }
            "attachment_s3_purge_outbox_list" => {
                Ok(ApiReply::json(self.attachment_s3_purge_outbox_list(c)?))
            }
            "attachment_s3_purge_outbox_ack" => {
                let repo = req_str(&args, "repo")?;
                let att_id = req_str(&args, "attachment_id")?;
                Ok(ApiReply::json(
                    self.attachment_s3_purge_outbox_ack(c, repo, att_id)?,
                ))
            }
            "attachment_s3_list_deks" => {
                let old_kek_id: Option<u32> = opt_from(&args, "old_kek_id")?;
                Ok(ApiReply::json(self.attachment_s3_list_deks(c, old_kek_id)?))
            }
            "attachment_s3_rewrap" => {
                let repo = req_str(&args, "repo")?;
                let att_id = req_str(&args, "attachment_id")?;
                let decoded_meta: Vec<u8> = if !payload.is_empty() {
                    payload.to_vec()
                } else {
                    use base64::Engine as _;
                    let b64 = req_str(&args, "s3_enc_meta_b64")?;
                    base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| VcsError::invalid("invalid base64 in `s3_enc_meta_b64`"))?
                };
                Ok(ApiReply::json(
                    self.attachment_s3_rewrap(c, repo, att_id, &decoded_meta)?,
                ))
            }
            "attachment_s3_reap_orphans" => {
                let min_expired_age_secs: Option<u64> = opt_from(&args, "min_expired_age_secs")?;
                Ok(ApiReply::json(
                    self.attachment_s3_reap_orphans(c, min_expired_age_secs)?,
                ))
            }
            "forge_on_change_landed" => {
                if c.user_id != RESERVED_BRAIN_USER_ID
                    || !matches!(c.principal_kind, PrincipalKind::User)
                {
                    return Err(VcsError::new(
                        WireErrorCode::AclDenied,
                        "forge_on_change_landed is restricted to @brain",
                    ));
                }
                let repo = req_str(&args, "repo")?;
                let cid = self.parse_change(repo, req_str(&args, "change_id")?)?;
                let main_seq: u64 = req_from(&args, "main_seq")?;
                let landed_ns = opt_from(&args, "landed_ns")?.unwrap_or_else(|| self.now());
                let closed_nums =
                    self.on_change_landed_auto_close_issues(repo, &cid, main_seq, landed_ns)?;
                for num in &closed_nums {
                    self.audit(
                        "issue_updated",
                        Some(repo),
                        c,
                        json!({
                            "num": num,
                            "status": "closed",
                            "reason": "landed",
                            "main_seq": main_seq,
                            "change_id": cid_str(&cid),
                        }),
                    )?;
                }
                Ok(ApiReply::json(json!({"closed_issues": closed_nums})))
            }
            other => Err(VcsError::not_found(format!("unknown server API method `{other}`"))),
        }
    }
}

fn canonicalize_api_method(method: &str) -> &str {
    match method {
        "change_describe" => "describe",
        "change_move" => "move_change",
        "change_split" => "split_change",
        "change_split_by_owner" => "split_by_owner",
        "change_fold" => "fold_change",
        "change_undo" => "undo_change",
        "change_resolve_conflict" => "resolve_conflict",
        "change_drop" => "drop_change",
        "thread_update" => "thread_edit",
        "attachment_upload" => "attachment_stage",
        "attachment_get" => "attachment_info",
        "attachment_purge" => "attachment_s3_purge",
        other => other,
    }
}

fn api_method_allowed(allow: &BTreeSet<String>, method: &str) -> bool {
    if allow.contains(method) || allow.contains("*") {
        return true;
    }
    match canonicalize_api_method(method) {
        "comment_resolve" => allow.contains("comment") || allow.contains("comment_resolve"),
        "thread_list" | "thread_get" => allow.contains("issue:read") || allow.contains("discussion:read"),
        "attachment_info" | "attachment_s3_read_meta" => allow.contains("attachment:read"),
        "thread_create" => allow.contains("issue:create") || allow.contains("discussion:comment"),
        "thread_edit" => {
            allow.contains("issue:triage")
                || allow.contains("issue:create")
                || allow.contains("discussion:comment")
        }
        "thread_post_create" => allow.contains("issue:comment") || allow.contains("discussion:comment"),
        "thread_link_change" => allow.contains("issue:link"),
        "thread_close" => allow.contains("issue:close"),
        "thread_reopen" => allow.contains("issue:reopen"),
        "thread_promote" => allow.contains("issue:triage"),
        "thread_accept_answer" => allow.contains("discussion:accept_answer"),
        "thread_lock" => allow.contains("discussion:lock"),
        "attachment_stage"
        | "attachment_upload_init"
        | "attachment_upload_chunk"
        | "attachment_upload_finish"
        | "attachment_s3_stage"
        | "attachment_s3_complete" => allow.contains("attachment:upload"),
        canon => allow.contains(canon),
    }
}
