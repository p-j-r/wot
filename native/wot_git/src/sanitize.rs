//! §4.3 enforcement on git trees and commits, plus the `allow_direct_push` quarantine checker.
//!
//! Everything here only *reads* objects (through [`ObjectSource`]); nothing is checked out, so no
//! hook, smudge/clean filter or fsmonitor can run. A scan runs to completion **before** an import
//! writes its first object, so a rejected import has no side effects.
//!
//! Always rejected (blocking [`Violation`]s): empty components, `.` / `..`, `/` in a name,
//! `.git` (case-insensitively, DOS `.git~N`, NTFS `.git::$DATA`-style streams, HFS+-ignorable
//! code points) and `.wot-ws`, symlinks that escape the tree, more than `max_tree_entries`
//! entries, blobs over `max_blob_bytes`, tree modes Wot cannot hold, malformed trees.
//!
//! Recorded but **non-blocking** ([`Warnings`]): `case_collisions` (NFC + Unicode 16 Simple Case
//! Folding, plus non-UTF-8 names) and `windows_unsafe` names.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

use serde_json::{Value, json};
use wot_model::fastcdc::MAX_BLOB_BYTES;
use wot_model::{
    CaseCollision, MAX_TREE_ENTRIES, PathValidationError, WindowsUnsafePath, check_windows_unsafe,
    detect_case_collisions, is_forbidden_git_component, is_forbidden_wot_ws_component,
    validate_symlink_target,
};
use wot_proto::WireErrorCode;

use crate::meta::{ObjKind, classify_mode, parse_commit, parse_tree_with, tree_entry_cmp};
use crate::source::ObjectSource;
use crate::{GitError, GitOid, Result, oid_hex};

/// Longest symlink target accepted (`PATH_MAX`).
pub const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
/// Deepest directory nesting accepted (`<= 128`, protects recursive scanners and stack).
pub const MAX_TREE_DEPTH: usize = 128;
/// Maximum symlink resolution hops allowed while checking symlink chains (`SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_COLLECTED_VIOLATIONS: usize = 1000;
const OVER_MAX_ENTRIES: u64 = MAX_TREE_ENTRIES as u64 + 1;

/// Category of a blocking violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViolationKind {
    InvalidPath,
    ForbiddenComponent,
    EscapingSymlink,
    TooManyEntries,
    BlobTooLarge,
    UnsupportedMode,
    MalformedTree,
    MissingObject,
}

impl ViolationKind {
    /// Stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPath => "invalid_path",
            Self::ForbiddenComponent => "forbidden_component",
            Self::EscapingSymlink => "escaping_symlink",
            Self::TooManyEntries => "too_many_entries",
            Self::BlobTooLarge => "blob_too_large",
            Self::UnsupportedMode => "unsupported_mode",
            Self::MalformedTree => "malformed_tree",
            Self::MissingObject => "missing_object",
        }
    }

    /// §21.2 wire error code.
    #[must_use]
    pub const fn wire_code(self) -> WireErrorCode {
        match self {
            Self::TooManyEntries | Self::BlobTooLarge => WireErrorCode::SizeLimitExceeded,
            Self::MissingObject => WireErrorCode::MissingObject,
            _ => WireErrorCode::PathInvalid,
        }
    }
}

/// One blocking §4.3 violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub kind: ViolationKind,
    /// Full repository path (raw bytes).
    pub path: Vec<u8>,
    /// Commit being scanned when found.
    pub commit: Option<GitOid>,
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at `{}`: {}",
            self.kind.as_str(),
            String::from_utf8_lossy(&self.path),
            self.detail
        )?;
        if let Some(c) = &self.commit {
            write!(f, " (commit {})", oid_hex(c))?;
        }
        Ok(())
    }
}

impl Violation {
    /// JSON form for replies.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "kind": self.kind.as_str(),
            "code": self.kind.wire_code().as_str(),
            "path": String::from_utf8_lossy(&self.path),
            "path_hex": hex::encode(&self.path),
            "commit": self.commit.as_ref().map(oid_hex),
            "detail": self.detail,
        })
    }
}

/// Non-blocking import warnings (§4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Warnings {
    pub case_collisions: Vec<CaseCollision>,
    pub windows_unsafe: Vec<WindowsUnsafePath>,
}

impl Warnings {
    /// JSON form for replies.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let cc: Vec<Value> = self
            .case_collisions
            .iter()
            .map(|c| match c {
                CaseCollision::NonUtf8Path { raw_path } => {
                    json!({"kind": "non_utf8_path", "path_hex": hex::encode(raw_path),
                           "path_lossy": String::from_utf8_lossy(raw_path)})
                }
                CaseCollision::FoldCollision { folded_key, paths } => {
                    json!({"kind": "fold_collision", "folded_key": folded_key, "paths": paths})
                }
            })
            .collect();
        let wu: Vec<Value> = self
            .windows_unsafe
            .iter()
            .map(|w| json!({"path": w.path, "reason": w.reason}))
            .collect();
        json!({"case_collisions": cc, "windows_unsafe": wu})
    }

    /// True when nothing was flagged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.case_collisions.is_empty() && self.windows_unsafe.is_empty()
    }
}

/// Failure policy of a [`Sanitizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Stop at the first violation (imports).
    FailFast,
    /// Gather every violation (quarantine reports).
    Collect,
}

/// Hardened check that a path component is a forbidden `.git` / `.wot-ws` spelling.
///
/// Reuses `wot_model` sentinel checks so case variants, trailing dots/spaces, DOS `~N` aliases,
/// NTFS alternate-data streams (e.g. `.wot-ws::$DATA`), and HFS+-ignorable code points are
/// uniformly rejected.
#[must_use]
pub fn is_forbidden_component(name: &[u8]) -> bool {
    let lossy = String::from_utf8_lossy(name);
    is_forbidden_git_component(&lossy) || is_forbidden_wot_ws_component(&lossy)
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

#[derive(Clone)]
struct TreeSummary {
    /// Total entries in this subtree (direct + descendant), capped at `OVER_MAX_ENTRIES`.
    total_entries: u64,
    /// Maximum relative edge depth below this tree (`0` if empty or leaves-only).
    max_sub_depth: usize,
    /// Relative `(path, target)` pairs for symlinks contained in this subtree.
    symlinks: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Scans git trees reachable from commits, memoizing per `GitOid` with depth/DAG-bomb bounds.
pub struct Sanitizer<'a> {
    src: &'a dyn ObjectSource,
    mode: Mode,
    memo: HashMap<GitOid, TreeSummary>,
    warned: HashSet<GitOid>,
    commit: Option<GitOid>,
    commit_symlinks: BTreeMap<String, Vec<u8>>,
    /// Non-blocking findings across every scanned tree.
    pub warnings: Warnings,
    /// Violations gathered in [`Mode::Collect`].
    pub violations: Vec<Violation>,
}

impl<'a> Sanitizer<'a> {
    /// New sanitizer over `src`.
    #[must_use]
    pub fn new(src: &'a dyn ObjectSource, mode: Mode) -> Self {
        Self {
            src,
            mode,
            memo: HashMap::new(),
            warned: HashSet::new(),
            commit: None,
            commit_symlinks: BTreeMap::new(),
            warnings: Warnings::default(),
            violations: Vec::new(),
        }
    }

    fn report(
        &mut self,
        kind: ViolationKind,
        path: &[u8],
        detail: impl Into<String>,
    ) -> Result<()> {
        let v = Violation {
            kind,
            path: path.to_vec(),
            commit: self.commit,
            detail: detail.into(),
        };
        match self.mode {
            Mode::FailFast => Err(GitError::Rejected(vec![v])),
            Mode::Collect => {
                if self.violations.len() < MAX_COLLECTED_VIOLATIONS {
                    self.violations.push(v);
                }
                Ok(())
            }
        }
    }

    /// Scan the tree of `commit` (whose root tree is `tree`).
    pub fn scan_commit(&mut self, commit: &GitOid, tree: &GitOid) -> Result<()> {
        self.commit = Some(*commit);
        self.commit_symlinks.clear();
        let before = self.violations.len();
        let summary = self.scan_tree(tree, b"", 0)?;
        if summary.total_entries > MAX_TREE_ENTRIES as u64 && self.violations.len() == before {
            self.report(
                ViolationKind::TooManyEntries,
                b"",
                format!(
                    "snapshot has {} entries, maximum is {MAX_TREE_ENTRIES}",
                    summary.total_entries
                ),
            )?;
        }
        self.check_chained_symlinks()?;
        Ok(())
    }

    /// Read a commit and scan its tree.
    pub fn scan_commit_oid(&mut self, commit: &GitOid) -> Result<crate::meta::ParsedCommit> {
        let (kind, data) = self.src.read(commit)?;
        if kind != ObjKind::Commit {
            return Err(GitError::Repo(format!(
                "{} is not a commit",
                oid_hex(commit)
            )));
        }
        let pc = parse_commit(&data)?;
        self.scan_commit(commit, &pc.tree)?;
        Ok(pc)
    }

    fn scan_tree(&mut self, oid: &GitOid, path: &[u8], depth: usize) -> Result<TreeSummary> {
        if depth > MAX_TREE_DEPTH {
            self.report(
                ViolationKind::InvalidPath,
                path,
                format!("directory nesting exceeds maximum depth {MAX_TREE_DEPTH}"),
            )?;
            return Ok(TreeSummary {
                total_entries: 0,
                max_sub_depth: 0,
                symlinks: Vec::new(),
            });
        }
        if let Some(summary) = self.memo.get(oid).cloned() {
            if depth.saturating_add(summary.max_sub_depth) > MAX_TREE_DEPTH {
                self.report(
                    ViolationKind::InvalidPath,
                    path,
                    format!("directory nesting exceeds maximum depth {MAX_TREE_DEPTH}"),
                )?;
                return Ok(summary);
            }
            if summary.total_entries > MAX_TREE_ENTRIES as u64 {
                self.report(
                    ViolationKind::TooManyEntries,
                    path,
                    format!("tree entries exceed maximum {MAX_TREE_ENTRIES}"),
                )?;
                return Ok(summary);
            }
            for (rel, target) in &summary.symlinks {
                let full = join_path(path, rel);
                self.validate_symlink_bytes(&full, target)?;
            }
            return Ok(summary);
        }
        let violations_before = self.violations.len();
        let (kind, data) = match self.src.read(oid) {
            Ok(x) => x,
            Err(e @ GitError::Collision { .. }) => return Err(e),
            Err(e) => {
                self.report(ViolationKind::MissingObject, path, e.to_string())?;
                return Ok(TreeSummary {
                    total_entries: 0,
                    max_sub_depth: 0,
                    symlinks: Vec::new(),
                });
            }
        };
        if kind != ObjKind::Tree {
            self.report(
                ViolationKind::MalformedTree,
                path,
                format!("{} is not a tree (got {})", oid_hex(oid), kind.name()),
            )?;
            return Ok(TreeSummary {
                total_entries: 0,
                max_sub_depth: 0,
                symlinks: Vec::new(),
            });
        }
        let entries = match parse_tree_with(&data, oid.kind()) {
            Ok(e) => e,
            Err(e) => {
                self.report(ViolationKind::MalformedTree, path, e.to_string())?;
                return Ok(TreeSummary {
                    total_entries: 0,
                    max_sub_depth: 0,
                    symlinks: Vec::new(),
                });
            }
        };
        if entries
            .windows(2)
            .any(|w| tree_entry_cmp(&w[0], &w[1]) != std::cmp::Ordering::Less)
        {
            self.report(
                ViolationKind::MalformedTree,
                path,
                "tree entries are unsorted or contain duplicate names (cannot round-trip)",
            )?;
            return Ok(TreeSummary {
                total_entries: 0,
                max_sub_depth: 0,
                symlinks: Vec::new(),
            });
        }
        if entries.len() > MAX_TREE_ENTRIES {
            self.report(
                ViolationKind::TooManyEntries,
                path,
                format!(
                    "tree has {} entries, maximum is {MAX_TREE_ENTRIES}",
                    entries.len()
                ),
            )?;
            return Ok(TreeSummary {
                total_entries: OVER_MAX_ENTRIES,
                max_sub_depth: 0,
                symlinks: Vec::new(),
            });
        }

        let mut total = entries.len() as u64;
        let mut max_sub_depth = 0usize;
        let mut symlinks: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut sibling_paths: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut overflowed = false;
        for e in &entries {
            let full = join_path(path, &e.name);
            sibling_paths.push(full.clone());
            if let Some(why) = component_problem(&e.name) {
                let kind = if why.1 {
                    ViolationKind::ForbiddenComponent
                } else {
                    ViolationKind::InvalidPath
                };
                self.report(kind, &full, why.0)?;
                continue;
            }
            let Some((ek, _unusual)) = classify_mode(e.mode) else {
                self.report(
                    ViolationKind::UnsupportedMode,
                    &full,
                    format!("unsupported tree entry mode {:o}", e.mode),
                )?;
                continue;
            };
            match ek {
                wot_model::EntryKind::Tree => {
                    if overflowed {
                        continue;
                    }
                    let sub = self.scan_tree(&e.oid, &full, depth + 1)?;
                    max_sub_depth = max_sub_depth.max(sub.max_sub_depth.saturating_add(1));
                    total = total
                        .checked_add(sub.total_entries)
                        .map_or(OVER_MAX_ENTRIES, |sum| sum.min(OVER_MAX_ENTRIES));
                    if total > MAX_TREE_ENTRIES as u64 {
                        overflowed = true;
                        total = OVER_MAX_ENTRIES;
                        self.report(
                            ViolationKind::TooManyEntries,
                            &full,
                            format!("snapshot exceeds maximum {MAX_TREE_ENTRIES} entries"),
                        )?;
                    } else if symlinks.len().saturating_add(sub.symlinks.len()) <= MAX_TREE_ENTRIES {
                        for (rel, target) in &sub.symlinks {
                            symlinks.push((join_path(&e.name, rel), target.clone()));
                        }
                    }
                }
                wot_model::EntryKind::Symlink => {
                    if let Some(target) = self.check_symlink(&e.oid, &full)?
                        && !overflowed
                        && symlinks.len() <= MAX_TREE_ENTRIES
                    {
                        symlinks.push((e.name.clone(), target));
                    }
                }
                wot_model::EntryKind::File | wot_model::EntryKind::Exec => {
                    match self.src.header(&e.oid) {
                        Ok((obj_kind, _)) if obj_kind != ObjKind::Blob => {
                            self.report(
                                ViolationKind::MalformedTree,
                                &full,
                                format!("expected blob for file entry, got {}", obj_kind.name()),
                            )?;
                        }
                        Ok((_, size)) if size > MAX_BLOB_BYTES as u64 => {
                            self.report(
                                ViolationKind::BlobTooLarge,
                                &full,
                                format!("blob is {size} bytes, maximum is {MAX_BLOB_BYTES}"),
                            )?;
                        }
                        Ok(_) => {}
                        Err(e2) => {
                            self.report(ViolationKind::MissingObject, &full, e2.to_string())?
                        }
                    }
                }
                wot_model::EntryKind::Gitlink | wot_model::EntryKind::Conflict => {}
            }
        }

        if self.warned.insert(*oid) {
            let refs: Vec<&[u8]> = sibling_paths.iter().map(Vec::as_slice).collect();
            for c in detect_case_collisions(refs) {
                self.warnings.case_collisions.push(c);
            }
            for (e, full) in entries.iter().zip(&sibling_paths) {
                if let Ok(name) = std::str::from_utf8(&e.name)
                    && let Some(reason) = check_windows_unsafe(name)
                {
                    self.warnings.windows_unsafe.push(WindowsUnsafePath {
                        path: String::from_utf8_lossy(full).into_owned(),
                        reason,
                    });
                }
            }
        }
        let summary = TreeSummary {
            total_entries: total,
            max_sub_depth,
            symlinks,
        };
        if self.violations.len() == violations_before || overflowed {
            self.memo.insert(*oid, summary.clone());
        }
        Ok(summary)
    }

    fn check_symlink(&mut self, oid: &GitOid, full: &[u8]) -> Result<Option<Vec<u8>>> {
        let (hdr_kind, size) = match self.src.header(oid) {
            Ok(x) => x,
            Err(e) => {
                self.report(ViolationKind::MissingObject, full, e.to_string())?;
                return Ok(None);
            }
        };
        if hdr_kind != ObjKind::Blob {
            self.report(
                ViolationKind::MalformedTree,
                full,
                format!("expected blob for symlink entry, got {}", hdr_kind.name()),
            )?;
            return Ok(None);
        }
        if size > MAX_SYMLINK_TARGET_BYTES {
            self.report(
                ViolationKind::EscapingSymlink,
                full,
                format!("symlink target is {size} bytes (> {MAX_SYMLINK_TARGET_BYTES})"),
            )?;
            return Ok(None);
        }
        let (kind, target) = match self.src.read(oid) {
            Ok(x) => x,
            Err(e @ GitError::Collision { .. }) => return Err(e),
            Err(e) => {
                self.report(ViolationKind::MissingObject, full, e.to_string())?;
                return Ok(None);
            }
        };
        if kind != ObjKind::Blob {
            self.report(
                ViolationKind::MalformedTree,
                full,
                format!("expected blob for symlink entry, got {}", kind.name()),
            )?;
            return Ok(None);
        }
        self.validate_symlink_bytes(full, &target)?;
        Ok(Some(target))
    }

    fn validate_symlink_bytes(&mut self, full: &[u8], target: &[u8]) -> Result<()> {
        let path_str = String::from_utf8_lossy(full);
        match validate_symlink_target(&path_str, target) {
            Ok(()) => {
                // Refuse targets that name `.git` / `.wot-ws` components through hardened spellings.
                let t = String::from_utf8_lossy(target);
                if t.split(['/', '\\']).any(|c| {
                    !c.is_empty() && c != "." && c != ".." && is_forbidden_component(c.as_bytes())
                }) {
                    return self.report(
                        ViolationKind::ForbiddenComponent,
                        full,
                        format!("symlink target `{t}` names a forbidden component"),
                    );
                }
                self.commit_symlinks
                    .insert(path_str.into_owned(), target.to_vec());
                Ok(())
            }
            Err(PathValidationError::ForbiddenComponent { component, .. }) => self.report(
                ViolationKind::ForbiddenComponent,
                full,
                format!("symlink target contains forbidden component `{component}`"),
            ),
            Err(e) => self.report(
                ViolationKind::EscapingSymlink,
                full,
                format!("symlink -> `{}`: {e}", String::from_utf8_lossy(target)),
            ),
        }
    }

    fn check_chained_symlinks(&mut self) -> Result<()> {
        if self.commit_symlinks.is_empty() {
            return Ok(());
        }
        let symlinks: Vec<(String, Vec<u8>)> = self
            .commit_symlinks
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (link_path, target_bytes) in symlinks {
            let Ok(target_str) = std::str::from_utf8(&target_bytes) else {
                continue;
            };
            let mut cur_parts: Vec<String> = link_path
                .split('/')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
            cur_parts.pop(); // starting directory of the symlink
            let mut pending: VecDeque<String> = target_str
                .split(['/', '\\'])
                .filter(|c| !c.is_empty() && *c != ".")
                .map(str::to_owned)
                .collect();
            let mut hops = 0usize;
            while let Some(comp) = pending.pop_front() {
                if comp == ".." {
                    if cur_parts.pop().is_none() {
                        self.report(
                            ViolationKind::EscapingSymlink,
                            link_path.as_bytes(),
                            format!(
                                "chained symlink `{link_path}` -> `{target_str}` escapes repository root"
                            ),
                        )?;
                        break;
                    }
                    continue;
                }
                if is_forbidden_component(comp.as_bytes()) {
                    self.report(
                        ViolationKind::ForbiddenComponent,
                        link_path.as_bytes(),
                        format!(
                            "chained symlink `{link_path}` resolves through forbidden component `{comp}`"
                        ),
                    )?;
                    break;
                }
                cur_parts.push(comp);
                let joined = cur_parts.join("/");
                if let Some(next_bytes) = self.commit_symlinks.get(&joined) {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        self.report(
                            ViolationKind::EscapingSymlink,
                            link_path.as_bytes(),
                            format!(
                                "chained symlink `{link_path}` exceeds {MAX_SYMLINK_HOPS} hops (cycle or deep chain)"
                            ),
                        )?;
                        break;
                    }
                    cur_parts.pop();
                    let Ok(next_str) = std::str::from_utf8(next_bytes) else {
                        break;
                    };
                    if next_str.starts_with('/') || next_str.starts_with('\\') {
                        self.report(
                            ViolationKind::EscapingSymlink,
                            link_path.as_bytes(),
                            format!("chained symlink `{link_path}` -> `{next_str}` is absolute"),
                        )?;
                        break;
                    }
                    let next_parts: Vec<String> = next_str
                        .split(['/', '\\'])
                        .filter(|c| !c.is_empty() && *c != ".")
                        .map(str::to_owned)
                        .collect();
                    for np in next_parts.into_iter().rev() {
                        pending.push_front(np);
                    }
                }
            }
        }
        Ok(())
    }
}

/// `Some((reason, is_forbidden_sentinel))` when a tree-entry name breaks a §4.3 rule.
fn component_problem(name: &[u8]) -> Option<(String, bool)> {
    if name.is_empty() {
        return Some(("empty path component".into(), false));
    }
    if name == b"." || name == b".." {
        return Some((
            format!("`{}` component is forbidden", String::from_utf8_lossy(name)),
            false,
        ));
    }
    if name.contains(&b'/') || name.contains(&0) {
        return Some(("component contains `/` or NUL".into(), false));
    }
    if is_forbidden_component(name) {
        return Some((
            format!(
                "`{}` is a forbidden `.git` / `.wot-ws` component",
                String::from_utf8_lossy(name)
            ),
            true,
        ));
    }
    None
}

// ── allow_direct_push quarantine ────────────────────────────────────────────

/// Where a quarantined push came from and how to undo it.
#[derive(Debug, Clone)]
pub struct QuarantineContext<'a> {
    /// Git remote name used in the remediation command (default `origin`).
    pub remote: &'a str,
    /// Full ref the host push moved, e.g. `refs/heads/main`.
    pub branch_ref: &'a str,
    /// Git SHA-1 of `main@tip` as Wot exports it (the known-good commit to push back).
    pub known_good_git_oid: Option<&'a str>,
}

/// A directly pushed commit that violates §4.3.
#[derive(Debug, Clone)]
pub struct QuarantinedCommit {
    pub commit: GitOid,
    pub violations: Vec<Violation>,
}

/// Outcome of inspecting a directly pushed ref tip.
#[derive(Debug, Clone)]
pub struct QuarantineReport {
    /// `true` ⇒ `wot_land` must pause exports of `main` and alert the operator.
    pub quarantined: bool,
    pub host_tip: GitOid,
    pub commits: Vec<QuarantinedCommit>,
    /// The git-host command that removes the hostile commit(s) again.
    pub remediation: Option<String>,
}

impl QuarantineReport {
    /// JSON form for replies / alerts.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "quarantined": self.quarantined,
            "pause_exports": self.quarantined,
            "host_tip": oid_hex(&self.host_tip),
            "commits": self.commits.iter().map(|c| json!({
                "commit": oid_hex(&c.commit),
                "violations": c.violations.iter().map(Violation::to_json).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "remediation": self.remediation,
        })
    }
}

fn is_shell_safe_arg(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-' | b'+' | b'=')
        })
}

fn quote_shell_arg(s: &str) -> String {
    // Strip ASCII control characters (e.g. `\r`, `\n`, `\0`) to prevent terminal/line injection.
    let cleaned: String = s.chars().filter(|&c| !c.is_control()).collect();
    if is_shell_safe_arg(&cleaned) {
        cleaned
    } else {
        let mut out = String::with_capacity(cleaned.len() + 2);
        out.push('\'');
        for ch in cleaned.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }
}

/// The safe remediation command: force `branch_ref` back onto `main@tip`, but only if the host
/// still holds the hostile tip (`--force-with-lease=<ref>:<hostile tip>`), so nobody else's newer
/// push is overwritten.
///
/// Untrusted fields (`remote`, `branch_ref`, `known_good_git_oid`) are sanitized and POSIX-quoted
/// when non-trivial so shell metacharacters cannot execute.
#[must_use]
pub fn remediation_command(ctx: &QuarantineContext<'_>, host_tip: &GitOid) -> String {
    let lease_arg = format!("--force-with-lease={}:{}", ctx.branch_ref, oid_hex(host_tip));
    let lease_token = if lease_arg.strip_prefix("--force-with-lease=").is_some_and(is_shell_safe_arg)
        && !lease_arg.chars().any(char::is_control)
    {
        lease_arg
    } else {
        quote_shell_arg(&lease_arg)
    };
    let remote_token = quote_shell_arg(ctx.remote);
    let refspec_raw = format!(
        "{}:{}",
        ctx.known_good_git_oid.unwrap_or("<main@tip git oid>"),
        ctx.branch_ref
    );
    let refspec_token = quote_shell_arg(&refspec_raw);
    if ctx.remote.trim_start().starts_with('-') {
        format!("git push {lease_token} -- {remote_token} {refspec_token}")
    } else {
        format!("git push {lease_token} {remote_token} {refspec_token}")
    }
}

/// Inspect every not-yet-known commit reachable from `host_tip` (`allow_direct_push`, §12): a
/// commit breaking a §4.3 rule (a `.git` path, an escaping symlink, a >256 MiB blob, …) puts the
/// push in quarantine. Nothing is imported or written.
pub fn check_direct_push(
    src: &dyn ObjectSource,
    host_tip: &GitOid,
    is_known: &dyn Fn(&GitOid) -> bool,
    ctx: &QuarantineContext<'_>,
) -> Result<QuarantineReport> {
    let mut san = Sanitizer::new(src, Mode::Collect);
    let mut seen: HashSet<GitOid> = HashSet::new();
    let mut stack = vec![*host_tip];
    let mut bad = Vec::new();
    while let Some(c) = stack.pop() {
        if is_known(&c) || !seen.insert(c) {
            continue;
        }
        let before = san.violations.len();
        let pc = san.scan_commit_oid(&c)?;
        if san.violations.len() > before {
            bad.push(QuarantinedCommit {
                commit: c,
                violations: san.violations.split_off(before),
            });
        }
        stack.extend(pc.parents.iter().rev());
    }
    let quarantined = !bad.is_empty();
    Ok(QuarantineReport {
        quarantined,
        host_tip: *host_tip,
        commits: bad,
        remediation: quarantined.then(|| remediation_command(ctx, host_tip)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::{RawTreeEntry, encode_tree, git_hash};

    /// In-memory object store for unit tests.
    #[derive(Default)]
    struct Mem(std::cell::RefCell<HashMap<GitOid, (ObjKind, Vec<u8>)>>);

    impl Mem {
        fn put(&self, kind: ObjKind, data: &[u8]) -> GitOid {
            let id = git_hash(kind, data).unwrap();
            self.0.borrow_mut().insert(id, (kind, data.to_vec()));
            id
        }
        fn tree(&self, entries: &[(u32, &str, GitOid)]) -> GitOid {
            let mut es: Vec<RawTreeEntry> = entries
                .iter()
                .map(|(m, n, o)| RawTreeEntry {
                    mode: *m,
                    name: n.as_bytes().to_vec(),
                    oid: *o,
                })
                .collect();
            es.sort_by(tree_entry_cmp);
            self.put(ObjKind::Tree, &encode_tree(&es))
        }
    }

    impl ObjectSource for Mem {
        fn read(&self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>)> {
            self.0
                .borrow()
                .get(oid)
                .cloned()
                .ok_or_else(|| GitError::Repo("missing".into()))
        }
        fn header(&self, oid: &GitOid) -> Result<(ObjKind, u64)> {
            self.read(oid).map(|(k, d)| (k, d.len() as u64))
        }
    }

    fn scan(m: &Mem, root: GitOid) -> Result<Sanitizer<'_>> {
        let mut s = Sanitizer::new(m, Mode::FailFast);
        s.scan_commit(&GitOid::from([9; 20]), &root)?;
        Ok(s)
    }

    fn kind_of(r: Result<Sanitizer<'_>>) -> ViolationKind {
        match r {
            Err(GitError::Rejected(v)) => v[0].kind,
            Err(e) => panic!("unexpected error {e}"),
            Ok(_) => panic!("expected rejection"),
        }
    }

    #[test]
    fn forbidden_spellings() {
        for n in [
            ".git",
            ".GIT",
            ".Git",
            ".git~1",
            "GIT~1",
            ".git ",
            ".git.",
            ".wot-ws",
            ".WOT-WS",
            ".git::$INDEX_ALLOCATION",
            ".g\u{200c}it",
            ".gi\u{feff}t",
        ] {
            assert!(
                is_forbidden_component(n.as_bytes()),
                "{n:?} must be forbidden"
            );
        }
        for n in [
            ".gitignore",
            ".github",
            "git",
            "gitt",
            ".gitmodules",
            "foo.git",
            "a:b",
        ] {
            assert!(
                !is_forbidden_component(n.as_bytes()),
                "{n:?} must be allowed"
            );
        }
    }

    #[test]
    fn rejects_dotgit_nested_and_dos_alias() {
        let m = Mem::default();
        let b = m.put(ObjKind::Blob, b"x");
        let hooks = m.tree(&[(0o100_755, "evil", b)]);
        let sub = m.tree(&[(0o040_000, "hooks", hooks)]);
        let root = m.tree(&[(0o040_000, ".git", sub)]);
        assert_eq!(kind_of(scan(&m, root)), ViolationKind::ForbiddenComponent);
        let root2 = m.tree(&[(0o100_644, ".git~1", b)]);
        assert_eq!(kind_of(scan(&m, root2)), ViolationKind::ForbiddenComponent);
    }

    #[test]
    fn rejects_bad_components() {
        let m = Mem::default();
        let b = m.put(ObjKind::Blob, b"x");
        let dotdot = m.tree(&[(0o100_644, "..", b)]);
        let root = m.tree(&[(0o040_000, "a", dotdot)]);
        assert_eq!(kind_of(scan(&m, root)), ViolationKind::InvalidPath);
        let empty = m.tree(&[(0o100_644, "", b)]);
        assert_eq!(kind_of(scan(&m, empty)), ViolationKind::InvalidPath);
        let slash = m.tree(&[(0o100_644, "x/y", b)]);
        assert_eq!(kind_of(scan(&m, slash)), ViolationKind::InvalidPath);
    }

    #[test]
    fn symlink_containment_depends_on_depth() {
        let m = Mem::default();
        let up1 = m.put(ObjKind::Blob, b"../sibling");
        let ok_deep = m.tree(&[(0o120_000, "l", up1)]);
        let root_ok = m.tree(&[(0o040_000, "d", ok_deep)]);
        assert!(
            scan(&m, root_ok).is_ok(),
            "../sibling inside d/ stays in the tree"
        );
        let root_bad = m.tree(&[(0o120_000, "l", up1)]);
        assert_eq!(kind_of(scan(&m, root_bad)), ViolationKind::EscapingSymlink);
        let abs = m.put(ObjKind::Blob, b"/etc/passwd");
        let root_abs = m.tree(&[(0o120_000, "l", abs)]);
        assert_eq!(kind_of(scan(&m, root_abs)), ViolationKind::EscapingSymlink);
    }

    #[test]
    fn unsupported_and_unsorted_trees_rejected() {
        let m = Mem::default();
        let b = m.put(ObjKind::Blob, b"x");
        let weird = m.tree(&[(0o020_000, "dev", b)]);
        assert_eq!(kind_of(scan(&m, weird)), ViolationKind::UnsupportedMode);
        let unsorted = m.put(
            ObjKind::Tree,
            &encode_tree(&[
                RawTreeEntry {
                    mode: 0o100_644,
                    name: b"b".to_vec(),
                    oid: b,
                },
                RawTreeEntry {
                    mode: 0o100_644,
                    name: b"a".to_vec(),
                    oid: b,
                },
            ]),
        );
        assert_eq!(kind_of(scan(&m, unsorted)), ViolationKind::MalformedTree);
    }

    #[test]
    fn case_and_windows_warnings_do_not_block() {
        let m = Mem::default();
        let b = m.put(ObjKind::Blob, b"x");
        let c = m.put(ObjKind::Blob, b"y");
        let root = m.tree(&[
            (0o100_644, "Foo.txt", b),
            (0o100_644, "foo.txt", c),
            (0o100_644, "aux.txt", b),
            (0o100_644, "bad?.txt", b),
            (0o100_644, "latin\u{e9}.txt", b),
        ]);
        let s = scan(&m, root).unwrap();
        assert!(s.warnings.case_collisions.iter().any(|c| matches!(c,
            CaseCollision::FoldCollision { paths, .. } if paths == &["Foo.txt", "foo.txt"])));
        assert_eq!(s.warnings.windows_unsafe.len(), 2);
    }

    /// Reports a fixed (huge) size for one blob without materialising it.
    struct Sized<'a>(&'a Mem, GitOid, u64);
    impl ObjectSource for Sized<'_> {
        fn read(&self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>)> {
            self.0.read(oid)
        }
        fn header(&self, oid: &GitOid) -> Result<(ObjKind, u64)> {
            if *oid == self.1 {
                return Ok((ObjKind::Blob, self.2));
            }
            self.0.header(oid)
        }
    }

    #[test]
    fn blob_size_limit_is_exactly_256_mib() {
        let m = Mem::default();
        let big = m.put(ObjKind::Blob, b"big");
        let root = m.tree(&[(0o100_644, "big.bin", big)]);
        let limit = MAX_BLOB_BYTES as u64;
        let ok = Sized(&m, big, limit);
        Sanitizer::new(&ok, Mode::FailFast)
            .scan_commit(&GitOid::from([9; 20]), &root)
            .unwrap();
        let too_big = Sized(&m, big, limit + 1);
        let err = Sanitizer::new(&too_big, Mode::FailFast)
            .scan_commit(&GitOid::from([9; 20]), &root)
            .unwrap_err();
        assert!(matches!(&err, GitError::Rejected(v) if v[0].kind == ViolationKind::BlobTooLarge));
        assert_eq!(err.wire_code(), WireErrorCode::SizeLimitExceeded);
    }

    #[test]
    fn tree_entry_limit_is_250_000() {
        let m = Mem::default();
        let b = m.put(ObjKind::Blob, b"x");
        let mk = |n: usize| {
            let names: Vec<String> = (0..n).map(|i| format!("f{i:06}")).collect();
            let entries: Vec<(u32, &str, GitOid)> =
                names.iter().map(|s| (0o100_644, s.as_str(), b)).collect();
            m.tree(&entries)
        };
        let ok = mk(MAX_TREE_ENTRIES);
        scan(&m, ok).unwrap();
        let over = mk(MAX_TREE_ENTRIES + 1);
        assert_eq!(kind_of(scan(&m, over)), ViolationKind::TooManyEntries);
        // The snapshot total (sum over all directories) is capped too.
        let half = mk(MAX_TREE_ENTRIES / 2 + 1);
        let root = m.tree(&[
            (0o040_000, "a", half),
            (0o040_000, "b", {
                let names: Vec<String> = (0..MAX_TREE_ENTRIES / 2 + 1)
                    .map(|i| format!("g{i:06}"))
                    .collect();
                let entries: Vec<(u32, &str, GitOid)> =
                    names.iter().map(|s| (0o100_644, s.as_str(), b)).collect();
                m.tree(&entries)
            }),
        ]);
        assert_eq!(kind_of(scan(&m, root)), ViolationKind::TooManyEntries);
    }

    #[test]
    fn collect_mode_reports_all_and_builds_remediation() {
        let m = Mem::default();
        let b = m.put(ObjKind::Blob, b"x");
        let root = m.tree(&[(0o100_644, ".git", b), (0o100_644, "..", b)]);
        let commit = {
            let body = format!(
                "tree {}\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nm\n",
                oid_hex(&root)
            );
            m.put(ObjKind::Commit, body.as_bytes())
        };
        let ctx = QuarantineContext {
            remote: "origin",
            branch_ref: "refs/heads/main",
            known_good_git_oid: Some("abc"),
        };
        let rep = check_direct_push(&m, &commit, &|_| false, &ctx).unwrap();
        assert!(rep.quarantined);
        assert_eq!(rep.commits[0].violations.len(), 2);
        let cmd = rep.remediation.unwrap();
        assert_eq!(
            cmd,
            format!(
                "git push --force-with-lease=refs/heads/main:{} origin abc:refs/heads/main",
                oid_hex(&commit)
            )
        );
        let clean = check_direct_push(&m, &commit, &|o| *o == commit, &ctx).unwrap();
        assert!(!clean.quarantined && clean.remediation.is_none());
    }

    #[test]
    fn rejects_wot_ws_variants_and_objkind_mismatches() {
        for bad in [
            b".wot-ws".as_slice(),
            b".WOT-WS",
            b".wot-ws.",
            b".wot-ws ",
            b".wot-ws::$DATA",
            ".\u{200B}wot-ws".as_bytes(),
            b".wot-w~1",
        ] {
            assert!(
                is_forbidden_component(bad),
                "expected `{}` to be rejected",
                String::from_utf8_lossy(bad)
            );
        }

        // ObjKind mismatch: file entry pointing at a Tree OID, and symlink entry pointing at a Tree OID.
        let m = Mem::default();
        let inner = m.tree(&[]);
        let bad_file_tree = m.tree(&[(0o100_644, "file.txt", inner)]);
        assert_eq!(kind_of(scan(&m, bad_file_tree)), ViolationKind::MalformedTree);

        let bad_sym_tree = m.tree(&[(0o120_000, "link", inner)]);
        assert_eq!(kind_of(scan(&m, bad_sym_tree)), ViolationKind::MalformedTree);
    }

    #[test]
    fn rejects_tree_dag_bomb_without_u64_overflow_and_enforces_depth_128() {
        let m = Mem::default();
        let leaf = m.put(ObjKind::Blob, b"x");
        // 66-level binary diamond DAG => 2^67 - 2 expanded entries (> u64::MAX / 2, would wrap unchecked u64!).
        let mut cur = m.tree(&[(0o100_644, "a", leaf), (0o100_644, "b", leaf)]);
        for _ in 0..65 {
            cur = m.tree(&[(0o040_000, "l", cur), (0o040_000, "r", cur)]);
        }
        assert_eq!(kind_of(scan(&m, cur)), ViolationKind::TooManyEntries);

        // Linear tree nesting: depth 128 passes; depth 129 rejects with InvalidPath.
        let mut ok_chain = m.tree(&[(0o100_644, "f", leaf)]);
        for _ in 0..MAX_TREE_DEPTH {
            ok_chain = m.tree(&[(0o040_000, "d", ok_chain)]);
        }
        scan(&m, ok_chain).expect("depth == MAX_TREE_DEPTH should succeed");
        let too_deep = m.tree(&[(0o040_000, "d", ok_chain)]);
        assert_eq!(kind_of(scan(&m, too_deep)), ViolationKind::InvalidPath);
    }

    #[test]
    fn rejects_chained_symlink_escape_and_loop_allows_valid_chain() {
        let m = Mem::default();
        let leaf = m.put(ObjKind::Blob, b"ok\n");

        // `sub/up -> ".."` (depth 1 -> 0, valid alone) + `dir/escape -> "../sub/up/../../secret"` (escapes through chain!)
        let up_blob = m.put(ObjKind::Blob, b"..");
        let sub = m.tree(&[(0o120_000, "up", up_blob)]);
        let esc_blob = m.put(ObjKind::Blob, b"../sub/up/../../secret");
        let dir = m.tree(&[(0o120_000, "escape", esc_blob)]);
        let root_escape = m.tree(&[(0o040_000, "dir", dir), (0o040_000, "sub", sub)]);
        assert_eq!(kind_of(scan(&m, root_escape)), ViolationKind::EscapingSymlink);

        // Symlink loop: `a -> "b"`, `b -> "a"`.
        let to_b = m.put(ObjKind::Blob, b"b");
        let to_a = m.put(ObjKind::Blob, b"a");
        let root_loop = m.tree(&[(0o120_000, "a", to_b), (0o120_000, "b", to_a)]);
        assert_eq!(kind_of(scan(&m, root_loop)), ViolationKind::EscapingSymlink);

        // Valid intra-repo chain: `a -> "dir/b"`, `dir/b -> "../file.txt"`.
        let to_dir_b = m.put(ObjKind::Blob, b"dir/b");
        let to_file = m.put(ObjKind::Blob, b"../file.txt");
        let dir_ok = m.tree(&[(0o120_000, "b", to_file)]);
        let root_ok = m.tree(&[
            (0o120_000, "a", to_dir_b),
            (0o040_000, "dir", dir_ok),
            (0o100_644, "file.txt", leaf),
        ]);
        scan(&m, root_ok).expect("valid intra-repo symlink chain must pass");
    }

    #[test]
    fn remediation_command_safely_quotes_shell_metacharacters() {
        let oid = GitOid::from([0xab; 20]);
        let ctx = QuarantineContext {
            remote: "origin; touch /tmp/pwn",
            branch_ref: "refs/heads/main$(id)\n",
            known_good_git_oid: Some("deadbeef`whoami`"),
        };
        let cmd = remediation_command(&ctx, &oid);
        assert!(!cmd.contains('\n'), "control chars must be stripped: {cmd}");
        assert!(
            cmd.contains("'--force-with-lease=refs/heads/main$(id):"),
            "branch shell metacharacters must be single-quoted: {cmd}"
        );
        assert!(
            cmd.contains("'origin; touch /tmp/pwn'"),
            "remote shell metacharacters must be single-quoted: {cmd}"
        );
        assert!(
            cmd.contains("'deadbeef`whoami`:refs/heads/main$(id)'"),
            "refspec shell metacharacters must be single-quoted: {cmd}"
        );

        let opt_ctx = QuarantineContext {
            remote: "--upload-pack=evil",
            branch_ref: "refs/heads/main",
            known_good_git_oid: None,
        };
        let opt_cmd = remediation_command(&opt_ctx, &oid);
        assert!(opt_cmd.contains(" -- '--upload-pack=evil' "), "{opt_cmd}");
        assert!(opt_cmd.contains("'<main@tip git oid>:refs/heads/main'"), "{opt_cmd}");
    }
}
