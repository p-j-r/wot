//! Plain-copy materialization and the `O_NOFOLLOW` working-tree scanner (§8.2 "Plain mode").
//!
//! * [`copy_file_plain`] is the fallback that always works (ext4, NTFS, cross-volume): it
//!   writes a brand new inode — **never a hardlink** — so editing or `chmod`ing the workspace
//!   file can never change the cached object.
//! * [`scan_workspace_changes`] finds what a workspace changed relative to its base tree with a
//!   walker that never follows links (`O_NOFOLLOW`; `FILE_FLAG_OPEN_REPARSE_POINT` on Windows),
//!   skips `scratch_paths`, rejects escaping symlinks, `.git` and `.wot-ws`, and uses a stat
//!   fast path (size + `mtime_ns` + mode) so unchanged files are never read.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use wot_model::{
    MAX_BLOB_BYTES, MAX_TREE_ENTRIES, ScratchPathMatcher, WotObject, is_forbidden_git_component,
    is_forbidden_wot_ws_component, validate_symlink_target,
};
use wot_proto::ObjectId;

use crate::{CacheMountError, Result};

/// Built-in OS and editor junk filenames/patterns ignored by default (lowest precedence;
/// overridable via `!pattern` in `.gitignore` or `.wotignore`).
pub const DEFAULT_IGNORE_PATTERNS: &[&str] = &[".DS_Store", "Thumbs.db", "*.swp", "*.swo"];

const MAX_IGNORE_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum directory nesting depth traversed by [`scan_workspace_changes`].
pub const MAX_SCAN_DEPTH: usize = 256;

/// Copy `src` to a **new** file `dst` (`O_EXCL`), never linking. Returns bytes copied.
pub fn copy_file_plain(src: &Path, dst: &Path) -> io::Result<u64> {
    let mut input = File::open(src)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut out = opts.open(dst)?;
    io::copy(&mut input, &mut out)
}

/// What the workspace was materialized from, per path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseEntry {
    /// A regular file.
    File {
        /// The `Blob` object id.
        id: ObjectId,
        /// Content length.
        size: u64,
        /// Exec bit.
        exec: bool,
        /// `mtime_ns` recorded when materialized (enables the stat fast path).
        mtime_ns: Option<i64>,
    },
    /// A symlink and its target.
    Symlink {
        /// Link target.
        target: String,
    },
}

/// Scanner options.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Anchored directory prefixes ignored entirely (`scratch_paths`, e.g. `target/`).
    pub scratch_paths: Vec<String>,
    /// Anchored prefixes that were never materialized (ACL-opaque or sparse-excluded): base
    /// entries below them are not reported as deleted.
    pub unmounted_prefixes: Vec<String>,
    /// Ignore the stat fast path and re-hash every file.
    pub force_rehash: bool,
}

/// Kind of change found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChangeKind {
    /// New path.
    Added,
    /// Content (or file/symlink type) changed.
    Modified,
    /// Path no longer exists.
    Deleted,
    /// Only the exec bit changed.
    ModeChanged,
}

/// One changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedChange {
    /// Repository-relative path (`/` separated).
    pub path: String,
    /// What changed.
    pub kind: ChangeKind,
    /// `Blob` id of the new content (files).
    pub new_id: Option<ObjectId>,
    /// New size (files).
    pub size: u64,
    /// Exec bit of the new file.
    pub exec: bool,
    /// New symlink target (symlinks).
    pub symlink_target: Option<String>,
    /// Observed `mtime_ns`.
    pub mtime_ns: Option<i64>,
}

/// A path the scanner refused to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRejection {
    /// The path.
    pub path: String,
    /// Why (`escaping symlink`, `forbidden component`, ...).
    pub reason: String,
}

/// Result of a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Changed paths, sorted by path.
    pub changes: Vec<ScannedChange>,
    /// Refused paths.
    pub rejected: Vec<ScanRejection>,
    /// Entries visited.
    pub visited: usize,
    /// Files whose content was read and hashed.
    pub hashed: usize,
    /// Paths skipped as scratch.
    pub scratch_skipped: usize,
    /// Paths skipped due to `.gitignore`, `.wotignore`, `.git/info/exclude`, or built-in OS junk.
    pub ignored_skipped: usize,
    /// Files seen (path -> blob id/size/mtime) that are unchanged: the next base.
    pub unchanged: BTreeMap<String, BaseEntry>,
}

#[derive(Debug, Clone)]
struct CompiledIgnoreRule {
    negated: bool,
    requires_dir: bool,
}

#[derive(Debug, Clone)]
struct IgnoreLayer {
    entries: Vec<(String, CompiledIgnoreRule)>,
}

#[derive(Debug, Clone)]
struct IgnoreStack {
    layers: Vec<IgnoreLayer>,
    set: GlobSet,
    metas: Vec<CompiledIgnoreRule>,
}

/// Reusable, symlink-safe ignore matcher consulting OS defaults, `.git/info/exclude`,
/// `.gitignore`, and `.wotignore` for arbitrary workspace-relative paths.
pub struct WorkspaceIgnoreMatcher {
    ws_root: PathBuf,
    root_stack: IgnoreStack,
}

impl WorkspaceIgnoreMatcher {
    /// Build a matcher rooted at `ws_root` (preloading root ignore layers).
    #[must_use]
    pub fn from_workspace(ws_root: &Path) -> Self {
        let mut root_stack = IgnoreStack::new(ws_root);
        root_stack.push_dir(ws_root, "");
        Self {
            ws_root: ws_root.to_path_buf(),
            root_stack,
        }
    }

    /// Returns `true` if `rel_path` matches root or ancestor `.gitignore` / `.wotignore` /
    /// `.git/info/exclude` / built-in default ignore rules (never traversing symlinked dirs or
    /// symlinked ignore files).
    #[must_use]
    pub fn is_ignored_path(&self, rel_path: &str, is_dir: bool) -> bool {
        let normalized = rel_path.replace('\\', "/");
        let norm = normalized.trim_matches('/');
        if norm.is_empty() {
            return false;
        }
        let comps: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return false;
        }
        let mut stack = self.root_stack.clone();
        let mut cur_dir = self.ws_root.clone();
        let mut rel_dir = String::new();
        for comp in &comps[..comps.len().saturating_sub(1)] {
            cur_dir.push(comp);
            if !rel_dir.is_empty() {
                rel_dir.push('/');
            }
            rel_dir.push_str(comp);
            let Ok(meta) = fs::symlink_metadata(&cur_dir) else {
                break;
            };
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                break;
            }
            stack.push_dir(&cur_dir, &rel_dir);
        }
        stack.is_ignored(norm, is_dir)
    }
}

impl IgnoreStack {
    fn new(root: &Path) -> Self {
        let mut layers = Vec::new();
        // Layer 0: Built-in OS/editor junk defaults.
        let defaults_text = DEFAULT_IGNORE_PATTERNS.join("\n");
        layers.push(IgnoreLayer {
            entries: compile_ignore_entries(&defaults_text, ""),
        });
        // Layer 1: `<root>/.git/info/exclude` if present under non-symlink `.git` dirs.
        let git_dir = root.join(".git");
        let git_info_dir = git_dir.join("info");
        if fs::symlink_metadata(&git_dir).is_ok_and(|m| m.file_type().is_dir())
            && fs::symlink_metadata(&git_info_dir).is_ok_and(|m| m.file_type().is_dir())
            && let Some(text) = read_ignore_file_safe(&git_info_dir.join("exclude"))
        {
            layers.push(IgnoreLayer {
                entries: compile_ignore_entries(&text, ""),
            });
        }
        let mut stack = Self {
            layers,
            set: GlobSet::empty(),
            metas: Vec::new(),
        };
        stack.rebuild();
        stack
    }

    fn rebuild(&mut self) {
        let mut builder = GlobSetBuilder::new();
        let mut metas = Vec::new();
        for layer in &self.layers {
            for (pat, meta) in &layer.entries {
                if let Ok(glob) = GlobBuilder::new(pat).literal_separator(true).build() {
                    builder.add(glob);
                    metas.push(meta.clone());
                }
            }
        }
        if let Ok(set) = builder.build() {
            self.set = set;
            self.metas = metas;
        }
    }

    fn push_dir(&mut self, dir: &Path, rel_dir: &str) {
        let mut pushed = false;
        if let Some(text) = read_ignore_file_safe(&dir.join(".gitignore")) {
            let entries = compile_ignore_entries(&text, rel_dir);
            if !entries.is_empty() {
                self.layers.push(IgnoreLayer { entries });
                pushed = true;
            }
        }
        if let Some(text) = read_ignore_file_safe(&dir.join(".wotignore")) {
            let entries = compile_ignore_entries(&text, rel_dir);
            if !entries.is_empty() {
                self.layers.push(IgnoreLayer { entries });
                pushed = true;
            }
        }
        if pushed {
            self.rebuild();
        }
    }

    /// These rules plus those in `dir`, sharing the current ones when `dir` adds none.
    fn with_dir(self: &Arc<Self>, dir: &Path, rel_dir: &str) -> Arc<Self> {
        let has_rules = [".gitignore", ".wotignore"]
            .iter()
            .any(|name| fs::symlink_metadata(dir.join(name)).is_ok());
        if !has_rules {
            return Arc::clone(self);
        }
        let mut stack = Self::clone(self);
        stack.push_dir(dir, rel_dir);
        Arc::new(stack)
    }

    fn is_ignored(&self, rel: &str, is_dir: bool) -> bool {
        if self.metas.is_empty() {
            return false;
        }
        let mut matches = Vec::new();
        self.set.matches_into(rel, &mut matches);
        if matches.is_empty() {
            return false;
        }
        let mut ignored = false;
        matches.sort_unstable();
        for idx in matches {
            let meta = &self.metas[idx];
            if meta.requires_dir && !is_dir {
                continue;
            }
            ignored = !meta.negated;
        }
        ignored
    }
}

fn read_ignore_file_safe(path: &Path) -> Option<String> {
    let f = open_nofollow(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_IGNORE_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len().min(MAX_IGNORE_FILE_BYTES)).unwrap_or(0));
    f.take(MAX_IGNORE_FILE_BYTES + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > MAX_IGNORE_FILE_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn unescape_trailing_spaces(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        if end >= 2 && bytes[end - 2] == b'\\' {
            break;
        }
        end -= 1;
    }
    let trimmed = &s[..end];
    trimmed.replace("\\ ", " ")
}

fn compile_ignore_entries(text: &str, base_dir: &str) -> Vec<(String, CompiledIgnoreRule)> {
    let mut out = Vec::new();
    let base_prefix = if base_dir.is_empty() {
        String::new()
    } else {
        format!("{base_dir}/")
    };

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut s = unescape_trailing_spaces(line);
        if s.is_empty() {
            continue;
        }
        let negated = if let Some(rest) = s.strip_prefix('!') {
            s = rest.to_owned();
            true
        } else {
            if let Some(rest) = s.strip_prefix("\\#").or_else(|| s.strip_prefix("\\!")) {
                s = format!("{}{rest}", &s[1..2]);
            }
            false
        };
        if s.is_empty() {
            continue;
        }
        let dir_only = s.ends_with('/');
        let s = s.trim_end_matches('/');
        if s.is_empty() {
            continue;
        }
        let mut anchored = s.starts_with('/') || s.contains('/');
        let mut pat = s.trim_start_matches('/');
        while let Some(rest) = pat.strip_prefix("**/") {
            pat = rest;
            anchored = false;
        }
        if pat.is_empty() {
            continue;
        }

        if anchored {
            let exact = format!("{base_prefix}{pat}");
            out.push((
                exact.clone(),
                CompiledIgnoreRule {
                    negated,
                    requires_dir: dir_only,
                },
            ));
            out.push((
                format!("{exact}/**"),
                CompiledIgnoreRule {
                    negated,
                    requires_dir: false,
                },
            ));
        } else {
            let direct = format!("{base_prefix}{pat}");
            let nested = format!("{base_prefix}**/{pat}");
            out.push((
                direct.clone(),
                CompiledIgnoreRule {
                    negated,
                    requires_dir: dir_only,
                },
            ));
            out.push((
                nested.clone(),
                CompiledIgnoreRule {
                    negated,
                    requires_dir: dir_only,
                },
            ));
            out.push((
                format!("{direct}/**"),
                CompiledIgnoreRule {
                    negated,
                    requires_dir: false,
                },
            ));
            out.push((
                format!("{nested}/**"),
                CompiledIgnoreRule {
                    negated,
                    requires_dir: false,
                },
            ));
        }
    }
    out
}

/// Blob id of raw file `content` (inline blob object, or FastCDC-chunked above 4 MiB).
pub fn content_blob_id(content: &[u8]) -> Result<ObjectId> {
    let chunked =
        wot_model::chunk_blob_bytes(content).map_err(|e| CacheMountError::Object(e.to_string()))?;
    WotObject::Blob(chunked.blob)
        .object_id()
        .map_err(|e| CacheMountError::Object(e.to_string()))
}

fn mtime_ns_of(meta: &fs::Metadata) -> Option<i64> {
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos()).ok()
}

#[cfg(unix)]
fn is_exec(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(all(not(unix), test))]
fn is_exec(_meta: &fs::Metadata) -> bool {
    false
}

/// Open `path` without following a final symlink.
fn open_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT
        opts.custom_flags(0x0020_0000);
    }
    opts.open(path)
}

fn under(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    !p.is_empty() && (path == p || path.starts_with(&format!("{p}/")))
}

/// A directory still to be listed.
struct DirJob {
    dir: PathBuf,
    rel: String,
    depth: usize,
    /// Rules of all parent directories.
    ignore: Arc<IgnoreStack>,
}

/// Entries listed on the calling thread before helper threads are started. Small workspaces finish
/// sooner than threads would start.
const PARALLEL_AFTER_ENTRIES: usize = 2048;
const MAX_SCAN_THREADS: usize = 8;

/// Lists directories and compares their files with the base tree. Each thread has its own.
struct Scanner<'a> {
    base: &'a BTreeMap<String, BaseEntry>,
    opts: &'a ScanOptions,
    scratch: &'a ScratchPathMatcher,
    /// Entries visited by all threads.
    visited: &'a AtomicUsize,
    ignore: Arc<IgnoreStack>,
    subdirs: Vec<DirJob>,
    unchanged: Vec<(String, BaseEntry)>,
    report: ScanReport,
}

impl Scanner<'_> {
    fn is_scratch(&self, rel: &str) -> bool {
        self.scratch.is_match(rel)
    }

    fn has_tracked_prefix(&self, rel_dir: &str) -> bool {
        let prefix = format!("{rel_dir}/");
        self.base.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix))
    }

    fn reject(&mut self, path: &str, reason: &str) {
        self.report.rejected.push(ScanRejection {
            path: path.to_owned(),
            reason: reason.to_owned(),
        });
    }

    /// List one directory. Its subdirectories are added to `self.subdirs`.
    fn scan_dir(&mut self, job: DirJob) -> Result<()> {
        if job.depth > MAX_SCAN_DEPTH {
            return Err(CacheMountError::PathRefused {
                reason: format!("directory nesting depth {} exceeds maximum {MAX_SCAN_DEPTH}", job.depth),
                path: job.rel,
            });
        }
        self.ignore = job.ignore.with_dir(&job.dir, &job.rel);
        self.walk_entries(&job.dir, &job.rel, job.depth)
    }

    fn walk_entries(&mut self, dir: &Path, rel_dir: &str, depth: usize) -> Result<()> {
        let rd = match fs::read_dir(dir) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for ent in entries {
            let name = ent.file_name();
            let Some(name) = name.to_str() else {
                self.reject(&format!("{rel_dir}{}", name.to_string_lossy()), "non-UTF-8 name");
                continue;
            };
            let rel = if rel_dir.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_dir}/{name}")
            };
            if self.visited.fetch_add(1, Ordering::Relaxed) >= MAX_TREE_ENTRIES {
                return Err(CacheMountError::PathRefused {
                    path: rel,
                    reason: format!("more than {MAX_TREE_ENTRIES} entries"),
                });
            }
            if is_forbidden_git_component(name) || is_forbidden_wot_ws_component(name) {
                self.reject(&rel, "forbidden component (.git / .wot-ws)");
                continue;
            }
            if self.is_scratch(&rel) {
                self.report.scratch_skipped += 1;
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(ent.path()) else { continue };
            let ft = meta.file_type();
            let is_dir = ft.is_dir();
            if self.ignore.is_ignored(&rel, is_dir) {
                let tracked = if is_dir {
                    self.has_tracked_prefix(&rel)
                } else {
                    self.base.contains_key(&rel)
                };
                if !tracked {
                    self.report.ignored_skipped += 1;
                    continue;
                }
            }
            if is_dir {
                self.subdirs.push(DirJob {
                    dir: ent.path(),
                    rel,
                    depth: depth + 1,
                    ignore: Arc::clone(&self.ignore),
                });
            } else if ft.is_symlink() {
                self.visit_symlink(&ent.path(), &rel);
            } else if ft.is_file() {
                self.visit_file(&ent.path(), &rel, &meta)?;
            }
            // sockets, fifos and devices are never part of a tree: ignored.
        }
        Ok(())
    }

    fn visit_symlink(&mut self, path: &Path, rel: &str) {
        let Ok(target) = fs::read_link(path) else { return };
        let Some(tstr) = target.to_str().map(str::to_owned) else {
            self.reject(rel, "non-UTF-8 symlink target");
            return;
        };
        if let Err(e) = validate_symlink_target(rel, tstr.as_bytes()) {
            self.reject(rel, &format!("rejected symlink: {e}"));
            return;
        }
        match self.base.get(rel) {
            Some(BaseEntry::Symlink { target: t }) if *t == tstr => {
                self.unchanged
                    .push((rel.to_owned(), BaseEntry::Symlink { target: tstr }));
            }
            other => {
                let kind = if other.is_some() { ChangeKind::Modified } else { ChangeKind::Added };
                self.report.changes.push(ScannedChange {
                    path: rel.to_owned(),
                    kind,
                    new_id: None,
                    size: tstr.len() as u64,
                    exec: false,
                    symlink_target: Some(tstr),
                    mtime_ns: None,
                });
            }
        }
    }

    fn visit_file(&mut self, path: &Path, rel: &str, meta: &fs::Metadata) -> Result<()> {
        #[cfg(unix)]
        let exec = is_exec(meta);
        #[cfg(not(unix))]
        let exec = match self.base.get(rel) {
            Some(BaseEntry::File { exec, .. }) => *exec,
            _ => false,
        };
        let size = meta.len();
        let mtime = mtime_ns_of(meta);
        if size > MAX_BLOB_BYTES as u64 {
            self.reject(rel, "blob over max_blob_bytes (256 MiB)");
            return Ok(());
        }
        if let Some(BaseEntry::File {
            id,
            size: bsize,
            exec: bexec,
            mtime_ns: bm,
        }) = self.base.get(rel)
            && !self.opts.force_rehash
            && *bsize == size
            && bm.is_some()
            && *bm == mtime
        {
            if *bexec == exec {
                self.unchanged.push((
                    rel.to_owned(),
                    BaseEntry::File {
                        id: *id,
                        size,
                        exec,
                        mtime_ns: mtime,
                    },
                ));
            } else {
                self.report.changes.push(ScannedChange {
                    path: rel.to_owned(),
                    kind: ChangeKind::ModeChanged,
                    new_id: Some(*id),
                    size,
                    exec,
                    symlink_target: None,
                    mtime_ns: mtime,
                });
            }
            return Ok(());
        }
        // Read through an O_NOFOLLOW descriptor and re-check it is still a regular file.
        let f = match open_nofollow(path) {
            Ok(f) => f,
            Err(e) => {
                self.reject(rel, &format!("cannot open without following links: {e}"));
                return Ok(());
            }
        };
        let fmeta = f.metadata()?;
        if !fmeta.is_file() {
            self.reject(rel, "not a regular file after open");
            return Ok(());
        }
        if fmeta.len() > MAX_BLOB_BYTES as u64 {
            self.reject(rel, "blob over max_blob_bytes (256 MiB)");
            return Ok(());
        }
        let mut data = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
        f.take((MAX_BLOB_BYTES as u64) + 1).read_to_end(&mut data)?;
        if data.len() > MAX_BLOB_BYTES {
            self.reject(rel, "blob over max_blob_bytes (256 MiB)");
            return Ok(());
        }
        self.report.hashed += 1;
        let id = content_blob_id(&data)?;
        let kind = match self.base.get(rel) {
            Some(BaseEntry::File { id: bid, exec: bexec, .. }) => {
                if *bid == id {
                    if *bexec == exec {
                        // touched but identical: unchanged; refresh the recorded mtime.
                        self.unchanged.push((
                            rel.to_owned(),
                            BaseEntry::File {
                                id,
                                size: data.len() as u64,
                                exec,
                                mtime_ns: mtime,
                            },
                        ));
                        return Ok(());
                    }
                    ChangeKind::ModeChanged
                } else {
                    ChangeKind::Modified
                }
            }
            Some(BaseEntry::Symlink { .. }) => ChangeKind::Modified,
            None => ChangeKind::Added,
        };
        self.report.changes.push(ScannedChange {
            path: rel.to_owned(),
            kind,
            new_id: Some(id),
            size: data.len() as u64,
            exec,
            symlink_target: None,
            mtime_ns: mtime,
        });
        Ok(())
    }
}

/// Directories waiting to be listed, and how many threads are listing one right now.
struct JobQueue {
    jobs: Vec<DirJob>,
    busy: usize,
    /// The first failure. It stops all threads.
    error: Option<CacheMountError>,
}

fn scan_from_queue(scanner: &mut Scanner<'_>, queue: &Mutex<JobQueue>, changed: &Condvar) {
    let lock = || queue.lock().unwrap_or_else(PoisonError::into_inner);
    let mut q = lock();
    loop {
        if q.error.is_some() {
            return;
        }
        let Some(job) = q.jobs.pop() else {
            if q.busy == 0 {
                return;
            }
            q = changed.wait(q).unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        q.busy += 1;
        drop(q);
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| scanner.scan_dir(job)));
        q = lock();
        q.busy -= 1;
        q.jobs.append(&mut scanner.subdirs);
        let panic = match result {
            Ok(Ok(())) => None,
            Ok(Err(e)) => {
                q.error.get_or_insert(e);
                None
            }
            Err(panic) => {
                // Release the waiting threads before passing the panic on.
                q.error.get_or_insert_with(|| CacheMountError::State("scan thread panicked".to_owned()));
                Some(panic)
            }
        };
        changed.notify_all();
        if let Some(panic) = panic {
            drop(q);
            std::panic::resume_unwind(panic);
        }
    }
}

/// Scan `root` against `base` and report added / modified / deleted / mode-changed paths.
///
/// Every directory is listed and every file is checked. Large workspaces use several threads.
pub fn scan_workspace_changes(
    root: &Path,
    base: &BTreeMap<String, BaseEntry>,
    opts: &ScanOptions,
) -> Result<ScanReport> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(MAX_SCAN_THREADS);
    scan_with_threads(root, base, opts, threads, PARALLEL_AFTER_ENTRIES)
}

fn scan_with_threads(
    root: &Path,
    base: &BTreeMap<String, BaseEntry>,
    opts: &ScanOptions,
    threads: usize,
    parallel_after: usize,
) -> Result<ScanReport> {
    let visited = AtomicUsize::new(0);
    let root_rules = Arc::new(IgnoreStack::new(root));
    let scratch = ScratchPathMatcher::from_lossy(&opts.scratch_paths);
    let new_scanner = || Scanner {
        base,
        opts,
        scratch: &scratch,
        visited: &visited,
        ignore: Arc::clone(&root_rules),
        subdirs: Vec::new(),
        unchanged: Vec::new(),
        report: ScanReport::default(),
    };

    let mut first = new_scanner();
    first.subdirs.push(DirJob {
        dir: root.to_path_buf(),
        rel: String::new(),
        depth: 0,
        ignore: Arc::clone(&root_rules),
    });
    while visited.load(Ordering::Relaxed) < parallel_after
        && let Some(job) = first.subdirs.pop()
    {
        first.scan_dir(job)?;
    }

    let mut scanners = Vec::new();
    if !first.subdirs.is_empty() {
        let queue = Mutex::new(JobQueue {
            jobs: std::mem::take(&mut first.subdirs),
            busy: 0,
            error: None,
        });
        let changed = Condvar::new();
        std::thread::scope(|scope| {
            let helpers: Vec<_> = (1..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut scanner = new_scanner();
                        scan_from_queue(&mut scanner, &queue, &changed);
                        scanner
                    })
                })
                .collect();
            scan_from_queue(&mut first, &queue, &changed);
            for helper in helpers {
                match helper.join() {
                    Ok(scanner) => scanners.push(scanner),
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
        });
        if let Some(e) = queue.into_inner().unwrap_or_else(PoisonError::into_inner).error {
            return Err(e);
        }
    }

    let mut report = std::mem::take(&mut first.report);
    let mut unchanged = std::mem::take(&mut first.unchanged);
    for mut s in scanners {
        report.changes.append(&mut s.report.changes);
        report.rejected.append(&mut s.report.rejected);
        report.hashed += s.report.hashed;
        report.scratch_skipped += s.report.scratch_skipped;
        report.ignored_skipped += s.report.ignored_skipped;
        unchanged.append(&mut s.unchanged);
    }
    report.visited = visited.into_inner();
    report.rejected.sort_by(|a, b| a.path.cmp(&b.path));
    unchanged.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    // Whatever the base has beyond the files found is deleted, unless the scan never looks there.
    let accounted: BTreeSet<&str> = report
        .changes
        .iter()
        .map(|c| c.path.as_str())
        .chain(report.rejected.iter().map(|r| r.path.as_str()))
        .collect();
    let mut found = unchanged.iter().map(|(path, _)| path.as_str()).peekable();
    let mut deleted = Vec::new();
    for path in base.keys() {
        while found.next_if(|f| *f < path.as_str()).is_some() {}
        if found.peek() == Some(&path.as_str())
            || accounted.contains(path.as_str())
            || scratch.is_match(path)
            || opts.unmounted_prefixes.iter().any(|p| under(path, p))
        {
            continue;
        }
        deleted.push(ScannedChange {
            path: path.clone(),
            kind: ChangeKind::Deleted,
            new_id: None,
            size: 0,
            exec: false,
            symlink_target: None,
            mtime_ns: None,
        });
    }
    report.changes.append(&mut deleted);
    report.changes.sort_by(|a, b| a.path.cmp(&b.path));
    report.unchanged = unchanged.into_iter().collect();
    Ok(report)
}

/// List all non-ignored, non-scratch workspace files (used by read-only tools like `wot-git-shim ls-files`).
pub fn list_unignored_workspace_files(root: &Path, scratch_paths: &[String]) -> Result<Vec<String>> {
    let opts = ScanOptions {
        scratch_paths: scratch_paths.to_vec(),
        unmounted_prefixes: Vec::new(),
        force_rehash: false,
    };
    let report = scan_workspace_changes(root, &BTreeMap::new(), &opts)?;
    let mut files: Vec<String> = report.changes.into_iter().map(|c| c.path).collect();
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    fn base_for(root: &Path, files: &[&str]) -> BTreeMap<String, BaseEntry> {
        files
            .iter()
            .map(|rel| {
                let data = fs::read(root.join(rel)).unwrap();
                let meta = fs::metadata(root.join(rel)).unwrap();
                (
                    (*rel).to_owned(),
                    BaseEntry::File {
                        id: content_blob_id(&data).unwrap(),
                        size: data.len() as u64,
                        exec: is_exec(&meta),
                        mtime_ns: mtime_ns_of(&meta),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn plain_copy_is_a_new_inode_never_a_hardlink() {
        let td = tempfile::tempdir().unwrap();
        fs::write(td.path().join("src"), b"object bytes").unwrap();
        copy_file_plain(&td.path().join("src"), &td.path().join("dst")).unwrap();
        assert_eq!(fs::read(td.path().join("dst")).unwrap(), b"object bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let a = fs::metadata(td.path().join("src")).unwrap();
            let b = fs::metadata(td.path().join("dst")).unwrap();
            assert_ne!(a.ino(), b.ino());
            assert_eq!(a.nlink(), 1);
            assert_eq!(b.nlink(), 1);
        }
        assert!(copy_file_plain(&td.path().join("src"), &td.path().join("dst")).is_err(), "O_EXCL");
    }

    #[test]
    fn scan_reports_add_modify_delete_and_mode_change_with_stat_fast_path() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        write(r, "a.txt", b"one");
        write(r, "b.txt", b"two");
        write(r, "sub/c.txt", b"three");
        write(r, "exec.sh", b"#!/bin/sh\n");
        let base = base_for(r, &["a.txt", "b.txt", "sub/c.txt", "exec.sh"]);

        // nothing changed -> no reads at all
        let rep = scan_workspace_changes(r, &base, &ScanOptions::default()).unwrap();
        assert!(rep.changes.is_empty(), "{:?}", rep.changes);
        assert_eq!(rep.hashed, 0, "stat fast path must not read unchanged files");
        assert_eq!(rep.unchanged.len(), 4);

        write(r, "a.txt", b"ONE!");
        fs::remove_file(r.join("b.txt")).unwrap();
        write(r, "new/d.txt", b"d");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(r.join("exec.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rep = scan_workspace_changes(r, &base, &ScanOptions::default()).unwrap();
        let by: BTreeMap<_, _> = rep.changes.iter().map(|c| (c.path.as_str(), c.kind)).collect();
        assert_eq!(by["a.txt"], ChangeKind::Modified);
        assert_eq!(by["b.txt"], ChangeKind::Deleted);
        assert_eq!(by["new/d.txt"], ChangeKind::Added);
        #[cfg(unix)]
        assert_eq!(by["exec.sh"], ChangeKind::ModeChanged);
        assert!(!by.contains_key("sub/c.txt"));
        let a = rep.changes.iter().find(|c| c.path == "a.txt").unwrap();
        assert_eq!(a.new_id, Some(content_blob_id(b"ONE!").unwrap()));
    }

    #[test]
    fn scan_ignores_scratch_and_unmounted_and_rejects_git_and_sentinel() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        write(r, "src/lib.rs", b"x");
        write(r, "target/debug/big.o", b"obj");
        write(r, ".git/config", b"[core]");
        write(r, ".wot-ws", b"sentinel");
        write(r, "sub/.GIT/hooks", b"h");
        let mut base = base_for(r, &["src/lib.rs"]);
        // A base entry that was never mounted (ACL-opaque) must not be reported deleted.
        base.insert(
            "secret/key.pem".into(),
            BaseEntry::File {
                id: ObjectId::ZERO,
                size: 1,
                exec: false,
                mtime_ns: None,
            },
        );
        let opts = ScanOptions {
            scratch_paths: vec!["target/".into()],
            unmounted_prefixes: vec!["secret/".into()],
            force_rehash: false,
        };
        let rep = scan_workspace_changes(r, &base, &opts).unwrap();
        assert!(rep.changes.is_empty(), "{:?}", rep.changes);
        assert_eq!(rep.scratch_skipped, 1);
        let rej: Vec<_> = rep.rejected.iter().map(|x| x.path.as_str()).collect();
        assert!(rej.contains(&".git"), "{rej:?}");
        assert!(rej.contains(&".wot-ws"), "{rej:?}");
        assert!(rej.contains(&"sub/.GIT"), "{rej:?}");
    }

    #[test]
    fn scan_prunes_glob_scratch_paths() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        write(r, "formal/harnesses/a/target/out.bin", b"scratch");
        write(r, "formal/harnesses/b/target/debug/tool", b"scratch2");
        write(r, "formal/harnesses/a/src/lib.rs", b"pub fn ok() {}\n");

        let opts = ScanOptions {
            scratch_paths: vec!["formal/harnesses/*/target/".into()],
            ..ScanOptions::default()
        };
        let rep = scan_workspace_changes(r, &BTreeMap::new(), &opts).unwrap();
        let paths: Vec<_> = rep.changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, vec!["formal/harnesses/a/src/lib.rs"]);
        assert_eq!(rep.scratch_skipped, 2);
    }

    #[cfg(unix)]
    #[test]
    fn scan_rejects_escaping_symlinks_and_never_follows() {
        let td = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"top secret").unwrap();
        let r = td.path();
        write(r, "real.txt", b"hi");
        std::os::unix::fs::symlink(outside.path(), r.join("escape_dir")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", r.join("abs")).unwrap();
        std::os::unix::fs::symlink("../../up", r.join("up")).unwrap();
        std::os::unix::fs::symlink("real.txt", r.join("ok_link")).unwrap();
        let rep = scan_workspace_changes(r, &BTreeMap::new(), &ScanOptions::default()).unwrap();
        let added: Vec<_> = rep.changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(added, vec!["ok_link", "real.txt"]);
        let rej: BTreeSet<_> = rep.rejected.iter().map(|x| x.path.as_str()).collect();
        assert!(rej.contains("escape_dir") && rej.contains("abs") && rej.contains("up"), "{rej:?}");
        // nothing below the escaping dir link was read
        assert!(!rep.changes.iter().any(|c| c.path.contains("secret")));

        // O_NOFOLLOW: a symlink swapped in for a tracked file is never read through.
        let mut base = BTreeMap::new();
        base.insert(
            "swap".to_owned(),
            BaseEntry::File {
                id: ObjectId::ZERO,
                size: 3,
                exec: false,
                mtime_ns: None,
            },
        );
        std::os::unix::fs::symlink(outside.path().join("secret"), r.join("swap")).unwrap();
        let rep = scan_workspace_changes(r, &base, &ScanOptions::default()).unwrap();
        assert!(rep.rejected.iter().any(|x| x.path == "swap"));
        assert!(rep.changes.iter().all(|c| c.new_id != Some(content_blob_id(b"top secret").unwrap())));
    }

    #[test]
    fn gitignore_wotignore_exclude_and_os_defaults() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        write(r, ".gitignore", b"*.log\nbuild/\nignored_by_git.txt\n");
        write(r, ".wotignore", b"!keep.log\n*.secret\n");
        write(r, ".git/info/exclude", b"*.bak\n");
        write(r, "src/main.rs", b"fn main() {}\n");
        write(r, "app.log", b"noise\n");
        write(r, "keep.log", b"overridden by wotignore\n");
        write(r, "build/out.o", b"obj\n");
        write(r, "ignored_by_git.txt", b"ignored\n");
        write(r, "api.secret", b"secret\n");
        write(r, "notes.bak", b"backup\n");
        write(r, ".DS_Store", b"finder\n");
        write(r, "Thumbs.db", b"win\n");
        write(r, "edit.swp", b"vim\n");
        write(r, "tracked_ignored.log", b"tracked content\n");

        let mut base = BTreeMap::new();
        base.insert(
            "tracked_ignored.log".to_owned(),
            BaseEntry::File {
                id: ObjectId::ZERO,
                size: 5,
                exec: false,
                mtime_ns: None,
            },
        );
        let opts = ScanOptions::default();
        let rep = scan_workspace_changes(r, &base, &opts).unwrap();
        let paths: BTreeSet<_> = rep.changes.iter().map(|c| c.path.as_str()).collect();
        assert!(paths.contains("src/main.rs"), "{paths:?}");
        assert!(paths.contains(".gitignore"), "{paths:?}");
        assert!(paths.contains(".wotignore"), "{paths:?}");
        assert!(paths.contains("keep.log"), "{paths:?}");
        assert!(paths.contains("tracked_ignored.log"), "{paths:?}");
        assert!(!paths.contains("app.log"), "{paths:?}");
        assert!(!paths.contains("build/out.o"), "{paths:?}");
        assert!(!paths.contains("ignored_by_git.txt"), "{paths:?}");
        assert!(!paths.contains("api.secret"), "{paths:?}");
        assert!(!paths.contains("notes.bak"), "{paths:?}");
        assert!(!paths.contains(".DS_Store"), "{paths:?}");
        assert!(!paths.contains("Thumbs.db"), "{paths:?}");
        assert!(!paths.contains("edit.swp"), "{paths:?}");
        assert!(rep.ignored_skipped >= 7);

        let listed = list_unignored_workspace_files(r, &opts.scratch_paths).unwrap();
        assert!(listed.contains(&"src/main.rs".to_owned()));
        assert!(listed.contains(&"keep.log".to_owned()));
        assert!(!listed.contains(&".DS_Store".to_owned()));
        assert!(!listed.contains(&"app.log".to_owned()));
    }

    #[test]
    fn rejects_hardened_wot_ws_variants_and_excessive_depth_and_oversized_ignore() {
        assert!(is_forbidden_wot_ws_component(".wot-ws."));
        assert!(is_forbidden_wot_ws_component(".\u{200B}wot-ws"));
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        write(r, "ok.txt", b"ok");
        write(r, ".WOT-WS/meta", b"x");
        write(r, "sub/.wot-ws./meta", b"x");
        write(r, "sub2/.\u{200B}wot-ws/meta", b"x");
        // Oversized .gitignore (> 1 MiB) is safely ignored instead of OOM.
        write(r, ".gitignore", &vec![b'a'; (MAX_IGNORE_FILE_BYTES as usize) + 64]);

        let rep = scan_workspace_changes(r, &BTreeMap::new(), &ScanOptions::default()).unwrap();
        let rej: BTreeSet<_> = rep.rejected.iter().map(|x| x.path.as_str()).collect();
        assert!(rej.contains(".WOT-WS"), "{rej:?}");
        #[cfg(unix)]
        assert!(rej.contains("sub/.wot-ws."), "{rej:?}");
        #[cfg(windows)]
        assert!(rej.contains("sub/.wot-ws"), "{rej:?}");
        assert!(rej.contains("sub2/.\u{200B}wot-ws"), "{rej:?}");

        // Excessive directory depth fails closed with PathRefused.
        let deep_td = tempfile::tempdir().unwrap();
        let deep_base = fs::canonicalize(deep_td.path()).unwrap();
        let mut cur = deep_base.clone();
        for _ in 0..=(MAX_SCAN_DEPTH + 1) {
            cur.push("d");
        }
        fs::create_dir_all(&cur).unwrap();
        let err = scan_workspace_changes(&deep_base, &BTreeMap::new(), &ScanOptions::default())
            .unwrap_err();
        let _ = fs::remove_dir_all(&deep_base);
        assert!(matches!(err, CacheMountError::PathRefused { .. }), "{err:?}");
    }

    #[test]
    fn workspace_ignore_matcher_respects_root_nested_negation_and_nofollow() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        write(r, ".gitignore", b".elixir_ls/\n*.tmp\n");
        write(r, ".wotignore", b"_build/\ncustom_cache/\n!important.tmp\n");
        write(r, "apps/sub/.wotignore", b"local_out/\n");
        write(r, "_build/dev/app.beam", b"beam");
        write(r, ".elixir_ls/state.db", b"db");
        write(r, "custom_cache/item.bin", b"bin");
        write(r, "apps/sub/local_out/a.o", b"o");
        write(r, "important.tmp", b"keep");
        write(r, "scratch.tmp", b"drop");

        let matcher = WorkspaceIgnoreMatcher::from_workspace(r);
        assert!(matcher.is_ignored_path("_build/dev/app.beam", false));
        assert!(matcher.is_ignored_path("_build", true));
        assert!(matcher.is_ignored_path(".elixir_ls/state.db", false));
        assert!(matcher.is_ignored_path("custom_cache/item.bin", false));
        assert!(matcher.is_ignored_path("apps/sub/local_out/a.o", false));
        assert!(matcher.is_ignored_path("scratch.tmp", false));
        assert!(!matcher.is_ignored_path("important.tmp", false));
        assert!(!matcher.is_ignored_path("src/main.rs", false));

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("evil"), b"*.rs\n").unwrap();
            fs::create_dir_all(r.join("sym")).unwrap();
            std::os::unix::fs::symlink(outside.path().join("evil"), r.join("sym/.wotignore")).unwrap();
            assert!(
                !matcher.is_ignored_path("sym/lib.rs", false),
                "symlinked .wotignore must be ignored via O_NOFOLLOW"
            );
        }
    }

    #[test]
    fn threads_do_not_change_the_result() {
        let td = tempfile::tempdir().unwrap();
        let r = td.path();
        for d in 0..60 {
            let dir = r.join(format!("a{}/b{}/c{d}", d % 3, d % 7));
            fs::create_dir_all(&dir).unwrap();
            for f in 0..12 {
                fs::write(dir.join(format!("f{f}.{}", ["rs", "log", "tmp"][f % 3])), format!("{d}/{f}")).unwrap();
            }
            if d % 5 == 0 {
                fs::write(dir.join(".gitignore"), "*.log\n!f1.log\n").unwrap();
            }
        }
        fs::write(r.join(".wotignore"), "*.tmp\na2/b1/\n").unwrap();
        fs::create_dir_all(r.join("target/deep")).unwrap();
        fs::write(r.join("target/deep/x"), "x").unwrap();
        let opts = ScanOptions { scratch_paths: vec!["target/".to_owned()], ..ScanOptions::default() };

        // A base that is partly right: later files are new, changed, deleted, or ignored but tracked.
        let mut base = scan_with_threads(r, &BTreeMap::new(), &opts, 1, usize::MAX)
            .unwrap()
            .changes
            .into_iter()
            .filter(|c| !c.path.ends_with("f3.rs"))
            .map(|c| {
                let id = if c.path.ends_with("f6.rs") { ObjectId::hash_bytes(b"other") } else { c.new_id.unwrap() };
                let mtime_ns = if c.path.ends_with("f6.rs") { None } else { c.mtime_ns };
                (c.path, BaseEntry::File { id, size: c.size, exec: c.exec, mtime_ns })
            })
            .collect::<BTreeMap<_, _>>();
        for gone in ["a0/b0/c0/f2.tmp", "a0/gone.rs", "target/deep/old", "zz/last"] {
            base.insert(gone.to_owned(), BaseEntry::Symlink { target: "x".to_owned() });
        }

        let one = scan_with_threads(r, &base, &opts, 1, usize::MAX).unwrap();
        assert!(one.changes.iter().any(|c| c.kind == ChangeKind::Added));
        assert!(one.changes.iter().any(|c| c.kind == ChangeKind::Modified));
        let deleted: Vec<_> = one.changes.iter().filter(|c| c.kind == ChangeKind::Deleted).collect();
        assert_eq!(deleted.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(), ["a0/gone.rs", "zz/last"]);
        for threads in [2, 8] {
            for _ in 0..20 {
                assert_eq!(scan_with_threads(r, &base, &opts, threads, 0).unwrap(), one);
            }
        }
    }

    #[test]
    fn a_failure_in_one_directory_stops_every_thread() {
        let td = tempfile::tempdir().unwrap();
        for d in 0..50 {
            fs::create_dir_all(td.path().join(format!("d{d}/e"))).unwrap();
        }
        let mut deep = td.path().join("d7");
        for _ in 0..=MAX_SCAN_DEPTH {
            deep.push("n");
        }
        if fs::create_dir_all(&deep).is_err() {
            return; // This system does not allow paths this long.
        }
        for _ in 0..20 {
            assert!(scan_with_threads(td.path(), &BTreeMap::new(), &ScanOptions::default(), 8, 0).is_err());
        }
    }
}
