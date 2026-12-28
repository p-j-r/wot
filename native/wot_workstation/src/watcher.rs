//! Filesystem change notification watcher (`notify 9.0.0`) strictly as a dirty-path hint
//! (excluding `scratch_paths`), with fallback full stat scan (`wot_cache_mount::scan_workspace_changes`)
//! and per-workspace mutation mutex (`ws_lock`) so snapshots never race `sync`/`switch`/`undo`/`resolve`
//! or overwrite open conflict markers (§5.2, §8.2, §22.1).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::UNIX_EPOCH;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use wot_cache_mount::plain::{
    BaseEntry, ChangeKind, ScanOptions, ScanReport, ScannedChange, WorkspaceIgnoreMatcher,
    content_blob_id, scan_workspace_changes,
};
use wot_merge::{CONFLICT_SIDECAR_PREFIX, has_unresolved_conflict_markers};
use wot_model::{
    SENTINEL_WOT_WS, ScratchPathMatcher, check_windows_unsafe, is_forbidden_git_component,
    is_forbidden_wot_ws_component, validate_repo_path,
};

use crate::Result;

/// Maximum queued dirty-path hints before automatically falling back to a full scan.
const MAX_DIRTY_HINTS: usize = 4096;

/// Default `scratch_paths` excluded from dirty-path hints and snapshots (§22.1),
/// centralized in [`wot_derived::owners::DEFAULT_SCRATCH_PATHS`].
pub use wot_derived::owners::DEFAULT_SCRATCH_PATHS;

/// Result of draining `notify` hints from [`WorkspaceWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirtyHintBatch {
    /// Narrowed repository-relative paths reported since the last drain.
    Paths(Vec<String>),
    /// Watcher overflowed, failed, or was disabled; caller must perform a full stat scan.
    FullScan,
}

/// Cross-context (sync + async) mutual-exclusion lock for a workspace (`ws_lock`, §5.2).
///
/// Its RAII guard [`WsLockGuard`] is `Send + Sync`, so async operations like `sync` can hold
/// the workspace lock across network `.await` points without holding a `std::sync::MutexGuard`.
#[derive(Debug, Default)]
pub struct WsLock {
    held: Mutex<bool>,
    condvar: Condvar,
    notify: tokio::sync::Notify,
}

impl WsLock {
    /// Acquire the workspace lock synchronously.
    #[must_use]
    pub fn lock(&self) -> WsLockGuard<'_> {
        let mut g = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *g {
            g = self
                .condvar
                .wait(g)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *g = true;
        WsLockGuard { lock: self }
    }

    /// Try to acquire the workspace lock without blocking.
    #[must_use]
    pub fn try_lock(&self) -> Option<WsLockGuard<'_>> {
        let mut g = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *g {
            None
        } else {
            *g = true;
            Some(WsLockGuard { lock: self })
        }
    }

    /// Acquire the workspace lock asynchronously without blocking a Tokio worker thread.
    pub async fn lock_async(&self) -> WsLockGuard<'_> {
        loop {
            let notified = self.notify.notified();
            {
                let mut g = self
                    .held
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !*g {
                    *g = true;
                    return WsLockGuard { lock: self };
                }
            }
            notified.await;
        }
    }

    fn unlock(&self) {
        let mut g = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *g = false;
        drop(g);
        self.condvar.notify_all();
        self.notify.notify_waiters();
    }
}

/// RAII guard for [`WsLock`] (`Send + Sync`).
#[derive(Debug)]
pub struct WsLockGuard<'a> {
    lock: &'a WsLock,
}

impl Drop for WsLockGuard<'_> {
    fn drop(&mut self) {
        self.lock.unlock();
    }
}

/// Process-wide registry of per-workspace mutation locks (`ws_lock`, §5.2).
///
/// Every snapshot, `sync`, `switch`, `undo`, `redo`, `resolve`, `split`, `fold`, `move`, and
/// `scm_revert_hunk` acquires the workspace's lock so background or pre-command snapshots never
/// race workspace mutations or overwrite open conflict markers.
#[derive(Debug, Default, Clone)]
pub struct WorkspaceLockRegistry {
    locks: Arc<Mutex<BTreeMap<String, Arc<WsLock>>>>,
}

impl WorkspaceLockRegistry {
    /// Create a new empty lock registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Obtain the shared `Arc<WsLock>` for `ws_id`.
    #[must_use]
    pub fn get(&self, ws_id: &str) -> Arc<WsLock> {
        let mut map = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(ws_id.to_owned())
            .or_insert_with(|| Arc::new(WsLock::default()))
            .clone()
    }

    /// Alias for [`WorkspaceLockRegistry::get`].
    #[must_use]
    pub fn lock(&self, ws_id: &str) -> Arc<WsLock> {
        self.get(ws_id)
    }

    /// Remove a workspace's lock entry when unregistered.
    pub fn remove(&self, ws_id: &str) {
        if let Ok(mut map) = self.locks.lock() {
            map.remove(ws_id);
        }
    }
}

/// Watches a user workstation checkout using `notify 9.0.0` strictly as a dirty-path hint,
/// excluding `scratch_paths`, and falls back to full `scan_workspace_changes` stat scans.
pub struct WorkspaceWatcher {
    ws_id: String,
    ws_root: PathBuf,
    scratch_paths: Vec<String>,
    scratch_matcher: ScratchPathMatcher,
    dirty_hints: Arc<Mutex<BTreeSet<String>>>,
    needs_full_scan: Arc<AtomicBool>,
    initial_scan_done: AtomicBool,
    last_root_mtime_ns: Mutex<Option<i64>>,
    notify_active: bool,
    ws_lock: Arc<WsLock>,
    _watcher: Option<RecommendedWatcher>,
}

impl std::fmt::Debug for WorkspaceWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceWatcher")
            .field("ws_id", &self.ws_id)
            .field("ws_root", &self.ws_root)
            .field("scratch_paths", &self.scratch_paths)
            .field(
                "needs_full_scan",
                &self.needs_full_scan.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl WorkspaceWatcher {
    /// Start watching `ws_root` if `enable_notify_hint` is true; otherwise configure immediate
    /// fallback to full stat scans.
    #[must_use]
    pub fn new(
        ws_id: impl Into<String>,
        ws_root: impl Into<PathBuf>,
        scratch_paths: Vec<String>,
        enable_notify_hint: bool,
        ws_lock: Arc<WsLock>,
    ) -> Self {
        let ws_id = ws_id.into();
        let ws_root = ws_root.into();
        let scratch_matcher = ScratchPathMatcher::from_lossy(&scratch_paths);
        let dirty_hints = Arc::new(Mutex::new(BTreeSet::new()));
        let needs_full_scan = Arc::new(AtomicBool::new(!enable_notify_hint));

        let watcher = if enable_notify_hint {
            Self::start_notify(&ws_root, scratch_matcher.clone(), &dirty_hints, &needs_full_scan)
        } else {
            None
        };
        if enable_notify_hint && watcher.is_none() {
            needs_full_scan.store(true, Ordering::SeqCst);
        }
        let notify_active = watcher.is_some();

        Self {
            ws_id,
            ws_root,
            scratch_paths,
            scratch_matcher,
            dirty_hints,
            needs_full_scan,
            initial_scan_done: AtomicBool::new(false),
            last_root_mtime_ns: Mutex::new(None),
            notify_active,
            ws_lock,
            _watcher: watcher,
        }
    }

    fn start_notify(
        ws_root: &Path,
        scratch: ScratchPathMatcher,
        dirty_hints: &Arc<Mutex<BTreeSet<String>>>,
        needs_full_scan: &Arc<AtomicBool>,
    ) -> Option<RecommendedWatcher> {
        let root_owned = ws_root.to_path_buf();
        let canonical_root = fs::canonicalize(ws_root).unwrap_or_else(|_| root_owned.clone());
        let hints = Arc::clone(dirty_hints);
        let full_scan = Arc::clone(needs_full_scan);

        let mut watcher =
            notify::recommended_watcher(move |res: std::result::Result<Event, notify::Error>| {
                match res {
                    Ok(ev) => {
                        if ev.need_rescan() {
                            full_scan.store(true, Ordering::SeqCst);
                            return;
                        }
                        if matches!(ev.kind, EventKind::Access(_)) {
                            return;
                        }
                        if matches!(
                            ev.kind,
                            EventKind::Create(notify::event::CreateKind::Folder)
                                | EventKind::Remove(notify::event::RemoveKind::Folder)
                        ) {
                            full_scan.store(true, Ordering::SeqCst);
                            return;
                        }
                        let mut guard = match hints.lock() {
                            Ok(g) => g,
                            Err(_) => {
                                full_scan.store(true, Ordering::SeqCst);
                                return;
                            }
                        };
                        for p in &ev.paths {
                            if p == &root_owned || p == &canonical_root {
                                full_scan.store(true, Ordering::SeqCst);
                                continue;
                            }
                            if let Some(rel) = to_rel_path(&root_owned, &canonical_root, p)
                                && !is_excluded_hint(&rel, &scratch)
                            {
                                if is_ignore_rules_path(&rel) {
                                    full_scan.store(true, Ordering::SeqCst);
                                    continue;
                                }
                                if guard.len() >= MAX_DIRTY_HINTS {
                                    guard.clear();
                                    full_scan.store(true, Ordering::SeqCst);
                                    return;
                                }
                                guard.insert(rel);
                            }
                        }
                    }
                    Err(_) => {
                        full_scan.store(true, Ordering::SeqCst);
                    }
                }
            })
            .ok()?;

        if watcher.watch(ws_root, RecursiveMode::Recursive).is_err() {
            needs_full_scan.store(true, Ordering::SeqCst);
            return None;
        }
        Some(watcher)
    }

    /// Workspace ID.
    #[must_use]
    pub fn ws_id(&self) -> &str {
        &self.ws_id
    }

    /// Checkout root directory.
    #[must_use]
    pub fn ws_root(&self) -> &Path {
        &self.ws_root
    }

    /// Excluded `scratch_paths`.
    #[must_use]
    pub fn scratch_paths(&self) -> &[String] {
        &self.scratch_paths
    }

    /// Acquire the per-workspace mutation mutex (`ws_lock`).
    #[must_use]
    pub fn lock_workspace(&self) -> WsLockGuard<'_> {
        self.ws_lock.lock()
    }

    /// Try to acquire `ws_lock` without blocking (used by background snapshot triggers so they
    /// never contend with an active `sync`/`switch`/`undo`/`resolve`).
    #[must_use]
    pub fn try_lock_workspace(&self) -> Option<WsLockGuard<'_>> {
        self.ws_lock.try_lock()
    }

    /// Shared handle to `ws_lock`.
    #[must_use]
    pub fn ws_lock_arc(&self) -> Arc<WsLock> {
        Arc::clone(&self.ws_lock)
    }

    /// Record a dirty-path hint manually (useful in tests or after editor save hooks).
    pub fn record_hint(&self, rel_path: &str) {
        let clean = rel_path.trim_start_matches('/');
        if !clean.is_empty() && !is_excluded_hint(clean, &self.scratch_matcher) {
            if is_ignore_rules_path(clean) {
                self.needs_full_scan.store(true, Ordering::SeqCst);
                return;
            }
            if let Ok(mut g) = self.dirty_hints.lock() {
                if g.len() >= MAX_DIRTY_HINTS {
                    g.clear();
                    self.needs_full_scan.store(true, Ordering::SeqCst);
                } else {
                    g.insert(clean.to_owned());
                }
            }
        }
    }

    /// Force the next scan to perform a full stat scan fallback.
    pub fn force_full_scan(&self) {
        self.needs_full_scan.store(true, Ordering::SeqCst);
    }

    /// True if the watcher fell back to full-scan mode (e.g., watch limit exhausted).
    #[must_use]
    pub fn is_full_scan_pending(&self) -> bool {
        self.needs_full_scan.load(Ordering::SeqCst)
    }

    /// Drain accumulated dirty-path hints since the previous drain.
    #[must_use]
    pub fn drain_dirty_hints(&self) -> DirtyHintBatch {
        let full = self.needs_full_scan.swap(false, Ordering::SeqCst);
        let mut g = self
            .dirty_hints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let paths: Vec<String> = g.iter().cloned().collect();
        g.clear();
        if full {
            DirtyHintBatch::FullScan
        } else {
            DirtyHintBatch::Paths(paths)
        }
    }

    /// Run an incremental dirty-hint workspace scan when `notify` hints are armed, falling back
    /// to a full stat-accelerated tree scan (`wot_cache_mount::scan_workspace_changes`) on the
    /// initial scan, watcher overflow / rescan, `force_rehash`, ignore-file edits, or directory
    /// create/delete/rename.
    ///
    /// Note: callers that mutate workspace files must already hold `ws_lock`.
    pub fn scan_workspace(
        &self,
        base: &BTreeMap<String, BaseEntry>,
        unmounted_prefixes: &[String],
        force_rehash: bool,
    ) -> Result<ScanReport> {
        if self.notify_active && !cfg!(target_os = "macos") {
            std::thread::yield_now();
        }
        let batch = self.drain_dirty_hints();
        let initial_done = self.initial_scan_done.load(Ordering::SeqCst);
        if force_rehash || base.is_empty() || !initial_done {
            return self.run_full_scan(base, unmounted_prefixes, force_rehash);
        }

        // macOS `FsEventWatcher` (`fseventsd`) coalesces events asynchronously for ~100-300ms
        // without a synchronous flush barrier, and on small workspaces (`<= 1024` tracked files)
        // when `notify` runs on an unfenced background thread, a sub-millisecond stat scan avoids
        // any race with edits written microseconds before `scan_workspace`.
        if self.notify_active && (cfg!(target_os = "macos") || base.len() <= 1024) {
            return self.run_full_scan(base, unmounted_prefixes, force_rehash);
        }

        match batch {
            DirtyHintBatch::FullScan => self.run_full_scan(base, unmounted_prefixes, force_rehash),
            DirtyHintBatch::Paths(paths) => {
                if self.notify_active {
                    let cur_root_mtime =
                        fs::metadata(&self.ws_root).ok().and_then(|m| mtime_ns_of_meta(&m));
                    let prev_root_mtime = *self
                        .last_root_mtime_ns
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if prev_root_mtime.is_some() && cur_root_mtime != prev_root_mtime {
                        return self.run_full_scan(base, unmounted_prefixes, force_rehash);
                    }
                }
                if paths.is_empty() {
                    if !self.notify_active {
                        return self.run_full_scan(base, unmounted_prefixes, force_rehash);
                    }
                    let unchanged = if base.len() <= 2048 {
                        base.clone()
                    } else {
                        BTreeMap::new()
                    };
                    return Ok(ScanReport {
                        unchanged,
                        ..ScanReport::default()
                    });
                }
                self.scan_hinted_paths(base, unmounted_prefixes, &paths)
            }
        }
    }

    fn run_full_scan(
        &self,
        base: &BTreeMap<String, BaseEntry>,
        unmounted_prefixes: &[String],
        force_rehash: bool,
    ) -> Result<ScanReport> {
        let opts = ScanOptions {
            scratch_paths: self.scratch_paths.clone(),
            unmounted_prefixes: unmounted_prefixes.to_vec(),
            force_rehash,
        };
        let report = scan_workspace_changes(&self.ws_root, base, &opts)?;
        self.record_root_mtime();
        self.initial_scan_done.store(true, Ordering::SeqCst);
        Ok(report)
    }

    fn record_root_mtime(&self) {
        let cur = fs::metadata(&self.ws_root).ok().and_then(|m| mtime_ns_of_meta(&m));
        *self
            .last_root_mtime_ns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cur;
    }

    fn scan_hinted_paths(
        &self,
        base: &BTreeMap<String, BaseEntry>,
        unmounted_prefixes: &[String],
        paths: &[String],
    ) -> Result<ScanReport> {
        let mut candidates = BTreeSet::new();
        for raw in paths {
            let rel = raw.trim_matches('/');
            if rel.is_empty() || is_ignore_rules_path(rel) {
                return self.run_full_scan(base, unmounted_prefixes, false);
            }
            candidates.insert(rel.to_owned());
        }

        let mut report = ScanReport::default();
        let mut unchanged: Option<BTreeMap<String, BaseEntry>> = None;
        let mut settled_updates: Vec<(String, BaseEntry)> = Vec::new();
        let mut ignore_matcher: Option<WorkspaceIgnoreMatcher> = None;

        for rel in candidates {
            if rel
                .split('/')
                .any(|c| is_forbidden_git_component(c) || is_forbidden_wot_ws_component(c))
            {
                return self.run_full_scan(base, unmounted_prefixes, false);
            }
            if unmounted_prefixes.iter().any(|p| path_under_prefix(&rel, p)) {
                continue;
            }
            if self.scratch_matcher.is_match(&rel) {
                report.scratch_skipped += 1;
                continue;
            }
            if validate_repo_path(&rel).is_err() || check_windows_unsafe(&rel).is_some() {
                return self.run_full_scan(base, unmounted_prefixes, false);
            }

            report.visited += 1;
            let full = self.ws_root.join(&rel);
            match fs::symlink_metadata(&full) {
                Ok(meta) => {
                    if meta.is_dir() || meta.file_type().is_symlink() {
                        // Directory create/rename/touch or symlink change -> full scan fallback.
                        return self.run_full_scan(base, unmounted_prefixes, false);
                    }
                    if !meta.is_file() {
                        return self.run_full_scan(base, unmounted_prefixes, false);
                    }
                    if has_tracked_prefix(base, &rel) {
                        // A directory with tracked children was replaced by a regular file!
                        return self.run_full_scan(base, unmounted_prefixes, false);
                    }
                    let size = meta.len();
                    let mtime_ns = mtime_ns_of_meta(&meta);
                    match base.get(&rel) {
                        None => {
                            let ig = ignore_matcher.get_or_insert_with(|| {
                                WorkspaceIgnoreMatcher::from_workspace(&self.ws_root)
                            });
                            if ig.is_ignored_path(&rel, false) {
                                report.ignored_skipped += 1;
                                continue;
                            }
                            let exec = is_exec_meta(&meta, false);
                            let bytes = match crate::daemon::read_file_nofollow(&full) {
                                Ok(b) => b,
                                Err(_) => {
                                    return self.run_full_scan(base, unmounted_prefixes, false);
                                }
                            };
                            let new_id = content_blob_id(&bytes)?;
                            report.hashed += 1;
                            let _ = unchanged.get_or_insert_with(|| base.clone());
                            report.changes.push(ScannedChange {
                                path: rel,
                                kind: ChangeKind::Added,
                                new_id: Some(new_id),
                                size: bytes.len() as u64,
                                exec,
                                symlink_target: None,
                                mtime_ns,
                            });
                        }
                        Some(BaseEntry::Symlink { .. }) => {
                            return self.run_full_scan(base, unmounted_prefixes, false);
                        }
                        Some(BaseEntry::File {
                            id: old_id,
                            size: old_size,
                            exec: old_exec,
                            mtime_ns: old_mtime,
                        }) => {
                            let exec = is_exec_meta(&meta, *old_exec);
                            if size == *old_size
                                && exec == *old_exec
                                && mtime_ns.is_some()
                                && mtime_ns == *old_mtime
                            {
                                continue;
                            }
                            let bytes = match crate::daemon::read_file_nofollow(&full) {
                                Ok(b) => b,
                                Err(_) => {
                                    return self.run_full_scan(base, unmounted_prefixes, false);
                                }
                            };
                            let new_id = content_blob_id(&bytes)?;
                            report.hashed += 1;
                            if new_id == *old_id && exec == *old_exec {
                                settled_updates.push((
                                    rel,
                                    BaseEntry::File {
                                        id: *old_id,
                                        size: bytes.len() as u64,
                                        exec,
                                        mtime_ns,
                                    },
                                ));
                            } else {
                                let kind = if new_id == *old_id {
                                    ChangeKind::ModeChanged
                                } else {
                                    ChangeKind::Modified
                                };
                                let map = unchanged.get_or_insert_with(|| base.clone());
                                map.remove(&rel);
                                report.changes.push(ScannedChange {
                                    path: rel,
                                    kind,
                                    new_id: Some(new_id),
                                    size: bytes.len() as u64,
                                    exec,
                                    symlink_target: None,
                                    mtime_ns,
                                });
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if has_tracked_prefix(base, &rel) {
                        // A tracked directory was deleted or renamed -> full scan fallback.
                        return self.run_full_scan(base, unmounted_prefixes, false);
                    }
                    if base.contains_key(&rel) {
                        let map = unchanged.get_or_insert_with(|| base.clone());
                        map.remove(&rel);
                        report.changes.push(ScannedChange {
                            path: rel,
                            kind: ChangeKind::Deleted,
                            new_id: None,
                            size: 0,
                            exec: false,
                            symlink_target: None,
                            mtime_ns: None,
                        });
                    }
                }
                Err(_) => {
                    return self.run_full_scan(base, unmounted_prefixes, false);
                }
            }
        }

        report.changes.sort_by(|a, b| a.path.cmp(&b.path));
        if let Some(mut map) = unchanged {
            for (k, v) in settled_updates {
                map.insert(k, v);
            }
            report.unchanged = map;
        } else if !settled_updates.is_empty() {
            // Only mtimes settled with zero semantic changes: pass only the settled entries
            // (`daemon.rs:1208` `remember_settled_mtimes` iterates only over `report.unchanged`).
            report.unchanged = if base.len() <= 2048 {
                let mut map = base.clone();
                for (k, v) in settled_updates {
                    map.insert(k, v);
                }
                map
            } else {
                settled_updates.into_iter().collect()
            };
        } else if base.len() <= 2048 {
            report.unchanged = base.clone();
        }
        self.record_root_mtime();
        Ok(report)
    }
}

fn is_ignore_rules_path(rel: &str) -> bool {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    fname == ".gitignore" || fname == ".wotignore" || rel == ".git/info/exclude"
}

fn path_under_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    !p.is_empty() && (path == p || path.starts_with(&format!("{p}/")))
}

fn has_tracked_prefix(base: &BTreeMap<String, BaseEntry>, rel_dir: &str) -> bool {
    let prefix = format!("{rel_dir}/");
    base.range(prefix.clone()..)
        .next()
        .is_some_and(|(k, _)| k.starts_with(&prefix))
}

fn mtime_ns_of_meta(meta: &fs::Metadata) -> Option<i64> {
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos()).ok()
}

#[cfg(unix)]
fn is_exec_meta(meta: &fs::Metadata, _fallback: bool) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_exec_meta(_meta: &fs::Metadata, fallback: bool) -> bool {
    fallback
}

/// Return `true` if `ws_root/rel_path` exists as a regular file and contains unresolved jj-style
/// conflict markers (`<<<<<<<`, `|||||||`, `>>>>>>>`, §22.2 item 1).
#[must_use]
pub fn path_has_unresolved_conflict_markers(ws_root: &Path, rel_path: &str) -> bool {
    let full = ws_root.join(rel_path);
    match fs::read(&full) {
        Ok(bytes) => has_unresolved_conflict_markers(&bytes),
        Err(_) => false,
    }
}

fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    p.to_path_buf()
}

fn strip_prefix_case_aware(path: &Path, prefix: &Path, case_insensitive: bool) -> Option<PathBuf> {
    if !case_insensitive {
        return path.strip_prefix(prefix).ok().map(Path::to_path_buf);
    }
    let mut path_comps = path.components();
    for p_comp in prefix.components() {
        let c = path_comps.next()?;
        let eq = match (p_comp, c) {
            (std::path::Component::Normal(a), std::path::Component::Normal(b)) => {
                a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
            }
            (std::path::Component::Prefix(a), std::path::Component::Prefix(b)) => a
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy()),
            (a, b) => a == b,
        };
        if !eq {
            return None;
        }
    }
    Some(path_comps.as_path().to_path_buf())
}

fn to_rel_path(root: &Path, canonical_root: &Path, path: &Path) -> Option<String> {
    let stripped_path = strip_verbatim_prefix(path);
    let stripped_root = strip_verbatim_prefix(root);
    let stripped_canon = strip_verbatim_prefix(canonical_root);
    let case_insensitive = cfg!(windows);
    let rel = strip_prefix_case_aware(path, root, case_insensitive)
        .or_else(|| strip_prefix_case_aware(path, canonical_root, case_insensitive))
        .or_else(|| strip_prefix_case_aware(&stripped_path, &stripped_root, case_insensitive))
        .or_else(|| strip_prefix_case_aware(&stripped_path, &stripped_canon, case_insensitive))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let std::path::Component::Normal(s) = comp else {
            continue;
        };
        parts.push(s.to_str()?.to_owned());
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn is_excluded_hint(rel: &str, scratch_matcher: &ScratchPathMatcher) -> bool {
    if rel.split('/').any(|c| {
        is_forbidden_git_component(c)
            || c == SENTINEL_WOT_WS
            || c.as_bytes().starts_with(CONFLICT_SIDECAR_PREFIX)
    }) {
        return true;
    }
    scratch_matcher.is_match(rel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn scratch_paths_are_excluded_from_hints_and_scans() {
        let td = tempfile::tempdir().unwrap();
        let ws_root = td.path().join("ws");
        fs::create_dir_all(ws_root.join("target/debug")).unwrap();
        fs::create_dir_all(ws_root.join("src")).unwrap();

        let reg = WorkspaceLockRegistry::new();
        let watcher = WorkspaceWatcher::new(
            "ws-1",
            &ws_root,
            vec!["target/".into(), "node_modules/".into()],
            false,
            reg.get("ws-1"),
        );

        watcher.record_hint("target/debug/app");
        watcher.record_hint(".git/config");
        watcher.record_hint("src/main.rs");

        // Clear initial full-scan flag (since notify was disabled in this test) and verify hints.
        let _ = watcher.drain_dirty_hints();
        watcher.record_hint("target/debug/app");
        watcher.record_hint("src/main.rs");
        assert_eq!(
            watcher.drain_dirty_hints(),
            DirtyHintBatch::Paths(vec!["src/main.rs".into()])
        );

        fs::write(ws_root.join("target/debug/artifact.o"), b"obj").unwrap();
        fs::write(ws_root.join("src/main.rs"), b"fn main() {}\n").unwrap();

        let report = watcher.scan_workspace(&BTreeMap::new(), &[], false).unwrap();
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].path, "src/main.rs");
        assert!(report.scratch_skipped >= 1);
    }

    #[test]
    fn notify_watcher_captures_hints_and_respects_mutex() {
        let td = tempfile::tempdir().unwrap();
        let ws_root = td.path().join("ws");
        fs::create_dir_all(ws_root.join("src")).unwrap();
        fs::create_dir_all(ws_root.join("target")).unwrap();

        let reg = WorkspaceLockRegistry::new();
        let watcher = WorkspaceWatcher::new(
            "ws-notify",
            &ws_root,
            vec!["target/".into()],
            true,
            reg.get("ws-notify"),
        );

        // Lock works exclusively and try_lock fails while held.
        let guard = watcher.lock_workspace();
        assert!(watcher.try_lock_workspace().is_none());
        drop(guard);
        assert!(watcher.try_lock_workspace().is_some());

        // Write files and allow brief OS delivery window; regardless of whether FSEvents fires in
        // CI, `scan_workspace` always detects the file via fallback stat scan!
        fs::write(ws_root.join("target/build.log"), b"ignored").unwrap();
        fs::write(ws_root.join("src/lib.rs"), b"pub fn x() {}\n").unwrap();
        std::thread::sleep(Duration::from_millis(50));

        if let DirtyHintBatch::Paths(paths) = watcher.drain_dirty_hints() {
            assert!(!paths.iter().any(|p| p.starts_with("target/")));
        }

        let report = watcher.scan_workspace(&BTreeMap::new(), &[], false).unwrap();
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].path, "src/lib.rs");
    }

    #[test]
    fn conflict_marker_detection_protects_open_conflicts() {
        let td = tempfile::tempdir().unwrap();
        let ws_root = td.path();
        fs::write(
            ws_root.join("conflict.rs"),
            b"<<<<<<< your change: kmqw\na\n||||||| base: main@1\nb\n>>>>>>> incoming: main@2\n",
        )
        .unwrap();
        fs::write(ws_root.join("clean.rs"), b"fn ok() {}\n").unwrap();

        assert!(path_has_unresolved_conflict_markers(ws_root, "conflict.rs"));
        assert!(!path_has_unresolved_conflict_markers(ws_root, "clean.rs"));
    }

    #[test]
    fn conflict_sidecars_are_excluded_from_hints_and_case_insensitive_prefix_works() {
        let empty = ScratchPathMatcher::default();
        assert!(is_excluded_hint(".wot-conflict.app.rs", &empty));
        assert!(is_excluded_hint("sub/.wot-conflict.bin", &empty));
        assert!(!is_excluded_hint("sub/app.rs", &empty));

        let glob_m = ScratchPathMatcher::new(["formal/harnesses/*/target/"]).unwrap();
        assert!(is_excluded_hint("formal/harnesses/a/target/out.bin", &glob_m));
        assert!(!is_excluded_hint("formal/harnesses/a/src/lib.rs", &glob_m));

        let td = tempfile::tempdir().unwrap();
        let ws_root = td.path().join("ws");
        fs::create_dir_all(&ws_root).unwrap();
        let reg = WorkspaceLockRegistry::new();
        let watcher = WorkspaceWatcher::new("ws-sc", &ws_root, vec![], false, reg.get("ws-sc"));
        let _ = watcher.drain_dirty_hints();
        watcher.record_hint(".wot-conflict.app.rs");
        watcher.record_hint("dir/.wot-conflict.data");
        watcher.record_hint("dir/real.txt");
        assert_eq!(
            watcher.drain_dirty_hints(),
            DirtyHintBatch::Paths(vec!["dir/real.txt".into()])
        );

        let stripped = strip_prefix_case_aware(
            Path::new("/Users/Dev/Ws/src/main.rs"),
            Path::new("/users/dev/ws"),
            true,
        );
        assert_eq!(stripped, Some(PathBuf::from("src/main.rs")));
    }

    fn build_base_map(root: &Path, rels: &[&str]) -> BTreeMap<String, BaseEntry> {
        rels.iter()
            .map(|rel| {
                let full = root.join(rel);
                let data = fs::read(&full).unwrap();
                let meta = fs::symlink_metadata(&full).unwrap();
                (
                    (*rel).to_owned(),
                    BaseEntry::File {
                        id: content_blob_id(&data).unwrap(),
                        size: data.len() as u64,
                        exec: is_exec_meta(&meta, false),
                        mtime_ns: mtime_ns_of_meta(&meta),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn incremental_dirty_hints_never_miss_creates_edits_deletes_renames_or_nested_dirs() {
        let td = tempfile::tempdir().unwrap();
        let ws_root = td.path().join("ws-inc");
        fs::create_dir_all(ws_root.join("src")).unwrap();
        fs::create_dir_all(ws_root.join("pkg/sub")).unwrap();
        fs::write(ws_root.join("src/keep.rs"), b"pub fn keep() {}\n").unwrap();
        fs::write(ws_root.join("src/edit.rs"), b"pub fn v1() {}\n").unwrap();
        fs::write(ws_root.join("src/delete_me.rs"), b"bye\n").unwrap();
        fs::write(ws_root.join("src/rename_from.rs"), b"moving\n").unwrap();
        fs::write(ws_root.join("pkg/sub/old_dir_file.rs"), b"in dir\n").unwrap();

        let mut base = build_base_map(
            &ws_root,
            &[
                "src/keep.rs",
                "src/edit.rs",
                "src/delete_me.rs",
                "src/rename_from.rs",
                "pkg/sub/old_dir_file.rs",
            ],
        );

        let reg = WorkspaceLockRegistry::new();
        let watcher = WorkspaceWatcher::new(
            "ws-inc",
            &ws_root,
            vec!["target/".into()],
            false,
            reg.get("ws-inc"),
        );

        // 1. Initial scan MUST run a full tree scan.
        let r0 = watcher.scan_workspace(&base, &[], false).unwrap();
        assert!(r0.changes.is_empty(), "initial clean scan: {:?}", r0.changes);
        assert_eq!(r0.unchanged.len(), 5);

        // 2. Incremental file create, edit, delete, and file rename (visit only hinted paths, not keep.rs!).
        fs::write(ws_root.join("src/created.rs"), b"pub fn created() {}\n").unwrap();
        fs::write(ws_root.join("src/edit.rs"), b"pub fn v2_edited() {}\n").unwrap();
        fs::remove_file(ws_root.join("src/delete_me.rs")).unwrap();
        fs::rename(
            ws_root.join("src/rename_from.rs"),
            ws_root.join("src/rename_to.rs"),
        )
        .unwrap();

        watcher.record_hint("src/created.rs");
        watcher.record_hint("src/edit.rs");
        watcher.record_hint("src/delete_me.rs");
        watcher.record_hint("src/rename_from.rs");
        watcher.record_hint("src/rename_to.rs");

        let r1 = watcher.scan_workspace(&base, &[], false).unwrap();
        assert_eq!(r1.visited, 5, "must visit only the 5 hinted file paths");
        let summary: Vec<(&str, ChangeKind)> = r1
            .changes
            .iter()
            .map(|c| (c.path.as_str(), c.kind))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("src/created.rs", ChangeKind::Added),
                ("src/delete_me.rs", ChangeKind::Deleted),
                ("src/edit.rs", ChangeKind::Modified),
                ("src/rename_from.rs", ChangeKind::Deleted),
                ("src/rename_to.rs", ChangeKind::Added),
            ]
        );

        // Advance `base` to match disk state.
        base = build_base_map(
            &ws_root,
            &[
                "src/keep.rs",
                "src/created.rs",
                "src/edit.rs",
                "src/rename_to.rs",
                "pkg/sub/old_dir_file.rs",
            ],
        );

        // 3. Nested directory creation (`deep/a/b/c/nested.rs`) where only top dir `deep` is hinted -> full scan fallback finds nested file!
        fs::create_dir_all(ws_root.join("deep/a/b/c")).unwrap();
        fs::write(ws_root.join("deep/a/b/c/nested.rs"), b"nested!\n").unwrap();
        watcher.record_hint("deep");
        let r2 = watcher.scan_workspace(&base, &[], false).unwrap();
        assert_eq!(r2.changes.len(), 1);
        assert_eq!(r2.changes[0].path, "deep/a/b/c/nested.rs");
        assert_eq!(r2.changes[0].kind, ChangeKind::Added);

        base = build_base_map(
            &ws_root,
            &[
                "src/keep.rs",
                "src/created.rs",
                "src/edit.rs",
                "src/rename_to.rs",
                "pkg/sub/old_dir_file.rs",
                "deep/a/b/c/nested.rs",
            ],
        );

        // 4. Directory rename (`pkg/sub` -> `pkg/renamed_sub`) & directory delete (`deep`) -> full scan fallback catches all children!
        fs::rename(ws_root.join("pkg/sub"), ws_root.join("pkg/renamed_sub")).unwrap();
        fs::remove_dir_all(ws_root.join("deep")).unwrap();
        watcher.record_hint("pkg/sub");
        let r3 = watcher.scan_workspace(&base, &[], false).unwrap();
        let summary3: Vec<(&str, ChangeKind)> = r3
            .changes
            .iter()
            .map(|c| (c.path.as_str(), c.kind))
            .collect();
        assert_eq!(
            summary3,
            vec![
                ("deep/a/b/c/nested.rs", ChangeKind::Deleted),
                ("pkg/renamed_sub/old_dir_file.rs", ChangeKind::Added),
                ("pkg/sub/old_dir_file.rs", ChangeKind::Deleted),
            ]
        );
    }
}
