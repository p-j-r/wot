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
use std::path::Path;
use std::time::UNIX_EPOCH;

use wot_model::{
    MAX_BLOB_BYTES, MAX_TREE_ENTRIES, SENTINEL_WOT_WS, WotObject, is_forbidden_git_component,
    validate_symlink_target,
};
use wot_proto::ObjectId;

use crate::{CacheMountError, Result};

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
    /// Files seen (path -> blob id/size/mtime) that are unchanged: the next base.
    pub unchanged: BTreeMap<String, BaseEntry>,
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

#[cfg(not(unix))]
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

struct Scanner<'a> {
    base: &'a BTreeMap<String, BaseEntry>,
    opts: &'a ScanOptions,
    seen: BTreeSet<String>,
    report: ScanReport,
}

impl Scanner<'_> {
    fn is_scratch(&self, rel: &str) -> bool {
        self.opts.scratch_paths.iter().any(|p| under(rel, p))
    }

    fn reject(&mut self, path: &str, reason: &str) {
        self.report.rejected.push(ScanRejection {
            path: path.to_owned(),
            reason: reason.to_owned(),
        });
    }

    fn walk(&mut self, dir: &Path, rel_dir: &str) -> Result<()> {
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
            self.report.visited += 1;
            if self.report.visited > MAX_TREE_ENTRIES {
                return Err(CacheMountError::PathRefused {
                    path: rel,
                    reason: format!("more than {MAX_TREE_ENTRIES} entries"),
                });
            }
            if is_forbidden_git_component(name) || name == SENTINEL_WOT_WS {
                self.reject(&rel, "forbidden component (.git / .wot-ws)");
                continue;
            }
            if self.is_scratch(&rel) {
                self.report.scratch_skipped += 1;
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(ent.path()) else { continue };
            let ft = meta.file_type();
            if ft.is_dir() {
                self.walk(&ent.path(), &rel)?;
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
        self.seen.insert(rel.to_owned());
        match self.base.get(rel) {
            Some(BaseEntry::Symlink { target: t }) if *t == tstr => {
                self.report
                    .unchanged
                    .insert(rel.to_owned(), BaseEntry::Symlink { target: tstr });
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
        self.seen.insert(rel.to_owned());
        let exec = is_exec(meta);
        let size = meta.len();
        let mtime = mtime_ns_of(meta);
        if size > MAX_BLOB_BYTES as u64 {
            self.reject(rel, "blob over max_blob_bytes (256 MiB)");
            self.seen.remove(rel);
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
                self.report.unchanged.insert(
                    rel.to_owned(),
                    BaseEntry::File {
                        id: *id,
                        size,
                        exec,
                        mtime_ns: mtime,
                    },
                );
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
        let mut f = match open_nofollow(path) {
            Ok(f) => f,
            Err(e) => {
                self.seen.remove(rel);
                self.reject(rel, &format!("cannot open without following links: {e}"));
                return Ok(());
            }
        };
        let fmeta = f.metadata()?;
        if !fmeta.is_file() {
            self.seen.remove(rel);
            self.reject(rel, "not a regular file after open");
            return Ok(());
        }
        let mut data = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
        f.read_to_end(&mut data)?;
        self.report.hashed += 1;
        let id = content_blob_id(&data)?;
        let kind = match self.base.get(rel) {
            Some(BaseEntry::File { id: bid, exec: bexec, .. }) => {
                if *bid == id {
                    if *bexec == exec {
                        // touched but identical: unchanged; refresh the recorded mtime.
                        self.report.unchanged.insert(
                            rel.to_owned(),
                            BaseEntry::File {
                                id,
                                size: data.len() as u64,
                                exec,
                                mtime_ns: mtime,
                            },
                        );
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

/// Scan `root` against `base` and report added / modified / deleted / mode-changed paths.
pub fn scan_workspace_changes(
    root: &Path,
    base: &BTreeMap<String, BaseEntry>,
    opts: &ScanOptions,
) -> Result<ScanReport> {
    let mut s = Scanner {
        base,
        opts,
        seen: BTreeSet::new(),
        report: ScanReport::default(),
    };
    s.walk(root, "")?;
    for path in base.keys() {
        if s.seen.contains(path)
            || opts.scratch_paths.iter().any(|p| under(path, p))
            || opts.unmounted_prefixes.iter().any(|p| under(path, p))
            || s.report.rejected.iter().any(|r| r.path == *path)
        {
            continue;
        }
        s.report.changes.push(ScannedChange {
            path: path.clone(),
            kind: ChangeKind::Deleted,
            new_id: None,
            size: 0,
            exec: false,
            symlink_target: None,
            mtime_ns: None,
        });
    }
    s.report.changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(s.report)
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
}
