//! Cross-platform tree materialization (§8.1, §8.2): `clonefile` (macOS), `FICLONE` reflink
//! (Linux btrfs/XFS), ReFS block cloning (Windows Dev Drive) and a plain copy fallback.
//!
//! **Never hardlinks.** Every workspace file is its own inode, so editing it in place or
//! running `chmod` cannot change the cached object it was cloned from.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wot_model::{check_windows_unsafe, detect_case_collisions, validate_repo_path, validate_symlink_target};
use wot_proto::ObjectId;

use crate::cache::{ObjectCache, PURGED_STUB, safe_resolve_dest};
use crate::plain::copy_file_plain;
use crate::{CacheMountError, Result};

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// How a file ended up in a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CloneMethod {
    /// macOS `clonefile(2)`.
    Clonefile,
    /// Linux `FICLONE` reflink.
    Ficlone,
    /// Windows ReFS block cloning (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`).
    ReFsBlockClone,
    /// A plain byte copy into a new inode.
    PlainCopy,
}

/// Which strategy [`clone_file_with`] may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClonePolicy {
    /// Try the platform's native clone, fall back to a plain copy.
    #[default]
    Auto,
    /// Always plain-copy (ext4/NTFS behaviour; also used in tests).
    PlainOnly,
}

// ── platform clone primitives ───────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn native_clone(src: &Path, dst: &Path) -> io::Result<Option<CloneMethod>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let s = CString::new(src.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let d = CString::new(dst.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: both pointers are valid NUL-terminated C strings for the duration of the call.
    let rc = unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0) };
    if rc == 0 {
        return Ok(Some(CloneMethod::Clonefile));
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::AlreadyExists {
        return Err(err);
    }
    // EXDEV (other volume), ENOTSUP (not APFS), ... -> caller falls back to a plain copy.
    Ok(None)
}

#[cfg(target_os = "linux")]
fn native_clone(src: &Path, dst: &Path) -> io::Result<Option<CloneMethod>> {
    use std::os::fd::AsRawFd;
    const FICLONE: u64 = 0x4004_9409; // _IOW(0x94, 9, int)
    let input = fs::File::open(src)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let out = opts.open(dst)?;
    // SAFETY: both descriptors are open and owned by `input`/`out` for the call.
    let rc = unsafe { libc::ioctl(out.as_raw_fd(), FICLONE as _, input.as_raw_fd()) };
    if rc == 0 {
        return Ok(Some(CloneMethod::Ficlone));
    }
    // Not supported (ext4, cross-device, ...): drop the empty file; caller plain-copies.
    drop(out);
    fs::remove_file(dst)?;
    Ok(None)
}

#[cfg(windows)]
fn is_refs_volume(file: &fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;

    let mut fs_name = [0u16; 64];
    // SAFETY: `file` handle is valid for the call and `fs_name` buffer length matches `nfilesystemnamesize`.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle() as _,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return false;
    }
    let nul = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
    String::from_utf16_lossy(&fs_name[..nul]).eq_ignore_ascii_case("ReFS")
}

#[cfg(windows)]
fn volume_cluster_size(path: &Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumePathNameW};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut vol = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol` is a mutable buffer of `vol.len()` u16s.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) };
    if ok == 0 {
        return 65536;
    }
    let mut spc: u32 = 0;
    let mut bps: u32 = 0;
    let mut free_clusters: u32 = 0;
    let mut total_clusters: u32 = 0;
    // SAFETY: `vol` is NUL-terminated UTF-16 written by `GetVolumePathNameW`, output pointers are valid.
    let ok2 = unsafe {
        GetDiskFreeSpaceW(
            vol.as_ptr(),
            &raw mut spc,
            &raw mut bps,
            &raw mut free_clusters,
            &raw mut total_clusters,
        )
    };
    if ok2 == 0 {
        return 65536;
    }
    let cluster = u64::from(spc).saturating_mul(u64::from(bps));
    if cluster == 0 { 65536 } else { cluster }
}

#[cfg(windows)]
fn native_clone(src: &Path, dst: &Path) -> io::Result<Option<CloneMethod>> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct DuplicateExtentsData {
        file_handle: isize,
        source_file_offset: i64,
        target_file_offset: i64,
        byte_count: i64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            device: isize,
            code: u32,
            inbuf: *const c_void,
            insz: u32,
            outbuf: *mut c_void,
            outsz: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }
    const FSCTL_DUPLICATE_EXTENTS_TO_FILE: u32 = 0x0009_8344;

    let input = fs::File::open(src)?;
    let len = input.metadata()?.len();
    let out = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dst)?;
    if len == 0 {
        if is_refs_volume(&out) {
            return Ok(Some(CloneMethod::ReFsBlockClone));
        }
        drop(out);
        let _ = fs::remove_file(dst);
        return Ok(None);
    }
    let cluster = volume_cluster_size(dst).max(4096);
    let Some(aligned_u64) = len.checked_next_multiple_of(cluster) else {
        drop(out);
        let _ = fs::remove_file(dst);
        return Ok(None);
    };
    let Ok(aligned) = i64::try_from(aligned_u64) else {
        drop(out);
        let _ = fs::remove_file(dst);
        return Ok(None);
    };
    if out.set_len(aligned_u64).is_err() {
        drop(out);
        let _ = fs::remove_file(dst);
        return Ok(None);
    }
    let data = DuplicateExtentsData {
        file_handle: input.as_raw_handle() as isize,
        source_file_offset: 0,
        target_file_offset: 0,
        byte_count: aligned,
    };
    let mut returned = 0u32;
    // SAFETY: handles are valid for the call; the input buffer is a properly sized `#[repr(C)]` struct.
    let ok = unsafe {
        DeviceIoControl(
            out.as_raw_handle() as isize,
            FSCTL_DUPLICATE_EXTENTS_TO_FILE,
            (&raw const data).cast(),
            std::mem::size_of::<DuplicateExtentsData>() as u32,
            std::ptr::null_mut(),
            0,
            &raw mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        if let Err(e) = out.set_len(len) {
            drop(out);
            let _ = fs::remove_file(dst);
            return Err(e);
        }
        return Ok(Some(CloneMethod::ReFsBlockClone));
    }
    drop(out);
    let _ = fs::remove_file(dst);
    Ok(None)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn native_clone(_src: &Path, _dst: &Path) -> io::Result<Option<CloneMethod>> {
    Ok(None)
}

/// Clone `src` to the **new** file `dst` (which must not exist) with the best available
/// method, falling back to a plain copy. Never hardlinks.
pub fn clone_file_with(src: &Path, dst: &Path, policy: ClonePolicy) -> io::Result<CloneMethod> {
    if policy == ClonePolicy::Auto
        && let Some(m) = native_clone(src, dst)?
    {
        return Ok(m);
    }
    copy_file_plain(src, dst)?;
    Ok(CloneMethod::PlainCopy)
}

/// [`clone_file_with`] using [`ClonePolicy::Auto`].
pub fn clone_file(src: &Path, dst: &Path) -> io::Result<CloneMethod> {
    clone_file_with(src, dst, ClonePolicy::Auto)
}

struct ProbeCleanup(PathBuf, PathBuf);

impl Drop for ProbeCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(&self.1);
    }
}

/// Whether `dir`'s filesystem supports native cloning from files in the same directory.
#[must_use]
pub fn native_clone_available(dir: &Path) -> bool {
    use std::io::Write;
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let probe_src = dir.join(format!(".wot-clone-probe-{pid}-{seq}-src"));
    let probe_dst = dir.join(format!(".wot-clone-probe-{pid}-{seq}-dst"));
    let _cleanup = ProbeCleanup(probe_src.clone(), probe_dst.clone());
    let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_src)
    else {
        return false;
    };
    if f.write_all(b"probe").is_err() {
        return false;
    }
    drop(f);
    matches!(native_clone(&probe_src, &probe_dst), Ok(Some(_)))
}

// ── host description ────────────────────────────────────────────────────────

/// What the host filesystem forces on a mount (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostFs {
    /// Case-insensitive filesystem (macOS APFS/FSKit default, Windows NTFS/ReFS): paths that
    /// collide under NFC + Unicode 16 simple case folding are refused.
    pub case_insensitive: bool,
    /// Apply the Windows name rules (reserved names, trailing `.`/space, forbidden characters).
    pub windows_rules: bool,
}

impl HostFs {
    /// A case-sensitive POSIX host.
    pub const POSIX: Self = Self {
        case_insensitive: false,
        windows_rules: false,
    };

    /// Probe `dir` for case sensitivity; Windows rules apply on Windows only.
    #[must_use]
    pub fn detect(dir: &Path) -> Self {
        use std::io::Write;
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let a = dir.join(format!(".wot-case-probe-{pid}-{seq}-Aa"));
        let b = dir.join(format!(".wot-case-probe-{pid}-{seq}-aA"));
        let _cleanup = ProbeCleanup(a.clone(), b.clone());
        let insensitive = match fs::OpenOptions::new().write(true).create_new(true).open(&a) {
            Ok(mut f) => f.write_all(b"x").is_ok() && b.exists(),
            Err(_) => false,
        };
        Self {
            case_insensitive: insensitive || cfg!(windows),
            windows_rules: cfg!(windows),
        }
    }
}

/// How symlinks are created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkMode {
    /// Native symlinks; where that fails (Windows without Developer Mode) fall back to a plain
    /// file holding the target, with a notice shown in `wot st`.
    #[default]
    Native,
    /// Always the plain-file fallback.
    PlainFileFallback,
}

/// Paths the caller may not read under `acls.toml`. They are skipped and their subtrees are
/// left **opaque** (not created, not even as empty directories).
#[derive(Debug, Clone, Default)]
pub struct AclMask {
    /// Denied path prefixes (a file or a directory).
    pub deny_prefixes: Vec<String>,
}

impl AclMask {
    fn denying_prefix(&self, path: &str) -> Option<&str> {
        self.deny_prefixes.iter().map(String::as_str).find(|p| {
            let p = p.trim_end_matches('/');
            !p.is_empty() && (path == p || path.starts_with(&format!("{p}/")))
        })
    }
}

/// One entry of the tree to materialize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// Repository path (`/` separated).
    pub path: String,
    /// What it is.
    pub kind: MountEntryKind,
}

/// Kind of a [`MountEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountEntryKind {
    /// A regular file (`file` / `exec`).
    File {
        /// `Blob` id of the content.
        blob: ObjectId,
        /// Exec bit (kept in trees; applied on Unix only).
        exec: bool,
    },
    /// A symlink.
    Symlink {
        /// Target path.
        target: String,
    },
    /// An empty directory.
    EmptyDir,
}

/// Why a path was not mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    /// Collides with another path under NFC + Unicode 16 simple case folding on a
    /// case-insensitive host (`case_collisions`).
    CaseCollision,
    /// A name Windows cannot hold (`windows_unsafe`), with the reason.
    WindowsUnsafe(String),
    /// `.git`, `.wot-ws`, `..`, empty components ... (§4.3).
    ForbiddenPath(String),
    /// A symlink that escapes the tree.
    EscapingSymlink(String),
}

/// A refused path (refused by name; the rest of the tree is still mounted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The refused path.
    pub path: String,
    /// Why.
    pub reason: RefusalReason,
}

/// Materialization options.
#[derive(Debug, Clone)]
pub struct MaterializeOptions {
    /// `--sparse` path filter (`None` = everything, `--local-full`).
    pub sparse_paths: Option<Vec<String>>,
    /// ACL mask.
    pub acl: AclMask,
    /// Host filesystem rules.
    pub host: HostFs,
    /// Symlink strategy.
    pub symlinks: SymlinkMode,
    /// Clone strategy.
    pub clone_policy: ClonePolicy,
}

impl Default for MaterializeOptions {
    fn default() -> Self {
        Self {
            sparse_paths: None,
            acl: AclMask::default(),
            host: HostFs::POSIX,
            symlinks: SymlinkMode::Native,
            clone_policy: ClonePolicy::Auto,
        }
    }
}

/// What [`materialize_tree`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaterializeReport {
    /// Paths written (files, symlinks, empty dirs).
    pub written: Vec<String>,
    /// Files per clone method.
    pub methods: BTreeMap<CloneMethod, usize>,
    /// Refused paths.
    pub refused: Vec<Refusal>,
    /// Top-level denied subtrees left opaque and unmounted (ACL skip).
    pub opaque_subtrees: Vec<String>,
    /// Entries excluded by the sparse filter.
    pub sparse_excluded: usize,
    /// Symlinks written as plain files (path), shown in `wot st`.
    pub symlink_fallbacks: Vec<String>,
    /// Human-readable notices.
    pub notices: Vec<String>,
    /// Files whose content was purged: written as the `[PURGED]` stub.
    pub purged_stubs: Vec<String>,
    /// `path -> blob id` of every mounted file (register this with the cache for purges).
    pub manifest: BTreeMap<String, ObjectId>,
}

fn sparse_includes(sparse: &[String], path: &str) -> bool {
    sparse.iter().any(|p| {
        let p = p.trim_end_matches('/');
        p.is_empty() || path == p || path.starts_with(&format!("{p}/"))
    })
}

#[cfg(unix)]
fn set_file_mode(path: &Path, exec: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }))
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)]
fn set_file_mode(path: &Path, _exec: bool) -> io::Result<()> {
    // The exec bit is kept in trees but not applied on Windows. Clear the read-only attribute
    // a cloned cache file may carry.
    let mut p = fs::metadata(path)?.permissions();
    p.set_readonly(false);
    fs::set_permissions(path, p)
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_if_exists(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
    {
        let mut p = meta.permissions();
        if p.readonly() {
            p.set_readonly(false);
            let _ = fs::set_permissions(path, p);
        }
    }
}

fn remove_existing_dest(dst: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                #[cfg(windows)]
                if let Err(err) = fs::remove_file(dst) {
                    if fs::remove_dir(dst).is_ok() {
                        return Ok(());
                    }
                    return Err(err);
                }
                #[cfg(not(windows))]
                fs::remove_file(dst)?;
            } else if !meta.is_dir() {
                #[cfg(windows)]
                clear_readonly_if_exists(dst);
                fs::remove_file(dst)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn create_symlink(target: &str, dst: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dst)
    }
    #[cfg(windows)]
    {
        let is_dir = dst
            .parent()
            .map(|p| p.join(target))
            .is_some_and(|t| t.is_dir());
        if is_dir {
            std::os::windows::fs::symlink_dir(target, dst)
        } else {
            std::os::windows::fs::symlink_file(target, dst)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, dst);
        Err(io::Error::other("symlinks unsupported"))
    }
}

/// Materialize `entries` below `root` (which must exist and be empty or contain no colliding
/// files), cloning content out of `cache`.
///
/// * §4.3 refusals: `.git`/`.wot-ws`/`..` paths and escaping symlinks always; case collisions
///   on case-insensitive hosts; Windows-unsafe names on Windows hosts. Refused paths are
///   reported by name, the rest still mounts.
/// * `sparse_paths` and the ACL mask restrict what is written; denied subtrees stay opaque.
/// * Purged blobs materialize as the `[PURGED]` stub.
/// * A blob missing from the cache is an error (`NotFound`): fetch it first.
pub fn materialize_tree(
    cache: &ObjectCache,
    entries: &[MountEntry],
    root: &Path,
    opts: &MaterializeOptions,
) -> Result<MaterializeReport> {
    fs::create_dir_all(root)?;
    let mut report = MaterializeReport::default();
    let mut candidates: Vec<&MountEntry> = Vec::new();
    let mut opaque: Vec<String> = Vec::new();

    for e in entries {
        if let Err(err) = validate_repo_path(&e.path) {
            report.refused.push(Refusal {
                path: e.path.clone(),
                reason: RefusalReason::ForbiddenPath(err.to_string()),
            });
            continue;
        }
        if let MountEntryKind::Symlink { target } = &e.kind
            && let Err(err) = validate_symlink_target(&e.path, target.as_bytes())
        {
            report.refused.push(Refusal {
                path: e.path.clone(),
                reason: RefusalReason::EscapingSymlink(err.to_string()),
            });
            continue;
        }
        if let Some(p) = opts.acl.denying_prefix(&e.path) {
            let p = p.trim_end_matches('/').to_owned();
            if !opaque.contains(&p) {
                opaque.push(p);
            }
            continue;
        }
        if let Some(sparse) = &opts.sparse_paths
            && !sparse_includes(sparse, &e.path)
        {
            report.sparse_excluded += 1;
            continue;
        }
        candidates.push(e);
    }
    opaque.sort();
    report.opaque_subtrees = opaque;

    if opts.host.case_insensitive {
        let raw: Vec<&[u8]> = candidates.iter().map(|e| e.path.as_bytes()).collect();
        let mut colliding: Vec<String> = Vec::new();
        for c in detect_case_collisions(raw) {
            if let wot_model::CaseCollision::FoldCollision { paths, .. } = c {
                colliding.extend(paths);
            }
        }
        if !colliding.is_empty() {
            candidates.retain(|e| {
                let hit = colliding
                    .iter()
                    .any(|c| e.path == *c || e.path.starts_with(&format!("{c}/")));
                if hit {
                    report.refused.push(Refusal {
                        path: e.path.clone(),
                        reason: RefusalReason::CaseCollision,
                    });
                }
                !hit
            });
        }
    }
    if opts.host.windows_rules {
        candidates.retain(|e| {
            if let Some(why) = check_windows_unsafe(&e.path) {
                report.refused.push(Refusal {
                    path: e.path.clone(),
                    reason: RefusalReason::WindowsUnsafe(why),
                });
                false
            } else {
                true
            }
        });
    }

    // Files and directories first, symlinks last: a symlink can never redirect a later write.
    let (links, rest): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|e| matches!(e.kind, MountEntryKind::Symlink { .. }));

    for e in rest {
        let Some(dst) = safe_resolve_dest(root, &e.path) else {
            report.refused.push(Refusal {
                path: e.path.clone(),
                reason: RefusalReason::ForbiddenPath("path crosses a symlink".into()),
            });
            continue;
        };
        match &e.kind {
            MountEntryKind::EmptyDir => {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_existing_dest(&dst)?;
                fs::create_dir_all(&dst)?;
                report.written.push(e.path.clone());
            }
            MountEntryKind::File { blob, exec } => {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_existing_dest(&dst)?;
                match cache.content_path(blob) {
                    Ok(src) => {
                        let m = clone_file_with(&src, &dst, opts.clone_policy)?;
                        set_file_mode(&dst, *exec)?;
                        *report.methods.entry(m).or_insert(0) += 1;
                    }
                    Err(CacheMountError::Purged(_)) => {
                        fs::write(&dst, PURGED_STUB)?;
                        report.purged_stubs.push(e.path.clone());
                    }
                    Err(err) => return Err(err),
                }
                report.manifest.insert(e.path.clone(), *blob);
                report.written.push(e.path.clone());
            }
            MountEntryKind::Symlink { .. } => unreachable!("partitioned out"),
        }
    }
    for e in links {
        let MountEntryKind::Symlink { target } = &e.kind else { continue };
        let Some(dst) = safe_resolve_dest(root, &e.path) else {
            report.refused.push(Refusal {
                path: e.path.clone(),
                reason: RefusalReason::ForbiddenPath("path crosses a symlink".into()),
            });
            continue;
        };
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        remove_existing_dest(&dst)?;
        let native = opts.symlinks == SymlinkMode::Native && create_symlink(target, &dst).is_ok();
        if !native {
            fs::write(&dst, target.as_bytes())?;
            report.symlink_fallbacks.push(e.path.clone());
            report.notices.push(format!(
                "symlink `{}` -> `{target}` written as a plain file (no symlink privilege); shown in `wot st`",
                e.path
            ));
        }
        report.written.push(e.path.clone());
    }
    for r in &report.refused {
        report.notices.push(format!("refused `{}`: {:?}", r.path, r.reason));
    }
    report.written.sort();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheConfig;

    fn setup() -> (tempfile::TempDir, ObjectCache) {
        let td = tempfile::tempdir().unwrap();
        let c = ObjectCache::open(CacheConfig::new(
            td.path().join("cache"),
            td.path().join("staging"),
            1 << 28,
        ))
        .unwrap();
        (td, c)
    }

    fn file(c: &ObjectCache, path: &str, data: &[u8], exec: bool) -> MountEntry {
        MountEntry {
            path: path.to_owned(),
            kind: MountEntryKind::File {
                blob: c.ingest_content(data).unwrap(),
                exec,
            },
        }
    }

    #[cfg(unix)]
    fn assert_isolated(cache_file: &Path, ws_file: &Path, original: &[u8]) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let before = fs::metadata(cache_file).unwrap();
        let mode_before = before.permissions().mode();
        // never a hardlink: different inode, link count 1 on both sides
        let ws = fs::metadata(ws_file).unwrap();
        assert_ne!(before.ino(), ws.ino(), "workspace file must not share the cached inode");
        assert_eq!(before.nlink(), 1);
        assert_eq!(ws.nlink(), 1);
        // edit in place
        fs::write(ws_file, b"EDITED BY AGENT").unwrap();
        // chmod
        fs::set_permissions(ws_file, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(fs::read(cache_file).unwrap(), original, "cached object unchanged by edit");
        let after = fs::metadata(cache_file).unwrap();
        assert_eq!(after.permissions().mode(), mode_before, "cached object mode unchanged by chmod");
        // append through an open handle too
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true).open(ws_file).unwrap();
            f.write_all(b" more").unwrap();
        }
        assert_eq!(fs::read(cache_file).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn cow_and_plain_copy_isolate_workspace_edits_from_cached_objects() {
        for policy in [ClonePolicy::Auto, ClonePolicy::PlainOnly] {
            let (td, c) = setup();
            let entries = vec![
                file(&c, "src/main.rs", b"fn main() { println!(\"hi\"); }\n", false),
                file(&c, "bin/run.sh", b"#!/bin/sh\necho ok\n", true),
            ];
            let root = td.path().join("ws");
            let opts = MaterializeOptions {
                clone_policy: policy,
                ..MaterializeOptions::default()
            };
            let rep = materialize_tree(&c, &entries, &root, &opts).unwrap();
            assert_eq!(rep.written, vec!["bin/run.sh", "src/main.rs"]);
            if policy == ClonePolicy::PlainOnly {
                assert_eq!(rep.methods.get(&CloneMethod::PlainCopy), Some(&2));
            }
            println!("policy {policy:?}: clone methods {:?}", rep.methods);
            let MountEntryKind::File { blob, .. } = &entries[0].kind else { unreachable!() };
            let cache_path = c.content_path(blob).unwrap();
            assert_isolated(&cache_path, &root.join("src/main.rs"), b"fn main() { println!(\"hi\"); }\n");
            // exec bit applied on the workspace copy only
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(root.join("bin/run.sh")).unwrap().permissions().mode() & 0o777, 0o755);
            // the cached object still reads back identically through the cache API
            assert_eq!(c.read_content(blob).unwrap(), b"fn main() { println!(\"hi\"); }\n");
        }
    }

    #[test]
    fn native_clone_probe_and_clone_file_never_hardlink() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("s");
        fs::write(&src, b"abc").unwrap();
        let m = clone_file(&src, &td.path().join("d")).unwrap();
        println!("native_clone_available = {}, method = {m:?}", native_clone_available(td.path()));
        assert_eq!(fs::read(td.path().join("d")).unwrap(), b"abc");
        fs::write(td.path().join("d"), b"changed").unwrap();
        assert_eq!(fs::read(&src).unwrap(), b"abc");
        assert!(clone_file(&src, &td.path().join("d")).is_err(), "dst must be new");
        #[cfg(target_os = "macos")]
        if native_clone_available(td.path()) {
            assert_eq!(m, CloneMethod::Clonefile);
        }
    }

    #[test]
    fn sparse_acl_and_opaque_subtrees() {
        let (td, c) = setup();
        let entries = vec![
            file(&c, "crates/a/lib.rs", b"a", false),
            file(&c, "crates/b/lib.rs", b"b", false),
            file(&c, "docs/readme.md", b"r", false),
            file(&c, "secrets/prod/key.pem", b"KEY", false),
            file(&c, "secrets/other.txt", b"o", false),
        ];
        let root = td.path().join("ws");
        let opts = MaterializeOptions {
            sparse_paths: Some(vec!["crates/a".into(), "secrets".into()]),
            acl: AclMask {
                deny_prefixes: vec!["secrets/".into()],
            },
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(&c, &entries, &root, &opts).unwrap();
        assert_eq!(rep.written, vec!["crates/a/lib.rs"]);
        assert_eq!(rep.opaque_subtrees, vec!["secrets"]);
        assert_eq!(rep.sparse_excluded, 2);
        assert!(!root.join("secrets").exists(), "denied subtree stays opaque/unmounted");
        assert!(!root.join("docs").exists());
        assert!(!root.join("crates/b").exists());
    }

    #[test]
    fn case_collisions_refused_on_case_insensitive_hosts_only() {
        let (td, c) = setup();
        let entries = vec![
            file(&c, "README.md", b"1", false),
            file(&c, "readme.md", b"2", false),
            file(&c, "Src/a.rs", b"3", false),
            file(&c, "src/b.rs", b"4", false),
            file(&c, "ok/file.txt", b"5", false),
        ];
        if !HostFs::detect(td.path()).case_insensitive {
            // Only a genuinely case-sensitive volume can hold both `README.md` and `readme.md`.
            let sens = materialize_tree(&c, &entries, &td.path().join("posix"), &MaterializeOptions::default()).unwrap();
            assert!(sens.refused.is_empty());
            assert_eq!(sens.written.len(), 5);
        }

        let opts = MaterializeOptions {
            host: HostFs {
                case_insensitive: true,
                windows_rules: false,
            },
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(&c, &entries, &td.path().join("ci"), &opts).unwrap();
        assert_eq!(rep.written, vec!["ok/file.txt"]);
        let refused: Vec<_> = rep.refused.iter().map(|r| r.path.as_str()).collect();
        for p in ["README.md", "readme.md", "Src/a.rs", "src/b.rs"] {
            assert!(refused.contains(&p), "{p} in {refused:?}");
        }
        assert!(rep.refused.iter().all(|r| r.reason == RefusalReason::CaseCollision));
    }

    #[test]
    fn windows_unsafe_names_refused_by_name_on_windows_hosts() {
        let (td, c) = setup();
        let entries = vec![
            file(&c, "con.txt", b"1", false),
            file(&c, "dir/aux", b"2", false),
            file(&c, "trailing.", b"3", false),
            file(&c, "what?.txt", b"4", false),
            file(&c, "fine.txt", b"5", false),
        ];
        let opts = MaterializeOptions {
            host: HostFs {
                case_insensitive: false,
                windows_rules: true,
            },
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(&c, &entries, &td.path().join("win"), &opts).unwrap();
        assert_eq!(rep.written, vec!["fine.txt"]);
        assert_eq!(rep.refused.len(), 4);
        assert!(rep.refused.iter().all(|r| matches!(r.reason, RefusalReason::WindowsUnsafe(_))));
        #[cfg(unix)]
        {
            // On a POSIX host the same names mount fine (they are only flagged).
            let rep = materialize_tree(
                &c,
                &entries,
                &td.path().join("posix"),
                &MaterializeOptions::default(),
            )
            .unwrap();
            assert_eq!(rep.written.len(), 5);
        }
        #[cfg(windows)]
        {
            let detected = HostFs::detect(td.path());
            assert!(detected.windows_rules);
            let auto_opts = MaterializeOptions {
                host: detected,
                ..MaterializeOptions::default()
            };
            let rep = materialize_tree(&c, &entries, &td.path().join("auto"), &auto_opts).unwrap();
            assert_eq!(rep.written, vec!["fine.txt"]);
            assert_eq!(rep.refused.len(), 4);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_native_fallback_and_escape_refusal() {
        let (td, c) = setup();
        let entries = vec![
            file(&c, "real.txt", b"hello", false),
            MountEntry {
                path: "link".into(),
                kind: MountEntryKind::Symlink { target: "real.txt".into() },
            },
            MountEntry {
                path: "escape".into(),
                kind: MountEntryKind::Symlink { target: "../../etc/passwd".into() },
            },
            MountEntry {
                path: "abs".into(),
                kind: MountEntryKind::Symlink { target: "/etc/passwd".into() },
            },
            MountEntry {
                path: ".git/config".into(),
                kind: MountEntryKind::File { blob: c.ingest_content(b"x").unwrap(), exec: false },
            },
            MountEntry {
                path: "a/.wot-ws".into(),
                kind: MountEntryKind::File { blob: c.ingest_content(b"x").unwrap(), exec: false },
            },
            MountEntry {
                path: "a/../b".into(),
                kind: MountEntryKind::File { blob: c.ingest_content(b"x").unwrap(), exec: false },
            },
        ];
        let rep = materialize_tree(&c, &entries, &td.path().join("n"), &MaterializeOptions::default()).unwrap();
        assert_eq!(rep.written, vec!["link", "real.txt"]);
        assert!(fs::symlink_metadata(td.path().join("n/link")).unwrap().file_type().is_symlink());
        assert_eq!(rep.refused.len(), 5, "{:?}", rep.refused);

        let opts = MaterializeOptions {
            symlinks: SymlinkMode::PlainFileFallback,
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(&c, &entries, &td.path().join("f"), &opts).unwrap();
        assert_eq!(rep.symlink_fallbacks, vec!["link"]);
        assert!(!fs::symlink_metadata(td.path().join("f/link")).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(td.path().join("f/link")).unwrap(), b"real.txt");
        assert!(rep.notices.iter().any(|n| n.contains("plain file")));
    }

    #[test]
    fn purged_blob_materializes_as_stub() {
        let (td, c) = setup();
        let e = file(&c, "creds.env", b"TOKEN=abc", false);
        let MountEntryKind::File { blob, .. } = &e.kind else { unreachable!() };
        let blob = *blob;
        c.apply_epoch_tombs(
            1,
            &[crate::cache::EpochTomb {
                epoch: 1,
                blob_id: blob,
                scrubbed_chunks: vec![],
            }],
        )
        .unwrap();
        let rep = materialize_tree(&c, &[e], &td.path().join("ws"), &MaterializeOptions::default()).unwrap();
        assert_eq!(rep.purged_stubs, vec!["creds.env"]);
        assert_eq!(fs::read(td.path().join("ws/creds.env")).unwrap(), PURGED_STUB);
    }

    #[cfg(unix)]
    #[test]
    fn materialize_tree_replaces_preexisting_leaf_symlink_but_refuses_parent_dir_symlink() {
        let (td, c) = setup();
        let outside = td.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let root = td.path().join("ws");
        fs::create_dir_all(&root).unwrap();

        fs::write(root.join("a.txt"), b"stale regular").unwrap();
        std::os::unix::fs::symlink("/tmp/nonexistent-wot-target", root.join("b.txt")).unwrap();
        std::os::unix::fs::symlink("old_target", root.join("c_link")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape_dir")).unwrap();

        let entries = vec![
            file(&c, "a.txt", b"fresh a", false),
            file(&c, "b.txt", b"fresh b", false),
            MountEntry {
                path: "c_link".into(),
                kind: MountEntryKind::Symlink {
                    target: "a.txt".into(),
                },
            },
            file(&c, "escape_dir/pwn.txt", b"should not escape", false),
        ];

        let rep = materialize_tree(&c, &entries, &root, &MaterializeOptions::default()).unwrap();
        assert_eq!(rep.written, vec!["a.txt", "b.txt", "c_link"]);
        assert_eq!(rep.refused.len(), 1);
        assert_eq!(rep.refused[0].path, "escape_dir/pwn.txt");
        assert!(matches!(rep.refused[0].reason, RefusalReason::ForbiddenPath(_)));

        let meta_a = fs::symlink_metadata(root.join("a.txt")).unwrap();
        assert!(meta_a.is_file() && !meta_a.file_type().is_symlink());
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"fresh a");

        let meta_b = fs::symlink_metadata(root.join("b.txt")).unwrap();
        assert!(meta_b.is_file() && !meta_b.file_type().is_symlink());
        assert_eq!(fs::read(root.join("b.txt")).unwrap(), b"fresh b");

        let meta_c = fs::symlink_metadata(root.join("c_link")).unwrap();
        assert!(meta_c.file_type().is_symlink());
        assert_eq!(fs::read_link(root.join("c_link")).unwrap(), Path::new("a.txt"));

        assert!(!outside.join("pwn.txt").exists());
    }
}
