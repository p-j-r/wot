//! Write staging (§8.2 "Durability"): every write is staged in a `.part` file, `fsync`ed
//! **before** `close()`, and only then atomically renamed into place (followed by an `fsync`
//! of the parent directory so the rename itself is durable).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::Result;

/// How hard a staged file is flushed before `close()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FsyncMode {
    /// `File::sync_all` (on macOS this is `F_FULLFSYNC`, i.e. flushes the drive cache too).
    #[default]
    Durable,
    /// POSIX `fsync(2)` only (on macOS this does not flush the drive's write cache).
    Fsync,
}

/// A directory that holds in-flight `*.part` files.
#[derive(Debug)]
pub struct StagingArea {
    dir: PathBuf,
    counter: AtomicU64,
    mode: FsyncMode,
}

fn sanitize_hint(hint: &str) -> String {
    let s: String = hint
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "anon".to_owned() } else { s }
}

/// Flush `file` according to `mode`.
pub(crate) fn flush_file(file: &File, mode: FsyncMode) -> io::Result<()> {
    match mode {
        FsyncMode::Durable => file.sync_all(),
        FsyncMode::Fsync => {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                // SAFETY: `fd` is a valid open descriptor owned by `file` for the call.
                let rc = unsafe { libc::fsync(file.as_raw_fd()) };
                if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
            }
            #[cfg(not(unix))]
            {
                file.sync_all()
            }
        }
    }
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_if_exists(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut p = meta.permissions();
        if p.readonly() {
            p.set_readonly(false);
            let _ = fs::set_permissions(path, p);
        }
    }
}

/// `fsync` a directory so a rename or unlink inside it is durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    sync_dir_mode(dir, FsyncMode::Durable)
}

pub(crate) fn sync_dir_mode(dir: &Path, mode: FsyncMode) -> io::Result<()> {
    #[cfg(unix)]
    {
        let f = File::open(dir)?;
        flush_file(&f, mode)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, mode);
        Ok(())
    }
}

impl StagingArea {
    /// Open (creating if needed) a staging directory.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            counter: AtomicU64::new(0),
            mode: FsyncMode::default(),
        })
    }

    /// Choose how staged files are flushed (default [`FsyncMode::Durable`]).
    #[must_use]
    pub fn with_fsync_mode(mut self, mode: FsyncMode) -> Self {
        self.mode = mode;
        self
    }

    /// The staging directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Start a new staged file named `<hint>.<pid>-<n>.part`.
    pub fn create(&self, hint: &str) -> Result<StagedFile> {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}.{}-{n}.part", sanitize_hint(hint), std::process::id());
        let path = self.dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        Ok(StagedFile {
            path,
            file: Some(file),
            len: 0,
            mode: self.mode,
        })
    }

    /// Stage `data`: write, `fsync`, close. The returned file can be [`StagedFile::commit`]ted.
    pub fn stage_bytes(&self, hint: &str, data: &[u8]) -> Result<StagedFile> {
        let mut f = self.create(hint)?;
        f.write_all(data)?;
        f.finish()
    }

    /// All files currently in the staging directory.
    pub fn list(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            out.push(e?.path());
        }
        out.sort();
        Ok(out)
    }

    /// Delete every staged file whose name starts with `prefix` (used by the purge scrubber,
    /// where staged files are named after the object id). Returns the number deleted.
    pub fn scrub_prefix(&self, prefix: &str) -> Result<usize> {
        let mut n = 0;
        for p in self.list()? {
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with(prefix) {
                fs::remove_file(&p)?;
                n += 1;
            }
        }
        if n > 0 {
            sync_dir(&self.dir)?;
        }
        Ok(n)
    }

    /// Crash recovery: remove every leftover `*.part` file (nothing in staging is trusted
    /// across a restart). Returns the number removed.
    pub fn recover(&self) -> Result<usize> {
        let mut n = 0;
        for p in self.list()? {
            if p.extension().and_then(|e| e.to_str()) == Some("part") {
                fs::remove_file(&p)?;
                n += 1;
            }
        }
        Ok(n)
    }
}

/// A file being staged. Writes go to the `.part` file; nothing is visible at the final path
/// until [`StagedFile::commit`].
#[derive(Debug)]
pub struct StagedFile {
    path: PathBuf,
    file: Option<File>,
    len: u64,
    mode: FsyncMode,
}

impl StagedFile {
    /// Path of the `.part` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bytes written so far.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether no bytes were written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `fsync` then close the file (the data is durable once this returns).
    pub fn finish(mut self) -> Result<Self> {
        self.finish_in_place()?;
        Ok(self)
    }

    fn finish_in_place(&mut self) -> io::Result<()> {
        if let Some(f) = self.file.take() {
            flush_file(&f, self.mode)?;
            drop(f); // close() strictly after fsync
        }
        Ok(())
    }

    /// `fsync` + close (if not done yet), then atomically rename onto `dst` and `fsync` the
    /// destination directory.
    pub fn commit(mut self, dst: &Path) -> Result<()> {
        self.finish_in_place()?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        #[cfg(windows)]
        clear_readonly_if_exists(dst);
        fs::rename(&self.path, dst)?;
        if let Some(parent) = dst.parent() {
            sync_dir_mode(parent, self.mode)?;
        }
        // Prevent Drop from trying to remove the (already renamed) path.
        self.path = PathBuf::new();
        Ok(())
    }

    /// Discard the staged data.
    pub fn abort(mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.path);
        self.path = PathBuf::new();
    }
}

impl Write for StagedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file already finished"))?;
        let n = f.write(buf)?;
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        // An uncommitted staged file must not linger.
        if !self.path.as_os_str().is_empty() {
            self.file.take();
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_fsync_commit_is_atomic() {
        let td = tempfile::tempdir().unwrap();
        let area = StagingArea::open(td.path().join("staging")).unwrap();
        let dst = td.path().join("out/final.bin");
        let staged = area.stage_bytes("blob 1", b"hello").unwrap();
        assert!(staged.path().extension().is_some_and(|e| e == "part"));
        assert!(!dst.exists(), "nothing visible before commit");
        staged.commit(&dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"hello");
        assert!(area.list().unwrap().is_empty());
    }

    #[test]
    fn dropped_staged_file_is_removed_and_recover_cleans_part_files() {
        let td = tempfile::tempdir().unwrap();
        let area = StagingArea::open(td.path()).unwrap();
        {
            let mut f = area.create("x").unwrap();
            f.write_all(b"partial").unwrap();
        }
        assert!(area.list().unwrap().is_empty());
        fs::write(td.path().join("crash.1-0.part"), b"junk").unwrap();
        fs::write(td.path().join("keep.txt"), b"k").unwrap();
        assert_eq!(area.recover().unwrap(), 1);
        assert_eq!(area.list().unwrap().len(), 1);
    }

    #[test]
    fn scrub_prefix_deletes_matching_staged_files() {
        let td = tempfile::tempdir().unwrap();
        let area = StagingArea::open(td.path()).unwrap();
        let a = area.stage_bytes("abc123", b"secret").unwrap();
        let b = area.stage_bytes("zzz999", b"other").unwrap();
        let a_path = a.path().to_path_buf();
        let b_path = b.path().to_path_buf();
        assert_eq!(area.scrub_prefix("abc123").unwrap(), 1);
        assert!(!a_path.exists());
        assert!(b_path.exists());
        b.abort();
        std::mem::forget(a); // its file was already scrubbed; Drop would just no-op anyway
    }

    #[test]
    fn fsync_mode_variants_work() {
        let td = tempfile::tempdir().unwrap();
        let area = StagingArea::open(td.path())
            .unwrap()
            .with_fsync_mode(FsyncMode::Fsync);
        let s = area.stage_bytes("m", b"data").unwrap();
        s.commit(&td.path().join("m.bin")).unwrap();
        assert_eq!(fs::read(td.path().join("m.bin")).unwrap(), b"data");
    }
}
