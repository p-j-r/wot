//! Reading git repositories and `git bundle` files, and writing git objects/refs, through `gix`
//! with an **isolated** configuration: no user/system config, no environment, and — because
//! only the object database and ref store are touched — no hooks, smudge/clean filters,
//! fsmonitor or external programs can ever run.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use gix::objs::Write as _;

use crate::meta::ObjKind;
use crate::{GitError, GitOid, Result, gx, oid_hex};

/// Random-access reader of git objects (implemented by [`GitSource`] and by test doubles).
pub trait ObjectSource {
    /// Read the full object.
    fn read(&self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>)>;
    /// Read only the kind and uncompressed size (cheap; used to bound blob sizes before loading).
    fn header(&self, oid: &GitOid) -> Result<(ObjKind, u64)>;
}

/// The git empty tree.
pub const EMPTY_TREE: GitOid = [
    0x4b, 0x82, 0x5d, 0xc6, 0x42, 0xcb, 0x6e, 0xb9, 0xa0, 0x60, 0xe5, 0x4b, 0xf8, 0xd6, 0x92, 0x88,
    0xfb, 0xee, 0x49, 0x04,
];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A self-deleting temporary directory (so the library needs no extra dependency).
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    /// Create a unique directory below the system temp dir.
    pub fn new(tag: &str) -> Result<Self> {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p =
            std::env::temp_dir().join(format!("wot-git-{tag}-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir_all(&p)?;
        Ok(Self(p))
    }

    /// Directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn to_gix_oid(oid: &GitOid) -> gix::ObjectId {
    gix::ObjectId::from_bytes_or_panic(oid)
}

fn from_gix_oid(id: &gix::oid) -> GitOid {
    let mut out = [0u8; 20];
    out.copy_from_slice(id.as_bytes());
    out
}

fn isolated_options() -> gix::open::Options {
    gix::open::Options::isolated()
        .open_path_as_is(true)
        .bail_if_untrusted(false)
        .config_overrides([
            "core.fsmonitor=false",
            "core.hooksPath=/dev/null",
            "core.untrackedCache=false",
            "protocol.allow=never",
        ])
}

fn open_isolated(git_dir: &Path) -> Result<gix::Repository> {
    let repo = gix::open_opts(git_dir, isolated_options()).map_err(gx)?;
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return Err(GitError::Unsupported(
            "only SHA-1 git repositories are supported by wot-git".into(),
        ));
    }
    Ok(repo)
}

/// Find the git directory of `path` (`<path>/.git` for work trees, `<path>` for bare repos)
/// **without** following `gitdir:` files or consulting any configuration.
pub fn locate_git_dir(path: &Path) -> Result<PathBuf> {
    let dot_git = path.join(".git");
    if dot_git.is_dir() {
        return Ok(dot_git);
    }
    if path.join("objects").is_dir() && path.join("HEAD").is_file() {
        return Ok(path.to_path_buf());
    }
    Err(GitError::Repo(format!(
        "`{}` is not a git repository",
        path.display()
    )))
}

/// Parsed `git bundle` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleHeader {
    pub refs: Vec<(String, GitOid)>,
    pub prerequisites: Vec<GitOid>,
    /// Byte offset of the pack data.
    pub pack_offset: usize,
}

/// Parse a v2/v3 bundle header.
pub fn parse_bundle_header(bytes: &[u8]) -> Result<BundleHeader> {
    let mut pos = 0usize;
    let line = |pos: &mut usize| -> Option<String> {
        if *pos >= bytes.len() {
            return None;
        }
        let end = bytes[*pos..].iter().position(|&b| b == b'\n')?;
        let l = String::from_utf8_lossy(&bytes[*pos..*pos + end]).into_owned();
        *pos += end + 1;
        Some(l)
    };
    let magic = line(&mut pos).ok_or_else(|| GitError::Repo("empty bundle".into()))?;
    let v3 = match magic.as_str() {
        "# v2 git bundle" => false,
        "# v3 git bundle" => true,
        other => {
            return Err(GitError::Repo(format!(
                "not a git bundle (header `{other}`)"
            )));
        }
    };
    let mut refs = Vec::new();
    let mut prerequisites = Vec::new();
    loop {
        let l = line(&mut pos).ok_or_else(|| GitError::Repo("truncated bundle header".into()))?;
        if l.is_empty() {
            break;
        }
        if let Some(cap) = l.strip_prefix('@') {
            if !v3 {
                return Err(GitError::Repo("capability line in v2 bundle".into()));
            }
            if let Some(f) = cap.strip_prefix("object-format=")
                && f != "sha1"
            {
                return Err(GitError::Unsupported(format!("bundle object-format `{f}`")));
            }
            continue;
        }
        if let Some(pre) = l.strip_prefix('-') {
            let hex_part = pre.split(' ').next().unwrap_or("");
            prerequisites.push(crate::parse_oid(hex_part)?);
            continue;
        }
        let (h, name) = l
            .split_once(' ')
            .ok_or_else(|| GitError::Repo(format!("bad bundle ref line `{l}`")))?;
        refs.push((name.to_owned(), crate::parse_oid(h)?));
    }
    Ok(BundleHeader {
        refs,
        prerequisites,
        pack_offset: pos,
    })
}

/// A git repository (or bundle unpacked into a private temporary object store) opened read-only.
pub struct GitSource {
    repo: gix::Repository,
    /// `(full ref name, object id)` for every non-symbolic ref (bundle: the bundle's ref list).
    pub refs: Vec<(String, GitOid)>,
    /// Resolved `HEAD`, if any.
    pub head: Option<GitOid>,
    /// Branch `HEAD` points at, if symbolic.
    pub head_ref: Option<String>,
    _tmp: Option<TempDir>,
}

impl GitSource {
    /// Open a work tree, a bare repository or a bundle file.
    pub fn open(path: &Path) -> Result<Self> {
        if path.is_file() {
            return Self::open_bundle(path);
        }
        let git_dir = locate_git_dir(path)?;
        let repo = open_isolated(&git_dir)?;
        let mut refs = Vec::new();
        let platform = repo.references().map_err(gx)?;
        for r in platform.all().map_err(gx)?.flatten() {
            let name = r.name().as_bstr().to_string();
            if let Some(id) = r.target().try_id() {
                refs.push((name, from_gix_oid(id)));
            }
        }
        refs.sort();
        let (mut head, mut head_ref) = (None, None);
        if let Ok(mut h) = repo.find_reference("HEAD") {
            if let gix::refs::TargetRef::Symbolic(n) = h.target() {
                head_ref = Some(n.as_bstr().to_string());
            }
            head = h.peel_to_id().ok().map(|id| from_gix_oid(&id));
        }
        Ok(Self {
            repo,
            refs,
            head,
            head_ref,
            _tmp: None,
        })
    }

    /// Unpack a bundle's pack into a private temporary bare repository.
    pub fn open_bundle(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        let hdr = parse_bundle_header(&bytes)?;
        if !hdr.prerequisites.is_empty() {
            return Err(GitError::Unsupported(format!(
                "bundle has {} prerequisite commit(s); import it from a repository that has them",
                hdr.prerequisites.len()
            )));
        }
        let tmp = TempDir::new("bundle")?;
        let bare = tmp.path().join("repo.git");
        gix::init_bare(&bare).map_err(gx)?;
        let pack_dir = bare.join("objects").join("pack");
        std::fs::create_dir_all(&pack_dir)?;
        let mut cursor = std::io::Cursor::new(&bytes[hdr.pack_offset..]);
        let interrupt = AtomicBool::new(false);
        let mut progress = gix::progress::Discard;
        gix::odb::pack::Bundle::write_to_directory(
            &mut cursor,
            Some(pack_dir.as_path()),
            &mut progress,
            &interrupt,
            None::<gix::objs::find::Never>,
            gix::hash::Kind::Sha1,
            gix::odb::pack::bundle::write::Options::default(),
        )
        .map_err(gx)?;
        let repo = open_isolated(&bare)?;
        let mut refs = hdr.refs;
        refs.sort();
        let head = refs.iter().find(|(n, _)| n == "HEAD").map(|(_, o)| *o);
        refs.retain(|(n, _)| n != "HEAD");
        Ok(Self {
            repo,
            refs,
            head,
            head_ref: None,
            _tmp: Some(tmp),
        })
    }

    /// Peel tags until a commit is reached.
    pub fn peel_to_commit(&self, mut oid: GitOid) -> Result<GitOid> {
        for _ in 0..16 {
            let (kind, data) = self.read(&oid)?;
            match kind {
                ObjKind::Commit => return Ok(oid),
                ObjKind::Tag => {
                    let first = data.split(|&b| b == b'\n').next().unwrap_or(&[]);
                    let hex_part = first
                        .strip_prefix(b"object ")
                        .ok_or_else(|| GitError::Repo("tag without object line".into()))?;
                    oid = crate::parse_oid(&String::from_utf8_lossy(hex_part))?;
                }
                _ => {
                    return Err(GitError::Repo(format!(
                        "{} is a {}, not a commit",
                        oid_hex(&oid),
                        kind.name()
                    )));
                }
            }
        }
        Err(GitError::Repo("tag chain too deep".into()))
    }

    /// Choose the tip commit to import: `branch` (short or full ref name), else `HEAD`, else
    /// `refs/heads/main`/`master`, else the only branch.
    pub fn pick_tip(&self, branch: Option<&str>) -> Result<(String, GitOid)> {
        let find = |name: &str| self.refs.iter().find(|(n, _)| n == name).cloned();
        if let Some(b) = branch {
            let candidates = [
                b.to_owned(),
                format!("refs/heads/{b}"),
                format!("refs/tags/{b}"),
            ];
            for c in &candidates {
                if let Some((n, o)) = find(c) {
                    return Ok((n, self.peel_to_commit(o)?));
                }
            }
            if b.len() == 40
                && let Ok(o) = crate::parse_oid(b)
            {
                return Ok((b.to_owned(), self.peel_to_commit(o)?));
            }
            return Err(GitError::NotFound(format!(
                "branch `{b}` not found in source"
            )));
        }
        if let Some(h) = self.head {
            let name = self.head_ref.clone().unwrap_or_else(|| "HEAD".to_owned());
            return Ok((name, self.peel_to_commit(h)?));
        }
        for c in [
            "refs/heads/main",
            "refs/heads/master",
            "refs/remotes/origin/main",
            "refs/remotes/origin/master",
        ] {
            if let Some((n, o)) = find(c) {
                return Ok((n, self.peel_to_commit(o)?));
            }
        }
        let heads: Vec<_> = self
            .refs
            .iter()
            .filter(|(n, _)| n.starts_with("refs/heads/"))
            .collect();
        if let [(n, o)] = heads.as_slice() {
            return Ok((n.clone(), self.peel_to_commit(*o)?));
        }
        Err(GitError::NotFound(
            "no HEAD, main or master in source; pass an explicit branch".into(),
        ))
    }

    /// Whether the object exists.
    #[must_use]
    pub fn has(&self, oid: &GitOid) -> bool {
        self.repo.has_object(to_gix_oid(oid))
    }
}

impl ObjectSource for GitSource {
    fn read(&self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>)> {
        let obj = self
            .repo
            .find_object(to_gix_oid(oid))
            .map_err(|e| GitError::Repo(format!("object {}: {e}", oid_hex(oid))))?;
        Ok((ObjKind::from_gix(obj.kind), obj.data.clone()))
    }

    fn header(&self, oid: &GitOid) -> Result<(ObjKind, u64)> {
        if *oid == EMPTY_TREE {
            return Ok((ObjKind::Tree, 0));
        }
        let h = self
            .repo
            .find_header(to_gix_oid(oid))
            .map_err(|e| GitError::Repo(format!("object {}: {e}", oid_hex(oid))))?;
        Ok((ObjKind::from_gix(h.kind()), h.size()))
    }
}

/// A writable bare git repository (export target / `git_obj_stream` sink).
pub struct GitSink {
    repo: gix::Repository,
    path: PathBuf,
}

impl GitSink {
    /// Open an existing git directory or create a new bare repository at `path`.
    pub fn open_or_init(path: &Path) -> Result<Self> {
        let is_repo = path.join("HEAD").is_file() && path.join("objects").is_dir();
        if !is_repo {
            if path.join(".git").is_dir() {
                let dir = path.join(".git");
                return Ok(Self {
                    repo: open_isolated(&dir)?,
                    path: dir,
                });
            }
            std::fs::create_dir_all(path)?;
            gix::init_bare(path).map_err(gx)?;
        }
        Ok(Self {
            repo: open_isolated(path)?,
            path: path.to_path_buf(),
        })
    }

    /// Whether the object is already in the repository.
    #[must_use]
    pub fn has(&self, oid: &GitOid) -> bool {
        self.repo.has_object(to_gix_oid(oid))
    }

    /// Git directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write one object; returns its SHA-1.
    pub fn write(&self, kind: ObjKind, data: &[u8]) -> Result<GitOid> {
        let id = self
            .repo
            .objects
            .write_buf(kind.to_gix(), data)
            .map_err(gx)?;
        Ok(from_gix_oid(&id))
    }

    /// Read-through for ancestry checks.
    #[must_use]
    pub fn reader(&self) -> SinkReader<'_> {
        SinkReader(self)
    }

    /// Current value of a ref (`refs/heads/main`), if present and non-symbolic.
    pub fn ref_value(&self, name: &str) -> Result<Option<GitOid>> {
        match self.repo.try_find_reference(name).map_err(gx)? {
            Some(r) => Ok(r.target().try_id().map(from_gix_oid)),
            None => Ok(None),
        }
    }

    /// Atomically move `name` to `new`, requiring its current value to be `expected`
    /// (`None` = must not exist). This is the compare-and-swap behind `--force-with-lease`.
    pub fn update_ref(&self, name: &str, expected: Option<GitOid>, new: &GitOid) -> Result<()> {
        use gix::refs::Target;
        use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
        let full = gix::refs::FullName::try_from(name).map_err(gx)?;
        let expected = match expected {
            Some(o) => PreviousValue::MustExistAndMatch(Target::Object(to_gix_oid(&o))),
            None => PreviousValue::MustNotExist,
        };
        let edit = RefEdit {
            change: Change::Update {
                log: LogChange {
                    mode: RefLog::AndReference,
                    force_create_reflog: false,
                    message: "wot-git export".into(),
                },
                expected,
                new: Target::Object(to_gix_oid(new)),
            },
            name: full,
            deref: false,
        };
        self.repo
            .edit_references_as([edit], None)
            .map_err(|e| GitError::LeaseRejected(format!("ref `{name}` update refused: {e}")))?;
        Ok(())
    }
}

/// [`ObjectSource`] view of a [`GitSink`] (used to walk ancestry in the target repository).
pub struct SinkReader<'a>(&'a GitSink);

impl ObjectSource for SinkReader<'_> {
    fn read(&self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>)> {
        let obj = self
            .0
            .repo
            .find_object(to_gix_oid(oid))
            .map_err(|e| GitError::Repo(format!("object {}: {e}", oid_hex(oid))))?;
        Ok((ObjKind::from_gix(obj.kind), obj.data.clone()))
    }

    fn header(&self, oid: &GitOid) -> Result<(ObjKind, u64)> {
        let (k, d) = self.read(oid)?;
        Ok((k, d.len() as u64))
    }
}
