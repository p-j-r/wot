//! Local `sccache` proxy (§10 Level 1).
//!
//! * An agent's compile outputs stay on its `wot-node` (in `scratch/`): they are **never**
//!   streamed to the brain.
//! * Reads may fall through to the brain's shared `main` `sccache_cache`, limited to the
//!   entries in the caller's `acl_domain_hash` domain (computed by the server, never by the
//!   caller).
//! * The shared cache is written **only** by machines with the `sign_results` capability,
//!   for builds of `main` after landing, that ran in a fresh single-use sandbox / ephemeral
//!   VM. Laptops, shared persistent VMs and agent hosts without `sign_results` are refused
//!   (their write silently stays local).
//!
//! The build context (`is_main_build`, provenance) is bound to the proxy instance by the
//! node when it starts a job — it is **not** a request parameter, so code running inside a
//! sandbox cannot claim to be a `main` build.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use wot_proto::{MachineCapability, ObjectId};

use crate::{CacheMountError, Result};

/// Where a job is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProvenance {
    /// A single-use `LocalSandbox`.
    LocalSandbox,
    /// A fresh single-task VM.
    EphemeralVm,
    /// A persistent VM shared by agents.
    PersistentVm,
    /// A user's computer.
    UserWorkstation,
    /// Unknown / not sandboxed.
    Unsandboxed,
}

impl SandboxProvenance {
    /// Only single-use sandboxes and ephemeral VMs may feed shared caches.
    #[must_use]
    pub fn is_single_use(self) -> bool {
        matches!(self, Self::LocalSandbox | Self::EphemeralVm)
    }
}

/// Fixed per-job context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildContext {
    /// This is a build of `main` after landing (not an agent's change).
    pub is_main_build: bool,
    /// Where the job runs.
    pub provenance: SandboxProvenance,
}

impl BuildContext {
    /// An agent's private build.
    pub const AGENT: Self = Self {
        is_main_build: false,
        provenance: SandboxProvenance::LocalSandbox,
    };
}

/// The brain-side shared `sccache_cache` as seen from a machine (`sccache_get`, and the shared
/// write path used only by `sign_results` machines).
pub trait SharedSccache: Send + Sync {
    /// Fetch an entry from `acl_domain_hash`'s domain.
    fn get(&self, acl_domain_hash: &ObjectId, key_hex: &str) -> Option<Vec<u8>>;
    /// Store an entry in `acl_domain_hash`'s domain (only called after the proxy's checks).
    fn put(&self, acl_domain_hash: &ObjectId, key_hex: &str, bytes: &[u8]) -> Result<()>;
}

/// In-memory shared cache for tests and loopback brains.
#[derive(Debug, Default)]
pub struct MemorySharedSccache {
    map: Mutex<HashMap<(ObjectId, String), Vec<u8>>>,
    writes: AtomicUsize,
}

impl MemorySharedSccache {
    /// Empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of `put`s the shared cache has accepted.
    #[must_use]
    pub fn write_count(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    /// Seed an entry directly (as the brain would after a `main` build).
    pub fn seed(&self, acl: ObjectId, key: &str, bytes: &[u8]) {
        self.map
            .lock()
            .expect("sccache lock")
            .insert((acl, key.to_owned()), bytes.to_vec());
    }
}

impl SharedSccache for MemorySharedSccache {
    fn get(&self, acl: &ObjectId, key: &str) -> Option<Vec<u8>> {
        self.map
            .lock()
            .expect("sccache lock")
            .get(&(*acl, key.to_owned()))
            .cloned()
    }

    fn put(&self, acl: &ObjectId, key: &str, bytes: &[u8]) -> Result<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.map
            .lock()
            .expect("sccache lock")
            .insert((*acl, key.to_owned()), bytes.to_vec());
        Ok(())
    }
}

/// Where a `get` was served from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitSource {
    /// The machine-local (`scratch/`) cache.
    Local,
    /// The brain's shared `main` cache (then copied locally).
    Shared,
}

/// Why a write stayed local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedDenial {
    /// The machine was not paired with `sign_results`.
    NoSignResultsCapability,
    /// Not a build of `main` after landing.
    NotMainBuild,
    /// Not a fresh single-use sandbox or ephemeral VM.
    NotSingleUseSandbox,
}

/// Result of a `put`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    /// Stored locally only (always the case for agent builds).
    LocalOnly(SharedDenial),
    /// Stored locally and in the shared `main` cache.
    LocalAndShared,
}

/// The proxy.
pub struct SccacheProxy {
    local_dir: PathBuf,
    shared: Arc<dyn SharedSccache>,
    caps: HashSet<MachineCapability>,
    acl_domain_hash: Mutex<ObjectId>,
    ctx: BuildContext,
}

impl std::fmt::Debug for SccacheProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SccacheProxy")
            .field("local_dir", &self.local_dir)
            .field("caps", &self.caps)
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

fn valid_key(key: &str) -> bool {
    (8..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_hexdigit())
}

impl SccacheProxy {
    /// New proxy. `local_dir` is typically `<scratch_dir>/sccache`.
    pub fn new(
        local_dir: impl Into<PathBuf>,
        shared: Arc<dyn SharedSccache>,
        caps: impl IntoIterator<Item = MachineCapability>,
        acl_domain_hash: ObjectId,
        ctx: BuildContext,
    ) -> Result<Self> {
        let local_dir = local_dir.into();
        fs::create_dir_all(&local_dir)?;
        Ok(Self {
            local_dir,
            shared,
            caps: caps.into_iter().collect(),
            acl_domain_hash: Mutex::new(acl_domain_hash),
            ctx,
        })
    }

    /// Update the server-computed `acl_domain_hash` (an `acls.toml` reload bumps `acl_epoch`).
    pub fn set_acl_domain_hash(&self, h: ObjectId) {
        *self.acl_domain_hash.lock().expect("acl lock") = h;
    }

    fn acl(&self) -> ObjectId {
        *self.acl_domain_hash.lock().expect("acl lock")
    }

    fn local_path(&self, key: &str) -> PathBuf {
        self.local_dir.join(&key[..2]).join(key)
    }

    /// Why a shared write would be refused, if it would.
    #[must_use]
    pub fn shared_write_denial(&self) -> Option<SharedDenial> {
        if !self.caps.contains(&MachineCapability::SignResults) {
            Some(SharedDenial::NoSignResultsCapability)
        } else if !self.ctx.is_main_build {
            Some(SharedDenial::NotMainBuild)
        } else if !self.ctx.provenance.is_single_use() {
            Some(SharedDenial::NotSingleUseSandbox)
        } else {
            None
        }
    }

    /// Look `key` up: local first, then the ACL-scoped shared `main` cache (a shared hit is
    /// copied into the local cache).
    pub fn get(&self, key: &str) -> Result<Option<(Vec<u8>, HitSource)>> {
        if !valid_key(key) {
            return Err(CacheMountError::PathRefused {
                path: key.to_owned(),
                reason: "invalid sccache key".into(),
            });
        }
        if let Ok(b) = fs::read(self.local_path(key)) {
            return Ok(Some((b, HitSource::Local)));
        }
        if let Some(b) = self.shared.get(&self.acl(), key) {
            self.write_local(key, &b)?;
            return Ok(Some((b, HitSource::Shared)));
        }
        Ok(None)
    }

    fn write_local(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let dst = self.local_path(key);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        let tmp = dst.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(tmp, dst)?;
        Ok(())
    }

    /// Store `bytes` under `key`. Always local; shared only if every gate passes.
    pub fn put(&self, key: &str, bytes: &[u8]) -> Result<PutOutcome> {
        if !valid_key(key) {
            return Err(CacheMountError::PathRefused {
                path: key.to_owned(),
                reason: "invalid sccache key".into(),
            });
        }
        self.write_local(key, bytes)?;
        if let Some(d) = self.shared_write_denial() {
            return Ok(PutOutcome::LocalOnly(d));
        }
        self.shared.put(&self.acl(), key, bytes)?;
        Ok(PutOutcome::LocalAndShared)
    }

    /// Strict variant: error instead of silently keeping the write local.
    pub fn put_shared_strict(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match self.put(key, bytes)? {
            PutOutcome::LocalAndShared => Ok(()),
            PutOutcome::LocalOnly(d) => Err(CacheMountError::SharedWriteRefused(format!("{d:?}"))),
        }
    }

    /// Bytes held in the local cache.
    #[must_use]
    pub fn local_bytes(&self) -> u64 {
        walkdir::WalkDir::new(&self.local_dir)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .sum()
    }

    /// The local cache directory.
    #[must_use]
    pub fn local_dir(&self) -> &Path {
        &self.local_dir
    }

    // ── tiny line protocol (the proxy's socket) ─────────────────────────────

    /// Handle one request on a stream: `GET <key>\n` or `PUT <key> <len>\n<bytes>`.
    pub fn handle_stream<S: Read + Write>(&self, stream: S) -> std::io::Result<()> {
        let mut r = BufReader::new(stream);
        let mut line = String::new();
        r.read_line(&mut line)?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        let mut reply: Vec<u8> = Vec::new();
        match parts.as_slice() {
            ["GET", key] => match self.get(key) {
                Ok(Some((b, _))) => {
                    reply.extend_from_slice(format!("HIT {}\n", b.len()).as_bytes());
                    reply.extend_from_slice(&b);
                }
                Ok(None) => reply.extend_from_slice(b"MISS\n"),
                Err(e) => reply.extend_from_slice(format!("ERR {e}\n").as_bytes()),
            },
            ["PUT", key, len] => {
                let Ok(len) = len.parse::<usize>() else {
                    r.get_mut().write_all(b"ERR bad length\n")?;
                    return Ok(());
                };
                if len > 512 * 1024 * 1024 {
                    r.get_mut().write_all(b"ERR too large\n")?;
                    return Ok(());
                }
                let mut buf = vec![0u8; len];
                r.read_exact(&mut buf)?;
                match self.put(key, &buf) {
                    Ok(PutOutcome::LocalOnly(_)) => reply.extend_from_slice(b"OK local\n"),
                    Ok(PutOutcome::LocalAndShared) => reply.extend_from_slice(b"OK shared\n"),
                    Err(e) => reply.extend_from_slice(format!("ERR {e}\n").as_bytes()),
                }
            }
            _ => reply.extend_from_slice(b"ERR bad request\n"),
        }
        let s = r.get_mut();
        s.write_all(&reply)?;
        s.flush()
    }
}

/// Handle to a running proxy socket server.
#[cfg(unix)]
#[derive(Debug)]
pub struct ProxyServer {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
    path: PathBuf,
}

#[cfg(unix)]
impl ProxyServer {
    /// Stop serving and remove the socket.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Serve `proxy` on a Unix socket at `path` (`sccache_sock`, mode `0600`).
#[cfg(unix)]
pub fn serve_unix(proxy: Arc<SccacheProxy>, path: &Path) -> Result<ProxyServer> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = Arc::clone(&stop);
    let join = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let p = Arc::clone(&proxy);
                    std::thread::spawn(move || {
                        let _ = p.handle_stream(s);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok(ProxyServer {
        stop,
        join: Some(join),
        path: path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn acl(n: u8) -> ObjectId {
        ObjectId::hash_bytes(&[n])
    }

    fn proxy(
        td: &Path,
        shared: &Arc<MemorySharedSccache>,
        caps: &[MachineCapability],
        ctx: BuildContext,
        domain: ObjectId,
    ) -> SccacheProxy {
        SccacheProxy::new(td.join("scratch/sccache"), Arc::clone(shared) as Arc<dyn SharedSccache>, caps.iter().copied(), domain, ctx).unwrap()
    }

    #[test]
    fn agent_writes_stay_local_and_never_reach_the_brain() {
        let td = tempfile::tempdir().unwrap();
        let shared = Arc::new(MemorySharedSccache::new());
        // Even an agent on a sign_results machine, building a change (not main), stays local.
        let p = proxy(
            td.path(),
            &shared,
            &[MachineCapability::Host, MachineCapability::SignResults],
            BuildContext::AGENT,
            acl(1),
        );
        assert_eq!(p.put(KEY, b"object file").unwrap(), PutOutcome::LocalOnly(SharedDenial::NotMainBuild));
        assert_eq!(shared.write_count(), 0);
        assert!(p.local_bytes() >= 11);
        assert_eq!(p.get(KEY).unwrap().unwrap(), (b"object file".to_vec(), HitSource::Local));
        assert!(p.put_shared_strict(KEY, b"x").is_err());
        assert_eq!(shared.write_count(), 0);

        // An agent host without sign_results, even claiming main, stays local.
        let p2 = proxy(
            &td.path().join("h2"),
            &shared,
            &[MachineCapability::Host],
            BuildContext { is_main_build: true, provenance: SandboxProvenance::LocalSandbox },
            acl(1),
        );
        assert_eq!(
            p2.put(KEY, b"b").unwrap(),
            PutOutcome::LocalOnly(SharedDenial::NoSignResultsCapability)
        );
        assert_eq!(shared.write_count(), 0);
    }

    #[test]
    fn only_sign_results_main_builds_in_single_use_sandboxes_fill_the_shared_cache() {
        let td = tempfile::tempdir().unwrap();
        let shared = Arc::new(MemorySharedSccache::new());
        let caps = [MachineCapability::Host, MachineCapability::SignResults];

        // Persistent shared VM: refused.
        let pv = proxy(&td.path().join("a"), &shared, &caps, BuildContext { is_main_build: true, provenance: SandboxProvenance::PersistentVm }, acl(1));
        assert_eq!(pv.put(KEY, b"1").unwrap(), PutOutcome::LocalOnly(SharedDenial::NotSingleUseSandbox));
        // User's laptop: refused.
        let lap = proxy(&td.path().join("b"), &shared, &caps, BuildContext { is_main_build: true, provenance: SandboxProvenance::UserWorkstation }, acl(1));
        assert!(matches!(lap.put(KEY, b"1").unwrap(), PutOutcome::LocalOnly(_)));
        assert_eq!(shared.write_count(), 0);

        // The legitimate writer.
        for prov in [SandboxProvenance::LocalSandbox, SandboxProvenance::EphemeralVm] {
            let w = proxy(&td.path().join(format!("w{prov:?}")), &shared, &caps, BuildContext { is_main_build: true, provenance: prov }, acl(1));
            assert_eq!(w.put(KEY, b"main object").unwrap(), PutOutcome::LocalAndShared);
        }
        assert_eq!(shared.write_count(), 2);
    }

    #[test]
    fn shared_reads_are_acl_domain_scoped_and_filled_locally() {
        let td = tempfile::tempdir().unwrap();
        let shared = Arc::new(MemorySharedSccache::new());
        shared.seed(acl(1), KEY, b"from main, domain 1");
        let in_domain = proxy(&td.path().join("x"), &shared, &[MachineCapability::Host], BuildContext::AGENT, acl(1));
        let other = proxy(&td.path().join("y"), &shared, &[MachineCapability::Host], BuildContext::AGENT, acl(2));
        assert_eq!(
            in_domain.get(KEY).unwrap().unwrap(),
            (b"from main, domain 1".to_vec(), HitSource::Shared)
        );
        // second time: served locally
        assert_eq!(in_domain.get(KEY).unwrap().unwrap().1, HitSource::Local);
        // a caller in another ACL domain never sees it
        assert!(other.get(KEY).unwrap().is_none());
        // reload of acls.toml moves the domain
        in_domain.set_acl_domain_hash(acl(9));
        let k2 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert!(in_domain.get(k2).unwrap().is_none());
        // invalid keys cannot traverse
        assert!(in_domain.get("../../etc/passwd").is_err());
        assert!(in_domain.put("../x", b"x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_protocol_roundtrip() {
        use std::os::unix::net::UnixStream;
        let td = tempfile::tempdir().unwrap();
        let shared = Arc::new(MemorySharedSccache::new());
        let p = Arc::new(proxy(td.path(), &shared, &[MachineCapability::Host], BuildContext::AGENT, acl(1)));
        let sock = td.path().join("s.sock");
        let srv = serve_unix(Arc::clone(&p), &sock).unwrap();

        let mut s = UnixStream::connect(&sock).unwrap();
        s.write_all(format!("PUT {KEY} 5\nhello").as_bytes()).unwrap();
        let mut out = String::new();
        BufReader::new(&s).read_line(&mut out).unwrap();
        assert_eq!(out.trim(), "OK local");

        let mut s = UnixStream::connect(&sock).unwrap();
        s.write_all(format!("GET {KEY}\n").as_bytes()).unwrap();
        let mut br = BufReader::new(&s);
        let mut hdr = String::new();
        br.read_line(&mut hdr).unwrap();
        assert_eq!(hdr.trim(), "HIT 5");
        let mut body = [0u8; 5];
        br.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"hello");

        let mut s = UnixStream::connect(&sock).unwrap();
        s.write_all(b"GET 00000000deadbeef\n").unwrap();
        let mut out = String::new();
        BufReader::new(&s).read_line(&mut out).unwrap();
        assert_eq!(out.trim(), "MISS");
        assert_eq!(shared.write_count(), 0);
        srv.stop();
    }
}
