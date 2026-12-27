//! The machine object cache: two tiers (`hot` / `cold`, LRU within `cache_max_bytes`),
//! `bao-tree` (`chunk_log = 6`) verified ingest, and the `purge_epoch` / `epoch_tomb` scrubber
//! (§5.3, §15, G7).
//!
//! Two classes of entries live in the cache, both keyed by `blake3:` [`ObjectId`]:
//!
//! * **objects** — the canonical CBOR bytes of a Wot object; their id *is* the BLAKE3 root, so
//!   they are verified with `bao-tree` proofs on the way in (streamed, chunk by chunk, or in
//!   one piece);
//! * **content** — the raw bytes of a `Blob` (derived from the object, reassembling FastCDC
//!   chunks when needed). Content files are what `clonefile`/reflink clones into workspaces.
//!
//! ## Purge handshake
//!
//! `machine_hello {purge_epoch}` returns the tombs this machine missed. [`ObjectCache::apply_epoch_tombs`]
//! then physically deletes the purged blobs and `scrubbed_chunks` from both tiers and the staging
//! directory, and replaces them with the `[PURGED]` stub in **every registered materialized
//! workspace** (plain checkouts, CoW checkouts, overlay bases and uppers, guest `ext4` layers),
//! finding copies both by manifest path and by content fingerprint (so a renamed or moved copy
//! in an overlay upper is found too). Until the handshake runs, a *disconnected* machine keeps
//! reading its local copies (§5.3); after it, reads return [`CacheMountError::Purged`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use wot_model::{BlobObject, ChunkObject, WotObject};
use wot_proto::bao::create_pre_order_outboard;
use wot_proto::{BaoChunkPacket, BaoStreamVerifier, ObjectId};

use crate::staging::{FsyncMode, StagedFile, StagingArea, atomic_move_file, sync_dir};
use crate::{CacheMountError, Result};

static PURGE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The stub left in a workspace file whose content was purged.
pub const PURGED_STUB: &[u8] = b"[PURGED]\n";

/// Cache tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Recently used entries.
    Hot,
    /// Entries demoted by LRU pressure; evicted first.
    Cold,
}

impl Tier {
    fn dir(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Cold => "cold",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Class {
    Object,
    Content,
}

impl Class {
    fn dir(self) -> &'static str {
        match self {
            Self::Object => "obj",
            Self::Content => "content",
        }
    }
}

/// Cache configuration (`cache_dir`, `staging_dir`, `cache_max_bytes` in `config/node.toml`).
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Cache root (`cache_dir`).
    pub root: PathBuf,
    /// Staging directory (`staging_dir`).
    pub staging_dir: PathBuf,
    /// Total budget across both tiers.
    pub cache_max_bytes: u64,
    /// Hot-tier budget (the remainder of the budget is cold headroom).
    pub hot_max_bytes: u64,
    /// Flush mode for staged cache files (defaults to `FsyncMode::Fsync`).
    pub fsync_mode: FsyncMode,
}

impl CacheConfig {
    /// New config with the hot tier set to a quarter of `cache_max_bytes`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, staging_dir: impl Into<PathBuf>, cache_max_bytes: u64) -> Self {
        Self {
            root: root.into(),
            staging_dir: staging_dir.into(),
            cache_max_bytes,
            hot_max_bytes: cache_max_bytes / 4,
            fsync_mode: FsyncMode::Fsync,
        }
    }

    /// Override the hot-tier budget.
    #[must_use]
    pub fn with_hot_max_bytes(mut self, hot: u64) -> Self {
        self.hot_max_bytes = hot;
        self
    }

    /// Override the fsync mode used when staging cache objects.
    #[must_use]
    pub fn with_fsync_mode(mut self, mode: FsyncMode) -> Self {
        self.fsync_mode = mode;
        self
    }
}

/// Occupancy snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    /// Bytes in the hot tier.
    pub hot_bytes: u64,
    /// Bytes in the cold tier.
    pub cold_bytes: u64,
    /// Entries in the hot tier.
    pub hot_entries: usize,
    /// Entries in the cold tier.
    pub cold_entries: usize,
    /// `cache_max_bytes`.
    pub max_bytes: u64,
    /// This machine's `local_purge_epoch`.
    pub local_purge_epoch: u64,
}

impl CacheStats {
    /// Total bytes cached (`cache_bytes` in `disk_stat`).
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.hot_bytes + self.cold_bytes
    }
}

/// One `epoch_tomb` as delivered by `machine_hello` / `sync_pull`:
/// `{epoch, blob_id, scrubbed_chunks[]}` (§21.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochTomb {
    /// The purge epoch this tomb was written at.
    pub epoch: u64,
    /// The purged blob.
    pub blob_id: ObjectId,
    /// FastCDC chunks no other blob references (physically removed on the brain).
    #[serde(default)]
    pub scrubbed_chunks: Vec<ObjectId>,
}

impl From<&wot_store::PurgeTomb> for EpochTomb {
    fn from(t: &wot_store::PurgeTomb) -> Self {
        Self {
            epoch: t.epoch,
            blob_id: t.blob_id,
            scrubbed_chunks: t.scrubbed_chunks.clone(),
        }
    }
}

/// What this machine remembers about a purged id so copies can still be found later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeRecord {
    /// Purged blob or chunk id.
    pub id: ObjectId,
    /// Epoch of the tomb.
    pub epoch: u64,
    /// Size of the blob's raw content (if it was known locally), for fingerprint scans.
    #[serde(default)]
    pub content_size: Option<u64>,
    /// BLAKE3 of the blob's raw content (if it was known locally).
    #[serde(default)]
    pub content_hash: Option<ObjectId>,
}

/// What kind of materialized tree is registered for scrubbing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    /// A plain-copy or reflink/`clonefile` checkout.
    Checkout,
    /// The frozen read-only lower tree of an agent overlay.
    OverlayBase,
    /// The writable upper folder of an agent overlay.
    OverlayUpper,
    /// A Tier-2 guest's writable `ext4`/`tmpfs` layer (host-visible root or offline mount).
    GuestExt4,
    /// A `scratch/` folder.
    Scratch,
}

/// A materialized tree the scrubber must reach on a purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredWorkspace {
    /// Workspace id.
    pub ws_id: String,
    /// What kind of tree this is.
    pub kind: WorkspaceKind,
    /// Root directory on the host.
    pub root: PathBuf,
    /// Repository path -> blob id the file was materialized from.
    #[serde(default)]
    pub manifest: BTreeMap<String, ObjectId>,
}

/// What a purge scrub did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// `local_purge_epoch` after the scrub.
    pub new_epoch: u64,
    /// Ids newly marked purged (blobs and chunks).
    pub purged_ids: Vec<ObjectId>,
    /// Cache files (objects, content, outboards) physically deleted.
    pub cache_files_deleted: usize,
    /// Staging files deleted.
    pub staging_files_deleted: usize,
    /// Workspace files replaced by the `[PURGED]` stub: `(ws_id, relative path)`.
    pub workspace_files_stubbed: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct Entry {
    size: u64,
    bao_len: u64,
    tier: Tier,
    last_used: u64,
}

impl Entry {
    fn total(&self) -> u64 {
        self.size + self.bao_len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ContentFingerprint {
    content_size: u64,
    content_hash: ObjectId,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct StateFile {
    local_purge_epoch: u64,
    #[serde(default)]
    purged: Vec<PurgeRecord>,
    #[serde(default)]
    workspaces: Vec<RegisteredWorkspace>,
    #[serde(default)]
    fingerprints: Vec<(ObjectId, ContentFingerprint)>,
}

#[derive(Debug)]
struct State {
    cfg: CacheConfig,
    entries: HashMap<(Class, ObjectId), Entry>,
    tick: u64,
    hot_bytes: u64,
    cold_bytes: u64,
    local_purge_epoch: u64,
    purged: BTreeMap<ObjectId, PurgeRecord>,
    workspaces: BTreeMap<String, RegisteredWorkspace>,
    fingerprints: BTreeMap<ObjectId, ContentFingerprint>,
    fingerprints_dirty: AtomicBool,
}

/// The two-tier object cache.
#[derive(Debug)]
pub struct ObjectCache {
    state: Mutex<State>,
    staging: StagingArea,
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

fn remove_cached(path: &Path) -> std::io::Result<bool> {
    #[cfg(windows)]
    clear_readonly_if_exists(path);
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn bao_sibling(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".bao");
    PathBuf::from(s)
}

fn set_readonly(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut p = meta.permissions();
        p.set_readonly(true);
        let _ = fs::set_permissions(path, p);
    }
}

impl State {
    fn path(&self, tier: Tier, class: Class, id: &ObjectId) -> PathBuf {
        let hex = id.to_hex();
        self.cfg
            .root
            .join(tier.dir())
            .join(class.dir())
            .join(&hex[..2])
            .join(hex)
    }

    fn state_path(&self) -> PathBuf {
        self.cfg.root.join("purge_state.json")
    }

    fn ws_registry_dir(&self) -> PathBuf {
        self.cfg.root.join("ws_registry")
    }

    fn ws_registry_path(&self, ws_id: &str) -> PathBuf {
        let safe: String = ws_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.ws_registry_dir().join(format!("{safe}.json"))
    }

    fn persist_workspace(&self, ws: &RegisteredWorkspace) -> Result<()> {
        let dir = self.ws_registry_dir();
        fs::create_dir_all(&dir)?;
        let dst = self.ws_registry_path(&ws.ws_id);
        let tmp = dst.with_extension("json.tmp");
        let bytes = serde_json::to_vec(ws).map_err(|e| CacheMountError::State(e.to_string()))?;
        fs::write(&tmp, bytes)?;
        #[cfg(windows)]
        clear_readonly_if_exists(&dst);
        fs::rename(&tmp, &dst)?;
        Ok(())
    }

    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn account(&mut self, tier: Tier, delta: i128) {
        let slot = match tier {
            Tier::Hot => &mut self.hot_bytes,
            Tier::Cold => &mut self.cold_bytes,
        };
        *slot = u64::try_from((i128::from(*slot) + delta).max(0)).unwrap_or(0);
    }

    fn persist(&self) -> Result<()> {
        let file = StateFile {
            local_purge_epoch: self.local_purge_epoch,
            purged: self.purged.values().cloned().collect(),
            workspaces: self.workspaces.values().cloned().collect(),
            fingerprints: self
                .fingerprints
                .iter()
                .map(|(&id, &fp)| (id, fp))
                .collect(),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| CacheMountError::State(e.to_string()))?;
        let dst = self.state_path();
        let tmp = dst.with_extension("json.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        #[cfg(windows)]
        clear_readonly_if_exists(&dst);
        fs::rename(&tmp, &dst)?;
        sync_dir(&self.cfg.root)?;
        self.fingerprints_dirty.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn move_tier(&mut self, key: (Class, ObjectId), to: Tier) -> Result<()> {
        let Some(e) = self.entries.get(&key).cloned() else {
            return Ok(());
        };
        if e.tier == to {
            return Ok(());
        }
        let src = self.path(e.tier, key.0, &key.1);
        let dst = self.path(to, key.0, &key.1);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        move_file(&src, &dst, self.cfg.fsync_mode)?;
        if e.bao_len > 0 {
            move_file(&bao_sibling(&src), &bao_sibling(&dst), self.cfg.fsync_mode)?;
        }
        self.account(e.tier, -i128::from(e.total()));
        self.account(to, i128::from(e.total()));
        if let Some(en) = self.entries.get_mut(&key) {
            en.tier = to;
        }
        Ok(())
    }

    fn delete_entry(&mut self, key: (Class, ObjectId)) -> Result<usize> {
        let Some(e) = self.entries.remove(&key) else {
            return Ok(0);
        };
        let p = self.path(e.tier, key.0, &key.1);
        let mut n = 0;
        if remove_cached(&p)? {
            n += 1;
        }
        if remove_cached(&bao_sibling(&p))? {
            n += 1;
        }
        self.account(e.tier, -i128::from(e.total()));
        Ok(n)
    }

    fn record_fingerprint(&mut self, id: ObjectId, data: &[u8]) {
        if self.purged.contains_key(&id) || self.fingerprints.contains_key(&id) {
            return;
        }
        self.fingerprints.insert(
            id,
            ContentFingerprint {
                content_size: data.len() as u64,
                content_hash: ObjectId::hash_bytes(data),
            },
        );
        self.fingerprints_dirty.store(true, Ordering::Relaxed);
    }

    /// Snapshot content fingerprint for `id` before eviction so a later `epoch_tomb` can
    /// still scrub workspace copies even after cache eviction and restart.
    fn capture_fingerprint_for_eviction(&mut self, id: &ObjectId) {
        if self.purged.contains_key(id) || self.fingerprints.contains_key(id) {
            return;
        }
        if let Some(data) = self.derive_content_for_fingerprint(id) {
            self.record_fingerprint(*id, &data);
        }
    }

    fn evict_entry(&mut self, key: (Class, ObjectId)) -> Result<usize> {
        self.capture_fingerprint_for_eviction(&key.1);
        self.delete_entry(key)
    }

    /// Touch an entry (LRU) and promote it to the hot tier.
    fn touch(&mut self, key: (Class, ObjectId)) -> Result<bool> {
        if !self.entries.contains_key(&key) {
            return Ok(false);
        }
        let t = self.next_tick();
        if let Some(e) = self.entries.get_mut(&key) {
            e.last_used = t;
        }
        self.move_tier(key, Tier::Hot)?;
        self.enforce_budget(Some(key))?;
        Ok(true)
    }

    fn lru(&self, tier: Tier, skip: Option<(Class, ObjectId)>) -> Option<(Class, ObjectId)> {
        self.entries
            .iter()
            .filter(|(k, e)| e.tier == tier && Some(**k) != skip)
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| *k)
    }

    /// Demote hot overflow into cold, then evict LRU (cold first) until within budget.
    /// `keep` is the entry just inserted/touched; it is never chosen as a victim.
    fn enforce_budget(&mut self, keep: Option<(Class, ObjectId)>) -> Result<()> {
        while self.hot_bytes > self.cfg.hot_max_bytes {
            let Some(k) = self.lru(Tier::Hot, keep) else { break };
            self.move_tier(k, Tier::Cold)?;
        }
        let mut evicted_any = false;
        while self.hot_bytes + self.cold_bytes > self.cfg.cache_max_bytes {
            let victim = self
                .lru(Tier::Cold, keep)
                .or_else(|| self.lru(Tier::Hot, keep));
            let Some(k) = victim else { break };
            self.evict_entry(k)?;
            evicted_any = true;
        }
        if evicted_any && self.fingerprints_dirty.load(Ordering::Relaxed) {
            self.persist()?;
        }
        Ok(())
    }

    fn insert_entry(&mut self, key: (Class, ObjectId), size: u64, bao_len: u64) {
        let t = self.next_tick();
        if let Some(old) = self.entries.insert(
            key,
            Entry {
                size,
                bao_len,
                tier: Tier::Hot,
                last_used: t,
            },
        ) {
            self.account(old.tier, -i128::from(old.total()));
        }
        self.account(Tier::Hot, i128::from(size + bao_len));
    }

    fn check_not_purged(&self, id: &ObjectId) -> Result<()> {
        if self.purged.contains_key(id) {
            Err(CacheMountError::Purged(*id))
        } else {
            Ok(())
        }
    }

    fn read_object(&mut self, id: &ObjectId) -> Result<Vec<u8>> {
        self.check_not_purged(id)?;
        let key = (Class::Object, *id);
        if !self.touch(key)? {
            return Err(CacheMountError::NotFound(*id));
        }
        let e = self.entries.get(&key).ok_or(CacheMountError::NotFound(*id))?;
        let p = self.path(e.tier, Class::Object, id);
        Ok(fs::read(p)?)
    }

    fn derive_content(&mut self, blob_id: &ObjectId) -> Result<Vec<u8>> {
        let raw = self.read_object(blob_id)?;
        let obj = WotObject::from_cbor_bytes(&raw).map_err(|e| CacheMountError::Object(e.to_string()))?;
        match obj {
            WotObject::Blob(BlobObject::Inline(data)) => Ok(data),
            WotObject::Blob(BlobObject::Chunked { total_size, chunks }) => {
                let mut out = Vec::with_capacity(usize::try_from(total_size).unwrap_or(0));
                for c in chunks {
                    let cb = self.read_object(&c.chunk_id)?;
                    let WotObject::Chunk(ChunkObject { data }) = WotObject::from_cbor_bytes(&cb)
                        .map_err(|e| CacheMountError::Object(e.to_string()))?
                    else {
                        return Err(CacheMountError::Object(format!(
                            "{} is not a chunk object",
                            c.chunk_id
                        )));
                    };
                    if data.len() as u64 != c.chunk_len {
                        return Err(CacheMountError::Object(format!(
                            "chunk {} length mismatch",
                            c.chunk_id
                        )));
                    }
                    out.extend_from_slice(&data);
                }
                if out.len() as u64 != total_size {
                    return Err(CacheMountError::Object(format!(
                        "blob {blob_id} reassembled to {} bytes, expected {total_size}",
                        out.len()
                    )));
                }
                Ok(out)
            }
            _ => Err(CacheMountError::Object(format!("{blob_id} is not a blob object"))),
        }
    }
}

fn move_file(src: &Path, dst: &Path, fsync_mode: FsyncMode) -> Result<()> {
    #[cfg(windows)]
    {
        clear_readonly_if_exists(src);
        clear_readonly_if_exists(dst);
    }
    atomic_move_file(src, dst, fsync_mode)?;
    set_readonly(dst);
    Ok(())
}

impl ObjectCache {
    /// Open (or create) a cache, rescan both tiers, load persisted purge state and clean
    /// leftover staging files.
    pub fn open(cfg: CacheConfig) -> Result<Self> {
        for t in [Tier::Hot, Tier::Cold] {
            for c in [Class::Object, Class::Content] {
                fs::create_dir_all(cfg.root.join(t.dir()).join(c.dir()))?;
            }
        }
        let staging = StagingArea::open(&cfg.staging_dir)?.with_fsync_mode(cfg.fsync_mode);
        staging.recover()?;

        let mut st = State {
            cfg,
            entries: HashMap::new(),
            tick: 0,
            hot_bytes: 0,
            cold_bytes: 0,
            local_purge_epoch: 0,
            purged: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            fingerprints: BTreeMap::new(),
            fingerprints_dirty: AtomicBool::new(false),
        };
        if let Ok(bytes) = fs::read(st.state_path()) {
            let f: StateFile = serde_json::from_slice(&bytes)
                .map_err(|e| CacheMountError::State(format!("purge_state.json: {e}")))?;
            st.local_purge_epoch = f.local_purge_epoch;
            for r in f.purged {
                st.purged.insert(r.id, r);
            }
            for w in f.workspaces {
                st.workspaces.insert(w.ws_id.clone(), w);
            }
            for (id, fp) in f.fingerprints {
                if !st.purged.contains_key(&id) {
                    st.fingerprints.insert(id, fp);
                }
            }
        }
        if let Ok(rd) = fs::read_dir(st.ws_registry_dir()) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(bytes) = fs::read(&p)
                    && let Ok(w) = serde_json::from_slice::<RegisteredWorkspace>(&bytes)
                {
                    st.workspaces.insert(w.ws_id.clone(), w);
                }
            }
        }
        // Rescan, oldest mtime first (Cold before Hot on equal mtime) so LRU order survives
        // a restart and duplicate cross-tier copies resolve cleanly without leaking bytes.
        let mut found: Vec<(std::time::SystemTime, Tier, Class, ObjectId, u64, u64, PathBuf)> =
            Vec::new();
        for tier in [Tier::Hot, Tier::Cold] {
            for class in [Class::Object, Class::Content] {
                let base = st.cfg.root.join(tier.dir()).join(class.dir());
                for e in walkdir::WalkDir::new(&base)
                    .min_depth(2)
                    .max_depth(2)
                    .into_iter()
                    .flatten()
                {
                    let p = e.path();
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.ends_with(".bao") {
                        continue;
                    }
                    if name.contains(".part.") || name.ends_with(".part") || name.ends_with(".tmp")
                    {
                        let _ = remove_cached(p);
                        continue;
                    }
                    let Ok(id) = ObjectId::from_hex(name) else { continue };
                    let Ok(meta) = fs::symlink_metadata(p) else { continue };
                    let bao_len = fs::metadata(bao_sibling(p)).map_or(0, |m| m.len());
                    found.push((
                        meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                        tier,
                        class,
                        id,
                        meta.len(),
                        bao_len,
                        p.to_path_buf(),
                    ));
                }
            }
        }
        found.sort_by_key(|f| {
            let tier_rank = match f.1 {
                Tier::Cold => 0u8,
                Tier::Hot => 1u8,
            };
            (f.0, tier_rank)
        });
        for (_, tier, class, id, size, bao_len, path) in found {
            if st.purged.contains_key(&id) {
                // A purged id must never survive a restart (crash between tomb and delete).
                let _ = remove_cached(&path);
                let _ = remove_cached(&bao_sibling(&path));
                continue;
            }
            if let Some(prev) = st.entries.get(&(class, id)).cloned() {
                // Eliminate cross-tier duplicate cleanly: keep the later/hotter winner, deduct
                // the loser from accounting, and physically remove the losing tier files.
                if prev.tier == Tier::Hot && tier == Tier::Cold {
                    let _ = remove_cached(&path);
                    let _ = remove_cached(&bao_sibling(&path));
                    continue;
                }
                let prev_path = st.path(prev.tier, class, &id);
                let _ = remove_cached(&prev_path);
                let _ = remove_cached(&bao_sibling(&prev_path));
                st.account(prev.tier, -i128::from(prev.total()));
            }
            let t = st.next_tick();
            st.entries.insert(
                (class, id),
                Entry {
                    size,
                    bao_len,
                    tier,
                    last_used: t,
                },
            );
            st.account(tier, i128::from(size + bao_len));
        }
        let cache = Self {
            state: Mutex::new(st),
            staging,
        };
        {
            let mut g = cache.lock();
            g.enforce_budget(None)?;
        }
        Ok(cache)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("cache lock poisoned")
    }

    /// The staging area (shared with snapshot staging in `wot-node`).
    #[must_use]
    pub fn staging(&self) -> &StagingArea {
        &self.staging
    }

    // ── ingest ──────────────────────────────────────────────────────────────

    /// Ingest a complete object, verifying it against `expected` (BLAKE3 root, `bao-tree`
    /// `chunk_log = 6`) before it becomes visible. The outboard is kept for objects above 64 KiB.
    pub fn ingest_object(&self, expected: ObjectId, bytes: &[u8]) -> Result<()> {
        {
            self.lock().check_not_purged(&expected)?;
        }
        let (actual, outboard) = create_pre_order_outboard(bytes);
        if actual != expected {
            return Err(CacheMountError::DigestMismatch { expected, actual });
        }
        self.commit_object(expected, bytes.len() as u64, StagedSource::Bytes(bytes), &outboard.data)
    }

    /// Start a streaming, chunk-by-chunk verified ingest of `total_size` bytes.
    pub fn begin_ingest(&self, expected: ObjectId, total_size: u64) -> Result<IngestSession<'_>> {
        self.lock().check_not_purged(&expected)?;
        let staged = self.staging.create(&expected.to_hex())?;
        Ok(IngestSession {
            cache: self,
            expected,
            total_size,
            verifier: BaoStreamVerifier::new(expected, total_size),
            staged,
        })
    }

    fn commit_object(
        &self,
        id: ObjectId,
        size: u64,
        src: StagedSource<'_>,
        outboard: &[u8],
    ) -> Result<()> {
        let key = (Class::Object, id);
        let staged = match src {
            StagedSource::Bytes(b) => self.staging.stage_bytes(&id.to_hex(), b)?,
            StagedSource::Staged(s) => s,
        };
        let mut g = self.lock();
        // Re-check under the lock: a purge may have raced the verification.
        if let Err(e) = g.check_not_purged(&id) {
            staged.abort();
            return Err(e);
        }
        let dst = g.path(Tier::Hot, Class::Object, &id);
        if g.entries.contains_key(&key) {
            staged.abort();
            g.touch(key)?;
            return Ok(());
        }
        if !outboard.is_empty() {
            let ob = self.staging.stage_bytes(&format!("{}-bao", id.to_hex()), outboard)?;
            ob.commit(&bao_sibling(&dst))?;
            set_readonly(&bao_sibling(&dst));
        }
        staged.commit(&dst)?;
        set_readonly(&dst);
        g.insert_entry(key, size, outboard.len() as u64);
        g.enforce_budget(Some(key))?;
        Ok(())
    }

    /// Ingest raw file content as a Wot `Blob` (inline, or FastCDC-chunked above 4 MiB):
    /// stores the blob and chunk objects **and** the content file. Returns the blob id.
    pub fn ingest_content(&self, data: &[u8]) -> Result<ObjectId> {
        let chunked = wot_model::chunk_blob_bytes(data).map_err(|e| CacheMountError::Object(e.to_string()))?;
        for c in &chunked.chunks {
            let bytes = WotObject::Chunk(c.clone())
                .to_cbor_bytes()
                .map_err(|e| CacheMountError::Object(e.to_string()))?;
            self.ingest_object(ObjectId::hash_bytes(&bytes), &bytes)?;
        }
        let blob = WotObject::Blob(chunked.blob);
        let bytes = blob.to_cbor_bytes().map_err(|e| CacheMountError::Object(e.to_string()))?;
        let id = ObjectId::hash_bytes(&bytes);
        self.ingest_object(id, &bytes)?;
        self.store_content(id, data)?;
        Ok(id)
    }

    fn store_content(&self, id: ObjectId, data: &[u8]) -> Result<PathBuf> {
        let key = (Class::Content, id);
        let mut g = self.lock();
        g.check_not_purged(&id)?;
        let dst = g.path(Tier::Hot, Class::Content, &id);
        if g.entries.contains_key(&key) {
            g.touch(key)?;
            let tier = g.entries[&key].tier;
            return Ok(g.path(tier, Class::Content, &id));
        }
        self.staging.stage_bytes(&id.to_hex(), data)?.commit(&dst)?;
        set_readonly(&dst);
        g.record_fingerprint(id, data);
        g.insert_entry(key, data.len() as u64, 0);
        g.enforce_budget(Some(key))?;
        let tier = g.entries.get(&key).map_or(Tier::Hot, |e| e.tier);
        Ok(g.path(tier, Class::Content, &id))
    }

    // ── reads ───────────────────────────────────────────────────────────────

    /// Whether a (non-purged) object is cached.
    #[must_use]
    pub fn contains_object(&self, id: &ObjectId) -> bool {
        let g = self.lock();
        !g.purged.contains_key(id) && g.entries.contains_key(&(Class::Object, *id))
    }

    /// Read an object's canonical bytes. Works while disconnected; fails with
    /// [`CacheMountError::Purged`] once the purge handshake has scrubbed the id.
    pub fn read_object(&self, id: &ObjectId) -> Result<Vec<u8>> {
        self.lock().read_object(id)
    }

    /// The stored pre-order `bao` outboard of an object (`None` for objects `<= 64 KiB`).
    pub fn read_outboard(&self, id: &ObjectId) -> Result<Option<Vec<u8>>> {
        let g = self.lock();
        g.check_not_purged(id)?;
        let e = g
            .entries
            .get(&(Class::Object, *id))
            .ok_or(CacheMountError::NotFound(*id))?;
        if e.bao_len == 0 {
            return Ok(None);
        }
        Ok(Some(fs::read(bao_sibling(&g.path(e.tier, Class::Object, id)))?))
    }

    /// Path of the raw content file of blob `blob_id`, deriving it from the cached blob (and
    /// chunk) objects when needed. This is the file `clonefile`/reflink clones from.
    pub fn content_path(&self, blob_id: &ObjectId) -> Result<PathBuf> {
        {
            let mut g = self.lock();
            g.check_not_purged(blob_id)?;
            let key = (Class::Content, *blob_id);
            if g.touch(key)? {
                let tier = g.entries[&key].tier;
                return Ok(g.path(tier, Class::Content, blob_id));
            }
        }
        let data = {
            let mut g = self.lock();
            g.derive_content(blob_id)?
        };
        self.store_content(*blob_id, &data)
    }

    /// Read raw content of blob `blob_id`.
    pub fn read_content(&self, blob_id: &ObjectId) -> Result<Vec<u8>> {
        let p = self.content_path(blob_id)?;
        Ok(fs::read(p)?)
    }

    /// The tier an object currently lives in.
    #[must_use]
    pub fn tier_of(&self, id: &ObjectId) -> Option<Tier> {
        self.lock().entries.get(&(Class::Object, *id)).map(|e| e.tier)
    }

    /// Occupancy snapshot.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let g = self.lock();
        let hot_entries = g.entries.values().filter(|e| e.tier == Tier::Hot).count();
        CacheStats {
            hot_bytes: g.hot_bytes,
            cold_bytes: g.cold_bytes,
            hot_entries,
            cold_entries: g.entries.len() - hot_entries,
            max_bytes: g.cfg.cache_max_bytes,
            local_purge_epoch: g.local_purge_epoch,
        }
    }

    /// Free at least `bytes_to_free` bytes (cold tier first, LRU order); returns bytes freed.
    /// Backs `evict_cache {machine, target_bytes}` during build-node cache management.
    pub fn evict_bytes(&self, bytes_to_free: u64) -> Result<u64> {
        let mut g = self.lock();
        let mut freed = 0u64;
        let mut evicted_any = false;
        while freed < bytes_to_free {
            let victim = g.lru(Tier::Cold, None).or_else(|| g.lru(Tier::Hot, None));
            let Some(k) = victim else { break };
            let sz = g.entries.get(&k).map_or(0, Entry::total);
            g.evict_entry(k)?;
            evicted_any = true;
            freed += sz;
        }
        if evicted_any && g.fingerprints_dirty.load(Ordering::Relaxed) {
            g.persist()?;
        }
        Ok(freed)
    }

    // ── purge epoch ─────────────────────────────────────────────────────────

    /// This machine's `local_purge_epoch` (sent in `machine_hello`).
    #[must_use]
    pub fn local_purge_epoch(&self) -> u64 {
        self.lock().local_purge_epoch
    }

    /// Whether `id` has been scrubbed on this machine.
    #[must_use]
    pub fn is_purged(&self, id: &ObjectId) -> bool {
        self.lock().purged.contains_key(id)
    }

    /// Gate for anything that talks to the brain after reconnecting: a machine whose
    /// `local_purge_epoch` is behind the brain's must scrub before it may sync or read remotely.
    pub fn check_remote_allowed(&self, brain_purge_epoch: u64) -> Result<()> {
        let local = self.local_purge_epoch();
        if local < brain_purge_epoch {
            Err(CacheMountError::PurgeSyncRequired {
                local,
                brain: brain_purge_epoch,
            })
        } else {
            Ok(())
        }
    }

    /// Apply the tombs returned by `machine_hello` / `sync_pull`, scrubbing everything:
    /// both cache tiers (objects, content, outboards), the staging directory, and all
    /// registered workspaces (stubbing files with `[PURGED]`). Idempotent; tombs at or below
    /// the local epoch are ignored. Advances `local_purge_epoch` to
    /// `max(local, brain_purge_epoch, tomb epochs)` **strictly after** workspace scrubs succeed.
    pub fn apply_epoch_tombs(&self, brain_purge_epoch: u64, tombs: &[EpochTomb]) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        let mut sorted: Vec<&EpochTomb> = tombs.iter().collect();
        sorted.sort_by_key(|t| t.epoch);

        let (target_epoch, pending_records) = {
            let mut g = self.lock();
            let prev = g.local_purge_epoch;
            let mut target = prev.max(brain_purge_epoch);
            for t in &sorted {
                target = target.max(t.epoch);
            }

            // Re-include any already-recorded purged items above `prev` (for example from a
            // previously interrupted or failed workspace scrub) so retries finish the scrub
            // before advancing `local_purge_epoch`.
            let mut pending_by_id: BTreeMap<ObjectId, PurgeRecord> = g
                .purged
                .values()
                .filter(|r| r.epoch > prev)
                .map(|r| (r.id, r.clone()))
                .collect();

            let mut tomb_ids_to_delete: Vec<ObjectId> = Vec::new();
            for t in sorted.into_iter().filter(|t| t.epoch > prev) {
                let mut ids = vec![t.blob_id];
                ids.extend(t.scrubbed_chunks.iter().copied());
                for id in ids {
                    tomb_ids_to_delete.push(id);
                    if let Some(existing) = g.purged.get(&id) {
                        pending_by_id.entry(id).or_insert_with(|| existing.clone());
                        continue;
                    }
                    // Capture fingerprint from live content/blob OR persisted pre-eviction record.
                    let fp = g
                        .derive_content_for_fingerprint(&id)
                        .map(|data| ContentFingerprint {
                            content_size: data.len() as u64,
                            content_hash: ObjectId::hash_bytes(&data),
                        })
                        .or_else(|| g.fingerprints.remove(&id));
                    let rec = PurgeRecord {
                        id,
                        epoch: t.epoch,
                        content_size: fp.map(|f| f.content_size),
                        content_hash: fp.map(|f| f.content_hash),
                    };
                    g.purged.insert(id, rec.clone());
                    pending_by_id.insert(id, rec);
                    report.purged_ids.push(id);
                }
            }

            // Persist newly recorded tombs while keeping `local_purge_epoch` at `prev` so an
            // incomplete scrub never falsely marks the machine caught up.
            if !report.purged_ids.is_empty() {
                g.persist()?;
            }

            for id in tomb_ids_to_delete {
                for class in [Class::Object, Class::Content] {
                    report.cache_files_deleted += g.delete_entry((class, id))?;
                    for tier in [Tier::Hot, Tier::Cold] {
                        let p = g.path(tier, class, &id);
                        if remove_cached(&p)? {
                            report.cache_files_deleted += 1;
                        }
                        if remove_cached(&bao_sibling(&p))? {
                            report.cache_files_deleted += 1;
                        }
                    }
                }
                report.staging_files_deleted += self.staging.scrub_prefix(&id.to_hex())?;
            }

            let pending: Vec<PurgeRecord> = pending_by_id.into_values().collect();
            (target, pending)
        };

        if !pending_records.is_empty() {
            report.workspace_files_stubbed = self.scrub_workspaces_for_purge(&pending_records)?;
        }

        {
            let mut g = self.lock();
            let new_epoch = g.local_purge_epoch.max(target_epoch);
            report.new_epoch = new_epoch;
            if new_epoch != g.local_purge_epoch {
                g.local_purge_epoch = new_epoch;
                g.persist()?;
            }
        }
        Ok(report)
    }

    /// Scrub every registered workspace of the purged `records`: files recorded in a
    /// workspace manifest for a purged id, and any file whose size and BLAKE3 match a purged
    /// blob's content fingerprint, are atomically replaced by the [`PURGED_STUB`].
    /// Fails closed if any workspace directory or matching regular file cannot be inspected or
    /// replaced. Returns `(ws_id, relative path)` for every stubbed file.
    pub fn scrub_workspaces_for_purge(&self, records: &[PurgeRecord]) -> Result<Vec<(String, String)>> {
        let workspaces: Vec<RegisteredWorkspace> = self.lock().workspaces.values().cloned().collect();
        let ids: HashSet<ObjectId> = records.iter().map(|r| r.id).collect();
        let prints: Vec<(u64, ObjectId)> = records
            .iter()
            .filter_map(|r| Some((r.content_size?, r.content_hash?)))
            .collect();
        let sizes: HashSet<u64> = prints.iter().map(|p| p.0).collect();
        let hashes: HashSet<ObjectId> = prints.iter().map(|p| p.1).collect();

        let mut out = Vec::new();
        for ws in workspaces {
            let mut stubbed: HashSet<String> = HashSet::new();
            for (rel, blob) in &ws.manifest {
                if ids.contains(blob) && stub_file(&ws.root, rel)? {
                    stubbed.insert(rel.clone());
                }
            }
            if !prints.is_empty() {
                match fs::symlink_metadata(&ws.root) {
                    Ok(meta) if meta.is_dir() => {
                        for res in walkdir::WalkDir::new(&ws.root).follow_links(false) {
                            let e = res.map_err(std::io::Error::from)?;
                            if !e.file_type().is_file() {
                                continue;
                            }
                            let meta = match fs::symlink_metadata(e.path()) {
                                Ok(m) => m,
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                                Err(err) => return Err(err.into()),
                            };
                            if !meta.is_file() || !sizes.contains(&meta.len()) {
                                continue;
                            }
                            let Ok(rel) = e.path().strip_prefix(&ws.root) else {
                                continue;
                            };
                            let rel = rel
                                .components()
                                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                                .collect::<Vec<_>>()
                                .join("/");
                            if stubbed.contains(&rel) {
                                continue;
                            }
                            let mut f = match open_nofollow_readonly(e.path()) {
                                Ok(file) => file,
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                                Err(err) => return Err(err.into()),
                            };
                            let h = ObjectId::hash_reader(&mut f)?;
                            drop(f);
                            if hashes.contains(&h) && stub_file(&ws.root, &rel)? {
                                stubbed.insert(rel);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
            }
            let mut v: Vec<String> = stubbed.into_iter().collect();
            v.sort();
            out.extend(v.into_iter().map(|p| (ws.ws_id.clone(), p)));
        }
        Ok(out)
    }

    // ── workspace registry ──────────────────────────────────────────────────

    /// Register (or replace) a materialized tree so purges reach it.
    pub fn register_workspace(&self, ws: RegisteredWorkspace) -> Result<()> {
        let mut g = self.lock();
        g.persist_workspace(&ws)?;
        g.workspaces.insert(ws.ws_id.clone(), ws);
        Ok(())
    }

    /// Forget a workspace (closed or slept: a sleeping workspace holds no local bytes).
    pub fn unregister_workspace(&self, ws_id: &str) -> Result<()> {
        let mut g = self.lock();
        g.workspaces.remove(ws_id);
        let p = g.ws_registry_path(ws_id);
        let _ = fs::remove_file(p);
        Ok(())
    }

    /// Registered workspaces.
    #[must_use]
    pub fn registered_workspaces(&self) -> Vec<RegisteredWorkspace> {
        self.lock().workspaces.values().cloned().collect()
    }

    /// Replace the manifest of a registered workspace (after `switch`/`sync`).
    pub fn update_manifest(&self, ws_id: &str, manifest: BTreeMap<String, ObjectId>) -> Result<()> {
        let mut g = self.lock();
        if let Some(w) = g.workspaces.get_mut(ws_id) {
            w.manifest = manifest;
        }
        if let Some(w) = g.workspaces.get(ws_id) {
            g.persist_workspace(w)?;
        }
        Ok(())
    }

    /// Read a file of a registered workspace, blocking the read with
    /// [`CacheMountError::Purged`] when the id it was materialized from has been purged.
    pub fn read_materialized(&self, ws_id: &str, rel: &str) -> Result<Vec<u8>> {
        let (root, blob) = {
            let g = self.lock();
            let w = g
                .workspaces
                .get(ws_id)
                .ok_or_else(|| CacheMountError::State(format!("workspace {ws_id} not registered")))?;
            (w.root.clone(), w.manifest.get(rel).copied())
        };
        if let Some(id) = blob
            && self.is_purged(&id)
        {
            return Err(CacheMountError::Purged(id));
        }
        let p = safe_resolve(&root, rel).ok_or_else(|| CacheMountError::PathRefused {
            path: rel.to_owned(),
            reason: "path escapes the workspace or crosses a symlink".to_owned(),
        })?;
        Ok(fs::read(p)?)
    }
}

impl State {
    fn read_object_no_touch(&self, id: &ObjectId) -> Result<Vec<u8>> {
        self.check_not_purged(id)?;
        let e = self
            .entries
            .get(&(Class::Object, *id))
            .ok_or(CacheMountError::NotFound(*id))?;
        Ok(fs::read(self.path(e.tier, Class::Object, id))?)
    }

    /// Best-effort raw content of `id` for fingerprinting (never errors, never touches LRU or
    /// triggers budget eviction, preventing recursion from `evict_entry`).
    fn derive_content_for_fingerprint(&self, id: &ObjectId) -> Option<Vec<u8>> {
        if let Some(e) = self.entries.get(&(Class::Content, *id)) {
            let p = self.path(e.tier, Class::Content, id);
            if let Ok(d) = fs::read(p) {
                return Some(d);
            }
        }
        let raw = self.read_object_no_touch(id).ok()?;
        let obj = WotObject::from_cbor_bytes(&raw).ok()?;
        match obj {
            WotObject::Blob(BlobObject::Inline(data)) => Some(data),
            WotObject::Blob(BlobObject::Chunked { total_size, chunks }) => {
                let mut out = Vec::with_capacity(usize::try_from(total_size).ok()?);
                for c in chunks {
                    let cb = self.read_object_no_touch(&c.chunk_id).ok()?;
                    let WotObject::Chunk(ChunkObject { data }) =
                        WotObject::from_cbor_bytes(&cb).ok()?
                    else {
                        return None;
                    };
                    if data.len() as u64 != c.chunk_len {
                        return None;
                    }
                    out.extend_from_slice(&data);
                }
                (out.len() as u64 == total_size).then_some(out)
            }
            _ => None,
        }
    }
}

enum StagedSource<'a> {
    Bytes(&'a [u8]),
    Staged(StagedFile),
}

/// A streaming, chunk-by-chunk verified ingest (`bao_chunk` frames).
pub struct IngestSession<'a> {
    cache: &'a ObjectCache,
    expected: ObjectId,
    total_size: u64,
    verifier: BaoStreamVerifier,
    staged: StagedFile,
}

impl IngestSession<'_> {
    /// Verify and append the next chunk packet. A corrupt chunk fails at its exact index and
    /// the partially staged data is discarded when the session is dropped.
    pub fn push_packet(&mut self, packet: &BaoChunkPacket) -> Result<()> {
        self.verifier.push_chunk(packet, &mut self.staged)?;
        Ok(())
    }

    /// Decode a wire-encoded packet and push it.
    pub fn push_wire(&mut self, bytes: &[u8]) -> Result<()> {
        let pkt = BaoChunkPacket::decode(bytes)?;
        self.push_packet(&pkt)
    }

    /// Finish: every chunk must have arrived; the object becomes visible in the hot tier.
    pub fn finish(self) -> Result<()> {
        let IngestSession {
            cache,
            expected,
            total_size,
            verifier,
            staged,
        } = self;
        let outboard = verifier.finish()?;
        if staged.len() != total_size {
            return Err(CacheMountError::Object(format!(
                "ingest of {expected} staged {} bytes, expected {total_size}",
                staged.len()
            )));
        }
        let staged = staged.finish()?;
        cache.commit_object(expected, total_size, StagedSource::Staged(staged), &outboard.data)
    }
}

fn open_nofollow_readonly(path: &Path) -> std::io::Result<File> {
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
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    opts.open(path)
}

fn safe_component(c: Component<'_>) -> Option<&std::ffi::OsStr> {
    match c {
        Component::Normal(s) => Some(s),
        _ => None,
    }
}

/// Resolve `rel` below `root` refusing `..`, absolute paths and any symlink component.
pub(crate) fn safe_resolve(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    for c in Path::new(rel).components() {
        cur.push(safe_component(c)?);
        if let Ok(m) = fs::symlink_metadata(&cur)
            && m.file_type().is_symlink()
        {
            return None;
        }
    }
    Some(cur)
}

/// Resolve destination `rel` below `root` refusing `..`, absolute paths, and any symlink
/// among parent directory components. A pre-existing leaf symlink is permitted so the caller
/// can safely unlink and replace it via `remove_existing_dest` without following its target.
pub(crate) fn safe_resolve_dest(root: &Path, rel: &str) -> Option<PathBuf> {
    let comps: Vec<_> = Path::new(rel).components().collect();
    if comps.is_empty() {
        return None;
    }
    let mut cur = root.to_path_buf();
    let last = comps.len() - 1;
    for (i, c) in comps.into_iter().enumerate() {
        cur.push(safe_component(c)?);
        if i < last
            && let Ok(m) = fs::symlink_metadata(&cur)
            && m.file_type().is_symlink()
        {
            return None;
        }
    }
    Some(cur)
}

struct StubTmpGuard(Option<PathBuf>);

impl Drop for StubTmpGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Atomically replace the regular file `root/rel` with [`PURGED_STUB`]. Returns whether a
/// file was replaced (missing files, directories and symlinks are left alone).
fn stub_file(root: &Path, rel: &str) -> Result<bool> {
    let Some(path) = safe_resolve(root, rel) else {
        return Ok(false);
    };
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Ok(false);
    }
    let parent = path.parent().unwrap_or(root);
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("f");
    let pid = std::process::id();
    let (mut f, tmp, mut guard) = loop {
        let seq = PURGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{name}.wot-purge-{pid}-{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (file, candidate.clone(), StubTmpGuard(Some(candidate))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    f.write_all(PURGED_STUB)?;
    f.sync_all()?;
    drop(f);
    let _ = fs::set_permissions(&tmp, meta.permissions());
    #[cfg(windows)]
    clear_readonly_if_exists(&path);
    fs::rename(&tmp, &path)?;
    guard.0 = None;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wot_proto::bao::encode_all_chunks;

    fn cache(td: &Path, max: u64, hot: u64) -> ObjectCache {
        ObjectCache::open(
            CacheConfig::new(td.join("cache"), td.join("staging"), max).with_hot_max_bytes(hot),
        )
        .unwrap()
    }

    fn obj(i: usize, len: usize) -> (ObjectId, Vec<u8>) {
        let data: Vec<u8> = (0..len).map(|j| ((i * 31 + j * 7) & 0xff) as u8).collect();
        (ObjectId::hash_bytes(&data), data)
    }

    #[test]
    fn verified_ingest_rejects_wrong_digest() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 1 << 20, 1 << 19);
        let (id, data) = obj(1, 1000);
        c.ingest_object(id, &data).unwrap();
        assert_eq!(c.read_object(&id).unwrap(), data);
        let (other, _) = obj(2, 1000);
        assert!(matches!(
            c.ingest_object(other, &data),
            Err(CacheMountError::DigestMismatch { .. })
        ));
        assert!(!c.contains_object(&other));
    }

    #[test]
    fn streaming_bao_ingest_detects_exact_corrupt_chunk() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 1 << 24, 1 << 22);
        let (id, data) = obj(3, 64 * 1024 * 5 + 123);
        let (root, packets) = encode_all_chunks(&data).unwrap();
        assert_eq!(root, id);
        assert_eq!(packets.len(), 6);

        // Happy path.
        let mut s = c.begin_ingest(id, data.len() as u64).unwrap();
        for p in &packets {
            s.push_wire(&p.encode().unwrap()).unwrap();
        }
        s.finish().unwrap();
        assert_eq!(c.read_object(&id).unwrap(), data);
        assert!(c.read_outboard(&id).unwrap().is_some_and(|o| !o.is_empty()));

        // Corrupt chunk 3 of a different object.
        let (id2, data2) = obj(4, 64 * 1024 * 5 + 7);
        let (_, mut pk2) = encode_all_chunks(&data2).unwrap();
        pk2[3].data[10] ^= 0xff;
        let mut s = c.begin_ingest(id2, data2.len() as u64).unwrap();
        for p in &pk2[..3] {
            s.push_packet(p).unwrap();
        }
        let err = s.push_packet(&pk2[3]).unwrap_err();
        match err {
            CacheMountError::Bao(b) => assert_eq!(b.chunk_idx(), Some(3), "{b:?}"),
            other => panic!("unexpected {other:?}"),
        }
        drop(s);
        assert!(!c.contains_object(&id2));
        assert!(c.staging().list().unwrap().is_empty(), "partial staged data discarded");

        // Truncated stream fails at finish().
        let mut s = c.begin_ingest(id2, data2.len() as u64).unwrap();
        let (_, good) = encode_all_chunks(&data2).unwrap();
        for p in &good[..2] {
            s.push_packet(p).unwrap();
        }
        assert!(s.finish().is_err());
        assert!(!c.contains_object(&id2));
    }

    #[test]
    fn lru_demotes_hot_to_cold_and_evicts_cold_first() {
        let td = tempfile::tempdir().unwrap();
        // budget: 4 x 1000-byte objects total, 2 hot.
        let c = cache(td.path(), 4000, 2000);
        let items: Vec<_> = (0..4).map(|i| obj(i, 1000)).collect();
        for (id, d) in &items {
            c.ingest_object(*id, d).unwrap();
        }
        let s = c.stats();
        assert_eq!(s.hot_bytes, 2000);
        assert_eq!(s.cold_bytes, 2000);
        assert_eq!(c.tier_of(&items[0].0), Some(Tier::Cold));
        assert_eq!(c.tier_of(&items[3].0), Some(Tier::Hot));

        // Reading a cold object promotes it and demotes the LRU hot one.
        assert_eq!(c.read_object(&items[0].0).unwrap(), items[0].1);
        assert_eq!(c.tier_of(&items[0].0), Some(Tier::Hot));
        assert_eq!(c.tier_of(&items[2].0), Some(Tier::Cold));

        // A fifth object pushes the total over budget: the LRU *cold* object (items[1]) goes.
        let extra = obj(9, 1000);
        c.ingest_object(extra.0, &extra.1).unwrap();
        assert!(c.stats().total_bytes() <= 4000);
        assert!(!c.contains_object(&items[1].0), "LRU cold evicted");
        assert!(c.contains_object(&items[0].0), "recently used survives");
        assert!(matches!(c.read_object(&items[1].0), Err(CacheMountError::NotFound(_))));

        let freed = c.evict_bytes(1500).unwrap();
        assert!(freed >= 1500);
    }

    #[test]
    fn content_is_derived_from_blob_objects_including_chunked() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 64 << 20, 32 << 20);
        let small = c.ingest_content(b"fn main() {}\n").unwrap();
        assert_eq!(c.read_content(&small).unwrap(), b"fn main() {}\n");

        let big: Vec<u8> = (0..(9 * 1024 * 1024)).map(|i| ((i * 2654435761usize) >> 7) as u8).collect();
        let big_id = c.ingest_content(&big).unwrap();
        assert_eq!(c.read_content(&big_id).unwrap(), big);

        // Content can be re-derived after eviction of the content file.
        c.evict_bytes(u64::MAX).unwrap();
        assert!(!c.contains_object(&small));
    }

    #[test]
    fn purge_scrubs_cache_staging_and_survives_restart() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 1 << 24, 1 << 22);
        let secret = c.ingest_content(b"AWS_SECRET=hunter2\n").unwrap();
        let keep = c.ingest_content(b"public\n").unwrap();
        // a leftover staged file named after the id
        let staged = c.staging().stage_bytes(&secret.to_hex(), b"AWS_SECRET=hunter2\n").unwrap();
        let staged_path = staged.path().to_path_buf();
        std::mem::forget(staged);

        // Disconnected: reads still work before the handshake.
        assert_eq!(c.read_content(&secret).unwrap(), b"AWS_SECRET=hunter2\n");
        assert_eq!(c.local_purge_epoch(), 0);
        assert!(c.check_remote_allowed(1).is_err());

        let tomb = EpochTomb {
            epoch: 1,
            blob_id: secret,
            scrubbed_chunks: vec![],
        };
        let rep = c.apply_epoch_tombs(1, std::slice::from_ref(&tomb)).unwrap();
        assert_eq!(rep.new_epoch, 1);
        assert!(rep.cache_files_deleted >= 2, "object + content deleted: {rep:?}");
        assert_eq!(rep.staging_files_deleted, 1);
        assert!(!staged_path.exists());
        assert!(matches!(c.read_object(&secret), Err(CacheMountError::Purged(_))));
        assert!(matches!(c.read_content(&secret), Err(CacheMountError::Purged(_))));
        assert!(matches!(
            c.ingest_content(b"AWS_SECRET=hunter2\n"),
            Err(CacheMountError::Purged(_))
        ));
        assert_eq!(c.read_content(&keep).unwrap(), b"public\n");
        assert!(c.check_remote_allowed(1).is_ok());

        // No file on disk anywhere under the cache contains the secret bytes.
        for e in walkdir::WalkDir::new(td.path()).into_iter().flatten() {
            if e.file_type().is_file() && e.file_name() != "purge_state.json" {
                let bytes = fs::read(e.path()).unwrap();
                assert!(
                    !bytes.windows(10).any(|w| w == b"AWS_SECRET"),
                    "secret survived in {}",
                    e.path().display()
                );
            }
        }

        // Idempotent + survives a restart.
        let rep2 = c.apply_epoch_tombs(1, &[tomb]).unwrap();
        assert!(rep2.purged_ids.is_empty());
        drop(c);
        let c2 = cache(td.path(), 1 << 24, 1 << 22);
        assert_eq!(c2.local_purge_epoch(), 1);
        assert!(c2.is_purged(&secret));
    }

    #[test]
    fn chunked_blob_purge_removes_scrubbed_chunks() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 256 << 20, 128 << 20);
        let big: Vec<u8> = (0..(10 * 1024 * 1024)).map(|i| ((i * 40503usize) >> 3) as u8).collect();
        let id = c.ingest_content(&big).unwrap();
        let WotObject::Blob(BlobObject::Chunked { chunks, .. }) =
            WotObject::from_cbor_bytes(&c.read_object(&id).unwrap()).unwrap()
        else {
            panic!("expected a chunked blob");
        };
        let ids: Vec<ObjectId> = chunks.iter().map(|c| c.chunk_id).collect();
        let tomb = EpochTomb {
            epoch: 4,
            blob_id: id,
            scrubbed_chunks: ids.clone(),
        };
        let rep = c.apply_epoch_tombs(4, &[tomb]).unwrap();
        assert_eq!(rep.new_epoch, 4);
        for i in ids {
            assert!(matches!(c.read_object(&i), Err(CacheMountError::Purged(_))));
        }
        assert!(matches!(c.read_content(&id), Err(CacheMountError::Purged(_))));
    }

    #[cfg(unix)]
    #[test]
    fn local_purge_epoch_does_not_advance_when_workspace_scrub_fails_and_retries_cleanly() {
        use std::os::unix::fs::PermissionsExt;

        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 1 << 24, 1 << 22);
        let secret_bytes = b"TOP_SECRET_CREDENTIAL_MATERIAL";
        let secret = c.ingest_content(secret_bytes).unwrap();

        let ws_root = td.path().join("ws_readonly_dir");
        fs::create_dir_all(&ws_root).unwrap();
        let copy_path = ws_root.join("renamed_copy.txt");
        fs::write(&copy_path, secret_bytes).unwrap();
        // Make parent dir read-only (`0555`) so `stub_file` cannot create temp/rename inside it.
        fs::set_permissions(&ws_root, fs::Permissions::from_mode(0o555)).unwrap();

        c.register_workspace(RegisteredWorkspace {
            ws_id: "ws-fail".into(),
            kind: WorkspaceKind::Checkout,
            root: ws_root.clone(),
            manifest: BTreeMap::from([("renamed_copy.txt".into(), secret)]),
        })
        .unwrap();

        let tomb = EpochTomb {
            epoch: 3,
            blob_id: secret,
            scrubbed_chunks: vec![],
        };
        let err = c.apply_epoch_tombs(3, std::slice::from_ref(&tomb));
        if unsafe { libc::geteuid() } != 0 {
            assert!(err.is_err(), "unwritable workspace dir must fail scrub");
            // local_purge_epoch MUST stay 0, and cache blob MUST still be deleted/purged.
            assert_eq!(c.local_purge_epoch(), 0);
            assert!(c.check_remote_allowed(3).is_err());
            assert!(c.is_purged(&secret));
            assert!(matches!(c.read_content(&secret), Err(CacheMountError::Purged(_))));

            // Reopen after simulated crash: epoch must still be 0 and retry must finish scrub!
            drop(c);
            let c2 = cache(td.path(), 1 << 24, 1 << 22);
            assert_eq!(c2.local_purge_epoch(), 0);
            fs::set_permissions(&ws_root, fs::Permissions::from_mode(0o755)).unwrap();

            let rep = c2.apply_epoch_tombs(3, &[tomb]).unwrap();
            assert_eq!(rep.new_epoch, 3);
            assert_eq!(c2.local_purge_epoch(), 3);
            assert_eq!(
                rep.workspace_files_stubbed,
                vec![("ws-fail".into(), "renamed_copy.txt".into())]
            );
            assert_eq!(fs::read(&copy_path).unwrap(), PURGED_STUB);
        } else {
            let _ = err;
            fs::set_permissions(&ws_root, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn evicted_blob_still_scrubs_unlisted_workspace_copy_by_fingerprint() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 4096, 2048);
        let secret_bytes = b"EVICTED_SECRET_BYTES_SHOULD_STILL_SCRUB";
        let secret = c.ingest_content(secret_bytes).unwrap();
        // Force eviction of all cache entries (including `secret`).
        c.evict_bytes(u64::MAX).unwrap();
        assert!(!c.contains_object(&secret));

        // Reopen cache from disk so fingerprint persistence is exercised too.
        drop(c);
        let c2 = cache(td.path(), 4096, 2048);

        let ws_root = td.path().join("ws_unlisted");
        fs::create_dir_all(&ws_root).unwrap();
        let copied = ws_root.join("moved_secret.txt");
        fs::write(&copied, secret_bytes).unwrap();
        c2.register_workspace(RegisteredWorkspace {
            ws_id: "ws-evict".into(),
            kind: WorkspaceKind::OverlayUpper,
            root: ws_root,
            manifest: BTreeMap::new(), // unlisted copy found only via persisted fingerprint!
        })
        .unwrap();

        let tomb = EpochTomb {
            epoch: 5,
            blob_id: secret,
            scrubbed_chunks: vec![],
        };
        let rep = c2.apply_epoch_tombs(5, &[tomb]).unwrap();
        assert_eq!(
            rep.workspace_files_stubbed,
            vec![("ws-evict".into(), "moved_secret.txt".into())]
        );
        assert_eq!(fs::read(&copied).unwrap(), PURGED_STUB);
    }

    #[test]
    fn open_cleans_duplicate_cross_tier_entries_without_leaking_accounting() {
        let td = tempfile::tempdir().unwrap();
        let c = cache(td.path(), 1 << 20, 1 << 19);
        let (id, bytes) = obj(42, 128);
        c.ingest_object(id, &bytes).unwrap();
        let expected_stats = c.stats();
        let hot_path = td
            .path()
            .join("cache/hot/obj")
            .join(&id.to_hex()[..2])
            .join(id.to_hex());
        let cold_path = td
            .path()
            .join("cache/cold/obj")
            .join(&id.to_hex()[..2])
            .join(id.to_hex());
        fs::create_dir_all(cold_path.parent().unwrap()).unwrap();
        fs::copy(&hot_path, &cold_path).unwrap();
        drop(c);

        let c2 = cache(td.path(), 1 << 20, 1 << 19);
        let stats2 = c2.stats();
        assert_eq!(stats2.hot_entries, 1);
        assert_eq!(stats2.cold_entries, 0);
        assert_eq!(stats2.hot_bytes, expected_stats.hot_bytes);
        assert_eq!(stats2.cold_bytes, 0);
        assert!(!cold_path.exists(), "duplicate cold file must be deleted on open");
    }
}
