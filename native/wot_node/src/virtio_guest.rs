//! Tier-2 VM projection helper (§8.2, §14.2, §5.3).
//!
//! * The host (`wot-node`) shares **read-only** base trees over VirtioFS (with
//!   unreadable subtrees omitted completely).
//! * The guest's writable upper layer and `scratch/` live only on the guest's `ext4`/`tmpfs`
//!   disk.
//! * A structured guest protocol (framed with [`wot_proto::Frame`] over `vsock` /
//!   pipes) collects changes and scratch outputs from the guest and delivers `epoch_tomb`
//!   scrubs into the guest.
//! * The host checks **every** collected change against the session's delegation grant
//!   ([`DelegationGrant`]) and §4.3 path rules before accepting or storing any bytes: an
//!   agent in a VM can never smuggle writes to `.wot/`, `OWNERS`, `protected_paths`,
//!   `.git`, `.wot-ws`, escaping symlinks, or paths outside `rw_prefixes`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wot_cache_mount::cache::{EpochTomb, ObjectCache, PurgeRecord, RegisteredWorkspace, ScrubReport, WorkspaceKind};
use wot_cache_mount::cow::{AclMask, MaterializeOptions, MaterializeReport, MountEntry, materialize_tree};
use wot_cache_mount::plain::{BaseEntry, ChangeKind, ScanOptions, scan_workspace_changes};
use wot_model::{DelegationGrant, MAX_BLOB_BYTES, ProtectedPathMatcher, validate_repo_path, validate_symlink_target};
use wot_proto::{Frame, FrameLimits, ObjectId, WireErrorCode, read_frame};

/// Default maximum bytes transferred inline per guest change batch (`64 MiB`).
pub const DEFAULT_MAX_COLLECT_BYTES: usize = 64 * 1024 * 1024;

/// Errors from the Tier-2 guest projection helper.
#[derive(Debug, Error)]
pub enum VirtioGuestError {
    /// Underlying I/O error.
    #[error("virtio guest i/o: {0}")]
    Io(#[from] std::io::Error),
    /// Wire framing error.
    #[error("virtio guest framing: {0}")]
    Frame(#[from] wot_proto::FrameError),
    /// Cache or materialization error.
    #[error("cache/mount: {0}")]
    CacheMount(#[from] wot_cache_mount::CacheMountError),
    /// Guest returned an explicit error.
    #[error("guest error ({code:?}): {message}")]
    GuestRemote { code: WireErrorCode, message: String },
    /// Guest failed to scrub up to `brain_purge_epoch`.
    #[error("guest purge epoch {guest} lags behind required {required}")]
    GuestPurgeLag { guest: u64, required: u64 },
}

/// Request sent from the host (`wot-node`) to the guest helper (`wot-sandbox-exec`
/// in guest mode) over `vsock` / structured stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestRequest {
    /// Query guest status and `local_purge_epoch`.
    Ping,
    /// Collect working-tree changes in `guest_upper` relative to `base_manifest`.
    CollectChanges {
        /// Base manifest (`path -> BaseSnapshotEntry`) for stat/digest comparison.
        base: BTreeMap<String, GuestBaseEntry>,
        /// Anchored `scratch_paths` to ignore during working-tree collection.
        #[serde(default)]
        scratch_paths: Vec<String>,
        /// Anchored unmounted prefixes (ACL-opaque subtrees) not reported as deleted.
        #[serde(default)]
        unmounted_prefixes: Vec<String>,
    },
    /// Collect specific declared output files from the guest (`guest_upper` or `guest_scratch`).
    CollectScratch {
        /// Relative paths inside `guest_scratch` (or `guest_upper`) to retrieve.
        paths: Vec<String>,
    },
    /// Deliver `epoch_tomb`s so the guest physically deletes / `[PURGED]`-stubs its `ext4`/`tmpfs`
    /// copies before resuming.
    ApplyPurgeTombs {
        brain_purge_epoch: u64,
        tombs: Vec<EpochTomb>,
        #[serde(default)]
        records: Vec<PurgeRecord>,
    },
}

/// Base entry serialized over the guest protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestBaseEntry {
    File {
        id: ObjectId,
        size: u64,
        exec: bool,
        mtime_ns: Option<i64>,
    },
    Symlink { target: String },
}

impl From<&BaseEntry> for GuestBaseEntry {
    fn from(b: &BaseEntry) -> Self {
        match b {
            BaseEntry::File {
                id,
                size,
                exec,
                mtime_ns,
            } => Self::File {
                id: *id,
                size: *size,
                exec: *exec,
                mtime_ns: *mtime_ns,
            },
            BaseEntry::Symlink { target } => Self::Symlink {
                target: target.clone(),
            },
        }
    }
}

impl From<&GuestBaseEntry> for BaseEntry {
    fn from(g: &GuestBaseEntry) -> Self {
        match g {
            GuestBaseEntry::File {
                id,
                size,
                exec,
                mtime_ns,
            } => Self::File {
                id: *id,
                size: *size,
                exec: *exec,
                mtime_ns: *mtime_ns,
            },
            GuestBaseEntry::Symlink { target } => Self::Symlink {
                target: target.clone(),
            },
        }
    }
}

/// One raw change reported by the guest (untrusted until filtered by host against delegation grant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestReportedChange {
    pub path: String,
    pub kind: GuestChangeKind,
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub content: Option<Vec<u8>>,
    #[serde(default)]
    pub mtime_ns: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestChangeKind {
    Added,
    Modified,
    Deleted,
    ModeChanged,
}

impl From<ChangeKind> for GuestChangeKind {
    fn from(k: ChangeKind) -> Self {
        match k {
            ChangeKind::Added => Self::Added,
            ChangeKind::Modified => Self::Modified,
            ChangeKind::Deleted => Self::Deleted,
            ChangeKind::ModeChanged => Self::ModeChanged,
        }
    }
}

/// Collected scratch file returned by the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestScratchFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Reply returned by the guest helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuestReply {
    Pong {
        local_purge_epoch: u64,
        overlay_bytes: u64,
        scratch_bytes: u64,
    },
    Changes {
        changes: Vec<GuestReportedChange>,
        rejected_by_guest: Vec<String>,
        overlay_bytes: u64,
        scratch_bytes: u64,
    },
    Scratch {
        files: Vec<GuestScratchFile>,
        missing: Vec<String>,
    },
    Purged {
        local_purge_epoch: u64,
        stubbed_paths: Vec<String>,
    },
    Error {
        code: WireErrorCode,
        message: String,
    },
}

/// Guest-side runtime managing the writable `ext4`/`tmpfs` upper and `scratch/` directories.
#[derive(Debug)]
pub struct GuestLayerAgent {
    upper_dir: PathBuf,
    scratch_dir: PathBuf,
    cache_proxy_stub: ObjectCache,
}

impl GuestLayerAgent {
    /// Open the guest's writable `ext4`/`tmpfs` upper and `scratch/` directories alongside a
    /// lightweight local purge state tracker under `state_dir`.
    pub fn open(
        upper_dir: impl Into<PathBuf>,
        scratch_dir: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Result<Self, VirtioGuestError> {
        let upper_dir = upper_dir.into();
        let scratch_dir = scratch_dir.into();
        let state_dir = state_dir.into();
        fs::create_dir_all(&upper_dir)?;
        fs::create_dir_all(&scratch_dir)?;
        let cache_proxy_stub = ObjectCache::open(wot_cache_mount::CacheConfig::new(
            state_dir.join("cache"),
            state_dir.join("staging"),
            16 * 1024 * 1024,
        ))?;
        cache_proxy_stub.register_workspace(RegisteredWorkspace {
            ws_id: "guest-upper".into(),
            kind: WorkspaceKind::GuestExt4,
            root: upper_dir.clone(),
            manifest: BTreeMap::new(),
        })?;
        cache_proxy_stub.register_workspace(RegisteredWorkspace {
            ws_id: "guest-scratch".into(),
            kind: WorkspaceKind::Scratch,
            root: scratch_dir.clone(),
            manifest: BTreeMap::new(),
        })?;
        Ok(Self {
            upper_dir,
            scratch_dir,
            cache_proxy_stub,
        })
    }

    /// Guest `upper` directory.
    #[must_use]
    pub fn upper_dir(&self) -> &Path {
        &self.upper_dir
    }

    /// Guest `scratch` directory.
    #[must_use]
    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Current `local_purge_epoch` inside the guest.
    #[must_use]
    pub fn local_purge_epoch(&self) -> u64 {
        self.cache_proxy_stub.local_purge_epoch()
    }

    /// Handle one [`GuestRequest`] and return a [`GuestReply`].
    pub fn handle_request(&self, req: GuestRequest) -> GuestReply {
        match req {
            GuestRequest::Ping => GuestReply::Pong {
                local_purge_epoch: self.cache_proxy_stub.local_purge_epoch(),
                overlay_bytes: wot_cache_mount::dir_usage_bytes(
                    &self.upper_dir,
                    wot_cache_mount::UsageMeasure::Allocated,
                ),
                scratch_bytes: wot_cache_mount::dir_usage_bytes(
                    &self.scratch_dir,
                    wot_cache_mount::UsageMeasure::Allocated,
                ),
            },
            GuestRequest::CollectChanges {
                base,
                scratch_paths,
                unmounted_prefixes,
            } => self.collect_changes(&base, scratch_paths, unmounted_prefixes),
            GuestRequest::CollectScratch { paths } => self.collect_scratch(&paths),
            GuestRequest::ApplyPurgeTombs {
                brain_purge_epoch,
                tombs,
                records,
            } => self.apply_purge(brain_purge_epoch, &tombs, &records),
        }
    }

    fn collect_changes(
        &self,
        base: &BTreeMap<String, GuestBaseEntry>,
        scratch_paths: Vec<String>,
        unmounted_prefixes: Vec<String>,
    ) -> GuestReply {
        let base_entries: BTreeMap<String, BaseEntry> =
            base.iter().map(|(k, v)| (k.clone(), BaseEntry::from(v))).collect();
        let opts = ScanOptions {
            scratch_paths,
            unmounted_prefixes,
            force_rehash: false,
        };
        let rep = match scan_workspace_changes(&self.upper_dir, &base_entries, &opts) {
            Ok(r) => r,
            Err(e) => {
                return GuestReply::Error {
                    code: e.wire_code(),
                    message: e.to_string(),
                };
            }
        };
        let mut changes = Vec::with_capacity(rep.changes.len());
        let mut total_bytes = 0usize;
        for c in rep.changes {
            let content = match c.kind {
                ChangeKind::Added | ChangeKind::Modified if c.symlink_target.is_none() => {
                    let full = self.upper_dir.join(&c.path);
                    match read_regular_nofollow(&full) {
                        Ok(b) => {
                            total_bytes = total_bytes.saturating_add(b.len());
                            if total_bytes > DEFAULT_MAX_COLLECT_BYTES {
                                return GuestReply::Error {
                                    code: WireErrorCode::SizeLimitExceeded,
                                    message: "guest change batch exceeds transfer limit".into(),
                                };
                            }
                            Some(b)
                        }
                        Err(e) => {
                            return GuestReply::Error {
                                code: WireErrorCode::PathInvalid,
                                message: format!("cannot read `{}`: {e}", c.path),
                            };
                        }
                    }
                }
                _ => None,
            };
            changes.push(GuestReportedChange {
                path: c.path,
                kind: GuestChangeKind::from(c.kind),
                exec: c.exec,
                symlink_target: c.symlink_target,
                content,
                mtime_ns: c.mtime_ns,
            });
        }
        GuestReply::Changes {
            changes,
            rejected_by_guest: rep.rejected.into_iter().map(|r| r.path).collect(),
            overlay_bytes: wot_cache_mount::dir_usage_bytes(
                &self.upper_dir,
                wot_cache_mount::UsageMeasure::Allocated,
            ),
            scratch_bytes: wot_cache_mount::dir_usage_bytes(
                &self.scratch_dir,
                wot_cache_mount::UsageMeasure::Allocated,
            ),
        }
    }

    fn collect_scratch(&self, paths: &[String]) -> GuestReply {
        let mut files = Vec::new();
        let mut missing = Vec::new();
        let mut total = 0usize;
        for rel in paths {
            if validate_repo_path(rel).is_err() {
                missing.push(rel.clone());
                continue;
            }
            let p_scratch = self.scratch_dir.join(rel);
            let p_upper = self.upper_dir.join(rel);
            let chosen = if p_scratch.exists() { p_scratch } else { p_upper };
            match read_regular_nofollow(&chosen) {
                Ok(bytes) => {
                    total = total.saturating_add(bytes.len());
                    if total > DEFAULT_MAX_COLLECT_BYTES {
                        return GuestReply::Error {
                            code: WireErrorCode::SizeLimitExceeded,
                            message: "scratch payload exceeds limit".into(),
                        };
                    }
                    files.push(GuestScratchFile {
                        path: rel.clone(),
                        bytes,
                    });
                }
                Err(_) => missing.push(rel.clone()),
            }
        }
        GuestReply::Scratch { files, missing }
    }

    fn apply_purge(
        &self,
        brain_purge_epoch: u64,
        tombs: &[EpochTomb],
        records: &[PurgeRecord],
    ) -> GuestReply {
        let mut stubbed_paths = Vec::new();
        match self.cache_proxy_stub.apply_epoch_tombs(brain_purge_epoch, tombs) {
            Ok(rep) => {
                for (_, p) in rep.workspace_files_stubbed {
                    stubbed_paths.push(p);
                }
            }
            Err(e) => {
                return GuestReply::Error {
                    code: e.wire_code(),
                    message: e.to_string(),
                };
            }
        }
        // Also run fingerprint scrub using host-supplied PurgeRecords (which carry content
        // hashes of blobs that were cached on the host even if the guest didn't have the blob
        // object locally).
        if !records.is_empty() {
            match self.cache_proxy_stub.scrub_workspaces_for_purge(records) {
                Ok(extra) => {
                    for (_, p) in extra {
                        if !stubbed_paths.contains(&p) {
                            stubbed_paths.push(p);
                        }
                    }
                }
                Err(e) => {
                    return GuestReply::Error {
                        code: e.wire_code(),
                        message: e.to_string(),
                    };
                }
            }
        }
        stubbed_paths.sort();
        GuestReply::Purged {
            local_purge_epoch: self.cache_proxy_stub.local_purge_epoch(),
            stubbed_paths,
        }
    }

    /// Serve one structured `Frame` request from `reader` and write the reply `Frame` to
    /// `writer`. Returns `Ok(false)` on clean EOF.
    pub fn serve_one_frame<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<bool, VirtioGuestError> {
        let limits = FrameLimits::default();
        let Some(frame) = read_frame(reader, limits)? else {
            return Ok(false);
        };
        let req: GuestRequest = frame.header_as()?;
        let reply = self.handle_request(req);
        let out = Frame::from_header(&reply, Vec::new(), limits)?;
        out.write_to(writer, limits)?;
        writer.flush()?;
        Ok(true)
    }
}

/// Send one [`GuestRequest`] over a synchronous `Frame` channel and decode the [`GuestReply`].
pub fn roundtrip_guest_frame<R: Read, W: Write>(
    writer: &mut W,
    reader: &mut R,
    req: &GuestRequest,
) -> Result<GuestReply, VirtioGuestError> {
    let limits = FrameLimits::default();
    let frame = Frame::from_header(req, Vec::new(), limits)?;
    frame.write_to(writer, limits)?;
    writer.flush()?;
    let reply_frame = read_frame(reader, limits)?.ok_or_else(|| {
        VirtioGuestError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "guest closed stream before replying",
        ))
    })?;
    let reply: GuestReply = reply_frame.header_as()?;
    Ok(reply)
}

fn read_regular_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::fs::OpenOptions;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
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
        opts.custom_flags(0x0020_0000);
    }
    let mut f = opts.open(path)?;
    let fmeta = f.metadata()?;
    if !fmeta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file after open",
        ));
    }
    if fmeta.len() > MAX_BLOB_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            "blob exceeds max_blob_bytes",
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// One change accepted by the host after delegation grant and §4.3 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedGuestChange {
    pub path: String,
    pub kind: GuestChangeKind,
    pub blob_id: Option<ObjectId>,
    pub size: u64,
    pub exec: bool,
    pub symlink_target: Option<String>,
}

/// One change rejected by the host (outside delegation grant, protected path for agent, or §4.3
/// violation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedGuestChange {
    pub path: String,
    pub reason: String,
    pub code: WireErrorCode,
}

/// Host-filtered result of collecting changes from a Tier-2 guest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilteredGuestChanges {
    pub accepted: Vec<AcceptedGuestChange>,
    pub rejected: Vec<RejectedGuestChange>,
    pub overlay_bytes: u64,
    pub scratch_bytes: u64,
}

/// Host-side Tier-2 VM projection controller.
#[derive(Debug)]
pub struct VirtioGuestProjector {
    pub ws_id: String,
    pub repo: String,
    pub virtiofs_ro_base: PathBuf,
    pub grant: DelegationGrant,
    pub is_agent_session: bool,
    pub protected: ProtectedPathMatcher,
}

impl VirtioGuestProjector {
    /// Materialize the **read-only** VirtioFS base directory from `cache`, omitting any paths the
    /// grant denies (`grant.allows_read`) so the VM never even sees unreadable secrets, and
    /// registering the base with `cache` for `purge_epoch` scrubbing.
    pub fn prepare_ro_base(
        &self,
        cache: &ObjectCache,
        entries: &[MountEntry],
        sparse_paths: Option<Vec<String>>,
    ) -> Result<MaterializeReport, VirtioGuestError> {
        let mut deny_prefixes: Vec<String> = self.grant.deny_prefixes.iter().cloned().collect();
        // If `ro_prefixes` / `rw_prefixes` don't cover root (`""`), omit uncovered paths.
        let mut allowed_entries = Vec::new();
        for e in entries {
            if self.grant.allows_read(&self.repo, &e.path) {
                allowed_entries.push(e.clone());
            } else if !deny_prefixes.contains(&e.path) {
                deny_prefixes.push(e.path.clone());
            }
        }
        let opts = MaterializeOptions {
            sparse_paths,
            acl: AclMask { deny_prefixes },
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(cache, &allowed_entries, &self.virtiofs_ro_base, &opts)?;
        // Mark the VirtioFS base directory read-only on the host side as well.
        set_tree_readonly(&self.virtiofs_ro_base);
        cache.register_workspace(RegisteredWorkspace {
            ws_id: format!("{}-virtio-base", self.ws_id),
            kind: WorkspaceKind::OverlayBase,
            root: self.virtiofs_ro_base.clone(),
            manifest: rep.manifest.clone(),
        })?;
        Ok(rep)
    }

    /// Validate and filter guest-reported changes against `grant` (`DelegationGrant`),
    /// §4.3 path rules, and protected-path rules, ingesting accepted file contents into `cache`.
    pub fn filter_and_ingest_changes(
        &self,
        cache: &ObjectCache,
        reply: GuestReply,
    ) -> Result<FilteredGuestChanges, VirtioGuestError> {
        let (changes, rejected_by_guest, overlay_bytes, scratch_bytes) = match reply {
            GuestReply::Changes {
                changes,
                rejected_by_guest,
                overlay_bytes,
                scratch_bytes,
            } => (changes, rejected_by_guest, overlay_bytes, scratch_bytes),
            GuestReply::Error { code, message } => {
                return Err(VirtioGuestError::GuestRemote { code, message });
            }
            other => {
                return Err(VirtioGuestError::GuestRemote {
                    code: WireErrorCode::NotFound,
                    message: format!("unexpected guest reply: {other:?}"),
                });
            }
        };

        let mut out = FilteredGuestChanges {
            accepted: Vec::new(),
            rejected: rejected_by_guest
                .into_iter()
                .map(|path| RejectedGuestChange {
                    path,
                    reason: "rejected by guest scanner (§4.3)".into(),
                    code: WireErrorCode::PathInvalid,
                })
                .collect(),
            overlay_bytes,
            scratch_bytes,
        };

        for ch in changes {
            // 1. Validate §4.3 path rules regardless of what the guest claimed.
            if let Err(e) = validate_repo_path(&ch.path) {
                out.rejected.push(RejectedGuestChange {
                    path: ch.path,
                    reason: e.to_string(),
                    code: e.wire_error_code(),
                });
                continue;
            }
            if let Some(target) = &ch.symlink_target
                && let Err(e) = validate_symlink_target(&ch.path, target.as_bytes())
            {
                out.rejected.push(RejectedGuestChange {
                    path: ch.path,
                    reason: e.to_string(),
                    code: e.wire_error_code(),
                });
                continue;
            }

            // 2. Enforce delegation grant write permission + agent protected-path rule (§4.3, §14.2).
            if !self
                .grant
                .allows_write(&self.repo, &ch.path, self.is_agent_session, &self.protected)
            {
                let reason = if self.is_agent_session && self.protected.is_protected(&ch.path) {
                    "protected path is read-only for agent sessions (§4.3)".to_owned()
                } else {
                    "path denied by delegation grant (§14.2)".to_owned()
                };
                out.rejected.push(RejectedGuestChange {
                    path: ch.path,
                    reason,
                    code: WireErrorCode::GrantDenied,
                });
                continue;
            }

            // 3. Ingest file payload into host ObjectCache (fails if purged or oversized).
            let (blob_id, size) = match ch.kind {
                GuestChangeKind::Deleted => (None, 0),
                GuestChangeKind::Added | GuestChangeKind::Modified => {
                    if let Some(target) = &ch.symlink_target {
                        let id = cache.ingest_content(target.as_bytes())?;
                        (Some(id), target.len() as u64)
                    } else if let Some(bytes) = &ch.content {
                        if bytes.len() > MAX_BLOB_BYTES {
                            out.rejected.push(RejectedGuestChange {
                                path: ch.path,
                                reason: "blob exceeds max_blob_bytes (256 MiB)".into(),
                                code: WireErrorCode::SizeLimitExceeded,
                            });
                            continue;
                        }
                        match cache.ingest_content(bytes) {
                            Ok(id) => (Some(id), bytes.len() as u64),
                            Err(wot_cache_mount::CacheMountError::Purged(_)) => {
                                out.rejected.push(RejectedGuestChange {
                                    path: ch.path,
                                    reason: "content matches a purged blob".into(),
                                    code: WireErrorCode::Purged,
                                });
                                continue;
                            }
                            Err(e) => return Err(e.into()),
                        }
                    } else {
                        out.rejected.push(RejectedGuestChange {
                            path: ch.path,
                            reason: "missing file bytes for added/modified entry".into(),
                            code: WireErrorCode::PathInvalid,
                        });
                        continue;
                    }
                }
                GuestChangeKind::ModeChanged => (None, 0),
            };

            out.accepted.push(AcceptedGuestChange {
                path: ch.path,
                kind: ch.kind,
                blob_id,
                size,
                exec: ch.exec,
                symlink_target: ch.symlink_target,
            });
        }

        Ok(out)
    }

    /// Propagate a `purge_epoch` scrub to the host cache (which scrubs the VirtioFS RO base and
    /// any registered host-visible guest disk) AND to a live guest helper over the structured
    /// protocol.
    pub fn scrub_on_purge<R: Read, W: Write>(
        cache: &ObjectCache,
        brain_purge_epoch: u64,
        tombs: &[EpochTomb],
        host_records: &[PurgeRecord],
        guest_io: Option<(&mut W, &mut R)>,
    ) -> Result<(ScrubReport, Option<GuestReply>), VirtioGuestError> {
        let host_report = cache.apply_epoch_tombs(brain_purge_epoch, tombs)?;
        let guest_reply = if let Some((w, r)) = guest_io {
            let req = GuestRequest::ApplyPurgeTombs {
                brain_purge_epoch,
                tombs: tombs.to_vec(),
                records: host_records.to_vec(),
            };
            let rep = roundtrip_guest_frame(w, r, &req)?;
            match &rep {
                GuestReply::Purged {
                    local_purge_epoch, ..
                } if *local_purge_epoch >= brain_purge_epoch => {}
                GuestReply::Purged {
                    local_purge_epoch, ..
                } => {
                    return Err(VirtioGuestError::GuestPurgeLag {
                        guest: *local_purge_epoch,
                        required: brain_purge_epoch,
                    });
                }
                GuestReply::Error { code, message } => {
                    return Err(VirtioGuestError::GuestRemote {
                        code: *code,
                        message: message.clone(),
                    });
                }
                GuestReply::Pong { .. }
                | GuestReply::Changes { .. }
                | GuestReply::Scratch { .. } => {
                    return Err(VirtioGuestError::GuestRemote {
                        code: WireErrorCode::NotFound,
                        message: format!("unexpected guest reply to apply_purge_tombs: {rep:?}"),
                    });
                }
            }
            Some(rep)
        } else {
            None
        };
        Ok((host_report, guest_reply))
    }
}

fn set_tree_readonly(root: &Path) {
    for e in walkdir_paths(root) {
        if let Ok(meta) = fs::symlink_metadata(&e)
            && meta.is_file()
        {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            let _ = fs::set_permissions(&e, perms);
        }
    }
}

fn walkdir_paths(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::io::Cursor;
    use wot_cache_mount::CacheConfig;
    use wot_cache_mount::cache::PURGED_STUB;
    use wot_cache_mount::cow::MountEntryKind;
    use wot_model::RepoScope;

    fn make_grant(rw: &[&str], ro: &[&str], deny: &[&str]) -> DelegationGrant {
        DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["repo-1".to_owned()])),
            ro_prefixes: ro.iter().map(|s| (*s).to_owned()).collect(),
            rw_prefixes: rw.iter().map(|s| (*s).to_owned()).collect(),
            deny_prefixes: deny.iter().map(|s| (*s).to_owned()).collect(),
            cli_allow: None,
            allow_owners_approval: false,
        }
    }

    #[test]
    fn virtio_ro_base_omits_grant_denied_and_guest_changes_filtered_by_grant() {
        let td = tempfile::tempdir().unwrap();
        let cache = ObjectCache::open(CacheConfig::new(
            td.path().join("cache"),
            td.path().join("staging"),
            64 << 20,
        ))
        .unwrap();
        let src_blob = cache.ingest_content(b"pub fn hello() {}\n").unwrap();
        let sec_blob = cache.ingest_content(b"TOP_SECRET_KEY\n").unwrap();
        let cfg_blob = cache.ingest_content(b"[workspace]\n").unwrap();

        let grant = make_grant(&["src/"], &["", ".wot/"], &["secrets/"]);
        let proj = VirtioGuestProjector {
            ws_id: "ws-vm-1".into(),
            repo: "repo-1".into(),
            virtiofs_ro_base: td.path().join("virtio-ro"),
            grant,
            is_agent_session: true,
            protected: ProtectedPathMatcher::new::<[&str; 0], &str>([]).unwrap(),
        };

        let entries = vec![
            MountEntry {
                path: "src/lib.rs".into(),
                kind: MountEntryKind::File {
                    blob: src_blob,
                    exec: false,
                },
            },
            MountEntry {
                path: ".wot/config.toml".into(),
                kind: MountEntryKind::File {
                    blob: cfg_blob,
                    exec: false,
                },
            },
            MountEntry {
                path: "secrets/prod.key".into(),
                kind: MountEntryKind::File {
                    blob: sec_blob,
                    exec: false,
                },
            },
        ];
        let rep = proj.prepare_ro_base(&cache, &entries, None).unwrap();
        assert!(rep.written.contains(&"src/lib.rs".to_owned()));
        assert!(rep.written.contains(&".wot/config.toml".to_owned()));
        assert!(!proj.virtiofs_ro_base.join("secrets").exists(), "grant-denied subtree omitted");

        // Guest writes to allowed src/, forbidden .wot/, forbidden OWNERS, outside-grant docs/,
        // and a forbidden .git/config in its guest ext4 upper.
        let guest = GuestLayerAgent::open(
            td.path().join("guest-ext4/upper"),
            td.path().join("guest-ext4/scratch"),
            td.path().join("guest-state"),
        )
        .unwrap();
        fs::create_dir_all(guest.upper_dir().join("src")).unwrap();
        fs::write(guest.upper_dir().join("src/new.rs"), b"pub fn x() {}\n").unwrap();
        fs::create_dir_all(guest.upper_dir().join(".wot")).unwrap();
        fs::write(guest.upper_dir().join(".wot/config.toml"), b"evil").unwrap();
        fs::write(guest.upper_dir().join("OWNERS"), b"mallory").unwrap();
        fs::create_dir_all(guest.upper_dir().join("docs")).unwrap();
        fs::write(guest.upper_dir().join("docs/x.md"), b"out of rw").unwrap();
        fs::create_dir_all(guest.upper_dir().join(".git")).unwrap();
        fs::write(guest.upper_dir().join(".git/config"), b"bad").unwrap();
        fs::create_dir_all(guest.scratch_dir()).unwrap();
        fs::write(guest.scratch_dir().join("build.log"), b"ok\n").unwrap();

        // Round-trip over structured Frame protocol.
        let req = GuestRequest::CollectChanges {
            base: BTreeMap::new(),
            scratch_paths: vec!["target/".into()],
            unmounted_prefixes: vec!["secrets/".into()],
        };
        let frame_bytes = Frame::from_header(&req, Vec::new(), FrameLimits::default())
            .unwrap()
            .encode(FrameLimits::default())
            .unwrap();
        let mut out_buf = Vec::new();
        assert!(
            guest
                .serve_one_frame(&mut Cursor::new(&frame_bytes), &mut out_buf)
                .unwrap()
        );
        let reply_frame = read_frame(&mut Cursor::new(&out_buf), FrameLimits::default())
            .unwrap()
            .unwrap();
        let reply: GuestReply = reply_frame.header_as().unwrap();

        let filtered = proj.filter_and_ingest_changes(&cache, reply).unwrap();
        let accepted: Vec<_> = filtered.accepted.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(accepted, vec!["src/new.rs"]);
        let rejected: BTreeMap<_, _> = filtered
            .rejected
            .iter()
            .map(|r| (r.path.as_str(), r.code))
            .collect();
        assert_eq!(rejected.get(".wot/config.toml"), Some(&WireErrorCode::GrantDenied));
        assert_eq!(rejected.get("OWNERS"), Some(&WireErrorCode::GrantDenied));
        assert_eq!(rejected.get("docs/x.md"), Some(&WireErrorCode::GrantDenied));
        assert_eq!(rejected.get(".git"), Some(&WireErrorCode::PathInvalid));

        // Scratch collection.
        let sc = guest.handle_request(GuestRequest::CollectScratch {
            paths: vec!["build.log".into(), "../escape".into(), "missing".into()],
        });
        match sc {
            GuestReply::Scratch { files, missing } => {
                assert_eq!(files.len(), 1);
                assert_eq!(files[0].bytes, b"ok\n");
                assert_eq!(missing, vec!["../escape", "missing"]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn purge_epoch_scrubs_virtio_base_and_guest_ext4_over_protocol() {
        let td = tempfile::tempdir().unwrap();
        let cache = ObjectCache::open(CacheConfig::new(
            td.path().join("cache"),
            td.path().join("staging"),
            64 << 20,
        ))
        .unwrap();
        let secret_bytes = b"SECRET_API_TOKEN=999\n";
        let secret_blob = cache.ingest_content(secret_bytes).unwrap();
        let content_hash = ObjectId::hash_bytes(secret_bytes);

        let proj = VirtioGuestProjector {
            ws_id: "ws-vm-2".into(),
            repo: "repo-1".into(),
            virtiofs_ro_base: td.path().join("virtio-ro"),
            grant: DelegationGrant::full_user_grant(),
            is_agent_session: true,
            protected: ProtectedPathMatcher::new::<[&str; 0], &str>([]).unwrap(),
        };
        proj.prepare_ro_base(
            &cache,
            &[MountEntry {
                path: "env.txt".into(),
                kind: MountEntryKind::File {
                    blob: secret_blob,
                    exec: false,
                },
            }],
            None,
        )
        .unwrap();

        let guest = GuestLayerAgent::open(
            td.path().join("guest-ext4/upper"),
            td.path().join("guest-ext4/scratch"),
            td.path().join("guest-state"),
        )
        .unwrap();
        fs::write(guest.upper_dir().join("copied_env.txt"), secret_bytes).unwrap();
        fs::write(guest.scratch_dir().join("leaked.tmp"), secret_bytes).unwrap();

        let tomb = EpochTomb {
            epoch: 5,
            blob_id: secret_blob,
            scrubbed_chunks: vec![],
        };
        let host_record = PurgeRecord {
            id: secret_blob,
            epoch: 5,
            content_size: Some(secret_bytes.len() as u64),
            content_hash: Some(content_hash),
        };
        let (host_rep, _) = VirtioGuestProjector::scrub_on_purge::<Cursor<&[u8]>, Vec<u8>>(
            &cache,
            5,
            std::slice::from_ref(&tomb),
            std::slice::from_ref(&host_record),
            None,
        )
        .unwrap();
        assert!(
            host_rep
                .workspace_files_stubbed
                .iter()
                .any(|(w, p)| w == "ws-vm-2-virtio-base" && p == "env.txt")
        );
        assert_eq!(fs::read(proj.virtiofs_ro_base.join("env.txt")).unwrap(), PURGED_STUB);

        // Now deliver to guest via structured frame.
        let req = GuestRequest::ApplyPurgeTombs {
            brain_purge_epoch: 5,
            tombs: vec![tomb],
            records: vec![host_record],
        };
        let in_bytes = Frame::from_header(&req, Vec::new(), FrameLimits::default())
            .unwrap()
            .encode(FrameLimits::default())
            .unwrap();
        let mut out_bytes = Vec::new();
        guest
            .serve_one_frame(&mut Cursor::new(&in_bytes), &mut out_bytes)
            .unwrap();
        let rep: GuestReply = read_frame(&mut Cursor::new(&out_bytes), FrameLimits::default())
            .unwrap()
            .unwrap()
            .header_as()
            .unwrap();
        match rep {
            GuestReply::Purged {
                local_purge_epoch,
                stubbed_paths,
            } => {
                assert_eq!(local_purge_epoch, 5);
                assert_eq!(stubbed_paths, vec!["copied_env.txt", "leaked.tmp"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(fs::read(guest.upper_dir().join("copied_env.txt")).unwrap(), PURGED_STUB);
        assert_eq!(fs::read(guest.scratch_dir().join("leaked.tmp")).unwrap(), PURGED_STUB);
    }

    #[test]
    fn scrub_on_purge_fails_closed_on_unexpected_guest_reply() {
        use std::io::Cursor;

        let td = tempfile::tempdir().unwrap();
        let cache = ObjectCache::open(wot_cache_mount::CacheConfig::new(
            td.path().join("cache"),
            td.path().join("staging"),
            16 << 20,
        ))
        .unwrap();
        let bogus_reply = GuestReply::Pong {
            local_purge_epoch: 99,
            overlay_bytes: 0,
            scratch_bytes: 0,
        };
        let frame_bytes = Frame::from_header(&bogus_reply, Vec::new(), FrameLimits::default())
            .unwrap()
            .encode(FrameLimits::default())
            .unwrap();
        let mut r = Cursor::new(frame_bytes);
        let mut w = Vec::new();
        let err = VirtioGuestProjector::scrub_on_purge(&cache, 1, &[], &[], Some((&mut w, &mut r)))
            .unwrap_err();
        assert!(matches!(err, VirtioGuestError::GuestRemote { .. }));
    }
}
