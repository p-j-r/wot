//! `wot_cache_mount` — the machine object cache, CoW/plain workspace materialization, staging,
//! `mtime_ns` ledger, quota monitor and `sccache` proxy shared by `wot-node` (agents, CI) and
//! `wot _daemon` (users' computers).
//!
//! Plan references: §5.1 (where things run), §5.3 (purge), §8.1/§8.2 (workspaces, adapters,
//! limits), §10 (caching), §15 (security).
//!
//! Invariants enforced here:
//! * Cached objects are **never hardlinked** into workspaces: every checkout file is its own
//!   inode (reflink/`clonefile` or a plain copy), so editing or `chmod`ing a workspace file can
//!   never change a stored object.
//! * Everything that crosses a machine boundary is verified against its `blake3:` id with
//!   64 KiB (`chunk_log = 6`) `bao-tree` proofs before it enters the cache.
//! * A `purge_epoch` handshake physically deletes purged blobs from both cache tiers, staging
//!   and every registered materialized workspace (replaced by a `[PURGED]` stub).

use std::io;

use thiserror::Error;
use wot_proto::{BaoError, ObjectId, WireErrorCode};

pub mod cache;
pub mod cow;
pub mod mtime;
pub mod plain;
pub mod quota;
pub mod sccache_proxy;
pub mod staging;

pub use cache::{
    CacheConfig, CacheStats, EpochTomb, IngestSession, ObjectCache, PURGED_STUB, PurgeRecord,
    RegisteredWorkspace, ScrubReport, Tier, WorkspaceKind,
};
pub use cow::{
    AclMask, ClonePolicy, CloneMethod, HostFs, MaterializeOptions, MaterializeReport, MountEntry,
    MountEntryKind, Refusal, RefusalReason, SymlinkMode, clone_file, clone_file_with,
    materialize_tree, native_clone_available,
};
pub use mtime::{LedgerEvent, MtimeLedger};
pub use plain::{
    BaseEntry, ChangeKind, ScanOptions, ScanRejection, ScanReport, ScannedChange,
    WorkspaceIgnoreMatcher, content_blob_id, copy_file_plain, scan_workspace_changes,
};
pub use quota::{
    DEFAULT_HARD_BYTES, DEFAULT_POLL_INTERVAL_MS, DEFAULT_SOFT_BYTES, PollerHandle, QuotaAction,
    QuotaConfig, QuotaMonitor, QuotaReport, QuotaVerdict, UsageMeasure, dir_usage_bytes,
    kill_process_group,
};
#[cfg(unix)]
pub use sccache_proxy::{ProxyServer, serve_unix};
pub use sccache_proxy::{
    BuildContext, HitSource, MemorySharedSccache, PutOutcome, SandboxProvenance, SccacheProxy,
    SharedDenial, SharedSccache,
};
pub use staging::{FsyncMode, StagedFile, StagingArea};

/// Whether a workspace is an agent's (`agent_managed`) or a user's (`user_workstation`) (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    /// A workspace on a compute host: `4 GiB` soft and `16 GiB` hard quotas apply.
    AgentManaged,
    /// A workspace on a user's computer: soft warnings only, **no** `16 GiB` hard kill (§8.2).
    UserWorkstation,
}

/// Errors from cache, staging, materialization, quota and sccache operations.
#[derive(Debug, Error)]
pub enum CacheMountError {
    /// Underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// The requested content was physically purged (`wot purge`). Reads show `[PURGED]`.
    #[error("object {0} was purged (epoch_tomb)")]
    Purged(ObjectId),
    /// The object is not (or no longer) in the cache.
    #[error("object {0} not found in cache")]
    NotFound(ObjectId),
    /// `bao-tree` verification failed (the exact chunk index is inside the error).
    #[error("bao verification failed: {0}")]
    Bao(#[from] BaoError),
    /// Bytes did not hash to the expected `blake3:` id.
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        /// The id that was promised.
        expected: ObjectId,
        /// The id of the bytes actually received.
        actual: ObjectId,
    },
    /// An object could not be decoded or is semantically invalid.
    #[error("invalid object: {0}")]
    Object(String),
    /// A path was refused (§4.3): escaping symlink, `.git`, `.wot-ws`, Windows-unsafe name...
    #[error("path `{path}` refused: {reason}")]
    PathRefused {
        /// The refused repository path.
        path: String,
        /// Why.
        reason: String,
    },
    /// An agent workspace exceeded its hard quota (`ENOSPC`).
    #[error("workspace {ws_id} exceeded the hard quota ({used} >= {hard} bytes): ENOSPC")]
    Enospc {
        /// Workspace id.
        ws_id: String,
        /// Bytes in use.
        used: u64,
        /// Hard limit.
        hard: u64,
    },
    /// The machine's `local_purge_epoch` is behind the brain's: it must scrub before reading
    /// remotely or syncing again.
    #[error("purge epoch {local} is behind brain epoch {brain}: scrub required before sync")]
    PurgeSyncRequired {
        /// Local epoch.
        local: u64,
        /// Brain epoch.
        brain: u64,
    },
    /// A shared-cache write was refused (missing `sign_results`, not a `main` build, not a
    /// single-use sandbox).
    #[error("shared cache write refused: {0}")]
    SharedWriteRefused(String),
    /// Persisted state could not be read or written.
    #[error("state error: {0}")]
    State(String),
}

impl CacheMountError {
    /// Map to the §21.2 wire error code.
    #[must_use]
    pub fn wire_code(&self) -> WireErrorCode {
        match self {
            Self::Purged(_) => WireErrorCode::Purged,
            Self::NotFound(_) => WireErrorCode::MissingObject,
            Self::Enospc { .. } => WireErrorCode::Enospc,
            Self::PathRefused { .. } => WireErrorCode::PathInvalid,
            Self::PurgeSyncRequired { .. } => WireErrorCode::PurgedContentPresent,
            Self::SharedWriteRefused(_) => WireErrorCode::CapabilityMissing,
            _ => WireErrorCode::MissingObject,
        }
    }
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, CacheMountError>;

/// Current wall-clock time in nanoseconds since the Unix epoch.
#[must_use]
pub fn now_ns() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}
