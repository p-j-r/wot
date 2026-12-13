//! `wot-git`: the Wot ⇄ git bridge (§12). A separate `gix`-based process/library that
//!
//! * imports local repositories, bare repositories and `git bundle` files **without ever running
//!   hooks, smudge/clean filters, fsmonitor or any external program** (objects are read straight
//!   from the object database; configuration is isolated),
//! * enforces every §4.3 path rule *before* a single object is written (`sanitize`),
//! * keeps everything Wot does not model itself in `git_map` / `git_meta_hash` (`meta`) so that an
//!   imported commit exports back to a **byte-identical SHA-1**,
//! * exports Wot revisions (imported or native) back to git with `Co-authored-by:` and
//!   `Wot-Session:` trailers on native revisions, `--force-with-lease`-style ref safety and the
//!   `allow_direct_push` forward reconciliation helper (`export`),
//! * and speaks the `eh` §2.2 framed protocol on stdin/stdout (`worker`).

pub mod changes;
pub mod export;
pub mod import;
pub mod meta;
pub mod sanitize;
pub mod source;
pub mod worker;

use std::fmt::Display;

use thiserror::Error;
use wot_model::{CborError, ObjectError};
use wot_proto::WireErrorCode;
use wot_store::StoreError;

pub use sanitize::{Violation, ViolationKind};

/// Errors produced by the git bridge.
#[derive(Debug, Error)]
pub enum GitError {
    /// Opening or reading a git repository / bundle failed.
    #[error("git repository error: {0}")]
    Repo(String),
    /// Wot store failure.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Wot object model failure.
    #[error("object error: {0}")]
    Model(#[from] ObjectError),
    /// CBOR failure.
    #[error("cbor error: {0}")]
    Cbor(#[from] CborError),
    /// Filesystem failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// One or more §4.3 violations; **nothing was written**.
    #[error("rejected by §4.3 sanitizer ({} violation(s)); first: {}", .0.len(), .0.first().map(ToString::to_string).unwrap_or_default())]
    Rejected(Vec<Violation>),
    /// The git object cannot be represented so that it exports byte-identically.
    #[error("cannot round-trip git object {oid}: {why}")]
    RoundTrip { oid: String, why: String },
    /// A `--force-with-lease` style compare-and-swap failed.
    #[error("lease rejected: {0}")]
    LeaseRejected(String),
    /// Something requested does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// Unsupported input (sha256 repositories, bundle prerequisites, ...).
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Bad caller input.
    #[error("invalid argument: {0}")]
    Invalid(String),
}

impl GitError {
    /// Map to a §21.2 wire error code.
    #[must_use]
    pub fn wire_code(&self) -> WireErrorCode {
        match self {
            Self::Rejected(v) => v
                .first()
                .map_or(WireErrorCode::PathInvalid, |v| v.kind.wire_code()),
            Self::Store(e) => e.wire_error_code(),
            Self::LeaseRejected(_) => WireErrorCode::LeaseRejected,
            Self::NotFound(_) => WireErrorCode::NotFound,
            Self::Io(_) => WireErrorCode::Enospc,
            Self::Repo(_) | Self::Unsupported(_) | Self::Invalid(_) | Self::Cbor(_) => {
                WireErrorCode::PathInvalid
            }
            Self::Model(_) | Self::RoundTrip { .. } => WireErrorCode::MissingObject,
        }
    }
}

/// Result alias for the bridge.
pub type Result<T> = std::result::Result<T, GitError>;

/// Convert any displayable `gix` error into [`GitError::Repo`].
pub fn gx<E: Display>(e: E) -> GitError {
    GitError::Repo(e.to_string())
}

/// A raw SHA-1 git object ID.
pub type GitOid = [u8; 20];

/// Parse a 40-character hex git object ID.
pub fn parse_oid(hex_str: &str) -> Result<GitOid> {
    let mut out = [0u8; 20];
    if hex_str.len() != 40 {
        return Err(GitError::Invalid(format!(
            "not a 40-hex git oid: `{hex_str}`"
        )));
    }
    hex::decode_to_slice(hex_str, &mut out)
        .map_err(|_| GitError::Invalid(format!("not a 40-hex git oid: `{hex_str}`")))?;
    Ok(out)
}

/// Lowercase hex of a git object ID.
#[must_use]
pub fn oid_hex(oid: &GitOid) -> String {
    hex::encode(oid)
}
