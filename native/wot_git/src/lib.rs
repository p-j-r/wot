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
//! * and speaks the §2.2 framed protocol on stdin/stdout (`worker`).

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
pub use worker::dispatch_git_op;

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
    /// Unsupported input (unknown hash format, bundle prerequisites, ...).
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Git object digest collision (`sha1dc` or `git_map` raw-byte mismatch).
    #[error("git hash collision or integrity mismatch for {oid}: {why}")]
    Collision { oid: String, why: String },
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
            Self::Collision { .. } => WireErrorCode::CasMismatch,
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

/// Git object hash format supported by the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GitHashKind {
    Sha1,
    Sha256,
}

impl GitHashKind {
    /// Digest length in raw bytes (`20` for SHA-1, `32` for SHA-256).
    #[must_use]
    pub const fn len_bytes(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    /// Digest length in lowercase hex characters (`40` for SHA-1, `64` for SHA-256).
    #[must_use]
    pub const fn len_hex(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    /// Git config / bundle capability name (`"sha1"` or `"sha256"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    /// Parse `"sha1"` or `"sha256"`.
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            other => Err(GitError::Unsupported(format!(
                "unsupported git object-format `{other}`"
            ))),
        }
    }

    /// Convert to `gix::hash::Kind`.
    #[must_use]
    pub const fn to_gix(self) -> gix::hash::Kind {
        match self {
            Self::Sha1 => gix::hash::Kind::Sha1,
            Self::Sha256 => gix::hash::Kind::Sha256,
        }
    }

    /// Convert from `gix::hash::Kind`.
    pub fn from_gix(k: gix::hash::Kind) -> Result<Self> {
        match k {
            gix::hash::Kind::Sha1 => Ok(Self::Sha1),
            gix::hash::Kind::Sha256 => Ok(Self::Sha256),
            #[allow(unreachable_patterns)]
            other => Err(GitError::Unsupported(format!(
                "unsupported git hash kind `{other}`"
            ))),
        }
    }

    /// Well-known empty tree OID for this hash format.
    #[must_use]
    pub const fn empty_tree(self) -> GitOid {
        match self {
            Self::Sha1 => crate::source::EMPTY_TREE_SHA1,
            Self::Sha256 => crate::source::EMPTY_TREE_SHA256,
        }
    }
}

/// A raw git object ID (20-byte SHA-1 or 32-byte SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GitOid {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

impl GitOid {
    /// Hash algorithm of this OID.
    #[must_use]
    pub const fn kind(&self) -> GitHashKind {
        match self {
            Self::Sha1(_) => GitHashKind::Sha1,
            Self::Sha256(_) => GitHashKind::Sha256,
        }
    }

    /// Raw digest bytes (`20` or `32`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(b) => b,
            Self::Sha256(b) => b,
        }
    }

    /// Construct from a 20-byte (SHA-1) or 32-byte (SHA-256) slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            20 => {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(bytes);
                Ok(Self::Sha1(arr))
            }
            32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(bytes);
                Ok(Self::Sha256(arr))
            }
            other => Err(GitError::Invalid(format!(
                "git oid must be 20 or 32 bytes, got {other}"
            ))),
        }
    }

    /// Lowercase hex encoding (`40` or `64` chars).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.as_bytes())
    }
}

impl From<[u8; 20]> for GitOid {
    fn from(value: [u8; 20]) -> Self {
        Self::Sha1(value)
    }
}

impl From<[u8; 32]> for GitOid {
    fn from(value: [u8; 32]) -> Self {
        Self::Sha256(value)
    }
}

/// Parse a 40-character (SHA-1) or 64-character (SHA-256) hex git object ID.
pub fn parse_oid(hex_str: &str) -> Result<GitOid> {
    match hex_str.len() {
        40 => {
            let mut out = [0u8; 20];
            hex::decode_to_slice(hex_str, &mut out)
                .map_err(|_| GitError::Invalid(format!("not a 40-hex git oid: `{hex_str}`")))?;
            Ok(GitOid::Sha1(out))
        }
        64 => {
            let mut out = [0u8; 32];
            hex::decode_to_slice(hex_str, &mut out)
                .map_err(|_| GitError::Invalid(format!("not a 64-hex git oid: `{hex_str}`")))?;
            Ok(GitOid::Sha256(out))
        }
        _ => Err(GitError::Invalid(format!(
            "not a 40- or 64-hex git oid: `{hex_str}`"
        ))),
    }
}

/// Lowercase hex of a git object ID.
#[must_use]
pub fn oid_hex(oid: &GitOid) -> String {
    oid.to_hex()
}
