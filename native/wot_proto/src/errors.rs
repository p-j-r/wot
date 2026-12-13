//! Wire error codes (§21.2) and CLI exit codes (§21.3).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// CLI and protocol exit codes aligned with `eh` §7.2 and Wot §21.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    /// Success (`0`).
    Ok = 0,
    /// Domain error (`1`).
    DomainError = 1,
    /// Command-line syntax error (`2`).
    CliSyntax = 2,
    /// Permission, grant, or access denied (`3`).
    PermissionDenied = 3,
    /// Budget or quota exceeded (`ENOSPC` / `EIO`) (`4`).
    BudgetOrQuota = 4,
    /// Timeout or transport error (`5`).
    TimeoutOrTransport = 5,
}

impl ExitCode {
    /// Return the numeric exit code (`0..=5`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Convert to `std::process::ExitCode`.
    #[must_use]
    pub fn into_process_exit_code(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self.as_u8())
    }
}

impl From<ExitCode> for u8 {
    fn from(code: ExitCode) -> Self {
        code.as_u8()
    }
}

/// All 26 wire protocol error codes specified in §21.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireErrorCode {
    /// Requested entity or path was not found.
    NotFound,
    /// Compare-and-swap precondition failed.
    CasMismatch,
    /// Referenced content-addressed object is missing.
    MissingObject,
    /// Caller's `eh_grant` / delegation grant denies the operation.
    GrantDenied,
    /// Repository access list denies the operation.
    AclDenied,
    /// Missing, expired, or invalid authentication credential.
    Unauthenticated,
    /// Requested content was physically purged (`wot purge`).
    Purged,
    /// Lease check failed or expired.
    LeaseRejected,
    /// Reconnecting host still holds purged content at a stale `purge_epoch`.
    PurgedContentPresent,
    /// Path violated §4.3 safety rules.
    PathInvalid,
    /// Filename collides under NFC + Unicode 16 Simple Case Folding or is non-UTF-8.
    CaseCollision,
    /// Blob (`> 256 MiB`) or tree entry (`> 250,000`) limit exceeded.
    SizeLimitExceeded,
    /// Exact match predicate matched more than one occurrence.
    ExactMatchAmbiguous,
    /// Exact match predicate matched zero occurrences.
    ExactMatchMissing,
    /// `k..z` change-ID prefix matched multiple candidate changes.
    AmbiguousPrefix,
    /// Change is waiting on an unlanded parent change.
    WaitingOnParent,
    /// Required check failed.
    CheckFailed,
    /// Required `OWNERS` approval is missing.
    OwnersApprovalMissing,
    /// Disk full / out of space or storage I/O quota exceeded.
    Enospc,
    /// Wire frame exceeded `MAX_CONTROL_FRAME` or `MAX_STREAM_CHUNK`.
    FrameTooLarge,
    /// Central brain could not be reached.
    BrainUnreachable,
    /// Path uses reserved Windows names or forbidden characters.
    WindowsUnsafePath,
    /// Owner action attempted from an agent session or `tokens_file` token.
    UserSessionRequired,
    /// Action requires a recent FIDO2 hardware-key sign-in with `UP`.
    HardwareKeyRequired,
    /// Paired machine lacks required capability (e.g. `sign_results` or `host`).
    CapabilityMissing,
    /// Pushed revision's `by` matches neither the pushing session nor a predecessor.
    AttributionMismatch,
}

impl WireErrorCode {
    /// All 26 canonical wire error codes in §21.2 order.
    pub const ALL: [WireErrorCode; 26] = [
        Self::NotFound,
        Self::CasMismatch,
        Self::MissingObject,
        Self::GrantDenied,
        Self::AclDenied,
        Self::Unauthenticated,
        Self::Purged,
        Self::LeaseRejected,
        Self::PurgedContentPresent,
        Self::PathInvalid,
        Self::CaseCollision,
        Self::SizeLimitExceeded,
        Self::ExactMatchAmbiguous,
        Self::ExactMatchMissing,
        Self::AmbiguousPrefix,
        Self::WaitingOnParent,
        Self::CheckFailed,
        Self::OwnersApprovalMissing,
        Self::Enospc,
        Self::FrameTooLarge,
        Self::BrainUnreachable,
        Self::WindowsUnsafePath,
        Self::UserSessionRequired,
        Self::HardwareKeyRequired,
        Self::CapabilityMissing,
        Self::AttributionMismatch,
    ];

    /// Return the canonical `snake_case` wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::CasMismatch => "cas_mismatch",
            Self::MissingObject => "missing_object",
            Self::GrantDenied => "grant_denied",
            Self::AclDenied => "acl_denied",
            Self::Unauthenticated => "unauthenticated",
            Self::Purged => "purged",
            Self::LeaseRejected => "lease_rejected",
            Self::PurgedContentPresent => "purged_content_present",
            Self::PathInvalid => "path_invalid",
            Self::CaseCollision => "case_collision",
            Self::SizeLimitExceeded => "size_limit_exceeded",
            Self::ExactMatchAmbiguous => "exact_match_ambiguous",
            Self::ExactMatchMissing => "exact_match_missing",
            Self::AmbiguousPrefix => "ambiguous_prefix",
            Self::WaitingOnParent => "waiting_on_parent",
            Self::CheckFailed => "check_failed",
            Self::OwnersApprovalMissing => "owners_approval_missing",
            Self::Enospc => "enospc",
            Self::FrameTooLarge => "frame_too_large",
            Self::BrainUnreachable => "brain_unreachable",
            Self::WindowsUnsafePath => "windows_unsafe_path",
            Self::UserSessionRequired => "user_session_required",
            Self::HardwareKeyRequired => "hardware_key_required",
            Self::CapabilityMissing => "capability_missing",
            Self::AttributionMismatch => "attribution_mismatch",
        }
    }

    /// Map this wire error code to its §21.3 CLI exit code (`1`, `3`, `4`, or `5`).
    #[must_use]
    pub const fn exit_code(self) -> ExitCode {
        match self {
            // Permission, grant or access denied (exit 3)
            Self::GrantDenied
            | Self::AclDenied
            | Self::Unauthenticated
            | Self::UserSessionRequired
            | Self::HardwareKeyRequired
            | Self::CapabilityMissing
            | Self::AttributionMismatch => ExitCode::PermissionDenied,

            // Budget or quota exceeded (ENOSPC / EIO) (exit 4)
            Self::Enospc => ExitCode::BudgetOrQuota,

            // Timeout or transport error (exit 5)
            Self::BrainUnreachable | Self::FrameTooLarge => ExitCode::TimeoutOrTransport,

            // Domain errors (exit 1)
            Self::NotFound
            | Self::CasMismatch
            | Self::MissingObject
            | Self::Purged
            | Self::LeaseRejected
            | Self::PurgedContentPresent
            | Self::PathInvalid
            | Self::CaseCollision
            | Self::SizeLimitExceeded
            | Self::ExactMatchAmbiguous
            | Self::ExactMatchMissing
            | Self::AmbiguousPrefix
            | Self::WaitingOnParent
            | Self::CheckFailed
            | Self::OwnersApprovalMissing
            | Self::WindowsUnsafePath => ExitCode::DomainError,
        }
    }
}

impl fmt::Display for WireErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown `WireErrorCode` string.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("unknown wire error code `{0}`")]
pub struct ParseWireErrorCodeError(pub String);

impl FromStr for WireErrorCode {
    type Err = ParseWireErrorCodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "not_found" => Ok(Self::NotFound),
            "cas_mismatch" => Ok(Self::CasMismatch),
            "missing_object" => Ok(Self::MissingObject),
            "grant_denied" => Ok(Self::GrantDenied),
            "acl_denied" => Ok(Self::AclDenied),
            "unauthenticated" => Ok(Self::Unauthenticated),
            "purged" => Ok(Self::Purged),
            "lease_rejected" => Ok(Self::LeaseRejected),
            "purged_content_present" => Ok(Self::PurgedContentPresent),
            "path_invalid" => Ok(Self::PathInvalid),
            "case_collision" => Ok(Self::CaseCollision),
            "size_limit_exceeded" => Ok(Self::SizeLimitExceeded),
            "exact_match_ambiguous" => Ok(Self::ExactMatchAmbiguous),
            "exact_match_missing" => Ok(Self::ExactMatchMissing),
            "ambiguous_prefix" => Ok(Self::AmbiguousPrefix),
            "waiting_on_parent" => Ok(Self::WaitingOnParent),
            "check_failed" => Ok(Self::CheckFailed),
            "owners_approval_missing" => Ok(Self::OwnersApprovalMissing),
            "enospc" => Ok(Self::Enospc),
            "frame_too_large" => Ok(Self::FrameTooLarge),
            "brain_unreachable" => Ok(Self::BrainUnreachable),
            "windows_unsafe_path" => Ok(Self::WindowsUnsafePath),
            "user_session_required" => Ok(Self::UserSessionRequired),
            "hardware_key_required" => Ok(Self::HardwareKeyRequired),
            "capability_missing" => Ok(Self::CapabilityMissing),
            "attribution_mismatch" => Ok(Self::AttributionMismatch),
            _ => Err(ParseWireErrorCodeError(s.to_owned())),
        }
    }
}

/// Structured wire error payload `{ "code": "<enum>", "msg": "..." }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireError {
    /// Machine-readable wire error code.
    pub code: WireErrorCode,
    /// Human-readable message (including actionable fix hints where applicable).
    pub msg: String,
}

impl WireError {
    /// Construct a new `WireError`.
    #[must_use]
    pub fn new(code: WireErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }

    /// Convenience accessor for the mapped CLI exit code.
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        self.code.exit_code()
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.msg)
    }
}

impl std::error::Error for WireError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_26_error_codes_roundtrip_and_map_exit_codes() {
        assert_eq!(WireErrorCode::ALL.len(), 26);
        let mut seen = HashSet::new();
        for code in WireErrorCode::ALL {
            let s = code.as_str();
            assert!(seen.insert(s), "duplicate error code string {s}");
            assert_eq!(WireErrorCode::from_str(s).unwrap(), code);
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{s}\""));
            let back: WireErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code);
            let exit = code.exit_code().as_u8();
            assert!(matches!(exit, 1 | 3 | 4 | 5));
        }
        assert_eq!(
            WireErrorCode::UserSessionRequired.exit_code(),
            ExitCode::PermissionDenied
        );
        assert_eq!(
            WireErrorCode::HardwareKeyRequired.exit_code(),
            ExitCode::PermissionDenied
        );
        assert_eq!(WireErrorCode::Enospc.exit_code(), ExitCode::BudgetOrQuota);
        assert_eq!(
            WireErrorCode::BrainUnreachable.exit_code(),
            ExitCode::TimeoutOrTransport
        );
        assert_eq!(
            WireErrorCode::FrameTooLarge.exit_code(),
            ExitCode::TimeoutOrTransport
        );
        assert_eq!(
            WireErrorCode::CasMismatch.exit_code(),
            ExitCode::DomainError
        );
    }
}
