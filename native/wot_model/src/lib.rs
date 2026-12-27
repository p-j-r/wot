//! Wot data model: RFC 8949 CBOR, tagged objects, random-first `k..z` change IDs,
//! FastCDC chunking, §4.3 path rules, Unicode 16.0 case folding, and principals.

pub mod casefold;
pub mod cbor;
pub mod change_id;
pub mod fastcdc;
#[cfg(feature = "kek")]
pub mod kek;
pub mod objects;
pub mod paths;
pub mod principal;

pub use casefold::{CaseCollision, UNICODE_VERSION, detect_case_collisions, nfc_case_fold};
pub use cbor::{
    CborError, CborInt, CborValue, IntKeyMap, IntMapReader, REF_GENESIS_DOMAIN, REF_LOG_DOMAIN,
    ref_genesis_sha256, ref_log_entry_sha256,
};
pub use change_id::{
    ChangeId, ChangeIdError, FULL_K_TO_Z_LEN, K_TO_Z_ALPHABET, MIN_DISPLAY_PREFIX_LEN,
    OpenChangeIndex, PrefixResolveError, resolve_k_to_z_prefix,
};
pub use fastcdc::{
    CHUNK_MIN_BYTES, ChunkedBlob, FASTCDC_AVG_BYTES, FASTCDC_MAX_BYTES, FASTCDC_MIN_BYTES,
    FastCdcError, MAX_BLOB_BYTES, chunk_blob_bytes, chunk_blob_reader,
};
pub use objects::{
    ACTION_RESULT_SIGN_DOMAIN, ActionEnvVar, ActionKind, ActionObject, ActionResultCore,
    ActionResultObject, BlobChunkRef, BlobObject, CanonicalGitExtra, ChangeStatus, ChangedEntry,
    ChangedOp, ChunkObject, CoAuthor, ConflictObject, ConflictRole, ConflictSide, DiagnosticItem,
    DiagnosticSeverity, EntryId, EntryKind, GitExtraHeader, GitUnusualMode, ObjectError, ObjectTag,
    Platform, Provenance, PushPolicy, RevisionObject, Timestamps, ToolchainSpec, ToolchainTool,
    TreeEntry, TreeObject, Verdict, WotObject, parse_diagnostics_json, serialize_diagnostics_json,
};
pub use paths::{
    MAX_TREE_ENTRIES, PathValidationError, ProtectedPathMatcher, SENTINEL_WOT_WS,
    ScratchPathMatcher, TreeAuditWarnings, WindowsUnsafePath, audit_tree_paths,
    check_windows_unsafe, is_builtin_protected_path, is_forbidden_git_component,
    is_forbidden_wot_ws_component, normalize_scratch_pattern, validate_raw_repo_path_bytes,
    validate_repo_id, validate_repo_path, validate_scratch_pattern, validate_strict_api_path,
    validate_symlink_target,
};
pub use principal::{
    ByChain, DEFAULT_HARDWARE_LOGIN_FRESH_SECS, DelegationGrant, PrincipalError, PrincipalKind,
    RESERVED_BRAIN_USER_ID, RepoScope, SessionContext, ViaEntry, can_self_approve,
    check_owner_action, verify_attribution,
};
