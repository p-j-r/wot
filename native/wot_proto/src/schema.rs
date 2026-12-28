//! Canonical Wot Web & Control-Plane API schema IR, error mappings,
//! allowlisted projection field masks, batch cost accounting, JSON Schema,
//! and TypeScript SDK generation (§3).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::errors::WireErrorCode;
use crate::ops::WIRE_PROTOCOL_VERSION;

/// Schema release version tag embedded in IR, JSON Schema, and TypeScript SDK.
pub const API_SCHEMA_VERSION: &str = "wot-api-0.5.0";

/// Hard upper bound on sub-requests inside one `POST /api/v1/batch`.
pub const MAX_BATCH_ITEMS: usize = 16;

/// Hard upper bound on weighted cost units inside one `POST /api/v1/batch`.
pub const MAX_BATCH_COST: u16 = 32;

/// Allowed parameter types in canonical schema definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcParamKind {
    String,
    Integer,
    Boolean,
    ObjectId,
    Uuid,
    AtSelector,
    StringArray,
    JsonObject,
    JsonValue,
}

/// Which client channels may invoke an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcChannel {
    /// Available to CLI, internal daemon IPC, and Web gateway.
    Shared,
    /// Dedicated to web/HTTP gateway workflows.
    WebOnly,
    /// Restricted to local CLI / paired machine / brain-internal channels.
    InternalOrCli,
}

/// Single named RPC parameter specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcParamSpec {
    pub name: String,
    pub required: bool,
    pub kind: RpcParamKind,
    pub description: String,
}

/// Canonical specification of one control-plane / web RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcOpSpec {
    pub name: String,
    pub mutating: bool,
    /// Weighted read cost in `POST /api/v1/batch`; `None` means rejected inside batches.
    pub batch_cost: Option<u16>,
    /// True if eligible for lock-free routing over `--read-sock`.
    pub read_plane_eligible: bool,
    /// True if the op must never run from an agent-delegated token.
    pub requires_user_session: bool,
    /// True if repo policy may require a recent WebAuthn/FIDO2 UP step-up.
    pub hardware_key_check: bool,
    pub supports_cursor: bool,
    pub channel: RpcChannel,
    pub default_fields: Vec<String>,
    pub allowed_fields: Vec<String>,
    pub params: Vec<RpcParamSpec>,
    pub description: String,
}

/// Canonical mapping for every `WireErrorCode` onto HTTP status and retry guidance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireErrorMapping {
    pub code: WireErrorCode,
    pub code_str: String,
    pub http_status: u16,
    pub exit_code: u8,
    pub retryable: bool,
    pub client_action: String,
}

/// HTTP/SSE edge error code emitted directly by `wot-web` (never forged as a wire op error).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeErrorSpec {
    pub code: String,
    pub http_status: u16,
    pub retryable: bool,
    pub description: String,
}

/// Canonical Server-Sent Events (SSE) stream message schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEventSpec {
    pub event: String,
    pub payload_fields: Vec<String>,
    pub acl_scoped: bool,
    pub redacted_for_non_owners: bool,
    pub description: String,
}

/// Complete machine-readable API Schema IR exported by `wot_proto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiSchemaIr {
    pub schema_version: String,
    pub wire_protocol_version: u8,
    pub max_batch_items: usize,
    pub max_batch_cost: u16,
    pub ops: Vec<RpcOpSpec>,
    pub wire_errors: Vec<WireErrorMapping>,
    pub edge_errors: Vec<EdgeErrorSpec>,
    pub sse_events: Vec<SseEventSpec>,
}

fn p(name: &str, required: bool, kind: RpcParamKind, description: &str) -> RpcParamSpec {
    RpcParamSpec {
        name: name.to_owned(),
        required,
        kind,
        description: description.to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn read_op(
    name: &str,
    batch_cost: u16,
    read_plane_eligible: bool,
    supports_cursor: bool,
    channel: RpcChannel,
    default_fields: &[&str],
    allowed_fields: &[&str],
    params: Vec<RpcParamSpec>,
    description: &str,
) -> RpcOpSpec {
    RpcOpSpec {
        name: name.to_owned(),
        mutating: false,
        batch_cost: Some(batch_cost),
        read_plane_eligible,
        requires_user_session: false,
        hardware_key_check: false,
        supports_cursor,
        channel,
        default_fields: default_fields.iter().map(|s| (*s).to_owned()).collect(),
        allowed_fields: allowed_fields.iter().map(|s| (*s).to_owned()).collect(),
        params,
        description: description.to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_op(
    name: &str,
    requires_user_session: bool,
    hardware_key_check: bool,
    channel: RpcChannel,
    default_fields: &[&str],
    allowed_fields: &[&str],
    params: Vec<RpcParamSpec>,
    description: &str,
) -> RpcOpSpec {
    RpcOpSpec {
        name: name.to_owned(),
        mutating: true,
        batch_cost: None,
        read_plane_eligible: false,
        requires_user_session,
        hardware_key_check,
        supports_cursor: false,
        channel,
        default_fields: default_fields.iter().map(|s| (*s).to_owned()).collect(),
        allowed_fields: allowed_fields.iter().map(|s| (*s).to_owned()).collect(),
        params,
        description: description.to_owned(),
    }
}

/// Map a [`WireErrorCode`] to its canonical HTTP status code, retryability, and client action hint.
#[must_use]
pub fn map_wire_error(code: WireErrorCode) -> WireErrorMapping {
    let (http_status, retryable, client_action) = match code {
        WireErrorCode::NotFound => (404, false, "none"),
        WireErrorCode::CasMismatch => (409, true, "refetch_and_retry"),
        WireErrorCode::MissingObject => (404, false, "none"),
        WireErrorCode::GrantDenied => (403, false, "request_expanded_grant"),
        WireErrorCode::AclDenied => (403, false, "none"),
        WireErrorCode::Unauthenticated => (401, false, "reauthenticate"),
        WireErrorCode::Purged => (410, false, "tombstone_notice"),
        WireErrorCode::LeaseRejected => (409, true, "renew_lease"),
        WireErrorCode::PurgedContentPresent => (409, true, "scrub_and_resync"),
        WireErrorCode::PathInvalid => (400, false, "fix_request"),
        WireErrorCode::CaseCollision => (409, false, "rename_path"),
        WireErrorCode::SizeLimitExceeded => (413, false, "use_streaming_or_tier2"),
        WireErrorCode::ExactMatchAmbiguous => (409, false, "narrow_predicate"),
        WireErrorCode::ExactMatchMissing => (422, false, "refresh_base_file"),
        WireErrorCode::AmbiguousPrefix => (409, false, "use_longer_prefix"),
        WireErrorCode::WaitingOnParent => (409, true, "land_parent_first"),
        WireErrorCode::CheckFailed => (422, false, "inspect_findings"),
        WireErrorCode::OwnersApprovalMissing => (412, false, "request_owner_approval"),
        WireErrorCode::Enospc => (507, true, "free_storage_or_retry"),
        WireErrorCode::FrameTooLarge => (413, false, "reduce_payload_or_stream"),
        WireErrorCode::BrainUnreachable => (503, true, "backoff_and_retry"),
        WireErrorCode::WindowsUnsafePath => (400, false, "rename_path"),
        WireErrorCode::UserSessionRequired => (403, false, "use_human_session"),
        WireErrorCode::HardwareKeyRequired => (403, true, "webauthn_step_up"),
        WireErrorCode::CapabilityMissing => (403, false, "pair_capability"),
        WireErrorCode::AttributionMismatch => (422, false, "fix_author_attribution"),
    };
    WireErrorMapping {
        code,
        code_str: code.as_str().to_owned(),
        http_status,
        exit_code: code.exit_code().as_u8(),
        retryable,
        client_action: client_action.to_owned(),
    }
}

/// Build the canonical schema IR for all RPC operations, errors, and SSE streams.
#[must_use]
pub fn build_api_schema_ir() -> ApiSchemaIr {
    let ops = vec![
        // ── Bounded Repository Reads & Views (read_plane eligible) ──────────
        read_op(
            "read",
            1,
            true,
            false,
            RpcChannel::Shared,
            &["path", "at", "size", "content_b64"],
            &["path", "at", "blob_id", "size", "mime", "is_binary", "content_b64"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("path", true, RpcParamKind::String, "Canonical repository path"),
                p("at", true, RpcParamKind::AtSelector, "Target revision selector"),
            ],
            "Read a file blob slice or metadata at a revision.",
        ),
        read_op(
            "list",
            1,
            true,
            true,
            RpcChannel::Shared,
            &["dir", "entries", "next_cursor"],
            &["dir", "at", "entries", "next_cursor"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("dir", false, RpcParamKind::String, "Canonical directory path (defaults to repo root)"),
                p("at", false, RpcParamKind::AtSelector, "Target revision selector (defaults to main@tip)"),
                p("cursor", false, RpcParamKind::String, "Opaque pagination cursor"),
                p("limit", false, RpcParamKind::Integer, "Page size cap (max 500)"),
            ],
            "List directory entries at a revision with bounded pagination.",
        ),
        read_op(
            "stat",
            1,
            true,
            false,
            RpcChannel::Shared,
            &[
                "path",
                "kind",
                "size",
                "id",
                "executable",
                "purged",
                "acl_epoch",
                "purge_epoch",
                "acl_domain_hash",
            ],
            &[
                "path",
                "kind",
                "size",
                "id",
                "mode",
                "executable",
                "purged",
                "acl_epoch",
                "purge_epoch",
                "acl_domain_hash",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("path", true, RpcParamKind::String, "Canonical path"),
                p("at", true, RpcParamKind::AtSelector, "Target revision selector"),
            ],
            "Return entry kind, object digest, size, and epoch metadata.",
        ),
        read_op(
            "show",
            1,
            true,
            false,
            RpcChannel::Shared,
            &[
                "id",
                "rev",
                "tree",
                "description",
                "by",
                "parents",
                "main_seq",
                "change_id",
                "change_prefix",
                "changed",
                "changed_paths",
            ],
            &[
                "id",
                "rev",
                "tree",
                "description",
                "by",
                "by_name",
                "by_email",
                "co_authors",
                "parents",
                "predecessors",
                "main_seq",
                "change_id",
                "change_prefix",
                "author_ns",
                "commit_ns",
                "timestamps",
                "changed",
                "changed_paths",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("rev", true, RpcParamKind::ObjectId, "Revision ObjectId"),
            ],
            "Inspect an immutable revision object.",
        ),
        read_op(
            "diff",
            3,
            true,
            true,
            RpcChannel::Shared,
            &["a", "b", "files", "changes", "truncated", "next_cursor"],
            &["a", "b", "files", "changes", "hunks", "stats", "truncated", "next_cursor"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("a", false, RpcParamKind::AtSelector, "Base selector (defaults to main@tip)"),
                p("b", false, RpcParamKind::AtSelector, "Target selector (defaults to main@tip)"),
                p("paths", false, RpcParamKind::StringArray, "Optional path filter"),
                p("cursor", false, RpcParamKind::String, "Opaque hunk cursor"),
                p("max_bytes", false, RpcParamKind::Integer, "Bounded diff byte budget"),
            ],
            "Compute bounded structural diff between two selectors.",
        ),
        read_op(
            "log",
            2,
            true,
            true,
            RpcChannel::Shared,
            &["items", "entries", "next_cursor"],
            &["items", "entries", "truncated", "next_cursor"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("revset_or_path", false, RpcParamKind::String, "Revset expression or path"),
                p("range", false, RpcParamKind::String, "Main sequence range"),
                p("cursor", false, RpcParamKind::String, "Opaque pagination cursor"),
                p("limit", false, RpcParamKind::Integer, "Bounded page size (default 50, max 200)"),
            ],
            "Evaluate a bounded revision history log or revset slice.",
        ),
        read_op(
            "blame",
            4,
            true,
            false,
            RpcChannel::Shared,
            &["path", "at", "lines"],
            &["path", "at", "lines", "start_line", "end_line"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("path", true, RpcParamKind::String, "Canonical file path"),
                p("at", true, RpcParamKind::AtSelector, "Target selector"),
                p("start_line", false, RpcParamKind::Integer, "1-based inclusive start line"),
                p("end_line", false, RpcParamKind::Integer, "1-based inclusive end line"),
            ],
            "Compute ACL-filtered line attribution (optionally range-sliced).",
        ),
        read_op(
            "merge_base",
            1,
            true,
            false,
            RpcChannel::Shared,
            &["rev", "merge_base"],
            &["rev", "merge_base", "main_seq"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("a", true, RpcParamKind::AtSelector, "First selector"),
                p("b", true, RpcParamKind::AtSelector, "Second selector"),
            ],
            "Find nearest common ancestor revision.",
        ),
        read_op(
            "search",
            8,
            true,
            true,
            RpcChannel::Shared,
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "hits",
                "total_hits",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
                "indexed",
            ],
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "hits",
                "total_hits",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
                "indexed",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("regex", true, RpcParamKind::String, "Bounded regex or literal search pattern"),
                p("at", true, RpcParamKind::AtSelector, "Target selector"),
                p("fixed_strings", false, RpcParamKind::Boolean, "Treat pattern as a literal fixed string"),
                p("paths", false, RpcParamKind::StringArray, "Optional path globs"),
                p("cursor", false, RpcParamKind::String, "Opaque hit cursor"),
                p("limit", false, RpcParamKind::Integer, "Max matches returned"),
            ],
            "Search ACL-visible source files using bounded trigram + line verification.",
        ),
        read_op(
            "symbols",
            6,
            true,
            true,
            RpcChannel::Shared,
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "symbols",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
            ],
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "symbols",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("name", true, RpcParamKind::String, "Symbol exact name or prefix query"),
                p("at", true, RpcParamKind::AtSelector, "Target selector"),
                p("prefix", false, RpcParamKind::Boolean, "Match symbols by prefix instead of exact name"),
                p("kind", false, RpcParamKind::String, "Optional symbol kind filter"),
                p("role", false, RpcParamKind::String, "Optional occurrence role filter: def | ref | all"),
                p("paths", false, RpcParamKind::StringArray, "Optional path globs"),
                p("cursor", false, RpcParamKind::String, "Opaque cursor"),
                p("limit", false, RpcParamKind::Integer, "Max hits"),
            ],
            "Query derived SCIP and structural symbol records with strict path ACL filtering.",
        ),
        read_op(
            "map",
            8,
            true,
            false,
            RpcChannel::Shared,
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
                "packages",
                "directories",
                "hubs",
                "owners",
                "checks",
                "compare_diff",
                "graph_indexed",
            ],
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
                "packages",
                "directories",
                "hubs",
                "owners",
                "checks",
                "compare_diff",
                "graph_indexed",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("at", true, RpcParamKind::AtSelector, "Target selector"),
                p("paths", false, RpcParamKind::StringArray, "Optional path filters"),
                p("depth", false, RpcParamKind::Integer, "Directory and module layout depth cap"),
                p("detail", false, RpcParamKind::String, "Detail tier: brief | standard | full"),
                p("budget_tokens", false, RpcParamKind::Integer, "Approximate token budget cap"),
                p("compare", false, RpcParamKind::String, "Optional comparison revision selector"),
                p("refresh", false, RpcParamKind::Boolean, "Force synchronous index refresh"),
            ],
            "Summarize ACL-visible repository package layout, architecture hubs, ownership, and checks.",
        ),
        read_op(
            "impact",
            10,
            true,
            true,
            RpcChannel::Shared,
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
                "nodes",
                "edges",
                "paths_found",
                "affected_packages",
                "affected_checks",
                "owners",
                "radar_warnings",
                "hub_dampened",
                "suppressed_ambiguous_count",
                "graph_indexed",
            ],
            &[
                "schema_version",
                "repo",
                "at",
                "coverage",
                "unmounted_prefixes",
                "index_tier",
                "radar_status",
                "byte_budget",
                "bytes_returned",
                "truncated",
                "truncation_reason",
                "next_cursor",
                "next_cmd",
                "nodes",
                "edges",
                "paths_found",
                "affected_packages",
                "affected_checks",
                "owners",
                "radar_warnings",
                "hub_dampened",
                "suppressed_ambiguous_count",
                "graph_indexed",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("at", true, RpcParamKind::AtSelector, "Target selector"),
                p("symbols", false, RpcParamKind::StringArray, "Optional target symbol names or IDs"),
                p("paths", false, RpcParamKind::StringArray, "Optional target file paths or globs"),
                p("from", false, RpcParamKind::String, "Shortest-path start symbol or path"),
                p("to", false, RpcParamKind::String, "Shortest-path destination symbol or path"),
                p("direction", false, RpcParamKind::String, "Traversal direction: callers | callees | both"),
                p("depth", false, RpcParamKind::Integer, "Max traversal hop depth (1..=6)"),
                p("limit", false, RpcParamKind::Integer, "Max returned impact nodes"),
                p("cursor", false, RpcParamKind::String, "Opaque pagination cursor"),
                p("budget_tokens", false, RpcParamKind::Integer, "Approximate token budget cap"),
                p("include_heuristic", false, RpcParamKind::Boolean, "Include ambiguous heuristic tier-4 edges"),
                p("cold_index", false, RpcParamKind::Boolean, "Allow extended synchronous cold-index deadline"),
            ],
            "Compute ACL-visible blast radius, caller/callee paths, radar overlaps, owners, and affected checks.",
        ),
        read_op(
            "status",
            2,
            true,
            true,
            RpcChannel::Shared,
            &[
                "repo",
                "changes",
                "main_seq",
                "next_cursor",
                "change_id",
                "change_prefix",
                "status",
                "rev_id",
                "description",
                "owner",
                "conflicts",
                "approvals",
                "approvals_satisfied",
                "missing_approvals",
                "checks",
                "landing_mode",
            ],
            &[
                "repo",
                "changes",
                "main_seq",
                "open_changes",
                "next_cursor",
                "change_id",
                "change_prefix",
                "status",
                "rev_id",
                "description",
                "owner",
                "conflicts",
                "approvals",
                "approvals_satisfied",
                "missing_approvals",
                "checks",
                "split_parent",
                "imported_from",
                "revisions",
                "landing_mode",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", false, RpcParamKind::Uuid, "Optional single change filter"),
                p("revset", false, RpcParamKind::String, "Optional revset filter expression"),
                p("cursor", false, RpcParamKind::String, "Opaque pagination cursor"),
                p("limit", false, RpcParamKind::Integer, "Page size cap"),
            ],
            "Read open changes, stack dependencies, approvals, and checks.",
        ),
        read_op(
            "findings",
            2,
            true,
            false,
            RpcChannel::Shared,
            &["change_id", "findings", "checks"],
            &["change_id", "rev", "findings", "checks"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("rev", false, RpcParamKind::ObjectId, "Optional revision digest"),
            ],
            "Inspect check diagnostics attached to a change revision.",
        ),
        read_op(
            "comments",
            1,
            true,
            true,
            RpcChannel::Shared,
            &["threads", "change_id", "comments", "next_cursor"],
            &["threads", "change_id", "comments", "next_cursor", "attachments"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("cursor", false, RpcParamKind::String, "Opaque cursor"),
                p("limit", false, RpcParamKind::Integer, "Page size"),
            ],
            "Read inline review comment threads on a change.",
        ),
        read_op(
            "thread_list",
            3,
            true,
            false,
            RpcChannel::Shared,
            &["repo", "items", "truncated"],
            &["repo", "items", "truncated"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("kind", false, RpcParamKind::String, "Optional thread kind: issue | discussion"),
                p("status", false, RpcParamKind::String, "Optional status: open | in_progress | closed | locked | answered"),
                p("limit", false, RpcParamKind::Integer, "Bounded page size (1..=200)"),
            ],
            "List Issues or Discussions in a repository.",
        ),
        read_op(
            "thread_get",
            1,
            true,
            false,
            RpcChannel::Shared,
            &[
                "repo", "num", "uuid", "kind", "title", "body", "body_purged", "by", "via_agent",
                "status", "close_reason", "labels", "assignees", "category", "answer_post_seq",
                "path_scope", "linked_changes", "attachments", "posts", "created_ns", "updated_ns",
                "closed_ns", "closed_by",
            ],
            &[
                "repo", "num", "uuid", "kind", "title", "body", "body_purged", "by", "via_agent",
                "status", "close_reason", "labels", "assignees", "category", "answer_post_seq",
                "path_scope", "linked_changes", "attachments", "posts", "created_ns", "updated_ns",
                "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Monotonic repository thread number"),
            ],
            "Read one Issue or Discussion with full Markdown body, attachments, and posts.",
        ),
        read_op(
            "attachment_info",
            1,
            true,
            false,
            RpcChannel::Shared,
            &[
                "attachment_id", "storage_kind", "purged", "filename", "content_type",
                "byte_len", "sha256", "blob_id", "s3_key", "uploaded_by", "uploaded_ns",
                "state", "acl_path",
            ],
            &[
                "attachment_id", "storage_kind", "purged", "filename", "content_type",
                "byte_len", "sha256", "blob_id", "s3_key", "uploaded_by", "uploaded_ns",
                "state", "acl_path",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("attachment_id", true, RpcParamKind::String, "Attachment UUID or upload_id"),
            ],
            "Inspect metadata and live purge status for an attachment.",
        ),
        read_op(
            "radar",
            2,
            true,
            false,
            RpcChannel::Shared,
            &["active", "overlaps", "open_changes", "local_active"],
            &["active", "overlaps", "open_changes", "local_active"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("paths", false, RpcParamKind::StringArray, "Paths to check for overlap"),
            ],
            "Detect ACL-visible overlapping active work across open changes and workspaces.",
        ),
        read_op(
            "resolve_prefix",
            1,
            true,
            false,
            RpcChannel::Shared,
            &["change_ids"],
            &["change_ids"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("k_to_z_prefix", true, RpcParamKind::String, "Short k..z identifier"),
            ],
            "Resolve a deterministic k..z change prefix to candidate ChangeIds.",
        ),
        read_op(
            "export_name_list",
            1,
            true,
            false,
            RpcChannel::Shared,
            &["names", "export_names"],
            &["names", "export_names"],
            vec![p("repo", true, RpcParamKind::String, "Repository identifier")],
            "List configured mutable Git export names for a repository.",
        ),
        read_op(
            "events_since",
            1,
            false,
            true,
            RpcChannel::Shared,
            &["events", "head_seq", "resync_required"],
            &["events", "head_seq", "resync_required"],
            vec![
                p("repo", false, RpcParamKind::String, "Optional repo filter"),
                p("after_seq", true, RpcParamKind::Integer, "Last seen monotonic event_seq"),
                p("limit", false, RpcParamKind::Integer, "Max events to replay"),
            ],
            "Replay ACL-filtered events after a monotonic event_seq.",
        ),
        // ── Mutations (never cached, rejected in /batch) ──────────────────
        write_op(
            "commit",
            false,
            false,
            RpcChannel::Shared,
            &["rev", "change_id", "tree"],
            &["rev", "change_id", "tree", "description"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("base_rev", true, RpcParamKind::ObjectId, "Expected base revision"),
                p("change_id", false, RpcParamKind::Uuid, "Target change UUID"),
                p("expected_change_rev", false, RpcParamKind::ObjectId, "CAS revision guard"),
                p("edits", true, RpcParamKind::JsonValue, "Canonical edit operations"),
                p("description", true, RpcParamKind::String, "Commit description"),
            ],
            "Create a revision or amend an existing change atomically.",
        ),
        write_op(
            "change_create",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "k_to_z", "head_rev"],
            &["change_id", "k_to_z", "head_rev", "base_rev"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("ws_id", false, RpcParamKind::String, "Optional workspace ID"),
                p("description", true, RpcParamKind::String, "Change description"),
                p("base", false, RpcParamKind::AtSelector, "Optional parent selector"),
            ],
            "Open a new Change tracked by stable UUID and k..z short ID.",
        ),
        write_op(
            "describe",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "description"],
            &["change_id", "description", "head_rev"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("text", true, RpcParamKind::String, "Updated change description"),
            ],
            "Update the description of a mutable change.",
        ),
        write_op(
            "move_change",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "head_rev", "conflicts"],
            &["change_id", "head_rev", "conflicts"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("onto_rev", true, RpcParamKind::ObjectId, "Target parent revision"),
            ],
            "Rebase a change onto a new base revision.",
        ),
        write_op(
            "split_change",
            false,
            false,
            RpcChannel::Shared,
            &["primary_change_id", "split_change_id"],
            &["primary_change_id", "split_change_id"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("paths_or_hunks", true, RpcParamKind::JsonValue, "Paths or hunk selectors"),
            ],
            "Split a change into two stacked changes.",
        ),
        write_op(
            "split_by_owner",
            false,
            false,
            RpcChannel::Shared,
            &["changes"],
            &["changes"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
            ],
            "Partition a multi-owner change cleanly by OWNERS boundaries.",
        ),
        write_op(
            "fold_change",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "head_rev"],
            &["change_id", "head_rev"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("dst", true, RpcParamKind::Uuid, "Destination change UUID"),
                p("src", true, RpcParamKind::Uuid, "Source change UUID"),
            ],
            "Fold source change into destination change.",
        ),
        write_op(
            "undo_change",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "head_rev"],
            &["change_id", "head_rev"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("target_rev", false, RpcParamKind::ObjectId, "Optional prior snapshot revision"),
            ],
            "Restore a change back to a previous snapshot.",
        ),
        write_op(
            "resolve_conflict",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "head_rev", "remaining_conflicts"],
            &["change_id", "head_rev", "remaining_conflicts"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("path", true, RpcParamKind::String, "Conflicted file path"),
                p("resolution", true, RpcParamKind::JsonValue, "Structured conflict choice"),
            ],
            "Resolve a recorded structured conflict on a change.",
        ),
        write_op(
            "drop_change",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "dropped"],
            &["change_id", "dropped"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
            ],
            "Abandon an open unlanded change.",
        ),
        write_op(
            "approve",
            true,
            true,
            RpcChannel::Shared,
            &["change_id", "revision_id", "verdict", "approved_dirs", "ready", "approval"],
            &[
                "change_id",
                "revision_id",
                "verdict",
                "approved_dirs",
                "missing_dirs",
                "ready",
                "approval",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("revision_id", true, RpcParamKind::ObjectId, "Exact revision being approved"),
                p("verdict", true, RpcParamKind::String, "approve | reject | request_changes"),
            ],
            "Record scoped directory owner approval on a specific revision.",
        ),
        write_op(
            "check",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "passed", "checks"],
            &[
                "change_id",
                "passed",
                "checks",
                "affected_targets",
                "affected_packages",
                "dry_run",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("affected", false, RpcParamKind::Boolean, "Run affected checks only"),
                p(
                    "dry_run",
                    false,
                    RpcParamKind::Boolean,
                    "Preview affected packages and checks without executing",
                ),
            ],
            "Execute or verify required checks on a change.",
        ),
        write_op(
            "symbols_ingest",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "rev_id", "records_ingested", "files_indexed"],
            &["repo", "rev_id", "records_ingested", "files_indexed"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("at", true, RpcParamKind::AtSelector, "Target selector"),
                p(
                    "scip_b64",
                    false,
                    RpcParamKind::String,
                    "Optional base64 SCIP protobuf payload when binary frame is empty",
                ),
            ],
            "Ingest compiler-exact SCIP symbol and relationship metadata for a revision.",
        ),
        write_op(
            "submit",
            true,
            true,
            RpcChannel::Shared,
            &[
                "state",
                "repo",
                "change_id",
                "rev",
                "mode",
                "queued",
                "main_seq",
                "landed_rev",
                "landed_stack",
            ],
            &[
                "state",
                "repo",
                "change_id",
                "rev",
                "mode",
                "queued",
                "main_seq",
                "landed_rev",
                "landed_stack",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("expected_revision_id", true, RpcParamKind::ObjectId, "CAS revision guard"),
                p("stack", false, RpcParamKind::Boolean, "Land ancestor stack cleanly"),
            ],
            "Land an approved change (or stack) onto main atomically.",
        ),
        write_op(
            "comment",
            false,
            false,
            RpcChannel::Shared,
            &["comment_id", "comment_seq", "thread_id"],
            &["comment_id", "comment_seq", "thread_id", "created_ns"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("revision_id", true, RpcParamKind::ObjectId, "Target revision digest"),
                p("path", false, RpcParamKind::String, "Optional file path"),
                p("line", false, RpcParamKind::Integer, "Optional 1-based line"),
                p("body", true, RpcParamKind::String, "Markdown comment text"),
                p("thread_id", false, RpcParamKind::Uuid, "Reply thread UUID"),
                p("upload_ids", false, RpcParamKind::StringArray, "Single-use upload lease IDs"),
            ],
            "Post an inline review comment or reply on a change revision.",
        ),
        write_op(
            "comment_resolve",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "thread_id", "resolved", "status"],
            &["repo", "change_id", "thread_id", "resolved", "status", "updated_ns"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("thread_id", true, RpcParamKind::Uuid, "Review comment thread UUID"),
                p("resolved", false, RpcParamKind::Boolean, "Target resolution state (default true)"),
            ],
            "Resolve or reopen an inline review comment thread on a change.",
        ),
        write_op(
            "thread_create",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "uuid", "kind", "status", "title", "by", "via_agent", "created_ns"],
            &["repo", "num", "uuid", "kind", "status", "title", "by", "via_agent", "created_ns"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("kind", false, RpcParamKind::String, "Thread kind: issue | discussion"),
                p("title", true, RpcParamKind::String, "Thread title (1..=256 bytes)"),
                p("body", false, RpcParamKind::String, "CAS-stored Markdown body"),
                p("labels", false, RpcParamKind::StringArray, "Optional labels"),
                p("assignees", false, RpcParamKind::StringArray, "Optional assignee user IDs"),
                p("category", false, RpcParamKind::String, "Discussion category: q_and_a | rfc | general"),
                p("path_scope", false, RpcParamKind::String, "Optional ACL path restriction"),
                p("upload_ids", false, RpcParamKind::StringArray, "Single-use upload lease IDs"),
            ],
            "Create a new Issue or Discussion thread with CAS-stored Markdown body.",
        ),
        write_op(
            "thread_edit",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "title", "status", "labels", "assignees", "updated_ns"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Thread number"),
                p("title", false, RpcParamKind::String, "Updated title"),
                p("body", false, RpcParamKind::String, "Updated Markdown body"),
                p("labels", false, RpcParamKind::StringArray, "Replaced label list (requires issue:triage)"),
                p("assignees", false, RpcParamKind::StringArray, "Replaced assignees (requires issue:triage)"),
            ],
            "Edit a thread title, body, labels, or assignees.",
        ),
        write_op(
            "thread_post_create",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "post_seq", "by", "via_agent", "created_ns"],
            &["repo", "num", "post_seq", "by", "via_agent", "created_ns"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Thread number"),
                p("body", false, RpcParamKind::String, "Reply Markdown body"),
                p("reply_to_seq", false, RpcParamKind::Integer, "Optional parent reply sequence number"),
                p("upload_ids", false, RpcParamKind::StringArray, "Single-use upload lease IDs"),
            ],
            "Append a reply post to an Issue or Discussion thread.",
        ),
        write_op(
            "thread_link_change",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "linked_changes", "updated_ns"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Thread number"),
                p("change_id", true, RpcParamKind::String, "Target Change UUID or k..z ID"),
                p("kind", false, RpcParamKind::String, "Edge kind: resolves | references"),
                p("active", false, RpcParamKind::Boolean, "Set active link state (false unlinks)"),
            ],
            "Attach or remove a structured Change edge (resolves | references) on a thread.",
        ),
        write_op(
            "thread_close",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "status", "close_reason", "closed_ns", "closed_by"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Thread number"),
                p("reason", false, RpcParamKind::String, "Close reason: landed | not_planned | duplicate"),
            ],
            "Close an Issue or Discussion with an explicit close reason.",
        ),
        write_op(
            "thread_reopen",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "status", "updated_ns"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Thread number"),
            ],
            "Reopen a closed Issue or Discussion.",
        ),
        write_op(
            "thread_promote",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "kind", "status", "updated_ns"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Discussion number to promote to Issue"),
            ],
            "Losslessly promote a Discussion to an Issue in place without changing its #num or posts.",
        ),
        write_op(
            "thread_accept_answer",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "status", "answer_post_seq", "updated_ns"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Discussion number"),
                p("post_seq", true, RpcParamKind::Integer, "Accepted reply sequence number"),
            ],
            "Mark a reply on a Q&A Discussion as the accepted answer.",
        ),
        write_op(
            "thread_lock",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "num", "status", "updated_ns"],
            &[
                "repo", "num", "uuid", "kind", "title", "by", "via_agent", "status", "close_reason",
                "labels", "assignees", "category", "answer_post_seq", "path_scope",
                "linked_changes", "created_ns", "updated_ns", "closed_ns", "closed_by",
            ],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("num", true, RpcParamKind::Integer, "Thread number"),
                p("locked", false, RpcParamKind::Boolean, "Lock state (default true)"),
            ],
            "Lock or unlock replies on an Issue or Discussion thread.",
        ),
        write_op(
            "attachment_stage",
            false,
            false,
            RpcChannel::Shared,
            &["upload_id", "attachment_id", "sha256", "filename", "content_type", "byte_len", "expires_ns"],
            &["upload_id", "attachment_id", "blob_id", "sha256", "filename", "content_type", "byte_len", "expires_ns"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("filename", true, RpcParamKind::String, "Original filename"),
                p("content_type", true, RpcParamKind::String, "Verified MIME type"),
                p("data_b64", false, RpcParamKind::String, "Optional base64 file bytes when binary payload is empty"),
            ],
            "Stage a media attachment into CAS storage and mint a single-use upload_id lease.",
        ),
        write_op(
            "handoff",
            false,
            false,
            RpcChannel::Shared,
            &["change_id", "target", "status"],
            &["change_id", "target", "status"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("change_id", true, RpcParamKind::Uuid, "Change UUID"),
                p("target", true, RpcParamKind::String, "Target user:<id> or agent"),
                p("note", false, RpcParamKind::String, "Handoff instructions"),
            ],
            "Transfer change ownership / next-step responsibility to another human or agent.",
        ),
        write_op(
            "export_name_set",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "name", "change_id"],
            &["repo", "name", "change_id"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("name", true, RpcParamKind::String, "Export bookmark name"),
                p("change_id", true, RpcParamKind::Uuid, "Target change UUID"),
            ],
            "Set a mutable Git bridge export alias.",
        ),
        write_op(
            "export_name_delete",
            false,
            false,
            RpcChannel::Shared,
            &["repo", "name", "deleted"],
            &["repo", "name", "deleted"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("name", true, RpcParamKind::String, "Export bookmark name"),
            ],
            "Remove a Git bridge export alias.",
        ),
        write_op(
            "flaky_clear",
            true,
            true,
            RpcChannel::Shared,
            &["repo", "check_name", "cleared"],
            &["repo", "check_name", "cleared"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("check_name", true, RpcParamKind::String, "Quarantined check name to clear"),
            ],
            "Clear a quarantined flaky check (admin/owner action).",
        ),
        write_op(
            "set_push_policy",
            true,
            true,
            RpcChannel::Shared,
            &["repo", "allow_direct_push"],
            &["repo", "allow_direct_push", "push_policy"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("allow_direct_push", true, RpcParamKind::Boolean, "Allow direct pushes"),
            ],
            "Update direct-push policy (admin/owner action).",
        ),
        write_op(
            "release_cherry_pick",
            true,
            true,
            RpcChannel::Shared,
            &["repo", "release_name", "main_seq", "rev"],
            &["repo", "release_name", "main_seq", "rev"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("release_name", true, RpcParamKind::String, "Target release train"),
                p("main_seq", true, RpcParamKind::Integer, "Main sequence number"),
            ],
            "Cherry-pick a landed main_seq revision onto a release lane.",
        ),
        write_op(
            "session_delegate",
            false,
            false,
            RpcChannel::Shared,
            &["session_id", "session_token", "expires_ns"],
            &["session_id", "session_token", "expires_ns"],
            vec![
                p("grant_cbor", true, RpcParamKind::String, "Base64 canonical grant CBOR"),
                p("ttl_secs", true, RpcParamKind::Integer, "Delegated session lifetime"),
            ],
            "Mint a strictly attenuated child agent session token.",
        ),
        write_op(
            "reload_acls",
            true,
            true,
            RpcChannel::InternalOrCli,
            &["acl_epoch", "reloaded", "acl_domain_hash"],
            &["acl_epoch", "reloaded", "acl_domain_hash"],
            vec![],
            "Reload server-configured ACLs on the central brain.",
        ),
        write_op(
            "purge_blob",
            true,
            true,
            RpcChannel::InternalOrCli,
            &["purged", "epoch", "blob_id"],
            &["purged", "epoch", "blob_id", "scrubbed_chunks"],
            vec![
                p("repo", true, RpcParamKind::String, "Repository identifier"),
                p("blob_id", true, RpcParamKind::ObjectId, "Blob digest to purge"),
            ],
            "Physically purge a secret/object and advance purge_epoch.",
        ),
    ];

    let wire_errors = WireErrorCode::ALL
        .into_iter()
        .map(map_wire_error)
        .collect();

    let edge_errors = vec![
        EdgeErrorSpec {
            code: "csrf_origin_denied".to_owned(),
            http_status: 403,
            retryable: false,
            description: "Origin or Sec-Fetch-Site mismatch on state-changing browser request.".to_owned(),
        },
        EdgeErrorSpec {
            code: "rate_limited".to_owned(),
            http_status: 429,
            retryable: true,
            description: "Per-IP, per-user, or auth-challenge rate limit exceeded.".to_owned(),
        },
        EdgeErrorSpec {
            code: "batch_cost_exceeded".to_owned(),
            http_status: 400,
            retryable: false,
            description: "Batch exceeded max items (16) or max weighted cost (32).".to_owned(),
        },
        EdgeErrorSpec {
            code: "mutating_op_in_batch".to_owned(),
            http_status: 400,
            retryable: false,
            description: "Mutating RPC is forbidden inside POST /api/v1/batch; use POST /api/v1/rpc.".to_owned(),
        },
        EdgeErrorSpec {
            code: "cursor_expired".to_owned(),
            http_status: 400,
            retryable: false,
            description: "Opaque pagination cursor signature invalid, expired, or bound to wrong user/op.".to_owned(),
        },
        EdgeErrorSpec {
            code: "unsupported_media_type".to_owned(),
            http_status: 415,
            retryable: false,
            description: "Missing or disallowed Content-Type header.".to_owned(),
        },
        EdgeErrorSpec {
            code: "payload_too_large".to_owned(),
            http_status: 413,
            retryable: false,
            description: "Request body exceeded configured gateway limit.".to_owned(),
        },
        EdgeErrorSpec {
            code: "gateway_timeout".to_owned(),
            http_status: 504,
            retryable: true,
            description: "Upstream brain or read-plane request timed out.".to_owned(),
        },
        EdgeErrorSpec {
            code: "step_up_required".to_owned(),
            http_status: 403,
            retryable: true,
            description: "Fresh WebAuthn passkey step-up assertion required for this action.".to_owned(),
        },
        EdgeErrorSpec {
            code: "challenge_expired".to_owned(),
            http_status: 401,
            retryable: false,
            description: "Browser login or WebAuthn challenge expired or already consumed.".to_owned(),
        },
    ];

    let sse_events = vec![
        SseEventSpec {
            event: "change_landed".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "revision_id".to_owned(),
                "main_seq".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a change lands and advances main.".to_owned(),
        },
        SseEventSpec {
            event: "change_failed_check".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "revision_id".to_owned(),
                "check_name".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a required verification check fails on a change.".to_owned(),
        },
        SseEventSpec {
            event: "approval_requested".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when landing requires scoped directory owner approval.".to_owned(),
        },
        SseEventSpec {
            event: "change_conflicted".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "revision_id".to_owned(),
                "paths".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a commit, rebase, or merge records structured conflicts.".to_owned(),
        },
        SseEventSpec {
            event: "review_commented".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "thread_id".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when an inline review comment or reply is posted.".to_owned(),
        },
        SseEventSpec {
            event: "handoff_requested".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "from_principal".to_owned(),
                "to_principal".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when change ownership / next-step responsibility is handed off.".to_owned(),
        },
        SseEventSpec {
            event: "post_submit_culprit".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "culprit_seq".to_owned(),
                "check_name".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when post-submit bisection identifies a culprit main_seq.".to_owned(),
        },
        SseEventSpec {
            event: "issue_created".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "num".to_owned(),
                "uuid".to_owned(),
                "title".to_owned(),
                "by".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when an issue is created or promoted from a discussion.".to_owned(),
        },
        SseEventSpec {
            event: "issue_updated".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "num".to_owned(),
                "status".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when an issue is edited, linked, closed, reopened, locked, or auto-closed on land.".to_owned(),
        },
        SseEventSpec {
            event: "issue_commented".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "num".to_owned(),
                "post_seq".to_owned(),
                "by".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a post is added to an issue.".to_owned(),
        },
        SseEventSpec {
            event: "discussion_created".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "num".to_owned(),
                "uuid".to_owned(),
                "title".to_owned(),
                "by".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a discussion thread is created.".to_owned(),
        },
        SseEventSpec {
            event: "discussion_updated".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "num".to_owned(),
                "status".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a discussion is edited, linked, closed, reopened, or locked.".to_owned(),
        },
        SseEventSpec {
            event: "discussion_commented".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "num".to_owned(),
                "post_seq".to_owned(),
                "by".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a discussion receives a reply or accepted answer.".to_owned(),
        },
        SseEventSpec {
            event: "attachment_purged".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "attachment_id".to_owned(),
                "epoch".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: true,
            description: "Emitted when an attachment is physically purged to 410 Gone.".to_owned(),
        },
        SseEventSpec {
            event: "purge_epoch_advanced".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "epoch".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: true,
            description: "Emitted when a purge epoch advances (blob_id redacted for non-owners).".to_owned(),
        },
        SseEventSpec {
            event: "radar_updated".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "paths".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when overlapping active work changes across open changes or workspaces.".to_owned(),
        },
        SseEventSpec {
            event: "landing_queue_updated".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "state".to_owned(),
                "mode".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a change enters, advances, or exits the Landing Train.".to_owned(),
        },
        SseEventSpec {
            event: "approval_recorded".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "revision_id".to_owned(),
                "verdict".to_owned(),
                "by".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when an owner review verdict (approve | reject | request_changes) is recorded.".to_owned(),
        },
        SseEventSpec {
            event: "check_completed".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "repo".to_owned(),
                "change_id".to_owned(),
                "revision_id".to_owned(),
                "check_name".to_owned(),
                "passed".to_owned(),
            ],
            acl_scoped: true,
            redacted_for_non_owners: false,
            description: "Emitted when a verification check finishes.".to_owned(),
        },
        SseEventSpec {
            event: "resync_required".to_owned(),
            payload_fields: vec![
                "event_seq".to_owned(),
                "oldest_retained_seq".to_owned(),
            ],
            acl_scoped: false,
            redacted_for_non_owners: false,
            description: "Control notice emitted when requested Last-Event-ID is older than replay ring.".to_owned(),
        },
    ];

    ApiSchemaIr {
        schema_version: API_SCHEMA_VERSION.to_owned(),
        wire_protocol_version: WIRE_PROTOCOL_VERSION,
        max_batch_items: MAX_BATCH_ITEMS,
        max_batch_cost: MAX_BATCH_COST,
        ops,
        wire_errors,
        edge_errors,
        sse_events,
    }
}

/// Look up an RPC specification by canonical snake_case method name.
#[must_use]
pub fn find_op_spec<'a>(ir: &'a ApiSchemaIr, method: &str) -> Option<&'a RpcOpSpec> {
    ir.ops.iter().find(|op| op.name == method)
}

/// Validate a caller-supplied projection `fields` list against an operation's allowlist.
pub fn validate_field_mask(spec: &RpcOpSpec, requested: Option<&[String]>) -> Result<Vec<String>, String> {
    let Some(fields) = requested else {
        return Ok(spec.default_fields.clone());
    };
    if fields.is_empty() {
        return Err(format!("empty field mask for op `{}`", spec.name));
    }
    let mut resolved = Vec::with_capacity(fields.len());
    for field in fields {
        if !spec.allowed_fields.iter().any(|allowed| allowed == field) {
            return Err(format!(
                "disallowed projection field `{field}` for op `{}`",
                spec.name
            ));
        }
        if !resolved.iter().any(|seen| seen == field) {
            resolved.push(field.clone());
        }
    }
    Ok(resolved)
}

/// Validate a batch of `(method, fields)` items against batchability, item cap, and cost budget.
pub fn validate_batch_plan(
    ir: &ApiSchemaIr,
    items: &[(&str, Option<&[String]>)],
) -> Result<u16, (String, String)> {
    if items.len() > ir.max_batch_items {
        return Err((
            "batch_cost_exceeded".to_owned(),
            format!("batch exceeds max {} items", ir.max_batch_items),
        ));
    }
    let mut total_cost: u16 = 0;
    for (method, fields) in items {
        let Some(spec) = find_op_spec(ir, method) else {
            return Err(("path_invalid".to_owned(), format!("unknown RPC method `{method}`")));
        };
        if spec.mutating {
            return Err((
                "mutating_op_in_batch".to_owned(),
                format!("mutating op `{method}` is not allowed inside /api/v1/batch"),
            ));
        }
        let Some(cost) = spec.batch_cost else {
            return Err((
                "mutating_op_in_batch".to_owned(),
                format!("op `{method}` has no read batch budget"),
            ));
        };
        if let Err(msg) = validate_field_mask(spec, *fields) {
            return Err(("path_invalid".to_owned(), msg));
        }
        total_cost = total_cost.saturating_add(cost);
        if total_cost > ir.max_batch_cost {
            return Err((
                "batch_cost_exceeded".to_owned(),
                format!("batch cost {total_cost} exceeds cap {}", ir.max_batch_cost),
            ));
        }
    }
    Ok(total_cost)
}

fn json_schema_type(kind: RpcParamKind) -> Value {
    match kind {
        RpcParamKind::String => json!({ "type": "string" }),
        RpcParamKind::Integer => json!({ "type": "integer", "minimum": 0 }),
        RpcParamKind::Boolean => json!({ "type": "boolean" }),
        RpcParamKind::ObjectId => json!({
            "type": "string",
            "pattern": "^blake3:[0-9a-f]{64}$"
        }),
        RpcParamKind::Uuid => json!({
            "type": "string",
            "format": "uuid"
        }),
        RpcParamKind::AtSelector => json!({
            "type": "string",
            "pattern": "^(main@([0-9]+|tip)|rev:blake3:[0-9a-f]{64}|change:[0-9a-fA-F-]{36}|k_to_z:[k-z]{1,32}|ws:.+)$"
        }),
        RpcParamKind::StringArray => json!({
            "type": "array",
            "items": { "type": "string" }
        }),
        RpcParamKind::JsonObject => json!({ "type": "object" }),
        RpcParamKind::JsonValue => json!({}),
    }
}

/// Generate a JSON Schema (Draft 2020-12) document describing the Wot API contract.
#[must_use]
pub fn generate_json_schema() -> Value {
    let ir = build_api_schema_ir();
    let mut op_defs = Map::new();
    for op in &ir.ops {
        let mut props = Map::new();
        let mut required = Vec::new();
        for param in &op.params {
            let mut schema = json_schema_type(param.kind);
            if let Some(obj) = schema.as_object_mut() {
                obj.insert("description".to_owned(), Value::String(param.description.clone()));
            }
            props.insert(param.name.clone(), schema);
            if param.required {
                required.push(Value::String(param.name.clone()));
            }
        }
        op_defs.insert(
            op.name.clone(),
            json!({
                "type": "object",
                "description": op.description,
                "x-wot-mutating": op.mutating,
                "x-wot-batch-cost": op.batch_cost,
                "x-wot-read-plane": op.read_plane_eligible,
                "x-wot-default-fields": op.default_fields,
                "x-wot-allowed-fields": op.allowed_fields,
                "additionalProperties": false,
                "properties": props,
                "required": required,
            }),
        );
    }

    let wire_err_names: Vec<Value> = ir
        .wire_errors
        .iter()
        .map(|e| Value::String(e.code_str.clone()))
        .collect();
    let edge_err_names: Vec<Value> = ir
        .edge_errors
        .iter()
        .map(|e| Value::String(e.code.clone()))
        .collect();

    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Wot Web & Control-Plane API",
        "version": ir.schema_version,
        "wireProtocolVersion": ir.wire_protocol_version,
        "maxBatchItems": ir.max_batch_items,
        "maxBatchCost": ir.max_batch_cost,
        "$defs": {
            "WireErrorCode": { "type": "string", "enum": wire_err_names },
            "EdgeErrorCode": { "type": "string", "enum": edge_err_names },
            "RpcArgs": op_defs,
            "BatchRequest": {
                "type": "object",
                "additionalProperties": false,
                "required": ["v", "ops"],
                "properties": {
                    "v": {
                        "type": "integer",
                        "const": ir.wire_protocol_version
                    },
                    "ops": {
                        "type": "array",
                        "maxItems": ir.max_batch_items,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["id", "method"],
                            "properties": {
                                "id": { "type": "string", "minLength": 1 },
                                "method": { "type": "string" },
                                "args": { "type": "object" },
                                "fields": { "type": "array", "items": { "type": "string" } }
                            }
                        }
                    }
                }
            }
        },
        "ir": ir,
    })
}

fn ts_type(kind: RpcParamKind) -> &'static str {
    match kind {
        RpcParamKind::String => "string",
        RpcParamKind::Integer => "number",
        RpcParamKind::Boolean => "boolean",
        RpcParamKind::ObjectId => "ObjectId",
        RpcParamKind::Uuid => "Uuid",
        RpcParamKind::AtSelector => "AtSelector",
        RpcParamKind::StringArray => "string[]",
        RpcParamKind::JsonObject => "Record<string, unknown>",
        RpcParamKind::JsonValue => "unknown",
    }
}

/// Generate a standalone TypeScript SDK + typed contract file directly from [`build_api_schema_ir`].
#[must_use]
pub fn generate_typescript_sdk() -> String {
    let ir = build_api_schema_ir();
    let mut out = String::new();
    out.push_str("// GENERATED FROM wot_proto::schema — DO NOT EDIT MANUALLY.\n");
    out.push_str(&format!("export const WOT_API_SCHEMA_VERSION = {:?};\n", ir.schema_version));
    out.push_str(&format!("export const MAX_BATCH_ITEMS = {};\n", ir.max_batch_items));
    out.push_str(&format!("export const MAX_BATCH_COST = {};\n\n", ir.max_batch_cost));

    out.push_str("export type ObjectId = `blake3:${string}`;\n");
    out.push_str("export type Uuid = string;\n");
    out.push_str("export type AtSelector = `main@${number}` | 'main@tip' | `rev:${ObjectId}` | `change:${Uuid}` | `k_to_z:${string}` | `ws:${string}`;\n\n");

    out.push_str("export type WireErrorCode =\n");
    for (idx, err) in ir.wire_errors.iter().enumerate() {
        let sep = if idx + 1 == ir.wire_errors.len() { ";" } else { "" };
        out.push_str(&format!("  | {:?}{}\n", err.code_str, sep));
    }
    out.push('\n');

    out.push_str("export type EdgeErrorCode =\n");
    for (idx, err) in ir.edge_errors.iter().enumerate() {
        let sep = if idx + 1 == ir.edge_errors.len() { ";" } else { "" };
        out.push_str(&format!("  | {:?}{}\n", err.code, sep));
    }
    out.push_str("\nexport type ApiErrorCode = WireErrorCode | EdgeErrorCode;\n\n");

    out.push_str("export const WIRE_ERROR_HTTP_STATUS: Record<WireErrorCode, { status: number; retryable: boolean; action: string }> = {\n");
    for err in &ir.wire_errors {
        out.push_str(&format!(
            "  {}: {{ status: {}, retryable: {}, action: {:?} }},\n",
            serde_json::to_string(&err.code_str).expect("string json"),
            err.http_status,
            err.retryable,
            err.client_action
        ));
    }
    out.push_str("};\n\n");

    out.push_str("export interface RpcMethodArgsMap {\n");
    for op in &ir.ops {
        out.push_str(&format!("  {}: {{\n", serde_json::to_string(&op.name).expect("string json")));
        for param in &op.params {
            let opt = if param.required { "" } else { "?" };
            out.push_str(&format!("    {}{}: {};\n", param.name, opt, ts_type(param.kind)));
        }
        out.push_str("  };\n");
    }
    out.push_str("}\n\nexport type RpcMethod = keyof RpcMethodArgsMap;\n\n");

    out.push_str("export const RPC_BATCH_COST: Partial<Record<RpcMethod, number>> = {\n");
    for op in &ir.ops {
        if let Some(cost) = op.batch_cost {
            out.push_str(&format!("  {}: {},\n", serde_json::to_string(&op.name).expect("string json"), cost));
        }
    }
    out.push_str("};\n\n");

    out.push_str("export const RPC_MUTATING_OPS: ReadonlyArray<RpcMethod> = [\n");
    for op in &ir.ops {
        if op.mutating {
            out.push_str(&format!("  {},\n", serde_json::to_string(&op.name).expect("string json")));
        }
    }
    out.push_str("];\n\n");

    out.push_str("export const RPC_ALLOWED_FIELDS: Record<RpcMethod, ReadonlyArray<string>> = {\n");
    for op in &ir.ops {
        out.push_str(&format!(
            "  {}: {},\n",
            serde_json::to_string(&op.name).expect("string json"),
            serde_json::to_string(&op.allowed_fields).expect("fields json")
        ));
    }
    out.push_str("};\n\n");

    out.push_str("export type SseEventName =\n");
    for (idx, ev) in ir.sse_events.iter().enumerate() {
        let sep = if idx + 1 == ir.sse_events.len() { ";" } else { "" };
        out.push_str(&format!("  | {:?}{}\n", ev.event, sep));
    }
    out.push('\n');

    out.push_str("export type Verdict = \"approve\" | \"reject\" | \"request_changes\";\n\n");
    out.push_str("export interface BatchItem<M extends RpcMethod = RpcMethod> {\n");
    out.push_str("  id: string;\n  method: M;\n  args: RpcMethodArgsMap[M];\n  fields?: string[];\n}\n\n");
    out.push_str("export interface BatchRequest<M extends RpcMethod = RpcMethod> {\n");
    out.push_str(&format!("  v: {};\n  ops: Array<BatchItem<M>>;\n}}\n", ir.wire_protocol_version));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn schema_covers_all_26_wire_errors_and_unique_ops() {
        let ir = build_api_schema_ir();
        assert_eq!(ir.wire_errors.len(), 26);
        let mut seen_ops = HashSet::new();
        for op in &ir.ops {
            assert!(seen_ops.insert(op.name.as_str()), "duplicate op {}", op.name);
            assert!(!op.allowed_fields.is_empty(), "empty allowed_fields for {}", op.name);
            for df in &op.default_fields {
                assert!(
                    op.allowed_fields.contains(df),
                    "default field `{df}` missing from allowed_fields in {}",
                    op.name
                );
            }
            if op.mutating {
                assert!(op.batch_cost.is_none());
                assert!(!op.read_plane_eligible);
            } else {
                assert!(op.batch_cost.unwrap_or(0) >= 1);
            }
        }
    }

    #[test]
    fn batch_plan_rejects_mutations_over_budget_and_bad_fields() {
        let ir = build_api_schema_ir();
        assert!(validate_batch_plan(&ir, &[("commit", None)]).is_err());
        assert!(validate_batch_plan(&ir, &[("read", Some(&["__proto__".to_owned()]))]).is_err());
        let ok = validate_batch_plan(
            &ir,
            &[
                ("read", Some(&["path".to_owned(), "size".to_owned()])),
                ("status", None),
            ],
        )
        .unwrap();
        assert_eq!(ok, 3);

        let too_costly: Vec<(&str, Option<&[String]>)> = vec![("search", None); 9];
        let err = validate_batch_plan(&ir, &too_costly).unwrap_err();
        assert_eq!(err.0, "batch_cost_exceeded");
    }

    #[test]
    fn generators_emit_valid_json_schema_and_typescript() {
        let js = generate_json_schema();
        assert_eq!(js["version"], API_SCHEMA_VERSION);
        assert_eq!(js["$defs"]["WireErrorCode"]["enum"].as_array().unwrap().len(), 26);

        let batch_req = &js["$defs"]["BatchRequest"];
        assert_eq!(batch_req["additionalProperties"], json!(false));
        assert_eq!(batch_req["required"], json!(["v", "ops"]));
        assert_eq!(batch_req["properties"]["v"]["const"], json!(1));
        assert_eq!(batch_req["properties"]["ops"]["maxItems"], json!(MAX_BATCH_ITEMS));
        assert!(batch_req["properties"].get("items").is_none());

        let ts = generate_typescript_sdk();
        assert!(ts.contains("export type WireErrorCode ="));
        assert!(ts.contains("export interface RpcMethodArgsMap {"));
        assert!(ts.contains("export interface BatchRequest<"));
        assert!(ts.contains("hardware_key_required"));
        assert!(ts.contains("purge_epoch_advanced"));
        assert!(ts.contains("\"change_landed\""));
        assert!(ts.contains("\"discussion_updated\""));
        assert!(!ts.contains("\"main_advanced\""));
        assert!(!ts.contains("\"change_updated\""));
        assert!(!ts.contains("\"check_finished\""));
        assert!(!ts.contains("\"workspace_conflict\""));
        assert!(!ts.contains("\"review_comment\""));
    }

    #[test]
    fn canonical_sse_vocabulary_and_synced_allowed_fields() {
        let ir = build_api_schema_ir();
        let sse_names: HashSet<&str> = ir.sse_events.iter().map(|e| e.event.as_str()).collect();
        for required_ev in [
            "change_landed",
            "change_failed_check",
            "approval_requested",
            "change_conflicted",
            "review_commented",
            "handoff_requested",
            "post_submit_culprit",
            "issue_created",
            "issue_updated",
            "discussion_created",
            "discussion_updated",
            "purge_epoch_advanced",
            "radar_updated",
            "landing_queue_updated",
            "approval_recorded",
            "check_completed",
        ] {
            assert!(sse_names.contains(required_ev), "missing SSE event `{required_ev}`");
        }
        for stale_ev in [
            "main_advanced",
            "change_updated",
            "check_finished",
            "workspace_conflict",
            "review_comment",
            "handoff",
        ] {
            assert!(!sse_names.contains(stale_ev), "stale SSE event `{stale_ev}` still present");
        }

        let check_fields = |method: &str, expected: &[&str]| {
            let spec = find_op_spec(&ir, method).unwrap_or_else(|| panic!("missing op `{method}`"));
            for f in expected {
                assert!(
                    spec.allowed_fields.iter().any(|a| a == f),
                    "op `{method}` missing allowed_field `{f}`"
                );
            }
        };

        check_fields("flaky_clear", &["repo", "check_name", "cleared"]);
        check_fields("set_push_policy", &["repo", "allow_direct_push"]);
        check_fields("stat", &["acl_epoch", "purge_epoch", "acl_domain_hash", "purged"]);
        check_fields("reload_acls", &["acl_epoch", "reloaded", "acl_domain_hash"]);
        check_fields(
            "submit",
            &[
                "state",
                "repo",
                "change_id",
                "rev",
                "mode",
                "queued",
                "main_seq",
                "landed_rev",
                "landed_stack",
            ],
        );
        check_fields("radar", &["active", "overlaps", "open_changes", "local_active"]);
        check_fields("session_delegate", &["session_id", "session_token", "expires_ns"]);
        check_fields("show", &["changed_paths", "changed"]);
        check_fields("status", &["rev_id", "changes", "next_cursor"]);
        check_fields("log", &["items", "entries", "next_cursor"]);
        check_fields("comment_resolve", &["change_id", "thread_id", "resolved", "status"]);

        let approve_spec = find_op_spec(&ir, "approve").unwrap();
        let verdict_param = approve_spec.params.iter().find(|p| p.name == "verdict").unwrap();
        assert!(verdict_param.description.contains("reject"));

        let list_spec = find_op_spec(&ir, "list").unwrap();
        assert!(!list_spec.params.iter().find(|p| p.name == "dir").unwrap().required);
        assert!(!list_spec.params.iter().find(|p| p.name == "at").unwrap().required);

        let diff_spec = find_op_spec(&ir, "diff").unwrap();
        assert!(!diff_spec.params.iter().find(|p| p.name == "a").unwrap().required);
        assert!(!diff_spec.params.iter().find(|p| p.name == "b").unwrap().required);
    }

    #[test]
    fn schema_v050_code_graph_ops_batch_costs_and_hci_invariants() {
        assert_eq!(API_SCHEMA_VERSION, "wot-api-0.5.0");
        let ir = build_api_schema_ir();
        assert_eq!(ir.schema_version, "wot-api-0.5.0");

        let map_spec = find_op_spec(&ir, "map").expect("map op spec");
        assert!(!map_spec.mutating);
        assert_eq!(map_spec.batch_cost, Some(8));
        assert!(map_spec.read_plane_eligible);
        assert!(!map_spec.supports_cursor);

        let impact_spec = find_op_spec(&ir, "impact").expect("impact op spec");
        assert!(!impact_spec.mutating);
        assert_eq!(impact_spec.batch_cost, Some(10));
        assert!(impact_spec.read_plane_eligible);
        assert!(impact_spec.supports_cursor);

        let search_spec = find_op_spec(&ir, "search").expect("search op spec");
        assert_eq!(search_spec.batch_cost, Some(8));
        assert!(search_spec.read_plane_eligible);
        assert!(search_spec.supports_cursor);
        assert!(search_spec.params.iter().any(|p| p.name == "fixed_strings" && !p.required));

        let symbols_spec = find_op_spec(&ir, "symbols").expect("symbols op spec");
        assert_eq!(symbols_spec.batch_cost, Some(6));
        assert!(symbols_spec.read_plane_eligible);
        assert!(symbols_spec.supports_cursor);
        assert!(symbols_spec.params.iter().any(|p| p.name == "prefix" && !p.required));
        assert!(symbols_spec.params.iter().any(|p| p.name == "role" && !p.required));
        assert!(symbols_spec.params.iter().any(|p| p.name == "paths" && !p.required));

        let ingest_spec = find_op_spec(&ir, "symbols_ingest").expect("symbols_ingest op spec");
        assert!(ingest_spec.mutating);
        assert_eq!(ingest_spec.batch_cost, None);
        assert!(!ingest_spec.read_plane_eligible);

        let check_spec = find_op_spec(&ir, "check").expect("check op spec");
        assert!(
            check_spec
                .params
                .iter()
                .any(|p| p.name == "dry_run" && !p.required && p.kind == RpcParamKind::Boolean)
        );

        // Exact cap 32: map (8) + impact (10) + search (8) + symbols (6) == 32.
        let exact_cap = validate_batch_plan(
            &ir,
            &[
                ("map", None),
                ("impact", None),
                ("search", None),
                ("symbols", None),
            ],
        )
        .expect("32 cost should fit MAX_BATCH_COST");
        assert_eq!(exact_cap, 32);

        // Overflow > 32 rejected with batch_cost_exceeded.
        let overflow = validate_batch_plan(
            &ir,
            &[
                ("map", None),
                ("impact", None),
                ("impact", None),
                ("search", None),
            ],
        )
        .unwrap_err();
        assert_eq!(overflow.0, "batch_cost_exceeded");

        // Mutating symbols_ingest rejected inside /api/v1/batch.
        let mut_err = validate_batch_plan(&ir, &[("symbols_ingest", None)]).unwrap_err();
        assert_eq!(mut_err.0, "mutating_op_in_batch");

        // HCI gate: zero "ours" / "theirs" substrings in generated JSON Schema or TS SDK.
        let js_str = serde_json::to_string(&generate_json_schema()).unwrap().to_ascii_lowercase();
        assert!(!js_str.contains("ours") && !js_str.contains("theirs"));
        let ts_str = generate_typescript_sdk().to_ascii_lowercase();
        assert!(!ts_str.contains("ours") && !ts_str.contains("theirs"));
    }
}
