// GENERATED FROM wot_proto::schema — DO NOT EDIT MANUALLY.
export const WOT_API_SCHEMA_VERSION = "wot-api-0.5.0";
export const MAX_BATCH_ITEMS = 16;
export const MAX_BATCH_COST = 32;

export type ObjectId = `blake3:${string}`;
export type Uuid = string;
export type AtSelector = `main@${number}` | 'main@tip' | `rev:${ObjectId}` | `change:${Uuid}` | `k_to_z:${string}` | `ws:${string}`;

export type WireErrorCode =
  | "not_found"
  | "cas_mismatch"
  | "missing_object"
  | "grant_denied"
  | "acl_denied"
  | "unauthenticated"
  | "purged"
  | "lease_rejected"
  | "purged_content_present"
  | "path_invalid"
  | "case_collision"
  | "size_limit_exceeded"
  | "exact_match_ambiguous"
  | "exact_match_missing"
  | "ambiguous_prefix"
  | "waiting_on_parent"
  | "check_failed"
  | "owners_approval_missing"
  | "enospc"
  | "frame_too_large"
  | "brain_unreachable"
  | "windows_unsafe_path"
  | "user_session_required"
  | "hardware_key_required"
  | "capability_missing"
  | "attribution_mismatch";

export type EdgeErrorCode =
  | "csrf_origin_denied"
  | "rate_limited"
  | "batch_cost_exceeded"
  | "mutating_op_in_batch"
  | "cursor_expired"
  | "unsupported_media_type"
  | "payload_too_large"
  | "gateway_timeout"
  | "step_up_required"
  | "challenge_expired";

export type ApiErrorCode = WireErrorCode | EdgeErrorCode;

export const WIRE_ERROR_HTTP_STATUS: Record<WireErrorCode, { status: number; retryable: boolean; action: string }> = {
  "not_found": { status: 404, retryable: false, action: "none" },
  "cas_mismatch": { status: 409, retryable: true, action: "refetch_and_retry" },
  "missing_object": { status: 404, retryable: false, action: "none" },
  "grant_denied": { status: 403, retryable: false, action: "request_expanded_grant" },
  "acl_denied": { status: 403, retryable: false, action: "none" },
  "unauthenticated": { status: 401, retryable: false, action: "reauthenticate" },
  "purged": { status: 410, retryable: false, action: "tombstone_notice" },
  "lease_rejected": { status: 409, retryable: true, action: "renew_lease" },
  "purged_content_present": { status: 409, retryable: true, action: "scrub_and_resync" },
  "path_invalid": { status: 400, retryable: false, action: "fix_request" },
  "case_collision": { status: 409, retryable: false, action: "rename_path" },
  "size_limit_exceeded": { status: 413, retryable: false, action: "use_streaming_or_tier2" },
  "exact_match_ambiguous": { status: 409, retryable: false, action: "narrow_predicate" },
  "exact_match_missing": { status: 422, retryable: false, action: "refresh_base_file" },
  "ambiguous_prefix": { status: 409, retryable: false, action: "use_longer_prefix" },
  "waiting_on_parent": { status: 409, retryable: true, action: "land_parent_first" },
  "check_failed": { status: 422, retryable: false, action: "inspect_findings" },
  "owners_approval_missing": { status: 412, retryable: false, action: "request_owner_approval" },
  "enospc": { status: 507, retryable: true, action: "free_storage_or_retry" },
  "frame_too_large": { status: 413, retryable: false, action: "reduce_payload_or_stream" },
  "brain_unreachable": { status: 503, retryable: true, action: "backoff_and_retry" },
  "windows_unsafe_path": { status: 400, retryable: false, action: "rename_path" },
  "user_session_required": { status: 403, retryable: false, action: "use_human_session" },
  "hardware_key_required": { status: 403, retryable: true, action: "webauthn_step_up" },
  "capability_missing": { status: 403, retryable: false, action: "pair_capability" },
  "attribution_mismatch": { status: 422, retryable: false, action: "fix_author_attribution" },
};

export interface RpcMethodArgsMap {
  "read": {
    repo: string;
    path: string;
    at: AtSelector;
  };
  "list": {
    repo: string;
    dir?: string;
    at?: AtSelector;
    cursor?: string;
    limit?: number;
  };
  "stat": {
    repo: string;
    path: string;
    at: AtSelector;
  };
  "show": {
    repo: string;
    rev: ObjectId;
  };
  "diff": {
    repo: string;
    a?: AtSelector;
    b?: AtSelector;
    paths?: string[];
    cursor?: string;
    max_bytes?: number;
  };
  "log": {
    repo: string;
    revset_or_path?: string;
    range?: string;
    cursor?: string;
    limit?: number;
  };
  "blame": {
    repo: string;
    path: string;
    at: AtSelector;
    start_line?: number;
    end_line?: number;
  };
  "merge_base": {
    repo: string;
    a: AtSelector;
    b: AtSelector;
  };
  "search": {
    repo: string;
    regex: string;
    at: AtSelector;
    fixed_strings?: boolean;
    paths?: string[];
    cursor?: string;
    limit?: number;
  };
  "symbols": {
    repo: string;
    name: string;
    at: AtSelector;
    prefix?: boolean;
    kind?: string;
    role?: string;
    paths?: string[];
    cursor?: string;
    limit?: number;
  };
  "map": {
    repo: string;
    at: AtSelector;
    paths?: string[];
    depth?: number;
    detail?: string;
    budget_tokens?: number;
    compare?: string;
    refresh?: boolean;
  };
  "impact": {
    repo: string;
    at: AtSelector;
    symbols?: string[];
    paths?: string[];
    from?: string;
    to?: string;
    direction?: string;
    depth?: number;
    limit?: number;
    cursor?: string;
    budget_tokens?: number;
    include_heuristic?: boolean;
    cold_index?: boolean;
  };
  "status": {
    repo: string;
    change_id?: Uuid;
    revset?: string;
    cursor?: string;
    limit?: number;
  };
  "findings": {
    repo: string;
    change_id: Uuid;
    rev?: ObjectId;
  };
  "comments": {
    repo: string;
    change_id: Uuid;
    cursor?: string;
    limit?: number;
  };
  "thread_list": {
    repo: string;
    kind?: string;
    status?: string;
    limit?: number;
  };
  "thread_get": {
    repo: string;
    num: number;
  };
  "attachment_info": {
    repo: string;
    attachment_id: string;
  };
  "radar": {
    repo: string;
    paths?: string[];
  };
  "resolve_prefix": {
    repo: string;
    k_to_z_prefix: string;
  };
  "export_name_list": {
    repo: string;
  };
  "events_since": {
    repo?: string;
    after_seq: number;
    limit?: number;
  };
  "commit": {
    repo: string;
    base_rev: ObjectId;
    change_id?: Uuid;
    expected_change_rev?: ObjectId;
    edits: unknown;
    description: string;
  };
  "change_create": {
    repo: string;
    ws_id?: string;
    description: string;
    base?: AtSelector;
  };
  "describe": {
    repo: string;
    change_id: Uuid;
    text: string;
  };
  "move_change": {
    repo: string;
    change_id: Uuid;
    onto_rev: ObjectId;
  };
  "split_change": {
    repo: string;
    change_id: Uuid;
    paths_or_hunks: unknown;
  };
  "split_by_owner": {
    repo: string;
    change_id: Uuid;
  };
  "fold_change": {
    repo: string;
    dst: Uuid;
    src: Uuid;
  };
  "undo_change": {
    repo: string;
    change_id: Uuid;
    target_rev?: ObjectId;
  };
  "resolve_conflict": {
    repo: string;
    change_id: Uuid;
    path: string;
    resolution: unknown;
  };
  "drop_change": {
    repo: string;
    change_id: Uuid;
  };
  "approve": {
    repo: string;
    change_id: Uuid;
    revision_id: ObjectId;
    verdict: string;
  };
  "check": {
    repo: string;
    change_id: Uuid;
    affected?: boolean;
    dry_run?: boolean;
  };
  "symbols_ingest": {
    repo: string;
    at: AtSelector;
    scip_b64?: string;
  };
  "submit": {
    repo: string;
    change_id: Uuid;
    expected_revision_id: ObjectId;
    stack?: boolean;
  };
  "comment": {
    repo: string;
    change_id: Uuid;
    revision_id: ObjectId;
    path?: string;
    line?: number;
    body: string;
    thread_id?: Uuid;
    upload_ids?: string[];
  };
  "comment_resolve": {
    repo: string;
    change_id: Uuid;
    thread_id: Uuid;
    resolved?: boolean;
  };
  "thread_create": {
    repo: string;
    kind?: string;
    title: string;
    body?: string;
    labels?: string[];
    assignees?: string[];
    category?: string;
    path_scope?: string;
    upload_ids?: string[];
  };
  "thread_edit": {
    repo: string;
    num: number;
    title?: string;
    body?: string;
    labels?: string[];
    assignees?: string[];
  };
  "thread_post_create": {
    repo: string;
    num: number;
    body?: string;
    reply_to_seq?: number;
    upload_ids?: string[];
  };
  "thread_link_change": {
    repo: string;
    num: number;
    change_id: string;
    kind?: string;
    active?: boolean;
  };
  "thread_close": {
    repo: string;
    num: number;
    reason?: string;
  };
  "thread_reopen": {
    repo: string;
    num: number;
  };
  "thread_promote": {
    repo: string;
    num: number;
  };
  "thread_accept_answer": {
    repo: string;
    num: number;
    post_seq: number;
  };
  "thread_lock": {
    repo: string;
    num: number;
    locked?: boolean;
  };
  "attachment_stage": {
    repo: string;
    filename: string;
    content_type: string;
    data_b64?: string;
  };
  "handoff": {
    repo: string;
    change_id: Uuid;
    target: string;
    note?: string;
  };
  "export_name_set": {
    repo: string;
    name: string;
    change_id: Uuid;
  };
  "export_name_delete": {
    repo: string;
    name: string;
  };
  "flaky_clear": {
    repo: string;
    check_name: string;
  };
  "set_push_policy": {
    repo: string;
    allow_direct_push: boolean;
  };
  "release_cherry_pick": {
    repo: string;
    release_name: string;
    main_seq: number;
  };
  "session_delegate": {
    grant_cbor: string;
    ttl_secs: number;
  };
  "reload_acls": {
  };
  "purge_blob": {
    repo: string;
    blob_id: ObjectId;
  };
}

export type RpcMethod = keyof RpcMethodArgsMap;

export const RPC_BATCH_COST: Partial<Record<RpcMethod, number>> = {
  "read": 1,
  "list": 1,
  "stat": 1,
  "show": 1,
  "diff": 3,
  "log": 2,
  "blame": 4,
  "merge_base": 1,
  "search": 8,
  "symbols": 6,
  "map": 8,
  "impact": 10,
  "status": 2,
  "findings": 2,
  "comments": 1,
  "thread_list": 3,
  "thread_get": 1,
  "attachment_info": 1,
  "radar": 2,
  "resolve_prefix": 1,
  "export_name_list": 1,
  "events_since": 1,
};

export const RPC_MUTATING_OPS: ReadonlyArray<RpcMethod> = [
  "commit",
  "change_create",
  "describe",
  "move_change",
  "split_change",
  "split_by_owner",
  "fold_change",
  "undo_change",
  "resolve_conflict",
  "drop_change",
  "approve",
  "check",
  "symbols_ingest",
  "submit",
  "comment",
  "comment_resolve",
  "thread_create",
  "thread_edit",
  "thread_post_create",
  "thread_link_change",
  "thread_close",
  "thread_reopen",
  "thread_promote",
  "thread_accept_answer",
  "thread_lock",
  "attachment_stage",
  "handoff",
  "export_name_set",
  "export_name_delete",
  "flaky_clear",
  "set_push_policy",
  "release_cherry_pick",
  "session_delegate",
  "reload_acls",
  "purge_blob",
];

export const RPC_ALLOWED_FIELDS: Record<RpcMethod, ReadonlyArray<string>> = {
  "read": ["path","at","blob_id","size","mime","is_binary","content_b64"],
  "list": ["dir","at","entries","next_cursor"],
  "stat": ["path","kind","size","id","mode","executable","purged","acl_epoch","purge_epoch","acl_domain_hash"],
  "show": ["id","rev","tree","description","by","by_name","by_email","co_authors","parents","predecessors","main_seq","change_id","change_prefix","author_ns","commit_ns","timestamps","changed","changed_paths"],
  "diff": ["a","b","files","changes","hunks","stats","truncated","next_cursor"],
  "log": ["items","entries","truncated","next_cursor"],
  "blame": ["path","at","lines","start_line","end_line"],
  "merge_base": ["rev","merge_base","main_seq"],
  "search": ["schema_version","repo","at","coverage","unmounted_prefixes","index_tier","radar_status","byte_budget","bytes_returned","hits","total_hits","truncated","truncation_reason","next_cursor","next_cmd","indexed"],
  "symbols": ["schema_version","repo","at","coverage","unmounted_prefixes","index_tier","radar_status","byte_budget","bytes_returned","symbols","truncated","truncation_reason","next_cursor","next_cmd"],
  "map": ["schema_version","repo","at","coverage","unmounted_prefixes","index_tier","radar_status","byte_budget","bytes_returned","truncated","truncation_reason","next_cursor","next_cmd","packages","directories","hubs","owners","checks","compare_diff","graph_indexed"],
  "impact": ["schema_version","repo","at","coverage","unmounted_prefixes","index_tier","radar_status","byte_budget","bytes_returned","truncated","truncation_reason","next_cursor","next_cmd","nodes","edges","paths_found","affected_packages","affected_checks","owners","radar_warnings","hub_dampened","suppressed_ambiguous_count","graph_indexed"],
  "status": ["repo","changes","main_seq","open_changes","next_cursor","change_id","change_prefix","status","rev_id","description","owner","conflicts","approvals","approvals_satisfied","missing_approvals","checks","split_parent","imported_from","revisions","landing_mode"],
  "findings": ["change_id","rev","findings","checks"],
  "comments": ["threads","change_id","comments","next_cursor","attachments"],
  "thread_list": ["repo","items","truncated"],
  "thread_get": ["repo","num","uuid","kind","title","body","body_purged","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","attachments","posts","created_ns","updated_ns","closed_ns","closed_by"],
  "attachment_info": ["attachment_id","storage_kind","purged","filename","content_type","byte_len","sha256","blob_id","s3_key","uploaded_by","uploaded_ns","state","acl_path"],
  "radar": ["active","overlaps","open_changes","local_active"],
  "resolve_prefix": ["change_ids"],
  "export_name_list": ["names","export_names"],
  "events_since": ["events","head_seq","resync_required"],
  "commit": ["rev","change_id","tree","description"],
  "change_create": ["change_id","k_to_z","head_rev","base_rev"],
  "describe": ["change_id","description","head_rev"],
  "move_change": ["change_id","head_rev","conflicts"],
  "split_change": ["primary_change_id","split_change_id"],
  "split_by_owner": ["changes"],
  "fold_change": ["change_id","head_rev"],
  "undo_change": ["change_id","head_rev"],
  "resolve_conflict": ["change_id","head_rev","remaining_conflicts"],
  "drop_change": ["change_id","dropped"],
  "approve": ["change_id","revision_id","verdict","approved_dirs","missing_dirs","ready","approval"],
  "check": ["change_id","passed","checks","affected_targets","affected_packages","dry_run"],
  "symbols_ingest": ["repo","rev_id","records_ingested","files_indexed"],
  "submit": ["state","repo","change_id","rev","mode","queued","main_seq","landed_rev","landed_stack"],
  "comment": ["comment_id","comment_seq","thread_id","created_ns"],
  "comment_resolve": ["repo","change_id","thread_id","resolved","status","updated_ns"],
  "thread_create": ["repo","num","uuid","kind","status","title","by","via_agent","created_ns"],
  "thread_edit": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "thread_post_create": ["repo","num","post_seq","by","via_agent","created_ns"],
  "thread_link_change": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "thread_close": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "thread_reopen": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "thread_promote": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "thread_accept_answer": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "thread_lock": ["repo","num","uuid","kind","title","by","via_agent","status","close_reason","labels","assignees","category","answer_post_seq","path_scope","linked_changes","created_ns","updated_ns","closed_ns","closed_by"],
  "attachment_stage": ["upload_id","attachment_id","blob_id","sha256","filename","content_type","byte_len","expires_ns"],
  "handoff": ["change_id","target","status"],
  "export_name_set": ["repo","name","change_id"],
  "export_name_delete": ["repo","name","deleted"],
  "flaky_clear": ["repo","check_name","cleared"],
  "set_push_policy": ["repo","allow_direct_push","push_policy"],
  "release_cherry_pick": ["repo","release_name","main_seq","rev"],
  "session_delegate": ["session_id","session_token","expires_ns"],
  "reload_acls": ["acl_epoch","reloaded","acl_domain_hash"],
  "purge_blob": ["purged","epoch","blob_id","scrubbed_chunks"],
};

export type SseEventName =
  | "change_landed"
  | "change_failed_check"
  | "approval_requested"
  | "change_conflicted"
  | "review_commented"
  | "handoff_requested"
  | "post_submit_culprit"
  | "issue_created"
  | "issue_updated"
  | "issue_commented"
  | "discussion_created"
  | "discussion_updated"
  | "discussion_commented"
  | "attachment_purged"
  | "purge_epoch_advanced"
  | "radar_updated"
  | "landing_queue_updated"
  | "approval_recorded"
  | "check_completed"
  | "resync_required";

export type Verdict = "approve" | "reject" | "request_changes";

export interface BatchItem<M extends RpcMethod = RpcMethod> {
  id: string;
  method: M;
  args: RpcMethodArgsMap[M];
  fields?: string[];
}

export interface BatchRequest<M extends RpcMethod = RpcMethod> {
  v: 1;
  ops: Array<BatchItem<M>>;
}

