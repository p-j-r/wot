# Wot Agent & Automation Guide

This guide is the canonical CLI, JSON, exit-code, sandbox, and `apps/wot_cli_bridge` delegation contract for autonomous coding agents operating on Wot repositories.

For concise root entrypoints, see [`AGENTS.md`](https://github.com/p-j-r/wot/blob/main/AGENTS.md) and [`SKILL.md`](https://github.com/p-j-r/wot/blob/main/SKILL.md).

---

## 1. First-Step Discovery (`wot schema` & `wot guide`)

Never guess subcommands, flags, or JSON field names. Query Wot's synchronous, self-describing discovery commands first (no daemon or remote brain startup required):

```bash
wot schema --json
wot schema --category workspace-editing --json
wot schema --category code-explore --json
wot schema --audience agent-safe --json
wot schema --api forge --fields topic,ops

wot guide --topic agent --json
wot guide --topic code --json
```

- **Supported `wot schema --category` values (7 categories):** `workspace-editing`, `stacks-graph`, `code-explore`, `review-checks-landing`, `sync-auth-offline`, `admin-owner`, `setup-diagnostics`.
- **Supported `wot schema --audience` values:** `everyone`, `agent-safe`, `owner-only`, `setup`.
- **Supported `wot schema --api` topics:** `all`, `rpc`, `batch`, `events`, `errors`, `forge`, `media`, `auth`.
- **Supported `wot guide --topic` values:** `all`, `quickstart`, `from-git`, `recipes`, `agent`, `code`, `conflicts`, `stacks`, `admin`.
- **Global `--fields <mask>` validation & projection:** `--fields k1,k2` (and dotted nested/list masks like `hits.path,hits.line_no`) is validated against the command's payload schema **even when `--json` is omitted**—unknown field keys always fail fast with exit `2` (`Run: wot schema --json`), including on empty list responses. With `--json`, list projections preserve pagination and coverage envelope keys (`truncated`, `truncation_reason`, `next_cursor`, `coverage`) unless `--raw-fields` is also passed.

---

## 2. Workspace Detection & Operating Modes

Wot repositories **never** use a `.git` directory. Walk upward from the working directory to find `<ws_root>/.wot-ws/workspace.toml`:

```toml
ws_id = "ws-kmqwrstz"
repo_id = "my-repo"
mode = "plain"       # "plain" | "local_full" | "sparse"
brain_addr = "..."   # present when connected
sparse_paths = []    # populated when mode == "sparse"
```

| Mode | Behavior |
| :--- | :--- |
| **`plain`** | Standalone local repository in `<ws_root>/.wot-ws/local_store`. Local commands (`wot inspect ws|map|impact`, `wot search`, `wot symbols`, `wot blame`, `wot revert`, `wot check --affected --dry-run`, `wot recover`, `wot bundle`) work offline with `"coverage": "local_full"`; brain-only commands (`sync`, `submit`, `build`, live `check` execution, `handoff`, `comment`/`issue`/`discuss`/`attach`, and remote `inspect ws <remote_ws>`) return exit `5` (`brain_unreachable`). |
| **`local_full`** | Full workspace materialized from the central brain (`wotd`) via `wot _daemon` (serves `@` and locally synced revisions from `local_store` + dirty `@` overlay even offline, enriching `radar_warnings` and inline review `threads` when connected). |
| **`sparse`** | Partial workspace materializing only `sparse_paths`. Codebase queries (`search`, `symbols`, `inspect map`, `inspect impact`) route to the brain for `"coverage": "full"` when online, and exit `1` offline unless `--local-sparse` is passed explicitly (`"coverage": "partial_sparse"` with `"unmounted_prefixes"`). |
| **Not in workspace** | Unless targeted via `--ws <path_or_id>`, `WOT_WORKSPACE`, or `WOT_WS_ID` (or `--repo <repo_id>` where supported), workspace commands fail with exit `1`, context `cwd: <path>`, and `Run: wot open --plain <repo> .` (when `workstation.brain_addr` is unset) or `Run: wot open --local-full <repo> .` (when `workstation.brain_addr` is configured). |

You can override workspace selection explicitly via `--ws <path_or_id>`, `--repo <repo_id>`, `WOT_WORKSPACE`, `WOT_WS_ID`, or `--plain`. Plain and brain workspaces honor `.gitignore`, `.wotignore` (`!pattern` overrides `.gitignore`), `.git/info/exclude`, `[workspace].scratch_paths` in `.wot/config.toml`, and OS/editor defaults (`.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`).

---

## 3. Canonical Non-Interactive Agent Loop & `--json` Commands

Pass `--json` globally and always supply explicit non-interactive flags (`-m`, explicit `<paths...>`, `--keep-*` / `--file`) so `wot` never blocks on `$EDITOR` or `ratatui` TUI screens.

### Recommended Agent Loop (`recommended_agent_loop` in `wot schema`)

1. **Discover & orient:** `wot schema --json` -> `wot --json inspect map` -> `wot --json st`.
2. **Describe `@` (or stack a child change):** `wot open` already creates an initial empty `@` change. On an empty `@`, set its summary directly with `wot desc -m "<summary>"` rather than running `wot start` (which would leave an unused empty parent change behind). Run `wot start -m "<next summary>"` when stacking a new child change on non-empty `@` (or `wot start -m "<summary>" main@tip` to branch from `main@tip`).
3. **Check blast radius & edit:** `wot --json inspect impact -s <sym> -p <path>` -> edit files directly (working-copy edits auto-snapshot into `@` with zero staging step) -> `wot --json diff`.
4. **Sync, verify checks, & land (or bundle offline):**
   - Brain-connected: `wot --json sync` (pushes local revisions and rebases onto `main@tip` by default; pass `--no-rebase` to skip rebasing; **always sync before brain `wot check` or `wot submit`**) -> `wot --json check --affected` -> `wot --json submit` (or `--stack`).
   - Standalone `--plain`: `wot --json check --affected --dry-run` -> `wot --json verify --local` -> `wot --json bundle create "stack(@)" -o out.wotbundle`.
5. **Roll back cleanly if needed:** `wot --json undo` (or `wot revert <path> [--hunk <IDX>]`).

### Command Examples by Task

```bash
# Codebase orientation, search, symbols, blame, and pre-edit blast radius
wot --json inspect map
wot --json search "<pattern>" -p "src/**" --limit 50
wot --json symbols "<query>" --prefix --role def
wot --json symbols ingest ./index.scip -r @
wot --json blame src/lib.rs --start-line 1 --end-line 80
wot --json inspect impact -s <symbol> -p <path>
wot --json inspect impact --from <target_a> --to <target_b>
# (`--map`, `--impact`, and `symbols --ingest` remain supported as aliases)

# Workspace status, auth status, diff, stack graph, and radar
wot --json st
wot --json auth status
wot --json diff
wot --json diff --stat @- -p src/lib.rs
wot --json graph -r "mine() | main"
wot --json radar

# Non-interactive change & stack operations (preview rewrites with --dry-run)
wot --json desc -m "feat: implement parser"
wot --json start -m "feat: add parser error recovery"
wot --json revert src/parser.rs --hunk 0
wot --json revert src/parser.rs --all
wot --json split --dry-run src/parser.rs
wot --json split src/parser.rs -m "feat: extract parser"
wot --json move <k_to_z> --onto <dest_revset> --dry-run
wot --json fold --from @ --into @- --dry-run
wot --json drop <k_to_z> --dry-run
wot --json drop <k_to_z> --force-local

# Ratified checks (offline/online preview vs brain execution) & local store verification
wot --json check --affected --dry-run
wot --json check --affected
wot --json verify --local --strict --full

# Conflict resolution (origin labels: `your change:` / `base:` / `incoming:`)
wot --json resolve <path> --keep-mine
wot --json resolve <path> --keep-incoming
wot --json resolve <path> --keep-base
wot --json resolve <path> --keep-both
wot --json resolve <path> --file <resolved_file>

# Operation journal & revision recovery
wot --json undo --dry-run
wot --json undo
wot --json redo --dry-run
wot --json redo
wot --json history
wot --json history --restore <op_id_prefix> --dry-run
wot --json history --restore <op_id_prefix>
wot --json recover --list
wot --json recover <rev_prefix> --dry-run
wot --json recover <rev_prefix>

# Review threads, inspect, forge issues/discussions, attachments, handoff, sync & landing
wot --json inspect ws
wot --json review
wot --json attach upload ./artifact.png
wot --json comment @ -m "Verified edge cases" --path src/parser.rs --line 18 --upload-id <upload_id>
wot --json issue list --status open --fields num,title,status
wot --json issue create -t "Follow-up task" -m "Details" --attach notes.txt
wot --json issue link 12 <k_to_z> --kind resolves
wot --json issue close 12 -m completed
wot --json discuss create -t "RFC question" --category qa -m "Context"
wot --json discuss edit 15 -t "Updated RFC question" -m "Clarified scope"
wot --json discuss accept-answer 15 2
wot --json sync --dry-run
wot --json sync
wot --json handoff @ --to alice -m "Ready for owner review"
wot --json submit --stack
wot --json bundle create "stack(@)" -o feature.wotbundle
wot --json bundle import feature.wotbundle --allow-unrelated
```

### Key JSON Payload Shapes

- **`wot --json search` / `symbols` / `inspect map` / `inspect impact` (Code Exploration Envelope):**
  - Shared top-level metadata: `schema_version`, `repo`, `at` (`{selector, rev_id}`), `coverage` (`"full" | "local_full" | "partial_sparse"`), `unmounted_prefixes`, `index_tier` (`"pkg_graph" | "ast" | "ast+scip"`), `radar_status` (`"ok" | "offline_plain" | "brain_offline"`), `byte_budget`, `bytes_returned`, `truncated`, `truncation_reason`, `next_cursor`, `next_cmd`.
  - Command-specific payload keys:
    - `search`: `hits`, `total_hits`
    - `symbols`: `symbols`
    - `inspect map` (`--map`): `packages`, `directories`, `hubs`, `owners`, `checks` (plus optional `comparison` when `--compare` is passed)
    - `inspect impact` (`--impact`): `radar_warnings`, `owners`, `affected_checks`, `affected_packages`, `nodes`, `edges`, `paths_found`
- **`wot --json st` (`WorkstationStatusReport`):**
  `ws_id`, `repo`, `mode` (`"plain" | "local_full" | "sparse"`), `current_change_id`, `current_prefix`, `description`, `main_seq`, `unsynced_count`, `files` (`[{path, op, is_conflict, symlink_fallback}]`), `conflicts`, `symlink_fallbacks`, `radar_warnings`, `warnings`, `connected`.
- **`wot --json auth status` (Unified Redacted Auth Status):**
  `authenticated`, `principal_kind` (`"user" | "agent_session" | null`), `user_id`, `token_redacted` (always `true`), `token_sha256_prefix`, `token_source` (`"WOT_AGENT_TOKEN" | "stored_session" | null`), `key_kind`, `key_fp_hex`, `hw_flags`, `fido2_hardware`, `login_ns`, `expires_ns`, `brain_addr`, `brain_spki_sha256`, `session_path`. Live bearer `session_token` and raw `WOT_AGENT_TOKEN` values are **never** emitted to `stdout`.
- **`wot --json review` / `wot review --summary`:**
  `change_id`, `prefix`, `rev_id`, `description`, `by`, `changed_count`, `approvals`, `thread_count`, `threads` (inline review comment threads with UUIDs usable via `wot comment --thread <UUID>` when connected to a brain; `[]` offline).
- **Flattened `--dry-run` Reports (`split`, `fold`, `move`, `drop`, `sync`, `checkpoint restore`, `history --restore`, `undo`, `redo`, `recover`):**
  - All `--dry-run` responses return a flat top-level JSON object (no nested `"dry_run"` wrapper) with `"would_mutate": true` whenever executing the operation without `--dry-run` would modify workspace or ref state (`false` only on true no-ops).
  - Stack/sync dry-runs (`split`, `fold`, `move`, `drop`, `sync`) include `SyncDryRunReport` fields at top level (`action`, `would_mutate`, `changes_to_move_or_push`, `landed_to_drop`, `conflict_paths`, `refs_to_update`, `summary`) merged with operation-specific preview identifiers (`first`, `first_prefix`, `first_description`, `rest`, `rest_prefix` with distinct preview IDs on `split`; `dst` on `fold`; `change_id`, `conflicts` on `move`; `change_id` on `drop`).
  - `undo --dry-run`, `redo --dry-run`, and `history --restore <op_id> --dry-run` emit `action`, `would_mutate`, `summary`, `target_op_seq`, `target_op_id`, `target_cmd`, `cursor_before`, `cursor_after`, `snapshot_op_required`, `at_will_move`, `at_from_prefix`, `at_to_prefix`, `files_to_write`, `files_to_remove`, `post_sync_compensating`.
  - `recover <rev> --dry-run` emits `dry_run`, `would_mutate`, `recovered_rev`, `change_id`, `change_prefix`, `description`, `applied_files`, `conflicts`, `summary`.
- **`wot --json blame <path>` & `wot --json revert <path>`:**
  - `blame`: `path`, `rev`, `start_line`, `end_line`, `lines` (`[{line_no, rev, change_id, change_prefix, main_seq, by, summary, ts_ns, text}]`).
  - `revert`: `path`, `reverted_all`, `hunk`, `removed_untracked`, `summary`.
- **`wot --json verify` (`VerifyReport`):**
  `ok`, `store_kind`, `objects_scanned`, `segments_checked`, `bao_checked`, `refs_checked`, `ref_log_entries_checked`, `purged_tombstones`, `reachable_objects`, `unreachable_objects`, `warning_count`, `error_count`, `findings`. Note that `--unreachable` flags superseded pre-amend revisions not pinned in `local_ops` as `unreachable_object` errors; pass `--check unreachable_object=warn` when verifying active workspaces with `--unreachable`.

---

## 4. Deterministic Exit Codes (`0..=5`) & 3-Part Errors

Every CLI error maps deterministically via `wot_proto::ExitCode` (`native/wot_proto/src/errors.rs`) and renders a 3-part message to `stderr` (`native/wot_cli/src/lib.rs`) ending in a runnable single-command `Run:` hint:

```text
<plain-English reason>
  <indented context lines: k..z IDs, paths, origin labels, or brain addr>
Run: <exact next command>
```

| Exit Code | Enum Variant | Mapped `WireErrorCode`s & Conditions |
| :---: | :--- | :--- |
| **`0`** | `Ok` | Success (including `--help`, `--version`, `0`-match `wot search`, and clean `wot verify`) |
| **`1`** | `DomainError` | `not_found`, `cas_mismatch`, `missing_object`, `purged`, `lease_rejected`, `purged_content_present`, `path_invalid`, `case_collision`, `size_limit_exceeded`, `exact_match_ambiguous`, `exact_match_missing`, `ambiguous_prefix`, `waiting_on_parent`, `check_failed`, `owners_approval_missing`, `windows_unsafe_path`, offline `--sparse` query without `--local-sparse`, failing `wot verify`, outside workspace |
| **`2`** | `CliSyntax` | Invalid flags/subcommands (including Git verbs `clone`/`add`/`checkout`/`stash`), unknown `--fields` projection key (with or without `--json`), out-of-bounds `--depth > 6` or unpaired `--from`/`--to`, missing `--config` path, conflicting flags (`--brain --local`, `--local --store`, `symbols --ingest` with query flags, `--tui` or `split -i` with `--json`), fatal check downgrade (`--check bad_blake3=warn`) |
| **`3`** | `PermissionDenied` | `grant_denied`, `acl_denied`, `unauthenticated`, `user_session_required` (`WOT_AGENT_TOKEN` on user/owner ops), `hardware_key_required`, `capability_missing`, `attribution_mismatch` |
| **`4`** | `BudgetOrQuota` | `enospc` (storage full, quota exceeded, or fail-closed `audit_dir` failure) |
| **`5`** | `TimeoutOrTransport` | `brain_unreachable` (including brain commands in `--plain` mode), `frame_too_large` (`> 4 MiB` control or `> 1 MiB` stream) |

---

## 5. Safety, Sandboxing & Privilege Boundaries

### `wot-git-shim` & `[workspace].scratch_paths` in Agent Sandboxes

When `wot-git-shim` is installed as `git` in an agent sandbox:
- **Mutating Git commands fail (`exit 1`):** `commit`, `push`, `pull`, `fetch`, `merge`, `rebase`, `checkout`, `switch`, `reset`, `revert`, `cherry-pick`, `add`, `rm`, `mv`, `stash`, `tag`, `init`, `clone`, `am`, `apply`, `clean`, `gc`, `prune`, `remote`, `config`, `branch`, and `diff --output` are refused inside Wot workspaces with a plain-English `wot` hint. Only the read-only `branch` and `tag` queries listed below are permitted.
- **Read-only metadata queries succeed (`exit 0`):** `rev-parse` (`HEAD`, `@`, `--show-toplevel`, `--is-inside-work-tree`, `--is-bare-repository`, `--git-dir`, `--absolute-git-dir`, `--short`, `--abbrev-ref`, `--symbolic-full-name`), `symbolic-ref [--short] HEAD`, `branch --show-current`, `rev-list --count HEAD`, `tag [-l] --contains [HEAD]`, `tag [-l] --points-at [HEAD]`, `status` (`--porcelain`), `log` (`-n 1`), `describe` (`--always`), `show`, `ls-files` (`-z`), and `diff` (`--name-only`, `--stat`, `--quiet`), backed by `WOT_REV`..`WOT_AUTHOR_EMAIL` or lock-free `.wot-ws/shim-state.json`.
- **Unknown answers fail (`exit 1`):** Queries the workspace cannot answer (commit dates without `WOT_COMMIT_TIME`, `describe` without `--always` or a matching tag, unsupported format placeholders such as `%P`) print nothing to `stdout` and exit `1` so build tools fall back cleanly.
- **Static base marker (`.wot-ws/base-rev`):** Build scripts (e.g., Cargo `build.rs` `cargo:rerun-if-changed`) should watch `.wot-ws/base-rev` rather than `.wot-ws/shim-state.json`; `.wot-ws/base-rev` updates only when the base revision changes, avoiding rebuild loops on working-tree snapshots.
- **`$TMPDIR` / `%TEMP%` & `[workspace].scratch_paths` real-git passthrough:** Invocations targeting genuine Git repositories strictly inside `$TMPDIR` / `%TEMP%` or a configured `[workspace].scratch_paths` directory in `.wot/config.toml` (such as `.lake/` vendored package checkouts) verify every path component of `cwd`, `-C`, `--git-dir`, and `--work-tree` with `O_NOFOLLOW` on Unix or `FILE_ATTRIBUTE_REPARSE_POINT` on Windows (rejecting symlinks/junctions), strip all `GIT_*` override variables, and execute `real_git_bin` with `-c core.fsmonitor=false -c core.hooksPath=/dev/null` (`NUL` on Windows) `-c protocol.ext.allow=never`.
- **Git export revision trailers:** `wot-git export --wot-rev-trailer` (and `wot admin git export --wot-rev-trailer`) appends a `Wot-Rev: <rev_id>` trailer to exported Git commits for downstream traceability.

### `WOT_AGENT_TOKEN` & Owner-Action Boundaries

When `WOT_AGENT_TOKEN` is set in the environment (or a request authenticates via brain `tokens_file`):
- **Allowed under `WOT_AGENT_TOKEN`:**
  - `wot open --plain <repo> [dir]` (as well as brain-connected `wot open` when permitted by grant), `wot verify --local`, `wot verify --store <path>` (including when a local `wot _daemon` is running), and `wot auth status` (redacted JSON with `principal_kind: "agent_session"`, `token_redacted: true`).
  - Standard workspace, stack, search/symbol/blame/impact, check, review/comment/issue/discuss/attach, sync, handoff, submit, and bundle commands—bounded by the session's delegation grant (`repos`, `ro`, `rw`, `deny`, `cli_allow`, `profile`) and `acls.toml`.
- **Refused with exit `3` (`user_session_required`):**
  - `wot auth login`, `wot auth logout`, `wot auth web`
  - `wot approve`
  - `wot token` (`wot token create`)
  - `wot verify --brain`
  - **All** `wot admin <machine|user|purge|kek|flaky|release|git>` subcommands—including **all** `wot admin kek` subcommands (`init`, `rotate`, and `rewrap`)—and all hidden legacy top-level aliases (`wot machine`, `wot user`, `wot purge`, `wot kek`, `wot flaky`, `wot release`, `wot git`).
- CLI JSON errors requiring WebAuthn/FIDO2 hardware confirmation include `"requires_human_stepup": true`—agents must stop immediately and ask the human user rather than retrying.
- Server-side `wot_api_srv` independently enforces `is_owner_action_op/1`, `is_forbidden_agent_op/1` (blocking `purge`, `attachment_s3_purge`, `attachment_s3_*` admin ops, `sccache_get`, and `webauthn_*`), and `wot_auth:check_owner_action/4` / `check_owner_actions/4`.
- Forge scopes are strictly separated by thread `kind` (`"issue"` vs `"discussion"`): default-safe delegated scopes (`issue:read`, `issue:create`, `issue:comment`, `issue:link`, `discussion:read`, `discussion:create`, `discussion:comment`, `attachment:read`, `attachment:upload`) allow scoped collaboration when granted, whereas privileged triage/moderation scopes (`issue:triage`, `issue:close`, `issue:reopen`, `discussion:lock`, `discussion:accept_answer`) are gated off by default unless explicitly listed in `cli_allow`.
- Agent sessions cannot fetch raw objects by hash (`fetch_obj`, `get_obj_*`), self-approve (`allow_owners_approval` is always clamped to `false`), or write protected files (`OWNERS`, `.wot/**`, or repo `protected_paths`).

### Minting Narrowed Agent Tokens (`wot token create`)

A human user (without `WOT_AGENT_TOKEN`) mints a time-bounded, attenuated delegation token from a grant file:

```bash
wot token create --for alice --grant ./agent-grant.cbor --ttl-secs 3600
```

---

## 6. `apps/wot_cli_bridge` Delegation & Event Bus

### Grant Enforcement ([`apps/wot_cli_bridge/src/wot_grant.erl`](https://github.com/p-j-r/wot/blob/main/apps/wot_cli_bridge/src/wot_grant.erl))

`wot_grant` implements delegation grant parsing, subset verification, monotonic clamping, kind-aware forge scope enforcement, and local sandbox `fs.deny` protection:

- **Grant dimensions:** `repos` (`all` or list), `ro` prefixes, `rw` prefixes, `deny` prefixes, `cli_allow` (`all` or method/scope list), `profile` (`default` | `read_only`), `allow_owners_approval` (boolean; stripped to `false` on `validate_and_clamp/2` and `read_only`), and `fs` (`deny`, `ro`).
- **Mandatory local `fs.deny` (`mandatory_local_fs_deny/0`):** Automatically appended to every clamped sandbox grant so agents running on a workstation can never read user credentials or IPC sockets:
  - `~/.config/wot*`, `~/.local/state/wot*`, `~/.ssh`
  - `ws_daemon.sock`, `scm.sock`
  - `%APPDATA%\wot*`, `%LOCALAPPDATA%\wot*`, `\\.\pipe\wot-*`
- **Deterministic CBOR (`encode_cbor/1`):** Encodes `{0?: repos, 1: ro, 2: rw, 3: deny, 4?: cli_allow, 5: allow_owners_approval}` matching Rust `wot_vcs::traits::encode_grant_cbor`.
- **Subset checks (`verify_subset/2`) & attenuation (`attenuate/2`):** Sub-agents can only narrow (`{repo, R}`, `{subdir, P}`, `read_only`, or a stricter child map), never widen `repos`, `ro`, `rw`, `deny`, `cli_allow`, `profile`, or `allow_owners_approval`.

### Event Bus & Execution Pool Adapters ([`apps/wot_cli_bridge/src/wot_events.erl`](https://github.com/p-j-r/wot/blob/main/apps/wot_cli_bridge/src/wot_events.erl))

- **Canonical Events (`wot_proto::schema` 20 SSE events / `wot_events:supported_events/0`):**
  19 domain events—`change_landed`, `change_failed_check`, `approval_requested`, `change_conflicted`, `review_commented`, `handoff_requested`, `post_submit_culprit`, `issue_created`, `issue_updated`, `issue_commented`, `discussion_created`, `discussion_updated`, `discussion_commented`, `attachment_purged`, `purge_epoch_advanced`, `radar_updated`, `landing_queue_updated`, `approval_recorded`, `check_completed`—plus the SSE cursor/ACL invalidation control event `resync_required` (`20` canonical SSE events total).
  Subscribers receive `{wot_event, Event, Payload}` (or invoke `fun(Event, Payload)`), ACL-filtered across `repo` and every entry in `affected_paths` and redacted for non-owners on `purge_epoch_advanced` / `attachment_purged`, with `[wot, event]` telemetry.
- **Sandboxed Execution & Host Space Adapters:**
  - `exec_action(ActionCbor, InputRoot, TimeoutS)` / `wot_exec_action/3`: Routes to `wot_place`, requiring a paired machine holding `sign_results`.
  - `space_disk_stat(MachineId)` and `space_evict_cache(MachineId, TargetBytes)`: Route to `wot_place` for build-node disk telemetry and cache eviction.

### Wire Framing Summary

All port and socket RPCs between `wotd`, `wot-engine` (embedding `wot_git` in-process and serving `--read-sock`), `wot-node`, `wot-web`, and `wot` clients share the 8-byte binary-framed envelope:

```text
<<FrameLen:32/big, JsonLen:32/big, JsonHeader:JsonLen/binary, RawPayload/binary>>
```

where `FrameLen = 4 + JsonLen + byte_size(RawPayload)`, `MAX_CONTROL_FRAME = 4 MiB`, `MAX_STREAM_CHUNK = 1 MiB`, `v = 1`, and Erlang External Term Format (`<<131, ...>>`) frames are rejected fail-closed prior to allocation.
