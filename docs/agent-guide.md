# Wot Agent & Automation Guide

This guide defines the complete CLI, JSON, exit-code, sandbox, and `apps/wot_cli_bridge` delegation contract for autonomous coding agents.

For the concise root entrypoint, see [`AGENTS.md`](https://github.com/p-j-r/wot/blob/main/AGENTS.md) and [`SKILL.md`](https://github.com/p-j-r/wot/blob/main/SKILL.md).

---

## 1. First-Step Discovery (`wot schema` & `wot guide`)

Avoid trial-and-error flag guessing. Wot provides self-describing, machine-readable discovery commands:

```bash
wot schema --json
wot schema --category workspace-editing --json
wot schema --category code-explore --json
wot schema --audience agent-safe --json
wot schema --api forge --fields topic,ops

wot guide --topic agent --json
wot guide --topic code --json
```

- Supported `wot schema --category` values: `workspace-editing`, `stacks-graph`, `code-explore`, `review-checks-landing`, `sync-auth-offline`, `admin-owner`, `setup-diagnostics`.
- Supported `wot schema --audience` values: `everyone`, `agent-safe`, `owner-only`, `setup`.
- Supported `wot schema --api` topics: `all`, `rpc`, `batch`, `events`, `errors`, `forge`, `media`, `auth`.
- Pass global `--fields k1,k2` with `--json` to project minimal fields cleanly. Nested/list projections preserve pagination and coverage envelope keys (`truncated`, `truncation_reason`, `next_cursor`, `coverage`) unless `--raw-fields` is set; unknown `--fields` keys fail with exit `2` (`Run: wot schema --json`).
- Supported `wot guide --topic` values: `all`, `quickstart`, `from-git`, `recipes`, `agent`, `code`, `conflicts`, `stacks`, `admin`.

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
| **`plain`** | Standalone local repository in `<ws_root>/.wot-ws/local_store`. Local commands (including `wot inspect` / `--map` / `--impact`, `wot search`, `wot symbols`, `wot check --affected --dry-run`, and `wot recover`) work offline with `"coverage": "local_full"`; brain-only commands (`sync`, `submit`, `build`, live `check` execution, `handoff`, `review` network actions, and remote `inspect <remote_ws>`) return exit `5` (`brain_unreachable`). |
| **`local_full`** | Full workspace materialized from the central brain (`wotd`) via `wot _daemon` (serves `@` and locally synced revisions from `local_store` + dirty `@` overlay even offline, enriching `radar_warnings` when connected). |
| **`sparse`** | Partial workspace materializing only `sparse_paths`. Codebase queries (`search`, `symbols`, `inspect --map`, `inspect --impact`) route to the brain for `"coverage": "full"` when online, and exit `1` offline unless `--local-sparse` is passed explicitly (`"coverage": "partial_sparse"` with `"unmounted_prefixes"`). |
| **Not in workspace** | Unless targeted via `--ws <path_or_id>`, `WOT_WORKSPACE`, or `WOT_WS_ID`, workspace commands fail with exit `1`, context `cwd: <path>`, and `Run: wot open --plain <repo> [dir]` (when no brain is configured) or `Run: wot open <repo> [dir] --local-full` (when `brain_addr` is set). |

You can override workspace selection explicitly via `--ws <path_or_id>`, `--repo <repo_id>`, `WOT_WORKSPACE`, or `--plain`.

---

## 3. Structured `--json` Workflow

Pass `--json` globally and use non-interactive flags so `wot` never blocks on `$EDITOR` or `ratatui` TUI screens:

```bash
# Codebase orientation, search, symbols, and pre-edit blast radius
wot --json inspect --map
wot --json search "<pattern>" -p "src/**" --limit 50
wot --json symbols "<query>" --prefix --role def
wot --json inspect --impact -s <symbol> -p <path>
wot --json inspect --impact --from <target_a> --to <target_b>

# Status (auto-snapshots working tree into `@` first)
wot --json st

# Unified diff (filtered by revset or path)
wot --json diff
wot --json diff @- -p src/lib.rs

# Stack & main@N graph (alias: `wot log`)
wot --json graph -r "mine() | main"

# Nearby overlapping edits from wot_radar
wot --json radar

# Non-interactive edits & stack management
wot --json start -m "feat: implement parser"
wot --json desc -m "feat: implement parser + tests"
wot --json split --dry-run src/parser.rs
wot --json split src/parser.rs -m "feat: extract parser"
wot --json move <k_to_z> --onto <dest_revset> --dry-run
wot --json fold --from @ --into @- --dry-run
wot --json drop <k_to_z> --dry-run

# Ratified checks (preview offline/online vs live brain execution) & local store verification
wot --json check --affected --dry-run
wot --json check --affected
wot --json verify --local --strict --full

# Conflict resolution (origin labels: `your change:` / `base:` / `incoming:`)
wot --json resolve <path> --keep-mine
wot --json resolve <path> --keep-incoming
wot --json resolve <path> --keep-base
wot --json resolve <path> --file <resolved_file>

# Operation journal & revision recovery
wot --json undo --dry-run
wot --json undo
wot --json redo --dry-run
wot --json redo
wot --json history
wot --json history --restore <op_id_prefix>
wot --json recover --list
wot --json recover <rev_prefix> --dry-run
wot --json recover <rev_prefix>

# Review summary, inspect, comments, handoff, bundles, and landing
wot --json inspect
wot --json review --summary
wot --json comment @ -m "Verified edge cases" --path src/parser.rs --line 18
wot --json issue list --status open --fields num,title,status
wot --json issue create -t "Follow-up task" -m "Details" --attach notes.txt
wot --json discuss create -t "RFC question" --category qa -m "Context"
wot --json attach upload ./artifact.png
wot --json handoff @ --to alice -m "Ready for owner review"
wot --json submit --stack
wot --json bundle create "stack(@)" -o feature.wotbundle
wot --json bundle import feature.wotbundle --allow-unrelated
```

### Key JSON Payload Shapes

- **`wot --json search` / `symbols` / `inspect --map` / `inspect --impact` (Code Exploration Envelope):**
  Shared top-level metadata: `schema_version`, `repo`, `at` (`{selector, rev_id}`), `coverage` (`"full" | "local_full" | "partial_sparse"`), `unmounted_prefixes`, `index_tier` (`"pkg_graph" | "ast" | "ast+scip"`), `radar_status` (`"ok" | "offline_plain" | "brain_offline"`), `byte_budget`, `bytes_returned`, `truncated`, `truncation_reason`, `next_cursor`, `next_cmd`—plus `hits`/`total_hits` (`search`), `symbols` (`symbols`), `packages`/`directories`/`hubs`/`owners`/`checks` (`inspect --map`), or risk-ordered `radar_warnings`/`governance`/`affected_packages`/`nodes`/`edges`/`paths` (`inspect --impact`).
- **`wot --json st` (`WorkstationStatusReport`):**
  `ws_id`, `repo`, `mode` (`"plain" | "local_full" | "sparse"`), `current_change_id`, `current_prefix`, `description`, `main_seq`, `unsynced_count`, `files` (`[{path, op, is_conflict, symlink_fallback}]`), `conflicts`, `symlink_fallbacks`, `radar_warnings`, `connected`.
- **`--dry-run` (`SyncDryRunReport` on `split`, `fold`, `move`, `drop`, `sync`):**
  `action`, `would_mutate`, `changes_to_move_or_push`, `landed_to_drop`, `conflict_paths`, `refs_to_update`, `summary`.
- **`undo --dry-run` / `redo --dry-run` (`UndoRedoDryRunReport`):**
  `action`, `would_mutate`, `summary`, `target_op_seq`, `target_op_id`, `target_cmd`, `cursor_before`, `cursor_after`, `snapshot_op_required`, `at_will_move`, `at_from_prefix`, `at_to_prefix`, `files_to_write`, `files_to_remove`, `post_sync_compensating`.
- **`recover <rev> --dry-run` (`RecoverApplyReport`):**
  `dry_run`, `would_mutate`, `recovered_rev`, `change_id`, `change_prefix`, `description`, `applied_files`, `conflicts`, `summary`.
- **`wot --json verify` (`VerifyReport`):**
  `ok`, `store_kind`, `objects_scanned`, `segments_checked`, `bao_checked`, `refs_checked`, `ref_log_entries_checked`, `purged_tombstones`, `reachable_objects`, `unreachable_objects`, `warning_count`, `error_count`, `findings`. Note that `--unreachable` flags superseded pre-amend and `wot recover` revisions in active `--plain` workspaces as `unreachable_object` errors; use a clean post-import store for strict zero-unreachable verification, or pass `--check unreachable_object=warn` in active workspaces.

---

## 4. Deterministic Exit Codes (`0..=5`) & 3-Part Errors

Every CLI error maps deterministically via `wot_proto::ExitCode` (`native/wot_proto/src/errors.rs`) and renders a 3-part message to `stderr` (`native/wot_cli/src/lib.rs`):

```text
<plain-English reason>
  <indented context lines: k..z IDs, paths, origin labels, or brain addr>
Run: <exact next command>
```

| Exit Code | Enum Variant | Mapped `WireErrorCode`s & Conditions |
| :---: | :--- | :--- |
| **`0`** | `Ok` | Success (including `--help`, `--version`, `0`-match `wot search`, and clean `wot verify`) |
| **`1`** | `DomainError` | `not_found`, `cas_mismatch`, `missing_object`, `purged`, `lease_rejected`, `purged_content_present`, `path_invalid`, `case_collision`, `size_limit_exceeded`, `exact_match_ambiguous`, `exact_match_missing`, `ambiguous_prefix`, `waiting_on_parent`, `check_failed`, `owners_approval_missing`, `windows_unsafe_path`, offline `--sparse` query without `--local-sparse`, failing `wot verify`, outside workspace |
| **`2`** | `CliSyntax` | Invalid flags/subcommands (including Git verbs `clone`/`add`/`checkout`/`stash`), unknown `--fields` projection key, out-of-bounds `--depth > 6` or unpaired `--from`/`--to`, missing `--config` path, conflicting flags (`--brain --local`), fatal check downgrade (`--check bad_blake3=warn`) |
| **`3`** | `PermissionDenied` | `grant_denied`, `acl_denied`, `unauthenticated`, `user_session_required` (e.g., `WOT_AGENT_TOKEN` on user/owner ops), `hardware_key_required`, `capability_missing`, `attribution_mismatch` |
| **`4`** | `BudgetOrQuota` | `enospc` (storage full, quota exceeded, or fail-closed `audit_dir` failure) |
| **`5`** | `TimeoutOrTransport` | `brain_unreachable` (including brain commands in `--plain` mode), `frame_too_large` (`> 4 MiB` control or `> 1 MiB` stream) |

---

## 5. Safety, Sandboxing & Privilege Boundaries

### `wot-git-shim` in Agent Sandboxes

When `wot-git-shim` is installed as `git` in an agent sandbox:
- **Mutating Git commands fail (`exit 1`):** `commit`, `push`, `pull`, `fetch`, `merge`, `rebase`, `checkout`, `switch`, `reset`, `revert`, `cherry-pick`, `add`, `rm`, `mv`, `stash`, `tag`, `init`, `clone`, `am`, `apply`, `clean`, `gc`, `prune`, `remote`, `config`, `branch`, and `diff --output` are refused inside Wot workspaces with a plain-English `wot` hint. The read-only forms of `tag` and `branch` listed below are the only exceptions.
- **Read-only metadata queries succeed (`exit 0`):** `rev-parse` (`HEAD`, `@`, `--show-toplevel`, `--is-inside-work-tree`, `--is-bare-repository`, `--git-dir`, `--absolute-git-dir`, `--short`, `--abbrev-ref`, `--symbolic-full-name`), `symbolic-ref [--short] HEAD`, `branch --show-current`, `tag [-l] --contains HEAD`, `tag [-l] --points-at HEAD`, `rev-list --count HEAD`, `status` (`--porcelain`), `log`, `describe`, `show`, `ls-files` (`-z`), and `diff` (`--name-only`, `--stat`, `--quiet`), backed by `WOT_REV`..`WOT_AUTHOR_EMAIL` or live `.wot-ws/shim-state.json`.
- **Unknown answers fail (`exit 1`):** A query the workspace cannot answer prints nothing to standard output, so build tools use their own fallback. Examples are a commit date without a known commit time, `describe` without `--always` or a tag, and format placeholders such as `%P`.
- **Static base marker (`.wot-ws/base-rev`):** Build scripts (e.g., Cargo `build.rs` using `cargo:rerun-if-changed`) should watch `.wot-ws/base-rev` rather than `.wot-ws/shim-state.json`; `.wot-ws/base-rev` records only the non-dirty base revision and avoids rebuild loops on working-tree snapshots.
- **`$TMPDIR` / `%TEMP%` & `[workspace].scratch_paths` real-git passthrough:** Invocations targeting genuine Git repositories strictly inside `$TMPDIR` / `%TEMP%` or a configured `[workspace].scratch_paths` directory (such as Lean `.lake/` vendored package checkouts) verify every path component of `cwd`, `-C`, `--git-dir`, and `--work-tree` with `O_NOFOLLOW` (no symlinks/junctions), strip all `GIT_*` override variables, and execute `real_git_bin` with `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`.
- **Git export revision trailers:** `wot-git export --wot-rev-trailer` appends a `Wot-Rev: <rev_id>` trailer to exported Git commits when downstream tooling requires traceability back to Wot revisions.

### `WOT_AGENT_TOKEN` & Owner-Action Boundaries

When `WOT_AGENT_TOKEN` is set in the environment (or a request authenticates via brain `tokens_file`):
- `wot` **refuses** `wot auth login`, `wot auth web`, `wot approve`, `wot token create`, `wot verify --brain`, and all `wot admin <machine|user|purge|kek|flaky|release|git>` commands (and their top-level aliases) with exit `3` (`user_session_required`).
- CLI JSON errors requiring WebAuthn/human presence include `"requires_human_stepup": true`.
- Server-side `wot_api_srv` independently enforces `is_owner_action_op/1`, `is_forbidden_agent_op/1` (blocking `purge`, `attachment_s3_purge`, `attachment_s3_*` admin ops, and `webauthn_*`), and `wot_auth:check_owner_action/4`.
- Forge issue/discussion scopes (`issue:read`, `issue:create`, `issue:comment`, `issue:link`, `discussion:read`, `discussion:comment`, `attachment:read`, `attachment:upload`) allow delegated work when granted; privileged triage/close scopes (`issue:triage`, `issue:close`, `issue:reopen`, `discussion:lock`, `discussion:accept_answer`) require explicit opt-in in `cli_allow`.
- Agent sessions cannot fetch raw objects by hash (`fetch_obj`, `get_obj_*`), self-approve (`allow_owners_approval` is always forced `false` on delegated/clamped grants), or write protected files (`OWNERS`, `.wot/**`, or repo `protected_paths`).

### Minting Narrowed Agent Tokens (`wot token create`)

A human user (without `WOT_AGENT_TOKEN`) mints a time-bounded, attenuated delegation token from a grant file:

```bash
wot token create --for alice --grant ./agent-grant.cbor --ttl-secs 3600
```

---

## 6. `apps/wot_cli_bridge` Delegation & Event Bus

### Grant Enforcement ([`apps/wot_cli_bridge/src/wot_grant.erl`](https://github.com/p-j-r/wot/blob/main/apps/wot_cli_bridge/src/wot_grant.erl))

`wot_grant` implements delegation grant parsing, subset verification, monotonic clamping, and local sandbox `fs.deny` protection:

- **Grant dimensions:** `repos` (`all` or list), `ro` prefixes, `rw` prefixes, `deny` prefixes, `cli_allow` (`all` or method list), `profile` (`default` | `read_only`), `allow_owners_approval` (boolean; stripped to `false` on `validate_and_clamp/2` / `read_only`), and `fs` (`deny`, `ro`).
- **Mandatory local `fs.deny` (`mandatory_local_fs_deny/0`):** Automatically appended to every clamped sandbox grant so agents running on a workstation can never read user credentials or IPC sockets:
  - `~/.config/wot*`, `~/.local/state/wot*`, `~/.ssh`
  - `ws_daemon.sock`, `scm.sock`
  - `%APPDATA%\wot*`, `%LOCALAPPDATA%\wot*`, `\\.\pipe\wot-*`
- **Deterministic CBOR (`encode_cbor/1`):** Encodes `{0?: repos, 1: ro, 2: rw, 3: deny, 4?: cli_allow, 5: allow_owners_approval}` matching Rust `wot_vcs::traits::encode_grant_cbor`.
- **Subset checks (`verify_subset/2`) & attenuation (`attenuate/2`):** Sub-agents can only narrow (`{repo, R}`, `{subdir, P}`, `read_only`, or a stricter child map), never widen `repos`, `ro`, `rw`, `deny`, `cli_allow`, `profile`, or `allow_owners_approval`.

### Event Bus & Execution Pool Adapters ([`apps/wot_cli_bridge/src/wot_events.erl`](https://github.com/p-j-r/wot/blob/main/apps/wot_cli_bridge/src/wot_events.erl))

- **Canonical Events (`supported_events/0`):**
  `change_landed`, `change_failed_check`, `change_conflicted`, `post_submit_culprit`, `approval_requested`, `review_commented`, `handoff_requested`, `issue_created`, `issue_updated`, `issue_commented`, `discussion_created`, `discussion_commented`, `attachment_purged`, and `purge_epoch_advanced`.
  Subscribers receive `{wot_event, Event, Payload}` (or invoke `fun(Event, Payload)`), ACL-filtered by `affected_paths` and redacted on `purge_epoch_advanced` / `attachment_purged`, with `[wot, event]` telemetry.
- **Sandboxed Execution & Host Space Adapters:**
  - `exec_action(ActionCbor, InputRoot, TimeoutS)` / `wot_exec_action/3`: Routes to `wot_place`, requiring a paired machine holding `sign_results`.
  - `space_disk_stat(MachineId)` and `space_evict_cache(MachineId, TargetBytes)`: Route to `wot_place` for build-node disk telemetry and cache eviction.

### Wire Framing Summary

All port and socket RPCs between `wotd`, `wot-engine`, `wot-git`, `wot-node`, and `wot` clients share the 8-byte binary-framed envelope:

```text
<<FrameLen:32/big, JsonLen:32/big, JsonHeader:JsonLen/binary, RawPayload/binary>>
```

where `FrameLen = 4 + JsonLen + byte_size(RawPayload)`, `MAX_CONTROL_FRAME = 4 MiB`, `MAX_STREAM_CHUNK = 1 MiB`, `v = 1`, and Erlang External Term Format (`<<131, ...>>`) frames are rejected fail-closed prior to allocation.
