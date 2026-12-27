# AGENTS.md — AI Agent Contract for Project Wot

This file defines the contract for AI coding agents in two contexts:
1. **Operating inside a Wot-managed repository** (using `wot` instead of Git)
2. **Contributing to the Wot monorepo itself**

See [`docs/agent-guide.md`](docs/agent-guide.md) for full JSON schemas, grant clamping rules, and `apps/wot_cli_bridge` internals.

---

## 1. Operating Inside a Wot-Managed Repository

### First-Step Discovery
Run structured discovery before guessing commands or inspecting files manually:

```bash
wot schema --json
wot schema --api forge --fields topic,ops
wot guide --topic agent --json
wot guide --topic code --json
```

When projecting JSON payloads with `--fields <mask>` (e.g., `--fields hits.path,hits.line_no`), Wot preserves top-level pagination and coverage envelope keys (`truncated`, `truncation_reason`, `next_cursor`, `coverage`) unless `--raw-fields` is set; unknown field names exit `2` (`Run: wot schema --json`).

### Workspace Detection & Modes
Wot repositories have **no `.git` directory**. Locate the nearest ancestor containing `.wot-ws/workspace.toml`:

- **`plain`**: Standalone local repository stored in `.wot-ws/local_store`. Local inspection and codebase queries (`inspect` including `--map` and `--impact`, `search`, `symbols`, and `check --affected --dry-run`) work offline; commands requiring a live brain (`sync`, `submit`, live `check` execution, `build`, `review` network actions, `handoff`, and inspecting unknown remote workspaces with `inspect <remote_ws>`) fail deterministically with exit `5` (`brain_unreachable`). Plain and brain workspaces share `.gitignore`, `.wotignore`, `.git/info/exclude`, and OS scratch defaults (`.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`), with `.wotignore` able to re-include (`!pattern`).
- **`local_full`**: Brain-connected full tree checkout managed via `wot _daemon` (serves `@` and synced local revisions offline from `local_store` + dirty `@` overlay, enriching `radar_warnings` when connected).
- **`sparse`**: Brain-connected partial tree checkout (`sparse_paths` materialized; unmounted subtrees omitted). Codebase queries (`search`, `symbols`, `inspect --map`, `inspect --impact`) route through the brain for `"coverage": "full"` when online, and fail offline with exit `1` unless `--local-sparse` is passed explicitly (`"coverage": "partial_sparse"` with `"unmounted_prefixes"`).
- **Outside a workspace**: Unless targeted explicitly via `--ws <path_or_id>`, `WOT_WORKSPACE`, or `WOT_WS_ID`, any workspace command exits `1` (`Not inside a Wot workspace (no .wot-ws/workspace.toml found).`) with `Run: wot open --plain <repo> [dir]` (when no brain is configured) or `Run: wot open <repo> [dir] --local-full` (when `brain_addr` is configured).

### Core Non-Interactive Agent Loop
Always pass `--json` and non-interactive flags so `wot` never opens a TUI or `$EDITOR`:

1. **Orient on codebase architecture, search symbols, & inspect state:**
   ```bash
   wot --json inspect --map
   wot --json search "<pattern>" -p "crates/**"
   wot --json symbols "<query>" --prefix
   wot --json st
   wot --json diff
   wot --json graph -r "mine() | main"
   wot --json radar
   ```
   (`wot search` exits `0` even on `0` matches; add `--local-sparse` only when intentionally querying mounted paths in an offline `sparse` workspace.)
2. **Isolate your change & check pre-edit blast radius:**
   ```bash
   wot start -m "feat: concise summary of task"
   wot --json inspect --impact -s <symbol> -p <path>
   wot --json inspect --impact --from <target_a> --to <target_b>
   # Or update the active change description non-interactively:
   wot desc -m "feat: updated summary"
   ```
   Working-copy edits snapshot automatically into `@`—there is no staging step. Traversal `--depth` is bounded to `1..=6` (`--depth > 6` fails with exit `2`).
3. **Manipulate stacks non-interactively (preview destructive rewrites with `--dry-run`, and pass `-r <revset>` or positional revset consistently):**
   ```bash
   wot --json split --dry-run path/a.rs
   wot --json split path/a.rs -m "feat: extracted part"
   wot --json move <k_to_z> --onto <dest_revset>
   wot --json fold --from <src> --into <dst>
   ```
4. **Preview & verify checks before handoff or submit:**
   ```bash
   wot --json check --affected --dry-run  # Preview affected packages & checks (works in --plain & connected modes)
   wot --json check --affected            # Brain-connected ratified checks
   wot --json verify --local              # Local object-store integrity
   ```
5. **Resolve conflicts with origin labels (viewpoint-neutral `your change:` / `base:` / `incoming:`):**
   Wot labels conflict origins strictly as `your change: <prefix>`, `base`, and `incoming` (and writes `.wot-conflict.<name>` sidecars for binary or modify-vs-delete conflicts). Wot **rejects** Git-inherited side terminology everywhere.
   ```bash
   wot resolve <path> --keep-mine
   wot resolve <path> --keep-incoming
   wot resolve <path> --keep-base
   wot resolve <path> --file <resolved_file_path>
   ```
6. **Recover safely:**
   ```bash
   wot --json undo --dry-run
   wot --json undo
   wot --json redo --dry-run
   wot --json redo
   wot --json history
   wot --json history --restore <op_id_prefix>
   wot --json recover --list
   wot --json recover <rev_prefix> --dry-run
   ```
7. **Hand off, bundle, or submit:**
   ```bash
   wot --json inspect                         # Inspect current workspace offline or remote ws via brain
   wot --json issue list --fields num,title,status
   wot --json handoff <revset> --to <principal> -m "ready for review"
   wot --json submit --stack                  # Brain-connected landing train
   wot --json bundle create @ -o out.wotbundle # Air-gapped / --plain transfer
   wot --json bundle import out.wotbundle --allow-unrelated
   ```

### Build-Script Compatibility (`wot-git-shim`)
- Do **not** run mutating `git` commands (`commit`, `add`, `checkout`, `stash`, `push`, `pull`, `merge`, `rebase`, `reset`, `init`, `clone`, etc.) inside a Wot workspace.
- `wot` rejects Git verbs with exit `2`, and `wot-git-shim` (installed as `git` in sandboxed `PATH`) refuses all 26 mutating Git verbs with exit `1`.
- `wot-git-shim` answers read-only metadata queries (`rev-parse`, `status --porcelain`, `log`, `describe`, `show`, `ls-files`, `diff`) inside Wot workspaces from env vars (`WOT_REV`) or live `.wot-ws/shim-state.json` without taking any `fjall` lock, and only passes through real `git` for isolated repositories strictly inside `$TMPDIR`/`%TEMP%` (verifying every path component with `O_NOFOLLOW` on Unix or `FILE_ATTRIBUTE_REPARSE_POINT` on Windows and stripping all `GIT_*` env vars).
- CLI repo-relative path flags (`diff`, `split`, `resolve`, `comment`, `radar`, `open --sparse --paths`) accept forward or Windows backslashes (`\` -> `/` normalized automatically); Windows workstations communicate with `wot _daemon` / `scm-server` over per-user SID-checked named pipes (`\\.\pipe\wot-<user>`, `\\.\pipe\wot-scm-<user>`), with `install.ps1` and `wot completions powershell` supported natively.

### Deterministic Exit Codes (`0..=5`) & 3-Part Errors
Every `wot` failure prints a 3-part plain-English error to `stderr` and exits with an exact `ExitCode`:
1. Line 1: Plain-English `reason`
2. Indented lines (`  ...`): `k..z` change IDs, paths, or origin context
3. Final line: `Run: <exact_next_command>`

| Exit Code | Meaning | Typical Causes |
| :---: | :--- | :--- |
| `0` | Success | Command completed cleanly (including `0`-match `wot search`) |
| `1` | Domain error | Conflict, missing change/path, `cas_mismatch`, `check_failed`, `owners_approval_missing`, `ambiguous_prefix`, offline `--sparse` query without `--local-sparse`, `wot verify` failure |
| `2` | CLI syntax error | Unknown subcommand (including Git verbs), invalid flag combination, unknown `--fields` key, out-of-bounds `--depth > 6`, missing config file, fatal `--check` downgrade attempt |
| `3` | Permission / auth / grant denied | Unauthenticated, `WOT_AGENT_TOKEN` attempting user/owner command (`user_session_required`), `grant_denied`, `acl_denied`, `hardware_key_required`, `capability_missing` |
| `4` | Budget or quota exceeded | `enospc` (disk full, storage quota, fail-closed `audit.log` write failure) |
| `5` | Timeout or transport error | `brain_unreachable` (including brain commands run in `--plain` mode), `frame_too_large` |

### Safe vs. Admin / Owner Command Boundaries
Agent sessions (e.g., `WOT_AGENT_TOKEN` or brain `tokens_file` bearer tokens) are **never** allowed to impersonate a user or run owner/admin commands. Attempting any restricted command exits `3` (`user_session_required`):

| Classification | Commands | Agent Access |
| :--- | :--- | :--- |
| **Safe Inspection & Local Ops** | `wot` (overview), `st`, `diff`, `graph`/`log`, `radar`, `inspect` (`--map`, `--impact`), `search`, `symbols` (read queries), `check --affected --dry-run`, `schema`, `guide`, `prompt`, `watch --once`, `verify --local` | Allowed (bounded by delegation grant `ro`/`rw`/`deny`/`cli_allow` and `acls.toml`) |
| **Safe Workspace Mutation** | `open`, `start`, `switch`, `desc`, `split`, `fold`, `move`, `drop`, `resolve`, `undo`, `redo`, `recover`, `history`, `checkpoint`, `symbols --ingest`, `sync`, `build`, `check`, `submit`, `review --summary`, `comment`, `issue`, `discuss`, `attach`, `handoff`, `bundle`, `export-name`, `pin`, `unpin` | Allowed unless `profile = "read_only"` or restricted by `cli_allow`/forge grant scopes/`rw`/`protected_paths` (`OWNERS`, `.wot/**`) |
| **User-Session Only (No `WOT_AGENT_TOKEN`)** | `auth login`, `auth web`, `approve`, `token create` | **Forbidden (`exit 3`, `requires_human_stepup` on hardware step-up)** |
| **Owner / Brain-Admin Only** | `wot admin <machine\|user\|purge\|kek\|flaky\|release\|git>` (and top-level aliases `machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`), `wot verify --brain` | **Forbidden (`exit 3`)** |

---

## 2. Contributing to the Wot Monorepo

When modifying the Wot monorepo itself:

- **Architecture layout:**
  - `apps/` — Erlang/OTP 27+ brain (`wot_core`, `wot_api`, `wot_cli_bridge`) with 3 Hex deps
  - `native/` — 17 Rust 2024 crates (`wot`, `wot-git-shim`, `wot-engine`, `wot-git`, `wot-node`, `wot-sandbox-exec`, plus optional `wot-web`)
  - `web/` — Optional standalone Web Forge SPA (`wot-web-ui`, built with Vite/Node 22 + Ed25519/BLAKE3 manifest + `media-sw.js`)
  - `ide/` — VSCodium (`ide/vscodium-wot`) and Neovim (`ide/neovim-wot`) plugins over `scm-server`
  - `config/` — Brain, ACL, OTP `sys.config`, compute node, example workstation, and optional `wot-web.toml` configs
  - `test/` — Erlang Common Test (`test/ct/`), TAP black-box suites (`test/t/`), Git interop (`test/git-compat/`), benchmarks (`test/perf/`)
- **Required validation before completing any code change:**
  ```bash
  cd native && cargo clippy --all-targets -- -D warnings
  cd native && cargo test --workspace --release
  rebar3 compile && rebar3 dialyzer && rebar3 ct --verbose
  make stage-bins && prove -j4 test/t/t[0-9]*.sh
  ```
- **Hard codebase invariants:**
  1. Only emit `your change:` / `base:` / `incoming:` conflict labels—never Git-inherited conflict side names—in CLI output, TUI screens, conflict markers, or errors (`test_assert_clean_wot_language` enforces this).
  2. Never add Git mutating CLI verbs (`clone`, `add`, `checkout`, `stash`) to `wot`.
  3. Never colocate `.git` inside Wot workspaces or create hardlinks in `wot_cache_mount` (use CoW reflink/clonefile or plain copy).
  4. Keep `shard_for_ref(repo_id, ref_name)` identical across Rust and Erlang (`sha256(<<(len):16/big, repo_id, ref_name>>)[0] & 63`).
  5. Keep 8-byte binary framing fail-closed (`4 MiB` control, `1 MiB` stream, reject ETF byte `131`).
  6. Record architectural deviations or measurements in [`DECISIONS.md`](DECISIONS.md) and separation/exposure updates in [`FEATURES.md`](FEATURES.md).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for toolchain versions and additional targets.
