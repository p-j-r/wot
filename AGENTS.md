# AGENTS.md — AI Agent Contract for Project Wot

This file is the concise entrypoint for AI coding agents in two contexts:
1. **Operating inside a Wot-managed repository** (using `wot` instead of Git)
2. **Contributing to the Wot monorepo itself**

[`docs/agent-guide.md`](docs/agent-guide.md) and `wot schema --json` are the canonical sources of truth for full CLI flags, JSON payload schemas, `--fields` masks, `wot_grant` delegation rules, and `apps/wot_cli_bridge` internals.

---

## 1. Operating Inside a Wot-Managed Repository

### Core Operating Rules
1. **Never guess flags or JSON keys — query `wot schema` first:**
   ```bash
   wot schema --json
   wot schema --audience agent-safe --json
   wot schema --api forge --fields topic,ops
   wot guide --topic agent --json
   ```
   `--fields <mask>` is validated even without `--json` (unknown keys exit `2` with `Run: wot schema --json`); with `--json`, list projections preserve `truncated`, `truncation_reason`, `next_cursor`, and `coverage` unless `--raw-fields` is passed.
2. **Detect workspaces via `.wot-ws/workspace.toml` (never `.git`):**
   - `mode = "plain"` runs standalone offline against `.wot-ws/local_store` (brain-only commands exit `5`).
   - `mode = "local_full"` syncs with `wotd` and serves local queries offline from `local_store` + dirty `@`.
   - `mode = "sparse"` materializes `sparse_paths` (code queries route to `wotd` online; pass `--local-sparse` only when intentionally querying mounted paths offline).
   - Outside a workspace (unless `--ws`, `WOT_WORKSPACE`, or `WOT_WS_ID` is set), workspace commands exit `1` with `Run: wot open --plain <repo> .` (no `brain_addr`) or `Run: wot open --local-full <repo> .` (`brain_addr` configured).
3. **Always run non-interactively with `--json`:** Never invoke TUI modes (`--tui`, `split -i`) or omit `-m` / explicit resolution flags. Conflict origin labels are strictly `your change:`, `base:`, and `incoming:`.
4. **Follow the canonical safe agent loop (`recommended_agent_loop`):**
   ```bash
   wot schema --json
   wot --json inspect map                           # Architecture map (packages, dirs, hubs, owners, checks)
   wot --json st                                    # Auto-snapshots working tree into `@`
   wot --json desc -m "feat: summary"               # Describe existing empty `@` (do NOT create an empty parent)
   # Use `wot --json start -m "feat: next"` when stacking a new child change on non-empty `@`
   wot --json inspect impact -s <sym> -p <path>     # Blast radius: radar_warnings, owners, affected_checks, nodes, paths_found
   # Edit files directly (no `add`/staging step); inspect with `search`, `symbols`, `blame`, `diff`, or undo hunks via `revert`
   wot --json diff
   wot --json sync                                  # Push & rebase onto main@tip by default (`--no-rebase` opts out)
   wot --json check --affected                      # Or `--dry-run` offline in `--plain` mode
   wot --json submit                                # Or `wot --json bundle create "stack(@)" -o out.wotbundle` offline
   wot --json undo                                  # Preview destructive rewrites first with `--dry-run` (`would_mutate: true`)
   ```
5. **Respect `wot-git-shim` & `[workspace].scratch_paths`:**
   - Never run mutating `git` commands inside a Wot workspace (`wot` rejects Git verbs with exit `2`; `wot-git-shim` refuses all 26 mutating Git verbs with exit `1`).
   - `wot-git-shim` answers read-only build queries (`rev-parse`, `branch --show-current`, `symbolic-ref HEAD`, `rev-list --count HEAD`, `tag --contains`, `tag --points-at`, `status --porcelain`, `log`, `describe --always`, `show`, `ls-files`, `diff`) from `WOT_*` env vars or `.wot-ws/shim-state.json` (build scripts should watch `.wot-ws/base-rev`), and passes through to real `git` **only** inside `O_NOFOLLOW`-verified `$TMPDIR`/`%TEMP%` or `.wot/config.toml` `[workspace].scratch_paths` directories with `GIT_*` stripped.
6. **Respect `WOT_AGENT_TOKEN` privilege boundaries:**
   - **Allowed:** `wot open --plain`, `wot verify --local`, `wot verify --store <path>`, `wot auth status` (`token_redacted: true`, never prints raw tokens), and grant-allowed workspace/code/review/forge/sync/submit commands (`wot review --json` includes inline `threads`).
   - **Forbidden (`exit 3`, `user_session_required`):** `wot auth login`, `wot auth logout`, `wot auth web`, `wot approve`, `wot token`, `wot verify --brain`, and **all** `wot admin <machine|user|purge|kek|flaky|release|git>` commands (including **all** `wot admin kek` subcommands and hidden top-level admin aliases). Stop and ask the human user whenever `"requires_human_stepup": true` is returned.

### Exit Codes (`0..=5`) & 3-Part Errors
All errors write `<reason>`, indented context, and `Run: <exact_next_command>` to `stderr`:
- `0` `Ok` — Success (including `0`-match `wot search` and clean `wot verify`).
- `1` `DomainError` — Conflict, `not_found`, `cas_mismatch`, `check_failed`, `owners_approval_missing`, `purged`, offline sparse without `--local-sparse`, outside workspace.
- `2` `CliSyntax` — Unknown flag/subcommand/Git verb, unknown `--fields` key, `--depth > 6`, invalid flag pair.
- `3` `PermissionDenied` — `user_session_required` (`WOT_AGENT_TOKEN` boundary), `grant_denied`, `acl_denied`, `unauthenticated`, `hardware_key_required`.
- `4` `BudgetOrQuota` — `enospc` (disk/quota full or fail-closed `audit_dir` error).
- `5` `TimeoutOrTransport` — `brain_unreachable` (including brain ops in `--plain` mode), `frame_too_large`.

---

## 2. Contributing to the Wot Monorepo

- **Repository layout:**
  - `apps/` — Erlang/OTP 27+ brain (`wot_core`, `wot_api`, `wot_cli_bridge`) at 3 Hex deps (`telemetry`, `tomerl`, `ra`).
  - `native/` — 17 Rust 2024 crates (`wot`, `wot-git-shim`, `wot-engine`, `wot-git`, `wot-node`, `wot-sandbox-exec`, plus optional `wot-web`).
  - `web/` — Optional standalone Web Forge SPA (`wot-web-ui`, Node 22 / Vite + Ed25519/BLAKE3 `static_manifest.json` + `media-sw.js`).
  - `ide/` — VSCodium (`ide/vscodium-wot`) and Neovim (`ide/neovim-wot`) plugins over 8-byte framed `scm-server`.
  - `docs/` & `book.toml` — `mdBook` documentation site; `config/` — `wotd.toml`, `wot-web.toml`, `acls.toml`, `sys.config`, `node.toml`, `workstation.toml.example`; `test/` — `test/ct/` + `apps/*/test/`, `test/t/`, `test/git-compat/`, `test/perf/` (`p0001`–`p0007`), `test/windows/`.
- **Required validation before completing code changes:**
  ```bash
  cd native && cargo clippy --all-targets -- -D warnings
  cd native && cargo test --workspace --release
  rebar3 compile && rebar3 dialyzer && rebar3 ct --verbose
  make stage-bins && prove -j4 test/t/t[0-9]*.sh
  ```
  (If modifying `wot_proto::schema`, also run `make gen-schema`; if modifying `docs/`, run `make docs-build`.)
- **Hard codebase invariants:**
  1. Emit only `your change:` / `base:` / `incoming:` conflict origin labels—never Git-inherited two-party side names (`test_assert_clean_wot_language` enforces this).
  2. Never add Git mutating CLI verbs (`clone`, `add`, `checkout`, `stash`) to `wot` or colocate `.git` inside Wot workspaces.
  3. Never create hardlinks in `wot_cache_mount` (CoW `clonefile`/`FICLONE`/ReFS or plain copy only).
  4. Keep `shard_for_ref(repo_id, ref_name)` identical across Rust and Erlang (`sha256(<<(len):16/big, repo_id, ref_name>>)[0] & 63`).
  5. Keep 8-byte binary framing fail-closed (`4 MiB` control, `1 MiB` stream, reject ETF byte `131`).
  6. Log architectural decisions and benchmarks in [`DECISIONS.md`](DECISIONS.md) and audience boundaries in [`FEATURES.md`](FEATURES.md).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for toolchain prerequisites and all `Makefile` targets.
