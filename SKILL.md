---
name: wot-vcs
description: Operate version control using Wot (`wot`) for humans and AI agents instead of Git.
---

# Wot Version Control Skill (`wot-vcs`)

Use this skill whenever operating inside a Wot-managed repository (identified by `.wot-ws/workspace.toml` and no `.git` directory). For full flag catalogs, JSON payload shapes, and delegation internals, run `wot schema --json` or read [`docs/agent-guide.md`](docs/agent-guide.md).

## Operating Rules (Never Violate)
1. **Never guess flags or field names.** Query `wot schema --json`, `wot schema --audience agent-safe --json`, or `wot guide --topic agent --json`. `--fields <mask>` is validated even without `--json` (unknown keys exit `2`).
2. **Never run mutating `git` commands** (`commit`, `add`, `checkout`, `stash`, `push`, `pull`, `rebase`, `merge`, `reset`, `init`, `clone`) in a Wot workspace (`wot` exits `2`; `wot-git-shim` exits `1`). `wot-git-shim` answers read-only metadata (`rev-parse`, `branch --show-current`, `symbolic-ref HEAD`, `rev-list --count HEAD`, `tag --contains`, `tag --points-at`, `status --porcelain`, `log`, `describe --always`, `show`, `ls-files`, `diff`) and passes through to real `git` only inside `O_NOFOLLOW`-verified `$TMPDIR`/`%TEMP%` or `.wot/config.toml` `[workspace].scratch_paths`.
3. **Never block on TUIs or `$EDITOR`.** Always pass `--json` and explicit flags (`-m "..."`, `<paths...>`, `--keep-mine|--keep-incoming|--keep-base|--keep-both|--file`). Conflict labels are strictly `your change:`, `base:`, and `incoming:`.
4. **Respect `WOT_AGENT_TOKEN` boundaries.** `wot open --plain`, `wot verify --local`/`--store`, and `wot auth status` (`token_redacted: true`) are allowed. `wot auth login`, `wot auth logout`, `wot auth web`, `wot approve`, `wot token`, `wot verify --brain`, and **all** `wot admin ...` commands (including **all** `wot admin kek` subcommands and hidden top-level admin aliases) refuse with exit `3` (`user_session_required`). Stop and ask the user on `"requires_human_stepup": true`.

## Canonical Safe Agent Loop

1. **Discover & check workspace mode:**
   ```bash
   wot schema --json
   wot --json st          # Auto-snapshots working tree into `@`
   wot --json auth status # Redacted credential check (`token_redacted: true`)
   ```
   Outside a workspace (`exit 1`), follow `Run: wot open --plain <repo> .` (offline) or `Run: wot open --local-full <repo> .` (brain configured). In offline `sparse` workspaces, pass `--local-sparse` only when intentionally querying mounted paths.
2. **Orient on architecture, symbols, blame & blast radius:**
   ```bash
   wot --json inspect map
   wot --json search "<pattern>" -p "src/**"
   wot --json symbols "<query>" --prefix --role def
   wot --json blame src/lib.rs --start-line 1 --end-line 60
   wot --json inspect impact -s <sym> -p <path> --fields owners,affected_checks,paths_found,nodes
   ```
3. **Describe `@` or stack a child change:**
   - On an empty `@` (such as right after `wot open`), run `wot --json desc -m "feat: summary"` directly (do **not** run `wot start` on empty `@`).
   - To stack a new child change on non-empty `@`, run `wot --json start -m "feat: next step"` (or `wot --json start -m "..." main@tip`).
4. **Edit, inspect diffs, revert hunks, or reshape stacks (`--dry-run` reports flat JSON with `would_mutate: true`):**
   ```bash
   wot --json diff
   wot --json revert src/lib.rs --hunk 0
   wot --json split --dry-run src/part.rs
   wot --json split src/part.rs -m "feat: extract helper"
   wot --json fold --from @ --into @- --dry-run
   wot --json move <k_to_z> --onto <dest_revset> --dry-run
   ```
5. **Resolve conflicts or recover:**
   - Resolve: `wot --json resolve <path> --keep-mine|--keep-incoming|--keep-base|--keep-both|--file <merged>`
   - Rewind/recover: `wot --json undo [--dry-run]`, `wot --json redo [--dry-run]`, `wot --json history --restore <op_id> [--dry-run]`, `wot --json recover --list`, `wot --json recover <rev> [--dry-run]`
6. **Sync, verify checks, collaborate, & land (or bundle offline):**
   - Brain-connected (`wot sync` rebases onto `main@tip` by default unless `--no-rebase` is passed; **always sync before brain `check` or `submit`**):
     ```bash
     wot --json sync
     wot --json check --affected
     wot --json review                                # Returns summary + inline `threads`
     wot --json handoff @ --to <user> -m "ready for review"
     wot --json submit                                # Or `--stack`
     ```
   - Standalone `--plain`: `wot --json check --affected --dry-run` -> `wot --json verify --local` -> `wot --json bundle create "stack(@)" -o changes.wotbundle`.

## Exit-Code Triage (`0..=5`)
Read the 3-part `stderr` message (`reason`, indented context, `Run: <next_cmd>`):
- `0`: Success (including `0`-match `wot search`).
- `1`: Domain/state error (`cas_mismatch`, conflict, `check_failed`, `owners_approval_missing`, `not_found`) — follow `Run:` hint.
- `2`: CLI syntax or invalid `--fields` mask — check `wot schema --json`.
- `3`: Permission/grant/user-session denied — stop and ask the human user; never bypass.
- `4`: Disk/quota full (`enospc`) — free space or report quota block.
- `5`: Transport or `brain_unreachable` — retry later or use `--plain` / `wot bundle create`.
