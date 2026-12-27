---
name: wot-vcs
description: Operate version control using Wot (`wot`) for both humans and AI agents instead of Git.
---

# Wot Version Control Skill (`wot-vcs`)

Use this skill whenever working inside a Wot-managed repository (identified by `.wot-ws/workspace.toml` and zero `.git` directory), or when helping a user or agent perform version control with `wot`.

## Core Rules (Never Violate)
1. **Never run mutating `git` commands** (`commit`, `add`, `checkout`, `stash`, `push`, `pull`, `rebase`, `merge`, `reset`, `init`, `clone`) inside a Wot workspace. `wot` rejects Git verbs (exit `2`) and `wot-git-shim` blocks mutating Git commands (exit `1`).
2. **Never expect `.git` or Git-inherited conflict side names.** Wot uses `.wot-ws/workspace.toml` and viewpoint-neutral conflict origin labels: `your change:`, `base:`, and `incoming:`.
3. **Always run non-interactively with `--json` when automating.** Pass `-m "..."` to `desc`/`start`/`comment`/`handoff`, explicit paths to `split`, `--keep-mine|--keep-incoming|--keep-base|--file` to `resolve`, and `--summary` to `review`. Never trigger a TUI or `$EDITOR` in an automated loop.
4. **Respect `WOT_AGENT_TOKEN` / admin boundaries.** Do not invoke `wot auth login`, `wot auth web`, `wot approve`, `wot token create`, `wot verify --brain`, or `wot admin <machine|user|purge|kek|flaky|release|git>` from an agent session (they exit `3`; errors needing hardware keys include `"requires_human_stepup": true`).

---

## Step-by-Step Workflow

### Step 1: Discover Capabilities & Workspace State
Run machine-readable discovery first if unsure of flags or workspace mode:
```bash
wot schema --json
wot schema --api forge --fields topic,ops
wot guide --topic agent --json
wot guide --topic code --json
```
Check `.wot-ws/workspace.toml` (or run `wot --json st`):
- If `mode = "plain"`: offline standalone repo (no brain; `wot inspect` including `--map`/`--impact`, `wot search`, `wot symbols`, and `wot check --affected --dry-run` run locally offline; use `wot bundle create` instead of `sync`/`submit`).
- If `mode = "local_full"`: brain-connected full workspace via `wot _daemon` (code queries also work offline against `local_store` + dirty `@`).
- If `mode = "sparse"`: brain-connected partial workspace (`sparse_paths` materialized; code queries forward to the brain when online and exit `1` offline unless `--local-sparse` is passed explicitly for `"coverage": "partial_sparse"`).
- `--fields <mask>` projections preserve `truncated`, `truncation_reason`, `next_cursor`, and `coverage` unless `--raw-fields` is passed; unknown `--fields` keys exit `2` (`Run: wot schema --json`).
- If not inside a workspace (`exit 1` with `Run: wot open ...`): open a plain local workspace with `wot open --plain <repo> [dir]` or a brain workspace with `wot open <repo> [dir] --local-full`. Identity uses `WOT_USER_NAME`/`WOT_USER_EMAIL`, `workstation.toml` `[user]`, or fallback from `~/.gitconfig` (on Windows: `~/.config/wot/workstation.toml` or `%APPDATA%\wot\workstation.toml`, state in `%LOCALAPPDATA%\wot`).
- Ignore & paths: `.gitignore`, `.wotignore` (can `!` override `.gitignore`), `.git/info/exclude`, and OS scratch defaults (`.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`); CLI path filters (`diff`, `split`, `resolve`, `comment`, `radar`, `open --sparse`) normalize Windows `\` separators to `/`.

### Step 2: Orient on Codebase, Inspect Changes & Check Blast Radius
```bash
wot --json inspect --map                        # Architecture map: packages, non-manifest dirs, hubs, OWNERS, checks
wot --json search "<pattern>" -p "src/**"       # ACL-visible trigram + @ overlay search (exits 0 on 0 hits)
wot --json symbols "<query>" --prefix           # Structural + .scip symbol definitions/references
wot --json inspect --impact -s <sym> -p <path>  # Risk-first blast radius (Radar, OWNERS/checks, packages, callers)
wot --json inspect --impact --from <A> --to <B> # Shortest dependency paths (depth 1..=6; > 6 exits 2)
wot --json st                                   # Snapshots working copy into `@` and returns files/conflicts/radar
wot --json diff                                 # Unified diff of `@`
wot --json diff <revset> -p <path>              # Diff specific revision or path
wot --json graph -r "mine() | main"             # Compact change-stack and main@N DAG (alias: `wot log`)
wot --json radar                                # Check overlapping active edits by peers/agents
```

### Step 3: Isolate & Organize Work in Stacked Changes
Working-copy edits snapshot automatically into `@`. Use stacked changes to keep work focused:
```bash
wot --json start -m "feat: clear change title"       # Create new child change on `@`
wot --json start -m "branch from main" main@tip      # Branch directly from latest landed main
wot --json desc -m "updated description"             # Set description on `@`
wot --json switch <k_to_z_prefix>                    # Switch `@` to another change
```
Refactor stacks safely (preview with `--dry-run` before mutating):
```bash
wot --json split --dry-run src/part1.rs
wot --json split src/part1.rs -m "feat: extracted helper" # Moves paths to parent change, leaves rest in child
wot --json fold --from @ --into @-                   # Fold `@` into parent
wot --json move <k_to_z> --onto <dest_revset>        # Rebase change + descendants onto target
wot --json drop <k_to_z>                             # Drop an unsynced local change
```

### Step 4: Preview & Verify Changes
Run project tests plus Wot check previews and verification:
```bash
wot --json check --affected --dry-run # Preview affected packages & .wot/checks offline or online
wot --json check --affected           # Execute brain-connected ratified checks (exits 5 in --plain mode)
wot --json verify --local             # Local object-store, pack, and ref-log integrity
```

### Step 5: Resolve Any Conflicts
If `wot --json st` reports non-empty `conflicts` or `.wot-conflict.<name>` sidecars:
1. Inspect the file's `<<<<<<< your change: <prefix>`, `||||||| base`, `=======`, `>>>>>>> incoming` markers (or sidecar summary).
2. Either write the merged file directly and run `wot resolve <path> --file <resolved_path>`, or pick a side explicitly:
   ```bash
   wot resolve <path> --keep-mine
   wot resolve <path> --keep-incoming
   wot resolve <path> --keep-base
   ```
3. Confirm `conflicts` is empty in `wot --json st`.

### Step 6: Recover from Mistakes (`undo` / `redo` / `history` / `recover`)
```bash
wot --json undo --dry-run          # Preview undo without mutating state
wot --json undo                    # Undo previous workspace operation (auto-snapshots unsaved edits)
wot --json redo --dry-run          # Preview redo without mutating state
wot --json redo                    # Redo undone operation
wot --json history                 # List operation journal (`op_seq`, `op_id`, `cmd`, `*` current)
wot --json history --restore <op_id>
wot --json recover --list          # List superseded/orphaned local revisions
wot --json recover <rev> --dry-run # Preview three-way merge recovery
wot --json recover <rev>           # Recover a superseded revision onto `@`
```

### Step 7: Sync, Hand Off, Bundle, or Land
- **Brain-connected workspace:**
  ```bash
  wot --json sync --dry-run          # Preview sync + rebase updates
  wot --json sync --rebase           # Push local changes and rebase onto main@tip
  wot --json issue list --status open --fields num,title,status
  wot --json attach upload ./trace.log
  wot --json handoff @ --to <user> -m "ready for human review"
  wot --json submit                  # Submit `@` (or add `--stack` for ancestor stack)
  ```
- **Offline / `--plain` workspace:**
  ```bash
  wot --json bundle create "stack(@)" -o changes.wotbundle
  wot --json bundle import changes.wotbundle --allow-unrelated # Bypass cross-repo guard when intentional
  ```

---

## Error Handling Reference (`0..=5`)
Parse `stderr` (3-part format: `reason`, indented context lines, `Run: <next_cmd>`) and process exit code:
- `0`: Success (including `0`-match `wot search`)
- `1`: Domain error (conflict, `cas_mismatch`, `not_found`, `check_failed`, `owners_approval_missing`, `ambiguous_prefix`, offline `--sparse` query without `--local-sparse`) — read `Run:` hint and resolve/inspect
- `2`: Syntax error (unknown command/flag, unknown `--fields` key, or `--depth > 6`) — fix command/flags per `wot schema --json`
- `3`: Permission/auth/grant denied (`user_session_required`, `grant_denied`, `acl_denied`) — stop and inform human user; never bypass
- `4`: Budget/quota exceeded (`enospc`) — free disk space or report quota block
- `5`: Brain unreachable or frame limit (`brain_unreachable`, `frame_too_large`) — retry later or use offline `--plain` / `wot bundle create`
