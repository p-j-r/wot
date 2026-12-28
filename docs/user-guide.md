# Wot User Reference

This reference covers client installation, `workstation.toml` and repository configuration, workspace modes, the complete daily CLI surface, local rewind/recovery rules, `wot-git-shim`, store verification, Web Forge threads, and codebase analysis.

> **New to Wot?** Start with the task-focused guides first:
> - **[Your First 10 Minutes with Wot](getting-started.md)** — mental model and hands-on walkthrough (`wot guide --topic quickstart`)
> - **[Coming from Git (Rosetta Stone)](from-git.md)** — Git → Wot translation and repository migration (`wot guide --topic from-git`)
> - **[Everyday Workflows & Recipes](workflows.md)** — copy-pasteable "How do I…?" recipes (`wot guide --topic recipes`)
> - **[One-Page Cheat Sheet](cheatsheet.md)** — compact command, revset, symbol, TUI, and exit-code card

For shell prompts, completions, VSCodium/VS Code, and Neovim setup, see [Editor & Shell Integration](ide.md). For deploying `wot-server`, `wot-web`, and `wot-node`, see the [Server & Operator Guide](operator-guide.md).

---

## 1. Installation (Client Only)

End users only need the self-contained client artifacts (`wot` and `wot-git-shim`) — zero Erlang/OTP, Node.js, server binaries, or build-cluster daemons are required:

- **Linux / macOS installer ([`install.sh`](https://github.com/p-j-r/wot/blob/main/install.sh)):** Downloads, SHA-256 verifies, and atomically installs `wot` and `wot-git-shim` to `<prefix>/bin` (default `~/.local/bin`), `bash`/`zsh`/`fish` completions under `<prefix>/share/...` (plus `<prefix>/share/wot/completions/wot.ps1` and `<prefix>/share/wot/workstation.toml.example`), and roff manpages (`wot.1`, `wot-<subcmd>.1`) to `<prefix>/share/man/man1`. Supports `--prefix <dir>`, `--version <tag>`, `--from-archive <path>`, `--no-completions`, `--no-manpages`, and `--dry-run`:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
  ```
- **Windows PowerShell installer ([`install.ps1`](https://github.com/p-j-r/wot/blob/main/install.ps1)):** Downloads, SHA-256 verifies, and atomically installs `wot.exe` and `wot-git-shim.exe` to `<Prefix>\bin` (default `%LOCALAPPDATA%\wot\bin`, added to User `PATH` unless `-NoPath` is passed), PowerShell completions to `<Prefix>\completions\wot.ps1`, `<Prefix>\config\workstation.toml.example`, and manpages to `<Prefix>\share\man\man1` when bundled in the archive. Supports `-Version`, `-Prefix`, `-FromArchive`, `-NoCompletions`, `-NoManpages`, `-NoPath`, and `-DryRun`:
  ```powershell
  irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex
  ```
- **Cargo & Homebrew:** `cargo install --git https://github.com/p-j-r/wot wot_cli` (macOS/Linux Homebrew formula source lives in [`packaging/homebrew/wot.rb`](https://github.com/p-j-r/wot/blob/main/packaging/homebrew/wot.rb)).
- **Build just the CLI from a local checkout (Rust stable only):**
  ```bash
  make install-cli               # Installs binaries, completions, and manpages to ~/.local
  cargo install --path native/wot_cli
  ```

For manual `wot completions <shell>` and `wot manpages --out <dir>` commands, see [Editor & Shell Integration — Tab Completions & Manpages](ide.md#tab-completions--manpages).

---

## 2. Configuration (`workstation.toml` & Repository Settings)

Wot loads workstation configuration from `~/.config/wot/workstation.toml` (on Windows, `~/.config/wot/workstation.toml` if present, otherwise `%APPDATA%\wot\workstation.toml`), or from `--config <PATH>` / `WOT_CONFIG`. Start from [`config/workstation.toml.example`](https://github.com/p-j-r/wot/blob/main/config/workstation.toml.example):

```toml
[user]
user_id = "alice"
name = "Alice Author"
email = "alice@example.com"
login_key_path = "~/.ssh/id_ed25519"
brain_ed25519_pubkey = ""

[workstation]
open_mode = "local_full"                         # "local_full" | "sparse"
change_notify_hint = true
local_store_dir = "~/.local/state/wot/local_store"
local_pack_cache_max_bytes = 21474836480         # 20 GiB
# brain_addr = "brain.example.com:9443"

[ui]
editor = "$EDITOR"
pager = "less -FRX"
merge_tool = "builtin_tui"
diff_algorithm = "histogram"
short_change_prefix_min = 4
color = "auto"
```

### Environment Overrides & Local State Layout

- **Config & store overrides:** `WOT_CONFIG`, `WOT_LOCAL_STORE_DIR`, `WOT_STATE_DIR`, `WOT_BRAIN_ADDR`, `WOT_BRAIN_PUBKEY`, `WOT_USER_ID`, `WOT_USER_NAME`, `WOT_USER_EMAIL`, `WOT_EDITOR`, `MERGE_TOOL`, `WOT_NO_AUTO_DAEMON=1`.
- **State directory (`~/.local/state/wot/` on Unix, `%LOCALAPPDATA%\wot\` on Windows; `<ws_root>/.wot-ws/` for `--plain` workspaces):**
  - `local_store/` — local `FjallPackStore` (single-writer via `wot _daemon`)
  - `prompts/<ws_id>.bin` — precomputed binary status read in `<= 5 ms` by `wot prompt`
  - `workspaces.json` — registered checkouts across `wot _daemon` restarts
  - `sessions/<user_id>.json` (`0600`) — persisted user session credentials scoped per `user_id` (falling back to legacy `session.json` only when `user_id` is empty)
  - `ws_daemon.sock`, `scm.sock`, and `daemon.cookie` (`0600`) on Unix (falling back to runtime socket directories when socket paths exceed `96` bytes); per-user SID-authenticated Windows named pipes (`\\.\pipe\wot-<user>` and `\\.\pipe\wot-scm-<user>`, with a `-<12-hex-blake3>` suffix for non-default or `--plain` state directories) + `daemon.cookie`
- **Per-repository files:**
  - `.gitignore`, `.wotignore`, `.git/info/exclude`, OS scratch defaults (`.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`), and `scratch_paths` (`target/`, `node_modules/`, `.venv/`, `dist/`) exclude build/editor artifacts from snapshots; `.wotignore` can re-include paths via `!pattern`. Author identity resolves from `WOT_USER_NAME`/`WOT_USER_EMAIL`, `[user]` in `workstation.toml`, or `~/.gitconfig`.
  - `.wot/config.toml` configures repository-level `[workspace]` (`scratch_paths`, `protected_paths`), `[access]` (`auto_approve_if`), and `[verify]` severity overrides.
  - `OWNERS` files govern directory-level approval ownership.

---

## 3. Workspace Modes & Authentication (`wot open`, `wot auth`)

Wot workspaces contain **no `.git` directory**. Instead, `<ws_root>/.wot-ws/workspace.toml` records `ws_id`, `repo_id`, and `mode`:

| Mode | Command | When to Use |
| :--- | :--- | :--- |
| **`plain`** | `wot open --plain <repo> [dir]` | Standalone offline repository stored under `<ws>/.wot-ws/local_store`. Zero central brain required. |
| **`local_full`** | `wot open <repo> [dir] --local-full` | Brain-connected full checkout backed by local `ObjectCache` + CoW (`clonefile`/`FICLONE`/ReFS/copy) and auto-started `wot _daemon`. |
| **`sparse`** | `wot open <repo> [dir] --sparse --paths <prefix>...` | Brain-connected partial checkout materializing only selected path prefixes for large monorepos. |

### Signing In to a Central Brain (`wot auth`)

When connecting to a team brain (`workstation.brain_addr` + pinned `user.brain_ed25519_pubkey`):

```bash
wot auth login                                    # Uses login_key_path or ~/.config/wot/user.key
wot auth login --ssh-key ~/.ssh/id_ed25519_sk     # FIDO2 hardware key (touch prompt for UP)
wot auth status                                   # Inspect current session & hardware flags
wot auth web [--origin https://wot.example.com]   # Mint a single-use 60s `wcode_...` code for `/auth/redeem`
wot auth logout                                   # Clear `<state_dir>/sessions/<user_id>.json`
```

`wot auth login` signs a `brain_spki_sha256`-bound challenge using `ssh-keygen -Y sign -n wot-login-v1`, preventing MitM and credential replay.

---

## 4. Daily Commands & Managing Stacks

Wot has no staging index (`add`), no `checkout`, and no `stash` (passing banned mutating Git verbs to `wot` exits `2` with a Wot hint). Your working tree automatically snapshots into `@` before each command.

### Everyday Inspection, Editing & Creation

| Command | Purpose |
| :--- | :--- |
| `wot` | Workspace overview: `@`, unsynced count, touched files, compact stack & `main@N` graph, checks, and `wot_radar` |
| `wot open <repo> [dir]` | Open a `--plain`, `--local-full`, or `--sparse` workspace |
| `wot st` | Snapshot working copy into `@` and show changed files (`add`/`mod`/`del`/`ren`), `unsynced_count`, conflicts, and formatted `radar_warnings` |
| `wot start [-r <revset>] [-m "<msg>"]` | Start a new change stacked on `@` (or on `main@tip` / any revset) |
| `wot switch <revset>` | Move `@` to another change (`-r <revset>` also accepted) |
| `wot desc [revset] [-m "<msg>"]` | Set description inline (`-r <revset>` also accepted) or open `$EDITOR` / `WOT_EDITOR` |
| `wot diff [revset] [-p <path>...] [--stat]` | Histogram unified diff or summary stats (multi-hunk text, binary blobs, executable mode changes) |
| `wot revert <path> [--hunk <idx> \| --all]` | Revert an entire file or a single 0-based diff hunk in `@` back to `@-` (undoable via `wot undo`) |
| `wot graph [-r <revset>] [--tui]` | Show Unicode DAG stack & `main@N` graph (`@`, `○`, `◆`, `×` dropped, `↑` unsynced, `!` conflict; alias: `wot log`) |
| `wot blame <path> [-r <revset>]` | Line-by-line revision (`main@N` / `k..z`), author, timestamp, and summary attribution (`--start-line N --end-line M`) |
| `wot radar [paths...]` | Show overlapping active edits by peers or agents from `wot_radar` |
| `wot inspect [ws [ws_id] \| map \| impact]` | Inspect workspace snapshot (`ws`, default), architecture overview (`map` / `--map`), or blast radius (`impact` / `--impact`) |

### Reorganizing Stacked Changes

Every stack rewrite supports `--dry-run` (and `--json`) to preview mutations safely:

```bash
# Split `@` interactively (TUI hunk/file picker) or extract specific paths into a parent change
wot split -i
wot split src/part_a.rs --dry-run
wot split src/part_a.rs -m "feat: extracted part" --second-message "feat: remaining work"

# Fold `@` into its parent `@-` (or specify --from / --into)
wot fold --from @ --into @-

# Rebase a change (and its descendants) cleanly onto another revision
wot move kmqw --onto main@tip --dry-run
wot move kmqw --onto main@tip

# Drop an unsynced local change (or pass --force-local to drop a synced change locally while offline)
wot drop kmqw --dry-run
wot drop kmqw
wot drop kmqw --force-local
```

> **Interactive `wot split -i` TUI keys:** `j`/`k` or arrows to move, `Space` to toggle current file/hunk, `Tab` or `Enter` (on a file row) to expand/collapse hunks, `a` to toggle all hunks in the current file, `c` to confirm the split from anywhere (`Enter` on a hunk row also confirms), `q`/`Esc` to cancel.

### Revset Queries (`wot graph -r ...`)

`wot_revset` supports composable expressions wherever `<revset>` is accepted:

- **Selectors:** `@` (current change), `main` / `main@tip`, `main@N`, `<k..z>` prefix, `change:<uuid>`, `rev:<blake3:...>`
- **Operators:** `x-` (first parent, chainable like `@--`), `x..y` (ancestry range), `~x` (negation), `x & y` (intersection), `x | y` (union), `(x)`
- **Functions:** `mine()`, `by(<user>)`, `delegated()`, `conflicts()`, `stack(<x>)`, `ancestors(<x>)`, `descendants(<x>)`
- **File path fallback:** Bare paths (e.g. `wot graph -r src/lib.rs`) query landed `main@N` history touching that path.

---

## 5. Resolving Conflicts (Origin-Labelled)

When `wot move` or `wot sync` encounters overlapping edits, Wot never traps you mid-rebase. Conflicts are stored as first-class objects and rendered on disk with explicit origin headers:

```text
<<<<<<< your change: kmqw
...your lines...
||||||| base
...common base lines...
=======
...incoming lines...
>>>>>>> incoming
```

For binary files or modify-vs-delete conflicts, Wot writes a `.wot-conflict.<filename>` sidecar describing `your change:` vs `incoming:`.

### Interactive TUI (`wot resolve`) & External `$MERGE_TOOL`

Run `wot resolve` (or `wot resolve <path>`) to launch the 3-pane / unified resolver TUI (`j`/`k` scroll, `n`/`p` next/prev file, `v` toggle 3-pane vs unified, `1`/`m` keep your change, `2`/`i` keep incoming, `3`/`b` keep base, `4`/`B` keep both, `e` inline edit, `Enter`/`s` confirm, `q`/`Esc` cancel). If `MERGE_TOOL` (or `ui.merge_tool` != `"builtin_tui"`) is set, `wot resolve` invokes it with `$WOT_MINE`, `$WOT_BASE`, `$WOT_INCOMING`, and `$WOT_MERGED`.

### One-Shot CLI Flags

```bash
wot resolve src/lib.rs --keep-mine
wot resolve src/lib.rs --keep-incoming
wot resolve src/lib.rs --keep-base
wot resolve src/lib.rs --keep-both
wot resolve src/lib.rs --file ./manually_merged.rs
```

---

## 6. Undo, Redo, Operation History & Recovery

### Rewind & Recovery Decision Table

| Goal | Command | Scope & Behavior |
| :--- | :--- | :--- |
| **1. Discard edits to one file or hunk in `@`** | `wot revert <path> [--hunk <idx> \| --all]` | Resets a single file or 0-based diff hunk in `@` back to `@-`; recorded in `local_ops` so `wot undo` reverses it. |
| **2. Step or jump workspace commands** | `wot undo [--dry-run]`, `wot redo [--dry-run]`, `wot history --restore <op_id> [--dry-run]` | Steps 1 or jumps `N` operations in the `local_ops` journal (restoring `@`, stack pointers, and working files; auto-snapshots unsaved edits first). |
| **3. Save named working-tree experiments (or pin objects from remote GC)** | `wot checkpoint <create\|list\|show\|restore\|delete>` (`restore --dry-run`); remote GC: `wot pin <goal> <id...>` / `wot unpin <goal>` | `checkpoint` snapshots/restores live disk files locally without touching `@` or stack history; `pin`/`unpin` protects specific `blake3:...` object IDs from central brain GC. |
| **4. Rescue a dropped or superseded change revision** | `wot recover --list`, `wot recover <rev> [--dry-run]` | Lists dropped or amended local revisions and 3-way merges `<rev>` onto `@` without rewinding unrelated operations since then. |

```bash
wot undo --dry-run                          # Preview undo target and file changes
wot undo                                    # Revert previous workspace operation
wot redo                                    # Re-apply undone operation
wot history                                 # List op_seq, short op_id, and command (* = active)
wot history --restore <op_id> --dry-run     # Preview jumping to a prior operation snapshot
wot history --restore <op_id>               # Restore workspace state at <op_id>
wot recover --list                          # List dropped or superseded local revisions
wot recover <rev> --dry-run                 # Preview 3-way merge recovery onto @
wot checkpoint create wip-exp -m "before rewrite"
wot checkpoint restore wip-exp --dry-run
```

- **Pre-sync changes:** `undo`, `redo`, and `history --restore` restore exact working trees, `@`, and stack metadata locally.
- **Post-sync changes:** `undo` emits compensating forward revisions on `change/<id>` and refuses silent rollback of immutable landed `main@N` revisions.

---

## 7. Syncing, Offline Bundles, Reviews, Landing & Admin Namespace

### Brain Sync, Export Names & GC Pins

`wot sync` pushes unsynced local changes, pulls latest `main@N`, drops already-landed changes, and **rebases open local stacks onto `main@tip` by default** (pass `--no-rebase` to sync without rebasing):

```bash
wot sync --dry-run              # Preview pushed changes, dropped landed changes, and conflicts
wot sync                        # Push, pull main@N, and rebase open stacks onto main@tip (default)
wot sync --no-rebase            # Sync with brain without rebasing local changes

wot export-name set wip -r @    # Bind an exportable Git-visible name to a change
wot export-name list
wot export-name delete wip

wot pin goal-123 blake3:...     # Protect objects from server GC until unpinned
wot unpin goal-123
```

### Offline `GRVBNDL1` Bundles (`wot bundle`)

```bash
wot bundle create "stack(@)" -o feature.wotbundle [--shallow] [--base <revset>]
wot bundle import feature.wotbundle [--allow-unrelated]
```

`wot bundle import` verifies the BLAKE3 footer, enforces repository matching unless `--allow-unrelated` is passed, preserves original `by` authorship chains, and imports changes without mutating `main`.

### Builds, Checks, Reviews, Handoffs, Submit & Owner Admin

```bash
wot build --rev @               # Trigger build on paired wot-node cluster
wot check --affected            # Run ratified checks affected by modified inputs

wot review                      # Open TUI diff + inline comment + approval screen
wot review --summary            # Print non-interactive review summary (and inline threads with --json)

wot comment kmqw -m "Consider splitting this helper" --path src/lib.rs --line 42
wot comment kmqw -m "Attached flamegraph" --upload-id <upload_id>
wot comment kmqw -m "Fixed in latest rev" --thread <thread-uuid>

wot approve kmqw --verdict approve                    # approve | reject | request_changes (human session)
wot approve kmqw --expected-rev blake3:... --verdict approve
wot handoff kmqw --to bob -m "Please take over benchmarks"

wot submit                      # Submit `@` to the Mode A/B landing train
wot submit --stack              # Submit `@` and its open ancestors together
```

> **Interactive `wot review` TUI keys:** `j`/`k` navigate lines, `n`/`p` switch files, `c` create inline comment, `r` reply to thread at cursor, `a` approve (human user session required), `x` request changes, `q`/`Esc` quit.

> **Owner Administration (`wot admin <subcommand>`):** Brain-owner and administrator commands live canonically under `wot admin` (`machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`; legacy top-level verbs like `wot machine` or `wot kek` remain accepted as hidden compatibility aliases). See [Server & Operator Guide §4](operator-guide.md#4-owner-administration-wot-admin-) for full usage.

---

## 8. `wot-git-shim` for Build Scripts

Build tools such as Cargo `build.rs` helpers (`vergen`, `shadow-rs`, `git-version`) and `go build` often invoke `git` for version metadata. Place `wot-git-shim` on `PATH` as `git` in build or sandbox environments:

- Inside a Wot workspace (detected via `.wot-ws`, `WOT_WORKSPACE`, or `WOT_REV`), `wot-git-shim` answers read-only queries (`rev-parse`, `status --porcelain`, `log`, `describe --always`, `show`, `ls-files`, `diff`, `branch --show-current`, `symbolic-ref HEAD`, `rev-list --count HEAD`, and `tag --contains` / `--points-at HEAD`) lock-free from `.wot-ws/shim-state.json` or `WOT_*` environment variables.
- All mutating Git subcommands (plus `diff --output`) exit `1` with an actionable `wot` instruction. Tools linked directly against `libgit2` (such as `built`) do not execute `git`; pass `WOT_REV` to them directly.
- In a hermetic sandbox without access to `wot`, set `WOT_SHIM_NO_SPAWN=1` together with the metadata variables your build reads:

| Variable | Used for |
| :--- | :--- |
| `WOT_REV` | Revision hash (`rev-parse HEAD`, `log`, `show`) |
| `WOT_BRANCH` | Branch or change label (falls back to `WOT_CHANGE_PREFIX`) |
| `WOT_CHANGE_PREFIX` | Short `k..z` change prefix fallback for `branch --show-current`, `symbolic-ref HEAD`, and `describe --always` |
| `WOT_DESC` | Commit/change description |
| `WOT_AUTHOR_NAME`, `WOT_AUTHOR_EMAIL` | Author name and email |
| `WOT_COMMIT_TIME` | Commit timestamp (Unix seconds or RFC 3339; missing timestamps fail cleanly rather than reporting `1970-01-01`) |
| `WOT_COMMIT_COUNT` | `rev-list --count HEAD` |
| `WOT_TAG` | `describe` and `tag --contains` / `--points-at HEAD` |
| `WOT_GIT_STATUS_PORCELAIN` | Porcelain working-tree status (`status --porcelain`, `diff --name-only` / `--stat` / `--quiet`) |
| `WOT_GIT_DIFF` | Unified patch output for `git diff` when `WOT_SHIM_NO_SPAWN=1` disables spawning `wot diff` |
| `WOT_GIT_LS_OTHERS` | Newline-separated untracked paths returned by `git ls-files --others` |

- For Cargo `build.rs`, emit `cargo:rerun-if-changed=.wot-ws/base-rev` (not `.wot-ws/shim-state.json`): `.wot-ws/base-rev` updates only when the workspace base revision changes, avoiding rebuilds on ordinary dirty snapshots.
- For temporary or vendored Git checkouts strictly under `$TMPDIR` / `%TEMP%` or a configured `[workspace].scratch_paths` directory, `wot-git-shim` verifies every path component with `O_NOFOLLOW` (rejecting symlink/junction escapes), strips all `GIT_*` override variables, and invokes `real_git_bin` (`WOT_REAL_GIT_BIN` or `/usr/bin/git`) with `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`.

---

## 9. Shell Prompt, Watch & Editor Plugins

- `wot prompt` reads precomputed `prompts/<ws_id>.bin` in `<= 5 ms` without opening `FjallPackStore` or contacting `wot _daemon`, emitting `wot:<repo>:<k..z>@main#<N> [*dirty !conflicts ↑unsynced]` (and nothing outside Wot workspaces).
- `wot watch` (or one-shot `wot watch --once`) monitors workspace changes and keeps snapshots and `prompts/<ws_id>.bin` fresh in the background.
- Ready-to-paste `zsh`, `bash`, and `fish` prompt snippets plus VSCodium/VS Code and Neovim plugin guides live in [Editor & Shell Integration](ide.md).

---

## 10. Verifying Local Store Integrity (`wot verify --local`)

Verify local pack segments (`GRVPACK1`/`GREC`), pack footers, `64 KiB` Bao outboards (`GBAO`), deterministic CBOR schemas, path-safety rules, ref-log SHA-256 chains, and graph reachability:

```bash
wot verify --local
wot verify --local --strict --full --unreachable
wot verify --local --check case_collision=ignore
wot verify --store ~/.local/state/wot/local_store --json
```

Configure non-fatal check severity overrides (`ignore`, `warn`, or `error`) via `--check <name>=<level>` or under `[verify]` in `.wot/config.toml`. Fatal corruption diagnostics (`bad_pack_header`, `bad_pack_footer`, `bad_record_crc`, `bad_compression`, `bad_blake3`, `bad_bao`, `missing_object`, `broken_ref_log_chain`, `index_mismatch`, `invalid_cbor`, `invalid_object_tag`) always error and cannot be downgraded.

Note on `--unreachable`: in active `--plain` workspaces, superseded pre-amend and `wot recover` revisions remain in the local store and report `unreachable_object` under `--unreachable`; pass `--check unreachable_object=warn` in active local workspaces or run `--unreachable` on a clean post-import store.

---

## 11. Web Forge, Browser Login, Issues, Discussions & Attachments

When the brain is paired with the optional `wot-web` gateway, CLI threads and attachments share the exact same data model as the browser UI:

### Browser Login (`wot auth web`)

```bash
wot auth web                                      # Prints a single-use 60s `wcode_...` login code
wot auth web --origin https://wot.example.com     # Also prints https://wot.example.com/auth/redeem
```

Open your Web Forge `/auth/redeem` page and paste the printed `wcode_...` code (codes are never placed in URL `#code=...` fragments) to establish an `__Host-wot_session` cookie; enroll a FIDO2 hardware passkey in Settings for JIT owner step-up.

### Unified Issues, Discussions & Attachments (`--attach` / `--upload-id`)

`wot comment`, `wot issue {create,edit,comment}`, and `wot discuss {create,edit,comment}` all accept either direct local files (`--attach <PATH>`) or pre-staged upload IDs (`--upload-id <UPLOAD_ID>`) minted by `wot attach upload`:

```bash
# Issues
wot issue create -t "Fix race in derive fence" -b "Steps to reproduce" -l bug --attach trace.log
wot issue edit 12 -a alice -l bug -l urgent
wot issue list --status open --fields num,title,status
wot issue link 12 kmqw --kind resolves
wot issue close 12 -m completed                  # -m / --reason (completed, wontfix, duplicate, ...)

# Discussions (general, qa, rfc)
wot discuss create -t "RFC: Lazy revset range planner" --category rfc -b "Proposal details"
wot discuss edit 15 -t "RFC: Lazy revset & ancestry range planner"
wot discuss comment 15 -m "LGTM after chunk cap check" --attach bench.png
wot discuss accept-answer 15 2                   # <NUM> <POST_SEQ>
wot discuss promote 15                           # Promotes discussion #15 into a tracked issue

# Standalone CAS or S3/R2 attachment upload, reuse, inspection, and download
wot attach upload ./screenshot.png               # Returns upload_id for --upload-id
wot issue comment 12 -m "Updated screenshot" --upload-id <upload_id>
wot attach info <attachment_id>
wot attach download <attachment_id> -o ./downloaded.png
```

---

## 12. Code Search, Symbols, Blame, Architecture Map & Impact Analysis

Wot ships pure-Rust structural code indexing across Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C/C++, and Erlang — plus compiler-exact `.scip` ingestion — overlaid with live unsaved edits in `@`:

| When you want… | Command |
| :--- | :--- |
| **Package & directory architecture** | `wot inspect map [--detail brief\|standard\|full] [--compare main@tip]` (`--map` alias supported) |
| **Lexical / regex text matches** | `wot search <pattern> [-F] [-p <glob>...] [--limit N]` (exits `0` on zero matches) |
| **Structural definitions / references** | `wot symbols [query] [--prefix] [--role def\|ref\|all] [--kind <kind>]` |
| **Compiler-exact SCIP ingestion** | `wot symbols ingest ./index.scip` (`--ingest` flag alias supported) |
| **Line-by-line authorship & origin** | `wot blame <path> [-r <revset>] [--start-line N --end-line M]` |
| **Call-graph blast radius & radar** | `wot inspect impact (-s <sym>... \| -p <path>... \| --from A --to B) [--direction callers\|callees\|both] [--depth 1..6]` (`--impact` alias supported) |
| **Affected package/check preview** | `wot check --affected --dry-run` |

For JSON schemas and `--fields` / `--raw-fields` projection rules, see [AI Agent & Automation Guide](agent-guide.md) or run `wot guide --topic code`.
