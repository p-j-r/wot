# Wot User Reference

This guide covers everything human developers need to configure and operate Wot day to day—from standalone `--plain` repositories to team-connected stacks, reviews, conflict resolution, and offline bundles.

> **New to Wot?** Start with the friendly guides first:
> - **[Your First 10 Minutes with Wot](getting-started.md)** — mental model and hands-on walkthrough (`wot guide --topic quickstart`)
> - **[Coming from Git (Rosetta Stone)](from-git.md)** — side-by-side Git → Wot translation (`wot guide --topic from-git`)
> - **[Everyday Workflows & Recipes](workflows.md)** — practical "How do I…?" guides (`wot guide --topic recipes`)
> - **[One-Page Cheat Sheet](cheatsheet.md)** — everyday commands, revsets, and TUI keys

For editor extensions and shell prompts, see [Editor & Shell Integration](ide.md) ([`ide/vscodium-wot/README.md`](https://github.com/p-j-r/wot/blob/main/ide/vscodium-wot/README.md) and [`ide/neovim-wot/README.md`](https://github.com/p-j-r/wot/blob/main/ide/neovim-wot/README.md)). For central brain and build-cluster administration, see the [Operator Guide](operator-guide.md).

---

## 1. Installation (Client Only)

End users only need the client artifacts—zero Erlang/OTP, server binaries, or build-cluster daemons are required:

- **Linux / macOS installer script:** Run [`install.sh`](https://github.com/p-j-r/wot/blob/main/install.sh) to download, SHA-256 verify, and install `wot`, `wot-git-shim`, shell completions, and manpages from the `wot-client` release archive (supports `--prefix <dir>`, `--version <tag>`, `--from-archive <path>`, `--no-completions`, `--no-manpages`, and `--dry-run`).
  ```bash
  curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
  ```
- **Windows installer script (PowerShell):** Run [`install.ps1`](https://github.com/p-j-r/wot/blob/main/install.ps1) to download, SHA-256 verify, and install `wot.exe`, `wot-git-shim.exe`, and PowerShell completions to `%LOCALAPPDATA%\wot\bin` (automatically added to User `PATH` unless `-NoPath` is passed; supports `-Version`, `-Prefix`, `-FromArchive`, `-NoCompletions`, and `-DryRun`):
  ```powershell
  irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex
  ```
- **From source with Cargo (Linux / macOS / Windows):** `cargo install --git https://github.com/p-j-r/wot wot_cli` (Homebrew formula source lives in [`packaging/homebrew/wot.rb`](https://github.com/p-j-r/wot/blob/main/packaging/homebrew/wot.rb)).
- **Build just the CLI from source (Rust stable):**
  ```bash
  make install-cli               # Installs binaries, completions, and manpages to ~/.local
  # or binaries only (works on Windows too): cargo install --path native/wot_cli
  ```

### Shell Completions & Manpages

Generate completions for `bash`, `zsh`, `fish`, or `powershell`, and roff manpages (`wot.1` and `wot-<subcmd>.1`):

```bash
wot completions zsh > "${ZDOTDIR:-$HOME}/.zfunc/_wot"
wot completions bash > ~/.local/share/bash-completion/completions/wot
wot completions fish > ~/.config/fish/completions/wot.fish

wot manpages --out ~/.local/share/man/man1
```

```powershell
# PowerShell (load in $PROFILE):
wot completions powershell | Out-File -Encoding utf8 "$env:LOCALAPPDATA\wot\completions\wot.ps1"
. "$env:LOCALAPPDATA\wot\completions\wot.ps1"
```

---

## 2. Configuration (`workstation.toml` & Repository Settings)

Wot reads its workstation configuration from `~/.config/wot/workstation.toml` (on Windows, `~/.config/wot/workstation.toml` if present, otherwise `%APPDATA%\wot\workstation.toml`), or from `--config <PATH>` / `WOT_CONFIG`. Start from the example template in [`config/workstation.toml.example`](https://github.com/p-j-r/wot/blob/main/config/workstation.toml.example):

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

- **Config & store overrides:** `WOT_CONFIG`, `WOT_LOCAL_STORE_DIR`, `WOT_STATE_DIR`, `WOT_BRAIN_ADDR`, `WOT_BRAIN_PUBKEY`, `WOT_USER_ID`, `WOT_EDITOR`, `MERGE_TOOL`, `WOT_NO_AUTO_DAEMON=1`.
- **State directory (`~/.local/state/wot/` on Unix, `%LOCALAPPDATA%\wot\` on Windows):**
  - `local_store/` — local `FjallPackStore` (single-writer via `wot _daemon`)
  - `prompts/<ws_id>.bin` — binary prompt status read in `<= 5 ms` by `wot prompt`
  - `workspaces.json` — registered checkouts across `wot _daemon` restarts
  - `session.json` (`0600`) — active user session token
  - `ws_daemon.sock`, `scm.sock`, and `daemon.cookie` (`0600`) on Unix; per-user named pipes (`\\.\pipe\wot-<user>` / `\\.\pipe\wot-scm-<user>`) verified by process/object SID + `daemon.cookie` on Windows — local IPC endpoints
- **Per-repository files:**
  - `.gitignore`, `.wotignore`, `.git/info/exclude`, OS scratch defaults (`.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`), and `scratch_paths` (`target/`, `node_modules/`, `.venv/`, `dist/`) prevent build/editor artifacts from polluting snapshots; `.wotignore` can override `.gitignore` with `!pattern`, and identity defaults from `WOT_USER_NAME`/`WOT_USER_EMAIL`, `[user]` in `workstation.toml`, or `~/.gitconfig`.
  - `.wot/config.toml` configures repository-level `[workspace]` (`scratch_paths`, `protected_paths`), `[access]` (`auto_approve_if`), and `[verify]` check overrides.
  - `OWNERS` files control directory-level approval policies.

---

## 3. Workspace Modes: `--plain` vs. Brain-Connected

Wot workspaces contain **no `.git` directory**. Instead, `<ws_root>/.wot-ws/workspace.toml` records `ws_id`, `repo_id`, and `mode`:

| Mode | Command | When to Use |
| :--- | :--- | :--- |
| **`plain`** | `wot open --plain <repo> [dir]` | Standalone offline repo stored under `<ws>/.wot-ws/local_store`. Zero daemon or brain required. |
| **`local_full`** | `wot open <repo> [dir] --local-full` | Brain-connected full checkout backed by local `ObjectCache` + CoW (`clonefile`/`FICLONE`/ReFS/copy) and auto-started `wot _daemon`. |
| **`sparse`** | `wot open <repo> [dir] --sparse --paths <prefix>...` | Brain-connected partial checkout materializing only selected path prefixes for large monorepos. |

### Signing In to a Central Brain (`wot auth`)

When connecting to a team brain (`workstation.brain_addr` + pinned `user.brain_ed25519_pubkey`):

```bash
wot auth login                                    # Uses login_key_path or ~/.config/wot/user.key
wot auth login --ssh-key ~/.ssh/id_ed25519_sk     # FIDO2 hardware key (touch prompt for UP)
wot auth status                                   # Inspect current session & hardware flags
wot auth logout                                   # Clear local session.json
```

`wot auth login` signs a `brain_spki_sha256`-bound challenge using `ssh-keygen -Y sign -n wot-login-v1`, preventing MitM and credential replay.

---

## 4. Daily Commands & Managing Stacks

Wot has no staging index (`add`), no `checkout`, and no `stash` (those Git verbs exit `2` if passed to `wot`). Your working tree automatically snapshots into the active change `@` before every command.

### Everyday Inspection & Creation

| Command | Purpose |
| :--- | :--- |
| `wot` | Overview: `@`, touched files, compact stack & `main@N` graph, checks, and `wot_radar` |
| `wot open <repo> [dir]` | Open a `--plain`, `--local-full`, or `--sparse` workspace |
| `wot st` | Snapshot working copy into `@` and show changed files, conflicts, and radar warnings |
| `wot start [-r <revset>] [-m "<msg>"]` | Start a new change stacked on `@` (or on `main@N` / any revset) |
| `wot switch <revset>` | Move `@` to another change (`-r <revset>` also accepted) |
| `wot desc [revset] [-m "<msg>"]` | Set description inline (`-r <revset>` also accepted) or open `$EDITOR` / `WOT_EDITOR` |
| `wot diff [revset] [-p <path>...]` | Histogram unified diff (handles multi-hunk text, binary blobs, and executable mode changes) |
| `wot graph [-r <revset>]` | Show Unicode DAG stack & `main@N` graph (`@`, `○`, `◆`, `×`, `↑`, `!`; alias: `wot log`) |
| `wot radar [paths...]` | Show nearby active edits by peers or agents from `wot_radar` |
| `wot inspect [ws_id]` | Inspect the current/local workspace offline or a remote workspace via the brain |

### Reorganizing Stacked Changes

Every stack rewrite supports `--dry-run` (and `--json`) to preview what would change without mutating anything:

```bash
# Split `@` interactively (TUI picker) or by moving specific paths into a parent change
wot split -i
wot split src/part_a.rs --dry-run
wot split src/part_a.rs -m "feat: extracted part"

# Fold `@` into its parent `@-` (or specify --from / --into)
wot fold --from @ --into @-

# Rebase a change (and its descendants) cleanly onto another revision
wot move kmqw --onto main@tip --dry-run
wot move kmqw --onto main@tip

# Discard an unsynced local change
wot drop kmqw --dry-run
wot drop kmqw
```

> **Interactive `wot split` TUI keys:** `j`/`k` or arrows to move, `Space` to toggle file/hunk, `Tab` to expand/collapse file hunks, `a` to select/toggle, `Enter` to confirm, `q` to cancel.

### Revset Queries (`wot graph -r ...`)

`wot_revset` supports composable queries wherever a `<revset>` is accepted:

- **Selectors:** `@` (current change), `main` / `main@tip`, `main@N`, `<k..z>` prefix, `change:<uuid>`, `rev:<blake3:...>`
- **Operators:** `x-` (first parent, chainable like `@--`), `x..y` (ancestry range), `~x` (negation), `x & y` (intersection), `x | y` (union), `(x)`
- **Functions:** `mine()`, `by(<user>)`, `delegated()`, `conflicts()`, `stack(<x>)`, `ancestors(<x>)`, `descendants(<x>)`
- **File path fallback:** Bare paths (e.g. `wot graph -r src/lib.rs`) query landed `main@N` history for that path.

---

## 5. Resolving Conflicts (Origin-Labelled)

When `wot move` or `wot sync --rebase` encounters overlapping edits, Wot never aborts mid-rebase or traps you in a detached state. Conflicts are stored as first-class objects and rendered with explicit origin labels:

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

Run `wot resolve` (or `wot resolve <path>`) to open the 3-pane / unified conflict resolver TUI:

- `j` / `k` (or Up/Down): scroll
- `n` / `p`: next / previous conflicted file
- `v`: toggle 3-pane (`your change:` | `base` | `incoming`) vs unified marker view
- `1` or `m`: keep your change (`--keep-mine`)
- `2` or `i`: keep incoming (`--keep-incoming`)
- `3` or `b`: keep base (`--keep-base`)
- `4` or `B`: keep both sides
- `e`: inline edit buffer (`Enter` saves, `Esc` cancels)
- `Enter` or `s`: confirm all resolutions
- `q` or `Esc`: cancel without applying

If `MERGE_TOOL` (or `ui.merge_tool` when set to something other than `"builtin_tui"`) is configured, `wot resolve` passes explicit `$WOT_MINE`, `$WOT_BASE`, `$WOT_INCOMING`, and `$WOT_MERGED` temporary files.

### One-Shot CLI Flags

```bash
wot resolve src/lib.rs --keep-mine
wot resolve src/lib.rs --keep-incoming
wot resolve src/lib.rs --keep-base
wot resolve src/lib.rs --file ./manually_merged.rs
```

---

## 6. Undo, Redo, Operation History & Recovery

Every mutating workspace command (`start`, `switch`, `desc`, `split`, `fold`, `move`, `drop`, `resolve`, `recover`, `sync`, `scm_revert_hunk`) records a before/after snapshot in the `local_ops` journal, and `wot undo` automatically snapshots any unsaved working-copy edits so `wot redo` never loses work:

```bash
wot undo --dry-run              # Preview the undo target and file changes without mutating
wot undo                        # Revert the previous workspace operation
wot redo --dry-run              # Preview redo without mutating state
wot redo                        # Re-apply an undone operation
wot history                     # List op_seq, short op_id, and command (* marks current)
wot history --restore <op_id>   # Jump directly to any prior operation ID or prefix
wot recover --list              # List superseded or orphaned local revisions not reachable from main/@
wot recover <rev> --dry-run     # Preview three-way merge recovery onto `@`
wot recover <rev>               # Recover a superseded revision via three-way merge onto `@`
```

- **Pre-sync changes:** `undo`/`redo`/`history --restore` restore exact working trees, `@`, and stack metadata locally.
- **Post-sync changes:** `undo` generates compensating forward revisions on `change/<id>` and refuses silent rollback of permanently landed `main@N` revisions.

---

## 7. Syncing, Offline Bundles, Reviews & Landing

### Brain Sync, Export Names & GC Pins

```bash
wot sync --dry-run              # Preview pushed changes, dropped landed changes, and conflicts
wot sync --rebase               # Push unsynced changes, pull main@N, and rebase open changes

wot export-name set wip -r @    # Bind an exportable name to a change
wot export-name list
wot export-name delete wip

wot pin goal-123 blake3:...     # Protect objects from server GC until unpinned
wot unpin goal-123
```

### Offline `GRVBNDL1` Bundles (`wot bundle`)

Share stacks across air-gapped machines or `--plain` workspaces using BLAKE3-verified `GRVBNDL1` bundles:

```bash
wot bundle create "stack(@)" -o feature.wotbundle
wot bundle import feature.wotbundle
wot bundle import foreign.wotbundle --allow-unrelated
```

`wot bundle import` verifies the bundle checksum, checks that the bundle came from the same repository (unless `--allow-unrelated` is passed), preserves original `by` authorship chains, and imports changes cleanly without mutating `main`.

### Builds, Checks, Reviews, Handoffs & Submit

```bash
wot build --rev @               # Trigger build on paired wot-node cluster
wot check --affected            # Run ratified checks affected by modified inputs

wot review                      # Open TUI diff + inline comment + approval screen
wot review --summary            # Print non-interactive review summary

wot comment kmqw -m "Consider splitting this helper" --path src/lib.rs --line 42
wot comment kmqw -m "Fixed in latest rev" --thread <thread-uuid>

wot approve kmqw --verdict approve                    # Single target: approve | reject | request_changes
wot approve blake3:... --verdict approve              # Or target a specific revision ID directly
wot approve kmqw --expected-rev blake3:... --verdict approve
wot handoff kmqw --to bob -m "Please take over benchmarks"

wot submit                      # Submit `@` to the Mode A/B landing train
wot submit --stack              # Submit `@` and its open ancestors together
```

> **Interactive `wot review` TUI keys:** `j`/`k` navigate lines, `n`/`p` switch files, `c` create inline comment, `r` reply to thread at cursor, `a` approve (user session required), `x` request changes, `q`/`Esc` quit.

---

## 8. `wot-git-shim` for Build Scripts

Some build tools (such as Cargo `build.rs` scripts using `vergen` or `git describe`) expect a `git` binary on `PATH`. Install or symlink `wot-git-shim` as `git` in build/sandbox environments:

- Inside a Wot workspace (detected via `.wot-ws`, `WOT_WORKSPACE`, or `WOT_REV`), `wot-git-shim` answers read-only queries (`rev-parse`, `status --porcelain`, `log`, `describe --always`, `show`, `ls-files`, `diff`) using `WOT_REV`..`WOT_AUTHOR_EMAIL` or live `.wot-ws/shim-state.json` (written atomically by `wot` without taking any `fjall` lock).
- All 26 mutating Git subcommands (plus `diff --output`) exit `1` with a plain-English `wot` instruction. `branch --show-current` and `tag --contains HEAD` are answered because they only read.
- The commands run by `vergen`, `shadow-rs`, `git-version` and `go build` are tested in `native/wot_cli/tests/build_script_corpus.rs`. Tools built on `libgit2`, such as `built`, never call `git`, so they find no repository in a Wot workspace. Pass them `WOT_REV` instead.
- In a sandbox without access to `wot`, set these variables along with `WOT_SHIM_NO_SPAWN=1`:

| Variable | Used for |
|---|---|
| `WOT_REV` | revision hash |
| `WOT_BRANCH` | branch name |
| `WOT_DESC` | commit message |
| `WOT_AUTHOR_NAME`, `WOT_AUTHOR_EMAIL` | author |
| `WOT_COMMIT_TIME` | commit date, in Unix seconds |
| `WOT_COMMIT_COUNT` | `rev-list --count HEAD` |
| `WOT_TAG` | `describe` and `tag --contains HEAD` |
| `WOT_GIT_STATUS_PORCELAIN` | uncommitted changes |

  If the commit time is missing, date queries fail. They no longer report 1970-01-01.
- For Cargo `build.rs` or incremental build triggers, point `cargo:rerun-if-changed=.wot-ws/base-rev` at `.wot-ws/base-rev` instead of `.wot-ws/shim-state.json`. `.wot-ws/base-rev` is a static, non-dirty base marker that updates only when the workspace base revision changes, avoiding rebuilds on ordinary working-tree dirty snapshots.
- For temporary or vendored Git repositories strictly under `$TMPDIR` / `%TEMP%` or a configured `[workspace].scratch_paths` directory (such as Cargo dependency checkouts or Lean `.lake/` package checkouts), `wot-git-shim` verifies every path component with `O_NOFOLLOW` (rejecting symlinks and junctions), strips all `GIT_*` override variables, and invokes `real_git_bin` with hardened flags (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `protocol.ext.allow=never`).
- When exporting Wot history to Git for downstream traceability, pass `--wot-rev-trailer` to `wot-git export` to append a `Wot-Rev: <rev_id>` trailer to exported Git commit messages.

---

## 9. Shell Prompt Integration & Watch

`wot prompt` reads `prompts/<ws_id>.bin` directly in `<= 5 ms` without opening `fjall` or contacting `wot _daemon`, and exits silently with empty output outside Wot workspaces:

```bash
# Zsh (~/.zshrc)
setopt PROMPT_SUBST
PROMPT='$(wot prompt) %~ %# '

# Bash (~/.bashrc)
PS1='$(wot prompt) \w \$ '

# Fish (~/.config/fish/config.fish)
function fish_right_prompt
    wot prompt
end
```

Example output: `wot:my-repo:kmqw@main#12 [*2 !1 ↑1]` (`*dirty`, `!conflicts`, `↑unsynced`, or `offline`).
Run `wot watch` (or `wot watch --once`) to refresh workspace snapshots and `prompts/<ws_id>.bin` continuously or on demand.

---

## 10. Verifying Local Store Integrity (`wot verify --local`)

Verify local pack segments (`GRVPACK1`/`GREC`), 64 KiB Bao outboards (`GBAO`), deterministic CBOR schemas, path-safety rules, ref-log SHA-256 chains, and graph reachability:

```bash
wot verify --local
wot verify --local --strict --full --unreachable
wot verify --local --check case_collision=ignore
wot verify --store ~/.local/state/wot/local_store --json
```

You can persist check severity overrides (`ignore`, `warn`, or `error`) under `[verify]` in `.wot/config.toml`. Fatal corruption checks (`bad_pack_header`, `bad_record_crc`, `bad_compression`, `bad_blake3`, `bad_bao`, `missing_object`, `broken_ref_log_chain`, `index_mismatch`, `invalid_cbor`, `invalid_object_tag`) cannot be downgraded.

Note on `--unreachable`: in active `--plain` workspaces, superseded pre-amend and `wot recover` revisions remain in the local store and are reported as `unreachable_object` errors by `wot verify --local --unreachable`. Run `--unreachable` against a clean post-import store for zero-unreachable checks, or downgrade it in active workspaces with `--check unreachable_object=warn` (or under `[verify]` in `.wot/config.toml`).

---

## 11. Web Forge, Browser Login, Issues, Discussions & Attachments

When the brain runs alongside the optional `wot-web` gateway, every CLI workflow shares the same unified backend model as the browser UI:

### Browser Login (`wot auth web`)

```bash
wot auth web                     # Mints a single-use 60s code/URL for browser session login
```

Visit the printed `/login#code=...` URL on your `wot-web` gateway origin to mint an `__Host-wot_session` cookie (optionally enroll a FIDO2 hardware passkey in Settings for JIT step-up).

### Unified Issues, Discussions & Content-Addressed Attachments

```bash
# Manage repository issues and Q&A/RFC discussions
wot issue create -t "Fix race in derive fence" -m "Steps to reproduce" -l bug --attach trace.log
wot issue list --status open --fields num,title,status
wot issue link 12 --change kmqw --kind resolves
wot issue close 12 -r completed

wot discuss create -t "RFC: Lazy revset range planner" --category rfc -m "Proposal details"
wot discuss comment 15 -m "LGTM after chunk cap check" --attach bench.png
wot discuss accept-answer 15 --post 2
wot discuss promote 15           # Promotes a discussion into a tracked issue

# Standalone CAS or S3/R2 attachment upload, inspection, and download
wot attach upload ./screenshot.png
wot attach info <attachment_id>
wot attach download <attachment_id> -o ./downloaded.png
```

---

## 12. Code Search, Symbols, Architecture Map & Impact Analysis

Wot includes built-in structural code understanding (`wot inspect --map`, `wot search`, `wot symbols`, `wot inspect --impact`, and `wot check --affected --dry-run`) covering Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C/C++, and Erlang — plus compiler-exact `.scip` ingestion — with live `@` overlay:

```bash
# High-level repository architecture map (packages, directories, hubs, owners, checks)
wot inspect --map
wot inspect --map --detail full --compare main@tip

# Fast trigram search (exits 0 even with 0 matches; respects ACLs and live `@` edits)
wot search "RateLimiter"
wot search -F "exact.literal" -p "src/**" --limit 30

# Symbol definitions & references, or ingest a compiler-generated .scip file
wot symbols "greet" --prefix --role def
wot symbols --ingest ./index.scip

# Transitive blast radius and shortest path between two targets
wot inspect --impact -s greet -p src/lib.rs --direction both --depth 3
wot inspect --impact --from auth::login --to audit::record

# Preview affected packages and checks locally without executing a build
wot check --affected --dry-run
```

For full JSON envelopes and field-projection flags (`--fields`, `--raw-fields`), see [Agent & Automation Guide](agent-guide.md) or run `wot guide --topic code`.
