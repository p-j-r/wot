# Coming from Git (Rosetta Stone)

If you already know Git, you are 90% of the way to knowing Wot. The biggest shift isn’t learning new flags — it’s dropping ceremonies Git forced you to do by hand.

> **Prefer reading in your terminal?** Run `wot guide --topic from-git` anytime.

---

## 5 Git Habits You Can Stop Doing Today

1. **No `git add` staging area:**
   In Git, you modify a file, `git add` it, and `git commit` it. In Wot, your working directory *is* the active change `@`. Simply edit files — running `wot st`, `wot diff`, `wot start`, or any `wot` command snapshots unignored files into `@` automatically.
2. **No throwaway local branch names:**
   Instead of inventing branch names (`fix-typo-2`, `tmp-refactor-v3`) just to keep commits separate, Wot identifies changes by short, permanent `k..z` prefixes (like `kmqw`) paired with human descriptions (`wot desc -m "..."`).
3. **No `git stash` juggling:**
   Need to pause work to inspect or edit something else? Run `wot switch <id>` (your edits stay safely inside the previous `@`), or `wot start` to stack a fresh change. For named working-tree snapshots that don't touch `@` at all, use `wot checkpoint create <name>`.
4. **No mid-rebase purgatory or detached HEAD:**
   A conflicting `git rebase` leaves you stuck half-way until you finish or `--abort`. In Wot, `wot move` and `wot sync` (which rebases your local stack onto `main@tip` by default; pass `--no-rebase` to skip rebasing) always complete atomically and record conflicts inside the affected changes so you can resolve them whenever you are ready with `wot resolve`.
5. **No backwards conflict markers:**
   Git flips its local/remote conflict labels during rebases depending on replay direction. Wot never uses those ambiguous legacy labels; it always writes explicit origin headers:
   - `your change: <id>` — the edits from the change you are carrying forward
   - `base` — the common ancestor before either side edited
   - `incoming` — the destination revision (such as `main@tip`)

---

## Git → Wot Command Translation

### Setup & Daily Loop

| When in Git you used… | In Wot you run… | Why it’s simpler |
| :--- | :--- | :--- |
| `git init` | `wot open --plain my-repo` | Opens a standalone repo in `my-repo/` (or `.`) with zero `.git` directory |
| `git clone <url>` | `wot open <repo> [dir]` | Opens a `--local-full` or `--sparse --paths ...` workspace from the brain |
| `git status` | `wot st` (or bare `wot`) | Snapshots working files into `@` and shows changed paths, unsynced count, conflicts, and radar warnings |
| `git add <file>` | *(nothing — automatic)* | Unignored workspace files snapshot into `@` automatically |
| `git commit -m "..."` | `wot desc -m "..."` then `wot start` | Describe the current change `@`, then stack the next change on top |
| `git commit --amend` | *(just edit files, or `wot desc -m "..."`)* | Working-tree edits update `@` directly |
| `git checkout -- <file>` / `git restore -p <file>` | `wot revert <path>` / `wot revert <path> --hunk <idx>` | Reverts a whole file or a single 0-based diff hunk in `@` back to `@-` (undoable via `wot undo`) |
| `git diff` / `git diff --staged` | `wot diff` / `wot diff --stat` | Shows the diff of `@` against `@-` (or pass `-r <revset>`) |
| `git log --oneline --graph` | `wot graph` (alias: `wot log`) | Displays your stacked changes and landed `main@N` revisions |

### Branches, Stacking & History Cleanup

| When in Git you used… | In Wot you run… | Notes |
| :--- | :--- | :--- |
| `git checkout -b <feat>` / `git switch -c <feat>` | `wot start -m "feat: ..."` | Stacks a new change on `@` (or pass `-r main@tip` to branch fresh from `main`) |
| `git checkout <branch>` / `git switch <branch>` | `wot switch <k..z>` | Switches `@` to another change without losing work in the previous `@` |
| `git stash` / `git stash pop` | `wot start` or `wot checkpoint create <name>` | `wot checkpoint restore <name> [--dry-run]` restores files without altering `@` |
| `git rebase -i` (split a commit) | `wot split -i` or `wot split <path>` | Interactively pick hunks/files or split paths into parent + child changes (`--dry-run` previews) |
| `git rebase -i` (squash into parent) | `wot fold --from @ --into @-` | Folds one change cleanly into another |
| `git rebase <onto>` / `git cherry-pick` | `wot move <rev> --onto <dst>` | Rebases a change (and its descendants) onto any target revision like `main@tip` |
| Drop a draft commit | `wot drop <rev>` | Drops an unsynced local change (`--force-local` while offline; undoable via `wot undo`) |

### Safety, Blame, Search & Diagnostics

| When in Git you used… | In Wot you run… | Notes |
| :--- | :--- | :--- |
| `git reset --hard` / `git reflog` | `wot undo`, `wot history --restore <op_id>`, `wot recover <rev>` | Rewinds 1 or `N` operations (`--dry-run` supported) or merges dropped/superseded revisions onto `@` |
| `git blame <file>` | `wot blame <path> [--start-line N --end-line M]` | Line-by-line revision (`main@N` / `k..z`), author, and summary attribution |
| `git grep <pattern>` | `wot search <pattern>` | Trigram-indexed search including live unsaved edits in `@` |
| `git grep` for definitions/usages | `wot symbols <name> --prefix` | Structural symbol index (Rust, TS/JS, Python, Go, C/C++, Erlang) + `.scip` ingestion |
| `git fsck` | `wot verify --local` | Checks pack headers/footers/CRCs, BLAKE3 hashes, Bao outboards, ref-log chains, and CBOR schemas |
| `git bundle create` / `pull <bundle>` | `wot bundle create "stack(@)" -o out.wotbundle` / `wot bundle import` | Shares lossless BLAKE3-verified `GRVBNDL1` bundles offline |

### Team Collaboration

| When in Git / Forge you used… | In Wot you run… | Notes |
| :--- | :--- | :--- |
| `git pull --rebase` | `wot sync` | Pushes unsynced changes, pulls `main@N`, drops landed changes, and rebases local stacks by default |
| `git fetch` + push (without rebasing) | `wot sync --no-rebase` | Syncs with the central brain without rebasing unsynced local stacks onto `main@tip` |
| `git push` + open Pull Request | `wot submit` (or `wot submit --stack`) | Submits `@` or your open ancestor stack to the central landing train |
| Review PR comments & approve | `wot review`, `wot comment`, `wot approve` | Terminal TUI, inline comments, attachments (`--attach` / `--upload-id`), and hardware-keyed approvals |
| Issues & Discussions | `wot issue ...`, `wot discuss ...`, `wot attach ...` | Link changes to issues via `wot issue link 12 kmqw --kind resolves` |

---

## Migrating an Existing Git Repository to Wot

Wot converts existing Git history while preserving authorship, executable file modes, and commit ancestry, and exports back to Git whenever downstream systems need a Git mirror.

> **Airgapped Git Bridge Model:** `wot-git` (both standalone and embedded inside `wot-engine` for `wot admin git`) uses pure-Rust `gix` parsing, verifies SHA-1 collision safety (`sha1dc`) and Git SHA-256 repositories, **never** executes Git hooks, smudge/clean filters, or `fsmonitor`, and **operates strictly on local Git directories, bare mirrors, and `.bundle` files** rather than dialing `https://` or `git@` over the network directly.

### Option 1: Team Brain Import (`wot admin git import`)

1. Configure `[git_bridge].mirror_roots = ["/var/lib/wotd/mirrors"]` in `wotd.toml` on the brain host (alongside `[server].allowed_git_remote_hosts` if enforcing upstream remote host allowlists; see [Operator Guide — Central Brain Configuration](operator-guide.md#2-central-brain-configuration-wot-server)).
2. Clone or fetch into a local bare mirror under one of those roots on the brain host:
   ```bash
   git clone --mirror https://github.com/org/my-repo.git /var/lib/wotd/mirrors/my-repo.git
   ```
3. From a brain-owner workstation session, import from that local mirror path (`--incremental` is enabled by default; pass `--no-incremental` / `--full` to re-import from scratch):
   ```bash
   wot admin git import my-repo /var/lib/wotd/mirrors/my-repo.git --branch main

   # Later, after `git -C /var/lib/wotd/mirrors/my-repo.git fetch --prune`:
   wot admin git import my-repo /var/lib/wotd/mirrors/my-repo.git --branch main
   ```
4. Open a workspace as usual:
   ```bash
   wot open my-repo
   ```

### Option 2: Local Standalone Import (`wot-git import` → `wot open --plain`)

For a standalone `--plain` repository offline on your machine, use `wot-git` (from `wot-server` or `cargo build --release -p wot_git`):

> [!IMPORTANT]
> Run **`wot-git import` FIRST** into `<ws>/.wot-ws/local_store`, and **`wot open --plain` SECOND**. Running `wot open --plain` on an empty directory first seeds a synthetic `main@1 ("genesis")` root revision, which causes a subsequent `wot-git import` to report `genesis` root divergence and leave the working tree empty.

```bash
# 1. Import existing Git history into <ws>/.wot-ws/local_store FIRST:
wot-git import \
  --store ./my-repo/.wot-ws/local_store \
  --repo my-repo \
  --source /path/to/existing-git-repo \
  --branch main

# 2. Open the plain workspace SECOND to materialize imported main@N files:
wot open --plain my-repo ./my-repo
```

### Exporting Back to a Git Mirror or Remote

Export Wot revisions into a local bare mirror under `[git_bridge].mirror_roots` (then `git push` from that mirror to any external remote), or run `wot-git export` directly against a bare repository:

```bash
# From a brain-owner session (supports --at main@tip|main@N|rev:blake3:..., --force-with-lease, --expect <oid>, --wot-rev-trailer, --dry-run):
wot admin git export my-repo /var/lib/wotd/mirrors/my-repo.git --at main@tip --wot-rev-trailer

# Or offline with standalone `wot-git`:
wot-git export --store /var/lib/wotd --repo my-repo --target /path/to/bare.git --at main@tip --wot-rev-trailer
```

### Build Scripts Expecting `git` (`wot-git-shim`)

Cargo, Go, and Node build scripts (`vergen`, `shadow-rs`, `git-version`, `go build`) often invoke `git rev-parse HEAD` or `git describe`. Place `wot-git-shim` (installed alongside `wot`) on `PATH` as `git`:

- Answers read-only metadata queries (`rev-parse`, `status --porcelain`, `describe --always`, `ls-files`, `log`, `diff`, `branch --show-current`, `symbolic-ref HEAD`, `rev-list --count HEAD`, `tag --contains`/`--points-at HEAD`) lock-free from `.wot-ws/shim-state.json`.
- Refuses mutating Git commands with a helpful `wot` hint.
- In `build.rs`, point `cargo:rerun-if-changed=.wot-ws/base-rev` at `.wot-ws/base-rev` so ordinary working-tree edits don't force unnecessary rebuilds.
- Full environment variable reference (`WOT_SHIM_NO_SPAWN=1`) lives in [Complete User Reference — `wot-git-shim` for Build Scripts](user-guide.md#8-wot-git-shim-for-build-scripts).
