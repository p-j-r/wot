# Coming from Git (Rosetta Stone)

If you already know Git, you are 90% of the way to knowing Wot. The hardest part isn’t learning new flags — it’s letting go of ceremonies Git forced you to do.

> **Prefer reading in your terminal?** Run `wot guide --topic from-git` anytime.

---

## 5 Git Habits You Can Stop Doing Today

1. **No `git add` staging area:**
   In Git, you modify a file, `git add` it, and `git commit` it. In Wot, your working folder *is* the active change `@`. Simply edit files — running `wot st`, `wot diff`, `wot start`, or any `wot` command snapshots your workspace automatically.
2. **No throwaway local branch names:**
   In Git, you constantly invent names (`fix-typo-2`, `tmp-refactor-v3`) just to hold commits apart. In Wot, changes are anonymous-by-default stacks identified by short, permanent `k..z` IDs (like `kmqw`). You still get a clear description (`wot desc -m "..."`), without branch clutter.
3. **No `git stash` juggling:**
   Need to pause messy work to inspect or fix something else? Just run `wot switch <id>` (your edits stay safely inside `@` where you left them), or run `wot start` to stack a clean new change on top. For named side-experiments, use `wot checkpoint create <name>`.
4. **No mid-rebase purgatory or detached HEAD:**
   In Git, a conflicting `git rebase` leaves you stuck half-way until you finish or `--abort`. In Wot, `wot move` and `wot sync --rebase` always complete cleanly and store conflicts inside the affected changes so you can keep moving or resolve them at your own pace with `wot resolve`.
5. **No backwards conflict markers:**
   Git flips its local/remote conflict labels during rebases depending on which side you are currently replaying. Wot bans those ambiguous legacy labels and always tells you plainly:
   - `your change: <id>` — the edits from the change you are carrying forward
   - `base` — the common ancestor before either side edited
   - `incoming` — the destination revision (such as `main@tip`)

---

## Git → Wot Command Translation

### Setup & Daily Loop

| When in Git you used… | In Wot you run… | Why it’s simpler |
| :--- | :--- | :--- |
| `git init` | `wot open --plain my-repo` | Opens a standalone repo right in `my-repo/` (or `.`) with zero `.git` folder |
| `git clone <url>` | `wot open <repo> [dir]` | Opens a `--local-full` or `--sparse --paths ...` workspace from the brain |
| `git status` | `wot st` (or bare `wot`) | Snapshots working files into `@` and shows changed paths, conflicts, and radar warnings |
| `git add <file>` | *(nothing — automatic)* | Tracked/unignored workspace files snapshot into `@` automatically |
| `git commit -m "..."` | `wot desc -m "..."` then `wot start` | Name the current change `@`, then start the next change stacked on top |
| `git commit --amend` | *(just edit files, or `wot desc -m "..."`)* | Edits in your working tree update `@` directly |
| `git diff` / `git diff --staged` | `wot diff` / `wot diff --stat` | Always shows the diff of `@` against `@-` (or pass any `-r <revset>`) |
| `git log --oneline --graph` | `wot graph` (alias: `wot log`) | Displays your stacked changes and landed `main@N` revisions |

### Branches, Stacking & History Cleanup

| When in Git you used… | In Wot you run… | Notes |
| :--- | :--- | :--- |
| `git checkout -b <feat>` / `git switch -c <feat>` | `wot start -m "feat: ..."` | Creates a new stacked change on `@` (or pass `-r main@tip` to start fresh from `main`) |
| `git checkout <branch>` / `git switch <branch>` | `wot switch <k..z>` | Moves your working copy to another change without losing uncommitted work in the old `@` |
| `git stash` / `git stash pop` | `wot start` or `wot checkpoint create <name>` | Changes hold your work naturally; `wot checkpoint restore <name>` restores files without touching `@` |
| `git rebase -i` (split a commit) | `wot split -i` or `wot split <path>` | Interactively pick hunks or split paths into a parent + child pair (`--dry-run` previews) |
| `git rebase -i` (squash into parent) | `wot fold --from @ --into @-` | Folds one change cleanly into another |
| `git rebase <onto>` / `git cherry-pick` | `wot move <rev> --onto <dst>` | Moves a change (and its descendants) onto any target revision like `main@tip` |
| Drop a draft commit | `wot drop <rev>` | Discards an unsynced local change cleanly (still undoable via `wot undo`) |

### Safety, Search & Diagnostics

| When in Git you used… | In Wot you run… | Notes |
| :--- | :--- | :--- |
| `git reset --hard` / `git reflog` | `wot undo`, `wot history --restore <op_id>`, `wot recover <rev>` | Restores exact workspace states, stack pointers, and even superseded revisions |
| `git grep <pattern>` | `wot search <pattern>` | Trigram-indexed search that includes unsaved edits in `@` |
| `git grep` for definitions/usages | `wot symbols <name> --prefix` | Structural symbol index (Rust, TS/JS, Python, Go, C/C++, Erlang) + `.scip` support |
| `git fsck` | `wot verify --local` | Checks pack CRCs, BLAKE3 hashes, Bao outboards, ref-log chains, and schemas |
| `git bundle create` / `pull <bundle>` | `wot bundle create "stack(@)" -o out.wotbundle` / `wot bundle import` | Shares BLAKE3-verified `GRVBNDL1` bundles offline |

### Team Collaboration

| When in Git / Forge you used… | In Wot you run… | Notes |
| :--- | :--- | :--- |
| `git pull --rebase` | `wot sync --rebase` | Pushes open local changes, pulls `main@N`, drops already-landed changes, rebases stacks |
| `git push` + open Pull Request | `wot submit` (or `wot submit --stack`) | Sends `@` or your whole stack to the central landing train |
| Review PR comments & approve | `wot review`, `wot comment`, `wot approve` | Built-in terminal TUI, inline comments, and hardware-keyed approvals |
| Issues & Discussions | `wot issue ...`, `wot discuss ...`, `wot attach ...` | Linked natively to change IDs via `--change <id> --kind resolves` |

---

## Migrating an Existing Git Repository to Wot

You can convert existing Git history into Wot while keeping full commit authorship and history, and even export back to Git whenever downstream tooling needs it.

### Option 1: Team Brain Import (`wot admin git import`)

On a brain-connected repository (run from a brain-owner workstation session):

```bash
# Initial import from an external Git URL or bare mirror
wot admin git import my-repo https://github.com/org/my-repo.git --branch main

# Pull new upstream Git commits incrementally later
wot admin git import my-repo https://github.com/org/my-repo.git --branch main --incremental
```

Then open a workspace as usual:

```bash
wot open my-repo
```

### Option 2: Local Standalone Import (`wot-git import`)

If you are using standalone `--plain` mode or inspecting a local Git mirror offline on the host, use `wot-git` (from the `wot-server` distribution or built from source):

```bash
wot open --plain my-repo ./my-repo
wot-git import --store ./my-repo/.wot-ws/local_store --repo my-repo --source /path/to/existing-git-repo
```

> `wot-git` uses safe pure-Rust `gix` parsing, verifies SHA-1 collision safety (`sha1dc`) and Git SHA-256 repositories, and **never** runs Git hooks, smudge/clean filters, or `fsmonitor`.

### Exporting Back to a Git Remote

```bash
# From a brain-owner session:
wot admin git export my-repo https://github.com/org/my-repo.git

# Or with `wot-git` directly, tagging commits with their Wot revision ID:
wot-git export --store /var/lib/wotd --repo my-repo --target /path/to/bare.git --wot-rev-trailer
```

### Build Scripts Expecting `git` (`wot-git-shim`)

Many Cargo, Go, or Node build scripts (`vergen`, `shadow-rs`, `git-version`, `go build`) call `git rev-parse HEAD` or `git describe` during builds. Because a Wot workspace has no `.git` directory, place `wot-git-shim` (installed right alongside `wot`) on `PATH` as `git`:

- Inside any Wot workspace, read-only metadata queries (`rev-parse`, `status --porcelain`, `describe --always`, `ls-files`, `log`, `diff`) are answered instantly from `.wot-ws/shim-state.json` without taking any store lock.
- Mutating Git commands (`git add`, `git commit`, `git push`, etc.) fail safely with a helpful `wot` hint.
- In `build.rs`, point `cargo:rerun-if-changed=.wot-ws/base-rev` at `.wot-ws/base-rev` (not `shim-state.json`) so ordinary working-tree snapshots don't trigger unnecessary rebuilds.
- Need the full details? See [User Reference — `wot-git-shim` for Build Scripts](user-guide.md#8-wot-git-shim-for-build-scripts).
