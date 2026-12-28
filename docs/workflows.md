# Everyday Workflows & Recipes ("How Do I…?")

Practical, copy-pasteable recipes for everyday tasks. Run `wot guide --topic recipes` for the compact terminal version, or see [Complete User Reference](user-guide.md) for exhaustive flag and config tables.

---

## 1. "I mixed two unrelated changes together — how do I split them?"

Suppose `@` currently modifies both `src/parser.rs` (a bug fix) and `src/metrics.rs` (logging cleanup).

### Split interactively (recommended)

```bash
wot split -i
```

Inside the interactive picker:
- `j` / `k` (or arrow keys): move through files and hunks
- `Tab` or `Enter` (on a file row): expand or collapse that file's hunks
- `Space`: toggle the current file or individual hunk into the **first (parent)** change
- `a`: toggle all hunks in the current file
- `c`: confirm the split from anywhere (`Enter` on a hunk row also confirms)
- `q` or `Esc`: cancel without mutating `@`

### Split by file paths (script-friendly)

```bash
# 1. Preview without mutating state
wot split src/parser.rs --dry-run

# 2. Extract src/parser.rs into a new parent change, keeping the rest in @
wot split src/parser.rs \
  -m "fix: handle trailing commas in parser" \
  --second-message "chore: tidy metrics labels"
```

`-m` / `--first-message` sets the summary on the split-out parent change; `--second-message` sets the summary on the remaining child change (`@`).

---

## 2. "I noticed a bug in an earlier change in my stack"

Given a two-change stack in `wot graph`:

```text
@ kprn ↑ [Wot User] test: add edge-case tests
│
○ kmqw ↑ [Wot User] feat: add parser
│
◆ main@41
```

### Approach A: Switch down, edit directly, switch back

```bash
wot switch kmqw
# Edit src/parser.rs
wot switch kprn
```

Wot automatically rebases `kprn` onto the updated `kmqw` (recording any overlap as a non-blocking conflict to resolve with `wot resolve`).

### Approach B: Edit in `@` and fold down

If you already wrote the fix in a temporary change at `@`, squash it straight into `kmqw`:

```bash
wot fold --from @ --into kmqw --dry-run   # preview first
wot fold --from @ --into kmqw             # squash into kmqw
```

### Reorder or rebase a change onto latest `main`

```bash
wot move kmqw --onto main@tip --dry-run
wot move kmqw --onto main@tip
```

---

## 3. "I broke something — how do I discard edits, undo, or recover lost work?"

Pick the tool matching the granularity you want to rewind (see the [4-row Rewind & Recovery Decision Table](user-guide.md#6-undo-redo-operation-history--recovery) for full rules):

### A. Discard edits in one file or a single diff hunk: `wot revert`

```bash
wot revert src/parser.rs            # Reset the whole file in @ back to @-
wot revert src/parser.rs --hunk 0   # Or revert only 0-based diff hunk #0
```

`wot revert` records an operation entry, so `wot undo` brings your reverted edits right back.

### B. Step backward/forward or jump multiple commands: `wot undo` / `wot history`

`wot undo` automatically snapshots any unsaved working-tree edits before rewinding, so `wot redo` never loses work:

```bash
wot undo --dry-run                            # Preview what undo will restore
wot undo
wot redo                                      # Changed your mind? Roll forward again

wot history                                   # Inspect recorded op_seq and op_id entries
wot history --restore <op_id> --dry-run       # Preview jumping back several steps
wot history --restore <op_id>
```

### C. Rescue a dropped or superseded revision: `wot recover`

```bash
wot recover --list               # List dropped or superseded local revisions
wot recover <rev> --dry-run      # Preview 3-way merge recovery onto @
wot recover <rev>                # Merge the old revision onto @
```

### D. Snapshot risky working-tree experiments: `wot checkpoint`

Save live files under a name **without** altering `@` or stack history:

```bash
wot checkpoint create before-refactor
# ...experiment freely...
wot checkpoint show before-refactor --diff       # Compare checkpoint vs live working files
wot checkpoint restore before-refactor --dry-run # Preview restored/deleted paths
wot checkpoint restore before-refactor           # Restore exact files on disk
wot checkpoint delete before-refactor            # Clean up when finished
```

---

## 4. "I hit a merge conflict — what do I do?"

Wot never stalls mid-rebase. `wot move` and `wot sync` finish immediately and mark conflicted files with explicit origin headers:

```text
<<<<<<< your change: kmqw
pub fn timeout_ms() -> u64 { 5_000 }
||||||| base
pub fn timeout_ms() -> u64 { 1_000 }
=======
pub fn timeout_ms() -> u64 { 3_000 }
>>>>>>> incoming
```

(Binary or delete-vs-modify conflicts write a `.wot-conflict.<filename>` sidecar explaining `your change:` vs `incoming:`.)

### Resolve interactively or from the CLI

```bash
# Open the 3-pane / unified resolver TUI (or configured $MERGE_TOOL):
wot resolve
```

See [Cheat Sheet — TUI Keyboard Shortcuts](cheatsheet.md#tui-keyboard-shortcuts) for all `wot resolve` keys (`1`/`m` mine, `2`/`i` incoming, `3`/`b` base, `4`/`B` both, `v` toggle 3-pane, `e` inline edit, `Enter`/`s` save). For one-shot scripted resolution:

```bash
wot resolve src/config.rs --keep-mine
wot resolve src/config.rs --keep-incoming
wot resolve src/config.rs --keep-base
wot resolve src/config.rs --keep-both
wot resolve src/config.rs --file ./hand_merged.rs
```

When connected to a team brain, `wot st` and `wot radar` warn you proactively when teammates or AI agents are editing overlapping paths.

---

## 5. "I just opened a huge repo — how do I understand it fast?"

All five commands work offline in `--plain` and `--local-full` workspaces and automatically include unsaved edits in `@`:

```bash
# 1. Bird's-eye architecture map (packages, directories, hubs, owners, checks)
wot inspect map --detail brief

# 2. Fast regex or literal (-F) search scoped to a directory glob
wot search -F "RateLimiter" -p "src/**" --limit 30

# 3. Structural symbol definitions & references (functions, structs, traits, classes)
wot symbols "rate_limit" --prefix --role def

# 4. Line-by-line authorship and revision origin for an unfamiliar file slice
wot blame src/auth.rs --start-line 1 --end-line 40

# 5. Transitive blast radius or shortest call path before changing a symbol
wot inspect impact -s check_quota -p src/auth.rs
wot inspect impact --from auth::login --to audit::write_entry
```

Have a compiler-generated `.scip` index? Ingest exact cross-file types and call edges onto `@`, then preview affected checks:

```bash
wot symbols ingest ./index.scip
wot check --affected --dry-run
```

---

## 6. "How do I share changes offline or between air-gapped repos?"

Pack a single change (`@`) or full stack (`"stack(@)"`) into a BLAKE3-verified `GRVBNDL1` bundle:

```bash
# Sender machine
wot bundle create "stack(@)" -o feature-stack.wotbundle
wot bundle create "stack(@)" --shallow -o feature-stack.wotbundle   # smaller when peer already has main

# Recipient machine
wot bundle import feature-stack.wotbundle
wot bundle import feature-stack.wotbundle --allow-unrelated         # across separate standalone repos
```

---

## 7. "How do I review, discuss, check, and land changes with a team?"

Once signed in to your central brain (`wot auth login`):

```bash
# 1. Sync latest main@N and push local changes (rebases onto main@tip by default; --no-rebase skips rebase)
wot sync --dry-run
wot sync

# 2. Run affected checks or remote builds via the paired wot-node cluster
wot check --affected
wot build --rev @

# 3. Open interactive review TUI, or post an inline comment (with optional --attach / --upload-id)
wot review
wot comment kmqw -m "Should we cap retries at 5?" --path src/client.rs --line 84

# 4. Track issues, Q&A/RFC discussions, and content-addressed attachments
wot issue create -t "Retry backoff exceeds timeout" -b "Reproduction trace attached" -l bug --attach trace.log
wot issue link 12 kmqw --kind resolves
wot issue close 12 -m completed

wot discuss create -t "RFC: Token bucket burst window" --category rfc -b "Proposal summary"
wot discuss edit 15 -t "RFC: Adaptive token bucket burst window"
wot discuss accept-answer 15 2

# 5. Approve (human session required) or hand off to a teammate
wot approve kmqw --verdict approve
wot handoff kmqw --to bob -m "Ready for final review and submit"

# 6. Submit @ (or your entire open stack) to the landing train
wot submit --stack
```

If your deployment runs the optional Web Forge (`wot-web`), run `wot auth web` (or `wot auth web --origin https://wot.example.com`) to mint a single-use 60-second `wcode_...` code for the browser `/auth/redeem` page.
