# Everyday Workflows & Recipes ("How Do I…?")

Practical, copy-pasteable recipes for real situations you run into every day. Run `wot guide --topic recipes` for the compact terminal version.

---

## 1. "I mixed two unrelated changes together — how do I split them?"

Suppose `@` currently modifies both `src/parser.rs` (a bug fix) and `src/metrics.rs` (logging cleanup).

### Split interactively (recommended)

```bash
wot split -i
```

Use `j`/`k` (or arrow keys) to move, `Tab` to expand/collapse hunks, `Space` to select what goes into the **first (parent)** change, `Enter` to confirm, or `q` to cancel.

### Split by file paths (great for scripts too)

```bash
# 1. Always preview if unsure
wot split src/parser.rs --dry-run

# 2. Split src/parser.rs into a parent change, keeping the rest in @
wot split src/parser.rs \
  -m "fix: handle trailing commas in parser" \
  --second-message "chore: tidy metrics labels"
```

Note that `-m` / `--first-message` sets the message for the split-out parent change, and `--second-message` sets the message for the remaining child change.

---

## 2. "I noticed a bug in an earlier change in my stack"

Look at `wot graph`:

```text
@  kprn  test: add edge-case tests
│
○  kmqw  feat: add parser
│
◆  main@41
```

You have two clean ways to fix `kmqw`:

### Approach A: Switch down, edit directly, switch back

```bash
wot switch kmqw
# Edit src/parser.rs
wot switch kprn
```

When you return to `kprn`, Wot automatically carries the parent update cleanly underneath `kprn` (and marks any overlap as a non-blocking conflict to resolve if needed).

### Approach B: Edit in `@` and fold down

If you already wrote the fix inside a new temporary change at `@`, squash it straight into `kmqw`:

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

## 3. "I broke something — how do I undo or recover lost work?"

Wot keeps three overlapping safety nets so work is almost never lost locally:

### A. Quick rewind: `wot undo` and `wot redo`

Even if you have unsaved edits sitting in your working directory right now, `wot undo` automatically saves them first before reverting the previous `wot` command — meaning `wot redo` gets everything back cleanly:

```bash
wot undo --dry-run    # See which operation & files will change
wot undo
wot redo              # Changed your mind? Put it back
```

### B. Jump back several steps: `wot history`

```bash
wot history                      # Find the op_id marked before things went wrong
wot history --restore <op_id>    # Jump the workspace back to that operation snapshot
```

### C. Rescue a dropped or amended revision: `wot recover`

Whenever you rewrite or drop a local change, its old snapshot stays in your local store until GC:

```bash
wot recover --list               # Lists superseded or orphaned local revisions
wot recover <rev> --dry-run      # Preview 3-way recovery onto @
wot recover <rev>                # Merge the old revision cleanly onto @
```

### D. Try risky experiments cleanly: `wot checkpoint`

Save the live working tree under a memorable name **without** changing `@`, your stack, or history:

```bash
wot checkpoint create before-refactor
# ...hack freely...
wot checkpoint show before-refactor --diff    # Compare saved checkpoint vs live files
wot checkpoint restore before-refactor        # Put those exact files back on disk
wot checkpoint delete before-refactor         # Clean up when done
```

---

## 4. "I hit a merge conflict — what do I do?"

First: **don’t panic.** Unlike Git, Wot never gets wedged mid-rebase. Rebase/move/sync finishes immediately and marks the conflicted file with crystal-clear labels:

```text
<<<<<<< your change: kmqw
pub fn timeout_ms() -> u64 { 5_000 }
||||||| base
pub fn timeout_ms() -> u64 { 1_000 }
=======
pub fn timeout_ms() -> u64 { 3_000 }
>>>>>>> incoming
```

(Binary files or delete-vs-modify conflicts produce a `.wot-conflict.<filename>` sidecar explaining `your change:` vs `incoming:`.)

### Resolve interactively (TUI or configured `$MERGE_TOOL`)

```bash
wot resolve
```

Helpful keys inside the `wot resolve` TUI:
- `j` / `k` (or arrows): scroll; `n` / `p`: jump between conflicted files
- `v`: switch between **3-pane** (`your change:` | `base` | `incoming`) and **unified** view
- `1` / `m`: keep **your change**
- `2` / `i`: keep **incoming**
- `3` / `b`: keep **base**
- `4` / `B`: keep **both**
- `e`: edit inline; `Enter` or `s`: save and finish; `q`: cancel

### Or resolve straight from the command line

```bash
wot resolve src/config.rs --keep-mine
wot resolve src/config.rs --keep-incoming
wot resolve src/config.rs --keep-base
wot resolve src/config.rs --file ./hand_merged.rs
```

### Spot conflicts before they happen (`wot radar`)

When connected to a team brain, run `wot radar` (or watch the warning line in `wot st`) to see if a teammate or AI agent is currently editing the same files in another workspace.

---

## 5. "I just opened a huge repo — how do I understand it fast?"

Instead of grepping blindly or reading dozens of files, let Wot orient you in four commands (all work offline in `--plain` / `--local_full`, and include live unsaved edits in `@`):

```bash
# 1. Bird's-eye architecture map (packages, directories, hubs, owners, checks)
wot inspect --map --detail brief

# 2. Fast regex or literal (-F) search scoped to a directory glob
wot search -F "RateLimiter" -p "src/**" --limit 30

# 3. Structural symbols (functions, structs, traits, classes)
wot symbols "rate_limit" --prefix --role def

# 4. Before modifying a function or file, inspect its blast radius
wot inspect --impact -s check_quota -p src/auth.rs
# Or trace how module A connects to module B:
wot inspect --impact --from auth::login --to audit::write_entry
```

Working on a compiler-heavy repo with `.scip` indexes? Ingest exact cross-file types and call edges onto `@` anytime:

```bash
wot symbols --ingest ./index.scip
```

And preview which packages/checks need to run for your edits without waiting on a full build:

```bash
wot check --affected --dry-run
```

---

## 6. "How do I share changes offline or between air-gapped repos?"

Pack any single change (`@`) or entire stack (`"stack(@)"`) into a single BLAKE3-verified `GRVBNDL1` bundle file:

```bash
# Sender machine
wot bundle create "stack(@)" -o feature-stack.wotbundle

# Optional: smaller bundle when receiver already has `main`
wot bundle create "stack(@)" --shallow -o feature-stack.wotbundle
```

```bash
# Recipient machine (same repo)
wot bundle import feature-stack.wotbundle

# Or importing into a completely separate standalone repo
wot bundle import feature-stack.wotbundle --allow-unrelated
```

---

## 7. "How do I review, discuss, check, and land changes with a team?"

Once signed in to your central brain (`wot auth login`):

```bash
# 1. Sync down latest main@N and push your local changes (rebase if desired)
wot sync --dry-run
wot sync --rebase

# 2. Run affected checks (locally/remotely via paired wot-node cluster)
wot check --affected
wot build --rev @

# 3. Open interactive review TUI, or leave an inline comment from CLI
wot review
wot comment kmqw -m "Should we cap retries at 5?" --path src/client.rs --line 84

# 4. Track issues, Q&A/RFC discussions, and diagnostic attachments
wot issue create -t "Retry backoff exceeds timeout" -l bug --attach trace.log
wot issue link 12 --change kmqw --kind resolves
wot discuss create -t "RFC: Token bucket burst window" --category rfc

# 5. Approve (human session required) or hand off to another teammate
wot approve kmqw --verdict approve
wot handoff kmqw --to bob -m "Ready for final review and submit"

# 6. Land @ (or your whole open stack) through the landing train
wot submit --stack
```

If your deployment runs the optional Web Forge (`wot-web`), run `wot auth web` to print a one-time 60-second login link for your browser.
