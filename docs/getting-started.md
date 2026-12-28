# Your First 10 Minutes with Wot

This walkthrough takes you from zero to a working stacked workflow using **standalone `--plain` mode** — no server setup, no Erlang/OTP, and no account required.

> **Prefer reading in your terminal?** Run `wot guide --topic quickstart` anytime.

---

## Step 0: Install the `wot` Client

Install the self-contained `wot` client binary (for offline archives, custom prefixes, Cargo, or source builds, see [Complete User Reference — Installation](user-guide.md#1-installation-client-only)):

```bash
# Linux or macOS
curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex
```

Verify the install:

```bash
wot --version
```

---

## Three Ideas That Make Wot Click

1. **Your working directory *is* `@`.**
   Wot calls the change you are currently editing **`@`** ("at here"). There is no staging index (`add`) and no separate `commit` step just to save your work: whenever you run a `wot` command, Wot snapshots your workspace files into `@` automatically (skipping files matched by `.gitignore`, `.wotignore`, and scratch directories like `target/` and `node_modules/`).
2. **You stack changes instead of naming branches.**
   Each change gets a short, stable ID from the letters `k..z` (for example `kmqw`; your terminal will generate its own random 4-letter prefix). Need tests or a follow-up feature on top of your current work? Run `wot start` to stack a fresh `@` right above the previous one. Immutable landed revisions on `main` are numbered sequentially (`main@1`, `main@2`, …).
3. **Every step is undoable.**
   Edited the wrong change or dropped something by mistake? Run `wot undo --dry-run` to preview, `wot undo` to roll back, and `wot redo` to roll forward again.

---

## 5-Minute Hands-On Walkthrough

### 1. Open a standalone repository

```bash
wot open --plain hello-wot
cd hello-wot
```

Notice there is **no `.git` folder** here — only `.wot-ws/`, which tracks this workspace and its local content-addressed store (seeded with an initial empty `main@1` `genesis` revision and your first open change `@`).

Run bare `wot` to view the full workspace overview (`status` + `stack graph` + `checks` + `radar`):

```bash
wot
```

```text
@ kmqw  (no description)  [repo: hello-wot, main@1, offline/local]
  unsynced local change(s): 1

Touched files: (clean)

Stack & main@N:
  @ kmqw ↑ [Wot User] (no description)
  │
  ◆ main@1 [Wot User] genesis

Checks: checks: offline (run 'wot check' when connected)
Radar: no nearby conflicting edits detected
```

### 2. Edit a file and describe `@`

Create a small source file and run `wot st`:

```bash
mkdir -p src
printf 'pub fn greet(name: &str) -> String {\n    format!("hello, {name}")\n}\n' > src/lib.rs
wot st
```

```text
@ kmqw  (no description)  (repo: hello-wot, main@1, ws: ws-..., offline/local)
Unsynced local changes: 1 (run 'wot sync' when online)
       add  src/lib.rs
```

No staging step needed — `src/lib.rs` is already captured in `@` (`kmqw`). Give it a clear summary:

```bash
wot desc -m "feat: add greet helper"
```

### 3. Stack a second change on top

Start a new change right on top of `kmqw` and add a test file:

```bash
wot start -m "test: cover greet helper"
printf '#[test]\nfn greets_world() {\n    assert_eq!(hello_wot::greet("wot"), "hello, wot");\n}\n' > src/lib_test.rs
```

Inspect the diff summary for `@` and view your stack with `wot graph` (alias: `wot log`):

```bash
wot diff --stat
wot graph
```

```text
 src/lib_test.rs | 4 ++++
 1 file changed, 4 insertions(+), 0 deletions(-)
```

```text
@ kprn ↑ [Wot User] test: cover greet helper
│
○ kmqw ↑ [Wot User] feat: add greet helper
│
◆ main@1 [Wot User] genesis
```

Read those symbols at a glance:
- **`@`** — the change currently checked out in your working directory (`kprn`, whose parent `@-` is `kmqw`).
- **`○`** — an open, mutable local change in your stack.
- **`◆`** — immutable landed history (`main@1` is the initial `genesis` root in a fresh `--plain` repository).
- **`↑`** — local change not yet synced to a remote brain (`!` marks unresolved conflicts; `×` marks dropped changes).

Need to tweak `kmqw`? Switch to it, edit the file, and switch back — no `stash` required, and `kprn` automatically rebases onto the updated `kmqw`:

```bash
wot switch kmqw
# ...tweak src/lib.rs...
wot switch kprn
```

### 4. Undo, redo, or revert a single file

Drop `kprn` (previewing first with `--dry-run`) and then bring it right back with `wot undo`:

```bash
wot drop kprn --dry-run   # Preview first (mutates nothing)
wot drop kprn             # Drop kprn and return to kmqw
wot undo --dry-run        # Preview what undo will restore
wot undo                  # Restores kprn and src/lib_test.rs
wot redo                  # Re-applies the drop
wot undo                  # Brings kprn back again
```

If you only want to discard edits to one file (or one diff hunk) inside `@` without undoing whole stack operations, use `wot revert src/lib_test.rs` (or `wot revert <path> --hunk 0`). And `wot history` lists every recorded workspace operation so you can jump back multiple steps with `wot history --restore <op_id>`.

### 5. Explore your codebase natively

Wot's built-in code navigation automatically overlays unsaved edits in `@`:

```bash
wot inspect map                             # Package, directory, and key-file overview
wot search "greet"                          # Trigram text/regex search + live @ overlay
wot symbols "greet" --prefix                # Structural symbol definitions and references
wot blame src/lib.rs                        # Line-by-line revision and author attribution
wot inspect impact -s greet -p src/lib.rs   # Callers/callees and blast radius
wot check --affected --dry-run              # Preview affected packages/checks offline
```

---

## Next Steps

- **Set up your shell prompt, completions & editor:** [Editor & Shell Integration](ide.md#shell-prompt-integration) ([VSCodium / VS Code](ide.md#vscodium--vs-code) · [Neovim](ide.md#neovim))
- **Coming from Git or migrating an existing repo?** [Coming from Git (Rosetta Stone)](from-git.md)
- **Looking for task recipes?** [Everyday Workflows & Recipes](workflows.md)
- **Want a 1-page desk reference?** [One-Page Cheat Sheet](cheatsheet.md)
