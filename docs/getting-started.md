# Your First 10 Minutes with Wot

This walkthrough takes you from zero to a working stacked workflow using **standalone `--plain` mode** — no server setup, no Erlang/OTP, and no account required.

> **Prefer reading in your terminal?** Run `wot guide --topic quickstart` anytime.

---

## Step 0: Install the `wot` Client

All you need is the self-contained `wot` client binary:

```bash
# Linux or macOS
curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex
```

```bash
# Or install with Cargo (Rust toolchain)
cargo install --git https://github.com/p-j-r/wot wot_cli
```

Verify the install:

```bash
wot --version
```

---

## Three Ideas That Make Wot Click

Before running commands, internalize these three mental shifts:

1. **Your working directory *is* `@`.**
   Wot calls the change you are currently editing **`@`** (think "at here"). There is no staging index (`add`) and no separate `commit` step just to save your work: whenever you run a `wot` command, Wot snapshots your workspace files into `@` automatically (skipping files matched by `.gitignore`, `.wotignore`, and common build folders like `target/` and `node_modules/`).
2. **You stack changes instead of naming branches.**
   Each change gets a short, stable ID from the letters `k..z` (for example `kmqw`). Need to build tests or a second feature on top of your current work? Run `wot start` to stack a fresh `@` right above the previous one. When your work lands, the brain assigns permanent sequential revisions like `main@1`, `main@2`, …
3. **Every step is undoable.**
   Forgot what you changed? Edited the wrong change? Run `wot undo --dry-run` to preview, then `wot undo` to roll cleanly back — and `wot redo` to roll forward again.

---

## 5-Minute Hands-On Walkthrough

### 1. Open a standalone repository

```bash
wot open --plain hello-wot
cd hello-wot
```

Notice there is **no `.git` folder** here — only `.wot-ws/`, which tracks this workspace and its local store.

Run bare `wot` (or `wot st`) to see where you are:

```bash
wot
```

```text
Workspace: hello-wot (mode: plain)
@  kmqw  (no description set)
No changed files in @.
```

### 2. Edit a file and describe `@`

Create a small source file and check status:

```bash
mkdir -p src
printf 'pub fn greet(name: &str) -> String {\n    format!("hello, {name}")\n}\n' > src/lib.rs
wot st
```

```text
@  kmqw  (no description set)
Changed paths in @:
  A  src/lib.rs
```

No staging step needed — `src/lib.rs` is already safely captured in `kmqw`. Give it a summary:

```bash
wot desc -m "feat: add greet helper"
```

### 3. Stack a second change on top

Instead of hunting for a branch name, start a new change right on top of `kmqw`:

```bash
wot start -m "test: cover greet helper"
printf '#[test]\nfn greets_world() {\n    assert_eq!(hello_wot::greet("wot"), "hello, wot");\n}\n' > src/lib_test.rs
```

Inspect what changed in `@` and view your stack with `wot graph` (alias: `wot log`):

```bash
wot diff --stat
wot graph
```

```text
@  kprn  test: cover greet helper
│
○  kmqw  feat: add greet helper
│
◆  main@0  root
```

Read those symbols at a glance:
- **`@`** — the change currently checked out in your working directory (`kprn`, whose parent `@-` is `kmqw`).
- **`○`** — an open, mutable local change in your stack.
- **`◆`** — immutable landed history (`main@N`).

Want to go back and tweak `kmqw`? Just switch to it, edit the file, and switch back — no `stash` required:

```bash
wot switch kmqw
# ...tweak src/lib.rs...
wot switch kprn
```

### 4. Undo and redo without fear

Let’s intentionally make an edit you decide you don’t want — say dropping `kprn` — and then reverse it:

```bash
wot drop kprn --dry-run   # Preview first (changes nothing)
wot drop kprn             # Actually drop it
wot graph                 # Gone! Back on kmqw
```

Changed your mind? Undo it:

```bash
wot undo --dry-run        # See what undo will restore
wot undo                  # Restores kprn and src/lib_test.rs
wot redo                  # Or re-apply the drop
wot undo                  # Bring kprn right back again
```

`wot history` lists every workspace operation so you can even jump back several steps with `wot history --restore <op_id>`.

### 5. Explore your codebase natively

Wot includes built-in structural code navigation that respects your live `@` edits even before they are saved anywhere else:

```bash
# High-level map of packages, directories, and key files
wot inspect --map

# Fast text search across tracked files + unsaved @ edits
wot search "greet"

# Find symbol definitions and references
wot symbols "greet" --prefix

# Check callers/callees and blast radius before changing `greet`
wot inspect --impact -s greet -p src/lib.rs

# Preview which packages/checks are affected offline
wot check --affected --dry-run
```

---

## Optional Polish (2 Minutes)

- **See your active change in your shell prompt:** [Editor & Shell Integration — Shell Prompt](ide.md#shell-prompt-integration)
- **Enable tab completions:** `wot completions zsh` (or `bash`, `fish`, `powershell`)
- **Install IDE integration:** [VSCodium / VS Code](ide.md#vscodium--vs-code) or [Neovim](ide.md#neovim)

---

## Next Steps

- **Already fluent in Git?** Jump to [Coming from Git (Rosetta Stone)](from-git.md) to map every Git habit and migrate an existing repo.
- **Want practical recipes?** Browse [Everyday Workflows & Recipes](workflows.md) for splitting changes, folding fixes, resolving conflicts, and working with a team brain.
- **Need a desk card?** Bookmark the [One-Page Cheat Sheet](cheatsheet.md).
