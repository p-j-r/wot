# Wot One-Page Cheat Sheet

Keep this page handy while building Wot muscle memory (`wot` provides **48 visible subcommands** across 7 categories; run `wot --help` anytime).

---

## Core Everyday Commands

| Command | What it does |
| :--- | :--- |
| `wot` | Workspace overview (`@`, changed files, compact stack graph, checks, radar) |
| `wot open --plain <repo> [dir]` | Create or open a standalone local repo (no server needed) |
| `wot open <repo> [dir]` | Open a brain-connected workspace (`--local-full` or `--sparse --paths ...`) |
| `wot st` | Snapshot edits into `@` and show changed files, unsynced count, conflicts, and radar |
| `wot desc -m "<msg>"` | Set or edit the description of `@` (or `-r <revset>`) |
| `wot start -m "<msg>"` | Start a new change stacked on `@` (or `-r main@tip` to branch from `main`) |
| `wot switch <rev>` | Switch your working directory to another change (`kmqw`, `@-`, etc.) |
| `wot diff [--stat]` | Show unified diff (or per-file summary) for `@` or `-r <revset>` |
| `wot revert <path> [--hunk <idx>]` | Revert a file or 0-based diff hunk in `@` back to `@-` (undoable via `wot undo`) |
| `wot graph` *(alias: `wot log`)* | Show your change stack and landed `main@N` history (`--tui` for interactive) |
| `wot split [-i \| <paths>...]` | Split one change into parent + child changes (`--dry-run` previews) |
| `wot fold [--from @ --into @-]` | Squash one change into another |
| `wot move <rev> --onto <dst>` | Rebase a change (and its descendants) onto another revision |
| `wot drop <rev> [--force-local]` | Drop an unsynced local change (`--force-local` when offline; undoable) |
| `wot undo` / `wot redo` | Reverse or re-apply the last workspace operation (supports `--dry-run`) |
| `wot inspect <ws\|map\|impact>` | Inspect workspace snapshot, package architecture (`--map`), or blast radius (`--impact`) |
| `wot blame <path>` | Show line-by-line revision, author, and summary attribution (`--start-line` / `--end-line`) |
| `wot search <pat>` / `wot symbols` | Trigram code search + live `@` overlay; query symbols or `wot symbols ingest <file.scip>` |
| `wot resolve [path]` | Resolve conflicts (`--keep-mine`, `--keep-incoming`, `--keep-base`, `--keep-both`, `--file`) |
| `wot sync [--no-rebase]` / `wot submit [--stack]` | Sync with brain (rebases onto `main@tip` by default) / submit `@` or open stack to landing train |
| `wot admin <subcommand>` | Brain-owner administration (`machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`) |

---

## Revset Selectors & Functions

Anywhere a command accepts `<revset>` or `-r <revset>`:

| Syntax | Meaning |
| :--- | :--- |
| `@` | Active change currently checked out |
| `@-` / `@--` | Parent / grandparent of `@` |
| `kmqw` | Change matching short `k..z` ID prefix |
| `main` / `main@tip` / `main@42` | Latest landed `main` or specific sequential landing number |
| `rev:<blake3:...>` / `change:<uuid>` | Exact revision hash or full change UUID |
| `x..y` | Revisions reachable from `y` but not `x` |
| `x & y` / `x \| y` / `~x` | Intersection / union / negation |
| `mine()` / `by(<user>)` / `delegated()` | Authorship and agent-delegation filters |
| `stack(@)` | Full open change stack containing `@` |
| `ancestors(x)` / `descendants(x)` | Closure backward or forward from `x` |
| `conflicts()` | Open changes containing unresolved conflicts |
| `src/lib.rs` | Bare file path queries landed `main@N` history touching that path |

---

## Graph & Prompt Symbols

| Symbol | Meaning in `wot graph` | Symbol | Meaning in `wot prompt` |
| :---: | :--- | :---: | :--- |
| `@` | Active working-copy change | `*2` | Working tree has modified files |
| `○` | Open mutable local change | `!1` | Unresolved conflicted paths |
| `◆` | Immutable landed `main@N` revision | `↑1` | Unsynced local changes ahead of brain |
| `×` | Dropped local change | `offline` | Brain disconnected or `--plain` mode |
| `!` / `↑` | Change has unresolved conflicts (`!`) / unsynced locally (`↑`) | | |

---

## Conflict Markers

Wot never uses ambiguous legacy conflict labels — it always writes explicit origin labels:

```text
<<<<<<< your change: kmqw
...lines from your change...
||||||| base
...common ancestor lines...
=======
...lines from incoming revision...
>>>>>>> incoming
```

---

## TUI Keyboard Shortcuts

| TUI | Navigation | Actions | Exit |
| :--- | :--- | :--- | :--- |
| **`wot split -i`** | `j`/`k` or arrows; `Tab` / `Enter` expand/collapse file hunks | `Space` toggle file/hunk; `a` toggle current file | `c` confirm split (anywhere), `q`/`Esc` cancel |
| **`wot resolve`** | `j`/`k` scroll; `n`/`p` next/prev file; `v` toggle 3-pane | `1`/`m` mine, `2`/`i` incoming, `3`/`b` base, `4`/`B` both, `e` inline edit | `Enter`/`s` save, `q`/`Esc` cancel |
| **`wot review`** | `j`/`k` lines; `n`/`p` switch file | `c` inline comment, `r` reply, `a` approve, `x` request changes | `q`/`Esc` quit |

---

## Global Flags & Exit Codes

| Flag | Purpose | Exit Code | Meaning |
| :--- | :--- | :---: | :--- |
| `--dry-run` | Preview mutation without changing state (`undo`, `redo`, `history --restore`, `recover`, `checkpoint restore`, `split`, `fold`, `move`, `drop`, `sync`, `check`, `admin git export`) | `0` | Success (including empty `wot search`) |
| `--plain` | Force standalone offline local mode | `1` | Domain/state error: conflict, CAS/stale revision mismatch, failed check/verify |
| `--json` | Structured JSON output | `2` | Invalid CLI syntax, banned Git mutating verb, unknown `--fields` |
| `--fields a,b` | Minimal field projection (keeps envelope keys unless `--raw-fields`) | `3` | Auth / ACL denied / `WOT_AGENT_TOKEN` refused |
| `--ws <dir\|id>` | Target a different workspace directory or ID | `4` | Budget/quota or disk space exceeded (`ENOSPC` / `EIO` / fail-closed audit) |
| *(in-terminal help)* | `wot guide --topic <quickstart\|from-git\|recipes\|stacks\|conflicts\|code\|agent\|admin>` | `5` | Timeout or transport error (brain unreachable / frame too large) |
