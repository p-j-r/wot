# The Wot Book

**Local-first, content-addressed version control built for humans and AI agents.**

Wot replaces Git for everyday development without `.git` directories, staging ceremonies, or mid-rebase lockups. Edit files directly in your workspace, stack focused changes on top of each other, unwind mistakes safely, and navigate unfamiliar codebases with built-in structural search, line blame, architecture maps, and blast-radius analysis.

Try everything offline in a single directory (`wot open --plain my-repo`), or connect your team to a central `wotd` brain for live collision warnings, inline reviews, speculative landing trains, and an optional Web Forge.

---

## Choose Your Guide

Each chapter in this book has a single job so you don't have to wade through repeated material:

| Chapter | Best When You Want To… | Terminal Equivalent |
| :--- | :--- | :--- |
| **[Your First 10 Minutes with Wot](getting-started.md)** | Install the client and walk through your first stacked changes offline | `wot guide --topic quickstart` |
| **[Coming from Git (Rosetta Stone)](from-git.md)** | Translate Git habits/commands and import or export existing Git repositories | `wot guide --topic from-git` |
| **[Everyday Workflows & Recipes](workflows.md)** | Copy-paste practical solutions ("How do I split, fix a parent, undo, resolve, or land?") | `wot guide --topic recipes` |
| **[One-Page Cheat Sheet](cheatsheet.md)** | Keep a compact desk reference for commands, revsets, graph symbols, TUI keys, and exit codes | `wot --help` |
| **[Complete User Reference](user-guide.md)** | Look up `workstation.toml`, workspace modes, the rewind decision table, `wot-git-shim`, and every CLI family | `wot guide` |
| **[Editor & Shell Integration](ide.md)** | Configure `wot prompt`, shell completions, VSCodium/VS Code, Neovim, and `scm-server` socket discovery | `wot prompt` |
| **[AI Agent & Automation Guide](agent-guide.md)** | Drive Wot deterministically via `wot schema`, `--json`, `--fields`, and `WOT_AGENT_TOKEN` | `wot schema --json` |
| **[Server & Operator Guide](operator-guide.md)** | Deploy and administer `wot-server` (`wotd` + `wot-engine` + `wot-git`), `wot-web`, and `wot-node` | `wot guide --topic admin` |

---

## Core Ideas at a Glance

- **Zero staging area:** Your working directory *is* your active change (`@`). Every `wot` command snapshots unignored edits automatically — no `add` and no `stash` ceremony before switching tasks.
- **Stacks instead of throwaway branch names:** Stack follow-up changes with `wot start`, move between them with `wot switch`, split hunks or paths with `wot split`, squash with `wot fold`, and rebase with `wot move`.
- **Stable `k..z` IDs:** Every change carries a short prefix like `kmqw` that stays constant across description edits, splits, and rebases onto `main@tip`.
- **Layered local rewind:** Discard a single file or hunk (`wot revert`), save named working-tree experiments (`wot checkpoint`), step or jump workspace operations (`wot undo`, `wot redo`, `wot history --restore`), or rescue dropped drafts (`wot recover`).
- **Built-in codebase intelligence:** `wot inspect map`, `wot search`, `wot symbols`, `wot blame`, and `wot inspect impact` expose package structure, definitions/callers, authorship, and blast radius out of the box.
- **Origin-labelled, non-blocking conflicts:** Overlapping rebases or syncs never stall mid-operation — conflicts store `your change:` / `base:` / `incoming:` sides cleanly until you resolve them with `wot resolve`.
