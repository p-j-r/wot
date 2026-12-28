# The Wot Book

**Local-first, content-addressed version control built for humans and AI agents.**

Wot replaces Git for everyday development without `.git` directories, staging ceremonies, or scary rebases. Edit files in your workspace, stack clean changes on top of each other, undo any mistake safely, and explore unfamiliar codebases in seconds with built-in structural search and blast-radius analysis.

You can try everything offline in a single folder in under a minute (`wot open --plain my-repo`), or connect a team to a central `wotd` brain for live collision warnings, inline reviews, speculative landing trains, and an optional Web Forge.

---

## Where should you start?

| If you want to… | Read this | Or run in your terminal |
| :--- | :--- | :--- |
| **Learn Wot from scratch in 10 minutes** | [Getting Started](getting-started.md) | `wot guide --topic quickstart` |
| **Translate Git habits & commands to Wot** | [Coming from Git (Rosetta Stone)](from-git.md) | `wot guide --topic from-git` |
| **Solve real tasks ("How do I…?")** | [Everyday Workflows & Recipes](workflows.md) | `wot guide --topic recipes` |
| **Keep a 1-page command card nearby** | [One-Page Cheat Sheet](cheatsheet.md) | `wot --help` |
| **Set up your shell prompt, VSCodium, or Neovim** | [Editor & Shell Integration](ide.md) | `wot completions zsh` / `wot prompt` |
| **Read the full client CLI & config reference** | [Complete User Reference](user-guide.md) | `wot guide` |
| **Wire autonomous AI agents safely** | [Agent & Automation Guide](agent-guide.md) | `wot schema --json` |
| **Deploy `wotd`, `wot-web`, and `wot-node`** | [Server & Operator Guide](operator-guide.md) | `wot guide --topic admin` |

---

## What makes Wot feel different?

- **Zero staging area:** Your working directory *is* your active change (`@`). Every `wot` command snapshots your edits automatically — no `add`, no forgetting files behind, and no `stash` dance before switching tasks.
- **Stacks instead of branch names:** Create follow-up changes with `wot start`, move around with `wot switch`, split messy work with `wot split`, squash with `wot fold`, and reorder or rebase with `wot move`.
- **Stable `k..z` IDs:** Every change gets a short, memorable identifier like `kmqw` that stays constant even as you rewrite descriptions, split edits, or rebase onto `main`.
- **Fearless undo:** `wot undo`, `wot redo`, `wot history --restore`, `wot checkpoint`, and `wot recover` let you experiment freely and unwind mistakes — even restoring files edited before running `undo`.
- **Built-in codebase radar:** `wot inspect --map`, `wot search`, `wot symbols`, and `wot inspect --impact` help humans and agents understand package boundaries, symbol callers, and blast radius out of the box.
- **Non-blocking conflicts:** If a rebase or sync hits overlapping edits, Wot saves the conflict cleanly with explicit `your change:` / `base:` / `incoming:` labels and lets you keep working or resolve later with `wot resolve`.
