# Wot — Local-First, Content-Addressed Version Control

Wot is a local-first, content-addressed version control system built for both humans and AI agents. It replaces Git for daily development with zero colocated `.git` directory, zero staging ceremony, stable `k..z` change IDs, effortless change stacking, instant local `undo`/`redo`, and optional team-wide speculative landing trains and remote build caching.

- **Zero `.git` & zero mutating Git verbs:** Wot workspaces are marked by `.wot-ws/workspace.toml` and snapshot your working tree automatically—no `clone`, `add`, `checkout`, or `stash` steps.
- **Stable `k..z` change IDs & stacks:** Every change has a random-first UUID displayed as an unambiguous `k..z` prefix (such as `kmqw`) that stays constant as you describe, split, fold, or move stacked changes.
- **Reversible operation journal:** `wot undo`, `wot redo`, and `wot history --restore <op_id>` restore local workspace states cleanly without rewriting shared `main@N` history.
- **Standalone or connected:** Work completely offline on a single repository (`wot open --plain`), or connect to a central brain (`wotd`) and remote build cluster (`wot-node`) for team sync, code review, collision radar, checks, and landing trains.
- **Agent-native by design:** Built-in `--json` output, deterministic exit codes (`0..=5`), 3-part actionable errors, scoped delegation tokens (`wot token`), and `wot-git-shim` for read-only build-script compatibility.

---

## Quick Install (End-User Only — Zero Erlang/OTP Required)

The `wot` client binary bundles the CLI, terminal UI (`ratatui`), `--plain` local mode, and auto-started local daemon (`wot _daemon`) with no runtime dependency on Erlang/OTP, `wotd`, `wot-engine`, `wot-git`, or `wot-node`.

### Option 1: Prebuilt `wot-client` Archive (`install.sh` on Linux/macOS, `install.ps1` on Windows)

```bash
# Linux / macOS:
curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
# Or run from a local checkout / downloaded archive:
./install.sh
./install.sh --from-archive wot-client-*.tar.gz --prefix ~/.local
```

```powershell
# Windows (PowerShell):
irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex
# Or install from a downloaded .zip archive / custom prefix:
.\install.ps1 -FromArchive wot-client-*.zip -Prefix "$env:LOCALAPPDATA\wot"
```

Verifies the archive SHA-256 checksum and installs `wot` (`wot.exe`), `wot-git-shim` (`wot-git-shim.exe`), shell completions (`bash`, `zsh`, `fish`, `powershell`), and roff manpages. See [`install.sh`](install.sh) and [`install.ps1`](install.ps1) for all flags (`--version`/`-Version`, `--no-completions`/`-NoCompletions`, `--dry-run`/`-DryRun`).

### Option 2: Cargo, GitHub Releases & Homebrew Formula

- **Cargo:** `cargo install --git https://github.com/p-j-r/wot wot_cli`
- **GitHub Releases:** Download prebuilt archives for Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`) from [GitHub Releases](https://github.com/p-j-r/wot/releases).
- **Homebrew:** [`packaging/homebrew/wot.rb`](packaging/homebrew/wot.rb) provides the Homebrew formula for the `wot-client` release tarballs on macOS and Linux.

### Option 3: Build Just the CLI from Source

Requires only a stable Rust toolchain (`rustc`/`cargo`); does not compile `wot-engine`, `wot-git`, `wot-node`, `wot-sandbox-exec`, or Erlang/OTP:

```bash
make install-cli                # Installs wot, wot-git-shim, completions, and manpages to ~/.local
# Or install binaries only via Cargo:
cargo install --path native/wot_cli
```

---

## 60-Second Quickstart (`--plain` Local Mode)

Start a standalone repository workspace immediately—no server setup required:

```bash
# 1. Create and enter a standalone local workspace
wot open --plain my-repo
cd my-repo

# 2. Check status (or run bare `wot` for full overview + graph)
wot st

# 3. Edit files — working copy changes snapshot automatically into `@`
printf 'pub fn greet() -> &'\''static str { "hello wot" }\n' > lib.rs
wot desc -m "feat: add greeting helper"

# 4. Stack a second change on top of the first
wot start -m "test: cover greeting helper"
printf '#[test] fn works() {}\n' > lib_test.rs

# 5. Inspect diffs and the stack graph
wot diff
wot graph

# 6. Undo / redo workspace operations safely
wot undo
wot redo
```

When working against a team brain (`wotd`), authenticate once with `wot auth login`, open a workspace with `wot open <repo> [--local-full | --sparse --paths <dir>]`, sync with `wot sync`, and land your change or stack with:

```bash
wot submit           # Submit `@` to the landing train
wot submit --stack   # Submit the entire open ancestor stack
```

---

## Machine-Readable Discovery (AI Agents & Tooling)

If you are an AI agent, editor plugin, or automation script operating inside a Wot workspace, start with structured discovery rather than guessing flags:

```bash
wot schema --json                  # Machine-readable command, flag, and exit-code schema
wot guide --topic agent --json     # Agent workflow, safety rules, and workspace mode guide
wot guide --topic code --json      # Architecture map, search, symbols, and blast-radius guide
```

See [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), and [`llms.txt`](llms.txt) for direct agent onboarding contracts.

### Key Highlights
- **Native Codebase Map, Search, Symbols & Impact:** Orient instantly and check blast radius locally or against the brain with `wot inspect --map`, `wot inspect --impact`, `wot search`, `wot symbols` (`--prefix`, `--ingest`), and `wot check --affected --dry-run`—keeping `wot graph` strictly dedicated to the change-stack and `main@N` revision DAG.
- **Ignore & Identity Defaults:** Honors `.gitignore`, `.wotignore` (including `!negation` overrides), `.git/info/exclude`, and OS scratch defaults (`.DS_Store`, `Thumbs.db`, `*.swp`, `*.swo`), with identity falling back from `WOT_USER_NAME`/`WOT_USER_EMAIL` and `~/.config/wot/workstation.toml` to `~/.gitconfig`.
- **Safe Editing & Recovery:** Consistent `-r`/`--rev` across commands, `wot split -m` without copying descriptions, `wot undo`/`redo --dry-run` (with automatic unsaved working-copy snapshotting), `wot recover --list` / `<rev>` for superseded revisions, `wot inspect` on local workspaces offline, `wot bundle import --allow-unrelated`, and lock-free `wot-git-shim` metadata via `.wot-ws/shim-state.json`.

---

## Documentation & Audience Map

| Audience | What You Need | Guide & References |
| :--- | :--- | :--- |
| **Human Developers** | Daily stack workflows, conflict resolution (`your change:` / `base:` / `incoming:`), `undo`/`redo --dry-run`, `recover`, offline bundles, shell prompt | [`docs/user-guide.md`](docs/user-guide.md) |
| **IDE Users** | Gutter hunks, inline blame, hunk revert, and `wot_radar` collision warnings over `scm-server` | [`ide/vscodium-wot/README.md`](ide/vscodium-wot/README.md), [`ide/neovim-wot/README.md`](ide/neovim-wot/README.md) |
| **AI Agents & Automation** | `wot schema`, `--json` loop, exit codes `0..=5`, `WOT_AGENT_TOKEN` boundaries, `wot-git-shim`, grant/event bridge | [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), [`docs/agent-guide.md`](docs/agent-guide.md), [`llms.txt`](llms.txt) |
| **Server & Build-Cluster Operators** | Deploying `wot-server` (`wotd` + `wot-engine` + `wot-git`) and pairing `wot-node` + `wot-sandbox-exec` runners | [`docs/operator-guide.md`](docs/operator-guide.md) |
| **Contributors & Monorepo Devs** | Rust + Erlang architecture, `Makefile` test/lint/perf suites, Git corpus coverage, design decisions | [`CONTRIBUTING.md`](CONTRIBUTING.md), [`DECISIONS.md`](DECISIONS.md), [`FEATURES.md`](FEATURES.md) |
