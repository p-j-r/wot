# Wot — Local-First, Content-Addressed Version Control

Wot is a local-first, content-addressed version control system built for both users and AI agents. It is designed to replace Git for daily development, with zero colocated `.git` directory, zero staging ceremony, stable `k..z` change IDs, effortless change stacking, instant local `undo`/`redo`, and optional team-wide speculative landing trains and remote build caching.

- **Zero `.git` & zero mutating Git verbs:** Wot workspaces are marked by `.wot-ws/workspace.toml` and snapshot your working tree automatically—no `clone`, `add`, `checkout`, or `stash` steps.
- **Stable `k..z` change IDs & stacks:** Every change has a random-first UUID displayed as an unambiguous `k..z` prefix (such as `kmqw`) that stays constant as you describe, split, fold, or move stacked changes.
- **Reversible operation journal:** `wot undo`, `wot redo`, and `wot history --restore <op_id>` restore local workspace states cleanly without rewriting shared `main@N` history.
- **Standalone or connected:** Work completely offline on a single repository (`wot open --plain`), or connect to a central brain (`wotd`) and remote build cluster (`wot-node`) for team sync, code review, collision radar, checks, and landing trains.
- **Agent-native by design:** Built-in `--json` output, deterministic exit codes (`0..=5`), 3-part actionable errors, scoped delegation tokens (`wot token`), and `wot-git-shim` for read-only build-script compatibility.

---

## Quick Install (End-User Only — Zero Erlang/OTP Required)

The `wot` client binary bundles the CLI, terminal UI (`ratatui`), `--plain` local mode, and auto-started local daemon (`wot _daemon`) with no runtime dependency on Erlang/OTP, `wotd`, `wot-engine`, `wot-git`, or `wot-node`.

Prebuilt clients are published for **macOS on Apple silicon** (`aarch64-apple-darwin`) and **Linux x86_64** (`x86_64-unknown-linux-gnu`). On other platforms, use Option 2.

### Option 1: Prebuilt `wot-client` Archive (`install.sh`)

```bash
curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
# From a clone, or with a custom prefix / downloaded archive:
./install.sh --prefix ~/.local
./install.sh --from-archive wot-client-*.tar.gz
```

Verifies the archive SHA-256 checksum and installs `wot`, `wot-git-shim`, bash/zsh/fish shell completions, and roff manpages. See [`install.sh`](install.sh) for all flags (`--version`, `--no-completions`, `--no-manpages`, `--dry-run`).

### Option 2: Build Just the CLI from Source

Requires only a stable Rust toolchain (`rustc`/`cargo`); does not compile `wot-engine`, `wot-git`, `wot-node`, `wot-sandbox-exec`, or Erlang/OTP:

```bash
cargo install --git https://github.com/p-j-r/wot wot_cli   # No clone needed; installs wot and wot-git-shim
# Or, from a clone:
make install-cli                # Installs wot, wot-git-shim, completions, and manpages to ~/.local
cargo install --path native/wot_cli
```

> **Homebrew:** [`packaging/homebrew/wot.rb`](packaging/homebrew/wot.rb) is ready, but current Homebrew only installs formulae from a tap, not from a file path. Use Option 1 until a tap is published.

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

# 6. Undo / redo the last operation (here, a description change)
wot desc -m "test: greeting helper works"
wot undo    # back to "test: cover greeting helper"
wot redo
```

> **Known issue in 0.1.0:** `wot undo` of a `start` or `switch` removes files you created in `@` after that operation, and `wot redo` does not restore them. Until this is fixed, step back with `wot switch @-` instead: your files stay in the change and come back when you switch to it again.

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
```

See [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), and [`llms.txt`](llms.txt) for direct agent onboarding contracts.

---

## Documentation & Audience Map

| Audience | What You Need | Guide & References |
| :--- | :--- | :--- |
| **Developers** | Daily stack workflows, conflict resolution (`your change:` / `base:` / `incoming:`), `undo`/`redo`, offline bundles, shell prompt | [`docs/user-guide.md`](docs/user-guide.md) |
| **IDE Users** | Gutter hunks, inline blame, hunk revert, and `wot_radar` collision warnings over `scm-server` | [`ide/vscodium-wot/README.md`](ide/vscodium-wot/README.md), [`ide/neovim-wot/README.md`](ide/neovim-wot/README.md) |
| **AI Agents & Harness Integrators** | `wot schema`, `--json` loop, exit codes `0..=5`, `EH_TOKEN` boundaries, `wot-git-shim`, `eh` grant/event bridge | [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), [`docs/agent-guide.md`](docs/agent-guide.md), [`llms.txt`](llms.txt) |
| **Server & Build-Cluster Operators** | Deploying `wot-server` (`wotd` + `wot-engine` + `wot-git`) and pairing `wot-node` + `wot-sandbox-exec` runners | [`docs/operator-guide.md`](docs/operator-guide.md) |
| **Contributors & Monorepo Devs** | Rust + Erlang architecture, `Makefile` test/lint/perf suites, Git corpus coverage, design decisions | [`CONTRIBUTING.md`](CONTRIBUTING.md), [`DECISIONS.md`](DECISIONS.md), [`FEATURES.md`](FEATURES.md) |
