# Wot Separation, Demarcation & Exposure Plan

This document tracks the boundary between **end users** (humans), **AI agents**, **operators** (central brain and build-cluster admins), and **contributors/developers** building Wot from source, along with the packaging, CLI, documentation, and agent-onboarding features implemented to keep that boundary clean.

---

## 1. Audience & Runtime Matrix

| Audience | What They Need at Runtime | Build / Repo Dependencies |
| :--- | :--- | :--- |
| **End user (human)** | `wot` binary (CLI, `ratatui` TUI, `--plain` local mode, auto-started `wot _daemon`), optional `wot-git-shim`, optional IDE plugin (`ide/vscodium-wot` or `ide/neovim-wot`) | Zero dependency on Erlang/OTP, `wotd`, `wot-engine`, `wot-git`, or `wot-node` |
| **AI agent** | `wot` binary (`--json`, `wot schema`, `wot guide`, structured exit codes `0..=5`, 3-part next-step errors), `wot-git-shim` (blocks mutating `git` commands in sandboxes) | Zero dependency on Erlang/OTP or server binaries; uses `wot_eh_grant` / `wot_eh_events` only when running under the `eh` harness |
| **Brain / server operator** | `wotd` Erlang/OTP release + `wot-engine` + `wot-git` + `config/wotd.toml`, `config/acls.toml`, `config/sys.config` | Runs central brain services (`:9443` TLS / Unix socket API) |
| **Build-cluster operator** | `wot-node` + `wot-sandbox-exec` + `config/node.toml` | Runs remote sandboxed builds, CoW/cache mounts, and `sccache` proxy |
| **Contributor / developer** | Full Rust workspace (`native/Cargo.toml`), Erlang/OTP 27+ + `rebar3` (`rebar.config`), `Makefile`, `test/t/`, `test/git-compat/`, `test/perf/`, `test/ct/` | Full toolchain to compile, lint, and test all 6 binaries and `wotd` |

---

## 2. Separation Status

### Cleanly Separated Architecture & Binaries
- **Self-contained client binary:** `wot` (built from `native/wot_cli/Cargo.toml`) bundles the CLI, TUI, `--plain` mode, and `wot _daemon` IPC server without invoking `wotd`, `wot-engine`, `wot-git`, `wot-node`, or `wot-sandbox-exec` at runtime (`native/wot_cli/src/main.rs`, `native/wot_cli/src/daemon_client.rs`).
- **Hidden internal plumbing:** `wot _daemon` is hidden from `wot --help` via `#[command(name = "_daemon", hide = true)]` in `native/wot_cli/src/commands.rs`.
- **Read-only build-script compatibility:** `wot-git-shim` (`native/wot_cli/src/git_shim_main.rs`) answers read-only `git` queries inside Wot workspaces and blocks mutating `git` commands with plain-English `wot` alternatives.
- **Structured agent/script primitives:** `wot` supports `--json`, `wot schema`, `wot guide`, deterministic exit codes (`0..=5`), 3-part plain-English error messages ending with the next command to run (`native/wot_cli/src/lib.rs`), and `eh` harness grant/event bridges (`apps/wot_cli_bridge/src/wot_eh_grant.erl`, `apps/wot_cli_bridge/src/wot_eh_events.erl`).

---

## 3. Implemented Demarcation & Exposure Features

### Feature 1: Release & Install Separation
Split distribution so users, server operators, and build-node operators only download or compile what they run.

- [x] **Split release workflow (`.github/workflows/release.yml`):** Publishes separate versioned platform archives on tag/dispatch:
  - `wot-client-<version>-<target>`: `wot`, `wot-git-shim`, pre-generated shell completions (`wot completions`), roff manpages (`wot manpages`), `config/workstation.toml.example`, `README.md`, `AGENTS.md`, `SKILL.md` (Rust CLI only — no Erlang or `protoc`).
  - `wot-server-<version>-<target>`: portable `wotd` Erlang/OTP release (`rebar3 as prod release`) + `wot-engine` + `wot-git` + server configs (`config/wotd.toml`, `config/acls.toml`, `config/sys.config`) + `docs/operator-guide.md`.
  - `wot-node-<version>-<target>`: `wot-node` + `wot-sandbox-exec` + `config/node.toml` + `docs/operator-guide.md`.
  - `vscodium-wot-<version>.vsix`: packaged VSCodium extension from `ide/vscodium-wot/` (`package.json`, `.vscodeignore`).
- [x] **Self-contained server release option:** Added `{prod, [{relx, [{mode, prod}, {dev_mode, false}, {include_erts, true}, {include_src, false}]}]}` in `rebar.config` (tested with `rebar3 as prod release`) while keeping fast dev/CI `{include_erts, false}` default.
- [x] **User installer & Homebrew (`install.sh`, `packaging/homebrew/wot.rb`):** Downloads only `wot-client` archives, verifies SHA-256 checksums, installs `wot` and `wot-git-shim`, shell completions, and manpages (with `--from-archive` offline support) without cloning the repo or installing Rust/Erlang.
- [x] **Source-build CLI & server targets (`Makefile`):** Added `build-cli` (`cargo build --release -p wot_cli`), `install-cli`, and `release-server` (`cargo build --release -p wot_engine -p wot_git` + `rebar3 as prod release`), and separated User vs. Operator/Developer targets in `make help`.

### Feature 2: Categorized CLI Help & Admin Demarcation
Make `wot --help` immediately legible for first-time humans and non-admin agents while preserving Wot's strict HCI constraints (zero Git mutating verbs like `clone`/`add`/`checkout`/`stash`, zero `ours`/`theirs` labels, zero `.git` colocation).

- [x] **Grouped CLI help layout (`native/wot_cli/src/schema.rs`, `commands.rs`, `main.rs`):** Organizes all 45 visible subcommands under six clear categories via `build_grouped_help_template()` while preserving byte-for-byte identity between `wot --help` and `wot -h` and full `clap_complete` / `clap_mangen` support:
  - *Workspace & Editing:* `open`, `start`, `switch`, `st`, `diff`, `desc`, `resolve`, `undo`, `redo`, `history`
  - *Stacks & Graph:* `graph` (`log`), `split`, `fold`, `move`, `drop`, `inspect`, `radar`
  - *Review, Checks & Landing:* `build`, `check`, `submit`, `review`, `comment`, `approve`, `handoff`
  - *Sync, Auth & Offline:* `auth`, `sync`, `bundle`, `token`, `export-name`, `pin`, `unpin`
  - *Admin / Owner Only:* `admin`, `machine`, `user`, `purge`, `flaky`, `release`, `git`
  - *Setup & Diagnostics:* `verify`, `watch`, `prompt`, `completions`, `manpages`, `schema`, `guide`
- [x] **Canonical `wot admin` namespace (`commands.rs`):** Added `wot admin <machine|user|purge|flaky|release|git>` backed by shared dispatch handlers while preserving top-level aliases (`wot machine`, `wot user`, `wot purge`, `wot flaky`, `wot release`, `wot git`) for backwards compatibility and enforcing `EH_TOKEN` `exit 3` refusal uniformly.

### Feature 3: Audience-Split Documentation & Config Cleanup
Separate user onboarding, operator deployment, IDE setup, and contributor docs, and remove internal naming leftovers from sample configs.

- [x] **User-first `README.md`:** Rewrote with concise pitch, client-only install options, 60-second `--plain` quickstart, `wot schema` / `wot guide` discovery callout, audience navigation table, and removed broken `../wot-version-control-plan-v7.md` link.
- [x] **Audience-split `docs/` guides:**
  - [`docs/user-guide.md`](docs/user-guide.md): Daily stack workflow, `--plain` vs. brain mode, conflict resolution (`your change:` / `base:` / `incoming:`), `undo`/`redo`/`history`, `GRVBNDL1` bundles, `wot-git-shim`, shell integration, and `wot verify --local`.
  - [`docs/operator-guide.md`](docs/operator-guide.md): Deploying `wot-server` (`wotd` + `wot-engine` + `wot-git`, `config/wotd.toml`, `config/acls.toml`, `config/sys.config`), pairing build nodes (`wot-node` + `wot-sandbox-exec`, `config/node.toml`), TLS/auth setup, `wot admin`, and `wot verify --brain`.
  - [`docs/agent-guide.md`](docs/agent-guide.md): Agent CLI/JSON contract, `wot schema` / `wot guide`, exit codes `0..=5`, delegation tokens (`wot token`), read-only `wot-git-shim` sandbox behavior, and `wot_cli_bridge` integration.
- [x] **Contributor documentation (`CONTRIBUTING.md`):** Documents `apps/`, `native/`, `ide/`, `config/`, `test/`, `make build`/`lint`/`test`/`test-t`/`test-git-compat`/`perf-quick`, `test/t/GIT_COVERAGE.md`, and `DECISIONS.md` workflow.
- [x] **IDE plugin READMEs & packaging:** Added [`ide/vscodium-wot/README.md`](ide/vscodium-wot/README.md), [`ide/vscodium-wot/.vscodeignore`](ide/vscodium-wot/.vscodeignore), `repository`/`scripts` in [`ide/vscodium-wot/package.json`](ide/vscodium-wot/package.json), and [`ide/neovim-wot/README.md`](ide/neovim-wot/README.md).
- [x] **Clean `config/` examples & `wot-node` default:**
  - Added [`config/workstation.toml.example`](config/workstation.toml.example) (compile/unit-test validated against `WorkstationConfig::from_toml_str`).
  - Replaced legacy `/etc/eh-hand` and `/var/*/eh-hand` paths in [`config/node.toml`](config/node.toml) and `native/wot_node/src/main.rs` with `/etc/wot-node`, `/var/lib/wot-node`, `/var/cache/wot-node`, and `/var/run/wot-node` (unit-test guarded in `native/wot_node/src/lib.rs`).

### Feature 4: First-Class AI Agent Onboarding & Machine-Readable Discovery
Give coding agents (both standalone CLI agents and `eh`-harnessed agents) an unambiguous machine- and prompt-readable contract so they never guess commands, hit admin walls, or fall back to raw `git`.

- [x] **`AGENTS.md`, `SKILL.md`, and `llms.txt`:** Added root AI agent contract, `wot-vcs` skill playbook, and LLM doc index specifying the non-interactive `--json` agent loop, `--plain` vs. brain workspaces, `wot-git-shim` rules, exit codes (`0..=5`), 3-part errors (`reason`, context, `Run:`), and safe vs. admin/owner command boundaries.
- [x] **Built-in `wot schema` & `wot guide` discovery (`native/wot_cli/src/schema.rs`):** Added first-class synchronous commands (`wot schema [--category ...] [--audience ...]` JSON and `wot guide [--topic all|quickstart|agent|conflicts|stacks|admin] [--json]`) summarizing safe vs. restricted commands, exit codes, HCI invariants, and live detected workspace mode (`plain`, `local_full`, `sparse`, or `none`) + `EH_TOKEN` state without requiring daemon/brain startup.
