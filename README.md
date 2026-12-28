# Wot

**Local-first, content-addressed version control built for humans and AI agents.**

[![CI](https://github.com/p-j-r/wot/actions/workflows/ci.yml/badge.svg)](https://github.com/p-j-r/wot/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

Wot replaces Git for daily development with zero colocated `.git` directory, zero staging ceremony, stable `k..z` change IDs, effortless stacked changes, instant reversible `undo`/`redo`, and native structural code search, architecture mapping, and blast-radius analysis.

Start offline in seconds on a single repository (`wot open --plain`), or connect to a central Erlang/OTP + Rust brain (`wotd` + `wot-engine`), optional Web Forge (`wot-web`), and sandboxed remote build nodes (`wot-node`) for team sync, live collision radar, inline reviews, and speculative landing trains.

---

## New to Wot? Read the Guides

Browse the searchable **[Wot Book](https://p-j-r.github.io/wot/)** online, or pick the guide matching what you need right now:

| Goal | Guide | Terminal Shortcut |
| :--- | :--- | :--- |
| **Learn Wot from scratch in 10 minutes** | **[Your First 10 Minutes with Wot](docs/getting-started.md)** | `wot guide --topic quickstart` |
| **Map Git habits & commands to Wot** | **[Coming from Git (Rosetta Stone)](docs/from-git.md)** | `wot guide --topic from-git` |
| **Solve everyday tasks ("How do I…?")** | **[Everyday Workflows & Recipes](docs/workflows.md)** | `wot guide --topic recipes` |
| **Keep a quick desk card nearby** | **[One-Page Cheat Sheet](docs/cheatsheet.md)** | `wot --help` |
| **Configure prompt, VSCodium, or Neovim** | **[Editor & Shell Integration](docs/ide.md)** | `wot prompt` |

---

## Why Wot?

- **Zero `.git` & zero mutating Git verbs:** Workspaces are marked by `.wot-ws/workspace.toml` and snapshot edits automatically into `@`—no `clone`, `add`, `checkout`, or `stash`. Honors `.gitignore`, `.wotignore` (including `!negation` overrides), `.git/info/exclude`, OS/editor scratch defaults, and `~/.gitconfig` identity fallback.
- **Stable `k..z` change IDs & stacked diffs:** Every change carries a random-first UUIDv7 ID rendered as a short, unambiguous `k..z` prefix (such as `kmqw`) that stays constant across `start`, `desc`, `split`, `fold`, `move`, and `submit --stack`, with consistent `-r`/`--rev` targeting.
- **Reversible operation journal & viewpoint-neutral conflicts:** `wot undo`, `wot redo` (with `--dry-run` and lazy coalesced snapshotting of unsaved edits), `wot history --restore <op_id>`, `wot checkpoint`, and `wot recover` restore local states cleanly without rewriting shared `main@N` history. Conflicts use explicit `your change:` / `base:` / `incoming:` labels.
- **Native codebase map, code graph & blast radius:** Built-in pure-Rust structural `LangSpec` scanner (Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C/C++, and Erlang — zero C/C++ FFI) plus canonical `.scip` protobuf ingestion (`wot symbols --ingest`), trigram search with live `@` overlay (`wot search`), hierarchical architecture overview (`wot inspect --map`), ACL-isolated 4-tier impact analysis and shortest paths fused with `wot_radar` collision warnings (`wot inspect --impact`), and affected check preview (`wot check --affected --dry-run`). `wot graph` stays dedicated strictly to your change-stack and `main@N` revision DAG.
- **Agent-native by design:** Built-in `wot schema` and `wot guide` self-discovery, global `--json` with `--fields` / `--raw-fields` projection, deterministic exit codes (`0..=5`), 3-part actionable errors ending with a single `Run:` command, narrowed `WOT_AGENT_TOKEN` delegation sessions (`wot token`) verified against the brain, and lock-free read-only `wot-git-shim` (via `.wot-ws/shim-state.json`, `WOT_*` env vars, and `$TMPDIR`/scratch passthrough for `vergen`, `shadow-rs`, `git-version`, and `go build`).
- **Central brain, speculative landing trains & optional Web Forge:** Central `wotd` (Erlang/OTP clustering via `ra` with only 3 Hex deps: `telemetry`, `tomerl`, `ra`) pairs with dual-plane `wot-engine` (`--read-sock` MVCC snapshot reads + chunked `> 1 MiB` write-plane sync), `wot_radar` collision warnings, Mode A/B speculative landing trains with cumulative culprit bisection, unified `#num` `issue`/`discuss` threads with CAS `attach`, and an optional isolated `wot-web` HTTP/2 + TLS 1.3 + SSE gateway supporting FIDO2 WebAuthn passkeys (`wot auth web`) and opt-in S3/R2 `AES-256-GCM` encrypted media (`wot kek`).
- **Remote build cluster, Git bridge & integrity:** `wot-node` + `wot-sandbox-exec` (macOS Seatbelt, Linux `bwrap` + Landlock + seccomp, Windows isolation) with CoW workspaces (APFS `clonefile`, Linux `FICLONE`, Windows ReFS block cloning), shared `sccache` + REAPI v2 caching, bidirectional Git SHA-1 (`sha1dc` collision-hardened) and Git SHA-256 bridge (`wot-git`), offline `GRVBNDL1` bundles (`--shallow`, `--base`, `--allow-unrelated`), `wot verify` (`git fsck` equivalent), and physical cryptographic purge (`wot admin purge`).
- **Cross-platform:** First-class support across Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`, including ReFS Dev Drive block cloning + NTFS fallback, named-pipe SID authentication, reserved-filename guards, and PowerShell installer/completions).

---

## Quick Install (Client Only — Zero Erlang/OTP Required)

The `wot` client binary bundles the CLI, terminal UI (`ratatui`), `--plain` local mode, and auto-started local daemon (`wot _daemon`) with **no runtime dependency** on Erlang/OTP, Node.js, `wotd`, `wot-engine`, `wot-git`, or `wot-node`.

### Option 1: Prebuilt `wot-client` Archive (`install.sh` / `install.ps1`)

```bash
# Linux / macOS:
curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh

# Or run from a local checkout or downloaded archive:
./install.sh
./install.sh --from-archive wot-client-*.tar.gz --prefix ~/.local
```

```powershell
# Windows (PowerShell):
irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex

# Or install from a downloaded .zip archive or custom prefix:
.\install.ps1 -FromArchive wot-client-*.zip -Prefix "$env:LOCALAPPDATA\wot"
```

Both installers verify the archive SHA-256 checksum and install `wot` (`wot.exe`), `wot-git-shim` (`wot-git-shim.exe`), shell completions (`bash`, `zsh`, `fish`, `powershell`), and roff manpages. See [`install.sh`](install.sh) and [`install.ps1`](install.ps1) for flags (`--version`/`-Version`, `--no-completions`/`-NoCompletions`, `--dry-run`/`-DryRun`).

### Option 2: Cargo, GitHub Releases & Homebrew

- **Cargo:** `cargo install --git https://github.com/p-j-r/wot wot_cli`
- **GitHub Releases:** Download prebuilt `wot-client`, `wot-server`, `wot-node`, `wot-web`, `wot-web-ui`, and VSCodium `.vsix` archives from [GitHub Releases](https://github.com/p-j-r/wot/releases).
- **Homebrew:** [`packaging/homebrew/wot.rb`](packaging/homebrew/wot.rb) provides the Homebrew formula for `wot-client` release tarballs on macOS and Linux.

### Option 3: Build Just the CLI from Source

Requires only a stable Rust toolchain (`rustc`/`cargo`); does not build `wot-engine`, `wot-git`, `wot-node`, `wot-sandbox-exec`, `wot-web`, or Erlang/OTP:

```bash
make install-cli                  # Installs wot, wot-git-shim, completions, and manpages to ~/.local
# Or binaries only via Cargo:
cargo install --path native/wot_cli
```

---

## 60-Second Quickstart

### Standalone Local Mode (`--plain`)

Start immediately on any project—no server setup required:

```bash
# 1. Create and enter a standalone local workspace
wot open --plain my-repo
cd my-repo

# 2. Check status (or run bare `wot` for full overview + stack graph)
wot st

# 3. Edit files — working-copy edits snapshot automatically into `@`
printf 'pub fn greet() -> &'\''static str { "hello wot" }\n' > lib.rs
wot desc -m "feat: add greeting helper"

# 4. Stack a second change on top of `@`
wot start -m "test: cover greeting helper"
printf '#[test] fn works() {}\n' > lib_test.rs

# 5. Inspect summary stats, diffs, and the stack graph
wot diff --stat
wot graph

# 6. Preview and perform reversible undo / redo
wot undo --dry-run
wot undo
wot redo
```

### Codebase Orientation & Impact Analysis

```bash
wot inspect --map                               # Architecture map (packages, owners, languages)
wot search "greet"                              # Trigram code search + live `@` overlay
wot symbols "greet" --prefix                    # Definition/reference symbols (`wot symbols --ingest` for SCIP)
wot inspect --impact -s greet -p lib.rs         # Transitive blast radius + `wot_radar` collision warnings
wot check --affected --dry-run                  # Preview affected packages and checks offline
```

### Connected Team Mode (`wotd`)

```bash
wot auth login                                  # Authenticate via Ed25519 / FIDO2 SSH key (or `wot auth web`)
wot open <repo> [--local-full | --sparse --paths <dir>]
wot sync                                        # Sync changes and `main@N` with the central brain
wot submit --stack                              # Submit `@` or an entire open ancestor stack to the landing train
```

---

## CLI Overview

`wot` organizes all 53 visible subcommands into seven categories (identical between `wot --help` and `wot -h`):

| Category | Subcommands |
| :--- | :--- |
| **Workspace & Editing** | `open`, `start`, `switch`, `st`, `diff`, `desc`, `resolve`, `undo`, `redo`, `recover`, `history`, `checkpoint` |
| **Stacks & Graph** | `graph` (`log`), `split`, `fold`, `move`, `drop`, `inspect`, `radar` |
| **Code Search & Symbols** | `search`, `symbols` |
| **Review, Checks & Landing** | `build`, `check`, `submit`, `review`, `comment`, `issue`, `discuss`, `attach`, `approve`, `handoff` |
| **Sync, Auth & Offline** | `auth`, `sync`, `bundle`, `token`, `export-name`, `pin`, `unpin` |
| **Admin / Owner Only** | `admin` (`machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`) |
| **Setup & Diagnostics** | `verify`, `watch`, `prompt`, `completions`, `manpages`, `schema`, `guide` |

---

## AI Agents & Machine-Readable Discovery

AI agents, editor plugins, and CI automation can query Wot's live contract without guessing flags or opening interactive prompts:

```bash
wot schema --json                  # Full CLI catalog, workspace discovery, exit codes & API topics
wot schema --api forge --json      # Protocol schemas (rpc, batch, events, errors, forge, media, auth)
wot guide --topic agent --json     # Agent workflow, safety invariants, and `--plain` / `--sparse` rules
wot guide --topic code --json      # Architecture map, search, symbol, and blast-radius guide
```

- Pass `--json` globally together with `--fields <MASK>` (or `--raw-fields`) to project minimal payloads while preserving pagination/coverage envelope fields (`truncated`, `truncation_reason`, `next_cursor`, `coverage`).
- Exit codes are deterministic across commands (`0` ok, `1` conflict/actionable error, `2` usage/CLI error, `3` auth/ACL/agent refusal, `4` CAS/stale revision mismatch, `5` network/brain unreachable).
- Delegated agent sessions (`WOT_AGENT_TOKEN`) are verified locally or live against the brain, restricted strictly to their grant envelope, and refused on human-owner/admin actions (`exit 3`).

See [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), [`docs/agent-guide.md`](docs/agent-guide.md), and [`llms.txt`](llms.txt) for full onboarding specs.

---

## Architecture & Component Separation

Each deployable piece is isolated so end users, agents, operators, and contributors only install or run what belongs to their role:

| Component | Binaries / Artifacts | Audience & Runtime Dependencies |
| :--- | :--- | :--- |
| **`wot-client`** | `wot`, `wot-git-shim`, completions, manpages | **Humans & AI agents.** Single self-contained Rust CLI + `ratatui` TUI + `wot _daemon`. Zero Erlang/OTP or Node.js. |
| **`wot-server`** | `wotd` (Erlang/OTP release), `wot-engine`, `wot-git` | **Brain operators.** Authoritative `fjall` + BLAKE3/Bao pack store, `ra` Raft sharded refs, ACLs, landing train, and `--read-sock` MVCC read plane. |
| **`wot-web` + `wot-web-ui`** *(optional)* | `wot-web`, signed `web/dist/` static bundle | **Web Forge operators.** Isolated Rust HTTP/2 + TLS 1.3 + SSE gateway (FIDO2 WebAuthn + opt-in S3/R2 `AES-256-GCM` media). |
| **`wot-node`** *(optional)* | `wot-node`, `wot-sandbox-exec` | **Build-cluster operators.** Sandboxed remote checks, CoW clone isolation, shared `sccache`, and REAPI v2 action cache. |
| **IDE Plugins** *(optional)* | `ide/vscodium-wot`, `ide/neovim-wot` | **Editor users.** Gutter hunks, inline blame, hunk revert, and `wot_radar` collision warnings over `scm.sock` / Windows named pipe. |

---

## Measured Performance Snapshot

All numbers below are from release-mode measurements recorded in [`DECISIONS.md`](DECISIONS.md) (hardware, OS, and Git-comparison tradeoffs are documented there and in [`test/perf/README.md`](test/perf/README.md)):

- **10 concurrent CoW workspaces** (500 files / 10 MiB, macOS APFS): **`659.49 ms`** wall time and **`20.01 MiB`** APFS physical disk — **1.91x faster** and **10.0x less physical disk** than 10 `git clone`s (`1260.73 ms` / `200.85 MiB`), and **1.32x faster** and **6.0x less physical disk** than `git worktree` (`870.70 ms` / `120.34 MiB`).
- **`wot prompt` (`100K` files, `--release`):** **`0.037 ms`** direct binary read `p99` (`4.11 ms` warm subprocess `p99`, within the `<= 5 ms` interactive prompt budget).
- **Workspace status scan (`100K` files, 10-core macOS APFS):** **`~158 ms`** clean / **`~261 ms`** single-edit full verification via thresholded parallel scan and incremental tree snapshots (`6.26 ms` `p99` under `notify`-narrowed dirty hints).
- **Native code search & blast radius (`1,500` files / `30` packages, `--release`, `p50`):** `wot search` **`65.86 ms`**, `wot inspect --map --detail brief` **`75.31 ms`**, `wot symbols --prefix` **`80.95 ms`**, `wot inspect --impact --depth 3` **`105.98 ms`**.

---

## Testing & Verification

Wot includes Rust unit/integration/property suites, Erlang Common Test + PropEr + Dialyzer checks, a `prove`-driven TAP shell suite modeled after Git's `t/` suite, upstream Git round-trip corpus tests, and scaled performance benchmarks:

```bash
make test-rust         # Run the 17-crate Rust workspace tests (--release)
make test-erlang       # Compile and run Erlang/OTP Common Test suites
make test-t            # Run TAP shell suites (test/t/t[0-9]*.sh)
make test-git-compat   # Run upstream Git import/export/verify round-trip corpus
make lint              # cargo clippy (-D warnings) + rebar3 dialyzer
make perf-quick        # Run quick performance comparison smoke suite
make test-web          # Optional: run wot_web security tests + web/ unit tests
```

See [`test/t/GIT_COVERAGE.md`](test/t/GIT_COVERAGE.md), [`test/git-compat/README.md`](test/git-compat/README.md), [`test/perf/README.md`](test/perf/README.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

---

## Documentation & License

Browse the full documentation site at **[https://p-j-r.github.io/wot/](https://p-j-r.github.io/wot/)**:

| Audience | What You Need | Guides & References |
| :--- | :--- | :--- |
| **Newcomers** | Core mental model, 5-minute walkthrough, Git → Wot translation, everyday recipes & cheat sheet | [**Getting Started**](docs/getting-started.md), [**Coming from Git**](docs/from-git.md), [**Workflows**](docs/workflows.md), [**Cheat Sheet**](docs/cheatsheet.md) |
| **Human Developers** | Full CLI, `workstation.toml`, revsets, `your change:` / `base:` / `incoming:` conflicts, offline bundles, `wot-git-shim` | [`docs/user-guide.md`](docs/user-guide.md) |
| **IDE & Shell Users** | Shell prompt (`wot prompt`), completions, VSCodium/VS Code & Neovim gutter hunks, inline blame, and collision radar | [`docs/ide.md`](docs/ide.md), [`ide/vscodium-wot/README.md`](ide/vscodium-wot/README.md), [`ide/neovim-wot/README.md`](ide/neovim-wot/README.md) |
| **AI Agents & Automation** | `wot schema`, `wot guide`, `--json` / `--fields`, exit codes `0..=5`, `WOT_AGENT_TOKEN`, grant/event bridge | [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), [`docs/agent-guide.md`](docs/agent-guide.md), [`llms.txt`](llms.txt) |
| **Server, Web & Build Admins** | Deploying `wot-server` (`wotd` + `wot-engine` + `wot-git`), `wot-web`, and pairing `wot-node` + `wot-sandbox-exec` | [`docs/operator-guide.md`](docs/operator-guide.md), [`WOT_WEB_FORGE_SPEC.md`](WOT_WEB_FORGE_SPEC.md) |
| **Contributors** | 17-crate Rust + Erlang/OTP monorepo structure, `Makefile` targets, design decisions, and separation boundaries | [`CONTRIBUTING.md`](CONTRIBUTING.md), [`DECISIONS.md`](DECISIONS.md), [`FEATURES.md`](FEATURES.md) |

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE), at your option.
