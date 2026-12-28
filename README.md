# Wot

**Local-first, content-addressed version control built for humans and AI agents.**

[![CI](https://github.com/p-j-r/wot/actions/workflows/ci.yml/badge.svg)](https://github.com/p-j-r/wot/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

Wot replaces Git for daily development with zero colocated `.git` directory, zero staging ceremony, stable `k..z` change IDs, effortless stacked changes, instant reversible `undo`/`redo`, and native structural code search, architecture mapping, line blame, and blast-radius analysis.

Start offline in seconds on a single repository (`wot open --plain`), or connect to a central Erlang/OTP + Rust brain (`wotd` + `wot-engine`), optional Web Forge (`wot-web`), and sandboxed remote build nodes (`wot-node`) for team sync, live collision radar, inline reviews, and speculative landing trains.

---

## Documentation & Guides

Browse the searchable **[Wot Book](https://p-j-r.github.io/wot/)** online, or jump directly to the guide for your role:

| Audience / Goal | Guide | Terminal Shortcut |
| :--- | :--- | :--- |
| **Learn Wot from scratch in 10 minutes** | **[Your First 10 Minutes with Wot](docs/getting-started.md)** | `wot guide --topic quickstart` |
| **Map Git habits & migrate a Git repo** | **[Coming from Git (Rosetta Stone)](docs/from-git.md)** | `wot guide --topic from-git` |
| **Solve everyday tasks ("How do I…?")** | **[Everyday Workflows & Recipes](docs/workflows.md)** | `wot guide --topic recipes` |
| **Keep a 1-page command & keybinding card** | **[One-Page Cheat Sheet](docs/cheatsheet.md)** | `wot --help` |
| **Full CLI, `workstation.toml` & `wot-git-shim`** | **[Complete User Reference](docs/user-guide.md)** | `wot guide` |
| **Shell prompt, completions, VSCodium & Neovim** | **[Editor & Shell Integration](docs/ide.md)** | `wot prompt` |
| **AI agents & CI automation** | **[Agent Guide](docs/agent-guide.md)**, [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), [`llms.txt`](llms.txt) | `wot schema --json` |
| **Deploy `wot-server`, `wot-web` & `wot-node`** | **[Server & Operator Guide](docs/operator-guide.md)**, [`WOT_WEB_FORGE_SPEC.md`](WOT_WEB_FORGE_SPEC.md) | `wot guide --topic admin` |
| **Monorepo architecture & contributing** | [`CONTRIBUTING.md`](CONTRIBUTING.md), [`DECISIONS.md`](DECISIONS.md), [`FEATURES.md`](FEATURES.md) | `make --help` |

---

## Why Wot?

- **Zero `.git` & zero mutating Git verbs:** Workspaces are marked by `.wot-ws/workspace.toml` and snapshot edits automatically into `@`—no `clone`, `add`, `checkout`, or `stash`. Honors `.gitignore`, `.wotignore` (including `!negation` overrides), `.git/info/exclude`, OS/editor scratch defaults, and `~/.gitconfig` identity fallback.
- **Stable `k..z` change IDs & stacked diffs:** Every change carries a random-first UUIDv7 ID rendered as a short, unambiguous `k..z` prefix (such as `kmqw`) that stays constant across `start`, `desc`, `split`, `fold`, `move`, and `submit --stack`, with consistent `-r`/`--rev` targeting.
- **Reversible operation journal & viewpoint-neutral conflicts:** `wot revert`, `wot undo`, `wot redo`, `wot history --restore <op_id>` (all supporting `--dry-run` on history/stack previews), `wot checkpoint`, and `wot recover` restore local states cleanly without rewriting shared `main@N` history. Conflicts use explicit `your change:` / `base:` / `incoming:` labels.
- **Native codebase map, blame, code graph & blast radius:** Built-in pure-Rust structural `LangSpec` scanner (Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C/C++, and Erlang — zero C/C++ FFI) plus canonical `.scip` protobuf ingestion (`wot symbols ingest`), trigram search with live `@` overlay (`wot search`), line attribution (`wot blame`), hierarchical architecture overview (`wot inspect map`), ACL-isolated 4-tier impact analysis fused with `wot_radar` collision warnings (`wot inspect impact`), and affected check preview (`wot check --affected --dry-run`). `wot graph` stays dedicated strictly to your change-stack and `main@N` revision DAG.
- **Agent-native by design:** Built-in `wot schema` and `wot guide` self-discovery, global `--json` with `--fields` / `--raw-fields` projection, deterministic exit codes (`0..=5`), 3-part actionable errors ending with a single `Run:` command, narrowed `WOT_AGENT_TOKEN` delegation sessions (`wot token`) verified against the brain, and lock-free read-only `wot-git-shim` (via `.wot-ws/shim-state.json`, `WOT_*` env vars, and `$TMPDIR` / `[workspace].scratch_paths` passthrough for `vergen`, `shadow-rs`, `git-version`, and `go build`).
- **Central brain, speculative landing trains & optional Web Forge:** Central `wotd` (Erlang/OTP clustering via `ra` with only 3 Hex deps: `telemetry`, `tomerl`, `ra`) pairs with dual-plane `wot-engine` (`--read-sock` MVCC snapshot reads + chunked `> 1 MiB` write-plane sync and embedded `wot_git`), `wot_radar` collision warnings, Mode A/B speculative landing trains with cumulative culprit bisection, unified `#num` `issue`/`discuss` threads with CAS `attach`, and an optional isolated `wot-web` HTTP/2 + TLS 1.3 + SSE gateway supporting FIDO2 WebAuthn passkeys (`wot auth web`) and opt-in S3/R2 `AES-256-GCM` encrypted media (`wot admin kek`).
- **Remote build cluster, Git bridge & integrity:** `wot-node` + `wot-sandbox-exec` (macOS Seatbelt, Linux `bwrap` + Landlock + seccomp, Windows isolation) with CoW workspaces (APFS `clonefile`, Linux `FICLONE`, Windows ReFS block cloning), local `sccache` proxy, optional embeddable REAPI v2 conformance library (`wot_reapi`), bidirectional Git SHA-1 (`sha1dc` collision-hardened) and Git SHA-256 bridge (`wot-git` / `wot admin git`), offline `GRVBNDL1` bundles (`--shallow`, `--base`, `--allow-unrelated`), `wot verify` (`git fsck` equivalent), and physical cryptographic purge (`wot admin purge`).
- **Cross-platform:** First-class support across Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`, including ReFS Dev Drive block cloning + NTFS fallback, named-pipe SID authentication, reserved-filename guards, and atomic PowerShell installer/completions).

---

## Quick Install (Client Only — Zero Erlang/OTP Required)

The `wot` client binary bundles the CLI, terminal UI (`ratatui`), `--plain` local mode, and auto-started local daemon (`wot _daemon`) with **no runtime dependency** on Erlang/OTP, Node.js, `wotd`, `wot-engine`, `wot-git`, or `wot-node`.

### Option 1: Prebuilt `wot-client` Archive (`install.sh` / `install.ps1`)

```bash
# Linux / macOS (default prefix: ~/.local):
curl -fsSL https://raw.githubusercontent.com/p-j-r/wot/main/install.sh | sh
```

```powershell
# Windows PowerShell (default prefix: %LOCALAPPDATA%\wot):
irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex
```

Both scripts verify the archive SHA-256 checksum and atomically install the client binaries and sample workstation configuration:
- **Linux / macOS ([`install.sh`](install.sh)):** Installs `wot` and `wot-git-shim` to `<prefix>/bin`, `bash`/`zsh`/`fish` completions under `<prefix>/share/...` (plus `<prefix>/share/wot/completions/wot.ps1` and `<prefix>/share/wot/workstation.toml.example`), and roff manpages to `<prefix>/share/man/man1`.
- **Windows ([`install.ps1`](install.ps1)):** Installs `wot.exe` and `wot-git-shim.exe` to `<Prefix>\bin` (added to User `PATH` unless `-NoPath` is passed), PowerShell completions to `<Prefix>\completions\wot.ps1`, `<Prefix>\config\workstation.toml.example`, and manpages to `<Prefix>\share\man\man1` when bundled in the archive.

See [Complete User Reference — Installation](docs/user-guide.md#1-installation-client-only) for offline `--from-archive` / `-FromArchive`, `--dry-run` / `-DryRun`, Cargo (`cargo install --git https://github.com/p-j-r/wot wot_cli`), `make install-cli`, [GitHub Releases](https://github.com/p-j-r/wot/releases), and the Homebrew formula source in [`packaging/homebrew/wot.rb`](packaging/homebrew/wot.rb).

---

## 30-Second Taste

```bash
wot open --plain my-repo && cd my-repo                     # Standalone workspace (no .git, no server)
printf 'pub fn greet() -> &'\''static str { "hi" }\n' > lib.rs
wot desc -m "feat: add greeting helper"                    # Edits snapshot into @ automatically
wot start -m "test: cover greeting helper"                 # Stack a child change on top of @
wot graph                                                  # View @ stack above main@1 (genesis)
wot inspect map                                            # Package/directory architecture overview
wot inspect impact -s greet -p lib.rs                      # Call-graph blast radius + radar overlap
wot undo --dry-run && wot undo                             # Preview and rewind any workspace operation
```

Follow the full annotated walkthrough in **[Your First 10 Minutes with Wot](docs/getting-started.md)**, or jump to **[Everyday Workflows & Recipes](docs/workflows.md)** for splitting changes, conflict resolution, and brain-connected team landing (`wot auth login`, `wot sync`, `wot submit --stack`).

---

## CLI Overview

`wot` organizes all 48 visible subcommands into seven categories (legacy top-level admin verbs remain accepted as hidden aliases for `wot admin <subcommand>`):

| Category | Subcommands |
| :--- | :--- |
| **Workspace & Editing** | `open`, `start`, `switch`, `st`, `diff`, `desc`, `resolve`, `undo`, `redo`, `recover`, `history`, `revert`, `checkpoint` |
| **Stacks & Graph** | `graph` (`log`), `split`, `fold`, `move`, `drop`, `radar` |
| **Code Search & Symbols** | `inspect` (`ws`, `map`, `impact`), `blame`, `search`, `symbols` (`ingest`) |
| **Review, Checks & Landing** | `build`, `check`, `submit`, `review`, `comment`, `issue`, `discuss`, `attach`, `approve`, `handoff` |
| **Sync, Auth & Offline** | `auth`, `sync`, `bundle`, `token`, `export-name`, `pin`, `unpin` |
| **Admin / Owner Only** | `admin` (`machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`) |
| **Setup & Diagnostics** | `verify`, `watch`, `prompt`, `completions`, `manpages`, `schema`, `guide` |

---

## AI Agents & Machine-Readable Discovery

AI agents, editor plugins, and CI automation query Wot's live contract directly:

```bash
wot schema --json                  # Full CLI catalog, workspace discovery, exit codes & API topics
wot schema --api forge --json      # Protocol schemas (rpc, batch, events, errors, forge, media, auth)
wot guide --topic agent --json     # Agent workflow, safety invariants, and `--plain` / `--sparse` rules
wot guide --topic code --json      # Architecture map, search, symbol, blame, and blast-radius guide
```

- Pass `--json` globally together with `--fields <MASK>` (or `--raw-fields`) to project minimal payloads while preserving pagination/coverage envelope fields (`truncated`, `truncation_reason`, `next_cursor`, `coverage`).
- Exit codes are deterministic across commands:
  - `0` — success (including empty `wot search` results)
  - `1` — domain or state error (conflict, CAS/stale revision mismatch, failed check or verification)
  - `2` — CLI syntax/usage error, banned mutating Git verb, or unknown `--fields` key
  - `3` — authentication, ACL, or `WOT_AGENT_TOKEN` permission refusal
  - `4` — budget/quota or disk space exceeded (`ENOSPC` / `EIO` / fail-closed audit error)
  - `5` — timeout or transport/network error (brain unreachable, frame too large)
- Delegated agent sessions (`WOT_AGENT_TOKEN`) are verified locally or live against the brain, restricted strictly to their grant envelope, and refused on human-owner/admin actions (`exit 3`).

See [`docs/agent-guide.md`](docs/agent-guide.md), [`AGENTS.md`](AGENTS.md), [`SKILL.md`](SKILL.md), and [`llms.txt`](llms.txt) for full automation specs.

---

## Architecture & Component Separation

Each deployable tier is isolated so end users, agents, operators, and contributors only install or run what belongs to their role:

| Component | Binaries / Artifacts | Audience & Runtime Dependencies |
| :--- | :--- | :--- |
| **`wot-client`** | `wot`, `wot-git-shim`, completions, manpages | **Humans & AI agents.** Single self-contained Rust CLI + `ratatui` TUI + `wot _daemon`. Zero Erlang/OTP or Node.js. |
| **`wot-server`** | `wotd` (Erlang/OTP release), `wot-engine`, `wot-git` | **Brain operators.** Authoritative `fjall` + BLAKE3/Bao pack store, `ra` Raft sharded refs, ACLs, landing train, embedded `wot_git`, and `--read-sock` MVCC read plane. |
| **`wot-web` + `wot-web-ui`** *(optional)* | `wot-web`, signed `web/dist/` static bundle | **Web Forge operators.** Isolated Rust HTTP/2 + TLS 1.3 + SSE gateway (FIDO2 WebAuthn + opt-in S3/R2 `AES-256-GCM` media). |
| **`wot-node`** *(optional)* | `wot-node`, `wot-sandbox-exec` | **Build-cluster operators.** Sandboxed remote checks, CoW clone isolation, and local `sccache` proxy (`wot_reapi` in `native/wot_reapi` is an optional embeddable REAPI v2 conformance library crate, not a separate daemon binary). |
| **IDE Plugins** *(optional)* | `ide/vscodium-wot`, `ide/neovim-wot` | **Editor users.** Gutter diffs, inline blame, dirty-buffer-safe hunk revert, `@` description editing, and `wot_radar` collision warnings over `scm.sock` / Windows named pipe. |

---

## Measured Performance Snapshot

Release-mode measurements recorded in [`DECISIONS.md`](DECISIONS.md) (hardware, OS, and methodology details in [`test/perf/README.md`](test/perf/README.md)):

- **10 concurrent CoW workspaces** (500 files / 10 MiB, macOS APFS): **`659.49 ms`** wall time and **`20.01 MiB`** APFS physical disk — **1.91x faster** and **10.0x less physical disk** than 10 `git clone`s (`1260.73 ms` / `200.85 MiB`), and **1.32x faster** and **6.0x less physical disk** than `git worktree` (`870.70 ms` / `120.34 MiB`).
- **`wot prompt` (`100K` files, `--release`):** **`0.037 ms`** direct binary read `p99` (`4.11 ms` warm subprocess `p99`, within the `<= 5 ms` interactive prompt budget).
- **Workspace status scan (`100K` files, 10-core macOS APFS):** **`~158 ms`** clean / **`~261 ms`** single-edit full verification via thresholded parallel scan and incremental tree snapshots (`6.26 ms` `p99` under `notify`-narrowed dirty hints).
- **Native code search & blast radius (`1,500` files / `30` packages, `--release`, `p50`):** `wot search` **`65.86 ms`**, `wot inspect map --detail brief` **`75.31 ms`**, `wot symbols --prefix` **`80.95 ms`**, `wot inspect impact --depth 3` **`105.98 ms`**.

---

## Testing & Verification

```bash
make test-rust         # Run the 17-crate Rust workspace tests (--release)
make test-erlang       # Compile and run Erlang/OTP Common Test suites
make test-t            # Run TAP shell suites (test/t/t[0-9]*.sh)
make test-git-compat   # Run upstream Git import/export/verify round-trip corpus
make lint              # cargo clippy (-D warnings) + rebar3 dialyzer
make perf-quick        # Run quick performance comparison smoke suite
make test-web          # Optional: run wot_web security tests + web/ unit tests
```

See [`test/t/GIT_COVERAGE.md`](test/t/GIT_COVERAGE.md), [`test/git-compat/README.md`](test/git-compat/README.md), [`test/perf/README.md`](test/perf/README.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md) for contributor details.

---

## License

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE), at your option.
