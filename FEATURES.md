# Wot Separation, Demarcation & Exposure Plan

This document tracks the boundary between **end users** (humans), **AI agents**, **operators** (central brain and build-cluster admins), and **contributors/developers** building Wot from source, along with the packaging, CLI, documentation, and agent-onboarding features implemented to keep that boundary clean.

---

## 1. Audience & Runtime Matrix

| Audience | What They Need at Runtime | Build / Repo Dependencies |
| :--- | :--- | :--- |
| **End user (human)** | `wot` binary (CLI, `ratatui` TUI, `--plain` local mode, auto-started `wot _daemon`), optional `wot-git-shim`, optional IDE plugin (`ide/vscodium-wot` or `ide/neovim-wot`) | Zero dependency on Erlang/OTP, `wotd`, `wot-engine`, `wot-git`, or `wot-node` |
| **AI agent** | `wot` binary (`--json`, `wot schema [--api TOPIC]`, `wot guide`, `--fields`, exit codes `0..=5`, 3-part errors), `wot-git-shim` (blocks mutating `git` commands in sandboxes) | Zero dependency on Erlang/OTP, Node, or S3 crates; uses `wot_grant` / `wot_events` on brain-managed agent sessions |
| **Brain / server operator** | `wotd` Erlang/OTP release + `wot-engine` (`--read-sock`) + `wot-git` + `config/wotd.toml`, `config/acls.toml`, `config/sys.config` | Runs central brain services (`:9443` TLS / Unix socket API) at 3 Hex deps (`telemetry`, `tomerl`, `ra`) — zero HTTP/Node/S3 deps |
| **Web Forge operator *(optional)*** | Standalone `wot-web` Rust HTTP/2 + TLS 1.3 + SSE gateway + `wot-web-ui` signed static bundle + `config/wot-web.toml` | Isolates untrusted browser traffic, WebAuthn FIDO2 passkeys, and optional S3/R2 AEAD streams from `wotd`/`wot-engine`; no Node needed in production |
| **Build-cluster operator** | `wot-node` + `wot-sandbox-exec` + `config/node.toml` | Runs remote sandboxed builds, CoW/cache mounts, and `sccache` proxy |
| **Contributor / developer** | Full Rust workspace (`native/Cargo.toml`), Erlang/OTP 27+ + `rebar3` (`rebar.config`), Node 22+ (only for `web/` UI targets), `Makefile`, `test/` | Full toolchain to compile, lint, and test all binaries, `wotd`, and optional `web/` UI |

---

## 2. Separation Status

### Cleanly Separated Architecture & Binaries
- **Self-contained client binary:** `wot` (built from `native/wot_cli/Cargo.toml`) bundles the CLI, TUI, `--plain` mode, and `wot _daemon` IPC server without invoking `wotd`, `wot-engine`, `wot-git`, `wot-node`, or `wot-sandbox-exec` at runtime (`native/wot_cli/src/main.rs`, `native/wot_cli/src/daemon_client.rs`).
- **Hidden internal plumbing:** `wot _daemon` is hidden from `wot --help` via `#[command(name = "_daemon", hide = true)]` in `native/wot_cli/src/commands.rs`.
- **Read-only build-script compatibility:** `wot-git-shim` (`native/wot_cli/src/git_shim_main.rs`) answers read-only `git` queries inside Wot workspaces and blocks mutating `git` commands with plain-English `wot` alternatives.
- **Structured agent/script primitives:** `wot` supports `--json`, `wot schema`, `wot guide`, deterministic exit codes (`0..=5`), 3-part plain-English error messages ending with the next command to run (`native/wot_cli/src/lib.rs`), and server-side grant/event modules (`apps/wot_cli_bridge/src/wot_grant.erl`, `apps/wot_cli_bridge/src/wot_events.erl`).

---

## 3. Implemented Demarcation & Exposure Features

### Feature 1: Release & Install Separation
Split distribution so users, server operators, and build-node operators only download or compile what they run.

- [x] **Split release workflow (`.github/workflows/release.yml`):** Publishes separate versioned platform archives on tag/dispatch:
  - `wot-client-<version>-<target>`: `wot`, `wot-git-shim`, pre-generated shell completions (`wot completions`), roff manpages (`wot manpages`), `config/workstation.toml.example`, `README.md`, `AGENTS.md`, `SKILL.md` (Rust CLI only — no Erlang or `protoc`).
  - `wot-server-<version>-<target>`: portable `wotd` Erlang/OTP release (`rebar3 as prod release`) + `wot-engine` + `wot-git` + server configs (`config/wotd.toml`, `config/acls.toml`, `config/sys.config`) + `docs/operator-guide.md`.
  - `wot-node-<version>-<target>`: `wot-node` + `wot-sandbox-exec` + `config/node.toml` + `docs/operator-guide.md`.
  - `wot-web-<version>-<target>` *(optional)*: standalone `wot-web` gateway binary + `config/wot-web.toml` + `docs/operator-guide.md` (no Node or Erlang dependencies).
  - `wot-web-ui-<version>.tar.gz` *(optional, platform-independent)*: built static `web/dist/` bundle, Ed25519/BLAKE3 signed `static_manifest.json`, `media-sw.js` direct-decrypt Service Worker, and `wot-api.schema.json` built in one Linux Node 22 CI job.
  - `vscodium-wot-<version>.vsix`: packaged VSCodium extension from `ide/vscodium-wot/` (`package.json`, `.vscodeignore`).
- [x] **Self-contained server release option:** Added `{prod, [{relx, [{mode, prod}, {dev_mode, false}, {include_erts, true}, {include_src, false}]}]}` in `rebar.config` (tested with `rebar3 as prod release`) while keeping fast dev/CI `{include_erts, false}` default.
- [x] **User installer & Homebrew (`install.sh`, `packaging/homebrew/wot.rb`):** Downloads only `wot-client` archives, verifies SHA-256 checksums, installs `wot` and `wot-git-shim`, shell completions, and manpages (with `--from-archive` offline support) without cloning the repo or installing Rust/Erlang.
- [x] **Source-build CLI, server & optional Web targets (`Makefile`):** Added `build-cli`, `install-cli`, `release-server`, plus optional `build-web`, `test-web`, and `gen-schema` targets separated cleanly in `make help`.

### Feature 2: Categorized CLI Help & Admin Demarcation
Make `wot --help` immediately legible for first-time humans and non-admin agents while preserving Wot's strict HCI constraints (zero Git mutating verbs like `clone`/`add`/`checkout`/`stash`, viewpoint-neutral `your change:` / `base:` / `incoming:` conflict origin labels, zero `.git` colocation).

- [x] **Grouped CLI help layout (`native/wot_cli/src/schema.rs`, `commands.rs`, `main.rs`):** Organizes all 53 visible subcommands under seven clear categories via `build_grouped_help_template()` while preserving byte-for-byte identity between `wot --help` and `wot -h` and full `clap_complete` / `clap_mangen` support:
  - *Workspace & Editing:* `open`, `start`, `switch`, `st`, `diff`, `desc`, `resolve`, `undo`, `redo`, `recover`, `history`, `checkpoint`
  - *Stacks & Graph:* `graph` (`log`), `split`, `fold`, `move`, `drop`, `inspect` (`--map`, `--impact`), `radar` — `"Stacks & Graph"` and `wot graph` stay strictly reserved for the change-stack and `main@N` revision DAG, while repository architecture and blast-radius queries fold into `wot inspect --map` and `wot inspect --impact`
  - *Code Search & Symbols:* `search`, `symbols` (`--prefix`, `--ingest`)
  - *Review, Checks & Landing:* `build`, `check` (including `--affected --dry-run`), `submit`, `review`, `comment`, `issue`, `discuss`, `attach`, `approve`, `handoff`
  - *Sync, Auth & Offline:* `auth` (`login`, `web`, `status`, `logout`), `sync`, `bundle`, `token`, `export-name`, `pin`, `unpin`
  - *Admin / Owner Only:* `admin`, `machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`
  - *Setup & Diagnostics:* `verify`, `watch`, `prompt`, `completions`, `manpages`, `schema`, `guide`
- [x] **Canonical `wot admin` namespace (`commands.rs`):** Added `wot admin <machine|user|purge|kek|flaky|release|git>` backed by shared dispatch handlers while preserving top-level aliases (`wot machine`, `wot user`, `wot purge`, `wot kek`, `wot flaky`, `wot release`, `wot git`) for backwards compatibility and enforcing `WOT_AGENT_TOKEN` `exit 3` refusal uniformly (with `init`/`rotate` also runnable locally offline).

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
  - Replaced node config paths in [`config/node.toml`](config/node.toml) and `native/wot_node/src/main.rs` with `/etc/wot-node`, `/var/lib/wot-node`, `/var/cache/wot-node`, and `/var/run/wot-node` (`native/wot_node/src/lib.rs`).

### Feature 4: First-Class AI Agent Onboarding & Machine-Readable Discovery
Give coding agents (CLI agents and delegated agent sessions) an unambiguous machine- and prompt-readable contract so they never guess commands, hit admin walls, or fall back to raw `git`.

- [x] **`AGENTS.md`, `SKILL.md`, and `llms.txt`:** Added root AI agent contract, `wot-vcs` skill playbook, and LLM doc index specifying the non-interactive `--json` agent loop, `--plain` vs. brain workspaces, `wot-git-shim` rules, exit codes (`0..=5`), 3-part errors (`reason`, context, `Run:`), and safe vs. admin/owner command boundaries.
- [x] **Built-in `wot schema` & `wot guide` discovery (`native/wot_cli/src/schema.rs`):** Added first-class synchronous commands (`wot schema [--category ...] [--audience ...] [--api [TOPIC]]`, global `--fields <MASK>` with `--raw-fields`, and `wot guide [--topic all|quickstart|agent|code|conflicts|stacks|admin] [--json]`) summarizing safe vs. restricted commands, HTTP/RPC/batch/SSE schemas, exit codes, HCI invariants, and live detected workspace mode + `WOT_AGENT_TOKEN` state without requiring daemon/brain startup.

### Feature 5: Optional Web Forge & Hardened Gateway (`wot-web` + `wot-web-ui`)
- [x] **Dual-plane `wot-engine --read-sock` & isolated `wot-web`:** Serves concurrent snapshot reads and backpressured chunk streaming without blocking `wot_port` commits, while running HTTP/2 + TLS 1.3 (0-RTT disabled) + SSE inside a separate OS process outside `wotd`'s `ra` consensus & ETS auth tables.
- [x] **Unified Forge Threads & CAS Attachments:** Monotonic repo `#num` `issue` and `discuss` threads with CAS Markdown bodies, `Resolves`/`References` change links that auto-close on `land`, and FastCDC/inline CAS attachments (`<= 2 MiB` inline / `> 2 MiB` chunked) with ACL + `Purged` (`410 Gone`) enforcement across web and CLI (`wot issue`, `wot discuss`, `wot attach`, `--attach`).
- [x] **Day-1 Browser Login & WebAuthn Passkeys:** `wot auth web` mints 60s single-use login codes exchangeable for `__Host-` HTTPOnly cookies; pure-Rust FIDO2 WebAuthn (`ES256`/`EdDSA`/`RS256`) supports `BE=0` hardware passkeys, monotonic `signCount`, and JIT `action_digest` step-up (`requires_human_stepup`).
- [x] **Scale Planner & Optional S3/R2 Encrypted Media:** Lazy `wot_derived::ancestry` revset range planning, sharded SCIP (`v0.3.0` fallback), bounded `blame_range` slicing, and opt-in S3/R2 64 KiB STREAM `AES-256-GCM` encryption with `0600` external KEKs (`wot kek`), `media-sw.js` 206 range decryption, active purge stream cancellation, orphan reaping, and strict SSRF controls (`[web.media.s3].enabled = false` by default).

### Feature 6: Native Codebase Architecture Map, Structural Code Graph & Blast-Radius Analysis
- [x] **Zero-C table-driven `LangSpec` scanner & canonical `.scip` ingestion (`native/wot_derived/src/lang_scan.rs`, `scip.rs`):** Replaces naive lexing with a 100% pure-Rust brace/indent structural scanner (zero C/C++ FFI dependencies; covers Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C/C++, and Erlang under `1 MiB` / `50 ms` per-blob caps with WIP conflict tolerance) paired with canonical `.scip` protobuf decoding (`Occurrence.enclosing_range = 7` plus typed range tags `8..=11`, `SymbolInformation.relationships = 4`, `documentation = 3` byte-length only) and `wot symbols --ingest <PATH.scip> [-r REVSET]`.
- [x] **Repo-scoped `DERIVED_KIND_CODE_GRAPH = 8` storage, zero-plaintext `fjall`, & cryptographic purge (`wot_derived`, `wot_engine`, `wot_workstation`):** Centralizes `KvPartition::Derived` kinds (`DERIVED_KIND_CHECK_RUNS = 7`, `DERIVED_KIND_CODE_GRAPH = 8` subkeys `0x01..0x07`) storing pathless, plaintext-free `BlobFragment`s (`0x01`), periodic `main@C` checkpoints (`0x02` `FileGraphBucket`, `0x03` `RefTokenBucket`) + `0x04` `GraphLandingDelta` chains, fused `0x05` `PkgOwnersSnapshot` + `DirLanguageCensus` (surfacing non-manifest directories alongside packages), `0x06` `source_blob_id`-gated `ScipExtShard`s, and `0x07` `GraphMeta` watermarks—hydrating snippets lazily from CAS packs and scrubbing purged data completely in `EngineDispatcher::purge_blob` and `WorkstationDaemon::apply_purge_tombs` (`kind = 3, 6, 8`).
- [x] **ACL-isolated 4-tier confidence funnel, zero-write read plane & workspace degradation matrix (`wot_vcs`, `wot_api`, `wot_cli`, `wot_workstation`):** Enforces pre-counting ACL + delegation-grant path filtering (zero existence, intermediate reachability, or degree leakage across denied paths), package-cone pre-pruning with a 4-tier confidence funnel (`scip_exact`, `ast_scoped`, `same_pkg` `<= 4`, `ambiguous` suppressed at `depth >= 2`), hub dampening (`> 256` degree), bidirectional `--from`/`--to` shortest paths (`depth <= 6`), strict `read_only` `ReadOnlyOverlay` + bounded `--read-sock` worker pool + Erlang pooled `read_sock_path` routing + `maybe_derive_fence` `main@tip` resolution, live `wot_radar` collision fusion on `wot inspect --impact`, `--fields` envelope preservation (`--raw-fields` opt-out, exit `2` on unknown field keys), and explicit degradation across `--plain`, `--local-full`, and `--sparse` (`--local-sparse` required offline for `"coverage": "partial_sparse"`).
