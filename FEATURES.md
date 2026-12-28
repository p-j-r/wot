# Wot Separation, Demarcation & Exposure Plan

This document tracks the boundary between **end users** (humans), **AI agents**, **operators** (central brain, optional Web Forge, and build-cluster admins), and **contributors/developers** building Wot from source, along with the packaging, CLI, documentation, and agent-onboarding features implemented to keep that boundary clean.

---

## 1. Audience & Runtime Matrix

| Audience | What They Need at Runtime | Build / Repo Dependencies |
| :--- | :--- | :--- |
| **End user (human)** | `wot` binary (CLI, `ratatui` TUI, `--plain` local mode, auto-started `wot _daemon`), optional `wot-git-shim`, optional IDE plugin (`ide/vscodium-wot` or `ide/neovim-wot`) | Zero dependency on Erlang/OTP, `wotd`, `wot-engine`, `wot-git`, Node, or `wot-node` |
| **AI agent** | `wot` binary (`--json`, `wot schema [--api TOPIC]`, `wot guide`, `--fields`, exit codes `0..=5`, 3-part errors), `wot-git-shim` (blocks mutating `git` commands in sandboxes) | Zero dependency on Erlang/OTP, Node, or S3 crates; uses `wot_grant` / `wot_events` on brain-managed agent sessions |
| **Brain / server operator** | `wotd` Erlang/OTP release + `wot-engine` (embeds `wot_git` in-process and serves `--read-sock`) + standalone offline `wot-git` CLI + `config/wotd.toml`, `config/acls.toml`, `config/sys.config` | Runs central brain services (`:9443` TLS / Unix socket API) at 3 Hex deps (`telemetry`, `tomerl`, `ra`) — zero HTTP/Node/S3 deps |
| **Web Forge operator *(optional)*** | Standalone `wot-web` Rust HTTP/2 + TLS 1.3 + SSE gateway + `wot-web-ui` signed static bundle + `config/wot-web.toml` | Isolates untrusted browser traffic, WebAuthn FIDO2 passkeys, and optional S3/R2 AEAD streams from `wotd`/`wot-engine`; no Node needed in production |
| **Build-cluster operator** | `wot-node` + `wot-sandbox-exec` + `config/node.toml` | Runs remote sandboxed builds, CoW/cache mounts, and `sccache` proxy |
| **Contributor / developer** | Full Rust workspace (`native/Cargo.toml`), Erlang/OTP 27+ + `rebar3` (`rebar.config`), Node 22+ (for optional `web/` UI and VSCodium tests), `mdbook` (for `docs/` book), `protoc` (for `wot_reapi` workspace library crate), `Makefile`, `test/` | Full toolchain to compile, lint, and test all binaries, `wotd`, `docs/`, and optional `web/` UI |

---

## 2. Separation Status

### Cleanly Separated Architecture & Binaries
- **Self-contained client binary:** `wot` (built from `native/wot_cli/Cargo.toml`) bundles the CLI, TUI, `--plain` mode, and `wot _daemon` IPC server without invoking `wotd`, `wot-engine`, `wot-git`, `wot-node`, or `wot-sandbox-exec` at runtime (`native/wot_cli/src/main.rs`, `native/wot_cli/src/daemon_client.rs`).
- **Single-port server storage engine:** `wotd` (`wot_sup`) spawns only `wot-engine` (which embeds `wot_git` in-process and exposes `--read-sock` for concurrent snapshot reads/streams). Standalone `wot-git` is an offline local-store import/export/inspect/map CLI binary, and `wot_reapi` is an internal workspace library crate implementing REAPI v2 gRPC types/services (not yet wired into a shipped binary).
- **Hidden internal plumbing:** `wot _daemon` and the 7 legacy top-level admin aliases (`wot machine|user|purge|kek|flaky|release|git`) are hidden from `wot --help` via `#[command(..., hide = true)]` in `native/wot_cli/src/commands.rs`.
- **Read-only build-script compatibility:** `wot-git-shim` (`native/wot_cli/src/git_shim_main.rs`) answers read-only `git` queries inside Wot workspaces, blocks mutating `git` commands with plain-English `wot` hints, and restricts real-`git` passthrough to `O_NOFOLLOW`-verified `$TMPDIR`/`%TEMP%` and `.wot/config.toml` `[workspace].scratch_paths` directories.
- **Structured agent/script primitives:** `wot` supports `--json`, `wot schema`, `wot guide`, validated `--fields` projections (validated even without `--json`), redacted `wot --json auth status`, flattened `--dry-run` reports (`would_mutate: true`), deterministic exit codes (`0..=5`), 3-part plain-English error messages ending with `Run: <next_cmd>` (`native/wot_cli/src/lib.rs`), and server-side grant/event modules (`apps/wot_cli_bridge/src/wot_grant.erl`, `apps/wot_cli_bridge/src/wot_events.erl`).

---

## 3. Implemented Demarcation & Exposure Features

### Feature 1: Release & Install Separation
Split distribution so users, server operators, Web Forge operators, and build-node operators only download or compile what they run.

- [x] **Split release workflow (`.github/workflows/release.yml`):** Publishes separate versioned platform archives on tag/dispatch:
  - `wot-client-<version>-<target>`: `wot`, `wot-git-shim`, pre-generated shell completions (`wot completions`), roff manpages (`wot manpages`), `config/workstation.toml.example`, `README.md`, `AGENTS.md`, `SKILL.md` (Rust CLI only — no Erlang or `protoc`).
  - `wot-server-<version>-<target>`: portable `wotd` Erlang/OTP release (`rebar3 as prod release`, with `apps/wot_core/priv/bin/` scoped strictly to `wot-engine` and `wot-git`) + server configs (`config/wotd.toml`, `config/acls.toml`, `config/sys.config`) + `docs/operator-guide.md`.
  - `wot-node-<version>-<target>`: `wot-node` + `wot-sandbox-exec` + `config/node.toml` + `docs/operator-guide.md`.
  - `wot-web-<version>-<target>` *(optional)*: standalone `wot-web` gateway binary + `config/wot-web.toml` + `docs/operator-guide.md` (no Node or Erlang dependencies).
  - `wot-web-ui-<version>.tar.gz` *(optional, platform-independent)*: built static `web/dist/` bundle, Ed25519/BLAKE3 signed `static_manifest.json`, `media-sw.js` direct-decrypt Service Worker, and `wot-api.schema.json` built in one Linux Node 22 CI job.
  - `vscodium-wot-<version>.vsix`: packaged VSCodium extension from `ide/vscodium-wot/` (`package.json`, `.vscodeignore`).
- [x] **Self-contained server release option:** Added `{prod, [{relx, [{mode, prod}, {dev_mode, false}, {include_erts, true}, {include_src, false}]}]}` in `rebar.config` (tested with `rebar3 as prod release`) while keeping fast dev/CI `{include_erts, false}` default, and scoped `rebar.config` / `scripts/rebar_pre_compile.ps1` native pre-hooks strictly to `wot-engine` and `wot-git`.
- [x] **User installers & Homebrew (`install.sh`, `install.ps1`, `packaging/homebrew/wot.rb`):** Download only `wot-client` archives, verify SHA-256 checksums, stage binaries with atomic replacement, and install `wot`, `wot-git-shim`, shell completions, and manpages (with `--from-archive` offline support) without cloning the repo or installing Rust/Erlang.
- [x] **Source-build CLI, server, docs & optional Web targets (`Makefile`):** Provides `build-cli`, `install-cli`, `release-server`, `docs-build`, `docs-serve`, plus optional `build-web`, `test-web`, and `gen-schema` targets separated cleanly in `make help`.

### Feature 2: Categorized CLI Help & Admin Demarcation
Make `wot --help` immediately legible for first-time humans and non-admin agents while preserving Wot's strict HCI constraints (zero Git mutating verbs like `clone`/`add`/`checkout`/`stash`, viewpoint-neutral `your change:` / `base:` / `incoming:` conflict origin labels, zero `.git` colocation).

- [x] **Grouped CLI help layout (`native/wot_cli/src/schema.rs`, `commands.rs`, `main.rs`):** Organizes default bare `wot` plus all 48 visible subcommands under seven clear categories via `build_grouped_help_template()` while preserving byte-for-byte identity between `wot --help` and `wot -h` and full `clap_complete` / `clap_mangen` support:
  - *Default (no subcommand):* `wot` (workspace overview: status, conflicts, radar, and stack graph)
  - *Workspace & Editing:* `open`, `start`, `switch`, `st`, `diff`, `desc`, `resolve`, `undo`, `redo`, `recover`, `history`, `revert`, `checkpoint`
  - *Stacks & Graph:* `graph` (`log`), `split`, `fold`, `move`, `drop`, `radar` — `"Stacks & Graph"` and `wot graph` stay strictly reserved for the change-stack and `main@N` revision DAG
  - *Code Search & Symbols:* `inspect` (`ws`, `map` / `--map`, `impact` / `--impact`), `blame`, `search`, `symbols` (`ingest` / `--ingest`, `--prefix`)
  - *Review, Checks & Landing:* `build`, `check` (including `--affected --dry-run`), `submit`, `review` (`--json`/`--summary` includes inline `threads`), `comment`, `issue`, `discuss`, `attach`, `approve`, `handoff`
  - *Sync, Auth & Offline:* `auth` (`status`, `login`, `logout`, `web`), `sync`, `bundle`, `token`, `export-name`, `pin`, `unpin`
  - *Admin / Owner Only:* `admin` (`machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`)
  - *Setup & Diagnostics:* `verify`, `watch`, `prompt`, `completions`, `manpages`, `schema`, `guide`
- [x] **Canonical `wot admin` namespace & uniform `WOT_AGENT_TOKEN` boundary (`commands.rs`, `schema.rs`):** Consolidates brain-owner and administrator operations under `wot admin <machine|user|purge|kek|flaky|release|git>`, hides the 7 legacy top-level aliases (`wot machine|user|purge|kek|flaky|release|git`) from `--help` (listed under `legacy_admin_aliases` in `wot schema`), and enforces `WOT_AGENT_TOKEN` `exit 3` (`user_session_required`) uniformly across `wot auth login|logout|web`, `wot approve`, `wot token`, `wot verify --brain`, and **all** `wot admin` subcommands—including **all** `wot admin kek` subcommands (`init`, `rotate`, and `rewrap`)—while allowing `wot open --plain`, `wot verify --local`/`--store`, and redacted `wot auth status`.

### Feature 3: Audience-Split Documentation & Config Cleanup
Separate user onboarding, operator deployment, agent automation, IDE setup, and contributor docs, and keep configuration templates accurate.

- [x] **User-first `README.md` & searchable `mdBook` (`book.toml`, `docs/SUMMARY.md`):**
  - Onboarding & workflow chapters: [`docs/index.md`](docs/index.md), [`docs/getting-started.md`](docs/getting-started.md), [`docs/from-git.md`](docs/from-git.md), [`docs/workflows.md`](docs/workflows.md), [`docs/cheatsheet.md`](docs/cheatsheet.md).
  - Reference & integration chapters: [`docs/user-guide.md`](docs/user-guide.md), [`docs/ide.md`](docs/ide.md), [`docs/agent-guide.md`](docs/agent-guide.md), [`docs/operator-guide.md`](docs/operator-guide.md).
- [x] **Contributor documentation (`CONTRIBUTING.md`):** Documents `apps/`, `native/`, `web/`, `ide/`, `docs/`, `config/`, `test/`, all `Makefile` targets, all 9 Erlang CT suites (`apps/*/test/` + `test/ct/`), `p0001`–`p0007` benchmarks, CI workflows (`ci.yml`, `docs.yml`, `perf.yml`, `release.yml`, `windows-volumes.yml`), and `DECISIONS.md` logging.
- [x] **IDE plugin READMEs & `--plain`/cross-OS socket parity:** [`ide/vscodium-wot/README.md`](ide/vscodium-wot/README.md) and [`ide/neovim-wot/README.md`](ide/neovim-wot/README.md) document 8-byte binary-framed `scm-server` communication, `--plain` `.wot-ws/scm.sock` discovery, Windows SID-checked named pipes, `@` description updates (`scm_describe`), and dirty-buffer-safe hunk/file revert.
- [x] **Validated `config/` templates:** [`config/workstation.toml.example`](config/workstation.toml.example), [`config/wotd.toml`](config/wotd.toml) (including `[server].read_sock_path` and `[git_bridge].mirror_roots`), [`config/wot-web.toml`](config/wot-web.toml) (`engine_read_sock = "/var/lib/wotd/wot-engine-read.sock"` and fail-closed mTLS upstream rules), [`config/acls.toml`](config/acls.toml), [`config/sys.config`](config/sys.config), and [`config/node.toml`](config/node.toml).

### Feature 4: First-Class AI Agent Onboarding & Machine-Readable Discovery
Give coding agents (CLI agents and delegated agent sessions) a single canonical contract without drift across multiple files.

- [x] **Canonical `docs/agent-guide.md` + focused `AGENTS.md`, `SKILL.md`, and `llms.txt`:** Deduplicates agent documentation by making [`docs/agent-guide.md`](docs/agent-guide.md) and `wot schema --json` canonical while keeping [`AGENTS.md`](AGENTS.md) and [`SKILL.md`](SKILL.md) concise non-duplicative entrypoints and [`llms.txt`](llms.txt) a complete repository map.
- [x] **Built-in `wot schema` & `wot guide` discovery (`native/wot_cli/src/schema.rs`):** Synchronous commands (`wot schema [--category ...] [--audience ...] [--api [TOPIC]]`, global `--fields <MASK>` validated with or without `--json` plus `--raw-fields`, and `wot guide [--topic all|quickstart|from-git|recipes|agent|code|conflicts|stacks|admin] [--json]`) summarizing safe vs. restricted commands, `wot-api-0.5.0` HTTP/RPC/batch/SSE schemas, exit codes `0..=5`, `wot-git-shim` + `[workspace].scratch_paths`, and live workspace mode + `WOT_AGENT_TOKEN` state.

### Feature 5: Optional Web Forge & Hardened Gateway (`wot-web` + `wot-web-ui`)
- [x] **Dual-plane `wot-engine --read-sock` & isolated `wot-web`:** Serves concurrent snapshot reads (`batch_read` `{v: 1, ops}`) and backpressured chunk streaming without blocking `wot_port` commits, while running HTTP/2 + TLS 1.3 (0-RTT disabled) + 20-event resumable SSE inside a separate OS process outside `wotd`'s `ra` consensus & ETS auth tables (requiring paired mTLS machine certs whenever `wotd_tls_addr` is used).
- [x] **Unified Forge Threads & CAS Attachments:** Monotonic repo `#num` `issue` and `discuss` threads (`wot_grant` scopes separated by thread `kind`, including `discussion:create`) with CAS Markdown bodies, `Resolves`/`References` change links that auto-close on `land`, and FastCDC/inline CAS attachments (`<= 2 MiB` inline / `> 2 MiB` chunked) with composite ETag (`"<oid>:<acl_epoch>:<purge_epoch>:<acl_domain_hash>"`) and `wot_gc`-synchronized `410 Gone` purge across web and CLI (`wot issue`, `wot discuss`, `wot attach`, `--attach`, `--upload-id`).
- [x] **Day-1 Browser Login & WebAuthn Passkeys:** `wot auth web` mints 60s single-use login codes for `/auth/redeem` exchangeable for `__Host-` HTTPOnly cookies; pure-Rust FIDO2 WebAuthn (`ES256`/`EdDSA`/`RS256`) enforces `UP=1`, `UV=1`, and `BE=0` hardware passkeys, revokes & audits credentials on monotonic `signCount` rollback, and records single-use `action_digest`-bound JIT step-ups (`requires_human_stepup`).
- [x] **Scale Planner & Optional S3/R2 Encrypted Media:** Lazy `wot_derived::ancestry` revset range planning, sharded SCIP (`v0.3.0` fallback), bounded `blame_range` slicing, and opt-in S3/R2 64 KiB STREAM `AES-256-GCM` encryption with `0600` external KEKs (`wot admin kek`), `media-sw.js` 206 range decryption, active purge stream cancellation, orphan reaping, and strict SSRF controls (`[web.media.s3].enabled = false` by default).

### Feature 6: Native Codebase Architecture Map, Structural Code Graph & Blast-Radius Analysis
- [x] **Zero-C table-driven `LangSpec` scanner & canonical `.scip` ingestion (`native/wot_derived/src/lang_scan.rs`, `scip.rs`, `code_graph.rs`):** Implements a 100% pure-Rust brace/indent structural scanner (zero C/C++ FFI dependencies; covers Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C/C++, and Erlang under `1 MiB` / `50 ms` per-blob caps with WIP conflict tolerance) paired with canonical `.scip` protobuf decoding (`Occurrence.enclosing_range = 7` plus typed range tags `8..=11`, `SymbolInformation.relationships = 4`, `documentation = 3` byte-length only) via `wot symbols ingest <PATH.scip> [-r REVSET]` (alias `--ingest`), while retaining backwards-compatible `kind = 6` symbol index support alongside `DERIVED_KIND_CODE_GRAPH = 8`.
- [x] **Repo-scoped `DERIVED_KIND_CODE_GRAPH = 8` storage, zero-plaintext `fjall`, & cryptographic purge (`wot_derived`, `wot_engine`, `wot_workstation`):** Centralizes `KvPartition::Derived` kinds (`DERIVED_KIND_CHECK_RUNS = 7`, `DERIVED_KIND_CODE_GRAPH = 8` subkeys `0x01..0x07`) storing pathless, plaintext-free `BlobFragment`s (`0x01`), periodic `main@C` checkpoints (`0x02` `FileGraphBucket`, `0x03` `RefTokenBucket`) + `0x04` `GraphLandingDelta` chains, fused `0x05` `PkgOwnersSnapshot` + `DirLanguageCensus` (surfacing non-manifest directories alongside packages), `0x06` `source_blob_id`-gated `ScipExtShard`s, and `0x07` `GraphMeta` watermarks—hydrating snippets lazily from CAS packs and scrubbing purged data in `EngineDispatcher::purge_blob` and `WorkstationDaemon::apply_purge_tombs` (`kind = 3, 6, 8`).
- [x] **ACL-isolated 4-tier confidence funnel, zero-write read plane & workspace degradation matrix (`wot_vcs`, `wot_api`, `wot_cli`, `wot_workstation`):** Enforces pre-counting ACL + delegation-grant path filtering (zero existence, intermediate reachability, or degree leakage across denied paths), package-cone pre-pruning with a 4-tier confidence funnel (`scip_exact`, `ast_scoped`, `same_pkg` `<= 4`, `ambiguous` suppressed at `depth >= 2`), hub dampening (`> 256` degree), bidirectional `--from`/`--to` shortest paths (`paths_found`, `depth <= 6`), strict `read_only` `ReadOnlyOverlay` + bounded `--read-sock` worker pool + Erlang pooled `read_sock_path` routing + `maybe_derive_fence` `main@tip` resolution, live `wot_radar` collision fusion on `wot inspect impact` (`owners`, `affected_checks`, `paths_found`), `--fields` envelope preservation (`--raw-fields` opt-out, exit `2` on unknown field keys), and explicit degradation across `--plain`, `--local-full`, and `--sparse` (`--local-sparse` required offline for `"coverage": "partial_sparse"`).
