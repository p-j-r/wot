# Contributing to Project Wot

This guide covers the monorepo layout, required toolchains, build/lint/test/benchmark commands, CI workflows, and architectural invariants for contributors and coding agents modifying Project Wot.

If you are looking to **use** `wot` rather than modify Wot itself, start with [`README.md`](README.md), [`docs/index.md`](docs/index.md), or [`docs/user-guide.md`](docs/user-guide.md).

---

## 1. Repository Architecture

Project Wot combines an Erlang/OTP control plane (`wotd`), a 17-crate Rust 2024 native workspace (`native/`), an optional Web Forge UI (`web/`), IDE integrations (`ide/`), an `mdBook` documentation suite (`docs/`, `book.toml`), sample configurations (`config/`), and multi-layer test & benchmark harnesses (`test/`).

### Erlang/OTP Applications (`apps/`)

Defined in [`rebar.config`](rebar.config) (`minimum_otp_vsn = "27"`, 3 runtime Hex dependencies: `telemetry`, `tomerl`, `ra`):

| App | Modules | Responsibility |
| :--- | :--- | :--- |
| `apps/wot_core/` | 14 modules (`wot_app`, `wot_sup`, `wot_port`, `wot_ref_reg`, `wot_ref_sup`, `wot_ref`, `wot_ref_writer`, `wot_land`, `wot_change`, `wot_derive`, `wot_gc`, `wot_radar`, `wot_place`, `wot_ra_machine`) | Per-ref `gen_statem` actors, 64-shard 2 ms group-commit writers, Mode A/B speculative landing train + bisection, review/OWNERS lifecycle, derived-data fence, GC/purge, collision radar, compute placement, Raft replication (`ra`), and §2.2 `wot-engine` port driver (`wot-engine` embeds `wot_git` in-process and binds `--read-sock`) |
| `apps/wot_api/` | 4 modules (`wot_api_sup`, `wot_api_srv`, `wot_auth`, `wot_audit`) | TLS 1.3 (`:9443`) and local Unix socket listeners, Ed25519 SPKI cert pinning, FIDO2 `sk-` / `ssh-ed25519` challenge auth, WebAuthn credential & single-use `action_digest` step-up registry, `tokens_file` and delegation tokens, ACL enforcement, and fail-closed group-commit `audit.log` |
| `apps/wot_cli_bridge/` | 4 modules ([`wot_cli_bridge_app.erl`](apps/wot_cli_bridge/src/wot_cli_bridge_app.erl), [`wot_cli_bridge_sup.erl`](apps/wot_cli_bridge/src/wot_cli_bridge_sup.erl), [`wot_grant.erl`](apps/wot_cli_bridge/src/wot_grant.erl), [`wot_events.erl`](apps/wot_cli_bridge/src/wot_events.erl)) | OTP application/supervisor, delegation grant parsing/clamping, kind-separated `issue:*`/`discussion:*` forge scopes, mandatory local `fs.deny`, protected-path blocks, ACL-filtered resumable event bus (19 domain events in `supported_events/0` + SSE `resync_required`), and `wot_exec_action` / `wot_place` adapters |

### Rust Native Workspace (`native/`)

Defined in [`native/Cargo.toml`](native/Cargo.toml) (`edition = "2024"`, `resolver = "3"`):

| Crate | Purpose |
| :--- | :--- |
| `wot_proto` | §2.2 8-byte binary framing (`4 MiB` control / `1 MiB` stream), 26 `WireErrorCode`s, CLI `ExitCode` (`0..=5`), Bao chunk verification, SSHSIG, and single-source API schema IR (`wot-api-0.5.0`, `examples/gen_schema.rs`) |
| `wot_model` | RFC 8949 strict Core Deterministic CBOR codec, tagged objects (`0..=6`), random-first `k..z` `ChangeId`, FastCDC (`1/4/8 MiB`), §4.3 path rules & `ScratchPathMatcher`, Unicode 16.0.0 case folding, principals, and `kek` STREAM `AES-256-GCM` primitives |
| `wot_store` | Single-writer `fjall 3.1` (32 keyspaces) + `64 MiB` `GRVPACK1`/`GREC` packs + `GBAO` outboards, `LooseStore`, compaction, GC, physical purge, and `wot verify` engine |
| `wot_merge` | Histogram 3-way line merge (arbitrary bytes, disjoint-edit friendly), first-class conflicts, origin-labelled markers (`your change:` / `base:` / `incoming:`) |
| `wot_revset` | Lexer, parser, and lazy ancestry/history-bounded evaluator for `main@N`, `<k..z>`, `mine()`, `by()`, `delegated()`, `conflicts()`, `stack()`, `ancestors()`, `descendants()`, `..`, `\|`, `&`, `~`, `-` |
| `wot_git` | Isolated `gix` Git import/export/inspect/check-push/map library & offline CLI (`wot-git`), embedded in-process inside `wot-engine` (SHA-1 & SHA-256, `git_map` collision guard, never runs hooks/filters/fsmonitor) |
| `wot_search` | Trigram code search over derived index with dirty `@` overlay |
| `wot_derived` | Derived-data indexing across `ancestry`, `blame` (zero-plaintext line cache), `code_graph` (`DERIVED_KIND_CODE_GRAPH = 8`), `history`, `lang_scan` (7-language pure-Rust `LangSpec` structural scanner), `owners` (`OWNERS` + `.wot/config.toml`), `pkg_graph`, `scip` (`.scip` protobuf ingestion + `kind = 6` symbol index), and `DERIVED_KIND_CHECK_RUNS = 7` |
| `wot_vcs` | Core VCS engine, `RefTxn`, `sync_pull`/`sync_push`, unified `ForgeItems`/`ForgePosts`, `GRVBNDL1` bundles, `UploadTicket` leases, `ReadOnlyOverlay` |
| `wot_engine` | Dual-plane storage/VCS port worker (`stdin`/`stdout` write/control plane + `--read-sock` concurrent read/stream worker pool) |
| `wot_cache_mount` | `ObjectCache`, CoW isolation (`clonefile`/`FICLONE`/ReFS/copy — never hardlinks), `mtime` ledger, quota monitor, `sccache` proxy |
| `wot_node` | Compute-host daemon (`wot-node`), single-use sandbox runner (`wot-sandbox-exec`), Ed25519 `ActionResult` signer, VirtioFS guest helper |
| `wot_workstation` | Workstation daemon (`wot _daemon`), `local_ops` undo/redo journal, `prompts/<ws_id>.bin`, `.wot-ws/shim-state.json` & `base-rev`, `notify` watcher + `ws_lock`, TLS 1.3 brain client, `scm-server` |
| `wot_tui` | `ratatui` interactive screens (overview/log graph, `split`, `resolve`, `review`) |
| `wot_reapi` | Standalone workspace library crate implementing REAPI v2 (`Capabilities`, `ContentAddressableStorage`, `ActionCache`) and `ByteStream` gRPC services (`tonic`/`prost`) |
| `wot_cli` | End-user `wot` CLI + TUI + `--plain` mode + `wot-git-shim` |
| `wot_web` | Optional isolated HTTP/2 + TLS 1.3 Web Forge gateway (`wot-web`), 20-event SSE stream, composite ETag cache, WebAuthn FIDO2 passkeys & step-up, and optional S3/R2 STREAM `AES-256-GCM` media |

For full development builds (`make stage-bins`), the 6 core binaries (`wot`, `wot-git-shim`, `wot-engine`, `wot-git`, `wot-node`, `wot-sandbox-exec`) are staged into `apps/wot_core/priv/bin/`; for production server releases (`make release-server` and `rebar3` compile pre-hooks), `apps/wot_core/priv/bin/` is scoped strictly to `wot-engine` and `wot-git` (`wot-web` is built separately via `make build-web`).

### Web UI, IDE Extensions, Docs, Config & Tests

- `web/`: Optional Web Forge SPA (`wot-web-ui`, TypeScript + Vite), `web/public/media-sw.js` direct-decrypt Service Worker, Ed25519 manifest signer (`web/scripts/sign-manifest.mjs`), and generated `web/src/api/{wot-api.schema.json,client.ts}`.
- `ide/`: [`ide/vscodium-wot/`](ide/vscodium-wot/README.md) (TypeScript extension) and [`ide/neovim-wot/`](ide/neovim-wot/README.md) (Lua plugin) talking over 8-byte framed `scm.sock` / Windows named pipes.
- `docs/` & [`book.toml`](book.toml): Searchable `mdBook` documentation (`docs/SUMMARY.md` and 9 chapters).
- `config/`: [`config/wotd.toml`](config/wotd.toml), [`config/wot-web.toml`](config/wot-web.toml), [`config/acls.toml`](config/acls.toml), [`config/sys.config`](config/sys.config), [`config/node.toml`](config/node.toml), [`config/workstation.toml.example`](config/workstation.toml.example).
- `test/`:
  - Erlang Common Test suites (9 suites total): `test/ct/` (`wot_api_SUITE`, `wot_auth_SUITE`, `wot_cluster_SUITE`, `wot_gc_SUITE`, `wot_ipc_SUITE`, `wot_land_SUITE`, `wot_refs_SUITE`) + `apps/wot_api/test/wot_api_phase0b_SUITE.erl` + `apps/wot_cli_bridge/test/wot_grant_SUITE.erl`
  - `test/t/`: `prove`-compatible black-box TAP shell suites (`test-lib.sh`, [`GIT_COVERAGE.md`](test/t/GIT_COVERAGE.md))
  - [`test/git-compat/`](test/git-compat/README.md): Upstream Git round-trip import/verify/export + live `.wot-ws/shim-state.json` `wot-git-shim` corpus
  - [`test/perf/`](test/perf/README.md): Benchmark suite `p0001`–`p0007` (including `p0007-code-graph.sh`)
  - `test/windows/`: `smoke.ps1`, `new-volume.ps1`, and `volume-timing.ps1` (NTFS vs ReFS Dev Drive verification)

---

## 2. Toolchains & Prerequisites

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Rust** | Stable `rustc` / `cargo` + `clippy` | Verified on `rustc 1.94.1`+ (`edition = "2024"`, `resolver = "3"`) |
| **Erlang/OTP** | OTP 27+ and `rebar3` | Verified on Erlang/OTP 27–29 and `rebar 3.28`+ |
| **Protobuf compiler** | `protoc` | Required only when compiling `wot_reapi` (`cargo test --workspace` / `cargo clippy --all-targets`) |
| **Node.js (optional)** | Node.js 22+ and `npm` | Required for `web/` (`make build-web`, `make test-web`) and VSCodium extension tests (`ide/vscodium-wot`) |
| **Documentation (optional)** | `mdbook` (`0.4.43`+) | Required for `make docs-build` and `make docs-serve` |
| **Shell & test tooling** | Perl `prove`, `python3`, `git`, `lua5.1` (`luac5.1`) | Used by `test/t/`, `test/git-compat/`, `test/perf/`, and Neovim syntax checks |

> **Client-only builds:** To compile or install only `wot` and `wot-git-shim`, run `make build-cli` or `make install-cli` (no Erlang/OTP, Node.js, `mdbook`, or `protoc` required).

---

## 3. Build, Lint, Test, Docs & Benchmark Targets

All primary workflows are defined in the top-level [`Makefile`](Makefile):

| Target | Command | What It Runs |
| :--- | :--- | :--- |
| `make build-cli` | `cd native && cargo build --release -p wot_cli` | Builds only `wot` and `wot-git-shim` |
| `make install-cli` | `build-cli` + atomic install to `$(DESTDIR)$(PREFIX)` | Installs `wot`, `wot-git-shim`, bash/zsh/fish/powershell completions, manpages, and `workstation.toml.example` (honors `PREFIX` / `WOT_PREFIX`, default `~/.local`) |
| `make release-server` | `cargo build --release -p wot_engine -p wot_git` + `rebar3 as prod release` | Purges non-server binaries from `apps/wot_core/priv/bin/`, stages strictly `wot-engine` and `wot-git`, and assembles a portable self-contained ERTS `wotd` release |
| `make build` | `stage-bins` + `rebar3 compile` | Compiles all 6 core release Rust binaries, stages them into `apps/wot_core/priv/bin/`, and compiles Erlang apps |
| `make build-web` | `cargo build --release -p wot_web` + `cd web && npm run build` | Builds standalone `wot-web` gateway binary and signed `web/dist/` bundle (`static_manifest.json`) |
| `make test-web` | `build-web` + `cargo test --release -p wot_web` + `cd web && npm test` | Runs `wot_web` Rust security/integration tests and `web/` Vitest unit tests |
| `make gen-schema` | `cd native && cargo run --release -p wot_proto --example gen_schema` | Regenerates `web/src/api/wot-api.schema.json` and `web/src/api/client.ts` from `wot_proto::schema` |
| `make docs-build` | `mdbook build` | Builds searchable HTML documentation book into `./book` (`make docs-serve` runs live-reload server) |
| `make lint` | `cargo clippy --all-targets -- -D warnings` + `rebar3 dialyzer` | Strict Rust lints (warnings as errors) and Erlang Dialyzer static analysis |
| `make test-rust` | `cd native && cargo test --workspace --release` | All unit and integration tests across the 17 Rust crates |
| `make test-erlang` | `stage-bins` + `rebar3 compile && rebar3 ct --verbose` | Runs all **9** Erlang Common Test suites across `apps/*/test/` and `test/ct/` |
| `make test-t` | `stage-bins` + `prove -j4 test/t/t[0-9]*.sh` | Black-box TAP shell suites (`test/t/`) |
| `make test-git-compat` | `stage-bins` + `./test/git-compat/run-upstream-corpus.sh --smoke` | Hermetic Git import -> `wot verify --strict --full` -> export -> `git fsck` -> live `wot-git-shim` corpus |
| `make test` | `test-rust test-erlang test-t test-git-compat` | Core monorepo test matrix |
| `make perf-quick` | `stage-bins` + `./test/perf/run.sh --quick --vs-git --out /tmp/wot-perf-smoke` | Fast comparative benchmark smoke run (`p0001`–`p0007`) |
| `make perf` | `stage-bins` + `./test/perf/run.sh --scale $(PERF_SCALE) --vs-git --out $(PERF_OUT)` | Scaled benchmark suite (`p0001`–`p0007`, default `PERF_SCALE=small`) |

IDE verification commands (matching the `ide` job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
cd ide/vscodium-wot && npm run compile && npm test
luac5.1 -p ide/neovim-wot/lua/wot/init.lua
```

---

## 4. Test Coverage, Benchmarks & CI Workflows

- [`test/t/GIT_COVERAGE.md`](test/t/GIT_COVERAGE.md): Maps upstream Git `t0xxx`–`t9xxx` suites to Wot's TAP suites (`test/t/t*.sh`), Rust tests, Erlang CT suites, and explicit N/A protocol omissions.
- [`test/git-compat/README.md`](test/git-compat/README.md): Documents round-trip validation against local and upstream Git repositories plus live `.wot-ws/shim-state.json` `wot-git-shim` checks.
- [`test/perf/README.md`](test/perf/README.md): Documents `p0001`–`p0007` (`p0007-code-graph.sh` benchmarks `search`, `symbols --prefix`, `inspect map`, and `inspect impact`), corpus scales (`quick`, `small`, `medium`, `large`), and `--rev-a` / `--rev-b` A/B comparisons.
- GitHub Actions workflows:
  - [`.github/workflows/ci.yml`](.github/workflows/ci.yml): Cross-OS `rust` (with `gen_schema` zero-drift check), `erlang` (all 9 CT suites + scoped `priv/bin`), `shell-tests` (TAP + Git compat + `perf-quick`), `windows-smoke` (`test/windows/smoke.ps1`), `ide` (VSCodium typecheck + live `wot _daemon` socket test + `luac5.1`), and `web-integration` (signed `web/dist` build + Vitest + live `wot-web` CSP/CSRF smoke check).
  - [`.github/workflows/docs.yml`](.github/workflows/docs.yml): Validates `docs/SUMMARY.md`, internal links, and conflict-label wording hygiene before building `mdBook` and deploying GitHub Pages.
  - [`.github/workflows/perf.yml`](.github/workflows/perf.yml): Comparative performance workflow across `p0001`–`p0007`.
  - [`.github/workflows/release.yml`](.github/workflows/release.yml): Split release packaging (`wot-client`, `wot-server`, `wot-node`, `wot-web`, `wot-web-ui`, `vscodium-wot`).
  - [`.github/workflows/windows-volumes.yml`](.github/workflows/windows-volumes.yml): Weekly and manual `windows-latest` job provisioning real NTFS and ReFS VHDs to verify `ReFsBlockClone` (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`) vs `PlainCopy` fallback and report `test/windows/volume-timing.ps1`.

---

## 5. Non-Negotiable Codebase Invariants & Design Logs

1. **Wot HCI Discipline:**
   - Zero Git-inherited two-party conflict side labels anywhere in CLI/TUI output, conflict markers, sidecars, documentation, or error hints (`test_assert_clean_wot_language` in `test/t/test-lib.sh` and `.github/workflows/docs.yml` actively enforce this). Always use `your change:`, `base:`, and `incoming:`.
   - Zero Git mutating CLI verbs (`clone`, `add`, `checkout`, `stash`) on `wot` and zero `.git` directory colocation in Wot workspaces.
   - Always emit 3-part errors (`reason`, indented context lines, `Run: <exact_next_cmd>`) mapped to exact `ExitCode` (`0..=5`).
2. **Cross-Language Determinism & Schema Parity:**
   - `shard_for_ref(repo_id, ref_name)` must remain identical in Rust (`wot_store`) and Erlang (`wot_ref_reg`): `sha256(<<(repo_id.len() as u16):big, repo_id, ref_name>>)[0] & 63`.
   - `wot_model::cbor` must strictly follow RFC 8949 §4.2.1 Core Deterministic CBOR.
   - §2.2 framing must enforce `4 MiB` control / `1 MiB` stream caps and fail closed on Erlang External Term Format (`<<131, ...>>`).
   - Any change to `native/wot_proto/src/schema.rs` must regenerate `web/src/api/wot-api.schema.json` and `web/src/api/client.ts` via `make gen-schema`.
3. **Storage & Security Safety:**
   - Never use filesystem hardlinks in `wot_cache_mount` (CoW reflink/`clonefile`/ReFS or plain copy only).
   - Never expose `exec_signing_key` inside `wot-sandbox-exec`, never emit raw session/agent tokens in `wot auth status` or web JSON bodies, and never allow `WOT_AGENT_TOKEN` / `tokens_file` callers to invoke user-only or `wot admin` (including `wot admin kek`) operations.
4. **Recording Changes:**
   - Log architectural decisions, benchmark measurements, and deviations in [`DECISIONS.md`](DECISIONS.md).
   - Track audience separation and exposure boundaries in [`FEATURES.md`](FEATURES.md).
