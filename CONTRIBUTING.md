# Contributing to Project Wot

This guide covers the monorepo layout, required toolchains, build/lint/test/benchmark commands, and architectural invariants for contributors and coding agents modifying Project Wot.

If you are looking to **use** `wot` rather than modify Wot itself, start with [`README.md`](README.md) or [`docs/user-guide.md`](docs/user-guide.md).

---

## 1. Repository Architecture

Project Wot combines an Erlang/OTP control plane (`wotd`), a 17-crate Rust 2024 native workspace (`native/`), IDE integrations (`ide/`), sample configurations (`config/`), and multi-layer test suites (`test/`).

### Erlang/OTP Applications (`apps/`)

Defined in [`rebar.config`](rebar.config) (`minimum_otp_vsn = "27"`):

| App | Modules | Responsibility |
| :--- | :--- | :--- |
| `apps/wot_core/` | 14 modules (`wot_app`, `wot_sup`, `wot_port`, `wot_ref_reg`, `wot_ref_sup`, `wot_ref`, `wot_ref_writer`, `wot_land`, `wot_change`, `wot_derive`, `wot_gc`, `wot_radar`, `wot_place`, `wot_ra_machine`) | Per-ref `gen_statem` actors, 64-shard 2 ms group-commit writers, Mode A/B speculative landing train + bisection, review/OWNERS lifecycle, derived-data fence, GC/purge, collision radar, compute placement, Raft replication (`ra`), and §2.2 port drivers (`wot-engine`, `wot-git`) |
| `apps/wot_api/` | `wot_api_sup`, `wot_api_srv`, `wot_auth`, `wot_audit` | TLS 1.3 (`:9443`) and local Unix socket listeners, Ed25519 SPKI cert pinning, FIDO2 `sk-` / `ssh-ed25519` challenge auth, `tokens_file` and delegation tokens, ACL enforcement, and fail-closed `audit.log` |
| `apps/wot_cli_bridge/` | [`wot_grant.erl`](apps/wot_cli_bridge/src/wot_grant.erl), [`wot_events.erl`](apps/wot_cli_bridge/src/wot_events.erl) | Delegation grant parsing/clamping, mandatory local `fs.deny`, protected-path blocks, 7 §14.1 events, and `wot_exec_action` / `wot_place` adapters |

### Rust Native Workspace (`native/`)

Defined in [`native/Cargo.toml`](native/Cargo.toml) (`edition = "2024"`, `resolver = "3"`):

| Crate | Purpose |
| :--- | :--- |
| `wot_proto` | §2.2 binary framing (`4 MiB` control / `1 MiB` stream), 26 `WireErrorCode`s, CLI `ExitCode` (`0..=5`), Bao chunk verification, SSHSIG |
| `wot_model` | RFC 8949 strict Core Deterministic CBOR codec, tagged objects (`0..=6`), random-first `k..z` `ChangeId`, FastCDC (`1/4/8 MiB`), §4.3 path rules, Unicode 16.0.0 case folding, principals |
| `wot_store` | Single-writer `fjall 3.1` + `64 MiB` `GRVPACK1`/`GREC` packs + `GBAO` outboards, `LooseStore`, compaction, GC, physical purge, and `wot verify` engine |
| `wot_merge` | Histogram 3-way line merge (arbitrary bytes, disjoint-edit friendly), first-class conflicts, origin-labelled markers |
| `wot_revset` | Lexer, parser, and `StoreBackend` evaluator for `main@N`, `<k..z>`, `mine()`, `by()`, `delegated()`, `conflicts()`, `stack()`, `ancestors()`, `descendants()`, `..`, `\|`, `&`, `~`, `-` |
| `wot_git` | Isolated `gix` Git import/export/inspect/check-push bridge (SHA-1 & SHA-256, `git_map` collision guard, never runs hooks/filters/fsmonitor) |
| `wot_search` | Trigram code search over derived index |
| `wot_derived` | Derived-data indexing (`OWNERS`, paths, search, check runs) |
| `wot_vcs` | Core VCS engine, `RefTxn`, `sync_pull`/`sync_push`, `GRVBNDL1` bundles, `UploadTicket` leases |
| `wot_engine` | Single-writer storage/VCS port worker (`--store <DIR>`) speaking §2.2 frames on stdin/stdout |
| `wot_cache_mount` | `ObjectCache`, CoW isolation (`clonefile`/`FICLONE`/ReFS/copy — never hardlinks), `mtime` ledger, quota monitor, `sccache` proxy |
| `wot_node` | Compute-host daemon (`wot-node`), single-use sandbox runner (`wot-sandbox-exec`), Ed25519 `ActionResult` signer, VirtioFS guest helper |
| `wot_workstation` | Workstation daemon (`wot _daemon`), `local_ops` undo/redo journal, `prompts/<ws_id>.bin`, `notify` watcher + `ws_lock`, TLS 1.3 brain client, `scm-server` |
| `wot_tui` | 4 `ratatui` screens (overview, `split`, `resolve`, `review`) |
| `wot_reapi` | REAPI v2 (`Capabilities`, `ContentAddressableStorage`, `ActionCache`) and `ByteStream` gRPC server (`tonic`) |
| `wot_cli` | End-user `wot` CLI + TUI + `--plain` mode + `wot-git-shim` |
| `wot_web` | Isolated HTTP/2 + TLS 1.3 web forge gateway (`wot-web`), SSE live events, WebAuthn FIDO2 passkeys, and optional S3/R2 STREAM AES-256-GCM media |

The 6 core binaries staged into `apps/wot_core/priv/bin/` are:
`wot`, `wot-git-shim`, `wot-engine`, `wot-git`, `wot-node`, and `wot-sandbox-exec` (`wot-web` is built separately via `make build-web`).

### IDE Extensions, Config & Tests

- `ide/`: [`ide/vscodium-wot/`](ide/vscodium-wot/README.md) (TypeScript extension) and [`ide/neovim-wot/`](ide/neovim-wot/README.md) (Lua plugin) talking over `scm.sock` / Windows named pipe.
- `config/`: [`config/wotd.toml`](config/wotd.toml), [`config/acls.toml`](config/acls.toml), [`config/sys.config`](config/sys.config), [`config/node.toml`](config/node.toml), [`config/workstation.toml.example`](config/workstation.toml.example).
- `test/`: `test/ct/` (Erlang Common Test), `test/t/` (TAP shell tests), [`test/git-compat/`](test/git-compat/README.md), [`test/perf/`](test/perf/README.md), `test/fixtures/`, `test/vectors/`.

---

## 2. Toolchains & Prerequisites

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Rust** | Stable `rustc` / `cargo` + `clippy` | Verified on `rustc 1.94.1`+ (`edition = "2024"`, `resolver = "3"`) |
| **Protobuf compiler** | `protoc` | Required to compile `wot_reapi` gRPC definitions (`apt install protobuf-compiler` / `brew install protobuf`) |
| **Erlang/OTP** | OTP 27+ and `rebar3` | Verified on Erlang/OTP 29 (`erts 17.1.3`) and `rebar 3.28.1` |
| **Shell & test tooling** | Perl `prove`, `python3`, `git` | Used by `test/t/t[0-9]*.sh` and `test/git-compat/` |
| **IDE checks (optional)** | Node.js / `tsc` (`typescript@5`) and `lua5.1` | Used by the `ide` CI job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |

> **Client-only builds:** If you only want to compile or install the `wot` and `wot-git-shim` client binaries without Erlang/OTP or server crates, run `make build-cli` or `make install-cli` (no `protoc` for `wot_reapi` or BEAM toolchain required).

---

## 3. Build, Lint, Test & Benchmark Targets

All primary workflows are defined in the top-level [`Makefile`](Makefile):

| Target | Command | What It Runs |
| :--- | :--- | :--- |
| `make build` | `stage-bins` + `rebar3 compile` | Compiles all 6 release Rust binaries, copies them to `apps/wot_core/priv/bin/`, and compiles Erlang apps |
| `make build-cli` | `cd native && cargo build --release -p wot_cli` | Builds only `wot` and `wot-git-shim` |
| `make install-cli` | `build-cli` + install to `$(DESTDIR)$(PREFIX)` | Installs `wot`, `wot-git-shim`, bash/zsh/fish completions, and manpages (default `PREFIX=~/.local`) |
| `make release-server` | `wot_engine` + `wot_git` + `rebar3 as prod release` | Builds server native binaries, stages them into `apps/wot_core/priv/bin/`, and assembles a portable self-contained ERTS `wotd` release |
| `make lint` | `cargo clippy --all-targets -- -D warnings` + `rebar3 dialyzer` | Strict Rust lints (warnings as errors) and Erlang static analysis |
| `make test-rust` | `cd native && cargo test --workspace --release` | All unit and integration tests across the 17 Rust crates |
| `make test-erlang` | `rebar3 compile && rebar3 ct --verbose` | All Erlang/OTP Common Test suites under `test/ct/` |
| `make test-t` | `prove -j4 test/t/t[0-9]*.sh` | Black-box TAP shell suites (`test/t/`) |
| `make test-git-compat` | `./test/git-compat/run-upstream-corpus.sh --smoke` | Hermetic Git import -> `wot verify --strict --full` -> export -> `git fsck` -> `wot-git-shim` corpus |
| `make test` | `test-rust test-erlang test-t test-git-compat` | Full monorepo test matrix |
| `make perf-quick` | `./test/perf/run.sh --quick --vs-git --out /tmp/wot-perf-smoke` | Fast comparative benchmark smoke run (see [`test/perf/README.md`](test/perf/README.md)) |
| `make perf` | `./test/perf/run.sh --scale $(PERF_SCALE) --vs-git --out $(PERF_OUT)` | Full comparative benchmark suite (`p0001`–`p0006`) |

IDE verification commands (matching [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
npx --yes -p typescript@5 tsc --noEmit -p ide/vscodium-wot/tsconfig.json
luac5.1 -p ide/neovim-wot/lua/wot/init.lua
```

---

## 4. Test Coverage & Interoperability Reference

- [`test/t/GIT_COVERAGE.md`](test/t/GIT_COVERAGE.md): Maps upstream Git `t0xxx`–`t9xxx` suites to Wot's TAP suites (`test/t/t*.sh`), Rust tests, Erlang CT suites, and explicit N/A protocol omissions.
- [`test/git-compat/README.md`](test/git-compat/README.md): Documents round-trip validation against local and upstream Git repositories (including `--allow-format-warnings` for historical upstream fixtures).
- [`test/perf/README.md`](test/perf/README.md): Documents benchmark corpus scales (`quick`, `small`, `medium`, `large`) and `--rev-a` / `--rev-b` A/B binary comparisons.
- Workflows: [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`.github/workflows/perf.yml`](.github/workflows/perf.yml), [`.github/workflows/release.yml`](.github/workflows/release.yml).

---

## 5. Non-Negotiable Codebase Invariants & Design Logs

1. **Wot HCI Discipline:**
   - Zero `"ours"` or `"theirs"` terminology anywhere in CLI/TUI output, conflict markers, sidecars, or error hints (`test_assert_clean_wot_language` in `test/t/test-lib.sh` actively rejects them). Always use `your change:`, `base:`, and `incoming:`.
   - Zero Git mutating CLI verbs (`clone`, `add`, `checkout`, `stash`) on `wot` and zero `.git` directory colocation in Wot workspaces.
   - Always emit 3-part errors (`reason`, indented context lines, `Run: <next_cmd>`) mapped to exact `ExitCode` (`0..=5`).
2. **Cross-Language Determinism:**
   - `shard_for_ref(repo_id, ref_name)` must remain identical in Rust (`wot_store`) and Erlang (`wot_ref_reg`): `sha256(<<(repo_id.len() as u16):big, repo_id, ref_name>>)[0] & 63`.
   - `wot_model::cbor` must strictly follow RFC 8949 §4.2.1 Core Deterministic CBOR.
   - §2.2 framing must enforce `4 MiB` control / `1 MiB` stream caps and fail closed on Erlang External Term Format (`<<131, ...>>`).
3. **Storage & Security Safety:**
   - Never use filesystem hardlinks in `wot_cache_mount` (CoW reflink/`clonefile`/ReFS or plain copy only).
   - Never expose `exec_signing_key` inside `wot-sandbox-exec`, and never allow `WOT_AGENT_TOKEN` / `tokens_file` callers to invoke user-only or owner actions.
4. **Recording Changes:**
   - Log architectural decisions, benchmark measurements, and deviations in [`DECISIONS.md`](DECISIONS.md).
   - Track audience separation and exposure boundaries in [`FEATURES.md`](FEATURES.md).
