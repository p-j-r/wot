# Wot — Version Control, Workspaces, and Build Cache

Wot replaces git for both users and AI agent swarms, built according to [`wot-version-control-plan-v7.md`](../wot-version-control-plan-v7.md).

## Architecture Overview
- **Erlang/OTP Brain (`wotd`)**: Per-ref `gen_statem` processes (`wot_ref`), per-shard 2ms group-commit writers (`wot_ref_writer`), Mode A/B speculative landing train (`wot_land`), change/review/handoff lifecycle (`wot_change`), derived-data scheduler (`wot_derive`), GC roots (`wot_gc`), collision radar (`wot_radar`), TLS 1.3 + Unix socket API (`wot_api`), auth & fail-closed audit (`wot_auth`, `wot_audit`), and `eh` harness adapters (`wot_cli_bridge`).
- **Rust Native Workspace (`native/`)**:
  - `wot-engine`: Single-writer `fjall` + sharded `.pack`/`.bao` storage engine, CBOR/FastCDC model, 3-way merge, trigram code search, revset evaluator, derived data, optional REAPI v2 server (`wot_reapi`).
  - `wot-git`: Separate `gix` import/export bridge for external git hosts.
  - `wot` + `wot-git-shim`: User CLI, `ratatui` TUI, local `wot _daemon` (`local_store`, `local_ops` undo/redo, `scm-server`, `wot bundle`), and read-only build-script git shim.
  - `wot-node` + `wot-sandbox-exec`: Compute host daemon, cache/CoW mounts, `sccache` proxy, sandboxed action execution, and Ed25519 `ActionResult` signer.
- **IDE Plugins (`ide/`)**: VSCodium (`ide/vscodium-wot`) and Neovim (`ide/neovim-wot`) communicating with `scm-server`.

## Building & Testing
- Rust workspace: `cd native && cargo test --workspace`
- Clippy: `cd native && cargo clippy --all-targets -- -D warnings`
- Erlang/OTP brain: `rebar3 compile && rebar3 release && rebar3 ct`
- Decisions, measurements & deviations log: [`DECISIONS.md`](DECISIONS.md)
