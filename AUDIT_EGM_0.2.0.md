# Project Wot v0.2.0 — EGM-Hardened Codebase Audit & Remediation Plan

**Scope:** Full-repository codebase consistency, correctness, security, dual-audience HCI, cross-platform (macOS / Linux / Windows), and philosophy audit of Project Wot (`v0.2.0`) across Rust workspace crates (`native/`), Erlang/OTP brain (`apps/`), configurations (`config/`), IDE plugins (`ide/`), installers & build scripts, documentation, and test suites (`test/`).

**Methodology:** Parallel five-subsystem source audit followed by four adversarial EGM hardening reviews:
1. **Hostile Design & Security Critic** (fail-open traps, auth/ACL bypasses, wire compatibility, crypto/sandbox pitfalls)
2. **Skeptical Architect** (YAGNI triage, minimalism, format stability, multi-bug root-cause consolidation)
3. **Inventive Catalyst** (TRIZ resolution of architectural contradictions without invariant compromise)
4. **HCI & Dual-Audience Comprehension Auditor** (human ergonomics, AI agent schema/JSON contract, zero Git/legacy terminology)

---

## 1. Philosophy & Invariant Baseline

Project Wot's core design invariants remain the governing filter for every finding and fix:
- **Dual-audience equality:** First-class HCI usability for human developers (clean verbs, TUI, IDE gutter/blame, three-part fix hints) and deterministic machine operation for AI agents (`--json`, `wot schema`, `wot guide`, exit codes `0..=5`, unambiguous safety metadata).
- **Zero Git workspace leakage:** Zero `.git` directories created inside Wot workspaces; zero `"ours"`/`"theirs"` conflict labels; zero mutating Git verbs exposed on `wot`.
- **Help parity:** Byte-identical `wot --help` and `wot -h`.
- **Fail-closed security & purge guarantee:** Authentication, ACLs, audit logs, delegation grants, and build sandboxes fail closed; `wot purge` leaves zero readable plaintext bytes in `fjall` LSM WAL/SSTables, pack/bao segments, caches, or active workspaces.
- **Single-source truthfulness:** Configurations, CLI schemas, docs, installers, and wire protocols must agree cleanly—no ignored TOML keys, no silent stubs returning `ok`, and no schema drift.

### Baseline Invariants Verified Clean at Audit Time
- Zero `"ours"`/`"theirs"` labels found in UI strings, conflict markers, or runtime code across Rust, Erlang, and IDE plugins.
- Zero mutating Git verbs exposed on the `wot` binary (`wot-git-shim` enforces read-only workspace behavior).
- Byte-identical `wot --help` == `wot -h` verified in `native/wot_cli/src/commands.rs`.
- Golden vectors in `test/vectors/*.json` match deterministic CBOR schemas in `wot_model`.
- Cross-language shard hashing (`shard_for_ref`) and `derived_seq` key layout match between Rust and Erlang.
- Version strings (`0.2.0`) aligned across manifests and workflows.

---

## 2. Subsystem Audit Findings (Deduplicated)

### 2.1 CLI, Workstation, TUI & VCS (`wot_cli`, `wot_workstation`, `wot_tui`, `wot_vcs`)

| ID | Severity | Component / Location | Issue Summary |
|---|---|---|---|
| CW-01 | Critical | `native/wot_cli/src/auth.rs` | `call_brain_op` connects via plaintext `TcpStream` and discards pinned `brain_ed25519_pubkey`; TLS handshake pinning only checks SPKI string in response JSON instead of TLS 1.3 peer cert verification; temp challenge files written in `/tmp`. |
| CW-02 | Critical | `native/wot_cli/src/commands.rs`, `wot_api_srv.erl` | Protocol mismatch: `wot build`, `wot admin flaky clear`, `resolve_change_for_revision`, and `wot admin git` send unrouted `api_call` / `git_import` / `git_export` payloads; `log` expects JSON array instead of `{"entries": [...]}`. |
| CW-03 | Critical | `native/wot_cli/src/commands.rs` | `wot token create` sends `grant_cbor: "{for_user}:{grant_b64}"`, which `wot_grant:parse/1` rejects as `invalid_grant`. |
| CW-04 | Critical | `native/wot_workstation/src/ipc.rs`, `daemon_client.rs` | `is_endpoint_reachable` on Unix only checks `path.exists()`, breaking auto-start on stale `ws_daemon.sock`; `IpcServer::start_with_cookie_value` unlinks existing sockets blindly without probing for a live daemon. |
| CW-05 | Critical | `native/wot_cli/src/git_shim_main.rs` | `$TMPDIR` sandbox bypasses: caller `-c` flags are appended *after* hardened `-c` flags (last-wins override), and `git clone` destination / `--separate-git-dir` paths are not validated inside `$TMPDIR`. |
| CW-06 | Critical | `native/wot_cli/src/commands.rs` | Seven CLI paths (`open`, `review`, interactive `split`, `resolve` TUI, `resolve_change_uuid`, `resolve_change_and_tip`, `resolve_change_for_revision`) open `WorkstationDaemon::open()` directly in-process, contending with `wot _daemon`'s single-writer Fjall lock and desyncing live workspace state. |
| CW-07 | High | `native/wot_cli/src/commands.rs`, `wot_tui/src/resolve.rs` | `wot resolve` TUI `KeepBoth` ignores `ConflictFileItem::resolved_text()` and sends `keep_mine`, silently discarding incoming changes. |
| CW-08 | High | `native/wot_cli/src/commands.rs`, `wot_tui/src/split.rs` | Interactive `wot split` discards selected hunk file contents (`selection.first_files`) and splits entire file paths. |
| CW-09 | High | `native/wot_cli/src/commands.rs`, `wot_tui/src/review.rs` | `wot review` TUI passes empty diff lines and empty comment threads; `try_verdict` lets agent tokens attempt `RequestChanges` even though brain/CLI reject all `approve` verdicts for agents. |
| CW-10 | High | `native/wot_workstation/src/ws_sync.rs` | `wot recover <rev> --dry-run` with dirty working-copy edits passes a `Tree` ID as a `Revision` ID to `three_way_merge_trees`. |
| CW-11 | High | `native/wot_workstation/src/daemon.rs` | `snapshot_working_copy_locked` clobbers `rt.main_seq` to `0` on no-op file touches. |
| CW-12 | High | `native/wot_cli/src/commands.rs`, `ws_sync.rs`, `ops.rs` | `wot sync --rebase` flag is ignored (both workstation and `TlsBrainServer` hardcode `rebase_onto_main: true`). |
| CW-13 | High | `native/wot_workstation/src/ws_sync.rs` | `wot drop` unconditionally fails with `BrainUnreachable` on previously synced changes even when the brain is reachable (or for local undoable drop). |
| CW-14 | High | `native/wot_workstation/src/ws_sync.rs` | `wot diff` returns an empty diff for parentless root changes. |
| CW-15 | High | `native/wot_vcs/src/api.rs` | `submit` ignores `stack: bool`, submitting only the single target change instead of the open ancestor stack. |
| CW-16 | High | `native/wot_vcs/src/sync.rs` | `bundle_import_changes_with_opts` omits `rev.change_id == entry.change_id`, permits overwriting `Landed`/`Dropped` changes, and bypasses `ensure_change_writer`. |
| CW-17 | High | `native/wot_cli/src/daemon_client.rs`, `scm_server.rs` | `wot _daemon` duplicates `ScmServer` and returns raw JSON array for `ScmBlame` instead of `{"lines": [...]}`. |
| CW-18 | High | `native/wot_cli/src/daemon_client.rs` | Daemon restart drops `unmounted_prefixes`, `acl_deny_prefixes`, and `symlink_fallbacks` and stubs `scan_existing_base_entries` to empty, risking spurious deletions on sparse/ACL-denied paths. |
| CW-19 | High | `native/wot_workstation/src/ipc.rs`, `watcher.rs` | Windows `daemon.cookie` lacks owner-only ACL enforcement; `watcher::to_rel_path` uses case-sensitive prefix stripping on Windows. |
| CW-20 | Medium | `native/wot_cli/src/schema.rs` | `approve` marked `safe_for_agents: true`; `history` marked `mutates_state: false`; `review`/`verify`/`watch` lack mixed-mode restrictions; `auth logout` lacks `ensure_not_agent_token`; `pin`/`unpin` ignore `--plain`; `wot guide` omits `recover`, `undo`/`redo`/`recover` `--dry-run`, `auth logout`, `verify --brain`. |
| CW-21 | Medium | `native/wot_cli/src/main.rs`, `commands.rs` | `--json` parity gaps: `main.rs` emits prose stderr on failure; `split` cancel, `resolve` empty/TUI, `open` fallback warning, and `verify --json` leak prose or launch TUI without TTY. |
| CW-22 | Medium | `native/wot_cli/src/commands.rs`, `ws_sync.rs` | `wot approve` human output reads wrong JSON keys; `wot desc <other-rev>` loads `@`'s metadata into editor; `wot recover <k..z>` rejects non-hex; `wot prompt` ignores global `--ws`; `split --dry-run` writes empty tree to store & hardcodes `would_mutate: false`. |
| CW-23 | Medium | `native/wot_vcs/src/api.rs` | `comments` checks ACL on reply `path` instead of thread root's `path` (ACL leak on `path: None` replies); `undo_change` dead unreachable branch; `stage_ws_change` insert gap; `comment` missing rev ownership check; `release_cherry_pick` omits `validate_export_name`. |
| CW-24 | Medium | `native/wot_workstation/src/scm_server.rs`, `watcher.rs`, `local_ops.rs`, `lib.rs` | `scm_server` reads symlinks without `O_NOFOLLOW`, `scm_revert_hunk` drops `+x` bits/misses conflict guard/prompt refresh; `watcher` ignores `.wot-conflict.*` exclusions; `.expect()`/`.unwrap()` panics on corrupt op-log/locks; IO errors map to `Enospc`. |
| CW-25 | Low | `wot_cli`, `wot_tui` | `enter_tui` raw mode leak on `EnterAlternateScreen` error; `--version` matched inside git-shim subcommand args; `sk-` hardware key filename heuristic; `auth.rs::read_framed` truncated EOF; `editor.rs` whitespace split breaks quoted tool paths; `session.json` slice panic; `completions`/`manpages` skip `cli_command()`; dead `collect_conflict_items_unused_stub`; unwired `wot_tui::log_graph` (`wot graph --tui`). |

### 2.2 Core Model, Proto, Store, Merge, Revset, Search, Derived & Engine

| ID | Severity | Component / Location | Issue Summary |
|---|---|---|---|
| CS-01 | Critical | `native/wot_merge/src/three_way.rs` | Divergent rename (`a -> b` vs `a -> c`) places base in both `patched_base` slots, causing `merge_single_entry` to see reciprocal deletions and silently delete both files with zero conflicts. |
| CS-02 | High | `native/wot_merge/src/three_way.rs` | Explicit `MergeBaseSpec::Revision(bid)` is blindly overwritten by `find_common_base` when `predecessors` is non-empty, pulling unrelated history into explicit rebases. |
| CS-03 | High | `native/wot_store/src/verify.rs` | Tree DFS uses a single visited set for cycle detection, failing `wot verify` with false-positive `"cycle detected in tree"` whenever two sibling subtrees share identical content-addressed `TreeObject` IDs. |
| CS-04 | High | `native/wot_store/src/pack.rs`, `purge.rs` | `put_obj_at` skips refreshing `created_ns` on existing objects (breaking GC grace protection) and checks `is_purged` outside the shard/purge lock (TOCTOU resurrection); concurrent `purge_blob_with_chunks` races on `epoch` allocation and unsafe `raw_len > 1 MiB` skip; `StoreBackend::purge_object` is not overridden on `FjallPackStore`. |
| CS-05 | High | `native/wot_model/src/paths.rs`, `objects.rs` | Case-sensitive `.wot-ws` check permits `.WOT-WS`/`.wot-ws.`/HFS+-ignorable bypasses on APFS/NTFS; `ActionObject::validate` allows `..`, backslashes, and drive letters in `relative_cwd` and skips validating `declared_outputs`. |
| CS-06 | High | `native/wot_derived/src/blame.rs` | Stores plaintext `texts [tstr]` directly in `KvPartition::Derived` in `fjall` (violating no-plaintext-in-`fjall` purge invariant); `match_slice_range` misattributes hunks when pre-trim `m * n > 250_000`. |
| CS-07 | High | `native/wot_revset/src/eval.rs` | Recursive `sort_topological_desc::compute_gen` overflows the Rust call stack on deep linear histories. |
| CS-08 | High | `native/wot_engine/src/main.rs`, `dispatch.rs` | `wot-engine` hardcodes `VcsConfig::default()` (never loads `acls.toml` or `wotd.toml`); `purge_blob` only scrubs single `repo` and misses `SCIP`, `owners`, `pkg_graph`, `SccacheCache`; multi-frame `api_call` emits trailing frames after `FrameTooLarge` error frame (desyncing `wot_port`); `uploads` keyed solely by `ObjectId` (cross-caller upload hijack + memory leak). |
| CS-09 | Medium | `wot_merge`, `wot_store`, `wot_model`, `wot_proto`, `wot_derived`, `wot_search`, `wot_revset` | Rename-vs-delete drops deletion without conflict; `ActionResult.core.action_id` omitted in GC children & `verify`; `InvalidObjectTag` unreachable in `verify`; `.bao` purge residue & `ref_logs` chain continuity/orphans missed by `verify`; `ActiveSegment::append` `.bao` partial state; `get_obj_with_bao` missing compaction retry; `LooseStore` mutates RAM before persist; NTFS ADS & chained symlinks in `paths.rs`; `BaoStreamVerifier::new` unbounded allocation / 32-bit truncation; `wot_search` indexes purged 32-byte ID; `scip` ignores chunked `.scip > 4 MiB`; `wot_revset` `k..z` export-name staleness & `:`/`-`/`.` lexing. |
| CS-10 | Low | `wot_merge`, `wot_model`, `wot_proto`, `wot_engine` | Human-to-peer conflict label prints `"agent: <kz>"`; binary serde `Deserialize` asymmetry on `Sha256Id`/`ChangeId`; `read_frame` `EINTR` & `Frame::from_header` JSON check; `ChunkObject::object_id` validation; `ConflictSide::sort_cmp` tie-breaker; `DelegationGrant::prefix_contains` normalization; `WireOp::PutObjStart` missing `caller_principal`; double `flush_objects` in `cas_batch_ref_commit`. *(Note: `ref_genesis_sha256` keeps frozen `wot-ref-genesis-v1` and eliminates ambiguity via `wot_model::validate_repo_id`.)* |

### 2.3 Erlang/OTP Brain (`wot_core`, `wot_api`, `wot_cli_bridge`, `config/`, `scripts/`)

| ID | Severity | Component / Location | Issue Summary |
|---|---|---|---|
| EB-01 | Critical | `apps/wot_api/src/wot_api_srv.erl`, `wot_grant.erl` | Authorization bypasses: `is_machine_only_op` skipped for agent callers; `wot_grant:is_forbidden_agent_op` misses `exec_run`/`ws_*`/`action_cache_store`/`evict_cache`/`disk_stat`/`notify_direct_push`; `check_repo_allowed(_, undefined)` returns `true`; missing agent `grant` fails open to `full_user_grant()`; `authenticate_caller` / `verify_live_ctx` fail open on `not_found`; `protected_paths` read from client `Args`; `handle_machine_hello` trusts spoofed `machine_id` and `max(BrainEpoch, ClientEpoch)`. |
| EB-02 | Critical | `apps/wot_core/src/wot_gc.erl`, `wot_api_srv.erl` | `wot_gc:run_sweep` reads only atom keys while `wot_api_srv` passes binary keys, dropping `roots`/`lease_ids`/`repos` -> total data wipe! `collect_configured_roots` also only checks `main` heads and fails open (`[]`) on error. |
| EB-03 | Critical | `apps/wot_api/src/wot_audit.erl`, `dispatch.rs` | `wot_audit` falls back silently to `/tmp` on default `config/wotd.toml`; `wot-engine` constructs `WotVcsEngine` with `NullAuditSink` dropping engine-side audit events. |
| EB-04 | Critical | `apps/wot_api/src/wot_auth.erl`, `wot_gc.erl`, `wot_change.erl` | Restart state loss: `wot_auth` doesn't hydrate ETS from `wot-engine` before accepting traffic (breaking all paired mTLS machines, reopening `init_brain`, dropping `parent_sha256`/`session_id` transitive revocation); `wot_gc` resets `purge_epoch = 0, tombs = []` on restart. |
| EB-05 | Critical | `apps/wot_core/src/wot_land.erl` | `land_intent` allocates a new `BatchId` in `dispatch_batch_now`, leaving original `state = 0` intent orphaned so restart recovery unlocks already-landed changes back to `open`; multi-item `state = 1` recovery re-lands earlier items; `next_batch_id` resets on restart. |
| EB-06 | Critical | `wot_api_srv.erl`, `wot_auth.erl`, `wot_land.erl` | ACL & owner gaps: `status` queries `wot-engine` as `@brain` (bypassing ACLs); `approve` omits `check_owner_action`; `narrow_grant_by_acl_rules` omits denied parent when child subpath is readable; `user_matches_owners` misses `"*"` wildcard. |
| EB-07 | High | `wot_api_srv.erl`, `wot_auth.erl`, Rust clients | Wire protocol mismatches (`sync_push` `pack_stream`, `sync_pull` multi-frame reply, `sccache_get` SHA-256 JSON vs BLAKE3 CBOR + payload bytes, unrouted owner/machine ops, `ssh-keygen` `sha512` vs `sha256`); pre-auth unbounded `stream_chunks`, unsupervised connection spawns, missing `try/catch` in `conn_frame_loop`, `0600` missing on Unix socket; silent binary file corruption in `unpack_maybe_bao_packet` sniffing `0x00`/`0x01`; fail-open `check_item_owners` / `run_checks_on_items`, `wot_change` `is_root_owner` (`[]` -> `true`), `wot_cli_bridge` missing OTP app/supervisor, non-atomic `append_batch`, `wot_ra_machine` missing `{kv_delete, _, _}` & leader sync gaps. |
| EB-08 | High | `wot_ref.erl`, `wot_ref_writer.erl`, `wot_sup.erl`, `wot_land.erl` | Circular synchronous deadlock between `wot_ref` (`gen_statem`) and `wot_ref_writer` (`gen_server`) on `main`; split-brain `wot_git_port` on `<DataDir>/git_store` separate from `wot_engine_port` on `<DataDir>`; `wot_api_srv` `ws_*` and `wot_place:evict_cache` fake `ok` stubs. |
| EB-09 | Medium | `config/sys.config`, `wotd.toml`, `wot_app.erl`, `wot_port.erl`, `wot_derive.erl`, `scripts/` | `sys.config` overrides `wotd.toml` keys; dead/unwired keys in `wotd.toml`; `tokens_file` accepted over TLS; `wot_auth:check_no_agent_token` reads daemon env; `user_add` overwrites existing users; `?TAB_CHALLENGES` leaks memory; machine cert lacks Ed25519 OID check; `load_or_generate_ed25519_key` overwrites unreadable keys; `wot_sup` silently drops engine when default `/var/lib/wotd` unwritable; Windows pre-compile skips sibling binaries; `wot_port` missing `req_id` verification & fast-crash loop when `HasPending == true`; `wot_derive` waiter wakeups. |
| EB-10 | Low | `apps/wot_core`, `apps/wot_cli_bridge` | Unchecked `binary_to_atom` in error mappers; `wot_grant:is_mutating_method` misclassifies read-only ops & drops `fs.ro`; `wot_change` `*` glob crosses `/`; `wot_ref:cold` missing `state_timeout`; `wot_radar` ignores `window_secs`; synchronous subscriber callbacks in `wot_events`. |

### 2.4 Git Bridge, Node/Sandbox, Cache Mount & REAPI (`wot_git`, `wot_node`, `wot_cache_mount`, `wot_reapi`)

| ID | Severity | Component / Location | Issue Summary |
|---|---|---|---|
| BN-01 | Critical | `native/wot_node/src/main.rs` | `WsOpen` fails OPEN to `DelegationGrant::full_user_grant()` on JSON deserialization error. |
| BN-02 | Critical | `native/wot_node/src/sandbox_linux.rs`, `sandbox.rs` | Linux `bwrap` exposes `--ro-bind /etc /etc` (exposing `/etc/wot-node/{exec,node}.key`), drops `DenyRule::Basename` (`ws_daemon.sock`, `scm.sock`), and skips seccomp. |
| BN-03 | Critical | `native/wot_node/src/lib.rs` | Unsandboxed `exec_run` follows intermediate directory symlinks in `declared_outputs` (host key exfiltration) and fails `TreeObject::validate` on nested output paths. |
| BN-04 | Critical | `native/wot_node/src/lib.rs` | `ws_sync` (`to_state_map`) ignores `DelegationGrant` read allowlists (`ro_prefixes`/`rw_prefixes`), checking only `deny_prefixes`. |
| BN-05 | Critical | `native/wot_reapi/src/server.rs` | Complete absence of Bearer authentication and `instance_name` ACL checks on all `ContentAddressableStorage` and `ByteStream` RPCs. |
| BN-06 | Critical | `native/wot_reapi/src/digest_map.rs` | Hand-rolled non-constant-time Ed25519 implementation (`if bit == 1` secret branching, unzeroized keys) instead of `ed25519-dalek`. |
| BN-07 | High | `native/wot_git` | Tree DAG bomb `u64` wraparound bypasses `MAX_TREE_ENTRIES` + OOM; unquoted `remediation_command` shell injection; `worker.rs` mid-stream chunk desync & unbounded `chunks`. |
| BN-08 | High | `native/wot_node` | `HelperStatus` hardcoded `enforced: true` before `exec()`; Landlock grants writable `/dev` & misses symlinked system dirs & `BestEffort` net flag; seccomp skips `AF_UNIX`/`AF_VSOCK`; `ws_snapshot` ignores `allows_write`, TOCTOU `fs::read`, regresses `mtime_ledger`, accepts traversal in `ws_id`; `VirtioGuestProjector::scrub_on_purge` fail-open `_ => {}`; `SandboxReceipt::ephemeral_vm` is `pub`; `dep_fetch` blocklist bypassed by interpreters/`npx`; Seatbelt uses `(allow default)`. |
| BN-09 | High | `native/wot_cache_mount` | `local_purge_epoch` persisted *before* workspace scrubbing; duplicate cross-tier entries & evicted-blob scrub gaps; `SccacheProxy` leaks across `acl_domain_hash` locally, lacks `read_line`/`PUT` OOM caps, races `.tmp`, uses stale capability snapshot; Windows ReFS `cow.rs` cluster alignment/0-byte/probe-race bugs. |
| BN-10 | High | `native/wot_reapi` | `ByteStream::Write` unbounded in-memory leak & 0-byte `QueryWriteStatus` miss & 32-bit truncation; `ActionCache` `do_not_cache` read bypass, $O(\text{depth} \times \text{repo\_size})$ Directory rehashing, mutate-on-read, `Action`/`ActionResult` CAS pollution, `TreeEntry.size = 0` divergence, `NodeProperties.unix_mode` wire-incompatible `uint32` vs `UInt32Value`, unverified CAS output existence/size. |
| BN-11 | Medium | `wot_git`, `wot_node`, `wot_cache_mount`, `wot_reapi` | Sanitizer missing `ObjKind` check; `.wot-ws.` trailing dot/space & chained symlinks; >64 native commits SHA-256 fallback; `import.rs` rewind/divergence on known tip; `QuotaMonitor` race & PGID recycling & Windows kill no-op; `plain.rs` `.take`/depth/`.wot-ws` checks; `mtime.rs` `O_NOFOLLOW`/Windows readonly; `staging.rs` `EXDEV`/counter; `MtlsBrainClient` `total_len` OOM & missing `req_id` check; Windows `SingleUseSandbox` Job Object timeout leak; `REAPI` `output_directories: [""]`, `output_node_properties`, `parse_write_resource_name` `rposition`. |

### 2.5 Docs, IDE Plugins, Installers, Packaging, CI & Tests

| ID | Severity | Component / Location | Issue Summary |
|---|---|---|---|
| DI-01 | Critical | `install.ps1` | Single-entry Windows User `PATH` (`$parts` unwrapped scalar in PowerShell) concatenates without `;` (corrupting `PATH`) and throws `PropertyNotFoundException` under PS 5.1 `Set-StrictMode -Version Latest`. |
| DI-02 | High | `ide/vscodium-wot`, `ide/neovim-wot`, `daemon_client.rs`, `scm_server.rs` | Both IDEs fail inline blame (`ScmBlame` array vs `{lines}`), always show `main@0` (`ScmStatusReport` missing `main_seq`), and probe non-existent Windows pipe names via `existsSync`/`fs_stat`. |
| DI-03 | High | `install.sh`, `Makefile` | In-place `cp` onto running `wot` fails with `ETXTBSY` on Linux (or risks Mach-O signature invalidation on macOS) while `wot _daemon` is running; needs sibling staging + atomic `mv -f`. |
| DI-04 | Medium | `ide/vscodium-wot`, `ide/neovim-wot` | Broken Codicon `$( alert )`, `encodeURI` corrupting `?`/`#` filenames, wrong offline tooltip, case-sensitive Windows drive-letter/path prefix comparisons. |
| DI-05 | Medium | `README.md`, `AGENTS.md`, `FEATURES.md`, `docs/*`, `test/t/*`, `.github/workflows/ci.yml` | `README.md` Homebrew heading shows `install.sh`; `AGENTS.md` hardcodes author local path & outdated outside-ws hint; `FEATURES.md` says `45` (actually `46` with `recover`); `docs/agent-guide.md` omits `mode` on `st`; `test/t/GIT_COVERAGE.md` has swapped suites & non-existent `heads()`; `test-lib.sh` `SANDBOX_ENFORCED` Linux prereq is tautological; leaked `§N.M` plan section refs in public docs; missing IDE runtime & PS 5.1 PATH tests in CI. |
| DI-06 | Low | `test/t/t0010`, `t0100`, `t4000`, `test-lib.sh` | Tautological `ws_sym/.git/.git` check after `cd ws_sym`; `PYTHON3` prereqs inside test body; stale `t4000` description. |

---

## 3. EGM Hardening Analysis

### 3.1 Hostile Design & Security Guardrails
1. **Never route raw `api_call` externally:** Routing `api_call` straight to `wot-engine` bypasses `wot_api_srv` authz, owner checks, protected-path validation, and audit logging. Only explicit typed top-level ops (`build`, `flaky_clear`, `set_push_policy`, `log`, `git_import`, `git_export`, `action_cache_lookup`, `action_cache_store`, `get_obj_*`) may be dispatched, each explicitly classified across `is_machine_only_op`, `is_owner_action_op`, `is_mutating_method`, and ACL narrowing. `get_obj_*` and `fetch_obj` remain machine-only.
2. **Real TLS 1.3 Pinning & SSHSIG Compatibility:** Checking `brain_spki_sha256` inside a JSON challenge response is defeated by MITM unless `TlsBrainClient` pins the Ed25519 SPKI inside `rustls` `ServerCertVerifier` during handshake. No plaintext TCP fallback is permitted. `ssh-keygen -Y sign` pipes challenge bytes via stdin/stdout (zero `/tmp` files) passing `-O hashalg=sha256` when supported, while server SSHSIG verification accepts `{sha256, sha512}` explicitly (never `sha1`).
3. **Eliminate Binary Framing Sniffing (`unpack_maybe_bao_packet`):** Never infer Bao framing from payload bytes (`0x00`/`0x01`); drive framing exclusively via explicit wire header metadata (`encoding: "bao_v1"`).
4. **Preserve Frozen `wot-ref-genesis-v1`:** Changing `ref_genesis_sha256` would invalidate all existing `ref_logs` chains across Rust and Erlang. Keep `wot-ref-genesis-v1` untouched and enforce a strict `wot_model::validate_repo_id` (`^[A-Za-z0-9._-]{1,128}$`) at all store/API boundaries to eliminate concatenation ambiguity cleanly without storage breakage.
5. **macOS Seatbelt `(deny default)` + `dep_fetch` Allowlist:** Flip macOS Seatbelt from `(allow default)` to `(deny default)` with a concise system/toolchain allowlist and trailing `(deny ...)` rules for `control_dir` and `fs_deny` (matching Seatbelt last-match-wins semantics). Replace `dep_fetch`'s blocklist with an explicit package-manager allowlist (excluding `npx` and shell/interpreter binaries).
6. **Crash-Safe Fail-Closed Store & `wotd` Recovery:** Add store-wide `purge_lock` + shard lock ordering in `FjallPackStore`; abort `wot_gc` on root-enumeration failure or empty roots; hydrate `wot_auth`/`wot_gc` before listeners open; persist `BatchId` consistently in `wot_land` and make multi-item `state = 1` recovery idempotent per item; fail closed on `wot_audit` without silent `/tmp` fallback (test suites use explicit `{allow_ephemeral_audit, true}`).

### 3.2 Architecture & Minimalism Consolidations (6 Root-Cause Cleanups)
1. **Single TLS Brain Client (`wot_cli::auth` -> `wot_workstation::TlsBrainClient`):** Delete `auth.rs`'s plaintext TCP client; add generic `call_op` + Unix socket transport to `TlsBrainClient`.
2. **Single SCM Server (`daemon_client.rs` -> `ScmServer::start`):** Delete the duplicated `scm.sock` dispatcher in `wot _daemon`, fixing `ScmBlame` `{lines}` divergence at the source.
3. **Single Ed25519 Implementation (`wot_reapi` -> `ed25519-dalek`):** Delete 243 lines of hand-rolled non-constant-time Ed25519; use workspace `ed25519_dalek` with `verify_strict`.
4. **Single-Writer Daemon Boundary (`wot_cli::commands` -> `DaemonClient`):** Eliminate all 7 direct `WorkstationDaemon::open()` calls in daemon mode (TRIZ #3).
5. **Single Authoritative Brain Store (`wot-engine` links `wot_git`):** Eliminate `wot_git_port` and `<DataDir>/git_store` split-brain (TRIZ #2); pass `--config`/`--acls` directly to `wot-engine` so `wotd.toml` and `acls.toml` are enforced honestly in Rust.
6. **REAPI Proto Conformance (`NodeProperties.unix_mode` -> `UInt32Value`):** Replace wire-incompatible `uint32 unix_mode` with inline `UInt32Value` matching official REAPI v2.

### 3.3 Six TRIZ Contradiction Resolutions
1. **Blame Cache vs. Purge Invariant (`wot_derived/src/blame.rs`):** Replace CBOR key `3: texts [tstr]` with `3: blob_id_bstr(32)`; hydrate lines on demand from pack CAS via `load_full_blob_bytes(store, &blob_id)?` (propagating `StoreError::Purged` on target purge and halting history walk cleanly on ancestor purge). Zero object plaintext ever enters `fjall`.
2. **Single-Writer Fjall vs. `wot-git` (`wot_sup.erl`, `wot_engine`, `wot_git`):** Expose `wot_git::worker::dispatch_git_op` and link `wot_git` directly into `wot_engine`, committing `objects + git_map + main_seq + ref_heads["main"]` atomically in the single authoritative `FjallPackStore`. Keep standalone `wot-git` binary strictly for offline CLI usage.
3. **`wot _daemon` Single-Writer Lock vs. CLI Interactive/Metadata Ops:** Add `WsCmdAction::Open` and `WsCmdAction::ResolveRef` plus `{list_items: true}` on `Split` and `{list_conflicts: true}` on `Resolve`. Daemon executes all store reads/writes under its single writer; CLI handles TUI/formatting over IPC; `--plain` stays daemonless.
4. **`wot_ref` ⇄ `wot_ref_writer` Deadlock:** Invert the reverse dependency into an asymmetric DAG: `wot_ref` calls `wot_ref_writer` synchronously, while `wot_ref_writer` notifies `wot_ref` monotonically via non-blocking `gen_statem:cast` (`notify_committed/5` with `Seq > CurSeq` guard) before replying to `append_batch` callers.
5. **Linux `bwrap` `/etc` Tooling vs. Node Keys:** Bind host system roots normally to preserve `/etc` symlinks, then over-mount every `deny_paths` target inside mounted roots (`--ro-bind <empty_ro_dir>` for dirs like `/etc/wot-node`, `--ro-bind /dev/null` for key/socket files), expand `DenyRule::Basename`, and attach `bwrap --seccomp <fd>`.
6. **`wot_reapi` `Directory` Round-Trip Without $O(\text{depth} \times \text{repo\_size})$ Rehashing or CAS Pollution:** Scope `ReapiDigestMap` strictly to `BlobObject`s (drop `Directory` overwrite + `Action`/`ActionResult` inserts); compute `(ObjectId, u64)` recursive byte totals bottom-up in `import_directory_recursive` and `StagedDir::materialize` to match `wot_git`/`wot_merge`; use single-pass post-order DFS in `export_tree_bottom_up` storing small `Directory` proto `BlobObject`s for $O(1)$ verified reads.

### 3.4 Dual-Audience HCI & `--json` Contract
- **Exit codes & JSON errors:** When `--json` is passed (including syntax/clap errors), `stderr` emits a single JSON error object (`{"ok": false, "exit_code": ..., "error_name": ..., "wire_code": ..., "reason": ..., "context": [...], "next_cmd": ...}`) and `stdout` stays empty (except `wot verify --json` on findings, which prints `VerifyReport` JSON on `stdout` and JSON error on `stderr`).
- **`COMMAND_CATALOG` accuracy:** Add `requires_user_session` and `agent_restrictions`; fix `approve` (`safe_for_agents: false`), `auth logout` (`ensure_not_agent_token`), `history` (`mutates_state: true`), `review` (`mutates_state: true` + agent TUI restriction), `verify`/`watch` restrictions, and `pin`/`unpin` `--plain` guard.
- **No silent data loss in TUIs & daily CLI:** Wire real `KeepBoth` merged bytes in `wot resolve`, hunk-level `first_file_contents` in `wot split`, populated diff + comment threads + full agent verdict guard in `wot review`, `"change: <kz>"` peer labels in `conflict.rs`, `Recover` `k..z` + dirty-WC dry-run, root-change `diff`, `sync --rebase`, undoable `drop` on synced open changes, `submit --stack`, `desc <other-rev>`, `wot approve` output, `wot prompt --ws`, `daemon.rs` `main_seq` preservation, and `wot graph --tui`.

### 3.5 Explicitly Deferred Items (Documented in `DECISIONS.md`)
- **`wot_revset` lazy query planner:** Defer rewriting `Evaluator::load` into an incremental iterator engine to a dedicated scaling pass; keep history-bounded evaluation documented while fixing recursive stack overflow and `k..z` staleness now.
- **Full distributed `wot_place` remote-node RPC scheduler:** Keep `wot_place` strictly as the brain-side placement/state registry and fail closed (`not_implemented`) on remote `ws_*` / cache eviction calls outside explicit test mocks rather than inventing an unrequested cluster RPC protocol.
- **Mode B (`post_submit`) production switchover:** Remains gated behind production queue telemetry (`DECISIONS.md` Q5), while fixing fail-open check runners and `land_intent` recovery invariants now.

---

## 4. Verification Matrix

All remediation steps must pass the full verification gate on clean build + test runs:
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace` (including new regression tests across `wot_model`, `wot_proto`, `wot_store`, `wot_merge`, `wot_derived`, `wot_revset`, `wot_git`, `wot_node`, `wot_cache_mount`, `wot_reapi`, `wot_vcs`, `wot_workstation`, `wot_cli`)
- `cargo build --release --bins`
- `rebar3 compile && rebar3 dialyzer && rebar3 ct`
- `prove -j4 test/t/t[0-9]*.sh`
- `cd ide/vscodium-wot && npx tsc --noEmit` + Node SCM loopback + Neovim Lua syntax check
- CLI `--help` == `-h` byte identity, zero `"ours"`/`"theirs"`, zero `.git` workspace creation, zero disallowed references
