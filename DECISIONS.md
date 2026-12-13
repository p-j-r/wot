# Project Wot — Decisions, Measurements & Deviations Log

This document records every architectural decision, dependency resolution, open-question measurement (`Q1`–`Q13`), platform adaptation, and deviation from [`wot-version-control-plan-v7.md`](../wot-version-control-plan-v7.md) made during implementation of milestones `G0`–`G9`.

---

## 1. Environment & Resolved Toolchain / Dependencies

### Host Toolchain Verified
- **Rust:** `rustc 1.94.1`, `cargo 1.94.1`, workspace `edition = "2024"`, `resolver = "3"`.
- **Erlang/OTP & Rebar3:** Installed via Homebrew — `Erlang/OTP 29` (`erts 17.1.3`), `rebar 3.28.1`. Verified compilation on OTP 29 for Hex packages `telemetry 1.4.3`, `tomerl 0.5.0`, `ra 3.3.0`, `proper 1.5.0`, `meck 1.2.0` (`rebar3_lint 6.0.0` also available).

### Locked Rust Workspace Versions (`native/Cargo.toml`)
Resolved directly against crates.io on `2026-12-13`:
- Hashing & streaming: `blake3 = "1.8.9"`, `bao-tree = "0.17.0"` (`chunk_log = 6`, 64 KiB chunk groups), `fastcdc = "5.0.0"`, `crc32c = "0.6.9"`, `zstd = "0.14.5"`, `ciborium = "0.2.2"`, `fjall = "3.1.13"`.
- Crypto & IDs: `ed25519-dalek = "3.0.0"`, `sha2 = "0.11.3"`, `ssh-key = "0.7.0"` (`ed25519` feature), `uuid = "1.29.3"` (`v7`, `serde`), `rand = "0.10.5"`, `hex = "0.4.3"`, `base64 = "0.23.1"`.
- Git, diff, regex, globs: `gix = "0.90.0"` (`rust-version = 1.88`; note `0.91.0` requires `rustc 1.95` while host toolchain is `1.94.1`, so `0.90.0` is locked at G0/G1 per §18.2), `regex = "1.13.2"`, `similar = "3.3.0"`, `globset = "0.4.22"`.
- Async, TLS, gRPC: `tokio = "1.54.2"`, `tokio-util = "0.7.20"`, `tokio-rustls = "0.26.6"`, `hyper = "1.13.1"`, `rustls = "0.23.49"` (note: `0.24.0-dev.3` exists as dev pre-release; pinned stable `0.23.49` for `tokio-rustls 0.26.6` compatibility), `rcgen = "0.14.12"`, `x509-parser = "0.18.1"`, `tonic = "0.14.10"`, `tonic-prost = "0.14.10"`, `tonic-prost-build = "0.14.10"`, `prost = "0.14.6"`.
- CLI, TUI, FS, IPC: `clap = "4.6.10"`, `clap_complete = "4.6.12"`, `clap_mangen = "0.3.4"`, `ratatui = "0.30.2"`, `crossterm = "0.29.0"`, `notify = "9.0.0"`, `toml = "1.2.3"`, `unicode-normalization = "0.1.26"`, `interprocess = "2.4.11"`, `walkdir = "3.1.1"`.
- Platform crates: `nix = "0.32.0"`, `landlock = "0.4.8"`, `seccompiler = "0.5.0"`, `libc = "0.2"` (pinned stable `0.2` series rather than `1.0.0-alpha.5`), `windows-sys = "0.101.0"`.
- Testing: `proptest = "1.12.0"`, `tempfile = "3.27.0"`.
- **Plan Note (`similar` crate):** `similar 3.3.0` includes `similar::merge::TextMerge` under its default `text` feature, but it operates on `&str` only and treats adjacent non-overlapping line replacements as conflicts. `wot_merge/src/three_way.rs` implements 3-way line merging directly on top of `similar::TextDiff` (`Algorithm::Histogram` with indent heuristics + non-UTF-8 byte-line fallback) so arbitrary non-binary bytes merge cleanly and adjacent non-overlapping edits do not conflict.
- **G0 Crate API & Format Decisions:**
  - `bao-tree 0.17.0` (`BlockSize::from_chunk_log(6)`, 64 KiB): `BaoTree::blocks() == 1` when `size <= 65536`, producing `0` outboard bytes at exact 64 KiB and non-zero outboard data starting at `size > 65536`. `bao_chunk` streams cleanly enforce chunk bounds and abort at the exact corrupted `ChunkIdx`.
  - `ssh-key 0.7.0`: `SkEd25519` appends `[flags: u8, counter: u32/big]` (5-byte trailer, 69 bytes total) onto `Signature::as_bytes()`, with `UP = 0x01` and `UV = 0x04`. `SshSig::sign_prehash` does not construct synthetic `SkEd25519` blobs, while `PublicKey::verify` verifies `sha256(app) || flags || counter_be || sha256(SSHSIG_signed_data)`.
  - `uuid 1.29.3`: `Uuid::now_v7()` embeds a 42-bit monotonic counter (MSB=0) in `rand_a` + top 30 bits of `rand_b`, which would cluster same-millisecond `k..z` prefixes. `ChangeId::new_v7()` therefore uses `Uuid::new_v7(Timestamp::from_unix(NoContext, secs, nanos))` so all 74 random bits come from CSPRNG; scale test (1,000,000 stored IDs) measured `median_len = 4, max_len = 6` at 1,000 open and `median_len = 4, max_len = 7` at 10,000 open with `0` ambiguities and passing same-ms chi-squared uniformity.
  - Custom CBOR vs `ciborium 0.2.2`: `ciborium` sorts `CanonicalValue` keys RFC 7049 length-first and allows non-shortest ints / floats / indefinite lengths / nulls on decode. `wot_model::cbor` implements a strict RFC 8949 §4.2.1 Core Deterministic CBOR codec (shortest forms, bytewise key order, no floats, omitted `None` optionals) cross-checked against `ciborium`.
  - Unicode 16.0.0 Case Folding (`wot_model::casefold`): Built from `ucd-generate case-folding-simple ucd-16.0.0` (1,484 mappings across 1,454 classes) combined with `unicode-normalization 0.1.26` NFC.

---

## 2. Wire Protocol, Schema & Storage Engineering Decisions

- **`eh` §2.2 Framing:** Strict 8-byte binary header `<<FrameLen:32/big, JsonLen:32/big, JsonHeader:JsonLen/binary, RawPayload/binary>>`, bounded to `4 MiB` for control frames and `1 MiB` for stream chunks. Erlang External Term Format (`<<131, ...>>`) frames and oversized length prefixes are rejected prior to heap allocation.
- **Golden Constants Preserved:**
  - Pack segment header magic: `GRVPACK1`
  - Pack record magic: `GREC`
  - Companion Bao record magic: `GBAO`
  - Bundle magic: `GRVBNDL1`
  - Domain separation labels: `wot-auth-v1`, `wot-login-v1`, `wot-ref-log-v1`, `wot-ref-genesis-v1`, `wot-action-result-v1`
- **`fjall 3.1.13` KV & Pack Engine (`wot_store`):** `fjall 3.x` exposes `Database::keyspace(name, ...)` (replacing 2.x "partitions"); all 28 §20.1 keyspaces reside in one `Database` instance with atomic `PersistMode::SyncAll` cross-keyspace batches (`db.batch().durability(Some(PersistMode::SyncAll))`) guaranteeing objects-before-refs `fsync` ordering. Object bytes are never stored inline in `fjall`. Pack segments default to `64 MiB` (`segment_max_bytes = 67108864` per Q4 below); `.bao` companions hold `GBAO` records for `raw_len >= 64 KiB` (`outboard_len == 0` at exact `64 KiB`).
- **`wot_git` Metadata Round-Trip Extensions:** Forward `git_map` records (`0x01`) include an optional key `5?: raw_message_bstr` when commit messages are not valid UTF-8, and `canonical_git_extra` (`git_meta_hash`) records pseudo extra headers `wot-committer`, `wot-author-raw`, `wot-committer-raw`, and `wot-message-blake3` when git author/committer differ or are raw non-UTF-8 so `git_sha1 <-> wot_id` stays strictly 1:1. `main_seq` tracks the `--first-parent` line.
- **Wave 3a-1 Storage/Sandbox/API Mechanics:**
  - `wot_vcs` stores ratified check run summaries under `KvPartition::Derived` `kind = 7` (`DERIVED_KIND_CHECK_RUNS`), uses `UploadTicket` leases (`put_upload_lease`/`take_upload_lease`) for streamed agent `WriteBytes` commits so agents cannot supply raw arbitrary object hashes, and stores `ssh-key` + `sha256` challenge nonces bound to `brain_spki_sha256`.
  - `wot_cache_mount` implements cross-platform clone isolation (`libc::clonefile` on macOS, `FICLONE` on Linux, ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` on Windows, plain copy fallback — never hardlinks) and physical `[PURGED]` checkout scrubbing across cache tiers, staging, CoW checkouts, overlays, and simulated guest `ext4` disks.
  - `wot_node` separates `WorkspaceMode::AgentManaged` (`4 GiB` soft / `16 GiB` hard `killpg`) from `WorkspaceMode::UserWorkstation` (exempt from hard kill) and signs `ActionResultObject`s only when both `sign_results` capability and single-use sandbox provenance hold.
- **Wave 3a-2 Workstation, TUI, REAPI & IDE Extensions:**
  - `wot_workstation` + `wot_tui` implement single-writer `local_store`, per-workspace `local_ops` undo/redo journal, post-sync compensating forward revisions, `prompts/<ws_id>.bin` atomic prompt files (`75 us` p99 read latency vs `<= 5 ms` target), `SO_PEERCRED`/`LOCAL_PEERCRED` + cookie IPC, `notify` hint + stat fallback guarded by `ws_lock`, `scm-server` (`scm_status = 3 ms`, `scm_hunk_diff = 1 ms` vs `<= 25 ms`), `GRVBNDL1` bundles, and 4 `ratatui` TUI screens with origin labels and zero `"ours"`/`"theirs"`.
  - `wot_reapi` compiles standard REAPI v2 (`Capabilities`, `ContentAddressableStorage`, `ActionCache`) and `google.bytestream.ByteStream` via `tonic_prost_build` with `acl_domain_hash` + `sign_results` enforcement over `KvPartition::ReapiDigestMap`.
  - `ide/vscodium-wot` (`extension.ts`) and `ide/neovim-wot` (`init.lua`) operate purely over `scm.sock` / named pipes with zero `.git` dependency and zero external npm dependencies (verified via Node v26.8.1 live socket loopback and Lua 5.1/LuaJIT AST parse).
- **Wave 3b User CLI & Read-Only Git Shim (`wot_cli`):**
  - `wot` implements §21.3 orthogonal non-destructive verbs with zero git CLI verbs, zero `ours`/`theirs`, plain-English 3-part fix hints, SPKI-bound challenge + `sk-` SSHSIG support (`wot-login-v1`), `EH_TOKEN` user-login refusal (`exit 3`), and §21.3 exit codes `0..5`.
  - `wot-git-shim` answers read-only workspace queries (`WOT_REV`/`.wot-ws`), refuses mutating git subcommands, and validates `$TMPDIR` real git paths component-by-component with `O_NOFOLLOW` while stripping all `GIT_*` override variables.
  - Observed `wot prompt` latency (`prompts/<ws_id>.bin` direct binary reader): `p99 = 1.056 ms` (debug) / `0.297 ms` (release) — well within the `<= 5 ms` target; warm subprocess `wot prompt` median = `2.686 ms` (release; cold-exec outlier `249 ms` on macOS process spawn, see Q11 note).
- **Wave 4 Erlang/OTP Brain & Harness Bridge (`wot_core`, `wot_api`, `wot_cli_bridge`):**
  - Compiled cleanly on Erlang/OTP 29 (`rebar 3.28.1`) with `warnings_as_errors` and assembled `_build/default/rel/wotd` (`telemetry 1.4.3`, `tomerl 0.5.0`, `ra 3.3.0`).
  - `wot_core`: 14 modules implementing `eh` §2.2 port framing + safe ETF/oversize port reset (`wot_port`), SHA-256 `shard_for_ref/2` matching Rust (`wot_ref_reg`), on-demand per-ref `gen_statem` with `ref_idle_ttl_ms` zero-heap exit (`wot_ref`), 64-shard `2 ms` group-commit writers (`wot_ref_writer`), Mode A/B speculative landing + cumulative bisection + `land_intent` WAL (`wot_land`), `OWNERS`/`self_approve`/protected-path enforcement (`wot_change`), derived fence (`wot_derive`), GC/owner-gated purge (`wot_gc`), radar (`wot_radar`), machine placement (`wot_place`), and G9 `ra_machine` replication across `wot_shard_00..63` + `shard_global` (`wot_ra_machine`).
  - `wot_api` & `wot_cli_bridge`: single TLS 1.3 `:9443` listener + Unix-socket `tokens_file` listener (`wot_api_sup`), SPKI-bound user challenge + `sk-ssh-ed25519` SSHSIG verification + transitive delegation/key-rotation revocation (`wot_auth`), fail-closed `audit.log` (`wot_audit`), streaming `bao_chunk` dispatch (`wot_api_srv`), and `eh_grant.vc` clamping + mandatory local `fs.deny` rules (`wot_eh_grant`, `wot_eh_events`).
- **Wave 5 Verification & Integration Fixes (`apps/` + Dialyzer):**
  - `wot_engine` `put_obj_start` records a 600s `LeaseKind::Upload` (`obj:<hex>`) row in `KvPartition::Leases` so uploads in flight are shielded from concurrent GC sweeps; `put_obj_end` leaves the lease to expire naturally at `now + upload_lease_secs` (`600 s`) rather than deleting immediately, giving callers a window to attach refs. Tests sweeping newly uploaded unreferenced objects before `600 s` advance/expire those leases cleanly (`wot_gc_SUITE`).
  - `rebar3 dialyzer` caught two concrete Erlang bugs (both fixed): `wot_api_srv` passing `CallerCtx` instead of `overtaken_changes` to `wot_land:notify_direct_push/3`, and `wot_land:commit_head_batch/5` constructing `#batch_job{}` without `repo = RepoBin`; plus adding `public_key` to `wot_api.app.src` and cleaning 4 unreachable clauses across `wot_auth.erl`, `wot_land.erl`, and `wot_ref.erl`.
  - Common Test bug fixes verified by all 35/35 CT cases (`wot_change.erl` TOML multi-frame read + `self_approve = false` + PascalCase verdict normalization + `cli_allow => all`; `wot_land.erl` culprit bisection order + `@brain` caller formatting + `land_intent` `tree_id` recovery; `wot_gc.erl` `tombs_since/1`; `wot_api_srv.erl` `bundle_import` trusted-brain verification + `machine_hello` `missed_tombs` + `is_owner_action_op` precedence).

---

## 3. Open Questions (`Q1`–`Q13`) & Baselines

### Open Questions Summary
| # | Question | Status / Observed Measurement | Decision |
|---|---|---|---|
| **Q1** | `three_way.rs` speed & semantic merge vs `jj-lib` | `--release` 1,000 rebases (`40 x 200`-line files): **`p50 = 1.101 ms`, `p95 = 5.021 ms`, `p99 = 14.367 ms`, `max = 32.079 ms`, total = `1.689 s`**, `0` missed semantic conflicts (`debug`: `p99 = 27.112 ms`, total = `8.221 s`). | **Keep `three_way.rs`**, do not add `jj-lib`. |
| **Q2** | Optional `fuser` VFS vs path-filtered `--sparse` cloning | Deferred post-`D1` per §8.2/§23 (G7); `--sparse` cloning implemented & tested in `wot_cache_mount::cow`. | **Do not ship `fuser` before D1**; benchmark sparse large-repo builds first. |
| **Q3** | Git-shaped write aliases inside `eh` sandboxes | `wot-git-shim` built strictly read-only for `$TMPDIR` + Wot metadata (`§8.2`). | Pending `eh eval` measurement once integrated into harness `eh`. |
| **Q4** | FastCDC chunk sizes & pack segment size | `256 MiB` corpus (`cargo test -p wot_store --release --test q4_fastcdc_bench`): `avg=1 MiB` (`2.86x` dedup, `120–125 MB/s`, `0.12%` overhead), `avg=4 MiB` (`1.75x` dedup, `164–208 MB/s`, `0.10%` overhead), `avg=8 MiB` (`1.36x` dedup, `~190 MB/s`, `0.10%` overhead). Segment recovery/rewrite: `64 MiB` (`50–55 ms` scan / `62–100 ms` rewrite) vs `256 MiB` (`193–206 ms` / `284–440 ms`). | **Freeze FastCDC `1/4/8 MiB` (`chunk_min = 4 MiB`) and pack segment max = `64 MiB` (`67108864`)**. |
| **Q5** | Mode A -> Mode B landing switchover | Both Mode A (`train`, parallel batches + bisection) and Mode B (`post_submit`, `last_green_main`, flaky quarantine, 3-red-batch auto-fallback) implemented & CT-verified (`wot_land_SUITE`). | **Keep `default_mode = "train"` (Mode A)** until production queue utilization > `80%` and post-submit red time < `2%`. |
| **Q6** | Tier-2 Linux VMs vs host workspaces | `virtio_guest` + read-only VirtioFS projection implemented and unit-tested (`wot_node`); native Linux KVM/Firecracker VM overhead unmeasured on macOS host. | Pending Linux CI/VM runner measurement at harness `I2`. |
| **Q7** | macOS `--sparse` `clonefile` vs `fuse-t` FSKit | `clonefile` `--sparse` implemented cleanly with zero third-party kernel/FSKit deps (`wot_cache_mount`). | **Keep `clonefile` default**; revisit `fuse-t` only after `D1` if sparse builds miss targets. |
| **Q8** | Cache hit rates across levels 1–3 (`sccache`, `action_cache`, `wot_reapi`) | Mechanisms for all 3 levels implemented & tested (incl. `KvActionCache`, `SccacheProxy`, `WotReapiService`); production hit-rate telemetry ready via `[wot, ...]`. | Pending production swarm traffic during G5–G8. |
| **Q9** | `build.rs` metadata: `WOT_REV` vs `wot-git-shim` | `wot-git-shim` handles read-only git CLI queries (`rev-parse`, `status`, `log`, `describe`, `show`) + `WOT_REV` + `$TMPDIR` real git repos safely. | Real `vergen`/`git2` repo corpus measurement pending `I2`/`I3` CI. |
| **Q10** | Server-only agent task share (`cx.vc` / `eh vc`) | Server API + streaming (`read`, `search`, `diff`, `commit`, `check`, `submit`) implemented; `cx.vc` acceptance tracked in `cx-vc-feature-request.md`. | Pending harness integration acceptance (`I1`–`I3`). |
| **Q11** | Workstation speed, `wot prompt`, `wot st`, reconnect (`--release`, macOS APFS) | **`10K` files:** `wot prompt` direct `p99 = 0.121 ms` (`121 us`), warm subprocess `p50 = 3.97 ms` / `p99 = 6.33 ms`, `notify`-narrowed status `p99 = 1.21 ms`, full `lstat` scan `38.24 ms`, daemon full-walk `wot st` `p99 = 55.60 ms`. **`100K` files:** `wot prompt` direct **`p99 = 0.037 ms` (`37 us`, $O(1)$)**, warm subprocess **`p50 = 3.60 ms` / `p99 = 4.11 ms`** (both `<= 5 ms`), `notify`-narrowed status **`p99 = 6.26 ms`** (`<= 20 ms`), full `lstat` fallback `424.97 ms`, current unnarrowed daemon `wot st` `p99 = 535.39 ms` / bare `wot` `1044.50 ms`. | `wot prompt` meets `<= 5 ms` at 100K files (`0.037 ms` / `4.11 ms`). `WorkspaceWatcher::scan_workspace` currently falls back to full `lstat` for synchronous correctness (`§5.2`); an FSEvents-settled opt-in narrow path (`6.26 ms` at 100K files) is the exact follow-up optimization when needed for 100K+ repos. |
| **Q12** | Windows workstation speed (NTFS vs ReFS Dev Drive) | Windows ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE`, `\\.\pipe\wot-<user>` SID auth, `windows_unsafe` enforcement, and `\\?\` paths are implemented behind `#[cfg(windows)]` + tested cross-platform (`paths`, `cow`), **not natively executed on Windows hardware** (host is `macos-aarch64`). | Pending Windows CI runner measurement (`NTFS` vs `ReFS` Dev Drive). |
| **Q13** | Agent approval wait friction vs `auto_approve_if` | `self_approve` (disabled for agent sessions) & per-directory `auto_approve_if` (`none` / `coordinator` / `checks_pass`) implemented & CT-tested (`wot_land_SUITE`). | Pending live D2 team telemetry. |

### Baselines Comparison (§17.1, `--release`, macOS APFS, 10 concurrent workspaces, 500-file / 10 MiB repo + edit + snapshot)
| System | Total Wall (ms) | Workspace + Status (ms) | Logical Total (MiB) | `du -sk` Apparent (MiB) | APFS Physical Unique (MiB) | Inodes |
|---|---:|---:|---:|---:|---:|---:|
| **Baseline A** (`10` plain `git clone`s) | `1208.39` | `1208.39` | `200.85` | `218.79` | `200.85` | `5,260` |
| **Baseline B** (`1` frozen git base + `10` APFS `clonefile` views) | `775.01` | `527.31` | `220.96` | `240.69` | `20.53` | `5,786` |
| **Baseline C** (`1` git clone + `10` `git worktree`s) | `923.34` | — | `120.34` | `139.63` | `120.34` | `5,616` |
| **Wot** (`1` `ObjectCache` + `10` `clonefile` workspaces + snapshot) | **`659.93`** | **`480.02`** | **`119.81`** | **`140.43`** | **`20.01`** | `6,000` |

*Wot is **1.83x faster** and uses **10.0x less physical APFS disk** than Baseline A, **1.40x faster** and **6.0x less physical disk** than `git worktree` (Baseline C), and **1.17x faster** than Baseline B.*

---

## 4. Platform Verification & Adaptations (macOS / Linux / Windows)

- **macOS (`macos-aarch64`, tested natively):** All 16 Rust crates, 6 release binaries, Erlang/OTP 29 `wotd` release, all 7 Common Test suites (`35/35`), APFS `clonefile` CoW isolation, `sandbox-exec` Seatbelt sandboxing, FSEvents/Stat snapshots, `scm-server` VSCodium Node v26 loopback, and Neovim Lua checks executed and verified directly on this host.
- **Linux (`linux-x86_64`/`linux-aarch64`, compiled/unit-guarded under `#[cfg(target_os = "linux")]` / `#[cfg(unix)]`, not executed on a Linux host here):** Implemented `FICLONE` ioctl reflink + plain-copy fallback (`cow.rs`), `bwrap` + `landlock` + `seccompiler` sandbox runner (`wot_node::sandbox`), `fanotify` read tracer, `SO_PEERCRED` IPC verification (`wot_workstation::ipc`), and VirtioFS/guest `ext4` projection (`virtio_guest.rs`). Requires native execution on Linux CI to verify kernel/Landlock/bwrap/FICLONE behavior.
- **Windows (`windows-x86_64`/`windows-aarch64`, guarded under `#[cfg(windows)]` + platform-independent rules unit-tested on macOS, not compiled/run on a Windows host here):** Implemented §4.3 `windows_unsafe` reserved names/chars refusal, case-collision flagging, ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` block cloning + plain copy fallback (`cow.rs`), symlink fallback notices, and per-user named pipe SID security (`wot_workstation::ipc`). Requires Windows CI runner compilation & test execution (`Q12`).

---

## 5. Deviations from `wot-version-control-plan-v7.md`

1. **Cross-language Ref Shard Function (`shard_for_ref`, §5.2):** v7 §5.2 mentions Erlang `phash2({repo_id, ref_name}, 64)`. Because `phash2` is BEAM-specific while Rust engines (`wot-engine`, `wot-git`, `wot_store`, `wot_derived`, `wot_search`) compute ref/main shard prefixes directly, Wot standardizes on `shard_for_ref(repo_id, ref_name) = sha256(<<(repo_id.len() as u16):big, repo_id, ref_name>>)[0] & 63` in both Rust (`wot_store::shard_for_ref`) and Erlang (`crypto:hash(sha256, ...)`). Object shards (`obj_idx`, `bao_idx`, pack dirs) remain `blake3_raw[0] & 63`.
2. **Default `pack_segment_max_bytes` (`64 MiB` vs `256 MiB`, §22.1):** Adjusted default from `256 MiB` to `64 MiB` in `PackConfig::default()` and `config/wotd.toml` based on measured Q4 purge rewrite and crash-recovery speed (`~4x` faster).
3. **G0/Wave 2 Library Pinning (`gix = "0.90.0"`, `rustls = "0.23.49"`, `libc = "0.2"`, `ra = "3.3.0"`, `telemetry = "1.4.3"`, `proper = "1.5.0"`, `meck = "1.2.0"`):** Selected latest Rust `1.94.1`-compatible (`gix 0.91.0` requires `rustc 1.95`) and Erlang/OTP 29-compatible Hex versions at lock time (§18.2).
4. **Workstation Status Scan Strategy (§5.2 / Q11):** `WorkspaceWatcher::scan_workspace` drains `notify` hints and currently executes the fallback stat scan by default to uphold zero-missed-edit synchronous correctness (`no background watcher required for correctness`); opt-in dirty-hint-only scanning was separately benchmarked (`6.26 ms` at 100K files vs `425 ms` full `lstat` scan).
5. **Harness Integration Scope (§14, `I1`–`I4` & `D1`–`D2`):** Standalone Wot (`wot_cli_bridge`, `wot_eh_grant`, `wot_eh_events`, `wot-sandbox-exec`, `cx.vc` schemas/feature-request awareness) is built and tested against `eh` contracts; live cutover inside the external `eh` harness repository (`eh-hand`, `eh_space`, `eh_exec_pool`, `tine_std`) and human team `D1`/`D2` dogfooding occur upon integration into the companion `eh` / `tine` repos (`cx-vc-feature-request.md`).
6. **G9 Cluster Mode Hookup:** Implemented `wot_ra_machine` (`ra_machine` across `wot_shard_00..63` + `shard_global`) and integrated failover/partition tests (`wot_cluster_SUITE`) cleanly alongside standalone single-brain mode.
