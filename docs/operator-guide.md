# Wot Operator Guide

This guide covers deploying, configuring, securing, and administering Project Wot's infrastructure. Wot cleanly separates two server-side tiers—both independent of the end-user `wot` CLI:

1. **Central Brain (`wot-server`):** `wotd` (Erlang/OTP release) + `wot-engine` + `wot-git` (plus optional REAPI v2). Owns authoritative refs, `fjall` + `.pack`/`.bao` object storage, auth/ACLs, fail-closed audit logs, collision radar, derived indexes, and Mode A/B landing trains.
2. **Build Cluster (`wot-node`):** `wot-node` + `wot-sandbox-exec`. Runs untrusted builds/checks in single-use OS sandboxes or ephemeral VMs, serves CoW cache mounts and local `sccache` proxies, and signs verified `ActionResult`s.

---

## 1. Obtaining or Building Server & Node Binaries

### Prebuilt Release Artifacts ([`.github/workflows/release.yml`](https://github.com/p-j-r/wot/blob/main/.github/workflows/release.yml))

Download only the archive matching the host's role:
- **Central Brain:** `wot-server-<version>-<target>.tar.gz` (or `.zip` on Windows: `wotd` portable ERTS release, `wot-engine`/`wot-engine.exe`, `wot-git`/`wot-git.exe`, and sample `wotd.toml`, `acls.toml`, `sys.config`). On Windows, `wotd` serves TLS 1.3 (`:9443`) with Unix domain sockets automatically disabled.
- **Web Forge Gateway *(Optional)*:** `wot-web-<version>-<target>.tar.gz` (or `.zip` on Windows: `wot-web`/`wot-web.exe`, `config/wot-web.toml`) + platform-independent `wot-web-ui-<version>.tar.gz` (`dist/` static bundle, `media-sw.js`, Ed25519/BLAKE3 `static_manifest.json`, `wot-api.schema.json`).
- **Build Runner:** `wot-node-<version>-<target>.tar.gz` (or `.zip` on Windows: `wot-node`/`wot-node.exe`, `wot-sandbox-exec`/`wot-sandbox-exec.exe`, and sample `node.toml`).

### Building from Source

Requires Rust stable + `protoc` (for `wot_reapi`) and Erlang/OTP 27+ + `rebar3` (for `wotd`):

```bash
# Build wot-engine + wot-git and self-contained ERTS Erlang/OTP wotd release:
make release-server
# Equivalent manual steps:
cd native && cargo build --release -p wot_engine -p wot_git
# (stage wot-engine and wot-git into apps/wot_core/priv/bin/)
rebar3 as prod release

# Build only build-cluster binaries on a compute node (no Erlang/OTP or protoc required):
cd native && cargo build --release -p wot_node
```

`wotd` invokes `wot-engine --store <data_dir>` and `wot-git serve --store <data_dir>/git_store` as Erlang ports speaking 8-byte binary-framed JSON+payload (`4 MiB` control cap, `1 MiB` stream chunk cap, fail-closed on Erlang External Term Format byte `131`).

---

## 2. Central Brain Configuration (`wot-server`)

### Server Settings ([`config/wotd.toml`](https://github.com/p-j-r/wot/blob/main/config/wotd.toml))

| Section | Key Settings & Defaults | Operational Purpose |
| :--- | :--- | :--- |
| `[server]` | `api_socket_path = "/var/run/wotd/api.sock"`, `listen_tls_addr = "0.0.0.0:9443"`, `brain_ed25519_key_path = "/etc/wotd/brain.key"`, `data_dir = "/var/lib/wotd"`, `audit_dir = "/var/lib/wotd/audit"`, `tokens_file = "/var/lib/wotd/tokens"`, `initial_brain_owners = []`, `trusted_bundle_brains = []` | Network listeners, brain identity key, storage/audit paths, bootstrap owners, and trusted `GRVBNDL1` bundle signers |
| `[login]` | `hardware_key_for_owner_actions = false`, `hardware_login_fresh_secs = 900` | Require fresh (`<= 15 min`) FIDO2 `sk-` user presence (`UP`) for owner/admin operations |
| `[store]` | `chunk_min_bytes = 4194304`, `fastcdc_min_bytes = 1048576`, `fastcdc_avg_bytes = 4194304`, `fastcdc_max_bytes = 8388608`, `max_blob_bytes = 268435456`, `max_tree_entries = 250000`, `pack_segment_max_bytes = 67108864`, `log_retention_days = 90`, `open_change_rev_cap = 100`, `min_gc_age_secs = 900`, `upload_lease_secs = 600` | `1/4/8 MiB` FastCDC chunking (`>= 4 MiB`), `256 MiB` blob / `250k` tree entry caps, `64 MiB` pack segments, upload lease & GC safety windows |
| `[refs]` | `shard_count = 64`, `ref_idle_ttl_ms = 60000`, `group_commit_window_ms = 2` | Per-ref `gen_statem` idle eviction and 64-shard `2 ms` group-commit batching |
| `[cache]` | `action_cache_max_bytes = 53687091200`, `derive_fence_timeout_ms = 250` | Remote ActionCache (50 GiB) and derived-index query fence |
| `[disk]` | `low_watermark_pct = 15`, `critical_watermark_pct = 5`, `reserve_bytes = 10737418240` | Disk pressure watermarks and 10 GiB reserve |
| `[landing]` | `default_mode = "train"`, `train_collect_ms = 500`, `max_batch_size = 16`, `max_parallel_batches = 4`, `full_every_landings = 50`, `full_max_interval_hours = 24`, `max_consecutive_red_batches = 3`, `radar_window_secs = 3600` | Mode A (`train`) speculative batching & bisection, automatic fallback to Mode B (`post_submit`) after 3 consecutive red batches, and 1 h radar window |
| `[git_bridge]` | `import_poll_secs = 30`, `default_push_policy = "protected_main"` | External Git polling and `protected_main` vs `allow_direct_push` policy |

> **Fail-Closed Audit Guarantee:** `wot_audit` verifies that `audit_dir` and `<audit_dir>/audit.log` are writable and fsynced before any mutating operation proceeds. If `audit_dir` runs out of space or loses write permissions, all mutations fail closed with `enospc` (CLI exit `4`).

### ACLs ([`config/acls.toml`](https://github.com/p-j-r/wot/blob/main/config/acls.toml)) & OTP Environment ([`config/sys.config`](https://github.com/p-j-r/wot/blob/main/config/sys.config))

- [`config/acls.toml`](https://github.com/p-j-r/wot/blob/main/config/acls.toml) defines `[groups]` and per-repo path-prefix rules (`[[repos.<repo>.rules]]` with `path_prefix`, `read`, `write`).
- [`config/sys.config`](https://github.com/p-j-r/wot/blob/main/config/sys.config) sets `wot_core` and `wot_api` `config_path` (`config/wotd.toml`) and `acls_path` (`config/acls.toml`), along with shard/batch tuning.

### TLS, Authentication, `tokens_file`, and Optional Raft Clustering

- **TLS 1.3 & SPKI Pinning:** `wotd` listens on `listen_tls_addr` (`:9443`, ALPN `wot-v1`) using `brain_ed25519_key_path`. Distribute the 32-byte Ed25519 public key (64 hex chars or base64) to workstations (`[user].brain_ed25519_pubkey`) and build nodes (`[node].brain_ed25519_pubkey`).
- **User SSH / FIDO2 Auth:** Users sign a `brain_spki_sha256`-bound challenge via `ssh-keygen -Y sign -n wot-login-v1`. Enable `hardware_key_for_owner_actions = true` in production to enforce recent FIDO2 `sk-` user presence on owner operations.
- **Local `tokens_file` (Service & Agent Tokens):** Each line in `tokens_file` has format `<token_id>:<sha256_hex>:<user_id>`. Calls authenticated via `tokens_file` or `WOT_AGENT_TOKEN` are treated as agent sessions and are unconditionally blocked from owner actions (`user_session_required`, exit `3`).
- **Multi-Node Replication (Optional):** `wot_ra_machine` (`ra`) replicates `wot_shard_00..63` and `shard_global` across brain cluster peers for failover with linearizable reads.

---

## 3. Build Cluster Configuration & Pairing (`wot-node`)

### Node Configuration ([`config/node.toml`](https://github.com/p-j-r/wot/blob/main/config/node.toml))

Update [`config/node.toml`](https://github.com/p-j-r/wot/blob/main/config/node.toml) for each runner host:

```toml
[node]
machine_id = "worker-linux-01"
brain_addr = "brain.example.com:9443"
brain_ed25519_pubkey = "<64-hex-or-base64-brain-pubkey>"
device_key_path = "/etc/wot-node/node.key"
exec_signing_key_path = "/etc/wot-node/exec.key"
staging_dir = "/var/lib/wot-node/staging"
scratch_dir = "/var/lib/wot-node/scratch"
cache_dir = "/var/cache/wot-node"
sccache_sock = "/var/run/wot-node/sccache.sock"
cache_max_bytes = 21474836480        # 20 GiB
workspace_soft_bytes = 4294967296    # 4 GiB
workspace_hard_bytes = 17179869184   # 16 GiB killpg for AgentManaged
quota_poll_ms = 1000
real_git_bin = "/usr/bin/git"
```

Security requirements on `wot-node` hosts:
- `device_key_path` and `exec_signing_key_path` must be mode `0600` (group/world-accessible keys are rejected at startup).
- `wot-sandbox-exec` must be installed on `PATH` (or alongside `wot-node`). On macOS (`seatbelt`) and Linux (`bwrap` or `landlock` + seccomp), it enforces kernel `fs.deny` blocking access to `exec_signing_key_path` and host credentials, scrubs `GIT_*`/`LD_*`/`DYLD_*`, sets `RLIMIT_CORE=0`, and exits `125` if sandbox setup fails. On Windows hosts without an ephemeral Linux/Hyper-V VM guest, host `LocalSandbox` only isolates `USERPROFILE`/`TEMP`/`TMP` and refuses `require_enforcement = true` (`exec_run` signing fails closed unless delegated to an ephemeral VM).
- `wot-node` only signs `ActionResultObject` (`wot-action-result-v1`) when all three conditions hold: `sign_results` capability is currently granted, the run executed in a single-use sandbox/ephemeral VM (`SandboxReceipt`), and `fs.deny` was enforced.

### Pairing, Checking & Revoking Compute Nodes

1. Extract the machine's 32-byte Ed25519 public key hex from `device_key_path` and pair it from a **direct brain-owner workstation session**:
   ```bash
   wot admin machine pair worker-linux-01 --pubkey <64-char-hex> --cap host,sign_results
   # Or without result-signing capability (checkout/cache host only):
   wot admin machine pair cache-host-01 --pubkey <64-char-hex> --cap host
   ```
2. Start and verify the node handshake (`machine_hello` syncs `purge_epoch` and scrubs any purged objects):
   ```bash
   wot-node --config /etc/wot-node/node.toml --hello-only
   wot-node --config /etc/wot-node/node.toml
   ```
3. Manage paired nodes:
   ```bash
   wot admin machine list
   wot admin machine revoke worker-linux-01
   ```

---

## 4. Owner Administration (`wot admin ...`)

Owner operations live under `wot admin <subcommand>` (and retain top-level aliases `wot user`, `wot machine`, `wot purge`, `wot flaky`, `wot release`, `wot git`). Every owner command requires a direct user session (`WOT_AGENT_TOKEN` unset, not a `tokens_file` token) and respects `hardware_key_for_owner_actions`:

| Task | Command | Notes |
| :--- | :--- | :--- |
| **Add user** | `wot admin user add <user_id> --email <email> --login-key <path_or_key> [--name "<name>"]` | Accepts `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` public key |
| **Rotate key** | `wot admin user set-key <user_id> --login-key <path_or_key>` | Replaces login key and revokes prior sessions for `<user_id>` |
| **Disable user** | `wot admin user disable <user_id>` | Disables account and revokes active sessions |
| **Purge blob** | `wot admin purge <repo> blake3:<64hex> [--allow-purged-stub]` | Physically rewrites `64 MiB` pack segments, bumps `purge_epoch`, and triggers `[PURGED]` scrubbing on nodes & workstations |
| **KEK management** | `wot admin kek <init\|rotate\|rewrap> --path <PATH> [--old-kek-id N]` | Manages `0600` S3 media KEK keyfile (`init`/`rotate` run locally offline; `rewrap` updates DEK wrappers on brain without re-uploading S3 objects) |
| **Clear flaky check** | `wot admin flaky clear <repo> <check_name>` | Unquarantines a flaky check in Mode B (`post_submit`) |
| **Release cherry-pick** | `wot admin release cherry-pick <repo> <release> main@<N>` | Cherry-picks a permanent `main@N` revision onto `release/<release>` |
| **Git bridge import** | `wot admin git import <repo> <url> [--branch <branch>] [--incremental]` | Imports external Git history via quarantined `wot-git` (`gix`, zero hooks/filters) |
| **Git bridge export** | `wot admin git export <repo> <target> [--force-with-lease]` | Exports `main` to an external Git remote |

For offline/air-gapped Git repository inspection or manual store operations on the brain host, `wot-git` also provides standalone CLI commands (`wot-git inspect`, `wot-git check-push`, `wot-git import`, `wot-git export`, `wot-git map`).

---

## 5. Verification, GC & Monitoring

### Central Store Integrity (`wot verify --brain`)

Run deep integrity verification on the brain's object store, `64 MiB` pack footers, `64 KiB` Bao outboards, ref-log SHA-256 hash chains (`wot-ref-log-v1`), and object reachability (requires a brain-owner user session):

```bash
wot verify --brain --strict --full
wot verify --brain --strict --full --unreachable
wot verify --brain --check case_collision=warn --check windows_unsafe=warn --json
```

Fatal integrity checks (`bad_pack_header`, `bad_pack_footer`, `bad_record_crc`, `bad_compression`, `bad_blake3`, `bad_bao`, `missing_object`, `broken_ref_log_chain`, `index_mismatch`, `invalid_cbor`, `invalid_object_tag`) always error and cannot be downgraded.

### Telemetry & Disk Health

- Erlang emits `:telemetry` events (`[wot, port, call]`, `[wot, event]` and `[wot, cache, lookup]`).
- To measure cache hit rates, count `[wot, cache, lookup]` events by their metadata: `level` is `action_cache` or `sccache`, and `result` is `hit`, `miss` or `error`. Nothing in Wot collects these events, so attach your own handler.
- `wot-node` reports its compiler cache lookups since startup in the `sccache` field of `disk_stat` (`local_hits`, `shared_hits`, `misses`). The shared compiler cache on the brain has no writer yet, so expect only local hits.
- A server embedding `wot_reapi` can read `GetActionResult` hits and misses from `ReapiDigestStore::action_cache_stats()`.
- Watch `disk.low_watermark_pct` (`15%`), `disk.critical_watermark_pct` (`5%`), and `audit_dir` free space continuously—if `audit_dir` fills up, mutations stop fail-closed until space is freed.
- Back up `data_dir`, `audit_dir`, `wotd.toml`, `acls.toml`, `sys.config`, and `brain.key` consistently; verify restored snapshots offline with `wot verify --store <data_dir> --strict --full`.

---

## 6. Optional Web Forge Gateway (`wot-web` + `wot-web-ui`)

Deploy `wot-web` separately from `wotd` when browser access, Issues/Discussions UI, or WebAuthn passkeys are desired. Keeping `[web].enabled = false` leaves `wot-server` headless.

1. **Configure upstream dual-plane & UI assets ([`config/wot-web.toml`](https://github.com/p-j-r/wot/blob/main/config/wot-web.toml)):**
   - Unpack `wot-web-ui-<version>.tar.gz` into `static_dir` and set `static_manifest_pubkey_hex` from `static_manifest.pubkey.hex`.
   - Set `tls_mode = "pem"` with TLS 1.3 certs and explicit `public_origin` (`plain_loopback_only` refuses non-loopback `listen_addr`).
   - Connect `wot-web` to `wotd` (`[web.upstream]` `wotd_unix_socket` or SPKI-pinned `wotd_tls_addr` + `brain_ed25519_pubkey`) and optionally `engine_read_sock` (`wot-engine --read-sock`).
2. **WebAuthn FIDO2 Hardware Keys:**
   - `webauthn_rp_id` and `public_origin` bind passkey assertions (`ES256`/`EdDSA`/`RS256`).
   - `webauthn_allow_synced_passkeys_for_owner_actions = false` (default) enforces `BE=0` device-bound hardware keys and monotonic `signCount` on JIT owner step-up (`approve`, `purge`, `token`).
3. **Optional S3/R2 Encrypted Media (`[web.media.s3].enabled = true`):**
   - Generate an isolated `0600` KEK keyfile outside `data_dir` and S3: `wot admin kek init --path /etc/wotd/media.kek`.
   - Provide `WOT_S3_ACCESS_KEY_ID` and `WOT_S3_SECRET_ACCESS_KEY` via environment variables; set `allow_insecure_http = false` and `allow_private_endpoints = false` in production (redirect loops `3xx` and private/IMDS IPs are blocked).
   - Rotate keys cleanly without re-uploading objects: `wot admin kek rotate --path /etc/wotd/media.kek && wot admin kek rewrap --path /etc/wotd/media.kek`.
   - Note S3 media lives outside `FjallPackStore` and never triggers `MissingObject` during `wot verify`; disable bucket versioning (or configure immediate version deletion) so crypto-shredding purge + S3 `DeleteObject` + orphan reaping remain permanent.
