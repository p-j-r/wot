# Wot Operator Guide

This guide covers deploying, configuring, securing, and administering Project Wot's server-side tiers — each cleanly separated from the end-user `wot` CLI:

1. **Central Brain (`wot-server`):** `wotd` (Erlang/OTP release) + `wot-engine` (which embeds `wot_git` in-process and serves the `--read-sock` MVCC read plane) + standalone `wot-git` CLI. Owns authoritative sharded refs, `fjall` + `.pack`/`.bao` object storage, auth/ACLs, fail-closed audit logs, `wot_radar` collision warnings, derived indexes, and Mode A/B landing trains.
2. **Web Forge Gateway (`wot-web` + `wot-web-ui`, *optional*):** Isolated Rust HTTP/2 + TLS 1.3 + SSE gateway speaking to `wotd` and `wot-engine --read-sock` without direct disk access to `data_dir`.
3. **Build Cluster (`wot-node`, *optional*):** `wot-node` + `wot-sandbox-exec`. Executes untrusted builds/checks in single-use OS sandboxes or ephemeral VMs, serves CoW checkouts and a local `sccache` proxy, and signs verified `ActionResult`s. (`wot_reapi` in `native/wot_reapi` is an optional, embeddable REAPI v2 conformance library crate rather than a separate server daemon.)

---

## 1. Obtaining or Building Server, Web & Node Binaries

### Prebuilt Release Artifacts ([`.github/workflows/release.yml`](https://github.com/p-j-r/wot/blob/main/.github/workflows/release.yml))

Install only the archive matching the host's role:
- **Central Brain:** `wot-server-<version>-<target>.tar.gz` (or `.zip` on Windows: `wotd` portable ERTS release, `wot-engine`/`wot-engine.exe`, `wot-git`/`wot-git.exe`, and sample `wotd.toml`, `acls.toml`, `sys.config`). On Windows, `wotd` serves TLS 1.3 (`:9443`) and a Windows named-pipe read plane (`\\.\pipe\wot-engine-read-<sha256_prefix>`) with Unix domain sockets automatically disabled.
- **Web Forge Gateway *(Optional)*:** `wot-web-<version>-<target>.tar.gz` (or `.zip` on Windows: `wot-web`/`wot-web.exe`, `config/wot-web.toml`) + platform-independent `wot-web-ui-<version>.tar.gz` (`dist/` static bundle, `media-sw.js`, Ed25519/BLAKE3 `static_manifest.json`, `wot-api.schema.json`).
- **Build Runner *(Optional)*:** `wot-node-<version>-<target>.tar.gz` (or `.zip` on Windows: `wot-node`/`wot-node.exe`, `wot-sandbox-exec`/`wot-sandbox-exec.exe`, and sample `node.toml`).

### Building from Source

Building `wot-server`, `wot-web`, or `wot-node` requires Rust stable (plus Erlang/OTP 27+ and `rebar3` for `wotd`). `protoc` is **not** required for `make release-server`, `wot-web`, or `wot-node` (only when compiling the optional `wot_reapi` library crate or running `cargo test --workspace`):

```bash
# Build wot-engine + wot-git and the self-contained ERTS Erlang/OTP wotd release:
make release-server
# Equivalent manual steps:
cd native && cargo build --release -p wot_engine -p wot_git
# (stage wot-engine into apps/wot_core/priv/bin/)
rebar3 as prod release

# Optional Web Forge gateway:
cd native && cargo build --release -p wot_web

# Build-cluster runner binaries only (no Erlang/OTP required):
cd native && cargo build --release -p wot_node
```

### Runtime Supervisor & Port Topology

`wotd` (`wot_sup`) spawns **`wot-engine --store <data_dir>`** directly as a supervised Erlang port (failing closed at startup if `wot-engine` is missing or `data_dir` is unwritable). `wot-engine` embeds `wot_git` in-process for all `wot admin git` RPCs, binds `--read-sock` (`[server].read_sock_path`) for lock-free MVCC snapshot reads and blob streaming, and communicates with `wotd` over 8-byte binary-framed JSON+payload (`4 MiB` control cap, `1 MiB` stream chunk cap, rejecting Erlang External Term Format byte `131`).

---

## 2. Central Brain Configuration (`wot-server`)

### Server Settings ([`config/wotd.toml`](https://github.com/p-j-r/wot/blob/main/config/wotd.toml))

Every active key parsed by `wotd` (`wot_app` / `wot_port`) and `wot-engine` (`load_wotd_config`):

| Section | Keys & Defaults | Operational Purpose |
| :--- | :--- | :--- |
| `[server]` | `api_socket_path = "/var/run/wotd/api.sock"`, `read_sock_path = "/var/lib/wotd/wot-engine-read.sock"`, `listen_tls_addr = "0.0.0.0:9443"`, `brain_id = "default"` *(optional)*, `brain_ed25519_key_path = "/etc/wotd/brain.key"`, `data_dir = "/var/lib/wotd"`, `audit_dir = "/var/lib/wotd/audit"`, `tokens_file = "/var/lib/wotd/tokens"`, `initial_brain_owners = []`, `trusted_bundle_brains = []`, `allowed_git_remote_hosts = []` | API & `wot-engine` read-plane sockets (`read_sock_path = "disabled"` turns off `--read-sock`; Unix paths `> 92` bytes fall back to `/tmp/wot-rs-<sha256_prefix>.sock`, Windows defaults to `\\.\pipe\wot-engine-read-<sha256_prefix>`), TLS 1.3 listener, logical `brain_id`, identity key, storage/audit paths, bootstrap owners, `<brain_id>:<64-hex-pubkey>` bundle signers, and remote Git host allowlist |
| `[login]` | `hardware_key_for_owner_actions = false`, `hardware_login_fresh_secs = 900` | Require fresh (`<= 15 min`) FIDO2 hardware user presence (`UP`) for owner/admin actions |
| `[store]` | `max_blob_bytes = 268435456`, `max_tree_entries = 250000`, `open_change_rev_cap = 100`, `min_gc_age_secs = 900`, `upload_lease_secs = 600` | `256 MiB` blob cap, `250k` tree-entry cap, per-change open revision cap, GC grace window, and staged upload lease TTL |
| `[refs]` | `shard_count = 64`, `ref_idle_ttl_ms = 60000`, `group_commit_window_ms = 2` | Per-ref `gen_statem` idle eviction and 64-shard `2 ms` group-commit batching |
| `[cache]` | `action_cache_max_bytes = 53687091200`, `derive_fence_timeout_ms = 250` | Remote ActionCache cap (`50 GiB`) and derived-index query fence timeout |
| `[landing]` | `default_mode = "train"`, `train_collect_ms = 500`, `max_batch_size = 16`, `max_parallel_batches = 4`, `full_every_landings = 50`, `max_consecutive_red_batches = 3`, `radar_window_secs = 3600` | Mode A (`"train"`) speculative batching & culprit bisection, automatic fallback to Mode B (`"post_submit"`) after 3 consecutive red batches, periodic full-suite cadence, and `1 h` `wot_radar` window |
| `[git_bridge]` | `default_push_policy = "protected_main"`, `mirror_roots = []` | Default direct-push policy (`"protected_main"` vs `"allow_direct_push"`) and allowlisted absolute local directories (without `..`) containing bare Git mirrors or bundles for airgapped `wot admin git` import/export |

> **Fail-Closed Audit Guarantee:** `wot_audit` verifies that `audit_dir` and `<audit_dir>/audit.log` are writable and fsynced before any mutating operation proceeds. If `audit_dir` runs out of disk space or loses write permissions, all mutations fail closed with `enospc` (CLI exit `4`).

### ACLs ([`config/acls.toml`](https://github.com/p-j-r/wot/blob/main/config/acls.toml)) & OTP Environment ([`config/sys.config`](https://github.com/p-j-r/wot/blob/main/config/sys.config))

- [`config/acls.toml`](https://github.com/p-j-r/wot/blob/main/config/acls.toml) defines `[groups]` and per-repo path-prefix rules (`[[repos.<repo>.rules]]` with `path_prefix`, `read`, `write`).
- [`config/sys.config`](https://github.com/p-j-r/wot/blob/main/config/sys.config) points `wot_core` and `wot_api` at `config_path` (`config/wotd.toml`) and `acls_path` (`config/acls.toml`).

### TLS, Authentication, `tokens_file`, and Optional Raft Clustering

- **TLS 1.3 & SPKI Pinning:** `wotd` listens on `listen_tls_addr` (`:9443`, ALPN `wot-v1`) using `brain_ed25519_key_path`. Distribute the 32-byte Ed25519 public key (64 hex chars or base64) to workstations (`[user].brain_ed25519_pubkey`), gateways (`[web.upstream].brain_ed25519_pubkey`), and build nodes (`[node].brain_ed25519_pubkey`).
- **User SSH / FIDO2 Auth:** Users sign a `brain_spki_sha256`-bound challenge via `ssh-keygen -Y sign -n wot-login-v1`. Enable `hardware_key_for_owner_actions = true` in production to enforce recent FIDO2 hardware user presence on owner operations.
- **Local `tokens_file` (Service & Agent Tokens):** Each line has format `<token_id>:<sha256_hex>:<user_id>`. Sessions authenticated via `tokens_file` or `WOT_AGENT_TOKEN` are treated as agent sessions and blocked from owner actions (`user_session_required`, exit `3`).
- **Multi-Node Replication (Optional):** `wot_ra_machine` (`ra`) replicates `wot_shard_00..63` and `shard_global` across brain cluster peers for linearizable failover.

---

## 3. Build Cluster Configuration & Pairing (`wot-node`)

### Node Configuration ([`config/node.toml`](https://github.com/p-j-r/wot/blob/main/config/node.toml))

Customize paths for your OS (on Windows, use `C:\ProgramData\wot-node\*` and `\\.\pipe\wot-node-sccache`) and configure `brain_ed25519_pubkey` (`wot-node` fails closed on startup if `brain_ed25519_pubkey` is unset or empty):

```toml
[node]
machine_id = "worker-linux-01"
brain_addr = "brain.example.com:9443"
brain_ed25519_pubkey = "<64-hex-or-base64-brain-ed25519-pubkey>"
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
# real_git_bin = "/usr/bin/git"      # Optional (defaults to /usr/bin/git on Unix, git.exe on Windows)
```

Security invariants on `wot-node` hosts:
- `device_key_path` and `exec_signing_key_path` must be mode `0600` (group/world-accessible keys are rejected at startup).
- `wot-sandbox-exec` must be on `PATH` (or alongside `wot-node`). On macOS (`seatbelt`) and Linux (`bwrap` or `landlock` + seccomp), it enforces kernel `fs.deny` over `exec_signing_key_path` and host credentials, scrubs `GIT_*`/`LD_*`/`DYLD_*`, sets `RLIMIT_CORE=0`, and exits `125` if sandbox setup fails. On Windows without an ephemeral VM guest, `LocalSandbox` isolates `USERPROFILE`/`TEMP`/`TMP` only and refuses `require_enforcement = true` (result signing fails closed).
- `wot-node` signs `ActionResultObject` (`wot-action-result-v1`) only when `sign_results` capability is granted, execution ran inside a single-use sandbox/ephemeral VM (`SandboxReceipt`), and `fs.deny` was enforced.

### Pairing, Verifying & Revoking Compute Nodes

```bash
# 1. Pair from a direct brain-owner workstation session:
wot admin machine pair worker-linux-01 --pubkey <64-char-hex> --cap host,sign_results
wot admin machine pair cache-host-01   --pubkey <64-char-hex> --cap host

# 2. Verify mTLS + SPKI handshake (syncs purge_epoch and scrubs any purged tombs):
wot-node --config /etc/wot-node/node.toml --hello-only
wot-node --config /etc/wot-node/node.toml

# 3. Inspect or revoke paired machines:
wot admin machine list
wot admin machine revoke worker-linux-01
```

---

## 4. Owner Administration (`wot admin ...`)

All owner/administrator operations live canonically under `wot admin <subcommand>` (legacy top-level verbs `wot machine`, `wot user`, `wot purge`, `wot kek`, `wot flaky`, `wot release`, and `wot git` remain accepted as hidden compatibility aliases). Every `wot admin` subcommand refuses `WOT_AGENT_TOKEN` (`exit 3`), and brain-mutating actions enforce `hardware_key_for_owner_actions`:

| Task | Command | Notes |
| :--- | :--- | :--- |
| **Add user** | `wot admin user add <user_id> --email <email> --login-key <path_or_key> [--name "<name>"]` | Accepts `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` public key |
| **Rotate key** | `wot admin user set-key <user_id> --login-key <path_or_key>` | Replaces login key and revokes prior sessions for `<user_id>` |
| **Disable user** | `wot admin user disable <user_id>` | Disables account and revokes active sessions |
| **Purge blob** | `wot admin purge <repo> blake3:<64hex> [--allow-purged-stub]` | Rewrites pack segments, increments `purge_epoch`, and propagates `[PURGED]` tomb scrubbing across nodes and workstations |
| **KEK init / rotate / rewrap** | `wot admin kek init [--path /etc/wotd/media.kek] [--force]`<br>`wot admin kek rotate [--path /etc/wotd/media.kek]`<br>`wot admin kek rewrap [--path /etc/wotd/media.kek] [--old-kek-id <id>]` | Manages `0600` sealed S3 media KEK keyfile (`init` and `rotate` run locally offline; `rewrap` connects to `wotd` to re-wrap stored attachment DEKs without re-uploading S3 ciphertext) |
| **Clear flaky check** | `wot admin flaky clear <repo> <check_name>` | Unquarantines a flaky check in Mode B (`post_submit`) |
| **Release cherry-pick** | `wot admin release cherry-pick <repo> <release> main@<N>` | Cherry-picks an immutable `main@N` (`N >= 1`) revision onto `release/<release>` |
| **Git bridge import** | `wot admin git import <repo> <mirror_path> [--branch <branch>] [--incremental \| --no-incremental] [--until <oid_or_ref>] [--owner <id>] [--owner-name <name>] [--owner-email <email>]` | Incremental by default (`--no-incremental` / `--full` re-imports from scratch); reads local bare mirrors/bundles under `[git_bridge].mirror_roots` via embedded `wot_git` (`gix`, zero hooks/filters) |
| **Git bridge export** | `wot admin git export <repo> <mirror_path> [--ref <git_ref>] [--at <main@tip\|main@N\|rev:blake3:...>] [--force-with-lease \| --expect <old_oid>] [--objects-only] [--object-format <sha1\|sha256>] [--wot-rev-trailer] [--dry-run]` | Exports `main@tip` (default) or a specific revision to a local bare mirror under `[git_bridge].mirror_roots` with fast-forward, `--force-with-lease`, or exact `--expect` CAS protection |
| **Git inspect / push-check / map** | `wot admin git inspect <git_dir>`<br>`wot admin git check-push <repo> <url_or_path> [--branch main] [--remote origin] [--known-good <oid>]`<br>`wot admin git map <repo> (--oid <git_oid> \| --rev <wot_rev>)` | Hook-free repository inspection, pre-push lease check, and bidirectional Git OID ↔ Wot revision lookup (also available offline via standalone `wot-git inspect\|check-push\|import\|export\|map`) |

---

## 5. Verification, GC & Monitoring

### Central Store Integrity (`wot verify --brain`)

Run deep integrity verification on the brain's object store, pack headers and footers, `64 KiB` Bao outboards, ref-log SHA-256 hash chains (`wot-ref-log-v1`), and object reachability (requires a brain-owner user session):

```bash
wot verify --brain --strict --full
wot verify --brain --strict --full --unreachable
wot verify --brain --check case_collision=warn --check windows_unsafe=warn --json
```

Fatal integrity checks (`bad_pack_header`, `bad_pack_footer`, `bad_record_crc`, `bad_compression`, `bad_blake3`, `bad_bao`, `missing_object`, `broken_ref_log_chain`, `index_mismatch`, `invalid_cbor`, `invalid_object_tag`) always error and cannot be downgraded.

### Telemetry & Storage Health

- Erlang emits `:telemetry` events (`[wot, port, call]`, `[wot, event]`, and `[wot, cache, lookup]` with `level = action_cache | sccache` and `result = hit | miss | error`); attach your own telemetry handler to export metrics.
- `wot-node` reports local compiler cache statistics since startup in the `sccache` field of `disk_stat` (`local_hits`, `shared_hits`, `misses`).
- Services embedding the optional `wot_reapi` library crate can inspect `GetActionResult` hit/miss counters via `ReapiDigestStore::action_cache_stats()`.
- Monitor `data_dir` and `audit_dir` free disk space continuously — if `audit_dir` fills up, `wot_audit` blocks all mutations fail-closed (`exit 4`) until space is restored.
- Back up `data_dir`, `audit_dir`, `wotd.toml`, `acls.toml`, `sys.config`, and `brain.key` together, and validate restored snapshots offline with `wot verify --store <data_dir> --strict --full`.

---

## 6. Optional Web Forge Gateway (`wot-web` + `wot-web-ui`)

Deploy `wot-web` separately from `wotd` when browser UI, Issues/Discussions views, or WebAuthn passkeys are needed. Leaving `[web].enabled = false` keeps `wot-server` headless.

1. **Upstream Dual-Plane & Static Manifest ([`config/wot-web.toml`](https://github.com/p-j-r/wot/blob/main/config/wot-web.toml)):**
   - Unpack `wot-web-ui-<version>.tar.gz` into `static_dir` and pin `static_manifest_pubkey_hex` from `static_manifest.pubkey.hex`.
   - Set `public_origin` (required; fail-closed if empty) and `tls_mode = "pem"` with `tls_cert_path` + `tls_key_path` (or `tls_mode = "plain_loopback_only"` behind a loopback proxy).
   - Set `[web.upstream].engine_read_sock = "/var/lib/wotd/wot-engine-read.sock"` matching `wotd.toml`'s `[server].read_sock_path` (`<data_dir>/wot-engine-read.sock`) so `POST /api/v1/batch` (`BatchRead`) and `GET /api/v1/blobs/:repo` (`StreamBlob`) route directly to `wot-engine`'s read plane.
   - Connect the control plane either over a local socket (`wotd_unix_socket = "/var/run/wotd/api.sock"`, or `\\.\pipe\wotd-api` on Windows) **or** over remote TLS 1.3 (`wotd_tls_addr = "brain.example.com:9443"`). When using `wotd_tls_addr`, you **must** configure both `brain_ed25519_pubkey` **and** a paired mTLS machine client certificate + key (`mtls_client_cert_path` and `mtls_client_key_path`, paired via `wot admin machine pair`) so `wotd` authorizes web gateway cookie and WebAuthn ceremonies.
2. **WebAuthn FIDO2 Hardware Keys:**
   - Configure `[web.auth].webauthn_rp_id` and `[web].public_origin` to bind passkey assertions (`ES256`/`EdDSA`/`RS256`).
   - Keep `webauthn_allow_synced_passkeys_for_owner_actions = false` (default) to require device-bound (`BE=0`) hardware keys and monotonic `signCount` on owner step-up operations.
3. **Optional S3/R2 Encrypted Media (`[web.media.s3].enabled = true`):**
   - Choose `[web.media].backend` (`"cas"`, `"s3"`, or `"hybrid"` spilling uploads above `s3_threshold_bytes = 67108864`).
   - Initialize an isolated `0600` KEK keyfile outside `data_dir` and S3: `wot admin kek init --path /etc/wotd/media.kek`.
   - Supply `WOT_S3_ACCESS_KEY_ID` and `WOT_S3_SECRET_ACCESS_KEY` via environment variables, and keep `allow_insecure_http = false` and `allow_private_endpoints = false` in production.
   - Rotate KEKs without re-uploading S3 objects: `wot admin kek rotate --path /etc/wotd/media.kek && wot admin kek rewrap --path /etc/wotd/media.kek`.
   - Disable S3 bucket versioning (or enforce immediate version expiry) so crypto-shredding purge + S3 `DeleteObject` remain permanent.
