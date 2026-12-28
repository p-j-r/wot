# Wot Web Forge & Hardened Gateway Specification (`v0.4.0` / `wot-api-0.5.0`)

**Status:** Implemented & EGM-Hardened Architecture, Security, Wire Contract, Data Model & Verification Specification (`wot-api-0.5.0`)  
**Target Workspace:** `/Volumes/exMAC/Documents/wot` (Baseline: `v0.3.0`, Current Schema: `wot-api-0.5.0`)  
**Scope Summary:**  
1. **Hardened Optional HTTP/2 + SSE Web Gateway (`wot-web` + `wot-web-ui`)**  
2. **"Better Than GraphQL" 4-Primitive API** (Revsets + Allowlisted Projections, Typed RPC + Flat Read-Only Batch, Unified Single-Source Schema, Incremental Streaming & Live ACL-Filtered SSE)  
3. **Unified Forge Threads (`Issues` + `Discussions` UI tabs backed by one CAS-body model)** with native CLI & AI-agent parity  
4. **Content-Addressed Attachments (`<= 64 MiB` default / `256 MiB` max)** + **Optional External S3/R2 Encrypted Media Tier (`> 256 MiB` or offloaded ephemeral media)**  
5. **Strict User / Agent / Operator Separation & Zero Git Baggage**

---

## Executive Summary & Core Architectural Decisions

Wot's central brain (`wotd` + `wot-engine`) already implements typed VCS operations, `wot_revset` history queries, trigram `wot_search`, derived SCIP symbols, `OWNERS` evaluation, fail-closed `wot_audit`, ACL rules, FastCDC blob chunking, `wot purge`, and live `wot_events` emissions. What is missing for a GitHub-class web forge is an internet-hardened browser edge, persistent Issues & Discussions, attachment root tracking, concurrent read streaming, and optional S3/R2 large-media offloading.

To prevent exposing `wotd`'s Raft consensus state (`ra`), auth/audit ETS tables, or single-writer `fjall` store to web DoS, memory exhaustion, or XSS/CSRF/ACL bypasses, our codebase audit and 5-perspective adversarial review converged on six binding architectural decisions:

| Design Axis | Rejected Alternative | Chosen Architecture | Engineering & Security Rationale |
| :--- | :--- | :--- | :--- |
| **Web Gateway Runtime** | Embedding Cowboy HTTP/2 + WebAuthn + S3 client inside `wotd` (`apps/wot_web`) | **Standalone Optional Rust Binary `wot-web`** (`native/wot_web` -> `wot-web-<ver>-<target>`) + separate `wot-web-ui-<ver>.tar.gz` | Isolates untrusted browser/HTTP/2 traffic into a dedicated OS process separate from `ra` Raft & `wot_auth` ETS tables; keeps `wotd` (`rebar.config`) lean at 3 Hex deps on OTP 27+; reuses `wot_proto` structs directly (zero Erlang/Rust schema drift); runs natively on Linux, macOS, and Windows; talks to `wotd` via local Unix socket / Windows Named Pipe or SPKI-pinned + paired-machine mTLS 1.3 `:9443`. |
| **Engine Concurrency & Streaming** | Single-threaded `wot_port` stdio for all reads, diffs, uploads, and `wot_ref_writer` commits | **Dual-Plane `wot-engine`** (`stdin`/`stdout` control/write plane + `--read-sock` UDS / Named Pipe read/stream plane) | Single `wot-engine` OS process preserves exclusive `fjall` ownership. `wot_port` stdio stays reserved for low-latency writes (`wot_ref_writer` 2 ms group-commits, `cas_batch_ref_commit`, `purge`, `put_obj_*`). `--read-sock` (`0600`, defaulting to `<data_dir>/wot-engine-read.sock` via `[server].read_sock_path`) serves concurrent `Arc<FjallPackStore>` MVCC snapshot reads, `batch_read`, and credit-backpressured `<= 1 MiB` chunk streaming (`purge_lock.read()` released & `purge_epoch` re-checked per chunk). |
| **Realtime Push Transport** | Maintaining both WebSocket (`WS /api/v1/ws`) and SSE (`GET /api/v1/events`) | **SSE over HTTP/2 (`GET /api/v1/events`) ONLY**; all mutations over `POST /api/v1/rpc` | Live forge updates (landing train, checks, comments, handoffs, threads) are unidirectional server-to-client push. Dropping WebSockets eliminates Cross-Site WebSocket Hijacking (CSWSH) upgrade bugs and dual-protocol auth code while HTTP/2 SSE natively multiplexes and supports cursor resume via `Last-Event-ID`. |
| **1-RT Multi-Fetch Primitive** | GraphQL resolvers OR `$ref` dependency pipelining inside `/api/v1/batch` | **HTTP/2 Multiplexing + Flat Read-Only Parallel Batch (`<= 16` ops, weighted cost `<= 32`)** | `$ref` output interpolation reintroduces GraphQL-style nested resolver DoS, type confusion, and pre-resolution path/ACL bypasses. HTTP/2 multiplexing + a `batch_read` single-MVCC-snapshot op gives 1-RT page loads safely; writes and owner ops are forbidden in `/batch`. |
| **Thread & Comment Bodies** | Storing raw Markdown strings & logs inline inside `shard_global` (`wot_ra_machine`) | **Bodies stored as CAS `BlobObject`s (`body_blob_id`); compact metadata (`<= 4 KiB`) in `ForgeItems`/`ForgePosts`** | `wot_ra_machine` holds `shard_global` (`kv` map) in BEAM RAM and snapshots every 100 writes. Storing unbounded text inline risks BEAM OOM and violates Wot's "no large/purgeable plaintext in `fjall`" invariant (`DECISIONS.md`). Keeping bodies in CAS gives zstd compression, dedup, `collect_all_gc_roots`, and instant `wot purge` `[PURGED]` scrubbing for free. |
| **Browser Login & Hardware Keys** | Day-1 WebAuthn-only login (impossible before key enrollment) OR unauthenticated cookies for owner actions | **Day-1 CLI-Brokered 60s Login (`wot auth web`) -> Phase 2 WebAuthn Passkeys (`ES256`/`EdDSA`/`RS256`) + Per-Action JIT Step-Up** | Existing `sk-ssh-ed25519` keys are not WebAuthn credentials. `wot auth web` bootstraps authenticated browser sessions using 100% of existing `wot_auth` verification (refusing `WOT_AGENT_TOKEN`), allowing safe WebAuthn enrollment. Ambient 12h sessions stay smooth; owner/destructive actions enforce hardware-key `UP=1` + `UV=1` JIT step-up bound to the exact action digest. |

---

## Section 1: Phase 0 Core Security Prerequisites (Code-Verified Flaws)

Inspecting the live `v0.3.0` codebase identified concrete authorization, replication, and DoS weaknesses that are low-exposure behind local Unix sockets or TLS `:9443`, **but become critical remote vulnerabilities if exposed through an HTTPS gateway**. Every item below MUST be remediated before `wot-web` is enabled in production.

### 1.1 Auth, ETS Protection, & Consensus Split-Brain (`apps/wot_api/src/wot_auth.erl`, `apps/wot_core/src/wot_ra_machine.erl`)
1. **Make Auth ETS Tables `protected`:** `init_ets_tables/0` currently creates all 6 tables (`wot_auth_users`, `wot_auth_sessions`, `wot_auth_machines`, `wot_auth_challenges`, `wot_auth_meta`, `wot_auth_tokens_file`) as `public`. Change all 6 to `protected` so only the owning `wot_auth` `gen_server` can mutate auth/ACL records.
2. **Gate Test Helpers Behind `-ifdef(TEST)`:** Remove `reset_for_test/0` and `set_repo_policy_for_test/2` from non-test exports.
3. **Eliminate Raft/Engine Split-Brain on Auth State:** Currently `wot_auth:engine_kv_put/3` writes `users`/`sessions`/`machines` directly to `wot_engine_port`, bypassing `wot_ra_machine:ra_global_put/3`, and discards return values (`_ = wot_port:call(...)`). On leader failover, `sync_leader_to_engine/1` overwrites engine KV from Raft state and follower ETS tables stay stale, **resurrecting revoked sessions, disabled users, rotated login keys, and revoked machines**.
   - *Fix:* Route all persistent auth writes (`users`, `sessions`, `machines`, `webauthn_creds`, `acl_epoch`) through `wot_ra_machine` when clustered, fail closed on persistence errors (never discard revoke/disable failures), and push invalidation events over an OTP `pg` group to flush follower ETS caches and terminate active `wot-web` SSE streams immediately.
4. **Eliminate `wot_auth_index` Monolith (4 MiB Frame Limit Bomb):** `persist_auth_index/0` serializes every user, machine, and every session SHA-256 ever created (without pruning) into one CBOR key inside `purge_epochs`, which will breach `wot_port`'s 4 MiB `?MAX_CONTROL_FRAME` under web churn. Replace with prefix-scanned KV partitions + periodic expired-session GC.
5. **Channel & Auth-Method Binding Across Erlang + Rust:**
   - **No Cross-Channel Token Reuse:** Tag sessions with `channel_u8`: `0 = cli` (`wot_usr_*`), `1 = web` (`wot_web_*`), `2 = agent` (`wot_agt_*`). `wot-web` accepts ONLY `wot_web_*` in `__Host-wot_session` cookies (and rejects `wot_agt_*` cookies); `:9443` rejects `wot_web_*` session tokens; `authenticate_unix_token/1` (`tokens_file`) is strictly forbidden over `wot-web`.
   - **WebAuthn Session Compatibility (`SessionRecord` key `9`):** Add optional CBOR key `9` (`auth_method_u8`: `0 = ssh_ed25519` [default when absent], `1 = webauthn`), set `login_key_fp = SHA256(cred_id)` (32 bytes) for WebAuthn sessions, and verify active non-revoked entries in `KvPartition::WebauthnCreds` (`user_len_u16 | user_id | sha256(cred_id)(32)`) in BOTH `apps/wot_api/src/wot_api_srv.erl` (`verify_live_ctx/1`) and `native/wot_vcs/src/traits.rs` (`KvPrincipalDirectory::session_context`)—checking `backup_eligible == false` whenever `webauthn_allow_synced_passkeys_for_owner_actions = false`. Also allow OpenSSH's default `sha512` alongside `sha256` in `wot_auth:verify_sshsig_erlang/4`.
   - **Remove `fallback_spki()` in Production:** `wot_auth.erl` currently falls back to `SHA256(<<"wotd-standalone-brain-spki">>)` if `wot_api_sup` lookup fails, enabling cross-brain replay. Fail closed outside unit tests.
   - **Auth Challenge Rate-Limit:** Guard `wot_auth_challenges` (cap 4096) with per-IP + per-user token buckets so challenge floods cannot evict legitimate logins.

### 1.2 ACL, Protected-Path, & Multi-Dir Approval Hardening (`apps/wot_api/src/wot_api_srv.erl`, `apps/wot_core/src/wot_change.erl`, `native/wot_vcs`)
1. **Strict Ingress Path Canonicalization:** `wot_change:is_protected_path/2` only strips leading slashes (`trim_leading_slashes/1`) and `wot_auth:check_acl_access/4` does not reject `..`, `.`, `//`, `\`, NUL, control characters, or case-colliding protected names (`foo/../OWNERS`, `./OWNERS`, `.wot//config.toml`). Reject non-canonical paths uniformly at `wot_api_srv` ingress **and** inside `wot-engine` for ALL callers (humans, agents, and web users — not only `agent_session`).
2. **Close Path-Extraction & Repo-ACL Omissions:**
   - `extract_touched_paths/2` misses `dir` on `list` and returns `[]` for `sync_push`, `bundle_import`, `change_amend`, `move_change`, `fold_change`, `undo_change`, `drop_change`, `sync_pull`, `comments`, `status`, `merge_base`, `resolve_prefix`, and `export_name_*`. Similarly `apply_repo_acls_to_grant/3` omits `read`, `stat`, `sync_pull`, `comments`, `status`, `merge_base`, and `resolve_prefix`.
   - *Fix:* Enforce a **repo-level ACL gate** on every repo-scoped operation (deny immediately when caller has zero readable/writable paths in `Repo`), extract `dir` on `list`, and enforce per-path `acls.toml` + `protected_paths` + `grant` inside `wot-engine` across every path touched or returned by `sync_*`, `bundle_import`, `change_amend`, `fold_change`, `move_change`, `comments`, `status`, `merge_base`, and `resolve_prefix`.
3. **Filter `radar` `LocalActive` Hits:** `wot_radar:query/2` merges local active workspace hits into `radar` responses without `acls.toml` or `grant` filtering. Filter all `radar` hits against caller read permissions before returning.
4. **Fix Multi-Directory `approve`, Fail-Open `handoff`, Kind-Scoped Grants & Wire Replies:**
   - **All-Directory `approve` Ownership (`lists:all`):** `wot_api_srv:check_approve_owner_action/3` extracts all parent directories touched by the revision (`changed_paths` / `changed`) and calls `wot_auth:check_owner_actions/4`, which enforces `lists:all(...)` ownership across **every** touched directory scope (defaulting to `[root]` when empty) so owning `docs/` never satisfies an owner gate on a change that also touches `security/`.
   - **Fail-Closed `handoff`:** `check_handoff_target_acls/4` fails closed on lookup error or unverified target principal permissions.
   - **Thread-Kind Grant Separation (`"issue"` vs `"discussion"`):** `wot_grant:forge_scope_requirement/2` inspects thread `kind` (`"issue"` vs `"discussion"`), separating `issue:{read,create,comment,link,triage,close,reopen}` from `discussion:{read,create,comment,lock,accept_answer}` (requiring `{all_of, [<<"issue:*">>, <<"discussion:*">>]}` when unfiltered) and marking `events_since` non-mutating and `check`/`git_export` mutating in `wot_grant:is_mutating_method/1`.
   - **Typed Map Wire Replies:** `wot_land:flaky_clear/3` returns `{ok, #{<<"repo">> => Repo, <<"check_name">> => CheckName, <<"cleared">> => true}}`, `wot_land:set_push_policy/3` returns `{ok, #{<<"repo">> => Repo, <<"allow_direct_push">> => Bool, <<"push_policy">> => PolicyBin}}`, and `release_cherry_pick` validates `main_seq > 0` before dispatch.
5. **Lock Down Machine & Admin Operations:**
   - Add `sccache_get` to `is_machine_only_op/1` and `is_forbidden_agent_op/1`.
   - Forbid caller-supplied `acls_path` in `reload_acls` over remote/web channels (always reload the server's configured `acls.toml`).
   - Restrict `git_import`/`git_export` (`wot_api_srv.erl:696-747`) from accepting arbitrary `file:///`, `ssh://`, `ext::`, or internal HTTP URLs (preventing SSRF and host-file disclosure by repo owners): restrict to `brain` scope + explicit `allowed_git_remote_hosts` + `https://` + DNS-rebinding-safe resolved-IP checks, and disable on `wot-web` by default.
6. **Sanitize Errors & Strict Wire Hygiene:**
   - Replace `io_lib:format("~0p", [Other])` fallbacks in `error_to_wire/1` and `sanitize_json/1` with opaque server-logged errors tagged by `req_id`.
   - Reject HTTP/RPC JSON bodies containing unexpected fields (`additionalProperties: false`) and prohibit `normalize_json_keys/1`'s integer-list-to-binary coercion (`[65, 66] -> <<"AB">>`) at the `wot-web` boundary.
   - Add `WireOp::KvDelete`, `WireOp::SubscribeEvents`, and `AtSelector::MainTip` in `native/wot_proto/src/ops.rs` and `native/wot_engine/src/dispatch.rs`.

### 1.3 Keyfile TOCTOU, Audit Throughput, & ACL-Safe Live Events
1. **Fix Keyfile Permission Race (`apps/wot_api/src/wot_api_sup.erl`):** `write_private_seed` creates `brain.key` before `chmod 0600`. Create private keys and KEK keyfiles atomically with `0600` at open time (`O_CREAT | O_EXCL` / restrictive mode on creation; handle Windows ACLs cleanly).
2. **Eliminate `wot_audit` Fsync Bottleneck (`apps/wot_api/src/wot_audit.erl`):** Keep `audit.log` open rather than create/delete probe-file + open/close on every call, and implement a 5–10 ms synchronous group-commit `fsync` window (callers still block fail-closed until `fsync` confirms durability; skip redundant `check_writable` probe when `log_event` executes in the same dispatch).
3. **ACL-Enforced Resumable `wot_events` (`apps/wot_cli_bridge/src/wot_events.erl`):**
   - Assign monotonic `event_seq` IDs to the 256-entry in-memory ring buffer (supporting `resync_required` when a client cursor falls behind).
   - Tag every event (including `change_landed` from `wot_land`) with `{repo, affected_paths :: [binary()]}`, dispatch `issue_*` vs `discussion_*` accurately by thread `kind` in `wot_api_srv:emit_forge_event/3`, and standardize the **19** `wot_events:supported_events/0` domain events (`20` canonical SSE events including gateway `resync_required`): `change_landed`, `change_failed_check`, `approval_requested`, `change_conflicted`, `review_commented`, `handoff_requested`, `post_submit_culprit`, `issue_created`, `issue_updated`, `issue_commented`, `discussion_created`, `discussion_updated`, `discussion_commented`, `attachment_purged`, `purge_epoch_advanced`, `radar_updated`, `landing_queue_updated`, `approval_recorded`, and `check_completed`.
   - **Per-Event & Replay Filtering:** Filter every live event and `Last-Event-ID` replay against the subscriber's live `CallerCtx` (`wot_auth:check_acl_read/3` across `repo` and every entry in `affected_paths`; fail closed if paths unknown). Strip `blob_id`/`repo` from `purge_epoch_advanced` for non-owners. Emit internal `session_revoked` / `user_disabled` / `key_rotated` / `acl_reloaded` signals over OTP `pg` so `wot-web` terminates or re-checks live SSE streams immediately without waiting for the next event.

---

## Section 2: Hardened HTTP/2 + SSE Gateway Security Architecture (`wot-web`)

`wot-web` (`native/wot_web`) runs as an isolated optional process (HTTP/2 over TLS 1.3 via `tokio` + `hyper` + `rustls`), disabled unless configured (`[web].enabled = true`). It terminates browser connections, enforces HTTP security controls, streams files/diffs/batches via `wot-engine`'s `--read-sock` (`[web.upstream].engine_read_sock`, defaulting to `/var/lib/wotd/wot-engine-read.sock`), and dispatches authenticated control/RPC requests to `wotd` over either a local Unix socket / Windows Named Pipe (`wotd_unix_socket`) **or** SPKI-pinned **mutual-TLS 1.3** (`wotd_tls_addr`, which fails closed at config validation unless `brain_ed25519_pubkey`, `mtls_client_cert_path`, and `mtls_client_key_path` for a paired `machine` certificate are all configured, matching `wot_api_srv:resolve_wire_caller/4`).

### 2.1 Transport, Origin & Proxy Hardening
- **Dedicated TLS 1.3 Listener (Fail-Closed `tls_mode`):** Never share `:9443`'s raw binary framing or self-signed cert. `tls_mode = "pem"` requires `https://` in `public_origin` plus non-empty `tls_cert_path` and `tls_key_path`; `tls_mode = "plain_loopback_only"` refuses any non-loopback `listen_addr` (`127.0.0.1` / `::1` only); `tls_mode = "acme"` is **rejected fail-closed at startup** (operators provision certificates externally via ACME tooling and set `tls_mode = "pem"`). Disable TLS 1.3 0-RTT `early_data` completely to eliminate cross-request replay.
- **Strict `Host` & Proxy Validation:** Reject requests whose HTTP `:authority` / `Host` does not match configured `[web].public_origin` with `421 Misdirected Request`. Never derive `rp_id`, `origin`, or redirects from request headers. Default `trusted_proxies = []`; only parse the rightmost untrusted hop of `X-Forwarded-For` when the direct peer IP matches `trusted_proxies`.

### 2.2 Browser Authentication, Sessions, & Hardware Step-Up
1. **Cookie Security (`__Host-wot_session`):**
   - Attributes: `HttpOnly; Secure; SameSite=Strict; Path=/` (no `Domain` attribute). Tokens are **never** placed in `localStorage`, `sessionStorage`, HTML, or URL query parameters.
   - Lifecycle: `2h` idle timeout, `12h` absolute TTL, max `16` concurrent sessions per user (LRU eviction), explicit `POST /api/v1/auth/logout` and `POST /api/v1/auth/logout_all` invalidating immediately via `wot_auth`.
   - **Never Trust Cached `CallerCtx`:** Every HTTP request validates the `__Host-wot_session` token (or CLI/agent `Authorization: Bearer <token>` when `allow_bearer_header = true`, rejecting requests that send both cookie and Bearer) against `wotd`.
2. **Day-1 Auth (`wot auth web`) & Optional WebAuthn Passkeys (`wot-webauthn-v1`):**
   - **CLI-Brokered Web Login (Day 1):** User runs `wot auth web` on CLI (already authenticated with hardware `sk-ssh-ed25519` or Ed25519 key via `:9443`), receives a single-use 60-second code/link (`https://<origin>/auth/redeem`), and exchanges it via `POST /api/v1/auth/cli/redeem` for `__Host-wot_session`. Explicitly rejects `WOT_AGENT_TOKEN` / `agent_session` with `exit 3` (`user_session_required`). Inheriting `hw_flags` / `login_ns` lets hardware-key CLI users immediately enroll passkeys.
   - **WebAuthn Passkeys (`wot-webauthn-v1`):**
     - Supports COSE **`ES256 (-7)`**, **`EdDSA (-8)`**, and **`RS256 (-257)`** (required for **Windows Hello**).
     - Challenge bound server-side (single-use, `<= 120s`, max `8,192` pending entries in `WebAuthnManager`) to:
       `SHA256(CBOR(["wot-webauthn-v1", brain_spki_sha256, rp_id, origin, ceremony, user_id, action_digest_opt, nonce32, exp_ns]))`.
     - Verifies `clientDataJSON.type` (`"webauthn.create"` / `"webauthn.get"`), exact `origin === [web].public_origin`, `crossOrigin !== true`, `authData.rpIdHash === SHA256(rp_id)`, `UP = 1`, and strictly monotonic `signCount` when stored `sign_count > 0` (**on `signCount` rollback / suspected credential clone, `wot-web` revokes the credential upstream via `webauthn_cred_revoke`, quarantines `cred_id_sha256` locally, records a `webauthn_sign_count_rollback` audit event, and rejects the assertion**).
     - **Synced Passkey Hardware Policy:** When `hardware_key_for_owner_actions = true`, require **`UP = 1`**, **`UV = 1`**, AND **`BE = 0` (Backup Eligible bit 3 unset)** by default (`webauthn_allow_synced_passkeys_for_owner_actions = false`) across both step-up assertions and stored WebAuthn sessions (`webauthn_session_cred_be_ok/3`) so cloud-synced software passkeys cannot bypass hardware security key requirements.
   - **Per-Action Single-Use JIT Step-Up (`step_up_required`):**
     - For destructive/privileged browser owner actions (`purge`, `purge_blob`, `user_*`, `machine_*`, `reload_acls`, `approve`, `set_push_policy`), `wot-web` issues a step-up challenge (`POST /api/v1/auth/webauthn/stepup/begin` -> `/stepup/finish`) bound to `action_digest = compute_action_digest(action)`. Upon verified hardware assertion (`UP=1`, `UV=1`, `BE=0`), `wot_auth:do_webauthn_stepup_record/3` logs a fail-closed `"webauthn_stepup"` audit record and inserts a **single-use, `action_digest`-bound** entry in `wot_auth_stepups` ETS (`consume_stepup_for_caller/3` verifies `action_digest` equality and atomically deletes the token on first use rather than extending an ambient 15-minute session window).
3. **Reserved OIDC Config Block (Fail-Closed):** `[web.auth.oidc]` defaults to `enabled = false` and **rejects `enabled = true` fail-closed at startup** (`ConfigError::Invalid`) because `/api/v1/auth/oidc/*` routes are intentionally unexposed; browser sign-in uses `wot auth web` (`/api/v1/auth/cli/redeem`) and FIDO2 WebAuthn passkeys.

### 2.3 Anti-CSRF, Anti-XSS, Content-Serving, & Zero-I/O Caching
- **CSRF & CORS:**
  - All state-changing endpoints (`POST/PUT/PATCH/DELETE` — never `GET`) MUST verify: (1) `Origin === [web].public_origin`, (2) `Sec-Fetch-Site: same-origin` (or `none` disabled on mutations), (3) `Content-Type: application/json` (or `application/octet-stream` for uploads), AND (4) a session-bound synchronizer token `X-Wot-CSRF: HMAC-SHA256(token_sha256, "csrf")` returned by `GET /api/v1/auth/me`.
  - Default-deny cross-origin CORS; **never** emit `Access-Control-Allow-Credentials: true` or reflect `Origin`.
- **Global Security Headers:**
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains` (on TLS)
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'`
  - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
  - `Cache-Control: no-store, private` on all authenticated API/RPC JSON responses.
- **Markdown, Mermaid, & Code Preview Isolation:**
  - Markdown parser uses a strict AST sanitizer with **zero raw HTML passthrough**, `https:`/`http:`/`mailto:`/relative URL allowlist, and **no external auto-fetched `<img>` tags** (external image links render as clickable text links with `rel="noopener noreferrer nofollow"` so third-party links cannot leak issue views or visitor IPs).
  - Mermaid diagrams render exclusively inside an opaque-origin `<iframe sandbox="allow-scripts">` (**NO `allow-same-origin`**) with `securityLevel: 'strict'` and `htmlLabels: false`, exchanging graph source/rendered image via `postMessage`.
- **Anti-Oracle, Anti-XSS File & Screenshot Serving:**
  - **No Global Content-Hash Blob URL:** Never expose `GET /api/v1/blobs/:blake3_id` (would create a cross-repo CAS existence oracle). Expose ONLY:
    - `GET /api/v1/blobs/:repo?at=<AtSelector>&path=<repo_path>` (enforces `acls.toml` on `(repo, path)` + fail-closed `sensitive_read` audit)
    - `GET /api/v1/attachments/:repo/:attachment_id` (enforces repo ACL + immutable parent `acl_path` captured at attach time)
  - Enforce server-side magic-byte inspection (`infer`) on upload and download. Allow `Content-Disposition: inline` **only** for safe raster images (`image/png`, `image/jpeg`, `image/webp`, `image/gif`). Force `Content-Disposition: attachment; filename="<sanitized>"`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox` on **all** other types (`svg+xml`, `html`, `xhtml`, `xml`, `js`, `pdf`, executables, archives). Optionally serve sanitized `blob_sandbox_origin` previews from a separate registrable domain via 60s single-object capability tokens (never `__Host-wot_session`).
- **Instant Screenshot Caching Without Stale Purge/ACL Leaks (ETag `304` Fast Path):**
  - Serve ACL-governed blobs & screenshots with `Cache-Control: private, no-cache` and `Vary: Cookie, Authorization` (shared proxies/CDNs never cache private files).
  - Emit strong composite `ETag` via `etag::format_composite_etag`: `"<oid>:<acl_epoch>:<purge_epoch>:<acl_domain_hash>"`, populated from `"stat"` (`acl_epoch`, `purge_epoch`, `acl_domain_hash`) merged with `EpochTombWatchCache`.
  - `evaluate_conditional_blob` evaluates `If-None-Match` **only after** live ACL (`403`) and live purge (`410`) checks pass, returning **`304 Not Modified`** without reading or streaming blob bytes when epochs and `acl_domain_hash` match.
  - On purge: respond **`410 Gone`** + `Cache-Control: no-store` + `Clear-Site-Data: "cache"`. On ACL denial: **`403 Forbidden`** + `Cache-Control: no-store`.
  - Static UI bundle `/_static/<hash>.*` uses `Cache-Control: public, max-age=31536000, immutable` cleanly separated from `/api/v1/*`, verified at `wot-web` startup against an **Ed25519-signed BLAKE3 manifest** (or SRI `integrity="sha384-..."` hashes in locally served `index.html` if assets are offloaded to CDN).

### 2.4 HTTP/2 DoS, Flooding, & Memory Bounds
- **HTTP/2 Limits (`hyper`):** `max_concurrent_streams = 16`, `max_header_list_size = 32 KiB`, `initial_stream_window_size = 256 KiB`, `max_frame_size = 16 KiB`, `max_rpc_body_bytes = 4 MiB`, rapid-reset stream-rate watchdog (drops connection after threshold resets/sec per CVE-2023-44487), `idle_timeout = 30s`, `request_timeout = 15s`, max `16` TCP connections/IP, max `4` (configurable `8`) concurrent SSE streams/user with bounded send queue (`disconnect` slow consumers).
- **Credit-Backpressured `<= 2 MiB` Streaming Heap:** Chunked reads (`blobs`, `attachments`, `diff` patches) stream frame-by-frame (`<= 1 MiB` `bao_v1` frames) from `wot-engine`'s `--read-sock` only as the HTTP/2 DATA window drains — completely eliminating the 256 MiB BEAM heap buffer.
- **Per-IP / Per-User Token Buckets:** Unauthenticated endpoints `60 rpm/IP`; auth endpoints `20 rpm/IP` + backoff; RPC `600 weighted units/min/user`; sensitive reads throttled separately to protect `wot_audit`; uploads `30 rpm/user` and `1 GiB/hr/user`.

---

## Section 3: The 4-Primitive "Better Than GraphQL" API Contract

Instead of arbitrary recursive GraphQL graphs, `wot-web` exposes a schema-first HTTP/2 + SSE contract built on four primitives that align 1:1 with Wot's VCS core and AI-agent tooling:

### Primitive 1: Bounded Revsets + Allowlisted Projections + Opaque Cursors
- **Problem Solved:** Raw GraphQL lets callers nest arbitrary edges (`repo -> changes -> diff -> blame`), causing N+1 queries and packfile DoS; `wot_revset`'s current `Evaluator::load` eagerly loads the entire repository `MainSeq`, `ChangeMeta`, and `RevisionObject` DAG on every call, `conflicts()` walks every tree, `WotVcsEngine::search` runs unbounded (`limit: None`), and `WotVcsEngine::diff` buffers full diffs into 4 MiB JSON frames.
- **Design:**
  - **Projections (`view` + `fields[]`):** Every query accepts `view: "summary" | "full"` plus an allowlisted `fields[]` mask (no arbitrary nested resolvers!). Summary is the compact default for lists (and AI agent context efficiency); heavy expansions (`diff_stat`, `approvals`, `checks`, `conflicts`, `attachments`) are opt-in per field so `wot_vcs` skips unused tree walks.
  - **Cursor Pagination:** Stable `(cursor, limit)` pagination (`default limit = 50`, `max = 200`).
  - **Hard Web Query Ceilings (Phase 0/1 immediate caps + Phase 3 lazy planner):**
    - `wot_revset`: max query length `2 KiB`, AST depth `<= 16`, max visited commits `10,000`, max scanned tree entries `50,000`, wall deadline `2s`; ACL pre-filtering MUST execute before `file(...)`/diff predicates run (zero restricted-path existence oracle).
    - `wot_search`: wire `limit <= 200`, implement true early-stop once `hits.len() == limit` (without scanning remaining candidates solely for exact `total_hits`), truncate `line_text` at `8 KiB`, apply `RegexBuilder::size_limit(256 KiB)` + `dfa_size_limit(1 MiB)`, wall deadline `3s`.
    - `wot_derived::blame`: add `start_line..end_line` slice params and max file size cap (no loading arbitrary 256 MiB binaries into memory).
    - `diff`: separate `diff_stat` (summary file list) from per-file streamed hunks (`view: "patch"` truncated cleanly per file/hunk).
    - *(Phase 3):* Swap in the lazy streaming `wot_revset` planner backed by `wot_derived::ancestry` (`kind=0`) and shard `wot_derived::scip` (`kind=6`) per-file/symbol behind the exact same cursor API.

### Primitive 2: Typed RPC (`POST /api/v1/rpc`) + 1-RT Flat Read-Only Batch (`POST /api/v1/batch`)
- **Exact HTTP/2 Route Table:**

| Method & Path | Auth / CSRF | Limits & Contract |
| :--- | :--- | :--- |
| `POST /api/v1/rpc` | Cookie+CSRF+Origin **or** Bearer (reject dual; optional anonymous read if `allow_anonymous_read = true`) | Body `<= 4 MiB` (`max_rpc_body_bytes`). `{v: 1, req_id?, op, args?, fields?}`. Enforces `validate_field_mask` + `apply_field_projection` on `fields`; rejects `api_call`, `InternalOrCli`/machine-only ops, `attachment_s3_*`, and `tokens_file`; reply `<= 4 MiB`. |
| `POST /api/v1/batch` | Cookie+CSRF+Origin **or** Bearer | Body `<= 4 MiB`, `BatchRequest` **`{v: 1, ops: [{id, method, args?, fields?}]}`** (`additionalProperties: false`), **`<= 16` read-only ops**, aggregate weighted cost **`<= 32`**, total reply `<= 4 MiB`, deadline `10s`. Routes to `--read-sock` (`batch_read`) without `$ref` chaining; **forbids** all mutations, `auth_*`, `web_*`, `attachment_s3_*`, `approve`, and user-session/internal ops. Applies per-item `fields` projections and returns `200` `{v: 1, results: [{id, ok, data?, err?}]}`. |
| `GET /api/v1/events` | Cookie or Bearer + exact `Origin` | HTTP/2 SSE (`?repo=&events=&last_event_id=`). 25s heartbeat, bounded queue, live ACL filter across all **20** canonical SSE event names, immediate disconnect on revocation. |
| `GET /api/v1/blobs/:repo` | Cookie or Bearer | `?at=<AtSelector>&path=<repo_path>`. Streams `<= 1 MiB` chunks via `--read-sock`, enforces `acls.toml` + `sensitive_read` audit, composite ETag (`"<oid>:<acl_epoch>:<purge_epoch>:<acl_domain_hash>"`) `304` fast path, `nosniff`, `sandbox` CSP. |
| `GET /api/v1/attachments/:repo/:id` | Cookie or Bearer | Enforces repo ACL + immutable `acl_path` + purge (`410 Gone`). Inline ONLY verified `png`/`jpeg`/`webp`/`gif`; `attachment` otherwise. Streams CAS or S3 encrypted stream. |
| `POST /api/v1/attachments/:repo/:id/purge` | Cookie+CSRF+Origin **or** Bearer (owner + step-up) | Routes `"cas"` attachments through `wot_gc` (`purge`) so `purge_epoch` and tombs advance atomically, and routes `"s3"` / `"hybrid"` S3 attachments through crypto-shredding (`attachment_s3_purge`) + `EpochTombWatchCache` invalidation. |
| `POST /api/v1/uploads` | Cookie+CSRF+Origin **or** Bearer | Streaming/spooled upload (`<= web.media.max_attachment_bytes`, default `64 MiB`; spills `> 256 KiB` to temp spool file). Server verifies magic-byte MIME + computes BLAKE3/SHA-256; mints single-use principal-bound `upload_id`. |
| `POST /api/v1/uploads/s3/init`, `/:id/complete` & `/reap` | Cookie+CSRF+Origin **or** Bearer | Optional S3 tier: `/init` & `/:id/complete` drive `direct_encrypted` multipart uploads (`HeadObject` size verification + wrapped DEK); `/reap` triggers owner-gated S3 orphan reaping. |
| `POST /api/v1/auth/*` & `GET /api/v1/auth/me` | Pre-auth / user own-session + strict IP limit | `/cli/redeem`, `/webauthn/{register,login,stepup}/{begin,finish}`, `/logout`, `/logout_all`, and `GET /api/v1/auth/me`. Never returns `session_token` in JSON bodies. |
| `GET /api/v1/schema.json` | Public (no repo data) | Canonical `wot-api-0.5.0` JSON Schema manifest generated from `wot_proto::schema`. |
| `GET /`, `GET /_static/*`, SPA fallback | Public static shell (zero secrets/repo data in HTML) | Ed25519/BLAKE3-verified assets (`static_manifest_pubkey_hex`), strict UI CSP (`trusted-types wot-ui`), `frame-ancestors 'none'`. |

- **Weighted Batch Cost Table (`wot_proto::schema`, Max `32` units per `/batch` call, max `16` ops):**
  - Weight `1`: `read`, `list`, `stat`, `show`, `merge_base`, `comments`, `thread_get`, `attachment_info`, `resolve_prefix`, `export_name_list`, `events_since`
  - Weight `2`: `log`, `status`, `findings`, `radar`
  - Weight `3`: `diff`, `thread_list`
  - Weight `4`: `blame`
  - Weight `6`: `symbols`
  - Weight `8`: `search`, `map`
  - Weight `10`: `impact`
- **Canonical 26 `WireErrorCode`s + Edge Errors -> HTTP Status Mapping** (`wot_proto::schema::map_wire_error` & `native/wot_web/src/{routes.rs,security.rs}`):
  - `400 Bad Request`: `path_invalid`, `windows_unsafe_path` *(plus HTTP edge codes `batch_cost_exceeded`, `mutating_op_in_batch`, `cursor_expired`)*
  - `401 Unauthorized`: `unauthenticated` *(plus HTTP edge code `challenge_expired`)*
  - `403 Forbidden`: `acl_denied`, `grant_denied`, `user_session_required`, `hardware_key_required`, `capability_missing` *(plus HTTP edge codes `csrf_origin_denied`, `step_up_required`)*
  - `404 Not Found`: `not_found`, `missing_object`
  - `409 Conflict`: `cas_mismatch`, `case_collision`, `exact_match_ambiguous`, `ambiguous_prefix`, `waiting_on_parent`, `lease_rejected`, `purged_content_present`
  - `410 Gone`: `purged`
  - `412 Precondition Failed`: `owners_approval_missing`
  - `413 Payload Too Large`: `size_limit_exceeded`, `frame_too_large` *(plus HTTP edge code `payload_too_large`)*
  - `415 Unsupported Media Type`: HTTP edge code `unsupported_media_type`
  - `421 Misdirected Request`: `Host` / `:authority` mismatch against `[web].public_origin`
  - `422 Unprocessable Entity`: `exact_match_missing`, `check_failed`, `attribution_mismatch`
  - `429 Too Many Requests`: HTTP edge code `rate_limited`
  - `503 Service Unavailable`: `brain_unreachable`
  - `504 Gateway Timeout`: HTTP edge code `gateway_timeout` (`10s` batch deadline)
  - `507 Insufficient Storage`: `enospc` (includes fail-closed `audit_failed`)

### Primitive 3: Unified Schema Generation (`wot_proto` -> Web, CLI, Agents)
- Consolidate all typed API operation specs, `BatchRequest` (`{v: 1, ops}`), field-mask allowlists, batch costs, capability/permission metadata, `WireErrorCode::ALL` HTTP mappings, edge errors, and the 20 SSE event specs inside `native/wot_proto/src/schema.rs` (`wot-api-0.5.0`).
- Running `cargo run --release -p wot_proto --example gen_schema` (`make gen-schema`) deterministically generates:
  1. `web/src/api/wot-api.schema.json` (also served live at `GET /api/v1/schema.json`)
  2. `web/src/api/client.ts` (strict TypeScript types, RPC method table, batch helpers, and 20-event SSE union types for `web/`)
  3. Zero-drift verification in `.github/workflows/ci.yml` (`git diff --exit-code web/src/api/wot-api.schema.json web/src/api/client.ts`)
- `wot schema --api [TOPIC]` (`native/wot_cli/src/schema.rs`) exposes sliced discovery (`all`, `rpc`, `batch`, `events`, `errors`, `forge`, `media`, `auth`) without bundling runtime reflection libraries into `wot-client`.

### Primitive 4: Streaming & Live Resumable SSE (`GET /api/v1/events`)
- Event payload envelope: `id: <event_seq>\nevent: <event_name>\ndata: {"seq":..., "repo":..., "ts_ns":..., "payload":{...}}\n\n` (plus 25s `: keepalive` comment frames).
- **20 Canonical SSE Event Names (`wot_proto::schema`):** `change_landed`, `change_failed_check`, `approval_requested`, `change_conflicted`, `review_commented`, `handoff_requested`, `post_submit_culprit`, `issue_created`, `issue_updated`, `issue_commented`, `discussion_created`, `discussion_updated`, `discussion_commented`, `attachment_purged`, `purge_epoch_advanced`, `radar_updated`, `landing_queue_updated`, `approval_recorded`, `check_completed`, and `resync_required` (emitted when `last_event_id` falls behind the 256-entry ring buffer or `acl_epoch` invalidates cached state).

---

## Section 4: Unified Forge Model (`Issues` & `Discussions`) & Dual Human/Agent HCI

### 4.1 One Storage Model, Two First-Class UI Tabs
Separate Issues and Discussions backends force duplicate comment/attachment/search code and lossy copy-paste conversions. Instead, Wot stores **one unified `ForgeItems` + `ForgePosts` model** discriminated by `kind_u8` (`0 = issue`, `1 = discussion`), rendered in two cleanly separated UI tabs (`Issues` for actionable work items; `Discussions` for Q&A/RFCs/design) and supporting **lossless in-place promotion/demotion** (`#42` URL, ID, comments, and history stay intact).

### 4.2 New KV Partitions & Deterministic CBOR Schemas
Append **4** global `KvPartition` variants to `native/wot_store/src/backend.rs` (`KvPartition::ALL` 28 -> 32) and register all 4 in `?GLOBAL_PARTITIONS` (`apps/wot_core/src/wot_ra_machine.erl`):

1. **`ForgeItems` (`"forge_items"`):**
   - Counter key: `0x00 | repo_len_u16 | repo` -> `next_num_u64/big`
   - Primary key: `0x01 | repo_len_u16 | repo | item_num_u64/big`
   - UUID index: `0x02 | uuid(16)` -> `repo_len_u16 | repo | item_num_u64/big`
   - Sort index: `0x03 | repo_len_u16 | repo | kind_u8 | status_u8 | inv_updated_ns_u64 | item_num_u64` -> `<<>>`
   - **Primary CBOR value (`IntKeyMap`, strict metadata cap `<= 4 KiB`; zero markdown body inline!):**
     `{0: kind_u8 (0=issue,1=discussion), 1: uuid_v7(16), 2: title_tstr (<=256B), 3: body_blob_id(32) [CAS BlobObject], 4: by_principal_tstr, 5: status_u8 (0=open,1=in_progress,2=closed,3=locked,4=answered), 6?: close_reason_u8 (0=landed,1=not_planned,2=duplicate), 7: labels [tstr], 8: assignees [tstr], 9: linked_changes [{0: change_id(16), 1: edge_kind_u8 (0=resolves,1=references), 2: active_bool}], 10: created_ns_i64, 11: updated_ns_i64, 12?: closed_ns_i64, 13?: closed_by_tstr, 14?: category_tstr (q_and_a|rfc|general), 15?: answer_post_seq_u32, 16?: attachments [AttachmentRefMap], 17?: path_scope_bstr}`
2. **`ForgePosts` (`"forge_posts"`):**
   - Key: `repo_len_u16 | repo | item_num_u64/big | post_seq_u32/big`
   - **CBOR value (`body_blob_id` stored in CAS):**
     `{0: by_principal_tstr, 1: body_blob_id(32) [CAS BlobObject], 2: created_ns_i64, 3?: edited_ns_i64, 4?: deleted_bool, 5?: reply_to_seq_u32, 6?: attachments [AttachmentRefMap], 7?: via_agent_bool}`
3. **`ExternalMedia` (`"external_media"`):**
   - Primary key: `0x01 | repo_len_u16 | repo | attachment_id(16)` -> `{0: AttachmentRefMap, 1: state_u8 (0=pending,1=attached,2=purged), 2: owner_kind_u8 (0=none,1=issue,2=forge_post,3=review_comment), 3?: owner_key_bstr, 4?: immutable_acl_path_bstr, 5?: expires_ns_i64, 6?: purge_meta_map, 7?: s3_enc_meta_map}`
   - BLAKE3 reverse index (for `wot purge`): `0x02 | blake3_raw(32) | repo_len_u16 | repo | attachment_id(16)` -> `<<>>`
   - SHA-256 reverse index: `0x03 | sha256_raw(32) | repo_len_u16 | repo | attachment_id(16)` -> `<<>>`
   - **`AttachmentRefMap`:** `{0: storage_kind_u8 (0=cas,1=s3), 1: attachment_id(16), 2: sha256(32), 3?: blob_id(32), 4?: s3_key_tstr, 5: filename_tstr, 6: content_type_tstr, 7: byte_len_u64, 8: uploaded_by_tstr, 9: uploaded_ns_i64}`
4. **`WebauthnCreds` (`"webauthn_creds"`):**
   - Primary (`wot_auth:webauthn_primary_key/2`): `user_len_u16 | user_id | sha256(cred_id)(32)` -> `{0: cred_id_bstr, 1: cose_pubkey_bstr, 2: sign_count_u32, 3: backup_eligible_bool, 4: revoked_bool, 5: label_tstr, 6: created_ns_i64, 7?: last_used_ns_i64, 8?: aaguid_bstr, 9?: transports [tstr], 10: backup_state_bool}`
   - Reverse lookup (`wot_auth:webauthn_reverse_key/1`): `0xF2 | sha256(cred_id)(32)` -> `user_id_utf8`
5. **`ReviewComments` Extension (Backwards-Compatible):** Keep keys `0..=6` unchanged; add optional key `7?: attachments [AttachmentRefMap]` read with `r.take_opt(7)` so `v0.3.0` rows decode seamlessly.

*Important Architecture Note:* Neither `ForgeItems` nor `ForgePosts` adds a new `ObjectTag >= 7` to `wot_model::ObjectTag`, keeping `WotObject`, `wot_git`, and `verify_store_contents`'s strict `0..=6` tag checks intact. Because `body_blob_id` and CAS `AttachmentRefMap.blob_id` ARE standard `BlobObject`s (`tag = 0`), adding `ForgeItems` / `ForgePosts` / `ReviewComments` key `7` / `ExternalMedia` (`cas`) into `verify_refs_and_collect_roots` (`native/wot_store/src/verify.rs`) makes `wot gc`, `wot verify --strict --unreachable`, and `wot purge` work uniformly across repo files, issue/comment text, and pasted screenshots!

### 4.3 Explicit Change↔Issue Edges (Stacked & Mutable Safe)
Regex scraping ("Fixes #42") breaks when stacked Changes are amended, split, reordered, or ejected. Wot models `linked_changes` as explicit structured edges (`resolves` vs. `references`):
- When Change `kmpq` lands at `main@143` (`change_landed`), any `open`/`in_progress` issue with an active `resolves` edge auto-transitions to `closed (reason: landed)` with an immutable timeline event (`"Closed by Change kmpq landing at main@143"`). Note: this automatic train transition does NOT require `issue:close` on the author's token because `OWNERS` + checks already authorized landing.
- When `kmpq` is ejected from the Landing Train (`change_failed_check` / `change_conflicted`), linked issues stay `open` and show a clear non-noisy chip. When split (`wot split`), explicit UI/CLI prompts carry or reassign edges rather than silently dropping them.

### 4.4 Human Web UI Ergonomics (10-Second Clarity, Zero Git Baggage)
- **5 Clean Navigation Tabs:**
  1. **Code:** Defaults to `main@142 · live` with a snapshot time-travel selector (never "branches" or "checkout").
  2. **Changes:** Living, stackable changes rendered as a vertical **Stack spine** with monospace `k..z` pills (`kmpq` + tooltip *"Stable Change ID — stays the same as you edit"*), progressive filter chips (`Active stacks`, `Needs my approval`, `On train`) driving an editable revset bar, inline amber `radar` overlap badges (*"Overlaps with Change `mrxv` on 2 files — compare"*), concrete 3-way conflict labels (`Your change (kmpq)` / `Original (base)` / `Incoming (...)`), and a path-level `OWNERS` matrix (`"src/auth/ — needs 1 of @alice, @bob"`).
  3. **Landing Train:** Live linear conveyor (`Queued -> Testing -> Landed` or `Ejected` with exact culprit Change & check logs). Never "Merge Queue".
  4. **Issues:** Actionable work items linked to `ChangeId`s, with structured close reasons and assignees.
  5. **Discussions:** Category-tagged (`Q&A`, `RFC`, `General`) threads with optional `Accepted Answer` highlighting and `Promote to Issue` in-place action.
- **Human Security UX (3-Part Standard: What / Why / Next Step):**
  - **Action-Bound WebAuthn Sheet:** Clearly shows exact target & digest before triggering passkey prompt (e.g., *"Permanently purge `debug.png` (`sha256:9f2a...`). Reason required."*), plus clear recovery guidance on cancellation or missing key.
  - **Content-Tiered Attachment Cards:** Safe rasters render inline; SVGs render non-interactively via `<img>` with *"Static preview — scripts disabled"* + Download; HTML/active files never render inline and show a 3-part safety card; large videos show poster + size without auto-preloading.
  - **Purged Tombstones (`410 Gone`):** Renders an explicit audit tombstone card inline (*What: Attachment purged (with optional filename redaction) / Why: Removed by @alice — Reason: "..." / Next: Continue reading or request redacted upload*) so neither humans nor agents treat purges as missing files.

### 4.5 CLI & AI Agent Parity + Granular `wot_grant` Capabilities
- **Symmetric CLI Verbs:** `wot issue {list, view, create, edit, comment, link, close, reopen}`, `wot discuss {list, view, create, edit, comment, accept-answer, promote, lock}`, `wot attach {upload, info, download}` (plus inline `--attach <path>` and `--upload-id <id>` on create/edit/comment), `wot auth web`. All support `--json`, validated `--fields <mask>`, and deterministic exit codes `0..=5` with 3-part JSON error envelopes (`requires_human_stepup: true` cleanly halts retry loops).
- **Least-Privilege, Thread-Kind-Separated `wot_grant` Scopes:**
  - *Default-safe opt-in for agents (strictly separated by thread `kind` = `"issue"` vs `"discussion"`):* `issue:read`, `discussion:read`, `attachment:read`, `issue:create`, `discussion:create`, `issue:comment`, `discussion:comment`, `attachment:upload` (quota-limited), `issue:link` (on agent's own changes). Unfiltered queries spanning both kinds require `{all_of, [<<"issue:*">>, <<"discussion:*">>]}`, preventing `discussion:*` tokens from reading or mutating issues. Every agent-authored item displays an explicit `agent` + delegator attribution badge.
  - *Gated off-by-default for agents:* `issue:triage` (labels/assignees/promote), `issue:close`, `issue:reopen`, `discussion:lock`, `discussion:accept_answer`.
  - *Hard-denied for agent tokens (human + hardware step-up only):* `attachment:purge`, `content:delete`, `acl:reload`, `change:approve` (no self-approval), and all `wot admin` (`kek`, `purge`, `user`, `machine`, `flaky`, `release`, `git`) operations.

---

## Section 5: Attachments & Media Storage (CAS + Optional S3/R2)

Both tiers share **one transparent API** (`uploads` -> `upload_id` -> attach to review comment / issue / post). Callers never specify hashes or inspect `ObjectId`s directly.

### 5.1 Native CAS Tier (`<= 64 MiB` Default, Configurable Up to `256 MiB`)
- **Zero-Oracle Upload:** `POST /api/v1/uploads` streams raw bytes into `wot_vcs` / `put_obj_*`, computes BLAKE3 & SHA-256 server-side (never accepting caller-supplied `ObjectId` hints), verifies magic-byte MIME against `allowed_mime_types`, stores via FastCDC (`ChunkObject` + `BlobObject`), and returns an opaque 128-bit single-use `upload_id` bound to `{user_id, repo, expires_ns = +15m, used = false}` plus a `pending` `ExternalMedia` record.
- **GC & `wot verify` Protection:** Attaching consumes the lease (`take_upload_lease`), locks `immutable_acl_path` onto `ExternalMedia`, transitions `state` to `attached`, and protects the `blob_id` via `verify_refs_and_collect_roots` (`native/wot_store/src/verify.rs`) so neither `wot gc` nor `wot verify --unreachable` flags live attachments.
- **`v0.3.0` Rollback Decision:** Mirror active CAS `attachment` `blob_id`s into existing `KvPartition::Pins` (or document a strict one-way upgrade contract prohibiting `v0.3.0` GC runs after CAS attachments exist).
- **Purge:** `wot purge <repo> <blob_id>` scrubs pack/bao segments (ref-counting FastCDC chunks), sets `ExternalMedia.state = purged`, updates `wot-web`'s in-memory purge epoch cache, and forces `410 Gone` everywhere.

### 5.2 Optional External S3/R2 Encrypted Media Tier (`> 256 MiB` or Offloaded Ephemeral Media)
Strictly disabled by default (`[web.media.s3].enabled = false`). Lives **completely outside** `FjallPackStore`, `wot_port` stdio, `wot-engine`, and `collect_all_gc_roots` (so missing external bytes never trigger false `MissingObject` errors during `wot verify`).

1. **Formal STREAM Chunked `AES-256-GCM` AEAD (`wot_model::kek`, 64 KiB Chunks, Non-Convergent):**
   - Generate a fresh random 256-bit `DEK`, 12-byte `wrap_nonce`, and 4-byte STREAM `nonce_prefix` per attachment (preventing cross-tenant file confirmation attacks).
   - Derive `K_enc = derive_stream_content_key(DEK, attachment_id)` (keyed BLAKE3 KDF over `"wot-s3-enc-v1"` + `attachment_id`).
   - Encrypt each 64 KiB chunk `i` using **`AES-256-GCM`** (`ring::aead::AES_256_GCM`, `"aes-256-gcm-stream-v1"`, giving zero C deps on server/CLI and native WebCrypto parity in `web/public/media-sw.js` `direct_encrypted` mode):
     - **12-byte nonce:** `nonce_prefix(4) || u56_be(i)(7) || final_flag(1)` (bounds chunk reordering & truncation)
     - **79-byte AAD:** `"wot-att-v1"(10) || u32_be(aad_kek_id)(4) || attachment_id(16) || blake3(repo)(32) || u64_be(i)(8) || final_flag(1) || u64_be(total_plaintext_len)(8)`
   - Wrap `DEK` (`AES-256-GCM(KEK[kek_id], wrap_nonce, DEK, AAD="wot-dek-wrap-v1" || kek_id || att_id || repo_hash)`) under versioned External `KEK[kek_id]` stored **strictly outside `fjall` and S3** (`0600` sealed keyfile managed by `wot admin kek init|rotate|rewrap`). Storing immutable `aad_kek_id` in `S3EncMeta` CBOR key `8` alongside mutable wrapping `kek_id` (key `0`) allows `wot admin kek rewrap` to re-wrap DEKs without re-uploading S3 ciphertext.
   - Authenticate each 64 KiB chunk's 16-byte GCM tag **before flushing any plaintext byte** to HTTP clients; fail closed on truncated EOF (`final_flag != 1` or length/BLAKE3 mismatch).
2. **Two Transfer Modes:**
   - **`delivery_mode = "proxy"` (Default):** `wot-web` streams encrypted chunks to/from S3/R2 using pure-Rust SigV4 (`O(1)` 64 KiB RAM per stream, zero BEAM/engine load), enforces private VPC endpoints, verifies magic-byte MIME + plaintext BLAKE3, and guarantees uniform security headers (`CSP`, `nosniff`, `Cache-Control`).
   - **`delivery_mode = "direct_encrypted"` (Optional for Multi-GB Videos):** Browser (WebCrypto AES-256-GCM + ~15 KiB BLAKE3 WASM) or `wot` CLI encrypts `5–8 MiB` parts client-side, uploads ciphertext directly to opaque S3 key `enc/<uuid_v7>` via short-lived (5-min) scoped SigV4 multipart PUT URLs, and verifies/completes via `/uploads/s3/:id/complete` (`HeadObject` byte length verification). Downloads use a same-origin Service Worker decrypting byte-range chunks for native `<video>` `206 Partial Content` scrubbing.
3. **Instant Crypto-Shredding `wot purge` & S3 GC:**
   - On purge: synchronously destroy `wrapped_dek`, flip `ExternalMedia.state = purged`, kill any active `wot-web` download task for that `attachment_id`, force Raft snapshot compaction / per-purge-epoch sub-KEK rotation (so old Raft WALs retain zero recoverable DEKs), and enqueue a durable `purge.pending` S3 `DeleteObject` (requiring bucket versioning disabled or version-ID delete).
   - Background orphan reaper sweeps `pending` records past TTL (`> 1h`), relies on a bucket lifecycle rule to abort uncommitted multipart uploads after `24h`, and garbage-collects deleted external objects safely separated from `FjallPackStore::gc`.
4. **S3/R2 SSRF Hardening:** Pin `endpoint` statically in config, mandate TLS 1.3 (`allow_insecure_http = false`), force `max_redirects = 0`, and reject loopback / RFC1918 / link-local / `169.254.169.254` resolved IPs unless explicitly opted in (`allow_private_endpoints = true`) for local MinIO testing.

---

## Section 6: Configuration, Packaging, Cross-Platform & Verification Matrix

### 6.1 Configuration Schema (`config/wot-web.toml`, Fail-Closed Validation)
```toml
[web]
enabled = false                         # explicit opt-in required
listen_addr = "127.0.0.1:8443"
tls_mode = "pem"                        # "pem" | "plain_loopback_only" ("acme" is rejected fail-closed)
tls_cert_path = ""
tls_key_path = ""
public_origin = ""                      # REQUIRED if enabled = true; startup fails closed if empty
blob_sandbox_origin = ""                # optional isolated origin distinct from public_origin
trusted_proxies = []                    # explicit CIDR allowlist; empty = ignore X-Forwarded-*
max_rpc_body_bytes = 4194304            # 4 MiB (valid range 1..=16 MiB)
max_batch_ops = 16
max_batch_cost = 32
max_concurrent_streams_per_conn = 16
http2_max_reset_streams_per_min = 60
max_sse_per_user = 4
static_dir = ""                         # contains built UI (`wot-web-ui`) + static_manifest.json
static_manifest_pubkey_hex = ""         # REQUIRED (64-hex Ed25519 key) whenever static_dir is set

[web.auth]
cookie_name = "__Host-wot_session"
session_ttl_secs = 43200                # 12h absolute (1..=2592000)
session_idle_secs = 7200                # 2h idle (1..=session_ttl_secs)
max_sessions_per_user = 16              # 1..=256
webauthn_rp_id = ""
webauthn_rp_name = "Wot Forge"
webauthn_allow_synced_passkeys_for_owner_actions = false
allow_bearer_header = true
allow_anonymous_read = false

[web.auth.oidc]
enabled = false                         # reserved; `enabled = true` is rejected fail-closed at startup
issuer = ""
jwks_uri = ""
client_id = ""

[web.rate_limit]
enabled = true
auth_rpm_per_ip = 20
unauth_rpm_per_ip = 60
rpc_weighted_rpm_per_user = 600
sensitive_read_rpm_per_user = 120
upload_rpm_per_user = 30
upload_bytes_per_hour_per_user = 1073741824

[web.media]
backend = "cas"                         # "cas" | "s3" | "hybrid" ("s3"/"hybrid" require media.s3.enabled = true)
max_attachment_bytes = 67108864         # 64 MiB default CAS attachment cap (max 268435456)
s3_threshold_bytes = 67108864           # in "hybrid" mode, spill >64 MiB to S3/R2
allowed_mime_types = ["image/png", "image/jpeg", "image/webp", "image/gif", "text/plain", "application/pdf", "video/mp4", "video/webm", "application/zip"]
inline_mime_types = ["image/png", "image/jpeg", "image/webp", "image/gif"]

[web.media.s3]
enabled = false
endpoint = ""
region = "auto"
bucket = ""
prefix = "wot-attachments/"
force_path_style = true
access_key_id_env = "WOT_S3_ACCESS_KEY_ID"
secret_access_key_env = "WOT_S3_SECRET_ACCESS_KEY"
kek_source = "keyfile"                  # "keyfile" | "kms"
kek_path = "/etc/wotd/media.kek"        # atomic 0600 sealed keyfile (`wot admin kek init`)
delivery_mode = "proxy"                 # "proxy" | "direct_encrypted"
presign_ttl_secs = 60
allow_insecure_http = false
allow_private_endpoints = false

[web.upstream]
wotd_unix_socket = "/var/run/wotd/api.sock" # mutually exclusive with wotd_tls_addr
# wotd_tls_addr = "127.0.0.1:9443"          # requires brain_ed25519_pubkey AND paired mTLS cert+key below
brain_ed25519_pubkey = ""
# mtls_client_cert_path = "/etc/wotd/web-machine.crt"
# mtls_client_key_path = "/etc/wotd/web-machine.key"
engine_read_sock = "/var/lib/wotd/wot-engine-read.sock" # matches config/wotd.toml [server].read_sock_path
```

### 6.2 Audience & Release Packaging Separation (`FEATURES.md` Alignment)
| Deliverable | Contents | Audience Impact |
| :--- | :--- | :--- |
| `wot-client-<ver>-<target>` | `wot` + `wot-git-shim` + completions + manpages | **Zero** Erlang, Node, Cowboy, S3, or Web UI dependencies. Adds `wot auth web` & `wot issue`/`discuss`/`attach`. |
| `wot-server-<ver>-<target>` | `wotd` (3 Hex deps) + `wot-engine` (`--read-sock`) + `wot-git` | **Zero** HTTP/Node/S3 deps. Remains clean headless consensus & VCS brain. |
| `wot-node-<ver>-<target>` | `wot-node` + `wot-sandbox-exec` | Unchanged build-cluster worker. |
| `wot-web-<ver>-<target>` *(New Optional)* | Standalone `wot-web` Rust HTTP/2 + SSE + S3/AEAD binary | Downloaded **only** by operators enabling the Web Forge UI. |
| `wot-web-ui-<ver>.tar.gz` *(New Optional)* | Built static UI + `wot-api.schema.json` + Ed25519/BLAKE3 manifest | Built in one Linux-only Node 22 CI job; no Node needed on macOS/Windows runners or production hosts. |

### 6.3 Cross-Platform & Backwards Compatibility Checklists
- **Windows:** `--read-sock` uses `\\.\pipe\wot-engine-read-<id>` Named Pipes (`interprocess`) on Windows and UDS on Unix; `wot-web` binds TCP/TLS only; path checks reject `\`, `/..`, drive letters (`C:`), NUL, and Windows reserved names (`CON`, `PRN`, `NUL`); keyfile ACL checks tolerate `{win32, nt}`; WebAuthn supports `RS256` (Windows Hello); all cross-OS CI tests use an in-process mock S3 server, and the Linux `web-integration` CI job verifies the signed `web/dist` bundle against a live `wot-web` gateway.
- **`v0.3.0` Store Compatibility:** Existing `v0.3.0` `fjall` stores open cleanly with 4 new empty keyspaces; `ReviewComments` decodes keys `0..=6` when `7` is absent; `SessionRecord` defaults `auth_method_u8 = 0`; `:9443` and `v0.3.0` CLIs work identically.

### 6.4 Adversarial Security & Integration Verification Matrix
- **Rust (`cargo test --workspace --release` across Linux/macOS/Windows):**
  - `wot_store`: 32 `KvPartition` codecs, `v0.3.0` store fixture upgrade + `verify_pack_store --strict --unreachable`, CAS attachment GC retention, purge scrubbing across `ForgeItems`/`ForgePosts`/`ReviewComments`.
  - `wot_vcs` & `wot_revset`: Issue/Discussion monotonic `#num` CAS, CAS-stored bodies, Change↔Issue auto-close & eject handling, path traversal & case-collision rejection on `OWNERS`/`.wot/**`, `check_any_owned_dir` multi-dir approval exploit test, ACL pre-filter existence-oracle tests, revset/search budget cutoff tests.
  - `wot_web`: Stream AEAD tamper/reorder/truncation/cross-object tests, `ETag` `304` instant purge/ACL eviction tests, SigV4 vector tests, SSRF blocked-IP/redirect tests, HTTP/2 Rapid-Reset/frame-cap/2 MiB streaming memory tests, CSRF/`Origin`/`Sec-Fetch-Site` rejections, SVG/HTML `Content-Disposition: attachment` + sandbox CSP checks, WebAuthn `BE=1`/signCount/`rpIdHash`/`action_digest` tests.
- **Erlang Common Test (`rebar3 ct` — all 9 suites across `apps/*/test/` and `test/ct/` on Linux/macOS/Windows):**
  - Auth ETS `protected` enforcement, Raft failover revocation non-resurrection test, `wot_audit` group-commit durability test, `wot_events` path-ACL filtering & `purge_epoch_advanced` redaction, `wot_api_phase0b_SUITE` & `wot_grant_SUITE` kind-scoped permissions, `lists:all` multi-directory `approve` ownership, and dual-plane `wot_port` latency under concurrent `--read-sock` load.
- **Linux End-to-End CI (`web-integration` job in `.github/workflows/ci.yml`):**
  - `rust` CI job verifies zero `gen_schema` drift (`cargo run --release -p wot_proto --example gen_schema` + `git diff --exit-code web/src/api/wot-api.schema.json web/src/api/client.ts`) and runs all `wot_web` S3 STREAM `AES-256-GCM`, WebAuthn `signCount` rollback, composite ETag, SSRF, and CSRF tests against in-process mock upstreams/S3 servers across Linux, macOS, and Windows.
  - `web-integration` CI job builds the signed `web/dist` bundle (`static_manifest.json` + `static_manifest.pubkey.hex`), runs `npm test` (Vitest UI/client unit tests), launches a live `wot-web` process pinned to `static_manifest_pubkey_hex` (`plain_loopback_only`), and verifies signed SPA delivery, `Content-Security-Policy` headers, and `403` CSRF/Origin rejection on `POST /api/v1/rpc`.

---

## Section 7: Phased Delivery Roadmap & Exit Criteria

| Phase | Deliverables | Exit Criteria |
| :--- | :--- | :--- |
| **Phase 0: Security Foundations & Dual-Plane Engine** | Fix all §1.1–1.3 core flaws (`wot_auth` `protected` ETS + Raft replication + channel binding + `SessionRecord` key 9, ingress path canonicalization, multi-dir `approve` fix, fail-closed `handoff`, `radar` ACLs, `sccache_get`/`git_import` locks, `wot_audit` group-commit, `wot_events` seq+ACL+`pg` signals, `wot_port` vs `--read-sock` concurrent read plane, `wot_proto` schema IR + codegen). | `cargo clippy -D warnings`, `cargo test --workspace --release`, `rebar3 dialyzer`, `rebar3 ct` green on Linux/macOS/Windows; `:9443` `v0.3.0` CLI regression suite passes; concurrent read flood adds negligible latency to `wot_ref_writer`. |
| **Phase 1: Standalone `wot-web` + 4-Primitive API + Code/Stack UI** | `native/wot_web` HTTP/2+SSE gateway, `wot auth web`, `/api/v1/rpc` (`fields` projections), flat `/api/v1/batch` (`{v: 1, ops}`), `/api/v1/events` (20 canonical SSE events), `/api/v1/blobs/:repo` (composite `ETag` `304` + sandbox headers), bounded revset/search caps, `web/` SPA (Code, Changes stack spine with live revset/chip filtering, inline `radar`, concrete 3-way conflicts, `OWNERS` matrix, Landing Train). | Security tests green (CSRF, Origin, composite `ETag` instant purge/ACL eviction, HTTP/2 Rapid-Reset, `<= 2 MiB` stream heap, Markdown/Mermaid/SVG XSS blocked); Vitest UI suite and `web-integration` live `wot-web` CI job green. |
| **Phase 2: Unified Forge Threads, CAS Attachments, CLI Parity & Passkeys** | `ForgeItems`/`ForgePosts`/`ExternalMedia`/`WebauthnCreds` partitions, CAS-stored bodies, explicit `resolves`/`references` Change↔Issue automation, CLI/agent parity (`wot issue`, `wot discuss`, `wot attach`, kind-separated `wot_grant`, sliced `wot schema --api`), CAS attachments + `collect_all_gc_roots`, WebAuthn passkeys (`ES256`/`EdDSA`/`RS256`, `BE=0`, single-use `action_digest` JIT step-up, `signCount` rollback revocation). | `v0.3.0` store fixture upgrade + `wot verify --strict --unreachable` green; `wot admin purge` (and `/api/v1/attachments/:repo/:id/purge`) scrubs thread bodies & attachments via `wot_gc` to `410 Gone` Tombstones; agent-token privilege escalation suite green. |
| **Phase 3: Optional S3/R2 Encrypted Media + Scale Planner** | Pure-Rust SigV4 + STREAM `AES-256-GCM` chunked AEAD + KEK isolation (`wot admin kek rewrap`), `proxy` & `direct_encrypted` modes, crypto-shredding purge + S3 outbox + orphan reaper, lazy streaming `wot_revset` planner (`wot_derived::ancestry`), sharded per-file `wot_derived::scip`, `blame` range slicing. | Cross-OS mock S3 STREAM `AES-256-GCM` + `web-integration` CI suites green; tamper/truncate/SSRF/WAL-purge tests pass; large-repo revset/SCIP benchmarks pass within `<= 2s` budget. |
| **Phase 4: Packaging, Docs & `v0.4.0` / `wot-api-0.5.0` Release** | `release.yml` & `ci.yml` updates (`wot-web` target binaries + Linux-built `wot-web-ui-<ver>.tar.gz` + Ed25519 manifest + `gen_schema` drift check), `Makefile` (`build-web`, `test-web`, `gen-schema`), updated `FEATURES.md`, `docs/operator-guide.md`, `docs/user-guide.md`, `docs/agent-guide.md`, `AGENTS.md`, `SKILL.md`, `llms.txt`. | 100% green CI/security matrix across Ubuntu, macOS, and Windows; `wot-client` & `wot-server` remain free of Node/Web deps; verified live upgrade from `v0.3.0`. |
