//! HTTP/2 + HTTP/1.1 request routing enforcing §3 API contracts, bounded bodies/batches,
//! streaming blobs (`<= 1 MiB` chunks), and fail-closed CSRF/Origin/ACL checks.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, VARY};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::Frame as BodyFrame;
use http_body_util::{BodyExt, StreamBody};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use wot_model::{validate_repo_id, validate_repo_path};
use wot_proto::schema::{
    RpcChannel, build_api_schema_ir, find_op_spec, generate_json_schema, validate_batch_plan,
};
use wot_proto::{AtSelector, BatchReadItem, ObjectId, WireErrorCode};

use crate::config::ValidatedWebConfig;
use crate::etag::{BlobAuthzState, EtagDecision, evaluate_conditional_blob};
use crate::rate_limit::RateLimiter;
use crate::security::{
    ApiHttpError, AuthChannel, ExtractedAuth, HttpBoxBody, apply_common_security_headers,
    apply_sandbox_blob_headers, check_host_header, enforce_binary_mutation_guards,
    enforce_json_mutation_guards, extract_auth, format_session_cookie, full_box_body,
    json_error_response, json_ok_response, read_bounded_body, resolve_client_ip,
    set_cookie_header, sniff_mime_and_disposition,
};
use crate::sse::{handle_events_sse, simple_percent_decode};
use crate::static_assets::StaticAssetStore;
use crate::upstream::UpstreamGateway;
use crate::webauthn::{
    ChallengeKind, WebAuthnManager, compute_action_digest, decode_b64u_or_b64, effective_rp_id,
    verify_assertion, verify_registration,
};

const DEFAULT_BLOB_CHUNK_BYTES: usize = 1024 * 1024;
const INLINE_ATTACHMENT_STAGE_THRESHOLD: usize = 2 * 1024 * 1024;
const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;
const MAX_BATCH_REPLY_BYTES: usize = 4 * 1024 * 1024;
const BATCH_DEADLINE: Duration = Duration::from_secs(10);

use crate::s3_media::{S3MediaService, parse_att_id_16, rx_to_box_body};

/// Shared runtime state for serving gateway requests.
#[derive(Clone)]
pub struct WebGatewayState {
    pub cfg: ValidatedWebConfig,
    pub upstream: Arc<dyn UpstreamGateway>,
    pub limiter: RateLimiter,
    pub static_assets: Option<StaticAssetStore>,
    pub webauthn: WebAuthnManager,
    pub s3_media: Option<Arc<S3MediaService>>,
    pub cached_schema_json: Bytes,
    pub sse_poll_interval: Option<Duration>,
    pub blob_chunk_bytes: usize,
}

impl WebGatewayState {
    #[must_use]
    pub fn new(
        cfg: ValidatedWebConfig,
        upstream: Arc<dyn UpstreamGateway>,
        static_assets: Option<StaticAssetStore>,
    ) -> Self {
        let limiter = RateLimiter::new(cfg.raw.rate_limit.clone(), cfg.raw.max_sse_per_user);
        let schema_bytes = serde_json::to_vec(&generate_json_schema())
            .map(Bytes::from)
            .unwrap_or_else(|_| Bytes::from_static(b"{}"));
        Self {
            cfg,
            upstream,
            limiter,
            static_assets,
            webauthn: WebAuthnManager::new(),
            s3_media: None,
            cached_schema_json: schema_bytes,
            sse_poll_interval: None,
            blob_chunk_bytes: DEFAULT_BLOB_CHUNK_BYTES,
        }
    }

    #[must_use]
    pub fn with_s3_media(mut self, s3: Arc<S3MediaService>) -> Self {
        self.s3_media = Some(s3);
        self
    }
}

#[derive(Debug, Deserialize)]
struct RpcHttpEnvelope {
    v: u8,
    #[serde(default)]
    req_id: Option<String>,
    op: String,
    #[serde(default)]
    args: Value,
}

#[derive(Debug, Deserialize)]
struct BatchHttpEnvelope {
    v: u8,
    ops: Vec<BatchReadItem>,
}

#[derive(Debug, Deserialize)]
struct CliRedeemBody {
    code: String,
}

#[derive(Debug, Deserialize)]
struct WebauthnRegisterFinishBody {
    challenge_id: String,
    client_data_json: String,
    attestation_object: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    transports: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WebauthnLoginBeginBody {
    #[serde(default)]
    #[allow(dead_code)]
    user_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WebauthnAssertionFinishBody {
    challenge_id: String,
    raw_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    #[serde(default)]
    action: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct WebauthnStepupBeginBody {
    action: Value,
}

/// Top-level HTTP/2 & HTTP/1.1 router invoked by `hyper` for each request.
pub async fn dispatch_http_request(
    req: Request<hyper::body::Incoming>,
    peer_addr: SocketAddr,
    state: Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, Infallible> {
    let resp = match handle_inner(req, peer_addr, &state).await {
        Ok(r) => r,
        Err(err) => json_error_response(err),
    };
    Ok(resp)
}

async fn handle_inner(
    req: Request<hyper::body::Incoming>,
    peer_addr: SocketAddr,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;
    let path = uri.path();
    let client_ip = resolve_client_ip(peer_addr.ip(), &headers, &state.cfg);

    if method == Method::GET && path == "/api/v1/schema.json" {
        check_host_header(&headers, &uri, &state.cfg)?;
        state.limiter.check_ip_unauth(client_ip)?;
        let mut resp = Response::new(full_box_body(state.cached_schema_json.clone()));
        *resp.status_mut() = StatusCode::OK;
        let h = resp.headers_mut();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        h.insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=60"));
        apply_common_security_headers(h);
        return Ok(resp);
    }

    if method == Method::POST && path == "/api/v1/auth/cli/redeem" {
        state.limiter.check_ip_auth(client_ip)?;
        let dual_check = extract_auth(
            &headers,
            &state.cfg.raw.auth.cookie_name,
            state.cfg.raw.auth.allow_bearer_header,
        )?;
        let _ = dual_check;
        enforce_json_mutation_guards(&headers, &uri, &state.cfg, None, false)?;
        let bytes = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
        let parsed: CliRedeemBody = serde_json::from_slice(&bytes).map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                format!("Invalid JSON body: {e}"),
                false,
                "fix_request",
            )
        })?;
        if parsed.code.trim().is_empty() {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                "Missing one-time login `code`.",
                false,
                "fix_request",
            ));
        }

        let redeemed = state
            .upstream
            .call_control(
                "web_login_redeem",
                None,
                None,
                json!({ "code": parsed.code }),
            )
            .await?;

        let sess_tok = redeemed
            .get("session_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ApiHttpError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    "Upstream web_login_redeem omitted session_token.",
                )
            })?;
        let csrf = redeemed.get("csrf_token").cloned().unwrap_or(Value::String(String::new()));
        let expires_ns = redeemed.get("expires_ns").cloned().unwrap_or(json!(0));
        let hw_flags = redeemed.get("hw_flags").cloned().unwrap_or(json!(0));
        let user = redeemed.get("user").cloned().unwrap_or(json!({}));

        // Session token lives strictly inside HttpOnly cookie; NEVER return it in JSON body.
        let mut resp = json_ok_response(
            StatusCode::OK,
            &json!({
                "expires_ns": expires_ns,
                "csrf_token": csrf,
                "hw_flags": hw_flags,
                "user": user,
            }),
        );
        let cookie = format_session_cookie(&state.cfg, sess_tok, state.cfg.raw.auth.session_ttl_secs);
        set_cookie_header(resp.headers_mut(), &cookie);
        return Ok(resp);
    }

    if method == Method::POST && path.starts_with("/api/v1/auth/webauthn/") {
        return handle_webauthn_route(path, &headers, &uri, body, client_ip, state).await;
    }

    if method == Method::GET && path == "/api/v1/auth/me" {
        check_host_header(&headers, &uri, &state.cfg)?;
        state.limiter.check_ip_unauth(client_ip)?;
        let auth = require_auth(&headers, &state.cfg)?;
        let me = state
            .upstream
            .call_control("auth_me", Some(auth.channel), Some(&auth.token), json!({}))
            .await?;
        return Ok(json_ok_response(StatusCode::OK, &me));
    }

    if method == Method::POST && (path == "/api/v1/auth/logout" || path == "/api/v1/auth/logout_all") {
        state.limiter.check_ip_auth(client_ip)?;
        let auth = require_auth(&headers, &state.cfg)?;
        enforce_json_mutation_guards(&headers, &uri, &state.cfg, Some(&auth), true)?;
        let _ = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
        let op = if path.ends_with("logout_all") {
            "web_logout_all"
        } else {
            "web_logout"
        };
        let out = state
            .upstream
            .call_control(op, Some(auth.channel), Some(&auth.token), json!({}))
            .await?;
        let mut resp = json_ok_response(StatusCode::OK, &out);
        let cleared = format_session_cookie(&state.cfg, "", 0);
        set_cookie_header(resp.headers_mut(), &cleared);
        return Ok(resp);
    }

    if method == Method::POST && path == "/api/v1/rpc" {
        let auth = require_auth(&headers, &state.cfg)?;
        enforce_json_mutation_guards(&headers, &uri, &state.cfg, Some(&auth), true)?;
        let bytes = read_bounded_body(body, state.cfg.raw.max_rpc_body_bytes).await?;
        let env: RpcHttpEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                format!("Invalid JSON RPC body: {e}"),
                false,
                "fix_request",
            )
        })?;
        if env.v != 1 {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                format!("Unsupported envelope version {}, expected 1.", env.v),
                false,
                "fix_request",
            ));
        }

        let op_name = env.op.trim();
        if op_name.starts_with("attachment_s3_") {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::GrantDenied,
                format!("Operation `{op_name}` is restricted to gateway media endpoints and CLI."),
            ));
        }
        let ir = build_api_schema_ir();
        let Some(spec) = find_op_spec(&ir, op_name) else {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::GrantDenied,
                format!("Operation `{op_name}` is not allowed on /api/v1/rpc."),
            ));
        };
        if spec.channel == RpcChannel::InternalOrCli {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::GrantDenied,
                format!("Operation `{op_name}` is restricted to internal/CLI channels."),
            ));
        }

        let cost = spec.batch_cost.unwrap_or(5);
        state.limiter.check_user_rpc_weighted(&auth.token, cost)?;

        let data = state
            .upstream
            .call_control(op_name, Some(auth.channel), Some(&auth.token), env.args)
            .await?;

        let reply_json = json!({
            "v": 1,
            "req_id": env.req_id.unwrap_or_default(),
            "ok": true,
            "data": data,
        });
        let encoded = serde_json::to_vec(&reply_json).unwrap_or_default();
        if encoded.len() > MAX_BATCH_REPLY_BYTES {
            return Err(ApiHttpError::edge(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "RPC response exceeded 4 MiB cap; use streaming endpoint.",
                false,
                "use_streaming_or_tier2",
            ));
        }
        return Ok(json_ok_response(StatusCode::OK, &reply_json));
    }

    if method == Method::POST && path == "/api/v1/batch" {
        let auth = require_auth(&headers, &state.cfg)?;
        enforce_json_mutation_guards(&headers, &uri, &state.cfg, Some(&auth), true)?;
        let bytes = read_bounded_body(body, state.cfg.raw.max_rpc_body_bytes).await?;
        let env: BatchHttpEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                format!("Invalid JSON batch body: {e}"),
                false,
                "fix_request",
            )
        })?;
        if env.v != 1 {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                format!("Unsupported envelope version {}, expected 1.", env.v),
                false,
                "fix_request",
            ));
        }
        if env.ops.len() > state.cfg.effective_max_batch_ops {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "batch_cost_exceeded",
                format!(
                    "Batch has {} items (max {}).",
                    env.ops.len(),
                    state.cfg.effective_max_batch_ops
                ),
                false,
                "split_batch",
            ));
        }

        let ir = build_api_schema_ir();
        for item in &env.ops {
            let m = item.method.as_str();
            if m.starts_with("auth_")
                || m.starts_with("web_")
                || m.starts_with("attachment_s3_")
                || m == "approve"
            {
                return Err(ApiHttpError::edge(
                    StatusCode::BAD_REQUEST,
                    "mutating_op_in_batch",
                    format!("Operation `{m}` is forbidden inside /api/v1/batch."),
                    false,
                    "use_rpc_or_auth_route",
                ));
            }
            if let Some(spec) = find_op_spec(&ir, m)
                && (spec.requires_user_session || spec.channel == RpcChannel::InternalOrCli)
            {
                return Err(ApiHttpError::edge(
                    StatusCode::BAD_REQUEST,
                    "mutating_op_in_batch",
                    format!("Privileged operation `{m}` is forbidden inside /api/v1/batch."),
                    false,
                    "use_rpc_route",
                ));
            }
        }

        let plan: Vec<(&str, Option<&[String]>)> = env
            .ops
            .iter()
            .map(|i| (i.method.as_str(), i.fields.as_deref()))
            .collect();
        let total_cost = validate_batch_plan(&ir, &plan).map_err(|(code, msg)| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                code,
                msg,
                false,
                "fix_batch_plan",
            )
        })?;
        if total_cost > state.cfg.effective_max_batch_cost {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "batch_cost_exceeded",
                format!(
                    "Batch cost {total_cost} exceeds configured limit {}.",
                    state.cfg.effective_max_batch_cost
                ),
                false,
                "split_batch",
            ));
        }
        state
            .limiter
            .check_user_rpc_weighted(&auth.token, total_cost)?;

        let batch_fut = state
            .upstream
            .call_read_batch(auth.channel, &auth.token, env.ops);
        let data = match tokio::time::timeout(BATCH_DEADLINE, batch_fut).await {
            Ok(res) => res?,
            Err(_) => {
                return Err(ApiHttpError::edge(
                    StatusCode::GATEWAY_TIMEOUT,
                    "gateway_timeout",
                    "Batch read execution exceeded 10s deadline.",
                    true,
                    "split_batch",
                ));
            }
        };

        let results = data
            .get("results")
            .cloned()
            .unwrap_or_else(|| data.clone());
        let reply_json = json!({
            "v": 1,
            "results": results,
        });
        let encoded = serde_json::to_vec(&reply_json).unwrap_or_default();
        if encoded.len() > MAX_BATCH_REPLY_BYTES {
            return Err(ApiHttpError::edge(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Aggregate batch reply exceeded 4 MiB cap.",
                false,
                "narrow_fields_or_split_batch",
            ));
        }
        return Ok(json_ok_response(StatusCode::OK, &reply_json));
    }

    if method == Method::GET && path == "/api/v1/events" {
        return handle_events_sse(
            &headers,
            &uri,
            &state.cfg,
            &state.limiter,
            Arc::clone(&state.upstream),
            state.sse_poll_interval,
        )
        .await;
    }

    if method == Method::GET
        && let Some(repo_seg) = path.strip_prefix("/api/v1/blobs/")
    {
        return handle_blob_get(&headers, &uri, repo_seg, state).await;
    }

    if method == Method::POST && path == "/api/v1/uploads" {
        return handle_attachment_upload(&headers, &uri, body, state).await;
    }

    if method == Method::POST && path == "/api/v1/uploads/s3/init" {
        return handle_s3_direct_init(&headers, &uri, body, state).await;
    }

    if method == Method::POST && path == "/api/v1/uploads/s3/reap" {
        return handle_s3_reap_orphans(&headers, &uri, body, state).await;
    }

    if method == Method::POST
        && let Some(rest) = path.strip_prefix("/api/v1/uploads/s3/")
        && let Some(id_seg) = rest.strip_suffix("/complete")
        && !id_seg.is_empty()
        && !id_seg.contains('/')
    {
        return handle_s3_direct_complete(&headers, &uri, id_seg, body, state).await;
    }

    if method == Method::POST
        && let Some(rest) = path.strip_prefix("/api/v1/attachments/")
        && let Some(prefix_pair) = rest.strip_suffix("/purge")
        && let Some((repo_seg, id_seg)) = prefix_pair.split_once('/')
        && !id_seg.contains('/')
    {
        return handle_attachment_purge(&headers, &uri, repo_seg, id_seg, body, state).await;
    }

    if method == Method::GET
        && let Some(rest) = path.strip_prefix("/api/v1/attachments/")
        && let Some((repo_seg, id_seg)) = rest.split_once('/')
        && !id_seg.contains('/')
    {
        return handle_attachment_get(&headers, &uri, repo_seg, id_seg, state).await;
    }

    if path.starts_with("/api/") {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::NotFound,
            format!("Unknown API route `{method} {path}`."),
        ));
    }

    if method == Method::GET || method == Method::HEAD {
        check_host_header(&headers, &uri, &state.cfg)?;
        state.limiter.check_ip_unauth(client_ip)?;
        if let Some(assets) = &state.static_assets {
            return Ok(assets.serve_http_path(path));
        }
    }

    Err(ApiHttpError::from_wire(
        WireErrorCode::NotFound,
        format!("Resource not found: `{path}`."),
    ))
}

fn require_auth(headers: &HeaderMap, cfg: &ValidatedWebConfig) -> Result<ExtractedAuth, ApiHttpError> {
    extract_auth(headers, &cfg.raw.auth.cookie_name, cfg.raw.auth.allow_bearer_header)?.ok_or_else(
        || {
            ApiHttpError::from_wire(
                WireErrorCode::Unauthenticated,
                "Authentication required.",
            )
        },
    )
}

async fn handle_blob_get(
    headers: &HeaderMap,
    uri: &Uri,
    repo_raw: &str,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    check_host_header(headers, uri, &state.cfg)?;
    let auth = require_auth(headers, &state.cfg)?;
    state.limiter.check_user_sensitive_read(&auth.token)?;

    let repo = simple_percent_decode(repo_raw);
    if repo.is_empty()
        || repo.contains('/')
        || repo.contains('\\')
        || repo.contains("..")
        || repo.contains('\0')
    {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::PathInvalid,
            "Invalid repository identifier.",
        ));
    }

    let (mut at_raw, mut path_raw) = (None, None);
    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let val = simple_percent_decode(v);
                match k {
                    "at" => at_raw = Some(val),
                    "path" => path_raw = Some(val),
                    _ => {}
                }
            }
        }
    }
    let at_str = at_raw.ok_or_else(|| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Missing `at` selector query parameter.")
    })?;
    let at: AtSelector = at_str.parse().map_err(|_| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid `at` selector `{at_str}`."))
    })?;
    let repo_path = path_raw.ok_or_else(|| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Missing `path` query parameter.")
    })?;
    validate_repo_path(&repo_path).map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid repo path: {e}"))
    })?;

    let stat = state
        .upstream
        .stat_blob(auth.channel, &auth.token, &repo, &repo_path, &at)
        .await?;

    let decision = evaluate_conditional_blob(
        headers,
        &BlobAuthzState {
            blob_id: stat.id.to_string(),
            acl_allowed: stat.acl_allowed,
            acl_epoch: stat.acl_epoch,
            purged: stat.purged,
            purge_epoch: stat.purge_epoch,
        },
    )?;

    match decision {
        EtagDecision::NotModified { etag } => {
            let mut resp = Response::new(full_box_body(Bytes::new()));
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            let h = resp.headers_mut();
            if let Ok(hv) = HeaderValue::from_str(&etag) {
                h.insert(ETAG, hv);
            }
            h.insert(VARY, HeaderValue::from_static("Authorization, Cookie"));
            h.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("private, no-cache, must-revalidate"),
            );
            apply_common_security_headers(h);
            Ok(resp)
        }
        EtagDecision::Serve { etag } => {
            let chunk_size = state.blob_chunk_bytes.clamp(1024, DEFAULT_BLOB_CHUNK_BYTES);
            let first = if stat.size == 0 {
                crate::upstream::BlobStreamChunk {
                    data: Bytes::new(),
                    total_len: 0,
                    eof: true,
                }
            } else {
                state
                    .upstream
                    .stream_blob_chunk(
                        auth.channel,
                        &auth.token,
                        &repo,
                        stat.id,
                        0,
                        chunk_size as u64,
                    )
                    .await?
            };

            let sniffed = sniff_mime_and_disposition(
                &first.data,
                &stat.filename,
                &state.cfg.raw.media.inline_mime_types,
            );

            let body: HttpBoxBody = if first.eof || first.data.is_empty() {
                full_box_body(first.data)
            } else {
                // Keep at most 1 queued chunk in memory (`<= 2 MiB` total heap across large blobs).
                let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, Infallible>>(1);
                let first_len = first.data.len() as u64;
                let _ = tx.send(Ok(BodyFrame::data(first.data))).await;

                let upstream = Arc::clone(&state.upstream);
                let channel = auth.channel;
                let token = auth.token.clone();
                let repo_own = repo.clone();
                let blob_id = stat.id;
                let total_len = first.total_len.max(stat.size);

                tokio::spawn(async move {
                    let mut offset = first_len;
                    while offset < total_len {
                        match upstream
                            .stream_blob_chunk(
                                channel,
                                &token,
                                &repo_own,
                                blob_id,
                                offset,
                                chunk_size as u64,
                            )
                            .await
                        {
                            Ok(chunk) => {
                                if chunk.data.is_empty() {
                                    break;
                                }
                                let n = chunk.data.len() as u64;
                                if tx.send(Ok(BodyFrame::data(chunk.data))).await.is_err() {
                                    break;
                                }
                                offset = offset.saturating_add(n);
                                if chunk.eof {
                                    break;
                                }
                            }
                            Err(_) => {
                                // Stop immediately on mid-stream purge or revocation.
                                break;
                            }
                        }
                    }
                });

                StreamBody::new(ReceiverStream::new(rx))
                    .map_err(|never| match never {})
                    .boxed()
            };

            let mut resp = Response::new(body);
            *resp.status_mut() = StatusCode::OK;
            let h = resp.headers_mut();
            if let Ok(hv) = HeaderValue::from_str(&etag) {
                h.insert(ETAG, hv);
            }
            h.insert(VARY, HeaderValue::from_static("Authorization, Cookie"));
            apply_sandbox_blob_headers(h, &sniffed, &stat.filename);
            Ok(resp)
        }
    }
}

fn require_browser_cookie_auth(
    headers: &HeaderMap,
    cfg: &ValidatedWebConfig,
) -> Result<ExtractedAuth, ApiHttpError> {
    let auth = require_auth(headers, cfg)?;
    if auth.channel != AuthChannel::Web {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::UserSessionRequired,
            "WebAuthn registration and step-up require an interactive browser cookie session.",
        ));
    }
    Ok(auth)
}

async fn handle_webauthn_route(
    path: &str,
    headers: &HeaderMap,
    uri: &Uri,
    body: hyper::body::Incoming,
    client_ip: std::net::IpAddr,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    state.limiter.check_ip_auth(client_ip)?;

    match path {
        "/api/v1/auth/webauthn/register/begin" => {
            let auth = require_browser_cookie_auth(headers, &state.cfg)?;
            enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
            let _ = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
            let me = state
                .upstream
                .call_control("auth_me", Some(auth.channel), Some(&auth.token), json!({}))
                .await?;
            let user_id = me
                .get("user")
                .and_then(|u| u.get("user_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiHttpError::from_wire(WireErrorCode::Unauthenticated, "Missing user profile.")
                })?
                .to_owned();
            let display_name = me
                .get("user")
                .and_then(|u| u.get("display_name"))
                .and_then(Value::as_str)
                .unwrap_or(&user_id)
                .to_owned();
            let creds_val = state
                .upstream
                .call_control("webauthn_cred_list", Some(auth.channel), Some(&auth.token), json!({}))
                .await?;
            let exclude_creds: Vec<Value> = creds_val
                .get("credentials")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter(|c| !c.get("revoked").and_then(Value::as_bool).unwrap_or(false))
                        .filter_map(|c| c.get("cred_id_sha256").and_then(Value::as_str))
                        .map(|sha| json!({ "cred_id_sha256": sha }))
                        .collect()
                })
                .unwrap_or_default();

            let (challenge_id, chal) = state.webauthn.issue_challenge(
                &state.cfg,
                ChallengeKind::Register,
                Some(user_id.clone()),
                None,
            )?;
            let user_handle = B64U.encode(user_id.as_bytes());
            Ok(json_ok_response(
                StatusCode::OK,
                &json!({
                    "challenge_id": challenge_id,
                    "challenge": chal.challenge_b64u,
                    "rp": {
                        "id": effective_rp_id(&state.cfg),
                        "name": state.cfg.raw.auth.webauthn_rp_name,
                    },
                    "user": {
                        "id": user_handle,
                        "name": user_id,
                        "displayName": display_name,
                    },
                    "pubKeyCredParams": [
                        { "type": "public-key", "alg": -7 },
                        { "type": "public-key", "alg": -8 },
                        { "type": "public-key", "alg": -257 },
                    ],
                    "authenticatorSelection": {
                        "userVerification": "required",
                        "residentKey": "preferred",
                    },
                    "attestation": "none",
                    "timeout": 120_000,
                    "existing_credentials": exclude_creds,
                }),
            ))
        }

        "/api/v1/auth/webauthn/register/finish" => {
            let auth = require_browser_cookie_auth(headers, &state.cfg)?;
            enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
            let raw = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
            let req_body: WebauthnRegisterFinishBody = serde_json::from_slice(&raw).map_err(|e| {
                ApiHttpError::edge(
                    StatusCode::BAD_REQUEST,
                    "path_invalid",
                    format!("Invalid WebAuthn register body: {e}"),
                    false,
                    "fix_request",
                )
            })?;
            let chal = state
                .webauthn
                .consume_challenge(&req_body.challenge_id, ChallengeKind::Register)?;
            let me = state
                .upstream
                .call_control("auth_me", Some(auth.channel), Some(&auth.token), json!({}))
                .await?;
            let caller_uid = me
                .get("user")
                .and_then(|u| u.get("user_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if chal.user_id.as_deref() != Some(caller_uid) || caller_uid.is_empty() {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "WebAuthn registration challenge does not belong to caller.",
                ));
            }

            let client_data = decode_b64u_or_b64(&req_body.client_data_json)?;
            let att_obj = decode_b64u_or_b64(&req_body.attestation_object)?;
            let reg = verify_registration(&att_obj, &client_data, &chal)?;
            let stored = state
                .upstream
                .call_control(
                    "webauthn_cred_put",
                    Some(auth.channel),
                    Some(&auth.token),
                    json!({
                        "cred_id_sha256": reg.cred_id_sha256,
                        "cred_id_b64": base64::engine::general_purpose::STANDARD.encode(&reg.cred_id),
                        "cose_pubkey_b64": base64::engine::general_purpose::STANDARD.encode(&reg.cose_pubkey_bytes),
                        "sign_count": reg.sign_count,
                        "backup_eligible": reg.backup_eligible,
                        "backup_state": reg.backup_state,
                        "label": req_body.label.as_deref().unwrap_or("Passkey").trim(),
                        "aaguid_b64": base64::engine::general_purpose::STANDARD.encode(&reg.aaguid),
                        "transports": req_body.transports,
                    }),
                )
                .await?;
            Ok(json_ok_response(StatusCode::OK, &stored))
        }

        "/api/v1/auth/webauthn/login/begin" => {
            let dual_check = extract_auth(
                headers,
                &state.cfg.raw.auth.cookie_name,
                state.cfg.raw.auth.allow_bearer_header,
            )?;
            let _ = dual_check;
            enforce_json_mutation_guards(headers, uri, &state.cfg, None, false)?;
            let raw = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
            if !raw.is_empty() {
                let _: WebauthnLoginBeginBody = serde_json::from_slice(&raw).map_err(|e| {
                    ApiHttpError::edge(
                        StatusCode::BAD_REQUEST,
                        "path_invalid",
                        format!("Invalid WebAuthn login begin JSON: {e}"),
                        false,
                        "fix_request",
                    )
                })?;
            }
            let (challenge_id, chal) =
                state
                    .webauthn
                    .issue_challenge(&state.cfg, ChallengeKind::Login, None, None)?;
            Ok(json_ok_response(
                StatusCode::OK,
                &json!({
                    "challenge_id": challenge_id,
                    "challenge": chal.challenge_b64u,
                    "rpId": chal.rp_id,
                    "userVerification": "required",
                    "timeout": 120_000,
                }),
            ))
        }

        "/api/v1/auth/webauthn/login/finish" => {
            let dual_check = extract_auth(
                headers,
                &state.cfg.raw.auth.cookie_name,
                state.cfg.raw.auth.allow_bearer_header,
            )?;
            let _ = dual_check;
            enforce_json_mutation_guards(headers, uri, &state.cfg, None, false)?;
            let raw = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
            let req_body: WebauthnAssertionFinishBody = serde_json::from_slice(&raw).map_err(|e| {
                ApiHttpError::edge(
                    StatusCode::BAD_REQUEST,
                    "path_invalid",
                    format!("Invalid WebAuthn login finish body: {e}"),
                    false,
                    "fix_request",
                )
            })?;
            let chal = state
                .webauthn
                .consume_challenge(&req_body.challenge_id, ChallengeKind::Login)?;
            let cred_id = decode_b64u_or_b64(&req_body.raw_id)?;
            let client_data = decode_b64u_or_b64(&req_body.client_data_json)?;
            let auth_data = decode_b64u_or_b64(&req_body.authenticator_data)?;
            let signature = decode_b64u_or_b64(&req_body.signature)?;

            let cred_sha256 = hex::encode(Sha256::digest(&cred_id));
            let cred_rec = state
                .upstream
                .call_control(
                    "webauthn_cred_get",
                    None,
                    None,
                    json!({ "cred_id_sha256": cred_sha256 }),
                )
                .await?;
            if cred_rec.get("revoked").and_then(Value::as_bool).unwrap_or(false) {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "WebAuthn credential has been revoked.",
                ));
            }
            let cose_b64 = cred_rec
                .get("cose_pubkey_b64")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiHttpError::from_wire(
                        WireErrorCode::Unauthenticated,
                        "Stored WebAuthn credential lacks COSE public key.",
                    )
                })?;
            let cose_pk = base64::engine::general_purpose::STANDARD
                .decode(cose_b64.as_bytes())
                .map_err(|_| {
                    ApiHttpError::from_wire(
                        WireErrorCode::Unauthenticated,
                        "Corrupt stored COSE public key.",
                    )
                })?;
            let stored_count = cred_rec
                .get("sign_count")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let stored_be = cred_rec
                .get("backup_eligible")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let verified = verify_assertion(
                &auth_data,
                &client_data,
                &signature,
                &cose_pk,
                stored_count,
                stored_be,
                false,
                &chal,
            )?;

            let _ = state
                .upstream
                .call_control(
                    "webauthn_cred_update_sign_count",
                    None,
                    None,
                    json!({
                        "cred_id_sha256": cred_sha256,
                        "sign_count": verified.sign_count,
                        "backup_state": verified.backup_state,
                    }),
                )
                .await?;

            let minted = state
                .upstream
                .call_control(
                    "webauthn_session_mint",
                    None,
                    None,
                    json!({
                        "cred_id_sha256": cred_sha256,
                        "hw_flags": verified.hw_flags,
                        "action_note": "webauthn_login",
                    }),
                )
                .await?;
            let sess_tok = minted
                .get("session_token")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiHttpError::from_wire(
                        WireErrorCode::BrainUnreachable,
                        "Upstream webauthn_session_mint omitted session_token.",
                    )
                })?;
            let mut resp = json_ok_response(
                StatusCode::OK,
                &json!({
                    "expires_ns": minted.get("expires_ns").cloned().unwrap_or(json!(0)),
                    "csrf_token": minted.get("csrf_token").cloned().unwrap_or(json!("")),
                    "hw_flags": minted.get("hw_flags").cloned().unwrap_or(json!(verified.hw_flags)),
                    "user": minted.get("user").cloned().unwrap_or(json!({})),
                }),
            );
            let cookie =
                format_session_cookie(&state.cfg, sess_tok, state.cfg.raw.auth.session_ttl_secs);
            set_cookie_header(resp.headers_mut(), &cookie);
            Ok(resp)
        }

        "/api/v1/auth/webauthn/stepup/begin" => {
            let auth = require_browser_cookie_auth(headers, &state.cfg)?;
            enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
            let raw = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
            let req_body: WebauthnStepupBeginBody = serde_json::from_slice(&raw).map_err(|e| {
                ApiHttpError::edge(
                    StatusCode::BAD_REQUEST,
                    "path_invalid",
                    format!("Invalid WebAuthn stepup begin body: {e}"),
                    false,
                    "fix_request",
                )
            })?;
            let me = state
                .upstream
                .call_control("auth_me", Some(auth.channel), Some(&auth.token), json!({}))
                .await?;
            let user_id = me
                .get("user")
                .and_then(|u| u.get("user_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiHttpError::from_wire(WireErrorCode::Unauthenticated, "Missing user profile.")
                })?
                .to_owned();
            let action_digest = compute_action_digest(&req_body.action);
            let creds_val = state
                .upstream
                .call_control("webauthn_cred_list", Some(auth.channel), Some(&auth.token), json!({}))
                .await?;
            let allow_synced = state
                .cfg
                .raw
                .auth
                .webauthn_allow_synced_passkeys_for_owner_actions;
            let allow_credentials: Vec<Value> = creds_val
                .get("credentials")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter(|c| !c.get("revoked").and_then(Value::as_bool).unwrap_or(false))
                        .filter(|c| {
                            allow_synced
                                || !c
                                    .get("backup_eligible")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false)
                        })
                        .filter_map(|c| c.get("cred_id_sha256").and_then(Value::as_str))
                        .map(|sha| json!({ "cred_id_sha256": sha }))
                        .collect()
                })
                .unwrap_or_default();

            let (challenge_id, chal) = state.webauthn.issue_challenge(
                &state.cfg,
                ChallengeKind::StepUp,
                Some(user_id),
                Some(action_digest.clone()),
            )?;
            Ok(json_ok_response(
                StatusCode::OK,
                &json!({
                    "challenge_id": challenge_id,
                    "challenge": chal.challenge_b64u,
                    "rpId": chal.rp_id,
                    "action_digest": action_digest,
                    "require_hardware_be0": !allow_synced,
                    "allow_credentials": allow_credentials,
                    "userVerification": "required",
                    "timeout": 120_000,
                }),
            ))
        }

        "/api/v1/auth/webauthn/stepup/finish" => {
            let auth = require_browser_cookie_auth(headers, &state.cfg)?;
            enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
            let raw = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
            let req_body: WebauthnAssertionFinishBody = serde_json::from_slice(&raw).map_err(|e| {
                ApiHttpError::edge(
                    StatusCode::BAD_REQUEST,
                    "path_invalid",
                    format!("Invalid WebAuthn stepup finish body: {e}"),
                    false,
                    "fix_request",
                )
            })?;
            let chal = state
                .webauthn
                .consume_challenge(&req_body.challenge_id, ChallengeKind::StepUp)?;
            let me = state
                .upstream
                .call_control("auth_me", Some(auth.channel), Some(&auth.token), json!({}))
                .await?;
            let caller_uid = me
                .get("user")
                .and_then(|u| u.get("user_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if chal.user_id.as_deref() != Some(caller_uid) || caller_uid.is_empty() {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "WebAuthn step-up challenge belongs to another user.",
                ));
            }
            let action_val = req_body.action.as_ref().ok_or_else(|| {
                ApiHttpError::from_wire(
                    WireErrorCode::HardwareKeyRequired,
                    "Action-bound WebAuthn step-up requires `action` payload.",
                )
            })?;
            let presented_digest = compute_action_digest(action_val);
            if chal.action_digest.as_deref() != Some(presented_digest.as_str()) {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::HardwareKeyRequired,
                    "Step-up action digest mismatch (challenge was bound to a different action).",
                ));
            }

            let cred_id = decode_b64u_or_b64(&req_body.raw_id)?;
            let client_data = decode_b64u_or_b64(&req_body.client_data_json)?;
            let auth_data = decode_b64u_or_b64(&req_body.authenticator_data)?;
            let signature = decode_b64u_or_b64(&req_body.signature)?;

            let cred_sha256 = hex::encode(Sha256::digest(&cred_id));
            let cred_rec = state
                .upstream
                .call_control(
                    "webauthn_cred_get",
                    None,
                    None,
                    json!({ "cred_id_sha256": cred_sha256 }),
                )
                .await?;
            if cred_rec.get("user_id").and_then(Value::as_str) != Some(caller_uid) {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "Passkey credential does not belong to caller.",
                ));
            }
            if cred_rec.get("revoked").and_then(Value::as_bool).unwrap_or(false) {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "Passkey credential has been revoked.",
                ));
            }
            let cose_b64 = cred_rec
                .get("cose_pubkey_b64")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiHttpError::from_wire(
                        WireErrorCode::Unauthenticated,
                        "Stored WebAuthn credential lacks COSE public key.",
                    )
                })?;
            let cose_pk = base64::engine::general_purpose::STANDARD
                .decode(cose_b64.as_bytes())
                .map_err(|_| {
                    ApiHttpError::from_wire(
                        WireErrorCode::Unauthenticated,
                        "Corrupt stored COSE public key.",
                    )
                })?;
            let stored_count = cred_rec
                .get("sign_count")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let stored_be = cred_rec
                .get("backup_eligible")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let enforce_be0 = !state
                .cfg
                .raw
                .auth
                .webauthn_allow_synced_passkeys_for_owner_actions;
            let verified = verify_assertion(
                &auth_data,
                &client_data,
                &signature,
                &cose_pk,
                stored_count,
                stored_be,
                enforce_be0,
                &chal,
            )?;

            let _ = state
                .upstream
                .call_control(
                    "webauthn_cred_update_sign_count",
                    None,
                    None,
                    json!({
                        "cred_id_sha256": cred_sha256,
                        "sign_count": verified.sign_count,
                        "backup_state": verified.backup_state,
                    }),
                )
                .await?;
            let rec = state
                .upstream
                .call_control(
                    "webauthn_stepup_record",
                    Some(auth.channel),
                    Some(&auth.token),
                    json!({
                        "hw_flags": verified.hw_flags,
                        "action_digest": presented_digest,
                    }),
                )
                .await?;
            Ok(json_ok_response(
                StatusCode::OK,
                &json!({
                    "ok": true,
                    "hw_flags": rec.get("hw_flags").cloned().unwrap_or(json!(verified.hw_flags)),
                    "action_digest": presented_digest,
                }),
            ))
        }

        _ => Err(ApiHttpError::from_wire(
            WireErrorCode::NotFound,
            format!("Unknown WebAuthn endpoint `{path}`."),
        )),
    }
}

async fn handle_attachment_upload(
    headers: &HeaderMap,
    uri: &Uri,
    body: hyper::body::Incoming,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    let auth = require_auth(headers, &state.cfg)?;
    enforce_binary_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;

    let (mut repo_raw, mut filename_raw) = (None, None);
    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let val = simple_percent_decode(v);
                match k {
                    "repo" => repo_raw = Some(val),
                    "filename" => filename_raw = Some(val),
                    _ => {}
                }
            }
        }
    }
    let repo = repo_raw.ok_or_else(|| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Missing `repo` query parameter.")
    })?;
    validate_repo_id(&repo).map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid repo ID: {e}"))
    })?;
    let filename = filename_raw
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "upload.bin".to_owned());
    if filename.len() > 256 || filename.contains('/') || filename.contains('\\') || filename.contains('\0') {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::PathInvalid,
            "Invalid attachment filename.",
        ));
    }

    let max_bytes = state.cfg.raw.media.max_attachment_bytes;
    let payload = read_bounded_body(body, max_bytes).await?;
    if payload.is_empty() {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Attachment upload body cannot be empty.",
            false,
            "attach_nonempty_file",
        ));
    }
    state
        .limiter
        .check_user_upload(&auth.token, payload.len() as u64)?;

    let head = &payload[..payload.len().min(4096)];
    let sniffed = sniff_mime_and_disposition(
        head,
        &filename,
        &state.cfg.raw.media.inline_mime_types,
    );
    let normalized_mime = sniffed
        .mime
        .split(';')
        .next()
        .unwrap_or(sniffed.mime)
        .trim();
    let mime_allowed = state
        .cfg
        .raw
        .media
        .allowed_mime_types
        .iter()
        .any(|m| m.eq_ignore_ascii_case(normalized_mime));
    if !mime_allowed {
        return Err(ApiHttpError::edge(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            format!("Detected media type `{normalized_mime}` is not in allowed_mime_types."),
            false,
            "upload_allowed_media_type",
        ));
    }

    let use_s3_proxy = state.s3_media.as_ref().is_some_and(|_| {
        let b = state.cfg.raw.media.backend.trim();
        b == "s3" || (b == "hybrid" && payload.len() > state.cfg.raw.media.s3_threshold_bytes)
    });

    let staged = if use_s3_proxy {
        let s3 = state.s3_media.as_ref().expect("checked above");
        let staged_meta = state
            .upstream
            .call_control(
                "attachment_s3_stage",
                Some(auth.channel),
                Some(&auth.token),
                json!({
                    "repo": repo,
                    "filename": filename,
                    "content_type": normalized_mime,
                    "byte_len": payload.len() as u64,
                    "s3_prefix": s3.s3_prefix(),
                }),
            )
            .await?;
        let att_id_str = staged_meta
            .get("attachment_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiHttpError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    "Upstream attachment_s3_stage omitted attachment_id.",
                )
            })?
            .to_owned();
        let s3_key = staged_meta
            .get("s3_key")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiHttpError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    "Upstream attachment_s3_stage omitted s3_key.",
                )
            })?
            .to_owned();
        let att_id_16 = parse_att_id_16(&att_id_str)?;
        let (meta_bytes, sha256_str, byte_len) = s3
            .encrypt_and_put_object(&repo, att_id_16, &s3_key, payload)
            .await?;
        use base64::Engine as _;
        let meta_b64 = base64::engine::general_purpose::STANDARD.encode(&meta_bytes);
        state
            .upstream
            .call_control(
                "attachment_s3_complete",
                Some(auth.channel),
                Some(&auth.token),
                json!({
                    "repo": repo,
                    "attachment_id": att_id_str,
                    "byte_len": byte_len,
                    "sha256": sha256_str,
                    "s3_enc_meta_b64": meta_b64,
                }),
            )
            .await?
    } else if payload.len() <= INLINE_ATTACHMENT_STAGE_THRESHOLD {
        state
            .upstream
            .call_control_with_payload(
                "attachment_stage",
                Some(auth.channel),
                Some(&auth.token),
                json!({
                    "repo": repo,
                    "filename": filename,
                    "content_type": normalized_mime,
                }),
                payload.to_vec(),
            )
            .await?
    } else {
        let init_res = state
            .upstream
            .call_control(
                "attachment_upload_init",
                Some(auth.channel),
                Some(&auth.token),
                json!({
                    "repo": repo,
                    "filename": filename,
                    "content_type": normalized_mime,
                    "total_len": payload.len() as u64,
                }),
            )
            .await?;
        let stage_id = init_res
            .get("stage_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiHttpError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    "Upstream attachment_upload_init omitted stage_id.",
                )
            })?
            .to_owned();
        let chunk_cap = DEFAULT_BLOB_CHUNK_BYTES;
        let mut offset = 0usize;
        while offset < payload.len() {
            let end = (offset + chunk_cap).min(payload.len());
            let _ = state
                .upstream
                .call_control_with_payload(
                    "attachment_upload_chunk",
                    Some(auth.channel),
                    Some(&auth.token),
                    json!({
                        "repo": repo,
                        "stage_id": stage_id,
                        "offset": offset as u64,
                    }),
                    payload[offset..end].to_vec(),
                )
                .await?;
            offset = end;
        }
        state
            .upstream
            .call_control(
                "attachment_upload_finish",
                Some(auth.channel),
                Some(&auth.token),
                json!({
                    "repo": repo,
                    "stage_id": stage_id,
                }),
            )
            .await?
    };

    Ok(json_ok_response(StatusCode::CREATED, &staged))
}

async fn handle_attachment_get(
    headers: &HeaderMap,
    uri: &Uri,
    repo_raw: &str,
    id_raw: &str,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    check_host_header(headers, uri, &state.cfg)?;
    let auth = require_auth(headers, &state.cfg)?;
    state.limiter.check_user_sensitive_read(&auth.token)?;

    let repo = simple_percent_decode(repo_raw);
    validate_repo_id(&repo).map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid repo ID: {e}"))
    })?;
    let att_id = simple_percent_decode(id_raw);
    if att_id.trim().is_empty() || att_id.contains('/') || att_id.contains('\\') || att_id.contains('\0') {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::PathInvalid,
            "Invalid attachment ID.",
        ));
    }

    let info = state
        .upstream
        .call_control(
            "attachment_info",
            Some(auth.channel),
            Some(&auth.token),
            json!({
                "repo": repo,
                "attachment_id": att_id,
            }),
        )
        .await?;

    if info.get("purged").and_then(Value::as_bool).unwrap_or(false) {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Purged,
            "Attachment has been physically purged.",
        ));
    }

    if info.get("storage_kind").and_then(Value::as_str) == Some("s3") {
        let Some(s3) = &state.s3_media else {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::MissingObject,
                "Attachment is stored in S3/R2 which is not enabled on this gateway.",
            ));
        };
        let meta = state
            .upstream
            .call_control(
                "attachment_s3_read_meta",
                Some(auth.channel),
                Some(&auth.token),
                json!({
                    "repo": repo,
                    "attachment_id": att_id,
                }),
            )
            .await?;
        let s3_key = meta.get("s3_key").and_then(Value::as_str).ok_or_else(|| {
            ApiHttpError::from_wire(WireErrorCode::MissingObject, "Missing s3_key on S3 attachment.")
        })?;
        let meta_b64 = meta.get("s3_enc_meta_b64").and_then(Value::as_str).ok_or_else(|| {
            ApiHttpError::from_wire(WireErrorCode::MissingObject, "Missing s3_enc_meta on S3 attachment.")
        })?;
        let filename = meta
            .get("filename")
            .and_then(Value::as_str)
            .unwrap_or("attachment.bin")
            .to_owned();
        let content_type = meta
            .get("content_type")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream");

        let want_direct = uri
            .query()
            .is_some_and(|q| q.split('&').any(|kv| kv == "mode=direct"));
        if want_direct {
            let desc = s3
                .build_direct_download_descriptor(&repo, &att_id, s3_key, &filename, content_type, meta_b64)
                .await?;
            let mut resp = json_ok_response(StatusCode::OK, &desc);
            resp.headers_mut().insert(
                hyper::header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            return Ok(resp);
        }

        let (first_bytes, total_plain_len, rx_opt) = s3
            .stream_decrypted_proxy(&repo, &att_id, s3_key, meta_b64)
            .await?;
        let sniffed = sniff_mime_and_disposition(
            &first_bytes,
            &filename,
            &state.cfg.raw.media.inline_mime_types,
        );
        let body: HttpBoxBody = match rx_opt {
            Some(rx) => rx_to_box_body(rx),
            None => full_box_body(first_bytes),
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = StatusCode::OK;
        let h = resp.headers_mut();
        h.insert(VARY, HeaderValue::from_static("Authorization, Cookie"));
        apply_sandbox_blob_headers(h, &sniffed, &filename);
        h.insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        if let Ok(len_hv) = HeaderValue::from_str(&total_plain_len.to_string()) {
            h.insert(hyper::header::CONTENT_LENGTH, len_hv);
        }
        return Ok(resp);
    }

    let blob_str = info
        .get("blob_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ApiHttpError::from_wire(
                WireErrorCode::NotFound,
                "Attachment does not have a readable CAS blob.",
            )
        })?;
    let blob_id: ObjectId = blob_str.parse().map_err(|_| {
        ApiHttpError::from_wire(WireErrorCode::MissingObject, "Invalid attachment blob digest.")
    })?;
    let total_len = info.get("byte_len").and_then(Value::as_u64).unwrap_or(0);
    let filename = info
        .get("filename")
        .and_then(Value::as_str)
        .unwrap_or("attachment.bin")
        .to_owned();

    let chunk_size = state.blob_chunk_bytes.clamp(1024, DEFAULT_BLOB_CHUNK_BYTES);
    let first = if total_len == 0 {
        crate::upstream::BlobStreamChunk {
            data: Bytes::new(),
            total_len: 0,
            eof: true,
        }
    } else {
        state
            .upstream
            .stream_blob_chunk(
                auth.channel,
                &auth.token,
                &repo,
                blob_id,
                0,
                chunk_size as u64,
            )
            .await?
    };

    let sniffed = sniff_mime_and_disposition(
        &first.data,
        &filename,
        &state.cfg.raw.media.inline_mime_types,
    );

    let body: HttpBoxBody = if first.eof || first.data.is_empty() {
        full_box_body(first.data)
    } else {
        let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, Infallible>>(1);
        let first_len = first.data.len() as u64;
        let _ = tx.send(Ok(BodyFrame::data(first.data))).await;

        let upstream = Arc::clone(&state.upstream);
        let channel = auth.channel;
        let token = auth.token.clone();
        let repo_own = repo.clone();
        let expected_len = first.total_len.max(total_len);

        tokio::spawn(async move {
            let mut offset = first_len;
            while offset < expected_len {
                match upstream
                    .stream_blob_chunk(
                        channel,
                        &token,
                        &repo_own,
                        blob_id,
                        offset,
                        chunk_size as u64,
                    )
                    .await
                {
                    Ok(chunk) => {
                        if chunk.data.is_empty() {
                            break;
                        }
                        let n = chunk.data.len() as u64;
                        if tx.send(Ok(BodyFrame::data(chunk.data))).await.is_err() {
                            break;
                        }
                        offset = offset.saturating_add(n);
                        if chunk.eof {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        StreamBody::new(ReceiverStream::new(rx))
            .map_err(|never| match never {})
            .boxed()
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(VARY, HeaderValue::from_static("Authorization, Cookie"));
    apply_sandbox_blob_headers(h, &sniffed, &filename);
    Ok(resp)
}

async fn handle_s3_direct_init(
    headers: &HeaderMap,
    uri: &Uri,
    body: hyper::body::Incoming,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    let auth = require_auth(headers, &state.cfg)?;
    enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
    let Some(s3) = &state.s3_media else {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "S3 media storage is not enabled on this gateway.",
            false,
            "enable_s3_media",
        ));
    };
    let req_bytes = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
    let val: Value = serde_json::from_slice(&req_bytes).map_err(|e| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            format!("Invalid JSON body: {e}"),
            false,
            "fix_request",
        )
    })?;
    let repo = val
        .get("repo")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Missing `repo`."))?
        .to_owned();
    validate_repo_id(&repo).map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid repo ID: {e}"))
    })?;
    let filename = val
        .get("filename")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("upload.bin")
        .to_owned();
    if filename.len() > 256 || filename.contains('/') || filename.contains('\\') || filename.contains('\0') {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::PathInvalid,
            "Invalid attachment filename.",
        ));
    }
    let content_type = val
        .get("content_type")
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream")
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .trim()
        .to_owned();
    let mime_allowed = state
        .cfg
        .raw
        .media
        .allowed_mime_types
        .iter()
        .any(|m| m.eq_ignore_ascii_case(&content_type));
    if !mime_allowed {
        return Err(ApiHttpError::edge(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            format!("Media type `{content_type}` is not in allowed_mime_types."),
            false,
            "upload_allowed_media_type",
        ));
    }
    let plaintext_len = val
        .get("plaintext_len")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            ApiHttpError::from_wire(WireErrorCode::PathInvalid, "`plaintext_len` must be > 0.")
        })?;
    if plaintext_len > state.cfg.raw.media.max_attachment_bytes as u64 {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::SizeLimitExceeded,
            format!(
                "Attachment {plaintext_len}B exceeds max_attachment_bytes {}B.",
                state.cfg.raw.media.max_attachment_bytes
            ),
        ));
    }
    state.limiter.check_user_upload(&auth.token, plaintext_len)?;

    let staged = state
        .upstream
        .call_control(
            "attachment_s3_stage",
            Some(auth.channel),
            Some(&auth.token),
            json!({
                "repo": repo,
                "filename": filename,
                "content_type": content_type,
                "byte_len": plaintext_len,
                "s3_prefix": s3.s3_prefix(),
            }),
        )
        .await?;
    let att_id = staged
        .get("attachment_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, "Missing attachment_id.")
        })?;
    let s3_key = staged
        .get("s3_key")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, "Missing s3_key.")
        })?;
    let mut out = s3
        .init_direct_upload(&auth.token, &repo, att_id, s3_key, plaintext_len)
        .await?;
    if let (Some(obj), Some(upload_id)) = (out.as_object_mut(), staged.get("upload_id")) {
        obj.insert("upload_id".to_owned(), upload_id.clone());
    }
    let mut resp = json_ok_response(StatusCode::CREATED, &out);
    resp.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(resp)
}

async fn handle_s3_direct_complete(
    headers: &HeaderMap,
    uri: &Uri,
    id_raw: &str,
    body: hyper::body::Incoming,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    let auth = require_auth(headers, &state.cfg)?;
    enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
    let Some(s3) = &state.s3_media else {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "S3 media storage is not enabled on this gateway.",
            false,
            "enable_s3_media",
        ));
    };
    let req_bytes = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
    let val: Value = serde_json::from_slice(&req_bytes).map_err(|e| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            format!("Invalid JSON body: {e}"),
            false,
            "fix_request",
        )
    })?;
    let repo = val
        .get("repo")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Missing `repo`."))?
        .to_owned();
    validate_repo_id(&repo).map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid repo ID: {e}"))
    })?;
    let att_id = simple_percent_decode(id_raw);
    let sha256 = val.get("sha256").and_then(Value::as_str);
    let plain_blake3: Option<[u8; 32]> = match val.get("plaintext_blake3_b64").and_then(Value::as_str) {
        Some(b64) if !b64.trim().is_empty() => {
            use base64::Engine as _;
            let dec = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b64.trim().as_bytes())
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64.trim().as_bytes()))
                .map_err(|_| ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Invalid plaintext_blake3_b64."))?;
            let arr: [u8; 32] = dec.try_into().map_err(|_| {
                ApiHttpError::from_wire(WireErrorCode::PathInvalid, "plaintext_blake3 must be 32 bytes.")
            })?;
            Some(arr)
        }
        _ => None,
    };

    let (meta_bytes, byte_len) = s3
        .verify_and_build_direct_complete_meta(&auth.token, &repo, &att_id, plain_blake3)
        .await?;
    use base64::Engine as _;
    let meta_b64 = base64::engine::general_purpose::STANDARD.encode(&meta_bytes);
    let mut complete_args = json!({
        "repo": repo,
        "attachment_id": att_id,
        "byte_len": byte_len,
        "s3_enc_meta_b64": meta_b64,
    });
    if let Some(sh) = sha256 {
        complete_args["sha256"] = json!(sh);
    }
    let out = state
        .upstream
        .call_control(
            "attachment_s3_complete",
            Some(auth.channel),
            Some(&auth.token),
            complete_args,
        )
        .await?;
    Ok(json_ok_response(StatusCode::OK, &out))
}

async fn handle_attachment_purge(
    headers: &HeaderMap,
    uri: &Uri,
    repo_raw: &str,
    id_raw: &str,
    body: hyper::body::Incoming,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    let auth = require_auth(headers, &state.cfg)?;
    enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
    let _ = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
    let repo = simple_percent_decode(repo_raw);
    validate_repo_id(&repo).map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, format!("Invalid repo ID: {e}"))
    })?;
    let att_id = simple_percent_decode(id_raw);
    if att_id.trim().is_empty() || att_id.contains('/') || att_id.contains('\\') || att_id.contains('\0') {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::PathInvalid,
            "Invalid attachment ID.",
        ));
    }

    let purged = state
        .upstream
        .call_control(
            "attachment_s3_purge",
            Some(auth.channel),
            Some(&auth.token),
            json!({
                "repo": repo,
                "attachment_id": att_id,
            }),
        )
        .await?;

    if let Some(s3) = &state.s3_media {
        s3.active_streams().cancel(&att_id);
        let _ = s3
            .drain_purge_outbox(&*state.upstream, auth.channel, &auth.token)
            .await;
    }
    Ok(json_ok_response(StatusCode::OK, &purged))
}

async fn handle_s3_reap_orphans(
    headers: &HeaderMap,
    uri: &Uri,
    body: hyper::body::Incoming,
    state: &Arc<WebGatewayState>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    let auth = require_auth(headers, &state.cfg)?;
    enforce_json_mutation_guards(headers, uri, &state.cfg, Some(&auth), true)?;
    let req_bytes = read_bounded_body(body, MAX_AUTH_BODY_BYTES).await?;
    let min_age: Option<u64> = if req_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice::<Value>(&req_bytes)
            .ok()
            .and_then(|v| v.get("min_expired_age_secs").and_then(Value::as_u64))
    };
    let Some(s3) = &state.s3_media else {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "S3 media storage is not enabled on this gateway.",
            false,
            "enable_s3_media",
        ));
    };
    let count = s3
        .reap_orphans(&*state.upstream, auth.channel, &auth.token, min_age)
        .await?;
    Ok(json_ok_response(StatusCode::OK, &json!({ "reaped_count": count })))
}
