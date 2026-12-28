//! Security primitives: auth/channel extraction, CSRF/Origin/Host guards,
//! XFF proxy allowlisting, CSP/sandbox headers, magic-byte MIME sniffing,
//! and canonical 26-code + edge error mapping.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    COOKIE, HOST, ORIGIN, REFERRER_POLICY, SET_COOKIE, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use ring::hmac;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use wot_proto::WireErrorCode;
use wot_proto::schema::map_wire_error;

use crate::config::{ValidatedWebConfig, WebAuthConfig};

pub type HttpBoxBody = BoxBody<Bytes, std::convert::Infallible>;

/// Authentication channel passed upstream to `wotd` (§1.1, §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthChannel {
    Web,
    WebBearer,
}

impl AuthChannel {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::WebBearer => "web_bearer",
        }
    }
}

/// Extracted single-channel credential from an incoming HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedAuth {
    pub channel: AuthChannel,
    pub token: String,
}

/// HTTP-edge or wire error rendered into a strict JSON envelope.
#[derive(Debug, Clone)]
pub struct ApiHttpError {
    pub status: StatusCode,
    pub code: String,
    pub msg: String,
    pub retryable: bool,
    pub action: String,
    pub retry_after_secs: Option<u64>,
}

impl ApiHttpError {
    #[must_use]
    pub fn from_wire(code: WireErrorCode, msg: impl Into<String>) -> Self {
        let mapped = map_wire_error(code);
        Self {
            status: StatusCode::from_u16(mapped.http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            code: mapped.code_str,
            msg: msg.into(),
            retryable: mapped.retryable,
            action: mapped.client_action,
            retry_after_secs: None,
        }
    }

    #[must_use]
    pub fn from_wire_str(code_str: &str, msg: impl Into<String>) -> Self {
        if let Ok(code) = code_str.parse::<WireErrorCode>() {
            return Self::from_wire(code, msg);
        }
        Self::edge(
            StatusCode::BAD_GATEWAY,
            code_str,
            msg,
            false,
            "inspect_error",
        )
    }

    #[must_use]
    pub fn edge(
        status: StatusCode,
        code: impl Into<String>,
        msg: impl Into<String>,
        retryable: bool,
        action: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            msg: msg.into(),
            retryable,
            action: action.into(),
            retry_after_secs: None,
        }
    }

    #[must_use]
    pub fn rate_limited(retry_after_secs: u64, msg: impl Into<String>) -> Self {
        let mut e = Self::edge(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            msg,
            true,
            "backoff_and_retry",
        );
        e.retry_after_secs = Some(retry_after_secs);
        e
    }
}

/// Extract EITHER cookie (`cookie_name`) OR `Authorization: Bearer ...`,
/// strictly rejecting dual authentication when both are present.
pub fn extract_auth(
    headers: &HeaderMap,
    cookie_name: &str,
    allow_bearer: bool,
) -> Result<Option<ExtractedAuth>, ApiHttpError> {
    let cookie_tok = extract_cookie_value(headers, cookie_name);
    let bearer_tok = extract_bearer_token(headers)?;

    match (cookie_tok, bearer_tok) {
        (Some(_), Some(_)) => Err(ApiHttpError::edge(
            StatusCode::FORBIDDEN,
            "dual_auth_rejected",
            "Cannot supply both session cookie and Authorization Bearer header.",
            false,
            "send_single_credential",
        )),
        (Some(tok), None) => Ok(Some(ExtractedAuth {
            channel: AuthChannel::Web,
            token: tok,
        })),
        (None, Some(tok)) => {
            if !allow_bearer {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "Bearer authentication is disabled on this gateway.",
                ));
            }
            Ok(Some(ExtractedAuth {
                channel: AuthChannel::WebBearer,
                token: tok,
            }))
        }
        (None, None) => Ok(None),
    }
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(COOKIE) {
        let Ok(s) = raw.to_str() else { continue };
        for part in s.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<String>, ApiHttpError> {
    let mut found: Option<String> = None;
    for raw in headers.get_all(AUTHORIZATION) {
        let s = raw.to_str().map_err(|_| {
            ApiHttpError::from_wire(WireErrorCode::Unauthenticated, "Invalid Authorization header encoding.")
        })?;
        let trimmed = s.trim();
        let rest = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .ok_or_else(|| {
                ApiHttpError::from_wire(WireErrorCode::Unauthenticated, "Expected Bearer scheme.")
            })?;
        let tok = rest.trim();
        if tok.is_empty() || found.is_some() {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::Unauthenticated,
                "Malformed or duplicate Bearer Authorization header.",
            ));
        }
        found = Some(tok.to_owned());
    }
    Ok(found)
}

/// Compute `hex(HMAC-SHA256(SHA256(session_token), b"csrf"))`, matching Erlang `wot_auth:compute_csrf_token/1`.
#[must_use]
pub fn compute_csrf_token(session_token: &str) -> String {
    let token_sha: [u8; 32] = Sha256::digest(session_token.as_bytes()).into();
    let mac = hmac_sha256(&token_sha, b"csrf");
    hex::encode(mac)
}

/// Standard RFC 2104 HMAC-SHA256 backed by `ring::hmac`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time comparison between incoming `X-Wot-CSRF` and expected CSRF token.
#[must_use]
pub fn verify_csrf_token(session_token: &str, presented: &str) -> bool {
    let expected = compute_csrf_token(session_token);
    expected.len() == presented.len() && bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
}

/// Enforce `Host` (`:authority`) matches configured `public_host` (`421 Misdirected Request`).
pub fn check_host_header(
    headers: &HeaderMap,
    uri: &http::Uri,
    cfg: &ValidatedWebConfig,
) -> Result<(), ApiHttpError> {
    let host_val = uri
        .authority()
        .map(|a| a.as_str().to_ascii_lowercase())
        .or_else(|| {
            headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_ascii_lowercase())
        });
    match host_val {
        Some(h) if h == cfg.public_host => Ok(()),
        _ => Err(ApiHttpError::edge(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected_request",
            "Host authority does not match configured public_origin.",
            false,
            "use_public_origin",
        )),
    }
}

/// Enforce strict `Origin` + `Sec-Fetch-Site` on cookie-bound browser requests
/// (mutations, pre-auth login redeem, and EventSource SSE streams).
pub fn enforce_same_origin_headers(
    headers: &HeaderMap,
    cfg: &ValidatedWebConfig,
) -> Result<(), ApiHttpError> {
    let origin = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_end_matches('/'));
    match origin {
        Some(o) if o.eq_ignore_ascii_case(&cfg.public_origin) => {}
        _ => {
            return Err(ApiHttpError::edge(
                StatusCode::FORBIDDEN,
                "csrf_origin_denied",
                "Missing or mismatched Origin header.",
                false,
                "use_same_origin",
            ));
        }
    }

    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !sfs.trim().eq_ignore_ascii_case("same-origin")
    {
        return Err(ApiHttpError::edge(
            StatusCode::FORBIDDEN,
            "csrf_origin_denied",
            format!("Rejected cross-site Sec-Fetch-Site header `{sfs}`."),
            false,
            "use_same_origin",
        ));
    }

    Ok(())
}

/// Enforce Content-Type JSON (`415`) plus CSRF token + Origin for Cookie mutations.
pub fn enforce_json_mutation_guards(
    headers: &HeaderMap,
    uri: &http::Uri,
    cfg: &ValidatedWebConfig,
    auth: Option<&ExtractedAuth>,
    require_session_csrf: bool,
) -> Result<(), ApiHttpError> {
    check_host_header(headers, uri, cfg)?;

    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mime = content_type.split(';').next().unwrap_or("").trim();
    if !mime.eq_ignore_ascii_case("application/json") {
        return Err(ApiHttpError::edge(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Expected Content-Type: application/json.",
            false,
            "set_json_content_type",
        ));
    }
    enforce_cookie_csrf_and_origin(headers, cfg, auth, require_session_csrf)
}

/// Enforce Host + Origin/Sec-Fetch-Site + CSRF token guards without requiring JSON Content-Type
/// (used for binary streaming uploads at `POST /api/v1/uploads`).
pub fn enforce_binary_mutation_guards(
    headers: &HeaderMap,
    uri: &http::Uri,
    cfg: &ValidatedWebConfig,
    auth: Option<&ExtractedAuth>,
    require_session_csrf: bool,
) -> Result<(), ApiHttpError> {
    check_host_header(headers, uri, cfg)?;
    enforce_cookie_csrf_and_origin(headers, cfg, auth, require_session_csrf)
}

fn enforce_cookie_csrf_and_origin(
    headers: &HeaderMap,
    cfg: &ValidatedWebConfig,
    auth: Option<&ExtractedAuth>,
    require_session_csrf: bool,
) -> Result<(), ApiHttpError> {
    match auth.map(|a| a.channel) {
        Some(AuthChannel::WebBearer) => Ok(()),
        Some(AuthChannel::Web) => {
            enforce_same_origin_headers(headers, cfg)?;
            if require_session_csrf {
                let presented = headers
                    .get("x-wot-csrf")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .unwrap_or("");
                let token = auth.map(|a| a.token.as_str()).unwrap_or("");
                if presented.is_empty() || !verify_csrf_token(token, presented) {
                    return Err(ApiHttpError::edge(
                        StatusCode::FORBIDDEN,
                        "csrf_invalid",
                        "Missing or invalid X-Wot-CSRF token.",
                        false,
                        "refresh_csrf_token",
                    ));
                }
            }
            Ok(())
        }
        None => {
            // Pre-auth cookie minting endpoint (`/auth/cli/redeem`): still mandate exact Origin!
            enforce_same_origin_headers(headers, cfg)
        }
    }
}

/// Resolve client IP honoring `X-Forwarded-For` ONLY when the immediate peer IP belongs to `trusted_proxies`.
#[must_use]
pub fn resolve_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    cfg: &ValidatedWebConfig,
) -> IpAddr {
    let is_trusted = cfg.trusted_proxies.iter().any(|cidr| cidr.contains(peer_ip));
    if !is_trusted {
        return peer_ip;
    }

    let mut hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|item| item.trim().parse::<IpAddr>().ok())
        .collect();

    while let Some(last) = hops.pop() {
        if !cfg.trusted_proxies.iter().any(|cidr| cidr.contains(last)) {
            return last;
        }
    }
    peer_ip
}

/// Format strict `Set-Cookie` header for web sessions.
#[must_use]
pub fn format_session_cookie(
    cfg: &ValidatedWebConfig,
    token: &str,
    max_age_secs: u64,
) -> String {
    let secure_attr = if cfg.cookie_secure { "; Secure" } else { "" };
    format!(
        "{}={}; HttpOnly{}; SameSite=Strict; Path=/; Max-Age={}",
        cfg.raw.auth.cookie_name, token, secure_attr, max_age_secs
    )
}

/// Sniffed content type and safe download disposition classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffedMime {
    pub mime: &'static str,
    pub allow_inline: bool,
}

/// Magic-byte + active-script MIME sniffer rejecting active browser execution (SVG/HTML/XML/JS).
#[must_use]
pub fn sniff_mime_and_disposition(
    head_bytes: &[u8],
    filename: &str,
    inline_allowlist: &[String],
) -> SniffedMime {
    let mime = sniff_magic_mime(head_bytes, filename);
    let is_active_or_script = matches!(
        mime,
        "image/svg+xml"
            | "text/html"
            | "application/xhtml+xml"
            | "application/xml"
            | "application/javascript"
            | "text/javascript"
            | "application/pdf"
            | "application/zip"
    );
    let allow_inline = !is_active_or_script && inline_allowlist.iter().any(|m| m == mime);
    SniffedMime { mime, allow_inline }
}

fn sniff_magic_mime(bytes: &[u8], filename: &str) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return "image/jpeg";
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return "application/zip";
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return "video/mp4";
    }
    if bytes.starts_with(b"\x1a\x45\xdf\xa3") {
        return "video/webm";
    }

    // Check leading text bytes for active web markup BEFORE considering plain text.
    let prefix = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
    let trimmed = prefix.trim_start_matches('\u{feff}').trim_start().to_ascii_lowercase();
    if trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<script")
        || trimmed.contains("<script")
    {
        return "text/html";
    }
    if trimmed.starts_with("<svg") || (trimmed.starts_with("<?xml") && trimmed.contains("<svg")) {
        return "image/svg+xml";
    }
    if trimmed.starts_with("<?xml") {
        return "application/xml";
    }

    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "svg" => "image/svg+xml",
        "html" | "htm" => "text/html",
        "xhtml" => "application/xhtml+xml",
        "js" | "mjs" | "cjs" => "application/javascript",
        _ => {
            let sample = &bytes[..bytes.len().min(4096)];
            if !sample.contains(&0) && std::str::from_utf8(sample).is_ok() {
                "text/plain; charset=utf-8"
            } else {
                "application/octet-stream"
            }
        }
    }
}

/// Sanitize filename for safe `Content-Disposition` attachment parameter.
#[must_use]
pub fn safe_content_disposition(sniffed: &SniffedMime, filename: &str) -> String {
    if sniffed.allow_inline {
        return "inline".to_owned();
    }
    let clean: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    let name = if clean.is_empty() { "download.bin" } else { clean.as_str() };
    format!("attachment; filename=\"{name}\"")
}

/// Build an HTTP JSON error response with standard edge security headers.
#[must_use]
pub fn json_error_response(err: ApiHttpError) -> Response<HttpBoxBody> {
    let body = serde_json::to_vec(&json!({
        "ok": false,
        "err": {
            "code": err.code,
            "msg": err.msg,
            "retryable": err.retryable,
            "action": err.action,
        }
    }))
    .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());

    let mut resp = Response::new(full_box_body(Bytes::from(body)));
    *resp.status_mut() = err.status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if err.status == StatusCode::GONE {
        h.insert(
            HeaderName::from_static("clear-site-data"),
            HeaderValue::from_static("\"cache\""),
        );
    }
    if let Some(secs) = err.retry_after_secs
        && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
    {
        h.insert(HeaderName::from_static("retry-after"), hv);
    }
    apply_common_security_headers(h);
    resp
}

/// Build an HTTP 200 JSON success response.
#[must_use]
pub fn json_ok_response(status: StatusCode, value: &serde_json::Value) -> Response<HttpBoxBody> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(full_box_body(Bytes::from(body)));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_common_security_headers(h);
    resp
}

/// Apply strict common security headers to EVERY gateway response.
pub fn apply_common_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
}

/// Apply UI shell CSP (`frame-ancestors 'none'`, Trusted Types `wot-ui`).
pub fn apply_ui_csp_headers(headers: &mut HeaderMap) {
    apply_ui_csp_headers_with_sandbox(headers, None);
}

/// Apply UI shell CSP with optional isolated `blob_sandbox_origin` allowed for preview assets/frames.
pub fn apply_ui_csp_headers_with_sandbox(
    headers: &mut HeaderMap,
    blob_sandbox_origin: Option<&str>,
) {
    apply_common_security_headers(headers);
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let sandbox_clean = blob_sandbox_origin
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let csp = match sandbox_clean {
        Some(origin) => format!(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: {origin}; connect-src 'self'; frame-src 'self' blob: {origin}; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types wot-ui"
        ),
        None => "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob:; connect-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types wot-ui".to_owned(),
    };
    if let Ok(hv) = HeaderValue::from_str(&csp) {
        headers.insert(CONTENT_SECURITY_POLICY, hv);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// Apply sandboxed CSP on served raw blobs and attachments (`default-src 'none'`).
pub fn apply_sandbox_blob_headers(
    headers: &mut HeaderMap,
    sniffed: &SniffedMime,
    filename: &str,
) {
    apply_sandbox_blob_headers_with_origin(headers, sniffed, filename, None);
}

/// Apply sandboxed CSP on served raw blobs and attachments, binding `blob_sandbox_origin` when configured.
pub fn apply_sandbox_blob_headers_with_origin(
    headers: &mut HeaderMap,
    sniffed: &SniffedMime,
    filename: &str,
    blob_sandbox_origin: Option<&str>,
) {
    apply_common_security_headers(headers);
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let sandbox_clean = blob_sandbox_origin
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(origin) = sandbox_clean {
        let csp = format!(
            "sandbox; default-src 'none'; style-src 'none'; script-src 'none'; object-src 'none'; frame-ancestors {origin}"
        );
        if let Ok(hv) = HeaderValue::from_str(&csp) {
            headers.insert(CONTENT_SECURITY_POLICY, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(origin) {
            headers.insert(HeaderName::from_static("x-wot-blob-sandbox-origin"), hv);
        }
        headers.insert(
            HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("cross-origin"),
        );
    } else {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "sandbox; default-src 'none'; style-src 'none'; script-src 'none'; object-src 'none'; frame-ancestors 'none'",
            ),
        );
    }
    if let Ok(hv) = HeaderValue::from_str(sniffed.mime) {
        headers.insert(CONTENT_TYPE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&safe_content_disposition(sniffed, filename)) {
        headers.insert(CONTENT_DISPOSITION, hv);
    }
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache, must-revalidate"),
    );
}

/// Box an in-memory body cleanly for uniform hyper responses.
#[must_use]
pub fn full_box_body(bytes: Bytes) -> HttpBoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

/// Strict UTF-8 body reader capped at `max_bytes` BEFORE allocation overrun (`413 payload_too_large`).
pub async fn read_bounded_body<B>(mut body: B, max_bytes: usize) -> Result<Bytes, ApiHttpError>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                format!("Failed reading HTTP body: {e}"),
                false,
                "fix_request",
            )
        })?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(ApiHttpError::edge(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    format!("Request body exceeds max {max_bytes} bytes."),
                    false,
                    "reduce_payload",
                ));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

/// Helper setting `Set-Cookie` safely on a response.
pub fn set_cookie_header(headers: &mut HeaderMap, cookie_value: &str) {
    if let Ok(hv) = HeaderValue::from_str(cookie_value) {
        headers.append(SET_COOKIE, hv);
    }
}

const MAX_TRACKED_WEB_SESSIONS: usize = 65_536;

#[derive(Debug, Clone)]
struct TrackedWebSession {
    user_id: Option<String>,
    created_at: Instant,
    last_active: Instant,
}

#[derive(Debug, Default)]
struct SessionTrackerState {
    sessions: HashMap<[u8; 32], TrackedWebSession>,
    evicted: HashSet<[u8; 32]>,
}

/// Gateway-enforced browser session lifecycle tracker enforcing `session_ttl_secs`,
/// `session_idle_secs`, and `max_sessions_per_user` LRU eviction on `AuthChannel::Web`.
#[derive(Debug, Clone)]
pub struct SessionLifecycleTracker {
    ttl: Duration,
    idle: Duration,
    max_per_user: usize,
    inner: Arc<Mutex<SessionTrackerState>>,
}

impl SessionLifecycleTracker {
    #[must_use]
    pub fn from_auth_config(cfg: &WebAuthConfig) -> Self {
        Self {
            ttl: Duration::from_secs(cfg.session_ttl_secs.max(1)),
            idle: Duration::from_secs(cfg.session_idle_secs.max(1)),
            max_per_user: cfg.max_sessions_per_user.max(1),
            inner: Arc::new(Mutex::new(SessionTrackerState::default())),
        }
    }

    fn hash_token(token: &str) -> [u8; 32] {
        Sha256::digest(token.as_bytes()).into()
    }

    /// Register a newly minted browser cookie session and enforce `max_sessions_per_user` LRU cap.
    pub fn register_minted(&self, token: &str, user_id: Option<&str>) {
        let key = Self::hash_token(token);
        let now = Instant::now();
        let mut g = self.inner.lock().expect("session tracker mutex poisoned");
        self.prune_expired_locked(&mut g, now);
        g.evicted.remove(&key);
        let uid_clean = user_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        g.sessions.insert(
            key,
            TrackedWebSession {
                user_id: uid_clean.clone(),
                created_at: now,
                last_active: now,
            },
        );
        if let Some(uid) = uid_clean {
            self.enforce_user_cap_locked(&mut g, &uid);
        }
    }

    /// Associate a known `user_id` with an active browser session and enforce `max_sessions_per_user`.
    pub fn bind_user(&self, token: &str, user_id: &str) {
        let uid = user_id.trim();
        if uid.is_empty() {
            return;
        }
        let key = Self::hash_token(token);
        let now = Instant::now();
        let mut g = self.inner.lock().expect("session tracker mutex poisoned");
        if g.evicted.contains(&key) {
            return;
        }
        let entry = g.sessions.entry(key).or_insert(TrackedWebSession {
            user_id: Some(uid.to_owned()),
            created_at: now,
            last_active: now,
        });
        entry.user_id = Some(uid.to_owned());
        entry.last_active = now;
        self.enforce_user_cap_locked(&mut g, uid);
    }

    /// Validate a browser cookie session against eviction, absolute TTL, and idle timeout,
    /// updating `last_active` on valid requests.
    pub fn validate_and_touch(&self, token: &str) -> Result<(), ApiHttpError> {
        let key = Self::hash_token(token);
        let now = Instant::now();
        let mut g = self.inner.lock().expect("session tracker mutex poisoned");
        if g.evicted.contains(&key) {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::Unauthenticated,
                "Web session has expired or was evicted.",
            ));
        }
        if let Some(rec) = g.sessions.get_mut(&key) {
            if now.duration_since(rec.created_at) >= self.ttl {
                g.sessions.remove(&key);
                Self::record_evicted_locked(&mut g, key);
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "Web session exceeded configured session_ttl_secs.",
                ));
            }
            if now.duration_since(rec.last_active) >= self.idle {
                g.sessions.remove(&key);
                Self::record_evicted_locked(&mut g, key);
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "Web session expired due to idle timeout.",
                ));
            }
            rec.last_active = now;
            return Ok(());
        }
        if g.sessions.len() >= MAX_TRACKED_WEB_SESSIONS {
            self.prune_expired_locked(&mut g, now);
        }
        g.sessions.insert(
            key,
            TrackedWebSession {
                user_id: None,
                created_at: now,
                last_active: now,
            },
        );
        Ok(())
    }

    /// Explicitly revoke one browser cookie session (`POST /api/v1/auth/logout`).
    pub fn revoke_token(&self, token: &str) {
        let key = Self::hash_token(token);
        let mut g = self.inner.lock().expect("session tracker mutex poisoned");
        g.sessions.remove(&key);
        Self::record_evicted_locked(&mut g, key);
    }

    /// Explicitly revoke all tracked browser sessions belonging to the user of `token`
    /// (`POST /api/v1/auth/logout_all`).
    pub fn revoke_all_for_token(&self, token: &str) {
        let key = Self::hash_token(token);
        let mut g = self.inner.lock().expect("session tracker mutex poisoned");
        let uid_opt = g.sessions.remove(&key).and_then(|r| r.user_id);
        Self::record_evicted_locked(&mut g, key);
        if let Some(uid) = uid_opt {
            let matching: Vec<[u8; 32]> = g
                .sessions
                .iter()
                .filter(|(_, r)| r.user_id.as_deref() == Some(uid.as_str()))
                .map(|(k, _)| *k)
                .collect();
            for k in matching {
                g.sessions.remove(&k);
                Self::record_evicted_locked(&mut g, k);
            }
        }
    }

    fn enforce_user_cap_locked(&self, g: &mut SessionTrackerState, user_id: &str) {
        let mut user_sessions: Vec<([u8; 32], Instant)> = g
            .sessions
            .iter()
            .filter(|(_, r)| r.user_id.as_deref() == Some(user_id))
            .map(|(k, r)| (*k, r.last_active))
            .collect();
        if user_sessions.len() <= self.max_per_user {
            return;
        }
        user_sessions.sort_by_key(|(_, last_active)| *last_active);
        let excess = user_sessions.len() - self.max_per_user;
        for (old_key, _) in user_sessions.into_iter().take(excess) {
            g.sessions.remove(&old_key);
            Self::record_evicted_locked(g, old_key);
        }
    }

    fn prune_expired_locked(&self, g: &mut SessionTrackerState, now: Instant) {
        let ttl = self.ttl;
        let idle = self.idle;
        g.sessions.retain(|_, rec| {
            now.duration_since(rec.created_at) < ttl && now.duration_since(rec.last_active) < idle
        });
    }

    fn record_evicted_locked(g: &mut SessionTrackerState, key: [u8; 32]) {
        if g.evicted.len() >= MAX_TRACKED_WEB_SESSIONS {
            g.evicted.clear();
        }
        g.evicted.insert(key);
    }
}
