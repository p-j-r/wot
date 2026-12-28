//! Optional external S3/R2 encrypted media tier (§5.2).
//!
//! Strictly disabled by default (`[web.media.s3].enabled = false`).
//! Lives completely outside `FjallPackStore`, `wot_port`, `wot-engine`, and `collect_all_gc_roots`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full, StreamBody};
use hyper::body::{Bytes, Frame as BodyFrame, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use ring::hmac;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, mpsc, watch};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use wot_model::kek::{
    GCM_TAG_LEN, STREAM_CHUNK_SIZE, STREAM_CIPHER_NAME, S3EncMeta, SealedKekFile,
    decrypt_stream_chunk, derive_stream_content_key, encrypt_stream_chunk,
    expected_ciphertext_len, random_bytes, repo_domain_hash,
};
use wot_proto::WireErrorCode;

use crate::config::WebS3Config;
use crate::security::{ApiHttpError, AuthChannel};
use crate::upstream::{UpstreamGateway, load_pem_certs};

pub type HttpBoxBody = BoxBody<Bytes, Infallible>;

const EMPTY_PAYLOAD_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const MAX_S3_ERROR_BODY_BYTES: usize = 64 * 1024;
const S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const S3_IO_TIMEOUT: Duration = Duration::from_secs(30);
const DIRECT_LEASE_TTL_NS: i64 = 900_000_000_000;

/// Static S3/R2 SigV4 credentials loaded from configured env vars or explicit test values.
#[derive(Debug, Clone)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl S3Credentials {
    /// Load credentials from `[web.media.s3].access_key_id_env` / `secret_access_key_env`.
    pub fn from_config(cfg: &WebS3Config) -> Result<Self, String> {
        let ak_env = cfg.access_key_id_env.trim();
        let sk_env = cfg.secret_access_key_env.trim();
        if ak_env.is_empty() || sk_env.is_empty() {
            return Err("web.media.s3 credential env var names must be non-empty".to_owned());
        }
        let access_key_id = std::env::var(ak_env).map_err(|_| {
            format!("missing S3 access key env var `{ak_env}` required by [web.media.s3]")
        })?;
        let secret_access_key = std::env::var(sk_env).map_err(|_| {
            format!("missing S3 secret key env var `{sk_env}` required by [web.media.s3]")
        })?;
        if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
            return Err("S3 access_key_id and secret_access_key must be non-empty".to_owned());
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
        })
    }
}

/// Validated static S3 endpoint (`scheme`, `host`, `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedS3Endpoint {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub explicit_port: Option<u16>,
}

impl ParsedS3Endpoint {
    /// Parse `endpoint`, rejecting missing TLS unless `allow_insecure_http = true`.
    pub fn parse(raw: &str, allow_insecure_http: bool) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            format!("web.media.s3.endpoint must include scheme (`https://...`), got `{raw}`")
        })?;
        let is_https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => {
                if !allow_insecure_http {
                    return Err(
                        "web.media.s3.endpoint refuses plaintext http:// unless allow_insecure_http = true"
                            .to_owned(),
                    );
                }
                false
            }
            other => {
                return Err(format!(
                    "unsupported scheme `{other}` in web.media.s3.endpoint"
                ));
            }
        };

        if rest.is_empty()
            || rest.contains('/')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains('@')
        {
            return Err(format!(
                "web.media.s3.endpoint must contain only scheme://host[:port], got `{raw}`"
            ));
        }

        let default_port = if is_https { 443 } else { 80 };
        let (host, explicit_port) = if rest.starts_with('[') {
            let end_bracket = rest
                .find(']')
                .ok_or_else(|| format!("unclosed IPv6 bracket in endpoint `{raw}`"))?;
            let host_inner = &rest[1..end_bracket];
            if host_inner.is_empty() {
                return Err(format!("empty IPv6 host in endpoint `{raw}`"));
            }
            let tail = &rest[end_bracket + 1..];
            let explicit = if tail.is_empty() {
                None
            } else if let Some(p_str) = tail.strip_prefix(':') {
                let p: u16 = p_str
                    .parse()
                    .map_err(|_| format!("invalid port `{p_str}` in endpoint `{raw}`"))?;
                if p == 0 {
                    return Err("endpoint port cannot be 0".to_owned());
                }
                Some(p)
            } else {
                return Err(format!("malformed IPv6 authority `{rest}` in endpoint"));
            };
            (host_inner.to_ascii_lowercase(), explicit)
        } else if let Some((h, p_str)) = rest.rsplit_once(':') {
            if h.contains(':') {
                return Err(format!("IPv6 host must be bracketed in endpoint `{raw}`"));
            }
            let p: u16 = p_str
                .parse()
                .map_err(|_| format!("invalid port `{p_str}` in endpoint `{raw}`"))?;
            if p == 0 {
                return Err("endpoint port cannot be 0".to_owned());
            }
            (h.to_ascii_lowercase(), Some(p))
        } else {
            (rest.to_ascii_lowercase(), None)
        };

        if host.is_empty() {
            return Err("empty host in web.media.s3.endpoint".to_owned());
        }
        let port = explicit_port.unwrap_or(default_port);
        Ok(Self {
            is_https,
            host,
            port,
            explicit_port,
        })
    }

    #[must_use]
    pub fn host_header_base(&self) -> String {
        let base = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.explicit_port {
            Some(p) => format!("{base}:{p}"),
            None => base,
        }
    }
}

/// Validate `[web.media.s3]` invariants fail-closed.
pub fn validate_s3_config(cfg: &WebS3Config) -> Result<ParsedS3Endpoint, String> {
    let ep = ParsedS3Endpoint::parse(&cfg.endpoint, cfg.allow_insecure_http)?;
    if cfg.region.trim().is_empty() {
        return Err("web.media.s3.region must be non-empty when S3 is enabled".to_owned());
    }
    if cfg.bucket.trim().is_empty() {
        return Err("web.media.s3.bucket must be non-empty when S3 is enabled".to_owned());
    }
    if cfg.kek_path.trim().is_empty() {
        return Err("web.media.s3.kek_path must be non-empty when S3 is enabled".to_owned());
    }
    let dm = cfg.delivery_mode.trim();
    if dm != "proxy" && dm != "direct_encrypted" {
        return Err(format!(
            "web.media.s3.delivery_mode must be `proxy` or `direct_encrypted`, got `{dm}`"
        ));
    }
    if cfg.presign_ttl_secs == 0 || cfg.presign_ttl_secs > 900 {
        return Err("web.media.s3.presign_ttl_secs must be within 1..=900".to_owned());
    }
    Ok(ep)
}

/// Returns `true` if `ip` targets loopback, RFC1918, link-local / IMDS, CGNAT, ULA,
/// documentation, unspecified, or IPv4-mapped private/loopback space.
#[must_use]
pub fn is_forbidden_s3_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || o[0] == 0 // "this network" 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // Reserved class E
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0000) // Teredo
        || segs[0] == 0x2002 // 6to4
}

/// Resolve and validate `endpoint` host against SSRF rules before dialing any TCP socket.
pub async fn resolve_and_validate_endpoint(
    endpoint: &ParsedS3Endpoint,
    allow_private_endpoints: bool,
) -> Result<Vec<SocketAddr>, ApiHttpError> {
    if let Ok(ip) = endpoint.host.parse::<IpAddr>() {
        if !allow_private_endpoints && is_forbidden_s3_ip(ip) {
            return Err(ApiHttpError::edge(
                StatusCode::FORBIDDEN,
                "acl_denied",
                format!("S3 endpoint IP `{ip}` blocked by SSRF policy."),
                false,
                "configure_public_s3_endpoint",
            ));
        }
        return Ok(vec![SocketAddr::new(ip, endpoint.port)]);
    }

    if !allow_private_endpoints
        && (endpoint.host == "localhost" || endpoint.host.ends_with(".localhost"))
    {
        return Err(ApiHttpError::edge(
            StatusCode::FORBIDDEN,
            "acl_denied",
            "S3 endpoint localhost blocked by SSRF policy.",
            false,
            "configure_public_s3_endpoint",
        ));
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_GATEWAY,
                "brain_unreachable",
                format!("Failed resolving S3 endpoint `{}`: {e}", endpoint.host),
                true,
                "check_s3_endpoint",
            )
        })?
        .collect();

    if addrs.is_empty() {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_GATEWAY,
            "brain_unreachable",
            format!("S3 endpoint `{}` resolved zero addresses.", endpoint.host),
            true,
            "check_s3_endpoint",
        ));
    }
    if !allow_private_endpoints {
        for addr in &addrs {
            if is_forbidden_s3_ip(addr.ip()) {
                return Err(ApiHttpError::edge(
                    StatusCode::FORBIDDEN,
                    "acl_denied",
                    format!(
                        "S3 endpoint resolved to forbidden internal IP `{}`.",
                        addr.ip()
                    ),
                    false,
                    "configure_public_s3_endpoint",
                ));
            }
        }
    }
    Ok(addrs)
}

// ── AWS Signature Version 4 (Header Signing + Query Presigner) ──────────────

/// Signed S3 HTTP header values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedS3Headers {
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
}

/// Convert UNIX epoch seconds to UTC `("YYYYMMDDTHHMMSSZ", "YYYYMMDD")`.
#[must_use]
pub fn unix_secs_to_amz_date(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant civil_from_days (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, stamp)
}

/// RFC 3986 unreserved URI-encoding used by AWS SigV4.
#[must_use]
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = b >> 4;
            let lo = b & 0x0f;
            out.push(char::from(if hi < 10 { b'0' + hi } else { b'A' + (hi - 10) }));
            out.push(char::from(if lo < 10 { b'0' + lo } else { b'A' + (lo - 10) }));
        }
    }
    out
}

/// Compute `(host_header, canonical_uri)` respecting `force_path_style`.
#[must_use]
pub fn build_s3_object_target(
    endpoint: &ParsedS3Endpoint,
    bucket: &str,
    key: &str,
    force_path_style: bool,
) -> (String, String) {
    let clean_key = key.trim_start_matches('/');
    let encoded_key = uri_encode(clean_key, false);
    if force_path_style {
        let host = endpoint.host_header_base();
        let encoded_bucket = uri_encode(bucket.trim_matches('/'), true);
        let uri = if encoded_key.is_empty() {
            format!("/{encoded_bucket}/")
        } else {
            format!("/{encoded_bucket}/{encoded_key}")
        };
        (host, uri)
    } else {
        let base_host = if let Some(p) = endpoint.explicit_port {
            format!("{}.{}:{p}", bucket.trim_matches('/'), endpoint.host)
        } else {
            format!("{}.{}", bucket.trim_matches('/'), endpoint.host)
        };
        let uri = format!("/{encoded_key}");
        (base_host, uri)
    }
}

fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

fn sigv4_signing_key(secret: &str, date_stamp: &str, region: &str) -> [u8; 32] {
    let mut k0 = Vec::with_capacity(4 + secret.len());
    k0.extend_from_slice(b"AWS4");
    k0.extend_from_slice(secret.as_bytes());
    let k_date = hmac_sha256_raw(&k0, date_stamp.as_bytes());
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, b"s3");
    hmac_sha256_raw(&k_service, b"aws4_request")
}

/// Sign an S3 HTTP request at an explicit UTC unix timestamp (`AWS4-HMAC-SHA256`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn sign_s3_request_at(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    region: &str,
    creds: &S3Credentials,
    payload_sha256: Option<&str>,
    unix_secs: u64,
) -> SignedS3Headers {
    let (amz_date, date_stamp) = unix_secs_to_amz_date(unix_secs);
    let content_sha256 = payload_sha256
        .unwrap_or(EMPTY_PAYLOAD_SHA256_HEX)
        .to_owned();
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{content_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_sha256}"
    );
    let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let signing_key = sigv4_signing_key(&creds.secret_access_key, &date_stamp, region);
    let sig = hex::encode(hmac_sha256_raw(&signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.access_key_id
    );
    SignedS3Headers {
        host: host.to_owned(),
        amz_date,
        content_sha256,
        authorization,
    }
}

/// Generate a short-lived SigV4 query-presigned URL for `direct_encrypted` PUT or GET.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn presign_s3_url_at(
    method: &str,
    endpoint: &ParsedS3Endpoint,
    bucket: &str,
    key: &str,
    region: &str,
    force_path_style: bool,
    creds: &S3Credentials,
    ttl_secs: u64,
    unix_secs: u64,
) -> String {
    let scheme = if endpoint.is_https { "https" } else { "http" };
    let (host, canonical_uri) = build_s3_object_target(endpoint, bucket, key, force_path_style);
    let (amz_date, date_stamp) = unix_secs_to_amz_date(unix_secs);
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let cred_param = uri_encode(&format!("{}/{scope}", creds.access_key_id), true);

    let canonical_query = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={cred_param}&X-Amz-Date={amz_date}&X-Amz-Expires={ttl_secs}&X-Amz-SignedHeaders=host"
    );
    let canonical_headers = format!("host:{host}\n");
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\n{UNSIGNED_PAYLOAD}"
    );
    let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let signing_key = sigv4_signing_key(&creds.secret_access_key, &date_stamp, region);
    let sig = hex::encode(hmac_sha256_raw(&signing_key, string_to_sign.as_bytes()));
    format!("{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={sig}")
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(i64::MAX)
}

// ── Active Download Cancellation Registry ───────────────────────────────────

/// Tracks active S3 decryption streams per attachment UUID so `wot purge` cancels them at once.
#[derive(Debug, Default)]
pub struct ActiveStreamRegistry {
    inner: Mutex<HashMap<String, Vec<ActiveEntry>>>,
}

#[derive(Debug)]
struct ActiveEntry {
    id: u64,
    tx: watch::Sender<bool>,
}

pub struct ActiveStreamGuard {
    registry: Arc<ActiveStreamRegistry>,
    att_key: String,
    stream_id: u64,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let mut map = self.registry.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = map.get_mut(&self.att_key) {
            list.retain(|e| e.id != self.stream_id);
            if list.is_empty() {
                map.remove(&self.att_key);
            }
        }
    }
}

impl ActiveStreamRegistry {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register(
        self: &Arc<Self>,
        att_id_str: &str,
    ) -> (ActiveStreamGuard, watch::Receiver<bool>) {
        static NEXT_STREAM_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let stream_id = NEXT_STREAM_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let att_key = normalize_att_key(att_id_str);
        let (tx, rx) = watch::channel(false);
        {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(att_key.clone())
                .or_default()
                .push(ActiveEntry { id: stream_id, tx });
        }
        let guard = ActiveStreamGuard {
            registry: Arc::clone(self),
            att_key,
            stream_id,
        };
        (guard, rx)
    }

    /// Abort every active stream reading `att_id_str`; returns number of notified streams.
    pub fn cancel(&self, att_id_str: &str) -> usize {
        let att_key = normalize_att_key(att_id_str);
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = map.remove(&att_key) else {
            return 0;
        };
        let mut count = 0usize;
        for entry in entries {
            let _ = entry.tx.send(true);
            count += 1;
        }
        count
    }

    #[must_use]
    pub fn active_count(&self, att_id_str: &str) -> usize {
        let att_key = normalize_att_key(att_id_str);
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&att_key).map_or(0, Vec::len)
    }
}

fn normalize_att_key(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = trimmed
        .strip_prefix("att_")
        .or_else(|| trimmed.strip_prefix("upload_"))
        .unwrap_or(&trimmed);
    stripped.replace('-', "")
}

pub fn parse_att_id_16(raw: &str) -> Result<[u8; 16], ApiHttpError> {
    let clean = normalize_att_key(raw);
    let bytes = hex::decode(&clean).map_err(|_| {
        ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Invalid attachment UUID.")
    })?;
    bytes.try_into().map_err(|_| {
        ApiHttpError::from_wire(
            WireErrorCode::PathInvalid,
            "Attachment ID must be 16 bytes.",
        )
    })
}

// ── Pending `direct_encrypted` Server-Sealed DEK Leases ─────────────────────

#[derive(Debug, Clone)]
struct PendingDirectUpload {
    principal_token_hash: [u8; 32],
    repo: String,
    s3_key: String,
    kek_id: u32,
    aad_kek_id: u32,
    wrap_nonce: [u8; 12],
    wrapped_dek: Vec<u8>,
    nonce_prefix: [u8; 4],
    chunk_size: u32,
    plaintext_len: u64,
    expires_ns: i64,
}

fn token_domain(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

// ── Hardened S3 Media Service ───────────────────────────────────────────────

/// Gateway-only S3/R2 encrypted media engine (STREAM AES-256-GCM + SigV4 + SSRF hardening).
pub struct S3MediaService {
    cfg: WebS3Config,
    endpoint: ParsedS3Endpoint,
    creds: S3Credentials,
    kek: Arc<RwLock<SealedKekFile>>,
    tls_connector: Option<TlsConnector>,
    active_streams: Arc<ActiveStreamRegistry>,
    pending_direct: Mutex<HashMap<[u8; 16], PendingDirectUpload>>,
}

impl S3MediaService {
    /// Construct from validated config, loading `SealedKekFile` (`0600`) & env credentials.
    pub fn from_config(cfg: &WebS3Config) -> Result<Self, String> {
        let kek = SealedKekFile::load_checked(Path::new(cfg.kek_path.trim()))
            .map_err(|e| format!("failed loading KEK {}: {e}", cfg.kek_path))?;
        let creds = S3Credentials::from_config(cfg)?;
        Self::new(cfg.clone(), kek, creds)
    }

    /// Construct with explicit KEK & credentials (used in production `from_config` & tests).
    pub fn new(
        cfg: WebS3Config,
        kek: SealedKekFile,
        creds: S3Credentials,
    ) -> Result<Self, String> {
        let endpoint = validate_s3_config(&cfg)?;
        let tls_connector = if endpoint.is_https {
            Some(build_s3_tls_connector()?)
        } else {
            None
        };
        Ok(Self {
            cfg,
            endpoint,
            creds,
            kek: Arc::new(RwLock::new(kek)),
            tls_connector,
            active_streams: ActiveStreamRegistry::new(),
            pending_direct: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn cfg(&self) -> &WebS3Config {
        &self.cfg
    }

    #[must_use]
    pub fn active_streams(&self) -> &Arc<ActiveStreamRegistry> {
        &self.active_streams
    }

    #[must_use]
    pub fn delivery_mode(&self) -> &str {
        self.cfg.delivery_mode.trim()
    }

    #[must_use]
    pub fn s3_prefix(&self) -> &str {
        self.cfg.prefix.trim()
    }

    async fn send_s3_request(
        &self,
        method: Method,
        s3_key: &str,
        body: HttpBoxBody,
        content_len: Option<u64>,
        payload_sha256: Option<&str>,
    ) -> Result<Response<Incoming>, ApiHttpError> {
        let addrs =
            resolve_and_validate_endpoint(&self.endpoint, self.cfg.allow_private_endpoints)
                .await?;
        let (host_header, canonical_uri) = build_s3_object_target(
            &self.endpoint,
            self.cfg.bucket.trim(),
            s3_key,
            self.cfg.force_path_style,
        );
        let signed = sign_s3_request_at(
            method.as_str(),
            &host_header,
            &canonical_uri,
            "",
            self.cfg.region.trim(),
            &self.creds,
            payload_sha256,
            current_unix_secs(),
        );

        let uri: Uri = canonical_uri.parse().map_err(|_| {
            ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Invalid S3 object URI.")
        })?;
        let mut req_builder = Request::builder().method(method).uri(uri);
        {
            let h = req_builder.headers_mut().expect("fresh request builder");
            h.insert(
                HOST,
                HeaderValue::from_str(&signed.host).map_err(|_| {
                    ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Invalid S3 Host header.")
                })?,
            );
            h.insert(
                "x-amz-date",
                HeaderValue::from_str(&signed.amz_date).expect("ASCII date"),
            );
            h.insert(
                "x-amz-content-sha256",
                HeaderValue::from_str(&signed.content_sha256).expect("ASCII digest"),
            );
            h.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&signed.authorization).map_err(|_| {
                    ApiHttpError::from_wire(WireErrorCode::PathInvalid, "Invalid S3 auth header.")
                })?,
            );
            if let Some(len) = content_len {
                h.insert(
                    CONTENT_LENGTH,
                    HeaderValue::from_str(&len.to_string()).expect("numeric length"),
                );
            }
        }
        let req = req_builder.body(body).map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_GATEWAY,
                "brain_unreachable",
                format!("Failed building S3 request: {e}"),
                true,
                "retry",
            )
        })?;

        let tcp = timeout(S3_CONNECT_TIMEOUT, TcpStream::connect(&addrs[..]))
            .await
            .map_err(|_| {
                ApiHttpError::edge(
                    StatusCode::GATEWAY_TIMEOUT,
                    "gateway_timeout",
                    "Timed out connecting to S3 endpoint.",
                    true,
                    "retry",
                )
            })?
            .map_err(|e| {
                ApiHttpError::edge(
                    StatusCode::BAD_GATEWAY,
                    "brain_unreachable",
                    format!("Failed connecting to S3 endpoint: {e}"),
                    true,
                    "retry",
                )
            })?;

        let resp = if let Some(connector) = &self.tls_connector {
            let server_name =
                ServerName::try_from(self.endpoint.host.clone()).map_err(|_| {
                    ApiHttpError::from_wire(
                        WireErrorCode::PathInvalid,
                        "Invalid S3 TLS server name.",
                    )
                })?;
            let tls_stream = timeout(S3_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    ApiHttpError::edge(
                        StatusCode::GATEWAY_TIMEOUT,
                        "gateway_timeout",
                        "S3 TLS handshake timed out.",
                        true,
                        "retry",
                    )
                })?
                .map_err(|e| {
                    ApiHttpError::edge(
                        StatusCode::BAD_GATEWAY,
                        "brain_unreachable",
                        format!("S3 TLS 1.3 handshake failed: {e}"),
                        false,
                        "check_s3_tls",
                    )
                })?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|e| {
                        ApiHttpError::edge(
                            StatusCode::BAD_GATEWAY,
                            "brain_unreachable",
                            format!("S3 HTTP/1 handshake failed: {e}"),
                            true,
                            "retry",
                        )
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            timeout(S3_IO_TIMEOUT, sender.send_request(req))
                .await
                .map_err(|_| {
                    ApiHttpError::edge(
                        StatusCode::GATEWAY_TIMEOUT,
                        "gateway_timeout",
                        "S3 request timed out.",
                        true,
                        "retry",
                    )
                })?
                .map_err(|e| {
                    ApiHttpError::edge(
                        StatusCode::BAD_GATEWAY,
                        "brain_unreachable",
                        format!("S3 request failed: {e}"),
                        true,
                        "retry",
                    )
                })?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| {
                    ApiHttpError::edge(
                        StatusCode::BAD_GATEWAY,
                        "brain_unreachable",
                        format!("S3 HTTP/1 handshake failed: {e}"),
                        true,
                        "retry",
                    )
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            timeout(S3_IO_TIMEOUT, sender.send_request(req))
                .await
                .map_err(|_| {
                    ApiHttpError::edge(
                        StatusCode::GATEWAY_TIMEOUT,
                        "gateway_timeout",
                        "S3 request timed out.",
                        true,
                        "retry",
                    )
                })?
                .map_err(|e| {
                    ApiHttpError::edge(
                        StatusCode::BAD_GATEWAY,
                        "brain_unreachable",
                        format!("S3 request failed: {e}"),
                        true,
                        "retry",
                    )
                })?
        };

        if resp.status().is_redirection() {
            return Err(ApiHttpError::edge(
                StatusCode::FORBIDDEN,
                "acl_denied",
                format!(
                    "S3 endpoint returned HTTP redirect {} (max_redirects = 0 SSRF guard).",
                    resp.status().as_u16()
                ),
                false,
                "fix_s3_endpoint",
            ));
        }

        Ok(resp)
    }

    /// Encrypt `plaintext` in O(64 KiB) STREAM chunks and stream PUT directly to `s3_key`.
    /// Returns `(encoded_s3_enc_meta, sha256_prefixed_hex, byte_len)`.
    pub async fn encrypt_and_put_object(
        &self,
        repo: &str,
        att_id: [u8; 16],
        s3_key: &str,
        plaintext: Bytes,
    ) -> Result<(Vec<u8>, String, u64), ApiHttpError> {
        let mut dek = [0u8; 32];
        let mut nonce_prefix = [0u8; 4];
        random_bytes(&mut dek).map_err(|e| corrupt_s3_err(e.to_string()))?;
        random_bytes(&mut nonce_prefix).map_err(|e| corrupt_s3_err(e.to_string()))?;

        let plaintext_len = plaintext.len() as u64;
        let plaintext_blake3: [u8; 32] = *blake3::hash(&plaintext).as_bytes();
        let sha256_raw: [u8; 32] = Sha256::digest(&plaintext).into();
        let sha256_str = format!("sha256:{}", hex::encode(sha256_raw));

        let (kek_id, wrap_nonce, wrapped_dek) = {
            let guard = self.kek.read().await;
            guard
                .wrap_dek(&att_id, repo, &dek)
                .map_err(|e| corrupt_s3_err(e.to_string()))?
        };
        let meta = S3EncMeta {
            kek_id,
            wrap_nonce,
            wrapped_dek,
            nonce_prefix,
            chunk_size: STREAM_CHUNK_SIZE as u32,
            plaintext_len,
            plaintext_blake3,
            cipher: STREAM_CIPHER_NAME.to_owned(),
            aad_kek_id: kek_id,
        };
        let meta_bytes = meta.encode().map_err(|e| corrupt_s3_err(e.to_string()))?;
        let ct_len = expected_ciphertext_len(plaintext_len, STREAM_CHUNK_SIZE)
            .map_err(|e| corrupt_s3_err(e.to_string()))?;

        let k_enc = derive_stream_content_key(&dek, &att_id);
        let repo_own = repo.to_owned();
        let chunk_count = if plaintext.is_empty() {
            1usize
        } else {
            plaintext.len().div_ceil(STREAM_CHUNK_SIZE)
        };

        let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, Infallible>>(2);
        tokio::spawn(async move {
            for idx in 0..chunk_count {
                let start = idx * STREAM_CHUNK_SIZE;
                let end = (start + STREAM_CHUNK_SIZE).min(plaintext.len());
                let is_final = idx + 1 == chunk_count;
                let slice = if plaintext.is_empty() {
                    &[][..]
                } else {
                    &plaintext[start..end]
                };
                let Ok(ct) = encrypt_stream_chunk(
                    &k_enc,
                    &nonce_prefix,
                    kek_id,
                    &att_id,
                    &repo_own,
                    idx as u64,
                    is_final,
                    plaintext_len,
                    slice,
                ) else {
                    break;
                };
                if tx.send(Ok(BodyFrame::data(Bytes::from(ct)))).await.is_err() {
                    break;
                }
            }
        });
        let put_body: HttpBoxBody = StreamBody::new(ReceiverStream::new(rx)).boxed();

        let resp = self
            .send_s3_request(
                Method::PUT,
                s3_key,
                put_body,
                Some(ct_len),
                Some(UNSIGNED_PAYLOAD),
            )
            .await?;

        if !resp.status().is_success() {
            let st = resp.status();
            let err_txt = read_s3_error_snippet(resp.into_body()).await;
            return Err(ApiHttpError::edge(
                StatusCode::BAD_GATEWAY,
                "brain_unreachable",
                format!("S3 PUT failed with HTTP {}: {err_txt}", st.as_u16()),
                true,
                "retry",
            ));
        }
        Ok((meta_bytes, sha256_str, plaintext_len))
    }

    /// Stream an on-disk spooled upload into S3 using 64 KiB STREAM AEAD chunks (`O(128 KiB)` RAM).
    #[allow(clippy::too_many_arguments)]
    pub async fn encrypt_and_put_file(
        &self,
        repo: &str,
        att_id: [u8; 16],
        s3_key: &str,
        file_path: std::path::PathBuf,
        plaintext_len: u64,
        plaintext_blake3: [u8; 32],
        sha256_str: String,
    ) -> Result<(Vec<u8>, String, u64), ApiHttpError> {
        use tokio::io::AsyncReadExt as _;

        let mut dek = [0u8; 32];
        let mut nonce_prefix = [0u8; 4];
        random_bytes(&mut dek).map_err(|e| corrupt_s3_err(e.to_string()))?;
        random_bytes(&mut nonce_prefix).map_err(|e| corrupt_s3_err(e.to_string()))?;

        let (kek_id, wrap_nonce, wrapped_dek) = {
            let guard = self.kek.read().await;
            guard
                .wrap_dek(&att_id, repo, &dek)
                .map_err(|e| corrupt_s3_err(e.to_string()))?
        };
        let meta = S3EncMeta {
            kek_id,
            wrap_nonce,
            wrapped_dek,
            nonce_prefix,
            chunk_size: STREAM_CHUNK_SIZE as u32,
            plaintext_len,
            plaintext_blake3,
            cipher: STREAM_CIPHER_NAME.to_owned(),
            aad_kek_id: kek_id,
        };
        let meta_bytes = meta.encode().map_err(|e| corrupt_s3_err(e.to_string()))?;
        let ct_len = expected_ciphertext_len(plaintext_len, STREAM_CHUNK_SIZE)
            .map_err(|e| corrupt_s3_err(e.to_string()))?;

        let mut file = tokio::fs::File::open(&file_path).await.map_err(|e| {
            ApiHttpError::edge(
                StatusCode::INTERNAL_SERVER_ERROR,
                "enospc",
                format!("Failed opening spooled upload file: {e}"),
                true,
                "retry",
            )
        })?;

        let k_enc = derive_stream_content_key(&dek, &att_id);
        let repo_own = repo.to_owned();
        let chunk_count = if plaintext_len == 0 {
            1u64
        } else {
            plaintext_len.div_ceil(STREAM_CHUNK_SIZE as u64)
        };

        let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, Infallible>>(2);
        tokio::spawn(async move {
            let mut read_buf = vec![0u8; STREAM_CHUNK_SIZE];
            let mut remaining = plaintext_len;
            for idx in 0..chunk_count {
                let want = (remaining as usize).min(STREAM_CHUNK_SIZE);
                let mut filled = 0usize;
                while filled < want {
                    match file.read(&mut read_buf[filled..want]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => filled += n,
                    }
                }
                remaining = remaining.saturating_sub(filled as u64);
                let is_final = idx + 1 == chunk_count;
                let Ok(ct) = encrypt_stream_chunk(
                    &k_enc,
                    &nonce_prefix,
                    kek_id,
                    &att_id,
                    &repo_own,
                    idx,
                    is_final,
                    plaintext_len,
                    &read_buf[..filled],
                ) else {
                    break;
                };
                if tx.send(Ok(BodyFrame::data(Bytes::from(ct)))).await.is_err() {
                    break;
                }
            }
        });
        let put_body: HttpBoxBody = StreamBody::new(ReceiverStream::new(rx)).boxed();

        let resp = self
            .send_s3_request(
                Method::PUT,
                s3_key,
                put_body,
                Some(ct_len),
                Some(UNSIGNED_PAYLOAD),
            )
            .await?;

        if !resp.status().is_success() {
            let st = resp.status();
            let err_txt = read_s3_error_snippet(resp.into_body()).await;
            return Err(ApiHttpError::edge(
                StatusCode::BAD_GATEWAY,
                "brain_unreachable",
                format!("S3 PUT failed with HTTP {}: {err_txt}", st.as_u16()),
                true,
                "retry",
            ));
        }
        Ok((meta_bytes, sha256_str, plaintext_len))
    }

    /// Perform S3 `HeadObject`, returning `Ok(Some(content_length))` or `Ok(None)` on `404`.
    pub async fn head_object(&self, s3_key: &str) -> Result<Option<u64>, ApiHttpError> {
        let resp = self
            .send_s3_request(
                Method::HEAD,
                s3_key,
                Full::new(Bytes::new()).boxed(),
                Some(0),
                Some(EMPTY_PAYLOAD_SHA256_HEX),
            )
            .await?;
        let st = resp.status();
        if st == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !st.is_success() {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_GATEWAY,
                "brain_unreachable",
                format!("S3 HEAD returned HTTP {}", st.as_u16()),
                true,
                "retry",
            ));
        }
        let len = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| corrupt_s3_err("S3 HeadObject response omitted Content-Length."))?;
        Ok(Some(len))
    }

    /// Issue S3 `DeleteObject` (accepting 200/202/204/404 as idempotently deleted).
    pub async fn delete_object(&self, s3_key: &str) -> Result<(), ApiHttpError> {
        let resp = self
            .send_s3_request(
                Method::DELETE,
                s3_key,
                Full::new(Bytes::new()).boxed(),
                Some(0),
                Some(EMPTY_PAYLOAD_SHA256_HEX),
            )
            .await?;
        let st = resp.status();
        if st.is_success() || st == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let snippet = read_s3_error_snippet(resp.into_body()).await;
        Err(ApiHttpError::edge(
            StatusCode::BAD_GATEWAY,
            "brain_unreachable",
            format!("S3 DELETE returned HTTP {}: {snippet}", st.as_u16()),
            true,
            "retry",
        ))
    }

    /// Issue direct-encrypted upload parameters (server holds sealed `wrapped_dek`; client gets
    /// presigned PUT URL + `K_enc` + `nonce_prefix` + `aad_kek_id`).
    #[allow(clippy::too_many_arguments)]
    pub async fn init_direct_upload(
        &self,
        token: &str,
        repo: &str,
        att_id_str: &str,
        s3_key: &str,
        plaintext_len: u64,
    ) -> Result<Value, ApiHttpError> {
        if self.delivery_mode() != "direct_encrypted" {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                "Direct encrypted S3 upload requires web.media.s3.delivery_mode = \"direct_encrypted\".",
                false,
                "use_proxy_upload",
            ));
        }
        let att_id = parse_att_id_16(att_id_str)?;
        let mut dek = [0u8; 32];
        let mut nonce_prefix = [0u8; 4];
        random_bytes(&mut dek).map_err(|e| corrupt_s3_err(e.to_string()))?;
        random_bytes(&mut nonce_prefix).map_err(|e| corrupt_s3_err(e.to_string()))?;
        let k_enc = derive_stream_content_key(&dek, &att_id);

        let (kek_id, wrap_nonce, wrapped_dek) = {
            let guard = self.kek.read().await;
            guard
                .wrap_dek(&att_id, repo, &dek)
                .map_err(|e| corrupt_s3_err(e.to_string()))?
        };
        let now_ns = current_unix_ns();
        let expires_ns = now_ns.saturating_add(DIRECT_LEASE_TTL_NS);
        {
            let mut guard = self.pending_direct.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, v| now_ns < v.expires_ns);
            guard.insert(
                att_id,
                PendingDirectUpload {
                    principal_token_hash: token_domain(token),
                    repo: repo.to_owned(),
                    s3_key: s3_key.to_owned(),
                    kek_id,
                    aad_kek_id: kek_id,
                    wrap_nonce,
                    wrapped_dek,
                    nonce_prefix,
                    chunk_size: STREAM_CHUNK_SIZE as u32,
                    plaintext_len,
                    expires_ns,
                },
            );
        }

        let put_url = presign_s3_url_at(
            "PUT",
            &self.endpoint,
            self.cfg.bucket.trim(),
            s3_key,
            self.cfg.region.trim(),
            self.cfg.force_path_style,
            &self.creds,
            self.cfg.presign_ttl_secs,
            current_unix_secs(),
        );
        Ok(json!({
            "attachment_id": att_id_str,
            "s3_key": s3_key,
            "put_url": put_url,
            "presigned_expires_secs": self.cfg.presign_ttl_secs,
            "k_enc_b64": URL_SAFE_NO_PAD.encode(k_enc),
            "nonce_prefix_b64": URL_SAFE_NO_PAD.encode(nonce_prefix),
            "aad_kek_id": kek_id,
            "repo_hash_b64": URL_SAFE_NO_PAD.encode(repo_domain_hash(repo)),
            "chunk_size": STREAM_CHUNK_SIZE,
            "plaintext_len": plaintext_len,
        }))
    }

    /// Finalize `direct_encrypted` upload by verifying S3 `HeadObject` ciphertext byte length and
    /// assembling `S3EncMeta` CBOR for `attachment_s3_complete`.
    pub async fn verify_and_build_direct_complete_meta(
        &self,
        token: &str,
        repo: &str,
        att_id_str: &str,
        plaintext_blake3_opt: Option<[u8; 32]>,
    ) -> Result<(Vec<u8>, u64), ApiHttpError> {
        let att_id = parse_att_id_16(att_id_str)?;
        let now_ns = current_unix_ns();
        let entry = {
            let mut guard = self.pending_direct.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, v| now_ns < v.expires_ns);
            let Some(existing) = guard.get(&att_id) else {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::LeaseRejected,
                    "Direct S3 upload session not found or expired.",
                ));
            };
            if existing.repo != repo || existing.principal_token_hash != token_domain(token) {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::LeaseRejected,
                    "Direct S3 upload session belongs to another principal or repository.",
                ));
            }
            guard.remove(&att_id).expect("checked present")
        };

        let expected_ct_len =
            expected_ciphertext_len(entry.plaintext_len, entry.chunk_size as usize)
                .map_err(|e| corrupt_s3_err(e.to_string()))?;
        let actual_len = self.head_object(&entry.s3_key).await?.ok_or_else(|| {
            ApiHttpError::from_wire(
                WireErrorCode::MissingObject,
                "Uploaded S3 ciphertext object not found via HeadObject.",
            )
        })?;
        if actual_len != expected_ct_len {
            return Err(corrupt_s3_err(format!(
                "S3 HeadObject ciphertext length {actual_len}B does not match expected {expected_ct_len}B."
            )));
        }

        let meta = S3EncMeta {
            kek_id: entry.kek_id,
            wrap_nonce: entry.wrap_nonce,
            wrapped_dek: entry.wrapped_dek,
            nonce_prefix: entry.nonce_prefix,
            chunk_size: entry.chunk_size,
            plaintext_len: entry.plaintext_len,
            plaintext_blake3: plaintext_blake3_opt.unwrap_or([0u8; 32]),
            cipher: STREAM_CIPHER_NAME.to_owned(),
            aad_kek_id: entry.aad_kek_id,
        };
        let encoded = meta.encode().map_err(|e| corrupt_s3_err(e.to_string()))?;
        Ok((encoded, entry.plaintext_len))
    }

    /// Build a short-lived direct download descriptor (`?mode=direct` in `direct_encrypted` mode).
    pub async fn build_direct_download_descriptor(
        &self,
        repo: &str,
        att_id_str: &str,
        s3_key: &str,
        filename: &str,
        content_type: &str,
        meta_b64: &str,
    ) -> Result<Value, ApiHttpError> {
        if self.delivery_mode() != "direct_encrypted" {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                "Direct download requires delivery_mode = \"direct_encrypted\".",
                false,
                "use_proxy_download",
            ));
        }
        let att_id = parse_att_id_16(att_id_str)?;
        let meta_raw = B64_STD
            .decode(meta_b64.as_bytes())
            .map_err(|_| corrupt_s3_err("Invalid s3_enc_meta base64."))?;
        let meta = S3EncMeta::decode(&meta_raw)
            .map_err(|e| corrupt_s3_err(format!("Corrupt S3EncMeta: {e}")))?;
        let dek = {
            let guard = self.kek.read().await;
            guard
                .unwrap_dek(
                    meta.kek_id,
                    &att_id,
                    repo,
                    &meta.wrap_nonce,
                    &meta.wrapped_dek,
                )
                .map_err(|e| corrupt_s3_err(format!("Failed unwrapping S3 DEK: {e}")))?
        };
        let k_enc = derive_stream_content_key(&dek, &att_id);
        let url = presign_s3_url_at(
            "GET",
            &self.endpoint,
            self.cfg.bucket.trim(),
            s3_key,
            self.cfg.region.trim(),
            self.cfg.force_path_style,
            &self.creds,
            self.cfg.presign_ttl_secs,
            current_unix_secs(),
        );
        Ok(json!({
            "attachment_id": att_id_str,
            "mode": "direct_encrypted",
            "url": url,
            "presigned_expires_secs": self.cfg.presign_ttl_secs,
            "k_enc_b64": URL_SAFE_NO_PAD.encode(k_enc),
            "nonce_prefix_b64": URL_SAFE_NO_PAD.encode(meta.nonce_prefix),
            "aad_kek_id": meta.aad_kek_id,
            "chunk_size": meta.chunk_size,
            "plaintext_len": meta.plaintext_len,
            "repo_hash_b64": URL_SAFE_NO_PAD.encode(repo_domain_hash(repo)),
            "filename": filename,
            "content_type": content_type,
        }))
    }

    /// Open S3 GET stream, verify & decrypt first chunk before emitting response headers, and
    /// stream remaining chunks in O(64 KiB) RAM with immediate `ActiveStreamRegistry` abort support.
    pub async fn stream_decrypted_proxy(
        &self,
        repo: &str,
        att_id_str: &str,
        s3_key: &str,
        meta_b64: &str,
    ) -> Result<(Bytes, u64, Option<mpsc::Receiver<Result<BodyFrame<Bytes>, Infallible>>>), ApiHttpError>
    {
        let att_id = parse_att_id_16(att_id_str)?;
        let meta_raw = B64_STD
            .decode(meta_b64.as_bytes())
            .map_err(|_| corrupt_s3_err("Invalid s3_enc_meta base64."))?;
        let meta = S3EncMeta::decode(&meta_raw)
            .map_err(|e| corrupt_s3_err(format!("Corrupt S3EncMeta: {e}")))?;
        let dek = {
            let guard = self.kek.read().await;
            guard
                .unwrap_dek(
                    meta.kek_id,
                    &att_id,
                    repo,
                    &meta.wrap_nonce,
                    &meta.wrapped_dek,
                )
                .map_err(|e| corrupt_s3_err(format!("Failed unwrapping S3 DEK: {e}")))?
        };
        let k_enc = derive_stream_content_key(&dek, &att_id);
        let chunk_size = meta.chunk_size as usize;
        let expected_ct_len = expected_ciphertext_len(meta.plaintext_len, chunk_size)
            .map_err(|e| corrupt_s3_err(e.to_string()))?;

        let (guard, mut cancel_rx) = self.active_streams.register(att_id_str);
        if *cancel_rx.borrow() {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::Purged,
                "Attachment has been purged.",
            ));
        }

        let resp = self
            .send_s3_request(
                Method::GET,
                s3_key,
                Full::new(Bytes::new()).boxed(),
                Some(0),
                Some(EMPTY_PAYLOAD_SHA256_HEX),
            )
            .await?;
        let st = resp.status();
        if st == StatusCode::NOT_FOUND {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::MissingObject,
                "S3 attachment ciphertext object is missing.",
            ));
        }
        if !st.is_success() {
            return Err(ApiHttpError::edge(
                StatusCode::BAD_GATEWAY,
                "brain_unreachable",
                format!("S3 GET failed with HTTP {}", st.as_u16()),
                true,
                "retry",
            ));
        }
        if let Some(cl) = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && cl != expected_ct_len
        {
            return Err(corrupt_s3_err(format!(
                "S3 ciphertext Content-Length {cl}B mismatches expected {expected_ct_len}B."
            )));
        }

        let mut incoming = resp.into_body();
        let total_chunks = if meta.plaintext_len == 0 {
            1u64
        } else {
            meta.plaintext_len.div_ceil(chunk_size as u64)
        };
        let mut buf = Vec::<u8>::with_capacity(chunk_size + GCM_TAG_LEN);
        let mut stream_eof = false;

        // Read enough bytes for chunk 0 before sending HTTP headers so chunk 0 AEAD errors
        // surface synchronously as clean HTTP 4xx/5xx error envelopes.
        let chunk0_plain_len = (meta.plaintext_len as usize).min(chunk_size);
        let chunk0_ct_len = chunk0_plain_len + GCM_TAG_LEN;
        while buf.len() < chunk0_ct_len && !stream_eof {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        return Err(ApiHttpError::from_wire(WireErrorCode::Purged, "Attachment purged during transfer."));
                    }
                }
                next_frame = incoming.frame() => {
                    match next_frame {
                        Some(Ok(frame)) => {
                            if let Some(data) = frame.data_ref() {
                                buf.extend_from_slice(data);
                            }
                        }
                        Some(Err(e)) => {
                            return Err(ApiHttpError::edge(
                                StatusCode::BAD_GATEWAY,
                                "brain_unreachable",
                                format!("S3 stream read error: {e}"),
                                true,
                                "retry",
                            ));
                        }
                        None => stream_eof = true,
                    }
                }
            }
        }
        if buf.len() < chunk0_ct_len || (total_chunks == 1 && (buf.len() > chunk0_ct_len || (!stream_eof && !drain_eof(&mut incoming).await?))) {
            return Err(corrupt_s3_err("S3 encrypted stream truncated or length mismatched at chunk 0."));
        }

        let c0_ct: Vec<u8> = buf.drain(..chunk0_ct_len).collect();
        let c0_final = total_chunks == 1;
        let c0_plain = decrypt_stream_chunk(
            &k_enc,
            &meta.nonce_prefix,
            meta.aad_kek_id,
            &att_id,
            repo,
            0,
            c0_final,
            meta.plaintext_len,
            &c0_ct,
        )
        .map_err(|e| corrupt_s3_err(format!("S3 chunk 0 authentication failed: {e}")))?;
        if c0_plain.len() != chunk0_plain_len {
            return Err(corrupt_s3_err("S3 chunk 0 plaintext length mismatch."));
        }

        let mut blake_hasher = blake3::Hasher::new();
        blake_hasher.update(&c0_plain);
        if c0_final {
            if meta.plaintext_blake3 != [0u8; 32]
                && blake_hasher.finalize().as_bytes() != &meta.plaintext_blake3
            {
                return Err(corrupt_s3_err("S3 decrypted plaintext BLAKE3 digest mismatch."));
            }
            return Ok((Bytes::from(c0_plain), meta.plaintext_len, None));
        }

        let first_bytes = Bytes::from(c0_plain);
        let total_plain_len = meta.plaintext_len;
        let repo_own = repo.to_owned();
        let expected_hash = meta.plaintext_blake3;
        let nonce_prefix = meta.nonce_prefix;
        let aad_kek_id = meta.aad_kek_id;
        let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, Infallible>>(2);
        let _ = tx.send(Ok(BodyFrame::data(first_bytes.clone()))).await;

        tokio::spawn(async move {
            let _guard = guard;
            let mut chunk_idx = 1u64;
            let mut emitted = chunk0_plain_len as u64;
            while chunk_idx < total_chunks {
                if *cancel_rx.borrow() {
                    break;
                }
                let is_final = chunk_idx + 1 == total_chunks;
                let remaining_plain = total_plain_len.saturating_sub(emitted);
                let expect_plain_len = (remaining_plain as usize).min(chunk_size);
                let expect_ct_len = expect_plain_len + GCM_TAG_LEN;

                while buf.len() < expect_ct_len && !stream_eof {
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                return;
                            }
                        }
                        next_frame = incoming.frame() => {
                            match next_frame {
                                Some(Ok(frame)) => {
                                    if let Some(data) = frame.data_ref() {
                                        buf.extend_from_slice(data);
                                    }
                                }
                                Some(Err(_)) => return,
                                None => stream_eof = true,
                            }
                        }
                    }
                }
                if buf.len() < expect_ct_len {
                    return; // Truncated stream aborts before reaching Content-Length.
                }
                if is_final && buf.len() > expect_ct_len {
                    return; // Trailing garbage rejected.
                }
                let ct: Vec<u8> = buf.drain(..expect_ct_len).collect();
                let Ok(plain) = decrypt_stream_chunk(
                    &k_enc,
                    &nonce_prefix,
                    aad_kek_id,
                    &att_id,
                    &repo_own,
                    chunk_idx,
                    is_final,
                    total_plain_len,
                    &ct,
                ) else {
                    return;
                };
                if plain.len() != expect_plain_len {
                    return;
                }
                blake_hasher.update(&plain);
                emitted = emitted.saturating_add(plain.len() as u64);
                if is_final {
                    if !stream_eof && !drain_eof(&mut incoming).await.unwrap_or(false) {
                        return;
                    }
                    if emitted != total_plain_len {
                        return;
                    }
                    if expected_hash != [0u8; 32]
                        && blake_hasher.finalize().as_bytes() != &expected_hash
                    {
                        return;
                    }
                }
                if *cancel_rx.borrow() {
                    return;
                }
                if tx.send(Ok(BodyFrame::data(Bytes::from(plain)))).await.is_err() {
                    return;
                }
                chunk_idx += 1;
            }
        });

        Ok((first_bytes, total_plain_len, Some(rx)))
    }

    /// Purge S3 outbox worker: lists `[0x04]` pending S3 delete entries, runs S3 `DeleteObject`,
    /// cancels any active streams, and acknowledges deleted entries.
    pub async fn drain_purge_outbox(
        &self,
        upstream: &dyn UpstreamGateway,
        channel: AuthChannel,
        token: &str,
    ) -> Result<usize, ApiHttpError> {
        let list_res = upstream
            .call_control(
                "attachment_s3_purge_outbox_list",
                Some(channel),
                Some(token),
                json!({}),
            )
            .await?;
        let Some(items) = list_res.get("items").and_then(Value::as_array) else {
            return Ok(0);
        };
        let mut acked = 0usize;
        for item in items {
            let Some(repo) = item.get("repo").and_then(Value::as_str) else {
                continue;
            };
            let Some(att_id) = item.get("attachment_id").and_then(Value::as_str) else {
                continue;
            };
            let Some(s3_key) = item.get("s3_key").and_then(Value::as_str) else {
                continue;
            };
            self.active_streams.cancel(att_id);
            if self.delete_object(s3_key).await.is_ok() {
                let _ = upstream
                    .call_control(
                        "attachment_s3_purge_outbox_ack",
                        Some(channel),
                        Some(token),
                        json!({"repo": repo, "attachment_id": att_id}),
                    )
                    .await?;
                acked += 1;
            }
        }
        Ok(acked)
    }

    /// Orphan reaper: calls `attachment_s3_reap_orphans` and deletes swept S3 objects via outbox.
    pub async fn reap_orphans(
        &self,
        upstream: &dyn UpstreamGateway,
        channel: AuthChannel,
        token: &str,
        min_expired_age_secs: Option<u64>,
    ) -> Result<usize, ApiHttpError> {
        let mut args = json!({});
        if let Some(secs) = min_expired_age_secs {
            args["min_expired_age_secs"] = json!(secs);
        }
        let reap_res = upstream
            .call_control("attachment_s3_reap_orphans", Some(channel), Some(token), args)
            .await?;
        let reaped_len = reap_res
            .get("reaped")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let _ = self.drain_purge_outbox(upstream, channel, token).await?;
        Ok(reaped_len)
    }
}

async fn drain_eof(incoming: &mut Incoming) -> Result<bool, ApiHttpError> {
    while let Some(next) = incoming.frame().await {
        match next {
            Ok(f) => {
                if f.data_ref().is_some_and(|d| !d.is_empty()) {
                    return Ok(false);
                }
            }
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

async fn read_s3_error_snippet(mut body: Incoming) -> String {
    let mut out = Vec::new();
    while let Some(Ok(frame)) = body.frame().await {
        if let Some(data) = frame.data_ref() {
            let take = data.len().min(MAX_S3_ERROR_BODY_BYTES - out.len());
            out.extend_from_slice(&data[..take]);
            if out.len() >= MAX_S3_ERROR_BODY_BYTES {
                break;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[allow(deprecated)]
fn build_s3_tls_connector() -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("WOT_S3_CA_CERT")
        && !p.trim().is_empty()
    {
        candidates.push(p);
    }
    if let Ok(p) = std::env::var("SSL_CERT_FILE")
        && !p.trim().is_empty()
    {
        candidates.push(p);
    }
    for sys_path in [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/certs/ca-bundle.crt",
    ] {
        candidates.push(sys_path.to_owned());
    }
    for cand in candidates {
        if Path::new(&cand).exists()
            && let Ok(certs) = load_pem_certs(&cand)
        {
            for cert in certs {
                let _ = roots.add(cert);
            }
        }
    }
    if roots.is_empty() {
        return Err(
            "no trusted TLS root CA certificates found (set SSL_CERT_FILE or WOT_S3_CA_CERT)"
                .to_owned(),
        );
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 client config failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn corrupt_s3_err(msg: impl Into<String>) -> ApiHttpError {
    ApiHttpError::edge(
        StatusCode::BAD_GATEWAY,
        "corrupt_data",
        msg.into(),
        false,
        "verify_s3_object",
    )
}

/// Convert `tokio::sync::mpsc::Receiver` into a boxed hyper HTTP body.
pub fn rx_to_box_body(rx: mpsc::Receiver<Result<BodyFrame<Bytes>, Infallible>>) -> HttpBoxBody {
    StreamBody::new(ReceiverStream::new(rx)).boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use wot_model::kek::KekError;
    use wot_model::kek::{decrypt_stream_chunk, encrypt_stream_chunk};

    #[test]
    fn sigv4_signed_request_and_presigned_url_match_canonical_format() {
        let ep = ParsedS3Endpoint::parse("https://s3.amazonaws.com", false).unwrap();
        let creds = S3Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        };
        let (host, uri) = build_s3_object_target(&ep, "examplebucket", "test.txt", false);
        assert_eq!(host, "examplebucket.s3.amazonaws.com");
        assert_eq!(uri, "/test.txt");

        // Official AWS SigV4 example GET Object at 2013-05-24T00:00:00Z = 1369353600.
        let signed = sign_s3_request_at(
            "GET",
            &host,
            &uri,
            "",
            "us-east-1",
            &creds,
            None,
            1_369_353_600,
        );
        assert_eq!(signed.amz_date, "20130524T000000Z");
        assert_eq!(signed.content_sha256, EMPTY_PAYLOAD_SHA256_HEX);
        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));

        let url = presign_s3_url_at(
            "GET",
            &ep,
            "examplebucket",
            "test.txt",
            "us-east-1",
            false,
            &creds,
            86400,
            1_369_353_600,
        );
        // Official AWS SigV4 GET query presigned URL reference vector:
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    #[test]
    fn stream_aead_and_kek_rotation_reject_tamper_reorder_truncation_and_cross_repo_replay() {
        let dir = tempfile::tempdir().unwrap();
        let kek_path = dir.path().join("media.kek");
        let mut kek = SealedKekFile::init_new(&kek_path, false).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&kek_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            std::fs::set_permissions(&kek_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                SealedKekFile::load_checked(&kek_path),
                Err(KekError::InsecurePermissions { .. })
            ));
            std::fs::set_permissions(&kek_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let att_id = [0x19u8; 16];
        let mut dek = [0u8; 32];
        let mut nonce_prefix = [0u8; 4];
        random_bytes(&mut dek).unwrap();
        random_bytes(&mut nonce_prefix).unwrap();

        let (kek_id, wrap_nonce, wrapped_dek) = kek.wrap_dek(&att_id, "app", &dek).unwrap();
        let meta = S3EncMeta {
            kek_id,
            wrap_nonce,
            wrapped_dek,
            nonce_prefix,
            chunk_size: STREAM_CHUNK_SIZE as u32,
            plaintext_len: 100,
            plaintext_blake3: [7u8; 32],
            cipher: STREAM_CIPHER_NAME.to_owned(),
            aad_kek_id: kek_id,
        };
        let meta_bytes = meta.encode().unwrap();

        let k_enc = derive_stream_content_key(&dek, &att_id);
        let c0 = encrypt_stream_chunk(
            &k_enc,
            &nonce_prefix,
            meta.aad_kek_id,
            &att_id,
            "app",
            0,
            false,
            100,
            &[b'a'; 64],
        )
        .unwrap();
        let c1 = encrypt_stream_chunk(
            &k_enc,
            &nonce_prefix,
            meta.aad_kek_id,
            &att_id,
            "app",
            1,
            true,
            100,
            &[b'b'; 36],
        )
        .unwrap();

        // Rotate + rewrap KEK[1] -> KEK[2], keeping `aad_kek_id = 1` so S3 ciphertext stays valid.
        let new_kek_id = kek.rotate().unwrap();
        assert_eq!(new_kek_id, 2);
        kek.save_atomic(&kek_path).unwrap();
        let reloaded = SealedKekFile::load_checked(&kek_path).unwrap();
        let (rewrapped, _) = reloaded.rewrap_meta("app", &att_id, &meta_bytes).unwrap();
        assert_eq!(rewrapped.kek_id, 2);
        assert_eq!(rewrapped.aad_kek_id, 1);

        let unwrapped_dek = reloaded
            .unwrap_dek(
                rewrapped.kek_id,
                &att_id,
                "app",
                &rewrapped.wrap_nonce,
                &rewrapped.wrapped_dek,
            )
            .unwrap();
        let derived_after = derive_stream_content_key(&unwrapped_dek, &att_id);
        assert_eq!(derived_after, k_enc);

        // Happy path decryption under rotated KEK:
        let p0 = decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &att_id,
            "app",
            0,
            false,
            100,
            &c0,
        )
        .unwrap();
        let p1 = decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &att_id,
            "app",
            1,
            true,
            100,
            &c1,
        )
        .unwrap();
        assert_eq!(p0.len(), 64);
        assert_eq!(p1.len(), 36);

        // Bitflip tamper rejected BEFORE returning plaintext:
        let mut tampered = c0.clone();
        tampered[0] ^= 0x01;
        assert!(decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &att_id,
            "app",
            0,
            false,
            100,
            &tampered
        )
        .is_err());

        // Chunk reorder rejected:
        assert!(decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &att_id,
            "app",
            0,
            false,
            100,
            &c1
        )
        .is_err());

        // Truncation (`final_flag = true` on chunk 0 or wrong `total_plaintext_len`) rejected:
        assert!(decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &att_id,
            "app",
            0,
            true,
            100,
            &c0
        )
        .is_err());

        // Cross-repo / cross-object replay rejected:
        assert!(decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &att_id,
            "other-repo",
            0,
            false,
            100,
            &c0
        )
        .is_err());
        let mut other_att = att_id;
        other_att[0] ^= 0xff;
        assert!(decrypt_stream_chunk(
            &derived_after,
            &nonce_prefix,
            rewrapped.aad_kek_id,
            &other_att,
            "app",
            0,
            false,
            100,
            &c0
        )
        .is_err());
    }

    #[test]
    fn ssrf_ip_scheme_and_endpoint_checks_enforce_strict_isolation() {
        assert!(ParsedS3Endpoint::parse("http://s3.amazonaws.com", false).is_err());
        assert!(ParsedS3Endpoint::parse("https://user@s3.amazonaws.com", false).is_err());
        assert!(ParsedS3Endpoint::parse("https://s3.amazonaws.com/bucket", false).is_err());
        assert!(ParsedS3Endpoint::parse("http://127.0.0.1:9000", true).is_ok());

        for ip_str in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_forbidden_s3_ip(ip), "expected forbidden IP: {ip_str}");
        }
        let public_v4: IpAddr = "52.216.10.20".parse().unwrap();
        assert!(!is_forbidden_s3_ip(public_v4));
    }
}
