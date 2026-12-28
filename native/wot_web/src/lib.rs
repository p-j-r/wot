//! Optional standalone HTTP/2 + TLS 1.3 + SSE gateway for Project Wot.
//!
//! Strictly decoupled from `wot-cli`, `wot-engine`, and `wotd` (zero HTTP/S3/Node
//! dependencies leaked into user client or headless consensus server binaries).

pub mod config;
pub mod etag;
pub mod rate_limit;
pub mod routes;
pub mod s3_media;
pub mod security;
pub mod sse;
pub mod static_assets;
pub mod upstream;
pub mod webauthn;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub use config::{
    ConfigError, TlsMode, ValidatedWebConfig, WebConfig, WebFileConfig, validate_upstream_settings,
};
pub use etag::{
    BlobAuthzState, EpochTombWatchCache, EtagDecision, evaluate_conditional_blob,
    format_composite_etag,
};
pub use rate_limit::{RateLimiter, SseLease};
pub use routes::{WebGatewayState, dispatch_http_request};
pub use s3_media::{S3Credentials, S3MediaService};
pub use security::{
    ApiHttpError, AuthChannel, ExtractedAuth, SessionLifecycleTracker,
    apply_sandbox_blob_headers_with_origin, apply_ui_csp_headers_with_sandbox, compute_csrf_token,
    extract_auth, format_session_cookie, hmac_sha256, resolve_client_ip,
    sniff_mime_and_disposition, verify_csrf_token,
};
pub use static_assets::{
    ManifestAssetEntry, STATIC_MANIFEST_FILE, SignedAssetManifest, StaticAssetError,
    StaticAssetStore, canonical_manifest_payload,
};
pub use upstream::{
    BlobStreamChunk, LiveUpstreamClient, StatBlobInfo, UpstreamEventsPage, UpstreamGateway,
    load_pem_certs, load_pem_key,
};
pub use webauthn::{WebAuthnAuditEvent, WebAuthnManager};

/// Sliding 60-second HTTP/2 RST_STREAM budget tracker mitigating Rapid-Reset attacks.
#[derive(Debug, Clone)]
pub struct ResetStreamTracker {
    max_per_min: u32,
    timestamps: Arc<Mutex<VecDeque<Instant>>>,
}

impl ResetStreamTracker {
    #[must_use]
    pub fn new(max_per_min: u32) -> Self {
        Self {
            max_per_min: max_per_min.max(1),
            timestamps: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Record a stream reset/cancel event; returns `false` when the connection exceeds
    /// `http2_max_reset_streams_per_min` and must be closed immediately.
    #[must_use]
    pub fn record_reset(&self) -> bool {
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let mut q = self.timestamps.lock().expect("reset tracker mutex poisoned");
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
        q.len() <= self.max_per_min as usize
    }
}

/// Build strict TLS 1.3 `ServerConfig` (`max_early_data_size = 0`, ALPN `h2`, `http/1.1`).
#[allow(deprecated)]
pub fn build_tls_server_config(cert_path: &str, key_path: &str) -> Result<ServerConfig, String> {
    let certs = load_pem_certs(cert_path)?;
    let key = load_pem_key(key_path)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.max_early_data_size = 0; // Explicitly disable TLS 1.3 0-RTT early data.
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Bind TCP listener and run HTTP/2 + HTTP/1.1 server until shutdown or fatal accept error.
pub async fn serve_gateway(
    state: Arc<WebGatewayState>,
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
) -> std::io::Result<()> {
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let st = Arc::clone(&state);
        let acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let max_streams = st.cfg.raw.max_concurrent_streams_per_conn;
            let max_resets = st.cfg.raw.http2_max_reset_streams_per_min;
            match acceptor {
                Some(tls) => match tls.accept(tcp).await {
                    Ok(tls_stream) => {
                        serve_connection(tls_stream, peer_addr, st, max_streams, max_resets).await;
                    }
                    Err(e) => {
                        tracing::warn!("wot-web TLS accept error from {peer_addr}: {e}");
                    }
                },
                None => {
                    serve_connection(tcp, peer_addr, st, max_streams, max_resets).await;
                }
            }
        });
    }
}

struct InFlightStreamResetGuard {
    completed: bool,
    tracker: ResetStreamTracker,
    abort_conn: Arc<tokio::sync::Notify>,
}

impl Drop for InFlightStreamResetGuard {
    fn drop(&mut self) {
        if !self.completed && !self.tracker.record_reset() {
            self.abort_conn.notify_one();
        }
    }
}

async fn serve_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    state: Arc<WebGatewayState>,
    max_concurrent_streams: u32,
    max_resets_per_min: u32,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
    builder
        .http2()
        .max_concurrent_streams(max_concurrent_streams)
        .max_pending_accept_reset_streams(Some(max_resets_per_min as usize));

    let reset_tracker = ResetStreamTracker::new(max_resets_per_min);
    let abort_conn = Arc::new(tokio::sync::Notify::new());
    let abort_svc = Arc::clone(&abort_conn);

    let svc = service_fn(move |req| {
        let st = Arc::clone(&state);
        let tracker = reset_tracker.clone();
        let abort = Arc::clone(&abort_svc);
        async move {
            let mut guard = InFlightStreamResetGuard {
                completed: false,
                tracker,
                abort_conn: abort,
            };
            let res = dispatch_http_request(req, peer_addr, st).await;
            guard.completed = true;
            res
        }
    });

    tokio::select! {
        res = builder.serve_connection(io, svc) => {
            if let Err(err) = res {
                tracing::debug!("wot-web connection {peer_addr} ended: {err}");
            }
        }
        () = abort_conn.notified() => {
            tracing::warn!(
                "wot-web terminating connection {peer_addr}: exceeded HTTP/2 stream reset limit ({max_resets_per_min}/min)"
            );
        }
    }
}
