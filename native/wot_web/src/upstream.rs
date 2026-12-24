//! Upstream clients to `wotd` (Unix/NamedPipe or SPKI-pinned TLS 1.3) and
//! `wot-engine --read-sock` (bounded-chunk streaming reads).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use http::StatusCode;
use interprocess::local_socket::prelude::*;
#[cfg(unix)]
use interprocess::local_socket::{GenericFilePath, ToFsName};
#[cfg(windows)]
use interprocess::local_socket::{GenericNamespaced, ToNsName};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, PeerIncompatible, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;
use wot_proto::{
    AtSelector, BatchReadItem, Frame, FrameError, FrameLimits, ObjectId, WireErrorCode, WireOp,
    WireReply, WireRequest, try_decode_frame,
};
use x509_parser::prelude::FromDer;

use crate::config::WebUpstreamConfig;
use crate::security::{ApiHttpError, AuthChannel};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const OID_ED25519: &str = "1.3.101.112";
const MAX_STREAM_BLOB_CHUNK: u64 = 1024 * 1024;

/// Blob metadata & live ACL/purge state returned prior to streaming content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatBlobInfo {
    pub id: ObjectId,
    pub size: u64,
    pub acl_allowed: bool,
    pub acl_epoch: u64,
    pub purged: bool,
    pub purge_epoch: u64,
    pub filename: String,
}

/// One bounded chunk emitted from `--read-sock` `StreamBlob`.
#[derive(Debug, Clone)]
pub struct BlobStreamChunk {
    pub data: Bytes,
    pub total_len: u64,
    pub eof: bool,
}

/// Single ACL-filtered event yielded by `wot_events:events_since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamEventsPage {
    pub events: Vec<Value>,
    pub head_seq: u64,
    pub resync_required: bool,
}

/// Abstraction over `wotd` + `wot-engine --read-sock` enabling live production IPC/TLS
/// and deterministic in-process adversarial tests.
pub trait UpstreamGateway: Send + Sync + 'static {
    fn call_control<'a>(
        &'a self,
        op: &'a str,
        channel: Option<AuthChannel>,
        token: Option<&'a str>,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>>;

    fn call_control_with_payload<'a>(
        &'a self,
        op: &'a str,
        channel: Option<AuthChannel>,
        token: Option<&'a str>,
        args: Value,
        payload: Vec<u8>,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        let _ = payload;
        self.call_control(op, channel, token, args)
    }

    fn call_read_batch<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        items: Vec<BatchReadItem>,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>>;

    fn stat_blob<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        repo: &'a str,
        path: &'a str,
        at: &'a AtSelector,
    ) -> BoxFuture<'a, Result<StatBlobInfo, ApiHttpError>>;

    fn stream_blob_chunk<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        repo: &'a str,
        id: ObjectId,
        offset: u64,
        len: u64,
    ) -> BoxFuture<'a, Result<BlobStreamChunk, ApiHttpError>>;

    fn events_since<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        repo: Option<&'a str>,
        after_seq: u64,
        limit: usize,
    ) -> BoxFuture<'a, Result<UpstreamEventsPage, ApiHttpError>>;

    fn verify_session_active<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
    ) -> BoxFuture<'a, Result<(), ApiHttpError>>;
}

/// Live production upstream connector talking to `wotd` (UDS/NamedPipe or TLS 1.3 pinned SPKI)
/// and `wot-engine --read-sock` (interprocess local socket).
#[derive(Debug, Clone)]
pub struct LiveUpstreamClient {
    wotd: WotdTransport,
    read_sock: Option<String>,
    limits: FrameLimits,
}

#[derive(Debug, Clone)]
enum WotdTransport {
    LocalSocket(String),
    Tls {
        addr: String,
        tls_config: Arc<ClientConfig>,
    },
}

impl LiveUpstreamClient {
    /// Construct from validated `[web.upstream]` configuration.
    pub fn from_config(cfg: &WebUpstreamConfig) -> Result<Self, String> {
        let wotd = if let Some(sock) = cfg
            .wotd_unix_socket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            WotdTransport::LocalSocket(sock.to_owned())
        } else if let Some(addr) = cfg
            .wotd_tls_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let pk = parse_ed25519_pubkey(&cfg.brain_ed25519_pubkey)?;
            let tls_config = Arc::new(build_pinned_client_config(
                pk,
                cfg.mtls_client_cert_path.as_deref(),
                cfg.mtls_client_key_path.as_deref(),
            )?);
            WotdTransport::Tls {
                addr: addr.to_owned(),
                tls_config,
            }
        } else {
            return Err("either web.upstream.wotd_unix_socket or web.upstream.wotd_tls_addr is required".to_owned());
        };

        Ok(Self {
            wotd,
            read_sock: cfg
                .engine_read_sock
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            limits: FrameLimits::default(),
        })
    }

    async fn send_to_wotd(
        &self,
        header: Value,
    ) -> Result<(WireReply<Value>, Vec<u8>), ApiHttpError> {
        self.send_to_wotd_with_payload(header, Vec::new()).await
    }

    async fn send_to_wotd_with_payload(
        &self,
        header: Value,
        payload: Vec<u8>,
    ) -> Result<(WireReply<Value>, Vec<u8>), ApiHttpError> {
        let frame = Frame::from_header(&header, payload, self.limits).map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "frame_too_large",
                e.to_string(),
                false,
                "reduce_payload_or_stream",
            )
        })?;
        let encoded = frame.encode(self.limits).map_err(|e| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "frame_too_large",
                e.to_string(),
                false,
                "reduce_payload_or_stream",
            )
        })?;

        let raw_reply = match &self.wotd {
            WotdTransport::LocalSocket(path) => send_local_socket(path, &encoded, self.limits).await?,
            WotdTransport::Tls { addr, tls_config } => {
                send_tls_socket(addr, tls_config, &encoded, self.limits).await?
            }
        };
        let reply: WireReply<Value> = raw_reply.header_as().map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, format!("invalid reply JSON: {e}"))
        })?;
        reply.validate().map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, format!("invalid reply envelope: {e}"))
        })?;
        Ok((reply, raw_reply.raw_payload))
    }

    async fn send_to_read_plane(
        &self,
        op: WireOp,
        token: &str,
        channel: AuthChannel,
    ) -> Result<(WireReply<Value>, Vec<u8>), ApiHttpError> {
        let Some(sock_path) = self.read_sock.as_deref() else {
            let mut hdr = serde_json::to_value(WireRequest::new(
                Uuid::now_v7().to_string(),
                Some(token.to_owned()),
                op,
            ))
            .map_err(|e| {
                ApiHttpError::edge(StatusCode::INTERNAL_SERVER_ERROR, "path_invalid", e.to_string(), false, "fix_request")
            })?;
            if let Some(obj) = hdr.as_object_mut() {
                obj.insert("channel".to_owned(), json!(channel.as_wire_str()));
            }
            return self.send_to_wotd(hdr).await;
        };

        let req = WireRequest::new(Uuid::now_v7().to_string(), Some(token.to_owned()), op);
        let mut hdr = serde_json::to_value(&req).map_err(|e| {
            ApiHttpError::edge(StatusCode::INTERNAL_SERVER_ERROR, "path_invalid", e.to_string(), false, "fix_request")
        })?;
        if let Some(obj) = hdr.as_object_mut() {
            obj.insert("channel".to_owned(), json!(channel.as_wire_str()));
        }
        let frame = Frame::from_header(&hdr, Vec::new(), self.limits).map_err(|e| {
            ApiHttpError::edge(StatusCode::BAD_REQUEST, "frame_too_large", e.to_string(), false, "reduce_payload")
        })?;
        let encoded = frame.encode(self.limits).map_err(|e| {
            ApiHttpError::edge(StatusCode::BAD_REQUEST, "frame_too_large", e.to_string(), false, "reduce_payload")
        })?;
        let raw_reply = send_local_socket(sock_path, &encoded, self.limits).await?;
        let reply: WireReply<Value> = raw_reply.header_as().map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, format!("invalid read-sock reply: {e}"))
        })?;
        reply.validate().map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, format!("invalid read-sock envelope: {e}"))
        })?;
        Ok((reply, raw_reply.raw_payload))
    }
}

impl UpstreamGateway for LiveUpstreamClient {
    fn call_control<'a>(
        &'a self,
        op: &'a str,
        channel: Option<AuthChannel>,
        token: Option<&'a str>,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        self.call_control_with_payload(op, channel, token, args, Vec::new())
    }

    fn call_control_with_payload<'a>(
        &'a self,
        op: &'a str,
        channel: Option<AuthChannel>,
        token: Option<&'a str>,
        args: Value,
        payload: Vec<u8>,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        Box::pin(async move {
            let mut hdr = json!({
                "v": 1,
                "req_id": Uuid::now_v7().to_string(),
                "op": op,
                "args": args,
            });
            if let Some(obj) = hdr.as_object_mut() {
                if let Some(tok) = token {
                    obj.insert("token".to_owned(), json!(tok));
                }
                if let Some(ch) = channel {
                    obj.insert("channel".to_owned(), json!(ch.as_wire_str()));
                }
            }
            let (reply, _) = self.send_to_wotd_with_payload(hdr, payload).await?;
            unwrap_wire_reply(reply)
        })
    }

    fn call_read_batch<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        items: Vec<BatchReadItem>,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        Box::pin(async move {
            let op = WireOp::BatchRead { ops: items };
            let (reply, _) = self.send_to_read_plane(op, token, channel).await?;
            unwrap_wire_reply(reply)
        })
    }

    fn stat_blob<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        repo: &'a str,
        path: &'a str,
        at: &'a AtSelector,
    ) -> BoxFuture<'a, Result<StatBlobInfo, ApiHttpError>> {
        Box::pin(async move {
            let stat_val = self
                .call_control(
                    "stat",
                    Some(channel),
                    Some(token),
                    json!({
                        "repo": repo,
                        "path": path,
                        "at": at.to_string(),
                    }),
                )
                .await?;
            let id_str = stat_val
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ApiHttpError::from_wire(WireErrorCode::NotFound, "Object not found at path.")
                })?;
            let id: ObjectId = id_str.parse().map_err(|_| {
                ApiHttpError::from_wire(WireErrorCode::MissingObject, "Invalid blob digest from upstream.")
            })?;
            let size = stat_val.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let purged = stat_val.get("purged").and_then(|v| v.as_bool()).unwrap_or(false);
            let acl_epoch = stat_val.get("acl_epoch").and_then(|v| v.as_u64()).unwrap_or(0);
            let purge_epoch = stat_val.get("purge_epoch").and_then(|v| v.as_u64()).unwrap_or(0);
            let filename = path.rsplit('/').next().unwrap_or("blob.bin").to_owned();
            Ok(StatBlobInfo {
                id,
                size,
                acl_allowed: true,
                acl_epoch,
                purged,
                purge_epoch,
                filename,
            })
        })
    }

    fn stream_blob_chunk<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        repo: &'a str,
        id: ObjectId,
        offset: u64,
        len: u64,
    ) -> BoxFuture<'a, Result<BlobStreamChunk, ApiHttpError>> {
        Box::pin(async move {
            let capped_len = len.clamp(1, MAX_STREAM_BLOB_CHUNK);
            let op = WireOp::StreamBlob {
                repo: Some(repo.to_owned()),
                id,
                offset: Some(offset),
                len: Some(capped_len),
                attachment_id: None,
            };
            let (reply, payload) = self.send_to_read_plane(op, token, channel).await?;
            let data = unwrap_wire_reply(reply)?;
            let total_len = data.get("total_len").and_then(|v| v.as_u64()).unwrap_or(payload.len() as u64);
            let eof = data.get("eof").and_then(|v| v.as_bool()).unwrap_or(true);
            Ok(BlobStreamChunk {
                data: Bytes::from(payload),
                total_len,
                eof,
            })
        })
    }

    fn events_since<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
        repo: Option<&'a str>,
        after_seq: u64,
        limit: usize,
    ) -> BoxFuture<'a, Result<UpstreamEventsPage, ApiHttpError>> {
        Box::pin(async move {
            let mut args = json!({
                "after_seq": after_seq,
                "limit": limit,
            });
            if let Some(r) = repo
                && let Some(obj) = args.as_object_mut()
            {
                obj.insert("repo".to_owned(), json!(r));
            }
            let val = self
                .call_control("events_since", Some(channel), Some(token), args)
                .await?;
            let events = val
                .get("events")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let head_seq = val.get("head_seq").and_then(|v| v.as_u64()).unwrap_or(after_seq);
            let resync_required = val
                .get("resync_required")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Ok(UpstreamEventsPage {
                events,
                head_seq,
                resync_required,
            })
        })
    }

    fn verify_session_active<'a>(
        &'a self,
        channel: AuthChannel,
        token: &'a str,
    ) -> BoxFuture<'a, Result<(), ApiHttpError>> {
        Box::pin(async move {
            let _ = self
                .call_control("auth_me", Some(channel), Some(token), json!({}))
                .await?;
            Ok(())
        })
    }
}

fn unwrap_wire_reply(reply: WireReply<Value>) -> Result<Value, ApiHttpError> {
    if reply.ok {
        return Ok(reply.data.unwrap_or(Value::Null));
    }
    let err = reply.err.unwrap_or_else(|| {
        wot_proto::WireError::new(WireErrorCode::BrainUnreachable, "unknown upstream error")
    });
    Err(ApiHttpError::from_wire(err.code, err.msg))
}

/// Name to connect to: a socket file, or on Windows a named pipe, as `wot-engine --read-sock` creates.
#[cfg(unix)]
fn socket_name(path: &str) -> std::io::Result<interprocess::local_socket::Name<'_>> {
    path.to_fs_name::<GenericFilePath>()
}

#[cfg(windows)]
fn socket_name(path: &str) -> std::io::Result<interprocess::local_socket::Name<'_>> {
    path.strip_prefix(r"\\.\pipe\").unwrap_or(path).to_ns_name::<GenericNamespaced>()
}

async fn send_local_socket(
    path: &str,
    encoded_frame: &[u8],
    limits: FrameLimits,
) -> Result<Frame, ApiHttpError> {
    let sock = path.to_owned();
    let req_bytes = encoded_frame.to_vec();
    tokio::task::spawn_blocking(move || -> Result<Frame, ApiHttpError> {
        use std::io::{Read, Write};
        let name = socket_name(&sock)
            .map_err(|e| ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string()))?;
        let mut conn = interprocess::local_socket::Stream::connect(name).map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, format!("{sock}: {e}"))
        })?;
        conn.write_all(&req_bytes).map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string())
        })?;
        conn.flush().map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string())
        })?;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 16 * 1024];
        loop {
            match try_decode_frame(&buf, limits) {
                Ok(Some((frame, _))) => return Ok(frame),
                Ok(None) => {}
                Err(FrameError::FrameTooLarge { .. }) => {
                    return Err(ApiHttpError::from_wire(
                        WireErrorCode::FrameTooLarge,
                        "Upstream frame exceeded max limits.",
                    ));
                }
                Err(e) => {
                    return Err(ApiHttpError::from_wire(
                        WireErrorCode::BrainUnreachable,
                        e.to_string(),
                    ));
                }
            }
            let n = conn.read(&mut tmp).map_err(|e| {
                ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string())
            })?;
            if n == 0 {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    "Upstream closed local socket prematurely.",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|e| ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string()))?
}

async fn send_tls_socket(
    addr: &str,
    tls_config: &Arc<ClientConfig>,
    encoded_frame: &[u8],
    limits: FrameLimits,
) -> Result<Frame, ApiHttpError> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, format!("{addr}: {e}"))
    })?;
    let sni = ServerName::try_from("wot-brain".to_owned())
        .map_err(|e| ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string()))?;
    let connector = TlsConnector::from(Arc::clone(tls_config));
    let mut stream = connector.connect(sni, tcp).await.map_err(|e| {
        ApiHttpError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("TLS 1.3 handshake/pinning failed: {e}"),
        )
    })?;
    write_all_and_read_frame(&mut stream, encoded_frame, limits).await
}

async fn write_all_and_read_frame<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    encoded_frame: &[u8],
    limits: FrameLimits,
) -> Result<Frame, ApiHttpError> {
    stream.write_all(encoded_frame).await.map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string())
    })?;
    stream.flush().await.map_err(|e| {
        ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string())
    })?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    loop {
        match try_decode_frame(&buf, limits) {
            Ok(Some((frame, _))) => return Ok(frame),
            Ok(None) => {}
            Err(FrameError::FrameTooLarge { .. }) => {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::FrameTooLarge,
                    "Upstream frame exceeded max limits.",
                ));
            }
            Err(e) => {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    e.to_string(),
                ));
            }
        }
        let n = stream.read(&mut tmp).await.map_err(|e| {
            ApiHttpError::from_wire(WireErrorCode::BrainUnreachable, e.to_string())
        })?;
        if n == 0 {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::BrainUnreachable,
                "Upstream closed TLS stream prematurely.",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[derive(Debug)]
struct PinnedBrainCertVerifier {
    expected_pubkey: [u8; 32],
}

fn extract_ed25519_pubkey_from_cert(cert: &CertificateDer<'_>) -> Result<[u8; 32], TlsError> {
    let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let spki = parsed.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding));
    }
    let bytes: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    Ok(bytes)
}

impl ServerCertVerifier for PinnedBrainCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = extract_ed25519_pubkey_from_cert(end_entity)?;
        if actual != self.expected_pubkey {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadSignature));
        }
        let pk = extract_ed25519_pubkey_from_cert(cert)?;
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let sig_bytes: [u8; 64] = dss
            .signature()
            .try_into()
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
        let sig = Ed25519Signature::from_bytes(&sig_bytes);
        vk.verify(message, &sig)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn parse_ed25519_pubkey(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("web.upstream.brain_ed25519_pubkey is required for TLS upstream".to_owned());
    }
    let decoded = if trimmed.len() == 64 {
        hex::decode(trimmed).map_err(|e| format!("bad hex pubkey: {e}"))?
    } else {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|e| format!("bad base64 pubkey: {e}"))?
    };
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| "brain_ed25519_pubkey must be 32 bytes".to_owned())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 key: {e}"))?;
    Ok(arr)
}

#[allow(deprecated)]
fn build_pinned_client_config(
    brain_pubkey: [u8; 32],
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let base = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedBrainCertVerifier {
            expected_pubkey: brain_pubkey,
        }));

    let mut cfg = if let (Some(cp), Some(kp)) = (cert_path, key_path) {
        let certs = load_pem_certs(cp)?;
        let key = load_pem_key(kp)?;
        base.with_client_auth_cert(certs, key)
            .map_err(|e| format!("invalid mTLS client cert/key: {e}"))?
    } else {
        base.with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"wot-v1".to_vec()];
    Ok(cfg)
}

/// Load X.509 PEM certificate chain cleanly using `x509_parser`.
pub fn load_pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let mut out = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(&raw) {
        let pem = item.map_err(|e| format!("{path}: {e}"))?;
        if pem.label == "CERTIFICATE" {
            out.push(CertificateDer::from(pem.contents));
        }
    }
    if out.is_empty() {
        return Err(format!("{path}: no CERTIFICATE PEM blocks found"));
    }
    Ok(out)
}

/// Load PKCS#8 / SEC1 / PKCS#1 private key PEM cleanly using `x509_parser`.
pub fn load_pem_key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    for item in x509_parser::pem::Pem::iter_from_buffer(&raw) {
        let pem = item.map_err(|e| format!("{path}: {e}"))?;
        match pem.label.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(pem.contents.into())),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(pem.contents.into())),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(pem.contents.into())),
            _ => {}
        }
    }
    Err(format!("{path}: no private key PEM block found"))
}
