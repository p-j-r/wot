//! Workstation workspace operations (`open`, `start`, `switch`, `st`, `diff`, `graph`, `desc`,
//! `split`, `fold`, `move`, `drop`, `resolve`, `undo`, `redo`, `sync`, `submit`, `review`,
//! `handoff`), `--dry-run` previews, TLS 1.3 client (`tokio-rustls` pinned to
//! `brain_ed25519_pubkey`), and `RemoteBrain` trait + loopback test server
//! (§5.2, §5.3, §8.1–8.3, §17 Q11/Q12, §21.2, §22.2 item 3, §24.2).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, VerifyingKey};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, PeerIncompatible,
    ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::prelude::FromDer;

use wot_cache_mount::cache::PURGED_STUB;
use wot_cache_mount::cow::{
    AclMask, ClonePolicy, HostFs, MaterializeOptions, MountEntry, MountEntryKind, SymlinkMode,
    clone_file_with, materialize_tree,
};
use wot_cache_mount::plain::BaseEntry;
use wot_merge::{
    RenderedConflict, ResolveChoice, ViewerContext, compute_changed_entries, load_conflict,
    load_revision, load_tree, read_blob_bytes, render_conflict,
};
use wot_model::{
    ChangeId, ChangeStatus, EntryId, EntryKind, IntKeyMap, OpenChangeIndex, PrincipalKind,
    Provenance, RevisionObject, SessionContext, Timestamps, TreeObject, WotObject,
    check_windows_unsafe, detect_case_collisions, validate_repo_path, validate_symlink_target,
};
use wot_proto::{
    ConflictChoice as WireConflictChoice, Frame, FrameError, FrameLimits, ObjectId, WireError,
    WireErrorCode, WireOp, WireReply, WireRequest, WireVerdict, WsCmdAction, try_decode_frame,
};
use wot_revset::{EvalContext, eval_revset};
use wot_store::fjall_kv::{MainSeqEntry, change_meta_key, main_seq_key, ws_rec_key};
use wot_store::{KvPartition, StoreBackend, StoreError, shard_for_ref};
use wot_vcs::sync::{
    ImportedChangeResult, SyncChangeHeadRef, SyncPullResponse, SyncPushChange, SyncPushRequest,
    SyncPushResponse, bundle_import_changes, decode_pack_stream, encode_pack_stream, sync_pull,
    sync_push,
};
use wot_vcs::traits::{ChangeMeta, VcsConfig, change_ref_name, main_tip, read_change_meta, scan_change_metas, stage_change_meta};
use wot_vcs::{At, ChangedView, LogEntry, RefTxn, WotVcsEngine, principal_of};

use crate::bundle::{create_bundle_from_revset, import_bundle_file};
use crate::daemon::{
    WorkspaceRegistration, WorkstationDaemon, flatten_tree_entries, read_change_tip,
    short_k_to_z_prefix, sidecar_rel_path,
};
use crate::local_ops::{
    ChangeSnapshotState, LocalRestoreOutcome, WsStateRecord, WsStateSnapshot, apply_redo,
    apply_restore, apply_undo, list_history, read_ws_state, record_op, write_ws_state,
};
use crate::{BoxFuture, Result, WorkstationError, now_ns};

const OID_ED25519: &str = "1.3.101.112";

// ─────────────────────────────── RemoteBrain trait ───────────────────────────────

/// Transport interface from `wot _daemon` to the central brain (`wotd`, `:9443`).
///
/// Operations that mutate shared state (`sync`, `submit`, `approve`, `comment`, `handoff`) call
/// this trait; when unreachable, they return [`WorkstationError::BrainUnreachable`] without
/// queuing offline mutations (§5.2, §22.2 item 3).
pub trait RemoteBrain: Send + Sync {
    fn sync_pull<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        since_main_seq: u64,
        change_ids: &'a [ChangeId],
    ) -> BoxFuture<'a, Result<SyncPullResponse>>;

    fn sync_push<'a>(
        &'a self,
        token: &'a str,
        req: &'a SyncPushRequest,
    ) -> BoxFuture<'a, Result<SyncPushResponse>>;

    fn bundle_import<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        bundle_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<ImportedChangeResult>>>;

    fn submit<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        expected_rev: ObjectId,
        stack: bool,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn approve<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: ObjectId,
        verdict: WireVerdict,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    #[allow(clippy::too_many_arguments)]
    fn comment<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: ObjectId,
        path: Option<&'a str>,
        line: Option<u32>,
        body: &'a str,
        thread_id: Option<[u8; 16]>,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn handoff<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        target: &'a str,
        note: Option<&'a str>,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn radar<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        paths: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<serde_json::Value>>>;

    fn workspace_snapshot<'a>(
        &'a self,
        token: &'a str,
        ws_id: &'a str,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;
}

// ─────────────────────────────── TLS 1.3 client & loopback server ───────────────────────────────

#[derive(Debug)]
struct PinnedBrainCertVerifier {
    expected_pubkey: [u8; 32],
}

fn extract_ed25519_pubkey_from_cert(cert: &CertificateDer<'_>) -> std::result::Result<[u8; 32], TlsError> {
    let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let spki = parsed.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
    }
    let bytes: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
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
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let actual = extract_ed25519_pubkey_from_cert(end_entity)?;
        if actual != self.expected_pubkey {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        let pk = extract_ed25519_pubkey_from_cert(cert)?;
        let vk = VerifyingKey::from_bytes(&pk)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let sig_bytes: [u8; 64] = dss
            .signature()
            .try_into()
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;
        let sig = Ed25519Signature::from_bytes(&sig_bytes);
        vk.verify_strict(message, &sig)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn ed25519_pkcs8_der(key: &SigningKey) -> Vec<u8> {
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(&key.to_bytes());
    der
}

#[allow(deprecated)]
fn build_pinned_tls_client_config(brain_pubkey: [u8; 32]) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| WorkstationError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedBrainCertVerifier {
            expected_pubkey: brain_pubkey,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"wot-v1".to_vec()];
    Ok(cfg)
}

#[allow(deprecated)]
fn build_brain_tls_server_config(brain_key: &SigningKey) -> Result<ServerConfig> {
    let key_der = PrivatePkcs8KeyDer::from(ed25519_pkcs8_der(brain_key));
    let rcgen_kp = KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &PKCS_ED25519)
        .map_err(|e| WorkstationError::Tls(format!("rcgen keypair: {e}")))?;
    let mut params = CertificateParams::new(vec!["wot-brain".to_owned()])
        .map_err(|e| WorkstationError::Tls(format!("cert params: {e}")))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "wot-brain");
    let cert = params
        .self_signed(&rcgen_kp)
        .map_err(|e| WorkstationError::Tls(format!("self_signed: {e}")))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| WorkstationError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key_der))
        .map_err(|e| WorkstationError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"wot-v1".to_vec()];
    Ok(cfg)
}

async fn write_tls_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
    limits: FrameLimits,
) -> Result<()> {
    let encoded = frame.encode(limits)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_tls_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limits: FrameLimits,
) -> Result<Option<Frame>> {
    loop {
        if let Some((frame, consumed)) = try_decode_frame(buf, limits)? {
            buf.drain(..consumed);
            return Ok(Some(frame));
        }
        let mut tmp = [0u8; 16 * 1024];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(WorkstationError::Frame(FrameError::Io(
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated TLS wire frame"),
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Real TLS 1.3 client (`tokio-rustls`) pinned to `brain_ed25519_pubkey` (§5.1, §21.1).
#[derive(Debug, Clone)]
pub struct TlsBrainClient {
    addr: String,
    server_name: String,
    tls_config: Arc<ClientConfig>,
    limits: FrameLimits,
}

impl TlsBrainClient {
    /// Construct a new TLS 1.3 client pinning `brain_pubkey`.
    pub fn new(addr: impl Into<String>, brain_pubkey: [u8; 32]) -> Result<Self> {
        let tls_config = Arc::new(build_pinned_tls_client_config(brain_pubkey)?);
        Ok(Self {
            addr: addr.into(),
            server_name: "wot-brain".to_owned(),
            tls_config,
            limits: FrameLimits::default(),
        })
    }

    async fn call_op(
        &self,
        action_name: &str,
        token: &str,
        op: WireOp,
        payload: Vec<u8>,
    ) -> Result<(serde_json::Value, Vec<u8>)> {
        let tcp = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| WorkstationError::brain_unreachable(action_name, &format!("{}: {e}", self.addr)))?;
        let sni = ServerName::try_from(self.server_name.clone())
            .map_err(|e| WorkstationError::Tls(format!("invalid server name: {e}")))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let mut stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| WorkstationError::Tls(format!("TLS 1.3 handshake/pinning failed: {e}")))?;

        let req_id = ChangeId::new_v7().as_uuid().to_string();
        let req = WireRequest::new(&req_id, Some(token.to_owned()), op);
        let frame = Frame::from_header(&req, payload, self.limits)?;
        write_tls_frame(&mut stream, &frame, self.limits).await?;

        let mut buf = Vec::new();
        let resp_frame = read_tls_frame(&mut stream, &mut buf, self.limits)
            .await?
            .ok_or_else(|| {
                WorkstationError::brain_unreachable(action_name, "brain closed TLS stream")
            })?;
        let reply: WireReply<serde_json::Value> = resp_frame.header_as()?;
        reply
            .validate()
            .map_err(|e| WorkstationError::Model(e.to_string()))?;
        if !reply.ok {
            let err = reply.err.unwrap_or_else(|| {
                WireError::new(WireErrorCode::BrainUnreachable, "unknown brain error")
            });
            return Err(WorkstationError::domain(err.code, err.msg));
        }
        Ok((
            reply.data.unwrap_or(serde_json::Value::Null),
            resp_frame.raw_payload,
        ))
    }
}

impl RemoteBrain for TlsBrainClient {
    fn sync_pull<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        since_main_seq: u64,
        change_ids: &'a [ChangeId],
    ) -> BoxFuture<'a, Result<SyncPullResponse>> {
        Box::pin(async move {
            let uuids = change_ids.iter().map(|c| c.as_uuid()).collect();
            let (mut data, payload) = self
                .call_op(
                    "sync",
                    token,
                    WireOp::SyncPull {
                        repo: repo.to_owned(),
                        since_main_seq,
                        change_ids: uuids,
                    },
                    Vec::new(),
                )
                .await?;
            if !payload.is_empty() && data.get("pack_stream").is_none_or(|v| v.as_array().is_none_or(Vec::is_empty)) {
                data["pack_stream"] = serde_json::to_value(&payload)?;
                if let Ok(objs) = decode_pack_stream(&payload) {
                    data["objects"] = serde_json::to_value(objs)?;
                }
            }
            let resp: SyncPullResponse = serde_json::from_value(data)?;
            Ok(resp)
        })
    }

    fn sync_push<'a>(
        &'a self,
        token: &'a str,
        req: &'a SyncPushRequest,
    ) -> BoxFuture<'a, Result<SyncPushResponse>> {
        Box::pin(async move {
            let base_heads: Vec<wot_proto::ops::SyncChangeHead> = req
                .base_heads
                .iter()
                .map(|h| wot_proto::ops::SyncChangeHead {
                    change_id: h.change_id.as_uuid(),
                    rev_id: h.rev_id,
                })
                .collect();
            let changes_val: Vec<serde_json::Value> = req
                .changes
                .iter()
                .map(serde_json::to_value)
                .collect::<std::result::Result<_, _>>()?;
            let payload = if req.pack_stream.is_empty() && !req.objects.is_empty() {
                encode_pack_stream(&req.objects)
            } else {
                req.pack_stream.clone()
            };
            let (data, _) = self
                .call_op(
                    "sync",
                    token,
                    WireOp::SyncPush {
                        repo: req.repo.clone(),
                        base_heads,
                        changes: changes_val,
                        pack_stream: !payload.is_empty(),
                    },
                    payload,
                )
                .await?;
            let resp: SyncPushResponse = serde_json::from_value(data)?;
            Ok(resp)
        })
    }

    fn bundle_import<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        bundle_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<ImportedChangeResult>>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "bundle_import",
                    token,
                    WireOp::BundleImport {
                        repo: repo.to_owned(),
                        bundle_stream: true,
                    },
                    bundle_bytes.to_vec(),
                )
                .await?;
            let val = data.get("changes").cloned().unwrap_or(data);
            Ok(serde_json::from_value(val)?)
        })
    }

    fn submit<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        expected_rev: ObjectId,
        stack: bool,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "submit",
                    token,
                    WireOp::Submit {
                        repo: repo.to_owned(),
                        change_id: change_id.as_uuid(),
                        expected_revision_id: expected_rev,
                        stack,
                    },
                    Vec::new(),
                )
                .await?;
            Ok(data)
        })
    }

    fn approve<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: ObjectId,
        verdict: WireVerdict,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "approve",
                    token,
                    WireOp::Approve {
                        repo: repo.to_owned(),
                        change_id: change_id.as_uuid(),
                        revision_id: rev_id,
                        verdict,
                    },
                    Vec::new(),
                )
                .await?;
            Ok(data)
        })
    }

    fn comment<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: ObjectId,
        path: Option<&'a str>,
        line: Option<u32>,
        body: &'a str,
        thread_id: Option<[u8; 16]>,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "comment",
                    token,
                    WireOp::Comment {
                        repo: repo.to_owned(),
                        change_id: change_id.as_uuid(),
                        revision_id: rev_id,
                        path: path.map(str::to_owned),
                        line,
                        body: body.to_owned(),
                        thread_id: thread_id.map(|b| ChangeId::from_bytes(b).as_uuid()),
                    },
                    Vec::new(),
                )
                .await?;
            Ok(data)
        })
    }

    fn handoff<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        target: &'a str,
        note: Option<&'a str>,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "handoff",
                    token,
                    WireOp::Handoff {
                        repo: repo.to_owned(),
                        change_id: change_id.as_uuid(),
                        target: target.to_owned(),
                        note: note.map(str::to_owned),
                    },
                    Vec::new(),
                )
                .await?;
            Ok(data)
        })
    }

    fn radar<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        paths: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<serde_json::Value>>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "radar",
                    token,
                    WireOp::Radar {
                        repo: repo.to_owned(),
                        paths: paths.to_vec(),
                    },
                    Vec::new(),
                )
                .await?;
            let list = data
                .get("active")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            Ok(list)
        })
    }

    fn workspace_snapshot<'a>(
        &'a self,
        token: &'a str,
        ws_id: &'a str,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "inspect",
                    token,
                    WireOp::WsSnapshot {
                        ws_id: ws_id.to_owned(),
                    },
                    Vec::new(),
                )
                .await?;
            Ok(data)
        })
    }
}

/// Loopback in-memory / in-process brain client wrapping any [`StoreBackend`] + [`VcsConfig`],
/// with a toggleable `connected` flag for deterministic offline/reconnect tests (§24.2).
pub struct LoopbackBrainClient {
    store: Arc<dyn StoreBackend>,
    cfg: RwLockVcsConfig,
    sessions: Mutex<HashMap<String, SessionContext>>,
    connected: AtomicBool,
    clock_ns: std::sync::atomic::AtomicI64,
}

type RwLockVcsConfig = std::sync::RwLock<VcsConfig>;

impl LoopbackBrainClient {
    /// Create a new loopback brain backed by `store` and `cfg`.
    #[must_use]
    pub fn new(store: Arc<dyn StoreBackend>, cfg: VcsConfig) -> Self {
        Self {
            store,
            cfg: std::sync::RwLock::new(cfg),
            sessions: Mutex::new(HashMap::new()),
            connected: AtomicBool::new(true),
            clock_ns: std::sync::atomic::AtomicI64::new(1_700_000_000_000_000_000),
        }
    }

    /// Register a bearer token -> [`SessionContext`] for tests.
    pub fn register_session(&self, token: impl Into<String>, session: SessionContext) {
        self.sessions
            .lock()
            .expect("sessions lock")
            .insert(token.into(), session);
    }

    /// Toggle whether the brain is reachable (`false` simulates disconnected mode).
    pub fn set_connected(&self, online: bool) {
        self.connected.store(online, Ordering::SeqCst);
    }

    /// True if currently reachable.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Underlying brain store (for test setup / inspection).
    #[must_use]
    pub fn store(&self) -> &Arc<dyn StoreBackend> {
        &self.store
    }

    fn require_connected(&self, action: &str) -> Result<()> {
        if !self.is_connected() {
            return Err(WorkstationError::brain_unreachable(
                action,
                "network disconnected",
            ));
        }
        Ok(())
    }

    fn caller(&self, token: &str) -> Result<SessionContext> {
        self.sessions
            .lock()
            .expect("sessions lock")
            .get(token)
            .cloned()
            .ok_or_else(|| {
                WorkstationError::domain(WireErrorCode::Unauthenticated, "unknown session token")
            })
    }

    fn engine(&self) -> WotVcsEngine<'_> {
        let cfg = self.cfg.read().expect("cfg lock").clone();
        WotVcsEngine::new(self.store.as_ref(), cfg)
    }

    fn next_ts(&self) -> i64 {
        self.clock_ns.fetch_add(1_000, Ordering::SeqCst)
    }
}

impl RemoteBrain for LoopbackBrainClient {
    fn sync_pull<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        since_main_seq: u64,
        change_ids: &'a [ChangeId],
    ) -> BoxFuture<'a, Result<SyncPullResponse>> {
        Box::pin(async move {
            self.require_connected("sync")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            Ok(sync_pull(&eng, &caller, repo, since_main_seq, change_ids)?)
        })
    }

    fn sync_push<'a>(
        &'a self,
        token: &'a str,
        req: &'a SyncPushRequest,
    ) -> BoxFuture<'a, Result<SyncPushResponse>> {
        Box::pin(async move {
            self.require_connected("sync")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            Ok(sync_push(&eng, &caller, req)?)
        })
    }

    fn bundle_import<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        bundle_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<ImportedChangeResult>>> {
        Box::pin(async move {
            self.require_connected("bundle_import")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            Ok(bundle_import_changes(&eng, &caller, repo, bundle_bytes)?)
        })
    }

    fn submit<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        expected_rev: ObjectId,
        stack: bool,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("submit")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            Ok(eng.submit(&caller, repo, &change_id, &expected_rev, stack)?)
        })
    }

    fn approve<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: ObjectId,
        verdict: WireVerdict,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("approve")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            let v = match verdict {
                WireVerdict::Approve => wot_model::Verdict::Approve,
                WireVerdict::Reject => wot_model::Verdict::Reject,
                WireVerdict::RequestChanges => wot_model::Verdict::RequestChanges,
            };
            Ok(eng.approve(&caller, repo, &change_id, &rev_id, v)?)
        })
    }

    fn comment<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: ObjectId,
        path: Option<&'a str>,
        line: Option<u32>,
        body: &'a str,
        thread_id: Option<[u8; 16]>,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("comment")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            let tid = thread_id.map(|b| ChangeId::from_bytes(b).as_uuid());
            Ok(eng.comment(&caller, repo, &change_id, &rev_id, path, line, body, tid)?)
        })
    }

    fn handoff<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        target: &'a str,
        note: Option<&'a str>,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("handoff")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            let w = eng.handoff(&caller, repo, &change_id, target, note)?;
            Ok(serde_json::to_value(w)?)
        })
    }

    fn radar<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        paths: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<serde_json::Value>>> {
        Box::pin(async move {
            self.require_connected("radar")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            Ok(eng.radar(&caller, repo, paths)?)
        })
    }

    fn workspace_snapshot<'a>(
        &'a self,
        token: &'a str,
        ws_id: &'a str,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("inspect")?;
            let _caller = self.caller(token)?;
            let _ = self.next_ts();
            match self.store.kv_get(KvPartition::WsRec, ws_id.as_bytes())? {
                Some(raw) => {
                    let val = wot_model::CborValue::decode(&raw)?;
                    let mut r = wot_model::IntMapReader::from_value(&val)
                        .map_err(|e| WorkstationError::Model(e.to_owned()))?;
                    let repo = match r.take_req(0).map_err(WorkstationError::Model)? {
                        wot_model::CborValue::Text(s) => s.clone(),
                        _ => String::new(),
                    };
                    let base = match r.take_opt(3) {
                        Some(wot_model::CborValue::Bytes(b)) => {
                            ObjectId::from_slice(b).unwrap_or(ObjectId::ZERO)
                        }
                        _ => ObjectId::ZERO,
                    };
                    Ok(json!({"ws_id": ws_id, "repo": repo, "base_rev": base}))
                }
                None => Err(WorkstationError::domain(
                    WireErrorCode::NotFound,
                    format!("remote workspace `{ws_id}` not found"),
                )),
            }
        })
    }
}

/// Real TLS 1.3 loopback brain server (`tokio-rustls`) serving [`LoopbackBrainClient`] for tests.
pub struct TlsBrainServer {
    addr: String,
    brain_pubkey: [u8; 32],
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl TlsBrainServer {
    /// Bind on `127.0.0.1:0` with `brain_key` and serve `brain`.
    pub async fn start(brain_key: &SigningKey, brain: Arc<LoopbackBrainClient>) -> Result<Self> {
        let server_cfg = Arc::new(build_brain_tls_server_config(brain_key)?);
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        let (tx, mut rx) = oneshot::channel();
        let limits = FrameLimits::default();

        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break; };
                        let acc = acceptor.clone();
                        let b = Arc::clone(&brain);
                        tokio::spawn(async move {
                            let Ok(mut tls) = acc.accept(tcp).await else { return; };
                            let mut buf = Vec::new();
                            let Ok(Some(frame)) = read_tls_frame(&mut tls, &mut buf, limits).await else { return; };
                            let Ok(req) = frame.header_as::<WireRequest>() else { return; };
                            let tok = req.token.clone().unwrap_or_default();
                            let req_id = req.req_id.clone();
                            let reply = match req.op {
                                WireOp::SyncPull { repo, since_main_seq, change_ids } => {
                                    let cids: Vec<ChangeId> = change_ids.into_iter().map(ChangeId::from).collect();
                                    match b.sync_pull(&tok, &repo, since_main_seq, &cids).await {
                                        Ok(r) => WireReply::ok(req_id, serde_json::to_value(r).unwrap()),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::SyncPush { repo, base_heads, changes, .. } => {
                                    let push_changes: Vec<SyncPushChange> = changes
                                        .into_iter()
                                        .filter_map(|v| serde_json::from_value(v).ok())
                                        .collect();
                                    let push_req = SyncPushRequest {
                                        repo,
                                        base_heads: base_heads
                                            .into_iter()
                                            .map(|h| SyncChangeHeadRef {
                                                change_id: ChangeId::from(h.change_id),
                                                rev_id: h.rev_id,
                                            })
                                            .collect(),
                                        changes: push_changes,
                                        objects: Vec::new(),
                                        pack_stream: frame.raw_payload.clone(),
                                        rebase_onto_main: true,
                                    };
                                    match b.sync_push(&tok, &push_req).await {
                                        Ok(r) => WireReply::ok(req_id, serde_json::to_value(r).unwrap()),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::BundleImport { repo, .. } => {
                                    match b.bundle_import(&tok, &repo, &frame.raw_payload).await {
                                        Ok(r) => WireReply::ok(req_id, json!({"changes": r})),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::Submit { repo, change_id, expected_revision_id, stack } => {
                                    match b.submit(&tok, &repo, ChangeId::from(change_id), expected_revision_id, stack).await {
                                        Ok(v) => WireReply::ok(req_id, v),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::Approve { repo, change_id, revision_id, verdict } => {
                                    match b.approve(&tok, &repo, ChangeId::from(change_id), revision_id, verdict).await {
                                        Ok(v) => WireReply::ok(req_id, v),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::Comment { repo, change_id, revision_id, path, line, body, thread_id } => {
                                    let tid = thread_id.map(|u| *u.as_bytes());
                                    match b.comment(&tok, &repo, ChangeId::from(change_id), revision_id, path.as_deref(), line, &body, tid).await {
                                        Ok(v) => WireReply::ok(req_id, v),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::Handoff { repo, change_id, target, note } => {
                                    match b.handoff(&tok, &repo, ChangeId::from(change_id), &target, note.as_deref()).await {
                                        Ok(v) => WireReply::ok(req_id, v),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::Radar { repo, paths } => {
                                    match b.radar(&tok, &repo, &paths).await {
                                        Ok(v) => WireReply::ok(req_id, json!({"active": v})),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                WireOp::WsSnapshot { ws_id } => {
                                    match b.workspace_snapshot(&tok, &ws_id).await {
                                        Ok(v) => WireReply::ok(req_id, v),
                                        Err(e) => WireReply::err(req_id, e.to_wire()),
                                    }
                                }
                                _ => WireReply::err_code(req_id, WireErrorCode::PathInvalid, "unsupported op"),
                            };
                            if let Ok(resp) = Frame::from_header(&reply, Vec::new(), limits) {
                                let _ = write_tls_frame(&mut tls, &resp, limits).await;
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            brain_pubkey: brain_key.verifying_key().to_bytes(),
            shutdown_tx: Some(tx),
            join: Some(join),
        })
    }

    #[must_use]
    pub fn addr(&self) -> &str {
        &self.addr
    }

    #[must_use]
    pub fn brain_pubkey(&self) -> [u8; 32] {
        self.brain_pubkey
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}

impl Drop for TlsBrainServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ─────────────────────────────── open / reports ───────────────────────────────

/// Checkout mode for `wot open` (§8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenWorkspaceMode {
    LocalFull,
    Sparse(Vec<String>),
}

/// Request for [`open_workspace`].
#[derive(Debug, Clone)]
pub struct OpenWorkspaceRequest {
    pub ws_id: String,
    pub repo: String,
    pub dir: PathBuf,
    pub mode: OpenWorkspaceMode,
    pub acl_deny_prefixes: Vec<String>,
    pub scratch_paths: Vec<String>,
    pub clone_policy: ClonePolicy,
    pub symlink_mode: SymlinkMode,
}

/// Report returned by [`open_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenWorkspaceReport {
    pub ws_id: String,
    pub repo: String,
    pub dir: PathBuf,
    pub main_seq: u64,
    pub current_change_id: ChangeId,
    pub change_prefix: String,
    pub files_written: usize,
    pub opaque_subtrees: Vec<String>,
    pub refused_paths: Vec<String>,
    pub symlink_fallbacks: Vec<String>,
}

/// One changed file in [`WorkstationStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFileEntry {
    pub path: String,
    pub op: String,
    pub is_conflict: bool,
    pub symlink_fallback: bool,
}

/// Result of bare `wot` / `wot st` (§8.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkstationStatusReport {
    pub ws_id: String,
    pub repo: String,
    pub current_change_id: ChangeId,
    pub current_prefix: String,
    pub description: String,
    pub main_seq: u64,
    pub unsynced_count: usize,
    pub files: Vec<StatusFileEntry>,
    pub conflicts: Vec<String>,
    pub symlink_fallbacks: Vec<String>,
    pub radar_warnings: Vec<serde_json::Value>,
    pub connected: bool,
}

/// Preview report returned by `--dry-run` on `move`, `fold`, `drop`, or `sync` (§8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDryRunReport {
    pub action: String,
    pub would_mutate: bool,
    pub changes_to_move_or_push: Vec<String>,
    pub landed_to_drop: Vec<String>,
    pub conflict_paths: Vec<String>,
    pub refs_to_update: Vec<String>,
    pub summary: String,
}

/// Result of `wot sync` (§22.2 item 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub main_tip_seq: u64,
    pub synced_changes: Vec<ChangeId>,
    pub dropped_landed: Vec<ChangeId>,
    pub moved_conflicts: Vec<(ChangeId, Vec<String>)>,
    pub remote_updates: Vec<ChangeId>,
    pub purge_scrubbed_files: usize,
    pub current_change_id: ChangeId,
}

// ─────────────────────────────── open_workspace ───────────────────────────────

/// `wot open <repo> [dir] [--local-full|--sparse]` (§5.2, §8.1, §8.2).
pub async fn open_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: &dyn RemoteBrain,
    token: &str,
    req: OpenWorkspaceRequest,
) -> Result<OpenWorkspaceReport> {
    let pull = brain.sync_pull(token, &req.repo, 0, &[]).await?;
    daemon.apply_purge_tombs(pull.brain_purge_epoch, &pull.missed_tombs)?;
    import_pull_into_local_store(daemon, &pull, &HashSet::new())?;

    let (base_rev, base_tree) = match pull.main_entries.last() {
        Some(e) => (Some(e.revision_id), e.tree_id),
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            let tid = daemon
                .local_store()
                .put_model_object(&WotObject::Tree(empty))?;
            (None, tid)
        }
    };

    // Prepare MountEntries from `base_tree` (ACL-missing opaque subtrees skipped safely while
    // preserving root tree hash!).
    let mut entries = Vec::new();
    let mut opaque_from_missing = BTreeSet::new();
    collect_mount_entries(
        daemon,
        &base_tree,
        "",
        &mut entries,
        &mut opaque_from_missing,
    )?;

    let sparse_paths = match &req.mode {
        OpenWorkspaceMode::LocalFull => None,
        OpenWorkspaceMode::Sparse(paths) => Some(paths.clone()),
    };
    let host = HostFs::detect(&req.dir);
    let mat_opts = MaterializeOptions {
        sparse_paths: sparse_paths.clone(),
        acl: AclMask {
            deny_prefixes: req.acl_deny_prefixes.clone(),
        },
        host,
        symlinks: req.symlink_mode,
        clone_policy: req.clone_policy,
    };
    let report = materialize_tree(daemon.object_cache(), &entries, &req.dir, &mat_opts)?;

    let mut unmounted: BTreeSet<String> = opaque_from_missing;
    unmounted.extend(report.opaque_subtrees.iter().cloned());
    if let Some(sp) = &sparse_paths {
        // Any top-level entry excluded by sparse is also unmounted so scanner does not delete it.
        for e in &entries {
            if !sp
                .iter()
                .any(|p| e.path == *p || e.path.starts_with(&format!("{}/", p.trim_end_matches('/'))))
            {
                unmounted.insert(e.path.clone());
            }
        }
    }

    let base_entries = build_base_entries_from_disk(&req.dir, &report.manifest, &entries)?;

    // Create initial `@` change stacked on `base_rev`.
    let cid = ChangeId::new_v7();
    let now = now_ns();
    let rev = RevisionObject {
        tree: base_tree,
        parents: base_rev.into_iter().collect(),
        changed: Vec::new(),
        change_id: cid,
        description: String::new(),
        by: caller.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: now,
            author_tz_min: 0,
            commit_ns: now,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    let rev_id = daemon
        .local_store()
        .put_model_object(&WotObject::Revision(rev))?;
    let meta = ChangeMeta {
        revisions: vec![rev_id],
        description: String::new(),
        owner_user_id: caller.user_id.clone(),
        owner_via: caller.via.clone(),
        approvals: Vec::new(),
        split_parent: None,
        status: ChangeStatus::Open,
        imported_from: None,
    };

    let mut txn = RefTxn::new(daemon.local_store().as_ref());
    txn.advance(
        &req.repo,
        &change_ref_name(&cid),
        rev_id,
        &principal_of(caller),
        now,
        "open_workspace",
    )?;
    stage_change_meta(&mut txn.batch, &req.repo, &cid, &meta)?;
    let mut ws_rec = IntKeyMap::new();
    ws_rec.insert(0, wot_model::CborValue::text(req.repo.as_str()));
    ws_rec.insert(1, wot_model::CborValue::uint(1)); // user_workstation
    ws_rec.insert(2, wot_model::CborValue::bytes(cid.as_bytes().to_vec()));
    ws_rec.insert(
        3,
        wot_model::CborValue::bytes(base_rev.unwrap_or(ObjectId::ZERO).as_bytes().to_vec()),
    );
    txn.batch
        .put(KvPartition::WsRec, ws_rec_key(&req.ws_id), ws_rec.encode()?);
    daemon.local_store().kv_write_batch(txn.batch)?;

    let mut last_synced = BTreeMap::new();
    for ch in &pull.change_heads {
        last_synced.insert(ch.change_id, ch.rev_id);
    }
    let ws_state = WsStateRecord {
        repo_id: req.repo.clone(),
        last_synced_heads: last_synced,
        unsynced_changes: Vec::new(),
    };
    write_ws_state(daemon.local_store().as_ref(), &req.ws_id, &ws_state)?;

    daemon.register_workspace(WorkspaceRegistration {
        ws_id: req.ws_id.clone(),
        repo_id: req.repo.clone(),
        ws_root: req.dir.clone(),
        sparse_paths,
        unmounted_prefixes: unmounted.iter().cloned().collect(),
        acl_deny_prefixes: req.acl_deny_prefixes,
        scratch_paths: req.scratch_paths,
        base_entries,
        symlink_fallbacks: report.symlink_fallbacks.clone(),
        main_seq: pull.main_tip_seq,
    })?;
    let _ = daemon.refresh_prompt(&req.ws_id, true)?;

    let prefix = short_k_to_z_prefix(
        daemon.local_store().as_ref(),
        &req.repo,
        cid,
        daemon.config().ui.short_change_prefix_min,
    );
    Ok(OpenWorkspaceReport {
        ws_id: req.ws_id,
        repo: req.repo,
        dir: req.dir,
        main_seq: pull.main_tip_seq,
        current_change_id: cid,
        change_prefix: prefix,
        files_written: report.written.len(),
        opaque_subtrees: unmounted.into_iter().collect(),
        refused_paths: report.refused.into_iter().map(|r| r.path).collect(),
        symlink_fallbacks: report.symlink_fallbacks,
    })
}

// ─────────────────────────────── local-first operations ───────────────────────────────

fn local_engine(daemon: &WorkstationDaemon) -> WotVcsEngine<'_> {
    WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default())
}

fn capture_ws_snapshot(daemon: &WorkstationDaemon, ws_id: &str) -> Result<WsStateSnapshot> {
    let info = daemon.workspace_info(ws_id)?;
    let (cid_opt, base_rev) =
        crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?;
    let working_tree = if let Some(cid) = cid_opt
        && let Some(meta) = read_change_meta(daemon.local_store().as_ref(), &info.repo_id, &cid)?
        && let Some(tip) = meta.tip()
    {
        load_revision(daemon.local_store().as_ref(), &tip)?.tree
    } else {
        let empty = TreeObject::new(Vec::new(), None)?;
        daemon
            .local_store()
            .put_model_object(&WotObject::Tree(empty))?
    };

    let mut change_heads = BTreeMap::new();
    for (cid, meta) in scan_change_metas(daemon.local_store().as_ref(), &info.repo_id)? {
        if let Some(tip) = meta.tip() {
            change_heads.insert(
                cid,
                ChangeSnapshotState {
                    head_rev: tip,
                    revisions: meta.revisions,
                    description: meta.description,
                    status: meta.status,
                    owner_user_id: meta.owner_user_id,
                    split_parent: meta.split_parent,
                },
            );
        }
    }
    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_else(|| {
        WsStateRecord {
            repo_id: info.repo_id.clone(),
            last_synced_heads: BTreeMap::new(),
            unsynced_changes: Vec::new(),
        }
    });

    Ok(WsStateSnapshot {
        repo_id: info.repo_id,
        current_change_id: cid_opt,
        base_rev,
        working_tree,
        change_heads,
        ws_state,
    })
}

fn update_ws_rec_current_change(
    store: &dyn StoreBackend,
    ws_id: &str,
    cid: ChangeId,
    base_rev: Option<ObjectId>,
) -> Result<()> {
    let key = ws_rec_key(ws_id);
    if let Some(raw) = store.kv_get(KvPartition::WsRec, &key)? {
        let val = wot_model::CborValue::decode(&raw)?;
        if let wot_model::CborValue::Map(mut entries) = val {
            for (k, v) in &mut entries {
                if k.as_u64().ok() == Some(2) {
                    *v = wot_model::CborValue::bytes(cid.as_bytes().to_vec());
                } else if k.as_u64().ok() == Some(3)
                    && let Some(br) = base_rev
                {
                    *v = wot_model::CborValue::bytes(br.as_bytes().to_vec());
                }
            }
            store.kv_put(
                KvPartition::WsRec,
                &key,
                &wot_model::CborValue::Map(entries).encode()?,
            )?;
        }
    }
    Ok(())
}

/// Resolve a user-supplied revset/prefix/UUID/`@` in `local_store`.
fn resolve_local_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    repo: &str,
    ws_id: &str,
    revset_opt: Option<&str>,
) -> Result<ChangeId> {
    let (cur_cid, _) = crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?;
    let Some(raw) = revset_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return cur_cid.ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "no active @ change in workspace")
        });
    };
    if raw == "@" {
        return cur_cid.ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "no active @ change in workspace")
        });
    }
    if raw == "@-" {
        let cid = cur_cid.ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "no active @ change")
        })?;
        let (_, tip) = read_change_tip(daemon.local_store().as_ref(), repo, &cid)?;
        let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
        let parent_rev_id = tip_rev.parents.first().ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "@ has no parent change")
        })?;
        let prev = load_revision(daemon.local_store().as_ref(), parent_rev_id)?;
        return Ok(prev.change_id);
    }

    let eng = local_engine(daemon);
    if let Ok(cid) = eng.parse_change(repo, raw) {
        return Ok(cid);
    }

    // Fallback to revset evaluation (e.g. `main@N`, `k..z`, etc.).
    let ctx = EvalContext::new(repo).with_user(&caller.user_id);
    let revs = eval_revset(daemon.local_store().as_ref(), &ctx, raw)?;
    let first = revs.first().ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("revset `{raw}` matched no revisions"),
        )
    })?;
    Ok(load_revision(daemon.local_store().as_ref(), first)?.change_id)
}

fn resolve_local_revision(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    repo: &str,
    ws_id: &str,
    revset_str: &str,
) -> Result<ObjectId> {
    let trimmed = revset_str.trim();
    if trimmed == "@" || trimmed == "@-" {
        let cid = resolve_local_change(daemon, caller, repo, ws_id, Some(trimmed))?;
        let (_, tip) = read_change_tip(daemon.local_store().as_ref(), repo, &cid)?;
        return Ok(tip);
    }
    if trimmed == "main" || trimmed == "main@tip" {
        let tip = main_tip(daemon.local_store().as_ref(), repo)?.ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "repository has no main@N entries")
        })?;
        return Ok(tip.1.revision);
    }
    if let Some(seq_str) = trimmed.strip_prefix("main@")
        && let Ok(seq) = seq_str.parse::<u64>()
        && let Some(e) = wot_vcs::main_entry(daemon.local_store().as_ref(), repo, seq)?
    {
        return Ok(e.revision);
    }
    if let Ok(at) = trimmed.parse::<At>() {
        let eng = local_engine(daemon);
        if let Some(rev) = eng.resolve_at(repo, &at, caller)?.rev {
            return Ok(rev);
        }
    }
    if let Ok(cid) = resolve_local_change(daemon, caller, repo, ws_id, Some(trimmed)) {
        let (_, tip) = read_change_tip(daemon.local_store().as_ref(), repo, &cid)?;
        return Ok(tip);
    }
    let ctx = EvalContext::new(repo).with_user(&caller.user_id);
    let revs = eval_revset(daemon.local_store().as_ref(), &ctx, trimmed)?;
    revs.into_iter().next().ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("target `{revset_str}` did not resolve to any revision"),
        )
    })
}

/// `wot start [<revset>] [-m <msg>]`: snapshots `@`, creates a new change stacked on `<revset>`
/// (or `@` / `main@tip`), switches `@` to it, records `local_ops`. Works offline.
pub fn start_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    base_revset: Option<&str>,
    description: &str,
) -> Result<ChangeId> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let info = daemon.workspace_info(ws_id)?;
    let base_at = match base_revset {
        Some(r) => Some(At::Rev(resolve_local_revision(
            daemon,
            caller,
            &info.repo_id,
            ws_id,
            r,
        )?)),
        None => prev.current_change_id.and_then(|cid| {
            read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)
                .ok()
                .map(|(_, tip)| At::Rev(tip))
        }),
    };

    let eng = local_engine(daemon);
    let created = eng.change_create(caller, &info.repo_id, ws_id, description, base_at.as_ref())?;
    let new_cid: ChangeId = created
        .change_id
        .parse()
        .map_err(|e: wot_model::ChangeIdError| WorkstationError::Model(e.to_string()))?;

    update_ws_rec_current_change(
        daemon.local_store().as_ref(),
        ws_id,
        new_cid,
        Some(created.rev_id),
    )?;
    let mut ws_state =
        read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_else(|| WsStateRecord {
            repo_id: info.repo_id.clone(),
            last_synced_heads: BTreeMap::new(),
            unsynced_changes: Vec::new(),
        });
    ws_state.mark_unsynced(new_cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, new_cid, &created.tree_id)?;
    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("start {}", short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, new_cid, 4)),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(new_cid)
}

/// `wot switch <revset>`: snapshots `@`, switches working copy to `<revset>`, records `local_ops`.
pub fn switch_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    target_revset: &str,
) -> Result<ChangeId> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let info = daemon.workspace_info(ws_id)?;
    let target_cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(target_revset))?;
    let (meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &target_cid)?;
    if meta.status == ChangeStatus::Dropped {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            format!("change {} was dropped; run 'wot undo' to restore it", &target_cid.to_k_to_z()[..8]),
        ));
    }
    let rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    update_ws_rec_current_change(
        daemon.local_store().as_ref(),
        ws_id,
        target_cid,
        rev.parents.first().copied(),
    )?;
    sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, target_cid, &rev.tree)?;
    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("switch {target_revset}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(target_cid)
}

/// Bare `wot` / `wot st` (§8.3): snapshots `@` in place and returns current status + radar.
pub async fn status_report(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: Option<&str>,
    ws_id: &str,
) -> Result<WorkstationStatusReport> {
    let snap = daemon.snapshot_working_copy(ws_id, caller)?;
    let info = daemon.workspace_info(ws_id)?;
    let (meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &snap.change_id)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let prefix = short_k_to_z_prefix(
        daemon.local_store().as_ref(),
        &info.repo_id,
        snap.change_id,
        daemon.config().ui.short_change_prefix_min,
    );

    let mut files = Vec::new();
    let mut conflicts = Vec::new();
    let mut touched_paths = Vec::new();
    for ch in &tip_rev.changed {
        let path = String::from_utf8_lossy(&ch.path).into_owned();
        let is_conflict = ch.new_kind == Some(EntryKind::Conflict);
        if is_conflict {
            conflicts.push(path.clone());
        }
        touched_paths.push(path.clone());
        files.push(StatusFileEntry {
            symlink_fallback: info.symlink_fallbacks.contains(&path),
            path,
            op: wot_vcs::changed_op_str(ch.op).to_owned(),
            is_conflict,
        });
    }

    let (radar_warnings, connected) = match (brain, token) {
        (Some(b), Some(tok)) => match b.radar(tok, &info.repo_id, &touched_paths).await {
            Ok(w) => (w, true),
            Err(_) => (Vec::new(), false),
        },
        _ => (Vec::new(), false),
    };

    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    let _ = daemon.refresh_prompt(ws_id, connected);

    Ok(WorkstationStatusReport {
        ws_id: ws_id.to_owned(),
        repo: info.repo_id,
        current_change_id: snap.change_id,
        current_prefix: prefix,
        description: meta.description,
        main_seq: info.main_seq,
        unsynced_count: ws_state.unsynced_changes.len(),
        files,
        conflicts,
        symlink_fallbacks: info.symlink_fallbacks,
        radar_warnings,
        connected,
    })
}

/// `wot diff [<revset>]`: snapshots `@` and computes unified diffs. Works offline.
pub fn diff_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    paths: Option<&[String]>,
) -> Result<Vec<ChangedView>> {
    let _ = daemon.snapshot_working_copy(ws_id, caller)?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    let eng = local_engine(daemon);
    let rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let parent_at = match rev.parents.first() {
        Some(p) => At::Rev(*p),
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            let _ = daemon.local_store().put_model_object(&WotObject::Tree(empty))?;
            return Ok(eng
                .diff(&info.repo_id, &At::Rev(tip), &At::Rev(tip), paths, caller)?);
        }
    };
    Ok(eng.diff(&info.repo_id, &parent_at, &At::Rev(tip), paths, caller)?)
}

/// `wot graph [-r <revset>]` (`log`): snapshots `@` and returns stack/main entries. Works offline.
pub fn graph_changes(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
) -> Result<Vec<LogEntry>> {
    let snap = daemon.snapshot_working_copy(ws_id, caller)?;
    let info = daemon.workspace_info(ws_id)?;
    let eng = local_engine(daemon);
    let query = revset.unwrap_or("mine() | main");
    Ok(eng.log_with_at(&info.repo_id, query, None, Some(snap.change_id), caller)?)
}

/// `wot desc [<revset>] -m <msg>`: snapshots `@` and updates change description. Works offline.
pub fn describe_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    text: &str,
) -> Result<ChangeId> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let eng = local_engine(daemon);
    let _ = eng.describe(caller, &info.repo_id, &cid, text)?;

    let mut ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    ws_state.repo_id = info.repo_id.clone();
    ws_state.mark_unsynced(cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("desc {}", &cid.to_k_to_z()[..4]),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(cid)
}

/// `wot split <paths...> [--dry-run]`: splits selected paths into a new parent change while keeping
/// the remainder in the original change. Supports `--dry-run` with **0 mutations**.
pub fn split_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    selectors: &[String],
    dry_run: bool,
) -> Result<(ChangeId, ChangeId, SyncDryRunReport)> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    let eng = local_engine(daemon);
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let parent_tree = match tip_rev.parents.first() {
        Some(p) => load_revision(daemon.local_store().as_ref(), p)?.tree,
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            daemon
                .local_store()
                .put_model_object(&WotObject::Tree(empty))?
        }
    };
    let changed = compute_changed_entries(daemon.local_store().as_ref(), parent_tree, tip_rev.tree)?;
    let matched_paths: Vec<String> = changed
        .iter()
        .filter(|e| {
            let p = String::from_utf8_lossy(&e.path);
            selectors.iter().any(|s| {
                let s = s.trim_matches('/');
                !s.is_empty() && (p == s || p.starts_with(&format!("{s}/")))
            })
        })
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .collect();

    if matched_paths.is_empty() || matched_paths.len() == changed.len() {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "choose some, but not all, of the change's paths to split out",
        ));
    }

    let short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, cid, 4);
    let preview = SyncDryRunReport {
        action: "split".to_owned(),
        would_mutate: false,
        changes_to_move_or_push: vec![short.clone()],
        landed_to_drop: Vec::new(),
        conflict_paths: Vec::new(),
        refs_to_update: vec![format!("change/{short}"), "new split change".to_owned()],
        summary: format!("would split {} path(s) out of {short}", matched_paths.len()),
    };
    if dry_run {
        return Ok((cid, cid, preview));
    }

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let val = eng.split_change(caller, &info.repo_id, &cid, selectors)?;
    let first_cid: ChangeId = val["first"]["change_id"]
        .as_str()
        .ok_or_else(|| WorkstationError::Model("missing first.change_id".into()))?
        .parse()
        .map_err(|e: wot_model::ChangeIdError| WorkstationError::Model(e.to_string()))?;

    let mut ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    ws_state.repo_id = info.repo_id.clone();
    ws_state.mark_unsynced(first_cid);
    ws_state.mark_unsynced(cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("split {short}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok((first_cid, cid, preview))
}

/// `wot fold --from <src> --into <dst> [--dry-run]`: squashes `src` into `dst` and drops `src`.
/// Supports `--dry-run` with **0 mutations**.
pub fn fold_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    from_revset: &str,
    into_revset: &str,
    dry_run: bool,
) -> Result<(ChangeId, SyncDryRunReport)> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let src_cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(from_revset))?;
    let dst_cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(into_revset))?;
    if src_cid == dst_cid {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "cannot fold a change into itself; pass distinct --from and --into changes",
        ));
    }

    let src_short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, src_cid, 4);
    let dst_short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, dst_cid, 4);
    let preview = SyncDryRunReport {
        action: "fold".to_owned(),
        would_mutate: false,
        changes_to_move_or_push: vec![src_short.clone(), dst_short.clone()],
        landed_to_drop: vec![src_short.clone()],
        conflict_paths: Vec::new(),
        refs_to_update: vec![format!("change/{dst_short}")],
        summary: format!("would fold {src_short} into {dst_short}"),
    };
    if dry_run {
        return Ok((dst_cid, preview));
    }

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let eng = local_engine(daemon);
    let res = eng.fold_change(caller, &info.repo_id, &dst_cid, &src_cid)?;

    // If `@` was `src_cid`, point `@` to `dst_cid`.
    if prev.current_change_id == Some(src_cid) || prev.current_change_id == Some(dst_cid) {
        update_ws_rec_current_change(daemon.local_store().as_ref(), ws_id, dst_cid, None)?;
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, dst_cid, &res.tree_id)?;
    }
    let mut ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    ws_state.repo_id = info.repo_id.clone();
    ws_state.clear_unsynced(&src_cid);
    ws_state.mark_unsynced(dst_cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("fold {src_short} -> {dst_short}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok((dst_cid, preview))
}

/// `wot move <revset> --onto <onto> [--dry-run]`: moves change onto target revision locally,
/// rendering origin-labelled conflict markers if conflicts occur. `--dry-run` makes **0 mutations**.
pub fn move_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: &str,
    onto_revset: &str,
    dry_run: bool,
) -> Result<(ChangeId, Vec<String>, SyncDryRunReport)> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(revset))?;
    let onto_rev = resolve_local_revision(daemon, caller, &info.repo_id, ws_id, onto_revset)?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    let eng = local_engine(daemon);
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;

    let short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, cid, 4);
    if dry_run {
        // Compute conflict preview in-memory without modifying any KV or tree objects on disk!
        // Note: `three_way_merge_trees` writes tree/conflict objects to store; to guarantee ZERO
        // mutations in `--dry-run`, preview against a read-only overlay store!
        let ro = ReadOnlyOverlayStore::new(daemon.local_store().as_ref());
        let ro_eng = WotVcsEngine::new(&ro, VcsConfig::default());
        let preview_write = ro_eng.move_change(caller, &info.repo_id, &cid, &onto_rev)?;
        let report = SyncDryRunReport {
            action: "move".to_owned(),
            would_mutate: false,
            changes_to_move_or_push: vec![short.clone()],
            landed_to_drop: Vec::new(),
            conflict_paths: preview_write.conflicts.clone(),
            refs_to_update: vec![format!("change/{short}")],
            summary: if preview_write.conflicts.is_empty() {
                format!("would move {short} cleanly onto {onto_revset}")
            } else {
                format!(
                    "moving {short} onto {onto_revset} would produce conflicts in {}",
                    preview_write.conflicts.join(", ")
                )
            },
        };
        return Ok((cid, preview_write.conflicts, report));
    }

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let res = eng.move_change(caller, &info.repo_id, &cid, &onto_rev)?;
    if prev.current_change_id == Some(cid) {
        update_ws_rec_current_change(
            daemon.local_store().as_ref(),
            ws_id,
            cid,
            Some(onto_rev),
        )?;
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &res.tree_id)?;
    }
    let _ = tip_rev;
    let mut ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    ws_state.repo_id = info.repo_id.clone();
    ws_state.mark_unsynced(cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("move {short} onto {onto_revset}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);

    let report = SyncDryRunReport {
        action: "move".to_owned(),
        would_mutate: true,
        changes_to_move_or_push: vec![short.clone()],
        landed_to_drop: Vec::new(),
        conflict_paths: res.conflicts.clone(),
        refs_to_update: vec![format!("change/{short}")],
        summary: format!("moved {short} onto {onto_revset}"),
    };
    Ok((cid, res.conflicts, report))
}

/// `wot drop <revset> [--dry-run]`: drops a local unsynced change (§5.2, §8.3).
/// Refuses landed changes; returns `BrainUnreachable` if the change is synced and brain is offline.
pub fn drop_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: &str,
    dry_run: bool,
) -> Result<(ChangeId, SyncDryRunReport)> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(revset))?;
    let (meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    let eng = local_engine(daemon);
    if meta.status == ChangeStatus::Landed {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            "cannot drop a change that has already landed on main",
        ));
    }
    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    if ws_state.last_synced_heads.contains_key(&cid) {
        return Err(WorkstationError::brain_unreachable(
            "drop",
            "change was already synced to the brain",
        ));
    }

    let short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, cid, 4);
    let report = SyncDryRunReport {
        action: "drop".to_owned(),
        would_mutate: !dry_run,
        changes_to_move_or_push: Vec::new(),
        landed_to_drop: vec![short.clone()],
        conflict_paths: Vec::new(),
        refs_to_update: vec![format!("change/{short}")],
        summary: format!("would drop local unsynced change {short}"),
    };
    if dry_run {
        return Ok((cid, report));
    }

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let _ = eng.drop_change(caller, &info.repo_id, &cid)?;

    let mut next_ws_state = ws_state;
    next_ws_state.clear_unsynced(&cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &next_ws_state)?;

    // If we dropped `@`, move `@` to parent change (or create a fresh open change on parent/main).
    if prev.current_change_id == Some(cid) {
        let fallback_cid = if let Some(par_id) = tip_rev.parents.first()
            && let Ok(par_rev) = load_revision(daemon.local_store().as_ref(), par_id)
            && read_change_meta(daemon.local_store().as_ref(), &info.repo_id, &par_rev.change_id)?
                .is_some_and(|m| m.status == ChangeStatus::Open)
        {
            update_ws_rec_current_change(
                daemon.local_store().as_ref(),
                ws_id,
                par_rev.change_id,
                par_rev.parents.first().copied(),
            )?;
            sync_working_copy_to_tree(
                daemon,
                ws_id,
                &info.repo_id,
                par_rev.change_id,
                &par_rev.tree,
            )?;
            par_rev.change_id
        } else {
            let base_at = tip_rev.parents.first().map(|p| At::Rev(*p));
            let created = eng.change_create(caller, &info.repo_id, ws_id, "", base_at.as_ref())?;
            let new_cid: ChangeId = created
                .change_id
                .parse()
                .map_err(|e: wot_model::ChangeIdError| WorkstationError::Model(e.to_string()))?;
            update_ws_rec_current_change(
                daemon.local_store().as_ref(),
                ws_id,
                new_cid,
                tip_rev.parents.first().copied(),
            )?;
            sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, new_cid, &created.tree_id)?;
            new_cid
        };
        let _ = fallback_cid;
    }

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("drop {short}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok((cid, report))
}

/// `wot resolve <path> [--keep-mine|--keep-incoming|--keep-base|--file <p>]` (§8.3).
pub fn resolve_conflict(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    path: &str,
    choice: ResolveChoice,
) -> Result<ChangeId> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = prev.current_change_id.ok_or_else(|| {
        WorkstationError::domain(WireErrorCode::NotFound, "no active @ change")
    })?;
    let eng = local_engine(daemon);
    let res = eng.resolve_conflict(caller, &info.repo_id, &cid, path, choice)?;

    // Remove `.wot-conflict.<name>` sidecar if present and re-sync disk to resolved tree.
    let sidecar = info.ws_root.join(sidecar_rel_path(path));
    if sidecar.exists() {
        let _ = fs::remove_file(&sidecar);
    }
    sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &res.tree_id)?;
    let resolved_flat = flatten_tree_entries(daemon.local_store().as_ref(), &res.tree_id, "")?;
    if !resolved_flat.contains_key(path) {
        let victim = info.ws_root.join(path);
        if fs::symlink_metadata(&victim).is_ok() {
            let _ = fs::remove_file(&victim);
        }
    }

    let mut ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    ws_state.repo_id = info.repo_id.clone();
    ws_state.mark_unsynced(cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("resolve {path}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(cid)
}

/// `wot undo`: restores previous workspace state (or emits compensating forward revision if
/// already synced; refuses landed `main@N`), then updates working copy files on disk.
pub fn undo_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
) -> Result<LocalRestoreOutcome> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let outcome = apply_undo(daemon.local_store().as_ref(), ws_id, caller, now_ns())?;
    if let Some(cid) = outcome.restored_change_id {
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &outcome.restored_tree)?;
    }
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(outcome)
}

/// `wot redo`: re-applies previously undone operation and updates working copy files on disk.
pub fn redo_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
) -> Result<LocalRestoreOutcome> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let outcome = apply_redo(daemon.local_store().as_ref(), ws_id, caller, now_ns())?;
    if let Some(cid) = outcome.restored_change_id {
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &outcome.restored_tree)?;
    }
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(outcome)
}

/// `wot history --restore <op_id>`: restores workspace state at `op_id` and syncs files on disk.
pub fn restore_workspace_history(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    op_id: &str,
) -> Result<LocalRestoreOutcome> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let outcome = apply_restore(daemon.local_store().as_ref(), ws_id, op_id, caller, now_ns())?;
    if let Some(cid) = outcome.restored_change_id {
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &outcome.restored_tree)?;
    }
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(outcome)
}

// ─────────────────────────────── sync (§22.2 item 3) ───────────────────────────────

/// `wot sync [--dry-run]` (§22.2 item 3):
/// 1. Requires reachable brain (otherwise returns `BrainUnreachable` with 0 mutations).
/// 2. Pulls `main@N`, change heads, and `epoch_tomb`s -> scrubs purged blobs on reconnect.
/// 3. Pushes `ws_state.unsynced_changes` (`sync_push`) with `Revision.predecessors`.
/// 4. Drops landed locals; applies server-side move onto `main@tip`.
/// 5. Materializes updated `@` (including origin-labelled conflict markers & `.wot-conflict.*`
///    sidecars if conflicts occurred), updates `prompts/<ws_id>.bin` and records one `local_ops`.
pub async fn sync_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    dry_run: bool,
) -> Result<std::result::Result<SyncReport, SyncDryRunReport>> {
    let brain = brain.ok_or_else(|| WorkstationError::brain_unreachable("sync", "no brain configured"))?;
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock_async().await;
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_else(|| {
        WsStateRecord {
            repo_id: info.repo_id.clone(),
            last_synced_heads: BTreeMap::new(),
            unsynced_changes: Vec::new(),
        }
    });
    let mut tracked: Vec<ChangeId> = ws_state.last_synced_heads.keys().copied().collect();
    for cid in &ws_state.unsynced_changes {
        if !tracked.contains(cid) {
            tracked.push(*cid);
        }
    }

    // 1. Connect & pull remote delta + purge tombstones (if unreachable -> BrainUnreachable, 0 mutations!).
    let pull = brain
        .sync_pull(token, &info.repo_id, info.main_seq, &tracked)
        .await?;

    if dry_run {
        let remote_landed: Vec<String> = pull
            .change_heads
            .iter()
            .filter(|h| h.status == ChangeStatus::Landed)
            .map(|h| short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, h.change_id, 4))
            .collect();
        let to_push: Vec<String> = ws_state
            .unsynced_changes
            .iter()
            .filter(|cid| {
                !pull
                    .change_heads
                    .iter()
                    .any(|h| h.change_id == **cid && h.status == ChangeStatus::Landed)
            })
            .map(|cid| short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, *cid, 4))
            .collect();
        let mut refs_to_update: Vec<String> =
            to_push.iter().map(|s| format!("change/{s}")).collect();
        if pull.main_tip_seq > info.main_seq {
            refs_to_update.push(format!("main@{}..main@{}", info.main_seq, pull.main_tip_seq));
        }
        return Ok(Err(SyncDryRunReport {
            action: "sync".to_owned(),
            would_mutate: false,
            changes_to_move_or_push: to_push,
            landed_to_drop: remote_landed,
            conflict_paths: Vec::new(),
            refs_to_update,
            summary: format!(
                "would push {} change(s) and pull up to main@{}",
                ws_state.unsynced_changes.len(),
                pull.main_tip_seq
            ),
        }));
    }

    let prev = capture_ws_snapshot(daemon, ws_id)?;

    // 2. Apply purge tombstones on reconnect (§5.3), keeping local unsynced change heads intact
    //    until `sync_push` completes.
    let scrub = daemon.apply_purge_tombs(pull.brain_purge_epoch, &pull.missed_tombs)?;
    let unsynced_set: HashSet<ChangeId> = ws_state.unsynced_changes.iter().copied().collect();
    import_pull_into_local_store(daemon, &pull, &unsynced_set)?;

    let mut dropped_landed = Vec::new();
    let mut remote_status_by_cid: HashMap<ChangeId, ChangeStatus> = HashMap::new();
    for ch in &pull.change_heads {
        remote_status_by_cid.insert(ch.change_id, ch.status);
    }

    // 3. Collect local unsynced changes that have NOT landed meanwhile.
    let mut push_changes = Vec::new();
    let mut push_roots = Vec::new();
    let mut next_unsynced = Vec::new();
    for cid in &ws_state.unsynced_changes {
        if remote_status_by_cid.get(cid) == Some(&ChangeStatus::Landed) {
            dropped_landed.push(*cid);
            continue;
        }
        if let Some(meta) = read_change_meta(daemon.local_store().as_ref(), &info.repo_id, cid)?
            && meta.status == ChangeStatus::Open
            && let Some(tip) = meta.tip()
        {
            let rev = load_revision(daemon.local_store().as_ref(), &tip)?;
            push_roots.push(tip);
            push_changes.push(SyncPushChange {
                change_id: *cid,
                head_rev: tip,
                base_rev: ws_state.last_synced_heads.get(cid).copied(),
                description: Some(meta.description.clone()),
                split_parent: meta.split_parent,
            });
            let _ = rev;
            next_unsynced.push(*cid);
        }
    }

    // Stop closure at revisions already on `main` or previously known synced heads.
    let mut stop_at: HashSet<ObjectId> = ws_state.last_synced_heads.values().copied().collect();
    for (_, e) in wot_vcs::main_entries_since(daemon.local_store().as_ref(), &info.repo_id, 0)? {
        stop_at.insert(e.revision);
    }
    let push_objects =
        collect_local_push_objects(daemon.local_store().as_ref(), &push_roots, &stop_at)?;
    let pack_stream = encode_pack_stream(&push_objects);
    let base_heads: Vec<SyncChangeHeadRef> = ws_state
        .last_synced_heads
        .iter()
        .map(|(cid, rev)| SyncChangeHeadRef {
            change_id: *cid,
            rev_id: *rev,
        })
        .collect();

    let push_resp = brain
        .sync_push(
            token,
            &SyncPushRequest {
                repo: info.repo_id.clone(),
                base_heads,
                changes: push_changes,
                objects: push_objects,
                pack_stream,
                rebase_onto_main: true,
            },
        )
        .await?;

    // 4. Pull resulting moved/merged heads & objects from brain.
    let mut post_pull_cids: Vec<ChangeId> = push_resp
        .synced
        .iter()
        .map(|s| s.change_id)
        .chain(push_resp.moved_conflicts.iter().map(|c| c.change_id))
        .chain(push_resp.remote_updates.iter().map(|u| u.change_id))
        .collect();
    if let Some(cur) = prev.current_change_id
        && !post_pull_cids.contains(&cur)
    {
        post_pull_cids.push(cur);
    }
    let pull2 = brain
        .sync_pull(token, &info.repo_id, pull.main_tip_seq, &post_pull_cids)
        .await?;
    let _ = daemon.apply_purge_tombs(pull2.brain_purge_epoch, &pull2.missed_tombs)?;
    import_pull_into_local_store(daemon, &pull2, &HashSet::new())?;

    // 5. Update `ws_state` (`last_synced_heads`, `unsynced_changes`) and drop landed locals.
    let mut updated_ws_state = ws_state.clone();
    let mut synced_changes = Vec::new();
    let mut moved_conflicts = Vec::new();
    let mut remote_updates = Vec::new();

    for s in &push_resp.synced {
        updated_ws_state
            .last_synced_heads
            .insert(s.change_id, s.rev_id);
        updated_ws_state.clear_unsynced(&s.change_id);
        synced_changes.push(s.change_id);
    }
    for mc in &push_resp.moved_conflicts {
        updated_ws_state
            .last_synced_heads
            .insert(mc.change_id, mc.rev_id);
        updated_ws_state.clear_unsynced(&mc.change_id);
        moved_conflicts.push((mc.change_id, mc.conflict_paths.clone()));
    }
    for ru in &push_resp.remote_updates {
        remote_updates.push(ru.change_id);
        if ru.status == ChangeStatus::Landed {
            dropped_landed.push(ru.change_id);
            updated_ws_state.clear_unsynced(&ru.change_id);
        }
    }
    for ch in &pull2.change_heads {
        if ch.status == ChangeStatus::Landed {
            if !dropped_landed.contains(&ch.change_id) {
                dropped_landed.push(ch.change_id);
            }
            updated_ws_state.clear_unsynced(&ch.change_id);
        } else {
            updated_ws_state
                .last_synced_heads
                .insert(ch.change_id, ch.rev_id);
        }
    }
    write_ws_state(daemon.local_store().as_ref(), ws_id, &updated_ws_state)?;

    // 6. Determine active `@` change & sync working copy to updated tree.
    let final_main_seq = pull2.main_tip_seq.max(push_resp.main_tip_seq);
    let mut active_cid = prev.current_change_id.unwrap_or_else(ChangeId::new_v7);
    let active_meta =
        read_change_meta(daemon.local_store().as_ref(), &info.repo_id, &active_cid)?;
    let active_tree = match active_meta {
        Some(m) if m.status != ChangeStatus::Landed && m.status != ChangeStatus::Dropped => {
            let tip = m.tip().ok_or_else(|| {
                WorkstationError::domain(WireErrorCode::NotFound, "active change has no tip")
            })?;
            let rev = load_revision(daemon.local_store().as_ref(), &tip)?;
            update_ws_rec_current_change(
                daemon.local_store().as_ref(),
                ws_id,
                active_cid,
                rev.parents.first().copied(),
            )?;
            rev.tree
        }
        _ => {
            // Current `@` landed meanwhile: open a clean change on `main@tip`.
            let main_tip_entry = wot_vcs::main_tip(daemon.local_store().as_ref(), &info.repo_id)?;
            let base_at = main_tip_entry.as_ref().map(|(_, e)| At::Rev(e.revision));
            let eng = local_engine(daemon);
            let created = eng.change_create(caller, &info.repo_id, ws_id, "", base_at.as_ref())?;
            active_cid = created
                .change_id
                .parse()
                .map_err(|e: wot_model::ChangeIdError| WorkstationError::Model(e.to_string()))?;
            update_ws_rec_current_change(
                daemon.local_store().as_ref(),
                ws_id,
                active_cid,
                main_tip_entry.map(|(_, e)| e.revision),
            )?;
            created.tree_id
        }
    };

    sync_working_copy_to_tree_with_seq(
        daemon,
        ws_id,
        &info.repo_id,
        active_cid,
        &active_tree,
        final_main_seq,
    )?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("sync main@{final_main_seq}"),
        &prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, true);

    Ok(Ok(SyncReport {
        main_tip_seq: final_main_seq,
        synced_changes,
        dropped_landed,
        moved_conflicts,
        remote_updates,
        purge_scrubbed_files: scrub.workspace_files_stubbed.len(),
        current_change_id: active_cid,
    }))
}

// ─────────────────────────────── shared-state ops (require reachable brain) ───────────────────────────────

/// `wot submit [<revset>] [--stack]` — fails with `BrainUnreachable` when disconnected (0 mutations).
pub async fn submit_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    revset: Option<&str>,
    stack: bool,
) -> Result<serde_json::Value> {
    let brain = brain.ok_or_else(|| WorkstationError::brain_unreachable("submit", "no brain configured"))?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    brain.submit(token, &info.repo_id, cid, tip, stack).await
}

/// `wot review` / `wot approve` — fails with `BrainUnreachable` when disconnected.
pub async fn approve_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    revset: Option<&str>,
    verdict: WireVerdict,
) -> Result<serde_json::Value> {
    let brain = brain.ok_or_else(|| WorkstationError::brain_unreachable("approve", "no brain configured"))?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    brain.approve(token, &info.repo_id, cid, tip, verdict).await
}

/// `wot comment` — fails with `BrainUnreachable` when disconnected.
#[allow(clippy::too_many_arguments)]
pub async fn comment_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    revset: Option<&str>,
    path: Option<&str>,
    line: Option<u32>,
    body: &str,
    thread_id: Option<[u8; 16]>,
) -> Result<serde_json::Value> {
    let brain = brain.ok_or_else(|| WorkstationError::brain_unreachable("comment", "no brain configured"))?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (_, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    brain
        .comment(token, &info.repo_id, cid, tip, path, line, body, thread_id)
        .await
}

/// `wot handoff` — fails with `BrainUnreachable` when disconnected.
#[allow(clippy::too_many_arguments)]
pub async fn handoff_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    revset: Option<&str>,
    target: &str,
    note: Option<&str>,
) -> Result<serde_json::Value> {
    let brain = brain.ok_or_else(|| WorkstationError::brain_unreachable("handoff", "no brain configured"))?;
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    brain
        .handoff(token, &info.repo_id, cid, target, note)
        .await
}

// ─────────────────────────────── WsCmd IPC dispatcher ───────────────────────────────

/// Dispatch `WireOp::WsCmd { action, args }` from `ws_daemon.sock`.
pub async fn handle_ws_cmd(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    action: WsCmdAction,
    args: serde_json::Value,
) -> Result<serde_json::Value> {
    let ws_id = args
        .get("ws_id")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    let token = args
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    match action {
        WsCmdAction::St => {
            let st = status_report(daemon, caller, brain, (!token.is_empty()).then_some(token), ws_id).await?;
            Ok(serde_json::to_value(st)?)
        }
        WsCmdAction::Diff => {
            let revset = args.get("revset").and_then(|v| v.as_str());
            let paths: Option<Vec<String>> = args
                .get("paths")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            let d = diff_change(daemon, caller, ws_id, revset, paths.as_deref())?;
            Ok(json!({ "changes": d }))
        }
        WsCmdAction::Graph => {
            let revset = args.get("revset").and_then(|v| v.as_str());
            let entries = graph_changes(daemon, caller, ws_id, revset)?;
            Ok(json!({ "entries": entries }))
        }
        WsCmdAction::Start => {
            let base = args.get("revset").and_then(|v| v.as_str());
            let desc = args.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let cid = start_change(daemon, caller, ws_id, base, desc)?;
            Ok(json!({ "change_id": cid.to_string() }))
        }
        WsCmdAction::Switch => {
            let revset = args
                .get("revset")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `revset`"))?;
            let cid = switch_change(daemon, caller, ws_id, revset)?;
            Ok(json!({ "change_id": cid.to_string() }))
        }
        WsCmdAction::Desc => {
            let revset = args.get("revset").and_then(|v| v.as_str());
            let text = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `text`"))?;
            let cid = describe_change(daemon, caller, ws_id, revset, text)?;
            Ok(json!({ "change_id": cid.to_string() }))
        }
        WsCmdAction::Split => {
            let revset = args.get("revset").and_then(|v| v.as_str());
            let paths: Vec<String> = args
                .get("paths")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let (first, rest, preview) = split_change(daemon, caller, ws_id, revset, &paths, dry_run)?;
            Ok(json!({
                "first": first.to_string(),
                "rest": rest.to_string(),
                "dry_run": preview,
            }))
        }
        WsCmdAction::Fold => {
            let from = args
                .get("from")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `from`"))?;
            let into = args
                .get("into")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `into`"))?;
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let (dst, preview) = fold_change(daemon, caller, ws_id, from, into, dry_run)?;
            Ok(json!({ "dst": dst.to_string(), "dry_run": preview }))
        }
        WsCmdAction::Move => {
            let revset = args.get("revset").and_then(|v| v.as_str()).unwrap_or("@");
            let onto = args
                .get("onto")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `onto`"))?;
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let (cid, conflicts, preview) = move_change(daemon, caller, ws_id, revset, onto, dry_run)?;
            Ok(json!({
                "change_id": cid.to_string(),
                "conflicts": conflicts,
                "dry_run": preview,
            }))
        }
        WsCmdAction::Drop => {
            let revset = args.get("revset").and_then(|v| v.as_str()).unwrap_or("@");
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let (cid, preview) = drop_change(daemon, caller, ws_id, revset, dry_run)?;
            Ok(json!({ "change_id": cid.to_string(), "dry_run": preview }))
        }
        WsCmdAction::Resolve => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `path`"))?;
            let choice_val = args
                .get("resolution")
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `resolution`"))?;
            let wire: WireConflictChoice = serde_json::from_value(choice_val.clone())?;
            let choice = ResolveChoice::from_wire(&wire, None)?;
            let cid = resolve_conflict(daemon, caller, ws_id, path, choice)?;
            Ok(json!({ "change_id": cid.to_string() }))
        }
        WsCmdAction::Undo => {
            let out = undo_workspace(daemon, caller, ws_id)?;
            Ok(serde_json::to_value(out)?)
        }
        WsCmdAction::Redo => {
            let out = redo_workspace(daemon, caller, ws_id)?;
            Ok(serde_json::to_value(out)?)
        }
        WsCmdAction::History => {
            if let Some(op_id) = args.get("restore").and_then(|v| v.as_str()) {
                let out = restore_workspace_history(daemon, caller, ws_id, op_id)?;
                Ok(serde_json::to_value(out)?)
            } else {
                let entries = list_history(daemon.local_store().as_ref(), ws_id)?;
                Ok(json!({ "entries": entries }))
            }
        }
        WsCmdAction::Sync => {
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            match sync_workspace(daemon, caller, brain, token, ws_id, dry_run).await? {
                Ok(rep) => Ok(serde_json::to_value(rep)?),
                Err(preview) => Ok(serde_json::to_value(preview)?),
            }
        }
        WsCmdAction::Bundle => {
            let sub = args.get("subaction").and_then(|v| v.as_str()).unwrap_or("create");
            let info = daemon.workspace_info(ws_id)?;
            let eng = local_engine(daemon);
            if sub == "import" {
                let file = args
                    .get("file")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `file`"))?;
                let rep = import_bundle_file(&eng, caller, &info.repo_id, Path::new(file))?;
                Ok(serde_json::to_value(rep)?)
            } else {
                let revset = args.get("revset").and_then(|v| v.as_str()).unwrap_or("@");
                let file = args
                    .get("file")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `file`"))?;
                let rep = create_bundle_from_revset(
                    &eng,
                    caller,
                    &info.repo_id,
                    revset,
                    Path::new(file),
                    None,
                )?;
                Ok(serde_json::to_value(rep)?)
            }
        }
        WsCmdAction::Inspect => {
            let target_ws = args
                .get("target_ws_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `target_ws_id`"))?;
            let b = brain.ok_or_else(|| WorkstationError::brain_unreachable("inspect", "no brain configured"))?;
            b.workspace_snapshot(token, target_ws).await
        }
    }
}

// ─────────────────────────────── tree/disk/pull helpers ───────────────────────────────

fn import_pull_into_local_store(
    daemon: &WorkstationDaemon,
    pull: &SyncPullResponse,
    skip_unsynced_cids: &HashSet<ChangeId>,
) -> Result<()> {
    let store = daemon.local_store().as_ref();
    let raw_objs = if !pull.pack_stream.is_empty() {
        decode_pack_stream(&pull.pack_stream)?
    } else {
        pull.objects.clone()
    };

    let mut blobs_to_cache = Vec::new();
    for raw in raw_objs {
        let id = ObjectId::hash_bytes(&raw);
        if store.is_purged(&id)? || daemon.object_cache().is_purged(&id) {
            continue;
        }
        if !store.has_obj(&id)? {
            store.put_obj_verified(&id, &raw)?;
        }
        let _ = daemon.object_cache().ingest_object(id, &raw);
        if let Ok(WotObject::Blob(_)) = WotObject::from_cbor_bytes(&raw) {
            blobs_to_cache.push(id);
        }
    }
    for bid in blobs_to_cache {
        if let Ok(bytes) = read_blob_bytes(store, &bid) {
            let _ = daemon.object_cache().ingest_content(&bytes);
        }
    }

    let mut txn = RefTxn::new(store);
    for entry in &pull.main_entries {
        let key = main_seq_key(shard_for_ref(&pull.repo, "main"), &pull.repo, entry.main_seq);
        let val = MainSeqEntry {
            revision: entry.revision_id,
            tree: entry.tree_id,
            landed_ns: entry.landed_ns,
        };
        txn.batch
            .put(KvPartition::MainSeq, key, val.encode().to_vec());
    }
    if let Some(last) = pull.main_entries.last() {
        txn.advance(
            &pull.repo,
            "main",
            last.revision_id,
            "brain:sync",
            now_ns(),
            "sync_pull",
        )?;
    }

    for ch in &pull.change_heads {
        if skip_unsynced_cids.contains(&ch.change_id)
            && !matches!(ch.status, ChangeStatus::Landed | ChangeStatus::Dropped)
        {
            continue;
        }
        let mut revisions = match read_change_meta(store, &pull.repo, &ch.change_id)? {
            Some(old) => old.revisions,
            None => Vec::new(),
        };
        if !revisions.contains(&ch.rev_id) {
            revisions.push(ch.rev_id);
        }
        let meta = ChangeMeta {
            revisions,
            description: ch.description.clone(),
            owner_user_id: ch.owner_user_id.clone(),
            owner_via: ch.owner_via.clone(),
            approvals: ch.approvals.clone(),
            split_parent: ch.split_parent,
            status: ch.status,
            imported_from: ch.imported_from.clone(),
        };
        if ch.status != ChangeStatus::Dropped {
            txn.advance(
                &pull.repo,
                &change_ref_name(&ch.change_id),
                ch.rev_id,
                "brain:sync",
                now_ns(),
                "sync_pull",
            )?;
        }
        stage_change_meta(&mut txn.batch, &pull.repo, &ch.change_id, &meta)?;
    }
    store.kv_write_batch(txn.batch)?;
    Ok(())
}

fn collect_local_push_objects(
    store: &dyn StoreBackend,
    roots: &[ObjectId],
    stop_at: &HashSet<ObjectId>,
) -> Result<Vec<Vec<u8>>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut q: VecDeque<ObjectId> = roots.iter().copied().collect();
    let mut visited_revs = HashSet::new();

    while let Some(rev_id) = q.pop_front() {
        if rev_id == ObjectId::ZERO || stop_at.contains(&rev_id) || !visited_revs.insert(rev_id) {
            continue;
        }
        if push_raw(store, &mut seen, &mut out, &rev_id)?.is_none() {
            continue;
        }
        let rev = load_revision(store, &rev_id)?;
        collect_tree_closure(store, &rev.tree, &mut seen, &mut out)?;
        for &p in rev.parents.iter().chain(rev.predecessors.iter()) {
            if !visited_revs.contains(&p) && !stop_at.contains(&p) {
                q.push_back(p);
            }
        }
    }
    Ok(out)
}

fn push_raw(
    store: &dyn StoreBackend,
    seen: &mut HashSet<ObjectId>,
    out: &mut Vec<Vec<u8>>,
    id: &ObjectId,
) -> Result<Option<Vec<u8>>> {
    if *id == ObjectId::ZERO || !seen.insert(*id) {
        return Ok(None);
    }
    match store.get_obj(id) {
        Ok(raw) => {
            out.push(raw.clone());
            Ok(Some(raw))
        }
        Err(StoreError::Purged(_)) | Err(StoreError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn collect_tree_closure(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    seen: &mut HashSet<ObjectId>,
    out: &mut Vec<Vec<u8>>,
) -> Result<()> {
    if push_raw(store, seen, out, tree_id)?.is_none() {
        return Ok(());
    }
    let Ok(tree) = load_tree(store, tree_id) else {
        return Ok(());
    };
    for e in &tree.entries {
        let EntryId::Wot(eid) = e.id else { continue };
        match e.kind {
            EntryKind::Tree => collect_tree_closure(store, &eid, seen, out)?,
            EntryKind::File | EntryKind::Exec | EntryKind::Symlink => {
                if let Some(raw) = push_raw(store, seen, out, &eid)?
                    && let Ok(WotObject::Blob(wot_model::BlobObject::Chunked { chunks, .. })) =
                        WotObject::from_cbor_bytes(&raw)
                {
                    for c in chunks {
                        let _ = push_raw(store, seen, out, &c.chunk_id)?;
                    }
                }
            }
            EntryKind::Conflict => {
                if push_raw(store, seen, out, &eid)?.is_some()
                    && let Ok(c) = load_conflict(store, &eid)
                {
                    for s in c.removes.iter().chain(c.adds.iter()) {
                        if let EntryId::Wot(sid) = s.id
                            && matches!(s.kind, EntryKind::File | EntryKind::Exec | EntryKind::Symlink)
                        {
                            let _ = push_raw(store, seen, out, &sid)?;
                        }
                    }
                }
            }
            EntryKind::Gitlink => {}
        }
    }
    Ok(())
}

fn collect_mount_entries(
    daemon: &WorkstationDaemon,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut Vec<MountEntry>,
    opaque: &mut BTreeSet<String>,
) -> Result<()> {
    let store = daemon.local_store().as_ref();
    let tree = match load_tree(store, tree_id) {
        Ok(t) => t,
        Err(wot_merge::MergeError::Store(StoreError::NotFound(_))) => {
            if !prefix.is_empty() {
                opaque.insert(prefix.to_owned());
            }
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };

    if tree.entries.is_empty() && !prefix.is_empty() {
        out.push(MountEntry {
            path: prefix.to_owned(),
            kind: MountEntryKind::EmptyDir,
        });
        return Ok(());
    }

    for e in &tree.entries {
        let name = String::from_utf8_lossy(&e.name);
        let child = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let EntryId::Wot(eid) = e.id else { continue };
        match e.kind {
            EntryKind::Tree => {
                collect_mount_entries(daemon, &eid, &child, out, opaque)?;
            }
            EntryKind::File | EntryKind::Exec => {
                out.push(MountEntry {
                    path: child,
                    kind: MountEntryKind::File {
                        blob: eid,
                        exec: e.kind == EntryKind::Exec,
                    },
                });
            }
            EntryKind::Symlink => {
                if let Ok(bytes) = read_blob_bytes(store, &eid) {
                    let target = String::from_utf8_lossy(&bytes).into_owned();
                    out.push(MountEntry {
                        path: child,
                        kind: MountEntryKind::Symlink { target },
                    });
                }
            }
            EntryKind::Conflict | EntryKind::Gitlink => {}
        }
    }
    Ok(())
}

fn build_base_entries_from_disk(
    ws_root: &Path,
    manifest: &BTreeMap<String, ObjectId>,
    entries: &[MountEntry],
) -> Result<BTreeMap<String, BaseEntry>> {
    let mut base = BTreeMap::new();
    for e in entries {
        match &e.kind {
            MountEntryKind::File { exec, .. } => {
                if let Some(blob_id) = manifest.get(&e.path) {
                    let full = ws_root.join(&e.path);
                    if let Ok(meta) = fs::symlink_metadata(&full) {
                        base.insert(
                            e.path.clone(),
                            BaseEntry::File {
                                id: *blob_id,
                                size: meta.len(),
                                exec: *exec,
                                mtime_ns: mtime_ns_of(&meta),
                            },
                        );
                    }
                }
            }
            MountEntryKind::Symlink { target } => {
                let full = ws_root.join(&e.path);
                if fs::symlink_metadata(&full).is_ok() {
                    base.insert(
                        e.path.clone(),
                        BaseEntry::Symlink {
                            target: target.clone(),
                        },
                    );
                }
            }
            MountEntryKind::EmptyDir => {}
        }
    }
    Ok(base)
}

fn mtime_ns_of(meta: &fs::Metadata) -> Option<i64> {
    let d = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos()).ok()
}

pub(crate) fn sync_working_copy_to_tree(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo: &str,
    current_cid: ChangeId,
    tree_id: &ObjectId,
) -> Result<()> {
    let info = daemon.workspace_info(ws_id)?;
    sync_working_copy_to_tree_with_seq(daemon, ws_id, repo, current_cid, tree_id, info.main_seq)
}

pub(crate) fn sync_working_copy_to_tree_with_seq(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo: &str,
    current_cid: ChangeId,
    tree_id: &ObjectId,
    main_seq: u64,
) -> Result<()> {
    let info = daemon.workspace_info(ws_id)?;
    let store = daemon.local_store().as_ref();
    let flat = flatten_tree_entries(store, tree_id, "")?;
    let host = HostFs::detect(&info.ws_root);

    let mut open_ids = Vec::new();
    let mut agent_changes = BTreeSet::new();
    for (cid, meta) in scan_change_metas(store, repo)? {
        if matches!(
            meta.status,
            ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent
        ) {
            open_ids.push(cid);
        }
        if meta
            .owner_via
            .iter()
            .any(|v| v.kind == PrincipalKind::AgentSession)
        {
            agent_changes.insert(cid);
        }
    }
    open_ids.push(current_cid);
    let open_idx = OpenChangeIndex::from_ids(open_ids);

    let mut desired_paths: BTreeSet<String> = BTreeSet::new();
    let mut desired_sidecars: BTreeSet<String> = BTreeSet::new();
    let mut new_base = BTreeMap::new();
    let mut symlink_fallbacks = Vec::new();

    // Pre-check case collisions on case-insensitive hosts (§4.3).
    let mut colliding = HashSet::new();
    if host.case_insensitive {
        let raw: Vec<&[u8]> = flat.keys().map(String::as_bytes).collect();
        for c in detect_case_collisions(raw) {
            if let wot_model::CaseCollision::FoldCollision { paths, .. } = c {
                for p in paths {
                    colliding.insert(p);
                }
            }
        }
    }

    for (path, entry) in &flat {
        if validate_repo_path(path).is_err()
            || colliding.contains(path)
            || (host.windows_rules && check_windows_unsafe(path).is_some())
            || info.acl_deny_prefixes.iter().any(|p| under_prefix(path, p))
            || info
                .sparse_paths
                .as_ref()
                .is_some_and(|sp| !sp.iter().any(|p| under_prefix(path, p)))
        {
            continue;
        }
        if entry.kind == EntryKind::Tree && is_opaque_subtree(store, &entry.id) {
            continue;
        }
        desired_paths.insert(path.clone());
    }

    // Remove deleted files and stale `.wot-conflict.*` sidecars from `base_entries`.
    for old_path in info.base_entries.keys() {
        if !desired_paths.contains(old_path)
            && !info.scratch_paths.iter().any(|p| under_prefix(old_path, p))
            && !info.unmounted_prefixes.iter().any(|p| under_prefix(old_path, p))
        {
            let full = info.ws_root.join(old_path);
            let _ = fs::remove_file(&full);
        }
        let sc = sidecar_rel_path(old_path);
        let sc_full = info.ws_root.join(&sc);
        if sc_full.exists() && !desired_sidecars.contains(&sc) {
            let _ = fs::remove_file(&sc_full);
        }
    }

    // Materialize files/dirs/conflicts (never hardlinks!).
    for (path, entry) in &flat {
        if !desired_paths.contains(path) {
            continue;
        }
        let dst = info.ws_root.join(path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }

        match (entry.kind, entry.id) {
            (EntryKind::Tree, _) => {
                fs::create_dir_all(&dst)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                let exec = entry.kind == EntryKind::Exec;
                let unchanged = info.base_entries.get(path).is_some_and(|b| {
                    matches!(b, BaseEntry::File { id, exec: bex, .. } if *id == blob_id && *bex == exec)
                        && dst.exists()
                });
                if unchanged && let Some(prev_b) = info.base_entries.get(path) {
                    new_base.insert(path.clone(), prev_b.clone());
                    continue;
                }
                let _ = fs::remove_file(&dst);
                if store.is_purged(&blob_id)? || daemon.object_cache().is_purged(&blob_id) {
                    fs::write(&dst, PURGED_STUB)?;
                } else {
                    let cache_path = match daemon.object_cache().content_path(&blob_id) {
                        Ok(p) => p,
                        Err(_) => {
                            let bytes = read_blob_bytes(store, &blob_id)?;
                            let ingested = daemon.object_cache().ingest_content(&bytes)?;
                            daemon.object_cache().content_path(&ingested)?
                        }
                    };
                    clone_file_with(&cache_path, &dst, ClonePolicy::Auto)?;
                    set_exec_mode(&dst, exec)?;
                }
                if let Ok(meta) = fs::symlink_metadata(&dst) {
                    new_base.insert(
                        path.clone(),
                        BaseEntry::File {
                            id: blob_id,
                            size: meta.len(),
                            exec,
                            mtime_ns: mtime_ns_of(&meta),
                        },
                    );
                }
            }
            (EntryKind::Symlink, EntryId::Wot(blob_id)) => {
                let target_bytes = read_blob_bytes(store, &blob_id)?;
                let target = String::from_utf8_lossy(&target_bytes).into_owned();
                if validate_symlink_target(path, target_bytes.as_slice()).is_err() {
                    continue;
                }
                let _ = fs::remove_file(&dst);
                if create_native_symlink(&target, &dst).is_err() {
                    fs::write(&dst, target.as_bytes())?;
                    symlink_fallbacks.push(path.clone());
                }
                new_base.insert(path.clone(), BaseEntry::Symlink { target });
            }
            (EntryKind::Conflict, EntryId::Wot(conflict_id)) => {
                let conflict = load_conflict(store, &conflict_id)?;
                let ctx = ViewerContext::for_user(Some(current_cid))
                    .with_open_changes(&open_idx)
                    .with_agent_changes(&agent_changes);
                match render_conflict(store, path.as_bytes(), &conflict, &ctx)? {
                    RenderedConflict::InlineMarkers {
                        content,
                        executable,
                    } => {
                        let _ = fs::remove_file(&dst);
                        fs::write(&dst, &content)?;
                        set_exec_mode(&dst, executable)?;
                        let _ = fs::remove_file(info.ws_root.join(sidecar_rel_path(path)));
                    }
                    RenderedConflict::Sidecar { sidecar_bytes, .. } => {
                        let sc_rel = sidecar_rel_path(path);
                        desired_sidecars.insert(sc_rel.clone());
                        fs::write(info.ws_root.join(sc_rel), &sidecar_bytes)?;
                    }
                }
            }
            _ => {}
        }
    }

    // Also remove any lingering sidecars for resolved paths.
    for path in flat.keys() {
        let sc = sidecar_rel_path(path);
        if !desired_sidecars.contains(&sc) {
            let full = info.ws_root.join(&sc);
            if full.exists() {
                let _ = fs::remove_file(full);
            }
        }
    }

    daemon.update_workspace_runtime(ws_id, new_base, symlink_fallbacks, main_seq)?;
    Ok(())
}

fn under_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    !p.is_empty() && (path == p || path.starts_with(&format!("{p}/")))
}

fn is_opaque_subtree(store: &dyn StoreBackend, id: &EntryId) -> bool {
    match id {
        EntryId::Wot(tid) => !store.has_obj(tid).unwrap_or(false),
        EntryId::GitOid(_) | EntryId::GitSha256(_) => true,
    }
}

#[cfg(unix)]
fn set_exec_mode(path: &Path, exec: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }))
}

#[cfg(not(unix))]
fn set_exec_mode(path: &Path, _exec: bool) -> std::io::Result<()> {
    let mut p = fs::metadata(path)?.permissions();
    p.set_readonly(false);
    fs::set_permissions(path, p)
}

fn create_native_symlink(target: &str, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dst)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, dst)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, dst);
        Err(std::io::Error::other("symlinks unsupported"))
    }
}

// ─────────────────────────────── read-only overlay for --dry-run ───────────────────────────────

type OverlayKvMap = std::sync::RwLock<BTreeMap<(KvPartition, Vec<u8>), Option<Vec<u8>>>>;

/// Read-through, non-persisting `StoreBackend` so `--dry-run` previews make **0 mutations** to
/// `local_store` (even during `three_way_merge_trees`).
struct ReadOnlyOverlayStore<'a> {
    base: &'a dyn StoreBackend,
    pending_objs: std::sync::RwLock<BTreeMap<ObjectId, Vec<u8>>>,
    pending_kv: OverlayKvMap,
}

impl<'a> ReadOnlyOverlayStore<'a> {
    fn new(base: &'a dyn StoreBackend) -> Self {
        Self {
            base,
            pending_objs: std::sync::RwLock::new(BTreeMap::new()),
            pending_kv: std::sync::RwLock::new(BTreeMap::new()),
        }
    }
}

impl StoreBackend for ReadOnlyOverlayStore<'_> {
    fn put_obj(&self, bytes: &[u8]) -> std::result::Result<ObjectId, StoreError> {
        let id = ObjectId::hash_bytes(bytes);
        if self.base.is_purged(&id)? {
            return Err(StoreError::Purged(id));
        }
        if !self.base.has_obj(&id)? {
            self.pending_objs
                .write()
                .expect("ro lock")
                .insert(id, bytes.to_vec());
        }
        Ok(id)
    }

    fn get_obj(&self, id: &ObjectId) -> std::result::Result<Vec<u8>, StoreError> {
        if self.base.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        if let Some(v) = self.pending_objs.read().expect("ro lock").get(id) {
            return Ok(v.clone());
        }
        self.base.get_obj(id)
    }

    fn has_obj(&self, id: &ObjectId) -> std::result::Result<bool, StoreError> {
        if self.base.is_purged(id)? {
            return Ok(false);
        }
        if self.pending_objs.read().expect("ro lock").contains_key(id) {
            return Ok(true);
        }
        self.base.has_obj(id)
    }

    fn delete_obj(&self, id: &ObjectId) -> std::result::Result<bool, StoreError> {
        Ok(self.pending_objs.write().expect("ro lock").remove(id).is_some())
    }

    fn list_ids(&self) -> std::result::Result<Vec<ObjectId>, StoreError> {
        let mut ids: BTreeSet<ObjectId> = self.base.list_ids()?.into_iter().collect();
        ids.extend(self.pending_objs.read().expect("ro lock").keys().copied());
        Ok(ids.into_iter().collect())
    }

    fn kv_get(&self, p: KvPartition, k: &[u8]) -> std::result::Result<Option<Vec<u8>>, StoreError> {
        if let Some(v) = self.pending_kv.read().expect("ro kv lock").get(&(p, k.to_vec())) {
            return Ok(v.clone());
        }
        self.base.kv_get(p, k)
    }

    fn kv_put(&self, p: KvPartition, k: &[u8], v: &[u8]) -> std::result::Result<(), StoreError> {
        self.pending_kv
            .write()
            .expect("ro kv lock")
            .insert((p, k.to_vec()), Some(v.to_vec()));
        Ok(())
    }

    fn kv_delete(&self, p: KvPartition, k: &[u8]) -> std::result::Result<bool, StoreError> {
        let existed = self.kv_get(p, k)?.is_some();
        self.pending_kv
            .write()
            .expect("ro kv lock")
            .insert((p, k.to_vec()), None);
        Ok(existed)
    }

    fn kv_cas(
        &self,
        p: KvPartition,
        k: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> std::result::Result<(), StoreError> {
        let cur = self.kv_get(p, k)?;
        if cur.as_deref() != expected {
            return Err(StoreError::CasMismatch {
                partition: p,
                current: cur,
            });
        }
        self.pending_kv
            .write()
            .expect("ro kv lock")
            .insert((p, k.to_vec()), new_value.map(ToOwned::to_owned));
        Ok(())
    }

    fn kv_prefix_scan(
        &self,
        p: KvPartition,
        prefix: &[u8],
    ) -> std::result::Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError> {
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> = self
            .base
            .kv_prefix_scan(p, prefix)?
            .into_iter()
            .collect();
        for ((part, key), val) in self.pending_kv.read().expect("ro kv lock").iter() {
            if *part == p && key.starts_with(prefix) {
                match val {
                    Some(v) => {
                        map.insert(key.clone(), v.clone());
                    }
                    None => {
                        map.remove(key);
                    }
                }
            }
        }
        Ok(map.into_iter().collect())
    }

    fn kv_write_batch(&self, batch: wot_store::WriteBatch) -> std::result::Result<(), StoreError> {
        let mut g = self.pending_kv.write().expect("ro kv lock");
        for op in batch.ops {
            match op {
                wot_store::BatchOp::Put {
                    partition,
                    key,
                    value,
                } => {
                    g.insert((partition, key), Some(value));
                }
                wot_store::BatchOp::Delete { partition, key } => {
                    g.insert((partition, key), None);
                }
            }
        }
        Ok(())
    }
}

/// Silence unused import warnings for `change_meta_key` if not directly used here.
#[allow(dead_code)]
fn _unused_ref(_: &[u8]) {
    let _ = change_meta_key;
}
