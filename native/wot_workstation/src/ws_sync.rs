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
use similar::{ChangeTag, TextDiff};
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
use wot_cache_mount::plain::{BaseEntry, ChangeKind, ScanOptions, scan_workspace_changes};
use wot_merge::{
    MergeBaseSpec, MergeContext, RenderedConflict, ResolveChoice, RevisionOrTree, ViewerContext,
    compute_changed_entries, format_conflict_side_label, load_conflict, load_revision, load_tree,
    read_blob_bytes, render_conflict, three_way_merge_trees,
};
use wot_model::{
    ChangeId, ChangeStatus, ChangedOp, CoAuthor, ConflictRole, ConflictSide, EntryId, EntryKind,
    IntKeyMap, OpenChangeIndex, PrincipalKind, Provenance, RevisionObject, SessionContext,
    Timestamps, TreeEntry, TreeObject, WotObject, check_windows_unsafe, detect_case_collisions,
    validate_repo_path, validate_symlink_target,
};
use wot_proto::{
    AtSelector, ConflictChoice as WireConflictChoice, Frame, FrameError, FrameLimits,
    MAX_STREAM_CHUNK, ObjectId, WireError, WireErrorCode, WireOp, WireReply, WireRequest,
    WireVerdict, WsCmdAction, try_decode_frame,
};
use wot_revset::{EvalContext, eval_revset};
use wot_store::fjall_kv::{
    MainSeqEntry, change_ids_rev_key, change_meta_key, main_seq_key, ws_rec_key,
};
use wot_store::{KvPartition, StoreBackend, StoreError, object_children, shard_for_ref};
use wot_vcs::sync::{
    BundleCreateOptions, ImportedChangeResult, SyncChangeHeadRef, SyncPullResponse, SyncPushChange,
    SyncPushRequest, SyncPushResponse, bundle_import_changes, decode_pack_stream,
    encode_pack_stream, sync_pull, sync_push,
};
use wot_vcs::traits::{ChangeMeta, VcsConfig, change_ref_name, main_tip, read_change_meta, scan_change_metas, stage_change_meta};
use wot_vcs::{At, ChangedView, LogEntry, RefTxn, WotVcsEngine, cid_str, principal_of};

use crate::bundle::{
    create_bundle_from_revset_with_ctx, import_bundle_file_with_opts,
};
use crate::daemon::{
    WorkspaceRegistration, WorkstationDaemon, build_tree_from_flat, check_agent_write_path,
    flatten_tree_entries, is_conflict_sidecar_path, load_repo_scratch_paths, merge_scratch_paths,
    protected_matcher_for_repo, read_change_tip, read_file_nofollow,
    read_persisted_workspace_runtime, scan_existing_base_entries, short_k_to_z_prefix,
    sidecar_rel_path,
};
use crate::local_ops::{
    ChangeSnapshotState, LocalRestoreOutcome, UndoRedoDryRunReport, WsStateRecord, WsStateSnapshot,
    apply_redo_with_live, apply_restore_with_live, apply_undo_with_live,
    check_restore_constraints, collect_all_local_ops_roots, diff_trees_written_removed,
    expected_snapshot_at_cursor, find_op_row_by_prefix, list_history, peek_redo_row,
    peek_undo_row, read_active_op_seq, read_ws_state, record_op, snapshots_differ,
    write_cursor_snapshot, write_ws_state,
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

    fn drop_change<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn search<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn symbols<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn symbols_ingest<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        at: AtSelector,
        scip_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn map<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn impact<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>>;

    fn resolve_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<SessionContext>>;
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

const MAX_STREAM_FOLLOWUP_CHUNKS: u64 = 1024;

#[derive(Debug, Clone)]
enum BrainTransport {
    Tls {
        addr: String,
        server_name: String,
        tls_config: Arc<ClientConfig>,
    },
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

/// Real TLS 1.3 (and local Unix domain socket) brain client (`tokio-rustls` pinned to
/// `brain_ed25519_pubkey` for TCP, §5.1, §21.1).
#[derive(Debug, Clone)]
pub struct TlsBrainClient {
    transport: BrainTransport,
    limits: FrameLimits,
}

impl TlsBrainClient {
    /// Construct a new TLS 1.3 client pinning `brain_pubkey` (ZERO plaintext TCP fallback).
    pub fn new(addr: impl Into<String>, brain_pubkey: [u8; 32]) -> Result<Self> {
        let tls_config = Arc::new(build_pinned_tls_client_config(brain_pubkey)?);
        Ok(Self {
            transport: BrainTransport::Tls {
                addr: addr.into(),
                server_name: "wot-brain".to_owned(),
                tls_config,
            },
            limits: FrameLimits::default(),
        })
    }

    /// Construct a brain client talking directly to a local Unix domain socket (same-host daemon).
    pub fn new_unix(sock_path: impl Into<PathBuf>) -> Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                transport: BrainTransport::UnixSocket(sock_path.into()),
                limits: FrameLimits::default(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            Err(WorkstationError::Config(
                "Unix domain sockets are not supported on this platform".into(),
            ))
        }
    }

    /// Execute one control/stream wire operation against the brain (supporting both authenticated
    /// session calls and unauthenticated challenge/login calls).
    ///
    /// Automatically chunks outbound payloads larger than [`MAX_STREAM_CHUNK`] and concatenates
    /// inbound `stream_chunks` / `chunks` follow-up frames on the same connection (`req_id` verified).
    pub async fn call_op_raw(
        &self,
        action_name: &str,
        token: Option<&str>,
        op: WireOp,
        payload: Vec<u8>,
    ) -> Result<(serde_json::Value, Vec<u8>)> {
        match &self.transport {
            BrainTransport::Tls {
                addr,
                server_name,
                tls_config,
            } => {
                let tcp = TcpStream::connect(addr).await.map_err(|e| {
                    WorkstationError::brain_unreachable(action_name, &format!("{addr}: {e}"))
                })?;
                let sni = ServerName::try_from(server_name.clone())
                    .map_err(|e| WorkstationError::Tls(format!("invalid server name: {e}")))?;
                let connector = TlsConnector::from(Arc::clone(tls_config));
                let mut stream = connector.connect(sni, tcp).await.map_err(|e| {
                    WorkstationError::Tls(format!("TLS 1.3 handshake/pinning failed: {e}"))
                })?;
                round_trip_wire_stream(&mut stream, action_name, token, op, payload, self.limits)
                    .await
            }
            #[cfg(unix)]
            BrainTransport::UnixSocket(path) => {
                let mut stream = tokio::net::UnixStream::connect(path).await.map_err(|e| {
                    WorkstationError::brain_unreachable(
                        action_name,
                        &format!("{}: {e}", path.display()),
                    )
                })?;
                round_trip_wire_stream(&mut stream, action_name, token, op, payload, self.limits)
                    .await
            }
        }
    }

    async fn call_op(
        &self,
        action_name: &str,
        token: &str,
        op: WireOp,
        payload: Vec<u8>,
    ) -> Result<(serde_json::Value, Vec<u8>)> {
        self.call_op_raw(action_name, Some(token), op, payload)
            .await
    }
}

async fn round_trip_wire_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    action_name: &str,
    token: Option<&str>,
    op: WireOp,
    payload: Vec<u8>,
    limits: FrameLimits,
) -> Result<(serde_json::Value, Vec<u8>)> {
    let req_id = ChangeId::new_v7().as_uuid().to_string();
    let req = WireRequest::new(&req_id, token.map(ToOwned::to_owned), op);
    if payload.len() <= MAX_STREAM_CHUNK {
        let frame = Frame::from_header(&req, payload, limits)?;
        write_tls_frame(stream, &frame, limits).await?;
    } else {
        let chunks: Vec<&[u8]> = payload.chunks(MAX_STREAM_CHUNK).collect();
        if chunks.len() as u64 > MAX_STREAM_FOLLOWUP_CHUNKS {
            return Err(WorkstationError::Model(format!(
                "outbound payload chunk count {} exceeds max {}",
                chunks.len(),
                MAX_STREAM_FOLLOWUP_CHUNKS
            )));
        }
        let mut hdr_val = serde_json::to_value(&req)?;
        if let Some(obj) = hdr_val.as_object_mut() {
            obj.insert("stream_chunks".to_owned(), json!(chunks.len()));
        }
        let frame0 = Frame::from_header(&hdr_val, Vec::new(), limits)?;
        write_tls_frame(stream, &frame0, limits).await?;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let chunk_hdr = json!({
                "v": 1,
                "req_id": req_id,
                "chunk_idx": idx,
                "encoding": "raw",
            });
            let f = Frame::from_header(&chunk_hdr, chunk.to_vec(), limits)?;
            write_tls_frame(stream, &f, limits).await?;
        }
    }

    let mut buf = Vec::new();
    let resp_frame = read_tls_frame(stream, &mut buf, limits)
        .await?
        .ok_or_else(|| WorkstationError::brain_unreachable(action_name, "brain closed TLS stream"))?;
    let reply: WireReply<serde_json::Value> = resp_frame.header_as()?;
    reply
        .validate()
        .map_err(|e| WorkstationError::Model(e.to_string()))?;
    if reply.req_id != req_id {
        return Err(WorkstationError::Model(format!(
            "brain reply req_id `{}` did not match `{req_id}`",
            reply.req_id
        )));
    }
    if !reply.ok {
        let err = reply.err.unwrap_or_else(|| {
            WireError::new(WireErrorCode::BrainUnreachable, "unknown brain error")
        });
        return Err(WorkstationError::domain(err.code, err.msg));
    }

    let data = reply.data.unwrap_or(serde_json::Value::Null);
    let mut full_payload = resp_frame.raw_payload;
    let followup_chunks = data
        .get("stream_chunks")
        .or_else(|| data.get("chunks"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if followup_chunks > MAX_STREAM_FOLLOWUP_CHUNKS {
        return Err(WorkstationError::Model(format!(
            "inbound stream_chunks {followup_chunks} exceeds max {MAX_STREAM_FOLLOWUP_CHUNKS}"
        )));
    }
    for expected_idx in 0..followup_chunks {
        let chunk_frame = read_tls_frame(stream, &mut buf, limits)
            .await?
            .ok_or_else(|| {
                WorkstationError::brain_unreachable(action_name, "brain closed stream mid-chunk")
            })?;
        let chunk_reply: WireReply<serde_json::Value> = chunk_frame.header_as()?;
        chunk_reply
            .validate()
            .map_err(|e| WorkstationError::Model(e.to_string()))?;
        if chunk_reply.req_id != req_id {
            return Err(WorkstationError::Model(format!(
                "chunk follow-up req_id `{}` did not match `{req_id}`",
                chunk_reply.req_id
            )));
        }
        if !chunk_reply.ok {
            let err = chunk_reply.err.unwrap_or_else(|| {
                WireError::new(WireErrorCode::BrainUnreachable, "chunk stream error")
            });
            return Err(WorkstationError::domain(err.code, err.msg));
        }
        if let Some(cd) = &chunk_reply.data
            && let Some(idx) = cd.get("chunk_idx").and_then(|v| v.as_u64())
            && idx != expected_idx
        {
            return Err(WorkstationError::Model(format!(
                "expected chunk_idx {expected_idx}, got {idx}"
            )));
        }
        full_payload.extend_from_slice(&chunk_frame.raw_payload);
    }

    Ok((data, full_payload))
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
            let (data, payload) = self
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
            let mut resp: SyncPullResponse = serde_json::from_value(data)?;
            if !payload.is_empty() && resp.pack_stream.is_empty() {
                if resp.objects.is_empty()
                    && let Ok(objs) = decode_pack_stream(&payload)
                {
                    resp.objects = objs;
                }
                resp.pack_stream = payload;
            }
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
                        rebase_onto_main: req.rebase_onto_main,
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
                        upload_ids: Vec::new(),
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

    fn drop_change<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op(
                    "drop",
                    token,
                    WireOp::DropChange {
                        repo: repo.to_owned(),
                        change_id: change_id.as_uuid(),
                    },
                    Vec::new(),
                )
                .await?;
            Ok(data)
        })
    }

    fn search<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let repo = req_json_str(args, "repo")?;
            let regex = args
                .get("regex")
                .or_else(|| args.get("pattern"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    WorkstationError::domain(WireErrorCode::PathInvalid, "missing `regex`")
                })?
                .to_owned();
            let at = parse_wire_at_selector(args)?;
            let op = WireOp::Search {
                repo,
                regex,
                at,
                fixed_strings: opt_json_field(args, "fixed_strings")?,
                paths: opt_json_field(args, "paths")?,
                limit: opt_json_field(args, "limit")?,
                cursor: opt_json_field(args, "cursor")?,
                overlay: args.get("overlay").filter(|v| !v.is_null()).cloned(),
            };
            let (data, _) = self.call_op("search", token, op, Vec::new()).await?;
            Ok(data)
        })
    }

    fn symbols<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let repo = req_json_str(args, "repo")?;
            let name = args
                .get("name")
                .or_else(|| args.get("query"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let at = parse_wire_at_selector(args)?;
            let op = WireOp::Symbols {
                repo,
                name,
                at,
                prefix: opt_json_field(args, "prefix")?,
                kind: opt_json_field(args, "kind")?,
                role: opt_json_field(args, "role")?,
                paths: opt_json_field(args, "paths")?,
                limit: opt_json_field(args, "limit")?,
                cursor: opt_json_field(args, "cursor")?,
                overlay: args.get("overlay").filter(|v| !v.is_null()).cloned(),
            };
            let (data, _) = self.call_op("symbols", token, op, Vec::new()).await?;
            Ok(data)
        })
    }

    fn symbols_ingest<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        at: AtSelector,
        scip_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let op = WireOp::SymbolsIngest {
                repo: repo.to_owned(),
                at,
                scip_b64: None,
            };
            let (data, _) = self
                .call_op("symbols_ingest", token, op, scip_bytes.to_vec())
                .await?;
            Ok(data)
        })
    }

    fn map<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let repo = req_json_str(args, "repo")?;
            let at = parse_wire_at_selector(args)?;
            let op = WireOp::Map {
                repo,
                at,
                paths: opt_json_field(args, "paths")?,
                depth: opt_json_field(args, "depth")?,
                detail: opt_json_field(args, "detail")?,
                budget_tokens: opt_json_field(args, "budget_tokens")?,
                compare: opt_json_field(args, "compare")?,
                refresh: opt_json_field(args, "refresh")?,
                overlay: args.get("overlay").filter(|v| !v.is_null()).cloned(),
            };
            let (data, _) = self.call_op("map", token, op, Vec::new()).await?;
            Ok(data)
        })
    }

    fn impact<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            let repo = req_json_str(args, "repo")?;
            let at = parse_wire_at_selector(args)?;
            let op = WireOp::Impact {
                repo,
                at,
                symbols: opt_json_field(args, "symbols")?,
                paths: opt_json_field(args, "paths")?,
                from: opt_json_field(args, "from")?,
                to: opt_json_field(args, "to")?,
                direction: opt_json_field(args, "direction")?,
                depth: opt_json_field(args, "depth")?,
                limit: opt_json_field(args, "limit")?,
                cursor: opt_json_field(args, "cursor")?,
                budget_tokens: opt_json_field(args, "budget_tokens")?,
                include_heuristic: opt_json_field(args, "include_heuristic")?,
                cold_index: opt_json_field(args, "cold_index")?,
                overlay: args.get("overlay").filter(|v| !v.is_null()).cloned(),
            };
            let (data, _) = self.call_op("impact", token, op, Vec::new()).await?;
            Ok(data)
        })
    }

    fn resolve_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<SessionContext>> {
        Box::pin(async move {
            let (data, _) = self
                .call_op("auth_me", token, WireOp::AuthMe {}, Vec::new())
                .await?;
            let sc_val = data.get("session_context").ok_or_else(|| {
                WorkstationError::domain(
                    WireErrorCode::Unauthenticated,
                    "brain auth_me response missing session_context",
                )
            })?;
            let ctx: SessionContext = serde_json::from_value(sc_val.clone()).map_err(|e| {
                WorkstationError::domain(
                    WireErrorCode::Unauthenticated,
                    format!("invalid session_context from brain: {e}"),
                )
            })?;
            if ctx.revoked || now_ns() >= ctx.expires_ns {
                return Err(WorkstationError::domain(
                    WireErrorCode::Unauthenticated,
                    "session is revoked or expired",
                ));
            }
            Ok(ctx)
        })
    }
}

fn req_json_str(args: &serde_json::Value, key: &str) -> Result<String> {
    args.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::PathInvalid, format!("missing `{key}`"))
        })
}

fn opt_json_field<T: serde::de::DeserializeOwned>(
    args: &serde_json::Value,
    key: &str,
) -> Result<Option<T>> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| {
            WorkstationError::domain(WireErrorCode::PathInvalid, format!("invalid `{key}`: {e}"))
        }),
    }
}

fn parse_wire_at_selector(args: &serde_json::Value) -> Result<AtSelector> {
    match args
        .get("at")
        .or_else(|| args.get("rev"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None | Some("main") => Ok(AtSelector::MainTip),
        Some(raw) => raw.parse::<AtSelector>().map_err(|e| {
            WorkstationError::domain(WireErrorCode::PathInvalid, format!("invalid `at`: {e}"))
        }),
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
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(token)
            .cloned()
            .ok_or_else(|| {
                WorkstationError::domain(WireErrorCode::Unauthenticated, "unknown session token")
            })
    }

    fn engine(&self) -> WotVcsEngine<'_> {
        let cfg = self
            .cfg
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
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

    fn drop_change<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("drop")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            Ok(eng.drop_change(&caller, repo, &change_id)?)
        })
    }

    fn search<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("search")?;
            let caller = self.caller(token)?;
            let eng = self.engine().with_read_only(true);
            let mut normalized = args.clone();
            if let Some(obj) = normalized.as_object_mut()
                && !obj.contains_key("regex")
                && let Some(pat) = obj.get("pattern").cloned()
            {
                obj.insert("regex".to_owned(), pat);
            }
            Ok(eng.api_call("search", &caller, normalized, &[])?.data)
        })
    }

    fn symbols<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("symbols")?;
            let caller = self.caller(token)?;
            let eng = self.engine().with_read_only(true);
            let mut normalized = args.clone();
            if let Some(obj) = normalized.as_object_mut()
                && !obj.contains_key("name")
                && let Some(q) = obj.get("query").cloned()
            {
                obj.insert("name".to_owned(), q);
            }
            Ok(eng.api_call("symbols", &caller, normalized, &[])?.data)
        })
    }

    fn symbols_ingest<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        at: AtSelector,
        scip_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("symbols_ingest")?;
            let caller = self.caller(token)?;
            let eng = self.engine();
            let at_vcs: At = at.to_string().parse()?;
            let rep = eng.symbols_ingest(&caller, repo, &at_vcs, scip_bytes)?;
            Ok(serde_json::to_value(rep)?)
        })
    }

    fn map<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("map")?;
            let caller = self.caller(token)?;
            let eng = self.engine().with_read_only(true);
            Ok(eng.api_call("map", &caller, args.clone(), &[])?.data)
        })
    }

    fn impact<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            self.require_connected("impact")?;
            let caller = self.caller(token)?;
            let eng = self.engine().with_read_only(true);
            Ok(eng.api_call("impact", &caller, args.clone(), &[])?.data)
        })
    }

    fn resolve_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<SessionContext>> {
        Box::pin(async move {
            self.require_connected("auth_me")?;
            let ctx = self.caller(token)?;
            if ctx.revoked || now_ns() >= ctx.expires_ns {
                return Err(WorkstationError::domain(
                    WireErrorCode::Unauthenticated,
                    "session is revoked or expired",
                ));
            }
            Ok(ctx)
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
                            let Ok(hdr_val) = frame.header_as::<serde_json::Value>() else { return; };
                            let Ok(req) = serde_json::from_value::<WireRequest>(hdr_val.clone()) else { return; };
                            let tok = req.token.clone().unwrap_or_default();
                            let req_id = req.req_id.clone();
                            let mut inbound_payload = frame.raw_payload;
                            let inbound_chunks = hdr_val
                                .get("stream_chunks")
                                .or_else(|| hdr_val.get("bao_chunks"))
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            if inbound_chunks > MAX_STREAM_FOLLOWUP_CHUNKS {
                                let reply: WireReply<serde_json::Value> = WireReply::err_code(
                                    &req_id,
                                    WireErrorCode::PathInvalid,
                                    "too many inbound stream chunks",
                                );
                                if let Ok(resp) = Frame::from_header(&reply, Vec::new(), limits) {
                                    let _ = write_tls_frame(&mut tls, &resp, limits).await;
                                }
                                return;
                            }
                            for _ in 0..inbound_chunks {
                                let Ok(Some(extra)) = read_tls_frame(&mut tls, &mut buf, limits).await else {
                                    return;
                                };
                                let Ok(extra_hdr) = extra.header_as::<serde_json::Value>() else {
                                    return;
                                };
                                if extra_hdr.get("req_id").and_then(|v| v.as_str()) != Some(req_id.as_str()) {
                                    return;
                                }
                                inbound_payload.extend_from_slice(&extra.raw_payload);
                            }

                            let mut followups: Vec<(serde_json::Value, Vec<u8>)> = Vec::new();
                            let reply = match req.op {
                                WireOp::SyncPull { repo, since_main_seq, change_ids } => {
                                    let cids: Vec<ChangeId> = change_ids.into_iter().map(ChangeId::from).collect();
                                    match b.sync_pull(&tok, &repo, since_main_seq, &cids).await {
                                        Ok(mut r) => {
                                            if r.pack_stream.is_empty() && !r.objects.is_empty() {
                                                r.pack_stream = encode_pack_stream(&r.objects);
                                            }
                                            if r.pack_stream.len() > MAX_STREAM_CHUNK {
                                                let pack = std::mem::take(&mut r.pack_stream);
                                                r.objects.clear();
                                                let chunks: Vec<&[u8]> =
                                                    pack.chunks(MAX_STREAM_CHUNK).collect();
                                                let mut val = serde_json::to_value(&r).unwrap();
                                                if let Some(obj) = val.as_object_mut() {
                                                    obj.insert(
                                                        "stream_chunks".to_owned(),
                                                        json!(chunks.len()),
                                                    );
                                                }
                                                for (idx, chunk) in chunks.into_iter().enumerate() {
                                                    followups.push((
                                                        json!({
                                                            "chunk_idx": idx,
                                                            "encoding": "raw",
                                                        }),
                                                        chunk.to_vec(),
                                                    ));
                                                }
                                                WireReply::ok(req_id.clone(), val)
                                            } else {
                                                WireReply::ok(
                                                    req_id.clone(),
                                                    serde_json::to_value(r).unwrap(),
                                                )
                                            }
                                        }
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::SyncPush { repo, base_heads, changes, pack_stream: _, rebase_onto_main } => {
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
                                        pack_stream: inbound_payload,
                                        rebase_onto_main,
                                    };
                                    match b.sync_push(&tok, &push_req).await {
                                        Ok(r) => WireReply::ok(req_id.clone(), serde_json::to_value(r).unwrap()),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::BundleImport { repo, .. } => {
                                    match b.bundle_import(&tok, &repo, &inbound_payload).await {
                                        Ok(r) => WireReply::ok(req_id.clone(), json!({"changes": r})),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::DropChange { repo, change_id } => {
                                    match b.drop_change(&tok, &repo, ChangeId::from(change_id)).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Submit { repo, change_id, expected_revision_id, stack } => {
                                    match b.submit(&tok, &repo, ChangeId::from(change_id), expected_revision_id, stack).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Approve { repo, change_id, revision_id, verdict } => {
                                    match b.approve(&tok, &repo, ChangeId::from(change_id), revision_id, verdict).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Comment { repo, change_id, revision_id, path, line, body, thread_id, .. } => {
                                    let tid = thread_id.map(|u| *u.as_bytes());
                                    match b.comment(&tok, &repo, ChangeId::from(change_id), revision_id, path.as_deref(), line, &body, tid).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Handoff { repo, change_id, target, note } => {
                                    match b.handoff(&tok, &repo, ChangeId::from(change_id), &target, note.as_deref()).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Radar { repo, paths } => {
                                    match b.radar(&tok, &repo, &paths).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), json!({"active": v})),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::WsSnapshot { ws_id } => {
                                    match b.workspace_snapshot(&tok, &ws_id).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Search {
                                    repo,
                                    regex,
                                    at,
                                    fixed_strings,
                                    paths,
                                    limit,
                                    cursor,
                                    overlay,
                                } => {
                                    let args = json!({
                                        "repo": repo,
                                        "regex": regex,
                                        "at": at.to_string(),
                                        "fixed_strings": fixed_strings,
                                        "paths": paths,
                                        "limit": limit,
                                        "cursor": cursor,
                                        "overlay": overlay,
                                    });
                                    match b.search(&tok, &args).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Symbols {
                                    repo,
                                    name,
                                    at,
                                    prefix,
                                    kind,
                                    role,
                                    paths,
                                    limit,
                                    cursor,
                                    overlay,
                                } => {
                                    let args = json!({
                                        "repo": repo,
                                        "name": name,
                                        "at": at.to_string(),
                                        "prefix": prefix,
                                        "kind": kind,
                                        "role": role,
                                        "paths": paths,
                                        "limit": limit,
                                        "cursor": cursor,
                                        "overlay": overlay,
                                    });
                                    match b.symbols(&tok, &args).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::SymbolsIngest { repo, at, scip_b64 } => {
                                    let decoded;
                                    let bytes_res: Result<&[u8]> = if !inbound_payload.is_empty() {
                                        Ok(inbound_payload.as_slice())
                                    } else if let Some(b64) = scip_b64 {
                                        use base64::Engine as _;
                                        match base64::engine::general_purpose::STANDARD
                                            .decode(b64.as_bytes())
                                        {
                                            Ok(bytes) => {
                                                decoded = bytes;
                                                Ok(decoded.as_slice())
                                            }
                                            Err(_) => Err(WorkstationError::domain(
                                                WireErrorCode::PathInvalid,
                                                "invalid base64 in `scip_b64`",
                                            )),
                                        }
                                    } else {
                                        Err(WorkstationError::domain(
                                            WireErrorCode::PathInvalid,
                                            "symbols_ingest requires payload bytes or `scip_b64`",
                                        ))
                                    };
                                    match bytes_res {
                                        Ok(bytes) => {
                                            match b.symbols_ingest(&tok, &repo, at, bytes).await {
                                                Ok(v) => WireReply::ok(req_id.clone(), v),
                                                Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                            }
                                        }
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Map {
                                    repo,
                                    at,
                                    paths,
                                    depth,
                                    detail,
                                    budget_tokens,
                                    compare,
                                    refresh,
                                    overlay,
                                } => {
                                    let args = json!({
                                        "repo": repo,
                                        "at": at.to_string(),
                                        "paths": paths,
                                        "depth": depth,
                                        "detail": detail,
                                        "budget_tokens": budget_tokens,
                                        "compare": compare,
                                        "refresh": refresh,
                                        "overlay": overlay,
                                    });
                                    match b.map(&tok, &args).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::Impact {
                                    repo,
                                    at,
                                    symbols,
                                    paths,
                                    from,
                                    to,
                                    direction,
                                    depth,
                                    limit,
                                    cursor,
                                    budget_tokens,
                                    include_heuristic,
                                    cold_index,
                                    overlay,
                                } => {
                                    let args = json!({
                                        "repo": repo,
                                        "at": at.to_string(),
                                        "symbols": symbols,
                                        "paths": paths,
                                        "from": from,
                                        "to": to,
                                        "direction": direction,
                                        "depth": depth,
                                        "limit": limit,
                                        "cursor": cursor,
                                        "budget_tokens": budget_tokens,
                                        "include_heuristic": include_heuristic,
                                        "cold_index": cold_index,
                                        "overlay": overlay,
                                    });
                                    match b.impact(&tok, &args).await {
                                        Ok(v) => WireReply::ok(req_id.clone(), v),
                                        Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                    }
                                }
                                WireOp::AuthMe {} => match b.resolve_session(&tok).await {
                                    Ok(ctx) => {
                                        let kind_str = match ctx.principal_kind {
                                            PrincipalKind::User => "user",
                                            PrincipalKind::AgentSession => "agent_session",
                                            PrincipalKind::Machine => "machine",
                                        };
                                        WireReply::ok(
                                            req_id.clone(),
                                            json!({
                                                "principal_kind": kind_str,
                                                "user": {
                                                    "user_id": ctx.user_id,
                                                    "display_name": ctx.user_name,
                                                    "email": ctx.user_email,
                                                },
                                                "session_context": ctx,
                                                "hw_flags": ctx.hw_flags,
                                                "login_ns": ctx.login_ns,
                                                "expires_ns": ctx.expires_ns,
                                            }),
                                        )
                                    }
                                    Err(e) => WireReply::err(req_id.clone(), e.to_wire()),
                                },
                                _ => WireReply::err_code(req_id.clone(), WireErrorCode::PathInvalid, "unsupported op"),
                            };
                            if let Ok(resp) = Frame::from_header(&reply, Vec::new(), limits)
                                && write_tls_frame(&mut tls, &resp, limits).await.is_ok()
                            {
                                for (chunk_data, chunk_bytes) in followups {
                                    let chunk_reply = WireReply::ok(req_id.clone(), chunk_data);
                                    if let Ok(cf) =
                                        Frame::from_header(&chunk_reply, chunk_bytes, limits)
                                        && write_tls_frame(&mut tls, &cf, limits).await.is_err()
                                    {
                                        break;
                                    }
                                }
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
    #[serde(default)]
    pub files_skipped: usize,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub fallback_to_plain: bool,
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
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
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
    let lock = daemon.locks().get(&req.ws_id);
    let _g = lock.lock_async().await;
    let mut pull = brain.sync_pull(token, &req.repo, 0, &[]).await?;
    daemon.apply_purge_tombs(pull.brain_purge_epoch, &pull.missed_tombs)?;
    import_pull_into_local_store(daemon, &pull, &HashSet::new())?;
    pull.objects = Vec::new();
    pull.pack_stream = Vec::new();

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

    let mut last_synced = BTreeMap::new();
    for ch in &pull.change_heads {
        last_synced.insert(ch.change_id, ch.rev_id);
    }

    finish_open_workspace(
        daemon,
        caller,
        req,
        base_rev,
        base_tree,
        pull.main_tip_seq,
        last_synced,
        false,
    )
}

/// Offline / plain workspace open & registration (`wot open --plain`) when no remote brain is
/// connected (`CW-04` / TRIZ #3). Re-registers existing workspaces in `local_store` cleanly or
/// initializes a fresh plain local workspace under `ws_lock`.
pub async fn open_workspace_plain(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    req: OpenWorkspaceRequest,
) -> Result<OpenWorkspaceReport> {
    let lock = daemon.locks().get(&req.ws_id);
    let _g = lock.lock_async().await;
    let store = daemon.local_store().as_ref();

    if let (Some(cid), _base_rev) = crate::daemon::read_ws_change_and_base(store, &req.ws_id)?
        && let Some(meta) = read_change_meta(store, &req.repo, &cid)?
    {
        let saved = read_persisted_workspace_runtime(store, &req.ws_id)?.unwrap_or_default();
        let sparse_paths = match &req.mode {
            OpenWorkspaceMode::LocalFull => saved.sparse_paths.clone(),
            OpenWorkspaceMode::Sparse(paths) => Some(paths.clone()),
        };
        let acl_deny_prefixes = if req.acl_deny_prefixes.is_empty() {
            saved.acl_deny_prefixes.clone()
        } else {
            req.acl_deny_prefixes.clone()
        };
        let base_scratch = if req.scratch_paths.is_empty() {
            saved.scratch_paths.clone()
        } else {
            req.scratch_paths.clone()
        };
        let scratch_paths = merge_scratch_paths(base_scratch, load_repo_scratch_paths(&req.dir));
        let unmounted_prefixes = saved.unmounted_prefixes.clone();
        let main_seq = if saved.main_seq > 0 {
            saved.main_seq
        } else {
            main_tip(store, &req.repo)?
                .map(|(seq, _)| seq)
                .unwrap_or(0)
        };
        let base_entries = scan_existing_base_entries(
            store,
            &req.ws_id,
            &req.repo,
            &req.dir,
            sparse_paths.as_deref(),
            &unmounted_prefixes,
            &acl_deny_prefixes,
        )?;
        let symlink_fallbacks = saved.symlink_fallbacks.clone();
        let ws_id = req.ws_id.clone();
        let repo = req.repo.clone();
        let dir = req.dir.clone();
        let sparse_mode = sparse_paths.is_some();
        daemon.register_workspace(WorkspaceRegistration {
            ws_id: ws_id.clone(),
            repo_id: repo.clone(),
            ws_root: dir.clone(),
            sparse_paths,
            unmounted_prefixes: unmounted_prefixes.clone(),
            acl_deny_prefixes,
            scratch_paths,
            base_entries,
            symlink_fallbacks: symlink_fallbacks.clone(),
            main_seq,
        })?;
        let sentinel_dir = dir.join(wot_model::SENTINEL_WOT_WS);
        if matches!(
            fs::symlink_metadata(&sentinel_dir),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            fs::create_dir_all(&sentinel_dir)?;
        }
        let _ = daemon.refresh_prompt(&ws_id, false)?;
        let _ = meta;
        let prefix = short_k_to_z_prefix(
            store,
            &repo,
            cid,
            daemon.config().ui.short_change_prefix_min,
        );
        return Ok(OpenWorkspaceReport {
            ws_id,
            repo,
            dir,
            main_seq,
            current_change_id: cid,
            change_prefix: prefix,
            files_written: 0,
            files_skipped: 0,
            mode: if sparse_mode { "sparse" } else { "local_full" }.to_owned(),
            fallback_to_plain: true,
            opaque_subtrees: unmounted_prefixes,
            refused_paths: Vec::new(),
            symlink_fallbacks,
        });
    }

    fs::create_dir_all(&req.dir)?;
    let (main_seq, base_rev, base_tree) = match main_tip(store, &req.repo)? {
        Some((seq, e)) => (seq, Some(e.revision), e.tree),
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            let tid = store.put_model_object(&WotObject::Tree(empty))?;
            (0, None, tid)
        }
    };
    finish_open_workspace(
        daemon,
        caller,
        req,
        base_rev,
        base_tree,
        main_seq,
        BTreeMap::new(),
        true,
    )
}

fn hydrate_object_cache_for_entries(
    daemon: &WorkstationDaemon,
    entries: &[MountEntry],
) -> Result<()> {
    let store = daemon.local_store().as_ref();
    let cache = daemon.object_cache();
    let mut seen = HashSet::new();
    for e in entries {
        let MountEntryKind::File { blob, .. } = &e.kind else {
            continue;
        };
        if !seen.insert(*blob) || cache.is_purged(blob) {
            continue;
        }
        if store.is_purged(blob)? {
            let epoch = cache.local_purge_epoch().saturating_add(1);
            let _ = cache.apply_epoch_tombs(
                epoch,
                &[wot_cache_mount::EpochTomb {
                    epoch,
                    blob_id: *blob,
                    scrubbed_chunks: Vec::new(),
                }],
            );
            continue;
        }
        if cache.contains_object(blob) {
            continue;
        }
        let raw = match store.get_obj(blob) {
            Ok(b) => b,
            Err(StoreError::Purged(_)) => {
                let epoch = cache.local_purge_epoch().saturating_add(1);
                let _ = cache.apply_epoch_tombs(
                    epoch,
                    &[wot_cache_mount::EpochTomb {
                        epoch,
                        blob_id: *blob,
                        scrubbed_chunks: Vec::new(),
                    }],
                );
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        if let Ok(WotObject::Blob(wot_model::BlobObject::Chunked { chunks, .. })) =
            WotObject::from_cbor_bytes(&raw)
        {
            for c in chunks {
                if !cache.contains_object(&c.chunk_id) && !cache.is_purged(&c.chunk_id) {
                    match store.get_obj(&c.chunk_id) {
                        Ok(chunk_raw) => {
                            cache.ingest_object(c.chunk_id, &chunk_raw)?;
                        }
                        Err(StoreError::Purged(_)) => {
                            let epoch = cache.local_purge_epoch().saturating_add(1);
                            let _ = cache.apply_epoch_tombs(
                                epoch,
                                &[wot_cache_mount::EpochTomb {
                                    epoch,
                                    blob_id: c.chunk_id,
                                    scrubbed_chunks: Vec::new(),
                                }],
                            );
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
            }
        }
        cache.ingest_object(*blob, &raw)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_open_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    req: OpenWorkspaceRequest,
    base_rev: Option<ObjectId>,
    base_tree: ObjectId,
    main_tip_seq: u64,
    last_synced_heads: BTreeMap<ChangeId, ObjectId>,
    fallback_to_plain: bool,
) -> Result<OpenWorkspaceReport> {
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
    hydrate_object_cache_for_entries(daemon, &entries)?;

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

    let ws_state = WsStateRecord {
        repo_id: req.repo.clone(),
        last_synced_heads,
        unsynced_changes: Vec::new(),
    };
    write_ws_state(daemon.local_store().as_ref(), &req.ws_id, &ws_state)?;

    let scratch_paths = merge_scratch_paths(req.scratch_paths, load_repo_scratch_paths(&req.dir));
    daemon.register_workspace(WorkspaceRegistration {
        ws_id: req.ws_id.clone(),
        repo_id: req.repo.clone(),
        ws_root: req.dir.clone(),
        sparse_paths,
        unmounted_prefixes: unmounted.iter().cloned().collect(),
        acl_deny_prefixes: req.acl_deny_prefixes,
        scratch_paths,
        base_entries,
        symlink_fallbacks: report.symlink_fallbacks.clone(),
        main_seq: main_tip_seq,
    })?;
    let sentinel_dir = req.dir.join(wot_model::SENTINEL_WOT_WS);
    if matches!(
        fs::symlink_metadata(&sentinel_dir),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        fs::create_dir_all(&sentinel_dir)?;
    }
    let _ = daemon.refresh_prompt(&req.ws_id, !fallback_to_plain)?;
    let baseline = capture_ws_snapshot(daemon, &req.ws_id)?;
    write_cursor_snapshot(daemon.local_store().as_ref(), &req.ws_id, &baseline)?;

    let prefix = short_k_to_z_prefix(
        daemon.local_store().as_ref(),
        &req.repo,
        cid,
        daemon.config().ui.short_change_prefix_min,
    );
    let sparse_mode = matches!(&req.mode, OpenWorkspaceMode::Sparse(_));
    Ok(OpenWorkspaceReport {
        ws_id: req.ws_id,
        repo: req.repo,
        dir: req.dir,
        main_seq: main_tip_seq,
        current_change_id: cid,
        change_prefix: prefix,
        files_written: report.written.len(),
        files_skipped: 0,
        mode: if sparse_mode { "sparse" } else { "local_full" }.to_owned(),
        fallback_to_plain,
        opaque_subtrees: unmounted.into_iter().collect(),
        refused_paths: report.refused.into_iter().map(|r| r.path).collect(),
        symlink_fallbacks: report.symlink_fallbacks,
    })
}

// ─────────────────────────────── local-first operations ───────────────────────────────

fn local_engine(daemon: &WorkstationDaemon) -> WotVcsEngine<'_> {
    WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default())
}

fn local_engine_readonly(daemon: &WorkstationDaemon) -> WotVcsEngine<'_> {
    WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default()).with_read_only(true)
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

    // Fallback to revset evaluation (e.g. `main@N`, `main..@`, `k..z`, etc.).
    let ctx = workspace_eval_context(daemon.local_store().as_ref(), repo, ws_id, &caller.user_id);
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
    let ctx = workspace_eval_context(daemon.local_store().as_ref(), repo, ws_id, &caller.user_id);
    let revs = eval_revset(daemon.local_store().as_ref(), &ctx, trimmed)?;
    revs.into_iter().next().ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("target `{revset_str}` did not resolve to any revision"),
        )
    })
}

fn workspace_eval_context<'a>(
    store: &dyn StoreBackend,
    repo: &'a str,
    ws_id: &str,
    user_id: &'a str,
) -> EvalContext<'a> {
    let mut ctx = EvalContext::new(repo).with_user(user_id);
    if let Ok((Some(cid), _)) = crate::daemon::read_ws_change_and_base(store, ws_id) {
        ctx = ctx.with_current_change(cid);
        if let Ok((_, tip)) = read_change_tip(store, repo, &cid) {
            ctx = ctx.with_current_rev(tip);
        }
    }
    ctx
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
        Some(rev.parents.first().copied().unwrap_or(ObjectId::ZERO)),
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
            Err(e)
                if matches!(
                    e.wire_code(),
                    WireErrorCode::GrantDenied | WireErrorCode::AclDenied
                ) =>
            {
                (Vec::new(), true)
            }
            Err(_) => (Vec::new(), false),
        },
        _ => (Vec::new(), false),
    };

    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    let _ = daemon.refresh_prompt(ws_id, connected);
    let mode = detect_workspace_mode_str(
        &info.ws_root,
        info.sparse_paths.is_some(),
        daemon.config().workstation.brain_addr.is_none(),
    );
    let (_, cfg_warning) = crate::daemon::load_repo_scratch_paths_with_warning(&info.ws_root);
    let warnings: Vec<String> = cfg_warning.into_iter().collect();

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
        mode,
        warnings,
    })
}

fn detect_workspace_mode_str(ws_root: &Path, is_sparse: bool, no_brain: bool) -> String {
    let marker_path = ws_root.join(wot_model::SENTINEL_WOT_WS).join("workspace.toml");
    if let Ok(raw) = fs::read_to_string(marker_path)
        && let Ok(val) = toml::from_str::<toml::Value>(&raw)
        && let Some(m) = val.get("mode").and_then(toml::Value::as_str)
    {
        return m.to_owned();
    }
    if is_sparse {
        "sparse".to_owned()
    } else if no_brain {
        "plain".to_owned()
    } else {
        "local_full".to_owned()
    }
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
        None => At::MainSeq(0),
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
    let mut entries = eng.log_with_at(&info.repo_id, query, None, Some(snap.change_id), caller)?;
    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    let unsynced_ids: HashSet<String> = ws_state.unsynced_changes.iter().map(cid_str).collect();
    let cur_id = cid_str(&snap.change_id);
    for entry in &mut entries {
        if entry.seq.is_none() {
            if entry.change_id == cur_id {
                entry.is_current = true;
            }
            if unsynced_ids.contains(&entry.change_id) {
                entry.unsynced = true;
            }
        }
    }
    Ok(entries)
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

/// `wot split <paths...> [-m <first-msg>] [--dry-run]`: splits selected paths into a new
/// parent change while keeping the remainder in the original change. Supports `--dry-run` with **0 mutations**.
pub fn split_change(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    selectors: &[String],
    dry_run: bool,
) -> Result<(ChangeId, ChangeId, SyncDryRunReport)> {
    split_change_with_messages(daemon, caller, ws_id, revset, selectors, None, None, dry_run)
}

/// Collect changed file texts and line-level diff hunks for interactive `wot split` (`wot_tui::SplitFileItem`).
pub fn list_split_items(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
) -> Result<serde_json::Value> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    let ro = ReadOnlyOverlayStore::new(daemon.local_store().as_ref());
    let tip_rev = load_revision(&ro, &tip)?;
    let parent_tree = match tip_rev.parents.first() {
        Some(p) => load_revision(&ro, p)?.tree,
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            ro.put_model_object(&WotObject::Tree(empty))?
        }
    };
    let changed = compute_changed_entries(&ro, parent_tree, tip_rev.tree)?;
    let parent_flat = flatten_tree_entries(&ro, &parent_tree, "")?;
    let tip_flat = flatten_tree_entries(&ro, &tip_rev.tree, "")?;

    let read_entry_utf8 = |entry: Option<&TreeEntry>| -> String {
        let Some(e) = entry else {
            return String::new();
        };
        if !matches!(e.kind, EntryKind::File | EntryKind::Exec) {
            return String::new();
        }
        let EntryId::Wot(bid) = e.id else {
            return String::new();
        };
        read_blob_bytes(&ro, &bid)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default()
    };

    let mut items = Vec::with_capacity(changed.len());
    for ch in &changed {
        let path = String::from_utf8_lossy(&ch.path).into_owned();
        let old_path = ch
            .old_path
            .as_ref()
            .map(|p| String::from_utf8_lossy(p).into_owned());
        let old_key = old_path.as_deref().unwrap_or(path.as_str());
        let old_content = read_entry_utf8(parent_flat.get(old_key));
        let new_content = read_entry_utf8(tip_flat.get(&path));
        let diff = TextDiff::from_lines(&old_content, &new_content);
        let mut hunks = Vec::new();
        for group in diff.grouped_ops(3) {
            let (Some(first), Some(last)) = (group.first(), group.last()) else {
                continue;
            };
            let old_start = first.old_range().start + 1;
            let old_count = last.old_range().end.saturating_sub(first.old_range().start);
            let new_start = first.new_range().start + 1;
            let new_count = last.new_range().end.saturating_sub(first.new_range().start);
            let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@");
            let mut lines = Vec::new();
            for op in &group {
                for diff_ch in diff.iter_changes(op) {
                    let tag = match diff_ch.tag() {
                        ChangeTag::Equal => ' ',
                        ChangeTag::Delete => '-',
                        ChangeTag::Insert => '+',
                    };
                    lines.push(json!({
                        "tag": tag,
                        "text": diff_ch.value(),
                    }));
                }
            }
            hunks.push(json!({
                "header": header,
                "old_start": old_start,
                "old_count": old_count,
                "new_start": new_start,
                "new_count": new_count,
                "lines": lines,
                "selected": false,
            }));
        }
        items.push(json!({
            "path": path,
            "op": wot_vcs::changed_op_str(ch.op),
            "old_content": old_content,
            "new_content": new_content,
            "hunks": hunks,
            "whole_file_selected": false,
            "expanded": true,
        }));
    }

    let short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, cid, 4);
    Ok(json!({
        "change_id": cid.to_string(),
        "prefix": short,
        "description": meta.description,
        "items": items,
    }))
}

fn finalize_split_state(
    daemon: &WorkstationDaemon,
    ws_id: &str,
    repo_id: &str,
    short: &str,
    prev: &WsStateSnapshot,
    cid: ChangeId,
    first_cid: ChangeId,
) -> Result<()> {
    let mut ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    ws_state.repo_id = repo_id.to_owned();
    ws_state.mark_unsynced(first_cid);
    ws_state.mark_unsynced(cid);
    write_ws_state(daemon.local_store().as_ref(), ws_id, &ws_state)?;

    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        daemon.local_store().as_ref(),
        ws_id,
        &format!("split {short}"),
        prev,
        &next,
        now_ns(),
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(())
}

/// Like [`split_change`], allowing explicit descriptions for the split-out (`first_desc`, defaulting
/// to empty instead of duplicating the original description) and remaining (`second_desc`) halves.
#[allow(clippy::too_many_arguments)]
pub fn split_change_with_messages(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    selectors: &[String],
    first_desc: Option<&str>,
    second_desc: Option<&str>,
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
    let ro = ReadOnlyOverlayStore::new(daemon.local_store().as_ref());
    let work_store: &dyn StoreBackend = if dry_run {
        &ro
    } else {
        daemon.local_store().as_ref()
    };
    let tip_rev = load_revision(work_store, &tip)?;
    let parent_tree = match tip_rev.parents.first() {
        Some(p) => load_revision(work_store, p)?.tree,
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            work_store.put_model_object(&WotObject::Tree(empty))?
        }
    };
    let changed = compute_changed_entries(work_store, parent_tree, tip_rev.tree)?;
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
        would_mutate: !dry_run,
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
    let val = eng.split_change_with_messages(
        caller,
        &info.repo_id,
        &cid,
        selectors,
        first_desc,
        second_desc,
    )?;
    let first_cid: ChangeId = val["first"]["change_id"]
        .as_str()
        .ok_or_else(|| WorkstationError::Model("missing first.change_id".into()))?
        .parse()
        .map_err(|e: wot_model::ChangeIdError| WorkstationError::Model(e.to_string()))?;

    finalize_split_state(daemon, ws_id, &info.repo_id, &short, &prev, cid, first_cid)?;
    Ok((first_cid, cid, preview))
}

/// Split `revset` by writing explicit hunk-selected file contents (`first_file_contents`) into the
/// new parent change while keeping the original combined tree intact as `@` (`rest`).
#[allow(clippy::too_many_arguments)]
pub fn split_change_with_contents(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    first_file_contents: &[(String, Vec<u8>)],
    first_desc: Option<&str>,
    second_desc: Option<&str>,
    dry_run: bool,
) -> Result<(ChangeId, ChangeId, SyncDryRunReport)> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, revset)?;
    let (mut meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    if meta.status != ChangeStatus::Open {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            format!("cannot split non-open change {}", cid.to_k_to_z()),
        ));
    }
    let ro = ReadOnlyOverlayStore::new(daemon.local_store().as_ref());
    let work_store: &dyn StoreBackend = if dry_run {
        &ro
    } else {
        daemon.local_store().as_ref()
    };
    let tip_rev = load_revision(work_store, &tip)?;
    let parent_tree = match tip_rev.parents.first() {
        Some(p) => load_revision(work_store, p)?.tree,
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            work_store.put_model_object(&WotObject::Tree(empty))?
        }
    };
    let parent_flat = flatten_tree_entries(work_store, &parent_tree, "")?;
    let tip_flat = flatten_tree_entries(work_store, &tip_rev.tree, "")?;

    let mut first_flat = parent_flat.clone();
    let mut selected_paths = BTreeSet::new();
    for (raw_path, bytes) in first_file_contents {
        let norm = validate_repo_path(raw_path)?.join("/");
        if !tip_flat.contains_key(&norm) && bytes.is_empty() && parent_flat.contains_key(&norm) {
            first_flat.remove(&norm);
            selected_paths.insert(norm);
            continue;
        }
        if let Some(par_entry) = parent_flat.get(&norm)
            && matches!(par_entry.kind, EntryKind::File | EntryKind::Exec)
            && let EntryId::Wot(par_bid) = par_entry.id
            && read_blob_bytes(work_store, &par_bid).ok().as_deref() == Some(bytes.as_slice())
        {
            continue;
        }
        let exec = tip_flat
            .get(&norm)
            .or_else(|| parent_flat.get(&norm))
            .is_some_and(|e| e.kind == EntryKind::Exec);
        let (blob_id, size) = wot_merge::write_blob_bytes(work_store, bytes)?;
        first_flat.insert(
            norm.clone(),
            TreeEntry {
                name: Vec::new(),
                kind: if exec { EntryKind::Exec } else { EntryKind::File },
                id: EntryId::Wot(blob_id),
                size,
            },
        );
        selected_paths.insert(norm);
    }

    let first_tree = build_tree_from_flat(work_store, &first_flat)?;
    if first_tree == parent_tree || first_tree == tip_rev.tree {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "choose some, but not all, hunks/paths to split out",
        ));
    }

    let short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, cid, 4);
    let preview = SyncDryRunReport {
        action: "split".to_owned(),
        would_mutate: !dry_run,
        changes_to_move_or_push: vec![short.clone()],
        landed_to_drop: Vec::new(),
        conflict_paths: Vec::new(),
        refs_to_update: vec![format!("change/{short}"), "new split change".to_owned()],
        summary: format!(
            "would split {} hunk-selected path(s) out of {short}",
            selected_paths.len()
        ),
    };
    if dry_run {
        return Ok((cid, cid, preview));
    }

    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let store = daemon.local_store().as_ref();
    let changed_first = compute_changed_entries(store, parent_tree, first_tree)?;
    let changed_second = compute_changed_entries(store, first_tree, tip_rev.tree)?;

    let first_cid = ChangeId::new_v7();
    let now = now_ns();
    let first_desc_str = first_desc.unwrap_or("").to_owned();
    let second_desc_str = second_desc
        .map(str::to_owned)
        .unwrap_or_else(|| tip_rev.description.clone());

    let rev1 = RevisionObject {
        tree: first_tree,
        parents: tip_rev.parents.clone(),
        changed: changed_first,
        change_id: first_cid,
        description: first_desc_str.clone(),
        by: tip_rev.by.clone(),
        provenance: tip_rev.provenance.clone(),
        timestamps: Timestamps {
            author_ns: tip_rev.timestamps.author_ns,
            author_tz_min: tip_rev.timestamps.author_tz_min,
            commit_ns: now,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: tip_rev.co_authors.clone(),
        predecessors: vec![tip],
        git_author: None,
    };
    let rev1_id = store.put_model_object(&WotObject::Revision(rev1))?;
    let meta1 = ChangeMeta {
        revisions: vec![rev1_id],
        description: first_desc_str,
        owner_user_id: meta.owner_user_id.clone(),
        owner_via: meta.owner_via.clone(),
        approvals: Vec::new(),
        split_parent: None,
        status: ChangeStatus::Open,
        imported_from: None,
    };

    let rev2 = RevisionObject {
        tree: tip_rev.tree,
        parents: vec![rev1_id],
        changed: changed_second,
        change_id: cid,
        description: second_desc_str.clone(),
        by: tip_rev.by.clone(),
        provenance: tip_rev.provenance.clone(),
        timestamps: Timestamps {
            author_ns: tip_rev.timestamps.author_ns,
            author_tz_min: tip_rev.timestamps.author_tz_min,
            commit_ns: now,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: tip_rev.co_authors.clone(),
        predecessors: vec![tip],
        git_author: None,
    };
    let rev2_id = store.put_model_object(&WotObject::Revision(rev2))?;
    meta.revisions.push(rev2_id);
    meta.description = second_desc_str;
    meta.approvals.clear();

    let who = principal_of(caller);
    let mut txn = RefTxn::new(store);
    txn.advance(
        &info.repo_id,
        &change_ref_name(&first_cid),
        rev1_id,
        &who,
        now,
        "split",
    )?;
    stage_change_meta(&mut txn.batch, &info.repo_id, &first_cid, &meta1)?;
    txn.advance(
        &info.repo_id,
        &change_ref_name(&cid),
        rev2_id,
        &who,
        now,
        "split",
    )?;
    stage_change_meta(&mut txn.batch, &info.repo_id, &cid, &meta)?;
    store.kv_write_batch(txn.batch)?;

    finalize_split_state(daemon, ws_id, &info.repo_id, &short, &prev, cid, first_cid)?;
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
        would_mutate: !dry_run,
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
    let store = daemon.local_store().as_ref();
    let (_, src_tip) = read_change_tip(store, &info.repo_id, &src_cid)?;
    let src_rev = load_revision(store, &src_tip)?;
    let eng = local_engine(daemon);
    let res = eng.fold_change(caller, &info.repo_id, &dst_cid, &src_cid)?;

    // If `src_cid` was a direct parent of `dst_cid` (e.g. `split` then `fold` back into the second
    // half), reparent `dst_cid` onto `src_cid`'s parents so `dst_cid` does not stay parented on a
    // Dropped revision.
    let folded_rev = load_revision(store, &res.rev_id)?;
    let parent_uses_src = folded_rev.parents.iter().any(|p| {
        load_revision(store, p)
            .ok()
            .is_some_and(|r| r.change_id == src_cid)
    });
    if parent_uses_src {
        let mut repaired_parents = Vec::new();
        for p in &folded_rev.parents {
            if load_revision(store, p)
                .ok()
                .is_some_and(|r| r.change_id == src_cid)
            {
                repaired_parents.extend(src_rev.parents.iter().copied());
            } else {
                repaired_parents.push(*p);
            }
        }
        let repaired_parent_tree = match repaired_parents.first() {
            Some(p) => load_revision(store, p)?.tree,
            None => {
                let empty = TreeObject::new(Vec::new(), None)?;
                store.put_model_object(&WotObject::Tree(empty))?
            }
        };
        let repaired_changed =
            compute_changed_entries(store, repaired_parent_tree, res.tree_id)?;
        let now = now_ns();
        let repaired_rev = RevisionObject {
            tree: res.tree_id,
            parents: repaired_parents,
            changed: repaired_changed,
            change_id: dst_cid,
            description: folded_rev.description.clone(),
            by: folded_rev.by.clone(),
            provenance: folded_rev.provenance.clone(),
            timestamps: Timestamps {
                author_ns: folded_rev.timestamps.author_ns,
                author_tz_min: folded_rev.timestamps.author_tz_min,
                commit_ns: now,
                commit_tz_min: 0,
            },
            git_meta_hash: folded_rev.git_meta_hash,
            co_authors: folded_rev.co_authors.clone(),
            predecessors: vec![res.rev_id],
            git_author: folded_rev.git_author.clone(),
        };
        let repaired_id = store.put_model_object(&WotObject::Revision(repaired_rev))?;
        let (mut dst_meta, _) = read_change_tip(store, &info.repo_id, &dst_cid)?;
        dst_meta.revisions.push(repaired_id);
        let mut txn = RefTxn::new(store);
        txn.advance(
            &info.repo_id,
            &change_ref_name(&dst_cid),
            repaired_id,
            &principal_of(caller),
            now,
            "fold_reparent",
        )?;
        stage_change_meta(&mut txn.batch, &info.repo_id, &dst_cid, &dst_meta)?;
        store.kv_write_batch(txn.batch)?;
    }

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

    apply_local_drop_locked(
        daemon,
        caller,
        ws_id,
        &info.repo_id,
        cid,
        tip,
        ws_state,
        false,
        &short,
    )?;
    Ok((cid, report))
}

/// Drop an open change, contacting the remote brain via `WireOp::DropChange` when `cid` was
/// previously synced (`CW-13`), or returning `BrainUnreachable` when offline.
pub async fn drop_change_with_brain(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: Option<&str>,
    ws_id: &str,
    revset: &str,
    dry_run: bool,
) -> Result<(ChangeId, SyncDryRunReport)> {
    drop_change_with_opts(daemon, caller, brain, token, ws_id, revset, dry_run, false).await
}

/// Like [`drop_change_with_brain`], with `force_local` allowing an undoable local-only drop of a
/// synced change while genuinely offline (leaving `last_synced_heads` intact).
#[allow(clippy::too_many_arguments)]
pub async fn drop_change_with_opts(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: Option<&str>,
    ws_id: &str,
    revset: &str,
    dry_run: bool,
    force_local: bool,
) -> Result<(ChangeId, SyncDryRunReport)> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock_async().await;
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(revset))?;
    let (meta, tip) = read_change_tip(daemon.local_store().as_ref(), &info.repo_id, &cid)?;
    if meta.status == ChangeStatus::Landed {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            "cannot drop a change that has already landed on main",
        ));
    }
    let ws_state = read_ws_state(daemon.local_store().as_ref(), ws_id)?.unwrap_or_default();
    let is_synced = ws_state.last_synced_heads.contains_key(&cid);
    let short = short_k_to_z_prefix(daemon.local_store().as_ref(), &info.repo_id, cid, 4);

    let tok_opt = token.filter(|t| !t.is_empty());
    let summary = if is_synced {
        match (brain, tok_opt) {
            (Some(_), Some(_)) => {
                format!("would drop synced change {short} on brain and workstation")
            }
            _ if force_local => {
                format!("would drop synced change {short} locally (brain offline; force_local)")
            }
            _ => {
                return Err(WorkstationError::brain_unreachable(
                    "drop",
                    "change was already synced to the brain",
                ));
            }
        }
    } else {
        format!("would drop local unsynced change {short}")
    };

    let report = SyncDryRunReport {
        action: "drop".to_owned(),
        would_mutate: !dry_run,
        changes_to_move_or_push: Vec::new(),
        landed_to_drop: vec![short.clone()],
        conflict_paths: Vec::new(),
        refs_to_update: vec![format!("change/{short}")],
        summary,
    };
    if dry_run {
        return Ok((cid, report));
    }

    let mut dropped_remotely = false;
    if is_synced {
        match (brain, tok_opt) {
            (Some(b), Some(tok)) => match b.drop_change(tok, &info.repo_id, cid).await {
                Ok(_) => dropped_remotely = true,
                Err(WorkstationError::BrainUnreachable(_)) if force_local => {
                    dropped_remotely = false;
                }
                Err(e) => return Err(e),
            },
            _ if force_local => {
                dropped_remotely = false;
            }
            _ => {
                return Err(WorkstationError::brain_unreachable(
                    "drop",
                    "change was already synced to the brain",
                ));
            }
        }
    }

    apply_local_drop_locked(
        daemon,
        caller,
        ws_id,
        &info.repo_id,
        cid,
        tip,
        ws_state,
        dropped_remotely,
        &short,
    )?;
    Ok((cid, report))
}

#[allow(clippy::too_many_arguments)]
fn apply_local_drop_locked(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    repo_id: &str,
    cid: ChangeId,
    tip: ObjectId,
    ws_state: WsStateRecord,
    dropped_remotely: bool,
    short: &str,
) -> Result<()> {
    let eng = local_engine(daemon);
    let prev = capture_ws_snapshot(daemon, ws_id)?;
    let tip_rev = load_revision(daemon.local_store().as_ref(), &tip)?;
    let _ = eng.drop_change(caller, repo_id, &cid)?;

    let mut next_ws_state = ws_state;
    next_ws_state.clear_unsynced(&cid);
    if dropped_remotely {
        next_ws_state.last_synced_heads.remove(&cid);
    }
    write_ws_state(daemon.local_store().as_ref(), ws_id, &next_ws_state)?;

    // If we dropped `@`, move `@` to parent change (or create a fresh open change on parent/main).
    if prev.current_change_id == Some(cid) {
        let fallback_cid = if let Some(par_id) = tip_rev.parents.first()
            && let Ok(par_rev) = load_revision(daemon.local_store().as_ref(), par_id)
            && read_change_meta(daemon.local_store().as_ref(), repo_id, &par_rev.change_id)?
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
                repo_id,
                par_rev.change_id,
                &par_rev.tree,
            )?;
            par_rev.change_id
        } else {
            let base_at = tip_rev.parents.first().map(|p| At::Rev(*p));
            let created = eng.change_create(caller, repo_id, ws_id, "", base_at.as_ref())?;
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
            sync_working_copy_to_tree(daemon, ws_id, repo_id, new_cid, &created.tree_id)?;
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
    let _ = daemon.refresh_prompt(ws_id, dropped_remotely);
    Ok(())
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

fn read_conflict_side_text(store: &dyn StoreBackend, side: Option<&ConflictSide>) -> String {
    let Some(s) = side else {
        return String::new();
    };
    if !matches!(s.kind, EntryKind::File | EntryKind::Exec) {
        return String::new();
    }
    let EntryId::Wot(bid) = s.id else {
        return String::new();
    };
    read_blob_bytes(store, &bid)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

/// Collect active conflicts in `@` formatted for `wot_tui::ResolveState` (`ConflictFileItem`),
/// strictly using origin labels (`your change: <k..z>`, `base: ...`, `incoming: ...`).
pub fn list_conflict_items(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
) -> Result<serde_json::Value> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let info = daemon.workspace_info(ws_id)?;
    let store = daemon.local_store().as_ref();
    let (cid_opt, _) = crate::daemon::read_ws_change_and_base(store, ws_id)?;
    let cid = cid_opt.ok_or_else(|| {
        WorkstationError::domain(WireErrorCode::NotFound, "no active @ change in workspace")
    })?;
    let (_, tip) = read_change_tip(store, &info.repo_id, &cid)?;
    let tip_rev = load_revision(store, &tip)?;

    let mut open_ids = Vec::new();
    let mut agent_changes = BTreeSet::new();
    for (id, meta) in scan_change_metas(store, &info.repo_id)? {
        if matches!(
            meta.status,
            ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent
        ) {
            open_ids.push(id);
        }
        if meta
            .owner_via
            .iter()
            .any(|v| v.kind == PrincipalKind::AgentSession)
        {
            agent_changes.insert(id);
        }
    }
    open_ids.push(cid);
    let open_idx = OpenChangeIndex::from_ids(open_ids);
    let viewer_ctx = ViewerContext::for_user(Some(cid))
        .with_open_changes(&open_idx)
        .with_agent_changes(&agent_changes);

    let flat = flatten_tree_entries(store, &tip_rev.tree, "")?;
    let mut items = Vec::new();
    let short = short_k_to_z_prefix(store, &info.repo_id, cid, 4);

    for (path, entry) in flat {
        if entry.kind != EntryKind::Conflict {
            continue;
        }
        let EntryId::Wot(conflict_id) = entry.id else {
            continue;
        };
        let conflict = load_conflict(store, &conflict_id)?;
        let (is_sidecar, sidecar_kind) =
            match render_conflict(store, path.as_bytes(), &conflict, &viewer_ctx)? {
                RenderedConflict::InlineMarkers { .. } => (false, None),
                RenderedConflict::Sidecar { kind, .. } => (true, Some(kind.as_str().to_owned())),
            };
        let your_side = conflict
            .adds
            .iter()
            .find(|s| s.role == ConflictRole::RebasedChange);
        let incoming_side = conflict
            .adds
            .iter()
            .find(|s| s.role == ConflictRole::OntoTarget);
        let base_side = conflict.removes.first();

        let your_label = your_side.map_or_else(
            || format!("your change: {short}"),
            |s| format_conflict_side_label(s, &viewer_ctx),
        );
        let base_label = base_side.map_or_else(
            || "base".to_owned(),
            |s| format_conflict_side_label(s, &viewer_ctx),
        );
        let incoming_label = incoming_side.map_or_else(
            || "incoming".to_owned(),
            |s| format_conflict_side_label(s, &viewer_ctx),
        );

        items.push(json!({
            "path": path,
            "your_label": your_label,
            "base_label": base_label,
            "incoming_label": incoming_label,
            "your_content": read_conflict_side_text(store, your_side),
            "base_content": read_conflict_side_text(store, base_side),
            "incoming_content": read_conflict_side_text(store, incoming_side),
            "is_sidecar": is_sidecar,
            "sidecar_kind": sidecar_kind,
            "resolution": null,
        }));
    }

    Ok(json!({
        "change_id": cid.to_string(),
        "prefix": short,
        "conflicts": items,
    }))
}

fn build_keep_both_choice(
    store: &dyn StoreBackend,
    tip_tree: &ObjectId,
    path: &str,
) -> Result<ResolveChoice> {
    let norm = validate_repo_path(path)?;
    let entry = wot_vcs::lookup_entry(store, tip_tree, &norm)?
        .ok_or_else(|| WorkstationError::domain(WireErrorCode::NotFound, format!("conflict `{path}` not found")))?;
    if entry.kind != EntryKind::Conflict {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("`{path}` is not currently in conflict"),
        ));
    }
    let EntryId::Wot(conflict_id) = entry.id else {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("`{path}` has invalid conflict entry"),
        ));
    };
    let conflict = load_conflict(store, &conflict_id)?;
    let your_side = conflict
        .adds
        .iter()
        .find(|s| s.role == ConflictRole::RebasedChange);
    let incoming_side = conflict
        .adds
        .iter()
        .find(|s| s.role == ConflictRole::OntoTarget);

    let your_text = read_conflict_side_text(store, your_side);
    let incoming_text = read_conflict_side_text(store, incoming_side);
    let mut merged = your_text;
    if !merged.is_empty() && !merged.ends_with('\n') && !incoming_text.is_empty() {
        merged.push('\n');
    }
    merged.push_str(&incoming_text);

    let exec = your_side.is_some_and(|s| s.kind == EntryKind::Exec)
        || incoming_side.is_some_and(|s| s.kind == EntryKind::Exec);
    Ok(ResolveChoice::ResolvedBytes {
        bytes: merged.into_bytes(),
        executable: exec.then_some(true),
    })
}

fn parse_resolve_choice_json(
    store: &dyn StoreBackend,
    tip_tree: &ObjectId,
    path: &str,
    choice_val: Option<&serde_json::Value>,
    edited_text: Option<&str>,
) -> Result<ResolveChoice> {
    if let Some(txt) = edited_text {
        return Ok(ResolveChoice::ResolvedBytes {
            bytes: txt.as_bytes().to_vec(),
            executable: None,
        });
    }
    let val = choice_val.ok_or_else(|| {
        WorkstationError::domain(WireErrorCode::PathInvalid, "missing `resolution` or `choice`")
    })?;
    if let Some(s) = val
        .as_str()
        .or_else(|| val.get("choice").and_then(|v| v.as_str()))
    {
        return match s {
            "KeepMine" | "keep_mine" => Ok(ResolveChoice::KeepMine),
            "KeepIncoming" | "keep_incoming" => Ok(ResolveChoice::KeepIncoming),
            "KeepBase" | "keep_base" => Ok(ResolveChoice::KeepBase),
            "KeepBoth" | "keep_both" => build_keep_both_choice(store, tip_tree, path),
            _ => {
                let wire: WireConflictChoice = serde_json::from_value(val.clone())?;
                Ok(ResolveChoice::from_wire(&wire, None)?)
            }
        };
    }
    if let Some(edited) = val.get("Edited").and_then(|v| v.as_str()) {
        return Ok(ResolveChoice::ResolvedBytes {
            bytes: edited.as_bytes().to_vec(),
            executable: None,
        });
    }
    let wire: WireConflictChoice = serde_json::from_value(val.clone())?;
    Ok(ResolveChoice::from_wire(&wire, None)?)
}

/// Result item returned by `wot recover --list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverCandidate {
    pub rev_id: ObjectId,
    pub short_rev: String,
    pub change_id: ChangeId,
    pub change_prefix: String,
    pub description: String,
    pub commit_ns: i64,
    pub changed_files: Vec<String>,
    pub has_purged_content: bool,
    pub missing_objects: usize,
}

/// Summary returned by `wot recover <rev> [--dry-run]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverApplyReport {
    pub dry_run: bool,
    pub would_mutate: bool,
    pub recovered_rev: ObjectId,
    pub change_id: ChangeId,
    pub change_prefix: String,
    pub description: String,
    pub applied_files: Vec<String>,
    pub conflicts: Vec<String>,
    pub summary: String,
}

/// Capture live workspace state (including un-snapshotted working-copy edits) inside a
/// non-persisting `ReadOnlyOverlayStore` for zero-mutation `--dry-run` previews.
fn capture_live_ws_snapshot_readonly<'a>(
    daemon: &WorkstationDaemon,
    ro: &'a ReadOnlyOverlayStore<'a>,
    ws_id: &str,
) -> Result<WsStateSnapshot> {
    let info = daemon.workspace_info(ws_id)?;
    let opts = ScanOptions {
        scratch_paths: info.scratch_paths.clone(),
        unmounted_prefixes: info.unmounted_prefixes.clone(),
        force_rehash: false,
    };
    let scan = scan_workspace_changes(&info.ws_root, &info.base_entries, &opts)?;
    let disk_changes: Vec<_> = scan
        .changes
        .into_iter()
        .filter(|ch| !is_conflict_sidecar_path(&ch.path))
        .collect();
    let mut base_snap = capture_ws_snapshot(daemon, ws_id)?;
    if disk_changes.is_empty() {
        return Ok(base_snap);
    }
    let Some(cid) = base_snap.current_change_id else {
        return Ok(base_snap);
    };
    let mut tree_map = flatten_tree_entries(ro, &base_snap.working_tree, "")?;
    for ch in &disk_changes {
        match ch.kind {
            ChangeKind::Deleted => {
                if !info.unmounted_prefixes.iter().any(|p| under_prefix(&ch.path, p)) {
                    tree_map.remove(&ch.path);
                }
            }
            ChangeKind::Added | ChangeKind::Modified | ChangeKind::ModeChanged => {
                if let Some(target) = &ch.symlink_target {
                    let (blob_id, size) = wot_merge::write_blob_bytes(ro, target.as_bytes())?;
                    tree_map.insert(
                        ch.path.clone(),
                        TreeEntry {
                            name: Vec::new(),
                            kind: EntryKind::Symlink,
                            id: EntryId::Wot(blob_id),
                            size,
                        },
                    );
                } else {
                    let full = info.ws_root.join(&ch.path);
                    let bytes = read_file_nofollow(&full)?;
                    let (blob_id, size) = wot_merge::write_blob_bytes(ro, &bytes)?;
                    let kind = if ch.exec {
                        EntryKind::Exec
                    } else {
                        EntryKind::File
                    };
                    tree_map.insert(
                        ch.path.clone(),
                        TreeEntry {
                            name: Vec::new(),
                            kind,
                            id: EntryId::Wot(blob_id),
                            size,
                        },
                    );
                }
            }
        }
    }
    let new_tree = build_tree_from_flat(ro, &tree_map)?;
    if new_tree != base_snap.working_tree {
        base_snap.working_tree = new_tree;
        if let Some(st) = base_snap.change_heads.get_mut(&cid) {
            // Reflect amended tree in head comparison.
            st.head_rev = new_tree;
        }
    }
    Ok(base_snap)
}

fn format_snapshot_op_label(
    store: &dyn StoreBackend,
    cid_opt: Option<ChangeId>,
    from_tree: ObjectId,
    to_tree: ObjectId,
) -> String {
    let prefix = cid_opt.map_or_else(|| "@".to_owned(), |c| c.to_k_to_z()[..4].to_owned());
    let Ok((written, removed)) = diff_trees_written_removed(store, from_tree, to_tree) else {
        return format!("snapshot {prefix}");
    };
    let total = written.len() + removed.len();
    if total == 0 {
        format!("snapshot {prefix}")
    } else if total == 1 {
        if let Some(w) = written.first() {
            format!("snapshot {prefix} (+{w})")
        } else if let Some(r) = removed.first() {
            format!("snapshot {prefix} (-{r})")
        } else {
            format!("snapshot {prefix}")
        }
    } else {
        format!("snapshot {prefix} ({total} files)")
    }
}

/// `wot undo`: snapshots unrecorded working-copy edits lazily so nothing is ever lost,
/// restores previous workspace state (or emits compensating forward revision if already synced;
/// refuses landed `main@N`), then updates working copy files on disk.
pub fn undo_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
) -> Result<LocalRestoreOutcome> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;

    let store = daemon.local_store().as_ref();
    let live = capture_ws_snapshot(daemon, ws_id)?;
    let expected = expected_snapshot_at_cursor(store, ws_id)?;
    let mut recorded_snapshot_op = None;
    if let Some(exp) = expected
        && snapshots_differ(&live, &exp)
    {
        let label = format_snapshot_op_label(
            store,
            live.current_change_id,
            exp.working_tree,
            live.working_tree,
        );
        let row = record_op(store, ws_id, &label, &exp, &live, now_ns())?;
        recorded_snapshot_op = Some(row.op_seq);
    }

    let outcome = apply_undo_with_live(
        store,
        ws_id,
        Some(&live),
        recorded_snapshot_op,
        caller,
        now_ns(),
    )?;
    if let Some(cid) = outcome.restored_change_id {
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &outcome.restored_tree)?;
    }
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(outcome)
}

/// Zero-mutation preview for `wot undo --dry-run`.
pub fn preview_undo_workspace(
    daemon: &WorkstationDaemon,
    _caller: &SessionContext,
    ws_id: &str,
) -> Result<UndoRedoDryRunReport> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let store = daemon.local_store().as_ref();
    let ro = ReadOnlyOverlayStore::new(store);
    let live = capture_live_ws_snapshot_readonly(daemon, &ro, ws_id)?;
    let active = read_active_op_seq(store, ws_id)?;
    let expected = expected_snapshot_at_cursor(store, ws_id)?;

    if let Some(exp) = expected
        && snapshots_differ(&live, &exp)
    {
        let post_sync = check_restore_constraints(store, ws_id, &live, &exp)?;
        let (to_write, to_remove) =
            diff_trees_written_removed(&ro, live.working_tree, exp.working_tree)?;
        let target_cmd = format_snapshot_op_label(
            &ro,
            live.current_change_id,
            exp.working_tree,
            live.working_tree,
        );
        let at_from = live.current_change_id.map(|c| c.to_k_to_z()[..4].to_owned());
        let at_to = exp.current_change_id.map(|c| c.to_k_to_z()[..4].to_owned());
        let at_will_move = at_from != at_to;
        return Ok(UndoRedoDryRunReport {
            action: "undo".to_owned(),
            would_mutate: false,
            summary: format!(
                "would record un-snapshotted working-copy edits as op #{}, then undo back to op #{active}",
                active + 1
            ),
            target_op_seq: active + 1,
            target_op_id: "pending".to_owned(),
            target_cmd,
            cursor_before: active,
            cursor_after: active,
            snapshot_op_required: true,
            at_will_move,
            at_from_prefix: at_from,
            at_to_prefix: at_to,
            files_to_write: to_write,
            files_to_remove: to_remove,
            post_sync_compensating: post_sync,
        });
    }

    let row = peek_undo_row(store, ws_id)?.ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            "nothing to undo in this workspace (cursor is at op #0); run 'wot history' to inspect recorded operations",
        )
    })?;
    let target = row.prev_snapshot()?;
    let post_sync = check_restore_constraints(store, ws_id, &live, &target)?;
    let (to_write, to_remove) =
        diff_trees_written_removed(&ro, live.working_tree, target.working_tree)?;
    let at_from = live.current_change_id.map(|c| c.to_k_to_z()[..4].to_owned());
    let at_to = target.current_change_id.map(|c| c.to_k_to_z()[..4].to_owned());
    let at_will_move = at_from != at_to;
    let new_cursor = active.saturating_sub(1);

    Ok(UndoRedoDryRunReport {
        action: "undo".to_owned(),
        would_mutate: false,
        summary: format!(
            "would undo op #{active} '{}' -> cursor to op #{new_cursor}",
            row.cmd
        ),
        target_op_seq: row.op_seq,
        target_op_id: row.op_id_hex(),
        target_cmd: row.cmd,
        cursor_before: active,
        cursor_after: new_cursor,
        snapshot_op_required: false,
        at_will_move,
        at_from_prefix: at_from,
        at_to_prefix: at_to,
        files_to_write: to_write,
        files_to_remove: to_remove,
        post_sync_compensating: post_sync,
    })
}

/// `wot redo`: refuses if post-undo working-copy edits exist (keeping redo stack and new edits safe),
/// otherwise re-applies previously undone operation and updates working copy files on disk.
pub fn redo_workspace(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
) -> Result<LocalRestoreOutcome> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let store = daemon.local_store().as_ref();

    // Check read-only first so a refused redo never mutates `@` in `local_store`.
    let ro = ReadOnlyOverlayStore::new(store);
    let ro_live = capture_live_ws_snapshot_readonly(daemon, &ro, ws_id)?;
    let expected = expected_snapshot_at_cursor(store, ws_id)?;
    if let Some(exp) = expected
        && snapshots_differ(&ro_live, &exp)
    {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            "cannot redo: working copy has new edits since undo. Revert disk edits or undo/commit them before redoing.",
        ));
    }

    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    let live = capture_ws_snapshot(daemon, ws_id)?;
    let outcome = apply_redo_with_live(store, ws_id, Some(&live), caller, now_ns())?;
    if let Some(cid) = outcome.restored_change_id {
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &outcome.restored_tree)?;
    }
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(outcome)
}

/// Zero-mutation preview for `wot redo --dry-run`.
pub fn preview_redo_workspace(
    daemon: &WorkstationDaemon,
    _caller: &SessionContext,
    ws_id: &str,
) -> Result<UndoRedoDryRunReport> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let store = daemon.local_store().as_ref();
    let ro = ReadOnlyOverlayStore::new(store);
    let live = capture_live_ws_snapshot_readonly(daemon, &ro, ws_id)?;
    let active = read_active_op_seq(store, ws_id)?;
    if let Some(exp) = expected_snapshot_at_cursor(store, ws_id)?
        && snapshots_differ(&live, &exp)
    {
        return Err(WorkstationError::domain(
            WireErrorCode::CasMismatch,
            "cannot redo: working copy has new edits since undo (saved in @). Undo or commit them before redoing.",
        ));
    }
    let Some((_, row)) = peek_redo_row(store, ws_id)? else {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("nothing to redo in this workspace (cursor is at op #{active})"),
        ));
    };
    let target = row.new_snapshot()?;
    let post_sync = check_restore_constraints(store, ws_id, &live, &target)?;
    let (to_write, to_remove) =
        diff_trees_written_removed(&ro, live.working_tree, target.working_tree)?;
    let at_from = live.current_change_id.map(|c| c.to_k_to_z()[..4].to_owned());
    let at_to = target.current_change_id.map(|c| c.to_k_to_z()[..4].to_owned());
    let at_will_move = at_from != at_to;

    Ok(UndoRedoDryRunReport {
        action: "redo".to_owned(),
        would_mutate: false,
        summary: format!(
            "would redo op #{} '{}' -> cursor to op #{}",
            row.op_seq, row.cmd, row.op_seq
        ),
        target_op_seq: row.op_seq,
        target_op_id: row.op_id_hex(),
        target_cmd: row.cmd,
        cursor_before: active,
        cursor_after: row.op_seq,
        snapshot_op_required: false,
        at_will_move,
        at_from_prefix: at_from,
        at_to_prefix: at_to,
        files_to_write: to_write,
        files_to_remove: to_remove,
        post_sync_compensating: post_sync,
    })
}

/// `wot history --restore <op_id>`: snapshots unrecorded work first when moving backwards,
/// restores workspace state at `op_id`, and syncs files on disk.
pub fn restore_workspace_history(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    op_id: &str,
) -> Result<LocalRestoreOutcome> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let store = daemon.local_store().as_ref();

    // Resolve target row BEFORE recording any snapshot op so redoable rows remain readable.
    let (active, _, target_row) = find_op_row_by_prefix(store, ws_id, op_id)?;
    let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    let live = capture_ws_snapshot(daemon, ws_id)?;
    let expected = expected_snapshot_at_cursor(store, ws_id)?;
    if let Some(exp) = expected
        && snapshots_differ(&live, &exp)
    {
        if target_row.op_seq <= active {
            let label = format_snapshot_op_label(
                store,
                live.current_change_id,
                exp.working_tree,
                live.working_tree,
            );
            let _ = record_op(store, ws_id, &label, &exp, &live, now_ns())?;
        } else {
            return Err(WorkstationError::domain(
                WireErrorCode::CasMismatch,
                "cannot restore forward op: working copy has new edits since undo (saved in @)",
            ));
        }
    }

    let outcome = apply_restore_with_live(store, ws_id, op_id, Some(&live), caller, now_ns())?;
    if let Some(cid) = outcome.restored_change_id {
        sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, cid, &outcome.restored_tree)?;
    }
    let _ = daemon.refresh_prompt(ws_id, false);
    Ok(outcome)
}

// ─────────────────────────────── wot recover (Feature 1) ───────────────────────────────

fn collect_reachable_objects_for_recover(store: &dyn StoreBackend) -> Result<HashSet<ObjectId>> {
    use wot_model::{CborValue, IntMapReader};

    let mut stack: Vec<ObjectId> = Vec::new();
    for (_, v) in store.kv_prefix_scan(KvPartition::RefHeads, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(CborValue::Bytes(b)) = r.take_opt(0)
            && let Ok(id) = ObjectId::from_slice(b)
            && id != ObjectId::ZERO
        {
            stack.push(id);
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::MainSeq, &[])? {
        if let Ok(entry) = MainSeqEntry::decode(&v) {
            if entry.revision != ObjectId::ZERO {
                stack.push(entry.revision);
            }
            if entry.tree != ObjectId::ZERO {
                stack.push(entry.tree);
            }
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::ChangeMeta, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Ok(CborValue::Array(revs)) = r.take_req(0)
        {
            for item in revs {
                if let CborValue::Bytes(b) = item
                    && let Ok(id) = ObjectId::from_slice(b)
                    && id != ObjectId::ZERO
                {
                    stack.push(id);
                }
            }
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::Pins, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Ok(CborValue::Array(items)) = r.take_req(0)
        {
            for item in items {
                if let CborValue::Bytes(b) = item
                    && let Ok(id) = ObjectId::from_slice(b)
                    && id != ObjectId::ZERO
                {
                    stack.push(id);
                }
            }
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::WsRec, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(CborValue::Bytes(b)) = r.take_opt(3)
            && let Ok(id) = ObjectId::from_slice(b)
            && id != ObjectId::ZERO
        {
            stack.push(id);
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::WsState, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(CborValue::Map(pairs)) = r.take_opt(1)
        {
            for (_, val) in pairs {
                if let CborValue::Bytes(b) = val
                    && let Ok(id) = ObjectId::from_slice(b)
                    && id != ObjectId::ZERO
                {
                    stack.push(id);
                }
            }
        }
    }
    stack.extend(collect_all_local_ops_roots(store)?);

    let mut visited = HashSet::new();
    while let Some(id) = stack.pop() {
        if id == ObjectId::ZERO || !visited.insert(id) {
            continue;
        }
        if store.is_purged(&id).unwrap_or(false) {
            continue;
        }
        if let Ok(raw) = store.get_obj(&id)
            && let Ok(obj) = WotObject::from_cbor_bytes(&raw)
        {
            for child in object_children(&obj) {
                if child != ObjectId::ZERO && !visited.contains(&child) {
                    stack.push(child);
                }
            }
        }
    }
    Ok(visited)
}

pub(crate) fn inspect_tree_purge_and_missing(
    store: &dyn StoreBackend,
    root_tree: ObjectId,
) -> Result<(Option<ObjectId>, usize)> {
    let mut stack = vec![root_tree];
    let mut visited = HashSet::new();
    let mut purged = None;
    let mut missing = 0usize;

    while let Some(id) = stack.pop() {
        if id == ObjectId::ZERO || !visited.insert(id) {
            continue;
        }
        if store.is_purged(&id)? {
            purged.get_or_insert(id);
            continue;
        }
        if !store.has_obj(&id)? {
            missing += 1;
            continue;
        }
        if let Ok(raw) = store.get_obj(&id)
            && let Ok(obj) = WotObject::from_cbor_bytes(&raw)
        {
            match &obj {
                WotObject::Tree(t) => {
                    for e in &t.entries {
                        if let EntryId::Wot(cid) = e.id {
                            stack.push(cid);
                        }
                    }
                }
                WotObject::Blob(wot_model::BlobObject::Chunked { chunks, .. }) => {
                    for ch in chunks {
                        stack.push(ch.chunk_id);
                    }
                }
                WotObject::Conflict(c) => {
                    for s in c.removes.iter().chain(c.adds.iter()) {
                        if let EntryId::Wot(cid) = s.id {
                            stack.push(cid);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok((purged, missing))
}

fn rev_belongs_to_repo(store: &dyn StoreBackend, repo_id: &str, rev: &RevisionObject) -> Result<bool> {
    if let Some(owner_repo) = store.kv_get(
        KvPartition::ChangeIds,
        &change_ids_rev_key(&rev.change_id.display_bytes()),
    )? {
        return Ok(owner_repo.as_slice() == repo_id.as_bytes());
    }
    Ok(true)
}

/// `wot recover --list`: enumerate unreachable `RevisionObject`s in `local_store` for this repo,
/// deduplicated by `(change_id, tree)` and sorted newest first.
pub fn recover_list(
    daemon: &WorkstationDaemon,
    _caller: &SessionContext,
    ws_id: &str,
) -> Result<Vec<RecoverCandidate>> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    let store = daemon.local_store().as_ref();
    let reachable = collect_reachable_objects_for_recover(store)?;

    let mut by_key: BTreeMap<(ChangeId, ObjectId), RecoverCandidate> = BTreeMap::new();
    for id in store.list_ids()? {
        if reachable.contains(&id) || store.is_purged(&id)? {
            continue;
        }
        let Ok(raw) = store.get_obj(&id) else {
            continue;
        };
        let Ok(WotObject::Revision(rev)) = WotObject::from_cbor_bytes(&raw) else {
            continue;
        };
        if !rev_belongs_to_repo(store, &info.repo_id, &rev)? {
            continue;
        }
        // Skip empty initial genesis revisions without changed files.
        if rev.changed.is_empty() && rev.description == "genesis" && rev.parents.is_empty() {
            continue;
        }
        let (purged_opt, missing) = inspect_tree_purge_and_missing(store, rev.tree)?;
        let changed_files: Vec<String> = if !rev.changed.is_empty() {
            rev.changed
                .iter()
                .map(|c| {
                    format!(
                        "{} {}",
                        wot_vcs::changed_op_str(c.op),
                        String::from_utf8_lossy(&c.path)
                    )
                })
                .collect()
        } else {
            flatten_tree_entries(store, &rev.tree, "")
                .map(|m| m.keys().map(|p| format!("file {p}")).collect())
                .unwrap_or_default()
        };
        let key = (rev.change_id, rev.tree);
        let replace = by_key
            .get(&key)
            .is_none_or(|existing| rev.timestamps.commit_ns > existing.commit_ns);
        if replace {
            let short_rev = id.to_hex()[..12].to_owned();
            let change_prefix = rev.change_id.to_k_to_z()[..daemon.config().ui.short_change_prefix_min.min(32)].to_owned();
            by_key.insert(
                key,
                RecoverCandidate {
                    rev_id: id,
                    short_rev,
                    change_id: rev.change_id,
                    change_prefix,
                    description: rev.description,
                    commit_ns: rev.timestamps.commit_ns,
                    changed_files,
                    has_purged_content: purged_opt.is_some(),
                    missing_objects: missing,
                },
            );
        }
    }

    let mut out: Vec<RecoverCandidate> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        b.commit_ns
            .cmp(&a.commit_ns)
            .then_with(|| b.rev_id.to_hex().cmp(&a.rev_id.to_hex()))
    });
    Ok(out)
}

fn resolve_recovery_revision(
    store: &dyn StoreBackend,
    repo_id: &str,
    spec: &str,
) -> Result<(ObjectId, RevisionObject)> {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed
        .strip_prefix("k_to_z:")
        .or_else(|| trimmed.strip_prefix("change:"))
    {
        return resolve_recovery_by_change_spec(store, repo_id, rest, trimmed);
    }

    let explicit_rev = trimmed.starts_with("rev:") || trimmed.starts_with("blake3:");
    let hex_needle = trimmed
        .strip_prefix("rev:")
        .unwrap_or(trimmed)
        .strip_prefix("blake3:")
        .unwrap_or_else(|| trimmed.strip_prefix("rev:").unwrap_or(trimmed))
        .to_ascii_lowercase();
    if !explicit_rev && !hex_needle.chars().all(|c| c.is_ascii_hexdigit()) {
        return resolve_recovery_by_change_spec(store, repo_id, trimmed, trimmed);
    }
    if hex_needle.len() < 4 || !hex_needle.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("invalid revision reference `{spec}`; pass a 'blake3:...' revision ID, >= 4 hex chars, or k..z change prefix from 'wot recover --list'"),
        ));
    }
    if hex_needle.len() == 64 {
        let oid: ObjectId = format!("blake3:{hex_needle}")
            .parse()
            .map_err(|e| WorkstationError::domain(WireErrorCode::PathInvalid, format!("{e}")))?;
        if store.is_purged(&oid)? {
            return Err(WorkstationError::domain(
                WireErrorCode::Purged,
                format!("revision {oid} has been purged"),
            ));
        }
        let raw = store.get_obj(&oid).map_err(|_| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("revision `{spec}` not found in local store; run 'wot recover --list'"),
            )
        })?;
        let WotObject::Revision(rev) = WotObject::from_cbor_bytes(&raw)? else {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                format!("object {oid} is not a revision"),
            ));
        };
        if !rev_belongs_to_repo(store, repo_id, &rev)? {
            return Err(WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("revision {oid} belongs to a different repository"),
            ));
        }
        return Ok((oid, rev));
    }

    let reachable = collect_reachable_objects_for_recover(store)?;
    let mut unreach_matches = Vec::new();
    let mut all_matches = Vec::new();
    for id in store.list_ids()? {
        if !id.to_hex().starts_with(&hex_needle) || store.is_purged(&id)? {
            continue;
        }
        if let Ok(raw) = store.get_obj(&id)
            && let Ok(WotObject::Revision(rev)) = WotObject::from_cbor_bytes(&raw)
            && rev_belongs_to_repo(store, repo_id, &rev)?
        {
            if !reachable.contains(&id) {
                unreach_matches.push((id, rev.clone()));
            }
            all_matches.push((id, rev));
        }
    }
    let chosen = if !unreach_matches.is_empty() {
        unreach_matches
    } else {
        all_matches
    };
    match chosen.len() {
        0 => {
            for (k, _) in store.kv_prefix_scan(KvPartition::PurgeEpochs, &[0x02])? {
                if k.len() == 33
                    && let Ok(pid) = ObjectId::from_slice(&k[1..33])
                    && pid.to_hex().starts_with(&hex_needle)
                {
                    return Err(WorkstationError::domain(
                        WireErrorCode::Purged,
                        format!("revision {pid} has been purged"),
                    ));
                }
            }
            Err(WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("no revision matched `{spec}` in local store; run 'wot recover --list'"),
            ))
        }
        1 => chosen.into_iter().next().ok_or_else(|| {
            WorkstationError::domain(
                WireErrorCode::NotFound,
                format!("no revision matched `{spec}` in local store"),
            )
        }),
        _ => Err(WorkstationError::domain(
            WireErrorCode::AmbiguousPrefix,
            format!("revision prefix `{spec}` matches multiple revisions; provide more hex characters"),
        )),
    }
}

fn resolve_recovery_by_change_spec(
    store: &dyn StoreBackend,
    repo_id: &str,
    raw_change: &str,
    orig_spec: &str,
) -> Result<(ObjectId, RevisionObject)> {
    let needle = raw_change.trim().to_ascii_lowercase();
    let parsed_uuid = needle.parse::<ChangeId>().ok();
    let is_k_to_z = !needle.is_empty() && needle.bytes().all(|b| (b'k'..=b'z').contains(&b));
    if parsed_uuid.is_none() && !is_k_to_z {
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            format!("invalid recovery target `{orig_spec}`; pass a hex rev prefix, k..z change prefix, or UUID"),
        ));
    }

    let matches_cid = |cid: ChangeId| -> bool {
        if let Some(exact) = parsed_uuid {
            cid == exact
        } else {
            cid.to_k_to_z().starts_with(&needle)
        }
    };

    let reachable = collect_reachable_objects_for_recover(store)?;
    let mut by_cid_unreach: BTreeMap<ChangeId, Vec<(ObjectId, RevisionObject)>> = BTreeMap::new();
    let mut by_cid_all: BTreeMap<ChangeId, Vec<(ObjectId, RevisionObject)>> = BTreeMap::new();
    let mut saw_purged_rev = false;

    for id in store.list_ids()? {
        if let Ok(raw) = store.get_obj(&id)
            && let Ok(WotObject::Revision(rev)) = WotObject::from_cbor_bytes(&raw)
            && matches_cid(rev.change_id)
            && rev_belongs_to_repo(store, repo_id, &rev)?
        {
            if store.is_purged(&id)? {
                saw_purged_rev = true;
                continue;
            }
            if !reachable.contains(&id) {
                by_cid_unreach
                    .entry(rev.change_id)
                    .or_default()
                    .push((id, rev.clone()));
            }
            by_cid_all
                .entry(rev.change_id)
                .or_default()
                .push((id, rev));
        }
    }

    let selected_map = if !by_cid_unreach.is_empty() {
        by_cid_unreach
    } else {
        by_cid_all
    };

    if selected_map.is_empty() {
        if saw_purged_rev {
            return Err(WorkstationError::domain(
                WireErrorCode::Purged,
                format!("all matching revisions for `{orig_spec}` have been purged"),
            ));
        }
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("no change matched `{orig_spec}` in local store; run 'wot recover --list'"),
        ));
    }
    if selected_map.len() > 1 {
        return Err(WorkstationError::domain(
            WireErrorCode::AmbiguousPrefix,
            format!("change prefix `{orig_spec}` matches multiple changes; provide more k..z characters"),
        ));
    }

    let (cid, mut revs) = selected_map.into_iter().next().ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("no change matched `{orig_spec}`"),
        )
    })?;
    revs.sort_by(|a, b| {
        b.1.timestamps
            .commit_ns
            .cmp(&a.1.timestamps.commit_ns)
            .then_with(|| b.0.to_hex().cmp(&a.0.to_hex()))
    });
    if let Ok(Some(meta)) = read_change_meta(store, repo_id, &cid)
        && let Some(tip) = meta.tip()
        && let Some(idx) = revs.iter().position(|(id, _)| *id == tip)
    {
        return Ok(revs.swap_remove(idx));
    }
    revs.into_iter().next().ok_or_else(|| {
        WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("no revision matched `{orig_spec}`"),
        )
    })
}

/// `wot recover <rev> [--dry-run]`: recover a revision from `local_store` as a new change
/// stacked on `@`, refusing purged content and recording `local_ops`.
pub fn recover_revision(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    rev_spec: &str,
    dry_run: bool,
) -> Result<RecoverApplyReport> {
    let lock = daemon.locks().get(ws_id);
    let _g = lock.lock();
    let info = daemon.workspace_info(ws_id)?;
    if !dry_run {
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }

    let store = daemon.local_store().as_ref();
    let (rec_id, rec_rev) = resolve_recovery_revision(store, &info.repo_id, rev_spec)?;
    if let (Some(purged_oid), _) = inspect_tree_purge_and_missing(store, rec_rev.tree)? {
        return Err(WorkstationError::domain(
            WireErrorCode::Purged,
            format!("cannot recover revision {rec_id}: references purged object {purged_oid}"),
        ));
    }
    let (_, missing) = inspect_tree_purge_and_missing(store, rec_rev.tree)?;
    if missing > 0 {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("cannot recover revision {rec_id}: {missing} object(s) missing from local store"),
        ));
    }

    let ro = ReadOnlyOverlayStore::new(store);
    let work_store: &dyn StoreBackend = if dry_run { &ro } else { store };
    let live_snap = if dry_run {
        capture_live_ws_snapshot_readonly(daemon, &ro, ws_id)?
    } else {
        capture_ws_snapshot(daemon, ws_id)?
    };
    let cur_tip = live_snap
        .current_change_id
        .and_then(|cid| live_snap.change_heads.get(&cid).map(|s| s.head_rev));

    let base_spec = match rec_rev.parents.first() {
        Some(pid)
            if !store.is_purged(pid)? && store.has_obj(pid)? && load_revision(work_store, pid).is_ok() =>
        {
            MergeBaseSpec::Revision(*pid)
        }
        _ => {
            let empty = TreeObject::new(Vec::new(), None)?;
            MergeBaseSpec::Tree(work_store.put_model_object(&WotObject::Tree(empty))?)
        }
    };
    let onto = match cur_tip {
        Some(tid) if load_revision(work_store, &tid).is_ok() => RevisionOrTree::Revision(tid),
        _ if live_snap.working_tree != ObjectId::ZERO => RevisionOrTree::Tree(live_snap.working_tree),
        _ => {
            let empty = TreeObject::new(Vec::new(), None)?;
            RevisionOrTree::Tree(work_store.put_model_object(&WotObject::Tree(empty))?)
        }
    };
    let merged = three_way_merge_trees(
        work_store,
        base_spec,
        RevisionOrTree::Revision(rec_id),
        onto,
        MergeContext::default(),
    )?;

    let desc = if rec_rev.description.trim().is_empty() {
        format!("recovered: rev {}", &rec_id.to_hex()[..8])
    } else {
        format!(
            "recovered: {}",
            rec_rev.description.lines().next().unwrap_or("")
        )
    };
    let applied_files: Vec<String> = merged
        .changed
        .iter()
        .map(|c| {
            format!(
                "{} {}",
                wot_vcs::changed_op_str(c.op),
                String::from_utf8_lossy(&c.path)
            )
        })
        .collect();

    let conflict_paths: Vec<String> = merged
        .conflicts
        .iter()
        .map(|c| String::from_utf8_lossy(&c.path).into_owned())
        .collect();

    if dry_run {
        let cur_prefix = live_snap
            .current_change_id
            .map_or_else(|| "@".to_owned(), |c| c.to_k_to_z()[..4].to_owned());
        return Ok(RecoverApplyReport {
            dry_run: true,
            would_mutate: false,
            recovered_rev: rec_id,
            change_id: rec_rev.change_id,
            change_prefix: "<new>".to_owned(),
            description: desc,
            applied_files,
            conflicts: conflict_paths,
            summary: format!(
                "would recover revision {} onto a new change stacked on @ ({cur_prefix})",
                &rec_id.to_hex()[..12]
            ),
        });
    }

    let prev = live_snap;
    let new_cid = ChangeId::new_v7();
    let now = now_ns();
    let new_rev = RevisionObject {
        tree: merged.root_tree_id,
        parents: cur_tip.into_iter().collect(),
        changed: merged.changed,
        change_id: new_cid,
        description: desc.clone(),
        by: caller.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: now,
            author_tz_min: 0,
            commit_ns: now,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: if rec_rev.by == caller.to_by_chain() {
            rec_rev.co_authors.clone()
        } else {
            let mut ca = rec_rev.co_authors.clone();
            ca.push(CoAuthor {
                kind: PrincipalKind::User,
                id: rec_rev.by.user_id.clone(),
                role: Some("recovered-from".to_owned()),
            });
            ca
        },
        predecessors: vec![rec_id],
        git_author: None,
    };
    let new_rev_id = store.put_model_object(&WotObject::Revision(new_rev))?;
    let meta = ChangeMeta {
        revisions: vec![new_rev_id],
        description: desc.clone(),
        owner_user_id: caller.user_id.clone(),
        owner_via: caller.via.clone(),
        approvals: Vec::new(),
        split_parent: None,
        status: ChangeStatus::Open,
        imported_from: None,
    };
    let mut txn = RefTxn::new(store);
    txn.advance(
        &info.repo_id,
        &change_ref_name(&new_cid),
        new_rev_id,
        &principal_of(caller),
        now,
        "recover",
    )?;
    stage_change_meta(&mut txn.batch, &info.repo_id, &new_cid, &meta)?;
    store.kv_write_batch(txn.batch)?;

    update_ws_rec_current_change(store, ws_id, new_cid, cur_tip)?;
    let mut ws_state = read_ws_state(store, ws_id)?.unwrap_or_else(|| WsStateRecord {
        repo_id: info.repo_id.clone(),
        last_synced_heads: BTreeMap::new(),
        unsynced_changes: Vec::new(),
    });
    ws_state.mark_unsynced(new_cid);
    write_ws_state(store, ws_id, &ws_state)?;

    sync_working_copy_to_tree(daemon, ws_id, &info.repo_id, new_cid, &merged.root_tree_id)?;
    let next = capture_ws_snapshot(daemon, ws_id)?;
    record_op(
        store,
        ws_id,
        &format!("recover {}", &rec_id.to_hex()[..8]),
        &prev,
        &next,
        now,
    )?;
    let _ = daemon.refresh_prompt(ws_id, false);
    let prefix = short_k_to_z_prefix(
        store,
        &info.repo_id,
        new_cid,
        daemon.config().ui.short_change_prefix_min,
    );
    Ok(RecoverApplyReport {
        dry_run: false,
        would_mutate: true,
        recovered_rev: rec_id,
        change_id: new_cid,
        change_prefix: prefix.clone(),
        description: desc,
        applied_files,
        conflicts: conflict_paths,
        summary: format!(
            "recovered {} as new change '{prefix}' stacked on @",
            &rec_id.to_hex()[..12]
        ),
    })
}

// ─────────────────────────────── sync (§22.2 item 3) ───────────────────────────────

/// Request options for [`sync_workspace_with_opts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    pub ws_id: String,
    pub dry_run: bool,
    pub rebase_onto_main: bool,
}

impl Default for SyncRequest {
    fn default() -> Self {
        Self {
            ws_id: "default".to_owned(),
            dry_run: false,
            rebase_onto_main: true,
        }
    }
}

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
    sync_workspace_with_opts(
        daemon,
        caller,
        brain,
        token,
        SyncRequest {
            ws_id: ws_id.to_owned(),
            dry_run,
            rebase_onto_main: true,
        },
    )
    .await
}

/// Like [`sync_workspace`], respecting [`SyncRequest::rebase_onto_main`] (e.g. `sync --no-rebase`).
pub async fn sync_workspace_with_opts(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    req: SyncRequest,
) -> Result<std::result::Result<SyncReport, SyncDryRunReport>> {
    let ws_id = req.ws_id.as_str();
    let dry_run = req.dry_run;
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
    let mut pull = brain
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
    pull.objects = Vec::new();
    pull.pack_stream = Vec::new();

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

    // Stop closure at revisions already on `main` or previously known synced heads,
    // and seed known tree/blob hashes from `main@tip` + stopped ancestor revisions so small edits
    // in large repos never re-pack unchanged subtrees/blobs.
    let mut stop_at: HashSet<ObjectId> = ws_state.last_synced_heads.values().copied().collect();
    let mut extra_known_revs: Vec<ObjectId> = stop_at.iter().copied().collect();
    let main_entries =
        wot_vcs::main_entries_since(daemon.local_store().as_ref(), &info.repo_id, 0)?;
    for (_, e) in &main_entries {
        stop_at.insert(e.revision);
    }
    if let Some((_, tip)) = main_entries.last() {
        extra_known_revs.push(tip.revision);
    }
    let push_objects = collect_local_push_objects_with_anchors(
        daemon.local_store().as_ref(),
        &push_roots,
        &stop_at,
        &extra_known_revs,
    )?;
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
                rebase_onto_main: req.rebase_onto_main,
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
    let mut pull2 = brain
        .sync_pull(token, &info.repo_id, pull.main_tip_seq, &post_pull_cids)
        .await?;
    let _ = daemon.apply_purge_tombs(pull2.brain_purge_epoch, &pull2.missed_tombs)?;
    import_pull_into_local_store(daemon, &pull2, &HashSet::new())?;
    pull2.objects = Vec::new();
    pull2.pack_stream = Vec::new();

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

/// Resolve a revset / `k..z` prefix / `@` / `main@N` reference cleanly over `ws_daemon.sock`.
pub fn resolve_ref_for_ws(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    snapshot_first: bool,
) -> Result<serde_json::Value> {
    if snapshot_first {
        let _ = daemon.snapshot_working_copy(ws_id, caller)?;
    }
    let info = daemon.workspace_info(ws_id)?;
    let store = daemon.local_store().as_ref();
    let spec = revset.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("@");

    if let Ok(cid) = resolve_local_change(daemon, caller, &info.repo_id, ws_id, Some(spec)) {
        let (meta, rev_id) = read_change_tip(store, &info.repo_id, &cid)?;
        let rev = load_revision(store, &rev_id)?;
        let prefix = short_k_to_z_prefix(
            store,
            &info.repo_id,
            cid,
            daemon.config().ui.short_change_prefix_min,
        );
        return Ok(json!({
            "repo": info.repo_id,
            "ws_id": ws_id,
            "change_id": cid.to_string(),
            "change_prefix": prefix,
            "rev_id": rev_id.to_string(),
            "tree_id": rev.tree.to_string(),
            "description": meta.description,
            "status": meta.status,
            "owner_user_id": meta.owner_user_id,
            "parents": rev.parents,
        }));
    }

    let rev_id = resolve_local_revision(daemon, caller, &info.repo_id, ws_id, spec)?;
    let rev = load_revision(store, &rev_id)?;
    let meta_opt = read_change_meta(store, &info.repo_id, &rev.change_id)?;
    let prefix = short_k_to_z_prefix(
        store,
        &info.repo_id,
        rev.change_id,
        daemon.config().ui.short_change_prefix_min,
    );
    Ok(json!({
        "repo": info.repo_id,
        "ws_id": ws_id,
        "change_id": rev.change_id.to_string(),
        "change_prefix": prefix,
        "rev_id": rev_id.to_string(),
        "tree_id": rev.tree.to_string(),
        "description": meta_opt.as_ref().map_or(rev.description.as_str(), |m| m.description.as_str()),
        "status": meta_opt.as_ref().map_or(ChangeStatus::Landed, |m| m.status),
        "owner_user_id": meta_opt.as_ref().map(|m| m.owner_user_id.as_str()).unwrap_or(""),
        "parents": rev.parents,
    }))
}

fn parse_split_first_contents(args: &serde_json::Value) -> Result<Vec<(String, Vec<u8>)>> {
    let raw = args
        .get("first_file_contents")
        .or_else(|| args.get("first_files"));
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Ok(Vec::new());
    };
    if arr.is_empty() || arr.iter().all(|v| v.is_string()) {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(pair) = item.as_array()
            && pair.len() == 2
            && let Some(path) = pair[0].as_str()
        {
            let bytes = if let Some(s) = pair[1].as_str() {
                s.as_bytes().to_vec()
            } else {
                serde_json::from_value::<Vec<u8>>(pair[1].clone())?
            };
            out.push((path.to_owned(), bytes));
            continue;
        }
        if let Some(obj) = item.as_object()
            && let Some(path) = obj.get("path").and_then(|v| v.as_str())
        {
            if let Some(s) = obj.get("content").and_then(|v| v.as_str()) {
                out.push((path.to_owned(), s.as_bytes().to_vec()));
                continue;
            }
            if let Some(b) = obj.get("bytes") {
                out.push((path.to_owned(), serde_json::from_value::<Vec<u8>>(b.clone())?));
                continue;
            }
        }
        return Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "invalid `first_file_contents` item; expected `(path, bytes|text)`",
        ));
    }
    Ok(out)
}

// ─────────────────────────────── WsCmd IPC dispatcher ───────────────────────────────

fn ws_cmd_cli_name(action: WsCmdAction) -> &'static str {
    match action {
        WsCmdAction::Open => "open",
        WsCmdAction::Bundle => "bundle",
        WsCmdAction::St => "st",
        WsCmdAction::Diff => "diff",
        WsCmdAction::Graph => "graph",
        WsCmdAction::Start => "start",
        WsCmdAction::Switch => "switch",
        WsCmdAction::Desc => "desc",
        WsCmdAction::Split => "split",
        WsCmdAction::Fold => "fold",
        WsCmdAction::Move => "move",
        WsCmdAction::Drop => "drop",
        WsCmdAction::Resolve => "resolve",
        WsCmdAction::ResolveRef => "resolve_ref",
        WsCmdAction::Undo => "undo",
        WsCmdAction::Redo => "redo",
        WsCmdAction::History => "history",
        WsCmdAction::Recover => "recover",
        WsCmdAction::Sync => "sync",
        WsCmdAction::Inspect => "inspect",
        WsCmdAction::CheckpointCreate
        | WsCmdAction::CheckpointList
        | WsCmdAction::CheckpointShow
        | WsCmdAction::CheckpointRestore
        | WsCmdAction::CheckpointDelete => "checkpoint",
        WsCmdAction::Search => "search",
        WsCmdAction::Symbols | WsCmdAction::SymbolsIngest => "symbols",
        WsCmdAction::Map | WsCmdAction::Impact => "inspect",
        WsCmdAction::Check => "check",
    }
}

/// Dispatch `WireOp::WsCmd { action, args }` from `ws_daemon.sock`.
pub async fn handle_ws_cmd(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    action: WsCmdAction,
    args: serde_json::Value,
) -> Result<serde_json::Value> {
    if caller.revoked || now_ns() >= caller.expires_ns {
        return Err(WorkstationError::domain(
            WireErrorCode::Unauthenticated,
            "session is revoked or expired",
        ));
    }
    if caller.principal_kind != PrincipalKind::User
        && let Some(allow) = &caller.grant.cli_allow
    {
        let cli_name = ws_cmd_cli_name(action);
        let permitted = allow.contains(cli_name)
            || (action == WsCmdAction::ResolveRef
                && (allow.contains("st")
                    || allow.contains("diff")
                    || allow.contains("graph")
                    || allow.contains("review")
                    || allow.contains("inspect")));
        if !permitted {
            return Err(WorkstationError::domain(
                WireErrorCode::GrantDenied,
                format!("command `{cli_name}` is not in this session's cli_allow grant"),
            ));
        }
    }

    let ws_id = args
        .get("ws_id")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    let token = args
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    match action {
        WsCmdAction::Open => {
            let repo = args
                .get("repo")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `repo`"))?;
            let dir_str = args
                .get("dir")
                .or_else(|| args.get("ws_root"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `dir`"))?;
            let mode_str = args.get("mode").and_then(|v| v.as_str()).unwrap_or("local_full");
            let plain = args
                .get("plain")
                .and_then(|v| v.as_bool())
                .unwrap_or(mode_str == "plain");
            let sparse_paths: Option<Vec<String>> = args
                .get("sparse_paths")
                .or_else(|| args.get("sparse"))
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .filter(|v: &Vec<String>| !v.is_empty());
            let mode = match sparse_paths {
                Some(paths) => OpenWorkspaceMode::Sparse(paths),
                None if mode_str == "sparse" => OpenWorkspaceMode::Sparse(Vec::new()),
                None => OpenWorkspaceMode::LocalFull,
            };
            let acl_deny_prefixes: Vec<String> = args
                .get("acl_deny_prefixes")
                .or_else(|| args.get("acl_deny"))
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let scratch_paths: Vec<String> = args
                .get("scratch_paths")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_else(|| {
                    crate::watcher::DEFAULT_SCRATCH_PATHS
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect()
                });
            let req = OpenWorkspaceRequest {
                ws_id: ws_id.to_owned(),
                repo: repo.to_owned(),
                dir: PathBuf::from(dir_str),
                mode,
                acl_deny_prefixes,
                scratch_paths,
                clone_policy: ClonePolicy::Auto,
                symlink_mode: SymlinkMode::Native,
            };
            let report = if plain {
                if caller.principal_kind != PrincipalKind::User {
                    return Err(WorkstationError::domain(
                        WireErrorCode::UserSessionRequired,
                        "agent sessions cannot initialize new plain workspaces",
                    ));
                }
                open_workspace_plain(daemon, caller, req).await?
            } else {
                let b = brain.ok_or_else(|| {
                    WorkstationError::brain_unreachable(
                        "open",
                        "brain unreachable (pass plain: true for offline local checkout)",
                    )
                })?;
                if token.is_empty() {
                    return Err(WorkstationError::domain(
                        WireErrorCode::Unauthenticated,
                        "missing session token for remote open",
                    ));
                }
                open_workspace(daemon, caller, b, token, req).await?
            };
            Ok(serde_json::to_value(report)?)
        }
        WsCmdAction::ResolveRef => {
            let revset = args
                .get("revset")
                .or_else(|| args.get("ref"))
                .or_else(|| args.get("target"))
                .and_then(|v| v.as_str());
            let snapshot_first = args
                .get("snapshot")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            resolve_ref_for_ws(daemon, caller, ws_id, revset, snapshot_first)
        }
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
            if args
                .get("list_items")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return list_split_items(daemon, caller, ws_id, revset);
            }
            let first_desc = args.get("first_description").and_then(|v| v.as_str());
            let second_desc = args.get("second_description").and_then(|v| v.as_str());
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);

            let first_contents = parse_split_first_contents(&args)?;
            let (first, rest, preview) = if !first_contents.is_empty() {
                split_change_with_contents(
                    daemon,
                    caller,
                    ws_id,
                    revset,
                    &first_contents,
                    first_desc,
                    second_desc,
                    dry_run,
                )?
            } else {
                let paths: Vec<String> = args
                    .get("paths")
                    .or_else(|| args.get("first_files"))
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                split_change_with_messages(
                    daemon,
                    caller,
                    ws_id,
                    revset,
                    &paths,
                    first_desc,
                    second_desc,
                    dry_run,
                )?
            };
            let info = daemon.workspace_info(ws_id)?;
            let store = daemon.local_store();
            let first_prefix = short_k_to_z_prefix(store.as_ref(), &info.repo_id, first, 4);
            let rest_prefix = short_k_to_z_prefix(store.as_ref(), &info.repo_id, rest, 4);
            Ok(json!({
                "first": first.to_string(),
                "first_prefix": first_prefix,
                "first_description": first_desc.unwrap_or(""),
                "rest": rest.to_string(),
                "rest_prefix": rest_prefix,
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
            let force_local = args
                .get("force_local")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let tok_opt = (!token.is_empty()).then_some(token);
            let (cid, preview) = drop_change_with_opts(
                daemon,
                caller,
                brain,
                tok_opt,
                ws_id,
                revset,
                dry_run,
                force_local,
            )
            .await?;
            Ok(json!({ "change_id": cid.to_string(), "dry_run": preview }))
        }
        WsCmdAction::Resolve => {
            if args
                .get("list_conflicts")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return list_conflict_items(daemon, caller, ws_id);
            }
            let info = daemon.workspace_info(ws_id)?;
            let store = daemon.local_store().as_ref();
            let (cid_opt, _) = crate::daemon::read_ws_change_and_base(store, ws_id)?;
            let active_cid = cid_opt.ok_or_else(|| {
                WorkstationError::domain(WireErrorCode::NotFound, "no active @ change")
            })?;
            let (_, tip) = read_change_tip(store, &info.repo_id, &active_cid)?;
            let mut tip_tree = load_revision(store, &tip)?.tree;

            if let Some(items) = args.get("resolutions").and_then(|v| v.as_array()) {
                let protected = if caller.principal_kind != PrincipalKind::User {
                    Some(protected_matcher_for_repo(store, &info.repo_id))
                } else {
                    None
                };
                let mut resolved_paths = Vec::with_capacity(items.len());
                let mut last_cid = active_cid;
                for item in items {
                    let (item_path, choice_val, item_edited) = if let Some(arr) = item.as_array()
                        && arr.len() >= 2
                    {
                        (
                            arr[0].as_str().ok_or_else(|| {
                                WorkstationError::domain(
                                    WireErrorCode::PathInvalid,
                                    "resolution tuple missing path",
                                )
                            })?,
                            Some(&arr[1]),
                            None,
                        )
                    } else {
                        let p = item.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
                            WorkstationError::domain(
                                WireErrorCode::PathInvalid,
                                "resolution item missing `path`",
                            )
                        })?;
                        let cv = item.get("resolution").or_else(|| item.get("choice"));
                        let ed = item.get("edited_text").and_then(|v| v.as_str());
                        (p, cv, ed)
                    };
                    if let Some(ref prot) = protected {
                        check_agent_write_path(caller, &info.repo_id, item_path, prot)?;
                    }
                    let choice = parse_resolve_choice_json(
                        store,
                        &tip_tree,
                        item_path,
                        choice_val,
                        item_edited,
                    )?;
                    last_cid = resolve_conflict(daemon, caller, ws_id, item_path, choice)?;
                    let (_, new_tip) = read_change_tip(store, &info.repo_id, &last_cid)?;
                    tip_tree = load_revision(store, &new_tip)?.tree;
                    resolved_paths.push(item_path.to_owned());
                }
                return Ok(json!({
                    "change_id": last_cid.to_string(),
                    "resolved": resolved_paths,
                }));
            }

            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `path`"))?;
            if caller.principal_kind != PrincipalKind::User {
                let protected = protected_matcher_for_repo(store, &info.repo_id);
                check_agent_write_path(caller, &info.repo_id, path, &protected)?;
            }
            let choice_val = args.get("resolution").or_else(|| args.get("choice"));
            let edited_text = args.get("edited_text").and_then(|v| v.as_str());
            let choice =
                parse_resolve_choice_json(store, &tip_tree, path, choice_val, edited_text)?;
            let cid = resolve_conflict(daemon, caller, ws_id, path, choice)?;
            Ok(json!({ "change_id": cid.to_string() }))
        }
        WsCmdAction::Undo => {
            if args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false) {
                let rep = preview_undo_workspace(daemon, caller, ws_id)?;
                Ok(serde_json::to_value(rep)?)
            } else {
                let out = undo_workspace(daemon, caller, ws_id)?;
                Ok(serde_json::to_value(out)?)
            }
        }
        WsCmdAction::Redo => {
            if args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false) {
                let rep = preview_redo_workspace(daemon, caller, ws_id)?;
                Ok(serde_json::to_value(rep)?)
            } else {
                let out = redo_workspace(daemon, caller, ws_id)?;
                Ok(serde_json::to_value(out)?)
            }
        }
        WsCmdAction::History => {
            if let Some(op_id) = args.get("restore").and_then(|v| v.as_str()) {
                let out = restore_workspace_history(daemon, caller, ws_id, op_id)?;
                Ok(serde_json::to_value(out)?)
            } else {
                let cursor_op_seq = read_active_op_seq(daemon.local_store().as_ref(), ws_id)?;
                let entries = list_history(daemon.local_store().as_ref(), ws_id)?;
                let redoable_count = entries.iter().filter(|e| !e.active).count();
                Ok(json!({
                    "cursor_op_seq": cursor_op_seq,
                    "redoable_count": redoable_count,
                    "entries": entries,
                }))
            }
        }
        WsCmdAction::Recover => {
            if let Some(rev) = args.get("rev").and_then(|v| v.as_str()) {
                let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
                let rep = recover_revision(daemon, caller, ws_id, rev, dry_run)?;
                Ok(serde_json::to_value(rep)?)
            } else {
                let candidates = recover_list(daemon, caller, ws_id)?;
                Ok(json!({ "candidates": candidates }))
            }
        }
        WsCmdAction::Sync => {
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let rebase_onto_main = args
                .get("rebase_onto_main")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    !args
                        .get("no_rebase")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });
            match sync_workspace_with_opts(
                daemon,
                caller,
                brain,
                token,
                SyncRequest {
                    ws_id: ws_id.to_owned(),
                    dry_run,
                    rebase_onto_main,
                },
            )
            .await?
            {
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
                let allow_unrelated = args
                    .get("allow_unrelated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rep = import_bundle_file_with_opts(
                    &eng,
                    caller,
                    &info.repo_id,
                    Path::new(file),
                    allow_unrelated,
                )?;
                Ok(serde_json::to_value(rep)?)
            } else {
                if let (Some(_), _) =
                    crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), ws_id)?
                {
                    let _ = daemon.snapshot_working_copy(ws_id, caller)?;
                }
                let ctx = workspace_eval_context(
                    daemon.local_store().as_ref(),
                    &info.repo_id,
                    ws_id,
                    &caller.user_id,
                );
                let revset = args.get("revset").and_then(|v| v.as_str()).unwrap_or("@");
                let file = args
                    .get("file")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `file`"))?;
                let shallow = args
                    .get("shallow")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut base_revs = Vec::new();
                if let Some(base_expr) = args
                    .get("base")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let is_single_alias = matches!(base_expr, "@" | "@-" | "main" | "main@tip")
                        || base_expr.starts_with("main@")
                        || base_expr.parse::<At>().is_ok()
                        || eng.parse_change(&info.repo_id, base_expr).is_ok();
                    if is_single_alias {
                        base_revs.push(resolve_local_revision(
                            daemon,
                            caller,
                            &info.repo_id,
                            ws_id,
                            base_expr,
                        )?);
                    } else {
                        let revs = eval_revset(daemon.local_store().as_ref(), &ctx, base_expr)?;
                        if revs.is_empty() {
                            return Err(WorkstationError::domain(
                                WireErrorCode::NotFound,
                                format!("--base revset `{base_expr}` matched no revisions"),
                            ));
                        }
                        base_revs.extend(revs);
                    }
                }
                let opts = BundleCreateOptions {
                    exclude_main: shallow,
                    base_revs,
                };
                let rep = create_bundle_from_revset_with_ctx(
                    &eng,
                    caller,
                    &ctx,
                    revset,
                    Path::new(file),
                    None,
                    &opts,
                )?;
                Ok(serde_json::to_value(rep)?)
            }
        }
        WsCmdAction::Inspect => {
            if args.get("map").and_then(|v| v.as_bool()) == Some(true) {
                return handle_ws_code_query(
                    daemon,
                    caller,
                    brain,
                    token,
                    ws_id,
                    WsCmdAction::Map,
                    &args,
                )
                .await;
            }
            if args.get("impact").and_then(|v| v.as_bool()) == Some(true) {
                return handle_ws_code_query(
                    daemon,
                    caller,
                    brain,
                    token,
                    ws_id,
                    WsCmdAction::Impact,
                    &args,
                )
                .await;
            }
            let target_ws = args
                .get("target_ws_id")
                .and_then(|v| v.as_str())
                .unwrap_or(ws_id);
            inspect_workspace_local_or_brain(daemon, caller, brain, token, target_ws).await
        }
        WsCmdAction::Search
        | WsCmdAction::Symbols
        | WsCmdAction::Map
        | WsCmdAction::Impact => {
            handle_ws_code_query(daemon, caller, brain, token, ws_id, action, &args).await
        }
        WsCmdAction::SymbolsIngest => {
            handle_ws_symbols_ingest(daemon, caller, brain, token, ws_id, &args).await
        }
        WsCmdAction::Check => {
            let revset = args
                .get("revset")
                .or_else(|| args.get("rev"))
                .and_then(|v| v.as_str());
            let affected = args
                .get("affected")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let dry_run = args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if dry_run {
                plan_affected_local(daemon, caller, ws_id, revset, affected)
            } else {
                Err(WorkstationError::brain_unreachable(
                    "check",
                    "live check execution requires the central brain (pass --dry-run to preview locally)",
                ))
            }
        }
        WsCmdAction::CheckpointCreate => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let description = args.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            let meta = crate::checkpoints::checkpoint_create(
                daemon,
                caller,
                ws_id,
                name,
                description,
                force,
            )?;
            Ok(serde_json::to_value(meta)?)
        }
        WsCmdAction::CheckpointList => {
            let prefix = args.get("prefix").and_then(|v| v.as_str());
            let items = crate::checkpoints::checkpoint_list(daemon, caller, prefix)?;
            Ok(json!({ "checkpoints": items }))
        }
        WsCmdAction::CheckpointShow => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let include_diff = args
                .get("diff")
                .or_else(|| args.get("include_diff"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ws_override = args.get("ws_id").and_then(|v| v.as_str());
            let detail = crate::checkpoints::checkpoint_show(
                daemon,
                caller,
                ws_override,
                name,
                include_diff,
            )?;
            Ok(serde_json::to_value(detail)?)
        }
        WsCmdAction::CheckpointRestore => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let rep = crate::checkpoints::checkpoint_restore(daemon, caller, ws_id, name, dry_run)?;
            Ok(serde_json::to_value(rep)?)
        }
        WsCmdAction::CheckpointDelete => {
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkstationError::domain(WireErrorCode::PathInvalid, "missing `name`"))?;
            let deleted = crate::checkpoints::checkpoint_delete(daemon, caller, name)?;
            Ok(json!({ "name": name, "deleted": deleted }))
        }
    }
}

async fn inspect_workspace_local_or_brain(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    target_ws: &str,
) -> Result<serde_json::Value> {
    if daemon.workspace_info(target_ws).is_ok() {
        let st = status_report(daemon, caller, None, None, target_ws).await?;
        let (_, base_rev) =
            crate::daemon::read_ws_change_and_base(daemon.local_store().as_ref(), target_ws)?;
        return Ok(json!({
            "ws_id": st.ws_id,
            "repo": st.repo,
            "current_change_id": st.current_change_id,
            "current_prefix": st.current_prefix,
            "description": st.description,
            "base_rev": base_rev,
            "main_seq": st.main_seq,
            "mode": st.mode,
            "unsynced_count": st.unsynced_count,
            "files": st.files,
            "conflicts": st.conflicts,
            "symlink_fallbacks": st.symlink_fallbacks,
            "radar_warnings": st.radar_warnings,
            "connected": brain.is_some(),
            "local": true,
        }));
    }

    let store = daemon.local_store().as_ref();
    if let Some(raw) = store.kv_get(KvPartition::WsRec, &ws_rec_key(target_ws))? {
        let val = wot_model::CborValue::decode(&raw)?;
        let mut r = wot_model::IntMapReader::from_value(&val)
            .map_err(|e| WorkstationError::Model(e.to_owned()))?;
        let repo = match r.take_req(0).map_err(WorkstationError::Model)? {
            wot_model::CborValue::Text(s) => s.clone(),
            _ => String::new(),
        };
        let cid = match r.take_opt(2) {
            Some(wot_model::CborValue::Bytes(b)) => ChangeId::from_slice(b).ok(),
            _ => None,
        };
        let base_rev = match r.take_opt(3) {
            Some(wot_model::CborValue::Bytes(b)) => {
                ObjectId::from_slice(b).unwrap_or(ObjectId::ZERO)
            }
            _ => ObjectId::ZERO,
        };
        let main_seq = wot_vcs::traits::main_entries_since(store, &repo, 0)?
            .last()
            .map(|(s, _)| *s)
            .unwrap_or(0);
        let ws_state = read_ws_state(store, target_ws)?;
        let (prefix, description) = match cid {
            Some(c) => {
                let p = short_k_to_z_prefix(store, &repo, c, 4);
                let d = read_change_meta(store, &repo, &c)?
                    .map(|m| m.description)
                    .unwrap_or_default();
                (Some(p), Some(d))
            }
            None => (None, None),
        };
        return Ok(json!({
            "ws_id": target_ws,
            "repo": repo,
            "current_change_id": cid.map(|c| c.to_string()),
            "current_prefix": prefix,
            "description": description,
            "base_rev": base_rev,
            "main_seq": main_seq,
            "unsynced_count": ws_state.map(|s| s.unsynced_changes.len()).unwrap_or(0),
            "connected": brain.is_some(),
            "local": true,
        }));
    }

    let b = brain.ok_or_else(|| {
        WorkstationError::brain_unreachable(
            "inspect",
            &format!("workspace `{target_ws}` not found locally and no brain configured"),
        )
    })?;
    b.workspace_snapshot(token, target_ws).await
}

// ─────────────────────────────── Code Search, Symbols, Map, Impact & Check Dry-Run ───────────────────────────────

const MAX_SPARSE_OVERLAY_FILE_BYTES: usize = 1_048_576; // 1 MiB per file cap
const MAX_SPARSE_OVERLAY_TOTAL_BYTES: usize = 4 * 1_048_576; // 4 MiB total cap

/// Preview affected packages and ratified checks locally without executing commands or writing
/// `DERIVED_KIND_CHECK_RUNS` (works in `--plain`, `--local-full`, and `--sparse` local modes).
pub fn plan_affected_local(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    ws_id: &str,
    revset: Option<&str>,
    affected: bool,
) -> Result<serde_json::Value> {
    let trimmed = revset.map(str::trim).filter(|s| !s.is_empty());
    if targets_working_copy(trimmed, ws_id) && daemon.workspace_info(ws_id).is_ok() {
        let lock = daemon.locks().get(ws_id);
        let _g = lock.lock();
        let _ = daemon.snapshot_working_copy_locked(ws_id, caller)?;
    }
    let info = daemon.workspace_info(ws_id)?;
    let cid = resolve_local_change(daemon, caller, &info.repo_id, ws_id, trimmed)?;
    let plan = local_engine_readonly(daemon).check_dry_run(caller, &info.repo_id, &cid, affected)?;
    Ok(serde_json::to_value(plan)?)
}

fn targets_working_copy(rev_opt: Option<&str>, ws_id: &str) -> bool {
    match rev_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("@") | Some("@-") => true,
        Some(s) => s.strip_prefix("ws:") == Some(ws_id),
    }
}

fn is_direct_at_working_copy(rev_opt: Option<&str>, ws_id: &str) -> bool {
    match rev_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("@") => true,
        Some(s) => s.strip_prefix("ws:") == Some(ws_id),
    }
}

fn patch_v2_envelope(
    val: &mut serde_json::Value,
    coverage: Option<&str>,
    unmounted_prefixes: Option<&[String]>,
    radar_status: Option<&str>,
    display_selector: Option<&str>,
) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    if let Some(cov) = coverage {
        obj.insert("coverage".to_owned(), json!(cov));
    }
    if let Some(unmounted) = unmounted_prefixes {
        obj.insert("unmounted_prefixes".to_owned(), json!(unmounted));
    }
    if let Some(rs) = radar_status {
        obj.insert("radar_status".to_owned(), json!(rs));
    }
    if let Some(sel) = display_selector
        && let Some(at_obj) = obj.get_mut("at").and_then(serde_json::Value::as_object_mut)
    {
        at_obj.insert("selector".to_owned(), json!(sel));
    }
    if obj.contains_key("bytes_returned") {
        obj.insert("bytes_returned".to_owned(), json!(0u64));
        let mut len = serde_json::to_string(&serde_json::Value::Object(obj.clone()))
            .map(|s| s.len() as u64)
            .unwrap_or(0);
        for _ in 0..3 {
            obj.insert("bytes_returned".to_owned(), json!(len));
            let next = serde_json::to_string(&serde_json::Value::Object(obj.clone()))
                .map(|s| s.len() as u64)
                .unwrap_or(len);
            if next == len {
                break;
            }
            len = next;
        }
    }
}

fn resolve_local_query_at(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    repo: &str,
    ws_id: &str,
    rev_opt: Option<&str>,
    snap_rev_id: Option<ObjectId>,
    has_ws: bool,
) -> Result<(At, String)> {
    let store = daemon.local_store().as_ref();
    let trimmed = rev_opt.map(str::trim).filter(|s| !s.is_empty());
    if has_ws && is_direct_at_working_copy(trimmed, ws_id) {
        let rev_id = match snap_rev_id {
            Some(r) => r,
            None => resolve_local_revision(daemon, caller, repo, ws_id, "@")?,
        };
        return Ok((At::Rev(rev_id), trimmed.unwrap_or("@").to_owned()));
    }
    let raw = trimmed.unwrap_or("main@tip");
    if raw == "main" || raw == "main@tip" {
        let (seq, _) = main_tip(store, repo)?.ok_or_else(|| {
            WorkstationError::domain(WireErrorCode::NotFound, "repository has no main@N entries")
        })?;
        return Ok((At::MainSeq(seq), raw.to_owned()));
    }
    if let Some(seq_str) = raw.strip_prefix("main@")
        && let Ok(seq) = seq_str.parse::<u64>()
    {
        if seq == 0 {
            return Ok((At::MainSeq(0), raw.to_owned()));
        }
        if wot_vcs::main_entry(store, repo, seq)?.is_some() {
            return Ok((At::MainSeq(seq), raw.to_owned()));
        }
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            format!("main@{seq} is not present in local_store"),
        ));
    }
    let rev_id = resolve_local_revision(daemon, caller, repo, ws_id, raw)?;
    Ok((At::Rev(rev_id), raw.to_owned()))
}

fn build_sparse_at_overlay(
    daemon: &WorkstationDaemon,
    info: &crate::daemon::WorkspaceInfo,
    ws_id: &str,
    tip_rev_id: ObjectId,
) -> Result<(AtSelector, Option<serde_json::Value>)> {
    let store = daemon.local_store().as_ref();
    let (_, ws_base_rev) = crate::daemon::read_ws_change_and_base(store, ws_id)?;

    // Prefer `AtSelector::Main(seq)` when `ws_base_rev` matches a main entry so brain `impact_v2`
    // sees `r.change_id.is_none()` and diffs `(base + overlay)` directly against `base`.
    let mut brain_at: Option<AtSelector> = None;
    let mut base_tree: Option<ObjectId> = None;

    if ws_base_rev != ObjectId::ZERO {
        if info.main_seq > 0
            && let Some(e) = wot_vcs::main_entry(store, &info.repo_id, info.main_seq)?
            && e.revision == ws_base_rev
        {
            brain_at = Some(AtSelector::Main(info.main_seq));
            base_tree = Some(e.tree);
        }
        if brain_at.is_none()
            && let Ok(entries) = wot_vcs::traits::main_entries_since(store, &info.repo_id, 0)
            && let Some((seq, e)) = entries
                .into_iter()
                .rev()
                .find(|(_, e)| e.revision == ws_base_rev)
        {
            brain_at = Some(AtSelector::Main(seq));
            base_tree = Some(e.tree);
        }
        if brain_at.is_none()
            && let Ok(rev) = load_revision(store, &ws_base_rev)
        {
            brain_at = Some(AtSelector::Rev(ws_base_rev));
            base_tree = Some(rev.tree);
        }
    }
    if brain_at.is_none()
        && info.main_seq > 0
        && let Some(e) = wot_vcs::main_entry(store, &info.repo_id, info.main_seq)?
    {
        brain_at = Some(AtSelector::Main(info.main_seq));
        base_tree = Some(e.tree);
    }
    if brain_at.is_none()
        && let Some((seq, e)) = main_tip(store, &info.repo_id)?
    {
        brain_at = Some(AtSelector::Main(seq));
        base_tree = Some(e.tree);
    }

    let resolved_at = brain_at.unwrap_or(AtSelector::MainTip);
    let tip_rev = load_revision(store, &tip_rev_id)?;
    let changed = match base_tree {
        Some(bt) => match compute_changed_entries(store, bt, tip_rev.tree) {
            Ok(list) => list,
            Err(_) => tip_rev.changed.clone(),
        },
        None => tip_rev.changed.clone(),
    };

    let mut overlay_map = serde_json::Map::new();
    let mut total_bytes = 0usize;
    for ch in &changed {
        let path = String::from_utf8_lossy(&ch.path).into_owned();
        if ch.op == ChangedOp::Del {
            overlay_map.insert(path, json!({ "deleted": true }));
            continue;
        }
        if ch.op == ChangedOp::Rename
            && let Some(old_p) = &ch.old_path
        {
            overlay_map.insert(
                String::from_utf8_lossy(old_p).into_owned(),
                json!({ "deleted": true }),
            );
        }
        let is_exec = match ch.new_kind {
            Some(EntryKind::File) => false,
            Some(EntryKind::Exec) => true,
            _ => continue,
        };
        let Some(EntryId::Wot(blob_id)) = ch.new_id else {
            continue;
        };
        let Ok(bytes) = read_blob_bytes(store, &blob_id) else {
            continue;
        };
        if bytes.len() > MAX_SPARSE_OVERLAY_FILE_BYTES
            || bytes.contains(&0)
            || total_bytes.saturating_add(bytes.len()) > MAX_SPARSE_OVERLAY_TOTAL_BYTES
        {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            total_bytes = total_bytes.saturating_add(bytes.len());
            overlay_map.insert(
                path,
                json!({
                    "content": text,
                    "executable": is_exec,
                }),
            );
        }
    }

    let overlay_opt = (!overlay_map.is_empty()).then_some(serde_json::Value::Object(overlay_map));
    Ok((resolved_at, overlay_opt))
}

fn resolve_brain_at_selector(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    repo: &str,
    ws_id: &str,
    rev_opt: Option<&str>,
) -> Result<AtSelector> {
    let trimmed = rev_opt.map(str::trim).filter(|s| !s.is_empty());
    let Some(raw) = trimmed else {
        return Ok(AtSelector::MainTip);
    };
    if raw == "main" || raw == "main@tip" {
        return Ok(AtSelector::MainTip);
    }
    if let Ok(sel) = raw.parse::<AtSelector>() {
        return Ok(sel);
    }
    if let Ok(cid) = raw.parse::<ChangeId>() {
        return Ok(AtSelector::Change(cid.as_uuid()));
    }
    if !raw.is_empty()
        && raw.len() <= 32
        && raw.bytes().all(|b| (b'k'..=b'z').contains(&b))
    {
        return Ok(AtSelector::KToZ(raw.to_owned()));
    }
    if let Ok(rev_id) = resolve_local_revision(daemon, caller, repo, ws_id, raw) {
        if let Ok(entries) =
            wot_vcs::traits::main_entries_since(daemon.local_store().as_ref(), repo, 0)
            && let Some((seq, _)) = entries.into_iter().rev().find(|(_, e)| e.revision == rev_id)
        {
            return Ok(AtSelector::Main(seq));
        }
        return Ok(AtSelector::Rev(rev_id));
    }
    Err(WorkstationError::domain(
        WireErrorCode::PathInvalid,
        format!("cannot resolve revision selector `{raw}` for remote brain"),
    ))
}

fn build_code_query_api_args(
    action: WsCmdAction,
    repo: &str,
    at_str: &str,
    raw_args: &serde_json::Value,
    resolved_compare: Option<String>,
    overlay_override: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let mut obj = serde_json::Map::new();
    obj.insert("repo".to_owned(), json!(repo));
    obj.insert("at".to_owned(), json!(at_str));

    if let Some(ov) =
        overlay_override.or_else(|| raw_args.get("overlay").filter(|v| !v.is_null()).cloned())
    {
        obj.insert("overlay".to_owned(), ov);
    }
    if let Some(bb) = raw_args.get("byte_budget").filter(|v| !v.is_null()) {
        obj.insert("byte_budget".to_owned(), bb.clone());
    }

    match action {
        WsCmdAction::Search => {
            let regex = raw_args
                .get("regex")
                .or_else(|| raw_args.get("pattern"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    WorkstationError::domain(WireErrorCode::PathInvalid, "missing `regex`")
                })?;
            obj.insert("regex".to_owned(), json!(regex));
            for key in ["fixed_strings", "paths", "limit", "cursor"] {
                if let Some(v) = raw_args.get(key).filter(|v| !v.is_null()) {
                    obj.insert(key.to_owned(), v.clone());
                }
            }
        }
        WsCmdAction::Symbols => {
            let name = raw_args
                .get("name")
                .or_else(|| raw_args.get("query"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            obj.insert("name".to_owned(), json!(name));
            for key in ["prefix", "kind", "role", "paths", "limit", "cursor"] {
                if let Some(v) = raw_args.get(key).filter(|v| !v.is_null()) {
                    obj.insert(key.to_owned(), v.clone());
                }
            }
        }
        WsCmdAction::Map => {
            for key in ["paths", "depth", "detail", "budget_tokens", "refresh"] {
                if let Some(v) = raw_args.get(key).filter(|v| !v.is_null()) {
                    obj.insert(key.to_owned(), v.clone());
                }
            }
            if let Some(cmp) = resolved_compare {
                obj.insert("compare".to_owned(), json!(cmp));
            } else if let Some(v) = raw_args.get("compare").filter(|v| !v.is_null()) {
                obj.insert("compare".to_owned(), v.clone());
            }
        }
        WsCmdAction::Impact => {
            for key in [
                "symbols",
                "paths",
                "from",
                "to",
                "direction",
                "depth",
                "limit",
                "cursor",
                "budget_tokens",
                "include_heuristic",
                "cold_index",
            ] {
                if let Some(v) = raw_args.get(key).filter(|v| !v.is_null()) {
                    obj.insert(key.to_owned(), v.clone());
                }
            }
        }
        _ => {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                "unsupported code query action",
            ));
        }
    }
    Ok(serde_json::Value::Object(obj))
}

fn run_local_code_query(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    action: WsCmdAction,
    api_args: serde_json::Value,
) -> Result<serde_json::Value> {
    let method = match action {
        WsCmdAction::Search => "search",
        WsCmdAction::Symbols => "symbols",
        WsCmdAction::Map => "map",
        WsCmdAction::Impact => "impact",
        _ => {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                "unsupported code query action",
            ));
        }
    };
    let needs_write = action == WsCmdAction::Map
        && api_args
            .get("refresh")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
    let eng = if needs_write {
        local_engine(daemon)
    } else {
        local_engine_readonly(daemon)
    };
    Ok(eng.api_call(method, caller, api_args, &[])?.data)
}

async fn forward_code_query_to_brain(
    brain: &dyn RemoteBrain,
    token: &str,
    action: WsCmdAction,
    brain_args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match action {
        WsCmdAction::Search => brain.search(token, brain_args).await,
        WsCmdAction::Symbols => brain.symbols(token, brain_args).await,
        WsCmdAction::Map => brain.map(token, brain_args).await,
        WsCmdAction::Impact => brain.impact(token, brain_args).await,
        _ => Err(WorkstationError::domain(
            WireErrorCode::PathInvalid,
            "unsupported code query action",
        )),
    }
}

fn merge_radar_warnings_into_impact(
    impact_val: &mut serde_json::Value,
    remote_warnings: Vec<serde_json::Value>,
) {
    let Some(obj) = impact_val.as_object_mut() else {
        return;
    };
    let mut merged = obj
        .get("radar_warnings")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for w in remote_warnings {
        if !merged.contains(&w) {
            merged.push(w);
        }
    }
    obj.insert("radar_warnings".to_owned(), serde_json::Value::Array(merged));
}

fn collect_impacted_paths(impact_val: &serde_json::Value) -> Vec<String> {
    let Some(nodes) = impact_val.get("nodes").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut paths = BTreeSet::new();
    for n in nodes {
        if let Some(p) = n.get("path").and_then(serde_json::Value::as_str)
            && !p.is_empty()
        {
            paths.insert(p.to_owned());
        }
    }
    paths.into_iter().collect()
}

async fn handle_ws_code_query(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    action: WsCmdAction,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let ws_info = daemon.workspace_info(ws_id).ok();
    let repo = match (&ws_info, args.get("repo").and_then(serde_json::Value::as_str)) {
        (Some(info), _) => info.repo_id.clone(),
        (None, Some(r)) if !r.is_empty() => r.to_owned(),
        _ => {
            return Err(WorkstationError::domain(
                WireErrorCode::NotFound,
                "not inside a registered Wot workspace (pass --repo or open a workspace)\nRun: wot open --plain <repo> .",
            ));
        }
    };

    let rev_opt = args
        .get("rev")
        .or_else(|| args.get("at"))
        .or_else(|| args.get("revset"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let compare_opt = if action == WsCmdAction::Map {
        args.get("compare")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    // 1. Lock & auto-snapshot working copy when targeting `@` (drop lock before any `.await`).
    let mut snap_rev_id: Option<ObjectId> = None;
    if ws_info.is_some()
        && (targets_working_copy(rev_opt, ws_id)
            || compare_opt.is_some_and(|c| targets_working_copy(Some(c), ws_id)))
    {
        let lock = daemon.locks().get(ws_id);
        let _g = lock.lock();
        let snap = daemon.snapshot_working_copy_locked(ws_id, caller)?;
        snap_rev_id = Some(snap.rev_id);
    }

    // 2. Determine workspace mode (`--sparse`, `--plain`, `--local-full`).
    let unmounted = ws_info
        .as_ref()
        .map(|i| i.unmounted_prefixes.clone())
        .unwrap_or_default();
    let is_sparse = !unmounted.is_empty();
    let ws_mode = ws_info
        .as_ref()
        .map(|i| {
            detect_workspace_mode_str(
                &i.ws_root,
                is_sparse || i.sparse_paths.is_some(),
                daemon.config().workstation.brain_addr.is_none(),
            )
        })
        .unwrap_or_else(|| {
            if brain.is_none() && daemon.config().workstation.brain_addr.is_none() {
                "plain".to_owned()
            } else {
                "local_full".to_owned()
            }
        });
    let is_plain = !is_sparse
        && (ws_mode == "plain"
            || (brain.is_none() && daemon.config().workstation.brain_addr.is_none()));
    let local_sparse = args
        .get("local_sparse")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let brain_only = args
        .get("brain_only")
        .or_else(|| args.get("remote"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let cli_name = ws_cmd_cli_name(action);

    // 3. Enforce §7.3 Mode Matrix.
    if is_sparse {
        if let Some(b) = brain {
            let (brain_at, overlay_opt, display_sel) = if let Some(ref info) = ws_info
                && is_direct_at_working_copy(rev_opt, ws_id)
            {
                let tip_rev = match snap_rev_id {
                    Some(r) => r,
                    None => resolve_local_revision(daemon, caller, &repo, ws_id, "@")?,
                };
                let (at_sel, ov) = build_sparse_at_overlay(daemon, info, ws_id, tip_rev)?;
                (at_sel, ov, Some(rev_opt.unwrap_or("@")))
            } else {
                let at_sel = resolve_brain_at_selector(daemon, caller, &repo, ws_id, rev_opt)?;
                (at_sel, None, rev_opt)
            };
            let brain_compare = match compare_opt {
                Some(cmp) => Some(
                    resolve_brain_at_selector(daemon, caller, &repo, ws_id, Some(cmp))?
                        .to_string(),
                ),
                None => None,
            };
            let brain_args = build_code_query_api_args(
                action,
                &repo,
                &brain_at.to_string(),
                args,
                brain_compare,
                overlay_opt,
            )?;
            match forward_code_query_to_brain(b, token, action, &brain_args).await {
                Ok(mut val) => {
                    patch_v2_envelope(&mut val, Some("full"), Some(&[]), None, display_sel);
                    return Ok(val);
                }
                Err(e) if e.wire_code() == WireErrorCode::BrainUnreachable => {
                    // Fall through to sparse offline guard below.
                }
                Err(e) => return Err(e),
            }
        }

        if local_sparse {
            let (local_at, display_sel) = resolve_local_query_at(
                daemon,
                caller,
                &repo,
                ws_id,
                rev_opt,
                snap_rev_id,
                ws_info.is_some(),
            )?;
            let local_compare = match compare_opt {
                Some(cmp) => Some(
                    resolve_local_query_at(
                        daemon,
                        caller,
                        &repo,
                        ws_id,
                        Some(cmp),
                        snap_rev_id,
                        ws_info.is_some(),
                    )?
                    .0
                    .to_string(),
                ),
                None => None,
            };
            let local_args = build_code_query_api_args(
                action,
                &repo,
                &local_at.to_string(),
                args,
                local_compare,
                None,
            )?;
            let mut val = run_local_code_query(daemon, caller, action, local_args)?;
            patch_v2_envelope(
                &mut val,
                Some("partial_sparse"),
                Some(&unmounted),
                Some("brain_offline"),
                Some(&display_sel),
            );
            return Ok(val);
        }

        return Err(WorkstationError::domain(
            WireErrorCode::MissingObject,
            format!(
                "Sparse workspace has {} unmounted subtree(s) while the brain is unreachable (pass --local-sparse to query mounted paths only)\n  unmounted: {}\nRun: wot sync",
                unmounted.len(),
                unmounted.join(", "),
            ),
        ));
    }

    if is_plain {
        if brain_only {
            return Err(WorkstationError::brain_unreachable(
                cli_name,
                "workspace is in --plain offline mode without a configured brain",
            ));
        }
        let (local_at, display_sel) = match resolve_local_query_at(
            daemon,
            caller,
            &repo,
            ws_id,
            rev_opt,
            snap_rev_id,
            ws_info.is_some(),
        ) {
            Ok(pair) => pair,
            Err(e) if e.wire_code() == WireErrorCode::NotFound => {
                return Err(WorkstationError::brain_unreachable(
                    cli_name,
                    &format!(
                        "revision `{}` is not present in local_store and no brain is configured",
                        rev_opt.unwrap_or("@")
                    ),
                ));
            }
            Err(e) => return Err(e),
        };
        let local_compare = match compare_opt {
            Some(cmp) => match resolve_local_query_at(
                daemon,
                caller,
                &repo,
                ws_id,
                Some(cmp),
                snap_rev_id,
                ws_info.is_some(),
            ) {
                Ok((at, _)) => Some(at.to_string()),
                Err(e) if e.wire_code() == WireErrorCode::NotFound => {
                    return Err(WorkstationError::brain_unreachable(
                        cli_name,
                        &format!(
                            "compare revision `{cmp}` is not present in local_store and no brain is configured"
                        ),
                    ));
                }
                Err(e) => return Err(e),
            },
            None => None,
        };
        let local_args = build_code_query_api_args(
            action,
            &repo,
            &local_at.to_string(),
            args,
            local_compare,
            None,
        )?;
        let mut val = run_local_code_query(daemon, caller, action, local_args)?;
        patch_v2_envelope(
            &mut val,
            Some("local_full"),
            Some(&[]),
            Some("offline_plain"),
            Some(&display_sel),
        );
        return Ok(val);
    }

    // `--local-full` mode (brain configured or connected, zero unmounted prefixes).
    if brain_only {
        let Some(b) = brain else {
            return Err(WorkstationError::brain_unreachable(
                cli_name,
                "remote brain query requested while offline",
            ));
        };
        let brain_at = resolve_brain_at_selector(daemon, caller, &repo, ws_id, rev_opt)?;
        let brain_compare = match compare_opt {
            Some(cmp) => Some(
                resolve_brain_at_selector(daemon, caller, &repo, ws_id, Some(cmp))?.to_string(),
            ),
            None => None,
        };
        let brain_args = build_code_query_api_args(
            action,
            &repo,
            &brain_at.to_string(),
            args,
            brain_compare,
            None,
        )?;
        let mut val = forward_code_query_to_brain(b, token, action, &brain_args).await?;
        patch_v2_envelope(&mut val, Some("full"), Some(&[]), None, rev_opt);
        return Ok(val);
    }

    let local_resolution = (|| -> Result<(At, String, Option<String>)> {
        let (local_at, display_sel) = resolve_local_query_at(
            daemon,
            caller,
            &repo,
            ws_id,
            rev_opt,
            snap_rev_id,
            ws_info.is_some(),
        )?;
        let local_compare = match compare_opt {
            Some(cmp) => Some(
                resolve_local_query_at(
                    daemon,
                    caller,
                    &repo,
                    ws_id,
                    Some(cmp),
                    snap_rev_id,
                    ws_info.is_some(),
                )?
                .0
                .to_string(),
            ),
            None => None,
        };
        Ok((local_at, display_sel, local_compare))
    })();

    match local_resolution {
        Ok((local_at, display_sel, local_compare)) => {
            let local_args = build_code_query_api_args(
                action,
                &repo,
                &local_at.to_string(),
                args,
                local_compare,
                None,
            )?;
            let mut val = run_local_code_query(daemon, caller, action, local_args)?;
            let radar_status = if action == WsCmdAction::Impact {
                match brain {
                    Some(b) if !token.is_empty() => {
                        let impacted_paths = collect_impacted_paths(&val);
                        if impacted_paths.is_empty() {
                            "ok"
                        } else {
                            match b.radar(token, &repo, &impacted_paths).await {
                                Ok(warnings) => {
                                    merge_radar_warnings_into_impact(&mut val, warnings);
                                    "ok"
                                }
                                Err(_) => "brain_offline",
                            }
                        }
                    }
                    _ => "brain_offline",
                }
            } else if brain.is_some() {
                "ok"
            } else {
                "brain_offline"
            };
            patch_v2_envelope(
                &mut val,
                Some("local_full"),
                Some(&[]),
                Some(radar_status),
                Some(&display_sel),
            );
            Ok(val)
        }
        Err(e) if e.wire_code() == WireErrorCode::NotFound => {
            let Some(b) = brain else {
                return Err(WorkstationError::brain_unreachable(
                    cli_name,
                    &format!(
                        "revision `{}` is missing from local_store and brain is offline",
                        rev_opt.unwrap_or("@")
                    ),
                ));
            };
            let brain_at = resolve_brain_at_selector(daemon, caller, &repo, ws_id, rev_opt)?;
            let brain_compare = match compare_opt {
                Some(cmp) => Some(
                    resolve_brain_at_selector(daemon, caller, &repo, ws_id, Some(cmp))?
                        .to_string(),
                ),
                None => None,
            };
            let brain_args = build_code_query_api_args(
                action,
                &repo,
                &brain_at.to_string(),
                args,
                brain_compare,
                None,
            )?;
            let mut val = forward_code_query_to_brain(b, token, action, &brain_args).await?;
            patch_v2_envelope(&mut val, Some("full"), Some(&[]), None, rev_opt);
            Ok(val)
        }
        Err(e) => Err(e),
    }
}

async fn handle_ws_symbols_ingest(
    daemon: &WorkstationDaemon,
    caller: &SessionContext,
    brain: Option<&dyn RemoteBrain>,
    token: &str,
    ws_id: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let ws_info = daemon.workspace_info(ws_id).ok();
    let repo = match (&ws_info, args.get("repo").and_then(serde_json::Value::as_str)) {
        (Some(info), _) => info.repo_id.clone(),
        (None, Some(r)) if !r.is_empty() => r.to_owned(),
        _ => {
            return Err(WorkstationError::domain(
                WireErrorCode::NotFound,
                "not inside a registered Wot workspace (pass --repo or open a workspace)\nRun: wot open --plain <repo> .",
            ));
        }
    };

    let scip_bytes: Vec<u8> =
        if let Some(b64) = args.get("scip_b64").and_then(serde_json::Value::as_str) {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| {
                    WorkstationError::domain(
                        WireErrorCode::PathInvalid,
                        "invalid base64 in `scip_b64`",
                    )
                })?
        } else if let Some(path) = args
            .get("path")
            .or_else(|| args.get("ingest"))
            .or_else(|| args.get("file"))
            .and_then(serde_json::Value::as_str)
        {
            fs::read(path)?
        } else {
            return Err(WorkstationError::domain(
                WireErrorCode::PathInvalid,
                "symbols_ingest requires `scip_b64` or `path`",
            ));
        };

    let rev_opt = args
        .get("rev")
        .or_else(|| args.get("at"))
        .or_else(|| args.get("revset"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut snap_rev_id: Option<ObjectId> = None;
    if ws_info.is_some() && targets_working_copy(rev_opt, ws_id) {
        let lock = daemon.locks().get(ws_id);
        let _g = lock.lock();
        let snap = daemon.snapshot_working_copy_locked(ws_id, caller)?;
        snap_rev_id = Some(snap.rev_id);
    }

    let unmounted = ws_info
        .as_ref()
        .map(|i| i.unmounted_prefixes.clone())
        .unwrap_or_default();
    let is_sparse = !unmounted.is_empty();
    let ws_mode = ws_info
        .as_ref()
        .map(|i| {
            detect_workspace_mode_str(
                &i.ws_root,
                is_sparse || i.sparse_paths.is_some(),
                daemon.config().workstation.brain_addr.is_none(),
            )
        })
        .unwrap_or_else(|| {
            if brain.is_none() && daemon.config().workstation.brain_addr.is_none() {
                "plain".to_owned()
            } else {
                "local_full".to_owned()
            }
        });
    let is_plain = !is_sparse
        && (ws_mode == "plain"
            || (brain.is_none() && daemon.config().workstation.brain_addr.is_none()));
    let local_sparse = args
        .get("local_sparse")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    if is_sparse {
        if let Some(b) = brain {
            let brain_at = if is_direct_at_working_copy(rev_opt, ws_id) {
                if let Some(ref info) = ws_info
                    && info.main_seq > 0
                {
                    AtSelector::Main(info.main_seq)
                } else {
                    AtSelector::MainTip
                }
            } else {
                resolve_brain_at_selector(daemon, caller, &repo, ws_id, rev_opt)?
            };
            match b.symbols_ingest(token, &repo, brain_at, &scip_bytes).await {
                Ok(v) => return Ok(v),
                Err(e) if e.wire_code() == WireErrorCode::BrainUnreachable => {}
                Err(e) => return Err(e),
            }
        }
        if !local_sparse {
            return Err(WorkstationError::domain(
                WireErrorCode::MissingObject,
                format!(
                    "Sparse workspace has {} unmounted subtree(s) while the brain is unreachable (pass --local-sparse to ingest locally)\n  unmounted: {}\nRun: wot sync",
                    unmounted.len(),
                    unmounted.join(", "),
                ),
            ));
        }
    }

    if !is_plain
        && let Some(b) = brain
        && !token.is_empty()
        && !is_direct_at_working_copy(rev_opt, ws_id)
    {
        let brain_at = resolve_brain_at_selector(daemon, caller, &repo, ws_id, rev_opt)?;
        let remote_res = b.symbols_ingest(token, &repo, brain_at, &scip_bytes).await?;
        // Best-effort mirror locally if the target revision also exists in `local_store`.
        if let Ok((local_at, _)) = resolve_local_query_at(
            daemon,
            caller,
            &repo,
            ws_id,
            rev_opt,
            snap_rev_id,
            ws_info.is_some(),
        ) {
            let _ = local_engine(daemon).symbols_ingest(caller, &repo, &local_at, &scip_bytes);
        }
        return Ok(remote_res);
    }

    let (local_at, _) = resolve_local_query_at(
        daemon,
        caller,
        &repo,
        ws_id,
        rev_opt,
        snap_rev_id,
        ws_info.is_some(),
    )?;
    let rep = local_engine(daemon).symbols_ingest(caller, &repo, &local_at, &scip_bytes)?;
    Ok(serde_json::to_value(rep)?)
}

// ─────────────────────────────── tree/disk/pull helpers ───────────────────────────────

fn import_pull_into_local_store(
    daemon: &WorkstationDaemon,
    pull: &SyncPullResponse,
    skip_unsynced_cids: &HashSet<ChangeId>,
) -> Result<()> {
    let store = daemon.local_store().as_ref();
    let decoded_pack;
    let raw_objs: &[Vec<u8>] = if !pull.objects.is_empty() {
        &pull.objects
    } else if !pull.pack_stream.is_empty() {
        decoded_pack = decode_pack_stream(&pull.pack_stream)?;
        &decoded_pack
    } else {
        &[]
    };

    let mut blobs_to_cache = Vec::new();
    for raw in raw_objs {
        let id = ObjectId::hash_bytes(raw);
        if store.is_purged(&id)? || daemon.object_cache().is_purged(&id) {
            continue;
        }
        if !store.has_obj(&id)? {
            store.put_obj_verified(&id, raw)?;
        }
        if !daemon.object_cache().contains_object(&id) {
            let _ = daemon.object_cache().ingest_object(id, raw);
            if let Ok(WotObject::Blob(_)) = WotObject::from_cbor_bytes(raw) {
                blobs_to_cache.push(id);
            }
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

#[allow(dead_code)]
fn collect_local_push_objects(
    store: &dyn StoreBackend,
    roots: &[ObjectId],
    stop_at: &HashSet<ObjectId>,
) -> Result<Vec<Vec<u8>>> {
    collect_local_push_objects_with_anchors(store, roots, stop_at, &[])
}

fn collect_local_push_objects_with_anchors(
    store: &dyn StoreBackend,
    roots: &[ObjectId],
    stop_at: &HashSet<ObjectId>,
    extra_known_revs: &[ObjectId],
) -> Result<Vec<Vec<u8>>> {
    let mut q: VecDeque<ObjectId> = roots.iter().copied().collect();
    let mut visited_revs = HashSet::new();
    let mut revs_to_push: Vec<(ObjectId, RevisionObject)> = Vec::new();
    let mut boundary_stop_revs: HashSet<ObjectId> = extra_known_revs
        .iter()
        .copied()
        .filter(|id| *id != ObjectId::ZERO)
        .collect();

    // Pass 1: walk only unpushed revisions until `stop_at`, recording all boundary revisions
    // already present on the brain.
    while let Some(rev_id) = q.pop_front() {
        if rev_id == ObjectId::ZERO || stop_at.contains(&rev_id) {
            if rev_id != ObjectId::ZERO {
                boundary_stop_revs.insert(rev_id);
            }
            continue;
        }
        if !visited_revs.insert(rev_id) {
            continue;
        }
        let rev = match store.get_obj(&rev_id) {
            Ok(_) => load_revision(store, &rev_id)?,
            Err(StoreError::Purged(_)) | Err(StoreError::NotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        for &p in rev.parents.iter().chain(rev.predecessors.iter()) {
            if p == ObjectId::ZERO {
                continue;
            }
            if stop_at.contains(&p) {
                boundary_stop_revs.insert(p);
            } else if !visited_revs.contains(&p) {
                q.push_back(p);
            }
        }
        revs_to_push.push((rev_id, rev));
    }

    // Pass 2: pre-seed `seen` with tree/blob IDs already reachable from known remote revisions
    // without reading any blob contents.
    let mut seen: HashSet<ObjectId> = boundary_stop_revs.clone();
    for stop_rev_id in &boundary_stop_revs {
        if let Ok(rev) = load_revision(store, stop_rev_id) {
            mark_tree_known(store, &rev.tree, &mut seen)?;
        }
    }

    // Pass 3: emit only delta revisions, modified trees, and new/modified blobs (and their chunks).
    let mut out = Vec::new();
    for (rev_id, rev) in &revs_to_push {
        if push_raw(store, &mut seen, &mut out, rev_id)?.is_none() {
            continue;
        }
        collect_tree_closure(store, &rev.tree, &mut seen, &mut out)?;
    }
    Ok(out)
}

fn mark_tree_known(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    known: &mut HashSet<ObjectId>,
) -> Result<()> {
    if *tree_id == ObjectId::ZERO || !known.insert(*tree_id) {
        return Ok(());
    }
    let Ok(tree) = load_tree(store, tree_id) else {
        return Ok(());
    };
    for e in &tree.entries {
        let EntryId::Wot(eid) = e.id else { continue };
        match e.kind {
            EntryKind::Tree => mark_tree_known(store, &eid, known)?,
            EntryKind::File | EntryKind::Exec | EntryKind::Symlink => {
                known.insert(eid);
            }
            EntryKind::Conflict => {
                if known.insert(eid)
                    && let Ok(c) = load_conflict(store, &eid)
                {
                    for s in c.removes.iter().chain(c.adds.iter()) {
                        let EntryId::Wot(sid) = s.id else { continue };
                        match s.kind {
                            EntryKind::Tree => mark_tree_known(store, &sid, known)?,
                            EntryKind::File | EntryKind::Exec | EntryKind::Symlink => {
                                known.insert(sid);
                            }
                            EntryKind::Gitlink | EntryKind::Conflict => {}
                        }
                    }
                }
            }
            EntryKind::Gitlink => {}
        }
    }
    Ok(())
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

    // Remove deleted files and stale `.wot-conflict.*` sidecars from `base_entries` while
    // preserving `scratch_paths`, `unmounted_prefixes`, and `.wotignore` / `.gitignore` ignored
    // build/tool artifacts (`WOT-BUG-5`).
    let ignore_matcher = wot_cache_mount::WorkspaceIgnoreMatcher::from_workspace(&info.ws_root);
    let effective_scratch: Vec<&str> = if info.scratch_paths.is_empty() {
        crate::watcher::DEFAULT_SCRATCH_PATHS.to_vec()
    } else {
        info.scratch_paths.iter().map(String::as_str).collect()
    };
    let scratch_matcher = wot_model::ScratchPathMatcher::from_lossy(&effective_scratch);
    for old_path in info.base_entries.keys() {
        if !desired_paths.contains(old_path)
            && !scratch_matcher.is_match(old_path)
            && !info.unmounted_prefixes.iter().any(|p| under_prefix(old_path, p))
            && !ignore_matcher.is_ignored_path(old_path, false)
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

pub(crate) fn under_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    !p.is_empty() && (path == p || path.starts_with(&format!("{p}/")))
}

pub(crate) fn is_opaque_subtree(store: &dyn StoreBackend, id: &EntryId) -> bool {
    match id {
        EntryId::Wot(tid) => !store.has_obj(tid).unwrap_or(false),
        EntryId::GitOid(_) | EntryId::GitSha256(_) => true,
    }
}

#[cfg(unix)]
pub(crate) fn set_exec_mode(path: &Path, exec: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }))
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)]
pub(crate) fn set_exec_mode(path: &Path, _exec: bool) -> std::io::Result<()> {
    let mut p = fs::metadata(path)?.permissions();
    p.set_readonly(false);
    fs::set_permissions(path, p)
}

pub(crate) fn create_native_symlink(target: &str, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, dst)
    }
    #[cfg(windows)]
    {
        let is_dir = dst
            .parent()
            .map(|p| p.join(target))
            .is_some_and(|t| t.is_dir());
        if is_dir {
            std::os::windows::fs::symlink_dir(target, dst)
        } else {
            std::os::windows::fs::symlink_file(target, dst)
        }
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
