//! `wot_node` — the trusted compute-host daemon (`wot-node`), single-use sandbox
//! runner (`sandbox`, `wot-sandbox-exec`), result signer (`signer`), and Tier-2 VM projection
//! helper (`virtio_guest`).
//!
//! Plan references: §5.1, §5.3, §8.1–8.2, §9.1, §10, §13, §14.1–14.3, §15, §21.1–21.2, §22.1.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, PeerIncompatible, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wot_cache_mount::cache::{EpochTomb, ObjectCache, PURGED_STUB, RegisteredWorkspace, ScrubReport, WorkspaceKind};
use wot_cache_mount::cow::{AclMask, HostFs, MaterializeOptions, MountEntry, MountEntryKind, materialize_tree};
use wot_cache_mount::mtime::{LedgerEvent, MtimeLedger};
use wot_cache_mount::plain::{BaseEntry, ChangeKind, ScanOptions, scan_workspace_changes};
use wot_cache_mount::quota::{
    DEFAULT_HARD_BYTES, DEFAULT_POLL_INTERVAL_MS, DEFAULT_SOFT_BYTES, PollerHandle, QuotaConfig,
    QuotaMonitor, QuotaReport, QuotaVerdict,
};
use wot_cache_mount::sccache_proxy::{
    BuildContext, SccacheCounters, SccacheProxy, SccacheStats, SharedSccache,
};
use wot_cache_mount::{CacheConfig, CacheMountError, WorkspaceMode, now_ns};
use wot_model::{
    ActionKind, ActionObject, ActionResultCore, ActionResultObject, DelegationGrant, EntryId,
    EntryKind, ProtectedPathMatcher, TreeEntry, TreeObject, WotObject,
};
use wot_proto::bao::{BaoStreamVerifier, encode_all_chunks, total_chunk_groups};
use wot_proto::ops::{MachineHelloResp, MissedTomb};
use wot_proto::tls::{
    PinnedEd25519ServerCertVerifier, extract_ed25519_pubkey_from_cert,
    verify_ed25519_tls13_signature,
};
use wot_proto::{
    BaoChunkPacket, Frame, FrameError, FrameLimits, MachineCapability, ObjectId, WireError,
    WireErrorCode, WireOp, WireReply, WireRequest, try_decode_frame,
};

pub mod sandbox;
pub mod signer;
pub mod virtio_guest;

use crate::sandbox::{NetworkPolicy, SandboxBackend, SandboxError, SandboxSpec, SingleUseSandbox, default_fs_deny};
use crate::signer::{CapabilitySet, ResultSigner, SignerError, load_signing_key};

/// Boxed `Send` future used by the object-safe [`BrainNodeClient`] trait.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by `wot_node`.
#[derive(Debug, Error)]
pub enum NodeError {
    /// I/O error.
    #[error("node i/o: {0}")]
    Io(#[from] std::io::Error),
    /// Config / TOML parse error.
    #[error("node config: {0}")]
    Config(String),
    /// TLS / certificate pinning failure.
    #[error("tls error: {0}")]
    Tls(String),
    /// Wire framing error.
    #[error("frame error: {0}")]
    Frame(#[from] FrameError),
    /// Brain returned a wire error.
    #[error("brain error ({code:?}): {message}")]
    Wire { code: WireErrorCode, message: String },
    /// Cache / mount error.
    #[error("cache/mount: {0}")]
    CacheMount(#[from] CacheMountError),
    /// Signer error.
    #[error("signer: {0}")]
    Signer(#[from] SignerError),
    /// Sandbox error.
    #[error("sandbox: {0}")]
    Sandbox(#[from] SandboxError),
    /// Model / CBOR error.
    #[error("object error: {0}")]
    Object(String),
    /// Unknown or invalid workspace state.
    #[error("workspace `{0}`: {1}")]
    Workspace(String, String),
    /// Missing required capability or invalid key.
    #[error("capability missing: {0}")]
    CapabilityMissing(String),
    /// Brain unreachable / transport failure.
    #[error("brain unreachable: {0}")]
    BrainUnreachable(String),
}

impl NodeError {
    /// Map to §21.2 wire error code.
    #[must_use]
    pub fn wire_code(&self) -> WireErrorCode {
        match self {
            Self::CacheMount(e) => e.wire_code(),
            Self::Signer(e) => e.wire_code(),
            Self::Wire { code, .. } => *code,
            Self::Frame(f) => f.to_wire_error().code,
            Self::CapabilityMissing(_) => WireErrorCode::CapabilityMissing,
            Self::BrainUnreachable(_) => WireErrorCode::BrainUnreachable,
            Self::Workspace(_, _) => WireErrorCode::NotFound,
            _ => WireErrorCode::MissingObject,
        }
    }
}

// ── config/node.toml (§22.1) ────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
struct NodeTomlEnvelope {
    node: NodeConfig,
}

/// Configuration for `wot-node` (`config/node.toml`, §22.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub machine_id: String,
    pub brain_addr: String,
    #[serde(default)]
    pub brain_ed25519_pubkey: String,
    pub device_key_path: PathBuf,
    #[serde(default)]
    pub exec_signing_key_path: Option<PathBuf>,
    pub staging_dir: PathBuf,
    pub scratch_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub sccache_sock: PathBuf,
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: u64,
    #[serde(default = "default_soft_bytes")]
    pub workspace_soft_bytes: u64,
    #[serde(default = "default_hard_bytes")]
    pub workspace_hard_bytes: u64,
    #[serde(default = "default_quota_poll_ms")]
    pub quota_poll_ms: u64,
    #[serde(default = "default_real_git_bin")]
    pub real_git_bin: PathBuf,
    #[serde(default)]
    pub workspaces_dir: Option<PathBuf>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
}

/// Platform-aware default path for `node.toml`:
/// - On Windows: `%PROGRAMDATA%\wot-node\node.toml` (falling back to `%APPDATA%\wot-node\node.toml`,
///   then `C:\ProgramData\wot-node\node.toml`).
/// - On Unix/macOS: `$XDG_CONFIG_HOME/wot-node/node.toml` when `XDG_CONFIG_HOME` is set and
///   `/etc/wot-node/node.toml` is absent, otherwise `/etc/wot-node/node.toml`.
#[must_use]
pub fn default_node_config_path() -> PathBuf {
    default_node_config_path_with(
        cfg!(windows),
        std::env::var_os("PROGRAMDATA").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        Path::new("/etc/wot-node/node.toml").exists(),
    )
}

#[must_use]
pub fn default_node_config_path_with(
    is_windows: bool,
    program_data: Option<PathBuf>,
    app_data: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
    etc_exists: bool,
) -> PathBuf {
    if is_windows {
        let base = program_data
            .filter(|p| !p.as_os_str().is_empty())
            .or_else(|| app_data.filter(|p| !p.as_os_str().is_empty()))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        return base.join("wot-node").join("node.toml");
    }
    if !etc_exists
        && let Some(xdg) = xdg_config_home.filter(|p| !p.as_os_str().is_empty())
    {
        return xdg.join("wot-node").join("node.toml");
    }
    PathBuf::from("/etc/wot-node/node.toml")
}

const fn default_cache_max_bytes() -> u64 {
    20 * 1024 * 1024 * 1024
}
const fn default_soft_bytes() -> u64 {
    DEFAULT_SOFT_BYTES
}
const fn default_hard_bytes() -> u64 {
    DEFAULT_HARD_BYTES
}
const fn default_quota_poll_ms() -> u64 {
    DEFAULT_POLL_INTERVAL_MS
}
fn default_real_git_bin() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from("git.exe")
    } else {
        PathBuf::from("/usr/bin/git")
    }
}

impl NodeConfig {
    /// Parse a `config/node.toml` string (`[node]` table).
    pub fn from_toml_str(text: &str) -> Result<Self, NodeError> {
        let env: NodeTomlEnvelope =
            toml::from_str(text).map_err(|e| NodeError::Config(e.to_string()))?;
        Ok(env.node)
    }

    /// Load `config/node.toml` from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, NodeError> {
        let text = fs::read_to_string(path)
            .map_err(|e| NodeError::Config(format!("{}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Parse `brain_ed25519_pubkey` (64 lowercase/uppercase hex chars or standard base64).
    pub fn pinned_brain_pubkey(&self) -> Result<[u8; 32], NodeError> {
        parse_ed25519_pubkey(&self.brain_ed25519_pubkey)
    }

    /// Root directory under which host workspace trees and metadata are placed.
    #[must_use]
    pub fn effective_workspaces_dir(&self) -> PathBuf {
        self.workspaces_dir
            .clone()
            .unwrap_or_else(|| self.cache_dir.join("workspaces"))
    }
}

/// Parse a 32-byte Ed25519 public key from 64 hex chars or base64.
pub fn parse_ed25519_pubkey(s: &str) -> Result<[u8; 32], NodeError> {
    use base64::Engine as _;
    let t = s.trim();
    if t.is_empty() {
        return Err(NodeError::Config("brain_ed25519_pubkey is empty".into()));
    }
    if let Ok(raw) = hex::decode(t)
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        VerifyingKey::from_bytes(&arr)
            .map_err(|e| NodeError::Config(format!("invalid ed25519 pubkey: {e}")))?;
        return Ok(arr);
    }
    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(t)
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        VerifyingKey::from_bytes(&arr)
            .map_err(|e| NodeError::Config(format!("invalid ed25519 pubkey: {e}")))?;
        return Ok(arr);
    }
    Err(NodeError::Config(
        "expected 64-char hex or base64 32-byte Ed25519 public key".into(),
    ))
}

// ── mTLS 1.3 with Ed25519 public-key pinning (§5.1, §9.1, §22.1) ────────────

/// Self-signed X.509 Ed25519 certificate + PKCS#8 key derived from a machine or brain key.
#[derive(Debug)]
pub struct TlsIdentity {
    pub pubkey: [u8; 32],
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivatePkcs8KeyDer<'static>,
}

fn ed25519_pkcs8_der(key: &SigningKey) -> Vec<u8> {
    // RFC 8410 PKCS#8 v1 Ed25519 PrivateKeyInfo: 16-byte fixed header + 32-byte seed.
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]);
    der.extend_from_slice(&key.to_bytes());
    der
}

impl TlsIdentity {
    /// Generate an X.509 identity carrying the exact Ed25519 `SigningKey`.
    pub fn from_signing_key(key: &SigningKey, common_name: &str) -> Result<Self, NodeError> {
        let key_der = PrivatePkcs8KeyDer::from(ed25519_pkcs8_der(key));
        let rcgen_kp = KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &PKCS_ED25519)
            .map_err(|e| NodeError::Tls(format!("rcgen keypair: {e}")))?;
        let mut params = CertificateParams::new(vec![common_name.to_owned()])
            .map_err(|e| NodeError::Tls(format!("cert params: {e}")))?;
        params.distinguished_name.push(rcgen::DnType::CommonName, common_name);
        let cert = params
            .self_signed(&rcgen_kp)
            .map_err(|e| NodeError::Tls(format!("self_signed: {e}")))?;
        Ok(Self {
            pubkey: key.verifying_key().to_bytes(),
            cert_der: cert.der().clone(),
            key_der,
        })
    }
}

/// Verifies client machine certificates by pinned device Ed25519 pubkey.
#[derive(Debug)]
struct MachineClientCertVerifier {
    allowed_pubkeys: HashSet<[u8; 32]>,
    subjects: Vec<DistinguishedName>,
}

impl ClientCertVerifier for MachineClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let actual = extract_ed25519_pubkey_from_cert(end_entity.as_ref())?;
        if !self.allowed_pubkeys.contains(&actual) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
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
        verify_ed25519_tls13_signature(message, cert.as_ref(), dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Build a TLS 1.3 mutual-TLS client config presenting `device_key` and pinning
/// `brain_pubkey`.
#[allow(deprecated)]
pub fn build_mtls_client_config(
    device_key: &SigningKey,
    machine_id: &str,
    brain_pubkey: [u8; 32],
) -> Result<ClientConfig, NodeError> {
    let ident = TlsIdentity::from_signing_key(device_key, machine_id)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NodeError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(PinnedEd25519ServerCertVerifier::arc(brain_pubkey))
        .with_client_auth_cert(
            vec![ident.cert_der],
            PrivateKeyDer::Pkcs8(ident.key_der),
        )
        .map_err(|e| NodeError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"wot-v1".to_vec()];
    Ok(cfg)
}

/// Build a TLS 1.3 mutual-TLS server config presenting `brain_key` and requiring a paired
/// machine device key in `allowed_machine_pubkeys`.
#[allow(deprecated)]
pub fn build_mtls_server_config(
    brain_key: &SigningKey,
    allowed_machine_pubkeys: impl IntoIterator<Item = [u8; 32]>,
) -> Result<ServerConfig, NodeError> {
    let ident = TlsIdentity::from_signing_key(brain_key, "wot-brain")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(MachineClientCertVerifier {
        allowed_pubkeys: allowed_machine_pubkeys.into_iter().collect(),
        subjects: Vec::new(),
    });
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NodeError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![ident.cert_der], PrivateKeyDer::Pkcs8(ident.key_der))
        .map_err(|e| NodeError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"wot-v1".to_vec()];
    Ok(cfg)
}

async fn write_async_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
    limits: FrameLimits,
) -> Result<(), NodeError> {
    let encoded = frame.encode(limits)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_async_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limits: FrameLimits,
) -> Result<Option<Frame>, NodeError> {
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
            return Err(NodeError::Frame(FrameError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated wire frame",
            ))));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn next_unique_id(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let ns = now_ns();
    format!("{prefix}-{ns:016x}-{pid:08x}-{seq:08x}")
}

/// Transport abstraction between `wot-node` and the brain (`wotd`).
pub trait BrainNodeClient: Send + Sync {
    /// `machine_hello {machine_id, purge_epoch, cache_free_bytes}` (§21.2).
    fn machine_hello(
        &self,
        machine_id: &str,
        purge_epoch: u64,
        cache_free_bytes: u64,
    ) -> BoxFuture<'_, Result<MachineHelloResp, NodeError>>;

    /// `fetch_obj {id}` returning verified object bytes (streamed via `bao_chunk` frames when
    /// `>= 64 KiB` or returned directly when small, verified against `id`).
    fn fetch_obj(&self, id: ObjectId) -> BoxFuture<'_, Result<Vec<u8>, NodeError>>;

    /// `sccache_get {key_hex, input_root}` against the brain's shared `main` cache.
    fn sccache_get(
        &self,
        key_hex: &str,
        input_root: ObjectId,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, NodeError>>;

    /// `sccache_put` into the brain's shared `main` cache under `acl_domain_hash`.
    fn sccache_put(
        &self,
        key_hex: &str,
        acl_domain_hash: ObjectId,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<(), NodeError>> {
        let _ = (key_hex, acl_domain_hash, bytes);
        Box::pin(async {
            Err(NodeError::Wire {
                code: WireErrorCode::NotFound,
                message: "sccache_put not implemented by BrainNodeClient".into(),
            })
        })
    }
}

fn validate_sccache_key_hex(key_hex: &str) -> Result<(), NodeError> {
    if !(8..=128).contains(&key_hex.len()) || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NodeError::Wire {
            code: WireErrorCode::PathInvalid,
            message: "invalid sccache `key_hex` (expected 8..=128 ASCII hex digits)".into(),
        });
    }
    Ok(())
}

/// [`SharedSccache`] adapter backed by a [`BrainNodeClient`] (`sccache_get` / `sccache_put`).
pub struct BrainSharedSccache {
    brain: Arc<dyn BrainNodeClient>,
}

impl std::fmt::Debug for BrainSharedSccache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrainSharedSccache").finish_non_exhaustive()
    }
}

impl BrainSharedSccache {
    #[must_use]
    pub fn new(brain: Arc<dyn BrainNodeClient>) -> Self {
        Self { brain }
    }
}

impl SharedSccache for BrainSharedSccache {
    fn get(&self, acl_domain_hash: &ObjectId, key_hex: &str) -> Option<Vec<u8>> {
        if validate_sccache_key_hex(key_hex).is_err() {
            return None;
        }
        let brain = Arc::clone(&self.brain);
        let acl = *acl_domain_hash;
        let key = key_hex.to_owned();
        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        {
            return tokio::task::block_in_place(|| handle.block_on(brain.sccache_get(&key, acl)))
                .ok()
                .flatten();
        }
        std::thread::scope(|s| {
            s.spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()
                    .and_then(|rt| rt.block_on(brain.sccache_get(&key, acl)).ok())
                    .flatten()
            })
            .join()
            .ok()
            .flatten()
        })
    }

    fn put(
        &self,
        acl_domain_hash: &ObjectId,
        key_hex: &str,
        bytes: &[u8],
    ) -> wot_cache_mount::Result<()> {
        validate_sccache_key_hex(key_hex)
            .map_err(|e| CacheMountError::Io(std::io::Error::other(e.to_string())))?;
        let brain = Arc::clone(&self.brain);
        let acl = *acl_domain_hash;
        let key = key_hex.to_owned();
        let data = bytes.to_vec();
        let res = if let Ok(handle) = tokio::runtime::Handle::try_current()
            && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        {
            tokio::task::block_in_place(|| handle.block_on(brain.sccache_put(&key, acl, &data)))
        } else {
            std::thread::scope(|s| {
                s.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(NodeError::Io)?;
                    rt.block_on(brain.sccache_put(&key, acl, &data))
                })
                .join()
                .map_err(|_| NodeError::BrainUnreachable("sccache_put worker panicked".into()))?
            })
        };
        res.map_err(|e| CacheMountError::Io(std::io::Error::other(e.to_string())))
    }
}

/// Real mTLS 1.3 client connecting to `brain_addr` over `tokio-rustls`.
#[derive(Debug, Clone)]
pub struct MtlsBrainClient {
    addr: String,
    server_name: String,
    tls_config: Arc<ClientConfig>,
    limits: FrameLimits,
}

/// Maximum payload accepted from `fetch_obj` (matches `MAX_BLOB_BYTES`, 256 MiB).
const MAX_FETCH_OBJ_BYTES: u64 = wot_model::MAX_BLOB_BYTES as u64;
/// Initial buffer allocation cap for streaming `fetch_obj` (4 MiB).
const FETCH_INITIAL_ALLOC_CAP: usize = 4 * 1024 * 1024;

impl MtlsBrainClient {
    /// Create a new mTLS client pinned to `brain_pubkey`.
    pub fn new(
        addr: impl Into<String>,
        device_key: &SigningKey,
        machine_id: &str,
        brain_pubkey: [u8; 32],
    ) -> Result<Self, NodeError> {
        let tls_config = Arc::new(build_mtls_client_config(device_key, machine_id, brain_pubkey)?);
        Ok(Self {
            addr: addr.into(),
            server_name: "wot-brain".to_owned(),
            tls_config,
            limits: FrameLimits::default(),
        })
    }

    /// Override TLS SNI server name.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    async fn connect(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>, NodeError> {
        let tcp = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| NodeError::BrainUnreachable(format!("{}: {e}", self.addr)))?;
        let sni = ServerName::try_from(self.server_name.clone())
            .map_err(|e| NodeError::Tls(format!("invalid server name: {e}")))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        connector
            .connect(sni, tcp)
            .await
            .map_err(|e| NodeError::Tls(format!("mTLS handshake failed: {e}")))
    }

    async fn call_single(
        &self,
        op: WireOp,
    ) -> Result<(WireReply<serde_json::Value>, Vec<u8>), NodeError> {
        self.call_single_with_payload(op, Vec::new()).await
    }

    async fn call_single_with_payload(
        &self,
        op: WireOp,
        payload: Vec<u8>,
    ) -> Result<(WireReply<serde_json::Value>, Vec<u8>), NodeError> {
        let mut stream = self.connect().await?;
        let req_id = next_unique_id("req");
        let req = WireRequest::new(&req_id, None, op);
        let frame = Frame::from_header(&req, payload, self.limits)?;
        write_async_frame(&mut stream, &frame, self.limits).await?;
        let mut buf = Vec::new();
        let resp_frame = read_async_frame(&mut stream, &mut buf, self.limits)
            .await?
            .ok_or_else(|| NodeError::BrainUnreachable("brain closed mTLS stream".into()))?;
        let reply: WireReply<serde_json::Value> = resp_frame.header_as()?;
        reply.validate().map_err(|e| NodeError::Object(e.to_string()))?;
        if reply.req_id != req_id {
            return Err(NodeError::Object(format!(
                "reply req_id `{}` did not match expected `{req_id}`",
                reply.req_id
            )));
        }
        if !reply.ok {
            let err = reply.err.unwrap_or_else(|| {
                WireError::new(WireErrorCode::BrainUnreachable, "unknown brain error")
            });
            return Err(NodeError::Wire {
                code: err.code,
                message: err.msg,
            });
        }
        Ok((reply, resp_frame.raw_payload))
    }
}

impl BrainNodeClient for MtlsBrainClient {
    fn machine_hello(
        &self,
        machine_id: &str,
        purge_epoch: u64,
        cache_free_bytes: u64,
    ) -> BoxFuture<'_, Result<MachineHelloResp, NodeError>> {
        let machine_id = machine_id.to_owned();
        Box::pin(async move {
            let (reply, _) = self
                .call_single(WireOp::MachineHello {
                    machine_id,
                    purge_epoch,
                    cache_free_bytes,
                })
                .await?;
            let data = reply
                .data
                .ok_or_else(|| NodeError::Object("missing machine_hello data".into()))?;
            serde_json::from_value(data).map_err(|e| NodeError::Object(e.to_string()))
        })
    }

    fn fetch_obj(&self, id: ObjectId) -> BoxFuture<'_, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let mut stream = self.connect().await?;
            let req_id = next_unique_id("req");
            let req = WireRequest::new(&req_id, None, WireOp::FetchObj { id });
            let frame = Frame::from_header(&req, Vec::new(), self.limits)?;
            write_async_frame(&mut stream, &frame, self.limits).await?;

            let mut buf = Vec::new();
            let first = read_async_frame(&mut stream, &mut buf, self.limits)
                .await?
                .ok_or_else(|| NodeError::BrainUnreachable("brain closed stream on fetch_obj".into()))?;
            let reply: WireReply<serde_json::Value> = first.header_as()?;
            reply.validate().map_err(|e| NodeError::Object(e.to_string()))?;
            if reply.req_id != req_id {
                return Err(NodeError::Object(format!(
                    "fetch_obj reply req_id `{}` did not match expected `{req_id}`",
                    reply.req_id
                )));
            }
            if !reply.ok {
                let err = reply.err.unwrap_or_else(|| {
                    WireError::new(WireErrorCode::MissingObject, "fetch_obj failed")
                });
                return Err(NodeError::Wire {
                    code: err.code,
                    message: err.msg,
                });
            }
            let data = reply
                .data
                .ok_or_else(|| NodeError::Object("missing fetch_obj metadata".into()))?;
            let total_len = data["total_len"]
                .as_u64()
                .ok_or_else(|| NodeError::Object("fetch_obj missing total_len".into()))?;
            if total_len > MAX_FETCH_OBJ_BYTES {
                return Err(NodeError::Wire {
                    code: WireErrorCode::SizeLimitExceeded,
                    message: format!(
                        "fetch_obj total_len {total_len} exceeds max {MAX_FETCH_OBJ_BYTES}"
                    ),
                });
            }
            let chunks = data["chunks"].as_u64().unwrap_or(0);
            if chunks == 0 {
                if first.raw_payload.len() as u64 != total_len {
                    return Err(NodeError::Object(format!(
                        "fetch_obj inline payload len {} != total_len {total_len}",
                        first.raw_payload.len()
                    )));
                }
                if ObjectId::hash_bytes(&first.raw_payload) != id {
                    return Err(NodeError::CacheMount(CacheMountError::DigestMismatch {
                        expected: id,
                        actual: ObjectId::hash_bytes(&first.raw_payload),
                    }));
                }
                return Ok(first.raw_payload);
            }
            let expected_chunks = total_chunk_groups(total_len);
            if chunks != expected_chunks {
                return Err(NodeError::Object(format!(
                    "fetch_obj chunk count {chunks} != expected {expected_chunks}"
                )));
            }
            let mut verifier = BaoStreamVerifier::try_new(id, total_len)
                .map_err(|e| NodeError::CacheMount(CacheMountError::Bao(e)))?;
            let init_cap = usize::try_from(total_len)
                .unwrap_or(FETCH_INITIAL_ALLOC_CAP)
                .min(FETCH_INITIAL_ALLOC_CAP);
            let mut assembled = Vec::with_capacity(init_cap);
            for _ in 0..chunks {
                let cf = read_async_frame(&mut stream, &mut buf, self.limits)
                    .await?
                    .ok_or_else(|| NodeError::BrainUnreachable("truncated bao_chunk stream".into()))?;
                let pkt = BaoChunkPacket::decode(&cf.raw_payload)
                    .map_err(|e| NodeError::CacheMount(CacheMountError::Bao(e)))?;
                verifier
                    .push_chunk(&pkt, &mut assembled)
                    .map_err(|e| NodeError::CacheMount(CacheMountError::Bao(e)))?;
                if (assembled.len() as u64) > total_len {
                    return Err(NodeError::Wire {
                        code: WireErrorCode::SizeLimitExceeded,
                        message: "fetch_obj streamed payload exceeded declared total_len".into(),
                    });
                }
            }
            verifier
                .finish()
                .map_err(|e| NodeError::CacheMount(CacheMountError::Bao(e)))?;
            if assembled.len() as u64 != total_len {
                return Err(NodeError::Object(format!(
                    "fetch_obj reassembled {} bytes, expected {total_len}",
                    assembled.len()
                )));
            }
            Ok(assembled)
        })
    }

    fn sccache_get(
        &self,
        key_hex: &str,
        input_root: ObjectId,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, NodeError>> {
        let key_hex = key_hex.to_owned();
        Box::pin(async move {
            validate_sccache_key_hex(&key_hex)?;
            let (reply, raw) = self
                .call_single(WireOp::SccacheGet {
                    key_hex,
                    input_root,
                })
                .await?;
            let hit = reply
                .data
                .as_ref()
                .and_then(|v| v["hit"].as_bool())
                .unwrap_or(false);
            if hit { Ok(Some(raw)) } else { Ok(None) }
        })
    }

    fn sccache_put(
        &self,
        key_hex: &str,
        acl_domain_hash: ObjectId,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<(), NodeError>> {
        let key_hex = key_hex.to_owned();
        let payload = bytes.to_vec();
        Box::pin(async move {
            validate_sccache_key_hex(&key_hex)?;
            let _ = self
                .call_single_with_payload(
                    WireOp::SccachePut {
                        key_hex,
                        input_root: None,
                        acl_domain_hash: Some(acl_domain_hash),
                        repo: None,
                        input_root_prefix: None,
                        data_b64: None,
                    },
                    payload,
                )
                .await?;
            Ok(())
        })
    }
}

/// In-process / loopback brain state shared by both [`InProcessBrainClient`] and
/// [`spawn_mtls_loopback_brain`].
#[derive(Debug, Default)]
pub struct LoopbackBrain {
    objects: Mutex<HashMap<ObjectId, Vec<u8>>>,
    purged: Mutex<Vec<MissedTomb>>,
    purge_epoch: Mutex<u64>,
    sccache: Mutex<HashMap<String, Vec<u8>>>,
    sccache_by_domain: Mutex<HashMap<(ObjectId, String), Vec<u8>>>,
}

impl LoopbackBrain {
    /// Create an empty loopback brain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a canonical `WotObject` and return its `ObjectId`.
    pub fn put_object(&self, obj: &WotObject) -> Result<ObjectId, NodeError> {
        let bytes = obj
            .to_cbor_bytes()
            .map_err(|e| NodeError::Object(e.to_string()))?;
        let id = ObjectId::hash_bytes(&bytes);
        self.objects.lock().expect("brain lock").insert(id, bytes);
        Ok(id)
    }

    /// Store raw object bytes by exact `ObjectId`.
    pub fn put_raw_object(&self, id: ObjectId, bytes: Vec<u8>) {
        self.objects.lock().expect("brain lock").insert(id, bytes);
    }

    /// Record a purge tomb and remove the blob/chunks from the loopback brain.
    pub fn record_purge(&self, blob_id: ObjectId, scrubbed_chunks: Vec<ObjectId>) -> u64 {
        let mut ep = self.purge_epoch.lock().expect("epoch lock");
        *ep += 1;
        let epoch = *ep;
        {
            let mut objs = self.objects.lock().expect("objs lock");
            objs.remove(&blob_id);
            for c in &scrubbed_chunks {
                objs.remove(c);
            }
        }
        self.purged.lock().expect("purged lock").push(MissedTomb {
            epoch,
            blob_id,
            scrubbed_chunks,
        });
        epoch
    }

    /// Seed an `sccache_cache` entry.
    pub fn seed_sccache(&self, key_hex: impl Into<String>, bytes: Vec<u8>) {
        self.sccache
            .lock()
            .expect("sccache lock")
            .insert(key_hex.into(), bytes);
    }

    fn handle_hello(&self, since_epoch: u64) -> MachineHelloResp {
        let brain_purge_epoch = *self.purge_epoch.lock().expect("epoch lock");
        let missed_tombs = self
            .purged
            .lock()
            .expect("purged lock")
            .iter()
            .filter(|t| t.epoch > since_epoch)
            .cloned()
            .collect();
        MachineHelloResp {
            brain_purge_epoch,
            missed_tombs,
        }
    }

    fn is_purged(&self, id: &ObjectId) -> bool {
        self.purged
            .lock()
            .expect("purged lock")
            .iter()
            .any(|t| t.blob_id == *id || t.scrubbed_chunks.contains(id))
    }

    fn get_object_bytes(&self, id: &ObjectId) -> Result<Vec<u8>, (WireErrorCode, String)> {
        if self.is_purged(id) {
            return Err((WireErrorCode::Purged, format!("object {id} was purged")));
        }
        self.objects
            .lock()
            .expect("objs lock")
            .get(id)
            .cloned()
            .ok_or_else(|| (WireErrorCode::MissingObject, format!("object {id} missing")))
    }
}

/// Direct in-process [`BrainNodeClient`] backed by a [`LoopbackBrain`].
#[derive(Debug, Clone)]
pub struct InProcessBrainClient {
    pub brain: Arc<LoopbackBrain>,
}

impl InProcessBrainClient {
    /// Wrap a [`LoopbackBrain`].
    #[must_use]
    pub fn new(brain: Arc<LoopbackBrain>) -> Self {
        Self { brain }
    }
}

impl BrainNodeClient for InProcessBrainClient {
    fn machine_hello(
        &self,
        _machine_id: &str,
        purge_epoch: u64,
        _cache_free_bytes: u64,
    ) -> BoxFuture<'_, Result<MachineHelloResp, NodeError>> {
        let resp = self.brain.handle_hello(purge_epoch);
        Box::pin(async move { Ok(resp) })
    }

    fn fetch_obj(&self, id: ObjectId) -> BoxFuture<'_, Result<Vec<u8>, NodeError>> {
        let res = self.brain.get_object_bytes(&id);
        Box::pin(async move {
            res.map_err(|(code, message)| NodeError::Wire { code, message })
        })
    }

    fn sccache_get(
        &self,
        key_hex: &str,
        input_root: ObjectId,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, NodeError>> {
        if let Err(e) = validate_sccache_key_hex(key_hex) {
            return Box::pin(async move { Err(e) });
        }
        let hit = self
            .brain
            .sccache_by_domain
            .lock()
            .expect("sccache domain lock")
            .get(&(input_root, key_hex.to_owned()))
            .cloned()
            .or_else(|| {
                self.brain
                    .sccache
                    .lock()
                    .expect("sccache lock")
                    .get(key_hex)
                    .cloned()
            });
        Box::pin(async move { Ok(hit) })
    }

    fn sccache_put(
        &self,
        key_hex: &str,
        acl_domain_hash: ObjectId,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<(), NodeError>> {
        if let Err(e) = validate_sccache_key_hex(key_hex) {
            return Box::pin(async move { Err(e) });
        }
        self.brain
            .sccache_by_domain
            .lock()
            .expect("sccache domain lock")
            .insert((acl_domain_hash, key_hex.to_owned()), bytes.to_vec());
        Box::pin(async move { Ok(()) })
    }
}

/// Handle to a running real-TLS-1.3 loopback brain server (for hermetic integration tests).
pub struct MtlsLoopbackServer {
    pub addr: SocketAddr,
    pub brain: Arc<LoopbackBrain>,
    pub brain_pubkey: [u8; 32],
    shutdown: tokio::sync::oneshot::Sender<()>,
}

impl MtlsLoopbackServer {
    /// Shut down the listener task.
    pub fn shutdown(self) {
        let _ = self.shutdown.send(());
    }
}

/// Spawn a real `tokio-rustls` TLS 1.3 mTLS loopback brain server bound on `127.0.0.1:0`.
pub async fn spawn_mtls_loopback_brain(
    brain: Arc<LoopbackBrain>,
    brain_key: &SigningKey,
    allowed_machine_pubkeys: Vec<[u8; 32]>,
) -> Result<MtlsLoopbackServer, NodeError> {
    let server_cfg = Arc::new(build_mtls_server_config(brain_key, allowed_machine_pubkeys)?);
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let brain_pubkey = brain_key.verifying_key().to_bytes();
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let brain_clone = Arc::clone(&brain);

    tokio::spawn(async move {
        let limits = FrameLimits::default();
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let acc = acceptor.clone();
                    let br = Arc::clone(&brain_clone);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acc.accept(tcp).await else { return };
                        let mut buf = Vec::new();
                        while let Ok(Some(frame)) = read_async_frame(&mut tls, &mut buf, limits).await {
                            let Ok(req) = frame.header_as::<WireRequest>() else { break };
                            match req.op {
                                WireOp::MachineHello { purge_epoch, .. } => {
                                    let resp = br.handle_hello(purge_epoch);
                                    let reply = WireReply::ok(&req.req_id, resp);
                                    if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                        let _ = write_async_frame(&mut tls, &f, limits).await;
                                    }
                                }
                                WireOp::FetchObj { id } => {
                                    match br.get_object_bytes(&id) {
                                        Ok(bytes) => {
                                            let (_, packets) = match encode_all_chunks(&bytes) {
                                                Ok(v) => v,
                                                Err(_) => break,
                                            };
                                            let reply = WireReply::ok(
                                                &req.req_id,
                                                serde_json::json!({
                                                    "total_len": bytes.len() as u64,
                                                    "chunks": packets.len() as u64,
                                                }),
                                            );
                                            if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits)
                                                && write_async_frame(&mut tls, &f, limits).await.is_err()
                                            {
                                                break;
                                            }
                                            for (idx, pkt) in packets.iter().enumerate() {
                                                let Ok(raw) = pkt.encode() else { break };
                                                let chunk_hdr = WireReply::ok(
                                                    &req.req_id,
                                                    serde_json::json!({"chunk_idx": idx}),
                                                );
                                                if let Ok(f) = Frame::from_header(&chunk_hdr, raw, limits)
                                                    && write_async_frame(&mut tls, &f, limits).await.is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                        Err((code, msg)) => {
                                            let reply: WireReply<serde_json::Value> =
                                                WireReply::err_code(&req.req_id, code, msg);
                                            if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                                let _ = write_async_frame(&mut tls, &f, limits).await;
                                            }
                                        }
                                    }
                                }
                                WireOp::SccacheGet { key_hex, input_root } => {
                                    if let Err(e) = validate_sccache_key_hex(&key_hex) {
                                        let reply: WireReply<serde_json::Value> =
                                            WireReply::err_code(&req.req_id, e.wire_code(), e.to_string());
                                        if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                            let _ = write_async_frame(&mut tls, &f, limits).await;
                                        }
                                        continue;
                                    }
                                    let hit = br
                                        .sccache_by_domain
                                        .lock()
                                        .expect("sc domain lock")
                                        .get(&(input_root, key_hex.clone()))
                                        .cloned()
                                        .or_else(|| {
                                            br.sccache.lock().expect("sc lock").get(&key_hex).cloned()
                                        });
                                    let (reply, raw) = match hit {
                                        Some(b) => (WireReply::ok(&req.req_id, serde_json::json!({"hit": true})), b),
                                        None => (WireReply::ok(&req.req_id, serde_json::json!({"hit": false})), Vec::new()),
                                    };
                                    if let Ok(f) = Frame::from_header(&reply, raw, limits) {
                                        let _ = write_async_frame(&mut tls, &f, limits).await;
                                    }
                                }
                                WireOp::SccachePut {
                                    key_hex,
                                    input_root,
                                    acl_domain_hash,
                                    data_b64,
                                    ..
                                } => {
                                    if let Err(e) = validate_sccache_key_hex(&key_hex) {
                                        let reply: WireReply<serde_json::Value> =
                                            WireReply::err_code(&req.req_id, e.wire_code(), e.to_string());
                                        if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                            let _ = write_async_frame(&mut tls, &f, limits).await;
                                        }
                                        continue;
                                    }
                                    let domain = acl_domain_hash
                                        .or(input_root)
                                        .unwrap_or(ObjectId::ZERO);
                                    let bytes = if !frame.raw_payload.is_empty() {
                                        frame.raw_payload.clone()
                                    } else if let Some(b64_str) = data_b64 {
                                        use base64::Engine as _;
                                        match base64::engine::general_purpose::STANDARD.decode(b64_str.as_bytes()) {
                                            Ok(b) => b,
                                            Err(e) => {
                                                let reply: WireReply<serde_json::Value> =
                                                    WireReply::err_code(
                                                        &req.req_id,
                                                        WireErrorCode::PathInvalid,
                                                        format!("invalid data_b64: {e}"),
                                                    );
                                                if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                                    let _ = write_async_frame(&mut tls, &f, limits).await;
                                                }
                                                continue;
                                            }
                                        }
                                    } else {
                                        Vec::new()
                                    };
                                    let len = bytes.len();
                                    br.sccache_by_domain
                                        .lock()
                                        .expect("sc domain lock")
                                        .insert((domain, key_hex), bytes);
                                    let reply = WireReply::ok(
                                        &req.req_id,
                                        serde_json::json!({
                                            "stored": true,
                                            "bytes": len,
                                            "acl_domain_hash": domain,
                                        }),
                                    );
                                    if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                        let _ = write_async_frame(&mut tls, &f, limits).await;
                                    }
                                }
                                _ => {
                                    let reply: WireReply<serde_json::Value> = WireReply::err_code(
                                        &req.req_id,
                                        WireErrorCode::NotFound,
                                        "unsupported op on loopback node endpoint",
                                    );
                                    if let Ok(f) = Frame::from_header(&reply, Vec::new(), limits) {
                                        let _ = write_async_frame(&mut tls, &f, limits).await;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(MtlsLoopbackServer {
        addr,
        brain,
        brain_pubkey,
        shutdown: tx,
    })
}

// ── Workspace & Node Daemon ─────────────────────────────────────────────────

/// Workspace lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsState {
    Awake,
    Sleeping,
}

/// Snapshot change summary (`ws_snapshot` output, §14.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub path: String,
    pub kind: SnapshotEntryKind,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotEntryKind {
    Added,
    Modified,
    Deleted,
    ModeChanged,
}

/// Result of `ws_open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsOpenResult {
    pub ws_id: String,
    pub mount_path: PathBuf,
    pub mtime_map: BTreeMap<String, i64>,
}

/// Result of `ws_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsSnapshotResult {
    pub snapshot_id: ObjectId,
    pub entries: Vec<SnapshotEntry>,
    pub elapsed_ns: u64,
}

/// Kind of sync conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictKind {
    InlineText,
    Binary,
    Symlink,
    FileVsDirectory,
    ModifyDelete,
    Mode,
}

/// Conflict recorded by `ws_sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflict {
    pub path: String,
    pub kind: SyncConflictKind,
    #[serde(default)]
    pub sidecar_path: Option<String>,
}

/// Result of `ws_sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsSyncResult {
    pub target_rev: ObjectId,
    pub updated_paths: Vec<String>,
    pub conflicts: Vec<SyncConflict>,
}

/// Result of `disk_stat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskStatResult {
    pub machine: String,
    pub bytes_free: u64,
    pub cache_bytes: u64,
    pub hot_bytes: u64,
    pub cold_bytes: u64,
    pub local_purge_epoch: u64,
    /// Compiler cache lookups since `wot-node` started.
    #[serde(default)]
    pub sccache: SccacheStats,
}

/// Parameters for `ws_open`.
#[derive(Debug, Clone)]
pub struct WsOpenParams {
    pub ws_id: Option<String>,
    pub repo: String,
    pub base_rev: ObjectId,
    pub paths: Option<Vec<String>>,
    pub grant: DelegationGrant,
    pub mode: WorkspaceMode,
    pub change_label: String,
    pub base_label: String,
    pub scratch_paths: Vec<String>,
    pub pgid: Option<i32>,
}

impl Default for WsOpenParams {
    fn default() -> Self {
        Self {
            ws_id: None,
            repo: String::new(),
            base_rev: ObjectId::ZERO,
            paths: None,
            grant: DelegationGrant::full_user_grant(),
            mode: WorkspaceMode::AgentManaged,
            change_label: "kmqw".to_owned(),
            base_label: "main@1".to_owned(),
            scratch_paths: wot_derived::owners::default_scratch_paths(),
            pgid: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedWsState {
    ws_id: String,
    repo: String,
    mode: WorkspaceMode,
    state: WsState,
    base_rev: ObjectId,
    base_label: String,
    change_label: String,
    sparse_paths: Option<Vec<String>>,
    grant: DelegationGrant,
    scratch_paths: Vec<String>,
    unmounted_prefixes: Vec<String>,
    mtime_ledger: MtimeLedger,
    /// Snapshot of current entries (`path -> MaterializedEntry`) so sleep/wake can restore
    /// uncommitted local changes too!
    current_entries: BTreeMap<String, MaterializedState>,
    snapshot_history: Vec<ObjectId>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum MaterializedState {
    File {
        blob: ObjectId,
        size: u64,
        exec: bool,
    },
    Symlink {
        target: String,
    },
}

struct WsRuntime {
    root: PathBuf,
    scratch_dir: PathBuf,
    meta_path: PathBuf,
    persisted: PersistedWsState,
    base_scan_entries: BTreeMap<String, BaseEntry>,
    scan_opts: ScanOptions,
}

/// The `wot-node` daemon runtime.
pub struct WotNode {
    cfg: NodeConfig,
    device_key: SigningKey,
    caps: CapabilitySet,
    signer: Option<ResultSigner>,
    cache: Arc<ObjectCache>,
    quota: Arc<QuotaMonitor>,
    quota_reports: Arc<RwLock<HashMap<String, QuotaReport>>>,
    brain: Arc<dyn BrainNodeClient>,
    shared_sccache: Arc<dyn SharedSccache>,
    sccache_counters: Arc<SccacheCounters>,
    brain_purge_epoch: Mutex<u64>,
    workspaces: RwLock<HashMap<String, Arc<Mutex<WsRuntime>>>>,
    protected: ProtectedPathMatcher,
}

impl std::fmt::Debug for WotNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WotNode")
            .field("machine_id", &self.cfg.machine_id)
            .field("local_purge_epoch", &self.cache.local_purge_epoch())
            .finish_non_exhaustive()
    }
}

impl WotNode {
    /// Start `wot-node` from `cfg`, loading keys, opening `ObjectCache`, and creating the
    /// `QuotaMonitor`.
    pub fn open(
        cfg: NodeConfig,
        capabilities: impl IntoIterator<Item = MachineCapability>,
        brain: Arc<dyn BrainNodeClient>,
    ) -> Result<Self, NodeError> {
        fs::create_dir_all(&cfg.cache_dir)?;
        fs::create_dir_all(&cfg.staging_dir)?;
        fs::create_dir_all(&cfg.scratch_dir)?;
        let ws_base = cfg.effective_workspaces_dir();
        fs::create_dir_all(&ws_base)?;
        fs::create_dir_all(ws_base.join("meta"))?;

        let device_key = load_signing_key(&cfg.device_key_path)?;
        let caps: CapabilitySet = Arc::new(RwLock::new(capabilities.into_iter().collect()));
        let has_sign = caps
            .read()
            .map(|g| g.contains(&MachineCapability::SignResults))
            .unwrap_or(false);
        let signer = if has_sign {
            match &cfg.exec_signing_key_path {
                Some(p) => Some(ResultSigner::from_key_file(p, Arc::clone(&caps))?),
                None => None,
            }
        } else {
            None
        };

        let cache = Arc::new(ObjectCache::open(CacheConfig::new(
            &cfg.cache_dir,
            &cfg.staging_dir,
            cfg.cache_max_bytes,
        ))?);
        let quota = Arc::new(QuotaMonitor::new(QuotaConfig {
            soft_bytes: cfg.workspace_soft_bytes,
            hard_bytes: cfg.workspace_hard_bytes,
            poll_interval: Duration::from_millis(cfg.quota_poll_ms),
            ..QuotaConfig::default()
        }));
        let protected = ProtectedPathMatcher::new(&cfg.protected_paths)
            .map_err(|e| NodeError::Config(e.to_string()))?;

        let meta_dir = ws_base.join("meta");
        let mut loaded_workspaces = HashMap::new();
        for dir_entry in fs::read_dir(&meta_dir)? {
            let dir_entry = dir_entry?;
            let meta_path = dir_entry.path();
            let Some(file_name) = meta_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !file_name.ends_with(".json") || file_name.ends_with(".json.tmp") {
                continue;
            }
            let raw = fs::read(&meta_path)?;
            let persisted: PersistedWsState = serde_json::from_slice(&raw).map_err(|e| {
                NodeError::Config(format!(
                    "failed to reload workspace metadata {}: {e}",
                    meta_path.display()
                ))
            })?;
            validate_ws_id(&persisted.ws_id)?;
            let ws_id = persisted.ws_id.clone();
            let root = ws_base.join(&ws_id).join("work");
            let scratch_dir = ws_base.join(&ws_id).join("scratch");
            let base_scan_entries =
                build_base_entries(&persisted.current_entries, &persisted.mtime_ledger);
            let scan_opts = ScanOptions {
                scratch_paths: persisted.scratch_paths.clone(),
                unmounted_prefixes: persisted.unmounted_prefixes.clone(),
                force_rehash: false,
            };
            if persisted.state == WsState::Awake {
                fs::create_dir_all(&root)?;
                fs::create_dir_all(&scratch_dir)?;
                let manifest: BTreeMap<String, ObjectId> = persisted
                    .current_entries
                    .iter()
                    .filter_map(|(p, st)| match st {
                        MaterializedState::File { blob, .. } => Some((p.clone(), *blob)),
                        MaterializedState::Symlink { .. } => None,
                    })
                    .collect();
                cache.register_workspace(RegisteredWorkspace {
                    ws_id: ws_id.clone(),
                    kind: WorkspaceKind::Checkout,
                    root: root.clone(),
                    manifest,
                })?;
                quota.register(&ws_id, persisted.mode, &root, Some(scratch_dir.clone()));
            }
            let rt = WsRuntime {
                root,
                scratch_dir,
                meta_path,
                persisted,
                base_scan_entries,
                scan_opts,
            };
            loaded_workspaces.insert(ws_id, Arc::new(Mutex::new(rt)));
        }

        let shared_sccache: Arc<dyn SharedSccache> =
            Arc::new(BrainSharedSccache::new(Arc::clone(&brain)));

        Ok(Self {
            cfg,
            device_key,
            caps,
            signer,
            cache,
            quota,
            quota_reports: Arc::default(),
            brain,
            shared_sccache,
            sccache_counters: Arc::default(),
            brain_purge_epoch: Mutex::new(0),
            workspaces: RwLock::new(loaded_workspaces),
            protected,
        })
    }

    /// Access the shared `sccache` backend.
    #[must_use]
    pub fn shared_sccache(&self) -> &Arc<dyn SharedSccache> {
        &self.shared_sccache
    }

    /// Attach an OS process group (`pgid`) to `ws_id` so hard-quota enforcement terminates
    /// runaway jobs via `killpg`.
    pub fn attach_workspace_pgid(&self, ws_id: &str, pgid: i32) -> Result<(), NodeError> {
        let _ = self.get_ws(ws_id)?;
        self.quota.attach_process_group(ws_id, pgid);
        Ok(())
    }

    /// Latest quota poller report observed for `ws_id`, if any.
    #[must_use]
    pub fn last_quota_report(&self, ws_id: &str) -> Option<QuotaReport> {
        self.quota_reports
            .read()
            .expect("quota reports lock")
            .get(ws_id)
            .cloned()
    }

    /// Spawn the background workspace quota poller recording reports and emitting structured
    /// stderr diagnostics on soft/hard quota breaches.
    #[must_use]
    pub fn spawn_quota_poller(&self) -> PollerHandle {
        let reports = Arc::clone(&self.quota_reports);
        self.quota.spawn_poller(move |rep| {
            match &rep.verdict {
                QuotaVerdict::Ok => {}
                QuotaVerdict::SoftExceeded => {
                    eprintln!(
                        "wot-node: workspace {} exceeded soft quota (used={} bytes, overlay={}, scratch={})",
                        rep.ws_id, rep.used_bytes, rep.overlay_bytes, rep.scratch_bytes
                    );
                }
                QuotaVerdict::HardExceeded(actions) => {
                    eprintln!(
                        "wot-node: workspace {} exceeded hard quota (used={} bytes, actions={actions:?})",
                        rep.ws_id, rep.used_bytes
                    );
                }
            }
            reports
                .write()
                .expect("quota reports lock")
                .insert(rep.ws_id.clone(), rep.clone());
        })
    }

    /// Override the shared `sccache` backend (defaults to [`MemorySharedSccache`]).
    #[must_use]
    pub fn with_shared_sccache(mut self, shared: Arc<dyn SharedSccache>) -> Self {
        self.shared_sccache = shared;
        self
    }

    /// Machine ID.
    #[must_use]
    pub fn machine_id(&self) -> &str {
        &self.cfg.machine_id
    }

    /// Device public key bytes.
    #[must_use]
    pub fn device_pubkey(&self) -> [u8; 32] {
        self.device_key.verifying_key().to_bytes()
    }

    /// Live capability set.
    #[must_use]
    pub fn capabilities(&self) -> &CapabilitySet {
        &self.caps
    }

    /// Underlying `ObjectCache`.
    #[must_use]
    pub fn cache(&self) -> &Arc<ObjectCache> {
        &self.cache
    }

    /// Underlying `QuotaMonitor`.
    #[must_use]
    pub fn quota(&self) -> &Arc<QuotaMonitor> {
        &self.quota
    }

    /// Protected-path matcher enforced for agent-managed workspaces (§4.3).
    #[must_use]
    pub fn protected_matcher(&self) -> &ProtectedPathMatcher {
        &self.protected
    }

    /// Open a job-scoped [`SccacheProxy`] rooted under `<scratch_dir>/sccache`, sharing the
    /// node's live [`CapabilitySet`] so capability revocations apply immediately.
    pub fn sccache_proxy_for_job(
        &self,
        acl_domain_hash: ObjectId,
        ctx: BuildContext,
    ) -> Result<SccacheProxy, NodeError> {
        Ok(SccacheProxy::new(
            self.cfg.scratch_dir.join("sccache"),
            Arc::clone(&self.shared_sccache),
            Vec::<MachineCapability>::new(),
            acl_domain_hash,
            ctx,
        )?
        .with_live_caps(Arc::clone(&self.caps))
        .with_counters(Arc::clone(&self.sccache_counters)))
    }

    /// Perform `machine_hello` against the brain and run the `purge_epoch` scrubber across the
    /// cache, staging, and all registered workspaces.
    pub async fn machine_hello(&self) -> Result<ScrubReport, NodeError> {
        let stat = self.disk_stat()?;
        let resp = self
            .brain
            .machine_hello(&self.cfg.machine_id, self.cache.local_purge_epoch(), stat.bytes_free)
            .await?;
        let tombs: Vec<EpochTomb> = resp
            .missed_tombs
            .iter()
            .map(|t| EpochTomb {
                epoch: t.epoch,
                blob_id: t.blob_id,
                scrubbed_chunks: t.scrubbed_chunks.clone(),
            })
            .collect();
        let report = self.cache.apply_epoch_tombs(resp.brain_purge_epoch, &tombs)?;
        *self.brain_purge_epoch.lock().expect("bp lock") = resp.brain_purge_epoch;
        Ok(report)
    }

    /// Ensure an object is in `ObjectCache`, fetching it from the brain via `bao-tree` if absent.
    pub async fn ensure_object(&self, id: ObjectId) -> Result<Vec<u8>, NodeError> {
        let bp = *self.brain_purge_epoch.lock().expect("bp lock");
        self.cache.check_remote_allowed(bp)?;
        match self.cache.read_object(&id) {
            Ok(bytes) => return Ok(bytes),
            Err(CacheMountError::Purged(p)) => return Err(NodeError::CacheMount(CacheMountError::Purged(p))),
            Err(CacheMountError::NotFound(_)) => {}
            Err(e) => return Err(NodeError::CacheMount(e)),
        }
        let bytes = self.brain.fetch_obj(id).await?;
        self.cache.ingest_object(id, &bytes)?;
        Ok(bytes)
    }

    /// Flatten a revision (or tree) object from `cache` / brain into `MountEntry`s, fetching
    /// referenced blobs into `ObjectCache` as needed.
    pub async fn resolve_tree_entries(
        &self,
        rev_or_tree: ObjectId,
    ) -> Result<Vec<MountEntry>, NodeError> {
        let raw = self.ensure_object(rev_or_tree).await?;
        let obj = WotObject::from_cbor_bytes(&raw).map_err(|e| NodeError::Object(e.to_string()))?;
        let root_tree_id = match obj {
            WotObject::Revision(r) => r.tree,
            WotObject::Tree(_) => rev_or_tree,
            _ => {
                return Err(NodeError::Object(format!(
                    "{rev_or_tree} is neither a revision nor a tree"
                )));
            }
        };
        let mut out = Vec::new();
        self.collect_tree_recursive(root_tree_id, "", &mut out).await?;
        Ok(out)
    }

    fn collect_tree_recursive<'a>(
        &'a self,
        tree_id: ObjectId,
        prefix: &'a str,
        out: &'a mut Vec<MountEntry>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            let raw = self.ensure_object(tree_id).await?;
            let WotObject::Tree(tree) =
                WotObject::from_cbor_bytes(&raw).map_err(|e| NodeError::Object(e.to_string()))?
            else {
                return Err(NodeError::Object(format!("{tree_id} is not a tree")));
            };
            if tree.entries.is_empty() && !prefix.is_empty() {
                out.push(MountEntry {
                    path: prefix.to_owned(),
                    kind: MountEntryKind::EmptyDir,
                });
                return Ok(());
            }
            for ent in tree.entries {
                let name = String::from_utf8(ent.name.clone())
                    .map_err(|_| NodeError::Object("non-UTF-8 tree entry name".into()))?;
                let full = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                match ent.kind {
                    EntryKind::Tree => {
                        let EntryId::Wot(sub_id) = ent.id else {
                            return Err(NodeError::Object("tree entry must have Wot id".into()));
                        };
                        self.collect_tree_recursive(sub_id, &full, out).await?;
                    }
                    EntryKind::File | EntryKind::Exec => {
                        let EntryId::Wot(blob_id) = ent.id else {
                            return Err(NodeError::Object("file entry must have Wot id".into()));
                        };
                        // Ensure the blob (and any FastCDC chunks) are cached locally.
                        self.ensure_blob_and_chunks(blob_id).await?;
                        out.push(MountEntry {
                            path: full,
                            kind: MountEntryKind::File {
                                blob: blob_id,
                                exec: ent.kind == EntryKind::Exec,
                            },
                        });
                    }
                    EntryKind::Symlink => {
                        let EntryId::Wot(blob_id) = ent.id else {
                            return Err(NodeError::Object("symlink entry must have Wot id".into()));
                        };
                        let raw_b = self.ensure_object(blob_id).await?;
                        let WotObject::Blob(wot_model::BlobObject::Inline(tb)) =
                            WotObject::from_cbor_bytes(&raw_b)
                                .map_err(|e| NodeError::Object(e.to_string()))?
                        else {
                            return Err(NodeError::Object("symlink target must be inline blob".into()));
                        };
                        let target = String::from_utf8(tb)
                            .map_err(|_| NodeError::Object("non-UTF-8 symlink target".into()))?;
                        out.push(MountEntry {
                            path: full,
                            kind: MountEntryKind::Symlink { target },
                        });
                    }
                    EntryKind::Gitlink | EntryKind::Conflict => {
                        // Gitlinks and unresolved conflict placeholders are skipped on raw mount.
                    }
                }
            }
            Ok(())
        })
    }

    async fn ensure_blob_and_chunks(&self, blob_id: ObjectId) -> Result<(), NodeError> {
        let raw = self.ensure_object(blob_id).await?;
        let obj = WotObject::from_cbor_bytes(&raw).map_err(|e| NodeError::Object(e.to_string()))?;
        if let WotObject::Blob(wot_model::BlobObject::Chunked { chunks, .. }) = obj {
            for ch in chunks {
                self.ensure_object(ch.chunk_id).await?;
            }
        }
        Ok(())
    }

    /// `ws_open` (§14.1, §21.2): materialize a workspace from `base_rev`, apply monotonic
    /// `mtime_ns`, and register with `ObjectCache` + `QuotaMonitor`.
    pub async fn ws_open(&self, params: WsOpenParams) -> Result<WsOpenResult, NodeError> {
        let bp = *self.brain_purge_epoch.lock().expect("bp lock");
        self.cache.check_remote_allowed(bp)?;

        let ws_id = params
            .ws_id
            .clone()
            .unwrap_or_else(|| next_unique_id("ws"));
        validate_ws_id(&ws_id)?;
        let entries = self.resolve_tree_entries(params.base_rev).await?;

        let mut allowed_entries = Vec::new();
        let mut deny_prefixes: Vec<String> = params.grant.deny_prefixes.iter().cloned().collect();
        for e in &entries {
            if params.grant.allows_read(&params.repo, &e.path) {
                allowed_entries.push(e.clone());
            } else {
                deny_prefixes.push(e.path.clone());
            }
        }

        let ws_base = self.cfg.effective_workspaces_dir();
        let root = ws_base.join(&ws_id).join("work");
        let scratch_dir = ws_base.join(&ws_id).join("scratch");
        let meta_path = ws_base.join("meta").join(format!("{ws_id}.json"));
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&scratch_dir)?;

        let opts = MaterializeOptions {
            sparse_paths: params.paths.clone(),
            acl: AclMask {
                deny_prefixes: deny_prefixes.clone(),
            },
            host: HostFs::detect(&root),
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(&self.cache, &allowed_entries, &root, &opts)?;

        let mut ledger = MtimeLedger::new();
        let t = now_ns();
        let written_refs: Vec<&str> = rep.written.iter().map(String::as_str).collect();
        ledger.stamp_batch(written_refs.clone(), t, LedgerEvent::Switch);
        ledger.apply_to_fs(&root, written_refs)?;

        let mut current_entries = BTreeMap::new();
        for e in &allowed_entries {
            if !rep.written.contains(&e.path) {
                continue;
            }
            match &e.kind {
                MountEntryKind::File { blob, exec } => {
                    let size = fs::symlink_metadata(root.join(&e.path)).map_or(0, |m| m.len());
                    current_entries.insert(
                        e.path.clone(),
                        MaterializedState::File {
                            blob: *blob,
                            size,
                            exec: *exec,
                        },
                    );
                }
                MountEntryKind::Symlink { target } => {
                    current_entries.insert(
                        e.path.clone(),
                        MaterializedState::Symlink {
                            target: target.clone(),
                        },
                    );
                }
                MountEntryKind::EmptyDir => {}
            }
        }

        let base_scan = build_base_entries(&current_entries, &ledger);
        self.cache.register_workspace(RegisteredWorkspace {
            ws_id: ws_id.clone(),
            kind: WorkspaceKind::Checkout,
            root: root.clone(),
            manifest: rep.manifest.clone(),
        })?;
        self.quota
            .register(&ws_id, params.mode, &root, Some(scratch_dir.clone()));
        if let Some(pgid) = params.pgid {
            self.quota.attach_process_group(&ws_id, pgid);
        }

        let unmounted_prefixes = rep.opaque_subtrees.clone();
        let scan_opts = ScanOptions {
            scratch_paths: params.scratch_paths.clone(),
            unmounted_prefixes: unmounted_prefixes.clone(),
            force_rehash: false,
        };
        let persisted = PersistedWsState {
            ws_id: ws_id.clone(),
            repo: params.repo,
            mode: params.mode,
            state: WsState::Awake,
            base_rev: params.base_rev,
            base_label: params.base_label,
            change_label: params.change_label,
            sparse_paths: params.paths,
            grant: params.grant,
            scratch_paths: params.scratch_paths,
            unmounted_prefixes,
            mtime_ledger: ledger.clone(),
            current_entries,
            snapshot_history: Vec::new(),
        };
        save_ws_meta(&meta_path, &persisted)?;

        let mtime_map = ledger.map().clone();
        let rt = WsRuntime {
            root: root.clone(),
            scratch_dir,
            meta_path,
            persisted,
            base_scan_entries: base_scan,
            scan_opts,
        };
        self.workspaces
            .write()
            .expect("ws lock")
            .insert(ws_id.clone(), Arc::new(Mutex::new(rt)));

        Ok(WsOpenResult {
            ws_id,
            mount_path: root,
            mtime_map,
        })
    }

    fn get_ws(&self, ws_id: &str) -> Result<Arc<Mutex<WsRuntime>>, NodeError> {
        validate_ws_id(ws_id)?;
        self.workspaces
            .read()
            .expect("ws lock")
            .get(ws_id)
            .cloned()
            .ok_or_else(|| NodeError::Workspace(ws_id.to_owned(), "not found".into()))
    }

    /// `ws_snapshot` (§14.1, §21.2): fast scan of the workspace (stat fast path for unchanged
    /// files), ingest changed blobs into `ObjectCache`, stamp changed `mtime_ns`, and return
    /// `(snapshot_id, entries)`.
    pub fn ws_snapshot(&self, ws_id: &str) -> Result<WsSnapshotResult, NodeError> {
        let t0 = Instant::now();
        let ws = self.get_ws(ws_id)?;
        let mut g = ws.lock().expect("ws rec lock");
        if g.persisted.state == WsState::Sleeping {
            return Err(NodeError::Workspace(
                ws_id.to_owned(),
                "workspace is sleeping; wake it first".into(),
            ));
        }

        let report = scan_workspace_changes(&g.root, &g.base_scan_entries, &g.scan_opts)?;
        let now = now_ns();
        let mut snap_entries = Vec::with_capacity(report.changes.len());
        let mut manifest_changed = false;

        for ch in &report.changes {
            let is_agent = g.persisted.mode == WorkspaceMode::AgentManaged
                || !g.persisted.grant.allow_owners_approval
                || g.persisted.grant != DelegationGrant::full_user_grant();
            if (is_agent && self.protected.is_protected(&ch.path))
                || !g.persisted.grant.allows_write(
                    &g.persisted.repo,
                    &ch.path,
                    is_agent,
                    &self.protected,
                )
            {
                return Err(NodeError::Wire {
                    code: WireErrorCode::GrantDenied,
                    message: format!(
                        "path `{}` is not writable under session delegation grant",
                        ch.path
                    ),
                });
            }
            let skind = match ch.kind {
                ChangeKind::Added => SnapshotEntryKind::Added,
                ChangeKind::Modified => SnapshotEntryKind::Modified,
                ChangeKind::Deleted => SnapshotEntryKind::Deleted,
                ChangeKind::ModeChanged => SnapshotEntryKind::ModeChanged,
            };
            snap_entries.push(SnapshotEntry {
                path: ch.path.clone(),
                kind: skind,
                size: ch.size,
            });
            match ch.kind {
                ChangeKind::Deleted => {
                    g.persisted.current_entries.remove(&ch.path);
                    g.base_scan_entries.remove(&ch.path);
                    g.persisted.mtime_ledger.remove(&ch.path);
                    manifest_changed = true;
                }
                ChangeKind::Added | ChangeKind::Modified | ChangeKind::ModeChanged => {
                    if let Some(target) = &ch.symlink_target {
                        g.persisted.current_entries.insert(
                            ch.path.clone(),
                            MaterializedState::Symlink {
                                target: target.clone(),
                            },
                        );
                        g.base_scan_entries.insert(
                            ch.path.clone(),
                            BaseEntry::Symlink {
                                target: target.clone(),
                            },
                        );
                        g.persisted.mtime_ledger.stamp_changed(&ch.path, now);
                        manifest_changed = true;
                    } else {
                        let blob_id = if ch.kind == ChangeKind::ModeChanged {
                            ch.new_id.unwrap_or(ObjectId::ZERO)
                        } else {
                            let (bytes, _) = read_regular_nofollow_under(
                                &g.root,
                                &ch.path,
                                MAX_FETCH_OBJ_BYTES,
                            )?;
                            self.cache.ingest_content(&bytes)?
                        };
                        let high_water = g.persisted.mtime_ledger.high_water_ns();
                        let mtime = match ch.mtime_ns {
                            Some(fs_ns) if fs_ns > high_water => {
                                g.persisted.mtime_ledger.stamp_changed(&ch.path, fs_ns)
                            }
                            _ => {
                                let stamped =
                                    g.persisted.mtime_ledger.stamp_changed(&ch.path, now);
                                let _ = g
                                    .persisted
                                    .mtime_ledger
                                    .apply_to_fs(&g.root, [ch.path.as_str()]);
                                stamped
                            }
                        };
                        g.persisted.current_entries.insert(
                            ch.path.clone(),
                            MaterializedState::File {
                                blob: blob_id,
                                size: ch.size,
                                exec: ch.exec,
                            },
                        );
                        g.base_scan_entries.insert(
                            ch.path.clone(),
                            BaseEntry::File {
                                id: blob_id,
                                size: ch.size,
                                exec: ch.exec,
                                mtime_ns: Some(mtime),
                            },
                        );
                        manifest_changed = true;
                    }
                }
            }
        }

        // Compute deterministic snapshot_id over the current workspace state.
        let mut hasher = blake3::Hasher::new();
        hasher.update(ws_id.as_bytes());
        for (p, st) in &g.persisted.current_entries {
            hasher.update(p.as_bytes());
            match st {
                MaterializedState::File { blob, size, exec } => {
                    hasher.update(&[0]);
                    hasher.update(blob.as_bytes());
                    hasher.update(&size.to_le_bytes());
                    hasher.update(&[u8::from(*exec)]);
                }
                MaterializedState::Symlink { target } => {
                    hasher.update(&[1]);
                    hasher.update(target.as_bytes());
                }
            }
        }
        let snapshot_id = ObjectId::from_bytes(*hasher.finalize().as_bytes());

        if manifest_changed {
            g.persisted.snapshot_history.push(snapshot_id);
            let manifest: BTreeMap<String, ObjectId> = g
                .persisted
                .current_entries
                .iter()
                .filter_map(|(p, st)| match st {
                    MaterializedState::File { blob, .. } => Some((p.clone(), *blob)),
                    MaterializedState::Symlink { .. } => None,
                })
                .collect();
            self.cache.update_manifest(ws_id, manifest)?;
            save_ws_meta(&g.meta_path, &g.persisted)?;
        }

        Ok(WsSnapshotResult {
            snapshot_id,
            entries: snap_entries,
            elapsed_ns: u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX),
        })
    }

    /// `ws_usage` (§14.1, §21.2): `{overlay_bytes, scratch_bytes, soft_exceeded}`.
    pub fn ws_usage(&self, ws_id: &str) -> Result<QuotaReport, NodeError> {
        let ws = self.get_ws(ws_id)?;
        let g = ws.lock().expect("ws rec lock");
        if g.persisted.state == WsState::Sleeping {
            return Ok(QuotaReport {
                ws_id: ws_id.to_owned(),
                mode: g.persisted.mode,
                overlay_bytes: 0,
                scratch_bytes: 0,
                used_bytes: 0,
                soft_exceeded: false,
                verdict: wot_cache_mount::QuotaVerdict::Ok,
            });
        }
        Ok(self.quota.poll_once(ws_id)?)
    }

    /// `ws_sleep` (§8.1, §14.1): save `mtime_map` + state metadata and delete working tree and
    /// `scratch/` so the sleeping workspace occupies **0 local bytes** except metadata!
    pub fn ws_sleep(&self, ws_id: &str) -> Result<(), NodeError> {
        {
            let ws = self.get_ws(ws_id)?;
            let g = ws.lock().expect("ws rec lock");
            if g.persisted.state == WsState::Sleeping {
                return Ok(());
            }
        }
        // Snapshot any uncommitted edits so `ws_wake` restores them faithfully.
        let _ = self.ws_snapshot(ws_id)?;

        let ws = self.get_ws(ws_id)?;
        let mut g = ws.lock().expect("ws rec lock");
        if g.persisted.state == WsState::Sleeping {
            return Ok(());
        }
        g.persisted.state = WsState::Sleeping;
        save_ws_meta(&g.meta_path, &g.persisted)?;
        if g.root.exists() {
            fs::remove_dir_all(&g.root)?;
        }
        if g.scratch_dir.exists() {
            fs::remove_dir_all(&g.scratch_dir)?;
        }
        self.quota.unregister(ws_id);
        self.cache.unregister_workspace(ws_id)?;
        Ok(())
    }

    /// `ws_wake` (§8.1, §14.1): re-materialize the workspace from `ObjectCache` (restoring exact
    /// `mtime_map`) and re-register with `ObjectCache` + `QuotaMonitor`.
    pub async fn ws_wake(&self, ws_id: &str) -> Result<PathBuf, NodeError> {
        let bp = *self.brain_purge_epoch.lock().expect("bp lock");
        self.cache.check_remote_allowed(bp)?;

        let ws = self.get_ws(ws_id)?;
        let (root, scratch_dir, persisted) = {
            let g = ws.lock().expect("ws rec lock");
            (g.root.clone(), g.scratch_dir.clone(), g.persisted.clone())
        };
        if persisted.state == WsState::Awake {
            return Ok(root);
        }

        // Ensure all readable blobs referenced by `current_entries` are available (skip purged
        // or grant-denied ones).
        let mut mount_entries = Vec::with_capacity(persisted.current_entries.len());
        let mut wake_deny_prefixes: Vec<String> =
            persisted.grant.deny_prefixes.iter().cloned().collect();
        for (p, st) in &persisted.current_entries {
            if !persisted.grant.allows_read(&persisted.repo, p) {
                wake_deny_prefixes.push(p.clone());
                continue;
            }
            match st {
                MaterializedState::File { blob, exec, .. } => {
                    if !self.cache.is_purged(blob) {
                        let _ = self.ensure_blob_and_chunks(*blob).await;
                    }
                    mount_entries.push(MountEntry {
                        path: p.clone(),
                        kind: MountEntryKind::File {
                            blob: *blob,
                            exec: *exec,
                        },
                    });
                }
                MaterializedState::Symlink { target } => {
                    mount_entries.push(MountEntry {
                        path: p.clone(),
                        kind: MountEntryKind::Symlink {
                            target: target.clone(),
                        },
                    });
                }
            }
        }

        fs::create_dir_all(&root)?;
        fs::create_dir_all(&scratch_dir)?;
        let opts = MaterializeOptions {
            sparse_paths: persisted.sparse_paths.clone(),
            acl: AclMask {
                deny_prefixes: wake_deny_prefixes,
            },
            host: HostFs::detect(&root),
            ..MaterializeOptions::default()
        };
        let rep = materialize_tree(&self.cache, &mount_entries, &root, &opts)?;
        let paths: Vec<&str> = persisted.current_entries.keys().map(String::as_str).collect();
        persisted.mtime_ledger.apply_to_fs(&root, paths)?;

        self.cache.register_workspace(RegisteredWorkspace {
            ws_id: ws_id.to_owned(),
            kind: WorkspaceKind::Checkout,
            root: root.clone(),
            manifest: rep.manifest,
        })?;
        self.quota
            .register(ws_id, persisted.mode, &root, Some(scratch_dir));

        let mut g = ws.lock().expect("ws rec lock");
        g.persisted.state = WsState::Awake;
        g.base_scan_entries = build_base_entries(&g.persisted.current_entries, &g.persisted.mtime_ledger);
        save_ws_meta(&g.meta_path, &g.persisted)?;
        Ok(root)
    }

    /// `ws_sync` (§8.1, §14.1): rebase/sync a workspace onto `target_rev`, writing jj-style
    /// origin-labeled conflict markers (`your change:`/`agent:`, `base:`, `incoming:`) for text
    /// conflicts and `.wot-conflict.<name>` sidecars for binary/symlink/structural conflicts.
    pub async fn ws_sync(
        &self,
        ws_id: &str,
        target_rev: ObjectId,
        target_label: Option<&str>,
    ) -> Result<WsSyncResult, NodeError> {
        // Snapshot first so `current_entries` reflects latest working-tree edits.
        let _ = self.ws_snapshot(ws_id)?;

        let (repo, base_rev, sparse_paths, grant) = {
            let ws = self.get_ws(ws_id)?;
            let g = ws.lock().expect("ws rec lock");
            (
                g.persisted.repo.clone(),
                g.persisted.base_rev,
                g.persisted.sparse_paths.clone(),
                g.persisted.grant.clone(),
            )
        };

        let base_entries = self.resolve_tree_entries(base_rev).await?;
        let target_entries = self.resolve_tree_entries(target_rev).await?;

        let base_map = to_state_map(&self.cache, &repo, &base_entries, &grant, &sparse_paths)?;
        let target_map = to_state_map(&self.cache, &repo, &target_entries, &grant, &sparse_paths)?;

        let ws = self.get_ws(ws_id)?;
        let mut g = ws.lock().expect("ws rec lock");
        let mine_map = g.persisted.current_entries.clone();

        let all_paths: BTreeSet<String> = base_map
            .keys()
            .chain(mine_map.keys())
            .chain(target_map.keys())
            .cloned()
            .collect();

        let incoming_label = target_label
            .map(str::to_owned)
            .unwrap_or_else(|| format!("rev:{}", &target_rev.to_hex()[..12]));
        let mine_label = match g.persisted.mode {
            WorkspaceMode::AgentManaged => format!("agent: {}", g.persisted.change_label),
            WorkspaceMode::UserWorkstation => format!("your change: {}", g.persisted.change_label),
        };
        let base_label = format!("base: {}", g.persisted.base_label);
        let inc_label = format!("incoming: {incoming_label}");

        let now = now_ns();
        let mut updated_paths = Vec::new();
        let mut conflicts = Vec::new();
        let mut next_entries = BTreeMap::new();

        for path in all_paths {
            let b = base_map.get(&path);
            let m = mine_map.get(&path);
            let t = target_map.get(&path);

            if m == t {
                if let Some(st) = m {
                    next_entries.insert(path, st.clone());
                }
                continue;
            }
            if m == b {
                // Only incoming changed: take target.
                match t {
                    Some(st) => {
                        apply_state_to_disk(&self.cache, &g.root, &path, st)?;
                        g.persisted.mtime_ledger.stamp_changed(&path, now);
                        next_entries.insert(path.clone(), st.clone());
                    }
                    None => {
                        let full = safe_join_rel(&g.root, &path)?;
                        let _ = fs::remove_file(full);
                        g.persisted.mtime_ledger.remove(&path);
                    }
                }
                updated_paths.push(path);
                continue;
            }
            if t == b {
                // Only local changed: keep mine.
                if let Some(st) = m {
                    next_entries.insert(path, st.clone());
                }
                continue;
            }

            // Both sides modified differently!
            match (b, m, t) {
                (
                    b_opt,
                    Some(MaterializedState::File {
                        blob: mb, exec: me, ..
                    }),
                    Some(MaterializedState::File {
                        blob: tb, exec: te, ..
                    }),
                ) => {
                    let m_bytes = self.cache.read_content(mb)?;
                    let t_bytes = self.cache.read_content(tb)?;
                    let b_bytes = match b_opt {
                        Some(MaterializedState::File { blob: bb, .. }) => {
                            self.cache.read_content(bb).unwrap_or_default()
                        }
                        _ => Vec::new(),
                    };
                    if m_bytes.contains(&0) || t_bytes.contains(&0) || b_bytes.contains(&0) {
                        let sidecar = write_sidecar(
                            &g.root,
                            &path,
                            SyncConflictKind::Binary,
                            &mine_label,
                            &base_label,
                            &inc_label,
                            "binary content differs on both sides",
                        )?;
                        conflicts.push(SyncConflict {
                            path: path.clone(),
                            kind: SyncConflictKind::Binary,
                            sidecar_path: Some(sidecar),
                        });
                        if let Some(st) = m {
                            next_entries.insert(path, st.clone());
                        }
                    } else {
                        let m_str = String::from_utf8_lossy(&m_bytes);
                        let t_str = String::from_utf8_lossy(&t_bytes);
                        let b_str = String::from_utf8_lossy(&b_bytes);
                        let merged = three_way_text_merge(
                            &b_str,
                            &m_str,
                            &t_str,
                            &mine_label,
                            &base_label,
                            &inc_label,
                        );
                        let exec = *me || *te;
                        let dst = safe_join_rel(&g.root, &path)?;
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        fs::write(&dst, merged.text.as_bytes())?;
                        set_exec_bit(&dst, exec)?;
                        let new_blob = self.cache.ingest_content(merged.text.as_bytes())?;
                        g.persisted.mtime_ledger.stamp_changed(&path, now);
                        next_entries.insert(
                            path.clone(),
                            MaterializedState::File {
                                blob: new_blob,
                                size: merged.text.len() as u64,
                                exec,
                            },
                        );
                        updated_paths.push(path.clone());
                        if merged.has_conflict {
                            conflicts.push(SyncConflict {
                                path: path.clone(),
                                kind: SyncConflictKind::InlineText,
                                sidecar_path: None,
                            });
                        }
                        if *me != *te && !merged.has_conflict {
                            let sidecar = write_sidecar(
                                &g.root,
                                &path,
                                SyncConflictKind::Mode,
                                &mine_label,
                                &base_label,
                                &inc_label,
                                &format!("exec bit conflict: mine={me}, incoming={te}"),
                            )?;
                            conflicts.push(SyncConflict {
                                path,
                                kind: SyncConflictKind::Mode,
                                sidecar_path: Some(sidecar),
                            });
                        }
                    }
                }
                _ => {
                    let kind = match (m, t) {
                        (Some(MaterializedState::Symlink { .. }), _)
                        | (_, Some(MaterializedState::Symlink { .. })) => SyncConflictKind::Symlink,
                        (None, Some(_)) | (Some(_), None) => SyncConflictKind::ModifyDelete,
                        _ => SyncConflictKind::FileVsDirectory,
                    };
                    let detail = format!("mine={m:?}\nbase={b:?}\nincoming={t:?}");
                    let sidecar = write_sidecar(
                        &g.root,
                        &path,
                        kind,
                        &mine_label,
                        &base_label,
                        &inc_label,
                        &detail,
                    )?;
                    conflicts.push(SyncConflict {
                        path: path.clone(),
                        kind,
                        sidecar_path: Some(sidecar),
                    });
                    if let Some(st) = m {
                        next_entries.insert(path, st.clone());
                    }
                }
            }
        }

        let apply_list: Vec<&str> = updated_paths.iter().map(String::as_str).collect();
        g.persisted.mtime_ledger.apply_to_fs(&g.root, apply_list)?;
        g.persisted.base_rev = target_rev;
        g.persisted.base_label = incoming_label;
        g.persisted.current_entries = next_entries;
        g.base_scan_entries =
            build_base_entries(&g.persisted.current_entries, &g.persisted.mtime_ledger);
        let manifest: BTreeMap<String, ObjectId> = g
            .persisted
            .current_entries
            .iter()
            .filter_map(|(p, st)| match st {
                MaterializedState::File { blob, .. } => Some((p.clone(), *blob)),
                MaterializedState::Symlink { .. } => None,
            })
            .collect();
        self.cache.update_manifest(ws_id, manifest)?;
        save_ws_meta(&g.meta_path, &g.persisted)?;

        Ok(WsSyncResult {
            target_rev,
            updated_paths,
            conflicts,
        })
    }

    /// `ws_close` (§14.1, §21.2): optionally snapshot before closing, then remove local state.
    pub fn ws_close(&self, ws_id: &str, discard: bool) -> Result<Option<WsSnapshotResult>, NodeError> {
        let snap = if !discard {
            let is_awake = {
                let ws = self.get_ws(ws_id)?;
                let g = ws.lock().expect("ws rec lock");
                g.persisted.state == WsState::Awake
            };
            if is_awake { Some(self.ws_snapshot(ws_id)?) } else { None }
        } else {
            None
        };

        let ws = self
            .workspaces
            .write()
            .expect("ws lock")
            .remove(ws_id)
            .ok_or_else(|| NodeError::Workspace(ws_id.to_owned(), "not found".into()))?;
        let g = ws.lock().expect("ws rec lock");
        self.quota.unregister(ws_id);
        self.cache.unregister_workspace(ws_id)?;
        let ws_dir = g.root.parent().unwrap_or(&g.root);
        if ws_dir.exists() {
            fs::remove_dir_all(ws_dir)?;
        }
        let _ = fs::remove_file(&g.meta_path);
        Ok(snap)
    }

    /// `disk_stat` (§14.1, §21.2).
    pub fn disk_stat(&self) -> Result<DiskStatResult, NodeError> {
        let stats = self.cache.stats();
        let bytes_free = available_disk_bytes(&self.cfg.cache_dir);
        Ok(DiskStatResult {
            machine: self.cfg.machine_id.clone(),
            bytes_free,
            cache_bytes: stats.total_bytes(),
            hot_bytes: stats.hot_bytes,
            cold_bytes: stats.cold_bytes,
            local_purge_epoch: stats.local_purge_epoch,
            sccache: self.sccache_counters.snapshot(),
        })
    }

    /// `evict_cache` (§14.1, §21.2).
    pub fn evict_cache(&self, target_bytes: u64) -> Result<u64, NodeError> {
        Ok(self.cache.evict_bytes(target_bytes)?)
    }

    /// `exec_run` (§10, §14.1, §21.2): run `action` in a fresh single-use sandbox, capture
    /// stdout/stderr/outputs into `ObjectCache`, and sign the [`ActionResultObject`] with the
    /// machine's `exec_signing_key` (strictly gated on `sign_results` + `fs.deny` enforcement).
    pub async fn exec_run(
        &self,
        action: &ActionObject,
        timeout_s: u64,
        require_enforcement: bool,
    ) -> Result<ActionResultObject, NodeError> {
        let signer = self.signer.as_ref().ok_or_else(|| {
            NodeError::CapabilityMissing(
                "machine lacks sign_results capability or exec_signing_key".into(),
            )
        })?;
        action
            .validate()
            .map_err(|e| NodeError::Object(e.to_string()))?;
        let action_id = action
            .object_id()
            .map_err(|e| NodeError::Object(e.to_string()))?;

        let entries = self.resolve_tree_entries(action.input_root).await?;
        let run_id = next_unique_id("run");
        let run_base = self.cfg.scratch_dir.join("exec").join(&run_id);
        let root = run_base.join("work");
        let control_dir = run_base.join("ctl");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&control_dir)?;

        let mat = materialize_tree(
            &self.cache,
            &entries,
            &root,
            &MaterializeOptions {
                host: HostFs::detect(&root),
                ..MaterializeOptions::default()
            },
        )?;
        let _ = mat;

        let cwd = if action.relative_cwd.is_empty() {
            root.clone()
        } else {
            resolve_dir_nofollow_under(&root, &action.relative_cwd)?
        };
        let mut spec = SandboxSpec::new(&run_id, &root, &control_dir, action.argv.clone());
        spec.cwd = cwd;
        spec.env = action
            .env
            .iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect();
        spec.network = if action.kind == ActionKind::DepFetch {
            NetworkPolicy::DepFetch
        } else {
            NetworkPolicy::Disabled
        };
        spec.timeout_ms = timeout_s.saturating_mul(1000).max(1000);
        spec.require_enforcement = require_enforcement;
        if !self.cfg.real_git_bin.as_os_str().is_empty() {
            spec.real_git_bin = Some(self.cfg.real_git_bin.clone());
        }

        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/nonexistent"));
        let mut secrets = vec![self.cfg.device_key_path.clone()];
        if let Some(ek) = &self.cfg.exec_signing_key_path {
            secrets.push(ek.clone());
        }
        spec.fs_deny = default_fs_deny(&home, &secrets);
        if !require_enforcement && !SandboxBackend::detect().enforces_fs_deny() {
            spec.backend = Some(SandboxBackend::LocalSandbox);
        }

        let sbx = SingleUseSandbox::new(spec)?;
        let outcome = sbx.run()?;

        let stdout_id = self.cache.ingest_content(&outcome.stdout)?;
        let stderr_id = self.cache.ingest_content(&outcome.stderr)?;

        let mut collected_outputs: Vec<(Vec<String>, ObjectId, u64, bool)> = Vec::new();
        for rel in &action.declared_outputs {
            let segs = validate_rel_segments(rel)?;
            match read_regular_nofollow_under(outcome.root.path(), rel, MAX_FETCH_OBJ_BYTES) {
                Ok((bytes, exec)) => {
                    let blob_id = self.cache.ingest_content(&bytes)?;
                    collected_outputs.push((segs, blob_id, bytes.len() as u64, exec));
                }
                Err(NodeError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let output_tree_id = build_nested_output_tree(&self.cache, &collected_outputs)?;

        // Explicitly drop sandbox root after collecting outputs.
        let duration_ms = u64::try_from(outcome.duration.as_millis()).unwrap_or(u64::MAX);
        let receipt = outcome.receipt;
        drop(outcome.root);
        let _ = fs::remove_dir_all(&run_base);

        let core = ActionResultCore {
            action_id,
            exit_code: outcome.exit_code,
            stdout: stdout_id,
            stderr: stderr_id,
            output_tree: output_tree_id,
            diagnostics: None,
            produced_ns: now_ns(),
        };
        let signed = signer.sign(&core, duration_ms, receipt)?;
        Ok(signed)
    }
}

// ── helpers ─────────────────────────────────────────────────────────────────

fn build_base_entries(
    entries: &BTreeMap<String, MaterializedState>,
    ledger: &MtimeLedger,
) -> BTreeMap<String, BaseEntry> {
    entries
        .iter()
        .map(|(p, st)| {
            let be = match st {
                MaterializedState::File { blob, size, exec } => BaseEntry::File {
                    id: *blob,
                    size: *size,
                    exec: *exec,
                    mtime_ns: ledger.get(p),
                },
                MaterializedState::Symlink { target } => BaseEntry::Symlink {
                    target: target.clone(),
                },
            };
            (p.clone(), be)
        })
        .collect()
}

fn save_ws_meta(path: &Path, state: &PersistedWsState) -> Result<(), NodeError> {
    let bytes = serde_json::to_vec(state).map_err(|e| NodeError::Object(e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn validate_ws_id(ws_id: &str) -> Result<(), NodeError> {
    if ws_id.is_empty()
        || ws_id == "."
        || ws_id == ".."
        || ws_id.contains('/')
        || ws_id.contains('\\')
        || ws_id.contains(':')
        || ws_id.contains('\0')
    {
        return Err(NodeError::Workspace(
            ws_id.to_owned(),
            "invalid workspace id".into(),
        ));
    }
    let mut comps = Path::new(ws_id).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(NodeError::Workspace(
            ws_id.to_owned(),
            "invalid workspace id".into(),
        )),
    }
}

fn validate_rel_segments(rel: &str) -> Result<Vec<String>, NodeError> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(NodeError::CacheMount(CacheMountError::PathRefused {
            path: rel.to_owned(),
            reason: "empty or invalid relative path".into(),
        }));
    }
    let mut out = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "path must be canonical relative POSIX components without `.` or `..`"
                    .into(),
            }));
        }
        out.push(seg.to_owned());
    }
    Ok(out)
}

fn safe_join_rel(root: &Path, rel: &str) -> Result<PathBuf, NodeError> {
    let segs = validate_rel_segments(rel)?;
    let mut cur = root.to_path_buf();
    for seg in segs {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "path crosses a symlink component".into(),
            }));
        }
    }
    Ok(cur)
}

fn resolve_dir_nofollow_under(root: &Path, rel: &str) -> Result<PathBuf, NodeError> {
    let segs = validate_rel_segments(rel)?;
    let mut cur = root.to_path_buf();
    for seg in segs {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "directory path traverses a symlink or non-directory".into(),
            }));
        }
    }
    Ok(cur)
}

fn read_regular_nofollow_under(
    root: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<(Vec<u8>, bool), NodeError> {
    let segs = validate_rel_segments(rel)?;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let root_c = CString::new(root.as_os_str().as_bytes()).map_err(|_| {
            NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "NUL byte in root path".into(),
            })
        })?;
        // SAFETY: `root_c` is valid NUL-terminated.
        let root_raw = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `root_raw` was just opened.
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

        for seg in &segs[..segs.len() - 1] {
            let seg_c = CString::new(seg.as_bytes()).map_err(|_| {
                NodeError::CacheMount(CacheMountError::PathRefused {
                    path: rel.to_owned(),
                    reason: "NUL byte in path segment".into(),
                })
            })?;
            // SAFETY: `dir_fd` is an open directory fd and `seg_c` is NUL-terminated.
            let next = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                        path: rel.to_owned(),
                        reason: "intermediate symlink refused".into(),
                    }));
                }
                return Err(err.into());
            }
            // SAFETY: `next` was just opened via `openat`.
            dir_fd = unsafe { OwnedFd::from_raw_fd(next) };
        }

        let leaf_c = CString::new(segs[segs.len() - 1].as_bytes()).map_err(|_| {
            NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "NUL byte in file name".into(),
            })
        })?;
        // SAFETY: `dir_fd` is open and `leaf_c` is NUL-terminated; `O_NOFOLLOW` rejects symlinks
        // and `O_NONBLOCK` prevents stalling on FIFOs/devices prior to `fstat`.
        let file_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if file_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                    path: rel.to_owned(),
                    reason: "output symlink refused".into(),
                }));
            }
            return Err(err.into());
        }
        // SAFETY: `file_raw` was just opened via `openat`.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(file_raw) });
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "path is not a regular file".into(),
            }));
        }
        if meta.len() > max_bytes {
            return Err(NodeError::Wire {
                code: WireErrorCode::SizeLimitExceeded,
                message: format!("file `{rel}` exceeds {max_bytes} bytes"),
            });
        }
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(max_bytes + 1).read_to_end(&mut buf)?;
        if (buf.len() as u64) > max_bytes {
            return Err(NodeError::Wire {
                code: WireErrorCode::SizeLimitExceeded,
                message: format!("file `{rel}` grew beyond {max_bytes} bytes during read"),
            });
        }
        let exec = (meta.permissions().mode() & 0o111) != 0;
        Ok((buf, exec))
    }
    #[cfg(not(unix))]
    {
        let mut cur = root.to_path_buf();
        for seg in &segs {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() {
                return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                    path: rel.to_owned(),
                    reason: "symlink refused".into(),
                }));
            }
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let file = opts.open(&cur)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NodeError::CacheMount(CacheMountError::PathRefused {
                path: rel.to_owned(),
                reason: "path is not a regular file".into(),
            }));
        }
        if meta.len() > max_bytes {
            return Err(NodeError::Wire {
                code: WireErrorCode::SizeLimitExceeded,
                message: format!("file `{rel}` exceeds {max_bytes} bytes"),
            });
        }
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(max_bytes + 1).read_to_end(&mut buf)?;
        if (buf.len() as u64) > max_bytes {
            return Err(NodeError::Wire {
                code: WireErrorCode::SizeLimitExceeded,
                message: format!("file `{rel}` grew beyond {max_bytes} bytes during read"),
            });
        }
        Ok((buf, false))
    }
}

enum OutTreeNode {
    File {
        blob_id: ObjectId,
        size: u64,
        exec: bool,
    },
    Dir(BTreeMap<String, OutTreeNode>),
}

fn insert_out_node(
    dir: &mut BTreeMap<String, OutTreeNode>,
    segs: &[String],
    blob_id: ObjectId,
    size: u64,
    exec: bool,
) -> Result<(), NodeError> {
    let (head, tail) = segs
        .split_first()
        .ok_or_else(|| NodeError::Object("empty declared output path".into()))?;
    if tail.is_empty() {
        match dir.get(head) {
            Some(OutTreeNode::Dir(_)) => {
                return Err(NodeError::Object(format!(
                    "declared output `{head}` collides with directory of same name"
                )));
            }
            Some(OutTreeNode::File { .. }) => {
                return Err(NodeError::Object(format!(
                    "duplicate declared output `{head}`"
                )));
            }
            None => {
                dir.insert(head.clone(), OutTreeNode::File { blob_id, size, exec });
                return Ok(());
            }
        }
    }
    match dir
        .entry(head.clone())
        .or_insert_with(|| OutTreeNode::Dir(BTreeMap::new()))
    {
        OutTreeNode::Dir(sub) => insert_out_node(sub, tail, blob_id, size, exec),
        OutTreeNode::File { .. } => Err(NodeError::Object(format!(
            "declared output `{head}` collides with file of same name"
        ))),
    }
}

fn encode_out_dir(
    cache: &ObjectCache,
    dir: &BTreeMap<String, OutTreeNode>,
) -> Result<ObjectId, NodeError> {
    let mut entries = Vec::with_capacity(dir.len());
    for (name, node) in dir {
        let entry = match node {
            OutTreeNode::File {
                blob_id,
                size,
                exec,
            } => TreeEntry {
                name: name.as_bytes().to_vec(),
                kind: if *exec { EntryKind::Exec } else { EntryKind::File },
                id: EntryId::Wot(*blob_id),
                size: *size,
            },
            OutTreeNode::Dir(sub) => {
                let sub_id = encode_out_dir(cache, sub)?;
                TreeEntry {
                    name: name.as_bytes().to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(sub_id),
                    size: 0,
                }
            }
        };
        entries.push(entry);
    }
    let tree = TreeObject::new(entries, None).map_err(|e| NodeError::Object(e.to_string()))?;
    let bytes = WotObject::Tree(tree)
        .to_cbor_bytes()
        .map_err(|e| NodeError::Object(e.to_string()))?;
    let id = ObjectId::hash_bytes(&bytes);
    cache.ingest_object(id, &bytes)?;
    Ok(id)
}

fn build_nested_output_tree(
    cache: &ObjectCache,
    files: &[(Vec<String>, ObjectId, u64, bool)],
) -> Result<ObjectId, NodeError> {
    let mut root = BTreeMap::new();
    for (segs, blob_id, size, exec) in files {
        insert_out_node(&mut root, segs, *blob_id, *size, *exec)?;
    }
    encode_out_dir(cache, &root)
}

fn to_state_map(
    cache: &ObjectCache,
    repo: &str,
    entries: &[MountEntry],
    grant: &DelegationGrant,
    sparse: &Option<Vec<String>>,
) -> Result<BTreeMap<String, MaterializedState>, NodeError> {
    let mut map = BTreeMap::new();
    for e in entries {
        if !grant.allows_read(repo, &e.path) {
            continue;
        }
        if let Some(sp) = sparse {
            let included = sp.iter().any(|p| {
                let p = p.trim_end_matches('/');
                p.is_empty() || e.path == p || e.path.starts_with(&format!("{p}/"))
            });
            if !included {
                continue;
            }
        }
        match &e.kind {
            MountEntryKind::File { blob, exec } => {
                let size = cache
                    .read_content(blob)
                    .map(|b| b.len() as u64)
                    .unwrap_or(0);
                map.insert(
                    e.path.clone(),
                    MaterializedState::File {
                        blob: *blob,
                        size,
                        exec: *exec,
                    },
                );
            }
            MountEntryKind::Symlink { target } => {
                map.insert(
                    e.path.clone(),
                    MaterializedState::Symlink {
                        target: target.clone(),
                    },
                );
            }
            MountEntryKind::EmptyDir => {}
        }
    }
    Ok(map)
}

fn apply_state_to_disk(
    cache: &ObjectCache,
    root: &Path,
    rel: &str,
    st: &MaterializedState,
) -> Result<(), NodeError> {
    let dst = safe_join_rel(root, rel)?;
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p)?;
    }
    let _ = fs::remove_file(&dst);
    match st {
        MaterializedState::File { blob, exec, .. } => {
            match cache.content_path(blob) {
                Ok(src) => {
                    wot_cache_mount::clone_file(&src, &dst)?;
                    set_exec_bit(&dst, *exec)?;
                }
                Err(CacheMountError::Purged(_)) => {
                    fs::write(&dst, PURGED_STUB)?;
                }
                Err(e) => return Err(NodeError::CacheMount(e)),
            }
        }
        MaterializedState::Symlink { target } => {
            #[cfg(unix)]
            {
                if std::os::unix::fs::symlink(target, &dst).is_err() {
                    fs::write(&dst, target.as_bytes())?;
                }
            }
            #[cfg(not(unix))]
            {
                fs::write(&dst, target.as_bytes())?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_exec_bit(path: &Path, exec: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }))
}

#[cfg(not(unix))]
fn set_exec_bit(_path: &Path, _exec: bool) -> std::io::Result<()> {
    Ok(())
}

struct MergedText {
    text: String,
    has_conflict: bool,
}

/// Hunk-level deterministic 3-way text merge backed by [`wot_merge::three_way_merge_text`],
/// producing jj-style origin-labeled markers (§8.1) only around conflicting hunks.
fn three_way_text_merge(
    base: &str,
    mine: &str,
    incoming: &str,
    mine_label: &str,
    base_label: &str,
    inc_label: &str,
) -> MergedText {
    match wot_merge::three_way_merge_text(base.as_bytes(), mine.as_bytes(), incoming.as_bytes()) {
        wot_merge::TextMergeOutcome::Clean(bytes) => MergedText {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            has_conflict: false,
        },
        wot_merge::TextMergeOutcome::Conflicted { hunks } => {
            let push_chunk_lines = |out: &mut String, bytes: &[u8]| {
                if bytes.is_empty() {
                    return;
                }
                let s = String::from_utf8_lossy(bytes);
                out.push_str(&s);
                if !s.ends_with('\n') {
                    out.push('\n');
                }
            };
            let mut out = String::new();
            for hunk in hunks {
                match hunk {
                    wot_merge::MergeHunk::Clean(bytes) => {
                        out.push_str(&String::from_utf8_lossy(&bytes));
                    }
                    wot_merge::MergeHunk::Conflict {
                        base: b_bytes,
                        rebased: m_bytes,
                        onto: inc_bytes,
                    } => {
                        out.push_str(&format!("<<<<<<< {mine_label}\n"));
                        push_chunk_lines(&mut out, &m_bytes);
                        out.push_str(&format!("||||||| {base_label}\n"));
                        push_chunk_lines(&mut out, &b_bytes);
                        out.push_str("=======\n");
                        push_chunk_lines(&mut out, &inc_bytes);
                        out.push_str(&format!(">>>>>>> {inc_label}\n"));
                    }
                }
            }
            MergedText {
                text: out,
                has_conflict: true,
            }
        }
    }
}

fn write_sidecar(
    root: &Path,
    rel: &str,
    kind: SyncConflictKind,
    mine_label: &str,
    base_label: &str,
    inc_label: &str,
    detail: &str,
) -> Result<String, NodeError> {
    let p = Path::new(rel);
    let basename = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry");
    let sidecar_name = format!(".wot-conflict.{basename}");
    let sidecar_rel = match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            format!("{}/{sidecar_name}", parent.to_string_lossy())
        }
        _ => sidecar_name,
    };
    let full = safe_join_rel(root, &sidecar_rel)?;
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = format!(
        "wot conflict ({kind:?}) at `{rel}`\n\
         <<<<<<< {mine_label}\n\
         ||||||| {base_label}\n\
         >>>>>>> {inc_label}\n\
         {detail}\n"
    );
    fs::write(&full, body.as_bytes())?;
    Ok(sidecar_rel)
}

fn available_disk_bytes(path: &Path) -> u64 {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            return 0;
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is valid NUL-terminated and `st` is properly aligned.
        let rc = unsafe { libc::statvfs(c.as_ptr(), &raw mut st) };
        if rc == 0 {
            #[allow(clippy::useless_conversion)]
            return u64::from(st.f_bavail).saturating_mul(st.f_frsize);
        }
        0
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 and output pointers are valid stack locals.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &raw mut free_avail,
                &raw mut total_bytes,
                &raw mut total_free,
            )
        };
        if ok != 0 { free_avail } else { 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_node_toml_parses_with_wot_node_paths() {
        let raw = include_str!("../../../config/node.toml");
        let cfg = NodeConfig::from_toml_str(raw).expect("config/node.toml must parse");
        assert_eq!(cfg.machine_id, "worker-linux-01");
        assert_eq!(cfg.device_key_path, PathBuf::from("/etc/wot-node/node.key"));
        assert_eq!(
            cfg.exec_signing_key_path,
            Some(PathBuf::from("/etc/wot-node/exec.key"))
        );
        assert_eq!(cfg.staging_dir, PathBuf::from("/var/lib/wot-node/staging"));
        assert_eq!(cfg.scratch_dir, PathBuf::from("/var/lib/wot-node/scratch"));
        assert_eq!(cfg.cache_dir, PathBuf::from("/var/cache/wot-node"));
        assert_eq!(
            cfg.sccache_sock,
            PathBuf::from("/var/run/wot-node/sccache.sock")
        );
    }

    #[tokio::test]
    async fn mtls_client_rejects_req_id_mismatch_and_oversized_fetch_total_len() {
        let brain_key = SigningKey::from_bytes(&[71u8; 32]);
        let dev_key = SigningKey::from_bytes(&[72u8; 32]);
        let srv_cfg = Arc::new(
            build_mtls_server_config(&brain_key, vec![dev_key.verifying_key().to_bytes()]).unwrap(),
        );
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let limits = FrameLimits::default();
            for mode in [0u8, 1u8] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = Vec::new();
                let frame = read_async_frame(&mut tls, &mut buf, limits)
                    .await
                    .unwrap()
                    .unwrap();
                let req = frame.header_as::<WireRequest>().unwrap();
                let reply = match mode {
                    // 0: mismatched req_id on machine_hello
                    0 => WireReply::ok(
                        "wrong-req-id",
                        serde_json::json!({
                            "brain_purge_epoch": 0u64,
                            "missed_tombs": [],
                        }),
                    ),
                    // 1: valid req_id on fetch_obj but abusive 500 MiB total_len
                    _ => WireReply::ok(
                        &req.req_id,
                        serde_json::json!({
                            "total_len": 500u64 * 1024 * 1024,
                            "chunks": 1u64,
                        }),
                    ),
                };
                let f = Frame::from_header(&reply, Vec::new(), limits).unwrap();
                write_async_frame(&mut tls, &f, limits).await.unwrap();
            }
        });

        let client = MtlsBrainClient::new(
            addr.to_string(),
            &dev_key,
            "m-test",
            brain_key.verifying_key().to_bytes(),
        )
        .unwrap();

        let err1 = client.machine_hello("m-test", 0, 1024).await.unwrap_err();
        assert!(err1.to_string().contains("req_id"), "unexpected error: {err1}");

        let err2 = client
            .fetch_obj(ObjectId::hash_bytes(b"anything"))
            .await
            .unwrap_err();
        assert_eq!(err2.wire_code(), WireErrorCode::SizeLimitExceeded);

        srv.await.unwrap();
    }
}
