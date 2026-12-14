//! `tonic` gRPC server implementing REAPI v2 (`Capabilities`, `ContentAddressableStorage`,
//! `ActionCache`) and Google `ByteStream` (`Read`, `Write`, `QueryWriteStatus`), plus
//! `spawn_test_reapi_server` for ephemeral loopback Bazel / Buck2 conformance testing
//! (Plan v7 §§10, 18.1, 20.1, 22.2 item 10, 23 G8, 24.2 G8).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tonic::codegen::tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::metadata::MetadataMap;
use tonic::transport::{Channel, Server};
use tonic::{Code, Request, Response, Status, Streaming};
use wot_model::{MAX_BLOB_BYTES, SessionContext};
use wot_store::StoreBackend;
use wot_vcs::VcsConfig;

use crate::digest_map::{
    ActionResultProvenance, ReapiDigestStore, ReapiError, SUPPORTED_NODE_PROPERTIES,
    extract_bearer_token, parse_reapi_digest, resolve_repo_name,
};
use crate::proto::action_cache_client::ActionCacheClient;
use crate::proto::action_cache_server::{ActionCache, ActionCacheServer};
use crate::proto::bytestream::byte_stream_client::ByteStreamClient;
use crate::proto::bytestream::byte_stream_server::{ByteStream, ByteStreamServer};
use crate::proto::bytestream::{
    QueryWriteStatusRequest, QueryWriteStatusResponse, ReadRequest, ReadResponse, WriteRequest,
    WriteResponse,
};
use crate::proto::capabilities_client::CapabilitiesClient;
use crate::proto::capabilities_server::{Capabilities, CapabilitiesServer};
use crate::proto::content_addressable_storage_client::ContentAddressableStorageClient;
use crate::proto::content_addressable_storage_server::{
    ContentAddressableStorage, ContentAddressableStorageServer,
};
use crate::proto::{
    self, ActionCacheUpdateCapabilities, ActionResult, BatchReadBlobsRequest,
    BatchReadBlobsResponse, BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, CacheCapabilities,
    ExecutionCapabilities, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetCapabilitiesRequest, GetTreeRequest, GetTreeResponse, RpcStatus,
    SemVer, ServerCapabilities, UpdateActionResultRequest, compressor, digest_function,
    symlink_absolute_path_strategy,
};

/// Default maximum total payload size for `BatchUpdateBlobs` / `BatchReadBlobs` (`4 MiB`).
pub const DEFAULT_MAX_BATCH_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// Default streaming chunk size emitted by `ByteStream::Read` (`64 KiB`).
pub const DEFAULT_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Default gRPC message frame decoding/encoding cap (`16 MiB`).
pub const DEFAULT_MAX_GRPC_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Default total byte cap across all concurrent in-flight `ByteStream::Write` buffers (`256 MiB`).
pub const DEFAULT_MAX_IN_FLIGHT_UPLOAD_BYTES: usize = MAX_BLOB_BYTES;
/// Default maximum concurrent in-flight `ByteStream::Write` upload sessions.
pub const DEFAULT_MAX_IN_FLIGHT_UPLOADS: usize = 1024;
/// Default idle TTL for unfinished `ByteStream::Write` upload buffers (`10 min`).
pub const DEFAULT_UPLOAD_TTL_SECS: u64 = 600;

/// Configuration for [`WotReapiService`].
#[derive(Debug, Clone)]
pub struct ReapiServerConfig {
    /// Repository mapped when REAPI `instance_name` is empty (`""`).
    pub default_repo: String,
    /// Advertised `CacheCapabilities.max_batch_total_size_bytes`.
    pub max_batch_total_size_bytes: usize,
    /// Chunk size in bytes yielded by `ByteStream::Read`.
    pub read_chunk_bytes: usize,
    /// Max gRPC frame size accepted by tonic server codecs.
    pub max_grpc_message_bytes: usize,
    /// Maximum total buffered bytes across all in-flight `ByteStream::Write` sessions.
    pub max_in_flight_upload_bytes: usize,
    /// Maximum concurrent in-flight `ByteStream::Write` sessions.
    pub max_in_flight_uploads: usize,
    /// Idle TTL in seconds before unfinished `ByteStream::Write` buffers are reclaimed.
    pub upload_ttl_secs: u64,
}

impl Default for ReapiServerConfig {
    fn default() -> Self {
        Self {
            default_repo: "default".to_owned(),
            max_batch_total_size_bytes: DEFAULT_MAX_BATCH_TOTAL_BYTES,
            read_chunk_bytes: DEFAULT_READ_CHUNK_BYTES,
            max_grpc_message_bytes: DEFAULT_MAX_GRPC_MESSAGE_BYTES,
            max_in_flight_upload_bytes: DEFAULT_MAX_IN_FLIGHT_UPLOAD_BYTES,
            max_in_flight_uploads: DEFAULT_MAX_IN_FLIGHT_UPLOADS,
            upload_ttl_secs: DEFAULT_UPLOAD_TTL_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UploadKey {
    user_id: String,
    repo: String,
    upload_id: String,
    hash_lower: String,
    size_bytes: i64,
}

struct InFlightUpload {
    data: Vec<u8>,
    last_updated: Instant,
}

#[derive(Default)]
struct InFlightUploadPool {
    entries: HashMap<UploadKey, InFlightUpload>,
    total_bytes: usize,
}

impl InFlightUploadPool {
    fn sweep_expired(&mut self, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut reclaimed = 0usize;
        self.entries.retain(|_, entry| {
            let keep = now.saturating_duration_since(entry.last_updated) < ttl;
            if !keep {
                reclaimed = reclaimed.saturating_add(entry.data.len());
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(reclaimed);
    }

    fn remove(&mut self, key: &UploadKey) -> Option<Vec<u8>> {
        self.entries.remove(key).map(|entry| {
            self.total_bytes = self.total_bytes.saturating_sub(entry.data.len());
            entry.data
        })
    }

    fn get_committed_len(&mut self, key: &UploadKey, ttl: Duration) -> Result<Option<i64>, Status> {
        self.sweep_expired(ttl);
        let Some(entry) = self.entries.get(key) else {
            return Ok(None);
        };
        let len = i64::try_from(entry.data.len())
            .map_err(|_| Status::resource_exhausted("upload size exceeds i64"))?;
        Ok(Some(len))
    }

    #[allow(clippy::too_many_arguments)]
    fn append_chunk(
        &mut self,
        key: UploadKey,
        write_offset: i64,
        declared_size: i64,
        chunk: &[u8],
        max_total_bytes: usize,
        max_entries: usize,
        ttl: Duration,
    ) -> Result<i64, Status> {
        self.sweep_expired(ttl);

        let declared_u64 = u64::try_from(declared_size)
            .map_err(|_| Status::invalid_argument(format!("negative declared size {declared_size}")))?;
        let offset_u64 = u64::try_from(write_offset)
            .map_err(|_| Status::invalid_argument(format!("negative write_offset {write_offset}")))?;
        let chunk_u64 = u64::try_from(chunk.len())
            .map_err(|_| Status::resource_exhausted("chunk length exceeds u64"))?;

        if declared_u64 > max_total_bytes as u64 {
            return Err(Status::resource_exhausted(format!(
                "ByteStream declared size {declared_u64} exceeds max_in_flight_upload_bytes ({max_total_bytes})"
            )));
        }

        if let Some(entry) = self.entries.get_mut(&key) {
            let cur_len_u64 = u64::try_from(entry.data.len())
                .map_err(|_| Status::resource_exhausted("upload length exceeds u64"))?;
            if offset_u64 != cur_len_u64 {
                return Err(Status::invalid_argument(format!(
                    "write_offset {write_offset} does not match current upload offset {cur_len_u64}"
                )));
            }
            let next_len_u64 = cur_len_u64
                .checked_add(chunk_u64)
                .ok_or_else(|| Status::resource_exhausted("upload length overflow"))?;
            if next_len_u64 > declared_u64 {
                let removed = self.entries.remove(&key);
                if let Some(e) = removed {
                    self.total_bytes = self.total_bytes.saturating_sub(e.data.len());
                }
                return Err(Status::invalid_argument(format!(
                    "ByteStream write length {next_len_u64} exceeds declared size {declared_size}"
                )));
            }
            let next_pool_bytes = self
                .total_bytes
                .checked_add(chunk.len())
                .filter(|&n| n <= max_total_bytes)
                .ok_or_else(|| {
                    Status::resource_exhausted(format!(
                        "in-flight ByteStream buffer budget ({max_total_bytes} bytes) exceeded"
                    ))
                })?;
            entry.data.extend_from_slice(chunk);
            entry.last_updated = Instant::now();
            self.total_bytes = next_pool_bytes;
            return i64::try_from(next_len_u64)
                .map_err(|_| Status::resource_exhausted("committed size exceeds i64"));
        }

        if offset_u64 != 0 {
            return Err(Status::invalid_argument(format!(
                "write_offset {write_offset} does not match current upload offset 0"
            )));
        }
        if chunk_u64 > declared_u64 {
            return Err(Status::invalid_argument(format!(
                "ByteStream write length {chunk_u64} exceeds declared size {declared_size}"
            )));
        }
        if self.entries.len() >= max_entries {
            return Err(Status::resource_exhausted(format!(
                "concurrent in-flight ByteStream uploads reached limit ({max_entries})"
            )));
        }
        let next_pool_bytes = self
            .total_bytes
            .checked_add(chunk.len())
            .filter(|&n| n <= max_total_bytes)
            .ok_or_else(|| {
                Status::resource_exhausted(format!(
                    "in-flight ByteStream buffer budget ({max_total_bytes} bytes) exceeded"
                ))
            })?;

        let cap = usize::try_from(declared_u64)
            .unwrap_or(chunk.len())
            .min(1 << 20)
            .max(chunk.len());
        let mut data = Vec::with_capacity(cap);
        data.extend_from_slice(chunk);
        self.entries.insert(
            key,
            InFlightUpload {
                data,
                last_updated: Instant::now(),
            },
        );
        self.total_bytes = next_pool_bytes;
        i64::try_from(chunk_u64)
            .map_err(|_| Status::resource_exhausted("committed size exceeds i64"))
    }
}

/// Shared `tonic` gRPC service implementing `Capabilities`, `ContentAddressableStorage`,
/// `ActionCache`, and `ByteStream` over a [`ReapiDigestStore`].
#[derive(Clone)]
pub struct WotReapiService {
    digest_store: Arc<ReapiDigestStore>,
    config: ReapiServerConfig,
    in_flight_uploads: Arc<Mutex<InFlightUploadPool>>,
}

impl WotReapiService {
    /// Construct a new `WotReapiService` backed by `digest_store` and `config`.
    #[must_use]
    pub fn new(digest_store: Arc<ReapiDigestStore>, config: ReapiServerConfig) -> Self {
        Self {
            digest_store,
            config,
            in_flight_uploads: Arc::new(Mutex::new(InFlightUploadPool::default())),
        }
    }

    /// Construct directly from a [`StoreBackend`], [`VcsConfig`], and [`ReapiServerConfig`].
    #[must_use]
    pub fn from_backend(
        store: Arc<dyn StoreBackend>,
        vcs_cfg: VcsConfig,
        server_cfg: ReapiServerConfig,
    ) -> Self {
        Self::new(Arc::new(ReapiDigestStore::new(store, vcs_cfg)), server_cfg)
    }

    /// Access the underlying [`ReapiDigestStore`].
    #[must_use]
    pub fn digest_store(&self) -> &Arc<ReapiDigestStore> {
        &self.digest_store
    }

    /// Access server configuration.
    #[must_use]
    pub fn server_config(&self) -> &ReapiServerConfig {
        &self.config
    }

    /// Build a configured `tonic` router serving all four REAPI v2 / ByteStream services.
    pub fn into_router(&self) -> tonic::transport::server::Router {
        let cap = self.config.max_grpc_message_bytes;
        Server::builder()
            .add_service(
                CapabilitiesServer::new(self.clone())
                    .max_decoding_message_size(cap)
                    .max_encoding_message_size(cap),
            )
            .add_service(
                ContentAddressableStorageServer::new(self.clone())
                    .max_decoding_message_size(cap)
                    .max_encoding_message_size(cap),
            )
            .add_service(
                ActionCacheServer::new(self.clone())
                    .max_decoding_message_size(cap)
                    .max_encoding_message_size(cap),
            )
            .add_service(
                ByteStreamServer::new(self.clone())
                    .max_decoding_message_size(cap)
                    .max_encoding_message_size(cap),
            )
    }

    /// Serve REAPI v2 gRPC on `addr` until shutdown or error.
    pub async fn serve(self, addr: SocketAddr) -> Result<(), tonic::transport::Error> {
        self.into_router().serve(addr).await
    }

    fn repo_for(&self, instance_name: &str) -> Result<String, Status> {
        resolve_repo_name(instance_name, &self.config.default_repo).map_err(Status::from)
    }

    fn authenticate_token(&self, meta: &MetadataMap) -> Result<SessionContext, Status> {
        let token = extract_bearer_token(meta).map_err(Status::from)?;
        self.digest_store
            .authenticate_token(token.as_deref())
            .map_err(Status::from)
    }

    fn authorize_read(
        &self,
        meta: &MetadataMap,
        instance_name: &str,
    ) -> Result<(SessionContext, String), Status> {
        let session = self.authenticate_token(meta)?;
        let repo = self.repo_for(instance_name)?;
        self.digest_store
            .authorize_repo_read(&repo, &session)
            .map_err(Status::from)?;
        Ok((session, repo))
    }

    fn authorize_write(
        &self,
        meta: &MetadataMap,
        instance_name: &str,
    ) -> Result<(SessionContext, String), Status> {
        let session = self.authenticate_token(meta)?;
        let repo = self.repo_for(instance_name)?;
        self.digest_store
            .authorize_repo_write(&repo, &session)
            .map_err(Status::from)?;
        Ok((session, repo))
    }

    fn upload_ttl(&self) -> Duration {
        Duration::from_secs(self.config.upload_ttl_secs)
    }
}

fn check_digest_function(df: i32) -> Result<(), Status> {
    if df == digest_function::Value::Unknown as i32 || df == digest_function::Value::Sha256 as i32 {
        Ok(())
    } else {
        Err(Status::invalid_argument(format!(
            "unsupported digest_function {df}; wot-reapi requires SHA256 (mapped via reapi_digest_map to BLAKE3)"
        )))
    }
}

fn check_compressor(comp: i32) -> Result<(), ReapiError> {
    if comp == compressor::Value::Identity as i32 {
        Ok(())
    } else {
        Err(ReapiError::Unimplemented(format!(
            "unsupported compressor {comp}; only IDENTITY (0) is advertised"
        )))
    }
}

// ── `Capabilities` gRPC Implementation ───────────────────────────────────────

#[tonic::async_trait]
impl Capabilities for WotReapiService {
    async fn get_capabilities(
        &self,
        request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<ServerCapabilities>, Status> {
        let req = request.into_inner();
        let _repo = self.repo_for(&req.instance_name)?;
        let sha256 = digest_function::Value::Sha256 as i32;
        let identity = compressor::Value::Identity as i32;

        let caps = ServerCapabilities {
            cache_capabilities: Some(CacheCapabilities {
                digest_functions: vec![sha256],
                action_cache_update_capabilities: Some(ActionCacheUpdateCapabilities {
                    update_enabled: true,
                }),
                max_batch_total_size_bytes: i64::try_from(self.config.max_batch_total_size_bytes)
                    .unwrap_or(i64::MAX),
                symlink_absolute_path_strategy: symlink_absolute_path_strategy::Value::Disallowed
                    as i32,
                supported_compressors: vec![identity],
                supported_batch_update_compressors: vec![identity],
            }),
            execution_capabilities: Some(ExecutionCapabilities {
                digest_function: sha256,
                exec_enabled: false,
                supported_node_properties: SUPPORTED_NODE_PROPERTIES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                digest_functions: vec![sha256],
            }),
            deprecated_api_version: None,
            low_api_version: Some(SemVer {
                major: 2,
                minor: 0,
                patch: 0,
                prerelease: String::new(),
            }),
            high_api_version: Some(SemVer {
                major: 2,
                minor: 4,
                patch: 0,
                prerelease: String::new(),
            }),
        };
        Ok(Response::new(caps))
    }
}

// ── `ContentAddressableStorage` gRPC Implementation ──────────────────────────

#[tonic::async_trait]
impl ContentAddressableStorage for WotReapiService {
    type GetTreeStream = ReceiverStream<Result<GetTreeResponse, Status>>;

    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        let (meta, _, req) = request.into_parts();
        let (_session, repo) = self.authorize_read(&meta, &req.instance_name)?;
        check_digest_function(req.digest_function)?;

        let mut missing = Vec::new();
        for d in req.blob_digests {
            if !self
                .digest_store
                .has_blob(&repo, &d)
                .map_err(Status::from)?
            {
                missing.push(d);
            }
        }
        Ok(Response::new(FindMissingBlobsResponse {
            missing_blob_digests: missing,
        }))
    }

    async fn batch_update_blobs(
        &self,
        request: Request<BatchUpdateBlobsRequest>,
    ) -> Result<Response<BatchUpdateBlobsResponse>, Status> {
        let (meta, _, req) = request.into_parts();
        let (_session, repo) = self.authorize_write(&meta, &req.instance_name)?;
        check_digest_function(req.digest_function)?;

        let total_bytes: usize = req
            .requests
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.data.len()));
        if total_bytes > self.config.max_batch_total_size_bytes {
            return Err(Status::invalid_argument(format!(
                "BatchUpdateBlobs payload size {total_bytes} exceeds max_batch_total_size_bytes ({})",
                self.config.max_batch_total_size_bytes
            )));
        }

        let mut responses = Vec::with_capacity(req.requests.len());
        for item in req.requests {
            let Some(digest) = item.digest else {
                responses.push(proto::batch_update_blobs_response::Response {
                    digest: None,
                    status: Some(RpcStatus {
                        code: Code::InvalidArgument as i32,
                        message: "missing blob digest".to_owned(),
                    }),
                });
                continue;
            };
            let res = check_compressor(item.compressor)
                .and_then(|()| self.digest_store.put_blob_verified(&repo, &digest, &item.data));
            let rpc_status = match res {
                Ok(_) => RpcStatus {
                    code: Code::Ok as i32,
                    message: String::new(),
                },
                Err(e) => e.into_rpc_status(),
            };
            responses.push(proto::batch_update_blobs_response::Response {
                digest: Some(digest),
                status: Some(rpc_status),
            });
        }

        Ok(Response::new(BatchUpdateBlobsResponse { responses }))
    }

    async fn batch_read_blobs(
        &self,
        request: Request<BatchReadBlobsRequest>,
    ) -> Result<Response<BatchReadBlobsResponse>, Status> {
        let (meta, _, req) = request.into_parts();
        let (_session, repo) = self.authorize_read(&meta, &req.instance_name)?;
        check_digest_function(req.digest_function)?;

        let mut requested_total = 0u64;
        for d in &req.digests {
            if d.size_bytes > 0 {
                requested_total = requested_total.saturating_add(d.size_bytes as u64);
            }
        }
        if requested_total > self.config.max_batch_total_size_bytes as u64 {
            return Err(Status::invalid_argument(format!(
                "BatchReadBlobs total requested bytes {requested_total} exceeds max_batch_total_size_bytes ({})",
                self.config.max_batch_total_size_bytes
            )));
        }

        let mut responses = Vec::with_capacity(req.digests.len());
        for digest in req.digests {
            match self.digest_store.get_blob_verified(&repo, &digest) {
                Ok(Some(data)) => {
                    responses.push(proto::batch_read_blobs_response::Response {
                        digest: Some(digest),
                        data,
                        status: Some(RpcStatus {
                            code: Code::Ok as i32,
                            message: String::new(),
                        }),
                        compressor: compressor::Value::Identity as i32,
                    });
                }
                Ok(None) => {
                    responses.push(proto::batch_read_blobs_response::Response {
                        digest: Some(digest.clone()),
                        data: Vec::new(),
                        status: Some(RpcStatus {
                            code: Code::NotFound as i32,
                            message: format!(
                                "blob {}/{} not found",
                                digest.hash, digest.size_bytes
                            ),
                        }),
                        compressor: compressor::Value::Identity as i32,
                    });
                }
                Err(e) => {
                    responses.push(proto::batch_read_blobs_response::Response {
                        digest: Some(digest),
                        data: Vec::new(),
                        status: Some(e.into_rpc_status()),
                        compressor: compressor::Value::Identity as i32,
                    });
                }
            }
        }

        Ok(Response::new(BatchReadBlobsResponse { responses }))
    }

    async fn get_tree(
        &self,
        request: Request<GetTreeRequest>,
    ) -> Result<Response<Self::GetTreeStream>, Status> {
        let (meta, _, req) = request.into_parts();
        let (_session, repo) = self.authorize_read(&meta, &req.instance_name)?;
        check_digest_function(req.digest_function)?;
        let root_digest = req
            .root_digest
            .ok_or_else(|| Status::invalid_argument("GetTree missing root_digest"))?;
        let page_size_usize = usize::try_from(req.page_size)
            .map_err(|_| Status::invalid_argument("negative page_size"))?;

        let start_idx: usize = if req.page_token.is_empty() {
            0
        } else {
            req.page_token
                .parse::<usize>()
                .map_err(|_| Status::invalid_argument("invalid GetTree page_token"))?
        };

        let all_dirs = self
            .digest_store
            .collect_directory_closure(&repo, &root_digest)
            .map_err(Status::from)?;

        let slice = if start_idx >= all_dirs.len() {
            &[][..]
        } else {
            &all_dirs[start_idx..]
        };

        let (page_dirs, next_token) = if page_size_usize > 0 && page_size_usize < slice.len() {
            (
                slice[..page_size_usize].to_vec(),
                (start_idx + page_size_usize).to_string(),
            )
        } else {
            (slice.to_vec(), String::new())
        };

        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            // Stream directories in chunks of up to 64 per message (or one response if <= 64).
            if page_dirs.is_empty() {
                let _ = tx
                    .send(Ok(GetTreeResponse {
                        directories: Vec::new(),
                        next_page_token: String::new(),
                    }))
                    .await;
                return;
            }
            let chunk_len = 64usize;
            let total_chunks = page_dirs.len().div_ceil(chunk_len);
            for (i, part) in page_dirs.chunks(chunk_len).enumerate() {
                let tok = if i + 1 == total_chunks {
                    next_token.clone()
                } else {
                    String::new()
                };
                if tx
                    .send(Ok(GetTreeResponse {
                        directories: part.to_vec(),
                        next_page_token: tok,
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

// ── `ActionCache` gRPC Implementation ────────────────────────────────────────

#[tonic::async_trait]
impl ActionCache for WotReapiService {
    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<ActionResult>, Status> {
        let token = extract_bearer_token(request.metadata()).map_err(Status::from)?;
        let req = request.into_inner();
        check_digest_function(req.digest_function)?;
        let repo = self.repo_for(&req.instance_name)?;

        match self
            .digest_store
            .get_action_result(&repo, token.as_deref(), &req)
            .map_err(Status::from)?
        {
            Some(ar) => Ok(Response::new(ar)),
            None => Err(Status::not_found("action result not present in cache")),
        }
    }

    async fn update_action_result(
        &self,
        request: Request<UpdateActionResultRequest>,
    ) -> Result<Response<ActionResult>, Status> {
        let token = extract_bearer_token(request.metadata()).map_err(Status::from)?;
        let provenance =
            ActionResultProvenance::from_metadata(request.metadata()).map_err(Status::from)?;
        let req = request.into_inner();
        check_digest_function(req.digest_function)?;
        let repo = self.repo_for(&req.instance_name)?;

        let action_digest = req
            .action_digest
            .ok_or_else(|| Status::invalid_argument("missing action_digest"))?;
        let action_result = req
            .action_result
            .ok_or_else(|| Status::invalid_argument("missing action_result"))?;

        let (normalized, _result_id) = self
            .digest_store
            .update_action_result(
                &repo,
                token.as_deref(),
                &action_digest,
                &action_result,
                provenance.as_ref(),
            )
            .map_err(Status::from)?;
        Ok(Response::new(normalized))
    }
}

// ── `google.bytestream.ByteStream` gRPC Implementation ───────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReadResource {
    pub instance_name: String,
    pub digest: proto::Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWriteResource {
    pub instance_name: String,
    pub upload_id: String,
    pub digest: proto::Digest,
}

/// Parse a REAPI v2 `ByteStream::Read` `resource_name`:
/// - `[<instance_name>/]blobs/<hash>/<size_bytes>`
/// - `[<instance_name>/]compressed-blobs/identity/<hash>/<size_bytes>`
pub fn parse_read_resource_name(resource_name: &str) -> Result<ParsedReadResource, ReapiError> {
    let trimmed = resource_name.trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    if let Some(pos) = parts.iter().rposition(|s| *s == "compressed-blobs") {
        if pos + 4 != parts.len() {
            return Err(ReapiError::InvalidArgument(format!(
                "invalid compressed-blobs resource_name `{resource_name}`"
            )));
        }
        let compressor = parts[pos + 1];
        if !compressor.eq_ignore_ascii_case("identity") {
            return Err(ReapiError::Unimplemented(format!(
                "unsupported ByteStream compressor `{compressor}`"
            )));
        }
        let instance_name = parts[..pos].join("/");
        let digest = parse_hash_size_segments(parts[pos + 2], parts[pos + 3])?;
        return Ok(ParsedReadResource {
            instance_name,
            digest,
        });
    }

    let Some(pos) = parts.iter().rposition(|s| *s == "blobs") else {
        return Err(ReapiError::InvalidArgument(format!(
            "ByteStream Read resource_name `{resource_name}` missing `blobs/<hash>/<size>`"
        )));
    };
    if pos + 3 != parts.len() {
        return Err(ReapiError::InvalidArgument(format!(
            "invalid ByteStream Read resource_name `{resource_name}`"
        )));
    }
    let instance_name = parts[..pos].join("/");
    let digest = parse_hash_size_segments(parts[pos + 1], parts[pos + 2])?;
    Ok(ParsedReadResource {
        instance_name,
        digest,
    })
}

/// Parse a REAPI v2 `ByteStream::Write` / `QueryWriteStatus` `resource_name`:
/// - `[<instance_name>/]uploads/<uuid>/blobs/<hash>/<size_bytes>[/<optional_metadata>...]`
/// - `[<instance_name>/]uploads/<uuid>/compressed-blobs/identity/<hash>/<size_bytes>[/<meta>...]`
pub fn parse_write_resource_name(resource_name: &str) -> Result<ParsedWriteResource, ReapiError> {
    let trimmed = resource_name.trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    // Locate the rightmost `uploads/<uuid>/blobs/<hash>/<size>` or
    // `uploads/<uuid>/compressed-blobs/<comp>/<hash>/<size>`.
    let mut search_end = parts.len();
    while let Some(idx) = parts[..search_end].iter().rposition(|s| *s == "uploads") {
        search_end = idx;
        if idx + 2 >= parts.len() {
            continue;
        }
        let upload_id = parts[idx + 1];
        let kind = parts[idx + 2];
        if kind == "blobs" && idx + 4 < parts.len() {
            if upload_id.is_empty() {
                return Err(ReapiError::InvalidArgument(
                    "empty upload UUID in ByteStream Write resource_name".into(),
                ));
            }
            let instance_name = parts[..idx].join("/");
            let digest = parse_hash_size_segments(parts[idx + 3], parts[idx + 4])?;
            return Ok(ParsedWriteResource {
                instance_name,
                upload_id: upload_id.to_owned(),
                digest,
            });
        }
        if kind == "compressed-blobs" && idx + 5 < parts.len() {
            if upload_id.is_empty() {
                return Err(ReapiError::InvalidArgument(
                    "empty upload UUID in ByteStream Write resource_name".into(),
                ));
            }
            let comp = parts[idx + 3];
            if !comp.eq_ignore_ascii_case("identity") {
                return Err(ReapiError::Unimplemented(format!(
                    "unsupported ByteStream compressor `{comp}`"
                )));
            }
            let instance_name = parts[..idx].join("/");
            let digest = parse_hash_size_segments(parts[idx + 4], parts[idx + 5])?;
            return Ok(ParsedWriteResource {
                instance_name,
                upload_id: upload_id.to_owned(),
                digest,
            });
        }
    }

    Err(ReapiError::InvalidArgument(format!(
        "invalid ByteStream Write resource_name `{resource_name}`"
    )))
}

fn parse_hash_size_segments(hash_seg: &str, size_seg: &str) -> Result<proto::Digest, ReapiError> {
    let size_bytes = size_seg.parse::<i64>().map_err(|e| {
        ReapiError::InvalidDigest(format!("invalid size segment `{size_seg}`: {e}"))
    })?;
    let d = proto::Digest {
        hash: hash_seg.to_ascii_lowercase(),
        size_bytes,
    };
    let _ = parse_reapi_digest(&d)?;
    Ok(d)
}

#[tonic::async_trait]
impl ByteStream for WotReapiService {
    type ReadStream = ReceiverStream<Result<ReadResponse, Status>>;

    async fn read(
        &self,
        request: Request<ReadRequest>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        let (meta, _, req) = request.into_parts();
        let session = self.authenticate_token(&meta)?;
        let parsed = parse_read_resource_name(&req.resource_name).map_err(Status::from)?;
        let repo = self.repo_for(&parsed.instance_name)?;
        self.digest_store
            .authorize_repo_read(&repo, &session)
            .map_err(Status::from)?;

        if req.read_limit < 0 {
            return Err(Status::invalid_argument(format!(
                "negative read_limit {}",
                req.read_limit
            )));
        }
        let offset_u64 = u64::try_from(req.read_offset).map_err(|_| {
            Status::out_of_range(format!("negative read_offset {}", req.read_offset))
        })?;

        let Some(blob) = self
            .digest_store
            .get_blob_verified(&repo, &parsed.digest)
            .map_err(Status::from)?
        else {
            return Err(Status::not_found(format!(
                "blob {}/{} not found in CAS",
                parsed.digest.hash, parsed.digest.size_bytes
            )));
        };

        let blob_len_u64 = u64::try_from(blob.len())
            .map_err(|_| Status::resource_exhausted("blob size exceeds u64"))?;
        if offset_u64 > blob_len_u64 {
            return Err(Status::out_of_range(format!(
                "read_offset {offset_u64} exceeds blob size {blob_len_u64}"
            )));
        }
        let offset = usize::try_from(offset_u64)
            .map_err(|_| Status::out_of_range("read_offset exceeds address space"))?;

        let end = if req.read_limit == 0 {
            blob.len()
        } else {
            let lim = usize::try_from(req.read_limit).unwrap_or(usize::MAX);
            offset.saturating_add(lim).min(blob.len())
        };

        let slice = blob[offset..end].to_vec();
        let chunk_size = self.config.read_chunk_bytes.max(1);
        let (tx, rx) = mpsc::channel(8);

        tokio::spawn(async move {
            if slice.is_empty() {
                let _ = tx.send(Ok(ReadResponse { data: Vec::new() })).await;
                return;
            }
            for chunk in slice.chunks(chunk_size) {
                if tx
                    .send(Ok(ReadResponse {
                        data: chunk.to_vec(),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn write(
        &self,
        request: Request<Streaming<WriteRequest>>,
    ) -> Result<Response<WriteResponse>, Status> {
        let (meta, _, mut stream) = request.into_parts();
        let session = self.authenticate_token(&meta)?;
        let ttl = self.upload_ttl();
        let mut established: Option<(String, UploadKey, proto::Digest)> = None;
        let mut finished = false;
        let mut last_committed: i64 = 0;

        while let Some(msg) = stream.message().await? {
            if finished {
                return Err(Status::invalid_argument(
                    "received additional WriteRequest after finish_write = true",
                ));
            }

            let (_, ukey, digest) = match &established {
                None => {
                    if msg.resource_name.is_empty() {
                        return Err(Status::invalid_argument(
                            "first ByteStream WriteRequest must carry resource_name",
                        ));
                    }
                    let parsed =
                        parse_write_resource_name(&msg.resource_name).map_err(Status::from)?;
                    let repo = self.repo_for(&parsed.instance_name)?;
                    self.digest_store
                        .authorize_repo_write(&repo, &session)
                        .map_err(Status::from)?;
                    let key = UploadKey {
                        user_id: session.user_id.clone(),
                        repo,
                        upload_id: parsed.upload_id,
                        hash_lower: parsed.digest.hash.clone(),
                        size_bytes: parsed.digest.size_bytes,
                    };
                    established = Some((msg.resource_name.clone(), key, parsed.digest));
                    established.as_ref().expect("just inserted")
                }
                Some((first_res, _, _)) => {
                    if !msg.resource_name.is_empty() && &msg.resource_name != first_res {
                        return Err(Status::invalid_argument(format!(
                            "WriteRequest resource_name changed mid-stream (`{}` != `{first_res}`)",
                            msg.resource_name
                        )));
                    }
                    established.as_ref().expect("established")
                }
            };

            if msg.write_offset < 0 {
                return Err(Status::invalid_argument(format!(
                    "negative write_offset {}",
                    msg.write_offset
                )));
            }

            // REAPI v2 idempotency: if non-empty blob already exists in CAS, short-circuit and
            // report full committed_size. (0-byte writes still track in-flight state until
            // `finish_write = true` so `QueryWriteStatus` reflects active vs complete accurately.)
            if digest.size_bytes > 0
                && self
                    .digest_store
                    .has_blob(&ukey.repo, digest)
                    .map_err(Status::from)?
            {
                let _ = self
                    .in_flight_uploads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(ukey);
                return Ok(Response::new(WriteResponse {
                    committed_size: digest.size_bytes,
                }));
            }

            last_committed = self
                .in_flight_uploads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .append_chunk(
                    ukey.clone(),
                    msg.write_offset,
                    digest.size_bytes,
                    &msg.data,
                    self.config.max_in_flight_upload_bytes,
                    self.config.max_in_flight_uploads,
                    ttl,
                )?;

            if msg.finish_write {
                finished = true;
            }
        }

        let Some((_, ukey, digest)) = established else {
            return Err(Status::invalid_argument("empty ByteStream Write stream"));
        };

        if finished {
            let data = self
                .in_flight_uploads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&ukey)
                .unwrap_or_default();
            self.digest_store
                .put_blob_verified(&ukey.repo, &digest, &data)
                .map_err(Status::from)?;
            Ok(Response::new(WriteResponse {
                committed_size: digest.size_bytes,
            }))
        } else {
            let committed = self
                .in_flight_uploads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_committed_len(&ukey, ttl)?
                .unwrap_or(last_committed);
            Ok(Response::new(WriteResponse {
                committed_size: committed,
            }))
        }
    }

    async fn query_write_status(
        &self,
        request: Request<QueryWriteStatusRequest>,
    ) -> Result<Response<QueryWriteStatusResponse>, Status> {
        let (meta, _, req) = request.into_parts();
        let session = self.authenticate_token(&meta)?;
        let parsed = parse_write_resource_name(&req.resource_name).map_err(Status::from)?;
        let repo = self.repo_for(&parsed.instance_name)?;
        self.digest_store
            .authorize_repo_write(&repo, &session)
            .map_err(Status::from)?;

        let ukey = UploadKey {
            user_id: session.user_id,
            repo: repo.clone(),
            upload_id: parsed.upload_id,
            hash_lower: parsed.digest.hash.clone(),
            size_bytes: parsed.digest.size_bytes,
        };
        if let Some(committed_size) = self
            .in_flight_uploads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_committed_len(&ukey, self.upload_ttl())?
        {
            return Ok(Response::new(QueryWriteStatusResponse {
                committed_size,
                complete: false,
            }));
        }

        if self
            .digest_store
            .has_blob(&repo, &parsed.digest)
            .map_err(Status::from)?
        {
            return Ok(Response::new(QueryWriteStatusResponse {
                committed_size: parsed.digest.size_bytes,
                complete: true,
            }));
        }

        Err(Status::not_found("upload resource not found"))
    }
}

// ── Ephemeral Loopback Test Server Helper ────────────────────────────────────

/// Running loopback `wot-reapi` gRPC server bound to an ephemeral `127.0.0.1:<port>` listener.
pub struct TestReapiServer {
    pub addr: SocketAddr,
    pub endpoint: String,
    pub service: WotReapiService,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<Result<(), tonic::transport::Error>>>,
}

impl TestReapiServer {
    /// Open a `tonic::transport::Channel` to this loopback server.
    pub async fn connect_channel(&self) -> Result<Channel, tonic::transport::Error> {
        Channel::from_shared(self.endpoint.clone())
            .expect("valid loopback URI")
            .connect()
            .await
    }

    /// Connect a `CapabilitiesClient`.
    pub async fn capabilities_client(
        &self,
    ) -> Result<CapabilitiesClient<Channel>, tonic::transport::Error> {
        Ok(CapabilitiesClient::new(self.connect_channel().await?))
    }

    /// Connect a `ContentAddressableStorageClient`.
    pub async fn cas_client(
        &self,
    ) -> Result<ContentAddressableStorageClient<Channel>, tonic::transport::Error> {
        let cap = self.service.server_config().max_grpc_message_bytes;
        Ok(ContentAddressableStorageClient::new(self.connect_channel().await?)
            .max_decoding_message_size(cap)
            .max_encoding_message_size(cap))
    }

    /// Connect an `ActionCacheClient`.
    pub async fn action_cache_client(
        &self,
    ) -> Result<ActionCacheClient<Channel>, tonic::transport::Error> {
        let cap = self.service.server_config().max_grpc_message_bytes;
        Ok(ActionCacheClient::new(self.connect_channel().await?)
            .max_decoding_message_size(cap)
            .max_encoding_message_size(cap))
    }

    /// Connect a `ByteStreamClient`.
    pub async fn bytestream_client(
        &self,
    ) -> Result<ByteStreamClient<Channel>, tonic::transport::Error> {
        let cap = self.service.server_config().max_grpc_message_bytes;
        Ok(ByteStreamClient::new(self.connect_channel().await?)
            .max_decoding_message_size(cap)
            .max_encoding_message_size(cap))
    }

    /// Gracefully shut down the loopback server and await its task.
    pub async fn shutdown(mut self) -> Result<(), tonic::transport::Error> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take()
            && let Ok(res) = handle.await
        {
            return res;
        }
        Ok(())
    }
}

impl Drop for TestReapiServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Bind an ephemeral `127.0.0.1:0` TCP port and spawn a full `tonic` REAPI v2 + `ByteStream`
/// gRPC server for loopback Bazel / Buck2 conformance tests.
pub async fn spawn_test_reapi_server(
    store: Arc<dyn StoreBackend>,
    vcs_cfg: VcsConfig,
    server_cfg: ReapiServerConfig,
) -> std::io::Result<TestReapiServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let endpoint = format!("http://{addr}");
    let service = WotReapiService::from_backend(store, vcs_cfg, server_cfg);
    let router = service.into_router();
    let incoming = TcpListenerStream::new(listener);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let join_handle = tokio::spawn(async move {
        router
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    Ok(TestReapiServer {
        addr,
        endpoint,
        service,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest_map::EMPTY_SHA256_HEX;

    #[test]
    fn resource_name_parsers_accept_bazel_and_buck2_layouts() {
        let h = EMPTY_SHA256_HEX;

        let r1 = parse_read_resource_name(&format!("blobs/{h}/0")).unwrap();
        assert_eq!(r1.instance_name, "");
        assert_eq!(r1.digest.hash, h);
        assert_eq!(r1.digest.size_bytes, 0);

        let r2 = parse_read_resource_name(&format!("team/repo/blobs/{h}/0")).unwrap();
        assert_eq!(r2.instance_name, "team/repo");

        let r3 =
            parse_read_resource_name(&format!("team/compressed-blobs/identity/{h}/0")).unwrap();
        assert_eq!(r3.instance_name, "team");

        assert!(parse_read_resource_name(&format!("compressed-blobs/zstd/{h}/0")).is_err());

        let w1 = parse_write_resource_name(&format!("uploads/uuid-1/blobs/{h}/0")).unwrap();
        assert_eq!(w1.instance_name, "");
        assert_eq!(w1.upload_id, "uuid-1");

        let w2 = parse_write_resource_name(&format!(
            "org/repo/uploads/uuid-2/blobs/{h}/0/extra/metadata"
        ))
        .unwrap();
        assert_eq!(w2.instance_name, "org/repo");
        assert_eq!(w2.upload_id, "uuid-2");

        // `rposition` resolves rightmost `uploads/<uuid>/blobs` even when `uploads` appears earlier.
        let w3 = parse_write_resource_name(&format!(
            "uploads/prefix/blobs/uploads/uuid-3/blobs/{h}/0"
        ))
        .unwrap();
        assert_eq!(w3.instance_name, "uploads/prefix/blobs");
        assert_eq!(w3.upload_id, "uuid-3");

        let w4 = parse_write_resource_name(&format!(
            "repo-alpha/uploads/uuid-4/compressed-blobs/identity/{h}/0/trailing/uploads"
        ))
        .unwrap();
        assert_eq!(w4.instance_name, "repo-alpha");
        assert_eq!(w4.upload_id, "uuid-4");

        assert!(parse_write_resource_name("uploads//blobs/abc/1").is_err());
        assert!(parse_read_resource_name("blobs/not-a-sha256/5").is_err());

        // Repo ID resolution enforces `wot_model::validate_repo_id`.
        assert_eq!(resolve_repo_name("", "default").unwrap(), "default");
        assert_eq!(resolve_repo_name("team_1.dev", "default").unwrap(), "team_1.dev");
        assert!(resolve_repo_name("team/repo", "default").is_err());
        assert!(resolve_repo_name("..", "default").is_err());
        assert!(resolve_repo_name("/", "default").is_err());
    }
}
