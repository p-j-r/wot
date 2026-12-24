//! Level 3 Remote Execution API v2 (`wot_reapi`, Plan v7 §§10, 18.1, 20.1, 22.2 item 10, 23 G8).
//!
//! Serves Bazel and Buck2 REAPI v2 (`Capabilities`, `ContentAddressableStorage`, `ActionCache`)
//! and Google `ByteStream` (`Read`, `Write`, `QueryWriteStatus`) over `tonic` gRPC, backed by
//! Wot's BLAKE3 content-addressed `StoreBackend` and `KvPartition::ReapiDigestMap`.

pub mod proto {
    tonic::include_proto!("build.bazel.remote.execution.v2");

    pub mod bytestream {
        tonic::include_proto!("google.bytestream");
    }
}

pub mod digest_map;
pub mod server;

pub use digest_map::{
    ActionCacheStats, ActionResultProvenance, EMPTY_SHA256_BYTES, EMPTY_SHA256_HEX, ImportedAction,
    META_ACTION_RESULT_SIG, META_DURATION_MS, META_EXECUTOR_PUBKEY, META_PRODUCED_NS,
    ReapiDigestStore, ReapiError, SUPPORTED_NODE_PROPERTIES, build_reapi_digest_key,
    ed25519_pubkey_from_seed, ed25519_sign_with_seed, ed25519_verify_strict,
    extract_bearer_token, parse_reapi_digest, resolve_repo_name, sha256_digest,
    sign_action_result_core, validate_repo_id,
};
pub use server::{
    DEFAULT_MAX_BATCH_TOTAL_BYTES, DEFAULT_MAX_GRPC_MESSAGE_BYTES,
    DEFAULT_MAX_IN_FLIGHT_UPLOAD_BYTES, DEFAULT_MAX_IN_FLIGHT_UPLOADS, DEFAULT_READ_CHUNK_BYTES,
    DEFAULT_UPLOAD_TTL_SECS, ParsedReadResource, ParsedWriteResource, ReapiServerConfig,
    TestReapiServer, WotReapiService, parse_read_resource_name, parse_write_resource_name,
    spawn_test_reapi_server,
};
