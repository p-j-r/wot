//! Project Wot foundational wire protocol, framing, Bao streaming, digests, errors, and SSHSIG.

pub mod bao;
pub mod digest;
pub mod errors;
pub mod frame;
pub mod ops;
pub mod schema;
pub mod sshsig;
pub mod tls;

pub use bao::{
    BAO_BLOCK_SIZE, BAO_CHUNK_GROUP_BYTES, BAO_CHUNK_LOG, BAO_STREAM_THRESHOLD_BYTES,
    BaoChunkFlag, BaoChunkPacket, BaoError, BaoStreamVerifier, needs_bao_outboard,
};
pub use digest::{DigestError, ObjectId, Sha256Id};
pub use errors::{ExitCode, ParseWireErrorCodeError, WireError, WireErrorCode};
pub use frame::{
    ERLANG_ETF_VERSION, Frame, FrameError, FrameLimits, MAX_CONTROL_FRAME, MAX_STREAM_CHUNK,
    read_frame, try_decode_frame,
};
pub use ops::{
    AUTH_CHALLENGE_DOMAIN, AtSelector, BatchReadItem, CommitEdit, ConflictChoice, FlakyClearResp,
    MachineCapability, OpsError, RefCommitUpdate, SessionDelegateResp, SetPushPolicyResp,
    WIRE_PROTOCOL_VERSION, WebLoginMintResp, WebLoginRedeemResp, WireOp, WireReply, WireRequest,
    WireVerdict, WsCmdAction,
};
pub use schema::{
    API_SCHEMA_VERSION, ApiSchemaIr, EdgeErrorSpec, MAX_BATCH_COST, MAX_BATCH_ITEMS, RpcChannel,
    RpcOpSpec, RpcParamKind, RpcParamSpec, SseEventSpec, WireErrorMapping, build_api_schema_ir,
    find_op_spec, generate_json_schema, generate_typescript_sdk, map_wire_error,
    validate_batch_plan, validate_field_mask,
};
pub use sshsig::{
    LOGIN_NAMESPACE, SK_FLAG_USER_PRESENCE, SK_FLAG_USER_VERIFICATION, SshKeyKind, SshSigError,
    SshSigResult, verify_login_sshsig, verify_sshsig,
};
