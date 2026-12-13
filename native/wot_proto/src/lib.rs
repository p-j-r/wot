//! Project Wot foundational wire protocol, framing, Bao streaming, digests, errors, and SSHSIG.

pub mod bao;
pub mod digest;
pub mod errors;
pub mod frame;
pub mod ops;
pub mod sshsig;

pub use bao::{
    BAO_BLOCK_SIZE, BAO_CHUNK_GROUP_BYTES, BAO_CHUNK_LOG, BAO_STREAM_THRESHOLD_BYTES,
    BaoChunkFlag, BaoChunkPacket, BaoError, BaoStreamVerifier,
};
pub use digest::{DigestError, ObjectId, Sha256Id};
pub use errors::{ExitCode, ParseWireErrorCodeError, WireError, WireErrorCode};
pub use frame::{
    ERLANG_ETF_VERSION, Frame, FrameError, FrameLimits, MAX_CONTROL_FRAME, MAX_STREAM_CHUNK,
    read_frame, try_decode_frame,
};
pub use ops::{
    AUTH_CHALLENGE_DOMAIN, AtSelector, CommitEdit, ConflictChoice, MachineCapability, OpsError,
    RefCommitUpdate, WIRE_PROTOCOL_VERSION, WireOp, WireReply, WireRequest, WireVerdict,
    WsCmdAction,
};
pub use sshsig::{
    LOGIN_NAMESPACE, SK_FLAG_USER_PRESENCE, SK_FLAG_USER_VERIFICATION, SshKeyKind, SshSigError,
    SshSigResult, verify_login_sshsig, verify_sshsig,
};
