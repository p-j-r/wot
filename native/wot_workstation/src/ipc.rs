//! Cross-platform local IPC (`ws_daemon.sock`, `scm.sock` on Unix; per-user named pipes
//! `\\.\pipe\wot-<user>` on Windows) verified by peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`
//! on Unix, owner SID on Windows) PLUS a `0600` local random cookie (§5.1, §8.2, §15, §21.2).

use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(not(windows))]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use wot_proto::{
    BaoChunkPacket, BaoStreamVerifier, Frame, FrameError, FrameLimits, ObjectId, WireError,
    WireErrorCode, WireOp, WireReply, WireRequest, try_decode_frame,
};

use crate::{BoxFuture, Result, WorkstationError};

/// Maximum Unix `sun_path` length we target before hashing into a short runtime socket path
/// (comfortably below macOS 104-byte and Linux 108-byte kernel `sockaddr_un.sun_path` limits).
#[cfg(not(windows))]
const MAX_SAFE_UNIX_SOCK_BYTES: usize = 96;

/// Tracks active local IPC requests and monotonic idle time for `wot _daemon` idle reaping.
#[derive(Debug)]
pub struct ActivityTracker {
    last_activity_ms: AtomicU64,
    in_flight: AtomicUsize,
}

static ACTIVITY_MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

fn monotonic_ms() -> u64 {
    let elapsed = ACTIVITY_MONO_EPOCH.get_or_init(Instant::now).elapsed();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

impl Default for ActivityTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityTracker {
    /// Create a new tracker initialized to the current monotonic timestamp.
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            in_flight: AtomicUsize::new(0),
        }
    }

    /// Record activity at the current instant.
    pub fn touch(&self) {
        self.last_activity_ms.store(monotonic_ms(), Ordering::Release);
    }

    /// Begin an in-flight request, keeping `in_flight() > 0` until the guard is dropped.
    #[must_use]
    pub fn begin_request(self: &Arc<Self>) -> ActivityGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.touch();
        ActivityGuard {
            tracker: Arc::clone(self),
        }
    }

    /// Number of currently active in-flight IPC requests.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Elapsed monotonic duration since the most recent activity.
    #[must_use]
    pub fn idle_duration(&self) -> Duration {
        let now = monotonic_ms();
        let last = self.last_activity_ms.load(Ordering::Acquire);
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// RAII guard returned by [`ActivityTracker::begin_request`].
#[derive(Debug)]
pub struct ActivityGuard {
    tracker: Arc<ActivityTracker>,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        self.tracker.touch();
        self.tracker.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Endpoint for local workstation daemon or `scm-server` IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcEndpoint {
    /// Unix domain socket path (`ws_daemon.sock` or `scm.sock`, or short runtime fallback).
    UnixSocket(PathBuf),
    /// Windows per-user named pipe (`\\.\pipe\wot-<user>` or `\\.\pipe\wot-scm-<user>`).
    WindowsNamedPipe(String),
}

impl IpcEndpoint {
    /// Default daemon endpoint (`ws_daemon.sock` or short runtime socket on Unix,
    /// `\\.\pipe\wot-<user>` on Windows).
    #[must_use]
    pub fn for_daemon(state_dir: &Path, user: &str) -> Self {
        #[cfg(windows)]
        {
            let sanitized = sanitize_pipe_component(user);
            let suffix = windows_state_pipe_suffix(state_dir);
            Self::WindowsNamedPipe(format!(r"\\.\pipe\wot-{sanitized}{suffix}"))
        }
        #[cfg(not(windows))]
        {
            let _ = user;
            Self::UnixSocket(unix_socket_path_for(state_dir, "ws_daemon.sock", "ws"))
        }
    }

    /// Default `scm-server` endpoint (`scm.sock` or short runtime socket on Unix,
    /// `\\.\pipe\wot-scm-<user>` on Windows).
    #[must_use]
    pub fn for_scm(state_dir: &Path, user: &str) -> Self {
        #[cfg(windows)]
        {
            let sanitized = sanitize_pipe_component(user);
            let suffix = windows_state_pipe_suffix(state_dir);
            Self::WindowsNamedPipe(format!(r"\\.\pipe\wot-scm-{sanitized}{suffix}"))
        }
        #[cfg(not(windows))]
        {
            let _ = user;
            Self::UnixSocket(unix_socket_path_for(state_dir, "scm.sock", "scm"))
        }
    }
}

#[cfg(not(windows))]
fn canonical_state_dir_for_hash(state_dir: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(state_dir) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (state_dir.parent(), state_dir.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    let abs = if state_dir.is_absolute() {
        state_dir.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(state_dir)
    } else {
        state_dir.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(not(windows))]
fn unix_runtime_uid() -> u32 {
    #[cfg(unix)]
    {
        nix::unistd::Uid::effective().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(not(windows))]
fn unix_socket_path_for(state_dir: &Path, direct_name: &str, short_prefix: &str) -> PathBuf {
    let direct = state_dir.join(direct_name);
    let force_runtime = std::env::var_os("WOT_FORCE_RUNTIME_SOCK")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !force_runtime && direct.as_os_str().as_encoded_bytes().len() <= MAX_SAFE_UNIX_SOCK_BYTES {
        return direct;
    }

    let canon = canonical_state_dir_for_hash(state_dir);
    let digest = blake3::hash(canon.as_os_str().as_encoded_bytes());
    let hex_str = digest.to_hex();
    let sock_name = format!("{short_prefix}-{}.sock", &hex_str[..16]);

    let uid = unix_runtime_uid();
    let mut candidates = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(xdg).join("wot"));
    }
    candidates.push(std::env::temp_dir().join(format!("wot-{uid}")));
    candidates.push(PathBuf::from(format!("/tmp/wot-{uid}")));

    for base in candidates {
        let cand = base.join(&sock_name);
        if cand.as_os_str().as_encoded_bytes().len() <= MAX_SAFE_UNIX_SOCK_BYTES {
            return cand;
        }
    }
    PathBuf::from(format!("/tmp/wot-{uid}")).join(sock_name)
}

#[cfg(windows)]
fn normalize_windows_state_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

#[cfg(windows)]
fn windows_state_pipe_suffix(state_dir: &Path) -> String {
    let default_dir = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(|p| PathBuf::from(p).join("AppData").join("Local"))
        })
        .map(|base| base.join("wot"));

    let norm_state = normalize_windows_state_path(state_dir);
    if let Some(def) = default_dir
        && norm_state == normalize_windows_state_path(&def)
    {
        return String::new();
    }
    let digest = blake3::hash(norm_state.as_bytes());
    let hex_str = digest.to_hex();
    format!("-{}", &hex_str[..12])
}

/// Probe whether `endpoint` is currently bound and listening.
#[must_use]
pub fn is_endpoint_reachable(endpoint: &IpcEndpoint) -> bool {
    match endpoint {
        IpcEndpoint::UnixSocket(path) => {
            #[cfg(unix)]
            {
                std::os::unix::net::UnixStream::connect(path).is_ok()
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                false
            }
        }
        IpcEndpoint::WindowsNamedPipe(pipe_name) => {
            #[cfg(windows)]
            {
                use std::ffi::OsStr;
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT};
                use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

                let wide: Vec<u16> = OsStr::new(pipe_name)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                // SAFETY: `wide` is NUL-terminated UTF-16 valid for the call duration.
                let ok = unsafe { WaitNamedPipeW(wide.as_ptr(), 1) };
                if ok != 0 {
                    return true;
                }
                let err = std::io::Error::last_os_error().raw_os_error();
                matches!(
                    err,
                    Some(code) if code == ERROR_SEM_TIMEOUT as i32 || code == ERROR_PIPE_BUSY as i32
                )
            }
            #[cfg(not(windows))]
            {
                let _ = pipe_name;
                false
            }
        }
    }
}

#[cfg(windows)]
fn sanitize_pipe_component(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if out.is_empty() { "user".to_owned() } else { out }
}

/// Verified peer identity extracted from the local OS transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(unix)]
    pub gid: u32,
    #[cfg(unix)]
    pub pid: Option<i32>,
    #[cfg(windows)]
    pub owner_sid: String,
    #[cfg(not(any(unix, windows)))]
    pub label: String,
}

/// Policy for peer verification (defaults to `CurrentUser`; tests can require a different UID to
/// verify rejection of unauthorized local users).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeerPolicy {
    #[default]
    CurrentUser,
    #[cfg(unix)]
    RequireUid(u32),
}

/// Generate a fresh 32-byte random cookie (hex-encoded) and write it atomically with `0600`
/// permissions (and owner-only ACL on Windows) to `cookie_path`.
pub fn generate_and_write_cookie(cookie_path: &Path) -> Result<String> {
    if let Some(parent) = cookie_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let raw: [u8; 32] = rand::random();
    let cookie = hex::encode(raw);
    let tmp = cookie_path.with_extension("cookie.tmp");
    let _ = fs::remove_file(&tmp);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    #[cfg(windows)]
    set_windows_owner_only_dacl(&tmp)?;
    f.write_all(cookie.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, cookie_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(cookie_path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    set_windows_owner_only_dacl(cookie_path)?;
    Ok(cookie)
}

/// Read an existing local IPC cookie file (rejecting missing or overly permissive Unix modes
/// and enforcing owner-only DACL on Windows).
pub fn read_cookie_file(cookie_path: &Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(cookie_path).map_err(|e| WorkstationError::Ipc {
            code: WireErrorCode::Unauthenticated,
            msg: format!("missing local IPC cookie `{}`: {e}", cookie_path.display()),
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "refusing local IPC cookie `{}` with insecure permissions {mode:04o} (must be 0600)",
                    cookie_path.display()
                ),
            });
        }
    }
    #[cfg(windows)]
    {
        if !cookie_path.exists() {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("missing local IPC cookie `{}`", cookie_path.display()),
            });
        }
        verify_windows_owner_only_dacl(cookie_path)?;
    }
    let raw = fs::read_to_string(cookie_path).map_err(|e| WorkstationError::Ipc {
        code: WireErrorCode::Unauthenticated,
        msg: format!("cannot read local IPC cookie `{}`: {e}", cookie_path.display()),
    })?;
    let trimmed = raw.trim().to_owned();
    if trimmed.len() < 32 {
        return Err(WorkstationError::Ipc {
            code: WireErrorCode::Unauthenticated,
            msg: "local IPC cookie is empty or truncated".into(),
        });
    }
    Ok(trimmed)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Request handler signature for control-only [`IpcServer`] endpoints.
pub type IpcHandler = Arc<
    dyn Fn(PeerIdentity, WireRequest) -> BoxFuture<'static, WireReply<serde_json::Value>>
        + Send
        + Sync,
>;

/// Structured reply plus optional binary `RawPayload` and follow-up streaming payload frames.
#[derive(Debug, Clone)]
pub struct IpcReplyFrame {
    pub reply: WireReply<serde_json::Value>,
    pub raw_payload: Vec<u8>,
    /// Follow-up payload frames (e.g. verified `BaoChunkPacket` frames for streamed `read`).
    pub stream_chunks: Vec<Vec<u8>>,
}

impl IpcReplyFrame {
    /// Build a successful reply with no binary payload.
    #[must_use]
    pub fn ok(req_id: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            reply: WireReply::ok(req_id, data),
            raw_payload: Vec::new(),
            stream_chunks: Vec::new(),
        }
    }

    /// Build an error reply with no binary payload.
    #[must_use]
    pub fn err(req_id: impl Into<String>, err: WireError) -> Self {
        Self {
            reply: WireReply::err(req_id, err),
            raw_payload: Vec::new(),
            stream_chunks: Vec::new(),
        }
    }

    /// Build an error reply from code + message.
    #[must_use]
    pub fn err_code(
        req_id: impl Into<String>,
        code: WireErrorCode,
        msg: impl Into<String>,
    ) -> Self {
        Self::err(req_id, WireError::new(code, msg))
    }
}

/// Request handler signature preserving `Frame.raw_payload` end-to-end on requests & replies.
pub type IpcPayloadHandler = Arc<
    dyn Fn(PeerIdentity, WireRequest, Vec<u8>) -> BoxFuture<'static, IpcReplyFrame> + Send + Sync,
>;

fn wrap_control_handler(handler: IpcHandler) -> IpcPayloadHandler {
    Arc::new(move |peer, req, _payload| {
        let h = Arc::clone(&handler);
        Box::pin(async move {
            let reply = h(peer, req).await;
            IpcReplyFrame {
                reply,
                raw_payload: Vec::new(),
                stream_chunks: Vec::new(),
            }
        })
    })
}

/// Running local IPC server handle; dropping or calling [`IpcServerHandle::shutdown`] stops it.
pub struct IpcServerHandle {
    endpoint: IpcEndpoint,
    cookie_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl IpcServerHandle {
    /// Bound endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Cookie file path.
    #[must_use]
    pub fn cookie_path(&self) -> &Path {
        &self.cookie_path
    }

    /// Gracefully stop the IPC server and clean up Unix socket file if present.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
        if let IpcEndpoint::UnixSocket(p) = &self.endpoint {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for IpcServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Local IPC server validating peer credentials (`SO_PEERCRED`/`LOCAL_PEERCRED` or Windows owner
/// SID) and the `0600` random cookie on every request.
pub struct IpcServer;

impl IpcServer {
    /// Bind and serve `endpoint`, generating a fresh `0600` cookie at `cookie_path`.
    pub async fn start(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        Self::start_with_policy(endpoint, cookie_path, PeerPolicy::CurrentUser, handler).await
    }

    /// Bind and serve `endpoint` with a binary-payload-aware handler and optional activity tracker.
    pub async fn start_with_payload_handler_and_activity(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        policy: PeerPolicy,
        reuse_cookie: bool,
        activity: Option<Arc<ActivityTracker>>,
        handler: IpcPayloadHandler,
    ) -> Result<IpcServerHandle> {
        ensure_endpoint_inactive(&endpoint)?;
        let cookie = if reuse_cookie {
            match read_cookie_file(&cookie_path) {
                Ok(existing) => existing,
                Err(_) => generate_and_write_cookie(&cookie_path)?,
            }
        } else {
            generate_and_write_cookie(&cookie_path)?
        };
        Self::start_with_cookie_value_payload(
            endpoint,
            cookie_path,
            cookie,
            policy,
            activity,
            handler,
        )
        .await
    }

    /// Bind and serve `endpoint`, reusing an existing valid cookie at `cookie_path` if present
    /// (for secondary endpoints like `scm.sock` sharing `daemon.cookie`), or generating one if absent.
    pub async fn start_reusing_cookie(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        Self::start_reusing_cookie_with_activity(endpoint, cookie_path, None, handler).await
    }

    /// Same as [`IpcServer::start_reusing_cookie`] with an optional [`ActivityTracker`].
    pub async fn start_reusing_cookie_with_activity(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        activity: Option<Arc<ActivityTracker>>,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        Self::start_with_payload_handler_and_activity(
            endpoint,
            cookie_path,
            PeerPolicy::CurrentUser,
            true,
            activity,
            wrap_control_handler(handler),
        )
        .await
    }

    /// Bind and serve `endpoint` with an explicit [`PeerPolicy`].
    pub async fn start_with_policy(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        policy: PeerPolicy,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        Self::start_with_payload_handler_and_activity(
            endpoint,
            cookie_path,
            policy,
            false,
            None,
            wrap_control_handler(handler),
        )
        .await
    }

    #[cfg(all(test, unix))]
    async fn start_with_cookie_value(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        cookie: String,
        policy: PeerPolicy,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        Self::start_with_cookie_value_payload(
            endpoint,
            cookie_path,
            cookie,
            policy,
            None,
            wrap_control_handler(handler),
        )
        .await
    }

    async fn start_with_cookie_value_payload(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        cookie: String,
        policy: PeerPolicy,
        activity: Option<Arc<ActivityTracker>>,
        handler: IpcPayloadHandler,
    ) -> Result<IpcServerHandle> {
        let (tx, rx) = oneshot::channel();
        let join = match &endpoint {
            IpcEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if is_endpoint_reachable(&endpoint) {
                        return Err(WorkstationError::Ipc {
                            code: WireErrorCode::CasMismatch,
                            msg: format!("daemon is already running at {}", path.display()),
                        });
                    }
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                        let pmeta = fs::symlink_metadata(parent)?;
                        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                            return Err(WorkstationError::Ipc {
                                code: WireErrorCode::PathInvalid,
                                msg: format!(
                                    "refusing symlink or non-directory socket parent `{}`",
                                    parent.display()
                                ),
                            });
                        }
                        let my_uid = nix::unistd::Uid::effective().as_raw();
                        if pmeta.uid() != my_uid {
                            return Err(WorkstationError::Ipc {
                                code: WireErrorCode::Unauthenticated,
                                msg: format!(
                                    "refusing socket directory `{}` owned by uid {} (expected {my_uid})",
                                    parent.display(),
                                    pmeta.uid()
                                ),
                            });
                        }
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    let _ = fs::remove_file(path);
                    let listener = tokio::net::UnixListener::bind(path)?;
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                    let cookie_arc = Arc::new(cookie);
                    tokio::spawn(run_unix_accept_loop(
                        listener, cookie_arc, policy, handler, activity, rx,
                    ))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, policy, handler, activity, rx, cookie);
                    return Err(WorkstationError::Ipc {
                        code: WireErrorCode::BrainUnreachable,
                        msg: "Unix sockets are not supported on this platform".into(),
                    });
                }
            }
            IpcEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    let _ = policy;
                    let initial = tokio::net::windows::named_pipe::ServerOptions::new()
                        .first_pipe_instance(true)
                        .reject_remote_clients(true)
                        .create(pipe_name)?;
                    let pipe = pipe_name.clone();
                    let cookie_arc = Arc::new(cookie);
                    tokio::spawn(run_windows_pipe_loop(
                        initial, pipe, cookie_arc, handler, activity, rx,
                    ))
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, policy, handler, activity, rx, cookie);
                    return Err(WorkstationError::Ipc {
                        code: WireErrorCode::BrainUnreachable,
                        msg: "Windows named pipes are only supported on Windows".into(),
                    });
                }
            }
        };

        Ok(IpcServerHandle {
            endpoint,
            cookie_path,
            shutdown_tx: Some(tx),
            join: Some(join),
        })
    }
}

/// Local IPC client that attaches the `0600` cookie to every [`WireRequest`].
#[derive(Debug, Clone)]
pub struct IpcClient {
    endpoint: IpcEndpoint,
    cookie_path: PathBuf,
    limits: FrameLimits,
}

impl IpcClient {
    /// Create a client targeting `endpoint` and reading the cookie from `cookie_path`.
    #[must_use]
    pub fn new(endpoint: IpcEndpoint, cookie_path: impl Into<PathBuf>) -> Self {
        Self {
            endpoint,
            cookie_path: cookie_path.into(),
            limits: FrameLimits::default(),
        }
    }

    /// Send one [`WireOp`] with the local cookie and return the decoded [`WireReply`].
    pub async fn call(&self, op: WireOp) -> Result<WireReply<serde_json::Value>> {
        let frame = self.call_with_payload(op, Vec::new(), None).await?;
        Ok(frame.reply)
    }

    /// Send one [`WireOp`] with an optional binary `raw_payload` and optional `agent_token`,
    /// returning the reply envelope plus any `raw_payload` and follow-up streaming frames.
    pub async fn call_with_payload(
        &self,
        op: WireOp,
        raw_payload: Vec<u8>,
        agent_token: Option<String>,
    ) -> Result<IpcReplyFrame> {
        let cookie = read_cookie_file(&self.cookie_path)?;
        self.call_raw(Some(cookie), agent_token, op, raw_payload).await
    }

    /// Send a `WireOp::ApiCall` request over local daemon IPC, preserving `raw_payload` and
    /// streaming reply chunks end-to-end.
    pub async fn api_call(
        &self,
        method: &str,
        args: serde_json::Value,
        raw_payload: Vec<u8>,
        agent_token: Option<String>,
    ) -> Result<IpcReplyFrame> {
        let op = WireOp::ApiCall {
            method: method.to_owned(),
            caller_principal: String::new(),
            args,
        };
        self.call_with_payload(op, raw_payload, agent_token).await
    }

    /// Read raw binary file bytes via `WireOp::ApiCall { method: "read" }` and verify all returned
    /// `BaoChunkPacket` frames with `BaoStreamVerifier`.
    pub async fn api_read_bytes(
        &self,
        repo: &str,
        path: &str,
        at: &str,
        agent_token: Option<String>,
    ) -> Result<(serde_json::Value, Vec<u8>)> {
        let resp = self
            .api_call(
                "read",
                json!({ "repo": repo, "path": path, "at": at }),
                Vec::new(),
                agent_token,
            )
            .await?;
        if !resp.reply.ok {
            let err = resp.reply.err.unwrap_or_else(|| {
                WireError::new(WireErrorCode::BrainUnreachable, "local daemon read failed")
            });
            return Err(WorkstationError::domain(err.code, err.msg));
        }
        let data = resp.reply.data.unwrap_or(serde_json::Value::Null);
        if resp.stream_chunks.is_empty() {
            return Ok((data, resp.raw_payload));
        }
        let size = data.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let root_str = data.get("root").and_then(|v| v.as_str()).ok_or_else(|| {
            WorkstationError::Ipc {
                code: WireErrorCode::BrainUnreachable,
                msg: "streamed read response missing `root` digest".into(),
            }
        })?;
        let root_id: ObjectId = root_str.parse().map_err(|e| WorkstationError::Ipc {
            code: WireErrorCode::BrainUnreachable,
            msg: format!("invalid `root` digest `{root_str}`: {e}"),
        })?;
        let mut verifier = BaoStreamVerifier::try_new(root_id, size)?;
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for raw_chunk in &resp.stream_chunks {
            let pkt = BaoChunkPacket::decode(raw_chunk)?;
            verifier.push_chunk(&pkt, &mut out)?;
        }
        let _ = verifier.finish()?;
        Ok((data, out))
    }

    /// Stage arbitrary binary bytes for a subsequent `commit` (`write_bytes { upload_id }`),
    /// automatically switching from single-frame `stage_upload` to chunked streaming above
    /// `MAX_STREAM_CHUNK` (1 MiB).
    pub async fn api_stage_upload(
        &self,
        bytes: &[u8],
        agent_token: Option<String>,
    ) -> Result<serde_json::Value> {
        if bytes.len() <= self.limits.max_stream_chunk {
            let resp = self
                .api_call("stage_upload", json!({}), bytes.to_vec(), agent_token)
                .await?;
            if !resp.reply.ok {
                let err = resp.reply.err.unwrap_or_else(|| {
                    WireError::new(WireErrorCode::BrainUnreachable, "stage_upload failed")
                });
                return Err(WorkstationError::domain(err.code, err.msg));
            }
            return Ok(resp.reply.data.unwrap_or(serde_json::Value::Null));
        }

        let start = self
            .api_call(
                "stage_upload_start",
                json!({ "total_bytes": bytes.len() as u64 }),
                Vec::new(),
                agent_token.clone(),
            )
            .await?;
        if !start.reply.ok {
            let err = start.reply.err.unwrap_or_else(|| {
                WireError::new(WireErrorCode::BrainUnreachable, "stage_upload_start failed")
            });
            return Err(WorkstationError::domain(err.code, err.msg));
        }
        let start_data = start.reply.data.unwrap_or(serde_json::Value::Null);
        let upload_id = start_data
            .get("upload_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| WorkstationError::Ipc {
                code: WireErrorCode::BrainUnreachable,
                msg: "stage_upload_start did not return upload_id".into(),
            })?
            .to_owned();

        let chunk_sz = self.limits.max_stream_chunk.max(1);
        for chunk in bytes.chunks(chunk_sz) {
            let r = self
                .api_call(
                    "stage_upload_chunk",
                    json!({ "upload_id": upload_id }),
                    chunk.to_vec(),
                    agent_token.clone(),
                )
                .await?;
            if !r.reply.ok {
                let err = r.reply.err.unwrap_or_else(|| {
                    WireError::new(WireErrorCode::BrainUnreachable, "stage_upload_chunk failed")
                });
                return Err(WorkstationError::domain(err.code, err.msg));
            }
        }

        let fin = self
            .api_call(
                "stage_upload_finish",
                json!({ "upload_id": upload_id }),
                Vec::new(),
                agent_token,
            )
            .await?;
        if !fin.reply.ok {
            let err = fin.reply.err.unwrap_or_else(|| {
                WireError::new(WireErrorCode::BrainUnreachable, "stage_upload_finish failed")
            });
            return Err(WorkstationError::domain(err.code, err.msg));
        }
        Ok(fin.reply.data.unwrap_or(serde_json::Value::Null))
    }

    /// Send one [`WireOp`] with an explicit optional token (used by tests to verify missing/bad
    /// cookies are rejected).
    pub async fn call_with_token(
        &self,
        token: Option<String>,
        op: WireOp,
    ) -> Result<WireReply<serde_json::Value>> {
        let frame = self.call_raw(token, None, op, Vec::new()).await?;
        Ok(frame.reply)
    }

    async fn call_raw(
        &self,
        token: Option<String>,
        agent_token: Option<String>,
        op: WireOp,
        raw_payload: Vec<u8>,
    ) -> Result<IpcReplyFrame> {
        let req_id = wot_model::ChangeId::new_v7().as_uuid().to_string();
        let expected_stream_method = match &op {
            WireOp::ApiCall { method, .. } => Some(method.clone()),
            _ => None,
        };
        let req = WireRequest::new(req_id, token, op).with_agent_token(agent_token);
        let frame = Frame::from_header(&req, raw_payload, self.limits)?;
        let encoded = frame.encode(self.limits)?;

        match &self.endpoint {
            IpcEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let mut stream = tokio::net::UnixStream::connect(path).await.map_err(|e| {
                        WorkstationError::Ipc {
                            code: WireErrorCode::BrainUnreachable,
                            msg: format!("failed to connect to {}: {e}", path.display()),
                        }
                    })?;
                    roundtrip_stream(
                        &mut stream,
                        &encoded,
                        self.limits,
                        expected_stream_method.as_deref(),
                    )
                    .await
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, encoded, expected_stream_method);
                    Err(WorkstationError::Ipc {
                        code: WireErrorCode::BrainUnreachable,
                        msg: "Unix sockets are unsupported on this platform".into(),
                    })
                }
            }
            IpcEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    const ERROR_PIPE_BUSY_CODE: i32 =
                        windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32;
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                    let mut client = loop {
                        match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name)
                        {
                            Ok(c) => break c,
                            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY_CODE) => {
                                if tokio::time::Instant::now() >= deadline {
                                    return Err(WorkstationError::Ipc {
                                        code: WireErrorCode::BrainUnreachable,
                                        msg: format!(
                                            "timed out waiting for busy named pipe `{pipe_name}`: {e}"
                                        ),
                                    });
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                            }
                            Err(e) => {
                                return Err(WorkstationError::Ipc {
                                    code: WireErrorCode::BrainUnreachable,
                                    msg: format!("failed to open named pipe `{pipe_name}`: {e}"),
                                });
                            }
                        }
                    };
                    roundtrip_stream(
                        &mut client,
                        &encoded,
                        self.limits,
                        expected_stream_method.as_deref(),
                    )
                    .await
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, encoded, expected_stream_method);
                    Err(WorkstationError::Ipc {
                        code: WireErrorCode::BrainUnreachable,
                        msg: "Windows named pipes are only supported on Windows".into(),
                    })
                }
            }
        }
    }
}

async fn roundtrip_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    encoded_req: &[u8],
    limits: FrameLimits,
    expected_stream_method: Option<&str>,
) -> Result<IpcReplyFrame> {
    let map_disconnect = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::UnexpectedEof => WorkstationError::Ipc {
            code: WireErrorCode::Unauthenticated,
            msg: format!("local IPC peer closed connection (rejected or unauthorized): {e}"),
        },
        _ => WorkstationError::Io(e),
    };
    stream.write_all(encoded_req).await.map_err(map_disconnect)?;
    stream.flush().await.map_err(map_disconnect)?;
    let mut buf = Vec::new();
    let frame = read_async_frame(stream, &mut buf, limits)
        .await
        .map_err(|err| match err {
            WorkstationError::Io(e) | WorkstationError::Frame(FrameError::Io(e)) => {
                map_disconnect(e)
            }
            other => other,
        })?
        .ok_or_else(|| WorkstationError::Ipc {
            code: WireErrorCode::Unauthenticated,
            msg: "local IPC peer closed connection (rejected or unauthorized)".into(),
        })?;
    let reply: WireReply<serde_json::Value> = frame.header_as()?;
    reply
        .validate()
        .map_err(|e| WorkstationError::Model(e.to_string()))?;

    let mut stream_chunks = Vec::new();
    if reply.ok
        && let Some(data) = reply.data.as_ref()
    {
        let chunk_count = match expected_stream_method {
            Some("read") => data.get("chunks").and_then(|v| v.as_u64()).unwrap_or(0),
            Some("sync_pull") => data
                .get("stream_chunks")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            _ => 0,
        };
        let n = usize::try_from(chunk_count).map_err(|_| WorkstationError::Ipc {
            code: WireErrorCode::FrameTooLarge,
            msg: "stream chunk count exceeds addressable range".into(),
        })?;
        stream_chunks.reserve(n);
        for _ in 0..n {
            let chunk_frame = read_async_frame(stream, &mut buf, limits)
                .await?
                .ok_or_else(|| WorkstationError::Ipc {
                    code: WireErrorCode::BrainUnreachable,
                    msg: "truncated streamed local IPC response".into(),
                })?;
            let chunk_reply: WireReply<serde_json::Value> = chunk_frame.header_as()?;
            chunk_reply
                .validate()
                .map_err(|e| WorkstationError::Model(e.to_string()))?;
            if !chunk_reply.ok {
                let err = chunk_reply.err.unwrap_or_else(|| {
                    WireError::new(WireErrorCode::BrainUnreachable, "stream chunk failed")
                });
                return Err(WorkstationError::domain(err.code, err.msg));
            }
            stream_chunks.push(chunk_frame.raw_payload);
        }
    }

    Ok(IpcReplyFrame {
        reply,
        raw_payload: frame.raw_payload,
        stream_chunks,
    })
}

async fn drain_before_close<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut drain = [0u8; 1];
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        stream.read(&mut drain),
    )
    .await;
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: PeerIdentity,
    expected_cookie: &str,
    handler: &IpcPayloadHandler,
    activity: Option<&Arc<ActivityTracker>>,
    limits: FrameLimits,
) {
    let mut buf = Vec::new();
    while let Ok(Some(frame)) = read_async_frame(&mut stream, &mut buf, limits).await {
        let _guard = activity.map(ActivityTracker::begin_request);
        let req: WireRequest = match frame.header_as() {
            Ok(r) => r,
            Err(e) => {
                if let Ok(raw) = frame.header_as::<serde_json::Value>()
                    && raw.get("v").and_then(|v| v.as_u64()) == Some(u64::from(wot_proto::WIRE_PROTOCOL_VERSION))
                    && raw.get("op").and_then(|v| v.as_str()) == Some("scm_describe")
                    && let Some(req_id) = raw
                        .get("req_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                        .or_else(|| {
                            raw.get("id").and_then(|v| {
                                v.as_str()
                                    .map(str::to_owned)
                                    .or_else(|| v.as_u64().map(|n| n.to_string()))
                            })
                        })
                        .filter(|s| !s.is_empty())
                {
                    let token = raw
                        .get("token")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    let describe_args = raw
                        .get("args")
                        .filter(|v| v.is_object())
                        .cloned()
                        .unwrap_or(raw);
                    WireRequest::new(
                        req_id,
                        token,
                        wot_proto::WireOp::ApiCall {
                            method: "scm_describe".to_owned(),
                            caller_principal: String::new(),
                            args: describe_args,
                        },
                    )
                } else {
                    let reply: WireReply<serde_json::Value> =
                        WireReply::err_code("unknown", WireErrorCode::PathInvalid, e.to_string());
                    let _ = write_reply(&mut stream, &reply, &[], limits).await;
                    drain_before_close(&mut stream).await;
                    break;
                }
            }
        };
        if let Err(e) = req.validate() {
            let reply: WireReply<serde_json::Value> =
                WireReply::err_code(&req.req_id, WireErrorCode::PathInvalid, e.to_string());
            let _ = write_reply(&mut stream, &reply, &[], limits).await;
            continue;
        }
        let cookie_ok = req
            .token
            .as_deref()
            .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected_cookie.as_bytes()));
        if !cookie_ok {
            let reply: WireReply<serde_json::Value> = WireReply::err_code(
                &req.req_id,
                WireErrorCode::Unauthenticated,
                "invalid or missing local IPC cookie",
            );
            let _ = write_reply(&mut stream, &reply, &[], limits).await;
            drain_before_close(&mut stream).await;
            break;
        }
        let resp = handler(peer.clone(), req, frame.raw_payload).await;
        if write_reply(&mut stream, &resp.reply, &resp.raw_payload, limits)
            .await
            .is_err()
        {
            break;
        }
        let mut chunk_write_ok = true;
        for (idx, chunk) in resp.stream_chunks.into_iter().enumerate() {
            let chunk_reply = WireReply::ok(&resp.reply.req_id, json!({ "chunk_idx": idx }));
            if write_reply(&mut stream, &chunk_reply, &chunk, limits)
                .await
                .is_err()
            {
                chunk_write_ok = false;
                break;
            }
        }
        if !chunk_write_ok {
            break;
        }
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &WireReply<serde_json::Value>,
    raw_payload: &[u8],
    limits: FrameLimits,
) -> std::result::Result<(), FrameError> {
    let frame = Frame::from_header(reply, raw_payload.to_vec(), limits)?;
    let encoded = frame.encode(limits)?;
    writer
        .write_all(&encoded)
        .await
        .map_err(FrameError::Io)?;
    writer.flush().await.map_err(FrameError::Io)?;
    Ok(())
}

async fn read_async_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limits: FrameLimits,
) -> Result<Option<Frame>> {
    loop {
        if let Some((frame, consumed)) = try_decode_frame(buf, limits)? {
            buf.drain(..consumed);
            return Ok(Some(frame));
        }
        let mut tmp = [0u8; 8192];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(WorkstationError::Frame(FrameError::Io(
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated local IPC frame"),
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn spawn_ipc_connection<S>(
    tasks: &mut tokio::task::JoinSet<()>,
    stream: S,
    peer: PeerIdentity,
    cookie: &Arc<String>,
    handler: &IpcPayloadHandler,
    activity: Option<&Arc<ActivityTracker>>,
    limits: FrameLimits,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    while tasks.try_join_next().is_some() {}
    let cookie_c = Arc::clone(cookie);
    let handler_c = Arc::clone(handler);
    let activity_c = activity.cloned();
    tasks.spawn(async move {
        handle_connection(
            stream,
            peer,
            &cookie_c,
            &handler_c,
            activity_c.as_ref(),
            limits,
        )
        .await;
    });
}

#[cfg(unix)]
async fn run_unix_accept_loop(
    listener: tokio::net::UnixListener,
    cookie: Arc<String>,
    policy: PeerPolicy,
    handler: IpcPayloadHandler,
    activity: Option<Arc<ActivityTracker>>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let limits = FrameLimits::default();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            res = listener.accept() => {
                let Ok((stream, _addr)) = res else { break; };
                let Ok(peer) = verify_unix_peer(&stream, policy) else {
                    // Unauthorized peer UID: drop immediately before reading any frame.
                    drop(stream);
                    continue;
                };
                spawn_ipc_connection(
                    &mut tasks,
                    stream,
                    peer,
                    &cookie,
                    &handler,
                    activity.as_ref(),
                    limits,
                );
            }
        }
    }
    drop(listener);
    tasks.shutdown().await;
}

#[cfg(unix)]
fn verify_unix_peer(stream: &tokio::net::UnixStream, policy: PeerPolicy) -> Result<PeerIdentity> {
    let expected_uid = match policy {
        PeerPolicy::CurrentUser => nix::unistd::Uid::effective().as_raw(),
        PeerPolicy::RequireUid(u) => u,
    };

    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
        use nix::sys::socket::{getsockopt, sockopt};
        let cred = getsockopt(stream, sockopt::LocalPeerCred).map_err(|e| {
            WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("LOCAL_PEERCRED failed: {e}"),
            }
        })?;
        let uid = cred.uid();
        let gid = cred.groups().first().copied().unwrap_or(0);
        #[cfg(target_os = "macos")]
        let pid = getsockopt(stream, sockopt::LocalPeerPid).ok();
        #[cfg(not(target_os = "macos"))]
        let pid = None;
        if uid != expected_uid {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("unauthorized peer uid {uid} (expected {expected_uid})"),
            });
        }
        Ok(PeerIdentity { uid, gid, pid })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use nix::sys::socket::{getsockopt, sockopt};
        let cred = getsockopt(stream, sockopt::PeerCredentials).map_err(|e| {
            WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("SO_PEERCRED failed: {e}"),
            }
        })?;
        let uid = cred.uid();
        let gid = cred.gid();
        let pid = Some(cred.pid());
        if uid != expected_uid {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("unauthorized peer uid {uid} (expected {expected_uid})"),
            });
        }
        Ok(PeerIdentity { uid, gid, pid })
    }
}

#[cfg(windows)]
async fn run_windows_pipe_loop(
    mut server: tokio::net::windows::named_pipe::NamedPipeServer,
    pipe_name: String,
    cookie: Arc<String>,
    handler: IpcPayloadHandler,
    activity: Option<Arc<ActivityTracker>>,
    mut shutdown: oneshot::Receiver<()>,
) {
    use tokio::net::windows::named_pipe::ServerOptions;
    let limits = FrameLimits::default();
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            res = server.connect() => {
                if res.is_err() {
                    break;
                }
                let next_server = match ServerOptions::new()
                    .reject_remote_clients(true)
                    .create(&pipe_name)
                {
                    Ok(next) => next,
                    Err(_) => break,
                };
                let connected = std::mem::replace(&mut server, next_server);
                let peer = match verify_windows_pipe_peer(&connected) {
                    Ok(peer) => peer,
                    Err(err) => {
                        tracing::warn!(%err, "rejected Windows named pipe peer");
                        drop(connected);
                        continue;
                    }
                };
                spawn_ipc_connection(
                    &mut tasks,
                    connected,
                    peer,
                    &cookie,
                    &handler,
                    activity.as_ref(),
                    limits,
                );
            }
        }
    }
    drop(server);
    tasks.shutdown().await;
}

#[cfg(windows)]
struct WinHandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for WinHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Guard owns a valid Win32 handle returned from OpenProcess/OpenProcessToken.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct LocalMemGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Guard owns a security descriptor allocated by GetSecurityInfo.
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn read_windows_token_info(
    token: windows_sys::Win32::Foundation::HANDLE,
    class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> std::result::Result<Vec<u8>, u32> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::GetTokenInformation;
    let mut len = 0u32;
    // SAFETY: Querying required byte length for `token` and `class`.
    unsafe {
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len);
    }
    if len == 0 {
        // SAFETY: Reads thread-local Win32 error code from the failed GetTokenInformation call.
        return Err(unsafe { GetLastError() });
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: `buf` is `len` bytes long to receive the token information structure.
    let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) };
    if ok == 0 {
        // SAFETY: Reads thread-local Win32 error code from the failed GetTokenInformation call.
        return Err(unsafe { GetLastError() });
    }
    Ok(buf)
}

fn ensure_endpoint_inactive(endpoint: &IpcEndpoint) -> Result<()> {
    if is_endpoint_reachable(endpoint) {
        let desc = match endpoint {
            IpcEndpoint::UnixSocket(p) => p.display().to_string(),
            IpcEndpoint::WindowsNamedPipe(p) => p.clone(),
        };
        return Err(WorkstationError::Ipc {
            code: WireErrorCode::CasMismatch,
            msg: format!("daemon is already running at {desc}"),
        });
    }
    Ok(())
}

#[cfg(windows)]
struct ProcessTokenSids {
    user_buf: Vec<u8>,
    owner_buf: Option<Vec<u8>>,
}

#[cfg(windows)]
impl ProcessTokenSids {
    fn current() -> Result<Self> {
        use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
        use windows_sys::Win32::Security::{TOKEN_QUERY, TokenOwner, TokenUser};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        // SAFETY: Querying the current process token for its user and owner SIDs.
        unsafe {
            let mut raw_proc_token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_proc_token) == 0 {
                return Err(WorkstationError::Ipc {
                    code: WireErrorCode::Unauthenticated,
                    msg: format!("OpenProcessToken failed (win32={})", GetLastError()),
                });
            }
            let proc_token = WinHandleGuard(raw_proc_token);
            let user_buf = read_windows_token_info(proc_token.0, TokenUser).map_err(|rc| {
                WorkstationError::Ipc {
                    code: WireErrorCode::Unauthenticated,
                    msg: format!("GetTokenInformation(TokenUser) failed for process (win32={rc})"),
                }
            })?;
            let owner_buf = read_windows_token_info(proc_token.0, TokenOwner).ok();
            Ok(Self {
                user_buf,
                owner_buf,
            })
        }
    }

    fn user_sid(&self) -> windows_sys::Win32::Security::PSID {
        use windows_sys::Win32::Security::TOKEN_USER;
        // SAFETY: `user_buf` was populated by `GetTokenInformation(TokenUser)`.
        unsafe { std::ptr::read_unaligned(self.user_buf.as_ptr().cast::<TOKEN_USER>()) }
            .User
            .Sid
    }

    fn owner_sid(&self) -> Option<windows_sys::Win32::Security::PSID> {
        use windows_sys::Win32::Security::TOKEN_OWNER;
        self.owner_buf.as_ref().map(|b| {
            // SAFETY: `owner_buf` was populated by `GetTokenInformation(TokenOwner)`.
            unsafe { std::ptr::read_unaligned(b.as_ptr().cast::<TOKEN_OWNER>()) }.Owner
        })
    }
}

#[cfg(windows)]
fn path_to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn set_windows_owner_only_dacl(path: &Path) -> Result<()> {
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW,
        SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    let sids = ProcessTokenSids::current()?;
    let user_sid = sids.user_sid();
    let wide = path_to_wide_null(path);

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: user_sid.cast::<u16>(),
        },
    };

    // SAFETY: `ea.Trustee.ptstrName` points into `sids.user_buf` for the duration of the call,
    // and `new_dacl` is immediately freed via `LocalMemGuard`.
    unsafe {
        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        let acl_rc = SetEntriesInAclW(1, &ea, std::ptr::null(), &mut new_dacl);
        let _dacl_guard = LocalMemGuard(new_dacl.cast());
        if acl_rc != 0 || new_dacl.is_null() {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "SetEntriesInAclW failed for local IPC cookie `{}` (win32={acl_rc})",
                    path.display()
                ),
            });
        }
        let sec_rc = SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null(),
        );
        if sec_rc != 0 {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "SetNamedSecurityInfoW failed for local IPC cookie `{}` (win32={sec_rc})",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_owner_only_dacl(path: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, OWNER_SECURITY_INFORMATION,
        PSID,
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;

    let sids = ProcessTokenSids::current()?;
    let user_sid = sids.user_sid();
    let owner_sid_opt = sids.owner_sid();
    let wide = path_to_wide_null(path);

    // SAFETY: `sd` is guarded by `LocalMemGuard` and all pointers derived from it stay within
    // this block before `_sd_guard` drops.
    unsafe {
        let mut file_owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut file_owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        );
        let _sd_guard = LocalMemGuard(sd);
        if rc != 0 {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "cannot inspect security descriptor for local IPC cookie `{}` (win32={rc})",
                    path.display()
                ),
            });
        }
        let owner_ok = (!file_owner.is_null() && !user_sid.is_null() && EqualSid(file_owner, user_sid) != 0)
            || (!file_owner.is_null()
                && owner_sid_opt.is_some_and(|sid| !sid.is_null() && EqualSid(file_owner, sid) != 0));
        if !owner_ok {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "refusing local IPC cookie `{}` owned by another SID",
                    path.display()
                ),
            });
        }
        if dacl.is_null() {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "refusing local IPC cookie `{}` with NULL DACL",
                    path.display()
                ),
            });
        }
        let mut size_info = ACL_SIZE_INFORMATION::default();
        if GetAclInformation(
            dacl,
            std::ptr::addr_of_mut!(size_info).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "GetAclInformation failed for local IPC cookie `{}` (win32={})",
                    path.display(),
                    GetLastError()
                ),
            });
        }
        for idx in 0..size_info.AceCount {
            let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl, idx, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                return Err(WorkstationError::Ipc {
                    code: WireErrorCode::Unauthenticated,
                    msg: format!(
                        "GetAce failed for local IPC cookie `{}` (win32={})",
                        path.display(),
                        GetLastError()
                    ),
                });
            }
            let header = std::ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>());
            if header.AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE {
                return Err(WorkstationError::Ipc {
                    code: WireErrorCode::Unauthenticated,
                    msg: format!(
                        "refusing local IPC cookie `{}` with unexpected object ACE",
                        path.display()
                    ),
                });
            }
            if header.AceType == ACCESS_ALLOWED_ACE_TYPE {
                let sid_ptr = ace_ptr
                    .cast::<u8>()
                    .add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
                    .cast::<std::ffi::c_void>();
                let matches_user = !user_sid.is_null() && EqualSid(sid_ptr, user_sid) != 0;
                if !matches_user {
                    return Err(WorkstationError::Ipc {
                        code: WireErrorCode::Unauthenticated,
                        msg: format!(
                            "refusing local IPC cookie `{}` with non-owner DACL entry",
                            path.display()
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_pipe_peer(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<PeerIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let proc_sids = ProcessTokenSids::current()?;
    let proc_sid = proc_sids.user_sid();
    let proc_owner_sid = proc_sids.owner_sid();

    unsafe {

        // Verify pipe object owner SID against either process TokenUser or TokenOwner (elevated
        // tokens assign TokenOwner, e.g. BUILTIN\Administrators, to newly created named pipes).
        let mut pipe_owner: PSID = std::ptr::null_mut();
        let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
        let sec_rc = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut pipe_owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        let _sd_guard = LocalMemGuard(sd);
        let matches_user =
            !pipe_owner.is_null() && !proc_sid.is_null() && EqualSid(pipe_owner, proc_sid) != 0;
        let matches_token_owner = !pipe_owner.is_null()
            && proc_owner_sid.is_some_and(|sid| !sid.is_null() && EqualSid(pipe_owner, sid) != 0);
        if sec_rc != 0 || (!matches_user && !matches_token_owner) {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("named pipe owner SID mismatch (sec_rc={sec_rc})"),
            });
        }

        // Verify connected client process token user SID matches current process user SID without
        // needing impersonation.
        let mut client_pid: u32 = 0;
        if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut client_pid) == 0 || client_pid == 0
        {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "GetNamedPipeClientProcessId failed (win32={})",
                    GetLastError()
                ),
            });
        }
        let raw_client_proc: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid);
        if raw_client_proc.is_null() {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "OpenProcess failed for named pipe client (win32={})",
                    GetLastError()
                ),
            });
        }
        let client_proc = WinHandleGuard(raw_client_proc);

        let mut raw_client_token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(client_proc.0, TOKEN_QUERY, &mut raw_client_token) == 0 {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!(
                    "OpenProcessToken failed for named pipe client (win32={})",
                    GetLastError()
                ),
            });
        }
        let client_token = WinHandleGuard(raw_client_token);

        let cli_user_buf = read_windows_token_info(client_token.0, TokenUser).map_err(|rc| {
            WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: format!("GetTokenInformation(TokenUser) failed for pipe client (win32={rc})"),
            }
        })?;
        let cli_sid: PSID = std::ptr::read_unaligned(cli_user_buf.as_ptr().cast::<TOKEN_USER>())
            .User
            .Sid;
        let same_sid = !cli_sid.is_null() && !proc_sid.is_null() && EqualSid(cli_sid, proc_sid) != 0;
        if !same_sid {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: "named pipe client SID does not match owner SID".into(),
            });
        }
        Ok(PeerIdentity {
            owner_sid: "current-user".to_owned(),
        })
    }
}

#[cfg(any(windows, test))]
pub(crate) fn append_windows_arg_wide(arg: &[u16], out: &mut Vec<u16>) -> std::io::Result<()> {
    if arg.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Windows command-line argument contains interior NUL",
        ));
    }
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;
    const NEWLINE: u16 = b'\n' as u16;
    const VTAB: u16 = 0x0b;
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    let needs_quotes = arg.is_empty()
        || arg
            .iter()
            .any(|&c| matches!(c, SPACE | TAB | NEWLINE | VTAB | QUOTE));
    if !needs_quotes {
        out.extend_from_slice(arg);
        return Ok(());
    }

    out.push(QUOTE);
    let mut backslashes = 0usize;
    for &c in arg {
        if c == BACKSLASH {
            backslashes += 1;
        } else if c == QUOTE {
            for _ in 0..(backslashes * 2 + 1) {
                out.push(BACKSLASH);
            }
            out.push(QUOTE);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(BACKSLASH);
            }
            out.push(c);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push(BACKSLASH);
    }
    out.push(QUOTE);
    Ok(())
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_cmdline_wide(
    exe: &[u16],
    args: &[Vec<u16>],
) -> std::io::Result<Vec<u16>> {
    let mut out = Vec::new();
    append_windows_arg_wide(exe, &mut out)?;
    for arg in args {
        out.push(b' ' as u16);
        append_windows_arg_wide(arg, &mut out)?;
    }
    out.push(0);
    Ok(out)
}

#[cfg(any(windows, test))]
fn windows_env_sort_key(wide: &[u16]) -> Vec<u16> {
    String::from_utf16_lossy(wide)
        .to_uppercase()
        .encode_utf16()
        .collect()
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_env_block_wide(
    base_env: &[(Vec<u16>, Vec<u16>)],
    envs_set: &[(String, Vec<u16>)],
    envs_remove: &[&str],
) -> std::io::Result<Vec<u16>> {
    let remove_keys: Vec<Vec<u16>> = envs_remove
        .iter()
        .map(|k| k.to_uppercase().encode_utf16().collect())
        .collect();

    let mut merged: Vec<(Vec<u16>, Vec<u16>, Vec<u16>)> = Vec::with_capacity(base_env.len() + envs_set.len());
    for (k, v) in base_env {
        if k.is_empty() || k.contains(&0) || v.contains(&0) {
            continue;
        }
        let sort_key = windows_env_sort_key(k);
        if remove_keys.iter().any(|rk| rk == &sort_key) {
            continue;
        }
        merged.retain(|(existing_sk, _, _)| existing_sk != &sort_key);
        merged.push((sort_key, k.clone(), v.clone()));
    }

    for (k, v) in envs_set {
        let k_wide: Vec<u16> = k.encode_utf16().collect();
        if k_wide.is_empty()
            || k_wide.contains(&0)
            || k_wide.contains(&(b'=' as u16))
            || v.contains(&0)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid Windows environment variable key or value for `{k}`"),
            ));
        }
        let sort_key = windows_env_sort_key(&k_wide);
        merged.retain(|(existing_sk, _, _)| existing_sk != &sort_key);
        merged.push((sort_key, k_wide, v.clone()));
    }

    merged.sort_by(|a, b| a.0.cmp(&b.0));

    let mut block = Vec::new();
    for (_, k, v) in merged {
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Spawn a detached background process on Windows with `bInheritHandles = FALSE` so the child
/// never inherits parent stdout/stderr pipes (preventing callers such as PowerShell, Python, or
/// `std::process::Command::output` from hanging until the background daemon exits).
#[cfg(windows)]
pub fn spawn_detached_no_inherit(
    exe: &Path,
    args: &[std::ffi::OsString],
    envs_set: &[(String, std::ffi::OsString)],
    envs_remove: &[&str],
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
    };

    let exe_wide: Vec<u16> = exe.as_os_str().encode_wide().collect();
    if exe_wide.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Windows executable path contains interior NUL",
        ));
    }
    let mut app_name_wide = exe_wide.clone();
    app_name_wide.push(0);

    let args_wide: Vec<Vec<u16>> = args
        .iter()
        .map(|a| a.encode_wide().collect())
        .collect();
    let mut cmdline = build_windows_cmdline_wide(&exe_wide, &args_wide)?;

    let base_env: Vec<(Vec<u16>, Vec<u16>)> = std::env::vars_os()
        .map(|(k, v)| (k.encode_wide().collect(), v.encode_wide().collect()))
        .collect();
    let set_wide: Vec<(String, Vec<u16>)> = envs_set
        .iter()
        .map(|(k, v)| (k.clone(), v.encode_wide().collect()))
        .collect();
    let env_block = build_windows_env_block_wide(&base_env, &set_wide, envs_remove)?;

    let flags =
        CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT;

    // SAFETY: `app_name_wide` and `cmdline` are NUL-terminated UTF-16 (`cmdline` is mutable as
    // required by `CreateProcessW`), `env_block` is double-NUL-terminated UTF-16, and `si`/`pi`
    // are properly zero-initialized with `si.cb` set.
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            app_name_wide.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // FALSE: do NOT inherit any parent handles (pipes, sockets, files)
            flags,
            env_block.as_ptr().cast(),
            std::ptr::null(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if !pi.hThread.is_null() {
            let _ = CloseHandle(pi.hThread);
        }
        if !pi.hProcess.is_null() {
            let _ = CloseHandle(pi.hProcess);
        }
    }
    Ok(())
}

/// Silence unused `WireError` import warning when only `WireErrorCode` is used directly.
#[allow(dead_code)]
fn _wire_err_ref(_: &WireError) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn ipc_accepts_valid_peer_and_cookie_and_rejects_bad_cookie_and_bad_uid() {
        let td = tempfile::tempdir().unwrap();
        let endpoint = IpcEndpoint::for_daemon(td.path(), "testuser");
        let cookie = td.path().join("daemon.cookie");

        let handler: IpcHandler = Arc::new(|_peer, req| {
            Box::pin(async move { WireReply::ok(req.req_id, json!({"pong": true})) })
        });

        let srv = IpcServer::start(
            endpoint.clone(),
            cookie.clone(),
            Arc::clone(&handler),
        )
        .await
        .unwrap();
        assert!(is_endpoint_reachable(&endpoint));

        let client = IpcClient::new(endpoint.clone(), &cookie);
        let ok = client
            .call(WireOp::ScmStatus {
                ws_root: "/tmp/ws".into(),
            })
            .await
            .unwrap();
        assert!(ok.ok);
        assert_eq!(ok.data.unwrap()["pong"], true);

        // Missing cookie -> Unauthenticated.
        let no_tok = client
            .call_with_token(
                None,
                WireOp::ScmStatus {
                    ws_root: "/tmp/ws".into(),
                },
            )
            .await
            .unwrap();
        assert!(!no_tok.ok);
        assert_eq!(no_tok.err.unwrap().code, WireErrorCode::Unauthenticated);

        // Wrong cookie -> Unauthenticated.
        let bad_tok = client
            .call_with_token(
                Some("0".repeat(64)),
                WireOp::ScmStatus {
                    ws_root: "/tmp/ws".into(),
                },
            )
            .await
            .unwrap();
        assert!(!bad_tok.ok);
        assert_eq!(bad_tok.err.unwrap().code, WireErrorCode::Unauthenticated);

        srv.shutdown().await;
        assert!(!is_endpoint_reachable(&endpoint));

        // Peer UID mismatch -> connection dropped immediately before reply.
        #[cfg(unix)]
        {
            let other_uid = nix::unistd::Uid::effective().as_raw().saturating_add(1);
            let sock2 = td.path().join("ws_daemon2.sock");
            let cookie2 = td.path().join("daemon2.cookie");
            let srv2 = IpcServer::start_with_policy(
                IpcEndpoint::UnixSocket(sock2.clone()),
                cookie2.clone(),
                PeerPolicy::RequireUid(other_uid),
                handler,
            )
            .await
            .unwrap();
            let client2 = IpcClient::new(IpcEndpoint::UnixSocket(sock2), &cookie2);
            let err = client2
                .call(WireOp::ScmStatus {
                    ws_root: "/tmp/ws".into(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.wire_code(), WireErrorCode::Unauthenticated);
            srv2.shutdown().await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_unix_socket_is_unlinked_while_live_socket_is_protected() {
        let td = tempfile::tempdir().unwrap();
        let sock = td.path().join("ws_daemon.sock");
        let cookie = td.path().join("daemon.cookie");
        let endpoint = IpcEndpoint::UnixSocket(sock.clone());
        let handler: IpcHandler = Arc::new(|_peer, req| {
            Box::pin(async move { WireReply::ok(req.req_id, json!({"ok": true})) })
        });

        // Create a leftover stale socket file by binding a std UnixListener and dropping it.
        {
            let _dead = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        }
        assert!(sock.exists());
        // A process started by a parallel test can hold a copy of the listener until it execs.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while is_endpoint_reachable(&endpoint) {
            assert!(
                std::time::Instant::now() < deadline,
                "dead leftover socket file must NOT count as reachable"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        // Starting on a stale socket unlinks it cleanly and succeeds.
        let srv = IpcServer::start(endpoint.clone(), cookie.clone(), Arc::clone(&handler))
            .await
            .unwrap();
        assert!(is_endpoint_reachable(&endpoint));
        let original_cookie = read_cookie_file(&cookie).unwrap();

        // Attempting to start a second daemon while the first is alive fails with CasMismatch
        // and does NOT unlink the live socket or clobber the cookie.
        let err = match IpcServer::start(endpoint.clone(), cookie.clone(), Arc::clone(&handler)).await {
            Ok(_) => panic!("expected CasMismatch when starting against live socket"),
            Err(e) => e,
        };
        assert_eq!(err.wire_code(), WireErrorCode::CasMismatch);
        assert!(is_endpoint_reachable(&endpoint));
        assert_eq!(read_cookie_file(&cookie).unwrap(), original_cookie);

        // Calling start_with_cookie_value directly while live also protects the socket.
        let direct_err = match IpcServer::start_with_cookie_value(
            endpoint.clone(),
            cookie.clone(),
            "0".repeat(64),
            PeerPolicy::CurrentUser,
            handler,
        )
        .await
        {
            Ok(_) => panic!("expected CasMismatch from start_with_cookie_value"),
            Err(e) => e,
        };
        assert_eq!(direct_err.wire_code(), WireErrorCode::CasMismatch);
        assert!(is_endpoint_reachable(&endpoint));

        srv.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deep_state_dir_falls_back_to_short_runtime_socket_path() {
        let td = tempfile::tempdir().unwrap();
        let mut deep = td.path().to_path_buf();
        for i in 0..8 {
            deep.push(format!("very_long_segment_number_{i}_padding"));
        }
        fs::create_dir_all(&deep).unwrap();
        let ep = IpcEndpoint::for_daemon(&deep, "alice");
        let IpcEndpoint::UnixSocket(sock_path) = ep.clone() else {
            panic!("expected unix socket");
        };
        assert!(
            sock_path.as_os_str().as_encoded_bytes().len() <= MAX_SAFE_UNIX_SOCK_BYTES,
            "socket path too long: {} bytes ({})",
            sock_path.as_os_str().as_encoded_bytes().len(),
            sock_path.display()
        );
        let cookie = deep.join("daemon.cookie");
        let handler: IpcHandler = Arc::new(|_peer, req| {
            Box::pin(async move { WireReply::ok(req.req_id, json!({"short_sock": true})) })
        });
        let srv = IpcServer::start(ep.clone(), cookie.clone(), handler)
            .await
            .unwrap();
        let client = IpcClient::new(ep, &cookie);
        let rep = client
            .call(WireOp::ScmStatus {
                ws_root: "/tmp/ws".into(),
            })
            .await
            .unwrap();
        assert_eq!(rep.data.unwrap()["short_sock"], true);
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn payload_handler_preserves_raw_payload_and_agent_token_and_tracks_activity() {
        let td = tempfile::tempdir().unwrap();
        let endpoint = IpcEndpoint::for_daemon(td.path(), "payloadtest");
        let cookie = td.path().join("daemon.cookie");
        let activity = Arc::new(ActivityTracker::new());

        let handler: IpcPayloadHandler = Arc::new(|_peer, req, payload| {
            Box::pin(async move {
                let mut reply = IpcReplyFrame::ok(
                    req.req_id,
                    json!({
                        "echo_agent_token": req.agent_token,
                        "len": payload.len(),
                    }),
                );
                reply.raw_payload = payload.into_iter().rev().collect();
                reply
            })
        });
        let srv = IpcServer::start_with_payload_handler_and_activity(
            endpoint.clone(),
            cookie.clone(),
            PeerPolicy::CurrentUser,
            false,
            Some(Arc::clone(&activity)),
            handler,
        )
        .await
        .unwrap();

        let client = IpcClient::new(endpoint, &cookie);
        let raw = vec![0u8, 1, 2, 255, 42];
        let resp = client
            .api_call(
                "echo",
                json!({ "k": "v" }),
                raw.clone(),
                Some("agent-tok-xyz".to_owned()),
            )
            .await
            .unwrap();
        assert!(resp.reply.ok);
        let data = resp.reply.data.unwrap();
        assert_eq!(data["echo_agent_token"], "agent-tok-xyz");
        assert_eq!(data["len"], 5);
        assert_eq!(resp.raw_payload, vec![42u8, 255, 2, 1, 0]);
        assert_eq!(activity.in_flight(), 0);
        assert!(activity.idle_duration() < Duration::from_secs(5));

        srv.shutdown().await;
    }

    #[test]
    fn windows_cmdline_quoting_handles_spaces_quotes_and_trailing_backslashes() {
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
        let decode = |w: &[u16]| -> String {
            assert_eq!(w.last(), Some(&0), "must be NUL-terminated");
            String::from_utf16(&w[..w.len() - 1]).unwrap()
        };

        let cmd = build_windows_cmdline_wide(
            &wide(r"C:\Program Files\Wot\wot.exe"),
            &[
                wide("_daemon"),
                wide("--plain-ws"),
                wide(r"C:\Users\Alice Smith\my repo\"),
                wide(r#"msg "quoted" \"edge\"\\"#),
                wide(""),
                wide(r"plain\path\no_spaces"),
            ],
        )
        .unwrap();

        assert_eq!(
            decode(&cmd),
            concat!(
                r#""C:\Program Files\Wot\wot.exe" "#,
                r#"_daemon "#,
                r#"--plain-ws "#,
                r#""C:\Users\Alice Smith\my repo\\" "#,
                r#""msg \"quoted\" \\\"edge\\\"\\\\" "#,
                r#""" "#,
                r#"plain\path\no_spaces"#,
            )
        );

        let bad = build_windows_cmdline_wide(&wide("wot.exe"), &[vec![b'a' as u16, 0, b'b' as u16]]);
        assert!(bad.is_err(), "interior NUL must be rejected");
    }

    #[test]
    fn windows_env_block_merges_case_insensitively_and_sorts() {
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
        let base = vec![
            (wide("Path"), wide(r"C:\Windows\System32")),
            (wide("WOT_AGENT_TOKEN"), wide("secret")),
            (wide("wot_state_dir"), wide(r"C:\old")),
            (wide("WOT_BRAIN_ADDR"), wide("127.0.0.1:9443")),
            (wide("ALPHA"), wide("1")),
        ];
        let set = vec![
            ("WOT_STATE_DIR".to_owned(), wide(r"C:\new\state")),
            ("WOT_LOCAL_STORE_DIR".to_owned(), wide(r"C:\new\store")),
        ];
        let remove = ["wot_agent_token", "WOT_BRAIN_ADDR"];

        let block = build_windows_env_block_wide(&base, &set, &remove).unwrap();
        assert!(block.ends_with(&[0, 0]), "must end with double NUL");
        let entries: Vec<String> = block[..block.len() - 2]
            .split(|&c| c == 0)
            .map(|slice| String::from_utf16(slice).unwrap())
            .collect();
        assert_eq!(
            entries,
            vec![
                "ALPHA=1".to_owned(),
                r"Path=C:\Windows\System32".to_owned(),
                r"WOT_LOCAL_STORE_DIR=C:\new\store".to_owned(),
                r"WOT_STATE_DIR=C:\new\state".to_owned(),
            ]
        );

        // Empty env block is still double-NUL terminated.
        let empty = build_windows_env_block_wide(&[], &[], &[]).unwrap();
        assert_eq!(empty, vec![0, 0]);
    }
}
