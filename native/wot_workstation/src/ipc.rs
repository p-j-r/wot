//! Cross-platform local IPC (`ws_daemon.sock`, `scm.sock` on Unix; per-user named pipes
//! `\\.\pipe\wot-<user>` on Windows) verified by peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`
//! on Unix, owner SID on Windows) PLUS a `0600` local random cookie (§5.1, §8.2, §15, §21.2).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use wot_proto::{
    Frame, FrameError, FrameLimits, WireError, WireErrorCode, WireOp, WireReply, WireRequest,
    try_decode_frame,
};

use crate::{BoxFuture, Result, WorkstationError};

/// Endpoint for local workstation daemon or `scm-server` IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcEndpoint {
    /// Unix domain socket path (`ws_daemon.sock` or `scm.sock`).
    UnixSocket(PathBuf),
    /// Windows per-user named pipe (`\\.\pipe\wot-<user>` or `\\.\pipe\wot-scm-<user>`).
    WindowsNamedPipe(String),
}

impl IpcEndpoint {
    /// Default daemon endpoint (`ws_daemon.sock` on Unix, `\\.\pipe\wot-<user>` on Windows).
    #[must_use]
    pub fn for_daemon(state_dir: &Path, user: &str) -> Self {
        #[cfg(windows)]
        {
            let sanitized = sanitize_pipe_component(user);
            let _ = state_dir;
            Self::WindowsNamedPipe(format!(r"\\.\pipe\wot-{sanitized}"))
        }
        #[cfg(not(windows))]
        {
            let _ = user;
            Self::UnixSocket(state_dir.join("ws_daemon.sock"))
        }
    }

    /// Default `scm-server` endpoint (`scm.sock` on Unix, `\\.\pipe\wot-scm-<user>` on Windows).
    #[must_use]
    pub fn for_scm(state_dir: &Path, user: &str) -> Self {
        #[cfg(windows)]
        {
            let sanitized = sanitize_pipe_component(user);
            let _ = state_dir;
            Self::WindowsNamedPipe(format!(r"\\.\pipe\wot-scm-{sanitized}"))
        }
        #[cfg(not(windows))]
        {
            let _ = user;
            Self::UnixSocket(state_dir.join("scm.sock"))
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
    f.write_all(cookie.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, cookie_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(cookie_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(cookie)
}

/// Read an existing local IPC cookie file (rejecting missing or overly permissive Unix modes).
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

/// Request handler signature for [`IpcServer`].
pub type IpcHandler = Arc<
    dyn Fn(PeerIdentity, WireRequest) -> BoxFuture<'static, WireReply<serde_json::Value>>
        + Send
        + Sync,
>;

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

    /// Bind and serve `endpoint`, reusing an existing valid cookie at `cookie_path` if present
    /// (for secondary endpoints like `scm.sock` sharing `daemon.cookie`), or generating one if absent.
    pub async fn start_reusing_cookie(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        let cookie = match read_cookie_file(&cookie_path) {
            Ok(existing) => existing,
            Err(_) => generate_and_write_cookie(&cookie_path)?,
        };
        Self::start_with_cookie_value(endpoint, cookie_path, cookie, PeerPolicy::CurrentUser, handler)
            .await
    }

    /// Bind and serve `endpoint` with an explicit [`PeerPolicy`].
    pub async fn start_with_policy(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        policy: PeerPolicy,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        let cookie = generate_and_write_cookie(&cookie_path)?;
        Self::start_with_cookie_value(endpoint, cookie_path, cookie, policy, handler).await
    }

    async fn start_with_cookie_value(
        endpoint: IpcEndpoint,
        cookie_path: PathBuf,
        cookie: String,
        policy: PeerPolicy,
        handler: IpcHandler,
    ) -> Result<IpcServerHandle> {
        let (tx, rx) = oneshot::channel();
        let join = match &endpoint {
            IpcEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    let _ = fs::remove_file(path);
                    let listener = tokio::net::UnixListener::bind(path)?;
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                    let cookie_arc = Arc::new(cookie);
                    tokio::spawn(run_unix_accept_loop(listener, cookie_arc, policy, handler, rx))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, policy, handler, rx, cookie);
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
                    let pipe = pipe_name.clone();
                    let cookie_arc = Arc::new(cookie);
                    tokio::spawn(run_windows_pipe_loop(pipe, cookie_arc, handler, rx))
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, policy, handler, rx, cookie);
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
        let cookie = read_cookie_file(&self.cookie_path)?;
        self.call_with_token(Some(cookie), op).await
    }

    /// Send one [`WireOp`] with an explicit optional token (used by tests to verify missing/bad
    /// cookies are rejected).
    pub async fn call_with_token(
        &self,
        token: Option<String>,
        op: WireOp,
    ) -> Result<WireReply<serde_json::Value>> {
        let req_id = wot_model::ChangeId::new_v7().as_uuid().to_string();
        let req = WireRequest::new(req_id, token, op);
        let frame = Frame::from_header(&req, Vec::new(), self.limits)?;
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
                    roundtrip_stream(&mut stream, &encoded, self.limits).await
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, encoded);
                    Err(WorkstationError::Ipc {
                        code: WireErrorCode::BrainUnreachable,
                        msg: "Unix sockets are unsupported on this platform".into(),
                    })
                }
            }
            IpcEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
                        .open(pipe_name)
                        .map_err(|e| WorkstationError::Ipc {
                            code: WireErrorCode::BrainUnreachable,
                            msg: format!("failed to open named pipe `{pipe_name}`: {e}"),
                        })?;
                    roundtrip_stream(&mut client, &encoded, self.limits).await
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, encoded);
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
) -> Result<WireReply<serde_json::Value>> {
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
    Ok(reply)
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: PeerIdentity,
    expected_cookie: &str,
    handler: &IpcHandler,
    limits: FrameLimits,
) {
    let mut buf = Vec::new();
    while let Ok(Some(frame)) = read_async_frame(&mut stream, &mut buf, limits).await {
        let req: WireRequest = match frame.header_as() {
            Ok(r) => r,
            Err(e) => {
                let reply: WireReply<serde_json::Value> =
                    WireReply::err_code("unknown", WireErrorCode::PathInvalid, e.to_string());
                let _ = write_reply(&mut stream, &reply, limits).await;
                break;
            }
        };
        if let Err(e) = req.validate() {
            let reply: WireReply<serde_json::Value> =
                WireReply::err_code(&req.req_id, WireErrorCode::PathInvalid, e.to_string());
            let _ = write_reply(&mut stream, &reply, limits).await;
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
            let _ = write_reply(&mut stream, &reply, limits).await;
            break;
        }
        let reply = handler(peer.clone(), req).await;
        if write_reply(&mut stream, &reply, limits).await.is_err() {
            break;
        }
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &WireReply<serde_json::Value>,
    limits: FrameLimits,
) -> std::result::Result<(), FrameError> {
    let frame = Frame::from_header(reply, Vec::new(), limits)?;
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

#[cfg(unix)]
async fn run_unix_accept_loop(
    listener: tokio::net::UnixListener,
    cookie: Arc<String>,
    policy: PeerPolicy,
    handler: IpcHandler,
    mut shutdown: oneshot::Receiver<()>,
) {
    let limits = FrameLimits::default();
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
                let cookie_c = Arc::clone(&cookie);
                let handler_c = Arc::clone(&handler);
                tokio::spawn(async move {
                    handle_connection(stream, peer, &cookie_c, &handler_c, limits).await;
                });
            }
        }
    }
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
    pipe_name: String,
    cookie: Arc<String>,
    handler: IpcHandler,
    mut shutdown: oneshot::Receiver<()>,
) {
    use tokio::net::windows::named_pipe::ServerOptions;
    let limits = FrameLimits::default();
    let Ok(mut server) = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)
    else {
        return;
    };

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            res = server.connect() => {
                if res.is_err() {
                    break;
                }
                let connected = server;
                server = match ServerOptions::new()
                    .reject_remote_clients(true)
                    .create(&pipe_name)
                {
                    Ok(next) => next,
                    Err(_) => break,
                };
                let Ok(peer) = verify_windows_pipe_peer(&connected) else {
                    drop(connected);
                    continue;
                };
                let cookie_c = Arc::clone(&cookie);
                let handler_c = Arc::clone(&handler);
                tokio::spawn(async move {
                    handle_connection(connected, peer, &cookie_c, &handler_c, limits).await;
                });
            }
        }
    }
}

#[cfg(windows)]
fn verify_windows_pipe_peer(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<PeerIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, RevertToSelf,
    };

    unsafe {
        let mut proc_token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut proc_token) == 0 {
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: "OpenProcessToken failed".into(),
            });
        }
        let mut proc_len = 0u32;
        GetTokenInformation(proc_token, TokenUser, std::ptr::null_mut(), 0, &mut proc_len);
        let mut proc_buf = vec![0u8; proc_len as usize];
        let ok = GetTokenInformation(
            proc_token,
            TokenUser,
            proc_buf.as_mut_ptr().cast(),
            proc_len,
            &mut proc_len,
        );
        if ok == 0 {
            CloseHandle(proc_token);
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: "GetTokenInformation failed for process".into(),
            });
        }
        let proc_sid: PSID = (*(proc_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid;

        // Verify pipe kernel object owner SID and impersonated client token SID.
        let mut pipe_owner: PSID = std::ptr::null_mut();
        let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
        let sec_rc = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut pipe_owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if sec_rc != 0 || EqualSid(pipe_owner, proc_sid) == 0 {
            if !sd.is_null() {
                LocalFree(sd);
            }
            CloseHandle(proc_token);
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: "named pipe owner SID mismatch".into(),
            });
        }
        if !sd.is_null() {
            LocalFree(sd);
        }

        if ImpersonateNamedPipeClient(pipe.as_raw_handle()) == 0 {
            CloseHandle(proc_token);
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: "ImpersonateNamedPipeClient failed".into(),
            });
        }
        let mut client_token: HANDLE = std::ptr::null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut client_token);
        RevertToSelf();
        if opened == 0 {
            CloseHandle(proc_token);
            return Err(WorkstationError::Ipc {
                code: WireErrorCode::Unauthenticated,
                msg: "OpenThreadToken failed for named pipe client".into(),
            });
        }
        let mut cli_len = 0u32;
        GetTokenInformation(client_token, TokenUser, std::ptr::null_mut(), 0, &mut cli_len);
        let mut cli_buf = vec![0u8; cli_len as usize];
        let cli_ok = GetTokenInformation(
            client_token,
            TokenUser,
            cli_buf.as_mut_ptr().cast(),
            cli_len,
            &mut cli_len,
        );
        let same_sid = cli_ok != 0
            && EqualSid(
                (*(cli_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid,
                proc_sid,
            ) != 0;
        CloseHandle(client_token);
        CloseHandle(proc_token);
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
        let sock = td.path().join("ws_daemon.sock");
        let cookie = td.path().join("daemon.cookie");

        let handler: IpcHandler = Arc::new(|_peer, req| {
            Box::pin(async move { WireReply::ok(req.req_id, json!({"pong": true})) })
        });

        let srv = IpcServer::start(
            IpcEndpoint::UnixSocket(sock.clone()),
            cookie.clone(),
            Arc::clone(&handler),
        )
        .await
        .unwrap();

        let client = IpcClient::new(IpcEndpoint::UnixSocket(sock.clone()), &cookie);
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
}
