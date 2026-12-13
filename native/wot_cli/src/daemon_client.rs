//! Client for `wot _daemon` over `ws_daemon.sock` / Windows named pipe + `0600` cookie,
//! plus the `wot _daemon` server entrypoint (`daemon_client.rs`, §5.1, §8.2, §21.2, §24.2).

use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wot_cache_mount::plain::BaseEntry;
use wot_model::SessionContext;
use wot_proto::{WireErrorCode, WireOp, WsCmdAction};
use wot_workstation::ipc::{IpcHandler, IpcServer};
use wot_workstation::scm_server::{scm_blame, scm_hunk_diff, scm_revert_hunk, scm_status};
use wot_workstation::{
    IpcClient, IpcEndpoint, RemoteBrain, TlsBrainClient, WorkspaceRegistration,
    WorkstationConfig, WorkstationDaemon,
};

use crate::{
    CliError, build_caller_session, load_workspace_registry, suggested_next_command,
    auth::load_stored_session,
};

/// Client talking to `wot _daemon` via `ws_daemon.sock` / named pipe + `0600` cookie.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    ipc: IpcClient,
    endpoint: IpcEndpoint,
}

impl DaemonClient {
    /// Construct a [`DaemonClient`] for `cfg`.
    #[must_use]
    pub fn for_config(cfg: &WorkstationConfig) -> Self {
        let endpoint = cfg.daemon_endpoint();
        let ipc = IpcClient::new(endpoint.clone(), cfg.cookie_path());
        Self { ipc, endpoint }
    }

    /// Connect to an already-running `wot _daemon`, or auto-start one unless disabled via
    /// `WOT_NO_AUTO_DAEMON=1`.
    pub async fn connect_or_start(
        cfg: &WorkstationConfig,
        config_path: Option<&Path>,
        auto_start: bool,
    ) -> Result<Self, CliError> {
        let client = Self::for_config(cfg);
        if client.is_reachable(cfg) {
            return Ok(client);
        }
        let no_auto = env::var("WOT_NO_AUTO_DAEMON").is_ok_and(|v| v == "1" || v == "true");
        if auto_start && !no_auto {
            spawn_background_daemon(cfg, config_path)?;
            let deadline = Instant::now() + Duration::from_millis(2500);
            while Instant::now() < deadline {
                if client.is_reachable(cfg) {
                    return Ok(client);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        Err(CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!(
                "Cannot connect to local workstation daemon ({}).",
                describe_endpoint(&client.endpoint)
            ),
            vec![format!("cookie: {}", cfg.cookie_path().display())],
            "wot _daemon",
        ))
    }

    fn is_reachable(&self, cfg: &WorkstationConfig) -> bool {
        if !cfg.cookie_path().exists() {
            return false;
        }
        wot_workstation::is_endpoint_reachable(&self.endpoint)
    }

    /// Invoke `WireOp::WsCmd { action, args }` on `wot _daemon`.
    pub async fn ws_cmd(
        &self,
        action: WsCmdAction,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, CliError> {
        let reply = self.ipc.call(WireOp::WsCmd { action, args }).await?;
        if !reply.ok {
            let err = reply.err.unwrap_or_else(|| {
                wot_proto::WireError::new(
                    WireErrorCode::BrainUnreachable,
                    "daemon returned an unknown error",
                )
            });
            let next = suggested_next_command(err.code, &err.msg);
            return Err(CliError::from_wire(
                err.code,
                err.msg,
                vec![format!("daemon: {}", describe_endpoint(&self.endpoint))],
                next,
            ));
        }
        Ok(reply.data.unwrap_or(serde_json::Value::Null))
    }
}

fn describe_endpoint(ep: &IpcEndpoint) -> String {
    match ep {
        IpcEndpoint::UnixSocket(p) => p.display().to_string(),
        IpcEndpoint::WindowsNamedPipe(name) => name.clone(),
    }
}

fn spawn_background_daemon(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
) -> Result<(), CliError> {
    let exe = env::current_exe()?;
    let mut cmd = Command::new(exe);
    if let Some(p) = config_path {
        cmd.arg("--config").arg(p);
    }
    cmd.arg("_daemon")
        .env("WOT_LOCAL_STORE_DIR", cfg.resolved_local_store_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(ref addr) = cfg.workstation.brain_addr {
        cmd.env("WOT_BRAIN_ADDR", addr);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW (0x0800_0000) | DETACHED_PROCESS (0x0000_0008)
        cmd.creation_flags(0x0800_0000 | 0x0000_0008);
    }
    cmd.spawn().map_err(|e| {
        CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("Failed to auto-start 'wot _daemon': {e}"),
            Vec::new(),
            "wot _daemon",
        )
    })?;
    Ok(())
}

/// Entrypoint for `wot _daemon`: opens `WorkstationDaemon` (single-writer `local_store`),
/// re-registers persisted workspaces, binds `ws_daemon.sock` and `scm.sock`, and serves until
/// interrupted (§5.1, §8.2, §21.2).
pub async fn run_daemon_server(cfg: WorkstationConfig) -> Result<(), CliError> {
    let stored = load_stored_session(&cfg).ok().flatten();
    let caller: SessionContext = build_caller_session(&cfg, stored.as_ref());
    let token = stored.as_ref().map(|s| s.session_token.clone());

    let brain: Option<Arc<dyn RemoteBrain>> = match (
        cfg.workstation.brain_addr.as_deref(),
        cfg.pinned_brain_pubkey().ok(),
    ) {
        (Some(addr), Some(pk)) => match TlsBrainClient::new(addr, pk) {
            Ok(client) => Some(Arc::new(client)),
            Err(_) => None,
        },
        _ => None,
    };

    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone())?);
    register_persisted_workspaces(&daemon, &cfg);

    let ws_handle = daemon.start_daemon_ipc(caller.clone(), brain.clone()).await?;
    let scm_cookie = cfg.cookie_path();
    let scm_daemon = Arc::clone(&daemon);
    let scm_caller = caller;
    let scm_brain = brain;
    let scm_tok = token;
    let scm_handler: IpcHandler = Arc::new(move |_peer, req| {
        let d = Arc::clone(&scm_daemon);
        let c = scm_caller.clone();
        let b = scm_brain.clone();
        let tok = scm_tok.clone();
        Box::pin(async move {
            let req_id = req.req_id.clone();
            let res: wot_workstation::Result<serde_json::Value> = match req.op {
                WireOp::ScmStatus { ws_root } => {
                    scm_status(&d, &c, b.as_deref(), tok.as_deref(), Path::new(&ws_root))
                        .await
                        .and_then(|r| Ok(serde_json::to_value(r)?))
                }
                WireOp::ScmHunkDiff { ws_root, path } => {
                    scm_hunk_diff(&d, &c, Path::new(&ws_root), &path)
                        .and_then(|r| Ok(serde_json::to_value(r)?))
                }
                WireOp::ScmRevertHunk {
                    ws_root,
                    path,
                    hunk_idx,
                } => scm_revert_hunk(&d, &c, Path::new(&ws_root), &path, hunk_idx)
                    .and_then(|r| Ok(serde_json::to_value(r)?)),
                WireOp::ScmBlame { ws_root, path } => {
                    scm_blame(&d, &c, Path::new(&ws_root), &path)
                        .and_then(|r| Ok(serde_json::to_value(r)?))
                }
                other => Err(wot_workstation::WorkstationError::domain(
                    WireErrorCode::PathInvalid,
                    format!("unsupported operation on scm.sock: {other:?}"),
                )),
            };
            match res {
                Ok(v) => wot_proto::WireReply::ok(req_id, v),
                Err(e) => wot_proto::WireReply::err(req_id, e.to_wire()),
            }
        })
    });
    let scm_handle = IpcServer::start_reusing_cookie(cfg.scm_endpoint(), scm_cookie, scm_handler).await?;

    tokio::signal::ctrl_c().await?;

    ws_handle.shutdown().await;
    scm_handle.shutdown().await;
    Ok(())
}

/// Re-register workspaces from `<state_dir>/workspaces.json` so `wot _daemon` remembers opened
/// checkouts across restarts.
pub fn register_persisted_workspaces(daemon: &WorkstationDaemon, cfg: &WorkstationConfig) {
    for entry in load_workspace_registry(cfg) {
        if !entry.ws_root.exists() {
            continue;
        }
        let base_entries = scan_existing_base_entries(&entry.ws_root);
        let reg = WorkspaceRegistration {
            ws_id: entry.ws_id,
            repo_id: entry.repo_id,
            ws_root: entry.ws_root,
            sparse_paths: entry.sparse_paths,
            unmounted_prefixes: Vec::new(),
            acl_deny_prefixes: Vec::new(),
            scratch_paths: entry.scratch_paths,
            base_entries,
            symlink_fallbacks: Vec::new(),
            main_seq: entry.main_seq,
        };
        let _ = daemon.register_workspace(reg);
    }
}

fn scan_existing_base_entries(_ws_root: &Path) -> BTreeMap<String, BaseEntry> {
    // Daemon's snapshot_working_copy uses base_entries against active tip_rev.tree; starting with
    // empty base_entries or populated on first sync/switch safely detects disk modifications.
    BTreeMap::new()
}

/// Optional helper to compute default local workspace store path inside `.wot-ws/`.
#[must_use]
pub fn plain_local_store_dir(ws_root: &Path) -> PathBuf {
    ws_root.join(wot_model::SENTINEL_WOT_WS).join("local_store")
}
