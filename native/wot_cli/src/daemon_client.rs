//! Client for `wot _daemon` over `ws_daemon.sock` / Windows named pipe + `0600` cookie,
//! plus the `wot _daemon` server entrypoint (`daemon_client.rs`, §5.1, §8.2, §21.2, §24.2).

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wot_model::SessionContext;
use wot_proto::{WireErrorCode, WireOp, WsCmdAction};
use wot_workstation::{
    IpcClient, IpcEndpoint, RemoteBrain, ScmServer, TlsBrainClient, WorkspaceRegistration,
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
    let scm_handle = ScmServer::start(Arc::clone(&daemon), caller, brain, token).await?;

    tokio::signal::ctrl_c().await?;

    ws_handle.shutdown().await;
    scm_handle.shutdown().await;
    Ok(())
}

/// Re-register workspaces from `<state_dir>/workspaces.json` so `wot _daemon` remembers opened
/// checkouts across restarts.
pub fn register_persisted_workspaces(daemon: &WorkstationDaemon, cfg: &WorkstationConfig) {
    let store = daemon.local_store();
    for entry in load_workspace_registry(cfg) {
        if !entry.ws_root.exists() {
            continue;
        }
        let persisted = wot_workstation::daemon::read_persisted_workspace_runtime(
            store.as_ref(),
            &entry.ws_id,
        )
        .ok()
        .flatten();
        let (unmounted_prefixes, acl_deny_prefixes, symlink_fallbacks, main_seq, sparse_paths) =
            if let Some(rt) = persisted {
                (
                    if entry.unmounted_prefixes.is_empty() {
                        rt.unmounted_prefixes
                    } else {
                        entry.unmounted_prefixes.clone()
                    },
                    if entry.acl_deny_prefixes.is_empty() {
                        rt.acl_deny_prefixes
                    } else {
                        entry.acl_deny_prefixes.clone()
                    },
                    if entry.symlink_fallbacks.is_empty() {
                        rt.symlink_fallbacks
                    } else {
                        entry.symlink_fallbacks.clone()
                    },
                    entry.main_seq.max(rt.main_seq),
                    entry.sparse_paths.clone().or(rt.sparse_paths),
                )
            } else {
                (
                    entry.unmounted_prefixes.clone(),
                    entry.acl_deny_prefixes.clone(),
                    entry.symlink_fallbacks.clone(),
                    entry.main_seq,
                    entry.sparse_paths.clone(),
                )
            };
        let base_entries = wot_workstation::daemon::scan_existing_base_entries(
            store.as_ref(),
            &entry.ws_id,
            &entry.repo_id,
            &entry.ws_root,
            sparse_paths.as_deref(),
            &unmounted_prefixes,
            &acl_deny_prefixes,
        )
        .unwrap_or_default();
        let reg = WorkspaceRegistration {
            ws_id: entry.ws_id,
            repo_id: entry.repo_id,
            ws_root: entry.ws_root,
            sparse_paths,
            unmounted_prefixes,
            acl_deny_prefixes,
            scratch_paths: entry.scratch_paths,
            base_entries,
            symlink_fallbacks,
            main_seq,
        };
        let _ = daemon.register_workspace(reg);
    }
}

/// Optional helper to compute default local workspace store path inside `.wot-ws/`.
#[must_use]
pub fn plain_local_store_dir(ws_root: &Path) -> PathBuf {
    ws_root.join(wot_model::SENTINEL_WOT_WS).join("local_store")
}
