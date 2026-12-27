//! Client for `wot _daemon` over `ws_daemon.sock` / Windows named pipe + `0600` cookie,
//! plus the `wot _daemon` server entrypoint (`daemon_client.rs`, §5.1, §8.2, §21.2, §24.2).

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wot_model::SessionContext;
use wot_proto::{WireErrorCode, WireOp, WsCmdAction};
use wot_workstation::{
    ActivityTracker, IpcClient, IpcEndpoint, IpcReplyFrame, RemoteBrain, ScmServer,
    TlsBrainClient, WorkspaceRegistration, WorkstationConfig, WorkstationDaemon,
    read_workspace_marker,
};

use crate::{
    CliError, build_caller_session, load_workspace_registry, split_embedded_three_part,
    suggested_next_command,
    auth::load_stored_session,
    local_mode::plain_config_for_workspace,
};

/// Arguments accepted by hidden `wot _daemon` entrypoint.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct DaemonArgs {
    /// Exit cleanly after this many idle seconds with zero active IPC requests (`0` disables).
    #[arg(long, value_name = "SECS")]
    pub idle_timeout_secs: Option<u64>,
    /// Register and scope the daemon to a standalone plain workspace at `PATH`.
    #[arg(long, value_name = "PATH")]
    pub plain_ws: Option<PathBuf>,
}

fn current_agent_token_from_env() -> Option<String> {
    env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty())
}

fn default_plain_idle_secs() -> u64 {
    env::var("WOT_PLAIN_DAEMON_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30)
}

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
            let idle_secs = env::var("WOT_DAEMON_IDLE_SECS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&v| v > 0);
            spawn_background_daemon(cfg, config_path, None, idle_secs)?;
            let deadline = Instant::now() + Duration::from_millis(3000);
            while Instant::now() < deadline {
                if client.is_reachable(cfg) {
                    return Ok(client);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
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

    /// Connect to or lazily auto-start a short-idle-timeout `wot _daemon` scoped to a standalone
    /// plain workspace at `ws_root` (`WOT-BUG-3`).
    pub async fn connect_or_start_plain(
        plain_cfg: &WorkstationConfig,
        config_path: Option<&Path>,
        ws_root: &Path,
        auto_start: bool,
    ) -> Result<Self, CliError> {
        let client = Self::for_config(plain_cfg);
        if client.is_reachable(plain_cfg) {
            return Ok(client);
        }
        let no_auto = env::var("WOT_NO_AUTO_DAEMON").is_ok_and(|v| v == "1" || v == "true");
        if auto_start && !no_auto {
            let idle_secs = Some(default_plain_idle_secs());
            spawn_background_daemon(plain_cfg, config_path, Some(ws_root), idle_secs)?;
            let deadline = Instant::now() + Duration::from_millis(3500);
            while Instant::now() < deadline {
                if client.is_reachable(plain_cfg) {
                    return Ok(client);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        Err(CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!(
                "Cannot connect to local workstation daemon ({}).",
                describe_endpoint(&client.endpoint)
            ),
            vec![format!("cookie: {}", plain_cfg.cookie_path().display())],
            "wot _daemon",
        ))
    }

    /// Whether the daemon cookie + endpoint are currently reachable.
    #[must_use]
    pub fn is_reachable(&self, cfg: &WorkstationConfig) -> bool {
        if !cfg.cookie_path().exists() {
            return false;
        }
        wot_workstation::is_endpoint_reachable(&self.endpoint)
    }

    /// Invoke `WireOp::WsCmd { action, args }` on `wot _daemon`, forwarding `WOT_AGENT_TOKEN`
    /// if set in the client process environment.
    pub async fn ws_cmd(
        &self,
        action: WsCmdAction,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, CliError> {
        let agent_token = current_agent_token_from_env();
        let reply = self
            .ipc
            .call_with_payload(WireOp::WsCmd { action, args }, Vec::new(), agent_token)
            .await?
            .reply;
        if !reply.ok {
            let err = reply.err.unwrap_or_else(|| {
                wot_proto::WireError::new(
                    WireErrorCode::BrainUnreachable,
                    "daemon returned an unknown error",
                )
            });
            let (reason, mut context, embedded_next) = split_embedded_three_part(&err.msg);
            context.push(format!("daemon: {}", describe_endpoint(&self.endpoint)));
            let next = embedded_next.unwrap_or_else(|| suggested_next_command(err.code, &err.msg));
            return Err(CliError::from_wire(err.code, reason, context, next));
        }
        Ok(reply.data.unwrap_or(serde_json::Value::Null))
    }

    /// Invoke `WireOp::ApiCall` with optional binary payload, forwarding `WOT_AGENT_TOKEN` if set.
    pub async fn api_call(
        &self,
        method: &str,
        args: serde_json::Value,
        raw_payload: Vec<u8>,
    ) -> Result<IpcReplyFrame, CliError> {
        let agent_token = current_agent_token_from_env();
        let resp = self
            .ipc
            .api_call(method, args, raw_payload, agent_token)
            .await?;
        if !resp.reply.ok {
            let err = resp.reply.err.unwrap_or_else(|| {
                wot_proto::WireError::new(
                    WireErrorCode::BrainUnreachable,
                    "daemon api_call returned an unknown error",
                )
            });
            let (reason, mut context, embedded_next) = split_embedded_three_part(&err.msg);
            context.push(format!("daemon: {}", describe_endpoint(&self.endpoint)));
            let next = embedded_next.unwrap_or_else(|| suggested_next_command(err.code, &err.msg));
            return Err(CliError::from_wire(err.code, reason, context, next));
        }
        Ok(resp)
    }

    /// Invoke `WireOp::StoreVerify` on an already-running `wot _daemon`, forwarding
    /// `WOT_AGENT_TOKEN` if set (so the daemon rejects agent tokens fail-closed).
    pub async fn store_verify(&self, op: WireOp) -> Result<serde_json::Value, CliError> {
        let agent_token = current_agent_token_from_env();
        let reply = self
            .ipc
            .call_with_payload(op, Vec::new(), agent_token)
            .await?
            .reply;
        if !reply.ok {
            let err = reply.err.unwrap_or_else(|| {
                wot_proto::WireError::new(
                    WireErrorCode::BrainUnreachable,
                    "daemon store_verify returned an unknown error",
                )
            });
            let (reason, mut context, embedded_next) = split_embedded_three_part(&err.msg);
            context.push(format!("daemon: {}", describe_endpoint(&self.endpoint)));
            let next = embedded_next.unwrap_or_else(|| suggested_next_command(err.code, &err.msg));
            return Err(CliError::from_wire(err.code, reason, context, next));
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
    plain_ws: Option<&Path>,
    idle_timeout_secs: Option<u64>,
) -> Result<(), CliError> {
    let exe = env::current_exe()?;
    let mut args: Vec<OsString> = Vec::new();
    let mut envs_set: Vec<(String, OsString)> = Vec::new();
    let mut envs_remove: Vec<&str> = Vec::new();

    if let Some(p) = config_path {
        args.push(OsString::from("--config"));
        args.push(p.as_os_str().to_os_string());
    }
    args.push(OsString::from("_daemon"));
    if let Some(ws_root) = plain_ws {
        args.push(OsString::from("--plain-ws"));
        args.push(ws_root.as_os_str().to_os_string());
        envs_remove.push("WOT_BRAIN_ADDR");
    } else if let Some(ref addr) = cfg.workstation.brain_addr {
        envs_set.push(("WOT_BRAIN_ADDR".to_owned(), OsString::from(addr)));
    }
    if let Some(secs) = idle_timeout_secs.filter(|&v| v > 0) {
        args.push(OsString::from("--idle-timeout-secs"));
        args.push(OsString::from(secs.to_string()));
    }
    envs_set.push((
        "WOT_STATE_DIR".to_owned(),
        cfg.state_dir().into_os_string(),
    ));
    envs_set.push((
        "WOT_LOCAL_STORE_DIR".to_owned(),
        cfg.resolved_local_store_dir().into_os_string(),
    ));
    envs_remove.push("WOT_AGENT_TOKEN");

    let map_err = |e: std::io::Error| {
        CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("Failed to auto-start 'wot _daemon': {e}"),
            Vec::new(),
            "wot _daemon",
        )
    };

    #[cfg(windows)]
    {
        wot_workstation::spawn_detached_no_inherit(&exe, &args, &envs_set, &envs_remove)
            .map_err(map_err)?;
    }
    #[cfg(not(windows))]
    {
        let mut cmd = Command::new(exe);
        cmd.args(&args);
        for (k, v) in &envs_set {
            cmd.env(k, v);
        }
        for k in &envs_remove {
            cmd.env_remove(k);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn().map_err(map_err)?;
    }
    Ok(())
}

/// Entrypoint for `wot _daemon`: opens `WorkstationDaemon` (single-writer `local_store`),
/// re-registers persisted workspaces (or a `--plain-ws`), binds `ws_daemon.sock` and `scm.sock`,
/// and serves until interrupted or idle timeout (§5.1, §8.2, §21.2).
pub async fn run_daemon_server(
    mut cfg: WorkstationConfig,
    daemon_args: DaemonArgs,
) -> Result<(), CliError> {
    if let Some(ref ws_root) = daemon_args.plain_ws {
        let marker = read_workspace_marker(ws_root);
        cfg = plain_config_for_workspace(&cfg, ws_root, marker.as_ref());
    }
    let stored = load_stored_session(&cfg).ok().flatten();
    let caller: SessionContext = build_caller_session(&cfg, stored.as_ref());
    let token = stored.as_ref().map(|s| s.session_token.clone());

    let brain: Option<Arc<dyn RemoteBrain>> = if daemon_args.plain_ws.is_some() {
        None
    } else {
        match (
            cfg.workstation.brain_addr.as_deref(),
            cfg.pinned_brain_pubkey().ok(),
        ) {
            (Some(addr), Some(pk)) => match TlsBrainClient::new(addr, pk) {
                Ok(client) => Some(Arc::new(client)),
                Err(_) => None,
            },
            _ => None,
        }
    };

    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone())?);
    if let Some(ref ws_root) = daemon_args.plain_ws {
        if let Some(marker) = read_workspace_marker(ws_root) {
            let _ = daemon.register_workspace_from_marker(ws_root, &marker);
        }
    } else {
        register_persisted_workspaces(&daemon, &cfg);
    }

    let activity = Arc::new(ActivityTracker::new());
    let ws_handle = daemon
        .start_daemon_ipc_with_activity(caller.clone(), brain.clone(), Some(Arc::clone(&activity)))
        .await?;
    let scm_handle = ScmServer::start_with_activity(
        Arc::clone(&daemon),
        caller,
        brain,
        token,
        Some(Arc::clone(&activity)),
    )
    .await?;

    let idle_secs = daemon_args.idle_timeout_secs.unwrap_or_else(|| {
        env::var("WOT_DAEMON_IDLE_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    });

    if idle_secs > 0 {
        let idle_limit = Duration::from_secs(idle_secs);
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                res = tokio::signal::ctrl_c() => {
                    res?;
                    break;
                }
                _ = tick.tick() => {
                    if activity.in_flight() == 0 && activity.idle_duration() >= idle_limit {
                        break;
                    }
                }
            }
        }
    } else {
        tokio::signal::ctrl_c().await?;
    }

    ws_handle.shutdown().await;
    scm_handle.shutdown().await;
    drop(daemon);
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
