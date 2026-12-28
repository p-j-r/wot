//! `wot-node` — the trusted compute-host daemon (§5.1, §13, §14.1–14.2, §22.1).
//!
//! Reads `config/node.toml`, loads the machine device key + optional `exec_signing_key`,
//! connects to the brain over TLS 1.3 mTLS pinned to `brain_ed25519_pubkey`, performs the
//! `machine_hello` (`purge_epoch` scrub), starts the quota poller and local `sccache` proxy,
//! and services framed control requests on stdin/stdout (§2.2 port protocol) until EOF.

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use wot_cache_mount::WorkspaceMode;
#[cfg(unix)]
use wot_cache_mount::sccache_proxy::BuildContext;
use wot_model::DelegationGrant;
use wot_proto::{
    Frame, FrameLimits, MachineCapability, ObjectId, WireErrorCode, WireOp, WireReply, WireRequest,
    read_frame,
};
use wot_node::{MtlsBrainClient, NodeConfig, WotNode, WsOpenParams};

#[derive(Debug, Parser)]
#[command(name = "wot-node", about = "Wot compute-host cache, workspace, and sandbox daemon")]
struct Cli {
    /// Path to `config/node.toml`.
    #[arg(long, default_value_os_t = wot_node::default_node_config_path())]
    config: PathBuf,

    /// Machine capabilities granted at pairing (`host`, `sign_results`).
    #[arg(long = "cap", value_delimiter = ',')]
    caps: Vec<String>,

    /// Perform `machine_hello` (`purge_epoch` sync), print `disk_stat`, and exit.
    #[arg(long)]
    hello_only: bool,
}

fn parse_caps(raw: &[String], has_exec_key: bool) -> Vec<MachineCapability> {
    if raw.is_empty() {
        let mut v = vec![MachineCapability::Host];
        if has_exec_key {
            v.push(MachineCapability::SignResults);
        }
        return v;
    }
    raw.iter()
        .filter_map(|s| match s.trim() {
            "host" => Some(MachineCapability::Host),
            "sign_results" => Some(MachineCapability::SignResults),
            _ => None,
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let cfg = NodeConfig::from_toml_file(&cli.config)?;
    let device_key = wot_node::signer::load_signing_key(&cfg.device_key_path)?;
    let brain_pubkey = cfg.pinned_brain_pubkey()?;
    let caps = parse_caps(&cli.caps, cfg.exec_signing_key_path.is_some());

    let client = Arc::new(MtlsBrainClient::new(
        &cfg.brain_addr,
        &device_key,
        &cfg.machine_id,
        brain_pubkey,
    )?);
    let node = Arc::new(WotNode::open(cfg.clone(), caps, client)?);
    let scrub = node.machine_hello().await?;

    if cli.hello_only {
        let stat = node.disk_stat()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "machine_id": stat.machine,
                "local_purge_epoch": stat.local_purge_epoch,
                "cache_bytes": stat.cache_bytes,
                "bytes_free": stat.bytes_free,
                "scrubbed": scrub.purged_ids.len(),
            }))?
        );
        return Ok(());
    }

    let _poller = node.spawn_quota_poller();

    #[cfg(unix)]
    let _sccache_srv = {
        if let Some(parent) = cfg.sccache_sock.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let proxy = Arc::new(
            node.sccache_proxy_for_job(ObjectId::ZERO, BuildContext::AGENT)?,
        );
        wot_cache_mount::serve_unix(proxy, &cfg.sccache_sock)?
    };

    let mut stdin = io::stdin().lock();
    let mut stdout = BufWriter::new(io::stdout().lock());
    let limits = FrameLimits::default();

    while let Some(frame) = read_frame(&mut stdin, limits)? {
        let req: WireRequest = match frame.header_as() {
            Ok(r) => r,
            Err(e) => {
                let err = e.to_wire_error();
                let reply: WireReply<serde_json::Value> = WireReply::err("", err);
                Frame::from_header(&reply, Vec::new(), limits)?.write_to(&mut stdout, limits)?;
                stdout.flush()?;
                continue;
            }
        };
        let req_id = req.req_id.clone();
        let reply_frame = dispatch_op(&node, req, &frame.raw_payload, limits).await;
        match reply_frame {
            Ok(f) => f.write_to(&mut stdout, limits)?,
            Err(e) => {
                let reply: WireReply<serde_json::Value> =
                    WireReply::err_code(&req_id, e.wire_code(), e.to_string());
                Frame::from_header(&reply, Vec::new(), limits)?.write_to(&mut stdout, limits)?;
            }
        }
        stdout.flush()?;
    }

    Ok(())
}

fn parse_ws_open_grant(grant: serde_json::Value) -> Result<DelegationGrant, wot_node::NodeError> {
    serde_json::from_value(grant).map_err(|e| wot_node::NodeError::Wire {
        code: WireErrorCode::GrantDenied,
        message: format!("invalid DelegationGrant in ws_open: {e}"),
    })
}

async fn dispatch_op(
    node: &WotNode,
    req: WireRequest,
    raw_payload: &[u8],
    limits: FrameLimits,
) -> Result<Frame, wot_node::NodeError> {
    let req_id = req.req_id.clone();
    let val = match req.op {
        WireOp::MachineHello { .. } => {
            let rep = node.machine_hello().await?;
            serde_json::json!({
                "local_purge_epoch": rep.new_epoch,
                "purged_ids": rep.purged_ids.len(),
            })
        }
        WireOp::WsOpen {
            repo,
            base_rev,
            paths,
            grant,
        } => {
            let grant = parse_ws_open_grant(grant)?;
            let res = node
                .ws_open(WsOpenParams {
                    repo,
                    base_rev,
                    paths,
                    grant,
                    mode: WorkspaceMode::AgentManaged,
                    ..WsOpenParams::default()
                })
                .await?;
            serde_json::to_value(res).map_err(|e| wot_node::NodeError::Object(e.to_string()))?
        }
        WireOp::WsSnapshot { ws_id } => {
            let res = node.ws_snapshot(&ws_id)?;
            serde_json::to_value(res).map_err(|e| wot_node::NodeError::Object(e.to_string()))?
        }
        WireOp::WsUsage { ws_id } => {
            let r = node.ws_usage(&ws_id)?;
            serde_json::json!({
                "overlay_bytes": r.overlay_bytes,
                "scratch_bytes": r.scratch_bytes,
                "soft_exceeded": r.soft_exceeded,
            })
        }
        WireOp::WsSleep { ws_id } => {
            node.ws_sleep(&ws_id)?;
            serde_json::json!({ "ok": true })
        }
        WireOp::WsWake { ws_id } => {
            let mount_path = node.ws_wake(&ws_id).await?;
            serde_json::json!({ "mount_path": mount_path })
        }
        WireOp::WsSync { ws_id, target_rev } => {
            let res = node.ws_sync(&ws_id, target_rev, None).await?;
            serde_json::to_value(res).map_err(|e| wot_node::NodeError::Object(e.to_string()))?
        }
        WireOp::WsClose { ws_id, discard } => {
            node.ws_close(&ws_id, discard)?;
            serde_json::json!({ "ok": true })
        }
        WireOp::DiskStat { .. } => {
            let st = node.disk_stat()?;
            serde_json::to_value(st).map_err(|e| wot_node::NodeError::Object(e.to_string()))?
        }
        WireOp::EvictCache { target_bytes, .. } => {
            let freed = node.evict_cache(target_bytes)?;
            serde_json::json!({ "freed_bytes": freed })
        }
        WireOp::ExecRun {
            action_cbor,
            timeout_s,
            ..
        } => {
            use base64::Engine as _;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(action_cbor.as_bytes())
                .map_err(|e| wot_node::NodeError::Object(format!("bad base64 action_cbor: {e}")))?;
            let wot_model::WotObject::Action(action) =
                wot_model::WotObject::from_cbor_bytes(&raw)
                    .map_err(|e| wot_node::NodeError::Object(e.to_string()))?
            else {
                return Err(wot_node::NodeError::Object("expected Action CBOR object".into()));
            };
            let res = node.exec_run(&action, timeout_s, true).await?;
            let cbor = res
                .to_cbor_value()
                .encode()
                .map_err(|e| wot_node::NodeError::Object(e.to_string()))?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&cbor);
            serde_json::json!({ "signed_action_result_cbor_b64": b64 })
        }
        WireOp::SccacheGet {
            key_hex,
            input_root,
        } => {
            if !(8..=128).contains(&key_hex.len())
                || !key_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(wot_node::NodeError::Wire {
                    code: WireErrorCode::PathInvalid,
                    message: "invalid sccache `key_hex`".into(),
                });
            }
            match node.shared_sccache().get(&input_root, &key_hex) {
                Some(bytes) => {
                    let reply = WireReply::ok(
                        &req_id,
                        serde_json::json!({
                            "hit": true,
                            "bytes": bytes.len(),
                        }),
                    );
                    return Ok(Frame::from_header(&reply, bytes, limits)?);
                }
                None => serde_json::json!({ "hit": false }),
            }
        }
        WireOp::SccachePut {
            key_hex,
            input_root,
            acl_domain_hash,
            data_b64,
            ..
        } => {
            if !(8..=128).contains(&key_hex.len())
                || !key_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(wot_node::NodeError::Wire {
                    code: WireErrorCode::PathInvalid,
                    message: "invalid sccache `key_hex`".into(),
                });
            }
            let domain = acl_domain_hash.or(input_root).unwrap_or(ObjectId::ZERO);
            let bytes: Vec<u8> = if !raw_payload.is_empty() {
                raw_payload.to_vec()
            } else if let Some(b64_str) = data_b64 {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(b64_str.as_bytes())
                    .map_err(|e| wot_node::NodeError::Wire {
                        code: WireErrorCode::PathInvalid,
                        message: format!("invalid data_b64: {e}"),
                    })?
            } else {
                Vec::new()
            };
            node.shared_sccache()
                .put(&domain, &key_hex, &bytes)
                .map_err(wot_node::NodeError::CacheMount)?;
            serde_json::json!({
                "stored": true,
                "bytes": bytes.len(),
                "acl_domain_hash": domain,
            })
        }
        other => {
            let reply: WireReply<serde_json::Value> = WireReply::err_code(
                &req_id,
                WireErrorCode::NotFound,
                format!("unsupported node op: {other:?}"),
            );
            return Ok(Frame::from_header(&reply, Vec::new(), limits)?);
        }
    };
    let reply = WireReply::ok(&req_id, val);
    Ok(Frame::from_header(&reply, Vec::new(), limits)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wot_node::{InProcessBrainClient, LoopbackBrain};
    use wot_proto::ObjectId;

    fn test_node(td: &std::path::Path) -> WotNode {
        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let key_path = td.join("device.key");
        std::fs::write(&key_path, key.to_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cfg = NodeConfig {
            machine_id: "m1".into(),
            brain_addr: "127.0.0.1:0".into(),
            brain_ed25519_pubkey: String::new(),
            device_key_path: key_path,
            exec_signing_key_path: None,
            staging_dir: td.join("staging"),
            scratch_dir: td.join("scratch"),
            cache_dir: td.join("cache"),
            sccache_sock: td.join("sccache.sock"),
            cache_max_bytes: 16 << 20,
            workspace_soft_bytes: 4 << 20,
            workspace_hard_bytes: 8 << 20,
            quota_poll_ms: 1000,
            real_git_bin: PathBuf::from("git"),
            workspaces_dir: Some(td.join("ws")),
            protected_paths: Vec::new(),
        };
        let brain = Arc::new(LoopbackBrain::new());
        let client = Arc::new(InProcessBrainClient::new(brain));
        WotNode::open(cfg, [MachineCapability::Host], client).unwrap()
    }

    #[tokio::test]
    async fn ws_open_malformed_grant_fails_closed_with_grant_denied() {
        let td = tempfile::tempdir().unwrap();
        let node = test_node(td.path());

        for bad_grant in [
            serde_json::Value::Null,
            serde_json::json!("full_user_grant"),
            serde_json::json!({ "unexpected": true }),
        ] {
            let req = WireRequest::new(
                "req-bad-grant",
                None,
                WireOp::WsOpen {
                    repo: "app".into(),
                    base_rev: ObjectId::ZERO,
                    paths: None,
                    grant: bad_grant,
                },
            );
            let err = dispatch_op(&node, req, &[], FrameLimits::default())
                .await
                .unwrap_err();
            assert_eq!(err.wire_code(), WireErrorCode::GrantDenied);
        }
        assert!(node.cache().registered_workspaces().is_empty());
    }
}
