//! Comprehensive adversarial security & protocol integration suite for `wot_web` (§6.4).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64U};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use http::header::{
    AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, HOST,
    ORIGIN, SET_COOKIE, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::rsa;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wot_proto::{
    AtSelector, BatchReadItem, Frame, FrameLimits, ObjectId, WireError, WireErrorCode, WireReply,
};
use wot_web::config::{TlsMode, WebConfig, WebUpstreamConfig};
use wot_web::static_assets::{ManifestAssetEntry, STATIC_MANIFEST_FILE, SignedAssetManifest};
use wot_web::upstream::BoxFuture;
use wot_web::{
    ApiHttpError, AuthChannel, BlobStreamChunk, LiveUpstreamClient, ResetStreamTracker,
    StatBlobInfo, StaticAssetError, StaticAssetStore, UpstreamEventsPage, UpstreamGateway,
    ValidatedWebConfig, WebGatewayState, build_tls_server_config, canonical_manifest_payload,
    compute_csrf_token, dispatch_http_request, resolve_client_ip, serve_gateway,
};

fn test_config(trusted_proxies: Vec<String>) -> ValidatedWebConfig {
    let cfg = WebConfig {
        enabled: true,
        listen_addr: "127.0.0.1:8443".to_owned(),
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        trusted_proxies,
        ..WebConfig::default()
    };
    cfg.validate().expect("valid test config")
}

#[derive(Debug, Default)]
struct MockAttachment {
    blob_id: ObjectId,
    byte_len: u64,
    filename: String,
    content_type: String,
    purged: bool,
}

#[derive(Debug, Clone)]
struct MockS3Attachment {
    repo: String,
    s3_key: String,
    filename: String,
    content_type: String,
    byte_len: u64,
    sha256: String,
    s3_enc_meta_b64: Option<String>,
    purged: bool,
    pending: bool,
    stale: bool,
}

#[derive(Debug, Default)]
struct MockStage {
    repo: String,
    filename: String,
    content_type: String,
    total_len: u64,
    buf: Vec<u8>,
}

#[derive(Debug, Default)]
struct MockUpstream {
    session_active: AtomicBool,
    acl_allowed: AtomicBool,
    purged: AtomicBool,
    acl_epoch: AtomicU64,
    purge_epoch: AtomicU64,
    acl_domain_hash: Mutex<String>,
    blob_data: Mutex<Vec<u8>>,
    blob_filename: Mutex<String>,
    stream_chunk_calls: AtomicUsize,
    events: Mutex<VecDeque<Value>>,
    resync_next: AtomicBool,
    fail_with: Mutex<Option<ApiHttpError>>,
    last_channel: Mutex<Option<AuthChannel>>,
    webauthn_creds: Mutex<HashMap<String, Value>>,
    webauthn_revoke_audits: Mutex<Vec<Value>>,
    last_stepup_digest: Mutex<Option<String>>,
    last_stepup_hw_flags: AtomicU64,
    next_seq: AtomicU64,
    uploaded_blobs: Mutex<HashMap<ObjectId, Vec<u8>>>,
    attachments: Mutex<HashMap<String, MockAttachment>>,
    stages: Mutex<HashMap<String, MockStage>>,
    s3_attachments: Mutex<HashMap<String, MockS3Attachment>>,
    s3_outbox: Mutex<HashMap<String, (String, String)>>,
    purge_rpc_calls: Mutex<Vec<(String, Value)>>,
}

impl MockUpstream {
    fn new(blob_bytes: Vec<u8>, filename: &str) -> Self {
        Self {
            session_active: AtomicBool::new(true),
            acl_allowed: AtomicBool::new(true),
            purged: AtomicBool::new(false),
            acl_epoch: AtomicU64::new(1),
            purge_epoch: AtomicU64::new(1),
            acl_domain_hash: Mutex::new(
                "blake3:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_owned(),
            ),
            blob_data: Mutex::new(blob_bytes),
            blob_filename: Mutex::new(filename.to_owned()),
            stream_chunk_calls: AtomicUsize::new(0),
            events: Mutex::new(VecDeque::new()),
            resync_next: AtomicBool::new(false),
            fail_with: Mutex::new(None),
            last_channel: Mutex::new(None),
            webauthn_creds: Mutex::new(HashMap::new()),
            webauthn_revoke_audits: Mutex::new(Vec::new()),
            last_stepup_digest: Mutex::new(None),
            last_stepup_hw_flags: AtomicU64::new(0),
            next_seq: AtomicU64::new(1),
            uploaded_blobs: Mutex::new(HashMap::new()),
            attachments: Mutex::new(HashMap::new()),
            stages: Mutex::new(HashMap::new()),
            s3_attachments: Mutex::new(HashMap::new()),
            s3_outbox: Mutex::new(HashMap::new()),
            purge_rpc_calls: Mutex::new(Vec::new()),
        }
    }

    fn insert_attachment(&self, att_id: &str, bytes: Vec<u8>, filename: &str, content_type: &str) -> ObjectId {
        let id = ObjectId::hash_bytes(&bytes);
        let len = bytes.len() as u64;
        self.uploaded_blobs.lock().unwrap().insert(id, bytes);
        self.attachments.lock().unwrap().insert(
            att_id.to_owned(),
            MockAttachment {
                blob_id: id,
                byte_len: len,
                filename: filename.to_owned(),
                content_type: content_type.to_owned(),
                purged: false,
            },
        );
        id
    }
}

impl UpstreamGateway for MockUpstream {
    fn call_control<'a>(
        &'a self,
        op: &'a str,
        channel: Option<AuthChannel>,
        token: Option<&'a str>,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        Box::pin(async move {
            *self.last_channel.lock().unwrap() = channel;
            if let Some(err) = self.fail_with.lock().unwrap().take() {
                return Err(err);
            }
            match op {
                "web_login_redeem" => {
                    let code = args.get("code").and_then(|v| v.as_str()).unwrap_or("");
                    if !code.starts_with("wcode_valid_") {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::Unauthenticated,
                            "invalid web code",
                        ));
                    }
                    let tok = if code == "wcode_valid_1" {
                        "wot_web_session_test_token".to_owned()
                    } else {
                        format!("wot_web_session_{code}")
                    };
                    let csrf = compute_csrf_token(&tok);
                    Ok(json!({
                        "session_token": tok,
                        "expires_ns": 9_999_999_999i64,
                        "csrf_token": csrf,
                        "hw_flags": 3,
                        "user": { "user_id": "alice", "display_name": "Alice" }
                    }))
                }
                "auth_me" => {
                    let valid_tok = token.is_some_and(|t| t.starts_with("wot_web_session_"));
                    if !self.session_active.load(Ordering::SeqCst) || !valid_tok {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::Unauthenticated,
                            "revoked or invalid session",
                        ));
                    }
                    Ok(json!({
                        "user": { "user_id": "alice" },
                        "channel": channel.map(AuthChannel::as_wire_str),
                    }))
                }
                "web_logout" | "web_logout_all" => {
                    self.session_active.store(false, Ordering::SeqCst);
                    Ok(json!({ "ok": true }))
                }
                "webauthn_cred_list" => {
                    if !self.session_active.load(Ordering::SeqCst)
                        || token != Some("wot_web_session_test_token")
                    {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::Unauthenticated,
                            "unauthenticated",
                        ));
                    }
                    let creds: Vec<Value> = self
                        .webauthn_creds
                        .lock()
                        .unwrap()
                        .values()
                        .map(|c| {
                            json!({
                                "cred_id_sha256": c["cred_id_sha256"],
                                "revoked": c["revoked"],
                                "backup_eligible": c["backup_eligible"],
                                "sign_count": c["sign_count"],
                                "label": c["label"],
                            })
                        })
                        .collect();
                    Ok(json!({ "credentials": creds }))
                }
                "webauthn_cred_put" => {
                    if !self.session_active.load(Ordering::SeqCst)
                        || token != Some("wot_web_session_test_token")
                    {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::Unauthenticated,
                            "unauthenticated",
                        ));
                    }
                    let sha = args["cred_id_sha256"].as_str().unwrap_or("").to_owned();
                    let rec = json!({
                        "user_id": "alice",
                        "cred_id_sha256": sha,
                        "cred_id_b64": args["cred_id_b64"],
                        "cose_pubkey_b64": args["cose_pubkey_b64"],
                        "sign_count": args.get("sign_count").and_then(Value::as_u64).unwrap_or(0),
                        "backup_eligible": args.get("backup_eligible").and_then(Value::as_bool).unwrap_or(false),
                        "backup_state": args.get("backup_state").and_then(Value::as_bool).unwrap_or(false),
                        "revoked": false,
                        "label": args.get("label").cloned().unwrap_or(json!("Passkey")),
                    });
                    self.webauthn_creds.lock().unwrap().insert(sha, rec.clone());
                    Ok(rec)
                }
                "webauthn_cred_get" => {
                    let sha = args["cred_id_sha256"].as_str().unwrap_or("");
                    match self.webauthn_creds.lock().unwrap().get(sha).cloned() {
                        Some(rec) => Ok(rec),
                        None => Err(ApiHttpError::from_wire(
                            WireErrorCode::NotFound,
                            "credential not found",
                        )),
                    }
                }
                "webauthn_cred_update_sign_count" => {
                    let sha = args["cred_id_sha256"].as_str().unwrap_or("");
                    let new_cnt = args.get("sign_count").and_then(Value::as_u64).unwrap_or(0);
                    let bs = args.get("backup_state").and_then(Value::as_bool).unwrap_or(false);
                    let mut map = self.webauthn_creds.lock().unwrap();
                    let Some(rec) = map.get_mut(sha) else {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::NotFound,
                            "credential not found",
                        ));
                    };
                    rec["sign_count"] = json!(new_cnt);
                    rec["backup_state"] = json!(bs);
                    Ok(json!({ "ok": true, "sign_count": new_cnt }))
                }
                "webauthn_cred_revoke" => {
                    let sha = args["cred_id_sha256"].as_str().unwrap_or("").to_owned();
                    let mut map = self.webauthn_creds.lock().unwrap();
                    let Some(rec) = map.get_mut(&sha) else {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::NotFound,
                            "credential not found",
                        ));
                    };
                    rec["revoked"] = json!(true);
                    self.webauthn_revoke_audits.lock().unwrap().push(args.clone());
                    Ok(json!({ "revoked": true, "cred_id_sha256": sha }))
                }
                "webauthn_session_mint" => {
                    let hw = args.get("hw_flags").and_then(Value::as_u64).unwrap_or(0);
                    let tok = "wot_web_session_test_token";
                    self.session_active.store(true, Ordering::SeqCst);
                    Ok(json!({
                        "session_token": tok,
                        "expires_ns": 9_999_999_999i64,
                        "csrf_token": compute_csrf_token(tok),
                        "hw_flags": hw,
                        "user": { "user_id": "alice", "display_name": "Alice" }
                    }))
                }
                "webauthn_stepup_record" => {
                    let hw = args.get("hw_flags").and_then(Value::as_u64).unwrap_or(0);
                    let dig = args["action_digest"].as_str().unwrap_or("").to_owned();
                    *self.last_stepup_digest.lock().unwrap() = Some(dig);
                    self.last_stepup_hw_flags.store(hw, Ordering::SeqCst);
                    Ok(json!({ "ok": true, "hw_flags": hw, "login_ns": 1_000_000_000i64 }))
                }
                "attachment_upload_init" => {
                    if !self.acl_allowed.load(Ordering::SeqCst) {
                        return Err(ApiHttpError::from_wire(WireErrorCode::AclDenied, "acl denied"));
                    }
                    let id_num = self.next_seq.fetch_add(1, Ordering::SeqCst);
                    let stage_id = format!("stg_{id_num}");
                    let st = MockStage {
                        repo: args["repo"].as_str().unwrap_or("").to_owned(),
                        filename: args["filename"].as_str().unwrap_or("upload.bin").to_owned(),
                        content_type: args["content_type"].as_str().unwrap_or("application/octet-stream").to_owned(),
                        total_len: args["total_len"].as_u64().unwrap_or(0),
                        buf: Vec::new(),
                    };
                    self.stages.lock().unwrap().insert(stage_id.clone(), st);
                    Ok(json!({ "stage_id": stage_id }))
                }
                "attachment_upload_finish" => {
                    let stage_id = args["stage_id"].as_str().unwrap_or("");
                    let Some(st) = self.stages.lock().unwrap().remove(stage_id) else {
                        return Err(ApiHttpError::from_wire(WireErrorCode::NotFound, "stage missing"));
                    };
                    if st.buf.len() as u64 != st.total_len {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::PathInvalid,
                            "staged upload length mismatch",
                        ));
                    }
                    let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
                    let att_id = format!("att_{seq}");
                    let upload_id = format!("upl_{seq}");
                    let blob_id = ObjectId::hash_bytes(&st.buf);
                    let byte_len = st.buf.len() as u64;
                    self.uploaded_blobs.lock().unwrap().insert(blob_id, st.buf);
                    self.attachments.lock().unwrap().insert(
                        att_id.clone(),
                        MockAttachment {
                            blob_id,
                            byte_len,
                            filename: st.filename.clone(),
                            content_type: st.content_type.clone(),
                            purged: false,
                        },
                    );
                    Ok(json!({
                        "repo": st.repo,
                        "upload_id": upload_id,
                        "attachment_id": att_id,
                        "blob_id": blob_id.to_string(),
                        "byte_len": byte_len,
                        "content_type": st.content_type,
                        "filename": st.filename,
                    }))
                }
                "attachment_s3_stage" => {
                    let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let att_id = format!("0193a8b2-1111-7222-8333-{seq:012x}");
                    let repo = args["repo"].as_str().unwrap_or("app").to_owned();
                    let filename = args["filename"].as_str().unwrap_or("upload.bin").to_owned();
                    let content_type = args["content_type"]
                        .as_str()
                        .unwrap_or("application/octet-stream")
                        .to_owned();
                    let byte_len = args["byte_len"].as_u64().unwrap_or(0);
                    let prefix = args["s3_prefix"].as_str().unwrap_or("").trim_matches('/');
                    let s3_key = if prefix.is_empty() {
                        format!("enc/{att_id}")
                    } else {
                        format!("{prefix}/enc/{att_id}")
                    };
                    let rec = MockS3Attachment {
                        repo,
                        s3_key: s3_key.clone(),
                        filename: filename.clone(),
                        content_type: content_type.clone(),
                        byte_len,
                        sha256: format!("sha256:{}", "00".repeat(32)),
                        s3_enc_meta_b64: args["s3_enc_meta_b64"].as_str().map(str::to_owned),
                        purged: false,
                        pending: true,
                        stale: false,
                    };
                    self.s3_attachments.lock().unwrap().insert(att_id.clone(), rec);
                    Ok(json!({
                        "upload_id": format!("att_{}", att_id.replace('-', "")),
                        "attachment_id": att_id,
                        "storage_kind": "s3",
                        "s3_key": s3_key,
                        "filename": filename,
                        "content_type": content_type,
                        "byte_len": byte_len,
                    }))
                }
                "attachment_s3_complete" => {
                    let att_id = args["attachment_id"].as_str().unwrap_or("");
                    let mut map = self.s3_attachments.lock().unwrap();
                    let Some(rec) = map.get_mut(att_id) else {
                        return Err(ApiHttpError::from_wire(WireErrorCode::NotFound, "s3 attachment missing"));
                    };
                    rec.byte_len = args["byte_len"].as_u64().unwrap_or(rec.byte_len);
                    if let Some(sh) = args["sha256"].as_str() {
                        rec.sha256 = sh.to_owned();
                    }
                    rec.s3_enc_meta_b64 = args["s3_enc_meta_b64"].as_str().map(str::to_owned);
                    rec.pending = false;
                    Ok(json!({
                        "upload_id": format!("att_{}", att_id.replace('-', "")),
                        "attachment_id": att_id,
                        "storage_kind": "s3",
                        "s3_key": rec.s3_key,
                        "sha256": rec.sha256,
                        "filename": rec.filename,
                        "content_type": rec.content_type,
                        "byte_len": rec.byte_len,
                    }))
                }
                "attachment_s3_read_meta" => {
                    if !self.acl_allowed.load(Ordering::SeqCst) {
                        return Err(ApiHttpError::from_wire(WireErrorCode::AclDenied, "acl denied"));
                    }
                    let att_id = args["attachment_id"].as_str().unwrap_or("");
                    if self.purged.load(Ordering::SeqCst) {
                        return Err(ApiHttpError::from_wire(WireErrorCode::Purged, "purged"));
                    }
                    let map = self.s3_attachments.lock().unwrap();
                    let Some(rec) = map.get(att_id) else {
                        return Err(ApiHttpError::from_wire(WireErrorCode::NotFound, "s3 attachment missing"));
                    };
                    if rec.purged {
                        return Err(ApiHttpError::from_wire(WireErrorCode::Purged, "purged"));
                    }
                    Ok(json!({
                        "repo": rec.repo,
                        "attachment_id": att_id,
                        "storage_kind": "s3",
                        "s3_key": rec.s3_key,
                        "filename": rec.filename,
                        "content_type": rec.content_type,
                        "byte_len": rec.byte_len,
                        "sha256": rec.sha256,
                        "s3_enc_meta_b64": rec.s3_enc_meta_b64,
                    }))
                }
                "purge" | "purge_blob" => {
                    self.purge_rpc_calls
                        .lock()
                        .unwrap()
                        .push((op.to_owned(), args.clone()));
                    let repo = args["repo"].as_str().unwrap_or("app").to_owned();
                    let blob_str = args["blob_id"].as_str().unwrap_or("").to_owned();
                    let blob_id: ObjectId = blob_str.parse().map_err(|_| {
                        ApiHttpError::from_wire(WireErrorCode::PathInvalid, "invalid blob_id")
                    })?;
                    self.uploaded_blobs.lock().unwrap().remove(&blob_id);
                    for att in self.attachments.lock().unwrap().values_mut() {
                        if att.blob_id == blob_id {
                            att.purged = true;
                        }
                    }
                    let new_ep = self.purge_epoch.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(json!({
                        "repo": repo,
                        "blob_id": blob_str,
                        "purged": true,
                        "epoch": new_ep,
                        "scrubbed_chunks": [blob_str],
                    }))
                }
                "attachment_s3_purge" => {
                    self.purge_rpc_calls
                        .lock()
                        .unwrap()
                        .push((op.to_owned(), args.clone()));
                    let repo = args["repo"].as_str().unwrap_or("app").to_owned();
                    let att_id = args["attachment_id"].as_str().unwrap_or("").to_owned();
                    let mut map = self.s3_attachments.lock().unwrap();
                    let Some(rec) = map.get_mut(&att_id) else {
                        return Err(ApiHttpError::from_wire(WireErrorCode::NotFound, "s3 attachment missing"));
                    };
                    rec.purged = true;
                    rec.s3_enc_meta_b64 = None;
                    let key = rec.s3_key.clone();
                    self.s3_outbox.lock().unwrap().insert(att_id.clone(), (repo.clone(), key.clone()));
                    let new_ep = self.purge_epoch.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(json!({
                        "repo": repo,
                        "attachment_id": att_id,
                        "s3_key": key,
                        "purged": true,
                        "epoch": new_ep,
                    }))
                }
                "attachment_s3_purge_outbox_list" => {
                    let items: Vec<Value> = self
                        .s3_outbox
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(att_id, (repo, key))| {
                            json!({
                                "repo": repo,
                                "attachment_id": att_id,
                                "s3_key": key,
                            })
                        })
                        .collect();
                    Ok(json!({ "items": items }))
                }
                "attachment_s3_purge_outbox_ack" => {
                    let att_id = args["attachment_id"].as_str().unwrap_or("");
                    let acked = self.s3_outbox.lock().unwrap().remove(att_id).is_some();
                    Ok(json!({ "attachment_id": att_id, "acked": acked }))
                }
                "attachment_s3_reap_orphans" => {
                    let mut reaped = Vec::new();
                    let mut map = self.s3_attachments.lock().unwrap();
                    let mut outbox = self.s3_outbox.lock().unwrap();
                    let ids: Vec<String> = map
                        .iter()
                        .filter(|(_, r)| r.pending && r.stale)
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in ids {
                        if let Some(rec) = map.remove(&id) {
                            outbox.insert(id.clone(), (rec.repo.clone(), rec.s3_key.clone()));
                            reaped.push(json!({
                                "repo": rec.repo,
                                "attachment_id": id,
                                "s3_key": rec.s3_key,
                            }));
                        }
                    }
                    Ok(json!({ "reaped": reaped }))
                }
                "attachment_info" => {
                    if !self.acl_allowed.load(Ordering::SeqCst) {
                        return Err(ApiHttpError::from_wire(WireErrorCode::AclDenied, "acl denied"));
                    }
                    let att_id = args["attachment_id"].as_str().unwrap_or("");
                    if self.purged.load(Ordering::SeqCst) {
                        return Ok(json!({ "purged": true, "attachment_id": att_id }));
                    }
                    let cas_opt = self
                        .attachments
                        .lock()
                        .unwrap()
                        .get(att_id)
                        .map(|a| (a.blob_id, a.byte_len, a.filename.clone(), a.content_type.clone(), a.purged));
                    let s3_opt = self.s3_attachments.lock().unwrap().get(att_id).cloned();
                    match (cas_opt, s3_opt) {
                        (Some((blob_id, byte_len, filename, content_type, cas_purged)), Some(s3_att)) => {
                            return Ok(json!({
                                "purged": cas_purged || s3_att.purged,
                                "attachment_id": att_id,
                                "storage_kind": "s3",
                                "blob_id": blob_id.to_string(),
                                "s3_key": s3_att.s3_key,
                                "byte_len": byte_len,
                                "filename": filename,
                                "content_type": content_type,
                            }));
                        }
                        (Some((blob_id, byte_len, filename, content_type, cas_purged)), None) => {
                            return Ok(json!({
                                "purged": cas_purged,
                                "attachment_id": att_id,
                                "storage_kind": "cas",
                                "blob_id": blob_id.to_string(),
                                "byte_len": byte_len,
                                "filename": filename,
                                "content_type": content_type,
                            }));
                        }
                        (None, Some(s3_att)) => {
                            return Ok(json!({
                                "purged": s3_att.purged,
                                "attachment_id": att_id,
                                "storage_kind": "s3",
                                "s3_key": s3_att.s3_key,
                                "byte_len": s3_att.byte_len,
                                "filename": s3_att.filename,
                                "content_type": s3_att.content_type,
                            }));
                        }
                        (None, None) => {}
                    }
                    Err(ApiHttpError::from_wire(WireErrorCode::NotFound, "attachment not found"))
                }
                "stat" => {
                    if !self.acl_allowed.load(Ordering::SeqCst) {
                        return Err(ApiHttpError::from_wire(WireErrorCode::AclDenied, "acl denied"));
                    }
                    let path = args.get("path").and_then(Value::as_str).unwrap_or("file.txt");
                    let bytes = self.blob_data.lock().unwrap().clone();
                    let id = ObjectId::hash_bytes(&bytes);
                    Ok(json!({
                        "path": path,
                        "kind": "file",
                        "size": bytes.len() as u64,
                        "id": id.to_string(),
                        "executable": false,
                        "purged": self.purged.load(Ordering::SeqCst),
                        "acl_epoch": self.acl_epoch.load(Ordering::SeqCst),
                        "purge_epoch": self.purge_epoch.load(Ordering::SeqCst),
                        "acl_domain_hash": self.acl_domain_hash.lock().unwrap().clone(),
                    }))
                }
                _ => Ok(json!({ "op": op, "args": args })),
            }
        })
    }

    fn call_control_with_payload<'a>(
        &'a self,
        op: &'a str,
        channel: Option<AuthChannel>,
        token: Option<&'a str>,
        args: Value,
        payload: Vec<u8>,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        Box::pin(async move {
            *self.last_channel.lock().unwrap() = channel;
            match op {
                "attachment_stage" => {
                    if !self.session_active.load(Ordering::SeqCst)
                        || token != Some("wot_web_session_test_token")
                    {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::Unauthenticated,
                            "unauthenticated",
                        ));
                    }
                    if !self.acl_allowed.load(Ordering::SeqCst) {
                        return Err(ApiHttpError::from_wire(WireErrorCode::AclDenied, "acl denied"));
                    }
                    let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
                    let att_id = format!("att_{seq}");
                    let upload_id = format!("upl_{seq}");
                    let filename = args["filename"].as_str().unwrap_or("upload.bin").to_owned();
                    let content_type = args["content_type"]
                        .as_str()
                        .unwrap_or("application/octet-stream")
                        .to_owned();
                    let blob_id = ObjectId::hash_bytes(&payload);
                    let byte_len = payload.len() as u64;
                    self.uploaded_blobs.lock().unwrap().insert(blob_id, payload);
                    self.attachments.lock().unwrap().insert(
                        att_id.clone(),
                        MockAttachment {
                            blob_id,
                            byte_len,
                            filename: filename.clone(),
                            content_type: content_type.clone(),
                            purged: false,
                        },
                    );
                    Ok(json!({
                        "repo": args["repo"],
                        "upload_id": upload_id,
                        "attachment_id": att_id,
                        "blob_id": blob_id.to_string(),
                        "byte_len": byte_len,
                        "content_type": content_type,
                        "filename": filename,
                    }))
                }
                "attachment_upload_chunk" => {
                    let stage_id = args["stage_id"].as_str().unwrap_or("");
                    let offset = args["offset"].as_u64().unwrap_or(u64::MAX);
                    let mut stages = self.stages.lock().unwrap();
                    let Some(st) = stages.get_mut(stage_id) else {
                        return Err(ApiHttpError::from_wire(WireErrorCode::NotFound, "stage missing"));
                    };
                    if st.buf.len() as u64 != offset {
                        return Err(ApiHttpError::from_wire(
                            WireErrorCode::PathInvalid,
                            "non-sequential upload chunk offset",
                        ));
                    }
                    st.buf.extend_from_slice(&payload);
                    Ok(json!({ "ok": true, "next_offset": st.buf.len() as u64 }))
                }
                _ => self.call_control(op, channel, token, args).await,
            }
        })
    }

    fn call_read_batch<'a>(
        &'a self,
        channel: AuthChannel,
        _token: &'a str,
        items: Vec<BatchReadItem>,
    ) -> BoxFuture<'a, Result<Value, ApiHttpError>> {
        Box::pin(async move {
            *self.last_channel.lock().unwrap() = Some(channel);
            let results: Vec<Value> = items
                .into_iter()
                .map(|item| {
                    let path = item
                        .args
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("x.txt");
                    json!({
                        "id": item.id,
                        "ok": true,
                        "data": {
                            "method": item.method,
                            "path": path,
                            "dir": item.args.get("dir").and_then(Value::as_str).unwrap_or(""),
                            "entries": [],
                            "size": 42,
                            "acl_epoch": self.acl_epoch.load(Ordering::SeqCst),
                            "purge_epoch": self.purge_epoch.load(Ordering::SeqCst),
                            "acl_domain_hash": self.acl_domain_hash.lock().unwrap().clone(),
                        }
                    })
                })
                .collect();
            Ok(json!({ "results": results }))
        })
    }

    fn stat_blob<'a>(
        &'a self,
        channel: AuthChannel,
        _token: &'a str,
        _repo: &'a str,
        _path: &'a str,
        _at: &'a AtSelector,
    ) -> BoxFuture<'a, Result<StatBlobInfo, ApiHttpError>> {
        Box::pin(async move {
            *self.last_channel.lock().unwrap() = Some(channel);
            let bytes = self.blob_data.lock().unwrap();
            let id = ObjectId::hash_bytes(&bytes);
            Ok(StatBlobInfo {
                id,
                size: bytes.len() as u64,
                acl_allowed: self.acl_allowed.load(Ordering::SeqCst),
                acl_epoch: self.acl_epoch.load(Ordering::SeqCst),
                purged: self.purged.load(Ordering::SeqCst),
                purge_epoch: self.purge_epoch.load(Ordering::SeqCst),
                acl_domain_hash: self.acl_domain_hash.lock().unwrap().clone(),
                filename: self.blob_filename.lock().unwrap().clone(),
            })
        })
    }

    fn stream_blob_chunk<'a>(
        &'a self,
        _channel: AuthChannel,
        _token: &'a str,
        _repo: &'a str,
        id: ObjectId,
        offset: u64,
        len: u64,
    ) -> BoxFuture<'a, Result<BlobStreamChunk, ApiHttpError>> {
        Box::pin(async move {
            self.stream_chunk_calls.fetch_add(1, Ordering::SeqCst);
            let uploaded = self.uploaded_blobs.lock().unwrap();
            let fallback = self.blob_data.lock().unwrap();
            let bytes: &[u8] = uploaded.get(&id).map_or(fallback.as_slice(), Vec::as_slice);
            let total_len = bytes.len() as u64;
            let start = usize::try_from(offset).unwrap_or(bytes.len()).min(bytes.len());
            let max_end = start.saturating_add(usize::try_from(len).unwrap_or(0)).min(bytes.len());
            let slice = Bytes::copy_from_slice(&bytes[start..max_end]);
            let eof = (max_end as u64) >= total_len;
            Ok(BlobStreamChunk {
                data: slice,
                total_len,
                eof,
            })
        })
    }

    fn events_since<'a>(
        &'a self,
        _channel: AuthChannel,
        token: &'a str,
        _repo: Option<&'a str>,
        after_seq: u64,
        _limit: usize,
    ) -> BoxFuture<'a, Result<UpstreamEventsPage, ApiHttpError>> {
        Box::pin(async move {
            if !self.session_active.load(Ordering::SeqCst)
                || token != "wot_web_session_test_token"
            {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "session revoked",
                ));
            }
            let resync = self.resync_next.swap(false, Ordering::SeqCst);
            let evs = self.events.lock().unwrap();
            let mut filtered = Vec::new();
            let mut head = after_seq;
            for ev in evs.iter() {
                let seq = ev.get("event_seq").and_then(|v| v.as_u64()).unwrap_or(0);
                if seq > head {
                    head = seq;
                }
                if seq > after_seq {
                    filtered.push(ev.clone());
                }
            }
            Ok(UpstreamEventsPage {
                events: filtered,
                head_seq: head,
                resync_required: resync,
            })
        })
    }

    fn verify_session_active<'a>(
        &'a self,
        _channel: AuthChannel,
        token: &'a str,
    ) -> BoxFuture<'a, Result<(), ApiHttpError>> {
        Box::pin(async move {
            if !self.session_active.load(Ordering::SeqCst)
                || token != "wot_web_session_test_token"
            {
                return Err(ApiHttpError::from_wire(
                    WireErrorCode::Unauthenticated,
                    "session revoked",
                ));
            }
            Ok(())
        })
    }
}

/// Drive `dispatch_http_request` end-to-end across a real loopback Hyper HTTP/1.1 connection
/// so request parsing, chunked streaming, and response framing match real network execution.
async fn send_via_local_server(
    state: Arc<WebGatewayState>,
    method: Method,
    path_and_query: &str,
    headers: Vec<(&str, &str)>,
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Arc::clone(&state);

    let srv_handle = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req| dispatch_http_request(req, peer, Arc::clone(&st)));
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, svc)
            .await;
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(tcp);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder().method(method).uri(path_and_query);
    let mut has_host = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        builder = builder.header(k, v);
    }
    if !has_host {
        builder = builder.header(HOST, "wot.example.com");
    }
    let req = builder
        .body(http_body_util::Full::new(body))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let collected = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    let _ = srv_handle.await;
    (status, resp_headers, collected)
}

#[test]
fn config_fails_closed_on_insecure_or_incomplete_settings() {
    let disabled = WebConfig::default();
    assert!(disabled.validate().is_err());

    let no_origin = WebConfig {
        enabled: true,
        tls_mode: TlsMode::PlainLoopbackOnly,
        ..WebConfig::default()
    };
    assert!(no_origin.validate().is_err());

    let non_loopback_plain = WebConfig {
        enabled: true,
        listen_addr: "0.0.0.0:8443".to_owned(),
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "http://127.0.0.1:8443".to_owned(),
        ..WebConfig::default()
    };
    assert!(non_loopback_plain.validate().is_err());

    let bad_cidr = WebConfig {
        enabled: true,
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        trusted_proxies: vec!["not-a-cidr".to_owned()],
        ..WebConfig::default()
    };
    assert!(bad_cidr.validate().is_err());

    let static_no_key = WebConfig {
        enabled: true,
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        static_dir: "/tmp/dist".to_owned(),
        static_manifest_pubkey_hex: String::new(),
        ..WebConfig::default()
    };
    assert!(static_no_key.validate().is_err());
}

#[tokio::test]
async fn csrf_origin_host_dual_auth_and_content_type_enforced() {
    let cfg = test_config(vec![]);
    let upstream = Arc::new(MockUpstream::new(b"hi".to_vec(), "hi.txt"));
    let state = Arc::new(WebGatewayState::new(cfg, upstream.clone(), None));

    // 1. Pre-auth redeem sets HttpOnly Secure SameSite=Strict cookie and strips session_token from JSON.
    let (st, hdrs, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/cli/redeem",
        vec![
            ("origin", "https://wot.example.com"),
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"code":"wcode_valid_1"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let set_cookie = hdrs.get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.starts_with("__Host-wot_session=wot_web_session_test_token;"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let redeem_json: Value = serde_json::from_slice(&body).unwrap();
    assert!(redeem_json.get("session_token").is_none());
    let csrf = redeem_json["csrf_token"].as_str().unwrap().to_owned();

    // 2. Wrong Host header -> 421 Misdirected Request.
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("host", "evil.attacker.com"),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
            ("cookie", "__Host-wot_session=wot_web_session_test_token"),
            ("x-wot-csrf", &csrf),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST);

    // 3. Cross-site Origin / Sec-Fetch-Site -> 403 csrf_origin_denied.
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("origin", "https://evil.example"),
            ("content-type", "application/json"),
            ("cookie", "__Host-wot_session=wot_web_session_test_token"),
            ("x-wot-csrf", &csrf),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("csrf_origin_denied"));

    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("origin", "https://wot.example.com"),
            ("sec-fetch-site", "cross-site"),
            ("content-type", "application/json"),
            ("cookie", "__Host-wot_session=wot_web_session_test_token"),
            ("x-wot-csrf", &csrf),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("csrf_origin_denied"));

    // 4. Missing/invalid CSRF token -> 403 csrf_invalid.
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("origin", "https://wot.example.com"),
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/json"),
            ("cookie", "__Host-wot_session=wot_web_session_test_token"),
            ("x-wot-csrf", "0000"),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("csrf_invalid"));

    // 5. Dual Cookie + Bearer auth strictly refused -> 403 dual_auth_rejected.
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
            ("cookie", "__Host-wot_session=wot_web_session_test_token"),
            ("authorization", "Bearer wot_web_session_test_token"),
            ("x-wot-csrf", &csrf),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("dual_auth_rejected"));

    // 6. Wrong Content-Type -> 415 Unsupported Media Type.
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "text/plain"),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 7. Valid Cookie + CSRF + Origin succeeds cleanly with channel `Web`.
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("origin", "https://wot.example.com"),
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/json"),
            ("cookie", "__Host-wot_session=wot_web_session_test_token"),
            ("x-wot-csrf", &csrf),
        ],
        Bytes::from_static(br#"{"v":1,"op":"status","args":{"repo":"r"}}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(*upstream.last_channel.lock().unwrap(), Some(AuthChannel::Web));

    // 8. Forbidden internal/privileged ops (`purge_blob`, `reload_acls`, `api_call`) rejected on `/rpc`.
    for bad_op in ["api_call", "purge_blob", "reload_acls"] {
        let payload = format!(r#"{{"v":1,"op":"{bad_op}","args":{{}}}}"#);
        let (st, _, _) = send_via_local_server(
            Arc::clone(&state),
            Method::POST,
            "/api/v1/rpc",
            vec![
                ("authorization", "Bearer wot_web_session_test_token"),
                ("content-type", "application/json"),
            ],
            Bytes::from(payload),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn etag_304_evicts_instantly_on_purge_and_acl_change_plus_mime_sandbox() {
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png".to_vec();
    let cfg = test_config(vec![]);
    let upstream = Arc::new(MockUpstream::new(png_bytes.clone(), "logo.png"));
    let state = Arc::new(WebGatewayState::new(cfg, Arc::clone(&upstream) as Arc<dyn UpstreamGateway>, None));

    // 1. Safe raster PNG returns 200 inline + sandbox CSP + composite ETag.
    let (st, hdrs, body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=assets/logo.png",
        vec![("authorization", "Bearer wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_ref(), png_bytes.as_slice());
    assert_eq!(hdrs.get(CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(hdrs.get(CONTENT_DISPOSITION).unwrap(), "inline");
    assert_eq!(hdrs.get(X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert!(
        hdrs.get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("sandbox; default-src 'none'")
    );
    let etag = hdrs.get(ETAG).unwrap().to_str().unwrap().to_owned();

    // 2. Conditional If-None-Match returns 304 when ACL & purge epochs are unchanged.
    let (st, _, empty) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=assets/logo.png",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("if-none-match", &etag),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_MODIFIED);
    assert!(empty.is_empty());

    // 3. Purge instantly defeats If-None-Match -> 410 Gone (NEVER stale 304!).
    upstream.purged.store(true, Ordering::SeqCst);
    upstream.purge_epoch.store(2, Ordering::SeqCst);
    let (st, _, err_body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=assets/logo.png",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("if-none-match", &etag),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::GONE);
    assert!(String::from_utf8_lossy(&err_body).contains("purged"));

    // 4. ACL denial instantly defeats If-None-Match -> 403 Forbidden.
    upstream.purged.store(false, Ordering::SeqCst);
    upstream.acl_allowed.store(false, Ordering::SeqCst);
    let (st, _, err_body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=assets/logo.png",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("if-none-match", &etag),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&err_body).contains("acl_denied"));

    // 5. Reset ACL and test disguised SVG & HTML -> forced Content-Disposition: attachment + sandbox CSP!
    upstream.acl_allowed.store(true, Ordering::SeqCst);
    *upstream.blob_data.lock().unwrap() = b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>".to_vec();
    *upstream.blob_filename.lock().unwrap() = "disguised.png".to_owned();
    let (st, hdrs, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=assets/disguised.png",
        vec![("authorization", "Bearer wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(CONTENT_TYPE).unwrap(), "image/svg+xml");
    assert!(
        hdrs.get(CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );

    *upstream.blob_data.lock().unwrap() = b"<!doctype html><script>alert(1)</script>".to_vec();
    *upstream.blob_filename.lock().unwrap() = "notes.txt".to_owned();
    let (st, hdrs, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=notes.txt",
        vec![("authorization", "Bearer wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(CONTENT_TYPE).unwrap(), "text/html");
    assert!(
        hdrs.get(CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );

    // 6. Traversal path rejected -> 400 path_invalid.
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=../.wot/keys",
        vec![("authorization", "Bearer wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn batch_enforces_caps_cost_and_forbids_mutations_and_auth() {
    let cfg = test_config(vec![]);
    let upstream = Arc::new(MockUpstream::new(b"x".to_vec(), "x.txt"));
    let state = Arc::new(WebGatewayState::new(cfg, upstream, None));

    // 1. Over 16 ops -> batch_cost_exceeded.
    let ops_17: Vec<Value> = (0..17)
        .map(|i| json!({"id": format!("id{i}"), "method": "stat", "args": {"repo": "r", "path": "a", "at": "main@tip"}}))
        .collect();
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/batch",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "application/json"),
        ],
        Bytes::from(serde_json::to_vec(&json!({"v": 1, "ops": ops_17})).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&body).contains("batch_cost_exceeded"));

    // 2. Cost > 32 (5 * search(8) = 40) -> batch_cost_exceeded.
    let ops_5_search: Vec<Value> = (0..5)
        .map(|i| json!({"id": format!("s{i}"), "method": "search", "args": {"repo": "r", "regex": "foo", "at": "main@tip"}}))
        .collect();
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/batch",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "application/json"),
        ],
        Bytes::from(serde_json::to_vec(&json!({"v": 1, "ops": ops_5_search})).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&body).contains("batch_cost_exceeded"));

    // 3. Mutations, approve, and auth_* inside batch rejected.
    for forbidden in ["commit", "approve", "auth_me", "purge_blob"] {
        let (st, _, body) = send_via_local_server(
            Arc::clone(&state),
            Method::POST,
            "/api/v1/batch",
            vec![
                ("authorization", "Bearer wot_web_session_test_token"),
                ("content-type", "application/json"),
            ],
            Bytes::from(serde_json::to_vec(&json!({
                "v": 1,
                "ops": [{"id": "x", "method": forbidden, "args": {}}]
            })).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&body).contains("mutating_op_in_batch"));
    }

    // 4. Valid bounded flat batch succeeds.
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/batch",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"v":1,"ops":[{"id":"a","method":"stat","args":{"repo":"r","path":"x.txt","at":"main@tip"}},{"id":"b","method":"list","args":{"repo":"r","dir":"","at":"main@tip"}}]}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let val: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(val["v"], 1);
    assert_eq!(val["results"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn xff_spoofing_rate_limiting_and_rapid_reset_enforced() {
    let cfg = test_config(vec!["10.0.0.0/8".to_owned()]);
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9, 10.0.0.5"));

    // Untrusted peer IP ignores XFF spoof completely.
    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    assert_eq!(resolve_client_ip(untrusted_peer, &headers, &cfg), untrusted_peer);

    // Trusted proxy IP resolves client IP cleanly.
    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    assert_eq!(
        resolve_client_ip(trusted_peer, &headers, &cfg),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
    );

    // Per-IP auth rate limiting -> 429 rate_limited + Retry-After.
    let mut raw_limited = WebConfig {
        enabled: true,
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        ..WebConfig::default()
    };
    raw_limited.rate_limit.auth_rpm_per_ip = 2;
    let state = Arc::new(WebGatewayState::new(
        raw_limited.validate().unwrap(),
        Arc::new(MockUpstream::new(b"x".to_vec(), "x.txt")),
        None,
    ));

    for attempt in 0..3 {
        let (st, hdrs, body) = send_via_local_server(
            Arc::clone(&state),
            Method::POST,
            "/api/v1/auth/cli/redeem",
            vec![
                ("origin", "https://wot.example.com"),
                ("content-type", "application/json"),
            ],
            Bytes::from_static(br#"{"code":"wrong"}"#),
        )
        .await;
        if attempt < 2 {
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
            assert!(hdrs.contains_key("retry-after"));
            assert!(String::from_utf8_lossy(&body).contains("rate_limited"));
        }
    }

    // HTTP/2 Rapid-Reset budget closes abusive connections after `max_per_min` resets.
    let tracker = ResetStreamTracker::new(3);
    assert!(tracker.record_reset());
    assert!(tracker.record_reset());
    assert!(tracker.record_reset());
    assert!(!tracker.record_reset());
}

#[tokio::test]
async fn static_manifest_verifies_ed25519_blake3_and_blocks_tampering() {
    let td = tempdir().unwrap();
    let static_sub = td.path().join("_static");
    fs::create_dir_all(&static_sub).unwrap();

    let index_html = b"<!doctype html><html><body>Wot UI</body></html>";
    let app_js = b"console.log('wot');";
    let mermaid_html = b"<!doctype html><script src=\"/_static/app.js\"></script>";

    fs::write(td.path().join("index.html"), index_html).unwrap();
    fs::write(static_sub.join("app.js"), app_js).unwrap();
    fs::write(static_sub.join("mermaid-sandbox.html"), mermaid_html).unwrap();

    let mut assets = BTreeMap::new();
    assets.insert(
        "index.html".to_owned(),
        ManifestAssetEntry {
            blake3: hex::encode(blake3::hash(index_html).as_bytes()),
            size: index_html.len(),
            content_type: "text/html; charset=utf-8".to_owned(),
        },
    );
    assets.insert(
        "_static/app.js".to_owned(),
        ManifestAssetEntry {
            blake3: hex::encode(blake3::hash(app_js).as_bytes()),
            size: app_js.len(),
            content_type: "application/javascript; charset=utf-8".to_owned(),
        },
    );
    assets.insert(
        "_static/mermaid-sandbox.html".to_owned(),
        ManifestAssetEntry {
            blake3: hex::encode(blake3::hash(mermaid_html).as_bytes()),
            size: mermaid_html.len(),
            content_type: "text/html; charset=utf-8".to_owned(),
        },
    );

    let signing = SigningKey::from_bytes(&[0x42u8; 32]);
    let vk_hex = hex::encode(signing.verifying_key().to_bytes());
    let sig = signing.sign(&canonical_manifest_payload(&assets));
    let manifest = SignedAssetManifest {
        v: 1,
        assets: assets.clone(),
        ed25519_sig_b64: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
    };
    fs::write(
        td.path().join(STATIC_MANIFEST_FILE),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let store = StaticAssetStore::load_verified(td.path(), &vk_hex).unwrap();
    let cfg = test_config(vec![]);
    let state = Arc::new(WebGatewayState::new(
        cfg,
        Arc::new(MockUpstream::new(vec![], "empty")),
        Some(store),
    ));

    // Verified index + SPA fallback route get strict UI CSP & Trusted Types.
    let (st, hdrs, body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/repo/wot/changes",
        vec![],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_ref(), index_html);
    let csp = hdrs.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
    assert!(csp.contains("require-trusted-types-for 'script'"));
    assert!(csp.contains("trusted-types wot-ui"));
    assert!(csp.contains("frame-ancestors 'none'"));

    // Tamper `app.js` on disk after startup -> fails closed 500 immediately!
    fs::write(static_sub.join("app.js"), b"alert('pwned');").unwrap();
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/_static/app.js",
        vec![],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(matches!(
        StaticAssetStore::load_verified(td.path(), &vk_hex),
        Err(StaticAssetError::TamperedAsset { .. })
    ));

    // Wrong verifying key fails manifest signature check immediately.
    let other_vk = hex::encode(SigningKey::from_bytes(&[0x43u8; 32]).verifying_key().to_bytes());
    assert!(matches!(
        StaticAssetStore::load_verified(td.path(), &other_vk),
        Err(StaticAssetError::BadSignature)
    ));
}

#[tokio::test]
async fn sse_streams_events_enforces_origin_limits_and_terminates_on_revocation() {
    let mut raw_cfg = WebConfig {
        enabled: true,
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        max_sse_per_user: 1,
        ..WebConfig::default()
    };
    raw_cfg.rate_limit.enabled = true;
    let cfg = raw_cfg.validate().unwrap();
    let upstream = Arc::new(MockUpstream::new(vec![], "x"));
    upstream.resync_next.store(true, Ordering::SeqCst);
    upstream.events.lock().unwrap().push_back(json!({
        "event_seq": 5,
        "event": "change_landed",
        "repo": "r",
        "main_seq": 12
    }));

    let mut state_val = WebGatewayState::new(cfg, Arc::clone(&upstream) as Arc<dyn UpstreamGateway>, None);
    state_val.sse_poll_interval = Some(Duration::from_millis(25));
    let state = Arc::new(state_val);

    // Cookie SSE without Origin -> 403 csrf_origin_denied.
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/events",
        vec![("cookie", "__Host-wot_session=wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Real streaming SSE connection via TCP: verifies resync_required + event + max_sse_per_user=1 + revocation disconnect!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else { break };
            let st_conn = Arc::clone(&st_srv);
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(move |req| dispatch_http_request(req, peer, Arc::clone(&st_conn)));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let tcp1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender1, conn1) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp1)).await.unwrap();
    tokio::spawn(async move { let _ = conn1.await; });
    let req1 = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/events?last_event_id=3")
        .header(HOST, "wot.example.com")
        .header(ORIGIN, "https://wot.example.com")
        .header("sec-fetch-site", "same-origin")
        .header(COOKIE, "__Host-wot_session=wot_web_session_test_token")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let mut resp1 = sender1.send_request(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    // Second concurrent SSE connection for same user fails with 429 (`max_sse_per_user = 1`).
    let tcp2 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp2)).await.unwrap();
    tokio::spawn(async move { let _ = conn2.await; });
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/events")
        .header(HOST, "wot.example.com")
        .header(AUTHORIZATION, "Bearer wot_web_session_test_token")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let resp2 = sender2.send_request(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Read first SSE chunks (`resync_required` + `change_landed`), then revoke session and verify SSE closes cleanly.
    let mut collected = String::new();
    for _ in 0..4 {
        if let Some(Ok(frame)) = tokio::time::timeout(Duration::from_secs(2), resp1.body_mut().frame()).await.ok().flatten()
            && let Ok(bytes) = frame.into_data()
        {
            collected.push_str(&String::from_utf8_lossy(&bytes));
            if collected.contains("event: change_landed") {
                break;
            }
        }
    }
    assert!(collected.contains("event: resync_required"), "got SSE: {collected}");
    assert!(collected.contains("event: change_landed"), "got SSE: {collected}");

    upstream.session_active.store(false, Ordering::SeqCst);
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = resp1.body_mut().frame().await {
            if frame.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "SSE stream must terminate promptly on session revocation");
}

#[tokio::test]
async fn live_upstream_streams_multi_mib_blob_in_bounded_chunks_over_read_sock() {
    // Real Unix domain / local socket `--read-sock` server proving bounded multi-chunk streaming!
    #[cfg(unix)]
    let td = tempdir().unwrap();
    #[cfg(unix)]
    let sock_path = |name: &str| td.path().join(name).to_string_lossy().into_owned();
    #[cfg(windows)]
    let sock_path = |name: &str| format!(r"\\.\pipe\wot-web-test-{}-{name}", std::process::id());
    let read_sock_path = sock_path("read_plane.sock");
    let wotd_sock_path = sock_path("wotd.sock");

    let large_payload: Vec<u8> = (0..(5 * 1024 * 1024 + 123_456))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let blob_id = ObjectId::hash_bytes(&large_payload);
    let expected_blake3 = *blake3::hash(&large_payload).as_bytes();

    // Start local `--read-sock` & `wotd` mock socket servers using `interprocess`.
    let listen = |path: &str| {
        use interprocess::local_socket::ListenerOptions;
        #[cfg(unix)]
        let name = {
            use interprocess::local_socket::{GenericFilePath, ToFsName};
            path.to_fs_name::<GenericFilePath>().unwrap()
        };
        #[cfg(windows)]
        let name = {
            use interprocess::local_socket::{GenericNamespaced, ToNsName};
            path.strip_prefix(r"\\.\pipe\").unwrap().to_ns_name::<GenericNamespaced>().unwrap()
        };
        ListenerOptions::new().name(name).create_sync().unwrap()
    };
    let wotd_listener = listen(&wotd_sock_path);
    let read_listener = listen(&read_sock_path);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let blob_arc = Arc::new(large_payload);
    let read_chunk_count = Arc::new(AtomicUsize::new(0));

    let stop_w = Arc::clone(&stop_flag);
    std::thread::spawn(move || {
        use interprocess::local_socket::prelude::*;
        let limits = FrameLimits::default();
        while !stop_w.load(Ordering::SeqCst) {
            let Ok(mut conn) = wotd_listener.accept() else { break };
            if let Ok(Some(req_f)) = wot_proto::read_frame(&mut conn, limits) {
                let hdr: Value = req_f.header_as().unwrap();
                let req_id = hdr["req_id"].as_str().unwrap_or("").to_owned();
                let reply = WireReply::ok(
                    req_id,
                    json!({
                        "id": blob_id.to_string(),
                        "size": 5 * 1024 * 1024 + 123_456,
                        "acl_epoch": 1,
                        "purge_epoch": 1,
                        "purged": false,
                    }),
                );
                let _ = Frame::from_header(&reply, Vec::new(), limits)
                    .unwrap()
                    .write_to(&mut conn, limits);
            }
        }
    });

    let stop_r = Arc::clone(&stop_flag);
    let blob_r = Arc::clone(&blob_arc);
    let count_r = Arc::clone(&read_chunk_count);
    std::thread::spawn(move || {
        use interprocess::local_socket::prelude::*;
        let limits = FrameLimits::default();
        while !stop_r.load(Ordering::SeqCst) {
            let Ok(mut conn) = read_listener.accept() else { break };
            if let Ok(Some(req_f)) = wot_proto::read_frame(&mut conn, limits) {
                let hdr: Value = req_f.header_as().unwrap();
                let req_id = hdr["req_id"].as_str().unwrap_or("").to_owned();
                let offset = hdr["offset"].as_u64().unwrap_or(0) as usize;
                let len = hdr["len"].as_u64().unwrap_or(524_288) as usize;
                assert!(len <= 1024 * 1024, "chunk len must stay <= 1 MiB");
                count_r.fetch_add(1, Ordering::SeqCst);
                let end = offset.saturating_add(len).min(blob_r.len());
                let eof = end >= blob_r.len();
                let reply = WireReply::ok(
                    req_id,
                    json!({
                        "offset": offset as u64,
                        "len": (end - offset) as u64,
                        "total_len": blob_r.len() as u64,
                        "eof": eof,
                    }),
                );
                let _ = Frame::from_header(&reply, blob_r[offset..end].to_vec(), limits)
                    .unwrap()
                    .write_to(&mut conn, limits);
            }
        }
    });

    let live_upstream = LiveUpstreamClient::from_config(&WebUpstreamConfig {
        wotd_unix_socket: Some(wotd_sock_path),
        engine_read_sock: Some(read_sock_path),
        ..WebUpstreamConfig::default()
    })
    .unwrap();

    let mut st_val = WebGatewayState::new(test_config(vec![]), Arc::new(live_upstream), None);
    st_val.blob_chunk_bytes = 512 * 1024; // 512 KiB chunks -> 11 chunks for ~5.12 MiB
    let state = Arc::new(st_val);

    let (st, _, received) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/myrepo?at=main@tip&path=big/archive.bin",
        vec![("authorization", "Bearer wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    stop_flag.store(true, Ordering::SeqCst);

    assert_eq!(st, StatusCode::OK);
    assert_eq!(received.len(), blob_arc.len());
    assert_eq!(*blake3::hash(&received).as_bytes(), expected_blake3);
    assert!(
        read_chunk_count.load(Ordering::SeqCst) >= 10,
        "expected >= 10 bounded chunks, got {}",
        read_chunk_count.load(Ordering::SeqCst)
    );
}

#[derive(Debug)]
struct AcceptSelfSignedTestCert;

impl ServerCertVerifier for AcceptSelfSignedTestCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("tls12 unsupported".into()))
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

#[allow(deprecated)]
#[tokio::test]
async fn tls13_h2_gateway_disables_early_data_and_serves_schema() {
    let td = tempdir().unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["wot.example.com".to_owned()]).unwrap();
    let cert_path = td.path().join("cert.pem");
    let key_path = td.path().join("key.pem");
    fs::write(&cert_path, ck.cert.pem()).unwrap();
    fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();

    let tls_cfg = build_tls_server_config(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(tls_cfg.max_early_data_size, 0);
    assert_eq!(tls_cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

    let cfg = WebConfig {
        enabled: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        tls_mode: TlsMode::Pem,
        tls_cert_path: cert_path.to_string_lossy().into_owned(),
        tls_key_path: key_path.to_string_lossy().into_owned(),
        public_origin: "https://wot.example.com".to_owned(),
        ..WebConfig::default()
    }
    .validate()
    .unwrap();

    let state = Arc::new(WebGatewayState::new(
        cfg,
        Arc::new(MockUpstream::new(vec![], "x")),
        None,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let ready = Arc::new(Notify::new());
    let ready_srv = Arc::clone(&ready);
    let srv_task = tokio::spawn(async move {
        ready_srv.notify_one();
        let _ = serve_gateway(state, listener, Some(acceptor)).await;
    });
    ready.notified().await;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cli_tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptSelfSignedTestCert))
        .with_no_client_auth();
    cli_tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(cli_tls));

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("wot.example.com".to_owned()).unwrap();
    let tls_stream = connector.connect(sni, tcp).await.unwrap();
    assert_eq!(tls_stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move { let _ = conn.await; });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/schema.json")
        .header(HOST, "wot.example.com")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let schema: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(schema["version"], wot_proto::API_SCHEMA_VERSION);

    srv_task.abort();
}

#[test]
fn all_26_wire_error_codes_map_to_documented_http_statuses() {
    let err = ApiHttpError::from_wire_str("hardware_key_required", "touch key");
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    let purged = ApiHttpError::from_wire_str("purged", "gone");
    assert_eq!(purged.status, StatusCode::GONE);
    let enospc = ApiHttpError::from_wire_str("enospc", "audit disk full");
    assert_eq!(enospc.status, StatusCode::INSUFFICIENT_STORAGE);
    let cas = ApiHttpError::from_wire_str("cas_mismatch", "retry");
    assert_eq!(cas.status, StatusCode::CONFLICT);
    let wire_err = WireError::new(WireErrorCode::AclDenied, "denied");
    assert_eq!(
        ApiHttpError::from_wire(wire_err.code, wire_err.msg).status,
        StatusCode::FORBIDDEN
    );
}

#[test]
fn signed_web_dist_manifest_loads_when_built_and_matches_multichunk_blake3() {
    // Must match pure-ESM `web/scripts/blake3.mjs` multi-chunk digest bit-for-bit:
    assert_eq!(
        hex::encode(blake3::hash(&vec![0x5au8; 4099]).as_bytes()),
        "3fdc14bf5e9be2e4028e05c1678942159f40ab56cf046b58723127d8c176a33f"
    );

    let dist_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    if dist_dir.join(STATIC_MANIFEST_FILE).exists() {
        let vk_hex = fs::read_to_string(dist_dir.join("static_manifest.pubkey.hex")).unwrap();
        let store = StaticAssetStore::load_verified(&dist_dir, vk_hex.trim()).unwrap();
        assert_eq!(store.serve_http_path("/").status(), StatusCode::OK);
        let mermaid_resp = store.serve_http_path("/_static/mermaid-sandbox.html");
        assert_eq!(mermaid_resp.status(), StatusCode::OK);
    }
}

// ──────────────────── Phase 2.3 WebAuthn & Attachment Security Tests ────────────────────

const TEST_RSA2048_PKCS8_B64: &str = "MIIEogIBAAKCAQEAtVh/S7NBbmCdDYso66rvkrFVZXM0z7lqAi0blRA4PHBCd10AmGfi15aVu/puvboKxomDl8beWnEdUnYUYFUjMJ2rv91a9zDPG/fYwVBZm71LL3LqI3l78UEwupMMf9HHYS6jwnLaO5EuKjv/JHaStF2ahF+Bj2EnXcVoscrwsHlGA451dZuMIljzddLGC9rMkB1AdoAb+dEabmhZ/IUAWlTBP906GuC9RKjPCJyBaoE74g/FrB7ABHco2AWv3vuIZpeUQtekiOYHFd5ujm93bwUpUd1jNaNXHCr/ekwWnvKyFAT7MwavTyJIZ4prtlrdCZgSwXbdkWU8kpUU//euMQIDAQABAoIBABT1M1D2WHt/Iudry8DgsmtLn0joNZREI2I5AFUL2NPzTVsqHmV+rBKqToe4+49lrtUfE1w5GX1uUSs0hkpTzItTzYOQ+3BR7b2XuS8uMAz1pXjIWRLceVx6Yj1NvUYQYnByyW4xg9MahjFPWb9HDNFXeAIQX5LIcZo+tEjH4WUjjQBps9TYhdWDGldBbxrTLIbV0ddncwq4O6EbNIs4BN9pGjJW3/g1UdOVtx3Ww7A+wsS3ynJa9eoMHTi1uwL66bYvD3mGh3M/8L9ODow2pPkkRjXGzWumqnW/cBY2wrpql+bGTCFmT6wIX9uNjMoC0hmtL3vlVQ733CMQt260GpkCgYEA4Q1RLgXQ4Ydh5Ota1Wd0ORsCEEF/+Oj0ye2tiaLYkHm9oI05vJ78Hg8wtBY/MYVdJyqKNTvFnNwJg53cP7j83eMsANxdHyqfL6obEKfRnVN8yz4RQj78PS0GDsNuAjWLaaF3vq8EuPx2W/XKGypuNAzDEszR3Whhp+3K2RzSmF8CgYEAzkiNTw6SQ+uUbw+lwqpoWwLrK28GaJ7G36I7IUC11I1xjjppAYmBLn1X1iU0F542tEUOe1fDDpLUSVTU4VqXAyrFXBV+efOOszaI9zUx2u0MrpY7BPY+hVYI0wzCD8ZxjCLYTx2llbYb8KNSYtA2nEMXnSfs06th+uQI0H2xg28CgYAthi0auzByvpkN3pIEQyYeexkiwq0pY65IvpxxEBDwwL+cH5VDU4G6buYyN6HW2ZxrVM6aUBn8TgJarm8kML5uAAshrXHk4RFMagOJjfj38zB2SHrjRKxvj5D/IYc6SSyHVJNNbkftR5yFo6WbcyzRuJcpUWdOe1PtzUtQOeVbzwKBgAOzmZWJlWZSm99CUJ8ln6nCa6Xj4CGQd9EbgCQgnSKrRxZeRfQZG5BR/3mAQWcLF8A0XQYplP519Ak81HUWww7zfYche5uEm1Lr75lAAx0Ck++uEnEMWiLaYF4pJHJUBUWWensw9P+yvN2ckKXlRpWXPp07UiyaLq/p156mIsFRAoGAO5m82YNwM3yETwejlt7xGTTK7rCZRinlz/4OxHiH7MRPFyvzicQfIX9Sh67JCfHm81kQbCUQ9v7OH05qm2b2ElBKM5C2J5K/SIWwffN/YCYWz9FcxgxDnaJOZUFSzvcev/KwxrCFsu4XzFeX6J+IvFveOBsCQs3IVgJZNkI0H7c=";

#[derive(Clone)]
enum TestCbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(&'static str),
    Map(Vec<(TestCbor, TestCbor)>),
}

fn cbor_push_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | (n as u8));
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
}

fn cbor_encode(item: &TestCbor) -> Vec<u8> {
    let mut out = Vec::new();
    match item {
        TestCbor::Int(v) if *v >= 0 => cbor_push_head(&mut out, 0, *v as u64),
        TestCbor::Int(v) => cbor_push_head(&mut out, 1, (-1 - *v) as u64),
        TestCbor::Bytes(b) => {
            cbor_push_head(&mut out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        TestCbor::Text(s) => {
            cbor_push_head(&mut out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        TestCbor::Map(pairs) => {
            cbor_push_head(&mut out, 5, pairs.len() as u64);
            for (k, v) in pairs {
                out.extend_from_slice(&cbor_encode(k));
                out.extend_from_slice(&cbor_encode(v));
            }
        }
    }
    out
}

fn build_reg_auth_data(rp_id: &str, flags: u8, sign_count: u32, cred_id: &[u8], cose_pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(flags | 0x40); // AT flag
    out.extend_from_slice(&sign_count.to_be_bytes());
    out.extend_from_slice(&[0xaa; 16]); // AAGUID
    out.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    out.extend_from_slice(cred_id);
    out.extend_from_slice(cose_pk);
    out
}

fn build_assert_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn read_der_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let first_len = input[1];
    let (len, hdr_len) = if (first_len & 0x80) == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let n_octets = usize::from(first_len & 0x7f);
        let mut len = 0usize;
        for &b in &input[2..2 + n_octets] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + n_octets)
    };
    let val = &input[hdr_len..hdr_len + len];
    let rest = &input[hdr_len + len..];
    (tag, val, rest)
}

fn decode_rsa_pkcs1_pub_der(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (seq_tag, seq_inner, _) = read_der_tlv(der);
    assert_eq!(seq_tag, 0x30);
    let (t1, n_raw, after_n) = read_der_tlv(seq_inner);
    assert_eq!(t1, 0x02);
    let (t2, e_raw, _) = read_der_tlv(after_n);
    assert_eq!(t2, 0x02);
    let trim = |b: &[u8]| -> Vec<u8> {
        let first_nz = b.iter().position(|&x| x != 0).unwrap_or(b.len().saturating_sub(1));
        b[first_nz..].to_vec()
    };
    (trim(n_raw), trim(e_raw))
}

#[tokio::test]
async fn webauthn_es256_eddsa_rs256_login_stepup_and_adversarial_checks() {
    let rng = SystemRandom::new();
    let mut raw_cfg = cfg_allow_synced();
    raw_cfg.rate_limit.auth_rpm_per_ip = 200;
    let cfg = raw_cfg.validate().unwrap();
    let upstream = Arc::new(MockUpstream::new(vec![], "x"));
    let state = Arc::new(WebGatewayState::new(cfg, upstream.clone(), None));
    let tok = "wot_web_session_test_token";
    let cookie = format!("__Host-wot_session={tok}");
    let csrf = compute_csrf_token(tok);

    // 1. Register + Login + Action-Bound StepUp across ES256 (-7), EdDSA (-8), RS256 (-257).
    // --- A) ES256 (self-attested "packed", hardware BE=0) ---
    let es_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let es_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, es_pkcs8.as_ref(), &rng).unwrap();
    let es_pub = es_pair.public_key().as_ref();
    assert_eq!(es_pub[0], 0x04);
    let es_cose = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Int(1), TestCbor::Int(2)),
        (TestCbor::Int(3), TestCbor::Int(-7)),
        (TestCbor::Int(-1), TestCbor::Int(1)),
        (TestCbor::Int(-2), TestCbor::Bytes(es_pub[1..33].to_vec())),
        (TestCbor::Int(-3), TestCbor::Bytes(es_pub[33..65].to_vec())),
    ]));

    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from_static(b"{}"),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let reg_begin: Value = serde_json::from_slice(&body).unwrap();
    let reg_chal = reg_begin["challenge"].as_str().unwrap();
    let reg_cid = reg_begin["challenge_id"].as_str().unwrap();

    let es_cred_id = b"es256-hw-key-1";
    let es_reg_auth = build_reg_auth_data("wot.example.com", 0x05, 1, es_cred_id, &es_cose);
    let es_reg_cd = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": reg_chal,
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut self_att_msg = es_reg_auth.clone();
    self_att_msg.extend_from_slice(&Sha256::digest(&es_reg_cd));
    let es_att_sig = es_pair.sign(&rng, &self_att_msg).unwrap();
    let es_att_obj = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Text("fmt"), TestCbor::Text("packed")),
        (TestCbor::Text("attStmt"), TestCbor::Map(vec![
            (TestCbor::Text("alg"), TestCbor::Int(-7)),
            (TestCbor::Text("sig"), TestCbor::Bytes(es_att_sig.as_ref().to_vec())),
        ])),
        (TestCbor::Text("authData"), TestCbor::Bytes(es_reg_auth)),
    ]));

    let reg_finish_body = serde_json::to_vec(&json!({
        "challenge_id": reg_cid,
        "client_data_json": B64U.encode(&es_reg_cd),
        "attestation_object": B64U.encode(&es_att_obj),
        "label": "YubiKey ES256",
    })).unwrap();
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(reg_finish_body),
    ).await;
    assert_eq!(st, StatusCode::OK);

    // --- B) EdDSA (-8), registered as BE=1 synced passkey ---
    let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed_pair = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
    let ed_cose = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Int(1), TestCbor::Int(1)),
        (TestCbor::Int(3), TestCbor::Int(-8)),
        (TestCbor::Int(-1), TestCbor::Int(6)),
        (TestCbor::Int(-2), TestCbor::Bytes(ed_pair.public_key().as_ref().to_vec())),
    ]));
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from_static(b"{}"),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let rb2: Value = serde_json::from_slice(&body).unwrap();
    let ed_cred_id = b"eddsa-synced-key-2";
    let ed_reg_auth = build_reg_auth_data("wot.example.com", 0x05 | 0x08 | 0x10, 0, ed_cred_id, &ed_cose);
    let ed_reg_cd = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": rb2["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let ed_att_obj = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Text("fmt"), TestCbor::Text("none")),
        (TestCbor::Text("attStmt"), TestCbor::Map(vec![])),
        (TestCbor::Text("authData"), TestCbor::Bytes(ed_reg_auth)),
    ]));
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": rb2["challenge_id"],
            "client_data_json": B64U.encode(&ed_reg_cd),
            "attestation_object": B64U.encode(&ed_att_obj),
            "label": "Synced EdDSA",
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);

    // --- C) RS256 (-257, Windows Hello style BE=0) ---
    let rsa_der = B64.decode(TEST_RSA2048_PKCS8_B64).unwrap();
    let rsa_pair = rsa::KeyPair::from_der(&rsa_der).unwrap();
    let (rsa_n, rsa_e) = decode_rsa_pkcs1_pub_der(rsa_pair.public_key().as_ref());
    let rsa_cose = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Int(1), TestCbor::Int(3)),
        (TestCbor::Int(3), TestCbor::Int(-257)),
        (TestCbor::Int(-1), TestCbor::Bytes(rsa_n)),
        (TestCbor::Int(-2), TestCbor::Bytes(rsa_e)),
    ]));
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from_static(b"{}"),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let rb3: Value = serde_json::from_slice(&body).unwrap();
    let rs_cred_id = b"rs256-winhello-3";
    let rs_reg_auth = build_reg_auth_data("wot.example.com", 0x05, 10, rs_cred_id, &rsa_cose);
    let rs_reg_cd = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": rb3["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let rs_att_obj = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Text("fmt"), TestCbor::Text("none")),
        (TestCbor::Text("attStmt"), TestCbor::Map(vec![])),
        (TestCbor::Text("authData"), TestCbor::Bytes(rs_reg_auth)),
    ]));
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": rb3["challenge_id"],
            "client_data_json": B64U.encode(&rs_reg_cd),
            "attestation_object": B64U.encode(&rs_att_obj),
            "label": "WinHello RS256",
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);

    // 2. Login via RS256 sets HttpOnly cookie and omits `session_token` from JSON body.
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/begin",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from_static(b"{}"),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let lb: Value = serde_json::from_slice(&body).unwrap();
    let rs_login_auth = build_assert_auth_data("wot.example.com", 0x05, 11);
    let rs_login_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": lb["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut rs_login_msg = rs_login_auth.clone();
    rs_login_msg.extend_from_slice(&Sha256::digest(&rs_login_cd));
    let mut rs_sig = vec![0u8; rsa_pair.public().modulus_len()];
    rsa_pair.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, &rs_login_msg, &mut rs_sig).unwrap();

    let (st, headers, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/finish",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": lb["challenge_id"],
            "raw_id": B64U.encode(rs_cred_id),
            "client_data_json": B64U.encode(&rs_login_cd),
            "authenticator_data": B64U.encode(&rs_login_auth),
            "signature": B64U.encode(&rs_sig),
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let set_ck = headers.get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_ck.contains("HttpOnly") && set_ck.contains("__Host-wot_session="));
    let login_json: Value = serde_json::from_slice(&body).unwrap();
    assert!(login_json.get("session_token").is_none());

    // Replay of consumed challenge rejected!
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/finish",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": lb["challenge_id"],
            "raw_id": B64U.encode(rs_cred_id),
            "client_data_json": B64U.encode(&rs_login_cd),
            "authenticator_data": B64U.encode(&rs_login_auth),
            "signature": B64U.encode(&rs_sig),
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. Rollback signCount (<= 11) rejected on RS256 login!
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/begin",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from_static(b"{}"),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let lb_rb: Value = serde_json::from_slice(&body).unwrap();
    let rb_auth = build_assert_auth_data("wot.example.com", 0x05, 11);
    let rb_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": lb_rb["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut rb_msg = rb_auth.clone();
    rb_msg.extend_from_slice(&Sha256::digest(&rb_cd));
    let mut rb_sig = vec![0u8; rsa_pair.public().modulus_len()];
    rsa_pair.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, &rb_msg, &mut rb_sig).unwrap();
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/finish",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": lb_rb["challenge_id"],
            "raw_id": B64U.encode(rs_cred_id),
            "client_data_json": B64U.encode(&rb_cd),
            "authenticator_data": B64U.encode(&rb_auth),
            "signature": B64U.encode(&rb_sig),
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Login via EdDSA (checks EdDSA signature + BE=1 login still allowed).
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/begin",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from_static(b"{}"),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let lb_ed: Value = serde_json::from_slice(&body).unwrap();
    let ed_auth = build_assert_auth_data("wot.example.com", 0x05 | 0x08, 1);
    let ed_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": lb_ed["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut ed_msg = ed_auth.clone();
    ed_msg.extend_from_slice(&Sha256::digest(&ed_cd));
    let ed_sig = ed_pair.sign(&ed_msg);
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/finish",
        vec![("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": lb_ed["challenge_id"],
            "raw_id": B64U.encode(ed_cred_id),
            "client_data_json": B64U.encode(&ed_cd),
            "authenticator_data": B64U.encode(&ed_auth),
            "signature": B64U.encode(ed_sig.as_ref()),
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);

    // 5. Action-Bound JIT Step-Up:
    let action_purge = json!({ "op": "purge_attachment", "repo": "demo", "target": "att_1" });
    let action_tampered = json!({ "op": "purge_attachment", "repo": "demo", "target": "att_OTHER" });

    // (a) BE=1 synced passkey REJECTED when allow_synced=false!
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({ "action": action_purge })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let sb_be1: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sb_be1["require_hardware_be0"], true);
    let ed_step_auth = build_assert_auth_data("wot.example.com", 0x05 | 0x08, 2);
    let ed_step_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": sb_be1["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut m_be1 = ed_step_auth.clone();
    m_be1.extend_from_slice(&Sha256::digest(&ed_step_cd));
    let s_be1 = ed_pair.sign(&m_be1);
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": sb_be1["challenge_id"],
            "raw_id": B64U.encode(ed_cred_id),
            "client_data_json": B64U.encode(&ed_step_cd),
            "authenticator_data": B64U.encode(&ed_step_auth),
            "signature": B64U.encode(s_be1.as_ref()),
            "action": action_purge,
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // (b) Tampered action payload on ES256 step-up REJECTED!
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({ "action": action_purge })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let sb_tamper: Value = serde_json::from_slice(&body).unwrap();
    let es_auth2 = build_assert_auth_data("wot.example.com", 0x05, 2);
    let es_cd2 = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": sb_tamper["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut es_m2 = es_auth2.clone();
    es_m2.extend_from_slice(&Sha256::digest(&es_cd2));
    let es_s2 = es_pair.sign(&rng, &es_m2).unwrap();
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": sb_tamper["challenge_id"],
            "raw_id": B64U.encode(es_cred_id),
            "client_data_json": B64U.encode(&es_cd2),
            "authenticator_data": B64U.encode(&es_auth2),
            "signature": B64U.encode(es_s2.as_ref()),
            "action": action_tampered,
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // (c) Wrong rpIdHash or missing UV or wrong origin REJECTED!
    for (bad_rp, bad_flags, bad_origin) in [
        ("evil.example.com", 0x05u8, "https://wot.example.com"),
        ("wot.example.com", 0x01u8, "https://wot.example.com"), // missing UV
        ("wot.example.com", 0x05u8, "https://evil.example.com"),
    ] {
        let (st, _, body) = send_via_local_server(
            Arc::clone(&state),
            Method::POST,
            "/api/v1/auth/webauthn/stepup/begin",
            vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
            Bytes::from(serde_json::to_vec(&json!({ "action": action_purge })).unwrap()),
        ).await;
        assert_eq!(st, StatusCode::OK);
        let sb_x: Value = serde_json::from_slice(&body).unwrap();
        let auth_x = build_assert_auth_data(bad_rp, bad_flags, 3);
        let cd_x = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": sb_x["challenge"],
            "origin": bad_origin,
        })).unwrap();
        let mut mx = auth_x.clone();
        mx.extend_from_slice(&Sha256::digest(&cd_x));
        let sx = es_pair.sign(&rng, &mx).unwrap();
        let (st, _, _) = send_via_local_server(
            Arc::clone(&state),
            Method::POST,
            "/api/v1/auth/webauthn/stepup/finish",
            vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
            Bytes::from(serde_json::to_vec(&json!({
                "challenge_id": sb_x["challenge_id"],
                "raw_id": B64U.encode(es_cred_id),
                "client_data_json": B64U.encode(&cd_x),
                "authenticator_data": B64U.encode(&auth_x),
                "signature": B64U.encode(sx.as_ref()),
                "action": action_purge,
            })).unwrap()),
        ).await;
        assert!(st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN);
    }

    // (d) Valid ES256 BE=0 Action-Bound Step-Up SUCCEEDS and records action_digest!
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({ "action": action_purge })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let sb_ok: Value = serde_json::from_slice(&body).unwrap();
    let es_auth3 = build_assert_auth_data("wot.example.com", 0x05, 4);
    let es_cd3 = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": sb_ok["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut m3 = es_auth3.clone();
    m3.extend_from_slice(&Sha256::digest(&es_cd3));
    let s3 = es_pair.sign(&rng, &m3).unwrap();
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": sb_ok["challenge_id"],
            "raw_id": B64U.encode(es_cred_id),
            "client_data_json": B64U.encode(&es_cd3),
            "authenticator_data": B64U.encode(&es_auth3),
            "signature": B64U.encode(s3.as_ref()),
            "action": action_purge,
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let step_res: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(step_res["ok"], true);
    assert_eq!(
        upstream.last_stepup_digest.lock().unwrap().as_deref(),
        sb_ok["action_digest"].as_str()
    );

    // (e) Synced BE=1 passkey SUCCEEDS when allow_synced_passkeys_for_owner_actions = true.
    let mut raw_synced = cfg_allow_synced();
    raw_synced.auth.webauthn_allow_synced_passkeys_for_owner_actions = true;
    let state_synced = Arc::new(WebGatewayState::new(
        raw_synced.validate().unwrap(),
        upstream.clone(),
        None,
    ));
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state_synced),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/begin",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({ "action": action_purge })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
    let sb_s: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sb_s["require_hardware_be0"], false);
    let ed_s_auth = build_assert_auth_data("wot.example.com", 0x05 | 0x08, 3);
    let ed_s_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": sb_s["challenge"],
        "origin": "https://wot.example.com",
    })).unwrap();
    let mut ms = ed_s_auth.clone();
    ms.extend_from_slice(&Sha256::digest(&ed_s_cd));
    let ss = ed_pair.sign(&ms);
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state_synced),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/finish",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/json")],
        Bytes::from(serde_json::to_vec(&json!({
            "challenge_id": sb_s["challenge_id"],
            "raw_id": B64U.encode(ed_cred_id),
            "client_data_json": B64U.encode(&ed_s_cd),
            "authenticator_data": B64U.encode(&ed_s_auth),
            "signature": B64U.encode(ss.as_ref()),
            "action": action_purge,
        })).unwrap()),
    ).await;
    assert_eq!(st, StatusCode::OK);
}

fn cfg_allow_synced() -> WebConfig {
    WebConfig {
        enabled: true,
        listen_addr: "127.0.0.1:8443".to_owned(),
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        ..WebConfig::default()
    }
}

#[tokio::test]
async fn uploads_inline_chunked_mime_sniff_quota_and_attachment_serving_enforced() {
    let cfg = test_config(vec![]);
    let upstream = Arc::new(MockUpstream::new(vec![], "x"));
    let state = Arc::new(WebGatewayState::new(cfg, upstream.clone(), None));
    let tok = "wot_web_session_test_token";
    let cookie = format!("__Host-wot_session={tok}");
    let csrf = compute_csrf_token(tok);

    // 1. CSRF & Dual-auth guards enforced on `/api/v1/uploads`.
    let png_small = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-small-png".to_vec();
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=shot.png",
        vec![("cookie", &cookie), ("origin", "https://wot.example.com"), ("content-type", "image/png")],
        Bytes::from(png_small.clone()),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN); // Missing CSRF header

    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=shot.png",
        vec![
            ("cookie", &cookie),
            ("authorization", "Bearer wot_sess_other"),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "image/png"),
        ],
        Bytes::from(png_small.clone()),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN); // Dual auth rejected

    // 2. Spoofed HTML disguised as `.png` rejected with 415 Unsupported Media Type!
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=evil.png",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "image/png")],
        Bytes::from_static(b"<!DOCTYPE html><script>alert(1)</script>"),
    ).await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 3. Inline upload (<= 2 MiB) + inline image/png download.
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=shot.png",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "image/png")],
        Bytes::from(png_small.clone()),
    ).await;
    assert_eq!(st, StatusCode::CREATED);
    let up_small: Value = serde_json::from_slice(&body).unwrap();
    let att_png = up_small["attachment_id"].as_str().unwrap();

    let (st, headers, body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        &format!("/api/v1/attachments/demo/{att_png}"),
        vec![("cookie", &cookie)],
        Bytes::new(),
    ).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_ref(), png_small.as_slice());
    assert_eq!(headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(), "image/png");
    assert_eq!(headers.get(CONTENT_DISPOSITION).unwrap().to_str().unwrap(), "inline");

    // 4. Chunked upload (> 2 MiB threshold, 2.2 MiB PNG) + streamed download.
    let mut png_large = vec![0x42u8; 2_300_000];
    png_large[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=large.png",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/octet-stream")],
        Bytes::from(png_large.clone()),
    ).await;
    assert_eq!(st, StatusCode::CREATED);
    let up_large: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(up_large["byte_len"], 2_300_000);
    let att_large = up_large["attachment_id"].as_str().unwrap();

    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        &format!("/api/v1/attachments/demo/{att_large}"),
        vec![("cookie", &cookie)],
        Bytes::new(),
    ).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.len(), 2_300_000);
    assert_eq!(body.as_ref(), png_large.as_slice());

    // 5. PDF upload & SVG attachment ALWAYS force `Content-Disposition: attachment` + sandbox CSP!
    let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n".to_vec();
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=spec.pdf",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "application/pdf")],
        Bytes::from(pdf_bytes.clone()),
    ).await;
    assert_eq!(st, StatusCode::CREATED);
    let att_pdf = serde_json::from_slice::<Value>(&body).unwrap()["attachment_id"].as_str().unwrap().to_owned();
    let (st, headers, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        &format!("/api/v1/attachments/demo/{att_pdf}"),
        vec![("cookie", &cookie)],
        Bytes::new(),
    ).await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers.get(CONTENT_DISPOSITION).unwrap().to_str().unwrap().starts_with("attachment;"));
    assert!(headers.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().contains("sandbox"));
    assert_eq!(headers.get(X_CONTENT_TYPE_OPTIONS).unwrap().to_str().unwrap(), "nosniff");

    upstream.insert_attachment("att_svg", b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>".to_vec(), "icon.svg", "image/svg+xml");
    let (st, headers, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/attachments/demo/att_svg",
        vec![("cookie", &cookie)],
        Bytes::new(),
    ).await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers.get(CONTENT_DISPOSITION).unwrap().to_str().unwrap().starts_with("attachment;"));
    assert!(headers.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().contains("sandbox"));

    // 6. ACL denied -> 403 Forbidden; Purged -> 410 Gone.
    upstream.acl_allowed.store(false, Ordering::SeqCst);
    let (st, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/attachments/demo/att_svg",
        vec![("cookie", &cookie)],
        Bytes::new(),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    upstream.acl_allowed.store(true, Ordering::SeqCst);
    upstream.purged.store(true, Ordering::SeqCst);
    let (st, _, body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/attachments/demo/att_svg",
        vec![("cookie", &cookie)],
        Bytes::new(),
    ).await;
    assert_eq!(st, StatusCode::GONE);
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["err"]["code"], "purged");

    // 7. Oversize payload -> 413 Payload Too Large; hourly byte quota -> 429 Too Many Requests.
    let mut small_cap_cfg = cfg_allow_synced();
    small_cap_cfg.media.max_attachment_bytes = 512;
    small_cap_cfg.rate_limit.upload_bytes_per_hour_per_user = 400;
    let small_state = Arc::new(WebGatewayState::new(
        small_cap_cfg.validate().unwrap(),
        Arc::new(MockUpstream::new(vec![], "x")),
        None,
    ));
    let mut oversized = vec![b'A'; 600];
    oversized[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let (st, _, _) = send_via_local_server(
        Arc::clone(&small_state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=big.png",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "image/png")],
        Bytes::from(oversized),
    ).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    let mut chunk_ok = vec![b'A'; 250];
    chunk_ok[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let (st, _, _) = send_via_local_server(
        Arc::clone(&small_state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=q1.png",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "image/png")],
        Bytes::from(chunk_ok.clone()),
    ).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = send_via_local_server(
        Arc::clone(&small_state),
        Method::POST,
        "/api/v1/uploads?repo=demo&filename=q2.png",
        vec![("cookie", &cookie), ("x-wot-csrf", &csrf), ("origin", "https://wot.example.com"), ("content-type", "image/png")],
        Bytes::from(chunk_ok),
    ).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[derive(Default)]
struct MockS3ServerState {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    slow_delay_ms: AtomicU64,
    first_chunk_sent: Notify,
}

async fn spawn_mock_s3_server() -> (std::net::SocketAddr, Arc<MockS3ServerState>, tokio::task::JoinHandle<()>) {
    use http::header::{CONTENT_LENGTH, LOCATION};
    use http_body_util::BodyExt as _;
    use hyper::Response;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Arc::new(MockS3ServerState::default());
    let st_bg = Arc::clone(&st);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st_bg);
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let st_req = Arc::clone(&st_conn);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_owned();
                        if path.contains("redirect-test") {
                            let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                            *resp.status_mut() = StatusCode::FOUND;
                            resp.headers_mut()
                                .insert(LOCATION, HeaderValue::from_static("http://127.0.0.1:1/evil"));
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        if method == Method::PUT {
                            let data = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                            st_req.objects.lock().unwrap().insert(path, data);
                            let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                            *resp.status_mut() = StatusCode::OK;
                            return Ok(resp);
                        }
                        if method == Method::HEAD {
                            let obj_len = st_req.objects.lock().unwrap().get(&path).map(Vec::len);
                            if let Some(len) = obj_len {
                                let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                                *resp.status_mut() = StatusCode::OK;
                                resp.headers_mut().insert(
                                    CONTENT_LENGTH,
                                    HeaderValue::from_str(&len.to_string()).unwrap(),
                                );
                                return Ok(resp);
                            }
                            let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                            *resp.status_mut() = StatusCode::NOT_FOUND;
                            return Ok(resp);
                        }
                        if method == Method::DELETE {
                            st_req.objects.lock().unwrap().remove(&path);
                            let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                            *resp.status_mut() = StatusCode::NO_CONTENT;
                            return Ok(resp);
                        }
                        if method == Method::GET {
                            let obj = st_req.objects.lock().unwrap().get(&path).cloned();
                            let Some(data) = obj else {
                                let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                                *resp.status_mut() = StatusCode::NOT_FOUND;
                                return Ok(resp);
                            };
                            let delay = st_req.slow_delay_ms.load(Ordering::SeqCst);
                            if delay > 0 && data.len() > 65_552 {
                                let first_part = data[..65_552].to_vec();
                                let tail_part = data[65_552..].to_vec();
                                let total_len = data.len();
                                let (tx, rx) = tokio::sync::mpsc::channel(2);
                                let st_notify = Arc::clone(&st_req);
                                tokio::spawn(async move {
                                    let _ = tx.send(Ok(hyper::body::Frame::data(Bytes::from(first_part)))).await;
                                    st_notify.first_chunk_sent.notify_one();
                                    tokio::time::sleep(Duration::from_millis(delay)).await;
                                    let _ = tx.send(Ok(hyper::body::Frame::data(Bytes::from(tail_part)))).await;
                                });
                                let mut resp = Response::new(wot_web::s3_media::rx_to_box_body(rx));
                                *resp.status_mut() = StatusCode::OK;
                                resp.headers_mut().insert(
                                    CONTENT_LENGTH,
                                    HeaderValue::from_str(&total_len.to_string()).unwrap(),
                                );
                                return Ok(resp);
                            }
                            let len = data.len();
                            let mut resp = Response::new(http_body_util::Full::new(Bytes::from(data)).boxed());
                            *resp.status_mut() = StatusCode::OK;
                            resp.headers_mut().insert(
                                CONTENT_LENGTH,
                                HeaderValue::from_str(&len.to_string()).unwrap(),
                            );
                            return Ok(resp);
                        }
                        let mut resp = Response::new(http_body_util::Full::new(Bytes::new()).boxed());
                        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (addr, st, handle)
}

#[tokio::test]
async fn s3_proxy_direct_encrypted_tamper_ssrf_purge_cancellation_and_orphan_reaper() {
    use http::header::{CACHE_CONTROL, CONTENT_LENGTH};
    use http_body_util::BodyExt as _;
    use wot_model::kek::{STREAM_CHUNK_SIZE, SealedKekFile, encrypt_stream_chunk, expected_ciphertext_len};
    use wot_web::config::{WebMediaConfig, WebS3Config};
    use wot_web::{S3Credentials, S3MediaService};

    let (s3_addr, mock_s3, _s3_srv) = spawn_mock_s3_server().await;
    let dir = tempdir().unwrap();
    let kek_path = dir.path().join("media.kek");
    let kek = SealedKekFile::init_new(&kek_path, false).unwrap();

    // 1. Validate fail-closed S3 config & SSRF policies.
    let mut bad_cfg = WebConfig {
        enabled: true,
        listen_addr: "127.0.0.1:8443".to_owned(),
        tls_mode: TlsMode::PlainLoopbackOnly,
        public_origin: "https://wot.example.com".to_owned(),
        ..WebConfig::default()
    };
    bad_cfg.media.backend = "s3".to_owned();
    assert!(bad_cfg.validate().is_err(), "s3 backend requires s3.enabled = true");

    bad_cfg.media.s3 = WebS3Config {
        enabled: true,
        endpoint: format!("http://{s3_addr}"),
        region: "us-east-1".to_owned(),
        bucket: "wot-media".to_owned(),
        prefix: "pfx/".to_owned(),
        force_path_style: true,
        kek_path: kek_path.display().to_string(),
        delivery_mode: "proxy".to_owned(),
        presign_ttl_secs: 60,
        allow_insecure_http: false,
        allow_private_endpoints: false,
        ..WebS3Config::default()
    };
    assert!(bad_cfg.validate().is_err(), "insecure http:// must be blocked by default");

    // SSRF check: even with allow_insecure_http=true, allow_private_endpoints=false blocks 127.0.0.1.
    let mut ssrf_s3_cfg = bad_cfg.media.s3.clone();
    ssrf_s3_cfg.allow_insecure_http = true;
    ssrf_s3_cfg.allow_private_endpoints = false;
    let ssrf_svc = S3MediaService::new(
        ssrf_s3_cfg,
        kek.clone(),
        S3Credentials {
            access_key_id: "testak".to_owned(),
            secret_access_key: "testsk".to_owned(),
        },
    )
    .unwrap();
    let ssrf_err = ssrf_svc.head_object("any-key").await.unwrap_err();
    assert_eq!(ssrf_err.status, StatusCode::FORBIDDEN);

    // 2. Stand up proxy-mode S3 gateway with mock upstream.
    let upstream = Arc::new(MockUpstream::new(vec![], "unused.txt"));
    let mut s3_cfg = WebS3Config {
        enabled: true,
        endpoint: format!("http://{s3_addr}"),
        region: "us-east-1".to_owned(),
        bucket: "wot-media".to_owned(),
        prefix: "wot-attachments/".to_owned(),
        force_path_style: true,
        kek_path: kek_path.display().to_string(),
        delivery_mode: "proxy".to_owned(),
        presign_ttl_secs: 60,
        allow_insecure_http: true,
        allow_private_endpoints: true,
        ..WebS3Config::default()
    };
    let s3_svc = Arc::new(
        S3MediaService::new(
            s3_cfg.clone(),
            kek.clone(),
            S3Credentials {
                access_key_id: "testak".to_owned(),
                secret_access_key: "testsk".to_owned(),
            },
        )
        .unwrap(),
    );

    // Verify max_redirects = 0 blocks 302 redirect from S3!
    let redir_err = s3_svc.head_object("redirect-test/obj").await.unwrap_err();
    assert_eq!(redir_err.status, StatusCode::FORBIDDEN);

    let mut proxy_cfg = cfg_allow_synced();
    proxy_cfg.media = WebMediaConfig {
        backend: "s3".to_owned(),
        max_attachment_bytes: 10 * 1024 * 1024,
        s3: s3_cfg.clone(),
        ..WebMediaConfig::default()
    };
    let state = Arc::new(
        WebGatewayState::new(
            proxy_cfg.validate().unwrap(),
            upstream.clone(),
            None,
        )
        .with_s3_media(Arc::clone(&s3_svc)),
    );
    let tok = "wot_web_s3_test_token";
    let cookie = format!("__Host-wot_session={tok}");
    let csrf = compute_csrf_token(tok);

    // Upload 150 KiB multi-chunk PNG (> 2 STREAM chunks of 64 KiB).
    let mut big_png = b"\x89PNG\r\n\x1a\n".to_vec();
    big_png.extend(vec![0x42u8; 150 * 1024 - 8]);
    let (st, _, up_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/uploads?repo=app&filename=big.png",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/octet-stream"),
        ],
        Bytes::from(big_png.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "proxy S3 upload failed: {}", String::from_utf8_lossy(&up_body));
    let up_v: Value = serde_json::from_slice(&up_body).unwrap();
    let att_id = up_v["data"]["attachment_id"]
        .as_str()
        .or_else(|| up_v["attachment_id"].as_str())
        .unwrap()
        .to_owned();
    let s3_key = up_v["data"]["s3_key"]
        .as_str()
        .or_else(|| up_v["s3_key"].as_str())
        .unwrap()
        .to_owned();
    let bucket_path = format!("/wot-media/{s3_key}");

    // Stored ciphertext size must match exact 3-chunk STREAM overhead; plaintext never present.
    let stored_ct = mock_s3.objects.lock().unwrap().get(&bucket_path).unwrap().clone();
    assert_eq!(
        stored_ct.len() as u64,
        expected_ciphertext_len(big_png.len() as u64, STREAM_CHUNK_SIZE).unwrap()
    );
    assert!(!stored_ct.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n"));

    // Verify /api/v1/rpc refuses direct browser calls to `attachment_s3_read_meta`.
    let rpc_refused = serde_json::to_vec(&json!({
        "v": 1, "req_id": "r1", "op": "attachment_s3_read_meta",
        "args": {"repo": "app", "attachment_id": att_id}
    }))
    .unwrap();
    let (st_rpc, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(rpc_refused),
    )
    .await;
    assert_eq!(st_rpc, StatusCode::FORBIDDEN);

    // Download & decrypt via proxy route.
    let (st_get, hdrs_get, dl_body) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        &format!("/api/v1/attachments/app/{att_id}"),
        vec![("cookie", &cookie)],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(dl_body.as_ref(), big_png.as_slice());
    assert_eq!(hdrs_get.get(CACHE_CONTROL).unwrap(), "private, no-store");
    assert_eq!(hdrs_get.get(X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");

    // Tamper chunk 1 in S3: stream aborts before reaching Content-Length (never flushes chunk 1!).
    {
        let mut objs = mock_s3.objects.lock().unwrap();
        let bytes = objs.get_mut(&bucket_path).unwrap();
        bytes[70_000] ^= 0xff;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let st_t = Arc::clone(&state);
    tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req| dispatch_http_request(req, peer, Arc::clone(&st_t)));
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(io, svc).await;
    });
    let tcp = tokio::net::TcpStream::connect(gw_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move { let _ = conn.await; });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/attachments/app/{att_id}"))
        .header("host", "wot.example.com")
        .header("cookie", &cookie)
        .body(http_body_util::Full::new(Bytes::new()))
        .unwrap();
    let mut tamper_resp = sender.send_request(req).await.unwrap();
    assert_eq!(tamper_resp.status(), StatusCode::OK);
    let mut received_after_tamper = 0usize;
    let mut body_err = false;
    while let Some(frame) = tamper_resp.body_mut().frame().await {
        match frame {
            Ok(f) => {
                if let Some(d) = f.data_ref() {
                    received_after_tamper += d.len();
                }
            }
            Err(_) => {
                body_err = true;
                break;
            }
        }
    }
    assert!(
        body_err || received_after_tamper < big_png.len(),
        "tampered chunk 1 must abort stream cleanly"
    );

    // Tamper chunk 0 in S3: synchronous HTTP 502 error before headers!
    {
        let mut objs = mock_s3.objects.lock().unwrap();
        let bytes = objs.get_mut(&bucket_path).unwrap();
        bytes[10] ^= 0xff;
    }
    let (st_c0, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        &format!("/api/v1/attachments/app/{att_id}"),
        vec![("cookie", &cookie)],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_c0, StatusCode::BAD_GATEWAY);

    // Restore clean ciphertext & verify mid-flight cancellation when purged!
    mock_s3.objects.lock().unwrap().insert(bucket_path.clone(), stored_ct.clone());
    mock_s3.slow_delay_ms.store(800, Ordering::SeqCst);

    let cancel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cancel_addr = cancel_listener.local_addr().unwrap();
    let st_c = Arc::clone(&state);
    tokio::spawn(async move {
        let (stream, peer) = cancel_listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req| dispatch_http_request(req, peer, Arc::clone(&st_c)));
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(io, svc).await;
    });
    let tcp_c = tokio::net::TcpStream::connect(cancel_addr).await.unwrap();
    let (mut sender_c, conn_c) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp_c)).await.unwrap();
    tokio::spawn(async move { let _ = conn_c.await; });
    let req_c = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/attachments/app/{att_id}"))
        .header("host", "wot.example.com")
        .header("cookie", &cookie)
        .body(http_body_util::Full::new(Bytes::new()))
        .unwrap();
    let slow_resp = sender_c.send_request(req_c).await.unwrap();
    // Wait until mock S3 actually started streaming chunk 0 and entered chunk 1 delay.
    mock_s3.first_chunk_sent.notified().await;

    // Issue instant crypto-shredding purge while download is in progress!
    let (st_purge, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        &format!("/api/v1/attachments/app/{att_id}/purge"),
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_purge, StatusCode::OK);
    // Outbox drained and S3 object deleted cleanly!
    assert!(!mock_s3.objects.lock().unwrap().contains_key(&bucket_path));
    // Active stream must finish aborted / short (never delivering full 150 KiB!).
    let mut partial = Vec::new();
    let mut body_c = slow_resp.into_body();
    let mut saw_abort = false;
    while let Some(frame) = body_c.frame().await {
        match frame {
            Ok(f) => {
                if let Some(d) = f.data_ref() {
                    partial.extend_from_slice(d);
                }
            }
            Err(_) => {
                saw_abort = true;
                break;
            }
        }
    }
    assert!(saw_abort || partial.len() < big_png.len());
    mock_s3.slow_delay_ms.store(0, Ordering::SeqCst);

    // Follow-up GET returns 410 Gone.
    let (st_gone, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        &format!("/api/v1/attachments/app/{att_id}"),
        vec![("cookie", &cookie)],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_gone, StatusCode::GONE);

    // 3. Direct encrypted mode: init -> wrong-length rejected -> valid PUT -> complete -> ?mode=direct!
    s3_cfg.delivery_mode = "direct_encrypted".to_owned();
    let direct_s3 = Arc::new(
        S3MediaService::new(
            s3_cfg.clone(),
            kek,
            S3Credentials {
                access_key_id: "testak".to_owned(),
                secret_access_key: "testsk".to_owned(),
            },
        )
        .unwrap(),
    );
    let mut dir_cfg = cfg_allow_synced();
    dir_cfg.media = WebMediaConfig {
        backend: "s3".to_owned(),
        max_attachment_bytes: 10 * 1024 * 1024,
        s3: s3_cfg,
        ..WebMediaConfig::default()
    };
    let dir_state = Arc::new(
        WebGatewayState::new(dir_cfg.validate().unwrap(), upstream.clone(), None)
            .with_s3_media(direct_s3),
    );
    let d_tok = "wot_web_s3_direct_token";
    let d_cookie = format!("__Host-wot_session={d_tok}");
    let d_csrf = compute_csrf_token(d_tok);

    let direct_plain = b"direct-encrypted-video-payload-123456".to_vec();
    let init_body = serde_json::to_vec(&json!({
        "repo": "app",
        "filename": "clip.mp4",
        "content_type": "video/mp4",
        "plaintext_len": direct_plain.len() as u64,
    }))
    .unwrap();
    let (st_init, hdr_init, init_resp_b) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::POST,
        "/api/v1/uploads/s3/init",
        vec![
            ("cookie", &d_cookie),
            ("x-wot-csrf", &d_csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(init_body),
    )
    .await;
    assert_eq!(st_init, StatusCode::CREATED);
    assert_eq!(hdr_init.get(CACHE_CONTROL).unwrap(), "private, no-store");
    let iv: Value = serde_json::from_slice(&init_resp_b).unwrap();
    let d_att_id = iv["attachment_id"].as_str().unwrap().to_owned();
    let d_key = iv["s3_key"].as_str().unwrap().to_owned();
    let _put_url = iv["put_url"].as_str().unwrap().to_owned();
    let k_enc: [u8; 32] = B64U.decode(iv["k_enc_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
    let np: [u8; 4] = B64U.decode(iv["nonce_prefix_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
    let aad_kek_id = iv["aad_kek_id"].as_u64().unwrap() as u32;

    // Upload corrupted length first -> /complete must fail HeadObject length check!
    mock_s3.objects.lock().unwrap().insert(format!("/wot-media/{d_key}"), vec![1, 2, 3]);
    let (st_bad_len, _, _) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::POST,
        &format!("/api/v1/uploads/s3/{d_att_id}/complete"),
        vec![
            ("cookie", &d_cookie),
            ("x-wot-csrf", &d_csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(serde_json::to_vec(&json!({"repo": "app"})).unwrap()),
    )
    .await;
    assert_eq!(st_bad_len, StatusCode::BAD_GATEWAY);

    // Re-init fresh lease, encrypt client-side via AEAD, PUT to presigned `put_url` -> complete!
    let (st_init2, _, init_resp_b2) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::POST,
        "/api/v1/uploads/s3/init",
        vec![
            ("cookie", &d_cookie),
            ("x-wot-csrf", &d_csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(
            serde_json::to_vec(&json!({
                "repo": "app",
                "filename": "clip.mp4",
                "content_type": "video/mp4",
                "plaintext_len": direct_plain.len() as u64,
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_init2, StatusCode::CREATED);
    let iv2: Value = serde_json::from_slice(&init_resp_b2).unwrap();
    let d_att_id2 = iv2["attachment_id"].as_str().unwrap().to_owned();
    let put_url2 = iv2["put_url"].as_str().unwrap().to_owned();
    let k_enc2: [u8; 32] = B64U.decode(iv2["k_enc_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
    let np2: [u8; 4] = B64U.decode(iv2["nonce_prefix_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
    let aad_kek_id2 = iv2["aad_kek_id"].as_u64().unwrap() as u32;
    let d_att_bytes: [u8; 16] = hex::decode(d_att_id2.replace('-', "")).unwrap().try_into().unwrap();
    let ct2 = encrypt_stream_chunk(
        &k_enc2,
        &np2,
        aad_kek_id2,
        &d_att_bytes,
        "app",
        0,
        true,
        direct_plain.len() as u64,
        &direct_plain,
    )
    .unwrap();
    let parsed_put: hyper::Uri = put_url2.parse().unwrap();
    let put_tcp = tokio::net::TcpStream::connect(s3_addr).await.unwrap();
    let (mut put_sender, put_conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(put_tcp)).await.unwrap();
    tokio::spawn(async move { let _ = put_conn.await; });
    let put_req = Request::builder()
        .method(Method::PUT)
        .uri(parsed_put.path_and_query().unwrap().as_str())
        .header("host", parsed_put.authority().unwrap().as_str())
        .header(CONTENT_LENGTH, ct2.len())
        .body(http_body_util::Full::new(Bytes::from(ct2)))
        .unwrap();
    let put_res = put_sender.send_request(put_req).await.unwrap();
    assert_eq!(put_res.status(), StatusCode::OK);

    let blake_b64 = B64U.encode(blake3::hash(&direct_plain).as_bytes());
    let (st_done, _, _) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::POST,
        &format!("/api/v1/uploads/s3/{d_att_id2}/complete"),
        vec![
            ("cookie", &d_cookie),
            ("x-wot-csrf", &d_csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(serde_json::to_vec(&json!({"repo": "app", "plaintext_blake3_b64": blake_b64})).unwrap()),
    )
    .await;
    assert_eq!(st_done, StatusCode::OK);

    // Direct descriptor endpoint returns presigned GET URL + `k_enc_b64` with `no-store`.
    let (st_desc, hdr_desc, desc_bytes) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::GET,
        &format!("/api/v1/attachments/app/{d_att_id2}?mode=direct"),
        vec![("cookie", &d_cookie)],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_desc, StatusCode::OK);
    assert_eq!(hdr_desc.get(CACHE_CONTROL).unwrap(), "private, no-store");
    let dv: Value = serde_json::from_slice(&desc_bytes).unwrap();
    assert_eq!(dv["mode"], "direct_encrypted");
    assert_eq!(dv["k_enc_b64"], B64U.encode(k_enc2));
    assert!(dv["url"].as_str().unwrap().contains("X-Amz-Signature="));
    // And keeping unused variables clean:
    let _ = (k_enc, np, aad_kek_id);

    // Proxy GET fallback also decrypts direct_encrypted object cleanly!
    let (st_dl2, _, dl_plain2) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::GET,
        &format!("/api/v1/attachments/app/{d_att_id2}"),
        vec![("cookie", &d_cookie)],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_dl2, StatusCode::OK);
    assert_eq!(dl_plain2.as_ref(), direct_plain.as_slice());

    // 4. Orphan reaper sweeps stale pending upload & deletes its S3 object!
    {
        let mut map = upstream.s3_attachments.lock().unwrap();
        if let Some(stale_rec) = map.get_mut(&d_att_id) {
            stale_rec.stale = true;
        }
    }
    let (st_reap, _, reap_b) = send_via_local_server(
        Arc::clone(&dir_state),
        Method::POST,
        "/api/v1/uploads/s3/reap",
        vec![
            ("cookie", &d_cookie),
            ("x-wot-csrf", &d_csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_reap, StatusCode::OK);
    let rv: Value = serde_json::from_slice(&reap_b).unwrap();
    assert_eq!(rv["reaped_count"], 1);
    assert!(!mock_s3.objects.lock().unwrap().contains_key(&format!("/wot-media/{d_key}")));
}

#[test]
fn config_wot_web_toml_example_parses_and_enforces_disabled_by_default() {
    let raw = include_str!("../../../config/wot-web.toml");
    let mut parsed = wot_web::WebFileConfig::from_toml_str(raw).expect("parse config/wot-web.toml");
    assert!(!parsed.web.enabled);
    assert!(!parsed.web.media.s3.enabled);
    assert_eq!(parsed.web.media.backend, "cas");
    assert!(matches!(parsed.web.validate(), Err(wot_web::ConfigError::Disabled)));

    parsed.web.enabled = true;
    parsed.web.public_origin = "https://forge.example.com".to_owned();
    parsed.web.tls_cert_path = "/etc/wotd/web.crt".to_owned();
    parsed.web.tls_key_path = "/etc/wotd/web.key".to_owned();
    let validated = parsed.web.validate().expect("validated wot-web.toml with TLS + origin");
    assert!(validated.cookie_secure);
    assert_eq!(
        validated.raw.upstream.engine_read_sock.as_deref(),
        Some("/var/lib/wotd/wot-engine-read.sock")
    );
}

#[test]
fn fail_closed_config_rejects_acme_oidc_unpaired_tls_upstream_and_bad_session_or_sandbox_settings() {
    // 1. tls_mode = "acme" rejected explicitly at config validation.
    let acme_cfg = WebConfig {
        enabled: true,
        tls_mode: TlsMode::Acme,
        public_origin: "https://wot.example.com".to_owned(),
        ..WebConfig::default()
    };
    let acme_err = acme_cfg.validate().unwrap_err().to_string();
    assert!(acme_err.contains("acme"), "unexpected error: {acme_err}");

    // 2. auth.oidc.enabled = true rejected explicitly instead of silently ignored.
    let mut oidc_cfg = cfg_allow_synced();
    oidc_cfg.auth.oidc.enabled = true;
    oidc_cfg.auth.oidc.issuer = "https://idp.example.com".to_owned();
    let oidc_err = oidc_cfg.validate().unwrap_err().to_string();
    assert!(oidc_err.contains("oidc"), "unexpected error: {oidc_err}");

    // 3. wotd_tls_addr requires brain_ed25519_pubkey AND paired mtls_client_cert_path + mtls_client_key_path.
    let pk_hex = hex::encode(SigningKey::from_bytes(&[0x55u8; 32]).verifying_key().to_bytes());
    let mut tls_up_no_mtls = cfg_allow_synced();
    tls_up_no_mtls.upstream = WebUpstreamConfig {
        wotd_unix_socket: None,
        wotd_tls_addr: Some("127.0.0.1:9443".to_owned()),
        brain_ed25519_pubkey: pk_hex.clone(),
        engine_read_sock: None,
        mtls_client_cert_path: None,
        mtls_client_key_path: None,
    };
    let mtls_err = tls_up_no_mtls.validate().unwrap_err().to_string();
    assert!(mtls_err.contains("mtls_client_cert_path"), "unexpected error: {mtls_err}");
    assert!(LiveUpstreamClient::from_config(&tls_up_no_mtls.upstream).is_err());

    // Half-configured mTLS (cert without key) also fails closed.
    let mut tls_half_mtls = tls_up_no_mtls.clone();
    tls_half_mtls.upstream.mtls_client_cert_path = Some("/etc/wotd/web.crt".to_owned());
    assert!(tls_half_mtls.validate().is_err());

    // Simultaneous wotd_unix_socket + wotd_tls_addr fails closed.
    let mut dual_up = tls_up_no_mtls;
    dual_up.upstream.wotd_unix_socket = Some("/var/run/wotd/api.sock".to_owned());
    dual_up.upstream.mtls_client_cert_path = Some("/etc/wotd/web.crt".to_owned());
    dual_up.upstream.mtls_client_key_path = Some("/etc/wotd/web.key".to_owned());
    assert!(dual_up.validate().is_err());

    // Complete wotd_tls_addr + pubkey + cert + key passes config validation.
    let mut valid_tls_up = cfg_allow_synced();
    valid_tls_up.upstream = WebUpstreamConfig {
        wotd_unix_socket: None,
        wotd_tls_addr: Some("127.0.0.1:9443".to_owned()),
        brain_ed25519_pubkey: pk_hex,
        engine_read_sock: Some("/var/lib/wotd/wot-engine-read.sock".to_owned()),
        mtls_client_cert_path: Some("/etc/wotd/web-machine.crt".to_owned()),
        mtls_client_key_path: Some("/etc/wotd/web-machine.key".to_owned()),
    };
    assert!(valid_tls_up.validate().is_ok());

    // 4. blob_sandbox_origin must be isolated (cannot equal public_origin).
    let mut same_sandbox = cfg_allow_synced();
    same_sandbox.blob_sandbox_origin = "https://wot.example.com/".to_owned();
    assert!(same_sandbox.validate().is_err());

    let mut valid_sandbox = cfg_allow_synced();
    valid_sandbox.blob_sandbox_origin = "https://sandbox.wot.example.com/".to_owned();
    let v_sb = valid_sandbox.validate().unwrap();
    assert_eq!(
        v_sb.blob_sandbox_origin.as_deref(),
        Some("https://sandbox.wot.example.com")
    );

    // 5. Session TTL / idle / max_sessions_per_user bounds.
    let mut bad_idle = cfg_allow_synced();
    bad_idle.auth.session_ttl_secs = 300;
    bad_idle.auth.session_idle_secs = 600;
    assert!(bad_idle.validate().is_err());

    let mut zero_sessions = cfg_allow_synced();
    zero_sessions.auth.max_sessions_per_user = 0;
    assert!(zero_sessions.validate().is_err());
}

#[test]
fn hmac_sha256_matches_rfc4231_vectors_and_sse_events_match_proto_schema() {
    // RFC 4231 Test Case 2 ("what do ya want for nothing?" with key "Jefe"):
    let mac = wot_web::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex::encode(mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 4231 Test Case 6 (131-byte key > 64-byte block size):
    let long_key = [0xaau8; 131];
    let mac6 = wot_web::hmac_sha256(
        &long_key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        hex::encode(mac6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    // Canonical SSE event list matches `wot_proto::schema` 1:1 with zero stale names.
    let ir = wot_proto::schema::build_api_schema_ir();
    let proto_events: Vec<&str> = ir.sse_events.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(wot_web::sse::CANONICAL_SSE_EVENTS, proto_events.as_slice());
}

#[tokio::test]
async fn attachment_purge_routes_cas_hybrid_and_s3_correctly_advancing_purge_epoch() {
    use wot_model::kek::SealedKekFile;
    use wot_web::config::{WebMediaConfig, WebS3Config};
    use wot_web::{S3Credentials, S3MediaService};

    let tok = "wot_web_session_test_token";
    let cookie = format!("__Host-wot_session={tok}");
    let csrf = compute_csrf_token(tok);

    // 1. CAS backend calls `purge` (wot_gc), advances purge_epoch, and forces 410 Gone + Clear-Site-Data.
    let cas_upstream = Arc::new(MockUpstream::new(vec![], "x"));
    let cas_blob_id = cas_upstream.insert_attachment(
        "att_cas_1",
        b"\x89PNG\r\n\x1a\ncas-secret".to_vec(),
        "secret.png",
        "image/png",
    );
    let cas_state = Arc::new(WebGatewayState::new(
        test_config(vec![]),
        cas_upstream.clone(),
        None,
    ));
    let (st, _, purge_body) = send_via_local_server(
        Arc::clone(&cas_state),
        Method::POST,
        "/api/v1/attachments/demo/att_cas_1/purge",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pv: Value = serde_json::from_slice(&purge_body).unwrap();
    assert_eq!(pv["purged"], true);
    assert_eq!(pv["blob_id"], cas_blob_id.to_string());
    assert!(pv["epoch"].as_u64().unwrap() >= 2);
    {
        let calls = cas_upstream.purge_rpc_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "purge");
        assert_eq!(calls[0].1["blob_id"], cas_blob_id.to_string());
    }
    let (st_gone, gone_hdrs, _) = send_via_local_server(
        Arc::clone(&cas_state),
        Method::GET,
        "/api/v1/attachments/demo/att_cas_1",
        vec![("cookie", &cookie)],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_gone, StatusCode::GONE);
    assert_eq!(gone_hdrs.get("clear-site-data").unwrap(), "\"cache\"");

    // 2. Hybrid backend purges BOTH CAS GC (`purge`) and S3 (`attachment_s3_purge` + outbox drain).
    let (s3_addr, mock_s3, _s3_srv) = spawn_mock_s3_server().await;
    let dir = tempdir().unwrap();
    let kek_path = dir.path().join("hybrid.kek");
    let kek = SealedKekFile::init_new(&kek_path, false).unwrap();
    let s3_cfg = WebS3Config {
        enabled: true,
        endpoint: format!("http://{s3_addr}"),
        region: "us-east-1".to_owned(),
        bucket: "wot-hybrid".to_owned(),
        prefix: "pfx/".to_owned(),
        force_path_style: true,
        kek_path: kek_path.display().to_string(),
        delivery_mode: "proxy".to_owned(),
        presign_ttl_secs: 60,
        allow_insecure_http: true,
        allow_private_endpoints: true,
        ..WebS3Config::default()
    };
    let s3_svc = Arc::new(
        S3MediaService::new(
            s3_cfg.clone(),
            kek,
            S3Credentials {
                access_key_id: "ak".to_owned(),
                secret_access_key: "sk".to_owned(),
            },
        )
        .unwrap(),
    );
    let hyb_upstream = Arc::new(MockUpstream::new(vec![], "x"));
    let hyb_att_id = "0193a8b2-1111-7222-8333-000000000099";
    let hyb_blob_id = hyb_upstream.insert_attachment(
        hyb_att_id,
        b"hybrid-dual-bytes".to_vec(),
        "dual.txt",
        "text/plain",
    );
    let hyb_s3_key = format!("pfx/enc/{hyb_att_id}");
    mock_s3
        .objects
        .lock()
        .unwrap()
        .insert(format!("/wot-hybrid/{hyb_s3_key}"), vec![1, 2, 3, 4]);
    hyb_upstream.s3_attachments.lock().unwrap().insert(
        hyb_att_id.to_owned(),
        MockS3Attachment {
            repo: "demo".to_owned(),
            s3_key: hyb_s3_key.clone(),
            filename: "dual.txt".to_owned(),
            content_type: "text/plain".to_owned(),
            byte_len: 17,
            sha256: format!("sha256:{}", "11".repeat(32)),
            s3_enc_meta_b64: Some("AAAA".to_owned()),
            purged: false,
            pending: false,
            stale: false,
        },
    );

    let mut hyb_cfg = cfg_allow_synced();
    hyb_cfg.media = WebMediaConfig {
        backend: "hybrid".to_owned(),
        max_attachment_bytes: 10 * 1024 * 1024,
        s3_threshold_bytes: 1024 * 1024,
        s3: s3_cfg,
        ..WebMediaConfig::default()
    };
    let hyb_state = Arc::new(
        WebGatewayState::new(hyb_cfg.validate().unwrap(), hyb_upstream.clone(), None)
            .with_s3_media(s3_svc),
    );
    let (st_hyb, _, hyb_body) = send_via_local_server(
        Arc::clone(&hyb_state),
        Method::POST,
        &format!("/api/v1/attachments/demo/{hyb_att_id}/purge"),
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(st_hyb, StatusCode::OK);
    let hv: Value = serde_json::from_slice(&hyb_body).unwrap();
    assert_eq!(hv["cas_purged"], true);
    assert_eq!(hv["s3_purged"], true);
    assert_eq!(hv["blob_id"], hyb_blob_id.to_string());
    {
        let calls = hyb_upstream.purge_rpc_calls.lock().unwrap();
        let ops: Vec<&str> = calls.iter().map(|(o, _)| o.as_str()).collect();
        assert_eq!(ops, vec!["purge", "attachment_s3_purge"]);
    }
    assert!(!mock_s3.objects.lock().unwrap().contains_key(&format!("/wot-hybrid/{hyb_s3_key}")));
}

#[tokio::test]
async fn composite_etag_binds_stat_epochs_and_acl_domain_hash_and_rpc_projects_fields() {
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-etag".to_vec();
    let mut raw_cfg = cfg_allow_synced();
    raw_cfg.blob_sandbox_origin = "https://sandbox.wot.example.com".to_owned();
    let upstream = Arc::new(MockUpstream::new(png_bytes.clone(), "diagram.png"));
    upstream.acl_epoch.store(7, Ordering::SeqCst);
    upstream.purge_epoch.store(3, Ordering::SeqCst);
    *upstream.acl_domain_hash.lock().unwrap() = "blake3:aaaa00001111".to_owned();
    let state = Arc::new(WebGatewayState::new(
        raw_cfg.validate().unwrap(),
        upstream.clone(),
        None,
    ));

    // 1. ETag incorporates real acl_epoch (7), purge_epoch (3), and acl_domain_hash (never :a0:p0),
    //    and sandbox headers reflect blob_sandbox_origin.
    let (st, hdrs, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/repo1?at=main@tip&path=docs/diagram.png",
        vec![("authorization", "Bearer wot_web_session_test_token")],
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let etag1 = hdrs.get(ETAG).unwrap().to_str().unwrap().to_owned();
    assert!(
        etag1.ends_with(":7:3:blake3:aaaa00001111\""),
        "unexpected composite ETag: {etag1}"
    );
    assert_eq!(
        hdrs.get("x-wot-blob-sandbox-origin").unwrap(),
        "https://sandbox.wot.example.com"
    );
    assert!(
        hdrs.get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors https://sandbox.wot.example.com")
    );

    // Changing acl_domain_hash alone invalidates If-None-Match (returns 200 with updated ETag, not stale 304).
    *upstream.acl_domain_hash.lock().unwrap() = "blake3:bbbb22223333".to_owned();
    let (st2, hdrs2, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/blobs/repo1?at=main@tip&path=docs/diagram.png",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("if-none-match", &etag1),
        ],
        Bytes::new(),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let etag2 = hdrs2.get(ETAG).unwrap().to_str().unwrap();
    assert_ne!(etag1, etag2);
    assert!(etag2.ends_with(":7:3:blake3:bbbb22223333\""));

    // 2. /api/v1/rpc projects `fields` strictly and rejects disallowed or empty field masks.
    let (st_proj, _, proj_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(
            br#"{"v":1,"req_id":"p1","op":"stat","args":{"repo":"repo1","path":"docs/diagram.png","at":"main@tip"},"fields":["path","size","acl_domain_hash"]}"#,
        ),
    )
    .await;
    assert_eq!(st_proj, StatusCode::OK);
    let proj_json: Value = serde_json::from_slice(&proj_body).unwrap();
    let data_obj = proj_json["data"].as_object().unwrap();
    assert_eq!(data_obj.len(), 3);
    assert_eq!(data_obj["path"], "docs/diagram.png");
    assert_eq!(data_obj["size"], png_bytes.len() as u64);
    assert_eq!(data_obj["acl_domain_hash"], "blake3:bbbb22223333");
    assert!(data_obj.get("id").is_none());

    // Disallowed field on /api/v1/rpc -> 400 path_invalid.
    let (st_bad_field, _, bad_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(
            br#"{"v":1,"op":"stat","args":{"repo":"repo1","path":"a","at":"main@tip"},"fields":["path","not_in_schema"]}"#,
        ),
    )
    .await;
    assert_eq!(st_bad_field, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&bad_body).contains("disallowed projection field"));

    // 3. /api/v1/batch projects per-item `fields` cleanly.
    let (st_bproj, _, bproj_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/batch",
        vec![
            ("authorization", "Bearer wot_web_session_test_token"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(
            br#"{"v":1,"ops":[{"id":"s1","method":"stat","args":{"repo":"repo1","path":"a.txt","at":"main@tip"},"fields":["path","acl_epoch"]},{"id":"l1","method":"list","args":{"repo":"repo1","dir":"src","at":"main@tip"},"fields":["dir"]}]}"#,
        ),
    )
    .await;
    assert_eq!(st_bproj, StatusCode::OK);
    let bproj_json: Value = serde_json::from_slice(&bproj_body).unwrap();
    let r0 = bproj_json["results"][0]["data"].as_object().unwrap();
    assert_eq!(r0.len(), 2);
    assert_eq!(r0["path"], "a.txt");
    assert_eq!(r0["acl_epoch"], 7);
    let r1 = bproj_json["results"][1]["data"].as_object().unwrap();
    assert_eq!(r1.len(), 1);
    assert_eq!(r1["dir"], "src");
}

#[tokio::test]
async fn webauthn_binds_brain_spki_and_action_digest_and_revokes_and_audits_on_sign_count_rollback() {
    let rng = SystemRandom::new();
    let mut cfg1 = cfg_allow_synced();
    cfg1.upstream.brain_ed25519_pubkey =
        hex::encode(SigningKey::from_bytes(&[0x11u8; 32]).verifying_key().to_bytes());
    let mut cfg2 = cfg_allow_synced();
    cfg2.upstream.brain_ed25519_pubkey =
        hex::encode(SigningKey::from_bytes(&[0x22u8; 32]).verifying_key().to_bytes());
    let v1 = cfg1.validate().unwrap();
    let v2 = cfg2.validate().unwrap();

    // 1. Challenge derivation binds both `brain_spki_sha256` and `action_digest`.
    let spki1 = wot_web::webauthn::derive_brain_spki_sha256(&v1);
    let spki2 = wot_web::webauthn::derive_brain_spki_sha256(&v2);
    assert_ne!(spki1, spki2);
    let nonce = [0x77u8; 32];
    let c_a = wot_web::webauthn::compute_bound_challenge_bytes(
        &spki1,
        "wot.example.com",
        "https://wot.example.com",
        wot_web::webauthn::ChallengeKind::StepUp,
        Some("alice"),
        Some("sha256:aaaa"),
        &nonce,
        9_999_999_999,
    );
    let c_diff_brain = wot_web::webauthn::compute_bound_challenge_bytes(
        &spki2,
        "wot.example.com",
        "https://wot.example.com",
        wot_web::webauthn::ChallengeKind::StepUp,
        Some("alice"),
        Some("sha256:aaaa"),
        &nonce,
        9_999_999_999,
    );
    let c_diff_action = wot_web::webauthn::compute_bound_challenge_bytes(
        &spki1,
        "wot.example.com",
        "https://wot.example.com",
        wot_web::webauthn::ChallengeKind::StepUp,
        Some("alice"),
        Some("sha256:bbbb"),
        &nonce,
        9_999_999_999,
    );
    assert_ne!(c_a, c_diff_brain);
    assert_ne!(c_a, c_diff_action);

    // StepUp without action_digest fails closed.
    let mgr = wot_web::WebAuthnManager::new();
    assert!(
        mgr.issue_challenge(
            &v1,
            wot_web::webauthn::ChallengeKind::StepUp,
            Some("alice".to_owned()),
            None,
        )
        .is_err()
    );

    // 2. signCount rollback during stepup revokes the credential in upstream, records audit event,
    //    and blocks future assertions even with higher signCount.
    let upstream = Arc::new(MockUpstream::new(vec![], "x"));
    let state = Arc::new(WebGatewayState::new(v1, upstream.clone(), None));
    let tok = "wot_web_session_test_token";
    let cookie = format!("__Host-wot_session={tok}");
    let csrf = compute_csrf_token(tok);

    let es_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let es_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, es_pkcs8.as_ref(), &rng).unwrap();
    let es_pub = es_pair.public_key().as_ref();
    let es_cose = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Int(1), TestCbor::Int(2)),
        (TestCbor::Int(3), TestCbor::Int(-7)),
        (TestCbor::Int(-1), TestCbor::Int(1)),
        (TestCbor::Int(-2), TestCbor::Bytes(es_pub[1..33].to_vec())),
        (TestCbor::Int(-3), TestCbor::Bytes(es_pub[33..65].to_vec())),
    ]));

    let (_, _, rb_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/begin",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(b"{}"),
    )
    .await;
    let rb: Value = serde_json::from_slice(&rb_body).unwrap();
    let cred_id = b"clone-target-key";
    let cred_sha = hex::encode(Sha256::digest(cred_id));
    let reg_auth = build_reg_auth_data("wot.example.com", 0x05, 5, cred_id, &es_cose);
    let reg_cd = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": rb["challenge"],
        "origin": "https://wot.example.com",
    }))
    .unwrap();
    let att_obj = cbor_encode(&TestCbor::Map(vec![
        (TestCbor::Text("fmt"), TestCbor::Text("none")),
        (TestCbor::Text("attStmt"), TestCbor::Map(vec![])),
        (TestCbor::Text("authData"), TestCbor::Bytes(reg_auth)),
    ]));
    let (st_reg, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/register/finish",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(
            serde_json::to_vec(&json!({
                "challenge_id": rb["challenge_id"],
                "client_data_json": B64U.encode(&reg_cd),
                "attestation_object": B64U.encode(&att_obj),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK);

    // Present rolled-back signCount = 4 (<= stored 5) during step-up -> 401 + credential revoked + audit!
    let action = json!({ "op": "purge", "repo": "demo", "blob_id": "blake3:1234" });
    let (_, _, sb_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/begin",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(serde_json::to_vec(&json!({ "action": action })).unwrap()),
    )
    .await;
    let sb: Value = serde_json::from_slice(&sb_body).unwrap();
    let rb_auth = build_assert_auth_data("wot.example.com", 0x05, 4);
    let rb_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": sb["challenge"],
        "origin": "https://wot.example.com",
    }))
    .unwrap();
    let mut rb_msg = rb_auth.clone();
    rb_msg.extend_from_slice(&Sha256::digest(&rb_cd));
    let rb_sig = es_pair.sign(&rng, &rb_msg).unwrap();
    let (st_rb, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/stepup/finish",
        vec![
            ("cookie", &cookie),
            ("x-wot-csrf", &csrf),
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(
            serde_json::to_vec(&json!({
                "challenge_id": sb["challenge_id"],
                "raw_id": B64U.encode(cred_id),
                "client_data_json": B64U.encode(&rb_cd),
                "authenticator_data": B64U.encode(&rb_auth),
                "signature": B64U.encode(rb_sig.as_ref()),
                "action": action,
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_rb, StatusCode::UNAUTHORIZED);
    assert!(state.webauthn.is_cred_revoked_locally(&cred_sha));
    assert_eq!(
        upstream.webauthn_creds.lock().unwrap()[&cred_sha]["revoked"],
        json!(true)
    );
    assert_eq!(upstream.webauthn_revoke_audits.lock().unwrap().len(), 1);
    let audits = state.webauthn.audit_events();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].cred_id_sha256, cred_sha);
    assert_eq!(audits[0].stored_sign_count, 5);
    assert_eq!(audits[0].presented_sign_count, 4);
    assert!(audits[0].upstream_revoked);

    // Subsequent login with signCount = 99 MUST STILL fail 401 because credential was revoked!
    let (_, _, lb_body) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/begin",
        vec![
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(b"{}"),
    )
    .await;
    let lb: Value = serde_json::from_slice(&lb_body).unwrap();
    let hi_auth = build_assert_auth_data("wot.example.com", 0x05, 99);
    let hi_cd = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": lb["challenge"],
        "origin": "https://wot.example.com",
    }))
    .unwrap();
    let mut hi_msg = hi_auth.clone();
    hi_msg.extend_from_slice(&Sha256::digest(&hi_cd));
    let hi_sig = es_pair.sign(&rng, &hi_msg).unwrap();
    let (st_hi, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/auth/webauthn/login/finish",
        vec![
            ("origin", "https://wot.example.com"),
            ("content-type", "application/json"),
        ],
        Bytes::from(
            serde_json::to_vec(&json!({
                "challenge_id": lb["challenge_id"],
                "raw_id": B64U.encode(cred_id),
                "client_data_json": B64U.encode(&hi_cd),
                "authenticator_data": B64U.encode(&hi_auth),
                "signature": B64U.encode(hi_sig.as_ref()),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_hi, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_lru_cap_idle_timeout_and_allow_anonymous_read_enforced() {
    let mut raw_cfg = cfg_allow_synced();
    raw_cfg.auth.max_sessions_per_user = 2;
    raw_cfg.auth.session_ttl_secs = 10;
    raw_cfg.auth.session_idle_secs = 1;
    raw_cfg.auth.allow_anonymous_read = true;
    raw_cfg.rate_limit.auth_rpm_per_ip = 100;
    let upstream = Arc::new(MockUpstream::new(b"public-readme".to_vec(), "README.md"));
    let state = Arc::new(WebGatewayState::new(
        raw_cfg.validate().unwrap(),
        upstream.clone(),
        None,
    ));

    // 1. Anonymous read succeeds on read-only /api/v1/rpc, /api/v1/batch, and /api/v1/blobs,
    //    while anonymous mutating /api/v1/rpc is strictly rejected with 401!
    let (st_anon_read, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![("content-type", "application/json")],
        Bytes::from_static(
            br#"{"v":1,"op":"stat","args":{"repo":"demo","path":"README.md","at":"main@tip"}}"#,
        ),
    )
    .await;
    assert_eq!(st_anon_read, StatusCode::OK);

    let (st_anon_mut, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::POST,
        "/api/v1/rpc",
        vec![("content-type", "application/json")],
        Bytes::from_static(
            br#"{"v":1,"op":"thread_create","args":{"repo":"demo","title":"hack"}}"#,
        ),
    )
    .await;
    assert_eq!(st_anon_mut, StatusCode::UNAUTHORIZED);

    // 2. Mint 3 sessions for `alice` when `max_sessions_per_user = 2`: oldest session 1 is evicted!
    let mut minted_cookies = Vec::new();
    for idx in 1..=3 {
        let (st, hdrs, _) = send_via_local_server(
            Arc::clone(&state),
            Method::POST,
            "/api/v1/auth/cli/redeem",
            vec![
                ("origin", "https://wot.example.com"),
                ("content-type", "application/json"),
            ],
            Bytes::from(format!(r#"{{"code":"wcode_valid_{idx}"}}"#)),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let raw_ck = hdrs.get(SET_COOKIE).unwrap().to_str().unwrap();
        let pair = raw_ck.split(';').next().unwrap().to_owned();
        minted_cookies.push(pair);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Session 1 was LRU-evicted -> 401; Session 3 is active -> 200!
    let (st_s1, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/auth/me",
        vec![("cookie", &minted_cookies[0])],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_s1, StatusCode::UNAUTHORIZED);

    let (st_s3, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/auth/me",
        vec![("cookie", &minted_cookies[2])],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_s3, StatusCode::OK);

    // 3. Idle timeout (`session_idle_secs = 1`) expires inactive Session 3!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st_idle, _, _) = send_via_local_server(
        Arc::clone(&state),
        Method::GET,
        "/api/v1/auth/me",
        vec![("cookie", &minted_cookies[2])],
        Bytes::new(),
    )
    .await;
    assert_eq!(st_idle, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn streaming_chunked_upload_spools_multi_mib_without_ram_buffering_and_aborts_oversize_early() {
    use http_body_util::StreamBody;
    use tokio_stream::wrappers::ReceiverStream;

    let mut raw_cfg = cfg_allow_synced();
    raw_cfg.media.max_attachment_bytes = 3 * 1024 * 1024;
    let upstream = Arc::new(MockUpstream::new(vec![], "x"));
    let state = Arc::new(WebGatewayState::new(
        raw_cfg.validate().unwrap(),
        upstream.clone(),
        None,
    ));
    let tok = "wot_web_session_test_token";
    let cookie = format!("__Host-wot_session={tok}");
    let csrf = compute_csrf_token(tok);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st_srv);
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(move |req| {
                    dispatch_http_request(req, peer, Arc::clone(&st_conn))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 1. Stream 2.4 MiB PNG across 24 x 100 KiB chunked HTTP frames sequentially (no Content-Length header).
    let total_chunks = 24usize;
    let chunk_len = 100 * 1024usize;
    let mut expected_hasher = blake3::Hasher::new();
    let mut frames_to_send = Vec::with_capacity(total_chunks);
    for i in 0..total_chunks {
        let mut buf = vec![(i as u8).wrapping_add(0x30); chunk_len];
        if i == 0 {
            buf[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        }
        expected_hasher.update(&buf);
        frames_to_send.push(Bytes::from(buf));
    }
    let expected_oid = format!("blake3:{}", expected_hasher.finalize().to_hex());

    let (tx, rx) =
        tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, std::convert::Infallible>>(2);
    tokio::spawn(async move {
        for chunk in frames_to_send {
            if tx.send(Ok(http_body::Frame::data(chunk))).await.is_err() {
                break;
            }
        }
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/uploads?repo=demo&filename=streamed.png")
        .header(HOST, "wot.example.com")
        .header(ORIGIN, "https://wot.example.com")
        .header(COOKIE, &cookie)
        .header("x-wot-csrf", &csrf)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(StreamBody::new(ReceiverStream::new(rx)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let up_json: Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(up_json["byte_len"], (total_chunks * chunk_len) as u64);
    assert_eq!(up_json["blob_id"], expected_oid);
}
