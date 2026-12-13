//! `wot-engine` request dispatcher (§5.2, §5.3, §15, §21.1–21.2).
//!
//! [`EngineDispatcher::handle_frame`] turns one decoded `wotd → wot-engine` frame into its reply
//! frames; [`run_frame_loop`] drives it over a byte stream (stdin/stdout in production, buffers in
//! tests). Framing errors that make the stream untrustworthy (ETF, oversized or inconsistent
//! lengths, truncation) produce exactly one error reply and abort the loop; a well-framed message
//! with a bad JSON header or an unknown op only gets an error reply.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use wot_model::{ChangeId, WotObject};
use wot_proto::bao::BaoError;
use wot_proto::ops::MainAppendSpec;
use wot_proto::{
    BaoChunkPacket, BaoStreamVerifier, ERLANG_ETF_VERSION, Frame, FrameError, FrameLimits,
    ObjectId, RefCommitUpdate, WIRE_PROTOCOL_VERSION, WireError, WireErrorCode, WireOp,
    WireRequest, read_frame,
};
use wot_store::fjall_kv::{action_cache_key, action_cache_lru_key, lease_key};
use wot_store::{
    BaoObject, CacheEntry, FjallPackStore, GcConfig, KvPartition, LeaseEntry, LeaseKind,
    MainSeqEntry, SHARD_COUNT, StoreBackend, StoreError, WriteBatch, shard_for_ref, shard_of,
};
use wot_vcs::{
    ChangeMeta, KvPrincipalDirectory, PrincipalDirectory, RefCas, RefCommitter, RefTxn,
    VcsConfig, VcsError, VcsResult, WotVcsEngine, main_shard, read_change_meta,
    stage_change_meta,
};

/// Largest object / file content accepted by `put_obj_start` (`256 MiB`, §4.2).
pub const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Header keys of the request envelope (stripped before handing a header to `wot_vcs`).
const ENVELOPE_KEYS: [&str; 4] = ["v", "req_id", "op", "token"];

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ─────────────────────────────── errors ───────────────────────────────

/// A failed operation: §21.2 wire code, plain-English message and optional structured details.
#[derive(Debug, Clone)]
pub struct OpError {
    pub code: WireErrorCode,
    pub msg: String,
    pub details: Option<Value>,
}

impl OpError {
    fn new(code: WireErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            details: None,
        }
    }

    fn invalid(msg: impl Into<String>) -> Self {
        Self::new(WireErrorCode::PathInvalid, msg)
    }

    fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl From<StoreError> for OpError {
    fn from(e: StoreError) -> Self {
        let details = match &e {
            StoreError::CasMismatch { current, .. } => Some(json!({
                "current_b64": current.as_ref().map(|c| B64.encode(c)),
            })),
            _ => None,
        };
        Self {
            code: e.wire_error_code(),
            msg: e.to_string(),
            details,
        }
    }
}

impl From<VcsError> for OpError {
    fn from(e: VcsError) -> Self {
        Self {
            code: e.code,
            msg: e.msg,
            details: e.details,
        }
    }
}

impl From<WireError> for OpError {
    fn from(e: WireError) -> Self {
        Self::new(e.code, e.msg)
    }
}

type OpResult<T> = Result<T, OpError>;

// ─────────────────────────────── reply frames ───────────────────────────────

fn frame_from_value(header: &Value, payload: Vec<u8>) -> Frame {
    match Frame::from_header(header, payload, FrameLimits::default()) {
        Ok(f) => f,
        Err(e) => {
            let req_id = header.get("req_id").cloned().unwrap_or(Value::String(String::new()));
            let wire = e.to_wire_error();
            let fallback = json!({
                "v": WIRE_PROTOCOL_VERSION,
                "req_id": req_id,
                "ok": false,
                "err": {"code": wire.code, "msg": format!("reply could not be framed: {}", wire.msg)},
            });
            Frame {
                json_header: serde_json::to_vec(&fallback).unwrap_or_else(|_| b"{}".to_vec()),
                raw_payload: Vec::new(),
            }
        }
    }
}

fn ok_frame(req_id: &str, data: Value) -> Frame {
    ok_frame_with_payload(req_id, data, Vec::new())
}

fn ok_frame_with_payload(req_id: &str, data: Value, payload: Vec<u8>) -> Frame {
    frame_from_value(
        &json!({"v": WIRE_PROTOCOL_VERSION, "req_id": req_id, "ok": true, "data": data}),
        payload,
    )
}

fn err_frame(req_id: &str, e: &OpError) -> Frame {
    let mut err = json!({"code": e.code, "msg": e.msg});
    if let Some(d) = &e.details {
        err["details"] = d.clone();
    }
    frame_from_value(
        &json!({"v": WIRE_PROTOCOL_VERSION, "req_id": req_id, "ok": false, "err": err}),
        Vec::new(),
    )
}

// ─────────────────────────────── committer ───────────────────────────────

/// `RefCommitter` that makes every `wot_vcs` ref batch durable objects-before-refs (§5.2).
pub struct DurableCommitter(pub Arc<FjallPackStore>);

impl RefCommitter for DurableCommitter {
    fn commit(&self, _store: &dyn StoreBackend, batch: WriteBatch) -> VcsResult<()> {
        Ok(self.0.commit_durable(&batch)?)
    }
}

// ─────────────────────────────── dispatcher ───────────────────────────────

/// An in-progress `put_obj_*` upload.
struct Upload {
    total_len: u64,
    verifier: BaoStreamVerifier,
    data: Vec<u8>,
    /// `Some` for agent file-content uploads (`put_obj_start.caller_principal`).
    caller_principal: Option<String>,
}

/// Dispatches `wotd → wot-engine` frames against one `FjallPackStore`.
pub struct EngineDispatcher {
    store: Arc<FjallPackStore>,
    cfg: VcsConfig,
    uploads: Mutex<HashMap<ObjectId, Upload>>,
    downloads: Mutex<HashMap<ObjectId, BaoObject>>,
    last_ts: Mutex<i64>,
}

impl EngineDispatcher {
    #[must_use]
    pub fn new(store: Arc<FjallPackStore>, cfg: VcsConfig) -> Self {
        Self {
            store,
            cfg,
            uploads: Mutex::new(HashMap::new()),
            downloads: Mutex::new(HashMap::new()),
            last_ts: Mutex::new(0),
        }
    }

    fn monotonic_now_ns(&self) -> i64 {
        let mut last = lock(&self.last_ts);
        let now = now_ns().max(last.saturating_add(1));
        *last = now;
        now
    }

    fn backend(&self) -> &dyn StoreBackend {
        &*self.store
    }

    fn vcs(&self) -> WotVcsEngine<'_> {
        WotVcsEngine::new(self.backend(), self.cfg.clone())
            .with_committer(Arc::new(DurableCommitter(self.store.clone())))
    }

    /// Handle one request frame and return its reply frames (never empty).
    pub fn handle_frame(&self, frame: &Frame) -> Vec<Frame> {
        let header = match frame.header_value() {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                return vec![err_frame("", &OpError::invalid("JSON header must be an object"))];
            }
            Err(e) => return vec![err_frame("", &e.to_wire_error().into())],
        };
        let req_id = header
            .get("req_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let req: WireRequest = match serde_json::from_value(header.clone()) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("unknown variant") {
                    WireErrorCode::NotFound
                } else {
                    WireErrorCode::PathInvalid
                };
                return vec![err_frame(&req_id, &OpError::new(code, format!("invalid request: {msg}")))];
            }
        };
        if let Err(e) = req.validate() {
            return vec![err_frame(&req_id, &OpError::invalid(e.to_string()))];
        }
        let result = catch_unwind(AssertUnwindSafe(|| self.dispatch(&req, &header, frame)));
        match result {
            Ok(Ok(frames)) => frames,
            Ok(Err(e)) => vec![err_frame(&req_id, &e)],
            Err(panic) => {
                let what = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_else(|| "unknown panic".to_owned());
                tracing::error!("wot-engine: handler panicked: {what}");
                vec![err_frame(
                    &req_id,
                    &OpError::new(WireErrorCode::BrainUnreachable, format!("internal error: {what}")),
                )]
            }
        }
    }

    fn dispatch(&self, req: &WireRequest, header: &Value, frame: &Frame) -> OpResult<Vec<Frame>> {
        let rid = req.req_id.as_str();
        let one = |v: OpResult<Value>| v.map(|d| vec![ok_frame(rid, d)]);
        match &req.op {
            WireOp::PutObjStart { id, total_len } => {
                let caller = match header.get("caller_principal") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => {
                        return Err(OpError::invalid("`caller_principal` must be a string"));
                    }
                };
                one(self.put_obj_start(*id, *total_len, caller))
            }
            WireOp::PutObjChunk { id, chunk_idx } => {
                one(self.put_obj_chunk(*id, *chunk_idx, &frame.raw_payload))
            }
            WireOp::PutObjEnd { id } => one(self.put_obj_end(*id)),
            WireOp::GetObjStart { id } => one(self.get_obj_start(*id)),
            WireOp::GetObjChunk { id, chunk_idx } => self.get_obj_chunk(rid, *id, *chunk_idx),
            WireOp::GetObjEnd { id } => {
                let had = lock(&self.downloads).remove(id).is_some();
                one(Ok(json!({"released": had})))
            }
            WireOp::CasBatchRefCommit {
                shard,
                updates,
                main_append,
            } => one(self.cas_batch_ref_commit(*shard, updates, main_append.as_ref())),
            WireOp::ApiCall {
                method,
                caller_principal,
                args,
            } => self.api_call(rid, method, caller_principal, args.clone(), &frame.raw_payload),
            WireOp::MergeRebase { .. } => {
                let mut args = header.clone();
                if let Some(obj) = args.as_object_mut() {
                    for k in ENVELOPE_KEYS {
                        obj.remove(k);
                    }
                }
                one(self.vcs().merge_rebase_json(args).map_err(OpError::from))
            }
            WireOp::CheckGetRatified { repo, main_seq } => one(
                self.vcs()
                    .check_get_ratified(repo, *main_seq)
                    .map_err(OpError::from),
            ),
            WireOp::DeriveStep { repo, main_seq } => {
                let seq = wot_derived::derive_step(self.backend(), repo, *main_seq)
                    .map_err(VcsError::from)?;
                one(Ok(json!({"repo": repo, "derived_seq": seq})))
            }
            WireOp::GcSweep {
                roots,
                lease_ids,
                min_gc_age_secs,
            } => one(self.gc_sweep(roots, lease_ids, *min_gc_age_secs)),
            WireOp::PurgeBlob {
                repo,
                blob_id,
                epoch,
                purged_ns,
            } => one(self.purge_blob(repo, *blob_id, *epoch, *purged_ns)),
            WireOp::StoreVerify {
                strict,
                unreachable,
                full,
                roots,
                overrides,
            } => one(self.store_verify(*strict, *unreachable, *full, roots, overrides)),
            WireOp::KvGet { part, key_b64 } => one(self.kv_get(part, key_b64)),
            WireOp::KvPut {
                part,
                key_b64,
                val_b64,
            } => one(self.kv_put(part, key_b64, val_b64)),
            WireOp::KvCas {
                part,
                key_b64,
                expected_b64,
                new_b64,
            } => one(self.kv_cas(part, key_b64, expected_b64.as_deref(), new_b64)),
            WireOp::ActionCacheLookup {
                action_id,
                acl_domain_hash,
            } => one(self.action_cache_lookup(action_id, acl_domain_hash)),
            WireOp::ActionCacheStore {
                action_id,
                acl_domain_hash,
                result_id,
            } => one(self.action_cache_store(action_id, acl_domain_hash, result_id)),
            WireOp::SshsigVerify {
                pubkey,
                namespace,
                message,
                sig,
            } => one(sshsig_verify(pubkey, namespace, message, sig)),
            other => {
                let name = serde_json::to_value(other)
                    .ok()
                    .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_default();
                Err(OpError::new(
                    WireErrorCode::NotFound,
                    format!("op `{name}` is not handled by wot-engine"),
                ))
            }
        }
    }

    // ───────────── objects: put ─────────────

    fn put_obj_start(&self, id: ObjectId, total_len: u64, caller: Option<String>) -> OpResult<Value> {
        let limit = if caller.is_some() {
            MAX_UPLOAD_BYTES.min(self.cfg.max_blob_bytes)
        } else {
            MAX_UPLOAD_BYTES
        };
        if total_len > limit {
            return Err(OpError::new(
                WireErrorCode::SizeLimitExceeded,
                format!("upload of {total_len} bytes exceeds the {limit}-byte limit"),
            ));
        }
        if self.store.is_purged(&id)? {
            return Err(OpError::new(
                WireErrorCode::Purged,
                format!("{id} has been purged and cannot be uploaded again"),
            ));
        }
        if let Some(p) = &caller {
            // Fail fast before accepting up to 256 MiB from an unknown caller.
            self.vcs().resolve_caller(p)?;
        }
        let expires_ns = now_ns().saturating_add(
            i64::try_from(self.cfg.upload_lease_secs.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX),
        );
        let lease = LeaseEntry {
            expires_ns,
            shard: shard_of(&id),
            payload_hash: id.to_bytes(),
        };
        self.store.kv_put(
            KvPartition::Leases,
            &lease_key(LeaseKind::Upload, &format!("obj:{}", id.to_hex())),
            &lease.encode(),
        )?;
        let verifier = BaoStreamVerifier::new(id, total_len);
        let chunks = verifier.total_chunks();
        let initial = usize::try_from(total_len.min(4 * 1024 * 1024)).unwrap_or(0);
        lock(&self.uploads).insert(
            id,
            Upload {
                total_len,
                verifier,
                data: Vec::with_capacity(initial),
                caller_principal: caller,
            },
        );
        Ok(json!({"id": id, "total_len": total_len, "chunks": chunks, "lease_expires_ns": expires_ns}))
    }

    fn put_obj_chunk(&self, id: ObjectId, chunk_idx: u64, payload: &[u8]) -> OpResult<Value> {
        let mut uploads = lock(&self.uploads);
        let Some(up) = uploads.get_mut(&id) else {
            return Err(OpError::new(
                WireErrorCode::NotFound,
                format!("no upload of {id} in progress; send put_obj_start first"),
            ));
        };
        let Upload { verifier, data, .. } = up;
        let res = BaoChunkPacket::decode(payload).and_then(|pkt| {
            if pkt.chunk_idx != chunk_idx {
                return Err(BaoError::UnexpectedChunkIndex {
                    expected: chunk_idx,
                    actual: pkt.chunk_idx,
                });
            }
            verifier.push_chunk(&pkt, data)
        });
        match res {
            Ok(()) => {
                let next = verifier.next_chunk_idx();
                let total = verifier.total_chunks();
                Ok(json!({"chunk_idx": chunk_idx, "next_chunk_idx": next, "total_chunks": total}))
            }
            Err(e) => {
                uploads.remove(&id);
                Err(OpError::new(
                    WireErrorCode::MissingObject,
                    format!("chunk_idx {chunk_idx} of {id} failed verification ({e}); upload discarded"),
                )
                .with_details(json!({"chunk_idx": chunk_idx})))
            }
        }
    }

    fn put_obj_end(&self, id: ObjectId) -> OpResult<Value> {
        let Some(up) = lock(&self.uploads).remove(&id) else {
            return Err(OpError::new(
                WireErrorCode::NotFound,
                format!("no upload of {id} in progress; send put_obj_start first"),
            ));
        };
        let Upload {
            total_len,
            verifier,
            data,
            caller_principal,
        } = up;
        verifier.finish().map_err(|e| {
            OpError::new(WireErrorCode::MissingObject, format!("upload of {id} incomplete: {e}"))
        })?;
        let actual = ObjectId::hash_bytes(&data);
        if actual != id || data.len() as u64 != total_len {
            return Err(OpError::new(
                WireErrorCode::MissingObject,
                format!("uploaded bytes hash to {actual}, expected {id}"),
            ));
        }
        if let Some(p) = caller_principal {
            let vcs = self.vcs();
            let ctx = vcs.resolve_caller(&p)?;
            let ticket = vcs.stage_upload(&ctx, &data)?;
            return serde_json::to_value(ticket).map_err(|e| OpError::invalid(e.to_string()));
        }
        let obj = WotObject::from_cbor_bytes(&data).map_err(|e| {
            OpError::invalid(format!("{id} is not a valid Wot object: {e}"))
        })?;
        let stored = self.store.put_obj(&data)?;
        debug_assert_eq!(stored, id);
        Ok(json!({"id": id, "total_len": total_len, "tag": obj.tag() as u8}))
    }

    // ───────────── objects: get ─────────────

    fn load_obj(store: &FjallPackStore, id: ObjectId) -> OpResult<BaoObject> {
        if store.is_purged(&id)? {
            return Err(OpError::new(WireErrorCode::Purged, format!("{id} has been purged")));
        }
        Ok(store.get_obj_with_bao(&id)?)
    }

    fn get_obj_start(&self, id: ObjectId) -> OpResult<Value> {
        let obj = Self::load_obj(&self.store, id)?;
        let total_len = obj.data.len() as u64;
        let chunks = obj.chunk_groups();
        lock(&self.downloads).insert(id, obj);
        Ok(json!({"id": id, "total_len": total_len, "chunks": chunks}))
    }

    fn get_obj_chunk(&self, rid: &str, id: ObjectId, chunk_idx: u64) -> OpResult<Vec<Frame>> {
        let mut downloads = lock(&self.downloads);
        // A purge that lands mid-download stops the stream (before any further data).
        if self.store.is_purged(&id)? {
            downloads.remove(&id);
            return Err(OpError::new(WireErrorCode::Purged, format!("{id} has been purged")));
        }
        let obj = match downloads.entry(id) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(Self::load_obj(&self.store, id)?),
        };
        let total = obj.chunk_groups();
        let packet = obj
            .chunk_packet(chunk_idx)
            .and_then(|p| p.encode())
            .map_err(|e| {
                OpError::invalid(format!("cannot encode chunk_idx {chunk_idx} of {id}: {e}"))
                    .with_details(json!({"chunk_idx": chunk_idx}))
            })?;
        Ok(vec![ok_frame_with_payload(
            rid,
            json!({"chunk_idx": chunk_idx, "total_chunks": total}),
            packet,
        )])
    }

    // ───────────── refs ─────────────

    fn cas_batch_ref_commit(
        &self,
        shard: u8,
        updates: &[RefCommitUpdate],
        main_append: Option<&MainAppendSpec>,
    ) -> OpResult<Value> {
        if usize::from(shard) >= SHARD_COUNT {
            return Err(OpError::invalid(format!("shard {shard} out of range 0..{SHARD_COUNT}")));
        }
        let check_names = |repo: &str, ref_name: &str| -> OpResult<()> {
            if repo.is_empty() || repo.len() > usize::from(u16::MAX) || repo.contains('\0') {
                return Err(OpError::invalid(format!("invalid repo id `{repo}`")));
            }
            if ref_name.is_empty() || ref_name.len() > usize::from(u16::MAX) || ref_name.contains('\0') {
                return Err(OpError::invalid(format!("invalid ref name `{ref_name}`")));
            }
            Ok(())
        };
        for u in updates {
            check_names(&u.repo, &u.ref_name)?;
            let s = shard_for_ref(&u.repo, &u.ref_name);
            if s != shard {
                return Err(OpError::invalid(format!(
                    "ref {}:{} lives in shard {s}, not {shard}",
                    u.repo, u.ref_name
                )));
            }
        }
        if let Some(m) = main_append {
            check_names(&m.repo, "main")?;
            let s = main_shard(&m.repo);
            if s != shard {
                return Err(OpError::invalid(format!(
                    "main_append for {} lives in shard {s}, not {shard}",
                    m.repo
                )));
            }
        }

        let mut txn = RefTxn::new(self.backend());
        let mut metas: Vec<(String, ChangeId, ChangeMeta)> = Vec::new();
        for u in updates {
            txn.cas(&RefCas {
                repo: u.repo.clone(),
                ref_name: u.ref_name.clone(),
                expected_seq: u.expected_seq,
                expected_head: u.expected_head,
                new_rev: u.new_rev,
                who: u.who.clone(),
                when_ns: u.when_ns,
                reason: u.reason.clone(),
            })?;
            if let Some(rest) = u.ref_name.strip_prefix("change/")
                && let Ok(cid) = ChangeId::from_str(rest)
            {
                let pos = match metas.iter().position(|(r, c, _)| r == &u.repo && *c == cid) {
                    Some(i) => Some(i),
                    None => read_change_meta(self.backend(), &u.repo, &cid)?.map(|m| {
                        metas.push((u.repo.clone(), cid, m));
                        metas.len() - 1
                    }),
                };
                if let Some(i) = pos {
                    let meta = &mut metas[i].2;
                    if meta.revisions.last() != Some(&u.new_rev) {
                        meta.revisions.push(u.new_rev);
                    }
                }
            }
        }
        for (repo, cid, meta) in &metas {
            stage_change_meta(&mut txn.batch, repo, cid, meta)?;
        }
        if let Some(m) = main_append {
            txn.main_append(
                &m.repo,
                m.main_seq,
                &MainSeqEntry {
                    revision: m.revision_id,
                    tree: m.tree_id,
                    landed_ns: m.landed_ns,
                },
            )?;
        }

        // Objects before refs (§5.2): packs + obj_idx durable, then the ref rows with SyncAll.
        self.store.sync_shard_packs(shard)?;
        self.store.flush_objects()?;
        self.store.commit_durable(&txn.batch)?;

        let rows: Vec<Value> = txn
            .rows
            .iter()
            .map(|r| {
                json!({
                    "repo": r.repo,
                    "ref": r.ref_name,
                    "seq": r.seq,
                    "old_rev": r.old_rev,
                    "new_rev": r.new_rev,
                    "prev_sha256": r.prev_sha256,
                    "entry_sha256": r.entry_sha256,
                })
            })
            .collect();
        Ok(json!({
            "shard": shard,
            "rows": rows,
            "main_seq": main_append.map(|m| m.main_seq),
        }))
    }

    // ───────────── API ─────────────

    fn api_call(
        &self,
        rid: &str,
        method: &str,
        caller_principal: &str,
        args: Value,
        payload: &[u8],
    ) -> OpResult<Vec<Frame>> {
        let vcs = self.vcs();
        let ctx = vcs.resolve_caller(caller_principal)?;
        let reply = vcs.api_call(method, &ctx, args, payload)?;
        let mut frames = Vec::with_capacity(1 + reply.payload_frames.len());
        frames.push(ok_frame(rid, reply.data));
        for (i, p) in reply.payload_frames.into_iter().enumerate() {
            frames.push(ok_frame_with_payload(rid, json!({"chunk_idx": i}), p));
        }
        Ok(frames)
    }

    // ───────────── GC and purge ─────────────

    fn gc_sweep(&self, roots: &[ObjectId], lease_ids: &[ObjectId], min_gc_age_secs: u64) -> OpResult<Value> {
        let mut all_roots = roots.to_vec();
        all_roots.extend_from_slice(lease_ids);
        let cfg = GcConfig {
            now_ns: now_ns(),
            min_gc_age_secs,
            compact: true,
        };
        let rep = self.store.gc(&all_roots, &cfg)?;
        Ok(json!({
            "scanned": rep.scanned,
            "live": rep.live,
            "young_roots": rep.young_roots,
            "swept": rep.swept.iter().collect::<Vec<_>>(),
            "swept_raw_bytes": rep.swept_raw_bytes,
            "skipped_shards": rep.skipped_shards,
            "compactions": rep.compactions.len(),
        }))
    }

    fn purge_blob(&self, repo: &str, blob_id: ObjectId, epoch: u64, purged_ns: i64) -> OpResult<Value> {
        let rep = self.store.purge_blob_with_chunks(&blob_id, purged_ns)?;
        if epoch != 0 && epoch != rep.epoch {
            tracing::warn!(
                "purge_blob: wotd asked for epoch {epoch}, store assigned epoch {}",
                rep.epoch
            );
        }
        wot_search::purge_trigram_blob(self.backend(), repo, &blob_id).map_err(VcsError::from)?;
        let blame_rows =
            wot_derived::purge_blame_cache(self.backend(), repo, None).map_err(VcsError::from)?;
        let mut gone = rep.scrubbed_chunks.clone();
        gone.push(blob_id);
        let cache_rows = self.drop_action_cache_refs(&gone)?;
        Ok(json!({
            "epoch": rep.epoch,
            "requested_epoch": epoch,
            "blob_id": rep.blob_id,
            "scrubbed_chunks": rep.scrubbed_chunks,
            "shared_chunks_kept": rep.shared_chunks_kept,
            "shards_rewritten": rep.shards_rewritten,
            "segments_rewritten": rep.segments_rewritten,
            "blame_rows_dropped": blame_rows,
            "action_cache_rows_dropped": cache_rows,
        }))
    }

    fn store_verify(
        &self,
        strict: bool,
        unreachable: bool,
        full: bool,
        roots: &[ObjectId],
        overrides: &std::collections::BTreeMap<String, String>,
    ) -> OpResult<Value> {
        let mut opts = wot_store::VerifyOptions {
            strict,
            unreachable,
            full,
            roots: roots.to_vec(),
            overrides: std::collections::BTreeMap::new(),
        };
        for (k, v) in overrides {
            opts.apply_override_str(&format!("{k}={v}"))
                .map_err(|e| OpError::invalid(e.to_string()))?;
        }
        let report = wot_store::verify_pack_store(&self.store, &opts)?;
        serde_json::to_value(&report)
            .map_err(|e| OpError::invalid(format!("failed to serialize verify report: {e}")))
    }

    /// Delete `action_cache` (+ LRU) rows whose result (or action inputs) reaches any of `gone`.
    fn drop_action_cache_refs(&self, gone: &[ObjectId]) -> OpResult<usize> {
        let gone_set: HashSet<ObjectId> = gone.iter().copied().collect();
        let mut batch = WriteBatch::new();
        let mut n = 0usize;
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ActionCache, &[])? {
            let Ok(entry) = CacheEntry::decode(&v) else { continue };
            let refs_gone = gone_set.contains(&entry.id)
                || match self.store.get_model_object(&entry.id) {
                    Ok(WotObject::ActionResult(ar)) => {
                        let c = &ar.core;
                        [
                            Some(c.action_id),
                            Some(c.stdout),
                            Some(c.stderr),
                            Some(c.output_tree),
                            c.diagnostics,
                        ]
                        .into_iter()
                        .flatten()
                        .any(|root| self.object_reaches_purged(root, &gone_set))
                    }
                    Ok(_) | Err(_) => true,
                };
            if refs_gone && k.len() == 64 {
                let action_id = ObjectId::from_slice(&k[..32]).map_err(|e| OpError::invalid(e.to_string()))?;
                let acl: [u8; 32] = k[32..].try_into().expect("32 bytes");
                batch.delete(KvPartition::ActionCache, k.clone());
                batch.delete(
                    KvPartition::ActionCacheLru,
                    action_cache_lru_key(entry.last_used_ns, &action_id, &acl).to_vec(),
                );
                n += 1;
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(n)
    }

    fn object_reaches_purged(&self, root: ObjectId, gone: &HashSet<ObjectId>) -> bool {
        let mut stack = vec![root];
        let mut visited = HashSet::new();
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            if gone.contains(&id) {
                return true;
            }
            match self.store.get_model_object(&id) {
                Ok(obj) => stack.extend(wot_store::object_children(&obj)),
                Err(StoreError::Purged(_)) => return true,
                Err(StoreError::NotFound(_)) => {}
                Err(_) => return true,
            }
        }
        false
    }

    // ───────────── key-value ─────────────

    fn kv_get(&self, part: &str, key_b64: &str) -> OpResult<Value> {
        let p = KvPartition::from_str(part)?;
        let key = b64(key_b64, "key_b64")?;
        let val = self.store.kv_get(p, &key)?;
        Ok(json!({"found": val.is_some(), "val_b64": val.map(|v| B64.encode(v))}))
    }

    fn kv_put(&self, part: &str, key_b64: &str, val_b64: &str) -> OpResult<Value> {
        let p = writable_partition(part)?;
        let key = b64(key_b64, "key_b64")?;
        let val = b64(val_b64, "val_b64")?;
        self.store.kv_put(p, &key, &val)?;
        Ok(json!({"ok": true}))
    }

    fn kv_cas(&self, part: &str, key_b64: &str, expected_b64: Option<&str>, new_b64: &str) -> OpResult<Value> {
        let p = writable_partition(part)?;
        let key = b64(key_b64, "key_b64")?;
        let expected = expected_b64.map(|e| b64(e, "expected_b64")).transpose()?;
        let new = b64(new_b64, "new_b64")?;
        self.store
            .kv_cas(p, &key, expected.as_deref(), Some(&new))?;
        Ok(json!({"ok": true}))
    }

    // ───────────── action cache ─────────────

    fn action_cache_lookup(&self, action_id: &ObjectId, acl: &ObjectId) -> OpResult<Value> {
        let acl = acl.to_bytes();
        let key = action_cache_key(action_id, &acl);
        let Some(v) = self.store.kv_get(KvPartition::ActionCache, &key)? else {
            return Ok(json!({"hit": false}));
        };
        let entry = CacheEntry::decode(&v)?;
        if !self.store.has_obj(&entry.id)? {
            // Result vanished (purged / swept): drop the stale row.
            let mut batch = WriteBatch::new();
            batch.delete(KvPartition::ActionCache, key.to_vec());
            batch.delete(
                KvPartition::ActionCacheLru,
                action_cache_lru_key(entry.last_used_ns, action_id, &acl).to_vec(),
            );
            self.store.kv_write_batch(batch)?;
            return Ok(json!({"hit": false}));
        }
        let now = self.monotonic_now_ns().max(entry.last_used_ns.saturating_add(1));
        let updated = CacheEntry {
            last_used_ns: now,
            ..entry
        };
        let mut batch = WriteBatch::new();
        batch.delete(
            KvPartition::ActionCacheLru,
            action_cache_lru_key(entry.last_used_ns, action_id, &acl).to_vec(),
        );
        batch.put(KvPartition::ActionCacheLru, action_cache_lru_key(now, action_id, &acl).to_vec(), Vec::new());
        batch.put(KvPartition::ActionCache, key.to_vec(), updated.encode().to_vec());
        self.store.kv_write_batch(batch)?;
        Ok(json!({"hit": true, "result_id": entry.id, "bytes": entry.bytes, "last_used_ns": now}))
    }

    fn action_cache_store(&self, action_id: &ObjectId, acl: &ObjectId, result_id: &ObjectId) -> OpResult<Value> {
        let acl = acl.to_bytes();
        let bytes = self.store.get_obj(result_id)?;
        let WotObject::ActionResult(ar) = WotObject::from_cbor_bytes(&bytes)
            .map_err(|e| OpError::invalid(format!("{result_id} does not decode: {e}")))?
        else {
            return Err(OpError::invalid(format!("{result_id} is not an ActionResult")));
        };
        if ar.core.action_id != *action_id {
            return Err(OpError::invalid(format!(
                "ActionResult {result_id} is for action {}, not {action_id}",
                ar.core.action_id
            )));
        }
        ar.verify_signature().map_err(|e| {
            OpError::new(
                WireErrorCode::CapabilityMissing,
                format!("ActionResult {result_id} signature does not verify: {e}"),
            )
        })?;
        let machine = KvPrincipalDirectory::new(self.backend())
            .machine_by_pubkey(&ar.executor_pubkey)?
            .filter(|(_, rec)| rec.can_sign_results())
            .map(|(id, _)| id)
            .ok_or_else(|| {
                OpError::new(
                    WireErrorCode::CapabilityMissing,
                    "ActionResult was not signed by a paired, unrevoked machine with `sign_results`",
                )
            })?;

        let c = &ar.core;
        let mut seen = HashSet::new();
        let mut size = bytes.len() as u64;
        let mut stack: Vec<ObjectId> = [Some(c.stdout), Some(c.stderr), Some(c.output_tree), c.diagnostics]
            .into_iter()
            .flatten()
            .collect();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(meta) = self.store.obj_meta(&id)? {
                size = size.saturating_add(u64::from(meta.raw_len));
            }
            if let Ok(obj) = self.store.get_model_object(&id) {
                match obj {
                    WotObject::Tree(_) | WotObject::Blob(wot_model::BlobObject::Chunked { .. }) => {
                        stack.extend(wot_store::object_children(&obj));
                    }
                    _ => {}
                }
            }
        }

        let key = action_cache_key(action_id, &acl);
        let now = self.monotonic_now_ns();
        let mut batch = WriteBatch::new();
        if let Some(old) = self.store.kv_get(KvPartition::ActionCache, &key)? {
            let old = CacheEntry::decode(&old)?;
            batch.delete(
                KvPartition::ActionCacheLru,
                action_cache_lru_key(old.last_used_ns, action_id, &acl).to_vec(),
            );
        }
        let entry = CacheEntry {
            id: *result_id,
            last_used_ns: now,
            bytes: size,
        };
        batch.put(KvPartition::ActionCache, key.to_vec(), entry.encode().to_vec());
        batch.put(KvPartition::ActionCacheLru, action_cache_lru_key(now, action_id, &acl).to_vec(), Vec::new());
        self.store.kv_write_batch(batch)?;

        let evicted = self.evict_action_cache(&key)?;
        Ok(json!({
            "stored": true,
            "bytes": size,
            "executor_machine": machine,
            "evicted": evicted,
        }))
    }

    /// Evict least-recently-used rows (never `keep`) while the cache exceeds its byte cap.
    fn evict_action_cache(&self, keep: &[u8; 64]) -> OpResult<usize> {
        let max = self.cfg.action_cache_max_bytes;
        let mut total: u64 = 0;
        for (_, v) in self.store.kv_prefix_scan(KvPartition::ActionCache, &[])? {
            if let Ok(e) = CacheEntry::decode(&v) {
                total = total.saturating_add(e.bytes);
            }
        }
        if total <= max {
            return Ok(0);
        }
        let mut batch = WriteBatch::new();
        let mut evicted = 0usize;
        for (lk, _) in self.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[])? {
            if total <= max {
                break;
            }
            if lk.len() != 72 {
                continue;
            }
            let ck = &lk[8..72];
            if ck == keep.as_slice() {
                continue;
            }
            batch.delete(KvPartition::ActionCacheLru, lk.clone());
            if let Some(v) = self.store.kv_get(KvPartition::ActionCache, ck)? {
                let e = CacheEntry::decode(&v)?;
                total = total.saturating_sub(e.bytes);
                batch.delete(KvPartition::ActionCache, ck.to_vec());
                evicted += 1;
            }
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(evicted)
    }
}

fn b64(s: &str, field: &str) -> OpResult<Vec<u8>> {
    B64.decode(s)
        .map_err(|e| OpError::invalid(format!("`{field}` is not valid base64: {e}")))
}

fn writable_partition(part: &str) -> OpResult<KvPartition> {
    let p = KvPartition::from_str(part)?;
    if matches!(p, KvPartition::ObjIdx | KvPartition::BaoIdx) {
        return Err(OpError::new(
            WireErrorCode::GrantDenied,
            format!("partition `{part}` is written only by the object store"),
        ));
    }
    Ok(p)
}

fn sshsig_verify(pubkey: &str, namespace: &str, message: &str, sig: &str) -> OpResult<Value> {
    let msg = b64(message, "message")?;
    // `sig` is base64 of a raw SSHSIG blob or of an armored PEM (an armored PEM sent as plain text
    // is accepted too); `verify_sshsig` decodes all three forms itself.
    Ok(match wot_proto::verify_sshsig(pubkey, namespace, &msg, sig.as_bytes()) {
        Ok(r) => json!({
            "ok": true,
            "flags": r.hw_flags,
            "key_kind": format!("{:?}", r.key_kind),
            "sk_counter": r.sk_counter,
            "fingerprint_sha256": hex::encode(r.fingerprint_sha256),
        }),
        Err(e) => json!({"ok": false, "flags": 0, "error": e.to_string()}),
    })
}

// ─────────────────────────────── frame loop ───────────────────────────────

/// Outcome of reading one frame off the stream.
enum Incoming {
    Frame(Frame),
    /// Well-framed message whose JSON header is invalid (stream is still in sync).
    BadHeader(FrameError),
}

/// Read one frame. `Ok(None)` = clean EOF before a frame; `Err` = the stream must be aborted.
///
/// The `FrameLen` prefix is checked (ETF, `> 4 MiB`) before anything is allocated; the frame body
/// is then read in full and decoded with [`wot_proto::read_frame`], so a bad JSON header in a
/// correctly-framed message leaves the stream in sync.
fn read_incoming<R: Read>(r: &mut R, limits: FrameLimits) -> Result<Option<Incoming>, FrameError> {
    let mut prefix = [0u8; 4];
    let n = loop {
        match r.read(&mut prefix[..1]) {
            Ok(n) => break n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    };
    if n == 0 {
        return Ok(None);
    }
    if prefix[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    r.read_exact(&mut prefix[1..])?;
    let frame_len = u32::from_be_bytes(prefix) as usize;
    if frame_len > limits.max_control_frame {
        return Err(FrameError::FrameTooLarge {
            len: frame_len,
            max: limits.max_control_frame,
        });
    }
    if frame_len < 4 {
        return Err(FrameError::InvalidLength {
            frame_len: frame_len as u32,
            json_len: 0,
        });
    }
    let mut buf = Vec::with_capacity(4 + frame_len);
    buf.extend_from_slice(&prefix);
    buf.resize(4 + frame_len, 0);
    r.read_exact(&mut buf[4..])?;
    match read_frame(&mut Cursor::new(buf), limits) {
        Ok(Some(f)) => Ok(Some(Incoming::Frame(f))),
        Ok(None) => Err(FrameError::InvalidLength {
            frame_len: frame_len as u32,
            json_len: 0,
        }),
        Err(e @ FrameError::InvalidJsonHeader(_)) => Ok(Some(Incoming::BadHeader(e))),
        Err(e) => Err(e),
    }
}

fn write_wire_error<W: Write>(w: &mut W, err: WireError, limits: FrameLimits) -> Result<(), FrameError> {
    err_frame("", &err.into()).write_to(w, limits)?;
    w.flush()?;
    Ok(())
}

/// Serve frames from `r` until clean EOF (`Ok`) or a fatal framing error (`Err`, after writing
/// exactly one error reply with `req_id: ""`).
pub fn run_frame_loop<R: Read, W: Write>(
    disp: &EngineDispatcher,
    r: &mut R,
    w: &mut W,
) -> Result<(), FrameError> {
    let limits = FrameLimits::default();
    loop {
        match read_incoming(r, limits) {
            Ok(None) => {
                w.flush()?;
                return Ok(());
            }
            Ok(Some(Incoming::Frame(f))) => {
                for reply in disp.handle_frame(&f) {
                    reply.write_to(w, limits)?;
                }
                w.flush()?;
            }
            Ok(Some(Incoming::BadHeader(e))) => {
                write_wire_error(w, e.to_wire_error(), limits)?;
            }
            Err(e) => {
                if let Err(we) = write_wire_error(w, e.to_wire_error(), limits) {
                    tracing::warn!("wot-engine: could not write the abort reply: {we}");
                }
                return Err(e);
            }
        }
    }
}

// ─────────────────────────────── tests ───────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use wot_model::{
        ActionResultCore, BlobObject, ByChain, ChangeStatus, EntryId, EntryKind, Provenance,
        RevisionObject, Timestamps, TreeEntry, TreeObject, ref_genesis_sha256,
    };
    use wot_proto::Sha256Id;
    use wot_store::DurabilityEvent;
    use wot_vcs::{
        MachineRecord, SessionRecord, UserRecord, login_key_fingerprint, read_ref_head,
        read_ref_log, verify_ref_chain,
    };

    fn setup_with(cfg: VcsConfig) -> (tempfile::TempDir, EngineDispatcher) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FjallPackStore::open(dir.path()).unwrap());
        (dir, EngineDispatcher::new(store, cfg))
    }

    fn setup() -> (tempfile::TempDir, EngineDispatcher) {
        setup_with(VcsConfig::default())
    }

    fn header(op: &str, fields: Value) -> Value {
        let mut h = json!({"v": 1, "req_id": format!("req-{op}"), "op": op});
        for (k, v) in fields.as_object().unwrap() {
            h[k] = v.clone();
        }
        h
    }

    fn call_raw(d: &EngineDispatcher, h: &Value, payload: Vec<u8>) -> Vec<(Value, Vec<u8>)> {
        let f = Frame::from_header(h, payload, FrameLimits::default()).unwrap();
        d.handle_frame(&f)
            .into_iter()
            .map(|r| (r.header_value().unwrap(), r.raw_payload))
            .collect()
    }

    fn call(d: &EngineDispatcher, op: &str, fields: Value) -> Vec<(Value, Vec<u8>)> {
        call_raw(d, &header(op, fields), Vec::new())
    }

    fn ok(replies: &[(Value, Vec<u8>)]) -> Value {
        let (h, _) = &replies[0];
        assert_eq!(h["ok"], true, "expected ok, got {h}");
        assert!(h["req_id"].as_str().unwrap().starts_with("req-"), "{h}");
        h["data"].clone()
    }

    fn err(replies: &[(Value, Vec<u8>)]) -> (String, String, Value) {
        assert_eq!(replies.len(), 1, "error replies are a single frame");
        let (h, p) = &replies[0];
        assert_eq!(h["ok"], false, "expected error, got {h}");
        assert!(p.is_empty(), "error replies carry no stream data");
        (
            h["err"]["code"].as_str().unwrap().to_owned(),
            h["err"]["msg"].as_str().unwrap().to_owned(),
            h["err"]["details"].clone(),
        )
    }

    fn blob_bytes(len: usize, seed: u8) -> Vec<u8> {
        let data: Vec<u8> = (0..len)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[0] ^ seed)
            .collect();
        WotObject::Blob(BlobObject::Inline(data)).to_cbor_bytes().unwrap()
    }

    /// Upload `bytes` through `put_obj_start/chunk/end`, returning the end reply.
    fn upload(d: &EngineDispatcher, bytes: &[u8], extra: Value) -> Vec<(Value, Vec<u8>)> {
        let (id, packets) = wot_proto::bao::encode_all_chunks(bytes).unwrap();
        let mut start = json!({"id": id, "total_len": bytes.len()});
        for (k, v) in extra.as_object().unwrap() {
            start[k] = v.clone();
        }
        let data = ok(&call(d, "put_obj_start", start));
        assert_eq!(data["chunks"], packets.len());
        for p in &packets {
            let r = call_raw(
                d,
                &header("put_obj_chunk", json!({"id": id, "chunk_idx": p.chunk_idx})),
                p.encode().unwrap(),
            );
            ok(&r);
        }
        call(d, "put_obj_end", json!({"id": id}))
    }

    fn download(d: &EngineDispatcher, id: ObjectId) -> Vec<u8> {
        let data = ok(&call(d, "get_obj_start", json!({"id": id})));
        let total = data["total_len"].as_u64().unwrap();
        let chunks = data["chunks"].as_u64().unwrap();
        let mut verifier = BaoStreamVerifier::new(id, total);
        let mut out = Vec::new();
        for i in 0..chunks {
            let r = call(d, "get_obj_chunk", json!({"id": id, "chunk_idx": i}));
            assert_eq!(ok(&r)["chunk_idx"], i);
            let pkt = BaoChunkPacket::decode(&r[0].1).unwrap();
            verifier.push_chunk(&pkt, &mut out).unwrap();
        }
        verifier.finish().unwrap();
        ok(&call(d, "get_obj_end", json!({"id": id})));
        out
    }

    fn update(repo: &str, r: &str, expected_seq: u64, expected_head: Option<ObjectId>, new_rev: ObjectId) -> Value {
        let mut u = json!({
            "repo": repo, "ref": r, "expected_seq": expected_seq, "new_rev": new_rev,
            "who": "user:alice", "when_ns": 1_700_000_000_000_000_000i64, "reason": "test",
        });
        if let Some(h) = expected_head {
            u["expected_head"] = json!(h);
        }
        u
    }

    // ───────────── objects ─────────────

    #[test]
    fn chunked_put_and_get_of_a_large_object_round_trip() {
        let (_dir, d) = setup();
        let bytes = blob_bytes(1_500_000, 3); // > 1 MiB → 23 chunk groups with proofs
        let id = ObjectId::hash_bytes(&bytes);
        let end = ok(&upload(&d, &bytes, json!({})));
        assert_eq!(end["id"], json!(id));
        assert_eq!(d.store.get_obj(&id).unwrap(), bytes);
        // Upload lease recorded at start.
        let lease = d
            .store
            .kv_get(KvPartition::Leases, &lease_key(LeaseKind::Upload, &format!("obj:{}", id.to_hex())))
            .unwrap()
            .expect("upload lease");
        let lease = LeaseEntry::decode(&lease).unwrap();
        assert_eq!(lease.payload_hash, id.to_bytes());
        assert!(lease.expires_ns > now_ns());
        assert_eq!(download(&d, id), bytes);
        // Small (single-chunk, data-only) objects too.
        let small = blob_bytes(100, 9);
        ok(&upload(&d, &small, json!({})));
        assert_eq!(download(&d, ObjectId::hash_bytes(&small)), small);
    }

    #[test]
    fn corrupt_chunk_is_rejected_at_its_exact_index_and_upload_discarded() {
        let (_dir, d) = setup();
        let bytes = blob_bytes(600_000, 5);
        let (id, packets) = wot_proto::bao::encode_all_chunks(&bytes).unwrap();
        ok(&call(&d, "put_obj_start", json!({"id": id, "total_len": bytes.len()})));
        for p in &packets[..3] {
            ok(&call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": p.chunk_idx})), p.encode().unwrap()));
        }
        let mut bad = packets[3].clone();
        bad.data[100] ^= 0xff;
        let r = call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": 3})), bad.encode().unwrap());
        let (code, msg, details) = err(&r);
        assert_eq!(code, "missing_object");
        assert!(msg.contains("chunk_idx 3"), "{msg}");
        assert_eq!(details["chunk_idx"], 3);
        // Upload discarded: further chunks / end are refused and nothing was stored.
        let r = call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": 4})), packets[4].encode().unwrap());
        assert_eq!(err(&r).0, "not_found");
        assert_eq!(err(&call(&d, "put_obj_end", json!({"id": id}))).0, "not_found");
        assert!(!d.store.has_obj(&id).unwrap());
    }

    #[test]
    fn upload_limits_and_non_objects_are_refused() {
        let (_dir, d) = setup();
        let id = ObjectId::hash_bytes(b"x");
        let r = call(&d, "put_obj_start", json!({"id": id, "total_len": MAX_UPLOAD_BYTES + 1}));
        assert_eq!(err(&r).0, "size_limit_exceeded");
        // Bytes that verify but are not a Wot object.
        let r = upload(&d, b"definitely not cbor", json!({}));
        assert_eq!(err(&r).0, "path_invalid");
        // Out-of-order chunk.
        let bytes = blob_bytes(200_000, 1);
        let (id, packets) = wot_proto::bao::encode_all_chunks(&bytes).unwrap();
        ok(&call(&d, "put_obj_start", json!({"id": id, "total_len": bytes.len()})));
        let r = call_raw(&d, &header("put_obj_chunk", json!({"id": id, "chunk_idx": 1})), packets[1].encode().unwrap());
        assert_eq!(err(&r).2["chunk_idx"], 1);
        // Missing object.
        let r = call(&d, "get_obj_start", json!({"id": ObjectId::hash_bytes(b"nope")}));
        assert_eq!(err(&r).0, "missing_object");
    }

    #[test]
    fn purged_is_returned_outside_the_verified_stream() {
        let (_dir, d) = setup();
        let bytes = blob_bytes(300, 7);
        let id = ObjectId::hash_bytes(&bytes);
        ok(&upload(&d, &bytes, json!({})));
        ok(&call(&d, "get_obj_start", json!({"id": id})));
        let rep = ok(&call(&d, "purge_blob", json!({"repo": "r", "blob_id": id, "epoch": 1, "purged_ns": 42})));
        assert_eq!(rep["epoch"], 1);
        assert_eq!(rep["blob_id"], json!(id));
        for (op, fields) in [
            ("get_obj_start", json!({"id": id})),
            ("get_obj_chunk", json!({"id": id, "chunk_idx": 0})),
            ("put_obj_start", json!({"id": id, "total_len": bytes.len()})),
        ] {
            let r = call(&d, op, fields);
            assert_eq!(err(&r).0, "purged", "{op}");
        }
    }

    // ───────────── refs ─────────────

    #[test]
    fn cas_batch_writes_genesis_and_hash_chain_objects_before_refs() {
        let (_dir, d) = setup();
        let rev1 = ObjectId::hash_bytes(&blob_bytes(10, 1));
        ok(&upload(&d, &blob_bytes(10, 1), json!({})));
        let shard = shard_for_ref("repo1", "main");
        d.store.enable_durability_trace();
        let data = ok(&call(&d, "cas_batch_ref_commit", json!({
            "shard": shard,
            "updates": [update("repo1", "main", 0, None, rev1)],
            "main_append": {"repo": "repo1", "main_seq": 1, "revision_id": rev1, "tree_id": rev1, "landed_ns": 5},
        })));
        let trace = d.store.take_durability_trace();
        assert_eq!(trace.last(), Some(&DurabilityEvent::RefsCommit), "{trace:?}");
        let fsync = trace.iter().position(|e| matches!(e, DurabilityEvent::PackFsync { .. })).expect("pack fsync");
        let persist = trace.iter().position(|e| *e == DurabilityEvent::ObjIdxPersist).expect("obj_idx persist");
        assert!(fsync < persist && persist < trace.len() - 1, "{trace:?}");

        let rows = data["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["seq"], 0);
        assert_eq!(rows[0]["prev_sha256"], json!(Sha256Id::ZERO));
        assert_eq!(rows[0]["entry_sha256"], json!(ref_genesis_sha256("repo1", "main")));
        assert_eq!(rows[1]["seq"], 1);
        assert_eq!(rows[1]["prev_sha256"], rows[0]["entry_sha256"]);
        assert!(verify_ref_chain(d.backend(), "repo1", "main").unwrap());
        assert_eq!(wot_vcs::main_entry(d.backend(), "repo1", 1).unwrap().unwrap().revision, rev1);

        // Second move chains onto the first.
        let rev2 = ObjectId::hash_bytes(b"rev2");
        let data = ok(&call(&d, "cas_batch_ref_commit", json!({
            "shard": shard, "updates": [update("repo1", "main", 1, Some(rev1), rev2)],
        })));
        assert_eq!(data["rows"][0]["seq"], 2);
        assert_eq!(data["rows"][0]["prev_sha256"], rows[1]["entry_sha256"]);
        assert!(verify_ref_chain(d.backend(), "repo1", "main").unwrap());
        assert_eq!(read_ref_head(d.backend(), "repo1", "main").unwrap().unwrap().head, rev2);
    }

    #[test]
    fn cas_mismatch_writes_nothing() {
        let (_dir, d) = setup();
        let shard = shard_for_ref("r", "main");
        let rev = ObjectId::hash_bytes(b"a");
        ok(&call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [update("r", "main", 0, None, rev)]})));
        let before_log = read_ref_log(d.backend(), "r", "main").unwrap();
        // Stale seq.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [update("r", "main", 0, None, rev)]}));
        assert_eq!(err(&r).0, "cas_mismatch");
        // Wrong head.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard,
            "updates": [update("r", "main", 1, Some(ObjectId::hash_bytes(b"zz")), rev)]}));
        assert_eq!(err(&r).0, "cas_mismatch");
        // A good update followed by a bad one in the same batch: neither lands.
        let other = (0..1000)
            .map(|i| format!("release/v{i}"))
            .find(|n| shard_for_ref("r", n) == shard)
            .unwrap();
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [
            update("r", &other, 0, None, rev),
            update("r", "main", 7, None, rev),
        ]}));
        assert_eq!(err(&r).0, "cas_mismatch");
        assert!(read_ref_head(d.backend(), "r", &other).unwrap().is_none());
        assert_eq!(read_ref_log(d.backend(), "r", "main").unwrap(), before_log);
        // main_append out of sequence.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [],
            "main_append": {"repo": "r", "main_seq": 3, "revision_id": rev, "tree_id": rev, "landed_ns": 1}}));
        assert_eq!(err(&r).0, "cas_mismatch");
        // Update routed to the wrong shard.
        let r = call(&d, "cas_batch_ref_commit", json!({"shard": (shard + 1) % 64,
            "updates": [update("r", "main", 1, None, rev)]}));
        assert_eq!(err(&r).0, "path_invalid");
    }

    #[test]
    fn change_ref_moves_update_change_meta_revisions() {
        let (_dir, d) = setup();
        let cid = ChangeId::new_v7();
        let meta = ChangeMeta {
            revisions: vec![],
            description: "d".into(),
            owner_user_id: "alice".into(),
            owner_via: vec![],
            approvals: vec![],
            split_parent: None,
            status: ChangeStatus::Open,
            imported_from: None,
        };
        let mut b = WriteBatch::new();
        stage_change_meta(&mut b, "r", &cid, &meta).unwrap();
        d.store.kv_write_batch(b).unwrap();
        let ref_name = format!("change/{}", cid);
        let shard = shard_for_ref("r", &ref_name);
        let (a, b2) = (ObjectId::hash_bytes(b"1"), ObjectId::hash_bytes(b"2"));
        ok(&call(&d, "cas_batch_ref_commit", json!({"shard": shard, "updates": [
            update("r", &ref_name, 0, None, a),
            update("r", &ref_name, 1, Some(a), b2),
        ]})));
        let m = read_change_meta(d.backend(), "r", &cid).unwrap().unwrap();
        assert_eq!(m.revisions, vec![a, b2]);
        assert_eq!(m.tip(), Some(b2));
    }

    // ───────────── kv ─────────────

    #[test]
    fn kv_get_put_cas() {
        let (_dir, d) = setup();
        let k = B64.encode(b"repo-x");
        let r = ok(&call(&d, "kv_get", json!({"part": "repos", "key_b64": k})));
        assert_eq!(r["found"], false);
        ok(&call(&d, "kv_put", json!({"part": "repos", "key_b64": k, "val_b64": B64.encode(b"v1")})));
        let r = ok(&call(&d, "kv_get", json!({"part": "repos", "key_b64": k})));
        assert_eq!(r["val_b64"], B64.encode(b"v1"));
        ok(&call(&d, "kv_cas", json!({"part": "repos", "key_b64": k,
            "expected_b64": B64.encode(b"v1"), "new_b64": B64.encode(b"v2")})));
        let r = call(&d, "kv_cas", json!({"part": "repos", "key_b64": k,
            "expected_b64": B64.encode(b"v1"), "new_b64": B64.encode(b"v3")}));
        let (code, _, details) = err(&r);
        assert_eq!(code, "cas_mismatch");
        assert_eq!(details["current_b64"], B64.encode(b"v2"));
        // expected absent = must not exist
        let r = call(&d, "kv_cas", json!({"part": "repos", "key_b64": k, "new_b64": B64.encode(b"v4")}));
        assert_eq!(err(&r).0, "cas_mismatch");
        let k2 = B64.encode(b"fresh");
        ok(&call(&d, "kv_cas", json!({"part": "repos", "key_b64": k2, "new_b64": B64.encode(b"n")})));
        // Refusals.
        for part in ["obj_idx", "bao_idx"] {
            let r = call(&d, "kv_put", json!({"part": part, "key_b64": k, "val_b64": k}));
            assert_eq!(err(&r).0, "grant_denied");
            let r = call(&d, "kv_cas", json!({"part": part, "key_b64": k, "new_b64": k}));
            assert_eq!(err(&r).0, "grant_denied");
        }
        assert_eq!(err(&call(&d, "kv_get", json!({"part": "nope", "key_b64": k}))).0, "not_found");
        assert_eq!(err(&call(&d, "kv_get", json!({"part": "repos", "key_b64": "!!"}))).0, "path_invalid");
    }

    // ───────────── action cache ─────────────

    fn signed_result(d: &EngineDispatcher, sk: &SigningKey, action_id: ObjectId, tamper: bool) -> ObjectId {
        let out = d.store.put_obj(&blob_bytes(1000, 2)).unwrap();
        let core = ActionResultCore {
            action_id,
            exit_code: 0,
            stdout: out,
            stderr: out,
            output_tree: out,
            diagnostics: None,
            produced_ns: 1,
        };
        let mut ar = core.sign(sk, 5).unwrap();
        if tamper {
            ar.ed25519_sig[0] ^= 1;
        }
        d.store
            .put_obj(&WotObject::ActionResult(ar).to_cbor_bytes().unwrap())
            .unwrap()
    }

    fn pair(d: &EngineDispatcher, id: &str, sk: &SigningKey, caps: &[&str], revoked: bool) {
        KvPrincipalDirectory::new(d.backend())
            .put_machine(id, &MachineRecord {
                device_pubkey: sk.verifying_key().to_bytes(),
                capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
                paired_by_user_id: "alice".into(),
                paired_ns: 0,
                revoked,
            })
            .unwrap();
    }

    #[test]
    fn action_cache_checks_signature_and_capability() {
        let (_dir, d) = setup();
        let acl = ObjectId::hash_bytes(b"acl");
        let good = SigningKey::from_bytes(&[1u8; 32]);
        let host_only = SigningKey::from_bytes(&[2u8; 32]);
        let revoked = SigningKey::from_bytes(&[3u8; 32]);
        let stranger = SigningKey::from_bytes(&[4u8; 32]);
        pair(&d, "m-good", &good, &["host", "sign_results"], false);
        pair(&d, "m-host", &host_only, &["host"], false);
        pair(&d, "m-rev", &revoked, &["sign_results"], true);

        let action = ObjectId::hash_bytes(b"action-1");
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": acl})))["hit"], false);
        for (sk, tamper) in [(&host_only, false), (&revoked, false), (&stranger, false), (&good, true)] {
            let rid = signed_result(&d, sk, action, tamper);
            let r = call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": rid}));
            assert_eq!(err(&r).0, "capability_missing");
        }
        // Result for another action is refused.
        let rid_other = signed_result(&d, &good, ObjectId::hash_bytes(b"other"), false);
        let r = call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": rid_other}));
        assert_eq!(err(&r).0, "path_invalid");
        // Not an ActionResult.
        let blob = d.store.put_obj(&blob_bytes(5, 5)).unwrap();
        let r = call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": blob}));
        assert_eq!(err(&r).0, "path_invalid");

        let rid = signed_result(&d, &good, action, false);
        let s = ok(&call(&d, "action_cache_store", json!({"action_id": action, "acl_domain_hash": acl, "result_id": rid})));
        assert_eq!(s["executor_machine"], "m-good");
        assert!(s["bytes"].as_u64().unwrap() > 1000);
        let l1 = ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": acl})));
        assert_eq!(l1["hit"], true);
        assert_eq!(l1["result_id"], json!(rid));
        let l2 = ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": acl})));
        assert!(l2["last_used_ns"].as_i64() > l1["last_used_ns"].as_i64());
        // Exactly one LRU row survives the touches.
        assert_eq!(d.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[]).unwrap().len(), 1);
        // A different ACL domain does not see it.
        let other_acl = ObjectId::hash_bytes(b"acl2");
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": action, "acl_domain_hash": other_acl})))["hit"], false);
    }

    #[test]
    fn action_cache_evicts_least_recently_used_over_the_cap() {
        let cfg = VcsConfig {
            action_cache_max_bytes: 1,
            ..VcsConfig::default()
        };
        let (_dir, d) = setup_with(cfg);
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        pair(&d, "m", &sk, &["sign_results"], false);
        let acl = ObjectId::hash_bytes(b"acl");
        let (a1, a2) = (ObjectId::hash_bytes(b"a1"), ObjectId::hash_bytes(b"a2"));
        let r1 = signed_result(&d, &sk, a1, false);
        let s1 = ok(&call(&d, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));
        assert_eq!(s1["evicted"], 0, "the row just stored is never evicted");
        let r2 = signed_result(&d, &sk, a2, false);
        let s2 = ok(&call(&d, "action_cache_store", json!({"action_id": a2, "acl_domain_hash": acl, "result_id": r2})));
        assert_eq!(s2["evicted"], 1);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a2, "acl_domain_hash": acl})))["hit"], true);
        assert_eq!(d.store.kv_prefix_scan(KvPartition::ActionCacheLru, &[]).unwrap().len(), 1);
    }

    #[test]
    fn action_cache_eviction_preserves_most_recently_looked_up() {
        let (_dir, d0) = setup();
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        pair(&d0, "m", &sk, &["sign_results"], false);
        let acl = ObjectId::hash_bytes(b"acl");
        let (a1, a2, a3) = (
            ObjectId::hash_bytes(b"b1"),
            ObjectId::hash_bytes(b"b2"),
            ObjectId::hash_bytes(b"b3"),
        );
        let r1 = signed_result(&d0, &sk, a1, false);
        let s1 = ok(&call(&d0, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));
        let one_size = s1["bytes"].as_u64().unwrap();
        // Allow 2 entries, so storing a 3rd evicts the older unused one (a2 after a1 is touched).
        let cfg = VcsConfig {
            action_cache_max_bytes: one_size * 2 + 10,
            ..VcsConfig::default()
        };
        let (_dir, d) = setup_with(cfg);
        pair(&d, "m", &sk, &["sign_results"], false);
        let r1 = signed_result(&d, &sk, a1, false);
        let r2 = signed_result(&d, &sk, a2, false);
        let r3 = signed_result(&d, &sk, a3, false);
        ok(&call(&d, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));
        ok(&call(&d, "action_cache_store", json!({"action_id": a2, "acl_domain_hash": acl, "result_id": r2})));
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], true);
        let s3 = ok(&call(&d, "action_cache_store", json!({"action_id": a3, "acl_domain_hash": acl, "result_id": r3})));
        assert_eq!(s3["evicted"], 1);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], true);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a2, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a3, "acl_domain_hash": acl})))["hit"], true);
    }

    // ───────────── sshsig ─────────────

    fn ssh_string(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }

    /// Hand-built OpenSSH `SSHSIG` (ed25519, sha256) — `ssh-key` is not a dependency here.
    fn make_sshsig(seed: [u8; 32], namespace: &str, msg: &[u8]) -> (String, Vec<u8>) {
        let sk = SigningKey::from_bytes(&seed);
        let mut pk_blob = Vec::new();
        ssh_string(&mut pk_blob, b"ssh-ed25519");
        ssh_string(&mut pk_blob, &sk.verifying_key().to_bytes());
        let pubkey = format!("ssh-ed25519 {} test@wot", B64.encode(&pk_blob));
        let mut signed = b"SSHSIG".to_vec();
        ssh_string(&mut signed, namespace.as_bytes());
        ssh_string(&mut signed, b"");
        ssh_string(&mut signed, b"sha256");
        ssh_string(&mut signed, &Sha256::digest(msg));
        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, b"ssh-ed25519");
        ssh_string(&mut sig_blob, &sk.sign(&signed).to_bytes());
        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut out, &pk_blob);
        ssh_string(&mut out, namespace.as_bytes());
        ssh_string(&mut out, b"");
        ssh_string(&mut out, b"sha256");
        ssh_string(&mut out, &sig_blob);
        (pubkey, out)
    }

    #[test]
    fn sshsig_verify_accepts_valid_and_rejects_tampered() {
        let (_dir, d) = setup();
        let msg = b"wot-auth-v1 challenge";
        let (pubkey, sig) = make_sshsig([5u8; 32], "wot-login-v1", msg);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": pubkey, "namespace": "wot-login-v1",
            "message": B64.encode(msg), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["flags"], 0);
        // Wrong namespace, wrong message, wrong key.
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": pubkey, "namespace": "other",
            "message": B64.encode(msg), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], false);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": pubkey, "namespace": "wot-login-v1",
            "message": B64.encode(b"other"), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], false);
        let (other_pub, _) = make_sshsig([6u8; 32], "wot-login-v1", msg);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": other_pub, "namespace": "wot-login-v1",
            "message": B64.encode(msg), "sig": B64.encode(&sig)})));
        assert_eq!(r["ok"], false);
        let r = ok(&call(&d, "sshsig_verify", json!({"pubkey": "garbage", "namespace": "wot-login-v1",
            "message": B64.encode(msg), "sig": "AAAA"})));
        assert_eq!(r["ok"], false);
    }

    fn make_sk_sshsig(seed: [u8; 32], app: &str, namespace: &str, msg: &[u8], flags: u8, counter: u32) -> (String, Vec<u8>) {
        let sk = SigningKey::from_bytes(&seed);
        let mut pk_blob = Vec::new();
        ssh_string(&mut pk_blob, b"sk-ssh-ed25519@openssh.com");
        ssh_string(&mut pk_blob, &sk.verifying_key().to_bytes());
        ssh_string(&mut pk_blob, app.as_bytes());
        let pubkey = format!("sk-ssh-ed25519@openssh.com {} fido2@wot", B64.encode(&pk_blob));

        let mut inner = b"SSHSIG".to_vec();
        ssh_string(&mut inner, namespace.as_bytes());
        ssh_string(&mut inner, b"");
        ssh_string(&mut inner, b"sha256");
        ssh_string(&mut inner, &Sha256::digest(msg));

        let mut sk_payload = Vec::new();
        sk_payload.extend_from_slice(&Sha256::digest(app.as_bytes()));
        sk_payload.push(flags);
        sk_payload.extend_from_slice(&counter.to_be_bytes());
        sk_payload.extend_from_slice(&Sha256::digest(&inner));

        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, b"sk-ssh-ed25519@openssh.com");
        ssh_string(&mut sig_blob, &sk.sign(&sk_payload).to_bytes());
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut out, &pk_blob);
        ssh_string(&mut out, namespace.as_bytes());
        ssh_string(&mut out, b"");
        ssh_string(&mut out, b"sha256");
        ssh_string(&mut out, &sig_blob);
        (pubkey, out)
    }

    #[test]
    fn sshsig_verify_extracts_hardware_flags_for_sk_ed25519() {
        let (_dir, d) = setup();
        let msg = b"hw-touch";
        let (pubkey, sig) = make_sk_sshsig([8u8; 32], "ssh:", "wot-login-v1", msg, 0x05, 42);
        let r = ok(&call(&d, "sshsig_verify", json!({
            "pubkey": pubkey, "namespace": "wot-login-v1", "message": B64.encode(msg), "sig": B64.encode(&sig)
        })));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["flags"], 0x05);
        assert_eq!(r["sk_counter"], 42);
    }

    // ───────────── agent upload, merge_rebase, checks, derive, gc, purge ─────────────

    fn seed_user_session(d: &EngineDispatcher, token: &str) {
        let dir = KvPrincipalDirectory::new(d.backend());
        let key = b"user-key";
        dir.put_user("alice", &UserRecord {
            display_name: "Alice".into(),
            email: "alice@example.com".into(),
            login_keys: vec![key.to_vec()],
            brain_owner: true,
            disabled: false,
        }).unwrap();
        dir.put_session(token, &SessionRecord {
            principal_kind: wot_model::PrincipalKind::User,
            user_id: "alice".into(),
            via: vec![],
            grant: None,
            expires_ns: now_ns() + 3_600_000_000_000,
            revoked: false,
            login_key_fp: login_key_fingerprint(key),
            login_ns: now_ns(),
            hw_flags: 0,
        }).unwrap();
    }

    #[test]
    fn agent_content_upload_stages_blob_and_returns_ticket() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        let raw = b"hello file content from agent".to_vec();
        let raw_id = ObjectId::hash_bytes(&raw);

        // Unknown caller rejected immediately at put_obj_start.
        let r = call(&d, "put_obj_start", json!({
            "id": raw_id, "total_len": raw.len(), "caller_principal": "token:bogus"
        }));
        assert_eq!(err(&r).0, "unauthenticated");

        // Non-string caller_principal rejected.
        let r = call(&d, "put_obj_start", json!({
            "id": raw_id, "total_len": raw.len(), "caller_principal": 123
        }));
        assert_eq!(err(&r).0, "path_invalid");

        // Valid content upload returns UploadTicket and stores BlobObject (not raw bytes).
        let ticket = ok(&upload(&d, &raw, json!({"caller_principal": "token:tok-alice"})));
        let blob_id: ObjectId = serde_json::from_value(ticket["blob_id"].clone()).unwrap();
        assert_ne!(blob_id, raw_id);
        assert!(!d.store.has_obj(&raw_id).unwrap());
        assert_eq!(ticket["size"], raw.len() as u64);
        assert!(ticket["upload_id"].as_str().unwrap().starts_with("user:alice/"));
        let obj = d.store.get_model_object(&blob_id).unwrap();
        assert_eq!(obj, WotObject::Blob(BlobObject::Inline(raw)));
    }

    #[test]
    fn api_call_commit_with_upload_id_uses_durable_committer_and_read_streams_bao_chunks() {
        let (_dir, d) = setup();
        seed_user_session(&d, "tok-alice");
        // Stream > 64 KiB so `read` produces multiple RawPayload bao_chunk frames.
        let content: Vec<u8> = (0..140_000).map(|i| (i % 251) as u8).collect();
        let ticket = ok(&upload(&d, &content, json!({"caller_principal": "token:tok-alice"})));
        let upload_id = ticket["upload_id"].as_str().unwrap().to_owned();

        d.store.enable_durability_trace();
        let commit_data = ok(&call(&d, "api_call", json!({
            "method": "commit",
            "caller_principal": "token:tok-alice",
            "args": {
                "repo": "r1",
                "edits": [{"kind": "write_bytes", "path": "big.bin", "upload_id": upload_id}],
                "description": "streamed upload"
            }
        })));
        let trace = d.store.take_durability_trace();
        assert_eq!(trace.last(), Some(&DurabilityEvent::RefsCommit), "{trace:?}");
        assert!(trace.contains(&DurabilityEvent::ObjIdxPersist), "{trace:?}");

        let change_id = commit_data["change_id"].as_str().unwrap();
        let frames = call(&d, "api_call", json!({
            "method": "read",
            "caller_principal": "token:tok-alice",
            "args": {
                "repo": "r1",
                "path": "big.bin",
                "at": format!("change:{change_id}")
            }
        }));
        assert!(frames.len() >= 4, "1 header + >=3 bao_chunk frames, got {}", frames.len());
        let head = ok(&frames);
        let root: ObjectId = serde_json::from_value(head["root"].clone()).unwrap();
        let chunks = head["chunks"].as_u64().unwrap();
        assert_eq!(frames.len(), 1 + chunks as usize);

        let mut verifier = BaoStreamVerifier::new(root, content.len() as u64);
        let mut reassembled = Vec::new();
        for (i, (h, raw_payload)) in frames[1..].iter().enumerate() {
            assert_eq!(h["v"], 1);
            assert_eq!(h["req_id"], "req-api_call");
            assert_eq!(h["ok"], true);
            assert_eq!(h["data"]["chunk_idx"], i);
            let pkt = BaoChunkPacket::decode(raw_payload).unwrap();
            verifier.push_chunk(&pkt, &mut reassembled).unwrap();
        }
        verifier.finish().unwrap();
        assert_eq!(reassembled, content);
    }

    fn put_tree(d: &EngineDispatcher, entries: Vec<TreeEntry>) -> ObjectId {
        let tree = TreeObject::new(entries, None).unwrap();
        d.store.put_model_object(&WotObject::Tree(tree)).unwrap()
    }

    fn put_blob(d: &EngineDispatcher, data: &[u8]) -> (ObjectId, u64) {
        let id = d.store.put_model_object(&WotObject::Blob(BlobObject::Inline(data.to_vec()))).unwrap();
        (id, data.len() as u64)
    }

    #[test]
    fn merge_rebase_check_get_ratified_and_derive_step_work_end_to_end() {
        let (_dir, d) = setup();
        let (check_id, check_sz) = put_blob(&d, b"name = \"unit\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\n");
        let wot_checks_tree = put_tree(&d, vec![TreeEntry {
            name: b"unit.toml".to_vec(), kind: EntryKind::File, id: EntryId::Wot(check_id), size: check_sz,
        }]);
        let wot_tree = put_tree(&d, vec![TreeEntry {
            name: b"checks".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_checks_tree), size: 0,
        }]);
        let (f1, s1) = put_blob(&d, b"v1\n");
        let base_tree = put_tree(&d, vec![
            TreeEntry { name: b".wot".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_tree), size: 0 },
            TreeEntry { name: b"a.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f1), size: s1 },
        ]);
        let ts = Timestamps { author_ns: 100, author_tz_min: 0, commit_ns: 100, commit_tz_min: 0 };
        let by = ByChain::user("alice", "Alice", "alice@example.com");
        let base_rev = d.store.put_model_object(&WotObject::Revision(RevisionObject {
            tree: base_tree, parents: vec![], changed: vec![], change_id: ChangeId::new_v7(),
            description: "base".into(), by: by.clone(), provenance: Provenance::default(),
            timestamps: ts, git_meta_hash: None, co_authors: vec![], predecessors: vec![], git_author: None,
        })).unwrap();

        let shard = shard_for_ref("repo", "main");
        ok(&call(&d, "cas_batch_ref_commit", json!({
            "shard": shard,
            "updates": [update("repo", "main", 0, None, base_rev)],
            "main_append": {"repo": "repo", "main_seq": 1, "revision_id": base_rev, "tree_id": base_tree, "landed_ns": 100},
        })));

        // Derive main@1 and read ratified checks.
        let derived = ok(&call(&d, "derive_step", json!({"repo": "repo", "main_seq": 1})));
        assert_eq!(derived["derived_seq"], 1);
        let checks = ok(&call(&d, "check_get_ratified", json!({"repo": "repo", "main_seq": 1})));
        assert_eq!(checks["main_seq"], 1);
        assert_eq!(checks["checks"].as_array().unwrap().len(), 1);
        assert_eq!(checks["checks"][0]["name"], "unit");

        // Create two divergent child revisions from base_rev and merge_rebase head onto onto.
        let (f_onto, s_onto) = put_blob(&d, b"v2-onto\n");
        let onto_tree = put_tree(&d, vec![
            TreeEntry { name: b".wot".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_tree), size: 0 },
            TreeEntry { name: b"a.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f_onto), size: s_onto },
        ]);
        let onto_rev = d.store.put_model_object(&WotObject::Revision(RevisionObject {
            tree: onto_tree, parents: vec![base_rev], changed: vec![], change_id: ChangeId::new_v7(),
            description: "onto".into(), by: by.clone(), provenance: Provenance::default(),
            timestamps: ts, git_meta_hash: None, co_authors: vec![], predecessors: vec![], git_author: None,
        })).unwrap();
        let (f_head, s_head) = put_blob(&d, b"side\n");
        let head_tree = put_tree(&d, vec![
            TreeEntry { name: b".wot".to_vec(), kind: EntryKind::Tree, id: EntryId::Wot(wot_tree), size: 0 },
            TreeEntry { name: b"a.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f1), size: s1 },
            TreeEntry { name: b"b.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(f_head), size: s_head },
        ]);
        let head_cid = ChangeId::new_v7();
        let head_rev = d.store.put_model_object(&WotObject::Revision(RevisionObject {
            tree: head_tree, parents: vec![base_rev], changed: vec![], change_id: head_cid,
            description: "head".into(), by: by.clone(), provenance: Provenance::default(),
            timestamps: ts, git_meta_hash: None, co_authors: vec![], predecessors: vec![], git_author: None,
        })).unwrap();

        let mr = ok(&call(&d, "merge_rebase", json!({
            "repo": "repo",
            "base_rev": base_rev,
            "head_rev": head_rev,
            "onto_rev": onto_rev,
            "change_id": head_cid.as_uuid(),
            "by": by,
            "description": "rebased",
            "provenance": {},
            "timestamps": ts,
        })));
        assert_eq!(mr["clean"], true);
        let merged_rev_id: ObjectId = serde_json::from_value(mr["rev_id"].clone()).unwrap();
        let WotObject::Revision(merged_rev) = d.store.get_model_object(&merged_rev_id).unwrap() else { panic!() };
        assert_eq!(merged_rev.parents, vec![onto_rev]);
        assert_eq!(merged_rev.predecessors, vec![head_rev]);
    }

    #[test]
    fn gc_sweep_respects_roots_and_sweeps_old_unreferenced_objects() {
        let (_dir, d) = setup();
        let old_ns = 1_000_000u64; // way in the past
        let keep_bytes = blob_bytes(50, 1);
        let lease_bytes = blob_bytes(50, 2);
        let drop_bytes = blob_bytes(50, 3);
        let keep_id = d.store.put_obj_at(&keep_bytes, old_ns).unwrap();
        let lease_id = d.store.put_obj_at(&lease_bytes, old_ns).unwrap();
        let drop_id = d.store.put_obj_at(&drop_bytes, old_ns).unwrap();

        let rep = ok(&call(&d, "gc_sweep", json!({
            "roots": [keep_id], "lease_ids": [lease_id], "min_gc_age_secs": 60
        })));
        let swept: Vec<ObjectId> = serde_json::from_value(rep["swept"].clone()).unwrap();
        assert_eq!(swept, vec![drop_id]);
        assert!(d.store.has_obj(&keep_id).unwrap());
        assert!(d.store.has_obj(&lease_id).unwrap());
        assert!(!d.store.has_obj(&drop_id).unwrap());
    }

    #[test]
    fn purge_blob_drops_referencing_action_cache_rows_and_keeps_unrelated() {
        let (_dir, d) = setup();
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        pair(&d, "m", &sk, &["sign_results"], false);
        let acl = ObjectId::hash_bytes(b"acl");

        let (secret, secret_sz) = put_blob(&d, b"secret");
        let (clean, _) = put_blob(&d, b"clean");
        let out_tree_with_secret = put_tree(&d, vec![TreeEntry {
            name: b"leak.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(secret), size: secret_sz,
        }]);
        let empty_tree = put_tree(&d, vec![]);

        // Action 1: references secret directly via stdout.
        let a1 = ObjectId::hash_bytes(b"act-direct");
        let r1 = d.store.put_model_object(&WotObject::ActionResult(ActionResultCore {
            action_id: a1, exit_code: 0, stdout: secret, stderr: clean, output_tree: empty_tree,
            diagnostics: None, produced_ns: 1,
        }.sign(&sk, 1).unwrap())).unwrap();
        ok(&call(&d, "action_cache_store", json!({"action_id": a1, "acl_domain_hash": acl, "result_id": r1})));

        // Action 2: references secret inside output_tree.
        let a2 = ObjectId::hash_bytes(b"act-tree");
        let r2 = d.store.put_model_object(&WotObject::ActionResult(ActionResultCore {
            action_id: a2, exit_code: 0, stdout: clean, stderr: clean, output_tree: out_tree_with_secret,
            diagnostics: None, produced_ns: 1,
        }.sign(&sk, 1).unwrap())).unwrap();
        ok(&call(&d, "action_cache_store", json!({"action_id": a2, "acl_domain_hash": acl, "result_id": r2})));

        // Action 3: clean, unrelated.
        let a3 = ObjectId::hash_bytes(b"act-clean");
        let r3 = d.store.put_model_object(&WotObject::ActionResult(ActionResultCore {
            action_id: a3, exit_code: 0, stdout: clean, stderr: clean, output_tree: empty_tree,
            diagnostics: None, produced_ns: 1,
        }.sign(&sk, 1).unwrap())).unwrap();
        ok(&call(&d, "action_cache_store", json!({"action_id": a3, "acl_domain_hash": acl, "result_id": r3})));

        let rep = ok(&call(&d, "purge_blob", json!({"repo": "r", "blob_id": secret, "epoch": 1, "purged_ns": 99})));
        assert_eq!(rep["action_cache_rows_dropped"], 2);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a1, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a2, "acl_domain_hash": acl})))["hit"], false);
        assert_eq!(ok(&call(&d, "action_cache_lookup", json!({"action_id": a3, "acl_domain_hash": acl})))["hit"], true);
    }

    // ───────────── envelope / loop ─────────────

    #[test]
    fn bad_requests_get_error_replies() {
        let (_dir, d) = setup();
        let r = call_raw(&d, &json!({"v": 1, "req_id": "q1", "op": "no_such_op"}), Vec::new());
        assert_eq!(r[0].0["req_id"], "q1");
        assert_eq!(err(&r).0, "not_found");
        let r = call_raw(&d, &json!({"v": 1, "req_id": "q2", "op": "kv_get"}), Vec::new());
        assert_eq!(err(&r).0, "path_invalid");
        let r = call_raw(&d, &json!({"v": 2, "req_id": "q3", "op": "kv_get", "part": "repos", "key_b64": ""}), Vec::new());
        assert_eq!(err(&r).0, "path_invalid");
        let r = call(&d, "git_import", json!({"repo": "r", "url": "u", "incremental": false}));
        assert_eq!(err(&r).0, "not_found");
    }

    fn encode(h: &Value, payload: &[u8]) -> Vec<u8> {
        Frame::from_header(h, payload.to_vec(), FrameLimits::default())
            .unwrap()
            .encode(FrameLimits::default())
            .unwrap()
    }

    fn decode_all(mut out: &[u8]) -> Vec<Value> {
        let mut v = Vec::new();
        while let Some(f) = read_frame(&mut out, FrameLimits::default()).unwrap() {
            v.push(f.header_value().unwrap());
        }
        v
    }

    #[test]
    fn frame_loop_continues_after_bad_json_and_aborts_on_etf_or_oversize() {
        let (_dir, d) = setup();
        let kv_get = header("kv_get", json!({"part": "repos", "key_b64": ""}));
        // Well-framed message whose header is not JSON, with a raw payload: stream stays in sync.
        let mut input = Vec::new();
        let junk = b"not json";
        input.extend_from_slice(&((4 + junk.len() + 3) as u32).to_be_bytes());
        input.extend_from_slice(&(junk.len() as u32).to_be_bytes());
        input.extend_from_slice(junk);
        input.extend_from_slice(b"xyz");
        input.extend(encode(&kv_get, b""));
        let mut out = Vec::new();
        run_frame_loop(&d, &mut input.as_slice(), &mut out).unwrap();
        let replies = decode_all(&out);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["ok"], false);
        assert_eq!(replies[1]["ok"], true);

        // ETF after a good frame: one reply for the good frame, one error, then abort.
        let mut input = encode(&kv_get, b"");
        input.extend_from_slice(&[131, 104, 2, 100, 0]);
        input.extend(encode(&kv_get, b""));
        let mut out = Vec::new();
        assert!(matches!(run_frame_loop(&d, &mut input.as_slice(), &mut out), Err(FrameError::ErlangEtf)));
        let replies = decode_all(&out);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[1]["req_id"], "");
        assert_eq!(replies[1]["err"]["code"], "brain_unreachable");

        // Oversized FrameLen.
        let mut input = ((5 * 1024 * 1024) as u32).to_be_bytes().to_vec();
        input.extend_from_slice(&[0u8; 16]);
        let mut out = Vec::new();
        assert!(matches!(run_frame_loop(&d, &mut input.as_slice(), &mut out), Err(FrameError::FrameTooLarge { .. })));
        let replies = decode_all(&out);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["err"]["code"], "frame_too_large");

        // Inconsistent JsonLen and truncated frames abort too.
        let mut input = 10u32.to_be_bytes().to_vec();
        input.extend_from_slice(&100u32.to_be_bytes());
        input.extend_from_slice(&[b'{'; 6]);
        let mut out = Vec::new();
        assert!(run_frame_loop(&d, &mut input.as_slice(), &mut out).is_err());
        assert_eq!(decode_all(&out).len(), 1);
        let input = encode(&kv_get, b"");
        let mut out = Vec::new();
        assert!(run_frame_loop(&d, &mut &input[..input.len() - 2], &mut out).is_err());
        assert_eq!(decode_all(&out).len(), 1);

        // Clean EOF.
        let mut out = Vec::new();
        run_frame_loop(&d, &mut [].as_slice(), &mut out).unwrap();
        assert!(out.is_empty());
    }
}
