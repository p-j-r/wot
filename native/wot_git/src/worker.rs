//! The §2.2 framed worker (`wot-git serve`) and the CLI-helper entry points.
//!
//! Wire format (`<<FrameLen:32/big, JsonLen:32/big, JsonHeader, RawPayload>>`, ≤ 4 MiB control
//! frames, ≤ 1 MiB payload chunks) comes from `wot_proto::frame`. Each request is a §21.1 JSON
//! envelope `{ "v": 1, "req_id": "...", "op": "...", ... }`; every reply is
//! `{ "v": 1, "req_id": "...", "ok": true|false, "data"?: ..., "err"?: {"code","msg"} }`.
//!
//! Operations (§21.2, "between `wotd` and `wot-git`"):
//!
//! | op | request fields | reply `data` |
//! |---|---|---|
//! | `git_import` | `repo`, `url` (local path / bundle), `branch?`, `incremental`, extras `until?`, `owner_user_id?`, `owner_name?`, `owner_email?` | [`ImportReport`](crate::import::ImportReport) JSON |
//! | `git_export` | `repo`, `target` (git dir), `force_with_lease`, extras `ref?`, `expected_old?`, `at?` (`main@N` / `rev:blake3:..`), `wot_rev_trailer?` | [`ExportReport`](crate::export::ExportReport) JSON |
//! | `git_read_map` | `repo`, `git_oid` | `{found, wot_id?, map_cbor_b64?}` |
//! | `git_write_map` | `repo`, `git_oid`, `map_cbor_b64` | `{written: true}` |
//! | `git_obj_stream` | `repo`, `direction` = `from_git` (`git_dir`, `oid`) or `to_git` (`git_dir`, `kind`, `size`, `chunks`) | `{kind,size,chunks,oid?}`; payload travels in `git_obj_chunk` frames (≤ 1 MiB) |
//! | `git_check_push` | `repo`, `url`, `branch?`, `remote?`, `known_good?` | quarantine report JSON |

use std::io::{self, Read, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use wot_model::{ChangeId, MAX_BLOB_BYTES, validate_repo_id};
use wot_proto::{
    Frame, FrameError, FrameLimits, MAX_STREAM_CHUNK, ObjectId, WireError, WireErrorCode,
    WireReply, read_frame,
};
use wot_store::{KvPartition, StoreBackend, WriteBatch};

use crate::export::{ExportAt, ExportOptions, RefLease, export};
use crate::import::{ImportOptions, import_path, queue_map_entry, read_map_entry};
use crate::meta::{GitMapEntry, ImportIdentity, ObjKind, git_map_forward_key};
use crate::sanitize::{Mode, QuarantineContext, Sanitizer, check_direct_push};
use crate::source::{GitSink, GitSource, ObjectSource};
use crate::{GitError, GitHashKind, GitOid, Result, oid_hex, parse_oid};

/// Strict upper bound on chunk count accepted by `git_obj_stream` (`to_git`).
const MAX_OBJECT_CHUNKS: u64 = ((MAX_BLOB_BYTES as u64) / (MAX_STREAM_CHUNK as u64)).saturating_mul(4) + 16;

/// Why [`serve`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum ServeExit {
    /// Peer closed stdin cleanly.
    Eof,
}

fn local_path(url: &str) -> Result<&Path> {
    if let Some(p) = url.strip_prefix("file://") {
        return Ok(Path::new(p));
    }
    if url.contains("://") || url.starts_with("git@") {
        return Err(GitError::Unsupported(format!(
            "`{url}`: wot-git operates strictly on local git repositories and bundles (airgapped worker); \
             configure `[git_bridge].mirror_roots` in `wotd.toml`, clone or `git fetch` into a local bare mirror \
             under one of those roots, and pass that local mirror path instead"
        )));
    }
    Ok(Path::new(url))
}

fn str_field<'a>(h: &'a Value, k: &str) -> Result<&'a str> {
    h.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| GitError::Invalid(format!("missing string field `{k}`")))
}

fn repo_field(h: &Value) -> Result<&str> {
    let repo = str_field(h, "repo")?;
    validate_repo_id(repo).map_err(|e| GitError::Invalid(e.to_string()))?;
    Ok(repo)
}

fn opt_str<'a>(h: &'a Value, k: &str) -> Option<&'a str> {
    h.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Parse an `at` selector (`main@tip`, `main@N`, or `rev:blake3:<hex>`).
pub fn parse_at(s: &str) -> Result<ExportAt> {
    if s == "main@tip" {
        return Ok(ExportAt::Tip);
    }
    if let Some(n) = s.strip_prefix("main@") {
        return n
            .parse()
            .map(ExportAt::Seq)
            .map_err(|_| GitError::Invalid(format!("bad selector `{s}`")));
    }
    if let Some(r) = s.strip_prefix("rev:") {
        return ObjectId::from_hex(r.trim_start_matches("blake3:"))
            .map(ExportAt::Rev)
            .map_err(|e| GitError::Invalid(e.to_string()));
    }
    Err(GitError::Invalid(format!(
        "unsupported `at` selector `{s}`"
    )))
}

fn import_options(h: &Value) -> Result<ImportOptions> {
    let mut o = ImportOptions::new(repo_field(h)?);
    o.branch = opt_str(h, "branch").map(str::to_owned);
    o.incremental = h
        .get("incremental")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    o.until = opt_str(h, "until").map(str::to_owned);
    if let Some(assign) = h.get("assign_main_seq").and_then(Value::as_bool) {
        o.assign_main_seq = assign;
    }
    if let Some(allow) = h.get("allow_diverged").and_then(Value::as_bool) {
        o.allow_diverged = allow;
    }
    let mut id = ImportIdentity::default();
    if let Some(v) = opt_str(h, "owner_user_id") {
        v.clone_into(&mut id.owner_user_id);
    }
    if let Some(v) = opt_str(h, "owner_name") {
        v.clone_into(&mut id.owner_name);
    }
    if let Some(v) = opt_str(h, "owner_email") {
        v.clone_into(&mut id.owner_email);
    }
    o.identity = id;
    Ok(o)
}

fn export_options(h: &Value) -> Result<ExportOptions> {
    let mut o = ExportOptions::new(repo_field(h)?);
    if let Some(r) = opt_str(h, "ref") {
        r.clone_into(&mut o.ref_name);
    }
    if let Some(at) = opt_str(h, "at") {
        o.at = parse_at(at)?;
    }
    let force_with_lease = h
        .get("force_with_lease")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    o.lease = Some(match opt_str(h, "expected_old") {
        Some(old) => RefLease::Expect(parse_oid(old)?),
        None if force_with_lease => RefLease::ForceWithLease,
        None => RefLease::FastForward,
    });
    if h.get("objects_only").and_then(Value::as_bool) == Some(true) {
        o.lease = None;
    }
    if let Some(fmt) = opt_str(h, "object_format") {
        o.object_format = Some(GitHashKind::parse(fmt)?);
    }
    if let Some(include) = h.get("wot_rev_trailer").and_then(Value::as_bool) {
        o.include_wot_rev_trailer = include;
    }
    Ok(o)
}

fn read_map(store: &dyn StoreBackend, h: &Value) -> Result<Value> {
    let repo = repo_field(h)?;
    let oid = parse_oid(str_field(h, "git_oid")?)?;
    match store.kv_get(KvPartition::GitMap, &git_map_forward_key(repo, &oid)?)? {
        Some(v) => {
            let e = GitMapEntry::from_cbor_bytes(&v)?;
            Ok(json!({
                "found": true,
                "wot_id": e.wot_id.to_prefixed_string(),
                "map_cbor_b64": B64.encode(v),
            }))
        }
        None => Ok(json!({"found": false})),
    }
}

fn write_map(store: &dyn StoreBackend, h: &Value) -> Result<Value> {
    let repo = repo_field(h)?;
    let oid = parse_oid(str_field(h, "git_oid")?)?;
    let raw = B64
        .decode(str_field(h, "map_cbor_b64")?)
        .map_err(|e| GitError::Invalid(format!("map_cbor_b64: {e}")))?;
    let entry = GitMapEntry::from_cbor_bytes(&raw)?;
    if !store.has_obj(&entry.wot_id)? {
        return Err(GitError::NotFound(format!(
            "revision {} is not in the object store (objects before map rows)",
            entry.wot_id
        )));
    }
    let mut batch = WriteBatch::new();
    queue_map_entry(&mut batch, repo, &oid, &entry)?;
    store.kv_write_batch(batch)?;
    Ok(json!({"written": true}))
}

fn check_push(store: &dyn StoreBackend, h: &Value) -> Result<Value> {
    let repo = repo_field(h)?;
    let src = GitSource::open(local_path(str_field(h, "url")?)?)?;
    let (ref_name, tip) = src.pick_tip(opt_str(h, "branch"))?;
    let branch_ref = if ref_name.starts_with("refs/") {
        ref_name
    } else {
        "refs/heads/main".to_owned()
    };
    let ctx = QuarantineContext {
        remote: opt_str(h, "remote").unwrap_or("origin"),
        branch_ref: &branch_ref,
        known_good_git_oid: opt_str(h, "known_good"),
    };
    let known = |o: &GitOid| read_map_entry(store, repo, o).ok().flatten().is_some();
    Ok(check_direct_push(&src, &tip, &known, &ctx)?.to_json())
}

fn send<W: Write>(w: &mut W, v: &impl serde::Serialize, payload: Vec<u8>) -> io::Result<()> {
    let limits = FrameLimits::default();
    Frame::from_header(v, payload, limits)
        .and_then(|f| f.write_to(w, limits))
        .map_err(|e| io::Error::other(e.to_string()))?;
    w.flush()
}

fn reply_err<W: Write>(w: &mut W, req_id: &str, e: &GitError) -> io::Result<()> {
    let reply: WireReply = WireReply::err(req_id, WireError::new(e.wire_code(), e.to_string()));
    send(w, &reply, Vec::new())
}

fn obj_stream<R: Read, W: Write>(r: &mut R, w: &mut W, h: &Value, req_id: &str) -> Result<()> {
    let limits = FrameLimits::default();
    let dir = str_field(h, "direction")?;
    let sink_path = Path::new(str_field(h, "git_dir")?);
    match dir {
        "from_git" => {
            let src = GitSource::open(sink_path)?;
            let oid = parse_oid(str_field(h, "oid")?)?;
            let (kind, data) = src.read(&oid)?;
            let chunks: Vec<&[u8]> = data.chunks(MAX_STREAM_CHUNK).collect();
            let n = chunks.len();
            let head: WireReply = WireReply::ok(
                req_id,
                json!({"kind": kind.name(), "size": data.len(), "chunks": n, "oid": oid_hex(&oid)}),
            );
            send(w, &head, Vec::new())?;
            for (i, c) in chunks.into_iter().enumerate() {
                let hdr = json!({"v": 1, "req_id": req_id, "op": "git_obj_chunk", "idx": i, "last": i + 1 == n});
                send(w, &hdr, c.to_vec())?;
            }
            Ok(())
        }
        "to_git" => {
            let kind = match str_field(h, "kind")? {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                "tag" => ObjKind::Tag,
                k => return Err(GitError::Invalid(format!("unknown object kind `{k}`"))),
            };
            let size = h
                .get("size")
                .and_then(Value::as_u64)
                .ok_or_else(|| GitError::Invalid("missing u64 field `size`".into()))?;
            let n = h
                .get("chunks")
                .and_then(Value::as_u64)
                .ok_or_else(|| GitError::Invalid("missing u64 field `chunks`".into()))?;
            if size > MAX_BLOB_BYTES as u64 {
                return Err(GitError::Rejected(vec![crate::sanitize::Violation {
                    kind: crate::sanitize::ViolationKind::BlobTooLarge,
                    path: Vec::new(),
                    commit: None,
                    detail: format!("object stream of {size} bytes exceeds {MAX_BLOB_BYTES}"),
                }]));
            }
            if n > MAX_OBJECT_CHUNKS {
                return Err(GitError::Invalid(format!(
                    "chunk count {n} exceeds maximum {MAX_OBJECT_CHUNKS}"
                )));
            }
            if (size > 0 && n == 0) || (size == 0 && n > 1) {
                return Err(GitError::Invalid(format!(
                    "invalid chunk count {n} for size {size}"
                )));
            }
            let min_chunks = size.div_ceil(MAX_STREAM_CHUNK as u64);
            if n < min_chunks {
                return Err(GitError::Invalid(format!(
                    "chunk count {n} cannot carry {size} bytes within {MAX_STREAM_CHUNK}-byte chunks"
                )));
            }
            let mut buf = Vec::with_capacity(usize::try_from(size.min(64 << 20)).unwrap_or(0));
            let mut first_err: Option<GitError> = None;
            for i in 0..n {
                let f = read_frame(r, limits)
                    .map_err(|e| GitError::Invalid(e.to_string()))?
                    .ok_or_else(|| GitError::Invalid("stream ended before all chunks".into()))?;
                let hv = match f.header_value() {
                    Ok(v) => v,
                    Err(e) => {
                        first_err.get_or_insert_with(|| GitError::Invalid(e.to_string()));
                        continue;
                    }
                };
                if hv.get("op").and_then(Value::as_str) != Some("git_obj_chunk")
                    || hv.get("idx").and_then(Value::as_u64) != Some(i)
                {
                    first_err.get_or_insert_with(|| {
                        GitError::Invalid(format!("expected git_obj_chunk idx {i}"))
                    });
                    continue;
                }
                if let Some(chunk_rid) = hv.get("req_id").and_then(Value::as_str)
                    && chunk_rid != req_id
                {
                    first_err.get_or_insert_with(|| {
                        GitError::Invalid(format!(
                            "chunk req_id `{chunk_rid}` mismatches `{req_id}`"
                        ))
                    });
                    continue;
                }
                if f.raw_payload.len() > MAX_STREAM_CHUNK {
                    first_err.get_or_insert_with(|| {
                        GitError::Invalid(format!(
                            "chunk payload {} exceeds {MAX_STREAM_CHUNK}",
                            f.raw_payload.len()
                        ))
                    });
                    continue;
                }
                if let Some(last_flag) = hv.get("last").and_then(Value::as_bool)
                    && last_flag != (i + 1 == n)
                {
                    first_err.get_or_insert_with(|| {
                        GitError::Invalid(format!("invalid `last` flag at chunk {i}"))
                    });
                    continue;
                }
                if first_err.is_none() {
                    if (buf.len() as u64).saturating_add(f.raw_payload.len() as u64) > size {
                        first_err = Some(GitError::Invalid(
                            "stream longer than announced size".into(),
                        ));
                        continue;
                    }
                    buf.extend_from_slice(&f.raw_payload);
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
            if buf.len() as u64 != size {
                return Err(GitError::Invalid(format!(
                    "stream carried {} bytes, announced {size}",
                    buf.len()
                )));
            }
            let hash_kind = opt_str(h, "object_format")
                .map(GitHashKind::parse)
                .transpose()?
                .unwrap_or(GitHashKind::Sha1);
            let sink = GitSink::open_or_init_with_hash(sink_path, hash_kind)?;
            let oid = sink.write(kind, &buf)?;
            let reply: WireReply = WireReply::ok(
                req_id,
                json!({"kind": kind.name(), "size": size, "chunks": n, "oid": oid_hex(&oid)}),
            );
            send(w, &reply, Vec::new())?;
            Ok(())
        }
        other => Err(GitError::Invalid(format!("unknown direction `{other}`"))),
    }
}

/// Dispatch a single non-streaming `git_*` operation (`git_import`, `git_export`,
/// `git_read_map`, `git_write_map`, `git_check_push`) against `store`.
///
/// Used directly in-process by `wot-engine` (TRIZ #2) as well as the standalone CLI worker.
pub fn dispatch_git_op(store: &dyn StoreBackend, h: &Value) -> Result<Value> {
    let op = h.get("op").and_then(Value::as_str).unwrap_or("");
    match op {
        "git_import" => import_options(h)
            .and_then(|o| import_path(store, local_path(str_field(h, "url")?)?, &o))
            .map(|r| r.to_json()),
        "git_export" => export_options(h)
            .and_then(|o| export(store, &o, local_path(str_field(h, "target")?)?))
            .map(|r| r.to_json()),
        "git_read_map" => read_map(store, h),
        "git_write_map" => write_map(store, h),
        "git_check_push" => check_push(store, h),
        other => Err(GitError::NotFound(format!("unsupported op `{other}`"))),
    }
}

/// Run the framed request/response loop until EOF.
///
/// A malformed, oversized or Erlang-ETF frame is answered with a protocol error reply and ends
/// the loop with `Err` (the port manager restarts the worker); object-level failures only fail
/// the one request.
pub fn serve<R: Read, W: Write>(
    store: &dyn StoreBackend,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<ServeExit> {
    let limits = FrameLimits::default();
    loop {
        let frame = match read_frame(reader, limits) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(ServeExit::Eof),
            Err(e) => {
                let reply: WireReply = WireReply::err("", e.to_wire_error());
                let _ = send(writer, &reply, Vec::new());
                return Err(match e {
                    FrameError::Io(io_err) => io_err,
                    other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
                });
            }
        };
        let Ok(h) = frame.header_value() else {
            reply_err(writer, "", &GitError::Invalid("unparsable header".into()))?;
            continue;
        };
        let req_id = h
            .get("req_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let op = h.get("op").and_then(Value::as_str).unwrap_or("");
        if h.get("v").and_then(Value::as_u64) != Some(1) {
            let reply: WireReply = WireReply::err_code(
                req_id.as_str(),
                WireErrorCode::NotFound,
                "unsupported envelope version",
            );
            send(writer, &reply, Vec::new())?;
            continue;
        }
        let result: Result<Option<Value>> = match op {
            "git_obj_stream" => obj_stream(reader, writer, &h, &req_id).map(|()| None),
            _ => dispatch_git_op(store, &h).map(Some),
        };
        match result {
            Ok(Some(data)) => {
                let reply: WireReply = WireReply::ok(req_id.as_str(), data);
                send(writer, &reply, Vec::new())?;
            }
            Ok(None) => {}
            Err(e) => reply_err(writer, &req_id, &e)?,
        }
    }
}

// ── CLI helpers ─────────────────────────────────────────────────────────────

/// Sanitize every commit reachable from the chosen tip without importing anything and report
/// refs, §4.3 violations and non-blocking warnings.
pub fn inspect_source(path: &Path, branch: Option<&str>) -> Result<Value> {
    let src = GitSource::open(path)?;
    let mut out_refs: Vec<Value> = src
        .refs
        .iter()
        .map(|(n, o)| json!({"ref": n, "oid": oid_hex(o)}))
        .collect();
    out_refs.sort_by_key(|v| v["ref"].as_str().map(str::to_owned));
    let (ref_name, tip) = src.pick_tip(branch)?;
    let mut san = Sanitizer::new(&src, Mode::Collect);
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![tip];
    let mut commits = 0usize;
    while let Some(c) = stack.pop() {
        if !seen.insert(c) {
            continue;
        }
        let pc = san.scan_commit_oid(&c)?;
        commits += 1;
        stack.extend(pc.parents);
    }
    Ok(json!({
        "object_format": src.hash_kind().as_str(),
        "refs": out_refs,
        "tip_ref": ref_name,
        "tip": oid_hex(&tip),
        "commits": commits,
        "violations": san.violations.iter().map(crate::sanitize::Violation::to_json).collect::<Vec<_>>(),
        "warnings": san.warnings.to_json(),
    }))
}

/// Parse a change ID given as hex UUID (used by CLI reconcile helpers).
pub fn parse_change_ids(items: &[String]) -> Result<Vec<ChangeId>> {
    items
        .iter()
        .map(|s| {
            let h = s.replace('-', "");
            let bytes =
                hex::decode(&h).map_err(|e| GitError::Invalid(format!("change id `{s}`: {e}")))?;
            ChangeId::from_slice(&bytes).map_err(|e| GitError::Invalid(e.to_string()))
        })
        .collect()
}
