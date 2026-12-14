//! Frame-loop tests against the real `wot-engine` binary (stdin/stdout, §21.1).

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use wot_proto::{Frame, FrameLimits, read_frame};
use wot_store::{FjallPackStore, KvPartition, StoreBackend};

const B64_KEY: &str = "a2V5"; // "key"
const B64_VAL: &str = "dmFs"; // "val"

fn frame(h: &Value) -> Vec<u8> {
    Frame::from_header(h, Vec::new(), FrameLimits::default())
        .unwrap()
        .encode(FrameLimits::default())
        .unwrap()
}

fn kv_put() -> Vec<u8> {
    frame(&json!({"v": 1, "req_id": "p1", "op": "kv_put", "part": "repos", "key_b64": B64_KEY, "val_b64": B64_VAL}))
}

fn kv_get() -> Vec<u8> {
    frame(&json!({"v": 1, "req_id": "g1", "op": "kv_get", "part": "repos", "key_b64": B64_KEY}))
}

/// Run the engine on `input`, returning (exit success, exit code, reply headers).
fn run_engine(store: &std::path::Path, input: &[u8]) -> (bool, Option<i32>, Vec<Value>) {
    let (ok, code, frames) = run_engine_frames(store, input);
    let replies = frames.into_iter().map(|f| f.header_value().unwrap()).collect();
    (ok, code, replies)
}

fn run_engine_frames(store: &std::path::Path, input: &[u8]) -> (bool, Option<i32>, Vec<Frame>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wot-engine"))
        .arg("--store")
        .arg(store)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wot-engine");
    {
        let mut stdin = child.stdin.take().unwrap();
        // The engine may abort before reading everything; a broken pipe is fine.
        let _ = stdin.write_all(input);
    }
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let status = child.wait().unwrap();
    let mut replies = Vec::new();
    let mut cur = out.as_slice();
    while let Some(f) = read_frame(&mut cur, FrameLimits::default()).unwrap() {
        replies.push(f);
    }
    (status.success(), status.code(), replies)
}

fn assert_store_openable(dir: &std::path::Path) {
    let store = FjallPackStore::open(dir).expect("store must still open after an abort");
    assert_eq!(
        store.kv_get(KvPartition::Repos, b"key").unwrap().as_deref(),
        Some(b"val".as_slice())
    );
}

#[test]
fn clean_eof_exits_zero_after_serving_every_frame() {
    let dir = tempfile::tempdir().unwrap();
    let mut input = kv_put();
    input.extend(kv_get());
    let (ok, code, replies) = run_engine(dir.path(), &input);
    assert!(ok, "exit code {code:?}");
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["req_id"], "p1");
    assert_eq!(replies[0]["ok"], true);
    assert_eq!(replies[1]["req_id"], "g1");
    assert_eq!(replies[1]["data"]["val_b64"], B64_VAL);
    assert_store_openable(dir.path());
}

#[test]
fn bad_json_header_and_unknown_op_do_not_abort() {
    let dir = tempfile::tempdir().unwrap();
    let mut input = Vec::new();
    let junk = b"[1,2]"; // valid JSON, not an object
    input.extend_from_slice(&((4 + junk.len()) as u32).to_be_bytes());
    input.extend_from_slice(&(junk.len() as u32).to_be_bytes());
    input.extend_from_slice(junk);
    input.extend(frame(&json!({"v": 1, "req_id": "u1", "op": "frobnicate"})));
    input.extend(kv_put());
    let (ok, code, replies) = run_engine(dir.path(), &input);
    assert!(ok, "exit code {code:?}");
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["ok"], false);
    assert_eq!(replies[1]["req_id"], "u1");
    assert_eq!(replies[1]["err"]["code"], "not_found");
    assert_eq!(replies[2]["ok"], true);
}

#[test]
fn etf_input_gets_one_error_reply_and_aborts_with_store_intact() {
    let dir = tempfile::tempdir().unwrap();
    let mut input = kv_put();
    input.extend_from_slice(&[131, 104, 2, 100, 0, 2, b'o', b'k', 97, 1]);
    input.extend(kv_get()); // never served
    let (ok, code, replies) = run_engine(dir.path(), &input);
    assert!(!ok, "ETF must abort the stream (exit {code:?})");
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0]["ok"], true);
    assert_eq!(replies[1]["ok"], false);
    assert_eq!(replies[1]["req_id"], "");
    assert_eq!(replies[1]["err"]["code"], "brain_unreachable");
    assert_store_openable(dir.path());
}

#[test]
fn oversized_frame_gets_frame_too_large_and_aborts_with_store_intact() {
    let dir = tempfile::tempdir().unwrap();
    let mut input = kv_put();
    input.extend_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
    input.extend_from_slice(&[0u8; 64]);
    let (ok, code, replies) = run_engine(dir.path(), &input);
    assert!(!ok, "oversized frame must abort the stream (exit {code:?})");
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[1]["req_id"], "");
    assert_eq!(replies[1]["err"]["code"], "frame_too_large");
    assert_store_openable(dir.path());
}

#[test]
fn malformed_length_gets_error_reply_and_aborts_with_store_intact() {
    let dir = tempfile::tempdir().unwrap();
    let mut input = kv_put();
    // FrameLen = 2 (< 4 bytes minimum for JsonLen)
    input.extend_from_slice(&2u32.to_be_bytes());
    input.extend(kv_get());
    let (ok, code, replies) = run_engine(dir.path(), &input);
    assert!(!ok, "malformed length must abort the stream (exit {code:?})");
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0]["ok"], true);
    assert_eq!(replies[1]["req_id"], "");
    assert_eq!(replies[1]["err"]["code"], "brain_unreachable");
    assert_store_openable(dir.path());
}

#[test]
fn chunked_object_round_trip_through_engine_subprocess() {
    use wot_model::{BlobObject, WotObject};
    use wot_proto::{BaoChunkPacket, BaoStreamVerifier};

    let dir = tempfile::tempdir().unwrap();
    let payload_bytes: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
    let cbor = WotObject::Blob(BlobObject::Inline(payload_bytes)).to_cbor_bytes().unwrap();
    let (id, packets) = wot_proto::bao::encode_all_chunks(&cbor).unwrap();
    assert!(packets.len() >= 3);

    let mut input = frame(&json!({
        "v": 1, "req_id": "s1", "op": "put_obj_start", "id": id, "total_len": cbor.len()
    }));
    for p in &packets {
        let f = Frame::from_header(
            &json!({"v": 1, "req_id": format!("c{}", p.chunk_idx), "op": "put_obj_chunk", "id": id, "chunk_idx": p.chunk_idx}),
            p.encode().unwrap(),
            FrameLimits::default(),
        ).unwrap();
        input.extend(f.encode(FrameLimits::default()).unwrap());
    }
    input.extend(frame(&json!({"v": 1, "req_id": "e1", "op": "put_obj_end", "id": id})));
    input.extend(frame(&json!({"v": 1, "req_id": "gs", "op": "get_obj_start", "id": id})));
    for i in 0..packets.len() {
        input.extend(frame(&json!({"v": 1, "req_id": format!("gc{i}"), "op": "get_obj_chunk", "id": id, "chunk_idx": i})));
    }
    input.extend(frame(&json!({"v": 1, "req_id": "ge", "op": "get_obj_end", "id": id})));

    let (ok, code, replies) = run_engine_frames(dir.path(), &input);
    assert!(ok, "exit code {code:?}");
    let expected = 1 + packets.len() + 1 + 1 + packets.len() + 1;
    assert_eq!(replies.len(), expected);
    for r in &replies {
        assert_eq!(r.header_value().unwrap()["ok"], true);
    }

    let get_chunks_start = 1 + packets.len() + 2;
    let mut verifier = BaoStreamVerifier::new(id, cbor.len() as u64);
    let mut reassembled = Vec::new();
    for i in 0..packets.len() {
        let pkt = BaoChunkPacket::decode(&replies[get_chunks_start + i].raw_payload).unwrap();
        verifier.push_chunk(&pkt, &mut reassembled).unwrap();
    }
    verifier.finish().unwrap();
    assert_eq!(reassembled, cbor);
}

#[test]
fn missing_store_argument_is_a_usage_error() {
    let status = Command::new(env!("CARGO_BIN_EXE_wot-engine"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}

#[test]
fn cli_loads_config_acls_supports_reload_acls_collect_gc_roots_and_audit() {
    let dir = tempfile::tempdir().unwrap();
    let store_dir = dir.path().join("store");
    let audit_dir = dir.path().join("audit");
    let cfg_path = dir.path().join("wotd.toml");
    let acls_path = dir.path().join("acls.toml");

    std::fs::write(
        &cfg_path,
        format!(
            r#"[server]
audit_dir = "{}"
initial_brain_owners = ["alice"]

[store]
upload_lease_secs = 120
"#,
            audit_dir.display().to_string().replace('\\', "/")
        ),
    )
    .unwrap();
    std::fs::write(
        &acls_path,
        r#"
[repos.r1]
rules = [{ path_prefix = "", read = ["alice"], write = ["alice"] }]
"#,
    )
    .unwrap();

    let mut input = frame(&json!({"v": 1, "req_id": "r1", "op": "collect_gc_roots"}));
    input.extend(frame(&json!({"v": 1, "req_id": "r2", "op": "reload_acls"})));

    let mut child = Command::new(env!("CARGO_BIN_EXE_wot-engine"))
        .arg("--store")
        .arg(&store_dir)
        .arg("--config")
        .arg(&cfg_path)
        .arg("--acls")
        .arg(&acls_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wot-engine with config & acls");
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "status={:?}", status);

    let mut cur = out.as_slice();
    let mut replies = Vec::new();
    while let Some(f) = read_frame(&mut cur, FrameLimits::default()).unwrap() {
        replies.push(f.header_value().unwrap());
    }
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["ok"], true);
    assert!(replies[0]["data"]["roots"].is_array());
    assert_eq!(replies[1]["ok"], true);
    assert_eq!(replies[1]["data"]["ok"], true);
    assert_eq!(replies[1]["data"]["acl_epoch"], 1);

    let audit_log = std::fs::read_to_string(audit_dir.join("audit.log")).unwrap();
    assert!(audit_log.contains("reload_acls"), "{audit_log}");

    // Bad --config or missing --acls must fail closed with exit code 2.
    let bad_cfg = Command::new(env!("CARGO_BIN_EXE_wot-engine"))
        .arg("--store")
        .arg(&store_dir)
        .arg("--config")
        .arg(dir.path().join("missing.toml"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(bad_cfg.code(), Some(2));
}
