//! §2.2 frame loop: `wot-git serve` dispatches `git_import`, `git_export`, `git_read_map`,
//! `git_write_map`, `git_obj_stream` (+ `git_check_push`), and resets safely on malformed frames.

mod common;

use std::io::{Cursor, Write};
use std::process::{Command, Stdio};

use base64::Engine as _;
use common::*;
use serde_json::{Value, json};
use wot_git::worker::{ServeExit, serve};
use wot_proto::{Frame, FrameLimits, MAX_STREAM_CHUNK, read_frame};

fn enc(h: &Value, payload: &[u8]) -> Vec<u8> {
    let l = FrameLimits::default();
    Frame::from_header(h, payload.to_vec(), l)
        .unwrap()
        .encode(l)
        .unwrap()
}

fn req(id: &str, op: &str, mut extra: Value) -> Vec<u8> {
    let o = extra.as_object_mut().unwrap();
    o.insert("v".into(), json!(1));
    o.insert("req_id".into(), json!(id));
    o.insert("op".into(), json!(op));
    enc(&extra, &[])
}

fn replies(out: &[u8]) -> Vec<Frame> {
    let mut c = Cursor::new(out);
    let mut v = Vec::new();
    while let Some(f) = read_frame(&mut c, FrameLimits::default()).unwrap() {
        v.push(f);
    }
    v
}

fn run(store: &wot_store::LooseStore, input: Vec<u8>) -> (std::io::Result<ServeExit>, Vec<Frame>) {
    let mut out = Vec::new();
    let r = serve(store, &mut Cursor::new(input), &mut out);
    (r, replies(&out))
}

fn data(f: &Frame) -> Value {
    let h = f.header_value().unwrap();
    assert_eq!(h["ok"], true, "{h}");
    h["data"].clone()
}

#[test]
fn frame_loop_dispatches_every_git_op() {
    let (dir, store) = new_store();
    let url = fixture("basic_history.bundle").display().to_string();

    // import + read_map
    let (r, out) = run(
        &store,
        [
            req(
                "1",
                "git_import",
                json!({"repo": "r", "url": url, "incremental": true}),
            ),
            req(
                "2",
                "git_read_map",
                json!({"repo": "r", "git_oid": "9c64a3bede12e4b16eef512fb2faf6975a8b6049"}),
            ),
            req(
                "3",
                "git_read_map",
                json!({"repo": "r", "git_oid": "0000000000000000000000000000000000000001"}),
            ),
        ]
        .concat(),
    );
    assert_eq!(r.unwrap(), ServeExit::Eof);
    assert_eq!(out.len(), 3);
    let imp = data(&out[0]);
    assert_eq!(imp["imported"], 8);
    assert_eq!(imp["main_seq_last"], 6);
    assert_eq!(out[0].header_value().unwrap()["req_id"], "1");
    let map = data(&out[1]);
    assert_eq!(map["found"], true);
    assert_eq!(data(&out[2])["found"], false);
    let b64 = map["map_cbor_b64"].as_str().unwrap().to_owned();

    // write_map (valid), read it back, bad base64, missing revision, export, bad ops
    let target = dir.path().join("out.git");
    let bogus_rev_map = {
        let mut e = wot_git::meta::GitMapEntry::from_cbor_bytes(
            &base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .unwrap(),
        )
        .unwrap();
        e.wot_id = wot_proto::ObjectId::hash_bytes(b"not stored");
        base64::engine::general_purpose::STANDARD.encode(e.to_cbor_bytes().unwrap())
    };
    let alias = "1111111111111111111111111111111111111111";
    let (r, out) = run(
        &store,
        [
            req("4", "git_write_map", json!({"repo": "r", "git_oid": alias, "map_cbor_b64": b64})),
            req("5", "git_read_map", json!({"repo": "r", "git_oid": alias})),
            req("6", "git_write_map", json!({"repo": "r", "git_oid": alias, "map_cbor_b64": "!!!"})),
            req("7", "git_write_map", json!({"repo": "r", "git_oid": alias, "map_cbor_b64": bogus_rev_map})),
            req("8", "git_export", json!({"repo": "r", "target": target, "force_with_lease": true})),
            req("9", "git_export", json!({"repo": "r", "target": target, "force_with_lease": true, "expected_old": "2222222222222222222222222222222222222222"})),
            req("10", "git_frobnicate", json!({})),
            req("11", "git_import", json!({"repo": "r", "url": "https://example.com/x.git", "incremental": true})),
            req("12", "git_import", json!({"repo": "r", "url": fixture("hostile_paths.bundle").display().to_string(), "branch": "hostile-dotgit", "incremental": true})),
        ]
        .concat(),
    );
    r.unwrap();
    assert_eq!(data(&out[0])["written"], true);
    assert_eq!(data(&out[1])["found"], true);
    let err = |f: &Frame| {
        let h = f.header_value().unwrap();
        assert_eq!(h["ok"], false);
        h["err"].clone()
    };
    assert_eq!(err(&out[2])["code"], "path_invalid");
    assert_eq!(err(&out[3])["code"], "not_found");
    let exp = data(&out[4]);
    assert_eq!(
        exp["tip_git_oid"],
        "d55bfaf8e67ee9a39f987c36d728473c5515655d"
    );
    assert_eq!(exp["ref_update"]["name"], "refs/heads/main");
    assert_eq!(err(&out[5])["code"], "lease_rejected");
    assert_eq!(err(&out[6])["code"], "not_found");
    assert_eq!(err(&out[7])["code"], "path_invalid");
    let hostile = err(&out[8]);
    assert_eq!(hostile["code"], "path_invalid");
    assert!(
        hostile["msg"]
            .as_str()
            .unwrap()
            .contains("forbidden_component")
    );

    // object streaming both ways, multi-chunk (> 1 MiB)
    let big: Vec<u8> = (0..(MAX_STREAM_CHUNK * 2 + 123))
        .map(|i| (i % 251) as u8)
        .collect();
    let sink_dir = dir.path().join("sink.git");
    let mut input = req(
        "20",
        "git_obj_stream",
        json!({"repo": "r", "direction": "to_git", "git_dir": sink_dir, "kind": "blob", "size": big.len(), "chunks": 3}),
    );
    for (i, c) in big.chunks(MAX_STREAM_CHUNK).enumerate() {
        input.extend(enc(
            &json!({"v": 1, "req_id": "20", "op": "git_obj_chunk", "idx": i, "last": i == 2}),
            c,
        ));
    }
    input.extend(req(
        "21",
        "git_obj_stream",
        json!({"repo": "r", "direction": "from_git", "git_dir": target, "oid": "d55bfaf8e67ee9a39f987c36d728473c5515655d"}),
    ));
    // short stream => error, loop continues
    input.extend(req(
        "22",
        "git_obj_stream",
        json!({"repo": "r", "direction": "to_git", "git_dir": sink_dir, "kind": "blob", "size": 10, "chunks": 1}),
    ));
    input.extend(enc(
        &json!({"v": 1, "req_id": "22", "op": "git_obj_chunk", "idx": 0, "last": true}),
        b"short",
    ));
    input.extend(req(
        "23",
        "git_read_map",
        json!({"repo": "r", "git_oid": alias}),
    ));
    let (r, out) = run(&store, input);
    r.unwrap();
    let put = data(&out[0]);
    let expected_oid =
        wot_git::oid_hex(&wot_git::meta::git_hash(wot_git::meta::ObjKind::Blob, &big).unwrap());
    assert_eq!(put["oid"], expected_oid);
    assert_eq!(put["chunks"], 3);
    let head = data(&out[1]);
    assert_eq!(head["kind"], "commit");
    let n = head["chunks"].as_u64().unwrap() as usize;
    assert_eq!(n, 1);
    let chunk = &out[2];
    assert_eq!(chunk.header_value().unwrap()["op"], "git_obj_chunk");
    assert!(String::from_utf8_lossy(&chunk.raw_payload).contains("drop exec bit"));
    assert_eq!(err(&out[3])["code"], "path_invalid"); // 5 bytes sent, 10 announced
    assert_eq!(
        data(&out[4])["found"],
        true,
        "loop keeps serving after a failed request"
    );

    // quarantine op
    let (_r, out) = run(
        &store,
        req(
            "30",
            "git_check_push",
            json!({"repo": "r", "url": fixture("hostile_paths.bundle").display().to_string(), "branch": "hostile-escape-link", "known_good": "abc"}),
        ),
    );
    let q = data(&out[0]);
    assert_eq!(q["quarantined"], true);
    assert!(
        q["remediation"]
            .as_str()
            .unwrap()
            .starts_with("git push --force-with-lease=refs/heads/hostile-escape-link:")
    );
}

#[test]
fn malformed_frames_reset_the_worker_safely() {
    let (_d, store) = new_store();
    // Erlang External Term Format (<<131, ...>>)
    let (r, out) = run(&store, vec![131, 80, 0, 0, 0, 0, 0, 0]);
    assert!(r.is_err());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].header_value().unwrap()["ok"], false);
    // Oversized frame length is rejected before any allocation.
    let (r, out) = run(&store, vec![0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 2]);
    assert!(r.is_err());
    assert_eq!(
        out[0].header_value().unwrap()["err"]["code"],
        "frame_too_large"
    );
    // Truncated frame
    let mut f = req(
        "1",
        "git_read_map",
        json!({"repo": "r", "git_oid": "0000000000000000000000000000000000000001"}),
    );
    f.truncate(f.len() - 3);
    let (r, _) = run(&store, f);
    assert!(r.is_err());
    // Unsupported envelope version and non-object header keep the loop alive
    let (r, out) = run(
        &store,
        enc(&json!({"v": 2, "req_id": "x", "op": "git_read_map"}), &[]),
    );
    assert!(r.is_ok());
    assert_eq!(out[0].header_value().unwrap()["ok"], false);
}

#[test]
fn serve_subcommand_speaks_frames_over_stdin_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_wot-git"))
        .args(["serve", "--store"])
        .arg(dir.path().join("store"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = fixture("case_collision.bundle").display().to_string();
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin
            .write_all(&req(
                "a",
                "git_import",
                json!({"repo": "r", "url": url, "incremental": true}),
            ))
            .unwrap();
        stdin
            .write_all(&req(
                "b",
                "git_read_map",
                json!({"repo": "r", "git_oid": "0000000000000000000000000000000000000001"}),
            ))
            .unwrap();
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fr = replies(&out.stdout);
    assert_eq!(fr.len(), 2);
    let imp = data(&fr[0]);
    assert_eq!(imp["imported"], 1);
    assert!(imp["warnings"]["case_collisions"].as_array().unwrap().len() >= 2);

    // And a protocol violation makes the process exit non-zero.
    let mut child = Command::new(env!("CARGO_BIN_EXE_wot-git"))
        .args(["serve", "--store"])
        .arg(dir.path().join("store"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&[131, 1, 2, 3, 4, 5, 6, 7])
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn to_git_drains_remaining_chunks_on_midstream_error_and_enforces_chunk_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (_d, store) = new_store();
    let imp = run(
        &store,
        req(
            "imp",
            "git_import",
            json!({"repo": "r", "url": fixture("signed_modes_empty.bundle"), "incremental": true}),
        ),
    )
    .1;
    let known_oid = data(&imp[0])["tip_git_oid"].as_str().unwrap().to_owned();
    let sink_dir = dir.path().join("sink.git");

    // 1. Mid-stream size overflow on chunk 1 of 3 (`total > announced 10`) MUST drain chunk 2
    //    so request `"next1"` immediately afterwards is not desynced by chunk 2.
    let mut input = req(
        "bad-mid",
        "git_obj_stream",
        json!({"repo": "r", "direction": "to_git", "git_dir": sink_dir, "kind": "blob", "size": 10, "chunks": 3}),
    );
    input.extend(enc(
        &json!({"v": 1, "req_id": "bad-mid", "op": "git_obj_chunk", "idx": 0, "last": false}),
        b"123456",
    ));
    input.extend(enc(
        &json!({"v": 1, "req_id": "bad-mid", "op": "git_obj_chunk", "idx": 1, "last": false}),
        b"123456",
    ));
    input.extend(enc(
        &json!({"v": 1, "req_id": "bad-mid", "op": "git_obj_chunk", "idx": 2, "last": true}),
        b"z",
    ));
    input.extend(req(
        "next1",
        "git_read_map",
        json!({"repo": "r", "git_oid": known_oid}),
    ));
    // 2. Unbounded `chunks` count must be rejected immediately without blocking.
    input.extend(req(
        "bad-cnt",
        "git_obj_stream",
        json!({"repo": "r", "direction": "to_git", "git_dir": sink_dir, "kind": "blob", "size": 10, "chunks": 999_999_999u64}),
    ));
    input.extend(req(
        "next2",
        "git_read_map",
        json!({"repo": "r", "git_oid": known_oid}),
    ));

    let err_code = |f: &Frame| {
        let h = f.header_value().unwrap();
        assert_eq!(h["ok"], false, "{h}");
        h["err"]["code"].as_str().unwrap().to_owned()
    };

    let (r, out) = run(&store, input);
    r.unwrap();
    assert_eq!(out.len(), 4, "{out:?}");
    assert_eq!(err_code(&out[0]), "path_invalid");
    assert_eq!(out[0].header_value().unwrap()["req_id"], "bad-mid");
    assert_eq!(data(&out[1])["found"], true);
    assert_eq!(out[1].header_value().unwrap()["req_id"], "next1");
    assert_eq!(err_code(&out[2]), "path_invalid");
    assert_eq!(out[2].header_value().unwrap()["req_id"], "bad-cnt");
    assert_eq!(data(&out[3])["found"], true);
    assert_eq!(out[3].header_value().unwrap()["req_id"], "next2");
}
