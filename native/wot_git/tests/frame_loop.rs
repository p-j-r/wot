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
fn worker_serve_speaks_frames_and_standalone_serve_cli_is_retired() {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join("store");

    // 1. Standalone `wot-git serve` CLI subcommand is retired in favor of `wot-engine` hosting `wot_git::worker::serve`.
    let retired = Command::new(env!("CARGO_BIN_EXE_wot-git"))
        .args(["serve", "--store"])
        .arg(&store_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        !retired.status.success(),
        "retired standalone `wot-git serve` CLI subcommand must exit non-zero"
    );

    // 2. `wot_git::worker::serve` library frame loop speaks framed requests over reader/writer streams
    //    backed by `FjallPackStore`, and surfaces protocol framing errors cleanly.
    let store = wot_store::FjallPackStore::open(&store_path).unwrap();
    let url = fixture("case_collision.bundle").display().to_string();
    let mut in_stream: Vec<u8> = Vec::new();
    in_stream
        .write_all(&req(
            "a",
            "git_import",
            json!({"repo": "r", "url": url, "incremental": true}),
        ))
        .unwrap();
    in_stream
        .write_all(&req(
            "b",
            "git_read_map",
            json!({"repo": "r", "git_oid": "0000000000000000000000000000000000000001"}),
        ))
        .unwrap();
    let mut in_cur = Cursor::new(in_stream);
    let mut out_stream: Vec<u8> = Vec::new();
    assert_eq!(serve(&store, &mut in_cur, &mut out_stream).unwrap(), ServeExit::Eof);

    let fr = replies(&out_stream);
    assert_eq!(fr.len(), 2);
    let imp = data(&fr[0]);
    assert_eq!(imp["imported"], 1);
    assert!(imp["warnings"]["case_collisions"].as_array().unwrap().len() >= 2);

    // And a protocol violation returns `Err` from `wot_git::worker::serve`.
    let mut bad_cur = Cursor::new(vec![131u8, 1, 2, 3, 4, 5, 6, 7]);
    let mut bad_out: Vec<u8> = Vec::new();
    assert!(serve(&store, &mut bad_cur, &mut bad_out).is_err());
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

#[test]
fn import_populates_repos_change_ids_ref_heads_and_export_honors_main_tip_and_force_with_lease() {
    use wot_git::export::ExportAt;
    use wot_git::worker::parse_at;
    use wot_store::{FjallPackStore, KvPartition, StoreBackend, VerifyOptions, verify_pack_store};

    assert_eq!(parse_at("main@tip").unwrap(), ExportAt::Tip);
    assert_eq!(parse_at("main@3").unwrap(), ExportAt::Seq(3));

    let pack_dir = tempfile::tempdir().unwrap();
    let store = FjallPackStore::open(pack_dir.path()).unwrap();
    let url = fixture("basic_history.bundle").display().to_string();

    let mut out_buf = Vec::new();
    let input = req(
        "imp-1",
        "git_import",
        json!({ "repo": "r", "url": url, "incremental": false }),
    );
    serve(&store, &mut Cursor::new(input), &mut out_buf).unwrap();
    let frames = replies(&out_buf);
    let imp_data = data(&frames[0]);
    let last_seq = imp_data["main_seq_last"].as_u64().unwrap();
    assert!(last_seq >= 2, "expected multiple commits in basic_history.bundle");

    // 1. `Repos`, `ChangeIds`, `RefHeads("main")`, and `RefLogs("main")` are all populated and valid!
    assert!(
        store.kv_get(KvPartition::Repos, b"r").unwrap().is_some(),
        "KvPartition::Repos must be populated on git_import"
    );
    let cid_entries = store.kv_prefix_scan(KvPartition::ChangeIds, &[]).unwrap();
    assert!(
        cid_entries.len() >= 4,
        "KvPartition::ChangeIds must contain fwd+rev rows for imported commits"
    );
    let main_head_key =
        wot_store::fjall_kv::ref_heads_key(wot_store::shard_for_ref("r", "main"), "r", "main");
    assert!(
        store
            .kv_get(KvPartition::RefHeads, &main_head_key)
            .unwrap()
            .is_some(),
        "KvPartition::RefHeads(main) must be populated on git_import"
    );
    let verify_rep = verify_pack_store(
        &store,
        &VerifyOptions {
            strict: true,
            unreachable: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        verify_rep.error_count, 0,
        "verify_pack_store findings after git_import: {:?}",
        verify_rep.findings
    );

    // 2. Export `at: "main@tip"` to a fresh bare git repo.
    let target_dir = tempfile::tempdir().unwrap();
    let init_status = Command::new("git")
        .args(["init", "--bare"])
        .arg(target_dir.path())
        .status()
        .unwrap();
    assert!(init_status.success());

    let mut exp_out = Vec::new();
    serve(
        &store,
        &mut Cursor::new(req(
            "exp-tip",
            "git_export",
            json!({
                "repo": "r",
                "target": target_dir.path().display().to_string(),
                "at": "main@tip",
                "force_with_lease": false
            }),
        )),
        &mut exp_out,
    )
    .unwrap();
    let exp_tip_data = data(&replies(&exp_out)[0]);
    assert!(exp_tip_data["tip_git_oid"].as_str().is_some());

    // 3. Rewinding to `main@1` WITHOUT `force_with_lease` fails (`FastForward` rejects non-FF),
    //    whereas `force_with_lease: true` succeeds because the target ref's current OID is known to Wot!
    let mut rew_ff_out = Vec::new();
    serve(
        &store,
        &mut Cursor::new(req(
            "exp-rew-ff",
            "git_export",
            json!({
                "repo": "r",
                "target": target_dir.path().display().to_string(),
                "at": "main@1",
                "force_with_lease": false
            }),
        )),
        &mut rew_ff_out,
    )
    .unwrap();
    let rew_ff_hdr = replies(&rew_ff_out)[0].header_value().unwrap();
    assert_eq!(rew_ff_hdr["ok"], false);
    assert_eq!(rew_ff_hdr["err"]["code"], "lease_rejected");

    let mut rew_fwl_out = Vec::new();
    serve(
        &store,
        &mut Cursor::new(req(
            "exp-rew-fwl",
            "git_export",
            json!({
                "repo": "r",
                "target": target_dir.path().display().to_string(),
                "at": "main@1",
                "force_with_lease": true
            }),
        )),
        &mut rew_fwl_out,
    )
    .unwrap();
    let rew_fwl_data = data(&replies(&rew_fwl_out)[0]);
    assert!(rew_fwl_data["tip_git_oid"].as_str().is_some());

    // 4. Advance target `refs/heads/main` to an UNSEEN external git commit (not in Wot's GitMap or MainSeq)
    //    -> `force_with_lease: true` MUST reject with `lease_rejected`!
    let empty_tree_out = Command::new("git")
        .arg("--git-dir")
        .arg(target_dir.path())
        .args(["hash-object", "-t", "tree", "/dev/null"])
        .output()
        .unwrap();
    assert!(empty_tree_out.status.success());
    let empty_tree_hex = String::from_utf8(empty_tree_out.stdout).unwrap().trim().to_owned();

    let commit_tree = Command::new("git")
        .arg("--git-dir")
        .arg(target_dir.path())
        .env("GIT_AUTHOR_NAME", "External")
        .env("GIT_AUTHOR_EMAIL", "ext@example.com")
        .env("GIT_COMMITTER_NAME", "External")
        .env("GIT_COMMITTER_EMAIL", "ext@example.com")
        .args(["commit-tree", &empty_tree_hex, "-m", "unseen external push"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let unseen_out = commit_tree.wait_with_output().unwrap();
    assert!(unseen_out.status.success());
    let unseen_oid = String::from_utf8(unseen_out.stdout).unwrap().trim().to_owned();

    let upd = Command::new("git")
        .arg("--git-dir")
        .arg(target_dir.path())
        .args(["update-ref", "refs/heads/main", &unseen_oid])
        .status()
        .unwrap();
    assert!(upd.success());

    let mut unseen_fwl_out = Vec::new();
    serve(
        &store,
        &mut Cursor::new(req(
            "exp-unseen-fwl",
            "git_export",
            json!({
                "repo": "r",
                "target": target_dir.path().display().to_string(),
                "at": "main@tip",
                "force_with_lease": true
            }),
        )),
        &mut unseen_fwl_out,
    )
    .unwrap();
    let unseen_hdr = replies(&unseen_fwl_out)[0].header_value().unwrap();
    assert_eq!(unseen_hdr["ok"], false);
    assert_eq!(unseen_hdr["err"]["code"], "lease_rejected");

    // 5. `https://` rejection explains `[git_bridge].mirror_roots` and `git fetch`.
    let mut https_out = Vec::new();
    serve(
        &store,
        &mut Cursor::new(req(
            "imp-https",
            "git_import",
            json!({
                "repo": "r",
                "url": "https://example.com/org/repo.git",
                "incremental": true
            }),
        )),
        &mut https_out,
    )
    .unwrap();
    let https_hdr = replies(&https_out)[0].header_value().unwrap();
    assert_eq!(https_hdr["ok"], false);
    assert_eq!(https_hdr["err"]["code"], "path_invalid");
    let msg = https_hdr["err"]["msg"].as_str().unwrap();
    assert!(
        msg.contains("mirror_roots") && msg.contains("git fetch"),
        "expected remote rejection to explain mirror_roots and git fetch, got: {msg}"
    );
}
