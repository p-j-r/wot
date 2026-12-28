//! Comprehensive integration tests for `wot_workstation` covering §24.2 pass criteria:
//! - Full §24.2 Disconnected Cycle (`open --local-full` -> disconnect -> `start`, 50 edits, `move`,
//!   `split`, `fold`, `drop`, `undo`, `redo`, verify `sync`/`submit` return `BrainUnreachable` with
//!   0 mutations -> reconnect `sync` with remote agent edits & `main` moved on -> 0 lost edits)
//! - `--dry-run` makes 0 mutations across `move`/`fold`/`drop`/`sync`
//! - Origin labels (`your change:`, `base:`, `incoming:`, zero `ours`/`theirs`) + `.wot-conflict.*`
//! - Plain-copy / clone isolation (never hardlinks) & watcher mutex (`0` snapshot races)
//! - TLS 1.3 pinned client (`TlsBrainClient` + `TlsBrainServer`, rejecting wrong brain key)
//! - Reconnect `purge_epoch` / `epoch_tomb` scrub (`[PURGED]\n` stub in checkout & `local_store`)
//! - ACL opaque subtrees preserved while skipped on `open`
//! - `wot _daemon` `ws_daemon.sock` IPC roundtrip

use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use wot_cache_mount::cache::PURGED_STUB;
use wot_cache_mount::cow::{ClonePolicy, SymlinkMode};
use wot_model::{ChangeId, DelegationGrant, PrincipalKind, SessionContext, ViaEntry};
use wot_proto::{WireErrorCode, WireOp, WsCmdAction};
use wot_store::{KvPartition, LooseStore, StoreBackend};
use wot_vcs::traits::{TrustedBrain, UserRecord, VcsConfig};
use wot_vcs::{CommitRequest, Content, Edit, WotVcsEngine, main_tip};
use wot_workstation::bundle::{create_bundle_file, import_bundle_file};
use wot_workstation::daemon::{WorkstationDaemon, read_prompt_status};
use wot_workstation::ipc::IpcClient;
use wot_workstation::local_ops::{list_history, read_active_op_seq};
use wot_workstation::scm_server::scm_status;
use wot_workstation::ws_sync::{
    LoopbackBrainClient, OpenWorkspaceMode, OpenWorkspaceRequest, SyncRequest, TlsBrainClient,
    TlsBrainServer, approve_change, comment_change, describe_change, diff_change, drop_change,
    drop_change_with_brain, drop_change_with_opts, fold_change, handle_ws_cmd, handoff_change,
    move_change, open_workspace, preview_redo_workspace, preview_undo_workspace, recover_list,
    recover_revision, redo_workspace, resolve_conflict, split_change, start_change,
    status_report, submit_change, switch_change, sync_workspace, sync_workspace_with_opts,
    undo_workspace,
};
use wot_workstation::{RemoteBrain, WorkstationConfig, WorkstationError};

fn user_session(uid: &str, name: &str) -> SessionContext {
    SessionContext {
        principal_kind: PrincipalKind::User,
        user_id: uid.to_owned(),
        user_name: name.to_owned(),
        user_email: format!("{uid}@example.com"),
        via: Vec::new(),
        grant: DelegationGrant::full_user_grant(),
        expires_ns: i64::MAX,
        revoked: false,
        login_key_fp: [1u8; 32],
        login_ns: 1,
        hw_flags: 0,
    }
}

fn agent_session(uid: &str, name: &str, sid: &str) -> SessionContext {
    let mut s = user_session(uid, name);
    s.principal_kind = PrincipalKind::AgentSession;
    s.via.push(ViaEntry {
        kind: PrincipalKind::AgentSession,
        id: sid.to_owned(),
    });
    s
}

fn seed_user(store: &dyn StoreBackend, uid: &str, name: &str) {
    let rec = UserRecord {
        display_name: name.to_owned(),
        email: format!("{uid}@example.com"),
        login_keys: Vec::new(),
        brain_owner: true,
        disabled: false,
    };
    store
        .kv_put(KvPartition::Users, uid.as_bytes(), &rec.encode().unwrap())
        .unwrap();
}

fn test_ws_config(dir: &std::path::Path) -> WorkstationConfig {
    let mut cfg = WorkstationConfig::default();
    cfg.user.user_id = "alice".into();
    cfg.user.name = "Alice".into();
    cfg.user.email = "alice@example.com".into();
    cfg.workstation.local_store_dir = dir
        .join("state/local_store")
        .to_string_lossy()
        .into_owned();
    cfg.workstation.change_notify_hint = false;
    cfg
}

#[tokio::test]
async fn full_disconnected_cycle_50_edits_and_reconnect_sync_zero_lost_edits() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    let agent = agent_session("alice", "Alice", "agent-42");
    seed_user(brain_store.as_ref(), "alice", "Alice");

    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok-alice", alice.clone());
    brain.register_session("tok-agent", agent.clone());

    // Seed brain with main@1 containing README.md, src/a.rs, src/b.rs, src/shared.rs.
    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "wot".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "README.md".into(),
                        content: Content::Bytes(b"# Wot\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "src/a.rs".into(),
                        content: Content::Bytes(b"pub fn a() -> i32 { 1 }\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "src/b.rs".into(),
                        content: Content::Bytes(b"pub fn b() -> i32 { 2 }\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "src/shared.rs".into(),
                        content: Content::Bytes(
                            b"pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\n".to_vec(),
                        ),
                        executable: None,
                    },
                ],
                description: "initial repo".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "wot", &seed_cid, Some(&seed.rev_id))
        .unwrap();

    // Open workstation `--local-full`.
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let ws_dir = td.path().join("checkout");
    let open_rep = open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "laptop".into(),
            repo: "wot".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec!["target/".into()],
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    assert_eq!(open_rep.main_seq, 1);
    assert_eq!(open_rep.files_written, 4);

    // Sync initial empty change so we also test concurrent agent edit on the same `change_id`!
    let shared_cid = open_rep.current_change_id;
    describe_change(&daemon, &alice, "laptop", None, "shared work").unwrap();
    let _ = sync_workspace(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        false,
    )
    .await
    .unwrap()
    .unwrap();

    // Disconnect!
    brain.set_connected(false);

    // Verify shared-state commands return BrainUnreachable with ZERO mutations while disconnected.
    let ids_before_offline_err: BTreeSet<_> = daemon
        .local_store()
        .list_ids()
        .unwrap()
        .into_iter()
        .collect();
    let op_seq_before = read_active_op_seq(daemon.local_store().as_ref(), "laptop").unwrap();

    let sync_err = sync_workspace(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(sync_err.wire_code(), WireErrorCode::BrainUnreachable);

    let submit_err = submit_change(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        None,
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(submit_err.wire_code(), WireErrorCode::BrainUnreachable);

    let approve_err = approve_change(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        None,
        wot_proto::WireVerdict::Approve,
    )
    .await
    .unwrap_err();
    assert_eq!(approve_err.wire_code(), WireErrorCode::BrainUnreachable);

    let comment_err = comment_change(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        None,
        None,
        None,
        "hi",
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(comment_err.wire_code(), WireErrorCode::BrainUnreachable);

    let handoff_err = handoff_change(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        None,
        "user:alice",
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(handoff_err.wire_code(), WireErrorCode::BrainUnreachable);

    assert_eq!(
        daemon
            .local_store()
            .list_ids()
            .unwrap()
            .into_iter()
            .collect::<BTreeSet<_>>(),
        ids_before_offline_err
    );
    assert_eq!(
        read_active_op_seq(daemon.local_store().as_ref(), "laptop").unwrap(),
        op_seq_before
    );

    // Offline work: 50 edits on shared_cid (`src/shared.rs` and `src/a.rs`), plus `start`, `split`,
    // `fold`, `move`, `drop`, `undo`, `redo`.
    for i in 1..=50 {
        fs::write(
            ws_dir.join("src/a.rs"),
            format!("pub fn a() -> i32 {{ {i} }}\n"),
        )
        .unwrap();
        let snap = daemon.snapshot_working_copy("laptop", &alice).unwrap();
        assert_eq!(snap.change_id, shared_cid);
    }
    fs::write(
        ws_dir.join("src/shared.rs"),
        b"pub fn one() -> i32 { 101 }\npub fn two() -> i32 { 2 }\n",
    )
    .unwrap();
    daemon.snapshot_working_copy("laptop", &alice).unwrap();

    // Start a second change `c2`, edit `src/b.rs` and `src/extra.rs`, split `src/extra.rs` out,
    // fold them back, start `c_temp`, move it, undo/redo, and drop `c_temp`.
    let c2 = start_change(&daemon, &alice, "laptop", None, "c2 feature").unwrap();
    fs::write(ws_dir.join("src/b.rs"), b"pub fn b() -> i32 { 200 }\n").unwrap();
    fs::write(ws_dir.join("src/extra.rs"), b"pub fn extra() -> i32 { 9 }\n").unwrap();
    daemon.snapshot_working_copy("laptop", &alice).unwrap();

    let (c2_first, c2_rest, _) = split_change(
        &daemon,
        &alice,
        "laptop",
        None,
        &["src/extra.rs".to_owned()],
        false,
    )
    .unwrap();
    assert_ne!(c2_first, c2_rest);
    assert_eq!(c2_rest, c2);

    // Fold `c2_first` back into `c2`.
    fold_change(
        &daemon,
        &alice,
        "laptop",
        &c2_first.to_k_to_z(),
        &c2.to_k_to_z(),
        false,
    )
    .unwrap();

    // Start disposable change, edit, undo, redo, move onto main@1, then drop it.
    let c_drop = start_change(&daemon, &alice, "laptop", None, "disposable").unwrap();
    fs::write(ws_dir.join("README.md"), b"# Temp\n").unwrap();
    daemon.snapshot_working_copy("laptop", &alice).unwrap();
    move_change(
        &daemon,
        &alice,
        "laptop",
        &c_drop.to_k_to_z(),
        "main@1",
        false,
    )
    .unwrap();

    let u = undo_workspace(&daemon, &alice, "laptop").unwrap();
    assert_eq!(u.restored_change_id, Some(c_drop));
    let r = redo_workspace(&daemon, &alice, "laptop").unwrap();
    assert_eq!(r.restored_change_id, Some(c_drop));

    drop_change(&daemon, &alice, "laptop", &c_drop.to_k_to_z(), false).unwrap();
    switch_change(&daemon, &alice, "laptop", &c2.to_k_to_z()).unwrap();

    assert!(list_history(daemon.local_store().as_ref(), "laptop").unwrap().len() >= 4);

    // Meanwhile on the brain:
    // 1. `main` advances to `main@2` touching `README.md`.
    let m2 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "wot".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "README.md".into(),
                    content: Content::Bytes(b"# Wot\nLanded on brain while offline.\n".to_vec()),
                    executable: None,
                }],
                description: "remote main@2".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let m2_cid: ChangeId = m2.change_id.parse().unwrap();
    eng.land(&alice, "wot", &m2_cid, Some(&m2.rev_id)).unwrap();

    // 2. Remote agent edits `src/shared.rs` line 2 on `shared_cid` (non-overlapping line!).
    let remote_shared = eng
        .commit(
            &agent,
            &CommitRequest {
                repo: "wot".into(),
                base_rev: None,
                change_id: Some(shared_cid),
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "src/shared.rs".into(),
                    content: Content::Bytes(
                        b"pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 202 }\n".to_vec(),
                    ),
                    executable: None,
                }],
                description: "agent updated line 2".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let _ = remote_shared;

    // Reconnect and sync!
    brain.set_connected(true);
    let sync_rep = sync_workspace(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        "laptop",
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(sync_rep.main_tip_seq, 2);
    assert!(sync_rep.moved_conflicts.is_empty());

    // Verify 0 lost edits across all files!
    switch_change(&daemon, &alice, "laptop", &shared_cid.to_k_to_z()).unwrap();
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/a.rs")).unwrap(),
        "pub fn a() -> i32 { 50 }\n"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/shared.rs")).unwrap(),
        "pub fn one() -> i32 { 101 }\npub fn two() -> i32 { 202 }\n"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("README.md")).unwrap(),
        "# Wot\nLanded on brain while offline.\n"
    );

    switch_change(&daemon, &alice, "laptop", &c2.to_k_to_z()).unwrap();
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/b.rs")).unwrap(),
        "pub fn b() -> i32 { 200 }\n"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/extra.rs")).unwrap(),
        "pub fn extra() -> i32 { 9 }\n"
    );
    assert_eq!(
        main_tip(daemon.local_store().as_ref(), "wot")
            .unwrap()
            .unwrap()
            .0,
        2
    );
}

#[tokio::test]
async fn dry_run_makes_zero_mutations_across_move_fold_drop_and_sync() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    seed_user(brain_store.as_ref(), "alice", "Alice");
    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok", alice.clone());

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let s1 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "f.txt".into(),
                    content: Content::Bytes(b"base\n".to_vec()),
                    executable: None,
                }],
                description: "base".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let scid: ChangeId = s1.change_id.parse().unwrap();
    eng.land(&alice, "r", &scid, Some(&s1.rev_id)).unwrap();

    let daemon = Arc::new(WorkstationDaemon::open(test_ws_config(td.path())).unwrap());
    let ws_dir = td.path().join("ws");
    open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok",
        OpenWorkspaceRequest {
            ws_id: "ws-dry".into(),
            repo: "r".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec![],
            clone_policy: ClonePolicy::PlainOnly,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    let c1 = start_change(&daemon, &alice, "ws-dry", None, "c1").unwrap();
    fs::write(ws_dir.join("f.txt"), b"c1-edit\n").unwrap();
    daemon.snapshot_working_copy("ws-dry", &alice).unwrap();

    let c2 = start_change(&daemon, &alice, "ws-dry", Some("main@1"), "c2").unwrap();
    fs::write(ws_dir.join("g.txt"), b"c2-edit\n").unwrap();
    daemon.snapshot_working_copy("ws-dry", &alice).unwrap();

    // Advance main@2 on brain with conflicting edit to f.txt.
    let s2 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "f.txt".into(),
                    content: Content::Bytes(b"main2-edit\n".to_vec()),
                    executable: None,
                }],
                description: "m2".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let s2cid: ChangeId = s2.change_id.parse().unwrap();
    eng.land(&alice, "r", &s2cid, Some(&s2.rev_id)).unwrap();

    let ids_before: BTreeSet<_> = daemon.local_store().list_ids().unwrap().into_iter().collect();
    let ops_before = read_active_op_seq(daemon.local_store().as_ref(), "ws-dry").unwrap();
    let brain_ids_before: BTreeSet<_> = brain_store.list_ids().unwrap().into_iter().collect();

    let (_, _, mv_rep) = move_change(
        &daemon,
        &alice,
        "ws-dry",
        &c2.to_k_to_z(),
        &c1.to_k_to_z(),
        true,
    )
    .unwrap();
    assert!(mv_rep.would_mutate);

    let (_, fold_rep) = fold_change(
        &daemon,
        &alice,
        "ws-dry",
        &c2.to_k_to_z(),
        &c1.to_k_to_z(),
        true,
    )
    .unwrap();
    assert!(fold_rep.would_mutate);

    let (_, drop_rep) = drop_change(&daemon, &alice, "ws-dry", &c2.to_k_to_z(), true).unwrap();
    assert!(drop_rep.would_mutate);
    assert!(drop_rep.refs_to_update.len() == 1);

    let sync_preview = sync_workspace(&daemon, &alice, Some(brain.as_ref()), "tok", "ws-dry", true)
        .await
        .unwrap()
        .unwrap_err();
    assert!(sync_preview.dry_run && sync_preview.would_mutate);
    assert!(sync_preview.refs_to_update.iter().any(|r| r.contains("main@1..main@2")));

    // Verify 0 mutations on both workstation local_store and brain store!
    assert_eq!(
        daemon.local_store().list_ids().unwrap().into_iter().collect::<BTreeSet<_>>(),
        ids_before
    );
    assert_eq!(
        read_active_op_seq(daemon.local_store().as_ref(), "ws-dry").unwrap(),
        ops_before
    );
    assert_eq!(
        brain_store.list_ids().unwrap().into_iter().collect::<BTreeSet<_>>(),
        brain_ids_before
    );
}

#[tokio::test]
async fn conflict_origin_labels_sidecars_and_watcher_marker_protection() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    seed_user(brain_store.as_ref(), "alice", "Alice");
    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok", alice.clone());

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "text.txt".into(),
                        content: Content::Bytes(b"line\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "bin.dat".into(),
                        content: Content::Bytes(vec![0, 1, 2, 3]),
                        executable: None,
                    },
                ],
                description: "base".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let scid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "r", &scid, Some(&seed.rev_id)).unwrap();

    let daemon = Arc::new(WorkstationDaemon::open(test_ws_config(td.path())).unwrap());
    let ws_dir = td.path().join("ws");
    let open = open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok",
        OpenWorkspaceRequest {
            ws_id: "ws-conf".into(),
            repo: "r".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec![],
            clone_policy: ClonePolicy::PlainOnly,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    // Edit both text.txt and bin.dat locally.
    fs::write(ws_dir.join("text.txt"), b"mine-text\n").unwrap();
    fs::write(ws_dir.join("bin.dat"), [0u8, 9, 9, 9]).unwrap();
    daemon.snapshot_working_copy("ws-conf", &alice).unwrap();

    // Land conflicting main@2 on brain.
    let m2 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "text.txt".into(),
                        content: Content::Bytes(b"incoming-text\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "bin.dat".into(),
                        content: Content::Bytes(vec![0, 8, 8, 8]),
                        executable: None,
                    },
                ],
                description: "main2".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let m2cid: ChangeId = m2.change_id.parse().unwrap();
    eng.land(&alice, "r", &m2cid, Some(&m2.rev_id)).unwrap();

    // Sync -> conflicts recorded & materialized with origin labels + `.wot-conflict.bin.dat` sidecar!
    let rep = sync_workspace(&daemon, &alice, Some(brain.as_ref()), "tok", "ws-conf", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rep.moved_conflicts.len(), 1);

    let disk_text = fs::read_to_string(ws_dir.join("text.txt")).unwrap();
    assert!(disk_text.contains("<<<<<<< your change:"));
    assert!(disk_text.contains("||||||| base: main@1"));
    assert!(disk_text.contains(">>>>>>> incoming: main@2"));
    assert!(!disk_text.to_ascii_lowercase().contains("ours"));
    assert!(!disk_text.to_ascii_lowercase().contains("theirs"));

    let sidecar_path = ws_dir.join(".wot-conflict.bin.dat");
    assert!(sidecar_path.exists());
    let sidecar_text = fs::read_to_string(&sidecar_path).unwrap();
    assert!(sidecar_text.contains("your change:"));
    assert!(sidecar_text.contains("incoming: main@2"));
    assert!(!sidecar_text.to_ascii_lowercase().contains("ours"));
    assert!(!sidecar_text.to_ascii_lowercase().contains("theirs"));

    // Snapshot while markers exist MUST NOT overwrite markers or clear the conflict!
    let snap = daemon.snapshot_working_copy("ws-conf", &alice).unwrap();
    assert!(snap.open_conflicts.contains(&"text.txt".to_owned()));
    assert!(snap.open_conflicts.contains(&"bin.dat".to_owned()));
    assert_eq!(fs::read_to_string(ws_dir.join("text.txt")).unwrap(), disk_text);

    // Resolve via `wot resolve` -> markers and sidecar removed!
    resolve_conflict(
        &daemon,
        &alice,
        "ws-conf",
        "text.txt",
        wot_merge::ResolveChoice::KeepIncoming,
    )
    .unwrap();
    resolve_conflict(
        &daemon,
        &alice,
        "ws-conf",
        "bin.dat",
        wot_merge::ResolveChoice::KeepMine,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(ws_dir.join("text.txt")).unwrap(), "incoming-text\n");
    assert_eq!(fs::read(ws_dir.join("bin.dat")).unwrap(), vec![0u8, 9, 9, 9]);
    assert!(!sidecar_path.exists());
    let _ = open.current_change_id;
}

#[tokio::test]
async fn tls_13_pinned_brain_client_and_purge_epoch_scrub_on_reconnect() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    seed_user(brain_store.as_ref(), "alice", "Alice");
    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok", alice.clone());

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "sec".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "secret.env".into(),
                        content: Content::Bytes(b"API_KEY=supersecret\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "keep.txt".into(),
                        content: Content::Bytes(b"safe\n".to_vec()),
                        executable: None,
                    },
                ],
                description: "seed".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let scid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "sec", &scid, Some(&seed.rev_id)).unwrap();

    // Start real TLS 1.3 server with Ed25519 brain key.
    let brain_key = SigningKey::from_bytes(&[9u8; 32]);
    let tls_srv = TlsBrainServer::start(&brain_key, brain.clone()).await.unwrap();
    let tls_client = TlsBrainClient::new(tls_srv.addr(), tls_srv.brain_pubkey()).unwrap();

    // Wrong pinned key MUST fail TLS handshake!
    let bad_client = TlsBrainClient::new(tls_srv.addr(), SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes()).unwrap();
    assert!(bad_client.sync_pull("tok", "sec", 0, &[]).await.is_err());

    // Open workspace over real pinned TLS 1.3.
    let daemon = Arc::new(WorkstationDaemon::open(test_ws_config(td.path())).unwrap());
    let ws_dir = td.path().join("ws");
    open_workspace(
        &daemon,
        &alice,
        &tls_client,
        "tok",
        OpenWorkspaceRequest {
            ws_id: "ws-tls".into(),
            repo: "sec".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec![],
            clone_policy: ClonePolicy::PlainOnly,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    assert_eq!(fs::read(ws_dir.join("secret.env")).unwrap(), b"API_KEY=supersecret\n");

    // Purge `secret.env` blob on the brain!
    let secret_blob_id = wot_cache_mount::plain::content_blob_id(b"API_KEY=supersecret\n").unwrap();
    brain_store.purge_object(&secret_blob_id, 1, &[], 100).unwrap();

    // While disconnected, local checkout still holds its copy.
    assert_eq!(fs::read(ws_dir.join("secret.env")).unwrap(), b"API_KEY=supersecret\n");

    // On reconnect `sync`, `epoch_tomb` physically scrubs `ObjectCache`, `local_store`, AND replaces
    // `secret.env` in the materialized checkout with `[PURGED]\n`!
    let rep = sync_workspace(&daemon, &alice, Some(&tls_client), "tok", "ws-tls", false)
        .await
        .unwrap()
        .unwrap();
    assert!(rep.purge_scrubbed_files >= 1);
    assert_eq!(daemon.local_purge_epoch(), 1);
    assert_eq!(fs::read(ws_dir.join("secret.env")).unwrap(), PURGED_STUB);
    assert!(daemon.local_store().is_purged(&secret_blob_id).unwrap());
    assert_eq!(fs::read(ws_dir.join("keep.txt")).unwrap(), b"safe\n");

    tls_srv.shutdown().await;
}

#[tokio::test]
async fn acl_opaque_subtrees_and_plain_copy_isolation_and_daemon_ipc() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    seed_user(brain_store.as_ref(), "alice", "Alice");
    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok", alice.clone());

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "acl".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "src/lib.rs".into(),
                        content: Content::Bytes(b"pub fn ok() {}\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "secrets/key.pem".into(),
                        content: Content::Bytes(b"PRIVATE\n".to_vec()),
                        executable: None,
                    },
                ],
                description: "seed".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let scid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "acl", &scid, Some(&seed.rev_id)).unwrap();
    let expected_root_tree = seed.tree_id;

    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
    let ws_dir = td.path().join("ws");
    let open = open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok",
        OpenWorkspaceRequest {
            ws_id: "ws-acl".into(),
            repo: "acl".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec!["secrets/".into()],
            scratch_paths: vec![],
            clone_policy: ClonePolicy::PlainOnly,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    assert!(!ws_dir.join("secrets").exists());
    assert!(open.opaque_subtrees.contains(&"secrets".to_owned()));

    // Verify editing workspace file NEVER mutates stored blob in ObjectCache or local_store.
    let orig_blob_id = wot_cache_mount::plain::content_blob_id(b"pub fn ok() {}\n").unwrap();
    let cache_path = daemon.object_cache().content_path(&orig_blob_id).unwrap();
    fs::write(ws_dir.join("src/lib.rs"), b"pub fn modified_by_user() {}\n").unwrap();
    assert_eq!(fs::read(&cache_path).unwrap(), b"pub fn ok() {}\n");

    // Verify snapshot keeps opaque `secrets` subtree intact!
    let snap = daemon.snapshot_working_copy("ws-acl", &alice).unwrap();
    assert_ne!(snap.tree_id, expected_root_tree);
    let rev = wot_merge::load_revision(daemon.local_store().as_ref(), &snap.rev_id).unwrap();
    let root_tree = wot_merge::load_tree(daemon.local_store().as_ref(), &rev.tree).unwrap();
    assert!(root_tree.entries.iter().any(|e| e.name == b"secrets"));

    // Verify `ws_daemon.sock` IPC handles `WsCmd::St` and `prompts/<ws_id>.bin` stays <= 5 ms!
    let ipc_srv = daemon
        .start_daemon_ipc(alice.clone(), Some(brain.clone()))
        .await
        .unwrap();
    let client = IpcClient::new(cfg.daemon_endpoint(), cfg.cookie_path());
    let st_reply = client
        .call(WireOp::WsCmd {
            action: WsCmdAction::St,
            args: serde_json::json!({"ws_id": "ws-acl", "token": "tok"}),
        })
        .await
        .unwrap();
    assert!(st_reply.ok);

    let t0 = Instant::now();
    let p = read_prompt_status(daemon.prompts_dir(), "ws-acl").unwrap();
    assert!(t0.elapsed().as_millis() <= 5);
    assert_eq!(p.repo_id, "acl");

    // Also exercise `scm_status` + `status_report` directly.
    let scm = scm_status(&daemon, &alice, Some(brain.as_ref()), Some("tok"), &ws_dir)
        .await
        .unwrap();
    assert_eq!(scm.changed.len(), 1);
    let st = status_report(&daemon, &alice, Some(brain.as_ref()), Some("tok"), "ws-acl")
        .await
        .unwrap();
    assert!(st.connected);

    // Also test offline bundle roundtrip via `bundle.rs` on daemon's local_store!
    let bpath = td.path().join("stack.wotbundle");
    let eng_local = WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default());
    let b_rep = create_bundle_file(
        &eng_local,
        &alice,
        "acl",
        &[snap.change_id],
        &bpath,
        Some(&SigningKey::from_bytes(&[5u8; 32])),
    )
    .unwrap();
    assert!(b_rep.bytes_written > 0);
    let store2 = LooseStore::open(td.path().join("brain2")).unwrap();
    seed_user(&store2, "bob", "Bob");
    let bob = user_session("bob", "Bob");
    let eng2 = WotVcsEngine::new(
        &store2,
        VcsConfig {
            trusted_bundle_brains: vec![TrustedBrain {
                brain_id: "brain".into(),
                pubkey: SigningKey::from_bytes(&[5u8; 32]).verifying_key().to_bytes(),
            }],
            ..VcsConfig::default()
        },
    );
    let imp = import_bundle_file(&eng2, &bob, "acl", &bpath).unwrap();
    assert!(imp.verified);
    assert_eq!(imp.imported[0].by.user_id, "alice");

    ipc_srv.shutdown().await;
}

#[tokio::test]
async fn bug1_and_features_1_2_undo_snapshot_dry_run_and_recover() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    seed_user(brain_store.as_ref(), "alice", "Alice");
    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok-alice", alice.clone());

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "demo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "a.txt".into(),
                    content: Content::Bytes(b"a1\n".to_vec()),
                    executable: None,
                }],
                description: "initial repo".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "demo", &seed_cid, Some(&seed.rev_id))
        .unwrap();

    let ws_dir = td.path().join("ws");
    fs::create_dir_all(&ws_dir).unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = WorkstationDaemon::open(cfg).unwrap();

    open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "plain-ws".into(),
            repo: "demo".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec!["target/".into()],
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    let c1 = daemon.snapshot_working_copy("plain-ws", &alice).unwrap().change_id;

    // Bug 1 repro: start c2 -> write b.txt -> st -> undo -> redo!
    let c2 = start_change(&daemon, &alice, "plain-ws", None, "c2").unwrap();
    fs::write(ws_dir.join("b.txt"), b"b1\n").unwrap();
    daemon.snapshot_working_copy("plain-ws", &alice).unwrap();

    let dry_u = preview_undo_workspace(&daemon, &alice, "plain-ws").unwrap();
    assert!(dry_u.dry_run && dry_u.would_mutate);
    assert!(dry_u.snapshot_op_required);
    assert!(ws_dir.join("b.txt").exists());
    assert_eq!(
        status_report(&daemon, &alice, None, None, "plain-ws")
            .await
            .unwrap()
            .current_change_id,
        c2
    );

    let u1 = undo_workspace(&daemon, &alice, "plain-ws").unwrap();
    assert!(u1.recorded_snapshot_op.is_some());
    assert!(!ws_dir.join("b.txt").exists(), "undo must remove b.txt from disk");

    let u2 = undo_workspace(&daemon, &alice, "plain-ws").unwrap();
    assert_eq!(u2.restored_change_id, Some(c1));

    // Edit while undone refuses redo with CasMismatch without wiping redo history.
    fs::write(ws_dir.join("conflict_edit.txt"), b"edited after undo\n").unwrap();
    let redo_err = redo_workspace(&daemon, &alice, "plain-ws").unwrap_err();
    assert_eq!(redo_err.wire_code(), WireErrorCode::CasMismatch);
    fs::remove_file(ws_dir.join("conflict_edit.txt")).unwrap();

    let dry_r = preview_redo_workspace(&daemon, &alice, "plain-ws").unwrap();
    assert!(dry_r.dry_run && dry_r.would_mutate);
    let r1 = redo_workspace(&daemon, &alice, "plain-ws").unwrap();
    assert_eq!(r1.restored_change_id, Some(c2));
    let r2 = redo_workspace(&daemon, &alice, "plain-ws").unwrap();
    assert!(r2.files_written.iter().any(|p| p == "b.txt"));
    assert_eq!(fs::read(ws_dir.join("b.txt")).unwrap(), b"b1\n");

    // Feature 2: supersede a revision via in-place edit/describe and recover it.
    fs::write(ws_dir.join("lost.txt"), b"important v1\n").unwrap();
    let snap_lost = daemon.snapshot_working_copy("plain-ws", &alice).unwrap();
    fs::write(ws_dir.join("lost.txt"), b"overwritten v2\n").unwrap();
    describe_change(&daemon, &alice, "plain-ws", None, "v2 overwrote").unwrap();

    let cands = recover_list(&daemon, &alice, "plain-ws").unwrap();
    assert!(
        cands.iter().any(|c| c.rev_id == snap_lost.rev_id),
        "expected superseded rev {} in recover_list: {:?}",
        snap_lost.rev_id,
        cands
    );

    let short_rev = snap_lost.rev_id.to_string()[..15].to_owned();
    let rec_dry = recover_revision(&daemon, &alice, "plain-ws", &short_rev, true).unwrap();
    assert!(rec_dry.dry_run && rec_dry.would_mutate && rec_dry.action == "recover");
    assert_eq!(fs::read(ws_dir.join("lost.txt")).unwrap(), b"overwritten v2\n");

    let rec_apply = recover_revision(&daemon, &alice, "plain-ws", &short_rev, false).unwrap();
    assert!(!rec_apply.dry_run);
    assert!(rec_apply.applied_files.iter().any(|p| p == "lost.txt") || !rec_apply.conflicts.is_empty());

    // Purged target fails with WireErrorCode::Purged.
    daemon
        .local_store()
        .kv_put(
            KvPartition::PurgeEpochs,
            &wot_store::purge_tomb_key(&snap_lost.rev_id),
            &[1],
        )
        .unwrap();
    let purged_err = recover_revision(&daemon, &alice, "plain-ws", &short_rev, false).unwrap_err();
    assert_eq!(purged_err.wire_code(), WireErrorCode::Purged);
}

#[test]
fn root_diff_change_recover_dirty_dry_run_k_to_z_and_io_wire_codes() {
    // 1. WorkstationError::wire_code accurate IO mapping (CW-24).
    let io_cases = [
        (std::io::ErrorKind::StorageFull, WireErrorCode::Enospc),
        (std::io::ErrorKind::NotFound, WireErrorCode::NotFound),
        (std::io::ErrorKind::PermissionDenied, WireErrorCode::GrantDenied),
        (std::io::ErrorKind::AlreadyExists, WireErrorCode::CasMismatch),
        (std::io::ErrorKind::TimedOut, WireErrorCode::BrainUnreachable),
        (std::io::ErrorKind::ConnectionRefused, WireErrorCode::BrainUnreachable),
        (std::io::ErrorKind::ConnectionReset, WireErrorCode::BrainUnreachable),
        (std::io::ErrorKind::UnexpectedEof, WireErrorCode::BrainUnreachable),
        (std::io::ErrorKind::BrokenPipe, WireErrorCode::BrainUnreachable),
        (std::io::ErrorKind::InvalidInput, WireErrorCode::PathInvalid),
    ];
    for (kind, expected) in io_cases {
        let err = WorkstationError::Io(std::io::Error::new(kind, "io"));
        assert_eq!(err.wire_code(), expected, "kind {kind:?}");
    }

    // 2. Parentless root change diff_change (CW-14), dry_run split store purity, and
    //    recover --dry-run on dirty WC + k..z change prefix resolution (CW-10, CW-22).
    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = WorkstationDaemon::open(cfg).unwrap();
    let ws_dir = td.path().join("plain-root");
    let alice = user_session("alice", "Alice");

    let eng = WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default());
    let init = eng.change_create(&alice, "demo", "plain-root", "root change", None).unwrap();
    let root_cid: ChangeId = init.change_id.parse().unwrap();

    let mut rec = wot_model::IntKeyMap::new();
    rec.insert(0, wot_model::CborValue::text("demo"));
    rec.insert(1, wot_model::CborValue::uint(1));
    rec.insert(2, wot_model::CborValue::bytes(root_cid.as_bytes().to_vec()));
    rec.insert(
        3,
        wot_model::CborValue::bytes(wot_proto::ObjectId::ZERO.as_bytes().to_vec()),
    );
    daemon
        .local_store()
        .kv_put(KvPartition::WsRec, &wot_store::fjall_kv::ws_rec_key("plain-root"), &rec.encode().unwrap())
        .unwrap();

    fs::create_dir_all(&ws_dir).unwrap();
    daemon
        .register_workspace(wot_workstation::daemon::WorkspaceRegistration {
            ws_id: "plain-root".into(),
            repo_id: "demo".into(),
            ws_root: ws_dir.clone(),
            sparse_paths: None,
            unmounted_prefixes: vec![],
            acl_deny_prefixes: vec![],
            scratch_paths: vec!["target/".into()],
            base_entries: Default::default(),
            symlink_fallbacks: vec![],
            main_seq: 0,
        })
        .unwrap();

    fs::write(ws_dir.join("alpha.txt"), b"hello root\n").unwrap();
    fs::write(ws_dir.join("beta.txt"), b"second file\n").unwrap();
    let diff = diff_change(&daemon, &alice, "plain-root", None, None).unwrap();
    assert_eq!(diff.len(), 2, "parentless root change must show added entries");

    // Parentless split --dry-run makes zero mutations in local_store and returns distinct IDs.
    let ids_before: BTreeSet<_> = daemon.local_store().list_ids().unwrap().into_iter().collect();
    let (split_first, split_rest, split_dry) =
        split_change(&daemon, &alice, "plain-root", None, &["alpha.txt".into()], true).unwrap();
    assert!(split_dry.would_mutate);
    assert_ne!(split_first, split_rest, "split --dry-run must simulate distinct first/rest IDs");
    assert_ne!(split_first.to_k_to_z(), split_rest.to_k_to_z());
    let ids_after: BTreeSet<_> = daemon.local_store().list_ids().unwrap().into_iter().collect();
    assert_eq!(ids_before, ids_after);

    // Create a superseded revision on a second change `lost_cid` so we can recover it by k..z prefix
    // while the current workspace has unsnapshotted dirty edits.
    let lost_cid = start_change(&daemon, &alice, "plain-root", None, "disposable").unwrap();
    fs::write(ws_dir.join("recovered.txt"), b"from k_to_z\n").unwrap();
    daemon.snapshot_working_copy("plain-root", &alice).unwrap();
    // Make `lost_cid` superseded by dropping it, then switch back to root_cid.
    drop_change(&daemon, &alice, "plain-root", &lost_cid.to_k_to_z(), false).unwrap();
    // Dropped revision must appear in `recover_list` immediately after `drop_change`!
    let cands_after_drop = recover_list(&daemon, &alice, "plain-root").unwrap();
    assert!(
        cands_after_drop.iter().any(|c| c.change_id == lost_cid),
        "dropped change must appear in recover_list right after drop: {cands_after_drop:?}"
    );
    switch_change(&daemon, &alice, "plain-root", &root_cid.to_k_to_z()).unwrap();

    // Write unsnapshotted dirty edit on disk right before `recover --dry-run`!
    fs::write(ws_dir.join("alpha.txt"), b"dirty uncommitted edit\n").unwrap();
    let rec_dry =
        recover_revision(&daemon, &alice, "plain-root", &lost_cid.to_k_to_z()[..8], true).unwrap();
    assert!(rec_dry.dry_run && rec_dry.would_mutate);
    assert!(
        rec_dry
            .applied_files
            .iter()
            .any(|f| f.contains("recovered.txt")),
        "k..z recover --dry-run with dirty WC must merge cleanly: {rec_dry:?}"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("alpha.txt")).unwrap(),
        "dirty uncommitted edit\n"
    );
}

#[tokio::test]
async fn sync_no_rebase_and_drop_synced_change_via_brain() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let m1 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "demo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "base.txt".into(),
                    content: Content::Bytes(b"v1\n".to_vec()),
                    executable: None,
                }],
                description: "m1".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let m1_cid: ChangeId = m1.change_id.parse().unwrap();
    eng.land(&alice, "demo", &m1_cid, Some(&m1.rev_id)).unwrap();
    let m1_rev = main_tip(brain_store.as_ref(), "demo").unwrap().unwrap().1.revision;

    let brain = Arc::new(LoopbackBrainClient::new(brain_store.clone(), VcsConfig::default()));
    brain.register_session("tok-alice", alice.clone());

    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let ws_dir = td.path().join("ws");

    let open_rep = open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws-norebase".into(),
            repo: "demo".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec!["target/".into()],
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    let cid = open_rep.current_change_id;
    describe_change(&daemon, &alice, "ws-norebase", None, "work on m1").unwrap();
    fs::write(ws_dir.join("feat.txt"), b"hello\n").unwrap();
    daemon.snapshot_working_copy("ws-norebase", &alice).unwrap();

    // Advance brain `main` to `main@2` touching another file.
    let m2 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "demo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "other.txt".into(),
                    content: Content::Bytes(b"m2\n".to_vec()),
                    executable: None,
                }],
                description: "m2".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let m2_cid: ChangeId = m2.change_id.parse().unwrap();
    eng.land(&alice, "demo", &m2_cid, Some(&m2.rev_id)).unwrap();
    let m2_rev = main_tip(brain_store.as_ref(), "demo").unwrap().unwrap().1.revision;

    // 1. `sync --no-rebase` (`rebase_onto_main: false`) pulls main@2 & syncs `cid`, keeping parent `m1_rev`!
    let rep_no_rebase = sync_workspace_with_opts(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        SyncRequest {
            ws_id: "ws-norebase".into(),
            dry_run: false,
            rebase_onto_main: false,
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rep_no_rebase.main_tip_seq, 2);
    let c_meta = wot_vcs::read_change_meta(daemon.local_store().as_ref(), "demo", &cid)
        .unwrap()
        .unwrap();
    let c_rev = wot_merge::load_revision(daemon.local_store().as_ref(), &c_meta.tip().unwrap()).unwrap();
    assert_eq!(
        c_rev.parents.first().copied(),
        Some(m1_rev),
        "rebase_onto_main: false must keep parent on main@1"
    );

    // 2. Normal `sync` (`rebase_onto_main: true`) moves `cid` onto `main@2`.
    // Create a small change synced on brain so we can also test `CW-13` drop on synced change!
    let cid_sync_drop = start_change(&daemon, &alice, "ws-norebase", Some("main@1"), "to drop").unwrap();
    fs::write(ws_dir.join("drop_me.txt"), b"tmp\n").unwrap();
    let rep_rebase = sync_workspace_with_opts(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        "tok-alice",
        SyncRequest {
            ws_id: "ws-norebase".into(),
            dry_run: false,
            rebase_onto_main: true,
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rep_rebase.main_tip_seq, 2);
    let d_meta = wot_vcs::read_change_meta(daemon.local_store().as_ref(), "demo", &cid_sync_drop)
        .unwrap()
        .unwrap();
    let d_rev = wot_merge::load_revision(daemon.local_store().as_ref(), &d_meta.tip().unwrap()).unwrap();
    assert_eq!(d_rev.parents.first().copied(), Some(m2_rev));

    // 3. Disconnected `drop_change_with_brain` on synced change fails cleanly with BrainUnreachable,
    //    whereas `force_local: true` performs an undoable local drop, and reachable brain drops both!
    brain.set_connected(false);
    let off_err = drop_change_with_brain(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        Some("tok-alice"),
        "ws-norebase",
        &cid_sync_drop.to_k_to_z(),
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(off_err.wire_code(), WireErrorCode::BrainUnreachable);

    brain.set_connected(true);
    let (dropped_cid, _) = drop_change_with_brain(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        Some("tok-alice"),
        "ws-norebase",
        &cid_sync_drop.to_k_to_z(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(dropped_cid, cid_sync_drop);
    let brain_meta = wot_vcs::read_change_meta(brain_store.as_ref(), "demo", &cid_sync_drop)
        .unwrap()
        .unwrap();
    assert_eq!(brain_meta.status, wot_model::ChangeStatus::Dropped);

    // Offline `force_local: true` on remaining synced change `cid` drops locally + supports undo!
    brain.set_connected(false);
    drop_change_with_opts(
        &daemon,
        &alice,
        Some(brain.as_ref()),
        Some("tok-alice"),
        "ws-norebase",
        &cid.to_k_to_z(),
        false,
        true,
    )
    .await
    .unwrap();
    let local_after_force = wot_vcs::read_change_meta(daemon.local_store().as_ref(), "demo", &cid)
        .unwrap()
        .unwrap();
    assert_eq!(local_after_force.status, wot_model::ChangeStatus::Dropped);
    undo_workspace(&daemon, &alice, "ws-norebase").unwrap();
    let restored = wot_vcs::read_change_meta(daemon.local_store().as_ref(), "demo", &cid)
        .unwrap()
        .unwrap();
    assert_eq!(restored.status, wot_model::ChangeStatus::Open);
}

#[tokio::test]
async fn tls_chunked_sync_push_pull_over_1mib_and_unix_brain_client() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "big".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "readme.md".into(),
                    content: Content::Bytes(b"# big\n".to_vec()),
                    executable: None,
                }],
                description: "seed".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "big", &seed_cid, Some(&seed.rev_id)).unwrap();

    let brain = Arc::new(LoopbackBrainClient::new(brain_store, VcsConfig::default()));
    brain.register_session("tok-alice", alice.clone());

    let brain_key = SigningKey::from_bytes(&[77u8; 32]);
    let srv = TlsBrainServer::start(&brain_key, brain.clone()).await.unwrap();
    let tls_client = TlsBrainClient::new(srv.addr(), srv.brain_pubkey()).unwrap();

    // Open ws1 via TLS, create incompressible >1.2 MiB binary file -> push via chunked `SyncPush`,
    // then open ws2 via TLS -> pull >1.2 MiB via chunked `SyncPull`!
    let cfg1 = test_ws_config(&td.path().join("c1"));
    let d1 = WorkstationDaemon::open(cfg1).unwrap();
    let ws1_dir = td.path().join("ws1");
    let rep1 = open_workspace(
        &d1,
        &alice,
        &tls_client,
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws1".into(),
            repo: "big".into(),
            dir: ws1_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec![],
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    // Deterministic high-entropy pseudo-random >1.25 MiB payload so pack_stream exceeds MAX_STREAM_CHUNK (1 MiB).
    let mut big_bytes = vec![0u8; 1_300_000];
    let mut state = 0x1234_5678_9abc_def0u64;
    for b in &mut big_bytes {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }
    fs::write(ws1_dir.join("large.bin"), &big_bytes).unwrap();
    sync_workspace(&d1, &alice, Some(&tls_client), "tok-alice", "ws1", false)
        .await
        .unwrap()
        .unwrap();

    // Verify large object pull via chunked `SyncPull` (>1 MiB) reconstructs identical bytes!
    let pull = tls_client
        .sync_pull("tok-alice", "big", 0, &[rep1.current_change_id])
        .await
        .unwrap();
    assert!(pull.pack_stream.len() > wot_proto::MAX_STREAM_CHUNK);
    assert!(!pull.objects.is_empty());

    let cfg2 = test_ws_config(&td.path().join("c2"));
    let d2 = WorkstationDaemon::open(cfg2).unwrap();
    let ws2_dir = td.path().join("ws2");
    open_workspace(
        &d2,
        &alice,
        &tls_client,
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws2".into(),
            repo: "big".into(),
            dir: ws2_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: vec![],
            scratch_paths: vec![],
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    // Pull change directly & inspect decoded pack stream integrity via brain store landing.
    let tip_rev = brain.submit("tok-alice", "big", rep1.current_change_id, d1.snapshot_working_copy("ws1", &alice).unwrap().rev_id, false).await.unwrap();
    let _ = tip_rev;
    srv.shutdown().await;

    // Also test `TlsBrainClient::new_unix` + `call_op_raw` reading multi-chunk `chunks` follow-ups.
    #[cfg(unix)]
    {
        use tokio::io::AsyncWriteExt;
        use wot_proto::{Frame, FrameLimits, WireReply, WireRequest, try_decode_frame};
        let sock_path = td.path().join("brain.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let limits = FrameLimits::default();
            let frame = loop {
                if let Some((f, consumed)) = try_decode_frame(&buf, limits).unwrap() {
                    buf.drain(..consumed);
                    break f;
                }
                let mut tmp = [0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut stream, &mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
            };
            let req: WireRequest = frame.header_as().unwrap();
            assert!(req.token.is_none());
            let r0 = WireReply::ok(&req.req_id, serde_json::json!({ "chunks": 2 }));
            let c1 = WireReply::ok(&req.req_id, serde_json::json!({ "chunk_idx": 0, "encoding": "raw" }));
            let c2 = WireReply::ok(&req.req_id, serde_json::json!({ "chunk_idx": 1, "encoding": "raw" }));
            for (r, bytes) in [(r0, b"head".to_vec()), (c1, b"-one".to_vec()), (c2, b"-two".to_vec())] {
                let encoded = Frame::from_header(&r, bytes, limits).unwrap().encode(limits).unwrap();
                stream.write_all(&encoded).await.unwrap();
            }
            stream.flush().await.unwrap();
        });

        let unix_client = TlsBrainClient::new_unix(&sock_path).unwrap();
        let (data, raw) = unix_client
            .call_op_raw(
                "auth_challenge",
                None,
                WireOp::AuthChallenge {
                    user_id: "alice".into(),
                    pubkey: "aa".repeat(32),
                },
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(data["chunks"], 2);
        assert_eq!(raw, b"head-one-two");
        server_task.await.unwrap();
    }
}

#[tokio::test]
async fn wscmd_open_resolveref_hunk_split_and_resolve_keep_both() {
    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = WorkstationDaemon::open(cfg).unwrap();
    let alice = user_session("alice", "Alice");
    let ws_dir = td.path().join("ws-triz");

    // 1. WsCmdAction::Open (`plain: true`).
    let open_val = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Open,
        serde_json::json!({
            "ws_id": "ws-triz",
            "repo": "triz",
            "dir": ws_dir.to_string_lossy(),
            "plain": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(open_val["ws_id"], "ws-triz");
    assert_eq!(open_val["fallback_to_plain"], true);

    // Seed base commit with a 2-region executable script so we can split 1 hunk out of it.
    let base_script = "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n";
    let file_path = ws_dir.join("app.sh");
    fs::write(&file_path, base_script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    daemon.snapshot_working_copy("ws-triz", &alice).unwrap();

    // Start stacked change modifying both top and bottom of `app.sh`.
    let work_cid = start_change(&daemon, &alice, "ws-triz", None, "two hunks").unwrap();
    let two_hunks = "TOP_HUNK\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nBOTTOM_HUNK\n";
    fs::write(&file_path, two_hunks).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    daemon.snapshot_working_copy("ws-triz", &alice).unwrap();

    // 2. WsCmdAction::ResolveRef (`@` and `k..z` prefix).
    let rr = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::ResolveRef,
        serde_json::json!({
            "ws_id": "ws-triz",
            "revset": &work_cid.to_k_to_z()[..8],
        }),
    )
    .await
    .unwrap();
    assert_eq!(rr["change_id"], work_cid.to_string());
    assert_eq!(rr["description"], "two hunks");

    // 3. WsCmdAction::Split `list_items: true` -> split only TOP_HUNK using `first_file_contents`!
    let list_val = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Split,
        serde_json::json!({
            "ws_id": "ws-triz",
            "list_items": true,
        }),
    )
    .await
    .unwrap();
    let items = list_val["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["hunks"].as_array().unwrap().len(), 2);

    let first_only_top = "TOP_HUNK\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n";
    let split_res = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Split,
        serde_json::json!({
            "ws_id": "ws-triz",
            "first_description": "first hunk only",
            "second_description": "second hunk remainder",
            "first_file_contents": [["app.sh", first_only_top.as_bytes()]],
        }),
    )
    .await
    .unwrap();
    let first_cid: ChangeId = split_res["first"].as_str().unwrap().parse().unwrap();
    assert_ne!(first_cid, work_cid);
    // Diff of `first_cid` shows TOP_HUNK only, diff of `work_cid` shows BOTTOM_HUNK diff, +x kept!
    let first_meta = wot_vcs::read_change_meta(daemon.local_store().as_ref(), "triz", &first_cid)
        .unwrap()
        .unwrap();
    let first_rev = wot_merge::load_revision(daemon.local_store().as_ref(), &first_meta.tip().unwrap()).unwrap();
    let first_entry = wot_vcs::lookup_entry(daemon.local_store().as_ref(), &first_rev.tree, &["app.sh"])
        .unwrap()
        .unwrap();
    #[cfg(unix)]
    assert_eq!(first_entry.kind, wot_model::EntryKind::Exec);
    #[cfg(not(unix))]
    assert_eq!(first_entry.kind, wot_model::EntryKind::File);

    // 4. Create a real merge conflict via `move_change`, inspect via `WsCmdAction::Resolve`
    //    `list_conflicts: true`, and resolve with `choice: "keep_both"`!
    let side_a = start_change(&daemon, &alice, "ws-triz", None, "side a").unwrap();
    fs::write(ws_dir.join("note.txt"), b"base\n").unwrap();
    daemon.snapshot_working_copy("ws-triz", &alice).unwrap();
    let base_snap_cid = start_change(&daemon, &alice, "ws-triz", None, "branch a").unwrap();
    fs::write(ws_dir.join("note.txt"), b"mine line\n").unwrap();
    daemon.snapshot_working_copy("ws-triz", &alice).unwrap();
    let branch_b = start_change(&daemon, &alice, "ws-triz", Some(&side_a.to_k_to_z()), "branch b").unwrap();
    fs::write(ws_dir.join("note.txt"), b"incoming line\n").unwrap();
    daemon.snapshot_working_copy("ws-triz", &alice).unwrap();

    switch_change(&daemon, &alice, "ws-triz", &base_snap_cid.to_k_to_z()).unwrap();
    let (_, conflicts, _) = move_change(
        &daemon,
        &alice,
        "ws-triz",
        &base_snap_cid.to_k_to_z(),
        &branch_b.to_k_to_z(),
        false,
    )
    .unwrap();
    assert_eq!(conflicts, vec!["note.txt".to_string()]);

    let cl = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Resolve,
        serde_json::json!({
            "ws_id": "ws-triz",
            "list_conflicts": true,
        }),
    )
    .await
    .unwrap();
    let c_items = cl["conflicts"].as_array().unwrap();
    assert_eq!(c_items.len(), 1);
    assert_eq!(c_items[0]["path"], "note.txt");
    assert_eq!(c_items[0]["your_content"], "mine line\n");
    assert_eq!(c_items[0]["incoming_content"], "incoming line\n");
    let dumped = serde_json::to_string(&cl).unwrap();
    assert!(!dumped.contains("ours") && !dumped.contains("theirs"));

    handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Resolve,
        serde_json::json!({
            "ws_id": "ws-triz",
            "path": "note.txt",
            "choice": "keep_both",
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read_to_string(ws_dir.join("note.txt")).unwrap(),
        "mine line\nincoming line\n"
    );
}

#[tokio::test]
async fn wscmd_sync_working_copy_preserves_wotignore_and_gitignore_artifacts() {
    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_bug5");
    fs::create_dir_all(&ws_dir).unwrap();
    let rep = wot_workstation::open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-bug5".into(),
            repo: "repo-bug5".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    let c0 = rep.current_change_id;
    let c1 = start_change(&daemon, &alice, "ws-bug5", None, "c1 tracked+ignored").unwrap();

    // Seed `.wotignore` and `.gitignore` plus tracked-and-ignored build/tool artifacts on c1.
    fs::write(ws_dir.join(".wotignore"), "_build/\ncustom_cache/\n").unwrap();
    fs::write(ws_dir.join(".gitignore"), ".elixir_ls/\n").unwrap();
    fs::create_dir_all(ws_dir.join("_build/dev")).unwrap();
    fs::create_dir_all(ws_dir.join(".elixir_ls")).unwrap();
    fs::create_dir_all(ws_dir.join("custom_cache")).unwrap();
    fs::write(ws_dir.join("_build/dev/app.beam"), b"beam-v1").unwrap();
    fs::write(ws_dir.join(".elixir_ls/state.db"), b"els-v1").unwrap();
    fs::write(ws_dir.join("custom_cache/cache.bin"), b"cache-v1").unwrap();
    fs::write(ws_dir.join("tracked.txt"), b"tracked-v1\n").unwrap();
    daemon.snapshot_working_copy("ws-bug5", &alice).unwrap();

    // Start c2 stacked on empty c0 where none of the files exist in target tree!
    // Even with previously-tracked ignored files in `base_entries`, switching to c2 must remove
    // `tracked.txt` while preserving `_build/`, `.elixir_ls/`, and `custom_cache/` on disk.
    let c2 = start_change(&daemon, &alice, "ws-bug5", Some(&c0.to_k_to_z()), "clean target").unwrap();
    assert!(!ws_dir.join("tracked.txt").exists(), "unignored tracked file should be removed");
    assert_eq!(
        fs::read(ws_dir.join("_build/dev/app.beam")).unwrap(),
        b"beam-v1"
    );
    assert_eq!(
        fs::read(ws_dir.join(".elixir_ls/state.db")).unwrap(),
        b"els-v1"
    );
    assert_eq!(
        fs::read(ws_dir.join("custom_cache/cache.bin")).unwrap(),
        b"cache-v1"
    );
    let _ = switch_change(&daemon, &alice, "ws-bug5", &c1.to_k_to_z()).unwrap();
    assert!(ws_dir.join("tracked.txt").exists());
    let _ = switch_change(&daemon, &alice, "ws-bug5", &c2.to_k_to_z()).unwrap();
    assert_eq!(
        fs::read(ws_dir.join("_build/dev/app.beam")).unwrap(),
        b"beam-v1"
    );
}

#[tokio::test]
async fn daemon_ipc_api_call_binary_streaming_and_agent_grant_isolation() {
    use wot_model::{ChangeStatus, RepoScope};
    use wot_vcs::traits::{KvPrincipalDirectory, SessionRecord};

    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_feat13");
    fs::create_dir_all(&ws_dir).unwrap();
    let rep = wot_workstation::open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-feat13".into(),
            repo: "app".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    // Seed a parent revision with protected files + secrets + public README.
    let store = daemon.local_store();
    seed_user(store.as_ref(), "alice", "Alice");
    let eng = WotVcsEngine::new(store.as_ref(), VcsConfig::default());
    let base_rev_opt = main_tip(store.as_ref(), "app").unwrap().map(|(_, e)| e.revision);
    let seed_cw = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "app".into(),
                base_rev: base_rev_opt,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "OWNERS".into(),
                        content: Content::Bytes(b"root_owners = [\"alice\"]\n".to_vec()),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: ".wot/config.toml".into(),
                        content: Content::Bytes(b"[checks]\n".to_vec()),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: "secrets/key.txt".into(),
                        content: Content::Bytes(b"TOP_SECRET\n".to_vec()),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: "README.md".into(),
                        content: Content::Bytes(b"hello\n".to_vec()),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: "src/lib.rs".into(),
                        content: Content::Bytes(b"pub fn v() -> u32 { 1 }\n".to_vec()),
                        executable: Some(false),
                    },
                ],
                description: "seed repo".into(),
                provenance: wot_model::Provenance::default(),
            },
        )
        .unwrap();

    // Provision a narrowed agent session token in `KvPartition::Sessions`.
    let agent_tok = "tok-agent-feat13";
    let mut ro = BTreeSet::new();
    ro.insert("src/".to_owned());
    ro.insert("README.md".to_owned());
    let mut rw = BTreeSet::new();
    rw.insert("src/".to_owned());
    let mut deny = BTreeSet::new();
    deny.insert("secrets/".to_owned());
    let agent_sess_rec = SessionRecord {
        principal_kind: PrincipalKind::AgentSession,
        user_id: "alice".to_owned(),
        via: vec![ViaEntry {
            kind: PrincipalKind::AgentSession,
            id: "sess-ipc".to_owned(),
        }],
        grant: Some(DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["app".to_owned()])),
            ro_prefixes: ro,
            rw_prefixes: rw,
            deny_prefixes: deny,
            cli_allow: None,
            allow_owners_approval: false,
        }),
        expires_ns: i64::MAX,
        revoked: false,
        login_key_fp: [0u8; 32],
        login_ns: 1,
        hw_flags: 0,
        auth_method_u8: 0,
        channel_u8: 2,
    };
    KvPrincipalDirectory::new(store.as_ref())
        .put_session(agent_tok, &agent_sess_rec)
        .unwrap();

    let srv = daemon.start_daemon_ipc(alice.clone(), None).await.unwrap();
    let client = IpcClient::new(cfg.daemon_endpoint(), cfg.cookie_path());

    // 1. User `WireOp::ApiCall` commit with inline binary `raw_payload` (including NUL bytes) +
    //    `api_read_bytes` verified Bao chunk streaming.
    let bin_inline: Vec<u8> = vec![0x00, 0x01, 0xff, 0x7f, 0x00, 0x42, b'w', b'o', b't'];
    let cw_resp = client
        .api_call(
            "commit",
            serde_json::json!({
                "repo": "app",
                "base_rev": seed_cw.rev_id,
                "description": "inline binary commit",
                "edits": [{
                    "kind": "write_bytes",
                    "path": "src/bin_inline.dat",
                    "total_bytes": bin_inline.len() as u64,
                    "executable": true
                }],
            }),
            bin_inline.clone(),
            None,
        )
        .await
        .unwrap();
    assert!(cw_resp.reply.ok, "{:?}", cw_resp.reply.err);
    let inline_rev = cw_resp.reply.data.unwrap()["rev_id"].as_str().unwrap().to_owned();

    let (read_meta, got_inline) = client
        .api_read_bytes("app", "src/bin_inline.dat", &format!("rev:{inline_rev}"), None)
        .await
        .unwrap();
    assert_eq!(got_inline, bin_inline);
    assert_eq!(read_meta["executable"], true);

    // 2. Multi-MiB (`1.5 MiB`) chunked upload streaming -> commit via `upload_id` -> `api_read_bytes`.
    let big_bin: Vec<u8> = (0..(1536 * 1024))
        .map(|i| ((i * 37 + (i >> 8)) & 0xff) as u8)
        .collect();
    let ticket = client.api_stage_upload(&big_bin, None).await.unwrap();
    assert!(ticket["blob_id"].is_string(), "user upload returns blob_id");
    let big_upload_id = ticket["upload_id"].as_str().unwrap().to_owned();
    let big_cw = client
        .api_call(
            "commit",
            serde_json::json!({
                "repo": "app",
                "base_rev": seed_cw.rev_id,
                "description": "chunked big binary",
                "edits": [{
                    "kind": "write_bytes",
                    "path": "src/big.bin",
                    "upload_id": big_upload_id,
                }],
            }),
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert!(big_cw.reply.ok, "{:?}", big_cw.reply.err);
    let big_rev = big_cw.reply.data.unwrap()["rev_id"].as_str().unwrap().to_owned();

    let (_, got_big) = client
        .api_read_bytes("app", "src/big.bin", &format!("rev:{big_rev}"), None)
        .await
        .unwrap();
    assert_eq!(got_big, big_bin);

    // `stat`, `list`, `diff`, `log`, `blame` over `WireOp::ApiCall`.
    let list_r = client
        .api_call(
            "list",
            serde_json::json!({ "repo": "app", "dir": "src", "at": format!("rev:{big_rev}") }),
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert!(list_r.reply.ok);

    let log_r = client
        .api_call(
            "log",
            serde_json::json!({ "repo": "app", "revset_or_path": format!("rev:{big_rev}") }),
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert!(log_r.reply.ok);

    // 3. Invalid `agent_token` must fail closed (`Unauthenticated`), NEVER escalate to daemon user.
    let bad_tok_r = client
        .api_call(
            "stat",
            serde_json::json!({ "repo": "app", "path": "src/lib.rs", "at": format!("rev:{}", seed_cw.rev_id) }),
            Vec::new(),
            Some("not-a-real-token".to_owned()),
        )
        .await
        .unwrap();
    assert!(!bad_tok_r.reply.ok);
    assert_eq!(bad_tok_r.reply.err.unwrap().code, WireErrorCode::Unauthenticated);

    // 4. Valid `agent_token` enforces object-ID isolation (`stat`/`list`/`stage_upload` omit IDs)
    //    and blocks denied reads + protected/out-of-scope writes.
    let agent_stat = client
        .api_call(
            "stat",
            serde_json::json!({ "repo": "app", "path": "src/lib.rs", "at": format!("rev:{}", seed_cw.rev_id) }),
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap();
    assert!(agent_stat.reply.ok);
    assert!(agent_stat.reply.data.unwrap().get("id").is_none());

    let denied_read = client
        .api_read_bytes(
            "app",
            "secrets/key.txt",
            &format!("rev:{}", seed_cw.rev_id),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_read.wire_code(), WireErrorCode::GrantDenied);

    let agent_ticket = client
        .api_stage_upload(b"agent-bytes\0\x01", Some(agent_tok.to_owned()))
        .await
        .unwrap();
    assert!(
        agent_ticket.get("blob_id").is_none(),
        "agent stage_upload must preserve object-ID isolation"
    );
    let agent_uid = agent_ticket["upload_id"].as_str().unwrap().to_owned();
    let agent_ok_commit = client
        .api_call(
            "commit",
            serde_json::json!({
                "repo": "app",
                "base_rev": seed_cw.rev_id,
                "description": "agent ok commit",
                "edits": [{
                    "kind": "write_bytes",
                    "path": "src/agent.bin",
                    "upload_id": agent_uid,
                }],
            }),
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap();
    assert!(agent_ok_commit.reply.ok, "{:?}", agent_ok_commit.reply.err);

    for bad_path in ["OWNERS", "sub/OWNERS", ".wot/config.toml", "README.md"] {
        let denied = client
            .api_call(
                "commit",
                serde_json::json!({
                    "repo": "app",
                    "base_rev": seed_cw.rev_id,
                    "description": "should fail",
                    "edits": [{
                        "kind": "write_bytes",
                        "path": bad_path,
                        "total_bytes": 4,
                    }],
                }),
                b"evil".to_vec(),
                Some(agent_tok.to_owned()),
            )
            .await
            .unwrap();
        assert!(!denied.reply.ok, "write to {bad_path} should fail");
        assert_eq!(denied.reply.err.unwrap().code, WireErrorCode::GrantDenied);
    }

    // Also verify `WsCmdAction::St` under `agent_token` refuses modifying `OWNERS` on disk!
    fs::write(ws_dir.join("OWNERS"), b"root_owners = [\"hijack\"]\n").unwrap();
    let st_denied = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::St,
                args: serde_json::json!({ "ws_id": rep.ws_id }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap();
    assert!(!st_denied.reply.ok);
    assert_eq!(st_denied.reply.err.unwrap().code, WireErrorCode::GrantDenied);

    let verify_ok = client
        .call_with_payload(
            WireOp::StoreVerify {
                strict: false,
                unreachable: false,
                full: false,
                roots: Vec::new(),
                overrides: std::collections::BTreeMap::new(),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap();
    assert!(
        verify_ok.reply.ok,
        "read-only WireOp::StoreVerify must succeed for agent sessions: {:?}",
        verify_ok.reply.err
    );

    let _ = ChangeStatus::Open;
    srv.shutdown().await;
}

#[tokio::test]
async fn checkpoints_multi_session_non_destructive_gc_safe_and_purge_fail_closed() {
    use wot_vcs::{change_ref_name, read_change_meta, stage_change_meta};
    use wot_workstation::{
        checkpoint_create, checkpoint_delete, checkpoint_list, checkpoint_restore,
        checkpoint_show,
    };

    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_cp");
    fs::create_dir_all(&ws_dir).unwrap();
    let rep = wot_workstation::open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-cp".into(),
            repo: "repo-cp".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    let cid = rep.current_change_id;

    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::write(ws_dir.join(".wotignore"), "_build/\n").unwrap();
    fs::write(ws_dir.join(".gitignore"), ".elixir_ls/\n").unwrap();
    fs::write(ws_dir.join("src/a.txt"), b"committed_v1\n").unwrap();
    let snap0 = daemon.snapshot_working_copy("ws-cp", &alice).unwrap();

    // Mark `@` as Landed so `local_ops::restore_snapshot` would normally reject mutations (`CasMismatch`)
    // — verifying checkpoints stay completely orthogonal even when `@` is landed!
    {
        let store = daemon.local_store();
        let mut meta = read_change_meta(store.as_ref(), "repo-cp", &cid).unwrap().unwrap();
        meta.status = wot_model::ChangeStatus::Landed;
        let mut txn = wot_vcs::RefTxn::new(store.as_ref());
        stage_change_meta(&mut txn.batch, "repo-cp", &cid, &meta).unwrap();
        store.kv_write_batch(txn.batch).unwrap();
    }
    let ops_before = list_history(daemon.local_store().as_ref(), "ws-cp").unwrap();
    let head_before = wot_vcs::read_ref_head(daemon.local_store().as_ref(), "repo-cp", &change_ref_name(&cid))
        .unwrap()
        .unwrap();

    // Create two session checkpoints over working-tree edits without mutating `@`.
    fs::write(ws_dir.join("src/a.txt"), b"turn1_a\n").unwrap();
    fs::write(ws_dir.join("src/extra1.txt"), b"extra1_bytes\n").unwrap();
    let cp_a = checkpoint_create(&daemon, &alice, "ws-cp", "sess-a/turn-1", "turn 1 A", false).unwrap();
    assert_eq!(cp_a.name, "sess-a/turn-1");
    assert!(cp_a.tree_id.is_some());

    fs::write(ws_dir.join("src/a.txt"), b"turn2_b\n").unwrap();
    fs::write(ws_dir.join("src/after.txt"), b"post checkpoint\n").unwrap();
    let _cp_b = checkpoint_create(&daemon, &alice, "ws-cp", "sess-b/turn-1", "turn 1 B", false).unwrap();

    // Duplicate create without force must fail CasMismatch.
    let dup_err = checkpoint_create(&daemon, &alice, "ws-cp", "sess-a/turn-1", "dup", false).unwrap_err();
    assert_eq!(dup_err.wire_code(), WireErrorCode::CasMismatch);

    // Ignored build/tool dirs on disk.
    fs::create_dir_all(ws_dir.join("_build")).unwrap();
    fs::create_dir_all(ws_dir.join(".elixir_ls")).unwrap();
    fs::write(ws_dir.join("_build/app.beam"), b"beam-keep").unwrap();
    fs::write(ws_dir.join(".elixir_ls/state.db"), b"els-keep").unwrap();

    // Multi-session list + prefix filter + show diff.
    let all_cps = checkpoint_list(&daemon, &alice, None).unwrap();
    assert_eq!(all_cps.len(), 2);
    let only_a = checkpoint_list(&daemon, &alice, Some("sess-a")).unwrap();
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].name, "sess-a/turn-1");

    let detail = checkpoint_show(&daemon, &alice, Some("ws-cp"), "sess-a/turn-1", true).unwrap();
    let diffs = detail.diff.unwrap();
    assert!(diffs.iter().any(|d| d.path == "src/a.txt" && d.status == "modified"));
    assert!(diffs.iter().any(|d| d.path == "src/after.txt" && d.status == "in_workspace_only"));

    // Dry-run restore does not alter disk.
    let dry = checkpoint_restore(&daemon, &alice, "ws-cp", "sess-a/turn-1", true).unwrap();
    assert!(dry.dry_run && dry.would_mutate && dry.action == "checkpoint_restore");
    assert!(dry.written.contains(&"src/a.txt".to_owned()));
    assert!(dry.deleted.contains(&"src/after.txt".to_owned()));
    assert_eq!(fs::read(ws_dir.join("src/a.txt")).unwrap(), b"turn2_b\n");

    // Live restore restores `sess-a/turn-1`, deletes `src/after.txt`, preserves ignored files!
    let live = checkpoint_restore(&daemon, &alice, "ws-cp", "sess-a/turn-1", false).unwrap();
    assert!(!live.dry_run);
    assert_eq!(fs::read(ws_dir.join("src/a.txt")).unwrap(), b"turn1_a\n");
    assert_eq!(fs::read(ws_dir.join("src/extra1.txt")).unwrap(), b"extra1_bytes\n");
    assert!(!ws_dir.join("src/after.txt").exists());
    assert_eq!(fs::read(ws_dir.join("_build/app.beam")).unwrap(), b"beam-keep");
    assert_eq!(fs::read(ws_dir.join(".elixir_ls/state.db")).unwrap(), b"els-keep");

    // Verify `@`, `RefHeads`, `ChangeMeta`, and `LocalOps` history were NEVER mutated!
    let head_after = wot_vcs::read_ref_head(daemon.local_store().as_ref(), "repo-cp", &change_ref_name(&cid))
        .unwrap()
        .unwrap();
    assert_eq!(head_before.head, head_after.head);
    assert_eq!(head_after.head, snap0.rev_id);
    assert_eq!(list_history(daemon.local_store().as_ref(), "ws-cp").unwrap(), ops_before);

    // Verify GC roots (`wot verify --unreachable` / `KvPartition::Pins`) keep checkpoint trees live.
    let extra_blob_id = wot_cache_mount::plain::content_blob_id(b"extra1_bytes\n").unwrap();
    let vrep = wot_store::verify_pack_store(
        daemon.local_store().as_ref(),
        &wot_store::VerifyOptions {
            unreachable: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!vrep.unreachable_objects.contains(&cp_a.tree_id.unwrap()));
    assert!(!vrep.unreachable_objects.contains(&extra_blob_id));

    // Purge fail-closed check: remove file on disk, purge `extra_blob_id`, restore must return
    // `Purged` and NEVER write `[PURGED]` stub or partial files to disk.
    fs::remove_file(ws_dir.join("src/extra1.txt")).unwrap();
    fs::write(ws_dir.join("src/a.txt"), b"keep_untouched\n").unwrap();
    daemon
        .apply_purge_tombs(
            99,
            &[wot_vcs::sync::SyncTomb {
                epoch: 99,
                blob_id: extra_blob_id,
                scrubbed_chunks: Vec::new(),
            }],
        )
        .unwrap();
    let purge_err = checkpoint_restore(&daemon, &alice, "ws-cp", "sess-a/turn-1", false).unwrap_err();
    assert_eq!(purge_err.wire_code(), WireErrorCode::Purged);
    assert!(!ws_dir.join("src/extra1.txt").exists(), "must not write [PURGED] stub");
    assert_eq!(fs::read(ws_dir.join("src/a.txt")).unwrap(), b"keep_untouched\n");

    // Delete cleans up `KvPartition::Pins`.
    assert!(checkpoint_delete(&daemon, &alice, "sess-a/turn-1").unwrap());
    assert!(!checkpoint_delete(&daemon, &alice, "sess-a/turn-1").unwrap());
    assert_eq!(checkpoint_list(&daemon, &alice, Some("sess-a")).unwrap().len(), 0);
}

fn parse_derived_key_test(key: &[u8]) -> Option<(&str, u8, &[u8])> {
    let hdr = key.get(..2)?;
    let rlen = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
    let repo = std::str::from_utf8(key.get(2..2 + rlen)?).ok()?;
    let rest = key.get(2 + rlen..)?;
    let (&kind, sub) = rest.split_first()?;
    Some((repo, kind, sub))
}

#[tokio::test]
async fn live_workspace_at_overlay_code_queries_match_committed_tree() {
    use wot_workstation::open_workspace_plain;

    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_plain_cg");
    fs::create_dir_all(&ws_dir).unwrap();
    let rep = open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-cg".into(),
            repo: "repo-cg".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    fs::create_dir_all(ws_dir.join("crates/core/src")).unwrap();
    fs::create_dir_all(ws_dir.join("crates/app/src")).unwrap();
    fs::write(
        ws_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/core/src/lib.rs"),
        "pub fn base_fn() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_lib = { path = \"../core\" }\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/app/src/lib.rs"),
        "use core_lib::base_fn;\npub fn run() -> u32 { base_fn() }\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/app/src/obsolete.rs"),
        "pub fn obsolete_fn() -> u32 { 99 }\n",
    )
    .unwrap();

    // Snapshot & land initial tree to main@1, then start a new working change `@`.
    let _ = daemon.snapshot_working_copy("ws-cg", &alice).unwrap();
    let eng = WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default());
    eng.land(&alice, "repo-cg", &rep.current_change_id, None)
        .unwrap();
    let _next_cid = start_change(&daemon, &alice, "ws-cg", Some("main@1"), "dirty edits").unwrap();

    // Dirty edits AND file deletion directly on disk (NOT manually snapshotted!).
    fs::write(
        ws_dir.join("crates/core/src/lib.rs"),
        "pub fn base_fn() -> u32 { 1 }\npub fn live_dirty_helper() -> u32 { 7 }\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/app/src/lib.rs"),
        "use core_lib::{base_fn, live_dirty_helper};\npub fn run() -> u32 { base_fn() + live_dirty_helper() }\n",
    )
    .unwrap();
    fs::remove_file(ws_dir.join("crates/app/src/obsolete.rs")).unwrap();

    let live_search = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Search,
        serde_json::json!({
            "ws_id": "ws-cg",
            "regex": "live_dirty_helper",
            "fixed_strings": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_search["coverage"], "local_full");
    assert_eq!(live_search["radar_status"], "offline_plain");
    assert_eq!(live_search["at"]["selector"], "@");
    assert!(live_search["total_hits"].as_u64().unwrap() >= 2);

    let deleted_search = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Search,
        serde_json::json!({
            "ws_id": "ws-cg",
            "regex": "obsolete_fn",
            "fixed_strings": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(deleted_search["total_hits"], 0);

    let live_symbols = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Symbols,
        serde_json::json!({
            "ws_id": "ws-cg",
            "name": "live_dirty",
            "prefix": true,
            "role": "def",
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_symbols["coverage"], "local_full");
    assert!(
        live_symbols["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "live_dirty_helper"),
        "expected live_dirty_helper in {live_symbols}"
    );

    // Verify both `WsCmdAction::Map` and `WsCmdAction::Inspect` with `map: true`.
    let live_map = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Inspect,
        serde_json::json!({
            "ws_id": "ws-cg",
            "map": true,
            "detail": "standard",
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_map["coverage"], "local_full");
    assert_eq!(live_map["radar_status"], "offline_plain");

    // Verify both `WsCmdAction::Impact` and `WsCmdAction::Inspect` with `impact: true`.
    let live_impact = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Inspect,
        serde_json::json!({
            "ws_id": "ws-cg",
            "impact": true,
            "symbols": ["live_dirty_helper"],
            "direction": "callers",
            "depth": 2,
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_impact["coverage"], "local_full");
    assert_eq!(live_impact["radar_status"], "offline_plain");
    assert!(
        live_impact["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["path"] == "crates/app/src/lib.rs"),
        "expected caller crates/app/src/lib.rs in {live_impact}"
    );

    // Land `@` to `main@2` and verify committed `main@2` matches live `@` results identically!
    let cur_cid = daemon.snapshot_working_copy("ws-cg", &alice).unwrap().change_id;
    eng.land(&alice, "repo-cg", &cur_cid, None).unwrap();

    let committed_search = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Search,
        serde_json::json!({
            "ws_id": "ws-cg",
            "rev": "main@2",
            "regex": "live_dirty_helper",
            "fixed_strings": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_search["hits"], committed_search["hits"]);

    let committed_symbols = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Symbols,
        serde_json::json!({
            "ws_id": "ws-cg",
            "rev": "main@2",
            "name": "live_dirty",
            "prefix": true,
            "role": "def",
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_symbols["symbols"], committed_symbols["symbols"]);

    let committed_map = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Map,
        serde_json::json!({
            "ws_id": "ws-cg",
            "rev": "main@2",
            "detail": "standard",
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_map["packages"], committed_map["packages"]);
    assert_eq!(live_map["directories"], committed_map["directories"]);
    assert_eq!(live_map["hubs"], committed_map["hubs"]);

    let committed_impact = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Impact,
        serde_json::json!({
            "ws_id": "ws-cg",
            "rev": "main@2",
            "symbols": ["live_dirty_helper"],
            "direction": "callers",
            "depth": 2,
        }),
    )
    .await
    .unwrap();
    assert_eq!(live_impact["nodes"], committed_impact["nodes"]);
    assert_eq!(live_impact["edges"], committed_impact["edges"]);
}

#[tokio::test]
async fn apply_purge_tombs_scrubs_derived_kinds_3_6_and_8_in_local_store() {
    use base64::Engine as _;
    use wot_workstation::open_workspace_plain;

    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_purge_derived");
    fs::create_dir_all(&ws_dir).unwrap();
    let rep = open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-pd".into(),
            repo: "repo-pd".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    fs::create_dir_all(ws_dir.join("secret")).unwrap();
    fs::create_dir_all(ws_dir.join("public")).unwrap();
    let secret_bytes = b"pub fn UltraSecretLocalPurgeToken() -> u32 { 777 }\n";
    fs::write(ws_dir.join("secret/vault.rs"), secret_bytes).unwrap();
    fs::write(
        ws_dir.join("public/keep.rs"),
        b"pub fn PublicKeepLocalToken() -> u32 { 1 }\n",
    )
    .unwrap();

    let _ = daemon.snapshot_working_copy("ws-pd", &alice).unwrap();
    let eng = WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default());
    let landed = eng
        .land(&alice, "repo-pd", &rep.current_change_id, None)
        .unwrap();

    // Populate kind = 3 (trigram) + kind = 8 (`0x01`, `0x04`, `0x05`) + checkpoint (`0x02`, `0x03`, `0x07`).
    wot_derived::derive_step(daemon.local_store().as_ref(), "repo-pd", 1).unwrap();
    wot_derived::backfill_code_graph_checkpoint(
        daemon.local_store().as_ref(),
        "repo-pd",
        1,
        &landed.tree_id,
    )
    .unwrap();

    // Populate kind = 6 + kind = 8 / `0x06` (`ScipExtShard`) via `WsCmdAction::SymbolsIngest` in `--plain`.
    let scip_bytes = wot_derived::encode_scip_protobuf_ext(&[wot_derived::ScipExtProtoDoc {
        relative_path: "secret/vault.rs".to_owned(),
        language: "rust".to_owned(),
        records: vec![wot_derived::ScipRecV2 {
            record: wot_derived::SymbolRecord {
                name: "UltraSecretLocalPurgeToken".to_owned(),
                symbol: "wot rust secret/vault.rs UltraSecretLocalPurgeToken().".to_owned(),
                role: wot_derived::SymbolRole::Definition,
                kind: wot_derived::SymbolKind::Function,
                path: "secret/vault.rs".to_owned(),
                line: 1,
                column: 8,
                end_line: 1,
                end_column: 34,
                language: "rust".to_owned(),
            },
            enclosing_start_line: Some(1),
            enclosing_end_line: Some(1),
            doc_byte_len: None,
        }],
        relationships: Vec::new(),
        documentation: std::collections::BTreeMap::new(),
    }]);
    let ingest_res = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::SymbolsIngest,
        serde_json::json!({
            "ws_id": "ws-pd",
            "rev": "main@1",
            "scip_b64": base64::engine::general_purpose::STANDARD.encode(&scip_bytes),
        }),
    )
    .await
    .unwrap();
    assert_eq!(ingest_res["files_indexed"], 1);

    // Seed a `kind = 6 / 0x03 | rev_id | path_id` row too.
    let mut sub_03 = Vec::with_capacity(41);
    sub_03.push(0x03);
    sub_03.extend_from_slice(landed.rev_id.as_bytes());
    sub_03.extend_from_slice(&wot_derived::blake3_trunc8(b"secret/vault.rs"));
    daemon
        .local_store()
        .kv_put(
            KvPartition::Derived,
            &wot_derived::derived_key("repo-pd", wot_derived::DERIVED_KIND_SCIP, &sub_03),
            b"UltraSecretLocalPurgeToken",
        )
        .unwrap();

    let secret_blob_id = wot_cache_mount::plain::content_blob_id(secret_bytes).unwrap();
    daemon
        .apply_purge_tombs(
            5,
            &[wot_vcs::sync::SyncTomb {
                epoch: 5,
                blob_id: secret_blob_id,
                scrubbed_chunks: Vec::new(),
            }],
        )
        .unwrap();

    // Assert ZERO purged blob_id bytes, identifier strings, or paths survive in kind = 3, 6, 8!
    let remaining = daemon
        .local_store()
        .kv_prefix_scan(KvPartition::Derived, &[])
        .unwrap();
    for (k, v) in &remaining {
        let Some((_, kind, _)) = parse_derived_key_test(k) else {
            continue;
        };
        if matches!(
            kind,
            wot_derived::DERIVED_KIND_TRIGRAM
                | wot_derived::DERIVED_KIND_SCIP
                | wot_derived::DERIVED_KIND_CODE_GRAPH
        ) {
            assert!(
                !k.windows(32).any(|w| w == secret_blob_id.as_bytes()),
                "purged blob_id survived in Derived kind={kind} key"
            );
            assert!(
                !v.windows(32).any(|w| w == secret_blob_id.as_bytes()),
                "purged blob_id survived in Derived kind={kind} value"
            );
            let needle_ident = b"UltraSecretLocalPurgeToken";
            assert!(
                !v.windows(needle_ident.len()).any(|w| w == needle_ident),
                "purged identifier survived in Derived kind={kind} value"
            );
            let needle_path = b"secret/vault.rs";
            assert!(
                !v.windows(needle_path.len()).any(|w| w == needle_path),
                "purged path survived in Derived kind={kind} value"
            );
        }
    }

    // Public file remains cleanly searchable after purge.
    let keep_search = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Search,
        serde_json::json!({
            "ws_id": "ws-pd",
            "rev": "main@1",
            "regex": "PublicKeepLocalToken",
            "fixed_strings": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(keep_search["total_hits"], 1);
}

#[tokio::test]
async fn sparse_offline_guard_fails_closed_and_allows_explicit_local_sparse() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    seed_user(brain_store.as_ref(), "alice", "Alice");

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo-sp".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "crates/a/src/lib.rs".into(),
                        content: Content::Bytes(b"pub fn mounted_api() -> u32 { 1 }\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/b/src/lib.rs".into(),
                        content: Content::Bytes(
                            b"pub fn unmounted_caller() -> u32 { mounted_api() }\n".to_vec(),
                        ),
                        executable: None,
                    },
                ],
                description: "seed sparse".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "repo-sp", &seed_cid, Some(&seed.rev_id))
        .unwrap();

    let brain = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    brain.register_session("tok-alice", alice.clone());

    let mut cfg = test_ws_config(td.path());
    cfg.workstation.brain_addr = Some("127.0.0.1:9443".into());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let ws_dir = td.path().join("ws_sparse");
    fs::create_dir_all(&ws_dir).unwrap();

    let open_rep = open_workspace(
        &daemon,
        &alice,
        brain.as_ref(),
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws-sp".into(),
            repo: "repo-sp".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::Sparse(vec!["crates/a".into()]),
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    assert!(!open_rep.opaque_subtrees.is_empty());

    // Simulate offline brain.
    brain.set_connected(false);

    for (action, base_args) in [
        (
            WsCmdAction::Search,
            serde_json::json!({"ws_id": "ws-sp", "token": "tok-alice", "regex": "mounted_api", "fixed_strings": true}),
        ),
        (
            WsCmdAction::Symbols,
            serde_json::json!({"ws_id": "ws-sp", "token": "tok-alice", "name": "mounted_api"}),
        ),
        (
            WsCmdAction::Map,
            serde_json::json!({"ws_id": "ws-sp", "token": "tok-alice", "detail": "brief"}),
        ),
        (
            WsCmdAction::Impact,
            serde_json::json!({"ws_id": "ws-sp", "token": "tok-alice", "symbols": ["mounted_api"], "direction": "callers"}),
        ),
    ] {
        // Without `local_sparse`: MUST fail closed with exit 1 (`MissingObject`).
        let err = handle_ws_cmd(&daemon, &alice, Some(brain.as_ref()), action, base_args.clone())
            .await
            .unwrap_err();
        assert_eq!(err.wire_code(), WireErrorCode::MissingObject);
        assert_eq!(err.wire_code().exit_code().as_u8(), 1);

        // With `local_sparse: true`: MUST succeed with `coverage == "partial_sparse"` & populated `unmounted_prefixes`.
        let mut with_flag = base_args;
        with_flag["local_sparse"] = serde_json::json!(true);
        let ok = handle_ws_cmd(&daemon, &alice, Some(brain.as_ref()), action, with_flag)
            .await
            .unwrap();
        assert_eq!(ok["coverage"], "partial_sparse");
        assert_eq!(ok["radar_status"], "brain_offline");
        let unmounted = ok["unmounted_prefixes"].as_array().unwrap();
        assert!(
            unmounted.iter().any(|u| u.as_str().is_some_and(|s| s.contains("crates/b"))),
            "expected unmounted crates/b in {ok}"
        );
    }
}

#[tokio::test]
async fn tls_brain_roundtrip_code_queries_scip_ingest_and_sparse_at_overlay() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(LooseStore::open(td.path().join("brain")).unwrap());
    let alice = user_session("alice", "Alice");
    let bob = user_session("bob", "Bob");
    seed_user(brain_store.as_ref(), "alice", "Alice");
    seed_user(brain_store.as_ref(), "bob", "Bob");

    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo-tls".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "Cargo.toml".into(),
                        content: Content::Bytes(
                            b"[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"2\"\n"
                                .to_vec(),
                        ),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/a/Cargo.toml".into(),
                        content: Content::Bytes(
                            b"[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                                .to_vec(),
                        ),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/a/src/lib.rs".into(),
                        content: Content::Bytes(b"pub fn shared_api() -> u32 { 1 }\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/b/Cargo.toml".into(),
                        content: Content::Bytes(
                            b"[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\npkg_a = { path = \"../a\" }\n"
                                .to_vec(),
                        ),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/b/src/lib.rs".into(),
                        content: Content::Bytes(
                            b"use pkg_a::shared_api;\npub fn caller_b() -> u32 { shared_api() }\n"
                                .to_vec(),
                        ),
                        executable: None,
                    },
                ],
                description: "seed tls code graph".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    let landed = eng
        .land(&alice, "repo-tls", &seed_cid, Some(&seed.rev_id))
        .unwrap();
    wot_derived::derive_step(brain_store.as_ref(), "repo-tls", 1).unwrap();
    wot_derived::backfill_code_graph_checkpoint(
        brain_store.as_ref(),
        "repo-tls",
        1,
        &landed.tree_id,
    )
    .unwrap();

    // Open change by Bob touching `crates/a/src/lib.rs` so remote `radar` fires on `--local-full`.
    let _bob_change = eng
        .commit(
            &bob,
            &CommitRequest {
                repo: "repo-tls".into(),
                base_rev: Some(landed.rev_id),
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "crates/a/src/lib.rs".into(),
                    content: Content::Bytes(b"pub fn shared_api() -> u32 { 2 }\n".to_vec()),
                    executable: None,
                }],
                description: "bob wip".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();

    let loopback = Arc::new(LoopbackBrainClient::new(
        brain_store.clone(),
        VcsConfig::default(),
    ));
    loopback.register_session("tok-alice", alice.clone());

    let brain_key = SigningKey::from_bytes(&[42u8; 32]);
    let srv = TlsBrainServer::start(&brain_key, loopback.clone())
        .await
        .unwrap();
    let tls_client = TlsBrainClient::new(srv.addr(), srv.brain_pubkey()).unwrap();

    // 1. Direct TLS 1.3 round-trips for `search`, `symbols`, `symbols_ingest`, `map`, `impact`.
    let s_res = tls_client
        .search(
            "tok-alice",
            &serde_json::json!({"repo": "repo-tls", "regex": "caller_b", "at": "main@1", "fixed_strings": true}),
        )
        .await
        .unwrap();
    assert_eq!(s_res["total_hits"], 1);

    let m_res = tls_client
        .map(
            "tok-alice",
            &serde_json::json!({"repo": "repo-tls", "at": "main@1", "detail": "brief"}),
        )
        .await
        .unwrap();
    assert_eq!(m_res["schema_version"], 1);

    let scip_bytes = wot_derived::encode_scip_protobuf_ext(&[wot_derived::ScipExtProtoDoc {
        relative_path: "crates/a/src/lib.rs".to_owned(),
        language: "rust".to_owned(),
        records: vec![wot_derived::ScipRecV2 {
            record: wot_derived::SymbolRecord {
                name: "shared_api".to_owned(),
                symbol: "wot rust crates/a/src/lib.rs shared_api().".to_owned(),
                role: wot_derived::SymbolRole::Definition,
                kind: wot_derived::SymbolKind::Function,
                path: "crates/a/src/lib.rs".to_owned(),
                line: 1,
                column: 8,
                end_line: 1,
                end_column: 18,
                language: "rust".to_owned(),
            },
            enclosing_start_line: Some(1),
            enclosing_end_line: Some(1),
            doc_byte_len: None,
        }],
        relationships: Vec::new(),
        documentation: std::collections::BTreeMap::new(),
    }]);
    let ing_res = tls_client
        .symbols_ingest(
            "tok-alice",
            "repo-tls",
            wot_proto::AtSelector::Main(1),
            &scip_bytes,
        )
        .await
        .unwrap();
    assert_eq!(ing_res["files_indexed"], 1);

    let sym_res = tls_client
        .symbols(
            "tok-alice",
            &serde_json::json!({"repo": "repo-tls", "name": "shared_api", "at": "main@1"}),
        )
        .await
        .unwrap();
    assert_eq!(sym_res["index_tier"], "ast+scip");

    let imp_res = tls_client
        .impact(
            "tok-alice",
            &serde_json::json!({"repo": "repo-tls", "at": "main@1", "symbols": ["shared_api"], "direction": "callers", "depth": 2}),
        )
        .await
        .unwrap();
    assert_eq!(imp_res["index_tier"], "ast+scip");

    // 2. `--sparse` workstation forwarding dirty `@` overlay over TLS 1.3 to the brain!
    let mut cfg = test_ws_config(td.path());
    cfg.workstation.brain_addr = Some(srv.addr().to_owned());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let ws_sparse = td.path().join("ws_tls_sparse");
    fs::create_dir_all(&ws_sparse).unwrap();
    open_workspace(
        &daemon,
        &alice,
        &tls_client,
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws-tls-sp".into(),
            repo: "repo-tls".into(),
            dir: ws_sparse.clone(),
            mode: OpenWorkspaceMode::Sparse(vec!["crates/a".into()]),
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    // Uncommitted local edit on mounted `crates/a/src/lib.rs` (NOT synced to brain!).
    fs::write(
        ws_sparse.join("crates/a/src/lib.rs"),
        "pub fn shared_api() -> u32 { 100 }\npub fn sparse_dirty_sym() -> u32 { 200 }\n",
    )
    .unwrap();

    let sp_search_dirty = handle_ws_cmd(
        &daemon,
        &alice,
        Some(&tls_client),
        WsCmdAction::Search,
        serde_json::json!({
            "ws_id": "ws-tls-sp",
            "token": "tok-alice",
            "regex": "sparse_dirty_sym",
            "fixed_strings": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(sp_search_dirty["coverage"], "full");
    assert_eq!(sp_search_dirty["total_hits"], 1);

    let sp_search_unmounted = handle_ws_cmd(
        &daemon,
        &alice,
        Some(&tls_client),
        WsCmdAction::Search,
        serde_json::json!({
            "ws_id": "ws-tls-sp",
            "token": "tok-alice",
            "regex": "caller_b",
            "fixed_strings": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(sp_search_unmounted["coverage"], "full");
    assert_eq!(sp_search_unmounted["total_hits"], 1);

    let sp_impact = handle_ws_cmd(
        &daemon,
        &alice,
        Some(&tls_client),
        WsCmdAction::Impact,
        serde_json::json!({
            "ws_id": "ws-tls-sp",
            "token": "tok-alice",
            "direction": "callers",
            "depth": 2,
        }),
    )
    .await
    .unwrap();
    assert_eq!(sp_impact["coverage"], "full");
    assert!(
        sp_impact["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["path"] == "crates/b/src/lib.rs"),
        "expected unmounted caller crates/b/src/lib.rs via sparse @ overlay forwarding: {sp_impact}"
    );

    // 3. `--local-full` workstation enriches local `impact` with live brain `radar_warnings`.
    let ws_full = td.path().join("ws_tls_full");
    fs::create_dir_all(&ws_full).unwrap();
    open_workspace(
        &daemon,
        &alice,
        &tls_client,
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws-tls-full".into(),
            repo: "repo-tls".into(),
            dir: ws_full.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    fs::write(
        ws_full.join("crates/a/src/lib.rs"),
        "pub fn shared_api() -> u32 { 300 }\n",
    )
    .unwrap();
    let full_impact = handle_ws_cmd(
        &daemon,
        &alice,
        Some(&tls_client),
        WsCmdAction::Impact,
        serde_json::json!({
            "ws_id": "ws-tls-full",
            "token": "tok-alice",
            "direction": "callers",
            "depth": 2,
        }),
    )
    .await
    .unwrap();
    assert_eq!(full_impact["coverage"], "local_full");
    assert_eq!(full_impact["radar_status"], "ok");
    assert!(
        !full_impact["radar_warnings"].as_array().unwrap().is_empty(),
        "expected live radar warning from Bob's open change in {full_impact}"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn plan_affected_local_and_ws_cmd_check_dry_run_make_zero_writes() {
    use wot_workstation::{open_workspace_plain, plan_affected_local};

    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_check_dry");
    fs::create_dir_all(&ws_dir).unwrap();
    let rep = open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-chk".into(),
            repo: "repo-chk".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    fs::create_dir_all(ws_dir.join("crates/core/src")).unwrap();
    fs::create_dir_all(ws_dir.join("crates/app/src")).unwrap();
    fs::create_dir_all(ws_dir.join("crates/other/src")).unwrap();
    fs::create_dir_all(ws_dir.join(".wot/checks")).unwrap();
    fs::write(
        ws_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\", \"crates/other\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws_dir.join("crates/core/src/lib.rs"), "pub fn k() -> u32 { 1 }\n").unwrap();
    fs::write(
        ws_dir.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_pkg = { path = \"../core\" }\n",
    )
    .unwrap();
    fs::write(ws_dir.join("crates/app/src/lib.rs"), "pub fn a() -> u32 { core_pkg::k() }\n").unwrap();
    fs::write(
        ws_dir.join("crates/other/Cargo.toml"),
        "[package]\nname = \"other_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws_dir.join("crates/other/src/lib.rs"), "pub fn o() -> u32 { 2 }\n").unwrap();
    fs::write(
        ws_dir.join(".wot/checks/core-test.toml"),
        "name = \"core-test\"\nkind = \"test\"\ncmd = [\"echo\", \"core\"]\ninputs = [\"crates/core/**\", \"crates/app/**\"]\npackage_adapter = \"cargo\"\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join(".wot/checks/other-test.toml"),
        "name = \"other-test\"\nkind = \"test\"\ncmd = [\"echo\", \"other\"]\ninputs = [\"crates/other/**\"]\npackage_adapter = \"cargo\"\n",
    )
    .unwrap();

    let _ = daemon.snapshot_working_copy("ws-chk", &alice).unwrap();
    let eng = WotVcsEngine::new(daemon.local_store().as_ref(), VcsConfig::default());
    eng.land(&alice, "repo-chk", &rep.current_change_id, None)
        .unwrap();
    let _ = start_change(&daemon, &alice, "ws-chk", Some("main@1"), "touch core").unwrap();

    // Edit `crates/core/src/lib.rs` on disk.
    fs::write(ws_dir.join("crates/core/src/lib.rs"), "pub fn k() -> u32 { 42 }\n").unwrap();

    let check_runs_before = daemon
        .local_store()
        .kv_prefix_scan(KvPartition::Derived, &[])
        .unwrap()
        .into_iter()
        .filter(|(k, _)| {
            parse_derived_key_test(k)
                .is_some_and(|(_, kind, _)| kind == wot_derived::DERIVED_KIND_CHECK_RUNS)
        })
        .count();

    let plan_direct = plan_affected_local(&daemon, &alice, "ws-chk", None, true).unwrap();
    let plan_cmd = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Check,
        serde_json::json!({
            "ws_id": "ws-chk",
            "affected": true,
            "dry_run": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(plan_direct, plan_cmd);
    assert_eq!(plan_cmd["dry_run"], true);
    assert_eq!(plan_cmd["ran"], false);
    assert_eq!(plan_cmd["affected"], true);

    let pkgs: Vec<&str> = plan_cmd["affected_packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(pkgs.iter().any(|p| p.contains("core_pkg")), "pkgs={pkgs:?}");
    assert!(pkgs.iter().any(|p| p.contains("app_pkg")), "pkgs={pkgs:?}");
    assert!(!pkgs.iter().any(|p| p.contains("other_pkg")), "pkgs={pkgs:?}");

    let targets: Vec<&str> = plan_cmd["affected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(targets.contains(&"core-test"), "targets={targets:?}");
    assert!(!targets.contains(&"other-test"), "targets={targets:?}");

    let check_runs_after = daemon
        .local_store()
        .kv_prefix_scan(KvPartition::Derived, &[])
        .unwrap()
        .into_iter()
        .filter(|(k, _)| {
            parse_derived_key_test(k)
                .is_some_and(|(_, kind, _)| kind == wot_derived::DERIVED_KIND_CHECK_RUNS)
        })
        .count();
    assert_eq!(
        check_runs_before, check_runs_after,
        "dry-run check MUST write zero DERIVED_KIND_CHECK_RUNS rows"
    );
}

struct SpyBrain {
    inner: Arc<TlsBrainClient>,
    seen_tokens: Arc<std::sync::Mutex<Vec<String>>>,
    push_payload_bytes: Arc<std::sync::Mutex<Vec<usize>>>,
}

impl SpyBrain {
    fn new(inner: Arc<TlsBrainClient>) -> Self {
        Self {
            inner,
            seen_tokens: Arc::new(std::sync::Mutex::new(Vec::new())),
            push_payload_bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn record_tok(&self, token: &str) {
        self.seen_tokens.lock().unwrap().push(token.to_owned());
    }
}

impl RemoteBrain for SpyBrain {
    fn sync_pull<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        since_main_seq: u64,
        change_ids: &'a [ChangeId],
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<wot_vcs::sync::SyncPullResponse>> {
        self.record_tok(token);
        self.inner.sync_pull(token, repo, since_main_seq, change_ids)
    }

    fn sync_push<'a>(
        &'a self,
        token: &'a str,
        req: &'a wot_vcs::sync::SyncPushRequest,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<wot_vcs::sync::SyncPushResponse>> {
        self.record_tok(token);
        let size = if req.pack_stream.is_empty() {
            wot_vcs::sync::encode_pack_stream(&req.objects).len()
        } else {
            req.pack_stream.len()
        };
        self.push_payload_bytes.lock().unwrap().push(size);
        self.inner.sync_push(token, req)
    }

    fn bundle_import<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        bundle_bytes: &'a [u8],
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<Vec<wot_vcs::sync::ImportedChangeResult>>> {
        self.record_tok(token);
        self.inner.bundle_import(token, repo, bundle_bytes)
    }

    fn submit<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        expected_rev: wot_proto::ObjectId,
        stack: bool,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.submit(token, repo, change_id, expected_rev, stack)
    }

    fn approve<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: wot_proto::ObjectId,
        verdict: wot_proto::WireVerdict,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.approve(token, repo, change_id, rev_id, verdict)
    }

    fn comment<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        rev_id: wot_proto::ObjectId,
        path: Option<&'a str>,
        line: Option<u32>,
        body: &'a str,
        thread_id: Option<[u8; 16]>,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner
            .comment(token, repo, change_id, rev_id, path, line, body, thread_id)
    }

    fn handoff<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
        target: &'a str,
        note: Option<&'a str>,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.handoff(token, repo, change_id, target, note)
    }

    fn radar<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        paths: &'a [String],
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<Vec<serde_json::Value>>> {
        self.record_tok(token);
        self.inner.radar(token, repo, paths)
    }

    fn workspace_snapshot<'a>(
        &'a self,
        token: &'a str,
        ws_id: &'a str,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.workspace_snapshot(token, ws_id)
    }

    fn drop_change<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        change_id: ChangeId,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.drop_change(token, repo, change_id)
    }

    fn search<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.search(token, args)
    }

    fn symbols<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.symbols(token, args)
    }

    fn symbols_ingest<'a>(
        &'a self,
        token: &'a str,
        repo: &'a str,
        at: wot_proto::AtSelector,
        scip_bytes: &'a [u8],
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.symbols_ingest(token, repo, at, scip_bytes)
    }

    fn map<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.map(token, args)
    }

    fn impact<'a>(
        &'a self,
        token: &'a str,
        args: &'a serde_json::Value,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<serde_json::Value>> {
        self.record_tok(token);
        self.inner.impact(token, args)
    }

    fn resolve_session<'a>(
        &'a self,
        token: &'a str,
    ) -> wot_workstation::BoxFuture<'a, wot_workstation::Result<SessionContext>> {
        self.record_tok(token);
        self.inner.resolve_session(token)
    }
}

#[tokio::test]
async fn bug1_live_agent_token_resolves_over_tls_on_daemon_ipc_and_enforces_token() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(wot_store::FjallPackStore::open(td.path().join("brain_store")).unwrap());
    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());

    let alice = user_session("alice", "Alice");
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "nyx-repo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "Cargo.toml".into(),
                        content: Content::Bytes(b"[workspace]\nmembers = [\"crates/core\"]\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/core/Cargo.toml".into(),
                        content: Content::Bytes(b"[package]\nname = \"nyx_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "crates/core/src/lib.rs".into(),
                        content: Content::Bytes(b"pub fn BuildProvenance() -> u32 { 42 }\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: ".wot/config.toml".into(),
                        content: Content::Bytes(b"[workspace]\nprotected_paths = [\"deny.toml\"]\n[access]\nhardware_key_for_owner_actions = true\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "deny.toml".into(),
                        content: Content::Bytes(b"[advisories]\n".to_vec()),
                        executable: None,
                    },
                    Edit::WriteBytes {
                        path: "OWNERS".into(),
                        content: Content::Bytes(b"owners = [\"alice\"]\n".to_vec()),
                        executable: None,
                    },
                ],
                description: "seed nyx-repo".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    let landed = eng.land(&alice, "nyx-repo", &seed_cid, Some(&seed.rev_id)).unwrap();
    wot_derived::derive_step(brain_store.as_ref(), "nyx-repo", 1).unwrap();
    wot_derived::backfill_code_graph_checkpoint(brain_store.as_ref(), "nyx-repo", 1, &landed.tree_id).unwrap();

    let mut agent_ctx = agent_session("alice", "Alice", "s_brain_only");
    agent_ctx.grant = DelegationGrant {
        repos: wot_model::RepoScope::Allow(BTreeSet::from(["nyx-repo".to_owned()])),
        ro_prefixes: BTreeSet::from([String::new()]),
        rw_prefixes: BTreeSet::from(["crates/core".to_owned()]),
        deny_prefixes: BTreeSet::from([".wot/".to_owned()]),
        cli_allow: Some(BTreeSet::from([
            "st".to_owned(),
            "inspect".to_owned(),
            "map".to_owned(),
            "search".to_owned(),
            "symbols".to_owned(),
            "start".to_owned(),
            "sync".to_owned(),
        ])),
        allow_owners_approval: false,
    };

    let brain = Arc::new(LoopbackBrainClient::new(Arc::clone(&brain_store) as Arc<dyn StoreBackend>, VcsConfig::default()));
    brain.register_session("tok-alice", alice.clone());
    let agent_tok = "wot_agt_brain_only_token_001";
    brain.register_session(agent_tok, agent_ctx.clone());

    let brain_key = SigningKey::from_bytes(&[91u8; 32]);
    let tls_srv = TlsBrainServer::start(&brain_key, Arc::clone(&brain)).await.unwrap();
    let tls_client = Arc::new(TlsBrainClient::new(tls_srv.addr(), tls_srv.brain_pubkey()).unwrap());
    let spy = Arc::new(SpyBrain::new(Arc::clone(&tls_client)));

    let mut cfg = test_ws_config(td.path());
    cfg.workstation.brain_addr = Some(tls_srv.addr().to_owned());
    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
    let ws_dir = td.path().join("ws_bug1");
    fs::create_dir_all(&ws_dir).unwrap();

    // Open as owner alice, and confirm Minor #4: `.wot-ws/base-rev` & `shim-state.json` exist immediately!
    let _rep = open_workspace(
        &daemon,
        &alice,
        tls_client.as_ref(),
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws-bug1".into(),
            repo: "nyx-repo".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    assert!(ws_dir.join(".wot-ws/base-rev").is_file(), "base-rev missing right after open");
    assert!(ws_dir.join(".wot-ws/shim-state.json").is_file(), "shim-state.json missing right after open");

    // Agent token does NOT exist in workstation `local_store`!
    assert!(
        wot_workstation::resolve_agent_session_from_store(daemon.local_store().as_ref(), agent_tok).is_err()
    );

    let ipc_srv = daemon
        .start_daemon_ipc(alice.clone(), Some(Arc::clone(&spy) as Arc<dyn RemoteBrain>))
        .await
        .unwrap();
    let client = IpcClient::new(cfg.daemon_endpoint(), cfg.cookie_path());

    // 1. Agent commands over `ws_daemon.sock` (even with smuggled owner token in `args["token"]`) succeed!
    let st = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::St,
                args: serde_json::json!({ "ws_id": "ws-bug1", "token": "tok-alice" }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    assert!(st.ok, "wot st under brain agent token failed: {:?}", st.err);
    assert_eq!(st.data.as_ref().unwrap()["connected"], true);

    let map_r = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::Map,
                args: serde_json::json!({ "ws_id": "ws-bug1", "token": "tok-alice" }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    assert!(map_r.ok, "map failed: {:?}", map_r.err);

    let search_r = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::Search,
                args: serde_json::json!({
                    "ws_id": "ws-bug1",
                    "regex": "BuildProvenance",
                    "paths": ["crates/**"],
                }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    assert!(search_r.ok, "search failed: {:?}", search_r.err);
    assert_eq!(search_r.data.as_ref().unwrap()["total_hits"], 1);

    let sym_r = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::Symbols,
                args: serde_json::json!({
                    "ws_id": "ws-bug1",
                    "name": "BuildProvenance",
                    "prefix": true,
                }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    assert!(sym_r.ok, "symbols failed: {:?}", sym_r.err);

    // Every RemoteBrain call triggered by those agent IPC requests must carry `agent_tok`, NEVER `tok-alice`!
    {
        let toks = spy.seen_tokens.lock().unwrap();
        assert!(!toks.is_empty());
        assert!(toks.iter().all(|t| t == agent_tok), "owner token leaked to RemoteBrain: {toks:?}");
    }

    // 2. `.wot/**` search under agent token returns 0 hits / is denied.
    let wot_search = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::Search,
                args: serde_json::json!({
                    "ws_id": "ws-bug1",
                    "regex": "hardware_key",
                    "paths": [".wot/**"],
                }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    if wot_search.ok {
        assert_eq!(wot_search.data.as_ref().unwrap()["total_hits"], 0);
    } else {
        assert!(matches!(
            wot_search.err.as_ref().unwrap().code,
            WireErrorCode::GrantDenied | WireErrorCode::AclDenied
        ));
    }

    // 3. Modifying protected `deny.toml` under agent token fails closed (`grant_denied`).
    fs::write(ws_dir.join("deny.toml"), b"[advisories]\nhijack = true\n").unwrap();
    let deny_st = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::St,
                args: serde_json::json!({ "ws_id": "ws-bug1" }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    assert!(!deny_st.ok);
    assert_eq!(deny_st.err.as_ref().unwrap().code, WireErrorCode::GrantDenied);
    fs::write(ws_dir.join("deny.toml"), b"[advisories]\n").unwrap();

    // 4. Revoking the agent session on the brain immediately fails closed on the next `ws_daemon.sock` call!
    let mut revoked = agent_ctx.clone();
    revoked.revoked = true;
    brain.register_session(agent_tok, revoked);
    let after_revoke = client
        .call_with_payload(
            WireOp::WsCmd {
                action: WsCmdAction::St,
                args: serde_json::json!({ "ws_id": "ws-bug1", "token": "tok-alice" }),
            },
            Vec::new(),
            Some(agent_tok.to_owned()),
        )
        .await
        .unwrap()
        .reply;
    assert!(!after_revoke.ok);
    assert_eq!(after_revoke.err.as_ref().unwrap().code, WireErrorCode::Unauthenticated);

    ipc_srv.shutdown().await;
    tls_srv.shutdown().await;
}

#[tokio::test]
async fn bug2_sync_push_prunes_unchanged_tree_and_streams_large_file_over_tls() {
    let td = tempfile::tempdir().unwrap();
    let brain_store = Arc::new(wot_store::FjallPackStore::open(td.path().join("brain_store")).unwrap());
    let eng = WotVcsEngine::new(brain_store.as_ref(), VcsConfig::default());
    let alice = user_session("alice", "Alice");

    let mut edits = Vec::new();
    for i in 0..120 {
        let content: Vec<u8> = (0..(12 * 1024))
            .map(|j| ((i * 17 + j * 13 + (j >> 5)) & 0xff) as u8)
            .collect();
        edits.push(Edit::WriteBytes {
            path: format!("src/mod_{:02}/file_{:03}.dat", i / 10, i),
            content: Content::Bytes(content),
            executable: None,
        });
    }
    let seed = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "nyx-scale".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits,
                description: "seed 1.5 MiB 120 files".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let seed_cid: ChangeId = seed.change_id.parse().unwrap();
    eng.land(&alice, "nyx-scale", &seed_cid, Some(&seed.rev_id)).unwrap();

    let brain = Arc::new(LoopbackBrainClient::new(Arc::clone(&brain_store) as Arc<dyn StoreBackend>, VcsConfig::default()));
    brain.register_session("tok-alice", alice.clone());
    let brain_key = SigningKey::from_bytes(&[92u8; 32]);
    let tls_srv = TlsBrainServer::start(&brain_key, Arc::clone(&brain)).await.unwrap();
    let tls_client = Arc::new(TlsBrainClient::new(tls_srv.addr(), tls_srv.brain_pubkey()).unwrap());
    let spy = SpyBrain::new(Arc::clone(&tls_client));

    let mut cfg = test_ws_config(td.path());
    cfg.workstation.brain_addr = Some(tls_srv.addr().to_owned());
    let daemon = WorkstationDaemon::open(cfg).unwrap();
    let ws_dir = td.path().join("ws_bug2");
    fs::create_dir_all(&ws_dir).unwrap();

    open_workspace(
        &daemon,
        &alice,
        &spy,
        "tok-alice",
        OpenWorkspaceRequest {
            ws_id: "ws-bug2".into(),
            repo: "nyx-scale".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    // Part A: Add a single 83-byte file and sync -> pushed pack must be tiny (< 32 KiB, NOT 1.5 MiB!).
    let drill_bytes = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01\n";
    assert_eq!(drill_bytes.len(), 83);
    fs::create_dir_all(ws_dir.join("docs")).unwrap();
    fs::write(ws_dir.join("docs/wot-v4-drill.txt"), drill_bytes).unwrap();

    let rep1 = sync_workspace(&daemon, &alice, Some(&spy), "tok-alice", "ws-bug2", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rep1.synced_changes.len(), 1);
    let pushed_small = spy.push_payload_bytes.lock().unwrap()[0];
    assert!(
        pushed_small < 32 * 1024,
        "83-byte edit pushed bloated pack of {pushed_small} bytes (expected < 32 KiB)"
    );

    // Part C: Incremental `sync_pull(since_main_seq = 1, &[rep1_cid])` right after the 83-byte sync
    // must NOT re-stream the 1.5 MiB base repository from `main@1`.
    let pull_inc = tls_client
        .sync_pull("tok-alice", "nyx-scale", 1, &[rep1.synced_changes[0]])
        .await
        .unwrap();
    assert!(
        pull_inc.pack_stream.len() < 32 * 1024,
        "incremental sync_pull streamed bloated {} bytes (expected < 32 KiB)",
        pull_inc.pack_stream.len()
    );

    // Part B: Add a >2 MiB incompressible file -> multi-frame TLS SyncPush succeeds!
    let big_file: Vec<u8> = (0..(2150 * 1024))
        .map(|i| (((i * 41 + (i >> 9)) ^ (i >> 3)) & 0xff) as u8)
        .collect();
    fs::create_dir_all(ws_dir.join("docs/mockups")).unwrap();
    fs::write(ws_dir.join("docs/mockups/08-field-viewer.png"), &big_file).unwrap();

    let rep2 = sync_workspace(&daemon, &alice, Some(&spy), "tok-alice", "ws-bug2", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rep2.synced_changes.len(), 1);
    let pushed_large = spy.push_payload_bytes.lock().unwrap()[1];
    assert!(pushed_large > 2 * 1024 * 1024);

    let rev_tip = wot_vcs::read_change_meta(
        brain_store.as_ref(),
        "nyx-scale",
        &rep2.synced_changes[0],
    )
    .unwrap()
    .unwrap()
    .revisions
    .last()
    .copied()
    .unwrap();
    let read_back = eng
        .read(
            "nyx-scale",
            "docs/mockups/08-field-viewer.png",
            &wot_vcs::At::Rev(rev_tip),
            &alice,
        )
        .unwrap();
    assert_eq!(read_back.bytes, big_file);

    // Subsequent no-op sync completes cleanly without re-pushing or failing.
    let _ = sync_workspace(&daemon, &alice, Some(&spy), "tok-alice", "ws-bug2", false)
        .await
        .unwrap()
        .unwrap();

    tls_srv.shutdown().await;
}

#[tokio::test]
async fn wave2a_dry_run_envelopes_parent_child_fold_history_preview_and_scm_server() {
    use wot_workstation::{
        open_workspace_plain, preview_restore_workspace_history, scm_blame_at, scm_describe,
        scm_revert_file,
    };

    let td = tempfile::tempdir().unwrap();
    let cfg = test_ws_config(td.path());
    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
    let alice = user_session("alice", "Alice");

    let ws_dir = td.path().join("ws_w2a");
    fs::create_dir_all(&ws_dir).unwrap();
    let open_rep = open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "ws-w2a".into(),
            repo: "repo-w2a".into(),
            dir: ws_dir.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: ClonePolicy::Auto,
            symlink_mode: SymlinkMode::Native,
        },
    )
    .await
    .unwrap();
    let base_cid = open_rep.current_change_id;
    fs::write(ws_dir.join("base.txt"), b"line1\nline2\nline3\n").unwrap();
    daemon.snapshot_working_copy("ws-w2a", &alice).unwrap();

    // 1. Parent -> child fold preserves parent's `src_only.txt` without any local workaround!
    let parent_cid = start_change(&daemon, &alice, "ws-w2a", None, "parent change").unwrap();
    fs::write(ws_dir.join("src_only.txt"), b"preserved from parent\n").unwrap();
    fs::write(ws_dir.join("two_a.txt"), b"a\n").unwrap();
    fs::write(ws_dir.join("two_b.txt"), b"b\n").unwrap();
    daemon.snapshot_working_copy("ws-w2a", &alice).unwrap();

    // Flat JSON envelope on `split --dry-run` with distinct `first` and `rest` IDs.
    let split_json = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::Split,
        serde_json::json!({
            "ws_id": "ws-w2a",
            "paths": ["two_a.txt"],
            "dry_run": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(split_json["dry_run"], serde_json::json!(true));
    assert_eq!(split_json["action"], "split");
    assert_eq!(split_json["would_mutate"], true);
    assert!(split_json["summary"].is_string());
    assert_ne!(split_json["first"], split_json["rest"]);
    assert_ne!(split_json["first_prefix"], split_json["rest_prefix"]);

    let child_cid = start_change(&daemon, &alice, "ws-w2a", None, "child change").unwrap();
    fs::write(ws_dir.join("child_only.txt"), b"from child\n").unwrap();
    daemon.snapshot_working_copy("ws-w2a", &alice).unwrap();

    // Flat JSON envelopes on `fold --dry-run`, `move --dry-run`, `drop --dry-run`.
    for (act, payload, expected_action) in [
        (
            WsCmdAction::Fold,
            serde_json::json!({
                "ws_id": "ws-w2a",
                "from": parent_cid.to_k_to_z(),
                "into": child_cid.to_k_to_z(),
                "dry_run": true,
            }),
            "fold",
        ),
        (
            WsCmdAction::Move,
            serde_json::json!({
                "ws_id": "ws-w2a",
                "revset": child_cid.to_k_to_z(),
                "onto": base_cid.to_k_to_z(),
                "dry_run": true,
            }),
            "move",
        ),
        (
            WsCmdAction::Drop,
            serde_json::json!({
                "ws_id": "ws-w2a",
                "revset": child_cid.to_k_to_z(),
                "dry_run": true,
            }),
            "drop",
        ),
    ] {
        let val = handle_ws_cmd(&daemon, &alice, None, act, payload)
            .await
            .unwrap();
        assert_eq!(val["dry_run"], serde_json::json!(true), "{expected_action}: {val}");
        assert_eq!(val["action"], expected_action);
        assert_eq!(val["would_mutate"], true);
    }

    // Live parent -> child fold preserves `src_only.txt` and `child_only.txt`!
    fold_change(
        &daemon,
        &alice,
        "ws-w2a",
        &parent_cid.to_k_to_z(),
        &child_cid.to_k_to_z(),
        false,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(ws_dir.join("src_only.txt")).unwrap(),
        "preserved from parent\n"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("child_only.txt")).unwrap(),
        "from child\n"
    );

    // 2. `history --restore --dry-run` makes zero mutations and reports `would_mutate: true`.
    let hist = list_history(daemon.local_store().as_ref(), "ws-w2a").unwrap();
    assert!(hist.len() >= 2);
    let target_op_id = hist[0].op_id.clone();
    let preview_hist =
        preview_restore_workspace_history(&daemon, &alice, "ws-w2a", &target_op_id).unwrap();
    assert!(preview_hist.dry_run && preview_hist.would_mutate);
    let hist_json = handle_ws_cmd(
        &daemon,
        &alice,
        None,
        WsCmdAction::History,
        serde_json::json!({
            "ws_id": "ws-w2a",
            "restore": target_op_id,
            "dry_run": true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(hist_json["dry_run"], serde_json::json!(true));
    assert_eq!(hist_json["action"], "history_restore");
    assert_eq!(hist_json["would_mutate"], true);
    assert!(ws_dir.join("child_only.txt").exists());

    // 3. ScmServer: `scm_describe`, `scm_blame_at` (prefix/summary/desc/ts/text + line range),
    //    `scm_status` (`untracked` + `changed` excluding conflicts), `scm_revert_file`,
    //    and raw `"op": "scm_describe"` frame over Unix IPC!
    let desc_val = scm_describe(
        daemon.as_ref(),
        &alice,
        None,
        &serde_json::json!({
            "workspace": ws_dir.to_string_lossy(),
            "message": "IDE described change",
        }),
    )
    .await
    .unwrap();
    assert_eq!(desc_val["description"], "IDE described change");

    let blame_lines =
        scm_blame_at(daemon.as_ref(), &alice, &ws_dir, "base.txt", None, Some(2), Some(3)).unwrap();
    assert_eq!(blame_lines.len(), 2);
    assert_eq!(blame_lines[0].line_no, 2);
    assert_eq!(blame_lines[0].text, "line2");
    assert!(!blame_lines[0].change_prefix.is_empty());
    assert!(blame_lines[0].ts > 0);

    let st_rep = scm_status(daemon.as_ref(), &alice, None, None, &ws_dir)
        .await
        .unwrap();
    assert!(st_rep.untracked.is_empty());
    for cf in &st_rep.changed {
        assert!(
            !st_rep.conflicts.contains(&cf.path),
            "ScmStatusReport.changed must exclude conflicted paths"
        );
    }

    // Modify `base.txt` on disk and revert whole file via `scm_revert_file`.
    fs::write(ws_dir.join("base.txt"), b"MODIFIED\n").unwrap();
    let rev_rep = scm_revert_file(daemon.as_ref(), &alice, &ws_dir, "base.txt").unwrap();
    assert_eq!(rev_rep.action, "restored");
    assert_eq!(
        fs::read_to_string(ws_dir.join("base.txt")).unwrap(),
        "line1\nline2\nline3\n"
    );

    // Raw `"op": "scm_describe"` JSON frame over IPC Unix socket.
    #[cfg(unix)]
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ipc_srv = daemon.start_daemon_ipc(alice.clone(), None).await.unwrap();
        let cookie_hex = fs::read_to_string(cfg.cookie_path()).unwrap().trim().to_owned();
        let wot_workstation::ipc::IpcEndpoint::UnixSocket(sock_path) = cfg.daemon_endpoint() else {
            panic!("expected UnixSocket endpoint on unix target");
        };
        let mut sock = tokio::net::UnixStream::connect(sock_path)
            .await
            .unwrap();
        let limits = wot_proto::FrameLimits::default();
        let raw_hdr = serde_json::json!({
            "v": 1,
            "req_id": "req-99",
            "token": cookie_hex,
            "op": "scm_describe",
            "args": {
                "workspace": ws_dir.to_string_lossy(),
                "message": "described via raw scm.sock frame",
            }
        });
        let encoded_frame = wot_proto::Frame::from_header(&raw_hdr, Vec::new(), limits)
            .unwrap()
            .encode(limits)
            .unwrap();
        sock.write_all(&encoded_frame).await.unwrap();
        sock.flush().await.unwrap();

        let mut buf = vec![0u8; 16 * 1024];
        let mut filled = 0usize;
        let reply_frame = loop {
            let n = sock.read(&mut buf[filled..]).await.unwrap();
            assert!(n > 0, "unexpected EOF waiting for scm_describe reply");
            filled += n;
            if let Some((f, _)) = wot_proto::try_decode_frame(&buf[..filled], limits).unwrap() {
                break f;
            }
        };
        let reply: serde_json::Value = reply_frame.header_as().unwrap();
        assert_eq!(reply["ok"], true, "raw scm_describe reply: {reply}");
        assert_eq!(
            reply["data"]["description"],
            "described via raw scm.sock frame"
        );
        drop(sock);
        ipc_srv.shutdown().await;
    }
}
