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
    LoopbackBrainClient, OpenWorkspaceMode, OpenWorkspaceRequest, TlsBrainClient, TlsBrainServer,
    approve_change, comment_change, describe_change, drop_change, fold_change, handoff_change,
    move_change, open_workspace, preview_redo_workspace, preview_undo_workspace, recover_list,
    recover_revision, redo_workspace, resolve_conflict, split_change, start_change,
    status_report, submit_change, switch_change, sync_workspace, undo_workspace,
};
use wot_workstation::{RemoteBrain, WorkstationConfig};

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
    assert!(!mv_rep.would_mutate);

    let (_, fold_rep) = fold_change(
        &daemon,
        &alice,
        "ws-dry",
        &c2.to_k_to_z(),
        &c1.to_k_to_z(),
        true,
    )
    .unwrap();
    assert!(!fold_rep.would_mutate);

    let (_, drop_rep) = drop_change(&daemon, &alice, "ws-dry", &c2.to_k_to_z(), true).unwrap();
    assert!(drop_rep.refs_to_update.len() == 1);

    let sync_preview = sync_workspace(&daemon, &alice, Some(brain.as_ref()), "tok", "ws-dry", true)
        .await
        .unwrap()
        .unwrap_err();
    assert!(!sync_preview.would_mutate);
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
    assert!(!dry_u.would_mutate);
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
    assert!(!dry_r.would_mutate);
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
    assert!(rec_dry.dry_run && !rec_dry.would_mutate);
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
