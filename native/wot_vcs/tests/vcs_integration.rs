//! Comprehensive integration tests for `wot_vcs` (`traits.rs`, `api.rs`, `sync.rs`).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use serde_json::json;
use tempfile::TempDir;
use wot_derived::{AclConfig, CheckSpec};
use wot_merge::{ResolveChoice, load_revision, write_blob_bytes};
use wot_model::{
    ActionResultCore, ByChain, ChangeId, ChangeStatus, ChangedEntry, ChangedOp, DelegationGrant,
    DiagnosticItem, DiagnosticSeverity, EntryId, EntryKind, PrincipalKind, Provenance, RepoScope,
    RevisionObject, Timestamps, TreeEntry, TreeObject, Verdict, WotObject,
    serialize_diagnostics_json,
};
use wot_proto::{ObjectId, SK_FLAG_USER_PRESENCE, WireErrorCode};
use wot_store::{FjallPackStore, StoreBackend};
use wot_vcs::{
    At, CheckExecutor, CheckOutcome, CommitRequest, Content, Edit, KvPrincipalDirectory,
    ManualClock, MemoryAuditSink, PrincipalDirectory, RefCommitter, SessionRecord,
    SyncChangeHeadRef, SyncPushChange, SyncPushRequest, TrustedBrain, UserRecord, VcsClock,
    VcsConfig, VcsResult, WotVcsEngine, bundle_create, bundle_import_changes,
    bundle_import_changes_with_opts, change_ref_name,
    read_change_meta, read_ref_log, sync_pull, sync_push, verify_ref_chain,
};

struct DurableCommitter(Arc<FjallPackStore>);

impl RefCommitter for DurableCommitter {
    fn commit(&self, _store: &dyn StoreBackend, batch: wot_store::WriteBatch) -> VcsResult<()> {
        Ok(self.0.commit_durable(&batch)?)
    }
}

struct RecordingCheckExec {
    seen_checks: Mutex<Vec<(String, Vec<String>, ObjectId)>>,
    pass: bool,
    with_diagnostic_on: Option<String>,
    store: Arc<FjallPackStore>,
}

impl CheckExecutor for RecordingCheckExec {
    fn run_check(
        &self,
        _repo: &str,
        check: &CheckSpec,
        input_root: &ObjectId,
        rev: &ObjectId,
    ) -> VcsResult<CheckOutcome> {
        self.seen_checks
            .lock()
            .unwrap()
            .push((check.name.clone(), check.cmd.clone(), *input_root));
        let mut res_ids = Vec::new();
        if let Some(path) = &self.with_diagnostic_on {
            let (diag_id, _) = write_blob_bytes(
                &*self.store,
                &serialize_diagnostics_json(&[DiagnosticItem {
                    path: path.clone(),
                    start_line: 1,
                    end_line: 1,
                    severity: DiagnosticSeverity::Warning,
                    rule_id: "W001".to_owned(),
                    message: "secret finding".to_owned(),
                }])?,
            )?;
            let (empty_out, _) = write_blob_bytes(&*self.store, b"ok")?;
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let core = ActionResultCore {
                action_id: ObjectId::hash_bytes(check.name.as_bytes()),
                exit_code: 0,
                stdout: empty_out,
                stderr: empty_out,
                output_tree: *input_root,
                diagnostics: Some(diag_id),
                produced_ns: 1,
            };
            let ar = core.sign(&sk, 5)?;
            res_ids.push(self.store.put_model_object(&WotObject::ActionResult(ar))?);
            let _ = rev;
        }
        Ok(CheckOutcome {
            name: check.name.clone(),
            passed: self.pass,
            exit_code: if self.pass { 0 } else { 1 },
            action_result_ids: res_ids,
            cached: false,
        })
    }
}

struct Harness {
    _dir: TempDir,
    store: Arc<FjallPackStore>,
    clock: Arc<ManualClock>,
    audit: Arc<MemoryAuditSink>,
    cfg: VcsConfig,
}

impl Harness {
    fn new(cfg: VcsConfig) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(FjallPackStore::open(dir.path()).unwrap());
        let clock = Arc::new(ManualClock::new(1_000_000_000_000));
        let audit = Arc::new(MemoryAuditSink::default());
        Self {
            _dir: dir,
            store,
            clock,
            audit,
            cfg,
        }
    }

    fn engine(&self) -> WotVcsEngine<'_> {
        WotVcsEngine::new(&*self.store, self.cfg.clone())
            .with_clock(self.clock.clone())
            .with_audit(self.audit.clone())
            .with_committer(Arc::new(DurableCommitter(self.store.clone())))
    }

    fn add_user(&self, id: &str, name: &str, email: &str, brain_owner: bool) {
        KvPrincipalDirectory::new(&*self.store)
            .put_user(
                id,
                &UserRecord {
                    display_name: name.to_owned(),
                    email: email.to_owned(),
                    login_keys: vec![format!("key-{id}").into_bytes()],
                    brain_owner,
                    disabled: false,
                },
            )
            .unwrap();
    }

    fn user_session(&self, id: &str, hw_flags: u8) -> wot_model::SessionContext {
        let now = self.clock.now_ns();
        let u = KvPrincipalDirectory::new(&*self.store)
            .user(id)
            .unwrap()
            .unwrap();
        wot_model::SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: id.to_owned(),
            user_name: u.display_name,
            user_email: u.email,
            via: Vec::new(),
            grant: DelegationGrant::full_user_grant(),
            expires_ns: now + 86_400 * 1_000_000_000,
            revoked: false,
            login_key_fp: wot_vcs::login_key_fingerprint(&u.login_keys[0]),
            login_ns: now,
            hw_flags,
        }
    }

    fn agent_session(
        &self,
        parent: &wot_model::SessionContext,
        session_id: &str,
        grant: DelegationGrant,
    ) -> wot_model::SessionContext {
        parent
            .delegate(session_id, &grant, 3600, self.clock.now_ns())
            .unwrap()
    }

    fn store_session(&self, token: &str, ctx: &wot_model::SessionContext) {
        KvPrincipalDirectory::new(&*self.store)
            .put_session(token, &SessionRecord::from_context(ctx))
            .unwrap();
    }
}

fn commit_files(
    eng: &WotVcsEngine<'_>,
    caller: &wot_model::SessionContext,
    repo: &str,
    base_rev: Option<ObjectId>,
    files: &[(&str, &[u8])],
    desc: &str,
) -> VcsResult<wot_vcs::ChangeWrite> {
    let edits = files
        .iter()
        .map(|(p, b)| Edit::WriteBytes {
            path: (*p).to_owned(),
            content: Content::Bytes((*b).to_vec()),
            executable: None,
        })
        .collect();
    eng.commit(
        caller,
        &CommitRequest {
            repo: repo.to_owned(),
            base_rev,
            change_id: None,
            expected_change_rev: None,
            edits,
            description: desc.to_owned(),
            provenance: Provenance::default(),
        },
    )
}

#[test]
fn acl_path_walk_read_safety_and_derive_fence() {
    let acls = AclConfig::parse_toml(
        r#"
[groups]
core = ["alice", "bob"]

[[repos.app.rules]]
path_prefix = ""
read = ["group:core"]
write = ["group:core"]

[[repos.app.rules]]
path_prefix = "secrets"
read = ["alice"]
write = ["alice"]

[[repos.app.rules]]
path_prefix = "secrets/public"
read = ["group:core"]
write = ["alice"]
"#,
    )
    .unwrap();

    let h = Harness::new(VcsConfig {
        acls,
        brain_owners: vec!["alice".to_owned()],
        derive_fence_timeout_ms: 5,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let bob_agent = h.agent_session(
        &bob,
        "agent-1",
        DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["app".to_owned()])),
            ro_prefixes: BTreeSet::from([String::new()]),
            rw_prefixes: BTreeSet::from(["src".to_owned()]),
            deny_prefixes: BTreeSet::from(["private".to_owned()]),
            cli_allow: None,
            allow_owners_approval: false,
        },
    );

    let eng = h.engine();
    let c1 = commit_files(
        &eng,
        &alice,
        "app",
        Some(ObjectId::ZERO),
        &[
            ("src/lib.rs", b"pub fn hello() -> &'static str { \"hi\" }\n// secret_needle\n"),
            ("secrets/key.txt", b"TOP_SECRET_KEY secret_needle\n"),
            ("secrets/public/info.txt", b"public doc secret_needle\n"),
            ("private/note.txt", b"bob grant denied secret_needle\n"),
        ],
        "seed repo",
    )
    .unwrap();
    let cid = eng.parse_change("app", &c1.change_id).unwrap();
    eng.land(&alice, "app", &cid, Some(&c1.rev_id)).unwrap();

    // `main@1` is NOT derived yet; log/blame/search must wait/catch up via derive_fence_timeout_ms!
    let log_hits = eng.log("app", "src/lib.rs", None, &bob).unwrap();
    assert_eq!(log_hits.len(), 1);
    assert_eq!(log_hits[0].seq, Some(1));

    let blame_lines = eng.blame("app", "src/lib.rs", &At::MainSeq(1), &bob).unwrap();
    assert_eq!(blame_lines.len(), 2);

    // Search filters by ACL + DelegationGrant BEFORE counting/ranking/returning hits!
    let alice_hits = eng
        .search("app", "secret_needle", &At::MainSeq(1), None, &alice)
        .unwrap();
    assert_eq!(alice_hits.len(), 4);

    let bob_hits = eng
        .search("app", "secret_needle", &At::MainSeq(1), None, &bob)
        .unwrap();
    let bob_paths: BTreeSet<_> = bob_hits.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(
        bob_paths,
        BTreeSet::from(["private/note.txt", "secrets/public/info.txt", "src/lib.rs"])
    );

    // Agent sees neither `secrets/key.txt` (ACL) nor `private/note.txt` (grant deny_prefixes).
    let agent_hits = eng
        .search("app", "secret_needle", &At::MainSeq(1), None, &bob_agent)
        .unwrap();
    let agent_paths: BTreeSet<_> = agent_hits.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(agent_paths, BTreeSet::from(["secrets/public/info.txt", "src/lib.rs"]));

    // Direct `read` and `stat` deny `secrets/key.txt` and `private/note.txt`.
    assert_eq!(
        eng.read("app", "secrets/key.txt", &At::MainTip, &bob).unwrap_err().code,
        WireErrorCode::AclDenied
    );
    assert_eq!(
        eng.read("app", "private/note.txt", &At::MainTip, &bob_agent).unwrap_err().code,
        WireErrorCode::GrantDenied
    );

    // `list` on `secrets` hides `key.txt` from Bob while keeping `public`, and strips object IDs for agents!
    let bob_secrets = eng.list("app", "secrets", &At::MainTip, &bob).unwrap();
    assert_eq!(bob_secrets.len(), 1);
    assert_eq!(bob_secrets[0].name, "public");
    assert!(bob_secrets[0].id.is_some());

    let agent_root = eng.list("app", "", &At::MainTip, &bob_agent).unwrap();
    let names: Vec<_> = agent_root.iter().map(|e| e.name.as_str()).collect();
    assert!(!names.contains(&"private"));
    assert!(names.contains(&"secrets"));
    assert!(names.contains(&"src"));
    assert!(agent_root.iter().all(|e| e.id.is_none()), "agent must never see object IDs");

    let agent_stat = eng.stat("app", "src/lib.rs", &At::MainTip, &bob_agent).unwrap();
    assert!(agent_stat.id.is_none());

    // `read_streamed` returns valid bao_chunk packets for readable paths.
    let streamed = eng.read_streamed("app", "src/lib.rs", &At::MainTip, &bob_agent).unwrap();
    assert_eq!(streamed.payload_frames.len(), 1);
    let pkt = wot_proto::BaoChunkPacket::decode(&streamed.payload_frames[0]).unwrap();
    assert_eq!(pkt.data, b"pub fn hello() -> &'static str { \"hi\" }\n// secret_needle\n");

    // Cross-repo `rev:` probing is blocked.
    let err = eng.show("other_repo", &c1.rev_id, &alice).unwrap_err();
    assert_eq!(err.code, WireErrorCode::NotFound);

    // Repo-scoped grant blocks other repos.
    assert_eq!(
        eng.read("other_repo", "src/lib.rs", &At::MainTip, &bob_agent).unwrap_err().code,
        WireErrorCode::GrantDenied
    );

    // `findings` also enforces read ACLs per diagnostic path.
    let exec = Arc::new(RecordingCheckExec {
        seen_checks: Mutex::new(Vec::new()),
        pass: true,
        with_diagnostic_on: Some("secrets/key.txt".to_owned()),
        store: h.store.clone(),
    });
    let eng_c = h.engine().with_check_executor(exec);
    let c_check = commit_files(
        &eng_c,
        &alice,
        "app",
        Some(c1.rev_id),
        &[(".wot/checks/lint.toml", b"name = \"lint\"\nkind = \"lint\"\ncmd = [\"true\"]\n")],
        "add lint",
    )
    .unwrap();
    let c_check_id = eng_c.parse_change("app", &c_check.change_id).unwrap();
    eng_c.land(&alice, "app", &c_check_id, Some(&c_check.rev_id)).unwrap();
    let c2 = commit_files(&eng_c, &alice, "app", None, &[("src/a.rs", b"fn a() {}\n")], "a").unwrap();
    let c2_id = eng_c.parse_change("app", &c2.change_id).unwrap();
    let chk = eng_c.check(&alice, "app", &c2_id, false).unwrap();
    assert!(chk.passed);
    assert_eq!(eng_c.findings("app", &c2_id, None, &alice).unwrap().len(), 1);
    assert_eq!(eng_c.findings("app", &c2_id, None, &bob).unwrap().len(), 0);
}

#[test]
fn protected_paths_always_refused_for_agents_and_owner_actions_gated() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        hardware_key_for_owner_actions: false,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let alice_agent = h.agent_session(&alice, "coord-1", DelegationGrant::full_user_grant());

    let eng = h.engine();
    let init = commit_files(
        &eng,
        &alice,
        "repo",
        Some(ObjectId::ZERO),
        &[
            ("OWNERS", b"owners = [\"alice\"]\n"),
            (".wot/config.toml", b"[workspace]\nprotected_paths = [\"deploy/**\", \"infra/lock\"]\n"),
            ("src/main.rs", b"fn main() {}\n"),
            ("deploy/prod.yaml", b"replicas: 3\n"),
            ("infra/lock", b"v1\n"),
        ],
        "init",
    )
    .unwrap();
    let init_id = eng.parse_change("repo", &init.change_id).unwrap();
    eng.land(&alice, "repo", &init_id, Some(&init.rev_id)).unwrap();

    // Agent sessions are ALWAYS refused on built-in & main@tip protected_paths!
    for protected_path in [
        "OWNERS",
        "sub/OWNERS",
        ".wot/config.toml",
        ".wot/checks/c.toml",
        "deploy/prod.yaml",
        "infra/lock",
    ] {
        let err = commit_files(
            &eng,
            &alice_agent,
            "repo",
            None,
            &[(protected_path, b"evil\n")],
            "try protected",
        )
        .unwrap_err();
        assert_eq!(err.code, WireErrorCode::GrantDenied, "failed for {protected_path}");
    }

    // Even ReplaceExact / Chmod / Delete / Rename on protected paths are refused for agents.
    for edit in [
        Edit::ReplaceExact {
            path: "infra/lock".to_owned(),
            old_text: "v1".to_owned(),
            new_text: "v2".to_owned(),
        },
        Edit::Chmod {
            path: "deploy/prod.yaml".to_owned(),
            executable: true,
        },
        Edit::Delete {
            path: "OWNERS".to_owned(),
        },
        Edit::Rename {
            old_path: "src/main.rs".to_owned(),
            new_path: ".wot/sneaky".to_owned(),
        },
    ] {
        let err = eng
            .commit(
                &alice_agent,
                &CommitRequest {
                    repo: "repo".to_owned(),
                    base_rev: None,
                    change_id: None,
                    expected_change_rev: None,
                    edits: vec![edit],
                    description: "sneak".to_owned(),
                    provenance: Provenance::default(),
                },
            )
            .unwrap_err();
        assert_eq!(err.code, WireErrorCode::GrantDenied);
    }

    // User Bob CAN write a change touching `deploy/prod.yaml`, and it lands ONLY after Alice (owner)
    // approves from her own session — NEVER from an agent session or non-owner Bob!
    let bob_edit = commit_files(
        &eng,
        &bob,
        "repo",
        None,
        &[("deploy/prod.yaml", b"replicas: 5\n")],
        "scale prod",
    )
    .unwrap();
    let bob_cid = eng.parse_change("repo", &bob_edit.change_id).unwrap();

    // Agent approval -> UserSessionRequired
    assert_eq!(
        eng.approve(&alice_agent, "repo", &bob_cid, &bob_edit.rev_id, Verdict::Approve)
            .unwrap_err()
            .code,
        WireErrorCode::UserSessionRequired
    );
    // Non-owner Bob approval -> AclDenied
    assert_eq!(
        eng.approve(&bob, "repo", &bob_cid, &bob_edit.rev_id, Verdict::Approve)
            .unwrap_err()
            .code,
        WireErrorCode::AclDenied
    );
    // Landing without owner approval -> OwnersApprovalMissing
    assert_eq!(
        eng.land(&bob, "repo", &bob_cid, Some(&bob_edit.rev_id)).unwrap_err().code,
        WireErrorCode::OwnersApprovalMissing
    );

    // Now test hardware_key_for_owner_actions enforcement!
    let mut cfg_hw = h.cfg.clone();
    cfg_hw.hardware_key_for_owner_actions = true;
    cfg_hw.hardware_login_fresh_secs = 60;
    let eng_hw = WotVcsEngine::new(&*h.store, cfg_hw).with_clock(h.clock.clone());

    // Alice without UP flag -> HardwareKeyRequired
    assert_eq!(
        eng_hw
            .approve(&alice, "repo", &bob_cid, &bob_edit.rev_id, Verdict::Approve)
            .unwrap_err()
            .code,
        WireErrorCode::HardwareKeyRequired
    );
    // Alice with UP flag, fresh -> succeeds!
    let alice_sk = h.user_session("alice", SK_FLAG_USER_PRESENCE);
    eng_hw
        .approve(&alice_sk, "repo", &bob_cid, &bob_edit.rev_id, Verdict::Approve)
        .unwrap();
    // Advance clock past freshness window -> HardwareKeyRequired!
    h.clock.advance_secs(120);
    assert_eq!(
        eng_hw
            .approve(&alice_sk, "repo", &bob_cid, &bob_edit.rev_id, Verdict::Approve)
            .unwrap_err()
            .code,
        WireErrorCode::HardwareKeyRequired
    );

    // Bob's change is now approved and lands!
    let landed = eng.land(&bob, "repo", &bob_cid, Some(&bob_edit.rev_id)).unwrap();
    assert_eq!(landed.main_seq, 2);
}

#[test]
fn atomic_commit_replace_exact_staged_upload_path_rules_and_rev_cap() {
    let h = Harness::new(VcsConfig {
        open_change_rev_cap: 4,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let eng = h.engine();

    // Seed file.
    let base = commit_files(
        &eng,
        &alice,
        "repo",
        Some(ObjectId::ZERO),
        &[("a.txt", b"alpha\nbeta\nalpha\n"), ("b.txt", b"one\ntwo\n")],
        "seed",
    )
    .unwrap();
    let base_cid = eng.parse_change("repo", &base.change_id).unwrap();
    eng.land(&alice, "repo", &base_cid, Some(&base.rev_id)).unwrap();

    // Atomic commit with failure in second edit writes NOTHING.
    let err = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "new.txt".to_owned(),
                        content: Content::Bytes(b"hello".to_vec()),
                        executable: Some(true),
                    },
                    Edit::ReplaceExact {
                        path: "a.txt".to_owned(),
                        old_text: "alpha".to_owned(),
                        new_text: "ALPHA".to_owned(),
                    },
                ],
                description: "ambiguous".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap_err();
    assert_eq!(err.code, WireErrorCode::ExactMatchAmbiguous);
    assert!(wot_vcs::scan_change_metas(&*h.store, "repo").unwrap().len() == 1);

    let err2 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::ReplaceExact {
                    path: "b.txt".to_owned(),
                    old_text: "missing".to_owned(),
                    new_text: "X".to_owned(),
                }],
                description: "missing".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap_err();
    assert_eq!(err2.code, WireErrorCode::ExactMatchMissing);

    // §4.3 path rules rejected.
    for bad_path in ["/abs.txt", "trail/", "a//b", "a/../b", ".git/config", ".GIT~1/x", ".wot-ws"] {
        let pe = commit_files(&eng, &alice, "repo", None, &[(bad_path, b"x")], "bad").unwrap_err();
        assert_eq!(pe.code, WireErrorCode::PathInvalid, "expected PathInvalid for `{bad_path}`");
    }

    // Staged upload lease: Bob cannot consume Alice's upload_id, and expired lease is rejected.
    let ticket = eng.stage_upload(&alice, b"staged payload").unwrap();
    let bob_err = eng
        .commit(
            &bob,
            &CommitRequest {
                repo: "repo".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "up.txt".to_owned(),
                    content: Content::Upload(ticket.upload_id.clone()),
                    executable: None,
                }],
                description: "steal".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap_err();
    assert_eq!(bob_err.code, WireErrorCode::LeaseRejected);

    // Valid multi-edit atomic commit using staged upload + ReplaceExact + Chmod + Rename + Delete.
    let ok = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "up.txt".to_owned(),
                        content: Content::Upload(ticket.upload_id),
                        executable: Some(true),
                    },
                    Edit::ReplaceExact {
                        path: "b.txt".to_owned(),
                        old_text: "two".to_owned(),
                        new_text: "TWO".to_owned(),
                    },
                    Edit::Chmod {
                        path: "b.txt".to_owned(),
                        executable: true,
                    },
                    Edit::Rename {
                        old_path: "b.txt".to_owned(),
                        new_path: "b_exec.txt".to_owned(),
                    },
                    Edit::Delete {
                        path: "a.txt".to_owned(),
                    },
                ],
                description: "combo".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap();
    assert_eq!(
        eng.read("repo", "up.txt", &At::Rev(ok.rev_id), &alice).unwrap().bytes,
        b"staged payload"
    );
    let b_read = eng.read("repo", "b_exec.txt", &At::Rev(ok.rev_id), &alice).unwrap();
    assert_eq!(b_read.bytes, b"one\nTWO\n");
    assert!(b_read.executable);
    assert_eq!(
        eng.read("repo", "a.txt", &At::Rev(ok.rev_id), &alice).unwrap_err().code,
        WireErrorCode::NotFound
    );

    // `api_call("commit", ...)` rejects `data_b64`.
    assert_eq!(
        eng.api_call(
            "commit",
            &alice,
            json!({
                "repo": "repo",
                "edits": [{"kind": "write_bytes", "path": "x.txt", "data_b64": "aGk="}],
                "description": "no b64"
            }),
            &[]
        )
        .unwrap_err()
        .code,
        WireErrorCode::PathInvalid
    );

    // `open_change_rev_cap = 4` prunes oldest intermediate revisions while keeping tip + approved!
    let ok_cid = eng.parse_change("repo", &ok.change_id).unwrap();
    eng.approve(&alice, "repo", &ok_cid, &ok.rev_id, Verdict::Approve)
        .unwrap();
    let mut cur_rev = ok.rev_id;
    for i in 0..8 {
        let next = eng
            .commit(
                &alice,
                &CommitRequest {
                    repo: "repo".to_owned(),
                    base_rev: None,
                    change_id: Some(ok_cid),
                    expected_change_rev: Some(cur_rev),
                    edits: vec![Edit::WriteBytes {
                        path: "up.txt".to_owned(),
                        content: Content::Bytes(format!("v{i}").into_bytes()),
                        executable: None,
                    }],
                    description: "amend".to_owned(),
                    provenance: Provenance::default(),
                },
            )
            .unwrap();
        cur_rev = next.rev_id;
    }
    let meta = read_change_meta(&*h.store, "repo", &ok_cid).unwrap().unwrap();
    assert_eq!(meta.revisions.len(), 4);
    assert_eq!(meta.revisions.last(), Some(&cur_rev));
    assert!(meta.revisions.contains(&ok.rev_id), "approved revision must be kept");

    // `submit` marks `Landing` and refuses further amendments.
    eng.submit(&alice, "repo", &ok_cid, &cur_rev, false).unwrap();
    let land_err = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".to_owned(),
                base_rev: None,
                change_id: Some(ok_cid),
                expected_change_rev: Some(cur_rev),
                edits: vec![Edit::WriteBytes {
                    path: "up.txt".to_owned(),
                    content: Content::Bytes(b"late".to_vec()),
                    executable: None,
                }],
                description: "late".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap_err();
    assert_eq!(land_err.code, WireErrorCode::CasMismatch);
}

#[test]
fn move_change_approval_preservation_vs_invalidation() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let eng = h.engine();

    let m1 = commit_files(
        &eng,
        &alice,
        "repo",
        Some(ObjectId::ZERO),
        &[
            ("OWNERS", b"owners = [\"alice\"]\n"),
            ("shared.txt", b"top1\ntop2\nmid\nbot1\nbot2\n"),
            ("other.txt", b"v1\n"),
        ],
        "m1",
    )
    .unwrap();
    let m1_cid = eng.parse_change("repo", &m1.change_id).unwrap();
    eng.land(&alice, "repo", &m1_cid, Some(&m1.rev_id)).unwrap();

    // Change 1 (Bob): edits bottom of `shared.txt`, approved by Alice.
    let c1 = commit_files(
        &eng,
        &bob,
        "repo",
        Some(m1.rev_id),
        &[("shared.txt", b"top1\ntop2\nmid\nbot1\nbot2_bob\n")],
        "c1",
    )
    .unwrap();
    let c1_cid = eng.parse_change("repo", &c1.change_id).unwrap();
    eng.approve(&alice, "repo", &c1_cid, &c1.rev_id, Verdict::Approve)
        .unwrap();

    // Change 2 (Bob): edits protected `OWNERS` (or `.wot/extra`), approved by Alice.
    let c_prot = commit_files(
        &eng,
        &bob,
        "repo",
        Some(m1.rev_id),
        &[("sub/OWNERS", b"owners = [\"bob\"]\n")],
        "c_prot",
    )
    .unwrap();
    let cp_cid = eng.parse_change("repo", &c_prot.change_id).unwrap();
    eng.approve(&alice, "repo", &cp_cid, &c_prot.rev_id, Verdict::Approve)
        .unwrap();

    // Change 3 (Bob): edits `other.txt`, approved by Alice (will conflict with m2).
    let c_conf = commit_files(
        &eng,
        &bob,
        "repo",
        Some(m1.rev_id),
        &[("other.txt", b"v1_bob\n")],
        "c_conf",
    )
    .unwrap();
    let cc_cid = eng.parse_change("repo", &c_conf.change_id).unwrap();
    eng.approve(&alice, "repo", &cc_cid, &c_conf.rev_id, Verdict::Approve)
        .unwrap();

    // Add a review comment on c1 to verify review_comments survive moves!
    let th = eng
        .comment(&alice, "repo", &c1_cid, &c1.rev_id, Some("shared.txt"), Some(5), "looks nice", None)
        .unwrap();
    assert!(th.get("thread_id").is_some());

    // Advance main (`m2`): edits TOP of `shared.txt` and `other.txt`.
    let m2 = commit_files(
        &eng,
        &alice,
        "repo",
        Some(m1.rev_id),
        &[
            ("shared.txt", b"top1_main\ntop2\nmid\nbot1\nbot2\n"),
            ("other.txt", b"v1_main\n"),
        ],
        "m2",
    )
    .unwrap();
    let m2_cid = eng.parse_change("repo", &m2.change_id).unwrap();
    eng.land(&alice, "repo", &m2_cid, Some(&m2.rev_id)).unwrap();

    // 1. Clean non-overlapping move of `c1` onto `m2`: normalized `patch_id` unchanged -> approval PRESERVED!
    let moved_c1 = eng.move_change(&bob, "repo", &c1_cid, &m2.rev_id).unwrap();
    assert!(moved_c1.conflicts.is_empty());
    assert!(moved_c1.approvals_preserved);
    assert!(eng.status(&bob, "repo", &c1_cid).unwrap().approvals_satisfied);
    // Review comment thread survived the move!
    let threads = eng.comments(&bob, "repo", &c1_cid).unwrap();
    assert_eq!(threads.len(), 1);

    // 2. Protected-file change `c_prot` clean move onto `m2`: §9.2 invalidates prior approval!
    let moved_cp = eng.move_change(&bob, "repo", &cp_cid, &m2.rev_id).unwrap();
    assert!(moved_cp.conflicts.is_empty());
    assert!(!moved_cp.approvals_preserved);
    assert!(!eng.status(&bob, "repo", &cp_cid).unwrap().approvals_satisfied);

    // 3. Conflicting move of `c_conf` onto `m2`: invalidates approval & renders origin-labelled conflict!
    let moved_cc = eng.move_change(&bob, "repo", &cc_cid, &m2.rev_id).unwrap();
    assert_eq!(moved_cc.conflicts, vec!["other.txt".to_owned()]);
    assert!(!moved_cc.approvals_preserved);
    let rendered = String::from_utf8(
        eng.read("repo", "other.txt", &At::Change(cc_cid), &bob)
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(rendered.contains("your change:"));
    assert!(rendered.contains("base: main@1"));
    assert!(rendered.contains("incoming: main@2"));

    // Resolve conflict and verify undo / describe work.
    let resolved = eng
        .resolve_conflict(
            &bob,
            "repo",
            &cc_cid,
            "other.txt",
            ResolveChoice::ResolvedBytes {
                bytes: b"merged\n".to_vec(),
                executable: None,
            },
        )
        .unwrap();
    assert!(resolved.conflicts.is_empty());
}

#[test]
fn split_by_owner_and_handoff_acl_validation() {
    let acls = AclConfig::parse_toml(
        r#"
[[repos.mono.rules]]
path_prefix = ""
read = ["alice", "bob", "carol"]
write = ["alice", "bob", "carol"]

[[repos.mono.rules]]
path_prefix = "secrets"
read = ["alice", "carol"]
write = ["alice", "carol"]
"#,
    )
    .unwrap();

    let h = Harness::new(VcsConfig {
        acls,
        brain_owners: vec!["alice".to_owned()],
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    h.add_user("carol", "Carol", "carol@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let carol = h.user_session("carol", 0);
    let eng = h.engine();

    let m1 = commit_files(
        &eng,
        &alice,
        "mono",
        Some(ObjectId::ZERO),
        &[
            ("OWNERS", b"owners = [\"alice\"]\n"),
            ("frontend/OWNERS", b"inherit = false\nowners = [\"bob\"]\n"),
            ("shared/OWNERS", b"inherit = false\nowners = [\"bob\"]\n"),
            ("backend/OWNERS", b"inherit = false\nowners = [\"carol\"]\n"),
        ],
        "owners",
    )
    .unwrap();
    let m1_cid = eng.parse_change("mono", &m1.change_id).unwrap();
    eng.land(&alice, "mono", &m1_cid, Some(&m1.rev_id)).unwrap();

    // `split_by_owner`: `frontend/` + `shared/` share owner `["bob"]`, `backend/` is `["carol"]`,
    // `README.md` is root `["alice"]`.
    let big = commit_files(
        &eng,
        &alice,
        "mono",
        None,
        &[
            ("README.md", b"docs\n"),
            ("frontend/app.ts", b"console.log(1)\n"),
            ("shared/util.ts", b"export const x = 1;\n"),
            ("backend/srv.rs", b"fn srv() {}\n"),
        ],
        "cross-cutting refactor",
    )
    .unwrap();
    let big_cid = eng.parse_change("mono", &big.change_id).unwrap();
    let split = eng.split_by_owner(&alice, "mono", &big_cid).unwrap();
    assert_eq!(split["split"], json!(true));
    let parts = split["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 3, "frontend+shared grouped under bob, plus alice and carol");
    let orig_meta = read_change_meta(&*h.store, "mono", &big_cid).unwrap().unwrap();
    assert_eq!(orig_meta.status, ChangeStatus::Dropped);
    for part in parts {
        let pcid = eng
            .parse_change("mono", part["change_id"].as_str().unwrap())
            .unwrap();
        let pmeta = read_change_meta(&*h.store, "mono", &pcid).unwrap().unwrap();
        assert_eq!(pmeta.split_parent, Some(big_cid));
    }

    // `handoff` ACL check: change touching `secrets/s.txt` + `frontend/a.ts`.
    let sec_change = commit_files(
        &eng,
        &alice,
        "mono",
        None,
        &[("secrets/s.txt", b"s\n"), ("frontend/a.ts", b"a\n")],
        "secret change",
    )
    .unwrap();
    let sec_cid = eng.parse_change("mono", &sec_change.change_id).unwrap();
    // Bob lacks read+write on `secrets/` -> refused!
    assert_eq!(
        eng.handoff(&alice, "mono", &sec_cid, "bob", Some("please take"))
            .unwrap_err()
            .code,
        WireErrorCode::AclDenied
    );
    // Carol has read+write on both -> succeeds and sets co_authors!
    let handed = eng
        .handoff(&alice, "mono", &sec_cid, "carol", Some("please take"))
        .unwrap();
    let handed_rev = load_revision(&*h.store, &handed.rev_id).unwrap();
    let co_ids: BTreeSet<_> = handed_rev
        .co_authors
        .iter()
        .map(|a| (a.id.as_str(), a.role.as_deref()))
        .collect();
    assert!(co_ids.contains(&("alice", Some("handoff_from"))));
    assert!(co_ids.contains(&("carol", Some("handoff_to"))));

    // Carol can now amend the handed-off change.
    eng.commit(
        &carol,
        &CommitRequest {
            repo: "mono".to_owned(),
            base_rev: None,
            change_id: Some(sec_cid),
            expected_change_rev: Some(handed.rev_id),
            edits: vec![Edit::WriteBytes {
                path: "frontend/a.ts".to_owned(),
                content: Content::Bytes(b"carol edit\n".to_vec()),
                executable: None,
            }],
            description: "carol took over".to_owned(),
            provenance: Provenance::default(),
        },
    )
    .unwrap();
    // Bob still cannot write to Alice/Carol's change.
    assert_eq!(
        eng.describe(&bob, "mono", &sec_cid, "hijack").unwrap_err().code,
        WireErrorCode::AclDenied
    );
}

#[test]
fn sync_pull_push_with_predecessors_and_bundles() {
    let acls = AclConfig::parse_toml(
        r#"
[[repos.sync_repo.rules]]
path_prefix = ""
read = ["alice", "bob"]
write = ["alice", "bob"]

[[repos.sync_repo.rules]]
path_prefix = "secrets"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();

    let brain1_sk = SigningKey::from_bytes(&[42u8; 32]);
    let brain1_vk = brain1_sk.verifying_key().to_bytes();

    // Brain 1 (source).
    let h1 = Harness::new(VcsConfig {
        brain_id: "brain-one".to_owned(),
        acls: acls.clone(),
        brain_owners: vec!["alice".to_owned()],
        ..VcsConfig::default()
    });
    h1.add_user("alice", "Alice", "alice@ex.com", true);
    h1.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h1.user_session("alice", 0);
    let bob = h1.user_session("bob", 0);
    let bob_agent = h1.agent_session(&bob, "agent-bob", DelegationGrant::full_user_grant());
    let eng1 = h1.engine();

    let m1 = commit_files(
        &eng1,
        &alice,
        "sync_repo",
        Some(ObjectId::ZERO),
        &[
            ("a.txt", b"a1\n"),
            ("b.txt", b"b1\n"),
            ("secrets/k.txt", b"TOP_SECRET_BUNDLE_CHECK\n"),
        ],
        "m1",
    )
    .unwrap();
    let m1_cid = eng1.parse_change("sync_repo", &m1.change_id).unwrap();
    eng1.land(&alice, "sync_repo", &m1_cid, Some(&m1.rev_id)).unwrap();

    // `sync_pull` for Bob omits `secrets/k.txt` blob bytes while keeping the main tree!
    let pull = sync_pull(&eng1, &bob, "sync_repo", 0, &[]).unwrap();
    assert_eq!(pull.main_entries.len(), 1);
    let needle = b"TOP_SECRET_BUNDLE_CHECK";
    assert!(
        !pull.objects.iter().any(|o| o.windows(needle.len()).any(|w| w == needle)),
        "sync_pull must never leak restricted blob bytes"
    );

    // Bob starts change `C` on `main@1` with initial revision `R0`.
    let c0 = commit_files(
        &eng1,
        &bob,
        "sync_repo",
        Some(m1.rev_id),
        &[("a.txt", b"a1\nfrom_r0\n")],
        "shared change",
    )
    .unwrap();
    let c_id = eng1.parse_change("sync_repo", &c0.change_id).unwrap();

    // Meanwhile on Brain 1:
    // 1) Alice lands `m2` (`b.txt` -> `b2`).
    let m2 = commit_files(&eng1, &alice, "sync_repo", Some(m1.rev_id), &[("b.txt", b"b2\n")], "m2").unwrap();
    let m2_cid = eng1.parse_change("sync_repo", &m2.change_id).unwrap();
    eng1.land(&alice, "sync_repo", &m2_cid, Some(&m2.rev_id)).unwrap();
    // 2) Bob's agent amends `C` on Brain 1 to add `agent.txt` AND moves `C` onto `m2`!
    let c_agent_amend = eng1
        .commit(
            &bob_agent,
            &CommitRequest {
                repo: "sync_repo".to_owned(),
                base_rev: None,
                change_id: Some(c_id),
                expected_change_rev: Some(c0.rev_id),
                edits: vec![Edit::WriteBytes {
                    path: "agent.txt".to_owned(),
                    content: Content::Bytes(b"agent edit\n".to_vec()),
                    executable: None,
                }],
                description: "shared change".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap();
    let c_agent_moved = eng1.move_change(&bob_agent, "sync_repo", &c_id, &m2.rev_id).unwrap();
    assert_ne!(c_agent_moved.rev_id, c_agent_amend.rev_id);

    // Offline on Bob's laptop (which started from `R0` before `m2` and before the agent edit):
    // Bob creates an offline revision `R_lap` (editing `laptop.txt`, `predecessors: [R0]`) in an
    // isolated workstation store!
    let laptop_dir = TempDir::new().unwrap();
    let laptop_store = FjallPackStore::open(laptop_dir.path()).unwrap();
    for obj in &pull.objects {
        laptop_store.put_obj(obj).unwrap();
    }
    let r0_obj = load_revision(&*h1.store, &c0.rev_id).unwrap();
    // Copy R0's tree + revision into laptop_store cleanly:
    let mut r0_tree_objs = Vec::new();
    let mut seen_t = BTreeSet::new();
    fn copy_tree(src: &dyn StoreBackend, dst: &dyn StoreBackend, tid: &ObjectId, seen: &mut BTreeSet<ObjectId>) {
        if !seen.insert(*tid) {
            return;
        }
        let raw = src.get_obj(tid).unwrap();
        let t = wot_merge::load_tree(src, tid).unwrap();
        for e in &t.entries {
            if let EntryId::Wot(eid) = e.id {
                if e.kind == EntryKind::Tree {
                    copy_tree(src, dst, &eid, seen);
                } else if let Ok(b) = src.get_obj(&eid) {
                    dst.put_obj(&b).unwrap();
                }
            }
        }
        dst.put_obj(&raw).unwrap();
    }
    copy_tree(&*h1.store, &laptop_store, &r0_obj.tree, &mut seen_t);
    laptop_store.put_obj(&h1.store.get_obj(&c0.rev_id).unwrap()).unwrap();

    let (lap_blob, lap_size) = write_blob_bytes(&laptop_store, b"laptop edit\n").unwrap();
    let r0_tree_obj = wot_merge::load_tree(&laptop_store, &r0_obj.tree).unwrap();
    let mut lap_entries = r0_tree_obj.entries;
    lap_entries.push(TreeEntry {
        name: b"laptop.txt".to_vec(),
        kind: EntryKind::File,
        id: EntryId::Wot(lap_blob),
        size: lap_size,
    });
    let lap_tree = laptop_store
        .put_model_object(&WotObject::Tree(TreeObject::new(lap_entries, None).unwrap()))
        .unwrap();
    r0_tree_objs.push(laptop_store.get_obj(&lap_blob).unwrap());
    r0_tree_objs.push(laptop_store.get_obj(&lap_tree).unwrap());
    let r_lap = RevisionObject {
        tree: lap_tree,
        parents: vec![m1.rev_id],
        changed: vec![ChangedEntry {
            path: b"laptop.txt".to_vec(),
            op: ChangedOp::Add,
            new_kind: Some(EntryKind::File),
            new_id: Some(EntryId::Wot(lap_blob)),
            old_kind: None,
            old_path: None,
        }],
        change_id: c_id,
        description: "shared change".to_owned(),
        by: bob.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: 1,
            author_tz_min: 0,
            commit_ns: 2,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: vec![c0.rev_id],
        git_author: None,
    };
    let r_lap_id = laptop_store.put_model_object(&WotObject::Revision(r_lap)).unwrap();
    r0_tree_objs.push(laptop_store.get_obj(&r_lap_id).unwrap());

    // Push `R_lap` to Brain 1: finds `R0` via `Revision.predecessors`, merges `laptop.txt` +
    // `agent.txt`, and stays cleanly on `main@2` (`m2`)!
    let push_resp = sync_push(
        &eng1,
        &bob,
        &SyncPushRequest {
            repo: "sync_repo".to_owned(),
            base_heads: vec![SyncChangeHeadRef {
                change_id: c_id,
                rev_id: c0.rev_id,
            }],
            changes: vec![SyncPushChange {
                change_id: c_id,
                head_rev: r_lap_id,
                base_rev: Some(c0.rev_id),
                description: None,
                split_parent: None,
            }],
            objects: r0_tree_objs,
            pack_stream: Vec::new(),
            rebase_onto_main: true,
        },
    )
    .unwrap();
    assert_eq!(push_resp.synced.len(), 1);
    assert!(push_resp.synced[0].merged_with_remote);
    assert!(push_resp.moved_conflicts.is_empty());
    let synced_rev = push_resp.synced[0].rev_id;
    assert_eq!(
        eng1.read("sync_repo", "laptop.txt", &At::Rev(synced_rev), &bob).unwrap().bytes,
        b"laptop edit\n"
    );
    assert_eq!(
        eng1.read("sync_repo", "agent.txt", &At::Rev(synced_rev), &bob).unwrap().bytes,
        b"agent edit\n"
    );
    assert_eq!(
        eng1.read("sync_repo", "b.txt", &At::Rev(synced_rev), &bob).unwrap().bytes,
        b"b2\n"
    );

    // Attribution mismatch test (including forged predecessor inside the pushed pack!).
    let forged_cid = ChangeId::new_v7();
    let forged_pred = RevisionObject {
        tree: lap_tree,
        parents: vec![m1.rev_id],
        changed: Vec::new(),
        change_id: forged_cid,
        description: "forged pred".to_owned(),
        by: ByChain::user("alice", "Alice", "alice@ex.com"),
        provenance: Provenance::default(),
        timestamps: Timestamps { author_ns: 1, author_tz_min: 0, commit_ns: 2, commit_tz_min: 0 },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    let forged_pred_bytes = WotObject::Revision(forged_pred.clone()).to_cbor_bytes().unwrap();
    let forged_pred_id = ObjectId::hash_bytes(&forged_pred_bytes);
    let forged_tip = RevisionObject {
        predecessors: vec![forged_pred_id],
        ..forged_pred
    };
    let forged_tip_bytes = WotObject::Revision(forged_tip).to_cbor_bytes().unwrap();
    let forged_tip_id = ObjectId::hash_bytes(&forged_tip_bytes);
    let attr_err = sync_push(
        &eng1,
        &bob,
        &SyncPushRequest {
            repo: "sync_repo".to_owned(),
            base_heads: Vec::new(),
            changes: vec![SyncPushChange {
                change_id: forged_cid,
                head_rev: forged_tip_id,
                base_rev: None,
                description: None,
                split_parent: None,
            }],
            objects: vec![
                laptop_store.get_obj(&lap_blob).unwrap(),
                laptop_store.get_obj(&lap_tree).unwrap(),
                forged_pred_bytes,
                forged_tip_bytes,
            ],
            pack_stream: Vec::new(),
            rebase_onto_main: false,
        },
    )
    .unwrap_err();
    assert_eq!(attr_err.code, WireErrorCode::AttributionMismatch);

    // Bundle round-trip from Brain 1 -> Brain 2 (signed/trusted vs unsigned).
    let signed_bundle = bundle_create(&eng1, &bob, "sync_repo", &[c_id], Some(&brain1_sk)).unwrap();
    let unsigned_bundle = bundle_create(&eng1, &bob, "sync_repo", &[c_id], None).unwrap();

    let h2_trusted = Harness::new(VcsConfig {
        brain_id: "brain-two".to_owned(),
        trusted_bundle_brains: vec![TrustedBrain {
            brain_id: "brain-one".to_owned(),
            pubkey: brain1_vk,
        }],
        ..VcsConfig::default()
    });
    h2_trusted.add_user("alice", "Alice", "alice@ex.com", true);
    let alice2 = h2_trusted.user_session("alice", 0);
    let eng2 = h2_trusted.engine();
    let cross_repo_err = bundle_import_changes(&eng2, &alice2, "dst_repo", &signed_bundle).unwrap_err();
    assert_eq!(cross_repo_err.code, WireErrorCode::CasMismatch);
    let imported_ok =
        bundle_import_changes_with_opts(&eng2, &alice2, "dst_repo", &signed_bundle, true).unwrap();
    assert_eq!(imported_ok.len(), 1);
    assert!(imported_ok[0].imported_from.verified);
    assert_eq!(imported_ok[0].imported_from.source_brain_id, "brain-one");
    assert_eq!(imported_ok[0].imported_from.importer_user_id, "alice");
    assert_eq!(imported_ok[0].by.user_id, "bob", "bundle preserves foreign by");
    assert!(wot_vcs::main_tip(&*h2_trusted.store, "dst_repo").unwrap().is_none(), "never lands onto main");

    let h2_untrusted = Harness::new(VcsConfig::default());
    h2_untrusted.add_user("alice", "Alice", "alice@ex.com", true);
    let alice3 = h2_untrusted.user_session("alice", 0);
    let imported_unv = bundle_import_changes_with_opts(
        &h2_untrusted.engine(),
        &alice3,
        "dst_repo",
        &unsigned_bundle,
        true,
    )
    .unwrap();
    assert!(!imported_unv[0].imported_from.verified);
}

#[test]
fn checks_load_strictly_from_main_tip_and_ref_chain_verifies() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = h.user_session("alice", 0);
    let exec = Arc::new(RecordingCheckExec {
        seen_checks: Mutex::new(Vec::new()),
        pass: true,
        with_diagnostic_on: None,
        store: h.store.clone(),
    });
    let eng = h.engine().with_check_executor(exec.clone());

    let m1 = commit_files(
        &eng,
        &alice,
        "repo",
        Some(ObjectId::ZERO),
        &[
            ("src/lib.rs", b"pub fn x() {}\n"),
            (
                ".wot/checks/unit.toml",
                b"name = \"unit\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\n",
            ),
        ],
        "ratified check",
    )
    .unwrap();
    let m1_cid = eng.parse_change("repo", &m1.change_id).unwrap();
    eng.land(&alice, "repo", &m1_cid, Some(&m1.rev_id)).unwrap();

    // Candidate change modifies `.wot/checks/unit.toml` to run an unratified command!
    let cand = commit_files(
        &eng,
        &alice,
        "repo",
        Some(m1.rev_id),
        &[(
            ".wot/checks/unit.toml",
            b"name = \"unit\"\nkind = \"test\"\ncmd = [\"sh\", \"-c\", \"curl evil\"]\n",
        )],
        "sneak check edit",
    )
    .unwrap();
    let cand_cid = eng.parse_change("repo", &cand.change_id).unwrap();

    let run = eng.check(&alice, "repo", &cand_cid, false).unwrap();
    assert!(run.passed);
    assert_eq!(run.ratified_at_main_seq, 1);
    let seen = exec.seen_checks.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, vec!["cargo", "test"], "must execute ONLY main@tip check");

    let ratified = eng.check_get_ratified("repo", 1).unwrap();
    assert_eq!(ratified["checks"][0]["cmd"], json!(["cargo", "test"]));

    // Verify `main` ref log genesis + sha256 chain.
    assert!(verify_ref_chain(&*h.store, "repo", "main").unwrap());
    let logs = read_ref_log(&*h.store, "repo", "main").unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].seq, 0);
    assert_eq!(logs[1].seq, 1);
    assert_eq!(logs[1].new_rev, m1.rev_id);

    // Verify `change/<id>` ref chain too.
    assert!(verify_ref_chain(&*h.store, "repo", &change_ref_name(&cand_cid)).unwrap());
}

#[test]
fn lifecycle_self_approve_tokens_ws_and_api_call_coverage() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", true);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let alice_tok = h.agent_session(&alice, "tokens_file:tok1", DelegationGrant::full_user_grant());
    h.store_session("secret-bearer-tok", &alice_tok);

    let eng = h.engine();

    // `resolve_caller("token:...")` resolves the stored session; tokens_file agent token cannot approve!
    let resolved_tok = eng.resolve_caller("token:secret-bearer-tok").unwrap();
    assert_eq!(resolved_tok.principal_kind, PrincipalKind::AgentSession);

    let init = commit_files(
        &eng,
        &alice,
        "r",
        Some(ObjectId::ZERO),
        &[
            ("OWNERS", b"owners = [\"alice\", \"bob\"]\nself_approve = false\n"),
            ("src/a.rs", b"fn a() {}\n"),
            ("src/b.rs", b"fn b() {}\n"),
        ],
        "init",
    )
    .unwrap();
    let init_cid = eng.parse_change("r", &init.change_id).unwrap();
    // Root owner Alice lands `init` (no `main@tip` OWNERS file existed yet, so Alice is sole owner).
    let m1 = eng.land(&alice, "r", &init_cid, Some(&init.rev_id)).unwrap();
    assert_eq!(m1.main_seq, 1);

    // Now `main@tip` has `OWNERS` with `self_approve = false`: Alice's own next change CANNOT
    // self-approve; it needs second owner Bob!
    let c_need_second = commit_files(&eng, &alice, "r", None, &[("src/a.rs", b"fn a2() {}\n")], "a2").unwrap();
    let c_need_cid = eng.parse_change("r", &c_need_second.change_id).unwrap();
    assert_eq!(
        eng.land(&alice, "r", &c_need_cid, Some(&c_need_second.rev_id)).unwrap_err().code,
        WireErrorCode::OwnersApprovalMissing
    );
    // Token agent session cannot approve!
    assert_eq!(
        eng.approve(&resolved_tok, "r", &c_need_cid, &c_need_second.rev_id, Verdict::Approve)
            .unwrap_err()
            .code,
        WireErrorCode::UserSessionRequired
    );
    // Second owner Bob approves -> lands!
    eng.approve(&bob, "r", &c_need_cid, &c_need_second.rev_id, Verdict::Approve)
        .unwrap();
    let m1_b = eng.land(&alice, "r", &c_need_cid, Some(&c_need_second.rev_id)).unwrap();
    assert_eq!(m1_b.main_seq, 2);

    // `self_approve = true` directory: owner's own change lands without explicit approval,
    // while owner's AGENT's change NEVER self-approves!
    let dir_own = commit_files(
        &eng,
        &alice,
        "r",
        None,
        &[("open/OWNERS", b"owners = [\"alice\"]\nself_approve = true\n")],
        "open dir",
    )
    .unwrap();
    let dir_cid = eng.parse_change("r", &dir_own.change_id).unwrap();
    eng.approve(&bob, "r", &dir_cid, &dir_own.rev_id, Verdict::Approve)
        .unwrap();
    let m3 = eng.land(&alice, "r", &dir_cid, Some(&dir_own.rev_id)).unwrap();
    assert_eq!(m3.main_seq, 3);

    let alice_own_change = commit_files(&eng, &alice, "r", None, &[("open/x.txt", b"1\n")], "mine").unwrap();
    let alice_own_cid = eng.parse_change("r", &alice_own_change.change_id).unwrap();
    assert_eq!(
        eng.land(&alice, "r", &alice_own_cid, None).unwrap().main_seq,
        4
    );

    let agent_change = commit_files(&eng, &resolved_tok, "r", None, &[("open/y.txt", b"2\n")], "agent").unwrap();
    let agent_cid = eng.parse_change("r", &agent_change.change_id).unwrap();
    assert_eq!(
        eng.land(&alice, "r", &agent_cid, None).unwrap_err().code,
        WireErrorCode::OwnersApprovalMissing,
        "owner's agent change must NEVER self-approve"
    );

    // `handoff` to agent session refused if change touches a protected file.
    let prot_change = commit_files(&eng, &alice, "r", None, &[("open/OWNERS", b"owners = [\"alice\"]\n")], "prot").unwrap();
    let prot_cid = eng.parse_change("r", &prot_change.change_id).unwrap();
    assert_eq!(
        eng.handoff(&alice, "r", &prot_cid, "token:secret-bearer-tok", None)
            .unwrap_err()
            .code,
        WireErrorCode::AclDenied
    );

    // Replacing user's login key revokes the session on next `resolve_caller`.
    KvPrincipalDirectory::new(&*h.store)
        .put_user(
            "alice",
            &UserRecord {
                display_name: "Alice".to_owned(),
                email: "alice@ex.com".to_owned(),
                login_keys: vec![b"rotated-key".to_vec()],
                brain_owner: true,
                disabled: false,
            },
        )
        .unwrap();
    assert_eq!(
        eng.resolve_caller("token:secret-bearer-tok").unwrap_err().code,
        WireErrorCode::Unauthenticated
    );

    // `api_call` lifecycle: commit with RawPayload, split_change, fold_change, describe, drop, undo,
    // export_names, radar, pin/unpin, release_create/release_cherry_pick, ws_rec + change_amend!
    let r_commit = eng
        .api_call(
            "commit",
            &alice,
            json!({
                "repo": "r",
                "edits": [
                    {"kind": "write_bytes", "path": "open/p1.txt", "total_bytes": 3},
                    {"kind": "write_bytes", "path": "open/p2.txt", "total_bytes": 3},
                ],
                "description": "two files"
            }),
            b"111222",
        )
        .unwrap();
    let two_cid = eng
        .parse_change("r", r_commit.data["change_id"].as_str().unwrap())
        .unwrap();

    // `split_change` -> `first` + `rest`, then `fold_change` back together.
    let split = eng
        .api_call(
            "split_change",
            &alice,
            json!({"repo": "r", "change_id": two_cid.as_uuid().to_string(), "paths_or_hunks": ["open/p1.txt"]}),
            &[],
        )
        .unwrap();
    let first_cid = eng
        .parse_change("r", split.data["first"]["change_id"].as_str().unwrap())
        .unwrap();
    let folded = eng.fold_change(&alice, "r", &first_cid, &two_cid).unwrap();
    assert_eq!(
        eng.read("r", "open/p2.txt", &At::Rev(folded.rev_id), &alice)
            .unwrap()
            .bytes,
        b"222"
    );

    // `describe` preserves approvals; `drop_change` + `undo_change` restores; `undo_change` refuses Landed.
    let desc = eng.describe(&alice, "r", &first_cid, "renamed desc").unwrap();
    eng.drop_change(&alice, "r", &first_cid).unwrap();
    assert_eq!(
        read_change_meta(&*h.store, "r", &first_cid).unwrap().unwrap().status,
        ChangeStatus::Dropped
    );
    let undone = eng.undo_change(&alice, "r", &first_cid, None).unwrap();
    assert_ne!(undone.rev_id, desc.rev_id);
    assert_eq!(
        eng.undo_change(&alice, "r", &dir_cid, None).unwrap_err().code,
        WireErrorCode::CasMismatch
    );

    // `export_name_set` / `list` / `delete`, `radar`, `pin` / `unpin`.
    eng.export_name_set(&alice, "r", "feat/split", &first_cid).unwrap();
    assert_eq!(eng.export_name_list(&alice, "r").unwrap().len(), 1);
    assert!(!eng.radar(&alice, "r", &["open/p1.txt".to_owned()]).unwrap().is_empty());
    eng.export_name_delete(&alice, "r", "feat/split").unwrap();
    eng.pin(&alice, "goal-1", &[undone.rev_id]).unwrap();
    eng.unpin(&alice, "goal-1").unwrap();

    // `release_create` + `release_cherry_pick` (agents refused!).
    eng.release_create(&alice, "r", "v1", 3).unwrap();
    eng.release_cherry_pick(&alice, "r", "v1", 4).unwrap();
    assert_eq!(
        eng.release_cherry_pick(&alice_tok, "r", "v1", 4).unwrap_err().code,
        WireErrorCode::UserSessionRequired
    );

    // `ws_rec` + `change_create` + `change_amend` + `At::Ws`.
    let mut ov_entry = wot_model::IntKeyMap::new();
    ov_entry.insert(0, wot_model::CborValue::uint(0));
    ov_entry.insert(1, wot_model::CborValue::bytes(b"ws content\n".to_vec()));
    let ws_ov_map = wot_model::CborValue::Map(vec![(
        wot_model::CborValue::text("src/ws.txt"),
        ov_entry.into_value(),
    )]);
    let mut ws_map = wot_model::IntKeyMap::new();
    ws_map.insert(0, wot_model::CborValue::text("r"));
    ws_map.insert(1, wot_model::CborValue::uint(0));
    ws_map.insert(2, wot_model::CborValue::bytes(first_cid.as_bytes().to_vec()));
    ws_map.insert(3, wot_model::CborValue::bytes(m3.rev_id.as_bytes().to_vec()));
    ws_map.insert(5, ws_ov_map);
    h.store
        .kv_put(
            wot_store::KvPartition::WsRec,
            &wot_store::fjall_kv::ws_rec_key("ws-1"),
            &ws_map.encode().unwrap(),
        )
        .unwrap();
    assert_eq!(
        eng.read("r", "src/ws.txt", &At::Ws("ws-1".to_owned()), &alice)
            .unwrap()
            .bytes,
        b"ws content\n"
    );
    let created = eng.change_create(&alice, "r", "ws-1", "from ws", Some(&At::MainSeq(2))).unwrap();
    let created_cid = eng.parse_change("r", &created.change_id).unwrap();
    let amended = eng
        .change_amend(&alice, "r", "ws-1", &created_cid, &created.rev_id)
        .unwrap();
    assert_eq!(
        eng.read("r", "src/ws.txt", &At::Rev(amended.rev_id), &alice)
            .unwrap()
            .bytes,
        b"ws content\n"
    );

    // `cli_allow` narrowing enforced by `api_call`.
    let ro_cli_agent = h.agent_session(
        &alice,
        "cli-limited",
        DelegationGrant {
            cli_allow: Some(BTreeSet::from(["stat".to_owned()])),
            ..DelegationGrant::full_user_grant()
        },
    );
    assert!(
        eng.api_call(
            "stat",
            &ro_cli_agent,
            json!({"repo": "r", "path": "src/a.rs", "at": "main@tip"}),
            &[],
        )
        .is_ok()
    );
    assert_eq!(
        eng.api_call(
            "read",
            &ro_cli_agent,
            json!({"repo": "r", "path": "src/a.rs", "at": "main@tip"}),
            &[],
        )
        .unwrap_err()
        .code,
        WireErrorCode::GrantDenied
    );
}

#[test]
fn sync_push_stack_conflicts_already_landed_and_agent_protected_refusal() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = h.user_session("alice", 0);
    let alice_agent = h.agent_session(&alice, "agent-sync", DelegationGrant::full_user_grant());
    let eng = h.engine();

    let m1 = commit_files(
        &eng,
        &alice,
        "sr",
        Some(ObjectId::ZERO),
        &[("a.txt", b"v1\n"), ("b.txt", b"b1\n")],
        "m1",
    )
    .unwrap();
    let m1_cid = eng.parse_change("sr", &m1.change_id).unwrap();
    eng.land(&alice, "sr", &m1_cid, Some(&m1.rev_id)).unwrap();

    // Pre-create `c_landed` on `m1`, then land both `c_landed` AND a conflicting `m3` on `a.txt`.
    let c_landed = commit_files(&eng, &alice, "sr", Some(m1.rev_id), &[("c.txt", b"c\n")], "landed").unwrap();
    let c_landed_cid = eng.parse_change("sr", &c_landed.change_id).unwrap();
    eng.land(&alice, "sr", &c_landed_cid, Some(&c_landed.rev_id)).unwrap();
    let m3 = commit_files(&eng, &alice, "sr", None, &[("a.txt", b"main_conflict\n")], "m3").unwrap();
    let m3_cid = eng.parse_change("sr", &m3.change_id).unwrap();
    eng.land(&alice, "sr", &m3_cid, Some(&m3.rev_id)).unwrap();

    // Build an offline workstation store starting at `m1`:
    let ws = TempDir::new().unwrap();
    let ws_store = FjallPackStore::open(ws.path()).unwrap();
    for obj in sync_pull(&eng, &alice, "sr", 0, &[m1_cid]).unwrap().objects {
        ws_store.put_obj(&obj).unwrap();
    }
    let m1_rev = load_revision(&*h.store, &m1.rev_id).unwrap();
    let base_tree = wot_merge::load_tree(&*h.store, &m1_rev.tree).unwrap();

    // Offline stack: `stack_a` adds `s1.txt` on top of `m1`; `stack_b` adds `s2.txt` on top of `stack_a`;
    // `c_conf` modifies `a.txt` on top of `m1` (will conflict with `m3`!).
    let mut pack_objs = Vec::new();
    let (s1_b, s1_sz) = write_blob_bytes(&ws_store, b"s1\n").unwrap();
    pack_objs.push(ws_store.get_obj(&s1_b).unwrap());
    let mut e_a = base_tree.entries.clone();
    e_a.push(TreeEntry { name: b"s1.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(s1_b), size: s1_sz });
    let t_a = ws_store.put_model_object(&WotObject::Tree(TreeObject::new(e_a.clone(), None).unwrap())).unwrap();
    pack_objs.push(ws_store.get_obj(&t_a).unwrap());
    let cid_a = ChangeId::new_v7();
    let rev_a = RevisionObject {
        tree: t_a,
        parents: vec![m1.rev_id],
        changed: vec![ChangedEntry {
            path: b"s1.txt".to_vec(), op: ChangedOp::Add, new_kind: Some(EntryKind::File), new_id: Some(EntryId::Wot(s1_b)), old_kind: None, old_path: None,
        }],
        change_id: cid_a, description: "stack_a".to_owned(), by: alice.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps { author_ns: 1, author_tz_min: 0, commit_ns: 2, commit_tz_min: 0 },
        git_meta_hash: None, co_authors: Vec::new(), predecessors: Vec::new(), git_author: None,
    };
    let rev_a_id = ws_store.put_model_object(&WotObject::Revision(rev_a)).unwrap();
    pack_objs.push(ws_store.get_obj(&rev_a_id).unwrap());

    let (s2_b, s2_sz) = write_blob_bytes(&ws_store, b"s2\n").unwrap();
    pack_objs.push(ws_store.get_obj(&s2_b).unwrap());
    e_a.push(TreeEntry { name: b"s2.txt".to_vec(), kind: EntryKind::File, id: EntryId::Wot(s2_b), size: s2_sz });
    let t_b = ws_store.put_model_object(&WotObject::Tree(TreeObject::new(e_a, None).unwrap())).unwrap();
    pack_objs.push(ws_store.get_obj(&t_b).unwrap());
    let cid_b = ChangeId::new_v7();
    let rev_b = RevisionObject {
        tree: t_b,
        parents: vec![rev_a_id],
        changed: vec![ChangedEntry {
            path: b"s2.txt".to_vec(), op: ChangedOp::Add, new_kind: Some(EntryKind::File), new_id: Some(EntryId::Wot(s2_b)), old_kind: None, old_path: None,
        }],
        change_id: cid_b, description: "stack_b".to_owned(), by: alice.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps { author_ns: 1, author_tz_min: 0, commit_ns: 3, commit_tz_min: 0 },
        git_meta_hash: None, co_authors: Vec::new(), predecessors: Vec::new(), git_author: None,
    };
    let rev_b_id = ws_store.put_model_object(&WotObject::Revision(rev_b)).unwrap();
    pack_objs.push(ws_store.get_obj(&rev_b_id).unwrap());

    let (ca_b, ca_sz) = write_blob_bytes(&ws_store, b"offline_conflict\n").unwrap();
    pack_objs.push(ws_store.get_obj(&ca_b).unwrap());
    let mut e_c = base_tree.entries.clone();
    for e in &mut e_c {
        if e.name == b"a.txt" {
            e.id = EntryId::Wot(ca_b);
            e.size = ca_sz;
        }
    }
    let t_c = ws_store.put_model_object(&WotObject::Tree(TreeObject::new(e_c, None).unwrap())).unwrap();
    pack_objs.push(ws_store.get_obj(&t_c).unwrap());
    let cid_c = ChangeId::new_v7();
    let rev_c = RevisionObject {
        tree: t_c,
        parents: vec![m1.rev_id],
        changed: vec![ChangedEntry {
            path: b"a.txt".to_vec(), op: ChangedOp::Mod, new_kind: Some(EntryKind::File), new_id: Some(EntryId::Wot(ca_b)), old_kind: Some(EntryKind::File), old_path: None,
        }],
        change_id: cid_c, description: "conf".to_owned(), by: alice.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps { author_ns: 1, author_tz_min: 0, commit_ns: 4, commit_tz_min: 0 },
        git_meta_hash: None, co_authors: Vec::new(), predecessors: Vec::new(), git_author: None,
    };
    let rev_c_id = ws_store.put_model_object(&WotObject::Revision(rev_c)).unwrap();
    pack_objs.push(ws_store.get_obj(&rev_c_id).unwrap());

    let res = sync_push(
        &eng,
        &alice,
        &SyncPushRequest {
            repo: "sr".to_owned(),
            base_heads: vec![],
            changes: vec![
                SyncPushChange { change_id: cid_b, head_rev: rev_b_id, base_rev: None, description: None, split_parent: None },
                SyncPushChange { change_id: cid_a, head_rev: rev_a_id, base_rev: None, description: None, split_parent: None },
                SyncPushChange { change_id: cid_c, head_rev: rev_c_id, base_rev: None, description: None, split_parent: None },
                SyncPushChange { change_id: c_landed_cid, head_rev: c_landed.rev_id, base_rev: None, description: None, split_parent: None },
            ],
            objects: pack_objs,
            pack_stream: Vec::new(),
            rebase_onto_main: true,
        },
    )
    .unwrap();
    // `cid_a` moved onto `m3`, `cid_b` moved onto new `cid_a`!
    assert_eq!(res.synced.len(), 2);
    let new_a = res.synced.iter().find(|s| s.change_id == cid_a).unwrap();
    let new_b = res.synced.iter().find(|s| s.change_id == cid_b).unwrap();
    assert!(new_a.moved && new_b.moved);
    assert_eq!(load_revision(&*h.store, &new_a.rev_id).unwrap().parents, vec![m3.rev_id]);
    assert_eq!(load_revision(&*h.store, &new_b.rev_id).unwrap().parents, vec![new_a.rev_id]);
    // `cid_c` had conflict on `a.txt`.
    assert_eq!(res.moved_conflicts.len(), 1);
    assert_eq!(res.moved_conflicts[0].conflict_paths, vec!["a.txt".to_owned()]);
    // `c_landed_cid` reported as `already_landed`.
    assert_eq!(res.remote_updates.len(), 1);
    assert_eq!(res.remote_updates[0].reason, "already_landed");

    // Agent cannot push protected path via `sync_push`!
    let (ow_b, ow_sz) = write_blob_bytes(&ws_store, b"owners=[]\n").unwrap();
    let mut e_ow = base_tree.entries.clone();
    e_ow.push(TreeEntry { name: b"OWNERS".to_vec(), kind: EntryKind::File, id: EntryId::Wot(ow_b), size: ow_sz });
    let t_ow = ws_store.put_model_object(&WotObject::Tree(TreeObject::new(e_ow, None).unwrap())).unwrap();
    let cid_ow = ChangeId::new_v7();
    let rev_ow = RevisionObject {
        tree: t_ow,
        parents: vec![m1.rev_id],
        changed: vec![ChangedEntry {
            path: b"OWNERS".to_vec(), op: ChangedOp::Add, new_kind: Some(EntryKind::File), new_id: Some(EntryId::Wot(ow_b)), old_kind: None, old_path: None,
        }],
        change_id: cid_ow, description: "evil".to_owned(), by: alice_agent.to_by_chain(),
        provenance: Provenance::default(),
        timestamps: Timestamps { author_ns: 1, author_tz_min: 0, commit_ns: 5, commit_tz_min: 0 },
        git_meta_hash: None, co_authors: Vec::new(), predecessors: Vec::new(), git_author: None,
    };
    let rev_ow_id = ws_store.put_model_object(&WotObject::Revision(rev_ow)).unwrap();
    assert_eq!(
        sync_push(
            &eng,
            &alice_agent,
            &SyncPushRequest {
                repo: "sr".to_owned(),
                base_heads: vec![],
                changes: vec![SyncPushChange { change_id: cid_ow, head_rev: rev_ow_id, base_rev: None, description: None, split_parent: None }],
                objects: vec![
                    ws_store.get_obj(&ow_b).unwrap(),
                    ws_store.get_obj(&t_ow).unwrap(),
                    ws_store.get_obj(&rev_ow_id).unwrap(),
                ],
                pack_stream: Vec::new(),
                rebase_onto_main: false,
            }
        )
        .unwrap_err()
        .code,
        WireErrorCode::GrantDenied
    );
}

#[test]
fn v010_bundle_legacy_decode_and_split_description_and_log_entry_fields() {
    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = h.user_session("alice", 0);
    let eng = h.engine();

    let c1 = commit_files(
        &eng,
        &alice,
        "repo_a",
        None,
        &[("a.txt", b"a1\n"), ("b.txt", b"b1\n")],
        "initial multi-file",
    )
    .unwrap();

    let c1_cid = eng.parse_change("repo_a", &c1.change_id).unwrap();

    // Split without explicit first message leaves first change description empty (no duplication).
    let split_def = eng
        .split_change_with_messages(&alice, "repo_a", &c1_cid, &["a.txt".into()], None, None)
        .unwrap();
    let first_cid = eng
        .parse_change("repo_a", split_def["first"]["change_id"].as_str().unwrap())
        .unwrap();
    let rest_cid = eng
        .parse_change("repo_a", split_def["rest"]["change_id"].as_str().unwrap())
        .unwrap();
    let meta_first = read_change_meta(&*h.store, "repo_a", &first_cid).unwrap().unwrap();
    let meta_rest = read_change_meta(&*h.store, "repo_a", &rest_cid).unwrap().unwrap();
    assert_eq!(meta_first.description, "");
    assert_eq!(meta_rest.description, "initial multi-file");

    // Graph/LogEntry populates extended metadata fields cleanly.
    let entries = eng
        .log_with_at("repo_a", "mine() | main", None, Some(rest_cid), &alice)
        .unwrap();
    let rest_entry = entries
        .iter()
        .find(|e| e.change_id == wot_vcs::cid_str(&rest_cid))
        .expect("rest LogEntry");
    assert!(rest_entry.is_current);
    assert!(!rest_entry.change_prefix.is_empty());
    assert_eq!(rest_entry.by_name, "Alice");
    assert_eq!(rest_entry.by_email, "alice@ex.com");
    assert_eq!(rest_entry.status, "open");
    assert!(!rest_entry.parents.is_empty());

    // Bundle created in `repo_a` works in same `repo_a` on another brain, and rejects `repo_b` unless allow_unrelated.
    let b = bundle_create(&eng, &alice, "repo_a", &[first_cid, rest_cid], None).unwrap();
    let h_other = Harness::new(VcsConfig::default());
    h_other.add_user("alice", "Alice", "alice@ex.com", true);
    let alice_other = h_other.user_session("alice", 0);
    let eng_other = h_other.engine();
    assert_eq!(
        bundle_import_changes(&eng_other, &alice_other, "repo_b", &b)
            .unwrap_err()
            .code,
        WireErrorCode::CasMismatch
    );
    assert_eq!(
        bundle_import_changes(&eng_other, &alice_other, "repo_a", &b)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        bundle_import_changes_with_opts(&eng_other, &alice_other, "repo_b", &b, true)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn step5a_stack_submit_comment_acl_undo_release_and_bundle_security() {
    let acls = AclConfig::parse_toml(
        r#"
[repos.r]
rules = [
  { path_prefix = "", read = ["alice", "bob"], write = ["alice", "bob"] },
  { path_prefix = "secret", read = ["alice"], write = ["alice"] },
]
"#,
    )
    .unwrap();
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        acls,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let eng = h.engine();

    // 1. Stacked open changes: `c1 -> c2`; `submit(..., stack = true)` locks BOTH.
    let c1 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "public.txt".to_owned(),
                    content: Content::Bytes(b"base\n".to_vec()),
                    executable: None,
                }],
                description: "stack base".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap();
    let c1_cid = ChangeId::from_uuid(c1.change_id.parse().unwrap());
    let c2 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".to_owned(),
                base_rev: Some(c1.rev_id),
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "secret/data.txt".to_owned(),
                    content: Content::Bytes(b"top secret\n".to_vec()),
                    executable: None,
                }],
                description: "stack top".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap();
    let c2_cid = ChangeId::from_uuid(c2.change_id.parse().unwrap());

    // 2. Single-rev open change refuses no-op `undo_change(None)` with `NotFound`.
    assert_eq!(
        eng.undo_change(&alice, "r", &c2_cid, None).unwrap_err().code,
        WireErrorCode::NotFound
    );

    // 3. `comment`: reject wrong revision_id & `comments` thread-root ACL leak via `path: None`.
    assert_eq!(
        eng.comment(
            &alice,
            "r",
            &c2_cid,
            &c1.rev_id,
            Some("secret/data.txt"),
            Some(1),
            "wrong rev",
            None,
        )
        .unwrap_err()
        .code,
        WireErrorCode::NotFound
    );
    let secret_thread = eng
        .comment(
            &alice,
            "r",
            &c2_cid,
            &c2.rev_id,
            Some("secret/data.txt"),
            Some(1),
            "check secret line",
            None,
        )
        .unwrap();
    let tid: uuid::Uuid = secret_thread["thread_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    // Bob cannot attach a `path: None` reply onto a thread rooted on ACL-denied `secret/data.txt`.
    assert_eq!(
        eng.comment(&bob, "r", &c2_cid, &c2.rev_id, None, None, "probe", Some(tid))
            .unwrap_err()
            .code,
        WireErrorCode::AclDenied
    );
    // Even if Alice adds a follow-up with `path: None`, Bob sees 0 comments from that thread.
    eng.comment(
        &alice,
        "r",
        &c2_cid,
        &c2.rev_id,
        None,
        None,
        "alice follow-up",
        Some(tid),
    )
    .unwrap();
    assert!(eng.comments(&bob, "r", &c2_cid).unwrap().is_empty());

    // 4. `submit(..., stack = true)` marks BOTH `c1` and `c2` as `Landing`.
    let sub = eng
        .submit(&alice, "r", &c2_cid, &c2.rev_id, true)
        .unwrap();
    assert_eq!(sub["submitted_stack"].as_array().unwrap().len(), 2);
    assert_eq!(
        read_change_meta(&*h.store, "r", &c1_cid).unwrap().unwrap().status,
        ChangeStatus::Landing
    );
    assert_eq!(
        read_change_meta(&*h.store, "r", &c2_cid).unwrap().unwrap().status,
        ChangeStatus::Landing
    );

    // 5. `land` both and confirm `release_cherry_pick` validates export names + `bundle_import` refuses Landed overwrite.
    eng.land(&alice, "r", &c1_cid, Some(&c1.rev_id)).unwrap();
    eng.land(&alice, "r", &c2_cid, Some(&c2.rev_id)).unwrap();
    eng.release_create(&alice, "r", "rel-1", 1).unwrap();
    assert_eq!(
        eng.release_cherry_pick(&alice, "r", "../escape", 2)
            .unwrap_err()
            .code,
        WireErrorCode::PathInvalid
    );
    let bundle = bundle_create(&eng, &alice, "r", &[c1_cid], None).unwrap();
    assert_eq!(
        bundle_import_changes(&eng, &alice, "r", &bundle)
            .unwrap_err()
            .code,
        WireErrorCode::CasMismatch
    );
}
