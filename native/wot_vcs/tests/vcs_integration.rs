//! Comprehensive integration tests for `wot_vcs` (`traits.rs`, `api.rs`, `sync.rs`).

use std::collections::BTreeSet;
use std::str::FromStr;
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
fn shallow_and_base_bundles_omit_shared_main_history_and_fail_cleanly_on_empty_store() {
    use wot_vcs::sync::BundleCreateOptions;

    let h1 = Harness::new(VcsConfig {
        brain_id: "brain-src".to_owned(),
        ..VcsConfig::default()
    });
    h1.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = h1.user_session("alice", 0);
    let eng1 = h1.engine();

    let h2 = Harness::new(VcsConfig {
        brain_id: "brain-dst".to_owned(),
        ..VcsConfig::default()
    });
    h2.add_user("bob", "Bob", "bob@ex.com", true);
    let bob = h2.user_session("bob", 0);
    let eng2 = h2.engine();

    // Seed shared base history on main with a large 128 KiB asset so full vs shallow differs sharply.
    let large_payload = vec![0x5Au8; 131_072];
    let c_base1 = eng1
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "assets/large.bin".into(),
                    content: Content::Bytes(large_payload.clone()),
                    executable: None,
                }],
                description: "base 1".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let cid_b1: ChangeId = c_base1.change_id.parse().unwrap();
    eng1.land(&alice, "repo", &cid_b1, Some(&c_base1.rev_id)).unwrap();

    let c_base2 = eng1
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "docs/note.txt".into(),
                    content: Content::Bytes(b"base 2 note\n".to_vec()),
                    executable: None,
                }],
                description: "base 2".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let cid_b2: ChangeId = c_base2.change_id.parse().unwrap();
    let landed_b2 = eng1.land(&alice, "repo", &cid_b2, Some(&c_base2.rev_id)).unwrap();
    let main_tip_rev = landed_b2.rev_id;

    // Replicate main@1..2 onto peer Brain 2 via sync_pull + apply, simulating shared main history.
    let pull = sync_pull(&eng1, &alice, "repo", 0, &[]).unwrap();
    for raw in &pull.objects {
        h2.store.put_obj(raw).unwrap();
    }
    let mut txn = wot_vcs::RefTxn::new(&*h2.store);
    let who = wot_vcs::principal_of(&bob);
    let main_shard = wot_store::shard_for_ref("repo", "main");
    for entry in &pull.main_entries {
        txn.advance(
            "repo",
            "main",
            entry.revision_id,
            &who,
            entry.landed_ns,
            "seed_main",
        )
        .unwrap();
        let ms_entry = wot_store::fjall_kv::MainSeqEntry {
            revision: entry.revision_id,
            tree: entry.tree_id,
            landed_ns: entry.landed_ns,
        };
        txn.batch.put(
            wot_store::KvPartition::MainSeq,
            wot_store::fjall_kv::main_seq_key(main_shard, "repo", entry.main_seq),
            ms_entry.encode(),
        );
    }
    h2.store.commit_durable(&txn.batch).unwrap();

    // Create a small 1-file change on Brain 1 atop main@2.
    let feat = eng1
        .commit(
            &alice,
            &CommitRequest {
                repo: "repo".into(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![Edit::WriteBytes {
                    path: "src/delta.rs".into(),
                    content: Content::Bytes(b"pub fn delta() -> u32 { 7 }\n".to_vec()),
                    executable: None,
                }],
                description: "small feature".into(),
                provenance: Default::default(),
            },
        )
        .unwrap();
    let feat_cid: ChangeId = feat.change_id.parse().unwrap();

    let full_bundle = bundle_create(&eng1, &alice, "repo", &[feat_cid], None).unwrap();
    let shallow_bundle = wot_vcs::sync::bundle_create_with_opts(
        &eng1,
        &alice,
        "repo",
        &[feat_cid],
        None,
        &BundleCreateOptions {
            exclude_main: true,
            base_revs: Vec::new(),
        },
    )
    .unwrap();
    let base_bundle = wot_vcs::sync::bundle_create_with_opts(
        &eng1,
        &alice,
        "repo",
        &[feat_cid],
        None,
        &BundleCreateOptions {
            exclude_main: false,
            base_revs: vec![main_tip_rev],
        },
    )
    .unwrap();

    assert!(full_bundle.len() > 128 * 1024);
    assert!(
        shallow_bundle.len() < 8 * 1024,
        "shallow bundle unexpectedly large: {} bytes vs full {} bytes",
        shallow_bundle.len(),
        full_bundle.len()
    );
    assert!(
        base_bundle.len() < 8 * 1024,
        "--base bundle unexpectedly large: {} bytes",
        base_bundle.len()
    );

    // Compact bundle imports cleanly into peer sharing main and passes strict full verify.
    let imported = bundle_import_changes(&eng2, &bob, "repo", &shallow_bundle).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].change_id, feat_cid);
    assert_eq!(
        eng2.read("repo", "src/delta.rs", &At::Rev(imported[0].rev_id), &bob)
            .unwrap()
            .bytes
            .as_slice(),
        b"pub fn delta() -> u32 { 7 }\n"
    );
    let report = wot_store::verify_pack_store(
        h2.store.as_ref(),
        &wot_store::VerifyOptions {
            full: true,
            strict: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.ok, "{:?}", report.findings);
    assert_eq!(report.error_count, 0);

    // Importing shallow bundle into an empty store lacking base history must fail with MissingObject.
    let h_empty = Harness::new(VcsConfig::default());
    h_empty.add_user("carol", "Carol", "carol@ex.com", true);
    let carol = h_empty.user_session("carol", 0);
    let err = bundle_import_changes(&h_empty.engine(), &carol, "repo", &base_bundle).unwrap_err();
    assert_eq!(err.code, WireErrorCode::MissingObject);
    assert!(err.msg.contains("requires parent revision"));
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

#[test]
fn multidir_approve_requires_every_owner_and_blocks_case_or_traversal_paths() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["carol".to_owned()],
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", false);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    h.add_user("carol", "Carol", "carol@ex.com", true);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let carol = h.user_session("carol", 0);
    let carol_agent = h.agent_session(&carol, "agent-c", DelegationGrant::full_user_grant());
    let eng = h.engine();

    let seed = commit_files(
        &eng,
        &carol,
        "mono",
        Some(ObjectId::ZERO),
        &[
            ("OWNERS", b"owners = [\"carol\"]\n"),
            ("a/OWNERS", b"owners = [\"alice\"]\ninherit = false\n"),
            ("b/OWNERS", b"owners = [\"bob\"]\ninherit = false\n"),
        ],
        "seed owners",
    )
    .unwrap();
    let seed_cid = eng.parse_change("mono", &seed.change_id).unwrap();
    eng.land(&carol, "mono", &seed_cid, Some(&seed.rev_id)).unwrap();

    // Case-folded & traversal protected paths blocked for agent and strict API validation.
    for bad_path in [".WoT/config.toml", "owners", "a/Owners", "a/../OWNERS"] {
        let code = commit_files(&eng, &carol_agent, "mono", Some(seed.rev_id), &[(bad_path, b"x")], "bad")
            .unwrap_err()
            .code;
        assert!(
            matches!(code, WireErrorCode::GrantDenied | WireErrorCode::PathInvalid),
            "unexpected code for `{bad_path}`: {code:?}"
        );
    }

    // Multi-dir change touching both `a/x.txt` and `b/y.txt`.
    let c = commit_files(
        &eng,
        &carol,
        "mono",
        Some(seed.rev_id),
        &[("a/x.txt", b"ax\n"), ("b/y.txt", b"by\n")],
        "touch both dirs",
    )
    .unwrap();
    let cid = eng.parse_change("mono", &c.change_id).unwrap();

    // Non-owner Carol cannot approve `a/` or `b/`.
    assert_eq!(
        eng.approve(&carol, "mono", &cid, &c.rev_id, Verdict::Approve)
            .unwrap_err()
            .code,
        WireErrorCode::AclDenied
    );

    // Alice approves -> only `a` is recorded; land still fails missing `b`.
    eng.approve(&alice, "mono", &cid, &c.rev_id, Verdict::Approve)
        .unwrap();
    let meta1 = read_change_meta(&*h.store, "mono", &cid).unwrap().unwrap();
    assert_eq!(meta1.approvals.len(), 1);
    assert_eq!(meta1.approvals[0].approved_dirs, vec!["a".to_owned()]);
    assert_eq!(
        eng.land(&carol, "mono", &cid, Some(&c.rev_id))
            .unwrap_err()
            .code,
        WireErrorCode::OwnersApprovalMissing
    );

    // Bob approves `b` -> now landing succeeds.
    eng.approve(&bob, "mono", &cid, &c.rev_id, Verdict::Approve)
        .unwrap();
    eng.land(&carol, "mono", &cid, Some(&c.rev_id)).unwrap();
}

#[test]
fn webauthn_session_record_and_brain_rejection() {
    use wot_model::{CborValue, IntKeyMap};
    use wot_store::KvPartition;
    use wot_vcs::{login_key_fingerprint, webauthn_cred_key, webauthn_key_fingerprint};

    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "alice@ex.com", true);
    let dir = KvPrincipalDirectory::new(&*h.store);
    let now = h.clock.now_ns();

    let cred_id = b"cred-id-1";
    let cose_pk = b"cose-pubkey-1";
    let fp = webauthn_key_fingerprint(cred_id, cose_pk);
    let cred_key = webauthn_cred_key("alice", &fp);

    let mut active_m = IntKeyMap::new();
    active_m.insert(0, CborValue::bytes(cred_id));
    active_m.insert(1, CborValue::bytes(cose_pk));
    active_m.insert(2, CborValue::uint(1));
    active_m.insert(3, CborValue::Bool(false));
    active_m.insert(4, CborValue::Bool(false));
    active_m.insert(5, CborValue::text("TouchID"));
    active_m.insert(6, CborValue::sint(now));
    h.store
        .kv_put(KvPartition::WebauthnCreds, &cred_key, &active_m.encode().unwrap())
        .unwrap();

    let rec = SessionRecord {
        principal_kind: PrincipalKind::User,
        user_id: "alice".to_owned(),
        via: vec![],
        grant: None,
        expires_ns: now + 60_000_000_000,
        revoked: false,
        login_key_fp: fp,
        login_ns: now,
        hw_flags: SK_FLAG_USER_PRESENCE,
        auth_method_u8: 1,
        channel_u8: 1,
    };
    let roundtrip = SessionRecord::decode(&rec.encode().unwrap()).unwrap();
    assert_eq!(roundtrip.auth_method_u8, 1);
    assert_eq!(roundtrip.channel_u8, 1);

    dir.put_session("tok-web-wa", &rec).unwrap();
    let stored_rec = dir
        .session(&wot_vcs::token_sha256("tok-web-wa"))
        .unwrap()
        .unwrap();
    let ctx = dir
        .session_context(&stored_rec, now + 1000)
        .expect("active webauthn cred must authenticate");
    assert_eq!(ctx.user_id, "alice");

    // Revoking the credential immediately rejects session validation.
    let mut rev_m = IntKeyMap::new();
    rev_m.insert(0, CborValue::bytes(cred_id));
    rev_m.insert(1, CborValue::bytes(cose_pk));
    rev_m.insert(2, CborValue::uint(2));
    rev_m.insert(3, CborValue::Bool(false));
    rev_m.insert(4, CborValue::Bool(true));
    rev_m.insert(5, CborValue::text("TouchID"));
    rev_m.insert(6, CborValue::sint(now));
    h.store
        .kv_put(KvPartition::WebauthnCreds, &cred_key, &rev_m.encode().unwrap())
        .unwrap();
    assert_eq!(
        dir.session_context(&stored_rec, now + 1000)
            .unwrap_err()
            .code,
        WireErrorCode::Unauthenticated
    );

    // `@brain` external session is always rejected.
    h.add_user("@brain", "Brain", "b@ex.com", true);
    let brain_rec = SessionRecord {
        principal_kind: PrincipalKind::User,
        user_id: "@brain".to_owned(),
        via: vec![],
        grant: None,
        expires_ns: now + 60_000_000_000,
        revoked: false,
        login_key_fp: login_key_fingerprint(b"key-@brain"),
        login_ns: now,
        hw_flags: 0,
        auth_method_u8: 0,
        channel_u8: 0,
    };
    dir.put_session("tok-brain", &brain_rec).unwrap();
    assert_eq!(
        dir.session_context(&brain_rec, now + 1000)
            .unwrap_err()
            .code,
        WireErrorCode::Unauthenticated
    );
}

#[test]
fn forge_threads_cas_body_attachments_review_compat_and_promote() {
    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "a@ex.com", true);
    h.add_user("bob", "Bob", "b@ex.com", false);
    let eng = h.engine();
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);

    let big_body = "B".repeat(16 * 1024);
    // 1. Metadata > 4 KiB is rejected even though Markdown body lives in CAS (no inline bloat).
    let oversized_labels: Vec<String> = (0..32).map(|i| format!("{i:02}-{}", "x".repeat(200))).collect();
    let err = eng
        .thread_create(
            &alice,
            "app",
            wot_vcs::ForgeKind::Issue,
            "Too much metadata",
            "short",
            oversized_labels,
            vec![],
            None,
            None,
            &[],
        )
        .unwrap_err();
    assert_eq!(err.code, WireErrorCode::SizeLimitExceeded);

    // 2. Stage attachment as Alice and create Issue #1 with CAS Markdown body + attachment.
    let png_bytes = b"\x89PNG\r\n\x1a\nfakepngpayload";
    let staged = eng
        .attachment_stage(&alice, "app", "shot.png", "image/png", png_bytes)
        .unwrap();
    let upload_id = staged["upload_id"].as_str().unwrap().to_owned();
    let att_id = staged["attachment_id"].as_str().unwrap().to_owned();

    // Wrong principal cannot claim Alice's lease.
    let wrong_user = eng
        .thread_create(
            &bob,
            "app",
            wot_vcs::ForgeKind::Issue,
            "Steal lease",
            "nope",
            vec![],
            vec![],
            None,
            None,
            std::slice::from_ref(&upload_id),
        )
        .unwrap_err();
    assert_eq!(wrong_user.code, WireErrorCode::LeaseRejected);

    // Alice claims lease on Issue #1.
    let t1 = eng
        .thread_create(
            &alice,
            "app",
            wot_vcs::ForgeKind::Issue,
            "First issue",
            &big_body,
            vec!["bug".to_owned()],
            vec![],
            None,
            None,
            std::slice::from_ref(&upload_id),
        )
        .unwrap();
    assert_eq!(t1["num"], 1);
    assert_eq!(t1["kind"], "issue");

    // Replaying consumed upload_id fails with LeaseRejected.
    let replay = eng
        .thread_create(
            &alice,
            "app",
            wot_vcs::ForgeKind::Issue,
            "Replay lease",
            "nope",
            vec![],
            vec![],
            None,
            None,
            &[upload_id],
        )
        .unwrap_err();
    assert_eq!(replay.code, WireErrorCode::LeaseRejected);

    // Expired lease is rejected cleanly.
    let staged_exp = eng
        .attachment_stage(&alice, "app", "exp.txt", "text/plain", b"hello")
        .unwrap();
    let exp_uid = staged_exp["upload_id"].as_str().unwrap().to_owned();
    h.clock.advance_secs(1000); // > 15m TTL
    assert_eq!(
        eng.thread_create(
            &alice,
            "app",
            wot_vcs::ForgeKind::Issue,
            "Expired upload",
            "body",
            vec![],
            vec![],
            None,
            None,
            &[exp_uid],
        )
        .unwrap_err()
        .code,
        WireErrorCode::LeaseRejected
    );

    // Independent repo numbering starts at #1 in `other`, while `app` allocates #2 cleanly.
    let other_t1 = eng
        .thread_create(
            &alice,
            "other",
            wot_vcs::ForgeKind::Issue,
            "Other repo issue",
            "body",
            vec![],
            vec![],
            None,
            None,
            &[],
        )
        .unwrap();
    assert_eq!(other_t1["num"], 1);

    let d2 = eng
        .thread_create(
            &bob,
            "app",
            wot_vcs::ForgeKind::Discussion,
            "RFC: Split UI tabs",
            "How should we structure this?",
            vec![],
            vec![],
            Some("q_and_a"),
            None,
            &[],
        )
        .unwrap();
    assert_eq!(d2["num"], 2);
    assert_eq!(d2["kind"], "discussion");

    let reply = eng
        .thread_post_create(&alice, "app", 2, "Use one storage backend and two UI tabs.", None, &[])
        .unwrap();
    assert_eq!(reply["post_seq"], 1);
    let answered = eng.thread_accept_answer(&alice, "app", 2, 1).unwrap();
    assert_eq!(answered["status"], "answered");
    assert_eq!(answered["answer_post_seq"], 1);

    // Promote Discussion #2 to Issue in place, preserving #2, UUID, and reply posts.
    let promoted = eng.thread_promote(&alice, "app", 2).unwrap();
    assert_eq!(promoted["num"], 2);
    assert_eq!(promoted["uuid"], d2["uuid"]);
    assert_eq!(promoted["kind"], "issue");
    assert_eq!(promoted["status"], "open");
    let got2 = eng.thread_get(&alice, "app", 2).unwrap();
    assert_eq!(got2["posts"].as_array().unwrap().len(), 1);

    // ReviewComments[7] + v0.3.0 backwards compatibility.
    let c1 = commit_files(&eng, &alice, "app", None, &[("README.md", b"hi\n")], "init").unwrap();
    let c1_cid = ChangeId::from_str(&c1.change_id).unwrap();
    let rev_att = eng
        .attachment_stage(&alice, "app", "trace.log", "text/plain", b"stacktrace")
        .unwrap();
    let rev_uid = rev_att["upload_id"].as_str().unwrap().to_owned();
    let rev_att_id = rev_att["attachment_id"].as_str().unwrap().to_owned();
    let _c_new = eng
        .comment_with_attachments(
            &alice,
            "app",
            &c1_cid,
            &c1.rev_id,
            Some("README.md"),
            Some(1),
            "",
            None,
            &[rev_uid],
        )
        .unwrap();

    // Inject raw v0.3.0 ReviewComments row lacking key 7.
    let old_tid = [0x22u8; 16];
    let mut old_map = wot_model::IntKeyMap::new();
    old_map.insert(0, wot_model::CborValue::bytes(c1.rev_id.as_bytes().to_vec()));
    old_map.insert(3, wot_model::CborValue::text("alice"));
    old_map.insert(4, wot_model::CborValue::text("legacy v0.3.0 comment"));
    old_map.insert(5, wot_model::CborValue::uint(0));
    old_map.insert(6, wot_model::CborValue::sint(h.clock.now_ns()));
    h.store
        .kv_put(
            wot_store::KvPartition::ReviewComments,
            &wot_store::fjall_kv::review_comments_key("app", c1_cid.as_bytes(), &old_tid, 0),
            &old_map.encode().unwrap(),
        )
        .unwrap();

    let all_threads = eng.comments(&alice, "app", &c1_cid).unwrap();
    assert_eq!(all_threads.len(), 2);
    assert!(
        all_threads
            .iter()
            .any(|t| t["comments"][0]["body"] == "legacy v0.3.0 comment" && t["comments"][0]["attachments"] == json!([]))
    );
    assert!(
        all_threads
            .iter()
            .any(|t| t["comments"][0]["attachments"].as_array().unwrap().len() == 1)
    );

    // Live purge flips both issue body and attachment tombstones.
    let t1_got = eng.thread_get(&alice, "app", 1).unwrap();
    assert_eq!(t1_got["body"].as_str().unwrap().len(), 16 * 1024);
    assert_eq!(t1_got["body_purged"], false);

    let att_oid = ObjectId::from_str(staged["blob_id"].as_str().unwrap()).unwrap();
    let rev_oid = ObjectId::from_str(rev_att["blob_id"].as_str().unwrap()).unwrap();
    let (body_oid, _) = wot_merge::write_blob_bytes(&*h.store, big_body.as_bytes()).unwrap();
    h.store.purge_blob_with_chunks(&body_oid, h.clock.now_ns()).unwrap();
    h.store.purge_blob_with_chunks(&att_oid, h.clock.now_ns()).unwrap();
    h.store.purge_blob_with_chunks(&rev_oid, h.clock.now_ns()).unwrap();

    let t1_after = eng.thread_get(&alice, "app", 1).unwrap();
    assert!(t1_after["body"].is_null());
    assert_eq!(t1_after["body_purged"], true);
    assert_eq!(t1_after["attachments"][0]["purged"], true);

    let info_after = eng.attachment_info(&alice, "app", &att_id).unwrap();
    assert_eq!(info_after["purged"], true);
    assert_eq!(
        eng.attachment_read_cas(&alice, "app", &att_id).unwrap_err().code,
        WireErrorCode::Purged
    );
    let threads_after = eng.comments(&alice, "app", &c1_cid).unwrap();
    assert!(
        threads_after.iter().any(|t| {
            t["comments"][0]["attachments"].as_array().is_some_and(|a| {
                a.len() == 1 && a[0]["attachment_id"] == rev_att_id && a[0]["purged"] == true
            })
        })
    );
}

#[test]
fn forge_resolves_auto_closes_on_land_and_agent_acls() {
    let acls = AclConfig::parse_toml(
        r#"
[groups]
dev = ["alice", "bob"]

[[repos.app.rules]]
path_prefix = ""
read = ["group:dev"]
write = ["group:dev"]

[[repos.app.rules]]
path_prefix = "secrets"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();
    let cfg = VcsConfig {
        acls,
        ..VcsConfig::default()
    };
    let h = Harness::new(cfg);
    h.add_user("alice", "Alice", "a@ex.com", true);
    h.add_user("bob", "Bob", "b@ex.com", false);
    let eng = h.engine();
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);

    // Seed main@1.
    let base = commit_files(&eng, &alice, "app", None, &[("README.md", b"v1\n")], "seed").unwrap();
    let base_cid = ChangeId::from_str(&base.change_id).unwrap();
    let _ = eng.land(&alice, "app", &base_cid, Some(&base.rev_id)).unwrap();

    // Scoped secret issue #1 + public issue #2 (resolves) + public issue #3 (references).
    let sec_att = eng
        .attachment_stage(&alice, "app", "sec.png", "image/png", b"\x89PNG\r\n\x1a\nsec")
        .unwrap();
    let sec_uid = sec_att["upload_id"].as_str().unwrap().to_owned();
    let sec_aid = sec_att["attachment_id"].as_str().unwrap().to_owned();

    eng.thread_create(
        &alice,
        "app",
        wot_vcs::ForgeKind::Issue,
        "Secret key rotation",
        "Sensitive details",
        vec![],
        vec![],
        None,
        Some("secrets/key.txt"),
        &[sec_uid],
    )
    .unwrap();
    eng.thread_create(
        &alice,
        "app",
        wot_vcs::ForgeKind::Issue,
        "Fix public bug",
        "Details",
        vec![],
        vec![],
        None,
        None,
        &[],
    )
    .unwrap();
    eng.thread_create(
        &alice,
        "app",
        wot_vcs::ForgeKind::Issue,
        "Related tracking bug",
        "Ref details",
        vec![],
        vec![],
        None,
        None,
        &[],
    )
    .unwrap();

    // Bob cannot see #1 in list, cannot read #1, cannot post on #1, cannot read secret attachment.
    let bob_list = eng.thread_list(&bob, "app", Some(wot_vcs::ForgeKind::Issue), None, None).unwrap();
    let nums: Vec<u64> = bob_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["num"].as_u64().unwrap())
        .collect();
    assert!(!nums.contains(&1));
    assert!(nums.contains(&2));
    assert!(nums.contains(&3));
    assert_eq!(eng.thread_get(&bob, "app", 1).unwrap_err().code, WireErrorCode::AclDenied);
    assert_eq!(
        eng.thread_post_create(&bob, "app", 1, "probe", None, &[]).unwrap_err().code,
        WireErrorCode::AclDenied
    );
    assert_eq!(
        eng.attachment_info(&bob, "app", &sec_aid).unwrap_err().code,
        WireErrorCode::AclDenied
    );

    // Bob commits a change; Alice commits a change to fix #2.
    let alice_chg = commit_files(&eng, &alice, "app", None, &[("README.md", b"v2\n")], "fix #2").unwrap();
    let alice_cid = ChangeId::from_str(&alice_chg.change_id).unwrap();
    let bob_chg = commit_files(&eng, &bob, "app", None, &[("README.md", b"bob\n")], "bob chg").unwrap();
    let bob_cid = ChangeId::from_str(&bob_chg.change_id).unwrap();

    // Least-privilege agent owned by Alice: only issue:read + issue:link + issue:create.
    let mut allow_link = BTreeSet::new();
    allow_link.insert("issue:read".to_owned());
    allow_link.insert("issue:link".to_owned());
    let agent_link = h.agent_session(
        &alice,
        "sess-link",
        DelegationGrant {
            repos: RepoScope::All,
            ro_prefixes: BTreeSet::from(["".to_owned()]),
            rw_prefixes: BTreeSet::new(),
            deny_prefixes: BTreeSet::new(),
            cli_allow: Some(allow_link),
            allow_owners_approval: false,
        },
    );

    // Agent cannot close, triage, call internal hook, or link Bob's change.
    assert_eq!(
        eng.api_call(
            "thread_close",
            &agent_link,
            json!({"repo": "app", "num": 2, "reason": "not_planned"}),
            &[],
        )
        .unwrap_err()
        .code,
        WireErrorCode::GrantDenied
    );
    assert_eq!(
        eng.api_call(
            "thread_edit",
            &agent_link,
            json!({"repo": "app", "num": 2, "labels": ["triage"]}),
            &[],
        )
        .unwrap_err()
        .code,
        WireErrorCode::GrantDenied
    );
    assert_eq!(
        eng.api_call(
            "forge_on_change_landed",
            &agent_link,
            json!({"repo": "app", "change_id": alice_cid.to_k_to_z(), "main_seq": 2}),
            &[],
        )
        .unwrap_err()
        .code,
        WireErrorCode::GrantDenied
    );
    assert_eq!(
        eng.api_call(
            "thread_link_change",
            &agent_link,
            json!({"repo": "app", "num": 2, "change_id": bob_cid.as_uuid(), "kind": "resolves"}),
            &[],
        )
        .unwrap_err()
        .code,
        WireErrorCode::GrantDenied
    );

    // Default-cli_allow (None) agent STILL cannot close or triage.
    let agent_default = h.agent_session(&alice, "sess-def", DelegationGrant::full_user_grant());
    assert_eq!(
        eng.thread_close(&agent_default, "app", 2, wot_vcs::CloseReason::NotPlanned)
            .unwrap_err()
            .code,
        WireErrorCode::GrantDenied
    );
    assert_eq!(
        eng.thread_promote(&agent_default, "app", 2).unwrap_err().code,
        WireErrorCode::GrantDenied
    );

    // Restricted `["status"]` agent cannot even read issues (`issue:read` denied!).
    let agent_status = h.agent_session(
        &alice,
        "sess-status",
        DelegationGrant {
            repos: RepoScope::All,
            ro_prefixes: BTreeSet::from(["".to_owned()]),
            rw_prefixes: BTreeSet::new(),
            deny_prefixes: BTreeSet::new(),
            cli_allow: Some(BTreeSet::from(["status".to_owned()])),
            allow_owners_approval: false,
        },
    );
    assert_eq!(
        eng.thread_list(&agent_status, "app", None, None, None).unwrap_err().code,
        WireErrorCode::GrantDenied
    );

    // Agent CAN link Alice's own change to #2 (`resolves`) and #3 (`references`), plus #1 (`resolves` to unlanded bob_chg by Alice).
    eng.api_call(
        "thread_link_change",
        &agent_link,
        json!({"repo": "app", "num": 2, "change_id": alice_cid.as_uuid(), "kind": "resolves"}),
        &[],
    )
    .unwrap();
    eng.api_call(
        "thread_link_change",
        &agent_link,
        json!({"repo": "app", "num": 3, "change_id": alice_cid.as_uuid(), "kind": "references"}),
        &[],
    )
    .unwrap();
    eng.thread_link_change(
        &alice,
        "app",
        1,
        &bob_cid,
        wot_vcs::ChangeEdgeKind::Resolves,
        true,
    )
    .unwrap();

    // Landing `alice_chg` auto-closes #2 (`reason: landed`), leaves #3 (`references`) & #1 (`bob_chg` unlanded) open.
    let landed = eng
        .land(&alice, "app", &alice_cid, Some(&alice_chg.rev_id))
        .unwrap();
    assert_eq!(landed.main_seq, 2);

    let g2 = eng.thread_get(&alice, "app", 2).unwrap();
    assert_eq!(g2["status"], "closed");
    assert_eq!(g2["close_reason"], "landed");
    assert!(
        g2["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["body"].as_str().unwrap_or("").contains("landing at main@2"))
    );

    assert_eq!(eng.thread_get(&alice, "app", 3).unwrap()["status"], "open");
    assert_eq!(eng.thread_get(&alice, "app", 1).unwrap()["status"], "open");

    // GC with min_gc_age_secs = 0 relies strictly on collect_all_gc_roots (no young-object grace):
    // preserves all live CAS bodies, auto-close comments, and attachments while sweeping empty genesis tree.
    let gc_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
        + 10_000_000_000;
    let roots = wot_store::collect_all_gc_roots(&*h.store).unwrap();
    let _gc_rep = h
        .store
        .gc(
            &roots,
            &wot_store::GcConfig {
                now_ns: gc_now,
                min_gc_age_secs: 0,
                compact: true,
            },
        )
        .unwrap();
    let rep = wot_store::verify_pack_store(
        &h.store,
        &wot_store::VerifyOptions {
            strict: true,
            unreachable: true,
            full: true,
            roots,
            overrides: Default::default(),
        },
    )
    .unwrap();
    assert!(rep.ok, "strict verify failed: {rep:?}");
    let g1_after_gc = eng.thread_get(&alice, "app", 1).unwrap();
    assert_eq!(g1_after_gc["body"], "Sensitive details");
    let (_, sec_bytes) = eng.attachment_read_cas(&alice, "app", &sec_aid).unwrap();
    assert_eq!(sec_bytes, b"\x89PNG\r\n\x1a\nsec");
}

#[test]
fn blame_range_slicing_and_size_limit_enforced() {
    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "a@ex.com", true);
    let eng = h.engine();
    let alice = h.user_session("alice", 0);

    let ten_lines: Vec<u8> = (1..=10).map(|i| format!("line {i}\n")).collect::<String>().into_bytes();
    let c1 = commit_files(&eng, &alice, "app", None, &[("ten.txt", &ten_lines)], "add ten lines").unwrap();
    let cid1 = eng.parse_change("app", &c1.change_id).unwrap();
    eng.land(&alice, "app", &cid1, Some(&c1.rev_id)).unwrap();

    let sliced = eng
        .blame_range("app", "ten.txt", &At::MainSeq(1), Some(3), Some(6), &alice)
        .unwrap();
    assert_eq!(
        sliced.iter().map(|l| l.line_no).collect::<Vec<_>>(),
        vec![3, 4, 5, 6]
    );

    let rpc = eng
        .api_call(
            "blame",
            &alice,
            json!({"repo": "app", "path": "ten.txt", "at": "main@1", "start_line": 4, "end_line": 5}),
            &[],
        )
        .unwrap();
    assert_eq!(rpc.data["lines"].as_array().unwrap().len(), 2);
    assert_eq!(rpc.data["lines"][0]["line_no"], 4);
    assert_eq!(rpc.data["lines"][1]["line_no"], 5);

    let span_err = eng
        .blame_range("app", "ten.txt", &At::MainSeq(1), Some(1), Some(5002), &alice)
        .unwrap_err();
    assert_eq!(span_err.code, WireErrorCode::SizeLimitExceeded);

    let oversized = vec![b'x'; 2 * 1024 * 1024 + 1];
    let c2 = commit_files(&eng, &alice, "app", Some(c1.rev_id), &[("huge.txt", &oversized)], "add >2MiB file").unwrap();
    let cid2 = eng.parse_change("app", &c2.change_id).unwrap();
    eng.land(&alice, "app", &cid2, Some(&c2.rev_id)).unwrap();

    let size_err = eng
        .blame_range("app", "huge.txt", &At::MainSeq(2), Some(1), Some(10), &alice)
        .unwrap_err();
    assert_eq!(size_err.code, WireErrorCode::SizeLimitExceeded);
}

#[test]
fn s3_external_media_metadata_acl_rewrap_purge_reaper_and_gc_isolation() {
    let acls = wot_derived::AclConfig::parse_toml(
        r#"
[groups]
dev = ["alice", "bob"]

[[repos.app.rules]]
path_prefix = ""
read = ["group:dev"]
write = ["group:dev"]

[[repos.app.rules]]
path_prefix = "secrets"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();
    let cfg = VcsConfig {
        acls,
        ..VcsConfig::default()
    };
    let h = Harness::new(cfg);
    h.add_user("alice", "Alice", "a@ex.com", true);
    h.add_user("bob", "Bob", "b@ex.com", false);
    let eng = h.engine();
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let bob_agent = h.agent_session(
        &bob,
        "agent-1",
        DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["app".to_owned()])),
            ro_prefixes: BTreeSet::from([String::new()]),
            rw_prefixes: BTreeSet::from(["src".to_owned()]),
            deny_prefixes: BTreeSet::new(),
            cli_allow: None,
            allow_owners_approval: false,
        },
    );

    // 1. Stage & complete an S3 attachment (blob_id = None), attach to secret-scoped issue.
    let staged = eng
        .attachment_s3_stage(
            &alice,
            "app",
            "secret-vid.mp4",
            "video/mp4",
            512 * 1024 * 1024,
            Some(&"aa".repeat(32)),
            None,
            Some("wot-attachments/"),
            None,
        )
        .unwrap();
    assert_eq!(staged["storage_kind"], "s3");
    let att_id = staged["attachment_id"].as_str().unwrap().to_owned();
    let upload_id = staged["upload_id"].as_str().unwrap().to_owned();
    assert!(staged["s3_key"].as_str().unwrap().starts_with("wot-attachments/enc/"));

    // Fake CBOR S3EncMeta map `{0: 1}` (kek_id = 1) -> 0xa1 0x00 0x01.
    let meta_v1 = [0xa1u8, 0x00, 0x01];
    let completed = eng
        .attachment_s3_complete(
            &alice,
            "app",
            &att_id,
            512 * 1024 * 1024,
            Some(&"bb".repeat(32)),
            &meta_v1,
        )
        .unwrap();
    assert_eq!(completed["byte_len"], 512 * 1024 * 1024);

    eng.thread_create(
        &alice,
        "app",
        wot_vcs::ForgeKind::Issue,
        "Large S3 crash recording",
        "Video trace attached",
        vec![],
        vec![],
        None,
        Some("secrets/key.txt"),
        &[upload_id],
    )
    .unwrap();

    // 2. Public info exposes storage_kind + s3_key without wrapped DEKs; ACL enforces read access.
    let info = eng.attachment_info(&alice, "app", &att_id).unwrap();
    assert_eq!(info["storage_kind"], "s3");
    assert!(info.get("s3_enc_meta_b64").is_none());
    let read_ok = eng.attachment_s3_read_meta(&alice, "app", &att_id).unwrap();
    assert!(read_ok.get("s3_enc_meta_b64").is_some());
    assert_eq!(
        eng.attachment_s3_read_meta(&bob, "app", &att_id).unwrap_err().code,
        WireErrorCode::AclDenied
    );

    // 3. GC roots and strict verify completely ignore S3 records (`blob_id = None`).
    let roots = wot_store::collect_all_gc_roots(&*h.store).unwrap();
    let rep = wot_store::verify_pack_store(
        &h.store,
        &wot_store::VerifyOptions {
            strict: true,
            unreachable: true,
            full: true,
            roots,
            overrides: Default::default(),
        },
    )
    .unwrap();
    assert!(rep.ok, "verify failed on S3 ExternalMediaRecord: {rep:?}");

    // 4. Agents and non-owners are strictly refused on S3 admin/purge ops.
    assert_eq!(
        eng.attachment_s3_list_deks(&bob_agent, None).unwrap_err().code,
        WireErrorCode::UserSessionRequired
    );
    assert_eq!(
        eng.attachment_s3_purge(&bob_agent, "app", &att_id, None).unwrap_err().code,
        WireErrorCode::UserSessionRequired
    );
    assert_eq!(
        eng.attachment_s3_list_deks(&bob, None).unwrap_err().code,
        WireErrorCode::AclDenied
    );

    // 5. KEK list + rewrap updates S3EncMeta (`kek_id: 1 -> 2`).
    let deks = eng.attachment_s3_list_deks(&alice, Some(1)).unwrap();
    assert_eq!(deks["items"].as_array().unwrap().len(), 1);
    let meta_v2 = [0xa1u8, 0x00, 0x02];
    eng.attachment_s3_rewrap(&alice, "app", &att_id, &meta_v2).unwrap();
    assert!(eng.attachment_s3_list_deks(&alice, Some(1)).unwrap()["items"].as_array().unwrap().is_empty());
    assert_eq!(eng.attachment_s3_list_deks(&alice, Some(2)).unwrap()["items"].as_array().unwrap().len(), 1);

    // 6. Crypto-shredding purge destroys s3_enc_meta & populates [0x04] outbox.
    let purged = eng.attachment_s3_purge(&alice, "app", &att_id, None).unwrap();
    assert_eq!(purged["purged"], true);
    assert_eq!(
        eng.attachment_s3_read_meta(&alice, "app", &att_id).unwrap_err().code,
        WireErrorCode::Purged
    );
    let outbox = eng.attachment_s3_purge_outbox_list(&alice).unwrap();
    assert_eq!(outbox["items"].as_array().unwrap().len(), 1);
    eng.attachment_s3_purge_outbox_ack(&alice, "app", &att_id).unwrap();
    assert!(eng.attachment_s3_purge_outbox_list(&alice).unwrap()["items"].as_array().unwrap().is_empty());

    // 7. Orphan reaper sweeps pending S3 uploads past TTL + 45m grace (> 1h).
    let orphan = eng
        .attachment_s3_stage(&alice, "app", "orphan.bin", "application/octet-stream", 1024, None, None, None, None)
        .unwrap();
    let orphan_id = orphan["attachment_id"].as_str().unwrap().to_owned();
    assert!(eng.attachment_s3_reap_orphans(&alice, None).unwrap()["reaped"].as_array().unwrap().is_empty());
    h.clock.advance_secs(3700);
    let reaped = eng.attachment_s3_reap_orphans(&alice, None).unwrap();
    assert_eq!(reaped["reaped"].as_array().unwrap().len(), 1);
    assert_eq!(reaped["reaped"][0]["attachment_id"], orphan_id);
    assert_eq!(eng.attachment_s3_purge_outbox_list(&alice).unwrap()["items"].as_array().unwrap().len(), 1);
}

/// A sender can compute the checksum over any body, so the checks behind it must refuse damage
/// without a panic. Damage must never yield a change marked as verified, or move `main`.
#[test]
fn damaged_bundles_with_a_valid_checksum_are_refused_or_unverified() {
    let key = SigningKey::from_bytes(&[5; 32]);
    let source = Harness::new(VcsConfig { brain_id: "one".to_owned(), ..VcsConfig::default() });
    source.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = source.user_session("alice", 0);
    let eng = source.engine();
    let commit = eng
        .api_call(
            "commit",
            &alice,
            json!({"repo": "repo", "description": "add a file", "edits": [
                {"kind": "write_bytes", "path": "src/a.txt", "total_bytes": 3},
            ]}),
            b"abc",
        )
        .unwrap();
    let change = eng.parse_change("repo", commit.data["change_id"].as_str().unwrap()).unwrap();
    let bundle = bundle_create(&eng, &alice, "repo", &[change], Some(&key)).unwrap();

    let target = Harness::new(VcsConfig {
        brain_id: "two".to_owned(),
        trusted_bundle_brains: vec![TrustedBrain {
            brain_id: "one".to_owned(),
            pubkey: key.verifying_key().to_bytes(),
        }],
        ..VcsConfig::default()
    });
    target.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = target.user_session("alice", 0);
    let eng = target.engine();
    let body = &bundle[..bundle.len() - 32];
    for at in 8..body.len() {
        for value in [0x00, 0xff, body[at] ^ 0x01] {
            if body[at] == value {
                continue;
            }
            let mut damaged = body.to_vec();
            damaged[at] = value;
            let root = blake3::hash(&damaged);
            damaged.extend_from_slice(root.as_bytes());
            if let Ok(done) = bundle_import_changes(&eng, &alice, "repo", &damaged) {
                assert!(done.iter().all(|c| !c.imported_from.verified), "damage at byte {at}");
            }
        }
    }
    assert!(wot_vcs::main_tip(&*target.store, "repo").unwrap().is_none());
    let done = bundle_import_changes(&eng, &alice, "repo", &bundle).unwrap();
    assert!(done[0].imported_from.verified, "the undamaged bundle still verifies");
}

struct WriteCountingStore<'a> {
    inner: &'a dyn StoreBackend,
    obj_writes: std::sync::atomic::AtomicUsize,
    kv_writes: std::sync::atomic::AtomicUsize,
}

impl<'a> WriteCountingStore<'a> {
    fn new(inner: &'a dyn StoreBackend) -> Self {
        Self {
            inner,
            obj_writes: std::sync::atomic::AtomicUsize::new(0),
            kv_writes: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn total_writes(&self) -> usize {
        self.obj_writes.load(std::sync::atomic::Ordering::SeqCst)
            + self.kv_writes.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl StoreBackend for WriteCountingStore<'_> {
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, wot_store::StoreError> {
        self.obj_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put_obj(bytes)
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, wot_store::StoreError> {
        self.inner.get_obj(id)
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, wot_store::StoreError> {
        self.inner.has_obj(id)
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, wot_store::StoreError> {
        self.obj_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.delete_obj(id)
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, wot_store::StoreError> {
        self.inner.list_ids()
    }

    fn kv_get(
        &self,
        partition: wot_store::KvPartition,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, wot_store::StoreError> {
        self.inner.kv_get(partition, key)
    }

    fn kv_put(
        &self,
        partition: wot_store::KvPartition,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), wot_store::StoreError> {
        self.kv_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.kv_put(partition, key, value)
    }

    fn kv_delete(
        &self,
        partition: wot_store::KvPartition,
        key: &[u8],
    ) -> Result<bool, wot_store::StoreError> {
        self.kv_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.kv_delete(partition, key)
    }

    fn kv_cas(
        &self,
        partition: wot_store::KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), wot_store::StoreError> {
        self.kv_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.kv_cas(partition, key, expected, new_value)
    }

    fn kv_prefix_scan(
        &self,
        partition: wot_store::KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<wot_store::KvEntry>, wot_store::StoreError> {
        self.inner.kv_prefix_scan(partition, prefix)
    }

    fn kv_write_batch(&self, batch: wot_store::WriteBatch) -> Result<(), wot_store::StoreError> {
        self.kv_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.kv_write_batch(batch)
    }
}

#[test]
fn read_only_overlay_performs_zero_store_writes_across_all_read_apis() {
    assert_eq!(wot_vcs::DERIVED_KIND_CHECK_RUNS, wot_derived::DERIVED_KIND_CHECK_RUNS);

    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = h.user_session("alice", 0);
    let eng = h.engine();

    let c1 = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "r".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "src/base.rs".to_owned(),
                        content: Content::Bytes(b"pub fn base_fn() {}\n".to_vec()),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: "src/remove_me.rs".to_owned(),
                        content: Content::Bytes(b"pub fn removed_fn() {}\n".to_vec()),
                        executable: Some(false),
                    },
                ],
                description: "seed".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap();
    let cid1 = eng.parse_change("r", &c1.change_id).unwrap();
    let landed = eng.land(&alice, "r", &cid1, None).unwrap();

    // Seed dirty `WsRec` key `5` with inline upsert, nested virtual directory addition, and deletion tombstone.
    let mut up_entry = wot_model::IntKeyMap::new();
    up_entry.insert(0, wot_model::CborValue::uint(0));
    up_entry.insert(
        1,
        wot_model::CborValue::bytes(b"pub fn overlay_fn() {}\n".to_vec()),
    );
    let mut exec_entry = wot_model::IntKeyMap::new();
    exec_entry.insert(0, wot_model::CborValue::uint(1));
    exec_entry.insert(
        1,
        wot_model::CborValue::bytes(b"#!/bin/sh\necho hi\n".to_vec()),
    );
    let mut del_entry = wot_model::IntKeyMap::new();
    del_entry.insert(0, wot_model::CborValue::uint(255));

    let mut ws_map = wot_model::IntKeyMap::new();
    ws_map.insert(0, wot_model::CborValue::text("r"));
    ws_map.insert(1, wot_model::CborValue::uint(0));
    ws_map.insert(2, wot_model::CborValue::bytes(cid1.as_bytes().to_vec()));
    ws_map.insert(3, wot_model::CborValue::bytes(landed.rev_id.as_bytes().to_vec()));
    ws_map.insert(
        5,
        wot_model::CborValue::Map(vec![
            (wot_model::CborValue::text("src/base.rs"), up_entry.into_value()),
            (wot_model::CborValue::text("scripts/nested_run.sh"), exec_entry.into_value()),
            (wot_model::CborValue::text("src/remove_me.rs"), del_entry.into_value()),
        ]),
    );
    h.store
        .kv_put(
            wot_store::KvPartition::WsRec,
            &wot_store::fjall_kv::ws_rec_key("ws-ro"),
            &ws_map.encode().unwrap(),
        )
        .unwrap();

    let spy = WriteCountingStore::new(&*h.store);
    let ro_eng = WotVcsEngine::new(&spy, h.cfg.clone())
        .with_clock(h.clock.clone())
        .with_read_only(true);

    let ws_at = At::Ws("ws-ro".to_owned());
    // Empty `main@0`, `read`, `list`, `stat`, `diff`, `blame`, `search`, `symbols` must perform ZERO store writes!
    assert!(ro_eng.list("r", "", &At::MainSeq(0), &alice).unwrap().is_empty());
    assert!(ro_eng.list("embed_empty", "", &At::MainTip, &alice).unwrap().is_empty());

    let rv = ro_eng.read("r", "src/base.rs", &ws_at, &alice).unwrap();
    assert_eq!(rv.bytes, b"pub fn overlay_fn() {}\n");
    assert!(ro_eng.read("r", "src/remove_me.rs", &ws_at, &alice).is_err());

    let sv = ro_eng.stat("r", "scripts/nested_run.sh", &ws_at, &alice).unwrap();
    assert!(sv.executable);
    assert_eq!(sv.size, 18);

    let root_list = ro_eng.list("r", "", &ws_at, &alice).unwrap();
    assert_eq!(
        root_list.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["scripts", "src"]
    );
    let src_list = ro_eng.list("r", "src", &ws_at, &alice).unwrap();
    assert_eq!(
        src_list.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["base.rs"]
    );

    let diff = ro_eng.diff("r", &At::MainSeq(1), &ws_at, None, &alice).unwrap();
    assert_eq!(diff.len(), 3);

    let blame = ro_eng.blame("r", "src/base.rs", &At::MainSeq(1), &alice).unwrap();
    assert_eq!(blame.len(), 1);
    assert!(ro_eng.blame("r", "src/remove_me.rs", &ws_at, &alice).is_err());

    let search_hits = ro_eng.search("r", "overlay_fn", &ws_at, None, &alice).unwrap();
    assert_eq!(search_hits.len(), 1);

    let sym_hits = ro_eng.symbols("r", "overlay_fn", &ws_at, &alice).unwrap();
    assert_eq!(sym_hits.len(), 1);
    assert!(ro_eng.symbols("r", "base_fn", &ws_at, &alice).unwrap().is_empty());
    assert!(ro_eng.symbols("r", "removed_fn", &ws_at, &alice).unwrap().is_empty());

    let cold_main_syms = ro_eng.symbols("r", "base_fn", &At::MainSeq(1), &alice).unwrap();
    assert_eq!(cold_main_syms.len(), 1);

    assert_eq!(
        spy.total_writes(),
        0,
        "read operations over ReadOnlyOverlay and read_only engine must perform 0 object or KV writes"
    );
}

#[test]
fn symbols_and_glob_search_enforce_pre_counting_acl_and_grant_filters() {
    let acls = AclConfig::parse_toml(
        r#"
[[repos.app.rules]]
path_prefix = "crates/public/"
read = ["alice", "bob"]
write = ["alice"]

[[repos.app.rules]]
path_prefix = "crates/secret/"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();
    let h = Harness::new(VcsConfig {
        acls,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    h.add_user("bob", "Bob", "bob@ex.com", false);
    let alice = h.user_session("alice", 0);
    let bob = h.user_session("bob", 0);
    let restricted_agent = h.agent_session(
        &alice,
        "pub-only-agent",
        DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["app".to_owned()])),
            ro_prefixes: BTreeSet::from(["crates/public".to_owned()]),
            rw_prefixes: BTreeSet::new(),
            allow_owners_approval: false,
            ..DelegationGrant::full_user_grant()
        },
    );

    let eng = h.engine();
    let c = eng
        .commit(
            &alice,
            &CommitRequest {
                repo: "app".to_owned(),
                base_rev: None,
                change_id: None,
                expected_change_rev: None,
                edits: vec![
                    Edit::WriteBytes {
                        path: "crates/secret/src/lib.rs".to_owned(),
                        content: Content::Bytes(
                            b"pub struct VaultSecret {}\n// needle_glob_match\n".to_vec(),
                        ),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: "crates/public/src/lib.rs".to_owned(),
                        content: Content::Bytes(
                            b"pub fn use_vault() {\n    let _v: VaultSecret;\n    VaultSecret();\n}\n// needle_glob_match\n"
                                .to_vec(),
                        ),
                        executable: Some(false),
                    },
                    Edit::WriteBytes {
                        path: "crates/public/tests/it.rs".to_owned(),
                        content: Content::Bytes(b"// needle_glob_match\n".to_vec()),
                        executable: Some(false),
                    },
                ],
                description: "seed app".to_owned(),
                provenance: Provenance::default(),
            },
        )
        .unwrap();
    let cid = eng.parse_change("app", &c.change_id).unwrap();
    eng.land(&alice, "app", &cid, None).unwrap();

    // 1. Pre-counting Grant + ACL enforcement in `WotVcsEngine::symbols`:
    //    Even though `alice` owns `restricted_agent`, the agent's narrow grant (`crates/public`)
    //    is enforced BEFORE Pass 1 & Pass 2, so `VaultSecret` never resolves to `crates/secret/src/lib.rs`.
    let agent_syms = eng
        .symbols("app", "VaultSecret", &At::MainSeq(1), &restricted_agent)
        .unwrap();
    assert_eq!(agent_syms.len(), 1);
    assert_eq!(agent_syms[0].path, "crates/public/src/lib.rs");
    assert_eq!(agent_syms[0].symbol, "wot rust external VaultSecret#");
    assert_eq!(agent_syms[0].kind, wot_derived::SymbolKind::Unknown);

    // `alice` herself sees both definition and resolved struct reference; `bob` still sees zero leakage!
    let alice_syms = eng.symbols("app", "VaultSecret", &At::MainSeq(1), &alice).unwrap();
    assert!(alice_syms.iter().any(|s| s.path == "crates/secret/src/lib.rs"));

    let bob_syms = eng.symbols("app", "VaultSecret", &At::MainSeq(1), &bob).unwrap();
    assert_eq!(bob_syms.len(), 1);
    assert_eq!(bob_syms[0].symbol, "wot rust external VaultSecret#");
    assert_eq!(bob_syms[0].kind, wot_derived::SymbolKind::Unknown);

    // 2. Glob validation (`norm_filter_glob`) and `search.paths` glob filtering with pre-counting ACLs:
    let glob_filter = vec!["crates/*/src/*.rs".to_owned()];
    let bob_out = eng
        .search_bounded(
            "app",
            "needle_glob_match",
            &At::MainSeq(1),
            Some(&glob_filter),
            Some(1),
            &bob,
        )
        .unwrap();
    assert_eq!(bob_out.hits.len(), 1);
    assert_eq!(bob_out.hits[0].path, "crates/public/src/lib.rs");
    assert_eq!(bob_out.total_hits, 1);
    assert!(
        !bob_out.truncated,
        "denied crates/secret/src/lib.rs must be excluded pre-counting so limit=1 is not truncated"
    );

    let brace_filter = vec!["crates/*/src/*.{rs,ts}".to_owned()];
    let agent_out = eng
        .search_bounded(
            "app",
            "needle_glob_match",
            &At::MainSeq(1),
            Some(&brace_filter),
            Some(1),
            &restricted_agent,
        )
        .unwrap();
    assert_eq!(agent_out.hits.len(), 1);
    assert_eq!(agent_out.total_hits, 1);
    assert!(!agent_out.truncated);

    // Invalid globs & traversal segments must fail with `PathInvalid`.
    for bad_glob in [
        "/crates/*.rs",
        "../secret/*.rs",
        "crates/../secret/*.rs",
        "crates/{..,public}/src/*.rs",
        r"crates\*\src\*.rs",
        "crates/\0/*.rs",
        "crates/[unclosed/*.rs",
        ".git/config",
    ] {
        let err = eng
            .search(
                "app",
                "needle_glob_match",
                &At::MainSeq(1),
                Some(&[bad_glob.to_owned()]),
                &alice,
            )
            .unwrap_err();
        assert_eq!(
            err.code,
            WireErrorCode::PathInvalid,
            "expected PathInvalid for `{bad_glob}`, got {err:?}"
        );
    }
}

#[test]
fn v2_search_and_symbols_extended_features_and_purged_safety() {
    let h = Harness::new(VcsConfig {
        brain_owners: vec!["alice".to_owned()],
        derive_fence_timeout_ms: 5,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@ex.com", true);
    let alice = h.user_session("alice", 0);
    let eng = h.engine();

    let c1 = commit_files(
        &eng,
        &alice,
        "app",
        Some(ObjectId::ZERO),
        &[
            (
                "crates/alpha/src/lib.rs",
                b"pub struct AlphaConfig {\n    pub port: u16,\n}\npub fn alpha_init(cfg: &AlphaConfig) -> u16 {\n    let _x = \"foo(bar)+[0]\";\n    cfg.port\n}\npub fn alpha_run() {\n    let _a = \"needle_page_hit\";\n    let _b = \"needle_page_hit\";\n}\n",
            ),
            (
                "crates/beta/src/lib.rs",
                b"pub fn beta_step() {\n    let _c = \"needle_page_hit\";\n    let _d = \"foo(bar)+[0]\";\n    alpha_init();\n}\n",
            ),
            (
                "crates/beta/tests/it.rs",
                b"pub fn beta_test() {\n    let _t = \"needle_page_hit\";\n}\n",
            ),
        ],
        "seed alpha and beta",
    )
    .unwrap();
    let cid1 = eng.parse_change("app", &c1.change_id).unwrap();
    let land1 = eng.land(&alice, "app", &cid1, Some(&c1.rev_id)).unwrap();
    wot_derived::derive_step(&*h.store, "app", 1).unwrap();

    // 1. `search` with `fixed_strings: true` escapes regex metacharacters cleanly.
    let fixed_rep = eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "app",
                "regex": "foo(bar)+[0]",
                "at": "main@1",
                "fixed_strings": true
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(fixed_rep["schema_version"], 1);
    assert_eq!(fixed_rep["repo"], "app");
    assert_eq!(fixed_rep["coverage"], "full");
    assert_eq!(fixed_rep["index_tier"], "trigram");
    assert_eq!(fixed_rep["radar_status"], "ok");
    assert_eq!(fixed_rep["indexed"], true);
    assert_eq!(fixed_rep["total_hits"], 2);
    assert_eq!(fixed_rep["hits"].as_array().unwrap().len(), 2);
    let actual_bytes = serde_json::to_string(&fixed_rep).unwrap().len() as u64;
    assert_eq!(fixed_rep["bytes_returned"].as_u64().unwrap(), actual_bytes);

    // 2. `search` cursor + limit pagination over deterministic sorted hits.
    let page1 = eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "app",
                "regex": "needle_page_hit",
                "at": "main@1",
                "limit": 2
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(page1["total_hits"], 4);
    assert_eq!(page1["hits"].as_array().unwrap().len(), 2);
    assert_eq!(page1["truncated"], true);
    assert_eq!(page1["truncation_reason"], "limit");
    assert_eq!(page1["next_cursor"], "2");
    assert!(page1["next_cmd"].as_str().unwrap().contains("--cursor 2"));

    let page2 = eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "app",
                "regex": "needle_page_hit",
                "at": "main@1",
                "limit": 2,
                "cursor": "2"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(page2["total_hits"], 4);
    assert_eq!(page2["hits"].as_array().unwrap().len(), 2);
    assert_eq!(page2["truncated"], false);
    assert!(page2["next_cursor"].is_null());

    // 3. Empty search returns Ok with `hits: []`.
    let empty_rep = eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "app",
                "regex": "no_such_pattern_xyz",
                "at": "main@1"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(empty_rep["hits"].as_array().unwrap().len(), 0);
    assert_eq!(empty_rep["total_hits"], 0);
    assert_eq!(empty_rep["truncated"], false);

    // 4. `At::Ws` live overlay in memory with `read_only = true` (zero writes!).
    let mut ov_new = wot_model::IntKeyMap::new();
    ov_new.insert(0, wot_model::CborValue::uint(0));
    ov_new.insert(
        1,
        wot_model::CborValue::bytes(b"pub fn ws_dirty_symbol() { let _z = \"ws_live_needle\"; }\n".to_vec()),
    );
    let mut ov_del = wot_model::IntKeyMap::new();
    ov_del.insert(0, wot_model::CborValue::uint(2)); // tombstone
    let mut ws = wot_model::IntKeyMap::new();
    ws.insert(0, wot_model::CborValue::text("app"));
    ws.insert(1, wot_model::CborValue::uint(0));
    ws.insert(3, wot_model::CborValue::bytes(land1.rev_id.as_bytes().to_vec()));
    ws.insert(
        5,
        wot_model::CborValue::Map(vec![
            (wot_model::CborValue::text("crates/alpha/src/dirty.rs"), ov_new.into_value()),
            (wot_model::CborValue::text("crates/beta/tests/it.rs"), ov_del.into_value()),
        ]),
    );
    h.store
        .kv_put(wot_store::KvPartition::WsRec, b"ws-search", &ws.encode().unwrap())
        .unwrap();

    let ro_eng = h.engine().with_read_only(true);
    let objs_before = h.store.list_ids().unwrap();
    let ws_search = ro_eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "app",
                "regex": "ws_live_needle",
                "at": "ws:ws-search"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(ws_search["total_hits"], 1);
    assert_eq!(ws_search["hits"][0]["path"], "crates/alpha/src/dirty.rs");
    // Tombstoned file must not appear in `ws:ws-search`.
    let ws_tomb = ro_eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "app",
                "regex": "needle_page_hit",
                "at": "ws:ws-search"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert!(
        !ws_tomb["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["path"] == "crates/beta/tests/it.rs"),
        "tombstoned file must be excluded from ws overlay search"
    );
    assert_eq!(h.store.list_ids().unwrap(), objs_before, "read-only ws search wrote objects");

    // 5. `symbols`: `--prefix`, `--kind`, `--role`, glob `--path`, and CAS signature hydration.
    let sym_prefix = eng
        .api_call(
            "symbols",
            &alice,
            json!({
                "repo": "app",
                "name": "alpha_",
                "at": "main@1",
                "prefix": true,
                "kind": "function",
                "role": "def",
                "paths": ["crates/*/src/*.rs"]
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(sym_prefix["schema_version"], 1);
    let syms = sym_prefix["symbols"].as_array().unwrap();
    assert_eq!(syms.len(), 2, "expected alpha_init and alpha_run, got {syms:?}");
    assert!(
        syms.iter()
            .any(|s| s["name"] == "alpha_init" && s["signature"].as_str().unwrap_or("").contains("pub fn alpha_init")),
        "expected lazy CAS signature hydration on alpha_init: {syms:?}"
    );

    // 6. `StoreError::Purged` safety on lazy signature hydration:
    //    Persist SCIP index first, then purge `crates/alpha/src/lib.rs` blob directly in store;
    //    `symbols` must still return Ok without crashing on `StoreError::Purged`.
    let tree_obj = h.store.get_model_object(&land1.tree_id).unwrap();
    let _ = eng.symbols("app", "alpha_init", &At::MainSeq(1), &alice).unwrap();
    let alpha_blob_id = {
        let WotObject::Tree(root_t) = tree_obj else { panic!("tree") };
        let crates_id = match root_t.entries.iter().find(|e| e.name == b"crates").unwrap().id {
            EntryId::Wot(id) => id,
            _ => panic!("crates"),
        };
        let WotObject::Tree(ct) = h.store.get_model_object(&crates_id).unwrap() else { panic!() };
        let alpha_id = match ct.entries.iter().find(|e| e.name == b"alpha").unwrap().id {
            EntryId::Wot(id) => id,
            _ => panic!("alpha"),
        };
        let WotObject::Tree(at_t) = h.store.get_model_object(&alpha_id).unwrap() else { panic!() };
        let src_id = match at_t.entries.iter().find(|e| e.name == b"src").unwrap().id {
            EntryId::Wot(id) => id,
            _ => panic!("src"),
        };
        let WotObject::Tree(st) = h.store.get_model_object(&src_id).unwrap() else { panic!() };
        match st.entries.iter().find(|e| e.name == b"lib.rs").unwrap().id {
            EntryId::Wot(id) => id,
            _ => panic!("lib.rs"),
        }
    };
    h.store.purge_blob_with_chunks(&alpha_blob_id, 999).unwrap();

    let after_purge = ro_eng
        .api_call(
            "symbols",
            &alice,
            json!({
                "repo": "app",
                "name": "alpha_init",
                "at": "main@1",
                "role": "def"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(after_purge["schema_version"], 1);
    let post_syms = after_purge["symbols"].as_array().unwrap();
    assert!(!post_syms.is_empty());
    assert!(
        post_syms[0].get("signature").is_none() || post_syms[0]["signature"].is_null(),
        "purged blob signature must omit cleanly without crashing"
    );
}

#[test]
fn v2_map_impact_scip_invalidation_acl_zero_leak_and_check_dry_run() {
    let acls = AclConfig::parse_toml(
        r#"
[groups]
eng = ["alice", "bob"]

[[repos.mono.rules]]
path_prefix = ""
read = ["group:eng"]
write = ["group:eng"]

[[repos.mono.rules]]
path_prefix = "denied"
read = ["alice"]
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
    let ro_agent = h.agent_session(
        &alice,
        "ro-agent",
        DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["mono".to_owned()])),
            ro_prefixes: BTreeSet::from([String::new()]),
            rw_prefixes: BTreeSet::new(),
            deny_prefixes: BTreeSet::new(),
            cli_allow: None,
            allow_owners_approval: false,
        },
    );

    let exec = Arc::new(RecordingCheckExec {
        seen_checks: Mutex::new(Vec::new()),
        pass: true,
        with_diagnostic_on: None,
        store: h.store.clone(),
    });
    let eng = h.engine().with_check_executor(exec.clone());

    // Landing 1: multi-crate workspace + non-manifest `apps/` Erlang dir + OWNERS + check + `public/A -> denied/H -> public/B`.
    let root_cargo = br#"[workspace]
members = ["crates/core", "crates/app"]
"#;
    let core_cargo = br#"[package]
name = "core"
version = "0.1.0"
"#;
    let app_cargo = br#"[package]
name = "app"
version = "0.1.0"

[dependencies]
core = { path = "../core" }
"#;
    let check_toml = br#"name = "core-test"
kind = "test"
cmd = ["cargo", "test", "-p", "core"]
inputs = ["crates/core/**"]
package_adapter = "cargo"
"#;

    let c1 = commit_files(
        &eng,
        &alice,
        "mono",
        Some(ObjectId::ZERO),
        &[
            ("Cargo.toml", root_cargo),
            ("OWNERS", b"owners = [\"alice\"]\n"),
            (".wot/checks/core-test.toml", check_toml),
            ("crates/core/Cargo.toml", core_cargo),
            (
                "crates/core/src/lib.rs",
                b"pub fn core_leaf() -> u32 { 42 }\n",
            ),
            ("crates/app/Cargo.toml", app_cargo),
            (
                "crates/app/src/lib.rs",
                b"use core::core_leaf;\npub fn app_entry() -> u32 { core_leaf() }\n",
            ),
            ("apps/wot_api/src/srv.erl", b"-module(srv).\n-export([start/0]).\nstart() -> ok.\n"),
            // ACL chain: `public/a.rs` calls `bridge_hidden()` in `denied/h.rs`, which calls `pub_target()` in `public/b.rs`.
            (
                "public/b.rs",
                b"pub fn pub_target() -> i32 { 1 }\n",
            ),
            (
                "denied/h.rs",
                b"use crate::public::b::pub_target;\npub fn bridge_hidden() -> i32 { pub_target() }\n",
            ),
            (
                "public/a.rs",
                b"use crate::denied::h::bridge_hidden;\npub fn pub_caller() -> i32 { bridge_hidden() }\n",
            ),
        ],
        "initial mono",
    )
    .unwrap();
    let cid1 = eng.parse_change("mono", &c1.change_id).unwrap();
    let land1 = eng.land(&alice, "mono", &cid1, Some(&c1.rev_id)).unwrap();
    wot_derived::derive_step(&*h.store, "mono", 1).unwrap();

    // Landing 2: add a new directory `web/` for `--compare` structural diff.
    let c2 = commit_files(
        &eng,
        &alice,
        "mono",
        Some(land1.rev_id),
        &[("web/app.ts", b"export function render(): void {}\n")],
        "add web dir",
    )
    .unwrap();
    let cid2 = eng.parse_change("mono", &c2.change_id).unwrap();
    let land2 = eng.land(&alice, "mono", &cid2, Some(&c2.rev_id)).unwrap();
    wot_derived::derive_step(&*h.store, "mono", 2).unwrap();

    // 1. `map` (`brief` vs `standard`, `DirLanguageCensus`, `compare`, ACL filter, depth > 6 -> PathInvalid).
    let map_brief = eng
        .api_call(
            "map",
            &bob,
            json!({
                "repo": "mono",
                "at": "main@2",
                "detail": "brief",
                "compare": "main@1"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(map_brief["schema_version"], 1);
    let dirs = map_brief["directories"].as_array().unwrap();
    assert!(
        dirs.iter().any(|d| d["dir"].as_str().unwrap_or("").starts_with("apps")),
        "expected DirLanguageCensus to surface non-manifest apps/ dir: {dirs:?}"
    );
    assert!(
        !dirs.iter().any(|d| d["dir"].as_str().unwrap_or("").starts_with("denied")),
        "ACL-denied directory must never appear in bob's map: {dirs:?}"
    );
    let cmp_added_dirs = map_brief["compare_diff"]["added_dirs"].as_array().unwrap();
    assert!(
        cmp_added_dirs.iter().any(|d| d.as_str() == Some("web")),
        "expected compare_diff to report added web dir: {:?}",
        map_brief["compare_diff"]
    );

    let map_std = eng
        .api_call(
            "map",
            &alice,
            json!({
                "repo": "mono",
                "at": "main@2",
                "detail": "standard"
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(map_std["schema_version"], 1);
    assert!(map_std["packages"].as_array().unwrap().len() >= 2);

    let bad_map_depth = eng
        .api_call(
            "map",
            &alice,
            json!({"repo": "mono", "at": "main@2", "depth": 7}),
            &[],
        )
        .unwrap_err();
    assert_eq!(bad_map_depth.code, WireErrorCode::PathInvalid);
    assert!(bad_map_depth.msg.contains("Run: wot inspect --map --depth 6"));

    // 2. `impact`: `public/A -> denied/H -> public/B` zero-leak invariant!
    let bob_impact = eng
        .api_call(
            "impact",
            &bob,
            json!({
                "repo": "mono",
                "at": "main@2",
                "symbols": ["pub_target"],
                "direction": "callers",
                "depth": 4
            }),
            &[],
        )
        .unwrap()
        .data;
    let bob_impact_str = serde_json::to_string(&bob_impact).unwrap();
    assert!(
        !bob_impact_str.contains("denied/h.rs") && !bob_impact_str.contains("hidden_edges"),
        "bob impact must never leak denied/h.rs or hidden_edges: {bob_impact_str}"
    );
    assert!(
        !bob_impact["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["path"] == "public/a.rs"),
        "bob must see ZERO transitive reachability across denied/h.rs: {bob_impact}"
    );

    // Depth > 6 rejected cleanly with PathInvalid + exact Run hint.
    let bad_impact_depth = eng
        .api_call(
            "impact",
            &alice,
            json!({"repo": "mono", "at": "main@2", "symbols": ["core_leaf"], "depth": 7}),
            &[],
        )
        .unwrap_err();
    assert_eq!(bad_impact_depth.code, WireErrorCode::PathInvalid);
    assert!(bad_impact_depth.msg.contains("Run: wot inspect --impact --depth 6"));

    // 3. `symbols_ingest` security + `scip_exact` + `@` overlay invalidation fallback to `ast_scoped`.
    let core_sym = "wot rust crates/core/src/lib.rs core_leaf().".to_owned();
    let app_sym = "wot rust crates/app/src/lib.rs app_entry().".to_owned();
    let scip_payload = wot_derived::encode_scip_protobuf_ext(&[
        wot_derived::ScipExtProtoDoc {
            relative_path: "crates/core/src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            records: vec![wot_derived::ScipRecV2 {
                record: wot_derived::SymbolRecord {
                    name: "core_leaf".to_owned(),
                    symbol: core_sym.clone(),
                    role: wot_derived::SymbolRole::Definition,
                    kind: wot_derived::SymbolKind::Function,
                    path: "crates/core/src/lib.rs".to_owned(),
                    line: 1,
                    column: 8,
                    end_line: 1,
                    end_column: 17,
                    language: "rust".to_owned(),
                },
                enclosing_start_line: Some(1),
                enclosing_end_line: Some(1),
                doc_byte_len: None,
            }],
            relationships: Vec::new(),
            documentation: std::collections::BTreeMap::new(),
        },
        wot_derived::ScipExtProtoDoc {
            relative_path: "crates/app/src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            records: vec![
                wot_derived::ScipRecV2 {
                    record: wot_derived::SymbolRecord {
                        name: "app_entry".to_owned(),
                        symbol: app_sym.clone(),
                        role: wot_derived::SymbolRole::Definition,
                        kind: wot_derived::SymbolKind::Function,
                        path: "crates/app/src/lib.rs".to_owned(),
                        line: 2,
                        column: 8,
                        end_line: 2,
                        end_column: 17,
                        language: "rust".to_owned(),
                    },
                    enclosing_start_line: Some(2),
                    enclosing_end_line: Some(2),
                    doc_byte_len: None,
                },
                wot_derived::ScipRecV2 {
                    record: wot_derived::SymbolRecord {
                        name: "core_leaf".to_owned(),
                        symbol: core_sym.clone(),
                        role: wot_derived::SymbolRole::Reference,
                        kind: wot_derived::SymbolKind::Function,
                        path: "crates/app/src/lib.rs".to_owned(),
                        line: 2,
                        column: 29,
                        end_line: 2,
                        end_column: 38,
                        language: "rust".to_owned(),
                    },
                    enclosing_start_line: Some(2),
                    enclosing_end_line: Some(2),
                    doc_byte_len: None,
                },
            ],
            relationships: vec![wot_derived::ScipRelEdge {
                from_symbol: app_sym,
                to_symbol: core_sym,
                is_ref: true,
                is_impl: false,
                is_type_def: false,
                is_def: false,
            }],
            documentation: std::collections::BTreeMap::new(),
        },
    ]);

    // Read-only agent cannot ingest `.scip`.
    let ro_err = eng
        .api_call(
            "symbols_ingest",
            &ro_agent,
            json!({"repo": "mono", "at": "main@2"}),
            &scip_payload,
        )
        .unwrap_err();
    assert_eq!(ro_err.code, WireErrorCode::GrantDenied);

    // Bob cannot smuggle ACL-denied `denied/h.rs` via `.scip`.
    let denied_scip = wot_derived::encode_scip_protobuf_ext(&[wot_derived::ScipExtProtoDoc {
        relative_path: "denied/h.rs".to_owned(),
        language: "rust".to_owned(),
        records: vec![wot_derived::ScipRecV2 {
            record: wot_derived::SymbolRecord {
                name: "bridge_hidden".to_owned(),
                symbol: "wot rust denied/h.rs bridge_hidden().".to_owned(),
                role: wot_derived::SymbolRole::Definition,
                kind: wot_derived::SymbolKind::Function,
                path: "denied/h.rs".to_owned(),
                line: 2,
                column: 8,
                end_line: 2,
                end_column: 21,
                language: "rust".to_owned(),
            },
            enclosing_start_line: None,
            enclosing_end_line: None,
            doc_byte_len: None,
        }],
        relationships: Vec::new(),
        documentation: std::collections::BTreeMap::new(),
    }]);
    let acl_err = eng
        .api_call(
            "symbols_ingest",
            &bob,
            json!({"repo": "mono", "at": "main@2"}),
            &denied_scip,
        )
        .unwrap_err();
    assert_eq!(acl_err.code, WireErrorCode::AclDenied);

    // Valid `.scip` ingest by `alice`.
    let ingested = eng
        .api_call(
            "symbols_ingest",
            &alice,
            json!({"repo": "mono", "at": "main@2"}),
            &scip_payload,
        )
        .unwrap()
        .data;
    assert_eq!(ingested["files_indexed"], 2);
    assert!(ingested["records_ingested"].as_u64().unwrap() >= 3);

    // On clean `main@2`, impact uses `scip_exact`!
    let scip_impact = eng
        .api_call(
            "impact",
            &alice,
            json!({
                "repo": "mono",
                "at": "main@2",
                "symbols": ["core_leaf"],
                "direction": "callers",
                "depth": 2
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(scip_impact["index_tier"], "ast+scip");
    assert!(
        scip_impact["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["confidence"] == "scip_exact"),
        "expected scip_exact edge on clean main@2: {scip_impact}"
    );

    // Dirty `@` overlay editing `crates/app/src/lib.rs` invalidates `.scip` authority for that path and falls back to `ast_scoped`.
    let dirty_impact = eng
        .api_call(
            "impact",
            &alice,
            json!({
                "repo": "mono",
                "at": "main@2",
                "symbols": ["core_leaf"],
                "direction": "callers",
                "depth": 2,
                "overlay": {
                    "crates/app/src/lib.rs": "use core::core_leaf;\npub fn app_entry() -> u32 { core_leaf() + 1 }\n"
                }
            }),
            &[],
        )
        .unwrap()
        .data;
    assert!(
        dirty_impact["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["confidence"] == "ast_scoped"),
        "expected dirty overlay path to fall back from scip_exact to ast_scoped: {dirty_impact}"
    );
    assert!(
        !dirty_impact["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["confidence"] == "scip_exact"),
        "dirty app file must not retain stale scip_exact edge: {dirty_impact}"
    );

    // 4. `check --affected --dry-run`: returns plan with ZERO CheckExecutor invocations & ZERO KV writes.
    let open_change = commit_files(
        &eng,
        &alice,
        "mono",
        Some(land2.rev_id),
        &[(
            "crates/core/src/lib.rs",
            b"pub fn core_leaf() -> u32 { 99 }\n",
        )],
        "edit core_leaf",
    )
    .unwrap();
    let derived_before = h
        .store
        .kv_prefix_scan(wot_store::KvPartition::Derived, &[])
        .unwrap();
    let dry = eng
        .api_call(
            "check",
            &alice,
            json!({
                "repo": "mono",
                "change_id": open_change.change_id,
                "affected": true,
                "dry_run": true
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["ran"], false);
    assert_eq!(dry["passed"], true);
    assert!(
        dry["affected_targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "core-test"),
        "expected core-test in affected_targets: {dry}"
    );
    assert!(
        exec.seen_checks.lock().unwrap().is_empty(),
        "dry_run must NOT invoke CheckExecutor"
    );
    assert_eq!(
        h.store
            .kv_prefix_scan(wot_store::KvPartition::Derived, &[])
            .unwrap(),
        derived_before,
        "dry_run must NOT write DERIVED_KIND_CHECK_RUNS"
    );

    // Open change also surfaces in `impact`'s `radar_warnings`!
    let with_radar = eng
        .api_call(
            "impact",
            &alice,
            json!({
                "repo": "mono",
                "at": "main@2",
                "symbols": ["core_leaf"],
                "direction": "callers",
                "depth": 2
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(with_radar["radar_status"], "ok");
    assert!(
        !with_radar["radar_warnings"].as_array().unwrap().is_empty(),
        "expected open change on crates/core/src/lib.rs in radar_warnings: {with_radar}"
    );
}

#[test]
fn impact_unindexed_returns_graph_indexed_flag_and_cold_index_next_cmd() {
    let h = Harness::new(VcsConfig {
        derive_fence_timeout_ms: 5,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@example.com", true);
    let alice = h.user_session("alice", 0);
    let eng = h.engine();
    let ro_eng = h.engine().with_read_only(true);

    let c1 = commit_files(
        &eng,
        &alice,
        "cold-imp",
        Some(ObjectId::ZERO),
        &[("src/lib.rs", b"pub fn existing_sym() -> u32 { 1 }\n")],
        "seed",
    )
    .unwrap();
    let cid1 = eng.parse_change("cold-imp", &c1.change_id).unwrap();
    let _landed = eng.land(&alice, "cold-imp", &cid1, Some(&c1.rev_id)).unwrap();

    // Cold unindexed read-plane query with missing symbol suggests `--cold-index`.
    let cold_missing = ro_eng
        .api_call(
            "impact",
            &alice,
            json!({
                "repo": "cold-imp",
                "at": "main@1",
                "symbols": ["DoesNotExistYet"],
                "direction": "callers",
                "depth": 2
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(cold_missing["graph_indexed"], false);
    assert_eq!(cold_missing["next_cmd"], "wot inspect --impact --cold-index");

    // Passing `cold_index: true` does not loop on suggesting `--cold-index`.
    let cold_retried = ro_eng
        .api_call(
            "impact",
            &alice,
            json!({
                "repo": "cold-imp",
                "at": "main@1",
                "symbols": ["DoesNotExistYet"],
                "direction": "callers",
                "depth": 2,
                "cold_index": true
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(cold_retried["graph_indexed"], false);
    assert!(cold_retried["next_cmd"].is_null());

    // After indexing, `graph_indexed` becomes `true`.
    wot_derived::derive_step(&*h.store, "cold-imp", 1).unwrap();
    let indexed = ro_eng
        .api_call(
            "impact",
            &alice,
            json!({
                "repo": "cold-imp",
                "at": "main@1",
                "symbols": ["existing_sym"],
                "direction": "callers",
                "depth": 2
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(indexed["graph_indexed"], true);
}

#[test]
fn fold_change_parent_child_and_child_parent_reparents_and_preserves_changed_files() {
    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "alice@example.com", true);
    let alice = h.user_session("alice", SK_FLAG_USER_PRESENCE);
    let eng = h.engine();

    let init = commit_files(
        &eng,
        &alice,
        "fold-repo",
        Some(ObjectId::ZERO),
        &[
            ("base.txt", b"base\n"),
            ("shared.txt", b"top0\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nbot0\n"),
        ],
        "base commit",
    )
    .unwrap();
    let init_cid = eng.parse_change("fold-repo", &init.change_id).unwrap();
    let main1 = eng
        .land(&alice, "fold-repo", &init_cid, Some(&init.rev_id))
        .unwrap();

    // 1. Parent -> Child fold: `c_parent` is a direct parent of `c_child`.
    let c_parent = commit_files(
        &eng,
        &alice,
        "fold-repo",
        Some(main1.rev_id),
        &[
            ("src_only.txt", b"from parent\n"),
            (
                "shared.txt",
                b"TOP_PARENT\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nbot0\n",
            ),
        ],
        "parent change",
    )
    .unwrap();
    let parent_cid = eng.parse_change("fold-repo", &c_parent.change_id).unwrap();

    let c_child = commit_files(
        &eng,
        &alice,
        "fold-repo",
        Some(c_parent.rev_id),
        &[
            ("dst_only.txt", b"from child\n"),
            (
                "shared.txt",
                b"TOP_PARENT\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nBOT_CHILD\n",
            ),
        ],
        "child change",
    )
    .unwrap();
    let child_cid = eng.parse_change("fold-repo", &c_child.change_id).unwrap();

    let folded_rev_id = eng
        .fold_change(&alice, "fold-repo", &child_cid, &parent_cid)
        .unwrap();

    let parent_meta = read_change_meta(&*h.store, "fold-repo", &parent_cid)
        .unwrap()
        .unwrap();
    assert_eq!(parent_meta.status, ChangeStatus::Dropped);

    let folded_rev = load_revision(&*h.store, &folded_rev_id.rev_id).unwrap();
    assert_eq!(
        folded_rev.parents,
        vec![main1.rev_id],
        "dst must reparent onto src's parent rather than remaining parented on dropped src"
    );
    let changed_paths: BTreeSet<String> = folded_rev
        .changed
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .collect();
    assert_eq!(
        changed_paths,
        BTreeSet::from([
            "dst_only.txt".to_owned(),
            "shared.txt".to_owned(),
            "src_only.txt".to_owned(),
        ]),
        "files modified only in src must remain in dst rev.changed"
    );
    assert_eq!(
        eng.read("fold-repo", "src_only.txt", &At::Change(child_cid), &alice)
            .unwrap()
            .bytes,
        b"from parent\n"
    );
    assert_eq!(
        eng.read("fold-repo", "dst_only.txt", &At::Change(child_cid), &alice)
            .unwrap()
            .bytes,
        b"from child\n"
    );
    assert_eq!(
        eng.read("fold-repo", "shared.txt", &At::Change(child_cid), &alice)
            .unwrap()
            .bytes,
        b"TOP_PARENT\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nBOT_CHILD\n"
    );

    // 2. Child -> Parent fold: `p2` is direct parent of `ch2`, fold `src = ch2` into `dst = p2`.
    let p2 = commit_files(
        &eng,
        &alice,
        "fold-repo",
        Some(main1.rev_id),
        &[("p2_only.txt", b"p2\n")],
        "p2",
    )
    .unwrap();
    let p2_cid = eng.parse_change("fold-repo", &p2.change_id).unwrap();
    let ch2 = commit_files(
        &eng,
        &alice,
        "fold-repo",
        Some(p2.rev_id),
        &[("ch2_only.txt", b"ch2\n")],
        "ch2",
    )
    .unwrap();
    let ch2_cid = eng.parse_change("fold-repo", &ch2.change_id).unwrap();

    let p2_folded_id = eng
        .fold_change(&alice, "fold-repo", &p2_cid, &ch2_cid)
        .unwrap();
    let ch2_meta = read_change_meta(&*h.store, "fold-repo", &ch2_cid)
        .unwrap()
        .unwrap();
    assert_eq!(ch2_meta.status, ChangeStatus::Dropped);
    let p2_folded = load_revision(&*h.store, &p2_folded_id.rev_id).unwrap();
    assert_eq!(p2_folded.parents, vec![main1.rev_id]);
    let p2_changed: BTreeSet<String> = p2_folded
        .changed
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .collect();
    assert_eq!(
        p2_changed,
        BTreeSet::from(["ch2_only.txt".to_owned(), "p2_only.txt".to_owned()])
    );
    assert_eq!(
        eng.read("fold-repo", "p2_only.txt", &At::Change(p2_cid), &alice)
            .unwrap()
            .bytes,
        b"p2\n"
    );
    assert_eq!(
        eng.read("fold-repo", "ch2_only.txt", &At::Change(p2_cid), &alice)
            .unwrap()
            .bytes,
        b"ch2\n"
    );
}

#[test]
fn api_call_split_change_honors_hunk_selectors_and_comment_resolve_persists() {
    let h = Harness::new(VcsConfig::default());
    h.add_user("alice", "Alice", "alice@example.com", true);
    let alice = h.user_session("alice", SK_FLAG_USER_PRESENCE);
    let eng = h.engine();

    let orig_multi = "h1_old\nctx1\nctx2\nctx3\nctx4\nctx5\nctx6\nctx7\nctx8\nh2_old\n";
    let edited_multi = "H1_NEW\nctx1\nctx2\nctx3\nctx4\nctx5\nctx6\nctx7\nctx8\nH2_NEW\n";

    let base_c = commit_files(
        &eng,
        &alice,
        "split-hunk-repo",
        Some(ObjectId::ZERO),
        &[
            ("multi.txt", orig_multi.as_bytes()),
            ("stay.txt", b"stay0\n"),
        ],
        "seed",
    )
    .unwrap();
    let base_cid = eng
        .parse_change("split-hunk-repo", &base_c.change_id)
        .unwrap();
    let m1 = eng
        .land(&alice, "split-hunk-repo", &base_cid, Some(&base_c.rev_id))
        .unwrap();

    let work = commit_files(
        &eng,
        &alice,
        "split-hunk-repo",
        Some(m1.rev_id),
        &[
            ("multi.txt", edited_multi.as_bytes()),
            ("stay.txt", b"stay1\n"),
        ],
        "two hunks + extra file",
    )
    .unwrap();
    let work_cid = eng
        .parse_change("split-hunk-repo", &work.change_id)
        .unwrap();

    // Split ONLY hunk 0 of `multi.txt` into a new change via `api_call("split_change")`.
    let split_res = eng
        .api_call(
            "split_change",
            &alice,
            json!({
                "repo": "split-hunk-repo",
                "change_id": work.change_id,
                "paths_or_hunks": [
                    { "path": "multi.txt", "hunks": [0] }
                ]
            }),
            &[],
        )
        .unwrap()
        .data;
    let new_cid = ChangeId::from_str(split_res["split_change_id"].as_str().unwrap()).unwrap();
    let first_rev_id: ObjectId =
        serde_json::from_value(split_res["first"]["rev_id"].clone()).unwrap();
    let rest_rev_id: ObjectId =
        serde_json::from_value(split_res["rest"]["rev_id"].clone()).unwrap();

    let split_multi = String::from_utf8(
        eng.read("split-hunk-repo", "multi.txt", &At::Change(new_cid), &alice)
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(
        split_multi,
        "H1_NEW\nctx1\nctx2\nctx3\nctx4\nctx5\nctx6\nctx7\nctx8\nh2_old\n"
    );
    assert_eq!(
        eng.read("split-hunk-repo", "stay.txt", &At::Change(new_cid), &alice)
            .unwrap()
            .bytes,
        b"stay0\n"
    );

    // Remaining change `work_cid` is stacked onto `first` (`new_cid`) and carries the remaining hunk + `stay.txt`.
    let rest_rev = load_revision(&*h.store, &rest_rev_id).unwrap();
    assert_eq!(rest_rev.parents, vec![first_rev_id]);
    let rest_changed: BTreeSet<String> = rest_rev
        .changed
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .collect();
    assert_eq!(
        rest_changed,
        BTreeSet::from(["multi.txt".to_owned(), "stay.txt".to_owned()])
    );
    let cumulative_multi = String::from_utf8(
        eng.read("split-hunk-repo", "multi.txt", &At::Change(work_cid), &alice)
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(cumulative_multi, edited_multi);
    assert_eq!(
        eng.read("split-hunk-repo", "stay.txt", &At::Change(work_cid), &alice)
            .unwrap()
            .bytes,
        b"stay1\n"
    );

    // Comment resolve persists on CBOR key 5 and survives subsequent thread replies.
    let c1 = eng
        .api_call(
            "comment",
            &alice,
            json!({
                "repo": "split-hunk-repo",
                "change_id": work.change_id,
                "path": "multi.txt",
                "line": 10,
                "body": "Please double-check hunk 2"
            }),
            &[],
        )
        .unwrap()
        .data;
    let tid = c1["thread_id"].as_str().unwrap().to_owned();

    let res_ok = eng
        .api_call(
            "comment_resolve",
            &alice,
            json!({
                "repo": "split-hunk-repo",
                "change_id": work.change_id,
                "thread_id": tid,
                "resolved": true
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(res_ok["resolved"], true);
    assert_eq!(res_ok["status"], "resolved");

    // Reply on resolved thread preserves resolved status.
    eng.api_call(
        "comment",
        &alice,
        json!({
            "repo": "split-hunk-repo",
            "change_id": work.change_id,
            "thread_id": tid,
            "body": "Verified and addressed"
        }),
        &[],
    )
    .unwrap();

    let threads = eng
        .api_call(
            "comments",
            &alice,
            json!({
                "repo": "split-hunk-repo",
                "change_id": work.change_id
            }),
            &[],
        )
        .unwrap()
        .data["threads"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(threads.len(), 1);
    assert_eq!(threads[0]["resolved"], true);
    assert_eq!(threads[0]["status"], "resolved");
    assert_eq!(threads[0]["comments"].as_array().unwrap().len(), 2);

    // Unresolve back to open.
    eng.api_call(
        "comment_resolve",
        &alice,
        json!({
            "repo": "split-hunk-repo",
            "change_id": work.change_id,
            "thread_id": tid,
            "resolved": false
        }),
        &[],
    )
    .unwrap();
    let reopened = eng.comments(&alice, "split-hunk-repo", &work_cid).unwrap();
    assert_eq!(reopened[0]["resolved"], false);
    assert_eq!(reopened[0]["status"], "open");
}

#[test]
fn merge_base_predecessor_parity_and_optional_api_pagination_selectors() {
    let h = Harness::new(VcsConfig {
        derive_fence_timeout_ms: 5,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@example.com", true);
    let alice = h.user_session("alice", SK_FLAG_USER_PRESENCE);
    let eng = h.engine();

    let c1 = commit_files(
        &eng,
        &alice,
        "lca-repo",
        Some(ObjectId::ZERO),
        &[
            ("a.txt", b"l1\nl2\nl3\nl4\n"),
            ("b.txt", b"b1\n"),
            ("c.txt", b"c1\n"),
        ],
        "c1",
    )
    .unwrap();
    let c1_cid = eng.parse_change("lca-repo", &c1.change_id).unwrap();
    let l1 = eng
        .land(&alice, "lca-repo", &c1_cid, Some(&c1.rev_id))
        .unwrap();

    // Advance main@2.
    let c2 = commit_files(
        &eng,
        &alice,
        "lca-repo",
        Some(l1.rev_id),
        &[("b.txt", b"b2\n")],
        "c2",
    )
    .unwrap();
    let c2_cid = eng.parse_change("lca-repo", &c2.change_id).unwrap();
    let l2 = eng
        .land(&alice, "lca-repo", &c2_cid, Some(&c2.rev_id))
        .unwrap();
    wot_derived::derive_step(&*h.store, "lca-repo", 2).unwrap();

    // Create a rewritten revision with empty `parents` but `predecessors = [l1.main_rev]`,
    // proving `merge_base(main@2, rev:rewritten)` finds `l1.main_rev` via `parents ∪ predecessors`
    // instead of diverging on the main-seq fast path!
    let l1_rev_obj = load_revision(&*h.store, &l1.rev_id).unwrap();
    let rewritten_obj = RevisionObject {
        parents: Vec::new(),
        predecessors: vec![l1.rev_id],
        description: "rewritten via predecessor".into(),
        ..l1_rev_obj
    };
    let rewritten_id = h
        .store
        .put_model_object(&WotObject::Revision(rewritten_obj))
        .unwrap();
    let lca = eng
        .merge_base(
            "lca-repo",
            &At::MainSeq(2),
            &At::Rev(rewritten_id),
            &alice,
        )
        .unwrap();
    assert_eq!(lca, Some(l1.rev_id));

    // Optional selectors & pagination across `list`, `blame`, `log`, `diff`, and repo-wide `status`.
    let list_p1 = eng
        .api_call(
            "list",
            &alice,
            json!({ "repo": "lca-repo", "limit": 2 }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(list_p1["entries"].as_array().unwrap().len(), 2);
    let next_cur = list_p1["next_cursor"].as_str().unwrap();
    let list_p2 = eng
        .api_call(
            "list",
            &alice,
            json!({ "repo": "lca-repo", "limit": 2, "cursor": next_cur }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(list_p2["entries"].as_array().unwrap().len(), 1);
    assert!(list_p2["next_cursor"].is_null());

    let blame_slice = eng
        .api_call(
            "blame",
            &alice,
            json!({
                "repo": "lca-repo",
                "path": "a.txt",
                "at": "main@tip",
                "start_line": 2,
                "end_line": 3
            }),
            &[],
        )
        .unwrap()
        .data;
    let blame_lines = blame_slice["lines"].as_array().unwrap();
    assert_eq!(blame_lines.len(), 2);
    assert_eq!(blame_lines[0]["line_no"], 2);
    assert_eq!(blame_lines[1]["line_no"], 3);

    let log_ranged = eng
        .api_call(
            "log",
            &alice,
            json!({ "repo": "lca-repo", "range": "main@1..main@2", "limit": 1 }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(log_ranged["entries"].as_array().unwrap().len(), 1);

    let open_ch = commit_files(
        &eng,
        &alice,
        "lca-repo",
        Some(l2.rev_id),
        &[("c.txt", b"c2_updated_content_here\n")],
        "open status change",
    )
    .unwrap();
    let diff_default_a = eng
        .api_call(
            "diff",
            &alice,
            json!({
                "repo": "lca-repo",
                "b": format!("change:{}", open_ch.change_id),
                "max_bytes": 16
            }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(diff_default_a["truncated"], true);

    let repo_status = eng
        .api_call(
            "status",
            &alice,
            json!({ "repo": "lca-repo", "limit": 10 }),
            &[],
        )
        .unwrap()
        .data;
    assert_eq!(repo_status["changes"].as_array().unwrap().len(), 1);
}

#[test]
fn search_extended_globs_flow_bounded_limits_and_cursor_pagination_directly() {
    let h = Harness::new(VcsConfig {
        derive_fence_timeout_ms: 5,
        ..VcsConfig::default()
    });
    h.add_user("alice", "Alice", "alice@example.com", true);
    let alice = h.user_session("alice", SK_FLAG_USER_PRESENCE);
    let eng = h.engine();

    let c1 = commit_files(
        &eng,
        &alice,
        "glob-search-repo",
        Some(ObjectId::ZERO),
        &[
            (
                "Cargo.toml",
                b"# BOUNDED_GLOB_HIT root\n[workspace]\nmembers = [\"crates/alpha\"]\n",
            ),
            ("crates/alpha/src/a1.rs", b"// BOUNDED_GLOB_HIT a1\n"),
            ("crates/alpha/src/b2.rs", b"// BOUNDED_GLOB_HIT b2\n"),
            ("crates/alpha/src/9skip.rs", b"// BOUNDED_GLOB_HIT skip_digit\n"),
            (
                "crates/alpha/Cargo.toml",
                b"# BOUNDED_GLOB_HIT alpha_toml\n[package]\nname = \"alpha\"\nversion = \"0.1.0\"\n",
            ),
            ("crates/beta/src/c3.rs", b"// BOUNDED_GLOB_HIT c3\n"),
            ("crates/web/app.ts", b"// BOUNDED_GLOB_HIT ts_skip\n"),
        ],
        "seed glob search repo",
    )
    .unwrap();
    let cid = eng.parse_change("glob-search-repo", &c1.change_id).unwrap();
    eng.land(&alice, "glob-search-repo", &cid, Some(&c1.rev_id))
        .unwrap();
    wot_derived::derive_step(&*h.store, "glob-search-repo", 1).unwrap();

    // 1. Character-class + brace-alternation nested glob via `search_bounded` with bounded `limit = 2`.
    let pat = vec!["crates/{alpha,beta}/**/[a-z]*.{rs,toml}".to_owned()];
    let bounded = eng
        .search_bounded(
            "glob-search-repo",
            "BOUNDED_GLOB_HIT",
            &At::MainTip,
            Some(&pat),
            Some(2),
            &alice,
        )
        .unwrap();
    assert!(bounded.used_trigram_index);
    assert_eq!(bounded.hits.len(), 2);
    assert!(bounded.truncated);

    // 2. Paginate through all 3 matching hits (`a1.rs`, `b2.rs`, `c3.rs`) via `api_call("search", ...)` `limit` + `cursor`!
    let p1 = eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "glob-search-repo",
                "regex": "BOUNDED_GLOB_HIT",
                "paths": ["crates/{alpha,beta}/src/[a-z]*.{rs,toml}"],
                "limit": 2
            }),
            &[],
        )
        .unwrap()
        .data;
    let p1_hits = p1["hits"].as_array().unwrap();
    assert_eq!(p1_hits.len(), 2);
    assert_eq!(p1["truncated"], true);
    let cursor = p1["next_cursor"].as_str().unwrap();

    let p2 = eng
        .api_call(
            "search",
            &alice,
            json!({
                "repo": "glob-search-repo",
                "regex": "BOUNDED_GLOB_HIT",
                "paths": ["crates/{alpha,beta}/src/[a-z]*.{rs,toml}"],
                "limit": 2,
                "cursor": cursor
            }),
            &[],
        )
        .unwrap()
        .data;
    let p2_hits = p2["hits"].as_array().unwrap();
    assert_eq!(p2_hits.len(), 1);
    assert_eq!(p2["truncated"], false);
    assert!(p2["next_cursor"].is_null());

    let mut collected_paths: Vec<String> = p1_hits
        .iter()
        .chain(p2_hits.iter())
        .map(|h| h["path"].as_str().unwrap().to_owned())
        .collect();
    collected_paths.sort();
    assert_eq!(
        collected_paths,
        vec![
            "crates/alpha/src/a1.rs".to_owned(),
            "crates/alpha/src/b2.rs".to_owned(),
            "crates/beta/src/c3.rs".to_owned(),
        ]
    );
}
