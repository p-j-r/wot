//! Integration tests for `wot-sandbox-exec` + `SingleUseSandbox`:
//! * hiding `exec.key`, `~/.ssh`, `~/.config/wot*`, `~/.local/state/wot*`, `~/.wot`, `ws_daemon.sock`, `scm.sock`
//! * stripping `GIT_*` and loader injection variables
//! * network disabled (except `dep_fetch` with `--ignore-scripts`)
//! * `RLIMIT_CORE = 0`
//! * single-use consumption (`AlreadyUsed`)
//! * macOS / Linux undeclared-read audit hook

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use wot_model::{
    ActionEnvVar, ActionKind, ActionObject, EntryId, EntryKind, Platform, TreeEntry, TreeObject,
    WotObject,
};
use wot_node::sandbox::{SandboxBackend, SandboxError, SandboxSpec, SingleUseSandbox};
use wot_node::{InProcessBrainClient, LoopbackBrain, NodeConfig, WotNode};
use wot_proto::{MachineCapability, ObjectId};

fn sandbox_helper() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wot-sandbox-exec"))
}

#[cfg(unix)]
#[test]
fn wot_sandbox_exec_strips_git_env_sets_rlimit_core_and_hides_secrets() {
    use wot_node::sandbox::{ReadAudit, default_fs_deny};

    let td = tempfile::tempdir().unwrap();
    let fake_home = td.path().join("user_home");
    fs::create_dir_all(fake_home.join(".ssh")).unwrap();
    fs::write(fake_home.join(".ssh/id_ed25519"), b"USER_SSH_PRIVATE_KEY").unwrap();
    fs::create_dir_all(fake_home.join(".config/wot")).unwrap();
    fs::write(fake_home.join(".config/wot/user.key"), b"USER_WOT_KEY").unwrap();
    fs::create_dir_all(fake_home.join(".local/state/wot")).unwrap();
    fs::write(fake_home.join(".local/state/wot/state.db"), b"STATE").unwrap();
    fs::create_dir_all(fake_home.join(".wot")).unwrap();
    fs::write(fake_home.join(".wot/secret"), b"WOT_DOT").unwrap();

    let sock_dir = td.path().join("sockets");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::write(sock_dir.join("ws_daemon.sock"), b"sock").unwrap();
    fs::write(sock_dir.join("scm.sock"), b"sock").unwrap();

    let exec_key = td.path().join("exec.key");
    fs::write(&exec_key, b"MACHINE_EXEC_SIGNING_KEY").unwrap();

    let sbx_root = td.path().join("sbx_work");
    let ctl_dir = td.path().join("sbx_ctl");
    let watch_dir = td.path().join("audit_watch");
    fs::create_dir_all(&watch_dir).unwrap();
    let watched_file = watch_dir.join("undeclared.txt");
    fs::write(&watched_file, b"undeclared_input_bytes").unwrap();

    let backend = SandboxBackend::detect();
    let require_enforcement = backend.enforces_fs_deny();

    let script = format!(
        r#"
set -u
# 1. Verify GIT_* and DYLD_*/LD_* were stripped
env_dump=$(env)
if echo "$env_dump" | grep -q '^GIT_'; then echo "LEAKED_GIT_ENV"; exit 10; fi
if echo "$env_dump" | grep -q '^LD_\|^DYLD_'; then echo "LEAKED_LD_ENV"; exit 11; fi
# 2. Verify RLIMIT_CORE = 0
core=$(ulimit -c)
if [ "$core" != "0" ]; then echo "BAD_RLIMIT_CORE=$core"; exit 12; fi
# 3. Verify exec.key, ~/.ssh, ~/.config/wot*, ~/.local/state/wot*, ~/.wot, sockets cannot be read
for p in "{exec}" "{ssh}" "{wcfg}" "{wstate}" "{wdot}" "{wsock}" "{ssock}"; do
    if cat "$p" >/dev/null 2>&1; then
        echo "READ_SUCCEEDED:$p"
        exit 13
    fi
done
# 4. Verify writing to ~/.ssh or ~/.wot fails
if (echo pwn > "{ssh}") 2>/dev/null; then echo "WRITE_SSH_SUCCEEDED"; exit 14; fi
if (echo pwn > "{wdot}") 2>/dev/null; then echo "WRITE_WOT_SUCCEEDED"; exit 15; fi
# 5. Touch watched undeclared input so audit detects it
cat "{watched}" >/dev/null
# 6. Write an output inside sandbox root
echo "ok_output" > out.txt
echo "KEEP_OK=$KEEP_VAR"
"#,
        exec = exec_key.display(),
        ssh = fake_home.join(".ssh/id_ed25519").display(),
        wcfg = fake_home.join(".config/wot/user.key").display(),
        wstate = fake_home.join(".local/state/wot/state.db").display(),
        wdot = fake_home.join(".wot/secret").display(),
        wsock = sock_dir.join("ws_daemon.sock").display(),
        ssock = sock_dir.join("scm.sock").display(),
        watched = watched_file.display(),
    );

    let mut spec = SandboxSpec::new(
        "run-sbx-1",
        &sbx_root,
        &ctl_dir,
        vec!["/bin/sh".into(), "-c".into(), script],
    );
    spec.env = vec![
        ("GIT_DIR".into(), "/evil/.git".into()),
        ("GIT_WORK_TREE".into(), "/evil".into()),
        ("GIT_CONFIG_GLOBAL".into(), "/evil/gitconfig".into()),
        ("LD_PRELOAD".into(), "/evil.so".into()),
        ("DYLD_INSERT_LIBRARIES".into(), "/evil.dylib".into()),
        ("KEEP_VAR".into(), "42".into()),
    ];
    spec.fs_deny = default_fs_deny(&fake_home, std::slice::from_ref(&exec_key));
    spec.require_enforcement = require_enforcement;
    spec.read_only_extra = vec![watch_dir.clone()];
    spec.audit_watch = vec![watch_dir.clone()];

    let sbx = SingleUseSandbox::new(spec.clone())
        .unwrap()
        .with_helper(sandbox_helper());
    let outcome = sbx.run().unwrap();
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!(
        outcome.exit_code, 0,
        "sandbox failed (backend={}): stdout={stdout} stderr={stderr}",
        outcome.receipt.backend()
    );
    assert!(stdout.contains("KEEP_OK=42"), "stdout={stdout}");
    assert_eq!(fs::read(outcome.root.path().join("out.txt")).unwrap(), b"ok_output\n");
    assert!(outcome.receipt.single_use());
    if require_enforcement {
        assert!(outcome.receipt.fs_deny_enforced());
        assert!(outcome.receipt.trusted_for_signing());
    }

    match &outcome.read_audit {
        ReadAudit::Reads(paths) => {
            assert!(
                paths.iter().any(|p| p.ends_with("undeclared.txt")),
                "expected undeclared.txt in audit reads, got {paths:?}"
            );
        }
        ReadAudit::Unavailable(_) => {
            // Acceptable on Linux without CAP_SYS_ADMIN for fanotify.
        }
        ReadAudit::Off => panic!("audit_watch was configured"),
    }

    // Drop outcome.root and verify sandbox directory was cleaned up and cannot be reused.
    drop(outcome);
    assert!(!sbx_root.exists(), "single-use root must be removed on drop");
    let reuse = SingleUseSandbox::new(spec)
        .unwrap()
        .with_helper(sandbox_helper())
        .run();
    assert!(matches!(reuse, Err(SandboxError::AlreadyUsed(_))));
}

#[cfg(windows)]
#[test]
fn wot_sandbox_exec_windows_scrubs_env_isolates_home_and_refuses_enforced_local_sandbox() {
    use wot_node::sandbox::enforce_dep_fetch_args;

    let td = tempfile::tempdir().unwrap();
    let sbx_root = td.path().join("sbx_work");
    let ctl_dir = td.path().join("sbx_ctl");

    let mut strict_spec = SandboxSpec::new(
        "win-strict-1",
        &sbx_root,
        &ctl_dir,
        vec!["cmd".into(), "/C".into(), "echo ok".into()],
    );
    strict_spec.require_enforcement = true;
    assert!(matches!(
        SingleUseSandbox::new(strict_spec),
        Err(SandboxError::EnforcementUnavailable(SandboxBackend::LocalSandbox))
    ));

    let mut spec = SandboxSpec::new(
        "win-local-1",
        &sbx_root,
        &ctl_dir,
        vec![
            "cmd".into(),
            "/C".into(),
            "set GIT_ >nul 2>&1 && exit 10 || set LD_ >nul 2>&1 && exit 11 || (echo %KEEP_VAR%> out.txt & echo %USERPROFILE%> home_dir.txt)".into(),
        ],
    );
    spec.require_enforcement = false;
    spec.env = vec![
        ("GIT_DIR".into(), "/evil/.git".into()),
        ("LD_PRELOAD".into(), "/evil.so".into()),
        ("KEEP_VAR".into(), "42".into()),
    ];

    let outcome = SingleUseSandbox::new(spec)
        .unwrap()
        .with_helper(sandbox_helper())
        .run()
        .unwrap();
    assert_eq!(
        outcome.exit_code,
        0,
        "stdout={} stderr={}",
        String::from_utf8_lossy(&outcome.stdout),
        String::from_utf8_lossy(&outcome.stderr)
    );
    assert_eq!(fs::read_to_string(outcome.root.path().join("out.txt")).unwrap().trim(), "42");
    let iso_home = fs::read_to_string(outcome.root.path().join("home_dir.txt")).unwrap();
    assert!(iso_home.trim().ends_with(".home"), "expected isolated USERPROFILE, got {iso_home}");

    assert!(enforce_dep_fetch_args(&["cmd.exe".into(), "/C".into(), "dir".into()]).is_err());
    assert!(enforce_dep_fetch_args(&["powershell.exe".into(), "-Command".into(), "1".into()]).is_err());
}

#[tokio::test]
async fn exec_run_signs_action_result_only_with_sign_results_and_enforced_sandbox() {
    let td = tempfile::tempdir().unwrap();
    let brain = std::sync::Arc::new(LoopbackBrain::new());

    // Prepare input_root tree in brain.
    let src_blob = wot_model::BlobObject::Inline(b"hello_input\n".to_vec());
    let src_id = brain.put_object(&WotObject::Blob(src_blob)).unwrap();
    let tree = TreeObject::new(
        vec![TreeEntry {
            name: b"input.txt".to_vec(),
            kind: EntryKind::File,
            id: EntryId::Wot(src_id),
            size: 12,
        }],
        None,
    )
    .unwrap();
    let tree_id = brain.put_object(&WotObject::Tree(tree)).unwrap();

    let dev_key = SigningKey::from_bytes(&[11u8; 32]);
    let exec_key = SigningKey::from_bytes(&[22u8; 32]);
    let dev_key_path = td.path().join("node.key");
    let exec_key_path = td.path().join("exec.key");
    fs::write(&dev_key_path, dev_key.to_bytes()).unwrap();
    fs::write(&exec_key_path, exec_key.to_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dev_key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&exec_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let cfg = NodeConfig {
        machine_id: "ci-runner-1".into(),
        brain_addr: "127.0.0.1:9443".into(),
        brain_ed25519_pubkey: String::new(),
        device_key_path: dev_key_path,
        exec_signing_key_path: Some(exec_key_path.clone()),
        staging_dir: td.path().join("staging"),
        scratch_dir: td.path().join("scratch"),
        cache_dir: td.path().join("cache"),
        sccache_sock: td.path().join("sccache.sock"),
        cache_max_bytes: 64 << 20,
        workspace_soft_bytes: 4 << 30,
        workspace_hard_bytes: 16 << 30,
        quota_poll_ms: 1000,
        real_git_bin: PathBuf::from(if cfg!(windows) { "git.exe" } else { "/usr/bin/git" }),
        workspaces_dir: Some(td.path().join("workspaces")),
        protected_paths: Vec::new(),
    };

    // Set WOT_SANDBOX_EXEC so WotNode finds the compiled binary.
    // SAFETY: test process sets env before spawning helper.
    unsafe {
        std::env::set_var("WOT_SANDBOX_EXEC", sandbox_helper());
    }

    let action = ActionObject {
        kind: ActionKind::Test,
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "if cat \"{}\" >/dev/null 2>&1; then exit 99; fi; cat input.txt > out.txt; echo done",
                exec_key_path.display()
            ),
        ],
        env: vec![ActionEnvVar {
            name: "GIT_DIR".into(),
            value: "/bad".into(),
        }],
        relative_cwd: String::new(),
        input_root: tree_id,
        toolchain_id: ObjectId::hash_bytes(b"tc"),
        platform: Platform::MacosAarch64,
        declared_outputs: vec!["out.txt".into()],
        registry_allowlist: vec![],
    };

    // 1. Machine WITHOUT sign_results cannot run exec_run.
    let node_no_sign = WotNode::open(
        cfg.clone(),
        [MachineCapability::Host],
        std::sync::Arc::new(InProcessBrainClient::new(std::sync::Arc::clone(&brain))),
    )
    .unwrap();
    assert!(node_no_sign.exec_run(&action, 30, true).await.is_err());

    // 2. Machine WITH sign_results runs in enforced sandbox and produces valid signature.
    if SandboxBackend::detect().enforces_fs_deny() {
        let node = WotNode::open(
            cfg,
            [MachineCapability::Host, MachineCapability::SignResults],
            std::sync::Arc::new(InProcessBrainClient::new(brain)),
        )
        .unwrap();
        let res = node.exec_run(&action, 30, true).await.unwrap();
        assert_eq!(res.core.exit_code, 0);
        assert_eq!(res.executor_pubkey, exec_key.verifying_key().to_bytes());
        res.verify_signature().unwrap();
        assert_eq!(node.cache().read_content(&res.core.stdout).unwrap(), b"done\n");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_deny_default_blocks_outside_reads_tmp_writes_and_control_dir() {
    use wot_node::sandbox::DenyRule;

    let td = tempfile::tempdir().unwrap();
    let sbx_root = td.path().join("sbx_work");
    let ctl_dir = td.path().join("sbx_ctl");
    let outside_secret = td.path().join("sibling_secret.txt");
    fs::write(&outside_secret, b"OUTSIDE_SANDBOX_SECRET").unwrap();

    // Put a secret inside a `read_only_extra` dir and deny a child literal + prefix to test
    // last-match-wins over an explicit allow.
    let ro_dir = td.path().join("ro_toolchain");
    fs::create_dir_all(ro_dir.join("etc/wot-node")).unwrap();
    fs::write(ro_dir.join("allowed.txt"), b"ok_tool_data").unwrap();
    let denied_key = ro_dir.join("etc/wot-node/exec.key");
    fs::write(&denied_key, b"KEY_INSIDE_EXTRA").unwrap();

    let script = format!(
        r#"
set -u
# Reading inside read_only_extra allowed file works and running standard tools works.
tool_data=$(cat "{allowed}")
if [ "$tool_data" != "ok_tool_data" ]; then echo "MISSING_ALLOWED"; exit 20; fi
# Writing inside sandbox root works.
echo "inside" > local.txt
# Reading sibling secret outside sandbox root must FAIL under (deny default).
if cat "{outside}" >/dev/null 2>&1; then echo "READ_OUTSIDE"; exit 21; fi
# Reading fs_deny inside read_only_extra must FAIL (last-match-wins).
if cat "{denied}" >/dev/null 2>&1; then echo "READ_DENIED"; exit 22; fi
# Reading control_dir spec file must FAIL.
if ls "{ctl}" >/dev/null 2>&1; then echo "LIST_CTL"; exit 23; fi
# Writing to /tmp outside sandbox root must FAIL.
if (echo bad > /tmp/wot_seatbelt_escape_test_file) 2>/dev/null; then echo "WRITE_TMP"; exit 24; fi
echo "SEATBELT_OK"
"#,
        allowed = ro_dir.join("allowed.txt").display(),
        outside = outside_secret.display(),
        denied = denied_key.display(),
        ctl = ctl_dir.display(),
    );

    let mut spec = SandboxSpec::new(
        "mac-seatbelt-deny-default",
        &sbx_root,
        &ctl_dir,
        vec!["/bin/sh".into(), "-c".into(), script],
    );
    spec.read_only_extra = vec![ro_dir];
    spec.fs_deny = vec![DenyRule::Subpath(denied_key.parent().unwrap().to_path_buf())];
    spec.require_enforcement = true;

    let outcome = SingleUseSandbox::new(spec)
        .unwrap()
        .with_helper(sandbox_helper())
        .run()
        .unwrap();
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!(outcome.exit_code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("SEATBELT_OK"), "stdout={stdout}");
    assert!(outcome.receipt.fs_deny_enforced());
    assert_eq!(fs::read(outcome.root.path().join("local.txt")).unwrap(), b"inside\n");
}

#[cfg(unix)]
#[test]
fn helper_setup_failure_never_reports_enforced() {
    let td = tempfile::tempdir().unwrap();
    let mut spec = SandboxSpec::new(
        "bad-helper-status",
        &td.path().join("sbx_work"),
        &td.path().join("sbx_ctl"),
        vec!["/bin/true".into()],
    );
    spec.require_enforcement = false;
    // Empty/nonexistent helper binary path must return HelperSetup error, never enforced receipt.
    let err = SingleUseSandbox::new(spec)
        .unwrap()
        .with_helper(td.path().join("does-not-exist-helper"))
        .run()
        .unwrap_err();
    assert!(matches!(err, SandboxError::HelperSetup(_)));
}

#[cfg(unix)]
#[tokio::test]
async fn exec_run_builds_nested_output_trees_and_rejects_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let brain = std::sync::Arc::new(LoopbackBrain::new());
    let src_id = brain
        .put_object(&WotObject::Blob(wot_model::BlobObject::Inline(b"seed\n".to_vec())))
        .unwrap();
    let tree = TreeObject::new(
        vec![TreeEntry {
            name: b"seed.txt".to_vec(),
            kind: EntryKind::File,
            id: EntryId::Wot(src_id),
            size: 5,
        }],
        None,
    )
    .unwrap();
    let tree_id = brain.put_object(&WotObject::Tree(tree)).unwrap();

    let dev_key = SigningKey::from_bytes(&[31u8; 32]);
    let exec_key = SigningKey::from_bytes(&[32u8; 32]);
    let dev_key_path = td.path().join("node.key");
    let exec_key_path = td.path().join("exec.key");
    fs::write(&dev_key_path, dev_key.to_bytes()).unwrap();
    fs::write(&exec_key_path, exec_key.to_bytes()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dev_key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&exec_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cfg = NodeConfig {
        machine_id: "nested-out-node".into(),
        brain_addr: "127.0.0.1:9443".into(),
        brain_ed25519_pubkey: String::new(),
        device_key_path: dev_key_path,
        exec_signing_key_path: Some(exec_key_path),
        staging_dir: td.path().join("staging"),
        scratch_dir: td.path().join("scratch"),
        cache_dir: td.path().join("cache"),
        sccache_sock: td.path().join("sccache.sock"),
        cache_max_bytes: 64 << 20,
        workspace_soft_bytes: 4 << 30,
        workspace_hard_bytes: 16 << 30,
        quota_poll_ms: 1000,
        real_git_bin: PathBuf::from("/usr/bin/git"),
        workspaces_dir: Some(td.path().join("workspaces")),
        protected_paths: Vec::new(),
    };
    // SAFETY: test sets identical built helper binary path.
    unsafe {
        std::env::set_var("WOT_SANDBOX_EXEC", sandbox_helper());
    }
    let node = WotNode::open(
        cfg,
        [MachineCapability::Host, MachineCapability::SignResults],
        std::sync::Arc::new(InProcessBrainClient::new(brain)),
    )
    .unwrap();
    let req_enf = SandboxBackend::detect().enforces_fs_deny();

    // 1. Multi-segment declared_outputs must build valid nested TreeObjects.
    let action_ok = ActionObject {
        kind: ActionKind::Build,
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "mkdir -p out/sub && echo nested_val > out/sub/nested.txt && echo top_val > top.txt".into(),
        ],
        env: vec![],
        relative_cwd: String::new(),
        input_root: tree_id,
        toolchain_id: ObjectId::hash_bytes(b"tc"),
        platform: Platform::MacosAarch64,
        declared_outputs: vec!["out/sub/nested.txt".into(), "top.txt".into()],
        registry_allowlist: vec![],
    };
    let res = node.exec_run(&action_ok, 30, req_enf).await.unwrap();
    assert_eq!(res.core.exit_code, 0);
    let root_bytes = node.cache().read_object(&res.core.output_tree).unwrap();
    let WotObject::Tree(root_tree) = WotObject::from_cbor_bytes(&root_bytes).unwrap() else {
        panic!("expected root TreeObject");
    };
    root_tree.validate().unwrap();
    let out_ent = root_tree.entries.iter().find(|e| e.name == b"out").unwrap();
    assert_eq!(out_ent.kind, EntryKind::Tree);
    let EntryId::Wot(out_id) = out_ent.id else { panic!() };
    let WotObject::Tree(out_tree) =
        WotObject::from_cbor_bytes(&node.cache().read_object(&out_id).unwrap()).unwrap()
    else {
        panic!();
    };
    let sub_ent = out_tree.entries.iter().find(|e| e.name == b"sub").unwrap();
    let EntryId::Wot(sub_id) = sub_ent.id else { panic!() };
    let WotObject::Tree(sub_tree) =
        WotObject::from_cbor_bytes(&node.cache().read_object(&sub_id).unwrap()).unwrap()
    else {
        panic!();
    };
    let nested_ent = sub_tree
        .entries
        .iter()
        .find(|e| e.name == b"nested.txt")
        .unwrap();
    let EntryId::Wot(nested_blob) = nested_ent.id else { panic!() };
    assert_eq!(node.cache().read_content(&nested_blob).unwrap(), b"nested_val\n");

    // 2. Intermediate symlink along declared_outputs MUST be refused.
    let action_inter_symlink = ActionObject {
        kind: ActionKind::Build,
        argv: vec!["/bin/sh".into(), "-c".into(), "ln -s /etc evil_link".into()],
        env: vec![],
        relative_cwd: String::new(),
        input_root: tree_id,
        toolchain_id: ObjectId::hash_bytes(b"tc"),
        platform: Platform::MacosAarch64,
        declared_outputs: vec!["evil_link/passwd".into()],
        registry_allowlist: vec![],
    };
    assert!(
        node.exec_run(&action_inter_symlink, 30, req_enf)
            .await
            .is_err(),
        "intermediate symlink in declared_outputs must be refused"
    );

    // 3. Direct symlink at declared output MUST be refused.
    let action_leaf_symlink = ActionObject {
        kind: ActionKind::Build,
        argv: vec!["/bin/sh".into(), "-c".into(), "ln -s /etc/hosts out_link".into()],
        env: vec![],
        relative_cwd: String::new(),
        input_root: tree_id,
        toolchain_id: ObjectId::hash_bytes(b"tc"),
        platform: Platform::MacosAarch64,
        declared_outputs: vec!["out_link".into()],
        registry_allowlist: vec![],
    };
    assert!(
        node.exec_run(&action_leaf_symlink, 30, req_enf)
            .await
            .is_err(),
        "leaf symlink in declared_outputs must be refused"
    );
}
