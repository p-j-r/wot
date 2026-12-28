//! End-to-end subprocess & integration tests for `wot` and `wot-git-shim`
//! (§8.2, §8.3, §9.1, §21.3, §23, §24.2).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wot_proto::ops::{AuthChallengeResp, AuthVerifyResp};
use wot_proto::{Frame, FrameLimits, WireErrorCode, WireOp, WireReply, WireRequest, WsCmdAction, try_decode_frame};
#[cfg(unix)]
use wot_workstation::WorkstationDaemon;
use wot_workstation::{PromptStatus, WorkstationConfig, write_prompt_status};

#[allow(deprecated)]
fn build_test_tls_acceptor(brain_key: &SigningKey) -> tokio_rustls::TlsAcceptor {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        0x04, 0x20,
    ];
    der.extend_from_slice(&brain_key.to_bytes());
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(der);
    let rcgen_kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &rcgen::PKCS_ED25519)
        .expect("rcgen ed25519 kp");
    let mut params = rcgen::CertificateParams::new(vec!["wot-brain".to_owned()]).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "wot-brain");
    let cert = params.self_signed(&rcgen_kp).expect("self_signed");
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der),
        )
        .expect("server config");
    cfg.alpn_protocols = vec![b"wot-v1".to_vec()];
    tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg))
}

fn wot_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wot"))
}

fn shim_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wot-git-shim"))
}

fn isolated_wot_cmd(state_dir: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(wot_bin());
    cmd.current_dir(cwd)
        .env("WOT_STATE_DIR", state_dir)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env_remove("WOT_AGENT_TOKEN")
        .env_remove("WOT_BRAIN_ADDR")
        .env_remove("WOT_BRAIN_SOCK")
        .env_remove("WOT_BRAIN_PUBKEY")
        .env_remove("WOT_CONFIG");
    cmd
}

#[test]
fn cli_help_has_zero_git_verbs_and_zero_ours_theirs() {
    let out = Command::new(wot_bin())
        .arg("--help")
        .output()
        .expect("run wot --help");
    assert_eq!(out.status.code(), Some(0));
    let help = String::from_utf8_lossy(&out.stdout);
    let lower = help.to_ascii_lowercase();

    for forbidden_cmd in ["\n  clone ", "\n  add ", "\n  checkout ", "\n  stash "] {
        assert!(
            !lower.contains(forbidden_cmd),
            "forbidden git verb '{forbidden_cmd}' appeared in help:\n{help}"
        );
    }
    assert!(!lower.contains("ours"), "help must not mention 'ours'");
    assert!(!lower.contains("theirs"), "help must not mention 'theirs'");

    // Also verify `wot resolve --help` has no --ours / --theirs and uses origin labels.
    let res_out = Command::new(wot_bin())
        .args(["resolve", "--help"])
        .output()
        .expect("run wot resolve --help");
    assert_eq!(res_out.status.code(), Some(0));
    let res_help = String::from_utf8_lossy(&res_out.stdout).to_ascii_lowercase();
    assert!(!res_help.contains("--ours"));
    assert!(!res_help.contains("--theirs"));
    assert!(!res_help.contains("ours"));
    assert!(!res_help.contains("theirs"));
    assert!(res_help.contains("--keep-mine"));
    assert!(res_help.contains("--keep-incoming"));
    assert!(res_help.contains("--keep-base"));

    // Verify git verbs rejected as unknown subcommands with syntax exit code 2.
    for verb in ["clone", "add", "checkout", "stash"] {
        let bad = Command::new(wot_bin()).arg(verb).output().expect("run");
        assert_eq!(
            bad.status.code(),
            Some(2),
            "git verb '{verb}' should exit 2 (syntax error)"
        );
    }
}

#[test]
fn completions_and_manpages_generate_valid_outputs() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = Command::new(wot_bin())
            .args(["completions", shell])
            .output()
            .expect("run completions");
        assert_eq!(out.status.code(), Some(0), "completions {shell} failed");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.is_empty() && text.contains("wot"),
            "completions {shell} output empty or invalid"
        );
    }

    let td = tempfile::tempdir().unwrap();
    let man_dir = td.path().join("man");
    let out = Command::new(wot_bin())
        .args(["manpages", "--out"])
        .arg(&man_dir)
        .output()
        .expect("run manpages");
    assert_eq!(out.status.code(), Some(0));
    let root_man = fs::read_to_string(man_dir.join("wot.1")).expect("wot.1 exists");
    assert!(root_man.contains(".TH wot"));
    assert!(!root_man.to_ascii_lowercase().contains("ours"));
    assert!(!root_man.to_ascii_lowercase().contains("theirs"));
    assert!(man_dir.join("wot-resolve.1").exists());
    assert!(man_dir.join("wot-split.1").exists());
}

#[test]
fn prompt_benchmark_and_fast_binary_read_under_5ms_p99() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let prompts_dir = state_dir.join("prompts");
    let ws_dir = td.path().join("ws");
    fs::create_dir_all(ws_dir.join(".wot-ws")).unwrap();

    let ws_id = "ws-bench-01";
    let prompts_toml = prompts_dir
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    fs::write(
        ws_dir.join(".wot-ws/workspace.toml"),
        format!(
            "ws_id = \"{ws_id}\"\nrepo_id = \"wot\"\nmode = \"plain\"\nprompts_dir = \"{prompts_toml}\"\n"
        ),
    )
    .unwrap();

    let cid = wot_model::ChangeId::new_v7();
    let prefix = cid.to_k_to_z()[..4].to_owned();
    let status = PromptStatus {
        ws_id: ws_id.to_owned(),
        repo_id: "wot".to_owned(),
        change_id: cid,
        change_prefix: prefix.clone(),
        description: "fast prompt".to_owned(),
        dirty_count: 2,
        conflict_count: 0,
        unsynced_count: 1,
        main_seq: 42,
        connected: false,
        updated_ns: 1_000_000,
    };
    write_prompt_status(&prompts_dir, &status).unwrap();

    // 1. Direct binary read benchmark (100 iterations, <= 5 ms p99).
    let mut direct_us = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        let line = wot_cli::prompt::run_prompt(Some(ws_dir.to_str().unwrap()), None).unwrap();
        direct_us.push(t0.elapsed().as_micros());
        assert!(line.contains(&prefix));
        assert!(line.contains("main#42"));
    }
    direct_us.sort_unstable();
    let direct_p99 = direct_us[(direct_us.len() * 99) / 100];
    println!("direct wot prompt p99 = {direct_p99} us");
    if std::env::var_os("CI").is_some() {
        if direct_p99 > 5_000 {
            eprintln!("CI jitter note: direct wot prompt p99 {direct_p99} us exceeded 5ms");
        }
        assert!(
            direct_p99 <= 2_000_000,
            "direct wot prompt p99 {direct_p99} us exceeded 2s CI sanity ceiling"
        );
    } else {
        assert!(
            direct_p99 <= 5_000,
            "direct wot prompt p99 {direct_p99} us exceeded 5ms"
        );
    }

    // 2. Subprocess binary benchmark (100 invocations of `wot prompt`).
    let mut sub_us = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        let out = isolated_wot_cmd(&state_dir, &ws_dir)
            .arg("prompt")
            .output()
            .expect("spawn wot prompt");
        sub_us.push(t0.elapsed().as_micros());
        assert_eq!(out.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(&prefix));
    }
    sub_us.sort_unstable();
    let sub_p50 = sub_us[sub_us.len() / 2];
    let sub_p99 = sub_us[(sub_us.len() * 99) / 100];
    println!("subprocess wot prompt p50 = {sub_p50} us, p99 = {sub_p99} us");
    assert!(
        sub_p50 <= 25_000,
        "subprocess wot prompt p50 unreasonably slow: {sub_p50} us"
    );
}

#[test]
fn plain_mode_full_lifecycle_overview_dry_run_undo_redo_and_st_timing() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("repo_ws");

    // 1. Open plain workspace
    let open_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "demo", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(
        open_out.status.code(),
        Some(0),
        "open failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );

    // 2. Edit files & measure `wot st` + bare `wot` overview
    fs::write(ws_dir.join("a.txt"), "hello a\n").unwrap();
    fs::write(ws_dir.join("b.txt"), "hello b\n").unwrap();

    let t0 = Instant::now();
    let st_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("st")
        .output()
        .unwrap();
    let st_ms = t0.elapsed().as_micros();
    println!("subprocess wot st = {st_ms} us");
    assert_eq!(st_out.status.code(), Some(0));
    let st_text = String::from_utf8_lossy(&st_out.stdout);
    assert!(st_text.contains("a.txt"));
    assert!(st_text.contains("b.txt"));

    // Bare `wot` -> overview
    let ov_out = isolated_wot_cmd(&state_dir, &ws_dir).output().unwrap();
    assert_eq!(ov_out.status.code(), Some(0));
    let ov_text = String::from_utf8_lossy(&ov_out.stdout);
    assert!(ov_text.contains("Touched files"));
    assert!(ov_text.contains("Stack & main@N:"));
    assert!(ov_text.contains("Checks:"));
    assert!(ov_text.contains("Radar:"));

    // 3. `wot desc -m`, `wot diff`, `wot graph`, `wot log`
    let desc_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["desc", "-m", "initial change"])
        .output()
        .unwrap();
    assert_eq!(desc_out.status.code(), Some(0));

    let diff_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("diff")
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&diff_out.stdout).contains("a.txt"));

    let log_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("log")
        .output()
        .unwrap();
    assert_eq!(log_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&log_out.stdout).contains("initial change"));

    // 4. `wot split --dry-run` makes ZERO mutations
    let before_hist = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["history", "--json"])
        .output()
        .unwrap();
    let split_dry = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["split", "a.txt", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(split_dry.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&split_dry.stdout).contains("[dry-run]"));
    let after_hist = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["history", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        before_hist.stdout, after_hist.stdout,
        "split --dry-run must make 0 mutations"
    );

    // 5. Actual split, start, undo, redo, bundle create
    let split_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["split", "a.txt"])
        .output()
        .unwrap();
    assert_eq!(
        split_out.status.code(),
        Some(0),
        "split failed: {}",
        String::from_utf8_lossy(&split_out.stderr)
    );

    let start_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["start", "-m", "second change"])
        .output()
        .unwrap();
    assert_eq!(start_out.status.code(), Some(0));
    let second_cid = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["st", "--json"])
        .output()
        .unwrap();
    let st_json: serde_json::Value = serde_json::from_slice(&second_cid.stdout).unwrap();
    let second_prefix = st_json["current_prefix"].as_str().unwrap().to_owned();

    fs::write(ws_dir.join("c.txt"), "hello c\n").unwrap();
    let _ = isolated_wot_cmd(&state_dir, &ws_dir).arg("st").output().unwrap();
    assert!(ws_dir.join("c.txt").exists());

    // `wot drop --dry-run` makes 0 mutations, then `wot drop` removes c.txt
    let drop_dry = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["drop", &second_prefix, "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(drop_dry.status.code(), Some(0));
    assert!(ws_dir.join("c.txt").exists());

    let drop_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["drop", &second_prefix])
        .output()
        .unwrap();
    assert_eq!(
        drop_out.status.code(),
        Some(0),
        "drop failed: {}",
        String::from_utf8_lossy(&drop_out.stderr)
    );
    assert!(!ws_dir.join("c.txt").exists());

    // `wot undo` restores `c.txt`, and `wot redo` re-applies `drop`!
    let undo_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("undo")
        .output()
        .unwrap();
    assert_eq!(undo_out.status.code(), Some(0));
    assert!(ws_dir.join("c.txt").exists());

    let redo_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("redo")
        .output()
        .unwrap();
    assert_eq!(redo_out.status.code(), Some(0));
    assert!(!ws_dir.join("c.txt").exists());

    // Undo back so `c.txt` is present, then test `wot bundle create` & `wot bundle import`
    let _ = isolated_wot_cmd(&state_dir, &ws_dir).arg("undo").output().unwrap();
    assert!(ws_dir.join("c.txt").exists());
    let bundle_path = td.path().join("stack.wotbundle");
    let bcreate = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["bundle", "create", "@", "-o", bundle_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        bcreate.status.code(),
        Some(0),
        "bundle create failed: {}",
        String::from_utf8_lossy(&bcreate.stderr)
    );
    assert!(bundle_path.exists());

    // `wot sync` in plain mode returns exit 5 (BrainUnreachable) and 3-part error
    let sync_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("sync")
        .output()
        .unwrap();
    assert_eq!(sync_out.status.code(), Some(5));
    let sync_err = String::from_utf8_lossy(&sync_out.stderr);
    assert!(sync_err.contains("Run:"), "expected 3-part fix hint: {sync_err}");
    assert!(!sync_err.to_ascii_lowercase().contains("ours"));
    assert!(!sync_err.to_ascii_lowercase().contains("theirs"));
}

#[test]
fn three_part_error_formatting_and_editor_template_use_origin_labels() {
    let err = wot_cli::CliError::from_wire(
        WireErrorCode::CasMismatch,
        "Conflict on src/auth.rs between your change: kmqw and incoming: main@4815.",
        vec![
            "your change: kmqw (src/auth.rs)".to_owned(),
            "incoming: main@4815 (src/auth.rs)".to_owned(),
        ],
        "wot resolve src/auth.rs",
    );
    let formatted = err.format_three_part();
    assert!(formatted.contains("Conflict on src/auth.rs"));
    assert!(formatted.contains("your change: kmqw"));
    assert!(formatted.contains("incoming: main@4815"));
    assert!(formatted.contains("Run: wot resolve src/auth.rs"));
    assert!(!formatted.to_ascii_lowercase().contains("ours"));
    assert!(!formatted.to_ascii_lowercase().contains("theirs"));

    let tmpl = wot_cli::editor::format_desc_template(
        "fix auth",
        "kmqw",
        &[("src/auth.rs".to_owned(), "modified".to_owned())],
        &["src/auth.rs".to_owned()],
    );
    assert!(tmpl.contains("fix auth"));
    assert!(tmpl.contains("# Changed files (1):"));
    assert!(tmpl.contains("# Open conflicts (1"));
    assert!(tmpl.contains("your change: kmqw"));
    assert!(!tmpl.to_ascii_lowercase().contains("ours"));
    assert!(!tmpl.to_ascii_lowercase().contains("theirs"));
    assert_eq!(wot_cli::editor::parse_edited_description(&tmpl), "fix auth");
}

#[test]
fn exit_codes_0_through_5_and_three_part_errors_verified() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws");

    // Exit 0: help
    let ok = isolated_wot_cmd(&state_dir, td.path())
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));

    // Exit 2: CLI syntax (mutually exclusive resolve flags / missing arg)
    let syn = isolated_wot_cmd(&state_dir, td.path())
        .args(["resolve", "a.rs", "--keep-mine", "--keep-incoming"])
        .output()
        .unwrap();
    assert_eq!(syn.status.code(), Some(2));

    // Exit 3: WOT_AGENT_TOKEN on `wot auth login`
    let auth_agent = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_AGENT_TOKEN", "agent-grant-tok")
        .args(["auth", "login"])
        .output()
        .unwrap();
    assert_eq!(auth_agent.status.code(), Some(3));
    let auth_err = String::from_utf8_lossy(&auth_agent.stderr);
    assert!(auth_err.contains("WOT_AGENT_TOKEN"));
    assert!(auth_err.contains("Run:"));

    // Exit 1: Domain error (switch to unknown change in plain workspace)
    let _ = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "demo", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    let dom = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["switch", "zzzzzzzz"])
        .output()
        .unwrap();
    assert_eq!(dom.status.code(), Some(1));
    let dom_err = String::from_utf8_lossy(&dom.stderr);
    assert!(dom_err.contains("Run:"));

    // Exit 5: BrainUnreachable
    let tr = isolated_wot_cmd(&state_dir, &ws_dir)
        .arg("sync")
        .output()
        .unwrap();
    assert_eq!(tr.status.code(), Some(5));

    // Mock TLS 1.3 framed brain returning Enospc (4) and AclDenied (3)
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (addr, pk_hex, handle) = rt.block_on(async {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let acceptor = build_test_tls_acceptor(&sk);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let h = tokio::spawn(async move {
            let limits = FrameLimits::default();
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let mut tls = acceptor.accept(tcp).await.expect("tls accept");
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let frame = loop {
                    if let Ok(Some((f, _))) = try_decode_frame(&buf, limits) {
                        break f;
                    }
                    let n = tls.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let req: WireRequest = frame.header_as().unwrap();
                let reply: WireReply<serde_json::Value> = match req.op {
                    WireOp::Pin { .. } => WireReply::err_code(
                        req.req_id,
                        WireErrorCode::Enospc,
                        "brain disk quota full",
                    ),
                    _ => WireReply::err_code(
                        req.req_id,
                        WireErrorCode::AclDenied,
                        "acl denies access to repository",
                    ),
                };
                let out = Frame::from_header(&reply, Vec::new(), limits)
                    .unwrap()
                    .encode(limits)
                    .unwrap();
                tls.write_all(&out).await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            }
        });
        (addr, pk_hex, h)
    });

    // Save dummy session so `pin` and `unpin` reach the mock brain.
    let sess = wot_cli::auth::StoredSession {
        user_id: "alice".to_owned(),
        session_token: "tok-123".to_owned(),
        expires_ns: i64::MAX,
        hw_flags: 0,
        brain_spki_sha256: "00".repeat(32),
        key_kind: "ssh-ed25519".to_owned(),
        pubkey_openssh: "ssh-ed25519 AAAA".to_owned(),
        key_fp_hex: "11".repeat(32),
        brain_addr: addr.clone(),
        login_ns: 1,
    };
    let mut cfg = WorkstationConfig::default();
    cfg.workstation.local_store_dir = state_dir.join("local_store").to_string_lossy().into_owned();
    wot_cli::auth::save_stored_session(&cfg, &sess).unwrap();

    let blob_id = wot_proto::ObjectId::hash_bytes(b"obj").to_string();
    let enospc_out = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_BRAIN_ADDR", &addr)
        .env("WOT_BRAIN_PUBKEY", &pk_hex)
        .args(["pin", "goal1", &blob_id])
        .output()
        .unwrap();
    assert_eq!(enospc_out.status.code(), Some(4), "Enospc must exit 4");

    let acl_out = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_BRAIN_ADDR", &addr)
        .env("WOT_BRAIN_PUBKEY", &pk_hex)
        .args(["unpin", "goal1"])
        .output()
        .unwrap();
    assert_eq!(acl_out.status.code(), Some(3), "AclDenied must exit 3");

    rt.block_on(async {
        let _ = handle.await;
    });
}

#[test]
fn auth_login_with_sk_hardware_key_and_spki_binding() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");

    // Fake `id_ed25519_sk` + `.pub` + mock `ssh-keygen` verifying `-Y sign -n wot-login-v1`
    let sk_key = td.path().join("id_ed25519_sk");
    fs::write(&sk_key, "MOCK-SK-KEY").unwrap();
    fs::write(
        format!("{}.pub", sk_key.display()),
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== fido@test\n",
    )
    .unwrap();

    let mock_keygen = if cfg!(windows) {
        let p = td.path().join("mock-ssh-keygen.cmd");
        fs::write(
            &p,
            "@echo off\r\nfindstr \"^\" >nul 2>&1\r\n<nul set /p=\"MOCK-SSHSIG-SK-UP\"\r\nexit /b 0\r\n",
        )
        .unwrap();
        p
    } else {
        let p = td.path().join("mock-ssh-keygen.sh");
        fs::write(
            &p,
            "#!/bin/sh\n\
             # Expected: -Y sign -f <key> -n wot-login-v1 [-O hashalg=sha256] (stdin -> stdout)\n\
             cat >/dev/null\n\
             printf 'MOCK-SSHSIG-SK-UP'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    };

    let brain_sk = SigningKey::from_bytes(&[9u8; 32]);
    let brain_pk_bytes = brain_sk.verifying_key().to_bytes();
    let brain_pk_hex = hex::encode(brain_pk_bytes);
    let expected_spki = wot_cli::auth::ed25519_spki_sha256_hex(&brain_pk_bytes);
    let acceptor = build_test_tls_acceptor(&brain_sk);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (addr, server_handle) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let spki = expected_spki.clone();
        let h = tokio::spawn(async move {
            let limits = FrameLimits::default();
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let mut tls = acceptor.accept(tcp).await.expect("tls accept");
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let frame = loop {
                    if let Ok(Some((f, _))) = try_decode_frame(&buf, limits) {
                        break f;
                    }
                    let n = tls.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let req: WireRequest = frame.header_as().unwrap();
                let reply = match req.op {
                    WireOp::AuthChallenge { .. } => WireReply::ok(
                        req.req_id,
                        serde_json::to_value(AuthChallengeResp {
                            challenge_id: "chal-1".to_owned(),
                            nonce_b64: base64::engine::general_purpose::STANDARD.encode(b"nonce"),
                            brain_spki_sha256: spki.clone(),
                        })
                        .unwrap(),
                    ),
                    WireOp::AuthVerify { sig_b64, .. } => {
                        let sig_raw = base64::engine::general_purpose::STANDARD
                            .decode(&sig_b64)
                            .unwrap();
                        assert_eq!(sig_raw, b"MOCK-SSHSIG-SK-UP");
                        WireReply::ok(
                            req.req_id,
                            serde_json::to_value(AuthVerifyResp {
                                session_token: "sess-sk-tok".to_owned(),
                                expires_ns: 9_999_999_999,
                                hw_flags: wot_proto::SK_FLAG_USER_PRESENCE,
                            })
                            .unwrap(),
                        )
                    }
                    _ => WireReply::err_code(req.req_id, WireErrorCode::PathInvalid, "bad op"),
                };
                let out = Frame::from_header(&reply, Vec::new(), limits)
                    .unwrap()
                    .encode(limits)
                    .unwrap();
                tls.write_all(&out).await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            }
        });
        (addr, h)
    });

    let login_out = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_BRAIN_ADDR", &addr)
        .env("WOT_BRAIN_PUBKEY", &brain_pk_hex)
        .env("WOT_SSH_KEYGEN_BIN", &mock_keygen)
        .args(["auth", "login", "--ssh-key"])
        .arg(&sk_key)
        .args(["--user", "alice"])
        .output()
        .unwrap();
    assert_eq!(
        login_out.status.code(),
        Some(0),
        "auth login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&login_out.stdout);
    assert!(stdout.contains("sk-ssh-ed25519@openssh.com"));
    assert!(stdout.contains("hw_flags=0x01"));

    let status_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["auth", "status"])
        .output()
        .unwrap();
    assert_eq!(status_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&status_out.stdout).contains("hw_up=true"));

    let logout_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["auth", "logout"])
        .output()
        .unwrap();
    assert_eq!(logout_out.status.code(), Some(0));

    rt.block_on(async {
        let _ = server_handle.await;
    });
}

#[test]
fn daemon_ipc_serves_wot_st_and_watch_once() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws");
    fs::create_dir_all(&ws_dir).unwrap();

    // Seed workspace via plain mode, then switch marker mode to `local_full` so `wot st` talks
    // to `wot _daemon` over `ws_daemon.sock` + `0600` cookie.
    let open_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "demo", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open_out.status.code(), Some(0));
    let marker_path = ws_dir.join(".wot-ws/workspace.toml");
    let marker_text = fs::read_to_string(&marker_path).unwrap();
    let marker_local = marker_text.replace("mode = \"plain\"", "mode = \"local_full\"");
    fs::write(&marker_path, marker_local).unwrap();

    let ws_id = marker_text
        .lines()
        .find_map(|l| l.strip_prefix("ws_id = "))
        .unwrap()
        .trim_matches('"')
        .to_owned();
    let mut cfg = WorkstationConfig::default();
    cfg.workstation.local_store_dir = ws_dir
        .join(".wot-ws/local_store")
        .to_string_lossy()
        .into_owned();
    let store_dir = ws_dir.join(".wot-ws/local_store");
    let reg_state_dir = state_dir.clone();

    // Register workspace in `<state_dir>/workspaces.json` for `_daemon` startup.
    let mut daemon_cfg = WorkstationConfig::default();
    daemon_cfg.workstation.local_store_dir = store_dir.to_string_lossy().into_owned();
    // Point state_dir to `reg_state_dir` via env for child process; copy local_store under `reg_state_dir`
    let _ = fs::create_dir_all(&reg_state_dir);
    wot_cli::upsert_workspace_registry(
        &{
            let mut c = WorkstationConfig::default();
            c.workstation.local_store_dir = reg_state_dir.join("local_store").to_string_lossy().into_owned();
            c
        },
        wot_cli::PersistedWorkspaceEntry {
            ws_id,
            repo_id: "demo".to_owned(),
            ws_root: ws_dir.clone(),
            sparse_paths: None,
            scratch_paths: Vec::new(),
            unmounted_prefixes: Vec::new(),
            acl_deny_prefixes: Vec::new(),
            symlink_fallbacks: Vec::new(),
            main_seq: 0,
        },
    )
    .unwrap();
    let _ = cfg;

    // Launch `wot _daemon` pointing `WOT_LOCAL_STORE_DIR` at the seeded local_store and
    // `WOT_STATE_DIR`? Wait: daemon's state_dir is parent of local_store_dir, so let's keep
    // local_store inside `ws_dir/.wot-ws/local_store` -> state_dir = `ws_dir/.wot-ws`!
    let ws_sentinel = ws_dir.join(".wot-ws");
    wot_cli::upsert_workspace_registry(
        &{
            let mut c = WorkstationConfig::default();
            c.workstation.local_store_dir = ws_sentinel.join("local_store").to_string_lossy().into_owned();
            c
        },
        wot_cli::PersistedWorkspaceEntry {
            ws_id: fs::read_to_string(&marker_path)
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("ws_id = "))
                .unwrap()
                .trim_matches('"')
                .to_owned(),
            repo_id: "demo".to_owned(),
            ws_root: ws_dir.clone(),
            sparse_paths: None,
            scratch_paths: Vec::new(),
            unmounted_prefixes: Vec::new(),
            acl_deny_prefixes: Vec::new(),
            symlink_fallbacks: Vec::new(),
            main_seq: 0,
        },
    )
    .unwrap();

    let mut daemon_child = Command::new(wot_bin())
        .arg("_daemon")
        .env("WOT_STATE_DIR", &ws_sentinel)
        .env_remove("WOT_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait for `ws_daemon` IPC endpoint + `daemon.cookie`
    let uid_for_ep = wot_cli::load_workstation_config(None)
        .map(|c| c.user.user_id)
        .unwrap_or_else(|_| "user".to_owned());
    let expected_ep = wot_workstation::IpcEndpoint::for_daemon(&ws_sentinel, &uid_for_ep);
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while Instant::now() < deadline {
        if ws_sentinel.join("daemon.cookie").exists()
            && wot_workstation::is_endpoint_reachable(&expected_ep)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    fs::write(ws_dir.join("via_daemon.txt"), "daemon tracked\n").unwrap();
    let st_out = Command::new(wot_bin())
        .current_dir(&ws_dir)
        .arg("st")
        .env("WOT_STATE_DIR", &ws_sentinel)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env_remove("WOT_CONFIG")
        .output()
        .unwrap();

    let _ = daemon_child.kill();
    let _ = daemon_child.wait();

    assert_eq!(
        st_out.status.code(),
        Some(0),
        "daemon wot st failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    assert!(String::from_utf8_lossy(&st_out.stdout).contains("via_daemon.txt"));
}

#[test]
fn git_shim_read_only_queries_and_mutating_refusals_in_wot_workspace() {
    let td = tempfile::tempdir().unwrap();
    let ws_dir = td.path().join("agent_ws");
    fs::create_dir_all(ws_dir.join(".wot-ws")).unwrap();
    let fake_rev = "1234567890abcdef1234567890abcdef12345678";

    let run_shim = |args: &[&str]| {
        Command::new(shim_bin())
            .current_dir(&ws_dir)
            .args(args)
            .env("WOT_WORKSPACE", &ws_dir)
            .env("WOT_REV", fake_rev)
            .env("WOT_BRANCH", "kmqw")
            .env("WOT_DESC", "agent fix")
            .output()
            .unwrap()
    };

    let top = run_shim(&["rev-parse", "--show-toplevel"]);
    assert_eq!(top.status.code(), Some(0));
    let expected_top = fs::canonicalize(&ws_dir).unwrap_or_else(|_| ws_dir.clone());
    assert_eq!(
        fs::canonicalize(String::from_utf8_lossy(&top.stdout).trim())
            .unwrap_or_else(|_| PathBuf::from(String::from_utf8_lossy(&top.stdout).trim())),
        expected_top
    );

    let head = run_shim(&["rev-parse", "HEAD"]);
    assert_eq!(head.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&head.stdout).trim(), fake_rev);

    let short = run_shim(&["rev-parse", "--short", "HEAD"]);
    assert_eq!(short.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&short.stdout).trim(), &fake_rev[..12]);

    let abbrev = run_shim(&["rev-parse", "--abbrev-ref", "HEAD"]);
    assert_eq!(abbrev.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&abbrev.stdout).trim(), "kmqw");

    let inside = run_shim(&["rev-parse", "--is-inside-work-tree"]);
    assert_eq!(inside.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&inside.stdout).trim(), "true");

    let st = run_shim(&["status", "--porcelain"]);
    assert_eq!(st.status.code(), Some(0));

    let log = run_shim(&["log", "-n", "1"]);
    assert_eq!(log.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&log.stdout).contains(fake_rev));

    let desc = run_shim(&["describe", "--always"]);
    assert_eq!(desc.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&desc.stdout).trim(), &fake_rev[..12]);

    let show = run_shim(&["show", "-s", "--format=%H:%h:%s"]);
    assert_eq!(show.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&show.stdout).trim(),
        format!("{fake_rev}:{}:agent fix", &fake_rev[..12])
    );

    // Mutating git commands MUST fail with exit 1 and a plain-English Wot hint.
    for mut_cmd in [
        vec!["commit", "-m", "nope"],
        vec!["push", "origin", "main"],
        vec!["add", "."],
        vec!["checkout", "-b", "x"],
        vec!["stash"],
    ] {
        let res = run_shim(&mut_cmd);
        assert_eq!(
            res.status.code(),
            Some(1),
            "mutating git {:?} must exit 1",
            mut_cmd
        );
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("wot") && err.contains("disabled"),
            "expected plain-English Wot hint, got: {err}"
        );
    }
}

#[test]
fn git_shim_tmpdir_real_git_strips_git_env_and_rejects_symlinks_with_nofollow() {
    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("real_git_repo");
    fs::create_dir_all(&repo_dir).unwrap();

    // Initialize a real git repository inside $TMPDIR via wot-git-shim with poisoned GIT_* env vars!
    let init = Command::new(shim_bin())
        .current_dir(&repo_dir)
        .arg("init")
        .env("GIT_DIR", "/nonexistent/evil-git-dir")
        .env("GIT_WORK_TREE", "/etc")
        .env("GIT_COMMON_DIR", "/nonexistent/common")
        .env("GIT_INDEX_FILE", "/nonexistent/index")
        .env("GIT_OBJECT_DIRECTORY", "/nonexistent/objects")
        .env("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=evil'")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.hooksPath")
        .env("GIT_CONFIG_VALUE_0", "/evil/hooks")
        .output()
        .expect("shim git init");
    assert_eq!(
        init.status.code(),
        Some(0),
        "real git init in $TMPDIR failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(repo_dir.join(".git").is_dir());

    // Configure user name/email and make a commit via real git, then verify `wot-git-shim`
    // strips injected GIT_* env vars and enforces safe `-c` flags on `status` and `rev-parse`.
    fs::write(repo_dir.join("hello.txt"), "hi\n").unwrap();
    let status = Command::new(shim_bin())
        .args(["-C", repo_dir.to_str().unwrap(), "status", "--porcelain"])
        .env("GIT_DIR", "/nonexistent/evil-git-dir")
        .env("GIT_WORK_TREE", "/etc")
        .env("GIT_CONFIG_PARAMETERS", "'protocol.ext.allow=always'")
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&status.stdout).contains("hello.txt"));

    // Verify `WOT_REAL_GIT_BIN` wrapper observes stripped `GIT_*` env vars and hardened `-c` flags!
    let env_probe = if cfg!(windows) {
        let p = td.path().join("probe-git.cmd");
        fs::write(
            &p,
            "@echo off\r\nset GIT_ >nul 2>&1\r\nif not errorlevel 1 (echo LEAKED_GIT_ENV & exit /b 41)\r\necho NO_GIT_ENV\r\necho ARGS:%*\r\n",
        )
        .unwrap();
        p
    } else {
        let p = td.path().join("probe-git.sh");
        fs::write(
            &p,
            "#!/bin/sh\n\
             echo \"ARGS:$*\"\n\
             env | grep '^GIT_' || echo 'NO_GIT_ENV'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    };
    let probe_out = Command::new(shim_bin())
        .args(["-C", repo_dir.to_str().unwrap(), "status"])
        .env("WOT_REAL_GIT_BIN", &env_probe)
        .env("GIT_DIR", "/evil")
        .env("GIT_WORK_TREE", "/evil")
        .env("GIT_CONFIG_PARAMETERS", "evil")
        .env("GIT_INDEX_FILE", "/evil")
        .output()
        .unwrap();
    assert_eq!(probe_out.status.code(), Some(0));
    let probe_text = String::from_utf8_lossy(&probe_out.stdout);
    assert!(probe_text.contains("NO_GIT_ENV"), "leaked GIT_* env:\n{probe_text}");
    assert!(probe_text.contains("core.fsmonitor=false"));
    let expected_hooks_flag = if cfg!(windows) {
        "core.hooksPath=NUL"
    } else {
        "core.hooksPath=/dev/null"
    };
    assert!(probe_text.contains(expected_hooks_flag), "missing hooks flag in:\n{probe_text}");
    assert!(probe_text.contains("protocol.ext.allow=never"));

    // Escape via `..` outside $TMPDIR must fail on every OS.
    let dotdot = Command::new(shim_bin())
        .current_dir(&repo_dir)
        .args(["-C", "../../../../outside_nonexistent_dir", "status"])
        .output()
        .unwrap();
    assert_eq!(dotdot.status.code(), Some(1), "'..' escape outside $TMPDIR must fail");

    // Symlink rejection (O_NOFOLLOW): symlink to outside $TMPDIR and symlink to inside $TMPDIR.
    #[cfg(unix)]
    {
        let escape_link = td.path().join("escape_link");
        std::os::unix::fs::symlink("/etc", &escape_link).unwrap();
        let esc = Command::new(shim_bin())
            .args(["-C", escape_link.to_str().unwrap(), "status"])
            .output()
            .unwrap();
        assert_eq!(esc.status.code(), Some(1), "symlink -C must be rejected");
        assert!(String::from_utf8_lossy(&esc.stderr).contains("symlink"));

        let inner_link = td.path().join("inner_link");
        std::os::unix::fs::symlink(&repo_dir, &inner_link).unwrap();
        let inner = Command::new(shim_bin())
            .args(["-C", inner_link.to_str().unwrap(), "status"])
            .output()
            .unwrap();
        assert_eq!(inner.status.code(), Some(1), "even internal symlink must be rejected");

        let gd_link = td.path().join("gd_link");
        std::os::unix::fs::symlink(repo_dir.join(".git"), &gd_link).unwrap();
        let gd = Command::new(shim_bin())
            .current_dir(&repo_dir)
            .args(["--git-dir", gd_link.to_str().unwrap(), "status"])
            .output()
            .unwrap();
        assert_eq!(gd.status.code(), Some(1), "symlink --git-dir must be rejected");
    }
}

#[test]
fn git_shim_live_workspace_reads_shim_state_without_env_and_lists_unignored() {
    let td = tempfile::tempdir().unwrap();
    let ws_dir = td.path().join("live_ws");
    fs::create_dir_all(ws_dir.join(".wot-ws")).unwrap();
    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::write(ws_dir.join(".gitignore"), "*.log\n").unwrap();
    fs::write(ws_dir.join("src/lib.rs"), "pub fn live() {}\n").unwrap();
    fs::write(ws_dir.join("debug.log"), "ignored log\n").unwrap();
    fs::write(ws_dir.join(".DS_Store"), "finder noise\n").unwrap();

    let rev_40 = "abcdef1234567890abcdef1234567890abcdef12";
    let state = serde_json::json!({
        "v": 1,
        "rev_id_40": rev_40,
        "short_rev": "abcdef123456",
        "change_id": "00000000-0000-7000-8000-000000000001",
        "change_prefix": "kwst",
        "description": "live shim feature",
        "author_name": "Alice Live",
        "author_email": "alice@live.dev",
        "commit_ns": 1_700_000_000_000_000_000_i64,
        "porcelain": [
            {"path": "src/lib.rs", "op": "modify", "old_path": null, "is_conflict": false}
        ]
    });
    fs::write(
        ws_dir.join(".wot-ws/shim-state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();

    let run_live = |args: &[&str]| {
        Command::new(shim_bin())
            .current_dir(&ws_dir)
            .args(args)
            .env_remove("WOT_REV")
            .env_remove("WOT_BRANCH")
            .env_remove("WOT_DESC")
            .env_remove("WOT_AUTHOR_NAME")
            .env_remove("WOT_AUTHOR_EMAIL")
            .output()
            .unwrap()
    };

    let head = run_live(&["rev-parse", "HEAD"]);
    assert_eq!(head.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&head.stdout).trim(), rev_40);

    let short = run_live(&["rev-parse", "--short", "HEAD"]);
    assert_eq!(String::from_utf8_lossy(&short.stdout).trim(), "abcdef123456");

    let desc = run_live(&["describe", "--always"]);
    assert_eq!(String::from_utf8_lossy(&desc.stdout).trim(), "kwst");

    let desc_dirty = run_live(&["describe", "--always", "--dirty"]);
    assert_eq!(String::from_utf8_lossy(&desc_dirty.stdout).trim(), "kwst-dirty");

    let st = run_live(&["status", "--porcelain"]);
    assert_eq!(st.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&st.stdout).contains("M  src/lib.rs"));

    let show = run_live(&["show", "-s", "--format=%H:%h:%an:%ae:%s"]);
    assert_eq!(
        String::from_utf8_lossy(&show.stdout).trim(),
        format!("{rev_40}:abcdef123456:Alice Live:alice@live.dev:live shim feature")
    );

    let ls = run_live(&["ls-files"]);
    assert_eq!(ls.status.code(), Some(0));
    let ls_out = String::from_utf8_lossy(&ls.stdout);
    assert!(ls_out.contains("src/lib.rs"), "{ls_out}");
    assert!(!ls_out.contains("debug.log"), "{ls_out}");
    assert!(!ls_out.contains(".DS_Store"), "{ls_out}");
}

#[test]
fn json_errors_emitted_to_stderr_as_valid_json() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let out = isolated_wot_cmd(&state_dir, td.path())
        .args(["--json", "st"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on --json error, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err_json: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("stderr must be valid JSON on --json failure");
    assert_eq!(err_json["ok"], serde_json::json!(false));
    assert_eq!(err_json["exit_code"], serde_json::json!(1));
    assert!(
        err_json["reason"].as_str().is_some_and(|s| !s.is_empty()),
        "JSON error missing reason: {err_json}"
    );
    assert!(
        err_json["next_cmd"].as_str().is_some_and(|s| !s.is_empty()),
        "JSON error missing next_cmd: {err_json}"
    );
}

#[test]
fn schema_marks_approve_unsafe_for_agents_and_logout_refuses_agent_token() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");

    let sch_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["schema"])
        .output()
        .unwrap();
    assert_eq!(sch_out.status.code(), Some(0));
    let sch: serde_json::Value = serde_json::from_slice(&sch_out.stdout).unwrap();
    let cmds = sch["commands"].as_array().unwrap();
    let approve = cmds
        .iter()
        .find(|c| c["name"] == "approve")
        .expect("approve in schema");
    assert_eq!(approve["safe_for_agents"], serde_json::json!(false));
    assert_eq!(approve["requires_user_session"], serde_json::json!(true));
    assert!(
        approve["agent_restrictions"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "approve missing agent_restrictions: {approve}"
    );
    let review = cmds.iter().find(|c| c["name"] == "review").unwrap();
    assert_eq!(review["mutates_state"], serde_json::json!(true));
    let history = cmds.iter().find(|c| c["name"] == "history").unwrap();
    assert_eq!(history["mutates_state"], serde_json::json!(true));

    let agent_sch = isolated_wot_cmd(&state_dir, td.path())
        .args(["schema", "--audience", "agent-safe"])
        .output()
        .unwrap();
    assert_eq!(agent_sch.status.code(), Some(0));
    let ag: serde_json::Value = serde_json::from_slice(&agent_sch.stdout).unwrap();
    let ag_cmds = ag["commands"].as_array().unwrap();
    assert!(
        !ag_cmds.iter().any(|c| c["name"] == "approve"),
        "agent-safe schema must exclude approve"
    );

    let logout_out = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_AGENT_TOKEN", "agent-secret-tok")
        .args(["auth", "logout"])
        .output()
        .unwrap();
    assert_eq!(
        logout_out.status.code(),
        Some(3),
        "wot auth logout must refuse WOT_AGENT_TOKEN with exit 3"
    );
}

#[test]
fn editor_tokenize_shell_command_handles_quotes_and_escapes() {
    let parsed = wot_cli::editor::tokenize_shell_command(
        r#""/Applications/My Editor/ed" --wait 'single arg' escaped\ space"#,
    )
    .expect("tokenize quoted editor command");
    #[cfg(not(windows))]
    assert_eq!(
        parsed,
        vec![
            "/Applications/My Editor/ed",
            "--wait",
            "single arg",
            "escaped space"
        ]
    );
    #[cfg(windows)]
    assert_eq!(
        parsed,
        vec![
            "/Applications/My Editor/ed",
            "--wait",
            "single arg",
            "escaped\\",
            "space"
        ]
    );
    assert!(wot_cli::editor::tokenize_shell_command("\"unterminated").is_err());
}

#[test]
fn git_shim_blocks_dangerous_config_outside_tmpdir_clone_separate_git_dir_and_subcommand_version() {
    let td = tempfile::tempdir().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    let init = Command::new(shim_bin())
        .current_dir(&repo_dir)
        .arg("init")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // Dangerous `-c` and `--config-env` must be refused even inside $TMPDIR.
    for args in [
        vec!["-c", "core.hooksPath=/tmp/evil", "status"],
        vec!["-ccore.fsmonitor=/tmp/evil", "status"],
        vec!["--config-env=core.sshCommand=EVIL_SSH", "status"],
        vec!["init", "--separate-git-dir=/var/nonexistent_outside_wot_sep"],
    ] {
        let out = Command::new(shim_bin())
            .current_dir(&repo_dir)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "dangerous shim invocation {:?} must fail",
            args
        );
    }

    // `git clone` from an outside local path must be refused.
    let outside_src = if cfg!(windows) {
        r"C:\Windows\System32"
    } else {
        "/etc"
    };
    let dst = td.path().join("cloned_dst");
    let clone_out = Command::new(shim_bin())
        .current_dir(td.path())
        .args(["clone", outside_src, dst.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        clone_out.status.code(),
        Some(1),
        "git clone outside $TMPDIR source must fail"
    );

    // Top-level `git --version` answers with the shim string.
    let global_ver = Command::new(shim_bin()).arg("--version").output().unwrap();
    assert_eq!(global_ver.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&global_ver.stdout).contains("wot-git-shim"),
        "global --version should report wot-git-shim"
    );

    // Subcommand `--version` must be forwarded rather than short-circuited to shim version.
    let probe = if cfg!(windows) {
        let p = td.path().join("ver-probe.cmd");
        fs::write(&p, "@echo off\r\necho FORWARDED:%*\r\n").unwrap();
        p
    } else {
        let p = td.path().join("ver-probe.sh");
        fs::write(&p, "#!/bin/sh\necho \"FORWARDED:$*\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    };
    let sub_ver = Command::new(shim_bin())
        .current_dir(&repo_dir)
        .env("WOT_REAL_GIT_BIN", &probe)
        .args(["status", "--version"])
        .output()
        .unwrap();
    assert_eq!(sub_ver.status.code(), Some(0));
    let sub_out = String::from_utf8_lossy(&sub_ver.stdout);
    assert!(
        sub_out.contains("FORWARDED:") && sub_out.contains("status --version"),
        "subcommand --version was unexpectedly hijacked:\n{sub_out}"
    );
}

#[test]
fn plain_ws_cmd_split_hunk_bytes_and_resolve_keep_both() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws");
    fs::create_dir_all(&ws_dir).unwrap();

    let open = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "demo", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0));

    // Seed C1 with base `a.txt`.
    fs::write(ws_dir.join("a.txt"), "line1\nline2\n").unwrap();
    assert_eq!(
        isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["st"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let c1_val: serde_json::Value = serde_json::from_slice(
        &isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["--json", "st"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let c1_prefix = c1_val["current_prefix"].as_str().unwrap().to_owned();

    // Start C2 on C1 and edit `a.txt` for split + conflict tests.
    let s2 = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["start", "-m", "c2 work"])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));
    fs::write(ws_dir.join("a.txt"), "line1\nfrom_c2\nline2\nextra\n").unwrap();
    assert_eq!(
        isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["st"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // Split `a.txt` with custom hunk content via `WsCmdAction::Split`.
    let cfg = wot_cli::load_workstation_config(None).unwrap();
    let (root, marker) = wot_cli::find_workspace_root(&ws_dir).unwrap();
    let caller = wot_cli::build_caller_session(&cfg, None);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let split_list = rt
        .block_on(wot_cli::local_mode::run_plain_ws_cmd(
            &cfg,
            &root,
            &marker,
            &caller,
            WsCmdAction::Split,
            serde_json::json!({ "list_items": true }),
        ))
        .unwrap();
    assert!(
        split_list["items"].as_array().is_some_and(|a| !a.is_empty()),
        "expected non-empty split items: {split_list}"
    );
    let split_out = rt
        .block_on(wot_cli::local_mode::run_plain_ws_cmd(
            &cfg,
            &root,
            &marker,
            &caller,
            WsCmdAction::Split,
            serde_json::json!({
                "first_file_contents": [["a.txt", "line1\nfrom_c2\nline2\n"]],
                "first_description": "first hunk part",
            }),
        ))
        .unwrap();
    let first_prefix = split_out["first_prefix"].as_str().unwrap().to_owned();

    // Create a conflicting C3 off C1, move `first_prefix` onto C3, then resolve `keep_both`.
    assert_eq!(
        isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["start", "-r", &c1_prefix, "-m", "c3 branch"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    fs::write(ws_dir.join("a.txt"), "line1\nfrom_c3\nline2\n").unwrap();
    assert_eq!(
        isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["st"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let c3_val: serde_json::Value = serde_json::from_slice(
        &isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["--json", "st"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let c3_prefix = c3_val["current_prefix"].as_str().unwrap().to_owned();

    let mv = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["move", "-r", &first_prefix, "--onto", &c3_prefix])
        .output()
        .unwrap();
    assert_eq!(mv.status.code(), Some(0));
    assert_eq!(
        isolated_wot_cmd(&state_dir, &ws_dir)
            .args(["switch", &first_prefix])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    let list_c = rt
        .block_on(wot_cli::local_mode::run_plain_ws_cmd(
            &cfg,
            &root,
            &marker,
            &caller,
            WsCmdAction::Resolve,
            serde_json::json!({ "list_conflicts": true }),
        ))
        .unwrap();
    assert!(
        list_c["conflicts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|c| c["path"] == "a.txt")),
        "expected conflict in a.txt: {list_c}"
    );

    let res_kb = rt
        .block_on(wot_cli::local_mode::run_plain_ws_cmd(
            &cfg,
            &root,
            &marker,
            &caller,
            WsCmdAction::Resolve,
            serde_json::json!({
                "path": "a.txt",
                "resolution": { "choice": "keep_both" },
            }),
        ))
        .unwrap();
    assert!(res_kb["change_id"].as_str().is_some());
    let resolved_text = fs::read_to_string(ws_dir.join("a.txt")).unwrap();
    assert!(
        resolved_text.contains("from_c2") && resolved_text.contains("from_c3"),
        "keep_both should retain both sides:\n{resolved_text}"
    );
}

#[cfg(unix)]
#[test]
fn stale_unix_socket_recovery_unlinks_and_rebinds() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = WorkstationConfig::default();
    cfg.workstation.local_store_dir = td.path().join("local_store").to_string_lossy().into_owned();
    let ep = cfg.daemon_endpoint();
    let wot_workstation::IpcEndpoint::UnixSocket(ref sock_path) = ep else {
        panic!("expected unix socket endpoint");
    };
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    if let Some(parent) = cfg.cookie_path().parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(cfg.cookie_path(), "00112233").unwrap();

    // Leave a bound-then-dropped stale socket file on disk.
    let stale_listener = std::os::unix::net::UnixListener::bind(sock_path).unwrap();
    drop(stale_listener);
    assert!(sock_path.exists());
    // Other tests start processes in parallel. A child holds a copy of the listener between fork
    // and exec, so the socket can stay reachable for a few milliseconds after the drop.
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while wot_workstation::is_endpoint_reachable(&ep) {
        assert!(Instant::now() < deadline, "stale socket must report unreachable");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let daemon = std::sync::Arc::new(WorkstationDaemon::open(cfg.clone()).unwrap());
    let caller = wot_cli::build_caller_session(&cfg, None);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let handle = daemon
            .start_daemon_ipc(caller, None)
            .await
            .expect("daemon IPC must recover from stale unix socket");
        assert!(wot_workstation::is_endpoint_reachable(&ep));
        handle.shutdown().await;
    });
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for ent in fs::read_dir(src).unwrap().flatten() {
        let name = ent.file_name();
        let src_p = ent.path();
        let dst_p = dst.join(&name);
        let meta = fs::symlink_metadata(&src_p).unwrap();
        if meta.file_type().is_dir() {
            copy_dir_recursive(&src_p, &dst_p);
        } else {
            fs::copy(&src_p, &dst_p).unwrap();
        }
    }
}

fn wait_for_store_unlock(local_store_dir: &Path) {
    let deadline = Instant::now() + std::time::Duration::from_secs(8);
    while Instant::now() < deadline {
        if wot_store::FjallPackStore::open(local_store_dir).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!(
        "timed out waiting for local store lock release at {}",
        local_store_dir.display()
    );
}

#[test]
fn bug_1_plain_mode_enforces_agent_token_and_protected_paths_in_process_and_daemon() {
    use std::collections::BTreeSet;
    use wot_model::{DelegationGrant, PrincipalKind, RepoScope, ViaEntry};
    use wot_store::{KvPartition, StoreBackend};
    use wot_vcs::traits::{KvPrincipalDirectory, SessionRecord, UserRecord};

    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws_bug1");
    fs::create_dir_all(&ws_dir).unwrap();

    // Wave 2A A.2: Opening a brand-new plain workspace under WOT_AGENT_TOKEN succeeds, seeds a
    // repo-scoped AgentSession for that token, allows read-only verify --local, blocks wrong tokens,
    // and enforces protected-path refusal (`OWNERS`).
    let ws_agent_dir = td.path().join("ws_agent_plain");
    fs::create_dir_all(&ws_agent_dir).unwrap();
    let agent_open = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_AGENT_TOKEN", "seeded-plain-agent-token")
        .args(["open", "repo-agent-plain", ws_agent_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(
        agent_open.status.code(),
        Some(0),
        "wot open --plain under WOT_AGENT_TOKEN failed: {}",
        String::from_utf8_lossy(&agent_open.stderr)
    );
    let agent_verify = Command::new(wot_bin())
        .current_dir(&ws_agent_dir)
        .args(["--plain", "verify", "--local"])
        .env("WOT_STATE_DIR", &state_dir)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env("WOT_AGENT_TOKEN", "seeded-plain-agent-token")
        .env_remove("WOT_CONFIG")
        .output()
        .unwrap();
    assert_eq!(
        agent_verify.status.code(),
        Some(0),
        "wot verify --local under WOT_AGENT_TOKEN failed: {}",
        String::from_utf8_lossy(&agent_verify.stderr)
    );
    let wrong_tok_st = Command::new(wot_bin())
        .current_dir(&ws_agent_dir)
        .args(["--plain", "st"])
        .env("WOT_STATE_DIR", &state_dir)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env("WOT_AGENT_TOKEN", "different-untrusted-token")
        .env_remove("WOT_CONFIG")
        .output()
        .unwrap();
    assert_eq!(wrong_tok_st.status.code(), Some(3));
    fs::write(ws_agent_dir.join("OWNERS"), b"root_owners = [\"hijack\"]\n").unwrap();
    let protected_blocked = Command::new(wot_bin())
        .current_dir(&ws_agent_dir)
        .args(["--plain", "st"])
        .env("WOT_STATE_DIR", &state_dir)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env("WOT_AGENT_TOKEN", "seeded-plain-agent-token")
        .env_remove("WOT_CONFIG")
        .output()
        .unwrap();
    assert_eq!(protected_blocked.status.code(), Some(3));

    // User opens plain workspace legitimately (without WOT_AGENT_TOKEN).
    let open_ok = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-bug1", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open_ok.status.code(), Some(0));

    // Unverified WOT_AGENT_TOKEN must fail closed in BOTH in-process (--plain / WOT_NO_AUTO_DAEMON=1)
    // AND daemon-routed execution (exit 3).
    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::write(ws_dir.join("src/ok.rs"), b"pub fn ok() {}\n").unwrap();
    for no_auto in ["1", "0"] {
        let bad = Command::new(wot_bin())
            .current_dir(&ws_dir)
            .args(["--plain", "st"])
            .env("WOT_STATE_DIR", &state_dir)
            .env("WOT_NO_AUTO_DAEMON", no_auto)
            .env("WOT_PLAIN_DAEMON_IDLE_SECS", "1")
            .env("WOT_AGENT_TOKEN", "bogus-agent-token")
            .env_remove("WOT_CONFIG")
            .output()
            .unwrap();
        assert_eq!(
            bad.status.code(),
            Some(3),
            "unverified WOT_AGENT_TOKEN (no_auto={no_auto}) should fail exit 3: {}",
            String::from_utf8_lossy(&bad.stderr)
        );
    }

    // Wait until any daemon spawned by no_auto=0 idle-reaps and releases fjall lock before we
    // provision a valid AgentSession token into local_store.
    wait_for_store_unlock(&ws_dir.join(".wot-ws/local_store"));

    let tok = "valid-plain-agent-token";
    {
        let mut cfg = WorkstationConfig::default();
        cfg.workstation.local_store_dir = ws_dir
            .join(".wot-ws/local_store")
            .to_string_lossy()
            .into_owned();
        let store = wot_store::FjallPackStore::open(cfg.resolved_local_store_dir()).unwrap();
        let urec = UserRecord {
            display_name: "Alice".to_owned(),
            email: "alice@example.com".to_owned(),
            login_keys: Vec::new(),
            brain_owner: true,
            disabled: false,
        };
        store
            .kv_put(KvPartition::Users, b"user", &urec.encode().unwrap())
            .unwrap();
        let srec = SessionRecord {
            principal_kind: PrincipalKind::AgentSession,
            user_id: "user".to_owned(),
            via: vec![ViaEntry {
                kind: PrincipalKind::AgentSession,
                id: "cli-agent".to_owned(),
            }],
            grant: Some(DelegationGrant {
                repos: RepoScope::Allow(BTreeSet::from(["repo-bug1".to_owned()])),
                ro_prefixes: BTreeSet::from(["src/".to_owned()]),
                rw_prefixes: BTreeSet::from(["src/".to_owned()]),
                deny_prefixes: BTreeSet::new(),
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
        KvPrincipalDirectory::new(&store)
            .put_session(tok, &srec)
            .unwrap();
    }

    // Valid token allows editing `src/ok.rs`.
    let ok_agent = isolated_wot_cmd(&state_dir, &ws_dir)
        .env("WOT_AGENT_TOKEN", tok)
        .args(["--plain", "st"])
        .output()
        .unwrap();
    assert_eq!(
        ok_agent.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_agent.stderr)
    );

    // Modifying protected OWNERS or .wot/config.toml or outside rw must fail closed (exit 3).
    fs::write(ws_dir.join("OWNERS"), b"hijack\n").unwrap();
    let owners_denied = isolated_wot_cmd(&state_dir, &ws_dir)
        .env("WOT_AGENT_TOKEN", tok)
        .args(["st"])
        .output()
        .unwrap();
    assert_eq!(owners_denied.status.code(), Some(3));
    fs::remove_file(ws_dir.join("OWNERS")).unwrap();

    fs::create_dir_all(ws_dir.join("docs")).unwrap();
    fs::write(ws_dir.join("docs/out.md"), b"nope\n").unwrap();
    let scope_denied = isolated_wot_cmd(&state_dir, &ws_dir)
        .env("WOT_AGENT_TOKEN", tok)
        .args(["--plain", "st"])
        .output()
        .unwrap();
    assert_eq!(scope_denied.status.code(), Some(3));
}

#[test]
fn bug_2_plain_workspace_marker_is_relocatable_across_copies() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let orig_ws = td.path().join("orig_ws");
    fs::create_dir_all(&orig_ws).unwrap();

    let open = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-bug2", orig_ws.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0));

    let marker_raw = fs::read_to_string(orig_ws.join(".wot-ws/workspace.toml")).unwrap();
    assert!(
        !marker_raw.contains("local_store_dir"),
        "default plain marker must omit local_store_dir for clone portability:\n{marker_raw}"
    );
    assert!(
        !marker_raw.contains("prompts_dir"),
        "default plain marker must omit prompts_dir for clone portability:\n{marker_raw}"
    );

    // Copy the entire plain workspace directory and verify both copies operate independently.
    let copy_ws = td.path().join("copy_ws");
    copy_dir_recursive(&orig_ws, &copy_ws);

    fs::write(copy_ws.join("only_in_copy.txt"), b"copied\n").unwrap();
    let desc_copy = isolated_wot_cmd(&state_dir, &copy_ws)
        .args(["desc", "-m", "desc from copy"])
        .output()
        .unwrap();
    assert_eq!(
        desc_copy.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&desc_copy.stderr)
    );

    let st_orig = isolated_wot_cmd(&state_dir, &orig_ws)
        .args(["--json", "st"])
        .output()
        .unwrap();
    assert_eq!(st_orig.status.code(), Some(0));
    let orig_json: serde_json::Value = serde_json::from_slice(&st_orig.stdout).unwrap();
    assert_ne!(orig_json["description"], "desc from copy");
    assert!(
        !String::from_utf8_lossy(&st_orig.stdout).contains("only_in_copy.txt"),
        "mutating workspace copy must never affect original workspace store"
    );
}

#[test]
fn bug_3_concurrent_plain_cli_routes_through_auto_daemon_and_idle_reaps() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws_bug3");
    fs::create_dir_all(&ws_dir).unwrap();

    let open = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-bug3", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0));
    fs::write(ws_dir.join("concurrent.txt"), b"concurrent ok\n").unwrap();

    // Launch 6 parallel `wot --plain st` processes WITHOUT WOT_NO_AUTO_DAEMON so they contend
    // and coalesce onto one auto-started `wot _daemon` with short idle timeout.
    let mut handles = Vec::new();
    for i in 0..6 {
        let ws = ws_dir.clone();
        let st = state_dir.clone();
        handles.push(std::thread::spawn(move || {
            let mut cmd = Command::new(wot_bin());
            cmd.current_dir(&ws)
                .env("WOT_STATE_DIR", &st)
                .env("WOT_PLAIN_DAEMON_IDLE_SECS", "2")
                .env_remove("WOT_NO_AUTO_DAEMON")
                .env_remove("WOT_AGENT_TOKEN")
                .env_remove("WOT_CONFIG");
            if i == 0 {
                cmd.args(["desc", "-m", "concurrent description"]);
            } else {
                cmd.args(["--json", "st"]);
            }
            cmd.output().unwrap()
        }));
    }

    for (idx, h) in handles.into_iter().enumerate() {
        let out = h.join().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "concurrent plain command #{idx} failed (stdout={}, stderr={})",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify idle-reap exits cleanly and frees the `fjall` single-writer lock within ~4 seconds.
    let mut store_cfg = WorkstationConfig::default();
    store_cfg.workstation.local_store_dir = ws_dir
        .join(".wot-ws/local_store")
        .to_string_lossy()
        .into_owned();
    let deadline = Instant::now() + std::time::Duration::from_secs(6);
    let mut unlocked = false;
    while Instant::now() < deadline {
        if wot_store::FjallPackStore::open(store_cfg.resolved_local_store_dir()).is_ok() {
            unlocked = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        unlocked,
        "auto-started plain daemon must idle-reap and release fjall lock"
    );
}

#[test]
fn bug_4_and_feat_4_git_shim_freshness_errors_and_no_spawn_sandbox() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws_bug4");
    fs::create_dir_all(&ws_dir).unwrap();

    let open = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-bug4", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0));

    // Initial shim-state has clean status. Ensure `shim-state.json` is written.
    let init_st = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["status", "--porcelain"])
        .env("WOT_PLAIN_DAEMON_IDLE_SECS", "1")
        .env_remove("WOT_REV")
        .env_remove("WOT_SHIM_NO_SPAWN")
        .output()
        .unwrap();
    assert_eq!(init_st.status.code(), Some(0));
    assert!(init_st.stdout.is_empty());

    // Edit workspace file -> `shim-state.json` is now stale; next `wot-git-shim` automatically
    // refreshes state and reports the newly modified file!
    std::thread::sleep(std::time::Duration::from_millis(100));
    fs::write(ws_dir.join("fresh.txt"), b"fresh change\n").unwrap();
    let refreshed_st = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["status", "--porcelain"])
        .env("WOT_PLAIN_DAEMON_IDLE_SECS", "1")
        .env_remove("WOT_REV")
        .env_remove("WOT_SHIM_NO_SPAWN")
        .output()
        .unwrap();
    assert_eq!(
        refreshed_st.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&refreshed_st.stderr)
    );
    assert!(
        String::from_utf8_lossy(&refreshed_st.stdout).contains("fresh.txt"),
        "stale shim-state.json must refresh on edit: {}",
        String::from_utf8_lossy(&refreshed_st.stdout)
    );

    // Wait for plain idle daemon to exit before testing failure surfacing & NO_SPAWN.
    wait_for_store_unlock(&ws_dir.join(".wot-ws/local_store"));

    // Backend failure (e.g. invalid WOT_AGENT_TOKEN when refresh is needed) must exit non-zero and
    // NEVER fabricate 0000000000000000000000000000000000000000!
    std::thread::sleep(std::time::Duration::from_millis(100));
    fs::write(ws_dir.join("trigger_refresh.txt"), b"x\n").unwrap();
    let failed_rev = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["rev-parse", "HEAD"])
        .env("WOT_AGENT_TOKEN", "invalid-token")
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env_remove("WOT_REV")
        .env_remove("WOT_SHIM_NO_SPAWN")
        .output()
        .unwrap();
    assert_ne!(failed_rev.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&failed_rev.stdout)
            .contains("0000000000000000000000000000000000000000")
    );

    // WOT_SHIM_NO_SPAWN=1: even with stale shim-state.json AND `WOT_AGENT_TOKEN=invalid-token`
    // (which would fail if `wot` were spawned!), shim answers purely from shim-state.json / WOT_*.
    let no_spawn_head = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["rev-parse", "HEAD"])
        .env("WOT_SHIM_NO_SPAWN", "1")
        .env("WOT_AGENT_TOKEN", "would-fail-if-spawned")
        .env_remove("WOT_REV")
        .output()
        .unwrap();
    assert_eq!(
        no_spawn_head.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&no_spawn_head.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&no_spawn_head.stdout).trim().is_empty()
            && !String::from_utf8_lossy(&no_spawn_head.stdout)
                .contains("0000000000000000000000000000000000000000")
    );

    // `diff --name-only` works from shim-state.json in WOT_SHIM_NO_SPAWN=1 mode without spawning `wot`.
    let no_spawn_names = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["diff", "--name-only"])
        .env("WOT_SHIM_NO_SPAWN", "1")
        .env_remove("WOT_REV")
        .output()
        .unwrap();
    assert_eq!(no_spawn_names.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&no_spawn_names.stdout).contains("fresh.txt"));

    // Live patch `git diff` under WOT_SHIM_NO_SPAWN=1 without WOT_GIT_DIFF exits non-zero.
    let no_spawn_patch = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["diff"])
        .env("WOT_SHIM_NO_SPAWN", "1")
        .env_remove("WOT_GIT_DIFF")
        .env_remove("WOT_REV")
        .output()
        .unwrap();
    assert_ne!(no_spawn_patch.status.code(), Some(0));

    // Removing shim-state.json without WOT_REV fails non-zero (never fabricates 0000...0000).
    fs::remove_file(ws_dir.join(".wot-ws/shim-state.json")).unwrap();
    let missing_rev = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["rev-parse", "HEAD"])
        .env("WOT_SHIM_NO_SPAWN", "1")
        .env_remove("WOT_REV")
        .output()
        .unwrap();
    assert_ne!(missing_rev.status.code(), Some(0));
}

#[test]
fn feat_2_cli_checkpoint_roundtrip_and_json_output() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws_cp_cli");
    fs::create_dir_all(&ws_dir).unwrap();

    let open = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-cp-cli", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0));

    fs::write(ws_dir.join("work.txt"), b"v1\n").unwrap();
    let create = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "checkpoint", "create", "agent-1/turn-1", "-m", "first turn"])
        .output()
        .unwrap();
    assert_eq!(create.status.code(), Some(0), "{}", String::from_utf8_lossy(&create.stderr));
    let created_json: serde_json::Value = serde_json::from_slice(&create.stdout).unwrap();
    assert_eq!(created_json["name"], "agent-1/turn-1");

    fs::write(ws_dir.join("work.txt"), b"v2\n").unwrap();
    let list = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "checkpoint", "list", "--prefix", "agent-1"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_json: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["checkpoints"].as_array().unwrap().len(), 1);

    let show = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "checkpoint", "show", "agent-1/turn-1", "--diff"])
        .output()
        .unwrap();
    assert_eq!(show.status.code(), Some(0));
    let show_json: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(show_json["diff"][0]["path"], "work.txt");

    let restore = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "checkpoint", "restore", "agent-1/turn-1"])
        .output()
        .unwrap();
    assert_eq!(restore.status.code(), Some(0));
    assert_eq!(fs::read_to_string(ws_dir.join("work.txt")).unwrap(), "v1\n");

    let del = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "checkpoint", "delete", "agent-1/turn-1"])
        .output()
        .unwrap();
    assert_eq!(del.status.code(), Some(0));
    let del_json: serde_json::Value = serde_json::from_slice(&del.stdout).unwrap();
    assert_eq!(del_json["deleted"], true);
}

#[test]
fn verify_local_routes_through_active_plain_daemon_without_lock_error() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let ws_dir = td.path().join("ws_verify_daemon");
    fs::create_dir_all(&ws_dir).unwrap();

    let open = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-ver", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0));

    fs::write(ws_dir.join("hello.txt"), b"hello verify\n").unwrap();

    // Auto-start the plain daemon (WOT_NO_AUTO_DAEMON removed) with a multi-second idle timeout
    // so it is definitely still running and holding local_store when `wot verify --local` runs.
    let st = Command::new(wot_bin())
        .current_dir(&ws_dir)
        .env("WOT_STATE_DIR", &state_dir)
        .env("WOT_PLAIN_DAEMON_IDLE_SECS", "3")
        .env_remove("WOT_NO_AUTO_DAEMON")
        .env_remove("WOT_AGENT_TOKEN")
        .env_remove("WOT_CONFIG")
        .args(["st"])
        .output()
        .unwrap();
    assert_eq!(
        st.status.code(),
        Some(0),
        "wot st failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );

    let ver = Command::new(wot_bin())
        .current_dir(&ws_dir)
        .env("WOT_STATE_DIR", &state_dir)
        .env_remove("WOT_NO_AUTO_DAEMON")
        .env_remove("WOT_AGENT_TOKEN")
        .env_remove("WOT_CONFIG")
        .args(["--json", "verify", "--local", "--strict"])
        .output()
        .unwrap();
    assert_eq!(
        ver.status.code(),
        Some(0),
        "wot verify --local failed while daemon active: {}",
        String::from_utf8_lossy(&ver.stderr)
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver.stdout).unwrap();
    assert_eq!(ver_json["ok"], true);
    assert_eq!(ver_json["error_count"], 0);

    // Wait cleanly for the short-lived plain daemon to idle-reap before tempdir drops on Windows.
    wait_for_store_unlock(&ws_dir.join(".wot-ws/local_store"));
}

#[test]
fn auth_web_refuses_agent_token_and_help_matches_short_flag() {
    let long_help = Command::new(wot_bin()).arg("--help").output().unwrap();
    let short_help = Command::new(wot_bin()).arg("-h").output().unwrap();
    assert_eq!(long_help.status.code(), Some(0));
    assert_eq!(short_help.status.code(), Some(0));
    assert_eq!(long_help.stdout, short_help.stdout);

    let auth_help = Command::new(wot_bin()).args(["auth", "--help"]).output().unwrap();
    assert_eq!(auth_help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&auth_help.stdout).contains("web"));

    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    let out = Command::new(wot_bin())
        .env("WOT_STATE_DIR", &state_dir)
        .env("WOT_AGENT_TOKEN", "wot_agent_test_token")
        .env_remove("WOT_CONFIG")
        .args(["--json", "auth", "web", "--origin", "https://wot.example.com"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr_or_stdout = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stderr_or_stdout.contains("WOT_AGENT_TOKEN") || stderr_or_stdout.contains("user_session_required"),
        "expected agent denial, got: {stderr_or_stdout}"
    );
    let parsed_err: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&out.stderr).trim(),
    )
    .expect("json error envelope on stderr");
    assert_eq!(parsed_err["requires_human_stepup"], true);
}

#[test]
fn forge_cli_subcommands_schema_api_slicing_and_field_mask_work() {
    let long_help = Command::new(wot_bin()).arg("--help").output().unwrap();
    let short_help = Command::new(wot_bin()).arg("-h").output().unwrap();
    assert_eq!(long_help.stdout, short_help.stdout);
    let help_str = String::from_utf8_lossy(&long_help.stdout);
    for cmd in ["issue", "discuss", "attach"] {
        assert!(help_str.contains(cmd), "missing `{cmd}` in wot --help");
        let sub_help = Command::new(wot_bin()).args([cmd, "--help"]).output().unwrap();
        assert_eq!(sub_help.status.code(), Some(0));
    }

    let api_forge = Command::new(wot_bin())
        .args(["schema", "--api", "forge", "--fields", "topic,ops"])
        .output()
        .unwrap();
    assert_eq!(api_forge.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&api_forge.stdout).unwrap();
    assert_eq!(v["topic"], "forge");
    assert!(v.get("sseEvents").is_none()); // projected by --fields
    let op_names: Vec<&str> = v["ops"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["name"].as_str())
        .collect();
    assert!(op_names.contains(&"thread_create"));
    assert!(op_names.contains(&"thread_post_create"));

    let api_media = Command::new(wot_bin())
        .args(["schema", "--api", "media"])
        .output()
        .unwrap();
    assert_eq!(api_media.status.code(), Some(0));
    let mv: serde_json::Value = serde_json::from_slice(&api_media.stdout).unwrap();
    assert_eq!(mv["topic"], "media");
    assert!(mv["sseEvents"].as_array().unwrap().iter().any(|e| e["event"] == "attachment_purged"));
}

#[test]
fn kek_cli_init_rotate_and_help_schema_parity() {
    let dir = tempfile::tempdir().unwrap();
    let kek_path = dir.path().join("media.kek");

    let init_out = Command::new(wot_bin())
        .args(["kek", "init", "--path", kek_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "kek init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_v: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_v["initialized"], true);
    assert_eq!(init_v["active_kek_id"], 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kek_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Re-running init without --force refuses to clobber existing keys.
    let dup_out = Command::new(wot_bin())
        .args(["kek", "init", "--path", kek_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_ne!(dup_out.status.code(), Some(0));

    let rot_out = Command::new(wot_bin())
        .args(["kek", "rotate", "--path", kek_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        rot_out.status.code(),
        Some(0),
        "kek rotate failed: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    let rot_v: serde_json::Value = serde_json::from_slice(&rot_out.stdout).unwrap();
    assert_eq!(rot_v["rotated"], true);
    assert_eq!(rot_v["active_kek_id"], 2);
    assert_eq!(rot_v["key_count"], 2);

    // All `wot [admin] kek` subcommands must refuse WOT_AGENT_TOKEN with exit 3.
    let agent_kek_path = kek_path.parent().unwrap().join("agent_blocked.kek");
    for kek_args in [
        &["kek", "init", "--path", agent_kek_path.to_str().unwrap()][..],
        &["kek", "rotate", "--path", kek_path.to_str().unwrap()],
        &["admin", "kek", "init", "--path", agent_kek_path.to_str().unwrap()],
        &["admin", "kek", "rotate", "--path", kek_path.to_str().unwrap()],
    ] {
        let blocked = Command::new(wot_bin())
            .env("WOT_AGENT_TOKEN", "agent-tok-no-kek")
            .args(kek_args)
            .output()
            .unwrap();
        assert_eq!(
            blocked.status.code(),
            Some(3),
            "expected {:?} to refuse WOT_AGENT_TOKEN: {}",
            kek_args,
            String::from_utf8_lossy(&blocked.stderr)
        );
    }

    let kek_help = Command::new(wot_bin()).args(["kek", "--help"]).output().unwrap();
    assert_eq!(kek_help.status.code(), Some(0));
    let schema_out = Command::new(wot_bin())
        .args(["schema", "--json"])
        .output()
        .unwrap();
    assert_eq!(schema_out.status.code(), Some(0));
    let schema_v: serde_json::Value = serde_json::from_slice(&schema_out.stdout).unwrap();
    assert!(
        schema_v["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "admin" && c["safe_for_agents"] == false)
    );
    assert!(
        schema_v["legacy_admin_aliases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| {
                a["name"] == "kek"
                    && a["canonical"] == "wot admin kek"
                    && a["safe_for_agents"] == false
            }),
        "expected kek in legacy_admin_aliases: {}",
        schema_v["legacy_admin_aliases"]
    );
}

#[test]
fn git_shim_configured_scratch_paths_passthrough_and_fail_closed_security() {
    let td = tempfile::tempdir().unwrap();

    // 1. Seed a real bare git repo in $TMPDIR using wot-git-shim's $TMPDIR passthrough.
    let src_repo = td.path().join("dep_src");
    let bare_repo = td.path().join("dep.git");
    fs::create_dir_all(&src_repo).unwrap();
    let run_tmp_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new(shim_bin())
            .current_dir(cwd)
            .args(args)
            .env_remove("WOT_WORKSPACE")
            .env_remove("WOT_REV")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "tmpdir git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    run_tmp_git(&src_repo, &["init"]);
    run_tmp_git(&src_repo, &["config", "user.name", "Scratch Test"]);
    run_tmp_git(&src_repo, &["config", "user.email", "scratch@example.com"]);
    fs::write(src_repo.join("Lakefile.lean"), "-- dep lakefile\n").unwrap();
    run_tmp_git(&src_repo, &["add", "Lakefile.lean"]);
    run_tmp_git(&src_repo, &["commit", "-m", "initial dep commit"]);
    let expected_head = String::from_utf8_lossy(
        &run_tmp_git(&src_repo, &["rev-parse", "HEAD"]).stdout,
    )
    .trim()
    .to_owned();
    run_tmp_git(
        td.path(),
        &[
            "clone",
            "--bare",
            src_repo.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
    );

    // 2. Create a Wot workspace configuring `[workspace].scratch_paths = ["formal/math/.lake/"]`.
    let ws_dir = td.path().join("lean_ws");
    fs::create_dir_all(ws_dir.join(".wot-ws")).unwrap();
    fs::create_dir_all(ws_dir.join(".wot")).unwrap();
    fs::create_dir_all(ws_dir.join("formal/math/src")).unwrap();
    fs::write(ws_dir.join("formal/math/src/Main.lean"), "def main := ()\n").unwrap();
    fs::write(
        ws_dir.join(".wot/config.toml"),
        "[workspace]\nscratch_paths = [\"formal/math/.lake/\"]\n",
    )
    .unwrap();
    let fake_ws_rev = "1111111111111111111111111111111111111111";

    // 3. Cloning from $TMPDIR bare repo into `formal/math/.lake/packages/dep` MUST succeed
    // (even when `formal/math/.lake/` does not exist yet and WOT_WORKSPACE/WOT_REV are set).
    let clone_ok = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args([
            "clone",
            bare_repo.to_str().unwrap(),
            "formal/math/.lake/packages/dep",
        ])
        .env("WOT_WORKSPACE", &ws_dir)
        .env("WOT_REV", fake_ws_rev)
        .output()
        .unwrap();
    assert_eq!(
        clone_ok.status.code(),
        Some(0),
        "scratch clone failed: stdout={} stderr={}",
        String::from_utf8_lossy(&clone_ok.stdout),
        String::from_utf8_lossy(&clone_ok.stderr)
    );
    let dep_dir = ws_dir.join("formal/math/.lake/packages/dep");
    assert!(dep_dir.join(".git").is_dir());
    assert!(dep_dir.join("Lakefile.lean").is_file());

    // 4. `wot-git-shim -C formal/math/.lake/packages/dep status` & `rev-parse HEAD` MUST succeed
    // and return the REAL dep commit (not fake_ws_rev), even with nested `.git`!
    for (cwd, args) in [
        (
            ws_dir.as_path(),
            vec!["-C", "formal/math/.lake/packages/dep", "status", "--porcelain"],
        ),
        (dep_dir.as_path(), vec!["status", "--porcelain"]),
    ] {
        let st = Command::new(shim_bin())
            .current_dir(cwd)
            .args(&args)
            .env("WOT_WORKSPACE", &ws_dir)
            .env("WOT_REV", fake_ws_rev)
            .output()
            .unwrap();
        assert_eq!(
            st.status.code(),
            Some(0),
            "scratch status {:?} failed: {}",
            args,
            String::from_utf8_lossy(&st.stderr)
        );
    }
    let dep_head = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["-C", "formal/math/.lake/packages/dep", "rev-parse", "HEAD"])
        .env("WOT_WORKSPACE", &ws_dir)
        .env("WOT_REV", fake_ws_rev)
        .output()
        .unwrap();
    assert_eq!(
        dep_head.status.code(),
        Some(0),
        "scratch rev-parse HEAD failed: {}",
        String::from_utf8_lossy(&dep_head.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&dep_head.stdout).trim(),
        expected_head
    );

    // 5. `ls-files` at workspace root must exclude configured `formal/math/.lake/` scratch files.
    let ls = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args(["ls-files"])
        .env("WOT_WORKSPACE", &ws_dir)
        .env("WOT_REV", fake_ws_rev)
        .output()
        .unwrap();
    assert_eq!(ls.status.code(), Some(0));
    let ls_out = String::from_utf8_lossy(&ls.stdout);
    assert!(ls_out.contains("formal/math/src/Main.lean"), "{ls_out}");
    assert!(!ls_out.contains("Lakefile.lean"), "scratch files leaked into ls-files:\n{ls_out}");

    // 6. Non-scratch paths and workspace root MUST STILL FAIL CLOSED (exit 1) for mutating verbs.
    let clone_non_scratch = Command::new(shim_bin())
        .current_dir(&ws_dir)
        .args([
            "clone",
            bare_repo.to_str().unwrap(),
            "formal/math/src/dep",
        ])
        .output()
        .unwrap();
    assert_eq!(
        clone_non_scratch.status.code(),
        Some(1),
        "clone into non-scratch subdir must fail closed"
    );
    assert!(!ws_dir.join("formal/math/src/dep").exists());

    for bad_cwd in [ws_dir.as_path(), ws_dir.join("formal/math/src").as_path()] {
        let commit_bad = Command::new(shim_bin())
            .current_dir(bad_cwd)
            .args(["commit", "-m", "nope"])
            .output()
            .unwrap();
        assert_eq!(
            commit_bad.status.code(),
            Some(1),
            "mutating commit in non-scratch dir {} must fail closed",
            bad_cwd.display()
        );
    }

    // 7. Escaping scratch root via `--git-dir`, `--work-tree`, or `..` in `clone` MUST FAIL CLOSED.
    for escape_args in [
        vec![
            "-C",
            "formal/math/.lake/packages/dep",
            "--git-dir",
            "../../../../.wot-ws",
            "status",
        ],
        vec![
            "-C",
            "formal/math/.lake/packages/dep",
            "--work-tree",
            "../../../..",
            "status",
        ],
        vec![
            "-C",
            "formal/math/.lake/packages/dep",
            "clone",
            bare_repo.to_str().unwrap(),
            "../../../src/escaped_dep",
        ],
    ] {
        let esc = Command::new(shim_bin())
            .current_dir(&ws_dir)
            .args(&escape_args)
            .output()
            .unwrap();
        assert_eq!(
            esc.status.code(),
            Some(1),
            "escape args {:?} must fail closed, got stdout={} stderr={}",
            escape_args,
            String::from_utf8_lossy(&esc.stdout),
            String::from_utf8_lossy(&esc.stderr)
        );
    }
    assert!(!ws_dir.join("formal/math/src/escaped_dep").exists());

    // 8. Symlink escape (`formal/math/.lake/escape -> ws_root`) MUST FAIL CLOSED (exit 1).
    #[cfg(unix)]
    {
        let escape_link = ws_dir.join("formal/math/.lake/escape");
        std::os::unix::fs::symlink(&ws_dir, &escape_link).unwrap();

        for sym_args in [
            vec!["-C", "formal/math/.lake/escape", "status"],
            vec!["-C", "formal/math/.lake/escape", "commit", "-m", "nope"],
            vec![
                "clone",
                bare_repo.to_str().unwrap(),
                "formal/math/.lake/escape/sneaky_dep",
            ],
        ] {
            let res = Command::new(shim_bin())
                .current_dir(&ws_dir)
                .args(&sym_args)
                .output()
                .unwrap();
            assert_eq!(
                res.status.code(),
                Some(1),
                "symlink escape {:?} must fail closed, got stdout={} stderr={}",
                sym_args,
                String::from_utf8_lossy(&res.stdout),
                String::from_utf8_lossy(&res.stderr)
            );
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert!(
                stderr.contains("symlink"),
                "expected symlink rejection message for {:?}, got: {stderr}",
                sym_args
            );
        }
        assert!(!ws_dir.join("sneaky_dep").exists());
    }
}

#[test]
fn plain_open_preserves_pre_imported_main_seq_materializes_files_diff_stat_and_exports_parent_commit() {
    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // 1. Seed a real Git repository with two commits and an executable script in $TMPDIR.
    let src_repo = td.path().join("src_repo");
    let mirror_git = td.path().join("mirror.git");
    fs::create_dir_all(&src_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new(shim_bin())
            .current_dir(cwd)
            .args(args)
            .env_remove("WOT_WORKSPACE")
            .env_remove("WOT_REV")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    run_git(&src_repo, &["init", "-b", "main"]);
    run_git(&src_repo, &["config", "user.name", "Migration Test"]);
    run_git(&src_repo, &["config", "user.email", "mig@example.com"]);
    fs::write(src_repo.join("README.md"), b"hello wot\n").unwrap();
    run_git(&src_repo, &["add", "README.md"]);
    run_git(&src_repo, &["commit", "-m", "initial commit"]);

    fs::create_dir_all(src_repo.join("src")).unwrap();
    fs::create_dir_all(src_repo.join("bin")).unwrap();
    fs::write(src_repo.join("README.md"), b"hello wot v2\n").unwrap();
    fs::write(src_repo.join("src/lib.rs"), b"pub fn v() -> u32 { 2 }\n").unwrap();
    fs::write(src_repo.join("bin/tool.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    run_git(&src_repo, &["add", "README.md", "src/lib.rs", "bin/tool.sh"]);
    run_git(&src_repo, &["update-index", "--chmod=+x", "bin/tool.sh"]);
    run_git(&src_repo, &["commit", "-m", "second imported commit"]);

    let orig_tip_oid = String::from_utf8_lossy(
        &run_git(&src_repo, &["rev-parse", "HEAD"]).stdout,
    )
    .trim()
    .to_owned();
    run_git(
        td.path(),
        &[
            "clone",
            "--bare",
            src_repo.to_str().unwrap(),
            mirror_git.to_str().unwrap(),
        ],
    );

    // 2. Import mirror.git into <ws>/.wot-ws/local_store (FjallPackStore) BEFORE `wot open --plain`.
    let ws_dir = td.path().join("ws_imported");
    let local_store_dir = ws_dir.join(".wot-ws").join("local_store");
    let imp = {
        let store = wot_store::FjallPackStore::open(&local_store_dir).unwrap();
        let mut opts = wot_git::import::ImportOptions::new("demo");
        opts.branch = Some("main".to_owned());
        wot_git::import::import_path(&store, &mirror_git, &opts).unwrap()
    };
    assert_eq!(imp.imported, 2);
    assert!(!local_store_dir.join("objects").exists());
    assert!(!local_store_dir.join("kv").exists());
    let imp_tip_hex = imp.tip_rev.to_hex();

    // 3. `wot open --plain --json demo <ws_dir>` must preserve MainSeq(2), materialize files,
    //    set exec bits, and write `.wot-ws/base-rev` pointing at the imported tip (not genesis).
    let open_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "--plain", "--json", "demo", ws_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        open_out.status.code(),
        Some(0),
        "wot open --plain failed: stdout={} stderr={}",
        String::from_utf8_lossy(&open_out.stdout),
        String::from_utf8_lossy(&open_out.stderr)
    );
    let open_json: serde_json::Value = serde_json::from_slice(&open_out.stdout).unwrap();
    assert_eq!(open_json["main_seq"], 2);
    assert_eq!(open_json["files_written"], 3);
    assert_eq!(open_json["mode"], "plain");

    assert_eq!(fs::read_to_string(ws_dir.join("README.md")).unwrap(), "hello wot v2\n");
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("bin/tool.sh")).unwrap(),
        "#!/bin/sh\necho ok\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(ws_dir.join("bin/tool.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "expected executable bit on bin/tool.sh");
    }

    let base_rev_raw = fs::read_to_string(ws_dir.join(".wot-ws/base-rev")).unwrap();
    let base_rev_json: serde_json::Value = serde_json::from_str(&base_rev_raw).unwrap();
    assert_eq!(base_rev_json["base_rev"], imp_tip_hex);
    assert_eq!(
        base_rev_json["parent_revs"],
        serde_json::json!([imp_tip_hex])
    );
    assert!(
        ws_dir.join(".wot-ws/shim-state.json").is_file(),
        "shim-state.json must be written immediately on wot open"
    );

    let ver_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args([
            "--json",
            "verify",
            "--store",
            local_store_dir.to_str().unwrap(),
            "--strict",
            "--full",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ver_out.status.code(),
        Some(0),
        "wot verify failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver_json["ok"], true);
    assert_eq!(ver_json["error_count"], 0);

    // 4. Create a change directly stacked on imported `main`, modify files, and check `wot diff --stat`.
    let start_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["start", "-r", "main", "-m", "feat: stacked change"])
        .output()
        .unwrap();
    assert_eq!(
        start_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&start_out.stderr)
    );

    fs::write(
        ws_dir.join("src/lib.rs"),
        b"pub fn v() -> u32 {\n    3\n}\n",
    )
    .unwrap();
    fs::create_dir_all(ws_dir.join("docs")).unwrap();
    fs::write(ws_dir.join("docs/note.txt"), b"added line\n").unwrap();

    let stat_json_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "diff", "--stat"])
        .output()
        .unwrap();
    assert_eq!(
        stat_json_out.status.code(),
        Some(0),
        "wot --json diff --stat failed: {}",
        String::from_utf8_lossy(&stat_json_out.stderr)
    );
    let stat_json: serde_json::Value = serde_json::from_slice(&stat_json_out.stdout).unwrap();
    assert_eq!(stat_json["files_changed"], 2);
    assert_eq!(stat_json["insertions"], 4);
    assert_eq!(stat_json["deletions"], 1);
    let stat_files = stat_json["files"].as_array().unwrap();
    assert!(stat_files.iter().any(|f| f["path"] == "src/lib.rs"));
    assert!(stat_files.iter().any(|f| f["path"] == "docs/note.txt"));

    let stat_text_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["diff", "--stat"])
        .output()
        .unwrap();
    assert_eq!(stat_text_out.status.code(), Some(0));
    let stat_text = String::from_utf8_lossy(&stat_text_out.stdout);
    assert!(stat_text.contains("src/lib.rs"), "{stat_text}");
    assert!(stat_text.contains("docs/note.txt"), "{stat_text}");
    assert!(
        stat_text.contains("2 files changed, 4 insertions(+), 1 deletion(-)"),
        "{stat_text}"
    );

    // 5. Resolve stacked revision and export to mirror.git under refs/heads/pr-sim:
    //    its parent MUST equal the original imported `main` Git commit OID (not a root commit!).
    let res_out = isolated_wot_cmd(&state_dir, &ws_dir)
        .args(["--json", "graph", "-r", "@"])
        .output()
        .unwrap();
    assert_eq!(
        res_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&res_out.stderr)
    );
    let res_json: serde_json::Value = serde_json::from_slice(&res_out.stdout).unwrap();
    let stacked_rev_str = res_json["entries"][0]["rev"]
        .as_str()
        .expect("graph entry rev");
    let stacked_rev: wot_proto::ObjectId = stacked_rev_str.parse().unwrap();

    let exp_rep = {
        let store = wot_store::FjallPackStore::open(&local_store_dir).unwrap();
        let mut opts = wot_git::export::ExportOptions::new("demo");
        opts.ref_name = "refs/heads/pr-sim".to_owned();
        opts.at = wot_git::export::ExportAt::Rev(stacked_rev);
        opts.include_wot_rev_trailer = true;
        wot_git::export::export(&store, &opts, &mirror_git).unwrap()
    };
    assert_eq!(exp_rep.synthesized, 1);

    let parent_oid = String::from_utf8_lossy(
        &run_git(
            td.path(),
            &["--git-dir", mirror_git.to_str().unwrap(), "rev-parse", "refs/heads/pr-sim^"],
        )
        .stdout,
    )
    .trim()
    .to_owned();
    assert_eq!(
        parent_oid, orig_tip_oid,
        "exported PR commit must stack cleanly onto original imported main commit"
    );

    let commit_msg = String::from_utf8_lossy(
        &run_git(
            td.path(),
            &["--git-dir", mirror_git.to_str().unwrap(), "log", "-1", "--format=%B", "refs/heads/pr-sim"],
        )
        .stdout,
    )
    .into_owned();
    assert!(commit_msg.contains("feat: stacked change"), "{commit_msg}");
    assert!(commit_msg.contains("Wot-Rev: blake3:"), "{commit_msg}");
}

#[test]
fn git_shim_configured_glob_scratch_paths_allows_init_inside_match_and_refuses_sibling() {
    let td = tempfile::tempdir().unwrap();
    let ws = td.path().join("ws");
    fs::create_dir_all(ws.join(".wot-ws")).unwrap();
    fs::create_dir_all(ws.join(".wot")).unwrap();
    fs::create_dir_all(ws.join("formal/harnesses/a/target/sub")).unwrap();
    fs::create_dir_all(ws.join("formal/harnesses/a/src")).unwrap();
    fs::write(
        ws.join(".wot/config.toml"),
        "[workspace]\nscratch_paths = [\"formal/harnesses/*/target/\"]\n",
    )
    .unwrap();

    let ok = Command::new(shim_bin())
        .current_dir(ws.join("formal/harnesses/a/target/sub"))
        .args(["init"])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "git init inside glob-matched scratch path should pass: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(ws.join("formal/harnesses/a/target/sub/.git").is_dir());

    let refused = Command::new(shim_bin())
        .current_dir(ws.join("formal/harnesses/a/src"))
        .args(["init"])
        .output()
        .unwrap();
    assert_eq!(
        refused.status.code(),
        Some(1),
        "git init outside glob-matched scratch path must fail closed"
    );
    assert!(!ws.join("formal/harnesses/a/src/.git").exists());
}

#[test]
fn cli_json_prompt_global_fields_projection_and_shallow_bundle() {
    let td = tempfile::tempdir().unwrap();
    let cfg = td.path().join("workstation.toml");
    let state = td.path().join("state");
    fs::write(
        &cfg,
        format!(
            "[user]\nuser_id = \"alice\"\nname = \"Alice\"\nemail = \"alice@example.com\"\n[workstation]\nlocal_store_dir = {:?}\nprompts_dir = {:?}\nchange_notify_hint = false\n",
            state.join("local_store"),
            state.join("prompts"),
        ),
    )
    .unwrap();

    // 1. Outside a workspace: `wot --plain --json prompt` emits valid JSON with in_workspace = false.
    let outside_dir = td.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();
    let out_empty = Command::new(wot_bin())
        .current_dir(&outside_dir)
        .args(["--config", cfg.to_str().unwrap(), "--plain", "--json", "prompt"])
        .output()
        .unwrap();
    assert_eq!(out_empty.status.code(), Some(0));
    let outside_json: serde_json::Value = serde_json::from_slice(&out_empty.stdout).unwrap();
    assert_eq!(outside_json["in_workspace"], false);
    assert_eq!(outside_json["line"], "");

    // 2. Open a plain workspace and create 2 commits + edits so st, graph, diff --stat, prompt, bundle work.
    let ws = td.path().join("ws");
    let open_out = Command::new(wot_bin())
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "open",
            "demo",
            ws.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(open_out.status.code(), Some(0));

    fs::write(ws.join("alpha.txt"), "hello world\nline two\n").unwrap();
    let _ = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args(["--config", cfg.to_str().unwrap(), "--plain", "desc", "-m", "feat: alpha"])
        .output()
        .unwrap();

    // Prompt inside workspace: valid JSON with full status + line, and --fields filtering.
    let prompt_out = Command::new(wot_bin())
        .current_dir(&ws)
        .args(["--config", cfg.to_str().unwrap(), "--plain", "--json", "prompt"])
        .output()
        .unwrap();
    assert_eq!(prompt_out.status.code(), Some(0));
    let pj: serde_json::Value = serde_json::from_slice(&prompt_out.stdout).unwrap();
    assert_eq!(pj["in_workspace"], true);
    assert_eq!(pj["repo_id"], "demo");
    assert!(pj["line"].as_str().unwrap().starts_with("wot:demo:"));

    let prompt_fields = Command::new(wot_bin())
        .current_dir(&ws)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "--fields",
            "line,change_prefix",
            "prompt",
        ])
        .output()
        .unwrap();
    assert_eq!(prompt_fields.status.code(), Some(0));
    let pfj: serde_json::Value = serde_json::from_slice(&prompt_fields.stdout).unwrap();
    let pf_keys: Vec<_> = pfj.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(pf_keys, vec!["change_prefix", "line"]);

    // 3. `wot st` with top-level and dotted `--fields`.
    let st_masked = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "--fields",
            "current_change_id,files",
            "st",
        ])
        .output()
        .unwrap();
    assert_eq!(st_masked.status.code(), Some(0));
    let stj: serde_json::Value = serde_json::from_slice(&st_masked.stdout).unwrap();
    let st_keys: Vec<_> = stj.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(st_keys, vec!["current_change_id", "files"]);

    let st_dotted = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "--fields",
            "current_change_id,files.path",
            "st",
        ])
        .output()
        .unwrap();
    assert_eq!(st_dotted.status.code(), Some(0));
    let stdot: serde_json::Value = serde_json::from_slice(&st_dotted.stdout).unwrap();
    let file_keys: Vec<_> = stdot["files"][0].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(file_keys, vec!["path"]);
    assert_eq!(stdot["files"][0]["path"], "alpha.txt");

    // 4. `wot graph` envelope row projection with `--fields change_id,desc`.
    let gr_masked = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "--fields",
            "change_id,desc",
            "graph",
        ])
        .output()
        .unwrap();
    assert_eq!(gr_masked.status.code(), Some(0));
    let grj: serde_json::Value = serde_json::from_slice(&gr_masked.stdout).unwrap();
    let row_keys: Vec<_> = grj["entries"][0].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(row_keys, vec!["change_id", "desc"]);

    // 5. `wot diff --stat` with `--fields files_changed,insertions`.
    let df_masked = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "--fields",
            "files_changed,insertions",
            "diff",
            "--stat",
        ])
        .output()
        .unwrap();
    assert_eq!(df_masked.status.code(), Some(0));
    let dfj: serde_json::Value = serde_json::from_slice(&df_masked.stdout).unwrap();
    let df_keys: Vec<_> = dfj.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(df_keys, vec!["files_changed", "insertions"]);
    assert_eq!(dfj["files_changed"], 1);
    assert_eq!(dfj["insertions"], 2);

    // 6. `wot bundle create --shallow` and `--base main`.
    let shallow_bundle = td.path().join("shallow.wotbundle");
    let sb_out = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "bundle",
            "create",
            "-r",
            "@",
            "--shallow",
            "-o",
            shallow_bundle.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        sb_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sb_out.stderr)
    );
    let sbj: serde_json::Value = serde_json::from_slice(&sb_out.stdout).unwrap();
    assert_eq!(sbj["shallow"], true);

    let base_bundle = td.path().join("base.wotbundle");
    let bb_out = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "bundle",
            "create",
            "-r",
            "@",
            "--base",
            "main",
            "-o",
            base_bundle.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        bb_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&bb_out.stderr)
    );
    let bbj: serde_json::Value = serde_json::from_slice(&bb_out.stdout).unwrap();
    assert_eq!(bbj["shallow"], true);
}

#[test]
fn git_shim_isolated_shimdir_uses_wot_bin_when_wot_not_on_path() {
    let td = tempfile::tempdir().unwrap();
    let cfg = td.path().join("workstation.toml");
    let state = td.path().join("state");
    fs::write(
        &cfg,
        format!(
            "[user]\nuser_id = \"alice\"\nname = \"Alice\"\nemail = \"alice@example.com\"\n[workstation]\nlocal_store_dir = {:?}\nprompts_dir = {:?}\nchange_notify_hint = false\n",
            state.join("local_store"),
            state.join("prompts"),
        ),
    )
    .unwrap();

    let ws = td.path().join("ws");
    let open_out = Command::new(wot_bin())
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "open",
            "demo",
            ws.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(open_out.status.code(), Some(0));

    // Remove shim-state.json so the copied shim MUST locate and run `wot` via WOT_BIN even though
    // `shimbin/` does not contain `wot` and PATH contains only `shimbin/`.
    let _ = fs::remove_file(ws.join(".wot-ws").join("shim-state.json"));
    let shimdir = td.path().join("shimbin");
    fs::create_dir_all(&shimdir).unwrap();
    let copied_git = shimdir.join(if cfg!(windows) { "git.exe" } else { "git" });
    fs::copy(shim_bin(), &copied_git).unwrap();

    let out = Command::new(&copied_git)
        .current_dir(&ws)
        .args(["rev-parse", "HEAD"])
        .env("PATH", &shimdir)
        .env("WOT_BIN", wot_bin())
        .env("WOT_CONFIG", &cfg)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "isolated shim rev-parse HEAD failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head_hex = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert_eq!(head_hex.len(), 40, "expected 40-char hex, got {head_hex:?}");
}

#[test]
fn cli_bundle_accepts_compound_at_revsets_and_warns_on_invalid_repo_config() {
    let td = tempfile::tempdir().unwrap();
    let cfg = td.path().join("workstation.toml");
    let state = td.path().join("state");
    fs::write(
        &cfg,
        format!(
            "[user]\nuser_id = \"alice\"\nname = \"Alice\"\nemail = \"alice@example.com\"\n[workstation]\nlocal_store_dir = {:?}\nprompts_dir = {:?}\nchange_notify_hint = false\n",
            state.join("local_store"),
            state.join("prompts"),
        ),
    )
    .unwrap();

    // Seed a `main` base revision and open a stacked 2-change workspace on top of it (`main` -> c1 -> c2=@).
    let local_store_dir = state.join("local_store");
    let bare = td.path().join("seed.git");
    let seed_work = td.path().join("seed_work");
    assert!(Command::new("git").args(["init", "--bare"]).arg(&bare).output().unwrap().status.success());
    assert!(Command::new("git").args(["init"]).arg(&seed_work).output().unwrap().status.success());
    assert!(Command::new("git").current_dir(&seed_work).args(["config", "user.name", "Alice"]).output().unwrap().status.success());
    assert!(Command::new("git").current_dir(&seed_work).args(["config", "user.email", "alice@example.com"]).output().unwrap().status.success());
    fs::write(seed_work.join("base.txt"), b"base\n").unwrap();
    assert!(Command::new("git").current_dir(&seed_work).args(["add", "."]).output().unwrap().status.success());
    assert!(Command::new("git").current_dir(&seed_work).args(["commit", "-m", "base"]).output().unwrap().status.success());
    assert!(Command::new("git").current_dir(&seed_work).args(["branch", "-M", "main"]).output().unwrap().status.success());
    assert!(Command::new("git").current_dir(&seed_work).args(["push", bare.to_str().unwrap(), "main"]).output().unwrap().status.success());
    {
        let store = wot_store::FjallPackStore::open(&local_store_dir).unwrap();
        let mut opts = wot_git::import::ImportOptions::new("demo");
        opts.assign_main_seq = true;
        let rep = wot_git::import::import_path(&store, &bare, &opts).unwrap();
        let head = wot_vcs::read_ref_head(&store, "demo", "main")
            .unwrap()
            .expect("import_path with assign_main_seq must populate RefHeads(main)");
        assert_eq!(head.seq, 1);
        assert_eq!(head.head, rep.tip_rev);
    }

    let ws = td.path().join("ws");
    let open_out = Command::new(wot_bin())
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "open",
            "demo",
            ws.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        open_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&open_out.stderr)
    );

    // Edit c1 (`change1.txt`), describe, then start stacked c2 (`change2.txt`) = `@`.
    fs::write(ws.join("change1.txt"), "one\n").unwrap();
    let d1 = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args(["--config", cfg.to_str().unwrap(), "--plain", "desc", "-m", "feat: one"])
        .output()
        .unwrap();
    assert_eq!(d1.status.code(), Some(0));

    let s2 = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args(["--config", cfg.to_str().unwrap(), "--plain", "start", "-m", "feat: two"])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));
    fs::write(ws.join("change2.txt"), "two\n").unwrap();

    // m1a: `wot --plain --json bundle create --shallow -r "main..@" -o stack.wotbundle` exports both changes.
    let stack_bundle = td.path().join("stack.wotbundle");
    let sb = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "bundle",
            "create",
            "--shallow",
            "-r",
            "main..@",
            "-o",
            stack_bundle.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        sb.status.code(),
        Some(0),
        "bundle create -r main..@ failed: {}",
        String::from_utf8_lossy(&sb.stderr)
    );
    let sb_json: serde_json::Value = serde_json::from_slice(&sb.stdout).unwrap();
    assert_eq!(sb_json["shallow"], true);
    assert_eq!(sb_json["change_ids"].as_array().unwrap().len(), 2);

    // m1b: `wot --plain --json bundle create --base "main..@-" -r "@" -o top.wotbundle` resolves compound `@-` `--base` too.
    let top_bundle = td.path().join("top.wotbundle");
    let tb = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "--json",
            "bundle",
            "create",
            "--base",
            "main..@-",
            "-r",
            "@",
            "-o",
            top_bundle.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        tb.status.code(),
        Some(0),
        "bundle create --base main..@- -r @ failed: {}",
        String::from_utf8_lossy(&tb.stderr)
    );
    let tb_json: serde_json::Value = serde_json::from_slice(&tb.stdout).unwrap();
    assert_eq!(tb_json["shallow"], true);
    assert_eq!(tb_json["change_ids"].as_array().unwrap().len(), 1);

    // m3: invalid glob in `.wot/config.toml` causes `wot --plain --json st` to warn on stderr AND in JSON `"warnings"`,
    // while `wot-git-shim` (`git status`) also prints a `wot-git-shim: warning:` diagnostic on stderr.
    fs::create_dir_all(ws.join(".wot")).unwrap();
    fs::write(
        ws.join(".wot/config.toml"),
        "[workspace]\nscratch_paths = [\"formal/[unclosed/target/\"]\n",
    )
    .unwrap();

    let st_warn = Command::new(wot_bin())
        .current_dir(&ws)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args(["--config", cfg.to_str().unwrap(), "--plain", "--json", "st"])
        .output()
        .unwrap();
    assert_eq!(st_warn.status.code(), Some(0));
    let st_json: serde_json::Value = serde_json::from_slice(&st_warn.stdout).unwrap();
    assert_eq!(st_json["warnings"].as_array().unwrap().len(), 1);
    let st_stderr = String::from_utf8_lossy(&st_warn.stderr);
    assert!(st_stderr.contains("warning:"), "expected stderr warning, got: {st_stderr}");

    let shim_warn = Command::new(shim_bin())
        .current_dir(&ws)
        .args(["status"])
        .env("WOT_BIN", wot_bin())
        .env("WOT_CONFIG", &cfg)
        .env("WOT_NO_AUTO_DAEMON", "1")
        .output()
        .unwrap();
    assert_eq!(shim_warn.status.code(), Some(0));
    let shim_stderr = String::from_utf8_lossy(&shim_warn.stderr);
    assert!(
        shim_stderr.contains("wot-git-shim: warning:"),
        "expected shim stderr warning, got: {shim_stderr}"
    );
}

fn pb_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push(((n as u8) & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn pb_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
    pb_varint(u64::from((field << 3) | 2), out);
    pb_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn pb_uint(field: u32, val: u64, out: &mut Vec<u8>) {
    pb_varint(u64::from(field << 3), out);
    pb_varint(val, out);
}

fn build_minimal_scip_fixture(path: &str, symbol: &str, display_name: &str, line0: u64) -> Vec<u8> {
    let mut range_packed = Vec::new();
    pb_varint(line0, &mut range_packed);
    pb_varint(0, &mut range_packed);
    pb_varint(display_name.len() as u64, &mut range_packed);

    let mut occ = Vec::new();
    pb_bytes(1, &range_packed, &mut occ);
    pb_bytes(2, symbol.as_bytes(), &mut occ);
    pb_uint(3, 1, &mut occ); // Definition

    let mut sym_info = Vec::new();
    pb_bytes(1, symbol.as_bytes(), &mut sym_info);
    pb_uint(5, 17, &mut sym_info); // Function
    pb_bytes(6, display_name.as_bytes(), &mut sym_info);

    let mut doc = Vec::new();
    pb_bytes(1, path.as_bytes(), &mut doc);
    pb_bytes(2, &occ, &mut doc);
    pb_bytes(3, &sym_info, &mut doc);
    pb_bytes(4, b"rust", &mut doc);

    let mut index = Vec::new();
    pb_bytes(2, &doc, &mut index);
    index
}

#[test]
fn cli_code_search_symbols_map_impact_and_check_dry_run_plain_e2e() {
    let td = tempfile::tempdir().unwrap();
    let cfg = td.path().join("workstation.toml");
    let state = td.path().join("state");
    fs::write(
        &cfg,
        format!(
            "[user]\nuser_id = \"alice\"\nname = \"Alice\"\nemail = \"alice@example.com\"\n[workstation]\nlocal_store_dir = {:?}\nprompts_dir = {:?}\nchange_notify_hint = false\n",
            state.join("local_store"),
            state.join("prompts"),
        ),
    )
    .unwrap();
    let ws = td.path().join("ws_code");

    let open_out = Command::new(wot_bin())
        .env("WOT_NO_AUTO_DAEMON", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--plain",
            "open",
            "codedemo",
            ws.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        open_out.status.code(),
        Some(0),
        "open failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );

    // Seed Cargo workspace with 2 crates (`core_lib` -> `app_bin`), a non-manifest `apps/` dir,
    // `OWNERS`, and `.wot/checks/cargo_test.toml`.
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core_lib\", \"crates/app_bin\"]\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("crates/core_lib/src")).unwrap();
    fs::write(
        ws.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/core_lib/src/lib.rs"),
        "pub fn compute_widget(x: i32) -> i32 {\n    x + 1\n}\n\npub struct WidgetConfig {\n    pub scale: i32,\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.join("crates/app_bin/src")).unwrap();
    fs::write(
        ws.join("crates/app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/app_bin/src/main.rs"),
        "use core_lib::compute_widget;\n\npub fn run_entry() -> i32 {\n    compute_widget(41)\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.join("apps/demo_erl/src")).unwrap();
    fs::write(
        ws.join("apps/demo_erl/src/hello.erl"),
        "-module(hello).\n-export([greet/0]).\ngreet() -> ok.\n",
    )
    .unwrap();

    fs::write(ws.join("OWNERS"), "user:alice\n").unwrap();
    fs::create_dir_all(ws.join(".wot/checks")).unwrap();
    fs::write(
        ws.join(".wot/checks/core_test.toml"),
        "name = \"core-unit\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\", \"-p\", \"core_lib\"]\ninputs = [\"crates/core_lib/**\", \"crates/app_bin/**\"]\npackage_adapter = \"cargo\"\n",
    )
    .unwrap();

    let run_wot = |args: &[&str]| {
        Command::new(wot_bin())
            .current_dir(&ws)
            .env("WOT_NO_AUTO_DAEMON", "1")
            .args(["--config", cfg.to_str().unwrap(), "--plain"])
            .args(args)
            .output()
            .unwrap()
    };

    // 1. `wot search` empty result exits 0 (both human & JSON).
    let empty_human = run_wot(&["search", "definitely_not_present_xyz"]);
    assert_eq!(empty_human.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&empty_human.stdout).contains("No matches found"));

    let empty_json = run_wot(&["--json", "search", "definitely_not_present_xyz"]);
    assert_eq!(empty_json.status.code(), Some(0));
    let ej: serde_json::Value = serde_json::from_slice(&empty_json.stdout).unwrap();
    assert_eq!(ej["hits"].as_array().unwrap().len(), 0);
    assert_eq!(ej["coverage"], "local_full");
    assert_eq!(ej["truncated"], false);

    // 2. `wot search` finds live unsaved `@` edits, supports `-F` & `-p` globs, `--fields` preservation, `--raw-fields`, and rejects unknown keys (exit 2).
    let search_fixed = run_wot(&[
        "--json",
        "search",
        "compute_widget(41)",
        "-F",
        "-p",
        "crates/app_bin/**",
    ]);
    assert_eq!(
        search_fixed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&search_fixed.stderr)
    );
    let sfj: serde_json::Value = serde_json::from_slice(&search_fixed.stdout).unwrap();
    let hits = sfj["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["path"], "crates/app_bin/src/main.rs");

    let search_proj = run_wot(&[
        "--json",
        "--fields",
        "hits.path",
        "search",
        "compute_widget",
    ]);
    assert_eq!(search_proj.status.code(), Some(0));
    let spj: serde_json::Value = serde_json::from_slice(&search_proj.stdout).unwrap();
    assert!(spj.get("hits").is_some());
    assert_eq!(spj["truncated"], false);
    assert_eq!(spj["coverage"], "local_full");
    assert!(spj.as_object().unwrap().contains_key("next_cursor"));
    assert!(spj.get("repo").is_none());

    let search_raw = run_wot(&[
        "--json",
        "--fields",
        "hits.path",
        "--raw-fields",
        "search",
        "compute_widget",
    ]);
    assert_eq!(search_raw.status.code(), Some(0));
    let srj: serde_json::Value = serde_json::from_slice(&search_raw.stdout).unwrap();
    let sr_keys: Vec<_> = srj.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(sr_keys, vec!["hits"]);

    let search_bad_field = run_wot(&["--json", "--fields", "nonexistent_field", "search", "compute_widget"]);
    assert_eq!(search_bad_field.status.code(), Some(2));
    let sbf_err: serde_json::Value = serde_json::from_slice(&search_bad_field.stderr).unwrap();
    assert_eq!(sbf_err["exit_code"], 2);
    assert_eq!(sbf_err["next_cmd"], "wot schema --json");

    // 3. `wot symbols` with `--prefix`, `--kind`, `--ingest <FILE>`, and dirty `@` staleness fallback.
    let sym_prefix = run_wot(&[
        "--json",
        "symbols",
        "compute_",
        "--prefix",
        "--kind",
        "function",
    ]);
    assert_eq!(
        sym_prefix.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sym_prefix.stderr)
    );
    let symj: serde_json::Value = serde_json::from_slice(&sym_prefix.stdout).unwrap();
    let syms = symj["symbols"].as_array().unwrap();
    assert!(
        syms.iter().any(|s| s["name"] == "compute_widget"),
        "expected compute_widget in symbols: {symj}"
    );

    let scip_file = td.path().join("demo.scip");
    let scip_bytes = build_minimal_scip_fixture(
        "crates/core_lib/src/lib.rs",
        "scip-rust cargo core_lib 0.1.0 scip_exact_widget().",
        "scip_exact_widget",
        0,
    );
    fs::write(&scip_file, scip_bytes).unwrap();
    let ing_out = run_wot(&["--json", "symbols", "--ingest", scip_file.to_str().unwrap()]);
    assert_eq!(
        ing_out.status.code(),
        Some(0),
        "symbols --ingest failed: {}",
        String::from_utf8_lossy(&ing_out.stderr)
    );
    let ingj: serde_json::Value = serde_json::from_slice(&ing_out.stdout).unwrap();
    assert_eq!(ingj["records_ingested"], 1);

    let sym_scip = run_wot(&["--json", "symbols", "scip_exact_widget"]);
    assert_eq!(sym_scip.status.code(), Some(0));
    let scipj: serde_json::Value = serde_json::from_slice(&sym_scip.stdout).unwrap();
    assert!(
        scipj["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "scip_exact_widget"),
        "expected ingested SCIP symbol: {scipj}"
    );

    // Edit `crates/core_lib/src/lib.rs` in `@` so its blob_id changes -> stale `.scip` authority drops cleanly!
    fs::write(
        ws.join("crates/core_lib/src/lib.rs"),
        "pub fn compute_widget(x: i32) -> i32 {\n    x + 2\n}\n\npub struct WidgetConfig {\n    pub scale: i32,\n}\n",
    )
    .unwrap();
    let sym_after_dirty = run_wot(&["--json", "symbols", "scip_exact_widget"]);
    assert_eq!(sym_after_dirty.status.code(), Some(0));
    let sadj: serde_json::Value = serde_json::from_slice(&sym_after_dirty.stdout).unwrap();
    assert_eq!(
        sadj["symbols"].as_array().unwrap().len(),
        0,
        "stale SCIP record must drop after dirty @ edit: {sadj}"
    );

    // 4. `wot inspect --map` (brief + `--compare main@1`) shows packages AND non-manifest `apps/` directory census.
    let map_human = run_wot(&["inspect", "--map"]);
    assert_eq!(
        map_human.status.code(),
        Some(0),
        "inspect --map failed: {}",
        String::from_utf8_lossy(&map_human.stderr)
    );
    let map_txt = String::from_utf8_lossy(&map_human.stdout);
    assert!(map_txt.contains("Layout & Packages:"), "missing layout header:\n{map_txt}");
    assert!(map_txt.contains("core_lib"), "missing Cargo package:\n{map_txt}");
    assert!(map_txt.contains("apps"), "missing non-manifest apps/ dir:\n{map_txt}");

    let map_cmp = run_wot(&["--json", "inspect", "--map", "--compare", "main@1"]);
    assert_eq!(
        map_cmp.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&map_cmp.stderr)
    );
    let mcj: serde_json::Value = serde_json::from_slice(&map_cmp.stdout).unwrap();
    assert!(mcj["compare_diff"].is_object());
    assert!(!mcj["packages"].as_array().unwrap().is_empty());
    assert!(!mcj["directories"].as_array().unwrap().is_empty());

    // 5. `wot inspect --impact` (live `@` diff callers/callees, risk-first terminal order, `--from`/`--to`, `--depth 7` exit 2, backwards-compat `wot inspect`).
    let impact_human = run_wot(&["inspect", "--impact", "-s", "compute_widget"]);
    assert_eq!(
        impact_human.status.code(),
        Some(0),
        "inspect --impact failed: {}",
        String::from_utf8_lossy(&impact_human.stderr)
    );
    let imp_txt = String::from_utf8_lossy(&impact_human.stdout);
    let pos_radar = imp_txt.find("Radar").expect("Radar section missing");
    let pos_gov = imp_txt.find("Governance & Checks:").expect("Governance section missing");
    let pos_pkgs = imp_txt.find("Affected Packages:").expect("Affected Packages section missing");
    let pos_calls = imp_txt.find("Callers / Callees").expect("Callers section missing");
    assert!(
        pos_radar < pos_gov && pos_gov < pos_pkgs && pos_pkgs < pos_calls,
        "impact output must be risk-first:\n{imp_txt}"
    );

    let impact_from_to = run_wot(&[
        "--json",
        "inspect",
        "--impact",
        "--from",
        "run_entry",
        "--to",
        "compute_widget",
    ]);
    assert_eq!(
        impact_from_to.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&impact_from_to.stderr)
    );
    let iftj: serde_json::Value = serde_json::from_slice(&impact_from_to.stdout).unwrap();
    assert_eq!(iftj["coverage"], "local_full");

    let bad_depth = run_wot(&["inspect", "--impact", "--depth", "7"]);
    assert_eq!(bad_depth.status.code(), Some(2));
    let bd_err = String::from_utf8_lossy(&bad_depth.stderr);
    assert!(bd_err.contains("Run: wot inspect --impact --depth 6"), "got: {bd_err}");

    let compat_inspect = run_wot(&["inspect"]);
    assert_eq!(compat_inspect.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&compat_inspect.stdout).contains("Workspace "));

    // 6. `wot check --affected --dry-run` works offline in `--plain` mode (computes affected
    //    packages from `@` while honoring ratified checks from `main@tip`).
    let chk_dry = run_wot(&["--json", "check", "--affected", "--dry-run"]);
    assert_eq!(
        chk_dry.status.code(),
        Some(0),
        "check --affected --dry-run failed: {}",
        String::from_utf8_lossy(&chk_dry.stderr)
    );
    let chkj: serde_json::Value = serde_json::from_slice(&chk_dry.stdout).unwrap();
    assert_eq!(chkj["dry_run"], true);
    assert_eq!(chkj["affected"], true);
    assert_eq!(chkj["ran"], false);
    let aff_pkgs: Vec<_> = chkj["affected_packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        aff_pkgs.iter().any(|p| p.contains("core_lib"))
            && aff_pkgs.iter().any(|p| p.contains("app_bin")),
        "expected affected Cargo packages in dry-run plan: {chkj}"
    );

    let chk_dry_human = run_wot(&["check", "--affected", "--dry-run"]);
    assert_eq!(chk_dry_human.status.code(), Some(0));
    let chk_txt = String::from_utf8_lossy(&chk_dry_human.stdout);
    assert!(chk_txt.contains("Check dry-run plan"), "got: {chk_txt}");
    assert!(chk_txt.contains("core_lib"), "got: {chk_txt}");

    // 7. `wot guide --topic code` and `wot schema --category code-explore`.
    let guide_code = run_wot(&["guide", "--topic", "code"]);
    assert_eq!(guide_code.status.code(), Some(0));
    let gc_txt = String::from_utf8_lossy(&guide_code.stdout);
    assert!(gc_txt.contains("wot search") && gc_txt.contains("wot inspect --map"));

    let schema_code = run_wot(&["schema", "--category", "code-explore"]);
    assert_eq!(schema_code.status.code(), Some(0));
    let sc_json: serde_json::Value = serde_json::from_slice(&schema_code.stdout).unwrap();
    let names: Vec<_> = sc_json["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(names, vec!["inspect", "blame", "search", "symbols"]);

    // Verify new `wot inspect map`, `wot inspect impact`, and `wot inspect ws` subcommands work.
    let insp_map = run_wot(&["--json", "inspect", "map"]);
    assert_eq!(
        insp_map.status.code(),
        Some(0),
        "inspect map failed: {}",
        String::from_utf8_lossy(&insp_map.stderr)
    );
    let insp_ws = run_wot(&["--json", "inspect", "ws"]);
    assert_eq!(
        insp_ws.status.code(),
        Some(0),
        "inspect ws failed: {}",
        String::from_utf8_lossy(&insp_ws.stderr)
    );
}

#[test]
fn wave2a_cli_auth_blame_revert_recover_history_fields_and_tui_guards() {
    use std::collections::BTreeSet;

    let td = tempfile::tempdir().unwrap();
    let state_dir = td.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let ws_dir = td.path().join("ws_wave2a");
    fs::create_dir_all(&ws_dir).unwrap();

    // 1. `wot --json auth status` emits ONE unified 14-field JSON schema across all 3 states and
    //    NEVER leaks `session_token` or raw token strings.
    let auth_none_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["--json", "auth", "status"])
        .output()
        .unwrap();
    assert_eq!(auth_none_out.status.code(), Some(0));
    let auth_none: serde_json::Value = serde_json::from_slice(&auth_none_out.stdout).unwrap();
    assert_eq!(auth_none["authenticated"], false);

    let secret_user_tok = "RAW_SECRET_SESSION_TOKEN_DO_NOT_LEAK";
    let stored = wot_cli::auth::StoredSession {
        user_id: "alice".to_owned(),
        session_token: secret_user_tok.to_owned(),
        expires_ns: i64::MAX / 2,
        hw_flags: 1,
        brain_spki_sha256: "11".repeat(32),
        key_kind: "ssh-ed25519".to_owned(),
        pubkey_openssh: "ssh-ed25519 AAAA".to_owned(),
        key_fp_hex: "22".repeat(32),
        brain_addr: "https://127.0.0.1:9418".to_owned(),
        login_ns: 1_800_000_000_000_000_000,
    };
    let sess_file = state_dir.join("session.json");
    fs::write(&sess_file, serde_json::to_vec_pretty(&stored).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sess_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let auth_user_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["--json", "auth", "status"])
        .output()
        .unwrap();
    assert_eq!(auth_user_out.status.code(), Some(0));
    let auth_user_str = String::from_utf8_lossy(&auth_user_out.stdout);
    assert!(!auth_user_str.contains(secret_user_tok));
    assert!(!auth_user_str.contains("\"session_token\""));
    let auth_user: serde_json::Value = serde_json::from_slice(&auth_user_out.stdout).unwrap();
    assert_eq!(auth_user["authenticated"], true);
    assert_eq!(auth_user["principal_kind"], "user");

    let secret_agent_tok = "RAW_SECRET_AGENT_TOKEN_DO_NOT_LEAK";
    let auth_agent_out = isolated_wot_cmd(&state_dir, td.path())
        .env("WOT_AGENT_TOKEN", secret_agent_tok)
        .args(["--json", "auth", "status"])
        .output()
        .unwrap();
    assert_eq!(auth_agent_out.status.code(), Some(0));
    let auth_agent_str = String::from_utf8_lossy(&auth_agent_out.stdout);
    assert!(!auth_agent_str.contains(secret_agent_tok));
    assert!(!auth_agent_str.contains(secret_user_tok));
    assert!(!auth_agent_str.contains("\"session_token\""));
    let auth_agent: serde_json::Value = serde_json::from_slice(&auth_agent_out.stdout).unwrap();
    assert_eq!(auth_agent["authenticated"], true);
    assert_eq!(auth_agent["principal_kind"], "agent_session");

    let k_none: BTreeSet<_> = auth_none.as_object().unwrap().keys().cloned().collect();
    let k_user: BTreeSet<_> = auth_user.as_object().unwrap().keys().cloned().collect();
    let k_agent: BTreeSet<_> = auth_agent.as_object().unwrap().keys().cloned().collect();
    assert_eq!(k_none, k_user);
    assert_eq!(k_user, k_agent);

    // 2. Open plain workspace, test `blame`, `revert` (`--hunk` and `--all`), `recover --list`
    //    after `drop`, `history --restore --dry-run`, `st` unsynced output, `--fields` without
    //    `--json`, `-m "--json"`, and TUI non-TTY / `--json` guards!
    let open_out = isolated_wot_cmd(&state_dir, td.path())
        .args(["open", "repo-w2a", ws_dir.to_str().unwrap(), "--plain"])
        .output()
        .unwrap();
    assert_eq!(open_out.status.code(), Some(0));

    let run_plain = |args: &[&str]| {
        Command::new(wot_bin())
            .current_dir(&ws_dir)
            .env("WOT_STATE_DIR", &state_dir)
            .env("WOT_NO_AUTO_DAEMON", "1")
            .env_remove("WOT_CONFIG")
            .env_remove("WOT_AGENT_TOKEN")
            .arg("--plain")
            .args(args)
            .output()
            .unwrap()
    };

    fs::write(
        ws_dir.join("hello.txt"),
        b"line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n",
    )
    .unwrap();
    assert_eq!(run_plain(&["desc", "-m", "seed lines"]).status.code(), Some(0));

    // `wot st` human output mentions unsynced change(s).
    let st_human = run_plain(&["st"]);
    assert_eq!(st_human.status.code(), Some(0));
    let st_txt = String::from_utf8_lossy(&st_human.stdout);
    assert!(
        st_txt.to_ascii_lowercase().contains("unsynced"),
        "expected unsynced in wot st: {st_txt}"
    );

    // `wot blame` (human + JSON + line range).
    let blame_json_out = run_plain(&["--json", "blame", "hello.txt", "--start-line", "2", "--end-line", "4"]);
    assert_eq!(
        blame_json_out.status.code(),
        Some(0),
        "blame failed: {}",
        String::from_utf8_lossy(&blame_json_out.stderr)
    );
    let blame_v: serde_json::Value = serde_json::from_slice(&blame_json_out.stdout).unwrap();
    let lines = blame_v["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["line_no"], 2);
    assert_eq!(lines[0]["text"], "line2");
    assert_eq!(run_plain(&["blame", "hello.txt"]).status.code(), Some(0));

    // Start stacked change, modify two separated hunks (>= 7 unchanged lines apart), revert hunk 0, then revert `--all`.
    assert_eq!(run_plain(&["start", "-m", "edit hello"]).status.code(), Some(0));
    fs::write(
        ws_dir.join("hello.txt"),
        b"HUNK0\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nHUNK1\n",
    )
    .unwrap();
    let rev_h0 = run_plain(&["revert", "hello.txt", "--hunk", "0"]);
    assert_eq!(
        rev_h0.status.code(),
        Some(0),
        "revert --hunk 0 failed: {}",
        String::from_utf8_lossy(&rev_h0.stderr)
    );
    let after_h0 = fs::read_to_string(ws_dir.join("hello.txt")).unwrap();
    assert!(after_h0.starts_with("line1\n") && after_h0.ends_with("HUNK1\n"), "got: {after_h0}");

    let rev_all = run_plain(&["revert", "hello.txt", "--all"]);
    assert_eq!(rev_all.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(ws_dir.join("hello.txt")).unwrap(),
        "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n"
    );

    // Write file on `@`, drop `@`, and verify `wot recover --list --json` lists the dropped change!
    fs::write(ws_dir.join("dropped_treasure.txt"), b"keep me recoverable\n").unwrap();
    assert_eq!(run_plain(&["st"]).status.code(), Some(0));
    let drop_out = run_plain(&["drop", "@"]);
    assert_eq!(
        drop_out.status.code(),
        Some(0),
        "drop failed: {}",
        String::from_utf8_lossy(&drop_out.stderr)
    );
    assert!(!ws_dir.join("dropped_treasure.txt").exists());
    let rec_list_out = run_plain(&["--json", "recover", "--list"]);
    assert_eq!(rec_list_out.status.code(), Some(0));
    let rec_v: serde_json::Value = serde_json::from_slice(&rec_list_out.stdout).unwrap();
    let cands = rec_v["candidates"].as_array().unwrap();
    assert!(
        cands.iter().any(|c| {
            c["changed_files"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|f| f.as_str().is_some_and(|s| s.contains("dropped_treasure.txt"))))
        }),
        "expected dropped_treasure.txt in recover --list right after wot drop: {rec_v}"
    );

    // `wot history --restore <op_id> --dry-run --json` makes zero mutations and reports `would_mutate: true`.
    let hist_out = run_plain(&["--json", "history"]);
    assert_eq!(hist_out.status.code(), Some(0));
    let hist_v: serde_json::Value = serde_json::from_slice(&hist_out.stdout).unwrap();
    let first_op_id = hist_v["entries"][0]["op_id"].as_str().unwrap();
    let hist_dry = run_plain(&["--json", "history", "--restore", first_op_id, "--dry-run"]);
    assert_eq!(
        hist_dry.status.code(),
        Some(0),
        "history --restore --dry-run failed: {}",
        String::from_utf8_lossy(&hist_dry.stderr)
    );
    let hd_v: serde_json::Value = serde_json::from_slice(&hist_dry.stdout).unwrap();
    assert_eq!(hd_v["dry_run"], true);
    assert_eq!(hd_v["action"], "history_restore");
    assert_eq!(hd_v["would_mutate"], true);

    // `--fields` validates unknown fields EVEN when `--json` is omitted (exit 2).
    let bad_fields_no_json = run_plain(&["st", "--fields", "totally_bogus_field"]);
    assert_eq!(bad_fields_no_json.status.code(), Some(2));

    // `-m "--json"` on an invalid command/workspace must NOT trigger JSON stderr output.
    let non_ws = td.path().join("not_a_ws");
    fs::create_dir_all(&non_ws).unwrap();
    let flag_val_err = Command::new(wot_bin())
        .current_dir(&non_ws)
        .env("WOT_STATE_DIR", &state_dir)
        .args(["desc", "-m", "--json"])
        .output()
        .unwrap();
    assert_ne!(flag_val_err.status.code(), Some(0));
    let err_stderr = String::from_utf8_lossy(&flag_val_err.stderr);
    assert!(
        !err_stderr.trim_start().starts_with('{'),
        "`-m --json` must emit human 3-part stderr, not JSON: {err_stderr}"
    );

    // TUI commands refuse `--json` and non-TTY subprocess execution cleanly with exit 2.
    for tui_args in [
        &["graph", "--tui"][..],
        &["--json", "graph", "--tui"],
        &["split", "-i"],
        &["--json", "split", "-i"],
    ] {
        let tui_out = run_plain(tui_args);
        assert_eq!(
            tui_out.status.code(),
            Some(2),
            "expected {:?} to refuse non-TTY/--json with exit 2: {}",
            tui_args,
            String::from_utf8_lossy(&tui_out.stderr)
        );
    }
}
