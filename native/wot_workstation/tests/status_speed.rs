//! Times the real `wot st` path (`status_report`) in a large workspace, for Q11.
//!
//! ```bash
//! cargo test --release -p wot_workstation --test status_speed -- --ignored --nocapture
//! ```
//!
//! `WOT_BENCH_FILES` sets the number of files (default 100,000).

use std::fs;
use std::time::Instant;

use wot_model::{DelegationGrant, PrincipalKind, SessionContext};
use wot_workstation::daemon::WorkstationDaemon;
use wot_workstation::ws_sync::{OpenWorkspaceMode, OpenWorkspaceRequest, start_change, status_report};
use wot_workstation::{WorkstationConfig, open_workspace_plain};

fn session() -> SessionContext {
    SessionContext {
        principal_kind: PrincipalKind::User,
        user_id: "alice".to_owned(),
        user_name: "Alice".to_owned(),
        user_email: "alice@example.com".to_owned(),
        via: Vec::new(),
        grant: DelegationGrant::full_user_grant(),
        expires_ns: i64::MAX,
        revoked: false,
        login_key_fp: [1; 32],
        login_ns: 1,
        hw_flags: 0,
    }
}

fn print_times(what: &str, mut ms: Vec<f64>) {
    ms.sort_by(f64::total_cmp);
    println!(
        "{what:<28} fastest {:>7.1} ms   median {:>7.1} ms   slowest {:>7.1} ms",
        ms[0],
        ms[ms.len() / 2],
        ms[ms.len() - 1]
    );
}

#[tokio::test]
#[ignore = "prints timings; run with --ignored --nocapture"]
async fn time_status_in_a_large_workspace() {
    let files: usize = std::env::var("WOT_BENCH_FILES").map_or(100_000, |n| n.parse().unwrap());
    let td = tempfile::tempdir().unwrap();
    let mut cfg = WorkstationConfig::default();
    cfg.workstation.local_store_dir = td.path().join("store").to_string_lossy().into_owned();
    let daemon = WorkstationDaemon::open(cfg).unwrap();
    let alice = session();

    let ws = td.path().join("ws");
    for i in 0..files {
        let dir = ws.join(format!("group{}/pkg{:04}", i / 10_000, i / 200));
        if i % 200 == 0 {
            fs::create_dir_all(&dir).unwrap();
        }
        fs::write(dir.join(format!("mod_{i:06}.rs")), format!("pub const ID: u32 = {};\n", i % 64)).unwrap();
    }
    open_workspace_plain(
        &daemon,
        &alice,
        OpenWorkspaceRequest {
            ws_id: "bench".into(),
            repo: "bench".into(),
            dir: ws.clone(),
            mode: OpenWorkspaceMode::LocalFull,
            acl_deny_prefixes: Vec::new(),
            scratch_paths: Vec::new(),
            clone_policy: wot_cache_mount::cow::ClonePolicy::Auto,
            symlink_mode: wot_cache_mount::cow::SymlinkMode::Native,
        },
    )
    .await
    .unwrap();

    let status = async || {
        let start = Instant::now();
        let report = status_report(&daemon, &alice, None, None, "bench").await.unwrap();
        (start.elapsed().as_secs_f64() * 1000.0, report.files.len())
    };
    let (first, found) = status().await;
    assert_eq!(found, files, "every file is reported as added");
    println!("{files} files");
    print_times("first run", vec![first]);
    // Work in a new change on top, so that `@` holds only the edits made below.
    start_change(&daemon, &alice, "bench", None, "edits").unwrap();

    let mut clean = Vec::new();
    for _ in 0..15 {
        clean.push(status().await.0);
    }
    print_times("nothing changed", clean);

    let edited = ws.join("group0/pkg0000/mod_000000.rs");
    let mut edits = Vec::new();
    for i in 0..10 {
        fs::write(&edited, format!("edit {i}\n")).unwrap();
        edits.push(status().await.0);
    }
    print_times("one file edited", edits);
}
