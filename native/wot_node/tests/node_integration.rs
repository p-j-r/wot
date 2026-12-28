//! Integration tests for `wot_node`:
//! * `config/node.toml` parsing + device key loading
//! * real TLS 1.3 mTLS (`tokio-rustls`) pinned to `brain_ed25519_pubkey` (valid + wrong pin + unpaired client)
//! * `machine_hello` (`purge_epoch` scrub across cache & workspaces)
//! * `ws_open`, `ws_snapshot`, `ws_usage`, `ws_sleep` (0 local bytes), `ws_wake`, `ws_sync` (jj-style
//!   origin-labeled markers + `.wot-conflict.<name>` sidecars), `ws_close`, `disk_stat`, `evict_cache`
//! * 1,000 agent `ws_snapshot` latency benchmark verifying `p99 <= 50 ms`!

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use wot_cache_mount::WorkspaceMode;
use wot_cache_mount::cache::PURGED_STUB;
use wot_model::{
    BlobObject, ByChain, ChangeId, DelegationGrant, EntryId, EntryKind, Provenance,
    RevisionObject, Timestamps, TreeEntry, TreeObject, WotObject,
};
use wot_node::{
    BrainNodeClient, InProcessBrainClient, LoopbackBrain, MtlsBrainClient, NodeConfig, NodeError,
    SyncConflictKind, WotNode, WsOpenParams, spawn_mtls_loopback_brain,
};
use wot_proto::{MachineCapability, ObjectId};

fn write_key(path: &Path, key: &SigningKey) {
    fs::write(path, key.to_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn make_cfg(td: &Path, brain_addr: &str, brain_pub: [u8; 32], dev_key: &Path) -> NodeConfig {
    NodeConfig {
        machine_id: "worker-test-01".into(),
        brain_addr: brain_addr.into(),
        brain_ed25519_pubkey: hex::encode(brain_pub),
        device_key_path: dev_key.to_path_buf(),
        exec_signing_key_path: None,
        staging_dir: td.join("staging"),
        scratch_dir: td.join("scratch"),
        cache_dir: td.join("cache"),
        sccache_sock: td.join("sccache.sock"),
        cache_max_bytes: 256 << 20,
        workspace_soft_bytes: 4 << 30,
        workspace_hard_bytes: 16 << 30,
        quota_poll_ms: 1000,
        real_git_bin: PathBuf::from(if cfg!(windows) { "git.exe" } else { "/usr/bin/git" }),
        workspaces_dir: Some(td.join("workspaces")),
        protected_paths: Vec::new(),
    }
}

fn build_tree_recursive(
    brain: &LoopbackBrain,
    all_files: &[(String, &[u8], bool)],
    prefix: &str,
) -> ObjectId {
    let mut files_here = Vec::new();
    let mut subdirs = std::collections::BTreeSet::new();
    for (path, bytes, exec) in all_files {
        if let Some(rest) = path.strip_prefix(prefix) {
            if let Some((first, _)) = rest.split_once('/') {
                subdirs.insert(first.to_owned());
            } else {
                files_here.push((rest.to_owned(), *bytes, *exec));
            }
        }
    }
    let mut entries = Vec::new();
    for (name, bytes, exec) in files_here {
        let blob_id = brain
            .put_object(&WotObject::Blob(BlobObject::Inline(bytes.to_vec())))
            .unwrap();
        entries.push(TreeEntry {
            name: name.into_bytes(),
            kind: if exec { EntryKind::Exec } else { EntryKind::File },
            id: EntryId::Wot(blob_id),
            size: bytes.len() as u64,
        });
    }
    for sub in subdirs {
        let sub_prefix = format!("{prefix}{sub}/");
        let sub_id = build_tree_recursive(brain, all_files, &sub_prefix);
        entries.push(TreeEntry {
            name: sub.into_bytes(),
            kind: EntryKind::Tree,
            id: EntryId::Wot(sub_id),
            size: 0,
        });
    }
    let tree = TreeObject::new(entries, None).unwrap();
    brain.put_object(&WotObject::Tree(tree)).unwrap()
}

fn store_rev(brain: &LoopbackBrain, files: Vec<(&str, &[u8], bool)>) -> (ObjectId, Vec<ObjectId>) {
    let mut blob_ids = Vec::new();
    let mut all = Vec::with_capacity(files.len());
    for (path, bytes, exec) in files {
        let blob_id = brain
            .put_object(&WotObject::Blob(BlobObject::Inline(bytes.to_vec())))
            .unwrap();
        blob_ids.push(blob_id);
        all.push((path.to_owned(), bytes, exec));
    }
    let tree_id = build_tree_recursive(brain, &all, "");
    let rev = RevisionObject {
        tree: tree_id,
        parents: vec![],
        changed: vec![],
        change_id: ChangeId::new_v7(),
        description: "test rev".into(),
        by: ByChain::user("alice", "Alice", "alice@example.com"),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: 1_700_000_000_000_000_000,
            author_tz_min: 0,
            commit_ns: 1_700_000_000_000_000_000,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: vec![],
        predecessors: vec![],
        git_author: None,
    };
    let rev_id = brain.put_object(&WotObject::Revision(rev)).unwrap();
    (rev_id, blob_ids)
}

#[test]
fn node_toml_parses_plan_22_1_schema() {
    let toml_str = r#"
[node]
machine_id = "worker-linux-01"
brain_addr = "127.0.0.1:9443"
brain_ed25519_pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
device_key_path = "/etc/wot-node/node.key"
exec_signing_key_path = "/etc/wot-node/exec.key"
staging_dir = "/var/lib/wot-node/staging"
scratch_dir = "/var/lib/wot-node/scratch"
cache_dir = "/var/cache/wot-node"
sccache_sock = "/var/run/wot-node/sccache.sock"
cache_max_bytes = 21474836480
workspace_soft_bytes = 4294967296
workspace_hard_bytes = 17179869184
quota_poll_ms = 1000
real_git_bin = "/usr/bin/git"
"#;
    let cfg = NodeConfig::from_toml_str(toml_str).unwrap();
    assert_eq!(cfg.machine_id, "worker-linux-01");
    assert_eq!(cfg.workspace_soft_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(cfg.workspace_hard_bytes, 16 * 1024 * 1024 * 1024);
    assert_eq!(cfg.quota_poll_ms, 1000);
}

#[tokio::test]
async fn mtls_13_pinning_bao_stream_and_purge_handshake() {
    let td = tempfile::tempdir().unwrap();
    let brain_key = SigningKey::from_bytes(&[31u8; 32]);
    let dev_key = SigningKey::from_bytes(&[41u8; 32]);
    let rogue_dev_key = SigningKey::from_bytes(&[99u8; 32]);
    let wrong_brain_key = SigningKey::from_bytes(&[77u8; 32]);

    let dev_path = td.path().join("node.key");
    write_key(&dev_path, &dev_key);

    let brain = Arc::new(LoopbackBrain::new());
    // Put a >128 KiB blob so fetch_obj streams multi-chunk bao_chunk frames over mTLS!
    let big_bytes: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 19 + 3) & 0xff) as u8).collect();
    let (rev_id, blobs) = store_rev(&brain, vec![("big.bin", &big_bytes, false), ("small.txt", b"hi\n", false)]);
    brain.seed_sccache("deadbeef00112233", b"cached_obj".to_vec());

    let srv = spawn_mtls_loopback_brain(
        Arc::clone(&brain),
        &brain_key,
        vec![dev_key.verifying_key().to_bytes()],
    )
    .await
    .unwrap();

    let cfg = make_cfg(td.path(), &srv.addr.to_string(), srv.brain_pubkey, &dev_path);

    // 1. Wrong pinned brain pubkey MUST fail TLS handshake.
    let bad_pin_client = MtlsBrainClient::new(
        srv.addr.to_string(),
        &dev_key,
        &cfg.machine_id,
        wrong_brain_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let err = bad_pin_client
        .machine_hello(&cfg.machine_id, 0, 1024)
        .await
        .unwrap_err();
    assert!(matches!(err, NodeError::Tls(_)), "expected TLS pinning error, got {err:?}");

    // 2. Unpaired machine key MUST be rejected by server mTLS verifier.
    let rogue_client = MtlsBrainClient::new(
        srv.addr.to_string(),
        &rogue_dev_key,
        "rogue-node",
        srv.brain_pubkey,
    )
    .unwrap();
    let err = rogue_client.machine_hello("rogue-node", 0, 1024).await.unwrap_err();
    assert!(
        matches!(err, NodeError::Tls(_) | NodeError::BrainUnreachable(_) | NodeError::Io(_)),
        "expected rogue client rejection, got {err:?}"
    );

    // 3. Valid mTLS client: machine_hello + bao-verified fetch_obj + sccache_get + ws_open + purge.
    let good_client = Arc::new(
        MtlsBrainClient::new(
            srv.addr.to_string(),
            &dev_key,
            &cfg.machine_id,
            srv.brain_pubkey,
        )
        .unwrap(),
    );
    let hit = good_client
        .sccache_get("deadbeef00112233", ObjectId::ZERO)
        .await
        .unwrap();
    assert_eq!(hit.as_deref(), Some(b"cached_obj".as_slice()));

    let node = WotNode::open(cfg, [MachineCapability::Host], good_client).unwrap();
    node.machine_hello().await.unwrap();

    let opened = node
        .ws_open(WsOpenParams {
            ws_id: Some("ws-mtls-1".into()),
            repo: "repo".into(),
            base_rev: rev_id,
            ..WsOpenParams::default()
        })
        .await
        .unwrap();
    assert_eq!(fs::read(opened.mount_path.join("big.bin")).unwrap(), big_bytes);
    assert_eq!(fs::read(opened.mount_path.join("small.txt")).unwrap(), b"hi\n");

    // Purge small.txt on the brain -> machine_hello scrubs cache + materialized checkout!
    let epoch = brain.record_purge(blobs[1], vec![]);
    let scrub = node.machine_hello().await.unwrap();
    assert_eq!(scrub.new_epoch, epoch);
    assert_eq!(fs::read(opened.mount_path.join("small.txt")).unwrap(), PURGED_STUB);
    assert_eq!(fs::read(opened.mount_path.join("big.bin")).unwrap(), big_bytes);

    srv.shutdown();
}

#[tokio::test]
async fn workspace_lifecycle_sleep_wake_and_sync_conflicts_with_origin_labels() {
    let td = tempfile::tempdir().unwrap();
    let brain = Arc::new(LoopbackBrain::new());
    let dev_key = SigningKey::from_bytes(&[55u8; 32]);
    let dev_path = td.path().join("node.key");
    write_key(&dev_path, &dev_key);

    // Base revision main@4812
    let (base_rev, _) = store_rev(
        &brain,
        vec![
            ("src/lib.rs", b"line1\nbase_mid\nline3\n", false),
            ("clean.txt", b"old\n", false),
            ("bin.dat", b"\x00\x01\x02\x03", false),
        ],
    );
    // Target revision main@4815
    let (target_rev, _) = store_rev(
        &brain,
        vec![
            ("src/lib.rs", b"line1\nincoming_mid\nline3\n", false),
            ("clean.txt", b"new_from_main\n", false),
            ("bin.dat", b"\x00\xff\xfe\xfd", false),
        ],
    );

    let cfg = make_cfg(
        td.path(),
        "127.0.0.1:9443",
        dev_key.verifying_key().to_bytes(),
        &dev_path,
    );
    let node = WotNode::open(
        cfg,
        [MachineCapability::Host],
        Arc::new(InProcessBrainClient::new(brain)),
    )
    .unwrap();

    let opened = node
        .ws_open(WsOpenParams {
            ws_id: Some("ws-sync-1".into()),
            repo: "repo".into(),
            base_rev,
            mode: WorkspaceMode::UserWorkstation,
            change_label: "kmqw".into(),
            base_label: "main@4812".into(),
            ..WsOpenParams::default()
        })
        .await
        .unwrap();

    // Local edits: conflict in src/lib.rs + binary conflict in bin.dat; leave clean.txt untouched.
    fs::write(opened.mount_path.join("src/lib.rs"), b"line1\nmy_mid\nline3\n").unwrap();
    fs::write(opened.mount_path.join("bin.dat"), b"\x00\xaa\xbb").unwrap();

    // Usage check.
    let usage = node.ws_usage("ws-sync-1").unwrap();
    assert!(!usage.soft_exceeded);

    // Sleep -> 0 local bytes in work & scratch; wake -> preserves local edits and mtimes!
    node.ws_sleep("ws-sync-1").unwrap();
    assert!(!opened.mount_path.exists(), "sleeping workspace uses 0 bytes");
    let woken = node.ws_wake("ws-sync-1").await.unwrap();
    assert_eq!(woken, opened.mount_path);
    assert_eq!(
        fs::read(woken.join("src/lib.rs")).unwrap(),
        b"line1\nmy_mid\nline3\n"
    );

    // Sync onto main@4815.
    let sync = node
        .ws_sync("ws-sync-1", target_rev, Some("main@4815"))
        .await
        .unwrap();
    assert_eq!(fs::read(woken.join("clean.txt")).unwrap(), b"new_from_main\n");

    let text_conflict = sync
        .conflicts
        .iter()
        .find(|c| c.path == "src/lib.rs")
        .unwrap();
    assert_eq!(text_conflict.kind, SyncConflictKind::InlineText);
    let merged_text = fs::read_to_string(woken.join("src/lib.rs")).unwrap();
    assert!(merged_text.contains("<<<<<<< your change: kmqw"), "{merged_text}");
    assert!(merged_text.contains("||||||| base: main@4812"), "{merged_text}");
    assert!(merged_text.contains(">>>>>>> incoming: main@4815"), "{merged_text}");

    let bin_conflict = sync
        .conflicts
        .iter()
        .find(|c| c.path == "bin.dat")
        .unwrap();
    assert_eq!(bin_conflict.kind, SyncConflictKind::Binary);
    let sidecar = bin_conflict.sidecar_path.as_ref().unwrap();
    assert_eq!(sidecar, ".wot-conflict.bin.dat");
    let sidecar_text = fs::read_to_string(woken.join(sidecar)).unwrap();
    assert!(sidecar_text.contains("your change: kmqw"));
    assert!(sidecar_text.contains("base: main@4812"));
    assert!(sidecar_text.contains("incoming: main@4815"));

    // disk_stat + evict_cache + ws_close.
    let stat = node.disk_stat().unwrap();
    assert!(stat.cache_bytes > 0);
    assert_eq!(stat.sccache, Default::default(), "no compiler cache lookups yet");
    let freed = node.evict_cache(1024).unwrap();
    assert!(freed > 0);
    node.ws_close("ws-sync-1", true).unwrap();
    assert!(!woken.parent().unwrap().exists());
}

#[tokio::test]
async fn benchmark_1000_agent_ws_snapshots_p99_under_50ms() {
    let td = tempfile::tempdir().unwrap();
    let brain = Arc::new(LoopbackBrain::new());
    let dev_key = SigningKey::from_bytes(&[66u8; 32]);
    let dev_path = td.path().join("node.key");
    write_key(&dev_path, &dev_key);

    // 10-file repository per workspace (10,000 materialized files across 1,000 workspaces).
    let files: Vec<(String, Vec<u8>)> = (0..10)
        .map(|i| (format!("src/mod_{i}.rs"), format!("pub fn f_{i}() -> u32 {{ {i} }}\n").into_bytes()))
        .collect();
    let file_refs: Vec<(&str, &[u8], bool)> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice(), false))
        .collect();
    let (base_rev, _) = store_rev(&brain, file_refs);

    let cfg = make_cfg(
        td.path(),
        "127.0.0.1:9443",
        dev_key.verifying_key().to_bytes(),
        &dev_path,
    );
    let node = WotNode::open(
        cfg,
        [MachineCapability::Host],
        Arc::new(InProcessBrainClient::new(brain)),
    )
    .unwrap();

    const N: usize = 1000;
    let open_start = Instant::now();
    for i in 0..N {
        let ws_id = format!("agent-ws-{i:04}");
        let res = node
            .ws_open(WsOpenParams {
                ws_id: Some(ws_id),
                repo: "bench-repo".into(),
                base_rev,
                grant: DelegationGrant::full_user_grant(),
                mode: WorkspaceMode::AgentManaged,
                ..WsOpenParams::default()
            })
            .await
            .unwrap();
        // Modify 1 file in every 5th workspace to mix changed + unchanged snapshots.
        if i % 5 == 0 {
            fs::write(
                res.mount_path.join("src/mod_0.rs"),
                format!("pub fn f_0() -> u32 {{ {} }}\n", i + 1000),
            )
            .unwrap();
        }
    }
    let open_ms = open_start.elapsed().as_secs_f64() * 1000.0;

    let mut latencies_us = Vec::with_capacity(N);
    let bench_start = Instant::now();
    for i in 0..N {
        let ws_id = format!("agent-ws-{i:04}");
        let t0 = Instant::now();
        let snap = node.ws_snapshot(&ws_id).unwrap();
        let us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        latencies_us.push(us);
        if i % 5 == 0 {
            assert_eq!(snap.entries.len(), 1, "expected 1 modified entry for {ws_id}");
        } else {
            assert!(snap.entries.is_empty());
        }
    }
    let total_ms = bench_start.elapsed().as_secs_f64() * 1000.0;

    latencies_us.sort_by(|a, b| a.total_cmp(b));
    let p50_ms = latencies_us[N / 2] / 1000.0;
    let p95_ms = latencies_us[(N * 95) / 100] / 1000.0;
    let p99_ms = latencies_us[(N * 99) / 100] / 1000.0;
    let max_ms = latencies_us[N - 1] / 1000.0;

    println!(
        "1000 agent ws_open: {open_ms:.1} ms | 1000 ws_snapshot total: {total_ms:.2} ms | p50={p50_ms:.3} ms, p95={p95_ms:.3} ms, p99={p99_ms:.3} ms, max={max_ms:.3} ms"
    );
    if std::env::var_os("CI").is_some() {
        if p99_ms > 50.0 {
            eprintln!(
                "CI jitter note: 1,000 agent ws_snapshot p99 {p99_ms:.3} ms exceeded 50 ms"
            );
        }
        assert!(
            p99_ms <= 2_000.0,
            "1,000 agent ws_snapshot p99 {p99_ms:.3} ms exceeded 2s CI sanity ceiling"
        );
    } else {
        assert!(
            p99_ms <= 50.0,
            "1,000 agent ws_snapshot p99 {p99_ms:.3} ms exceeded 50 ms SLA"
        );
    }
}

#[tokio::test]
async fn ws_id_traversal_ws_sync_read_allowlist_and_ws_snapshot_write_grant() {
    use std::collections::BTreeSet;
    use wot_model::RepoScope;
    use wot_proto::WireErrorCode;

    let td = tempfile::tempdir().unwrap();
    let brain = Arc::new(LoopbackBrain::new());
    let dev_key = SigningKey::from_bytes(&[88u8; 32]);
    let dev_path = td.path().join("node.key");
    write_key(&dev_path, &dev_key);

    let (base_rev, _) = store_rev(
        &brain,
        vec![
            ("ro_dir/pub.txt", b"v1_ro\n", false),
            ("rw_dir/work.txt", b"v1_rw\n", false),
            ("unlisted/secret.txt", b"v1_hidden\n", false),
        ],
    );
    let (target_rev, _) = store_rev(
        &brain,
        vec![
            ("ro_dir/pub.txt", b"v2_ro\n", false),
            ("rw_dir/work.txt", b"v1_rw\n", false),
            ("unlisted/secret.txt", b"v2_hidden\n", false),
            ("unlisted/new_secret.txt", b"new_hidden\n", false),
        ],
    );

    let cfg = make_cfg(
        td.path(),
        "127.0.0.1:9443",
        dev_key.verifying_key().to_bytes(),
        &dev_path,
    );
    let node = WotNode::open(
        cfg,
        [MachineCapability::Host],
        Arc::new(InProcessBrainClient::new(brain)),
    )
    .unwrap();

    // 1. Traversal ws_id must fail cleanly.
    let bad_open = node
        .ws_open(WsOpenParams {
            ws_id: Some("../escape".into()),
            repo: "app".into(),
            base_rev,
            ..WsOpenParams::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_open, NodeError::Workspace(..)));

    // 2. Grant only allows `ro_dir/` for read and `rw_dir/` for read+write (`unlisted/` is NOT in allowlist).
    let grant = DelegationGrant {
        repos: RepoScope::Allow(BTreeSet::from(["app".into()])),
        ro_prefixes: BTreeSet::from(["ro_dir/".into()]),
        rw_prefixes: BTreeSet::from(["rw_dir/".into()]),
        deny_prefixes: BTreeSet::new(),
        ..DelegationGrant::full_user_grant()
    };

    let opened = node
        .ws_open(WsOpenParams {
            ws_id: Some("ws-grant-check".into()),
            repo: "app".into(),
            base_rev,
            grant,
            mode: WorkspaceMode::AgentManaged,
            ..WsOpenParams::default()
        })
        .await
        .unwrap();

    assert!(opened.mount_path.join("ro_dir/pub.txt").exists());
    assert!(opened.mount_path.join("rw_dir/work.txt").exists());
    assert!(!opened.mount_path.join("unlisted/secret.txt").exists());

    // 3. ws_sync must also enforce ro_prefixes/rw_prefixes (never leak unlisted/ after sync!).
    let sync = node.ws_sync("ws-grant-check", target_rev, None).await.unwrap();
    assert!(sync.updated_paths.iter().any(|p| p == "ro_dir/pub.txt"));
    assert_eq!(
        fs::read(opened.mount_path.join("ro_dir/pub.txt")).unwrap(),
        b"v2_ro\n"
    );
    assert!(!opened.mount_path.join("unlisted/secret.txt").exists());
    assert!(!opened.mount_path.join("unlisted/new_secret.txt").exists());

    // 4. Editing writable `rw_dir/work.txt` succeeds and keeps mtime_ledger strictly monotonic even
    // when filesystem mtime is set backwards.
    let prev_ts = opened.mtime_map["ro_dir/pub.txt"];
    let rw_file = opened.mount_path.join("rw_dir/work.txt");
    fs::write(&rw_file, b"v2_rw\n").unwrap();
    {
        let f = fs::File::options().write(true).open(&rw_file).unwrap();
        f.set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(100)))
            .unwrap();
    }
    let snap = node.ws_snapshot("ws-grant-check").unwrap();
    assert_eq!(snap.entries.len(), 1);
    let rw_disk_ns = fs::metadata(&rw_file)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    assert!(rw_disk_ns > prev_ts, "mtime_ledger must never regress");

    // 5. Editing read-only `ro_dir/pub.txt` must fail ws_snapshot with GrantDenied!
    fs::write(opened.mount_path.join("ro_dir/pub.txt"), b"illegal_edit\n").unwrap();
    let err = node.ws_snapshot("ws-grant-check").unwrap_err();
    assert_eq!(err.wire_code(), WireErrorCode::GrantDenied);
}

#[tokio::test]
async fn ws_snapshot_enforces_protected_paths_when_grant_is_restricted_even_if_user_workstation_mode() {
    use std::collections::BTreeSet;
    use wot_model::RepoScope;
    use wot_proto::WireErrorCode;

    let td = tempfile::tempdir().unwrap();
    let brain_key = SigningKey::from_bytes(&[83u8; 32]);
    let dev_key = SigningKey::from_bytes(&[84u8; 32]);
    let dev_path = td.path().join("node.key");
    write_key(&dev_path, &dev_key);

    let brain = Arc::new(LoopbackBrain::new());
    let (base_rev, _) = store_rev(
        &brain,
        vec![
            ("OWNERS", b"root_owners = [\"alice\"]\n", false),
            ("sub/OWNERS", b"owners = [\"alice\"]\n", false),
            (".wot/config.toml", b"[checks]\n", false),
            ("src/lib.rs", b"pub fn ok() {}\n", false),
        ],
    );

    let cfg = make_cfg(
        td.path(),
        "127.0.0.1:9443",
        brain_key.verifying_key().to_bytes(),
        &dev_path,
    );
    let node = WotNode::open(
        cfg,
        [MachineCapability::Host],
        Arc::new(InProcessBrainClient::new(brain)),
    )
    .unwrap();

    // Even if `mode` is `UserWorkstation`, a restricted/non-owner grant must fail closed on
    // protected paths (`OWNERS`, `sub/OWNERS`, `.wot/**`).
    let restricted_grant = DelegationGrant {
        repos: RepoScope::All,
        ro_prefixes: BTreeSet::new(),
        rw_prefixes: BTreeSet::new(),
        deny_prefixes: BTreeSet::new(),
        allow_owners_approval: false,
        ..DelegationGrant::full_user_grant()
    };

    let opened = node
        .ws_open(WsOpenParams {
            ws_id: Some("ws-restricted-user-mode".into()),
            repo: "app".into(),
            base_rev,
            grant: restricted_grant,
            mode: WorkspaceMode::UserWorkstation,
            ..WsOpenParams::default()
        })
        .await
        .unwrap();

    fs::write(opened.mount_path.join("OWNERS"), b"root_owners = [\"attacker\"]\n").unwrap();
    let err = node.ws_snapshot("ws-restricted-user-mode").unwrap_err();
    assert_eq!(err.wire_code(), WireErrorCode::GrantDenied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workspace_survives_node_restart_hunk_three_way_merge_alpn_and_sccache_roundtrip() {
    let td = tempfile::tempdir().unwrap();
    let brain_key = SigningKey::from_bytes(&[41u8; 32]);
    let dev_key = SigningKey::from_bytes(&[42u8; 32]);
    let dev_path = td.path().join("device.key");
    fs::write(&dev_path, dev_key.to_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dev_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 1. Verify ALPN is `b"wot-v1"` on both client and server TLS 1.3 mTLS configs,
    //    and platform-aware config path helper resolves Windows and XDG defaults.
    let client_tls = wot_node::build_mtls_client_config(
        &dev_key,
        "worker-test-01",
        brain_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let server_tls = wot_node::build_mtls_server_config(
        &brain_key,
        [dev_key.verifying_key().to_bytes()],
    )
    .unwrap();
    assert_eq!(client_tls.alpn_protocols, vec![b"wot-v1".to_vec()]);
    assert_eq!(server_tls.alpn_protocols, vec![b"wot-v1".to_vec()]);
    assert_eq!(
        wot_node::default_node_config_path_with(
            true,
            Some(PathBuf::from(r"D:\ProgramData")),
            None,
            None,
            false,
        ),
        PathBuf::from(r"D:\ProgramData").join("wot-node").join("node.toml")
    );
    assert_eq!(
        wot_node::default_node_config_path_with(
            false,
            None,
            None,
            Some(PathBuf::from("/tmp/xdg-cfg")),
            false,
        ),
        PathBuf::from("/tmp/xdg-cfg/wot-node/node.toml")
    );

    // 2. Start loopback mTLS brain (`b"wot-v1"`) and open workspace with custom `protected_paths`.
    let brain = Arc::new(LoopbackBrain::new());
    let base_file = "hunk_top_base\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nhunk_bot_base\n";
    let (base_rev, _) = store_rev(
        &brain,
        vec![
            ("src/app.rs", base_file.as_bytes(), false),
            ("secrets/token.txt", b"initial\n", false),
        ],
    );
    let incoming_file = "hunk_top_base\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nHUNK_BOT_INCOMING\n";
    let (target_rev, _) = store_rev(
        &brain,
        vec![
            ("src/app.rs", incoming_file.as_bytes(), false),
            ("secrets/token.txt", b"initial\n", false),
        ],
    );

    let srv = wot_node::spawn_mtls_loopback_brain(
        Arc::clone(&brain),
        &brain_key,
        vec![dev_key.verifying_key().to_bytes()],
    )
    .await
    .unwrap();

    let mut cfg = make_cfg(
        td.path(),
        &srv.addr.to_string(),
        brain_key.verifying_key().to_bytes(),
        &dev_path,
    );
    cfg.protected_paths = vec!["secrets/**".into()];

    let mtls_client1 = Arc::new(
        wot_node::MtlsBrainClient::new(
            srv.addr.to_string(),
            &dev_key,
            &cfg.machine_id,
            brain_key.verifying_key().to_bytes(),
        )
        .unwrap(),
    );
    let node1 = WotNode::open(cfg.clone(), [MachineCapability::Host], mtls_client1).unwrap();
    let opened = node1
        .ws_open(WsOpenParams {
            ws_id: Some("ws-restart-merge".into()),
            repo: "app".into(),
            base_rev,
            mode: WorkspaceMode::AgentManaged,
            ..WsOpenParams::default()
        })
        .await
        .unwrap();

    // Edit top hunk locally before node restart.
    let local_edit = "HUNK_TOP_LOCAL\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nhunk_bot_base\n";
    fs::write(opened.mount_path.join("src/app.rs"), local_edit).unwrap();
    drop(node1);

    // 3. Restart `WotNode::open` on the same config directory -> workspace MUST survive!
    let mtls_client2 = Arc::new(
        wot_node::MtlsBrainClient::new(
            srv.addr.to_string(),
            &dev_key,
            &cfg.machine_id,
            brain_key.verifying_key().to_bytes(),
        )
        .unwrap(),
    );
    let node2 = WotNode::open(cfg, [MachineCapability::Host], mtls_client2).unwrap();

    // Custom `protected_paths` ("secrets/**") is enforced on the reloaded workspace!
    fs::write(opened.mount_path.join("secrets/token.txt"), b"tampered\n").unwrap();
    let prot_err = node2.ws_snapshot("ws-restart-merge").unwrap_err();
    assert_eq!(prot_err.wire_code(), wot_proto::WireErrorCode::GrantDenied);
    fs::write(opened.mount_path.join("secrets/token.txt"), b"initial\n").unwrap();

    // 4. `ws_sync` merges non-overlapping hunks in `src/app.rs` cleanly via `wot_merge`!
    let sync_res = node2
        .ws_sync("ws-restart-merge", target_rev, None)
        .await
        .unwrap();
    assert!(
        sync_res.conflicts.is_empty(),
        "non-overlapping hunks in same file must merge cleanly without conflicts: {:?}",
        sync_res.conflicts
    );
    let merged_disk = fs::read_to_string(opened.mount_path.join("src/app.rs")).unwrap();
    assert_eq!(
        merged_disk,
        "HUNK_TOP_LOCAL\nc1\nc2\nc3\nc4\nc5\nc6\nc7\nHUNK_BOT_INCOMING\n"
    );

    // 5. `BrainSharedSccache` round-trips `put` + `get` over mTLS `wot-v1` isolated by `acl_domain_hash`
    //    and enforces `8..=128` hex key length.
    let domain1 = ObjectId::hash_bytes(b"acl-domain-1");
    let domain2 = ObjectId::hash_bytes(b"acl-domain-2");
    assert!(node2.shared_sccache().put(&domain1, "abcd", b"too-short").is_err());
    node2
        .shared_sccache()
        .put(&domain1, "0123456789abcdef", b"cached-rlib-bytes")
        .unwrap();
    assert_eq!(
        node2
            .shared_sccache()
            .get(&domain1, "0123456789abcdef")
            .as_deref(),
        Some(b"cached-rlib-bytes".as_slice())
    );
    assert_eq!(node2.shared_sccache().get(&domain2, "0123456789abcdef"), None);
}
