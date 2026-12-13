//! G7: `epoch_tomb` scrub across the cache, staging, materialized checkouts, overlay uppers and
//! (simulated) Tier-2 guest `ext4` layers; disconnected reads keep working until the handshake.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use wot_cache_mount::{
    CacheConfig, CacheMountError, EpochTomb, MaterializeOptions, MountEntry, MountEntryKind,
    ObjectCache, PURGED_STUB, RegisteredWorkspace, WorkspaceKind, materialize_tree,
};

const SECRET: &[u8] = b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n";

fn contains_secret(root: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    for e in walkdir::WalkDir::new(root).follow_links(false).into_iter().flatten() {
        if e.file_type().is_file()
            && fs::read(e.path()).is_ok_and(|b| b.windows(11).any(|w| w == b"PRIVATE KEY"))
        {
            hits.push(e.path().display().to_string());
        }
    }
    hits
}

#[test]
fn purge_epoch_scrubs_cache_staging_checkouts_overlay_upper_and_guest_ext4() {
    let td = tempfile::tempdir().unwrap();
    let cache = ObjectCache::open(CacheConfig::new(
        td.path().join("cache"),
        td.path().join("staging"),
        1 << 28,
    ))
    .unwrap();
    let secret = cache.ingest_content(SECRET).unwrap();
    let public = cache.ingest_content(b"just a readme\n").unwrap();

    // 1. A materialized checkout (CoW where available), registered for scrubbing.
    let entries = vec![
        MountEntry {
            path: "config/key.pem".into(),
            kind: MountEntryKind::File { blob: secret, exec: false },
        },
        MountEntry {
            path: "README.md".into(),
            kind: MountEntryKind::File { blob: public, exec: false },
        },
    ];
    let checkout = td.path().join("ws-checkout");
    let rep = materialize_tree(&cache, &entries, &checkout, &MaterializeOptions::default()).unwrap();
    cache
        .register_workspace(RegisteredWorkspace {
            ws_id: "ws-checkout".into(),
            kind: WorkspaceKind::Checkout,
            root: checkout.clone(),
            manifest: rep.manifest.clone(),
        })
        .unwrap();

    // 2. An overlay: frozen read-only base + writable upper where the agent copied the key
    //    under another name (not in any manifest).
    let base = td.path().join("ws-overlay/base");
    let upper = td.path().join("ws-overlay/upper");
    let rep = materialize_tree(&cache, &entries, &base, &MaterializeOptions::default()).unwrap();
    fs::create_dir_all(upper.join("notes")).unwrap();
    fs::write(upper.join("notes/stolen_copy.txt"), SECRET).unwrap();
    fs::write(upper.join("notes/todo.txt"), b"unrelated\n").unwrap();
    cache
        .register_workspace(RegisteredWorkspace {
            ws_id: "ws-overlay-base".into(),
            kind: WorkspaceKind::OverlayBase,
            root: base.clone(),
            manifest: rep.manifest.clone(),
        })
        .unwrap();
    cache
        .register_workspace(RegisteredWorkspace {
            ws_id: "ws-overlay-upper".into(),
            kind: WorkspaceKind::OverlayUpper,
            root: upper.clone(),
            manifest: BTreeMap::new(),
        })
        .unwrap();

    // 3. A simulated Tier-2 guest ext4 layer (host-visible mount of the guest's writable disk).
    let guest = td.path().join("guest-ext4-upper");
    fs::create_dir_all(guest.join("home/agent")).unwrap();
    fs::write(guest.join("home/agent/key.pem.bak"), SECRET).unwrap();
    fs::write(guest.join("home/agent/notes.md"), b"hello\n").unwrap();
    cache
        .register_workspace(RegisteredWorkspace {
            ws_id: "vm-guest-1".into(),
            kind: WorkspaceKind::GuestExt4,
            root: guest.clone(),
            manifest: BTreeMap::new(),
        })
        .unwrap();

    // 4. A symlinked directory inside a workspace pointing outside must never be written through.
    #[cfg(unix)]
    let outside = {
        let outside = td.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("key.pem"), SECRET).unwrap();
        std::os::unix::fs::symlink(&outside, checkout.join("evil")).unwrap();
        let mut m = rep.manifest.clone();
        m.insert("evil/key.pem".into(), secret);
        cache
            .register_workspace(RegisteredWorkspace {
                ws_id: "ws-evil".into(),
                kind: WorkspaceKind::Checkout,
                root: checkout.clone(),
                manifest: m,
            })
            .unwrap();
        outside
    };

    // 5. A staged (in-flight) copy.
    let staged = cache.staging().stage_bytes(&secret.to_hex(), SECRET).unwrap();
    let staged_path = staged.path().to_path_buf();
    std::mem::forget(staged);

    // ── Disconnected: everything is still readable before the handshake (§5.3). ──
    assert_eq!(cache.read_content(&secret).unwrap(), SECRET);
    assert_eq!(cache.read_materialized("ws-checkout", "config/key.pem").unwrap(), SECRET);
    assert!(!contains_secret(td.path()).is_empty());
    assert_eq!(cache.local_purge_epoch(), 0);

    // ── Reconnect: machine_hello returns the missed tomb; the machine must scrub first. ──
    assert!(matches!(
        cache.check_remote_allowed(3),
        Err(CacheMountError::PurgeSyncRequired { local: 0, brain: 3 })
    ));
    let tomb = EpochTomb {
        epoch: 3,
        blob_id: secret,
        scrubbed_chunks: vec![],
    };
    let report = cache.apply_epoch_tombs(3, &[tomb]).unwrap();
    assert_eq!(report.new_epoch, 3);
    assert!(cache.check_remote_allowed(3).is_ok());
    assert_eq!(report.staging_files_deleted, 1);
    assert!(!staged_path.exists());

    let stubbed: Vec<_> = report
        .workspace_files_stubbed
        .iter()
        .map(|(w, p)| format!("{w}:{p}"))
        .collect();
    for want in [
        "ws-checkout:config/key.pem",
        "ws-overlay-base:config/key.pem",
        "ws-overlay-upper:notes/stolen_copy.txt",
        "vm-guest-1:home/agent/key.pem.bak",
    ] {
        assert!(stubbed.iter().any(|s| s == want), "{want} missing from {stubbed:?}");
    }

    // [PURGED] stubs in place; untouched files stay untouched.
    assert_eq!(fs::read(checkout.join("config/key.pem")).unwrap(), PURGED_STUB);
    assert_eq!(fs::read(base.join("config/key.pem")).unwrap(), PURGED_STUB);
    assert_eq!(fs::read(upper.join("notes/stolen_copy.txt")).unwrap(), PURGED_STUB);
    assert_eq!(fs::read(guest.join("home/agent/key.pem.bak")).unwrap(), PURGED_STUB);
    assert_eq!(fs::read(checkout.join("README.md")).unwrap(), b"just a readme\n");
    assert_eq!(fs::read(upper.join("notes/todo.txt")).unwrap(), b"unrelated\n");
    assert_eq!(fs::read(guest.join("home/agent/notes.md")).unwrap(), b"hello\n");

    // Reads are blocked with Purged, outside the normal verified stream.
    assert!(matches!(cache.read_content(&secret), Err(CacheMountError::Purged(_))));
    assert!(matches!(cache.read_object(&secret), Err(CacheMountError::Purged(_))));
    assert!(matches!(
        cache.read_materialized("ws-checkout", "config/key.pem"),
        Err(CacheMountError::Purged(id)) if id == secret
    ));
    assert_eq!(
        CacheMountError::Purged(secret).wire_code(),
        wot_proto::WireErrorCode::Purged
    );

    // Physically gone everywhere (the symlink target outside the workspace was never touched).
    #[cfg(unix)]
    {
        assert_eq!(fs::read(outside.join("key.pem")).unwrap(), SECRET, "never write through a symlink");
        let hits = contains_secret(td.path());
        assert_eq!(hits.len(), 1, "only the out-of-workspace file remains: {hits:?}");
        assert!(hits[0].contains("outside"));
    }
    #[cfg(not(unix))]
    assert!(contains_secret(td.path()).is_empty());

    // The scrub is recorded: a re-ingest of the purged blob is refused and a restart remembers.
    assert!(cache.ingest_content(SECRET).is_err());
    drop(cache);
    let cache2 = ObjectCache::open(CacheConfig::new(
        td.path().join("cache"),
        td.path().join("staging"),
        1 << 28,
    ))
    .unwrap();
    assert_eq!(cache2.local_purge_epoch(), 3);
    assert!(cache2.is_purged(&secret));
    assert!(cache2.registered_workspaces().len() >= 4, "registry persisted");
}
