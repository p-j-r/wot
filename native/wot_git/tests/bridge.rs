//! Hermetic round-trip, sanitizer, incremental, trailer, lease and reconciliation tests over the
//! four `test/fixtures/git/*.bundle` files. No network, no hooks, no external programs.

mod common;

use common::*;
use wot_git::GitError;
use wot_git::export::{
    ExportAt, ExportOptions, ReconcileOutcome, RefLease, compute_git_oid, export,
    reconcile_direct_push,
};
use wot_git::import::{ImportOptions, ImportReport, import_path, read_main_seq, read_map_entry};
use wot_git::meta::{GitMapEntry, canonical_extra_for_commit, parse_commit, parse_tree};
use wot_git::sanitize::{QuarantineContext, ViolationKind, check_direct_push};
use wot_git::source::{GitSink, GitSource, ObjectSource};
use wot_git::{GitHashKind, GitOid, oid_hex, parse_oid};
use wot_model::{
    ByChain, ChangedOp, CoAuthor, EntryId, EntryKind, PrincipalKind, Provenance, RevisionObject,
    Timestamps, TreeEntry, TreeObject, ViaEntry, WotObject,
};
use wot_store::{KvPartition, StoreBackend};

const REPO: &str = "r";

fn import_bundle(store: &dyn StoreBackend, name: &str) -> ImportReport {
    import_path(store, &fixture(name), &ImportOptions::new(REPO))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Import + export into a fresh bare repo; assert every commit's SHA-1 survives.
fn assert_byte_identical_roundtrip(
    bundle: &str,
) -> (tempfile::TempDir, wot_store::LooseStore, ImportReport) {
    let (dir, store) = new_store();
    let rep = import_bundle(&store, bundle);
    let original = GitSource::open(&fixture(bundle)).unwrap();

    // Dry-run: every revision hashes back to the original commit SHA-1.
    for (git, rev) in &rep.commits {
        assert_eq!(
            compute_git_oid(&store, REPO, rev).unwrap(),
            *git,
            "{bundle}: commit {} did not round-trip",
            oid_hex(git)
        );
    }

    // Real export into a brand new bare repository.
    let target = dir.path().join("exported.git");
    let mut o = ExportOptions::new(REPO);
    o.lease = Some(RefLease::Create);
    let exp = export(&store, &o, &target).unwrap();
    assert_eq!(exp.tip_git_oid, rep.tip_git_oid);
    let exported = GitSource::open(&target).unwrap();
    assert_eq!(
        exported.refs,
        vec![("refs/heads/main".to_owned(), rep.tip_git_oid)]
    );
    for (git, _) in &rep.commits {
        assert_eq!(
            original.read(git).unwrap(),
            exported.read(git).unwrap(),
            "{bundle}: commit object bytes differ"
        );
    }
    // Same object graph (commits, trees, blobs) reachable on both sides.
    assert_eq!(
        assert_reachable(&original, &rep.tip_git_oid),
        assert_reachable(&exported, &rep.tip_git_oid)
    );
    (dir, store, rep)
}

#[test]
fn basic_history_roundtrips_byte_identical() {
    let (_d, store, rep) = assert_byte_identical_roundtrip("basic_history.bundle");
    assert_eq!(rep.imported, 8);
    assert!(rep.warnings.is_empty());
    assert!(rep.diverged.is_none());

    // main_seq is the first-parent line: 6 landings; the two feature commits have none.
    let seqs = read_main_seq(&store, REPO).unwrap();
    assert_eq!(
        seqs.iter().map(|s| s.0).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 6]
    );
    assert_eq!(seqs.last().unwrap().1, rep.tip_rev);

    let by_git = |i: usize| load_rev(&store, &rep.commits[i].1);
    // c1 root: by = root owner via machine wot-git, git_author kept, no meta hash needed.
    let root = by_git(0);
    assert!(root.parents.is_empty());
    assert_eq!(root.by.user_id, "root");
    assert_eq!(root.by.via.len(), 1);
    assert_eq!(root.by.via[0].kind, PrincipalKind::Machine);
    assert_eq!(root.by.via[0].id, "wot-git");
    assert_eq!(
        root.git_author.as_deref(),
        Some("Alice Author <alice@example.com>")
    );
    assert!(
        root.git_meta_hash.is_none(),
        "plain commits carry no git_meta_hash"
    );
    assert_eq!(root.timestamps.author_ns, 1_700_000_060 * 1_000_000_000);
    assert!(
        root.changed
            .iter()
            .any(|c| c.path == b"link" && c.new_kind == Some(EntryKind::Symlink))
    );
    assert!(
        root.changed
            .iter()
            .any(|c| c.path == b"bin/run.sh" && c.new_kind == Some(EntryKind::Exec))
    );

    // c3: `git mv src/a.txt src/b.txt` is a Rename.
    let rename = by_git(2);
    let r = rename
        .changed
        .iter()
        .find(|c| c.op == ChangedOp::Rename)
        .expect("rename");
    assert_eq!(r.path, b"src/b.txt");
    assert_eq!(r.old_path.as_deref(), Some(&b"src/a.txt"[..]));

    // merge commit: two parents in git order; last commit flips the exec bit (Mode op).
    let merge = by_git(6);
    assert_eq!(merge.parents.len(), 2);
    assert_eq!(merge.parents, vec![rep.commits[3].1, rep.commits[5].1]);
    let last = by_git(7);
    let m = last
        .changed
        .iter()
        .find(|c| c.path == b"bin/run.sh")
        .unwrap();
    assert_eq!(m.op, ChangedOp::Mode);
    assert_eq!(
        (m.old_kind, m.new_kind),
        (Some(EntryKind::Exec), Some(EntryKind::File))
    );
}

#[test]
fn git_fsck_accepts_exported_basic_history() {
    let Some(git) = git_bin() else { return };
    let (dir, _store, rep) = assert_byte_identical_roundtrip("basic_history.bundle");
    let target = dir.path().join("exported.git");
    let run = |args: &[&str]| {
        std::process::Command::new(&git)
            .env("GIT_CONFIG_GLOBAL", git_null_device())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-c")
            .arg(format!("core.hooksPath={}", git_null_device()))
            .arg("--git-dir")
            .arg(&target)
            .args(args)
            .output()
            .unwrap()
    };
    let fsck = run(&["fsck", "--no-dangling"]);
    assert!(
        fsck.status.success(),
        "git fsck: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );
    let head = run(&["rev-parse", "refs/heads/main"]);
    assert_eq!(
        String::from_utf8_lossy(&head.stdout).trim(),
        oid_hex(&rep.tip_git_oid)
    );
    let count = run(&["rev-list", "--count", "refs/heads/main"]);
    assert_eq!(String::from_utf8_lossy(&count.stdout).trim(), "8");
}

#[test]
fn signed_modes_empty_roundtrips_byte_identical() {
    let (dir, store, rep) = assert_byte_identical_roundtrip("signed_modes_empty.bundle");
    assert_eq!(rep.imported, 4);
    assert_eq!(
        rep.lfs_pointers, 1,
        "LFS pointer kept verbatim, counted once"
    );
    assert!(rep.commits_with_unusual_modes >= 1);

    // c1: signed commit with extra headers, differing committer, 100664 + 100775, gitlink, empty dir.
    let c1 = load_rev(&store, &rep.commits[0].1);
    assert!(c1.git_meta_hash.is_some());
    let entry = read_map_entry(&store, REPO, &rep.commits[0].0)
        .unwrap()
        .unwrap();
    let modes: Vec<(String, u32)> = entry
        .unusual_modes
        .iter()
        .map(|u| (String::from_utf8_lossy(&u.path).into_owned(), u.mode))
        .collect();
    assert_eq!(
        modes,
        vec![
            ("mode664.txt".into(), 0o100_664),
            ("mode775.txt".into(), 0o100_775)
        ]
    );
    assert_eq!(entry.empty_dirs, vec![b"emptydir".to_vec()]);
    let raw = String::from_utf8_lossy(&entry.raw_headers);
    assert!(raw.contains("gpgsig -----BEGIN PGP SIGNATURE-----"));
    assert!(raw.contains("x-wot-test extra header value"));
    assert!(raw.contains("committer Carol Committer <carol@example.com> 1700000100 -0500"));

    // The hash really is the canonical_git_extra hash (§22.2 item 9) of what the commit holds.
    let original = GitSource::open(&fixture("signed_modes_empty.bundle")).unwrap();
    let (_, bytes) = original.read(&rep.commits[0].0).unwrap();
    let pc = parse_commit(&bytes).unwrap();
    let extra = canonical_extra_for_commit(&pc, &entry.unusual_modes, &entry.empty_dirs);
    assert_eq!(extra.git_meta_hash().unwrap(), c1.git_meta_hash);
    assert!(
        extra
            .raw_gpg_headers
            .as_deref()
            .is_some_and(|g| g.starts_with(b"gpgsig "))
    );
    assert!(
        extra
            .extra_headers
            .iter()
            .any(|h| h.key == b"x-wot-test" && h.value == b"extra header value\ncontinued line")
    );
    assert!(
        extra
            .extra_headers
            .iter()
            .any(|h| h.key == b"wot-committer")
    );

    // Wot tree: gitlink (20-byte git oid), symlink, empty dir = tree entry -> canonical empty tree.
    let tree = load_tree(&store, &c1.tree);
    let get = |n: &[u8]| {
        tree.entries
            .iter()
            .find(|e| e.name == n)
            .unwrap_or_else(|| panic!("{n:?}"))
    };
    assert_eq!(get(b"submod").kind, EntryKind::Gitlink);
    assert!(matches!(get(b"submod").id, EntryId::GitOid(o) if o == [0x11; 20]));
    assert_eq!(get(b"submod").size, 20);
    assert_eq!(get(b"link").kind, EntryKind::Symlink);
    assert_eq!(get(b"mode664.txt").kind, EntryKind::File);
    assert_eq!(get(b"mode775.txt").kind, EntryKind::Exec);
    let empty = get(b"emptydir");
    assert_eq!(empty.kind, EntryKind::Tree);
    let EntryId::Wot(eid) = empty.id else {
        panic!()
    };
    assert!(load_tree(&store, &eid).entries.is_empty());
    // LFS pointer is just a small file holding the pointer text.
    let EntryId::Wot(lfs) = get(b"model.bin").id else {
        panic!()
    };
    let WotObject::Blob(wot_model::BlobObject::Inline(b)) = store.get_model_object(&lfs).unwrap()
    else {
        panic!()
    };
    assert!(wot_git::meta::is_lfs_pointer(&b));

    // c2: ISO-8859-1 header + latin-1 message; c3: non-UTF-8 message without header.
    for i in [1usize, 2] {
        let e = read_map_entry(&store, REPO, &rep.commits[i].0)
            .unwrap()
            .unwrap();
        assert!(
            e.raw_message.is_some(),
            "commit {i} keeps its raw non-UTF-8 message"
        );
        assert!(load_rev(&store, &rep.commits[i].1).git_meta_hash.is_some());
    }
    // c4: mergetag extra header.
    let e4 = read_map_entry(&store, REPO, &rep.commits[3].0)
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&e4.raw_headers).contains("mergetag object"));

    // Exported tree keeps the odd modes and the empty directory.
    let exported = GitSource::open(&dir.path().join("exported.git")).unwrap();
    let entries = tree_entries(&exported, &rep.commits[0].0);
    let mode_of = |n: &[u8]| entries.iter().find(|e| e.name == n).unwrap().mode;
    assert_eq!(mode_of(b"mode664.txt"), 0o100_664);
    assert_eq!(mode_of(b"mode775.txt"), 0o100_775);
    assert_eq!(mode_of(b"submod"), 0o160_000);
    assert_eq!(mode_of(b"emptydir"), 0o040_000);
    assert_eq!(
        entries.iter().find(|e| e.name == b"emptydir").unwrap().oid,
        wot_git::source::EMPTY_TREE
    );

    // Non-UTF-8 file name flagged (non-blocking).
    assert!(
        rep.warnings
            .case_collisions
            .iter()
            .any(|c| matches!(c, wot_model::CaseCollision::NonUtf8Path { .. }))
    );
}

#[test]
fn case_collision_imports_cleanly_with_flags() {
    let (_d, store, rep) = assert_byte_identical_roundtrip("case_collision.bundle");
    assert_eq!(rep.imported, 1);
    let folds: Vec<Vec<String>> = rep
        .warnings
        .case_collisions
        .iter()
        .filter_map(|c| match c {
            wot_model::CaseCollision::FoldCollision { paths, .. } => Some(paths.clone()),
            wot_model::CaseCollision::NonUtf8Path { .. } => None,
        })
        .collect();
    assert!(
        folds.iter().any(|p| p == &["Foo.txt", "foo.txt"]),
        "{folds:?}"
    );
    assert!(folds.iter().any(|p| p == &["Dir", "dir"]), "{folds:?}");
    // NFC: precomposed "Café.txt" vs decomposed "café.txt" fold together.
    assert!(
        folds
            .iter()
            .any(|p| p.len() == 2 && p[0].starts_with("Caf")),
        "{folds:?}"
    );
    let unsafe_paths: Vec<&str> = rep
        .warnings
        .windows_unsafe
        .iter()
        .map(|w| w.path.as_str())
        .collect();
    for p in ["nul.txt", "what?.txt", "trailing."] {
        assert!(
            unsafe_paths.contains(&p),
            "{p} not flagged: {unsafe_paths:?}"
        );
    }
    // Both colliding files are really in the Wot tree.
    let tree = load_tree(&store, &load_rev(&store, &rep.tip_rev).tree);
    assert!(tree.entries.iter().any(|e| e.name == b"Foo.txt"));
    assert!(tree.entries.iter().any(|e| e.name == b"foo.txt"));
}

#[test]
fn hostile_paths_are_rejected_without_side_effects() {
    let expect: &[(&str, ViolationKind)] = &[
        ("hostile-dotgit", ViolationKind::ForbiddenComponent),
        ("hostile-dotgit-upper", ViolationKind::ForbiddenComponent),
        ("hostile-dos-git", ViolationKind::ForbiddenComponent),
        ("hostile-wot-ws", ViolationKind::ForbiddenComponent),
        ("hostile-ntfs-stream", ViolationKind::ForbiddenComponent),
        ("hostile-escape-link", ViolationKind::EscapingSymlink),
        ("hostile-abs-link", ViolationKind::EscapingSymlink),
        ("hostile-nested-link", ViolationKind::EscapingSymlink),
        ("hostile-dotdot", ViolationKind::InvalidPath),
        ("hostile-dot", ViolationKind::InvalidPath),
        ("hostile-empty-name", ViolationKind::InvalidPath),
        ("hostile-slash-name", ViolationKind::InvalidPath),
    ];
    for (branch, kind) in expect {
        let (_d, store) = new_store();
        let mut o = ImportOptions::new(REPO);
        o.branch = Some((*branch).to_owned());
        match import_path(&store, &fixture("hostile_paths.bundle"), &o) {
            Err(GitError::Rejected(v)) => {
                assert_eq!(v[0].kind, *kind, "{branch}: {}", v[0]);
                assert!(v[0].commit.is_some());
            }
            other => panic!(
                "{branch}: expected rejection, got {:?}",
                other.map(|r| r.imported)
            ),
        }
        assert_store_empty(&store);
    }
    // The clean `main` of the same bundle imports fine.
    let (_d, store) = new_store();
    let rep = import_path(
        &store,
        &fixture("hostile_paths.bundle"),
        &ImportOptions::new(REPO),
    )
    .unwrap();
    assert_eq!(rep.imported, 1);
}

#[test]
fn import_never_executes_hooks_filters_or_fsmonitor() {
    let Some(git) = git_bin() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let clone = std::process::Command::new(git)
        .env("GIT_CONFIG_GLOBAL", git_null_device())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", &format!("core.hooksPath={}", git_null_device()), "clone", "-q"])
        .arg(fixture("basic_history.bundle"))
        .arg(&work)
        .status()
        .unwrap();
    assert!(clone.success());

    // Booby-trap the repository every way git can be made to run code.
    let marker = tmp.path().join("PWNED");
    let script = tmp.path().join("evil.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho \"$0 $@\" >> {}\ncat\n", marker.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let hooks = work.join(".git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    for h in [
        "pre-commit",
        "post-checkout",
        "post-merge",
        "post-commit",
        "reference-transaction",
        "pre-push",
        "post-rewrite",
        "fsmonitor-watchman",
        "pre-auto-gc",
        "post-index-change",
    ] {
        std::fs::copy(&script, hooks.join(h)).unwrap();
    }
    let cfg = work.join(".git/config");
    let mut c = std::fs::read_to_string(&cfg).unwrap();
    c.push_str(&format!(
        "[core]\n\tfsmonitor = {s}\n\thooksPath = {h}\n\tpager = {s}\n\tsshCommand = {s}\n\teditor = {s}\n\
         [filter \"evil\"]\n\tsmudge = {s}\n\tclean = {s}\n\tprocess = {s}\n\trequired = true\n\
         [diff \"evil\"]\n\ttextconv = {s}\n\
         [include]\n\tpath = {s}\n\
         [protocol \"ext\"]\n\tallow = always\n\
         [gc]\n\tauto = 1\n",
        s = script.to_string_lossy().replace('\\', "/"),
        h = hooks.to_string_lossy().replace('\\', "/")
    ));
    std::fs::write(&cfg, c).unwrap();
    std::fs::create_dir_all(work.join(".git/info")).unwrap();
    std::fs::write(
        work.join(".git/info/attributes"),
        "* filter=evil diff=evil\n",
    )
    .unwrap();
    std::fs::write(work.join(".gitattributes"), "* filter=evil diff=evil\n").unwrap();

    let (_d, store) = new_store();
    let rep = import_path(&store, &work, &ImportOptions::new(REPO)).unwrap();
    assert_eq!(rep.imported, 8);
    let target = tmp.path().join("out.git");
    export(&store, &ExportOptions::new(REPO), &target).unwrap();
    assert!(
        !marker.exists(),
        "a hook/filter/fsmonitor ran: {}",
        std::fs::read_to_string(&marker).unwrap_or_default()
    );
    // inspect + quarantine entry points too
    wot_git::worker::inspect_source(&work, None).unwrap();
    assert!(!marker.exists());
}

#[test]
fn incremental_import_resumes_and_is_idempotent() {
    // Reference: full import.
    let (_d0, full) = new_store();
    let full_rep = import_bundle(&full, "basic_history.bundle");
    let c3 = oid_hex(&full_rep.commits[2].0);

    // Import up to the third landing, then the rest.
    let (_d, store) = new_store();
    let mut o = ImportOptions::new(REPO);
    o.until = Some(c3);
    let first = import_path(&store, &fixture("basic_history.bundle"), &o).unwrap();
    assert_eq!(first.imported, 3);
    assert_eq!(
        first.main_entries.iter().map(|e| e.0).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    let second = import_path(
        &store,
        &fixture("basic_history.bundle"),
        &ImportOptions::new(REPO),
    )
    .unwrap();
    assert_eq!(second.imported, 5);
    assert_eq!(second.already_known, 1);
    assert_eq!(
        second.main_entries.iter().map(|e| e.0).collect::<Vec<_>>(),
        vec![4, 5, 6]
    );
    assert!(second.diverged.is_none());

    // Deterministic: identical revision IDs and main_seq rows as a one-shot import.
    assert_eq!(second.tip_rev, full_rep.tip_rev);
    assert_eq!(
        read_main_seq(&store, REPO).unwrap(),
        read_main_seq(&full, REPO).unwrap()
    );

    // Nothing new => no-op.
    let third = import_path(
        &store,
        &fixture("basic_history.bundle"),
        &ImportOptions::new(REPO),
    )
    .unwrap();
    assert_eq!((third.imported, third.main_entries.len()), (0, 0));
    assert_eq!(third.tip_rev, full_rep.tip_rev);

    // A forced full re-import rewrites the same objects but does not duplicate main_seq rows.
    let mut o = ImportOptions::new(REPO);
    o.incremental = false;
    let again = import_path(&store, &fixture("basic_history.bundle"), &o).unwrap();
    assert_eq!(again.imported, 8);
    assert!(again.main_entries.is_empty());
    assert_eq!(read_main_seq(&store, REPO).unwrap().len(), 6);
}

#[test]
fn native_revisions_export_with_trailers_and_are_deterministic() {
    let (dir, store, rep) = assert_byte_identical_roundtrip("basic_history.bundle");
    // users table: Bob resolves to a real identity; the agent session gets a synthetic one.
    let mut users = wot_model::IntKeyMap::new();
    users.insert(0, wot_model::CborValue::text("Bob Builder"));
    users.insert(1, wot_model::CborValue::text("bob@example.com"));
    store
        .kv_put(KvPartition::Users, b"bob", &users.encode().unwrap())
        .unwrap();

    let tip = load_rev(&store, &rep.tip_rev);
    let native = RevisionObject {
        tree: tip.tree,
        parents: vec![rep.tip_rev],
        changed: vec![],
        change_id: wot_git::meta::derive_change_id_from(b"native-1"),
        description: "Add feature X\n\nLonger explanation.\n".into(),
        by: ByChain {
            user_id: "alice".into(),
            via: vec![ViaEntry {
                kind: PrincipalKind::AgentSession,
                id: "s-42".into(),
            }],
            name: "Alice Native".into(),
            email: "alice@wot.local".into(),
        },
        provenance: Provenance {
            goal_id: None,
            session_id: None,
            turn: Some(3),
        },
        timestamps: Timestamps {
            author_ns: 1_800_000_000_000_000_000,
            author_tz_min: 120,
            commit_ns: 1_800_000_060_000_000_000,
            commit_tz_min: -330,
        },
        git_meta_hash: None,
        co_authors: vec![
            CoAuthor {
                kind: PrincipalKind::User,
                id: "bob".into(),
                role: None,
            },
            CoAuthor {
                kind: PrincipalKind::AgentSession,
                id: "s-99".into(),
                role: Some("pair".into()),
            },
        ],
        predecessors: vec![],
        git_author: None,
    };
    let id = store
        .put_model_object(&WotObject::Revision(native))
        .unwrap();
    let mut batch = wot_store::WriteBatch::new();
    batch.put(
        KvPartition::MainSeq,
        wot_git::meta::main_seq_key(REPO, 7).unwrap(),
        wot_git::meta::main_seq_value(&id, &tip.tree, 0),
    );
    store.kv_write_batch(batch).unwrap();

    let target = dir.path().join("exported.git");
    let report = export(&store, &ExportOptions::new(REPO), &target).unwrap(); // fast-forward of main
    assert_eq!(report.synthesized, 1);
    assert_eq!(
        report.reused_imported, 0,
        "imported history already in the target is not rebuilt"
    );
    assert_eq!(
        report.skipped_existing, 1,
        "walk stops at the first imported commit the target already holds"
    );
    let exported = GitSource::open(&target).unwrap();
    let (_, bytes) = exported.read(&report.tip_git_oid).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let expected_msg = "Add feature X\n\nLonger explanation.\n\n\
        Co-authored-by: Bob Builder <bob@example.com>\n\
        Co-authored-by: agent session s-99 <s-99@sessions.wot.invalid>\n\
        Wot-Session: s-42\n";
    assert!(text.contains(&format!("\n\n{expected_msg}")), "{text}");
    assert!(
        text.contains("author Alice Native <alice@wot.local> 1800000000 +0200\n"),
        "{text}"
    );
    assert!(
        text.contains("committer Alice Native <alice@wot.local> 1800000060 -0530\n"),
        "{text}"
    );
    assert!(text.contains(&format!("parent {}\n", oid_hex(&rep.tip_git_oid))));
    // Deterministic: same revision => same SHA-1, every time.
    assert_eq!(
        compute_git_oid(&store, REPO, &id).unwrap(),
        report.tip_git_oid
    );
}

#[test]
fn lease_semantics_never_overwrite_the_host() {
    let (dir, store, rep) = assert_byte_identical_roundtrip("basic_history.bundle");
    let target = dir.path().join("exported.git"); // main already at tip
    let tip = rep.tip_git_oid;

    // Create refuses an existing ref; Expect(wrong) refuses; FastForward at tip is a no-op success.
    let mut o = ExportOptions::new(REPO);
    o.lease = Some(RefLease::Create);
    assert!(matches!(
        export(&store, &o, &target),
        Err(GitError::LeaseRejected(_))
    ));
    o.lease = Some(RefLease::Expect(GitOid::from([9; 20])));
    assert!(matches!(
        export(&store, &o, &target),
        Err(GitError::LeaseRejected(_))
    ));
    o.lease = Some(RefLease::Expect(tip));
    export(&store, &o, &target).unwrap();

    // Host moved to a commit Wot does not contain => FastForward refuses, ref is untouched.
    let sink = GitSink::open_or_init(&target).unwrap();
    let (_, tree_bytes) = sink
        .reader()
        .read(
            &parse_commit(&sink.reader().read(&tip).unwrap().1)
                .unwrap()
                .tree,
        )
        .unwrap();
    let tree_oid = parse_commit(&sink.reader().read(&tip).unwrap().1)
        .unwrap()
        .tree;
    assert!(!tree_bytes.is_empty());
    let alien = sink
        .write(
            wot_git::meta::ObjKind::Commit,
            format!(
                "tree {}\nauthor X <x@x> 1 +0000\ncommitter X <x@x> 1 +0000\n\nalien\n",
                oid_hex(&tree_oid)
            )
            .as_bytes(),
        )
        .unwrap();
    sink.update_ref("refs/heads/main", Some(tip), &alien)
        .unwrap();
    let mut o = ExportOptions::new(REPO);
    o.lease = Some(RefLease::FastForward);
    assert!(
        matches!(export(&store, &o, &target), Err(GitError::LeaseRejected(m)) if m.contains("reconcile"))
    );
    assert_eq!(sink.ref_value("refs/heads/main").unwrap(), Some(alien));
    // An explicit force-with-lease naming exactly the alien commit does succeed.
    o.lease = Some(RefLease::Expect(alien));
    export(&store, &o, &target).unwrap();
    assert_eq!(sink.ref_value("refs/heads/main").unwrap(), Some(tip));
    // Raw compare-and-swap in the sink also refuses a stale expectation.
    assert!(
        sink.update_ref("refs/heads/main", Some(alien), &tip)
            .is_err()
    );
}

#[test]
fn quarantine_detects_hostile_direct_push_and_prints_safe_command() {
    let (_d, store) = new_store();
    let rep = import_bundle(&store, "basic_history.bundle");
    let known_good = oid_hex(&rep.tip_git_oid);
    let hostile = GitSource::open(&fixture("hostile_paths.bundle")).unwrap();
    let host_tip = hostile.pick_tip(Some("hostile-dotgit")).unwrap().1;
    let ctx = QuarantineContext {
        remote: "origin",
        branch_ref: "refs/heads/main",
        known_good_git_oid: Some(&known_good),
    };
    let is_known = |o: &GitOid| read_map_entry(&store, REPO, o).unwrap().is_some();
    let report = check_direct_push(&hostile, &host_tip, &is_known, &ctx).unwrap();
    assert!(report.quarantined);
    assert_eq!(report.commits.len(), 1);
    assert_eq!(report.commits[0].commit, host_tip);
    assert_eq!(
        report.commits[0].violations[0].kind,
        ViolationKind::ForbiddenComponent
    );
    assert_eq!(
        report.remediation.as_deref(),
        Some(format!("git push --force-with-lease=refs/heads/main:{} origin {known_good}:refs/heads/main", oid_hex(&host_tip)).as_str())
    );
    assert_eq!(report.to_json()["pause_exports"], true);
    // A benign push is not quarantined.
    let clean = hostile.pick_tip(Some("main")).unwrap().1;
    assert!(
        !check_direct_push(&hostile, &clean, &is_known, &ctx)
            .unwrap()
            .quarantined
    );
}

#[test]
fn allow_direct_push_forward_reconciliation() {
    let (dir, store, rep) = assert_byte_identical_roundtrip("basic_history.bundle");
    let target = dir.path().join("exported.git");
    let sink = GitSink::open_or_init(&target).unwrap();
    let (c3_git, c3_rev) = rep.commits[2]; // main@3

    // Someone pushes H directly on top of main@3 (adds host.txt) while Wot already has main@6.
    let (_, c3_bytes) = sink.reader().read(&c3_git).unwrap();
    let c3 = parse_commit(&c3_bytes).unwrap();
    let mut entries = parse_tree(&sink.reader().read(&c3.tree).unwrap().1).unwrap();
    let blob = sink
        .write(wot_git::meta::ObjKind::Blob, b"from the host\n")
        .unwrap();
    entries.push(wot_git::meta::RawTreeEntry {
        mode: 0o100_644,
        name: b"host.txt".to_vec(),
        oid: blob,
    });
    entries.sort_by(wot_git::meta::tree_entry_cmp);
    let h_tree = sink
        .write(
            wot_git::meta::ObjKind::Tree,
            &wot_git::meta::encode_tree(&entries),
        )
        .unwrap();
    let h_git = sink
        .write(
            wot_git::meta::ObjKind::Commit,
            format!("tree {}\nparent {}\nauthor Host <h@x> 1700009999 +0000\ncommitter Host <h@x> 1700009999 +0000\n\ndirect push\n", oid_hex(&h_tree), oid_hex(&c3_git)).as_bytes(),
        )
        .unwrap();
    sink.update_ref("refs/heads/hostpush", None, &h_git)
        .unwrap();

    // 1. wot_land imports H: it does not extend main@6 => reported as diverged, not appended.
    let mut o = ImportOptions::new(REPO);
    o.branch = Some("hostpush".into());
    let imp = import_path(&store, &target, &o).unwrap();
    assert_eq!(imp.imported, 1);
    assert!(imp.main_entries.is_empty());
    let div = imp.diverged.clone().expect("diverged");
    assert_eq!((div.base_main_seq, div.main_tip_seq), (Some(3), 6));
    assert_eq!(div.main_tip_rev, rep.tip_rev);
    let h_rev = imp.tip_rev;
    assert_eq!(load_rev(&store, &h_rev).parents, vec![c3_rev]);

    // 2. merged tree = main@6 tree + host.txt (the 3-way merger's job in production).
    let main_tree = load_tree(&store, &load_rev(&store, &rep.tip_rev).tree);
    let host_blob = store
        .put_model_object(&WotObject::Blob(wot_model::BlobObject::Inline(
            b"from the host\n".to_vec(),
        )))
        .unwrap();
    let mut es = main_tree.entries.clone();
    es.push(TreeEntry {
        name: b"host.txt".to_vec(),
        kind: EntryKind::File,
        id: EntryId::Wot(host_blob),
        size: 14,
    });
    let merged = store
        .put_model_object(&WotObject::Tree(TreeObject::new(es, None).unwrap()))
        .unwrap();
    let overtaken = vec![wot_git::meta::derive_change_id_from(b"overtaken-G'")];
    let outcome = reconcile_direct_push(
        &store,
        REPO,
        &h_rev,
        &merged,
        &overtaken,
        1_800_000_000_000_000_000,
    )
    .unwrap();
    let ReconcileOutcome::Merged(plan) = outcome else {
        panic!("expected merge, got {outcome:?}")
    };
    assert_eq!(plan.main_seq, 7, "the merge becomes main@(G+1)");
    assert_eq!(plan.reopened_changes, overtaken);
    let m = load_rev(&store, &plan.merge_rev);
    assert_eq!(
        m.parents,
        vec![h_rev, rep.tip_rev],
        "parent 1 = host push H"
    );
    // `changed` is relative to parent 1 (H): H already has host.txt, but lacks the feature work.
    assert!(
        !m.changed.iter().any(|c| c.path == b"host.txt"),
        "{:?}",
        m.changed
    );
    assert!(
        m.changed
            .iter()
            .any(|c| c.path == b"feature.txt" && c.op == ChangedOp::Add)
    );
    assert_eq!(
        read_main_seq(&store, REPO).unwrap().last().unwrap().1,
        plan.merge_rev
    );

    // 3. exporting the merge: a git commit whose first parent is exactly H, lease = H's ref value.
    let mut eo = ExportOptions::new(REPO);
    eo.ref_name = "refs/heads/hostpush".into();
    eo.lease = Some(RefLease::Expect(h_git));
    let exp = export(&store, &eo, &target).unwrap();
    let (_, mb) = sink.reader().read(&exp.tip_git_oid).unwrap();
    let mc = parse_commit(&mb).unwrap();
    assert_eq!(mc.parents, vec![h_git, rep.tip_git_oid]);
    assert_eq!(
        sink.ref_value("refs/heads/hostpush").unwrap(),
        Some(exp.tip_git_oid)
    );

    // Re-running with H already contained / fast-forwardable is a no-op classification.
    assert_eq!(
        reconcile_direct_push(&store, REPO, &c3_rev, &merged, &[], 0).unwrap(),
        ReconcileOutcome::AlreadyContained
    );
    assert_eq!(
        reconcile_direct_push(&store, REPO, &plan.merge_rev, &merged, &[], 0).unwrap(),
        ReconcileOutcome::FastForward
    );
}

#[test]
fn git_map_rows_follow_the_section_20_1_layout() {
    let (_d, store, rep) = assert_byte_identical_roundtrip("signed_modes_empty.bundle");
    let (git, rev) = rep.commits[0];
    // forward: 0x01 | repo_len_u16 | repo | git_oid
    let mut fk = vec![0x01, 0, 1, b'r'];
    fk.extend_from_slice(git.as_bytes());
    let fv = store
        .kv_get(KvPartition::GitMap, &fk)
        .unwrap()
        .expect("forward row");
    let entry = GitMapEntry::from_cbor_bytes(&fv).unwrap();
    assert_eq!(entry.wot_id, rev);
    assert_eq!(entry.git_kind, 1);
    assert!(entry.raw_commit_blake3.is_some());
    // reverse: 0x02 | repo_len_u16 | repo | wot_id | git_oid  ->  1B presence tag
    let mut rk = vec![0x02, 0, 1, b'r'];
    rk.extend_from_slice(rev.as_bytes());
    rk.extend_from_slice(git.as_bytes());
    assert_eq!(
        store.kv_get(KvPartition::GitMap, &rk).unwrap(),
        Some(vec![1])
    );
    // 1:1 per git commit
    let rows = store.kv_prefix_scan(KvPartition::GitMap, &[0x01]).unwrap();
    assert_eq!(rows.len(), 4);
    let _ = (parse_oid, ExportAt::Tip);
}

fn run_git(dir: &std::path::Path, args: &[&str]) -> String {
    let git = git_bin().expect("git binary must exist");
    let out = std::process::Command::new(git)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", git_null_device())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Alice Test")
        .env("GIT_AUTHOR_EMAIL", "alice@test.example")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_NAME", "Alice Test")
        .env("GIT_COMMITTER_EMAIL", "alice@test.example")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .args([
            "-c",
            &format!("core.hooksPath={}", git_null_device()),
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn overwrite_loose_object(git_dir: &std::path::Path, target_hex: &str, replacement_hex: &str) {
    let dst = git_dir
        .join("objects")
        .join(&target_hex[..2])
        .join(&target_hex[2..]);
    let src = git_dir
        .join("objects")
        .join(&replacement_hex[..2])
        .join(&replacement_hex[2..]);
    assert!(dst.is_file(), "expected loose object at {}", dst.display());
    assert!(src.is_file(), "expected loose object at {}", src.display());
    let bytes = std::fs::read(&src).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    if let Ok(meta) = std::fs::metadata(&dst) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            std::fs::set_permissions(&dst, perms).unwrap();
        }
    }
    std::fs::write(&dst, bytes).unwrap();
}

#[test]
fn tampered_local_blob_rejected_on_import() {
    if git_bin().is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "-q"]);
    std::fs::write(work.join("a.txt"), b"clean content\n").unwrap();
    run_git(&work, &["add", "a.txt"]);
    run_git(&work, &["commit", "-q", "-m", "initial"]);

    let blob_clean = run_git(&work, &["rev-parse", "HEAD:a.txt"]);
    std::fs::write(tmp.path().join("evil.txt"), b"tampered payload\n").unwrap();
    let blob_evil = run_git(
        &work,
        &[
            "hash-object",
            "-w",
            tmp.path().join("evil.txt").to_str().unwrap(),
        ],
    );
    overwrite_loose_object(&work.join(".git"), &blob_clean, &blob_evil);

    let (_d, store) = new_store();
    let err = import_path(&store, &work, &ImportOptions::new(REPO)).unwrap_err();
    assert!(
        matches!(&err, GitError::Collision { oid, .. } if oid == &blob_clean),
        "expected Collision for {blob_clean}, got {err:?}"
    );
    assert_store_empty(&store);
}

#[test]
fn tampered_local_tree_rejected_on_import() {
    if git_bin().is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "-q"]);
    std::fs::write(work.join("a.txt"), b"v1\n").unwrap();
    run_git(&work, &["add", "a.txt"]);
    run_git(&work, &["commit", "-q", "-m", "c1"]);
    let tree1 = run_git(&work, &["rev-parse", "HEAD^{tree}"]);

    std::fs::write(work.join("b.txt"), b"v2\n").unwrap();
    run_git(&work, &["add", "b.txt"]);
    run_git(&work, &["commit", "-q", "-m", "c2"]);
    let tree2 = run_git(&work, &["rev-parse", "HEAD^{tree}"]);

    // Point HEAD back to c1 and overwrite loose tree1 with tree2's compressed object bytes.
    run_git(&work, &["reset", "--hard", "-q", "HEAD~1"]);
    overwrite_loose_object(&work.join(".git"), &tree1, &tree2);

    let (_d, store) = new_store();
    let err = import_path(&store, &work, &ImportOptions::new(REPO)).unwrap_err();
    assert!(
        matches!(&err, GitError::Collision { oid, .. } if oid == &tree1),
        "expected Collision for {tree1}, got {err:?}"
    );
    assert_store_empty(&store);
}

#[test]
fn incremental_import_rejects_git_map_collision() {
    let (_d0, full) = new_store();
    let full_rep = import_bundle(&full, "basic_history.bundle");
    let c1_oid = full_rep.commits[0].0;
    let c1_hex = oid_hex(&c1_oid);

    // 1. Collision when incremental import sees `c1` as the branch tip.
    let (_d1, store_tip) = new_store();
    let mut o1 = ImportOptions::new(REPO);
    o1.until = Some(c1_hex.clone());
    import_path(&store_tip, &fixture("basic_history.bundle"), &o1).unwrap();

    let key = wot_git::meta::git_map_forward_key(REPO, &c1_oid).unwrap();
    let mut entry = GitMapEntry::from_cbor_bytes(
        &store_tip.kv_get(KvPartition::GitMap, &key).unwrap().unwrap(),
    )
    .unwrap();
    let orig_blake3 = entry.raw_commit_blake3.expect("new imports record raw_commit_blake3");
    entry.raw_commit_blake3 = Some(wot_proto::ObjectId::hash_bytes(b"colliding commit body"));
    store_tip
        .kv_put(KvPartition::GitMap, &key, &entry.to_cbor_bytes().unwrap())
        .unwrap();

    let err_tip = import_path(&store_tip, &fixture("basic_history.bundle"), &o1).unwrap_err();
    assert!(
        matches!(&err_tip, GitError::Collision { oid, .. } if oid == &c1_hex),
        "expected tip Collision for {c1_hex}, got {err_tip:?}"
    );

    // 2. Collision when `c1` is encountered as an ancestor during incremental discovery of `main`.
    let err_parent = import_path(
        &store_tip,
        &fixture("basic_history.bundle"),
        &ImportOptions::new(REPO),
    )
    .unwrap_err();
    assert!(
        matches!(&err_parent, GitError::Collision { oid, .. } if oid == &c1_hex),
        "expected ancestor Collision for {c1_hex}, got {err_parent:?}"
    );

    // 3. Legacy `git_map` entry (raw_commit_blake3 = None) still detects header/message tampering.
    entry.raw_commit_blake3 = None;
    entry.raw_headers = b"author Spoofed <spoof@example.com> 1 +0000\ncommitter Spoofed <spoof@example.com> 1 +0000\n".to_vec();
    store_tip
        .kv_put(KvPartition::GitMap, &key, &entry.to_cbor_bytes().unwrap())
        .unwrap();
    let err_legacy = import_path(
        &store_tip,
        &fixture("basic_history.bundle"),
        &ImportOptions::new(REPO),
    )
    .unwrap_err();
    assert!(
        matches!(&err_legacy, GitError::Collision { oid, .. } if oid == &c1_hex),
        "expected legacy Collision for {c1_hex}, got {err_legacy:?}"
    );
    assert_ne!(
        orig_blake3,
        wot_proto::ObjectId::hash_bytes(b"colliding commit body")
    );
}

#[test]
fn sha256_repo_and_v3_bundle_roundtrip() {
    if git_bin().is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("sha256_work");
    std::fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "--object-format=sha256", "-q"]);

    // c1 (main): file, exec script, symlink, nested dir, and 32-byte SHA-256 submodule gitlink.
    std::fs::create_dir_all(work.join("bin")).unwrap();
    std::fs::create_dir_all(work.join("src")).unwrap();
    std::fs::write(work.join("README.md"), b"hello sha256\n").unwrap();
    std::fs::write(work.join("bin/run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            work.join("bin/run.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("README.md", work.join("link")).unwrap();
    }
    std::fs::write(work.join("src/a.txt"), b"alpha\n").unwrap();
    run_git(&work, &["add", "README.md", "bin/run.sh", "src/a.txt"]);
    #[cfg(unix)]
    run_git(&work, &["add", "link"]);
    let sub256 = "22".repeat(32);
    run_git(
        &work,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub256},submod"),
        ],
    );
    run_git(&work, &["commit", "-q", "-m", "root sha256"]);

    // Side branch + main rename + 2-parent merge.
    run_git(&work, &["checkout", "-q", "-b", "feat"]);
    std::fs::write(work.join("feat.txt"), b"feature\n").unwrap();
    run_git(&work, &["add", "feat.txt"]);
    run_git(&work, &["commit", "-q", "-m", "feat"]);

    run_git(&work, &["checkout", "-q", "main"]);
    run_git(&work, &["mv", "src/a.txt", "src/b.txt"]);
    run_git(&work, &["commit", "-q", "-m", "rename a->b"]);
    run_git(&work, &["merge", "--no-ff", "-q", "-m", "merge feat", "feat"]);
    let expected_tip = run_git(&work, &["rev-parse", "HEAD"]);
    assert_eq!(expected_tip.len(), 64);

    // Create a v3 `@object-format=sha256` bundle.
    let bundle_path = tmp.path().join("sha256.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            "--all",
        ],
    );
    let hdr_bytes = std::fs::read(&bundle_path).unwrap();
    let hdr = wot_git::source::parse_bundle_header(&hdr_bytes).unwrap();
    assert_eq!(hdr.hash_kind, GitHashKind::Sha256);

    // Import from both the live SHA-256 repo and the v3 bundle.
    let (_dr, store_repo) = new_store();
    let rep_repo = import_path(&store_repo, &work, &ImportOptions::new(REPO)).unwrap();
    assert_eq!(rep_repo.object_format, GitHashKind::Sha256);
    assert_eq!(oid_hex(&rep_repo.tip_git_oid), expected_tip);
    assert_eq!(rep_repo.imported, 4);

    let (_db, store_bundle) = new_store();
    let rep_bundle = import_path(&store_bundle, &bundle_path, &ImportOptions::new(REPO)).unwrap();
    assert_eq!(rep_bundle.object_format, GitHashKind::Sha256);
    assert_eq!(rep_bundle.tip_rev, rep_repo.tip_rev);
    assert_eq!(rep_bundle.tip_git_oid, rep_repo.tip_git_oid);

    // Verify SHA-256 gitlink in Wot's TreeObject.
    let tip_rev = load_rev(&store_repo, &rep_repo.tip_rev);
    let tip_tree = load_tree(&store_repo, &tip_rev.tree);
    let sub_ent = tip_tree.entries.iter().find(|e| e.name == b"submod").unwrap();
    assert_eq!(sub_ent.kind, EntryKind::Gitlink);
    assert!(matches!(sub_ent.id, EntryId::GitSha256(o) if o == [0x22; 32]));
    assert_eq!(sub_ent.size, 32);

    // Dry-run & real export auto-detect SHA-256 without explicit flag and round-trip 64-hex OIDs byte-for-byte.
    for (git, rev) in &rep_repo.commits {
        assert_eq!(compute_git_oid(&store_repo, REPO, rev).unwrap(), *git);
    }
    let exported_dir = tmp.path().join("exported_sha256.git");
    let mut eo = ExportOptions::new(REPO);
    eo.lease = Some(RefLease::Create);
    let exp = export(&store_repo, &eo, &exported_dir).unwrap();
    assert_eq!(exp.tip_git_oid, rep_repo.tip_git_oid);

    let src_live = GitSource::open(&work).unwrap();
    let src_exp = GitSource::open(&exported_dir).unwrap();
    assert_eq!(src_exp.hash_kind(), GitHashKind::Sha256);
    assert_eq!(
        assert_reachable(&src_live, &rep_repo.tip_git_oid),
        assert_reachable(&src_exp, &rep_repo.tip_git_oid)
    );
    let out_rev = run_git(
        &exported_dir,
        &["--git-dir", exported_dir.to_str().unwrap(), "rev-parse", "refs/heads/main"],
    );
    assert_eq!(out_rev, expected_tip);
    run_git(
        &exported_dir,
        &[
            "--git-dir",
            exported_dir.to_str().unwrap(),
            "fsck",
            "--strict",
            "--full",
            "--no-dangling",
        ],
    );

    // Cross-format export with SHA-256 gitlink into SHA-1 must fail clearly.
    let mut bad_eo = ExportOptions::new(REPO);
    bad_eo.object_format = Some(GitHashKind::Sha1);
    let bad_dir = tmp.path().join("bad_sha1.git");
    assert!(matches!(
        export(&store_repo, &bad_eo, &bad_dir),
        Err(GitError::Unsupported(_))
    ));

    // Incremental import on SHA-256 repo after adding one more commit.
    std::fs::write(work.join("next.txt"), b"next\n").unwrap();
    run_git(&work, &["add", "next.txt"]);
    run_git(&work, &["commit", "-q", "-m", "inc"]);
    let next_tip = run_git(&work, &["rev-parse", "HEAD"]);
    let inc = import_path(&store_repo, &work, &ImportOptions::new(REPO)).unwrap();
    assert_eq!(inc.imported, 1);
    assert_eq!(inc.already_known, 1);
    assert_eq!(oid_hex(&inc.tip_git_oid), next_tip);
    let inc_exp = export(&store_repo, &ExportOptions::new(REPO), &exported_dir).unwrap();
    assert_eq!(oid_hex(&inc_exp.tip_git_oid), next_tip);
}

#[test]
fn detect_repo_hash_kind_handles_over_64_native_commits_above_sha256() {
    let Some(git) = git_bin() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("sha256_work");
    std::fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "-q", "--object-format=sha256", "-b", "main"]);
    run_git(&work, &["config", "user.name", "Alice"]);
    run_git(&work, &["config", "user.email", "alice@example.com"]);
    std::fs::write(work.join("seed.txt"), b"seed\n").unwrap();
    run_git(&work, &["add", "seed.txt"]);
    run_git(&work, &["commit", "-q", "-m", "sha256 base"]);

    let (_d, store) = new_store();
    let rep = import_path(&store, &work, &ImportOptions::new(REPO)).unwrap();
    assert_eq!(rep.object_format, GitHashKind::Sha256);

    // Chain 70 native Wot revisions directly on top of the imported SHA-256 revision.
    let base_rev = load_rev(&store, &rep.tip_rev);
    let mut cur_id = rep.tip_rev;
    for i in 1..=70u64 {
        let rev = RevisionObject {
            tree: base_rev.tree,
            parents: vec![cur_id],
            changed: Vec::new(),
            change_id: wot_git::meta::derive_change_id_from(&i.to_be_bytes()),
            description: format!("native commit {i}"),
            by: wot_model::ByChain::user("alice", "Alice", "alice@example.com"),
            provenance: wot_model::Provenance::default(),
            timestamps: wot_model::Timestamps {
                author_ns: 1_700_000_000_000_000_000 + (i as i64) * 1_000_000_000,
                author_tz_min: 0,
                commit_ns: 1_700_000_000_000_000_000 + (i as i64) * 1_000_000_000,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors: Vec::new(),
            predecessors: Vec::new(),
            git_author: None,
        };
        cur_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
    }

    assert_eq!(
        wot_git::export::detect_repo_hash_kind(&store, REPO, &cur_id).unwrap(),
        GitHashKind::Sha256
    );
    let computed = wot_git::export::compute_git_oid(&store, REPO, &cur_id).unwrap();
    assert_eq!(computed.kind(), GitHashKind::Sha256);
    let _ = git;
}

#[test]
fn import_rejects_unexpected_rewind_and_divergence_on_known_main_tip() {
    let Some(_git) = git_bin() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("remote.git");
    std::process::Command::new("git")
        .args(["clone", "--bare", "-q"])
        .arg(fixture("basic_history.bundle"))
        .arg(&repo_dir)
        .status()
        .unwrap();

    let (_d, store) = new_store();
    let rep = import_path(&store, &repo_dir, &ImportOptions::new(REPO)).unwrap();
    assert_eq!(read_main_seq(&store, REPO).unwrap().len(), 6);

    // Rewind `refs/heads/main` backwards to an earlier already-known commit `main@3`.
    let c3_hex = oid_hex(&rep.commits[2].0);
    run_git(&repo_dir, &["update-ref", "refs/heads/main", &c3_hex]);

    let err = import_path(&store, &repo_dir, &ImportOptions::new(REPO)).unwrap_err();
    assert!(
        matches!(err, GitError::LeaseRejected(_)),
        "expected LeaseRejected on main rewind, got {err:?}"
    );

    // Safely allowed when `assign_main_seq = false` or `allow_diverged = true`.
    let mut safe_no_seq = ImportOptions::new(REPO);
    safe_no_seq.assign_main_seq = false;
    import_path(&store, &repo_dir, &safe_no_seq).unwrap();

    let mut safe_allow = ImportOptions::new(REPO);
    safe_allow.allow_diverged = true;
    let rep_allow = import_path(&store, &repo_dir, &safe_allow).unwrap();
    assert!(rep_allow.diverged.is_some());
}

#[test]
fn fjall_pack_store_cli_import_map_export_and_serve() {
    use std::io::Cursor;
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("pack_store");
    {
        let pack = wot_store::FjallPackStore::open(&store_dir).unwrap();
        drop(pack);
    }
    assert!(store_dir.join("fjall").exists());
    assert!(store_dir.join("packs").exists());

    let bin = env!("CARGO_BIN_EXE_wot-git");
    let run_cli = |args: &[&str]| -> serde_json::Value {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "wot-git {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let store_str = store_dir.to_str().unwrap();
    let bundle_path = fixture("basic_history.bundle");
    let bundle_str = bundle_path.to_str().unwrap();

    // 1. CLI import auto-detects FjallPackStore.
    let imp = run_cli(&[
        "import", "--store", store_str, "--repo", REPO, "--source", bundle_str,
    ]);
    assert_eq!(imp["imported"], 8);
    let tip_git_oid = imp["tip_git_oid"].as_str().unwrap().to_owned();
    let tip_rev = imp["tip_rev"].as_str().unwrap().to_owned();

    // 2. CLI map auto-detects FjallPackStore.
    let map = run_cli(&["map", "--store", store_str, "--repo", REPO, &tip_git_oid]);
    assert_eq!(map["found"], true);
    assert_eq!(map["wot_id"], tip_rev);

    // 3. CLI export auto-detects FjallPackStore and produces byte-identical history.
    let target = tmp.path().join("exported_pack.git");
    let exp = run_cli(&[
        "export",
        "--store",
        store_str,
        "--repo",
        REPO,
        "--target",
        target.to_str().unwrap(),
    ]);
    assert_eq!(exp["tip_git_oid"], tip_git_oid);
    let original = GitSource::open(&bundle_path).unwrap();
    let exported = GitSource::open(&target).unwrap();
    let tip_oid = parse_oid(&tip_git_oid).unwrap();
    assert_eq!(
        original.read(&tip_oid).unwrap(),
        exported.read(&tip_oid).unwrap()
    );
    assert_eq!(
        assert_reachable(&original, &tip_oid),
        assert_reachable(&exported, &tip_oid)
    );

    // 4. Standalone `wot-git serve` CLI subcommand is retired (only `wot-engine` runs the framed worker),
    //    while `wot_git::worker::serve` library frame loop works directly over `FjallPackStore`.
    let retired_serve = Command::new(bin)
        .args(["serve", "--store", store_str])
        .output()
        .unwrap();
    assert!(
        !retired_serve.status.success(),
        "retired standalone `wot-git serve` CLI subcommand must be rejected"
    );

    let limits = wot_proto::FrameLimits::default();
    let frame_bytes = wot_proto::Frame::from_header(
        &serde_json::json!({
            "v": 1,
            "req_id": "pack-map",
            "op": "git_read_map",
            "repo": REPO,
            "git_oid": tip_git_oid,
        }),
        Vec::new(),
        limits,
    )
    .unwrap()
    .encode(limits)
    .unwrap();
    let mut out_bytes = Vec::new();
    {
        let pack_store = wot_store::FjallPackStore::open(&store_dir).unwrap();
        let mut in_cur = Cursor::new(&frame_bytes);
        wot_git::worker::serve(&pack_store, &mut in_cur, &mut out_bytes).unwrap();
    }
    let mut cur = Cursor::new(&out_bytes);
    let reply = wot_proto::read_frame(&mut cur, limits).unwrap().unwrap();
    let hdr = reply.header_value().unwrap();
    assert_eq!(hdr["ok"], true);
    assert_eq!(hdr["data"]["found"], true);
    assert_eq!(hdr["data"]["wot_id"], tip_rev);

    // 5. While another writer holds the FjallPackStore lock, `wot-git` fails cleanly without panic.
    let held = wot_store::FjallPackStore::open(&store_dir).unwrap();
    let locked = Command::new(bin)
        .args(["map", "--store", store_str, "--repo", REPO, &tip_git_oid])
        .output()
        .unwrap();
    assert!(!locked.status.success());
    let err_json: serde_json::Value = serde_json::from_slice(&locked.stderr).unwrap();
    assert_eq!(err_json["ok"], false);
    assert!(err_json["err"]["msg"].as_str().is_some());

    // Data really lives in FjallPackStore (not LooseStore).
    assert_eq!(read_main_seq(&held, REPO).unwrap().len(), 6);
    assert!(!store_dir.join("objects").exists());
}

#[test]
fn wot_rev_trailer_opt_in_native_commits_preserves_imported_and_modes() {
    use std::process::Command;

    let (dir, store) = new_store();
    let rep = import_bundle(&store, "basic_history.bundle");
    let original = GitSource::open(&fixture("basic_history.bundle")).unwrap();

    // Build a native revision with both 100644 (File) and 100755 (Exec) entries.
    let plain_blob = store
        .put_model_object(&WotObject::Blob(wot_model::BlobObject::Inline(
            b"plain content\n".to_vec(),
        )))
        .unwrap();
    let exec_blob = store
        .put_model_object(&WotObject::Blob(wot_model::BlobObject::Inline(
            b"#!/bin/sh\necho hi\n".to_vec(),
        )))
        .unwrap();
    let native_tree = store
        .put_model_object(&WotObject::Tree(
            TreeObject::new(
                vec![
                    TreeEntry {
                        name: b"plain.txt".to_vec(),
                        kind: EntryKind::File,
                        id: EntryId::Wot(plain_blob),
                        size: 14,
                    },
                    TreeEntry {
                        name: b"script.sh".to_vec(),
                        kind: EntryKind::Exec,
                        id: EntryId::Wot(exec_blob),
                        size: 18,
                    },
                ],
                None,
            )
            .unwrap(),
        ))
        .unwrap();

    let make_native = |parent, desc: &str, seed: &[u8], ts: i64| RevisionObject {
        tree: native_tree,
        parents: vec![parent],
        changed: vec![],
        change_id: wot_git::meta::derive_change_id_from(seed),
        description: desc.into(),
        by: ByChain::user("alice", "Alice Native", "alice@wot.local"),
        provenance: Provenance {
            goal_id: None,
            session_id: Some("sess-7".into()),
            turn: Some(1),
        },
        timestamps: Timestamps {
            author_ns: ts,
            author_tz_min: 0,
            commit_ns: ts,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: vec![],
        predecessors: vec![],
        git_author: None,
    };

    let native1_id = store
        .put_model_object(&WotObject::Revision(make_native(
            rep.tip_rev,
            "Native commit one\n",
            b"wot-rev-trailer-1",
            1_800_001_000_000_000_000,
        )))
        .unwrap();
    let mut batch = wot_store::WriteBatch::new();
    batch.put(
        KvPartition::MainSeq,
        wot_git::meta::main_seq_key(REPO, 7).unwrap(),
        wot_git::meta::main_seq_value(&native1_id, &native_tree, 0),
    );
    store.kv_write_batch(batch).unwrap();

    // 1. Default ExportOptions leaves `include_wot_rev_trailer = false` and `RefLease::FastForward`.
    let default_opts = ExportOptions::new(REPO);
    assert!(!default_opts.include_wot_rev_trailer);
    assert_eq!(default_opts.lease, Some(RefLease::FastForward));
    let target_default = dir.path().join("default.git");
    let exp_default = export(&store, &default_opts, &target_default).unwrap();
    let src_default = GitSource::open(&target_default).unwrap();
    let (_, default_commit_bytes) = src_default.read(&exp_default.tip_git_oid).unwrap();
    let default_commit_text = String::from_utf8(default_commit_bytes).unwrap();
    assert!(default_commit_text.contains("Wot-Session: sess-7\n"));
    assert!(!default_commit_text.contains("Wot-Rev:"));
    let default_entries = tree_entries(&src_default, &exp_default.tip_git_oid);
    assert_eq!(
        default_entries
            .iter()
            .find(|e| e.name == b"plain.txt")
            .unwrap()
            .mode,
        0o100_644
    );
    assert_eq!(
        default_entries
            .iter()
            .find(|e| e.name == b"script.sh")
            .unwrap()
            .mode,
        0o100_755
    );

    // 2. Opt-in `include_wot_rev_trailer = true` emits `Wot-Rev: blake3:<hex>` on native commits,
    //    preserves 100644/100755 modes, and leaves every imported commit bit-identical.
    let mut trailer_opts = ExportOptions::new(REPO);
    trailer_opts.include_wot_rev_trailer = true;
    assert_eq!(trailer_opts.lease, Some(RefLease::FastForward));
    let target_trailer = dir.path().join("trailer.git");
    let exp_trailer = export(&store, &trailer_opts, &target_trailer).unwrap();
    assert_eq!(exp_trailer.reused_imported, 8);
    assert_eq!(exp_trailer.synthesized, 1);
    assert_ne!(exp_trailer.tip_git_oid, exp_default.tip_git_oid);
    assert_eq!(
        wot_git::export::compute_git_oid_for_options(&store, &trailer_opts, &native1_id).unwrap(),
        exp_trailer.tip_git_oid
    );

    let src_trailer = GitSource::open(&target_trailer).unwrap();
    for (git_oid, _) in &rep.commits {
        assert_eq!(
            original.read(git_oid).unwrap(),
            src_trailer.read(git_oid).unwrap(),
            "imported commit {} must remain bit-identical with include_wot_rev_trailer=true",
            oid_hex(git_oid)
        );
    }
    let (_, trailer_commit_bytes) = src_trailer.read(&exp_trailer.tip_git_oid).unwrap();
    let trailer_commit_text = String::from_utf8(trailer_commit_bytes).unwrap();
    let expected_trailer = format!("Wot-Rev: {}\n", native1_id.to_prefixed_string());
    assert!(
        trailer_commit_text.contains(&format!("Wot-Session: sess-7\n{expected_trailer}")),
        "{trailer_commit_text}"
    );
    let trailer_entries = tree_entries(&src_trailer, &exp_trailer.tip_git_oid);
    assert_eq!(
        trailer_entries
            .iter()
            .find(|e| e.name == b"plain.txt")
            .unwrap()
            .mode,
        0o100_644
    );
    assert_eq!(
        trailer_entries
            .iter()
            .find(|e| e.name == b"script.sh")
            .unwrap()
            .mode,
        0o100_755
    );

    // 3. Fast-forward lease works with a second native commit, and rejects non-FF mismatches.
    let native2_id = store
        .put_model_object(&WotObject::Revision(make_native(
            native1_id,
            "Native commit two\n",
            b"wot-rev-trailer-2",
            1_800_002_000_000_000_000,
        )))
        .unwrap();
    let mut batch2 = wot_store::WriteBatch::new();
    batch2.put(
        KvPartition::MainSeq,
        wot_git::meta::main_seq_key(REPO, 8).unwrap(),
        wot_git::meta::main_seq_value(&native2_id, &native_tree, 0),
    );
    store.kv_write_batch(batch2).unwrap();

    // Fast-forward on `target_trailer` with `include_wot_rev_trailer = true` succeeds.
    let exp_trailer2 = export(&store, &trailer_opts, &target_trailer).unwrap();
    let src_trailer2 = GitSource::open(&target_trailer).unwrap();
    let (_, c2_bytes) = src_trailer2.read(&exp_trailer2.tip_git_oid).unwrap();
    let c2_parsed = parse_commit(&c2_bytes).unwrap();
    assert_eq!(c2_parsed.parents, vec![exp_trailer.tip_git_oid]);
    let c2_text = String::from_utf8(c2_bytes).unwrap();
    assert!(
        c2_text.contains(&format!("Wot-Rev: {}\n", native2_id.to_prefixed_string())),
        "{c2_text}"
    );
    // Non-FF default export onto `target_trailer` is rejected by RefLease::FastForward.
    assert!(matches!(
        export(&store, &ExportOptions::new(REPO), &target_trailer),
        Err(GitError::LeaseRejected(_))
    ));

    // 4. Worker `git_export` honors `"wot_rev_trailer": true` and defaults to `false`.
    let target_worker = dir.path().join("worker_trailer.git");
    let worker_res = wot_git::dispatch_git_op(
        &store,
        &serde_json::json!({
            "op": "git_export",
            "repo": REPO,
            "target": target_worker,
            "wot_rev_trailer": true,
        }),
    )
    .unwrap();
    assert_eq!(
        worker_res["tip_git_oid"].as_str().unwrap(),
        oid_hex(&exp_trailer2.tip_git_oid)
    );

    // 5. CLI `--wot-rev-trailer` (both `--dry-run` and real export) matches the library result.
    let bin = env!("CARGO_BIN_EXE_wot-git");
    let store_path = dir.path().join("store");
    let dry_out = Command::new(bin)
        .args([
            "export",
            "--store",
            store_path.to_str().unwrap(),
            "--repo",
            REPO,
            "--target",
            dir.path().join("unused.git").to_str().unwrap(),
            "--dry-run",
            "--wot-rev-trailer",
        ])
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(
        dry_json["tip_git_oid"].as_str().unwrap(),
        oid_hex(&exp_trailer2.tip_git_oid)
    );

    let target_cli = dir.path().join("cli_trailer.git");
    let cli_out = Command::new(bin)
        .args([
            "export",
            "--store",
            store_path.to_str().unwrap(),
            "--repo",
            REPO,
            "--target",
            target_cli.to_str().unwrap(),
            "--wot-rev-trailer",
        ])
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "{}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json: serde_json::Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(
        cli_json["tip_git_oid"].as_str().unwrap(),
        oid_hex(&exp_trailer2.tip_git_oid)
    );
}

#[test]
fn cli_import_fresh_store_defaults_to_fjall_pack_and_rejects_split_brain() {
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_wot-git");
    let bundle_path = fixture("basic_history.bundle");
    let bundle_str = bundle_path.to_str().unwrap();

    // 1. Brand-new non-existent `--store` directory defaults to FjallPackStore (never LooseStore).
    let fresh_store = tmp.path().join("fresh_store");
    let imp_out = Command::new(bin)
        .args([
            "import",
            "--store",
            fresh_store.to_str().unwrap(),
            "--repo",
            REPO,
            "--source",
            bundle_str,
        ])
        .output()
        .unwrap();
    assert!(
        imp_out.status.success(),
        "wot-git fresh import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&imp_out.stdout),
        String::from_utf8_lossy(&imp_out.stderr)
    );
    assert!(fresh_store.join("fjall").is_dir());
    assert!(fresh_store.join("packs").is_dir());
    assert!(!fresh_store.join("objects").exists());
    assert!(!fresh_store.join("kv").exists());
    let imp_json: serde_json::Value = serde_json::from_slice(&imp_out.stdout).unwrap();
    let tip_oid = imp_json["tip_git_oid"].as_str().unwrap().to_owned();

    // Opening with FjallPackStore sees all 6 imported main_seq commits directly.
    {
        let pack = wot_store::FjallPackStore::open(&fresh_store).unwrap();
        assert_eq!(read_main_seq(&pack, REPO).unwrap().len(), 6);
    }

    // Subsequent map & export see the same FjallPackStore data cleanly.
    let map_out = Command::new(bin)
        .args(["map", "--store", fresh_store.to_str().unwrap(), "--repo", REPO, &tip_oid])
        .output()
        .unwrap();
    assert!(map_out.status.success());
    let map_json: serde_json::Value = serde_json::from_slice(&map_out.stdout).unwrap();
    assert_eq!(map_json["found"], true);

    // 2. Existing legacy LooseStore continues working cleanly.
    let loose_store = tmp.path().join("legacy_loose");
    {
        let _loose = wot_store::LooseStore::open(&loose_store).unwrap();
    }
    let loose_imp = Command::new(bin)
        .args([
            "import",
            "--store",
            loose_store.to_str().unwrap(),
            "--repo",
            REPO,
            "--source",
            bundle_str,
        ])
        .output()
        .unwrap();
    assert!(
        loose_imp.status.success(),
        "{}",
        String::from_utf8_lossy(&loose_imp.stderr)
    );
    assert!(!loose_store.join("fjall").exists());
    assert!(!loose_store.join("packs").exists());
    assert!(loose_store.join("objects").is_dir());

    // 3. Split-brain directory (both fjall/packs and objects/kv) fails closed with diagnostic JSON.
    let split_dir = tmp.path().join("split_brain");
    std::fs::create_dir_all(split_dir.join("fjall")).unwrap();
    std::fs::create_dir_all(split_dir.join("objects")).unwrap();
    let split_out = Command::new(bin)
        .args([
            "import",
            "--store",
            split_dir.to_str().unwrap(),
            "--repo",
            REPO,
            "--source",
            bundle_str,
        ])
        .output()
        .unwrap();
    assert!(!split_out.status.success());
    let err_json: serde_json::Value = serde_json::from_slice(&split_out.stderr).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["err"]["code"], "path_invalid");
    assert!(
        err_json["err"]["msg"]
            .as_str()
            .unwrap()
            .contains("split-brain"),
        "expected split-brain message, got: {err_json}"
    );
}
