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
use wot_git::{oid_hex, parse_oid};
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
        std::process::Command::new(git)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-c")
            .arg("core.hooksPath=/dev/null")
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
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "core.hooksPath=/dev/null", "clone", "-q"])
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
        s = script.display(),
        h = hooks.display()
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
    o.lease = Some(RefLease::Expect([9; 20]));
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
    let is_known = |o: &[u8; 20]| read_map_entry(&store, REPO, o).unwrap().is_some();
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
    fk.extend_from_slice(&git);
    let fv = store
        .kv_get(KvPartition::GitMap, &fk)
        .unwrap()
        .expect("forward row");
    let entry = GitMapEntry::from_cbor_bytes(&fv).unwrap();
    assert_eq!(entry.wot_id, rev);
    assert_eq!(entry.git_kind, 1);
    // reverse: 0x02 | repo_len_u16 | repo | wot_id | git_oid  ->  1B presence tag
    let mut rk = vec![0x02, 0, 1, b'r'];
    rk.extend_from_slice(rev.as_bytes());
    rk.extend_from_slice(&git);
    assert_eq!(
        store.kv_get(KvPartition::GitMap, &rk).unwrap(),
        Some(vec![1])
    );
    // 1:1 per git commit
    let rows = store.kv_prefix_scan(KvPartition::GitMap, &[0x01]).unwrap();
    assert_eq!(rows.len(), 4);
    let _ = (parse_oid, ExportAt::Tip);
}
