//! Shared helpers for the `wot_git` integration tests (all hermetic and offline).
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use wot_git::meta::{ObjKind, parse_commit, parse_tree_with};
use wot_git::source::{GitSource, ObjectSource};
use wot_git::{GitOid, oid_hex};
use wot_model::{RevisionObject, TreeObject, WotObject};
use wot_proto::ObjectId;
use wot_store::{KvPartition, LooseStore, StoreBackend};

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/fixtures/git")
        .join(name)
}

pub fn new_store() -> (tempfile::TempDir, LooseStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = LooseStore::open(dir.path().join("store")).expect("open store");
    (dir, store)
}

pub fn load_rev(store: &dyn StoreBackend, id: &ObjectId) -> RevisionObject {
    match store.get_model_object(id).expect("revision object") {
        WotObject::Revision(r) => r,
        other => panic!("{id} is {:?}", other.tag()),
    }
}

pub fn load_tree(store: &dyn StoreBackend, id: &ObjectId) -> TreeObject {
    match store.get_model_object(id).expect("tree object") {
        WotObject::Tree(t) => t,
        other => panic!("{id} is {:?}", other.tag()),
    }
}

/// The store is byte-for-byte untouched: no objects and no KV rows in any partition.
pub fn assert_store_empty(store: &dyn StoreBackend) {
    assert!(store.list_ids().unwrap().is_empty(), "objects were written");
    for p in KvPartition::ALL {
        assert!(
            store.kv_prefix_scan(p, &[]).unwrap().is_empty(),
            "partition {p} was written"
        );
    }
}

/// Every object reachable from `commit` exists in `src` (commits, trees, blobs).
pub fn assert_reachable(src: &dyn ObjectSource, commit: &GitOid) -> usize {
    let mut n = 0;
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![*commit];
    while let Some(c) = stack.pop() {
        if !seen.insert(c) {
            continue;
        }
        let (k, d) = src
            .read(&c)
            .unwrap_or_else(|e| panic!("missing {}: {e}", oid_hex(&c)));
        n += 1;
        match k {
            ObjKind::Commit => {
                let pc = parse_commit(&d).unwrap();
                stack.push(pc.tree);
                stack.extend(pc.parents);
            }
            ObjKind::Tree => {
                for e in parse_tree_with(&d, c.kind()).unwrap() {
                    if e.mode != 0o160_000 {
                        stack.push(e.oid);
                    }
                }
            }
            _ => {}
        }
    }
    n
}

pub fn tree_entries(src: &GitSource, commit: &GitOid) -> Vec<wot_git::meta::RawTreeEntry> {
    let (_, d) = src.read(commit).unwrap();
    let pc = parse_commit(&d).unwrap();
    let (_, t) = src.read(&pc.tree).unwrap();
    parse_tree_with(&t, pc.tree.kind()).unwrap()
}

pub fn git_bin() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let p = Path::new("/usr/bin/git");
        p.exists().then(|| p.to_path_buf())
    }
    #[cfg(windows)]
    {
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let cand = dir.join("git.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        for key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(pf) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                let cand = PathBuf::from(pf).join("Git").join("cmd").join("git.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

pub const fn git_null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}
