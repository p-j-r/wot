//! Live open-source repositories (`git`, `ripgrep`, `tokio`, a Linux subtree with case
//! collisions, ...). **Ignored by default** so `cargo test -p wot_git` stays hermetic and offline:
//!
//! ```text
//! WOT_GIT_LIVE_REPOS=/src/git:/src/ripgrep:/src/tokio \
//!     cargo test -p wot_git --test live -- --ignored --nocapture
//! ```
//!
//! Without the variable the test looks for clones named `git`, `ripgrep`, `tokio`, `linux` below
//! `$WOT_GIT_LIVE_DIR`, `$HOME/src` and `/tmp`; if none exist it prints a notice and passes.

mod common;

use std::path::PathBuf;

use common::*;
use wot_git::export::{ExportOptions, RefLease, compute_git_oid, export};
use wot_git::import::{ImportOptions, import_path};

fn candidates() -> Vec<PathBuf> {
    if let Ok(v) = std::env::var("WOT_GIT_LIVE_REPOS") {
        return v
            .split(':')
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("WOT_GIT_LIVE_DIR") {
        roots.push(d.into());
    }
    if let Ok(h) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        roots.push(PathBuf::from(h).join("src"));
    }
    if cfg!(unix) {
        roots.push(PathBuf::from("/tmp"));
    }
    let mut out = Vec::new();
    for r in roots {
        for n in ["git", "ripgrep", "tokio", "linux"] {
            let p = r.join(n);
            if p.join(".git").is_dir() || p.join("objects").is_dir() {
                out.push(p);
            }
        }
    }
    out
}

#[test]
#[ignore = "needs local clones of git/ripgrep/tokio; see module docs"]
fn live_repositories_roundtrip_byte_identical() {
    let repos = candidates();
    if repos.is_empty() {
        eprintln!("live: no clones found (set WOT_GIT_LIVE_REPOS); nothing to do");
        return;
    }
    for path in repos {
        let (dir, store) = new_store();
        let t = std::time::Instant::now();
        let rep = match import_path(&store, &path, &ImportOptions::new("live")) {
            Ok(r) => r,
            Err(wot_git::GitError::NotFound(why)) => {
                eprintln!("live: {}: skipped ({why})", path.display());
                continue;
            }
            Err(e) => panic!("{}: {e}", path.display()),
        };
        let imported_in = t.elapsed();
        for (git, rev) in &rep.commits {
            assert_eq!(
                compute_git_oid(&store, "live", rev).unwrap(),
                *git,
                "{}: {} did not round-trip",
                path.display(),
                wot_git::oid_hex(git)
            );
        }
        let mut o = ExportOptions::new("live");
        o.lease = Some(RefLease::Create);
        let exp = export(&store, &o, &dir.path().join("out.git")).unwrap();
        assert_eq!(exp.tip_git_oid, rep.tip_git_oid);
        eprintln!(
            "live: {}: {} commits, {} main@N rows, {} case collisions, {} windows_unsafe, {} LFS pointers, import {:?}, all SHA-1s identical",
            path.display(),
            rep.imported,
            rep.main_entries.len(),
            rep.warnings.case_collisions.len(),
            rep.warnings.windows_unsafe.len(),
            rep.lfs_pointers,
            imported_in
        );
    }
}
