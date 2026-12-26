//! Git objects and bundles come from other repositories, so parsing must survive any bytes.

use proptest::prelude::*;
use wot_git::GitHashKind;
use wot_git::meta::{encode_commit, parse_commit, parse_ident, parse_tree_with};
use wot_git::source::parse_bundle_header;

const COMMIT: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b.c> 1700000000 +0100\ncommitter C <c@d.e> 1700000001 -0230\ngpgsig x\n y\n\nmessage\n";
const BUNDLE: &[u8] = b"# v3 git bundle\n@object-format=sha1\n-4b825dc642cb6eb9a060e54bf8d69288fbee4904 base\n4b825dc642cb6eb9a060e54bf8d69288fbee4904 refs/heads/main\n\nPACK";

fn damage(input: &[u8], edits: &[(prop::sample::Index, u8)], keep: prop::sample::Index) -> Vec<u8> {
    let mut bytes = input.to_vec();
    for (at, value) in edits {
        let i = at.index(bytes.len());
        bytes[i] = *value;
    }
    bytes.truncate(keep.index(bytes.len() + 1));
    bytes
}

fn check_commit(bytes: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(c) = parse_commit(bytes) {
        for h in &c.headers {
            let _ = parse_ident(&h.value);
        }
        // Export relies on rebuilding the same bytes, and so the same commit ID.
        prop_assert_eq!(encode_commit(&c.tree, &c.parents, &c.raw_headers, &c.message), bytes);
    }
    Ok(())
}

fn check_bundle(bytes: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(h) = parse_bundle_header(bytes) {
        prop_assert!(h.pack_offset <= bytes.len());
        prop_assert!(h.refs.iter().all(|(_, oid)| oid.kind() == h.hash_kind));
        prop_assert!(h.prerequisites.iter().all(|oid| oid.kind() == h.hash_kind));
    }
    Ok(())
}

fn check_tree(bytes: &[u8], kind: GitHashKind) -> Result<(), TestCaseError> {
    if let Ok(entries) = parse_tree_with(bytes, kind) {
        let mut out = Vec::new();
        for e in entries {
            out.extend_from_slice(format!("{:o} ", e.mode).as_bytes());
            out.extend_from_slice(&e.name);
            out.push(0);
            out.extend_from_slice(e.oid.as_bytes());
        }
        prop_assert_eq!(out, bytes);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        check_commit(&bytes)?;
        check_bundle(&bytes)?;
        check_bundle(&[b"# v3 git bundle\n".as_slice(), &bytes].concat())?;
        check_tree(&bytes, GitHashKind::Sha1)?;
        check_tree(&bytes, GitHashKind::Sha256)?;
        let _ = parse_ident(&bytes);
    }

    #[test]
    fn damaged_objects(
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..5),
        keep in any::<prop::sample::Index>(),
    ) {
        let mut tree = b"100644 a.txt\0".to_vec();
        tree.extend_from_slice(&[7; 20]);
        tree.extend_from_slice(b"40000 dir\0");
        tree.extend_from_slice(&[9; 20]);
        check_commit(&damage(COMMIT, &edits, keep))?;
        check_bundle(&damage(BUNDLE, &edits, keep))?;
        check_tree(&damage(&tree, &edits, keep), GitHashKind::Sha1)?;
    }
}

#[test]
fn undamaged_samples_are_accepted() {
    assert_eq!(parse_commit(COMMIT).unwrap().parents.len(), 1);
    assert_eq!(parse_bundle_header(BUNDLE).unwrap().refs.len(), 1);
}

/// Rebuilding writes lowercase hashes, so an uppercase one would change the commit's ID. A parent
/// that cannot be read must not be dropped either.
#[test]
fn commits_with_unusual_hashes_are_refused() {
    let text = String::from_utf8(COMMIT.to_vec()).unwrap();
    for (from, to) in [("tree 4b", "tree 4B"), ("parent 4b", "parent 4B"), ("parent 4b", "parent zz")] {
        let changed = text.replacen(from, to, 1);
        assert_ne!(changed, text);
        assert!(parse_commit(changed.as_bytes()).is_err(), "`{to}` was accepted");
    }
}
