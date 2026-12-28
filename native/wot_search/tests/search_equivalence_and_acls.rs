//! Comprehensive verification suite for `wot_search`:
//! 1. Equivalence against naive full scan across **1,000 regex patterns**
//! 2. Multi-checkpoint (`main@100`, `main@200`, `main@215`), historical `main@N < C` fallback,
//!    pending changes (`rev:`, `change:`, `k_to_z:`), `ws_rec` & live in-memory `OverlayDelta`,
//!    `<= 1 MiB` / NUL-free / UTF-8 eligibility, and `purge_trigram_blob`
//! 3. Strict proof that hidden ACL paths (and narrowed `SessionContext` grants) are NEVER leaked
//!    in `total_hits` counts or top-`K` truncation (`limit`)

use std::collections::{BTreeMap, BTreeSet};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tempfile::tempdir;
use wot_model::{
    BlobObject, ByChain, CborValue, ChangeId, ChangeStatus, ChangedEntry, ChangedOp,
    DelegationGrant, EntryId, EntryKind, IntKeyMap, Provenance, RepoScope, RevisionObject,
    SessionContext, Timestamps, TreeEntry, TreeObject, WotObject,
};
use wot_proto::{AtSelector, ObjectId};
use wot_search::{
    AclRules, MAX_INDEXABLE_BLOB_BYTES, OverlayDelta, default_ref_shard, index_main_landing,
    naive_tree_scan_search, purge_trigram_blob, put_main_seq_entry, read_checkpoint_meta,
    read_posting_list, search, search_with_options,
};
use wot_store::{KvPartition, LooseStore, StoreBackend};

// ── Test Tree & Revision Builders ───────────────────────────────────────────

fn write_tree_from_map(store: &dyn StoreBackend, files: &BTreeMap<String, Vec<u8>>) -> ObjectId {
    enum Node {
        File(Vec<u8>),
        Dir(BTreeMap<String, Node>),
    }

    fn insert_path(dir: &mut BTreeMap<String, Node>, parts: &[&str], data: Vec<u8>) {
        if parts.len() == 1 {
            dir.insert(parts[0].to_owned(), Node::File(data));
        } else {
            let sub = dir
                .entry(parts[0].to_owned())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            if let Node::Dir(m) = sub {
                insert_path(m, &parts[1..], data);
            }
        }
    }

    fn store_dir(store: &dyn StoreBackend, dir: BTreeMap<String, Node>) -> (ObjectId, u64) {
        let mut entries = Vec::with_capacity(dir.len());
        let mut total_size = 0u64;
        for (name, node) in dir {
            match node {
                Node::File(bytes) => {
                    let size = bytes.len() as u64;
                    let blob_id = store
                        .put_model_object(&WotObject::Blob(BlobObject::Inline(bytes)))
                        .unwrap();
                    entries.push(TreeEntry {
                        name: name.into_bytes(),
                        kind: EntryKind::File,
                        id: EntryId::Wot(blob_id),
                        size,
                    });
                    total_size += size;
                }
                Node::Dir(sub_map) => {
                    let (sub_id, sub_size) = store_dir(store, sub_map);
                    entries.push(TreeEntry {
                        name: name.into_bytes(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sub_id),
                        size: sub_size,
                    });
                    total_size += sub_size;
                }
            }
        }
        let tree = TreeObject::new(entries, None).unwrap();
        let id = store.put_model_object(&WotObject::Tree(tree)).unwrap();
        (id, total_size)
    }

    let mut root = BTreeMap::new();
    for (path, data) in files {
        let parts: Vec<&str> = path.split('/').collect();
        insert_path(&mut root, &parts, data.clone());
    }
    store_dir(store, root).0
}

fn commit_revision(
    store: &dyn StoreBackend,
    tree: ObjectId,
    parents: Vec<ObjectId>,
    change_id: ChangeId,
    desc: &str,
) -> ObjectId {
    let rev = RevisionObject {
        tree,
        parents,
        changed: vec![ChangedEntry {
            path: b"README.md".to_vec(),
            op: ChangedOp::Mod,
            new_kind: None,
            new_id: None,
            old_kind: None,
            old_path: None,
        }],
        change_id,
        description: desc.to_owned(),
        by: ByChain::user("alice", "Alice", "alice@example.com"),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: 1_700_000_000_000_000_000,
            author_tz_min: 0,
            commit_ns: 1_700_000_000_000_000_000,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    store.put_model_object(&WotObject::Revision(rev)).unwrap()
}

fn build_1000_regex_patterns() -> Vec<String> {
    let mut patterns: Vec<String> = vec![
        // Tricky edge-case patterns for trigram query extraction
        "fn ".into(),
        "struct ".into(),
        "TreeObject".into(),
        "derive_step".into(),
        "ab".into(),
        "a".into(),
        "^a$".into(),
        "^xy$".into(),
        "^$".into(),
        "xyab+czw".into(),
        "xyab*czw".into(),
        "xyab?czw".into(),
        "xya{2}czw".into(),
        "xya{2,4}czw".into(),
        "xya{1,}czw".into(),
        "xya{0,3}czw".into(),
        "(alpha|beta)_handler".into(),
        "(?:alpha|x)_handler".into(),
        "(?P<kind>struct|enum)\\s+[A-Z][A-Za-z0-9_]*".into(),
        "(?<id>blake3):[0-9a-f]{8}".into(),
        "(?i)treeobject".into(),
        "(?i:tree)Object".into(),
        "pub\\s+(?i)FN\\s+search".into(),
        "(?x) derive _ step # comment inside verbose regex".into(),
        "[[:alpha:]]+_v[0-9]+".into(),
        "[]a-z]_bracket".into(),
        "[^]0-9]_neg_bracket".into(),
        "[[a-z]--[aeiou]]{3}".into(),
        "\\bStoreBackend\\b".into(),
        "\\x73\\x65\\x61\\x72\\x63\\x68".into(),
        "αβγ_δ".into(),
        "α+βγ".into(),
        "λ_calc_[0-9]+".into(),
        "\\\\escaped\\\\path".into(),
        "foo\\.bar\\(baz\\)".into(),
        "error\\[[A-Z0-9]+\\]".into(),
        "main@[0-9]{1,4}".into(),
        "k_to_z:[k-z]{4,8}".into(),
    ];

    let words = [
        "search",
        "trigram",
        "checkpoint",
        "overlay",
        "ancestry",
        "merge_base",
        "owners",
        "acl_domain",
        "StoreBackend",
        "TreeObject",
        "RevisionObject",
        "LooseStore",
        "blake3",
        "sha256",
        "alpha",
        "beta",
        "gamma",
        "delta",
        "epsilon",
        "omega",
        "handler",
        "dispatch",
        "validate",
        "sanitize",
        "compute",
        "index",
        "symbol",
        "package",
        "workspace",
        "manifest",
        "fn",
        "pub",
        "let",
        "const",
        "async",
        "await",
        "Result",
        "Option",
        "Vec",
        "BTreeMap",
    ];
    let connectors = ["", "_", "::", "\\s+", ".*", ".+", ".?", "[_a-z0-9]*", "\\b"];
    let quantifiers = ["", "+", "*", "?", "{1}", "{1,3}", "{2}", "{0,2}", "+?", "*?"];

    let mut rng = StdRng::seed_from_u64(0x5E42_C407_2026);
    while patterns.len() < 1_000 {
        let mode = rng.random_range(0..8u32);
        let w1 = words[rng.random_range(0..words.len())];
        let w2 = words[rng.random_range(0..words.len())];
        let w3 = words[rng.random_range(0..words.len())];
        let conn = connectors[rng.random_range(0..connectors.len())];
        let q = quantifiers[rng.random_range(0..quantifiers.len())];

        let candidate = match mode {
            0 => format!("{w1}{conn}{w2}"),
            1 => format!("({w1}|{w2}){conn}{w3}"),
            2 => {
                // Character-level quantifier inside literal
                let ch = (b'a' + rng.random_range(0..26u8)) as char;
                format!("{w1}{ch}{q}{w2}")
            }
            3 => format!("^.*{w1}{conn}({w2}|{w3}).*$"),
            4 => format!("(?i:{w1}){conn}{w2}"),
            5 => format!("[A-Za-z_]+{conn}{w1}(?:_{w2})?"),
            6 => {
                let n = rng.random_range(0..50u32);
                format!("({w1}_{n}|{w2})\\b")
            }
            _ => {
                let c1 = (b'a' + rng.random_range(0..6u8)) as char;
                let c2 = (b'g' + rng.random_range(0..6u8)) as char;
                format!("{w1}[{c1}-{c2}]{q}{w2}")
            }
        };

        if regex::Regex::new(&candidate).is_ok() && !patterns.contains(&candidate) {
            patterns.push(candidate);
        }
    }

    assert_eq!(patterns.len(), 1_000);
    patterns
}

#[test]
fn trigram_search_matches_naive_full_scan_across_1000_regexes_with_deltas_and_overlays() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "wot_corpus";

    // Build rich corpus at checkpoint `main@100`
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("tiny/one_char.txt".into(), b"a\n".to_vec());
    files.insert("tiny/two_chars.txt".into(), b"xy\n".to_vec());
    files.insert("tiny/empty.txt".into(), Vec::new());
    files.insert(
        "edge/quantifiers.txt".into(),
        b"xyabczw\nxyabbczw\nxyabbbczw\nxyaaczw\nxyczw\n[]a_bracket\n!_neg_bracket\n".to_vec(),
    );
    files.insert(
        "edge/unicode_and_escapes.rs".into(),
        "pub fn αβγ_δ() -> usize { let αααβγ = 1; let λ_calc_42 = 2; }\n// \\escaped\\path foo.bar(baz) error[E0503] main@100 k_to_z:kmqw\n"
            .as_bytes()
            .to_vec(),
    );
    // Binary file containing NUL -> must be skipped by both indexer and naive scan
    files.insert(
        "binary/firmware.bin".into(),
        b"TreeObject\x00derive_step\nsearch\n".to_vec(),
    );
    // Non-UTF-8 file -> must be skipped
    files.insert(
        "binary/non_utf8.dat".into(),
        vec![0xff, 0xfe, b's', b'e', b'a', b'r', b'c', b'h', b'\n'],
    );
    // > 1 MiB valid UTF-8 file -> must be skipped per §22.2 item 7 (`<= 1 MiB`)
    let mut huge = "TreeObject search trigram\n".repeat(42_000);
    while huge.len() <= MAX_INDEXABLE_BLOB_BYTES {
        huge.push_str("padding line for > 1 MiB limit\n");
    }
    files.insert("large/oversized.txt".into(), huge.into_bytes());

    let vocab = [
        "search",
        "trigram",
        "checkpoint",
        "overlay",
        "ancestry",
        "merge_base",
        "owners",
        "acl_domain",
        "StoreBackend",
        "TreeObject",
        "RevisionObject",
        "LooseStore",
        "blake3",
        "sha256",
        "alpha",
        "beta",
        "gamma",
        "delta",
        "epsilon",
        "omega",
        "handler",
        "dispatch",
        "validate",
        "sanitize",
        "compute",
        "index",
        "symbol",
        "package",
        "workspace",
        "manifest",
    ];

    let mut rng = StdRng::seed_from_u64(0xC0DE_CAFE_1234);
    for file_idx in 0..36usize {
        let mut content = String::new();
        for line_idx in 0..25usize {
            let a = vocab[(file_idx + line_idx) % vocab.len()];
            let b = vocab[(file_idx * 3 + line_idx * 5) % vocab.len()];
            let c = vocab[rng.random_range(0..vocab.len())];
            let num = (file_idx * 7 + line_idx) % 50;
            content.push_str(&format!(
                "pub fn {a}_{num}({b}: &{c}) -> Result<Vec<TreeObject>, Option<LooseStore>> {{ {a}::{b}_handler(); }}\n"
            ));
        }
        files.insert(
            format!("crates/mod_{:02}/src/lib_{file_idx:02}.rs", file_idx % 6),
            content.into_bytes(),
        );
    }

    // Write `main@100` (triggers persisted checkpoint `C = 100`)
    let tree_100 = write_tree_from_map(&store, &files);
    let rev_100 = commit_revision(&store, tree_100, vec![], ChangeId::new_v7(), "land 100");
    put_main_seq_entry(&store, repo, 100, &rev_100, &tree_100, 100).unwrap();
    index_main_landing(&store, repo, 100, rev_100, None, &tree_100).unwrap();

    let meta = read_checkpoint_meta(&store, repo).unwrap().unwrap();
    assert_eq!(meta.checkpoint_seq, 100);
    assert!(!read_posting_list(&store, repo, *b"sea").unwrap().is_empty());

    // Apply `main@101` and `main@102` incremental deltas:
    // - modify an existing checkpointed file
    // - delete an existing checkpointed file
    // - add a new file
    // - replace an existing text file with binary NUL bytes
    files.insert(
        "crates/mod_00/src/lib_00.rs".into(),
        b"pub fn delta_101_replacement() { alpha_handler(); beta_handler(); blake3:01234567 }\n"
            .to_vec(),
    );
    files.remove("crates/mod_01/src/lib_01.rs");
    let tree_101 = write_tree_from_map(&store, &files);
    let rev_101 = commit_revision(
        &store,
        tree_101,
        vec![rev_100],
        ChangeId::new_v7(),
        "land 101",
    );
    put_main_seq_entry(&store, repo, 101, &rev_101, &tree_101, 101).unwrap();
    index_main_landing(&store, repo, 101, rev_101, Some(&tree_100), &tree_101).unwrap();

    files.insert(
        "crates/delta_added/new_mod.rs".into(),
        b"pub struct DeltaAddedStruct { pub field: RevisionObject }\nfn derive_step() {}\n".to_vec(),
    );
    files.insert(
        "crates/mod_02/src/lib_02.rs".into(),
        b"now_binary\x00with_nul_bytes".to_vec(),
    );
    let tree_102 = write_tree_from_map(&store, &files);
    let rev_102 = commit_revision(
        &store,
        tree_102,
        vec![rev_101],
        ChangeId::new_v7(),
        "land 102",
    );
    put_main_seq_entry(&store, repo, 102, &rev_102, &tree_102, 102).unwrap();
    index_main_landing(&store, repo, 102, rev_102, Some(&tree_101), &tree_102).unwrap();

    // Also layer an uncommitted live workspace `OverlayDelta` on top of `main@102`!
    let mut overlay = OverlayDelta::new();
    overlay.upsert_bytes(
        "crates/overlay_live.rs",
        b"pub fn live_overlay_search_target() { StoreBackend::validate(); xyabbczw }\n",
    );
    overlay.upsert_bytes(
        "crates/mod_03/src/lib_03.rs",
        "// shadowed in live overlay: omega_handler & αβγ_δ\n".as_bytes(),
    );
    overlay.remove("crates/mod_04/src/lib_04.rs");

    let acls = AclRules::allow_all();
    let patterns = build_1000_regex_patterns();
    let mut total_confirmed_hits = 0usize;

    for (idx, pat) in patterns.iter().enumerate() {
        let indexed_out = search_with_options(
            &store,
            &acls,
            "alice",
            repo,
            pat,
            &AtSelector::Main(102),
            None,
            None,
            Some(&overlay),
        )
        .unwrap_or_else(|e| panic!("indexed search failed on regex #{idx} `{pat}`: {e}"));

        assert!(
            indexed_out.used_trigram_index,
            "expected trigram index execution on regex #{idx}"
        );

        let naive_out = naive_tree_scan_search(
            &store,
            &acls,
            "alice",
            repo,
            pat,
            Some(&tree_102),
            Some(&overlay),
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("naive search failed on regex #{idx} `{pat}`: {e}"));

        assert_eq!(
            indexed_out.hits, naive_out.hits,
            "MISMATCH on regex #{idx} `{pat}`:\nindexed={:?}\nnaive={:?}",
            indexed_out.hits, naive_out.hits
        );
        assert_eq!(indexed_out.total_hits, naive_out.total_hits);
        total_confirmed_hits += indexed_out.total_hits;
    }

    println!(
        "[wot_search] Verified 1,000 / 1,000 regex patterns against naive full scan (total confirmed hits = {total_confirmed_hits}, 0 discrepancies)!"
    );
    assert!(total_confirmed_hits > 1_000);
}

#[test]
fn multi_checkpoint_historical_fallback_selectors_and_purge() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "multi_ckpt";
    let acls = AclRules::allow_all();

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("src/core.rs".into(), b"const STAGE: &str = \"boot\";\n".to_vec());

    let mut prev_rev: Option<ObjectId> = None;
    let mut prev_tree: Option<ObjectId> = None;

    // Land 215 revisions (`main@1 ..= main@215`), crossing checkpoints at `main@100` and `main@200`!
    for seq in 1..=215u64 {
        files.insert(
            "src/rolling.rs".into(),
            format!("pub const LANDING_MARK: &str = \"marker_seq_{seq:03}\";\n").into_bytes(),
        );
        if seq == 42 {
            files.insert(
                "src/only_around_42.rs".into(),
                b"fn historic_relic_42() {}\n".to_vec(),
            );
        }
        if seq == 90 {
            files.remove("src/only_around_42.rs");
        }
        if seq == 180 {
            files.insert(
                "src/secret_to_purge.txt".into(),
                b"TOP_SECRET_CREDENTIAL_PURGE_ME\n".to_vec(),
            );
        }

        let tree_id = write_tree_from_map(&store, &files);
        let parents = prev_rev.into_iter().collect();
        let rev_id = commit_revision(
            &store,
            tree_id,
            parents,
            ChangeId::new_v7(),
            &format!("land {seq}"),
        );
        put_main_seq_entry(&store, repo, seq, &rev_id, &tree_id, seq as i64).unwrap();
        index_main_landing(&store, repo, seq, rev_id, prev_tree.as_ref(), &tree_id).unwrap();

        if seq == 99 {
            assert!(read_checkpoint_meta(&store, repo).unwrap().is_none());
        } else if seq == 100 {
            assert_eq!(
                read_checkpoint_meta(&store, repo)
                    .unwrap()
                    .unwrap()
                    .checkpoint_seq,
                100
            );
        } else if seq == 200 {
            assert_eq!(
                read_checkpoint_meta(&store, repo)
                    .unwrap()
                    .unwrap()
                    .checkpoint_seq,
                200
            );
        }

        prev_rev = Some(rev_id);
        prev_tree = Some(tree_id);
    }

    // 1. Query `main@215` (uses checkpoint `C = 200` + deltas `201..=215`)
    let tip_res = search_with_options(
        &store,
        &acls,
        "alice",
        repo,
        "marker_seq_[0-9]+",
        &AtSelector::Main(215),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(tip_res.used_trigram_index);
    assert_eq!(tip_res.hits.len(), 1);
    assert!(tip_res.hits[0].line_text.contains("marker_seq_215"));

    // 2. Query exact checkpoint `main@200` (`used_trigram_index == true`)
    let ckpt_res = search_with_options(
        &store,
        &acls,
        "alice",
        repo,
        "marker_seq_[0-9]+",
        &AtSelector::Main(200),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(ckpt_res.used_trigram_index);
    assert!(ckpt_res.hits[0].line_text.contains("marker_seq_200"));

    // 3. Query historical `main@42 < 200` (`used_trigram_index == false` tree-scan fallback!)
    let hist_res = search_with_options(
        &store,
        &acls,
        "alice",
        repo,
        "historic_relic_42|marker_seq_[0-9]+",
        &AtSelector::Main(42),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(!hist_res.used_trigram_index);
    assert_eq!(hist_res.hits.len(), 2);
    assert!(hist_res.hits.iter().any(|h| h.path == "src/only_around_42.rs"));
    assert!(hist_res.hits.iter().any(|h| h.line_text.contains("marker_seq_042")));

    // 4. Pending `Change` (`AtSelector::Change` & `AtSelector::KToZ`) and `WsRec` (`AtSelector::Ws`)
    let tip_rev_215 = prev_rev.unwrap();
    let mut pending_files = files.clone();
    pending_files.insert(
        "src/pending_feature.rs".into(),
        b"pub fn pending_feature_magic() {}\n".to_vec(),
    );
    let pending_tree = write_tree_from_map(&store, &pending_files);
    let pending_cid = ChangeId::new_v7();
    let pending_rev = commit_revision(
        &store,
        pending_tree,
        vec![tip_rev_215],
        pending_cid,
        "pending change",
    );

    // Store `ChangeMeta` record (`{0: [pending_rev], 1: "desc", 2: {0: "alice"}, 3: [], 5: Open(0)}`)
    let shard = default_ref_shard(repo, "change");
    let rb = repo.as_bytes();
    let mut cm_key = Vec::new();
    cm_key.push(shard);
    cm_key.extend_from_slice(&(rb.len() as u16).to_be_bytes());
    cm_key.extend_from_slice(rb);
    cm_key.extend_from_slice(pending_cid.as_bytes());
    let mut cm_val = IntKeyMap::new();
    cm_val.insert(
        0,
        CborValue::Array(vec![CborValue::bytes(pending_rev.as_bytes().as_slice())]),
    );
    cm_val.insert(1, CborValue::text("pending"));
    cm_val.insert(5, CborValue::uint(u64::from(ChangeStatus::Open.to_u8())));
    store
        .kv_put(KvPartition::ChangeMeta, &cm_key, &cm_val.encode().unwrap())
        .unwrap();

    let kz_prefix = &pending_cid.to_k_to_z()[..6];
    let kz_out = search_with_options(
        &store,
        &acls,
        "alice",
        repo,
        "pending_feature_magic",
        &AtSelector::KToZ(kz_prefix.to_owned()),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(kz_out.used_trigram_index);
    assert_eq!(kz_out.hits.len(), 1);
    assert_eq!(kz_out.hits[0].path, "src/pending_feature.rs");

    // Store `ws_rec` with uncommitted overlay bytes on top of `pending_rev`
    let mut ov_entry = IntKeyMap::new();
    ov_entry.insert(0, CborValue::uint(0)); // EntryKind::File
    ov_entry.insert(
        1,
        CborValue::bytes(b"pub fn ws_uncommitted_fn() {}\n".to_vec()),
    );
    let mut ws_map = IntKeyMap::new();
    ws_map.insert(0, CborValue::text(repo));
    ws_map.insert(1, CborValue::uint(0));
    ws_map.insert(2, CborValue::bytes(pending_cid.as_bytes().as_slice()));
    ws_map.insert(3, CborValue::bytes(pending_rev.as_bytes().as_slice()));
    ws_map.insert(
        5,
        CborValue::Map(vec![(
            CborValue::text("src/ws_only.rs"),
            ov_entry.into_value(),
        )]),
    );
    store
        .kv_put(KvPartition::WsRec, b"ws-agent-1", &ws_map.encode().unwrap())
        .unwrap();

    let ws_hits = search(
        &store,
        &acls,
        "alice",
        repo,
        "ws_uncommitted_fn|pending_feature_magic",
        &AtSelector::Ws("ws-agent-1".into()),
        None,
    )
    .unwrap();
    assert_eq!(ws_hits.len(), 2);

    // 5. Physical `wot purge` + `purge_trigram_blob` immediately removes purged blob hits!
    let secret_blob_id = WotObject::Blob(BlobObject::Inline(
        b"TOP_SECRET_CREDENTIAL_PURGE_ME\n".to_vec(),
    ))
    .object_id()
    .unwrap();
    assert_eq!(
        search(
            &store,
            &acls,
            "alice",
            repo,
            "TOP_SECRET_CREDENTIAL_PURGE_ME",
            &AtSelector::Main(215),
            None
        )
        .unwrap()
        .len(),
        1
    );
    store.purge_object(&secret_blob_id, 1, &[], 999).unwrap();
    purge_trigram_blob(&store, repo, &secret_blob_id).unwrap();
    assert!(
        search(
            &store,
            &acls,
            "alice",
            repo,
            "TOP_SECRET_CREDENTIAL_PURGE_ME",
            &AtSelector::Main(215),
            None
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn hidden_acl_paths_never_leak_in_total_counts_or_top_k_truncation() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "acl_vault";

    // Place 20 matching lines in `aaa_secrets/keys.rs` (sorts BEFORE `pub/` and `team/`!),
    // 4 matching lines in `mm_team/internal.rs`, and 5 matching lines in `zz_public/open.rs`.
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let secret_text: String = (1..=20)
        .map(|i| format!("const SHARED_NEEDLE_TOKEN_{i}: &str = \"secret\";\n"))
        .collect();
    let team_text: String = (1..=4)
        .map(|i| format!("const SHARED_NEEDLE_TOKEN_T{i}: &str = \"team\";\n"))
        .collect();
    let public_text: String = (1..=5)
        .map(|i| format!("const SHARED_NEEDLE_TOKEN_P{i}: &str = \"public\";\n"))
        .collect();

    files.insert("aaa_secrets/keys.rs".into(), secret_text.into_bytes());
    files.insert("mm_team/internal.rs".into(), team_text.into_bytes());
    files.insert("zz_public/open.rs".into(), public_text.into_bytes());

    // Land at `main@50` (delta before checkpoint) and `main@100` (persisted checkpoint),
    // so we test BOTH historical tree-scan (`main@50 < 100`) AND trigram checkpoint (`main@100`)!
    let tree_id = write_tree_from_map(&store, &files);
    let rev_50 = commit_revision(&store, tree_id, vec![], ChangeId::new_v7(), "land 50");
    put_main_seq_entry(&store, repo, 50, &rev_50, &tree_id, 50).unwrap();
    index_main_landing(&store, repo, 50, rev_50, None, &tree_id).unwrap();

    let rev_100 = commit_revision(&store, tree_id, vec![rev_50], ChangeId::new_v7(), "land 100");
    put_main_seq_entry(&store, repo, 100, &rev_100, &tree_id, 100).unwrap();
    index_main_landing(&store, repo, 100, rev_100, Some(&tree_id), &tree_id).unwrap();

    let mut acls = AclRules::default();
    acls.add_group("staff", ["alice", "bob"]);
    // Root rule: everyone (`alice`, `bob`, `charlie`) can read public paths by default under `""`,
    // overridden by longer prefixes `aaa_secrets` (`alice` only) and `mm_team` (`group:staff`),
    // while `unlisted_dir/` (if overridden to empty readers) is denied.
    acls.add_rule(repo, "", ["alice", "bob", "charlie"], ["alice"]);
    acls.add_rule(repo, "aaa_secrets/", ["alice"], ["alice"]);
    acls.add_rule(repo, "mm_team", ["group:staff"], ["group:staff"]);

    for (at_sel, expect_indexed) in [(AtSelector::Main(100), true), (AtSelector::Main(50), false)] {
        // 1. Alice sees all 29 matches; top-5 comes from `aaa_secrets/keys.rs`
        let alice_res = search_with_options(
            &store,
            &acls,
            "alice",
            repo,
            "SHARED_NEEDLE_TOKEN",
            &at_sel,
            None,
            Some(5),
            None,
        )
        .unwrap();
        assert_eq!(alice_res.used_trigram_index, expect_indexed);
        assert_eq!(alice_res.total_hits, 29);
        assert_eq!(alice_res.hits.len(), 5);
        assert!(alice_res.truncated);
        assert!(alice_res.hits.iter().all(|h| h.path == "aaa_secrets/keys.rs"));

        // 2. Bob (`group:staff`) CANNOT read `aaa_secrets/`:
        //    - `total_hits` MUST be `9` (`4 + 5`), NEVER `29`!
        //    - Top-5 `limit = Some(5)` MUST return 4 hits from `mm_team/internal.rs` + 1 hit from `zz_public/open.rs`
        //      (NOT 0 hits from truncating `aaa_secrets` first!).
        let bob_res = search_with_options(
            &store,
            &acls,
            "bob",
            repo,
            "SHARED_NEEDLE_TOKEN",
            &at_sel,
            None,
            Some(5),
            None,
        )
        .unwrap();
        assert_eq!(bob_res.total_hits, 9);
        assert_eq!(bob_res.hits.len(), 5);
        assert!(bob_res.truncated);
        assert!(bob_res.hits.iter().all(|h| h.path != "aaa_secrets/keys.rs"));
        assert_eq!(
            bob_res
                .hits
                .iter()
                .filter(|h| h.path == "mm_team/internal.rs")
                .count(),
            4
        );
        assert_eq!(
            bob_res
                .hits
                .iter()
                .filter(|h| h.path == "zz_public/open.rs")
                .count(),
            1
        );

        // 3. Charlie can ONLY read `zz_public/open.rs`:
        //    - `total_hits` MUST be `5`!
        //    - With `limit = Some(5)`, `hits.len() == 5` and `truncated == false`!
        //      (Proves zero side-channel leakage through `total_hits`, `truncated`, or missing top-K slots!)
        let charlie_res = search_with_options(
            &store,
            &acls,
            "charlie",
            repo,
            "SHARED_NEEDLE_TOKEN",
            &at_sel,
            None,
            Some(5),
            None,
        )
        .unwrap();
        assert_eq!(charlie_res.total_hits, 5);
        assert_eq!(charlie_res.hits.len(), 5);
        assert!(!charlie_res.truncated);
        assert!(charlie_res.hits.iter().all(|h| h.path == "zz_public/open.rs"));

        // 4. Delegated agent session acting for Alice, narrowed via `DelegationGrant` (`deny_prefixes = ["aaa_secrets", "mm_team"]`):
        //    Even though Alice's user ID can read `aaa_secrets`, her delegated agent session CANNOT,
        //    and MUST get the exact same 5-hit non-truncated result as Charlie!
        let alice_session = SessionContext {
            principal_kind: wot_model::PrincipalKind::User,
            user_id: "alice".into(),
            user_name: "Alice".into(),
            user_email: "alice@example.com".into(),
            via: Vec::new(),
            grant: DelegationGrant::full_user_grant(),
            expires_ns: 2_000_000_000_000,
            revoked: false,
            login_key_fp: [0; 32],
            login_ns: 1_000_000_000_000,
            hw_flags: 0,
        };
        let agent_session = alice_session
            .delegate(
                "agent-ro",
                &DelegationGrant {
                    repos: RepoScope::Allow(BTreeSet::from([repo.to_owned()])),
                    ro_prefixes: BTreeSet::from([String::new()]),
                    rw_prefixes: BTreeSet::new(),
                    deny_prefixes: BTreeSet::from(["aaa_secrets".into(), "mm_team".into()]),
                    cli_allow: None,
                    allow_owners_approval: false,
                },
                300,
                1_000_000_000_000,
            )
            .unwrap();

        let agent_res = search_with_options(
            &store,
            &acls,
            &agent_session,
            repo,
            "SHARED_NEEDLE_TOKEN",
            &at_sel,
            None,
            Some(5),
            None,
        )
        .unwrap();
        assert_eq!(agent_res.total_hits, 5);
        assert_eq!(agent_res.hits.len(), 5);
        assert!(!agent_res.truncated);
        assert_eq!(agent_res.hits, charlie_res.hits);
    }
}

#[test]
fn bounded_search_caps_limit_truncates_lines_and_early_stops() {
    use wot_search::{MAX_LINE_TEXT_BYTES, MAX_SEARCH_LIMIT, search_bounded};

    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "bounded-search";

    // Build 250 small files each matching `NEEDLE`, plus one > 12 KiB line file.
    let mut files = BTreeMap::new();
    for i in 0..250usize {
        files.insert(format!("f{i:03}.txt"), format!("NEEDLE_MATCH line {i}\n").into_bytes());
    }
    let long_line = format!("LONG_NEEDLE {}", "x".repeat(12_000));
    files.insert("z_long.txt".to_owned(), long_line.into_bytes());
    let tree_id = write_tree_from_map(&store, &files);
    let rev_id = commit_revision(&store, tree_id, vec![], ChangeId::new_v7(), "seed");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 1).unwrap();

    let mut acls = AclRules::default();
    acls.add_rule(repo, "", ["*"], ["*"]);

    // Asking for limit=500 clamps cleanly to MAX_SEARCH_LIMIT (200) and early-stops (`total_hits == 201`).
    let out = search_bounded(
        &store,
        &acls,
        "alice",
        repo,
        "NEEDLE_MATCH",
        &AtSelector::Main(1),
        None,
        Some(500),
        None,
    )
    .unwrap();
    assert_eq!(out.hits.len(), MAX_SEARCH_LIMIT);
    assert!(out.truncated);
    assert_eq!(out.total_hits, MAX_SEARCH_LIMIT + 1);

    // Matching line longer than 8 KiB is cleanly truncated with `...`.
    let long_out = search_bounded(
        &store,
        &acls,
        "alice",
        repo,
        "LONG_NEEDLE",
        &AtSelector::Main(1),
        None,
        Some(10),
        None,
    )
    .unwrap();
    assert_eq!(long_out.hits.len(), 1);
    assert!(long_out.hits[0].line_text.len() <= MAX_LINE_TEXT_BYTES + 3);
    assert!(long_out.hits[0].line_text.ends_with("..."));
}

#[test]
fn extended_path_globs_support_char_classes_braces_and_bounded_limits() {
    use wot_search::search_bounded;

    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "glob-repo";

    let mut files = BTreeMap::new();
    files.insert("Cargo.toml".into(), b"GLOB_NEEDLE root manifest\n".to_vec());
    files.insert("src/alpha.rs".into(), b"GLOB_NEEDLE alpha\n".to_vec());
    files.insert("src/beta.rs".into(), b"GLOB_NEEDLE beta\n".to_vec());
    files.insert("src/9num.rs".into(), b"GLOB_NEEDLE digit\n".to_vec());
    files.insert(
        "crates/core/src/mod_a.rs".into(),
        b"GLOB_NEEDLE core mod_a\n".to_vec(),
    );
    files.insert(
        "crates/core/Cargo.toml".into(),
        b"GLOB_NEEDLE core toml\n".to_vec(),
    );
    files.insert(
        "crates/web/src/view.ts".into(),
        b"GLOB_NEEDLE web ts\n".to_vec(),
    );

    let tree_id = write_tree_from_map(&store, &files);
    let rev_id = commit_revision(&store, tree_id, vec![], ChangeId::new_v7(), "glob seed");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 1).unwrap();
    wot_search::index_main_landing(&store, repo, 1, rev_id, None, &tree_id).unwrap();

    let mut acls = AclRules::default();
    acls.add_rule(repo, "", ["*"], ["*"]);

    // 1. Character class `[a-z]`: matches `src/alpha.rs` and `src/beta.rs`, excluding `src/9num.rs`.
    let cc = search_bounded(
        &store,
        &acls,
        "alice",
        repo,
        "GLOB_NEEDLE",
        &AtSelector::Main(1),
        Some(&["src/[a-z]*.rs".to_owned()]),
        Some(10),
        None,
    )
    .unwrap();
    let cc_paths: Vec<&str> = cc.hits.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(cc_paths, vec!["src/alpha.rs", "src/beta.rs"]);

    // 2. Brace alternation `{rs,toml}` + `**/`: matches all `.rs` and `.toml` files across depths, excluding `.ts`.
    let braces = search_bounded(
        &store,
        &acls,
        "alice",
        repo,
        "GLOB_NEEDLE",
        &AtSelector::Main(1),
        Some(&["**/*.{rs,toml}".to_owned()]),
        Some(10),
        None,
    )
    .unwrap();
    assert_eq!(braces.total_hits, 6);
    assert!(braces.hits.iter().all(|h| !h.path.ends_with(".ts")));

    // 3. Nested brace + char-class glob with bounded `limit = 1` early-stops cleanly inside `wot_search`.
    let nested_bounded = search_bounded(
        &store,
        &acls,
        "alice",
        repo,
        "GLOB_NEEDLE",
        &AtSelector::Main(1),
        Some(&["{src/[a-z]*.rs,crates/core/**/*.{rs,toml}}".to_owned()]),
        Some(2),
        None,
    )
    .unwrap();
    assert_eq!(nested_bounded.hits.len(), 2);
    assert!(nested_bounded.truncated);
}

#[test]
fn index_main_seq_prunes_retained_checkpoints_to_four() {
    use wot_search::{
        MAX_RETAINED_CHECKPOINTS, SUBKEY_DELTA_PREFIX, diff_trees_for_search, index_main_seq,
        read_checkpoint_meta, read_retained_checkpoint_history, search_bounded, trigram_key,
    };
    use wot_store::{KvPartition, StoreBackend, WriteBatch};

    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "ckpt-prune-repo";

    let mut batch = WriteBatch::new();
    let mut prev_tree: Option<wot_proto::ObjectId> = None;
    let mut prev_rev: Option<wot_proto::ObjectId> = None;

    // Stage 505 landings in a single WriteBatch (exercising both in-batch and checkpoint history pruning).
    for seq in 1..=505u64 {
        let mut files = BTreeMap::new();
        files.insert(
            "tracked.rs".to_owned(),
            format!("pub fn step_{seq}() {{ /* CKPT_COMMON_TOKEN */ }}\n").into_bytes(),
        );
        let tree_id = write_tree_from_map(&store, &files);
        let parents = prev_rev.into_iter().collect();
        let rev_id = commit_revision(&store, tree_id, parents, ChangeId::new_v7(), "step");
        put_main_seq_entry(&store, repo, seq, &rev_id, &tree_id, seq as i64).unwrap();

        let diff = diff_trees_for_search(&store, prev_tree.as_ref(), &tree_id).unwrap();
        index_main_seq(&store, &mut batch, repo, seq, rev_id, &tree_id, &diff).unwrap();
        prev_tree = Some(tree_id);
        prev_rev = Some(rev_id);
    }
    store.kv_write_batch(batch).unwrap();

    let history = read_retained_checkpoint_history(&store, repo).unwrap();
    assert_eq!(history.len(), MAX_RETAINED_CHECKPOINTS);
    let retained_seqs: Vec<u64> = history.iter().map(|m| m.checkpoint_seq).collect();
    assert_eq!(retained_seqs, vec![200, 300, 400, 500]);

    let latest = read_checkpoint_meta(&store, repo).unwrap().unwrap();
    assert_eq!(latest.checkpoint_seq, 500);

    let deltas = store
        .kv_prefix_scan(
            KvPartition::Derived,
            &trigram_key(repo, &[SUBKEY_DELTA_PREFIX]),
        )
        .unwrap();
    assert_eq!(deltas.len(), 5);

    let mut acls = AclRules::default();
    acls.add_rule(repo, "", ["*"], ["*"]);
    let hit = search_bounded(
        &store,
        &acls,
        "alice",
        repo,
        "step_505",
        &AtSelector::Main(505),
        None,
        Some(10),
        None,
    )
    .unwrap();
    assert!(hit.used_trigram_index);
    assert_eq!(hit.hits.len(), 1);
}
