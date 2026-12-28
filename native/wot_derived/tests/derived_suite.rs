//! Comprehensive verification suite for `wot_derived`:
//! 1. Ancestry (`kind = 0`): generation numbers, $O(\log N)$ binary lifting, diamond/octopus/criss-cross
//!    merge DAGs, and brute-force equivalence over random merge DAGs.
//! 2. Path history (`kind = 1`): single-parent `Revision.changed`, renames, AND 2-parent merge landings
//!    (including `allow_direct_push` `[external_H, prev_main]` parent order!).
//! 3. Blame (`kind = 2`): lazy `--first-parent` line attribution (multi-author, agent `ByChain` `via`,
//!    renames, merge landings), caching in `Derived`, and `purge_blame_cache`.
//! 4. `OWNERS` (`kind = 5`) + `.wot/config.toml` key-by-key layering +
//!    `config/acls.toml` longest-prefix, default-deny, and `acl_domain_hash`.
//! 5. Package graph (`kind = 4`): G3 root manifests (`Cargo.toml`, `pnpm-workspace.yaml`, `package.json`,
//!    `go.work`, `pyproject.toml`) + G5 lockfiles (`Cargo.lock`, `pnpm-lock.yaml`, `package-lock.json`,
//!    `yarn.lock`, `go.mod`/`go.sum`, `uv.lock`), `--affected` zero-false-negative verification, and
//!    minimal `Action.input_root` subtree pruning.
//! 6. SCIP symbol index (`kind = 6`, G8): Rust & TypeScript AST/lexical symbol indexer + standard
//!    `.scip` binary protobuf wire-format ingestion + `symbols(repo, name, at)`.
//! 7. Atomic `derive_step` across 105 landings (crossing `main@100` trigram checkpoint) +
//!    `wait_for_derived_seq` (`derive_fence_timeout_ms = 250`).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;

use tempfile::tempdir;
use wot_derived::{
    AclConfig, AutoApprovePolicy, DERIVE_FENCE_TIMEOUT_MS, DERIVED_KIND_TRIGRAM, DeriveFenceStatus,
    MAX_BLAME_RANGE_LINES, OwnersMap, PackageAdapter, PackageGraph, RepoConfig, ScipRevIndex,
    SymbolKind, SymbolRecord, SymbolRole, blame_at_main_seq, blame_cache_key,
    compute_affected_checks, compute_minimal_input_root, derive_step, derived_key,
    encode_scip_protobuf_bytes, get_derived_seq, get_path_history, index_revision_ancestry,
    ingest_scip_binary_for_rev, is_ancestor, load_or_build_scip_index, merge_base, merge_bases,
    parse_check_toml, purge_blame_cache, put_main_seq_entry, read_ancestry_record, read_owners_map,
    read_pkg_graph, read_ratified_checks_at_main_tip, scip_file_shard_key, scip_index_key,
    scip_manifest_key, scip_symbol_shard_key, slice_blame_lines, symbols, symbols_with_acl,
    wait_for_derived_seq,
};
use wot_model::{
    BlobObject, ByChain, ChangeId, ChangedEntry, ChangedOp, DelegationGrant, EntryId, EntryKind,
    PrincipalKind, ProtectedPathMatcher, Provenance, RevisionObject, SessionContext, Timestamps,
    TreeEntry, TreeObject, ViaEntry, WotObject,
};
use wot_proto::{AtSelector, ObjectId};
use wot_store::{KvPartition, LooseStore, StoreBackend};

// ── Test Tree & Revision Helpers ────────────────────────────────────────────

fn store_tree(store: &dyn StoreBackend, files: &BTreeMap<String, Vec<u8>>) -> ObjectId {
    enum Node {
        File(Vec<u8>),
        Dir(BTreeMap<String, Node>),
    }

    fn insert(dir: &mut BTreeMap<String, Node>, parts: &[&str], bytes: Vec<u8>) {
        if parts.len() == 1 {
            dir.insert(parts[0].to_owned(), Node::File(bytes));
        } else {
            let sub = dir
                .entry(parts[0].to_owned())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            if let Node::Dir(m) = sub {
                insert(m, &parts[1..], bytes);
            }
        }
    }

    fn persist(store: &dyn StoreBackend, dir: BTreeMap<String, Node>) -> (ObjectId, u64) {
        let mut entries = Vec::new();
        let mut total = 0u64;
        for (name, node) in dir {
            match node {
                Node::File(data) => {
                    let sz = data.len() as u64;
                    let bid = store
                        .put_model_object(&WotObject::Blob(BlobObject::Inline(data)))
                        .unwrap();
                    entries.push(TreeEntry {
                        name: name.into_bytes(),
                        kind: EntryKind::File,
                        id: EntryId::Wot(bid),
                        size: sz,
                    });
                    total += sz;
                }
                Node::Dir(sub) => {
                    let (sid, ssz) = persist(store, sub);
                    entries.push(TreeEntry {
                        name: name.into_bytes(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sid),
                        size: ssz,
                    });
                    total += ssz;
                }
            }
        }
        let t = TreeObject::new(entries, None).unwrap();
        (store.put_model_object(&WotObject::Tree(t)).unwrap(), total)
    }

    let mut root = BTreeMap::new();
    for (p, b) in files {
        let parts: Vec<&str> = p.split('/').collect();
        insert(&mut root, &parts, b.clone());
    }
    persist(store, root).0
}

fn store_rev(
    store: &dyn StoreBackend,
    tree: ObjectId,
    parents: Vec<ObjectId>,
    changed: Vec<ChangedEntry>,
    by: ByChain,
    desc: &str,
) -> ObjectId {
    let rev = RevisionObject {
        tree,
        parents,
        changed,
        change_id: ChangeId::new_v7(),
        description: desc.to_owned(),
        by,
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

fn empty_tree(store: &dyn StoreBackend) -> ObjectId {
    store_tree(store, &BTreeMap::new())
}

// ── 1. Ancestry & Merge-Base Across Linear Chains & Merge DAGs ──────────────

#[test]
fn ancestry_binary_lifting_and_criss_cross_merge_dag_equivalence() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "dag_repo";
    let et = empty_tree(&store);
    let alice = ByChain::user("alice", "Alice", "alice@example.com");

    // 1. 600-commit pure linear spine to exercise deep power-of-2 skip pointers (`2^0 .. 2^9 = 512`)
    let mut spine = Vec::with_capacity(600);
    for i in 0..600usize {
        let parents = if i == 0 {
            vec![]
        } else {
            vec![spine[i - 1]]
        };
        let r = store_rev(&store, et, parents, vec![], alice.clone(), &format!("c{i}"));
        spine.push(r);
    }
    let tip_rec = index_revision_ancestry(&store, repo, spine[599], Some(600)).unwrap();
    assert_eq!(tip_rec.generation, 600);
    assert!(tip_rec.first_parent_skips.len() >= 10); // 2^9 = 512 <= 599
    assert!(is_ancestor(&store, repo, &spine[0], &spine[599]).unwrap());
    assert!(is_ancestor(&store, repo, &spine[321], &spine[599]).unwrap());
    assert!(!is_ancestor(&store, repo, &spine[599], &spine[321]).unwrap());
    assert_eq!(
        merge_base(&store, repo, &spine[150], &spine[450]).unwrap(),
        Some(spine[150])
    );

    // Branch off `spine[250]` and verify pure-linear `merge_base` against `spine[599]`
    let mut side = spine[250];
    for k in 0..45 {
        side = store_rev(&store, et, vec![side], vec![], alice.clone(), &format!("s{k}"));
    }
    index_revision_ancestry(&store, repo, side, None).unwrap();
    assert_eq!(
        merge_base(&store, repo, &side, &spine[599]).unwrap(),
        Some(spine[250])
    );

    // 2. Criss-cross merge DAG:
    //    R -> A1, R -> B1
    //    M1 = merge(A1, B1), M2 = merge(B1, A1)
    //    Maximal LCAs of (M1, M2) MUST be `{A1, B1}` (dominated `R` MUST be pruned!)
    let root = spine[100];
    let a1 = store_rev(&store, et, vec![root], vec![], alice.clone(), "A1");
    let b1 = store_rev(&store, et, vec![root], vec![], alice.clone(), "B1");
    let m1 = store_rev(&store, et, vec![a1, b1], vec![], alice.clone(), "M1");
    let m2 = store_rev(&store, et, vec![b1, a1], vec![], alice.clone(), "M2");
    index_revision_ancestry(&store, repo, m1, None).unwrap();
    index_revision_ancestry(&store, repo, m2, None).unwrap();

    let lcas = merge_bases(&store, repo, &m1, &m2).unwrap();
    let lca_set: BTreeSet<ObjectId> = lcas.into_iter().collect();
    assert_eq!(lca_set, BTreeSet::from([a1, b1]));
    assert!(!lca_set.contains(&root));

    // 3. Random DAG brute-force equivalence across 60 random DAG topologies (1..3 parents per node)
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for dag_idx in 0..60usize {
        let sub_repo = format!("rand_dag_{dag_idx}");
        let n_nodes = 28usize;
        let mut nodes: Vec<ObjectId> = Vec::with_capacity(n_nodes);
        let mut parent_map: BTreeMap<ObjectId, Vec<ObjectId>> = BTreeMap::new();

        for idx in 0..n_nodes {
            let p_count = if idx == 0 {
                0
            } else {
                ((next_u64() % 3) + 1) as usize
            };
            let mut ps = Vec::new();
            for _ in 0..p_count {
                let cand = nodes[(next_u64() as usize) % idx];
                if !ps.contains(&cand) {
                    ps.push(cand);
                }
            }
            let id = store_rev(
                &store,
                et,
                ps.clone(),
                vec![],
                alice.clone(),
                &format!("d{dag_idx}_n{idx}"),
            );
            parent_map.insert(id, ps);
            nodes.push(id);
            index_revision_ancestry(&store, &sub_repo, id, None).unwrap();
        }

        // Brute-force ancestor closures
        let mut anc_sets: BTreeMap<ObjectId, HashSet<ObjectId>> = BTreeMap::new();
        for &u in &nodes {
            let mut vis = HashSet::new();
            let mut q = VecDeque::from([u]);
            vis.insert(u);
            while let Some(cur) = q.pop_front() {
                for &p in &parent_map[&cur] {
                    if vis.insert(p) {
                        q.push_back(p);
                    }
                }
            }
            anc_sets.insert(u, vis);
        }

        // Verify `is_ancestor` & `merge_bases` on sampled pairs
        for _ in 0..25 {
            let x = nodes[(next_u64() as usize) % n_nodes];
            let y = nodes[(next_u64() as usize) % n_nodes];

            let expected_anc = anc_sets[&y].contains(&x);
            assert_eq!(
                is_ancestor(&store, &sub_repo, &x, &y).unwrap(),
                expected_anc
            );

            // Brute-force maximal common ancestors: common ancestors C such that no other common ancestor D != C has C in anc(D)
            let common: Vec<ObjectId> = anc_sets[&x]
                .intersection(&anc_sets[&y])
                .copied()
                .collect();
            let mut expected_maximal: BTreeSet<ObjectId> = BTreeSet::new();
            for &c in &common {
                let dominated = common.iter().any(|&d| d != c && anc_sets[&d].contains(&c));
                if !dominated {
                    expected_maximal.insert(c);
                }
            }

            let actual_maximal: BTreeSet<ObjectId> = merge_bases(&store, &sub_repo, &x, &y)
                .unwrap()
                .into_iter()
                .collect();
            assert_eq!(
                actual_maximal, expected_maximal,
                "LCA mismatch on {sub_repo}"
            );
        }
    }
}

// ── 2. Path History (2-Parent Merges) & 3. Blame (`--first-parent`) ─────────

#[test]
fn path_history_two_parent_merges_and_blame_first_parent_attribution() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "hist_blame";

    let alice = ByChain::user("alice", "Alice", "alice@example.com");
    let bob_agent = ByChain {
        user_id: "bob".into(),
        via: vec![ViaEntry {
            kind: PrincipalKind::AgentSession,
            id: "sess-99".into(),
        }],
        name: "Bob".into(),
        email: "bob@example.com".into(),
    };
    let carol = ByChain::user("carol", "Carol", "carol@example.com");

    // `main@1` (Alice): initializes `src/calc.rs` (3 lines) and `src/stable.rs`
    let mut f1 = BTreeMap::new();
    f1.insert(
        "src/calc.rs".into(),
        b"fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n".to_vec(),
    );
    f1.insert("src/stable.rs".into(), b"pub const V: u32 = 1;\n".to_vec());
    let t1 = store_tree(&store, &f1);
    let r1 = store_rev(
        &store,
        t1,
        vec![],
        vec![
            ChangedEntry {
                path: b"src/calc.rs".to_vec(),
                op: ChangedOp::Add,
                new_kind: None,
                new_id: None,
                old_kind: None,
                old_path: None,
            },
            ChangedEntry {
                path: b"src/stable.rs".to_vec(),
                op: ChangedOp::Add,
                new_kind: None,
                new_id: None,
                old_kind: None,
                old_path: None,
            },
        ],
        alice.clone(),
        "main@1",
    );
    put_main_seq_entry(&store, repo, 1, &r1, &t1, 100).unwrap();

    // `main@2` (Bob's agent `sess-99`): modifies line 2 of `src/calc.rs` and appends `sub`
    let mut f2 = f1.clone();
    f2.insert(
        "src/calc.rs".into(),
        b"fn add(a: i32, b: i32) -> i32 {\n    a.saturating_add(b)\n}\nfn sub(a: i32, b: i32) -> i32 {\n    a - b\n}\n"
            .to_vec(),
    );
    let t2 = store_tree(&store, &f2);
    let r2 = store_rev(
        &store,
        t2,
        vec![r1],
        vec![ChangedEntry {
            path: b"src/calc.rs".to_vec(),
            op: ChangedOp::Mod,
            new_kind: None,
            new_id: None,
            old_kind: None,
            old_path: None,
        }],
        bob_agent.clone(),
        "main@2",
    );
    put_main_seq_entry(&store, repo, 2, &r2, &t2, 200).unwrap();

    // `main@3` (Carol): renames `src/calc.rs` -> `src/math.rs` and edits line 5 (`a.saturating_sub(b)`)
    let mut f3 = f2.clone();
    f3.remove("src/calc.rs");
    f3.insert(
        "src/math.rs".into(),
        b"fn add(a: i32, b: i32) -> i32 {\n    a.saturating_add(b)\n}\nfn sub(a: i32, b: i32) -> i32 {\n    a.saturating_sub(b)\n}\n"
            .to_vec(),
    );
    let t3 = store_tree(&store, &f3);
    let r3 = store_rev(
        &store,
        t3,
        vec![r2],
        vec![ChangedEntry {
            path: b"src/math.rs".to_vec(),
            op: ChangedOp::Rename,
            new_kind: None,
            new_id: None,
            old_kind: None,
            old_path: Some(b"src/calc.rs".to_vec()),
        }],
        carol.clone(),
        "main@3",
    );
    put_main_seq_entry(&store, repo, 3, &r3, &t3, 300).unwrap();

    // External direct push commit `H` (off `r1`, NOT on `main_seq`) adds `src/from_direct_push.rs`!
    // Per §12 line 631 (`allow_direct_push`), `main@4` is a 2-parent merge with `parents = [H, r3]`
    // where `Revision.changed` (relative to `parents[0] = H`) only listed `src/math.rs`!
    // Diffing against BOTH parents MUST record BOTH `src/from_direct_push.rs` AND `src/math.rs`
    // at `main@4`, while `src/stable.rs` (identical in `H`, `r3`, and `r4`) stays `[1]`!
    let mut fh = f1.clone();
    fh.insert(
        "src/from_direct_push.rs".into(),
        b"pub fn external_host_push() {}\n".to_vec(),
    );
    let th = store_tree(&store, &fh);
    let rh = store_rev(&store, th, vec![r1], vec![], alice.clone(), "host push H");

    let mut f4 = f3.clone();
    f4.insert(
        "src/from_direct_push.rs".into(),
        b"pub fn external_host_push() {}\n".to_vec(),
    );
    let t4 = store_tree(&store, &f4);
    let r4 = store_rev(
        &store,
        t4,
        vec![r3, rh], // parent 1 = `r3` (`main@3`, for `--first-parent` linear main), parent 2 = `rh`
        vec![],       // intentionally empty `changed` to prove merge tree-diff against BOTH parents!
        carol.clone(),
        "main@4 merge",
    );
    put_main_seq_entry(&store, repo, 4, &r4, &t4, 400).unwrap();

    derive_step(&store, repo, 4).unwrap();
    assert_eq!(get_derived_seq(&store, repo).unwrap(), 4);

    // Verify 2-parent merge path history
    assert_eq!(get_path_history(&store, repo, "src/stable.rs").unwrap(), vec![1]);
    assert_eq!(get_path_history(&store, repo, "src/calc.rs").unwrap(), vec![1, 2, 3, 4]);
    assert_eq!(get_path_history(&store, repo, "src/math.rs").unwrap(), vec![3, 4]);
    assert_eq!(
        get_path_history(&store, repo, "src/from_direct_push.rs").unwrap(),
        vec![4]
    );

    // Verify `--first-parent` line blame on `src/math.rs` at `main@4` (following rename `src/calc.rs -> src/math.rs`!)
    let blame = blame_at_main_seq(&store, repo, "src/math.rs", 4).unwrap();
    assert_eq!(blame.len(), 6);
    // Line 1 (`fn add...`) & Line 3 (`}`) came from Alice at `main@1`!
    assert_eq!(blame[0].line_no, 1);
    assert_eq!(blame[0].main_seq, 1);
    assert_eq!(blame[0].rev_id, r1);
    assert_eq!(blame[0].by_chain, alice);
    assert_eq!(blame[2].main_seq, 1);

    // Line 2 (`a.saturating_add(b)`), Line 4 (`fn sub...`), Line 6 (`}`) came from Bob's agent at `main@2`!
    assert_eq!(blame[1].main_seq, 2);
    assert_eq!(blame[1].rev_id, r2);
    assert_eq!(blame[1].by_chain, bob_agent);
    assert_eq!(blame[3].main_seq, 2);
    assert_eq!(blame[5].main_seq, 2);

    // Line 5 (`a.saturating_sub(b)`) came from Carol at `main@3`!
    assert_eq!(blame[4].main_seq, 3);
    assert_eq!(blame[4].rev_id, r3);
    assert_eq!(blame[4].by_chain, carol);

    // Verify `src/from_direct_push.rs` brought in by 2-parent merge `main@4` (first parent `r3` lacked it)
    // is attributed under `--first-parent` to `main@4`!
    let merge_file_blame =
        blame_at_main_seq(&store, repo, "src/from_direct_push.rs", 4).unwrap();
    assert_eq!(merge_file_blame.len(), 1);
    assert_eq!(merge_file_blame[0].main_seq, 4);
    assert_eq!(merge_file_blame[0].rev_id, r4);

    // Verify blame was cached in `KvPartition::Derived` (`kind = 2`) and `purge_blame_cache` deletes it!
    assert!(
        store
            .kv_get(
                KvPartition::Derived,
                &blame_cache_key(repo, "src/math.rs", 4)
            )
            .unwrap()
            .is_some()
    );
    let cached_again = blame_at_main_seq(&store, repo, "src/math.rs", 4).unwrap();
    assert_eq!(cached_again, blame);
    assert_eq!(purge_blame_cache(&store, repo, Some("src/math.rs")).unwrap(), 1);
    assert!(
        store
            .kv_get(
                KvPartition::Derived,
                &blame_cache_key(repo, "src/math.rs", 4)
            )
            .unwrap()
            .is_none()
    );
}

// ── 4. `OWNERS`, `.wot/config.toml` Config, and `acls.toml` ─────────────────

#[test]
fn owners_prefix_tree_wot_config_and_acl_domain_hash() {
    let base_toml = r#"
[workspace]
scratch_paths = ["target/", "node_modules/"]
keep_ignored = [".env.example"]
protected_paths = ["infra/prod/**"]
warm_seed = "cargo check"

[access]
auto_approve_if = "checks_pass"
self_approve = true
hardware_key_for_owner_actions = false

[checks]
landing_mode = "train"
registry_allowlist = ["https://crates.io"]
"#;
    let override_toml = r#"
warm_seed = "cargo build --locked"
protected_paths = ["certs/*.pem"]
disk_budget = "16GiB"

[access]
self_approve = false
"#;
    let layered = RepoConfig::from_toml_layers(Some(base_toml), Some(override_toml)).unwrap();
    assert_eq!(layered.workspace.scratch_paths, vec!["target/", "node_modules/"]);
    assert_eq!(layered.workspace.keep_ignored, vec![".env.example"]);
    assert_eq!(layered.workspace.warm_seed.as_deref(), Some("cargo build --locked"));
    assert_eq!(layered.workspace.protected_paths, vec!["certs/*.pem"]);
    assert_eq!(layered.workspace.disk_budget.as_deref(), Some("16GiB"));
    assert_eq!(layered.access.auto_approve_if, AutoApprovePolicy::ChecksPass);
    assert!(!layered.access.self_approve);

    let mut files: BTreeMap<String, String> = BTreeMap::new();
    files.insert(
        ".wot/config.toml".into(),
        r#"
warm_seed = "cargo build --locked"
protected_paths = ["certs/*.pem"]
disk_budget = "16GiB"

[workspace]
scratch_paths = ["target/", "node_modules/"]
keep_ignored = [".env.example"]

[access]
auto_approve_if = "checks_pass"
self_approve = false
hardware_key_for_owner_actions = false

[checks]
landing_mode = "train"
registry_allowlist = ["https://crates.io"]
"#
        .into(),
    );

    files.insert(
        "OWNERS".into(),
        r#"
inherit = true
owners = ["alice", "group:leads"]
"#
        .into(),
    );
    files.insert(
        "apps/OWNERS".into(),
        r#"
inherit = true
owners = ["bob"]
auto_approve_if = "coordinator"
"#
        .into(),
    );
    files.insert(
        "apps/vault/OWNERS".into(),
        r#"
inherit = false
owners = ["dave"]
auto_approve_if = "none"
self_approve = true
"#
        .into(),
    );

    let owners_map = OwnersMap::build_from_file_map(&files).unwrap();

    // Key-by-key precedence assertions
    assert_eq!(
        owners_map.config.workspace.scratch_paths,
        vec!["target/", "node_modules/"]
    );
    assert_eq!(owners_map.config.workspace.keep_ignored, vec![".env.example"]);
    assert_eq!(
        owners_map.config.workspace.warm_seed.as_deref(),
        Some("cargo build --locked")
    );
    assert_eq!(
        owners_map.config.workspace.protected_paths,
        vec!["certs/*.pem"]
    );
    assert_eq!(
        owners_map.config.workspace.disk_budget.as_deref(),
        Some("16GiB")
    );
    assert_eq!(
        owners_map.config.access.auto_approve_if,
        AutoApprovePolicy::ChecksPass
    );
    assert!(!owners_map.config.access.self_approve);
    assert_eq!(owners_map.config.checks.landing_mode, "train");

    let mut groups = BTreeMap::new();
    groups.insert("leads".into(), BTreeSet::from(["carol".into()]));

    // Root owner check (`alice` + `carol` via `group:leads`)
    assert!(owners_map.is_root_owner("alice", Some(&groups), &[]));
    assert!(owners_map.is_root_owner("carol", Some(&groups), &[]));
    assert!(!owners_map.is_root_owner("bob", Some(&groups), &[]));

    // Inherited directory `apps/api/lib.rs` -> `{alice, carol, bob}`, `auto_approve_if = Coordinator`, `self_approve = false`
    let api_dec = owners_map
        .resolve("apps/api/lib.rs", Some(&groups), &[])
        .unwrap();
    assert_eq!(
        api_dec.required_approvers,
        BTreeSet::from(["alice".into(), "bob".into(), "carol".into()])
    );
    assert_eq!(api_dec.auto_approve_if, AutoApprovePolicy::Coordinator);
    assert!(!api_dec.self_approve);
    assert!(!api_dec.is_protected);

    // Non-inherited directory `apps/vault/key.rs` (`inherit = false`) -> `{dave}` ONLY!
    let vault_dec = owners_map
        .resolve("apps/vault/key.rs", Some(&groups), &[])
        .unwrap();
    assert_eq!(
        vault_dec.required_approvers,
        BTreeSet::from(["dave".into()])
    );
    assert_eq!(vault_dec.auto_approve_if, AutoApprovePolicy::None);
    assert!(vault_dec.self_approve);

    // Protected files (`.wot/checks/test.toml`, `certs/prod.pem`) ALWAYS force `auto_approve_if = None`!
    let chk_dec = owners_map
        .resolve(".wot/checks/test.toml", Some(&groups), &[])
        .unwrap();
    assert!(chk_dec.is_protected);
    assert!(chk_dec.requires_root_owner);
    assert_eq!(chk_dec.auto_approve_if, AutoApprovePolicy::None);
    assert_eq!(
        chk_dec.required_approvers,
        BTreeSet::from(["alice".into(), "carol".into()])
    );

    let cert_dec = owners_map
        .resolve("certs/prod.pem", Some(&groups), &[])
        .unwrap();
    assert!(cert_dec.is_protected);
    assert_eq!(cert_dec.auto_approve_if, AutoApprovePolicy::None);

    // Brain-owner fallback when a repository has NO root `OWNERS` file (§9.1)
    let empty_owners = OwnersMap::build_from_file_map(&BTreeMap::new()).unwrap();
    assert!(empty_owners.is_root_owner("brain_admin", None, &["brain_admin".into()]));

    // `config/acls.toml`: longest matching `path_prefix`, default-deny when rules exist, `acl_domain_hash`
    let acl_toml = r#"
[groups]
core = ["alice", "bob"]

[[repos.wot.rules]]
path_prefix = "src/"
read = ["group:core", "charlie"]
write = ["group:core"]

[[repos.wot.rules]]
path_prefix = "src/secrets/"
read = ["alice"]
write = ["alice"]
"#;
    let acls = AclConfig::parse_toml(acl_toml).unwrap();

    // Longest-prefix wins: `src/secrets/token.rs` matches `src/secrets/` (`alice` only), NOT `src/`!
    assert!(acls.can_read("wot", "alice", "src/secrets/token.rs"));
    assert!(!acls.can_read("wot", "bob", "src/secrets/token.rs"));
    assert!(acls.can_read("wot", "bob", "src/lib.rs"));
    assert!(acls.can_read("wot", "charlie", "src/lib.rs"));
    assert!(!acls.can_write("wot", "charlie", "src/lib.rs"));
    // Component boundary check: `src_other/file.rs` does NOT match `src/` -> default-deny (`false`)!
    assert!(!acls.can_read("wot", "alice", "src_other/file.rs"));
    assert!(!acls.can_read("wot", "alice", "README.md"));
    // Repo with NO configured rules defaults to allow
    assert!(acls.can_read("open_repo", "charlie", "README.md"));

    // Agent session protected-path write denial even when root user `alice` has write ACL
    let alice_sess = SessionContext {
        principal_kind: PrincipalKind::User,
        user_id: "alice".into(),
        user_name: "Alice".into(),
        user_email: "alice@example.com".into(),
        via: Vec::new(),
        grant: DelegationGrant::full_user_grant(),
        expires_ns: 9_000_000_000_000,
        revoked: false,
        login_key_fp: [0; 32],
        login_ns: 1_000_000_000_000,
        hw_flags: 0,
    };
    let agent_sess = alice_sess
        .delegate(
            "s1",
            &DelegationGrant {
                allow_owners_approval: false,
                ..DelegationGrant::full_user_grant()
            },
            300,
            1_000_000_000_000,
        )
        .unwrap();
    let matcher = ProtectedPathMatcher::default();
    assert!(!acls.can_session_write("wot", &agent_sess, "src/OWNERS", &matcher));
    assert!(acls.can_session_write("wot", &alice_sess, "src/OWNERS", &matcher));

    // `acl_domain_hash` properties
    let h_epoch1 = acls.acl_domain_hash("wot", 1, "src");
    let h_epoch2 = acls.acl_domain_hash("wot", 2, "src");
    assert_ne!(h_epoch1, h_epoch2);

    // Adding an unrelated rule outside `"docs/"` does not perturb `"docs/"`'s domain hash,
    // while changing `[groups].core` DOES change `"src"`'s domain hash!
    let mut acls_mod = acls.clone();
    acls_mod
        .groups
        .get_mut("core")
        .unwrap()
        .insert("dave".into());
    assert_ne!(acls_mod.acl_domain_hash("wot", 1, "src"), h_epoch1);
}

// ── 5. Package Graph (G3 Manifests + G5 Lockfiles, `--affected` 0 False Negatives, Minimal `input_root`) ─

#[test]
fn pkg_graph_all_ecosystems_lockfiles_zero_false_negatives_and_minimal_input_root() {
    let mut base_files: BTreeMap<String, String> = BTreeMap::new();

    // 1. Cargo workspace (`core -> mid -> app`, plus independent `cli`) + `Cargo.lock`
    base_files.insert(
        "Cargo.toml".into(),
        r#"
[workspace]
members = ["crates/*"]

[workspace.dependencies]
core_lib = { path = "crates/core_lib" }
mid_lib = { path = "crates/mid_lib" }
serde = "1.0"
ratatui = "0.30"
"#
        .into(),
    );
    base_files.insert(
        "crates/core_lib/Cargo.toml".into(),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde.workspace = true\n".into(),
    );
    base_files.insert("crates/core_lib/src/lib.rs".into(), "pub fn core() {}\n".into());
    base_files.insert(
        "crates/mid_lib/Cargo.toml".into(),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore_lib.workspace = true\n".into(),
    );
    base_files.insert("crates/mid_lib/src/lib.rs".into(), "pub fn mid() {}\n".into());
    base_files.insert(
        "crates/app_srv/Cargo.toml".into(),
        "[package]\nname = \"app_srv\"\nversion = \"0.1.0\"\n\n[dependencies]\nmid_lib.workspace = true\n".into(),
    );
    base_files.insert("crates/app_srv/src/main.rs".into(), "fn main() {}\n".into());
    base_files.insert(
        "crates/tui_only/Cargo.toml".into(),
        "[package]\nname = \"tui_only\"\nversion = \"0.1.0\"\n\n[dependencies]\nratatui.workspace = true\n".into(),
    );
    base_files.insert("crates/tui_only/src/lib.rs".into(), "pub fn ui() {}\n".into());
    base_files.insert(
        "Cargo.lock".into(),
        r#"
[[package]]
name = "core_lib"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "mid_lib"
version = "0.1.0"
dependencies = ["core_lib"]

[[package]]
name = "app_srv"
version = "0.1.0"
dependencies = ["mid_lib"]

[[package]]
name = "tui_only"
version = "0.1.0"
dependencies = ["ratatui"]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa111"
dependencies = ["serde_derive"]

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbb222"

[[package]]
name = "ratatui"
version = "0.30.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ccc333"
"#
        .into(),
    );

    // 2. pnpm workspace (`pnpm-workspace.yaml` + `package.json` + `pnpm-lock.yaml`)
    base_files.insert(
        "pnpm-workspace.yaml".into(),
        "packages:\n  - 'web/*'\n".into(),
    );
    base_files.insert(
        "web/ui/package.json".into(),
        r#"{"name": "@wot/ui", "version": "1.0.0", "dependencies": {"zod": "^3.22.0"}}"#.into(),
    );
    base_files.insert(
        "web/portal/package.json".into(),
        r#"{"name": "@wot/portal", "version": "1.0.0", "dependencies": {"@wot/ui": "workspace:*"}}"#.into(),
    );
    base_files.insert(
        "pnpm-lock.yaml".into(),
        r#"
lockfileVersion: '9.0'
importers:
  web/ui:
    dependencies:
      zod:
        specifier: ^3.22.0
        version: 3.22.4
  web/portal:
    dependencies:
      '@wot/ui':
        specifier: workspace:*
        version: link:../ui
packages:
  zod@3.22.4:
    resolution: {integrity: sha512-zodOld}
"#
        .into(),
    );

    // 3. Go workspace (`go.work` + `go.mod` + `go.sum`)
    base_files.insert("go.work".into(), "go 1.23\nuse (\n    ./go/pkg_a\n    ./go/svc_b\n)\n".into());
    base_files.insert(
        "go/pkg_a/go.mod".into(),
        "module example.com/pkg_a\ngo 1.23\nrequire golang.org/x/sys v0.20.0\n".into(),
    );
    base_files.insert(
        "go/svc_b/go.mod".into(),
        "module example.com/svc_b\ngo 1.23\nrequire example.com/pkg_a v0.0.0\nreplace example.com/pkg_a => ../pkg_a\n".into(),
    );
    base_files.insert(
        "go.sum".into(),
        "golang.org/x/sys v0.20.0 h1:oldhash=\n".into(),
    );

    // 4. Python / `uv` workspace (`pyproject.toml` + `uv.lock`)
    base_files.insert(
        "pyproject.toml".into(),
        "[tool.uv.workspace]\nmembers = [\"py/*\"]\n".into(),
    );
    base_files.insert(
        "py/common_py/pyproject.toml".into(),
        "[project]\nname = \"common_py\"\nversion = \"0.1.0\"\ndependencies = [\"pydantic>=2.0\"]\n".into(),
    );
    base_files.insert(
        "py/worker_py/pyproject.toml".into(),
        "[project]\nname = \"worker-py\"\nversion = \"0.1.0\"\ndependencies = [\"common-py\"]\n\n[tool.uv.sources]\ncommon-py = { workspace = true }\n".into(),
    );
    base_files.insert(
        "uv.lock".into(),
        r#"
version = 1

[[package]]
name = "common-py"
version = "0.1.0"
source = { editable = "py/common_py" }
dependencies = [{ name = "pydantic" }]

[[package]]
name = "worker-py"
version = "0.1.0"
source = { editable = "py/worker_py" }
dependencies = [{ name = "common-py" }]

[[package]]
name = "pydantic"
version = "2.7.0"
source = { registry = "https://pypi.org/simple" }
sdist = { hash = "sha256:pydanticOld" }
"#
        .into(),
    );

    let base_graph = PackageGraph::build_from_file_map(&base_files).unwrap();

    // Also test npm `package-lock.json` and Yarn `yarn.lock` parsers independently!
    let mut npm_files = BTreeMap::new();
    npm_files.insert(
        "package.json".into(),
        r#"{"name": "root", "workspaces": ["pkgs/*"]}"#.into(),
    );
    npm_files.insert(
        "pkgs/lib/package.json".into(),
        r#"{"name": "@n/lib", "dependencies": {"chalk": "^5.0.0"}}"#.into(),
    );
    npm_files.insert(
        "pkgs/cli/package.json".into(),
        r#"{"name": "@n/cli", "dependencies": {"@n/lib": "1.0.0"}}"#.into(),
    );
    npm_files.insert(
        "package-lock.json".into(),
        r#"{
          "name": "root",
          "lockfileVersion": 3,
          "packages": {
            "pkgs/lib": { "name": "@n/lib", "dependencies": { "chalk": "^5.0.0" } },
            "pkgs/cli": { "name": "@n/cli", "dependencies": { "@n/lib": "1.0.0" } },
            "node_modules/@n/lib": { "resolved": "pkgs/lib", "link": true },
            "node_modules/chalk": { "version": "5.3.0", "integrity": "sha512-chalk1" }
          }
        }"#
        .into(),
    );
    let npm_graph = PackageGraph::build_from_file_map(&npm_files).unwrap();
    assert_eq!(npm_graph.packages["js:@n/cli@pkgs/cli"].adapter, PackageAdapter::Npm);
    assert!(
        npm_graph.packages["js:@n/cli@pkgs/cli"]
            .workspace_deps
            .contains("js:@n/lib@pkgs/lib")
    );
    assert!(
        npm_graph.packages["js:@n/cli@pkgs/cli"]
            .external_deps
            .contains("js:chalk")
    );

    let mut yarn_files = BTreeMap::new();
    yarn_files.insert(
        "package.json".into(),
        r#"{"name": "yroot", "workspaces": {"packages": ["packages/*"]}}"#.into(),
    );
    yarn_files.insert(
        "packages/a/package.json".into(),
        r#"{"name": "@y/a", "dependencies": {"lodash": "^4.17.0"}}"#.into(),
    );
    yarn_files.insert(
        "packages/b/package.json".into(),
        r#"{"name": "@y/b", "dependencies": {"@y/a": "workspace:*"}}"#.into(),
    );
    yarn_files.insert(
        "yarn.lock".into(),
        "\"@y/b@workspace:packages/b\":\n  version: 0.0.0-use.local\n  dependencies:\n    \"@y/a\": \"workspace:*\"\n\n\"lodash@^4.17.0\":\n  version \"4.17.21\"\n  integrity sha512-lodash\n"
            .into(),
    );
    let yarn_graph = PackageGraph::build_from_file_map(&yarn_files).unwrap();
    assert_eq!(yarn_graph.packages["js:@y/b@packages/b"].adapter, PackageAdapter::Yarn);
    assert!(
        yarn_graph.packages["js:@y/b@packages/b"]
            .workspace_deps
            .contains("js:@y/a@packages/a")
    );

    // Declare ratified checks across ALL 4 ecosystems!
    let checks = vec![
        parse_check_toml(
            r#"
name = "cargo-app"
kind = "test"
cmd = ["cargo", "test", "-p", "app_srv"]
inputs = ["crates/app_srv/**", "Cargo.lock"]
package_adapter = "cargo"
"#,
        )
        .unwrap(),
        parse_check_toml(
            r#"
name = "cargo-tui"
kind = "test"
cmd = ["cargo", "test", "-p", "tui_only"]
inputs = ["crates/tui_only/**", "Cargo.lock"]
package_adapter = "cargo"
"#,
        )
        .unwrap(),
        parse_check_toml(
            r#"
name = "pnpm-portal"
kind = "build"
cmd = ["pnpm", "--filter", "@wot/portal", "build"]
inputs = ["web/portal/**", "pnpm-lock.yaml"]
package_adapter = "pnpm"
"#,
        )
        .unwrap(),
        parse_check_toml(
            r#"
name = "go-svc-b"
kind = "test"
cmd = ["go", "test", "./go/svc_b/..."]
inputs = ["go/svc_b/**", "go.sum"]
package_adapter = "go"
"#,
        )
        .unwrap(),
        parse_check_toml(
            r#"
name = "uv-worker"
kind = "test"
cmd = ["uv", "run", "--package", "worker-py", "pytest"]
inputs = ["py/worker_py/**", "uv.lock"]
package_adapter = "uv"
"#,
        )
        .unwrap(),
    ];

    // Scenario A: Edit `crates/core_lib/src/lib.rs` (2 hops below `app_srv` via `mid_lib`)
    // MUST trigger `cargo-app` (0 false negatives!), and NOT `cargo-tui` / `pnpm-portal` / `go-svc-b` / `uv-worker`!
    let plan_a = compute_affected_checks(
        Some(&base_graph),
        &base_graph,
        &checks,
        &["crates/core_lib/src/lib.rs".into()],
    )
    .unwrap();
    let names_a: Vec<&str> = plan_a.affected_checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names_a, vec!["cargo-app"]);

    // Scenario B: Transitive external lockfile bump (`serde_derive` checksum changes in `Cargo.lock`,
    // where `app_srv -> mid_lib -> core_lib -> serde -> serde_derive`, while `tui_only -> ratatui` is untouched!)
    let mut bumped_files = base_files.clone();
    bumped_files.insert(
        "Cargo.lock".into(),
        base_files["Cargo.lock"].replace("bbb222", "bbb999_updated"),
    );
    let bumped_graph = PackageGraph::build_from_file_map(&bumped_files).unwrap();
    let plan_b = compute_affected_checks(
        Some(&base_graph),
        &bumped_graph,
        &checks,
        &["Cargo.lock".into()],
    )
    .unwrap();
    let names_b: Vec<&str> = plan_b.affected_checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names_b, vec!["cargo-app"]);

    // Scenario C: Edit `web/ui/index.ts`, `go/pkg_a/a.go`, and `uv.lock` (`pydantic` hash bump)
    let mut multi_files = base_files.clone();
    multi_files.insert(
        "uv.lock".into(),
        base_files["uv.lock"].replace("pydanticOld", "pydanticNew"),
    );
    let multi_graph = PackageGraph::build_from_file_map(&multi_files).unwrap();
    let plan_c = compute_affected_checks(
        Some(&base_graph),
        &multi_graph,
        &checks,
        &[
            "web/ui/index.ts".into(),
            "go/pkg_a/a.go".into(),
            "uv.lock".into(),
        ],
    )
    .unwrap();
    let names_c: BTreeSet<&str> = plan_c.affected_checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names_c,
        BTreeSet::from(["pnpm-portal", "go-svc-b", "uv-worker"])
    );

    // Scenario D: Exhaustive zero-false-negative check across every single package file & lockfile!
    // Ground-truth oracle: if package P is edited, every check whose transitive forward closure contains P MUST be in `affected_checks`!
    let check_closures: Vec<(&str, BTreeSet<String>)> = vec![
        (
            "cargo-app",
            base_graph.transitive_forward_workspace_deps(&BTreeSet::from([
                "cargo:app_srv@crates/app_srv".into(),
            ])),
        ),
        (
            "cargo-tui",
            base_graph.transitive_forward_workspace_deps(&BTreeSet::from([
                "cargo:tui_only@crates/tui_only".into(),
            ])),
        ),
        (
            "pnpm-portal",
            base_graph.transitive_forward_workspace_deps(&BTreeSet::from([
                "js:@wot/portal@web/portal".into(),
            ])),
        ),
        (
            "go-svc-b",
            base_graph.transitive_forward_workspace_deps(&BTreeSet::from([
                "go:example.com/svc_b@go/svc_b".into(),
            ])),
        ),
        (
            "uv-worker",
            base_graph.transitive_forward_workspace_deps(&BTreeSet::from([
                "uv:worker-py@py/worker_py".into(),
            ])),
        ),
    ];
    for pkg in base_graph.packages.values() {
        let probe_edit = format!("{}/edited_file.txt", pkg.dir);
        let plan = compute_affected_checks(
            Some(&base_graph),
            &base_graph,
            &checks,
            std::slice::from_ref(&probe_edit),
        )
        .unwrap();
        let got: BTreeSet<&str> = plan.affected_checks.iter().map(|c| c.name.as_str()).collect();
        for (chk_name, closure) in &check_closures {
            if closure.contains(&pkg.id) {
                assert!(
                    got.contains(chk_name),
                    "FALSE NEGATIVE: editing `{probe_edit}` ({}) failed to trigger `{chk_name}`!",
                    pkg.id
                );
            }
        }
    }

    // Scenario E: Minimal `Action.input_root` subtree invariance to unrelated package edits!
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let byte_map_1: BTreeMap<String, Vec<u8>> = base_files
        .iter()
        .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
        .collect();
    let full_tree_1 = store_tree(&store, &byte_map_1);
    let min_root_1 =
        compute_minimal_input_root(&store, &full_tree_1, &base_graph, &checks[0]).unwrap();

    // Edit `crates/tui_only/src/lib.rs` AND `web/portal/app.ts` (unrelated to `cargo-app`!)
    let mut byte_map_2 = byte_map_1.clone();
    byte_map_2.insert(
        "crates/tui_only/src/lib.rs".into(),
        b"pub fn completely_rewritten_tui() {}\n".to_vec(),
    );
    byte_map_2.insert("web/portal/app.ts".into(), b"export const x = 42;\n".to_vec());
    let full_tree_2 = store_tree(&store, &byte_map_2);
    assert_ne!(full_tree_1, full_tree_2);
    let min_root_2 =
        compute_minimal_input_root(&store, &full_tree_2, &base_graph, &checks[0]).unwrap();
    assert_eq!(
        min_root_1, min_root_2,
        "minimal input_root for `cargo-app` MUST stay identical when unrelated sibling packages change!"
    );

    // Edit `crates/core_lib/src/lib.rs` (transitive dependency of `cargo-app`!) -> `input_root` MUST change!
    let mut byte_map_3 = byte_map_2.clone();
    byte_map_3.insert(
        "crates/core_lib/src/lib.rs".into(),
        b"pub fn core_modified() {}\n".to_vec(),
    );
    let full_tree_3 = store_tree(&store, &byte_map_3);
    let min_root_3 =
        compute_minimal_input_root(&store, &full_tree_3, &base_graph, &checks[0]).unwrap();
    assert_ne!(min_root_1, min_root_3);
}

// ── 6. SCIP Symbol Index (`kind = 6`, G8: Rust, TypeScript & `.scip` Binary) ─

#[test]
fn scip_rust_typescript_and_protobuf_binary_symbol_lookup() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "scip_repo";

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        "src/engine.rs".into(),
        br##"
/* Nested /* struct IgnoredCommentStruct {} */ block comment */
const FAKE_RAW: &str = r#"struct IgnoredRawStringStruct {}"#;

pub struct QueryEngine<'a> {
    pub label: &'a str,
}

impl<'a> QueryEngine<'a> {
    pub fn execute_plan(&self) -> bool {
        true
    }
}
"##
        .to_vec(),
    );
    files.insert(
        "src/caller.rs".into(),
        br#"
use crate::engine::QueryEngine;

pub fn run_caller() {
    let eng = QueryEngine { label: "ok" };
    let _ = eng.execute_plan();
}
"#
        .to_vec(),
    );
    files.insert(
        "web/client.ts".into(),
        br#"
// interface FakeCommentInterface {}
export interface SearchClient {
    runQuery(q: string): Promise<number>;
}

export class HttpSearchClient implements SearchClient {
    async runQuery(q: string): Promise<number> {
        return q.length;
    }
}

export function createClient(): SearchClient {
    return new HttpSearchClient();
}
"#
        .to_vec(),
    );
    files.insert(
        "secrets/hidden.rs".into(),
        b"pub struct QueryEngine {}\n".to_vec(),
    );

    let tree_id = store_tree(&store, &files);
    let rev_id = store_rev(
        &store,
        tree_id,
        vec![],
        vec![],
        ByChain::user("alice", "Alice", "alice@example.com"),
        "scip test",
    );
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    // 1. Rust `QueryEngine` definition + cross-file references (ignoring comments, lifetimes `'a`, and raw strings!)
    let qe_hits = symbols(&store, repo, "QueryEngine", &AtSelector::Main(1)).unwrap();
    assert!(
        qe_hits
            .iter()
            .any(|r| r.role == SymbolRole::Definition
                && r.kind == SymbolKind::Struct
                && r.path == "src/engine.rs")
    );
    assert!(
        qe_hits
            .iter()
            .any(|r| r.role == SymbolRole::Reference && r.path == "src/caller.rs")
    );
    assert!(
        symbols(&store, repo, "IgnoredCommentStruct", &AtSelector::Main(1))
            .unwrap()
            .is_empty()
    );
    assert!(
        symbols(&store, repo, "IgnoredRawStringStruct", &AtSelector::Main(1))
            .unwrap()
            .is_empty()
    );

    // 2. TypeScript `SearchClient` interface & `HttpSearchClient` class + references
    let ts_hits = symbols(&store, repo, "SearchClient", &AtSelector::Main(1)).unwrap();
    assert_eq!(ts_hits[0].role, SymbolRole::Definition);
    assert_eq!(ts_hits[0].kind, SymbolKind::Interface);
    assert!(ts_hits.iter().filter(|r| r.role == SymbolRole::Reference).count() >= 2);

    // 3. ACL-filtered `symbols_with_acl` hides `secrets/hidden.rs`!
    let acls = AclConfig::parse_toml(
        r#"
[[repos.scip_repo.rules]]
path_prefix = "src/"
read = ["bob"]
write = ["bob"]

[[repos.scip_repo.rules]]
path_prefix = "secrets/"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();
    let bob_qe =
        symbols_with_acl(&store, Some(&acls), "bob", repo, "QueryEngine", &AtSelector::Main(1))
            .unwrap();
    assert!(bob_qe.iter().all(|r| !r.path.starts_with("secrets/")));

    // 4. Standard `.scip` binary protobuf ingestion (`scip.proto` wire format)
    let external_scip = ScipRevIndex {
        records: vec![
            SymbolRecord {
                name: "ExternalProtoSym".into(),
                symbol: "rust-analyzer cargo ext 1.0.0 ExternalProtoSym#".into(),
                role: SymbolRole::Definition,
                kind: SymbolKind::Struct,
                path: "src/proto_gen.rs".into(),
                line: 10,
                column: 5,
                end_line: 10,
                end_column: 21,
                language: "rust".into(),
            },
            SymbolRecord {
                name: "ExternalProtoSym".into(),
                symbol: "rust-analyzer cargo ext 1.0.0 ExternalProtoSym#".into(),
                role: SymbolRole::Reference,
                kind: SymbolKind::Struct,
                path: "src/caller.rs".into(),
                line: 4,
                column: 9,
                end_line: 4,
                end_column: 25,
                language: "rust".into(),
            },
        ],
    };
    let scip_proto_bytes = encode_scip_protobuf_bytes(&external_scip);
    ingest_scip_binary_for_rev(&store, repo, &rev_id, &scip_proto_bytes).unwrap();

    let proto_hits = symbols(&store, repo, "ExternalProtoSym", &AtSelector::Rev(rev_id)).unwrap();
    assert_eq!(proto_hits.len(), 2);
    assert_eq!(proto_hits[0].role, SymbolRole::Definition);
    assert_eq!(proto_hits[0].line, 10);
    assert_eq!(proto_hits[1].role, SymbolRole::Reference);
}

// ── 7. End-to-End `derive_step` (105 Landings + Checkpoint) & `wait_for_derived_seq` Fence ─

#[test]
fn atomic_derive_step_105_landings_ratified_checks_and_fence_helper() {
    let tmp = tempdir().unwrap();
    let store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let repo = "e2e_derive";
    let alice = ByChain::user("alice", "Alice", "alice@example.com");

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        "OWNERS".into(),
        b"owners = [\"alice\"]\nself_approve = true\n".to_vec(),
    );
    files.insert(
        "Cargo.toml".into(),
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n".to_vec(),
    );
    files.insert(
        ".wot/checks/demo-test.toml".into(),
        b"name = \"demo-test\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\ninputs = [\"src/**\"]\npackage_adapter = \"cargo\"\n"
            .to_vec(),
    );

    let mut prev_rev = None;
    for seq in 1..=105u64 {
        let path = format!("src/mod_{:03}.rs", seq % 20);
        files.insert(
            path.clone(),
            format!("pub fn step_{seq}() {{ println!(\"step {seq}\"); }}\n").into_bytes(),
        );
        let tree_id = store_tree(store.as_ref(), &files);
        let rev_id = store_rev(
            store.as_ref(),
            tree_id,
            prev_rev.into_iter().collect(),
            vec![ChangedEntry {
                path: path.into_bytes(),
                op: ChangedOp::Mod,
                new_kind: None,
                new_id: None,
                old_kind: None,
                old_path: None,
            }],
            alice.clone(),
            &format!("land {seq}"),
        );
        put_main_seq_entry(store.as_ref(), repo, seq, &rev_id, &tree_id, seq as i64).unwrap();
        prev_rev = Some(rev_id);
    }

    // Before `derive_step`, fence times out cleanly when `derived_seq == 0 < 5`
    assert_eq!(
        wait_for_derived_seq(store.as_ref(), repo, 5, 10).unwrap(),
        DeriveFenceStatus::TimedOut {
            current_seq: 0,
            target_seq: 5
        }
    );

    // Spawn background thread advancing `derive_step` while foreground waits on `DERIVE_FENCE_TIMEOUT_MS = 250`
    let bg_store = Arc::clone(&store);
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(15));
        derive_step(bg_store.as_ref(), repo, 105).unwrap()
    });

    let fence = wait_for_derived_seq(store.as_ref(), repo, 105, DERIVE_FENCE_TIMEOUT_MS).unwrap();
    assert_eq!(handle.join().unwrap(), 105);
    assert_eq!(fence, DeriveFenceStatus::Ready { derived_seq: 105 });

    // Verify all derived kinds were populated atomically:
    // - `kind = 0` ancestry at `main@105` has `generation == 105`
    let tip_rev = prev_rev.unwrap();
    let anc = read_ancestry_record(store.as_ref(), repo, &tip_rev)
        .unwrap()
        .unwrap();
    assert_eq!(anc.generation, 105);
    assert_eq!(anc.main_seq, Some(105));

    // - `kind = 3` trigram checkpoint at `main@100` (`0x00`) + deltas `101..=105` (`0x03|*`) exist,
    //   and stale deltas `1..=100` were pruned at checkpoint `main@100`!
    assert!(
        store
            .kv_get(
                KvPartition::Derived,
                &derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x00])
            )
            .unwrap()
            .is_some()
    );
    let delta_entries = store
        .kv_prefix_scan(
            KvPartition::Derived,
            &derived_key(repo, DERIVED_KIND_TRIGRAM, &[0x03]),
        )
        .unwrap();
    assert_eq!(delta_entries.len(), 5); // exact deltas 101, 102, 103, 104, 105!

    // - `kind = 4` `pkg_graph` & ratified `main@tip` checks
    let pg = read_pkg_graph(store.as_ref(), repo).unwrap().unwrap();
    assert!(pg.packages.contains_key("cargo:demo@"));
    let ratified = read_ratified_checks_at_main_tip(store.as_ref(), repo).unwrap();
    assert_eq!(ratified.len(), 1);
    assert_eq!(ratified[0].name, "demo-test");

    // - `kind = 5` `owners_map`
    let om = read_owners_map(store.as_ref(), repo).unwrap().unwrap();
    assert!(om.is_root_owner("alice", None, &[]));
}

#[test]
fn blame_cache_stores_no_plaintext_and_respects_purge_invariants() {
    let dir = tempdir().unwrap();
    let store = wot_store::FjallPackStore::open(dir.path()).unwrap();
    let repo = "blame-purge";
    let alice = ByChain::user("alice", "Alice", "alice@wot.test");

    let secret_line = "TOP_SECRET_LINE_NEVER_IN_FJALL";
    let t1 = store_tree(
        &store,
        &BTreeMap::from([(
            "secret.txt".into(),
            format!("header\n{secret_line}\n").into_bytes(),
        )]),
    );
    let r1 = store_rev(&store, t1, vec![], vec![], alice.clone(), "m1");
    put_main_seq_entry(&store, repo, 1, &r1, &t1, 10).unwrap();

    let t2 = store_tree(
        &store,
        &BTreeMap::from([(
            "secret.txt".into(),
            format!("header\n{secret_line}\nfooter\n").into_bytes(),
        )]),
    );
    let r2 = store_rev(
        &store,
        t2,
        vec![r1],
        vec![ChangedEntry {
            path: b"secret.txt".to_vec(),
            op: ChangedOp::Mod,
            new_kind: None,
            new_id: None,
            old_kind: None,
            old_path: None,
        }],
        alice,
        "m2",
    );
    put_main_seq_entry(&store, repo, 2, &r2, &t2, 20).unwrap();

    // Populate blame cache at main@2.
    let blame2 = blame_at_main_seq(&store, repo, "secret.txt", 2).unwrap();
    assert_eq!(blame2.len(), 3);
    assert_eq!(blame2[1].main_seq, 1);
    assert_eq!(blame2[2].main_seq, 2);

    // Raw cached CBOR value in `KvPartition::Derived` must contain ZERO plaintext substrings.
    let cached_raw = store
        .kv_get(
            KvPartition::Derived,
            &blame_cache_key(repo, "secret.txt", 2),
        )
        .unwrap()
        .unwrap();
    assert!(
        !cached_raw
            .windows(secret_line.len())
            .any(|w| w == secret_line.as_bytes()),
        "cached blame entry leaked plaintext into fjall!"
    );

    // Purge only ancestor blob at main@1 while cache misses at uncached main@2 copy:
    let tree1_obj = match store.get_model_object(&t1).unwrap() {
        WotObject::Tree(t) => t,
        _ => unreachable!(),
    };
    let EntryId::Wot(blob1_id) = tree1_obj.entries[0].id else {
        unreachable!();
    };
    store.purge_blob_with_chunks(&blob1_id, 100).unwrap();
    purge_blame_cache(&store, repo, Some("secret.txt")).unwrap();
    // Uncached walk from main@2 (whose blob2 is NOT purged) halts gracefully at purged ancestor.
    let after_ancestor_purge = blame_at_main_seq(&store, repo, "secret.txt", 2).unwrap();
    assert_eq!(after_ancestor_purge.len(), 3);

    // Purge target blob at main@2 (WITHOUT clearing blame cache) -> cache hit MUST still fail closed with Purged!
    let tree2_obj = match store.get_model_object(&t2).unwrap() {
        WotObject::Tree(t) => t,
        _ => unreachable!(),
    };
    let EntryId::Wot(blob2_id) = tree2_obj.entries[0].id else {
        unreachable!();
    };
    store.purge_blob_with_chunks(&blob2_id, 200).unwrap();
    assert!(matches!(
        blame_at_main_seq(&store, repo, "secret.txt", 2),
        Err(wot_derived::DerivedError::Store(wot_store::StoreError::Purged(_)))
    ));
}

#[test]
fn phase3_sharded_scip_with_v030_fallback_and_blame_range_cap_enforced() {
    let dir = tempdir().unwrap();
    let store = wot_store::FjallPackStore::open(dir.path()).unwrap();
    let repo = "scale-repo";
    let by = ByChain::user("alice", "Alice", "alice@example.com");

    // 1. Build a revision with Rust sources in both `pub/` and `secret/`, plus 20-line file for blame slicing.
    let pub_rs = b"pub fn open_symbol() -> u32 { 1 }\npub struct PublicType;\n".to_vec();
    let sec_rs = b"pub fn open_symbol() -> u32 { 2 }\n".to_vec();
    let multi_lines: Vec<u8> = (1..=20).map(|i| format!("line {i}\n")).collect::<String>().into_bytes();
    let root_tree = store_tree(
        &store,
        &BTreeMap::from([
            ("lines.txt".to_owned(), multi_lines),
            ("pub/mod.rs".to_owned(), pub_rs),
            ("secret/mod.rs".to_owned(), sec_rs),
        ]),
    );
    let rev_id = store_rev(&store, root_tree, vec![], vec![], by, "scip & blame");
    put_main_seq_entry(&store, repo, 1, &rev_id, &root_tree, 100).unwrap();

    // 2. Verify unified symbol indexing caches pathless `kind = 8 / 0x01` `BlobFragment`s and writes ZERO legacy `kind = 6` rows.
    let idx = load_or_build_scip_index(&store, repo, &rev_id).unwrap();
    assert!(idx.records.len() >= 3);
    assert!(store.kv_get(KvPartition::Derived, &scip_manifest_key(repo, &rev_id)).unwrap().is_none());
    assert!(store.kv_get(KvPartition::Derived, &scip_file_shard_key(repo, &rev_id, "pub/mod.rs")).unwrap().is_none());
    assert!(store.kv_get(KvPartition::Derived, &scip_symbol_shard_key(repo, &rev_id, "open_symbol")).unwrap().is_none());
    assert!(store.kv_get(KvPartition::Derived, &scip_index_key(repo, &rev_id)).unwrap().is_none());
    let cg_frags = store
        .kv_prefix_scan(
            KvPartition::Derived,
            &wot_derived::derived_key(repo, wot_derived::DERIVED_KIND_CODE_GRAPH, &[0x01]),
        )
        .unwrap();
    assert!(cg_frags.len() >= 2);

    // Verify ACL filtering on sharded O(1) symbol lookup!
    let acls = AclConfig::parse_toml(
        r#"
[[repos.scale-repo.rules]]
path_prefix = "pub/"
read = ["bob"]
write = ["bob"]

[[repos.scale-repo.rules]]
path_prefix = "secret/"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();
    let bob_hits = symbols_with_acl(&store, Some(&acls), "bob", repo, "open_symbol", &AtSelector::Main(1)).unwrap();
    assert_eq!(bob_hits.len(), 1);
    assert_eq!(bob_hits[0].path, "pub/mod.rs");

    // 3. Verify blame range slicing & span limits.
    let all_blame = blame_at_main_seq(&store, repo, "lines.txt", 1).unwrap();
    let sliced = slice_blame_lines(all_blame.clone(), Some(5), Some(8)).unwrap();
    assert_eq!(sliced.len(), 4);
    assert_eq!(sliced[0].line_no, 5);
    assert_eq!(sliced[3].line_no, 8);
    assert!(matches!(
        slice_blame_lines(all_blame.clone(), Some(1), Some(MAX_BLAME_RANGE_LINES + 1)),
        Err(wot_derived::DerivedError::LimitExceeded(_))
    ));
    assert!(matches!(
        slice_blame_lines(all_blame, Some(0), Some(2)),
        Err(wot_derived::DerivedError::ConfigParse(_))
    ));
}

#[test]
fn repo_config_validates_glob_scratch_paths_and_rejects_malformed() {
    let valid = RepoConfig::from_toml_layers(
        Some(
            r#"
[workspace]
scratch_paths = ["target/", "tools/*/target/", "formal/harnesses/*/target/"]
"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(valid.workspace.scratch_paths.len(), 3);

    for bad in [
        r#"[workspace]
scratch_paths = ["tools/[unclosed/target/"]"#,
        r#"[workspace]
scratch_paths = ["../escape"]"#,
        r#"[workspace]
scratch_paths = [".wot/"]"#,
    ] {
        assert!(
            matches!(
                RepoConfig::from_toml_layers(Some(bad), None),
                Err(wot_derived::DerivedError::ConfigParse(_))
            ),
            "expected config parse error for:\n{bad}"
        );
    }
}

#[test]
fn centralized_derived_kind_constants_and_read_only_scip_no_writes() {
    assert_eq!(wot_derived::DERIVED_KIND_CHECK_RUNS, 7);
    assert_eq!(wot_derived::DERIVED_KIND_CODE_GRAPH, 8);

    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "ro_scip_repo";
    let by = ByChain::user("alice", "Alice", "alice@example.com");
    let tree_id = store_tree(
        &store,
        &BTreeMap::from([(
            "src/lib.rs".to_owned(),
            b"pub struct ReadOnlyStruct {}\n".to_vec(),
        )]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], by, "init");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    let ro_idx =
        wot_derived::load_or_build_scip_index_with_mode(&store, repo, &rev_id, true).unwrap();
    assert_eq!(ro_idx.query("ReadOnlyStruct").len(), 1);
    assert!(
        store
            .kv_get(KvPartition::Derived, &scip_manifest_key(repo, &rev_id))
            .unwrap()
            .is_none(),
        "read_only SCIP build must never persist manifest or shards to Derived"
    );
    assert!(
        store
            .kv_prefix_scan(KvPartition::Derived, &wot_derived::derived_key(repo, 6, &[]))
            .unwrap()
            .is_empty(),
        "read_only SCIP evaluation must leave zero kind=6 KV entries"
    );

    let ro_hits = wot_derived::symbols_with_filter(
        &store,
        repo,
        "ReadOnlyStruct",
        &AtSelector::Main(1),
        None,
        true,
    )
    .unwrap();
    assert_eq!(ro_hits.len(), 1);
    assert!(
        store
            .kv_prefix_scan(KvPartition::Derived, &wot_derived::derived_key(repo, 6, &[]))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn scip_pre_counting_acl_zero_leak_and_multi_def_disambiguation() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "acl_zero_leak";
    let by = ByChain::user("alice", "Alice", "alice@example.com");

    let tree_id = store_tree(
        &store,
        &BTreeMap::from([
            (
                "secret/b.rs".to_owned(),
                b"pub struct HiddenOnlyVault {}\npub fn secret_call() {}\n".to_vec(),
            ),
            (
                "public/a.rs".to_owned(),
                b"pub fn entry() {\n    let _x: HiddenOnlyVault;\n    secret_call();\n}\n"
                    .to_vec(),
            ),
            (
                "crates/alpha/src/lib.rs".to_owned(),
                b"pub fn parse() -> u32 { 1 }\npub fn local_alpha() -> u32 { parse() }\n".to_vec(),
            ),
            (
                "crates/beta/src/lib.rs".to_owned(),
                b"pub fn parse() -> u32 { 2 }\npub fn local_beta() -> u32 { parse() }\n".to_vec(),
            ),
            (
                "crates/gamma/src/lib.rs".to_owned(),
                b"pub fn run_all() -> u32 { beta::parse() + parse() }\n".to_vec(),
            ),
        ]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], by, "acl + multi-def");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    let acls = AclConfig::parse_toml(
        r#"
[[repos.acl_zero_leak.rules]]
path_prefix = "public/"
read = ["bob", "alice"]
write = ["alice"]

[[repos.acl_zero_leak.rules]]
path_prefix = "crates/"
read = ["bob", "alice"]
write = ["alice"]

[[repos.acl_zero_leak.rules]]
path_prefix = "secret/"
read = ["alice"]
write = ["alice"]
"#,
    )
    .unwrap();

    // 1. Cold query by restricted user `bob` BEFORE `alice`:
    //    - `HiddenOnlyVault` type annotation in `public/a.rs` must NOT resolve to `secret/b.rs`
    //      (0 hits because `HiddenOnlyVault` is not a call/import external token).
    //    - `secret_call()` in `public/a.rs` remains an unresolved external call (`wot rust external ...`,
    //      `SymbolKind::Unknown`), leaking neither `secret/b.rs`'s path nor its `SymbolId`/`SymbolKind`.
    //    - Restricted build must NOT poison the shared revision cache!
    let bob_vault_cold = symbols_with_acl(
        &store,
        Some(&acls),
        "bob",
        repo,
        "HiddenOnlyVault",
        &AtSelector::Main(1),
    )
    .unwrap();
    assert!(bob_vault_cold.is_empty(), "got {bob_vault_cold:?}");

    let bob_call_cold = symbols_with_acl(
        &store,
        Some(&acls),
        "bob",
        repo,
        "secret_call",
        &AtSelector::Main(1),
    )
    .unwrap();
    assert_eq!(bob_call_cold.len(), 1);
    assert_eq!(bob_call_cold[0].path, "public/a.rs");
    assert_eq!(bob_call_cold[0].symbol, "wot rust external secret_call#");
    assert_eq!(bob_call_cold[0].kind, SymbolKind::Unknown);
    assert!(
        store
            .kv_prefix_scan(
                KvPartition::Derived,
                &wot_derived::derived_key(repo, wot_derived::DERIVED_KIND_CODE_GRAPH, &[0x01]),
            )
            .unwrap()
            .is_empty(),
        "restricted caller must not persist a partial fragment cache"
    );

    // 2. Unrestricted query populates `kind = 8 / 0x01` fragment cache (with zero `kind = 6` writes);
    //    `alice` sees `secret/b.rs` definition + linked reference.
    let alice_vault =
        symbols_with_acl(&store, Some(&acls), "alice", repo, "HiddenOnlyVault", &AtSelector::Main(1))
            .unwrap();
    assert_eq!(alice_vault.len(), 2);
    assert!(alice_vault.iter().any(|r| r.path == "secret/b.rs" && r.role == SymbolRole::Definition));
    assert!(
        store
            .kv_get(KvPartition::Derived, &scip_manifest_key(repo, &rev_id))
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .kv_prefix_scan(
                KvPartition::Derived,
                &wot_derived::derived_key(repo, wot_derived::DERIVED_KIND_CODE_GRAPH, &[0x01]),
            )
            .unwrap()
            .is_empty()
    );

    // 3. Warm query by `bob` AFTER cache is populated STILL leaks zero `secret/b.rs` metadata!
    let bob_vault_warm = symbols_with_acl(
        &store,
        Some(&acls),
        "bob",
        repo,
        "HiddenOnlyVault",
        &AtSelector::Main(1),
    )
    .unwrap();
    assert!(bob_vault_warm.is_empty(), "warm cache leaked: {bob_vault_warm:?}");

    let bob_call_warm = symbols_with_acl(
        &store,
        Some(&acls),
        "bob",
        repo,
        "secret_call",
        &AtSelector::Main(1),
    )
    .unwrap();
    assert_eq!(bob_call_warm.len(), 1);
    assert_eq!(bob_call_warm[0].symbol, "wot rust external secret_call#");
    assert_eq!(bob_call_warm[0].kind, SymbolKind::Unknown);
    assert!(!bob_call_warm[0].symbol.contains("secret/b.rs"));

    // 4. Multi-definition disambiguation (`parse` in alpha vs beta vs gamma):
    let parse_hits = symbols(&store, repo, "parse", &AtSelector::Main(1)).unwrap();
    let beta_self_ref = parse_hits
        .iter()
        .find(|r| r.role == SymbolRole::Reference && r.path == "crates/beta/src/lib.rs")
        .expect("beta self ref");
    assert_eq!(
        beta_self_ref.symbol,
        "wot rust crates/beta/src/lib.rs parse().",
        "same-file call in beta must resolve to beta, not first-wins alpha"
    );

    let gamma_refs: Vec<&SymbolRecord> = parse_hits
        .iter()
        .filter(|r| r.role == SymbolRole::Reference && r.path == "crates/gamma/src/lib.rs")
        .collect();
    assert_eq!(gamma_refs.len(), 2);
    assert!(
        gamma_refs
            .iter()
            .any(|r| r.symbol == "wot rust crates/beta/src/lib.rs parse()."),
        "qualified beta::parse() must resolve to beta: {gamma_refs:?}"
    );
    assert!(
        gamma_refs
            .iter()
            .any(|r| r.symbol == "wot rust ambiguous parse#"),
        "unqualified parse() across two modules must remain ambiguous, not pick alpha: {gamma_refs:?}"
    );
}

#[test]
fn scip_ws_rec_dirty_overlay_resolves_live_edits_and_deletions_without_store_writes() {
    use wot_model::{CborValue, IntKeyMap};

    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "ws_overlay_scip";
    let by = ByChain::user("alice", "Alice", "alice@example.com");

    let tree_id = store_tree(
        &store,
        &BTreeMap::from([
            ("src/lib.rs".to_owned(), b"pub fn committed_old_fn() {}\n".to_vec()),
            ("src/gone.rs".to_owned(), b"pub struct DeletedBaseStruct {}\n".to_vec()),
        ]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], by, "base");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    let mut mod_entry = IntKeyMap::new();
    mod_entry.insert(0, CborValue::uint(0));
    mod_entry.insert(
        1,
        CborValue::bytes(b"pub fn dirty_live_fn() {}\n".to_vec()),
    );
    let mut del_entry = IntKeyMap::new();
    del_entry.insert(0, CborValue::uint(255));
    let mut add_ts = IntKeyMap::new();
    add_ts.insert(0, CborValue::uint(0));
    add_ts.insert(
        1,
        CborValue::bytes(b"export interface DirtyTsWidget { run(): void; }\n".to_vec()),
    );

    let mut ws_rec = IntKeyMap::new();
    ws_rec.insert(0, CborValue::text(repo));
    ws_rec.insert(1, CborValue::uint(0));
    ws_rec.insert(3, CborValue::bytes(rev_id.as_bytes().to_vec()));
    ws_rec.insert(
        5,
        CborValue::Map(vec![
            (CborValue::text("src/lib.rs"), mod_entry.into_value()),
            (CborValue::text("src/gone.rs"), del_entry.into_value()),
            (CborValue::text("web/widget.ts"), add_ts.into_value()),
        ]),
    );
    store
        .kv_put(KvPartition::WsRec, b"ws-dirty", &ws_rec.encode().unwrap())
        .unwrap();

    let obj_count_before = store.list_ids().unwrap().len();
    let at_ws = AtSelector::Ws("ws-dirty".to_owned());

    assert_eq!(symbols(&store, repo, "dirty_live_fn", &at_ws).unwrap().len(), 1);
    assert_eq!(symbols(&store, repo, "DirtyTsWidget", &at_ws).unwrap().len(), 1);
    assert!(symbols(&store, repo, "committed_old_fn", &at_ws).unwrap().is_empty());
    assert!(symbols(&store, repo, "DeletedBaseStruct", &at_ws).unwrap().is_empty());
    assert_eq!(
        store.list_ids().unwrap().len(),
        obj_count_before,
        "AtSelector::Ws symbol evaluation must write zero objects to store"
    );
    assert!(
        store
            .kv_get(KvPartition::Derived, &scip_manifest_key(repo, &rev_id))
            .unwrap()
            .is_none(),
        "dirty WsRec overlay must never overwrite base revision SCIP cache"
    );
}

#[test]
fn pkg_graph_excludes_uv_lock_workspace_sources_and_ecosystem_check_probes() {
    let mut files: BTreeMap<String, String> = BTreeMap::new();

    // 1. Cargo workspace with `exclude` (both direct dir and glob/parent dir) + bin-only member.
    files.insert(
        "Cargo.toml".into(),
        r#"
[workspace]
members = ["crates/*"]
exclude = ["crates/ignored-crate", "fuzz"]
"#
        .into(),
    );
    files.insert(
        "crates/bin-only/Cargo.toml".into(),
        "[package]\nname = \"bin-only\"\nversion = \"0.1.0\"\n".into(),
    );
    files.insert(
        "crates/ignored-crate/Cargo.toml".into(),
        "[package]\nname = \"ignored-crate\"\nversion = \"0.1.0\"\n".into(),
    );
    files.insert(
        "fuzz/sub_fuzz/Cargo.toml".into(),
        "[package]\nname = \"sub-fuzz\"\nversion = \"0.1.0\"\n".into(),
    );

    // 2. Python `uv` workspace with `exclude` + `uv.lock` `[package.source]` `workspace = true` & `editable`.
    files.insert(
        "pyproject.toml".into(),
        r#"
[tool.uv.workspace]
members = ["pkgs/*"]
exclude = ["pkgs/excluded_py", "scratch"]
"#
        .into(),
    );
    files.insert(
        "pkgs/py_app/pyproject.toml".into(),
        "[project]\nname = \"py-app\"\nversion = \"0.1.0\"\n".into(),
    );
    files.insert(
        "pkgs/py_core/pyproject.toml".into(),
        "[project]\nname = \"py-core\"\nversion = \"0.1.0\"\n".into(),
    );
    files.insert(
        "pkgs/excluded_py/pyproject.toml".into(),
        "[project]\nname = \"excluded-py\"\nversion = \"0.1.0\"\n".into(),
    );
    files.insert(
        "scratch/exp/pyproject.toml".into(),
        "[tool.poetry]\nname = \"scratch-exp\"\nversion = \"0.1.0\"\n".into(),
    );
    files.insert(
        "uv.lock".into(),
        r#"
version = 1

[[package]]
name = "py-app"
version = "0.1.0"
source = { editable = "pkgs/py_app" }
dependencies = [
    { name = "py-core", source = { workspace = true } },
    { name = "httpx" },
]

[[package]]
name = "py-core"
version = "0.1.0"

[package.source]
workspace = true

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
sdist = { hash = "sha256:httpx123" }
"#
        .into(),
    );

    // 3. TypeScript/pnpm package & Go module for ecosystem-aware check probe verification.
    files.insert(
        "pnpm-workspace.yaml".into(),
        "packages:\n  - 'packages/*'\n".into(),
    );
    files.insert(
        "packages/web/package.json".into(),
        r#"{"name": "@acme/web", "version": "1.0.0"}"#.into(),
    );
    files.insert(
        "go.work".into(),
        "go 1.22\nuse ./services/api\n".into(),
    );
    files.insert(
        "services/api/go.mod".into(),
        "module example.com/api\ngo 1.22\n".into(),
    );

    let graph = PackageGraph::build_from_file_map(&files).unwrap();

    // Excluded Cargo and Python manifests must NOT appear in `graph.packages`.
    assert!(graph.packages.contains_key("cargo:bin-only@crates/bin-only"));
    assert!(!graph.packages.contains_key("cargo:ignored-crate@crates/ignored-crate"));
    assert!(!graph.packages.contains_key("cargo:sub-fuzz@fuzz/sub_fuzz"));

    assert!(graph.packages.contains_key("uv:py-app@pkgs/py_app"));
    assert!(graph.packages.contains_key("uv:py-core@pkgs/py_core"));
    assert!(!graph.packages.contains_key("uv:excluded-py@pkgs/excluded_py"));
    assert!(!graph.packages.contains_key("uv:scratch-exp@scratch/exp"));

    // `uv.lock` workspace edge (`py-app -> py-core`) captured cleanly from `source = { workspace = true }`.
    assert!(
        graph.packages["uv:py-app@pkgs/py_app"]
            .workspace_deps
            .contains("uv:py-core@pkgs/py_core")
    );
    assert!(
        graph.packages["uv:py-app@pkgs/py_app"]
            .external_deps
            .contains("uv:httpx")
    );

    // Ecosystem-aware `resolve_check_target_packages` probes (`src/main.rs`, `**/*.ts`, `**/*.py`, `**/*.go`).
    let cargo_bin_check = parse_check_toml(
        r#"
name = "bin-check"
kind = "build"
package_adapter = "cargo"
cmd = ["cargo", "build"]
inputs = ["crates/bin-only/src/main.rs"]
"#,
    )
    .unwrap();
    assert_eq!(
        wot_derived::resolve_check_target_packages(&graph, &cargo_bin_check).unwrap(),
        BTreeSet::from(["cargo:bin-only@crates/bin-only".to_owned()])
    );

    let ts_check = parse_check_toml(
        r#"
name = "web-ts-check"
kind = "lint"
package_adapter = "pnpm"
cmd = ["tsc", "--noEmit"]
inputs = ["packages/web/**/*.ts"]
"#,
    )
    .unwrap();
    assert_eq!(
        wot_derived::resolve_check_target_packages(&graph, &ts_check).unwrap(),
        BTreeSet::from(["js:@acme/web@packages/web".to_owned()])
    );

    let py_check = parse_check_toml(
        r#"
name = "py-app-test"
kind = "test"
package_adapter = "uv"
cmd = ["pytest"]
inputs = ["pkgs/py_app/**/*.py"]
"#,
    )
    .unwrap();
    assert_eq!(
        wot_derived::resolve_check_target_packages(&graph, &py_check).unwrap(),
        BTreeSet::from(["uv:py-app@pkgs/py_app".to_owned()])
    );

    let go_check = parse_check_toml(
        r#"
name = "go-api-test"
kind = "test"
package_adapter = "go"
cmd = ["go", "test"]
inputs = ["services/api/**/*.go"]
"#,
    )
    .unwrap();
    assert_eq!(
        wot_derived::resolve_check_target_packages(&graph, &go_check).unwrap(),
        BTreeSet::from(["go:example.com/api@services/api".to_owned()])
    );
}

#[test]
fn unified_kind8_derived_eliminates_kind4_kind5_kind6_dual_writes_and_preserves_overlay_and_purge() {
    let dir = tempdir().unwrap();
    let store = wot_store::FjallPackStore::open(dir.path()).unwrap();
    let repo = "unified-kind8";
    let alice = ByChain::user("alice", "Alice", "alice@wot.test");

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        "Cargo.toml".into(),
        b"[package]\nname = \"unified\"\nversion = \"0.1.0\"\n".to_vec(),
    );
    files.insert("OWNERS".into(), b"owners = [\"alice\"]\n".to_vec());
    files.insert(
        ".wot/config.toml".into(),
        br#"
[workspace]
warm_seed = "cargo check --workspace"
disk_budget = "8GiB"
scratch_paths = ["extra_build/"]

[checks]
landing_mode = "post_submit"
registry_allowlist = ["https://crates.io", "registry.npmjs.org"]
"#
        .to_vec(),
    );
    files.insert(
        ".wot/checks/unit.toml".into(),
        b"name = \"unit\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\ninputs = [\"src/**\"]\n"
            .to_vec(),
    );
    files.insert(
        "src/lib.rs".into(),
        b"pub struct UnifiedEngine {}\npub fn boot_engine() -> UnifiedEngine { UnifiedEngine {} }\n"
            .to_vec(),
    );
    files.insert(
        "web/client.ts".into(),
        b"export interface TsTransport { send(): void; }\nexport class HttpTransport implements TsTransport { send(): void {} }\n"
            .to_vec(),
    );
    files.insert(
        "py/worker.py".into(),
        b"class PyJobRunner:\n    def execute_job(self):\n        return 1\n".to_vec(),
    );
    files.insert(
        "go/service.go".into(),
        b"package service\ntype GoDispatcher struct{}\nfunc RunDispatcher() {}\n".to_vec(),
    );
    files.insert(
        "secret/purge_me.rs".into(),
        b"pub fn top_secret_purge_target() {}\n".to_vec(),
    );

    let tree_id = store_tree(&store, &files);
    let rev_id = store_rev(&store, tree_id, vec![], vec![], alice, "unified seed");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    // 1. `derive_step` populates `kind = 8` (`0x05` + `0x08`) and writes ZERO legacy `kind = 4` or `kind = 5` rows.
    assert_eq!(derive_step(&store, repo, 1).unwrap(), 1);
    assert!(
        store
            .kv_get(KvPartition::Derived, &wot_derived::pkg_graph_key(repo))
            .unwrap()
            .is_none(),
        "derive_step must not write legacy kind = 4 pkg_graph"
    );
    assert!(
        store
            .kv_get(KvPartition::Derived, &wot_derived::owners_map_key(repo))
            .unwrap()
            .is_none(),
        "derive_step must not write legacy kind = 5 owners_map"
    );
    let pg = read_pkg_graph(&store, repo).unwrap().unwrap();
    assert!(pg.packages.contains_key("cargo:unified@"));
    let om = read_owners_map(&store, repo).unwrap().unwrap();
    assert!(om.is_root_owner("alice", None, &[]));
    assert_eq!(
        om.config.workspace.warm_seed.as_deref(),
        Some("cargo check --workspace")
    );
    assert_eq!(
        om.config.workspace.disk_budget_bytes().unwrap(),
        Some(8 * 1024 * 1024 * 1024)
    );
    assert_eq!(
        om.config.workspace.effective_scratch_paths(),
        vec![
            "target/".to_owned(),
            "node_modules/".to_owned(),
            ".venv/".to_owned(),
            "dist/".to_owned(),
            "extra_build/".to_owned(),
        ]
    );
    assert_eq!(om.config.checks.landing_mode, "post_submit");
    assert_eq!(
        om.config.checks.registry_allowlist,
        vec!["https://crates.io".to_owned(), "registry.npmjs.org".to_owned()]
    );
    let ratified = read_ratified_checks_at_main_tip(&store, repo).unwrap();
    assert_eq!(ratified.len(), 1);
    assert_eq!(ratified[0].name, "unit");

    // 2. Multi-language `lang_scan` symbol queries (Rust, TypeScript, Python, Go) with zero `kind = 6` writes.
    assert!(!symbols(&store, repo, "UnifiedEngine", &AtSelector::Main(1)).unwrap().is_empty());
    assert!(!symbols(&store, repo, "TsTransport", &AtSelector::Main(1)).unwrap().is_empty());
    assert!(!symbols(&store, repo, "PyJobRunner", &AtSelector::Main(1)).unwrap().is_empty());
    assert!(!symbols(&store, repo, "GoDispatcher", &AtSelector::Main(1)).unwrap().is_empty());

    // 3. `.scip` ingestion writes `kind = 8 / 0x06` ONLY (zero `kind = 6` writes) and invalidates per-path on dirty `@` overlay.
    let scip_bytes = wot_derived::encode_scip_protobuf_ext(&[wot_derived::ScipExtProtoDoc {
        relative_path: "src/lib.rs".into(),
        language: "rust".into(),
        records: vec![wot_derived::ScipRecV2 {
            record: SymbolRecord {
                name: "ScipPreciseEngine".into(),
                symbol: "rust-analyzer cargo unified 0.1.0 ScipPreciseEngine#".into(),
                role: SymbolRole::Definition,
                kind: SymbolKind::Struct,
                path: "src/lib.rs".into(),
                line: 1,
                column: 12,
                end_line: 1,
                end_column: 29,
                language: "rust".into(),
            },
            enclosing_start_line: Some(1),
            enclosing_end_line: Some(1),
            doc_byte_len: Some(42),
        }],
        relationships: Vec::new(),
        documentation: BTreeMap::from([(
            "rust-analyzer cargo unified 0.1.0 ScipPreciseEngine#".to_owned(),
            vec!["123456789012345678901234567890123456789012".to_owned()],
        )]),
    }]);
    wot_derived::ingest_scip_ext_for_rev(&store, repo, &rev_id, &scip_bytes).unwrap();
    assert!(
        store
            .kv_prefix_scan(
                KvPartition::Derived,
                &wot_derived::derived_key(repo, wot_derived::DERIVED_KIND_SCIP, &[]),
            )
            .unwrap()
            .is_empty(),
        ".scip ingestion must not dual-write into legacy kind = 6"
    );

    let scip_q = wot_derived::query_symbols_extended(
        &store,
        repo,
        &AtSelector::Main(1),
        &wot_derived::SymbolQueryOptions {
            query: "ScipPreciseEngine".into(),
            ..Default::default()
        },
        None,
        false,
    )
    .unwrap();
    assert_eq!(scip_q.index_tier, "ast+scip");
    assert_eq!(scip_q.symbols.len(), 1);
    assert_eq!(scip_q.symbols[0].doc_byte_len, Some(42));

    // Seed dirty `WsRec` overlay modifying `src/lib.rs` -> invalidates stale `.scip` for `src/lib.rs` and scans AST!
    let mut overlay_entry = wot_model::IntKeyMap::new();
    overlay_entry.insert(0, wot_model::CborValue::uint(0));
    overlay_entry.insert(
        1,
        wot_model::CborValue::bytes(b"pub fn live_overlay_replacement() {}\n".to_vec()),
    );
    let mut ws_rec = wot_model::IntKeyMap::new();
    ws_rec.insert(0, wot_model::CborValue::text(repo));
    ws_rec.insert(1, wot_model::CborValue::uint(0));
    ws_rec.insert(3, wot_model::CborValue::bytes(rev_id.as_bytes().to_vec()));
    ws_rec.insert(
        5,
        wot_model::CborValue::Map(vec![(
            wot_model::CborValue::text("src/lib.rs"),
            overlay_entry.into_value(),
        )]),
    );
    store
        .kv_put(KvPartition::WsRec, b"ws-overlay-check", &ws_rec.encode().unwrap())
        .unwrap();

    assert!(
        symbols(
            &store,
            repo,
            "ScipPreciseEngine",
            &AtSelector::Ws("ws-overlay-check".into()),
        )
        .unwrap()
        .is_empty(),
        "dirty overlay on src/lib.rs must invalidate stale .scip record for src/lib.rs"
    );
    assert_eq!(
        symbols(
            &store,
            repo,
            "live_overlay_replacement",
            &AtSelector::Ws("ws-overlay-check".into()),
        )
        .unwrap()
        .len(),
        1
    );

    // 4. Seed a legacy `kind = 6` row on disk, purge `secret/purge_me.rs`, and verify `kind = 6` + `kind = 8` scrub cleanly!
    store
        .kv_put(
            KvPartition::Derived,
            &scip_index_key(repo, &rev_id),
            b"legacy-kind6-top_secret_purge_target",
        )
        .unwrap();
    let WotObject::Tree(root_t) = store.get_model_object(&tree_id).unwrap() else {
        panic!("expected root tree");
    };
    let sec_dir_id = match root_t
        .entries
        .iter()
        .find(|e| e.name == b"secret")
        .unwrap()
        .id
    {
        wot_model::EntryId::Wot(id) => id,
        _ => panic!("expected tree id"),
    };
    let WotObject::Tree(sec_t) = store.get_model_object(&sec_dir_id).unwrap() else {
        panic!("expected secret tree");
    };
    let purge_blob_id = match sec_t.entries[0].id {
        wot_model::EntryId::Wot(id) => id,
        _ => panic!("expected blob id"),
    };
    let purge_rep = store.purge_blob_with_chunks(&purge_blob_id, 900).unwrap();
    let mut gone: std::collections::HashSet<ObjectId> =
        purge_rep.scrubbed_chunks.into_iter().collect();
    gone.insert(purge_blob_id);
    let scrub =
        wot_derived::purge_code_graph_and_scip_for_blobs(&store, &[repo.to_owned()], &gone)
            .unwrap();
    assert!(scrub.kind6_dropped > 0);
    assert!(
        store
            .kv_get(KvPartition::Derived, &scip_index_key(repo, &rev_id))
            .unwrap()
            .is_none()
    );
}

#[test]
fn repo_config_validates_warm_seed_disk_budget_landing_mode_and_registry_allowlist() {
    use wot_derived::{LandingMode, RepoConfig, parse_disk_budget_bytes};

    assert_eq!(parse_disk_budget_bytes("512MiB").unwrap(), 512 * 1024 * 1024);
    assert_eq!(parse_disk_budget_bytes("20GB").unwrap(), 20_000_000_000);
    assert!(parse_disk_budget_bytes("0B").is_err());
    assert!(parse_disk_budget_bytes("not-a-size").is_err());

    let valid = RepoConfig::from_toml_layers(
        Some(
            r#"
[workspace]
warm_seed = "cargo test --no-run"
disk_budget = "12GiB"

[checks]
landing_mode = "direct"
registry_allowlist = ["https://crates.io", "proxy.golang.org"]
"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(valid.checks.parsed_landing_mode().unwrap(), LandingMode::Direct);
    assert_eq!(
        valid.workspace.disk_budget_bytes().unwrap(),
        Some(12 * 1024 * 1024 * 1024)
    );

    assert!(
        RepoConfig::from_toml_layers(Some("[workspace]\nwarm_seed = \"   \"\n"), None).is_err()
    );
    assert!(
        RepoConfig::from_toml_layers(Some("[workspace]\ndisk_budget = \"banana\"\n"), None)
            .is_err()
    );
    assert!(
        RepoConfig::from_toml_layers(Some("[checks]\nlanding_mode = \"invalid_mode\"\n"), None)
            .is_err()
    );
    assert!(
        RepoConfig::from_toml_layers(
            Some("[checks]\nregistry_allowlist = [\"ftp://invalid.example\"]\n"),
            None,
        )
        .is_err()
    );
}
