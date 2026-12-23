use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;
use std::time::Duration;

use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
use tempfile::tempdir;
use wot_model::{
    BlobObject, ByChain, ChangeId, ChangeStatus, ConflictObject, ConflictRole, ConflictSide,
    EntryId, EntryKind, OpenChangeIndex, PrincipalKind, Provenance, RevisionObject, Timestamps,
    TreeEntry, TreeObject, ViaEntry, WotObject,
};
use wot_proto::{ObjectId, WireErrorCode};
use wot_revset::{
    ChangeMetaRecord, EvalContext, ParseError, QueryLimits, RevsetError, RevsetExpr, eval_revset,
    eval_revset_set, parse_revset, put_change_meta_entry, put_export_name_entry,
    put_main_seq_entry,
};
use wot_store::{
    BatchOp, KvEntry, KvPartition, LooseStore, StoreBackend, StoreError, WriteBatch,
    purge_tomb_key,
};

type PartitionKvMap = BTreeMap<KvPartition, BTreeMap<Vec<u8>, Vec<u8>>>;

#[derive(Default)]
struct MemStore {
    objects: RwLock<BTreeMap<ObjectId, Vec<u8>>>,
    kv: RwLock<PartitionKvMap>,
}

impl StoreBackend for MemStore {
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        let id = ObjectId::hash_bytes(bytes);
        if self.is_purged(&id)? {
            return Err(StoreError::Purged(id));
        }
        self.objects
            .write()
            .expect("obj lock")
            .entry(id)
            .or_insert_with(|| bytes.to_vec());
        Ok(id)
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        if self.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        let guard = self.objects.read().expect("obj lock");
        guard.get(id).cloned().ok_or(StoreError::NotFound(*id))
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.is_purged(id)? {
            return Ok(false);
        }
        Ok(self.objects.read().expect("obj lock").contains_key(id))
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self.objects.write().expect("obj lock").remove(id).is_some())
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        Ok(self
            .objects
            .read()
            .expect("obj lock")
            .keys()
            .copied()
            .collect())
    }

    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .kv
            .read()
            .expect("kv lock")
            .get(&partition)
            .and_then(|m| m.get(key))
            .cloned())
    }

    fn kv_put(&self, partition: KvPartition, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        self.kv
            .write()
            .expect("kv lock")
            .entry(partition)
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn kv_delete(&self, partition: KvPartition, key: &[u8]) -> Result<bool, StoreError> {
        Ok(self
            .kv
            .write()
            .expect("kv lock")
            .get_mut(&partition)
            .and_then(|m| m.remove(key))
            .is_some())
    }

    fn kv_cas(
        &self,
        partition: KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let mut guard = self.kv.write().expect("kv lock");
        let cur = guard.get(&partition).and_then(|m| m.get(key));
        let ok = match (cur, expected) {
            (None, None) => true,
            (Some(c), Some(e)) => c.as_slice() == e,
            _ => false,
        };
        if !ok {
            return Err(StoreError::CasMismatch {
                partition,
                current: cur.cloned(),
            });
        }
        match new_value {
            Some(v) => {
                guard
                    .entry(partition)
                    .or_default()
                    .insert(key.to_vec(), v.to_vec());
            }
            None => {
                if let Some(m) = guard.get_mut(&partition) {
                    m.remove(key);
                }
            }
        }
        Ok(())
    }

    fn kv_prefix_scan(
        &self,
        partition: KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<KvEntry>, StoreError> {
        let guard = self.kv.read().expect("kv lock");
        let Some(m) = guard.get(&partition) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (k, v) in m.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) {
                break;
            }
            out.push((k.clone(), v.clone()));
        }
        Ok(out)
    }

    fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let mut guard = self.kv.write().expect("kv lock");
        for op in batch.ops {
            match op {
                BatchOp::Put {
                    partition,
                    key,
                    value,
                } => {
                    guard.entry(partition).or_default().insert(key, value);
                }
                BatchOp::Delete { partition, key } => {
                    if let Some(m) = guard.get_mut(&partition) {
                        m.remove(&key);
                    }
                }
            }
        }
        Ok(())
    }

    fn is_purged(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self
            .kv_get(KvPartition::PurgeEpochs, &purge_tomb_key(id))?
            .is_some())
    }
}

#[test]
fn parser_precedence_chaining_uuid_hyphens_and_syntax_errors() {
    // Union < Intersection < Negate < Range < Postfix(-)
    let ast = parse_revset("kmqw | ~main@4..@-- & mine()").unwrap();
    assert_eq!(
        ast,
        RevsetExpr::Union(
            Box::new(RevsetExpr::Symbol("kmqw".to_owned())),
            Box::new(RevsetExpr::Intersect(
                Box::new(RevsetExpr::Negate(Box::new(RevsetExpr::Range {
                    from: Box::new(RevsetExpr::MainSeq(4)),
                    to: Box::new(RevsetExpr::FirstParent(Box::new(RevsetExpr::FirstParent(
                        Box::new(RevsetExpr::At),
                    )))),
                }))),
                Box::new(RevsetExpr::Mine),
            )),
        )
    );

    // UUID hyphens in `change:<uuid>-` do NOT swallow the trailing `-` first-parent operator!
    let cid = ChangeId::new_v7_at(1_734_000_000, 42);
    let expr_str = format!("change:{}-", cid.as_uuid());
    let parsed_uuid_parent = parse_revset(&expr_str).unwrap();
    assert_eq!(
        parsed_uuid_parent,
        RevsetExpr::FirstParent(Box::new(RevsetExpr::Change(cid)))
    );

    // `rev:blake3:<64hex>-` AND `rev:<64hex>`
    let oid = ObjectId::hash_bytes(b"rev_atom_test");
    assert_eq!(
        parse_revset(&format!("rev:{oid}-")).unwrap(),
        RevsetExpr::FirstParent(Box::new(RevsetExpr::Rev(oid)))
    );
    assert_eq!(
        parse_revset(&format!("rev:{}", oid.to_hex())).unwrap(),
        RevsetExpr::Rev(oid)
    );

    // `by(@brain)` and `by("alice-dev")`
    assert_eq!(
        parse_revset("by(@brain)").unwrap(),
        RevsetExpr::By("@brain".to_owned())
    );
    assert_eq!(
        parse_revset("by(\"alice-dev\")").unwrap(),
        RevsetExpr::By("alice-dev".to_owned())
    );

    // Syntax error checks
    assert!(matches!(
        parse_revset(""),
        Err(ParseError::EmptyExpression)
    ));
    assert!(matches!(
        parse_revset("unknown_fn(@)"),
        Err(ParseError::UnknownFunction { .. })
    ));
    assert!(matches!(
        parse_revset("mine(@)"),
        Err(ParseError::FunctionArity { expected: 0, .. })
    ));
    assert!(matches!(
        parse_revset("stack()"),
        Err(ParseError::FunctionArity { expected: 1, .. })
    ));
    assert!(matches!(
        parse_revset("main..@..kmqw"),
        Err(ParseError::ChainedRange { .. })
    ));
}

#[test]
fn k_to_z_ambiguous_prefix_open_preference_export_names_and_loose_store() {
    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "wot_test";

    let blob_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"x".to_vec())))
        .unwrap();
    let clean_tree = TreeObject::new(
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            id: EntryId::Wot(blob_id),
            size: 1,
        }],
        None,
    )
    .unwrap();
    let tree_id = store.put_model_object(&WotObject::Tree(clean_tree)).unwrap();

    // Craft two ChangeIds whose top 20 display bits (`5` `k..z` nibbles = `"kmqwx"`) are identical!
    let mut disp_a = [0u8; 16];
    disp_a[0] = 0x02; // 'k', 'm'
    disp_a[1] = 0x6c; // 'q', 'w'
    disp_a[2] = 0xd0; // 'x', 'k'
    disp_a[15] = 0x01;
    let mut disp_b = disp_a;
    disp_b[2] = 0xd1; // 'x', 'l'
    disp_b[15] = 0x02;

    let cid_a = ChangeId::from_display_bytes(disp_a);
    let cid_b = ChangeId::from_display_bytes(disp_b);
    assert_eq!(&cid_a.to_k_to_z()[..5], "kmqwx");
    assert_eq!(&cid_b.to_k_to_z()[..5], "kmqwx");
    assert_ne!(&cid_a.to_k_to_z()[..6], &cid_b.to_k_to_z()[..6]);

    let make_rev = |cid: ChangeId, ts: i64| -> ObjectId {
        let rev = RevisionObject {
            tree: tree_id,
            parents: Vec::new(),
            changed: Vec::new(),
            change_id: cid,
            description: "test".to_owned(),
            by: ByChain::user("alice", "Alice", "alice@wot.test"),
            provenance: Provenance::default(),
            timestamps: Timestamps {
                author_ns: ts,
                author_tz_min: 0,
                commit_ns: ts,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors: Vec::new(),
            predecessors: Vec::new(),
            git_author: None,
        };
        store.put_model_object(&WotObject::Revision(rev)).unwrap()
    };

    let rev_a = make_rev(cid_a, 100);
    let rev_b = make_rev(cid_b, 200);

    // Both `Open` -> 4-char prefix `"kmqw"` is AMBIGUOUS!
    put_change_meta_entry(
        &store,
        3,
        repo,
        cid_a,
        &ChangeMetaRecord {
            revisions: vec![rev_a],
            description: "A".to_owned(),
            owner_user_id: "alice".to_owned(),
            owner_via: Vec::new(),
            status: ChangeStatus::Open,
        },
    )
    .unwrap();
    put_change_meta_entry(
        &store,
        19,
        repo,
        cid_b,
        &ChangeMetaRecord {
            revisions: vec![rev_b],
            description: "B".to_owned(),
            owner_user_id: "alice".to_owned(),
            owner_via: Vec::new(),
            status: ChangeStatus::Open,
        },
    )
    .unwrap();

    let ctx = EvalContext::new(repo).with_user("alice");
    let err = eval_revset(&store, &ctx, "kmqw").unwrap_err();
    assert_eq!(err.wire_error_code(), WireErrorCode::AmbiguousPrefix);
    match err {
        RevsetError::AmbiguousPrefix { prefix, candidates } => {
            assert_eq!(prefix, "kmqw");
            assert_eq!(candidates.len(), 2);
        }
        other => panic!("expected AmbiguousPrefix, got {other:?}"),
    }

    // Longer 6-char prefixes disambiguate cleanly!
    assert_eq!(
        eval_revset(&store, &ctx, &cid_a.to_k_to_z()[..6]).unwrap(),
        vec![rev_a]
    );
    assert_eq!(
        eval_revset(&store, &ctx, &cid_b.to_k_to_z()[..6]).unwrap(),
        vec![rev_b]
    );

    // Mark `cid_b` as `Dropped`: now `"kmqw"` uniquely matches the single open change `cid_a`,
    // while `cid_b`'s 6-char prefix STILL finds `cid_b` via `all_index` fallback (§4.1)!
    put_change_meta_entry(
        &store,
        19,
        repo,
        cid_b,
        &ChangeMetaRecord {
            revisions: vec![rev_b],
            description: "B dropped".to_owned(),
            owner_user_id: "alice".to_owned(),
            owner_via: Vec::new(),
            status: ChangeStatus::Dropped,
        },
    )
    .unwrap();
    assert_eq!(eval_revset(&store, &ctx, "kmqw").unwrap(), vec![rev_a]);
    assert_eq!(
        eval_revset(&store, &ctx, &cid_b.to_k_to_z()[..6]).unwrap(),
        vec![rev_b]
    );
    // Dropped `rev_b` must NOT appear in `mine()`!
    assert_eq!(eval_revset(&store, &ctx, "mine()").unwrap(), vec![rev_a]);

    // Export name lookup (`auth_fix` bare identifier and `"pr-42"` quoted export name)
    put_export_name_entry(&store, repo, "auth_fix", cid_a, rev_a, "alice", 300).unwrap();
    put_export_name_entry(&store, repo, "pr-42", cid_a, rev_a, "alice", 301).unwrap();
    assert_eq!(eval_revset(&store, &ctx, "auth_fix").unwrap(), vec![rev_a]);
    assert_eq!(eval_revset(&store, &ctx, "\"pr-42\"").unwrap(), vec![rev_a]);
}

// ── 5,000 Random DAGs Brute-Force Equivalence Property Test ─────────────────

#[derive(Clone)]
struct BruteNode {
    id: ObjectId,
    parents: Vec<ObjectId>,
    by: ByChain,
    has_conflict: bool,
    in_active_universe: bool,
}

struct BruteDag {
    nodes: Vec<BruteNode>,
    by_id: BTreeMap<ObjectId, usize>,
    main_seq: BTreeMap<u64, ObjectId>,
    latest_by_change: BTreeMap<ChangeId, ObjectId>,
    open_cids: Vec<ChangeId>,
    all_cids: Vec<ChangeId>,
    current_rev: ObjectId,
    current_user: String,
}

impl BruteDag {
    fn universe(&self) -> BTreeSet<ObjectId> {
        self.nodes
            .iter()
            .filter(|n| n.in_active_universe)
            .map(|n| n.id)
            .collect()
    }

    fn node(&self, id: ObjectId) -> &BruteNode {
        &self.nodes[self.by_id[&id]]
    }

    /// Naive transitive ancestor walk directly on `BruteNode.parents`.
    fn brute_ancestors(&self, seeds: &BTreeSet<ObjectId>) -> BTreeSet<ObjectId> {
        let mut set = seeds.clone();
        loop {
            let mut added = false;
            let snapshot: Vec<ObjectId> = set.iter().copied().collect();
            for id in snapshot {
                for &p in &self.node(id).parents {
                    if set.insert(p) {
                        added = true;
                    }
                }
            }
            if !added {
                break;
            }
        }
        set
    }

    /// Naive $O(|U|^2)$ check: `u in U` is a descendant of `seeds` iff `brute_ancestors({u}) ∩ seeds != ∅`
    /// (unioned with `seeds`).
    fn brute_descendants(&self, seeds: &BTreeSet<ObjectId>) -> BTreeSet<ObjectId> {
        let mut out = seeds.clone();
        for n in &self.nodes {
            if n.in_active_universe {
                let anc = self.brute_ancestors(&BTreeSet::from([n.id]));
                if !anc.is_disjoint(seeds) {
                    out.insert(n.id);
                }
            }
        }
        out
    }

    fn brute_eval(&self, expr: &RevsetExpr) -> BTreeSet<ObjectId> {
        match expr {
            RevsetExpr::At => BTreeSet::from([self.current_rev]),
            RevsetExpr::MainTip => self
                .main_seq
                .last_key_value()
                .map(|(_, &id)| BTreeSet::from([id]))
                .unwrap_or_default(),
            RevsetExpr::MainSeq(n) => BTreeSet::from([self.main_seq[n]]),
            RevsetExpr::Rev(id) => BTreeSet::from([*id]),
            RevsetExpr::Change(cid) => BTreeSet::from([self.latest_by_change[cid]]),
            RevsetExpr::Symbol(prefix) => {
                let open_matches: Vec<ChangeId> = self
                    .open_cids
                    .iter()
                    .copied()
                    .filter(|c| c.to_k_to_z().starts_with(prefix))
                    .collect();
                let cid = if open_matches.len() == 1 {
                    open_matches[0]
                } else {
                    let all_matches: Vec<ChangeId> = self
                        .all_cids
                        .iter()
                        .copied()
                        .filter(|c| c.to_k_to_z().starts_with(prefix))
                        .collect();
                    assert_eq!(all_matches.len(), 1);
                    all_matches[0]
                };
                BTreeSet::from([self.latest_by_change[&cid]])
            }
            RevsetExpr::FirstParent(inner) => {
                let s = self.brute_eval(inner);
                s.into_iter()
                    .filter_map(|id| self.node(id).parents.first().copied())
                    .collect()
            }
            RevsetExpr::Mine => self
                .nodes
                .iter()
                .filter(|n| {
                    n.in_active_universe
                        && (n.by.user_id == self.current_user
                            || n.by.via.iter().any(|v| {
                                v.kind == PrincipalKind::User && v.id == self.current_user
                            }))
                })
                .map(|n| n.id)
                .collect(),
            RevsetExpr::By(q) => self
                .nodes
                .iter()
                .filter(|n| {
                    if !n.in_active_universe {
                        return false;
                    }
                    if let Some(sid) = q.strip_prefix("session:") {
                        n.by.via
                            .iter()
                            .any(|v| v.kind == PrincipalKind::AgentSession && v.id == sid)
                    } else {
                        n.by.user_id == *q || n.by.via.iter().any(|v| v.id == *q)
                    }
                })
                .map(|n| n.id)
                .collect(),
            RevsetExpr::Delegated => self
                .nodes
                .iter()
                .filter(|n| n.in_active_universe && n.by.has_agent_session())
                .map(|n| n.id)
                .collect(),
            RevsetExpr::Conflicts => self
                .nodes
                .iter()
                .filter(|n| n.in_active_universe && n.has_conflict)
                .map(|n| n.id)
                .collect(),
            RevsetExpr::Ancestors(x) => {
                let sx = self.brute_eval(x);
                self.brute_ancestors(&sx)
            }
            RevsetExpr::Descendants(x) => {
                let sx = self.brute_eval(x);
                self.brute_descendants(&sx)
            }
            RevsetExpr::Stack(x) => {
                let sx = self.brute_eval(x);
                let main_anc = self
                    .main_seq
                    .last_key_value()
                    .map(|(_, &tip)| self.brute_ancestors(&BTreeSet::from([tip])))
                    .unwrap_or_default();
                let seeds: BTreeSet<ObjectId> = sx.difference(&main_anc).copied().collect();
                if seeds.is_empty() {
                    return BTreeSet::new();
                }
                let anc = self.brute_ancestors(&seeds);
                let desc = self.brute_descendants(&seeds);
                anc.union(&desc)
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .difference(&main_anc)
                    .copied()
                    .collect()
            }
            RevsetExpr::Range { from, to } => {
                let af = self.brute_ancestors(&self.brute_eval(from));
                let at = self.brute_ancestors(&self.brute_eval(to));
                at.difference(&af).copied().collect()
            }
            RevsetExpr::Negate(x) => {
                let sx = self.brute_eval(x);
                self.universe().difference(&sx).copied().collect()
            }
            RevsetExpr::Intersect(a, b) => {
                let sa = self.brute_eval(a);
                let sb = self.brute_eval(b);
                sa.intersection(&sb).copied().collect()
            }
            RevsetExpr::Union(a, b) => {
                let sa = self.brute_eval(a);
                let sb = self.brute_eval(b);
                sa.union(&sb).copied().collect()
            }
        }
    }
}

fn format_expr_to_string(expr: &RevsetExpr, rng: &mut StdRng) -> String {
    match expr {
        RevsetExpr::At => "@".to_owned(),
        RevsetExpr::MainTip => {
            if rng.random_bool(0.5) {
                "main".to_owned()
            } else {
                "main@tip".to_owned()
            }
        }
        RevsetExpr::MainSeq(n) => format!("main@{n}"),
        RevsetExpr::Rev(id) => {
            if rng.random_bool(0.5) {
                format!("rev:{id}")
            } else {
                format!("rev:{}", id.to_hex())
            }
        }
        RevsetExpr::Change(cid) => format!("change:{}", cid.as_uuid()),
        RevsetExpr::Symbol(s) => s.clone(),
        RevsetExpr::FirstParent(inner) => match inner.as_ref() {
            RevsetExpr::At
            | RevsetExpr::MainTip
            | RevsetExpr::MainSeq(_)
            | RevsetExpr::Rev(_)
            | RevsetExpr::Change(_)
            | RevsetExpr::Symbol(_)
            | RevsetExpr::FirstParent(_) => format!("{}-", format_expr_to_string(inner, rng)),
            _ => format!("({})-", format_expr_to_string(inner, rng)),
        },
        RevsetExpr::Mine => "mine()".to_owned(),
        RevsetExpr::By(u) => {
            if u.contains(':') {
                format!("by(\"{u}\")")
            } else {
                format!("by({u})")
            }
        }
        RevsetExpr::Delegated => "delegated()".to_owned(),
        RevsetExpr::Conflicts => "conflicts()".to_owned(),
        RevsetExpr::Stack(x) => format!("stack({})", format_expr_to_string(x, rng)),
        RevsetExpr::Ancestors(x) => format!("ancestors({})", format_expr_to_string(x, rng)),
        RevsetExpr::Descendants(x) => format!("descendants({})", format_expr_to_string(x, rng)),
        RevsetExpr::Range { from, to } => format!(
            "({})..({})",
            format_expr_to_string(from, rng),
            format_expr_to_string(to, rng)
        ),
        RevsetExpr::Negate(x) => format!("~({})", format_expr_to_string(x, rng)),
        RevsetExpr::Intersect(a, b) => format!(
            "({}) & ({})",
            format_expr_to_string(a, rng),
            format_expr_to_string(b, rng)
        ),
        RevsetExpr::Union(a, b) => format!(
            "({}) | ({})",
            format_expr_to_string(a, rng),
            format_expr_to_string(b, rng)
        ),
    }
}

fn gen_random_expr(
    dag: &BruteDag,
    open_idx: &OpenChangeIndex,
    all_idx: &OpenChangeIndex,
    rng: &mut StdRng,
    depth: usize,
) -> RevsetExpr {
    if depth == 0 {
        let choice = rng.random_range(0..11u32);
        return match choice {
            0 => RevsetExpr::At,
            1 => RevsetExpr::MainTip,
            2 if !dag.main_seq.is_empty() => {
                let seq = rng.random_range(1..=(dag.main_seq.len() as u64));
                RevsetExpr::MainSeq(seq)
            }
            3 => {
                let idx = rng.random_range(0..dag.nodes.len());
                RevsetExpr::Rev(dag.nodes[idx].id)
            }
            4 => {
                let idx = rng.random_range(0..dag.all_cids.len());
                RevsetExpr::Change(dag.all_cids[idx])
            }
            5 => {
                // Pick either an open change's shortest display prefix or any stored change's unique prefix!
                if !dag.open_cids.is_empty() && rng.random_bool(0.75) {
                    let cid = dag.open_cids[rng.random_range(0..dag.open_cids.len())];
                    RevsetExpr::Symbol(open_idx.display_prefix(cid))
                } else {
                    let cid = dag.all_cids[rng.random_range(0..dag.all_cids.len())];
                    RevsetExpr::Symbol(all_idx.display_prefix(cid))
                }
            }
            6 => RevsetExpr::Mine,
            7 => {
                let users = ["alice", "bob", "carol", "@brain", "session:s1", "s2"];
                RevsetExpr::By(users[rng.random_range(0..users.len())].to_owned())
            }
            8 => RevsetExpr::Delegated,
            9 => RevsetExpr::Conflicts,
            _ => {
                let base = if rng.random_bool(0.5) {
                    RevsetExpr::At
                } else {
                    RevsetExpr::MainTip
                };
                let hops = rng.random_range(1..=3usize);
                let mut cur = base;
                for _ in 0..hops {
                    cur = RevsetExpr::FirstParent(Box::new(cur));
                }
                cur
            }
        };
    }

    match rng.random_range(0..9u32) {
        0 => gen_random_expr(dag, open_idx, all_idx, rng, 0),
        1 => RevsetExpr::FirstParent(Box::new(gen_random_expr(
            dag,
            open_idx,
            all_idx,
            rng,
            depth - 1,
        ))),
        2 => RevsetExpr::Ancestors(Box::new(gen_random_expr(
            dag,
            open_idx,
            all_idx,
            rng,
            depth - 1,
        ))),
        3 => RevsetExpr::Descendants(Box::new(gen_random_expr(
            dag,
            open_idx,
            all_idx,
            rng,
            depth - 1,
        ))),
        4 => RevsetExpr::Stack(Box::new(gen_random_expr(
            dag,
            open_idx,
            all_idx,
            rng,
            depth - 1,
        ))),
        5 => RevsetExpr::Negate(Box::new(gen_random_expr(
            dag,
            open_idx,
            all_idx,
            rng,
            depth - 1,
        ))),
        6 => RevsetExpr::Range {
            from: Box::new(gen_random_expr(dag, open_idx, all_idx, rng, depth - 1)),
            to: Box::new(gen_random_expr(dag, open_idx, all_idx, rng, depth - 1)),
        },
        7 => RevsetExpr::Intersect(
            Box::new(gen_random_expr(dag, open_idx, all_idx, rng, depth - 1)),
            Box::new(gen_random_expr(dag, open_idx, all_idx, rng, depth - 1)),
        ),
        _ => RevsetExpr::Union(
            Box::new(gen_random_expr(dag, open_idx, all_idx, rng, depth - 1)),
            Box::new(gen_random_expr(dag, open_idx, all_idx, rng, depth - 1)),
        ),
    }
}

#[test]
fn brute_force_equivalence_across_5000_random_dags() {
    const NUM_DAGS: usize = 5_000;
    const EXPRS_PER_DAG: usize = 3;

    let mut rng = StdRng::seed_from_u64(0x574f_545f_5245_5653);
    let users = ["alice", "bob", "carol", "@brain"];
    let mut total_evals = 0usize;

    for dag_idx in 0..NUM_DAGS {
        let store = MemStore::default();
        let repo = "wot_prop";

        // Prepare one clean tree and one nested conflicted tree in `store`.
        let blob_id = store
            .put_model_object(&WotObject::Blob(BlobObject::Inline(
                format!("dag-{dag_idx}").into_bytes(),
            )))
            .unwrap();
        let clean_tree = TreeObject::new(
            vec![TreeEntry {
                name: b"file.rs".to_vec(),
                kind: EntryKind::File,
                id: EntryId::Wot(blob_id),
                size: 8,
            }],
            None,
        )
        .unwrap();
        let clean_tree_id = store
            .put_model_object(&WotObject::Tree(clean_tree))
            .unwrap();

        let conflict_obj = ConflictObject::new(
            vec![ConflictSide {
                kind: EntryKind::File,
                id: EntryId::Wot(blob_id),
                role: ConflictRole::Base,
                change_id: None,
                main_seq: Some(1),
            }],
            vec![
                ConflictSide {
                    kind: EntryKind::File,
                    id: EntryId::Wot(blob_id),
                    role: ConflictRole::RebasedChange,
                    change_id: None,
                    main_seq: None,
                },
                ConflictSide {
                    kind: EntryKind::Exec,
                    id: EntryId::Wot(blob_id),
                    role: ConflictRole::OntoTarget,
                    change_id: None,
                    main_seq: Some(2),
                },
            ],
        );
        let conflict_id = store
            .put_model_object(&WotObject::Conflict(conflict_obj))
            .unwrap();
        let sub_conflict_tree = TreeObject::new(
            vec![TreeEntry {
                name: b"conflicted.rs".to_vec(),
                kind: EntryKind::Conflict,
                id: EntryId::Wot(conflict_id),
                size: 0,
            }],
            None,
        )
        .unwrap();
        let sub_conflict_tid = store
            .put_model_object(&WotObject::Tree(sub_conflict_tree))
            .unwrap();
        let conflict_root_tree = TreeObject::new(
            vec![TreeEntry {
                name: b"src".to_vec(),
                kind: EntryKind::Tree,
                id: EntryId::Wot(sub_conflict_tid),
                size: 0,
            }],
            None,
        )
        .unwrap();
        let conflict_tree_id = store
            .put_model_object(&WotObject::Tree(conflict_root_tree))
            .unwrap();

        let num_nodes = rng.random_range(4..=14usize);
        let main_len = rng.random_range(0..=(num_nodes / 2));

        let mut nodes: Vec<BruteNode> = Vec::with_capacity(num_nodes);
        let mut by_id: BTreeMap<ObjectId, usize> = BTreeMap::new();
        let mut main_seq: BTreeMap<u64, ObjectId> = BTreeMap::new();
        let mut latest_by_change: BTreeMap<ChangeId, ObjectId> = BTreeMap::new();
        let mut open_cids: Vec<ChangeId> = Vec::new();
        let mut all_cids: Vec<ChangeId> = Vec::new();
        let mut seed_active_indices: Vec<usize> = Vec::new();

        for i in 0..num_nodes {
            // Build random DAG parents from `0..i` (`main` line forms a chain with occasional merges).
            let parents = if i == 0 {
                Vec::new()
            } else if i < main_len {
                let mut p = vec![nodes[i - 1].id];
                if i >= 2 && rng.random_bool(0.25) {
                    let p2 = nodes[rng.random_range(0..i - 1)].id;
                    if p2 != p[0] {
                        p.push(p2);
                    }
                }
                p
            } else {
                let p_count = rng.random_range(0..=2usize.min(i));
                let mut p = Vec::with_capacity(p_count);
                for _ in 0..p_count {
                    let cand = nodes[rng.random_range(0..i)].id;
                    if !p.contains(&cand) {
                        p.push(cand);
                    }
                }
                p
            };

            // Generate deterministic unique ChangeId
            let ts_ms: u64 = 1_735_000_000_000 + (dag_idx as u64 * 32) + i as u64;
            let r_a: u16 = rng.random::<u16>() & 0x0fff;
            let r_b: u64 = rng.random::<u64>() & ((1u64 << 62) - 1);
            let raw_u128 = (u128::from(ts_ms) << 80)
                | (0x7u128 << 76)
                | (u128::from(r_a) << 64)
                | (0x2u128 << 62)
                | u128::from(r_b);
            let cid = ChangeId::from_bytes(raw_u128.to_be_bytes());

            // Random ByChain (direct user, @brain, machine-imported, or multi-hop agent session!)
            let u = users[rng.random_range(0..users.len())];
            let mut by = if u == "@brain" {
                ByChain::brain()
            } else {
                ByChain::user(u, u, format!("{u}@wot.test"))
            };
            if u != "@brain" {
                match rng.random_range(0..4u32) {
                    0 => {} // direct user session
                    1 => by.via.push(ViaEntry {
                        kind: PrincipalKind::AgentSession,
                        id: "s1".to_owned(),
                    }),
                    2 => {
                        by.via.push(ViaEntry {
                            kind: PrincipalKind::AgentSession,
                            id: "s2".to_owned(),
                        });
                        by.via.push(ViaEntry {
                            kind: PrincipalKind::Machine,
                            id: "m1".to_owned(),
                        });
                    }
                    _ => by.via.push(ViaEntry {
                        kind: PrincipalKind::Machine,
                        id: "wot-git".to_owned(),
                    }),
                }
            }

            // `main` never holds conflicts (§2 item 8); pending changes can hold conflicts.
            let has_conflict = i >= main_len && rng.random_bool(0.3);
            let tree_id = if has_conflict {
                conflict_tree_id
            } else {
                clean_tree_id
            };

            let rev = RevisionObject {
                tree: tree_id,
                parents: parents.clone(),
                changed: Vec::new(),
                change_id: cid,
                description: format!("rev {dag_idx}:{i}"),
                by: by.clone(),
                provenance: Provenance::default(),
                timestamps: Timestamps {
                    author_ns: (i as i64 + 1) * 1_000,
                    author_tz_min: 0,
                    commit_ns: (i as i64 + 1) * 1_000,
                    commit_tz_min: 0,
                },
                git_meta_hash: None,
                co_authors: Vec::new(),
                predecessors: Vec::new(),
                git_author: None,
            };
            let rev_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
            let shard: u8 = rng.random_range(0..64u8);

            let status = if i < main_len {
                let seq = (i + 1) as u64;
                put_main_seq_entry(&store, shard, repo, seq, rev_id, tree_id, seq as i64).unwrap();
                main_seq.insert(seq, rev_id);
                seed_active_indices.push(i);
                ChangeStatus::Landed
            } else {
                // Include occasional `Dropped` leaf nodes at the very end so they don't get
                // pulled into `universe` as parents of active nodes.
                let st = if i + 1 == num_nodes && i > main_len && rng.random_bool(0.3) {
                    ChangeStatus::Dropped
                } else {
                    match rng.random_range(0..3u32) {
                        0 => ChangeStatus::Open,
                        1 => ChangeStatus::Landing,
                        _ => ChangeStatus::WaitingOnParent,
                    }
                };
                if st != ChangeStatus::Dropped {
                    open_cids.push(cid);
                    seed_active_indices.push(i);
                }
                st
            };

            put_change_meta_entry(
                &store,
                shard,
                repo,
                cid,
                &ChangeMetaRecord {
                    revisions: vec![rev_id],
                    description: format!("change {i}"),
                    owner_user_id: by.user_id.clone(),
                    owner_via: by.via.clone(),
                    status,
                },
            )
            .unwrap();

            all_cids.push(cid);
            latest_by_change.insert(cid, rev_id);
            by_id.insert(rev_id, i);
            nodes.push(BruteNode {
                id: rev_id,
                parents,
                by,
                has_conflict,
                in_active_universe: false,
            });
        }

        // Pick `@` from active seeds (or node 0 if all were empty)
        if seed_active_indices.is_empty() {
            seed_active_indices.push(0);
        }
        let at_node_idx = seed_active_indices[rng.random_range(0..seed_active_indices.len())];
        let current_rev = nodes[at_node_idx].id;
        let current_user = users[rng.random_range(0..3)].to_owned(); // alice | bob | carol

        // Mark active universe closure on `BruteDag` (`main_seq` + non-Dropped + `@` + transitive parents)
        let mut active_set: BTreeSet<ObjectId> = seed_active_indices
            .iter()
            .map(|&idx| nodes[idx].id)
            .collect();
        active_set.insert(current_rev);
        loop {
            let mut grown = false;
            let snap: Vec<ObjectId> = active_set.iter().copied().collect();
            for id in snap {
                let idx = by_id[&id];
                for p in nodes[idx].parents.clone() {
                    if active_set.insert(p) {
                        grown = true;
                    }
                }
            }
            if !grown {
                break;
            }
        }
        for n in &mut nodes {
            n.in_active_universe = active_set.contains(&n.id);
        }

        let open_idx = OpenChangeIndex::from_ids(open_cids.iter().copied());
        let all_idx = OpenChangeIndex::from_ids(all_cids.iter().copied());

        let dag = BruteDag {
            nodes,
            by_id,
            main_seq,
            latest_by_change,
            open_cids,
            all_cids,
            current_rev,
            current_user: current_user.clone(),
        };

        let ctx = EvalContext::new(repo)
            .with_current_rev(current_rev)
            .with_user(&current_user);

        for _ in 0..EXPRS_PER_DAG {
            let expr = gen_random_expr(&dag, &open_idx, &all_idx, &mut rng, 3);
            let expr_text = format_expr_to_string(&expr, &mut rng);

            let expected = dag.brute_eval(&expr);
            let actual_set = eval_revset_set(&store, &ctx, &expr_text).unwrap_or_else(|e| {
                panic!("failed evaluating `{expr_text}` on DAG #{dag_idx}: {e}")
            });
            assert_eq!(
                actual_set, expected,
                "revset mismatch on DAG #{dag_idx} for `{expr_text}` (AST: {expr:?})"
            );

            // Also check topological ordering of `eval_revset` (`child` precedes `parent`)!
            let ordered = eval_revset(&store, &ctx, &expr_text).unwrap();
            assert_eq!(ordered.len(), expected.len());
            let positions: BTreeMap<ObjectId, usize> = ordered
                .iter()
                .enumerate()
                .map(|(pos, &id)| (id, pos))
                .collect();
            for &id in &ordered {
                let child_pos = positions[&id];
                for &p in &dag.node(id).parents {
                    if let Some(&parent_pos) = positions.get(&p) {
                        assert!(
                            child_pos < parent_pos,
                            "topological order violated: child {id} at {child_pos} >= parent {p} at {parent_pos}"
                        );
                    }
                }
            }
            total_evals += 1;
        }
    }

    eprintln!(
        "wot_revset brute-force equivalence verified: {NUM_DAGS} random DAGs, {total_evals} full lex+parse+store evaluations matched 100%."
    );
}

#[test]
fn revset_handles_deep_linear_history_and_unquoted_by_principal_without_stack_overflow() {
    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "deep-revset";
    let empty_tree = store
        .put_model_object(&WotObject::Tree(TreeObject::new(Vec::new(), None).unwrap()))
        .unwrap();

    let mut parent: Option<ObjectId> = None;
    let mut tip = ObjectId::ZERO;
    let by = ByChain::user("alice", "Alice", "alice@wot.test");
    for seq in 1..=3000u64 {
        let cid = ChangeId::new_v7();
        let rev = RevisionObject {
            tree: empty_tree,
            parents: parent.into_iter().collect(),
            changed: Vec::new(),
            change_id: cid,
            description: format!("c{seq}"),
            by: by.clone(),
            provenance: Provenance::default(),
            timestamps: Timestamps {
                author_ns: seq as i64 * 1_000_000,
                author_tz_min: 0,
                commit_ns: seq as i64 * 1_000_000,
                commit_tz_min: 0,
            },
            git_meta_hash: None,
            co_authors: Vec::new(),
            predecessors: Vec::new(),
            git_author: None,
        };
        let rev_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
        let shard = (seq % 64) as u8;
        put_main_seq_entry(
            &store,
            shard,
            repo,
            seq,
            rev_id,
            empty_tree,
            seq as i64 * 1_000_000,
        )
        .unwrap();
        put_change_meta_entry(
            &store,
            shard,
            repo,
            cid,
            &ChangeMetaRecord {
                revisions: vec![rev_id],
                description: format!("c{seq}"),
                owner_user_id: by.user_id.clone(),
                owner_via: by.via.clone(),
                status: ChangeStatus::Landed,
            },
        )
        .unwrap();
        tip = rev_id;
        parent = Some(rev_id);
    }

    let ctx = EvalContext::new(repo)
        .with_current_rev(tip)
        .with_user("alice");
    let res = eval_revset(&store, &ctx, "by(user:alice) & ancestors(main)").unwrap();
    assert_eq!(res.len(), 3000);
    assert_eq!(res[0], tip);
}

#[test]
fn bounded_revset_enforces_query_caps_and_acl_conflict_filter() {
    use std::time::Duration;
    use wot_revset::{
        MAX_REVSET_AST_DEPTH, MAX_REVSET_QUERY_BYTES, QueryLimits, parse_revset,
    };

    // 1. Oversized query (`> 2 KiB`) and deep AST (`> 16`) rejected at parse boundary.
    let huge = format!("main{}", " | main".repeat(400));
    assert!(huge.len() > MAX_REVSET_QUERY_BYTES);
    assert!(matches!(
        parse_revset(&huge),
        Err(ParseError::QueryTooLarge { .. })
    ));

    let deep = format!("{}@{}", "(".repeat(MAX_REVSET_AST_DEPTH + 1), ")".repeat(MAX_REVSET_AST_DEPTH + 1));
    let nested_neg = format!("{}@", "~".repeat(MAX_REVSET_AST_DEPTH + 1));
    assert!(matches!(
        parse_revset(&nested_neg),
        Err(ParseError::MaxDepthExceeded { .. })
    ));
    let _ = parse_revset(&deep).ok();

    // 2. Commit & tree entry budgets stop unbounded queries with `BudgetExceeded`.
    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "bounded";
    let cid = ChangeId::new_v7();
    let blob_bytes = b"conflict content".to_vec();
    let blob_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(blob_bytes)))
        .unwrap();
    let leaf_tree = store
        .put_model_object(&WotObject::Tree(
            TreeObject::new(
                vec![TreeEntry {
                    name: b"k.txt".to_vec(),
                    kind: EntryKind::Conflict,
                    id: EntryId::Wot(blob_id),
                    size: 0,
                }],
                None,
            )
            .unwrap(),
        ))
        .unwrap();
    let root_tree = store
        .put_model_object(&WotObject::Tree(
            TreeObject::new(
                vec![TreeEntry {
                    name: b"secrets".to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(leaf_tree),
                    size: 0,
                }],
                None,
            )
            .unwrap(),
        ))
        .unwrap();
    let rev = RevisionObject {
        change_id: cid,
        parents: vec![],
        tree: root_tree,
        by: ByChain::user("alice", "Alice", "alice@wot.test"),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: 1,
            author_tz_min: 0,
            commit_ns: 1,
            commit_tz_min: 0,
        },
        description: "c1".into(),
        changed: vec![],
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    let rev_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
    put_main_seq_entry(&store, 1, repo, 1, rev_id, root_tree, 1).unwrap();
    put_change_meta_entry(
        &store,
        1,
        repo,
        cid,
        &ChangeMetaRecord {
            revisions: vec![rev_id],
            description: "c1".into(),
            owner_user_id: "alice".into(),
            owner_via: vec![],
            status: ChangeStatus::Landed,
        },
    )
    .unwrap();

    // Exceeding `max_visited_commits = 0` triggers `BudgetExceeded`.
    let low_commit_ctx = EvalContext::new(repo).with_limits(QueryLimits {
        max_visited_commits: 0,
        max_scanned_tree_entries: 50_000,
        deadline: Some(Duration::from_secs(2)),
    });
    assert!(matches!(
        eval_revset(&store, &low_commit_ctx, "ancestors(main)"),
        Err(RevsetError::BudgetExceeded(_))
    ));

    // ACL filter prevents `conflicts()` from leaking conflict under denied `secrets/` subtree.
    let allow_all = |_p: &str| true;
    let deny_secrets = |p: &str| !p.starts_with("secrets");
    let ctx_alice = EvalContext::new(repo).with_acl_filter(&allow_all);
    let ctx_bob = EvalContext::new(repo).with_acl_filter(&deny_secrets);
    assert_eq!(eval_revset(&store, &ctx_alice, "conflicts()").unwrap(), vec![rev_id]);
    assert!(eval_revset(&store, &ctx_bob, "conflicts()").unwrap().is_empty());
}

#[test]
fn lazy_ancestry_planner_bounds_range_traversal_and_streaming_limit_without_full_scan() {
    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();
    let repo = "scale-revset";

    // Build a 600-commit chain with indexed `wot_derived::ancestry` records.
    let tree_id = store
        .put_model_object(&WotObject::Tree(TreeObject::new(vec![], None).unwrap()))
        .unwrap();
    let mut revs = Vec::with_capacity(600);
    let mut parents = Vec::new();
    for seq in 1..=600u64 {
        let cid = ChangeId::new_v7();
        let rev = RevisionObject {
            change_id: cid,
            parents: parents.clone(),
            tree: tree_id,
            by: ByChain::user("alice", "Alice", "alice@wot.local"),
            provenance: Provenance::default(),
            timestamps: Timestamps {
                commit_ns: i64::try_from(seq).unwrap() * 1000,
                author_ns: i64::try_from(seq).unwrap() * 1000,
                commit_tz_min: 0,
                author_tz_min: 0,
            },
            description: format!("c{seq}"),
            changed: vec![],
            git_meta_hash: None,
            co_authors: Vec::new(),
            predecessors: Vec::new(),
            git_author: None,
        };
        let rev_id = store.put_model_object(&WotObject::Revision(rev)).unwrap();
        put_main_seq_entry(&store, 1, repo, seq, rev_id, tree_id, i64::try_from(seq).unwrap()).unwrap();
        put_change_meta_entry(
            &store,
            1,
            repo,
            cid,
            &ChangeMetaRecord {
                revisions: vec![rev_id],
                description: format!("c{seq}"),
                owner_user_id: "alice".into(),
                owner_via: vec![],
                status: ChangeStatus::Landed,
            },
        )
        .unwrap();
        wot_derived::index_revision_ancestry(&store, repo, rev_id, Some(seq)).unwrap();
        revs.push(rev_id);
        parents = vec![rev_id];
    }

    // Strict commit-visit budget = 15 MUST STILL SUCCEED on `main@595..main@600` (proving zero full-history walk!).
    let tight_ctx = EvalContext::new(repo).with_limits(QueryLimits {
        max_visited_commits: 15,
        max_scanned_tree_entries: 100,
        deadline: Some(Duration::from_secs(2)),
    });
    let res = eval_revset(&store, &tight_ctx, "main@595..main@600").unwrap();
    assert_eq!(res.len(), 5);
    assert_eq!(res[0], revs[599]);
    assert_eq!(res[4], revs[595]);

    // `ancestors(main@600) & ~ancestors(main@596)` uses the exact same lazy ancestry diff.
    let diff_res = eval_revset(&store, &tight_ctx, "ancestors(main@600) & ~ancestors(main@596)").unwrap();
    assert_eq!(diff_res.len(), 4);
    assert_eq!(diff_res[0], revs[599]);

    // Streaming limit stops traversal cleanly within tight commit budget!
    let limited = wot_revset::eval_revset_bounded(&store, &tight_ctx, "ancestors(main@600)", 3).unwrap();
    assert_eq!(limited, vec![revs[599], revs[598], revs[597]]);
}
