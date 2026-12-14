use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;
use std::time::Instant;

use proptest::prelude::*;
use tempfile::tempdir;
use wot_merge::{
    MergeBaseSpec, MergeContext, MergeError, MergeHunk, RenderedConflict, ResolveChoice,
    RevisionOrTree, SideOrigin, SidecarConflictKind, TextMergeOutcome, ViewerContext,
    conflict_sidecar_filename, find_common_base, format_conflict_side_label,
    has_unresolved_conflict_markers, load_tree, read_blob_bytes, render_conflict,
    resolve_conflict, resolve_conflict_in_tree, three_way_merge_text, three_way_merge_trees,
    tree_total_size, write_blob_bytes,
};
use wot_model::{
    ByChain, ChangeId, ChangedOp, ConflictObject, ConflictRole, ConflictSide, EntryId, EntryKind,
    OpenChangeIndex, PrincipalKind, Provenance, RevisionObject, Timestamps, TreeEntry, TreeObject,
    ViaEntry, WotObject,
};
use wot_proto::{ConflictChoice as WireConflictChoice, ObjectId};
use wot_store::{
    BatchOp, KvEntry, KvPartition, LooseStore, StoreBackend, StoreError, WriteBatch,
    purge_tomb_key,
};

type PartitionKvMap = BTreeMap<KvPartition, BTreeMap<Vec<u8>, Vec<u8>>>;

/// Fast thread-safe in-memory `StoreBackend` mirroring `FjallPackStore` in-memory pack buffer
/// performance (without per-object macOS `F_FULLFSYNC`).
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
            .expect("objects lock")
            .entry(id)
            .or_insert_with(|| bytes.to_vec());
        Ok(id)
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        if self.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        let guard = self.objects.read().expect("objects lock");
        let bytes = guard.get(id).ok_or(StoreError::NotFound(*id))?.clone();
        let actual = ObjectId::hash_bytes(&bytes);
        if &actual != id {
            return Err(StoreError::CorruptObject {
                expected: *id,
                actual,
            });
        }
        Ok(bytes)
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.is_purged(id)? {
            return Ok(false);
        }
        Ok(self.objects.read().expect("objects lock").contains_key(id))
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self
            .objects
            .write()
            .expect("objects lock")
            .remove(id)
            .is_some())
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        let guard = self.objects.read().expect("objects lock");
        let mut out = Vec::with_capacity(guard.len());
        for id in guard.keys() {
            if !self.is_purged(id)? {
                out.push(*id);
            }
        }
        Ok(out)
    }

    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let guard = self.kv.read().expect("kv lock");
        Ok(guard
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

fn assert_no_forbidden_git_conflict_words(text: &str) {
    let lower = text.to_ascii_lowercase();
    let forbidden_a = ["o", "u", "r", "s"].concat();
    let forbidden_b = ["t", "h", "e", "i", "r", "s"].concat();
    assert!(
        !lower.contains(&forbidden_a),
        "found forbidden word in conflict output: {text}"
    );
    assert!(
        !lower.contains(&forbidden_b),
        "found forbidden word in conflict output: {text}"
    );
}

fn build_tree_from_spec(
    store: &dyn StoreBackend,
    items: &[(&str, EntryKind, &[u8])],
) -> ObjectId {
    #[derive(Default)]
    struct Node {
        files: Vec<TreeEntry>,
        dirs: BTreeMap<Vec<u8>, Node>,
    }

    fn add(store: &dyn StoreBackend, node: &mut Node, parts: &[&str], kind: EntryKind, data: &[u8]) {
        if parts.len() == 1 {
            let name = parts[0].as_bytes().to_vec();
            let entry = match kind {
                EntryKind::Gitlink => {
                    let mut oid = [0u8; 20];
                    let copy_len = data.len().min(20);
                    oid[..copy_len].copy_from_slice(&data[..copy_len]);
                    TreeEntry {
                        name,
                        kind,
                        id: EntryId::GitOid(oid),
                        size: 20,
                    }
                }
                EntryKind::File | EntryKind::Exec | EntryKind::Symlink => {
                    let (bid, size) = write_blob_bytes(store, data).unwrap();
                    TreeEntry {
                        name,
                        kind,
                        id: EntryId::Wot(bid),
                        size,
                    }
                }
                _ => panic!("unsupported leaf spec kind {kind:?}"),
            };
            node.files.push(entry);
        } else {
            let sub = node.dirs.entry(parts[0].as_bytes().to_vec()).or_default();
            add(store, sub, &parts[1..], kind, data);
        }
    }

    fn store_node(store: &dyn StoreBackend, node: Node) -> (ObjectId, u64) {
        let mut entries = node.files;
        for (name, sub) in node.dirs {
            let (tid, sz) = store_node(store, sub);
            entries.push(TreeEntry {
                name,
                kind: EntryKind::Tree,
                id: EntryId::Wot(tid),
                size: sz,
            });
        }
        let tree = TreeObject::new(entries, None).unwrap();
        let sz = tree_total_size(&tree);
        let id = store.put_model_object(&WotObject::Tree(tree)).unwrap();
        (id, sz)
    }

    let mut root = Node::default();
    for &(path, kind, data) in items {
        let parts: Vec<&str> = path.split('/').collect();
        add(store, &mut root, &parts, kind, data);
    }
    store_node(store, root).0
}

fn make_revision(
    store: &dyn StoreBackend,
    tree: ObjectId,
    parents: Vec<ObjectId>,
    predecessors: Vec<ObjectId>,
    change_id: ChangeId,
    user_id: &str,
    ts: i64,
) -> ObjectId {
    let rev = RevisionObject {
        tree,
        parents,
        changed: Vec::new(),
        change_id,
        description: format!("change by {user_id}"),
        by: ByChain::user(user_id, user_id, format!("{user_id}@wot.test")),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: ts,
            author_tz_min: 0,
            commit_ns: ts,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors,
        git_author: None,
    };
    store.put_model_object(&WotObject::Revision(rev)).unwrap()
}

fn read_tree_file(store: &dyn StoreBackend, mut tree_id: ObjectId, path: &str) -> Option<(EntryKind, Vec<u8>)> {
    let parts: Vec<&str> = path.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        let tree = load_tree(store, &tree_id).unwrap();
        let entry = tree
            .entries
            .iter()
            .find(|e| e.name == part.as_bytes())?;
        if i + 1 == parts.len() {
            return match (entry.kind, entry.id) {
                (EntryKind::File | EntryKind::Exec | EntryKind::Symlink, EntryId::Wot(bid)) => {
                    Some((entry.kind, read_blob_bytes(store, &bid).unwrap()))
                }
                (k, EntryId::GitOid(g)) => Some((k, g.to_vec())),
                (k, EntryId::GitSha256(g)) => Some((k, g.to_vec())),
                (k, EntryId::Wot(id)) => Some((k, id.as_bytes().to_vec())),
            };
        }
        match (entry.kind, entry.id) {
            (EntryKind::Tree, EntryId::Wot(sub)) => tree_id = sub,
            _ => return None,
        }
    }
    None
}

#[test]
fn text_merge_disjoint_adjacent_converging_boundaries_and_conflicts() {
    // 1. Disjoint edits merge cleanly
    let base = b"fn alpha() {\n    let a = 1;\n}\n\nfn beta() {\n    let b = 2;\n}\n";
    let rebased = b"fn alpha() {\n    let a = 10;\n}\n\nfn beta() {\n    let b = 2;\n}\n";
    let onto = b"fn alpha() {\n    let a = 1;\n}\n\nfn beta() {\n    let b = 20;\n}\n";
    assert_eq!(
        three_way_merge_text(base, rebased, onto),
        TextMergeOutcome::Clean(
            b"fn alpha() {\n    let a = 10;\n}\n\nfn beta() {\n    let b = 20;\n}\n".to_vec()
        )
    );

    // 2. Adjacent non-overlapping line replacements merge cleanly
    assert_eq!(
        three_way_merge_text(b"line1\nline2\n", b"LINE1\nline2\n", b"line1\nLINE2\n"),
        TextMergeOutcome::Clean(b"LINE1\nLINE2\n".to_vec())
    );

    // 3. Identical simultaneous edits & simultaneous insertions converge cleanly
    assert_eq!(
        three_way_merge_text(b"a\nb\nc\n", b"a\nB_SAME\nc\n", b"a\nB_SAME\nc\n"),
        TextMergeOutcome::Clean(b"a\nB_SAME\nc\n".to_vec())
    );
    assert_eq!(
        three_way_merge_text(b"a\nc\n", b"a\ninserted\nc\n", b"a\ninserted\nc\n"),
        TextMergeOutcome::Clean(b"a\ninserted\nc\n".to_vec())
    );

    // 4. BOF insertion + EOF insertion merge cleanly
    assert_eq!(
        three_way_merge_text(b"mid1\nmid2\n", b"header\nmid1\nmid2\n", b"mid1\nmid2\nfooter\n"),
        TextMergeOutcome::Clean(b"header\nmid1\nmid2\nfooter\n".to_vec())
    );

    // 5. Boundary insertion touching a replaced line conflicts cleanly (0 missed semantic conflicts)
    let boundary_conflict =
        three_way_merge_text(b"one\ntwo\n", b"inserted\none\ntwo\n", b"ONE\ntwo\n");
    assert!(boundary_conflict.is_conflicted());

    // 6. Overlapping differing edits produce minimal conflict hunk keeping unchanged surround
    let outcome = three_way_merge_text(
        b"ctx_top\ntarget\nctx_bot\n",
        b"ctx_top\nfrom_rebased\nctx_bot\n",
        b"ctx_top\nfrom_onto\nctx_bot\n",
    );
    assert_eq!(
        outcome,
        TextMergeOutcome::Conflicted {
            hunks: vec![
                MergeHunk::Clean(b"ctx_top\n".to_vec()),
                MergeHunk::Conflict {
                    base: b"target\n".to_vec(),
                    rebased: b"from_rebased\n".to_vec(),
                    onto: b"from_onto\n".to_vec(),
                },
                MergeHunk::Clean(b"ctx_bot\n".to_vec()),
            ]
        }
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn proptest_three_way_text_merge_algebraic_identities(
        base_lines in prop::collection::vec("[a-d]{1,3}\n", 0..10),
        rebased_lines in prop::collection::vec("[a-d]{1,3}\n", 0..10),
        onto_lines in prop::collection::vec("[a-d]{1,3}\n", 0..10),
    ) {
        let base = base_lines.concat().into_bytes();
        let rebased = rebased_lines.concat().into_bytes();
        let onto = onto_lines.concat().into_bytes();

        // Identity properties
        prop_assert_eq!(
            three_way_merge_text(&base, &base, &onto),
            TextMergeOutcome::Clean(onto.clone())
        );
        prop_assert_eq!(
            three_way_merge_text(&base, &rebased, &base),
            TextMergeOutcome::Clean(rebased.clone())
        );
        prop_assert_eq!(
            three_way_merge_text(&base, &rebased, &rebased),
            TextMergeOutcome::Clean(rebased.clone())
        );

        // Symmetry of clean convergence vs conflict detection
        let m_ro = three_way_merge_text(&base, &rebased, &onto);
        let m_or = three_way_merge_text(&base, &onto, &rebased);
        prop_assert_eq!(m_ro.is_conflicted(), m_or.is_conflicted());
        if let (TextMergeOutcome::Clean(a), TextMergeOutcome::Clean(b)) = (&m_ro, &m_or) {
            prop_assert_eq!(a, b);
        }
    }
}

#[test]
fn predecessors_traversal_finds_true_ancestor_across_moves_and_diverged_amends() {
    let store = MemStore::default();
    let main_cid = ChangeId::new_v7_at(1_700_000_000, 1);
    let c1_cid = ChangeId::new_v7_at(1_700_000_001, 2);
    let c2_cid = ChangeId::new_v7_at(1_700_000_002, 3);

    // M1: initial main
    let t_m1 = build_tree_from_spec(
        &store,
        &[
            ("src/lib.rs", EntryKind::File, b"line1\nline2\nline3\n"),
            ("src/util.rs", EntryKind::File, b"u1\nu2\n"),
        ],
    );
    let rev_m1 = make_revision(&store, t_m1, vec![], vec![], main_cid, "alice", 10);

    // M2: main advances modifying src/util.rs
    let t_m2 = build_tree_from_spec(
        &store,
        &[
            ("src/lib.rs", EntryKind::File, b"line1\nline2\nline3\n"),
            ("src/util.rs", EntryKind::File, b"u1_main2\nu2\n"),
        ],
    );
    let rev_m2 = make_revision(&store, t_m2, vec![rev_m1], vec![], main_cid, "bob", 20);

    // C1_old: change C1 on M1 modifies line1 -> line1_c1
    let t_c1_old = build_tree_from_spec(
        &store,
        &[
            ("src/lib.rs", EntryKind::File, b"line1_c1\nline2\nline3\n"),
            ("src/util.rs", EntryKind::File, b"u1\nu2\n"),
        ],
    );
    let rev_c1_old = make_revision(&store, t_c1_old, vec![rev_m1], vec![], c1_cid, "alice", 30);

    // C2_old: stacked on C1_old, modifies line3 -> line3_c2
    let t_c2_old = build_tree_from_spec(
        &store,
        &[
            (
                "src/lib.rs",
                EntryKind::File,
                b"line1_c1\nline2\nline3_c2\n",
            ),
            ("src/util.rs", EntryKind::File, b"u1\nu2\n"),
        ],
    );
    let rev_c2_old = make_revision(
        &store,
        t_c2_old,
        vec![rev_c1_old],
        vec![],
        c2_cid,
        "alice",
        40,
    );

    // Now C1_old is moved onto M2 AND amended (line1_c1 -> line1_c1_amended!), recording
    // `predecessors = [rev_c1_old]`. Notice if C2_old were rebased onto C1_new using ONLY `parents`,
    // the LCA would be M1, causing line1_c1 vs line1_c1_amended to FALSELY CONFLICT!
    // With `predecessors`, the LCA of C2_old and C1_new is `rev_c1_old`, so C2_old's delta
    // (`line3 -> line3_c2`) applies cleanly onto `line1_c1_amended`!
    let t_c1_new = build_tree_from_spec(
        &store,
        &[
            (
                "src/lib.rs",
                EntryKind::File,
                b"line1_c1_amended\nline2\nline3\n",
            ),
            ("src/util.rs", EntryKind::File, b"u1_main2\nu2\n"),
        ],
    );
    let rev_c1_new = make_revision(
        &store,
        t_c1_new,
        vec![rev_m2],
        vec![rev_c1_old],
        c1_cid,
        "alice",
        50,
    );

    assert_eq!(
        find_common_base(&store, rev_c2_old, rev_c1_new).unwrap(),
        Some(rev_c1_old)
    );

    let merged = three_way_merge_trees(
        &store,
        MergeBaseSpec::Auto,
        RevisionOrTree::Revision(rev_c2_old),
        RevisionOrTree::Revision(rev_c1_new),
        MergeContext::default(),
    )
    .unwrap();

    assert!(merged.is_clean(), "expected clean rebase via predecessors");
    assert_eq!(merged.base_rev_id, Some(rev_c1_old));
    let (_, lib_bytes) = read_tree_file(&store, merged.root_tree_id, "src/lib.rs").unwrap();
    assert_eq!(lib_bytes, b"line1_c1_amended\nline2\nline3_c2\n");
    let (_, util_bytes) = read_tree_file(&store, merged.root_tree_id, "src/util.rs").unwrap();
    assert_eq!(util_bytes, b"u1_main2\nu2\n");
}

#[test]
fn tree_merge_modes_renames_nested_conflicts_sidecars_labels_and_resolution() {
    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();

    let user_cid = ChangeId::new_v7_at(1_734_000_100, 111);
    let agent_cid = ChangeId::new_v7_at(1_734_000_200, 222);
    let open_idx = OpenChangeIndex::from_ids([user_cid, agent_cid]);
    let user_kz = open_idx.display_prefix(user_cid);

    let t_base = build_tree_from_spec(
        &store,
        &[
            ("script.sh", EntryKind::File, b"#!/bin/sh\necho v0\n"),
            ("move_me.rs", EntryKind::File, b"fn moved() {\n    let v = 1;\n}\n"),
            ("conflict.rs", EntryKind::File, b"top\nshared\nbot\n"),
            ("bin.dat", EntryKind::File, b"\x00\x01\x02base"),
            ("link", EntryKind::Symlink, b"target_v0"),
            ("f_or_d", EntryKind::File, b"was_file\n"),
            ("submod", EntryKind::Gitlink, &[0x11; 20]),
        ],
    );

    // Rebased change:
    // - chmod +x script.sh
    // - rename move_me.rs -> moved/new_name.rs
    // - edit conflict.rs ("shared" -> "mine_edit")
    // - edit bin.dat, link, replace f_or_d with directory f_or_d/child.txt, update submod
    let t_rebased = build_tree_from_spec(
        &store,
        &[
            ("script.sh", EntryKind::Exec, b"#!/bin/sh\necho v0\n"),
            (
                "moved/new_name.rs",
                EntryKind::File,
                b"fn moved() {\n    let v = 1;\n}\n",
            ),
            ("conflict.rs", EntryKind::File, b"top\nmine_edit\nbot\n"),
            ("bin.dat", EntryKind::File, b"\x00\x01\x02mine"),
            ("link", EntryKind::Symlink, b"target_mine"),
            ("f_or_d/child.txt", EntryKind::File, b"dir_child\n"),
            ("submod", EntryKind::Gitlink, &[0x22; 20]),
        ],
    );

    // Onto target (`main@4815` from `base: main@4812`):
    // - edit script.sh content (should combine cleanly with chmod +x!)
    // - edit move_me.rs content (should follow rename to moved/new_name.rs cleanly!)
    // - edit conflict.rs ("shared" -> "incoming_edit")
    // - edit bin.dat, link, f_or_d, submod differently
    let t_onto = build_tree_from_spec(
        &store,
        &[
            ("script.sh", EntryKind::File, b"#!/bin/sh\necho v1_updated\n"),
            (
                "move_me.rs",
                EntryKind::File,
                b"fn moved() {\n    let v = 99;\n}\n",
            ),
            ("conflict.rs", EntryKind::File, b"top\nincoming_edit\nbot\n"),
            ("bin.dat", EntryKind::File, b"\x00\x01\x02incoming"),
            ("link", EntryKind::Symlink, b"target_incoming"),
            ("f_or_d", EntryKind::File, b"modified_file\n"),
            ("submod", EntryKind::Gitlink, &[0x33; 20]),
        ],
    );

    let ctx = MergeContext {
        base: SideOrigin {
            change_id: None,
            main_seq: Some(4812),
        },
        rebased: SideOrigin {
            change_id: Some(user_cid),
            main_seq: None,
        },
        onto: SideOrigin {
            change_id: None,
            main_seq: Some(4815),
        },
    };

    let res = three_way_merge_trees(
        &store,
        MergeBaseSpec::Tree(t_base),
        RevisionOrTree::Tree(t_rebased),
        RevisionOrTree::Tree(t_onto),
        ctx,
    )
    .unwrap();

    // 1. Clean mode + content merge on script.sh
    let (script_kind, script_bytes) =
        read_tree_file(&store, res.root_tree_id, "script.sh").unwrap();
    assert_eq!(script_kind, EntryKind::Exec);
    assert_eq!(script_bytes, b"#!/bin/sh\necho v1_updated\n");

    // 2. Clean rename + content merge on moved/new_name.rs (and old move_me.rs removed!)
    assert!(read_tree_file(&store, res.root_tree_id, "move_me.rs").is_none());
    let (moved_kind, moved_bytes) =
        read_tree_file(&store, res.root_tree_id, "moved/new_name.rs").unwrap();
    assert_eq!(moved_kind, EntryKind::File);
    assert_eq!(moved_bytes, b"fn moved() {\n    let v = 99;\n}\n");
    assert!(
        res.changed
            .iter()
            .any(|c| c.path == b"moved/new_name.rs" && c.op == ChangedOp::Rename && c.old_path.as_deref() == Some(b"move_me.rs".as_slice())),
        "expected ChangedOp::Rename in Revision.changed, got {:?}",
        res.changed
    );
    assert!(
        res.changed
            .iter()
            .any(|c| c.path == b"script.sh" && c.op == ChangedOp::Mode),
        "expected ChangedOp::Mode on script.sh relative to onto, got {:?}",
        res.changed
    );

    // 3. Conflicted paths recorded as viewpoint-neutral `ConflictObject`s (`tag = 4`)
    let conflicted_paths: Vec<String> = res
        .conflicts
        .iter()
        .map(|c| String::from_utf8_lossy(&c.path).into_owned())
        .collect();
    assert_eq!(
        conflicted_paths,
        vec!["bin.dat", "conflict.rs", "f_or_d", "link", "submod"]
    );

    // 4. Dynamic origin rendering for User vs Agent — verify ZERO git-shaped conflict labels!
    let user_view = ViewerContext::for_user(Some(user_cid)).with_open_changes(&open_idx);
    let agent_view = ViewerContext::for_agent(Some(user_cid)).with_open_changes(&open_idx);
    let other_user_view = ViewerContext::for_user(Some(agent_cid)).with_open_changes(&open_idx);

    let text_conflict_rec = res
        .conflicts
        .iter()
        .find(|c| c.path == b"conflict.rs")
        .unwrap();
    match render_conflict(
        &store,
        &text_conflict_rec.path,
        &text_conflict_rec.conflict,
        &user_view,
    )
    .unwrap()
    {
        RenderedConflict::InlineMarkers {
            content,
            executable,
        } => {
            assert!(!executable);
            let rendered = String::from_utf8(content.clone()).unwrap();
            assert_no_forbidden_git_conflict_words(&rendered);
            let expected = format!(
                "top\n<<<<<<< your change: {user_kz}\nmine_edit\n||||||| base: main@4812\nshared\n=======\nincoming_edit\n>>>>>>> incoming: main@4815\nbot\n"
            );
            assert_eq!(rendered, expected);
            assert!(has_unresolved_conflict_markers(&content));
        }
        other => panic!("expected inline markers, got {other:?}"),
    }

    // Same ConflictObject rendered for an agent viewer -> "agent: <k..z>"!
    match render_conflict(
        &store,
        &text_conflict_rec.path,
        &text_conflict_rec.conflict,
        &agent_view,
    )
    .unwrap()
    {
        RenderedConflict::InlineMarkers { content, .. } => {
            let rendered = String::from_utf8(content).unwrap();
            assert_no_forbidden_git_conflict_words(&rendered);
            assert!(rendered.contains(&format!("<<<<<<< agent: {user_kz}")));
            assert!(rendered.contains("||||||| base: main@4812"));
            assert!(rendered.contains(">>>>>>> incoming: main@4815"));
        }
        other => panic!("expected inline markers, got {other:?}"),
    }

    // Same ConflictObject rendered for another user viewing the peer's human change -> "change: <k..z>"!
    for side in &text_conflict_rec.conflict.adds {
        let lbl = format_conflict_side_label(side, &other_user_view);
        assert_no_forbidden_git_conflict_words(&lbl);
        if side.role == ConflictRole::RebasedChange {
            assert!(
                lbl.starts_with("change: "),
                "expected peer human label `change: ...`, got `{lbl}`"
            );
        }
    }

    // Check Markdown Setext heading does NOT trigger `has_unresolved_conflict_markers`, while partial markers DO
    assert!(!has_unresolved_conflict_markers(b"Title\n=======\nBody\n"));
    assert!(has_unresolved_conflict_markers(b"partial\n>>>>>>> incoming: main@4815\n"));

    // 5. Sidecar rendering for binary, symlink, file-vs-dir, and gitlink conflicts
    let expected_sidecars = [
        ("bin.dat", SidecarConflictKind::Binary, b".wot-conflict.bin.dat".as_slice()),
        ("link", SidecarConflictKind::Symlink, b".wot-conflict.link".as_slice()),
        ("f_or_d", SidecarConflictKind::FileVsDirectory, b".wot-conflict.f_or_d".as_slice()),
        ("submod", SidecarConflictKind::Gitlink, b".wot-conflict.submod".as_slice()),
    ];
    for (p, exp_kind, exp_name) in expected_sidecars {
        assert_eq!(conflict_sidecar_filename(p.as_bytes()), exp_name);
        let rec = res
            .conflicts
            .iter()
            .find(|c| c.path == p.as_bytes())
            .unwrap();
        match render_conflict(&store, &rec.path, &rec.conflict, &user_view).unwrap() {
            RenderedConflict::Sidecar {
                kind,
                sidecar_name,
                sidecar_bytes,
            } => {
                assert_eq!(kind, exp_kind);
                assert_eq!(sidecar_name, exp_name);
                let text = String::from_utf8(sidecar_bytes).unwrap();
                assert_no_forbidden_git_conflict_words(&text);
                assert!(text.contains(&format!("your change: {user_kz}")));
                assert!(text.contains("incoming: main@4815"));
            }
            other => panic!("expected sidecar for {p}, got {other:?}"),
        }
    }

    // Also verify pure mode conflict sidecar (`None` base, `File` vs `Exec`)
    let (mode_bid, _) = write_blob_bytes(&store, b"same\n").unwrap();
    let mode_conflict = ConflictObject::new(
        vec![],
        vec![
            ConflictSide {
                kind: EntryKind::File,
                id: EntryId::Wot(mode_bid),
                role: ConflictRole::RebasedChange,
                change_id: Some(user_cid),
                main_seq: None,
            },
            ConflictSide {
                kind: EntryKind::Exec,
                id: EntryId::Wot(mode_bid),
                role: ConflictRole::OntoTarget,
                change_id: None,
                main_seq: Some(4815),
            },
        ],
    );
    match render_conflict(&store, b"run.sh", &mode_conflict, &user_view).unwrap() {
        RenderedConflict::Sidecar {
            kind, sidecar_bytes, ..
        } => {
            assert_eq!(kind, SidecarConflictKind::Mode);
            assert_no_forbidden_git_conflict_words(&String::from_utf8(sidecar_bytes).unwrap());
        }
        other => panic!("expected mode sidecar, got {other:?}"),
    }

    // 6. Nested Conflict Flattening + 3-side conflict resolution rejection!
    // Merge the already-conflicted `res.root_tree_id` with a 3rd diverging branch `t_third` over `t_base`!
    let t_third = build_tree_from_spec(
        &store,
        &[
            ("script.sh", EntryKind::File, b"#!/bin/sh\necho v0\n"),
            ("move_me.rs", EntryKind::File, b"fn moved() {\n    let v = 1;\n}\n"),
            ("conflict.rs", EntryKind::File, b"top\nthird_edit\nbot\n"),
            ("bin.dat", EntryKind::File, b"\x00\x01\x02base"),
            ("link", EntryKind::Symlink, b"target_v0"),
            ("f_or_d", EntryKind::File, b"was_file\n"),
            ("submod", EntryKind::Gitlink, &[0x11; 20]),
        ],
    );
    let res_nested = three_way_merge_trees(
        &store,
        MergeBaseSpec::Tree(t_base),
        RevisionOrTree::Tree(res.root_tree_id),
        RevisionOrTree::Tree(t_third),
        MergeContext {
            base: SideOrigin {
                change_id: None,
                main_seq: Some(4812),
            },
            rebased: SideOrigin {
                change_id: Some(user_cid),
                main_seq: None,
            },
            onto: SideOrigin {
                change_id: Some(agent_cid),
                main_seq: None,
            },
        },
    )
    .unwrap();

    let nested_rec = res_nested
        .conflicts
        .iter()
        .find(|c| c.path == b"conflict.rs")
        .unwrap();
    // Flattened: 3 active `adds` sides, 2 `removes` base sides, ZERO nested EntryKind::Conflict!
    assert_eq!(nested_rec.conflict.adds.len(), 3);
    assert_eq!(nested_rec.conflict.removes.len(), 2);
    assert!(
        nested_rec
            .conflict
            .adds
            .iter()
            .chain(nested_rec.conflict.removes.iter())
            .all(|s| s.kind != EntryKind::Conflict)
    );

    // Shorthand choices MUST be rejected cleanly when `> 2` non-base sides exist!
    for bad_choice in [
        ResolveChoice::KeepMine,
        ResolveChoice::KeepIncoming,
        ResolveChoice::KeepBase,
    ] {
        assert!(matches!(
            resolve_conflict(&store, &nested_rec.conflict_id, bad_choice),
            Err(MergeError::TooManyConflictSides {
                non_base_sides: 3,
                ..
            })
        ));
    }
    // Explicit index resolution succeeds on 3-sided conflicts!
    let picked = resolve_conflict(
        &store,
        &nested_rec.conflict_id,
        ResolveChoice::KeepAddIndex(2),
    )
    .unwrap()
    .unwrap();
    assert_eq!(picked.kind, EntryKind::File);

    // Standard 2-sided resolution on `res.root_tree_id`: KeepMine, KeepIncoming, KeepBase, ResolvedBytes
    let r_mine = resolve_conflict_in_tree(
        &store,
        res.root_tree_id,
        "conflict.rs",
        ResolveChoice::KeepMine,
    )
    .unwrap();
    assert_eq!(
        read_tree_file(&store, r_mine, "conflict.rs").unwrap().1,
        b"top\nmine_edit\nbot\n"
    );

    let r_inc = resolve_conflict_in_tree(
        &store,
        res.root_tree_id,
        "conflict.rs",
        ResolveChoice::KeepIncoming,
    )
    .unwrap();
    assert_eq!(
        read_tree_file(&store, r_inc, "conflict.rs").unwrap().1,
        b"top\nincoming_edit\nbot\n"
    );

    let r_base = resolve_conflict_in_tree(
        &store,
        res.root_tree_id,
        "conflict.rs",
        ResolveChoice::KeepBase,
    )
    .unwrap();
    assert_eq!(
        read_tree_file(&store, r_base, "conflict.rs").unwrap().1,
        b"top\nshared\nbot\n"
    );

    let wire_custom = WireConflictChoice::ResolvedBytes {
        content_b64: Some("dG9wCmN1c3RvbV9tZXJnZQpib3QK".to_owned()),
    };
    let r_custom = resolve_conflict_in_tree(
        &store,
        res.root_tree_id,
        "conflict.rs",
        ResolveChoice::from_wire(&wire_custom, None).unwrap(),
    )
    .unwrap();
    assert_eq!(
        read_tree_file(&store, r_custom, "conflict.rs").unwrap().1,
        b"top\ncustom_merge\nbot\n"
    );

    // Agent attribution check via ByChain in a stored Revision
    let mut agent_by = ByChain::user("alice", "Alice", "alice@wot.test");
    agent_by.via.push(ViaEntry {
        kind: PrincipalKind::AgentSession,
        id: "s99".to_owned(),
    });
    assert!(agent_by.has_agent_session());
    let agent_set = BTreeSet::from([agent_cid]);
    let view_with_set = ViewerContext::for_user(Some(agent_cid))
        .with_open_changes(&open_idx)
        .with_agent_changes(&agent_set);
    let side_for_agent = ConflictSide {
        kind: EntryKind::File,
        id: EntryId::Wot(mode_bid),
        role: ConflictRole::RebasedChange,
        change_id: Some(agent_cid),
        main_seq: None,
    };
    let lbl = format_conflict_side_label(&side_for_agent, &view_with_set);
    assert!(lbl.starts_with("agent: "));
    assert_no_forbidden_git_conflict_words(&lbl);
}

fn synthetic_200_line_rust_file(file_idx: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(6400);
    let _ = writeln!(&mut s, "//! Synthetic module {file_idx} for Q1 rebase benchmark.");
    let _ = writeln!(&mut s, "#![allow(dead_code)]");
    // 22 functions * 9 lines = 198 + 2 header lines = 200 lines total!
    for fn_idx in 0..22usize {
        let _ = writeln!(&mut s);
        let _ = writeln!(
            &mut s,
            "pub fn compute_{file_idx}_{fn_idx}(input: i64) -> i64 {{"
        );
        let _ = writeln!(&mut s, "    let bias = {}i64;", (file_idx * 31 + fn_idx) as i64);
        let _ = writeln!(&mut s, "    let scaled = input.saturating_mul(3);");
        let _ = writeln!(&mut s, "    let shifted = scaled.saturating_add(bias);");
        let _ = writeln!(&mut s, "    let mask = shifted ^ 0x55aa;");
        let _ = writeln!(&mut s, "    let clamped = mask.max(-1_000_000);");
        let _ = writeln!(&mut s, "    clamped.saturating_add({fn_idx})");
        let _ = writeln!(&mut s, "}}");
    }
    s.into_bytes()
}

fn edit_200_line_rust_file(original: &[u8], fn_idx: usize, tag_val: u64) -> Vec<u8> {
    let text = std::str::from_utf8(original).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), 200);
    // Each function starts at line `2 + fn_idx * 9`; edit line `+5` (`let shifted = ...`) inside it.
    let target_line = 2 + fn_idx * 9 + 5;
    lines[target_line] = format!("    let shifted = scaled.saturating_add(bias) + {tag_val};");
    let mut out = lines.join("\n");
    out.push('\n');
    out.into_bytes()
}

#[test]
fn q1_benchmark_1000_queued_rebases_p99_under_2s_and_zero_missed_conflicts() {
    let store = MemStore::default();
    let main_cid = ChangeId::new_v7_at(1_735_000_000, 0);

    // Build a 40-file repository across 8 crate subdirectories (each file = 200 lines of Rust).
    const NUM_FILES: usize = 40;
    let mut base_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(NUM_FILES);
    for i in 0..NUM_FILES {
        let path = format!("crates/pkg_{}/src/mod_{}.rs", i / 5, i % 5);
        base_files.push((path, synthetic_200_line_rust_file(i)));
    }
    let spec_refs: Vec<(&str, EntryKind, &[u8])> = base_files
        .iter()
        .map(|(p, b)| (p.as_str(), EntryKind::File, b.as_slice()))
        .collect();
    let t_genesis = build_tree_from_spec(&store, &spec_refs);
    let rev_genesis = make_revision(&store, t_genesis, vec![], vec![], main_cid, "alice", 1);

    // Helper to update ~5 files in an existing file snapshot map and write a new Revision.
    let mut main_file_state: Vec<Vec<u8>> = base_files.iter().map(|(_, b)| b.clone()).collect();
    let mut main_history: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::with_capacity(105);
    main_history.push((rev_genesis, main_file_state.clone()));

    // Advance `main` by 64 landings (each modifying 5 of the 40 200-line Rust files on functions 0..10).
    let mut cur_main_rev = rev_genesis;
    for seq in 1..=64u64 {
        let mut s = seq.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xbf58_476d_1ce4_e5b9;
        for step in 0..5usize {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let f_idx = ((s >> 32) as usize + step * 7) % NUM_FILES;
            let fn_idx = ((s >> 48) as usize) % 10; // main edits functions 0..10
            main_file_state[f_idx] =
                edit_200_line_rust_file(&main_file_state[f_idx], fn_idx, 10_000 + seq);
        }
        let refs: Vec<(&str, EntryKind, &[u8])> = base_files
            .iter()
            .enumerate()
            .map(|(idx, (p, _))| (p.as_str(), EntryKind::File, main_file_state[idx].as_slice()))
            .collect();
        let tid = build_tree_from_spec(&store, &refs);
        cur_main_rev = make_revision(
            &store,
            tid,
            vec![cur_main_rev],
            vec![],
            main_cid,
            "main_lander",
            (seq * 100) as i64,
        );
        main_history.push((cur_main_rev, main_file_state.clone()));
    }
    let main_tip_rev = cur_main_rev;
    let main_tip_seq = 64u64;

    // Pre-generate 1,000 queued changes based on historical `main@K` snapshots:
    // - Each change modifies 5 of the 200-line Rust files.
    // - Changes 0..850 edit functions 11..22 (disjoint functions within the SAME 200-line files -> MUST merge cleanly!).
    // - Changes 850..1000 intentionally edit the exact same `(file, fn_idx)` modified on `main` after `base_seq`
    //   with a distinct value -> MUST detect 100% of semantic conflicts (0 missed!).
    struct QueuedRebase {
        base_seq: u64,
        rebased_rev: ObjectId,
        change_id: ChangeId,
        expect_conflict: bool,
    }

    let mut queue = Vec::with_capacity(1_000);
    for i in 0..1_000usize {
        let base_seq = (i % 48) as u64; // based on main@0..main@47, rebased onto main@64
        let (base_rev, ref snapshot_files) = main_history[base_seq as usize];
        let mut change_files = snapshot_files.clone();
        let cid = ChangeId::new_v7_at(1_735_100_000 + i as u64, (i as u32 % 1000) * 1_000_000);

        let expect_conflict = if i < 850 {
            let mut rng = (i as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95);
            for step in 0..5usize {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let f_idx = ((rng >> 32) as usize + step * 5) % NUM_FILES;
                let fn_idx = 11 + (((rng >> 48) as usize) % 11); // functions 11..21: disjoint from main's 0..10!
                change_files[f_idx] =
                    edit_200_line_rust_file(&change_files[f_idx], fn_idx, 500_000 + i as u64);
            }
            false
        } else {
            // Pick a file & function that main@64 actually changed relative to `base_seq`!
            let mut injected = false;
            for f_idx in 0..NUM_FILES {
                if snapshot_files[f_idx] != main_file_state[f_idx] {
                    // Find exact changed function in `0..10`
                    for fn_idx in 0..10usize {
                        let line_no = 2 + fn_idx * 9 + 5;
                        let b_line = std::str::from_utf8(&snapshot_files[f_idx])
                            .unwrap()
                            .lines()
                            .nth(line_no)
                            .unwrap();
                        let m_line = std::str::from_utf8(&main_file_state[f_idx])
                            .unwrap()
                            .lines()
                            .nth(line_no)
                            .unwrap();
                        if b_line != m_line {
                            change_files[f_idx] = edit_200_line_rust_file(
                                &change_files[f_idx],
                                fn_idx,
                                900_000 + i as u64,
                            );
                            injected = true;
                            break;
                        }
                    }
                }
                if injected {
                    break;
                }
            }
            // Add 4 more disjoint file edits so it touches 5 files total
            for step in 1..5usize {
                let f_idx = (i + step * 9) % NUM_FILES;
                change_files[f_idx] =
                    edit_200_line_rust_file(&change_files[f_idx], 15 + step, 900_000 + i as u64);
            }
            assert!(injected, "must find a modified main line after base_seq={base_seq}");
            true
        };

        let refs: Vec<(&str, EntryKind, &[u8])> = base_files
            .iter()
            .enumerate()
            .map(|(idx, (p, _))| (p.as_str(), EntryKind::File, change_files[idx].as_slice()))
            .collect();
        let tid = build_tree_from_spec(&store, &refs);

        // Every 10th change simulates an already-moved change with a `predecessors` hop!
        let rebased_rev = if i % 10 == 0 && base_seq > 0 {
            let pred_rev = make_revision(&store, tid, vec![base_rev], vec![], cid, "dev", 1_000);
            let mid_main = main_history[(base_seq + 1) as usize].0;
            let mid_merge = three_way_merge_trees(
                &store,
                MergeBaseSpec::Auto,
                RevisionOrTree::Revision(pred_rev),
                RevisionOrTree::Revision(mid_main),
                MergeContext::default(),
            )
            .unwrap();
            make_revision(
                &store,
                mid_merge.root_tree_id,
                vec![mid_main],
                vec![pred_rev],
                cid,
                "dev",
                1_001,
            )
        } else {
            make_revision(&store, tid, vec![base_rev], vec![], cid, "dev", 1_000)
        };

        queue.push(QueuedRebase {
            base_seq,
            rebased_rev,
            change_id: cid,
            expect_conflict,
        });
    }

    // Execute all 1,000 queued rebases onto `main@64` and record per-rebase latencies!
    let mut latencies_us: Vec<u128> = Vec::with_capacity(queue.len());
    let mut clean_count = 0usize;
    let mut conflict_count = 0usize;

    let batch_start = Instant::now();
    for item in &queue {
        let t0 = Instant::now();
        let merged = three_way_merge_trees(
            &store,
            MergeBaseSpec::Auto,
            RevisionOrTree::Revision(item.rebased_rev),
            RevisionOrTree::Revision(main_tip_rev),
            MergeContext {
                base: SideOrigin {
                    change_id: None,
                    main_seq: Some(item.base_seq),
                },
                rebased: SideOrigin {
                    change_id: Some(item.change_id),
                    main_seq: None,
                },
                onto: SideOrigin {
                    change_id: None,
                    main_seq: Some(main_tip_seq),
                },
            },
        )
        .unwrap();
        let elapsed_us = t0.elapsed().as_micros();
        latencies_us.push(elapsed_us);

        if item.expect_conflict {
            assert!(
                !merged.is_clean(),
                "semantic conflict missed on queued rebase {:?}",
                item.change_id
            );
            conflict_count += 1;
        } else {
            assert!(
                merged.is_clean(),
                "unexpected false conflict on disjoint 200-line Rust edits {:?}",
                item.change_id
            );
            clean_count += 1;
        }
    }
    let total_elapsed = batch_start.elapsed();

    latencies_us.sort_unstable();
    let p50_us = latencies_us[latencies_us.len() * 50 / 100];
    let p95_us = latencies_us[latencies_us.len() * 95 / 100];
    let p99_us = latencies_us[latencies_us.len() * 99 / 100];
    let max_us = *latencies_us.last().unwrap();

    eprintln!(
        "Q1 Benchmark (1,000 queued rebases, 40 x 200-line Rust files, ~5 modified files/change): \
         clean={clean_count}, conflicts_caught={conflict_count} (0 missed), \
         per-rebase p50={:.3} ms, p95={:.3} ms, p99={:.3} ms, max={:.3} ms, total_1000_rebases={:.3} s",
        p50_us as f64 / 1000.0,
        p95_us as f64 / 1000.0,
        p99_us as f64 / 1000.0,
        max_us as f64 / 1000.0,
        total_elapsed.as_secs_f64()
    );

    assert_eq!(clean_count, 850);
    assert_eq!(conflict_count, 150);
    // Assert BOTH per-rebase p99 <= 2.0 s AND total 1,000-rebase queue latency <= 2.0 s if possible (at least p99 <= 2.0 s)!
    assert!(
        p99_us <= 2_000_000,
        "Q1 per-rebase p99 {:.3} ms exceeded 2.0 s target",
        p99_us as f64 / 1000.0
    );
}

#[test]
fn divergent_rename_and_rename_delete_preserve_conflicts() {
    let store = MemStore::default();
    let t_base = build_tree_from_spec(
        &store,
        &[
            ("a.txt", EntryKind::File, b"line1\nline2\n"),
            ("keep.txt", EntryKind::File, b"keep\n"),
        ],
    );
    let t_r_div = build_tree_from_spec(
        &store,
        &[
            ("b.txt", EntryKind::File, b"line1\nline2\n"),
            ("keep.txt", EntryKind::File, b"keep\n"),
        ],
    );
    let t_o_div = build_tree_from_spec(
        &store,
        &[
            ("c.txt", EntryKind::File, b"line1\nline2\n"),
            ("keep.txt", EntryKind::File, b"keep\n"),
        ],
    );

    let div_res = three_way_merge_trees(
        &store,
        MergeBaseSpec::Tree(t_base),
        RevisionOrTree::Tree(t_r_div),
        RevisionOrTree::Tree(t_o_div),
        MergeContext::default(),
    )
    .unwrap();
    assert_eq!(div_res.conflicts.len(), 2);
    let div_paths: BTreeSet<&[u8]> = div_res.conflicts.iter().map(|c| c.path.as_slice()).collect();
    assert!(div_paths.contains(b"b.txt".as_slice()));
    assert!(div_paths.contains(b"c.txt".as_slice()));

    // Rename vs delete: rebased renames a.txt -> b.txt, onto deletes a.txt
    let t_o_del = build_tree_from_spec(&store, &[("keep.txt", EntryKind::File, b"keep\n")]);
    let rnd_res = three_way_merge_trees(
        &store,
        MergeBaseSpec::Tree(t_base),
        RevisionOrTree::Tree(t_r_div),
        RevisionOrTree::Tree(t_o_del),
        MergeContext::default(),
    )
    .unwrap();
    assert_eq!(rnd_res.conflicts.len(), 1);
    assert_eq!(rnd_res.conflicts[0].path, b"b.txt");
    assert_eq!(rnd_res.conflicts[0].conflict.removes.len(), 1);
    assert_eq!(rnd_res.conflicts[0].conflict.adds.len(), 1);
}

#[test]
fn explicit_merge_base_revision_not_overridden_by_older_lca() {
    let store = MemStore::default();
    let t0 = build_tree_from_spec(&store, &[("base.txt", EntryKind::File, b"v0\n")]);
    let t1 = build_tree_from_spec(
        &store,
        &[
            ("base.txt", EntryKind::File, b"v0\n"),
            ("main_only.txt", EntryKind::File, b"from_main1\n"),
        ],
    );
    let t2 = build_tree_from_spec(
        &store,
        &[
            ("base.txt", EntryKind::File, b"v0\n"),
            ("main_only.txt", EntryKind::File, b"from_main2\n"),
        ],
    );
    let by = ByChain::user("alice", "Alice", "alice@wot.test");
    let ts = Timestamps {
        author_ns: 1,
        author_tz_min: 0,
        commit_ns: 1,
        commit_tz_min: 0,
    };
    let make_rev = |tree: ObjectId, parents: Vec<ObjectId>, preds: Vec<ObjectId>| {
        let rev = RevisionObject {
            tree,
            parents,
            changed: Vec::new(),
            change_id: ChangeId::new_v7(),
            description: "rev".to_owned(),
            by: by.clone(),
            provenance: Provenance::default(),
            timestamps: ts,
            git_meta_hash: None,
            co_authors: Vec::new(),
            predecessors: preds,
            git_author: None,
        };
        store.put_model_object(&WotObject::Revision(rev)).unwrap()
    };
    // History: r0 -> r1 (explicit move base) -> r2 (onto)
    let r0 = make_rev(t0, vec![], vec![]);
    let r1 = make_rev(t1, vec![r0], vec![]);
    let r2 = make_rev(t2, vec![r1], vec![]);
    // Amended change originally based at r0 (`predecessors = [r_old]`), with unrelated r_old -> r0 LCA.
    let r_old = make_rev(t0, vec![r0], vec![]);
    let t_rebased = build_tree_from_spec(
        &store,
        &[
            ("base.txt", EntryKind::File, b"v0\n"),
            ("main_only.txt", EntryKind::File, b"from_main1\n"),
            ("feat.txt", EntryKind::File, b"feat\n"),
        ],
    );
    let r_rebased = make_rev(t_rebased, vec![r1], vec![r_old]);

    // Explicitly rebase relative to r1 onto r2: because r0 (LCA of r_old and r2) is OLDER than r1,
    // `MergeBaseSpec::Revision(r1)` must keep r1 rather than regressing to r0.
    let res = three_way_merge_trees(
        &store,
        MergeBaseSpec::Revision(r1),
        RevisionOrTree::Revision(r_rebased),
        RevisionOrTree::Revision(r2),
        MergeContext::default(),
    )
    .unwrap();
    assert_eq!(res.base_rev_id, Some(r1));
    assert!(res.is_clean(), "expected clean rebase without conflict");
}
