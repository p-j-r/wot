//! Thorough `git fsck`-style integrity verification tests for `wot_store::verify`
//! covering `FjallPackStore`, `LooseStore`, corruption, `--strict`, `--unreachable`,
//! `--check` overrides, fatal downgrade rejection, ref-log hash chains, and `wot purge`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use ed25519_dalek::SigningKey;
use wot_model::{
    ActionKind, ActionObject, ActionResultCore, BlobObject, ByChain, CborValue, ChangeId,
    EntryId, EntryKind, IntKeyMap, Platform, Provenance, RevisionObject, Timestamps, TreeEntry,
    TreeObject, WotObject, ref_genesis_sha256, ref_log_entry_sha256,
};
use wot_proto::{ObjectId, Sha256Id};
use wot_store::fjall_kv::{MainSeqEntry, main_seq_key, ref_heads_key, ref_logs_key, shard_for_ref};
use wot_store::{
    CheckSeverity, FjallPackStore, KvPartition, LooseStore, PackConfig, PersistMode, StoreBackend,
    StoreBackendKind, VerifyCheckId, VerifyOptions, detect_store_backend, verify_loose_store,
    verify_pack_store, verify_store_path,
};

fn build_sample_graph(store: &dyn StoreBackend) -> (ObjectId, ObjectId, ObjectId, ObjectId) {
    let blob_obj = WotObject::Blob(BlobObject::Inline(b"hello verification\n".to_vec()));
    let blob_id = store.put_obj(&blob_obj.to_cbor_bytes().unwrap()).unwrap();

    let tree_obj = WotObject::Tree(
        TreeObject::new(
            vec![TreeEntry {
                name: b"README.md".to_vec(),
                kind: EntryKind::File,
                id: EntryId::Wot(blob_id),
                size: 19,
            }],
            None,
        )
        .unwrap(),
    );
    let tree_id = store.put_obj(&tree_obj.to_cbor_bytes().unwrap()).unwrap();

    let rev_obj = WotObject::Revision(RevisionObject {
        tree: tree_id,
        parents: Vec::new(),
        changed: Vec::new(),
        change_id: ChangeId::new_v7(),
        description: "initial clean commit".to_owned(),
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
    });
    let rev_id = store.put_obj(&rev_obj.to_cbor_bytes().unwrap()).unwrap();

    // Write valid main_seq + ref_heads + ref_logs genesis & entry 1.
    let shard = shard_for_ref("demo", "main");
    let gen_sha = ref_genesis_sha256("demo", "main");
    let e1_sha = ref_log_entry_sha256(
        1,
        &gen_sha,
        "alice",
        1_700_000_000_000_000_000,
        "land",
        ObjectId::ZERO.as_bytes(),
        rev_id.as_bytes(),
    )
    .unwrap();

    let encode_row = |prev: &Sha256Id, seq_old: &ObjectId, seq_new: &ObjectId, reason: &str, entry: &Sha256Id| {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(prev.as_bytes().to_vec()));
        m.insert(1, CborValue::text("alice"));
        m.insert(2, CborValue::sint(1_700_000_000_000_000_000));
        m.insert(3, CborValue::text(reason));
        m.insert(4, CborValue::bytes(seq_old.as_bytes().to_vec()));
        m.insert(5, CborValue::bytes(seq_new.as_bytes().to_vec()));
        m.insert(6, CborValue::bytes(entry.as_bytes().to_vec()));
        m.encode().unwrap()
    };

    let mut head_map = IntKeyMap::new();
    head_map.insert(0, CborValue::bytes(rev_id.as_bytes().to_vec()));
    head_map.insert(1, CborValue::uint(1));
    head_map.insert(2, CborValue::bytes(e1_sha.as_bytes().to_vec()));

    let mut batch = wot_store::WriteBatch::new();
    batch.put(
        KvPartition::RefLogs,
        ref_logs_key(shard, "demo", "main", 0),
        encode_row(&Sha256Id::ZERO, &ObjectId::ZERO, &ObjectId::ZERO, "genesis", &gen_sha),
    );
    batch.put(
        KvPartition::RefLogs,
        ref_logs_key(shard, "demo", "main", 1),
        encode_row(&gen_sha, &ObjectId::ZERO, &rev_id, "land", &e1_sha),
    );
    batch.put(
        KvPartition::RefHeads,
        ref_heads_key(shard, "demo", "main"),
        head_map.encode().unwrap(),
    );
    batch.put(
        KvPartition::MainSeq,
        main_seq_key(shard, "demo", 1),
        MainSeqEntry {
            revision: rev_id,
            tree: tree_id,
            landed_ns: 1_700_000_000_000_000_000,
        }
        .encode()
        .to_vec(),
    );
    store.kv_write_batch(batch).unwrap();

    // Add an unreachable orphan blob.
    let orphan_id = store
        .put_obj(
            &WotObject::Blob(BlobObject::Inline(b"orphan unreachable".to_vec()))
                .to_cbor_bytes()
                .unwrap(),
        )
        .unwrap();

    (rev_id, tree_id, blob_id, orphan_id)
}

#[test]
fn verify_clean_pack_and_loose_stores_including_bao_and_unreachable() {
    let td = tempfile::tempdir().unwrap();
    let pack_dir = td.path().join("pack");
    {
        let pack = FjallPackStore::open_with(
            &pack_dir,
            PackConfig {
                segment_max_bytes: 64 * 1024 * 1024,
                zstd_level: 3,
                zstd_min_len: 128,
                tier: 0,
            },
        )
        .unwrap();
        let (_rev, _tree, _blob, orphan) = build_sample_graph(&pack);
        // Also store a >64 KiB object to exercise Bao sidecar verification!
        let large_bytes = vec![0x5au8; 80 * 1024];
        let large_blob = WotObject::Blob(BlobObject::Inline(large_bytes))
            .to_cbor_bytes()
            .unwrap();
        let large_id = pack.put_obj(&large_blob).unwrap();
        pack.flush_objects().unwrap();

        let rep = verify_pack_store(
            &pack,
            &VerifyOptions {
                strict: false,
                unreachable: true,
                full: true,
                roots: Vec::new(),
                overrides: Default::default(),
            },
        )
        .unwrap();
        assert!(rep.ok, "unexpected verify errors: {:?}", rep.findings);
        assert_eq!(rep.error_count, 0);
        assert_eq!(rep.bao_checked, 1);
        assert_eq!(rep.refs_checked, 1);
        assert_eq!(rep.ref_log_entries_checked, 2);
        assert!(rep.unreachable_objects.contains(&orphan));
        assert!(rep.unreachable_objects.contains(&large_id));
        assert_eq!(rep.warning_count, 2);

        // With --strict --unreachable, unreachable_object defaults to Error unless overridden.
        let strict_rep = verify_pack_store(
            &pack,
            &VerifyOptions {
                strict: true,
                unreachable: true,
                full: true,
                roots: Vec::new(),
                overrides: Default::default(),
            },
        )
        .unwrap();
        assert!(!strict_rep.ok);
        assert_eq!(strict_rep.error_count, 2);
    }
    // Auto-detect on sealed pack dir after close.
    let rep_auto = verify_store_path(
        &pack_dir,
        &VerifyOptions {
            strict: true,
            unreachable: false,
            full: true,
            roots: Vec::new(),
            overrides: Default::default(),
        },
    )
    .unwrap();
    assert!(rep_auto.ok);

    // Verify LooseStore too.
    let loose_dir = td.path().join("loose");
    let loose = LooseStore::open(&loose_dir).unwrap();
    let (_rev, _tree, _blob, orphan) = build_sample_graph(&loose);
    let rep_loose = verify_loose_store(
        &loose,
        &VerifyOptions {
            strict: false,
            unreachable: true,
            full: true,
            roots: Vec::new(),
            overrides: Default::default(),
        },
    )
    .unwrap();
    assert!(rep_loose.ok);
    assert_eq!(rep_loose.unreachable_objects, vec![orphan]);
    assert_eq!(verify_store_path(&loose_dir, &VerifyOptions::default()).unwrap().store_kind, "loose");
}

#[test]
fn verify_detects_bitflip_corruption_in_pack_bao_and_loose_and_footer() {
    // 1. Sealed pack bit-flip in payload + footer.
    {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("pack");
        let blob_id = {
            let store = FjallPackStore::open(&dir).unwrap();
            let (rev, _, _, _) = build_sample_graph(&store);
            store.flush_objects().unwrap();
            rev
        };
        // Find shard containing `blob_id` and corrupt last byte (footer hash).
        let shard = wot_store::shard_of(&blob_id);
        let seg_path = dir
            .join("packs")
            .join(format!("shard_{shard:02}"))
            .join("seg_0000000000000001.pack");
        let mut bytes = fs::read(&seg_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&seg_path, bytes).unwrap();

        let store = FjallPackStore::open(&dir).unwrap();
        let rep = verify_pack_store(&store, &VerifyOptions::default()).unwrap();
        assert!(!rep.ok);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.check == VerifyCheckId::BadPackFooter),
            "expected BadPackFooter in {:?}",
            rep.findings
        );
    }

    // 2. Corrupt GREC CRC inside active/unsealed pack.
    {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("pack_crc");
        let id = {
            let store = FjallPackStore::open(&dir).unwrap();
            let raw = WotObject::Blob(BlobObject::Inline(b"crc test payload".to_vec()))
                .to_cbor_bytes()
                .unwrap();
            let id = store.put_obj(&raw).unwrap();
            store.flush_objects().unwrap();
            store.simulate_crash();
            id
        };
        let shard = wot_store::shard_of(&id);
        let seg_path = dir
            .join("packs")
            .join(format!("shard_{shard:02}"))
            .join("seg_0000000000000001.pack");
        let mut f = OpenOptions::new().read(true).write(true).open(&seg_path).unwrap();
        let mut data = Vec::new();
        f.read_to_end(&mut data).unwrap();
        let pos = data.len() - 6;
        data[pos] ^= 0x42;
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&data).unwrap();
        drop(f);

        // Open fresh Kv + verify directly or corrupt post-open before verifying.
        let store = FjallPackStore::open(&dir).unwrap();
        // Put another object so active segment is written, then flip byte without simulate_crash.
        let raw2 = WotObject::Blob(BlobObject::Inline(b"second payload for crc".to_vec()))
            .to_cbor_bytes()
            .unwrap();
        let id2 = store.put_obj(&raw2).unwrap();
        store.flush_objects().unwrap();
        let shard2 = wot_store::shard_of(&id2);
        let seg2 = fs::read_dir(dir.join("packs").join(format!("shard_{shard2:02}")))
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("pack"))
            .unwrap();
        let mut bytes2 = fs::read(&seg2).unwrap();
        let idx = bytes2.len() - 6;
        bytes2[idx] ^= 0x77;
        fs::write(&seg2, &bytes2).unwrap();

        let rep = verify_pack_store(&store, &VerifyOptions::default()).unwrap();
        assert!(!rep.ok);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.check == VerifyCheckId::BadRecordCrc),
            "expected BadRecordCrc in {:?}",
            rep.findings
        );
    }

    // 3. Corrupt LooseStore file (bit-flip -> BadBlake3).
    {
        let td = tempfile::tempdir().unwrap();
        let store = LooseStore::open(td.path()).unwrap();
        let (rev, _tree, blob, _orphan) = build_sample_graph(&store);
        let path = store.object_path(&blob);
        let mut b = fs::read(&path).unwrap();
        b[0] ^= 0x01;
        fs::write(&path, b).unwrap();

        let rep = verify_loose_store(&store, &VerifyOptions::default()).unwrap();
        assert!(!rep.ok);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.check == VerifyCheckId::BadBlake3 && f.object_id == Some(blob)),
            "expected BadBlake3 on {blob}: {:?}",
            rep.findings
        );
        // Also root/tree links to missing/unloaded blob -> MissingObject
        assert!(
            rep.findings
                .iter()
                .any(|f| f.check == VerifyCheckId::MissingObject),
            "expected MissingObject for {rev}: {:?}",
            rep.findings
        );
    }
}

#[test]
fn verify_detects_missing_child_broken_ref_log_and_respects_purged_blobs() {
    let td = tempfile::tempdir().unwrap();
    let store = FjallPackStore::open(td.path()).unwrap();
    let (rev, _tree, blob, _orphan) = build_sample_graph(&store);
    store.kv().persist(PersistMode::SyncAll).unwrap();

    // Corrupt RefLog entry 1's entry_sha256 -> BrokenRefLogChain!
    let shard = shard_for_ref("demo", "main");
    let key1 = ref_logs_key(shard, "demo", "main", 1);
    store
        .kv_put(KvPartition::RefLogs, &key1, &[0xa1, 0x00, 0x01])
        .unwrap();
    let rep = verify_pack_store(&store, &VerifyOptions::default()).unwrap();
    assert!(!rep.ok);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.check == VerifyCheckId::BrokenRefLogChain),
        "expected BrokenRefLogChain in {:?}",
        rep.findings
    );

    // Test purge compliance on a separate clean store: purging a referenced blob must NOT fail MissingObject!
    let td2 = tempfile::tempdir().unwrap();
    let store2 = FjallPackStore::open(td2.path()).unwrap();
    let (_rev2, _tree2, blob2, _) = build_sample_graph(&store2);
    store2.flush_objects().unwrap();
    store2.purge_blob_with_chunks(&blob2, 12345).unwrap();
    let rep2 = verify_pack_store(
        &store2,
        &VerifyOptions {
            strict: true,
            unreachable: false,
            full: true,
            roots: Vec::new(),
            overrides: Default::default(),
        },
    )
    .unwrap();
    assert!(rep2.ok, "purged blob caused unexpected verify error: {:?}", rep2.findings);
    assert_eq!(rep2.purged_tombstones, 1);
    let _ = (rev, blob);
}

#[test]
fn verify_strict_overrides_bad_action_sig_and_fatal_downgrade_refusal() {
    let td = tempfile::tempdir().unwrap();
    let store = LooseStore::open(td.path()).unwrap();

    // Store valid child objects so only the forged signature triggers a finding.
    let out_id = store
        .put_obj(&WotObject::Blob(BlobObject::Inline(b"out".to_vec())).to_cbor_bytes().unwrap())
        .unwrap();
    let err_id = store
        .put_obj(&WotObject::Blob(BlobObject::Inline(b"err".to_vec())).to_cbor_bytes().unwrap())
        .unwrap();
    let tree_id = store
        .put_obj(&WotObject::Tree(TreeObject::new(Vec::new(), None).unwrap()).to_cbor_bytes().unwrap())
        .unwrap();
    let action_id = store
        .put_model_object(&WotObject::Action(ActionObject {
            kind: ActionKind::Build,
            argv: vec!["cargo".into(), "test".into()],
            env: Vec::new(),
            relative_cwd: String::new(),
            input_root: tree_id,
            toolchain_id: ObjectId::hash_bytes(b"tc"),
            platform: Platform::LinuxX86_64,
            declared_outputs: Vec::new(),
            registry_allowlist: Vec::new(),
        }))
        .unwrap();

    // Put an ActionResult with a forged signature.
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let core = ActionResultCore {
        action_id,
        exit_code: 0,
        stdout: out_id,
        stderr: err_id,
        output_tree: tree_id,
        diagnostics: None,
        produced_ns: 1_700_000_000_000_000_000,
    };
    let mut ar = core.sign(&key, 12).unwrap();
    ar.ed25519_sig[0] ^= 0x55;
    let ar_id = store.put_obj(&WotObject::ActionResult(ar).to_cbor_bytes().unwrap()).unwrap();

    // Non-strict: Warn -> ok == true.
    let rep_warn = verify_loose_store(&store, &VerifyOptions::default()).unwrap();
    assert!(rep_warn.ok);
    assert_eq!(rep_warn.warning_count, 1);
    assert_eq!(rep_warn.findings[0].check, VerifyCheckId::BadActionSignature);
    assert_eq!(rep_warn.findings[0].object_id, Some(ar_id));

    // Strict: Error -> ok == false.
    let rep_strict = verify_loose_store(
        &store,
        &VerifyOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!rep_strict.ok);
    assert_eq!(rep_strict.error_count, 1);

    // Override bad_action_signature=ignore even with strict=true.
    let mut opts = VerifyOptions {
        strict: true,
        ..Default::default()
    };
    opts.apply_override_str("bad_action_signature=ignore").unwrap();
    let rep_ignored = verify_loose_store(&store, &opts).unwrap();
    assert!(rep_ignored.ok);
    assert_eq!(rep_ignored.findings.len(), 0);

    // Downgrading fatal check must error!
    assert!(opts.apply_override_str("bad_blake3=warn").is_err());
    assert!(opts.apply_override_str("missing_object=ignore").is_err());
    let bad_opts = VerifyOptions {
        overrides: [(VerifyCheckId::BrokenRefLogChain, CheckSeverity::Ignore)]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    assert!(verify_loose_store(&store, &bad_opts).is_err());
}

#[test]
fn verify_allows_identical_sibling_subtrees_without_false_cycle() {
    let td = tempfile::tempdir().unwrap();
    let store = FjallPackStore::open(td.path()).unwrap();

    let leaf_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"shared".to_vec())))
        .unwrap();
    let sub_tree_id = store
        .put_model_object(&WotObject::Tree(
            TreeObject::new(
                vec![TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    id: EntryId::Wot(leaf_id),
                    size: 6,
                }],
                None,
            )
            .unwrap(),
        ))
        .unwrap();
    let root_tree_id = store
        .put_model_object(&WotObject::Tree(
            TreeObject::new(
                vec![
                    TreeEntry {
                        name: b"dir_a".to_vec(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sub_tree_id),
                        size: 6,
                    },
                    TreeEntry {
                        name: b"dir_b".to_vec(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sub_tree_id),
                        size: 6,
                    },
                ],
                None,
            )
            .unwrap(),
        ))
        .unwrap();
    store.flush_objects().unwrap();

    let rep = verify_pack_store(
        &store,
        &VerifyOptions {
            strict: true,
            unreachable: false,
            full: true,
            roots: vec![root_tree_id],
            overrides: Default::default(),
        },
    )
    .unwrap();
    assert!(
        rep.ok,
        "identical sibling subtrees caused false verify cycle error: {:?}",
        rep.findings
    );
}

#[test]
fn split_brain_store_detection_and_constructors_fail_closed() {
    let td = tempfile::tempdir().unwrap();

    // 1. Fresh non-existent directory has no layout and `verify_store_path` returns NotFound.
    let empty_dir = td.path().join("empty");
    assert_eq!(detect_store_backend(&empty_dir).unwrap(), None);
    assert!(verify_store_path(&empty_dir, &VerifyOptions::default()).is_err());

    // 2. Existing LooseStore refuses `FjallPackStore::open` without creating `fjall/` or `packs/`.
    let loose_dir = td.path().join("loose_only");
    {
        let _loose = LooseStore::open(&loose_dir).unwrap();
    }
    assert_eq!(
        detect_store_backend(&loose_dir).unwrap(),
        Some(StoreBackendKind::Loose)
    );
    let pack_err = match FjallPackStore::open(&loose_dir) {
        Ok(_) => panic!("opening FjallPackStore on existing LooseStore must fail closed"),
        Err(e) => e,
    };
    assert!(pack_err.to_string().contains("split-brain"), "{pack_err}");
    assert!(!loose_dir.join("fjall").exists());
    assert!(!loose_dir.join("packs").exists());

    // 3. Existing FjallPackStore refuses `LooseStore::open` without creating `objects/` or `kv/`.
    let pack_dir = td.path().join("pack_only");
    {
        let _pack = FjallPackStore::open(&pack_dir).unwrap();
    }
    assert_eq!(
        detect_store_backend(&pack_dir).unwrap(),
        Some(StoreBackendKind::FjallPack)
    );
    let loose_err = match LooseStore::open(&pack_dir) {
        Ok(_) => panic!("opening LooseStore on existing FjallPackStore must fail closed"),
        Err(e) => e,
    };
    assert!(loose_err.to_string().contains("split-brain"), "{loose_err}");
    assert!(!pack_dir.join("objects").exists());
    assert!(!pack_dir.join("kv").exists());

    // 4. Split-brain directory with both layouts fails closed everywhere.
    for (a, b, name) in [("fjall", "objects", "sb1"), ("packs", "kv", "sb2")] {
        let sb = td.path().join(name);
        fs::create_dir_all(sb.join(a)).unwrap();
        fs::create_dir_all(sb.join(b)).unwrap();
        let det_err = detect_store_backend(&sb).unwrap_err();
        assert!(det_err.to_string().contains("split-brain"), "{det_err}");
        let ver_err = verify_store_path(&sb, &VerifyOptions::default()).unwrap_err();
        assert!(ver_err.to_string().contains("split-brain"), "{ver_err}");
        let p_err = match FjallPackStore::open(&sb) {
            Ok(_) => panic!("split-brain FjallPackStore::open must fail"),
            Err(e) => e,
        };
        assert!(p_err.to_string().contains("split-brain"), "{p_err}");
        let l_err = match LooseStore::open(&sb) {
            Ok(_) => panic!("split-brain LooseStore::open must fail"),
            Err(e) => e,
        };
        assert!(l_err.to_string().contains("split-brain"), "{l_err}");
    }
}
