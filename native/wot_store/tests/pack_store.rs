//! Wave 2 integration tests: `FjallPackStore` formats, crash recovery, durability ordering,
//! compaction invariant (§5.3 / §20.2 / G1 / G7).

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use tempfile::tempdir;
use wot_proto::ObjectId;
use wot_proto::bao::{BaoStreamVerifier, bao_tree};
use wot_store::compact::{CompactOptions, RewritePolicy};
use wot_store::fjall_kv::{
    BaoIdxEntry, CacheEntry, LeaseEntry, LeaseKind, MainSeqEntry, ObjIdxEntry, action_cache_key,
    action_cache_lru_key, bao_idx_key, local_ops_cursor_key, local_ops_row_key, main_seq_key,
    obj_idx_key, sccache_cache_key, sccache_lru_key, shard_of, ws_state_key,
};
use wot_store::pack::{DurabilityEvent, FjallPackStore, PackConfig, verify_sealed_file};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

pub fn rand_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn small_cfg(max: u64) -> PackConfig {
    PackConfig {
        segment_max_bytes: max,
        ..PackConfig::default()
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn segment_files(root: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    walk(&root.join("packs"), &mut v);
    v.sort();
    v
}

fn files_contain(root: &Path, needle: &[u8]) -> bool {
    segment_files(root).iter().any(|p| {
        let b = fs::read(p).unwrap();
        b.windows(needle.len()).any(|w| w == needle)
    })
}

fn pack_file(root: &Path, e: &ObjIdxEntry) -> PathBuf {
    root.join("packs")
        .join(format!("shard_{:02}", e.shard))
        .join(format!("seg_{:016x}.pack", e.seg_id))
}

fn bao_file(root: &Path, shard: u8, seg: u64) -> PathBuf {
    root.join("packs")
        .join(format!("shard_{shard:02}"))
        .join(format!("seg_{seg:016x}.bao"))
}

// ───────────────────────────── exact binary formats ─────────────────────────────

#[test]
fn obj_idx_bao_idx_and_pack_formats_are_exact() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();

    let small = rand_bytes(1, 300);
    let compressible = vec![b'a'; 200_000];
    let exact64k = rand_bytes(2, 65_536);
    let big = rand_bytes(3, 65_537 + 70_000);
    let mut ids = Vec::new();
    for b in [&small, &compressible, &exact64k, &big] {
        ids.push(store.put_obj(b).unwrap());
    }

    for (idx, (bytes, id)) in [&small, &compressible, &exact64k, &big]
        .iter()
        .zip(&ids)
        .enumerate()
    {
        // obj_idx: 33 B key, 34 B value
        let key = obj_idx_key(id);
        assert_eq!(key.len(), 33);
        assert_eq!(key[0], id.as_bytes()[0] % 64);
        assert_eq!(key[0], shard_of(id));
        let raw_v = store.kv_get(KvPartition::ObjIdx, &key).unwrap().unwrap();
        assert_eq!(raw_v.len(), 34, "obj_idx value must be 34 B");
        let e = ObjIdxEntry::decode(&raw_v).unwrap();
        assert_eq!(e.shard, shard_of(id));
        assert_eq!(e.raw_len as usize, bytes.len());
        assert_eq!(&raw_v[0..1], &[e.shard]);
        assert_eq!(&raw_v[17..21], &(bytes.len() as u32).to_be_bytes());
        assert!(e.created_ns > 0);
        if idx == 1 {
            assert_eq!(e.codec, 1, "compressible object must be zstd");
            assert!(e.stored_len < e.raw_len / 10);
        } else {
            assert_eq!(e.codec, 0, "incompressible object stays raw");
            assert_eq!(e.stored_len, e.raw_len);
        }

        // pack file naming + header
        let p = pack_file(dir.path(), &e);
        assert!(p.exists(), "{p:?}");
        let pf = fs::read(&p).unwrap();
        assert_eq!(&pf[0..8], b"GRVPACK1");
        assert_eq!(&pf[8..12], &1u32.to_be_bytes());
        assert_eq!(pf[12], 0, "tier");
        assert_eq!(pf[13], 0, "flags");
        assert!(pf[14..32].iter().all(|&b| b == 0), "reserved");

        // GREC record at record_offset
        let o = e.record_offset as usize;
        assert_eq!(&pf[o..o + 4], b"GREC");
        assert_eq!(&pf[o + 4..o + 36], id.as_bytes());
        assert_eq!(&pf[o + 36..o + 40], &e.raw_len.to_be_bytes());
        assert_eq!(&pf[o + 40..o + 44], &e.stored_len.to_be_bytes());
        assert_eq!(pf[o + 44], e.codec);
        let end = o + 45 + e.stored_len as usize;
        let crc = crc32c::crc32c(&pf[o..end]);
        assert_eq!(&pf[end..end + 4], &crc.to_be_bytes());
        if e.codec == 0 {
            assert_eq!(&pf[o + 45..end], bytes.as_slice());
        }

        // bao_idx only when raw_len > 64 KiB (`wot_proto::needs_bao_outboard`)
        let bv = store.kv_get(KvPartition::BaoIdx, &bao_idx_key(id)).unwrap();
        if wot_proto::needs_bao_outboard(bytes.len() as u64) {
            let bv = bv.expect("bao_idx row for > 64 KiB");
            assert_eq!(bv.len(), 20, "bao_idx value must be 20 B");
            let b = BaoIdxEntry::decode(&bv).unwrap();
            assert_eq!(b.seg_id, e.seg_id);
            let bf = fs::read(bao_file(dir.path(), e.shard, b.seg_id)).unwrap();
            let bo = b.bao_offset as usize;
            assert_eq!(&bf[bo..bo + 4], b"GBAO");
            assert_eq!(&bf[bo + 4..bo + 36], id.as_bytes());
            let ob_len = u32::from_be_bytes(bf[bo + 36..bo + 40].try_into().unwrap()) as usize;
            assert_eq!(ob_len as u64, bao_tree(bytes.len() as u64).outboard_size());
            assert_eq!(b.bao_len as usize, 40 + ob_len + 4);
            let bend = bo + 40 + ob_len;
            assert_eq!(
                &bf[bend..bend + 4],
                &crc32c::crc32c(&bf[bo..bend]).to_be_bytes()
            );
            assert!(ob_len > 0, "GBAO sidecar must never be an empty 0-tree");
        } else {
            assert!(bv.is_none(), "no bao_idx row at or below 64 KiB");
        }
        assert_eq!(&store.get_obj(id).unwrap(), *bytes);
    }

    // Small objects alone never create a .bao companion.
    let dir2 = tempdir().unwrap();
    let s2 = FjallPackStore::open(dir2.path()).unwrap();
    s2.put_obj(&small).unwrap();
    assert!(
        segment_files(dir2.path())
            .iter()
            .all(|p| p.extension().unwrap() == "pack")
    );
}

#[test]
fn fixed_width_kv_values_are_exact_and_all_29_partitions_work() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    let id = ObjectId([9; 32]);

    // main_seq: 72 B
    let ms = MainSeqEntry {
        revision: id,
        tree: ObjectId([8; 32]),
        landed_ns: 1_700_000_000_000_000_000,
    };
    let k = main_seq_key(5, "repo", 42);
    assert_eq!(k.len(), 1 + 2 + 4 + 8);
    store
        .kv_put(KvPartition::MainSeq, &k, &ms.encode())
        .unwrap();
    let v = store.kv_get(KvPartition::MainSeq, &k).unwrap().unwrap();
    assert_eq!(v.len(), 72);
    assert_eq!(MainSeqEntry::decode(&v).unwrap(), ms);
    // keys sort by big-endian seq
    store
        .kv_put(
            KvPartition::MainSeq,
            &main_seq_key(5, "repo", 300),
            &ms.encode(),
        )
        .unwrap();
    let scan = store
        .kv_prefix_scan(KvPartition::MainSeq, &main_seq_key(5, "repo", 0)[..7])
        .unwrap();
    assert_eq!(scan.len(), 2);
    assert!(scan[0].0 < scan[1].0);

    // leases: 41 B
    let lease = LeaseEntry {
        expires_ns: 99,
        shard: 3,
        payload_hash: [1; 32],
    };
    let lk = wot_store::fjall_kv::lease_key(LeaseKind::Upload, "up-1");
    assert_eq!(lk[0], 0);
    store
        .kv_put(KvPartition::Leases, &lk, &lease.encode())
        .unwrap();
    let v = store.kv_get(KvPartition::Leases, &lk).unwrap().unwrap();
    assert_eq!(v.len(), 41);
    assert_eq!(LeaseEntry::decode(&v).unwrap(), lease);
    assert_eq!(
        wot_store::fjall_kv::lease_key(LeaseKind::Compact, "c")[0],
        1
    );

    // action_cache / sccache_cache: 48 B
    let ce = CacheEntry {
        id,
        last_used_ns: 77,
        bytes: 1234,
    };
    let acl = [4u8; 32];
    let ak = action_cache_key(&id, &acl);
    assert_eq!(ak.len(), 64);
    store
        .kv_put(KvPartition::ActionCache, &ak, &ce.encode())
        .unwrap();
    assert_eq!(
        store
            .kv_get(KvPartition::ActionCache, &ak)
            .unwrap()
            .unwrap()
            .len(),
        48
    );
    let lru = action_cache_lru_key(77, &id, &acl);
    assert_eq!(lru.len(), 72);
    store
        .kv_put(KvPartition::ActionCacheLru, &lru, &[])
        .unwrap();
    assert_eq!(
        store
            .kv_get(KvPartition::ActionCacheLru, &lru)
            .unwrap()
            .unwrap()
            .len(),
        0
    );
    let key_hex = "ab".repeat(32);
    let sk = sccache_cache_key(&acl, &key_hex);
    assert_eq!(sk.len(), 96);
    store
        .kv_put(KvPartition::SccacheCache, &sk, &ce.encode())
        .unwrap();
    let v = store
        .kv_get(KvPartition::SccacheCache, &sk)
        .unwrap()
        .unwrap();
    assert_eq!(v.len(), 48);
    assert_eq!(CacheEntry::decode(&v).unwrap(), ce);
    store
        .kv_put(
            KvPartition::SccacheLru,
            &sccache_lru_key(-5, &acl, &key_hex),
            &[],
        )
        .unwrap();
    // LRU order: negative < positive timestamps
    assert!(sccache_lru_key(-5, &acl, &key_hex) < sccache_lru_key(5, &acl, &key_hex));

    // purge_epochs 0x01 / 0x02 key shapes come from the backend helpers
    assert_eq!(wot_store::purge_epoch_tomb_key(7, &id)[0], 0x01);
    assert_eq!(wot_store::purge_tomb_key(&id)[0], 0x02);

    // local_ops 0x01 / 0x02, ws_state
    let lo = local_ops_row_key("ws1", 3);
    assert_eq!(lo[0], 0x01);
    assert_eq!(local_ops_cursor_key("ws1")[0], 0x02);
    store.kv_put(KvPartition::LocalOps, &lo, b"row").unwrap();
    store
        .kv_put(
            KvPartition::LocalOps,
            &local_ops_cursor_key("ws1"),
            &3u64.to_be_bytes(),
        )
        .unwrap();
    assert_eq!(
        store
            .kv_prefix_scan(KvPartition::LocalOps, &[0x01])
            .unwrap()
            .len(),
        1
    );
    store
        .kv_put(KvPartition::WsState, &ws_state_key("ws1"), b"state")
        .unwrap();

    // every partition round-trips, CAS and batches work, and values never mix between partitions
    for (i, p) in KvPartition::ALL.into_iter().enumerate() {
        let key = format!("probe-{i}");
        let val = format!("val-{p}");
        store.kv_put(p, key.as_bytes(), val.as_bytes()).unwrap();
        assert_eq!(
            store.kv_get(p, key.as_bytes()).unwrap().unwrap(),
            val.as_bytes()
        );
        assert!(matches!(
            store.kv_cas(p, key.as_bytes(), None, Some(b"x")),
            Err(StoreError::CasMismatch { .. })
        ));
        store
            .kv_cas(p, key.as_bytes(), Some(val.as_bytes()), Some(b"new"))
            .unwrap();
        assert_eq!(store.kv_get(p, key.as_bytes()).unwrap().unwrap(), b"new");
    }
    assert_eq!(KvPartition::ALL.len(), 32);
    let mut wb = WriteBatch::new();
    wb.put(KvPartition::Users, b"u1".to_vec(), b"a".to_vec());
    wb.put(KvPartition::Sessions, b"s1".to_vec(), b"b".to_vec());
    wb.delete(KvPartition::Users, b"nope".to_vec());
    store.kv_write_batch(wb).unwrap();
    assert_eq!(
        store.kv_get(KvPartition::Users, b"u1").unwrap().unwrap(),
        b"a"
    );
    assert!(store.kv_delete(KvPartition::Users, b"u1").unwrap());
    assert!(!store.kv_delete(KvPartition::Users, b"u1").unwrap());

    // No object bytes inline in fjall: the fjall directory never contains a stored payload.
    let marker = rand_bytes(77, 4096);
    store.put_obj(&marker).unwrap();
    store.flush_objects().unwrap();
    drop(store);
    let mut fj = Vec::new();
    walk(&dir.path().join("fjall"), &mut fj);
    for f in fj {
        let b = fs::read(&f).unwrap();
        assert!(
            !b.windows(256).any(|w| w == &marker[1000..1256]),
            "object bytes leaked into fjall file {f:?}"
        );
    }
}

#[test]
fn roundtrip_dedupe_and_bao_streaming() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    let sizes = [
        0usize,
        1,
        100,
        65_535,
        65_536,
        65_537,
        1 << 20,
        (3 << 20) + 17,
    ];
    let mut ids = Vec::new();
    for (i, &n) in sizes.iter().enumerate() {
        let data = rand_bytes(100 + i as u64, n);
        let id = store.put_obj(&data).unwrap();
        assert_eq!(store.put_obj(&data).unwrap(), id, "dedupe");
        assert_eq!(store.get_obj(&id).unwrap(), data);
        assert!(store.has_obj(&id).unwrap());
        assert_eq!(id, ObjectId::hash_bytes(&data));
        ids.push((id, data));
    }
    let mut sorted: Vec<_> = ids.iter().map(|(i, _)| *i).collect();
    sorted.sort();
    assert_eq!(store.list_ids().unwrap(), sorted);
    assert!(matches!(
        store.get_obj(&ObjectId([1; 32])),
        Err(StoreError::NotFound(_))
    ));
    assert!(store.put_obj_verified(&ids[0].0, &ids[0].1).is_ok());
    assert!(matches!(
        store.put_obj_verified(&ids[1].0, b"wrong"),
        Err(StoreError::HashMismatch { .. })
    ));

    // get_obj_with_bao: outboard present iff raw_len > 64 KiB; packets verify end to end for all sizes
    for (id, data) in &ids {
        let o = store.get_obj_with_bao(id).unwrap();
        assert_eq!(&o.data, data);
        assert_eq!(
            o.outboard.is_some(),
            wot_proto::needs_bao_outboard(data.len() as u64)
        );
        let mut v = BaoStreamVerifier::new(*id, data.len() as u64);
        let mut sink = Vec::new();
        for g in 0..o.chunk_groups() {
            let pkt = o.chunk_packet(g).unwrap();
            v.push_chunk(&pkt, &mut sink).unwrap();
        }
        v.finish().unwrap();
        assert_eq!(&sink, data);
    }

    // reopen (clean shutdown seals) and re-read
    drop(store);
    let store = FjallPackStore::open(dir.path()).unwrap();
    for (id, data) in &ids {
        assert_eq!(&store.get_obj(id).unwrap(), data);
    }
}

#[test]
fn sealed_segments_have_sorted_index_and_hashed_footer() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open_with(dir.path(), small_cfg(40_000)).unwrap();
    let mut metas = Vec::new();
    for i in 0..300u64 {
        let id = store
            .put_obj(&rand_bytes(i, 900 + (i as usize % 5) * 700))
            .unwrap();
        metas.push(id);
    }
    store.seal_all().unwrap();
    let mut sealed = 0;
    for p in segment_files(dir.path()) {
        if p.extension().unwrap() != "pack" {
            continue;
        }
        sealed += 1;
        let b = fs::read(&p).unwrap();
        let n = b.len();
        let index_offset = u64::from_be_bytes(b[n - 48..n - 40].try_into().unwrap()) as usize;
        let count = u64::from_be_bytes(b[n - 40..n - 32].try_into().unwrap()) as usize;
        assert_eq!(n, index_offset + count * 48 + 48);
        let footer_hash = &b[n - 32..];
        assert_eq!(
            blake3::hash(&b[..index_offset + count * 48]).as_bytes(),
            footer_hash,
            "footer_blake3 covers [0 .. index_offset + entry_count*48]"
        );
        let mut prev: Option<&[u8]> = None;
        for i in 0..count {
            let e = &b[index_offset + i * 48..index_offset + (i + 1) * 48];
            if let Some(p) = prev {
                assert!(p < &e[0..32], "index sorted by blake3");
            }
            prev = Some(&e[0..32]);
            let off = u64::from_be_bytes(e[32..40].try_into().unwrap()) as usize;
            assert_eq!(&b[off..off + 4], b"GREC");
            assert_eq!(&b[off + 4..off + 36], &e[0..32]);
        }
        assert!(verify_sealed_file(&p).unwrap());
    }
    assert!(
        sealed > 3,
        "small segment_max_bytes must roll segments (got {sealed})"
    );

    // corrupt one byte -> hash verification fails
    let victim = segment_files(dir.path())
        .into_iter()
        .find(|p| p.extension().unwrap() == "pack")
        .unwrap();
    let mut b = fs::read(&victim).unwrap();
    b[40] ^= 0xff;
    fs::write(&victim, &b).unwrap();
    assert!(!verify_sealed_file(&victim).unwrap());
    for id in &metas {
        let _ = store.get_obj(id); // may be Corrupt for the victim; must never panic
    }
}

// ───────────────────────────── crash recovery ─────────────────────────────

#[test]
fn crash_recovery_truncated_unsealed_tail_recovers_all_complete_records() {
    let dir = tempdir().unwrap();
    let cfg = small_cfg(150_000);
    let store = FjallPackStore::open_with(dir.path(), cfg.clone()).unwrap();
    let mut all: Vec<(ObjectId, Vec<u8>)> = Vec::new();
    for i in 0..250u64 {
        let d = rand_bytes(i, 200 + (i as usize * 37) % 2500);
        all.push((store.put_obj(&d).unwrap(), d));
    }
    // three big objects last, so each is the newest GBAO in its shard
    for i in 0..3u64 {
        let d = rand_bytes(5000 + i, 70_000 + i as usize * 20_000);
        all.push((store.put_obj(&d).unwrap(), d));
    }
    let metas: Vec<(ObjectId, ObjIdxEntry)> = all
        .iter()
        .map(|(id, _)| (*id, store.obj_meta(id).unwrap().unwrap()))
        .collect();
    store.simulate_crash();

    // active (unsealed) segment per shard = highest seg id
    let mut last_seg = std::collections::BTreeMap::new();
    for (_, e) in &metas {
        let s = last_seg.entry(e.shard).or_insert(0u64);
        *s = (*s).max(e.seg_id);
    }
    let big_last = metas.last().unwrap();
    let shard_c = big_last.1.shard; // .bao truncation
    let shard_a = *last_seg
        .keys()
        .find(|s| **s != shard_c)
        .expect("several shards");
    let shard_b = *last_seg
        .keys()
        .find(|s| **s != shard_c && **s != shard_a)
        .expect("several shards");

    let mut lost: HashSet<ObjectId> = HashSet::new();

    // A: truncate 7 bytes off the unsealed pack -> last record in that segment is incomplete
    let pa = pack_file(
        dir.path(),
        &ObjIdxEntry {
            shard: shard_a,
            seg_id: last_seg[&shard_a],
            record_offset: 0,
            raw_len: 0,
            stored_len: 0,
            codec: 0,
            created_ns: 0,
        },
    );
    let len = fs::metadata(&pa).unwrap().len();
    let f = fs::OpenOptions::new().write(true).open(&pa).unwrap();
    f.set_len(len - 7).unwrap();
    for (id, e) in &metas {
        if e.shard == shard_a && e.seg_id == last_seg[&shard_a] {
            let end = e.record_offset + 45 + u64::from(e.stored_len) + 4;
            if end > len - 7 {
                lost.insert(*id);
            }
        }
    }
    assert_eq!(lost.len(), 1, "exactly the last record is torn");

    // B: garbage partial record appended (simulated torn write of a *new* record)
    let pb = pack_file(
        dir.path(),
        &ObjIdxEntry {
            shard: shard_b,
            seg_id: last_seg[&shard_b],
            record_offset: 0,
            raw_len: 0,
            stored_len: 0,
            codec: 0,
            created_ns: 0,
        },
    );
    let mut tail = b"GREC".to_vec();
    tail.extend_from_slice(&[0xAB; 50]);
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&pb).unwrap();
        f.write_all(&tail).unwrap();
    }

    // C: tear the newest GBAO record
    let pc = bao_file(dir.path(), shard_c, big_last.1.seg_id);
    let blen = fs::metadata(&pc).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&pc)
        .unwrap()
        .set_len(blen - 10)
        .unwrap();

    let store = FjallPackStore::open_with(dir.path(), cfg.clone()).unwrap();
    let mut expected: Vec<ObjectId> = Vec::new();
    for (id, data) in &all {
        if lost.contains(id) {
            assert!(matches!(store.get_obj(id), Err(StoreError::NotFound(_))));
            assert!(
                store.obj_meta(id).unwrap().is_none(),
                "stale obj_idx row removed"
            );
        } else {
            assert_eq!(
                &store.get_obj(id).unwrap(),
                data,
                "complete record must survive"
            );
            expected.push(*id);
        }
    }
    expected.sort();
    assert_eq!(store.list_ids().unwrap(), expected);
    // surviving rows keep their original created_ns / location
    for (id, e) in &metas {
        if !lost.contains(id) {
            assert_eq!(store.obj_meta(id).unwrap().unwrap(), *e);
        }
    }
    // the torn big object's .bao was regenerated and still verifies
    let o = store.get_obj_with_bao(&big_last.0).unwrap();
    let mut v = BaoStreamVerifier::new(big_last.0, o.data.len() as u64);
    let mut sink = Vec::new();
    for g in 0..o.chunk_groups() {
        v.push_chunk(&o.chunk_packet(g).unwrap(), &mut sink)
            .unwrap();
    }
    v.finish().unwrap();

    // pack files were truncated back to the last good record; appending continues cleanly
    let nid = store.put_obj(&rand_bytes(424242, 1234)).unwrap();
    assert_eq!(store.get_obj(&nid).unwrap(), rand_bytes(424242, 1234));
    store.simulate_crash();
    let store = FjallPackStore::open_with(dir.path(), cfg).unwrap();
    assert!(store.has_obj(&nid).unwrap());
    assert_eq!(store.list_ids().unwrap().len(), expected.len() + 1);
}

#[test]
fn crash_with_lost_kv_rebuilds_obj_idx_and_bao_idx_from_packs() {
    let dir = tempdir().unwrap();
    let cfg = small_cfg(120_000);
    let store = FjallPackStore::open_with(dir.path(), cfg.clone()).unwrap();
    let mut all = Vec::new();
    for i in 0..120u64 {
        let len = if i % 17 == 0 {
            66_000 + i as usize
        } else {
            500 + i as usize * 13
        };
        let d = rand_bytes(900 + i, len);
        all.push((store.put_obj(&d).unwrap(), d));
    }
    store.simulate_crash();
    fs::remove_dir_all(dir.path().join("fjall")).unwrap();

    let store = FjallPackStore::open_with(dir.path(), cfg).unwrap();
    for (id, d) in &all {
        assert_eq!(&store.get_obj(id).unwrap(), d);
        if wot_proto::needs_bao_outboard(d.len() as u64) {
            let o = store.get_obj_with_bao(id).unwrap();
            assert!(o.outboard.is_some());
            let e = store.obj_meta(id).unwrap().unwrap();
            assert_eq!(e.raw_len as usize, d.len());
            assert!(
                store
                    .kv_get(KvPartition::BaoIdx, &bao_idx_key(id))
                    .unwrap()
                    .unwrap()
                    .len()
                    == 20
            );
        } else {
            assert!(
                store
                    .kv_get(KvPartition::BaoIdx, &bao_idx_key(id))
                    .unwrap()
                    .is_none()
            );
        }
    }
    let mut ids: Vec<_> = all.iter().map(|(i, _)| *i).collect();
    ids.sort();
    assert_eq!(store.list_ids().unwrap(), ids);
}

#[test]
fn orphan_unsealed_compaction_output_is_deleted_on_open() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    let id = store.put_obj(&rand_bytes(1, 500)).unwrap();
    let e = store.obj_meta(&id).unwrap().unwrap();
    store.seal_all().unwrap();
    drop(store);
    // hand-craft an unsealed compaction-output segment (flags bit 0) with a stale copy of nothing
    let orphan = dir
        .path()
        .join("packs")
        .join(format!("shard_{:02}", e.shard))
        .join(format!("seg_{:016x}.pack", 0xff));
    let mut hdr = vec![0u8; 32];
    hdr[0..8].copy_from_slice(b"GRVPACK1");
    hdr[8..12].copy_from_slice(&1u32.to_be_bytes());
    hdr[13] = 1;
    fs::write(&orphan, &hdr).unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    assert!(!orphan.exists());
    assert!(store.has_obj(&id).unwrap());
}

// ───────────────────────────── durability ordering ─────────────────────────────

#[test]
fn objects_are_durable_before_refs_with_syncall() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    store.enable_durability_trace();
    let mut ids = Vec::new();
    for i in 0..40u64 {
        ids.push(store.put_obj(&rand_bytes(i, 1000 + i as usize)).unwrap());
    }
    ids.push(store.put_obj(&rand_bytes(99, 100_000)).unwrap());

    let mut batch = WriteBatch::new();
    let rk = wot_store::fjall_kv::ref_heads_key(3, "repo", "refs/main");
    batch.put(KvPartition::RefHeads, rk.clone(), b"head-1".to_vec());
    store.commit_durable(&batch).unwrap();

    let ev = store.take_durability_trace();
    let fsyncs: Vec<usize> = ev
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e, DurabilityEvent::PackFsync { .. }))
        .map(|(i, _)| i)
        .collect();
    let persist = ev
        .iter()
        .position(|e| *e == DurabilityEvent::ObjIdxPersist)
        .unwrap();
    let refs = ev
        .iter()
        .position(|e| *e == DurabilityEvent::RefsCommit)
        .unwrap();
    assert!(!fsyncs.is_empty());
    assert!(
        fsyncs.iter().all(|&i| i < persist),
        "pack fsync before obj_idx persist: {ev:?}"
    );
    assert!(persist < refs, "obj_idx persist before ref commit: {ev:?}");
    assert_eq!(refs, ev.len() - 1);

    // clean store: nothing left to fsync
    store.commit_durable(&WriteBatch::new()).unwrap();
    let ev2 = store.take_durability_trace();
    assert!(
        ev2.iter()
            .all(|e| !matches!(e, DurabilityEvent::PackFsync { .. }))
    );

    // Crash image: copy the directory as the disk would look after commit_durable returned.
    let image = tempdir().unwrap();
    copy_dir(dir.path(), image.path());
    let restored = FjallPackStore::open(image.path()).unwrap();
    assert_eq!(
        restored
            .kv_get(KvPartition::RefHeads, &rk)
            .unwrap()
            .unwrap(),
        b"head-1"
    );
    for id in &ids {
        assert!(
            restored.has_obj(id).unwrap(),
            "object referenced by a durable ref must exist"
        );
        restored.get_obj(id).unwrap();
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            fs::copy(e.path(), &t).unwrap();
        }
    }
}

#[test]
fn sync_shard_packs_only_touches_requested_shard() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    store.enable_durability_trace();
    let id = store.put_obj(&rand_bytes(1, 100)).unwrap();
    let other = (shard_of(&id) + 1) % 64;
    store.sync_shard_packs(other).unwrap();
    assert!(store.take_durability_trace().is_empty());
    store.sync_shard_packs(shard_of(&id)).unwrap();
    assert_eq!(
        store.take_durability_trace(),
        vec![DurabilityEvent::PackFsync {
            shard: shard_of(&id)
        }]
    );
}

// ───────────────────────────── compaction ─────────────────────────────

#[test]
fn compaction_enforces_output_equals_input_minus_swept_minus_purged() {
    let dir = tempdir().unwrap();
    let cfg = small_cfg(60_000);
    let store = FjallPackStore::open_with(dir.path(), cfg).unwrap();
    let mut objs: Vec<(ObjectId, Vec<u8>)> = Vec::new();
    for i in 0..400u64 {
        let len = if i % 25 == 0 {
            66_000 + i as usize
        } else {
            300 + (i as usize * 41) % 4000
        };
        let d = rand_bytes(7000 + i, len);
        objs.push((store.put_obj(&d).unwrap(), d));
    }
    store.seal_all().unwrap();

    // dead set: some deleted (index removed), some purge-tombstoned, some explicitly swept
    let mut deleted = BTreeSet::new();
    let mut purged = BTreeSet::new();
    let mut explicit = HashSet::new();
    for (i, (id, _)) in objs.iter().enumerate() {
        match i % 7 {
            0 => {
                assert!(store.delete_obj(id).unwrap());
                deleted.insert(*id);
            }
            1 => {
                wot_store::record_purge_tombstones_and_delete(&store, id, 1, &[], 1).unwrap();
                purged.insert(*id);
            }
            2 => {
                explicit.insert(*id);
            }
            _ => {}
        }
    }
    let all_ids: BTreeSet<ObjectId> = objs.iter().map(|(i, _)| *i).collect();
    let swept_expected: BTreeSet<ObjectId> =
        deleted.iter().chain(explicit.iter()).copied().collect();

    let before_bytes: u64 = segment_files(dir.path())
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .sum();
    let reports = store
        .compact_all(&CompactOptions {
            sweep_ids: explicit.clone(),
            policy: RewritePolicy::All,
        })
        .unwrap();

    let mut input = BTreeSet::new();
    let mut output = BTreeSet::new();
    let mut swept = BTreeSet::new();
    let mut pur = BTreeSet::new();
    for r in &reports {
        r.check_invariant().unwrap();
        input.extend(r.input_ids.iter().copied());
        output.extend(r.output_ids.iter().copied());
        swept.extend(r.swept_ids.iter().copied());
        pur.extend(r.purged_ids.iter().copied());
    }
    assert_eq!(input, all_ids);
    assert_eq!(swept, swept_expected);
    assert_eq!(pur, purged);
    let expect_out: BTreeSet<ObjectId> = all_ids
        .difference(&swept_expected)
        .copied()
        .collect::<BTreeSet<_>>()
        .difference(&purged)
        .copied()
        .collect();
    assert_eq!(
        output, expect_out,
        "output_ids == input_ids - swept_ids - purged_ids"
    );

    // survivors readable (incl. .bao), dead gone, bytes reclaimed, dead payloads physically absent
    for (id, d) in &objs {
        if expect_out.contains(id) {
            assert_eq!(&store.get_obj(id).unwrap(), d);
            if wot_proto::needs_bao_outboard(d.len() as u64) {
                let o = store.get_obj_with_bao(id).unwrap();
                assert_eq!(&o.data, d);
            }
        } else if purged.contains(id) {
            assert!(matches!(store.get_obj(id), Err(StoreError::Purged(_))));
            assert!(!files_contain(
                dir.path(),
                &d[d.len() / 2..d.len() / 2 + 48]
            ));
        } else {
            assert!(matches!(store.get_obj(id), Err(StoreError::NotFound(_))));
        }
    }
    let after_bytes: u64 = segment_files(dir.path())
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .sum();
    assert!(
        after_bytes < before_bytes,
        "{after_bytes} !< {before_bytes}"
    );
    let mut live: Vec<_> = expect_out.iter().copied().collect();
    live.sort();
    assert_eq!(store.list_ids().unwrap(), live);

    // survives reopen
    drop(store);
    let store = FjallPackStore::open(dir.path()).unwrap();
    for (id, d) in &objs {
        if expect_out.contains(id) {
            assert_eq!(&store.get_obj(id).unwrap(), d);
        }
    }
}

#[test]
fn compaction_report_invariant_detects_violations() {
    use wot_store::compact::CompactionReport;
    let a = ObjectId([1; 32]);
    let b = ObjectId([2; 32]);
    let mut r = CompactionReport::default();
    r.input_ids.extend([a, b]);
    r.output_ids.insert(a);
    assert!(
        r.check_invariant().is_err(),
        "b vanished without being swept/purged"
    );
    r.swept_ids.insert(b);
    r.check_invariant().unwrap();
    r.output_ids.insert(b);
    assert!(r.check_invariant().is_err());
}

#[test]
fn dead_only_policy_leaves_clean_segments_untouched() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open_with(dir.path(), small_cfg(30_000)).unwrap();
    let ids: Vec<ObjectId> = (0..200u64)
        .map(|i| store.put_obj(&rand_bytes(i, 1500)).unwrap())
        .collect();
    store.seal_all().unwrap();
    let before = segment_files(dir.path());
    let reps = store.compact_all(&CompactOptions::default()).unwrap();
    assert!(reps.iter().all(|r| r.input_segments.is_empty()));
    assert_eq!(before, segment_files(dir.path()));
    store.delete_obj(&ids[0]).unwrap();
    let reps = store.compact_all(&CompactOptions::default()).unwrap();
    let touched: usize = reps.iter().map(|r| r.input_segments.len()).sum();
    assert_eq!(
        touched, 1,
        "only the segment holding the dead record is rewritten"
    );
}

#[test]
fn concurrent_readers_survive_compaction() {
    use std::sync::Arc;
    let dir = tempdir().unwrap();
    let store = Arc::new(FjallPackStore::open_with(dir.path(), small_cfg(50_000)).unwrap());
    let objs: Vec<(ObjectId, Vec<u8>)> = (0..150u64)
        .map(|i| {
            let d = rand_bytes(i, 2000);
            (store.put_obj(&d).unwrap(), d)
        })
        .collect();
    for (id, _) in objs.iter().step_by(2) {
        store.delete_obj(id).unwrap();
    }
    let keep: Vec<_> = objs.iter().skip(1).step_by(2).cloned().collect();
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let s = store.clone();
            let keep = keep.clone();
            std::thread::spawn(move || {
                for _ in 0..30 {
                    for (id, d) in &keep {
                        assert_eq!(&s.get_obj(id).unwrap(), d);
                    }
                }
            })
        })
        .collect();
    for _ in 0..3 {
        store
            .compact_all(&CompactOptions {
                sweep_ids: HashSet::new(),
                policy: RewritePolicy::All,
            })
            .unwrap();
    }
    for r in readers {
        r.join().unwrap();
    }
}

#[test]
fn v030_store_upgrades_with_forge_and_media_protects_cas_attachments_from_gc_and_verify() {
    use wot_model::{BlobObject, CborValue, IntKeyMap, WotObject};
    use wot_store::fjall_kv::{
        external_media_primary_key, forge_items_primary_key, forge_posts_key, review_comments_key,
    };
    use wot_store::gc::{GcConfig, GcReport};
    use wot_store::verify::{VerifyOptions, collect_all_gc_roots, verify_pack_store};

    let dir = tempdir().unwrap();
    let store = FjallPackStore::open_with(dir.path(), PackConfig::default()).unwrap();

    // 1. Store CAS bodies & attachments plus one unreferenced blob that should be swept.
    let issue_body_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"Issue #1 body".to_vec())))
        .unwrap();
    let post_body_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"Post #1 reply".to_vec())))
        .unwrap();
    let media_blob_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"\x89PNG\r\n\x1a\npng".to_vec())))
        .unwrap();
    let rc_attach_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"review attachment".to_vec())))
        .unwrap();
    let orphan_id = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(b"orphan blob".to_vec())))
        .unwrap();

    let att_map = |blob_id: ObjectId, att_id: [u8; 16]| {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(0)); // storage_kind_u8 = cas
        m.insert(1, CborValue::bytes(&att_id[..]));
        m.insert(2, CborValue::bytes([0x11u8; 32].as_slice()));
        m.insert(3, CborValue::bytes(blob_id.as_bytes().as_slice()));
        m.insert(5, CborValue::text("shot.png"));
        m.insert(6, CborValue::text("image/png"));
        m.insert(7, CborValue::uint(12));
        m.insert(8, CborValue::text("user:alice"));
        m.insert(9, CborValue::sint(100));
        m.into_value()
    };

    // ForgeItems primary row (0x01)
    let mut fi = IntKeyMap::new();
    fi.insert(0, CborValue::uint(0));
    fi.insert(1, CborValue::bytes([0x01u8; 16].as_slice()));
    fi.insert(2, CborValue::text("Title"));
    fi.insert(3, CborValue::bytes(issue_body_id.as_bytes().as_slice()));
    fi.insert(4, CborValue::text("user:alice"));
    fi.insert(5, CborValue::uint(0));
    fi.insert(10, CborValue::sint(100));
    fi.insert(11, CborValue::sint(100));
    fi.insert(16, CborValue::Array(vec![att_map(media_blob_id, [0xAAu8; 16])]));
    store
        .kv_put(KvPartition::ForgeItems, &forge_items_primary_key("r", 1), &fi.encode().unwrap())
        .unwrap();

    // ForgePosts row
    let mut fp = IntKeyMap::new();
    fp.insert(0, CborValue::text("user:alice"));
    fp.insert(1, CborValue::bytes(post_body_id.as_bytes().as_slice()));
    fp.insert(2, CborValue::sint(101));
    store
        .kv_put(KvPartition::ForgePosts, &forge_posts_key("r", 1, 1), &fp.encode().unwrap())
        .unwrap();

    // Backwards-compatible v0.3.0 ReviewComments (keys 0..=6) AND v0.4.0 with key 7 attachments
    let cid = [0x02u8; 16];
    let rev = ObjectId::hash_bytes(b"rev");
    let mut rc_old = IntKeyMap::new();
    rc_old.insert(0, CborValue::bytes(rev.as_bytes().as_slice()));
    rc_old.insert(3, CborValue::text("user:alice"));
    rc_old.insert(4, CborValue::text("old comment"));
    rc_old.insert(5, CborValue::uint(0));
    rc_old.insert(6, CborValue::sint(100));
    store
        .kv_put(KvPartition::ReviewComments, &review_comments_key("r", &cid, &[0x03u8; 16], 0), &rc_old.encode().unwrap())
        .unwrap();

    let mut rc_new = IntKeyMap::new();
    rc_new.insert(0, CborValue::bytes(rev.as_bytes().as_slice()));
    rc_new.insert(3, CborValue::text("user:alice"));
    rc_new.insert(4, CborValue::text("new comment with image"));
    rc_new.insert(5, CborValue::uint(0));
    rc_new.insert(6, CborValue::sint(102));
    rc_new.insert(7, CborValue::Array(vec![att_map(rc_attach_id, [0xBBu8; 16])]));
    store
        .kv_put(KvPartition::ReviewComments, &review_comments_key("r", &cid, &[0x03u8; 16], 1), &rc_new.encode().unwrap())
        .unwrap();

    // ExternalMedia attached row
    let mut em = IntKeyMap::new();
    em.insert(0, att_map(media_blob_id, [0xAAu8; 16]));
    em.insert(1, CborValue::uint(1)); // attached
    em.insert(2, CborValue::uint(1)); // issue
    store
        .kv_put(KvPartition::ExternalMedia, &external_media_primary_key("r", &[0xAAu8; 16]), &em.encode().unwrap())
        .unwrap();

    let roots = collect_all_gc_roots(&store).unwrap();
    assert!(roots.contains(&issue_body_id));
    assert!(roots.contains(&post_body_id));
    assert!(roots.contains(&media_blob_id));
    assert!(roots.contains(&rc_attach_id));
    assert!(!roots.contains(&orphan_id));

    let future_now_ns = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap()
        + 3_600_000_000_000;
    let gc_report: GcReport = store
        .gc(
            &roots,
            &GcConfig {
                now_ns: future_now_ns,
                min_gc_age_secs: 0,
                compact: true,
            },
        )
        .unwrap();
    assert!(gc_report.swept.contains(&orphan_id));
    assert!(!gc_report.swept.contains(&issue_body_id));
    assert!(!gc_report.swept.contains(&post_body_id));
    assert!(!gc_report.swept.contains(&media_blob_id));
    assert!(!gc_report.swept.contains(&rc_attach_id));

    let ver = verify_pack_store(
        &store,
        &VerifyOptions {
            strict: true,
            unreachable: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ver.error_count, 0, "verify findings: {:?}", ver.findings);
}

#[test]
fn bao_exact_65536_omits_gbao_sidecar_and_65537_emits_verified_sidecar() {
    use wot_store::{VerifyOptions, verify_pack_store};
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();

    let base_overhead = wot_model::WotObject::Blob(wot_model::BlobObject::Inline(vec![0u8; 65_500]))
        .to_cbor_bytes()
        .unwrap()
        .len()
        - 65_500;
    let exact_64k = wot_model::WotObject::Blob(wot_model::BlobObject::Inline(rand_bytes(
        9101,
        65_536 - base_overhead,
    )))
    .to_cbor_bytes()
    .unwrap();
    let over_64k = wot_model::WotObject::Blob(wot_model::BlobObject::Inline(rand_bytes(
        9102,
        65_537 - base_overhead,
    )))
    .to_cbor_bytes()
    .unwrap();
    assert_eq!(exact_64k.len(), 65_536);
    assert_eq!(over_64k.len(), 65_537);

    let id_64k = store.put_obj(&exact_64k).unwrap();
    let id_over = store.put_obj(&over_64k).unwrap();

    let meta_64k = store.obj_meta(&id_64k).unwrap().unwrap();
    assert!(!meta_64k.has_bao(), "exact 65_536-byte object must NOT have GBAO sidecar");
    assert!(
        store
            .kv_get(KvPartition::BaoIdx, &bao_idx_key(&id_64k))
            .unwrap()
            .is_none(),
        "exact 65_536-byte object must NOT emit bao_idx entry"
    );
    let bao_64k = store.get_obj_with_bao(&id_64k).unwrap();
    assert!(bao_64k.outboard.is_none());
    assert_eq!(bao_64k.chunk_groups(), 1);
    let pkt0 = bao_64k.chunk_packet(0).unwrap();
    let mut verifier_64k = BaoStreamVerifier::new(id_64k, 65_536);
    let mut out_64k = Vec::new();
    verifier_64k.push_chunk(&pkt0, &mut out_64k).unwrap();
    verifier_64k.finish().unwrap();
    assert_eq!(out_64k, exact_64k);
    assert!(matches!(
        bao_64k.chunk_packet(1),
        Err(wot_proto::bao::BaoError::ChunkOutOfRange {
            chunk_idx: 1,
            total_chunks: 1
        })
    ));

    let meta_over = store.obj_meta(&id_over).unwrap().unwrap();
    assert!(meta_over.has_bao(), "65_537-byte object MUST have GBAO sidecar");
    assert!(
        store
            .kv_get(KvPartition::BaoIdx, &bao_idx_key(&id_over))
            .unwrap()
            .is_some(),
        "65_537-byte object MUST emit bao_idx entry"
    );
    let bao_over = store.get_obj_with_bao(&id_over).unwrap();
    assert!(bao_over.outboard.is_some());
    assert_eq!(bao_over.chunk_groups(), 2);
    let mut verifier_over = BaoStreamVerifier::new(id_over, 65_537);
    let mut out_over = Vec::new();
    for idx in 0..2 {
        let pkt = bao_over.chunk_packet(idx).unwrap();
        verifier_over.push_chunk(&pkt, &mut out_over).unwrap();
    }
    verifier_over.finish().unwrap();
    assert_eq!(out_over, over_64k);

    let rep = verify_pack_store(
        &store,
        &VerifyOptions {
            strict: true,
            full: true,
            unreachable: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.error_count, 0, "verify findings: {:?}", rep.findings);

    // Trailing unknown CBOR keys in RefHeads must be flagged by verify_pack_store (`IntMapReader::finish`).
    let mut bad_head = wot_model::IntKeyMap::new();
    bad_head.insert(0, wot_model::CborValue::bytes(id_64k.as_bytes().to_vec()));
    bad_head.insert(1, wot_model::CborValue::uint(0));
    bad_head.insert(2, wot_model::CborValue::bytes(vec![0u8; 32]));
    bad_head.insert(99, wot_model::CborValue::uint(1));
    store
        .kv_put(
            KvPartition::RefHeads,
            &wot_store::fjall_kv::ref_heads_key(
                wot_store::shard_for_ref("r", "main"),
                "r",
                "main",
            ),
            &bad_head.encode().unwrap(),
        )
        .unwrap();
    let rep_bad = verify_pack_store(
        &store,
        &VerifyOptions {
            strict: true,
            unreachable: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        rep_bad.error_count > 0,
        "RefHeads with trailing unknown CBOR keys must fail strict verification"
    );
}
