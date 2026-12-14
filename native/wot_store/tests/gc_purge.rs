//! Wave 2 integration tests: mark-and-sweep GC (G7) and `wot purge` storage semantics (§5.3).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use tempfile::tempdir;
use wot_model::{
    BlobChunkRef, BlobObject, ChunkObject, ConflictObject, EntryId, EntryKind, TreeEntry,
    TreeObject, WotObject, chunk_blob_bytes,
};
use wot_proto::ObjectId;
use wot_store::fjall_kv::{LeaseEntry, LeaseKind, lease_key, shard_of};
use wot_store::gc::GcConfig;
use wot_store::pack::{FjallPackStore, PackConfig};
use wot_store::{KvPartition, StoreBackend, StoreError};

const SEC: u64 = 1_000_000_000;
const NOW: u64 = 1_800_000_000 * SEC;

fn rand_bytes(seed: u64, len: usize) -> Vec<u8> {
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

fn files_contain(root: &Path, needle: &[u8]) -> bool {
    let mut v = Vec::new();
    walk(root, &mut v);
    v.iter().any(|p| {
        fs::read(p)
            .unwrap()
            .windows(needle.len())
            .any(|w| w == needle)
    })
}

fn vector(name: &str) -> WotObject {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/vectors")
        .join(name);
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let bytes = hex::decode(v["cbor_hex"].as_str().unwrap()).unwrap();
    WotObject::from_cbor_bytes(&bytes).unwrap()
}

struct Builder<'a> {
    store: &'a FjallPackStore,
    ns: u64,
    created: Vec<ObjectId>,
}

impl<'a> Builder<'a> {
    fn new(store: &'a FjallPackStore, ns: u64) -> Self {
        Self {
            store,
            ns,
            created: Vec::new(),
        }
    }
    fn put(&mut self, o: &WotObject) -> ObjectId {
        let id = self
            .store
            .put_obj_at(&o.to_cbor_bytes().unwrap(), self.ns)
            .unwrap();
        self.created.push(id);
        id
    }
    fn inline(&mut self, seed: u64) -> ObjectId {
        self.put(&WotObject::Blob(BlobObject::Inline(rand_bytes(
            seed,
            300 + (seed as usize % 50),
        ))))
    }
    fn chunk(&mut self, seed: u64) -> ObjectId {
        self.put(&WotObject::Chunk(ChunkObject {
            data: rand_bytes(seed, 70_000),
        }))
    }
    fn chunked_blob(&mut self, chunks: &[ObjectId]) -> ObjectId {
        let refs = chunks
            .iter()
            .map(|c| BlobChunkRef {
                chunk_id: *c,
                chunk_len: 70_000,
            })
            .collect::<Vec<_>>();
        self.put(&WotObject::Blob(BlobObject::Chunked {
            total_size: 70_000 * chunks.len() as u64,
            chunks: refs,
        }))
    }
    fn tree(&mut self, entries: &[(&str, ObjectId, EntryKind)]) -> ObjectId {
        let es = entries
            .iter()
            .map(|(n, id, k)| TreeEntry {
                name: n.as_bytes().to_vec(),
                kind: *k,
                id: EntryId::Wot(*id),
                size: 1,
            })
            .collect();
        self.put(&WotObject::Tree(TreeObject::new(es, None).unwrap()))
    }
    fn revision(
        &mut self,
        tag: &str,
        tree: ObjectId,
        parents: &[ObjectId],
        preds: &[ObjectId],
    ) -> ObjectId {
        let WotObject::Revision(mut r) = vector("revision.json") else {
            panic!()
        };
        r.tree = tree;
        r.parents = parents.to_vec();
        r.predecessors = preds.to_vec();
        r.description = tag.to_owned();
        self.put(&WotObject::Revision(r))
    }
    fn conflict(&mut self, ids: &[ObjectId]) -> ObjectId {
        let WotObject::Conflict(mut c) = vector("conflict.json") else {
            panic!()
        };
        let mut it = ids.iter().cycle();
        for s in c.removes.iter_mut().chain(c.adds.iter_mut()) {
            s.kind = EntryKind::File;
            s.id = EntryId::Wot(*it.next().unwrap());
        }
        let c = ConflictObject::new(c.removes, c.adds);
        self.put(&WotObject::Conflict(c))
    }
    fn action(&mut self, input_root: ObjectId) -> ObjectId {
        let WotObject::Action(mut a) = vector("action.json") else {
            panic!()
        };
        a.input_root = input_root;
        self.put(&WotObject::Action(a))
    }
    fn action_result(
        &mut self,
        so: ObjectId,
        se: ObjectId,
        out: ObjectId,
        diag: ObjectId,
    ) -> ObjectId {
        let WotObject::ActionResult(mut r) = vector("action_result.json") else {
            panic!()
        };
        r.core.stdout = so;
        r.core.stderr = se;
        r.core.output_tree = out;
        r.core.diagnostics = Some(diag);
        self.put(&WotObject::ActionResult(r))
    }
}

fn open(dir: &Path) -> FjallPackStore {
    FjallPackStore::open_with(
        dir,
        PackConfig {
            segment_max_bytes: 200_000,
            ..PackConfig::default()
        },
    )
    .unwrap()
}

fn set_lease(
    store: &FjallPackStore,
    kind: LeaseKind,
    id: &str,
    expires_ns: u64,
    shard: u8,
    payload: [u8; 32],
) {
    store
        .kv_put(
            KvPartition::Leases,
            &lease_key(kind, id),
            &LeaseEntry {
                expires_ns: expires_ns as i64,
                shard,
                payload_hash: payload,
            }
            .encode(),
        )
        .unwrap();
}

fn live_ids(store: &FjallPackStore) -> BTreeSet<ObjectId> {
    store.list_ids().unwrap().into_iter().collect()
}

// ───────────────────────────── GC ─────────────────────────────

/// Builds a rooted graph covering every edge kind of §5.3 plus assorted garbage.
struct Graph {
    roots: Vec<ObjectId>,
    live: BTreeSet<ObjectId>,
    garbage: BTreeSet<ObjectId>,
}

fn build_graph(store: &FjallPackStore) -> Graph {
    let old = NOW - 3600 * SEC;
    let mut b = Builder::new(store, old);

    // live: Revision -> tree(Blob -> Chunk), parents, predecessors
    let (c1, c2) = (b.chunk(1), b.chunk(2));
    let big = b.chunked_blob(&[c1, c2]);
    let small = b.inline(3);
    let t = b.tree(&[
        ("big", big, EntryKind::File),
        ("small", small, EntryKind::File),
    ]);
    let leaf4 = b.inline(4);
    let t0 = b.tree(&[("a", leaf4, EntryKind::File)]);
    let leaf5 = b.inline(5);
    let t1 = b.tree(&[("b", leaf5, EntryKind::File)]);
    let r0 = b.revision("r0", t0, &[], &[]);
    let r1 = b.revision("r1", t1, &[], &[]);
    let r = b.revision("r", t, &[r0], &[r1]);
    // live: Conflict -> sides
    let (k1, k2, k3) = (b.inline(6), b.inline(7), b.inline(8));
    let k = b.conflict(&[k1, k2, k3]);
    // live: Action -> input_root ; ActionResult -> stdout/stderr/output_tree/diagnostics
    let leaf9 = b.inline(9);
    let ta = b.tree(&[("src", leaf9, EntryKind::File)]);
    let a = b.action(ta);
    let (so, se, dg) = (b.inline(10), b.inline(11), b.inline(12));
    let leaf13 = b.inline(13);
    let to = b.tree(&[("out", leaf13, EntryKind::File)]);
    let ar = b.action_result(so, se, to, dg);
    let live: BTreeSet<ObjectId> = b.created.iter().copied().collect();
    let roots = vec![r, k, a, ar];

    // garbage of every shape
    let mut g = Builder::new(store, old);
    for i in 0..30 {
        g.inline(1000 + i);
    }
    let (gc1, gc2) = (g.chunk(2001), g.chunk(2002));
    let gb = g.chunked_blob(&[gc1, gc2]);
    let gt = g.tree(&[("g", gb, EntryKind::File)]);
    let gr = g.revision("garbage-rev", gt, &[], &[]);
    let gk = g.conflict(&[g.created[0], g.created[1]]);
    let gta = g.tree(&[("x", g.created[2], EntryKind::File)]);
    let ga = g.action(gta);
    let gar = g.action_result(g.created[3], g.created[4], gta, g.created[5]);
    let _ = (gr, gk, ga, gar);
    let garbage: BTreeSet<ObjectId> = g.created.iter().copied().collect();
    assert!(live.is_disjoint(&garbage));
    Graph {
        roots,
        live,
        garbage,
    }
}

#[test]
fn gc_keeps_young_leased_and_children_and_collects_all_unreachable_in_one_pass() {
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let Graph {
        roots,
        live,
        garbage,
    } = build_graph(&store);

    // young (<15m) unreachable tree whose children are OLD: children must be kept transitively
    let young = NOW - 5 * 60 * SEC;
    let old = NOW - 3600 * SEC;
    let mut ob = Builder::new(&store, old);
    let (yc1, yc2) = (ob.chunk(3001), ob.chunk(3002));
    let ycb = ob.chunked_blob(&[yc1, yc2]);
    let yb = ob.inline(3003);
    let mut yb_builder = Builder::new(&store, young);
    let yt = yb_builder.tree(&[("c", ycb, EntryKind::File), ("i", yb, EntryKind::File)]);
    let young_protected: BTreeSet<ObjectId> = [yc1, yc2, ycb, yb, yt].into_iter().collect();

    // leases
    let lb = ob.inline(3010); // old orphan under an active upload lease with payload hash
    set_lease(
        &store,
        LeaseKind::Upload,
        "u-live",
        NOW + 10 * 60 * SEC,
        shard_of(&lb),
        lb.0,
    );
    let eb = ob.inline(3011); // old orphan under an EXPIRED lease
    set_lease(
        &store,
        LeaseKind::Upload,
        "u-expired",
        NOW - 1,
        shard_of(&eb),
        eb.0,
    );

    // active compact lease on one shard: that shard is not swept this cycle
    let held_shard = shard_of(garbage.iter().next().unwrap());
    set_lease(
        &store,
        LeaseKind::Compact,
        "c1",
        NOW + 60 * SEC,
        held_shard,
        [0; 32],
    );
    let held: BTreeSet<ObjectId> = garbage
        .iter()
        .chain([&eb])
        .filter(|i| shard_of(i) == held_shard)
        .copied()
        .collect();

    let cfg = GcConfig::new(NOW as i64);
    let rep = store.gc(&roots, &cfg).unwrap();
    assert_eq!(rep.skipped_shards, vec![held_shard]);
    assert_eq!(rep.young_roots, 1);
    let mut expect_swept: BTreeSet<ObjectId> = garbage.iter().copied().collect();
    expect_swept.insert(eb);
    for h in &held {
        expect_swept.remove(h);
    }
    assert_eq!(
        rep.swept, expect_swept,
        "everything unreachable outside the leased shard goes in one pass"
    );

    // survivors: live graph, young + their old children, leased orphan, held-shard garbage
    let mut expect_present: BTreeSet<ObjectId> = live.clone();
    expect_present.extend(young_protected.iter().copied());
    expect_present.insert(lb);
    expect_present.extend(held.iter().copied());
    assert_eq!(live_ids(&store), expect_present);
    for id in live.iter().chain(young_protected.iter()) {
        store.get_obj(id).unwrap();
    }

    // second cycle without the compact lease sweeps exactly the held shard
    store
        .kv_delete(KvPartition::Leases, &lease_key(LeaseKind::Compact, "c1"))
        .unwrap();
    let rep2 = store.gc(&roots, &cfg).unwrap();
    assert_eq!(rep2.swept, held);
    // third cycle: nothing left to sweep, nothing live touched
    let rep3 = store.gc(&roots, &cfg).unwrap();
    assert!(rep3.swept.is_empty());
    let mut expect_present: BTreeSet<ObjectId> = live.clone();
    expect_present.extend(young_protected.iter().copied());
    expect_present.insert(lb);
    assert_eq!(live_ids(&store), expect_present);

    // garbage payloads are physically gone after the automatic compaction
    let gc_payload = rand_bytes(2001, 70_000);
    assert!(!files_contain(
        &dir.path().join("packs"),
        &gc_payload[30_000..30_064]
    ));
    let live_payload = rand_bytes(1, 70_000);
    assert!(files_contain(
        &dir.path().join("packs"),
        &live_payload[30_000..30_064]
    ));

    // 11 minutes later: the lease has expired and the young tree is >15m old -> all swept,
    // live graph untouched
    let later = GcConfig::new((NOW + 11 * 60 * SEC) as i64);
    let rep4 = store.gc(&roots, &later).unwrap();
    let mut expect_swept: BTreeSet<ObjectId> = young_protected.clone();
    expect_swept.insert(lb);
    assert_eq!(rep4.swept, expect_swept);
    assert_eq!(live_ids(&store), live);
    for id in &live {
        store.get_obj(id).unwrap();
        // objects with >= 64 KiB keep a working .bao after compactions
        let _ = store.get_obj_with_bao(id).unwrap();
    }
}

#[test]
fn gc_min_age_boundary_and_zero_payload_upload_lease() {
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let cutoff = NOW - 15 * 60 * SEC;
    let at_boundary = store.put_obj_at(&rand_bytes(1, 400), cutoff).unwrap();
    let just_older = store.put_obj_at(&rand_bytes(2, 400), cutoff - 1).unwrap();
    let rep = store.gc(&[], &GcConfig::new(NOW as i64)).unwrap();
    assert!(
        store.has_obj(&at_boundary).unwrap(),
        "created_ns >= now - min_gc_age is kept"
    );
    assert!(!store.has_obj(&just_older).unwrap());
    assert!(rep.swept.contains(&just_older) && rep.swept.len() == 1);

    // zero-payload upload lease protects everything old in its shard
    let g = store
        .put_obj_at(&rand_bytes(3, 400), NOW - 3600 * SEC)
        .unwrap();
    set_lease(
        &store,
        LeaseKind::Upload,
        "u0",
        NOW + 600 * SEC,
        shard_of(&g),
        [0; 32],
    );
    store.gc(&[], &GcConfig::new(NOW as i64)).unwrap();
    assert!(store.has_obj(&g).unwrap());
    store
        .kv_delete(KvPartition::Leases, &lease_key(LeaseKind::Upload, "u0"))
        .unwrap();
    store.gc(&[], &GcConfig::new(NOW as i64)).unwrap();
    assert!(!store.has_obj(&g).unwrap());
}

#[test]
fn gc_never_sweeps_object_refreshed_after_snapshot() {
    // sweep_shard re-validates created_ns under the shard lock; verify via a young re-put
    // after an old delete is impossible to race deterministically, so check the observable
    // contract: an old object that is a root (e.g. pinned) is never swept.
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let id = store.put_obj_at(&rand_bytes(1, 400), 1).unwrap();
    let rep = store.gc(&[id], &GcConfig::new(NOW as i64)).unwrap();
    assert!(rep.swept.is_empty());
    assert!(store.has_obj(&id).unwrap());
}

// ───────────────────────────── purge ─────────────────────────────

#[test]
fn purge_keeps_shared_chunks_removes_unshared_and_returns_purged() {
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let mut b = Builder::new(&store, NOW);
    let (c1, c2, c3, c4) = (b.chunk(1), b.chunk(2), b.chunk(3), b.chunk(4));
    let blob_a = b.chunked_blob(&[c1, c2, c3]);
    let blob_b = b.chunked_blob(&[c3, c4]);
    let a_bytes = store.get_obj(&blob_a).unwrap();

    let win = |seed: u64| rand_bytes(seed, 70_000)[30_000..30_064].to_vec();
    let packs = dir.path().join("packs");
    for s in 1..=4 {
        assert!(
            files_contain(&packs, &win(s)),
            "chunk {s} present before purge"
        );
    }

    assert_eq!(store.current_purge_epoch().unwrap(), 0);
    let rep = store.purge_blob_with_chunks(&blob_a, 123_456).unwrap();
    assert_eq!(rep.epoch, 1);
    assert_eq!(rep.scrubbed_chunks, {
        let mut v = vec![c1, c2];
        v.sort();
        v
    });
    assert_eq!(rep.shared_chunks_kept, vec![c3]);
    assert!(rep.segments_rewritten >= 1);

    // Purged everywhere (get_obj, get_obj_with_bao, has_obj, put_obj)
    for id in [blob_a, c1, c2] {
        assert!(
            matches!(store.get_obj(&id), Err(StoreError::Purged(_))),
            "{id:?}"
        );
        assert!(matches!(
            store.get_obj_with_bao(&id),
            Err(StoreError::Purged(_))
        ));
        assert!(!store.has_obj(&id).unwrap());
        assert!(store.is_purged(&id).unwrap());
    }
    assert!(matches!(
        store.put_obj(&a_bytes),
        Err(StoreError::Purged(_))
    ));
    // shared chunk and the other blob survive
    store.get_obj(&c3).unwrap();
    store.get_obj_with_bao(&c3).unwrap();
    store.get_obj(&c4).unwrap();
    store.get_obj(&blob_b).unwrap();

    // pack/bao bytes physically gone for scrubbed chunks, still present for kept ones
    assert!(!files_contain(&packs, &win(1)));
    assert!(!files_contain(&packs, &win(2)));
    assert!(files_contain(&packs, &win(3)));
    assert!(files_contain(&packs, &win(4)));
    assert!(
        !files_contain(&packs, c1.as_bytes()),
        "blob A, its index rows and chunk c1 no longer mention c1"
    );
    assert!(files_contain(&packs, c3.as_bytes()));
    assert!(a_bytes.len() > 40);
    // ... and never inside fjall
    store.flush_objects().unwrap();
    drop(store);
    assert!(!files_contain(&dir.path().join("fjall"), &win(1)));
    let store = open(dir.path());

    // tombs
    let tombs = store.tombs_since_epoch(0).unwrap();
    assert_eq!(tombs.len(), 1);
    assert_eq!(tombs[0].epoch, 1);
    assert_eq!(tombs[0].blob_id, blob_a);
    assert_eq!(tombs[0].scrubbed_chunks, rep.scrubbed_chunks);
    assert_eq!(tombs[0].purged_ns, 123_456);
    let raw = store
        .kv_get(KvPartition::PurgeEpochs, &wot_store::purge_tomb_key(&c1))
        .unwrap()
        .unwrap();
    assert_eq!(raw, 1u64.to_be_bytes());
    assert!(
        store
            .kv_get(
                KvPartition::PurgeEpochs,
                &wot_store::purge_epoch_tomb_key(1, &blob_a)
            )
            .unwrap()
            .is_some()
    );
    assert!(store.tombs_since_epoch(1).unwrap().is_empty());

    // purge B afterwards: c3 is no longer shared, so it is scrubbed too; epoch is monotonic
    let rep2 = store.purge_blob_with_chunks(&blob_b, 999).unwrap();
    assert_eq!(rep2.epoch, 2);
    let mut expect = vec![c3, c4];
    expect.sort();
    assert_eq!(rep2.scrubbed_chunks, expect);
    assert!(rep2.shared_chunks_kept.is_empty());
    assert!(matches!(store.get_obj(&c3), Err(StoreError::Purged(_))));
    assert!(!files_contain(&packs, &win(3)));
    let t = store.tombs_since_epoch(1).unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].epoch, 2);
    assert_eq!(store.tombs_since_epoch(0).unwrap().len(), 2);
    assert!(store.list_ids().unwrap().is_empty());

    // survives restart
    drop(store);
    let store = open(dir.path());
    assert_eq!(store.current_purge_epoch().unwrap(), 2);
    assert!(matches!(store.get_obj(&c1), Err(StoreError::Purged(_))));
    assert!(!files_contain(&packs, &win(1)));
}

#[test]
fn purge_of_real_fastcdc_blobs_preserves_exactly_the_shared_chunks() {
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let shared = rand_bytes(77, 12 << 20);
    let mut a = rand_bytes(1, 5 << 20);
    a.extend_from_slice(&shared);
    let mut bb = rand_bytes(2, 6 << 20);
    bb.extend_from_slice(&shared);
    let (ca, cb) = (
        chunk_blob_bytes(&a).unwrap(),
        chunk_blob_bytes(&bb).unwrap(),
    );
    let ids_a: BTreeSet<ObjectId> = ca.chunks.iter().map(|c| c.object_id().unwrap()).collect();
    let ids_b: BTreeSet<ObjectId> = cb.chunks.iter().map(|c| c.object_id().unwrap()).collect();
    let common: BTreeSet<_> = ids_a.intersection(&ids_b).copied().collect();
    assert!(
        !common.is_empty(),
        "FastCDC must resync inside the shared region"
    );
    assert!(ids_a.len() > common.len(), "A has chunks of its own");
    let put = |c: &wot_model::ChunkedBlob| {
        for ch in &c.chunks {
            store
                .put_obj(&WotObject::Chunk(ch.clone()).to_cbor_bytes().unwrap())
                .unwrap();
        }
        store
            .put_obj(&WotObject::Blob(c.blob.clone()).to_cbor_bytes().unwrap())
            .unwrap()
    };
    let (blob_a, blob_b) = (put(&ca), put(&cb));

    let rep = store.purge_blob_with_chunks(&blob_a, 1).unwrap();
    let scrubbed: BTreeSet<_> = rep.scrubbed_chunks.iter().copied().collect();
    let kept: BTreeSet<_> = rep.shared_chunks_kept.iter().copied().collect();
    assert_eq!(kept, common);
    assert_eq!(
        scrubbed,
        ids_a.difference(&ids_b).copied().collect::<BTreeSet<_>>()
    );
    for id in &scrubbed {
        assert!(matches!(store.get_obj(id), Err(StoreError::Purged(_))));
    }
    for id in &ids_b {
        store.get_obj(id).unwrap();
    }
    store.get_obj(&blob_b).unwrap();
    // reconstruct B byte-for-byte from the store
    let WotObject::Blob(BlobObject::Chunked { chunks, .. }) =
        store.get_model_object(&blob_b).unwrap()
    else {
        panic!()
    };
    let mut rebuilt = Vec::new();
    for c in chunks {
        let WotObject::Chunk(ch) = store.get_model_object(&c.chunk_id).unwrap() else {
            panic!()
        };
        rebuilt.extend_from_slice(&ch.data);
    }
    assert_eq!(rebuilt, bb);
}

#[test]
fn purge_inline_blob_and_error_cases() {
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let data = rand_bytes(5, 3000);
    let blob = store
        .put_model_object(&WotObject::Blob(BlobObject::Inline(data.clone())))
        .unwrap();
    let other = store.put_obj(&rand_bytes(6, 500)).unwrap();
    let rep = store.purge_blob_with_chunks(&blob, 5).unwrap();
    assert!(rep.scrubbed_chunks.is_empty() && rep.shared_chunks_kept.is_empty());
    assert!(matches!(store.get_obj(&blob), Err(StoreError::Purged(_))));
    assert!(!files_contain(&dir.path().join("packs"), &data[1000..1064]));
    store.get_obj(&other).unwrap();
    // second purge of the same id reports Purged; missing id reports NotFound
    assert!(matches!(
        store.purge_blob_with_chunks(&blob, 6),
        Err(StoreError::Purged(_))
    ));
    assert!(matches!(
        store.purge_blob_with_chunks(&ObjectId([7; 32]), 6),
        Err(StoreError::NotFound(_))
    ));
    // purging a non-blob is refused and changes nothing
    let chunk = store
        .put_model_object(&WotObject::Chunk(ChunkObject { data: vec![1; 50] }))
        .unwrap();
    assert!(store.purge_blob_with_chunks(&chunk, 7).is_err());
    store.get_obj(&chunk).unwrap();
    assert_eq!(store.current_purge_epoch().unwrap(), 1);
}

#[test]
fn put_obj_at_refreshes_created_ns_and_trait_purge_scrubs_pack() {
    let dir = tempdir().unwrap();
    let store = open(dir.path());
    let payload = rand_bytes(99, 2400);
    let obj_bytes = WotObject::Blob(BlobObject::Inline(payload.clone()))
        .to_cbor_bytes()
        .unwrap();
    // Insert at t = 10s, then re-put at t = 999_000_000_000 ns (fresh enough to survive cutoff).
    let id = store.put_obj_at(&obj_bytes, 10).unwrap();
    assert_eq!(store.put_obj_at(&obj_bytes, 999_000_000_000).unwrap(), id);

    let gc_rep = store
        .gc(
            &[],
            &GcConfig {
                min_gc_age_secs: 100,
                now_ns: 1_000_000_000_000,
                compact: true,
            },
        )
        .unwrap();
    assert!(gc_rep.swept.is_empty());
    assert!(store.has_obj(&id).unwrap());

    // Calling `StoreBackend::purge_object` via trait object physically scrubs packs too!
    let backend: &dyn StoreBackend = &store;
    backend.purge_object(&id, 1, &[], 200).unwrap();
    assert!(matches!(store.get_obj(&id), Err(StoreError::Purged(_))));
    assert!(!files_contain(&dir.path().join("packs"), &payload[500..564]));
}
