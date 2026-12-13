//! Q4 microbenchmark (§17): FastCDC chunk average `{1, 4, 8} MiB` x pack segment size
//! `{64, 256} MiB`. Prints measured MB/s, dedup and on-disk size overhead for `DECISIONS.md`.
//!
//! Run (release gives representative numbers):
//! `cargo test -p wot_store --release --test q4_fastcdc_bench -- --nocapture`
//! `Q4_CORPUS_MIB=512` overrides the corpus size (default 256 release / 32 debug).
//!
//! `wot_model`'s chunker is fixed at `1/4/8 MiB`, so this benchmark carries a small normalised
//! FastCDC implementation (gear hash, two masks, normalisation level 2, `min = avg/4`,
//! `max = 2*avg`) so the three averages are measured with identical code.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use tempfile::tempdir;
use wot_store::StoreBackend;
use wot_store::pack::{FjallPackStore, PackConfig};

const MIB: usize = 1024 * 1024;

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn gear_table() -> [u64; 256] {
    let mut s = 0x1234_5678_9abc_def0u64;
    let mut t = [0u64; 256];
    for e in &mut t {
        *e = splitmix(&mut s);
    }
    t
}

/// Length of the next chunk of `data` (normalised FastCDC, level 2).
fn cut(data: &[u8], min: usize, avg: usize, max: usize, gear: &[u64; 256]) -> usize {
    let n = data.len().min(max);
    if n <= min {
        return n;
    }
    let bits = avg.trailing_zeros();
    let mask = |k: u32| (!0u64) << (64 - k); // top-k bits: depend on the whole recent window
    let (mask_s, mask_l) = (mask(bits + 2), mask(bits - 2));
    let mut fp = 0u64;
    let norm = avg.min(n);
    for (i, &b) in data.iter().enumerate().take(norm).skip(min) {
        fp = (fp << 1).wrapping_add(gear[b as usize]);
        if fp & mask_s == 0 {
            return i + 1;
        }
    }
    for (i, &b) in data.iter().enumerate().take(n).skip(norm) {
        fp = (fp << 1).wrapping_add(gear[b as usize]);
        if fp & mask_l == 0 {
            return i + 1;
        }
    }
    n
}

fn chunk_all(data: &[u8], avg: usize, gear: &[u64; 256]) -> Vec<(usize, usize)> {
    let (min, max) = (avg / 4, avg * 2);
    let mut v = Vec::new();
    let mut off = 0;
    while off < data.len() {
        let l = cut(&data[off..], min, avg, max, gear);
        v.push((off, l));
        off += l;
    }
    v
}

/// Semi-compressible base data: 70 % repetitive "source-like" 4 KiB blocks, 30 % random.
fn base_data(len: usize) -> Vec<u8> {
    let mut s = 42u64;
    let mut out = Vec::with_capacity(len);
    let words: Vec<Vec<u8>> = (0..2000)
        .map(|_| {
            let l = 3 + (splitmix(&mut s) % 9) as usize;
            (0..l)
                .map(|_| b'a' + (splitmix(&mut s) % 26) as u8)
                .collect()
        })
        .collect();
    while out.len() < len {
        if splitmix(&mut s) % 10 < 7 {
            let target = out.len() + 4096;
            while out.len() < target {
                out.extend_from_slice(&words[(splitmix(&mut s) % 2000) as usize]);
                out.push(b' ');
            }
        } else {
            for _ in 0..512 {
                out.extend_from_slice(&splitmix(&mut s).to_le_bytes());
            }
        }
    }
    out.truncate(len);
    out
}

/// A later revision of `base`: a few insertions and overwrites.
fn revise(base: &[u8], seed: u64) -> Vec<u8> {
    let mut s = seed;
    let mut v = base.to_vec();
    for _ in 0..5 {
        let off = (splitmix(&mut s) as usize) % (v.len() - 8192);
        for b in &mut v[off..off + 4096] {
            *b = (splitmix(&mut s) & 0xff) as u8;
        }
    }
    for _ in 0..3 {
        let off = (splitmix(&mut s) as usize) % v.len();
        let ins: Vec<u8> = (0..997).map(|_| (splitmix(&mut s) & 0xff) as u8).collect();
        v.splice(off..off, ins);
    }
    v
}

fn dir_bytes(p: &Path) -> u64 {
    let mut total = 0;
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        total += if m.is_dir() {
            dir_bytes(&e.path())
        } else {
            m.len()
        };
    }
    total
}

#[test]
fn q4_fastcdc_average_and_segment_size_microbenchmark() {
    let corpus_mib: usize = std::env::var("Q4_CORPUS_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if cfg!(debug_assertions) { 32 } else { 256 });
    let versions = 4usize;
    let base_len = (corpus_mib / versions).max(8) * MIB;
    let base = base_data(base_len);
    let mut files = vec![base.clone()];
    for i in 1..versions {
        files.push(revise(&base, 1000 + i as u64));
    }
    let logical: usize = files.iter().map(Vec::len).sum();
    let gear = gear_table();
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!(
        "Q4 corpus: {versions} revisions of one {} MiB file = {} MiB logical ({profile} build)",
        base_len / MIB,
        logical / MIB
    );
    println!("Q4 chunker: normalised FastCDC (gear, level 2), min=avg/4, max=2*avg");

    for avg_mib in [1usize, 4, 8] {
        let avg = avg_mib * MIB;
        // ── chunking throughput ──
        let t = Instant::now();
        let chunked: Vec<Vec<(usize, usize)>> =
            files.iter().map(|f| chunk_all(f, avg, &gear)).collect();
        let chunk_secs = t.elapsed().as_secs_f64();
        let n_chunks: usize = chunked.iter().map(Vec::len).sum();
        let mut seen = HashSet::new();
        let mut unique: Vec<(usize, usize, usize)> = Vec::new(); // (file, off, len)
        let mut sizes_ok = true;
        for (fi, cs) in chunked.iter().enumerate() {
            for (ci, &(off, len)) in cs.iter().enumerate() {
                if len > avg * 2 || (len < avg / 4 && ci + 1 != cs.len()) {
                    sizes_ok = false;
                }
                if seen.insert(*blake3::hash(&files[fi][off..off + len]).as_bytes()) {
                    unique.push((fi, off, len));
                }
            }
        }
        assert!(sizes_ok, "chunk sizes outside [avg/4, 2*avg]");
        let unique_bytes: usize = unique.iter().map(|u| u.2).sum();
        if avg * 4 <= base_len {
            assert!(unique_bytes < logical, "revisions must deduplicate");
        }
        println!(
            "Q4 avg={avg_mib}MiB: chunks={n_chunks} unique={} mean_chunk={:.2}MiB \
             chunking={:.0}MB/s dedup_ratio={:.2}x unique_bytes={}MiB",
            unique.len(),
            logical as f64 / n_chunks as f64 / MIB as f64,
            logical as f64 / 1e6 / chunk_secs,
            logical as f64 / unique_bytes as f64,
            unique_bytes / MIB
        );

        // ── pack ingestion per segment size (whole corpus, 64 shards) ──
        for seg_mib in [64u64, 256] {
            let dir = tempdir().unwrap();
            let cfg = PackConfig {
                segment_max_bytes: seg_mib * MIB as u64,
                ..PackConfig::default()
            };
            let store = FjallPackStore::open_with(dir.path(), cfg).unwrap();
            let t = Instant::now();
            for &(fi, off, len) in &unique {
                store.put_obj(&files[fi][off..off + len]).unwrap();
            }
            store.flush_objects().unwrap();
            let ingest = t.elapsed().as_secs_f64();
            let t = Instant::now();
            store.seal_all().unwrap();
            let seal_ms = t.elapsed().as_secs_f64() * 1e3;
            let segs: usize = (0..64u8).map(|s| store.segment_ids(s).unwrap().len()).sum();
            drop(store);
            let packs = dir_bytes(&dir.path().join("packs"));
            let kv = dir_bytes(&dir.path().join("fjall"));
            // fixed per-chunk format overhead: GREC 49 B + index 48 B + GBAO 44 B + outboard
            // (64 B per 64 KiB group pair ~ 0.1 %) + obj_idx/bao_idx rows (33+34 / 33+20 B).
            let mean = unique_bytes as f64 / unique.len() as f64;
            let fixed = 49.0 + 48.0 + 44.0 + mean / 1024.0 + 67.0 + 53.0;
            println!(
                "Q4 avg={avg_mib}MiB seg={seg_mib}MiB corpus(64 shards): ingest={:.0}MB/s \
                 (unique bytes, incl. blake3+zstd+bao+fjall) seal_all={seal_ms:.0}ms segments={segs} \
                 packs={}MiB ({:+.1}% vs unique raw, zstd) fjall_after_close={}MiB \
                 fixed_format_overhead={:.3}% of chunk",
                unique_bytes as f64 / 1e6 / ingest,
                packs / MIB as u64,
                (packs as f64 / unique_bytes as f64 - 1.0) * 100.0,
                kv / MIB as u64,
                fixed / mean * 100.0,
            );
        }

        // ── single-shard fill: the per-segment costs that depend on segment size ──
        // 64 shards spread the corpus thin, so fill shard 0 alone with chunk-sized objects
        // until its active segment is nearly full (by stored bytes), then measure worst-case crash recovery
        // (scan of one nearly-full unsealed segment) and the rewrite cost of one segment
        // (what `wot purge` / GC compaction pay).
        // (hash-searching for shard-0 ids is ~64x the data volume: release builds only,
        // or set Q4_SINGLE_SHARD=1.)
        let single_shard = !cfg!(debug_assertions) || std::env::var_os("Q4_SINGLE_SHARD").is_some();
        for seg_mib in [64u64, 256].into_iter().filter(|_| single_shard) {
            let dir = tempdir().unwrap();
            let cfg = PackConfig {
                segment_max_bytes: seg_mib * MIB as u64,
                ..PackConfig::default()
            };
            let store = FjallPackStore::open_with(dir.path(), cfg.clone()).unwrap();
            let seg_max = seg_mib as usize * MIB;
            let mut filled = 0usize; // stored (post-zstd) bytes in shard 0
            let mut ctr = 0u64;
            let mut ids = Vec::new();
            let t = Instant::now();
            'fill: for &(fi, off, len) in unique.iter().cycle() {
                let mut v = files[fi][off..off + len].to_vec();
                loop {
                    ctr += 1;
                    v[..8].copy_from_slice(&ctr.to_le_bytes());
                    if blake3::hash(&v).as_bytes()[0].is_multiple_of(64) {
                        break;
                    }
                }
                // stop before the next chunk could overflow (and roll) the active segment
                if filled + len + 64 > seg_max {
                    break 'fill;
                }
                let id = store.put_obj(&v).unwrap();
                filled += store.obj_meta(&id).unwrap().unwrap().stored_len as usize + 49;
                ids.push(id);
            }
            let fill_secs = t.elapsed().as_secs_f64();
            store.flush_objects().unwrap();
            let seg0 = store.segment_ids(0).unwrap();
            assert_eq!(seg0.len(), 1, "fill stays in one segment");
            let pack_len = fs::metadata(store.pack_path(0, seg0[0])).unwrap().len();
            store.simulate_crash();
            let t = Instant::now();
            let store = FjallPackStore::open_with(dir.path(), cfg).unwrap();
            let recover_ms = t.elapsed().as_secs_f64() * 1e3;
            assert!(store.has_obj(ids.last().unwrap()).unwrap());
            // seal, then rewrite that one segment after deleting a single object
            store.seal_all().unwrap();
            store.delete_obj(&ids[0]).unwrap();
            let t = Instant::now();
            let rep = store
                .compact_shard(0, &wot_store::compact::CompactOptions::default())
                .unwrap();
            let rewrite_ms = t.elapsed().as_secs_f64() * 1e3;
            rep.check_invariant().unwrap();
            println!(
                "Q4 avg={avg_mib}MiB seg={seg_mib}MiB single-shard: objects={} segment={}MiB \
                 (fill incl. hash search {:.1}s) crash_recovery(full unsealed segment)={recover_ms:.0}ms \
                 one-segment_rewrite(purge/GC)={rewrite_ms:.0}ms ({:.0}MB/s)",
                ids.len(),
                pack_len / MIB as u64,
                fill_secs,
                pack_len as f64 / 1e6 / (rewrite_ms / 1e3),
            );
        }
    }
}
