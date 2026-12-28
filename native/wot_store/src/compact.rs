//! Segment compaction: rewrite `.pack` + `.bao` files dropping unreachable / purged objects.
//!
//! A record is **live** iff `obj_idx` still points exactly at it, its id is not tombstoned in
//! `purge_epochs`, and it is not in the caller's explicit `sweep_ids`. Everything else is dead
//! (`swept` = unreachable, `purged` = tombstoned).
//!
//! Atomicity: live records are copied (CRC-verified, original `GREC`/`GBAO` bytes) into new
//! higher-numbered segments that are written with [`FLAG_COMPACTION_OUTPUT`], sealed and
//! `fsync`ed; then one `fjall` batch (`SyncAll`) repoints `obj_idx`/`bao_idx` and removes dead
//! rows; only then are the input files deleted. A crash before the batch leaves the old segments
//! authoritative (unsealed outputs are deleted on open; sealed ones are harmless duplicates that
//! the next compaction drops). A crash after the batch leaves orphan inputs with no live
//! records, which the next compaction removes.
//!
//! Invariant checked on every run (§5.3): `output_ids == input_ids - swept_ids - purged_ids`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;

use wot_proto::ObjectId;

use crate::backend::{KvPartition, StoreBackend, StoreError, WriteBatch};
use crate::fjall_kv::{
    BaoIdxEntry, ObjIdxEntry, PersistMode, SHARD_COUNT, id_from_idx_key,
    obj_idx_key,
};
use crate::pack::{
    ActiveSegment, FLAG_COMPACTION_OUTPUT, FjallPackStore, GREC_FIXED_LEN, PACK_HEADER_LEN,
    PreparedRecord, ScanRec, read_footer, read_grec, read_sealed_index, scan_bao, scan_pack,
    sync_dir,
};

/// Which segments to rewrite.
#[derive(Debug, Clone, Default)]
pub enum RewritePolicy {
    /// Only segments containing at least one dead record.
    #[default]
    DeadOnly,
    /// Every segment in the shard.
    All,
    /// Exactly these segment ids.
    Only(Vec<u64>),
}

#[derive(Debug, Clone, Default)]
pub struct CompactOptions {
    /// Extra ids to drop even if `obj_idx` still references them (GC sweep set).
    pub sweep_ids: HashSet<ObjectId>,
    pub policy: RewritePolicy,
}

/// Result of compacting one shard.
#[derive(Debug, Clone, Default)]
pub struct CompactionReport {
    pub shard: u8,
    pub input_segments: Vec<u64>,
    pub output_segments: Vec<u64>,
    /// Distinct object ids physically present in the input segments (ids whose live copy sits
    /// in a segment that was *not* rewritten are excluded).
    pub input_ids: BTreeSet<ObjectId>,
    pub output_ids: BTreeSet<ObjectId>,
    pub swept_ids: BTreeSet<ObjectId>,
    pub purged_ids: BTreeSet<ObjectId>,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

impl CompactionReport {
    /// Check `output_ids == input_ids - swept_ids - purged_ids` (and disjointness).
    pub fn check_invariant(&self) -> Result<(), StoreError> {
        let expected: BTreeSet<ObjectId> = self
            .input_ids
            .iter()
            .filter(|i| !self.swept_ids.contains(i) && !self.purged_ids.contains(i))
            .copied()
            .collect();
        let overlap = self.swept_ids.intersection(&self.purged_ids).count()
            + self.output_ids.intersection(&self.swept_ids).count()
            + self.output_ids.intersection(&self.purged_ids).count();
        if expected != self.output_ids || overlap != 0 {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "compaction invariant violated on shard {}: input={} swept={} purged={} output={} expected_output={}",
                    self.shard,
                    self.input_ids.len(),
                    self.swept_ids.len(),
                    self.purged_ids.len(),
                    self.output_ids.len(),
                    expected.len()
                ),
            )));
        }
        Ok(())
    }
}

struct SegPlan {
    seg: u64,
    live: Vec<ScanRec>,
    dead: Vec<ScanRec>,
    file_bytes: u64,
}

impl FjallPackStore {
    /// Records of segment `seg` (sealed index when valid, otherwise a CRC-checked scan).
    pub(crate) fn segment_records(&self, shard: u8, seg: u64) -> Result<Vec<ScanRec>, StoreError> {
        let path = self.pack_path(shard, seg);
        if let Some(f) = read_footer(&path)? {
            return Ok(read_sealed_index(&path, &f)?);
        }
        Ok(scan_pack(&path, None)?.recs)
    }

    /// Compact every shard with `opts`.
    pub fn compact_all(&self, opts: &CompactOptions) -> Result<Vec<CompactionReport>, StoreError> {
        (0..SHARD_COUNT)
            .map(|s| self.compact_shard(s as u8, opts))
            .collect()
    }

    /// Rewrite the selected segments of `shard`, dropping swept and purged records.
    pub fn compact_shard(
        &self,
        shard: u8,
        opts: &CompactOptions,
    ) -> Result<CompactionReport, StoreError> {
        let mut state = self.lock_shard(shard);
        self.seal_active(shard, &mut state)?;
        let segs = self.segment_ids(shard)?;

        let mut idx: HashMap<ObjectId, ObjIdxEntry> = HashMap::new();
        for (k, v) in self.kv.prefix_scan(KvPartition::ObjIdx, &[shard])? {
            idx.insert(id_from_idx_key(&k)?, ObjIdxEntry::decode(&v)?);
        }

        // ── classify ──
        let mut plans: Vec<SegPlan> = Vec::new();
        for seg in segs {
            let recs = self.segment_records(shard, seg)?;
            let file_bytes = fs::metadata(self.pack_path(shard, seg))?.len()
                + fs::metadata(self.bao_path(shard, seg)).map_or(0, |m| m.len());
            let mut plan = SegPlan {
                seg,
                live: Vec::new(),
                dead: Vec::new(),
                file_bytes,
            };
            for r in recs {
                let live = !self.is_purged(&r.id)?
                    && !opts.sweep_ids.contains(&r.id)
                    && idx
                        .get(&r.id)
                        .is_some_and(|e| e.seg_id == seg && e.record_offset == r.offset);
                if live {
                    plan.live.push(r);
                } else {
                    plan.dead.push(r);
                }
            }
            let chosen = match &opts.policy {
                RewritePolicy::DeadOnly => !plan.dead.is_empty(),
                RewritePolicy::All => true,
                RewritePolicy::Only(v) => v.contains(&seg),
            };
            if chosen {
                plans.push(plan);
            }
        }

        let mut report = CompactionReport {
            shard,
            ..CompactionReport::default()
        };
        if plans.is_empty() {
            return Ok(report);
        }
        let input_set: HashSet<u64> = plans.iter().map(|p| p.seg).collect();
        report.input_segments = plans.iter().map(|p| p.seg).collect();
        report.bytes_before = plans.iter().map(|p| p.file_bytes).sum();

        // ── account ids ──
        let live_in_inputs: HashSet<ObjectId> = plans
            .iter()
            .flat_map(|p| p.live.iter().map(|r| r.id))
            .collect();
        for p in &plans {
            for r in p.live.iter().chain(p.dead.iter()) {
                let live_elsewhere = !self.is_purged(&r.id)?
                    && !opts.sweep_ids.contains(&r.id)
                    && idx
                        .get(&r.id)
                        .is_some_and(|e| !input_set.contains(&e.seg_id));
                if !live_elsewhere {
                    report.input_ids.insert(r.id);
                }
            }
            for r in &p.dead {
                if live_in_inputs.contains(&r.id) {
                    continue;
                }
                if self.is_purged(&r.id)? {
                    report.purged_ids.insert(r.id);
                } else if report.input_ids.contains(&r.id) {
                    report.swept_ids.insert(r.id);
                }
            }
        }

        // ── write outputs ──
        let dir = self.shard_dir(shard);
        let mut writer: Option<ActiveSegment> = None;
        let mut new_rows: Vec<(ObjectId, ObjIdxEntry, Option<BaoIdxEntry>)> = Vec::new();
        let write_result = (|| -> Result<(), StoreError> {
            for p in &plans {
                if p.live.is_empty() {
                    continue;
                }
                let pack = File::open(self.pack_path(shard, p.seg))?;
                let plen = pack.metadata()?.len();
                let bao_path = self.bao_path(shard, p.seg);
                let bao_recs: HashMap<ObjectId, (u64, u32)> =
                    if p
                        .live
                        .iter()
                        .any(|r| wot_proto::needs_bao_outboard(u64::from(r.raw_len)))
                    {
                        scan_bao(&bao_path)?
                            .recs
                            .into_iter()
                            .map(|b| (b.id, (b.offset, b.record_len)))
                            .collect()
                    } else {
                        HashMap::new()
                    };
                let bao_file = if bao_recs.is_empty() {
                    None
                } else {
                    Some(File::open(&bao_path)?)
                };
                for r in &p.live {
                    let (raw_len, stored_len, codec, grec) =
                        read_grec(&pack, plen, r.offset, &r.id)?;
                    let gbao = if wot_proto::needs_bao_outboard(u64::from(raw_len)) {
                        Some(self.load_or_regen_gbao(
                            &r.id,
                            &pack,
                            plen,
                            r.offset,
                            bao_file.as_ref(),
                            bao_recs.get(&r.id),
                        )?)
                    } else {
                        None
                    };
                    let rec = PreparedRecord {
                        id: r.id,
                        raw_len,
                        stored_len,
                        codec,
                        grec,
                        gbao,
                    };
                    let need_roll = writer.as_ref().is_some_and(|w| {
                        w.pack_len > PACK_HEADER_LEN
                            && w.pack_len + rec.grec.len() as u64 > self.cfg.segment_max_bytes
                    });
                    if need_roll && let Some(w) = writer.take() {
                        w.seal()?;
                    }
                    if writer.is_none() {
                        let id = state.next_seg_id.max(1);
                        state.next_seg_id = id + 1;
                        report.output_segments.push(id);
                        writer = Some(ActiveSegment::create(
                            &dir,
                            id,
                            self.cfg.tier,
                            FLAG_COMPACTION_OUTPUT,
                        )?);
                    }
                    let w = writer.as_mut().expect("writer");
                    let seg_id = w.seg_id;
                    let (off, bao_loc) = w.append(&rec)?;
                    let created_ns = idx[&r.id].created_ns;
                    new_rows.push((
                        r.id,
                        ObjIdxEntry {
                            shard,
                            seg_id,
                            record_offset: off,
                            raw_len,
                            stored_len,
                            codec,
                            created_ns,
                        },
                        bao_loc.map(|(bao_offset, bao_len)| BaoIdxEntry {
                            seg_id,
                            bao_offset,
                            bao_len,
                        }),
                    ));
                    report.output_ids.insert(r.id);
                }
            }
            if let Some(w) = writer.take() {
                w.seal()?;
            }
            Ok(())
        })();

        let cleanup_outputs = |report: &CompactionReport| {
            for s in &report.output_segments {
                let _ = fs::remove_file(self.pack_path(shard, *s));
                let _ = fs::remove_file(self.bao_path(shard, *s));
            }
        };
        if let Err(e) = write_result {
            cleanup_outputs(&report);
            return Err(e);
        }
        if let Err(e) = report.check_invariant() {
            cleanup_outputs(&report);
            return Err(e);
        }
        report.bytes_after = report
            .output_segments
            .iter()
            .map(|s| {
                fs::metadata(self.pack_path(shard, *s)).map_or(0, |m| m.len())
                    + fs::metadata(self.bao_path(shard, *s)).map_or(0, |m| m.len())
            })
            .sum();
        sync_dir(&dir)?;

        // ── atomic switch ──
        let mut batch = WriteBatch::new();
        for (id, e, b) in &new_rows {
            batch.put(
                KvPartition::ObjIdx,
                obj_idx_key(id).to_vec(),
                e.encode().to_vec(),
            );
            if let Some(b) = b {
                batch.put(
                    KvPartition::BaoIdx,
                    obj_idx_key(id).to_vec(),
                    b.encode().to_vec(),
                );
            }
        }
        let moved: HashSet<ObjectId> = new_rows.iter().map(|(i, _, _)| *i).collect();
        for p in &plans {
            for r in &p.dead {
                if moved.contains(&r.id) {
                    continue;
                }
                if idx
                    .get(&r.id)
                    .is_some_and(|e| input_set.contains(&e.seg_id))
                {
                    batch.delete(KvPartition::ObjIdx, obj_idx_key(&r.id).to_vec());
                    batch.delete(KvPartition::BaoIdx, obj_idx_key(&r.id).to_vec());
                }
            }
        }
        // On failure the sealed outputs are harmless duplicates; the error is surfaced.
        self.kv.write_batch(&batch, Some(PersistMode::SyncAll))?;

        // ── drop inputs ──
        for p in &plans {
            let _ = fs::remove_file(self.pack_path(shard, p.seg));
            let _ = fs::remove_file(self.bao_path(shard, p.seg));
        }
        sync_dir(&dir)?;
        Ok(report)
    }

    fn load_or_regen_gbao(
        &self,
        id: &ObjectId,
        pack: &File,
        plen: u64,
        offset: u64,
        bao_file: Option<&File>,
        loc: Option<&(u64, u32)>,
    ) -> Result<Vec<u8>, StoreError> {
        if let (Some(f), Some((off, len))) = (bao_file, loc) {
            let mut buf = vec![0u8; *len as usize];
            crate::pack::read_exact_at(f, &mut buf, *off)?;
            return Ok(buf);
        }
        let (raw_len, _, codec, grec) = read_grec(pack, plen, offset, id)?;
        let raw = crate::pack::inflate(
            codec,
            &grec[GREC_FIXED_LEN as usize..grec.len() - 4],
            raw_len,
        )?;
        let (_, ob) = wot_proto::bao::create_post_order_outboard(&raw);
        Ok(crate::pack::encode_gbao(id, &ob.data))
    }
}

impl FjallPackStore {
    /// Number of live objects whose bytes are stored in shard `shard` (diagnostic).
    pub fn shard_object_count(&self, shard: u8) -> Result<usize, StoreError> {
        Ok(self.kv.prefix_scan(KvPartition::ObjIdx, &[shard])?.len())
    }

    /// Convenience: `has_obj` for many ids.
    pub fn has_all(&self, ids: &[ObjectId]) -> Result<bool, StoreError> {
        for i in ids {
            if !self.has_obj(i)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
