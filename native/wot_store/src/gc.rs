//! Mark-and-sweep garbage collection (§5.3, G7).
//!
//! `wot_gc` (Erlang) decides the roots; this module (`wot-engine`, Rust) deletes.
//!
//! Live set = closure of
//! - caller-supplied roots,
//! - payload hashes of unexpired `upload` leases (an upload lease with an all-zero payload
//!   protects every object in its shard, since its roots are not yet known),
//! - every object with `created_ns >= now - min_gc_age_secs`,
//!
//! under the child relation `Blob -> Chunk`, `Tree -> entries`, `Revision -> tree, parents,
//! predecessors`, `Conflict -> sides`, `Action -> input_root`, `ActionResult -> stdout, stderr,
//! output_tree, diagnostics`. Shards with an unexpired `compact` lease are not swept.
//!
//! The sweep re-checks `created_ns` under the shard lock so an object re-announced after the
//! mark started is never deleted.

use std::collections::{BTreeSet, HashSet};

use wot_model::{BlobObject, EntryId, WotObject};
use wot_proto::ObjectId;

use crate::backend::{KvPartition, StoreBackend, StoreError};
use crate::compact::{CompactOptions, CompactionReport, RewritePolicy};
use crate::fjall_kv::{LeaseEntry, LeaseKind, SHARD_COUNT};
use crate::pack::FjallPackStore;

/// GC parameters.
#[derive(Debug, Clone)]
pub struct GcConfig {
    /// Current time (ns since the Unix epoch).
    pub now_ns: i64,
    /// `min_gc_age` (default `15m`).
    pub min_gc_age_secs: u64,
    /// Physically rewrite shards that had objects swept.
    pub compact: bool,
}

impl GcConfig {
    #[must_use]
    pub fn new(now_ns: i64) -> Self {
        Self {
            now_ns,
            min_gc_age_secs: 15 * 60,
            compact: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GcReport {
    /// Objects in `obj_idx` when the mark started.
    pub scanned: usize,
    /// Objects found live.
    pub live: usize,
    /// Objects protected only because they are younger than `min_gc_age`.
    pub young_roots: usize,
    /// Objects removed.
    pub swept: BTreeSet<ObjectId>,
    /// Sum of `raw_len` of swept objects.
    pub swept_raw_bytes: u64,
    /// Shards skipped because of an active `compact` lease.
    pub skipped_shards: Vec<u8>,
    pub compactions: Vec<CompactionReport>,
}

/// The ids an object points at (§5.3).
#[must_use]
pub fn object_children(obj: &WotObject) -> Vec<ObjectId> {
    fn entry(e: &EntryId, out: &mut Vec<ObjectId>) {
        if let EntryId::Wot(id) = e {
            out.push(*id);
        }
    }
    let mut out = Vec::new();
    match obj {
        WotObject::Blob(BlobObject::Chunked { chunks, .. }) => {
            out.extend(chunks.iter().map(|c| c.chunk_id));
        }
        WotObject::Blob(BlobObject::Inline(_)) | WotObject::Chunk(_) => {}
        WotObject::Tree(t) => {
            for e in &t.entries {
                entry(&e.id, &mut out);
            }
        }
        WotObject::Revision(r) => {
            out.push(r.tree);
            out.extend(r.parents.iter().copied());
            out.extend(r.predecessors.iter().copied());
        }
        WotObject::Conflict(c) => {
            for s in c.removes.iter().chain(c.adds.iter()) {
                entry(&s.id, &mut out);
            }
        }
        WotObject::Action(a) => out.push(a.input_root),
        WotObject::ActionResult(r) => {
            out.push(r.core.action_id);
            out.push(r.core.stdout);
            out.push(r.core.stderr);
            out.push(r.core.output_tree);
            out.extend(r.core.diagnostics);
        }
    }
    out
}

fn ns_to_u64(ns: i64) -> u64 {
    u64::try_from(ns).unwrap_or(0)
}

impl FjallPackStore {
    /// Run one mark-and-sweep cycle. See the module docs for the live set.
    pub fn gc(&self, roots: &[ObjectId], cfg: &GcConfig) -> Result<GcReport, StoreError> {
        let now = ns_to_u64(cfg.now_ns);
        let cutoff = now.saturating_sub(cfg.min_gc_age_secs.saturating_mul(1_000_000_000));

        // ── leases ──
        let mut stack: Vec<ObjectId> = roots.to_vec();
        let mut protected_shards: HashSet<u8> = HashSet::new();
        let mut skipped: HashSet<u8> = HashSet::new();
        for (k, v) in self.kv.prefix_scan(KvPartition::Leases, &[])? {
            let lease = LeaseEntry::decode(&v)?;
            if lease.expires_ns <= cfg.now_ns {
                continue;
            }
            match k.first() {
                Some(&b) if b == LeaseKind::Compact as u8 => {
                    skipped.insert(lease.shard);
                }
                Some(&b) if b == LeaseKind::Upload as u8 => {
                    if lease.payload_is_zero() {
                        protected_shards.insert(lease.shard);
                    } else {
                        stack.push(ObjectId(lease.payload_hash));
                    }
                }
                _ => {}
            }
        }

        // ── snapshot + young / leased-shard roots ──
        let all = self.kv_prefix_ids()?;
        let mut report = GcReport {
            scanned: all.len(),
            ..GcReport::default()
        };
        let mut young = 0usize;
        for (id, e) in &all {
            if e.created_ns >= cutoff {
                young += 1;
                stack.push(*id);
            } else if protected_shards.contains(&e.shard) {
                stack.push(*id);
            }
        }
        report.young_roots = young;

        // ── mark ──
        let mut marked: HashSet<ObjectId> = HashSet::new();
        while let Some(id) = stack.pop() {
            if !marked.insert(id) {
                continue;
            }
            let bytes = match self.get_obj(&id) {
                Ok(b) => b,
                Err(StoreError::NotFound(_) | StoreError::Purged(_)) => continue,
                Err(e) => return Err(e),
            };
            match WotObject::from_cbor_bytes(&bytes) {
                Ok(obj) => stack.extend(
                    object_children(&obj)
                        .into_iter()
                        .filter(|c| !marked.contains(c)),
                ),
                Err(e) => tracing::warn!("gc: object {id} does not decode ({e}); treating as leaf"),
            }
        }
        report.live = all.iter().filter(|(i, _)| marked.contains(i)).count();

        // ── sweep ──
        let mut per_shard: Vec<Vec<ObjectId>> = vec![Vec::new(); SHARD_COUNT];
        for (id, e) in &all {
            if !marked.contains(id) && !skipped.contains(&e.shard) {
                per_shard[e.shard as usize].push(*id);
            }
        }
        for (s, ids) in per_shard.iter().enumerate() {
            if ids.is_empty() {
                continue;
            }
            let removed = self.sweep_shard(s as u8, ids, cutoff)?;
            if removed.is_empty() {
                continue;
            }
            for (id, e) in &removed {
                report.swept.insert(*id);
                report.swept_raw_bytes += u64::from(e.raw_len);
            }
            if cfg.compact {
                let rep = self.compact_shard(
                    s as u8,
                    &CompactOptions {
                        sweep_ids: HashSet::new(),
                        policy: RewritePolicy::DeadOnly,
                    },
                )?;
                report.compactions.push(rep);
            }
        }
        let mut sk: Vec<u8> = skipped.into_iter().collect();
        sk.sort_unstable();
        report.skipped_shards = sk;
        Ok(report)
    }
}
