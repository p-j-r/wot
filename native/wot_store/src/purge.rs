//! `wot purge` storage side (§5.3): tombstones, FastCDC chunk reference counting, and an
//! immediate physical rewrite of the affected `.pack` / `.bao` segments.
//!
//! Order of operations (crash-safe):
//! 1. write `purge.pending` (ids to scrub) and `fsync` it;
//! 2. one `fjall` batch: `0x01 | epoch | blob_id` (CBOR `{0: blob, 1: scrubbed_chunks, 2: ns}`)
//!    and `0x02 | id -> epoch` for the blob and each scrubbed chunk, then drop their
//!    `obj_idx` / `bao_idx` rows (`StoreBackend::purge_object`), `SyncAll`;
//! 3. compact the affected shards so no pack/`.bao` file keeps the bytes;
//! 4. remove `purge.pending`.
//!
//! If the process dies between 2 and 4, [`FjallPackStore::open`] finishes step 3.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};

use wot_model::{BlobObject, CborValue, WotObject};
use wot_proto::ObjectId;

use crate::backend::{KvPartition, StoreBackend, StoreError};
use crate::compact::{CompactOptions, RewritePolicy};
use crate::fjall_kv::{PersistMode, shard_of};
use crate::pack::FjallPackStore;

const PENDING_FILE: &str = "purge.pending";

/// Result of [`FjallPackStore::purge_blob_with_chunks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeReport {
    pub epoch: u64,
    pub blob_id: ObjectId,
    /// Chunks referenced by no other live blob: tombstoned and physically removed.
    pub scrubbed_chunks: Vec<ObjectId>,
    /// Chunks still referenced by another live blob: kept.
    pub shared_chunks_kept: Vec<ObjectId>,
    pub shards_rewritten: Vec<u8>,
    pub segments_rewritten: usize,
}

/// One `epoch_tomb` row (`purge_epochs` kind `0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeTomb {
    pub epoch: u64,
    pub blob_id: ObjectId,
    pub scrubbed_chunks: Vec<ObjectId>,
    pub purged_ns: i64,
}

fn bad(msg: &str) -> StoreError {
    StoreError::Io(io::Error::new(io::ErrorKind::InvalidData, msg.to_owned()))
}

fn decode_epoch_tomb(key: &[u8], val: &[u8]) -> Result<PurgeTomb, StoreError> {
    if key.len() != 41 || key[0] != 0x01 {
        return Err(bad("malformed epoch_tomb key"));
    }
    let epoch = u64::from_be_bytes(key[1..9].try_into().expect("8"));
    let CborValue::Map(entries) = CborValue::decode(val)? else {
        return Err(bad("epoch_tomb value is not a map"));
    };
    let get = |k: u64| {
        let want = CborValue::uint(k);
        entries.iter().find(|(kk, _)| *kk == want).map(|(_, v)| v)
    };
    let blob = match get(0) {
        Some(CborValue::Bytes(b)) => ObjectId::from_slice(b).map_err(|_| bad("bad blob id"))?,
        _ => return Err(bad("epoch_tomb missing blob id")),
    };
    let mut scrubbed = Vec::new();
    if let Some(CborValue::Array(a)) = get(1) {
        for v in a {
            if let CborValue::Bytes(b) = v {
                scrubbed.push(ObjectId::from_slice(b).map_err(|_| bad("bad chunk id"))?);
            }
        }
    }
    let purged_ns = match get(2) {
        Some(v) => v.as_i64()?,
        None => 0,
    };
    Ok(PurgeTomb {
        epoch,
        blob_id: blob,
        scrubbed_chunks: scrubbed,
        purged_ns,
    })
}

impl FjallPackStore {
    /// Highest `purge_epoch` recorded so far (`0` when nothing was ever purged).
    pub fn current_purge_epoch(&self) -> Result<u64, StoreError> {
        Ok(self
            .kv
            .prefix_last(KvPartition::PurgeEpochs, &[0x01])?
            .map_or(0, |(k, _)| {
                u64::from_be_bytes(k[1..9].try_into().expect("8"))
            }))
    }

    /// All `epoch_tomb` rows with `epoch > since_epoch`, ascending (the reconnect handshake).
    pub fn tombs_since_epoch(&self, since_epoch: u64) -> Result<Vec<PurgeTomb>, StoreError> {
        let mut out = Vec::new();
        for (k, v) in self.kv.prefix_scan(KvPartition::PurgeEpochs, &[0x01])? {
            let t = decode_epoch_tomb(&k, &v)?;
            if t.epoch > since_epoch {
                out.push(t);
            }
        }
        Ok(out)
    }

    /// Purge `blob_id` and every FastCDC chunk that no other live `Blob` references.
    ///
    /// `purged_ns` is recorded in the `epoch_tomb` row. Afterwards `get_obj` and
    /// `get_obj_with_bao` return `Err(StoreError::Purged(_))` for the blob and the scrubbed
    /// chunks, and no segment file contains their bytes.
    pub fn purge_blob_with_chunks(
        &self,
        blob_id: &ObjectId,
        purged_ns: i64,
    ) -> Result<PurgeReport, StoreError> {
        self.purge_blob_with_chunks_min_epoch(blob_id, purged_ns, None)
    }

    /// Purge `blob_id` and unreferenced chunks at epoch `>= max(current + 1, min_epoch)`.
    pub fn purge_blob_with_chunks_min_epoch(
        &self,
        blob_id: &ObjectId,
        purged_ns: i64,
        min_epoch: Option<u64>,
    ) -> Result<PurgeReport, StoreError> {
        let _purge_guard = self.purge_lock.write().expect("purge rwlock poisoned");
        let bytes = self.get_obj(blob_id)?; // NotFound / Purged propagate
        let target = match WotObject::from_cbor_bytes(&bytes)? {
            WotObject::Blob(b) => b,
            _ => {
                return Err(StoreError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "purge target is not a Blob",
                )));
            }
        };
        let chunks: BTreeSet<ObjectId> = match &target {
            BlobObject::Chunked { chunks, .. } => chunks.iter().map(|c| c.chunk_id).collect(),
            BlobObject::Inline(_) => BTreeSet::new(),
        };

        // Reference-count chunks across every *other* live blob.
        let mut referenced: HashSet<ObjectId> = HashSet::new();
        if !chunks.is_empty() {
            for (id, _e) in self.kv_prefix_ids()? {
                if id == *blob_id {
                    continue;
                }
                let Ok(raw) = self.get_obj(&id) else { continue };
                if raw.len() < 2 || raw[0] != 0x82 || raw[1] != 0x00 {
                    continue; // CBOR `[0, …]` is the only Blob shape
                }
                if let Ok(WotObject::Blob(BlobObject::Chunked { chunks: other, .. })) =
                    WotObject::from_cbor_bytes(&raw)
                {
                    referenced.extend(other.iter().map(|c| c.chunk_id));
                }
            }
        }
        let scrubbed: Vec<ObjectId> = chunks
            .iter()
            .filter(|c| !referenced.contains(c))
            .copied()
            .collect();
        let kept: Vec<ObjectId> = chunks
            .iter()
            .filter(|c| referenced.contains(c))
            .copied()
            .collect();

        let next = self.current_purge_epoch()? + 1;
        let epoch = min_epoch.map_or(next, |m| next.max(m));
        let mut all_ids = vec![*blob_id];
        all_ids.extend(scrubbed.iter().copied());

        // 1. pending marker
        self.write_pending(&all_ids)?;
        // 2. tombstones + drop index rows (durable)
        crate::backend::record_purge_tombstones_and_delete(
            self,
            blob_id,
            epoch,
            &scrubbed,
            purged_ns,
        )?;
        self.kv.persist(PersistMode::SyncAll)?;
        // 3. physical rewrite
        let (shards, segs) = self.scrub_shards(&all_ids)?;
        // 4. done
        let _ = fs::remove_file(self.root.join(PENDING_FILE));

        Ok(PurgeReport {
            epoch,
            blob_id: *blob_id,
            scrubbed_chunks: scrubbed,
            shared_chunks_kept: kept,
            shards_rewritten: shards,
            segments_rewritten: segs,
        })
    }

    pub(crate) fn write_pending(&self, ids: &[ObjectId]) -> Result<(), StoreError> {
        let tmp = self.root.join("purge.pending.tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            for id in ids {
                writeln!(f, "{}", id.to_hex())?;
            }
            f.sync_all()?;
        }
        fs::rename(&tmp, self.root.join(PENDING_FILE))?;
        crate::pack::sync_dir(&self.root)?;
        Ok(())
    }

    pub(crate) fn scrub_shards(&self, ids: &[ObjectId]) -> Result<(Vec<u8>, usize), StoreError> {
        let shards: BTreeSet<u8> = ids.iter().map(shard_of).collect();
        let mut segs = 0usize;
        for &s in &shards {
            let rep = self.compact_shard(
                s,
                &CompactOptions {
                    sweep_ids: HashSet::new(),
                    policy: RewritePolicy::DeadOnly,
                },
            )?;
            segs += rep.input_segments.len();
        }
        Ok((shards.into_iter().collect(), segs))
    }

    /// Finish a purge interrupted after its tombstones were written (called from `open`).
    pub(crate) fn finish_pending_purge(&self) -> Result<(), StoreError> {
        let path = self.root.join(PENDING_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let ids: Vec<ObjectId> = text
            .lines()
            .filter_map(|l| ObjectId::from_hex(l.trim()).ok())
            .collect();
        self.scrub_shards(&ids)?;
        fs::remove_file(&path)?;
        Ok(())
    }
}
