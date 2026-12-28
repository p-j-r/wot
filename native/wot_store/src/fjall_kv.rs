//! `fjall`-backed KV engine for the §20.1 partitions, with exact big-endian key and
//! fixed-width value codecs.
//!
//! Object bytes are **never** stored in `fjall` (§5.2): `obj_idx` / `bao_idx` only hold
//! locations inside pack segments, so `wot purge` leaves no readable copy in the LSM tables
//! or the write-ahead log.
//!
//! `fjall 3.1.13` notes (measured against the vendored source):
//! - `Database::builder(path).open()` + one [`fjall::Keyspace`] per partition
//!   (`db.keyspace(name, KeyspaceCreateOptions::default)`); there is no separate "partition"
//!   type in 3.x.
//! - `OwnedWriteBatch` (`db.batch()`) commits atomically across keyspaces and accepts
//!   `.durability(Some(PersistMode::SyncAll))`.
//! - Writes only reach OS buffers by default; `Database::persist(PersistMode::SyncAll)` is the
//!   `fsync` used for the objects-before-refs ordering.
//! - A database directory can be opened by one process only (`Error::Locked`).

use std::io;
use std::path::Path;
use std::sync::Mutex;

use fjall::{Database, Keyspace, KeyspaceCreateOptions, OwnedWriteBatch};
use sha2::{Digest, Sha256};
use wot_proto::ObjectId;

pub use fjall::PersistMode;

use crate::backend::{BatchOp, KvEntry, KvPartition, StoreError, WriteBatch};

/// Number of storage shards (`S = 64`, §5.2).
pub const SHARD_COUNT: usize = 64;

/// Minimum raw object size at which a companion `.bao` record exists (`65_537` bytes, `> 64 KiB`).
pub const BAO_MIN_RAW_LEN: u32 = (wot_proto::BAO_STREAM_THRESHOLD_BYTES as u32) + 1;

/// `obj_idx` value length.
pub const OBJ_IDX_VALUE_LEN: usize = 34;
/// `bao_idx` value length.
pub const BAO_IDX_VALUE_LEN: usize = 20;
/// `main_seq` value length.
pub const MAIN_SEQ_VALUE_LEN: usize = 72;
/// `leases` value length.
pub const LEASE_VALUE_LEN: usize = 41;
/// `action_cache` / `sccache_cache` value length.
pub const CACHE_VALUE_LEN: usize = 48;

/// Shard (`0..63`) that stores object `id`: `blake3_raw[0] mod 64`.
#[must_use]
pub fn shard_of(id: &ObjectId) -> u8 {
    id.as_bytes()[0] % (SHARD_COUNT as u8)
}

/// Canonical cross-language ref shard (`0..63`) for `(repo_id, ref_name)`:
/// `sha256(<<(repo_id.len() as u16):big, repo_id, ref_name>>)[0] & 63`.
///
/// Matches Erlang's `crypto:hash(sha256, <<RepoLen:16/big, Repo/binary, Ref/binary>>)`.
#[must_use]
pub fn shard_for_ref(repo: &str, ref_name: &str) -> u8 {
    let len = u16::try_from(repo.len()).expect("repo id longer than u16");
    let mut hasher = Sha256::new();
    hasher.update(len.to_be_bytes());
    hasher.update(repo.as_bytes());
    hasher.update(ref_name.as_bytes());
    hasher.finalize()[0] & 63
}

fn bad_value(what: &str, got: usize, want: usize) -> StoreError {
    StoreError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{what} value must be {want} bytes, got {got}"),
    ))
}

fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().expect("8 bytes"))
}
fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().expect("4 bytes"))
}
fn be_i64(b: &[u8]) -> i64 {
    i64::from_be_bytes(b.try_into().expect("8 bytes"))
}

// ─────────────────────────────── value codecs ────────────────────────────────

/// `obj_idx` value (34 B): `shard_u8 | seg_id_u64 | record_offset_u64 | raw_len_u32 |
/// stored_len_u32 | codec_u8 | created_ns_u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjIdxEntry {
    pub shard: u8,
    pub seg_id: u64,
    pub record_offset: u64,
    pub raw_len: u32,
    pub stored_len: u32,
    pub codec: u8,
    pub created_ns: u64,
}

impl ObjIdxEntry {
    #[must_use]
    pub fn encode(&self) -> [u8; OBJ_IDX_VALUE_LEN] {
        let mut v = [0u8; OBJ_IDX_VALUE_LEN];
        v[0] = self.shard;
        v[1..9].copy_from_slice(&self.seg_id.to_be_bytes());
        v[9..17].copy_from_slice(&self.record_offset.to_be_bytes());
        v[17..21].copy_from_slice(&self.raw_len.to_be_bytes());
        v[21..25].copy_from_slice(&self.stored_len.to_be_bytes());
        v[25] = self.codec;
        v[26..34].copy_from_slice(&self.created_ns.to_be_bytes());
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() != OBJ_IDX_VALUE_LEN {
            return Err(bad_value("obj_idx", b.len(), OBJ_IDX_VALUE_LEN));
        }
        Ok(Self {
            shard: b[0],
            seg_id: be_u64(&b[1..9]),
            record_offset: be_u64(&b[9..17]),
            raw_len: be_u32(&b[17..21]),
            stored_len: be_u32(&b[21..25]),
            codec: b[25],
            created_ns: be_u64(&b[26..34]),
        })
    }

    /// Whether this object also owns a `.bao` record (`raw_len > 64 KiB`).
    #[must_use]
    pub fn has_bao(&self) -> bool {
        wot_proto::needs_bao_outboard(u64::from(self.raw_len))
    }
}

/// `bao_idx` value (20 B): `seg_id_u64 | bao_offset_u64 | bao_len_u32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaoIdxEntry {
    pub seg_id: u64,
    pub bao_offset: u64,
    /// Total length of the `GBAO` record (magic through trailing CRC).
    pub bao_len: u32,
}

impl BaoIdxEntry {
    #[must_use]
    pub fn encode(&self) -> [u8; BAO_IDX_VALUE_LEN] {
        let mut v = [0u8; BAO_IDX_VALUE_LEN];
        v[0..8].copy_from_slice(&self.seg_id.to_be_bytes());
        v[8..16].copy_from_slice(&self.bao_offset.to_be_bytes());
        v[16..20].copy_from_slice(&self.bao_len.to_be_bytes());
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() != BAO_IDX_VALUE_LEN {
            return Err(bad_value("bao_idx", b.len(), BAO_IDX_VALUE_LEN));
        }
        Ok(Self {
            seg_id: be_u64(&b[0..8]),
            bao_offset: be_u64(&b[8..16]),
            bao_len: be_u32(&b[16..20]),
        })
    }
}

/// `main_seq` value (72 B): `revision(32) | tree(32) | landed_ns_i64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainSeqEntry {
    pub revision: ObjectId,
    pub tree: ObjectId,
    pub landed_ns: i64,
}

impl MainSeqEntry {
    #[must_use]
    pub fn encode(&self) -> [u8; MAIN_SEQ_VALUE_LEN] {
        let mut v = [0u8; MAIN_SEQ_VALUE_LEN];
        v[0..32].copy_from_slice(self.revision.as_bytes());
        v[32..64].copy_from_slice(self.tree.as_bytes());
        v[64..72].copy_from_slice(&self.landed_ns.to_be_bytes());
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() != MAIN_SEQ_VALUE_LEN {
            return Err(bad_value("main_seq", b.len(), MAIN_SEQ_VALUE_LEN));
        }
        Ok(Self {
            revision: ObjectId(b[0..32].try_into().expect("32")),
            tree: ObjectId(b[32..64].try_into().expect("32")),
            landed_ns: be_i64(&b[64..72]),
        })
    }
}

/// Lease kind (first byte of a `leases` key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LeaseKind {
    Upload = 0,
    Compact = 1,
}

/// `leases` value (41 B): `expires_ns_i64 | shard_u8 | payload_hash_32B_or_zeros`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseEntry {
    pub expires_ns: i64,
    pub shard: u8,
    pub payload_hash: [u8; 32],
}

impl LeaseEntry {
    #[must_use]
    pub fn encode(&self) -> [u8; LEASE_VALUE_LEN] {
        let mut v = [0u8; LEASE_VALUE_LEN];
        v[0..8].copy_from_slice(&self.expires_ns.to_be_bytes());
        v[8] = self.shard;
        v[9..41].copy_from_slice(&self.payload_hash);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() != LEASE_VALUE_LEN {
            return Err(bad_value("leases", b.len(), LEASE_VALUE_LEN));
        }
        Ok(Self {
            expires_ns: be_i64(&b[0..8]),
            shard: b[8],
            payload_hash: b[9..41].try_into().expect("32"),
        })
    }

    /// True when the payload hash is all zeros (no specific root announced).
    #[must_use]
    pub fn payload_is_zero(&self) -> bool {
        self.payload_hash == [0u8; 32]
    }
}

/// `action_cache` / `sccache_cache` value (48 B): `id(32) | last_used_ns_i64 | bytes_u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEntry {
    /// `result_id` for `action_cache`, `blob_id` for `sccache_cache`.
    pub id: ObjectId,
    pub last_used_ns: i64,
    pub bytes: u64,
}

impl CacheEntry {
    #[must_use]
    pub fn encode(&self) -> [u8; CACHE_VALUE_LEN] {
        let mut v = [0u8; CACHE_VALUE_LEN];
        v[0..32].copy_from_slice(self.id.as_bytes());
        v[32..40].copy_from_slice(&self.last_used_ns.to_be_bytes());
        v[40..48].copy_from_slice(&self.bytes.to_be_bytes());
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, StoreError> {
        if b.len() != CACHE_VALUE_LEN {
            return Err(bad_value("cache", b.len(), CACHE_VALUE_LEN));
        }
        Ok(Self {
            id: ObjectId(b[0..32].try_into().expect("32")),
            last_used_ns: be_i64(&b[32..40]),
            bytes: be_u64(&b[40..48]),
        })
    }
}

// ─────────────────────────────── key builders ────────────────────────────────

fn push_str16(out: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len()).expect("string longer than u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// `obj_idx` / `bao_idx` key: `shard_u8 | blake3_raw(32)` (33 B).
#[must_use]
pub fn obj_idx_key(id: &ObjectId) -> [u8; 33] {
    let mut k = [0u8; 33];
    k[0] = shard_of(id);
    k[1..].copy_from_slice(id.as_bytes());
    k
}

/// Same layout as [`obj_idx_key`]; `bao_idx` shares the key shape.
#[must_use]
pub fn bao_idx_key(id: &ObjectId) -> [u8; 33] {
    obj_idx_key(id)
}

/// Parse an `obj_idx` / `bao_idx` key back into its `ObjectId`.
pub fn id_from_idx_key(key: &[u8]) -> Result<ObjectId, StoreError> {
    if key.len() != 33 {
        return Err(bad_value("obj_idx key", key.len(), 33));
    }
    Ok(ObjectId(key[1..].try_into().expect("32")))
}

/// `ref_heads`: `shard_u8 | repo_len_u16 | repo | ref`.
#[must_use]
pub fn ref_heads_key(shard: u8, repo: &str, ref_name: &str) -> Vec<u8> {
    let mut k = vec![shard];
    push_str16(&mut k, repo);
    k.extend_from_slice(ref_name.as_bytes());
    k
}

/// `ref_logs`: `shard_u8 | repo_len_u16 | repo | ref_len_u16 | ref | seq_u64`.
#[must_use]
pub fn ref_logs_key(shard: u8, repo: &str, ref_name: &str, seq: u64) -> Vec<u8> {
    let mut k = vec![shard];
    push_str16(&mut k, repo);
    push_str16(&mut k, ref_name);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// `main_seq`: `shard_u8 | repo_len_u16 | repo | main_seq_u64`.
#[must_use]
pub fn main_seq_key(shard: u8, repo: &str, main_seq: u64) -> Vec<u8> {
    let mut k = vec![shard];
    push_str16(&mut k, repo);
    k.extend_from_slice(&main_seq.to_be_bytes());
    k
}

/// `main_seq` prefix for `(shard, repo)`: `shard_u8 | repo_len_u16 | repo`.
#[must_use]
pub fn main_seq_prefix(shard: u8, repo: &str) -> Vec<u8> {
    let mut k = vec![shard];
    push_str16(&mut k, repo);
    k
}

/// Canonical shard `[0, SHARD_COUNT)` used for a repository's `main` ref (`shard_for_ref(repo, "main")`).
#[must_use]
pub fn repo_main_seq_shard(repo: &str) -> u8 {
    shard_for_ref(repo, "main") & ((SHARD_COUNT - 1) as u8)
}

/// Canonical `main_seq` key for `(repo, main_seq)` using [`repo_main_seq_shard`].
#[must_use]
pub fn repo_main_seq_key(repo: &str, main_seq: u64) -> Vec<u8> {
    main_seq_key(repo_main_seq_shard(repo), repo, main_seq)
}

/// Write a 72-byte [`MainSeqEntry`] into `KvPartition::MainSeq` under [`repo_main_seq_key`].
pub fn put_main_seq<S: crate::backend::StoreBackend + ?Sized>(
    store: &S,
    repo: &str,
    main_seq: u64,
    entry: &MainSeqEntry,
) -> Result<(), StoreError> {
    store.kv_put(
        crate::backend::KvPartition::MainSeq,
        &repo_main_seq_key(repo, main_seq),
        &entry.encode(),
    )
}

/// Stage a 72-byte [`MainSeqEntry`] put into `batch` under [`repo_main_seq_key`].
pub fn stage_main_seq(
    batch: &mut crate::backend::WriteBatch,
    repo: &str,
    main_seq: u64,
    entry: &MainSeqEntry,
) {
    batch.put(
        crate::backend::KvPartition::MainSeq,
        repo_main_seq_key(repo, main_seq),
        entry.encode().to_vec(),
    );
}

/// Look up `(repo, main_seq)` in `KvPartition::MainSeq`, checking the canonical shard first,
/// followed by all remaining `[0, 64)` shards and any unsharded legacy test rows.
pub fn lookup_main_seq_entry<S: crate::backend::StoreBackend + ?Sized>(
    store: &S,
    repo: &str,
    main_seq: u64,
) -> Result<Option<MainSeqEntry>, StoreError> {
    let preferred = repo_main_seq_shard(repo);
    if let Some(raw) = store.kv_get(
        crate::backend::KvPartition::MainSeq,
        &main_seq_key(preferred, repo, main_seq),
    )? {
        return MainSeqEntry::decode(&raw).map(Some);
    }
    for shard in 0..(SHARD_COUNT as u8) {
        if shard == preferred {
            continue;
        }
        if let Some(raw) = store.kv_get(
            crate::backend::KvPartition::MainSeq,
            &main_seq_key(shard, repo, main_seq),
        )? {
            return MainSeqEntry::decode(&raw).map(Some);
        }
    }
    let mut unsharded = Vec::with_capacity(2 + repo.len() + 8);
    push_str16(&mut unsharded, repo);
    unsharded.extend_from_slice(&main_seq.to_be_bytes());
    if let Some(raw) = store.kv_get(crate::backend::KvPartition::MainSeq, &unsharded)? {
        return MainSeqEntry::decode(&raw).map(Some);
    }
    Ok(None)
}

/// Scan all `KvPartition::MainSeq` rows belonging to `repo`, ordered by ascending `main_seq`.
pub fn scan_repo_main_seq_entries<S: crate::backend::StoreBackend + ?Sized>(
    store: &S,
    repo: &str,
) -> Result<std::collections::BTreeMap<u64, MainSeqEntry>, StoreError> {
    let preferred = repo_main_seq_shard(repo);
    let rows = store.kv_prefix_scan(crate::backend::KvPartition::MainSeq, &[])?;
    let repo_bytes = repo.as_bytes();
    let rlen = repo_bytes.len();
    let sharded_len = 1 + 2 + rlen + 8;
    let unsharded_len = 2 + rlen + 8;

    let mut out = std::collections::BTreeMap::new();
    for (key, val) in &rows {
        if key.len() == sharded_len
            && (key[0] as usize) < SHARD_COUNT
            && u16::from_be_bytes([key[1], key[2]]) as usize == rlen
            && &key[3..3 + rlen] == repo_bytes
        {
            let seq = u64::from_be_bytes(key[3 + rlen..].try_into().expect("8"));
            if !out.contains_key(&seq) || key[0] == preferred {
                out.insert(seq, MainSeqEntry::decode(val)?);
            }
        }
    }
    for (key, val) in &rows {
        if key.len() == unsharded_len
            && u16::from_be_bytes([key[0], key[1]]) as usize == rlen
            && &key[2..2 + rlen] == repo_bytes
        {
            let seq = u64::from_be_bytes(key[2 + rlen..].try_into().expect("8"));
            if let std::collections::btree_map::Entry::Vacant(slot) = out.entry(seq) {
                slot.insert(MainSeqEntry::decode(val)?);
            }
        }
    }
    Ok(out)
}

/// Return the highest `(main_seq, MainSeqEntry)` recorded for `repo`, if any.
pub fn latest_main_seq_entry<S: crate::backend::StoreBackend + ?Sized>(
    store: &S,
    repo: &str,
) -> Result<Option<(u64, MainSeqEntry)>, StoreError> {
    Ok(scan_repo_main_seq_entries(store, repo)?
        .into_iter()
        .next_back())
}

/// `change_meta`: `shard_u8 | repo_len_u16 | repo | change_id(16)`.
#[must_use]
pub fn change_meta_key(shard: u8, repo: &str, change_id: &[u8; 16]) -> Vec<u8> {
    let mut k = vec![shard];
    push_str16(&mut k, repo);
    k.extend_from_slice(change_id);
    k
}

/// `land_intent`: `shard_u8 | repo_len_u16 | repo | batch_id_u64`.
#[must_use]
pub fn land_intent_key(shard: u8, repo: &str, batch_id: u64) -> Vec<u8> {
    let mut k = vec![shard];
    push_str16(&mut k, repo);
    k.extend_from_slice(&batch_id.to_be_bytes());
    k
}

/// `change_ids` forward: `0x01 | repo_len_u16 | repo | rand_k_z_bytes(16)`.
#[must_use]
pub fn change_ids_fwd_key(repo: &str, change_id: &[u8; 16]) -> Vec<u8> {
    let mut k = vec![0x01];
    push_str16(&mut k, repo);
    k.extend_from_slice(change_id);
    k
}

/// `change_ids` reverse: `0x02 | rand_k_z_bytes(16)`.
#[must_use]
pub fn change_ids_rev_key(change_id: &[u8; 16]) -> Vec<u8> {
    let mut k = vec![0x02];
    k.extend_from_slice(change_id);
    k
}

/// `git_map` forward: `0x01 | repo_len_u16 | repo | git_oid(20)`.
#[must_use]
pub fn git_map_fwd_key(repo: &str, git_oid: &[u8; 20]) -> Vec<u8> {
    let mut k = vec![0x01];
    push_str16(&mut k, repo);
    k.extend_from_slice(git_oid);
    k
}

/// `git_map` reverse: `0x02 | repo_len_u16 | repo | wot_id(32) | git_oid(20)`.
#[must_use]
pub fn git_map_rev_key(repo: &str, wot_id: &ObjectId, git_oid: &[u8; 20]) -> Vec<u8> {
    let mut k = vec![0x02];
    push_str16(&mut k, repo);
    k.extend_from_slice(wot_id.as_bytes());
    k.extend_from_slice(git_oid);
    k
}

/// `ws_rec` / `ws_state`: `ws_id` (ws_state is `ws_len_u16 | ws_id`).
#[must_use]
pub fn ws_rec_key(ws_id: &str) -> Vec<u8> {
    ws_id.as_bytes().to_vec()
}

/// `ws_state`: `ws_len_u16 | ws_id_tstr`.
#[must_use]
pub fn ws_state_key(ws_id: &str) -> Vec<u8> {
    let mut k = Vec::new();
    push_str16(&mut k, ws_id);
    k
}

/// `derived`: `repo_len_u16 | repo | kind_u8 | subkey`.
#[must_use]
pub fn derived_key(repo: &str, kind: u8, subkey: &[u8]) -> Vec<u8> {
    let mut k = Vec::new();
    push_str16(&mut k, repo);
    k.push(kind);
    k.extend_from_slice(subkey);
    k
}

/// `leases`: `kind_u8 | id_tstr`.
#[must_use]
pub fn lease_key(kind: LeaseKind, id: &str) -> Vec<u8> {
    let mut k = vec![kind as u8];
    k.extend_from_slice(id.as_bytes());
    k
}

/// `action_cache`: `action_id(32) | acl_domain_hash(32)` (64 B).
#[must_use]
pub fn action_cache_key(action_id: &ObjectId, acl_domain_hash: &[u8; 32]) -> [u8; 64] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(action_id.as_bytes());
    k[32..].copy_from_slice(acl_domain_hash);
    k
}

/// `action_cache_lru`: `last_used_ns_i64 | action_id(32) | acl_domain_hash(32)` (72 B).
///
/// `last_used_ns` is encoded as an offset-binary (`^ 0x8000…`) big-endian integer so that
/// lexicographic order equals numeric order, including negative values.
#[must_use]
pub fn action_cache_lru_key(
    last_used_ns: i64,
    action_id: &ObjectId,
    acl_domain_hash: &[u8; 32],
) -> [u8; 72] {
    let mut k = [0u8; 72];
    k[..8].copy_from_slice(&((last_used_ns as u64) ^ (1 << 63)).to_be_bytes());
    k[8..40].copy_from_slice(action_id.as_bytes());
    k[40..].copy_from_slice(acl_domain_hash);
    k
}

/// `sccache_cache`: `acl_domain_hash(32) | key_hex(64)` (96 B).
#[must_use]
pub fn sccache_cache_key(acl_domain_hash: &[u8; 32], key_hex: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(96);
    k.extend_from_slice(acl_domain_hash);
    k.extend_from_slice(key_hex.as_bytes());
    k
}

/// `sccache_lru`: `last_used_ns (offset-binary) | acl_domain_hash(32) | key_hex(64)`.
#[must_use]
pub fn sccache_lru_key(last_used_ns: i64, acl_domain_hash: &[u8; 32], key_hex: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(104);
    k.extend_from_slice(&((last_used_ns as u64) ^ (1 << 63)).to_be_bytes());
    k.extend_from_slice(acl_domain_hash);
    k.extend_from_slice(key_hex.as_bytes());
    k
}

/// `flaky_checks`: `repo_len_u16 | repo | check_name`.
#[must_use]
pub fn flaky_checks_key(repo: &str, check_name: &str) -> Vec<u8> {
    let mut k = Vec::new();
    push_str16(&mut k, repo);
    k.extend_from_slice(check_name.as_bytes());
    k
}

/// `reapi_digest_map`: `repo_len_u16 | repo | sha256(32)`.
#[must_use]
pub fn reapi_digest_key(repo: &str, sha256: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::new();
    push_str16(&mut k, repo);
    k.extend_from_slice(sha256);
    k
}

/// `export_names`: `repo_len_u16 | repo | name`.
#[must_use]
pub fn export_names_key(repo: &str, name: &str) -> Vec<u8> {
    let mut k = Vec::new();
    push_str16(&mut k, repo);
    k.extend_from_slice(name.as_bytes());
    k
}

/// `review_comments`: `repo_len_u16 | repo | change_id(16) | thread_id(16) | comment_seq_u32`.
#[must_use]
pub fn review_comments_key(
    repo: &str,
    change_id: &[u8; 16],
    thread_id: &[u8; 16],
    comment_seq: u32,
) -> Vec<u8> {
    let mut k = Vec::new();
    push_str16(&mut k, repo);
    k.extend_from_slice(change_id);
    k.extend_from_slice(thread_id);
    k.extend_from_slice(&comment_seq.to_be_bytes());
    k
}

/// `local_ops` operation row: `0x01 | ws_len_u16 | ws_id | op_seq_u64`.
#[must_use]
pub fn local_ops_row_key(ws_id: &str, op_seq: u64) -> Vec<u8> {
    let mut k = vec![0x01];
    push_str16(&mut k, ws_id);
    k.extend_from_slice(&op_seq.to_be_bytes());
    k
}

/// `local_ops` cursor: `0x02 | ws_len_u16 | ws_id` (value: `active_op_seq_u64`).
#[must_use]
pub fn local_ops_cursor_key(ws_id: &str) -> Vec<u8> {
    let mut k = vec![0x02];
    push_str16(&mut k, ws_id);
    k
}

/// `local_ops` exact expected cursor snapshot: `0x03 | ws_len_u16 | ws_id` (value: `WsStateSnapshot` CBOR).
#[must_use]
pub fn local_ops_cursor_snapshot_key(ws_id: &str) -> Vec<u8> {
    let mut k = vec![0x03];
    push_str16(&mut k, ws_id);
    k
}

/// `forge_items` per-repo monotonic counter key: `0x00 | repo_len_u16 | repo`.
#[must_use]
pub fn forge_items_counter_key(repo: &str) -> Vec<u8> {
    let mut k = vec![0x00];
    push_str16(&mut k, repo);
    k
}

/// `forge_items` primary key: `0x01 | repo_len_u16 | repo | item_num_u64/big`.
#[must_use]
pub fn forge_items_primary_key(repo: &str, item_num: u64) -> Vec<u8> {
    let mut k = vec![0x01];
    push_str16(&mut k, repo);
    k.extend_from_slice(&item_num.to_be_bytes());
    k
}

/// `forge_items` UUID lookup key: `0x02 | uuid(16)`.
#[must_use]
pub fn forge_items_uuid_key(uuid16: &[u8; 16]) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = 0x02;
    k[1..].copy_from_slice(uuid16);
    k
}

/// `forge_items` sorted index key:
/// `0x03 | repo_len_u16 | repo | kind_u8 | status_u8 | inv_updated_ns_u64 | item_num_u64`.
#[must_use]
pub fn forge_items_sort_key(
    repo: &str,
    kind_u8: u8,
    status_u8: u8,
    updated_ns: i64,
    item_num: u64,
) -> Vec<u8> {
    let inv_ts = u64::MAX.saturating_sub(u64::try_from(updated_ns.max(0)).unwrap_or(0));
    let mut k = vec![0x03];
    push_str16(&mut k, repo);
    k.push(kind_u8);
    k.push(status_u8);
    k.extend_from_slice(&inv_ts.to_be_bytes());
    k.extend_from_slice(&item_num.to_be_bytes());
    k
}

/// `forge_posts` key: `repo_len_u16 | repo | item_num_u64/big | post_seq_u32/big`.
#[must_use]
pub fn forge_posts_key(repo: &str, item_num: u64, post_seq: u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + repo.len() + 12);
    push_str16(&mut k, repo);
    k.extend_from_slice(&item_num.to_be_bytes());
    k.extend_from_slice(&post_seq.to_be_bytes());
    k
}

/// `external_media` primary key: `0x01 | repo_len_u16 | repo | attachment_id(16)`.
#[must_use]
pub fn external_media_primary_key(repo: &str, attachment_id: &[u8; 16]) -> Vec<u8> {
    let mut k = vec![0x01];
    push_str16(&mut k, repo);
    k.extend_from_slice(attachment_id);
    k
}

/// `external_media` BLAKE3 reverse index: `0x02 | blake3_raw(32) | repo_len_u16 | repo | attachment_id(16)`.
#[must_use]
pub fn external_media_blake3_idx_key(
    blake3_raw: &[u8; 32],
    repo: &str,
    attachment_id: &[u8; 16],
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 32 + 2 + repo.len() + 16);
    k.push(0x02);
    k.extend_from_slice(blake3_raw);
    push_str16(&mut k, repo);
    k.extend_from_slice(attachment_id);
    k
}

/// `external_media` SHA-256 reverse index: `0x03 | sha256_raw(32) | repo_len_u16 | repo | attachment_id(16)`.
#[must_use]
pub fn external_media_sha256_idx_key(
    sha256_raw: &[u8; 32],
    repo: &str,
    attachment_id: &[u8; 16],
) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 32 + 2 + repo.len() + 16);
    k.push(0x03);
    k.extend_from_slice(sha256_raw);
    push_str16(&mut k, repo);
    k.extend_from_slice(attachment_id);
    k
}

/// `external_media` durable S3 purge outbox key: `0x04 | repo_len_u16 | repo | attachment_id(16)`.
#[must_use]
pub fn external_media_s3_outbox_key(repo: &str, attachment_id: &[u8; 16]) -> Vec<u8> {
    let mut k = vec![0x04];
    push_str16(&mut k, repo);
    k.extend_from_slice(attachment_id);
    k
}

/// FIDO2 WebAuthn passkey primary record key in `KvPartition::WebauthnCreds`:
/// `0xF1 | user_len_u16 | user_id | sha256(cred_id)(32)`.
/// Uses `0xF1` prefix tag so it never collides with existing SSHSIG `0x00 | len | user_id | fp` keys.
#[must_use]
pub fn webauthn_passkey_primary_key(user_id: &str, cred_sha256: &[u8; 32]) -> Vec<u8> {
    let mut k = vec![0xF1];
    push_str16(&mut k, user_id);
    k.extend_from_slice(cred_sha256);
    k
}

/// FIDO2 WebAuthn passkey reverse lookup key in `KvPartition::WebauthnCreds`:
/// `0xF2 | sha256(cred_id)(32)`.
#[must_use]
pub fn webauthn_passkey_reverse_key(cred_sha256: &[u8; 32]) -> [u8; 33] {
    let mut k = [0u8; 33];
    k[0] = 0xF2;
    k[1..].copy_from_slice(cred_sha256);
    k
}

// ─────────────────────────────── engine ────────────────────────────────

fn kv_err(e: &fjall::Error) -> StoreError {
    StoreError::Io(io::Error::other(format!("fjall: {e}")))
}

/// Single-writer `fjall` database with one keyspace per §20.1 [`KvPartition`].
pub struct FjallKvStore {
    db: Database,
    spaces: Vec<Keyspace>,
    write_lock: Mutex<()>,
}

impl FjallKvStore {
    /// Open or create the database at `path` with all 32 partitions.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Database::builder(path.as_ref())
            .open()
            .map_err(|e| kv_err(&e))?;
        let mut spaces = Vec::with_capacity(KvPartition::ALL.len());
        for p in KvPartition::ALL {
            spaces.push(
                db.keyspace(p.as_str(), KeyspaceCreateOptions::default)
                    .map_err(|e| kv_err(&e))?,
            );
        }
        Ok(Self {
            db,
            spaces,
            write_lock: Mutex::new(()),
        })
    }

    fn ks(&self, p: KvPartition) -> &Keyspace {
        &self.spaces[p as usize]
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write_lock.lock().expect("fjall write lock poisoned")
    }

    pub fn get(&self, p: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .ks(p)
            .get(key)
            .map_err(|e| kv_err(&e))?
            .map(|v| v.to_vec()))
    }

    pub fn put(&self, p: KvPartition, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        let _g = self.lock();
        self.ks(p)
            .insert(key.to_vec(), value.to_vec())
            .map_err(|e| kv_err(&e))
    }

    pub fn delete(&self, p: KvPartition, key: &[u8]) -> Result<bool, StoreError> {
        let _g = self.lock();
        let existed = self.ks(p).get(key).map_err(|e| kv_err(&e))?.is_some();
        if existed {
            self.ks(p).remove(key.to_vec()).map_err(|e| kv_err(&e))?;
        }
        Ok(existed)
    }

    pub fn cas(
        &self,
        p: KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let _g = self.lock();
        let ks = self.ks(p);
        let current = ks.get(key).map_err(|e| kv_err(&e))?;
        let ok = match (current.as_deref(), expected) {
            (None, None) => true,
            (Some(c), Some(e)) => c == e,
            _ => false,
        };
        if !ok {
            return Err(StoreError::CasMismatch {
                partition: p,
                current: current.map(|v| v.to_vec()),
            });
        }
        match new_value {
            Some(v) => ks.insert(key.to_vec(), v.to_vec()),
            None => ks.remove(key.to_vec()),
        }
        .map_err(|e| kv_err(&e))
    }

    /// All `(key, value)` pairs under `prefix`, ascending.
    pub fn prefix_scan(&self, p: KvPartition, prefix: &[u8]) -> Result<Vec<KvEntry>, StoreError> {
        let mut out = Vec::new();
        for guard in self.ks(p).prefix(prefix) {
            let (k, v) = guard.into_inner().map_err(|e| kv_err(&e))?;
            out.push((k.to_vec(), v.to_vec()));
        }
        Ok(out)
    }

    /// Last (greatest) `(key, value)` under `prefix`, if any.
    pub fn prefix_last(
        &self,
        p: KvPartition,
        prefix: &[u8],
    ) -> Result<Option<KvEntry>, StoreError> {
        match self.ks(p).prefix(prefix).next_back() {
            Some(g) => {
                let (k, v) = g.into_inner().map_err(|e| kv_err(&e))?;
                Ok(Some((k.to_vec(), v.to_vec())))
            }
            None => Ok(None),
        }
    }

    /// Apply a [`WriteBatch`] atomically across partitions. With `Some(mode)` the journal is
    /// persisted at that level before returning.
    pub fn write_batch(
        &self,
        batch: &WriteBatch,
        durability: Option<PersistMode>,
    ) -> Result<(), StoreError> {
        let _g = self.lock();
        let mut wb: OwnedWriteBatch = self.db.batch().durability(durability);
        for op in &batch.ops {
            match op {
                BatchOp::Put {
                    partition,
                    key,
                    value,
                } => wb.insert(self.ks(*partition), key.clone(), value.clone()),
                BatchOp::Delete { partition, key } => wb.remove(self.ks(*partition), key.clone()),
            }
        }
        wb.commit().map_err(|e| kv_err(&e))
    }

    /// Flush the journal to the given durability level (`SyncAll` = `fsync`).
    pub fn persist(&self, mode: PersistMode) -> Result<(), StoreError> {
        self.db.persist(mode).map_err(|e| kv_err(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_widths_are_exact() {
        let id = ObjectId([7; 32]);
        let o = ObjIdxEntry {
            shard: 5,
            seg_id: 9,
            record_offset: 32,
            raw_len: 100,
            stored_len: 60,
            codec: 1,
            created_ns: 123,
        };
        assert_eq!(o.encode().len(), 34);
        assert_eq!(ObjIdxEntry::decode(&o.encode()).unwrap(), o);
        let b = BaoIdxEntry {
            seg_id: 1,
            bao_offset: 2,
            bao_len: 3,
        };
        assert_eq!(b.encode().len(), 20);
        assert_eq!(BaoIdxEntry::decode(&b.encode()).unwrap(), b);
        let m = MainSeqEntry {
            revision: id,
            tree: id,
            landed_ns: -5,
        };
        assert_eq!(m.encode().len(), 72);
        assert_eq!(MainSeqEntry::decode(&m.encode()).unwrap(), m);
        let l = LeaseEntry {
            expires_ns: 1,
            shard: 2,
            payload_hash: [3; 32],
        };
        assert_eq!(l.encode().len(), 41);
        assert_eq!(LeaseEntry::decode(&l.encode()).unwrap(), l);
        let c = CacheEntry {
            id,
            last_used_ns: 4,
            bytes: 5,
        };
        assert_eq!(c.encode().len(), 48);
        assert_eq!(CacheEntry::decode(&c.encode()).unwrap(), c);
        assert!(ObjIdxEntry::decode(&[0; 33]).is_err());
    }

    #[test]
    fn main_seq_helpers_round_trip_and_scan_in_order() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = crate::loose::LooseStore::open(tmp.path()).expect("open loose");
        let e1 = MainSeqEntry {
            revision: ObjectId([1; 32]),
            tree: ObjectId([11; 32]),
            landed_ns: 100,
        };
        let e2 = MainSeqEntry {
            revision: ObjectId([2; 32]),
            tree: ObjectId([22; 32]),
            landed_ns: 200,
        };
        put_main_seq(&store, "acme/core", 1, &e1).expect("put 1");
        put_main_seq(&store, "acme/core", 2, &e2).expect("put 2");
        put_main_seq(&store, "other/repo", 1, &e2).expect("put other");

        assert_eq!(
            lookup_main_seq_entry(&store, "acme/core", 1).expect("lookup 1"),
            Some(e1)
        );
        assert_eq!(
            lookup_main_seq_entry(&store, "acme/core", 3).expect("lookup 3"),
            None
        );
        let scanned = scan_repo_main_seq_entries(&store, "acme/core").expect("scan");
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned.get(&1), Some(&e1));
        assert_eq!(scanned.get(&2), Some(&e2));
        assert_eq!(
            latest_main_seq_entry(&store, "acme/core").expect("latest"),
            Some((2, e2))
        );
    }
}
