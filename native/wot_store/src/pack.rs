//! `FjallPackStore`: sharded pack segments + `fjall` indexes implementing [`StoreBackend`] (§5.2, §20.2).
//!
//! Layout under `root`:
//! - `fjall/` – the [`FjallKvStore`] (`obj_idx`, `bao_idx`, refs, leases, …; **never** object bytes)
//! - `packs/shard_<00..63>/seg_<id_16hex>.pack` – `GRVPACK1` header, `GREC` records, and once
//!   sealed a sorted index + 48 B footer
//! - `packs/shard_<00..63>/seg_<id_16hex>.bao` – `GBAO` records for objects with `raw_len >= 64 KiB`
//!
//! All integers are big-endian. `shard = blake3_raw[0] mod 64`.
//!
//! Write path (`put_obj`): append `GREC` (and `GBAO`) → write `obj_idx` / `bao_idx`. Nothing is
//! `fsync`ed until [`FjallPackStore::sync_shard_packs`] / [`FjallPackStore::commit_durable`],
//! which implement the §5.2 "objects before refs" ordering (packs → `obj_idx` → refs).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bao_tree::io::outboard::PostOrderMemOutboard;
use wot_proto::ObjectId;
use wot_proto::bao::{BaoChunkPacket, BaoError, bao_tree, create_post_order_outboard};

use crate::backend::{KvEntry, KvPartition, StoreBackend, StoreError, WriteBatch};
use crate::fjall_kv::{
    BaoIdxEntry, FjallKvStore, ObjIdxEntry, PersistMode, SHARD_COUNT, bao_idx_key,
    id_from_idx_key, obj_idx_key, shard_of,
};

// ───────────────────────────── format constants ─────────────────────────────

pub const PACK_MAGIC: &[u8; 8] = b"GRVPACK1";
pub const PACK_VERSION: u32 = 1;
pub const PACK_HEADER_LEN: u64 = 32;
pub const GREC_MAGIC: &[u8; 4] = b"GREC";
pub const GBAO_MAGIC: &[u8; 4] = b"GBAO";
/// `GREC` + id(32) + raw_len(4) + stored_len(4) + codec(1).
pub const GREC_FIXED_LEN: u64 = 45;
pub const CRC_LEN: u64 = 4;
/// Sealed-index entry: `blake3_raw(32) | record_offset(u64) | raw_len(u32) | stored_len(u32)`.
pub const INDEX_ENTRY_LEN: u64 = 48;
/// Footer: `index_offset(u64) | entry_count(u64) | footer_blake3(32)`.
pub const FOOTER_LEN: u64 = 48;
/// `GBAO` + id(32) + outboard_len(4).
pub(crate) const GBAO_FIXED_LEN: u64 = 40;

pub const CODEC_RAW: u8 = 0;
pub const CODEC_ZSTD: u8 = 1;
const CODEC_UNKNOWN: u8 = 0xff;

/// Header `flags` bit 0: segment is the (unsealed) output of a compaction; a crash before it is
/// sealed means it is an orphan and is deleted on open.
pub const FLAG_COMPACTION_OUTPUT: u8 = 0x01;

/// Tunables for [`FjallPackStore`].
#[derive(Debug, Clone)]
pub struct PackConfig {
    /// Roll to a new segment when the active one would exceed this many bytes (`64 MiB`, Q4 freeze).
    pub segment_max_bytes: u64,
    pub zstd_level: i32,
    /// Objects shorter than this are stored raw.
    pub zstd_min_len: usize,
    /// Header `tier` byte (`0` = hot).
    pub tier: u8,
}

impl Default for PackConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: 64 * 1024 * 1024,
            zstd_level: 3,
            zstd_min_len: 128,
            tier: 0,
        }
    }
}

// ───────────────────────────── paths / io helpers ─────────────────────────────

#[must_use]
pub fn shard_dir_name(shard: u8) -> String {
    format!("shard_{shard:02}")
}

#[must_use]
pub fn seg_stem(seg_id: u64) -> String {
    format!("seg_{seg_id:016x}")
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(unix)]
pub(crate) fn read_exact_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, off)
}

#[cfg(windows)]
pub(crate) fn read_exact_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = std::os::windows::fs::FileExt::seek_read(f, &mut buf[done..], off + done as u64)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        done += n;
    }
    Ok(())
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn truncate_file(path: &Path, len: u64) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.set_len(len)
}

#[must_use]
pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

pub(crate) fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().expect("4 bytes"))
}
pub(crate) fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().expect("8 bytes"))
}

// ───────────────────────────── record encoding ─────────────────────────────

/// A fully encoded `GREC` (+ optional `GBAO`) record ready to append.
pub(crate) struct PreparedRecord {
    pub id: ObjectId,
    pub raw_len: u32,
    pub stored_len: u32,
    pub codec: u8,
    pub grec: Vec<u8>,
    pub gbao: Option<Vec<u8>>,
}

#[must_use]
pub fn encode_gbao(id: &ObjectId, outboard: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(GBAO_FIXED_LEN as usize + outboard.len() + 4);
    v.extend_from_slice(GBAO_MAGIC);
    v.extend_from_slice(id.as_bytes());
    v.extend_from_slice(
        &u32::try_from(outboard.len())
            .expect("outboard < 4 GiB")
            .to_be_bytes(),
    );
    v.extend_from_slice(outboard);
    let crc = crc32c::crc32c(&v);
    v.extend_from_slice(&crc.to_be_bytes());
    v
}

pub(crate) fn prepare_record(
    cfg: &PackConfig,
    id: ObjectId,
    raw: &[u8],
) -> Result<PreparedRecord, StoreError> {
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "object larger than 4 GiB"))?;
    let (codec, payload): (u8, Cow<'_, [u8]>) = if raw.len() >= cfg.zstd_min_len {
        let c = zstd::bulk::compress(raw, cfg.zstd_level)?;
        if c.len() < raw.len() {
            (CODEC_ZSTD, Cow::Owned(c))
        } else {
            (CODEC_RAW, Cow::Borrowed(raw))
        }
    } else {
        (CODEC_RAW, Cow::Borrowed(raw))
    };
    let stored_len = u32::try_from(payload.len()).expect("payload <= raw_len");
    let mut grec = Vec::with_capacity(GREC_FIXED_LEN as usize + payload.len() + 4);
    grec.extend_from_slice(GREC_MAGIC);
    grec.extend_from_slice(id.as_bytes());
    grec.extend_from_slice(&raw_len.to_be_bytes());
    grec.extend_from_slice(&stored_len.to_be_bytes());
    grec.push(codec);
    grec.extend_from_slice(&payload);
    let crc = crc32c::crc32c(&grec);
    grec.extend_from_slice(&crc.to_be_bytes());

    let gbao = if wot_proto::needs_bao_outboard(u64::from(raw_len)) {
        let (root, ob) = create_post_order_outboard(raw);
        debug_assert_eq!(root, id);
        Some(encode_gbao(&id, &ob.data))
    } else {
        None
    };
    Ok(PreparedRecord {
        id,
        raw_len,
        stored_len,
        codec,
        grec,
        gbao,
    })
}

pub(crate) fn inflate(codec: u8, payload: &[u8], raw_len: u32) -> io::Result<Vec<u8>> {
    match codec {
        CODEC_RAW => {
            if payload.len() != raw_len as usize {
                return Err(invalid("raw record length mismatch"));
            }
            Ok(payload.to_vec())
        }
        CODEC_ZSTD => {
            let out = zstd::bulk::decompress(payload, raw_len as usize)?;
            if out.len() != raw_len as usize {
                return Err(invalid("zstd length mismatch"));
            }
            Ok(out)
        }
        other => Err(invalid(format!("unknown codec {other}"))),
    }
}

/// Read and CRC-verify the whole `GREC` record at `offset`; returns `(raw_len, stored_len, codec,
/// full_record_bytes)`.
pub(crate) fn read_grec(
    f: &File,
    file_len: u64,
    offset: u64,
    expect_id: &ObjectId,
) -> io::Result<(u32, u32, u8, Vec<u8>)> {
    let mut hdr = [0u8; GREC_FIXED_LEN as usize];
    if offset + GREC_FIXED_LEN + CRC_LEN > file_len {
        return Err(invalid("record offset beyond end of segment"));
    }
    read_exact_at(f, &mut hdr, offset)?;
    if &hdr[0..4] != GREC_MAGIC {
        return Err(invalid("bad GREC magic"));
    }
    if &hdr[4..36] != expect_id.as_bytes() {
        return Err(invalid("GREC id mismatch"));
    }
    let raw_len = be32(&hdr[36..40]);
    let stored_len = be32(&hdr[40..44]);
    let codec = hdr[44];
    let total = GREC_FIXED_LEN + u64::from(stored_len) + CRC_LEN;
    if offset + total > file_len {
        return Err(invalid("truncated GREC record"));
    }
    let mut buf = vec![0u8; usize::try_from(total).map_err(|_| invalid("record too large"))?];
    read_exact_at(f, &mut buf, offset)?;
    let body = buf.len() - 4;
    if crc32c::crc32c(&buf[..body]) != be32(&buf[body..]) {
        return Err(invalid("GREC crc32c mismatch"));
    }
    Ok((raw_len, stored_len, codec, buf))
}

// ───────────────────────────── scanning ─────────────────────────────

#[derive(Clone, Debug)]
pub(crate) struct ScanRec {
    pub id: ObjectId,
    pub offset: u64,
    pub raw_len: u32,
    pub stored_len: u32,
    pub codec: u8,
}

pub(crate) struct PackScan {
    pub header_ok: bool,
    pub tier: u8,
    pub flags: u8,
    pub recs: Vec<ScanRec>,
    pub valid_end: u64,
    pub hasher: blake3::Hasher,
}

/// Sequentially scan `GREC` records, stopping at the first invalid / partial one or at `limit`.
pub(crate) fn scan_pack(path: &Path, limit: Option<u64>) -> io::Result<PackScan> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    let limit = limit.map_or(len, |l| l.min(len));
    let mut scan = PackScan {
        header_ok: false,
        tier: 0,
        flags: 0,
        recs: Vec::new(),
        valid_end: 0,
        hasher: blake3::Hasher::new(),
    };
    if limit < PACK_HEADER_LEN {
        return Ok(scan);
    }
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut header = [0u8; PACK_HEADER_LEN as usize];
    r.read_exact(&mut header)?;
    if &header[0..8] != PACK_MAGIC || be32(&header[8..12]) != PACK_VERSION {
        return Ok(scan);
    }
    scan.header_ok = true;
    scan.tier = header[12];
    scan.flags = header[13];
    scan.hasher.update(&header);
    let mut pos = PACK_HEADER_LEN;
    loop {
        if pos + GREC_FIXED_LEN + CRC_LEN > limit {
            break;
        }
        let mut hdr = [0u8; GREC_FIXED_LEN as usize];
        if r.read_exact(&mut hdr).is_err() || &hdr[0..4] != GREC_MAGIC {
            break;
        }
        let raw_len = be32(&hdr[36..40]);
        let stored_len = be32(&hdr[40..44]);
        let total = GREC_FIXED_LEN + u64::from(stored_len) + CRC_LEN;
        if pos + total > limit {
            break;
        }
        let mut buf = Vec::with_capacity(total as usize);
        buf.extend_from_slice(&hdr);
        buf.resize(total as usize, 0);
        if r.read_exact(&mut buf[GREC_FIXED_LEN as usize..]).is_err() {
            break;
        }
        let body = buf.len() - 4;
        if crc32c::crc32c(&buf[..body]) != be32(&buf[body..]) {
            break;
        }
        scan.hasher.update(&buf);
        scan.recs.push(ScanRec {
            id: ObjectId(hdr[4..36].try_into().expect("32")),
            offset: pos,
            raw_len,
            stored_len,
            codec: hdr[44],
        });
        pos += total;
    }
    scan.valid_end = pos;
    Ok(scan)
}

#[derive(Clone, Debug)]
pub(crate) struct BaoRec {
    pub id: ObjectId,
    pub offset: u64,
    pub record_len: u32,
}

pub(crate) struct BaoScan {
    pub recs: Vec<BaoRec>,
    pub valid_end: u64,
}

pub(crate) fn scan_bao(path: &Path) -> io::Result<BaoScan> {
    let mut scan = BaoScan {
        recs: Vec::new(),
        valid_end: 0,
    };
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(scan),
        Err(e) => return Err(e),
    };
    let len = f.metadata()?.len();
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut pos = 0u64;
    loop {
        if pos + GBAO_FIXED_LEN + CRC_LEN > len {
            break;
        }
        let mut hdr = [0u8; GBAO_FIXED_LEN as usize];
        if r.read_exact(&mut hdr).is_err() || &hdr[0..4] != GBAO_MAGIC {
            break;
        }
        let ob_len = u64::from(be32(&hdr[36..40]));
        let total = GBAO_FIXED_LEN + ob_len + CRC_LEN;
        if pos + total > len {
            break;
        }
        let mut buf = Vec::with_capacity(total as usize);
        buf.extend_from_slice(&hdr);
        buf.resize(total as usize, 0);
        if r.read_exact(&mut buf[GBAO_FIXED_LEN as usize..]).is_err() {
            break;
        }
        let body = buf.len() - 4;
        if crc32c::crc32c(&buf[..body]) != be32(&buf[body..]) {
            break;
        }
        scan.recs.push(BaoRec {
            id: ObjectId(hdr[4..36].try_into().expect("32")),
            offset: pos,
            record_len: u32::try_from(total).map_err(|_| invalid("bao record too large"))?,
        });
        pos += total;
    }
    scan.valid_end = pos;
    Ok(scan)
}

// ───────────────────────────── footer / sealed index ─────────────────────────────

#[derive(Debug, Clone, Copy)]
pub(crate) struct Footer {
    pub index_offset: u64,
    pub entry_count: u64,
    pub hash: [u8; 32],
}

/// Structurally validate and parse the footer (does **not** hash the file).
pub(crate) fn read_footer(path: &Path) -> io::Result<Option<Footer>> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    if len < PACK_HEADER_LEN + FOOTER_LEN {
        return Ok(None);
    }
    let mut b = [0u8; FOOTER_LEN as usize];
    read_exact_at(&f, &mut b, len - FOOTER_LEN)?;
    let index_offset = be64(&b[0..8]);
    let entry_count = be64(&b[8..16]);
    let ok = index_offset >= PACK_HEADER_LEN
        && entry_count
            .checked_mul(INDEX_ENTRY_LEN)
            .and_then(|x| x.checked_add(index_offset))
            .and_then(|x| x.checked_add(FOOTER_LEN))
            == Some(len);
    if !ok {
        return Ok(None);
    }
    Ok(Some(Footer {
        index_offset,
        entry_count,
        hash: b[16..48].try_into().expect("32"),
    }))
}

/// Read a sealed segment's sorted index section.
pub(crate) fn read_sealed_index(path: &Path, footer: &Footer) -> io::Result<Vec<ScanRec>> {
    let f = File::open(path)?;
    let mut buf = vec![0u8; (footer.entry_count * INDEX_ENTRY_LEN) as usize];
    read_exact_at(&f, &mut buf, footer.index_offset)?;
    Ok(buf
        .as_chunks::<{ INDEX_ENTRY_LEN as usize }>()
        .0
        .iter()
        .map(|e| ScanRec {
            id: ObjectId(e[0..32].try_into().expect("32")),
            offset: be64(&e[32..40]),
            raw_len: be32(&e[40..44]),
            stored_len: be32(&e[44..48]),
            codec: CODEC_UNKNOWN,
        })
        .collect())
}

/// Full-hash verification of a sealed segment's footer (`blake3[0 .. index_end]`).
pub fn verify_sealed_file(path: &Path) -> Result<bool, StoreError> {
    let Some(footer) = read_footer(path)? else {
        return Ok(false);
    };
    let end = footer.index_offset + footer.entry_count * INDEX_ENTRY_LEN;
    let mut r = BufReader::with_capacity(1 << 20, File::open(path)?).take(end);
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().as_bytes() == &footer.hash)
}

// ───────────────────────────── active segment ─────────────────────────────

struct IndexRec {
    id: ObjectId,
    offset: u64,
    raw_len: u32,
    stored_len: u32,
}

pub(crate) struct ActiveSegment {
    pub seg_id: u64,
    pack_path: PathBuf,
    bao_path: PathBuf,
    pack: File,
    bao: Option<File>,
    pub pack_len: u64,
    pub bao_len: u64,
    entries: Vec<IndexRec>,
    hasher: blake3::Hasher,
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl ActiveSegment {
    pub(crate) fn create(dir: &Path, seg_id: u64, tier: u8, flags: u8) -> io::Result<Self> {
        let stem = seg_stem(seg_id);
        let pack_path = dir.join(format!("{stem}.pack"));
        let bao_path = dir.join(format!("{stem}.bao"));
        let mut pack = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&pack_path)?;
        let mut header = [0u8; PACK_HEADER_LEN as usize];
        header[0..8].copy_from_slice(PACK_MAGIC);
        header[8..12].copy_from_slice(&PACK_VERSION.to_be_bytes());
        header[12] = tier;
        header[13] = flags;
        pack.write_all(&header)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&header);
        Ok(Self {
            seg_id,
            pack_path,
            bao_path,
            pack,
            bao: None,
            pack_len: PACK_HEADER_LEN,
            bao_len: 0,
            entries: Vec::new(),
            hasher,
        })
    }

    /// Resume appending to a recovered (already truncated) unsealed segment.
    fn resume(dir: &Path, seg_id: u64, scan: PackScan, bao_len: u64) -> io::Result<Self> {
        let stem = seg_stem(seg_id);
        let pack_path = dir.join(format!("{stem}.pack"));
        let bao_path = dir.join(format!("{stem}.bao"));
        let pack = open_append(&pack_path)?;
        let bao = if bao_path.exists() {
            Some(open_append(&bao_path)?)
        } else {
            None
        };
        Ok(Self {
            seg_id,
            pack_path,
            bao_path,
            pack,
            bao,
            pack_len: scan.valid_end,
            bao_len,
            entries: scan
                .recs
                .iter()
                .map(|r| IndexRec {
                    id: r.id,
                    offset: r.offset,
                    raw_len: r.raw_len,
                    stored_len: r.stored_len,
                })
                .collect(),
            hasher: scan.hasher,
        })
    }

    /// Append a prepared record; returns `(record_offset, Option<(bao_offset, bao_len)>)`.
    pub fn append(&mut self, rec: &PreparedRecord) -> io::Result<(u64, Option<(u64, u32)>)> {
        let offset = self.pack_len;
        if let Err(e) = self.pack.write_all(&rec.grec) {
            let _ = truncate_file(&self.pack_path, self.pack_len);
            let _ = self.pack.seek(SeekFrom::Start(self.pack_len));
            return Err(e);
        }
        let bao_loc = match &rec.gbao {
            Some(gbao) => {
                if self.bao.is_none() {
                    match open_append(&self.bao_path) {
                        Ok(f) => self.bao = Some(f),
                        Err(e) => {
                            let _ = truncate_file(&self.pack_path, self.pack_len);
                            let _ = self.pack.seek(SeekFrom::Start(self.pack_len));
                            return Err(e);
                        }
                    }
                }
                let bao_off = self.bao_len;
                let f = self.bao.as_mut().expect("bao file");
                if let Err(e) = f.write_all(gbao) {
                    let _ = truncate_file(&self.bao_path, self.bao_len);
                    let _ = f.seek(SeekFrom::Start(self.bao_len));
                    let _ = truncate_file(&self.pack_path, self.pack_len);
                    let _ = self.pack.seek(SeekFrom::Start(self.pack_len));
                    return Err(e);
                }
                let bao_len = u32::try_from(gbao.len()).expect("bao record < 4 GiB");
                self.bao_len += gbao.len() as u64;
                Some((bao_off, bao_len))
            }
            None => None,
        };
        self.hasher.update(&rec.grec);
        self.pack_len += rec.grec.len() as u64;
        self.entries.push(IndexRec {
            id: rec.id,
            offset,
            raw_len: rec.raw_len,
            stored_len: rec.stored_len,
        });
        Ok((offset, bao_loc))
    }

    pub fn fsync(&mut self) -> io::Result<()> {
        self.pack.sync_all()?;
        if let Some(b) = &self.bao {
            b.sync_all()?;
        }
        Ok(())
    }

    /// Write the sorted index and footer, then `fsync`.
    pub(crate) fn seal(mut self) -> io::Result<()> {
        let mut entries = std::mem::take(&mut self.entries);
        entries.sort_by(|a, b| a.id.cmp(&b.id).then(a.offset.cmp(&b.offset)));
        let index_offset = self.pack_len;
        let mut buf =
            Vec::with_capacity(entries.len() * INDEX_ENTRY_LEN as usize + FOOTER_LEN as usize);
        for e in &entries {
            buf.extend_from_slice(e.id.as_bytes());
            buf.extend_from_slice(&e.offset.to_be_bytes());
            buf.extend_from_slice(&e.raw_len.to_be_bytes());
            buf.extend_from_slice(&e.stored_len.to_be_bytes());
        }
        self.hasher.update(&buf);
        let hash = self.hasher.finalize();
        buf.extend_from_slice(&index_offset.to_be_bytes());
        buf.extend_from_slice(&(entries.len() as u64).to_be_bytes());
        buf.extend_from_slice(hash.as_bytes());
        self.pack.write_all(&buf)?;
        self.fsync()
    }
}

// ───────────────────────────── store ─────────────────────────────

#[derive(Default)]
pub(crate) struct ShardState {
    pub active: Option<ActiveSegment>,
    pub next_seg_id: u64,
    /// Unsynced writes in the active segment.
    pub dirty: bool,
    /// New files created since the last directory `fsync`.
    pub dir_dirty: bool,
}

/// Observable steps of the objects-before-refs commit (for tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurabilityEvent {
    PackFsync { shard: u8 },
    ObjIdxPersist,
    RefsCommit,
}

/// Sharded pack store with `fjall` indexes.
pub struct FjallPackStore {
    pub(crate) root: PathBuf,
    pub(crate) kv: FjallKvStore,
    pub(crate) cfg: PackConfig,
    pub(crate) shards: Vec<Mutex<ShardState>>,
    pub(crate) purge_lock: RwLock<()>,
    abandoned: AtomicBool,
    trace: Mutex<Option<Vec<DurabilityEvent>>>,
}

impl FjallPackStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with(root, PackConfig::default())
    }

    pub fn open_with(root: impl AsRef<Path>, cfg: PackConfig) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        if matches!(
            crate::backend::detect_store_backend(&root)?,
            Some(crate::backend::StoreBackendKind::Loose)
        ) {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cannot open FjallPackStore at {}: directory contains a legacy LooseStore (objects/kv); refusing to create a split-brain store",
                    root.display()
                ),
            )));
        }
        let fjall_dir = root.join("fjall");
        let fresh_kv = !fjall_dir.exists();
        fs::create_dir_all(root.join("packs"))?;
        for s in 0..SHARD_COUNT {
            fs::create_dir_all(root.join("packs").join(shard_dir_name(s as u8)))?;
        }
        let kv = FjallKvStore::open(&fjall_dir)?;
        let store = Self {
            root,
            kv,
            cfg,
            shards: (0..SHARD_COUNT)
                .map(|_| Mutex::new(ShardState::default()))
                .collect(),
            purge_lock: RwLock::new(()),
            abandoned: AtomicBool::new(false),
            trace: Mutex::new(None),
        };
        for s in 0..SHARD_COUNT {
            store.recover_shard(s as u8, fresh_kv)?;
        }
        store.kv.persist(PersistMode::SyncAll)?;
        store.finish_pending_purge()?;
        Ok(store)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn kv(&self) -> &FjallKvStore {
        &self.kv
    }

    #[must_use]
    pub fn config(&self) -> &PackConfig {
        &self.cfg
    }

    #[must_use]
    pub fn shard_dir(&self, shard: u8) -> PathBuf {
        self.root.join("packs").join(shard_dir_name(shard))
    }

    #[must_use]
    pub fn pack_path(&self, shard: u8, seg_id: u64) -> PathBuf {
        self.shard_dir(shard)
            .join(format!("{}.pack", seg_stem(seg_id)))
    }

    #[must_use]
    pub fn bao_path(&self, shard: u8, seg_id: u64) -> PathBuf {
        self.shard_dir(shard)
            .join(format!("{}.bao", seg_stem(seg_id)))
    }

    /// Segment ids present in `shard` (ascending).
    pub fn segment_ids(&self, shard: u8) -> Result<Vec<u64>, StoreError> {
        let mut ids = Vec::new();
        for e in fs::read_dir(self.shard_dir(shard))? {
            let name = e?.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(hex) = name
                .strip_prefix("seg_")
                .and_then(|n| n.strip_suffix(".pack"))
                && hex.len() == 16
                && let Ok(id) = u64::from_str_radix(hex, 16)
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub(crate) fn lock_shard(&self, shard: u8) -> std::sync::MutexGuard<'_, ShardState> {
        self.shards[shard as usize]
            .lock()
            .expect("shard mutex poisoned")
    }

    fn trace_event(&self, ev: DurabilityEvent) {
        if let Some(t) = self.trace.lock().expect("trace mutex").as_mut() {
            t.push(ev);
        }
    }

    /// Start recording [`DurabilityEvent`]s (test hook).
    pub fn enable_durability_trace(&self) {
        *self.trace.lock().expect("trace mutex") = Some(Vec::new());
    }

    /// Take the recorded events (test hook).
    pub fn take_durability_trace(&self) -> Vec<DurabilityEvent> {
        self.trace
            .lock()
            .expect("trace mutex")
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    // ───────────── recovery ─────────────

    fn recover_shard(&self, shard: u8, rebuild_sealed: bool) -> Result<(), StoreError> {
        let dir = self.shard_dir(shard);
        // Orphan `.bao` files without a `.pack` are garbage.
        let segs = self.segment_ids(shard)?;
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(hex) = name
                .strip_prefix("seg_")
                .and_then(|n| n.strip_suffix(".bao"))
                && let Ok(id) = u64::from_str_radix(hex, 16)
                && !segs.contains(&id)
            {
                let _ = fs::remove_file(e.path());
            }
        }
        let mut state = self.lock_shard(shard);
        state.next_seg_id = segs.last().map_or(1, |l| l + 1);

        let mut unsealed: Vec<(u64, PackScan)> = Vec::new();
        for &seg in &segs {
            let path = self.pack_path(shard, seg);
            if let Some(footer) = read_footer(&path)? {
                if rebuild_sealed {
                    let scan = scan_pack(&path, Some(footer.index_offset))?;
                    let mut bscan = scan_bao(&self.bao_path(shard, seg))?;
                    self.regen_missing_bao(shard, seg, &scan, &mut bscan)?;
                    self.reconcile_segment(shard, seg, &scan, &bscan, false)?;
                }
                continue;
            }
            let scan = scan_pack(&path, None)?;
            if !scan.header_ok || scan.flags & FLAG_COMPACTION_OUTPUT != 0 {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(self.bao_path(shard, seg));
                continue;
            }
            unsealed.push((seg, scan));
        }

        let last = unsealed.last().map(|(s, _)| *s);
        for (seg, scan) in unsealed {
            let path = self.pack_path(shard, seg);
            truncate_file(&path, scan.valid_end)?;
            let bao_path = self.bao_path(shard, seg);
            let mut bscan = scan_bao(&bao_path)?;
            if bao_path.exists() {
                truncate_file(&bao_path, bscan.valid_end)?;
            }
            self.regen_missing_bao(shard, seg, &scan, &mut bscan)?;
            self.reconcile_segment(shard, seg, &scan, &bscan, true)?;
            let active = ActiveSegment::resume(&dir, seg, scan, bscan.valid_end)?;
            if Some(seg) == last {
                state.active = Some(active);
            } else {
                active.seal()?;
            }
        }
        if !segs.is_empty() || state.active.is_some() {
            state.dir_dirty = true;
        }
        Ok(())
    }

    /// Re-create `GBAO` records for big objects whose companion record was lost.
    fn regen_missing_bao(
        &self,
        shard: u8,
        seg: u64,
        scan: &PackScan,
        bscan: &mut BaoScan,
    ) -> Result<(), StoreError> {
        let have: HashSet<ObjectId> = bscan.recs.iter().map(|r| r.id).collect();
        let mut missing: Vec<&ScanRec> = scan
            .recs
            .iter()
            .filter(|r| wot_proto::needs_bao_outboard(u64::from(r.raw_len)) && !have.contains(&r.id))
            .collect();
        missing.sort_by_key(|r| r.offset);
        if missing.is_empty() {
            return Ok(());
        }
        let pack = File::open(self.pack_path(shard, seg))?;
        let plen = pack.metadata()?.len();
        let mut bao = open_append(&self.bao_path(shard, seg))?;
        let mut seen = HashSet::new();
        for r in missing {
            if !seen.insert(r.id) {
                continue;
            }
            let (raw_len, _, codec, buf) = read_grec(&pack, plen, r.offset, &r.id)?;
            let payload = &buf[GREC_FIXED_LEN as usize..buf.len() - 4];
            let raw = inflate(codec, payload, raw_len)?;
            let (_, ob) = create_post_order_outboard(&raw);
            let g = encode_gbao(&r.id, &ob.data);
            bao.write_all(&g)?;
            bscan.recs.push(BaoRec {
                id: r.id,
                offset: bscan.valid_end,
                record_len: u32::try_from(g.len()).expect("bao rec"),
            });
            bscan.valid_end += g.len() as u64;
        }
        bao.sync_all()?;
        Ok(())
    }

    /// Make `obj_idx` / `bao_idx` agree with what is physically in segment `seg`.
    fn reconcile_segment(
        &self,
        shard: u8,
        seg: u64,
        scan: &PackScan,
        bscan: &BaoScan,
        remove_stale: bool,
    ) -> Result<(), StoreError> {
        let mut batch = WriteBatch::new();
        let mut by_id: HashMap<ObjectId, &ScanRec> = HashMap::new();
        let mut offsets: HashMap<ObjectId, Vec<u64>> = HashMap::new();
        for r in &scan.recs {
            by_id.insert(r.id, r);
            offsets.entry(r.id).or_default().push(r.offset);
        }
        let bao_by_id: HashMap<ObjectId, &BaoRec> = bscan.recs.iter().map(|r| (r.id, r)).collect();

        if remove_stale {
            for (k, v) in self.kv.prefix_scan(KvPartition::ObjIdx, &[shard])? {
                let e = ObjIdxEntry::decode(&v)?;
                if e.seg_id != seg {
                    continue;
                }
                let id = id_from_idx_key(&k)?;
                if !offsets
                    .get(&id)
                    .is_some_and(|o| o.contains(&e.record_offset))
                {
                    if by_id.contains_key(&id) {
                        continue; // re-pointed below
                    }
                    batch.delete(KvPartition::ObjIdx, k.clone());
                    batch.delete(KvPartition::BaoIdx, k);
                }
            }
            for (k, v) in self.kv.prefix_scan(KvPartition::BaoIdx, &[shard])? {
                let e = BaoIdxEntry::decode(&v)?;
                if e.seg_id == seg && !bao_by_id.contains_key(&id_from_idx_key(&k)?) {
                    batch.delete(KvPartition::BaoIdx, k);
                }
            }
        }

        let now = now_ns();
        for (id, rec) in &by_id {
            if self.is_purged(id)? {
                continue;
            }
            let key = obj_idx_key(id);
            let existing = self
                .kv
                .get(KvPartition::ObjIdx, &key)?
                .map(|v| ObjIdxEntry::decode(&v))
                .transpose()?;
            let desired = |created_ns: u64| ObjIdxEntry {
                shard,
                seg_id: seg,
                record_offset: rec.offset,
                raw_len: rec.raw_len,
                stored_len: rec.stored_len,
                codec: rec.codec,
                created_ns,
            };
            match existing {
                None => batch.put(
                    KvPartition::ObjIdx,
                    key.to_vec(),
                    desired(now).encode().to_vec(),
                ),
                Some(e) if e.seg_id == seg && !offsets[id].contains(&e.record_offset) => batch.put(
                    KvPartition::ObjIdx,
                    key.to_vec(),
                    desired(e.created_ns).encode().to_vec(),
                ),
                Some(e) if e.seg_id != seg => continue,
                Some(_) => {}
            }
            if let Some(b) = bao_by_id.get(id) {
                let want = BaoIdxEntry {
                    seg_id: seg,
                    bao_offset: b.offset,
                    bao_len: b.record_len,
                };
                let cur = self.kv.get(KvPartition::BaoIdx, &key)?;
                if cur.as_deref() != Some(&want.encode()[..]) {
                    batch.put(KvPartition::BaoIdx, key.to_vec(), want.encode().to_vec());
                }
            }
        }
        if !batch.is_empty() {
            self.kv.write_batch(&batch, None)?;
        }
        Ok(())
    }

    /// Rebuild `obj_idx` / `bao_idx` from every segment in every shard (insert-if-absent).
    pub fn rebuild_indexes(&self) -> Result<(), StoreError> {
        for s in 0..SHARD_COUNT {
            let shard = s as u8;
            let _g = self.lock_shard(shard);
            for seg in self.segment_ids(shard)? {
                let path = self.pack_path(shard, seg);
                let limit = read_footer(&path)?.map(|f| f.index_offset);
                let scan = scan_pack(&path, limit)?;
                let mut bscan = scan_bao(&self.bao_path(shard, seg))?;
                self.regen_missing_bao(shard, seg, &scan, &mut bscan)?;
                self.reconcile_segment(shard, seg, &scan, &bscan, false)?;
            }
        }
        self.kv.persist(PersistMode::SyncAll)
    }

    // ───────────── write path ─────────────

    fn ensure_active<'a>(
        &self,
        shard: u8,
        state: &'a mut ShardState,
        incoming: u64,
    ) -> Result<&'a mut ActiveSegment, StoreError> {
        let roll = state.active.as_ref().is_some_and(|a| {
            a.pack_len > PACK_HEADER_LEN && a.pack_len + incoming > self.cfg.segment_max_bytes
        });
        if roll {
            self.seal_active(shard, state)?;
        }
        if state.active.is_none() {
            let id = state.next_seg_id.max(1);
            state.next_seg_id = id + 1;
            state.active = Some(ActiveSegment::create(
                &self.shard_dir(shard),
                id,
                self.cfg.tier,
                0,
            )?);
            state.dir_dirty = true;
        }
        Ok(state.active.as_mut().expect("active segment"))
    }

    pub(crate) fn seal_active(&self, shard: u8, state: &mut ShardState) -> Result<(), StoreError> {
        let _ = shard;
        if let Some(a) = state.active.take() {
            a.seal()?;
            state.dirty = false;
            state.dir_dirty = true;
        }
        Ok(())
    }

    /// Seal every shard's active segment (writes index + footer, `fsync`s).
    pub fn seal_all(&self) -> Result<(), StoreError> {
        for s in 0..SHARD_COUNT {
            let mut st = self.lock_shard(s as u8);
            self.seal_active(s as u8, &mut st)?;
            if st.dir_dirty {
                sync_dir(&self.shard_dir(s as u8))?;
                st.dir_dirty = false;
            }
        }
        Ok(())
    }

    /// Store `bytes`, recording `created_ns` in `obj_idx` (used by GC's `min_gc_age`).
    pub fn put_obj_at(&self, bytes: &[u8], created_ns: u64) -> Result<ObjectId, StoreError> {
        let id = ObjectId::hash_bytes(bytes);
        let _purge_guard = self.purge_lock.read().expect("purge rwlock poisoned");
        let shard = shard_of(&id);
        let key = obj_idx_key(&id);
        let mut state = self.lock_shard(shard);
        if self.is_purged(&id)? {
            return Err(StoreError::Purged(id));
        }
        if let Some(existing) = self.kv.get(KvPartition::ObjIdx, &key)? {
            if let Ok(mut entry) = ObjIdxEntry::decode(&existing)
                && created_ns > entry.created_ns
            {
                entry.created_ns = created_ns;
                self.kv.put(KvPartition::ObjIdx, &key, &entry.encode())?;
            }
            return Ok(id);
        }
        let rec = prepare_record(&self.cfg, id, bytes)?;
        let seg = self.ensure_active(shard, &mut state, rec.grec.len() as u64)?;
        let seg_id = seg.seg_id;
        let (offset, bao_loc) = seg.append(&rec)?;
        state.dirty = true;
        let entry = ObjIdxEntry {
            shard,
            seg_id,
            record_offset: offset,
            raw_len: rec.raw_len,
            stored_len: rec.stored_len,
            codec: rec.codec,
            created_ns,
        };
        match bao_loc {
            Some((bao_offset, bao_len)) => {
                let mut batch = WriteBatch::new();
                batch.put(KvPartition::ObjIdx, key.to_vec(), entry.encode().to_vec());
                batch.put(
                    KvPartition::BaoIdx,
                    key.to_vec(),
                    BaoIdxEntry {
                        seg_id,
                        bao_offset,
                        bao_len,
                    }
                    .encode()
                    .to_vec(),
                );
                self.kv.write_batch(&batch, None)?;
            }
            None => self.kv.put(KvPartition::ObjIdx, &key, &entry.encode())?,
        }
        Ok(id)
    }

    // ───────────── durability ─────────────

    /// `fsync` the active `.pack` / `.bao` (and new directory entries) of one shard.
    pub fn sync_shard_packs(&self, shard: u8) -> Result<(), StoreError> {
        let mut st = self.lock_shard(shard);
        if st.dirty {
            if let Some(a) = st.active.as_mut() {
                a.fsync()?;
            }
            st.dirty = false;
            self.trace_event(DurabilityEvent::PackFsync { shard });
        }
        if st.dir_dirty {
            sync_dir(&self.shard_dir(shard))?;
            st.dir_dirty = false;
        }
        Ok(())
    }

    /// `fsync` every shard with unsynced pack writes.
    pub fn sync_all_packs(&self) -> Result<(), StoreError> {
        for s in 0..SHARD_COUNT {
            self.sync_shard_packs(s as u8)?;
        }
        Ok(())
    }

    /// Make all objects written so far durable: packs/`.bao` `fsync`, then `obj_idx`/`bao_idx`
    /// journal `fsync` (`PersistMode::SyncAll`).
    pub fn flush_objects(&self) -> Result<(), StoreError> {
        self.sync_all_packs()?;
        self.kv.persist(PersistMode::SyncAll)?;
        self.trace_event(DurabilityEvent::ObjIdxPersist);
        Ok(())
    }

    /// §5.2 group commit: objects (packs → `obj_idx`) are durable **before** the ref rows in
    /// `refs_batch` are committed with `SyncAll`.
    pub fn commit_durable(&self, refs_batch: &WriteBatch) -> Result<(), StoreError> {
        self.flush_objects()?;
        self.kv
            .write_batch(refs_batch, Some(PersistMode::SyncAll))?;
        self.trace_event(DurabilityEvent::RefsCommit);
        Ok(())
    }

    /// Close without sealing active segments (simulates `kill -9` for recovery tests).
    #[doc(hidden)]
    pub fn simulate_crash(self) {
        self.abandoned.store(true, Ordering::SeqCst);
    }

    // ───────────── read path ─────────────

    fn lookup(&self, id: &ObjectId) -> Result<Option<ObjIdxEntry>, StoreError> {
        self.kv
            .get(KvPartition::ObjIdx, &obj_idx_key(id))?
            .map(|v| ObjIdxEntry::decode(&v))
            .transpose()
    }

    /// Metadata for an object (`None` when absent).
    pub fn obj_meta(&self, id: &ObjectId) -> Result<Option<ObjIdxEntry>, StoreError> {
        self.lookup(id)
    }

    fn read_raw(&self, id: &ObjectId, e: &ObjIdxEntry) -> io::Result<Vec<u8>> {
        let f = File::open(self.pack_path(e.shard, e.seg_id))?;
        let len = f.metadata()?.len();
        let (raw_len, stored_len, codec, buf) = read_grec(&f, len, e.record_offset, id)?;
        if raw_len != e.raw_len || stored_len != e.stored_len {
            return Err(invalid("GREC lengths disagree with obj_idx"));
        }
        inflate(codec, &buf[GREC_FIXED_LEN as usize..buf.len() - 4], raw_len)
    }

    fn get_checked(&self, id: &ObjectId) -> Result<(ObjIdxEntry, Vec<u8>), StoreError> {
        if self.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        let mut last_err = None;
        for _ in 0..4 {
            let Some(e) = self.lookup(id)? else {
                return Err(StoreError::NotFound(*id));
            };
            match self.read_raw(id, &e) {
                Ok(raw) => {
                    let actual = ObjectId::hash_bytes(&raw);
                    if &actual != id {
                        return Err(StoreError::CorruptObject {
                            expected: *id,
                            actual,
                        });
                    }
                    return Ok((e, raw));
                }
                // A concurrent compaction may have moved the record: re-lookup.
                Err(err) if err.kind() == io::ErrorKind::NotFound => last_err = Some(err),
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    return Err(StoreError::CorruptObject {
                        expected: *id,
                        actual: ObjectId::ZERO,
                    });
                }
                Err(err) => return Err(StoreError::Io(err)),
            }
        }
        Err(last_err.map_or(StoreError::NotFound(*id), StoreError::Io))
    }

    /// Execute `f` while holding `self.purge_lock.read()`, verifying neither `id` was purged
    /// nor `current_purge_epoch()` diverged from `expected_purge_epoch`. Releases the read lock
    /// cleanly before returning.
    pub fn read_guarded_if_not_purged<T>(
        &self,
        id: &ObjectId,
        expected_purge_epoch: Option<u64>,
        f: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<(u64, T), StoreError> {
        let _purge_guard = self.purge_lock.read().expect("purge rwlock poisoned");
        if self.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        let epoch = self.current_purge_epoch()?;
        if let Some(expected) = expected_purge_epoch
            && epoch != expected
        {
            return Err(StoreError::Purged(*id));
        }
        let out = f()?;
        Ok((epoch, out))
    }

    /// Fetch an object together with its stored `.bao` outboard (`raw_len >= 64 KiB`).
    pub fn get_obj_with_bao(&self, id: &ObjectId) -> Result<BaoObject, StoreError> {
        let mut last_err = None;
        for _ in 0..4 {
            let (entry, data) = self.get_checked(id)?;
            if !entry.has_bao() {
                return Ok(BaoObject {
                    id: *id,
                    data,
                    outboard: None,
                });
            }
            let key = bao_idx_key(id);
            let Some(bv) = self.kv.get(KvPartition::BaoIdx, &key)? else {
                last_err = Some(io::Error::new(
                    io::ErrorKind::NotFound,
                    "bao_idx entry missing during concurrent compaction",
                ));
                continue;
            };
            let be = BaoIdxEntry::decode(&bv)?;
            let f = match File::open(self.bao_path(entry.shard, be.seg_id)) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(StoreError::Io(e)),
            };
            let flen = f.metadata()?.len();
            if be.bao_offset + u64::from(be.bao_len) > flen
                || u64::from(be.bao_len) < GBAO_FIXED_LEN + CRC_LEN
            {
                return Err(StoreError::CorruptObject {
                    expected: *id,
                    actual: ObjectId::ZERO,
                });
            }
            let mut buf = vec![0u8; be.bao_len as usize];
            match read_exact_at(&f, &mut buf, be.bao_offset) {
                Ok(()) => {}
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        || e.kind() == io::ErrorKind::UnexpectedEof =>
                {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(StoreError::Io(e)),
            }
            let body = buf.len() - 4;
            let ob_len = be32(&buf[36..40]) as usize;
            let ok = &buf[0..4] == GBAO_MAGIC
                && &buf[4..36] == id.as_bytes()
                && ob_len + GBAO_FIXED_LEN as usize + 4 == buf.len()
                && crc32c::crc32c(&buf[..body]) == be32(&buf[body..])
                && ob_len as u64 == bao_tree(data.len() as u64).outboard_size();
            if !ok {
                return Err(StoreError::CorruptObject {
                    expected: *id,
                    actual: ObjectId::ZERO,
                });
            }
            return Ok(BaoObject {
                id: *id,
                data,
                outboard: Some(buf[GBAO_FIXED_LEN as usize..body].to_vec()),
            });
        }
        Err(last_err.map_or(StoreError::NotFound(*id), StoreError::Io))
    }

    pub(crate) fn kv_prefix_ids(&self) -> Result<Vec<(ObjectId, ObjIdxEntry)>, StoreError> {
        let mut out = Vec::new();
        for s in 0..SHARD_COUNT {
            for (k, v) in self.kv.prefix_scan(KvPartition::ObjIdx, &[s as u8])? {
                out.push((id_from_idx_key(&k)?, ObjIdxEntry::decode(&v)?));
            }
        }
        Ok(out)
    }

    /// Delete the index entries for `ids` in `shard` **only if** `created_ns < cutoff_ns`
    /// (re-validated under the shard lock). Returns the entries actually removed.
    pub(crate) fn sweep_shard(
        &self,
        shard: u8,
        ids: &[ObjectId],
        cutoff_ns: u64,
    ) -> Result<Vec<(ObjectId, ObjIdxEntry)>, StoreError> {
        let _g = self.lock_shard(shard);
        let mut batch = WriteBatch::new();
        let mut removed = Vec::new();
        for id in ids {
            let key = obj_idx_key(id);
            let Some(v) = self.kv.get(KvPartition::ObjIdx, &key)? else {
                continue;
            };
            let e = ObjIdxEntry::decode(&v)?;
            if e.created_ns >= cutoff_ns {
                continue;
            }
            batch.delete(KvPartition::ObjIdx, key.to_vec());
            batch.delete(KvPartition::BaoIdx, key.to_vec());
            removed.push((*id, e));
        }
        if !batch.is_empty() {
            self.kv.write_batch(&batch, None)?;
        }
        Ok(removed)
    }
}

impl Drop for FjallPackStore {
    fn drop(&mut self) {
        if self.abandoned.load(Ordering::SeqCst) {
            return;
        }
        for s in 0..SHARD_COUNT {
            if let Ok(mut st) = self.shards[s].lock()
                && let Err(e) = self.seal_active(s as u8, &mut st)
            {
                tracing::warn!("failed to seal active segment of shard {s} on close: {e}");
            }
        }
        let _ = self.kv.persist(PersistMode::SyncAll);
    }
}

/// An object plus its stored post-order outboard (`chunk_log = 6`).
#[derive(Debug, Clone)]
pub struct BaoObject {
    pub id: ObjectId,
    pub data: Vec<u8>,
    /// `Some` iff `raw_len > 64 KiB` (`wot_proto::needs_bao_outboard`).
    pub outboard: Option<Vec<u8>>,
}

impl BaoObject {
    /// Rebuild a `bao-tree` outboard usable with `wot_proto::bao` encoders.
    #[must_use]
    pub fn post_order_outboard(&self) -> Option<PostOrderMemOutboard> {
        let data = self.outboard.clone()?;
        Some(PostOrderMemOutboard {
            root: blake3::Hash::from(self.id.0),
            tree: bao_tree(self.data.len() as u64),
            data,
        })
    }

    /// Number of 64 KiB chunk groups.
    #[must_use]
    pub fn chunk_groups(&self) -> u64 {
        wot_proto::bao::total_chunk_groups(self.data.len() as u64)
    }

    /// Verified-stream packet for 64 KiB chunk group `chunk_idx`.
    pub fn chunk_packet(&self, chunk_idx: u64) -> Result<BaoChunkPacket, BaoError> {
        match self.post_order_outboard() {
            Some(ob) => wot_proto::bao::encode_chunk_packet(&self.data, &ob, chunk_idx),
            None => {
                let total_chunks = self.chunk_groups();
                if chunk_idx >= total_chunks {
                    return Err(BaoError::ChunkOutOfRange {
                        chunk_idx,
                        total_chunks,
                    });
                }
                let off = (chunk_idx as usize) * wot_proto::BAO_CHUNK_GROUP_BYTES;
                let end = (off + wot_proto::BAO_CHUNK_GROUP_BYTES).min(self.data.len());
                wot_proto::bao::encode_data_only_packet(chunk_idx, &self.data[off..end])
            }
        }
    }
}

impl StoreBackend for FjallPackStore {
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        self.put_obj_at(bytes, now_ns())
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        self.get_checked(id).map(|(_, raw)| raw)
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.is_purged(id)? {
            return Ok(false);
        }
        Ok(self.lookup(id)?.is_some())
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        let shard = shard_of(id);
        let _g = self.lock_shard(shard);
        let key = obj_idx_key(id);
        if self.kv.get(KvPartition::ObjIdx, &key)?.is_none() {
            return Ok(false);
        }
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ObjIdx, key.to_vec());
        batch.delete(KvPartition::BaoIdx, key.to_vec());
        self.kv.write_batch(&batch, None)?;
        Ok(true)
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        let mut ids: Vec<ObjectId> = self.kv_prefix_ids()?.into_iter().map(|(i, _)| i).collect();
        ids.sort();
        Ok(ids)
    }

    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.kv.get(partition, key)
    }

    fn kv_put(&self, partition: KvPartition, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        self.kv.put(partition, key, value)
    }

    fn kv_delete(&self, partition: KvPartition, key: &[u8]) -> Result<bool, StoreError> {
        self.kv.delete(partition, key)
    }

    fn kv_cas(
        &self,
        partition: KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        self.kv.cas(partition, key, expected, new_value)
    }

    fn kv_prefix_scan(
        &self,
        partition: KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<KvEntry>, StoreError> {
        self.kv.prefix_scan(partition, prefix)
    }

    fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.kv.write_batch(&batch, None)
    }

    fn purge_object(
        &self,
        id: &ObjectId,
        epoch: u64,
        scrubbed_chunks: &[ObjectId],
        purged_ns: i64,
    ) -> Result<(), StoreError> {
        let _purge_guard = self.purge_lock.write().expect("purge rwlock poisoned");
        let mut all_ids = Vec::with_capacity(1 + scrubbed_chunks.len());
        all_ids.push(*id);
        all_ids.extend_from_slice(scrubbed_chunks);
        self.write_pending(&all_ids)?;
        crate::backend::record_purge_tombstones_and_delete(
            self,
            id,
            epoch,
            scrubbed_chunks,
            purged_ns,
        )?;
        self.kv.persist(PersistMode::SyncAll)?;
        self.scrub_shards(&all_ids)?;
        let _ = fs::remove_file(self.root.join("purge.pending"));
        Ok(())
    }
}

#[allow(dead_code)]
fn assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<FjallPackStore>();
}
