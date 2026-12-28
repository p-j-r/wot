//! Repository & database integrity verification (`wot verify`, §5.2 / §5.3 / §15 / §19).
//!
//! Equivalent to `git fsck --strict --full --unreachable` for both [`FjallPackStore`] and
//! [`LooseStore`], checking:
//! - Storage framing (`GRVPACK1`, `GREC` CRC32C, zstd decompression, BLAKE3, sealed footers &
//!   indices, `GBAO` sidecars and `bao-tree` outboards, loose bucket filenames)
//! - Purge tombstones (`purge_epochs` consistency with `obj_idx` and segment/loose bytes)
//! - Object schemas (`WotObject` tags `0..=6`, strict deterministic CBOR round-trip, §4.3 paths,
//!   symlink targets, case collisions, Windows-unsafe names, timestamps, principals,
//!   `ActionResult` Ed25519 signatures)
//! - Ref-log hash chains (`wot-ref-genesis-v1` / `wot-ref-log-v1` against `ref_heads`)
//! - Graph connectivity from all live roots (`ref_heads`, `main_seq`, `change_meta`, `pins`,
//!   `ws_rec`, `ws_state`, caller `roots`) and `--unreachable` reporting.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use wot_model::{
    BlobObject, CborError, CborValue, EntryId, EntryKind, IntMapReader, ObjectError, TreeObject,
    WotObject, check_windows_unsafe, detect_case_collisions, ref_genesis_sha256,
    ref_log_entry_sha256, validate_raw_repo_path_bytes, validate_symlink_target,
};
use wot_proto::bao::create_post_order_outboard;
use wot_proto::{ObjectId, Sha256Id};

use crate::backend::{KvPartition, StoreBackend, StoreError};
use crate::fjall_kv::{BaoIdxEntry, CacheEntry, MainSeqEntry, ObjIdxEntry, SHARD_COUNT, shard_of};
use crate::gc::object_children;
use crate::loose::LooseStore;
use crate::pack::{
    CRC_LEN, FjallPackStore, FOOTER_LEN, GBAO_FIXED_LEN, GBAO_MAGIC, GREC_FIXED_LEN, GREC_MAGIC,
    PACK_HEADER_LEN, PACK_MAGIC, PACK_VERSION, be32, inflate, read_exact_at, read_footer,
    read_sealed_index, scan_bao, verify_sealed_file,
};

/// Severity applied to a [`VerifyCheckId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    Ignore,
    Warn,
    Error,
}

impl fmt::Display for CheckSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
        })
    }
}

impl FromStr for CheckSeverity {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ignore" | "off" => Ok(Self::Ignore),
            "warn" | "warning" => Ok(Self::Warn),
            "error" | "err" => Ok(Self::Error),
            other => Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown verify severity `{other}` (expected ignore, warn, or error)"),
            ))),
        }
    }
}

/// Specific integrity or format check reported by [`verify_pack_store`] / [`verify_loose_store`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyCheckId {
    // ── Fatal corruption / connectivity checks (cannot be downgraded) ──
    BadPackHeader,
    BadPackFooter,
    BadRecordCrc,
    BadCompression,
    BadBlake3,
    BadBao,
    MissingObject,
    BrokenRefLogChain,
    IndexMismatch,
    InvalidCbor,
    InvalidObjectTag,

    // ── Configurable format / policy checks ──
    NonCanonicalCbor,
    ForbiddenPath,
    EscapingSymlink,
    CaseCollision,
    WindowsUnsafe,
    BadTimestamp,
    BadPrincipal,
    BadActionSignature,
    PurgeTombstoneMismatch,
    UnreachableObject,
}

impl VerifyCheckId {
    /// Canonical snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadPackHeader => "bad_pack_header",
            Self::BadPackFooter => "bad_pack_footer",
            Self::BadRecordCrc => "bad_record_crc",
            Self::BadCompression => "bad_compression",
            Self::BadBlake3 => "bad_blake3",
            Self::BadBao => "bad_bao",
            Self::MissingObject => "missing_object",
            Self::BrokenRefLogChain => "broken_ref_log_chain",
            Self::IndexMismatch => "index_mismatch",
            Self::InvalidCbor => "invalid_cbor",
            Self::InvalidObjectTag => "invalid_object_tag",
            Self::NonCanonicalCbor => "non_canonical_cbor",
            Self::ForbiddenPath => "forbidden_path",
            Self::EscapingSymlink => "escaping_symlink",
            Self::CaseCollision => "case_collision",
            Self::WindowsUnsafe => "windows_unsafe",
            Self::BadTimestamp => "bad_timestamp",
            Self::BadPrincipal => "bad_principal",
            Self::BadActionSignature => "bad_action_signature",
            Self::PurgeTombstoneMismatch => "purge_tombstone_mismatch",
            Self::UnreachableObject => "unreachable_object",
        }
    }

    /// Fatal integrity/connectivity errors cannot be downgraded to `Ignore` or `Warn`.
    #[must_use]
    pub const fn is_fatal(self) -> bool {
        matches!(
            self,
            Self::BadPackHeader
                | Self::BadPackFooter
                | Self::BadRecordCrc
                | Self::BadCompression
                | Self::BadBlake3
                | Self::BadBao
                | Self::MissingObject
                | Self::BrokenRefLogChain
                | Self::IndexMismatch
                | Self::InvalidCbor
                | Self::InvalidObjectTag
        )
    }

    fn effective_severity(self, opts: &VerifyOptions) -> CheckSeverity {
        if self.is_fatal() {
            return CheckSeverity::Error;
        }
        if let Some(&sev) = opts.overrides.get(&self) {
            return sev;
        }
        if opts.strict {
            CheckSeverity::Error
        } else {
            CheckSeverity::Warn
        }
    }
}

impl fmt::Display for VerifyCheckId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VerifyCheckId {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "bad_pack_header" => Ok(Self::BadPackHeader),
            "bad_pack_footer" => Ok(Self::BadPackFooter),
            "bad_record_crc" => Ok(Self::BadRecordCrc),
            "bad_compression" => Ok(Self::BadCompression),
            "bad_blake3" => Ok(Self::BadBlake3),
            "bad_bao" => Ok(Self::BadBao),
            "missing_object" => Ok(Self::MissingObject),
            "broken_ref_log_chain" => Ok(Self::BrokenRefLogChain),
            "index_mismatch" => Ok(Self::IndexMismatch),
            "invalid_cbor" => Ok(Self::InvalidCbor),
            "invalid_object_tag" => Ok(Self::InvalidObjectTag),
            "non_canonical_cbor" => Ok(Self::NonCanonicalCbor),
            "forbidden_path" => Ok(Self::ForbiddenPath),
            "escaping_symlink" => Ok(Self::EscapingSymlink),
            "case_collision" => Ok(Self::CaseCollision),
            "windows_unsafe" => Ok(Self::WindowsUnsafe),
            "bad_timestamp" => Ok(Self::BadTimestamp),
            "bad_principal" => Ok(Self::BadPrincipal),
            "bad_action_signature" => Ok(Self::BadActionSignature),
            "purge_tombstone_mismatch" => Ok(Self::PurgeTombstoneMismatch),
            "unreachable_object" => Ok(Self::UnreachableObject),
            other => Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown verify check id `{other}`"),
            ))),
        }
    }
}

/// Options controlling [`verify_pack_store`], [`verify_loose_store`], and [`verify_store_path`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyOptions {
    /// Promote configurable checks to `Error` and verify full sealed footers + Bao outboards.
    #[serde(default)]
    pub strict: bool,
    /// Report live objects unreachable from any root.
    #[serde(default)]
    pub unreachable: bool,
    /// Always verify sealed pack footer hashes and full `bao-tree` outboards for `>= 64 KiB` objects.
    #[serde(default)]
    pub full: bool,
    /// Additional roots to include in reachability analysis.
    #[serde(default)]
    pub roots: Vec<ObjectId>,
    /// Per-check severity overrides.
    #[serde(default)]
    pub overrides: BTreeMap<VerifyCheckId, CheckSeverity>,
}

impl VerifyOptions {
    /// Ensure no fatal integrity check is downgraded to `Ignore` or `Warn`.
    pub fn validate_overrides(&self) -> Result<(), StoreError> {
        for (check, sev) in &self.overrides {
            if check.is_fatal() && *sev != CheckSeverity::Error {
                return Err(StoreError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "fatal integrity check `{check}` cannot be downgraded to `{sev}`"
                    ),
                )));
            }
        }
        Ok(())
    }

    /// Parse `--check <id>=<ignore|warn|error>` override strings into `overrides`.
    pub fn apply_override_str(&mut self, spec: &str) -> Result<(), StoreError> {
        let Some((id_str, sev_str)) = spec.split_once('=') else {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid --check override `{spec}` (expected <check_id>=<ignore|warn|error>)"),
            )));
        };
        let check: VerifyCheckId = id_str.parse()?;
        let sev: CheckSeverity = sev_str.parse()?;
        if check.is_fatal() && sev != CheckSeverity::Error {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("fatal integrity check `{check}` cannot be downgraded to `{sev}`"),
            )));
        }
        self.overrides.insert(check, sev);
        Ok(())
    }
}

/// A single warning or error reported by store verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyFinding {
    pub check: VerifyCheckId,
    pub severity: CheckSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<ObjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub message: String,
}

/// Complete verification summary returned by `wot verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub store_kind: String,
    pub objects_scanned: usize,
    pub segments_checked: usize,
    pub bao_checked: usize,
    pub refs_checked: usize,
    pub ref_log_entries_checked: usize,
    pub purged_tombstones: usize,
    pub reachable_objects: usize,
    pub unreachable_objects: Vec<ObjectId>,
    pub error_count: usize,
    pub warning_count: usize,
    pub findings: Vec<VerifyFinding>,
}

impl VerifyReport {
    fn new(store_kind: &str) -> Self {
        Self {
            ok: true,
            store_kind: store_kind.to_owned(),
            objects_scanned: 0,
            segments_checked: 0,
            bao_checked: 0,
            refs_checked: 0,
            ref_log_entries_checked: 0,
            purged_tombstones: 0,
            reachable_objects: 0,
            unreachable_objects: Vec::new(),
            error_count: 0,
            warning_count: 0,
            findings: Vec::new(),
        }
    }

    fn emit(
        &mut self,
        opts: &VerifyOptions,
        check: VerifyCheckId,
        object_id: Option<ObjectId>,
        location: Option<String>,
        message: impl Into<String>,
    ) {
        let severity = check.effective_severity(opts);
        if severity == CheckSeverity::Ignore {
            return;
        }
        match severity {
            CheckSeverity::Error => self.error_count += 1,
            CheckSeverity::Warn => self.warning_count += 1,
            CheckSeverity::Ignore => unreachable!(),
        }
        self.findings.push(VerifyFinding {
            check,
            severity,
            object_id,
            location,
            message: message.into(),
        });
        self.ok = self.error_count == 0;
    }
}

/// Auto-detect store kind at `path` (`LooseStore` vs [`FjallPackStore`]) and verify it.
pub fn verify_store_path(path: &Path, opts: &VerifyOptions) -> Result<VerifyReport, StoreError> {
    opts.validate_overrides()?;
    match crate::backend::detect_store_backend(path)? {
        Some(crate::backend::StoreBackendKind::Loose) => {
            let loose = LooseStore::open(path)?;
            verify_loose_store(&loose, opts)
        }
        Some(crate::backend::StoreBackendKind::FjallPack) => {
            let pack = FjallPackStore::open(path)?;
            verify_pack_store(&pack, opts)
        }
        None => Err(StoreError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no Wot object store found at {}", path.display()),
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecLocation {
    shard: u8,
    seg_id: u64,
    offset: u64,
    raw_len: u32,
    stored_len: u32,
}

/// Verify a [`FjallPackStore`] end-to-end: segment framing, CRCs, zstd, BLAKE3, sealed footers,
/// Bao outboards, `obj_idx`/`bao_idx`, purge tombstones, object schemas, ref logs, and reachability.
pub fn verify_pack_store(
    store: &FjallPackStore,
    opts: &VerifyOptions,
) -> Result<VerifyReport, StoreError> {
    opts.validate_overrides()?;
    let mut report = VerifyReport::new("fjall_pack");

    let mut objects: BTreeMap<ObjectId, Vec<u8>> = BTreeMap::new();
    let mut seen_locs: HashMap<ObjectId, Vec<RecLocation>> = HashMap::new();
    let mut purged_ids: HashSet<ObjectId> = HashSet::new();

    for (k, _) in store.kv().prefix_scan(KvPartition::PurgeEpochs, &[0x02])? {
        if k.len() == 33 {
            purged_ids.insert(ObjectId(k[1..33].try_into().expect("32")));
        }
    }

    for shard in 0..SHARD_COUNT as u8 {
        let segs = store.segment_ids(shard)?;
        for seg_id in segs {
            report.segments_checked += 1;
            let pack_path = store.pack_path(shard, seg_id);
            let loc_str = pack_path.display().to_string();

            let f = File::open(&pack_path)?;
            let file_len = f.metadata()?.len();
            if file_len < PACK_HEADER_LEN {
                report.emit(
                    opts,
                    VerifyCheckId::BadPackHeader,
                    None,
                    Some(loc_str),
                    format!("pack segment truncated ({file_len} bytes < {PACK_HEADER_LEN})"),
                );
                continue;
            }
            let mut header = [0u8; PACK_HEADER_LEN as usize];
            read_exact_at(&f, &mut header, 0)?;
            if &header[0..8] != PACK_MAGIC || be32(&header[8..12]) != PACK_VERSION {
                report.emit(
                    opts,
                    VerifyCheckId::BadPackHeader,
                    None,
                    Some(loc_str),
                    "invalid GRVPACK1 header magic or version",
                );
                continue;
            }

            let footer = read_footer(&pack_path)?;
            let record_limit = match footer {
                Some(ft) => ft.index_offset,
                None => file_len,
            };

            let mut pos = PACK_HEADER_LEN;
            let mut seg_recs: Vec<(ObjectId, u64, u32, u32)> = Vec::new();
            while pos < record_limit {
                if pos + GREC_FIXED_LEN + CRC_LEN > record_limit {
                    report.emit(
                        opts,
                        VerifyCheckId::BadRecordCrc,
                        None,
                        Some(format!("{loc_str}@{pos}")),
                        "truncated GREC header or trailing garbage before segment end",
                    );
                    break;
                }
                let mut hdr = [0u8; GREC_FIXED_LEN as usize];
                read_exact_at(&f, &mut hdr, pos)?;
                if &hdr[0..4] != GREC_MAGIC {
                    let check = if footer.is_none() && file_len > PACK_HEADER_LEN + FOOTER_LEN {
                        VerifyCheckId::BadPackFooter
                    } else {
                        VerifyCheckId::BadRecordCrc
                    };
                    report.emit(
                        opts,
                        check,
                        None,
                        Some(format!("{loc_str}@{pos}")),
                        "expected GREC record magic (corrupt record or sealed footer)",
                    );
                    break;
                }
                let id = ObjectId(hdr[4..36].try_into().expect("32"));
                let raw_len = be32(&hdr[36..40]);
                let stored_len = be32(&hdr[40..44]);
                let codec = hdr[44];
                let total = GREC_FIXED_LEN + u64::from(stored_len) + CRC_LEN;
                if pos + total > record_limit {
                    report.emit(
                        opts,
                        VerifyCheckId::BadRecordCrc,
                        Some(id),
                        Some(format!("{loc_str}@{pos}")),
                        format!("truncated GREC record (needed {total} bytes)"),
                    );
                    break;
                }
                let mut buf = vec![0u8; total as usize];
                read_exact_at(&f, &mut buf, pos)?;
                let body = buf.len() - 4;
                if crc32c::crc32c(&buf[..body]) != be32(&buf[body..]) {
                    report.emit(
                        opts,
                        VerifyCheckId::BadRecordCrc,
                        Some(id),
                        Some(format!("{loc_str}@{pos}")),
                        format!("GREC CRC32C mismatch for {id}"),
                    );
                    pos += total;
                    continue;
                }

                if shard_of(&id) != shard {
                    report.emit(
                        opts,
                        VerifyCheckId::IndexMismatch,
                        Some(id),
                        Some(format!("{loc_str}@{pos}")),
                        format!(
                            "object {id} resides in shard {shard:02}, expected shard {:02}",
                            shard_of(&id)
                        ),
                    );
                }

                if purged_ids.contains(&id) {
                    report.emit(
                        opts,
                        VerifyCheckId::PurgeTombstoneMismatch,
                        Some(id),
                        Some(format!("{loc_str}@{pos}")),
                        format!("purged object {id} still has bytes in pack segment"),
                    );
                }

                let payload = &buf[GREC_FIXED_LEN as usize..body];
                match inflate(codec, payload, raw_len) {
                    Ok(raw) => {
                        let actual = ObjectId::hash_bytes(&raw);
                        if actual != id {
                            report.emit(
                                opts,
                                VerifyCheckId::BadBlake3,
                                Some(id),
                                Some(format!("{loc_str}@{pos}")),
                                format!("BLAKE3 mismatch: expected {id}, got {actual}"),
                            );
                        } else {
                            objects.entry(id).or_insert(raw);
                        }
                    }
                    Err(e) => {
                        report.emit(
                            opts,
                            VerifyCheckId::BadCompression,
                            Some(id),
                            Some(format!("{loc_str}@{pos}")),
                            format!("decompression failed for {id}: {e}"),
                        );
                    }
                }

                seg_recs.push((id, pos, raw_len, stored_len));
                seen_locs.entry(id).or_default().push(RecLocation {
                    shard,
                    seg_id,
                    offset: pos,
                    raw_len,
                    stored_len,
                });
                pos += total;
            }

            if let Some(ft) = footer {
                if !verify_sealed_file(&pack_path)? {
                    report.emit(
                        opts,
                        VerifyCheckId::BadPackFooter,
                        None,
                        Some(loc_str.clone()),
                        "sealed pack segment footer BLAKE3 checksum mismatch",
                    );
                } else {
                    let idx_recs = read_sealed_index(&pack_path, &ft)?;
                    let mut got: Vec<(ObjectId, u64, u32, u32)> = idx_recs
                        .into_iter()
                        .map(|r| (r.id, r.offset, r.raw_len, r.stored_len))
                        .collect();
                    let mut want = seg_recs.clone();
                    got.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
                    want.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
                    if got != want {
                        report.emit(
                            opts,
                            VerifyCheckId::IndexMismatch,
                            None,
                            Some(loc_str.clone()),
                            "sealed pack index does not match GREC records",
                        );
                    }
                }
            }

            // Check matching `.bao` file framing for this segment.
            let bao_path = store.bao_path(shard, seg_id);
            if bao_path.exists() {
                let bfile_len = File::open(&bao_path)?.metadata()?.len();
                let bscan = scan_bao(&bao_path)?;
                if bscan.valid_end != bfile_len {
                    report.emit(
                        opts,
                        VerifyCheckId::BadBao,
                        None,
                        Some(bao_path.display().to_string()),
                        format!(
                            "corrupt or truncated GBAO record at offset {}",
                            bscan.valid_end
                        ),
                    );
                }
                for brec in &bscan.recs {
                    if purged_ids.contains(&brec.id) {
                        report.emit(
                            opts,
                            VerifyCheckId::PurgeTombstoneMismatch,
                            Some(brec.id),
                            Some(bao_path.display().to_string()),
                            format!(
                                "purged object {} still has GBAO record in .bao segment",
                                brec.id
                            ),
                        );
                    }
                }
            }
        }
    }

    // Reconcile `obj_idx` & `bao_idx` against scanned pack/bao records.
    for s in 0..SHARD_COUNT as u8 {
        for (k, v) in store.kv().prefix_scan(KvPartition::ObjIdx, &[s])? {
            if k.len() != 33 {
                report.emit(
                    opts,
                    VerifyCheckId::IndexMismatch,
                    None,
                    Some(format!("obj_idx/shard_{s:02}")),
                    format!("malformed obj_idx key length {}", k.len()),
                );
                continue;
            }
            let id = ObjectId(k[1..33].try_into().expect("32"));
            let entry = match ObjIdxEntry::decode(&v) {
                Ok(e) => e,
                Err(e) => {
                    report.emit(
                        opts,
                        VerifyCheckId::IndexMismatch,
                        Some(id),
                        Some("obj_idx".into()),
                        format!("malformed obj_idx entry: {e}"),
                    );
                    continue;
                }
            };
            if purged_ids.contains(&id) {
                report.emit(
                    opts,
                    VerifyCheckId::PurgeTombstoneMismatch,
                    Some(id),
                    Some("obj_idx".into()),
                    format!("purged object {id} still has an obj_idx entry"),
                );
            }
            let want = RecLocation {
                shard: entry.shard,
                seg_id: entry.seg_id,
                offset: entry.record_offset,
                raw_len: entry.raw_len,
                stored_len: entry.stored_len,
            };
            let matches_pack = seen_locs
                .get(&id)
                .is_some_and(|locs| locs.contains(&want));
            if !matches_pack {
                report.emit(
                    opts,
                    VerifyCheckId::IndexMismatch,
                    Some(id),
                    Some(format!("obj_idx/shard_{:02}/seg_{:016x}", entry.shard, entry.seg_id)),
                    format!("obj_idx points to missing or mismatched GREC record for {id}"),
                );
            }

            if entry.has_bao() {
                let raw_opt = if opts.full || opts.strict {
                    objects.get(&id)
                } else {
                    None
                };
                verify_single_bao(store, &id, &entry, raw_opt, opts, &mut report)?;
            }
        }
    }

    verify_purge_epochs(store, &purged_ids, opts, &mut report)?;
    verify_store_contents(store, objects, opts, &mut report)?;
    Ok(report)
}

fn verify_single_bao(
    store: &FjallPackStore,
    id: &ObjectId,
    entry: &ObjIdxEntry,
    raw: Option<&Vec<u8>>,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) -> Result<(), StoreError> {
    let mut bkey = [0u8; 33];
    bkey[0] = shard_of(id);
    bkey[1..].copy_from_slice(id.as_bytes());
    let Some(bv) = store.kv().get(KvPartition::BaoIdx, &bkey)? else {
        report.emit(
            opts,
            VerifyCheckId::BadBao,
            Some(*id),
            Some("bao_idx".into()),
            format!("missing bao_idx row for {}-byte object {id}", entry.raw_len),
        );
        return Ok(());
    };
    let be = match BaoIdxEntry::decode(&bv) {
        Ok(b) => b,
        Err(e) => {
            report.emit(
                opts,
                VerifyCheckId::BadBao,
                Some(*id),
                Some("bao_idx".into()),
                format!("corrupt bao_idx row: {e}"),
            );
            return Ok(());
        }
    };
    let bao_path = store.bao_path(entry.shard, be.seg_id);
    let Ok(f) = File::open(&bao_path) else {
        report.emit(
            opts,
            VerifyCheckId::BadBao,
            Some(*id),
            Some(bao_path.display().to_string()),
            format!("missing .bao segment file for {id}"),
        );
        return Ok(());
    };
    let flen = f.metadata()?.len();
    if be.bao_offset + u64::from(be.bao_len) > flen
        || u64::from(be.bao_len) < GBAO_FIXED_LEN + CRC_LEN
    {
        report.emit(
            opts,
            VerifyCheckId::BadBao,
            Some(*id),
            Some(bao_path.display().to_string()),
            format!("GBAO record out of bounds for {id}"),
        );
        return Ok(());
    }
    let mut buf = vec![0u8; be.bao_len as usize];
    read_exact_at(&f, &mut buf, be.bao_offset)?;
    let body = buf.len() - 4;
    let ob_len = be32(&buf[36..40]) as usize;
    if &buf[0..4] != GBAO_MAGIC
        || &buf[4..36] != id.as_bytes()
        || ob_len + GBAO_FIXED_LEN as usize + 4 != buf.len()
        || crc32c::crc32c(&buf[..body]) != be32(&buf[body..])
    {
        report.emit(
            opts,
            VerifyCheckId::BadBao,
            Some(*id),
            Some(bao_path.display().to_string()),
            format!("corrupt GBAO record header or CRC for {id}"),
        );
        return Ok(());
    }
    if let Some(raw_bytes) = raw {
        let (root, expected_ob) = create_post_order_outboard(raw_bytes);
        if root != *id || expected_ob.data != buf[GBAO_FIXED_LEN as usize..body] {
            report.emit(
                opts,
                VerifyCheckId::BadBao,
                Some(*id),
                Some(bao_path.display().to_string()),
                format!("Bao outboard hash tree mismatch for {id}"),
            );
            return Ok(());
        }
    }
    report.bao_checked += 1;
    Ok(())
}

/// Verify a [`LooseStore`] end-to-end: disk object layout, BLAKE3 hashes, purge tombstones,
/// object schemas, ref logs, and graph connectivity.
pub fn verify_loose_store(
    store: &LooseStore,
    opts: &VerifyOptions,
) -> Result<VerifyReport, StoreError> {
    opts.validate_overrides()?;
    let mut report = VerifyReport::new("loose");

    let mut purged_ids: HashSet<ObjectId> = HashSet::new();
    for (k, _) in store.kv_prefix_scan(KvPartition::PurgeEpochs, &[0x02])? {
        if k.len() == 33 {
            purged_ids.insert(ObjectId(k[1..33].try_into().expect("32")));
        }
    }

    let mut objects: BTreeMap<ObjectId, Vec<u8>> = BTreeMap::new();
    let objects_dir = store.root().join("objects");
    if objects_dir.exists() {
        for bucket in fs::read_dir(&objects_dir)? {
            let bucket = bucket?;
            let b_path = bucket.path();
            if !bucket.file_type()?.is_dir() {
                report.emit(
                    opts,
                    VerifyCheckId::IndexMismatch,
                    None,
                    Some(b_path.display().to_string()),
                    "unexpected non-directory inside objects/",
                );
                continue;
            }
            let prefix_name = bucket.file_name();
            let prefix_str = prefix_name.to_string_lossy();
            if prefix_str.len() != 2 || !prefix_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                report.emit(
                    opts,
                    VerifyCheckId::IndexMismatch,
                    None,
                    Some(b_path.display().to_string()),
                    format!("invalid loose object bucket directory `{prefix_str}`"),
                );
                continue;
            }
            for ent in fs::read_dir(&b_path)? {
                let ent = ent?;
                let p = ent.path();
                if !ent.file_type()?.is_file() {
                    report.emit(
                        opts,
                        VerifyCheckId::IndexMismatch,
                        None,
                        Some(p.display().to_string()),
                        "unexpected non-file inside object bucket",
                    );
                    continue;
                }
                let rest = ent.file_name();
                let rest_str = rest.to_string_lossy();
                let full_hex = format!("blake3:{prefix_str}{rest_str}");
                let Ok(id) = full_hex.parse::<ObjectId>() else {
                    report.emit(
                        opts,
                        VerifyCheckId::IndexMismatch,
                        None,
                        Some(p.display().to_string()),
                        format!("malformed loose object filename `{rest_str}`"),
                    );
                    continue;
                };
                if purged_ids.contains(&id) {
                    report.emit(
                        opts,
                        VerifyCheckId::PurgeTombstoneMismatch,
                        Some(id),
                        Some(p.display().to_string()),
                        format!("purged object {id} still exists on disk"),
                    );
                }
                let mut raw = Vec::new();
                File::open(&p)?.read_to_end(&mut raw)?;
                let actual = ObjectId::hash_bytes(&raw);
                if actual != id {
                    report.emit(
                        opts,
                        VerifyCheckId::BadBlake3,
                        Some(id),
                        Some(p.display().to_string()),
                        format!("BLAKE3 mismatch: filename is {id}, bytes hash to {actual}"),
                    );
                    continue;
                }
                objects.insert(id, raw);
            }
        }
    }

    verify_purge_epochs(store, &purged_ids, opts, &mut report)?;
    verify_store_contents(store, objects, opts, &mut report)?;
    Ok(report)
}

fn verify_purge_epochs(
    store: &dyn StoreBackend,
    purged_ids: &HashSet<ObjectId>,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) -> Result<(), StoreError> {
    let mut tomb_count = 0usize;
    for (k, v) in store.kv_prefix_scan(KvPartition::PurgeEpochs, &[0x01])? {
        tomb_count += 1;
        if k.len() != 41 {
            report.emit(
                opts,
                VerifyCheckId::PurgeTombstoneMismatch,
                None,
                Some("purge_epochs".into()),
                format!("malformed epoch_tomb key length {}", k.len()),
            );
            continue;
        }
        let Ok(val) = CborValue::decode(&v) else {
            report.emit(
                opts,
                VerifyCheckId::PurgeTombstoneMismatch,
                None,
                Some("purge_epochs".into()),
                "corrupt CBOR in purge_epochs epoch_tomb value",
            );
            continue;
        };
        let Ok(mut r) = IntMapReader::from_value(&val) else {
            report.emit(
                opts,
                VerifyCheckId::PurgeTombstoneMismatch,
                None,
                Some("purge_epochs".into()),
                "epoch_tomb value is not a CBOR map",
            );
            continue;
        };
        if let Ok(CborValue::Bytes(b)) = r.take_req(0)
            && let Ok(blob_id) = ObjectId::from_slice(b)
            && !purged_ids.contains(&blob_id)
        {
            report.emit(
                opts,
                VerifyCheckId::PurgeTombstoneMismatch,
                Some(blob_id),
                Some("purge_epochs".into()),
                format!("epoch_tomb references blob {blob_id} missing 0x02 tomb entry"),
            );
        }
        if let Some(CborValue::Array(chunks)) = r.take_opt(1) {
            for item in chunks {
                if let CborValue::Bytes(cb) = item
                    && let Ok(cid) = ObjectId::from_slice(cb)
                    && !purged_ids.contains(&cid)
                {
                    report.emit(
                        opts,
                        VerifyCheckId::PurgeTombstoneMismatch,
                        Some(cid),
                        Some("purge_epochs".into()),
                        format!("epoch_tomb references scrubbed chunk {cid} missing 0x02 tomb entry"),
                    );
                }
            }
        }
        let _ = r.take_opt(2);
        if let Err(e) = r.finish() {
            report.emit(
                opts,
                VerifyCheckId::PurgeTombstoneMismatch,
                None,
                Some("purge_epochs".into()),
                format!("epoch_tomb has unexpected trailing CBOR keys: {e}"),
            );
        }
    }
    report.purged_tombstones = tomb_count.max(purged_ids.len());
    Ok(())
}

fn verify_store_contents(
    store: &dyn StoreBackend,
    objects: BTreeMap<ObjectId, Vec<u8>>,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) -> Result<(), StoreError> {
    report.objects_scanned = objects.len();

    let mut purged_ids: HashSet<ObjectId> = HashSet::new();
    for (k, _) in store.kv_prefix_scan(KvPartition::PurgeEpochs, &[0x02])? {
        if k.len() == 33 {
            purged_ids.insert(ObjectId(k[1..33].try_into().expect("32")));
        }
    }

    // 1. Decode every object strictly and check object-level invariants.
    let mut decoded: BTreeMap<ObjectId, WotObject> = BTreeMap::new();
    for (id, raw) in &objects {
        match WotObject::from_cbor_bytes(raw) {
            Ok(obj) => {
                match obj.to_cbor_bytes() {
                    Ok(reencoded) if reencoded != *raw => {
                        report.emit(
                            opts,
                            VerifyCheckId::NonCanonicalCbor,
                            Some(*id),
                            None,
                            format!("object {id} is valid CBOR but does not match canonical re-encoding"),
                        );
                    }
                    Err(e) => {
                        report.emit(
                            opts,
                            VerifyCheckId::InvalidCbor,
                            Some(*id),
                            None,
                            format!("object {id} failed canonical re-encode: {e}"),
                        );
                    }
                    Ok(_) => {}
                }
                match &obj {
                    WotObject::Revision(rev) => {
                        if rev.timestamps.author_ns <= 0 || rev.timestamps.commit_ns <= 0 {
                            report.emit(
                                opts,
                                VerifyCheckId::BadTimestamp,
                                Some(*id),
                                None,
                                format!("revision {id} has non-positive timestamp"),
                            );
                        }
                        if rev.by.user_id.trim().is_empty() {
                            report.emit(
                                opts,
                                VerifyCheckId::BadPrincipal,
                                Some(*id),
                                None,
                                format!("revision {id} has empty principal user_id"),
                            );
                        }
                    }
                    WotObject::ActionResult(ar) => {
                        if let Err(e) = ar.verify_signature() {
                            report.emit(
                                opts,
                                VerifyCheckId::BadActionSignature,
                                Some(*id),
                                None,
                                format!("action_result {id} invalid Ed25519 signature: {e}"),
                            );
                        }
                    }
                    _ => {}
                }
                decoded.insert(*id, obj);
            }
            Err(ObjectError::UnknownObjectTag(value)) => {
                report.emit(
                    opts,
                    VerifyCheckId::InvalidObjectTag,
                    Some(*id),
                    None,
                    format!("object {id} has invalid tag {value}"),
                );
            }
            Err(ObjectError::Cbor(
                e @ (CborError::NonShortestInteger { .. }
                | CborError::UnsortedMapKeys
                | CborError::DuplicateMapKey),
            )) => {
                report.emit(
                    opts,
                    VerifyCheckId::InvalidCbor,
                    Some(*id),
                    None,
                    format!("object {id} violates deterministic CBOR: {e}"),
                );
            }
            Err(e) => {
                report.emit(
                    opts,
                    VerifyCheckId::InvalidCbor,
                    Some(*id),
                    None,
                    format!("object {id} invalid schema/CBOR: {e}"),
                );
            }
        }
    }

    // 2. Verify all full trees (rooted at Revisions, Action, ActionResult) and standalone trees.
    let mut walked_trees: HashSet<ObjectId> = HashSet::new();
    let mut root_trees: Vec<(ObjectId, String)> = Vec::new();
    for (id, obj) in &decoded {
        match obj {
            WotObject::Revision(r) => root_trees.push((r.tree, format!("rev:{id}"))),
            WotObject::Action(a) => root_trees.push((a.input_root, format!("action:{id}"))),
            WotObject::ActionResult(ar) => {
                root_trees.push((ar.core.output_tree, format!("action_result:{id}")));
            }
            _ => {}
        }
    }
    for (tree_id, origin) in root_trees {
        walk_and_validate_tree(
            &tree_id,
            &origin,
            &decoded,
            &mut walked_trees,
            opts,
            report,
        );
    }
    // Check standalone unreferenced TreeObjects at depth 0 (preserving relative symlink prefix
    // tolerance when parent depth is unknown).
    for (id, obj) in &decoded {
        if let WotObject::Tree(t) = obj
            && !walked_trees.contains(id)
        {
            validate_tree_surface(id, t, &decoded, opts, report);
        }
    }

    // 3. Collect all live roots & verify RefHeads / RefLogs chains.
    let mut roots: Vec<(ObjectId, String)> = opts
        .roots
        .iter()
        .copied()
        .map(|id| (id, "cli:root".to_owned()))
        .collect();
    verify_refs_and_collect_roots(store, &mut roots, opts, report)?;

    // 4. Verify child links for EVERY decoded object in store (unless child was purged)
    // AND walk transitive reachability from all collected roots.
    for (id, obj) in &decoded {
        for child in object_children(obj) {
            if child == ObjectId::ZERO {
                continue;
            }
            if !objects.contains_key(&child) && !purged_ids.contains(&child) {
                report.emit(
                    opts,
                    VerifyCheckId::MissingObject,
                    Some(*id),
                    Some(format!("object:{id}")),
                    format!("broken link from {id} to missing child object {child}"),
                );
            }
        }
    }

    let mut stack: Vec<ObjectId> = Vec::new();
    let mut visited: HashSet<ObjectId> = HashSet::new();
    for (root_id, origin) in roots {
        if root_id == ObjectId::ZERO {
            continue;
        }
        if !objects.contains_key(&root_id) && !purged_ids.contains(&root_id) {
            report.emit(
                opts,
                VerifyCheckId::MissingObject,
                Some(root_id),
                Some(origin),
                format!("root references missing object {root_id}"),
            );
            continue;
        }
        stack.push(root_id);
    }

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(obj) = decoded.get(&cur) {
            for child in object_children(obj) {
                if child != ObjectId::ZERO && objects.contains_key(&child) && !visited.contains(&child) {
                    stack.push(child);
                }
            }
        }
    }

    report.reachable_objects = visited.len();
    for id in objects.keys() {
        if !visited.contains(id) {
            report.unreachable_objects.push(*id);
            if opts.unreachable || opts.overrides.contains_key(&VerifyCheckId::UnreachableObject) {
                report.emit(
                    opts,
                    VerifyCheckId::UnreachableObject,
                    Some(*id),
                    None,
                    format!("object {id} is unreachable from any root"),
                );
            }
        }
    }

    Ok(())
}

fn symlink_target_bytes(id: &EntryId, decoded: &BTreeMap<ObjectId, WotObject>) -> Option<Vec<u8>> {
    let EntryId::Wot(oid) = id else {
        return None;
    };
    match decoded.get(oid) {
        Some(WotObject::Blob(BlobObject::Inline(bytes))) => Some(bytes.clone()),
        Some(WotObject::Blob(BlobObject::Chunked { chunks, .. })) => {
            let mut out = Vec::new();
            for ch in chunks {
                let Some(WotObject::Chunk(c)) = decoded.get(&ch.chunk_id) else {
                    return None;
                };
                out.extend_from_slice(&c.data);
            }
            Some(out)
        }
        _ => None,
    }
}

fn walk_and_validate_tree(
    root_tree_id: &ObjectId,
    origin: &str,
    decoded: &BTreeMap<ObjectId, WotObject>,
    walked_trees: &mut HashSet<ObjectId>,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) {
    let mut collected_paths: Vec<Vec<u8>> = Vec::new();
    let mut active_path: HashSet<ObjectId> = HashSet::new();
    walk_tree_dfs(
        *root_tree_id,
        "",
        origin,
        decoded,
        walked_trees,
        &mut active_path,
        &mut collected_paths,
        0,
        opts,
        report,
    );

    let raw_refs: Vec<&[u8]> = collected_paths.iter().map(Vec::as_slice).collect();
    for cc in detect_case_collisions(raw_refs) {
        report.emit(
            opts,
            VerifyCheckId::CaseCollision,
            Some(*root_tree_id),
            Some(origin.to_owned()),
            format!("case/normalization collision in {origin}: {cc:?}"),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_tree_dfs(
    tid: ObjectId,
    prefix: &str,
    origin: &str,
    decoded: &BTreeMap<ObjectId, WotObject>,
    walked_trees: &mut HashSet<ObjectId>,
    active_path: &mut HashSet<ObjectId>,
    collected_paths: &mut Vec<Vec<u8>>,
    depth: usize,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) {
    if depth > 1024 {
        report.emit(
            opts,
            VerifyCheckId::InvalidCbor,
            Some(tid),
            Some(origin.to_owned()),
            format!("tree depth exceeded limit at {tid}"),
        );
        return;
    }
    if !active_path.insert(tid) {
        report.emit(
            opts,
            VerifyCheckId::InvalidCbor,
            Some(tid),
            Some(origin.to_owned()),
            format!("cycle detected in tree {tid}"),
        );
        return;
    }
    walked_trees.insert(tid);
    if let Some(WotObject::Tree(tree)) = decoded.get(&tid) {
        for ent in &tree.entries {
            let name_lossy = String::from_utf8_lossy(&ent.name);
            let full_str = if prefix.is_empty() {
                name_lossy.into_owned()
            } else {
                format!("{prefix}/{name_lossy}")
            };
            let mut full_bytes = Vec::with_capacity(prefix.len() + 1 + ent.name.len());
            if !prefix.is_empty() {
                full_bytes.extend_from_slice(prefix.as_bytes());
                full_bytes.push(b'/');
            }
            full_bytes.extend_from_slice(&ent.name);

            if let Err(err) = validate_raw_repo_path_bytes(&full_bytes) {
                report.emit(
                    opts,
                    VerifyCheckId::ForbiddenPath,
                    Some(tid),
                    Some(format!("{origin}:{full_str}")),
                    format!("forbidden path `{full_str}`: {err}"),
                );
            }
            if let Some(why) = check_windows_unsafe(&full_str) {
                report.emit(
                    opts,
                    VerifyCheckId::WindowsUnsafe,
                    Some(tid),
                    Some(format!("{origin}:{full_str}")),
                    format!("Windows-unsafe path `{full_str}`: {why}"),
                );
            }
            collected_paths.push(full_bytes);

            if ent.kind == EntryKind::Symlink
                && let Some(target) = symlink_target_bytes(&ent.id, decoded)
                && let Err(err) = validate_symlink_target(&full_str, &target)
            {
                let check = match err {
                    wot_model::PathValidationError::EscapingSymlink { .. } => {
                        VerifyCheckId::EscapingSymlink
                    }
                    _ => VerifyCheckId::ForbiddenPath,
                };
                report.emit(
                    opts,
                    check,
                    Some(tid),
                    Some(format!("{origin}:{full_str}")),
                    format!("invalid symlink at `{full_str}`: {err}"),
                );
            }

            if ent.kind == EntryKind::Tree
                && let EntryId::Wot(sub_id) = ent.id
            {
                walk_tree_dfs(
                    sub_id,
                    &full_str,
                    origin,
                    decoded,
                    walked_trees,
                    active_path,
                    collected_paths,
                    depth + 1,
                    opts,
                    report,
                );
            }
        }
    }
    active_path.remove(&tid);
}

fn validate_tree_surface(
    tid: &ObjectId,
    tree: &TreeObject,
    decoded: &BTreeMap<ObjectId, WotObject>,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) {
    let mut raw_names: Vec<&[u8]> = Vec::new();
    for ent in &tree.entries {
        if let Err(err) = validate_raw_repo_path_bytes(&ent.name) {
            report.emit(
                opts,
                VerifyCheckId::ForbiddenPath,
                Some(*tid),
                Some(format!("tree:{tid}")),
                format!("forbidden tree entry name: {err}"),
            );
        }
        let lossy = String::from_utf8_lossy(&ent.name);
        if let Some(why) = check_windows_unsafe(&lossy) {
            report.emit(
                opts,
                VerifyCheckId::WindowsUnsafe,
                Some(*tid),
                Some(format!("tree:{tid}")),
                format!("Windows-unsafe tree entry `{lossy}`: {why}"),
            );
        }
        if ent.kind == EntryKind::Symlink
            && let Some(target) = symlink_target_bytes(&ent.id, decoded)
            && let Ok(tstr) = std::str::from_utf8(&target)
            && (tstr.is_empty()
                || tstr.contains('\0')
                || tstr.starts_with('/')
                || tstr.starts_with('\\'))
        {
            report.emit(
                opts,
                VerifyCheckId::EscapingSymlink,
                Some(*tid),
                Some(format!("tree:{tid}")),
                format!("escaping symlink target `{tstr}`"),
            );
        }
        raw_names.push(&ent.name);
    }
    for cc in detect_case_collisions(raw_names) {
        report.emit(
            opts,
            VerifyCheckId::CaseCollision,
            Some(*tid),
            Some(format!("tree:{tid}")),
            format!("case/normalization collision in tree {tid}: {cc:?}"),
        );
    }
}

struct ParsedRefHead {
    head: ObjectId,
    seq: u64,
    log_tip: Sha256Id,
}

fn parse_ref_heads_key(key: &[u8]) -> Option<(String, String)> {
    if key.len() < 3 {
        return None;
    }
    let repo_len = usize::from(u16::from_be_bytes(key[1..3].try_into().ok()?));
    if key.len() < 3 + repo_len {
        return None;
    }
    let repo = std::str::from_utf8(&key[3..3 + repo_len]).ok()?.to_owned();
    let ref_name = std::str::from_utf8(&key[3 + repo_len..]).ok()?.to_owned();
    Some((repo, ref_name))
}

fn parse_ref_logs_key(key: &[u8]) -> Option<(String, String, u64)> {
    if key.len() < 1 + 2 + 2 + 8 {
        return None;
    }
    let repo_len = usize::from(u16::from_be_bytes(key[1..3].try_into().ok()?));
    let off = 3 + repo_len;
    if key.len() < off + 2 + 8 {
        return None;
    }
    let repo = std::str::from_utf8(&key[3..off]).ok()?.to_owned();
    let ref_len = usize::from(u16::from_be_bytes(key[off..off + 2].try_into().ok()?));
    let ref_off = off + 2 + ref_len;
    if key.len() != ref_off + 8 {
        return None;
    }
    let ref_name = std::str::from_utf8(&key[off + 2..ref_off]).ok()?.to_owned();
    let seq = u64::from_be_bytes(key[ref_off..ref_off + 8].try_into().ok()?);
    Some((repo, ref_name, seq))
}

fn schema_err(e: impl fmt::Display) -> StoreError {
    StoreError::Model(ObjectError::Schema(e.to_string()))
}

fn take_req<'a>(r: &'a mut IntMapReader<'_>, key: u64) -> Result<&'a CborValue, StoreError> {
    r.take_req(key).map_err(schema_err)
}

fn decode_ref_head(val: &[u8]) -> Result<ParsedRefHead, StoreError> {
    let cv = CborValue::decode(val)?;
    let mut r = IntMapReader::from_value(&cv).map_err(schema_err)?;
    let head = match take_req(&mut r, 0)? {
        CborValue::Bytes(b) => ObjectId::from_slice(b).map_err(schema_err)?,
        _ => return Err(schema_err("ref_head.head not bytes")),
    };
    let seq = take_req(&mut r, 1)?.as_u64().map_err(schema_err)?;
    let log_tip = match take_req(&mut r, 2)? {
        CborValue::Bytes(b) => {
            let arr: [u8; 32] = b
                .as_slice()
                .try_into()
                .map_err(|_| schema_err("ref_head.log_tip not 32B"))?;
            Sha256Id::from_bytes(arr)
        }
        _ => return Err(schema_err("ref_head.log_tip not bytes")),
    };
    r.finish().map_err(schema_err)?;
    Ok(ParsedRefHead { head, seq, log_tip })
}

struct ParsedRefLog {
    seq: u64,
    prev_sha256: Sha256Id,
    who: String,
    when_ns: i64,
    reason: String,
    old_rev: ObjectId,
    new_rev: ObjectId,
    entry_sha256: Sha256Id,
}

fn decode_ref_log_row(seq: u64, val: &[u8]) -> Result<ParsedRefLog, StoreError> {
    let cv = CborValue::decode(val)?;
    let mut r = IntMapReader::from_value(&cv).map_err(schema_err)?;
    let arr32 = |v: &CborValue| -> Result<[u8; 32], StoreError> {
        match v {
            CborValue::Bytes(b) if b.len() == 32 => Ok(b.as_slice().try_into().expect("32")),
            _ => Err(schema_err("expected 32-byte bstr")),
        }
    };
    let text = |v: &CborValue| -> Result<String, StoreError> {
        match v {
            CborValue::Text(s) => Ok(s.clone()),
            _ => Err(schema_err("expected tstr")),
        }
    };
    let parsed = ParsedRefLog {
        seq,
        prev_sha256: Sha256Id::from_bytes(arr32(take_req(&mut r, 0)?)?),
        who: text(take_req(&mut r, 1)?)?,
        when_ns: take_req(&mut r, 2)?.as_i64().map_err(schema_err)?,
        reason: text(take_req(&mut r, 3)?)?,
        old_rev: ObjectId(arr32(take_req(&mut r, 4)?)?),
        new_rev: ObjectId(arr32(take_req(&mut r, 5)?)?),
        entry_sha256: Sha256Id::from_bytes(arr32(take_req(&mut r, 6)?)?),
    };
    r.finish().map_err(schema_err)?;
    Ok(parsed)
}

fn verify_refs_and_collect_roots(
    store: &dyn StoreBackend,
    roots: &mut Vec<(ObjectId, String)>,
    opts: &VerifyOptions,
    report: &mut VerifyReport,
) -> Result<(), StoreError> {
    // 1. RefHeads
    let mut heads_by_ref: BTreeMap<(String, String), ParsedRefHead> = BTreeMap::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::RefHeads, &[])? {
        let Some((repo, ref_name)) = parse_ref_heads_key(&k) else {
            report.emit(
                opts,
                VerifyCheckId::BrokenRefLogChain,
                None,
                Some("ref_heads".into()),
                "malformed ref_heads key",
            );
            continue;
        };
        let head = match decode_ref_head(&v) {
            Ok(h) => h,
            Err(e) => {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    None,
                    Some(format!("ref:{repo}:{ref_name}")),
                    format!("malformed ref_heads value: {e}"),
                );
                continue;
            }
        };
        if head.head != ObjectId::ZERO {
            roots.push((head.head, format!("ref:{repo}:{ref_name}")));
        }
        heads_by_ref.insert((repo, ref_name), head);
    }
    report.refs_checked = heads_by_ref.len();

    // 2. RefLogs grouped by `(repo, ref_name)`
    let mut logs_by_ref: BTreeMap<(String, String), Vec<ParsedRefLog>> = BTreeMap::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::RefLogs, &[])? {
        let Some((repo, ref_name, seq)) = parse_ref_logs_key(&k) else {
            report.emit(
                opts,
                VerifyCheckId::BrokenRefLogChain,
                None,
                Some("ref_logs".into()),
                "malformed ref_logs key",
            );
            continue;
        };
        let row = match decode_ref_log_row(seq, &v) {
            Ok(r) => r,
            Err(e) => {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    None,
                    Some(format!("ref_log:{repo}:{ref_name}@{seq}")),
                    format!("malformed ref_logs value: {e}"),
                );
                continue;
            }
        };
        report.ref_log_entries_checked += 1;
        logs_by_ref.entry((repo, ref_name)).or_default().push(row);
    }

    let all_ref_keys: BTreeSet<(String, String)> = heads_by_ref
        .keys()
        .cloned()
        .chain(logs_by_ref.keys().cloned())
        .collect();

    for (repo, ref_name) in all_ref_keys {
        let loc = Some(format!("ref_log:{repo}:{ref_name}"));
        let head_opt = heads_by_ref.get(&(repo.clone(), ref_name.clone()));
        let mut rows = logs_by_ref
            .remove(&(repo.clone(), ref_name.clone()))
            .unwrap_or_default();
        rows.sort_by_key(|r| r.seq);

        if rows.is_empty() {
            if let Some(h) = head_opt
                && (h.seq > 0 || h.log_tip != Sha256Id::ZERO)
            {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    Some(h.head),
                    loc,
                    format!(
                        "ref_heads {repo}:{ref_name} claims seq={} but ref_logs is empty",
                        h.seq
                    ),
                );
            }
            continue;
        }

        let mut prev = Sha256Id::ZERO;
        let mut prev_new_rev: Option<ObjectId> = None;
        for (idx, row) in rows.iter().enumerate() {
            if row.seq != idx as u64 {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    Some(row.new_rev),
                    loc.clone(),
                    format!(
                        "ref_log gap on {repo}:{ref_name}: expected seq {idx}, got {}",
                        row.seq
                    ),
                );
                break;
            }
            if idx > 0 && Some(row.old_rev) != prev_new_rev {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    Some(row.new_rev),
                    loc.clone(),
                    format!(
                        "ref_log old_rev discontinuity on {repo}:{ref_name} seq {}: expected {:?}, got {}",
                        row.seq, prev_new_rev, row.old_rev
                    ),
                );
            }
            if row.prev_sha256 != prev {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    Some(row.new_rev),
                    loc.clone(),
                    format!(
                        "ref_log broken prev_sha256 link on {repo}:{ref_name} seq {}",
                        row.seq
                    ),
                );
            }
            let expected = if row.seq == 0 {
                ref_genesis_sha256(&repo, &ref_name)
            } else {
                ref_log_entry_sha256(
                    row.seq,
                    &row.prev_sha256,
                    &row.who,
                    row.when_ns,
                    &row.reason,
                    row.old_rev.as_bytes(),
                    row.new_rev.as_bytes(),
                )?
            };
            if row.entry_sha256 != expected {
                report.emit(
                    opts,
                    VerifyCheckId::BrokenRefLogChain,
                    Some(row.new_rev),
                    loc.clone(),
                    format!(
                        "ref_log entry_sha256 mismatch on {repo}:{ref_name} seq {}",
                        row.seq
                    ),
                );
            }
            prev = row.entry_sha256;
            prev_new_rev = Some(row.new_rev);
        }

        if head_opt.is_none() {
            report.emit(
                opts,
                VerifyCheckId::BrokenRefLogChain,
                rows.last().map(|r| r.new_rev),
                loc,
                format!("orphan ref_logs on {repo}:{ref_name} with missing ref_heads"),
            );
        } else if let Some(h) = head_opt
            && let Some(last) = rows.last()
            && (h.seq != last.seq || h.log_tip != last.entry_sha256 || h.head != last.new_rev)
        {
            report.emit(
                opts,
                VerifyCheckId::BrokenRefLogChain,
                Some(h.head),
                loc,
                format!(
                    "ref_heads {repo}:{ref_name} disagrees with ref_logs tip (head_seq={}, log_seq={})",
                    h.seq, last.seq
                ),
            );
        }
    }

    // 3. MainSeq
    for (_, v) in store.kv_prefix_scan(KvPartition::MainSeq, &[])? {
        if let Ok(entry) = MainSeqEntry::decode(&v) {
            if entry.revision != ObjectId::ZERO {
                roots.push((entry.revision, "main_seq:revision".into()));
            }
            if entry.tree != ObjectId::ZERO {
                roots.push((entry.tree, "main_seq:tree".into()));
            }
        }
    }

    // 4. ChangeMeta
    for (_, v) in store.kv_prefix_scan(KvPartition::ChangeMeta, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Ok(CborValue::Array(revs)) = r.take_req(0)
        {
            for item in revs {
                if let CborValue::Bytes(b) = item
                    && let Ok(id) = ObjectId::from_slice(b)
                {
                    roots.push((id, "change_meta".into()));
                }
            }
        }
    }

    // 5. Pins
    for (_, v) in store.kv_prefix_scan(KvPartition::Pins, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Ok(CborValue::Array(items)) = r.take_req(0)
        {
            for item in items {
                if let CborValue::Bytes(b) = item
                    && let Ok(id) = ObjectId::from_slice(b)
                {
                    roots.push((id, "pins".into()));
                }
            }
        }
    }

    // 6. WsRec (`base_rev` key 3) & WsState (`last_synced_heads` key 1)
    for (_, v) in store.kv_prefix_scan(KvPartition::WsRec, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(CborValue::Bytes(b)) = r.take_opt(3)
            && let Ok(id) = ObjectId::from_slice(b)
            && id != ObjectId::ZERO
        {
            roots.push((id, "ws_rec:base_rev".into()));
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::WsState, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(CborValue::Map(pairs)) = r.take_opt(1)
        {
            for (_, val) in pairs {
                if let CborValue::Bytes(b) = val
                    && let Ok(id) = ObjectId::from_slice(b)
                    && id != ObjectId::ZERO
                {
                    roots.push((id, "ws_state:last_synced_head".into()));
                }
            }
        }
    }

    // 7. LocalOps (`0x01` rows prev/new snapshots & `0x03` cursor snapshot) so active/redoable
    //    local undo states remain valid reachable roots.
    let push_ws_snap_roots = |snap_bytes: &[u8], origin: &str, roots: &mut Vec<(ObjectId, String)>| {
        if let Ok(cv) = CborValue::decode(snap_bytes)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
        {
            if let Some(CborValue::Bytes(b)) = r.take_opt(2)
                && let Ok(id) = ObjectId::from_slice(b)
                && id != ObjectId::ZERO
            {
                roots.push((id, format!("{origin}:base_rev")));
            }
            if let Some(CborValue::Bytes(b)) = r.take_opt(3)
                && let Ok(id) = ObjectId::from_slice(b)
                && id != ObjectId::ZERO
            {
                roots.push((id, format!("{origin}:working_tree")));
            }
            if let Some(CborValue::Map(heads)) = r.take_opt(4) {
                for (_, st_val) in heads {
                    if let Ok(mut cr) = IntMapReader::from_value(st_val) {
                        if let Some(CborValue::Bytes(b)) = cr.take_opt(0)
                            && let Ok(id) = ObjectId::from_slice(b)
                            && id != ObjectId::ZERO
                        {
                            roots.push((id, format!("{origin}:head_rev")));
                        }
                        if let Some(CborValue::Array(revs)) = cr.take_opt(1) {
                            for rv in revs {
                                if let CborValue::Bytes(b) = rv
                                    && let Ok(id) = ObjectId::from_slice(b)
                                    && id != ObjectId::ZERO
                                {
                                    roots.push((id, format!("{origin}:rev")));
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    for (_, v) in store.kv_prefix_scan(KvPartition::LocalOps, &[0x01])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
        {
            if let Some(CborValue::Bytes(prev)) = r.take_opt(2) {
                push_ws_snap_roots(prev, "local_ops:prev", roots);
            }
            if let Some(CborValue::Bytes(next)) = r.take_opt(3) {
                push_ws_snap_roots(next, "local_ops:next", roots);
            }
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::LocalOps, &[0x03])? {
        push_ws_snap_roots(&v, "local_ops:cursor", roots);
    }

    // 8. ActionCache & SccacheCache
    for (_, v) in store.kv_prefix_scan(KvPartition::ActionCache, &[])? {
        if let Ok(c) = CacheEntry::decode(&v)
            && c.id != ObjectId::ZERO
        {
            roots.push((c.id, "action_cache".into()));
        }
    }
    for (_, v) in store.kv_prefix_scan(KvPartition::SccacheCache, &[])? {
        if let Ok(c) = CacheEntry::decode(&v)
            && c.id != ObjectId::ZERO
        {
            roots.push((c.id, "sccache_cache".into()));
        }
    }

    // 9. ForgeItems (`0x01` primary records: `body_blob_id` key 3 + CAS `attachments` key 16)
    for (_, v) in store.kv_prefix_scan(KvPartition::ForgeItems, &[0x01])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
        {
            if let Some(CborValue::Bytes(b)) = r.take_opt(3)
                && let Ok(id) = ObjectId::from_slice(b)
                && id != ObjectId::ZERO
            {
                roots.push((id, "forge_items:body".into()));
            }
            if let Some(atts) = r.take_opt(16) {
                push_cas_attachment_roots(atts, "forge_items:attachment", roots);
            }
        }
    }

    // 10. ForgePosts (`body_blob_id` key 1 + CAS `attachments` key 6)
    for (_, v) in store.kv_prefix_scan(KvPartition::ForgePosts, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
        {
            if let Some(CborValue::Bytes(b)) = r.take_opt(1)
                && let Ok(id) = ObjectId::from_slice(b)
                && id != ObjectId::ZERO
            {
                roots.push((id, "forge_posts:body".into()));
            }
            if let Some(atts) = r.take_opt(6) {
                push_cas_attachment_roots(atts, "forge_posts:attachment", roots);
            }
        }
    }

    // 11. ReviewComments (backwards-compatible optional key 7: CAS `attachments`)
    for (_, v) in store.kv_prefix_scan(KvPartition::ReviewComments, &[])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(atts) = r.take_opt(7)
        {
            push_cas_attachment_roots(atts, "review_comments:attachment", roots);
        }
    }

    // 12. ExternalMedia (`0x01` primary records: active CAS attachments in states 0=pending / 1=attached)
    for (_, v) in store.kv_prefix_scan(KvPartition::ExternalMedia, &[0x01])? {
        if let Ok(cv) = CborValue::decode(&v)
            && let Ok(mut r) = IntMapReader::from_value(&cv)
            && let Some(state_val) = r.take_opt(1)
            && let Ok(state_u8) = state_val.as_u8()
            && (state_u8 == 0 || state_u8 == 1)
            && let Some(att_ref) = r.take_opt(0)
        {
            push_single_cas_attachment_root(att_ref, "external_media", roots);
        }
    }

    Ok(())
}

fn push_cas_attachment_roots(
    val: &CborValue,
    origin: &str,
    roots: &mut Vec<(ObjectId, String)>,
) {
    if let CborValue::Array(items) = val {
        for item in items {
            push_single_cas_attachment_root(item, origin, roots);
        }
    }
}

fn push_single_cas_attachment_root(
    val: &CborValue,
    origin: &str,
    roots: &mut Vec<(ObjectId, String)>,
) {
    let Ok(mut ar) = IntMapReader::from_value(val) else {
        return;
    };
    let Some(storage_val) = ar.take_opt(0) else {
        return;
    };
    if storage_val.as_u8().ok() != Some(0) {
        return;
    }
    if let Some(CborValue::Bytes(b)) = ar.take_opt(3)
        && let Ok(id) = ObjectId::from_slice(b)
        && id != ObjectId::ZERO
    {
        roots.push((id, origin.to_owned()));
    }
}

/// Fail-closed enumeration of every live object root in `store` across all repos and partitions
/// (`RefHeads`, `MainSeq`, `ChangeMeta`, `Pins`, `WsRec`, `WsState`, `LocalOps`, `ActionCache`, `SccacheCache`).
pub fn collect_all_gc_roots(store: &dyn StoreBackend) -> Result<Vec<ObjectId>, StoreError> {
    let dummy_opts = VerifyOptions {
        unreachable: false,
        ..Default::default()
    };
    let mut dummy_report = VerifyReport::new("gc");
    let mut tagged = Vec::new();
    verify_refs_and_collect_roots(store, &mut tagged, &dummy_opts, &mut dummy_report)?;
    let mut out: Vec<ObjectId> = tagged.into_iter().map(|(id, _)| id).collect();
    out.sort();
    out.dedup();
    Ok(out)
}
