//! Structural Code Graph (`KvPartition::Derived`, `kind = 8`, `0x01..0x07`),
//! `PkgOwnersSnapshot` (`0x05`), `build_repo_map` (`inspect --map`),
//! 4-tier confidence funnel `compute_impact` (`inspect --impact`),
//! incremental `derive_step` staging, and `purge_code_graph_and_scip_for_blobs`.
//!
//! Every KV key is strictly repo-prefixed via `derived_key(repo, DERIVED_KIND_CODE_GRAPH, &subkey)`.
//! Zero C/C++ dependencies; zero raw source plaintext stored in `fjall`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use wot_model::{
    ActionKind, BlobObject, CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader,
    WotObject,
};
use wot_proto::ObjectId;
use wot_store::{BatchOp, KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::history::blake3_trunc8;
use crate::lang_scan::{
    BLOB_FRAGMENT_SCHEMA_VER, BlobFragment, EdgeKind, ImportFrag, ImportKind, LangId, RefKind,
    hydrate_signature_span, is_skip_dir_name, path_in_skip_dir, scan_blob_fragment,
};
use crate::owners::{
    OwnersMap, is_owners_or_config_path, read_raw_blob_opt, read_utf8_blob_opt,
};
use crate::pkg_graph::{
    CheckSpec, PackageAdapter, PackageGraph, compute_affected_checks, is_manifest_or_lockfile_path,
    parse_check_toml,
};
use crate::scip::{
    ScipExtFileEntry, ScipExtShard, SymbolKind, SymbolRole, scip_ext_shard_prefix,
};
use crate::{
    DERIVED_KIND_CODE_GRAPH, DERIVED_KIND_SCIP, DERIVED_KIND_TRIGRAM, DerivedError, WsOverlayFile,
    derived_key,
};

// ── Constants & Safety Caps ─────────────────────────────────────────────────

/// Checkpoint interval for `kind = 8` (`0x02` / `0x03` / `0x07`), matching `trigram`.
pub const CODE_GRAPH_CHECKPOINT_INTERVAL: u64 = 100;

/// Current schema version for `FileGraphBucket`, `RefTokenBucket`, and `PkgOwnersSnapshot`.
pub const CODE_GRAPH_SCHEMA_VER: u16 = 1;

/// Maximum referencing paths stored per hub token before setting `hub_overflow = true`.
pub const REF_TOKEN_HUB_CAP: usize = 1024;

/// Hard maximum traversal depth for `map` and `impact` (`--depth > 6` rejected).
pub const MAX_TRAVERSAL_DEPTH: usize = 6;

/// Default depth for `compute_impact`.
pub const DEFAULT_IMPACT_DEPTH: usize = 3;

/// Default depth for `build_repo_map`.
pub const DEFAULT_MAP_DEPTH: usize = 2;

/// Default node limit for `compute_impact`.
pub const DEFAULT_MAX_NODES: usize = 200;

/// Hard node cap for `compute_impact`.
pub const HARD_MAX_NODES: usize = 1000;

/// Maximum expanded edges per node (and per dampened hub).
pub const MAX_EDGES_PER_NODE: usize = 64;

/// Degree threshold at `depth >= 1` that triggers hub dampening.
pub const HUB_DAMPEN_THRESHOLD: usize = 256;

/// Default token budget for rendered map/impact payloads.
pub const DEFAULT_BUDGET_TOKENS: usize = 1500;

/// Hard cap on token budget.
pub const HARD_MAX_BUDGET_TOKENS: usize = 8000;

/// Default traversal deadline in milliseconds (`500 ms`).
pub const DEFAULT_DEADLINE_MS: u64 = 500;

/// Cold-index traversal deadline in milliseconds (`3000 ms`).
pub const COLD_INDEX_DEADLINE_MS: u64 = 3000;

/// Maximum barrel / re-export unfolding chain depth.
pub const MAX_IMPORT_CHAIN_DEPTH: usize = 4;

/// Maximum candidate definitions for Tier 3 (`same_pkg`) unqualified resolution.
pub const SAME_PKG_CANDIDATE_CAP: usize = 4;

// ── Strictly Repo-Prefixed `kind = 8` Key Builders (`0x01..0x07`) ───────────

/// `0x01 | blob_id(32)`: pathless `BlobFragment`.
#[must_use]
pub fn blob_fragment_key(repo: &str, blob_id: &ObjectId) -> Vec<u8> {
    let mut sub = Vec::with_capacity(33);
    sub.push(0x01);
    sub.extend_from_slice(blob_id.as_bytes());
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// `0x02 | ckpt_seq_u64_be(8) | path_id(8)`: `FileGraphBucket`.
#[must_use]
pub fn file_graph_bucket_key(repo: &str, ckpt_seq: u64, path: &str) -> Vec<u8> {
    file_graph_bucket_key_by_hash(repo, ckpt_seq, &blake3_trunc8(path.as_bytes()))
}

/// `0x02 | ckpt_seq_u64_be(8) | path_hash(8)`.
#[must_use]
pub fn file_graph_bucket_key_by_hash(repo: &str, ckpt_seq: u64, path_hash: &[u8; 8]) -> Vec<u8> {
    let mut sub = Vec::with_capacity(17);
    sub.push(0x02);
    sub.extend_from_slice(&ckpt_seq.to_be_bytes());
    sub.extend_from_slice(path_hash);
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// Prefix `0x02 | ckpt_seq_u64_be(8)` covering all `FileGraphBucket`s at `ckpt_seq`.
#[must_use]
pub fn file_graph_ckpt_prefix(repo: &str, ckpt_seq: u64) -> Vec<u8> {
    let mut sub = Vec::with_capacity(9);
    sub.push(0x02);
    sub.extend_from_slice(&ckpt_seq.to_be_bytes());
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// `0x03 | ckpt_seq_u64_be(8) | token_hash(8)`: `RefTokenBucket`.
#[must_use]
pub fn ref_token_bucket_key(repo: &str, ckpt_seq: u64, token: &str) -> Vec<u8> {
    ref_token_bucket_key_by_hash(repo, ckpt_seq, &blake3_trunc8(token.as_bytes()))
}

/// `0x03 | ckpt_seq_u64_be(8) | token_hash(8)`.
#[must_use]
pub fn ref_token_bucket_key_by_hash(repo: &str, ckpt_seq: u64, token_hash: &[u8; 8]) -> Vec<u8> {
    let mut sub = Vec::with_capacity(17);
    sub.push(0x03);
    sub.extend_from_slice(&ckpt_seq.to_be_bytes());
    sub.extend_from_slice(token_hash);
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// Prefix `0x03 | ckpt_seq_u64_be(8)` covering all `RefTokenBucket`s at `ckpt_seq`.
#[must_use]
pub fn ref_token_ckpt_prefix(repo: &str, ckpt_seq: u64) -> Vec<u8> {
    let mut sub = Vec::with_capacity(9);
    sub.push(0x03);
    sub.extend_from_slice(&ckpt_seq.to_be_bytes());
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// `0x04 | main_seq_u64_be(8)`: `GraphLandingDelta`.
#[must_use]
pub fn graph_landing_delta_key(repo: &str, main_seq: u64) -> Vec<u8> {
    let mut sub = Vec::with_capacity(9);
    sub.push(0x04);
    sub.extend_from_slice(&main_seq.to_be_bytes());
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// `0x05 | manifest_tree_hash(32)`: `PkgOwnersSnapshot`.
#[must_use]
pub fn pkg_owners_snapshot_key(repo: &str, manifest_tree_hash: &ObjectId) -> Vec<u8> {
    let mut sub = Vec::with_capacity(33);
    sub.push(0x05);
    sub.extend_from_slice(manifest_tree_hash.as_bytes());
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// `0x07`: `GraphMeta`.
#[must_use]
pub fn graph_meta_key(repo: &str) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x07])
}

/// `0x08`: 32-byte `manifest_tree_hash` pointer to the latest `main@tip` `0x05` `PkgOwnersSnapshot`.
#[must_use]
pub fn latest_pkg_owners_snapshot_key(repo: &str) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x08])
}

// ── Deterministic CBOR Storage Records (`0x02..0x07`) ───────────────────────

/// Canonical graph node discriminant (`0=File, 1=Package, 2=Symbol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum NodeKind {
    File = 0,
    Package = 1,
    Symbol = 2,
}

impl NodeKind {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::File),
            1 => Ok(Self::Package),
            2 => Ok(Self::Symbol),
            other => Err(DerivedError::CorruptData(format!(
                "invalid NodeKind discriminant {other}"
            ))),
        }
    }
}

/// Deterministically encoded graph node identity (never contains raw `blake3:` object IDs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonicalNodeId {
    pub kind: NodeKind,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disambig: Option<u32>,
}

impl CanonicalNodeId {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(u64::from(self.kind.to_u8())));
        m.insert(1, CborValue::text(self.path.as_str()));
        m.insert_opt(2, self.pkg_id.as_deref(), CborValue::text);
        m.insert_opt(3, self.qname.as_deref(), CborValue::text);
        m.insert_opt(4, self.disambig, |d| CborValue::uint(u64::from(d)));
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let kind = NodeKind::from_u8(r.take_req(0).map_err(DerivedError::CorruptData)?.as_u8()?)?;
        let path = decode_text(r.take_req(1).map_err(DerivedError::CorruptData)?)?;
        let pkg_id = r.take_opt(2).map(decode_text).transpose()?;
        let qname = r.take_opt(3).map(decode_text).transpose()?;
        let disambig = r.take_opt(4).map(CborValue::as_u32).transpose()?;
        Ok(Self {
            kind,
            path,
            pkg_id,
            qname,
            disambig,
        })
    }
}

/// Per-file structural graph summary stored in `FileGraphBucket` (`0x02`) and `GraphLandingDelta` (`0x04`).
/// Exact `path` inside each entry disambiguates `blake3_trunc8(path)` collisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileGraphEntry {
    pub path: String,
    pub blob_id: ObjectId,
    pub lang: LangId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkg_id: Option<String>,
    pub fragment: BlobFragment,
}

impl FileGraphEntry {
    fn to_cbor_value(&self) -> CborValue {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(self.path.as_str()));
        m.insert(1, CborValue::bytes(self.blob_id.as_bytes().as_slice()));
        m.insert(2, CborValue::uint(u64::from(self.lang.to_u8())));
        m.insert_opt(3, self.pkg_id.as_deref(), CborValue::text);
        m.insert(4, self.fragment.to_cbor_value());
        m.into_value()
    }

    fn from_cbor_value(val: &CborValue) -> Result<Self, DerivedError> {
        let mut r =
            IntMapReader::from_value(val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let path = decode_text(r.take_req(0).map_err(DerivedError::CorruptData)?)?;
        let blob_id = decode_oid(r.take_req(1).map_err(DerivedError::CorruptData)?)?;
        let lang = LangId::from_u8(r.take_req(2).map_err(DerivedError::CorruptData)?.as_u8()?)?;
        let pkg_id = r.take_opt(3).map(decode_text).transpose()?;
        let fragment =
            BlobFragment::from_cbor_value(r.take_req(4).map_err(DerivedError::CorruptData)?)?;
        Ok(Self {
            path,
            blob_id,
            lang,
            pkg_id,
            fragment,
        })
    }
}

/// `0x02 | ckpt_seq | path_id(8)` bucket holding all `FileGraphEntry` records sharing `path_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileGraphBucket {
    pub schema_ver: u16,
    pub entries: Vec<FileGraphEntry>,
}

impl Default for FileGraphBucket {
    fn default() -> Self {
        Self {
            schema_ver: CODE_GRAPH_SCHEMA_VER,
            entries: Vec::new(),
        }
    }
}

impl FileGraphBucket {
    #[must_use]
    pub fn find_path(&self, path: &str) -> Option<&FileGraphEntry> {
        self.entries.iter().find(|e| e.path == path)
    }

    pub fn upsert(&mut self, entry: FileGraphEntry) {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.path == entry.path) {
            *slot = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by(|a, b| a.path.cmp(&b.path));
        }
    }

    pub fn remove_path(&mut self, path: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.path != path);
        self.entries.len() != before
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(u64::from(self.schema_ver)));
        root.insert(
            1,
            CborValue::Array(self.entries.iter().map(FileGraphEntry::to_cbor_value).collect()),
        );
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let schema_ver = u16::try_from(r.take_req(0).map_err(DerivedError::CorruptData)?.as_u64()?)
            .map_err(|_| DerivedError::CorruptData("FileGraphBucket schema_ver overflow".into()))?;
        let CborValue::Array(arr) = r.take_req(1).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "FileGraphBucket.entries must be CBOR array".into(),
            ));
        };
        let mut entries = Vec::with_capacity(arr.len());
        for item in arr {
            entries.push(FileGraphEntry::from_cbor_value(item)?);
        }
        Ok(Self {
            schema_ver,
            entries,
        })
    }
}

/// Single exact-token posting list inside a [`RefTokenBucket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefTokenEntry {
    pub token: String,
    pub paths: Vec<String>,
    pub hub_overflow: bool,
}

/// `0x03 | ckpt_seq | token_hash(8)` bucket disambiguated by exact `token: tstr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefTokenBucket {
    pub schema_ver: u16,
    pub entries: Vec<RefTokenEntry>,
}

impl Default for RefTokenBucket {
    fn default() -> Self {
        Self {
            schema_ver: CODE_GRAPH_SCHEMA_VER,
            entries: Vec::new(),
        }
    }
}

impl RefTokenBucket {
    #[must_use]
    pub fn find_token(&self, token: &str) -> Option<&RefTokenEntry> {
        self.entries.iter().find(|e| e.token == token)
    }

    pub fn add_path(&mut self, token: &str, path: &str) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.token == token) {
            if let Err(pos) = entry.paths.binary_search_by(|p| p.as_str().cmp(path)) {
                if entry.paths.len() < REF_TOKEN_HUB_CAP {
                    entry.paths.insert(pos, path.to_owned());
                } else {
                    entry.hub_overflow = true;
                }
            }
        } else {
            self.entries.push(RefTokenEntry {
                token: token.to_owned(),
                paths: vec![path.to_owned()],
                hub_overflow: false,
            });
            self.entries.sort_by(|a, b| a.token.cmp(&b.token));
        }
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let arr = self
            .entries
            .iter()
            .map(|e| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::text(e.token.as_str()));
                m.insert(
                    1,
                    CborValue::Array(e.paths.iter().map(|p| CborValue::text(p.as_str())).collect()),
                );
                m.insert(2, CborValue::Bool(e.hub_overflow));
                m.into_value()
            })
            .collect();
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(u64::from(self.schema_ver)));
        root.insert(1, CborValue::Array(arr));
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let schema_ver = u16::try_from(r.take_req(0).map_err(DerivedError::CorruptData)?.as_u64()?)
            .map_err(|_| DerivedError::CorruptData("RefTokenBucket schema_ver overflow".into()))?;
        let CborValue::Array(arr) = r.take_req(1).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "RefTokenBucket.entries must be CBOR array".into(),
            ));
        };
        let mut entries = Vec::with_capacity(arr.len());
        for item in arr {
            let mut er = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let token = decode_text(er.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let paths = decode_str_vec(er.take_req(1).map_err(DerivedError::CorruptData)?)?;
            let hub_overflow = decode_bool(er.take_req(2).map_err(DerivedError::CorruptData)?)?;
            entries.push(RefTokenEntry {
                token,
                paths,
                hub_overflow,
            });
        }
        Ok(Self {
            schema_ver,
            entries,
        })
    }
}

/// `0x04 | main_seq_u64_be(8)`: incremental landing delta.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphLandingDelta {
    pub main_seq: u64,
    pub upserted_paths: Vec<FileGraphEntry>,
    pub removed_paths: Vec<String>,
    pub manifest_changed: bool,
    pub touched_blob_ids: Vec<ObjectId>,
}

impl GraphLandingDelta {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(self.main_seq));
        root.insert(
            1,
            CborValue::Array(
                self.upserted_paths
                    .iter()
                    .map(FileGraphEntry::to_cbor_value)
                    .collect(),
            ),
        );
        root.insert(
            2,
            CborValue::Array(
                self.removed_paths
                    .iter()
                    .map(|p| CborValue::text(p.as_str()))
                    .collect(),
            ),
        );
        root.insert(3, CborValue::Bool(self.manifest_changed));
        root.insert(
            4,
            CborValue::Array(
                self.touched_blob_ids
                    .iter()
                    .map(|id| CborValue::bytes(id.as_bytes().as_slice()))
                    .collect(),
            ),
        );
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let main_seq = r.take_req(0).map_err(DerivedError::CorruptData)?.as_u64()?;
        let CborValue::Array(raw_ups) = r.take_req(1).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "GraphLandingDelta.upserted_paths must be CBOR array".into(),
            ));
        };
        let mut upserted_paths = Vec::with_capacity(raw_ups.len());
        for item in raw_ups {
            upserted_paths.push(FileGraphEntry::from_cbor_value(item)?);
        }
        let removed_paths = decode_str_vec(r.take_req(2).map_err(DerivedError::CorruptData)?)?;
        let manifest_changed = decode_bool(r.take_req(3).map_err(DerivedError::CorruptData)?)?;
        let CborValue::Array(raw_bids) = r.take_req(4).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "GraphLandingDelta.touched_blob_ids must be CBOR array".into(),
            ));
        };
        let mut touched_blob_ids = Vec::with_capacity(raw_bids.len());
        for b in raw_bids {
            touched_blob_ids.push(decode_oid(b)?);
        }
        Ok(Self {
            main_seq,
            upserted_paths,
            removed_paths,
            manifest_changed,
            touched_blob_ids,
        })
    }
}

/// Directory language breakdown entry inside [`DirLanguageCensus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirLanguageCensusEntry {
    pub dir: String,
    pub primary_lang: String,
    pub file_count: u64,
    pub lang_counts: BTreeMap<String, u64>,
}

/// Repository directory language census (surfaces non-manifest dirs like `apps/`, `web/`, `ide/`, `test/`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirLanguageCensus {
    pub entries: Vec<DirLanguageCensusEntry>,
    pub total_files: u64,
}

impl DirLanguageCensus {
    fn to_cbor_value(&self) -> CborValue {
        let arr = self
            .entries
            .iter()
            .map(|e| {
                let lc = e
                    .lang_counts
                    .iter()
                    .map(|(k, &v)| {
                        CborValue::Array(vec![CborValue::text(k.as_str()), CborValue::uint(v)])
                    })
                    .collect();
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::text(e.dir.as_str()));
                m.insert(1, CborValue::text(e.primary_lang.as_str()));
                m.insert(2, CborValue::uint(e.file_count));
                m.insert(3, CborValue::Array(lc));
                m.into_value()
            })
            .collect();
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::Array(arr));
        root.insert(1, CborValue::uint(self.total_files));
        root.into_value()
    }

    fn from_cbor_value(val: &CborValue) -> Result<Self, DerivedError> {
        let mut r =
            IntMapReader::from_value(val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let CborValue::Array(raw) = r.take_req(0).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "DirLanguageCensus.entries must be CBOR array".into(),
            ));
        };
        let mut entries = Vec::with_capacity(raw.len());
        for item in raw {
            let mut er = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let dir = decode_text(er.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let primary_lang = decode_text(er.take_req(1).map_err(DerivedError::CorruptData)?)?;
            let file_count = er.take_req(2).map_err(DerivedError::CorruptData)?.as_u64()?;
            let CborValue::Array(raw_lc) = er.take_req(3).map_err(DerivedError::CorruptData)?
            else {
                return Err(DerivedError::CorruptData(
                    "DirLanguageCensusEntry.lang_counts must be CBOR array".into(),
                ));
            };
            let mut lang_counts = BTreeMap::new();
            for pair in raw_lc {
                if let CborValue::Array(p) = pair
                    && p.len() == 2
                {
                    let k = decode_text(&p[0])?;
                    let v = p[1].as_u64()?;
                    lang_counts.insert(k, v);
                }
            }
            entries.push(DirLanguageCensusEntry {
                dir,
                primary_lang,
                file_count,
                lang_counts,
            });
        }
        let total_files = r.take_req(1).map_err(DerivedError::CorruptData)?.as_u64()?;
        Ok(Self {
            entries,
            total_files,
        })
    }

    /// Build a [`DirLanguageCensus`] from a set of visible file paths grouped up to `max_depth` segments.
    #[must_use]
    pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a str>, max_depth: usize) -> Self {
        let depth = max_depth.clamp(1, MAX_TRAVERSAL_DEPTH);
        let mut by_dir: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        let mut total_files = 0u64;

        for path in paths {
            if path_in_skip_dir(path) {
                continue;
            }
            total_files += 1;
            let dir_key = dir_bucket_key(path, depth);
            let lang = detect_census_language(path);
            *by_dir
                .entry(dir_key)
                .or_default()
                .entry(lang.to_owned())
                .or_insert(0) += 1;
        }

        let mut entries = Vec::with_capacity(by_dir.len());
        for (dir, lang_counts) in by_dir {
            let file_count: u64 = lang_counts.values().sum();
            let primary_lang = lang_counts
                .iter()
                .max_by(|(la, ca), (lb, cb)| ca.cmp(cb).then_with(|| lb.cmp(la)))
                .map(|(l, _)| l.clone())
                .unwrap_or_else(|| "other".to_owned());
            entries.push(DirLanguageCensusEntry {
                dir,
                primary_lang,
                file_count,
                lang_counts,
            });
        }
        Self {
            entries,
            total_files,
        }
    }
}

fn dir_bucket_key(path: &str, max_depth: usize) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= 1 {
        return String::new();
    }
    let dir_parts = &parts[..parts.len() - 1];
    let take = dir_parts.len().min(max_depth);
    dir_parts[..take].join("/")
}

fn detect_census_language(path: &str) -> &'static str {
    let lang = LangId::from_path(path);
    if lang != LangId::Unknown {
        return lang.as_str();
    }
    let file = path.rsplit('/').next().unwrap_or(path);
    if matches!(file, "Makefile" | "GNUmakefile") {
        return "make";
    }
    let Some((_, ext)) = file.rsplit_once('.') else {
        return "other";
    };
    match ext.to_ascii_lowercase().as_str() {
        "sh" | "bash" | "zsh" => "shell",
        "toml" => "toml",
        "json" => "json",
        "yaml" | "yml" => "yaml",
        "md" => "markdown",
        "html" | "htm" => "html",
        "css" | "scss" => "css",
        "sql" => "sql",
        "proto" => "protobuf",
        "ex" | "exs" => "elixir",
        "rb" => "ruby",
        "java" => "java",
        "kt" | "kts" => "kotlin",
        "swift" => "swift",
        "zig" => "zig",
        _ => "other",
    }
}

/// `0x05 | manifest_tree_hash(32)`: cached snapshot fusing `PackageGraph`, `OwnersMap`,
/// `Vec<CheckSpec>`, and `DirLanguageCensus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgOwnersSnapshot {
    pub schema_ver: u16,
    pub manifest_tree_hash: ObjectId,
    pub pkg_graph: PackageGraph,
    pub owners_map: OwnersMap,
    pub checks: Vec<CheckSpec>,
    pub dir_census: DirLanguageCensus,
    /// Sorted deduplicated `ObjectId`s of manifests, lockfiles, `OWNERS`, configs, and checks
    /// embedded in this snapshot (used for exact cryptographic purge scrubbing).
    pub manifest_blob_ids: Vec<ObjectId>,
}

impl PkgOwnersSnapshot {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let checks_arr = self.checks.iter().map(encode_check_spec).collect();
        let bids_arr = self
            .manifest_blob_ids
            .iter()
            .map(|id| CborValue::bytes(id.as_bytes().as_slice()))
            .collect();
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(u64::from(self.schema_ver)));
        root.insert(
            1,
            CborValue::bytes(self.manifest_tree_hash.as_bytes().as_slice()),
        );
        root.insert(2, CborValue::bytes(self.pkg_graph.to_cbor_bytes()?));
        root.insert(3, CborValue::bytes(self.owners_map.to_cbor_bytes()?));
        root.insert(4, CborValue::Array(checks_arr));
        root.insert(5, self.dir_census.to_cbor_value());
        root.insert(6, CborValue::Array(bids_arr));
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let schema_ver = u16::try_from(r.take_req(0).map_err(DerivedError::CorruptData)?.as_u64()?)
            .map_err(|_| {
                DerivedError::CorruptData("PkgOwnersSnapshot schema_ver overflow".into())
            })?;
        let manifest_tree_hash = decode_oid(r.take_req(1).map_err(DerivedError::CorruptData)?)?;
        let pg_bytes = match r.take_req(2).map_err(DerivedError::CorruptData)? {
            CborValue::Bytes(b) => b,
            _ => {
                return Err(DerivedError::CorruptData(
                    "PkgOwnersSnapshot.pkg_graph must be bstr".into(),
                ));
            }
        };
        let pkg_graph = PackageGraph::from_cbor_bytes(pg_bytes)?;
        let om_bytes = match r.take_req(3).map_err(DerivedError::CorruptData)? {
            CborValue::Bytes(b) => b,
            _ => {
                return Err(DerivedError::CorruptData(
                    "PkgOwnersSnapshot.owners_map must be bstr".into(),
                ));
            }
        };
        let owners_map = OwnersMap::from_cbor_bytes(om_bytes)?;
        let CborValue::Array(raw_checks) = r.take_req(4).map_err(DerivedError::CorruptData)?
        else {
            return Err(DerivedError::CorruptData(
                "PkgOwnersSnapshot.checks must be CBOR array".into(),
            ));
        };
        let mut checks = Vec::with_capacity(raw_checks.len());
        for ci in raw_checks {
            checks.push(decode_check_spec(ci)?);
        }
        let dir_census =
            DirLanguageCensus::from_cbor_value(r.take_req(5).map_err(DerivedError::CorruptData)?)?;
        let CborValue::Array(raw_bids) = r.take_req(6).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "PkgOwnersSnapshot.manifest_blob_ids must be CBOR array".into(),
            ));
        };
        let mut manifest_blob_ids = Vec::with_capacity(raw_bids.len());
        for bi in raw_bids {
            manifest_blob_ids.push(decode_oid(bi)?);
        }
        Ok(Self {
            schema_ver,
            manifest_tree_hash,
            pkg_graph,
            owners_map,
            checks,
            dir_census,
            manifest_blob_ids,
        })
    }
}

fn encode_check_spec(c: &CheckSpec) -> CborValue {
    let kind_str = match c.kind {
        ActionKind::Build => "build",
        ActionKind::Test => "test",
        ActionKind::DepFetch => "dep_fetch",
        ActionKind::Lint => "lint",
    };
    let mut m = IntKeyMap::new();
    m.insert(0, CborValue::text(c.name.as_str()));
    m.insert(1, CborValue::text(kind_str));
    m.insert(
        2,
        CborValue::Array(c.cmd.iter().map(|s| CborValue::text(s.as_str())).collect()),
    );
    m.insert(
        3,
        CborValue::Array(c.inputs.iter().map(|s| CborValue::text(s.as_str())).collect()),
    );
    m.insert(4, CborValue::text(c.package_adapter.as_str()));
    m.insert(
        5,
        CborValue::Array(c.outputs.iter().map(|s| CborValue::text(s.as_str())).collect()),
    );
    m.insert(
        6,
        CborValue::Array(
            c.env_allow
                .iter()
                .map(|s| CborValue::text(s.as_str()))
                .collect(),
        ),
    );
    m.insert(7, CborValue::uint(c.timeout_secs));
    m.into_value()
}

fn decode_check_spec(val: &CborValue) -> Result<CheckSpec, DerivedError> {
    let mut r =
        IntMapReader::from_value(val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
    let name = decode_text(r.take_req(0).map_err(DerivedError::CorruptData)?)?;
    let kind_s = decode_text(r.take_req(1).map_err(DerivedError::CorruptData)?)?;
    let kind = match kind_s.as_str() {
        "build" => ActionKind::Build,
        "test" => ActionKind::Test,
        "dep_fetch" => ActionKind::DepFetch,
        "lint" => ActionKind::Lint,
        other => {
            return Err(DerivedError::CorruptData(format!(
                "invalid CheckSpec kind `{other}`"
            )));
        }
    };
    let cmd = decode_str_vec(r.take_req(2).map_err(DerivedError::CorruptData)?)?;
    let inputs = decode_str_vec(r.take_req(3).map_err(DerivedError::CorruptData)?)?;
    let adapter_s = decode_text(r.take_req(4).map_err(DerivedError::CorruptData)?)?;
    let package_adapter = PackageAdapter::parse_str(&adapter_s)?;
    let outputs = decode_str_vec(r.take_req(5).map_err(DerivedError::CorruptData)?)?;
    let env_allow = decode_str_vec(r.take_req(6).map_err(DerivedError::CorruptData)?)?;
    let timeout_secs = r.take_req(7).map_err(DerivedError::CorruptData)?.as_u64()?;
    Ok(CheckSpec {
        name,
        kind,
        cmd,
        inputs,
        package_adapter,
        outputs,
        env_allow,
        timeout_secs,
    })
}

/// `0x07`: repository code-graph checkpoint watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphMeta {
    pub latest_ckpt_seq: u64,
    pub ckpt_interval: u64,
    pub total_indexed_files: u64,
}

impl Default for GraphMeta {
    fn default() -> Self {
        Self {
            latest_ckpt_seq: 0,
            ckpt_interval: CODE_GRAPH_CHECKPOINT_INTERVAL,
            total_indexed_files: 0,
        }
    }
}

impl GraphMeta {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(self.latest_ckpt_seq));
        root.insert(1, CborValue::uint(self.ckpt_interval));
        root.insert(2, CborValue::uint(self.total_indexed_files));
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let latest_ckpt_seq = r.take_req(0).map_err(DerivedError::CorruptData)?.as_u64()?;
        let ckpt_interval = r.take_req(1).map_err(DerivedError::CorruptData)?.as_u64()?;
        let total_indexed_files = r.take_req(2).map_err(DerivedError::CorruptData)?.as_u64()?;
        Ok(Self {
            latest_ckpt_seq,
            ckpt_interval,
            total_indexed_files,
        })
    }
}

/// Compute `manifest_tree_hash = blake3` over canonical sorted `(path, blob_id)` of all manifest,
/// lockfile, `OWNERS`, `.wot/config.toml`, `.wot/checks/*.toml` entries + sorted directory file counts.
#[must_use]
pub fn compute_manifest_tree_hash(
    manifest_entries: &BTreeMap<String, ObjectId>,
    dir_counts: &BTreeMap<String, u64>,
) -> ObjectId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wot.pkg_owners_snapshot.v1\0");
    for (p, oid) in manifest_entries {
        hasher.update(&(p.len() as u32).to_be_bytes());
        hasher.update(p.as_bytes());
        hasher.update(oid.as_bytes());
    }
    hasher.update(b"\0dirs\0");
    for (dir, count) in dir_counts {
        hasher.update(&(dir.len() as u32).to_be_bytes());
        hasher.update(dir.as_bytes());
        hasher.update(&count.to_be_bytes());
    }
    let digest = hasher.finalize();
    ObjectId::from_slice(digest.as_bytes()).expect("32 bytes")
}

/// True if `path` is a manifest, lockfile, `OWNERS`, `.wot/config.toml`, or `.wot/checks/*.toml`.
#[must_use]
pub fn is_snapshot_input_path(path: &str) -> bool {
    is_manifest_or_lockfile_path(path.as_bytes())
        || is_owners_or_config_path(path.as_bytes())
        || is_check_toml_path(path)
}

#[must_use]
fn is_check_toml_path(path: &str) -> bool {
    path.starts_with(".wot/checks/") && path.ends_with(".toml")
}

/// Read the latest persisted `main@tip` `PkgOwnersSnapshot` via the `0x08 -> 0x05` pointer, if present.
pub fn read_latest_pkg_owners_snapshot(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Option<PkgOwnersSnapshot>, DerivedError> {
    let Some(ptr_bytes) = store.kv_get(
        KvPartition::Derived,
        &latest_pkg_owners_snapshot_key(repo),
    )?
    else {
        return Ok(None);
    };
    let Ok(manifest_tree_hash) = ObjectId::from_slice(&ptr_bytes) else {
        return Ok(None);
    };
    let Some(raw) = store.kv_get(
        KvPartition::Derived,
        &pkg_owners_snapshot_key(repo, &manifest_tree_hash),
    )?
    else {
        return Ok(None);
    };
    let snap = PkgOwnersSnapshot::from_cbor_bytes(&raw)?;
    if snap.schema_ver != CODE_GRAPH_SCHEMA_VER {
        return Ok(None);
    }
    Ok(Some(snap))
}

/// Load a warm `PkgOwnersSnapshot` from `0x05 | manifest_tree_hash` or build it from
/// `(base_tree, overlay)`. Never writes to `store` when `read_only == true` or `overlay` is non-empty.
pub fn load_or_build_pkg_owners_snapshot(
    store: &dyn StoreBackend,
    repo: &str,
    base_tree: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    read_only: bool,
) -> Result<PkgOwnersSnapshot, DerivedError> {
    load_or_build_pkg_owners_snapshot_inner(store, repo, base_tree, overlay, read_only, false)
}

/// Strict variant of [`load_or_build_pkg_owners_snapshot`] that fails closed with
/// [`DerivedError::ConfigParse`] if any `OWNERS`, `.wot/config.toml`, manifest/lockfile, or
/// `.wot/checks/*.toml` file is malformed.
pub fn load_or_build_pkg_owners_snapshot_strict(
    store: &dyn StoreBackend,
    repo: &str,
    base_tree: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    read_only: bool,
) -> Result<PkgOwnersSnapshot, DerivedError> {
    load_or_build_pkg_owners_snapshot_inner(store, repo, base_tree, overlay, read_only, true)
}

fn load_or_build_pkg_owners_snapshot_inner(
    store: &dyn StoreBackend,
    repo: &str,
    base_tree: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    read_only: bool,
    strict: bool,
) -> Result<PkgOwnersSnapshot, DerivedError> {
    // Collect tree file inventory `(path -> blob_id)` + `.wot/checks/*.toml` + `.wot/config.toml`.
    let mut all_files: BTreeMap<String, EffectiveFile> = BTreeMap::new();
    if let Some(tid) = base_tree {
        collect_effective_tree_files(store, tid, "", &mut all_files)?;
    }
    apply_overlay_to_effective_files(&mut all_files, overlay);

    let (manifest_entries, dir_counts) = compute_manifest_and_dir_summary(&all_files);
    let manifest_tree_hash = compute_manifest_tree_hash(&manifest_entries, &dir_counts);

    // Fast path: warm `0x05 | manifest_tree_hash` cache hit (persisted only when 100% parse-clean)!
    let key = pkg_owners_snapshot_key(repo, &manifest_tree_hash);
    if let Some(raw) = store.kv_get(KvPartition::Derived, &key)?
        && let Ok(snap) = PkgOwnersSnapshot::from_cbor_bytes(&raw)
        && snap.schema_ver == CODE_GRAPH_SCHEMA_VER
    {
        return Ok(snap);
    }

    let (snap, clean_parse) = build_pkg_owners_snapshot_from_effective(
        store,
        &all_files,
        manifest_tree_hash,
        &manifest_entries,
        strict,
        strict,
    )?;

    if !read_only && overlay.is_empty() && clean_parse {
        let mut batch = WriteBatch::new();
        batch.put(KvPartition::Derived, key, snap.to_cbor_bytes()?);
        store.kv_write_batch(batch)?;
    }
    Ok(snap)
}

#[derive(Debug, Clone)]
enum EffectiveFile {
    Blob(ObjectId),
    Inline { bytes: Vec<u8>, pseudo_id: ObjectId },
}

impl EffectiveFile {
    fn id(&self) -> ObjectId {
        match self {
            Self::Blob(id) => *id,
            Self::Inline { pseudo_id, .. } => *pseudo_id,
        }
    }

    fn read_bytes(&self, store: &dyn StoreBackend) -> Result<Option<Vec<u8>>, DerivedError> {
        match self {
            Self::Blob(id) => read_raw_blob_opt(store, id),
            Self::Inline { bytes, .. } => Ok(Some(bytes.clone())),
        }
    }

    fn read_utf8(&self, store: &dyn StoreBackend) -> Result<Option<String>, DerivedError> {
        match self {
            Self::Blob(id) => read_utf8_blob_opt(store, id),
            Self::Inline { bytes, .. } => Ok(std::str::from_utf8(bytes).ok().map(str::to_owned)),
        }
    }
}

fn collect_effective_tree_files(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, EffectiveFile>,
) -> Result<(), DerivedError> {
    let obj = match store.get_model_object(tree_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_) | StoreError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Ok(());
    };
    for e in tree.entries {
        let Ok(name) = std::str::from_utf8(&e.name) else {
            continue;
        };
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        // Allow `.wot` subtree ONLY for `.wot/config.toml` and `.wot/checks/*.toml`.
        if is_skip_dir_name(name) && !(prefix.is_empty() && name == ".wot") {
            continue;
        }
        match (e.kind, e.id) {
            (EntryKind::Tree, EntryId::Wot(sub)) => {
                collect_effective_tree_files(store, &sub, &full, out)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(bid)) => {
                if full.starts_with(".wot/")
                    && full != ".wot/config.toml"
                    && !is_check_toml_path(&full)
                {
                    continue;
                }
                out.insert(full, EffectiveFile::Blob(bid));
            }
            _ => {}
        }
    }
    Ok(())
}

fn apply_overlay_to_effective_files(
    files: &mut BTreeMap<String, EffectiveFile>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
) {
    for (path, ov) in overlay {
        match ov {
            None => {
                files.remove(path);
            }
            Some(WsOverlayFile::Blob { blob_id, .. }) => {
                files.insert(path.clone(), EffectiveFile::Blob(*blob_id));
            }
            Some(WsOverlayFile::Inline { bytes, .. }) => {
                let pseudo_id = ObjectId::hash_bytes(bytes);
                files.insert(
                    path.clone(),
                    EffectiveFile::Inline {
                        bytes: bytes.clone(),
                        pseudo_id,
                    },
                );
            }
        }
    }
}

fn compute_manifest_and_dir_summary(
    all_files: &BTreeMap<String, EffectiveFile>,
) -> (BTreeMap<String, ObjectId>, BTreeMap<String, u64>) {
    let mut manifest_entries = BTreeMap::new();
    let mut dir_counts = BTreeMap::new();
    for (path, ef) in all_files {
        if is_snapshot_input_path(path) {
            manifest_entries.insert(path.clone(), ef.id());
        }
        if !path.starts_with(".wot/") && !path_in_skip_dir(path) {
            let dk = dir_bucket_key(path, DEFAULT_MAP_DEPTH);
            *dir_counts.entry(dk).or_insert(0) += 1;
        }
    }
    (manifest_entries, dir_counts)
}

fn build_pkg_owners_snapshot_from_effective(
    store: &dyn StoreBackend,
    all_files: &BTreeMap<String, EffectiveFile>,
    manifest_tree_hash: ObjectId,
    manifest_entries: &BTreeMap<String, ObjectId>,
    strict_manifests_and_owners: bool,
    strict_checks: bool,
) -> Result<(PkgOwnersSnapshot, bool), DerivedError> {
    let mut manifest_texts = BTreeMap::new();
    let mut owners_texts = BTreeMap::new();
    let mut checks = Vec::new();
    let mut manifest_blob_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut clean_parse = true;

    for (path, oid) in manifest_entries {
        manifest_blob_ids.insert(*oid);
        let Some(ef) = all_files.get(path) else {
            continue;
        };
        let Some(text) = ef.read_utf8(store)? else {
            continue;
        };
        if is_manifest_or_lockfile_path(path.as_bytes()) {
            manifest_texts.insert(path.clone(), text.clone());
        }
        if is_owners_or_config_path(path.as_bytes()) {
            owners_texts.insert(path.clone(), text.clone());
        }
        if is_check_toml_path(path) {
            match parse_check_toml(&text) {
                Ok(spec) => checks.push(spec),
                Err(e) if strict_checks => return Err(e),
                Err(_) => clean_parse = false,
            }
        }
    }
    checks.sort_by(|a, b| a.name.cmp(&b.name));

    let pkg_graph = match PackageGraph::build_from_file_map(&manifest_texts) {
        Ok(pg) => pg,
        Err(e) if strict_manifests_and_owners => return Err(e),
        Err(_) => {
            clean_parse = false;
            PackageGraph::default()
        }
    };
    let owners_map = match OwnersMap::build_from_file_map(&owners_texts) {
        Ok(om) => om,
        Err(e) if strict_manifests_and_owners => return Err(e),
        Err(_) => {
            clean_parse = false;
            OwnersMap::default()
        }
    };

    let non_wot_paths = all_files
        .keys()
        .filter(|p| !p.starts_with(".wot/") && !path_in_skip_dir(p))
        .map(String::as_str);
    let dir_census = DirLanguageCensus::from_paths(non_wot_paths, DEFAULT_MAP_DEPTH);

    Ok((
        PkgOwnersSnapshot {
            schema_ver: CODE_GRAPH_SCHEMA_VER,
            manifest_tree_hash,
            pkg_graph,
            owners_map,
            checks,
            dir_census,
            manifest_blob_ids: manifest_blob_ids.into_iter().collect(),
        },
        clean_parse,
    ))
}

// ── Repository Architecture Map (`build_repo_map`) ──────────────────────────

/// Detail verbosity for [`build_repo_map`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapDetail {
    #[default]
    Brief,
    Standard,
    Full,
}

impl MapDetail {
    pub fn parse_str(s: &str) -> Result<Self, DerivedError> {
        match s.to_ascii_lowercase().as_str() {
            "brief" => Ok(Self::Brief),
            "standard" => Ok(Self::Standard),
            "full" => Ok(Self::Full),
            other => Err(DerivedError::ConfigParse(format!(
                "invalid map detail `{other}`, expected `brief`, `standard`, or `full`"
            ))),
        }
    }
}

/// Options for [`build_repo_map`].
#[derive(Debug, Clone)]
pub struct RepoMapOptions {
    pub paths: Vec<String>,
    pub depth: usize,
    pub detail: MapDetail,
    pub budget_tokens: usize,
    pub compare_tree: Option<ObjectId>,
    pub refresh: bool,
}

impl Default for RepoMapOptions {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            depth: DEFAULT_MAP_DEPTH,
            detail: MapDetail::Brief,
            budget_tokens: DEFAULT_BUDGET_TOKENS,
            compare_tree: None,
            refresh: false,
        }
    }
}

/// Package summary entry returned by [`build_repo_map`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapPackageSummary {
    pub id: String,
    pub name: String,
    pub adapter: PackageAdapter,
    pub dir: String,
    pub manifest_path: String,
    pub workspace_deps: Vec<String>,
    pub reverse_dep_count: usize,
    pub file_count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exports: Vec<String>,
}

/// High fan-in architecture hub returned by [`build_repo_map`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapHubEntry {
    pub path: String,
    pub name: String,
    pub kind: SymbolKind,
    pub line: u32,
    pub in_degree: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Ownership rule summary returned by [`build_repo_map`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapOwnersSummary {
    pub dir: String,
    pub owners: Vec<String>,
    pub inherit: bool,
}

/// Check summary returned by [`build_repo_map`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapCheckSummary {
    pub name: String,
    pub kind: String,
    pub package_adapter: PackageAdapter,
    pub inputs: Vec<String>,
}

/// Structural diff when `--compare <REVSET>` is passed to `build_repo_map`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapStructuralDiff {
    pub added_packages: Vec<String>,
    pub removed_packages: Vec<String>,
    pub changed_packages: Vec<String>,
    pub added_dirs: Vec<String>,
    pub removed_dirs: Vec<String>,
    pub added_owners: Vec<String>,
    pub removed_owners: Vec<String>,
    pub added_checks: Vec<String>,
    pub removed_checks: Vec<String>,
    pub added_hubs: Vec<String>,
    pub removed_hubs: Vec<String>,
}

/// Full structured architecture map returned by [`build_repo_map`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoMapResult {
    pub index_tier: String,
    pub graph_indexed: bool,
    pub total_files: u64,
    pub packages: Vec<MapPackageSummary>,
    pub directories: Vec<DirLanguageCensusEntry>,
    pub hubs: Vec<MapHubEntry>,
    pub owners: Vec<MapOwnersSummary>,
    pub checks: Vec<MapCheckSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compare: Option<MapStructuralDiff>,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation_reason: Option<String>,
    pub tokens_approx: usize,
}

/// Compute a structured repository architecture map (`wot inspect --map`).
///
/// - Enforces `can_see(path)` BEFORE counting, ranking, or returning packages, directories, hubs,
///   owners, or checks.
/// - Uses the warm `0x05 | manifest_tree_hash` `PkgOwnersSnapshot` fast path on `--detail brief`
///   without scanning full-tree file shards.
/// - Cold unindexed repos return `PackageGraph + DirLanguageCensus` immediately with
///   `index_tier: "pkg_graph"`, `graph_indexed: false` unless `opts.refresh` is requested.
/// - Never mutates `store` when `read_only == true` or `overlay` is non-empty.
pub fn build_repo_map(
    store: &dyn StoreBackend,
    repo: &str,
    base_tree: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    can_see: Option<&dyn Fn(&str) -> bool>,
    read_only: bool,
    opts: &RepoMapOptions,
) -> Result<RepoMapResult, DerivedError> {
    if opts.depth == 0 || opts.depth > MAX_TRAVERSAL_DEPTH {
        return Err(DerivedError::LimitExceeded(format!(
            "depth {} out of bounds (allowed 1..={MAX_TRAVERSAL_DEPTH})",
            opts.depth
        )));
    }
    let budget_tokens = opts.budget_tokens.clamp(128, HARD_MAX_BUDGET_TOKENS);
    let path_filter = compile_path_filter(&opts.paths)?;

    // Collect effective files and filter through `can_see` BEFORE any counting/ranking.
    let mut all_files: BTreeMap<String, EffectiveFile> = BTreeMap::new();
    if let Some(tid) = base_tree {
        collect_effective_tree_files(store, tid, "", &mut all_files)?;
    }
    apply_overlay_to_effective_files(&mut all_files, overlay);

    let (manifest_entries, dir_counts) = compute_manifest_and_dir_summary(&all_files);
    let manifest_tree_hash = compute_manifest_tree_hash(&manifest_entries, &dir_counts);

    let snap_key = pkg_owners_snapshot_key(repo, &manifest_tree_hash);
    let snapshot = if let Some(raw) = store.kv_get(KvPartition::Derived, &snap_key)?
        && let Ok(s) = PkgOwnersSnapshot::from_cbor_bytes(&raw)
        && s.schema_ver == CODE_GRAPH_SCHEMA_VER
    {
        s
    } else {
        let (built, clean_parse) = build_pkg_owners_snapshot_from_effective(
            store,
            &all_files,
            manifest_tree_hash,
            &manifest_entries,
            false,
            false,
        )?;
        if !read_only && overlay.is_empty() && can_see.is_none() && clean_parse {
            let mut batch = WriteBatch::new();
            batch.put(KvPartition::Derived, snap_key, built.to_cbor_bytes()?);
            store.kv_write_batch(batch)?;
        }
        built
    };

    // Visible files ONLY (pre-counting ACL invariant).
    let visible_files: BTreeMap<String, &EffectiveFile> = all_files
        .iter()
        .filter(|(p, _)| {
            !p.starts_with(".wot/")
                && !path_in_skip_dir(p)
                && can_see.is_none_or(|pred| pred(p))
                && path_matches_filter(p, path_filter.as_ref())
        })
        .map(|(p, ef)| (p.clone(), ef))
        .collect();

    let total_files = visible_files.len() as u64;

    // Directory census over ACL-visible & path-filtered files at `opts.depth`.
    let dir_census =
        DirLanguageCensus::from_paths(visible_files.keys().map(String::as_str), opts.depth);

    // Filter packages through `can_see` and `path_filter` BEFORE counting reverse deps or files.
    let visible_pkg_ids: BTreeSet<String> = snapshot
        .pkg_graph
        .packages
        .iter()
        .filter(|(_, pkg)| {
            can_see.is_none_or(|pred| pred(&pkg.manifest_path))
                && path_matches_filter(&pkg.manifest_path, path_filter.as_ref())
        })
        .map(|(id, _)| id.clone())
        .collect();

    let mut rev_counts: BTreeMap<String, usize> = BTreeMap::new();
    for pid in &visible_pkg_ids {
        if let Some(pkg) = snapshot.pkg_graph.packages.get(pid) {
            for dep in &pkg.workspace_deps {
                if visible_pkg_ids.contains(dep) {
                    *rev_counts.entry(dep.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    let mut pkg_file_counts: BTreeMap<String, u64> = BTreeMap::new();
    for path in visible_files.keys() {
        if let Some(pid) = tightest_package_for_path(&snapshot.pkg_graph, path)
            && visible_pkg_ids.contains(&pid)
        {
            *pkg_file_counts.entry(pid).or_insert(0) += 1;
        }
    }

    // Check if `kind = 8` code graph is indexed (either `0x07` GraphMeta or `0x04` deltas).
    let graph_meta = read_graph_meta(store, repo)?;
    let has_deltas = !store
        .kv_prefix_scan(KvPartition::Derived, &derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x04]))?
        .is_empty();
    let mut graph_indexed = graph_meta.is_some() || has_deltas;

    // If `opts.refresh` and write-enabled, seed a snapshot/checkpoint for the visible tree.
    if opts.refresh
        && !read_only
        && overlay.is_empty()
        && can_see.is_none()
        && !graph_indexed
        && let Some(tid) = base_tree
    {
        backfill_code_graph_checkpoint(store, repo, 0, tid)?;
        graph_indexed = true;
    }

    let mut index_tier = if graph_indexed {
        "ast".to_owned()
    } else {
        "pkg_graph".to_owned()
    };

    // Check if any `ScipExtShard` rows (`0x06`) exist for this repo.
    if graph_indexed
        && !store
            .kv_prefix_scan(
                KvPartition::Derived,
                &derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x06]),
            )?
            .is_empty()
    {
        index_tier = "ast+scip".to_owned();
    }

    // Compute architecture hubs (and package exports for Standard/Full) when graph is indexed or refresh requested.
    let mut hubs: Vec<MapHubEntry> = Vec::new();
    let mut pkg_exports: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if graph_indexed || opts.refresh || opts.detail != MapDetail::Brief {
        let (fg_map, _timed_out) = load_visible_file_graph_entries(
            store,
            repo,
            &visible_files,
            graph_meta.map(|m| m.latest_ckpt_seq),
            overlay,
            graph_indexed || opts.refresh,
            &[],
            Instant::now() + Duration::from_millis(DEFAULT_DEADLINE_MS),
        )?;
        if !fg_map.is_empty() {
            if !graph_indexed {
                index_tier = "ast".to_owned();
            }
            // Count visible incoming references per exported definition token (`in_degree`).
            let mut token_in_files: BTreeMap<&str, usize> = BTreeMap::new();
            for entry in fg_map.values() {
                for tok in &entry.fragment.ref_tokens {
                    *token_in_files.entry(tok.as_str()).or_insert(0) += 1;
                }
            }
            let mut candidate_hubs: Vec<MapHubEntry> = Vec::new();
            for (path, entry) in &fg_map {
                let pkg_id = tightest_package_for_path(&snapshot.pkg_graph, path);
                for def in &entry.fragment.defs {
                    if matches!(def.vis, crate::lang_scan::Visibility::Public) {
                        if opts.detail != MapDetail::Brief
                            && let Some(ref pid) = pkg_id
                        {
                            let list = pkg_exports.entry(pid.clone()).or_default();
                            if list.len() < 16 {
                                list.push(def.name.clone());
                            }
                        }
                        let raw_deg = token_in_files.get(def.name.as_str()).copied().unwrap_or(0);
                        // Subtract self-file mention if present in own `ref_tokens`.
                        let self_hit = usize::from(
                            entry
                                .fragment
                                .ref_tokens
                                .binary_search(&def.name)
                                .is_ok(),
                        );
                        let in_deg = raw_deg.saturating_sub(self_hit);
                        if in_deg > 0 {
                            let signature = if opts.detail == MapDetail::Full {
                                visible_files
                                    .get(path)
                                    .and_then(|ef| ef.read_bytes(store).ok().flatten())
                                    .and_then(|b| {
                                        hydrate_signature_span(
                                            &b,
                                            def.sig_start_byte,
                                            def.sig_end_byte,
                                        )
                                    })
                            } else {
                                None
                            };
                            candidate_hubs.push(MapHubEntry {
                                path: path.clone(),
                                name: def.name.clone(),
                                kind: def.kind,
                                line: def.start_line,
                                in_degree: in_deg,
                                signature,
                            });
                        }
                    }
                }
            }
            candidate_hubs.sort_by(|a, b| {
                b.in_degree
                    .cmp(&a.in_degree)
                    .then_with(|| a.path.cmp(&b.path))
                    .then_with(|| a.line.cmp(&b.line))
                    .then_with(|| a.name.cmp(&b.name))
            });
            let hub_cap = match opts.detail {
                MapDetail::Brief => 10,
                MapDetail::Standard => 25,
                MapDetail::Full => 50,
            };
            candidate_hubs.truncate(hub_cap);
            hubs = candidate_hubs;
        }
    }

    let mut packages: Vec<MapPackageSummary> = Vec::with_capacity(visible_pkg_ids.len());
    for pid in &visible_pkg_ids {
        let pkg = &snapshot.pkg_graph.packages[pid];
        let mut ws_deps: Vec<String> = pkg
            .workspace_deps
            .iter()
            .filter(|d| visible_pkg_ids.contains(*d))
            .cloned()
            .collect();
        ws_deps.sort();
        let mut exports = pkg_exports.remove(pid).unwrap_or_default();
        exports.sort();
        exports.dedup();
        packages.push(MapPackageSummary {
            id: pkg.id.clone(),
            name: pkg.name.clone(),
            adapter: pkg.adapter,
            dir: pkg.dir.clone(),
            manifest_path: pkg.manifest_path.clone(),
            workspace_deps: ws_deps,
            reverse_dep_count: rev_counts.get(pid).copied().unwrap_or(0),
            file_count: pkg_file_counts.get(pid).copied().unwrap_or(0),
            exports,
        });
    }
    packages.sort_by(|a, b| {
        b.reverse_dep_count
            .cmp(&a.reverse_dep_count)
            .then_with(|| a.id.cmp(&b.id))
    });

    // ACL-filtered OWNERS rules
    let mut owners: Vec<MapOwnersSummary> = Vec::new();
    for (dir, rule) in &snapshot.owners_map.rules_by_dir {
        let owners_path = if dir.is_empty() {
            "OWNERS".to_owned()
        } else {
            format!("{dir}/OWNERS")
        };
        if can_see.is_none_or(|pred| pred(&owners_path))
            && path_matches_filter(&owners_path, path_filter.as_ref())
        {
            owners.push(MapOwnersSummary {
                dir: dir.clone(),
                owners: rule.owners.clone(),
                inherit: rule.inherit,
            });
        }
    }

    // ACL-filtered checks
    let mut checks: Vec<MapCheckSummary> = Vec::new();
    for chk in &snapshot.checks {
        let chk_path = format!(".wot/checks/{}.toml", chk.name);
        if can_see.is_none_or(|pred| pred(&chk_path)) {
            checks.push(MapCheckSummary {
                name: chk.name.clone(),
                kind: match chk.kind {
                    ActionKind::Build => "build".to_owned(),
                    ActionKind::Test => "test".to_owned(),
                    ActionKind::DepFetch => "dep_fetch".to_owned(),
                    ActionKind::Lint => "lint".to_owned(),
                },
                package_adapter: chk.package_adapter,
                inputs: chk.inputs.clone(),
            });
        }
    }

    // Optional structural `--compare` diff
    let compare = if let Some(ref cmp_tree) = opts.compare_tree {
        let cmp_opts = RepoMapOptions {
            paths: opts.paths.clone(),
            depth: opts.depth,
            detail: MapDetail::Brief,
            budget_tokens,
            compare_tree: None,
            refresh: false,
        };
        let cmp_map = build_repo_map(
            store,
            repo,
            Some(cmp_tree),
            &BTreeMap::new(),
            can_see,
            true,
            &cmp_opts,
        )?;
        Some(diff_repo_maps(&cmp_map, &packages, &dir_census.entries, &owners, &checks, &hubs))
    } else {
        None
    };

    // Enforce deterministic token budget (`tokens_approx = serialized_len.div_ceil(4)`).
    let mut result = RepoMapResult {
        index_tier,
        graph_indexed,
        total_files,
        packages,
        directories: dir_census.entries,
        hubs,
        owners,
        checks,
        compare,
        truncated: false,
        truncation_reason: None,
        tokens_approx: 0,
    };

    trim_repo_map_to_budget(&mut result, budget_tokens);
    Ok(result)
}

fn diff_repo_maps(
    base: &RepoMapResult,
    cur_pkgs: &[MapPackageSummary],
    cur_dirs: &[DirLanguageCensusEntry],
    cur_owners: &[MapOwnersSummary],
    cur_checks: &[MapCheckSummary],
    cur_hubs: &[MapHubEntry],
) -> MapStructuralDiff {
    let base_pkgs: BTreeMap<&str, &MapPackageSummary> =
        base.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let cur_pkg_map: BTreeMap<&str, &MapPackageSummary> =
        cur_pkgs.iter().map(|p| (p.id.as_str(), p)).collect();

    let mut added_packages = Vec::new();
    let mut changed_packages = Vec::new();
    for (&id, &cp) in &cur_pkg_map {
        match base_pkgs.get(id) {
            None => added_packages.push(id.to_owned()),
            Some(bp) if bp.workspace_deps != cp.workspace_deps || bp.file_count != cp.file_count => {
                changed_packages.push(id.to_owned());
            }
            _ => {}
        }
    }
    let removed_packages: Vec<String> = base_pkgs
        .keys()
        .filter(|id| !cur_pkg_map.contains_key(*id))
        .map(|s| (*s).to_owned())
        .collect();

    let base_dirs: BTreeSet<&str> = base.directories.iter().map(|d| d.dir.as_str()).collect();
    let cur_dir_set: BTreeSet<&str> = cur_dirs.iter().map(|d| d.dir.as_str()).collect();
    let added_dirs: Vec<String> = cur_dir_set
        .difference(&base_dirs)
        .map(|s| (*s).to_owned())
        .collect();
    let removed_dirs: Vec<String> = base_dirs
        .difference(&cur_dir_set)
        .map(|s| (*s).to_owned())
        .collect();

    let base_owners: BTreeSet<&str> = base.owners.iter().map(|o| o.dir.as_str()).collect();
    let cur_owner_set: BTreeSet<&str> = cur_owners.iter().map(|o| o.dir.as_str()).collect();
    let added_owners: Vec<String> = cur_owner_set
        .difference(&base_owners)
        .map(|s| (*s).to_owned())
        .collect();
    let removed_owners: Vec<String> = base_owners
        .difference(&cur_owner_set)
        .map(|s| (*s).to_owned())
        .collect();

    let base_checks: BTreeSet<&str> = base.checks.iter().map(|c| c.name.as_str()).collect();
    let cur_check_set: BTreeSet<&str> = cur_checks.iter().map(|c| c.name.as_str()).collect();
    let added_checks: Vec<String> = cur_check_set
        .difference(&base_checks)
        .map(|s| (*s).to_owned())
        .collect();
    let removed_checks: Vec<String> = base_checks
        .difference(&cur_check_set)
        .map(|s| (*s).to_owned())
        .collect();

    let base_hubs: BTreeSet<String> = base
        .hubs
        .iter()
        .map(|h| format!("{}::{}", h.path, h.name))
        .collect();
    let cur_hub_set: BTreeSet<String> = cur_hubs
        .iter()
        .map(|h| format!("{}::{}", h.path, h.name))
        .collect();
    let added_hubs: Vec<String> = cur_hub_set.difference(&base_hubs).cloned().collect();
    let removed_hubs: Vec<String> = base_hubs.difference(&cur_hub_set).cloned().collect();

    MapStructuralDiff {
        added_packages,
        removed_packages,
        changed_packages,
        added_dirs,
        removed_dirs,
        added_owners,
        removed_owners,
        added_checks,
        removed_checks,
        added_hubs,
        removed_hubs,
    }
}

fn trim_repo_map_to_budget(res: &mut RepoMapResult, budget_tokens: usize) {
    loop {
        let approx = serde_json::to_string(res)
            .map(|s| s.len().div_ceil(4))
            .unwrap_or(0);
        res.tokens_approx = approx;
        if approx <= budget_tokens {
            break;
        }
        res.truncated = true;
        res.truncation_reason = Some("budget".to_owned());
        if res.hubs.len() > 5 {
            res.hubs.truncate(res.hubs.len() / 2);
        } else if res.directories.len() > 8 {
            res.directories.truncate(res.directories.len() / 2);
        } else if res.packages.len() > 8 {
            res.packages.truncate(res.packages.len() / 2);
        } else if res.owners.len() > 5 {
            res.owners.truncate(res.owners.len() / 2);
        } else {
            break;
        }
    }
}

// ── Impact & Shortest-Path Traversal (`compute_impact`) ─────────────────────

/// Traversal direction for [`compute_impact`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactDirection {
    #[default]
    Callers,
    Callees,
    Both,
}

impl ImpactDirection {
    pub fn parse_str(s: &str) -> Result<Self, DerivedError> {
        match s.to_ascii_lowercase().as_str() {
            "callers" => Ok(Self::Callers),
            "callees" => Ok(Self::Callees),
            "both" => Ok(Self::Both),
            other => Err(DerivedError::ConfigParse(format!(
                "invalid impact direction `{other}`, expected `callers`, `callees`, or `both`"
            ))),
        }
    }
}

/// 4-tier edge confidence classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EdgeConfidence {
    ScipExact = 0,
    AstScoped = 1,
    SamePkg = 2,
    Ambiguous = 3,
}

impl EdgeConfidence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScipExact => "scip_exact",
            Self::AstScoped => "ast_scoped",
            Self::SamePkg => "same_pkg",
            Self::Ambiguous => "ambiguous",
        }
    }
}

/// Options for [`compute_impact`].
#[derive(Debug, Clone)]
pub struct ImpactOptions {
    pub symbols: Vec<String>,
    pub paths: Vec<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub direction: ImpactDirection,
    pub depth: usize,
    pub max_nodes: usize,
    pub budget_tokens: usize,
    pub include_heuristic: bool,
    pub cold_index: bool,
    pub deadline_ms: Option<u64>,
    pub cursor: Option<String>,
    pub parent_tree: Option<ObjectId>,
}

impl Default for ImpactOptions {
    fn default() -> Self {
        Self {
            symbols: Vec::new(),
            paths: Vec::new(),
            from: None,
            to: None,
            direction: ImpactDirection::Callers,
            depth: DEFAULT_IMPACT_DEPTH,
            max_nodes: DEFAULT_MAX_NODES,
            budget_tokens: DEFAULT_BUDGET_TOKENS,
            include_heuristic: false,
            cold_index: false,
            deadline_ms: None,
            cursor: None,
            parent_tree: None,
        }
    }
}

/// Interned node inside an [`ImpactResult`] (zero raw `blake3:` IDs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactNode {
    pub idx: usize,
    pub kind: NodeKind,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<SymbolKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub depth: usize,
    pub hub_dampened: bool,
    pub is_test: bool,
}

/// Interned directed edge inside an [`ImpactResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactEdge {
    pub from: usize,
    pub to: usize,
    pub edge_kind: EdgeKind,
    pub confidence: EdgeConfidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub cycle: bool,
}

/// Shortest simple path between `--from` and `--to` targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactPath {
    pub node_indices: Vec<usize>,
    pub edge_indices: Vec<usize>,
}

/// Complete blast-radius and shortest-path result returned by [`compute_impact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactResult {
    pub index_tier: String,
    #[serde(default)]
    pub graph_indexed: bool,
    pub seeds: Vec<usize>,
    pub nodes: Vec<ImpactNode>,
    pub edges: Vec<ImpactEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<ImpactPath>,
    pub affected_packages: Vec<String>,
    pub affected_checks: Vec<String>,
    pub affected_owners: BTreeMap<String, Vec<String>>,
    pub suppressed_ambiguous_count: usize,
    pub hub_dampened_nodes: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub tokens_approx: usize,
}

/// Compute blast radius or bidirectional shortest paths (`wot inspect --impact`).
///
/// Security & Safety Invariants:
/// 1. **Pre-Counting ACL-Visible Subgraph Invariant:** `can_see(path)` is enforced BEFORE
///    symbol table construction, import resolution, degree counting, BFS enqueueing, or
///    package/owner/check inspection. Denied paths leave zero trace (`public/A -> denied/H -> public/B`
///    yields zero reachability and zero `"hidden_edges"`).
/// 2. **4-Tier Confidence Funnel:** Package-cone pre-pruning -> import & barrel unfolding
///    (max depth 4) -> `ScipExact` (stamped with `source_blob_id`, automatically invalidated per-path
///    by dirty `@` edits) / `AstScoped` / `SamePkg` (`<= 4` candidates) / `Ambiguous` (excluded from
///    `depth >= 2` BFS unless `include_heuristic`).
/// 3. **Bounded Traversal:** Rejects `depth > 6` with `DerivedError::LimitExceeded`; enforces
///    `max_nodes <= 1000`, `hub_threshold = 256` (`hub_dampened = true`, expand top 64 ranked edges),
///    and `deadline_ms` (`500` / `3000`) returning `Ok` with `truncated = true`.
/// 4. **Zero-Write Read Plane:** Never writes to `store` when `read_only == true` or `overlay` is non-empty.
#[allow(clippy::too_many_arguments)]
pub fn compute_impact(
    store: &dyn StoreBackend,
    repo: &str,
    base_rev: Option<&ObjectId>,
    base_tree: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    can_see: Option<&dyn Fn(&str) -> bool>,
    read_only: bool,
    opts: &ImpactOptions,
) -> Result<ImpactResult, DerivedError> {
    if opts.depth == 0 || opts.depth > MAX_TRAVERSAL_DEPTH {
        return Err(DerivedError::LimitExceeded(format!(
            "depth {} out of bounds (allowed 1..={MAX_TRAVERSAL_DEPTH})",
            opts.depth
        )));
    }
    let max_nodes = opts.max_nodes.clamp(1, HARD_MAX_NODES);
    let budget_tokens = opts.budget_tokens.clamp(128, HARD_MAX_BUDGET_TOKENS);
    let dl_ms = opts.deadline_ms.unwrap_or(if opts.cold_index {
        COLD_INDEX_DEADLINE_MS
    } else {
        DEFAULT_DEADLINE_MS
    });
    let deadline = Instant::now() + Duration::from_millis(dl_ms.max(1));

    // 1. Materialize effective files & snapshot strictly filtered by `can_see(path)` FIRST!
    let mut all_files: BTreeMap<String, EffectiveFile> = BTreeMap::new();
    if let Some(tid) = base_tree {
        collect_effective_tree_files(store, tid, "", &mut all_files)?;
    }
    apply_overlay_to_effective_files(&mut all_files, overlay);

    let snapshot = load_or_build_pkg_owners_snapshot(store, repo, base_tree, overlay, read_only)?;

    // Strictly ACL-visible file subset — denied files NEVER enter any table or resolution step!
    let visible_files: BTreeMap<String, &EffectiveFile> = all_files
        .iter()
        .filter(|(p, _)| {
            !p.starts_with(".wot/")
                && !path_in_skip_dir(p)
                && can_see.is_none_or(|pred| pred(p))
        })
        .map(|(p, ef)| (p.clone(), ef))
        .collect();

    // Load or scan `BlobFragment`s ONLY for ACL-visible source files, prioritizing explicit seeds.
    let graph_meta = read_graph_meta(store, repo)?;
    let has_deltas = !store
        .kv_prefix_scan(
            KvPartition::Derived,
            &derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x04]),
        )?
        .is_empty();
    let graph_indexed = graph_meta.is_some() || has_deltas;
    let priority_paths = collect_impact_priority_paths(opts);
    let (file_entries, scan_timed_out) = load_visible_file_graph_entries(
        store,
        repo,
        &visible_files,
        graph_meta.map(|m| m.latest_ckpt_seq),
        overlay,
        true,
        &priority_paths,
        deadline,
    )?;

    // Load fresh `ScipExtShard` entries ONLY for ACL-visible, un-dirtied files with matching `source_blob_id`!
    let mut fresh_scip: BTreeMap<String, ScipExtFileEntry> = BTreeMap::new();
    if let Some(rev_id) = base_rev {
        let pfx = scip_ext_shard_prefix(repo, rev_id);
        for (_k, raw) in store.kv_prefix_scan(KvPartition::Derived, &pfx)? {
            let Ok(shard) = ScipExtShard::from_cbor_bytes(&raw) else {
                continue;
            };
            for entry in shard.entries {
                if let Some(pred) = can_see
                    && !pred(&entry.path)
                {
                    continue;
                }
                // Dirty `@` overlay on `entry.path` immediately invalidates `.scip` authority for that path alone!
                if overlay.contains_key(&entry.path) {
                    continue;
                }
                let Some(ef) = visible_files.get(&entry.path) else {
                    continue;
                };
                if entry.source_blob_id != ObjectId::ZERO && entry.source_blob_id != ef.id() {
                    continue;
                }
                fresh_scip.insert(entry.path.clone(), entry);
            }
        }
    }

    let index_tier = if !fresh_scip.is_empty() {
        "ast+scip".to_owned()
    } else if !file_entries.is_empty() {
        "ast".to_owned()
    } else {
        "pkg_graph".to_owned()
    };

    // Read optional `tsconfig.json` path aliases (strictly from ACL-visible files).
    let tsconfig_paths = load_visible_tsconfig_paths(store, &visible_files);

    // Build visible resolution graph (definitions, package mapping, imports, barrel exports, and edges).
    let visible_graph = build_visible_resolution_graph(
        &snapshot.pkg_graph,
        &file_entries,
        &fresh_scip,
        &tsconfig_paths,
        deadline,
    );

    // Determine target seeds: `--from`/`--to`, `--symbol`, `--path`, OR default diff `(target - parent_tree)`.
    if let (Some(from_spec), Some(to_spec)) = (opts.from.as_deref(), opts.to.as_deref()) {
        return compute_bidirectional_paths(
            &visible_graph,
            &snapshot,
            can_see,
            from_spec,
            to_spec,
            opts,
            max_nodes,
            budget_tokens,
            deadline,
            index_tier,
            graph_indexed,
            scan_timed_out,
        );
    }

    let mut seed_node_ids: BTreeSet<CanonicalNodeId> = BTreeSet::new();
    for sym in &opts.symbols {
        for nid in visible_graph.resolve_target_spec(sym) {
            seed_node_ids.insert(nid);
        }
    }
    for path_spec in &opts.paths {
        for nid in visible_graph.resolve_path_target(path_spec) {
            seed_node_ids.insert(nid);
        }
    }

    // Default targeting: diff of `(target_tree + overlay)` against `parent_tree` (or dirty overlay paths).
    let mut changed_paths_for_checks: BTreeSet<String> = BTreeSet::new();
    if opts.symbols.is_empty() && opts.paths.is_empty() {
        let mut diff_paths = BTreeSet::new();
        if let Some(ref ptree) = opts.parent_tree {
            let mut parent_files = BTreeMap::new();
            collect_effective_tree_files(store, ptree, "", &mut parent_files)?;
            for (p, ef) in &visible_files {
                let changed = match parent_files.get(p) {
                    Some(pef) => pef.id() != ef.id(),
                    None => true,
                };
                if changed {
                    diff_paths.insert(p.clone());
                }
            }
            for p in parent_files.keys() {
                if !all_files.contains_key(p) && can_see.is_none_or(|pred| pred(p)) {
                    diff_paths.insert(p.clone());
                }
            }
        } else {
            for p in overlay.keys() {
                if can_see.is_none_or(|pred| pred(p)) {
                    diff_paths.insert(p.clone());
                }
            }
        }
        for p in &diff_paths {
            changed_paths_for_checks.insert(p.clone());
            for nid in visible_graph.resolve_path_target(p) {
                seed_node_ids.insert(nid);
            }
        }
    }

    // Deterministic sorted BFS from `seed_node_ids`.
    let mut node_intern: BTreeMap<CanonicalNodeId, usize> = BTreeMap::new();
    let mut node_ids: Vec<CanonicalNodeId> = Vec::new();
    let mut nodes: Vec<ImpactNode> = Vec::new();
    let mut edges: Vec<ImpactEdge> = Vec::new();
    let mut seen_edges: BTreeSet<(usize, usize, EdgeKind)> = BTreeSet::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    let mut seeds: Vec<usize> = Vec::new();
    let mut suppressed_ambiguous_count: usize = 0;
    let mut hub_dampened_nodes: usize = 0;
    let mut truncated = scan_timed_out;
    let mut truncation_reason: Option<String> = scan_timed_out.then(|| "deadline".to_owned());

    for seed_id in seed_node_ids {
        if nodes.len() >= max_nodes {
            truncated = true;
            truncation_reason = Some("max_nodes".to_owned());
            break;
        }
        let idx = intern_impact_node(
            &mut node_intern,
            &mut node_ids,
            &mut nodes,
            &visible_graph,
            seed_id,
            0,
        );
        seeds.push(idx);
        queue.push_back((idx, 0));
    }

    while let Some((cur_idx, cur_depth)) = queue.pop_front() {
        if Instant::now() >= deadline {
            truncated = true;
            truncation_reason = Some("deadline".to_owned());
            break;
        }
        if cur_depth >= opts.depth {
            continue;
        }

        let cur_id = node_ids[cur_idx].clone();
        let mut raw_neighbors: Vec<(CanonicalNodeId, EdgeKind, EdgeConfidence, Option<u32>, bool)> =
            Vec::new();

        if matches!(
            opts.direction,
            ImpactDirection::Callers | ImpactDirection::Both
        ) && let Some(in_edges) = visible_graph.incoming.get(&cur_id)
        {
            for e in in_edges {
                raw_neighbors.push((
                    e.peer.clone(),
                    e.edge_kind,
                    e.confidence,
                    e.line,
                    true, // incoming: peer -> cur
                ));
            }
        }
        if matches!(
            opts.direction,
            ImpactDirection::Callees | ImpactDirection::Both
        ) && let Some(out_edges) = visible_graph.outgoing.get(&cur_id)
        {
            for e in out_edges {
                raw_neighbors.push((
                    e.peer.clone(),
                    e.edge_kind,
                    e.confidence,
                    e.line,
                    false, // outgoing: cur -> peer
                ));
            }
        }

        // Filter Tier 4 (`Ambiguous`) out of BFS unless `include_heuristic` is enabled.
        let mut eligible = Vec::with_capacity(raw_neighbors.len());
        for item in raw_neighbors {
            if item.2 == EdgeConfidence::Ambiguous && !opts.include_heuristic {
                suppressed_ambiguous_count += 1;
                continue;
            }
            eligible.push(item);
        }

        // Rank neighbors deterministically: production before tests, higher confidence (`ScipExact < AstScoped < SamePkg`), then path/qname/line.
        eligible.sort_by(|a, b| {
            let a_test = is_test_path(&a.0.path);
            let b_test = is_test_path(&b.0.path);
            a_test
                .cmp(&b_test)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.3.cmp(&b.3))
        });

        // Hub dampening: if `cur_depth >= 1` and total visible degree > HUB_DAMPEN_THRESHOLD (256),
        // mark `hub_dampened = true` and cap expansion to top `MAX_EDGES_PER_NODE` (64).
        let is_dampened = cur_depth >= 1 && eligible.len() > HUB_DAMPEN_THRESHOLD;
        if is_dampened {
            nodes[cur_idx].hub_dampened = true;
            hub_dampened_nodes += 1;
            truncated = true;
            if truncation_reason.is_none() {
                truncation_reason = Some("hub_dampened".to_owned());
            }
        }
        if eligible.len() > MAX_EDGES_PER_NODE {
            eligible.truncate(MAX_EDGES_PER_NODE);
        }

        for (peer_id, edge_kind, confidence, line, is_incoming) in eligible {
            if Instant::now() >= deadline {
                truncated = true;
                truncation_reason = Some("deadline".to_owned());
                break;
            }
            if let Some(&existing_peer_idx) = node_intern.get(&peer_id) {
                let (from_i, to_i) = if is_incoming {
                    (existing_peer_idx, cur_idx)
                } else {
                    (cur_idx, existing_peer_idx)
                };
                if seen_edges.insert((from_i, to_i, edge_kind)) {
                    edges.push(ImpactEdge {
                        from: from_i,
                        to: to_i,
                        edge_kind,
                        confidence,
                        line,
                        cycle: true,
                    });
                }
                continue;
            }
            if nodes.len() >= max_nodes {
                truncated = true;
                truncation_reason = Some("max_nodes".to_owned());
                break;
            }
            let next_depth = cur_depth + 1;
            let peer_idx = intern_impact_node(
                &mut node_intern,
                &mut node_ids,
                &mut nodes,
                &visible_graph,
                peer_id,
                next_depth,
            );
            let (from_i, to_i) = if is_incoming {
                (peer_idx, cur_idx)
            } else {
                (cur_idx, peer_idx)
            };
            if seen_edges.insert((from_i, to_i, edge_kind)) {
                edges.push(ImpactEdge {
                    from: from_i,
                    to: to_i,
                    edge_kind,
                    confidence,
                    line,
                    cycle: false,
                });
            }
            queue.push_back((peer_idx, next_depth));
        }
    }

    // Collect affected packages, checks, and OWNERS strictly across ACL-visible impacted paths.
    let mut impacted_paths: BTreeSet<String> = changed_paths_for_checks;
    let mut affected_packages: BTreeSet<String> = BTreeSet::new();
    for node in &nodes {
        if can_see.is_none_or(|pred| pred(&node.path)) {
            impacted_paths.insert(node.path.clone());
            if let Some(ref pid) = node.pkg_id {
                affected_packages.insert(pid.clone());
            }
        }
    }
    // Expand reverse workspace deps of directly impacted packages (filtered to visible packages only).
    let rev_pkgs = snapshot
        .pkg_graph
        .transitive_reverse_workspace_deps(&affected_packages);
    for pid in rev_pkgs {
        if let Some(pkg) = snapshot.pkg_graph.packages.get(&pid)
            && can_see.is_none_or(|pred| pred(&pkg.manifest_path))
        {
            affected_packages.insert(pid);
        }
    }

    let path_vec: Vec<String> = impacted_paths.iter().cloned().collect();
    let affected_checks: Vec<String> = if path_vec.is_empty() || snapshot.checks.is_empty() {
        Vec::new()
    } else {
        compute_affected_checks(
            Some(&snapshot.pkg_graph),
            &snapshot.pkg_graph,
            &snapshot.checks,
            &path_vec,
        )
        .map(|plan| {
            plan.affected_checks
                .into_iter()
                .filter(|c| can_see.is_none_or(|pred| pred(&format!(".wot/checks/{}.toml", c.name))))
                .map(|c| c.name)
                .collect()
        })
        .unwrap_or_default()
    };

    let mut affected_owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in &impacted_paths {
        if let Ok(dec) = snapshot.owners_map.resolve(p, None, &[])
            && !dec.required_approvers.is_empty()
        {
            let owners_file = if dec.matched_dir.is_empty() {
                "OWNERS".to_owned()
            } else {
                format!("{}/OWNERS", dec.matched_dir)
            };
            if can_see.is_none_or(|pred| pred(&owners_file)) {
                affected_owners.insert(
                    dec.matched_dir,
                    dec.required_approvers.into_iter().collect(),
                );
            }
        }
    }

    let next_cursor = if truncated {
        Some(format!("nodes:{}", nodes.len()))
    } else {
        None
    };

    let mut result = ImpactResult {
        index_tier,
        graph_indexed,
        seeds,
        nodes,
        edges,
        paths: Vec::new(),
        affected_packages: affected_packages.into_iter().collect(),
        affected_checks,
        affected_owners,
        suppressed_ambiguous_count,
        hub_dampened_nodes,
        truncated,
        truncation_reason,
        next_cursor,
        tokens_approx: 0,
    };

    trim_impact_to_budget(&mut result, budget_tokens);
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn compute_bidirectional_paths(
    graph: &VisibleResolutionGraph,
    snapshot: &PkgOwnersSnapshot,
    can_see: Option<&dyn Fn(&str) -> bool>,
    from_spec: &str,
    to_spec: &str,
    opts: &ImpactOptions,
    max_nodes: usize,
    budget_tokens: usize,
    deadline: Instant,
    index_tier: String,
    graph_indexed: bool,
    scan_timed_out: bool,
) -> Result<ImpactResult, DerivedError> {
    const MAX_SHORTEST_PATHS: usize = 3;

    let starts: BTreeSet<CanonicalNodeId> = graph.resolve_target_spec(from_spec).into_iter().collect();
    let goals: BTreeSet<CanonicalNodeId> = graph.resolve_target_spec(to_spec).into_iter().collect();

    if starts.is_empty() || goals.is_empty() {
        return Ok(ImpactResult {
            index_tier,
            graph_indexed,
            seeds: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            paths: Vec::new(),
            affected_packages: Vec::new(),
            affected_checks: Vec::new(),
            affected_owners: BTreeMap::new(),
            suppressed_ambiguous_count: 0,
            hub_dampened_nodes: 0,
            truncated: scan_timed_out,
            truncation_reason: scan_timed_out.then(|| "deadline".to_owned()),
            next_cursor: None,
            tokens_approx: 0,
        });
    }

    // Bidirectional BFS over directed outgoing edges (from -> ... -> to), respecting Tier 1-3 filter.
    type BfsLink = (CanonicalNodeId, EdgeKind, EdgeConfidence, Option<u32>);
    type PathStep = (
        CanonicalNodeId,
        Option<(EdgeKind, EdgeConfidence, Option<u32>)>,
    );
    let mut fwd_dist: BTreeMap<CanonicalNodeId, usize> = BTreeMap::new();
    let mut fwd_parents: BTreeMap<CanonicalNodeId, Vec<BfsLink>> = BTreeMap::new();
    let mut bwd_dist: BTreeMap<CanonicalNodeId, usize> = BTreeMap::new();
    let mut bwd_children: BTreeMap<CanonicalNodeId, Vec<BfsLink>> = BTreeMap::new();

    let mut fwd_q: VecDeque<CanonicalNodeId> = VecDeque::new();
    let mut bwd_q: VecDeque<CanonicalNodeId> = VecDeque::new();
    for s in &starts {
        fwd_dist.insert(s.clone(), 0);
        fwd_q.push_back(s.clone());
    }
    for g in &goals {
        bwd_dist.insert(g.clone(), 0);
        bwd_q.push_back(g.clone());
    }

    let mut meeting_nodes: BTreeSet<CanonicalNodeId> = BTreeSet::new();
    let mut best_total_len: Option<usize> = None;
    let mut suppressed_ambiguous_count = 0usize;
    let mut truncated = scan_timed_out;
    let mut truncation_reason = scan_timed_out.then(|| "deadline".to_owned());

    for s in &starts {
        if goals.contains(s) {
            meeting_nodes.insert(s.clone());
            best_total_len = Some(0);
        }
    }

    let max_depth = opts.depth;
    while (!fwd_q.is_empty() || !bwd_q.is_empty()) && best_total_len != Some(0) {
        if Instant::now() >= deadline {
            truncated = true;
            truncation_reason = Some("deadline".to_owned());
            break;
        }
        if fwd_dist.len() + bwd_dist.len() >= max_nodes * 4 {
            truncated = true;
            truncation_reason = Some("max_nodes".to_owned());
            break;
        }

        // Expand smaller frontier first.
        let expand_fwd = !fwd_q.is_empty() && (bwd_q.is_empty() || fwd_q.len() <= bwd_q.len());
        if expand_fwd {
            let layer_len = fwd_q.len();
            for _ in 0..layer_len {
                let Some(u) = fwd_q.pop_front() else {
                    break;
                };
                let d = fwd_dist[&u];
                if d >= max_depth || best_total_len.is_some_and(|best| d >= best) {
                    continue;
                }
                if let Some(outs) = graph.outgoing.get(&u) {
                    for e in outs {
                        if e.confidence == EdgeConfidence::Ambiguous && !opts.include_heuristic {
                            suppressed_ambiguous_count += 1;
                            continue;
                        }
                        let nd = d + 1;
                        let existing = fwd_dist.get(&e.peer).copied();
                        if existing.is_none_or(|ed| nd <= ed) {
                            if existing.is_none() {
                                fwd_dist.insert(e.peer.clone(), nd);
                                fwd_q.push_back(e.peer.clone());
                            }
                            fwd_parents.entry(e.peer.clone()).or_default().push((
                                u.clone(),
                                e.edge_kind,
                                e.confidence,
                                e.line,
                            ));
                            if let Some(&bd) = bwd_dist.get(&e.peer) {
                                let tot = nd + bd;
                                if tot <= max_depth {
                                    match best_total_len {
                                        None => {
                                            best_total_len = Some(tot);
                                            meeting_nodes.insert(e.peer.clone());
                                        }
                                        Some(cur_best) if tot < cur_best => {
                                            best_total_len = Some(tot);
                                            meeting_nodes.clear();
                                            meeting_nodes.insert(e.peer.clone());
                                        }
                                        Some(cur_best) if tot == cur_best => {
                                            meeting_nodes.insert(e.peer.clone());
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let layer_len = bwd_q.len();
            for _ in 0..layer_len {
                let Some(v) = bwd_q.pop_front() else {
                    break;
                };
                let d = bwd_dist[&v];
                if d >= max_depth || best_total_len.is_some_and(|best| d >= best) {
                    continue;
                }
                if let Some(ins) = graph.incoming.get(&v) {
                    for e in ins {
                        if e.confidence == EdgeConfidence::Ambiguous && !opts.include_heuristic {
                            suppressed_ambiguous_count += 1;
                            continue;
                        }
                        let nd = d + 1;
                        let existing = bwd_dist.get(&e.peer).copied();
                        if existing.is_none_or(|ed| nd <= ed) {
                            if existing.is_none() {
                                bwd_dist.insert(e.peer.clone(), nd);
                                bwd_q.push_back(e.peer.clone());
                            }
                            bwd_children.entry(e.peer.clone()).or_default().push((
                                v.clone(),
                                e.edge_kind,
                                e.confidence,
                                e.line,
                            ));
                            if let Some(&fd) = fwd_dist.get(&e.peer) {
                                let tot = fd + nd;
                                if tot <= max_depth {
                                    match best_total_len {
                                        None => {
                                            best_total_len = Some(tot);
                                            meeting_nodes.insert(e.peer.clone());
                                        }
                                        Some(cur_best) if tot < cur_best => {
                                            best_total_len = Some(tot);
                                            meeting_nodes.clear();
                                            meeting_nodes.insert(e.peer.clone());
                                        }
                                        Some(cur_best) if tot == cur_best => {
                                            meeting_nodes.insert(e.peer.clone());
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(best) = best_total_len {
            let min_f = fwd_q.front().and_then(|n| fwd_dist.get(n)).copied().unwrap_or(usize::MAX);
            let min_b = bwd_q.front().and_then(|n| bwd_dist.get(n)).copied().unwrap_or(usize::MAX);
            if min_f.saturating_add(min_b) > best {
                break;
            }
        }
    }

    // Reconstruct up to `MAX_SHORTEST_PATHS = 3` simple paths through `meeting_nodes`.
    let mut node_intern: BTreeMap<CanonicalNodeId, usize> = BTreeMap::new();
    let mut node_ids: Vec<CanonicalNodeId> = Vec::new();
    let mut nodes: Vec<ImpactNode> = Vec::new();
    let mut edges: Vec<ImpactEdge> = Vec::new();
    let mut edge_index: BTreeMap<(usize, usize, EdgeKind), usize> = BTreeMap::new();
    let mut raw_paths: Vec<Vec<PathStep>> = Vec::new();

    for mid in &meeting_nodes {
        if raw_paths.len() >= MAX_SHORTEST_PATHS {
            break;
        }
        let mut prefixes = Vec::new();
        reconstruct_fwd_paths(mid, &starts, &fwd_parents, &mut Vec::new(), &mut prefixes, MAX_SHORTEST_PATHS);
        let mut suffixes = Vec::new();
        reconstruct_bwd_paths(mid, &goals, &bwd_children, &mut Vec::new(), &mut suffixes, MAX_SHORTEST_PATHS);

        for pref in &prefixes {
            for suff in &suffixes {
                if raw_paths.len() >= MAX_SHORTEST_PATHS {
                    break;
                }
                let mut combined = pref.clone();
                combined.extend(suff.iter().cloned());
                // Ensure simple path (no repeated nodes).
                let unique: BTreeSet<&CanonicalNodeId> = combined.iter().map(|(n, _)| n).collect();
                if unique.len() == combined.len() && !raw_paths.contains(&combined) {
                    raw_paths.push(combined);
                }
            }
        }
    }

    let mut paths: Vec<ImpactPath> = Vec::new();
    let mut seeds: BTreeSet<usize> = BTreeSet::new();
    for rp in raw_paths {
        let mut node_indices = Vec::with_capacity(rp.len());
        let mut edge_indices = Vec::new();
        for (step_idx, (nid, edge_meta)) in rp.into_iter().enumerate() {
            let idx = intern_impact_node(
                &mut node_intern,
                &mut node_ids,
                &mut nodes,
                graph,
                nid,
                step_idx,
            );
            if step_idx == 0 {
                seeds.insert(idx);
            }
            if let Some((ek, conf, line)) = edge_meta
                && let Some(&prev_idx) = node_indices.last()
            {
                let eidx = *edge_index.entry((prev_idx, idx, ek)).or_insert_with(|| {
                    let i = edges.len();
                    edges.push(ImpactEdge {
                        from: prev_idx,
                        to: idx,
                        edge_kind: ek,
                        confidence: conf,
                        line,
                        cycle: false,
                    });
                    i
                });
                edge_indices.push(eidx);
            }
            node_indices.push(idx);
        }
        paths.push(ImpactPath {
            node_indices,
            edge_indices,
        });
    }

    let mut affected_packages: BTreeSet<String> = BTreeSet::new();
    let mut affected_owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &nodes {
        if let Some(ref pid) = node.pkg_id {
            affected_packages.insert(pid.clone());
        }
        if can_see.is_none_or(|pred| pred(&node.path))
            && let Ok(dec) = snapshot.owners_map.resolve(&node.path, None, &[])
            && !dec.required_approvers.is_empty()
        {
            affected_owners.insert(dec.matched_dir, dec.required_approvers.into_iter().collect());
        }
    }

    let mut result = ImpactResult {
        index_tier,
        graph_indexed,
        seeds: seeds.into_iter().collect(),
        nodes,
        edges,
        paths,
        affected_packages: affected_packages.into_iter().collect(),
        affected_checks: Vec::new(),
        affected_owners,
        suppressed_ambiguous_count,
        hub_dampened_nodes: 0,
        truncated,
        truncation_reason,
        next_cursor: None,
        tokens_approx: 0,
    };
    trim_impact_to_budget(&mut result, budget_tokens);
    Ok(result)
}

#[allow(clippy::type_complexity)]
fn reconstruct_fwd_paths(
    cur: &CanonicalNodeId,
    starts: &BTreeSet<CanonicalNodeId>,
    parents: &BTreeMap<CanonicalNodeId, Vec<(CanonicalNodeId, EdgeKind, EdgeConfidence, Option<u32>)>>,
    acc: &mut Vec<(CanonicalNodeId, Option<(EdgeKind, EdgeConfidence, Option<u32>)>)>,
    out: &mut Vec<Vec<(CanonicalNodeId, Option<(EdgeKind, EdgeConfidence, Option<u32>)>)>>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    if starts.contains(cur) {
        let mut p = Vec::with_capacity(acc.len() + 1);
        p.push((cur.clone(), None));
        for item in acc.iter().rev() {
            p.push(item.clone());
        }
        out.push(p);
        return;
    }
    if let Some(ps) = parents.get(cur) {
        for (parent, ek, conf, line) in ps {
            if acc.iter().any(|(n, _)| n == parent) {
                continue;
            }
            acc.push((cur.clone(), Some((*ek, *conf, *line))));
            reconstruct_fwd_paths(parent, starts, parents, acc, out, limit);
            acc.pop();
            if out.len() >= limit {
                break;
            }
        }
    }
}

#[allow(clippy::type_complexity)]
fn reconstruct_bwd_paths(
    cur: &CanonicalNodeId,
    goals: &BTreeSet<CanonicalNodeId>,
    children: &BTreeMap<CanonicalNodeId, Vec<(CanonicalNodeId, EdgeKind, EdgeConfidence, Option<u32>)>>,
    acc: &mut Vec<(CanonicalNodeId, Option<(EdgeKind, EdgeConfidence, Option<u32>)>)>,
    out: &mut Vec<Vec<(CanonicalNodeId, Option<(EdgeKind, EdgeConfidence, Option<u32>)>)>>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    if goals.contains(cur) {
        out.push(acc.clone());
        return;
    }
    if let Some(cs) = children.get(cur) {
        for (child, ek, conf, line) in cs {
            if acc.iter().any(|(n, _)| n == child) {
                continue;
            }
            acc.push((child.clone(), Some((*ek, *conf, *line))));
            reconstruct_bwd_paths(child, goals, children, acc, out, limit);
            acc.pop();
            if out.len() >= limit {
                break;
            }
        }
    }
}

fn trim_impact_to_budget(res: &mut ImpactResult, budget_tokens: usize) {
    loop {
        let approx = serde_json::to_string(res)
            .map(|s| s.len().div_ceil(4))
            .unwrap_or(0);
        res.tokens_approx = approx;
        if approx <= budget_tokens {
            break;
        }
        res.truncated = true;
        res.truncation_reason = Some("budget".to_owned());
        if res.nodes.len() > res.seeds.len().max(4) {
            let keep = (res.nodes.len() * 3 / 4).max(res.seeds.len().max(1));
            res.nodes.truncate(keep);
            res.edges.retain(|e| e.from < keep && e.to < keep);
            res.paths
                .retain(|p| p.node_indices.iter().all(|&i| i < keep));
            res.next_cursor = Some(format!("nodes:{keep}"));
        } else {
            break;
        }
    }
}

// ── Level 2 Resolution Engine & 4-Tier Confidence Funnel ────────────────────

#[derive(Debug, Clone)]
struct ResolvedEdge {
    peer: CanonicalNodeId,
    edge_kind: EdgeKind,
    confidence: EdgeConfidence,
    line: Option<u32>,
}

#[derive(Debug, Clone)]
struct NodeMeta {
    symbol_kind: Option<SymbolKind>,
    line: Option<u32>,
}

#[derive(Debug, Default)]
struct VisibleResolutionGraph {
    meta: BTreeMap<CanonicalNodeId, NodeMeta>,
    outgoing: BTreeMap<CanonicalNodeId, Vec<ResolvedEdge>>,
    incoming: BTreeMap<CanonicalNodeId, Vec<ResolvedEdge>>,
    by_name: BTreeMap<String, Vec<CanonicalNodeId>>,
    by_path: BTreeMap<String, Vec<CanonicalNodeId>>,
    by_scip_symbol: BTreeMap<String, CanonicalNodeId>,
}

impl VisibleResolutionGraph {
    fn register_node(&mut self, id: CanonicalNodeId, symbol_kind: Option<SymbolKind>, line: Option<u32>) {
        self.meta.entry(id.clone()).or_insert(NodeMeta {
            symbol_kind,
            line,
        });
        self.by_path
            .entry(id.path.clone())
            .or_default()
            .push(id.clone());
        if let Some(ref qn) = id.qname {
            let short = qn.rsplit("::").next().unwrap_or(qn);
            let list = self.by_name.entry(short.to_owned()).or_default();
            if !list.contains(&id) {
                list.push(id.clone());
            }
            if qn != short {
                let qlist = self.by_name.entry(qn.clone()).or_default();
                if !qlist.contains(&id) {
                    qlist.push(id);
                }
            }
        }
    }

    fn add_edge(
        &mut self,
        from: CanonicalNodeId,
        to: CanonicalNodeId,
        edge_kind: EdgeKind,
        confidence: EdgeConfidence,
        line: Option<u32>,
    ) {
        if from == to {
            return;
        }
        let out_vec = self.outgoing.entry(from.clone()).or_default();
        if let Some(existing) = out_vec
            .iter_mut()
            .find(|e| e.peer == to && e.edge_kind == edge_kind)
        {
            if confidence < existing.confidence {
                existing.confidence = confidence;
                existing.line = line;
            }
        } else {
            out_vec.push(ResolvedEdge {
                peer: to.clone(),
                edge_kind,
                confidence,
                line,
            });
        }

        let in_vec = self.incoming.entry(to).or_default();
        if let Some(existing) = in_vec
            .iter_mut()
            .find(|e| e.peer == from && e.edge_kind == edge_kind)
        {
            if confidence < existing.confidence {
                existing.confidence = confidence;
                existing.line = line;
            }
        } else {
            in_vec.push(ResolvedEdge {
                peer: from,
                edge_kind,
                confidence,
                line,
            });
        }
    }

    fn resolve_target_spec(&self, spec: &str) -> Vec<CanonicalNodeId> {
        // Check exact `path::symbol` form first.
        if let Some((p, sym)) = spec.split_once("::")
            && let Some(nodes) = self.by_path.get(p)
        {
            let matched: Vec<CanonicalNodeId> = nodes
                .iter()
                .filter(|n| {
                    n.qname.as_deref().is_some_and(|q| {
                        q == sym || q.rsplit("::").next() == Some(sym)
                    })
                })
                .cloned()
                .collect();
            if !matched.is_empty() {
                return matched;
            }
        }
        // Check exact SCIP symbol ID.
        if let Some(id) = self.by_scip_symbol.get(spec) {
            return vec![id.clone()];
        }
        // Check symbol name / qname.
        if let Some(nodes) = self.by_name.get(spec) {
            return nodes.clone();
        }
        // Fallback: exact file path.
        self.resolve_path_target(spec)
    }

    fn resolve_path_target(&self, path_spec: &str) -> Vec<CanonicalNodeId> {
        if let Some(nodes) = self.by_path.get(path_spec) {
            return nodes.clone();
        }
        // Prefix match for directories (e.g. `crates/core/src`)
        let prefix = path_spec.trim_end_matches('/');
        let with_slash = format!("{prefix}/");
        let mut out = Vec::new();
        for (p, nodes) in &self.by_path {
            if p == prefix || p.starts_with(&with_slash) {
                out.extend(nodes.iter().cloned());
            }
        }
        out
    }
}

fn build_visible_resolution_graph(
    pkg_graph: &PackageGraph,
    file_entries: &BTreeMap<String, FileGraphEntry>,
    fresh_scip: &BTreeMap<String, ScipExtFileEntry>,
    tsconfig_paths: &BTreeMap<String, String>,
    deadline: Instant,
) -> VisibleResolutionGraph {
    let mut g = VisibleResolutionGraph::default();
    let visible_paths: BTreeSet<String> = file_entries.keys().cloned().collect();

    // Map each visible file -> tightest package id, plus reverse package-cone lookup.
    let mut file_pkg: BTreeMap<String, Option<String>> = BTreeMap::new();
    for path in &visible_paths {
        file_pkg.insert(path.clone(), tightest_package_for_path(pkg_graph, path));
    }

    // Map Erlang `-module(mod)` name -> file path (visible files only).
    let mut erlang_modules: BTreeMap<String, String> = BTreeMap::new();
    // Map Go package dir -> all visible `.go` files in that dir.
    let mut go_dir_files: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // Register all visible file & definition nodes.
    let mut local_id_to_node: BTreeMap<(String, u32), CanonicalNodeId> = BTreeMap::new();
    let mut defs_by_file_and_name: BTreeMap<(String, String), Vec<CanonicalNodeId>> = BTreeMap::new();
    let mut defs_by_pkg_and_name: BTreeMap<(Option<String>, String), Vec<CanonicalNodeId>> =
        BTreeMap::new();
    let mut defs_by_name_global: BTreeMap<String, Vec<CanonicalNodeId>> = BTreeMap::new();

    for (path, entry) in file_entries {
        let pkg_id = file_pkg.get(path).cloned().flatten();
        let file_node = CanonicalNodeId {
            kind: NodeKind::File,
            path: path.clone(),
            pkg_id: pkg_id.clone(),
            qname: None,
            disambig: None,
        };
        g.register_node(file_node, None, None);

        if entry.lang == LangId::Go {
            let dir = parent_dir(path).to_owned();
            go_dir_files.entry(dir).or_default().push(path.clone());
        }

        for def in &entry.fragment.defs {
            if entry.lang == LangId::Erlang && def.kind == SymbolKind::Module {
                erlang_modules.insert(def.name.clone(), path.clone());
            }
            let qname = if def.qpath.is_empty() {
                def.name.clone()
            } else {
                def.qpath.join("::")
            };
            let sym_node = CanonicalNodeId {
                kind: NodeKind::Symbol,
                path: path.clone(),
                pkg_id: pkg_id.clone(),
                qname: Some(qname),
                disambig: Some(def.local_id),
            };
            g.register_node(sym_node.clone(), Some(def.kind), Some(def.start_line));
            local_id_to_node.insert((path.clone(), def.local_id), sym_node.clone());
            defs_by_file_and_name
                .entry((path.clone(), def.name.clone()))
                .or_default()
                .push(sym_node.clone());
            defs_by_pkg_and_name
                .entry((pkg_id.clone(), def.name.clone()))
                .or_default()
                .push(sym_node.clone());
            defs_by_name_global
                .entry(def.name.clone())
                .or_default()
                .push(sym_node);
        }
    }

    // Register fresh Tier-1 `.scip` definitions into `by_scip_symbol` (strictly for visible, un-dirtied files!).
    let mut scip_def_by_sym: BTreeMap<String, CanonicalNodeId> = BTreeMap::new();
    let mut scip_defs_by_file: BTreeMap<String, Vec<(u32, u32, CanonicalNodeId)>> = BTreeMap::new();
    for (path, scip_entry) in fresh_scip {
        let pkg_id = file_pkg.get(path).cloned().flatten();
        for r2 in &scip_entry.records {
            if r2.record.role == SymbolRole::Definition {
                let matched_ast = defs_by_file_and_name
                    .get(&(path.clone(), r2.record.name.clone()))
                    .and_then(|v| v.first())
                    .cloned();
                let nid = matched_ast.unwrap_or_else(|| {
                    let created = CanonicalNodeId {
                        kind: NodeKind::Symbol,
                        path: path.clone(),
                        pkg_id: pkg_id.clone(),
                        qname: Some(r2.record.name.clone()),
                        disambig: Some(r2.record.line),
                    };
                    g.register_node(created.clone(), Some(r2.record.kind), Some(r2.record.line));
                    created
                });
                g.by_scip_symbol
                    .insert(r2.record.symbol.clone(), nid.clone());
                scip_def_by_sym.insert(r2.record.symbol.clone(), nid.clone());
                let enc_s = r2.enclosing_start_line.unwrap_or(r2.record.line);
                let enc_e = r2.enclosing_end_line.unwrap_or(r2.record.end_line);
                scip_defs_by_file
                    .entry(path.clone())
                    .or_default()
                    .push((enc_s, enc_e, nid));
            }
        }
    }

    // Step 1: Add Tier-1 (`ScipExact`) edges for all fresh `.scip` files!
    for (path, scip_entry) in fresh_scip {
        if Instant::now() >= deadline {
            break;
        }
        let pkg_id = file_pkg.get(path).cloned().flatten();
        let file_node = CanonicalNodeId {
            kind: NodeKind::File,
            path: path.clone(),
            pkg_id,
            qname: None,
            disambig: None,
        };
        let file_defs = scip_defs_by_file.get(path);

        // 1a. `ScipRecV2` reference occurrences -> enclosing def (or file) calls/refs target def.
        for r2 in &scip_entry.records {
            if r2.record.role != SymbolRole::Reference {
                continue;
            }
            let Some(target_node) = scip_def_by_sym.get(&r2.record.symbol) else {
                continue;
            };
            let caller_node = find_scip_enclosing_def(file_defs, r2.record.line)
                .unwrap_or_else(|| file_node.clone());
            let ek = match r2.record.kind {
                SymbolKind::Function | SymbolKind::Method => EdgeKind::Calls,
                SymbolKind::Struct | SymbolKind::Enum | SymbolKind::Trait | SymbolKind::Interface | SymbolKind::Class => {
                    EdgeKind::TypeRef
                }
                _ => EdgeKind::References,
            };
            g.add_edge(
                caller_node,
                target_node.clone(),
                ek,
                EdgeConfidence::ScipExact,
                Some(r2.record.line),
            );
        }

        // 1b. `ScipRelEdge` explicit `relationships = 4` (`is_impl`, `is_type_def`, `is_ref`, `is_def`).
        for rel in &scip_entry.edges {
            let (Some(from_n), Some(to_n)) = (
                scip_def_by_sym.get(&rel.from_symbol),
                scip_def_by_sym.get(&rel.to_symbol),
            ) else {
                continue;
            };
            let ek = if rel.is_impl {
                EdgeKind::Implements
            } else if rel.is_type_def {
                EdgeKind::TypeRef
            } else {
                EdgeKind::References
            };
            g.add_edge(
                from_n.clone(),
                to_n.clone(),
                ek,
                EdgeConfidence::ScipExact,
                None,
            );
        }
    }

    // Step 2: Resolve file-level imports & build re-export barrel map (up to depth 4).
    // `file_import_bindings[file_path][local_name] -> Vec<target_file_path>`
    let mut direct_reexports: BTreeMap<String, Vec<(Option<String>, String)>> = BTreeMap::new();
    let mut resolved_file_imports: BTreeMap<String, Vec<(ImportFrag, Vec<String>)>> = BTreeMap::new();

    for (path, entry) in file_entries {
        if Instant::now() >= deadline {
            break;
        }
        let pkg_id = file_pkg.get(path).cloned().flatten();
        let from_file_node = CanonicalNodeId {
            kind: NodeKind::File,
            path: path.clone(),
            pkg_id: pkg_id.clone(),
            qname: None,
            disambig: None,
        };
        for imp in &entry.fragment.imports {
            let targets = resolve_import_target_paths(
                entry.lang,
                path,
                pkg_id.as_deref(),
                imp,
                pkg_graph,
                &visible_paths,
                &erlang_modules,
                &go_dir_files,
                tsconfig_paths,
            );
            for tpath in &targets {
                let to_file_node = CanonicalNodeId {
                    kind: NodeKind::File,
                    path: tpath.clone(),
                    pkg_id: file_pkg.get(tpath).cloned().flatten(),
                    qname: None,
                    disambig: None,
                };
                if !fresh_scip.contains_key(path) {
                    g.add_edge(
                        from_file_node.clone(),
                        to_file_node,
                        EdgeKind::Imports,
                        EdgeConfidence::AstScoped,
                        Some(imp.line),
                    );
                }
                if imp.import_kind == ImportKind::Reexport {
                    if imp.items.is_empty() || imp.items.iter().any(|it| it.is_glob) {
                        direct_reexports
                            .entry(path.clone())
                            .or_default()
                            .push((None, tpath.clone()));
                    } else {
                        for it in &imp.items {
                            let exported_name = it.alias.as_ref().unwrap_or(&it.orig).clone();
                            direct_reexports
                                .entry(path.clone())
                                .or_default()
                                .push((Some(exported_name), tpath.clone()));
                        }
                    }
                }
            }
            resolved_file_imports
                .entry(path.clone())
                .or_default()
                .push((imp.clone(), targets));
        }
    }

    // Step 3: Resolve Tier 2 (`AstScoped`), Tier 3 (`SamePkg`), and Tier 4 (`Ambiguous`) edges
    // for all visible files WITHOUT fresh `.scip` coverage (so unmodified `.scip` files keep Tier 1
    // authority exclusively, while dirty `@` files seamlessly fall back to Tier 2/3!).
    for (path, entry) in file_entries {
        if Instant::now() >= deadline {
            break;
        }
        if fresh_scip.contains_key(path) {
            continue;
        }
        let pkg_id = file_pkg.get(path).cloned().flatten();
        let file_node = CanonicalNodeId {
            kind: NodeKind::File,
            path: path.clone(),
            pkg_id: pkg_id.clone(),
            qname: None,
            disambig: None,
        };

        // Package-cone pre-pruning: allowed target packages = `{P} ∪ forward_workspace_deps(P)`.
        let forward_cone: Option<BTreeSet<String>> = pkg_id.as_ref().map(|pid| {
            pkg_graph.transitive_forward_workspace_deps(&BTreeSet::from([pid.clone()]))
        });

        // Build per-file local import binding map (`local_name -> Vec<(target_file, orig_name)>`)
        // plus wildcard-imported files and module-alias imports.
        let mut explicit_bindings: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut wildcard_files: Vec<String> = Vec::new();
        let mut mod_aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();

        if let Some(imps) = resolved_file_imports.get(path) {
            for (imp, target_files) in imps {
                for tf in target_files {
                    if imp.items.is_empty() {
                        wildcard_files.push(tf.clone());
                    }
                    for it in &imp.items {
                        if it.is_glob {
                            wildcard_files.push(tf.clone());
                            if let Some(ref al) = it.alias {
                                mod_aliases.entry(al.clone()).or_default().push(tf.clone());
                            }
                        } else {
                            let local_name = it.alias.as_ref().unwrap_or(&it.orig).clone();
                            let orig_name = if it.orig == "default" {
                                local_name.clone()
                            } else {
                                it.orig.clone()
                            };
                            explicit_bindings
                                .entry(local_name.clone())
                                .or_default()
                                .push((tf.clone(), orig_name));
                            mod_aliases.entry(local_name).or_default().push(tf.clone());
                        }
                    }
                }
            }
        }

        // Heritage / trait / behaviour relations (`RelFrag`).
        for rel in &entry.fragment.rels {
            let from_node = local_id_to_node
                .get(&(path.clone(), rel.from_local_id))
                .cloned()
                .unwrap_or_else(|| file_node.clone());
            let target_short = rel
                .target_expr
                .rsplit([':', '.'])
                .next()
                .unwrap_or(&rel.target_expr);
            if let Some((targets, conf)) = resolve_symbol_reference(
                path,
                entry.lang,
                &pkg_id,
                forward_cone.as_ref(),
                &[],
                target_short,
                &explicit_bindings,
                &wildcard_files,
                &mod_aliases,
                &direct_reexports,
                &erlang_modules,
                &go_dir_files,
                &defs_by_file_and_name,
                &defs_by_pkg_and_name,
                &defs_by_name_global,
            ) {
                for t in targets {
                    g.add_edge(from_node.clone(), t, rel.edge_kind, conf, Some(rel.line));
                }
            }
        }

        // Call, method-call, and type references (`RefFrag`).
        for rf in &entry.fragment.refs {
            let from_node = rf
                .enclosing_local_id
                .and_then(|eid| local_id_to_node.get(&(path.clone(), eid)).cloned())
                .unwrap_or_else(|| file_node.clone());
            let edge_kind = match rf.ref_kind {
                RefKind::Call | RefKind::MethodCall => EdgeKind::Calls,
                RefKind::TypeRef => EdgeKind::TypeRef,
                RefKind::Ref => EdgeKind::References,
            };
            if let Some((targets, conf)) = resolve_symbol_reference(
                path,
                entry.lang,
                &pkg_id,
                forward_cone.as_ref(),
                &rf.qualifier,
                &rf.raw_name,
                &explicit_bindings,
                &wildcard_files,
                &mod_aliases,
                &direct_reexports,
                &erlang_modules,
                &go_dir_files,
                &defs_by_file_and_name,
                &defs_by_pkg_and_name,
                &defs_by_name_global,
            ) {
                for t in targets {
                    g.add_edge(from_node.clone(), t, edge_kind, conf, Some(rf.line));
                }
            }
        }
    }

    g
}

fn find_scip_enclosing_def(
    defs: Option<&Vec<(u32, u32, CanonicalNodeId)>>,
    line: u32,
) -> Option<CanonicalNodeId> {
    let defs = defs?;
    let mut best: Option<(u32, &CanonicalNodeId)> = None;
    for (s, e, nid) in defs {
        if line >= *s && line <= *e {
            let span = e.saturating_sub(*s);
            if best.is_none_or(|(bspan, _)| span <= bspan) {
                best = Some((span, nid));
            }
        }
    }
    best.map(|(_, nid)| nid.clone())
}

#[allow(clippy::too_many_arguments)]
fn resolve_symbol_reference(
    caller_path: &str,
    lang: LangId,
    caller_pkg: &Option<String>,
    forward_cone: Option<&BTreeSet<String>>,
    qualifier: &[String],
    raw_name: &str,
    explicit_bindings: &BTreeMap<String, Vec<(String, String)>>,
    wildcard_files: &[String],
    mod_aliases: &BTreeMap<String, Vec<String>>,
    direct_reexports: &BTreeMap<String, Vec<(Option<String>, String)>>,
    erlang_modules: &BTreeMap<String, String>,
    go_dir_files: &BTreeMap<String, Vec<String>>,
    defs_by_file_and_name: &BTreeMap<(String, String), Vec<CanonicalNodeId>>,
    defs_by_pkg_and_name: &BTreeMap<(Option<String>, String), Vec<CanonicalNodeId>>,
    defs_by_name_global: &BTreeMap<String, Vec<CanonicalNodeId>>,
) -> Option<(Vec<CanonicalNodeId>, EdgeConfidence)> {
    // Tier 2a: Qualified Erlang remote call `mod:fun(...)`
    if lang == LangId::Erlang
        && let Some(mod_q) = qualifier.last()
        && let Some(mod_path) = erlang_modules.get(mod_q)
        && let Some(defs) = defs_by_file_and_name.get(&(mod_path.clone(), raw_name.to_owned()))
    {
        return Some((defs.clone(), EdgeConfidence::AstScoped));
    }

    // Tier 2b: Explicit imported binding (unfolding barrel re-exports up to MAX_IMPORT_CHAIN_DEPTH = 4).
    if qualifier.is_empty()
        && let Some(bindings) = explicit_bindings.get(raw_name)
    {
        let mut resolved = Vec::new();
        for (target_file, orig_name) in bindings {
            unfold_def_in_file(
                target_file,
                orig_name,
                direct_reexports,
                defs_by_file_and_name,
                0,
                &mut BTreeSet::new(),
                &mut resolved,
            );
        }
        if !resolved.is_empty() {
            return Some((resolved, EdgeConfidence::AstScoped));
        }
    }

    // Tier 2c: Qualified call/ref via imported module alias (`mod_alias::fn` or `pkg.Func`).
    if let Some(first_q) = qualifier.first() {
        if let Some(target_files) = mod_aliases.get(first_q) {
            let mut resolved = Vec::new();
            for tf in target_files {
                unfold_def_in_file(
                    tf,
                    raw_name,
                    direct_reexports,
                    defs_by_file_and_name,
                    0,
                    &mut BTreeSet::new(),
                    &mut resolved,
                );
            }
            if !resolved.is_empty() {
                return Some((resolved, EdgeConfidence::AstScoped));
            }
        }
        // Check qualified match inside the package cone (`qual` matches module/dir/file stem).
        if let Some(last_q) = qualifier.last()
            && !matches!(last_q.as_str(), "self" | "Self" | "this" | "crate" | "super")
            && let Some(global_cands) = defs_by_name_global.get(raw_name)
        {
            let cone_matched: Vec<CanonicalNodeId> = global_cands
                .iter()
                .filter(|n| {
                    in_package_cone(&n.pkg_id, forward_cone) && path_matches_qual(&n.path, last_q)
                })
                .cloned()
                .collect();
            if cone_matched.len() == 1 {
                return Some((cone_matched, EdgeConfidence::AstScoped));
            }
        }
    }

    // Tier 2d: Same-file definition.
    if qualifier.is_empty()
        && let Some(same_file) = defs_by_file_and_name.get(&(caller_path.to_owned(), raw_name.to_owned()))
    {
        return Some((same_file.clone(), EdgeConfidence::AstScoped));
    }

    // Tier 2e: Go same-directory package scope.
    if lang == LangId::Go && qualifier.is_empty() {
        let dir = parent_dir(caller_path);
        if let Some(dir_files) = go_dir_files.get(dir) {
            let mut resolved = Vec::new();
            for f in dir_files {
                if let Some(defs) = defs_by_file_and_name.get(&(f.clone(), raw_name.to_owned())) {
                    resolved.extend(defs.iter().cloned());
                }
            }
            if !resolved.is_empty() {
                return Some((resolved, EdgeConfidence::AstScoped));
            }
        }
    }

    // Tier 2f: Wildcard / barrel imports (`use foo::*;`, `export * from './bar'`).
    if !wildcard_files.is_empty() {
        let mut resolved = Vec::new();
        for wf in wildcard_files {
            unfold_def_in_file(
                wf,
                raw_name,
                direct_reexports,
                defs_by_file_and_name,
                0,
                &mut BTreeSet::new(),
                &mut resolved,
            );
        }
        if resolved.len() == 1 {
            return Some((resolved, EdgeConfidence::AstScoped));
        }
    }

    // Tier 3 (`SamePkg`): unqualified call/method with `1..=4` candidates inside the same package
    // (excluding unscoped ultra-common names like `new`, `get`, `log`, `Option`, which drop to Tier 4).
    let is_common_unscoped = matches!(raw_name, "new" | "get" | "log" | "Option");
    if let Some(same_pkg_cands) = defs_by_pkg_and_name.get(&(caller_pkg.clone(), raw_name.to_owned())) {
        if !is_common_unscoped && same_pkg_cands.len() <= SAME_PKG_CANDIDATE_CAP {
            return Some((same_pkg_cands.clone(), EdgeConfidence::SamePkg));
        }
        return Some((same_pkg_cands.clone(), EdgeConfidence::Ambiguous));
    }

    // Tier 4 (`Ambiguous`): unscoped cross-package identifier inside the package cone.
    if let Some(global_cands) = defs_by_name_global.get(raw_name) {
        let cone_cands: Vec<CanonicalNodeId> = global_cands
            .iter()
            .filter(|n| in_package_cone(&n.pkg_id, forward_cone))
            .cloned()
            .collect();
        if !cone_cands.is_empty() {
            return Some((cone_cands, EdgeConfidence::Ambiguous));
        }
    }

    None
}

fn unfold_def_in_file(
    file: &str,
    name: &str,
    direct_reexports: &BTreeMap<String, Vec<(Option<String>, String)>>,
    defs_by_file_and_name: &BTreeMap<(String, String), Vec<CanonicalNodeId>>,
    depth: usize,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<CanonicalNodeId>,
) {
    if depth > MAX_IMPORT_CHAIN_DEPTH || !visited.insert(file.to_owned()) {
        return;
    }
    if let Some(defs) = defs_by_file_and_name.get(&(file.to_owned(), name.to_owned())) {
        for d in defs {
            if !out.contains(d) {
                out.push(d.clone());
            }
        }
        return;
    }
    if let Some(reexports) = direct_reexports.get(file) {
        for (exp_name_opt, next_file) in reexports {
            if exp_name_opt.is_none() || exp_name_opt.as_deref() == Some(name) {
                unfold_def_in_file(
                    next_file,
                    name,
                    direct_reexports,
                    defs_by_file_and_name,
                    depth + 1,
                    visited,
                    out,
                );
            }
        }
    }
}

fn in_package_cone(target_pkg: &Option<String>, forward_cone: Option<&BTreeSet<String>>) -> bool {
    match (target_pkg, forward_cone) {
        (Some(tp), Some(cone)) => cone.contains(tp),
        _ => true,
    }
}

fn path_matches_qual(path: &str, qual: &str) -> bool {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let stem = fname.split('.').next().unwrap_or(fname);
    if stem == qual || stem.replace('-', "_") == qual {
        return true;
    }
    if matches!(stem, "mod" | "lib" | "index" | "__init__") {
        let pdir = parent_dir(path);
        let seg = pdir.rsplit('/').next().unwrap_or(pdir);
        if seg == qual || seg.replace('-', "_") == qual {
            return true;
        }
    }
    path.split('/')
        .any(|s| s == qual || s.replace('-', "_") == qual)
}

#[allow(clippy::too_many_arguments)]
fn resolve_import_target_paths(
    lang: LangId,
    caller_path: &str,
    caller_pkg_id: Option<&str>,
    imp: &ImportFrag,
    pkg_graph: &PackageGraph,
    visible_paths: &BTreeSet<String>,
    erlang_modules: &BTreeMap<String, String>,
    go_dir_files: &BTreeMap<String, Vec<String>>,
    tsconfig_paths: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let spec = imp.raw_spec.as_str();
    if spec.is_empty() {
        return out;
    }
    match lang {
        LangId::Rust => {
            let caller_dir = parent_dir(caller_path);
            let pkg_dir = caller_pkg_id
                .and_then(|pid| pkg_graph.packages.get(pid))
                .map(|p| p.dir.as_str())
                .unwrap_or("");
            let src_root = if pkg_dir.is_empty() {
                "src".to_owned()
            } else {
                format!("{pkg_dir}/src")
            };
            let parts: Vec<&str> = spec.split("::").filter(|s| !s.is_empty()).collect();
            if parts.is_empty() {
                return out;
            }
            match parts[0] {
                "crate" => {
                    let tail = &parts[1..];
                    probe_rust_mod(&src_root, tail, visible_paths, &mut out);
                }
                "super" => {
                    let parent = parent_dir(caller_dir);
                    probe_rust_mod(parent, &parts[1..], visible_paths, &mut out);
                }
                "self" => {
                    probe_rust_mod(caller_dir, &parts[1..], visible_paths, &mut out);
                }
                first => {
                    // Relative `mod foo;`
                    if parts.len() == 1 && imp.import_kind == ImportKind::Relative {
                        probe_rust_mod(caller_dir, &parts, visible_paths, &mut out);
                        let stem = caller_path
                            .rsplit('/')
                            .next()
                            .unwrap_or("")
                            .strip_suffix(".rs")
                            .unwrap_or("");
                        if !matches!(stem, "lib" | "main" | "mod") {
                            let sub_base = if caller_dir.is_empty() {
                                stem.to_owned()
                            } else {
                                format!("{caller_dir}/{stem}")
                            };
                            probe_rust_mod(&sub_base, &parts, visible_paths, &mut out);
                        }
                    } else {
                        // External workspace crate (`-` normalized to `_`).
                        for pkg in pkg_graph.packages.values() {
                            if pkg.adapter == PackageAdapter::Cargo
                                && pkg.name.replace('-', "_") == first
                            {
                                let dep_src = if pkg.dir.is_empty() {
                                    "src".to_owned()
                                } else {
                                    format!("{}/src", pkg.dir)
                                };
                                probe_rust_mod(&dep_src, &parts[1..], visible_paths, &mut out);
                            }
                        }
                    }
                }
            }
        }
        LangId::TypeScript | LangId::JavaScript => {
            let caller_dir = parent_dir(caller_path);
            if spec.starts_with("./") || spec.starts_with("../") {
                let joined = normalize_rel_join(caller_dir, spec);
                probe_ts_js_path(&joined, visible_paths, &mut out);
            } else {
                // Check `tsconfig.json` path alias prefixes (e.g. `@/* -> src/*`).
                for (pat_prefix, target_prefix) in tsconfig_paths {
                    if let Some(rest) = spec.strip_prefix(pat_prefix.as_str()) {
                        let mapped = format!("{target_prefix}{rest}");
                        probe_ts_js_path(&mapped, visible_paths, &mut out);
                    }
                }
                // Workspace JS package specifier (`@scope/pkg` or `pkg/subpath`).
                for pkg in pkg_graph.packages.values() {
                    if matches!(
                        pkg.adapter,
                        PackageAdapter::Pnpm | PackageAdapter::Npm | PackageAdapter::Yarn
                    ) {
                        if spec == pkg.name {
                            let base = if pkg.dir.is_empty() {
                                "src/index".to_owned()
                            } else {
                                format!("{}/src/index", pkg.dir)
                            };
                            probe_ts_js_path(&base, visible_paths, &mut out);
                            if !pkg.dir.is_empty() {
                                probe_ts_js_path(&pkg.dir, visible_paths, &mut out);
                            }
                        } else if let Some(sub) = spec.strip_prefix(&format!("{}/", pkg.name)) {
                            let base = if pkg.dir.is_empty() {
                                sub.to_owned()
                            } else {
                                format!("{}/{sub}", pkg.dir)
                            };
                            probe_ts_js_path(&base, visible_paths, &mut out);
                        }
                    }
                }
            }
        }
        LangId::Go => {
            for pkg in pkg_graph.packages.values() {
                if pkg.adapter == PackageAdapter::Go {
                    let rel_dir = if spec == pkg.name {
                        Some(pkg.dir.clone())
                    } else {
                        spec.strip_prefix(&format!("{}/", pkg.name)).map(|sub| {
                            if pkg.dir.is_empty() {
                                sub.to_owned()
                            } else {
                                format!("{}/{sub}", pkg.dir)
                            }
                        })
                    };
                    if let Some(d) = rel_dir
                        && let Some(files) = go_dir_files.get(&d)
                    {
                        out.extend(files.iter().cloned());
                    }
                }
            }
        }
        LangId::Python => {
            let caller_dir = parent_dir(caller_path);
            if spec.starts_with('.') {
                let dots = spec.bytes().take_while(|&b| b == b'.').count();
                let mut base = caller_dir.to_owned();
                for _ in 1..dots {
                    base = parent_dir(&base).to_owned();
                }
                let rest = spec[dots..].replace('.', "/");
                let joined = if rest.is_empty() {
                    base
                } else if base.is_empty() {
                    rest
                } else {
                    format!("{base}/{rest}")
                };
                probe_py_path(&joined, visible_paths, &mut out);
            } else {
                let rel = spec.replace('.', "/");
                probe_py_path(&rel, visible_paths, &mut out);
                for pkg in pkg_graph.packages.values() {
                    if pkg.adapter == PackageAdapter::Uv && !pkg.dir.is_empty() {
                        probe_py_path(&format!("{}/{rel}", pkg.dir), visible_paths, &mut out);
                        probe_py_path(&format!("{}/src/{rel}", pkg.dir), visible_paths, &mut out);
                    }
                }
            }
        }
        LangId::Erlang => {
            if let Some(mpath) = erlang_modules.get(spec) {
                out.push(mpath.clone());
            } else {
                // `-include("foo.hrl")` or `-include_lib("app/include/foo.hrl")`
                let caller_dir = parent_dir(caller_path);
                let direct = normalize_rel_join(caller_dir, spec);
                if visible_paths.contains(&direct) {
                    out.push(direct);
                } else {
                    let suffix = format!("/{spec}");
                    for p in visible_paths {
                        if p == spec || p.ends_with(&suffix) {
                            out.push(p.clone());
                            break;
                        }
                    }
                }
            }
        }
        LangId::C | LangId::Cpp => {
            let caller_dir = parent_dir(caller_path);
            let direct = normalize_rel_join(caller_dir, spec);
            if visible_paths.contains(&direct) {
                out.push(direct);
            } else if visible_paths.contains(spec) {
                out.push(spec.to_owned());
            }
        }
        LangId::Unknown => {}
    }
    out.sort();
    out.dedup();
    out
}

fn probe_rust_mod(
    base: &str,
    parts: &[&str],
    visible_paths: &BTreeSet<String>,
    out: &mut Vec<String>,
) {
    if parts.is_empty() {
        for entry in ["lib.rs", "main.rs", "mod.rs"] {
            let cand = if base.is_empty() {
                entry.to_owned()
            } else {
                format!("{base}/{entry}")
            };
            if visible_paths.contains(&cand) {
                out.push(cand);
                return;
            }
        }
        return;
    }
    let rel = parts.join("/");
    let joined = if base.is_empty() {
        rel
    } else {
        format!("{base}/{rel}")
    };
    for cand in [format!("{joined}.rs"), format!("{joined}/mod.rs")] {
        if visible_paths.contains(&cand) {
            out.push(cand);
            return;
        }
    }
    // If `parts` ends with a symbol/module segment, also check parent module file.
    if parts.len() > 1 {
        probe_rust_mod(base, &parts[..parts.len() - 1], visible_paths, out);
    } else {
        probe_rust_mod(base, &[], visible_paths, out);
    }
}

fn probe_ts_js_path(base: &str, visible_paths: &BTreeSet<String>, out: &mut Vec<String>) {
    if visible_paths.contains(base) {
        out.push(base.to_owned());
        return;
    }
    // Strip explicit `.js`/`.mjs`/`.cjs` extension when TS imports emit JS extension.
    let stem = base
        .strip_suffix(".js")
        .or_else(|| base.strip_suffix(".mjs"))
        .or_else(|| base.strip_suffix(".cjs"))
        .unwrap_or(base);
    const SUFFIXES: &[&str] = &[
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.js",
        "/index.jsx",
    ];
    for suf in SUFFIXES {
        let cand = format!("{stem}{suf}");
        if visible_paths.contains(&cand) {
            out.push(cand);
            return;
        }
    }
}

fn probe_py_path(base: &str, visible_paths: &BTreeSet<String>, out: &mut Vec<String>) {
    for cand in [
        format!("{base}.py"),
        format!("{base}.pyi"),
        format!("{base}/__init__.py"),
    ] {
        if visible_paths.contains(&cand) {
            out.push(cand);
            return;
        }
    }
}

fn load_visible_tsconfig_paths(
    store: &dyn StoreBackend,
    visible_files: &BTreeMap<String, &EffectiveFile>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (path, ef) in visible_files {
        if !(path == "tsconfig.json" || path.ends_with("/tsconfig.json")) {
            continue;
        }
        let Ok(Some(text)) = ef.read_utf8(store) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let base_dir = parent_dir(path);
        let base_url = val
            .get("compilerOptions")
            .and_then(|c| c.get("baseUrl"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(".");
        let root_base = normalize_rel_join(base_dir, base_url);
        if let Some(paths_obj) = val
            .get("compilerOptions")
            .and_then(|c| c.get("paths"))
            .and_then(serde_json::Value::as_object)
        {
            for (k, v) in paths_obj {
                let Some(first_target) = v
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let k_prefix = k.strip_suffix('*').unwrap_or(k);
                let t_prefix = first_target.strip_suffix('*').unwrap_or(first_target);
                let mapped = normalize_rel_join(&root_base, t_prefix);
                out.insert(k_prefix.to_owned(), mapped);
            }
        }
    }
    out
}

// ── Incremental `derive_step` Staging & Checkpoint Backfill (`kind = 8`) ────

/// Stage incremental `DERIVED_KIND_CODE_GRAPH = 8` updates for landing `main@main_seq` into `batch`.
///
/// - Scans ONLY paths touched in `(prev_tree..new_tree)` (skipping `SKIP_DIRS`), caching `BlobFragment`s
///   in `frag_cache` and `0x01 | blob_id` so identical blobs are never re-scanned.
/// - Stages `0x04 | main_seq` `GraphLandingDelta`.
/// - Every `CODE_GRAPH_CHECKPOINT_INTERVAL = 100` landings, writes `0x02 | main_seq | path_id`
///   `FileGraphBucket`s, `0x03 | main_seq | token_hash` `RefTokenBucket`s, and `0x07` `GraphMeta`,
///   pruning stale checkpoints and deltas `<= main_seq`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_code_graph_step(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    main_seq: u64,
    prev_tree_id: Option<&ObjectId>,
    new_tree_id: &ObjectId,
    diff: &BTreeMap<String, Option<ObjectId>>,
    frag_cache: &mut HashMap<ObjectId, BlobFragment>,
) -> Result<bool, DerivedError> {
    let mut manifest_changed = false;
    let mut upserted_paths: Vec<FileGraphEntry> = Vec::new();
    let mut removed_paths: Vec<String> = Vec::new();
    let mut touched_blob_ids: BTreeSet<ObjectId> = BTreeSet::new();

    for (path, opt_blob) in diff {
        if is_snapshot_input_path(path) {
            manifest_changed = true;
        }
        if path_in_skip_dir(path) || path.starts_with(".wot/") {
            continue;
        }
        match opt_blob {
            Some(blob_id) => {
                let lang = LangId::from_path(path);
                if lang == LangId::Unknown {
                    continue;
                }
                let frag = load_or_scan_blob_fragment_for_batch(
                    store,
                    batch,
                    repo,
                    lang,
                    blob_id,
                    frag_cache,
                )?;
                touched_blob_ids.insert(*blob_id);
                upserted_paths.push(FileGraphEntry {
                    path: path.clone(),
                    blob_id: *blob_id,
                    lang,
                    pkg_id: None,
                    fragment: frag,
                });
            }
            None => {
                removed_paths.push(path.clone());
            }
        }
    }

    if main_seq > 0 && main_seq.is_multiple_of(CODE_GRAPH_CHECKPOINT_INTERVAL) {
        // Drop earlier `0x02`/`0x03`/`0x04`(`<= main_seq`)/`0x07` ops staged in this same `WriteBatch`.
        let pfx_02 = derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x02]);
        let pfx_03 = derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x03]);
        let pfx_04 = derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x04]);
        let key_07 = graph_meta_key(repo);
        batch.ops.retain(|op| match op {
            BatchOp::Put {
                partition: KvPartition::Derived,
                key,
                ..
            } => {
                if key.starts_with(&pfx_02) || key.starts_with(&pfx_03) || *key == key_07 {
                    return false;
                }
                if key.starts_with(&pfx_04) && key.len() == pfx_04.len() + 8 {
                    let s = u64::from_be_bytes(key[pfx_04.len()..].try_into().expect("8 bytes"));
                    return s > main_seq;
                }
                true
            }
            _ => true,
        });

        // Prune persisted old checkpoints and deltas `<= main_seq`.
        for pfx in [&pfx_02, &pfx_03] {
            for (k, _) in store.kv_prefix_scan(KvPartition::Derived, pfx)? {
                batch.delete(KvPartition::Derived, k);
            }
        }
        for (k, _) in store.kv_prefix_scan(KvPartition::Derived, &pfx_04)? {
            if k.len() == pfx_04.len() + 8 {
                let s = u64::from_be_bytes(k[pfx_04.len()..].try_into().expect("8 bytes"));
                if s <= main_seq {
                    batch.delete(KvPartition::Derived, k);
                }
            }
        }

        stage_checkpoint_for_tree(store, batch, repo, main_seq, new_tree_id, frag_cache)?;
    } else {
        let delta = GraphLandingDelta {
            main_seq,
            upserted_paths,
            removed_paths,
            manifest_changed,
            touched_blob_ids: touched_blob_ids.into_iter().collect(),
        };
        batch.put(
            KvPartition::Derived,
            graph_landing_delta_key(repo, main_seq),
            delta.to_cbor_bytes()?,
        );
    }

    let _ = prev_tree_id;
    Ok(manifest_changed)
}

/// Stage `0x05 | manifest_tree_hash` `PkgOwnersSnapshot` and `0x08` latest pointer for
/// `(repo, tree_id)` into `batch` (lenient fallback on malformed manifest/owners/checks).
pub fn stage_pkg_owners_snapshot(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    tree_id: &ObjectId,
) -> Result<PkgOwnersSnapshot, DerivedError> {
    stage_pkg_owners_snapshot_inner(store, batch, repo, tree_id, false)
}

/// Stage `0x05 | manifest_tree_hash` `PkgOwnersSnapshot` and `0x08` latest pointer for
/// `(repo, tree_id)` into `batch`, failing closed on malformed manifests, `OWNERS`, or `.wot/config.toml`.
pub fn stage_pkg_owners_snapshot_strict(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    tree_id: &ObjectId,
) -> Result<PkgOwnersSnapshot, DerivedError> {
    stage_pkg_owners_snapshot_inner(store, batch, repo, tree_id, true)
}

fn stage_pkg_owners_snapshot_inner(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    tree_id: &ObjectId,
    strict_manifests_and_owners: bool,
) -> Result<PkgOwnersSnapshot, DerivedError> {
    let mut all_files = BTreeMap::new();
    collect_effective_tree_files(store, tree_id, "", &mut all_files)?;
    let (manifest_entries, dir_counts) = compute_manifest_and_dir_summary(&all_files);
    let manifest_tree_hash = compute_manifest_tree_hash(&manifest_entries, &dir_counts);
    let (snap, _clean) = build_pkg_owners_snapshot_from_effective(
        store,
        &all_files,
        manifest_tree_hash,
        &manifest_entries,
        strict_manifests_and_owners,
        false,
    )?;
    batch.put(
        KvPartition::Derived,
        pkg_owners_snapshot_key(repo, &manifest_tree_hash),
        snap.to_cbor_bytes()?,
    );
    batch.put(
        KvPartition::Derived,
        latest_pkg_owners_snapshot_key(repo),
        manifest_tree_hash.as_bytes().to_vec(),
    );
    Ok(snap)
}

/// Explicitly backfill a full `kind = 8` checkpoint (`0x01`, `0x02`, `0x03`, `0x05`, `0x07`) for `(repo, ckpt_seq, tree_id)`.
pub fn backfill_code_graph_checkpoint(
    store: &dyn StoreBackend,
    repo: &str,
    ckpt_seq: u64,
    tree_id: &ObjectId,
) -> Result<GraphMeta, DerivedError> {
    let mut batch = WriteBatch::new();
    let mut frag_cache = HashMap::new();
    let meta = stage_checkpoint_for_tree(store, &mut batch, repo, ckpt_seq, tree_id, &mut frag_cache)?;
    stage_pkg_owners_snapshot(store, &mut batch, repo, tree_id)?;
    store.kv_write_batch(batch)?;
    Ok(meta)
}

fn stage_checkpoint_for_tree(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    ckpt_seq: u64,
    tree_id: &ObjectId,
    frag_cache: &mut HashMap<ObjectId, BlobFragment>,
) -> Result<GraphMeta, DerivedError> {
    let mut all_files = BTreeMap::new();
    collect_effective_tree_files(store, tree_id, "", &mut all_files)?;

    let mut fg_buckets: BTreeMap<[u8; 8], FileGraphBucket> = BTreeMap::new();
    let mut rt_buckets: BTreeMap<[u8; 8], RefTokenBucket> = BTreeMap::new();
    let mut total_indexed_files = 0u64;

    for (path, ef) in &all_files {
        if path.starts_with(".wot/") || path_in_skip_dir(path) {
            continue;
        }
        let lang = LangId::from_path(path);
        if lang == LangId::Unknown {
            continue;
        }
        let EffectiveFile::Blob(blob_id) = ef else {
            continue;
        };
        let frag =
            load_or_scan_blob_fragment_for_batch(store, batch, repo, lang, blob_id, frag_cache)?;
        total_indexed_files += 1;

        for tok in &frag.ref_tokens {
            let th = blake3_trunc8(tok.as_bytes());
            rt_buckets.entry(th).or_default().add_path(tok, path);
        }

        let ph = blake3_trunc8(path.as_bytes());
        fg_buckets.entry(ph).or_default().upsert(FileGraphEntry {
            path: path.clone(),
            blob_id: *blob_id,
            lang,
            pkg_id: None,
            fragment: frag,
        });
    }

    for (ph, bucket) in fg_buckets {
        batch.put(
            KvPartition::Derived,
            file_graph_bucket_key_by_hash(repo, ckpt_seq, &ph),
            bucket.to_cbor_bytes()?,
        );
    }
    for (th, bucket) in rt_buckets {
        batch.put(
            KvPartition::Derived,
            ref_token_bucket_key_by_hash(repo, ckpt_seq, &th),
            bucket.to_cbor_bytes()?,
        );
    }

    let meta = GraphMeta {
        latest_ckpt_seq: ckpt_seq,
        ckpt_interval: CODE_GRAPH_CHECKPOINT_INTERVAL,
        total_indexed_files,
    };
    batch.put(KvPartition::Derived, graph_meta_key(repo), meta.to_cbor_bytes()?);
    Ok(meta)
}

fn load_or_scan_blob_fragment_for_batch(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    lang: LangId,
    blob_id: &ObjectId,
    frag_cache: &mut HashMap<ObjectId, BlobFragment>,
) -> Result<BlobFragment, DerivedError> {
    if let Some(cached) = frag_cache.get(blob_id) {
        return Ok(cached.clone());
    }
    let key = blob_fragment_key(repo, blob_id);
    if let Some(raw) = store.kv_get(KvPartition::Derived, &key)?
        && let Ok(frag) = BlobFragment::from_cbor_bytes(&raw)
        && frag.schema_ver == BLOB_FRAGMENT_SCHEMA_VER
        && frag.lang == lang
    {
        frag_cache.insert(*blob_id, frag.clone());
        return Ok(frag);
    }
    let frag = match read_raw_blob_opt(store, blob_id)? {
        Some(bytes) => scan_blob_fragment(lang, &bytes),
        None => BlobFragment::skipped(lang),
    };
    batch.put(KvPartition::Derived, key, frag.to_cbor_bytes()?);
    frag_cache.insert(*blob_id, frag.clone());
    Ok(frag)
}

/// Read persisted `GraphMeta` (`0x07`) for `repo`.
pub fn read_graph_meta(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Option<GraphMeta>, DerivedError> {
    match store.kv_get(KvPartition::Derived, &graph_meta_key(repo))? {
        Some(raw) => Ok(Some(GraphMeta::from_cbor_bytes(&raw)?)),
        None => Ok(None),
    }
}

fn collect_impact_priority_paths(opts: &ImpactOptions) -> Vec<String> {
    let mut out = opts.paths.clone();
    for spec in opts
        .symbols
        .iter()
        .map(String::as_str)
        .chain(opts.from.as_deref())
        .chain(opts.to.as_deref())
    {
        if let Some((path_part, _)) = spec.split_once("::")
            && !path_part.is_empty()
        {
            out.push(path_part.to_owned());
        }
    }
    out
}

fn matches_priority_path(path: &str, priority_paths: &[String]) -> bool {
    priority_paths.iter().any(|raw| {
        let norm = raw
            .trim()
            .trim_start_matches("./")
            .trim_start_matches('/')
            .trim_end_matches('/');
        if norm.is_empty() {
            return false;
        }
        path == norm || path.starts_with(&format!("{norm}/"))
    })
}

#[allow(clippy::too_many_arguments)]
fn load_visible_file_graph_entries(
    store: &dyn StoreBackend,
    repo: &str,
    visible_files: &BTreeMap<String, &EffectiveFile>,
    ckpt_seq_opt: Option<u64>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    allow_scan_miss: bool,
    priority_paths: &[String],
    deadline: Instant,
) -> Result<(BTreeMap<String, FileGraphEntry>, bool), DerivedError> {
    let mut cached_by_path: BTreeMap<String, FileGraphEntry> = BTreeMap::new();
    let mut timed_out = false;

    // 1. Load checkpoint `0x02` entries ONLY for visible paths when a checkpoint exists.
    if let Some(ckpt_seq) = ckpt_seq_opt {
        let pfx = file_graph_ckpt_prefix(repo, ckpt_seq);
        for (_k, raw) in store.kv_prefix_scan(KvPartition::Derived, &pfx)? {
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            if let Ok(bucket) = FileGraphBucket::from_cbor_bytes(&raw) {
                for entry in bucket.entries {
                    if let Some(ef) = visible_files.get(&entry.path)
                        && ef.id() == entry.blob_id
                        && !overlay.contains_key(&entry.path)
                    {
                        cached_by_path.insert(entry.path.clone(), entry);
                    }
                }
            }
        }
    }

    // 2. Replay `0x04` deltas atop checkpoint strictly for visible paths.
    let delta_pfx = derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[0x04]);
    let min_seq = ckpt_seq_opt.unwrap_or(0);
    if !timed_out {
        for (k, raw) in store.kv_prefix_scan(KvPartition::Derived, &delta_pfx)? {
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            if k.len() == delta_pfx.len() + 8 {
                let seq = u64::from_be_bytes(k[delta_pfx.len()..].try_into().expect("8 bytes"));
                if seq <= min_seq {
                    continue;
                }
                if let Ok(delta) = GraphLandingDelta::from_cbor_bytes(&raw) {
                    for rem in &delta.removed_paths {
                        cached_by_path.remove(rem);
                    }
                    for entry in delta.upserted_paths {
                        if let Some(ef) = visible_files.get(&entry.path)
                            && ef.id() == entry.blob_id
                            && !overlay.contains_key(&entry.path)
                        {
                            cached_by_path.insert(entry.path.clone(), entry);
                        }
                    }
                }
            }
        }
    }

    // 3. Fill any missing or dirty `@` visible source files using `0x01 | blob_id` or in-memory scan (ZERO store writes!),
    // scanning any explicit `priority_paths` first so targeted queries always index their seeds.
    if allow_scan_miss {
        let mut priority_scanned: BTreeSet<&str> = BTreeSet::new();
        if !priority_paths.is_empty() {
            for (path, &ef) in visible_files {
                if !matches_priority_path(path, priority_paths) {
                    continue;
                }
                if priority_scanned.len() >= 64 && Instant::now() >= deadline {
                    timed_out = true;
                    break;
                }
                scan_or_load_visible_file_entry(store, repo, path, ef, &mut cached_by_path)?;
                priority_scanned.insert(path.as_str());
            }
        }
        if !timed_out {
            for (path, &ef) in visible_files {
                if priority_scanned.contains(path.as_str()) {
                    continue;
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    break;
                }
                scan_or_load_visible_file_entry(store, repo, path, ef, &mut cached_by_path)?;
            }
        }
    }

    Ok((cached_by_path, timed_out))
}

fn scan_or_load_visible_file_entry(
    store: &dyn StoreBackend,
    repo: &str,
    path: &str,
    ef: &EffectiveFile,
    cached_by_path: &mut BTreeMap<String, FileGraphEntry>,
) -> Result<(), DerivedError> {
    let lang = LangId::from_path(path);
    if lang == LangId::Unknown {
        return Ok(());
    }
    if let Some(existing) = cached_by_path.get(path)
        && existing.blob_id == ef.id()
    {
        return Ok(());
    }
    let frag = if let EffectiveFile::Blob(bid) = ef {
        let bkey = blob_fragment_key(repo, bid);
        if let Some(raw) = store.kv_get(KvPartition::Derived, &bkey)?
            && let Ok(f) = BlobFragment::from_cbor_bytes(&raw)
            && f.schema_ver == BLOB_FRAGMENT_SCHEMA_VER
            && f.lang == lang
        {
            f
        } else if let Some(bytes) = ef.read_bytes(store)? {
            scan_blob_fragment(lang, &bytes)
        } else {
            return Ok(());
        }
    } else if let Some(bytes) = ef.read_bytes(store)? {
        scan_blob_fragment(lang, &bytes)
    } else {
        return Ok(());
    };
    cached_by_path.insert(
        path.to_owned(),
        FileGraphEntry {
            path: path.to_owned(),
            blob_id: ef.id(),
            lang,
            pkg_id: None,
            fragment: frag,
        },
    );
    Ok(())
}

// ── Cryptographic Erasure Helper (`kind = 3, 6, 8`) ─────────────────────────

/// Summary returned by [`purge_code_graph_and_scip_for_blobs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeDerivedReport {
    pub kind3_dropped: usize,
    pub kind6_dropped: usize,
    pub kind8_dropped: usize,
    pub kind8_rewritten: usize,
}

/// Scrub `KvPartition::Derived` (`kind = 3` trigram, `kind = 6` SCIP, `kind = 8` code graph & `.scip`
/// extension shards) across `repos` for every purged `ObjectId` in `gone_blobs` so ZERO purged
/// `blob_id`, identifier, symbol, or path remains anywhere in `KvPartition::Derived`.
///
/// Exported for both `wot_engine::EngineDispatcher::purge_blob` and
/// `wot_workstation::WorkstationDaemon::apply_purge_tombs`.
pub fn purge_code_graph_and_scip_for_blobs(
    store: &dyn StoreBackend,
    repos: &[String],
    gone_blobs: &HashSet<ObjectId>,
) -> Result<PurgeDerivedReport, DerivedError> {
    let mut report = PurgeDerivedReport::default();
    if gone_blobs.is_empty() {
        return Ok(report);
    }

    let mut batch = WriteBatch::new();
    let mut reach_cache: HashMap<ObjectId, bool> = HashMap::new();

    // 1. Direct O(|repos| * |gone|) point-deletes of `kind = 8 / 0x01 | gone_blob`.
    let mut deleted_keys: HashSet<Vec<u8>> = HashSet::new();
    for r in repos {
        for bid in gone_blobs {
            let k = blob_fragment_key(r, bid);
            if store.kv_get(KvPartition::Derived, &k)?.is_some() && deleted_keys.insert(k.clone()) {
                batch.delete(KvPartition::Derived, k);
                report.kind8_dropped += 1;
            }
        }
    }

    // 2. Scan `KvPartition::Derived` across every repo in `repos` (or all repos if `repos` empty).
    let repo_filter: Option<HashSet<&str>> = if repos.is_empty() {
        None
    } else {
        Some(repos.iter().map(String::as_str).collect())
    };

    // Track repos where any checkpoint file in `0x02` was purged so `0x03` + `0x07` are scrubbed too.
    let mut purged_paths_by_repo: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut trigram_ckpt_tainted_repos: BTreeSet<String> = BTreeSet::new();
    let mut tainted_snap_hashes_by_repo: BTreeMap<String, HashSet<ObjectId>> = BTreeMap::new();

    let all_rows = store.kv_prefix_scan(KvPartition::Derived, &[])?;

    // First pass: inspect `kind = 3`, `kind = 6`, and `kind = 8` (`0x01`, `0x02`, `0x04`, `0x05`, `0x06`).
    for (k, v) in &all_rows {
        let Some((r_name, kind, subkey)) = parse_derived_key(k) else {
            continue;
        };
        if let Some(ref rf) = repo_filter
            && !rf.contains(r_name)
        {
            continue;
        }

        match kind {
            DERIVED_KIND_TRIGRAM => {
                if subkey.starts_with(&[0x02]) {
                    // Doc table row `{0: path, 1: blob_id}`
                    let tainted = match CborValue::decode(v).ok().and_then(|val| {
                        IntMapReader::from_value(&val)
                            .ok()
                            .and_then(|mut mr| mr.take_req(1).ok().and_then(|b| decode_oid(b).ok()))
                    }) {
                        Some(bid) => gone_blobs.contains(&bid) || store.is_purged(&bid).unwrap_or(true),
                        None => true,
                    };
                    if tainted {
                        trigram_ckpt_tainted_repos.insert(r_name.to_owned());
                    }
                } else if subkey.starts_with(&[0x03]) {
                    // Delta row `{2: upserts [{0: path, 1: blob_id, 2: trigrams}]}`
                    let tainted = trigram_delta_touches_purged(store, v, gone_blobs);
                    if tainted && deleted_keys.insert(k.clone()) {
                        batch.delete(KvPartition::Derived, k.clone());
                        report.kind3_dropped += 1;
                    }
                }
            }
            DERIVED_KIND_SCIP => {
                let rev_bytes = if subkey.len() == 32 {
                    Some(subkey)
                } else if subkey.len() >= 33 && matches!(subkey[0], 0..=3) {
                    Some(&subkey[1..33])
                } else {
                    None
                };
                let drop_row = if let Some(rb) = rev_bytes
                    && let Ok(rev_id) = ObjectId::from_slice(rb)
                {
                    object_reaches_purged(store, rev_id, gone_blobs, &mut reach_cache)
                } else {
                    true
                };
                if drop_row && deleted_keys.insert(k.clone()) {
                    batch.delete(KvPartition::Derived, k.clone());
                    report.kind6_dropped += 1;
                }
            }
            DERIVED_KIND_CODE_GRAPH => {
                let Some(&tag) = subkey.first() else {
                    continue;
                };
                match tag {
                    0x01 => {
                        if subkey.len() == 33
                            && let Ok(bid) = ObjectId::from_slice(&subkey[1..33])
                            && gone_blobs.contains(&bid)
                            && deleted_keys.insert(k.clone())
                        {
                            batch.delete(KvPartition::Derived, k.clone());
                            report.kind8_dropped += 1;
                        }
                    }
                    0x02 => match FileGraphBucket::from_cbor_bytes(v) {
                        Ok(mut bucket) => {
                            let before = bucket.entries.len();
                            bucket.entries.retain(|e| {
                                let purged = gone_blobs.contains(&e.blob_id)
                                    || store.is_purged(&e.blob_id).unwrap_or(true);
                                if purged {
                                    purged_paths_by_repo
                                        .entry(r_name.to_owned())
                                        .or_default()
                                        .insert(e.path.clone());
                                }
                                !purged
                            });
                            if bucket.entries.is_empty() && before > 0 {
                                if deleted_keys.insert(k.clone()) {
                                    batch.delete(KvPartition::Derived, k.clone());
                                    report.kind8_dropped += 1;
                                }
                            } else if bucket.entries.len() != before {
                                batch.put(KvPartition::Derived, k.clone(), bucket.to_cbor_bytes()?);
                                report.kind8_rewritten += 1;
                            }
                        }
                        Err(_) => {
                            if deleted_keys.insert(k.clone()) {
                                batch.delete(KvPartition::Derived, k.clone());
                                report.kind8_dropped += 1;
                            }
                        }
                    },
                    0x04 => match GraphLandingDelta::from_cbor_bytes(v) {
                        Ok(delta) => {
                            let tainted = delta
                                .touched_blob_ids
                                .iter()
                                .any(|b| gone_blobs.contains(b))
                                || delta
                                    .upserted_paths
                                    .iter()
                                    .any(|e| gone_blobs.contains(&e.blob_id));
                            if tainted {
                                for e in &delta.upserted_paths {
                                    if gone_blobs.contains(&e.blob_id) {
                                        purged_paths_by_repo
                                            .entry(r_name.to_owned())
                                            .or_default()
                                            .insert(e.path.clone());
                                    }
                                }
                                if deleted_keys.insert(k.clone()) {
                                    batch.delete(KvPartition::Derived, k.clone());
                                    report.kind8_dropped += 1;
                                }
                            }
                        }
                        Err(_) => {
                            if deleted_keys.insert(k.clone()) {
                                batch.delete(KvPartition::Derived, k.clone());
                                report.kind8_dropped += 1;
                            }
                        }
                    },
                    0x05 => match PkgOwnersSnapshot::from_cbor_bytes(v) {
                        Ok(snap) => {
                            let tainted = snap
                                .manifest_blob_ids
                                .iter()
                                .any(|b| gone_blobs.contains(b) || store.is_purged(b).unwrap_or(true));
                            if tainted && deleted_keys.insert(k.clone()) {
                                tainted_snap_hashes_by_repo
                                    .entry(r_name.to_owned())
                                    .or_default()
                                    .insert(snap.manifest_tree_hash);
                                batch.delete(KvPartition::Derived, k.clone());
                                report.kind8_dropped += 1;
                            }
                        }
                        Err(_) => {
                            if subkey.len() == 33
                                && let Ok(mh) = ObjectId::from_slice(&subkey[1..33])
                            {
                                tainted_snap_hashes_by_repo
                                    .entry(r_name.to_owned())
                                    .or_default()
                                    .insert(mh);
                            }
                            if deleted_keys.insert(k.clone()) {
                                batch.delete(KvPartition::Derived, k.clone());
                                report.kind8_dropped += 1;
                            }
                        }
                    },
                    0x06 => {
                        let rev_tainted = if subkey.len() >= 33
                            && let Ok(rev_id) = ObjectId::from_slice(&subkey[1..33])
                        {
                            object_reaches_purged(store, rev_id, gone_blobs, &mut reach_cache)
                        } else {
                            true
                        };
                        if rev_tainted {
                            if deleted_keys.insert(k.clone()) {
                                batch.delete(KvPartition::Derived, k.clone());
                                report.kind8_dropped += 1;
                            }
                        } else if let Ok(mut shard) = ScipExtShard::from_cbor_bytes(v) {
                            let before = shard.entries.len();
                            shard.entries.retain(|e| !gone_blobs.contains(&e.source_blob_id));
                            if shard.entries.is_empty() && before > 0 {
                                if deleted_keys.insert(k.clone()) {
                                    batch.delete(KvPartition::Derived, k.clone());
                                    report.kind8_dropped += 1;
                                }
                            } else if shard.entries.len() != before {
                                batch.put(KvPartition::Derived, k.clone(), shard.to_cbor_bytes()?);
                                report.kind8_rewritten += 1;
                            }
                        } else if deleted_keys.insert(k.clone()) {
                            batch.delete(KvPartition::Derived, k.clone());
                            report.kind8_dropped += 1;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // Second pass: scrub tainted trigram checkpoint (`0x00`/`0x01`/`0x02`/`0x04`), scrub `0x08`
    // latest `PkgOwnersSnapshot` pointers targeting dropped `0x05` snapshots, and scrub `0x03`
    // (`RefTokenBucket`) + `0x07` (`GraphMeta`) for any repo whose checkpoint lost purged files.
    for (k, v) in &all_rows {
        let Some((r_name, kind, subkey)) = parse_derived_key(k) else {
            continue;
        };
        if kind == DERIVED_KIND_TRIGRAM
            && trigram_ckpt_tainted_repos.contains(r_name)
            && subkey.first().is_some_and(|&t| t <= 0x02 || t == 0x04)
            && deleted_keys.insert(k.clone())
        {
            batch.delete(KvPartition::Derived, k.clone());
            report.kind3_dropped += 1;
        }
        if kind == DERIVED_KIND_CODE_GRAPH && subkey.first() == Some(&0x08) {
            let drop_ptr = match ObjectId::from_slice(v) {
                Ok(mh) => {
                    tainted_snap_hashes_by_repo
                        .get(r_name)
                        .is_some_and(|set| set.contains(&mh))
                        || deleted_keys.contains(&pkg_owners_snapshot_key(r_name, &mh))
                }
                Err(_) => true,
            };
            if drop_ptr && deleted_keys.insert(k.clone()) {
                batch.delete(KvPartition::Derived, k.clone());
                report.kind8_dropped += 1;
            }
        }
        if kind == DERIVED_KIND_CODE_GRAPH
            && let Some(purged_paths) = purged_paths_by_repo.get(r_name)
        {
            match subkey.first().copied() {
                Some(0x03) => match RefTokenBucket::from_cbor_bytes(v) {
                    Ok(mut bucket) => {
                        let mut changed = false;
                        bucket.entries.retain_mut(|entry| {
                            let before = entry.paths.len();
                            entry.paths.retain(|p| !purged_paths.contains(p));
                            if entry.paths.len() != before {
                                changed = true;
                            }
                            !entry.paths.is_empty()
                        });
                        if bucket.entries.is_empty() && changed {
                            if deleted_keys.insert(k.clone()) {
                                batch.delete(KvPartition::Derived, k.clone());
                                report.kind8_dropped += 1;
                            }
                        } else if changed {
                            batch.put(KvPartition::Derived, k.clone(), bucket.to_cbor_bytes()?);
                            report.kind8_rewritten += 1;
                        }
                    }
                    Err(_) => {
                        if deleted_keys.insert(k.clone()) {
                            batch.delete(KvPartition::Derived, k.clone());
                            report.kind8_dropped += 1;
                        }
                    }
                },
                Some(0x07) if deleted_keys.insert(k.clone()) => {
                    batch.delete(KvPartition::Derived, k.clone());
                    report.kind8_dropped += 1;
                }
                _ => {}
            }
        }
    }

    if !batch.is_empty() {
        store.kv_write_batch(batch)?;
    }
    Ok(report)
}

fn parse_derived_key(k: &[u8]) -> Option<(&str, u8, &[u8])> {
    if k.len() < 3 {
        return None;
    }
    let rlen = u16::from_be_bytes([k[0], k[1]]) as usize;
    if k.len() < 2 + rlen + 1 {
        return None;
    }
    let repo = std::str::from_utf8(&k[2..2 + rlen]).ok()?;
    let kind = k[2 + rlen];
    let subkey = &k[3 + rlen..];
    Some((repo, kind, subkey))
}

fn trigram_delta_touches_purged(
    store: &dyn StoreBackend,
    bytes: &[u8],
    gone_blobs: &HashSet<ObjectId>,
) -> bool {
    let Ok(val) = CborValue::decode(bytes) else {
        return true;
    };
    let Ok(mut r) = IntMapReader::from_value(&val) else {
        return true;
    };
    let Ok(CborValue::Array(upserts)) = r.take_req(2) else {
        return false;
    };
    for u in upserts {
        if let Ok(mut ur) = IntMapReader::from_value(u)
            && let Ok(bid_v) = ur.take_req(1)
            && let Ok(bid) = decode_oid(bid_v)
            && (gone_blobs.contains(&bid) || store.is_purged(&bid).unwrap_or(true))
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `root_id` (Revision, Tree, or Blob) transitively reaches any `ObjectId` in `gone_blobs`
/// or encounters a purged/missing object.
pub fn object_reaches_purged(
    store: &dyn StoreBackend,
    root_id: ObjectId,
    gone_blobs: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, bool>,
) -> bool {
    if let Some(&res) = cache.get(&root_id) {
        return res;
    }
    if gone_blobs.contains(&root_id) || store.is_purged(&root_id).unwrap_or(true) {
        cache.insert(root_id, true);
        return true;
    }
    let obj = match store.get_model_object(&root_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_) | StoreError::NotFound(_)) => {
            cache.insert(root_id, true);
            return true;
        }
        Err(_) => {
            cache.insert(root_id, true);
            return true;
        }
    };
    // Mark tentatively false before recursing to avoid cycles.
    cache.insert(root_id, false);
    let hit = match obj {
        WotObject::Revision(rev) => object_reaches_purged(store, rev.tree, gone_blobs, cache),
        WotObject::Tree(tree) => tree.entries.iter().any(|e| match e.id {
            EntryId::Wot(child) => object_reaches_purged(store, child, gone_blobs, cache),
            _ => false,
        }),
        WotObject::Blob(BlobObject::Chunked { chunks, .. }) => chunks
            .iter()
            .any(|c| gone_blobs.contains(&c.chunk_id) || store.is_purged(&c.chunk_id).unwrap_or(true)),
        _ => false,
    };
    cache.insert(root_id, hit);
    hit
}

// ── Shared Helpers ──────────────────────────────────────────────────────────

fn intern_impact_node(
    intern: &mut BTreeMap<CanonicalNodeId, usize>,
    node_ids: &mut Vec<CanonicalNodeId>,
    nodes: &mut Vec<ImpactNode>,
    graph: &VisibleResolutionGraph,
    id: CanonicalNodeId,
    depth: usize,
) -> usize {
    if let Some(&idx) = intern.get(&id) {
        return idx;
    }
    let idx = nodes.len();
    let meta = graph.meta.get(&id);
    let is_test = is_test_path(&id.path);
    nodes.push(ImpactNode {
        idx,
        kind: id.kind,
        path: id.path.clone(),
        pkg_id: id.pkg_id.clone(),
        qname: id.qname.clone(),
        symbol_kind: meta.and_then(|m| m.symbol_kind),
        line: meta.and_then(|m| m.line),
        depth,
        hub_dampened: false,
        is_test,
    });
    node_ids.push(id.clone());
    intern.insert(id, idx);
    idx
}

/// Find the tightest `WorkspacePackage.id` (longest matching `pkg.dir`) containing `path`.
#[must_use]
pub fn tightest_package_for_path(pkg_graph: &PackageGraph, path: &str) -> Option<String> {
    let mut best: Option<(&str, usize)> = None;
    for pkg in pkg_graph.packages.values() {
        let matches = if pkg.dir.is_empty() {
            true
        } else {
            path == pkg.dir || path.starts_with(&format!("{}/", pkg.dir))
        };
        if matches {
            let score = pkg.dir.len() + usize::from(!pkg.dir.is_empty());
            if best.is_none_or(|(_, bscore)| score > bscore) {
                best = Some((pkg.id.as_str(), score));
            }
        }
    }
    best.map(|(id, _)| id.to_owned())
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.ends_with("_tests.rs")
}

fn compile_path_filter(patterns: &[String]) -> Result<Option<(Vec<String>, GlobSet)>, DerivedError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut prefixes = Vec::new();
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let p = raw.trim_matches('/');
        if p.is_empty() {
            continue;
        }
        prefixes.push(p.to_owned());
        if p.contains('*') || p.contains('?') || p.contains('[') {
            let g = Glob::new(p)
                .map_err(|e| DerivedError::ConfigParse(format!("invalid path glob `{raw}`: {e}")))?;
            builder.add(g);
        } else {
            let g1 = Glob::new(p)
                .map_err(|e| DerivedError::ConfigParse(format!("invalid path `{raw}`: {e}")))?;
            let g2 = Glob::new(&format!("{p}/**"))
                .map_err(|e| DerivedError::ConfigParse(format!("invalid path `{raw}`: {e}")))?;
            builder.add(g1);
            builder.add(g2);
        }
    }
    if prefixes.is_empty() {
        return Ok(None);
    }
    let gs = builder
        .build()
        .map_err(|e| DerivedError::ConfigParse(format!("globset build error: {e}")))?;
    Ok(Some((prefixes, gs)))
}

fn path_matches_filter(path: &str, filter: Option<&(Vec<String>, GlobSet)>) -> bool {
    let Some((_, gs)) = filter else {
        return true;
    };
    gs.is_match(path)
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn normalize_rel_join(base: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn decode_text(v: &CborValue) -> Result<String, DerivedError> {
    match v {
        CborValue::Text(s) => Ok(s.clone()),
        _ => Err(DerivedError::CorruptData("expected CBOR text".to_owned())),
    }
}

fn decode_bool(v: &CborValue) -> Result<bool, DerivedError> {
    match v {
        CborValue::Bool(b) => Ok(*b),
        _ => Err(DerivedError::CorruptData("expected CBOR bool".to_owned())),
    }
}

fn decode_str_vec(v: &CborValue) -> Result<Vec<String>, DerivedError> {
    let CborValue::Array(items) = v else {
        return Err(DerivedError::CorruptData("expected CBOR array".to_owned()));
    };
    items.iter().map(decode_text).collect()
}

fn decode_oid(v: &CborValue) -> Result<ObjectId, DerivedError> {
    match v {
        CborValue::Bytes(b) => {
            ObjectId::from_slice(b).map_err(|e| DerivedError::CorruptData(e.to_string()))
        }
        _ => Err(DerivedError::CorruptData(
            "expected 32-byte CBOR bstr for ObjectId".to_owned(),
        )),
    }
}
