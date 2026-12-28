//! Structured SCIP symbol index (`KvPartition::Derived`, `kind = 6, subkey = rev_id(32)`, G8):
//! - `Definition` and `Reference` occurrence records per revision
//! - Lightweight lexical/AST symbol extractor for Rust (`.rs`) and TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`)
//! - Standard `.scip` binary protobuf wire-format ingestion (`scip.proto` `Index`/`Document`/`Occurrence`/`SymbolInformation`)
//! - Lazy-on-first-request `symbols(store, repo, name, at)` query (§6, §7, §20.1, §21.2, §23 G8)

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use wot_model::{CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, WotObject};
use wot_proto::{AtSelector, ObjectId};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::code_graph::blob_fragment_key;
use crate::history::blake3_trunc8;
use crate::lang_scan::{
    BLOB_FRAGMENT_SCHEMA_VER, BlobFragment, DefFrag, LangId, MAX_GRAPH_BLOB_BYTES, RefKind,
    hydrate_signature_span, is_skip_dir_name, scan_blob_fragment,
};
use crate::owners::{AclConfig, read_raw_blob_opt};
use crate::{
    DERIVED_KIND_CODE_GRAPH, DERIVED_KIND_SCIP, DerivedError, WsOverlayFile, derived_key,
    resolve_at_with_overlay,
};

/// Maximum UTF-8 source blob size scanned in memory for SCIP symbol extraction (`1 MiB`).
const MAX_SCIP_SOURCE_BYTES: usize = MAX_GRAPH_BLOB_BYTES;

/// Schema version for `ScipExtShard` (`kind = 8, subkey = 0x06 | rev_id(32) | path_id(8)`).
pub const SCIP_EXT_SCHEMA_VER: u16 = 1;

/// Wall-clock evaluation cap for uncached read-only SCIP symbol queries (`3 s`).
const READ_ONLY_SCIP_DEADLINE: Duration = Duration::from_secs(3);

/// SCIP `SymbolRole` bitmask constant for definitions (`0x1` in `scip.proto`).
pub const SCIP_ROLE_DEFINITION_BIT: i32 = 0x1;

/// Whether a symbol occurrence is a definition or a reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolRole {
    Definition = 0,
    Reference = 1,
}

impl SymbolRole {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Definition),
            1 => Ok(Self::Reference),
            other => Err(DerivedError::CorruptData(format!(
                "invalid SymbolRole discriminant {other}"
            ))),
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, DerivedError> {
        match s.to_ascii_lowercase().as_str() {
            "def" | "definition" => Ok(Self::Definition),
            "ref" | "reference" => Ok(Self::Reference),
            other => Err(DerivedError::ConfigParse(format!(
                "invalid symbol role `{other}`"
            ))),
        }
    }
}

/// High-level declaration kind for an indexed symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function = 0,
    Method = 1,
    Struct = 2,
    Enum = 3,
    Trait = 4,
    Interface = 5,
    Class = 6,
    TypeAlias = 7,
    Constant = 8,
    Variable = 9,
    Module = 10,
    Macro = 11,
    Unknown = 12,
}

impl SymbolKind {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Function),
            1 => Ok(Self::Method),
            2 => Ok(Self::Struct),
            3 => Ok(Self::Enum),
            4 => Ok(Self::Trait),
            5 => Ok(Self::Interface),
            6 => Ok(Self::Class),
            7 => Ok(Self::TypeAlias),
            8 => Ok(Self::Constant),
            9 => Ok(Self::Variable),
            10 => Ok(Self::Module),
            11 => Ok(Self::Macro),
            12 => Ok(Self::Unknown),
            other => Err(DerivedError::CorruptData(format!(
                "invalid SymbolKind discriminant {other}"
            ))),
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, DerivedError> {
        match s.to_ascii_lowercase().as_str() {
            "fn" | "func" | "function" => Ok(Self::Function),
            "method" => Ok(Self::Method),
            "struct" => Ok(Self::Struct),
            "enum" => Ok(Self::Enum),
            "trait" => Ok(Self::Trait),
            "interface" => Ok(Self::Interface),
            "class" => Ok(Self::Class),
            "type" | "type_alias" | "typealias" => Ok(Self::TypeAlias),
            "const" | "constant" => Ok(Self::Constant),
            "var" | "variable" => Ok(Self::Variable),
            "mod" | "module" => Ok(Self::Module),
            "macro" => Ok(Self::Macro),
            "unknown" => Ok(Self::Unknown),
            other => Err(DerivedError::ConfigParse(format!(
                "invalid symbol kind `{other}`"
            ))),
        }
    }

    fn from_scip_proto_kind(k: i32) -> Self {
        // Selected standard `scip.proto` `SymbolInformation.Kind` enum values:
        // Class=7, Constant=8, Enum=11, Function=17, Interface=21, Macro=25, Method=26,
        // Module=29, Namespace=30, Struct=49, Trait=53, TypeAlias=54, Variable=61
        match k {
            17 => Self::Function,
            26 | 66 => Self::Method,
            49 => Self::Struct,
            11 => Self::Enum,
            53 => Self::Trait,
            21 => Self::Interface,
            7 => Self::Class,
            54 | 55 => Self::TypeAlias,
            8 => Self::Constant,
            61 | 15 | 37 => Self::Variable,
            29 | 30 | 35 => Self::Module,
            25 => Self::Macro,
            _ => Self::Unknown,
        }
    }
}

/// Single indexed symbol occurrence (`Definition` or `Reference`) inside a revision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolRecord {
    /// Short identifier name (e.g. `"TreeObject"`, `"derive_step"`).
    pub name: String,
    /// Full SCIP symbol string (e.g. `"wot rust native/wot_model/src/objects.rs TreeObject#"`).
    pub symbol: String,
    /// `Definition` or `Reference`.
    pub role: SymbolRole,
    /// Symbol construct kind.
    pub kind: SymbolKind,
    /// Repository-relative file path.
    pub path: String,
    /// 1-based start line.
    pub line: u32,
    /// 1-based start column (byte/character offset + 1).
    pub column: u32,
    /// 1-based end line.
    pub end_line: u32,
    /// 1-based end column.
    pub end_column: u32,
    /// Language tag (`"rust"`, `"typescript"`, `"scip"`, etc.).
    pub language: String,
}

/// Complete SCIP symbol index for one revision (`KvPartition::Derived`, `kind = 6, subkey = rev_id(32)`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipRevIndex {
    pub records: Vec<SymbolRecord>,
}

/// Build the §20.1 `kind = 6, subkey = rev(32)` legacy monolithic key (read-compatible with `v0.3.0`).
#[must_use]
pub fn scip_index_key(repo: &str, rev_id: &ObjectId) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_SCIP, rev_id.as_bytes())
}

/// Sharded SCIP manifest key (`subkey = 0x00 | rev(32)`).
#[must_use]
pub fn scip_manifest_key(repo: &str, rev_id: &ObjectId) -> Vec<u8> {
    let mut sub = Vec::with_capacity(33);
    sub.push(0x00);
    sub.extend_from_slice(rev_id.as_bytes());
    derived_key(repo, DERIVED_KIND_SCIP, &sub)
}

/// Per-file SCIP shard key (`subkey = 0x01 | rev(32) | path_hash(8)`).
#[must_use]
pub fn scip_file_shard_key(repo: &str, rev_id: &ObjectId, path: &str) -> Vec<u8> {
    let mut sub = Vec::with_capacity(41);
    sub.push(0x01);
    sub.extend_from_slice(rev_id.as_bytes());
    sub.extend_from_slice(&blake3_trunc8(path.as_bytes()));
    derived_key(repo, DERIVED_KIND_SCIP, &sub)
}

/// Symbol-bucket SCIP shard key (`subkey = 0x02 | rev(32) | sym_hash(8)`).
#[must_use]
pub fn scip_symbol_shard_key(repo: &str, rev_id: &ObjectId, sym_or_name: &str) -> Vec<u8> {
    let mut sub = Vec::with_capacity(41);
    sub.push(0x02);
    sub.extend_from_slice(rev_id.as_bytes());
    sub.extend_from_slice(&blake3_trunc8(sym_or_name.as_bytes()));
    derived_key(repo, DERIVED_KIND_SCIP, &sub)
}

fn scip_file_shard_prefix(repo: &str, rev_id: &ObjectId) -> Vec<u8> {
    let mut sub = Vec::with_capacity(33);
    sub.push(0x01);
    sub.extend_from_slice(rev_id.as_bytes());
    derived_key(repo, DERIVED_KIND_SCIP, &sub)
}

/// Read pre-existing legacy `kind = 6` SCIP rows (sharded `0x00`/`0x01` or monolithic `rev_id`)
/// when present on disk. New indexing and `.scip` ingestion never write `kind = 6`.
fn read_legacy_kind6_scip_index(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
) -> Result<Option<ScipRevIndex>, DerivedError> {
    if store
        .kv_get(KvPartition::Derived, &scip_manifest_key(repo, rev_id))?
        .is_some()
    {
        let mut records = Vec::new();
        for (_k, val) in
            store.kv_prefix_scan(KvPartition::Derived, &scip_file_shard_prefix(repo, rev_id))?
        {
            let shard = ScipRevIndex::from_cbor_bytes(&val)?;
            records.extend(shard.records);
        }
        let mut index = ScipRevIndex { records };
        index.normalize();
        return Ok(Some(index));
    }
    if let Some(bytes) = store.kv_get(KvPartition::Derived, &scip_index_key(repo, rev_id))? {
        return ScipRevIndex::from_cbor_bytes(&bytes).map(Some);
    }
    Ok(None)
}

impl ScipRevIndex {
    /// Sort and deduplicate all symbol records canonically (`role`, `path`, `line`, `column`, `symbol`).
    pub fn normalize(&mut self) {
        self.records.sort_by(|a, b| {
            (
                a.role,
                a.path.as_str(),
                a.line,
                a.column,
                a.name.as_str(),
                a.symbol.as_str(),
            )
                .cmp(&(
                    b.role,
                    b.path.as_str(),
                    b.line,
                    b.column,
                    b.name.as_str(),
                    b.symbol.as_str(),
                ))
        });
        self.records.dedup();
    }

    /// Look up symbol definitions and references matching `query_name` (exact short identifier
    /// name OR exact full SCIP symbol descriptor), ordered with `Definition`s before `Reference`s.
    #[must_use]
    pub fn query(&self, query_name: &str) -> Vec<SymbolRecord> {
        self.records
            .iter()
            .filter(|r| r.name == query_name || r.symbol == query_name)
            .cloned()
            .collect()
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let arr = self
            .records
            .iter()
            .map(|rec| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::text(rec.name.as_str()));
                m.insert(1, CborValue::text(rec.symbol.as_str()));
                m.insert(2, CborValue::uint(u64::from(rec.role.to_u8())));
                m.insert(3, CborValue::uint(u64::from(rec.kind.to_u8())));
                m.insert(4, CborValue::text(rec.path.as_str()));
                m.insert(5, CborValue::uint(u64::from(rec.line)));
                m.insert(6, CborValue::uint(u64::from(rec.column)));
                m.insert(7, CborValue::uint(u64::from(rec.end_line)));
                m.insert(8, CborValue::uint(u64::from(rec.end_column)));
                m.insert(9, CborValue::text(rec.language.as_str()));
                m.into_value()
            })
            .collect();
        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::Array(arr));
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let CborValue::Array(items) = r.take_req(0).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "scip records must be CBOR array".to_owned(),
            ));
        };
        let mut records = Vec::with_capacity(items.len());
        for item in items {
            let mut mr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let name = as_text(mr.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let symbol = as_text(mr.take_req(1).map_err(DerivedError::CorruptData)?)?;
            let role = SymbolRole::from_u8(
                mr.take_req(2)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let kind = SymbolKind::from_u8(
                mr.take_req(3)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let path = as_text(mr.take_req(4).map_err(DerivedError::CorruptData)?)?;
            let line = mr
                .take_req(5)
                .map_err(DerivedError::CorruptData)?
                .as_u32()?;
            let column = mr
                .take_req(6)
                .map_err(DerivedError::CorruptData)?
                .as_u32()?;
            let end_line = mr
                .take_req(7)
                .map_err(DerivedError::CorruptData)?
                .as_u32()?;
            let end_column = mr
                .take_req(8)
                .map_err(DerivedError::CorruptData)?
                .as_u32()?;
            let language = as_text(mr.take_req(9).map_err(DerivedError::CorruptData)?)?;
            // Do not call `mr.finish()` so additive fields on legacy `0x00..0x02` rows remain forward-compatible.
            records.push(SymbolRecord {
                name,
                symbol,
                role,
                kind,
                path,
                line,
                column,
                end_line,
                end_column,
                language,
            });
        }
        // Do not call `r.finish()` so additive root fields remain forward-compatible.
        Ok(Self { records })
    }
}

fn as_text(v: &CborValue) -> Result<String, DerivedError> {
    match v {
        CborValue::Text(s) => Ok(s.clone()),
        _ => Err(DerivedError::CorruptData("expected CBOR text".to_owned())),
    }
}

// ── Public `symbols(repo, name, at)` Query & Ingestion APIs ─────────────────

/// Query SCIP symbol definitions and references for `(repo, name, at)` (§7, §21.2, §23 G8).
///
/// Builds and caches the revision's `ScipRevIndex` on first request under `KvPartition::Derived`
/// (`kind = 6, subkey = rev_id(32)`).
pub fn symbols(
    store: &dyn StoreBackend,
    repo: &str,
    name: &str,
    at: &AtSelector,
) -> Result<Vec<SymbolRecord>, DerivedError> {
    symbols_with_filter(store, repo, name, at, None, false)
}

/// Query SCIP symbols enforcing optional `AclConfig` read filtering BEFORE building or returning records.
/// Uses O(1) sharded symbol-bucket lookups when sharded (`[0x00 | rev_id]` manifest exists), falling
/// back cleanly to legacy monolithic `v0.3.0` SCIP records if present, and respecting `AtSelector::Ws`
/// dirty overlays without mutating `store`.
pub fn symbols_with_acl(
    store: &dyn StoreBackend,
    acls: Option<&AclConfig>,
    user_id: &str,
    repo: &str,
    name: &str,
    at: &AtSelector,
) -> Result<Vec<SymbolRecord>, DerivedError> {
    match acls {
        Some(acl_cfg) => {
            let can_see = |path: &str| acl_cfg.can_read(repo, user_id, path);
            symbols_with_filter(store, repo, name, at, Some(&can_see), false)
        }
        None => symbols_with_filter(store, repo, name, at, None, false),
    }
}

/// Query SCIP symbols enforcing an optional pre-counting ACL+Grant path visibility predicate
/// `can_see` BEFORE Pass 1 definition collection and Pass 2 reference linking, respecting
/// uncommitted `AtSelector::Ws` key `5` overlays in memory, and never persisting to `store`
/// when `read_only == true`, when `overlay` is non-empty, or when `can_see` hides any path.
pub fn symbols_with_filter(
    store: &dyn StoreBackend,
    repo: &str,
    name: &str,
    at: &AtSelector,
    can_see: Option<&dyn Fn(&str) -> bool>,
    read_only: bool,
) -> Result<Vec<SymbolRecord>, DerivedError> {
    let resolved = resolve_at_with_overlay(store, repo, at)?;
    let deadline = read_only.then(|| Instant::now() + READ_ONLY_SCIP_DEADLINE);

    if resolved.base_rev.is_none() && resolved.overlay.is_empty() {
        return Ok(Vec::new());
    }
    let base_tree = match resolved.base_rev {
        Some(rev_id) => Some(load_revision_tree_id(store, &rev_id)?),
        None => None,
    };
    let (hits, _tier, _tree_blobs) = load_unified_symbol_hits(
        store,
        repo,
        resolved.base_rev.as_ref(),
        base_tree.as_ref(),
        &resolved.overlay,
        can_see,
        deadline,
        read_only,
    )?;
    let idx = ScipRevIndex {
        records: hits.into_iter().map(|h| h.record).collect(),
    };
    Ok(idx.query(name))
}

fn load_revision_tree_id(
    store: &dyn StoreBackend,
    rev_id: &ObjectId,
) -> Result<ObjectId, DerivedError> {
    let obj = store.get_model_object(rev_id)?;
    let WotObject::Revision(rev) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Revision at {rev_id}"
        )));
    };
    Ok(rev.tree)
}

fn wot_symbol_def_path(sym: &str) -> Option<&str> {
    // Matches `def_symbol_descriptor` format: `"wot <lang> <path> <name><suffix>"`.
    let rest = sym.strip_prefix("wot ")?;
    let (_lang, after_lang) = rest.split_once(' ')?;
    let (path, _descriptor) = after_lang.rsplit_once(' ')?;
    if matches!(path, "external" | "ambiguous") {
        None
    } else {
        Some(path)
    }
}

/// Load a `ScipRevIndex` for `(repo, rev_id)` using unified `kind = 8` (`0x01` `BlobFragment` +
/// `0x06` `ScipExtShard`), caching pathless `0x01` fragments per blob without writing `kind = 6`.
pub fn load_or_build_scip_index(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
) -> Result<ScipRevIndex, DerivedError> {
    load_or_build_scip_index_with_mode(store, repo, rev_id, false)
}

/// Read-only-aware variant of [`load_or_build_scip_index`]. When `read_only == true`, evaluates
/// uncached blobs purely in memory (bounded by [`READ_ONLY_SCIP_DEADLINE`]) without writing to
/// `KvPartition::Derived`. Never writes `kind = 6` rows.
pub fn load_or_build_scip_index_with_mode(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    read_only: bool,
) -> Result<ScipRevIndex, DerivedError> {
    let empty_overlay = BTreeMap::new();
    let deadline = read_only.then(|| Instant::now() + READ_ONLY_SCIP_DEADLINE);
    let tree_opt = match load_revision_tree_id(store, rev_id) {
        Ok(tid) => Some(tid),
        Err(e) => {
            // Support synthetic `rev_id` tests that ingested `0x06` shards or legacy `kind = 6` rows
            // without storing a full `RevisionObject`.
            let pfx = scip_ext_shard_prefix(repo, rev_id);
            if !store.kv_prefix_scan(KvPartition::Derived, &pfx)?.is_empty() {
                None
            } else if let Some(legacy) = read_legacy_kind6_scip_index(store, repo, rev_id)? {
                return Ok(legacy);
            } else {
                return Err(e);
            }
        }
    };
    let (hits, _tier, _tree_blobs) = load_unified_symbol_hits(
        store,
        repo,
        Some(rev_id),
        tree_opt.as_ref(),
        &empty_overlay,
        None,
        deadline,
        read_only,
    )?;
    let mut index = ScipRevIndex {
        records: hits.into_iter().map(|h| h.record).collect(),
    };
    index.normalize();
    Ok(index)
}

/// Ingest an external standard `.scip` binary protobuf payload into `(repo, rev_id)`, persisting
/// `source_blob_id`-stamped `ScipExtShard` records (`kind = 8 / 0x06`) without writing `kind = 6`.
pub fn ingest_scip_binary_for_rev(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    scip_bytes: &[u8],
) -> Result<ScipRevIndex, DerivedError> {
    let report = ingest_scip_ext_for_rev(store, repo, rev_id, scip_bytes)?;
    Ok(report.index)
}

/// Build a `ScipRevIndex` directly from a Wot root `TreeObject`.
pub fn build_scip_index_from_tree(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
) -> Result<ScipRevIndex, DerivedError> {
    build_scip_index_from_tree_filtered(store, root_tree_id, None)
}

/// Build a `ScipRevIndex` from a Wot root `TreeObject`, enforcing `can_see(path)` BEFORE Pass 1
/// definition indexing and Pass 2 cross-file reference linking so denied files never leak.
pub fn build_scip_index_from_tree_filtered(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
    can_see: Option<&dyn Fn(&str) -> bool>,
) -> Result<ScipRevIndex, DerivedError> {
    let empty_overlay = BTreeMap::new();
    let (hits, _tier, _tree_blobs) = load_unified_symbol_hits(
        store,
        "",
        None,
        Some(root_tree_id),
        &empty_overlay,
        can_see,
        None,
        true,
    )?;
    let mut idx = ScipRevIndex {
        records: hits.into_iter().map(|h| h.record).collect(),
    };
    idx.normalize();
    Ok(idx)
}

type UnifiedSymbolLoad = (Vec<SymbolHit>, String, BTreeMap<String, ObjectId>);

/// Unified `kind = 8` (`0x01` `BlobFragment` + `0x06` `ScipExtShard`) symbol loader & builder.
#[allow(clippy::too_many_arguments)]
fn load_unified_symbol_hits(
    store: &dyn StoreBackend,
    repo: &str,
    base_rev: Option<&ObjectId>,
    base_tree: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    can_see: Option<&dyn Fn(&str) -> bool>,
    deadline: Option<Instant>,
    read_only: bool,
) -> Result<UnifiedSymbolLoad, DerivedError> {
    let mut tree_blobs: BTreeMap<String, ObjectId> = BTreeMap::new();
    if let Some(tid) = base_tree {
        collect_tree_blob_ids(store, tid, "", &mut tree_blobs)?;
    }

    let mut omitted = false;
    let mut fresh_scip_paths: BTreeSet<String> = BTreeSet::new();
    let mut scip_ext_hits: Vec<SymbolHit> = Vec::new();

    // 1. Load fresh `kind = 8 / 0x06` `ScipExtShard` records matching current `(path, source_blob_id)`.
    if let Some(rev_id) = base_rev
        && !repo.is_empty()
    {
        let pfx = scip_ext_shard_prefix(repo, rev_id);
        let mut denied_scip_syms: BTreeSet<String> = BTreeSet::new();
        let mut raw_entries: Vec<ScipExtFileEntry> = Vec::new();
        for (_k, raw) in store.kv_prefix_scan(KvPartition::Derived, &pfx)? {
            let Ok(shard) = ScipExtShard::from_cbor_bytes(&raw) else {
                continue;
            };
            for entry in shard.entries {
                if let Some(pred) = can_see
                    && !pred(&entry.path)
                {
                    omitted = true;
                    for r2 in &entry.records {
                        if r2.record.role == SymbolRole::Definition {
                            denied_scip_syms.insert(r2.record.symbol.clone());
                        }
                    }
                    continue;
                }
                raw_entries.push(entry);
            }
        }
        for entry in raw_entries {
            // Any dirty `@` overlay on `entry.path` invalidates `.scip` authority for that path alone.
            if overlay.contains_key(&entry.path) {
                continue;
            }
            let current_blob = tree_blobs.get(&entry.path).copied().unwrap_or(ObjectId::ZERO);
            if entry.source_blob_id != ObjectId::ZERO
                && !tree_blobs.is_empty()
                && entry.source_blob_id != current_blob
            {
                continue;
            }
            fresh_scip_paths.insert(entry.path.clone());
            for r2 in entry.records {
                if denied_scip_syms.contains(&r2.record.symbol) {
                    continue;
                }
                if let Some(pred) = can_see
                    && wot_symbol_def_path(&r2.record.symbol).is_some_and(|dp| !pred(dp))
                {
                    continue;
                }
                scip_ext_hits.push(SymbolHit {
                    record: r2.record,
                    signature: None,
                    enclosing_start_line: r2.enclosing_start_line,
                    enclosing_end_line: r2.enclosing_end_line,
                    doc_byte_len: r2.doc_byte_len,
                });
            }
        }
    }

    let index_tier = if fresh_scip_paths.is_empty() {
        "ast".to_owned()
    } else {
        "ast+scip".to_owned()
    };

    // 2. Collect visible effective paths (`tree_blobs` + `overlay`), loading or scanning `0x01` `BlobFragment`s.
    let mut candidate_paths: BTreeSet<String> = tree_blobs.keys().cloned().collect();
    for path in overlay.keys() {
        candidate_paths.insert(path.clone());
    }

    let mut frags_by_path: BTreeMap<String, BlobFragment> = BTreeMap::new();
    let mut newly_scanned_blobs: BTreeMap<ObjectId, BlobFragment> = BTreeMap::new();
    let mut scip_binaries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for path in candidate_paths {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            omitted = true;
            break;
        }
        if let Some(pred) = can_see
            && !pred(&path)
        {
            omitted = true;
            continue;
        }
        if fresh_scip_paths.contains(&path) {
            continue;
        }

        enum SourceTarget<'a> {
            Stored(ObjectId),
            Inline(&'a [u8]),
        }

        let target = match overlay.get(&path) {
            Some(None) => continue,
            Some(Some(WsOverlayFile::Blob { blob_id, .. })) => SourceTarget::Stored(*blob_id),
            Some(Some(WsOverlayFile::Inline { bytes, .. })) => SourceTarget::Inline(bytes),
            None => match tree_blobs.get(&path) {
                Some(bid) => SourceTarget::Stored(*bid),
                None => continue,
            },
        };

        if path.ends_with(".scip") {
            match target {
                SourceTarget::Stored(bid) => {
                    if let Some(bin) = read_raw_blob_opt(store, &bid)?
                        && bin.len() <= MAX_SCIP_SOURCE_BYTES
                    {
                        scip_binaries.insert(path, bin);
                    }
                }
                SourceTarget::Inline(bytes) => {
                    if bytes.len() <= MAX_SCIP_SOURCE_BYTES {
                        scip_binaries.insert(path, bytes.to_vec());
                    }
                }
            }
            continue;
        }

        let lang = LangId::from_path(&path);
        if lang == LangId::Unknown {
            continue;
        }

        match target {
            SourceTarget::Stored(bid) => {
                let cached = if !repo.is_empty() {
                    if let Some(existing) = newly_scanned_blobs.get(&bid) {
                        Some(existing.clone())
                    } else if let Some(raw_cbor) =
                        store.kv_get(KvPartition::Derived, &blob_fragment_key(repo, &bid))?
                        && let Ok(frag) = BlobFragment::from_cbor_bytes(&raw_cbor)
                        && frag.schema_ver == BLOB_FRAGMENT_SCHEMA_VER
                    {
                        Some(frag)
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(frag) = cached {
                    frags_by_path.insert(path, frag);
                } else if let Some(raw) = read_raw_blob_opt(store, &bid)?
                    && raw.len() <= MAX_SCIP_SOURCE_BYTES
                {
                    let frag = scan_blob_fragment(lang, &raw);
                    newly_scanned_blobs.insert(bid, frag.clone());
                    frags_by_path.insert(path, frag);
                }
            }
            SourceTarget::Inline(bytes) => {
                if bytes.len() <= MAX_SCIP_SOURCE_BYTES {
                    let frag = scan_blob_fragment(lang, bytes);
                    frags_by_path.insert(path, frag);
                }
            }
        }
    }

    // Persist pathless `kind = 8 / 0x01` `BlobFragment` rows when unrestricted, non-overlay, and writable.
    if !read_only && !repo.is_empty() && overlay.is_empty() && !omitted && !newly_scanned_blobs.is_empty()
    {
        let mut batch = WriteBatch::new();
        for (bid, frag) in &newly_scanned_blobs {
            batch.put(
                KvPartition::Derived,
                blob_fragment_key(repo, bid),
                frag.to_cbor_bytes()?,
            );
        }
        store.kv_write_batch(batch)?;
    }

    // Legacy `kind = 6` read-only fallback if a pre-existing store has `kind = 6` rows and no `kind = 8` / tree files.
    if frags_by_path.is_empty()
        && scip_ext_hits.is_empty()
        && scip_binaries.is_empty()
        && overlay.is_empty()
        && !repo.is_empty()
        && let Some(rev_id) = base_rev
        && let Some(legacy) = read_legacy_kind6_scip_index(store, repo, rev_id)?
    {
        let mut legacy_hits = Vec::new();
        for rec in legacy.records {
            if let Some(pred) = can_see
                && (!pred(&rec.path)
                    || wot_symbol_def_path(&rec.symbol).is_some_and(|dp| !pred(dp)))
            {
                continue;
            }
            legacy_hits.push(SymbolHit {
                record: rec,
                signature: None,
                enclosing_start_line: None,
                enclosing_end_line: None,
                doc_byte_len: None,
            });
        }
        return Ok((legacy_hits, index_tier, tree_blobs));
    }

    // 3. Merge AST `BlobFragment`s (7 language families) + fresh `0x06` SCIP hits + tree `.scip` blobs.
    let mut hits = build_symbol_hits_from_fragments_and_scip(&frags_by_path, scip_ext_hits);

    for bin in scip_binaries.values() {
        if let Ok(parsed) = parse_scip_protobuf_ext(bin) {
            let mut denied_syms = BTreeSet::new();
            if let Some(pred) = can_see {
                for (doc_path, (recs, _)) in &parsed.by_path {
                    for r2 in recs {
                        if !pred(doc_path) {
                            if r2.record.role == SymbolRole::Definition {
                                denied_syms.insert(r2.record.symbol.clone());
                            }
                        } else if wot_symbol_def_path(&r2.record.symbol).is_some_and(|dp| !pred(dp))
                        {
                            denied_syms.insert(r2.record.symbol.clone());
                        }
                    }
                }
            }
            for (doc_path, (recs, _)) in parsed.by_path {
                if let Some(pred) = can_see
                    && !pred(&doc_path)
                {
                    continue;
                }
                for r2 in recs {
                    if denied_syms.contains(&r2.record.symbol) {
                        continue;
                    }
                    hits.push(SymbolHit {
                        record: r2.record,
                        signature: None,
                        enclosing_start_line: r2.enclosing_start_line,
                        enclosing_end_line: r2.enclosing_end_line,
                        doc_byte_len: r2.doc_byte_len,
                    });
                }
            }
        }
    }

    sort_and_dedup_symbol_hits(&mut hits);
    Ok((hits, index_tier, tree_blobs))
}

// ── Unified `lang_scan` (`LangSpec` 7-Language) -> `code_graph` Symbol Builder ─

fn def_symbol_descriptor(lang_str: &str, path: &str, def: &DefFrag) -> String {
    let suffix = match def.kind {
        SymbolKind::Function | SymbolKind::Method => "().",
        SymbolKind::Module => "/",
        SymbolKind::Constant | SymbolKind::Variable => ".",
        _ => "#",
    };
    format!("wot {lang_str} {path} {}{suffix}", def.name)
}

/// Extract `ScipRevIndex` (`Definition`s and `Reference`s) from an in-memory map of source files
/// across all languages supported by [`crate::lang_scan`] (Rust, TypeScript, JavaScript, Python,
/// Go, C/C++, Erlang).
#[must_use]
pub fn build_scip_index_from_sources(files: &BTreeMap<String, String>) -> ScipRevIndex {
    let mut frags = BTreeMap::new();
    for (path, src) in files {
        let lang = LangId::from_path(path);
        if lang != LangId::Unknown && src.len() <= MAX_SCIP_SOURCE_BYTES && !src.as_bytes().contains(&0)
        {
            frags.insert(path.clone(), scan_blob_fragment(lang, src.as_bytes()));
        }
    }
    let hits = build_symbol_hits_from_fragments_and_scip(&frags, Vec::new());
    let mut idx = ScipRevIndex {
        records: hits.into_iter().map(|h| h.record).collect(),
    };
    idx.normalize();
    idx
}

fn build_symbol_hits_from_fragments_and_scip(
    frags: &BTreeMap<String, BlobFragment>,
    seed_scip_hits: Vec<SymbolHit>,
) -> Vec<SymbolHit> {
    let mut hits: Vec<SymbolHit> = Vec::new();
    // Map `symbol_name -> Vec<(canonical_symbol_id, SymbolKind, def_path)>` so multiple definitions
    // sharing a bare identifier across files/modules are never collapsed first-definition-wins.
    let mut defined_symbols: BTreeMap<String, Vec<(String, SymbolKind, String)>> = BTreeMap::new();
    // Track exact `(path, line, col)` of definitions so Pass 2 does not duplicate them as references.
    let mut def_positions: BTreeSet<(String, u32, u32)> = BTreeSet::new();

    for hit in seed_scip_hits {
        if hit.record.role == SymbolRole::Definition {
            def_positions.insert((
                hit.record.path.clone(),
                hit.record.line,
                hit.record.column,
            ));
            let bucket = defined_symbols
                .entry(hit.record.name.clone())
                .or_default();
            let cand = (
                hit.record.symbol.clone(),
                hit.record.kind,
                hit.record.path.clone(),
            );
            if !bucket.contains(&cand) {
                bucket.push(cand);
            }
        }
        hits.push(hit);
    }

    // Pass 1: Extract all `Definition` records across all `BlobFragment`s.
    for (path, frag) in frags {
        let lang_str = frag.lang.as_str();
        for def in &frag.defs {
            let sym_id = def_symbol_descriptor(lang_str, path, def);
            def_positions.insert((path.clone(), def.start_line, def.start_col));
            let bucket = defined_symbols.entry(def.name.clone()).or_default();
            let cand = (sym_id.clone(), def.kind, path.clone());
            if !bucket.contains(&cand) {
                bucket.push(cand);
            }
            hits.push(SymbolHit {
                record: SymbolRecord {
                    name: def.name.clone(),
                    symbol: sym_id,
                    role: SymbolRole::Definition,
                    kind: def.kind,
                    path: path.clone(),
                    line: def.start_line,
                    column: def.start_col,
                    end_line: def.end_line,
                    end_column: def.end_col,
                    language: lang_str.to_owned(),
                },
                signature: None,
                enclosing_start_line: Some(def.start_line),
                enclosing_end_line: Some(def.end_line),
                doc_byte_len: None,
            });
        }
    }

    // Pass 2: Resolve `Reference` records from `frag.refs`, `frag.imports`, and `frag.rels`.
    for (path, frag) in frags {
        let lang_str = frag.lang.as_str();

        for rf in &frag.refs {
            if def_positions.contains(&(path.clone(), rf.line, rf.col)) {
                continue;
            }
            let qual = rf.qualifier.last().map(String::as_str);
            if let Some(defs) = defined_symbols.get(&rf.raw_name) {
                let (sym_id, kind) =
                    resolve_fragment_definition(defs, path, lang_str, &rf.raw_name, qual);
                hits.push(SymbolHit {
                    record: SymbolRecord {
                        name: rf.raw_name.clone(),
                        symbol: sym_id,
                        role: SymbolRole::Reference,
                        kind,
                        path: path.clone(),
                        line: rf.line,
                        column: rf.col,
                        end_line: rf.line,
                        end_column: rf.col + rf.raw_name.len() as u32,
                        language: lang_str.to_owned(),
                    },
                    signature: None,
                    enclosing_start_line: None,
                    enclosing_end_line: None,
                    doc_byte_len: None,
                });
            } else if matches!(rf.ref_kind, RefKind::Call | RefKind::MethodCall) {
                hits.push(SymbolHit {
                    record: SymbolRecord {
                        name: rf.raw_name.clone(),
                        symbol: format!("wot {lang_str} external {}#", rf.raw_name),
                        role: SymbolRole::Reference,
                        kind: SymbolKind::Unknown,
                        path: path.clone(),
                        line: rf.line,
                        column: rf.col,
                        end_line: rf.line,
                        end_column: rf.col + rf.raw_name.len() as u32,
                        language: lang_str.to_owned(),
                    },
                    signature: None,
                    enclosing_start_line: None,
                    enclosing_end_line: None,
                    doc_byte_len: None,
                });
            }
        }

        for imp in &frag.imports {
            let imp_qual = imp
                .raw_spec
                .rsplit(['/', ':', '.'])
                .find(|seg| !seg.is_empty() && !matches!(*seg, "ts" | "tsx" | "js" | "jsx" | "rs" | "py" | "go"));
            for item in &imp.items {
                if item.is_glob || item.orig == "*" || item.orig.is_empty() {
                    continue;
                }
                if let Some(defs) = defined_symbols.get(&item.orig) {
                    let (sym_id, kind) =
                        resolve_fragment_definition(defs, path, lang_str, &item.orig, imp_qual);
                    hits.push(SymbolHit {
                        record: SymbolRecord {
                            name: item.orig.clone(),
                            symbol: sym_id,
                            role: SymbolRole::Reference,
                            kind,
                            path: path.clone(),
                            line: imp.line,
                            column: 1,
                            end_line: imp.line,
                            end_column: 1 + item.orig.len() as u32,
                            language: lang_str.to_owned(),
                        },
                        signature: None,
                        enclosing_start_line: None,
                        enclosing_end_line: None,
                        doc_byte_len: None,
                    });
                }
            }
        }

        for rel in &frag.rels {
            let head = rel
                .target_expr
                .split(['<', '['])
                .next()
                .unwrap_or(&rel.target_expr)
                .trim();
            if head.is_empty() {
                continue;
            }
            let parts: Vec<&str> = head
                .split([':', '.'])
                .filter(|s| !s.is_empty())
                .collect();
            let Some(&target_ident) = parts.last() else {
                continue;
            };
            let rel_qual = (parts.len() >= 2).then(|| parts[parts.len() - 2]);
            if let Some(defs) = defined_symbols.get(target_ident) {
                let (sym_id, kind) =
                    resolve_fragment_definition(defs, path, lang_str, target_ident, rel_qual);
                hits.push(SymbolHit {
                    record: SymbolRecord {
                        name: target_ident.to_owned(),
                        symbol: sym_id,
                        role: SymbolRole::Reference,
                        kind,
                        path: path.clone(),
                        line: rel.line,
                        column: 1,
                        end_line: rel.line,
                        end_column: 1 + target_ident.len() as u32,
                        language: lang_str.to_owned(),
                    },
                    signature: None,
                    enclosing_start_line: None,
                    enclosing_end_line: None,
                    doc_byte_len: None,
                });
            }
        }
    }

    sort_and_dedup_symbol_hits(&mut hits);
    hits
}

fn sort_and_dedup_symbol_hits(hits: &mut Vec<SymbolHit>) {
    hits.sort_by(|a, b| {
        (
            a.record.role,
            a.record.path.as_str(),
            a.record.line,
            a.record.column,
            a.record.name.as_str(),
            a.record.symbol.as_str(),
        )
            .cmp(&(
                b.record.role,
                b.record.path.as_str(),
                b.record.line,
                b.record.column,
                b.record.name.as_str(),
                b.record.symbol.as_str(),
            ))
    });
    let mut deduped: Vec<SymbolHit> = Vec::with_capacity(hits.len());
    for hit in hits.drain(..) {
        if let Some(last) = deduped.last_mut()
            && last.record.role == hit.record.role
            && last.record.path == hit.record.path
            && last.record.line == hit.record.line
            && last.record.column == hit.record.column
            && last.record.name == hit.record.name
        {
            if last.signature.is_none() && hit.signature.is_some() {
                last.signature = hit.signature;
            }
            if last.enclosing_start_line.is_none() {
                last.enclosing_start_line = hit.enclosing_start_line;
                last.enclosing_end_line = hit.enclosing_end_line;
            }
            if last.doc_byte_len.is_none() {
                last.doc_byte_len = hit.doc_byte_len;
            }
            continue;
        }
        deduped.push(hit);
    }
    *hits = deduped;
}

fn scip_parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn path_matches_qualifier(def_path: &str, qualifier: &str) -> bool {
    let file_name = def_path.rsplit('/').next().unwrap_or(def_path);
    let stem = file_name.split('.').next().unwrap_or(file_name);
    if stem == qualifier {
        return true;
    }
    if matches!(stem, "mod" | "lib" | "index") {
        let parent = scip_parent_dir(def_path);
        let parent_seg = parent.rsplit('/').next().unwrap_or(parent);
        if parent_seg == qualifier || parent_seg.replace('-', "_") == qualifier {
            return true;
        }
    }
    def_path
        .split('/')
        .any(|seg| seg == qualifier || seg.replace('-', "_") == qualifier)
}

fn resolve_fragment_definition(
    defs: &[(String, SymbolKind, String)],
    caller_path: &str,
    lang: &str,
    ident: &str,
    qualifier: Option<&str>,
) -> (String, SymbolKind) {
    if defs.len() == 1 || defs.iter().all(|(s, _, _)| s == &defs[0].0) {
        return (defs[0].0.clone(), defs[0].1);
    }

    // 1. Prefer an explicit qualifier (`qual::Ident` or `qual.Ident`) matching a unique module/file.
    if let Some(q) = qualifier
        && !matches!(q, "" | "self" | "Self" | "crate" | "super" | "this")
    {
        let qual_matches: Vec<&(String, SymbolKind, String)> = defs
            .iter()
            .filter(|(_, _, def_path)| path_matches_qualifier(def_path, q))
            .collect();
        if qual_matches.len() == 1 {
            return (qual_matches[0].0.clone(), qual_matches[0].1);
        }
    }

    // 2. Prefer a unique same-file definition.
    let same_file: Vec<&(String, SymbolKind, String)> = defs
        .iter()
        .filter(|(_, _, def_path)| def_path == caller_path)
        .collect();
    if same_file.len() == 1 {
        return (same_file[0].0.clone(), same_file[0].1);
    }

    // 3. Prefer a unique same-directory definition.
    let caller_dir = scip_parent_dir(caller_path);
    let same_dir: Vec<&(String, SymbolKind, String)> = defs
        .iter()
        .filter(|(_, _, def_path)| scip_parent_dir(def_path) == caller_dir)
        .collect();
    if same_dir.len() == 1 {
        return (same_dir[0].0.clone(), same_dir[0].1);
    }

    // 4. Multiple definitions across unrelated modules: keep ambiguous instead of picking first-wins.
    let uniform_kind = if defs.iter().all(|(_, k, _)| *k == defs[0].1) {
        defs[0].1
    } else {
        SymbolKind::Unknown
    };
    (format!("wot {lang} ambiguous {ident}#"), uniform_kind)
}

// ── Standard `.scip` Binary Protobuf Wire-Format Ingestion & Encoder ────────

/// Extended SCIP occurrence record (`ScipExtShard` key `2`) with optional enclosing range and
/// documentation byte length (never storing raw doc prose in `fjall`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScipRecV2 {
    pub record: SymbolRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_byte_len: Option<u32>,
}

/// Canonical `scip.proto` `SymbolInformation.relationships` edge (`field = 4`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScipRelEdge {
    pub from_symbol: String,
    pub to_symbol: String,
    pub is_ref: bool,
    pub is_impl: bool,
    pub is_type_def: bool,
    pub is_def: bool,
}

/// Per-file entry inside a `ScipExtShard` (`kind = 8, 0x06 | rev_id(32) | path_id(8)`),
/// disambiguated by exact `path` and stamped with `source_blob_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipExtFileEntry {
    pub path: String,
    pub source_blob_id: ObjectId,
    pub records: Vec<ScipRecV2>,
    pub edges: Vec<ScipRelEdge>,
}

/// Bucketed `.scip` extension shard keyed by `0x06 | rev_id(32) | blake3_trunc8(path)`
/// (`Vec<ScipExtFileEntry>` handles `blake3_trunc8` path-hash collisions cleanly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipExtShard {
    pub schema_ver: u16,
    pub entries: Vec<ScipExtFileEntry>,
}

impl Default for ScipExtShard {
    fn default() -> Self {
        Self {
            schema_ver: SCIP_EXT_SCHEMA_VER,
            entries: Vec::new(),
        }
    }
}

impl ScipExtShard {
    /// Look up the exact file entry for `path` (immune to `path_id` collisions).
    #[must_use]
    pub fn find_path(&self, path: &str) -> Option<&ScipExtFileEntry> {
        self.entries.iter().find(|e| e.path == path)
    }

    /// Upsert a file entry by exact `path`, keeping entries sorted canonically by `path`.
    pub fn upsert_entry(&mut self, entry: ScipExtFileEntry) {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.path == entry.path) {
            *slot = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by(|a, b| a.path.cmp(&b.path));
        }
    }

    /// Encode to deterministic RFC 8949 CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let entries_arr = self
            .entries
            .iter()
            .map(|entry| {
                let recs_arr = entry
                    .records
                    .iter()
                    .map(|r2| {
                        let rec = &r2.record;
                        let mut m = IntKeyMap::new();
                        m.insert(0, CborValue::text(rec.name.as_str()));
                        m.insert(1, CborValue::text(rec.symbol.as_str()));
                        m.insert(2, CborValue::uint(u64::from(rec.role.to_u8())));
                        m.insert(3, CborValue::uint(u64::from(rec.kind.to_u8())));
                        m.insert(4, CborValue::text(rec.path.as_str()));
                        m.insert(5, CborValue::uint(u64::from(rec.line)));
                        m.insert(6, CborValue::uint(u64::from(rec.column)));
                        m.insert(7, CborValue::uint(u64::from(rec.end_line)));
                        m.insert(8, CborValue::uint(u64::from(rec.end_column)));
                        m.insert(9, CborValue::text(rec.language.as_str()));
                        m.insert_opt(10, r2.enclosing_start_line, |v| {
                            CborValue::uint(u64::from(v))
                        });
                        m.insert_opt(11, r2.enclosing_end_line, |v| {
                            CborValue::uint(u64::from(v))
                        });
                        m.insert_opt(12, r2.doc_byte_len, |v| CborValue::uint(u64::from(v)));
                        m.into_value()
                    })
                    .collect();

                let edges_arr = entry
                    .edges
                    .iter()
                    .map(|e| {
                        let mut m = IntKeyMap::new();
                        m.insert(0, CborValue::text(e.from_symbol.as_str()));
                        m.insert(1, CborValue::text(e.to_symbol.as_str()));
                        m.insert(2, CborValue::Bool(e.is_ref));
                        m.insert(3, CborValue::Bool(e.is_impl));
                        m.insert(4, CborValue::Bool(e.is_type_def));
                        m.insert(5, CborValue::Bool(e.is_def));
                        m.into_value()
                    })
                    .collect();

                let mut em = IntKeyMap::new();
                em.insert(0, CborValue::text(entry.path.as_str()));
                em.insert(1, CborValue::bytes(entry.source_blob_id.as_bytes().as_slice()));
                em.insert(2, CborValue::Array(recs_arr));
                em.insert(3, CborValue::Array(edges_arr));
                em.into_value()
            })
            .collect();

        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(u64::from(self.schema_ver)));
        root.insert(1, CborValue::Array(entries_arr));
        root.encode()
    }

    /// Decode from deterministic RFC 8949 CBOR bytes.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let schema_ver = u16::try_from(
            r.take_req(0)
                .map_err(DerivedError::CorruptData)?
                .as_u64()?,
        )
        .map_err(|_| DerivedError::CorruptData("ScipExtShard schema_ver overflow".to_owned()))?;
        let CborValue::Array(raw_entries) = r.take_req(1).map_err(DerivedError::CorruptData)?
        else {
            return Err(DerivedError::CorruptData(
                "ScipExtShard.entries must be CBOR array".to_owned(),
            ));
        };
        let mut entries = Vec::with_capacity(raw_entries.len());
        for item in raw_entries {
            let mut er = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let path = as_text(er.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let source_blob_id = match er.take_req(1).map_err(DerivedError::CorruptData)? {
                CborValue::Bytes(b) => ObjectId::from_slice(b)
                    .map_err(|e| DerivedError::CorruptData(e.to_string()))?,
                _ => {
                    return Err(DerivedError::CorruptData(
                        "ScipExtFileEntry.source_blob_id must be 32-byte bstr".to_owned(),
                    ));
                }
            };
            let CborValue::Array(raw_recs) = er.take_req(2).map_err(DerivedError::CorruptData)?
            else {
                return Err(DerivedError::CorruptData(
                    "ScipExtFileEntry.records must be CBOR array".to_owned(),
                ));
            };
            let mut records = Vec::with_capacity(raw_recs.len());
            for ri in raw_recs {
                let mut mr = IntMapReader::from_value(ri)
                    .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
                let name = as_text(mr.take_req(0).map_err(DerivedError::CorruptData)?)?;
                let symbol = as_text(mr.take_req(1).map_err(DerivedError::CorruptData)?)?;
                let role = SymbolRole::from_u8(
                    mr.take_req(2)
                        .map_err(DerivedError::CorruptData)?
                        .as_u8()?,
                )?;
                let kind = SymbolKind::from_u8(
                    mr.take_req(3)
                        .map_err(DerivedError::CorruptData)?
                        .as_u8()?,
                )?;
                let rpath = as_text(mr.take_req(4).map_err(DerivedError::CorruptData)?)?;
                let line = mr.take_req(5).map_err(DerivedError::CorruptData)?.as_u32()?;
                let column = mr.take_req(6).map_err(DerivedError::CorruptData)?.as_u32()?;
                let end_line = mr.take_req(7).map_err(DerivedError::CorruptData)?.as_u32()?;
                let end_column = mr.take_req(8).map_err(DerivedError::CorruptData)?.as_u32()?;
                let language = as_text(mr.take_req(9).map_err(DerivedError::CorruptData)?)?;
                let enclosing_start_line = mr.take_opt(10).map(CborValue::as_u32).transpose()?;
                let enclosing_end_line = mr.take_opt(11).map(CborValue::as_u32).transpose()?;
                let doc_byte_len = mr.take_opt(12).map(CborValue::as_u32).transpose()?;
                records.push(ScipRecV2 {
                    record: SymbolRecord {
                        name,
                        symbol,
                        role,
                        kind,
                        path: rpath,
                        line,
                        column,
                        end_line,
                        end_column,
                        language,
                    },
                    enclosing_start_line,
                    enclosing_end_line,
                    doc_byte_len,
                });
            }

            let CborValue::Array(raw_edges) = er.take_req(3).map_err(DerivedError::CorruptData)?
            else {
                return Err(DerivedError::CorruptData(
                    "ScipExtFileEntry.edges must be CBOR array".to_owned(),
                ));
            };
            let mut edges = Vec::with_capacity(raw_edges.len());
            for ei in raw_edges {
                let mut egr = IntMapReader::from_value(ei)
                    .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
                let from_symbol = as_text(egr.take_req(0).map_err(DerivedError::CorruptData)?)?;
                let to_symbol = as_text(egr.take_req(1).map_err(DerivedError::CorruptData)?)?;
                let is_ref = as_bool(egr.take_req(2).map_err(DerivedError::CorruptData)?)?;
                let is_impl = as_bool(egr.take_req(3).map_err(DerivedError::CorruptData)?)?;
                let is_type_def = as_bool(egr.take_req(4).map_err(DerivedError::CorruptData)?)?;
                let is_def = as_bool(egr.take_req(5).map_err(DerivedError::CorruptData)?)?;
                edges.push(ScipRelEdge {
                    from_symbol,
                    to_symbol,
                    is_ref,
                    is_impl,
                    is_type_def,
                    is_def,
                });
            }

            entries.push(ScipExtFileEntry {
                path,
                source_blob_id,
                records,
                edges,
            });
        }
        Ok(Self {
            schema_ver,
            entries,
        })
    }
}

fn as_bool(v: &CborValue) -> Result<bool, DerivedError> {
    match v {
        CborValue::Bool(b) => Ok(*b),
        _ => Err(DerivedError::CorruptData("expected CBOR bool".to_owned())),
    }
}

/// Build the `kind = 8 / 0x06` `ScipExtShard` key (`0x06 | rev_id(32) | path_id(8)`).
#[must_use]
pub fn scip_ext_shard_key(repo: &str, rev_id: &ObjectId, path: &str) -> Vec<u8> {
    scip_ext_shard_key_by_hash(repo, rev_id, &blake3_trunc8(path.as_bytes()))
}

/// Build a `ScipExtShard` key directly from an 8-byte `path_id` hash.
#[must_use]
pub fn scip_ext_shard_key_by_hash(repo: &str, rev_id: &ObjectId, path_hash: &[u8; 8]) -> Vec<u8> {
    let mut sub = Vec::with_capacity(41);
    sub.push(0x06);
    sub.extend_from_slice(rev_id.as_bytes());
    sub.extend_from_slice(path_hash);
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// Prefix covering all `ScipExtShard` rows for `(repo, rev_id)` (`0x06 | rev_id(32)`).
#[must_use]
pub fn scip_ext_shard_prefix(repo: &str, rev_id: &ObjectId) -> Vec<u8> {
    let mut sub = Vec::with_capacity(33);
    sub.push(0x06);
    sub.extend_from_slice(rev_id.as_bytes());
    derived_key(repo, DERIVED_KIND_CODE_GRAPH, &sub)
}

/// Full parsed output of a canonical `.scip` binary protobuf payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedScipExt {
    pub index: ScipRevIndex,
    /// Per-file extended records `(path -> (records_v2, rel_edges))`.
    pub by_path: BTreeMap<String, (Vec<ScipRecV2>, Vec<ScipRelEdge>)>,
}

/// Outcome returned by [`ingest_scip_ext_for_rev`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipIngestReport {
    pub index: ScipRevIndex,
    pub files_ingested: usize,
    pub records_ingested: usize,
    pub relationships_ingested: usize,
}

/// Ingest a canonical `.scip` binary protobuf into `(repo, rev_id)`, writing BOTH:
/// - `kind = 6` sharded symbol & file records (`0x00`, `0x01`, `0x02`), and
/// - `kind = 8 / 0x06` `ScipExtShard` buckets stamped with each file's `source_blob_id`
///   from `rev_id`'s root tree (so dirty `@` edits automatically invalidate stale `.scip` data),
///   without dual-writing into legacy `kind = 6`.
pub fn ingest_scip_ext_for_rev(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    scip_bytes: &[u8],
) -> Result<ScipIngestReport, DerivedError> {
    let parsed = parse_scip_protobuf_ext(scip_bytes)?;
    let files_ingested = parsed.by_path.len();
    let records_ingested = parsed.index.records.len();
    let relationships_ingested: usize = parsed.by_path.values().map(|(_, e)| e.len()).sum();

    // Map `path -> source_blob_id` from `rev_id`'s root tree (if available in store).
    let mut tree_blobs: BTreeMap<String, ObjectId> = BTreeMap::new();
    if let Ok(tree_id) = load_revision_tree_id(store, rev_id) {
        let _ = collect_tree_blob_ids(store, &tree_id, "", &mut tree_blobs);
    }

    // Persist `kind = 8 / 0x06` `ScipExtShard` buckets grouped by `blake3_trunc8(path)` (zero `kind = 6` writes).
    let mut buckets: BTreeMap<[u8; 8], ScipExtShard> = BTreeMap::new();
    for (path, (mut recs, mut edges)) in parsed.by_path {
        let ph = blake3_trunc8(path.as_bytes());
        let key = scip_ext_shard_key_by_hash(repo, rev_id, &ph);
        let shard = buckets.entry(ph).or_insert_with(|| {
            store
                .kv_get(KvPartition::Derived, &key)
                .ok()
                .flatten()
                .and_then(|b| ScipExtShard::from_cbor_bytes(&b).ok())
                .unwrap_or_default()
        });
        recs.sort();
        recs.dedup();
        edges.sort();
        edges.dedup();
        let source_blob_id = tree_blobs.get(&path).copied().unwrap_or(ObjectId::ZERO);
        shard.upsert_entry(ScipExtFileEntry {
            path,
            source_blob_id,
            records: recs,
            edges,
        });
    }

    if !buckets.is_empty() {
        let mut batch = WriteBatch::new();
        for (ph, shard) in buckets {
            batch.put(
                KvPartition::Derived,
                scip_ext_shard_key_by_hash(repo, rev_id, &ph),
                shard.to_cbor_bytes()?,
            );
        }
        store.kv_write_batch(batch)?;
    }

    let merged = match load_or_build_scip_index_with_mode(store, repo, rev_id, true) {
        Ok(idx) => idx,
        Err(_) => {
            let mut records = parsed.index.records;
            let pfx = scip_ext_shard_prefix(repo, rev_id);
            for (_k, raw) in store.kv_prefix_scan(KvPartition::Derived, &pfx)? {
                if let Ok(shard) = ScipExtShard::from_cbor_bytes(&raw) {
                    for entry in shard.entries {
                        records.extend(entry.records.into_iter().map(|r2| r2.record));
                    }
                }
            }
            let mut idx = ScipRevIndex { records };
            idx.normalize();
            idx
        }
    };

    Ok(ScipIngestReport {
        index: merged,
        files_ingested,
        records_ingested,
        relationships_ingested,
    })
}

fn collect_tree_blob_ids(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, ObjectId>,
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
        if is_skip_dir_name(name) {
            continue;
        }
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match (e.kind, e.id) {
            (EntryKind::Tree, EntryId::Wot(sub)) => {
                collect_tree_blob_ids(store, &sub, &full, out)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(bid)) => {
                out.insert(full, bid);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse a standard Sourcegraph `.scip` binary protobuf (`scip.proto` `Index`) into `ScipRevIndex`.
pub fn parse_scip_protobuf_bytes(bytes: &[u8]) -> Result<ScipRevIndex, DerivedError> {
    Ok(parse_scip_protobuf_ext(bytes)?.index)
}

/// Parse a canonical `scip.proto` binary protobuf extracting `enclosing_range = 7`,
/// `single_line_range = 8`, `multi_line_range = 9`, `single_line_enclosing_range = 10`,
/// `multi_line_enclosing_range = 11`, `documentation = 3` (byte length only, zero plaintext stored),
/// and `relationships = 4`.
pub fn parse_scip_protobuf_ext(bytes: &[u8]) -> Result<ParsedScipExt, DerivedError> {
    let mut reader = ProtoReader { bytes, pos: 0 };
    let mut raw_docs: Vec<ProtoScipDoc> = Vec::new();
    let mut global_sym_info: BTreeMap<String, ProtoSymbolInfo> = BTreeMap::new();

    while !reader.is_eof() {
        let (field_no, wire_type) = reader.read_tag()?;
        match (field_no, wire_type) {
            // `Index.documents = 2` (length-delimited `Document`)
            (2, 2) => {
                let doc_bytes = reader.read_len_delimited()?;
                raw_docs.push(parse_proto_document(doc_bytes)?);
            }
            // `Index.external_symbols = 3` (length-delimited `SymbolInformation`)
            (3, 2) => {
                let sym_bytes = reader.read_len_delimited()?;
                let info = parse_proto_symbol_info(sym_bytes)?;
                if !info.symbol.is_empty() {
                    global_sym_info.insert(info.symbol.clone(), info);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let mut records = Vec::new();
    let mut by_path: BTreeMap<String, (Vec<ScipRecV2>, Vec<ScipRelEdge>)> = BTreeMap::new();

    for doc in raw_docs {
        let mut sym_meta = global_sym_info.clone();
        let mut doc_edges: Vec<ScipRelEdge> = Vec::new();
        for info in doc.symbols {
            if !info.symbol.is_empty() {
                for rel in &info.relationships {
                    if !rel.target_symbol.is_empty() {
                        doc_edges.push(ScipRelEdge {
                            from_symbol: info.symbol.clone(),
                            to_symbol: rel.target_symbol.clone(),
                            is_ref: rel.is_reference,
                            is_impl: rel.is_implementation,
                            is_type_def: rel.is_type_definition,
                            is_def: rel.is_definition,
                        });
                    }
                }
                sym_meta.insert(info.symbol.clone(), info);
            }
        }
        let lang = if doc.language.is_empty() {
            "scip".to_owned()
        } else {
            doc.language
        };

        let mut doc_recs_v2 = Vec::new();
        for occ in doc.occurrences {
            if occ.symbol.is_empty() || occ.range.len() < 3 {
                continue;
            }
            // SCIP ranges are 0-based: `[line, start_char, end_char]` or `[start_line, start_char, end_line, end_char]`.
            let start_line = u32::try_from(occ.range[0].max(0)).unwrap_or(0) + 1;
            let start_col = u32::try_from(occ.range[1].max(0)).unwrap_or(0) + 1;
            let (end_line, end_col) = if occ.range.len() >= 4 {
                (
                    u32::try_from(occ.range[2].max(0)).unwrap_or(0) + 1,
                    u32::try_from(occ.range[3].max(0)).unwrap_or(0) + 1,
                )
            } else {
                (
                    start_line,
                    u32::try_from(occ.range[2].max(0)).unwrap_or(0) + 1,
                )
            };

            let (enclosing_start_line, enclosing_end_line) = if occ.enclosing_range.len() >= 4 {
                (
                    Some(u32::try_from(occ.enclosing_range[0].max(0)).unwrap_or(0) + 1),
                    Some(u32::try_from(occ.enclosing_range[2].max(0)).unwrap_or(0) + 1),
                )
            } else if occ.enclosing_range.len() >= 3 {
                let ln = u32::try_from(occ.enclosing_range[0].max(0)).unwrap_or(0) + 1;
                (Some(ln), Some(ln))
            } else {
                (None, None)
            };

            let role = if (occ.symbol_roles & SCIP_ROLE_DEFINITION_BIT) != 0 {
                SymbolRole::Definition
            } else {
                SymbolRole::Reference
            };

            let (name, kind, doc_byte_len) = match sym_meta.get(&occ.symbol) {
                Some(info) => {
                    let n = info
                        .display_name
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| extract_short_name_from_scip_symbol(&occ.symbol));
                    let k = if info.kind == SymbolKind::Unknown {
                        infer_kind_from_scip_symbol(&occ.symbol)
                    } else {
                        info.kind
                    };
                    (n, k, (info.doc_byte_len > 0).then_some(info.doc_byte_len))
                }
                None => (
                    extract_short_name_from_scip_symbol(&occ.symbol),
                    infer_kind_from_scip_symbol(&occ.symbol),
                    None,
                ),
            };

            let rec = SymbolRecord {
                name,
                symbol: occ.symbol,
                role,
                kind,
                path: doc.relative_path.clone(),
                line: start_line,
                column: start_col,
                end_line,
                end_column: end_col,
                language: lang.clone(),
            };
            records.push(rec.clone());
            doc_recs_v2.push(ScipRecV2 {
                record: rec,
                enclosing_start_line,
                enclosing_end_line,
                doc_byte_len,
            });
        }

        if !doc.relative_path.is_empty() {
            let entry = by_path.entry(doc.relative_path).or_default();
            entry.0.extend(doc_recs_v2);
            entry.1.extend(doc_edges);
        }
    }

    let mut index = ScipRevIndex { records };
    index.normalize();
    Ok(ParsedScipExt { index, by_path })
}

/// Extended fixture document input for [`encode_scip_protobuf_ext`].
#[derive(Debug, Clone, Default)]
pub struct ScipExtProtoDoc {
    pub relative_path: String,
    pub language: String,
    pub records: Vec<ScipRecV2>,
    pub relationships: Vec<ScipRelEdge>,
    /// Optional raw documentation strings keyed by symbol (encoded into `SymbolInformation.documentation = 3`
    /// in the wire fixture; never persisted into `fjall`).
    pub documentation: BTreeMap<String, Vec<String>>,
}

/// Encode extended canonical `scip.proto` binary `Index` bytes including `enclosing_range = 7`,
/// `documentation = 3`, and `relationships = 4`.
#[must_use]
pub fn encode_scip_protobuf_ext(docs: &[ScipExtProtoDoc]) -> Vec<u8> {
    let mut index_buf = Vec::new();
    for doc in docs {
        let mut doc_buf = Vec::new();
        proto_write_bytes_field(&mut doc_buf, 1, doc.relative_path.as_bytes());
        if !doc.language.is_empty() {
            proto_write_bytes_field(&mut doc_buf, 4, doc.language.as_bytes());
        }

        let mut rels_by_sym: BTreeMap<&str, Vec<&ScipRelEdge>> = BTreeMap::new();
        for edge in &doc.relationships {
            rels_by_sym
                .entry(edge.from_symbol.as_str())
                .or_default()
                .push(edge);
        }

        let mut seen_syms = BTreeSet::new();
        for r2 in &doc.records {
            let rec = &r2.record;
            let mut occ_buf = Vec::new();
            let mut packed_range = Vec::new();
            proto_write_varint(&mut packed_range, u64::from(rec.line.saturating_sub(1)));
            proto_write_varint(&mut packed_range, u64::from(rec.column.saturating_sub(1)));
            proto_write_varint(&mut packed_range, u64::from(rec.end_line.saturating_sub(1)));
            proto_write_varint(
                &mut packed_range,
                u64::from(rec.end_column.saturating_sub(1)),
            );
            proto_write_bytes_field(&mut occ_buf, 1, &packed_range);
            proto_write_bytes_field(&mut occ_buf, 2, rec.symbol.as_bytes());
            if rec.role == SymbolRole::Definition {
                proto_write_varint_field(&mut occ_buf, 3, 1);
            }
            if let (Some(es), Some(ee)) = (r2.enclosing_start_line, r2.enclosing_end_line) {
                let mut packed_enc = Vec::new();
                proto_write_varint(&mut packed_enc, u64::from(es.saturating_sub(1)));
                proto_write_varint(&mut packed_enc, 0);
                proto_write_varint(&mut packed_enc, u64::from(ee.saturating_sub(1)));
                proto_write_varint(&mut packed_enc, 0);
                // `Occurrence.enclosing_range = 7`
                proto_write_bytes_field(&mut occ_buf, 7, &packed_enc);
            }
            proto_write_bytes_field(&mut doc_buf, 2, &occ_buf);

            if seen_syms.insert(rec.symbol.as_str()) {
                let mut sym_buf = Vec::new();
                // `SymbolInformation.symbol = 1`
                proto_write_bytes_field(&mut sym_buf, 1, rec.symbol.as_bytes());
                // `SymbolInformation.documentation = 3`
                if let Some(doc_lines) = doc.documentation.get(&rec.symbol) {
                    for dl in doc_lines {
                        proto_write_bytes_field(&mut sym_buf, 3, dl.as_bytes());
                    }
                }
                // `SymbolInformation.relationships = 4`
                if let Some(edges) = rels_by_sym.get(rec.symbol.as_str()) {
                    for edge in edges {
                        let mut rel_buf = Vec::new();
                        proto_write_bytes_field(&mut rel_buf, 1, edge.to_symbol.as_bytes());
                        if edge.is_ref {
                            proto_write_varint_field(&mut rel_buf, 2, 1);
                        }
                        if edge.is_impl {
                            proto_write_varint_field(&mut rel_buf, 3, 1);
                        }
                        if edge.is_type_def {
                            proto_write_varint_field(&mut rel_buf, 4, 1);
                        }
                        if edge.is_def {
                            proto_write_varint_field(&mut rel_buf, 5, 1);
                        }
                        proto_write_bytes_field(&mut sym_buf, 4, &rel_buf);
                    }
                }
                let proto_kind = symbol_kind_to_scip_proto(rec.kind);
                if proto_kind != 0 {
                    proto_write_varint_field(&mut sym_buf, 5, proto_kind);
                }
                proto_write_bytes_field(&mut sym_buf, 6, rec.name.as_bytes());
                proto_write_bytes_field(&mut doc_buf, 3, &sym_buf);
            }
        }

        proto_write_bytes_field(&mut index_buf, 2, &doc_buf);
    }
    index_buf
}

const fn symbol_kind_to_scip_proto(kind: SymbolKind) -> u64 {
    match kind {
        SymbolKind::Function => 17,
        SymbolKind::Method => 26,
        SymbolKind::Struct => 49,
        SymbolKind::Enum => 11,
        SymbolKind::Trait => 53,
        SymbolKind::Interface => 21,
        SymbolKind::Class => 7,
        SymbolKind::TypeAlias => 54,
        SymbolKind::Constant => 8,
        SymbolKind::Variable => 61,
        SymbolKind::Module => 29,
        SymbolKind::Macro => 25,
        SymbolKind::Unknown => 0,
    }
}

/// Encode a `ScipRevIndex` into standard `scip.proto` binary `Index` bytes (useful for round-trip
/// conformance tests and producing portable `.scip` artifacts).
#[must_use]
pub fn encode_scip_protobuf_bytes(index: &ScipRevIndex) -> Vec<u8> {
    let mut by_path: BTreeMap<&str, Vec<&SymbolRecord>> = BTreeMap::new();
    for rec in &index.records {
        by_path.entry(rec.path.as_str()).or_default().push(rec);
    }

    let mut index_buf = Vec::new();
    for (path, recs) in by_path {
        let mut doc_buf = Vec::new();
        // `Document.relative_path = 1`
        proto_write_bytes_field(&mut doc_buf, 1, path.as_bytes());
        // `Document.language = 4`
        if let Some(first) = recs.first() {
            proto_write_bytes_field(&mut doc_buf, 4, first.language.as_bytes());
        }

        let mut seen_syms = BTreeSet::new();
        for rec in recs {
            // `Occurrence` (`Document.occurrences = 2`)
            let mut occ_buf = Vec::new();
            // `Occurrence.range = 1` (packed varints: `[start_line0, start_col0, end_line0, end_col0]`)
            let mut packed_range = Vec::new();
            proto_write_varint(&mut packed_range, u64::from(rec.line.saturating_sub(1)));
            proto_write_varint(&mut packed_range, u64::from(rec.column.saturating_sub(1)));
            proto_write_varint(&mut packed_range, u64::from(rec.end_line.saturating_sub(1)));
            proto_write_varint(
                &mut packed_range,
                u64::from(rec.end_column.saturating_sub(1)),
            );
            proto_write_bytes_field(&mut occ_buf, 1, &packed_range);
            // `Occurrence.symbol = 2`
            proto_write_bytes_field(&mut occ_buf, 2, rec.symbol.as_bytes());
            // `Occurrence.symbol_roles = 3`
            let roles_val: u64 = if rec.role == SymbolRole::Definition {
                1
            } else {
                0
            };
            if roles_val != 0 {
                proto_write_varint_field(&mut occ_buf, 3, roles_val);
            }
            proto_write_bytes_field(&mut doc_buf, 2, &occ_buf);

            // `Document.symbols = 3` (`SymbolInformation`)
            if seen_syms.insert(rec.symbol.as_str()) {
                let mut sym_buf = Vec::new();
                proto_write_bytes_field(&mut sym_buf, 1, rec.symbol.as_bytes());
                let proto_kind = symbol_kind_to_scip_proto(rec.kind);
                if proto_kind != 0 {
                    proto_write_varint_field(&mut sym_buf, 5, proto_kind);
                }
                proto_write_bytes_field(&mut sym_buf, 6, rec.name.as_bytes());
                proto_write_bytes_field(&mut doc_buf, 3, &sym_buf);
            }
        }

        // `Index.documents = 2`
        proto_write_bytes_field(&mut index_buf, 2, &doc_buf);
    }

    index_buf
}

fn extract_short_name_from_scip_symbol(sym: &str) -> String {
    if let Some(rest) = sym.strip_prefix("local ") {
        return format!("local {rest}");
    }
    // Standard SCIP global symbol ends with descriptor suffix like `/Name#`, `/fn_name().`, `/fn_name(+1).`, `/field.`, `/mod/`
    let descriptor_part = sym.rsplit(' ').next().unwrap_or(sym);
    let mut trimmed = descriptor_part.trim_end_matches(['#', '.', '/', '!']);
    // Strip disambiguator / method parens `(+1)` or `()`
    if let Some(paren_idx) = trimmed.rfind('(') {
        trimmed = &trimmed[..paren_idx];
    }
    // Strip parameter `[T]` or `(param)`
    let base = trimmed
        .rsplit(['/', '#', '.'])
        .find(|s| !s.is_empty())
        .unwrap_or(trimmed);
    let clean = base.trim_matches('`');
    if clean.is_empty() {
        sym.to_owned()
    } else {
        clean.to_owned()
    }
}

fn infer_kind_from_scip_symbol(sym: &str) -> SymbolKind {
    if sym.ends_with("().") {
        SymbolKind::Function
    } else if sym.ends_with('#') {
        SymbolKind::Struct
    } else if sym.ends_with('/') {
        SymbolKind::Module
    } else if sym.ends_with('!') {
        SymbolKind::Macro
    } else {
        SymbolKind::Unknown
    }
}

#[derive(Default)]
struct ProtoScipDoc {
    relative_path: String,
    language: String,
    occurrences: Vec<ProtoScipOccurrence>,
    symbols: Vec<ProtoSymbolInfo>,
}

#[derive(Default)]
struct ProtoScipOccurrence {
    range: Vec<i32>,
    enclosing_range: Vec<i32>,
    symbol: String,
    symbol_roles: i32,
    syntax_kind: i32,
}

#[derive(Clone, Default)]
struct ProtoRelationship {
    target_symbol: String,
    is_reference: bool,
    is_implementation: bool,
    is_type_definition: bool,
    is_definition: bool,
}

#[derive(Clone)]
struct ProtoSymbolInfo {
    symbol: String,
    display_name: Option<String>,
    kind: SymbolKind,
    doc_byte_len: u32,
    relationships: Vec<ProtoRelationship>,
}

fn parse_proto_document(bytes: &[u8]) -> Result<ProtoScipDoc, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut doc = ProtoScipDoc::default();
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (1, 2) => doc.relative_path = r.read_utf8_string()?,
            (2, 2) => {
                let occ_b = r.read_len_delimited()?;
                doc.occurrences.push(parse_proto_occurrence(occ_b)?);
            }
            (3, 2) => {
                let sym_b = r.read_len_delimited()?;
                doc.symbols.push(parse_proto_symbol_info(sym_b)?);
            }
            (4, 2) => doc.language = r.read_utf8_string()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(doc)
}

fn parse_proto_single_line_range(bytes: &[u8]) -> Result<Vec<i32>, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut line = 0i32;
    let mut start_char = 0i32;
    let mut end_char = 0i32;
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (1, 0) => line = r.read_varint()? as i32,
            (2, 0) => start_char = r.read_varint()? as i32,
            (3, 0) => end_char = r.read_varint()? as i32,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(vec![line, start_char, end_char])
}

fn parse_proto_multi_line_range(bytes: &[u8]) -> Result<Vec<i32>, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut start_line = 0i32;
    let mut start_char = 0i32;
    let mut end_line = 0i32;
    let mut end_char = 0i32;
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (1, 0) => start_line = r.read_varint()? as i32,
            (2, 0) => start_char = r.read_varint()? as i32,
            (3, 0) => end_line = r.read_varint()? as i32,
            (4, 0) => end_char = r.read_varint()? as i32,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(vec![start_line, start_char, end_line, end_char])
}

fn parse_proto_occurrence(bytes: &[u8]) -> Result<ProtoScipOccurrence, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut occ = ProtoScipOccurrence::default();
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            // `Occurrence.range = 1` (packed `wt == 2` or unpacked `wt == 0`)
            (1, 2) => {
                let sub = r.read_len_delimited()?;
                let mut sr = ProtoReader { bytes: sub, pos: 0 };
                while !sr.is_eof() {
                    occ.range.push(sr.read_varint()? as i32);
                }
            }
            (1, 0) => occ.range.push(r.read_varint()? as i32),
            // `Occurrence.symbol = 2`
            (2, 2) => occ.symbol = r.read_utf8_string()?,
            // `Occurrence.symbol_roles = 3`
            (3, 0) => occ.symbol_roles = r.read_varint()? as i32,
            // `Occurrence.syntax_kind = 5`
            (5, 0) => occ.syntax_kind = r.read_varint()? as i32,
            // `Occurrence.enclosing_range = 7` (packed `wt == 2` or unpacked `wt == 0`)
            (7, 2) => {
                let sub = r.read_len_delimited()?;
                let mut sr = ProtoReader { bytes: sub, pos: 0 };
                while !sr.is_eof() {
                    occ.enclosing_range.push(sr.read_varint()? as i32);
                }
            }
            (7, 0) => occ.enclosing_range.push(r.read_varint()? as i32),
            // `Occurrence.single_line_range = 8`
            (8, 2) => {
                let sub = r.read_len_delimited()?;
                if occ.range.is_empty() {
                    occ.range = parse_proto_single_line_range(sub)?;
                }
            }
            // `Occurrence.multi_line_range = 9`
            (9, 2) => {
                let sub = r.read_len_delimited()?;
                if occ.range.is_empty() {
                    occ.range = parse_proto_multi_line_range(sub)?;
                }
            }
            // `Occurrence.single_line_enclosing_range = 10`
            (10, 2) => {
                let sub = r.read_len_delimited()?;
                if occ.enclosing_range.is_empty() {
                    occ.enclosing_range = parse_proto_single_line_range(sub)?;
                }
            }
            // `Occurrence.multi_line_enclosing_range = 11`
            (11, 2) => {
                let sub = r.read_len_delimited()?;
                if occ.enclosing_range.is_empty() {
                    occ.enclosing_range = parse_proto_multi_line_range(sub)?;
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    let _ = occ.syntax_kind;
    Ok(occ)
}

fn parse_proto_relationship(bytes: &[u8]) -> Result<ProtoRelationship, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut rel = ProtoRelationship::default();
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (1, 2) => rel.target_symbol = r.read_utf8_string()?,
            (2, 0) => rel.is_reference = r.read_varint()? != 0,
            (3, 0) => rel.is_implementation = r.read_varint()? != 0,
            (4, 0) => rel.is_type_definition = r.read_varint()? != 0,
            (5, 0) => rel.is_definition = r.read_varint()? != 0,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(rel)
}

fn parse_proto_symbol_info(bytes: &[u8]) -> Result<ProtoSymbolInfo, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut symbol = String::new();
    let mut display_name = None;
    let mut kind = SymbolKind::Unknown;
    let mut doc_byte_len: u32 = 0;
    let mut relationships = Vec::new();
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            // `SymbolInformation.symbol = 1`
            (1, 2) => symbol = r.read_utf8_string()?,
            // `SymbolInformation.documentation = 3` (record byte length ONLY; never store raw prose!)
            (3, 2) => {
                let raw = r.read_len_delimited()?;
                doc_byte_len = doc_byte_len.saturating_add(u32::try_from(raw.len()).unwrap_or(u32::MAX));
            }
            // `SymbolInformation.relationships = 4`
            (4, 2) => {
                let rel_b = r.read_len_delimited()?;
                relationships.push(parse_proto_relationship(rel_b)?);
            }
            // `SymbolInformation.kind = 5`
            (5, 0) => kind = SymbolKind::from_scip_proto_kind(r.read_varint()? as i32),
            // `SymbolInformation.display_name = 6`
            (6, 2) => {
                let s = r.read_utf8_string()?;
                if !s.is_empty() {
                    display_name = Some(s);
                }
            }
            // `SymbolInformation.signature_documentation = 7` (skip raw text per plaintext exclusion)
            (7, 2) => {
                let _ = r.read_len_delimited()?;
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(ProtoSymbolInfo {
        symbol,
        display_name,
        kind,
        doc_byte_len,
        relationships,
    })
}

// ── Extended `wot symbols` Query API & Lazy Signature Hydration ─────────────

/// Options for [`query_symbols_extended`] (`wot symbols` CLI / RPC).
#[derive(Debug, Clone)]
pub struct SymbolQueryOptions {
    pub query: String,
    pub prefix: bool,
    pub kind: Option<SymbolKind>,
    pub role: Option<SymbolRole>,
    pub paths: Vec<String>,
    pub cursor: Option<String>,
    pub limit: usize,
    pub include_signatures: bool,
}

impl Default for SymbolQueryOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            prefix: false,
            kind: None,
            role: None,
            paths: Vec::new(),
            cursor: None,
            limit: 100,
            include_signatures: true,
        }
    }
}

/// Enriched symbol search hit returned by [`query_symbols_extended`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolHit {
    #[serde(flatten)]
    pub record: SymbolRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_byte_len: Option<u32>,
}

/// Paginated response returned by [`query_symbols_extended`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolQueryResult {
    pub symbols: Vec<SymbolHit>,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub index_tier: String,
}

/// Extended symbol query supporting `--prefix`, `--kind`, `--role`, `--path` globs, deterministic
/// pagination (`cursor`, `limit`), pre-counting ACL+Grant `can_see`, `@` / `WsRec` overlays,
/// `(path, source_blob_id)` `.scip` staleness validation, and lazy signature hydration from CAS
/// blobs (tolerating `StoreError::Purged` cleanly).
pub fn query_symbols_extended(
    store: &dyn StoreBackend,
    repo: &str,
    at: &AtSelector,
    opts: &SymbolQueryOptions,
    can_see: Option<&dyn Fn(&str) -> bool>,
    read_only: bool,
) -> Result<SymbolQueryResult, DerivedError> {
    let limit = opts.limit.clamp(1, 1000);
    let offset: usize = opts
        .cursor
        .as_deref()
        .and_then(|c| c.parse::<usize>().ok())
        .unwrap_or(0);

    let path_globset = if opts.paths.is_empty() {
        None
    } else {
        let mut builder = GlobSetBuilder::new();
        for pat in &opts.paths {
            let g = Glob::new(pat)
                .map_err(|e| DerivedError::ConfigParse(format!("invalid path glob `{pat}`: {e}")))?;
            builder.add(g);
        }
        Some(
            builder
                .build()
                .map_err(|e| DerivedError::ConfigParse(format!("globset build error: {e}")))?,
        )
    };

    let resolved = resolve_at_with_overlay(store, repo, at)?;
    let base_tree = match resolved.base_rev {
        Some(rev_id) => Some(load_revision_tree_id(store, &rev_id)?),
        None => None,
    };

    let deadline = Some(Instant::now() + READ_ONLY_SCIP_DEADLINE);
    let (all_hits, index_tier, tree_blobs) = load_unified_symbol_hits(
        store,
        repo,
        resolved.base_rev.as_ref(),
        base_tree.as_ref(),
        &resolved.overlay,
        can_see,
        deadline,
        read_only,
    )?;

    let deduped: Vec<SymbolHit> = all_hits
        .into_iter()
        .filter(|h| matches_symbol_query(&h.record, opts, path_globset.as_ref()))
        .collect();

    let total = deduped.len();
    let start = offset.min(total);
    let end = (start + limit).min(total);
    let truncated = end < total;
    let next_cursor = truncated.then(|| end.to_string());
    let mut page: Vec<SymbolHit> = deduped.into_iter().skip(start).take(limit).collect();

    // Lazily hydrate missing signatures for returned page items only (tolerating `StoreError::Purged`).
    if opts.include_signatures {
        let mut blob_cache: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
        for hit in &mut page {
            if hit.signature.is_none() && hit.record.role == SymbolRole::Definition {
                let raw_opt = blob_cache
                    .entry(hit.record.path.clone())
                    .or_insert_with(|| {
                        load_effective_blob_bytes(
                            store,
                            &tree_blobs,
                            &resolved.overlay,
                            &hit.record.path,
                        )
                        .ok()
                        .flatten()
                    });
                if let Some(raw) = raw_opt.as_deref() {
                    let lang = LangId::from_path(&hit.record.path);
                    if lang != LangId::Unknown {
                        let frag = scan_blob_fragment(lang, raw);
                        if let Some(def) = frag
                            .defs
                            .iter()
                            .find(|d| d.start_line == hit.record.line && d.name == hit.record.name)
                        {
                            hit.signature = hydrate_signature_span(
                                raw,
                                def.sig_start_byte,
                                def.sig_end_byte,
                            );
                        }
                    }
                    if hit.signature.is_none() {
                        hit.signature = extract_line_signature_from_bytes(raw, hit.record.line);
                    }
                }
            }
        }
    }

    Ok(SymbolQueryResult {
        symbols: page,
        truncated,
        next_cursor,
        index_tier,
    })
}

fn matches_symbol_query(
    rec: &SymbolRecord,
    opts: &SymbolQueryOptions,
    path_globset: Option<&GlobSet>,
) -> bool {
    if let Some(k) = opts.kind
        && rec.kind != k
    {
        return false;
    }
    if let Some(r) = opts.role
        && rec.role != r
    {
        return false;
    }
    if let Some(gs) = path_globset
        && !gs.is_match(&rec.path)
    {
        return false;
    }
    if opts.query.is_empty() {
        return true;
    }
    if opts.prefix {
        rec.name.starts_with(&opts.query)
            || rec
                .name
                .to_ascii_lowercase()
                .starts_with(&opts.query.to_ascii_lowercase())
            || rec.symbol.starts_with(&opts.query)
    } else {
        rec.name == opts.query || rec.symbol == opts.query
    }
}

/// Lazily hydrate a single-line signature for `(path, line)` from a base tree + `@` overlay,
/// returning `Ok(None)` cleanly if the backing blob was purged or missing.
pub fn hydrate_symbol_signature(
    store: &dyn StoreBackend,
    tree_id: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    path: &str,
    line: u32,
) -> Result<Option<String>, DerivedError> {
    if let Some(ov) = overlay.get(path) {
        let Some(entry) = ov else {
            return Ok(None);
        };
        let bytes = match entry {
            WsOverlayFile::Inline { bytes, .. } => Some(bytes.clone()),
            WsOverlayFile::Blob { blob_id, .. } => read_raw_blob_opt(store, blob_id)?,
        };
        return Ok(bytes
            .as_deref()
            .and_then(|b| extract_line_signature_from_bytes(b, line)));
    }
    let Some(tid) = tree_id else {
        return Ok(None);
    };
    let Some(bid) = lookup_tree_blob_id(store, tid, path)? else {
        return Ok(None);
    };
    let Some(bytes) = read_raw_blob_opt(store, &bid)? else {
        return Ok(None);
    };
    Ok(extract_line_signature_from_bytes(&bytes, line))
}

fn load_effective_blob_bytes(
    store: &dyn StoreBackend,
    tree_blobs: &BTreeMap<String, ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    path: &str,
) -> Result<Option<Vec<u8>>, DerivedError> {
    if let Some(ov) = overlay.get(path) {
        return match ov {
            None => Ok(None),
            Some(WsOverlayFile::Inline { bytes, .. }) => Ok(Some(bytes.clone())),
            Some(WsOverlayFile::Blob { blob_id, .. }) => read_raw_blob_opt(store, blob_id),
        };
    }
    let Some(bid) = tree_blobs.get(path) else {
        return Ok(None);
    };
    read_raw_blob_opt(store, bid)
}

fn lookup_tree_blob_id(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
    path: &str,
) -> Result<Option<ObjectId>, DerivedError> {
    let mut cur = *root_tree_id;
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(None);
    }
    for (idx, part) in parts.iter().enumerate() {
        let obj = match store.get_model_object(&cur) {
            Ok(o) => o,
            Err(StoreError::Purged(_) | StoreError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(DerivedError::Store(e)),
        };
        let WotObject::Tree(tree) = obj else {
            return Ok(None);
        };
        let Some(entry) = tree.entries.iter().find(|e| e.name.as_slice() == part.as_bytes()) else {
            return Ok(None);
        };
        let is_last = idx + 1 == parts.len();
        match (entry.kind, entry.id, is_last) {
            (EntryKind::Tree, EntryId::Wot(sub), false) => cur = sub,
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(bid), true) => return Ok(Some(bid)),
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn extract_line_signature_from_bytes(bytes: &[u8], line_1based: u32) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let target = line_1based.checked_sub(1)? as usize;
    let line = text.lines().nth(target)?.trim();
    if line.is_empty() {
        return None;
    }
    let cut = line.find('{').unwrap_or(line.len());
    let s = line[..cut].trim();
    if s.is_empty() {
        None
    } else if s.len() > 240 {
        let mut end = 240;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        Some(s[..end].to_owned())
    } else {
        Some(s.to_owned())
    }
}

struct ProtoReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_varint(&mut self) -> Result<u64, DerivedError> {
        let mut acc = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| DerivedError::CorruptData("truncated SCIP protobuf varint".to_owned()))?;
            self.pos += 1;
            acc |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(acc);
            }
            shift += 7;
            if shift >= 64 {
                return Err(DerivedError::CorruptData(
                    "SCIP protobuf varint overflow".to_owned(),
                ));
            }
        }
    }

    fn read_tag(&mut self) -> Result<(u32, u8), DerivedError> {
        let v = self.read_varint()?;
        let wire_type = (v & 0x07) as u8;
        let field_no = u32::try_from(v >> 3)
            .map_err(|_| DerivedError::CorruptData("SCIP protobuf field number overflow".to_owned()))?;
        Ok((field_no, wire_type))
    }

    fn read_len_delimited(&mut self) -> Result<&'a [u8], DerivedError> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| DerivedError::CorruptData("SCIP protobuf length overflow".to_owned()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| DerivedError::CorruptData("SCIP protobuf length overflow".to_owned()))?;
        if end > self.bytes.len() {
            return Err(DerivedError::CorruptData(
                "truncated SCIP protobuf length-delimited field".to_owned(),
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_utf8_string(&mut self) -> Result<String, DerivedError> {
        let raw = self.read_len_delimited()?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|e| DerivedError::CorruptData(format!("invalid UTF-8 in SCIP protobuf: {e}")))
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<(), DerivedError> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                self.pos = self
                    .pos
                    .checked_add(8)
                    .filter(|&e| e <= self.bytes.len())
                    .ok_or_else(|| {
                        DerivedError::CorruptData("truncated 64-bit protobuf field".to_owned())
                    })?;
                Ok(())
            }
            2 => {
                let _ = self.read_len_delimited()?;
                Ok(())
            }
            5 => {
                self.pos = self
                    .pos
                    .checked_add(4)
                    .filter(|&e| e <= self.bytes.len())
                    .ok_or_else(|| {
                        DerivedError::CorruptData("truncated 32-bit protobuf field".to_owned())
                    })?;
                Ok(())
            }
            other => Err(DerivedError::CorruptData(format!(
                "unsupported protobuf wire type {other}"
            ))),
        }
    }
}

fn proto_write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn proto_write_varint_field(out: &mut Vec<u8>, field_no: u32, val: u64) {
    proto_write_varint(out, u64::from(field_no) << 3);
    proto_write_varint(out, val);
}

fn proto_write_bytes_field(out: &mut Vec<u8>, field_no: u32, payload: &[u8]) {
    proto_write_varint(out, (u64::from(field_no) << 3) | 2);
    proto_write_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}
