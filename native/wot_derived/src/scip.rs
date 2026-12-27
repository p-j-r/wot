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

use crate::history::blake3_trunc8;
use crate::lang_scan::{
    LangId, MAX_GRAPH_BLOB_BYTES, hydrate_signature_span, is_skip_dir_name, scan_blob_fragment,
};
use crate::owners::{AclConfig, read_raw_blob_opt, read_utf8_blob_opt};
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

fn scip_symbol_shard_prefix(repo: &str, rev_id: &ObjectId) -> Vec<u8> {
    let mut sub = Vec::with_capacity(33);
    sub.push(0x02);
    sub.extend_from_slice(rev_id.as_bytes());
    derived_key(repo, DERIVED_KIND_SCIP, &sub)
}

fn persist_sharded_scip_index(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    index: &ScipRevIndex,
) -> Result<(), DerivedError> {
    let mut batch = WriteBatch::new();
    for pfx in [scip_file_shard_prefix(repo, rev_id), scip_symbol_shard_prefix(repo, rev_id)] {
        for (old_k, _) in store.kv_prefix_scan(KvPartition::Derived, &pfx)? {
            batch.delete(KvPartition::Derived, old_k);
        }
    }

    let mut by_file: BTreeMap<[u8; 8], Vec<SymbolRecord>> = BTreeMap::new();
    let mut by_sym: BTreeMap<[u8; 8], Vec<SymbolRecord>> = BTreeMap::new();
    for rec in &index.records {
        by_file
            .entry(blake3_trunc8(rec.path.as_bytes()))
            .or_default()
            .push(rec.clone());
        let name_h = blake3_trunc8(rec.name.as_bytes());
        by_sym.entry(name_h).or_default().push(rec.clone());
        let sym_h = blake3_trunc8(rec.symbol.as_bytes());
        if sym_h != name_h {
            by_sym.entry(sym_h).or_default().push(rec.clone());
        }
    }

    let file_pfx = scip_file_shard_prefix(repo, rev_id);
    for (fh, recs) in &by_file {
        let mut k = file_pfx.clone();
        k.extend_from_slice(fh);
        let shard = ScipRevIndex {
            records: recs.clone(),
        };
        batch.put(KvPartition::Derived, k, shard.to_cbor_bytes()?);
    }

    let sym_pfx = scip_symbol_shard_prefix(repo, rev_id);
    for (sh, recs) in &by_sym {
        let mut k = sym_pfx.clone();
        k.extend_from_slice(sh);
        let mut shard = ScipRevIndex {
            records: recs.clone(),
        };
        shard.normalize();
        batch.put(KvPartition::Derived, k, shard.to_cbor_bytes()?);
    }

    let mut m = IntKeyMap::new();
    m.insert(0, CborValue::uint(by_file.len() as u64));
    m.insert(1, CborValue::uint(index.records.len() as u64));
    batch.put(KvPartition::Derived, scip_manifest_key(repo, rev_id), m.encode()?);
    store.kv_write_batch(batch)?;
    Ok(())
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

    if !resolved.overlay.is_empty() {
        let base_tree = match resolved.base_rev {
            Some(rev_id) => Some(load_revision_tree_id(store, &rev_id)?),
            None => None,
        };
        let idx = build_scip_index_with_overlay(
            store,
            base_tree.as_ref(),
            &resolved.overlay,
            can_see,
            deadline,
        )?;
        return Ok(idx.query(name));
    }

    let Some(rev_id) = resolved.base_rev else {
        return Ok(Vec::new());
    };

    // Fast O(1) sharded or legacy lookup when persisted index exists.
    let cached_hits = if store
        .kv_get(KvPartition::Derived, &scip_manifest_key(repo, &rev_id))?
        .is_some()
    {
        Some(
            match store.kv_get(
                KvPartition::Derived,
                &scip_symbol_shard_key(repo, &rev_id, name),
            )? {
                Some(bytes) => ScipRevIndex::from_cbor_bytes(&bytes)?.query(name),
                None => Vec::new(),
            },
        )
    } else if let Some(legacy) = store.kv_get(KvPartition::Derived, &scip_index_key(repo, &rev_id))?
    {
        Some(ScipRevIndex::from_cbor_bytes(&legacy)?.query(name))
    } else {
        None
    };

    if let Some(hits) = cached_hits {
        if let Some(pred) = can_see {
            let touches_denied = hits.iter().any(|rec| {
                !pred(&rec.path)
                    || wot_symbol_def_path(&rec.symbol).is_some_and(|def_path| !pred(def_path))
            });
            if touches_denied {
                // Re-evaluate purely over the caller's visible subgraph so cross-file references
                // in readable files never resolve to or leak `SymbolId`/`SymbolKind` from denied files.
                let tree_id = load_revision_tree_id(store, &rev_id)?;
                let (idx, _) =
                    build_scip_index_from_tree_inner(store, &tree_id, Some(pred), deadline)?;
                return Ok(idx.query(name));
            }
        }
        return Ok(hits);
    }

    let tree_id = load_revision_tree_id(store, &rev_id)?;
    let (index, any_denied_or_capped) =
        build_scip_index_from_tree_inner(store, &tree_id, can_see, deadline)?;
    if !read_only && !any_denied_or_capped {
        persist_sharded_scip_index(store, repo, &rev_id, &index)?;
    }
    Ok(index.query(name))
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
    // Matches `make_def_record` descriptor format: `"wot <lang> <path> <name><suffix>"`.
    let rest = sym.strip_prefix("wot ")?;
    let (_lang, after_lang) = rest.split_once(' ')?;
    let (path, _descriptor) = after_lang.rsplit_once(' ')?;
    if matches!(path, "external" | "ambiguous") {
        None
    } else {
        Some(path)
    }
}

/// Load a cached `ScipRevIndex` for `(repo, rev_id)`, or extract & persist sharded records from
/// the revision's Rust / TypeScript sources (plus any `.scip` binary index files in the tree).
pub fn load_or_build_scip_index(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
) -> Result<ScipRevIndex, DerivedError> {
    load_or_build_scip_index_with_mode(store, repo, rev_id, false)
}

/// Read-only-aware variant of [`load_or_build_scip_index`]. When `read_only == true`, evaluates
/// uncached revisions purely in memory (bounded by [`READ_ONLY_SCIP_DEADLINE`]) without writing
/// any shards or manifests to `KvPartition::Derived`.
pub fn load_or_build_scip_index_with_mode(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    read_only: bool,
) -> Result<ScipRevIndex, DerivedError> {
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
        return Ok(index);
    }

    let legacy_key = scip_index_key(repo, rev_id);
    if let Some(bytes) = store.kv_get(KvPartition::Derived, &legacy_key)? {
        return ScipRevIndex::from_cbor_bytes(&bytes);
    }

    let tree_id = load_revision_tree_id(store, rev_id)?;
    let deadline = read_only.then(|| Instant::now() + READ_ONLY_SCIP_DEADLINE);
    let (index, any_capped) = build_scip_index_from_tree_inner(store, &tree_id, None, deadline)?;
    if !read_only && !any_capped {
        persist_sharded_scip_index(store, repo, rev_id, &index)?;
    }
    Ok(index)
}

/// Ingest an external standard `.scip` binary protobuf payload into `(repo, rev_id)`, merging with
/// any existing records for `rev_id` and persisting BOTH sharded entries in `KvPartition::Derived`
/// (`kind = 6`) AND `source_blob_id`-stamped `ScipExtShard` records (`kind = 8 / 0x06`).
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
    Ok(build_scip_index_from_tree_inner(store, root_tree_id, can_see, None)?.0)
}

fn build_scip_index_from_tree_inner(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
    can_see: Option<&dyn Fn(&str) -> bool>,
    deadline: Option<Instant>,
) -> Result<(ScipRevIndex, bool), DerivedError> {
    let mut source_files: BTreeMap<String, String> = BTreeMap::new();
    let mut scip_binaries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut omitted = false;
    collect_scip_and_source_files(
        store,
        root_tree_id,
        "",
        can_see,
        deadline,
        &mut source_files,
        &mut scip_binaries,
        &mut omitted,
    )?;

    let index = finalize_scip_from_maps(&source_files, &scip_binaries, can_see);
    Ok((index, omitted))
}

fn build_scip_index_with_overlay(
    store: &dyn StoreBackend,
    base_tree_id: Option<&ObjectId>,
    overlay: &BTreeMap<String, Option<WsOverlayFile>>,
    can_see: Option<&dyn Fn(&str) -> bool>,
    deadline: Option<Instant>,
) -> Result<ScipRevIndex, DerivedError> {
    let mut source_files: BTreeMap<String, String> = BTreeMap::new();
    let mut scip_binaries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut omitted = false;
    if let Some(tree_id) = base_tree_id {
        collect_scip_and_source_files(
            store,
            tree_id,
            "",
            can_see,
            deadline,
            &mut source_files,
            &mut scip_binaries,
            &mut omitted,
        )?;
    }

    for (path, entry_opt) in overlay {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            break;
        }
        source_files.remove(path);
        scip_binaries.remove(path);
        if let Some(pred) = can_see
            && !pred(path)
        {
            continue;
        }
        let Some(entry) = entry_opt else {
            continue;
        };
        match entry {
            WsOverlayFile::Blob { blob_id, .. } => {
                if path.ends_with(".scip") {
                    if let Some(bin) = read_raw_blob_opt(store, blob_id)?
                        && bin.len() <= MAX_SCIP_SOURCE_BYTES
                    {
                        scip_binaries.insert(path.clone(), bin);
                    }
                } else if (is_rust_path(path) || is_typescript_path(path))
                    && let Some(text) = read_utf8_blob_opt(store, blob_id)?
                    && text.len() <= MAX_SCIP_SOURCE_BYTES
                {
                    source_files.insert(path.clone(), text);
                }
            }
            WsOverlayFile::Inline { bytes, .. } => {
                if path.ends_with(".scip") {
                    if bytes.len() <= MAX_SCIP_SOURCE_BYTES {
                        scip_binaries.insert(path.clone(), bytes.clone());
                    }
                } else if (is_rust_path(path) || is_typescript_path(path))
                    && bytes.len() <= MAX_SCIP_SOURCE_BYTES
                    && !bytes.contains(&0)
                    && let Ok(text) = std::str::from_utf8(bytes)
                {
                    source_files.insert(path.clone(), text.to_owned());
                }
            }
        }
    }

    Ok(finalize_scip_from_maps(&source_files, &scip_binaries, can_see))
}

fn finalize_scip_from_maps(
    source_files: &BTreeMap<String, String>,
    scip_binaries: &BTreeMap<String, Vec<u8>>,
    can_see: Option<&dyn Fn(&str) -> bool>,
) -> ScipRevIndex {
    let mut index = build_scip_index_from_sources(source_files);
    for bin in scip_binaries.values() {
        if let Ok(parsed) = parse_scip_protobuf_bytes(bin) {
            if let Some(pred) = can_see {
                let mut denied_syms = BTreeSet::new();
                for rec in &parsed.records {
                    if !pred(&rec.path) {
                        if rec.role == SymbolRole::Definition {
                            denied_syms.insert(rec.symbol.clone());
                        }
                    } else if wot_symbol_def_path(&rec.symbol).is_some_and(|dp| !pred(dp)) {
                        denied_syms.insert(rec.symbol.clone());
                    }
                }
                index.records.extend(
                    parsed
                        .records
                        .into_iter()
                        .filter(|rec| pred(&rec.path) && !denied_syms.contains(&rec.symbol)),
                );
            } else {
                index.records.extend(parsed.records);
            }
        }
    }
    index.normalize();
    index
}

#[allow(clippy::too_many_arguments)]
fn collect_scip_and_source_files(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    can_see: Option<&dyn Fn(&str) -> bool>,
    deadline: Option<Instant>,
    sources: &mut BTreeMap<String, String>,
    scip_bins: &mut BTreeMap<String, Vec<u8>>,
    omitted: &mut bool,
) -> Result<(), DerivedError> {
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        *omitted = true;
        return Ok(());
    }
    let obj = match store.get_model_object(tree_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(()),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Tree at {tree_id}"
        )));
    };
    for e in tree.entries {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            *omitted = true;
            return Ok(());
        }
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
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                collect_scip_and_source_files(
                    store, &sub_id, &full, can_see, deadline, sources, scip_bins, omitted,
                )?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                if let Some(pred) = can_see
                    && !pred(&full)
                {
                    *omitted = true;
                    continue;
                }
                if e.size > MAX_SCIP_SOURCE_BYTES as u64 {
                    continue;
                }
                if full.ends_with(".scip") {
                    if let Some(bin) = read_raw_blob_opt(store, &blob_id)?
                        && bin.len() <= MAX_SCIP_SOURCE_BYTES
                    {
                        scip_bins.insert(full, bin);
                    }
                } else if (is_rust_path(&full) || is_typescript_path(&full))
                    && let Some(text) = read_utf8_blob_opt(store, &blob_id)?
                    && text.len() <= MAX_SCIP_SOURCE_BYTES
                {
                    sources.insert(full, text);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_rust_path(path: &str) -> bool {
    path.ends_with(".rs")
}

fn is_typescript_path(path: &str) -> bool {
    path.ends_with(".ts")
        || path.ends_with(".tsx")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
}

// ── Lightweight Lexical/AST Symbol Extractor for Rust & TypeScript ──────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum LexTokenKind {
    Ident(String),
    Punct(char),
}

#[derive(Debug, Clone)]
struct LexToken {
    kind: LexTokenKind,
    line: u32,
    col: u32,
    end_col: u32,
}

/// Extract `ScipRevIndex` (`Definition`s and `Reference`s) from an in-memory map of `.rs` and `.ts`/`.tsx` files.
#[must_use]
pub fn build_scip_index_from_sources(files: &BTreeMap<String, String>) -> ScipRevIndex {
    let mut tokenized_files: Vec<(&str, bool, Vec<LexToken>)> = Vec::new();
    for (path, src) in files {
        if is_rust_path(path) {
            tokenized_files.push((path.as_str(), true, lex_source(src, true)));
        } else if is_typescript_path(path) {
            tokenized_files.push((path.as_str(), false, lex_source(src, false)));
        }
    }

    let mut records: Vec<SymbolRecord> = Vec::new();
    // Map `symbol_name -> Vec<(canonical_symbol_id, SymbolKind, def_path)>` so multiple definitions
    // sharing a bare identifier across files/modules are never collapsed first-definition-wins.
    let mut defined_symbols: BTreeMap<String, Vec<(String, SymbolKind, String)>> = BTreeMap::new();
    // Track exact `(path, line, col)` of definitions so Pass 2 does not duplicate them as references.
    let mut def_positions: BTreeSet<(String, u32, u32)> = BTreeSet::new();

    // Pass 1: Extract all `Definition` records across Rust and TypeScript files.
    for &(path, is_rust, ref tokens) in &tokenized_files {
        let defs = if is_rust {
            extract_rust_definitions(path, tokens)
        } else {
            extract_ts_definitions(path, tokens)
        };
        for def in defs {
            def_positions.insert((def.path.clone(), def.line, def.column));
            let bucket = defined_symbols.entry(def.name.clone()).or_default();
            let cand = (def.symbol.clone(), def.kind, def.path.clone());
            if !bucket.contains(&cand) {
                bucket.push(cand);
            }
            records.push(def);
        }
    }

    // Pass 2: Extract `Reference` records for all defined symbols + call/type/import sites.
    for &(path, is_rust, ref tokens) in &tokenized_files {
        let lang = if is_rust { "rust" } else { "typescript" };
        for (idx, tok) in tokens.iter().enumerate() {
            let LexTokenKind::Ident(ref ident) = tok.kind else {
                continue;
            };
            if is_keyword(ident, is_rust) {
                continue;
            };
            if def_positions.contains(&(path.to_owned(), tok.line, tok.col)) {
                continue;
            }

            if let Some(defs) = defined_symbols.get(ident) {
                let (sym_id, kind) = resolve_candidate_definition(defs, path, lang, ident, tokens, idx);
                records.push(SymbolRecord {
                    name: ident.clone(),
                    symbol: sym_id,
                    role: SymbolRole::Reference,
                    kind,
                    path: path.to_owned(),
                    line: tok.line,
                    column: tok.col,
                    end_line: tok.line,
                    end_column: tok.end_col,
                    language: lang.to_owned(),
                });
            } else if is_likely_external_symbol_ref(tokens, idx, is_rust) {
                let sym_id = format!("wot {lang} external {ident}#");
                records.push(SymbolRecord {
                    name: ident.clone(),
                    symbol: sym_id,
                    role: SymbolRole::Reference,
                    kind: SymbolKind::Unknown,
                    path: path.to_owned(),
                    line: tok.line,
                    column: tok.col,
                    end_line: tok.line,
                    end_column: tok.end_col,
                    language: lang.to_owned(),
                });
            }
        }
    }

    let mut idx = ScipRevIndex { records };
    idx.normalize();
    idx
}

fn scip_parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn path_matches_qualifier(def_path: &str, qualifier: &str) -> bool {
    let file_name = def_path.rsplit('/').next().unwrap_or(def_path);
    let stem = file_name
        .split('.')
        .next()
        .unwrap_or(file_name);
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

fn resolve_candidate_definition(
    defs: &[(String, SymbolKind, String)],
    caller_path: &str,
    lang: &str,
    ident: &str,
    tokens: &[LexToken],
    idx: usize,
) -> (String, SymbolKind) {
    if defs.len() == 1 || defs.iter().all(|(s, _, _)| s == &defs[0].0) {
        return (defs[0].0.clone(), defs[0].1);
    }

    // 1. Prefer an explicit qualifier (`qual::Ident` or `qual.Ident`) matching a unique module/file.
    let qualifier = if idx >= 3
        && matches!(tokens[idx - 1].kind, LexTokenKind::Punct(':'))
        && matches!(tokens[idx - 2].kind, LexTokenKind::Punct(':'))
        && let LexTokenKind::Ident(ref q) = tokens[idx - 3].kind
    {
        Some(q.as_str())
    } else if idx >= 2
        && matches!(tokens[idx - 1].kind, LexTokenKind::Punct('.'))
        && let LexTokenKind::Ident(ref q) = tokens[idx - 2].kind
    {
        Some(q.as_str())
    } else {
        None
    };
    if let Some(q) = qualifier
        && !matches!(q, "self" | "Self" | "crate" | "super" | "this")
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

fn extract_rust_definitions(path: &str, tokens: &[LexToken]) -> Vec<SymbolRecord> {
    let mut out = Vec::new();
    let mut brace_depth: i32 = 0;
    let mut impl_or_trait_depth: Option<i32> = None;

    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i].kind {
            LexTokenKind::Punct('{') => {
                brace_depth += 1;
                i += 1;
                continue;
            }
            LexTokenKind::Punct('}') => {
                if impl_or_trait_depth == Some(brace_depth) {
                    impl_or_trait_depth = None;
                }
                brace_depth = (brace_depth - 1).max(0);
                i += 1;
                continue;
            }
            LexTokenKind::Ident(kw) => {
                if kw == "impl" {
                    // Mark next `{` at `brace_depth + 1` as an `impl` body so `fn` inside becomes `Method`.
                    impl_or_trait_depth = Some(brace_depth + 1);
                    i += 1;
                    continue;
                }
                if kw == "macro_rules"
                    && i + 2 < tokens.len()
                    && matches!(tokens[i + 1].kind, LexTokenKind::Punct('!'))
                    && let LexTokenKind::Ident(ref name) = tokens[i + 2].kind
                {
                    out.push(make_def_record(
                        path,
                        "rust",
                        name,
                        SymbolKind::Macro,
                        &tokens[i + 2],
                    ));
                    i += 3;
                    continue;
                }

                let kind_opt = match kw.as_str() {
                    "fn" => Some(if impl_or_trait_depth.is_some() {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    }),
                    "struct" => Some(SymbolKind::Struct),
                    "enum" => Some(SymbolKind::Enum),
                    "trait" => {
                        impl_or_trait_depth = Some(brace_depth + 1);
                        Some(SymbolKind::Trait)
                    }
                    "type" => Some(SymbolKind::TypeAlias),
                    "const" => Some(SymbolKind::Constant),
                    "static" => Some(SymbolKind::Constant),
                    "mod" => Some(SymbolKind::Module),
                    _ => None,
                };

                if let Some(sym_kind) = kind_opt
                    && i + 1 < tokens.len()
                    && let LexTokenKind::Ident(ref name) = tokens[i + 1].kind
                    && !is_keyword(name, true)
                {
                    out.push(make_def_record(path, "rust", name, sym_kind, &tokens[i + 1]));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn extract_ts_definitions(path: &str, tokens: &[LexToken]) -> Vec<SymbolRecord> {
    let mut out = Vec::new();
    let mut brace_depth: i32 = 0;
    let mut paren_depth: i32 = 0;
    let mut class_or_iface_depth: Option<i32> = None;

    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i].kind {
            LexTokenKind::Punct('{') => {
                brace_depth += 1;
                i += 1;
                continue;
            }
            LexTokenKind::Punct('}') => {
                if class_or_iface_depth == Some(brace_depth) {
                    class_or_iface_depth = None;
                }
                brace_depth = (brace_depth - 1).max(0);
                i += 1;
                continue;
            }
            LexTokenKind::Punct('(') => {
                paren_depth += 1;
                i += 1;
                continue;
            }
            LexTokenKind::Punct(')') => {
                paren_depth = (paren_depth - 1).max(0);
                i += 1;
                continue;
            }
            LexTokenKind::Ident(kw) => {
                let kind_opt = match kw.as_str() {
                    "function" => Some(SymbolKind::Function),
                    "class" => {
                        class_or_iface_depth = Some(brace_depth + 1);
                        Some(SymbolKind::Class)
                    }
                    "interface" => {
                        class_or_iface_depth = Some(brace_depth + 1);
                        Some(SymbolKind::Interface)
                    }
                    "type" => Some(SymbolKind::TypeAlias),
                    "enum" => Some(SymbolKind::Enum),
                    "namespace" | "module" => Some(SymbolKind::Module),
                    "const" if brace_depth == 0 && paren_depth == 0 => Some(SymbolKind::Constant),
                    "let" | "var" if brace_depth == 0 && paren_depth == 0 => {
                        Some(SymbolKind::Variable)
                    }
                    _ => None,
                };

                if let Some(sym_kind) = kind_opt {
                    // Handle `function* gen()` generator star
                    let target_idx = if kw == "function"
                        && i + 2 < tokens.len()
                        && matches!(tokens[i + 1].kind, LexTokenKind::Punct('*'))
                    {
                        i + 2
                    } else {
                        i + 1
                    };
                    if target_idx < tokens.len()
                        && let LexTokenKind::Ident(ref name) = tokens[target_idx].kind
                        && !is_keyword(name, false)
                    {
                        out.push(make_def_record(
                            path,
                            "typescript",
                            name,
                            sym_kind,
                            &tokens[target_idx],
                        ));
                        i = target_idx + 1;
                        continue;
                    }
                }

                // Class / interface method declaration: inside class/interface body (`brace_depth == class_depth`),
                // `methodName(` or `methodName<T>(` when not a control-flow keyword.
                if class_or_iface_depth == Some(brace_depth)
                    && paren_depth == 0
                    && !is_keyword(kw, false)
                    && kw != "constructor"
                    && i + 1 < tokens.len()
                    && matches!(tokens[i + 1].kind, LexTokenKind::Punct('(' | '<'))
                    && (i == 0 || !matches!(tokens[i - 1].kind, LexTokenKind::Punct('.')))
                {
                    out.push(make_def_record(
                        path,
                        "typescript",
                        kw,
                        SymbolKind::Method,
                        &tokens[i],
                    ));
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn make_def_record(
    path: &str,
    lang: &str,
    name: &str,
    kind: SymbolKind,
    tok: &LexToken,
) -> SymbolRecord {
    let suffix = match kind {
        SymbolKind::Function | SymbolKind::Method => "().",
        SymbolKind::Module => "/",
        SymbolKind::Constant | SymbolKind::Variable => ".",
        _ => "#",
    };
    SymbolRecord {
        name: name.to_owned(),
        symbol: format!("wot {lang} {path} {name}{suffix}"),
        role: SymbolRole::Definition,
        kind,
        path: path.to_owned(),
        line: tok.line,
        column: tok.col,
        end_line: tok.line,
        end_column: tok.end_col,
        language: lang.to_owned(),
    }
}

fn is_likely_external_symbol_ref(tokens: &[LexToken], idx: usize, _is_rust: bool) -> bool {
    // Function/method call `foo(...)` or path/member `Foo::bar` or `new Foo`
    if idx + 1 < tokens.len()
        && matches!(tokens[idx + 1].kind, LexTokenKind::Punct('(' | '!'))
    {
        return true;
    }
    if idx > 0
        && let LexTokenKind::Ident(ref prev) = tokens[idx - 1].kind
        && matches!(prev.as_str(), "new" | "use" | "import")
    {
        return true;
    }
    false
}

fn is_keyword(ident: &str, is_rust: bool) -> bool {
    if is_rust {
        matches!(
            ident,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
        )
    } else {
        matches!(
            ident,
            "as" | "async"
                | "await"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "debugger"
                | "declare"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "from"
                | "function"
                | "get"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "instanceof"
                | "interface"
                | "keyof"
                | "let"
                | "module"
                | "namespace"
                | "new"
                | "null"
                | "of"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "return"
                | "set"
                | "static"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "type"
                | "typeof"
                | "undefined"
                | "var"
                | "void"
                | "while"
                | "with"
                | "yield"
        )
    }
}

/// Comment- and string-aware lexical scanner for Rust and TypeScript tracking 1-based `(line, col)`.
fn lex_source(src: &str, is_rust: bool) -> Vec<LexToken> {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut line: u32 = 1;
    let mut col: u32 = 1;
    let mut out = Vec::new();

    let advance = |idx: &mut usize, ln: &mut u32, cl: &mut u32, ch: char| {
        *idx += 1;
        if ch == '\n' {
            *ln += 1;
            *cl = 1;
        } else {
            *cl += 1;
        }
    };

    while i < n {
        let ch = chars[i];

        // Whitespace
        if ch.is_whitespace() {
            advance(&mut i, &mut line, &mut col, ch);
            continue;
        }

        // Line comment `//...`
        if ch == '/' && i + 1 < n && chars[i + 1] == '/' {
            while i < n && chars[i] != '\n' {
                let c = chars[i];
                advance(&mut i, &mut line, &mut col, c);
            }
            continue;
        }

        // Block comment `/* ... */` (supports nested block comments in Rust)
        if ch == '/' && i + 1 < n && chars[i + 1] == '*' {
            advance(&mut i, &mut line, &mut col, '/');
            advance(&mut i, &mut line, &mut col, '*');
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if is_rust && chars[i] == '/' && i + 1 < n && chars[i + 1] == '*' {
                    depth += 1;
                    advance(&mut i, &mut line, &mut col, '/');
                    advance(&mut i, &mut line, &mut col, '*');
                } else if chars[i] == '*' && i + 1 < n && chars[i + 1] == '/' {
                    depth -= 1;
                    advance(&mut i, &mut line, &mut col, '*');
                    advance(&mut i, &mut line, &mut col, '/');
                } else {
                    let c = chars[i];
                    advance(&mut i, &mut line, &mut col, c);
                }
            }
            continue;
        }

        // Rust raw string literal `r#"..."#` or `br#"..."#`
        if is_rust && (ch == 'r' || (ch == 'b' && i + 1 < n && chars[i + 1] == 'r')) {
            let mut probe = i + 1 + usize::from(ch == 'b');
            let mut hashes = 0usize;
            while probe < n && chars[probe] == '#' {
                hashes += 1;
                probe += 1;
            }
            if probe < n && chars[probe] == '"' {
                while i <= probe {
                    let c = chars[i];
                    advance(&mut i, &mut line, &mut col, c);
                }
                'raw: while i < n {
                    let c = chars[i];
                    advance(&mut i, &mut line, &mut col, c);
                    if c == '"' {
                        let mut matched = 0usize;
                        while matched < hashes && i + matched < n && chars[i + matched] == '#' {
                            matched += 1;
                        }
                        if matched == hashes {
                            for _ in 0..hashes {
                                advance(&mut i, &mut line, &mut col, '#');
                            }
                            break 'raw;
                        }
                    }
                }
                continue;
            }
        }

        // Quoted strings (`"..."`, TypeScript `'...'` and `` `...` ``)
        if ch == '"' || (!is_rust && (ch == '\'' || ch == '`')) {
            let quote = ch;
            advance(&mut i, &mut line, &mut col, quote);
            while i < n {
                let c = chars[i];
                advance(&mut i, &mut line, &mut col, c);
                if c == '\\' && i < n {
                    let esc = chars[i];
                    advance(&mut i, &mut line, &mut col, esc);
                } else if c == quote {
                    break;
                }
            }
            continue;
        }

        // Rust `'x'` / `'\n'` char literal vs `'lifetime`
        if is_rust && ch == '\'' {
            let is_char_lit = if i + 2 < n && chars[i + 1] != '\\' && chars[i + 2] == '\'' {
                true
            } else if i + 1 < n && chars[i + 1] == '\\' {
                // Scan short escape up to closing `'` on same line
                let mut p = i + 2;
                let mut found = false;
                while p < n && p <= i + 10 && chars[p] != '\n' {
                    if chars[p] == '\'' {
                        found = true;
                        break;
                    }
                    p += 1;
                }
                found
            } else {
                false
            };

            if is_char_lit {
                advance(&mut i, &mut line, &mut col, '\'');
                while i < n {
                    let c = chars[i];
                    advance(&mut i, &mut line, &mut col, c);
                    if c == '\\' && i < n {
                        let esc = chars[i];
                        advance(&mut i, &mut line, &mut col, esc);
                    } else if c == '\'' {
                        break;
                    }
                }
                continue;
            } else {
                // Lifetime `'a`: skip `'` and lifetime identifier cleanly.
                advance(&mut i, &mut line, &mut col, '\'');
                while i < n && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    let c = chars[i];
                    advance(&mut i, &mut line, &mut col, c);
                }
                continue;
            }
        }

        // Identifier
        if ch.is_alphabetic() || ch == '_' || (!is_rust && ch == '$') {
            let start_line = line;
            let start_col = col;
            let mut ident = String::new();
            while i < n
                && (chars[i].is_alphanumeric()
                    || chars[i] == '_'
                    || (!is_rust && chars[i] == '$'))
            {
                let c = chars[i];
                ident.push(c);
                advance(&mut i, &mut line, &mut col, c);
            }
            out.push(LexToken {
                kind: LexTokenKind::Ident(ident),
                line: start_line,
                col: start_col,
                end_col: col,
            });
            continue;
        }

        // Punctuation
        let p_line = line;
        let p_col = col;
        advance(&mut i, &mut line, &mut col, ch);
        out.push(LexToken {
            kind: LexTokenKind::Punct(ch),
            line: p_line,
            col: p_col,
            end_col: col,
        });
    }

    out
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
///   from `rev_id`'s root tree (so dirty `@` edits automatically invalidate stale `.scip` data).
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

    // 1. Merge & persist `kind = 6` sharded SCIP index.
    let mut merged = parsed.index;
    if store
        .kv_get(KvPartition::Derived, &scip_manifest_key(repo, rev_id))?
        .is_some()
    {
        for (_k, val) in
            store.kv_prefix_scan(KvPartition::Derived, &scip_file_shard_prefix(repo, rev_id))?
        {
            merged
                .records
                .extend(ScipRevIndex::from_cbor_bytes(&val)?.records);
        }
    } else if let Some(existing_cbor) =
        store.kv_get(KvPartition::Derived, &scip_index_key(repo, rev_id))?
    {
        let existing = ScipRevIndex::from_cbor_bytes(&existing_cbor)?;
        merged.records.extend(existing.records);
    }
    merged.normalize();
    persist_sharded_scip_index(store, repo, rev_id, &merged)?;

    // 2. Persist `kind = 8 / 0x06` `ScipExtShard` buckets grouped by `blake3_trunc8(path)`.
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

    // Collect effective file map `(path -> blob_or_inline)` for visible files so we can validate
    // `ScipExtShard.source_blob_id`, scan all 8 `LangSpec` languages, and lazily hydrate signatures.
    let mut tree_blobs: BTreeMap<String, ObjectId> = BTreeMap::new();
    if let Some(ref tid) = base_tree {
        collect_tree_blob_ids(store, tid, "", &mut tree_blobs)?;
    }

    // Check fresh `ScipExtShard` rows (`kind = 8 / 0x06`) matching current `(path, source_blob_id)`.
    let mut fresh_scip_paths: BTreeSet<String> = BTreeSet::new();
    let mut scip_ext_hits: Vec<SymbolHit> = Vec::new();
    if let Some(rev_id) = resolved.base_rev {
        let pfx = scip_ext_shard_prefix(repo, &rev_id);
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
                // Any dirty `@` overlay on `entry.path` invalidates `.scip` authority for that path alone.
                if resolved.overlay.contains_key(&entry.path) {
                    continue;
                }
                let current_blob = tree_blobs.get(&entry.path).copied().unwrap_or(ObjectId::ZERO);
                if entry.source_blob_id != ObjectId::ZERO && entry.source_blob_id != current_blob {
                    continue;
                }
                fresh_scip_paths.insert(entry.path.clone());
                for r2 in entry.records {
                    if let Some(pred) = can_see
                        && wot_symbol_def_path(&r2.record.symbol).is_some_and(|dp| !pred(dp))
                    {
                        continue;
                    }
                    if matches_symbol_query(&r2.record, opts, path_globset.as_ref()) {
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
        }
    }

    let index_tier = if fresh_scip_paths.is_empty() {
        "ast".to_owned()
    } else {
        "ast+scip".to_owned()
    };

    // Fast path for exact non-prefix query when no overlay, no extra lang files, and cached `kind = 6` exists:
    let mut hits: Vec<SymbolHit> = scip_ext_hits;
    if !opts.prefix && !opts.query.is_empty() {
        let base_recs = symbols_with_filter(store, repo, &opts.query, at, can_see, read_only)?;
        for rec in base_recs {
            if fresh_scip_paths.contains(&rec.path) {
                continue;
            }
            if matches_symbol_query(&rec, opts, path_globset.as_ref()) {
                hits.push(SymbolHit {
                    record: rec,
                    signature: None,
                    enclosing_start_line: None,
                    enclosing_end_line: None,
                    doc_byte_len: None,
                });
            }
        }
    }

    // Also include all 8 `LangSpec` languages (Python, Go, C/C++, Erlang, JS, plus Rust/TS for prefix queries)
    // directly over the visible tree + `@` overlay without writing to `store`.
    let need_full_lang_scan = opts.prefix || opts.query.is_empty() || hits.is_empty();
    let mut visible_paths: BTreeSet<String> = tree_blobs.keys().cloned().collect();
    for (p, ov) in &resolved.overlay {
        if ov.is_some() {
            visible_paths.insert(p.clone());
        } else {
            visible_paths.remove(p);
        }
    }

    let deadline = Instant::now() + READ_ONLY_SCIP_DEADLINE;
    for path in &visible_paths {
        if Instant::now() >= deadline {
            break;
        }
        if fresh_scip_paths.contains(path) {
            continue;
        }
        if let Some(pred) = can_see
            && !pred(path)
        {
            continue;
        }
        if let Some(ref gs) = path_globset
            && !gs.is_match(path)
        {
            continue;
        }
        let lang = LangId::from_path(path);
        if lang == LangId::Unknown {
            continue;
        }
        // If we already ran `symbols_with_filter` for Rust/TS exact queries, skip duplicating Rust/TS.
        if !need_full_lang_scan && matches!(lang, LangId::Rust | LangId::TypeScript) {
            continue;
        }
        let Some(raw) = load_effective_blob_bytes(store, &tree_blobs, &resolved.overlay, path)?
        else {
            continue;
        };
        let frag = scan_blob_fragment(lang, &raw);
        let lang_str = lang.as_str();
        for def in &frag.defs {
            let suffix = match def.kind {
                SymbolKind::Function | SymbolKind::Method => "().",
                SymbolKind::Module => "/",
                SymbolKind::Constant | SymbolKind::Variable => ".",
                _ => "#",
            };
            let rec = SymbolRecord {
                name: def.name.clone(),
                symbol: format!("wot {lang_str} {path} {}{suffix}", def.name),
                role: SymbolRole::Definition,
                kind: def.kind,
                path: path.clone(),
                line: def.start_line,
                column: def.start_col,
                end_line: def.end_line,
                end_column: def.end_col,
                language: lang_str.to_owned(),
            };
            if matches_symbol_query(&rec, opts, path_globset.as_ref()) {
                let sig = if opts.include_signatures {
                    hydrate_signature_span(&raw, def.sig_start_byte, def.sig_end_byte)
                } else {
                    None
                };
                hits.push(SymbolHit {
                    record: rec,
                    signature: sig,
                    enclosing_start_line: Some(def.start_line),
                    enclosing_end_line: Some(def.end_line),
                    doc_byte_len: None,
                });
            }
        }
        if opts.role != Some(SymbolRole::Definition) {
            for rf in &frag.refs {
                let rec = SymbolRecord {
                    name: rf.raw_name.clone(),
                    symbol: format!("wot {lang_str} ref {}", rf.raw_name),
                    role: SymbolRole::Reference,
                    kind: SymbolKind::Unknown,
                    path: path.clone(),
                    line: rf.line,
                    column: rf.col,
                    end_line: rf.line,
                    end_column: rf.col + rf.raw_name.len() as u32,
                    language: lang_str.to_owned(),
                };
                if matches_symbol_query(&rec, opts, path_globset.as_ref()) {
                    hits.push(SymbolHit {
                        record: rec,
                        signature: None,
                        enclosing_start_line: None,
                        enclosing_end_line: None,
                        doc_byte_len: None,
                    });
                }
            }
        }
    }

    // Sort deterministically (`Definition` before `Reference`, then `path`, `line`, `column`, `name`).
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
    // Deduplicate identical `(role, path, line, column, name)` keeping richer entry (e.g. one with signature).
    let mut deduped: Vec<SymbolHit> = Vec::with_capacity(hits.len());
    for hit in hits {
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
                    hit.signature = extract_line_signature_from_bytes(raw, hit.record.line);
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
