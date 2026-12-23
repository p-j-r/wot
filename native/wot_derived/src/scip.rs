//! Structured SCIP symbol index (`KvPartition::Derived`, `kind = 6, subkey = rev_id(32)`, G8):
//! - `Definition` and `Reference` occurrence records per revision
//! - Lightweight lexical/AST symbol extractor for Rust (`.rs`) and TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`)
//! - Standard `.scip` binary protobuf wire-format ingestion (`scip.proto` `Index`/`Document`/`Occurrence`/`SymbolInformation`)
//! - Lazy-on-first-request `symbols(store, repo, name, at)` query (§6, §7, §20.1, §21.2, §23 G8)

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wot_model::{CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, WotObject};
use wot_proto::{AtSelector, ObjectId};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::history::blake3_trunc8;
use crate::owners::{AclConfig, read_raw_blob_opt, read_utf8_blob_opt};
use crate::{DERIVED_KIND_SCIP, DerivedError, derived_key, resolve_at_to_revision};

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
    const fn to_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Definition),
            1 => Ok(Self::Reference),
            other => Err(DerivedError::CorruptData(format!(
                "invalid SymbolRole discriminant {other}"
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
    const fn to_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(v: u8) -> Result<Self, DerivedError> {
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
            mr.finish().map_err(DerivedError::CorruptData)?;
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
        r.finish().map_err(DerivedError::CorruptData)?;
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
    symbols_with_acl(store, None, "", repo, name, at)
}

/// Query SCIP symbols enforcing optional `AclConfig` read filtering BEFORE returning records.
/// Uses O(1) sharded symbol-bucket lookups when sharded (`[0x00 | rev_id]` manifest exists), falling
/// back cleanly to legacy monolithic `v0.3.0` SCIP records if present.
pub fn symbols_with_acl(
    store: &dyn StoreBackend,
    acls: Option<&AclConfig>,
    user_id: &str,
    repo: &str,
    name: &str,
    at: &AtSelector,
) -> Result<Vec<SymbolRecord>, DerivedError> {
    let rev_id = resolve_at_to_revision(store, repo, at)?;
    let mut hits = if store
        .kv_get(KvPartition::Derived, &scip_manifest_key(repo, &rev_id))?
        .is_some()
    {
        match store.kv_get(KvPartition::Derived, &scip_symbol_shard_key(repo, &rev_id, name))? {
            Some(bytes) => ScipRevIndex::from_cbor_bytes(&bytes)?.query(name),
            None => Vec::new(),
        }
    } else if let Some(legacy) = store.kv_get(KvPartition::Derived, &scip_index_key(repo, &rev_id))? {
        ScipRevIndex::from_cbor_bytes(&legacy)?.query(name)
    } else {
        let _ = load_or_build_scip_index(store, repo, &rev_id)?;
        match store.kv_get(KvPartition::Derived, &scip_symbol_shard_key(repo, &rev_id, name))? {
            Some(bytes) => ScipRevIndex::from_cbor_bytes(&bytes)?.query(name),
            None => Vec::new(),
        }
    };
    if let Some(acl_cfg) = acls {
        hits.retain(|rec| acl_cfg.can_read(repo, user_id, &rec.path));
    }
    Ok(hits)
}

/// Load a cached `ScipRevIndex` for `(repo, rev_id)`, or extract & persist sharded records from
/// the revision's Rust / TypeScript sources (plus any `.scip` binary index files in the tree).
pub fn load_or_build_scip_index(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
) -> Result<ScipRevIndex, DerivedError> {
    if store
        .kv_get(KvPartition::Derived, &scip_manifest_key(repo, rev_id))?
        .is_some()
    {
        let mut records = Vec::new();
        for (_k, val) in store.kv_prefix_scan(KvPartition::Derived, &scip_file_shard_prefix(repo, rev_id))? {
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

    let obj = store.get_model_object(rev_id)?;
    let WotObject::Revision(rev) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Revision at {rev_id}"
        )));
    };

    let index = build_scip_index_from_tree(store, &rev.tree)?;
    persist_sharded_scip_index(store, repo, rev_id, &index)?;
    Ok(index)
}

/// Ingest an external standard `.scip` binary protobuf payload into `(repo, rev_id)`, merging with
/// any existing records for `rev_id` and persisting sharded entries in `KvPartition::Derived` (`kind = 6`).
pub fn ingest_scip_binary_for_rev(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    scip_bytes: &[u8],
) -> Result<ScipRevIndex, DerivedError> {
    let mut ingested = parse_scip_protobuf_bytes(scip_bytes)?;
    if store
        .kv_get(KvPartition::Derived, &scip_manifest_key(repo, rev_id))?
        .is_some()
    {
        for (_k, val) in store.kv_prefix_scan(KvPartition::Derived, &scip_file_shard_prefix(repo, rev_id))? {
            ingested.records.extend(ScipRevIndex::from_cbor_bytes(&val)?.records);
        }
    } else if let Some(existing_cbor) = store.kv_get(KvPartition::Derived, &scip_index_key(repo, rev_id))? {
        let existing = ScipRevIndex::from_cbor_bytes(&existing_cbor)?;
        ingested.records.extend(existing.records);
    }
    ingested.normalize();
    persist_sharded_scip_index(store, repo, rev_id, &ingested)?;
    Ok(ingested)
}

/// Build a `ScipRevIndex` directly from a Wot root `TreeObject`.
pub fn build_scip_index_from_tree(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
) -> Result<ScipRevIndex, DerivedError> {
    let mut source_files: BTreeMap<String, String> = BTreeMap::new();
    let mut scip_binaries: Vec<Vec<u8>> = Vec::new();
    collect_scip_and_source_files(store, root_tree_id, "", &mut source_files, &mut scip_binaries)?;

    let mut index = build_scip_index_from_sources(&source_files);
    for bin in scip_binaries {
        if let Ok(parsed) = parse_scip_protobuf_bytes(&bin) {
            index.records.extend(parsed.records);
        }
    }
    index.normalize();
    Ok(index)
}

fn collect_scip_and_source_files(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    sources: &mut BTreeMap<String, String>,
    scip_bins: &mut Vec<Vec<u8>>,
) -> Result<(), DerivedError> {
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
        let Ok(name) = std::str::from_utf8(&e.name) else {
            continue;
        };
        if matches!(name, "node_modules" | "target" | ".venv" | "dist") {
            continue;
        }
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match (e.kind, e.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                collect_scip_and_source_files(store, &sub_id, &full, sources, scip_bins)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                if full.ends_with(".scip") {
                    if let Some(bin) = read_raw_blob_opt(store, &blob_id)? {
                        scip_bins.push(bin);
                    }
                } else if (is_rust_path(&full) || is_typescript_path(&full))
                    && let Some(text) = read_utf8_blob_opt(store, &blob_id)?
                {
                    sources.insert(full, text);
                }
            }
            _ => {}
        }
    }
    // Wait: check precedence of `is_rust_path(&full) || is_typescript_path(&full) && let Some...`!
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
    // Map `symbol_name -> (canonical_symbol_id, SymbolKind)` for cross-file reference linking.
    let mut defined_symbols: BTreeMap<String, (String, SymbolKind)> = BTreeMap::new();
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
            defined_symbols
                .entry(def.name.clone())
                .or_insert_with(|| (def.symbol.clone(), def.kind));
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
            }
            if def_positions.contains(&(path.to_owned(), tok.line, tok.col)) {
                continue;
            }

            if let Some((sym_id, kind)) = defined_symbols.get(ident) {
                records.push(SymbolRecord {
                    name: ident.clone(),
                    symbol: sym_id.clone(),
                    role: SymbolRole::Reference,
                    kind: *kind,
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

/// Parse a standard Sourcegraph `.scip` binary protobuf (`scip.proto` `Index`) into `ScipRevIndex`.
pub fn parse_scip_protobuf_bytes(bytes: &[u8]) -> Result<ScipRevIndex, DerivedError> {
    let mut reader = ProtoReader { bytes, pos: 0 };
    let mut raw_docs: Vec<ProtoScipDoc> = Vec::new();
    let mut global_sym_info: BTreeMap<String, (Option<String>, SymbolKind)> = BTreeMap::new();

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
                let (sym, disp, kind) = parse_proto_symbol_info(sym_bytes)?;
                if !sym.is_empty() {
                    global_sym_info.insert(sym, (disp, kind));
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    let mut records = Vec::new();
    for doc in raw_docs {
        let mut sym_meta = global_sym_info.clone();
        for (sym, disp, kind) in doc.symbols {
            if !sym.is_empty() {
                sym_meta.insert(sym, (disp, kind));
            }
        }
        let lang = if doc.language.is_empty() {
            "scip".to_owned()
        } else {
            doc.language
        };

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

            let role = if (occ.symbol_roles & SCIP_ROLE_DEFINITION_BIT) != 0 {
                SymbolRole::Definition
            } else {
                SymbolRole::Reference
            };

            let (name, kind) = match sym_meta.get(&occ.symbol) {
                Some((Some(disp), k)) if !disp.is_empty() => (disp.clone(), *k),
                Some((None, k)) => (extract_short_name_from_scip_symbol(&occ.symbol), *k),
                _ => (
                    extract_short_name_from_scip_symbol(&occ.symbol),
                    infer_kind_from_scip_symbol(&occ.symbol),
                ),
            };

            records.push(SymbolRecord {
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
            });
        }
    }

    let mut index = ScipRevIndex { records };
    index.normalize();
    Ok(index)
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
                let proto_kind: u64 = match rec.kind {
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
                };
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
    symbols: Vec<(String, Option<String>, SymbolKind)>,
}

#[derive(Default)]
struct ProtoScipOccurrence {
    range: Vec<i32>,
    symbol: String,
    symbol_roles: i32,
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

fn parse_proto_occurrence(bytes: &[u8]) -> Result<ProtoScipOccurrence, DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut occ = ProtoScipOccurrence::default();
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            // `range` packed (`wt == 2`) or unpacked (`wt == 0`)
            (1, 2) => {
                let sub = r.read_len_delimited()?;
                let mut sr = ProtoReader { bytes: sub, pos: 0 };
                while !sr.is_eof() {
                    occ.range.push(sr.read_varint()? as i32);
                }
            }
            (1, 0) => {
                occ.range.push(r.read_varint()? as i32);
            }
            (2, 2) => occ.symbol = r.read_utf8_string()?,
            (3, 0) => occ.symbol_roles = r.read_varint()? as i32,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(occ)
}

fn parse_proto_symbol_info(
    bytes: &[u8],
) -> Result<(String, Option<String>, SymbolKind), DerivedError> {
    let mut r = ProtoReader { bytes, pos: 0 };
    let mut symbol = String::new();
    let mut display_name = None;
    let mut kind = SymbolKind::Unknown;
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (1, 2) => symbol = r.read_utf8_string()?,
            (5, 0) => kind = SymbolKind::from_scip_proto_kind(r.read_varint()? as i32),
            (6, 2) => {
                let s = r.read_utf8_string()?;
                if !s.is_empty() {
                    display_name = Some(s);
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok((symbol, display_name, kind))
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
