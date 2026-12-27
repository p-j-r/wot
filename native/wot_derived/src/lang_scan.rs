//! Tier A pure-Rust table-driven brace/indent structural scanner (`LangSpec`) and
//! pathless, plaintext-free `BlobFragment` CBOR schema (`KvPartition::Derived`, `kind = 8`, `0x01`).
//!
//! Supported languages (zero C/C++ FFI dependencies):
//! - Brace-scoped: Rust (`.rs`), TypeScript/TSX (`.ts`, `.tsx`, `.mts`, `.cts`),
//!   JavaScript/JSX (`.js`, `.jsx`, `.mjs`, `.cjs`), Go (`.go`),
//!   C/C++ (`.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`),
//!   Erlang (`.erl`, `.hrl`).
//! - Indent-scoped: Python (`.py`, `.pyi`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wot_model::{CborError, CborValue, IntKeyMap, IntMapReader};

use crate::DerivedError;
use crate::scip::SymbolKind;

// ── Unified Skip / Exclusion Policy & Safety Caps ───────────────────────────

/// Directory basenames excluded across `scip`, `code_graph`, and `pkg_graph`.
pub const SKIP_DIRS: &[&str] = &[
    ".wot",
    ".git",
    "node_modules",
    "target",
    ".venv",
    "dist",
    "vendor",
    "_build",
    "deps",
    "__pycache__",
];

/// True if `name` is an excluded build/VCS/dependency directory basename.
#[must_use]
pub fn is_skip_dir_name(name: &str) -> bool {
    SKIP_DIRS.contains(&name)
}

/// True if any directory component in repository-relative `path` is in [`SKIP_DIRS`].
#[must_use]
pub fn path_in_skip_dir(path: &str) -> bool {
    let mut parts = path.split('/').peekable();
    while let Some(seg) = parts.next() {
        if parts.peek().is_some() && is_skip_dir_name(seg) {
            return true;
        }
    }
    false
}

/// Maximum source blob size scanned for the code graph (`1 MiB`).
pub const MAX_GRAPH_BLOB_BYTES: usize = 1_048_576;

/// Maximum average line length before a blob is treated as minified and skipped (`512` bytes).
pub const MAX_AVG_LINE_LEN: usize = 512;

/// Maximum structural nesting depth tracked during scanning (`128`).
pub const MAX_NESTING_DEPTH: usize = 128;

/// Default per-blob wall-clock scan cap (`50 ms`).
pub const MAX_BLOB_SCAN_MS: u64 = 50;

/// Current `BlobFragment` CBOR schema version (`1`).
pub const BLOB_FRAGMENT_SCHEMA_VER: u16 = 1;

// ── Core Enums & `BlobFragment` Data Model ──────────────────────────────────

/// Language discriminant stored in `BlobFragment` key `1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum LangId {
    Rust = 0,
    TypeScript = 1,
    JavaScript = 2,
    Python = 3,
    Go = 4,
    C = 5,
    Cpp = 6,
    Erlang = 7,
    Unknown = 255,
}

impl LangId {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Rust),
            1 => Ok(Self::TypeScript),
            2 => Ok(Self::JavaScript),
            3 => Ok(Self::Python),
            4 => Ok(Self::Go),
            5 => Ok(Self::C),
            6 => Ok(Self::Cpp),
            7 => Ok(Self::Erlang),
            255 => Ok(Self::Unknown),
            other => Err(DerivedError::CorruptData(format!(
                "invalid LangId discriminant {other}"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Erlang => "erlang",
            Self::Unknown => "unknown",
        }
    }

    /// Infer [`LangId`] from a repository-relative file path's extension.
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let file = path.rsplit('/').next().unwrap_or(path);
        let Some((_, ext)) = file.rsplit_once('.') else {
            return Self::Unknown;
        };
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "py" | "pyi" => Self::Python,
            "go" => Self::Go,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Self::Cpp,
            "erl" | "hrl" => Self::Erlang,
            _ => Self::Unknown,
        }
    }
}

/// Scan completeness status stored in `BlobFragment` key `2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ParseStatus {
    Ok = 0,
    PartialRecovery = 1,
    SkippedOversizeOrBinary = 2,
}

impl ParseStatus {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::PartialRecovery),
            2 => Ok(Self::SkippedOversizeOrBinary),
            other => Err(DerivedError::CorruptData(format!(
                "invalid ParseStatus discriminant {other}"
            ))),
        }
    }
}

/// Declaration visibility (`0=Private, 1=Module, 2=Package, 3=Public`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Visibility {
    Private = 0,
    Module = 1,
    Package = 2,
    Public = 3,
}

impl Visibility {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Private),
            1 => Ok(Self::Module),
            2 => Ok(Self::Package),
            3 => Ok(Self::Public),
            other => Err(DerivedError::CorruptData(format!(
                "invalid Visibility discriminant {other}"
            ))),
        }
    }
}

/// Import statement classification (`0=Relative, 1=PackageOrExternal, 2=Stdlib, 3=Reexport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ImportKind {
    Relative = 0,
    PackageOrExternal = 1,
    Stdlib = 2,
    Reexport = 3,
}

impl ImportKind {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Relative),
            1 => Ok(Self::PackageOrExternal),
            2 => Ok(Self::Stdlib),
            3 => Ok(Self::Reexport),
            other => Err(DerivedError::CorruptData(format!(
                "invalid ImportKind discriminant {other}"
            ))),
        }
    }
}

/// Structural code-graph edge kind (`0..=7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EdgeKind {
    Contains = 0,
    Imports = 1,
    Calls = 2,
    Implements = 3,
    Extends = 4,
    Instantiates = 5,
    References = 6,
    TypeRef = 7,
}

impl EdgeKind {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Contains),
            1 => Ok(Self::Imports),
            2 => Ok(Self::Calls),
            3 => Ok(Self::Implements),
            4 => Ok(Self::Extends),
            5 => Ok(Self::Instantiates),
            6 => Ok(Self::References),
            7 => Ok(Self::TypeRef),
            other => Err(DerivedError::CorruptData(format!(
                "invalid EdgeKind discriminant {other}"
            ))),
        }
    }
}

/// Scoped reference classification (`0=Call, 1=MethodCall, 2=TypeRef, 3=Ref`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RefKind {
    Call = 0,
    MethodCall = 1,
    TypeRef = 2,
    Ref = 3,
}

impl RefKind {
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::Call),
            1 => Ok(Self::MethodCall),
            2 => Ok(Self::TypeRef),
            3 => Ok(Self::Ref),
            other => Err(DerivedError::CorruptData(format!(
                "invalid RefKind discriminant {other}"
            ))),
        }
    }
}

/// Single declaration extracted from a blob (stores byte span only, never raw source text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefFrag {
    pub local_id: u32,
    pub name: String,
    pub qpath: Vec<String>,
    pub kind: SymbolKind,
    pub vis: Visibility,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
    pub sig_start_byte: u32,
    pub sig_end_byte: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_local_id: Option<u32>,
}

/// Single imported/re-exported binding item within an [`ImportFrag`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportItem {
    pub orig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub is_glob: bool,
    pub is_type_only: bool,
}

/// Single import, include, `mod`, or re-export statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFrag {
    pub raw_spec: String,
    pub import_kind: ImportKind,
    pub items: Vec<ImportItem>,
    pub line: u32,
}

/// Heritage, trait, or behaviour relation originating from a local definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelFrag {
    pub from_local_id: u32,
    pub edge_kind: EdgeKind,
    pub target_expr: String,
    pub line: u32,
}

/// Scoped call, method call, or type reference within a blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefFrag {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_local_id: Option<u32>,
    pub qualifier: Vec<String>,
    pub raw_name: String,
    pub ref_kind: RefKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arity: Option<u8>,
    pub line: u32,
    pub col: u32,
}

/// Pathless, plaintext-free structural syntax summary of a single blob (`kind = 8`, `0x01 | blob_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobFragment {
    pub schema_ver: u16,
    pub lang: LangId,
    pub parse_status: ParseStatus,
    pub defs: Vec<DefFrag>,
    pub imports: Vec<ImportFrag>,
    pub rels: Vec<RelFrag>,
    pub refs: Vec<RefFrag>,
    pub ref_tokens: Vec<String>,
}

impl BlobFragment {
    /// Construct a skipped fragment for binary, oversized, minified, or non-UTF-8 blobs.
    #[must_use]
    pub fn skipped(lang: LangId) -> Self {
        Self {
            schema_ver: BLOB_FRAGMENT_SCHEMA_VER,
            lang,
            parse_status: ParseStatus::SkippedOversizeOrBinary,
            defs: Vec::new(),
            imports: Vec::new(),
            rels: Vec::new(),
            refs: Vec::new(),
            ref_tokens: Vec::new(),
        }
    }

    /// Encode to deterministic RFC 8949 CBOR value.
    #[must_use]
    pub fn to_cbor_value(&self) -> CborValue {
        let defs_arr = self
            .defs
            .iter()
            .map(|d| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::uint(u64::from(d.local_id)));
                m.insert(1, CborValue::text(d.name.as_str()));
                m.insert(2, encode_str_vec(&d.qpath));
                m.insert(3, CborValue::uint(u64::from(d.kind.to_u8())));
                m.insert(4, CborValue::uint(u64::from(d.vis.to_u8())));
                m.insert(5, CborValue::uint(u64::from(d.start_line)));
                m.insert(6, CborValue::uint(u64::from(d.start_col)));
                m.insert(7, CborValue::uint(u64::from(d.end_line)));
                m.insert(8, CborValue::uint(u64::from(d.end_col)));
                m.insert(9, CborValue::uint(u64::from(d.sig_start_byte)));
                m.insert(10, CborValue::uint(u64::from(d.sig_end_byte)));
                m.insert_opt(11, d.parent_local_id, |pid| CborValue::uint(u64::from(pid)));
                m.into_value()
            })
            .collect();

        let imports_arr = self
            .imports
            .iter()
            .map(|imp| {
                let items_arr = imp
                    .items
                    .iter()
                    .map(|it| {
                        let mut im = IntKeyMap::new();
                        im.insert(0, CborValue::text(it.orig.as_str()));
                        im.insert_opt(1, it.alias.as_deref(), CborValue::text);
                        im.insert(2, CborValue::Bool(it.is_glob));
                        im.insert(3, CborValue::Bool(it.is_type_only));
                        im.into_value()
                    })
                    .collect();
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::text(imp.raw_spec.as_str()));
                m.insert(1, CborValue::uint(u64::from(imp.import_kind.to_u8())));
                m.insert(2, CborValue::Array(items_arr));
                m.insert(3, CborValue::uint(u64::from(imp.line)));
                m.into_value()
            })
            .collect();

        let rels_arr = self
            .rels
            .iter()
            .map(|rel| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::uint(u64::from(rel.from_local_id)));
                m.insert(1, CborValue::uint(u64::from(rel.edge_kind.to_u8())));
                m.insert(2, CborValue::text(rel.target_expr.as_str()));
                m.insert(3, CborValue::uint(u64::from(rel.line)));
                m.into_value()
            })
            .collect();

        let refs_arr = self
            .refs
            .iter()
            .map(|rf| {
                let mut m = IntKeyMap::new();
                m.insert_opt(0, rf.enclosing_local_id, |eid| {
                    CborValue::uint(u64::from(eid))
                });
                m.insert(1, encode_str_vec(&rf.qualifier));
                m.insert(2, CborValue::text(rf.raw_name.as_str()));
                m.insert(3, CborValue::uint(u64::from(rf.ref_kind.to_u8())));
                m.insert_opt(4, rf.arity, |a| CborValue::uint(u64::from(a)));
                m.insert(5, CborValue::uint(u64::from(rf.line)));
                m.insert(6, CborValue::uint(u64::from(rf.col)));
                m.into_value()
            })
            .collect();

        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::uint(u64::from(self.schema_ver)));
        root.insert(1, CborValue::uint(u64::from(self.lang.to_u8())));
        root.insert(2, CborValue::uint(u64::from(self.parse_status.to_u8())));
        root.insert(3, CborValue::Array(defs_arr));
        root.insert(4, CborValue::Array(imports_arr));
        root.insert(5, CborValue::Array(rels_arr));
        root.insert(6, CborValue::Array(refs_arr));
        root.insert(7, encode_str_vec(&self.ref_tokens));
        root.into_value()
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        self.to_cbor_value().encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        Self::from_cbor_value(&val)
    }

    pub fn from_cbor_value(val: &CborValue) -> Result<Self, DerivedError> {
        let mut r =
            IntMapReader::from_value(val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let schema_ver = u16::try_from(
            r.take_req(0)
                .map_err(DerivedError::CorruptData)?
                .as_u64()?,
        )
        .map_err(|_| DerivedError::CorruptData("schema_ver overflow".to_owned()))?;
        let lang = LangId::from_u8(
            r.take_req(1)
                .map_err(DerivedError::CorruptData)?
                .as_u8()?,
        )?;
        let parse_status = ParseStatus::from_u8(
            r.take_req(2)
                .map_err(DerivedError::CorruptData)?
                .as_u8()?,
        )?;

        let CborValue::Array(raw_defs) = r.take_req(3).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "BlobFragment.defs must be CBOR array".to_owned(),
            ));
        };
        let mut defs = Vec::with_capacity(raw_defs.len());
        for item in raw_defs {
            let mut dr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let local_id = dr.take_req(0).map_err(DerivedError::CorruptData)?.as_u32()?;
            let name = decode_text(dr.take_req(1).map_err(DerivedError::CorruptData)?)?;
            let qpath = decode_str_vec(dr.take_req(2).map_err(DerivedError::CorruptData)?)?;
            let kind = SymbolKind::from_u8(
                dr.take_req(3)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let vis = Visibility::from_u8(
                dr.take_req(4)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let start_line = dr.take_req(5).map_err(DerivedError::CorruptData)?.as_u32()?;
            let start_col = dr.take_req(6).map_err(DerivedError::CorruptData)?.as_u32()?;
            let end_line = dr.take_req(7).map_err(DerivedError::CorruptData)?.as_u32()?;
            let end_col = dr.take_req(8).map_err(DerivedError::CorruptData)?.as_u32()?;
            let sig_start_byte = dr.take_req(9).map_err(DerivedError::CorruptData)?.as_u32()?;
            let sig_end_byte = dr
                .take_req(10)
                .map_err(DerivedError::CorruptData)?
                .as_u32()?;
            let parent_local_id = dr.take_opt(11).map(CborValue::as_u32).transpose()?;
            defs.push(DefFrag {
                local_id,
                name,
                qpath,
                kind,
                vis,
                start_line,
                start_col,
                end_line,
                end_col,
                sig_start_byte,
                sig_end_byte,
                parent_local_id,
            });
        }

        let CborValue::Array(raw_imports) = r.take_req(4).map_err(DerivedError::CorruptData)?
        else {
            return Err(DerivedError::CorruptData(
                "BlobFragment.imports must be CBOR array".to_owned(),
            ));
        };
        let mut imports = Vec::with_capacity(raw_imports.len());
        for item in raw_imports {
            let mut ir = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let raw_spec = decode_text(ir.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let import_kind = ImportKind::from_u8(
                ir.take_req(1)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let CborValue::Array(raw_items) = ir.take_req(2).map_err(DerivedError::CorruptData)?
            else {
                return Err(DerivedError::CorruptData(
                    "ImportFrag.items must be CBOR array".to_owned(),
                ));
            };
            let mut items = Vec::with_capacity(raw_items.len());
            for ii in raw_items {
                let mut iir = IntMapReader::from_value(ii)
                    .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
                let orig = decode_text(iir.take_req(0).map_err(DerivedError::CorruptData)?)?;
                let alias = iir.take_opt(1).map(decode_text).transpose()?;
                let is_glob = decode_bool(iir.take_req(2).map_err(DerivedError::CorruptData)?)?;
                let is_type_only =
                    decode_bool(iir.take_req(3).map_err(DerivedError::CorruptData)?)?;
                items.push(ImportItem {
                    orig,
                    alias,
                    is_glob,
                    is_type_only,
                });
            }
            let line = ir.take_req(3).map_err(DerivedError::CorruptData)?.as_u32()?;
            imports.push(ImportFrag {
                raw_spec,
                import_kind,
                items,
                line,
            });
        }

        let CborValue::Array(raw_rels) = r.take_req(5).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "BlobFragment.rels must be CBOR array".to_owned(),
            ));
        };
        let mut rels = Vec::with_capacity(raw_rels.len());
        for item in raw_rels {
            let mut rr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let from_local_id = rr.take_req(0).map_err(DerivedError::CorruptData)?.as_u32()?;
            let edge_kind = EdgeKind::from_u8(
                rr.take_req(1)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let target_expr = decode_text(rr.take_req(2).map_err(DerivedError::CorruptData)?)?;
            let line = rr.take_req(3).map_err(DerivedError::CorruptData)?.as_u32()?;
            rels.push(RelFrag {
                from_local_id,
                edge_kind,
                target_expr,
                line,
            });
        }

        let CborValue::Array(raw_refs) = r.take_req(6).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "BlobFragment.refs must be CBOR array".to_owned(),
            ));
        };
        let mut refs = Vec::with_capacity(raw_refs.len());
        for item in raw_refs {
            let mut fr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let enclosing_local_id = fr.take_opt(0).map(CborValue::as_u32).transpose()?;
            let qualifier = decode_str_vec(fr.take_req(1).map_err(DerivedError::CorruptData)?)?;
            let raw_name = decode_text(fr.take_req(2).map_err(DerivedError::CorruptData)?)?;
            let ref_kind = RefKind::from_u8(
                fr.take_req(3)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let arity = fr.take_opt(4).map(CborValue::as_u8).transpose()?;
            let line = fr.take_req(5).map_err(DerivedError::CorruptData)?.as_u32()?;
            let col = fr.take_req(6).map_err(DerivedError::CorruptData)?.as_u32()?;
            refs.push(RefFrag {
                enclosing_local_id,
                qualifier,
                raw_name,
                ref_kind,
                arity,
                line,
                col,
            });
        }

        let ref_tokens = decode_str_vec(r.take_req(7).map_err(DerivedError::CorruptData)?)?;
        Ok(Self {
            schema_ver,
            lang,
            parse_status,
            defs,
            imports,
            rels,
            refs,
            ref_tokens,
        })
    }
}

fn encode_str_vec(v: &[String]) -> CborValue {
    CborValue::Array(v.iter().map(|s| CborValue::text(s.as_str())).collect())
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

/// Lazily hydrate a compact single-line signature preview from a raw blob byte slice using
/// `[sig_start_byte..sig_end_byte]` (clamped safely to UTF-8 char boundaries).
#[must_use]
pub fn hydrate_signature_span(blob_bytes: &[u8], start_byte: u32, end_byte: u32) -> Option<String> {
    let text = std::str::from_utf8(blob_bytes).ok()?;
    let len = text.len();
    let mut s = (start_byte as usize).min(len);
    let mut e = (end_byte as usize).min(len);
    if e <= s {
        return None;
    }
    while s < len && !text.is_char_boundary(s) {
        s += 1;
    }
    while e > s && !text.is_char_boundary(e) {
        e -= 1;
    }
    if e <= s {
        return None;
    }
    let slice = &text[s..e];
    let mut compact = String::with_capacity(slice.len().min(240));
    let mut prev_ws = false;
    for ch in slice.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                compact.push(' ');
                prev_ws = true;
            }
        } else {
            compact.push(ch);
            prev_ws = false;
        }
        if compact.len() >= 240 {
            break;
        }
    }
    let trimmed = compact.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

// ── Table-Driven `LangSpec` Descriptors ─────────────────────────────────────

#[derive(Debug, Clone, Copy)]
struct LangSpec {
    lang: LangId,
    line_comment: &'static str,
    block_comment: Option<(&'static str, &'static str)>,
    nested_block_comments: bool,
    allow_dollar_ident: bool,
    single_quote_string: bool,
    backtick_string: bool,
    rust_raw_strings: bool,
    rust_char_or_lifetime: bool,
    keywords: &'static [&'static str],
}

const RUST_SPEC: LangSpec = LangSpec {
    lang: LangId::Rust,
    line_comment: "//",
    block_comment: Some(("/*", "*/")),
    nested_block_comments: true,
    allow_dollar_ident: false,
    single_quote_string: false,
    backtick_string: false,
    rust_raw_strings: true,
    rust_char_or_lifetime: true,
    keywords: &[
        "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
        "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
        "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
        "true", "type", "unsafe", "use", "where", "while",
    ],
};

const TS_SPEC: LangSpec = LangSpec {
    lang: LangId::TypeScript,
    line_comment: "//",
    block_comment: Some(("/*", "*/")),
    nested_block_comments: false,
    allow_dollar_ident: true,
    single_quote_string: true,
    backtick_string: true,
    rust_raw_strings: false,
    rust_char_or_lifetime: false,
    keywords: &[
        "as", "async", "await", "break", "case", "catch", "class", "const", "continue", "debugger",
        "declare", "default", "delete", "do", "else", "enum", "export", "extends", "false",
        "finally", "for", "from", "function", "get", "if", "implements", "import", "in",
        "instanceof", "interface", "keyof", "let", "module", "namespace", "new", "null", "of",
        "private", "protected", "public", "readonly", "return", "set", "static", "super", "switch",
        "this", "throw", "true", "try", "type", "typeof", "undefined", "var", "void", "while",
        "with", "yield",
    ],
};

const JS_SPEC: LangSpec = LangSpec {
    lang: LangId::JavaScript,
    ..TS_SPEC
};

const GO_SPEC: LangSpec = LangSpec {
    lang: LangId::Go,
    line_comment: "//",
    block_comment: Some(("/*", "*/")),
    nested_block_comments: false,
    allow_dollar_ident: false,
    single_quote_string: true,
    backtick_string: true,
    rust_raw_strings: false,
    rust_char_or_lifetime: false,
    keywords: &[
        "break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough",
        "for", "func", "go", "goto", "if", "import", "interface", "map", "package", "range",
        "return", "select", "struct", "switch", "type", "var", "true", "false", "nil", "iota",
    ],
};

const C_SPEC: LangSpec = LangSpec {
    lang: LangId::C,
    line_comment: "//",
    block_comment: Some(("/*", "*/")),
    nested_block_comments: false,
    allow_dollar_ident: false,
    single_quote_string: true,
    backtick_string: false,
    rust_raw_strings: false,
    rust_char_or_lifetime: false,
    keywords: &[
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
        "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
        "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
        "union", "unsigned", "void", "volatile", "while", "NULL", "true", "false",
    ],
};

const CPP_SPEC: LangSpec = LangSpec {
    lang: LangId::Cpp,
    line_comment: "//",
    block_comment: Some(("/*", "*/")),
    nested_block_comments: false,
    allow_dollar_ident: false,
    single_quote_string: true,
    backtick_string: false,
    rust_raw_strings: false,
    rust_char_or_lifetime: false,
    keywords: &[
        "alignas", "alignof", "auto", "bool", "break", "case", "catch", "char", "class", "const",
        "constexpr", "continue", "default", "delete", "do", "double", "else", "enum", "explicit",
        "export", "extern", "false", "float", "for", "friend", "goto", "if", "inline", "int",
        "long", "mutable", "namespace", "new", "noexcept", "nullptr", "operator", "override",
        "private", "protected", "public", "return", "short", "signed", "sizeof", "static",
        "struct", "switch", "template", "this", "throw", "true", "try", "typedef", "typename",
        "union", "unsigned", "using", "virtual", "void", "volatile", "while",
    ],
};

const PYTHON_SPEC: LangSpec = LangSpec {
    lang: LangId::Python,
    line_comment: "#",
    block_comment: None,
    nested_block_comments: false,
    allow_dollar_ident: false,
    single_quote_string: true,
    backtick_string: false,
    rust_raw_strings: false,
    rust_char_or_lifetime: false,
    keywords: &[
        "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
        "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
        "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
        "try", "while", "with", "yield", "self", "cls",
    ],
};

const ERLANG_SPEC: LangSpec = LangSpec {
    lang: LangId::Erlang,
    line_comment: "%",
    block_comment: None,
    nested_block_comments: false,
    allow_dollar_ident: false,
    single_quote_string: true,
    backtick_string: false,
    rust_raw_strings: false,
    rust_char_or_lifetime: false,
    keywords: &[
        "after", "and", "andalso", "band", "begin", "bnot", "bor", "bsl", "bsr", "bxor", "case",
        "catch", "cond", "div", "end", "fun", "if", "let", "not", "of", "or", "orelse", "receive",
        "rem", "try", "when", "xor", "true", "false", "ok", "error", "undefined",
    ],
};

fn spec_for_lang(lang: LangId) -> Option<&'static LangSpec> {
    match lang {
        LangId::Rust => Some(&RUST_SPEC),
        LangId::TypeScript => Some(&TS_SPEC),
        LangId::JavaScript => Some(&JS_SPEC),
        LangId::Python => Some(&PYTHON_SPEC),
        LangId::Go => Some(&GO_SPEC),
        LangId::C => Some(&C_SPEC),
        LangId::Cpp => Some(&CPP_SPEC),
        LangId::Erlang => Some(&ERLANG_SPEC),
        LangId::Unknown => None,
    }
}

fn is_kw(spec: &LangSpec, ident: &str) -> bool {
    spec.keywords.contains(&ident)
}

// ── Public Scan Entrypoints ─────────────────────────────────────────────────

/// Scan a raw blob with the default `50 ms` wall-clock cap into a pathless `BlobFragment`.
#[must_use]
pub fn scan_blob_fragment(lang: LangId, raw_bytes: &[u8]) -> BlobFragment {
    scan_blob_fragment_with_cap(lang, raw_bytes, MAX_BLOB_SCAN_MS)
}

/// Scan a raw blob with an explicit wall-clock cap in milliseconds (`max_ms`).
#[must_use]
pub fn scan_blob_fragment_with_cap(lang: LangId, raw_bytes: &[u8], max_ms: u64) -> BlobFragment {
    let Some(spec) = spec_for_lang(lang) else {
        return BlobFragment::skipped(lang);
    };
    if raw_bytes.len() > MAX_GRAPH_BLOB_BYTES || raw_bytes.contains(&0) {
        return BlobFragment::skipped(lang);
    }
    let Ok(src) = std::str::from_utf8(raw_bytes) else {
        return BlobFragment::skipped(lang);
    };
    if is_minified_source(src) {
        return BlobFragment::skipped(lang);
    }

    let deadline = Instant::now() + Duration::from_millis(max_ms.max(1));
    let mut frag = match lang {
        LangId::Python => scan_python(src, spec, deadline),
        LangId::Erlang => scan_erlang(src, spec, deadline),
        _ => scan_brace_lang(src, spec, deadline),
    };
    frag.ref_tokens = collect_ref_tokens(&frag.imports, &frag.rels, &frag.refs);
    frag
}

fn is_minified_source(src: &str) -> bool {
    if src.len() <= MAX_AVG_LINE_LEN {
        return false;
    }
    let line_count = src.as_bytes().iter().filter(|&&b| b == b'\n').count().max(1);
    src.len() / line_count > MAX_AVG_LINE_LEN
}

fn is_conflict_marker_line(line: &str) -> bool {
    line.starts_with("<<<<<<<")
        || line.starts_with("=======")
        || line.starts_with(">>>>>>>")
        || line.starts_with("|||||||")
}

// ── Unified Lexer for Brace Languages & Erlang ──────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Str(String),
    Punct(char),
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: u32,
    col: u32,
    end_col: u32,
    start_byte: u32,
    end_byte: u32,
}

struct LexResult {
    tokens: Vec<Tok>,
    partial: bool,
}

fn lex_spec(src: &str, spec: &LangSpec, deadline: Instant) -> LexResult {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line: u32 = 1;
    let mut col: u32 = 1;
    let mut at_line_start = true;
    let mut tokens = Vec::with_capacity((n / 6).min(16_384));
    let mut partial = false;
    let mut step_counter = 0u32;

    while i < n {
        step_counter = step_counter.wrapping_add(1);
        if (step_counter & 0x3FF) == 0 && Instant::now() >= deadline {
            partial = true;
            break;
        }

        // Skip conflict marker lines cleanly while marking `PartialRecovery`.
        if at_line_start {
            let line_end = memchr_nl(bytes, i);
            let line_str = &src[i..line_end];
            if is_conflict_marker_line(line_str) {
                partial = true;
                i = if line_end < n { line_end + 1 } else { n };
                line = line.saturating_add(1);
                col = 1;
                at_line_start = true;
                continue;
            }
        }

        let b = bytes[i];
        if b == b'\n' {
            i += 1;
            line = line.saturating_add(1);
            col = 1;
            at_line_start = true;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            col = col.saturating_add(1);
            continue;
        }
        at_line_start = false;

        // Line comment
        if !spec.line_comment.is_empty() && src[i..].starts_with(spec.line_comment) {
            let nl = memchr_nl(bytes, i);
            i = nl;
            continue;
        }

        // Block comment
        if let Some((open, close)) = spec.block_comment
            && src[i..].starts_with(open)
        {
            i += open.len();
            col = col.saturating_add(open.len() as u32);
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if spec.nested_block_comments && src[i..].starts_with(open) {
                    depth += 1;
                    i += open.len();
                    col = col.saturating_add(open.len() as u32);
                } else if src[i..].starts_with(close) {
                    depth -= 1;
                    i += close.len();
                    col = col.saturating_add(close.len() as u32);
                } else if bytes[i] == b'\n' {
                    i += 1;
                    line = line.saturating_add(1);
                    col = 1;
                } else {
                    let ch_len = utf8_char_len(bytes[i]).min(n - i);
                    i += ch_len;
                    col = col.saturating_add(1);
                }
            }
            if depth > 0 {
                partial = true;
            }
            continue;
        }

        // Rust raw string literal `r#"..."#` / `br#"..."#`
        if spec.rust_raw_strings
            && (b == b'r' || (b == b'b' && i + 1 < n && bytes[i + 1] == b'r'))
        {
            let mut probe = i + 1 + usize::from(b == b'b');
            let mut hashes = 0usize;
            while probe < n && bytes[probe] == b'#' {
                hashes += 1;
                probe += 1;
            }
            if probe < n && bytes[probe] == b'"' {
                let start_byte = i as u32;
                let start_line = line;
                let start_col = col;
                let content_start = probe + 1;
                while i <= probe {
                    i += 1;
                    col = col.saturating_add(1);
                }
                let mut content_end = n;
                let mut closed = false;
                while i < n {
                    if bytes[i] == b'\n' {
                        i += 1;
                        line = line.saturating_add(1);
                        col = 1;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && i + 1 + matched < n
                            && bytes[i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            content_end = i;
                            i += 1 + hashes;
                            col = col.saturating_add((1 + hashes) as u32);
                            closed = true;
                            break;
                        }
                    }
                    let ch_len = utf8_char_len(bytes[i]).min(n - i);
                    i += ch_len;
                    col = col.saturating_add(1);
                }
                if !closed {
                    partial = true;
                }
                let text = if content_end <= n && content_start <= content_end {
                    src[content_start..content_end].to_owned()
                } else {
                    String::new()
                };
                tokens.push(Tok {
                    kind: TokKind::Str(text),
                    line: start_line,
                    col: start_col,
                    end_col: col,
                    start_byte,
                    end_byte: i as u32,
                });
                continue;
            }
        }

        // Quoted strings (`"..."`, optional `'...'`, optional `` `...` ``)
        if b == b'"'
            || (spec.single_quote_string && b == b'\'')
            || (spec.backtick_string && b == b'`')
        {
            let quote = b;
            let start_byte = i as u32;
            let start_line = line;
            let start_col = col;
            i += 1;
            col = col.saturating_add(1);
            let content_start = i;
            let mut content_end = i;
            let mut closed = false;
            while i < n {
                let c = bytes[i];
                if c == b'\\' && quote != b'`' && i + 1 < n {
                    if bytes[i + 1] == b'\n' {
                        i += 2;
                        line = line.saturating_add(1);
                        col = 1;
                    } else {
                        let ch_len = utf8_char_len(bytes[i + 1]).min(n - i - 1);
                        i += 1 + ch_len;
                        col = col.saturating_add(2);
                    }
                    continue;
                }
                if c == quote {
                    content_end = i;
                    i += 1;
                    col = col.saturating_add(1);
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    i += 1;
                    line = line.saturating_add(1);
                    col = 1;
                    // Unterminated non-backtick string on newline: recover gracefully.
                    if quote != b'`' && spec.lang != LangId::Erlang {
                        content_end = i.saturating_sub(1);
                        break;
                    }
                    continue;
                }
                let ch_len = utf8_char_len(c).min(n - i);
                i += ch_len;
                col = col.saturating_add(1);
            }
            if !closed {
                partial = true;
            }
            let s_val = if content_end <= n && content_start <= content_end {
                // Keep only short strings (specifiers/atoms <= 256 bytes); drop long literals so zero plaintext leaks.
                if content_end - content_start <= 256 {
                    src[content_start..content_end].to_owned()
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            // In Erlang, `'quoted_atom'` acts as an identifier/atom.
            let kind = if spec.lang == LangId::Erlang && quote == b'\'' {
                TokKind::Ident(s_val)
            } else {
                TokKind::Str(s_val)
            };
            tokens.push(Tok {
                kind,
                line: start_line,
                col: start_col,
                end_col: col,
                start_byte,
                end_byte: i as u32,
            });
            continue;
        }

        // Rust char literal `'x'` vs lifetime `'a`
        if spec.rust_char_or_lifetime && b == b'\'' {
            let is_char_lit = if i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                true
            } else if i + 1 < n && bytes[i + 1] == b'\\' {
                let mut p = i + 2;
                let mut found = false;
                while p < n && p <= i + 10 && bytes[p] != b'\n' {
                    if bytes[p] == b'\'' {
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
                i += 1;
                col = col.saturating_add(1);
                while i < n {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < n {
                        i += 2;
                        col = col.saturating_add(2);
                        continue;
                    }
                    i += 1;
                    col = col.saturating_add(1);
                    if c == b'\'' || c == b'\n' {
                        break;
                    }
                }
            } else {
                // Lifetime `'a`
                i += 1;
                col = col.saturating_add(1);
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                    col = col.saturating_add(1);
                }
            }
            continue;
        }

        // Identifier
        if b.is_ascii_alphabetic()
            || b == b'_'
            || (spec.allow_dollar_ident && b == b'$')
            || b >= 0x80
        {
            let start_byte = i as u32;
            let start_line = line;
            let start_col = col;
            let start_i = i;
            while i < n {
                let c = bytes[i];
                if c.is_ascii_alphanumeric()
                    || c == b'_'
                    || (spec.allow_dollar_ident && c == b'$')
                {
                    i += 1;
                    col = col.saturating_add(1);
                } else if c >= 0x80 {
                    if let Some(ch) = src[i..].chars().next()
                        && (ch.is_alphanumeric() || ch == '_')
                    {
                        i += ch.len_utf8();
                        col = col.saturating_add(1);
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if i > start_i {
                tokens.push(Tok {
                    kind: TokKind::Ident(src[start_i..i].to_owned()),
                    line: start_line,
                    col: start_col,
                    end_col: col,
                    start_byte,
                    end_byte: i as u32,
                });
                continue;
            }
        }

        // Numeric literal: skip digits cleanly so we don't emit punctuation noise for numbers.
        if b.is_ascii_digit() {
            while i < n
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || (bytes[i] == b'.' && i + 1 < n && bytes[i + 1].is_ascii_digit()))
            {
                i += 1;
                col = col.saturating_add(1);
            }
            continue;
        }

        // Single-char punctuation
        let ch = src[i..].chars().next().unwrap_or(' ');
        let ch_len = ch.len_utf8();
        let start_byte = i as u32;
        let start_col = col;
        i += ch_len;
        col = col.saturating_add(1);
        tokens.push(Tok {
            kind: TokKind::Punct(ch),
            line,
            col: start_col,
            end_col: col,
            start_byte,
            end_byte: i as u32,
        });
    }

    LexResult { tokens, partial }
}

#[inline]
fn memchr_nl(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
const fn utf8_char_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first < 0xE0 {
        2
    } else if first < 0xF0 {
        3
    } else {
        4
    }
}

// ── Brace-Scoped Structural Scanner (Rust, TS, JS, Go, C, C++) ──────────────

type PendingScope = Option<(Option<usize>, Option<u32>, Option<String>, bool)>;

#[derive(Debug, Clone)]
struct ScopeFrame {
    def_idx: Option<usize>,
    local_id: Option<u32>,
    name: Option<String>,
    is_type_scope: bool, // struct/class/interface/trait/impl
    brace_depth: usize,
}

fn scan_brace_lang(src: &str, spec: &LangSpec, deadline: Instant) -> BlobFragment {
    let lex = lex_spec(src, spec, deadline);
    let tokens = &lex.tokens;
    let mut partial = lex.partial;

    let mut defs: Vec<DefFrag> = Vec::new();
    let mut imports: Vec<ImportFrag> = Vec::new();
    let mut rels: Vec<RelFrag> = Vec::new();
    let mut refs: Vec<RefFrag> = Vec::new();

    // Track `def_positions` `(line, col)` so declarations aren't double-counted as refs.
    let mut def_positions: BTreeSet<(u32, u32)> = BTreeSet::new();
    // Scope stack keyed by brace depth.
    let mut scopes: Vec<ScopeFrame> = Vec::new();
    let mut pending_scope: PendingScope = None;
    let mut brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut next_local_id: u32 = 1;

    // Pass 1: Structural declarations, imports, heritage relations, and body spans.
    let mut i = 0usize;
    let n = tokens.len();
    while i < n {
        if (i & 0xFF) == 0 && Instant::now() >= deadline {
            partial = true;
            break;
        }

        match &tokens[i].kind {
            TokKind::Punct('{') => {
                brace_depth += 1;
                if brace_depth > MAX_NESTING_DEPTH {
                    partial = true;
                }
                if let Some((def_idx, local_id, name, is_type)) = pending_scope.take()
                    && scopes.len() < MAX_NESTING_DEPTH
                {
                    scopes.push(ScopeFrame {
                        def_idx,
                        local_id,
                        name,
                        is_type_scope: is_type,
                        brace_depth,
                    });
                }
                i += 1;
                continue;
            }
            TokKind::Punct('}') => {
                if let Some(popped) = scopes.pop_if(|top| top.brace_depth == brace_depth)
                    && let Some(didx) = popped.def_idx
                    && let Some(def) = defs.get_mut(didx)
                {
                    def.end_line = tokens[i].line;
                    def.end_col = tokens[i].end_col;
                }
                brace_depth = brace_depth.saturating_sub(1);
                pending_scope = None;
                i += 1;
                continue;
            }
            TokKind::Punct('(') => {
                paren_depth += 1;
                i += 1;
                continue;
            }
            TokKind::Punct(')') => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            TokKind::Punct(';') => {
                pending_scope = None;
                i += 1;
                continue;
            }
            _ => {}
        }

        match spec.lang {
            LangId::Rust => {
                if let Some(next_i) = parse_rust_item(
                    tokens,
                    i,
                    brace_depth,
                    paren_depth,
                    &scopes,
                    &mut pending_scope,
                    &mut next_local_id,
                    &mut defs,
                    &mut imports,
                    &mut rels,
                    &mut def_positions,
                ) {
                    i = next_i;
                    continue;
                }
            }
            LangId::TypeScript | LangId::JavaScript => {
                if let Some(next_i) = parse_ts_js_item(
                    tokens,
                    i,
                    brace_depth,
                    paren_depth,
                    spec,
                    &scopes,
                    &mut pending_scope,
                    &mut next_local_id,
                    &mut defs,
                    &mut imports,
                    &mut rels,
                    &mut def_positions,
                ) {
                    i = next_i;
                    continue;
                }
            }
            LangId::Go => {
                if let Some(next_i) = parse_go_item(
                    tokens,
                    i,
                    brace_depth,
                    paren_depth,
                    &scopes,
                    &mut pending_scope,
                    &mut next_local_id,
                    &mut defs,
                    &mut imports,
                    &mut rels,
                    &mut def_positions,
                ) {
                    i = next_i;
                    continue;
                }
            }
            LangId::C | LangId::Cpp => {
                if let Some(next_i) = parse_c_cpp_item(
                    tokens,
                    i,
                    brace_depth,
                    paren_depth,
                    spec,
                    &scopes,
                    &mut pending_scope,
                    &mut next_local_id,
                    &mut defs,
                    &mut imports,
                    &mut rels,
                    &mut def_positions,
                ) {
                    i = next_i;
                    continue;
                }
            }
            _ => {}
        }

        i += 1;
    }

    // Pass 2: Extract scoped references (`calls`, `method calls`, `type refs`) with enclosing def ID.
    let mut line_enclosing: Vec<(u32, u32, u32)> = defs
        .iter()
        .map(|d| (d.start_line, d.end_line, d.local_id))
        .collect();
    // Sort narrower spans last so innermost enclosing definition wins.
    line_enclosing.sort_by_key(|&(s, e, id)| (std::cmp::Reverse(e.saturating_sub(s)), s, id));

    extract_brace_refs(
        tokens,
        spec,
        &def_positions,
        &line_enclosing,
        deadline,
        &mut refs,
        &mut partial,
    );

    BlobFragment {
        schema_ver: BLOB_FRAGMENT_SCHEMA_VER,
        lang: spec.lang,
        parse_status: if partial {
            ParseStatus::PartialRecovery
        } else {
            ParseStatus::Ok
        },
        defs,
        imports,
        rels,
        refs,
        ref_tokens: Vec::new(),
    }
}

fn find_enclosing_def(spans: &[(u32, u32, u32)], line: u32) -> Option<u32> {
    let mut best: Option<u32> = None;
    for &(s, e, id) in spans {
        if line >= s && line <= e {
            best = Some(id);
        }
    }
    best
}

fn current_qpath(scopes: &[ScopeFrame], name: &str) -> Vec<String> {
    let mut q: Vec<String> = scopes
        .iter()
        .filter_map(|s| s.name.clone())
        .collect();
    q.push(name.to_owned());
    q
}

fn current_parent_id(scopes: &[ScopeFrame]) -> Option<u32> {
    scopes.iter().rev().find_map(|s| s.local_id)
}

fn current_in_type_scope(scopes: &[ScopeFrame]) -> bool {
    scopes.last().is_some_and(|s| s.is_type_scope)
}

fn find_sig_end_byte(tokens: &[Tok], start_idx: usize) -> u32 {
    let start_b = tokens[start_idx].start_byte;
    let mut end_b = tokens[start_idx].end_byte;
    let mut j = start_idx;
    while j < tokens.len() && j < start_idx + 64 {
        match tokens[j].kind {
            TokKind::Punct('{') | TokKind::Punct(';') => break,
            _ => {
                end_b = tokens[j].end_byte;
                if end_b.saturating_sub(start_b) >= 240 {
                    break;
                }
            }
        }
        j += 1;
    }
    end_b
}

// ── Rust Item Parser ────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn parse_rust_item(
    tokens: &[Tok],
    i: usize,
    _brace_depth: usize,
    paren_depth: usize,
    scopes: &[ScopeFrame],
    pending_scope: &mut PendingScope,
    next_local_id: &mut u32,
    defs: &mut Vec<DefFrag>,
    imports: &mut Vec<ImportFrag>,
    rels: &mut Vec<RelFrag>,
    def_positions: &mut BTreeSet<(u32, u32)>,
) -> Option<usize> {
    let TokKind::Ident(ref kw) = tokens[i].kind else {
        return None;
    };

    // Detect `use ...;` / `pub use ...;`
    if kw == "use" && paren_depth == 0 {
        let vis = rust_preceding_visibility(tokens, i);
        let is_reexport = matches!(vis, Visibility::Public | Visibility::Package);
        let (parsed, next_i) = parse_rust_use(tokens, i, is_reexport);
        imports.extend(parsed);
        return Some(next_i);
    }

    // `impl [Trait for] Type`
    if kw == "impl" && paren_depth == 0 {
        let (trait_expr, type_name, next_i) = parse_rust_impl_header(tokens, i);
        if let Some(ref tname) = type_name {
            // If we have a `DefFrag` for this struct/enum in the same file, attach `Implements` rel.
            if let Some(ref trait_name) = trait_expr {
                let from_id = defs
                    .iter()
                    .find(|d| d.name == *tname)
                    .map(|d| d.local_id)
                    .unwrap_or(0);
                rels.push(RelFrag {
                    from_local_id: from_id,
                    edge_kind: EdgeKind::Implements,
                    target_expr: trait_name.clone(),
                    line: tokens[i].line,
                });
            }
            let parent_def_id = defs.iter().find(|d| d.name == *tname).map(|d| d.local_id);
            *pending_scope = Some((None, parent_def_id, Some(tname.clone()), true));
        } else {
            *pending_scope = Some((None, None, None, true));
        }
        return Some(next_i);
    }

    // `macro_rules! name`
    if kw == "macro_rules"
        && i + 2 < tokens.len()
        && matches!(tokens[i + 1].kind, TokKind::Punct('!'))
        && let TokKind::Ident(ref name) = tokens[i + 2].kind
    {
        let vis = rust_preceding_visibility(tokens, i);
        let lid = alloc_id(next_local_id);
        let def_tok = &tokens[i + 2];
        let sig_start = rust_decl_start_byte(tokens, i);
        let sig_end = find_sig_end_byte(tokens, i);
        def_positions.insert((def_tok.line, def_tok.col));
        let idx = defs.len();
        defs.push(DefFrag {
            local_id: lid,
            name: name.clone(),
            qpath: current_qpath(scopes, name),
            kind: SymbolKind::Macro,
            vis,
            start_line: def_tok.line,
            start_col: def_tok.col,
            end_line: def_tok.line,
            end_col: def_tok.end_col,
            sig_start_byte: sig_start,
            sig_end_byte: sig_end,
            parent_local_id: current_parent_id(scopes),
        });
        *pending_scope = Some((Some(idx), Some(lid), Some(name.clone()), false));
        return Some(i + 3);
    }

    let (sym_kind, is_type_scope) = match kw.as_str() {
        "fn" => (
            if current_in_type_scope(scopes) {
                SymbolKind::Method
            } else {
                SymbolKind::Function
            },
            false,
        ),
        "struct" => (SymbolKind::Struct, true),
        "enum" => (SymbolKind::Enum, true),
        "trait" => (SymbolKind::Trait, true),
        "type" => (SymbolKind::TypeAlias, false),
        "const" | "static" => {
            // Avoid `const fn` where `fn` handles the declaration.
            if i + 1 < tokens.len()
                && matches!(&tokens[i + 1].kind, TokKind::Ident(s) if s == "fn" || s == "unsafe")
            {
                return None;
            }
            (SymbolKind::Constant, false)
        }
        "mod" => (SymbolKind::Module, false),
        _ => return None,
    };

    if paren_depth > 0 {
        return None;
    }

    if i + 1 < tokens.len()
        && let TokKind::Ident(ref name) = tokens[i + 1].kind
        && !is_kw(&RUST_SPEC, name)
    {
        let vis = rust_preceding_visibility(tokens, i);
        let def_tok = &tokens[i + 1];
        let lid = alloc_id(next_local_id);
        let sig_start = rust_decl_start_byte(tokens, i);
        let sig_end = find_sig_end_byte(tokens, i);
        def_positions.insert((def_tok.line, def_tok.col));
        let idx = defs.len();
        defs.push(DefFrag {
            local_id: lid,
            name: name.clone(),
            qpath: current_qpath(scopes, name),
            kind: sym_kind,
            vis,
            start_line: def_tok.line,
            start_col: def_tok.col,
            end_line: def_tok.line,
            end_col: def_tok.end_col,
            sig_start_byte: sig_start,
            sig_end_byte: sig_end,
            parent_local_id: current_parent_id(scopes),
        });

        // `mod foo;` (external module file import) vs `mod foo { ... }`
        if sym_kind == SymbolKind::Module
            && i + 2 < tokens.len()
            && matches!(tokens[i + 2].kind, TokKind::Punct(';'))
        {
            imports.push(ImportFrag {
                raw_spec: name.clone(),
                import_kind: ImportKind::Relative,
                items: vec![ImportItem {
                    orig: name.clone(),
                    alias: None,
                    is_glob: false,
                    is_type_only: false,
                }],
                line: def_tok.line,
            });
            return Some(i + 3);
        }

        // `trait Foo: Bar + Baz` supertrait relations
        if sym_kind == SymbolKind::Trait {
            extract_rust_supertraits(tokens, i + 2, lid, rels);
        }

        *pending_scope = Some((Some(idx), Some(lid), Some(name.clone()), is_type_scope));
        return Some(i + 2);
    }

    None
}

fn rust_decl_start_byte(tokens: &[Tok], kw_idx: usize) -> u32 {
    let mut start = kw_idx;
    let mut k = kw_idx;
    while k > 0 {
        k -= 1;
        match &tokens[k].kind {
            TokKind::Ident(s)
                if matches!(
                    s.as_str(),
                    "pub" | "async" | "unsafe" | "const" | "extern" | "default" | "crate" | "super"
                ) =>
            {
                start = k;
            }
            TokKind::Str(_)
                if k > 0 && matches!(&tokens[k - 1].kind, TokKind::Ident(s) if s == "extern") =>
            {
                start = k - 1;
            }
            TokKind::Punct(')') => {
                // Skip `pub(crate)` / `pub(super)` / `pub(in ...)`
                let mut p = k;
                let mut depth = 1usize;
                while p > 0 && depth > 0 {
                    p -= 1;
                    match tokens[p].kind {
                        TokKind::Punct(')') => depth += 1,
                        TokKind::Punct('(') => depth -= 1,
                        _ => {}
                    }
                }
                if p > 0 && matches!(&tokens[p - 1].kind, TokKind::Ident(s) if s == "pub") {
                    k = p;
                    start = p - 1;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    tokens[start].start_byte
}

fn rust_preceding_visibility(tokens: &[Tok], kw_idx: usize) -> Visibility {
    let mut k = kw_idx;
    while k > 0 {
        k -= 1;
        match &tokens[k].kind {
            TokKind::Ident(s)
                if matches!(s.as_str(), "async" | "unsafe" | "const" | "extern" | "default") =>
            {
                continue;
            }
            TokKind::Str(_)
                if k > 0 && matches!(&tokens[k - 1].kind, TokKind::Ident(s) if s == "extern") =>
            {
                k -= 1;
                continue;
            }
            TokKind::Ident(s) if s == "pub" => return Visibility::Public,
            TokKind::Punct(')') => {
                let mut p = k;
                let mut depth = 1usize;
                while p > 0 && depth > 0 {
                    p -= 1;
                    match tokens[p].kind {
                        TokKind::Punct(')') => depth += 1,
                        TokKind::Punct('(') => depth -= 1,
                        _ => {}
                    }
                }
                if p > 0 && matches!(&tokens[p - 1].kind, TokKind::Ident(s) if s == "pub") {
                    let inner = tokens.get(p + 1).and_then(|t| match &t.kind {
                        TokKind::Ident(s) => Some(s.as_str()),
                        _ => None,
                    });
                    return match inner {
                        Some("crate") => Visibility::Package,
                        Some("super" | "self" | "in") => Visibility::Module,
                        _ => Visibility::Public,
                    };
                }
                return Visibility::Private;
            }
            _ => return Visibility::Private,
        }
    }
    Visibility::Private
}

fn parse_rust_impl_header(tokens: &[Tok], impl_idx: usize) -> (Option<String>, Option<String>, usize) {
    let mut j = impl_idx + 1;
    // Skip optional generics `impl<T: Foo>`
    if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('<')) {
        j = skip_angle_brackets(tokens, j);
    }
    let mut before_for: Vec<String> = Vec::new();
    let mut after_for: Vec<String> = Vec::new();
    let mut saw_for = false;
    let mut angle = 0usize;
    let mut paren = 0usize;

    while j < tokens.len() {
        match &tokens[j].kind {
            TokKind::Punct('{') | TokKind::Punct(';') if angle == 0 && paren == 0 => break,
            TokKind::Ident(s) if s == "where" && angle == 0 && paren == 0 => {
                // Skip to `{` or `;`
                while j < tokens.len()
                    && !matches!(tokens[j].kind, TokKind::Punct('{') | TokKind::Punct(';'))
                {
                    j += 1;
                }
                break;
            }
            TokKind::Punct('<') => angle += 1,
            TokKind::Punct('>') => angle = angle.saturating_sub(1),
            TokKind::Punct('(') => paren += 1,
            TokKind::Punct(')') => paren = paren.saturating_sub(1),
            TokKind::Ident(s) if s == "for" && angle == 0 && paren == 0 => {
                saw_for = true;
            }
            TokKind::Ident(s) if angle == 0 && paren == 0 && !matches!(s.as_str(), "dyn" | "mut" | "const") => {
                if saw_for {
                    after_for.push(s.clone());
                } else {
                    before_for.push(s.clone());
                }
            }
            _ => {}
        }
        j += 1;
    }

    if saw_for {
        let trait_expr = if before_for.is_empty() {
            None
        } else {
            Some(before_for.join("::"))
        };
        let type_name = after_for.last().cloned();
        (trait_expr, type_name, j)
    } else {
        (None, before_for.last().cloned(), j)
    }
}

fn extract_rust_supertraits(
    tokens: &[Tok],
    start: usize,
    from_local_id: u32,
    rels: &mut Vec<RelFrag>,
) {
    let mut j = start;
    if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('<')) {
        j = skip_angle_brackets(tokens, j);
    }
    if j >= tokens.len() || !matches!(tokens[j].kind, TokKind::Punct(':')) {
        return;
    }
    j += 1;
    let mut cur = Vec::new();
    let mut angle = 0usize;
    while j < tokens.len() {
        match &tokens[j].kind {
            TokKind::Punct('{') | TokKind::Punct(';') if angle == 0 => break,
            TokKind::Ident(s) if s == "where" && angle == 0 => break,
            TokKind::Punct('<') => angle += 1,
            TokKind::Punct('>') => angle = angle.saturating_sub(1),
            TokKind::Punct('+') if angle == 0 => {
                if !cur.is_empty() {
                    rels.push(RelFrag {
                        from_local_id,
                        edge_kind: EdgeKind::Extends,
                        target_expr: cur.join("::"),
                        line: tokens[j].line,
                    });
                    cur.clear();
                }
            }
            TokKind::Ident(s) if angle == 0 && !is_kw(&RUST_SPEC, s) => {
                cur.push(s.clone());
            }
            _ => {}
        }
        j += 1;
    }
    if !cur.is_empty() {
        rels.push(RelFrag {
            from_local_id,
            edge_kind: EdgeKind::Extends,
            target_expr: cur.join("::"),
            line: tokens[start.min(tokens.len().saturating_sub(1))].line,
        });
    }
}

fn parse_rust_use(tokens: &[Tok], use_idx: usize, is_reexport: bool) -> (Vec<ImportFrag>, usize) {
    let line = tokens[use_idx].line;
    let j = use_idx + 1;
    let mut end = j;
    while end < tokens.len() && !matches!(tokens[end].kind, TokKind::Punct(';')) {
        end += 1;
    }
    let slice = &tokens[j..end];
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    let mut pos = 0usize;
    parse_rust_use_tree(slice, &mut pos, &mut prefix, line, is_reexport, &mut out);
    let next_i = if end < tokens.len() { end + 1 } else { end };
    (out, next_i)
}

fn parse_rust_use_tree(
    slice: &[Tok],
    pos: &mut usize,
    prefix: &mut Vec<String>,
    line: u32,
    is_reexport: bool,
    out: &mut Vec<ImportFrag>,
) {
    let base_len = prefix.len();
    while *pos < slice.len() {
        match &slice[*pos].kind {
            TokKind::Punct(':') => {
                *pos += 1;
            }
            TokKind::Punct('*') => {
                *pos += 1;
                let spec = prefix.join("::");
                let kind = classify_rust_import_kind(&spec, is_reexport);
                out.push(ImportFrag {
                    raw_spec: spec,
                    import_kind: kind,
                    items: vec![ImportItem {
                        orig: "*".to_owned(),
                        alias: None,
                        is_glob: true,
                        is_type_only: false,
                    }],
                    line,
                });
                break;
            }
            TokKind::Punct('{') => {
                *pos += 1;
                let mut grouped_items: Vec<ImportItem> = Vec::new();
                while *pos < slice.len() {
                    if matches!(slice[*pos].kind, TokKind::Punct('}')) {
                        *pos += 1;
                        break;
                    }
                    if matches!(slice[*pos].kind, TokKind::Punct(',')) {
                        *pos += 1;
                        continue;
                    }
                    // Look ahead to see if this branch is simple `ident [as alias]` or nested `a::b` / `a::{...}`
                    let is_simple_leaf = match slice.get(*pos) {
                        Some(Tok {
                            kind: TokKind::Ident(_) | TokKind::Punct('*'),
                            ..
                        }) => !matches!(
                            slice.get(*pos + 1),
                            Some(Tok {
                                kind: TokKind::Punct(':'),
                                ..
                            })
                        ),
                        _ => false,
                    };
                    if is_simple_leaf {
                        if matches!(slice[*pos].kind, TokKind::Punct('*')) {
                            *pos += 1;
                            grouped_items.push(ImportItem {
                                orig: "*".to_owned(),
                                alias: None,
                                is_glob: true,
                                is_type_only: false,
                            });
                        } else if let TokKind::Ident(ref orig) = slice[*pos].kind {
                            let orig_s = orig.clone();
                            *pos += 1;
                            let alias = if *pos + 1 < slice.len()
                                && matches!(&slice[*pos].kind, TokKind::Ident(k) if k == "as")
                                && let TokKind::Ident(ref al) = slice[*pos + 1].kind
                            {
                                *pos += 2;
                                Some(al.clone())
                            } else {
                                None
                            };
                            grouped_items.push(ImportItem {
                                orig: orig_s,
                                alias,
                                is_glob: false,
                                is_type_only: false,
                            });
                        }
                    } else {
                        parse_rust_use_tree(slice, pos, prefix, line, is_reexport, out);
                    }
                }
                if !grouped_items.is_empty() {
                    let spec = prefix.join("::");
                    let kind = classify_rust_import_kind(&spec, is_reexport);
                    out.push(ImportFrag {
                        raw_spec: spec,
                        import_kind: kind,
                        items: grouped_items,
                        line,
                    });
                }
                break;
            }
            TokKind::Ident(s) => {
                prefix.push(s.clone());
                *pos += 1;
                // Check if followed by `::`
                if *pos + 1 < slice.len()
                    && matches!(slice[*pos].kind, TokKind::Punct(':'))
                    && matches!(slice[*pos + 1].kind, TokKind::Punct(':'))
                {
                    *pos += 2;
                    continue;
                }
                // Check optional `as alias`
                let alias = if *pos + 1 < slice.len()
                    && matches!(&slice[*pos].kind, TokKind::Ident(k) if k == "as")
                    && let TokKind::Ident(ref al) = slice[*pos + 1].kind
                {
                    *pos += 2;
                    Some(al.clone())
                } else {
                    None
                };
                if let Some(leaf) = prefix.last().cloned() {
                    let mod_path = if prefix.len() > 1 {
                        prefix[..prefix.len() - 1].join("::")
                    } else {
                        leaf.clone()
                    };
                    let kind = classify_rust_import_kind(&prefix.join("::"), is_reexport);
                    out.push(ImportFrag {
                        raw_spec: mod_path,
                        import_kind: kind,
                        items: vec![ImportItem {
                            orig: leaf,
                            alias,
                            is_glob: false,
                            is_type_only: false,
                        }],
                        line,
                    });
                }
                break;
            }
            TokKind::Punct(',') | TokKind::Punct('}') => break,
            _ => {
                *pos += 1;
            }
        }
    }
    prefix.truncate(base_len);
}

fn classify_rust_import_kind(spec: &str, is_reexport: bool) -> ImportKind {
    if is_reexport {
        return ImportKind::Reexport;
    }
    let first = spec.split("::").next().unwrap_or(spec);
    match first {
        "crate" | "super" | "self" => ImportKind::Relative,
        "std" | "core" | "alloc" | "proc_macro" | "test" => ImportKind::Stdlib,
        _ => ImportKind::PackageOrExternal,
    }
}

fn skip_angle_brackets(tokens: &[Tok], start: usize) -> usize {
    let mut j = start;
    let mut depth = 0usize;
    while j < tokens.len() {
        match tokens[j].kind {
            TokKind::Punct('<') => depth += 1,
            TokKind::Punct('>') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j + 1;
                }
            }
            TokKind::Punct('{') | TokKind::Punct(';') => return j,
            _ => {}
        }
        j += 1;
    }
    j
}

// ── TypeScript / JavaScript Item Parser ─────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn parse_ts_js_item(
    tokens: &[Tok],
    i: usize,
    brace_depth: usize,
    paren_depth: usize,
    spec: &LangSpec,
    scopes: &[ScopeFrame],
    pending_scope: &mut PendingScope,
    next_local_id: &mut u32,
    defs: &mut Vec<DefFrag>,
    imports: &mut Vec<ImportFrag>,
    rels: &mut Vec<RelFrag>,
    def_positions: &mut BTreeSet<(u32, u32)>,
) -> Option<usize> {
    let TokKind::Ident(ref kw) = tokens[i].kind else {
        return None;
    };

    // `import ... from 'spec'` or `import 'spec'`
    if kw == "import" && brace_depth == 0 && paren_depth == 0 {
        let (imp_opt, next_i) = parse_ts_import(tokens, i, false);
        if let Some(imp) = imp_opt {
            imports.push(imp);
        }
        return Some(next_i);
    }

    // `export { ... } from 'spec'` / `export * from 'spec'` (barrel re-export!)
    if kw == "export" && brace_depth == 0 && paren_depth == 0 {
        if let Some(next_tok) = tokens.get(i + 1)
            && (matches!(next_tok.kind, TokKind::Punct('*') | TokKind::Punct('{'))
                || (matches!(&next_tok.kind, TokKind::Ident(s) if s == "type")
                    && matches!(
                        tokens.get(i + 2).map(|t| &t.kind),
                        Some(TokKind::Punct('*') | TokKind::Punct('{'))
                    )))
        {
            let (imp_opt, next_i) = parse_ts_import(tokens, i, true);
            if let Some(imp) = imp_opt {
                imports.push(imp);
            }
            return Some(next_i);
        }
        return None;
    }

    let (sym_kind_opt, is_type_scope) = match kw.as_str() {
        "function" => (Some(SymbolKind::Function), false),
        "class" => (Some(SymbolKind::Class), true),
        "interface" => (Some(SymbolKind::Interface), true),
        "type" if paren_depth == 0 => (Some(SymbolKind::TypeAlias), false),
        "enum" => (Some(SymbolKind::Enum), true),
        "namespace" | "module" => (Some(SymbolKind::Module), false),
        "const" if brace_depth == 0 && paren_depth == 0 => (Some(SymbolKind::Constant), false),
        "let" | "var" if brace_depth == 0 && paren_depth == 0 => {
            (Some(SymbolKind::Variable), false)
        }
        _ => (None, false),
    };

    if let Some(mut sym_kind) = sym_kind_opt {
        let target_idx = if kw == "function"
            && i + 2 < tokens.len()
            && matches!(tokens[i + 1].kind, TokKind::Punct('*'))
        {
            i + 2
        } else {
            i + 1
        };
        if target_idx < tokens.len()
            && let TokKind::Ident(ref name) = tokens[target_idx].kind
            && !is_kw(spec, name)
        {
            // Detect `const foo = (...) =>` arrow function definitions.
            if sym_kind == SymbolKind::Constant && looks_like_ts_arrow_fn(tokens, target_idx + 1) {
                sym_kind = SymbolKind::Function;
            }
            let vis = ts_preceding_visibility(tokens, i);
            let def_tok = &tokens[target_idx];
            let lid = alloc_id(next_local_id);
            let sig_start = ts_decl_start_byte(tokens, i);
            let sig_end = find_sig_end_byte(tokens, i);
            def_positions.insert((def_tok.line, def_tok.col));
            let idx = defs.len();
            defs.push(DefFrag {
                local_id: lid,
                name: name.clone(),
                qpath: current_qpath(scopes, name),
                kind: sym_kind,
                vis,
                start_line: def_tok.line,
                start_col: def_tok.col,
                end_line: def_tok.line,
                end_col: def_tok.end_col,
                sig_start_byte: sig_start,
                sig_end_byte: sig_end,
                parent_local_id: current_parent_id(scopes),
            });

            if matches!(sym_kind, SymbolKind::Class | SymbolKind::Interface) {
                extract_ts_heritage(tokens, target_idx + 1, lid, rels);
            }
            if matches!(
                sym_kind,
                SymbolKind::Function
                    | SymbolKind::Class
                    | SymbolKind::Interface
                    | SymbolKind::Enum
                    | SymbolKind::Module
            ) {
                *pending_scope = Some((Some(idx), Some(lid), Some(name.clone()), is_type_scope));
            }
            return Some(target_idx + 1);
        }
    }

    // Class / interface method declaration inside a type scope
    if current_in_type_scope(scopes)
        && paren_depth == 0
        && !is_kw(spec, kw)
        && kw != "constructor"
        && i + 1 < tokens.len()
        && matches!(tokens[i + 1].kind, TokKind::Punct('(' | '<'))
        && (i == 0 || !matches!(tokens[i - 1].kind, TokKind::Punct('.')))
    {
        let vis = ts_preceding_visibility(tokens, i);
        let def_tok = &tokens[i];
        let lid = alloc_id(next_local_id);
        let sig_start = ts_decl_start_byte(tokens, i);
        let sig_end = find_sig_end_byte(tokens, i);
        def_positions.insert((def_tok.line, def_tok.col));
        let idx = defs.len();
        defs.push(DefFrag {
            local_id: lid,
            name: kw.clone(),
            qpath: current_qpath(scopes, kw),
            kind: SymbolKind::Method,
            vis,
            start_line: def_tok.line,
            start_col: def_tok.col,
            end_line: def_tok.line,
            end_col: def_tok.end_col,
            sig_start_byte: sig_start,
            sig_end_byte: sig_end,
            parent_local_id: current_parent_id(scopes),
        });
        *pending_scope = Some((Some(idx), Some(lid), Some(kw.clone()), false));
        return Some(i + 1);
    }

    None
}

fn looks_like_ts_arrow_fn(tokens: &[Tok], start: usize) -> bool {
    let mut j = start;
    let limit = (start + 32).min(tokens.len());
    while j + 1 < limit {
        if matches!(tokens[j].kind, TokKind::Punct(';')) {
            return false;
        }
        if matches!(tokens[j].kind, TokKind::Punct('='))
            && matches!(tokens[j + 1].kind, TokKind::Punct('>'))
        {
            return true;
        }
        j += 1;
    }
    false
}

fn ts_decl_start_byte(tokens: &[Tok], kw_idx: usize) -> u32 {
    let mut start = kw_idx;
    let mut k = kw_idx;
    while k > 0 {
        k -= 1;
        match &tokens[k].kind {
            TokKind::Ident(s)
                if matches!(
                    s.as_str(),
                    "export"
                        | "default"
                        | "declare"
                        | "async"
                        | "abstract"
                        | "public"
                        | "private"
                        | "protected"
                        | "static"
                        | "readonly"
                ) =>
            {
                start = k;
            }
            _ => break,
        }
    }
    tokens[start].start_byte
}

fn ts_preceding_visibility(tokens: &[Tok], kw_idx: usize) -> Visibility {
    let mut k = kw_idx;
    while k > 0 {
        k -= 1;
        match &tokens[k].kind {
            TokKind::Ident(s) if s == "export" || s == "public" => return Visibility::Public,
            TokKind::Ident(s) if s == "protected" => return Visibility::Package,
            TokKind::Ident(s) if s == "private" => return Visibility::Private,
            TokKind::Ident(s)
                if matches!(
                    s.as_str(),
                    "default" | "declare" | "async" | "abstract" | "static" | "readonly"
                ) =>
            {
                continue;
            }
            _ => break,
        }
    }
    Visibility::Private
}

fn extract_ts_heritage(tokens: &[Tok], start: usize, from_local_id: u32, rels: &mut Vec<RelFrag>) {
    let mut j = start;
    if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('<')) {
        j = skip_angle_brackets(tokens, j);
    }
    let mut mode: Option<EdgeKind> = None;
    let mut angle = 0usize;
    while j < tokens.len() {
        match &tokens[j].kind {
            TokKind::Punct('{') | TokKind::Punct(';') if angle == 0 => break,
            TokKind::Punct('<') => angle += 1,
            TokKind::Punct('>') => angle = angle.saturating_sub(1),
            TokKind::Ident(s) if s == "extends" && angle == 0 => {
                mode = Some(EdgeKind::Extends);
            }
            TokKind::Ident(s) if s == "implements" && angle == 0 => {
                mode = Some(EdgeKind::Implements);
            }
            TokKind::Ident(s) if angle == 0 => {
                if let Some(ek) = mode {
                    rels.push(RelFrag {
                        from_local_id,
                        edge_kind: ek,
                        target_expr: s.clone(),
                        line: tokens[j].line,
                    });
                }
            }
            _ => {}
        }
        j += 1;
    }
}

fn parse_ts_import(tokens: &[Tok], start: usize, is_reexport: bool) -> (Option<ImportFrag>, usize) {
    let line = tokens[start].line;
    let mut j = start + 1;
    let mut is_type_only = false;
    let mut items: Vec<ImportItem> = Vec::new();
    let mut raw_spec: Option<String> = None;

    if j < tokens.len() && matches!(&tokens[j].kind, TokKind::Ident(s) if s == "type") {
        is_type_only = true;
        j += 1;
    }

    // Side-effect import: `import './polyfill'`
    if j < tokens.len()
        && let TokKind::Str(ref s) = tokens[j].kind
    {
        let kind = classify_ts_import_kind(s, is_reexport);
        return (
            Some(ImportFrag {
                raw_spec: s.clone(),
                import_kind: kind,
                items,
                line,
            }),
            j + 1,
        );
    }

    while j < tokens.len() {
        match &tokens[j].kind {
            TokKind::Punct(';') => {
                j += 1;
                break;
            }
            TokKind::Punct('*') => {
                j += 1;
                let alias = if j + 1 < tokens.len()
                    && matches!(&tokens[j].kind, TokKind::Ident(k) if k == "as")
                    && let TokKind::Ident(ref al) = tokens[j + 1].kind
                {
                    j += 2;
                    Some(al.clone())
                } else {
                    None
                };
                items.push(ImportItem {
                    orig: "*".to_owned(),
                    alias,
                    is_glob: true,
                    is_type_only,
                });
            }
            TokKind::Punct('{') => {
                j += 1;
                while j < tokens.len() && !matches!(tokens[j].kind, TokKind::Punct('}')) {
                    if matches!(tokens[j].kind, TokKind::Punct(',')) {
                        j += 1;
                        continue;
                    }
                    let mut item_type = is_type_only;
                    if matches!(&tokens[j].kind, TokKind::Ident(s) if s == "type")
                        && matches!(tokens.get(j + 1).map(|t| &t.kind), Some(TokKind::Ident(_)))
                    {
                        item_type = true;
                        j += 1;
                    }
                    if let TokKind::Ident(ref orig) = tokens[j].kind {
                        let orig_s = orig.clone();
                        j += 1;
                        let alias = if j + 1 < tokens.len()
                            && matches!(&tokens[j].kind, TokKind::Ident(k) if k == "as")
                            && let TokKind::Ident(ref al) = tokens[j + 1].kind
                        {
                            j += 2;
                            Some(al.clone())
                        } else {
                            None
                        };
                        items.push(ImportItem {
                            orig: orig_s,
                            alias,
                            is_glob: false,
                            is_type_only: item_type,
                        });
                    } else {
                        j += 1;
                    }
                }
                if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('}')) {
                    j += 1;
                }
            }
            TokKind::Ident(s) if s == "from" => {
                j += 1;
                if j < tokens.len()
                    && let TokKind::Str(ref sp) = tokens[j].kind
                {
                    raw_spec = Some(sp.clone());
                    j += 1;
                }
                if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct(';')) {
                    j += 1;
                }
                break;
            }
            TokKind::Ident(s) => {
                // Default import identifier `import Foo from './foo'`
                if s != "as" {
                    items.push(ImportItem {
                        orig: "default".to_owned(),
                        alias: Some(s.clone()),
                        is_glob: false,
                        is_type_only,
                    });
                }
                j += 1;
            }
            TokKind::Punct(',') => {
                j += 1;
            }
            _ => {
                // Stop if we crossed onto another top-level declaration without semicolon
                if tokens[j].line > line && raw_spec.is_none() {
                    break;
                }
                j += 1;
            }
        }
    }

    let imp = raw_spec.map(|sp| ImportFrag {
        import_kind: classify_ts_import_kind(&sp, is_reexport),
        raw_spec: sp,
        items,
        line,
    });
    (imp, j)
}

fn classify_ts_import_kind(spec: &str, is_reexport: bool) -> ImportKind {
    if is_reexport {
        return ImportKind::Reexport;
    }
    if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
        ImportKind::Relative
    } else if spec.starts_with("node:") {
        ImportKind::Stdlib
    } else {
        ImportKind::PackageOrExternal
    }
}

// ── Go Item Parser ──────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn parse_go_item(
    tokens: &[Tok],
    i: usize,
    brace_depth: usize,
    paren_depth: usize,
    scopes: &[ScopeFrame],
    pending_scope: &mut PendingScope,
    next_local_id: &mut u32,
    defs: &mut Vec<DefFrag>,
    imports: &mut Vec<ImportFrag>,
    _rels: &mut Vec<RelFrag>,
    def_positions: &mut BTreeSet<(u32, u32)>,
) -> Option<usize> {
    let TokKind::Ident(ref kw) = tokens[i].kind else {
        return None;
    };

    if kw == "import" && brace_depth == 0 && paren_depth == 0 {
        let mut j = i + 1;
        if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('(')) {
            j += 1;
            while j < tokens.len() && !matches!(tokens[j].kind, TokKind::Punct(')')) {
                let mut alias = None;
                if let TokKind::Ident(ref al) = tokens[j].kind {
                    alias = Some(al.clone());
                    j += 1;
                } else if matches!(tokens[j].kind, TokKind::Punct('.')) {
                    alias = Some(".".to_owned());
                    j += 1;
                }
                if j < tokens.len()
                    && let TokKind::Str(ref sp) = tokens[j].kind
                {
                    imports.push(make_go_import(sp, alias, tokens[j].line));
                    j += 1;
                } else {
                    j += 1;
                }
            }
            if j < tokens.len() {
                j += 1;
            }
            return Some(j);
        }
        let mut alias = None;
        if j < tokens.len()
            && let TokKind::Ident(ref al) = tokens[j].kind
        {
            alias = Some(al.clone());
            j += 1;
        }
        if j < tokens.len()
            && let TokKind::Str(ref sp) = tokens[j].kind
        {
            imports.push(make_go_import(sp, alias, tokens[j].line));
            return Some(j + 1);
        }
        return Some(j);
    }

    if kw == "func" && brace_depth == 0 && paren_depth == 0 {
        let mut j = i + 1;
        let mut recv_type: Option<String> = None;
        // Method receiver `func (r *Server) Serve(...)`
        if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('(')) {
            let mut p = 1usize;
            j += 1;
            while j < tokens.len() && p > 0 {
                match &tokens[j].kind {
                    TokKind::Punct('(') => p += 1,
                    TokKind::Punct(')') => p -= 1,
                    TokKind::Ident(s) => recv_type = Some(s.clone()),
                    _ => {}
                }
                j += 1;
            }
        }
        if j < tokens.len()
            && let TokKind::Ident(ref name) = tokens[j].kind
            && !is_kw(&GO_SPEC, name)
        {
            let lid = alloc_id(next_local_id);
            let kind = if recv_type.is_some() {
                SymbolKind::Method
            } else {
                SymbolKind::Function
            };
            let mut qpath = Vec::new();
            if let Some(ref rt) = recv_type {
                qpath.push(rt.clone());
            }
            qpath.push(name.clone());
            let vis = go_visibility(name);
            let def_tok = &tokens[j];
            let sig_start = tokens[i].start_byte;
            let sig_end = find_sig_end_byte(tokens, i);
            def_positions.insert((def_tok.line, def_tok.col));
            let idx = defs.len();
            defs.push(DefFrag {
                local_id: lid,
                name: name.clone(),
                qpath,
                kind,
                vis,
                start_line: def_tok.line,
                start_col: def_tok.col,
                end_line: def_tok.line,
                end_col: def_tok.end_col,
                sig_start_byte: sig_start,
                sig_end_byte: sig_end,
                parent_local_id: None,
            });
            *pending_scope = Some((Some(idx), Some(lid), Some(name.clone()), false));
            return Some(j + 1);
        }
    }

    if kw == "type" && brace_depth == 0 && paren_depth == 0
        && i + 1 < tokens.len()
        && let TokKind::Ident(ref name) = tokens[i + 1].kind
        && !is_kw(&GO_SPEC, name)
    {
        let next_kw = tokens.get(i + 2).and_then(|t| match &t.kind {
            TokKind::Ident(s) => Some(s.as_str()),
            _ => None,
        });
        let (kind, is_type) = match next_kw {
            Some("struct") => (SymbolKind::Struct, true),
            Some("interface") => (SymbolKind::Interface, true),
            _ => (SymbolKind::TypeAlias, false),
        };
        let lid = alloc_id(next_local_id);
        let def_tok = &tokens[i + 1];
        def_positions.insert((def_tok.line, def_tok.col));
        let idx = defs.len();
        defs.push(DefFrag {
            local_id: lid,
            name: name.clone(),
            qpath: current_qpath(scopes, name),
            kind,
            vis: go_visibility(name),
            start_line: def_tok.line,
            start_col: def_tok.col,
            end_line: def_tok.line,
            end_col: def_tok.end_col,
            sig_start_byte: tokens[i].start_byte,
            sig_end_byte: find_sig_end_byte(tokens, i),
            parent_local_id: None,
        });
        if is_type {
            *pending_scope = Some((Some(idx), Some(lid), Some(name.clone()), true));
        }
        return Some(i + 2);
    }

    if matches!(kw.as_str(), "const" | "var")
        && brace_depth == 0
        && paren_depth == 0
        && i + 1 < tokens.len()
        && let TokKind::Ident(ref name) = tokens[i + 1].kind
        && !is_kw(&GO_SPEC, name)
    {
        let lid = alloc_id(next_local_id);
        let def_tok = &tokens[i + 1];
        def_positions.insert((def_tok.line, def_tok.col));
        defs.push(DefFrag {
            local_id: lid,
            name: name.clone(),
            qpath: vec![name.clone()],
            kind: if kw == "const" {
                SymbolKind::Constant
            } else {
                SymbolKind::Variable
            },
            vis: go_visibility(name),
            start_line: def_tok.line,
            start_col: def_tok.col,
            end_line: def_tok.line,
            end_col: def_tok.end_col,
            sig_start_byte: tokens[i].start_byte,
            sig_end_byte: find_sig_end_byte(tokens, i),
            parent_local_id: None,
        });
        return Some(i + 2);
    }

    None
}

fn go_visibility(name: &str) -> Visibility {
    if name.chars().next().is_some_and(char::is_uppercase) {
        Visibility::Public
    } else {
        Visibility::Package
    }
}

fn make_go_import(spec: &str, alias: Option<String>, line: u32) -> ImportFrag {
    let last_seg = spec.rsplit('/').next().unwrap_or(spec).to_owned();
    let kind = if !spec.contains('.') {
        ImportKind::Stdlib
    } else {
        ImportKind::PackageOrExternal
    };
    ImportFrag {
        raw_spec: spec.to_owned(),
        import_kind: kind,
        items: vec![ImportItem {
            orig: last_seg,
            alias,
            is_glob: false,
            is_type_only: false,
        }],
        line,
    }
}

// ── C / C++ Item Parser ─────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn parse_c_cpp_item(
    tokens: &[Tok],
    i: usize,
    brace_depth: usize,
    paren_depth: usize,
    spec: &LangSpec,
    scopes: &[ScopeFrame],
    pending_scope: &mut PendingScope,
    next_local_id: &mut u32,
    defs: &mut Vec<DefFrag>,
    imports: &mut Vec<ImportFrag>,
    rels: &mut Vec<RelFrag>,
    def_positions: &mut BTreeSet<(u32, u32)>,
) -> Option<usize> {
    // Preprocessor directives: `#include "..."`, `#include <...>`, `#define NAME`
    if matches!(tokens[i].kind, TokKind::Punct('#')) && i + 1 < tokens.len() {
        if let TokKind::Ident(ref dir) = tokens[i + 1].kind {
            if dir == "include" && i + 2 < tokens.len() {
                match &tokens[i + 2].kind {
                    TokKind::Str(sp) => {
                        imports.push(ImportFrag {
                            raw_spec: sp.clone(),
                            import_kind: ImportKind::Relative,
                            items: vec![ImportItem {
                                orig: sp.clone(),
                                alias: None,
                                is_glob: false,
                                is_type_only: false,
                            }],
                            line: tokens[i].line,
                        });
                        return Some(i + 3);
                    }
                    TokKind::Punct('<') => {
                        let mut j = i + 3;
                        let mut hdr = String::new();
                        while j < tokens.len()
                            && !matches!(tokens[j].kind, TokKind::Punct('>'))
                            && tokens[j].line == tokens[i].line
                        {
                            match &tokens[j].kind {
                                TokKind::Ident(s) => hdr.push_str(s),
                                TokKind::Punct(c) => hdr.push(*c),
                                TokKind::Str(s) => hdr.push_str(s),
                            }
                            j += 1;
                        }
                        if !hdr.is_empty() {
                            imports.push(ImportFrag {
                                raw_spec: hdr.clone(),
                                import_kind: ImportKind::Stdlib,
                                items: vec![ImportItem {
                                    orig: hdr,
                                    alias: None,
                                    is_glob: false,
                                    is_type_only: false,
                                }],
                                line: tokens[i].line,
                            });
                        }
                        return Some((j + 1).min(tokens.len()));
                    }
                    _ => {}
                }
            } else if dir == "define"
                && i + 2 < tokens.len()
                && let TokKind::Ident(ref name) = tokens[i + 2].kind
            {
                let lid = alloc_id(next_local_id);
                let def_tok = &tokens[i + 2];
                def_positions.insert((def_tok.line, def_tok.col));
                defs.push(DefFrag {
                    local_id: lid,
                    name: name.clone(),
                    qpath: vec![name.clone()],
                    kind: SymbolKind::Macro,
                    vis: Visibility::Public,
                    start_line: def_tok.line,
                    start_col: def_tok.col,
                    end_line: def_tok.line,
                    end_col: def_tok.end_col,
                    sig_start_byte: tokens[i].start_byte,
                    sig_end_byte: def_tok.end_byte,
                    parent_local_id: None,
                });
                return Some(i + 3);
            }
        }
        return None;
    }

    let TokKind::Ident(ref kw) = tokens[i].kind else {
        return None;
    };

    if paren_depth > 0 {
        return None;
    }

    // `class Name`, `struct Name`, `enum [class] Name`, `namespace Name`
    let (type_kind_opt, is_type) = match kw.as_str() {
        "class" => (Some(SymbolKind::Class), true),
        "struct" => (Some(SymbolKind::Struct), true),
        "enum" => (Some(SymbolKind::Enum), true),
        "namespace" => (Some(SymbolKind::Module), false),
        _ => (None, false),
    };
    if let Some(kind) = type_kind_opt {
        let mut target = i + 1;
        if kw == "enum"
            && target < tokens.len()
            && matches!(&tokens[target].kind, TokKind::Ident(s) if s == "class" || s == "struct")
        {
            target += 1;
        }
        if target < tokens.len()
            && let TokKind::Ident(ref name) = tokens[target].kind
            && !is_kw(spec, name)
            && matches!(
                tokens.get(target + 1).map(|t| &t.kind),
                Some(TokKind::Punct('{') | TokKind::Punct(':'))
            )
        {
            let lid = alloc_id(next_local_id);
            let def_tok = &tokens[target];
            def_positions.insert((def_tok.line, def_tok.col));
            let idx = defs.len();
            defs.push(DefFrag {
                local_id: lid,
                name: name.clone(),
                qpath: current_qpath(scopes, name),
                kind,
                vis: Visibility::Public,
                start_line: def_tok.line,
                start_col: def_tok.col,
                end_line: def_tok.line,
                end_col: def_tok.end_col,
                sig_start_byte: tokens[i].start_byte,
                sig_end_byte: find_sig_end_byte(tokens, i),
                parent_local_id: current_parent_id(scopes),
            });
            // C++ inheritance `class Foo : public Bar`
            if matches!(tokens.get(target + 1).map(|t| &t.kind), Some(TokKind::Punct(':'))) {
                let mut j = target + 2;
                while j < tokens.len() && !matches!(tokens[j].kind, TokKind::Punct('{') | TokKind::Punct(';')) {
                    if let TokKind::Ident(ref base) = tokens[j].kind
                        && !matches!(base.as_str(), "public" | "private" | "protected" | "virtual")
                    {
                        rels.push(RelFrag {
                            from_local_id: lid,
                            edge_kind: EdgeKind::Extends,
                            target_expr: base.clone(),
                            line: tokens[j].line,
                        });
                    }
                    j += 1;
                }
            }
            *pending_scope = Some((Some(idx), Some(lid), Some(name.clone()), is_type));
            return Some(target + 1);
        }
    }

    // Function / method definition heuristic: `ident(...) [const] [override] {` at top-level or class/namespace scope
    if (brace_depth == 0 || scopes.len() == brace_depth)
        && !is_kw(spec, kw)
        && i + 1 < tokens.len()
        && matches!(tokens[i + 1].kind, TokKind::Punct('('))
    {
        // Find matching `)`
        let mut j = i + 2;
        let mut p = 1usize;
        while j < tokens.len() && p > 0 {
            match tokens[j].kind {
                TokKind::Punct('(') => p += 1,
                TokKind::Punct(')') => p -= 1,
                _ => {}
            }
            j += 1;
        }
        // Skip optional trailing qualifiers (`const`, `noexcept`, `override`, `final`)
        while j < tokens.len()
            && matches!(
                &tokens[j].kind,
                TokKind::Ident(s) if matches!(s.as_str(), "const" | "noexcept" | "override" | "final")
            )
        {
            j += 1;
        }
        if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('{')) {
            let lid = alloc_id(next_local_id);
            let def_tok = &tokens[i];
            def_positions.insert((def_tok.line, def_tok.col));
            let kind = if current_in_type_scope(scopes) {
                SymbolKind::Method
            } else {
                SymbolKind::Function
            };
            let vis = if i > 0
                && matches!(&tokens[i - 1].kind, TokKind::Ident(s) if s == "static")
            {
                Visibility::Private
            } else {
                Visibility::Public
            };
            let idx = defs.len();
            defs.push(DefFrag {
                local_id: lid,
                name: kw.clone(),
                qpath: current_qpath(scopes, kw),
                kind,
                vis,
                start_line: def_tok.line,
                start_col: def_tok.col,
                end_line: def_tok.line,
                end_col: def_tok.end_col,
                sig_start_byte: tokens[i.saturating_sub(1)].start_byte,
                sig_end_byte: find_sig_end_byte(tokens, i),
                parent_local_id: current_parent_id(scopes),
            });
            *pending_scope = Some((Some(idx), Some(lid), Some(kw.clone()), false));
            return Some(i + 1);
        }
    }

    None
}

// ── Pass 2: Scoped References Extractor for Brace Languages ─────────────────

fn extract_brace_refs(
    tokens: &[Tok],
    spec: &LangSpec,
    def_positions: &BTreeSet<(u32, u32)>,
    line_enclosing: &[(u32, u32, u32)],
    deadline: Instant,
    refs: &mut Vec<RefFrag>,
    partial: &mut bool,
) {
    let n = tokens.len();
    for (idx, tok) in tokens.iter().enumerate() {
        if (idx & 0x3FF) == 0 && Instant::now() >= deadline {
            *partial = true;
            break;
        }
        let TokKind::Ident(ref ident) = tok.kind else {
            continue;
        };
        if is_kw(spec, ident) {
            continue;
        }
        if def_positions.contains(&(tok.line, tok.col)) {
            continue;
        }

        // Check for call `ident(...)`, macro `ident!(...)`, generic call `ident::<...>(...)` or `ident<...>(...)`
        let is_call = idx + 1 < n
            && (matches!(tokens[idx + 1].kind, TokKind::Punct('(' | '!'))
                || (matches!(tokens[idx + 1].kind, TokKind::Punct(':'))
                    && idx + 3 < n
                    && matches!(tokens[idx + 2].kind, TokKind::Punct(':'))
                    && matches!(tokens[idx + 3].kind, TokKind::Punct('<'))));

        // Check if preceded by `.` or `->` (method call or qualified member access)
        let dot_prev = if idx >= 1 && matches!(tokens[idx - 1].kind, TokKind::Punct('.')) {
            Some(1usize)
        } else if idx >= 2
            && matches!(tokens[idx - 1].kind, TokKind::Punct('>'))
            && matches!(tokens[idx - 2].kind, TokKind::Punct('-'))
        {
            Some(2usize)
        } else {
            None
        };

        // Check if preceded by `::` (Rust / C++ qualified path `a::b::ident`)
        let colon_qual = collect_colon_qualifier(tokens, idx);

        if is_call {
            let enclosing_local_id = find_enclosing_def(line_enclosing, tok.line);
            let arity = count_call_arity(tokens, idx);
            if let Some(back) = dot_prev {
                let mut qual = Vec::new();
                if idx > back
                    && let TokKind::Ident(ref recv) = tokens[idx - back - 1].kind
                    && !is_kw(spec, recv)
                {
                    qual.push(recv.clone());
                }
                // In Go, `pkg.Func(...)` with imported package qualifier acts as Call with qualifier.
                let ref_kind = if spec.lang == LangId::Go && !qual.is_empty() {
                    RefKind::Call
                } else {
                    RefKind::MethodCall
                };
                refs.push(RefFrag {
                    enclosing_local_id,
                    qualifier: qual,
                    raw_name: ident.clone(),
                    ref_kind,
                    arity,
                    line: tok.line,
                    col: tok.col,
                });
            } else {
                refs.push(RefFrag {
                    enclosing_local_id,
                    qualifier: colon_qual,
                    raw_name: ident.clone(),
                    ref_kind: RefKind::Call,
                    arity,
                    line: tok.line,
                    col: tok.col,
                });
            }
            continue;
        }

        // Constructor / type ref: `new Foo`, `: Foo`, `-> Foo`, `<Foo>`, `Foo { ... }`, `a::Foo`
        let is_new = idx > 0
            && matches!(&tokens[idx - 1].kind, TokKind::Ident(s) if s == "new");
        let is_pascal_type = ident.chars().next().is_some_and(char::is_uppercase)
            && ident.chars().any(char::is_lowercase);
        let in_type_pos = is_new
            || !colon_qual.is_empty()
            || (is_pascal_type
                && ((idx > 0
                    && matches!(
                        tokens[idx - 1].kind,
                        TokKind::Punct(':' | '<' | '>' | ',' | '&' | '(' | '[')
                    ))
                    || (idx + 1 < n
                        && matches!(tokens[idx + 1].kind, TokKind::Punct('{' | '<' | ':')))));

        if in_type_pos && dot_prev.is_none() {
            let enclosing_local_id = find_enclosing_def(line_enclosing, tok.line);
            refs.push(RefFrag {
                enclosing_local_id,
                qualifier: colon_qual,
                raw_name: ident.clone(),
                ref_kind: RefKind::TypeRef,
                arity: None,
                line: tok.line,
                col: tok.col,
            });
        }
    }
}

fn collect_colon_qualifier(tokens: &[Tok], idx: usize) -> Vec<String> {
    let mut rev = Vec::new();
    let mut k = idx;
    while k >= 3
        && matches!(tokens[k - 1].kind, TokKind::Punct(':'))
        && matches!(tokens[k - 2].kind, TokKind::Punct(':'))
    {
        if let TokKind::Ident(ref seg) = tokens[k - 3].kind {
            rev.push(seg.clone());
            k -= 3;
            if rev.len() >= 8 {
                break;
            }
        } else {
            break;
        }
    }
    rev.reverse();
    rev
}

fn count_call_arity(tokens: &[Tok], ident_idx: usize) -> Option<u8> {
    let mut j = ident_idx + 1;
    // Skip `!` or `::<...>` before `(`
    if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct('!')) {
        j += 1;
    }
    if j < tokens.len() && !matches!(tokens[j].kind, TokKind::Punct('(')) {
        return None;
    }
    j += 1;
    if j < tokens.len() && matches!(tokens[j].kind, TokKind::Punct(')')) {
        return Some(0);
    }
    let mut depth = 1usize;
    let mut commas = 0u32;
    let mut saw_token = false;
    while j < tokens.len() && depth > 0 {
        match tokens[j].kind {
            TokKind::Punct('(' | '[' | '{') => {
                depth += 1;
                saw_token = true;
            }
            TokKind::Punct(')' | ']' | '}') => {
                depth -= 1;
            }
            TokKind::Punct(',') if depth == 1 => {
                commas += 1;
            }
            _ => {
                saw_token = true;
            }
        }
        j += 1;
    }
    if !saw_token {
        Some(0)
    } else {
        u8::try_from(commas + 1).ok()
    }
}

// ── Python Indent-Scoped Scanner ────────────────────────────────────────────

fn scan_python(src: &str, spec: &LangSpec, deadline: Instant) -> BlobFragment {
    let mut partial = false;
    let mut defs: Vec<DefFrag> = Vec::new();
    let mut imports: Vec<ImportFrag> = Vec::new();
    let mut rels: Vec<RelFrag> = Vec::new();
    let mut refs: Vec<RefFrag> = Vec::new();

    // Indent scope stack: `(indent_cols, def_idx, local_id, name, is_class)`
    let mut stack: Vec<(usize, usize, u32, String, bool)> = Vec::new();
    let mut next_local_id: u32 = 1;
    let mut in_triple: Option<&'static str> = None;

    let mut byte_offset: usize = 0;
    let mut line_no: u32 = 0;

    for raw_line in src.split_inclusive('\n') {
        line_no = line_no.saturating_add(1);
        let line_start_byte = byte_offset;
        byte_offset += raw_line.len();

        if (line_no & 0xFF) == 0 && Instant::now() >= deadline {
            partial = true;
            break;
        }

        let line = raw_line.trim_end_matches(['\r', '\n']);
        if is_conflict_marker_line(line) {
            partial = true;
            continue;
        }

        // Track triple-quoted docstrings / multiline strings cleanly.
        if let Some(delim) = in_triple {
            if line.contains(delim) {
                in_triple = None;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if (trimmed.starts_with("\"\"\"") && trimmed[3..].find("\"\"\"").is_none())
            || (trimmed.starts_with("'''") && trimmed[3..].find("'''").is_none())
        {
            in_triple = Some(if trimmed.starts_with("\"\"\"") {
                "\"\"\""
            } else {
                "'''"
            });
            continue;
        }

        let indent = line
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .map(|b| if b == b'\t' { 4 } else { 1 })
            .sum::<usize>();

        // Pop scopes whose indent >= current line's indent.
        while let Some(&(s_indent, d_idx, _, _, _)) = stack.last() {
            if indent <= s_indent {
                stack.pop();
                if let Some(def) = defs.get_mut(d_idx) {
                    def.end_line = line_no.saturating_sub(1).max(def.start_line);
                }
            } else {
                break;
            }
        }

        let code_part = strip_py_line_comment(trimmed);
        let col = (line.len() - line.trim_start().len()) as u32 + 1;

        // `from ... import ...`
        if let Some(rest) = code_part.strip_prefix("from ") {
            if let Some((mod_part, imp_part)) = rest.split_once(" import ") {
                let raw_spec = mod_part.trim().to_owned();
                let import_kind = if raw_spec.starts_with('.') {
                    ImportKind::Relative
                } else {
                    ImportKind::PackageOrExternal
                };
                let items = parse_py_import_items(imp_part.trim().trim_matches(['(', ')']));
                imports.push(ImportFrag {
                    raw_spec,
                    import_kind,
                    items,
                    line: line_no,
                });
            }
            continue;
        }

        // `import a, b as c`
        if let Some(rest) = code_part.strip_prefix("import ") {
            for part in rest.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                let (orig, alias) = if let Some((l, r)) = p.split_once(" as ") {
                    (l.trim().to_owned(), Some(r.trim().to_owned()))
                } else {
                    (p.to_owned(), None)
                };
                imports.push(ImportFrag {
                    raw_spec: orig.clone(),
                    import_kind: ImportKind::PackageOrExternal,
                    items: vec![ImportItem {
                        orig,
                        alias,
                        is_glob: false,
                        is_type_only: false,
                    }],
                    line: line_no,
                });
            }
            continue;
        }

        // `class Name(Base1, Base2):`
        if let Some(rest) = code_part.strip_prefix("class ") {
            if let Some(name) = leading_ident(rest) {
                let lid = alloc_id(&mut next_local_id);
                let mut qpath: Vec<String> = stack.iter().map(|s| s.3.clone()).collect();
                qpath.push(name.to_owned());
                let parent_local_id = stack.last().map(|s| s.2);
                let vis = py_visibility(name);
                let idx = defs.len();
                let sig_start = (line_start_byte + (col as usize).saturating_sub(1)) as u32;
                let sig_end = (line_start_byte + line.len()) as u32;
                defs.push(DefFrag {
                    local_id: lid,
                    name: name.to_owned(),
                    qpath,
                    kind: SymbolKind::Class,
                    vis,
                    start_line: line_no,
                    start_col: col,
                    end_line: line_no,
                    end_col: line.len() as u32 + 1,
                    sig_start_byte: sig_start,
                    sig_end_byte: sig_end,
                    parent_local_id,
                });
                // Extract base classes inside `(...)`
                if let Some(paren_s) = rest.find('(')
                    && let Some(paren_e) = rest[paren_s + 1..].find(')')
                {
                    let bases_str = &rest[paren_s + 1..paren_s + 1 + paren_e];
                    for base in bases_str.split(',') {
                        let b = base.trim();
                        if !b.is_empty() && !b.contains('=') {
                            rels.push(RelFrag {
                                from_local_id: lid,
                                edge_kind: EdgeKind::Extends,
                                target_expr: b.to_owned(),
                                line: line_no,
                            });
                        }
                    }
                }
                if stack.len() < MAX_NESTING_DEPTH {
                    stack.push((indent, idx, lid, name.to_owned(), true));
                } else {
                    partial = true;
                }
            }
            continue;
        }

        // `def foo(...)` or `async def foo(...)`
        let fn_rest = code_part
            .strip_prefix("async def ")
            .or_else(|| code_part.strip_prefix("def "));
        if let Some(rest) = fn_rest {
            if let Some(name) = leading_ident(rest) {
                let lid = alloc_id(&mut next_local_id);
                let mut qpath: Vec<String> = stack.iter().map(|s| s.3.clone()).collect();
                qpath.push(name.to_owned());
                let parent_local_id = stack.last().map(|s| s.2);
                let in_class = stack.last().is_some_and(|s| s.4);
                let kind = if in_class {
                    SymbolKind::Method
                } else {
                    SymbolKind::Function
                };
                let vis = py_visibility(name);
                let idx = defs.len();
                let sig_start = (line_start_byte + (col as usize).saturating_sub(1)) as u32;
                let sig_end = (line_start_byte + line.len()) as u32;
                defs.push(DefFrag {
                    local_id: lid,
                    name: name.to_owned(),
                    qpath,
                    kind,
                    vis,
                    start_line: line_no,
                    start_col: col,
                    end_line: line_no,
                    end_col: line.len() as u32 + 1,
                    sig_start_byte: sig_start,
                    sig_end_byte: sig_end,
                    parent_local_id,
                });
                if stack.len() < MAX_NESTING_DEPTH {
                    stack.push((indent, idx, lid, name.to_owned(), false));
                } else {
                    partial = true;
                }
            }
            continue;
        }

        // Top-level constant `FOO_BAR = ...`
        if stack.is_empty()
            && let Some((lhs, _)) = code_part.split_once('=')
            && !code_part.contains("==")
        {
            let lhs_t = lhs.trim().split(':').next().unwrap_or("").trim();
            if !lhs_t.is_empty()
                && lhs_t
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && lhs_t.chars().any(|c| c.is_ascii_uppercase())
            {
                let lid = alloc_id(&mut next_local_id);
                let sig_start = (line_start_byte + (col as usize).saturating_sub(1)) as u32;
                let sig_end = (line_start_byte + line.len()) as u32;
                defs.push(DefFrag {
                    local_id: lid,
                    name: lhs_t.to_owned(),
                    qpath: vec![lhs_t.to_owned()],
                    kind: SymbolKind::Constant,
                    vis: py_visibility(lhs_t),
                    start_line: line_no,
                    start_col: col,
                    end_line: line_no,
                    end_col: col + lhs_t.len() as u32,
                    sig_start_byte: sig_start,
                    sig_end_byte: sig_end,
                    parent_local_id: None,
                });
            }
        }

        // Extract call references on this line (`foo(...)`, `obj.bar(...)`).
        let enclosing_local_id = stack.last().map(|s| s.2);
        extract_py_line_refs(code_part, line_no, col, enclosing_local_id, spec, &mut refs);
    }

    // Close remaining open scopes at EOF.
    for (_, d_idx, _, _, _) in stack {
        if let Some(def) = defs.get_mut(d_idx) {
            def.end_line = line_no.max(def.start_line);
        }
    }

    BlobFragment {
        schema_ver: BLOB_FRAGMENT_SCHEMA_VER,
        lang: LangId::Python,
        parse_status: if partial {
            ParseStatus::PartialRecovery
        } else {
            ParseStatus::Ok
        },
        defs,
        imports,
        rels,
        refs,
        ref_tokens: Vec::new(),
    }
}

fn py_visibility(name: &str) -> Visibility {
    if name.starts_with('_') && !name.starts_with("__") {
        Visibility::Private
    } else {
        Visibility::Public
    }
}

fn strip_py_line_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_single || in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line[..idx].trim_end(),
            _ => {}
        }
    }
    line
}

fn leading_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .take_while(|&(i, c)| {
            if i == 0 {
                c.is_alphabetic() || c == '_'
            } else {
                c.is_alphanumeric() || c == '_'
            }
        })
        .map(|(i, c)| i + c.len_utf8())
        .last()?;
    Some(&s[..end])
}

fn parse_py_import_items(raw: &str) -> Vec<ImportItem> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p == "*" {
            out.push(ImportItem {
                orig: "*".to_owned(),
                alias: None,
                is_glob: true,
                is_type_only: false,
            });
            continue;
        }
        let (orig, alias) = if let Some((l, r)) = p.split_once(" as ") {
            (l.trim().to_owned(), Some(r.trim().to_owned()))
        } else {
            (p.to_owned(), None)
        };
        if !orig.is_empty() {
            out.push(ImportItem {
                orig,
                alias,
                is_glob: false,
                is_type_only: false,
            });
        }
    }
    out
}

fn extract_py_line_refs(
    code: &str,
    line_no: u32,
    base_col: u32,
    enclosing_local_id: Option<u32>,
    spec: &LangSpec,
    refs: &mut Vec<RefFrag>,
) {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_q: Option<u8> = None;

    while i < n {
        let b = bytes[i];
        if let Some(q) = in_q {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            in_q = Some(b);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &code[start..i];
            if !is_kw(spec, ident) {
                // Skip whitespace before `(`
                let mut probe = i;
                while probe < n && bytes[probe] == b' ' {
                    probe += 1;
                }
                if probe < n && bytes[probe] == b'(' {
                    // Check preceding `.`
                    let mut qualifier = Vec::new();
                    let mut ref_kind = RefKind::Call;
                    if start > 0 && bytes[start - 1] == b'.' {
                        ref_kind = RefKind::MethodCall;
                        let mut q_end = start - 1;
                        while q_end > 0
                            && (bytes[q_end - 1].is_ascii_alphanumeric() || bytes[q_end - 1] == b'_')
                        {
                            q_end -= 1;
                        }
                        if q_end < start - 1 {
                            let q = &code[q_end..start - 1];
                            if !is_kw(spec, q) {
                                qualifier.push(q.to_owned());
                            }
                        }
                    }
                    refs.push(RefFrag {
                        enclosing_local_id,
                        qualifier,
                        raw_name: ident.to_owned(),
                        ref_kind,
                        arity: None,
                        line: line_no,
                        col: base_col + start as u32,
                    });
                }
            }
            continue;
        }
        i += 1;
    }
}

// ── Erlang Structural Scanner (`.erl`, `.hrl`) ──────────────────────────────

fn scan_erlang(src: &str, spec: &LangSpec, deadline: Instant) -> BlobFragment {
    let lex = lex_spec(src, spec, deadline);
    let tokens = &lex.tokens;
    let mut partial = lex.partial;

    let mut defs: Vec<DefFrag> = Vec::new();
    let mut imports: Vec<ImportFrag> = Vec::new();
    let mut rels: Vec<RelFrag> = Vec::new();
    let mut refs: Vec<RefFrag> = Vec::new();

    let mut module_name: Option<String> = None;
    let mut module_local_id: Option<u32> = None;
    let mut exported_funs: BTreeSet<(String, Option<u8>)> = BTreeSet::new();
    let mut seen_funs: BTreeMap<(String, u8), usize> = BTreeMap::new();
    let mut def_positions: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut next_local_id: u32 = 1;

    let n = tokens.len();
    let mut i = 0usize;
    let mut at_form_start = true;
    let mut current_fn_idx: Option<usize> = None;
    let mut current_fn_id: Option<u32> = None;

    while i < n {
        if (i & 0x3FF) == 0 && Instant::now() >= deadline {
            partial = true;
            break;
        }

        // Form terminator `.` (not part of `..` or `mod:fun` — in Erlang `.` followed by EOF/newline/form ends a form)
        if matches!(tokens[i].kind, TokKind::Punct('.')) {
            if let Some(fidx) = current_fn_idx
                && let Some(def) = defs.get_mut(fidx)
            {
                def.end_line = tokens[i].line;
                def.end_col = tokens[i].end_col;
            }
            current_fn_idx = None;
            current_fn_id = None;
            at_form_start = true;
            i += 1;
            continue;
        }

        // Attribute form starting with `-` at column 1 or form start:
        // `-module(foo).`, `-export([f/1]).`, `-import(m, [f/1]).`, `-include("x.hrl").`,
        // `-include_lib("a/b.hrl").`, `-behaviour(gen_server).`, `-record(r, {...}).`, `-define(M, ...).`
        if at_form_start
            && matches!(tokens[i].kind, TokKind::Punct('-'))
            && i + 2 < n
            && let TokKind::Ident(ref attr) = tokens[i + 1].kind
            && matches!(tokens[i + 2].kind, TokKind::Punct('('))
        {
            at_form_start = false;
            match attr.as_str() {
                "module" => {
                    if let Some(Tok {
                        kind: TokKind::Ident(mname),
                        line,
                        col,
                        end_col,
                        ..
                    }) = tokens.get(i + 3)
                    {
                        let lid = alloc_id(&mut next_local_id);
                        module_name = Some(mname.clone());
                        module_local_id = Some(lid);
                        def_positions.insert((*line, *col));
                        defs.push(DefFrag {
                            local_id: lid,
                            name: mname.clone(),
                            qpath: vec![mname.clone()],
                            kind: SymbolKind::Module,
                            vis: Visibility::Public,
                            start_line: *line,
                            start_col: *col,
                            end_line: *line,
                            end_col: *end_col,
                            sig_start_byte: tokens[i].start_byte,
                            sig_end_byte: tokens[i + 3].end_byte,
                            parent_local_id: None,
                        });
                    }
                    i = skip_to_erl_form_end(tokens, i + 3);
                    at_form_start = true;
                    continue;
                }
                "export" => {
                    let mut j = i + 3;
                    while j < n && !matches!(tokens[j].kind, TokKind::Punct(')')) {
                        if let TokKind::Ident(ref fname) = tokens[j].kind {
                            let arity = if j + 2 < n && matches!(tokens[j + 1].kind, TokKind::Punct('/')) {
                                // Arity digits were skipped by lexer or we can parse from src bytes.
                                parse_erl_arity_after_slash(src, tokens[j + 1].end_byte as usize)
                            } else {
                                None
                            };
                            exported_funs.insert((fname.clone(), arity));
                            exported_funs.insert((fname.clone(), None));
                        }
                        j += 1;
                    }
                    i = skip_to_erl_form_end(tokens, j);
                    at_form_start = true;
                    continue;
                }
                "import" => {
                    if let Some(Tok {
                        kind: TokKind::Ident(mod_spec),
                        line,
                        ..
                    }) = tokens.get(i + 3)
                    {
                        let mut items = Vec::new();
                        let mut j = i + 4;
                        while j < n && !matches!(tokens[j].kind, TokKind::Punct(')')) {
                            if let TokKind::Ident(ref fname) = tokens[j].kind {
                                items.push(ImportItem {
                                    orig: fname.clone(),
                                    alias: None,
                                    is_glob: false,
                                    is_type_only: false,
                                });
                            }
                            j += 1;
                        }
                        imports.push(ImportFrag {
                            raw_spec: mod_spec.clone(),
                            import_kind: ImportKind::PackageOrExternal,
                            items,
                            line: *line,
                        });
                        i = skip_to_erl_form_end(tokens, j);
                        at_form_start = true;
                        continue;
                    }
                }
                "include" | "include_lib" => {
                    if let Some(Tok {
                        kind: TokKind::Str(hdr),
                        line,
                        ..
                    }) = tokens.get(i + 3)
                    {
                        imports.push(ImportFrag {
                            raw_spec: hdr.clone(),
                            import_kind: if attr == "include" {
                                ImportKind::Relative
                            } else {
                                ImportKind::PackageOrExternal
                            },
                            items: vec![ImportItem {
                                orig: hdr.clone(),
                                alias: None,
                                is_glob: false,
                                is_type_only: false,
                            }],
                            line: *line,
                        });
                    }
                    i = skip_to_erl_form_end(tokens, i + 3);
                    at_form_start = true;
                    continue;
                }
                "behaviour" | "behavior" => {
                    if let Some(Tok {
                        kind: TokKind::Ident(beh),
                        line,
                        ..
                    }) = tokens.get(i + 3)
                    {
                        rels.push(RelFrag {
                            from_local_id: module_local_id.unwrap_or(0),
                            edge_kind: EdgeKind::Implements,
                            target_expr: beh.clone(),
                            line: *line,
                        });
                    }
                    i = skip_to_erl_form_end(tokens, i + 3);
                    at_form_start = true;
                    continue;
                }
                "record" | "define" | "type" | "opaque" => {
                    if let Some(Tok {
                        kind: TokKind::Ident(rname),
                        line,
                        col,
                        end_col,
                        end_byte,
                        ..
                    }) = tokens.get(i + 3)
                    {
                        let lid = alloc_id(&mut next_local_id);
                        let kind = match attr.as_str() {
                            "record" => SymbolKind::Struct,
                            "define" => SymbolKind::Macro,
                            _ => SymbolKind::TypeAlias,
                        };
                        let mut qpath = Vec::new();
                        if let Some(ref m) = module_name {
                            qpath.push(m.clone());
                        }
                        qpath.push(rname.clone());
                        def_positions.insert((*line, *col));
                        defs.push(DefFrag {
                            local_id: lid,
                            name: rname.clone(),
                            qpath,
                            kind,
                            vis: Visibility::Public,
                            start_line: *line,
                            start_col: *col,
                            end_line: *line,
                            end_col: *end_col,
                            sig_start_byte: tokens[i].start_byte,
                            sig_end_byte: *end_byte,
                            parent_local_id: module_local_id,
                        });
                    }
                    i = skip_to_erl_form_end(tokens, i + 3);
                    at_form_start = true;
                    continue;
                }
                _ => {
                    i = skip_to_erl_form_end(tokens, i + 3);
                    at_form_start = true;
                    continue;
                }
            }
        }

        // Function clause at column 1: `foo(A, B) ->`
        if at_form_start
            && tokens[i].col == 1
            && let TokKind::Ident(ref fname) = tokens[i].kind
            && !is_kw(spec, fname)
            && i + 1 < n
            && matches!(tokens[i + 1].kind, TokKind::Punct('('))
        {
            let arity = count_call_arity(tokens, i).unwrap_or(0);
            let key = (fname.clone(), arity);
            if let Some(&existing_idx) = seen_funs.get(&key) {
                current_fn_idx = Some(existing_idx);
                current_fn_id = Some(defs[existing_idx].local_id);
            } else {
                let lid = alloc_id(&mut next_local_id);
                let mut qpath = Vec::new();
                if let Some(ref m) = module_name {
                    qpath.push(m.clone());
                }
                qpath.push(format!("{fname}/{arity}"));
                let def_tok = &tokens[i];
                def_positions.insert((def_tok.line, def_tok.col));
                let idx = defs.len();
                defs.push(DefFrag {
                    local_id: lid,
                    name: fname.clone(),
                    qpath,
                    kind: SymbolKind::Function,
                    vis: Visibility::Private,
                    start_line: def_tok.line,
                    start_col: def_tok.col,
                    end_line: def_tok.line,
                    end_col: def_tok.end_col,
                    sig_start_byte: def_tok.start_byte,
                    sig_end_byte: find_erl_clause_sig_end(tokens, i),
                    parent_local_id: module_local_id,
                });
                seen_funs.insert(key, idx);
                current_fn_idx = Some(idx);
                current_fn_id = Some(lid);
            }
            at_form_start = false;
            i += 1;
            continue;
        }

        at_form_start = false;

        // Remote call `mod:fun(args)` or local call `fun(args)` inside a function body
        if let TokKind::Ident(ref ident) = tokens[i].kind
            && !is_kw(spec, ident)
            && !def_positions.contains(&(tokens[i].line, tokens[i].col))
        {
            if i + 3 < n
                && matches!(tokens[i + 1].kind, TokKind::Punct(':'))
                && let TokKind::Ident(ref target_fn) = tokens[i + 2].kind
                && matches!(tokens[i + 3].kind, TokKind::Punct('('))
            {
                let arity = count_call_arity(tokens, i + 2);
                refs.push(RefFrag {
                    enclosing_local_id: current_fn_id,
                    qualifier: vec![ident.clone()],
                    raw_name: target_fn.clone(),
                    ref_kind: RefKind::Call,
                    arity,
                    line: tokens[i + 2].line,
                    col: tokens[i + 2].col,
                });
                i += 3;
                continue;
            }
            if i + 1 < n
                && matches!(tokens[i + 1].kind, TokKind::Punct('('))
                && (i == 0 || !matches!(tokens[i - 1].kind, TokKind::Punct(':' | '?')))
                && ident.chars().next().is_some_and(char::is_lowercase)
            {
                let arity = count_call_arity(tokens, i);
                refs.push(RefFrag {
                    enclosing_local_id: current_fn_id,
                    qualifier: Vec::new(),
                    raw_name: ident.clone(),
                    ref_kind: RefKind::Call,
                    arity,
                    line: tokens[i].line,
                    col: tokens[i].col,
                });
            }
        }

        i += 1;
    }

    // Apply `-export([...])` visibility to function definitions.
    for def in &mut defs {
        if def.kind == SymbolKind::Function {
            let arity = def
                .qpath
                .last()
                .and_then(|q| q.rsplit_once('/'))
                .and_then(|(_, a)| a.parse::<u8>().ok());
            if exported_funs.contains(&(def.name.clone(), arity))
                || exported_funs.contains(&(def.name.clone(), None))
            {
                def.vis = Visibility::Public;
            }
        }
    }

    BlobFragment {
        schema_ver: BLOB_FRAGMENT_SCHEMA_VER,
        lang: LangId::Erlang,
        parse_status: if partial {
            ParseStatus::PartialRecovery
        } else {
            ParseStatus::Ok
        },
        defs,
        imports,
        rels,
        refs,
        ref_tokens: Vec::new(),
    }
}

fn skip_to_erl_form_end(tokens: &[Tok], mut j: usize) -> usize {
    while j < tokens.len() {
        if matches!(tokens[j].kind, TokKind::Punct('.')) {
            return j + 1;
        }
        j += 1;
    }
    j
}

fn find_erl_clause_sig_end(tokens: &[Tok], start: usize) -> u32 {
    let mut j = start;
    while j + 1 < tokens.len() && j < start + 64 {
        if matches!(tokens[j].kind, TokKind::Punct('-'))
            && matches!(tokens[j + 1].kind, TokKind::Punct('>'))
        {
            return tokens[j].start_byte;
        }
        j += 1;
    }
    tokens[start].end_byte
}

fn parse_erl_arity_after_slash(src: &str, byte_pos: usize) -> Option<u8> {
    let rest = src.get(byte_pos..)?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u8>().ok()
}

// ── Shared Utilities ────────────────────────────────────────────────────────

fn alloc_id(counter: &mut u32) -> u32 {
    let id = *counter;
    *counter = counter.saturating_add(1);
    id
}

fn collect_ref_tokens(
    imports: &[ImportFrag],
    rels: &[RelFrag],
    refs: &[RefFrag],
) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    for imp in imports {
        for seg in imp
            .raw_spec
            .split(['/', ':', '.'])
            .filter(|s| !s.is_empty() && *s != "*")
        {
            set.insert(seg.to_owned());
        }
        for it in &imp.items {
            if !it.orig.is_empty() && it.orig != "*" && it.orig != "default" {
                set.insert(it.orig.clone());
            }
            if let Some(ref al) = it.alias
                && !al.is_empty()
                && al != "*"
            {
                set.insert(al.clone());
            }
        }
    }
    for rel in rels {
        for seg in rel
            .target_expr
            .split([':', '.', '/'])
            .filter(|s| !s.is_empty())
        {
            set.insert(seg.to_owned());
        }
    }
    for rf in refs {
        if !rf.raw_name.is_empty() {
            set.insert(rf.raw_name.clone());
        }
        for q in &rf.qualifier {
            if !q.is_empty() {
                set.insert(q.clone());
            }
        }
    }
    set.into_iter().collect()
}
