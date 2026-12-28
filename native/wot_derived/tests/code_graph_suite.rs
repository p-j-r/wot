//! Comprehensive Batch 1B verification suite for `wot_derived`:
//! - Deterministic RFC 8949 CBOR round-trips & plaintext exclusion
//! - Pure-Rust `LangSpec` scanner across Rust, TS, JS, Python, Go, C, C++, Erlang + adversarial inputs
//! - Canonical `scip.proto` protobuf tags (`enclosing_range=7`, `single/multi_line_*=8..11`,
//!   `documentation=3`, `relationships=4`) + `(path, source_blob_id)` `.scip` staleness fallback
//! - Forced `blake3_trunc8` collision tests on `FileGraphBucket` (`0x02`), `RefTokenBucket` (`0x03`),
//!   and `ScipExtShard` (`0x06`)
//! - 4-tier confidence funnel, hub dampening (`> 256` refs), bidirectional `--from`/`--to`,
//!   `--depth > 6` refusal, `0x05` `PkgOwnersSnapshot` + `DirLanguageCensus`, `@` overlay impact,
//!   ACL pre-counting zero-leak (`public/A -> denied/H -> public/B`), and
//!   `purge_code_graph_and_scip_for_blobs` zero-residual verification.

use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use tempfile::tempdir;
use wot_derived::{
    BLOB_FRAGMENT_SCHEMA_VER, BlobFragment, CODE_GRAPH_CHECKPOINT_INTERVAL, CODE_GRAPH_SCHEMA_VER,
    CanonicalNodeId, DERIVED_KIND_CODE_GRAPH, DERIVED_KIND_SCIP, DERIVED_KIND_TRIGRAM, DefFrag,
    DerivedError, DirLanguageCensus, EdgeConfidence, EdgeKind, FileGraphBucket, FileGraphEntry,
    GraphLandingDelta, GraphMeta, HUB_DAMPEN_THRESHOLD, ImpactDirection, ImpactOptions, ImportFrag,
    ImportItem, ImportKind, LangId, MAX_GRAPH_BLOB_BYTES, MapDetail, NodeKind, OwnersMap,
    PackageGraph, ParseStatus, PkgOwnersSnapshot, RefFrag, RefKind, RefTokenBucket, RelFrag,
    RepoMapOptions, SCIP_EXT_SCHEMA_VER, ScipExtFileEntry, ScipExtProtoDoc, ScipExtShard,
    ScipRecV2, ScipRelEdge, ScipRevIndex, SymbolKind, SymbolQueryOptions, SymbolRecord, SymbolRole,
    Visibility, WsOverlayFile, backfill_code_graph_checkpoint, blake3_trunc8, blob_fragment_key,
    build_repo_map, compute_impact, compute_manifest_tree_hash, derive_step, derived_key,
    encode_scip_protobuf_ext, file_graph_bucket_key_by_hash, hydrate_signature_span,
    hydrate_symbol_signature, ingest_scip_ext_for_rev, load_or_build_pkg_owners_snapshot,
    load_or_build_scip_index, parse_check_toml, parse_scip_protobuf_ext,
    purge_code_graph_and_scip_for_blobs, put_main_seq_entry, query_symbols_extended,
    read_graph_meta, ref_token_bucket_key_by_hash, scan_blob_fragment, scip_ext_shard_key,
    scip_ext_shard_key_by_hash,
};
use wot_model::{
    BlobObject, ByChain, CborValue, ChangeId, ChangedEntry, EntryId, EntryKind, IntKeyMap,
    Provenance, RevisionObject, Timestamps, TreeEntry, TreeObject, WotObject,
};
use wot_proto::{AtSelector, ObjectId};
use wot_store::{FjallPackStore, KvPartition, LooseStore, StoreBackend, WriteBatch};

// ── Test Tree & Revision Helpers ────────────────────────────────────────────

fn store_tree(store: &dyn StoreBackend, files: &BTreeMap<String, Vec<u8>>) -> ObjectId {
    enum Node {
        File(Vec<u8>),
        Dir(BTreeMap<String, Node>),
    }

    fn insert(dir: &mut BTreeMap<String, Node>, parts: &[&str], bytes: Vec<u8>) {
        if parts.len() == 1 {
            dir.insert(parts[0].to_owned(), Node::File(bytes));
        } else {
            let sub = dir
                .entry(parts[0].to_owned())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            if let Node::Dir(m) = sub {
                insert(m, &parts[1..], bytes);
            }
        }
    }

    fn persist(store: &dyn StoreBackend, dir: BTreeMap<String, Node>) -> (ObjectId, u64) {
        let mut entries = Vec::new();
        let mut total = 0u64;
        for (name, node) in dir {
            match node {
                Node::File(data) => {
                    let sz = data.len() as u64;
                    let bid = store
                        .put_model_object(&WotObject::Blob(BlobObject::Inline(data)))
                        .unwrap();
                    entries.push(TreeEntry {
                        name: name.into_bytes(),
                        kind: EntryKind::File,
                        id: EntryId::Wot(bid),
                        size: sz,
                    });
                    total += sz;
                }
                Node::Dir(sub) => {
                    let (sid, ssz) = persist(store, sub);
                    entries.push(TreeEntry {
                        name: name.into_bytes(),
                        kind: EntryKind::Tree,
                        id: EntryId::Wot(sid),
                        size: ssz,
                    });
                    total += ssz;
                }
            }
        }
        let t = TreeObject::new(entries, None).unwrap();
        (store.put_model_object(&WotObject::Tree(t)).unwrap(), total)
    }

    let mut root = BTreeMap::new();
    for (p, b) in files {
        let parts: Vec<&str> = p.split('/').collect();
        insert(&mut root, &parts, b.clone());
    }
    persist(store, root).0
}

fn store_rev(
    store: &dyn StoreBackend,
    tree: ObjectId,
    parents: Vec<ObjectId>,
    changed: Vec<ChangedEntry>,
    desc: &str,
) -> ObjectId {
    let rev = RevisionObject {
        tree,
        parents,
        changed,
        change_id: ChangeId::new_v7(),
        description: desc.to_owned(),
        by: ByChain::user("alice", "Alice", "alice@example.com"),
        provenance: Provenance::default(),
        timestamps: Timestamps {
            author_ns: 1_700_000_000_000_000_000,
            author_tz_min: 0,
            commit_ns: 1_700_000_000_000_000_000,
            commit_tz_min: 0,
        },
        git_meta_hash: None,
        co_authors: Vec::new(),
        predecessors: Vec::new(),
        git_author: None,
    };
    store.put_model_object(&WotObject::Revision(rev)).unwrap()
}

fn find_blob_id_in_tree(store: &dyn StoreBackend, tree_id: &ObjectId, path: &str) -> ObjectId {
    let mut cur = *tree_id;
    let parts: Vec<&str> = path.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        let WotObject::Tree(t) = store.get_model_object(&cur).unwrap() else {
            panic!("not a tree");
        };
        let entry = t
            .entries
            .iter()
            .find(|e| e.name.as_slice() == part.as_bytes())
            .unwrap_or_else(|| panic!("missing path segment `{part}` in `{path}`"));
        match (entry.id, idx + 1 == parts.len()) {
            (EntryId::Wot(id), true) => return id,
            (EntryId::Wot(sub), false) => cur = sub,
            _ => panic!("unexpected entry id"),
        }
    }
    unreachable!()
}

// ── 1. Deterministic RFC 8949 CBOR Round-Trips & Plaintext Exclusion ────────

#[test]
fn deterministic_cbor_roundtrips_and_additive_scip_compat() {
    let frag = BlobFragment {
        schema_ver: BLOB_FRAGMENT_SCHEMA_VER,
        lang: LangId::Rust,
        parse_status: ParseStatus::Ok,
        defs: vec![DefFrag {
            local_id: 1,
            name: "Engine".into(),
            qpath: vec!["Engine".into()],
            kind: SymbolKind::Struct,
            vis: Visibility::Public,
            start_line: 3,
            start_col: 12,
            end_line: 10,
            end_col: 2,
            sig_start_byte: 10,
            sig_end_byte: 30,
            parent_local_id: None,
        }],
        imports: vec![ImportFrag {
            raw_spec: "crate::store".into(),
            import_kind: ImportKind::Relative,
            items: vec![ImportItem {
                orig: "Store".into(),
                alias: Some("BackingStore".into()),
                is_glob: false,
                is_type_only: false,
            }],
            line: 1,
        }],
        rels: vec![RelFrag {
            from_local_id: 1,
            edge_kind: EdgeKind::Implements,
            target_expr: "Runnable".into(),
            line: 12,
        }],
        refs: vec![RefFrag {
            enclosing_local_id: Some(1),
            qualifier: vec!["store".into()],
            raw_name: "open".into(),
            ref_kind: RefKind::Call,
            arity: Some(1),
            line: 14,
            col: 9,
        }],
        ref_tokens: vec!["BackingStore".into(), "Runnable".into(), "open".into()],
    };
    let b1 = frag.to_cbor_bytes().unwrap();
    let b2 = frag.to_cbor_bytes().unwrap();
    assert_eq!(b1, b2, "CBOR encoding must be byte-identical");
    assert_eq!(BlobFragment::from_cbor_bytes(&b1).unwrap(), frag);

    let bid = ObjectId::hash_bytes(b"blob-a");
    let mut fg_bucket = FileGraphBucket::default();
    fg_bucket.upsert(FileGraphEntry {
        path: "src/engine.rs".into(),
        blob_id: bid,
        lang: LangId::Rust,
        pkg_id: Some("cargo:demo@".into()),
        fragment: frag.clone(),
    });
    let fg_bytes = fg_bucket.to_cbor_bytes().unwrap();
    assert_eq!(fg_bytes, fg_bucket.to_cbor_bytes().unwrap());
    assert_eq!(FileGraphBucket::from_cbor_bytes(&fg_bytes).unwrap(), fg_bucket);

    let mut rt_bucket = RefTokenBucket::default();
    rt_bucket.add_path("open", "src/engine.rs");
    rt_bucket.add_path("open", "src/main.rs");
    let rt_bytes = rt_bucket.to_cbor_bytes().unwrap();
    assert_eq!(RefTokenBucket::from_cbor_bytes(&rt_bytes).unwrap(), rt_bucket);

    let delta = GraphLandingDelta {
        main_seq: 42,
        upserted_paths: fg_bucket.entries.clone(),
        removed_paths: vec!["src/old.rs".into()],
        manifest_changed: true,
        touched_blob_ids: vec![bid],
    };
    let delta_bytes = delta.to_cbor_bytes().unwrap();
    assert_eq!(GraphLandingDelta::from_cbor_bytes(&delta_bytes).unwrap(), delta);

    let snap = PkgOwnersSnapshot {
        schema_ver: CODE_GRAPH_SCHEMA_VER,
        manifest_tree_hash: compute_manifest_tree_hash(
            &BTreeMap::from([("Cargo.toml".into(), bid)]),
            &BTreeMap::from([("src".into(), 2)]),
        ),
        pkg_graph: PackageGraph::default(),
        owners_map: OwnersMap::default(),
        checks: vec![parse_check_toml(
            "name = \"unit\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\ninputs = [\"src/**\"]\n",
        )
        .unwrap()],
        dir_census: DirLanguageCensus::from_paths(["src/engine.rs", "apps/api/srv.erl"], 2),
        manifest_blob_ids: vec![bid],
    };
    let snap_bytes = snap.to_cbor_bytes().unwrap();
    assert_eq!(snap_bytes, snap.to_cbor_bytes().unwrap());
    assert_eq!(PkgOwnersSnapshot::from_cbor_bytes(&snap_bytes).unwrap(), snap);

    let shard = ScipExtShard {
        schema_ver: SCIP_EXT_SCHEMA_VER,
        entries: vec![ScipExtFileEntry {
            path: "src/engine.rs".into(),
            source_blob_id: bid,
            records: vec![ScipRecV2 {
                record: SymbolRecord {
                    name: "Engine".into(),
                    symbol: "rust-analyzer cargo demo 0.1.0 Engine#".into(),
                    role: SymbolRole::Definition,
                    kind: SymbolKind::Struct,
                    path: "src/engine.rs".into(),
                    line: 3,
                    column: 12,
                    end_line: 3,
                    end_column: 18,
                    language: "rust".into(),
                },
                enclosing_start_line: Some(3),
                enclosing_end_line: Some(10),
                doc_byte_len: Some(64),
            }],
            edges: vec![ScipRelEdge {
                from_symbol: "rust-analyzer cargo demo 0.1.0 Engine#".into(),
                to_symbol: "rust-analyzer cargo demo 0.1.0 Runnable#".into(),
                is_ref: false,
                is_impl: true,
                is_type_def: false,
                is_def: false,
            }],
        }],
    };
    let shard_bytes = shard.to_cbor_bytes().unwrap();
    assert_eq!(ScipExtShard::from_cbor_bytes(&shard_bytes).unwrap(), shard);

    let meta = GraphMeta {
        latest_ckpt_seq: 100,
        ckpt_interval: CODE_GRAPH_CHECKPOINT_INTERVAL,
        total_indexed_files: 25,
    };
    let meta_bytes = meta.to_cbor_bytes().unwrap();
    assert_eq!(GraphMeta::from_cbor_bytes(&meta_bytes).unwrap(), meta);

    let nid = CanonicalNodeId {
        kind: NodeKind::Symbol,
        path: "src/engine.rs".into(),
        pkg_id: Some("cargo:demo@".into()),
        qname: Some("Engine::run".into()),
        disambig: Some(2),
    };
    assert_eq!(
        CanonicalNodeId::from_cbor_bytes(&nid.to_cbor_bytes().unwrap()).unwrap(),
        nid
    );

    // Verify `ScipRevIndex::from_cbor_bytes` tolerates unknown additive fields (no `.finish()` rejection).
    let mut rec_map = IntKeyMap::new();
    rec_map.insert(0, CborValue::text("Foo"));
    rec_map.insert(1, CborValue::text("wot rust src/lib.rs Foo#"));
    rec_map.insert(2, CborValue::uint(0));
    rec_map.insert(3, CborValue::uint(2));
    rec_map.insert(4, CborValue::text("src/lib.rs"));
    rec_map.insert(5, CborValue::uint(1));
    rec_map.insert(6, CborValue::uint(1));
    rec_map.insert(7, CborValue::uint(1));
    rec_map.insert(8, CborValue::uint(4));
    rec_map.insert(9, CborValue::text("rust"));
    rec_map.insert(10, CborValue::uint(1)); // additive enclosing_start_line
    rec_map.insert(99, CborValue::text("future-field"));
    let mut root = IntKeyMap::new();
    root.insert(0, CborValue::Array(vec![rec_map.into_value()]));
    root.insert(99, CborValue::uint(1));
    let decoded = ScipRevIndex::from_cbor_bytes(&root.encode().unwrap()).unwrap();
    assert_eq!(decoded.records.len(), 1);
    assert_eq!(decoded.records[0].name, "Foo");
}

// ── 2. Pure-Rust `LangSpec` Scanner Across 8 Languages + Adversarial Inputs ─

#[test]
fn lang_spec_scanner_covers_all_eight_languages_and_excludes_plaintext() {
    // Rust
    let rust_src = br#"
/// TOP_SECRET_RUST_DOCSTRING_NEVER_IN_CBOR
use crate::util::{helper as h, *};
pub use crate::api::PublicApi;
mod child;

pub trait Runner: Send + Sync {}
pub struct Worker { id: u32 }
impl Runner for Worker {
    pub fn execute(&self) {
        h();
    }
}
"#;
    let rf = scan_blob_fragment(LangId::Rust, rust_src);
    assert_eq!(rf.parse_status, ParseStatus::Ok);
    assert!(rf.defs.iter().any(|d| d.name == "Worker" && d.kind == SymbolKind::Struct && d.vis == Visibility::Public));
    assert!(rf.defs.iter().any(|d| d.name == "execute" && d.kind == SymbolKind::Method && d.qpath == vec!["Worker", "execute"]));
    assert!(rf.imports.iter().any(|i| i.raw_spec == "crate::api" && i.import_kind == ImportKind::Reexport));
    assert!(rf.imports.iter().any(|i| i.raw_spec == "child" && i.import_kind == ImportKind::Relative));
    assert!(rf.rels.iter().any(|r| r.edge_kind == EdgeKind::Implements && r.target_expr == "Runner"));
    assert!(rf.rels.iter().any(|r| r.edge_kind == EdgeKind::Extends && r.target_expr == "Send"));
    assert!(rf.refs.iter().any(|r| r.raw_name == "h" && r.ref_kind == RefKind::Call));
    // Verify plaintext exclusion & lazy signature hydration!
    let cbor = rf.to_cbor_bytes().unwrap();
    assert!(!cbor.windows(26).any(|w| w == b"TOP_SECRET_RUST_DOCSTRING_"));
    let exec_def = rf.defs.iter().find(|d| d.name == "execute").unwrap();
    let sig = hydrate_signature_span(rust_src, exec_def.sig_start_byte, exec_def.sig_end_byte).unwrap();
    assert!(sig.contains("pub fn execute"), "got sig: {sig}");

    // TypeScript & JavaScript
    let ts_src = br#"
import { Client as ApiClient } from './client';
export * from './barrel';
export interface Service extends BaseService {
    serve(req: Request): void;
}
export class HttpService extends AbstractService implements Service {
    serve(req: Request) {
        return ApiClient.send(req);
    }
}
export const makeHandler = (x: number) => x + 1;
"#;
    let tf = scan_blob_fragment(LangId::TypeScript, ts_src);
    assert_eq!(tf.parse_status, ParseStatus::Ok);
    assert!(tf.defs.iter().any(|d| d.name == "HttpService" && d.kind == SymbolKind::Class));
    assert!(tf.defs.iter().any(|d| d.name == "serve" && d.kind == SymbolKind::Method));
    assert!(tf.defs.iter().any(|d| d.name == "makeHandler" && d.kind == SymbolKind::Function));
    assert!(tf.imports.iter().any(|i| i.raw_spec == "./barrel" && i.import_kind == ImportKind::Reexport));
    assert!(tf.rels.iter().any(|r| r.edge_kind == EdgeKind::Extends && r.target_expr == "AbstractService"));
    assert!(tf.rels.iter().any(|r| r.edge_kind == EdgeKind::Implements && r.target_expr == "Service"));

    let js_src = b"import { util } from './util.js';\nexport function boot() { return util(); }\n";
    let jf = scan_blob_fragment(LangId::JavaScript, js_src);
    assert!(jf.defs.iter().any(|d| d.name == "boot" && d.kind == SymbolKind::Function));
    assert!(jf.refs.iter().any(|r| r.raw_name == "util"));

    // Python (indent-scoped)
    let py_src = br#"
from .core import Engine as CoreEngine
import json

MAX_RETRIES = 3

class Runner(BaseRunner):
    """TOP_SECRET_PYTHON_DOCSTRING_NEVER_IN_CBOR"""
    async def run(self, task):
        CoreEngine.dispatch(task)
        return self._finish()

    def _finish(self):
        return json.dumps({})
"#;
    let pf = scan_blob_fragment(LangId::Python, py_src);
    assert_eq!(pf.parse_status, ParseStatus::Ok);
    assert!(pf.defs.iter().any(|d| d.name == "Runner" && d.kind == SymbolKind::Class));
    assert!(pf.defs.iter().any(|d| d.name == "run" && d.kind == SymbolKind::Method && d.vis == Visibility::Public));
    assert!(pf.defs.iter().any(|d| d.name == "_finish" && d.kind == SymbolKind::Method && d.vis == Visibility::Private));
    assert!(pf.defs.iter().any(|d| d.name == "MAX_RETRIES" && d.kind == SymbolKind::Constant));
    assert!(pf.rels.iter().any(|r| r.edge_kind == EdgeKind::Extends && r.target_expr == "BaseRunner"));
    assert!(pf.imports.iter().any(|i| i.raw_spec == ".core" && i.import_kind == ImportKind::Relative));
    assert!(!pf.to_cbor_bytes().unwrap().windows(27).any(|w| w == b"TOP_SECRET_PYTHON_DOCSTRING"));

    // Go
    let go_src = br#"
package srv

import (
    "fmt"
    core "example.com/app/core"
)

type Server struct {}

func (s *Server) Handle() {
    core.Process()
    fmt.Println("ok")
}
"#;
    let gf = scan_blob_fragment(LangId::Go, go_src);
    assert!(gf.defs.iter().any(|d| d.name == "Server" && d.kind == SymbolKind::Struct && d.vis == Visibility::Public));
    assert!(gf.defs.iter().any(|d| d.name == "Handle" && d.kind == SymbolKind::Method && d.qpath == vec!["Server", "Handle"]));
    assert!(gf.imports.iter().any(|i| i.raw_spec == "example.com/app/core"));
    assert!(gf.refs.iter().any(|r| r.raw_name == "Process" && r.qualifier == vec!["core"]));

    // C / C++
    let cpp_src = br#"
#include "local.h"
#include <vector>
#define MAX_BUF 64

namespace app {
class Derived : public Base {
    int compute(int x) const {
        return helper(x);
    }
};
}
"#;
    let cf = scan_blob_fragment(LangId::Cpp, cpp_src);
    assert!(cf.defs.iter().any(|d| d.name == "MAX_BUF" && d.kind == SymbolKind::Macro));
    assert!(cf.defs.iter().any(|d| d.name == "Derived" && d.kind == SymbolKind::Class));
    assert!(cf.defs.iter().any(|d| d.name == "compute" && d.kind == SymbolKind::Method));
    assert!(cf.rels.iter().any(|r| r.edge_kind == EdgeKind::Extends && r.target_expr == "Base"));
    assert!(cf.imports.iter().any(|i| i.raw_spec == "local.h" && i.import_kind == ImportKind::Relative));

    // Erlang
    let erl_src = br#"
-module(wot_api_srv).
-behaviour(gen_server).
-include("wot.hrl").
-include_lib("kernel/include/logger.hrl").
-import(lists, [reverse/1]).
-export([start_link/1, handle_req/2]).
-record(state, {port}).

start_link(Args) ->
    gen_server:start_link(?MODULE, Args, []).

handle_req(read, Req) ->
    wot_grant:check(read, Req);
handle_req(write, Req) ->
    internal_write(Req).

internal_write(Req) ->
    wot_port:call(Req).
"#;
    let ef = scan_blob_fragment(LangId::Erlang, erl_src);
    assert_eq!(ef.parse_status, ParseStatus::Ok);
    assert!(ef.defs.iter().any(|d| d.name == "wot_api_srv" && d.kind == SymbolKind::Module));
    assert!(ef.defs.iter().any(|d| d.name == "start_link" && d.vis == Visibility::Public));
    assert!(ef.defs.iter().any(|d| d.name == "handle_req" && d.vis == Visibility::Public));
    assert!(ef.defs.iter().any(|d| d.name == "internal_write" && d.vis == Visibility::Private));
    assert!(ef.defs.iter().any(|d| d.name == "state" && d.kind == SymbolKind::Struct));
    assert!(ef.rels.iter().any(|r| r.edge_kind == EdgeKind::Implements && r.target_expr == "gen_server"));
    assert!(ef.imports.iter().any(|i| i.raw_spec == "wot.hrl" && i.import_kind == ImportKind::Relative));
    assert!(ef.imports.iter().any(|i| i.raw_spec == "kernel/include/logger.hrl" && i.import_kind == ImportKind::PackageOrExternal));
    assert!(ef.refs.iter().any(|r| r.qualifier == vec!["wot_grant"] && r.raw_name == "check" && r.arity == Some(2)));
    assert!(ef.refs.iter().any(|r| r.qualifier == vec!["wot_port"] && r.raw_name == "call" && r.arity == Some(1)));
}

#[test]
fn lang_spec_scanner_handles_malformed_binary_minified_oversize_conflicts_within_50ms() {
    // 1. Oversized (> 1 MiB)
    let huge = vec![b'a'; MAX_GRAPH_BLOB_BYTES + 16];
    let t0 = Instant::now();
    let f_huge = scan_blob_fragment(LangId::Rust, &huge);
    assert_eq!(f_huge.parse_status, ParseStatus::SkippedOversizeOrBinary);
    assert!(t0.elapsed().as_millis() <= 50);

    // 2. Binary / NUL bytes
    let bin = b"pub fn bad() {}\0\x01\x02";
    assert_eq!(
        scan_blob_fragment(LangId::Rust, bin).parse_status,
        ParseStatus::SkippedOversizeOrBinary
    );

    // 3. Invalid UTF-8
    let bad_utf8 = &[0xff, 0xfe, b'f', b'n'];
    assert_eq!(
        scan_blob_fragment(LangId::Rust, bad_utf8).parse_status,
        ParseStatus::SkippedOversizeOrBinary
    );

    // 4. Minified single-line JS (`avg_line_len > 512`)
    let minified = format!("function a(){{return 1;}}{}", "var x=1;".repeat(200));
    assert_eq!(
        scan_blob_fragment(LangId::JavaScript, minified.as_bytes()).parse_status,
        ParseStatus::SkippedOversizeOrBinary
    );

    // 5. Conflict markers in WIP `@` file -> extracts valid defs around markers with PartialRecovery!
    let conflicted = br#"
pub fn before_conflict() {}
<<<<<<< side_a
pub fn side_a_fn() {}
=======
pub fn side_b_fn() {}
>>>>>>> side_b
pub fn after_conflict() {}
"#;
    let fc = scan_blob_fragment(LangId::Rust, conflicted);
    assert_eq!(fc.parse_status, ParseStatus::PartialRecovery);
    assert!(fc.defs.iter().any(|d| d.name == "before_conflict"));
    assert!(fc.defs.iter().any(|d| d.name == "after_conflict"));

    // 6. Deep nesting (> 128 braces) + unclosed comment -> zero panics, <= 50ms!
    let deep = format!(
        "pub fn deep() {{\n{}\n{}\n/* unclosed comment",
        "{\n".repeat(200),
        "}\n".repeat(150)
    );
    let t1 = Instant::now();
    let fd = scan_blob_fragment(LangId::Rust, deep.as_bytes());
    assert_eq!(fd.parse_status, ParseStatus::PartialRecovery);
    assert!(t1.elapsed().as_millis() <= 50);
}

// ── 3. Canonical `scip.proto` Tags & `(path, source_blob_id)` Staleness ─────

#[test]
fn canonical_scip_proto_tags_and_source_blob_id_staleness_fallback() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "scip_ext_repo";

    let tree_id = store_tree(
        &store,
        &BTreeMap::from([
            (
                "src/core.rs".into(),
                b"pub trait StoreApi {}\npub struct CoreStore {}\nimpl StoreApi for CoreStore {}\npub fn target_fn() -> u32 { 42 }\n".to_vec(),
            ),
            (
                "src/caller.rs".into(),
                b"use crate::core::target_fn;\npub fn invoke_target() -> u32 {\n    target_fn()\n}\n".to_vec(),
            ),
            (
                "src/other.rs".into(),
                b"pub fn untouched_caller() -> u32 {\n    crate::core::target_fn()\n}\n".to_vec(),
            ),
        ]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], "init scip");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    let secret_doc = "TOP_SECRET_SCIP_DOC_PROSE_NEVER_IN_FJALL";
    let proto_bytes = encode_scip_protobuf_ext(&[
        ScipExtProtoDoc {
            relative_path: "src/core.rs".into(),
            language: "rust".into(),
            records: vec![
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "StoreApi".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 StoreApi#".into(),
                        role: SymbolRole::Definition,
                        kind: SymbolKind::Trait,
                        path: "src/core.rs".into(),
                        line: 1,
                        column: 11,
                        end_line: 1,
                        end_column: 19,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(1),
                    enclosing_end_line: Some(1),
                    doc_byte_len: None,
                },
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "CoreStore".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 CoreStore#".into(),
                        role: SymbolRole::Definition,
                        kind: SymbolKind::Struct,
                        path: "src/core.rs".into(),
                        line: 2,
                        column: 12,
                        end_line: 2,
                        end_column: 21,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(2),
                    enclosing_end_line: Some(2),
                    doc_byte_len: None,
                },
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "target_fn".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 target_fn().".into(),
                        role: SymbolRole::Definition,
                        kind: SymbolKind::Function,
                        path: "src/core.rs".into(),
                        line: 4,
                        column: 8,
                        end_line: 4,
                        end_column: 17,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(4),
                    enclosing_end_line: Some(4),
                    doc_byte_len: None,
                },
            ],
            relationships: vec![ScipRelEdge {
                from_symbol: "rust-analyzer cargo app 0.1.0 CoreStore#".into(),
                to_symbol: "rust-analyzer cargo app 0.1.0 StoreApi#".into(),
                is_ref: false,
                is_impl: true,
                is_type_def: false,
                is_def: false,
            }],
            documentation: BTreeMap::from([(
                "rust-analyzer cargo app 0.1.0 target_fn().".into(),
                vec![secret_doc.to_owned()],
            )]),
        },
        ScipExtProtoDoc {
            relative_path: "src/caller.rs".into(),
            language: "rust".into(),
            records: vec![
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "invoke_target".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 invoke_target().".into(),
                        role: SymbolRole::Definition,
                        kind: SymbolKind::Function,
                        path: "src/caller.rs".into(),
                        line: 2,
                        column: 8,
                        end_line: 2,
                        end_column: 21,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(2),
                    enclosing_end_line: Some(4),
                    doc_byte_len: None,
                },
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "target_fn".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 target_fn().".into(),
                        role: SymbolRole::Reference,
                        kind: SymbolKind::Function,
                        path: "src/caller.rs".into(),
                        line: 3,
                        column: 5,
                        end_line: 3,
                        end_column: 14,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(2),
                    enclosing_end_line: Some(4),
                    doc_byte_len: None,
                },
            ],
            relationships: Vec::new(),
            documentation: BTreeMap::new(),
        },
        ScipExtProtoDoc {
            relative_path: "src/other.rs".into(),
            language: "rust".into(),
            records: vec![
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "untouched_caller".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 untouched_caller().".into(),
                        role: SymbolRole::Definition,
                        kind: SymbolKind::Function,
                        path: "src/other.rs".into(),
                        line: 1,
                        column: 8,
                        end_line: 1,
                        end_column: 24,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(1),
                    enclosing_end_line: Some(3),
                    doc_byte_len: None,
                },
                ScipRecV2 {
                    record: SymbolRecord {
                        name: "target_fn".into(),
                        symbol: "rust-analyzer cargo app 0.1.0 target_fn().".into(),
                        role: SymbolRole::Reference,
                        kind: SymbolKind::Function,
                        path: "src/other.rs".into(),
                        line: 2,
                        column: 18,
                        end_line: 2,
                        end_column: 27,
                        language: "rust".into(),
                    },
                    enclosing_start_line: Some(1),
                    enclosing_end_line: Some(3),
                    doc_byte_len: None,
                },
            ],
            relationships: Vec::new(),
            documentation: BTreeMap::new(),
        },
    ]);

    // Verify canonical protobuf parse captures `enclosing_range=7`, `documentation=3` (byte len only), `relationships=4`.
    let parsed = parse_scip_protobuf_ext(&proto_bytes).unwrap();
    let (core_recs, core_edges) = &parsed.by_path["src/core.rs"];
    assert_eq!(core_edges.len(), 1);
    assert!(core_edges[0].is_impl);
    let tf_rec = core_recs.iter().find(|r| r.record.name == "target_fn").unwrap();
    assert_eq!(tf_rec.doc_byte_len, Some(secret_doc.len() as u32));
    assert_eq!(tf_rec.enclosing_start_line, Some(4));

    let report = ingest_scip_ext_for_rev(&store, repo, &rev_id, &proto_bytes).unwrap();
    assert_eq!(report.files_ingested, 3);
    assert_eq!(report.relationships_ingested, 1);

    // Raw persisted `ScipExtShard` in `Derived` must contain ZERO doc prose bytes!
    let raw_shard = store
        .kv_get(
            KvPartition::Derived,
            &scip_ext_shard_key(repo, &rev_id, "src/core.rs"),
        )
        .unwrap()
        .unwrap();
    assert!(
        !raw_shard
            .windows(secret_doc.len())
            .any(|w| w == secret_doc.as_bytes()),
        "raw documentation prose leaked into fjall!"
    );

    // 1. Clean tree: both `src/caller.rs` and `src/other.rs` resolve with `ScipExact`!
    let impact_clean = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            symbols: vec!["target_fn".into()],
            direction: ImpactDirection::Callers,
            depth: 2,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(impact_clean.index_tier, "ast+scip");
    assert!(
        impact_clean
            .edges
            .iter()
            .all(|e| e.confidence == EdgeConfidence::ScipExact),
        "expected all clean edges to be ScipExact: {:?}",
        impact_clean.edges
    );
    assert_eq!(impact_clean.edges.len(), 2);

    // 2. Dirty `@` edit to `src/caller.rs` ALONE invalidates `.scip` authority for `src/caller.rs`
    //    (drops to Tier 2 `AstScoped`) while unmodified `src/other.rs` KEEPS `ScipExact`!
    let overlay = BTreeMap::from([(
        "src/caller.rs".into(),
        Some(WsOverlayFile::Inline {
            kind: EntryKind::File,
            bytes: b"use crate::core::target_fn;\npub fn invoke_target_dirty() -> u32 {\n    target_fn() + 1\n}\n"
                .to_vec(),
        }),
    )]);
    let impact_dirty = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &overlay,
        None,
        true,
        &ImpactOptions {
            symbols: vec!["target_fn".into()],
            direction: ImpactDirection::Callers,
            depth: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let caller_edge = impact_dirty
        .edges
        .iter()
        .find(|e| impact_dirty.nodes[e.from].path == "src/caller.rs")
        .expect("dirty caller edge");
    let other_edge = impact_dirty
        .edges
        .iter()
        .find(|e| impact_dirty.nodes[e.from].path == "src/other.rs")
        .expect("untouched other edge");
    assert_eq!(caller_edge.confidence, EdgeConfidence::AstScoped);
    assert_eq!(other_edge.confidence, EdgeConfidence::ScipExact);

    // 3. Extended `wot symbols` query with `--prefix`, `--kind`, `--path` glob, pagination, and signature hydration!
    let qres = query_symbols_extended(
        &store,
        repo,
        &AtSelector::Main(1),
        &SymbolQueryOptions {
            query: "target".into(),
            prefix: true,
            kind: Some(SymbolKind::Function),
            role: Some(SymbolRole::Definition),
            paths: vec!["src/*.rs".into()],
            cursor: None,
            limit: 10,
            include_signatures: true,
        },
        None,
        true,
    )
    .unwrap();
    assert_eq!(qres.symbols.len(), 1);
    assert_eq!(qres.symbols[0].record.name, "target_fn");
    assert!(
        qres.symbols[0]
            .signature
            .as_deref()
            .is_some_and(|s| s.contains("pub fn target_fn"))
    );

    let sig = hydrate_symbol_signature(&store, Some(&tree_id), &BTreeMap::new(), "src/core.rs", 4)
        .unwrap();
    assert!(sig.as_deref().is_some_and(|s| s.contains("pub fn target_fn")));
}

// ── 4. Forced `blake3_trunc8` Collision Bucket Tests (`0x02`, `0x03`, `0x06`) ─

#[test]
fn forced_blake3_trunc8_collision_buckets_disambiguate_by_exact_key() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "coll_repo";
    let forced_hash = [0xABu8; 8];
    let rev_id = ObjectId::hash_bytes(b"rev-coll");
    let b1 = ObjectId::hash_bytes(b"b1");
    let b2 = ObjectId::hash_bytes(b"b2");

    // 1. `0x02` FileGraphBucket: two distinct paths forced under identical `path_hash`!
    let mut fg = FileGraphBucket::default();
    fg.upsert(FileGraphEntry {
        path: "src/alpha.rs".into(),
        blob_id: b1,
        lang: LangId::Rust,
        pkg_id: None,
        fragment: scan_blob_fragment(LangId::Rust, b"pub fn alpha() {}\n"),
    });
    fg.upsert(FileGraphEntry {
        path: "src/beta.rs".into(),
        blob_id: b2,
        lang: LangId::Rust,
        pkg_id: None,
        fragment: scan_blob_fragment(LangId::Rust, b"pub fn beta() {}\n"),
    });
    let fg_key = file_graph_bucket_key_by_hash(repo, 100, &forced_hash);
    store
        .kv_put(KvPartition::Derived, &fg_key, &fg.to_cbor_bytes().unwrap())
        .unwrap();
    let fg_loaded =
        FileGraphBucket::from_cbor_bytes(&store.kv_get(KvPartition::Derived, &fg_key).unwrap().unwrap())
            .unwrap();
    assert_eq!(fg_loaded.entries.len(), 2);
    assert_eq!(fg_loaded.find_path("src/alpha.rs").unwrap().blob_id, b1);
    assert_eq!(fg_loaded.find_path("src/beta.rs").unwrap().blob_id, b2);
    assert!(fg_loaded.find_path("src/gamma.rs").is_none());

    // 2. `0x03` RefTokenBucket: two distinct tokens forced under identical `token_hash`!
    let mut rt = RefTokenBucket::default();
    rt.add_path("TokenOne", "src/a.rs");
    rt.add_path("TokenTwo", "src/b.rs");
    let rt_key = ref_token_bucket_key_by_hash(repo, 100, &forced_hash);
    store
        .kv_put(KvPartition::Derived, &rt_key, &rt.to_cbor_bytes().unwrap())
        .unwrap();
    let rt_loaded =
        RefTokenBucket::from_cbor_bytes(&store.kv_get(KvPartition::Derived, &rt_key).unwrap().unwrap())
            .unwrap();
    assert_eq!(rt_loaded.entries.len(), 2);
    assert_eq!(rt_loaded.find_token("TokenOne").unwrap().paths, vec!["src/a.rs"]);
    assert_eq!(rt_loaded.find_token("TokenTwo").unwrap().paths, vec!["src/b.rs"]);

    // 3. `0x06` ScipExtShard: two distinct paths forced under identical `path_hash`!
    let mut se = ScipExtShard::default();
    se.upsert_entry(ScipExtFileEntry {
        path: "src/alpha.rs".into(),
        source_blob_id: b1,
        records: Vec::new(),
        edges: Vec::new(),
    });
    se.upsert_entry(ScipExtFileEntry {
        path: "src/beta.rs".into(),
        source_blob_id: b2,
        records: Vec::new(),
        edges: Vec::new(),
    });
    let se_key = scip_ext_shard_key_by_hash(repo, &rev_id, &forced_hash);
    store
        .kv_put(KvPartition::Derived, &se_key, &se.to_cbor_bytes().unwrap())
        .unwrap();
    let se_loaded =
        ScipExtShard::from_cbor_bytes(&store.kv_get(KvPartition::Derived, &se_key).unwrap().unwrap())
            .unwrap();
    assert_eq!(se_loaded.entries.len(), 2);
    assert_eq!(se_loaded.find_path("src/alpha.rs").unwrap().source_blob_id, b1);
    assert_eq!(se_loaded.find_path("src/beta.rs").unwrap().source_blob_id, b2);
}

// ── 5. 4-Tier Funnel, Hub Dampening, Bidirectional Paths, Depth Refusal ─────

#[test]
fn four_tier_funnel_barrel_unfolding_bidirectional_paths_and_depth_refusal() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "funnel_repo";

    let tree_id = store_tree(
        &store,
        &BTreeMap::from([
            (
                "Cargo.toml".into(),
                b"[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\n".to_vec(),
            ),
            (
                "crates/core/Cargo.toml".into(),
                b"[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\n".to_vec(),
            ),
            (
                "crates/app/Cargo.toml".into(),
                b"[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\n[dependencies]\ncore_lib = { path = \"../core\" }\n".to_vec(),
            ),
            (
                "crates/core/src/deep.rs".into(),
                b"pub fn leaf_compute() -> u32 { 7 }\n".to_vec(),
            ),
            (
                "crates/core/src/lib.rs".into(),
                b"pub mod deep;\npub use crate::deep::leaf_compute;\npub fn same_pkg_helper() -> u32 { 1 }\npub fn same_pkg_user() -> u32 { same_pkg_helper() }\n".to_vec(),
            ),
            // 5 distinct `ambig_fn` definitions in same pkg (`> 4` -> Tier 4 Ambiguous!)
            (
                "crates/app/src/m1.rs".into(),
                b"pub fn ambig_fn() {}\n".to_vec(),
            ),
            (
                "crates/app/src/m2.rs".into(),
                b"pub fn ambig_fn() {}\n".to_vec(),
            ),
            (
                "crates/app/src/m3.rs".into(),
                b"pub fn ambig_fn() {}\n".to_vec(),
            ),
            (
                "crates/app/src/m4.rs".into(),
                b"pub fn ambig_fn() {}\n".to_vec(),
            ),
            (
                "crates/app/src/m5.rs".into(),
                b"pub fn ambig_fn() {}\n".to_vec(),
            ),
            (
                "crates/app/src/mid.rs".into(),
                b"use core_lib::leaf_compute;\npub fn middle_step() -> u32 {\n    ambig_fn();\n    leaf_compute()\n}\n".to_vec(),
            ),
            (
                "crates/app/src/main.rs".into(),
                b"use crate::mid::middle_step;\npub fn top_entry() -> u32 {\n    middle_step()\n}\n".to_vec(),
            ),
        ]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], "funnel");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    // 1. `--depth > 6` rejected cleanly!
    let err_impact = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            symbols: vec!["leaf_compute".into()],
            depth: 7,
            ..Default::default()
        },
    );
    assert!(matches!(err_impact, Err(DerivedError::LimitExceeded(_))));

    let err_map = build_repo_map(
        &store,
        repo,
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &RepoMapOptions {
            depth: 7,
            ..Default::default()
        },
    );
    assert!(matches!(err_map, Err(DerivedError::LimitExceeded(_))));

    // 2. Barrel `pub use` unfolding + multi-hop callers: `leaf_compute <- middle_step <- top_entry` (`AstScoped`)!
    let imp = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            symbols: vec!["leaf_compute".into()],
            direction: ImpactDirection::Callers,
            depth: 3,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(imp.nodes.iter().any(|n| n.qname.as_deref() == Some("middle_step")));
    assert!(imp.nodes.iter().any(|n| n.qname.as_deref() == Some("top_entry")));
    assert!(imp.affected_packages.contains(&"cargo:core_lib@crates/core".to_owned()));
    assert!(imp.affected_packages.contains(&"cargo:app_bin@crates/app".to_owned()));

    // Verify ZERO raw `blake3:` object IDs leak in JSON output!
    let imp_json = serde_json::to_string(&imp).unwrap();
    assert!(!imp_json.contains("blake3:"));

    // 3. Tier 4 `Ambiguous` (`> 4` candidates for `ambig_fn`) excluded by default, tracked in `suppressed_ambiguous_count`,
    //    and included when `include_heuristic = true`!
    let no_heur = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            symbols: vec!["top_entry".into()],
            direction: ImpactDirection::Callees,
            depth: 3,
            include_heuristic: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(no_heur.suppressed_ambiguous_count >= 5);
    assert!(!no_heur.nodes.iter().any(|n| n.qname.as_deref() == Some("ambig_fn")));

    let with_heur = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            symbols: vec!["top_entry".into()],
            direction: ImpactDirection::Callees,
            depth: 3,
            include_heuristic: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(with_heur.nodes.iter().any(|n| n.qname.as_deref() == Some("ambig_fn")));

    // 4. Bidirectional `--from top_entry --to leaf_compute` shortest simple path!
    let paths_res = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            from: Some("top_entry".into()),
            to: Some("leaf_compute".into()),
            depth: 4,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(paths_res.paths.len(), 1);
    let path_names: Vec<&str> = paths_res.paths[0]
        .node_indices
        .iter()
        .map(|&i| paths_res.nodes[i].qname.as_deref().unwrap_or(""))
        .collect();
    assert_eq!(path_names, vec!["top_entry", "middle_step", "leaf_compute"]);
}

#[test]
fn hub_dampening_caps_high_degree_nodes_and_prioritizes_production_over_tests() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "hub_repo";

    let mut files = BTreeMap::new();
    files.insert("src/leaf.rs".into(), b"pub fn leaf_sym() {}\n".to_vec());
    files.insert(
        "src/hub.rs".into(),
        b"use crate::leaf::leaf_sym;\npub fn hot_hub() { leaf_sym(); }\n".to_vec(),
    );
    // Create 200 test callers + 80 production callers of `hot_hub` (> HUB_DAMPEN_THRESHOLD = 256).
    for i in 0..200usize {
        files.insert(
            format!("tests/t_{i:03}.rs"),
            format!("use crate::hub::hot_hub;\npub fn test_caller_{i}() {{ hot_hub(); }}\n")
                .into_bytes(),
        );
    }
    for i in 0..80usize {
        files.insert(
            format!("src/prod_{i:03}.rs"),
            format!("use crate::hub::hot_hub;\npub fn prod_caller_{i}() {{ hot_hub(); }}\n")
                .into_bytes(),
        );
    }
    assert!(files.len() > HUB_DAMPEN_THRESHOLD);

    let tree_id = store_tree(&store, &files);
    let rev_id = store_rev(&store, tree_id, vec![], vec![], "hub");

    let res = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            symbols: vec!["leaf_sym".into()],
            direction: ImpactDirection::Callers,
            depth: 3,
            max_nodes: 500,
            deadline_ms: Some(3000),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(res.hub_dampened_nodes >= 1, "expected hub dampening to trigger");
    let hub_node = res
        .nodes
        .iter()
        .find(|n| n.qname.as_deref() == Some("hot_hub"))
        .expect("hot_hub node");
    assert!(hub_node.hub_dampened);
    assert!(res.truncated);
    // All 64 expanded callers of `hot_hub` must be production files (`src/prod_*`), prioritized before `tests/`!
    let depth2_nodes: Vec<_> = res.nodes.iter().filter(|n| n.depth == 2).collect();
    assert!(!depth2_nodes.is_empty());
    assert!(
        depth2_nodes.iter().all(|n| !n.is_test),
        "expected production callers ranked before test callers"
    );
}

// ── 6. `0x05` `PkgOwnersSnapshot`, `DirLanguageCensus`, Map & `@` Overlay ───

#[test]
fn repo_map_uses_pkg_owners_snapshot_dir_census_compare_and_read_only_overlay() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "map_repo";

    let tree1 = store_tree(
        &store,
        &BTreeMap::from([
            (
                "Cargo.toml".into(),
                b"[workspace]\nmembers = [\"native/core\"]\n".to_vec(),
            ),
            (
                "native/core/Cargo.toml".into(),
                b"[package]\nname = \"wot_core\"\nversion = \"0.1.0\"\n".to_vec(),
            ),
            (
                "native/core/src/lib.rs".into(),
                b"pub fn core_api() -> u32 { 1 }\n".to_vec(),
            ),
            (
                "apps/wot_api/src/srv.erl".into(),
                b"-module(srv).\n-export([start/0]).\nstart() -> ok.\n".to_vec(),
            ),
            ("web/index.ts".into(), b"export const VERSION = 1;\n".to_vec()),
            ("OWNERS".into(), b"owners = [\"alice\"]\n".to_vec()),
            (
                ".wot/checks/rust-test.toml".into(),
                b"name = \"rust-test\"\nkind = \"test\"\ncmd = [\"cargo\", \"test\"]\ninputs = [\"native/**\"]\npackage_adapter = \"cargo\"\n"
                    .to_vec(),
            ),
        ]),
    );
    let rev1 = store_rev(&store, tree1, vec![], vec![], "v1");
    put_main_seq_entry(&store, repo, 1, &rev1, &tree1, 100).unwrap();

    // 1. Cold unindexed `read_only = true` map returns `index_tier: "pkg_graph"`, `graph_indexed: false`
    //    and writes ZERO KV keys!
    let cold = build_repo_map(
        &store,
        repo,
        Some(&tree1),
        &BTreeMap::new(),
        None,
        true,
        &RepoMapOptions::default(),
    )
    .unwrap();
    assert_eq!(cold.index_tier, "pkg_graph");
    assert!(!cold.graph_indexed);
    assert!(cold.packages.iter().any(|p| p.name == "wot_core"));
    assert!(cold.directories.iter().any(|d| d.dir == "apps/wot_api" && d.primary_lang == "erlang"));
    assert!(cold.directories.iter().any(|d| d.dir == "web" && d.primary_lang == "typescript"));
    assert_eq!(cold.owners.len(), 1);
    assert_eq!(cold.checks.len(), 1);
    assert!(
        store
            .kv_prefix_scan(
                KvPartition::Derived,
                &derived_key(repo, DERIVED_KIND_CODE_GRAPH, &[]),
            )
            .unwrap()
            .is_empty(),
        "read_only map must perform zero Derived KV writes"
    );

    // 2. Run `derive_step` -> populates `0x01`, `0x04`, `0x05`; then backfill checkpoint -> `0x07`!
    derive_step(&store, repo, 1).unwrap();
    let warm = build_repo_map(
        &store,
        repo,
        Some(&tree1),
        &BTreeMap::new(),
        None,
        true,
        &RepoMapOptions::default(),
    )
    .unwrap();
    assert!(warm.graph_indexed);
    assert_eq!(warm.index_tier, "ast");
    let snap = load_or_build_pkg_owners_snapshot(&store, repo, Some(&tree1), &BTreeMap::new(), true)
        .unwrap();
    assert_eq!(snap.checks.len(), 1);

    // 3. `--compare` structural diff against an expanded tree2 with a new crate & check!
    let tree2 = store_tree(
        &store,
        &BTreeMap::from([
            (
                "Cargo.toml".into(),
                b"[workspace]\nmembers = [\"native/core\", \"native/cli\"]\n".to_vec(),
            ),
            (
                "native/core/Cargo.toml".into(),
                b"[package]\nname = \"wot_core\"\nversion = \"0.1.0\"\n".to_vec(),
            ),
            (
                "native/core/src/lib.rs".into(),
                b"pub fn core_api() -> u32 { 1 }\n".to_vec(),
            ),
            (
                "native/cli/Cargo.toml".into(),
                b"[package]\nname = \"wot_cli\"\nversion = \"0.1.0\"\n[dependencies]\nwot_core = { path = \"../core\" }\n".to_vec(),
            ),
            (
                "native/cli/src/main.rs".into(),
                b"use wot_core::core_api;\npub fn main() { core_api(); }\n".to_vec(),
            ),
            ("OWNERS".into(), b"owners = [\"alice\"]\n".to_vec()),
        ]),
    );
    let cmp_res = build_repo_map(
        &store,
        repo,
        Some(&tree2),
        &BTreeMap::new(),
        None,
        true,
        &RepoMapOptions {
            detail: MapDetail::Standard,
            compare_tree: Some(tree1),
            ..Default::default()
        },
    )
    .unwrap();
    let diff = cmp_res.compare.as_ref().expect("compare diff");
    assert!(diff.added_packages.contains(&"cargo:wot_cli@native/cli".to_owned()));
    assert!(diff.removed_dirs.contains(&"apps/wot_api".to_owned()));
    assert!(diff.removed_checks.contains(&"rust-test".to_owned()));
}

// ── 7. ACL Pre-Counting Zero-Leak (`public/A -> denied/H -> public/B`) ──────

#[test]
fn acl_pre_counting_zero_leak_blocks_transitive_bridge_through_denied_file() {
    let tmp = tempdir().unwrap();
    let store = LooseStore::open(tmp.path()).unwrap();
    let repo = "acl_bridge_repo";

    let tree_id = store_tree(
        &store,
        &BTreeMap::from([
            (
                "public/b.rs".into(),
                b"pub fn public_leaf() -> u32 { 99 }\n".to_vec(),
            ),
            (
                "denied/h.rs".into(),
                b"use crate::public::b::public_leaf;\npub fn secret_bridge() -> u32 { public_leaf() }\n".to_vec(),
            ),
            (
                "public/a.rs".into(),
                b"use crate::denied::h::secret_bridge;\npub fn public_entry() -> u32 { secret_bridge() }\n".to_vec(),
            ),
            ("denied/OWNERS".into(), b"owners = [\"sec_team\"]\n".to_vec()),
        ]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], "acl bridge");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    // Populate full unrestricted derived cache first so we also test warm-cache isolation!
    backfill_code_graph_checkpoint(&store, repo, 1, &tree_id).unwrap();

    let can_see = |p: &str| !p.starts_with("denied/");

    // 1. Callers of `public_leaf` under restricted `can_see`: ZERO reachability to `denied/h.rs` OR `public/a.rs`!
    let callers = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        Some(&can_see),
        true,
        &ImpactOptions {
            symbols: vec!["public_leaf".into()],
            direction: ImpactDirection::Callers,
            depth: 4,
            include_heuristic: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(callers.nodes.len(), 1);
    assert_eq!(callers.nodes[0].path, "public/b.rs");
    assert!(callers.edges.is_empty());

    // 2. Callees of `public_entry` under restricted `can_see`: `secret_bridge` stays opaque external!
    let callees = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        Some(&can_see),
        true,
        &ImpactOptions {
            symbols: vec!["public_entry".into()],
            direction: ImpactDirection::Callees,
            depth: 4,
            include_heuristic: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(callees.nodes.len(), 1);
    assert_eq!(callees.nodes[0].path, "public/a.rs");
    assert!(callees.edges.is_empty());

    // 3. Bidirectional `--from public_entry --to public_leaf`: ZERO paths!
    let bidir = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        Some(&can_see),
        true,
        &ImpactOptions {
            from: Some("public_entry".into()),
            to: Some("public_leaf".into()),
            depth: 6,
            include_heuristic: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(bidir.paths.is_empty());

    // Verify ZERO denied path, symbol, owner, or "hidden_edges" hints leak in serialized JSON!
    for json in [
        serde_json::to_string(&callers).unwrap(),
        serde_json::to_string(&callees).unwrap(),
        serde_json::to_string(&bidir).unwrap(),
    ] {
        assert!(!json.contains("denied/"));
        assert!(!json.contains("secret_bridge"));
        assert!(!json.contains("hidden_edges"));
        assert!(!json.contains("sec_team"));
    }

    // 4. `build_repo_map` also pre-filters `denied/` out of counts, dirs, hubs, and owners!
    let map = build_repo_map(
        &store,
        repo,
        Some(&tree_id),
        &BTreeMap::new(),
        Some(&can_see),
        true,
        &RepoMapOptions {
            detail: MapDetail::Full,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(map.total_files, 2);
    let map_json = serde_json::to_string(&map).unwrap();
    assert!(!map_json.contains("denied"));
    assert!(!map_json.contains("sec_team"));
}

// ── 8. Cryptographic Erasure (`purge_code_graph_and_scip_for_blobs`) ────────

#[test]
fn purge_code_graph_and_scip_for_blobs_leaves_zero_residuals_in_derived() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    let repo = "purge_graph_repo";

    let secret_ident = "ULTRA_SECRET_PURGE_TOKEN_999";
    let secret_path = "secret/purge_me.rs";
    let keep_path = "src/keep.rs";

    let tree_id = store_tree(
        &store,
        &BTreeMap::from([
            (
                secret_path.into(),
                format!("pub fn {secret_ident}() -> u32 {{ 1 }}\n").into_bytes(),
            ),
            (
                keep_path.into(),
                b"pub fn kept_public_fn() -> u32 { 2 }\n".to_vec(),
            ),
            (
                "Cargo.toml".into(),
                b"[package]\nname = \"purge_demo\"\nversion = \"0.1.0\"\n".to_vec(),
            ),
        ]),
    );
    let rev_id = store_rev(&store, tree_id, vec![], vec![], "with secret");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    // Populate ALL derived partitions: `kind = 3` (trigram), `kind = 6` (SCIP), `kind = 8` (`0x01..0x07`).
    derive_step(&store, repo, 1).unwrap();
    backfill_code_graph_checkpoint(&store, repo, 1, &tree_id).unwrap();
    load_or_build_scip_index(&store, repo, &rev_id).unwrap();

    let scip_proto = encode_scip_protobuf_ext(&[ScipExtProtoDoc {
        relative_path: secret_path.into(),
        language: "rust".into(),
        records: vec![ScipRecV2 {
            record: SymbolRecord {
                name: secret_ident.into(),
                symbol: format!("rust-analyzer cargo purge_demo 0.1.0 {secret_ident}()."),
                role: SymbolRole::Definition,
                kind: SymbolKind::Function,
                path: secret_path.into(),
                line: 1,
                column: 8,
                end_line: 1,
                end_column: 36,
                language: "rust".into(),
            },
            enclosing_start_line: Some(1),
            enclosing_end_line: Some(1),
            doc_byte_len: None,
        }],
        relationships: Vec::new(),
        documentation: BTreeMap::new(),
    }]);
    ingest_scip_ext_for_rev(&store, repo, &rev_id, &scip_proto).unwrap();
    // Verify `.scip` ingestion and `load_or_build_scip_index` wrote ZERO legacy `kind = 6` rows!
    assert!(
        store
            .kv_prefix_scan(
                KvPartition::Derived,
                &wot_derived::derived_key(repo, DERIVED_KIND_SCIP, &[]),
            )
            .unwrap()
            .is_empty(),
        "symbol indexing and .scip ingestion must not dual-write into legacy kind = 6"
    );
    // Seed a pre-existing legacy on-disk `kind = 6` row to verify legacy `kind = 6` purge scrubbing remains active!
    store
        .kv_put(
            KvPartition::Derived,
            &wot_derived::scip_index_key(repo, &rev_id),
            secret_ident.as_bytes(),
        )
        .unwrap();

    let secret_blob = find_blob_id_in_tree(&store, &tree_id, secret_path);
    let keep_blob = find_blob_id_in_tree(&store, &tree_id, keep_path);
    assert!(
        store
            .kv_get(KvPartition::Derived, &blob_fragment_key(repo, &secret_blob))
            .unwrap()
            .is_some()
    );
    assert!(read_graph_meta(&store, repo).unwrap().is_some());

    // Purge the sensitive blob and scrub `kind = 3, 6, 8`!
    let purge_rep = store.purge_blob_with_chunks(&secret_blob, 500).unwrap();
    let mut gone: HashSet<ObjectId> = purge_rep.scrubbed_chunks.into_iter().collect();
    gone.insert(secret_blob);

    let scrub = purge_code_graph_and_scip_for_blobs(&store, &[repo.to_owned()], &gone).unwrap();
    assert!(scrub.kind3_dropped > 0);
    assert!(scrub.kind6_dropped > 0);
    assert!(scrub.kind8_dropped > 0);

    // Verify ZERO occurrences of purged `blob_id`, identifier, or path remain in `kind = 3, 6, 8`!
    for (k, v) in store.kv_prefix_scan(KvPartition::Derived, &[]).unwrap() {
        let rlen = u16::from_be_bytes([k[0], k[1]]) as usize;
        let kind = k[2 + rlen];
        if matches!(
            kind,
            DERIVED_KIND_TRIGRAM | DERIVED_KIND_SCIP | DERIVED_KIND_CODE_GRAPH
        ) {
            assert!(
                !k.windows(32).any(|w| w == secret_blob.as_bytes()),
                "purged blob_id survived in Derived key (kind={kind})"
            );
            assert!(
                !v.windows(32).any(|w| w == secret_blob.as_bytes()),
                "purged blob_id survived in Derived value (kind={kind})"
            );
            assert!(
                !v.windows(secret_ident.len())
                    .any(|w| w == secret_ident.as_bytes()),
                "purged identifier survived in Derived value (kind={kind})"
            );
            assert!(
                !v.windows(secret_path.len())
                    .any(|w| w == secret_path.as_bytes()),
                "purged path survived in Derived value (kind={kind})"
            );
        }
    }

    // Verify clean sibling `src/keep.rs` `0x01` `BlobFragment` survived intact!
    assert!(
        store
            .kv_get(KvPartition::Derived, &blob_fragment_key(repo, &keep_blob))
            .unwrap()
            .is_some(),
        "unpurged sibling BlobFragment must survive scrub"
    );
    // Verify `0x07` GraphMeta was invalidated since checkpoint lost a purged file!
    assert!(read_graph_meta(&store, repo).unwrap().is_none());

    // Sanity check `blake3_trunc8` collision helper isn't unused
    assert_eq!(blake3_trunc8(keep_path.as_bytes()).len(), 8);
    // Sanity check `WriteBatch` import isn't unused
    assert!(WriteBatch::new().is_empty());
}

#[test]
fn cold_impact_prioritizes_seed_paths_and_reports_deadline_and_graph_indexed() {
    let dir = tempdir().unwrap();
    let store = FjallPackStore::open(dir.path()).unwrap();
    let repo = "cold_priority_repo";

    let mut files = BTreeMap::new();
    for i in 0..40 {
        files.insert(
            format!("crates/a_{i:02}/src/lib.rs"),
            format!("pub fn noise_{i}() -> u32 {{ {i} }}\n").into_bytes(),
        );
    }
    files.insert(
        "crates/z_seed/src/provenance.rs".into(),
        b"pub struct BuildProvenance { pub id: u64 }\npub fn verify_prov(p: &BuildProvenance) -> u64 { p.id }\n".to_vec(),
    );

    let tree_id = store_tree(&store, &files);
    let rev_id = store_rev(&store, tree_id, vec![], vec![], "cold unindexed tree");
    put_main_seq_entry(&store, repo, 1, &rev_id, &tree_id, 100).unwrap();

    // Verify cold unindexed repo with explicit target path + symbol + expired deadline (`0ms`):
    // `z_seed/src/provenance.rs` must still be prioritized & scanned so `seeds` is non-empty,
    // `graph_indexed` is `false`, and `truncated` / `truncation_reason: "deadline"` are recorded.
    let res = compute_impact(
        &store,
        repo,
        Some(&rev_id),
        Some(&tree_id),
        &BTreeMap::new(),
        None,
        true,
        &ImpactOptions {
            paths: vec!["crates/z_seed/src/provenance.rs".into()],
            symbols: vec!["BuildProvenance".into()],
            direction: ImpactDirection::Callers,
            depth: 2,
            deadline_ms: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!res.graph_indexed);
    assert!(!res.seeds.is_empty(), "seed file must be scanned first even on tight deadline");
    assert!(res.nodes.iter().any(|n| n.path == "crates/z_seed/src/provenance.rs"));
    assert!(res.truncated);
    assert_eq!(res.truncation_reason.as_deref(), Some("deadline"));
}
