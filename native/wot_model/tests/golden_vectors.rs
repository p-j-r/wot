//! Integration tests verifying all 8 G0 golden JSON vectors byte-for-byte (§23, §24.2).
//!
//! Each vector in `test/vectors/*.json` is read from disk, reconstructed from its
//! JSON `input` fields, encoded to strict RFC 8949 §4.2.1 Core Deterministic CBOR,
//! verified against `cbor_hex` and `object_id` (`blake3:<64hex>`), decoded back via
//! `WotObject::from_cbor_bytes`, and cross-checked with `ciborium`.

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use serde_json::Value;
use wot_model::{
    ActionEnvVar, ActionKind, ActionObject, ActionResultCore, ActionResultObject, BlobChunkRef,
    BlobObject, CanonicalGitExtra, ChangeId, ChangedEntry, ChangedOp, ChunkObject, CoAuthor,
    ConflictObject, ConflictRole, ConflictSide, EntryId, EntryKind, GitExtraHeader, GitUnusualMode,
    Platform, PrincipalKind, Provenance, RevisionObject, Timestamps, ToolchainSpec, ToolchainTool,
    TreeEntry, TreeObject, ViaEntry, WotObject, chunk_blob_bytes, parse_diagnostics_json,
    serialize_diagnostics_json, ByChain,
};
use wot_proto::ObjectId;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test")
        .join("vectors")
}

fn load_vector(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

fn assert_vector_matches(v: &Value, expected_tag: u8, obj: &WotObject) {
    assert_eq!(v["schema_version"].as_u64().unwrap(), 1);
    assert_eq!(v["tag"].as_u64().unwrap(), u64::from(expected_tag));
    assert_eq!(obj.tag() as u8, expected_tag);

    let encoded = obj.to_cbor_bytes().unwrap();
    let actual_hex = hex::encode(&encoded);
    assert_eq!(actual_hex, v["cbor_hex"].as_str().unwrap());

    let actual_id = ObjectId::hash_bytes(&encoded);
    assert_eq!(actual_id.to_string(), v["object_id"].as_str().unwrap());

    let decoded = WotObject::from_cbor_bytes(&encoded).unwrap();
    assert_eq!(&decoded, obj);

    // Independent ciborium check: verify ciborium parses the same bytes cleanly.
    let _cib: ciborium::Value = ciborium::de::from_reader(encoded.as_slice()).unwrap();
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn oid(s: &str) -> ObjectId {
    ObjectId::from_str(s).unwrap()
}

fn entry_id(kind: EntryKind, s: &str) -> EntryId {
    match kind {
        EntryKind::Gitlink => {
            let b = hex_bytes(s);
            let arr: [u8; 20] = b.try_into().unwrap();
            EntryId::GitOid(arr)
        }
        _ => EntryId::Wot(oid(s)),
    }
}

fn parse_entry_kind(u: u64) -> EntryKind {
    EntryKind::from_u8(u8::try_from(u).unwrap()).unwrap()
}

fn parse_principal_kind(u: u64) -> PrincipalKind {
    PrincipalKind::from_u8(u8::try_from(u).unwrap()).unwrap()
}

#[test]
fn verify_chunk_vector() {
    let v = load_vector("chunk.json");
    let raw = hex_bytes(v["input"]["data_hex"].as_str().unwrap());
    assert_eq!(
        std::str::from_utf8(&raw).unwrap(),
        v["input"]["data_utf8"].as_str().unwrap()
    );
    let obj = WotObject::Chunk(ChunkObject { data: raw });
    assert_vector_matches(&v, 1, &obj);
}

#[test]
fn verify_blob_inline_vector() {
    let v = load_vector("blob_inline.json");
    let raw = v["input"]["data_utf8"].as_str().unwrap().as_bytes().to_vec();
    assert_eq!(raw.len() as u64, v["input"]["total_size"].as_u64().unwrap());
    let obj = WotObject::Blob(BlobObject::Inline(raw));
    assert_vector_matches(&v, 0, &obj);
}

#[test]
fn verify_blob_chunked_vector() {
    let v = load_vector("blob_chunked.json");
    let total_size = v["input"]["total_size"].as_u64().unwrap();
    let chunks: Vec<BlobChunkRef> = v["input"]["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| BlobChunkRef {
            chunk_id: oid(c["chunk_id"].as_str().unwrap()),
            chunk_len: c["chunk_len"].as_u64().unwrap(),
        })
        .collect();
    let obj = WotObject::Blob(BlobObject::Chunked { total_size, chunks });
    assert_vector_matches(&v, 0, &obj);

    // Also verify deterministic FastCDC 5.0.0 input reproduces exact chunk_id & chunk_len sequence.
    let len = usize::try_from(total_size).unwrap();
    let mut x: u64 = 0x776f_745f_6730_3236;
    let mut buf = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        buf.push((x >> 24) as u8);
    }
    let chunked = chunk_blob_bytes(&buf).unwrap();
    assert!(chunked.chunks.len() >= 2, "expected multi-chunk blob");
    assert_eq!(WotObject::Blob(chunked.blob), obj);
}

#[test]
fn verify_tree_vector() {
    let v = load_vector("tree.json");
    let extra_in = &v["input"]["canonical_git_extra"];
    let git_extra = CanonicalGitExtra {
        raw_gpg_headers: extra_in["raw_gpg_headers_hex"]
            .as_str()
            .map(hex_bytes),
        non_utf8_encoding: extra_in["non_utf8_encoding"]
            .as_str()
            .map(str::to_owned),
        extra_headers: extra_in["extra_headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| GitExtraHeader {
                key: h["key"].as_str().unwrap().as_bytes().to_vec(),
                value: h["value"].as_str().unwrap().as_bytes().to_vec(),
            })
            .collect(),
        unusual_modes: extra_in["unusual_modes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| GitUnusualMode {
                path: m["path"].as_str().unwrap().as_bytes().to_vec(),
                mode: u32::try_from(m["mode"].as_u64().unwrap()).unwrap(),
            })
            .collect(),
        empty_dir_paths: extra_in["empty_dir_paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().as_bytes().to_vec())
            .collect(),
    };
    let extra_bytes = git_extra.to_cbor_bytes().unwrap();
    assert_eq!(
        hex::encode(&extra_bytes),
        v["canonical_git_extra_cbor_hex"].as_str().unwrap()
    );
    let git_meta_hash = git_extra.git_meta_hash().unwrap().unwrap();
    assert_eq!(
        git_meta_hash.to_string(),
        v["input"]["git_meta_hash"].as_str().unwrap()
    );

    let entries: Vec<TreeEntry> = v["input"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let kind = parse_entry_kind(e["kind"].as_u64().unwrap());
            TreeEntry {
                name: e["name"].as_str().unwrap().as_bytes().to_vec(),
                kind,
                id: entry_id(kind, e["id"].as_str().unwrap()),
                size: e["size"].as_u64().unwrap(),
            }
        })
        .collect();

    let tree = TreeObject::new(entries, Some(git_meta_hash)).unwrap();
    // Verify git tree sort placed "foo-bar" (file) before "foo" (tree = "foo/").
    assert_eq!(tree.entries[0].name, b"foo-bar");
    assert_eq!(tree.entries[1].name, b"foo");
    assert_vector_matches(&v, 2, &WotObject::Tree(tree));
}

#[test]
fn verify_revision_vector() {
    let v = load_vector("revision.json");
    let inp = &v["input"];
    let change_id = ChangeId::from_uuid(uuid::Uuid::parse_str(inp["change_id"].as_str().unwrap()).unwrap());
    assert_eq!(
        change_id.to_k_to_z(),
        v["change_id_k_to_z"].as_str().unwrap()
    );

    let changed = inp["changed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let new_kind = c["new_kind"].as_u64().map(parse_entry_kind);
            let new_id = c["new_id"].as_str().map(|s| {
                entry_id(new_kind.unwrap_or(EntryKind::File), s)
            });
            ChangedEntry {
                path: c["path"].as_str().unwrap().as_bytes().to_vec(),
                op: ChangedOp::from_u8(u8::try_from(c["op"].as_u64().unwrap()).unwrap()).unwrap(),
                new_kind,
                new_id,
                old_kind: c["old_kind"].as_u64().map(parse_entry_kind),
                old_path: c["old_path"].as_str().map(|s| s.as_bytes().to_vec()),
            }
        })
        .collect();

    let by = ByChain {
        user_id: inp["by"]["user_id"].as_str().unwrap().to_owned(),
        via: inp["by"]["via"]
            .as_array()
            .unwrap()
            .iter()
            .map(|hop| ViaEntry {
                kind: parse_principal_kind(hop["kind"].as_u64().unwrap()),
                id: hop["id"].as_str().unwrap().to_owned(),
            })
            .collect(),
        name: inp["by"]["name"].as_str().unwrap().to_owned(),
        email: inp["by"]["email"].as_str().unwrap().to_owned(),
    };

    let provenance = Provenance {
        goal_id: inp["provenance"]["goal_id"].as_str().map(str::to_owned),
        session_id: inp["provenance"]["session_id"].as_str().map(str::to_owned),
        turn: inp["provenance"]["turn"].as_u64(),
    };

    let timestamps = Timestamps {
        author_ns: inp["timestamps"]["author_ns"].as_i64().unwrap(),
        author_tz_min: i32::try_from(inp["timestamps"]["author_tz_min"].as_i64().unwrap()).unwrap(),
        commit_ns: inp["timestamps"]["commit_ns"].as_i64().unwrap(),
        commit_tz_min: i32::try_from(inp["timestamps"]["commit_tz_min"].as_i64().unwrap()).unwrap(),
    };

    let co_authors = inp["co_authors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ca| CoAuthor {
            kind: parse_principal_kind(ca["kind"].as_u64().unwrap()),
            id: ca["id"].as_str().unwrap().to_owned(),
            role: ca["role"].as_str().map(str::to_owned),
        })
        .collect();

    let predecessors = inp["predecessors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| oid(p.as_str().unwrap()))
        .collect();

    let rev = RevisionObject {
        tree: oid(inp["tree"].as_str().unwrap()),
        parents: inp["parents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| oid(p.as_str().unwrap()))
            .collect(),
        changed,
        change_id,
        description: inp["description"].as_str().unwrap().to_owned(),
        by,
        provenance,
        timestamps,
        git_meta_hash: inp["git_meta_hash"].as_str().map(oid),
        co_authors,
        predecessors,
        git_author: inp["git_author"].as_str().map(str::to_owned),
    };

    assert_vector_matches(&v, 3, &WotObject::Revision(rev));
}

#[test]
fn verify_conflict_vector() {
    let v = load_vector("conflict.json");
    let parse_side = |s: &Value| {
        let kind = parse_entry_kind(s["kind"].as_u64().unwrap());
        ConflictSide {
            kind,
            id: entry_id(kind, s["id"].as_str().unwrap()),
            role: ConflictRole::from_u8(u8::try_from(s["role"].as_u64().unwrap()).unwrap())
                .unwrap(),
            change_id: s["change_id"]
                .as_str()
                .map(|u| ChangeId::from_uuid(uuid::Uuid::parse_str(u).unwrap())),
            main_seq: s["main_seq"].as_u64(),
        }
    };

    let removes = v["input"]["removes"]
        .as_array()
        .unwrap()
        .iter()
        .map(parse_side)
        .collect();
    let adds = v["input"]["adds"]
        .as_array()
        .unwrap()
        .iter()
        .map(parse_side)
        .collect();
    let conflict = ConflictObject::new(removes, adds);
    assert_vector_matches(&v, 4, &WotObject::Conflict(conflict));
}

#[test]
fn verify_action_vector() {
    let v = load_vector("action.json");
    let inp = &v["input"];
    let platform = Platform::parse_str(inp["platform"].as_str().unwrap()).unwrap();
    let tools = v["toolchain"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| ToolchainTool {
            tool_name: t["tool_name"].as_str().unwrap().to_owned(),
            bin_blake3: oid(t["bin_blake3"].as_str().unwrap()),
        })
        .collect();
    let tc = ToolchainSpec::new(platform, tools);
    let tc_id = tc.toolchain_id().unwrap();
    assert_eq!(tc_id.to_string(), inp["toolchain_id"].as_str().unwrap());

    let action = ActionObject {
        kind: ActionKind::from_u8(u8::try_from(inp["kind"].as_u64().unwrap()).unwrap()).unwrap(),
        argv: inp["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
        env: inp["env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| ActionEnvVar {
                name: e["name"].as_str().unwrap().to_owned(),
                value: e["value"].as_str().unwrap().to_owned(),
            })
            .collect(),
        relative_cwd: inp["relative_cwd"].as_str().unwrap().to_owned(),
        input_root: oid(inp["input_root"].as_str().unwrap()),
        toolchain_id: tc_id,
        platform,
        declared_outputs: inp["declared_outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
        registry_allowlist: inp["registry_allowlist"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
    };
    assert_vector_matches(&v, 5, &WotObject::Action(action));
}

#[test]
fn verify_action_result_vector() {
    let v = load_vector("action_result.json");
    let inp = &v["input"];

    let diag_json = v["diagnostics_json_utf8"].as_str().unwrap().as_bytes();
    let diag_items = parse_diagnostics_json(diag_json).unwrap();
    assert_eq!(serialize_diagnostics_json(&diag_items).unwrap(), diag_json);
    let diag_blob_id = WotObject::Blob(BlobObject::Inline(diag_json.to_vec()))
        .object_id()
        .unwrap();
    assert_eq!(
        diag_blob_id.to_string(),
        inp["core"]["diagnostics"].as_str().unwrap()
    );

    let core = ActionResultCore {
        action_id: oid(inp["core"]["action_id"].as_str().unwrap()),
        exit_code: i32::try_from(inp["core"]["exit_code"].as_i64().unwrap()).unwrap(),
        stdout: oid(inp["core"]["stdout"].as_str().unwrap()),
        stderr: oid(inp["core"]["stderr"].as_str().unwrap()),
        output_tree: oid(inp["core"]["output_tree"].as_str().unwrap()),
        diagnostics: Some(diag_blob_id),
        produced_ns: inp["core"]["produced_ns"].as_i64().unwrap(),
    };
    assert_eq!(
        hex::encode(core.to_cbor_bytes().unwrap()),
        v["core_cbor_hex"].as_str().unwrap()
    );

    let executor_pubkey: [u8; 32] = hex_bytes(inp["executor_pubkey_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let ed25519_sig: [u8; 64] = hex_bytes(inp["ed25519_sig_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let duration_ms = inp["duration_ms"].as_u64().unwrap();

    let ar = ActionResultObject {
        core,
        executor_pubkey,
        ed25519_sig,
        duration_ms,
    };
    ar.verify_signature().unwrap();
    assert_vector_matches(&v, 6, &WotObject::ActionResult(ar));
}
