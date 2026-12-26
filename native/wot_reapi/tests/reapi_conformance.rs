//! Full gRPC loopback REAPI v2 + ByteStream conformance, `KvPartition::ReapiDigestMap`
//! persistence, `acl_domain_hash` isolation, and `sign_results` provenance tests
//! (Plan v7 §§10, 18.1, 19.2, 20.1, 22.2 item 10, 23 G8, 24.2 G8).

use std::collections::BTreeSet;
use std::sync::Arc;

use prost::Message;
use tempfile::TempDir;
use tonic::{Code, Request};
use wot_model::{
    BlobObject, DelegationGrant, EntryId, EntryKind, PrincipalKind, RepoScope, WotObject,
};
use wot_proto::ObjectId;
use wot_reapi::proto::bytestream::{QueryWriteStatusRequest, ReadRequest, WriteRequest};
use wot_reapi::proto::{
    self, Action, ActionResult, BatchReadBlobsRequest, BatchUpdateBlobsRequest, Command, Digest,
    Directory, DirectoryNode, FileNode, FindMissingBlobsRequest, GetActionResultRequest,
    GetCapabilitiesRequest, GetTreeRequest, NodeProperties, OutputDirectory, OutputFile,
    OutputSymlink, Platform, SymlinkNode, Timestamp, Tree, UInt32Value, UpdateActionResultRequest,
    compressor, digest_function, symlink_absolute_path_strategy,
};
use wot_reapi::{
    ActionResultProvenance, EMPTY_SHA256_HEX, ReapiServerConfig, build_reapi_digest_key,
    ed25519_pubkey_from_seed, ed25519_sign_with_seed, ed25519_verify_strict, parse_reapi_digest,
    sha256_digest, sign_action_result_core, spawn_test_reapi_server,
};
use wot_store::{FjallPackStore, KvPartition, LooseStore, StoreBackend};
use wot_vcs::{
    KvPrincipalDirectory, MachineRecord, SessionRecord, UserRecord, VcsConfig,
};

fn authed<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("valid auth header"),
    );
    req
}

fn pair_machine(
    store: &dyn StoreBackend,
    machine_id: &str,
    seed: &[u8; 32],
    capabilities: &[&str],
    revoked: bool,
) -> [u8; 32] {
    let pubkey = ed25519_pubkey_from_seed(seed);
    let rec = MachineRecord {
        device_pubkey: pubkey,
        capabilities: capabilities.iter().map(|s| (*s).to_owned()).collect(),
        paired_by_user_id: "root_admin".to_owned(),
        paired_ns: 1_700_000_000_000_000_000,
        revoked,
    };
    KvPrincipalDirectory::new(store)
        .put_machine(machine_id, &rec)
        .expect("put_machine");
    pubkey
}

fn seed_user_session(store: &dyn StoreBackend, user_id: &str, token: &str) {
    let dir = KvPrincipalDirectory::new(store);
    dir.put_user(
        user_id,
        &UserRecord {
            display_name: format!("User {user_id}"),
            email: format!("{user_id}@example.com"),
            login_keys: Vec::new(),
            brain_owner: false,
            disabled: false,
        },
    )
    .expect("put_user");
    dir.put_session(
        token,
        &SessionRecord {
            principal_kind: PrincipalKind::User,
            user_id: user_id.to_owned(),
            via: Vec::new(),
            grant: None,
            expires_ns: i64::MAX / 2,
            revoked: false,
            login_key_fp: [0u8; 32],
            login_ns: 1_700_000_000_000_000_000,
            hw_flags: 0,
            auth_method_u8: 0,
            channel_u8: 0,
        },
    )
    .expect("put_session");
}

#[tokio::test]
async fn capabilities_advertises_reapi_v2_sha256_and_disallowed_absolute_symlinks() {
    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn StoreBackend> = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();

    let mut client = srv.capabilities_client().await.unwrap();
    for instance in ["", "wot-monorepo"] {
        let caps = client
            .get_capabilities(GetCapabilitiesRequest {
                instance_name: instance.to_owned(),
            })
            .await
            .unwrap()
            .into_inner();

        let cc = caps.cache_capabilities.expect("cache_capabilities");
        assert_eq!(
            cc.digest_functions,
            vec![digest_function::Value::Sha256 as i32]
        );
        assert!(
            cc.action_cache_update_capabilities
                .expect("update_caps")
                .update_enabled
        );
        assert_eq!(
            cc.symlink_absolute_path_strategy,
            symlink_absolute_path_strategy::Value::Disallowed as i32
        );
        assert_eq!(
            cc.supported_compressors,
            vec![compressor::Value::Identity as i32]
        );
        assert_eq!(caps.low_api_version.unwrap().major, 2);
        let high = caps.high_api_version.unwrap();
        assert_eq!(high.major, 2);
        assert!(high.minor >= 2);
        assert_eq!(
            caps.execution_capabilities
                .unwrap()
                .supported_node_properties,
            vec!["mtime", "unix_mode"]
        );
    }

    assert_eq!(
        client
            .get_capabilities(GetCapabilitiesRequest {
                instance_name: "team/repo".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn cas_batch_roundtrip_and_fjall_reapi_digest_map_persistence() {
    let tmp = TempDir::new().unwrap();
    let fjall_path = tmp.path().join("store");
    let blob_a = b"fn main() { println!(\"hello bazel & buck2\"); }\n";
    let blob_b = b"pub const VERSION: &str = \"0.1.0\";\n";
    let digest_a = sha256_digest(blob_a);
    let digest_b = sha256_digest(blob_b);
    let empty_digest = Digest {
        hash: EMPTY_SHA256_HEX.to_owned(),
        size_bytes: 0,
    };
    let bogus_digest = Digest {
        hash: "11".repeat(32),
        size_bytes: 5,
    };

    let expected_wot_id_a: ObjectId;
    {
        let pack_store = Arc::new(FjallPackStore::open(&fjall_path).unwrap());
        let store: Arc<dyn StoreBackend> = pack_store.clone();
        seed_user_session(&*pack_store, "alice", "tok-alice");
        let srv =
            spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
                .await
                .unwrap();

        let mut cas = srv.cas_client().await.unwrap();

        // 1. Empty blob is implicitly present; non-empty blobs are reported missing.
        let missing = cas
            .find_missing_blobs(authed(
                FindMissingBlobsRequest {
                    instance_name: "repo-alpha".to_owned(),
                    blob_digests: vec![empty_digest.clone(), digest_a.clone(), digest_b.clone()],
                    digest_function: digest_function::Value::Sha256 as i32,
                },
                "tok-alice",
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            missing.missing_blob_digests,
            vec![digest_a.clone(), digest_b.clone()]
        );

        // 2. BatchUpdateBlobs: two valid blobs + one mismatched SHA-256 payload.
        let update_resp = cas
            .batch_update_blobs(authed(
                BatchUpdateBlobsRequest {
                    instance_name: "repo-alpha".to_owned(),
                    requests: vec![
                        proto::batch_update_blobs_request::Request {
                            digest: Some(digest_a.clone()),
                            data: blob_a.to_vec(),
                            compressor: compressor::Value::Identity as i32,
                        },
                        proto::batch_update_blobs_request::Request {
                            digest: Some(digest_b.clone()),
                            data: blob_b.to_vec(),
                            compressor: compressor::Value::Identity as i32,
                        },
                        proto::batch_update_blobs_request::Request {
                            digest: Some(bogus_digest.clone()),
                            data: b"wrong".to_vec(),
                            compressor: compressor::Value::Identity as i32,
                        },
                    ],
                    digest_function: digest_function::Value::Sha256 as i32,
                },
                "tok-alice",
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(update_resp.responses.len(), 3);
        assert_eq!(update_resp.responses[0].status.as_ref().unwrap().code, 0);
        assert_eq!(update_resp.responses[1].status.as_ref().unwrap().code, 0);
        assert_eq!(
            update_resp.responses[2].status.as_ref().unwrap().code,
            Code::InvalidArgument as i32
        );

        // 3. Multi-repo isolation: `repo-beta` must NOT see `repo-alpha`'s blobs.
        let beta_missing = cas
            .find_missing_blobs(authed(
                FindMissingBlobsRequest {
                    instance_name: "repo-beta".to_owned(),
                    blob_digests: vec![digest_a.clone()],
                    digest_function: 0,
                },
                "tok-alice",
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(beta_missing.missing_blob_digests, vec![digest_a.clone()]);

        // 4. BatchReadBlobs returns exact verified bytes + NOT_FOUND for bogus digest.
        let read_resp = cas
            .batch_read_blobs(authed(
                BatchReadBlobsRequest {
                    instance_name: "repo-alpha".to_owned(),
                    digests: vec![
                        empty_digest.clone(),
                        digest_a.clone(),
                        digest_b.clone(),
                        bogus_digest.clone(),
                    ],
                    acceptable_compressors: vec![compressor::Value::Identity as i32],
                    digest_function: digest_function::Value::Sha256 as i32,
                },
                "tok-alice",
            ))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(read_resp.responses.len(), 4);
        assert!(read_resp.responses[0].data.is_empty());
        assert_eq!(read_resp.responses[1].data, blob_a);
        assert_eq!(read_resp.responses[2].data, blob_b);
        assert_eq!(
            read_resp.responses[3].status.as_ref().unwrap().code,
            Code::NotFound as i32
        );

        // 5. Inspect `KvPartition::ReapiDigestMap` directly: exact 32-byte `blake3_raw(32)` value.
        let (sha_a, _) = parse_reapi_digest(&digest_a).unwrap();
        let kv_key = build_reapi_digest_key("repo-alpha", &sha_a).unwrap();
        let raw_val = pack_store
            .kv_get(KvPartition::ReapiDigestMap, &kv_key)
            .unwrap()
            .expect("reapi_digest_map entry present");
        assert_eq!(raw_val.len(), 32);
        expected_wot_id_a = ObjectId::from_slice(&raw_val).unwrap();
        let model_obj = pack_store.get_model_object(&expected_wot_id_a).unwrap();
        assert_eq!(model_obj, WotObject::Blob(BlobObject::Inline(blob_a.to_vec())));

        srv.shutdown().await.unwrap();
    }

    // 6. Reopen `FjallPackStore` from disk to prove `ReapiDigestMap` + pack segments persist across restarts.
    let reopened = Arc::new(FjallPackStore::open(&fjall_path).unwrap());
    let (sha_a, _) = parse_reapi_digest(&digest_a).unwrap();
    let kv_key = build_reapi_digest_key("repo-alpha", &sha_a).unwrap();
    let persisted_val = reopened
        .kv_get(KvPartition::ReapiDigestMap, &kv_key)
        .unwrap()
        .expect("persisted across FjallPackStore reopen");
    assert_eq!(ObjectId::from_slice(&persisted_val).unwrap(), expected_wot_id_a);
    assert_eq!(
        reopened.get_model_object(&expected_wot_id_a).unwrap(),
        WotObject::Blob(BlobObject::Inline(blob_a.to_vec()))
    );
}

#[tokio::test]
async fn bytestream_chunked_write_resume_and_fastcdc_large_blob_read() {
    let tmp = TempDir::new().unwrap();
    let pack_store = Arc::new(FjallPackStore::open(tmp.path().join("store")).unwrap());
    let store: Arc<dyn StoreBackend> = pack_store.clone();
    seed_user_session(&*pack_store, "alice", "tok-alice");
    let cfg = ReapiServerConfig {
        read_chunk_bytes: 32 * 1024, // 32 KiB chunks to exercise multi-frame streaming
        ..ReapiServerConfig::default()
    };
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), cfg)
        .await
        .unwrap();

    let mut bs = srv.bytestream_client().await.unwrap();

    // Generate an 8.5 MiB deterministic payload (> FASTCDC_MAX_BYTES = 8 MiB) so Wot is
    // guaranteed to split it into >= 2 FastCDC `ChunkObject`s under `BlobObject::Chunked`!
    let total_size: usize = 8 * 1024 * 1024 + 512 * 1024;
    let payload: Vec<u8> = (0..total_size)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    let digest = sha256_digest(&payload);
    let write_res_name = format!(
        "buck2-repo/uploads/550e8400-e29b-41d4-a716-446655440000/blobs/{}/{}",
        digest.hash, digest.size_bytes
    );

    // Phase 1: stream the first 2 MiB in 128 KiB chunks WITHOUT `finish_write = true`.
    let split_at = 2 * 1024 * 1024;
    let mut part1_reqs = Vec::new();
    let mut off = 0usize;
    for chunk in payload[..split_at].chunks(128 * 1024) {
        part1_reqs.push(WriteRequest {
            resource_name: if off == 0 {
                write_res_name.clone()
            } else {
                String::new()
            },
            write_offset: off as i64,
            finish_write: false,
            data: chunk.to_vec(),
        });
        off += chunk.len();
    }
    let part1_resp = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(part1_reqs),
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(part1_resp.committed_size, split_at as i64);

    // QueryWriteStatus reports partial progress (`complete == false`).
    let status1 = bs
        .query_write_status(authed(
            QueryWriteStatusRequest {
                resource_name: write_res_name.clone(),
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status1.committed_size, split_at as i64);
    assert!(!status1.complete);

    // Phase 2: resume from `split_at` to `total_size` with `finish_write = true`.
    let mut part2_reqs = Vec::new();
    let rem_chunks: Vec<&[u8]> = payload[split_at..].chunks(256 * 1024).collect();
    for (idx, chunk) in rem_chunks.iter().enumerate() {
        let is_last = idx + 1 == rem_chunks.len();
        part2_reqs.push(WriteRequest {
            resource_name: if idx == 0 {
                write_res_name.clone()
            } else {
                String::new()
            },
            write_offset: off as i64,
            finish_write: is_last,
            data: (*chunk).to_vec(),
        });
        off += chunk.len();
    }
    let part2_resp = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(part2_reqs),
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(part2_resp.committed_size, total_size as i64);

    // QueryWriteStatus now reports `complete == true`.
    let status2 = bs
        .query_write_status(authed(
            QueryWriteStatusRequest {
                resource_name: write_res_name,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(status2.complete);
    assert_eq!(status2.committed_size, total_size as i64);

    // Verify Wot stored a FastCDC `BlobObject::Chunked` in `FjallPackStore` via `ReapiDigestMap`.
    let (sha, _) = parse_reapi_digest(&digest).unwrap();
    let wot_id = srv
        .service
        .digest_store()
        .lookup_wot_id("buck2-repo", &sha)
        .unwrap()
        .expect("mapped in reapi_digest_map");
    match pack_store.get_model_object(&wot_id).unwrap() {
        WotObject::Blob(BlobObject::Chunked {
            total_size: sz,
            chunks,
        }) => {
            assert_eq!(sz, total_size as u64);
            assert!(chunks.len() >= 2, "expected multiple FastCDC chunks");
        }
        other => panic!("expected chunked BlobObject, got {:?}", other.tag()),
    }

    // Stream full blob back via `ByteStream::Read`.
    let read_res_name = format!("buck2-repo/blobs/{}/{}", digest.hash, digest.size_bytes);
    let mut stream = bs
        .read(authed(
            ReadRequest {
                resource_name: read_res_name.clone(),
                read_offset: 0,
                read_limit: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    let mut assembled = Vec::new();
    let mut frame_count = 0usize;
    while let Some(chunk) = stream.message().await.unwrap() {
        frame_count += 1;
        assembled.extend_from_slice(&chunk.data);
    }
    assert!(frame_count > 100, "expected chunked ReadResponses, got {frame_count}");
    assert_eq!(assembled, payload);

    // Ranged slice read (`read_offset` + `read_limit`).
    let mut slice_stream = bs
        .read(authed(
            ReadRequest {
                resource_name: read_res_name.clone(),
                read_offset: 123_456,
                read_limit: 70_000,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    let mut slice_bytes = Vec::new();
    while let Some(c) = slice_stream.message().await.unwrap() {
        slice_bytes.extend_from_slice(&c.data);
    }
    assert_eq!(slice_bytes, &payload[123_456..123_456 + 70_000]);

    // Out-of-range offset returns `Code::OutOfRange`.
    let oor_err = bs
        .read(authed(
            ReadRequest {
                resource_name: read_res_name,
                read_offset: (total_size + 1) as i64,
                read_limit: 10,
            },
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(oor_err.code(), Code::OutOfRange);

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn cas_get_tree_pagination_wot_tree_mapping_and_hostile_path_rejection() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();

    let mut cas = srv.cas_client().await.unwrap();

    let lib_bytes = b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n";
    let bin_bytes = b"#!/bin/sh\necho ok\n";
    let lib_digest = sha256_digest(lib_bytes);
    let bin_digest = sha256_digest(bin_bytes);

    let src_dir = Directory {
        files: vec![FileNode {
            name: "lib.rs".to_owned(),
            digest: Some(lib_digest.clone()),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let src_bytes = src_dir.encode_to_vec();
    let src_digest = sha256_digest(&src_bytes);

    let bin_dir = Directory {
        files: vec![FileNode {
            name: "run.sh".to_owned(),
            digest: Some(bin_digest.clone()),
            is_executable: true,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: vec![SymlinkNode {
            name: "latest.sh".to_owned(),
            target: "run.sh".to_owned(),
            node_properties: None,
        }],
        node_properties: None,
    };
    let bin_bytes_proto = bin_dir.encode_to_vec();
    let bin_dir_digest = sha256_digest(&bin_bytes_proto);

    let root_dir = Directory {
        files: Vec::new(),
        directories: vec![
            DirectoryNode {
                name: "bin".to_owned(),
                digest: Some(bin_dir_digest.clone()),
            },
            DirectoryNode {
                name: "src".to_owned(),
                digest: Some(src_digest.clone()),
            },
        ],
        symlinks: Vec::new(),
        node_properties: None,
    };
    let root_bytes = root_dir.encode_to_vec();
    let root_digest = sha256_digest(&root_bytes);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "tree-repo".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(lib_digest),
                    data: lib_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(bin_digest),
                    data: bin_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(src_digest),
                    data: src_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(bin_dir_digest),
                    data: bin_bytes_proto,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(root_digest.clone()),
                    data: root_bytes.clone(),
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    // Paginated GetTree (`page_size = 1` across 3 directories).
    let mut collected = Vec::new();
    let mut page_token = String::new();
    loop {
        let mut tree_stream = cas
            .get_tree(authed(
                GetTreeRequest {
                    instance_name: "tree-repo".to_owned(),
                    root_digest: Some(root_digest.clone()),
                    page_size: 1,
                    page_token: page_token.clone(),
                    digest_function: 0,
                },
                "tok-alice",
            ))
            .await
            .unwrap()
            .into_inner();
        let mut next = String::new();
        while let Some(resp) = tree_stream.message().await.unwrap() {
            collected.extend(resp.directories);
            if !resp.next_page_token.is_empty() {
                next = resp.next_page_token;
            }
        }
        if next.is_empty() {
            break;
        }
        page_token = next;
    }
    assert_eq!(collected, vec![root_dir, bin_dir, src_dir]);

    // TRIZ #6: Importing into Wot `TreeObject` computes bottom-up `TreeEntry.size` totals and
    // leaves `ReapiDigestMap` pointing strictly at the `Directory` `BlobObject` (not `Tree`),
    // so `BatchReadBlobs` reads byte-identical `Directory` protobuf bytes in O(1)!
    let (wot_tree_id, paths) = srv
        .service
        .digest_store()
        .import_directory_tree("tree-repo", &root_digest)
        .unwrap();
    assert_eq!(paths, vec!["bin/latest.sh", "bin/run.sh", "src/lib.rs"]);
    let (root_sha, _) = parse_reapi_digest(&root_digest).unwrap();
    let mapped_root_blob_id = srv
        .service
        .digest_store()
        .lookup_wot_id("tree-repo", &root_sha)
        .unwrap()
        .expect("Directory blob mapped in ReapiDigestMap");
    assert_ne!(mapped_root_blob_id, wot_tree_id);
    assert!(matches!(
        raw_store.get_model_object(&mapped_root_blob_id).unwrap(),
        WotObject::Blob(_)
    ));
    let WotObject::Tree(wot_tree) = raw_store.get_model_object(&wot_tree_id).unwrap() else {
        panic!("expected WotObject::Tree at {wot_tree_id}");
    };
    let bin_entry = wot_tree
        .entries
        .iter()
        .find(|e| e.name == b"bin")
        .expect("bin tree entry");
    assert_eq!(bin_entry.kind, EntryKind::Tree);
    assert_eq!(bin_entry.size, (bin_bytes.len() + "run.sh".len()) as u64);
    let src_entry = wot_tree
        .entries
        .iter()
        .find(|e| e.name == b"src")
        .expect("src tree entry");
    assert_eq!(src_entry.kind, EntryKind::Tree);
    assert_eq!(src_entry.size, lib_bytes.len() as u64);

    let read_back = cas
        .batch_read_blobs(authed(
            BatchReadBlobsRequest {
                instance_name: "tree-repo".to_owned(),
                digests: vec![root_digest],
                acceptable_compressors: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(read_back.responses[0].data, root_bytes);

    // Escaping symlink (`../../etc/passwd`) and forbidden `.git` entries must be rejected!
    let bad_sym_dir = Directory {
        files: Vec::new(),
        directories: Vec::new(),
        symlinks: vec![SymlinkNode {
            name: "escape".to_owned(),
            target: "../../etc/passwd".to_owned(),
            node_properties: None,
        }],
        node_properties: None,
    };
    let (bad_sym_digest, _) = srv
        .service
        .digest_store()
        .put_blob("tree-repo", &bad_sym_dir.encode_to_vec())
        .unwrap();
    assert!(
        srv.service
            .digest_store()
            .import_directory_tree("tree-repo", &bad_sym_digest)
            .is_err()
    );

    let bad_git_dir = Directory {
        files: vec![FileNode {
            name: ".git".to_owned(),
            digest: Some(Digest {
                hash: EMPTY_SHA256_HEX.to_owned(),
                size_bytes: 0,
            }),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let (bad_git_digest, _) = srv
        .service
        .digest_store()
        .put_blob("tree-repo", &bad_git_dir.encode_to_vec())
        .unwrap();
    assert!(
        srv.service
            .digest_store()
            .import_directory_tree("tree-repo", &bad_git_digest)
            .is_err()
    );

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn action_cache_enforces_sign_results_provenance_and_ignores_revoked_machines() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(FjallPackStore::open(tmp.path().join("store")).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();

    let mut cas = srv.cas_client().await.unwrap();
    let mut ac = srv.action_cache_client().await.unwrap();

    // Seed input root, Command, Action, and ActionResult outputs in CAS.
    let src_bytes = b"int main() { return 0; }\n";
    let src_digest = sha256_digest(src_bytes);
    let input_dir = Directory {
        files: vec![FileNode {
            name: "main.c".to_owned(),
            digest: Some(src_digest.clone()),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let input_dir_bytes = input_dir.encode_to_vec();
    let input_dir_digest = sha256_digest(&input_dir_bytes);

    let cmd = Command {
        arguments: vec![
            "clang".to_owned(),
            "-O2".to_owned(),
            "main.c".to_owned(),
            "-o".to_owned(),
            "out/app".to_owned(),
        ],
        environment_variables: vec![proto::command::EnvironmentVariable {
            name: "CC".to_owned(),
            value: "clang".to_owned(),
        }],
        output_files: Vec::new(),
        output_directories: Vec::new(),
        platform: Some(Platform {
            properties: vec![proto::platform::Property {
                name: "OSFamily".to_owned(),
                value: "linux".to_owned(),
            }],
        }),
        working_directory: String::new(),
        output_paths: vec![
            "out/app".to_owned(),
            "out/app.link".to_owned(),
            "out/docs".to_owned(),
        ],
        output_node_properties: Vec::new(),
    };
    let cmd_bytes = cmd.encode_to_vec();
    let cmd_digest = sha256_digest(&cmd_bytes);

    let action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: Some(input_dir_digest.clone()),
        timeout: None,
        do_not_cache: false,
        salt: b"bazel-7".to_vec(),
        platform: None,
    };
    let action_bytes = action.encode_to_vec();
    let action_digest = sha256_digest(&action_bytes);

    let app_bin = b"\x7fELF-compiled-binary";
    let app_digest = sha256_digest(app_bin);
    let doc_txt = b"Generated docs\n";
    let doc_digest = sha256_digest(doc_txt);
    let docs_tree = Tree {
        root: Some(Directory {
            files: vec![FileNode {
                name: "index.txt".to_owned(),
                digest: Some(doc_digest.clone()),
                is_executable: false,
                node_properties: None,
            }],
            directories: Vec::new(),
            symlinks: Vec::new(),
            node_properties: None,
        }),
        children: Vec::new(),
    };
    let docs_tree_bytes = docs_tree.encode_to_vec();
    let docs_tree_digest = sha256_digest(&docs_tree_bytes);

    let stdout_raw = b"Build succeeded in 42ms\n";
    let stdout_digest = sha256_digest(stdout_raw);
    let stderr_raw = b"warning: 0 issues\n";
    let stderr_digest = sha256_digest(stderr_raw);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "build-repo".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(src_digest),
                    data: src_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(input_dir_digest),
                    data: input_dir_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(cmd_digest),
                    data: cmd_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(action_digest.clone()),
                    data: action_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(app_digest.clone()),
                    data: app_bin.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(doc_digest),
                    data: doc_txt.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(docs_tree_digest.clone()),
                    data: docs_tree_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(stdout_digest.clone()),
                    data: stdout_raw.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(stderr_digest.clone()),
                    data: stderr_raw.to_vec(),
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let candidate_result = ActionResult {
        output_files: vec![OutputFile {
            path: "out/app".to_owned(),
            digest: Some(app_digest.clone()),
            is_executable: true,
            contents: Vec::new(),
            node_properties: None,
        }],
        output_directories: vec![OutputDirectory {
            path: "out/docs".to_owned(),
            tree_digest: Some(docs_tree_digest),
            is_topologically_sorted: true,
            root_directory_digest: None,
        }],
        exit_code: 0,
        stdout_raw: Vec::new(),
        stdout_digest: Some(stdout_digest),
        stderr_raw: Vec::new(),
        stderr_digest: Some(stderr_digest),
        execution_metadata: None,
        output_file_symlinks: Vec::new(),
        output_directory_symlinks: Vec::new(),
        output_symlinks: vec![OutputSymlink {
            path: "out/app.link".to_owned(),
            target: "app".to_owned(),
            node_properties: None,
        }],
    };

    // 0. Cache miss before any write -> `Code::NotFound`.
    let miss = ac
        .get_action_result(GetActionResultRequest {
            instance_name: "build-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            inline_stdout: false,
            inline_stderr: false,
            inline_output_files: Vec::new(),
            digest_function: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(miss.code(), Code::NotFound);

    // 1. Unsigned `UpdateActionResult` -> rejected with `Code::PermissionDenied`.
    let unsigned_err = ac
        .update_action_result(UpdateActionResultRequest {
            instance_name: "build-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            action_result: Some(candidate_result.clone()),
            digest_function: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(unsigned_err.code(), Code::PermissionDenied);

    let produced_ns = 1_735_000_000_000_000_000i64;
    let (_, core) = srv
        .service
        .digest_store()
        .prepare_action_result_core("build-repo", &action_digest, &candidate_result, produced_ns)
        .unwrap();

    // 2. Signed by an UNPAIRED machine seed -> rejected with `Code::PermissionDenied`.
    let unpaired_seed = [0x11u8; 32];
    let (_, unpaired_prov) = sign_action_result_core(&core, &unpaired_seed, 42).unwrap();
    let mut unpaired_req = Request::new(UpdateActionResultRequest {
        instance_name: "build-repo".to_owned(),
        action_digest: Some(action_digest.clone()),
        action_result: Some(candidate_result.clone()),
        digest_function: 0,
    });
    unpaired_prov.apply_to_metadata(unpaired_req.metadata_mut());
    assert_eq!(
        ac.update_action_result(unpaired_req)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // 3. Paired machine with `["host"]` ONLY (missing `"sign_results"`) -> rejected!
    let host_only_seed = [0x22u8; 32];
    pair_machine(&*raw_store, "host-only-01", &host_only_seed, &["host"], false);
    let (_, host_prov) = sign_action_result_core(&core, &host_only_seed, 42).unwrap();
    let mut host_req = Request::new(UpdateActionResultRequest {
        instance_name: "build-repo".to_owned(),
        action_digest: Some(action_digest.clone()),
        action_result: Some(candidate_result.clone()),
        digest_function: 0,
    });
    host_prov.apply_to_metadata(host_req.metadata_mut());
    assert_eq!(
        ac.update_action_result(host_req).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    // 4. Paired machine WITH `sign_results`, but tampered signature -> rejected!
    let signer_seed = [0x33u8; 32];
    pair_machine(
        &*raw_store,
        "builder-linux-01",
        &signer_seed,
        &["host", "sign_results"],
        false,
    );
    let (_, valid_prov) = sign_action_result_core(&core, &signer_seed, 42).unwrap();
    let mut bad_sig = valid_prov.ed25519_sig;
    bad_sig[0] ^= 0xff;
    let tampered_prov = ActionResultProvenance {
        ed25519_sig: bad_sig,
        ..valid_prov
    };
    let mut tampered_req = Request::new(UpdateActionResultRequest {
        instance_name: "build-repo".to_owned(),
        action_digest: Some(action_digest.clone()),
        action_result: Some(candidate_result.clone()),
        digest_function: 0,
    });
    tampered_prov.apply_to_metadata(tampered_req.metadata_mut());
    assert_eq!(
        ac.update_action_result(tampered_req)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // 5. Valid signature from paired `sign_results` machine -> accepted and cached!
    let mut valid_req = Request::new(UpdateActionResultRequest {
        instance_name: "build-repo".to_owned(),
        action_digest: Some(action_digest.clone()),
        action_result: Some(candidate_result),
        digest_function: 0,
    });
    valid_prov.apply_to_metadata(valid_req.metadata_mut());
    let stored_res = ac
        .update_action_result(valid_req)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        stored_res.execution_metadata.as_ref().unwrap().worker,
        "builder-linux-01"
    );

    // TRIZ #6: Normalized `ActionResult` and `Action` CBOR are NOT polluted into `ReapiDigestMap`
    // (only `BlobObject`s exist in `ReapiDigestMap`, including exported `Directory` proto blobs).
    let norm_ar_digest = sha256_digest(&stored_res.encode_to_vec());
    let (norm_ar_sha, _) = parse_reapi_digest(&norm_ar_digest).unwrap();
    assert_eq!(
        srv.service
            .digest_store()
            .lookup_wot_id("build-repo", &norm_ar_sha)
            .unwrap(),
        None
    );
    let root_out_dir_digest = stored_res.output_directories[0]
        .root_directory_digest
        .as_ref()
        .unwrap();
    let (root_out_dir_sha, _) = parse_reapi_digest(root_out_dir_digest).unwrap();
    let root_out_dir_blob_id = srv
        .service
        .digest_store()
        .lookup_wot_id("build-repo", &root_out_dir_sha)
        .unwrap()
        .expect("exported Directory blob mapped in ReapiDigestMap");
    assert!(matches!(
        raw_store.get_model_object(&root_out_dir_blob_id).unwrap(),
        WotObject::Blob(_)
    ));

    // 6. `GetActionResult` with inline stdout/stderr/output_files returns full verified outputs!
    let fetched = ac
        .get_action_result(GetActionResultRequest {
            instance_name: "build-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            inline_stdout: true,
            inline_stderr: true,
            inline_output_files: vec!["out/app".to_owned()],
            digest_function: 0,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(fetched.exit_code, 0);
    assert_eq!(fetched.stdout_raw, stdout_raw);
    assert_eq!(fetched.stderr_raw, stderr_raw);
    assert_eq!(fetched.output_files.len(), 1);
    assert_eq!(fetched.output_files[0].path, "out/app");
    assert!(fetched.output_files[0].is_executable);
    assert_eq!(fetched.output_files[0].contents, app_bin);
    assert_eq!(fetched.output_symlinks.len(), 1);
    assert_eq!(fetched.output_symlinks[0].path, "out/app.link");
    assert_eq!(fetched.output_symlinks[0].target, "app");
    assert_eq!(fetched.output_directories.len(), 1);
    assert_eq!(fetched.output_directories[0].path, "out/docs");

    // 7. Revoke `builder-linux-01` -> cached result signed by revoked machine is immediately ignored!
    pair_machine(
        &*raw_store,
        "builder-linux-01",
        &signer_seed,
        &["host", "sign_results"],
        true,
    );
    let after_revoke = ac
        .get_action_result(GetActionResultRequest {
            instance_name: "build-repo".to_owned(),
            action_digest: Some(action_digest),
            inline_stdout: false,
            inline_stderr: false,
            inline_output_files: Vec::new(),
            digest_function: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(after_revoke.code(), Code::NotFound);

    let stats = srv.service.digest_store().action_cache_stats();
    assert_eq!((stats.hits, stats.misses), (1, 2));

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn action_cache_enforces_acl_domain_hash_and_caller_input_root_permissions() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();

    seed_user_session(&*raw_store, "alice", "tok-alice");
    seed_user_session(&*raw_store, "bob", "tok-bob");
    let signer_seed = [0x77u8; 32];
    pair_machine(
        &*raw_store,
        "ci-worker-01",
        &signer_seed,
        &["host", "sign_results"],
        false,
    );

    // Configure ACLs for `corp`:
    // - root `""`: alice and bob can read
    // - `"secrets"`: ONLY alice can read
    let acls_json = serde_json::json!({
        "groups": {},
        "repos": {
            "corp": [
                {
                    "path_prefix": "",
                    "read": ["alice", "bob"],
                    "write": ["alice"]
                },
                {
                    "path_prefix": "secrets",
                    "read": ["alice"],
                    "write": ["alice"]
                }
            ]
        }
    });
    let mut cfg = VcsConfig {
        acls: serde_json::from_value(acls_json).unwrap(),
        acl_epoch: 1,
        ..VcsConfig::default()
    };

    let srv = spawn_test_reapi_server(store, cfg.clone(), ReapiServerConfig::default())
        .await
        .unwrap();
    let mut cas = srv.cas_client().await.unwrap();
    let mut ac = srv.action_cache_client().await.unwrap();

    // Helper closure to upload an Action with a single input file at `rel_path`.
    let pub_file = b"pub fn shared() {}\n";
    let sec_file = b"SUPER_SECRET_TOKEN=xyz\n";
    let pub_file_digest = sha256_digest(pub_file);
    let sec_file_digest = sha256_digest(sec_file);

    let pub_root = Directory {
        files: vec![FileNode {
            name: "lib.rs".to_owned(),
            digest: Some(pub_file_digest.clone()),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let pub_root_bytes = pub_root.encode_to_vec();
    let pub_root_digest = sha256_digest(&pub_root_bytes);

    let sec_sub = Directory {
        files: vec![FileNode {
            name: "token.env".to_owned(),
            digest: Some(sec_file_digest.clone()),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let sec_sub_bytes = sec_sub.encode_to_vec();
    let sec_sub_digest = sha256_digest(&sec_sub_bytes);

    let sec_root = Directory {
        files: Vec::new(),
        directories: vec![DirectoryNode {
            name: "secrets".to_owned(),
            digest: Some(sec_sub_digest.clone()),
        }],
        symlinks: Vec::new(),
        node_properties: None,
    };
    let sec_root_bytes = sec_root.encode_to_vec();
    let sec_root_digest = sha256_digest(&sec_root_bytes);

    let cmd = Command {
        arguments: vec!["check".to_owned()],
        environment_variables: Vec::new(),
        output_files: Vec::new(),
        output_directories: Vec::new(),
        platform: None,
        working_directory: String::new(),
        output_paths: Vec::new(),
        output_node_properties: Vec::new(),
    };
    let cmd_bytes = cmd.encode_to_vec();
    let cmd_digest = sha256_digest(&cmd_bytes);

    let pub_action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: Some(pub_root_digest.clone()),
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let pub_action_bytes = pub_action.encode_to_vec();
    let pub_action_digest = sha256_digest(&pub_action_bytes);

    let sec_action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: Some(sec_root_digest.clone()),
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let sec_action_bytes = sec_action.encode_to_vec();
    let sec_action_digest = sha256_digest(&sec_action_bytes);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "corp".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(pub_file_digest),
                    data: pub_file.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(sec_file_digest),
                    data: sec_file.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(pub_root_digest),
                    data: pub_root_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(sec_sub_digest),
                    data: sec_sub_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(sec_root_digest),
                    data: sec_root_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(cmd_digest),
                    data: cmd_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(pub_action_digest.clone()),
                    data: pub_action_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(sec_action_digest.clone()),
                    data: sec_action_bytes,
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let ok_result = ActionResult {
        exit_code: 0,
        ..ActionResult::default()
    };

    // Populate cache for BOTH `pub_action` and `sec_action` using Alice's bearer token + paired signer.
    for ad in [&pub_action_digest, &sec_action_digest] {
        let (_, core) = srv
            .service
            .digest_store()
            .prepare_action_result_core("corp", ad, &ok_result, 100)
            .unwrap();
        let (_, prov) = sign_action_result_core(&core, &signer_seed, 5).unwrap();
        let mut req = Request::new(UpdateActionResultRequest {
            instance_name: "corp".to_owned(),
            action_digest: Some(ad.clone()),
            action_result: Some(ok_result.clone()),
            digest_function: 0,
        });
        req.metadata_mut()
            .insert("authorization", "Bearer tok-alice".parse().unwrap());
        prov.apply_to_metadata(req.metadata_mut());
        ac.update_action_result(req).await.unwrap();
    }

    // 1. Anonymous caller (no token) on ACL-protected repo -> `Code::PermissionDenied`.
    let anon_err = ac
        .get_action_result(GetActionResultRequest {
            instance_name: "corp".to_owned(),
            action_digest: Some(pub_action_digest.clone()),
            inline_stdout: false,
            inline_stderr: false,
            inline_output_files: Vec::new(),
            digest_function: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(anon_err.code(), Code::PermissionDenied);

    // 2. Bob (`tok-bob`) CAN read `pub_action` (`lib.rs`) -> cache HIT!
    let mut bob_pub_req = Request::new(GetActionResultRequest {
        instance_name: "corp".to_owned(),
        action_digest: Some(pub_action_digest.clone()),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: 0,
    });
    bob_pub_req
        .metadata_mut()
        .insert("authorization", "Bearer tok-bob".parse().unwrap());
    assert_eq!(
        ac.get_action_result(bob_pub_req)
            .await
            .unwrap()
            .into_inner()
            .exit_code,
        0
    );

    // 3. Bob (`tok-bob`) CANNOT read `sec_action` (`secrets/token.env`) -> `Code::PermissionDenied`!
    let mut bob_sec_req = Request::new(GetActionResultRequest {
        instance_name: "corp".to_owned(),
        action_digest: Some(sec_action_digest.clone()),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: 0,
    });
    bob_sec_req
        .metadata_mut()
        .insert("authorization", "Bearer tok-bob".parse().unwrap());
    assert_eq!(
        ac.get_action_result(bob_sec_req).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    // 4. Alice (`tok-alice`) CAN read `sec_action` -> cache HIT!
    let mut alice_sec_req = Request::new(GetActionResultRequest {
        instance_name: "corp".to_owned(),
        action_digest: Some(sec_action_digest.clone()),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: 0,
    });
    alice_sec_req
        .metadata_mut()
        .insert("authorization", "Bearer tok-alice".parse().unwrap());
    assert_eq!(
        ac.get_action_result(alice_sec_req)
            .await
            .unwrap()
            .into_inner()
            .exit_code,
        0
    );

    // 5. Bump `acl_epoch` (`1 -> 2`): `acl_domain_hash` changes, isolating epoch-1 cache entries!
    cfg.acl_epoch = 2;
    srv.service.digest_store().update_config(cfg);
    let mut alice_epoch2_req = Request::new(GetActionResultRequest {
        instance_name: "corp".to_owned(),
        action_digest: Some(pub_action_digest),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: 0,
    });
    alice_epoch2_req
        .metadata_mut()
        .insert("authorization", "Bearer tok-alice".parse().unwrap());
    assert_eq!(
        ac.get_action_result(alice_epoch2_req)
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    let _ = BTreeSet::<String>::new();
    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn purged_object_is_blocked_in_cas_and_bytestream() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();

    let mut cas = srv.cas_client().await.unwrap();
    let mut bs = srv.bytestream_client().await.unwrap();

    let secret_bytes = b"LEAKED_CREDENTIAL_TO_PURGE";
    let (digest, wot_blob_id) = srv
        .service
        .digest_store()
        .put_blob("purge-repo", secret_bytes)
        .unwrap();

    // Physically purge `wot_blob_id` (§5.3 / §15).
    raw_store
        .purge_object(&wot_blob_id, 1, &[], 1_735_000_000)
        .unwrap();

    // 1. FindMissingBlobs reports purged digest as missing.
    let missing = cas
        .find_missing_blobs(authed(
            FindMissingBlobsRequest {
                instance_name: "purge-repo".to_owned(),
                blob_digests: vec![digest.clone()],
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(missing.missing_blob_digests, vec![digest.clone()]);

    // 2. ByteStream::Read refuses purged content with `PermissionDenied`.
    let read_err = bs
        .read(authed(
            ReadRequest {
                resource_name: format!("purge-repo/blobs/{}/{}", digest.hash, digest.size_bytes),
                read_offset: 0,
                read_limit: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(read_err.code(), Code::PermissionDenied);

    // 3. Re-uploading purged content is rejected with `PermissionDenied` (`StoreError::Purged`).
    let reupload = cas
        .batch_update_blobs(authed(
            BatchUpdateBlobsRequest {
                instance_name: "purge-repo".to_owned(),
                requests: vec![proto::batch_update_blobs_request::Request {
                    digest: Some(digest),
                    data: secret_bytes.to_vec(),
                    compressor: 0,
                }],
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        reupload.responses[0].status.as_ref().unwrap().code,
        Code::PermissionDenied as i32
    );

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn cas_and_bytestream_enforce_bearer_auth_acls_grants_and_repo_id_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();

    seed_user_session(&*raw_store, "alice", "tok-alice");
    seed_user_session(&*raw_store, "bob", "tok-bob");
    seed_user_session(&*raw_store, "carol", "tok-carol");
    seed_user_session(&*raw_store, "eve", "tok-eve");

    let dir = KvPrincipalDirectory::new(&*raw_store);
    dir.put_session(
        "tok-revoked",
        &SessionRecord {
            principal_kind: PrincipalKind::User,
            user_id: "alice".to_owned(),
            via: Vec::new(),
            grant: None,
            expires_ns: i64::MAX / 2,
            revoked: true,
            login_key_fp: [0u8; 32],
            login_ns: 1_700_000_000_000_000_000,
            hw_flags: 0,
            auth_method_u8: 0,
            channel_u8: 0,
        },
    )
    .unwrap();
    dir.put_session(
        "tok-other-repo-agent",
        &SessionRecord {
            principal_kind: PrincipalKind::AgentSession,
            user_id: "alice".to_owned(),
            via: Vec::new(),
            grant: Some(DelegationGrant {
                repos: RepoScope::Allow(BTreeSet::from(["other-repo".to_owned()])),
                ro_prefixes: BTreeSet::from([String::new()]),
                rw_prefixes: BTreeSet::from([String::new()]),
                deny_prefixes: BTreeSet::new(),
                cli_allow: None,
                allow_owners_approval: false,
            }),
            expires_ns: i64::MAX / 2,
            revoked: false,
            login_key_fp: [0u8; 32],
            login_ns: 1_700_000_000_000_000_000,
            hw_flags: 0,
            auth_method_u8: 0,
            channel_u8: 2,
        },
    )
    .unwrap();

    let acls_json = serde_json::json!({
        "groups": {},
        "repos": {
            "corp": [
                {
                    "path_prefix": "",
                    "read": ["alice", "bob", "carol"],
                    "write": ["alice", "carol"]
                }
            ]
        }
    });
    let vcs_cfg = VcsConfig {
        acls: serde_json::from_value(acls_json).unwrap(),
        acl_epoch: 1,
        ..VcsConfig::default()
    };
    let srv = spawn_test_reapi_server(store, vcs_cfg, ReapiServerConfig::default())
        .await
        .unwrap();
    let mut cas = srv.cas_client().await.unwrap();
    let mut bs = srv.bytestream_client().await.unwrap();

    let payload = b"hello secure CAS";
    let digest = sha256_digest(payload);
    let empty_dir = Directory::default();
    let dir_bytes = empty_dir.encode_to_vec();
    let dir_digest = sha256_digest(&dir_bytes);

    // Seed blob & directory via Alice.
    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "corp".to_owned(),
            requests: vec![proto::batch_update_blobs_request::Request {
                digest: Some(digest.clone()),
                data: payload.to_vec(),
                compressor: 0,
            }],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let read_res_name = format!("corp/blobs/{}/{}", digest.hash, digest.size_bytes);
    let write_res_name = format!(
        "corp/uploads/up-1/blobs/{}/{}",
        digest.hash, digest.size_bytes
    );

    // 1. Missing, malformed, unknown, and revoked tokens fail closed with `Unauthenticated` on ALL 7 RPCs
    // (including non-ACL `open-repo`!).
    for instance in ["open-repo", "corp"] {
        assert_eq!(
            cas.find_missing_blobs(FindMissingBlobsRequest {
                instance_name: instance.to_owned(),
                blob_digests: vec![digest.clone()],
                digest_function: 0,
            })
            .await
            .unwrap_err()
            .code(),
            Code::Unauthenticated
        );
        assert_eq!(
            cas.batch_update_blobs(authed(
                BatchUpdateBlobsRequest {
                    instance_name: instance.to_owned(),
                    requests: vec![],
                    digest_function: 0,
                },
                "tok-unknown",
            ))
            .await
            .unwrap_err()
            .code(),
            Code::Unauthenticated
        );
        assert_eq!(
            cas.batch_read_blobs(authed(
                BatchReadBlobsRequest {
                    instance_name: instance.to_owned(),
                    digests: vec![digest.clone()],
                    acceptable_compressors: Vec::new(),
                    digest_function: 0,
                },
                "tok-revoked",
            ))
            .await
            .unwrap_err()
            .code(),
            Code::Unauthenticated
        );
        let mut basic_req = Request::new(GetTreeRequest {
            instance_name: instance.to_owned(),
            root_digest: Some(dir_digest.clone()),
            page_size: 0,
            page_token: String::new(),
            digest_function: 0,
        });
        basic_req
            .metadata_mut()
            .insert("authorization", "Basic dXNlcjpwYXNz".parse().unwrap());
        assert_eq!(
            cas.get_tree(basic_req).await.unwrap_err().code(),
            Code::Unauthenticated
        );
    }

    assert_eq!(
        bs.read(ReadRequest {
            resource_name: read_res_name.clone(),
            read_offset: 0,
            read_limit: 0,
        })
        .await
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        bs.write(tonic::codegen::tokio_stream::iter(vec![WriteRequest {
            resource_name: write_res_name.clone(),
            write_offset: 0,
            finish_write: true,
            data: payload.to_vec(),
        }]))
        .await
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        bs.query_write_status(QueryWriteStatusRequest {
            resource_name: write_res_name.clone(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );

    // 2. Eve (no ACL access) & grant-restricted agent fail closed with `PermissionDenied` on ALL 7 RPCs.
    for tok in ["tok-eve", "tok-other-repo-agent"] {
        assert_eq!(
            cas.find_missing_blobs(authed(
                FindMissingBlobsRequest {
                    instance_name: "corp".to_owned(),
                    blob_digests: vec![digest.clone()],
                    digest_function: 0,
                },
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            cas.batch_update_blobs(authed(
                BatchUpdateBlobsRequest {
                    instance_name: "corp".to_owned(),
                    requests: vec![],
                    digest_function: 0,
                },
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            cas.batch_read_blobs(authed(
                BatchReadBlobsRequest {
                    instance_name: "corp".to_owned(),
                    digests: vec![digest.clone()],
                    acceptable_compressors: Vec::new(),
                    digest_function: 0,
                },
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            cas.get_tree(authed(
                GetTreeRequest {
                    instance_name: "corp".to_owned(),
                    root_digest: Some(dir_digest.clone()),
                    page_size: 0,
                    page_token: String::new(),
                    digest_function: 0,
                },
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            bs.read(authed(
                ReadRequest {
                    resource_name: read_res_name.clone(),
                    read_offset: 0,
                    read_limit: 0,
                },
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            bs.write(authed(
                tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                    resource_name: write_res_name.clone(),
                    write_offset: 0,
                    finish_write: true,
                    data: payload.to_vec(),
                }]),
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            bs.query_write_status(authed(
                QueryWriteStatusRequest {
                    resource_name: write_res_name.clone(),
                },
                tok,
            ))
            .await
            .unwrap_err()
            .code(),
            Code::PermissionDenied
        );
    }

    // 3. Bob (read-only ACL): read RPCs succeed, write RPCs fail closed with `PermissionDenied`.
    assert!(
        cas.find_missing_blobs(authed(
            FindMissingBlobsRequest {
                instance_name: "corp".to_owned(),
                blob_digests: vec![digest.clone()],
                digest_function: 0,
            },
            "tok-bob",
        ))
        .await
        .is_ok()
    );
    assert!(
        cas.batch_read_blobs(authed(
            BatchReadBlobsRequest {
                instance_name: "corp".to_owned(),
                digests: vec![digest.clone()],
                acceptable_compressors: Vec::new(),
                digest_function: 0,
            },
            "tok-bob",
        ))
        .await
        .is_ok()
    );
    assert!(
        cas.get_tree(authed(
            GetTreeRequest {
                instance_name: "corp".to_owned(),
                root_digest: Some(dir_digest.clone()),
                page_size: 0,
                page_token: String::new(),
                digest_function: 0,
            },
            "tok-bob",
        ))
        .await
        .is_ok()
    );
    assert!(
        bs.read(authed(
            ReadRequest {
                resource_name: read_res_name.clone(),
                read_offset: 0,
                read_limit: 0,
            },
            "tok-bob",
        ))
        .await
        .is_ok()
    );
    assert_eq!(
        cas.batch_update_blobs(authed(
            BatchUpdateBlobsRequest {
                instance_name: "corp".to_owned(),
                requests: vec![],
                digest_function: 0,
            },
            "tok-bob",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        bs.write(authed(
            tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                resource_name: write_res_name.clone(),
                write_offset: 0,
                finish_write: true,
                data: payload.to_vec(),
            }]),
            "tok-bob",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        bs.query_write_status(authed(
            QueryWriteStatusRequest {
                resource_name: write_res_name,
            },
            "tok-bob",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );

    // 4. Invalid repo IDs (`.`, `..`, `org/repo`, spaces) are rejected via `wot_model::validate_repo_id`.
    for bad_repo in [".", "..", "org/repo", "bad repo"] {
        assert_eq!(
            cas.find_missing_blobs(authed(
                FindMissingBlobsRequest {
                    instance_name: bad_repo.to_owned(),
                    blob_digests: vec![],
                    digest_function: 0,
                },
                "tok-alice",
            ))
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            bs.read(authed(
                ReadRequest {
                    resource_name: format!("{bad_repo}/blobs/{}/{}", digest.hash, digest.size_bytes),
                    read_offset: 0,
                    read_limit: 0,
                },
                "tok-alice",
            ))
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );
    }

    // 5. Cross-user ByteStream upload isolation: Alice's unfinished upload is invisible to Carol.
    let new_payload = b"isolated-upload-data";
    let new_digest = sha256_digest(new_payload);
    let shared_upload_res = format!(
        "corp/uploads/shared-uuid/blobs/{}/{}",
        new_digest.hash, new_digest.size_bytes
    );
    bs.write(authed(
        tonic::codegen::tokio_stream::iter(vec![WriteRequest {
            resource_name: shared_upload_res.clone(),
            write_offset: 0,
            finish_write: false,
            data: new_payload[..5].to_vec(),
        }]),
        "tok-alice",
    ))
    .await
    .unwrap();
    assert_eq!(
        bs.query_write_status(authed(
            QueryWriteStatusRequest {
                resource_name: shared_upload_res,
            },
            "tok-carol",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn action_cache_do_not_cache_read_bypass_and_no_mutate_on_read() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let signer_seed = [0x55u8; 32];
    pair_machine(
        &*raw_store,
        "exec-dnc-01",
        &signer_seed,
        &["host", "sign_results"],
        false,
    );

    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();
    let mut cas = srv.cas_client().await.unwrap();
    let mut ac = srv.action_cache_client().await.unwrap();

    let cmd = Command {
        arguments: vec!["echo".to_owned(), "hi".to_owned()],
        environment_variables: Vec::new(),
        output_files: Vec::new(),
        output_directories: Vec::new(),
        platform: None,
        working_directory: String::new(),
        output_paths: vec!["out.txt".to_owned()],
        output_node_properties: Vec::new(),
    };
    let cmd_bytes = cmd.encode_to_vec();
    let cmd_digest = sha256_digest(&cmd_bytes);

    let cacheable_action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: None,
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let cacheable_bytes = cacheable_action.encode_to_vec();
    let cacheable_digest = sha256_digest(&cacheable_bytes);

    let dnc_action = Action {
        do_not_cache: true,
        ..cacheable_action
    };
    let dnc_bytes = dnc_action.encode_to_vec();
    let dnc_digest = sha256_digest(&dnc_bytes);

    let out_bytes = b"output\n";
    let out_digest = sha256_digest(out_bytes);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "dnc-repo".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(cmd_digest),
                    data: cmd_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(cacheable_digest.clone()),
                    data: cacheable_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(dnc_digest.clone()),
                    data: dnc_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(out_digest.clone()),
                    data: out_bytes.to_vec(),
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let res = ActionResult {
        output_files: vec![OutputFile {
            path: "out.txt".to_owned(),
            digest: Some(out_digest),
            is_executable: false,
            contents: Vec::new(),
            node_properties: None,
        }],
        exit_code: 0,
        ..ActionResult::default()
    };
    let (_, core) = srv
        .service
        .digest_store()
        .prepare_action_result_core("dnc-repo", &cacheable_digest, &res, 1_735_000_000)
        .unwrap();
    let (_, prov) = sign_action_result_core(&core, &signer_seed, 10).unwrap();
    let mut upd = authed(
        UpdateActionResultRequest {
            instance_name: "dnc-repo".to_owned(),
            action_digest: Some(cacheable_digest.clone()),
            action_result: Some(res.clone()),
            digest_function: 0,
        },
        "tok-alice",
    );
    prov.apply_to_metadata(upd.metadata_mut());
    ac.update_action_result(upd).await.unwrap();

    // Writing with `do_not_cache: true` must fail with `FailedPrecondition`.
    assert!(
        srv.service
            .digest_store()
            .prepare_action_result_core("dnc-repo", &dnc_digest, &res, 1_735_000_001)
            .is_err()
    );

    // Snapshot store & ReapiDigestMap state before read operations.
    let before_digest_map = raw_store
        .kv_prefix_scan(KvPartition::ReapiDigestMap, &[])
        .unwrap();
    let empty_digest = Digest {
        hash: EMPTY_SHA256_HEX.to_owned(),
        size_bytes: 0,
    };

    // Reading empty blob via CAS must not mutate `ReapiDigestMap`.
    let miss = cas
        .find_missing_blobs(authed(
            FindMissingBlobsRequest {
                instance_name: "dnc-repo".to_owned(),
                blob_digests: vec![empty_digest],
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(miss.missing_blob_digests.is_empty());

    // Cacheable action hits, while `do_not_cache: true` with identical `wot_action_id` bypasses cache!
    assert_eq!(
        ac.get_action_result(authed(
            GetActionResultRequest {
                instance_name: "dnc-repo".to_owned(),
                action_digest: Some(cacheable_digest),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner()
        .exit_code,
        0
    );

    let dnc_hit = ac
        .get_action_result(authed(
            GetActionResultRequest {
                instance_name: "dnc-repo".to_owned(),
                action_digest: Some(dnc_digest),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(dnc_hit.code(), Code::NotFound);

    // Verify `ReapiDigestMap` did NOT mutate during read operations.
    let after_digest_map = raw_store
        .kv_prefix_scan(KvPartition::ReapiDigestMap, &[])
        .unwrap();
    assert_eq!(before_digest_map, after_digest_map);

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn action_cache_invalidates_when_cas_output_missing_or_purged() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let signer_seed = [0x66u8; 32];
    pair_machine(
        &*raw_store,
        "exec-cas-check",
        &signer_seed,
        &["host", "sign_results"],
        false,
    );

    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();
    let mut cas = srv.cas_client().await.unwrap();
    let mut ac = srv.action_cache_client().await.unwrap();

    let cmd = Command {
        arguments: vec!["build".to_owned()],
        environment_variables: Vec::new(),
        output_files: vec!["bin/out".to_owned()],
        output_directories: vec!["share".to_owned()],
        platform: None,
        working_directory: String::new(),
        output_paths: Vec::new(),
        output_node_properties: Vec::new(),
    };
    let cmd_bytes = cmd.encode_to_vec();
    let cmd_digest = sha256_digest(&cmd_bytes);
    let action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: None,
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let action_bytes = action.encode_to_vec();
    let action_digest = sha256_digest(&action_bytes);

    let out_bytes = b"compiled-binary-bytes";
    let out_digest = sha256_digest(out_bytes);
    let share_file = b"shared-asset";
    let share_file_digest = sha256_digest(share_file);
    let share_tree = Tree {
        root: Some(Directory {
            files: vec![FileNode {
                name: "asset.txt".to_owned(),
                digest: Some(share_file_digest.clone()),
                is_executable: false,
                node_properties: None,
            }],
            directories: Vec::new(),
            symlinks: Vec::new(),
            node_properties: None,
        }),
        children: Vec::new(),
    };
    let share_tree_bytes = share_tree.encode_to_vec();
    let share_tree_digest = sha256_digest(&share_tree_bytes);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "inv-repo".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(cmd_digest),
                    data: cmd_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(action_digest.clone()),
                    data: action_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(out_digest.clone()),
                    data: out_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(share_file_digest.clone()),
                    data: share_file.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(share_tree_digest.clone()),
                    data: share_tree_bytes,
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let res = ActionResult {
        output_files: vec![OutputFile {
            path: "bin/out".to_owned(),
            digest: Some(out_digest.clone()),
            is_executable: true,
            contents: Vec::new(),
            node_properties: None,
        }],
        output_directories: vec![OutputDirectory {
            path: "share".to_owned(),
            tree_digest: Some(share_tree_digest),
            is_topologically_sorted: true,
            root_directory_digest: None,
        }],
        exit_code: 0,
        ..ActionResult::default()
    };

    let (_, core) = srv
        .service
        .digest_store()
        .prepare_action_result_core("inv-repo", &action_digest, &res, 200)
        .unwrap();
    let (_, prov) = sign_action_result_core(&core, &signer_seed, 10).unwrap();
    let mut upd = authed(
        UpdateActionResultRequest {
            instance_name: "inv-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            action_result: Some(res.clone()),
            digest_function: 0,
        },
        "tok-alice",
    );
    prov.apply_to_metadata(upd.metadata_mut());
    ac.update_action_result(upd).await.unwrap();

    // Hit before CAS removal.
    assert!(
        ac.get_action_result(authed(
            GetActionResultRequest {
                instance_name: "inv-repo".to_owned(),
                action_digest: Some(action_digest.clone()),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .is_ok()
    );

    // Case A: Remove `bin/out` from `ReapiDigestMap` -> `GetActionResult` invalidates and returns `NotFound`.
    let (out_sha, _) = parse_reapi_digest(&out_digest).unwrap();
    let out_key = build_reapi_digest_key("inv-repo", &out_sha).unwrap();
    raw_store
        .kv_delete(KvPartition::ReapiDigestMap, &out_key)
        .unwrap();
    let err_a = ac
        .get_action_result(authed(
            GetActionResultRequest {
                instance_name: "inv-repo".to_owned(),
                action_digest: Some(action_digest.clone()),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(err_a.code(), Code::NotFound);
    assert!(
        raw_store
            .kv_get(KvPartition::ReapiDigestMap, &out_key)
            .unwrap()
            .is_none(),
        "read must not repopulate ReapiDigestMap"
    );

    // Re-populate `bin/out` and ActionCache, then purge a file inside `OutputDirectory` `share`.
    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "inv-repo".to_owned(),
            requests: vec![proto::batch_update_blobs_request::Request {
                digest: Some(out_digest),
                data: out_bytes.to_vec(),
                compressor: 0,
            }],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();
    let mut upd2 = authed(
        UpdateActionResultRequest {
            instance_name: "inv-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            action_result: Some(res),
            digest_function: 0,
        },
        "tok-alice",
    );
    prov.apply_to_metadata(upd2.metadata_mut());
    ac.update_action_result(upd2).await.unwrap();

    let (share_sha, _) = parse_reapi_digest(&share_file_digest).unwrap();
    let share_blob_id = srv
        .service
        .digest_store()
        .lookup_wot_id("inv-repo", &share_sha)
        .unwrap()
        .unwrap();
    raw_store
        .purge_object(&share_blob_id, 1, &[], 1_735_000_000)
        .unwrap();

    let err_b = ac
        .get_action_result(authed(
            GetActionResultRequest {
                instance_name: "inv-repo".to_owned(),
                action_digest: Some(action_digest),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(err_b.code(), Code::NotFound);

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn node_properties_uint32_value_mtime_and_output_node_properties_roundtrip() {
    // 1. Verify wire-compatible protobuf layout: field 2 = Timestamp, field 3 = UInt32Value (wire type 2).
    let np = NodeProperties {
        properties: Vec::new(),
        mtime: Some(Timestamp {
            seconds: 1_735_000_000,
            nanos: 123_456_789,
        }),
        unix_mode: Some(UInt32Value { value: 0o755 }),
    };
    let encoded = np.encode_to_vec();
    let decoded = NodeProperties::decode(encoded.as_slice()).unwrap();
    assert_eq!(decoded, np);
    // Field 3 tag with wire type 2 (length-delimited UInt32Value) is `(3 << 3) | 2 = 0x1a`.
    assert!(encoded.contains(&0x1a));

    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let signer_seed = [0x88u8; 32];
    pair_machine(
        &*raw_store,
        "exec-props-01",
        &signer_seed,
        &["host", "sign_results"],
        false,
    );

    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();
    let mut cas = srv.cas_client().await.unwrap();
    let mut ac = srv.action_cache_client().await.unwrap();

    let cmd = Command {
        arguments: vec!["gen".to_owned()],
        environment_variables: Vec::new(),
        output_files: vec!["tool".to_owned(), "data.txt".to_owned()],
        output_directories: vec!["bundle".to_owned()],
        platform: None,
        working_directory: String::new(),
        output_paths: Vec::new(),
        output_node_properties: vec!["unix_mode".to_owned(), "mtime".to_owned()],
    };
    let cmd_bytes = cmd.encode_to_vec();
    let cmd_digest = sha256_digest(&cmd_bytes);
    let action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: None,
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let action_bytes = action.encode_to_vec();
    let action_digest = sha256_digest(&action_bytes);

    let tool_bytes = b"#!/bin/sh\n";
    let tool_digest = sha256_digest(tool_bytes);
    let data_bytes = b"plain-data";
    let data_digest = sha256_digest(data_bytes);
    let bundle_tree = Tree {
        root: Some(Directory {
            files: vec![FileNode {
                name: "sub.bin".to_owned(),
                digest: Some(tool_digest.clone()),
                is_executable: true,
                node_properties: None,
            }],
            directories: Vec::new(),
            symlinks: Vec::new(),
            node_properties: None,
        }),
        children: Vec::new(),
    };
    let bundle_tree_bytes = bundle_tree.encode_to_vec();
    let bundle_tree_digest = sha256_digest(&bundle_tree_bytes);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "props-repo".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(cmd_digest),
                    data: cmd_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(action_digest.clone()),
                    data: action_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(tool_digest.clone()),
                    data: tool_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(data_digest.clone()),
                    data: data_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(bundle_tree_digest.clone()),
                    data: bundle_tree_bytes,
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let produced_ns = 1_735_000_001_500_000_000i64;
    let res = ActionResult {
        output_files: vec![
            OutputFile {
                path: "tool".to_owned(),
                digest: Some(tool_digest),
                is_executable: false,
                contents: Vec::new(),
                node_properties: Some(NodeProperties {
                    properties: Vec::new(),
                    mtime: None,
                    unix_mode: Some(UInt32Value { value: 0o755 }),
                }),
            },
            OutputFile {
                path: "data.txt".to_owned(),
                digest: Some(data_digest),
                is_executable: false,
                contents: Vec::new(),
                node_properties: None,
            },
        ],
        output_directories: vec![OutputDirectory {
            path: "bundle".to_owned(),
            tree_digest: Some(bundle_tree_digest),
            is_topologically_sorted: true,
            root_directory_digest: None,
        }],
        exit_code: 0,
        ..ActionResult::default()
    };

    let (_, core) = srv
        .service
        .digest_store()
        .prepare_action_result_core("props-repo", &action_digest, &res, produced_ns)
        .unwrap();
    let (_, prov) = sign_action_result_core(&core, &signer_seed, 15).unwrap();
    let mut upd = authed(
        UpdateActionResultRequest {
            instance_name: "props-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            action_result: Some(res),
            digest_function: 0,
        },
        "tok-alice",
    );
    prov.apply_to_metadata(upd.metadata_mut());
    ac.update_action_result(upd).await.unwrap();

    let fetched = ac
        .get_action_result(authed(
            GetActionResultRequest {
                instance_name: "props-repo".to_owned(),
                action_digest: Some(action_digest),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(fetched.output_files.len(), 2);
    let data_out = fetched
        .output_files
        .iter()
        .find(|f| f.path == "data.txt")
        .unwrap();
    assert!(!data_out.is_executable);
    let data_np = data_out.node_properties.as_ref().unwrap();
    assert_eq!(data_np.unix_mode, Some(UInt32Value { value: 0o644 }));
    assert_eq!(
        data_np.mtime,
        Some(Timestamp {
            seconds: 1_735_000_001,
            nanos: 500_000_000,
        })
    );

    let tool_out = fetched
        .output_files
        .iter()
        .find(|f| f.path == "tool")
        .unwrap();
    assert!(tool_out.is_executable);
    assert_eq!(
        tool_out.node_properties.as_ref().unwrap().unix_mode,
        Some(UInt32Value { value: 0o755 })
    );

    // OutputDirectory root directory blob also carries requested node_properties and verifies in CAS.
    let bundle_dir_digest = fetched.output_directories[0]
        .root_directory_digest
        .as_ref()
        .unwrap();
    let dir_bytes = cas
        .batch_read_blobs(authed(
            BatchReadBlobsRequest {
                instance_name: "props-repo".to_owned(),
                digests: vec![bundle_dir_digest.clone()],
                acceptable_compressors: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner()
        .responses
        .into_iter()
        .next()
        .unwrap()
        .data;
    let decoded_dir = Directory::decode(dir_bytes.as_slice()).unwrap();
    assert_eq!(
        decoded_dir.files[0].node_properties.as_ref().unwrap().unix_mode,
        Some(UInt32Value { value: 0o755 })
    );

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn bytestream_zero_byte_query_write_status_and_bounded_buffers() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let cfg = ReapiServerConfig {
        max_in_flight_upload_bytes: 1024,
        max_in_flight_uploads: 2,
        ..ReapiServerConfig::default()
    };
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), cfg)
        .await
        .unwrap();
    let mut bs = srv.bytestream_client().await.unwrap();

    // 1. 0-byte upload: unfinished -> `complete == false`, finished -> `complete == true, committed_size == 0`.
    let zero_res = format!("bs-repo/uploads/zero-up-1/blobs/{EMPTY_SHA256_HEX}/0");
    let w1 = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                resource_name: zero_res.clone(),
                write_offset: 0,
                finish_write: false,
                data: Vec::new(),
            }]),
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(w1.committed_size, 0);

    let q1 = bs
        .query_write_status(authed(
            QueryWriteStatusRequest {
                resource_name: zero_res.clone(),
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(q1.committed_size, 0);
    assert!(!q1.complete);

    let w2 = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                resource_name: zero_res.clone(),
                write_offset: 0,
                finish_write: true,
                data: Vec::new(),
            }]),
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(w2.committed_size, 0);

    let q2 = bs
        .query_write_status(authed(
            QueryWriteStatusRequest {
                resource_name: zero_res,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(q2.committed_size, 0);
    assert!(q2.complete);

    // 2. Bounded streaming buffer: oversize declared upload (> 1024 bytes) fails with `ResourceExhausted`.
    let big_payload = vec![0xabu8; 2048];
    let big_digest = sha256_digest(&big_payload);
    let big_err = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                resource_name: format!(
                    "bs-repo/uploads/big-1/blobs/{}/{}",
                    big_digest.hash, big_digest.size_bytes
                ),
                write_offset: 0,
                finish_write: true,
                data: big_payload,
            }]),
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(big_err.code(), Code::ResourceExhausted);

    // 3. Concurrent in-flight upload count & byte cap enforcement (`max_in_flight_uploads = 2`, `1024 B`).
    let p1 = vec![0x11u8; 400];
    let d1 = sha256_digest(&p1);
    let p2 = vec![0x22u8; 400];
    let d2 = sha256_digest(&p2);
    let p3 = vec![0x33u8; 100];
    let d3 = sha256_digest(&p3);

    bs.write(authed(
        tonic::codegen::tokio_stream::iter(vec![WriteRequest {
            resource_name: format!("bs-repo/uploads/u1/blobs/{}/{}", d1.hash, d1.size_bytes),
            write_offset: 0,
            finish_write: false,
            data: p1[..200].to_vec(),
        }]),
        "tok-alice",
    ))
    .await
    .unwrap();
    bs.write(authed(
        tonic::codegen::tokio_stream::iter(vec![WriteRequest {
            resource_name: format!("bs-repo/uploads/u2/blobs/{}/{}", d2.hash, d2.size_bytes),
            write_offset: 0,
            finish_write: false,
            data: p2[..200].to_vec(),
        }]),
        "tok-alice",
    ))
    .await
    .unwrap();

    // 3rd concurrent in-flight upload fails with `ResourceExhausted`.
    let cap_err = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                resource_name: format!("bs-repo/uploads/u3/blobs/{}/{}", d3.hash, d3.size_bytes),
                write_offset: 0,
                finish_write: false,
                data: p3,
            }]),
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(cap_err.code(), Code::ResourceExhausted);

    // 4. 32-bit truncation guard: `write_offset = 1 << 32` must fail with `InvalidArgument`.
    let trunc_payload = b"0123456789";
    let trunc_digest = sha256_digest(trunc_payload);
    let trunc_err = bs
        .write(authed(
            tonic::codegen::tokio_stream::iter(vec![WriteRequest {
                resource_name: format!(
                    "bs-repo/uploads/u-trunc/blobs/{}/{}",
                    trunc_digest.hash, trunc_digest.size_bytes
                ),
                write_offset: 1i64 << 32,
                finish_write: true,
                data: trunc_payload.to_vec(),
            }]),
            "tok-alice",
        ))
        .await
        .unwrap_err();
    assert_eq!(trunc_err.code(), Code::InvalidArgument);

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn triz6_tree_entry_sizes_and_single_pass_export_o1_reads() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();
    let ds = srv.service.digest_store();

    let f1 = b"elevenbytes"; // 11 bytes
    let f2 = b"twenty-five-bytes-payload"; // 25 bytes
    let (d1, _) = ds.put_blob("triz-repo", f1).unwrap();
    let (d2, _) = ds.put_blob("triz-repo", f2).unwrap();

    let c_dir = Directory {
        files: vec![FileNode {
            name: "f1.txt".to_owned(),
            digest: Some(d1),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let (c_digest, _) = ds.put_blob("triz-repo", &c_dir.encode_to_vec()).unwrap();

    let d_dir = Directory {
        files: vec![FileNode {
            name: "f2.bin".to_owned(),
            digest: Some(d2),
            is_executable: true,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let (d_digest, _) = ds.put_blob("triz-repo", &d_dir.encode_to_vec()).unwrap();

    let b_dir = Directory {
        files: Vec::new(),
        directories: vec![
            DirectoryNode {
                name: "c".to_owned(),
                digest: Some(c_digest),
            },
            DirectoryNode {
                name: "d".to_owned(),
                digest: Some(d_digest.clone()),
            },
        ],
        symlinks: Vec::new(),
        node_properties: None,
    };
    let (b_digest, _) = ds.put_blob("triz-repo", &b_dir.encode_to_vec()).unwrap();

    let sym_target = "b/c/f1.txt"; // 10 bytes
    let a_dir = Directory {
        files: Vec::new(),
        directories: vec![DirectoryNode {
            name: "b".to_owned(),
            digest: Some(b_digest),
        }],
        symlinks: vec![SymlinkNode {
            name: "sym".to_owned(),
            target: sym_target.to_owned(),
            node_properties: None,
        }],
        node_properties: None,
    };
    let (a_digest, _) = ds.put_blob("triz-repo", &a_dir.encode_to_vec()).unwrap();

    let (root_tree_id, paths) = ds.import_directory_tree("triz-repo", &a_digest).unwrap();
    assert_eq!(paths, vec!["b/c/f1.txt", "b/d/f2.bin", "sym"]);

    let WotObject::Tree(root_tree) = raw_store.get_model_object(&root_tree_id).unwrap() else {
        panic!("expected TreeObject");
    };
    let b_entry = root_tree.entries.iter().find(|e| e.name == b"b").unwrap();
    assert_eq!(b_entry.kind, EntryKind::Tree);
    assert_eq!(b_entry.size, (f1.len() + f2.len()) as u64);

    let EntryId::Wot(b_tree_id) = b_entry.id else {
        panic!("expected Wot tree id");
    };
    let WotObject::Tree(b_tree) = raw_store.get_model_object(&b_tree_id).unwrap() else {
        panic!("expected TreeObject for b");
    };
    assert_eq!(
        b_tree.entries.iter().find(|e| e.name == b"c").unwrap().size,
        f1.len() as u64
    );
    assert_eq!(
        b_tree.entries.iter().find(|e| e.name == b"d").unwrap().size,
        f2.len() as u64
    );

    // Single-pass `export_tree_bottom_up` exports topological `Tree` and stores every `Directory`
    // as a `BlobObject` in `ReapiDigestMap` for O(1) verified CAS reads!
    let (exported_root_digest, exported_tree) = ds
        .export_tree_bottom_up("triz-repo-export", &root_tree_id)
        .unwrap();
    assert_eq!(exported_tree.children.len(), 3); // b, c, d (parents before children)
    assert_eq!(exported_tree.children[0].directories.len(), 2); // `b` appears before `c` and `d`!
    let read_root = ds
        .get_blob_verified("triz-repo-export", &exported_root_digest)
        .unwrap()
        .expect("exported root Directory readable in O(1)");
    assert_eq!(Directory::decode(read_root.as_slice()).unwrap(), a_dir);

    // Verify EVERY entry in `ReapiDigestMap` points strictly to `WotObject::Blob` (never `Tree`).
    for (_, val) in raw_store
        .kv_prefix_scan(KvPartition::ReapiDigestMap, &[])
        .unwrap()
    {
        let oid = ObjectId::from_slice(&val).unwrap();
        assert!(matches!(
            raw_store.get_model_object(&oid).unwrap(),
            WotObject::Blob(_)
        ));
    }

    // Verify `StagedDir::materialize` (via `prepare_action_result_core`) also computes bottom-up
    // recursive `TreeEntry.size` for nested output files + OutputDirectories (no `size = 0` divergence).
    let cmd = Command {
        arguments: vec!["emit".to_owned()],
        environment_variables: Vec::new(),
        output_files: vec!["sub/nested/out.txt".to_owned()],
        output_directories: vec!["sub/dir".to_owned()],
        platform: None,
        working_directory: String::new(),
        output_paths: Vec::new(),
        output_node_properties: Vec::new(),
    };
    let (cmd_d, _) = ds.put_blob("triz-repo", &cmd.encode_to_vec()).unwrap();
    let action = Action {
        command_digest: Some(cmd_d),
        input_root_digest: None,
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let (act_d, _) = ds.put_blob("triz-repo", &action.encode_to_vec()).unwrap();
    let out_file_bytes = b"staged-file-17-bs"; // 17 bytes
    let (out_file_d, _) = ds.put_blob("triz-repo", out_file_bytes).unwrap();
    let (_, core) = ds
        .prepare_action_result_core(
            "triz-repo",
            &act_d,
            &ActionResult {
                output_files: vec![OutputFile {
                    path: "sub/nested/out.txt".to_owned(),
                    digest: Some(out_file_d),
                    is_executable: false,
                    contents: Vec::new(),
                    node_properties: None,
                }],
                output_directories: vec![OutputDirectory {
                    path: "sub/dir".to_owned(),
                    tree_digest: None,
                    is_topologically_sorted: false,
                    root_directory_digest: Some(d_digest),
                }],
                exit_code: 0,
                ..ActionResult::default()
            },
            100,
        )
        .unwrap();
    let WotObject::Tree(out_root) = raw_store.get_model_object(&core.output_tree).unwrap() else {
        panic!("expected output TreeObject");
    };
    let sub_entry = out_root.entries.iter().find(|e| e.name == b"sub").unwrap();
    assert_eq!(sub_entry.kind, EntryKind::Tree);
    assert_eq!(sub_entry.size, (out_file_bytes.len() + f2.len()) as u64);

    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn output_directories_empty_root_string_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let raw_store = Arc::new(LooseStore::open(tmp.path()).unwrap());
    let store: Arc<dyn StoreBackend> = raw_store.clone();
    seed_user_session(&*raw_store, "alice", "tok-alice");
    let signer_seed = [0x99u8; 32];
    pair_machine(
        &*raw_store,
        "exec-rootdir-01",
        &signer_seed,
        &["host", "sign_results"],
        false,
    );

    let srv = spawn_test_reapi_server(store, VcsConfig::default(), ReapiServerConfig::default())
        .await
        .unwrap();
    let mut cas = srv.cas_client().await.unwrap();
    let mut ac = srv.action_cache_client().await.unwrap();

    let cmd = Command {
        arguments: vec!["gen-all".to_owned()],
        environment_variables: Vec::new(),
        output_files: Vec::new(),
        output_directories: vec![String::new()],
        platform: None,
        working_directory: String::new(),
        output_paths: Vec::new(),
        output_node_properties: Vec::new(),
    };
    let cmd_bytes = cmd.encode_to_vec();
    let cmd_digest = sha256_digest(&cmd_bytes);
    let action = Action {
        command_digest: Some(cmd_digest.clone()),
        input_root_digest: None,
        timeout: None,
        do_not_cache: false,
        salt: Vec::new(),
        platform: None,
    };
    let action_bytes = action.encode_to_vec();
    let action_digest = sha256_digest(&action_bytes);

    let top_bytes = b"top-level-file";
    let top_digest = sha256_digest(top_bytes);
    let sub_bytes = b"nested-file";
    let sub_digest = sha256_digest(sub_bytes);
    let sub_dir = Directory {
        files: vec![FileNode {
            name: "nested.txt".to_owned(),
            digest: Some(sub_digest.clone()),
            is_executable: false,
            node_properties: None,
        }],
        directories: Vec::new(),
        symlinks: Vec::new(),
        node_properties: None,
    };
    let sub_dir_bytes = sub_dir.encode_to_vec();
    let sub_dir_digest = sha256_digest(&sub_dir_bytes);
    let root_out_tree = Tree {
        root: Some(Directory {
            files: vec![FileNode {
                name: "top.txt".to_owned(),
                digest: Some(top_digest.clone()),
                is_executable: false,
                node_properties: None,
            }],
            directories: vec![DirectoryNode {
                name: "sub".to_owned(),
                digest: Some(sub_dir_digest),
            }],
            symlinks: Vec::new(),
            node_properties: None,
        }),
        children: vec![sub_dir],
    };
    let root_out_tree_bytes = root_out_tree.encode_to_vec();
    let root_out_tree_digest = sha256_digest(&root_out_tree_bytes);

    cas.batch_update_blobs(authed(
        BatchUpdateBlobsRequest {
            instance_name: "rootdir-repo".to_owned(),
            requests: vec![
                proto::batch_update_blobs_request::Request {
                    digest: Some(cmd_digest),
                    data: cmd_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(action_digest.clone()),
                    data: action_bytes,
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(top_digest),
                    data: top_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(sub_digest),
                    data: sub_bytes.to_vec(),
                    compressor: 0,
                },
                proto::batch_update_blobs_request::Request {
                    digest: Some(root_out_tree_digest.clone()),
                    data: root_out_tree_bytes,
                    compressor: 0,
                },
            ],
            digest_function: 0,
        },
        "tok-alice",
    ))
    .await
    .unwrap();

    let res = ActionResult {
        output_directories: vec![OutputDirectory {
            path: String::new(),
            tree_digest: Some(root_out_tree_digest),
            is_topologically_sorted: true,
            root_directory_digest: None,
        }],
        exit_code: 0,
        ..ActionResult::default()
    };

    let (imported, core) = srv
        .service
        .digest_store()
        .prepare_action_result_core("rootdir-repo", &action_digest, &res, 500)
        .unwrap();
    assert_eq!(imported.action_obj.declared_outputs, vec![String::new()]);
    assert!(imported.action_obj.validate().is_ok());

    let (_, prov) = sign_action_result_core(&core, &signer_seed, 25).unwrap();
    let mut upd = authed(
        UpdateActionResultRequest {
            instance_name: "rootdir-repo".to_owned(),
            action_digest: Some(action_digest.clone()),
            action_result: Some(res),
            digest_function: 0,
        },
        "tok-alice",
    );
    prov.apply_to_metadata(upd.metadata_mut());
    ac.update_action_result(upd).await.unwrap();

    let fetched = ac
        .get_action_result(authed(
            GetActionResultRequest {
                instance_name: "rootdir-repo".to_owned(),
                action_digest: Some(action_digest),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: Vec::new(),
                digest_function: 0,
            },
            "tok-alice",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(fetched.output_directories.len(), 1);
    assert_eq!(fetched.output_directories[0].path, "");
    assert!(
        fetched.output_files.is_empty(),
        "root OutputDirectory must cover all files without duplicating output_files"
    );

    srv.shutdown().await.unwrap();
}

#[test]
fn ed25519_dalek_strict_verification_rejects_malleable_and_tampered_signatures() {
    let seed = [0x42u8; 32];
    let msg = b"wot-reapi-strict-check";
    let (pk, sig) = ed25519_sign_with_seed(&seed, msg);
    assert_eq!(pk, ed25519_pubkey_from_seed(&seed));
    assert!(ed25519_verify_strict(&pk, msg, &sig).is_ok());

    // Tampered message fails.
    assert!(ed25519_verify_strict(&pk, b"tampered", &sig).is_err());

    // Tampered signature fails.
    let mut bad_sig = sig;
    bad_sig[63] ^= 0x01;
    assert!(ed25519_verify_strict(&pk, msg, &bad_sig).is_err());

    // Non-canonical S >= L (all 0xff in S half) is rejected by `verify_strict`.
    let mut non_canonical = sig;
    non_canonical[32..].fill(0xff);
    assert!(ed25519_verify_strict(&pk, msg, &non_canonical).is_err());

    // Small-order identity public key `[1, 0..]` is rejected by `verify_strict`.
    let mut low_order_pk = [0u8; 32];
    low_order_pk[0] = 1;
    assert!(ed25519_verify_strict(&low_order_pk, msg, &sig).is_err());
}
