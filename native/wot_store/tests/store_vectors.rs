//! Integration test storing and verifying all 8 golden test vectors through `LooseStore`.

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use serde_json::Value;
use tempfile::tempdir;
use wot_model::WotObject;
use wot_proto::ObjectId;
use wot_store::{LooseStore, StoreBackend};

#[test]
fn loose_store_roundtrips_all_8_golden_vectors() {
    let dir = tempdir().unwrap();
    let store = LooseStore::open(dir.path()).unwrap();

    let vec_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test")
        .join("vectors");

    let files = [
        "blob_inline.json",
        "blob_chunked.json",
        "chunk.json",
        "tree.json",
        "revision.json",
        "conflict.json",
        "action.json",
        "action_result.json",
    ];

    let mut expected_ids = Vec::new();
    for file in files {
        let raw = fs::read_to_string(vec_dir.join(file)).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        let cbor_bytes = hex::decode(v["cbor_hex"].as_str().unwrap()).unwrap();
        let expected_id = ObjectId::from_str(v["object_id"].as_str().unwrap()).unwrap();

        store.put_obj_verified(&expected_id, &cbor_bytes).unwrap();
        assert!(store.has_obj(&expected_id).unwrap());

        let loaded_bytes = store.get_obj(&expected_id).unwrap();
        assert_eq!(loaded_bytes, cbor_bytes);

        let parsed = store.get_model_object(&expected_id).unwrap();
        if let WotObject::ActionResult(ar) = &parsed {
            ar.verify_signature().unwrap();
        }
        expected_ids.push(expected_id);
    }

    expected_ids.sort();
    assert_eq!(store.list_ids().unwrap(), expected_ids);
}
