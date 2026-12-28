//! Legacy G0 thread-safe filesystem loose object store + persistent CBOR-backed KV partitions.
//!
//! **Backend status**: `FjallPackStore` (`fjall/` + `packs/`) is the sole default production
//! storage engine for all newly initialized Project Wot repositories and workstations.
//! `LooseStore` is retained strictly for backwards-compatible read/verify inspection of legacy
//! G0 stores (`objects/` + `kv/`) and lightweight unit/integration test fixtures.
//!
//! Layout under `root`:
//! - `objects/<2hex>/<62hex>`: raw CBOR object bytes, written atomically via `tmp/` + `rename`
//! - `kv/<partition>.cbor`: deterministic CBOR snapshot of `[ [key_bstr, val_bstr], ... ]`
//! - `tmp/`: staging directory for atomic writes

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use wot_model::{CborValue, ChunkObject};
use wot_proto::ObjectId;

use crate::backend::{BatchOp, KvEntry, KvPartition, StoreBackend, StoreError, WriteBatch};

type PartitionMap = BTreeMap<Vec<u8>, Vec<u8>>;
type KvStateMap = BTreeMap<KvPartition, PartitionMap>;

/// Legacy G0 filesystem loose object store and CBOR KV backend, retained for legacy store
/// read/verify compatibility and lightweight test fixtures (`FjallPackStore` is the sole
/// default backend for new stores).
pub struct LooseStore {
    root: PathBuf,
    objects_dir: PathBuf,
    kv_dir: PathBuf,
    tmp_dir: PathBuf,
    kv_state: RwLock<KvStateMap>,
    kv_persist_lock: Mutex<()>,
    next_tmp_id: AtomicU64,
}

impl LooseStore {
    /// Open or initialize a `LooseStore` rooted at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        if matches!(
            crate::backend::detect_store_backend(&root)?,
            Some(crate::backend::StoreBackendKind::FjallPack)
        ) {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cannot open LooseStore at {}: directory contains a FjallPackStore (fjall/packs); refusing to create a split-brain store",
                    root.display()
                ),
            )));
        }
        let objects_dir = root.join("objects");
        let kv_dir = root.join("kv");
        let tmp_dir = root.join("tmp");

        fs::create_dir_all(&objects_dir)?;
        fs::create_dir_all(&kv_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        let mut kv_map = BTreeMap::new();
        for partition in KvPartition::ALL {
            let path = kv_dir.join(format!("{}.cbor", partition.as_str()));
            if path.exists() {
                let bytes = fs::read(&path)?;
                let loaded = decode_partition_cbor(&bytes)?;
                if !loaded.is_empty() {
                    kv_map.insert(partition, loaded);
                }
            }
        }

        Ok(Self {
            root,
            objects_dir,
            kv_dir,
            tmp_dir,
            kv_state: RwLock::new(kv_map),
            kv_persist_lock: Mutex::new(()),
            next_tmp_id: AtomicU64::new(1),
        })
    }

    /// Root directory of this loose store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Compute the loose filesystem path `<root>/objects/<2hex>/<62hex>` for an `ObjectId`.
    #[must_use]
    pub fn object_path(&self, id: &ObjectId) -> PathBuf {
        let hex = id.to_hex();
        self.objects_dir.join(&hex[..2]).join(&hex[2..])
    }

    fn kv_partition_path(&self, partition: KvPartition) -> PathBuf {
        self.kv_dir.join(format!("{}.cbor", partition.as_str()))
    }

    fn write_file_atomic(&self, target: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = self.next_tmp_id.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .tmp_dir
            .join(format!("tmp-{}-{seq}", std::process::id()));
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        match fs::rename(&tmp_path, target) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(StoreError::Io(e))
            }
        }
    }

    fn persist_partitions(
        &self,
        snapshot: &KvStateMap,
        dirty: &[KvPartition],
    ) -> Result<(), StoreError> {
        let _guard = self
            .kv_persist_lock
            .lock()
            .expect("kv persist mutex poisoned");
        for &part in dirty {
            let path = self.kv_partition_path(part);
            match snapshot.get(&part) {
                Some(map) if !map.is_empty() => {
                    let bytes = encode_partition_cbor(map)?;
                    self.write_file_atomic(&path, &bytes)?;
                }
                _ => match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(StoreError::Io(e)),
                },
            }
        }
        Ok(())
    }

    /// Store a FastCDC `Chunk` or inline `Blob` helper without changing raw CBOR APIs.
    pub fn put_chunk(&self, chunk: &ChunkObject) -> Result<ObjectId, StoreError> {
        let bytes = wot_model::WotObject::Chunk(chunk.clone()).to_cbor_bytes()?;
        self.put_obj(&bytes)
    }
}

fn encode_partition_cbor(map: &PartitionMap) -> Result<Vec<u8>, StoreError> {
    let entries = map
        .iter()
        .map(|(k, v)| {
            CborValue::Array(vec![
                CborValue::bytes(k.as_slice()),
                CborValue::bytes(v.as_slice()),
            ])
        })
        .collect();
    Ok(CborValue::Array(entries).encode()?)
}

fn decode_partition_cbor(bytes: &[u8]) -> Result<PartitionMap, StoreError> {
    let val = CborValue::decode(bytes)?;
    let CborValue::Array(items) = val else {
        return Err(StoreError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt loose KV partition CBOR root",
        )));
    };
    let mut map = BTreeMap::new();
    for item in items {
        let CborValue::Array(pair) = item else {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt loose KV entry",
            )));
        };
        if pair.len() != 2 {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt loose KV entry arity",
            )));
        }
        let (CborValue::Bytes(k), CborValue::Bytes(v)) = (&pair[0], &pair[1]) else {
            return Err(StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt loose KV key/value bytes",
            )));
        };
        map.insert(k.clone(), v.clone());
    }
    Ok(map)
}

impl StoreBackend for LooseStore {
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        let id = ObjectId::hash_bytes(bytes);
        if self.is_purged(&id)? {
            return Err(StoreError::Purged(id));
        }
        let path = self.object_path(&id);
        if !path.exists() {
            self.write_file_atomic(&path, bytes)?;
        }
        Ok(id)
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        // §5.3 / §15 invariant: check purge tombstone outside the verified stream first.
        if self.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        let path = self.object_path(id);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(StoreError::NotFound(*id)),
            Err(e) => return Err(StoreError::Io(e)),
        };
        let actual = ObjectId::hash_bytes(&bytes);
        if &actual != id {
            return Err(StoreError::CorruptObject {
                expected: *id,
                actual,
            });
        }
        Ok(bytes)
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.is_purged(id)? {
            return Ok(false);
        }
        Ok(self.object_path(id).is_file())
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        let path = self.object_path(id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StoreError::Io(e)),
        }
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        let mut ids = Vec::new();
        for bucket in fs::read_dir(&self.objects_dir)? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            let prefix = bucket.file_name();
            let Some(prefix_str) = prefix.to_str() else {
                continue;
            };
            if prefix_str.len() != 2 {
                continue;
            }
            for entry in fs::read_dir(bucket.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let rest = entry.file_name();
                let Some(rest_str) = rest.to_str() else {
                    continue;
                };
                if rest_str.len() != 62 {
                    continue;
                }
                let full_hex = format!("{prefix_str}{rest_str}");
                if let Ok(id) = ObjectId::from_hex(&full_hex)
                    && !self.is_purged(&id)?
                {
                    ids.push(id);
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let guard = self.kv_state.read().expect("kv rwlock poisoned");
        Ok(guard.get(&partition).and_then(|m| m.get(key).cloned()))
    }

    fn kv_put(&self, partition: KvPartition, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        let mut guard = self.kv_state.write().expect("kv rwlock poisoned");
        let mut next = guard.clone();
        next.entry(partition)
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        self.persist_partitions(&next, &[partition])?;
        *guard = next;
        Ok(())
    }

    fn kv_delete(&self, partition: KvPartition, key: &[u8]) -> Result<bool, StoreError> {
        let mut guard = self.kv_state.write().expect("kv rwlock poisoned");
        if !guard
            .get(&partition)
            .is_some_and(|m| m.contains_key(key))
        {
            return Ok(false);
        }
        let mut next = guard.clone();
        let existed = next
            .get_mut(&partition)
            .and_then(|m| m.remove(key))
            .is_some();
        if existed {
            self.persist_partitions(&next, &[partition])?;
            *guard = next;
        }
        Ok(existed)
    }

    fn kv_cas(
        &self,
        partition: KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let mut guard = self.kv_state.write().expect("kv rwlock poisoned");
        let current = guard.get(&partition).and_then(|m| m.get(key));
        let matches = match (current, expected) {
            (None, None) => true,
            (Some(cur), Some(exp)) => cur.as_slice() == exp,
            _ => false,
        };
        if !matches {
            return Err(StoreError::CasMismatch {
                partition,
                current: current.cloned(),
            });
        }
        let mut next = guard.clone();
        match new_value {
            Some(val) => {
                next.entry(partition)
                    .or_default()
                    .insert(key.to_vec(), val.to_vec());
            }
            None => {
                if let Some(m) = next.get_mut(&partition) {
                    m.remove(key);
                }
            }
        }
        self.persist_partitions(&next, &[partition])?;
        *guard = next;
        Ok(())
    }

    fn kv_prefix_scan(
        &self,
        partition: KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<KvEntry>, StoreError> {
        let guard = self.kv_state.read().expect("kv rwlock poisoned");
        let Some(map) = guard.get(&partition) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (k, v) in map.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) {
                break;
            }
            out.push((k.clone(), v.clone()));
        }
        Ok(out)
    }

    fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut guard = self.kv_state.write().expect("kv rwlock poisoned");
        let mut next = guard.clone();
        let mut dirty = Vec::new();
        for op in batch.ops {
            let part = match &op {
                BatchOp::Put { partition, .. } | BatchOp::Delete { partition, .. } => *partition,
            };
            if !dirty.contains(&part) {
                dirty.push(part);
            }
            match op {
                BatchOp::Put {
                    partition,
                    key,
                    value,
                } => {
                    next.entry(partition).or_default().insert(key, value);
                }
                BatchOp::Delete { partition, key } => {
                    if let Some(m) = next.get_mut(&partition) {
                        m.remove(&key);
                    }
                }
            }
        }
        self.persist_partitions(&next, &dirty)?;
        *guard = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;
    use wot_model::{BlobObject, WotObject};

    #[test]
    fn loose_store_objects_integrity_purge_and_kv_persistence() {
        let dir = tempdir().unwrap();
        let store = LooseStore::open(dir.path()).unwrap();

        let obj = WotObject::Blob(BlobObject::Inline(b"hello loose store".to_vec()));
        let id = store.put_model_object(&obj).unwrap();
        assert!(store.has_obj(&id).unwrap());
        assert_eq!(store.list_ids().unwrap(), vec![id]);
        assert_eq!(store.get_model_object(&id).unwrap(), obj);

        // Corrupt the loose file on disk -> get_obj MUST catch BLAKE3 mismatch
        let obj_path = store.object_path(&id);
        let mut raw = fs::read(&obj_path).unwrap();
        raw[0] ^= 0xff;
        fs::write(&obj_path, &raw).unwrap();
        assert!(matches!(
            store.get_obj(&id),
            Err(StoreError::CorruptObject { expected, .. }) if expected == id
        ));

        // Purging marks tombstone and returns Purged WITHOUT verifying corrupt bytes
        store.purge_object(&id, 1, &[], 1_700_000_000).unwrap();
        assert!(!store.has_obj(&id).unwrap());
        assert!(matches!(store.get_obj(&id), Err(StoreError::Purged(p)) if p == id));
        assert!(store.list_ids().unwrap().is_empty());

        // KV CAS + prefix scan + batch + persistence across reopen
        store
            .kv_cas(KvPartition::RefHeads, b"wot:main", None, Some(b"rev1"))
            .unwrap();
        assert!(matches!(
            store.kv_cas(KvPartition::RefHeads, b"wot:main", None, Some(b"rev2")),
            Err(StoreError::CasMismatch { current: Some(c), .. }) if c == b"rev1"
        ));
        store
            .kv_cas(
                KvPartition::RefHeads,
                b"wot:main",
                Some(b"rev1"),
                Some(b"rev2"),
            )
            .unwrap();

        let mut batch = WriteBatch::new();
        batch.put(KvPartition::Repos, b"alpha", b"1");
        batch.put(KvPartition::Repos, b"alpha/sub", b"2");
        batch.put(KvPartition::Repos, b"beta", b"3");
        store.kv_write_batch(batch).unwrap();

        let scan = store.kv_prefix_scan(KvPartition::Repos, b"alpha").unwrap();
        assert_eq!(
            scan,
            vec![
                (b"alpha".to_vec(), b"1".to_vec()),
                (b"alpha/sub".to_vec(), b"2".to_vec()),
            ]
        );

        drop(store);
        let reopened = LooseStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened.kv_get(KvPartition::RefHeads, b"wot:main").unwrap(),
            Some(b"rev2".to_vec())
        );
        assert!(matches!(
            reopened.get_obj(&id),
            Err(StoreError::Purged(p)) if p == id
        ));
    }

    #[test]
    fn concurrent_cas_and_object_writes_are_thread_safe() {
        let dir = tempdir().unwrap();
        let store = Arc::new(LooseStore::open(dir.path()).unwrap());
        store
            .kv_put(KvPartition::MainSeq, b"counter", &0u64.to_be_bytes())
            .unwrap();

        let mut handles = Vec::new();
        for t in 0..8u64 {
            let st = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                for i in 0..20u64 {
                    let payload = format!("thread-{t}-item-{i}");
                    let id = st.put_obj(payload.as_bytes()).unwrap();
                    assert_eq!(st.get_obj(&id).unwrap(), payload.as_bytes());
                }
                // Contend on a CAS counter 5 times per thread
                for _ in 0..5 {
                    loop {
                        let cur = st.kv_get(KvPartition::MainSeq, b"counter").unwrap().unwrap();
                        let n = u64::from_be_bytes(cur.as_slice().try_into().unwrap());
                        match st.kv_cas(
                            KvPartition::MainSeq,
                            b"counter",
                            Some(&cur),
                            Some(&(n + 1).to_be_bytes()),
                        ) {
                            Ok(()) => break,
                            Err(StoreError::CasMismatch { .. }) => continue,
                            Err(e) => panic!("unexpected error: {e}"),
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_val = store
            .kv_get(KvPartition::MainSeq, b"counter")
            .unwrap()
            .unwrap();
        assert_eq!(u64::from_be_bytes(final_val.try_into().unwrap()), 40);
    }
}
