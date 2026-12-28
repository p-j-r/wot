//! Shared in-memory overlay `StoreBackend` wrapper for dry-run merges, synthetic workspace
//! projections, bundle preflight validation, and read-only pre-seeded object views.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::RwLock;

use wot_proto::ObjectId;

use crate::backend::{BatchOp, KvEntry, KvPartition, StoreBackend, StoreError, WriteBatch};

/// Mutation policy governing writes issued through a [`MemoryOverlayStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayWritePolicy {
    /// Reject all object and KV mutations via the `StoreBackend` trait.
    /// Pre-seeding via [`MemoryOverlayStore::insert_staged_object`] and
    /// [`MemoryOverlayStore::insert_staged_kv`] remains permitted before or between reads.
    ReadOnly,
    /// Stage `put_obj` / `delete_obj` in memory; reject KV mutations.
    StageObjectsReadOnlyKv,
    /// Stage `put_obj` / `delete_obj` in memory; forward KV mutations to the underlying store.
    StageObjectsPassThroughKv,
    /// Stage both object and KV mutations (`kv_put`, `kv_delete`, `kv_cas`, `kv_write_batch`)
    /// strictly in memory without mutating the underlying store.
    StageObjectsAndKv,
}

type OverlayKvMap = BTreeMap<KvPartition, BTreeMap<Vec<u8>, Option<Vec<u8>>>>;

/// Thread-safe in-memory overlay wrapping any [`StoreBackend`].
pub struct MemoryOverlayStore<'a> {
    base: &'a dyn StoreBackend,
    policy: OverlayWritePolicy,
    objects: RwLock<BTreeMap<ObjectId, Option<Vec<u8>>>>,
    kv: RwLock<OverlayKvMap>,
}

impl<'a> MemoryOverlayStore<'a> {
    /// Create an empty overlay over `base` with the specified [`OverlayWritePolicy`].
    #[must_use]
    pub fn new(base: &'a dyn StoreBackend, policy: OverlayWritePolicy) -> Self {
        Self {
            base,
            policy,
            objects: RwLock::new(BTreeMap::new()),
            kv: RwLock::new(BTreeMap::new()),
        }
    }

    /// Create a read-only overlay pre-seeded with `seeded` `(ObjectId, raw_cbor_bytes)` entries.
    #[must_use]
    pub fn read_only_with_objects(
        base: &'a dyn StoreBackend,
        seeded: impl IntoIterator<Item = (ObjectId, Vec<u8>)>,
    ) -> Self {
        let store = Self::new(base, OverlayWritePolicy::ReadOnly);
        store.extend_staged_objects(seeded);
        store
    }

    /// Create an overlay that stages object writes in memory and forbids KV writes.
    #[must_use]
    pub fn stage_objects_only(base: &'a dyn StoreBackend) -> Self {
        Self::new(base, OverlayWritePolicy::StageObjectsReadOnlyKv)
    }

    /// Create an overlay that stages both object and KV writes strictly in memory.
    #[must_use]
    pub fn stage_all(base: &'a dyn StoreBackend) -> Self {
        Self::new(base, OverlayWritePolicy::StageObjectsAndKv)
    }

    /// Return a reference to the underlying base [`StoreBackend`].
    #[must_use]
    pub fn base(&self) -> &'a dyn StoreBackend {
        self.base
    }

    /// Return the configured [`OverlayWritePolicy`].
    #[must_use]
    pub const fn policy(&self) -> OverlayWritePolicy {
        self.policy
    }

    /// Pre-seed or stage an object directly into the overlay regardless of write policy.
    pub fn insert_staged_object(&self, id: ObjectId, bytes: Vec<u8>) {
        self.objects
            .write()
            .expect("overlay objects lock")
            .insert(id, Some(bytes));
    }

    /// Pre-seed or stage multiple objects directly into the overlay regardless of write policy.
    pub fn extend_staged_objects(&self, iter: impl IntoIterator<Item = (ObjectId, Vec<u8>)>) {
        let mut guard = self.objects.write().expect("overlay objects lock");
        for (id, bytes) in iter {
            guard.insert(id, Some(bytes));
        }
    }

    /// Pre-seed or stage a KV entry directly into the overlay regardless of write policy.
    pub fn insert_staged_kv(&self, partition: KvPartition, key: Vec<u8>, value: Vec<u8>) {
        self.kv
            .write()
            .expect("overlay kv lock")
            .entry(partition)
            .or_default()
            .insert(key, Some(value));
    }

    /// Pre-seed a KV deletion tombstone directly into the overlay regardless of write policy.
    pub fn insert_staged_kv_tombstone(&self, partition: KvPartition, key: Vec<u8>) {
        self.kv
            .write()
            .expect("overlay kv lock")
            .entry(partition)
            .or_default()
            .insert(key, None);
    }

    /// Return a snapshot of all non-deleted objects staged in this overlay.
    #[must_use]
    pub fn staged_objects(&self) -> BTreeMap<ObjectId, Vec<u8>> {
        self.objects
            .read()
            .expect("overlay objects lock")
            .iter()
            .filter_map(|(id, opt)| opt.as_ref().map(|b| (*id, b.clone())))
            .collect()
    }

    /// Consume the overlay and return all non-deleted staged objects.
    #[must_use]
    pub fn into_staged_objects(self) -> BTreeMap<ObjectId, Vec<u8>> {
        self.objects
            .into_inner()
            .expect("overlay objects lock")
            .into_iter()
            .filter_map(|(id, opt)| opt.map(|b| (id, b)))
            .collect()
    }

    /// Return the count of non-deleted staged objects in memory.
    #[must_use]
    pub fn staged_object_count(&self) -> usize {
        self.objects
            .read()
            .expect("overlay objects lock")
            .values()
            .filter(|v| v.is_some())
            .count()
    }

    fn read_only_err(op: &str) -> StoreError {
        StoreError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("MemoryOverlayStore rejected `{op}` under read-only policy"),
        ))
    }

    fn kv_get_locked(
        &self,
        kv_guard: &OverlayKvMap,
        partition: KvPartition,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StoreError> {
        if let Some(part) = kv_guard.get(&partition)
            && let Some(staged) = part.get(key)
        {
            return Ok(staged.clone());
        }
        self.base.kv_get(partition, key)
    }
}

impl StoreBackend for MemoryOverlayStore<'_> {
    fn put_obj(&self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        if self.policy == OverlayWritePolicy::ReadOnly {
            return Err(Self::read_only_err("put_obj"));
        }
        let id = ObjectId::hash_bytes(bytes);
        if self.is_purged(&id)? {
            return Err(StoreError::Purged(id));
        }
        self.objects
            .write()
            .expect("overlay objects lock")
            .insert(id, Some(bytes.to_vec()));
        Ok(id)
    }

    fn get_obj(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        if self.is_purged(id)? {
            return Err(StoreError::Purged(*id));
        }
        let staged = self
            .objects
            .read()
            .expect("overlay objects lock")
            .get(id)
            .cloned();
        match staged {
            Some(Some(bytes)) => {
                let actual = ObjectId::hash_bytes(&bytes);
                if &actual != id {
                    return Err(StoreError::CorruptObject {
                        expected: *id,
                        actual,
                    });
                }
                Ok(bytes)
            }
            Some(None) => Err(StoreError::NotFound(*id)),
            None => self.base.get_obj(id),
        }
    }

    fn has_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.is_purged(id)? {
            return Ok(false);
        }
        let staged = self
            .objects
            .read()
            .expect("overlay objects lock")
            .get(id)
            .map(Option::is_some);
        match staged {
            Some(present) => Ok(present),
            None => self.base.has_obj(id),
        }
    }

    fn delete_obj(&self, id: &ObjectId) -> Result<bool, StoreError> {
        if self.policy == OverlayWritePolicy::ReadOnly {
            return Err(Self::read_only_err("delete_obj"));
        }
        let existed = self.has_obj(id)?;
        self.objects
            .write()
            .expect("overlay objects lock")
            .insert(*id, None);
        Ok(existed)
    }

    fn list_ids(&self) -> Result<Vec<ObjectId>, StoreError> {
        let mut set: BTreeSet<ObjectId> = self.base.list_ids()?.into_iter().collect();
        {
            let guard = self.objects.read().expect("overlay objects lock");
            for (id, entry) in guard.iter() {
                match entry {
                    Some(_) => {
                        set.insert(*id);
                    }
                    None => {
                        set.remove(id);
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(set.len());
        for id in set {
            if !self.is_purged(&id)? {
                out.push(id);
            }
        }
        Ok(out)
    }

    fn kv_get(&self, partition: KvPartition, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let guard = self.kv.read().expect("overlay kv lock");
        self.kv_get_locked(&guard, partition, key)
    }

    fn kv_put(&self, partition: KvPartition, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        match self.policy {
            OverlayWritePolicy::ReadOnly | OverlayWritePolicy::StageObjectsReadOnlyKv => {
                Err(Self::read_only_err("kv_put"))
            }
            OverlayWritePolicy::StageObjectsPassThroughKv => {
                self.base.kv_put(partition, key, value)
            }
            OverlayWritePolicy::StageObjectsAndKv => {
                self.kv
                    .write()
                    .expect("overlay kv lock")
                    .entry(partition)
                    .or_default()
                    .insert(key.to_vec(), Some(value.to_vec()));
                Ok(())
            }
        }
    }

    fn kv_delete(&self, partition: KvPartition, key: &[u8]) -> Result<bool, StoreError> {
        match self.policy {
            OverlayWritePolicy::ReadOnly | OverlayWritePolicy::StageObjectsReadOnlyKv => {
                Err(Self::read_only_err("kv_delete"))
            }
            OverlayWritePolicy::StageObjectsPassThroughKv => self.base.kv_delete(partition, key),
            OverlayWritePolicy::StageObjectsAndKv => {
                let mut guard = self.kv.write().expect("overlay kv lock");
                let existed = self.kv_get_locked(&guard, partition, key)?.is_some();
                guard
                    .entry(partition)
                    .or_default()
                    .insert(key.to_vec(), None);
                Ok(existed)
            }
        }
    }

    fn kv_cas(
        &self,
        partition: KvPartition,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        match self.policy {
            OverlayWritePolicy::ReadOnly | OverlayWritePolicy::StageObjectsReadOnlyKv => {
                Err(Self::read_only_err("kv_cas"))
            }
            OverlayWritePolicy::StageObjectsPassThroughKv => {
                self.base.kv_cas(partition, key, expected, new_value)
            }
            OverlayWritePolicy::StageObjectsAndKv => {
                let mut guard = self.kv.write().expect("overlay kv lock");
                let current = self.kv_get_locked(&guard, partition, key)?;
                if current.as_deref() != expected {
                    return Err(StoreError::CasMismatch { partition, current });
                }
                guard
                    .entry(partition)
                    .or_default()
                    .insert(key.to_vec(), new_value.map(<[u8]>::to_vec));
                Ok(())
            }
        }
    }

    fn kv_prefix_scan(
        &self,
        partition: KvPartition,
        prefix: &[u8],
    ) -> Result<Vec<KvEntry>, StoreError> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = self
            .base
            .kv_prefix_scan(partition, prefix)?
            .into_iter()
            .collect();
        let guard = self.kv.read().expect("overlay kv lock");
        if let Some(part) = guard.get(&partition) {
            for (k, v) in part {
                if k.starts_with(prefix) {
                    match v {
                        Some(val) => {
                            merged.insert(k.clone(), val.clone());
                        }
                        None => {
                            merged.remove(k);
                        }
                    }
                }
            }
        }
        Ok(merged.into_iter().collect())
    }

    fn kv_write_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
        match self.policy {
            OverlayWritePolicy::ReadOnly | OverlayWritePolicy::StageObjectsReadOnlyKv => {
                Err(Self::read_only_err("kv_write_batch"))
            }
            OverlayWritePolicy::StageObjectsPassThroughKv => self.base.kv_write_batch(batch),
            OverlayWritePolicy::StageObjectsAndKv => {
                let mut guard = self.kv.write().expect("overlay kv lock");
                for op in batch.ops {
                    match op {
                        BatchOp::Put {
                            partition,
                            key,
                            value,
                        } => {
                            guard.entry(partition).or_default().insert(key, Some(value));
                        }
                        BatchOp::Delete { partition, key } => {
                            guard.entry(partition).or_default().insert(key, None);
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loose::LooseStore;

    #[test]
    fn overlay_store_stages_objects_and_kv_without_mutating_base() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = LooseStore::open(tmp.path()).expect("open loose");
        let base_id = base.put_obj(b"base-object").expect("put base");
        base.kv_put(KvPartition::Repos, b"r1", b"v1")
            .expect("put base kv");
        base.kv_put(KvPartition::Repos, b"r2", b"v2")
            .expect("put base kv 2");

        let overlay = MemoryOverlayStore::stage_all(&base);
        let staged_id = overlay.put_obj(b"staged-object").expect("put staged");
        assert!(overlay.has_obj(&base_id).expect("has base"));
        assert!(overlay.has_obj(&staged_id).expect("has staged"));
        assert!(!base.has_obj(&staged_id).expect("base untouched"));

        overlay
            .kv_cas(KvPartition::Repos, b"r1", Some(b"v1"), Some(b"v1-new"))
            .expect("cas ok");
        assert!(overlay.kv_delete(KvPartition::Repos, b"r2").expect("del"));
        overlay
            .kv_put(KvPartition::Repos, b"r3", b"v3")
            .expect("put r3");

        let rows = overlay
            .kv_prefix_scan(KvPartition::Repos, b"r")
            .expect("scan overlay");
        assert_eq!(
            rows,
            vec![
                (b"r1".to_vec(), b"v1-new".to_vec()),
                (b"r3".to_vec(), b"v3".to_vec()),
            ]
        );
        // Base store remains untouched.
        assert_eq!(
            base.kv_get(KvPartition::Repos, b"r1").expect("base r1"),
            Some(b"v1".to_vec())
        );
        assert_eq!(
            base.kv_get(KvPartition::Repos, b"r2").expect("base r2"),
            Some(b"v2".to_vec())
        );
        assert_eq!(
            base.kv_get(KvPartition::Repos, b"r3").expect("base r3"),
            None
        );
    }

    #[test]
    fn read_only_overlay_serves_seeded_objects_and_rejects_writes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = LooseStore::open(tmp.path()).expect("open loose");
        let payload = b"seeded-payload".to_vec();
        let id = ObjectId::hash_bytes(&payload);

        let ro = MemoryOverlayStore::read_only_with_objects(&base, [(id, payload.clone())]);
        assert_eq!(ro.get_obj(&id).expect("get seeded"), payload);
        assert!(ro.put_obj(b"forbidden").is_err());
        assert!(ro.kv_put(KvPartition::Repos, b"k", b"v").is_err());
    }
}
