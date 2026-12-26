//! Project Wot storage backends: the `StoreBackend` trait, the G0 `LooseStore`, and the G1/G7
//! `fjall` + sharded pack-segment engine (`FjallPackStore`) with compaction, GC and purge.

pub mod backend;
pub mod compact;
pub mod fjall_kv;
pub mod gc;
pub mod loose;
pub mod pack;
pub mod purge;
pub mod verify;

pub use backend::{
    BatchOp, KvEntry, KvPartition, StoreBackend, StoreBackendKind, StoreError, WriteBatch,
    detect_store_backend, purge_epoch_tomb_key, purge_tomb_key,
    record_purge_tombstones_and_delete,
};
pub use compact::{CompactOptions, CompactionReport, RewritePolicy};
pub use fjall_kv::{
    BaoIdxEntry, CacheEntry, FjallKvStore, LeaseEntry, LeaseKind, MainSeqEntry, ObjIdxEntry,
    PersistMode, SHARD_COUNT, shard_for_ref, shard_of,
};
pub use gc::{GcConfig, GcReport, object_children};
pub use loose::LooseStore;
pub use pack::{BaoObject, DurabilityEvent, FjallPackStore, PackConfig};
pub use purge::{PurgeReport, PurgeTomb};
pub use verify::{
    CheckSeverity, VerifyCheckId, VerifyFinding, VerifyOptions, VerifyReport, collect_all_gc_roots,
    verify_loose_store, verify_pack_store, verify_store_path,
};
