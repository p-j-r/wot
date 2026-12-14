//! Revset evaluator over `StoreBackend` (`main_seq`, `change_meta`, `change_ids`, `export_names`),
//! reading `Revision.by` chains (including `via`) and `EntryKind::Conflict` trees (§4.4, §20.1, §22.2 item 4).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use thiserror::Error;
use wot_model::{
    ByChain, CborError, CborValue, ChangeId, ChangeIdError, ChangeStatus, EntryId, EntryKind,
    IntKeyMap, IntMapReader, ObjectError, ObjectTag, OpenChangeIndex, PrefixResolveError,
    PrincipalKind, RevisionObject, ViaEntry, WotObject,
    change_id::is_valid_k_to_z_prefix,
    resolve_k_to_z_prefix,
};
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::parser::{ParseError, RevsetExpr, parse_revset};

/// Number of §20.1 storage shards (`0..64`).
pub const SHARD_COUNT: u8 = 64;

/// Errors returned while parsing or evaluating a revset expression.
#[derive(Debug, Error)]
pub enum RevsetError {
    /// Syntax or lexical error.
    #[error(transparent)]
    Parse(#[from] ParseError),

    /// Underlying store failure.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Object schema error.
    #[error("object error: {0}")]
    Model(#[from] ObjectError),

    /// Deterministic CBOR decode/encode error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// `ChangeId` parse error.
    #[error("change ID error: {0}")]
    ChangeId(#[from] ChangeIdError),

    /// `k..z` prefix matched multiple candidate changes (§21.2 `ambiguous_prefix`).
    #[error("ambiguous k..z prefix `{prefix}` matched {} changes", candidates.len())]
    AmbiguousPrefix {
        prefix: String,
        candidates: Vec<ChangeId>,
    },

    /// `k..z` prefix or export symbol matched no change.
    #[error("no change or export name matched `{0}`")]
    SymbolNotFound(String),

    /// `change:<uuid>` did not match any stored change in the repository.
    #[error("change `{0}` not found")]
    ChangeNotFound(ChangeId),

    /// `rev:<blake3>` was missing or not a `Revision` object.
    #[error("revision `{0}` not found")]
    RevisionNotFound(ObjectId),

    /// `main@<seq>` did not exist in `main_seq`.
    #[error("main@{0} does not exist")]
    MainSeqNotFound(u64),

    /// `@` was referenced without an active workspace revision/change in `EvalContext`.
    #[error("revset uses `@` without a current workspace change")]
    NoWorkspaceAt,

    /// `mine()` was called without an authenticated user in `EvalContext`.
    #[error("revset `mine()` requires an authenticated user context")]
    NoCurrentUser,

    ///Referenced object had an unexpected tag.
    #[error("expected {expected} at {id}, got {actual:?}")]
    UnexpectedObjectTag {
        id: ObjectId,
        expected: &'static str,
        actual: ObjectTag,
    },

    /// Malformed §20.1 KV record.
    #[error("corrupt KV record in {partition}: {detail}")]
    CorruptKvRecord {
        partition: &'static str,
        detail: String,
    },
}

impl RevsetError {
    /// Map this error to its §21.2 `WireErrorCode`.
    #[must_use]
    pub fn wire_error_code(&self) -> WireErrorCode {
        match self {
            Self::AmbiguousPrefix { .. } => WireErrorCode::AmbiguousPrefix,
            Self::SymbolNotFound(_)
            | Self::ChangeNotFound(_)
            | Self::RevisionNotFound(_)
            | Self::MainSeqNotFound(_)
            | Self::NoWorkspaceAt
            | Self::Parse(_) => WireErrorCode::NotFound,
            Self::NoCurrentUser => WireErrorCode::Unauthenticated,
            Self::Store(e) => e.wire_error_code(),
            Self::UnexpectedObjectTag { .. } => WireErrorCode::MissingObject,
            Self::Model(_) | Self::Cbor(_) | Self::ChangeId(_) | Self::CorruptKvRecord { .. } => {
                WireErrorCode::PathInvalid
            }
        }
    }
}

/// Evaluation context for a revset query against a repository.
#[derive(Debug, Clone)]
pub struct EvalContext<'a> {
    /// Repository ID (`repo_id`).
    pub repo: &'a str,
    /// Current workspace revision `@` (if evaluating inside a workspace).
    pub current_rev: Option<ObjectId>,
    /// Current workspace `ChangeId` (used to resolve `@` when `current_rev` is `None`).
    pub current_change: Option<ChangeId>,
    /// Current authenticated user ID (used by `mine()`).
    pub current_user_id: Option<&'a str>,
}

impl<'a> EvalContext<'a> {
    /// Construct a repository evaluation context.
    #[must_use]
    pub const fn new(repo: &'a str) -> Self {
        Self {
            repo,
            current_rev: None,
            current_change: None,
            current_user_id: None,
        }
    }

    /// Set the current workspace `@` revision.
    #[must_use]
    pub const fn with_current_rev(mut self, rev: ObjectId) -> Self {
        self.current_rev = Some(rev);
        self
    }

    /// Set the current workspace `@` change ID.
    #[must_use]
    pub const fn with_current_change(mut self, cid: ChangeId) -> Self {
        self.current_change = Some(cid);
        self
    }

    /// Set the current authenticated user ID for `mine()`.
    #[must_use]
    pub const fn with_user(mut self, user_id: &'a str) -> Self {
        self.current_user_id = Some(user_id);
        self
    }
}

// ── §20.1 KV Partition Codec Helpers ────────────────────────────────────────

/// Stored metadata record for `change_meta` (§20.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeMetaRecord {
    /// Ordered revision history of this change (`revisions.last()` is the current tip).
    pub revisions: Vec<ObjectId>,
    /// Change description.
    pub description: String,
    /// Change owner (`user_id`).
    pub owner_user_id: String,
    /// Optional owner `via` delegation chain.
    pub owner_via: Vec<ViaEntry>,
    /// Lifecycle status (`Open`, `Landing`, `Landed`, `Dropped`, `WaitingOnParent`).
    pub status: ChangeStatus,
}

impl ChangeMetaRecord {
    /// Encode to deterministic §20.1 `change_meta` CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, RevsetError> {
        let mut map = IntKeyMap::new();
        map.insert(
            0,
            CborValue::Array(
                self.revisions
                    .iter()
                    .map(|r| CborValue::bytes(r.as_bytes().as_slice()))
                    .collect(),
            ),
        );
        map.insert(1, CborValue::text(self.description.as_str()));

        let mut owner = IntKeyMap::new();
        owner.insert(0, CborValue::text(self.owner_user_id.as_str()));
        if !self.owner_via.is_empty() {
            owner.insert(
                1,
                CborValue::Array(
                    self.owner_via
                        .iter()
                        .map(|v| {
                            let mut vm = IntKeyMap::new();
                            vm.insert(0, CborValue::uint(u64::from(v.kind.to_u8())));
                            vm.insert(1, CborValue::text(v.id.as_str()));
                            vm.into_value()
                        })
                        .collect(),
                ),
            );
        }
        map.insert(2, owner.into_value());
        map.insert(3, CborValue::Array(Vec::new()));
        map.insert(5, CborValue::uint(u64::from(self.status.to_u8())));
        Ok(map.encode()?)
    }

    /// Decode from §20.1 `change_meta` CBOR bytes (tolerating optional keys `3, 4, 6`).
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, RevsetError> {
        let val = CborValue::decode(bytes)?;
        let mut r = IntMapReader::from_value(&val).map_err(|e| RevsetError::CorruptKvRecord {
            partition: "change_meta",
            detail: e.to_owned(),
        })?;

        let rev_val = r.take_req(0).map_err(|e| RevsetError::CorruptKvRecord {
            partition: "change_meta",
            detail: e,
        })?;
        let CborValue::Array(rev_items) = rev_val else {
            return Err(RevsetError::CorruptKvRecord {
                partition: "change_meta",
                detail: "key 0 (`revisions`) must be array".to_owned(),
            });
        };
        let mut revisions = Vec::with_capacity(rev_items.len());
        for item in rev_items {
            let CborValue::Bytes(b) = item else {
                return Err(RevsetError::CorruptKvRecord {
                    partition: "change_meta",
                    detail: "revision entry must be 32 bytes".to_owned(),
                });
            };
            let oid = ObjectId::from_slice(b).map_err(|e| RevsetError::CorruptKvRecord {
                partition: "change_meta",
                detail: e.to_string(),
            })?;
            revisions.push(oid);
        }

        let description = match r.take_req(1).map_err(|e| RevsetError::CorruptKvRecord {
            partition: "change_meta",
            detail: e,
        })? {
            CborValue::Text(s) => s.clone(),
            _ => {
                return Err(RevsetError::CorruptKvRecord {
                    partition: "change_meta",
                    detail: "key 1 (`desc`) must be text".to_owned(),
                });
            }
        };

        let owner_val = r.take_req(2).map_err(|e| RevsetError::CorruptKvRecord {
            partition: "change_meta",
            detail: e,
        })?;
        let mut or =
            IntMapReader::from_value(owner_val).map_err(|e| RevsetError::CorruptKvRecord {
                partition: "change_meta",
                detail: e.to_owned(),
            })?;
        let owner_user_id = match or.take_req(0).map_err(|e| RevsetError::CorruptKvRecord {
            partition: "change_meta",
            detail: e,
        })? {
            CborValue::Text(s) => s.clone(),
            _ => {
                return Err(RevsetError::CorruptKvRecord {
                    partition: "change_meta",
                    detail: "owner.user_id must be text".to_owned(),
                });
            }
        };
        let mut owner_via = Vec::new();
        if let Some(CborValue::Array(via_arr)) = or.take_opt(1) {
            for v in via_arr {
                let mut vr =
                    IntMapReader::from_value(v).map_err(|e| RevsetError::CorruptKvRecord {
                        partition: "change_meta",
                        detail: e.to_owned(),
                    })?;
                let kind_u8 = vr
                    .take_req(0)
                    .map_err(|e| RevsetError::CorruptKvRecord {
                        partition: "change_meta",
                        detail: e,
                    })?
                    .as_u8()?;
                let kind = PrincipalKind::from_u8(kind_u8).map_err(ObjectError::from)?;
                let id = match vr.take_req(1).map_err(|e| RevsetError::CorruptKvRecord {
                    partition: "change_meta",
                    detail: e,
                })? {
                    CborValue::Text(s) => s.clone(),
                    _ => {
                        return Err(RevsetError::CorruptKvRecord {
                            partition: "change_meta",
                            detail: "via.id must be text".to_owned(),
                        });
                    }
                };
                owner_via.push(ViaEntry { kind, id });
            }
        }

        // Consume optional/extra keys 3 (approvals), 4 (split_parent), 6 (imported_from)
        let _ = r.take_opt(3);
        let _ = r.take_opt(4);
        let status_u8 = r
            .take_req(5)
            .map_err(|e| RevsetError::CorruptKvRecord {
                partition: "change_meta",
                detail: e,
            })?
            .as_u8()?;
        let status = ChangeStatus::from_u8(status_u8)?;
        let _ = r.take_opt(6);
        r.finish().map_err(|e| RevsetError::CorruptKvRecord {
            partition: "change_meta",
            detail: e,
        })?;

        Ok(Self {
            revisions,
            description,
            owner_user_id,
            owner_via,
            status,
        })
    }
}

/// Build the §20.1 `main_seq` key: `shard_u8 | repo_len_u16 | repo_tstr | main_seq_u64`.
#[must_use]
pub fn encode_main_seq_key(shard: u8, repo: &str, seq: u64) -> Vec<u8> {
    let repo_b = repo.as_bytes();
    let len_u16 = u16::try_from(repo_b.len()).expect("repo_id <= u16::MAX");
    let mut k = Vec::with_capacity(1 + 2 + repo_b.len() + 8);
    k.push(shard % SHARD_COUNT);
    k.extend_from_slice(&len_u16.to_be_bytes());
    k.extend_from_slice(repo_b);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// Build the 72-byte §20.1 `main_seq` value: `revision_bstr(32) | tree_bstr(32) | landed_ns_i64`.
#[must_use]
pub fn encode_main_seq_value(rev_id: ObjectId, tree_id: ObjectId, landed_ns: i64) -> [u8; 72] {
    let mut v = [0u8; 72];
    v[..32].copy_from_slice(rev_id.as_bytes());
    v[32..64].copy_from_slice(tree_id.as_bytes());
    v[64..72].copy_from_slice(&landed_ns.to_be_bytes());
    v
}

/// Write a `main_seq` row into `store`.
pub fn put_main_seq_entry(
    store: &dyn StoreBackend,
    shard: u8,
    repo: &str,
    seq: u64,
    rev_id: ObjectId,
    tree_id: ObjectId,
    landed_ns: i64,
) -> Result<(), RevsetError> {
    let key = encode_main_seq_key(shard, repo, seq);
    let val = encode_main_seq_value(rev_id, tree_id, landed_ns);
    store.kv_put(KvPartition::MainSeq, &key, &val)?;
    Ok(())
}

/// Build the §20.1 `change_meta` key: `shard_u8 | repo_len_u16 | repo_tstr | change_id_bstr(16)`.
#[must_use]
pub fn encode_change_meta_key(shard: u8, repo: &str, change_id: ChangeId) -> Vec<u8> {
    let repo_b = repo.as_bytes();
    let len_u16 = u16::try_from(repo_b.len()).expect("repo_id <= u16::MAX");
    let mut k = Vec::with_capacity(1 + 2 + repo_b.len() + 16);
    k.push(shard % SHARD_COUNT);
    k.extend_from_slice(&len_u16.to_be_bytes());
    k.extend_from_slice(repo_b);
    k.extend_from_slice(change_id.as_bytes());
    k
}

/// Build the §20.1 `change_ids` forward key: `0x01 | repo_len_u16 | repo_tstr | rand_k_z_bytes(16)`.
#[must_use]
pub fn encode_change_ids_forward_key(repo: &str, change_id: ChangeId) -> Vec<u8> {
    let repo_b = repo.as_bytes();
    let len_u16 = u16::try_from(repo_b.len()).expect("repo_id <= u16::MAX");
    let mut k = Vec::with_capacity(1 + 2 + repo_b.len() + 16);
    k.push(0x01);
    k.extend_from_slice(&len_u16.to_be_bytes());
    k.extend_from_slice(repo_b);
    k.extend_from_slice(&change_id.display_bytes());
    k
}

/// Build the §20.1 `change_ids` reverse key: `0x02 | rand_k_z_bytes(16)`.
#[must_use]
pub fn encode_change_ids_reverse_key(change_id: ChangeId) -> [u8; 17] {
    let mut k = [0u8; 17];
    k[0] = 0x02;
    k[1..].copy_from_slice(&change_id.display_bytes());
    k
}

/// Atomically write a `change_meta` record AND its `change_ids` forward/reverse index rows.
pub fn put_change_meta_entry(
    store: &dyn StoreBackend,
    shard: u8,
    repo: &str,
    change_id: ChangeId,
    record: &ChangeMetaRecord,
) -> Result<(), RevsetError> {
    let mut batch = WriteBatch::new();
    batch.put(
        KvPartition::ChangeMeta,
        encode_change_meta_key(shard, repo, change_id),
        record.to_cbor_bytes()?,
    );
    batch.put(
        KvPartition::ChangeIds,
        encode_change_ids_forward_key(repo, change_id),
        change_id.as_bytes().to_vec(),
    );
    batch.put(
        KvPartition::ChangeIds,
        encode_change_ids_reverse_key(change_id).to_vec(),
        repo.as_bytes().to_vec(),
    );
    store.kv_write_batch(batch)?;
    Ok(())
}

/// Build the §20.1 `export_names` key: `repo_len_u16 | repo_tstr | name_tstr`.
#[must_use]
pub fn encode_export_name_key(repo: &str, name: &str) -> Vec<u8> {
    let repo_b = repo.as_bytes();
    let len_u16 = u16::try_from(repo_b.len()).expect("repo_id <= u16::MAX");
    let mut k = Vec::with_capacity(2 + repo_b.len() + name.len());
    k.extend_from_slice(&len_u16.to_be_bytes());
    k.extend_from_slice(repo_b);
    k.extend_from_slice(name.as_bytes());
    k
}

/// Write an §20.1 `export_names` entry (`{0: change_id(16), 1: rev(32), 2: updated_by, 3: updated_ns}`).
pub fn put_export_name_entry(
    store: &dyn StoreBackend,
    repo: &str,
    name: &str,
    change_id: ChangeId,
    rev_id: ObjectId,
    updated_by: &str,
    updated_ns: i64,
) -> Result<(), RevsetError> {
    let mut map = IntKeyMap::new();
    map.insert(0, CborValue::bytes(change_id.as_bytes().as_slice()));
    map.insert(1, CborValue::bytes(rev_id.as_bytes().as_slice()));
    map.insert(2, CborValue::text(updated_by));
    map.insert(3, CborValue::sint(updated_ns));
    store.kv_put(
        KvPartition::ExportNames,
        &encode_export_name_key(repo, name),
        &map.encode()?,
    )?;
    Ok(())
}

// ── Evaluator State & Execution ─────────────────────────────────────────────

struct Evaluator<'a> {
    store: &'a dyn StoreBackend,
    ctx: &'a EvalContext<'a>,
    main_seq: BTreeMap<u64, ObjectId>,
    change_meta: BTreeMap<ChangeId, ChangeMetaRecord>,
    export_names: BTreeMap<String, (ChangeId, ObjectId)>,
    open_index: OpenChangeIndex,
    all_index: OpenChangeIndex,
    latest_rev_by_change: BTreeMap<ChangeId, ObjectId>,
    /// Active revision universe `U`: all `main_seq` revisions, active (non-`Dropped`) change heads,
    /// `@` (if set), and all their transitive `Revision.parents` ancestors.
    universe: BTreeSet<ObjectId>,
    /// Reverse adjacency list (`parent -> children`) within `universe`.
    children_in_universe: HashMap<ObjectId, Vec<ObjectId>>,
    /// Memoized `RevisionObject` cache.
    rev_cache: HashMap<ObjectId, RevisionObject>,
    /// Memoized `tree_id -> has_conflict` cache.
    tree_conflict_cache: HashMap<ObjectId, bool>,
}

impl<'a> Evaluator<'a> {
    fn load(store: &'a dyn StoreBackend, ctx: &'a EvalContext<'a>) -> Result<Self, RevsetError> {
        let repo_b = ctx.repo.as_bytes();
        let len_u16 = u16::try_from(repo_b.len()).map_err(|_| RevsetError::CorruptKvRecord {
            partition: "repo_id",
            detail: "repo_id exceeds u16::MAX".to_owned(),
        })?;
        let len_be = len_u16.to_be_bytes();

        // 1. Load `main_seq` across all 64 shards
        let mut main_seq = BTreeMap::new();
        let mut sharded_prefix = Vec::with_capacity(1 + 2 + repo_b.len());
        sharded_prefix.push(0);
        sharded_prefix.extend_from_slice(&len_be);
        sharded_prefix.extend_from_slice(repo_b);
        let prefix_len = sharded_prefix.len();

        for shard in 0..SHARD_COUNT {
            sharded_prefix[0] = shard;
            for (k, v) in store.kv_prefix_scan(KvPartition::MainSeq, &sharded_prefix)? {
                if k.len() != prefix_len + 8 || v.len() != 72 {
                    return Err(RevsetError::CorruptKvRecord {
                        partition: "main_seq",
                        detail: format!("unexpected key/val lengths {}/{}", k.len(), v.len()),
                    });
                }
                let seq = u64::from_be_bytes(k[prefix_len..].try_into().expect("8 bytes"));
                let rev_id = ObjectId::from_slice(&v[..32]).expect("32 bytes");
                main_seq.insert(seq, rev_id);
            }
        }

        // 2. Load `change_meta` across all 64 shards
        let mut change_meta = BTreeMap::new();
        for shard in 0..SHARD_COUNT {
            sharded_prefix[0] = shard;
            for (k, v) in store.kv_prefix_scan(KvPartition::ChangeMeta, &sharded_prefix)? {
                if k.len() != prefix_len + 16 {
                    return Err(RevsetError::CorruptKvRecord {
                        partition: "change_meta",
                        detail: format!("unexpected key length {}", k.len()),
                    });
                }
                let cid = ChangeId::from_slice(&k[prefix_len..])?;
                let meta = ChangeMetaRecord::from_cbor_bytes(&v)?;
                change_meta.insert(cid, meta);
            }
        }

        // 3. Load `change_ids` forward index (`0x01 | repo_len_u16 | repo`)
        let mut cids_prefix = Vec::with_capacity(1 + 2 + repo_b.len());
        cids_prefix.push(0x01);
        cids_prefix.extend_from_slice(&len_be);
        cids_prefix.extend_from_slice(repo_b);
        let mut all_cids_set: BTreeSet<ChangeId> = change_meta.keys().copied().collect();
        for (k, v) in store.kv_prefix_scan(KvPartition::ChangeIds, &cids_prefix)? {
            if v.len() == 16 {
                all_cids_set.insert(ChangeId::from_slice(&v)?);
            } else if k.len() == cids_prefix.len() + 16 {
                let disp: [u8; 16] = k[cids_prefix.len()..].try_into().expect("16 bytes");
                all_cids_set.insert(ChangeId::from_display_bytes(disp));
            }
        }

        // 4. Load `export_names` (`repo_len_u16 | repo | name`)
        let mut exp_prefix = Vec::with_capacity(2 + repo_b.len());
        exp_prefix.extend_from_slice(&len_be);
        exp_prefix.extend_from_slice(repo_b);
        let mut export_names = BTreeMap::new();
        for (k, v) in store.kv_prefix_scan(KvPartition::ExportNames, &exp_prefix)? {
            let name = String::from_utf8(k[exp_prefix.len()..].to_vec()).map_err(|e| {
                RevsetError::CorruptKvRecord {
                    partition: "export_names",
                    detail: e.to_string(),
                }
            })?;
            let decoded = CborValue::decode(&v)?;
            let mut r = IntMapReader::from_value(&decoded).map_err(|e| {
                RevsetError::CorruptKvRecord {
                    partition: "export_names",
                    detail: e.to_owned(),
                }
            })?;
            let cid = match r.take_req(0).map_err(|e| RevsetError::CorruptKvRecord {
                partition: "export_names",
                detail: e,
            })? {
                CborValue::Bytes(b) => ChangeId::from_slice(b)?,
                _ => {
                    return Err(RevsetError::CorruptKvRecord {
                        partition: "export_names",
                        detail: "change_id must be bytes".to_owned(),
                    });
                }
            };
            let rev_id = match r.take_req(1).map_err(|e| RevsetError::CorruptKvRecord {
                partition: "export_names",
                detail: e,
            })? {
                CborValue::Bytes(b) => ObjectId::from_slice(b).map_err(|e| {
                    RevsetError::CorruptKvRecord {
                        partition: "export_names",
                        detail: e.to_string(),
                    }
                })?,
                _ => {
                    return Err(RevsetError::CorruptKvRecord {
                        partition: "export_names",
                        detail: "rev must be bytes".to_owned(),
                    });
                }
            };
            export_names.insert(name, (cid, rev_id));
        }

        // 5. Load revisions & assemble active universe `U`
        let mut rev_cache: HashMap<ObjectId, RevisionObject> = HashMap::new();
        let mut latest_rev_by_change: BTreeMap<ChangeId, ObjectId> = BTreeMap::new();
        let mut universe: BTreeSet<ObjectId> = BTreeSet::new();

        for &rev_id in main_seq.values() {
            let rev = fetch_revision(store, &mut rev_cache, rev_id)?;
            all_cids_set.insert(rev.change_id);
            latest_rev_by_change.insert(rev.change_id, rev_id);
            universe.insert(rev_id);
        }

        let mut open_cids = Vec::new();
        for (&cid, meta) in &change_meta {
            if matches!(
                meta.status,
                ChangeStatus::Open | ChangeStatus::Landing | ChangeStatus::WaitingOnParent
            ) {
                open_cids.push(cid);
            }
            if let Some(&tip_rev) = meta.revisions.last() {
                if meta.status == ChangeStatus::Landed {
                    latest_rev_by_change.entry(cid).or_insert(tip_rev);
                } else {
                    latest_rev_by_change.insert(cid, tip_rev);
                }
                if meta.status != ChangeStatus::Dropped {
                    universe.insert(tip_rev);
                }
            }
        }

        if let Some(at_rev) = ctx.current_rev {
            let rev = fetch_revision(store, &mut rev_cache, at_rev)?;
            all_cids_set.insert(rev.change_id);
            latest_rev_by_change.entry(rev.change_id).or_insert(at_rev);
            universe.insert(at_rev);
        } else if let Some(at_cid) = ctx.current_change
            && let Some(&at_rev) = latest_rev_by_change.get(&at_cid)
        {
            universe.insert(at_rev);
        }

        // Close `universe` under `Revision.parents`
        let mut queue: VecDeque<ObjectId> = universe.iter().copied().collect();
        while let Some(cur) = queue.pop_front() {
            let parents = fetch_revision(store, &mut rev_cache, cur)?.parents.clone();
            for p in parents {
                let p_rev = fetch_revision(store, &mut rev_cache, p)?;
                all_cids_set.insert(p_rev.change_id);
                latest_rev_by_change.entry(p_rev.change_id).or_insert(p);
                if universe.insert(p) {
                    queue.push_back(p);
                }
            }
        }

        // Build reverse adjacency (`parent -> children`) within `universe`
        let mut children_in_universe: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for &rev_id in &universe {
            let rev = &rev_cache[&rev_id];
            for &p in &rev.parents {
                if universe.contains(&p) {
                    children_in_universe.entry(p).or_default().push(rev_id);
                }
            }
        }

        let open_index = OpenChangeIndex::from_ids(open_cids);
        let all_index = OpenChangeIndex::from_ids(all_cids_set);

        Ok(Self {
            store,
            ctx,
            main_seq,
            change_meta,
            export_names,
            open_index,
            all_index,
            latest_rev_by_change,
            universe,
            children_in_universe,
            rev_cache,
            tree_conflict_cache: HashMap::new(),
        })
    }

    fn get_rev(&mut self, id: ObjectId) -> Result<&RevisionObject, RevsetError> {
        fetch_revision(self.store, &mut self.rev_cache, id)
    }

    fn resolve_at(&self) -> Result<ObjectId, RevsetError> {
        if let Some(rev) = self.ctx.current_rev {
            return Ok(rev);
        }
        if let Some(cid) = self.ctx.current_change {
            return self
                .latest_rev_by_change
                .get(&cid)
                .copied()
                .ok_or(RevsetError::ChangeNotFound(cid));
        }
        Err(RevsetError::NoWorkspaceAt)
    }

    fn resolve_change_id(&mut self, cid: ChangeId) -> Result<ObjectId, RevsetError> {
        if let Some(&rev_id) = self.latest_rev_by_change.get(&cid) {
            let _ = self.get_rev(rev_id)?;
            return Ok(rev_id);
        }
        if let Some(meta) = self.change_meta.get(&cid)
            && let Some(&rev_id) = meta.revisions.last()
        {
            let _ = self.get_rev(rev_id)?;
            return Ok(rev_id);
        }
        Err(RevsetError::ChangeNotFound(cid))
    }

    fn resolve_symbol(&mut self, sym: &str) -> Result<ObjectId, RevsetError> {
        if is_valid_k_to_z_prefix(sym) {
            match resolve_k_to_z_prefix(sym, &self.open_index, &self.all_index) {
                Ok(cid) => return self.resolve_change_id(cid),
                Err(PrefixResolveError::Ambiguous { prefix, candidates }) => {
                    return Err(RevsetError::AmbiguousPrefix { prefix, candidates });
                }
                Err(PrefixResolveError::NotFound { .. } | PrefixResolveError::InvalidPrefix { .. }) => {
                    if let Some(&(cid, fallback_rev)) = self.export_names.get(sym) {
                        let rev_id = self
                            .latest_rev_by_change
                            .get(&cid)
                            .copied()
                            .unwrap_or(fallback_rev);
                        let _ = self.get_rev(rev_id)?;
                        return Ok(rev_id);
                    }
                    return Err(RevsetError::SymbolNotFound(sym.to_owned()));
                }
            }
        }

        if let Some(&(cid, fallback_rev)) = self.export_names.get(sym) {
            let rev_id = self
                .latest_rev_by_change
                .get(&cid)
                .copied()
                .unwrap_or(fallback_rev);
            let _ = self.get_rev(rev_id)?;
            return Ok(rev_id);
        }

        Err(RevsetError::SymbolNotFound(sym.to_owned()))
    }

    fn ancestors_of(&mut self, seeds: &BTreeSet<ObjectId>) -> Result<BTreeSet<ObjectId>, RevsetError> {
        let mut visited: BTreeSet<ObjectId> = seeds.clone();
        let mut queue: VecDeque<ObjectId> = seeds.iter().copied().collect();
        while let Some(cur) = queue.pop_front() {
            let parents = self.get_rev(cur)?.parents.clone();
            for p in parents {
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
        }
        Ok(visited)
    }

    fn descendants_of(&self, seeds: &BTreeSet<ObjectId>) -> BTreeSet<ObjectId> {
        let mut visited: BTreeSet<ObjectId> = seeds.clone();
        let mut queue: VecDeque<ObjectId> = seeds.iter().copied().collect();
        while let Some(cur) = queue.pop_front() {
            if let Some(children) = self.children_in_universe.get(&cur) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }
        visited
    }

    fn tree_has_conflict(&mut self, tree_id: ObjectId) -> Result<bool, RevsetError> {
        if let Some(&cached) = self.tree_conflict_cache.get(&tree_id) {
            return Ok(cached);
        }
        let tree = match self.store.get_model_object(&tree_id)? {
            WotObject::Tree(t) => t,
            other => {
                return Err(RevsetError::UnexpectedObjectTag {
                    id: tree_id,
                    expected: "Tree",
                    actual: other.tag(),
                });
            }
        };
        let mut found = false;
        for entry in &tree.entries {
            if entry.kind == EntryKind::Conflict {
                found = true;
                break;
            }
            if entry.kind == EntryKind::Tree
                && let EntryId::Wot(sub_id) = entry.id
                && self.tree_has_conflict(sub_id)?
            {
                found = true;
                break;
            }
        }
        self.tree_conflict_cache.insert(tree_id, found);
        Ok(found)
    }

    fn eval_expr(&mut self, expr: &RevsetExpr) -> Result<BTreeSet<ObjectId>, RevsetError> {
        match expr {
            RevsetExpr::At => Ok(BTreeSet::from([self.resolve_at()?])),
            RevsetExpr::MainTip => {
                let mut out = BTreeSet::new();
                if let Some((&_seq, &tip_rev)) = self.main_seq.last_key_value() {
                    out.insert(tip_rev);
                }
                Ok(out)
            }
            RevsetExpr::MainSeq(seq) => {
                let rev_id = self
                    .main_seq
                    .get(seq)
                    .copied()
                    .ok_or(RevsetError::MainSeqNotFound(*seq))?;
                Ok(BTreeSet::from([rev_id]))
            }
            RevsetExpr::Rev(oid) => {
                match self.store.get_model_object(oid) {
                    Ok(WotObject::Revision(r)) => {
                        self.rev_cache.entry(*oid).or_insert(r);
                        Ok(BTreeSet::from([*oid]))
                    }
                    Ok(_) | Err(StoreError::NotFound(_)) => {
                        Err(RevsetError::RevisionNotFound(*oid))
                    }
                    Err(e) => Err(RevsetError::Store(e)),
                }
            }
            RevsetExpr::Change(cid) => Ok(BTreeSet::from([self.resolve_change_id(*cid)?])),
            RevsetExpr::Symbol(sym) => Ok(BTreeSet::from([self.resolve_symbol(sym)?])),
            RevsetExpr::FirstParent(inner) => {
                let inner_set = self.eval_expr(inner)?;
                let mut out = BTreeSet::new();
                for id in inner_set {
                    if let Some(&first_parent) = self.get_rev(id)?.parents.first() {
                        out.insert(first_parent);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Mine => {
                let user = self
                    .ctx
                    .current_user_id
                    .ok_or(RevsetError::NoCurrentUser)?;
                let ids: Vec<ObjectId> = self.universe.iter().copied().collect();
                let mut out = BTreeSet::new();
                for id in ids {
                    if by_matches_user(&self.get_rev(id)?.by, user) {
                        out.insert(id);
                    }
                }
                Ok(out)
            }
            RevsetExpr::By(query) => {
                let ids: Vec<ObjectId> = self.universe.iter().copied().collect();
                let mut out = BTreeSet::new();
                for id in ids {
                    if by_matches_query(&self.get_rev(id)?.by, query) {
                        out.insert(id);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Delegated => {
                let ids: Vec<ObjectId> = self.universe.iter().copied().collect();
                let mut out = BTreeSet::new();
                for id in ids {
                    if self.get_rev(id)?.by.has_agent_session() {
                        out.insert(id);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Conflicts => {
                let ids: Vec<ObjectId> = self.universe.iter().copied().collect();
                let mut out = BTreeSet::new();
                for id in ids {
                    let tree_id = self.get_rev(id)?.tree;
                    if self.tree_has_conflict(tree_id)? {
                        out.insert(id);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Ancestors(inner) => {
                let seeds = self.eval_expr(inner)?;
                self.ancestors_of(&seeds)
            }
            RevsetExpr::Descendants(inner) => {
                let seeds = self.eval_expr(inner)?;
                Ok(self.descendants_of(&seeds))
            }
            RevsetExpr::Stack(inner) => {
                let x_set = self.eval_expr(inner)?;
                let main_anc = if let Some((_, &tip)) = self.main_seq.last_key_value() {
                    self.ancestors_of(&BTreeSet::from([tip]))?
                } else {
                    BTreeSet::new()
                };
                let seeds: BTreeSet<ObjectId> = x_set.difference(&main_anc).copied().collect();
                if seeds.is_empty() {
                    return Ok(BTreeSet::new());
                }
                let anc = self.ancestors_of(&seeds)?;
                let desc = self.descendants_of(&seeds);
                let combined: BTreeSet<ObjectId> = anc.union(&desc).copied().collect();
                Ok(combined.difference(&main_anc).copied().collect())
            }
            RevsetExpr::Range { from, to } => {
                // Standard git / jj convention: `x..y` == `ancestors(y) \ ancestors(x)`
                let from_set = self.eval_expr(from)?;
                let to_set = self.eval_expr(to)?;
                let anc_from = self.ancestors_of(&from_set)?;
                let anc_to = self.ancestors_of(&to_set)?;
                Ok(anc_to.difference(&anc_from).copied().collect())
            }
            RevsetExpr::Negate(inner) => {
                let inner_set = self.eval_expr(inner)?;
                Ok(self.universe.difference(&inner_set).copied().collect())
            }
            RevsetExpr::Intersect(a, b) => {
                let sa = self.eval_expr(a)?;
                let sb = self.eval_expr(b)?;
                Ok(sa.intersection(&sb).copied().collect())
            }
            RevsetExpr::Union(a, b) => {
                let mut sa = self.eval_expr(a)?;
                let sb = self.eval_expr(b)?;
                sa.extend(sb);
                Ok(sa)
            }
        }
    }

    fn sort_topological_desc(&mut self, set: &BTreeSet<ObjectId>) -> Result<Vec<ObjectId>, RevsetError> {
        let mut gen_memo: HashMap<ObjectId, usize> = HashMap::new();
        let mut visiting: BTreeSet<ObjectId> = BTreeSet::new();
        let mut work: Vec<(ObjectId, bool)> = Vec::new();
        let mut keyed = Vec::with_capacity(set.len());

        for &root in set {
            if !gen_memo.contains_key(&root) {
                work.push((root, false));
                while let Some((id, exited)) = work.pop() {
                    if gen_memo.contains_key(&id) {
                        continue;
                    }
                    let parents = self.get_rev(id)?.parents.clone();
                    if exited {
                        visiting.remove(&id);
                        let mut max_p = 0usize;
                        for p in parents {
                            if let Some(&pg) = gen_memo.get(&p) {
                                max_p = max_p.max(pg + 1);
                            }
                        }
                        gen_memo.insert(id, max_p);
                    } else if visiting.insert(id) {
                        work.push((id, true));
                        for p in parents {
                            if !gen_memo.contains_key(&p) && !visiting.contains(&p) {
                                work.push((p, false));
                            }
                        }
                    }
                }
            }
            let g = gen_memo.get(&root).copied().unwrap_or(0);
            let ts = self.get_rev(root)?.timestamps.commit_ns;
            keyed.push((Reverse(g), Reverse(ts), root));
        }
        keyed.sort_unstable();
        Ok(keyed.into_iter().map(|(_, _, id)| id).collect())
    }
}

fn fetch_revision<'a>(
    store: &dyn StoreBackend,
    cache: &'a mut HashMap<ObjectId, RevisionObject>,
    id: ObjectId,
) -> Result<&'a RevisionObject, RevsetError> {
    match cache.entry(id) {
        std::collections::hash_map::Entry::Occupied(o) => Ok(o.into_mut()),
        std::collections::hash_map::Entry::Vacant(v) => {
            let rev = match store.get_model_object(&id) {
                Ok(WotObject::Revision(r)) => r,
                Ok(other) => {
                    return Err(RevsetError::UnexpectedObjectTag {
                        id,
                        expected: "Revision",
                        actual: other.tag(),
                    });
                }
                Err(StoreError::NotFound(_)) => return Err(RevsetError::RevisionNotFound(id)),
                Err(e) => return Err(RevsetError::Store(e)),
            };
            Ok(v.insert(rev))
        }
    }
}

/// Check if `by` belongs to `user_id` directly or through a user hop in `by.via`.
#[must_use]
pub fn by_matches_user(by: &ByChain, user_id: &str) -> bool {
    by.user_id == user_id
        || by
            .via
            .iter()
            .any(|v| v.kind == PrincipalKind::User && v.id == user_id)
}

/// Check if `by` matches a `by(<query>)` predicate (`user:<id>`, `session:<id>`, `machine:<id>`,
/// or an unprefixed principal/user ID matching `by.user_id` or any hop in `by.via`).
#[must_use]
pub fn by_matches_query(by: &ByChain, query: &str) -> bool {
    if let Some(uid) = query.strip_prefix("user:") {
        return by_matches_user(by, uid);
    }
    if let Some(sid) = query.strip_prefix("session:") {
        return by
            .via
            .iter()
            .any(|v| v.kind == PrincipalKind::AgentSession && v.id == sid);
    }
    if let Some(mid) = query.strip_prefix("machine:") {
        return by
            .via
            .iter()
            .any(|v| v.kind == PrincipalKind::Machine && v.id == mid);
    }
    by.user_id == query || by.via.iter().any(|v| v.id == query)
}

/// Parse and evaluate a revset string against `store`, returning the unordered `BTreeSet<ObjectId>`.
pub fn eval_revset_set(
    store: &dyn StoreBackend,
    ctx: &EvalContext<'_>,
    revset: &str,
) -> Result<BTreeSet<ObjectId>, RevsetError> {
    let expr = parse_revset(revset)?;
    eval_expr_set(store, ctx, &expr)
}

/// Evaluate an already-parsed `RevsetExpr` against `store`, returning `BTreeSet<ObjectId>`.
pub fn eval_expr_set(
    store: &dyn StoreBackend,
    ctx: &EvalContext<'_>,
    expr: &RevsetExpr,
) -> Result<BTreeSet<ObjectId>, RevsetError> {
    let mut evaluator = Evaluator::load(store, ctx)?;
    evaluator.eval_expr(expr)
}

/// Parse and evaluate a revset string against `store`, returning revisions ordered
/// reverse-topologically (`(generation DESC, commit_ns DESC, ObjectId ASC)`).
pub fn eval_revset(
    store: &dyn StoreBackend,
    ctx: &EvalContext<'_>,
    revset: &str,
) -> Result<Vec<ObjectId>, RevsetError> {
    let expr = parse_revset(revset)?;
    eval_expr(store, ctx, &expr)
}

/// Evaluate an already-parsed `RevsetExpr` against `store`, returning revisions ordered
/// reverse-topologically (`(generation DESC, commit_ns DESC, ObjectId ASC)`).
pub fn eval_expr(
    store: &dyn StoreBackend,
    ctx: &EvalContext<'_>,
    expr: &RevsetExpr,
) -> Result<Vec<ObjectId>, RevsetError> {
    let mut evaluator = Evaluator::load(store, ctx)?;
    let set = evaluator.eval_expr(expr)?;
    evaluator.sort_topological_desc(&set)
}
