//! Generation numbers and power-of-2 binary-lifting skip lists (`KvPartition::Derived`, `kind = 0`)
//! enabling $O(\log N)$ ancestry and `merge_base` queries across linear chains and merge DAGs (§6, §20.1).

use std::collections::{BTreeMap, BinaryHeap, HashMap};

use serde::{Deserialize, Serialize};
use wot_model::{CborError, CborValue, IntKeyMap, IntMapReader, WotObject};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, WriteBatch};

use crate::{DERIVED_KIND_ANCESTRY, DerivedError, derived_key};

/// Persisted ancestry metadata for a revision (`kind = 0, subkey = rev_id(32)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AncestryRecord {
    /// Strict topological DAG generation (`1` for root revisions, `1 + max(parent.generation)` otherwise).
    pub generation: u64,
    /// Direct parent revision IDs (`parents[0]` is first parent).
    pub parents: Vec<ObjectId>,
    /// Power-of-2 binary-lifting skip pointers along the first-parent chain:
    /// `first_parent_skips[k]` is $2^k$ hops along `parents[0]`.
    pub first_parent_skips: Vec<ObjectId>,
    /// Optional `main@N` sequence number if this revision landed on `main`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_seq: Option<u64>,
    /// Closest ancestor along `parents[0]` (inclusive of `self`) with `parents.len() >= 2`.
    /// When `None`, the entire ancestor cone of this revision is a pure linear chain!
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearest_merge_ancestor: Option<ObjectId>,
}

impl AncestryRecord {
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(self.generation));
        m.insert(
            1,
            CborValue::Array(
                self.parents
                    .iter()
                    .map(|p| CborValue::bytes(p.as_bytes().as_slice()))
                    .collect(),
            ),
        );
        m.insert(
            2,
            CborValue::Array(
                self.first_parent_skips
                    .iter()
                    .map(|s| CborValue::bytes(s.as_bytes().as_slice()))
                    .collect(),
            ),
        );
        m.insert_opt(3, self.main_seq, CborValue::uint);
        m.insert_opt(4, self.nearest_merge_ancestor, |id| {
            CborValue::bytes(id.as_bytes().as_slice())
        });
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let generation = r
            .take_req(0)
            .map_err(DerivedError::CorruptData)?
            .as_u64()?;
        let CborValue::Array(raw_parents) = r.take_req(1).map_err(DerivedError::CorruptData)?
        else {
            return Err(DerivedError::CorruptData(
                "ancestry parents must be CBOR array".to_owned(),
            ));
        };
        let mut parents = Vec::with_capacity(raw_parents.len());
        for p in raw_parents {
            let CborValue::Bytes(b) = p else {
                return Err(DerivedError::CorruptData(
                    "parent id must be bytes".to_owned(),
                ));
            };
            parents.push(
                ObjectId::from_slice(b).map_err(|e| DerivedError::CorruptData(e.to_string()))?,
            );
        }

        let CborValue::Array(raw_skips) = r.take_req(2).map_err(DerivedError::CorruptData)?
        else {
            return Err(DerivedError::CorruptData(
                "ancestry skips must be CBOR array".to_owned(),
            ));
        };
        let mut first_parent_skips = Vec::with_capacity(raw_skips.len());
        for s in raw_skips {
            let CborValue::Bytes(b) = s else {
                return Err(DerivedError::CorruptData(
                    "skip id must be bytes".to_owned(),
                ));
            };
            first_parent_skips.push(
                ObjectId::from_slice(b).map_err(|e| DerivedError::CorruptData(e.to_string()))?,
            );
        }

        let main_seq = r.take_opt(3).map(CborValue::as_u64).transpose()?;
        let nearest_merge_ancestor = r
            .take_opt(4)
            .map(|v| match v {
                CborValue::Bytes(b) => {
                    ObjectId::from_slice(b).map_err(|e| DerivedError::CorruptData(e.to_string()))
                }
                _ => Err(DerivedError::CorruptData(
                    "nearest_merge_ancestor must be bytes".to_owned(),
                )),
            })
            .transpose()?;
        r.finish().map_err(DerivedError::CorruptData)?;

        Ok(Self {
            generation,
            parents,
            first_parent_skips,
            main_seq,
            nearest_merge_ancestor,
        })
    }
}

/// Build the `KvPartition::Derived` ancestry key (`kind = 0, subkey = rev_id(32)`).
#[must_use]
pub fn ancestry_key(repo: &str, rev_id: &ObjectId) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_ANCESTRY, rev_id.as_bytes())
}

/// Read a persisted `AncestryRecord` for `(repo, rev_id)`, if present.
pub fn read_ancestry_record(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
) -> Result<Option<AncestryRecord>, DerivedError> {
    match store.kv_get(KvPartition::Derived, &ancestry_key(repo, rev_id))? {
        Some(bytes) => Ok(Some(AncestryRecord::from_cbor_bytes(&bytes)?)),
        None => Ok(None),
    }
}

/// Stage `AncestryRecord` entries for `rev_id` (and any unindexed ancestors in its DAG cone)
/// into `batch`, tagging `rev_id` with `main_seq` if supplied.
pub fn stage_ancestry_for_revision(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    rev_id: ObjectId,
    main_seq: Option<u64>,
) -> Result<AncestryRecord, DerivedError> {
    let mut cache: HashMap<ObjectId, AncestryRecord> = HashMap::new();
    stage_ancestry_with_cache(store, batch, repo, rev_id, main_seq, &mut cache)
}

/// Stage `AncestryRecord` entries reusing an in-memory `cache` across multi-landing catch-up batches.
pub fn stage_ancestry_with_cache(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    rev_id: ObjectId,
    main_seq: Option<u64>,
    cache: &mut HashMap<ObjectId, AncestryRecord>,
) -> Result<AncestryRecord, DerivedError> {
    let mut newly_computed: Vec<(ObjectId, AncestryRecord)> = Vec::new();
    let rec = compute_or_load_iterative(store, repo, rev_id, main_seq, cache, &mut newly_computed)?;
    for (id, record) in newly_computed {
        batch.put(
            KvPartition::Derived,
            ancestry_key(repo, &id),
            record.to_cbor_bytes()?,
        );
    }
    Ok(rec)
}

/// Persist `AncestryRecord` entries for `rev_id` (and any unindexed ancestors).
pub fn index_revision_ancestry(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: ObjectId,
    main_seq: Option<u64>,
) -> Result<AncestryRecord, DerivedError> {
    let mut batch = WriteBatch::new();
    let rec = stage_ancestry_for_revision(store, &mut batch, repo, rev_id, main_seq)?;
    if !batch.is_empty() {
        store.kv_write_batch(batch)?;
    }
    Ok(rec)
}

/// Iterative post-order DAG traversal so arbitrarily deep histories (e.g. 50,000+ commits)
/// never overflow the thread stack.
fn compute_or_load_iterative(
    store: &dyn StoreBackend,
    repo: &str,
    target_rev: ObjectId,
    target_main_seq: Option<u64>,
    cache: &mut HashMap<ObjectId, AncestryRecord>,
    newly_computed: &mut Vec<(ObjectId, AncestryRecord)>,
) -> Result<AncestryRecord, DerivedError> {
    // Fast check if already cached or persisted (unless we need to stamp `target_main_seq` onto `target_rev`).
    if let Some(existing) = load_cached_or_persisted(store, repo, &target_rev, cache)? {
        if let Some(seq) = target_main_seq
            && existing.main_seq != Some(seq)
        {
            let mut updated = existing;
            updated.main_seq = Some(seq);
            cache.insert(target_rev, updated.clone());
            newly_computed.push((target_rev, updated.clone()));
            return Ok(updated);
        }
        return Ok(existing);
    }

    let mut stack: Vec<(ObjectId, bool, Vec<ObjectId>)> = Vec::new();
    let parents = read_revision_parents(store, &target_rev)?;
    stack.push((target_rev, false, parents));

    while let Some((curr_id, expanded, curr_parents)) = stack.pop() {
        if cache.contains_key(&curr_id) {
            continue;
        }
        if !expanded {
            stack.push((curr_id, true, curr_parents.clone()));
            for &p in curr_parents.iter().rev() {
                if load_cached_or_persisted(store, repo, &p, cache)?.is_none() {
                    let p_parents = read_revision_parents(store, &p)?;
                    stack.push((p, false, p_parents));
                }
            }
            continue;
        }

        // All parents of `curr_id` are now in `cache`.
        let mut max_parent_gen = 0u64;
        for p in &curr_parents {
            let p_rec = cache
                .get(p)
                .expect("parent record loaded before post-order visit");
            max_parent_gen = max_parent_gen.max(p_rec.generation);
        }
        let generation = max_parent_gen + 1;

        // Build power-of-2 binary-lifting skip pointers along `parents[0]`.
        let mut first_parent_skips = Vec::new();
        if let Some(&p0) = curr_parents.first() {
            first_parent_skips.push(p0);
            let mut k = 0usize;
            loop {
                let prev_anc = first_parent_skips[k];
                // Ensure `prev_anc` is loaded in `cache` so we can read its `k`-th skip pointer.
                let next_opt = if let Some(anc_rec) =
                    load_cached_or_persisted(store, repo, &prev_anc, cache)?
                {
                    anc_rec.first_parent_skips.get(k).copied()
                } else {
                    None
                };
                match next_opt {
                    Some(jump_id) => {
                        first_parent_skips.push(jump_id);
                        k += 1;
                    }
                    None => break,
                }
            }
        }

        let nearest_merge_ancestor = if curr_parents.len() >= 2 {
            Some(curr_id)
        } else if let Some(&p0) = curr_parents.first() {
            cache
                .get(&p0)
                .and_then(|p_rec| p_rec.nearest_merge_ancestor)
        } else {
            None
        };

        let main_seq = if curr_id == target_rev {
            target_main_seq
        } else {
            None
        };

        let rec = AncestryRecord {
            generation,
            parents: curr_parents,
            first_parent_skips,
            main_seq,
            nearest_merge_ancestor,
        };
        cache.insert(curr_id, rec.clone());
        newly_computed.push((curr_id, rec));
    }

    Ok(cache
        .get(&target_rev)
        .cloned()
        .expect("target_rev computed"))
}

fn load_cached_or_persisted(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: &ObjectId,
    cache: &mut HashMap<ObjectId, AncestryRecord>,
) -> Result<Option<AncestryRecord>, DerivedError> {
    if let Some(rec) = cache.get(rev_id) {
        return Ok(Some(rec.clone()));
    }
    if let Some(rec) = read_ancestry_record(store, repo, rev_id)? {
        cache.insert(*rev_id, rec.clone());
        return Ok(Some(rec));
    }
    Ok(None)
}

fn read_revision_parents(
    store: &dyn StoreBackend,
    rev_id: &ObjectId,
) -> Result<Vec<ObjectId>, DerivedError> {
    let obj = store.get_model_object(rev_id)?;
    let WotObject::Revision(rev) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Revision at {rev_id}, got {:?}",
            obj.tag()
        )));
    };
    Ok(rev.parents)
}

/// Lift `curr` exact `steps` hops along its first-parent skip list in $O(\log(\text{steps}))$.
///
/// Precondition: `curr` and the next `steps` first-parent ancestors have `<= 1` parent each
/// (so each hop decreases `generation` by `1`).
fn lift_first_parent_steps(
    store: &dyn StoreBackend,
    repo: &str,
    mut curr: ObjectId,
    mut steps: u64,
    cache: &mut HashMap<ObjectId, AncestryRecord>,
) -> Result<ObjectId, DerivedError> {
    let mut bit = 0usize;
    while steps > 0 {
        if (steps & 1) == 1 {
            let rec = ensure_record_in_memory(store, repo, curr, cache)?;
            let Some(&next_id) = rec.first_parent_skips.get(bit) else {
                return Err(DerivedError::CorruptData(format!(
                    "missing skip[{bit}] on {curr} while lifting remaining steps"
                )));
            };
            curr = next_id;
        }
        steps >>= 1;
        bit += 1;
    }
    Ok(curr)
}

fn ensure_record_in_memory(
    store: &dyn StoreBackend,
    repo: &str,
    rev_id: ObjectId,
    cache: &mut HashMap<ObjectId, AncestryRecord>,
) -> Result<AncestryRecord, DerivedError> {
    if let Some(r) = load_cached_or_persisted(store, repo, &rev_id, cache)? {
        return Ok(r);
    }
    let mut ignored = Vec::new();
    compute_or_load_iterative(store, repo, rev_id, None, cache, &mut ignored)
}

/// Query whether `ancestor` is an ancestor of (or equal to) `descendant` in $O(\log N)$ along
/// linear chains and generation-pruned binary-lifting priority search across merge DAGs.
pub fn is_ancestor(
    store: &dyn StoreBackend,
    repo: &str,
    ancestor: &ObjectId,
    descendant: &ObjectId,
) -> Result<bool, DerivedError> {
    if ancestor == descendant {
        return Ok(true);
    }
    let mut cache = HashMap::new();
    let anc_rec = ensure_record_in_memory(store, repo, *ancestor, &mut cache)?;
    let desc_rec = ensure_record_in_memory(store, repo, *descendant, &mut cache)?;

    if anc_rec.generation >= desc_rec.generation {
        return Ok(false);
    }

    // Fast $O(\log N)$ pure-linear check when `descendant` has no merge ancestors above `ancestor`.
    let merge_gen = match desc_rec.nearest_merge_ancestor {
        Some(m_id) => ensure_record_in_memory(store, repo, m_id, &mut cache)?.generation,
        None => 0,
    };
    if merge_gen <= anc_rec.generation {
        let delta = desc_rec.generation - anc_rec.generation;
        let lifted = lift_first_parent_steps(store, repo, *descendant, delta, &mut cache)?;
        return Ok(&lifted == ancestor);
    }

    // General DAG search: max-heap ordered by `generation`, binary-lifting across linear runs!
    let mut heap: BinaryHeap<(u64, ObjectId)> = BinaryHeap::new();
    let mut visited: HashMap<ObjectId, ()> = HashMap::new();
    heap.push((desc_rec.generation, *descendant));
    visited.insert(*descendant, ());

    while let Some((curr_gen, curr_id)) = heap.pop() {
        if &curr_id == ancestor {
            return Ok(true);
        }
        if curr_gen <= anc_rec.generation {
            continue;
        }
        let rec = ensure_record_in_memory(store, repo, curr_id, &mut cache)?;
        let m_gen = match rec.nearest_merge_ancestor {
            Some(m_id) => ensure_record_in_memory(store, repo, m_id, &mut cache)?.generation,
            None => 0,
        };

        if m_gen <= anc_rec.generation {
            // Pure linear run all the way down to `anc_rec.generation`!
            let steps = rec.generation - anc_rec.generation;
            let lifted = lift_first_parent_steps(store, repo, curr_id, steps, &mut cache)?;
            if &lifted == ancestor {
                return Ok(true);
            }
            continue;
        }

        if m_gen < rec.generation {
            // Jump directly to `nearest_merge_ancestor` in $O(\log \Delta)$!
            let m_id = rec.nearest_merge_ancestor.expect("m_gen > 0");
            if visited.insert(m_id, ()).is_none() {
                heap.push((m_gen, m_id));
            }
            continue;
        }

        // `curr_id` itself is a merge node (`parents.len() >= 2`).
        for &p in &rec.parents {
            let p_rec = ensure_record_in_memory(store, repo, p, &mut cache)?;
            if p_rec.generation >= anc_rec.generation && visited.insert(p, ()).is_none() {
                heap.push((p_rec.generation, p));
            }
        }
    }

    Ok(false)
}

/// Compute all non-dominated (maximal) lowest common ancestors of `a` and `b` across arbitrary
/// merge DAGs (including criss-cross merges), sorted deterministically by `(generation DESC, ObjectId ASC)`.
pub fn merge_bases(
    store: &dyn StoreBackend,
    repo: &str,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<Vec<ObjectId>, DerivedError> {
    if a == b {
        return Ok(vec![*a]);
    }
    let mut cache = HashMap::new();
    let a_rec = ensure_record_in_memory(store, repo, *a, &mut cache)?;
    let b_rec = ensure_record_in_memory(store, repo, *b, &mut cache)?;

    // Fast $O(\log N)$ pure-linear LCA when neither `a` nor `b` has any merge ancestor!
    if a_rec.nearest_merge_ancestor.is_none() && b_rec.nearest_merge_ancestor.is_none() {
        let mut ua = *a;
        let mut ub = *b;
        if a_rec.generation > b_rec.generation {
            ua = lift_first_parent_steps(
                store,
                repo,
                ua,
                a_rec.generation - b_rec.generation,
                &mut cache,
            )?;
        } else if b_rec.generation > a_rec.generation {
            ub = lift_first_parent_steps(
                store,
                repo,
                ub,
                b_rec.generation - a_rec.generation,
                &mut cache,
            )?;
        }
        if ua == ub {
            return Ok(vec![ua]);
        }

        let start_rec = ensure_record_in_memory(store, repo, ua, &mut cache)?;
        let max_bit = start_rec.first_parent_skips.len();
        for bit in (0..max_bit).rev() {
            let ra = ensure_record_in_memory(store, repo, ua, &mut cache)?;
            let rb = ensure_record_in_memory(store, repo, ub, &mut cache)?;
            if let (Some(&sa), Some(&sb)) =
                (ra.first_parent_skips.get(bit), rb.first_parent_skips.get(bit))
                && sa != sb
            {
                ua = sa;
                ub = sb;
            }
        }
        let ra = ensure_record_in_memory(store, repo, ua, &mut cache)?;
        let rb = ensure_record_in_memory(store, repo, ub, &mut cache)?;
        return match (ra.parents.first(), rb.parents.first()) {
            (Some(pa), Some(pb)) if pa == pb => Ok(vec![*pa]),
            _ => Ok(Vec::new()),
        };
    }

    // General DAG LCA with strict topological generation ordering and `STALE` dominance pruning.
    // Since `gen(parent) < gen(child)` holds on every DAG edge, popping by descending `generation`
    // guarantees every common ancestor is visited BEFORE all of its proper ancestors!
    const FROM_A: u8 = 0x01;
    const FROM_B: u8 = 0x02;
    const BOTH: u8 = FROM_A | FROM_B;
    const STALE: u8 = 0x04;

    let mut flags: HashMap<ObjectId, u8> = HashMap::new();
    // Track nodes in a deterministic BTreeMap keyed by `(generation, ObjectId)` acting as a max-queue
    // so each node is processed at most once when popped at its exact topological generation!
    let mut queue: BTreeMap<(u64, ObjectId), ()> = BTreeMap::new();

    flags.insert(*a, FROM_A);
    queue.insert((a_rec.generation, *a), ());

    let b_entry = flags.entry(*b).or_insert(0);
    *b_entry |= FROM_B;
    queue.insert((b_rec.generation, *b), ());

    // Pre-lift whichever side starts higher along any pure-linear prefix above the other side's generation!
    let mut results: Vec<(u64, ObjectId)> = Vec::new();

    while let Some((&(curr_gen, curr_id), _)) = queue.last_key_value() {
        queue.remove(&(curr_gen, curr_id));

        // Early termination: stop once `curr_id` and every remaining queued node are already `STALE`.
        let curr_flag = flags.get(&curr_id).copied().unwrap_or(0);
        let any_non_stale = (curr_flag & STALE == 0)
            || queue
                .keys()
                .any(|(_, id)| (flags.get(id).copied().unwrap_or(0) & STALE) == 0);
        if !any_non_stale {
            break;
        }

        let prop_flag = if (curr_flag & BOTH) == BOTH && (curr_flag & STALE) == 0 {
            results.push((curr_gen, curr_id));
            // Any ancestor of a common ancestor is dominated (`STALE`).
            curr_flag | STALE
        } else {
            curr_flag
        };

        let rec = ensure_record_in_memory(store, repo, curr_id, &mut cache)?;

        // Binary-lifting acceleration when `curr_id` is on a single-parent linear stretch strictly
        // above every other queued node AND strictly above its `nearest_merge_ancestor`!
        if (prop_flag == FROM_A || prop_flag == FROM_B) && rec.parents.len() == 1 {
            let next_queue_gen = queue.last_key_value().map_or(1, |(&(g, _), _)| g);
            let m_gen = match rec.nearest_merge_ancestor {
                Some(m_id) => ensure_record_in_memory(store, repo, m_id, &mut cache)?.generation,
                None => 1,
            };
            let target_gen = next_queue_gen.max(m_gen);
            if curr_gen > target_gen + 1 {
                let steps = curr_gen - target_gen;
                let jumped = lift_first_parent_steps(store, repo, curr_id, steps, &mut cache)?;
                let j_rec = ensure_record_in_memory(store, repo, jumped, &mut cache)?;
                let entry = flags.entry(jumped).or_insert(0);
                if (*entry | prop_flag) != *entry {
                    *entry |= prop_flag;
                    queue.insert((j_rec.generation, jumped), ());
                }
                continue;
            }
        }

        for &p in &rec.parents {
            let p_rec = ensure_record_in_memory(store, repo, p, &mut cache)?;
            let entry = flags.entry(p).or_insert(0);
            if (*entry | prop_flag) != *entry {
                *entry |= prop_flag;
                queue.insert((p_rec.generation, p), ());
            }
        }
    }

    // Retain only non-dominated common ancestors and sort deterministically (`generation DESC, id ASC`).
    results.retain(|(_, id)| (flags.get(id).copied().unwrap_or(0) & STALE) == 0);
    results.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    results.dedup();
    Ok(results.into_iter().map(|(_, id)| id).collect())
}

/// Return the primary lowest common ancestor (`merge_base`) of `a` and `b`, selecting the
/// highest-generation non-dominated common ancestor deterministically.
pub fn merge_base(
    store: &dyn StoreBackend,
    repo: &str,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<Option<ObjectId>, DerivedError> {
    Ok(merge_bases(store, repo, a, b)?.into_iter().next())
}
