//! `Revision.changed` computation: a path-level diff of two Wot trees (relative to the first
//! parent), with exact-content rename detection.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use wot_model::{ChangedEntry, ChangedOp, EntryId, EntryKind, TreeEntry, TreeObject, WotObject};
use wot_proto::ObjectId;
use wot_store::StoreBackend;

use crate::sanitize::MAX_TREE_DEPTH;
use crate::{GitError, Result};

/// Loads (and memoizes) Wot `Tree` objects.
pub struct TreeCache<'a> {
    store: &'a dyn StoreBackend,
    cache: HashMap<ObjectId, Rc<TreeObject>>,
}

impl<'a> TreeCache<'a> {
    /// New cache over `store`.
    #[must_use]
    pub fn new(store: &'a dyn StoreBackend) -> Self {
        Self {
            store,
            cache: HashMap::new(),
        }
    }

    /// Fetch a tree object.
    pub fn get(&mut self, id: &ObjectId) -> Result<Rc<TreeObject>> {
        if let Some(t) = self.cache.get(id) {
            return Ok(Rc::clone(t));
        }
        match self.store.get_model_object(id)? {
            WotObject::Tree(t) => {
                let t = Rc::new(t);
                self.cache.insert(*id, Rc::clone(&t));
                Ok(t)
            }
            other => Err(GitError::Invalid(format!(
                "{id} is a {:?}, not a tree",
                other.tag()
            ))),
        }
    }
}

#[derive(Debug, Clone)]
struct Leaf {
    path: Vec<u8>,
    kind: EntryKind,
    id: EntryId,
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut p = prefix.to_vec();
        p.push(b'/');
        p.extend_from_slice(name);
        p
    }
}

struct Differ<'a, 'c> {
    trees: &'c mut TreeCache<'a>,
    adds: Vec<Leaf>,
    dels: Vec<Leaf>,
    others: Vec<ChangedEntry>,
}

impl Differ<'_, '_> {
    /// Every leaf below `entry` (an empty directory is itself a leaf of kind `Tree`).
    fn leaves(
        &mut self,
        entry: &TreeEntry,
        path: &[u8],
        out_is_add: bool,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(GitError::Invalid(format!(
                "tree nesting exceeds maximum depth {MAX_TREE_DEPTH}"
            )));
        }
        if entry.kind == EntryKind::Tree {
            let EntryId::Wot(id) = entry.id else {
                return Err(GitError::Invalid("tree entry with git id".into()));
            };
            let t = self.trees.get(&id)?;
            if t.entries.is_empty() {
                self.push(
                    out_is_add,
                    Leaf {
                        path: path.to_vec(),
                        kind: EntryKind::Tree,
                        id: entry.id,
                    },
                );
                return Ok(());
            }
            for e in &t.entries {
                self.leaves(e, &join(path, &e.name), out_is_add, depth + 1)?;
            }
        } else {
            self.push(
                out_is_add,
                Leaf {
                    path: path.to_vec(),
                    kind: entry.kind,
                    id: entry.id,
                },
            );
        }
        Ok(())
    }

    fn push(&mut self, add: bool, l: Leaf) {
        if add {
            self.adds.push(l)
        } else {
            self.dels.push(l)
        }
    }

    fn diff(
        &mut self,
        old: &ObjectId,
        new: &ObjectId,
        prefix: &[u8],
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(GitError::Invalid(format!(
                "tree nesting exceeds maximum depth {MAX_TREE_DEPTH}"
            )));
        }
        if old == new {
            return Ok(());
        }
        let ot = self.trees.get(old)?;
        let nt = self.trees.get(new)?;
        let old_by_name: HashMap<&[u8], &TreeEntry> =
            ot.entries.iter().map(|e| (e.name.as_slice(), e)).collect();
        let mut seen: Vec<&[u8]> = Vec::new();
        for ne in &nt.entries {
            let path = join(prefix, &ne.name);
            match old_by_name.get(ne.name.as_slice()) {
                None => self.leaves(ne, &path, true, depth + 1)?,
                Some(oe) => {
                    seen.push(ne.name.as_slice());
                    if oe.kind == ne.kind && oe.id == ne.id {
                        continue;
                    }
                    match (oe.kind, ne.kind) {
                        (EntryKind::Tree, EntryKind::Tree) => {
                            let (EntryId::Wot(o), EntryId::Wot(n)) = (oe.id, ne.id) else {
                                continue;
                            };
                            self.diff(&o, &n, &path, depth + 1)?;
                            let old_empty = self.trees.get(&o)?.entries.is_empty();
                            let new_empty = self.trees.get(&n)?.entries.is_empty();
                            if new_empty && !old_empty {
                                self.adds.push(Leaf {
                                    path: path.clone(),
                                    kind: EntryKind::Tree,
                                    id: ne.id,
                                });
                            } else if old_empty && !new_empty {
                                self.dels.push(Leaf {
                                    path: path.clone(),
                                    kind: EntryKind::Tree,
                                    id: oe.id,
                                });
                            }
                        }
                        (EntryKind::Tree, _) | (_, EntryKind::Tree) => {
                            self.leaves(oe, &path, false, depth + 1)?;
                            self.leaves(ne, &path, true, depth + 1)?;
                        }
                        (ok, nk) => {
                            let same_id = oe.id == ne.id;
                            self.others.push(ChangedEntry {
                                path,
                                op: if same_id {
                                    ChangedOp::Mode
                                } else {
                                    ChangedOp::Mod
                                },
                                new_kind: Some(nk),
                                new_id: Some(ne.id),
                                old_kind: (ok != nk).then_some(ok),
                                old_path: None,
                            });
                        }
                    }
                }
            }
        }
        for oe in &ot.entries {
            if !seen.contains(&oe.name.as_slice()) {
                self.leaves(oe, &join(prefix, &oe.name), false, depth + 1)?;
            }
        }
        Ok(())
    }
}

/// Diff `new` against `old` (`None` = the empty tree, i.e. a root revision).
pub fn diff_trees(
    trees: &mut TreeCache<'_>,
    old: Option<&ObjectId>,
    new: &ObjectId,
) -> Result<Vec<ChangedEntry>> {
    let mut d = Differ {
        trees,
        adds: Vec::new(),
        dels: Vec::new(),
        others: Vec::new(),
    };
    match old {
        Some(o) => d.diff(o, new, b"", 0)?,
        None => {
            let nt = d.trees.get(new)?;
            for e in &nt.entries {
                d.leaves(e, &e.name.clone(), true, 1)?;
            }
        }
    }
    let Differ {
        adds,
        dels,
        mut others,
        ..
    } = d;

    // Exact-content rename detection: pair each added leaf with the first deleted leaf of the same id.
    let mut del_by_id: BTreeMap<Vec<u8>, Vec<Leaf>> = BTreeMap::new();
    let mut dels = dels;
    dels.sort_by(|a, b| a.path.cmp(&b.path));
    for l in dels {
        if l.kind == EntryKind::Tree {
            others.push(del_entry(&l));
        } else {
            del_by_id
                .entry(l.id.as_bytes().to_vec())
                .or_default()
                .push(l);
        }
    }
    for v in del_by_id.values_mut() {
        v.reverse(); // pop() yields the smallest path first
    }
    let mut adds = adds;
    adds.sort_by(|a, b| a.path.cmp(&b.path));
    for a in adds {
        let paired = (a.kind != EntryKind::Tree)
            .then(|| del_by_id.get_mut(a.id.as_bytes()).and_then(Vec::pop))
            .flatten();
        match paired {
            Some(d) => others.push(ChangedEntry {
                path: a.path,
                op: ChangedOp::Rename,
                new_kind: Some(a.kind),
                new_id: Some(a.id),
                old_kind: Some(d.kind),
                old_path: Some(d.path),
            }),
            None => others.push(ChangedEntry {
                path: a.path,
                op: ChangedOp::Add,
                new_kind: Some(a.kind),
                new_id: Some(a.id),
                old_kind: None,
                old_path: None,
            }),
        }
    }
    for v in del_by_id.into_values() {
        for l in v {
            others.push(del_entry(&l));
        }
    }
    others.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(others)
}

fn del_entry(l: &Leaf) -> ChangedEntry {
    ChangedEntry {
        path: l.path.clone(),
        op: ChangedOp::Del,
        new_kind: None,
        new_id: None,
        old_kind: Some(l.kind),
        old_path: None,
    }
}
