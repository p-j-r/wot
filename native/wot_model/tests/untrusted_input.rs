//! Objects arrive from other machines, so the decoder must survive any bytes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use proptest::prelude::*;
use wot_model::cbor::CborValue;
use wot_model::{BlobObject, EntryId, EntryKind, TreeEntry, TreeObject, WotObject};
use wot_proto::ObjectId;

/// Tracks the current thread's live and peak allocation.
struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = LIVE.try_with(|live| {
            live.set(live.get() + layout.size() as isize);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
        });
        // SAFETY: the caller upholds the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = LIVE.try_with(|live| live.set(live.get() - layout.size() as isize));
        // SAFETY: the caller upholds the contract of `dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

#[test]
fn nested_length_claims_do_not_reserve_memory() {
    const INPUT: usize = 1 << 20;
    for major in [0x9a_u8, 0xba] {
        // Nested arrays, or maps nested in their first key, that each claim the most items the
        // remaining input could hold.
        let per_item = if major == 0xba { 2 } else { 1 };
        let mut bytes = Vec::new();
        for _ in 0..100 {
            let claim = (INPUT - bytes.len() - 5) / per_item;
            bytes.push(major);
            bytes.extend_from_slice(&u32::try_from(claim).unwrap().to_be_bytes());
        }
        bytes.resize(INPUT, 0);

        let before = LIVE.with(Cell::get);
        PEAK.with(|p| p.set(before));
        assert!(CborValue::decode(&bytes).is_err());
        let peak = PEAK.with(Cell::get) - before;
        assert!(peak < 256 << 20, "1 MiB of input requested {} MiB", peak >> 20);
    }
}

fn sample_objects() -> Vec<Vec<u8>> {
    let entry = |name: &[u8], kind| TreeEntry {
        name: name.to_vec(),
        kind,
        id: EntryId::Wot(ObjectId::hash_bytes(name)),
        size: 3,
    };
    let tree = TreeObject {
        entries: vec![entry(b"a.txt", EntryKind::File), entry(b"b", EntryKind::Tree)],
        git_meta_hash: None,
    };
    [
        WotObject::Blob(BlobObject::Inline(b"some file content".to_vec())),
        WotObject::Tree(tree),
    ]
    .iter()
    .map(|o| o.to_cbor_bytes().unwrap())
    .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    /// Anything accepted has exactly one encoding, so equal content always has an equal ID.
    #[test]
    fn accepted_cbor_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(value) = CborValue::decode(&bytes) {
            prop_assert_eq!(value.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn damaged_objects_are_refused_or_canonical(
        which in 0..2_usize,
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in proptest::option::of(any::<prop::sample::Index>()),
    ) {
        let mut bytes = sample_objects().swap_remove(which);
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        if let Some(at) = cut {
            bytes.truncate(at.index(bytes.len()));
        }
        if let Ok(object) = WotObject::from_cbor_bytes(&bytes) {
            prop_assert_eq!(object.to_cbor_bytes().unwrap(), bytes);
        }
    }
}
