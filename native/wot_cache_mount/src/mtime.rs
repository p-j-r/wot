//! Monotonic `mtime_ns` ledger (§8.2 "Timestamps").
//!
//! `ws_rec` keeps an `mtime_map` so build tools see consistent modification times across
//! `switch`, `sync` and `snapshot`: a file whose content changes always gets an `mtime_ns`
//! strictly greater than **every** `mtime_ns` previously handed out for the workspace, even
//! if the wall clock jumps backwards (NTP step, VM restore, a sleeping workspace woken on a
//! different machine). Unchanged files keep their recorded `mtime_ns`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{CacheMountError, Result};

/// Which workspace operation produced a batch of changed files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerEvent {
    /// `switch` / `start`: files rewritten for another revision.
    Switch,
    /// `sync`: files rewritten after moving onto a new `main@tip`.
    Sync,
    /// `snapshot`: files the working copy changed.
    Snapshot,
}

/// A per-workspace monotonic `mtime_ns` map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtimeLedger {
    high_water_ns: i64,
    map: BTreeMap<String, i64>,
}

impl MtimeLedger {
    /// Empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild from a persisted `mtime_map` (the high-water mark is the maximum entry).
    #[must_use]
    pub fn from_map(map: BTreeMap<String, i64>) -> Self {
        let high_water_ns = map.values().copied().max().unwrap_or(0);
        Self { high_water_ns, map }
    }

    /// The highest `mtime_ns` ever issued.
    #[must_use]
    pub fn high_water_ns(&self) -> i64 {
        self.high_water_ns
    }

    /// The `mtime_map` (`path -> mtime_ns`).
    #[must_use]
    pub fn map(&self) -> &BTreeMap<String, i64> {
        &self.map
    }

    /// Recorded `mtime_ns` for `path`.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<i64> {
        self.map.get(path).copied()
    }

    /// Hand out the next strictly increasing timestamp given the wall clock `now_ns`.
    pub fn next_ns(&mut self, now_ns: i64) -> i64 {
        let t = now_ns.max(self.high_water_ns.saturating_add(1));
        self.high_water_ns = t;
        t
    }

    /// Record that the content of `path` changed: it gets a fresh, strictly newer `mtime_ns`.
    pub fn stamp_changed(&mut self, path: &str, now_ns: i64) -> i64 {
        let t = self.next_ns(now_ns);
        self.map.insert(path.to_owned(), t);
        t
    }

    /// Stamp a batch of changed paths for one `switch`/`sync`/`snapshot` (each gets its own
    /// strictly increasing value, in the given order).
    pub fn stamp_batch<'a, I>(&mut self, paths: I, now_ns: i64, _event: LedgerEvent) -> Vec<(String, i64)>
    where
        I: IntoIterator<Item = &'a str>,
    {
        paths
            .into_iter()
            .map(|p| (p.to_owned(), self.stamp_changed(p, now_ns)))
            .collect()
    }

    /// Record an unchanged file seen on disk (e.g. at wake): keeps the older of the recorded
    /// value and never regresses the high-water mark.
    pub fn observe(&mut self, path: &str, fs_mtime_ns: i64) -> i64 {
        let v = *self.map.entry(path.to_owned()).or_insert(fs_mtime_ns);
        self.high_water_ns = self.high_water_ns.max(v);
        v
    }

    /// Forget a deleted path.
    pub fn remove(&mut self, path: &str) {
        self.map.remove(path);
    }

    /// Move an entry for a renamed path (keeps its `mtime_ns`).
    pub fn rename(&mut self, from: &str, to: &str) {
        if let Some(v) = self.map.remove(from) {
            self.map.insert(to.to_owned(), v);
        }
    }

    /// Apply the recorded `mtime_ns` of every listed path to the files under `root`.
    /// Symlinks and missing files are skipped. Returns the number of files updated.
    pub fn apply_to_fs<'a, I>(&self, root: &Path, paths: I) -> Result<usize>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut n = 0;
        for p in paths {
            let Some(ns) = self.map.get(p) else { continue };
            let full = root.join(p);
            let Ok(meta) = fs::symlink_metadata(&full) else { continue };
            if !meta.is_file() {
                continue;
            }
            let ns = u64::try_from(*ns).unwrap_or(0);
            let when = UNIX_EPOCH + Duration::from_nanos(ns);
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(windows)]
            opts.write(true);
            let f = opts.open(&full)?;
            f.set_modified(when)?;
            n += 1;
        }
        Ok(n)
    }

    /// Serialize as JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| CacheMountError::State(e.to_string()))
    }

    /// Parse JSON produced by [`MtimeLedger::to_json`].
    pub fn from_json(s: &str) -> Result<Self> {
        let mut l: Self =
            serde_json::from_str(s).map_err(|e| CacheMountError::State(e.to_string()))?;
        let max = l.map.values().copied().max().unwrap_or(0);
        l.high_water_ns = l.high_water_ns.max(max);
        Ok(l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_are_strictly_monotonic_even_if_clock_goes_backwards() {
        let mut l = MtimeLedger::new();
        let a = l.stamp_changed("a.rs", 1_000);
        let b = l.stamp_changed("b.rs", 1_000);
        assert!(b > a);
        // clock jumps back 10 minutes (e.g. woken on another machine)
        let c = l.stamp_changed("a.rs", 400);
        assert!(c > b, "a changed file is always newer than anything issued before");
        assert_eq!(l.get("a.rs"), Some(c));
        assert_eq!(l.high_water_ns(), c);
    }

    #[test]
    fn unchanged_files_keep_their_mtime_across_events() {
        let mut l = MtimeLedger::new();
        let t0 = l.stamp_changed("keep", 5_000);
        let out = l.stamp_batch(["x", "y"], 6_000, LedgerEvent::Switch);
        assert_eq!(out.len(), 2);
        assert!(out[1].1 > out[0].1);
        assert_eq!(l.get("keep"), Some(t0));
        let snap = l.stamp_batch(["x"], 1, LedgerEvent::Snapshot);
        assert!(snap[0].1 > out[1].1);
        let sync = l.stamp_batch(["y"], 1, LedgerEvent::Sync);
        assert!(sync[0].1 > snap[0].1);
    }

    #[test]
    fn json_roundtrip_keeps_high_water() {
        let mut l = MtimeLedger::new();
        l.stamp_changed("a", 100);
        l.stamp_changed("b", 90);
        let l2 = MtimeLedger::from_json(&l.to_json().unwrap()).unwrap();
        assert_eq!(l, l2);
        let mut l3 = MtimeLedger::from_map(l.map().clone());
        assert!(l3.next_ns(0) > l.high_water_ns());
    }

    #[test]
    fn rename_and_remove() {
        let mut l = MtimeLedger::new();
        let t = l.stamp_changed("old", 10);
        l.rename("old", "new");
        assert_eq!(l.get("new"), Some(t));
        assert_eq!(l.get("old"), None);
        l.remove("new");
        assert!(l.map().is_empty());
    }

    #[test]
    fn apply_to_fs_sets_file_mtime() {
        let td = tempfile::tempdir().unwrap();
        fs::write(td.path().join("f.txt"), b"x").unwrap();
        let mut l = MtimeLedger::new();
        let ns = 1_700_000_000_000_000_000_i64;
        l.stamp_changed("f.txt", ns);
        assert_eq!(l.apply_to_fs(td.path(), ["f.txt", "missing"]).unwrap(), 1);
        let m = fs::metadata(td.path().join("f.txt")).unwrap().modified().unwrap();
        let got = m.duration_since(UNIX_EPOCH).unwrap().as_nanos();
        assert_eq!(got, ns as u128);
    }
}
