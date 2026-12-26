//! Q12: check file cloning on real volumes, and time it.
//!
//! `WOT_TEST_VOLUMES` lists the volumes as `method=directory` pairs separated by `;`, where the
//! method is `copy` or `clone`, for example `copy=N:\;clone=R:\`. CI sets it to an NTFS and a ReFS
//! volume. Without it, the test uses the temporary directory and accepts either method.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use wot_cache_mount::cow::{CloneMethod, ClonePolicy, clone_file_with};

/// Around the 4 KiB and 64 KiB cluster sizes that ReFS uses.
const SIZES: [usize; 9] = [0, 1, 4095, 4096, 4097, 65_535, 65_536, 65_537, 3 * 1024 * 1024 + 17];

fn volumes() -> Vec<(Option<bool>, PathBuf)> {
    match std::env::var("WOT_TEST_VOLUMES") {
        Ok(list) => list
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|entry| {
                let (method, dir) = entry.split_once('=').expect("`method=directory`");
                let expect_clone = match method {
                    "clone" => true,
                    "copy" => false,
                    other => panic!("unknown method `{other}`"),
                };
                (Some(expect_clone), PathBuf::from(dir))
            })
            .collect(),
        Err(_) => vec![(None, std::env::temp_dir())],
    }
}

fn content(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + seed * 7 + i / 251) % 256) as u8).collect()
}

#[test]
fn clones_are_exact_and_independent_on_every_volume() {
    for (expect_clone, root) in volumes() {
        let td = tempfile::tempdir_in(&root).unwrap();
        for (seed, len) in SIZES.into_iter().enumerate() {
            let at = format!("{len} bytes on {}", root.display());
            let src = td.path().join(format!("src-{len}"));
            let dst = td.path().join(format!("dst-{len}"));
            let original = content(len, seed);
            fs::write(&src, &original).unwrap();

            let method = clone_file_with(&src, &dst, ClonePolicy::Auto).unwrap();
            if let Some(want) = expect_clone {
                assert_eq!(method != CloneMethod::PlainCopy, want, "{at}: used {method:?}");
            }
            assert!(fs::read(&dst).unwrap() == original, "{at}: clone differs");

            // Neither file may see writes to the other.
            let mut changed = original.clone();
            changed.extend_from_slice(b"clone");
            fs::write(&dst, &changed).unwrap();
            assert!(fs::read(&src).unwrap() == original, "{at}: source changed with its clone");
            fs::write(&src, b"source").unwrap();
            assert!(fs::read(&dst).unwrap() == changed, "{at}: clone changed with its source");
        }
    }
}

fn time_files(src: &Path, dir: &Path, files: usize, policy: ClonePolicy) -> f64 {
    fs::create_dir(dir).unwrap();
    let start = Instant::now();
    for i in 0..files {
        clone_file_with(src, &dir.join(i.to_string()), policy).unwrap();
    }
    start.elapsed().as_secs_f64() * 1000.0 / files as f64
}

#[test]
#[ignore = "prints timings; run with --ignored --nocapture"]
fn time_clone_and_copy() {
    println!("| One file, average | Size | Plain copy | Wot's choice | Method |");
    println!("|---|---|---|---|---|");
    for (_, root) in volumes() {
        for (label, len, files) in [("16 KiB", 16 << 10, 400), ("1 MiB", 1 << 20, 100), ("64 MiB", 64 << 20, 8)] {
            let td = tempfile::tempdir_in(&root).unwrap();
            let src = td.path().join("src");
            fs::write(&src, content(len, 1)).unwrap();
            // Read the source once first, so neither policy pays for a cold cache.
            time_files(&src, &td.path().join("warm"), files.min(20), ClonePolicy::PlainOnly);
            let plain = time_files(&src, &td.path().join("plain"), files, ClonePolicy::PlainOnly);
            let auto = time_files(&src, &td.path().join("auto"), files, ClonePolicy::Auto);
            let method = clone_file_with(&src, &td.path().join("one"), ClonePolicy::Auto).unwrap();
            println!("| {} | {label} | {plain:.2} ms | {auto:.2} ms | {method:?} |", root.display());
        }
    }
}
