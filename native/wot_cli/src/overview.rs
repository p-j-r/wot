//! Bare `wot` status overview (`overview.rs`, §8.3 item 1).
//!
//! Displays:
//! 1. Current `@` change (`k..z` prefix and title/description)
//! 2. Touched files summary
//! 3. Compact stack and `main@N` graph
//! 4. Check status
//! 5. Nearby `wot_radar` activity

use std::fmt::Write as _;

use wot_model::ChangeId;
use wot_workstation::WorkstationStatusReport;

/// Graph entry JSON view returned over `ws_daemon.sock` / `local_mode`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct GraphEntryView {
    pub seq: Option<u64>,
    pub change_id: String,
    pub by: String,
    pub desc: String,
}

/// Render the bare `wot` overview from status + graph entries.
#[must_use]
pub fn format_overview(
    status: &WorkstationStatusReport,
    graph_entries: &[GraphEntryView],
    check_summary: Option<&str>,
) -> String {
    let mut out = String::new();
    let title = if status.description.trim().is_empty() {
        "(no description)"
    } else {
        status.description.lines().next().unwrap_or("(no description)")
    };
    let conn_badge = if status.connected {
        "connected"
    } else {
        "offline/local"
    };

    let _ = writeln!(
        out,
        "@ {}  {}  [repo: {}, main@{}, {}]",
        status.current_prefix, title, status.repo, status.main_seq, conn_badge
    );

    if status.unsynced_count > 0 {
        let _ = writeln!(
            out,
            "  unsynced local change(s): {}",
            status.unsynced_count
        );
    }

    // Touched files summary
    if status.files.is_empty() {
        let _ = writeln!(out, "\nTouched files: (clean)");
    } else {
        let _ = writeln!(out, "\nTouched files ({}):", status.files.len());
        for f in status.files.iter().take(20) {
            let mut tags = Vec::new();
            if f.is_conflict {
                tags.push("conflict");
            }
            if f.symlink_fallback {
                tags.push("symlink-fallback");
            }
            if tags.is_empty() {
                let _ = writeln!(out, "  {:>8}  {}", f.op, f.path);
            } else {
                let _ = writeln!(out, "  {:>8}  {}  [{}]", f.op, f.path, tags.join(", "));
            }
        }
        if status.files.len() > 20 {
            let _ = writeln!(
                out,
                "  ... and {} more file(s) (run 'wot st' for full list)",
                status.files.len() - 20
            );
        }
    }

    if !status.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "\nConflicts ({}): run 'wot resolve <path>'",
            status.conflicts.len()
        );
        for c in &status.conflicts {
            let _ = writeln!(out, "  ! {c} (your change: {} vs incoming)", status.current_prefix);
        }
    }

    // Compact stack / main@N graph
    let _ = writeln!(out, "\nStack & main@N:");
    if graph_entries.is_empty() {
        let _ = writeln!(out, "  @ {}  {}", status.current_prefix, title);
        let _ = writeln!(out, "  ◆ main@{}", status.main_seq);
    } else {
        for entry in graph_entries.iter().take(8) {
            let is_cur = entry.change_id == status.current_change_id.to_string();
            let glyph = if is_cur { "@" } else { "○" };
            let short = entry
                .change_id
                .parse::<ChangeId>()
                .map(|c| c.to_k_to_z())
                .unwrap_or_else(|_| entry.change_id.clone())
                .chars()
                .take(status.current_prefix.len().max(4))
                .collect::<String>();
            let desc = if entry.desc.trim().is_empty() {
                "(no description)"
            } else {
                entry.desc.lines().next().unwrap_or("")
            };
            let seq_tag = entry
                .seq
                .map(|s| format!("main@{s} "))
                .unwrap_or_default();
            let _ = writeln!(out, "  {glyph} {short}  {seq_tag}{desc}  (by {})", entry.by);
        }
        let _ = writeln!(out, "  ◆ main@{}", status.main_seq);
    }

    // Check status
    let check_line = check_summary.unwrap_or(if status.connected {
        "checks: run 'wot check' to inspect"
    } else {
        "checks: offline (run 'wot check' when connected)"
    });
    let _ = writeln!(out, "\nChecks: {check_line}");

    // Nearby wot_radar activity
    if status.radar_warnings.is_empty() {
        let _ = writeln!(out, "Radar: no nearby conflicting edits detected");
    } else {
        let _ = writeln!(out, "Radar ({} nearby active):", status.radar_warnings.len());
        for w in status.radar_warnings.iter().take(5) {
            let who = w.get("by").and_then(|v| v.as_str()).unwrap_or("unknown");
            let prefix = w.get("prefix").and_then(|v| v.as_str()).unwrap_or("????");
            let paths = w
                .get("paths")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let _ = writeln!(out, "  ~ {prefix} ({who}): {paths}");
        }
    }

    out
}
