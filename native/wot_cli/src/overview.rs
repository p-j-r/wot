//! Bare `wot` status overview (`overview.rs`, §8.3 item 1).
//!
//! Displays:
//! 1. Current `@` change (`k..z` prefix and title/description)
//! 2. Touched files summary
//! 3. Compact stack and `main@N` graph
//! 4. Check status
//! 5. Nearby `wot_radar` activity

use std::fmt::Write as _;

use wot_workstation::WorkstationStatusReport;

/// Graph entry JSON view returned over `ws_daemon.sock` / `local_mode`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct GraphEntryView {
    pub seq: Option<u64>,
    pub change_id: String,
    pub by: String,
    pub desc: String,
    #[serde(default)]
    pub rev: String,
    #[serde(default)]
    pub change_prefix: String,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub parent_change_ids: Vec<String>,
    #[serde(default)]
    pub is_current: bool,
    #[serde(default)]
    pub has_conflicts: bool,
    #[serde(default)]
    pub unsynced: bool,
    #[serde(default)]
    pub by_name: String,
    #[serde(default)]
    pub by_email: String,
    #[serde(default)]
    pub status: String,
}

/// Render the concise mode badge shared between bare `wot` and `wot st`.
#[must_use]
pub fn format_mode_badge(mode: &str, connected: bool) -> &'static str {
    if connected {
        if mode == "sparse" {
            "sparse, connected"
        } else {
            "connected"
        }
    } else {
        match mode {
            "plain" | "" => "offline/local",
            "sparse" => "sparse, brain offline",
            _ => "local_full, brain offline",
        }
    }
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
    let conn_badge = format_mode_badge(&status.mode, status.connected);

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
        let rendered = format_graph_dag(
            graph_entries,
            Some(&status.current_change_id.to_string()),
            Some(8),
            "  ",
        );
        out.push_str(&rendered);
        let has_current_main = graph_entries
            .iter()
            .take(8)
            .any(|e| e.seq == Some(status.main_seq));
        if !has_current_main {
            let _ = writeln!(out, "  ◆ main@{}", status.main_seq);
        }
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

/// Format change graph entries as a compact Unicode DAG readable within 80 columns.
///
/// Indicators:
/// - `@` current change (`is_current`)
/// - `○` open change
/// - `◆` landed `main@N` revision (`seq.is_some()`)
/// - `×` dropped change (`status == "dropped"`)
/// - `↑` unsynced local change (`unsynced`)
/// - `!` unresolved conflict (`has_conflicts`)
#[must_use]
pub fn format_graph_dag(
    entries: &[GraphEntryView],
    current_change_id: Option<&str>,
    max_rows: Option<usize>,
    indent: &str,
) -> String {
    let mut out = String::new();
    let limit = max_rows.unwrap_or(usize::MAX);
    let shown: Vec<&GraphEntryView> = entries.iter().take(limit).collect();
    if shown.is_empty() {
        return out;
    }

    let mut lanes: Vec<String> = Vec::new();
    for (idx, e) in shown.iter().enumerate() {
        let key = if !e.rev.is_empty() {
            e.rev.clone()
        } else {
            e.change_id.clone()
        };
        let parent_keys: Vec<&str> = if !e.parents.is_empty() {
            e.parents.iter().map(String::as_str).collect()
        } else {
            e.parent_change_ids.iter().map(String::as_str).collect()
        };

        let col = if let Some(pos) = lanes.iter().position(|k| k == &key) {
            pos
        } else {
            lanes.push(key.clone());
            lanes.len() - 1
        };

        let is_cur = e.is_current || current_change_id.is_some_and(|c| c == e.change_id);
        let glyph = if is_cur {
            '@'
        } else if e.status == "dropped" {
            '×'
        } else if e.seq.is_some() {
            '◆'
        } else {
            '○'
        };

        let mut graph_cols = String::new();
        for c in 0..lanes.len() {
            if c == col {
                graph_cols.push(glyph);
            } else {
                graph_cols.push('│');
            }
            if c + 1 < lanes.len() {
                graph_cols.push(' ');
            }
        }

        let id_label = if let Some(s) = e.seq {
            format!("main@{s}")
        } else if !e.change_prefix.is_empty() {
            e.change_prefix.clone()
        } else {
            e.change_id.chars().take(8).collect()
        };

        let mut flags = String::new();
        if e.unsynced {
            flags.push('↑');
        }
        if e.has_conflicts {
            flags.push('!');
        }
        let author = if !e.by_name.is_empty() {
            e.by_name.as_str()
        } else {
            e.by.strip_prefix("user:").unwrap_or(e.by.as_str())
        };
        let desc_line = e
            .desc
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("(no description)");

        let flag_pad = if flags.is_empty() {
            String::new()
        } else {
            format!(" {flags}")
        };
        let full_line = if author.is_empty() {
            format!("{indent}{graph_cols} {id_label}{flag_pad}  {desc_line}")
        } else {
            format!("{indent}{graph_cols} {id_label}{flag_pad} [{author}] {desc_line}")
        };
        let fitted = fit_80_cols(&full_line);
        let _ = writeln!(out, "{fitted}");

        let had_branch_merge = if parent_keys.is_empty() {
            lanes.remove(col);
            false
        } else {
            lanes[col] = parent_keys[0].to_owned();
            let mut forked = false;
            for extra in parent_keys.iter().skip(1) {
                if !lanes.iter().any(|k| k == extra) {
                    lanes.insert(col + 1, (*extra).to_owned());
                    forked = true;
                }
            }
            if forked {
                let mut fork_line = String::new();
                for c in 0..lanes.len() {
                    if c == col {
                        fork_line.push_str("├─╮");
                    } else if c == col + 1 {
                        continue;
                    } else {
                        fork_line.push_str("│ ");
                    }
                }
                let _ = writeln!(out, "{indent}{}", fork_line.trim_end());
            }
            let mut merged_into_first = false;
            let mut i = lanes.len();
            while i > 0 {
                i -= 1;
                if let Some(first) = lanes.iter().position(|k| k == &lanes[i])
                    && first != i
                {
                    if i == first + 1 && !forked {
                        merged_into_first = true;
                    }
                    lanes.remove(i);
                }
            }
            merged_into_first
        };

        if had_branch_merge {
            let mut join_line = String::new();
            for c in 0..lanes.len() {
                if c == 0 {
                    join_line.push_str("├─╯");
                } else {
                    join_line.push_str(" │");
                }
            }
            let _ = writeln!(out, "{indent}{}", join_line.trim_end());
        } else if idx + 1 < shown.len() && !lanes.is_empty() {
            let next_key = if !shown[idx + 1].rev.is_empty() {
                shown[idx + 1].rev.as_str()
            } else {
                shown[idx + 1].change_id.as_str()
            };
            if lanes.iter().any(|k| k == next_key) {
                let rails: String = lanes.iter().map(|_| "│").collect::<Vec<_>>().join(" ");
                let _ = writeln!(out, "{indent}{rails}");
            }
        }
    }

    out
}

fn fit_80_cols(s: &str) -> String {
    const MAX_COLS: usize = 80;
    let count = s.chars().count();
    if count <= MAX_COLS {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(MAX_COLS - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(
        id: &str,
        prefix: &str,
        rev: &str,
        parents: Vec<&str>,
        seq: Option<u64>,
        is_current: bool,
    ) -> GraphEntryView {
        GraphEntryView {
            seq,
            change_id: id.to_owned(),
            by: "user:alice".to_owned(),
            desc: format!("change {prefix}"),
            rev: rev.to_owned(),
            change_prefix: prefix.to_owned(),
            parents: parents.into_iter().map(str::to_owned).collect(),
            parent_change_ids: Vec::new(),
            is_current,
            has_conflicts: false,
            unsynced: false,
            by_name: "Alice".to_owned(),
            by_email: "alice@ex.com".to_owned(),
            status: if seq.is_some() { "landed" } else { "open" }.to_owned(),
        }
    }

    #[test]
    fn format_graph_dag_renders_unicode_rails_markers_and_fits_80_cols() {
        let mut tip = mk_entry("c3", "kwst", "r3", vec!["r1"], None, true);
        tip.unsynced = true;
        tip.has_conflicts = true;
        tip.desc = "a".repeat(120);
        let side = mk_entry("c2", "kmqw", "r2", vec!["r1"], None, false);
        let base = mk_entry("c1", "kprs", "r1", vec![], Some(4), false);

        let rendered = format_graph_dag(&[tip, side, base], Some("c3"), None, "");
        assert!(rendered.contains("@ kwst ↑!"));
        assert!(rendered.contains("○ kmqw"));
        assert!(rendered.contains("├─╯"));
        assert!(rendered.contains("◆ main@4"));
        for line in rendered.lines() {
            assert!(line.chars().count() <= 80, "line exceeded 80 cols: {line}");
        }
    }
}
