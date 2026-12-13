//! `wot_tui` — Interactive `ratatui 0.30.2` + `crossterm 0.29.0` screens and stateful models
//! for Wot (§8.3, §21.3, §24.2):
//! * `log_graph`: DAG + `main@N` stack graph with `@` / `k..z` IDs and conflict/radar badges
//! * `split`: interactive hunk & file selector dividing a change into two commits/changes
//! * `review`: unified diff viewer with inline `review_comments` thread creation/reply and
//!   one-key approval (enforcing user-session check)
//! * `resolve`: 3-pane / unified conflict resolver with origin labels (`your change:`, `base:`,
//!   `incoming:` — ZERO `"ours"`/`"theirs"`!)

pub mod log_graph;
pub mod resolve;
pub mod review;
pub mod split;

pub use log_graph::{GraphAction, GraphNode, LogGraphState};
pub use resolve::{
    ConflictFileItem, ConflictResolution, ResolveAction, ResolveState, ResolveViewMode,
};
pub use review::{
    ReviewAction, ReviewCommentItem, ReviewDiffLine, ReviewFileDiff, ReviewState, ReviewThread,
};
pub use split::{SplitAction, SplitDiffLine, SplitFileItem, SplitHunk, SplitSelection, SplitState};
