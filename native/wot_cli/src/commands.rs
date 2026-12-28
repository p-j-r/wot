//! Complete §21.3 `wot` CLI definition (`clap 4.6`) and command dispatcher.
//!
//! Strictly ZERO git verbs (`clone`/`add`/`checkout`/`stash`) and ZERO `ours`/`theirs` labels.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use wot_model::ChangeId;
use wot_proto::{
    MachineCapability, ObjectId, WebLoginMintResp, WireErrorCode, WireOp, WireVerdict, WsCmdAction,
};
use wot_tui::{
    ConflictFileItem, ConflictResolution, GraphAction, GraphNode, LogGraphState, ResolveAction,
    ResolveState, ReviewAction, ReviewCommentItem, ReviewDiffLine, ReviewFileDiff, ReviewState,
    ReviewThread, SplitAction, SplitFileItem, SplitSelection, SplitState,
};
use wot_workstation::local_ops::{LocalRestoreOutcome, UndoRedoDryRunReport};
use wot_workstation::ws_sync::open_workspace;
use wot_workstation::{
    BundleCreateReport, BundleImportReport, OpenWorkspaceMode, OpenWorkspaceReport,
    OpenWorkspaceRequest, RecoverApplyReport, RecoverCandidate, RemoteBrain, SyncDryRunReport,
    SyncReport, TlsBrainClient, WorkstationConfig, WorkstationDaemon, WorkstationStatusReport,
};
use wot_cache_mount::cow::{ClonePolicy, SymlinkMode};

use crate::auth::{
    build_unified_auth_json, call_brain_json_op, call_brain_op, ensure_not_agent_token,
    load_stored_session, login, logout,
};
use crate::completions::{CompletionShell, write_completions};
use crate::daemon_client::{DaemonArgs, DaemonClient, run_daemon_server};
use crate::editor::{edit_description_in_editor, read_resolution_file, resolve_merge_tool, run_external_merge_tool};
use crate::local_mode::{
    init_plain_workspace, plain_brain_unreachable_err, plain_config_for_workspace,
    register_plain_workspace, run_plain_ws_cmd,
};
use crate::manpages::generate_manpages;
use crate::overview::{GraphEntryView, format_graph_dag, format_mode_badge, format_overview};
use crate::prompt::{format_prompt_line, read_prompt_for_cli, run_prompt};
use std::io::Write as _;
use crate::schema::{ApiSchemaTopic, CommandAudience, GuideTopic, SchemaCategory, build_api_schema_json, build_grouped_help_template, build_schema_json, render_guide};
use crate::{
    CliError, PersistedWorkspaceEntry, WorkspaceMarker, WorkspaceMarkerMode,
    apply_git_identity_fallback, build_caller_session, find_workspace_root,
    load_workspace_registry, load_workstation_config, upsert_workspace_registry,
    write_workspace_marker,
};

/// Wot — Distributed, content-addressed, local-first version control (§21.3).
#[derive(Debug, Parser)]
#[command(
    name = "wot",
    version,
    about = "Wot version control CLI (local-first workspaces, stacks, reviews, and landing)",
    long_about = None
)]
pub struct Cli {
    /// Path to workstation.toml configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Workspace directory or workspace ID override.
    #[arg(long, global = true, value_name = "WS")]
    pub ws: Option<String>,

    /// Repository ID override.
    #[arg(long, global = true, value_name = "REPO")]
    pub repo: Option<String>,

    /// Run in standalone local mode under .wot-ws/ without a remote brain.
    #[arg(long, global = true)]
    pub plain: bool,

    /// Emit structured JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Comma-separated field mask to project JSON output objects or list rows.
    #[arg(long, global = true, value_name = "MASK")]
    pub fields: Option<String>,

    /// Omit preserved envelope metadata when projecting JSON with --fields.
    #[arg(long, global = true)]
    pub raw_fields: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level `wot` subcommands (§21.3).
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage user sign-in and hardware-key sessions.
    Auth(AuthCmd),

    /// Open a workspace checkout for a repository.
    Open(OpenArgs),

    /// Start a new change stacked on a target revision.
    Start(StartArgs),

    /// Switch the working copy to another change.
    Switch(SwitchArgs),

    /// Show changed files, conflicts, and radar warnings in `@`.
    St,

    /// Show unified diffs for a change.
    Diff(DiffArgs),

    /// Show compact change-stack and `main@N` revision graph.
    #[command(visible_alias = "log")]
    Graph(GraphArgs),

    /// Edit or set the description of a change.
    Desc(DescArgs),

    /// Split a change into two stacked changes (interactive picker or paths).
    Split(SplitArgs),

    /// Fold one change into another.
    Fold(FoldArgs),

    /// Move a change onto another revision.
    Move(MoveArgs),

    /// Drop an unsynced local change.
    Drop(DropArgs),

    /// Resolve conflicted paths using origin labels (`your change:` / `base:` / `incoming:`).
    Resolve(ResolveArgs),

    /// Undo the previous workspace operation.
    Undo(UndoArgs),

    /// Redo the previously undone workspace operation.
    Redo(RedoArgs),

    /// List or restore superseded or orphaned local change revisions.
    Recover(RecoverArgs),

    /// Show workspace operation history or restore a past state.
    History(HistoryArgs),

    /// Revert a file or individual diff hunk in `@` back to its parent revision.
    Revert(RevertArgs),

    /// Manage non-destructive named working-tree checkpoints.
    Checkpoint(CheckpointCmd),

    /// Sync local changes with the central brain.
    Sync(SyncArgs),

    /// Build a revision on the build cluster.
    Build(BuildArgs),

    /// Run ratified checks for a change.
    Check(CheckArgs),

    /// Submit a change (or stack) to the landing train.
    Submit(SubmitArgs),

    /// Review a change with inline threads and approval.
    Review(ReviewArgs),

    /// Add a review comment on a change or specific file line.
    Comment(CommentArgs),

    /// Manage repository issues linked to changes.
    Issue(IssueCmd),

    /// Manage Q&A, RFC, and general discussion threads.
    Discuss(DiscussCmd),

    /// Upload, inspect, or download CAS attachments.
    Attach(AttachCmd),

    /// Manage exported git-visible names for changes.
    ExportName(ExportNameCmd),

    /// Hand off a change to another user or agent principal.
    Handoff(HandoffArgs),

    /// Inspect a workspace snapshot, architecture map (`map` / `--map`), or blast radius (`impact` / `--impact`).
    Inspect(InspectArgs),

    /// Show line-by-line revision and author attribution for a file.
    Blame(BlameArgs),

    /// Search ACL-visible code with trigram index and `@` overlay (exits 0 on empty).
    Search(SearchArgs),

    /// Query or ingest SCIP/structural symbols across files and `@`.
    Symbols(SymbolsArgs),

    /// Create or import offline `GRVBNDL1` bundles.
    Bundle(BundleCmd),

    /// Record an approval or rejection verdict on a change revision.
    Approve(ApproveArgs),

    /// Brain-owner and administrator operations (`machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git`).
    Admin(AdminCmd),

    /// Manage quarantined flaky checks (owner action).
    #[command(hide = true)]
    Flaky(FlakyCmd),

    /// Pin objects for a goal so garbage collection retains them.
    Pin(PinArgs),

    /// Unpin objects for a goal.
    Unpin(UnpinArgs),

    /// Manage release branches (owner action).
    #[command(hide = true)]
    Release(ReleaseCmd),

    /// Bridge import/export operations with external git remotes (owner action).
    #[command(hide = true)]
    Git(GitBridgeCmd),

    /// Physically purge a blob across brain and workstations (root owner only).
    #[command(hide = true)]
    Purge(PurgeArgs),

    /// Manage external S3 media key-encryption keyfile and re-wrap stored DEKs (owner only).
    #[command(hide = true)]
    Kek(KekCmd),

    /// Pair, revoke, or list compute machines (brain owner only).
    #[command(hide = true)]
    Machine(MachineCmd),

    /// Add, update key, or disable users (brain owner only).
    #[command(hide = true)]
    User(UserCmd),

    /// Create a narrowed delegation session token.
    Token(TokenCmd),

    /// Show overlapping active edits from `wot_radar`.
    Radar(RadarArgs),

    /// Watch workspace changes and update prompt status.
    Watch(WatchArgs),

    /// Verify repository and object-store integrity (connectivity, hashes, ref logs, and schemas).
    Verify(VerifyArgs),

    /// Print compact shell prompt status (`<= 5 ms`).
    Prompt(PromptArgs),

    /// Generate shell completions (`bash`, `zsh`, `fish`, `powershell`).
    Completions(CompletionsArgs),

    /// Generate roff manpages.
    Manpages(ManpagesArgs),

    /// Emit machine-readable CLI capability schema and workspace discovery (JSON).
    Schema(SchemaArgs),

    /// Print human and AI-agent onboarding guide for Wot.
    Guide(GuideArgs),

    /// Internal workstation daemon (`ws_daemon.sock` + `scm.sock`).
    #[command(name = "_daemon", hide = true)]
    Daemon(DaemonArgs),
}

/// Build the top-level `clap::Command` with grouped category help layout.
#[must_use]
pub fn cli_command() -> clap::Command {
    Cli::command().help_template(build_grouped_help_template())
}

#[derive(Debug, Args)]
pub struct AuthCmd {
    #[command(subcommand)]
    pub sub: AuthSub,
}

#[derive(Debug, Subcommand)]
pub enum AuthSub {
    /// Sign in with an SSH Ed25519 key or `sk-` FIDO2 hardware key.
    Login {
        #[arg(long, value_name = "PATH")]
        ssh_key: Option<PathBuf>,
        #[arg(long, value_name = "USER")]
        user: Option<String>,
        #[arg(long, value_name = "ADDR")]
        brain: Option<String>,
    },
    /// Show current user authentication status.
    Status,
    /// Clear the saved local session token.
    Logout,
    /// Mint a one-time 60-second code to sign in to the Wot Web UI.
    Web {
        /// Optional Wot Web Forge origin URL (e.g. https://wot.example.com) to display the sign-in URL.
        #[arg(long, value_name = "URL")]
        origin: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct OpenArgs {
    /// Repository ID or path to open (falls back to global `--repo` when omitted).
    pub repo: Option<String>,
    /// Target directory (defaults to `./<repo>`).
    pub dir: Option<PathBuf>,
    /// Materialize the full tree locally (`--local-full`).
    #[arg(long, conflicts_with = "sparse")]
    pub local_full: bool,
    /// Materialize only selected sparse prefixes (`--sparse`).
    #[arg(long, conflicts_with = "local_full")]
    pub sparse: bool,
    /// Sparse path prefixes when using `--sparse`.
    #[arg(short = 'p', long = "paths", alias = "path", value_name = "PATH")]
    pub sparse_paths: Vec<String>,
}

#[derive(Debug, Args)]
pub struct StartArgs {
    /// Optional base revset (defaults to `@`).
    pub revset: Option<String>,
    /// Optional base revset flag alias (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Initial change description.
    #[arg(short = 'm', long = "message", value_name = "MSG")]
    pub message: Option<String>,
}

#[derive(Debug, Args)]
pub struct SwitchArgs {
    /// Target change (`k..z` prefix, UUID, or revset).
    #[arg(value_name = "REVSET", required_unless_present = "rev")]
    pub revset: Option<String>,
    /// Target change flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Target change or revset flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Filter diff to specific paths.
    #[arg(short = 'p', long = "path", value_name = "PATH")]
    pub paths: Vec<String>,
    /// Show per-file insertion/deletion summary instead of full unified patch.
    #[arg(long)]
    pub stat: bool,
}

#[derive(Debug, Args)]
pub struct GraphArgs {
    /// Optional positional revset filter (defaults to `mine() | main`).
    pub pos_revset: Option<String>,
    /// Revset filter (defaults to `mine() | main`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "pos_revset")]
    pub revset: Option<String>,
    /// Launch interactive DAG / stack TUI (`wot graph --tui`).
    #[arg(long)]
    pub tui: bool,
}

#[derive(Debug, Args)]
pub struct DescArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Target change or revset flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// New description message (opens `$EDITOR` when omitted).
    #[arg(short = 'm', long = "message", value_name = "MSG")]
    pub message: Option<String>,
}

#[derive(Debug, Args)]
pub struct SplitArgs {
    /// Launch interactive hunk/file picker.
    #[arg(short = 'i', long = "interactive", conflicts_with = "paths")]
    pub interactive: bool,
    /// Paths to split into the first (parent) change.
    #[arg(value_name = "PATHS")]
    pub paths: Vec<String>,
    /// Preview the split without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
    /// Target change revset (defaults to `@`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
    pub revset: Option<String>,
    /// Description for the split-out (first) change (defaults to empty instead of copying).
    #[arg(short = 'm', long = "first-message", alias = "message", value_name = "MSG")]
    pub first_message: Option<String>,
    /// Description for the remaining (second) change (keeps original description when omitted).
    #[arg(long = "second-message", value_name = "MSG")]
    pub second_message: Option<String>,
}

#[derive(Debug, Args)]
pub struct FoldArgs {
    /// Source change to fold (defaults to `@`).
    #[arg(long, value_name = "REVSET")]
    pub from: Option<String>,
    /// Destination change to fold into (defaults to `@-`).
    #[arg(long, value_name = "REVSET")]
    pub into: Option<String>,
    /// Preview the fold without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct MoveArgs {
    /// Change to move.
    #[arg(value_name = "REVSET", required_unless_present = "rev")]
    pub revset: Option<String>,
    /// Change to move flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Destination parent revision (`--onto`).
    #[arg(long, value_name = "REVSET")]
    pub onto: String,
    /// Preview the move without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct DropArgs {
    /// Change to drop.
    #[arg(value_name = "REVSET", required_unless_present = "rev")]
    pub revset: Option<String>,
    /// Change to drop flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Force dropping a synced change locally while the brain is offline.
    #[arg(long = "force-local")]
    pub force_local: bool,
    /// Preview dropping without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct UndoArgs {
    /// Preview the undo operation without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RedoArgs {
    /// Preview the redo operation without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RecoverArgs {
    /// List superseded or unreachable local revisions available for recovery.
    #[arg(long)]
    pub list: bool,
    /// Target revision (`blake3:...` or hex prefix) or `k..z` change prefix to recover.
    #[arg(value_name = "REV")]
    pub rev: Option<String>,
    /// Target revision flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REV", conflicts_with = "rev")]
    pub rev_flag: Option<String>,
    /// Preview recovery without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ResolveArgs {
    /// Conflicted path to resolve (launches TUI for all conflicts when omitted).
    pub path: Option<String>,
    /// Keep the content from your change.
    #[arg(long, group = "choice")]
    pub keep_mine: bool,
    /// Keep the content from the incoming revision.
    #[arg(long, group = "choice")]
    pub keep_incoming: bool,
    /// Keep the content from the common base revision.
    #[arg(long, group = "choice")]
    pub keep_base: bool,
    /// Keep content from both sides concatenated in origin order.
    #[arg(long = "keep-both", group = "choice")]
    pub keep_both: bool,
    /// Use the exact bytes from a local file as the resolution.
    #[arg(long, value_name = "PATH", group = "choice")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Restore workspace state at the given operation ID (or prefix).
    #[arg(long, value_name = "OP_ID")]
    pub restore: Option<String>,
    /// Preview history restoration without mutating any state (requires `--restore`).
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RevertArgs {
    /// File path in `@` to revert back to its parent revision.
    pub path: String,
    /// Revert only the specified 0-based diff hunk index (`0..N`).
    #[arg(long, value_name = "IDX", conflicts_with = "all")]
    pub hunk: Option<usize>,
    /// Revert the entire file back to `@`'s parent revision (default when `--hunk` is omitted).
    #[arg(long, conflicts_with = "hunk")]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct BlameArgs {
    /// Repository-relative file path to blame.
    pub path: String,
    /// Target revision or revset (defaults to `@`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
    pub rev: Option<String>,
    /// 1-based starting line number (inclusive).
    #[arg(long = "start-line", value_name = "N")]
    pub start_line: Option<u32>,
    /// 1-based ending line number (inclusive).
    #[arg(long = "end-line", value_name = "M")]
    pub end_line: Option<u32>,
}

#[derive(Debug, Args)]
pub struct CheckpointCmd {
    #[command(subcommand)]
    pub sub: CheckpointSub,
}

#[derive(Debug, Subcommand)]
pub enum CheckpointSub {
    /// Save the current live working copy as a named checkpoint (without mutating `@`).
    Create {
        /// Checkpoint name (e.g. `session-1/turn-1`).
        name: String,
        /// Optional description of the checkpoint.
        #[arg(short = 'm', long = "desc", alias = "message", value_name = "TEXT")]
        desc: Option<String>,
        /// Overwrite an existing checkpoint with the same name.
        #[arg(long)]
        force: bool,
    },
    /// List stored checkpoints.
    List {
        /// Optional name/namespace prefix filter.
        #[arg(long, value_name = "PREFIX")]
        prefix: Option<String>,
    },
    /// Inspect files (and optional diff vs live workspace) in a checkpoint.
    Show {
        /// Checkpoint name.
        name: String,
        /// Show path differences against the current live working copy.
        #[arg(long)]
        diff: bool,
    },
    /// Restore working-tree files from a named checkpoint without altering `@` or history.
    Restore {
        /// Checkpoint name.
        name: String,
        /// Preview restored/deleted files without touching disk.
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete a stored checkpoint.
    Delete {
        /// Checkpoint name.
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Rebase unsynced local changes onto `main@tip` (default unless `--no-rebase` is set).
    #[arg(long, conflicts_with = "no_rebase")]
    pub rebase: bool,
    /// Sync without rebasing unsynced local changes onto `main@tip`.
    #[arg(long, conflicts_with = "rebase")]
    pub no_rebase: bool,
    /// Preview sync updates without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct BuildArgs {
    /// Optional positional revision or revset (defaults to `@`).
    pub pos_revset: Option<String>,
    /// Target revision or revset (defaults to `@`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "pos_revset")]
    pub rev: Option<String>,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Target change or revset flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Run only checks affected by the change's modified inputs.
    #[arg(long)]
    pub affected: bool,
    /// Preview affected packages and checks without executing builds.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct SubmitArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Target change or revset flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Submit the entire open ancestor stack together.
    #[arg(long)]
    pub stack: bool,
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// Change or revset to review (defaults to `@`).
    pub revset: Option<String>,
    /// Target change or revset flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Print non-interactive summary instead of opening the TUI.
    #[arg(long)]
    pub summary: bool,
}

#[derive(Debug, Args)]
pub struct CommentArgs {
    /// Target change or revset.
    #[arg(value_name = "REVSET", required_unless_present = "rev")]
    pub revset: Option<String>,
    /// Target change or revset flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Comment body.
    #[arg(short = 'm', long = "message", value_name = "MSG")]
    pub message: String,
    /// Optional file path for an inline comment.
    #[arg(long, value_name = "PATH")]
    pub path: Option<String>,
    /// Optional 1-based line number for an inline comment.
    #[arg(long, value_name = "LINE")]
    pub line: Option<u32>,
    /// Optional existing thread UUID to reply to.
    #[arg(long, value_name = "THREAD_ID")]
    pub thread: Option<String>,
    /// Local file(s) to stage and attach to this review comment.
    #[arg(long = "attach", value_name = "PATH")]
    pub attach: Vec<PathBuf>,
    /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
    #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
    pub upload_ids: Vec<String>,
}

#[derive(Debug, Args)]
pub struct IssueCmd {
    #[command(subcommand)]
    pub sub: IssueSub,
}

#[derive(Debug, Subcommand)]
pub enum IssueSub {
    /// List repository issues.
    List {
        /// Status filter (`open`, `closed`, `all`).
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Maximum rows to return.
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
    /// View one issue thread and its posts.
    View {
        /// Issue number (`#N`).
        num: u64,
    },
    /// Create a new issue.
    Create {
        /// Issue title.
        #[arg(short = 't', long, value_name = "TITLE")]
        title: String,
        /// Issue Markdown body.
        #[arg(short = 'b', long = "body", alias = "message", short_alias = 'm', default_value = "", value_name = "TEXT")]
        body: String,
        /// Label to apply (repeatable).
        #[arg(short = 'l', long = "label", value_name = "LABEL")]
        labels: Vec<String>,
        /// Assignee user ID (repeatable).
        #[arg(short = 'a', long = "assignee", value_name = "USER")]
        assignees: Vec<String>,
        /// Optional path prefix scope for ACL inheritance.
        #[arg(long = "path-scope", value_name = "PATH")]
        path_scope: Option<String>,
        /// Local file(s) to upload and attach cleanly.
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<PathBuf>,
        /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
        #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
        upload_ids: Vec<String>,
    },
    /// Edit an existing issue title, body, labels, or assignees.
    Edit {
        /// Issue number (`#N`).
        num: u64,
        /// Updated title.
        #[arg(short = 't', long, value_name = "TITLE")]
        title: Option<String>,
        /// Updated Markdown body.
        #[arg(short = 'b', long = "body", alias = "message", short_alias = 'm', value_name = "TEXT")]
        body: Option<String>,
        /// Replace labels list (repeatable; empty string clears when omitted).
        #[arg(short = 'l', long = "label", value_name = "LABEL")]
        labels: Option<Vec<String>>,
        /// Replace assignees list (repeatable).
        #[arg(short = 'a', long = "assignee", value_name = "USER")]
        assignees: Option<Vec<String>>,
        /// Local file(s) to upload and attach to this issue.
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<PathBuf>,
        /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
        #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
        upload_ids: Vec<String>,
    },
    /// Comment on an issue.
    Comment {
        /// Issue number (`#N`).
        num: u64,
        /// Comment Markdown body.
        #[arg(short = 'm', long = "message", alias = "body", short_alias = 'b', value_name = "TEXT")]
        body: String,
        /// Optional parent post sequence number to reply to.
        #[arg(long = "reply-to", value_name = "SEQ")]
        reply_to: Option<u32>,
        /// Local file(s) to upload and attach cleanly.
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<PathBuf>,
        /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
        #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
        upload_ids: Vec<String>,
    },
    /// Link or unlink a change (`resolves` or `references`) to/from an issue.
    Link {
        /// Issue number (`#N`).
        num: u64,
        /// Target change (`revset`, `k..z` prefix, or Change UUID).
        change: String,
        /// Link kind (`resolves` or `references`).
        #[arg(long, default_value = "resolves", value_name = "KIND")]
        kind: String,
        /// Remove the link instead of adding it.
        #[arg(long)]
        unlink: bool,
    },
    /// Close an issue with an optional structured close reason.
    Close {
        /// Issue number (`#N`).
        num: u64,
        /// Close reason (`completed`, `wontfix`, `duplicate`, etc.).
        #[arg(short = 'm', long, value_name = "REASON")]
        reason: Option<String>,
    },
    /// Reopen a closed issue.
    Reopen {
        /// Issue number (`#N`).
        num: u64,
    },
}

#[derive(Debug, Args)]
pub struct DiscussCmd {
    #[command(subcommand)]
    pub sub: DiscussSub,
}

#[derive(Debug, Subcommand)]
pub enum DiscussSub {
    /// List repository discussions.
    List {
        /// Status filter (`open`, `closed`, `all`).
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Maximum rows to return.
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
    /// View one discussion thread and its replies.
    View {
        /// Discussion number (`#N`).
        num: u64,
    },
    /// Start a new discussion (`general`, `qa`, or `rfc`).
    Create {
        /// Discussion title.
        #[arg(short = 't', long, value_name = "TITLE")]
        title: String,
        /// Discussion Markdown body.
        #[arg(short = 'b', long = "body", alias = "message", short_alias = 'm', default_value = "", value_name = "TEXT")]
        body: String,
        /// Discussion category (`general`, `qa`, `rfc`).
        #[arg(short = 'c', long, default_value = "general", value_name = "CATEGORY")]
        category: String,
        /// Optional path prefix scope for ACL inheritance.
        #[arg(long = "path-scope", value_name = "PATH")]
        path_scope: Option<String>,
        /// Local file(s) to upload and attach cleanly.
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<PathBuf>,
        /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
        #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
        upload_ids: Vec<String>,
    },
    /// Edit an existing discussion title or body.
    Edit {
        /// Discussion number (`#N`).
        num: u64,
        /// Updated title.
        #[arg(short = 't', long, value_name = "TITLE")]
        title: Option<String>,
        /// Updated Markdown body.
        #[arg(short = 'b', long = "body", alias = "message", short_alias = 'm', value_name = "TEXT")]
        body: Option<String>,
        /// Local file(s) to upload and attach to this discussion.
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<PathBuf>,
        /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
        #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
        upload_ids: Vec<String>,
    },
    /// Reply in a discussion thread.
    #[command(visible_alias = "reply")]
    Comment {
        /// Discussion number (`#N`).
        num: u64,
        /// Reply Markdown body.
        #[arg(short = 'm', long = "message", alias = "body", short_alias = 'b', value_name = "TEXT")]
        body: String,
        /// Optional parent post sequence number to reply to.
        #[arg(long = "reply-to", value_name = "SEQ")]
        reply_to: Option<u32>,
        /// Local file(s) to upload and attach cleanly.
        #[arg(long = "attach", value_name = "PATH")]
        attach: Vec<PathBuf>,
        /// Pre-staged attachment upload ID(s) from `wot attach upload` (repeatable).
        #[arg(long = "upload-id", value_name = "UPLOAD_ID")]
        upload_ids: Vec<String>,
    },
    /// Mark a reply post sequence as the accepted Q&A answer.
    #[command(name = "accept-answer")]
    AcceptAnswer {
        /// Discussion number (`#N`).
        num: u64,
        /// Post sequence number to accept.
        post_seq: u32,
    },
    /// Promote a discussion thread into an actionable issue.
    Promote {
        /// Discussion number (`#N`).
        num: u64,
    },
    /// Lock or unlock a discussion thread against further posts.
    Lock {
        /// Discussion number (`#N`).
        num: u64,
        /// Unlock instead of locking.
        #[arg(long)]
        unlock: bool,
    },
}

#[derive(Debug, Args)]
pub struct AttachCmd {
    #[command(subcommand)]
    pub sub: AttachSub,
}

#[derive(Debug, Subcommand)]
pub enum AttachSub {
    /// Upload a local file as a single-use staged attachment (`upload_id` + `attachment_id`).
    Upload {
        /// Path to local file to upload.
        file: PathBuf,
        /// Override uploaded filename (defaults to file basename).
        #[arg(long, value_name = "NAME")]
        filename: Option<String>,
    },
    /// Fetch attachment metadata (`purged`, `byte_len`, `filename`, `content_type`).
    Info {
        /// Attachment ID.
        attachment_id: String,
    },
    /// Download an attachment via ACL-checked CAS streaming (`-o -` writes stdout).
    Download {
        /// Attachment ID.
        attachment_id: String,
        /// Output file path (use `-` for stdout; defaults to attachment filename in cwd).
        #[arg(short = 'o', long = "out", value_name = "PATH")]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct KekCmd {
    #[command(subcommand)]
    pub sub: KekSub,
}

#[derive(Debug, Subcommand)]
pub enum KekSub {
    /// Initialize a new 0600 sealed KEK file containing KEK[1] (works offline).
    Init {
        /// Destination KEK keyfile path.
        #[arg(long, value_name = "PATH", default_value = "/etc/wotd/media.kek")]
        path: PathBuf,
        /// Overwrite an existing KEK keyfile if present.
        #[arg(long)]
        force: bool,
    },
    /// Rotate to a fresh active KEK version while retaining older versions for unwrap (works offline).
    Rotate {
        /// KEK keyfile path.
        #[arg(long, value_name = "PATH", default_value = "/etc/wotd/media.kek")]
        path: PathBuf,
    },
    /// Re-wrap stored S3 attachment DEKs under the active KEK without re-uploading S3 objects.
    Rewrap {
        /// KEK keyfile path.
        #[arg(long, value_name = "PATH", default_value = "/etc/wotd/media.kek")]
        path: PathBuf,
        /// Only re-wrap records currently wrapped under this older KEK ID.
        #[arg(long = "old-kek-id", value_name = "ID")]
        old_kek_id: Option<u32>,
    },
}

#[derive(Debug, Args)]
pub struct ExportNameCmd {
    #[command(subcommand)]
    pub sub: ExportNameSub,
}

#[derive(Debug, Subcommand)]
pub enum ExportNameSub {
    /// Bind an export name to a change.
    Set {
        name: String,
        #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
        revset: Option<String>,
    },
    /// List export names for the current repository.
    List,
    /// Delete an export name.
    Delete { name: String },
}

#[derive(Debug, Args)]
pub struct HandoffArgs {
    /// Change to hand off.
    #[arg(value_name = "REVSET", required_unless_present = "rev")]
    pub revset: Option<String>,
    /// Change to hand off flag (`-r`/`--rev`/`--revset`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
    pub rev: Option<String>,
    /// Target user or agent principal.
    #[arg(long, value_name = "PRINCIPAL")]
    pub to: String,
    /// Optional handoff note.
    #[arg(short = 'm', long = "message", value_name = "NOTE")]
    pub note: Option<String>,
}

#[derive(Debug, Args)]
#[command(subcommand_precedence_over_arg = true)]
pub struct InspectArgs {
    #[command(subcommand)]
    pub sub: Option<Box<InspectSub>>,
    /// Workspace ID to inspect read-only (defaults to current workspace).
    pub ws_id: Option<String>,
    /// Show repository architecture map (backwards-compatible alias for `wot inspect map`).
    #[arg(long, conflicts_with = "impact")]
    pub map: bool,
    /// Show blast-radius or shortest-path impact analysis (backwards-compatible alias for `wot inspect impact`).
    #[arg(long, conflicts_with = "map")]
    pub impact: bool,
    /// Filter map or impact analysis to paths or globs (repeatable).
    #[arg(short = 'p', long = "path", value_name = "PATH")]
    pub paths: Vec<String>,
    /// Target symbol(s) for impact analysis (repeatable).
    #[arg(short = 's', long = "symbol", value_name = "SYM")]
    pub symbols: Vec<String>,
    /// Start target for shortest-path impact query (requires --to).
    #[arg(long, value_name = "TARGET")]
    pub from: Option<String>,
    /// Destination target for shortest-path impact query (requires --from).
    #[arg(long, value_name = "TARGET")]
    pub to: Option<String>,
    /// Impact traversal direction (`callers`, `callees`, or `both`).
    #[arg(long, value_name = "DIR")]
    pub direction: Option<String>,
    /// Maximum traversal depth (`1..=6`).
    #[arg(long, value_name = "N")]
    pub depth: Option<u8>,
    /// Map detail level (`brief`, `standard`, or `full`).
    #[arg(long, value_name = "DETAIL")]
    pub detail: Option<String>,
    /// Maximum nodes to return in impact results.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Pagination cursor from a previous truncated response.
    #[arg(long, value_name = "CURSOR")]
    pub cursor: Option<String>,
    /// Approximate token budget for map or impact responses.
    #[arg(long = "budget-tokens", value_name = "N")]
    pub budget_tokens: Option<usize>,
    /// Compare architecture map against another revision or revset.
    #[arg(long, value_name = "REVSET")]
    pub compare: Option<String>,
    /// Refresh cached map index data before returning.
    #[arg(long)]
    pub refresh: bool,
    /// Include lower-confidence heuristic edges in impact traversal.
    #[arg(long = "include-heuristic")]
    pub include_heuristic: bool,
    /// Allow a cold full-tree index pass during impact traversal.
    #[arg(long = "cold-index")]
    pub cold_index: bool,
    /// Target revision or revset (defaults to `@`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
    pub rev: Option<String>,
    /// Allow querying mounted paths locally when a sparse workspace is offline.
    #[arg(long)]
    pub local_sparse: bool,
}

#[derive(Debug, Subcommand)]
pub enum InspectSub {
    /// Inspect a local or remote workspace snapshot read-only.
    Ws {
        /// Workspace ID to inspect read-only (defaults to current workspace).
        ws_id: Option<String>,
    },
    /// Show repository architecture map (packages, directories, hubs, owners, checks).
    Map {
        /// Filter map to paths or globs (repeatable).
        #[arg(short = 'p', long = "path", value_name = "PATH")]
        paths: Vec<String>,
        /// Maximum traversal depth (`1..=6`).
        #[arg(long, value_name = "N")]
        depth: Option<u8>,
        /// Map detail level (`brief`, `standard`, or `full`).
        #[arg(long, value_name = "DETAIL")]
        detail: Option<String>,
        /// Approximate token budget for map response.
        #[arg(long = "budget-tokens", value_name = "N")]
        budget_tokens: Option<usize>,
        /// Compare architecture map against another revision or revset.
        #[arg(long, value_name = "REVSET")]
        compare: Option<String>,
        /// Refresh cached map index data before returning.
        #[arg(long)]
        refresh: bool,
        /// Target revision or revset (defaults to `@`).
        #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
        rev: Option<String>,
        /// Allow querying mounted paths locally when a sparse workspace is offline.
        #[arg(long)]
        local_sparse: bool,
    },
    /// Show blast-radius or shortest-path impact analysis.
    Impact {
        /// Filter impact analysis to paths or globs (repeatable).
        #[arg(short = 'p', long = "path", value_name = "PATH")]
        paths: Vec<String>,
        /// Target symbol(s) for impact analysis (repeatable).
        #[arg(short = 's', long = "symbol", value_name = "SYM")]
        symbols: Vec<String>,
        /// Start target for shortest-path impact query (requires --to).
        #[arg(long, value_name = "TARGET")]
        from: Option<String>,
        /// Destination target for shortest-path impact query (requires --from).
        #[arg(long, value_name = "TARGET")]
        to: Option<String>,
        /// Impact traversal direction (`callers`, `callees`, or `both`).
        #[arg(long, value_name = "DIR")]
        direction: Option<String>,
        /// Maximum traversal depth (`1..=6`).
        #[arg(long, value_name = "N")]
        depth: Option<u8>,
        /// Maximum nodes to return in impact results.
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
        /// Pagination cursor from a previous truncated response.
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,
        /// Approximate token budget for impact response.
        #[arg(long = "budget-tokens", value_name = "N")]
        budget_tokens: Option<usize>,
        /// Include lower-confidence heuristic edges in impact traversal.
        #[arg(long = "include-heuristic")]
        include_heuristic: bool,
        /// Allow a cold full-tree index pass during impact traversal.
        #[arg(long = "cold-index")]
        cold_index: bool,
        /// Target revision or revset (defaults to `@`).
        #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
        rev: Option<String>,
        /// Allow querying mounted paths locally when a sparse workspace is offline.
        #[arg(long)]
        local_sparse: bool,
    },
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Regex pattern (or literal string with -F/--fixed-strings).
    pub pattern: String,
    /// Treat pattern as a fixed literal string rather than a regex.
    #[arg(short = 'F', long = "fixed-strings")]
    pub fixed_strings: bool,
    /// Filter search to paths or globs (repeatable).
    #[arg(short = 'p', long = "path", value_name = "GLOB")]
    pub paths: Vec<String>,
    /// Maximum number of matching lines to return.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Pagination cursor from a previous truncated response.
    #[arg(long, value_name = "CURSOR")]
    pub cursor: Option<String>,
    /// Target revision or revset (defaults to `@`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
    pub rev: Option<String>,
    /// Allow querying mounted paths locally when a sparse workspace is offline.
    #[arg(long)]
    pub local_sparse: bool,
}

#[derive(Debug, Args)]
#[command(subcommand_precedence_over_arg = true)]
pub struct SymbolsArgs {
    #[command(subcommand)]
    pub sub: Option<SymbolsSub>,
    /// Symbol name or prefix to query (optional with `ingest` / `--ingest`, `--prefix`, `--kind`, or `--path`).
    pub query: Option<String>,
    /// Match symbol names by prefix instead of exact match.
    #[arg(long)]
    pub prefix: bool,
    /// Filter symbols by kind (e.g. function, struct, class, method, trait, module).
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,
    /// Filter symbol occurrences by role (`def`, `ref`, or `all`).
    #[arg(long, value_name = "ROLE")]
    pub role: Option<String>,
    /// Filter symbols to paths or globs (repeatable).
    #[arg(short = 'p', long = "path", value_name = "GLOB")]
    pub paths: Vec<String>,
    /// Maximum number of symbols to return.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Pagination cursor from a previous truncated response.
    #[arg(long, value_name = "CURSOR")]
    pub cursor: Option<String>,
    /// Ingest a compiler-generated `.scip` file onto the target revision (conflicts with query flags).
    #[arg(
        long,
        value_name = "SCIP_PATH",
        conflicts_with_all = ["query", "prefix", "kind", "role", "paths", "limit", "cursor"]
    )]
    pub ingest: Option<PathBuf>,
    /// Target revision or revset (defaults to `@`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
    pub rev: Option<String>,
    /// Allow querying mounted paths locally when a sparse workspace is offline.
    #[arg(long)]
    pub local_sparse: bool,
}

#[derive(Debug, Subcommand)]
pub enum SymbolsSub {
    /// Ingest a compiler-generated `.scip` file onto the target revision.
    Ingest {
        /// Path to the `.scip` protobuf index file.
        scip_path: PathBuf,
        /// Target revision or revset (defaults to `@`).
        #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET")]
        rev: Option<String>,
        /// Allow ingesting into mounted paths locally when a sparse workspace is offline.
        #[arg(long)]
        local_sparse: bool,
    },
}

#[derive(Debug, Args)]
pub struct BundleCmd {
    #[command(subcommand)]
    pub sub: BundleSub,
}

#[derive(Debug, Subcommand)]
pub enum BundleSub {
    /// Export a revset into a `GRVBNDL1` bundle file.
    Create {
        /// Change or revset to export (defaults to `@` if `-r` is also omitted).
        #[arg(value_name = "REVSET")]
        revset: Option<String>,
        /// Target revset flag (`-r`/`--rev`/`--revset`).
        #[arg(short = 'r', long = "rev", alias = "revset", value_name = "REVSET", conflicts_with = "revset")]
        rev: Option<String>,
        /// Omit ancestor history and shared trees already on `main` (for peers sharing `main`).
        #[arg(long, alias = "exclude-main")]
        shallow: bool,
        /// Stop ancestor traversal at the given base revision(s) and omit shared base tree objects.
        #[arg(long, value_name = "REVSET")]
        base: Option<String>,
        #[arg(short = 'o', long = "out", value_name = "FILE")]
        out: PathBuf,
    },
    /// Import a `GRVBNDL1` bundle file into the workspace store.
    Import {
        file: PathBuf,
        /// Allow importing a bundle created from a different repository.
        #[arg(long)]
        allow_unrelated: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerdictArg {
    Approve,
    Reject,
    #[value(name = "request_changes", alias = "request-changes")]
    RequestChanges,
}

impl From<VerdictArg> for WireVerdict {
    fn from(v: VerdictArg) -> Self {
        match v {
            VerdictArg::Approve => Self::Approve,
            VerdictArg::Reject => Self::Reject,
            VerdictArg::RequestChanges => Self::RequestChanges,
        }
    }
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Target change, revset, or `blake3:...` revision ID.
    #[arg(value_name = "TARGET", required_unless_present_any = ["rev", "expected_rev"])]
    pub revset: Option<String>,
    /// Target change/revset or exact revision ID (`blake3:...`).
    #[arg(short = 'r', long = "rev", alias = "revset", value_name = "TARGET")]
    pub rev: Option<String>,
    /// Optional expected tip revision ID (`blake3:...`) when approving by change/revset.
    #[arg(long = "expected-rev", value_name = "REV")]
    pub expected_rev: Option<String>,
    /// Review verdict.
    #[arg(long, value_enum)]
    pub verdict: VerdictArg,
}

#[derive(Debug, Args)]
pub struct AdminCmd {
    #[command(subcommand)]
    pub sub: AdminSub,
}

#[derive(Debug, Subcommand)]
pub enum AdminSub {
    /// Pair, revoke, or list compute machines (brain owner only).
    Machine(MachineCmd),
    /// Add, update key, or disable users (brain owner only).
    User(UserCmd),
    /// Physically purge a blob across brain and workstations (root owner only).
    Purge(PurgeArgs),

    /// Manage external S3 media key-encryption keyfile and re-wrap stored DEKs (owner only).
    Kek(KekCmd),
    /// Clear quarantined flaky checks (owner action).
    Flaky(FlakyCmd),
    /// Manage release branches (owner action).
    Release(ReleaseCmd),
    /// Bridge import/export operations with external git remotes (owner action).
    Git(GitBridgeCmd),
}

#[derive(Debug, Args)]
pub struct FlakyCmd {
    #[command(subcommand)]
    pub sub: FlakySub,
}

#[derive(Debug, Subcommand)]
pub enum FlakySub {
    /// Clear quarantine status for a check (owner action).
    Clear { repo: String, check_name: String },
}

#[derive(Debug, Args)]
pub struct PinArgs {
    /// Goal identifier to pin targets under.
    pub goal_id: String,
    /// Object IDs (`blake3:...`) to keep pinned.
    #[arg(required = true)]
    pub targets: Vec<String>,
}

#[derive(Debug, Args)]
pub struct UnpinArgs {
    /// Goal identifier to unpin.
    pub goal_id: String,
}

#[derive(Debug, Args)]
pub struct ReleaseCmd {
    #[command(subcommand)]
    pub sub: ReleaseSub,
}

#[derive(Debug, Subcommand)]
pub enum ReleaseSub {
    /// Cherry-pick a `main@N` revision onto a release branch (owner action).
    #[command(name = "cherry-pick")]
    CherryPick {
        repo: String,
        release: String,
        main_ref: String,
    },
}

#[derive(Debug, Args)]
pub struct GitBridgeCmd {
    #[command(subcommand)]
    pub sub: GitBridgeSub,
}

#[derive(Debug, Subcommand)]
pub enum GitBridgeSub {
    /// Import commits from an external git remote or local repository into Wot.
    Import {
        repo: String,
        url: String,
        /// Branch or ref to import (e.g. `main`).
        #[arg(long, value_name = "BRANCH")]
        branch: Option<String>,
        /// Incremental import since last imported commit (default unless `--no-incremental` / `--full` is set).
        #[arg(long, conflicts_with = "no_incremental")]
        incremental: bool,
        /// Perform a full non-incremental import from scratch.
        #[arg(long = "no-incremental", visible_alias = "full", conflicts_with = "incremental")]
        no_incremental: bool,
        /// Stop importing at the given commit OID or ref.
        #[arg(long, value_name = "OID_OR_REF")]
        until: Option<String>,
        /// Default Wot owner user ID for imported commits.
        #[arg(long = "owner", alias = "owner-user-id", value_name = "USER_ID")]
        owner: Option<String>,
        /// Default owner display name for imported commits.
        #[arg(long = "owner-name", value_name = "NAME")]
        owner_name: Option<String>,
        /// Default owner email for imported commits.
        #[arg(long = "owner-email", value_name = "EMAIL")]
        owner_email: Option<String>,
    },
    /// Export Wot revisions to an external git remote or mirror directory.
    Export {
        repo: String,
        target: String,
        /// Destination Git ref to update (defaults to `refs/heads/main`).
        #[arg(long = "ref", value_name = "GIT_REF")]
        git_ref: Option<String>,
        /// Wot revision selector to export (e.g. `main@tip`, `main@12`, `rev:blake3:...`).
        #[arg(long, value_name = "AT")]
        at: Option<String>,
        /// Expected old Git OID on destination ref (CAS check).
        #[arg(long = "expect", alias = "expected-old", value_name = "OLD_OID")]
        expect: Option<String>,
        /// Write Git objects without updating destination refs.
        #[arg(long = "objects-only")]
        objects_only: bool,
        /// Git object hash format (`sha1` or `sha256`).
        #[arg(long = "object-format", value_name = "FMT")]
        object_format: Option<String>,
        /// Preview export plan without writing refs or pushing.
        #[arg(long)]
        dry_run: bool,
        /// Append `Wot-Rev:` / `Wot-Change:` trailers to exported commit messages.
        #[arg(long = "wot-rev-trailer")]
        wot_rev_trailer: bool,
        /// Push with `--force-with-lease` CAS protection.
        #[arg(long)]
        force_with_lease: bool,
    },
    /// Inspect a local Git directory (`object_format`, HEAD, refs) without executing hooks.
    Inspect {
        /// Local Git directory path.
        git_dir: PathBuf,
    },
    /// Verify whether a remote Git ref matches Wot's last known-good OID before pushing.
    #[command(name = "check-push")]
    CheckPush {
        /// Repository ID (or `--repo`).
        repo: String,
        /// Remote Git URL or local Git directory path.
        url: String,
        /// Branch or Git ref to check (defaults to `main`).
        #[arg(long, alias = "ref", default_value = "main", value_name = "BRANCH")]
        branch: String,
        /// Remote name record in Wot Git map (defaults to `origin`).
        #[arg(long, default_value = "origin", value_name = "REMOTE")]
        remote: String,
        /// Optional explicit known-good Git commit OID override.
        #[arg(long = "known-good", alias = "expect", value_name = "OID")]
        known_good: Option<String>,
    },
    /// Query bidirectional Git-OID <-> Wot-Revision mapping entries.
    Map {
        repo: String,
        /// Look up Wot revision for a Git commit OID (`40`-char SHA-1 or `64`-char SHA-256).
        #[arg(long, alias = "git-oid", value_name = "GIT_OID", conflicts_with = "rev")]
        oid: Option<String>,
        /// Look up Git commit OID for a Wot revision (`blake3:...`).
        #[arg(long, alias = "wot-rev", value_name = "WOT_REV", conflicts_with = "oid")]
        rev: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct PurgeArgs {
    /// Repository ID.
    pub repo: String,
    /// Content-addressed blob ID (`blake3:<64hex>`).
    pub blake3: String,
    /// Allow materializing `[PURGED]` stubs in workspaces.
    #[arg(long)]
    pub allow_purged_stub: bool,
}

#[derive(Debug, Args)]
pub struct MachineCmd {
    #[command(subcommand)]
    pub sub: MachineSub,
}

#[derive(Debug, Subcommand)]
pub enum MachineSub {
    /// Pair a compute machine with explicit capabilities (brain owner only).
    Pair {
        machine_id: String,
        #[arg(long, value_name = "HEX")]
        pubkey: String,
        #[arg(long = "cap", value_delimiter = ',', required = true)]
        caps: Vec<String>,
    },
    /// Revoke a paired machine (brain owner only).
    Revoke { machine_id: String },
    /// List paired machines.
    List,
}

#[derive(Debug, Args)]
pub struct UserCmd {
    #[command(subcommand)]
    pub sub: UserSub,
}

#[derive(Debug, Subcommand)]
pub enum UserSub {
    /// Add a user account (brain owner only).
    Add {
        user_id: String,
        #[arg(long)]
        email: String,
        #[arg(long, value_name = "PATH_OR_KEY")]
        login_key: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Replace a user's SSH login key and revoke old sessions (brain owner only).
    #[command(name = "set-key")]
    SetKey {
        user_id: String,
        #[arg(long, value_name = "PATH_OR_KEY")]
        login_key: String,
    },
    /// Disable a user account (brain owner only).
    Disable { user_id: String },
}

#[derive(Debug, Args)]
pub struct TokenCmd {
    #[command(subcommand)]
    pub sub: TokenSub,
}

#[derive(Debug, Subcommand)]
pub enum TokenSub {
    /// Create a delegated agent-session token constrained by a grant file.
    Create {
        #[arg(long = "for", value_name = "USER_ID")]
        for_user: String,
        #[arg(long, value_name = "FILE")]
        grant: PathBuf,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
}

#[derive(Debug, Args)]
pub struct RadarArgs {
    /// Optional path prefixes to check for overlapping work.
    pub paths: Vec<String>,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Perform a single snapshot + prompt refresh and exit.
    #[arg(long)]
    pub once: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Verify the local workstation or workspace object store (default unless --brain or --store is set).
    #[arg(long, conflicts_with = "store")]
    pub local: bool,
    /// Verify the central brain object store (brain owner only).
    #[arg(long)]
    pub brain: bool,
    /// Explicit path to a LooseStore or FjallPackStore directory.
    #[arg(long, value_name = "PATH")]
    pub store: Option<PathBuf>,
    /// Promote configurable checks to errors and verify full pack footers and Bao outboards.
    #[arg(long)]
    pub strict: bool,
    /// List live objects unreachable from any root.
    #[arg(long)]
    pub unreachable: bool,
    /// Verify sealed pack footer checksums and full 64 KiB Bao outboards.
    #[arg(long)]
    pub full: bool,
    /// Override a check severity (`<check_id>=<ignore|warn|error>`).
    #[arg(long = "check", value_name = "ID=SEVERITY")]
    pub checks: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PromptArgs {}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell (`bash`, `zsh`, `fish`, `powershell`).
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

#[derive(Debug, Args)]
pub struct ManpagesArgs {
    /// Directory to write `wot.1` and subcommand manpages into.
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SchemaArgs {
    /// Filter schema commands by category.
    #[arg(long, value_enum, value_name = "CAT")]
    pub category: Option<SchemaCategory>,

    /// Filter schema commands by caller audience.
    #[arg(long, value_enum, value_name = "AUDIENCE")]
    pub audience: Option<CommandAudience>,

    /// Emit sliced HTTP/WebSocket/RPC API schema IR (`all`, `rpc`, `batch`, `events`, `errors`, `forge`, `media`, `auth`).
    #[arg(long, value_enum, num_args = 0..=1, default_missing_value = "all", value_name = "TOPIC")]
    pub api: Option<ApiSchemaTopic>,
}

#[derive(Debug, Args)]
pub struct GuideArgs {
    /// Onboarding topic to display.
    #[arg(long, value_enum, default_value_t = GuideTopic::All, value_name = "TOPIC")]
    pub topic: GuideTopic,
}

#[derive(Debug, Clone, Copy, Default)]
struct JsonFieldsOpts<'a> {
    fields: Option<&'a str>,
    raw_fields: bool,
}

/// Top-level synchronous dispatch: keeps fast-path commands (`prompt`, `completions`,
/// `manpages`, `schema`, `guide`) free of Tokio runtime startup overhead.
pub fn dispatch(cli: Cli) -> Result<(), CliError> {
    let field_opts = JsonFieldsOpts {
        fields: cli.fields.as_deref(),
        raw_fields: cli.raw_fields,
    };
    match &cli.command {
        Some(Commands::Prompt(_args)) => {
            let ws_arg = cli.ws.as_deref();
            if cli.json || field_opts.fields.is_some_and(|s| !s.trim().is_empty()) {
                let status_opt = read_prompt_for_cli(ws_arg, cli.config.as_deref())?;
                let payload = match status_opt {
                    Some(status) => {
                        let line = format_prompt_line(&status);
                        let mut val = serde_json::to_value(&status).unwrap_or_default();
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("in_workspace".to_owned(), serde_json::Value::Bool(true));
                            obj.insert("line".to_owned(), serde_json::Value::String(line));
                        }
                        val
                    }
                    None => serde_json::json!({
                        "in_workspace": false,
                        "line": "",
                    }),
                };
                if cli.json {
                    print_json_value(&payload, field_opts)?;
                    return Ok(());
                }
                validate_fields_if_present(&payload, field_opts)?;
            }
            let line = run_prompt(ws_arg, cli.config.as_deref())?;
            if !line.is_empty() {
                println!("{line}");
            }
            return Ok(());
        }
        Some(Commands::Completions(args)) => {
            if field_opts.fields.is_some_and(|s| !s.trim().is_empty()) {
                return Err(CliError::syntax(
                    "'--fields' requires structured JSON output and is not supported on 'wot completions'.",
                    "wot schema --fields commands.name",
                ));
            }
            let mut stdout = io::stdout().lock();
            write_completions(args.shell, &mut stdout)?;
            return Ok(());
        }
        Some(Commands::Manpages(args)) => {
            let files = generate_manpages(args.out.as_deref())?;
            let val = serde_json::to_value(&files).unwrap_or_else(|_| serde_json::json!([]));
            validate_fields_if_present(&val, field_opts)?;
            if cli.json {
                print_json_value(&val, field_opts)?;
            } else if let Some(dir) = &args.out {
                println!("Generated {} manpage(s) in {}", files.len(), dir.display());
            }
            return Ok(());
        }
        Some(Commands::Schema(args)) => {
            let payload = if let Some(topic) = args.api {
                build_api_schema_json(topic)
            } else {
                build_schema_json(
                    args.category,
                    args.audience,
                    cli.ws.as_deref(),
                    cli.plain,
                )
            };
            print_json_value(&payload, field_opts)?;
            return Ok(());
        }
        Some(Commands::Guide(args)) => {
            if !cli.json && field_opts.fields.is_some_and(|s| !s.trim().is_empty()) {
                let json_str = render_guide(args.topic, true, cli.ws.as_deref(), cli.plain);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
                    validate_fields_if_present(&val, field_opts)?;
                }
            }
            let rendered = render_guide(args.topic, cli.json, cli.ws.as_deref(), cli.plain);
            if cli.json
                && cli.fields.as_deref().is_some_and(|s| !s.trim().is_empty())
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&rendered)
            {
                print_json_value(&val, field_opts)?;
            } else {
                println!("{rendered}");
            }
            return Ok(());
        }
        _ => {}
    }

    let cfg = load_workstation_config(cli.config.as_deref())?;

    if let Some(Commands::Daemon(daemon_args)) = cli.command {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| CliError::domain(format!("Tokio runtime error: {e}"), Vec::new(), "wot _daemon"))?;
        return rt.block_on(run_daemon_server(cfg, daemon_args));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::domain(format!("Tokio runtime error: {e}"), Vec::new(), "wot st"))?;
    rt.block_on(dispatch_async(cli, cfg))
}

async fn dispatch_async(cli: Cli, mut cfg: WorkstationConfig) -> Result<(), CliError> {
    let json_out = cli.json;
    let fields_mask = cli.fields.clone();
    let raw_fields = cli.raw_fields;
    let field_opts = JsonFieldsOpts {
        fields: fields_mask.as_deref(),
        raw_fields,
    };
    let plain_flag = cli.plain;
    let config_path = cli.config.clone();
    let ws_override = cli.ws.clone();
    let repo_override = cli.repo.clone();
    let cwd_ws = env::current_dir()
        .ok()
        .and_then(|c| find_workspace_root(&c).map(|(r, _)| r));
    apply_git_identity_fallback(&mut cfg, config_path.as_deref(), cwd_ws.as_deref());

    match cli.command {
        None => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let st_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
            let gr_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::Graph, serde_json::json!({})).await?;
            emit_status_warnings_to_stderr(&st_val);
            let combined = serde_json::json!({
                "status": st_val.clone(),
                "graph": gr_val.clone(),
            });
            validate_fields_if_present(&combined, field_opts)?;
            if json_out {
                print_json_value(&combined, field_opts)?;
            } else {
                let status: WorkstationStatusReport = serde_json::from_value(st_val).map_err(|e| {
                    CliError::domain(format!("Invalid status payload: {e}"), Vec::new(), "wot st")
                })?;
                let entries: Vec<GraphEntryView> = gr_val
                    .get("entries")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                print!("{}", format_overview(&status, &entries, None));
            }
            Ok(())
        }
        Some(Commands::Auth(cmd)) => handle_auth(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::Open(args)) => {
            handle_open(
                &mut cfg,
                config_path.as_deref(),
                args,
                repo_override.as_deref(),
                plain_flag,
                json_out,
                field_opts,
            )
            .await
        }
        Some(Commands::Start(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Start,
                serde_json::json!({
                    "revset": args.revset.or(args.rev),
                    "description": args.message.unwrap_or_default(),
                }),
            )
            .await?;
            print_value_or_msg(&val, json_out, field_opts, |v| {
                format!("Started change {}", v["change_id"].as_str().unwrap_or(""))
            })
        }
        Some(Commands::Switch(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target = args.revset.or(args.rev).ok_or_else(|| {
                CliError::syntax("Specify a target change for 'wot switch'.", "wot switch <revset>")
            })?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Switch,
                serde_json::json!({ "revset": target }),
            )
            .await?;
            print_value_or_msg(&val, json_out, field_opts, |v| {
                format!("Switched @ to {}", v["change_id"].as_str().unwrap_or(""))
            })
        }
        Some(Commands::St) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
            emit_status_warnings_to_stderr(&val);
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else {
                let status: WorkstationStatusReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid status payload: {e}"), Vec::new(), "wot st")
                })?;
                print_status_report(&status);
            }
            Ok(())
        }
        Some(Commands::Diff(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let norm_paths: Vec<String> = args
                .paths
                .into_iter()
                .map(|p| normalize_cli_repo_path(&p))
                .collect();
            let paths_opt = (!norm_paths.is_empty()).then_some(norm_paths);
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Diff,
                serde_json::json!({
                    "revset": args.revset.or(args.rev),
                    "paths": paths_opt,
                }),
            )
            .await?;
            let changes = val
                .get("changes")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if args.stat {
                let stat = summarize_diff_stat(changes);
                validate_fields_if_present(&stat, field_opts)?;
                if json_out {
                    print_json_value(&stat, field_opts)?;
                } else {
                    print_diff_stat(&stat);
                }
            } else {
                validate_fields_if_present(&val, field_opts)?;
                if json_out {
                    print_json_value(&val, field_opts)?;
                } else {
                    print_diff_changes(changes);
                }
            }
            Ok(())
        }
        Some(Commands::Graph(args)) => {
            if args.tui && (json_out || !io::stdout().is_terminal() || !io::stdin().is_terminal()) {
                return Err(CliError::syntax(
                    "Interactive 'wot graph --tui' requires a terminal and cannot be combined with '--json'.",
                    "wot graph",
                ));
            }
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let launch_tui = args.tui;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Graph,
                serde_json::json!({ "revset": args.pos_revset.or(args.revset) }),
            )
            .await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else {
                let entries: Vec<GraphEntryView> = val
                    .get("entries")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                if launch_tui {
                    let nodes = build_rich_graph_tui_nodes(
                        &cfg,
                        config_path.as_deref(),
                        &ctx,
                        &entries,
                    )
                    .await;
                    if let Some(action) = run_graph_tui(&ctx.repo_id, nodes)? {
                        match action {
                            GraphAction::Switch(cid) => {
                                let sw = exec_ws_cmd(
                                    &cfg,
                                    config_path.as_deref(),
                                    &ctx,
                                    WsCmdAction::Switch,
                                    serde_json::json!({ "revset": cid.to_string() }),
                                )
                                .await?;
                                println!("Switched @ to {}", sw["change_id"].as_str().unwrap_or(""));
                            }
                            GraphAction::Diff(cid) => {
                                let df = exec_ws_cmd(
                                    &cfg,
                                    config_path.as_deref(),
                                    &ctx,
                                    WsCmdAction::Diff,
                                    serde_json::json!({ "revset": cid.to_string() }),
                                )
                                .await?;
                                let changes = df
                                    .get("changes")
                                    .and_then(|v| v.as_array())
                                    .map(Vec::as_slice)
                                    .unwrap_or(&[]);
                                print_diff_changes(changes);
                            }
                            GraphAction::Inspect(cid) => {
                                print_graph_change_inspection(
                                    &cfg,
                                    config_path.as_deref(),
                                    &ctx,
                                    cid,
                                )
                                .await?;
                            }
                            GraphAction::None | GraphAction::Quit => {}
                        }
                    }
                } else {
                    print_graph_entries(&entries);
                }
            }
            Ok(())
        }
        Some(Commands::Desc(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target_rev = args.revset.or(args.rev);
            let text = match args.message {
                Some(m) => m,
                None => {
                    if let Some(ref rev_spec) = target_rev {
                        let ref_val = exec_ws_cmd(
                            &cfg,
                            config_path.as_deref(),
                            &ctx,
                            WsCmdAction::ResolveRef,
                            serde_json::json!({
                                "revset": rev_spec,
                                "snapshot": rev_spec.trim() == "@",
                            }),
                        )
                        .await?;
                        let current_desc = ref_val
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let prefix = ref_val
                            .get("change_prefix")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| ref_val.get("change_id").and_then(|v| v.as_str()))
                            .unwrap_or(rev_spec.as_str());
                        let df_val = exec_ws_cmd(
                            &cfg,
                            config_path.as_deref(),
                            &ctx,
                            WsCmdAction::Diff,
                            serde_json::json!({ "revset": rev_spec }),
                        )
                        .await?;
                        let mut changed = Vec::new();
                        let mut conflicts = Vec::new();
                        if let Some(arr) = df_val.get("changes").and_then(|v| v.as_array()) {
                            for ch in arr {
                                let p = ch
                                    .get("path")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_owned();
                                let op = ch
                                    .get("op")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("modified")
                                    .to_owned();
                                if ch.get("new_kind").and_then(|v| v.as_str()) == Some("conflict") {
                                    conflicts.push(p.clone());
                                }
                                changed.push((p, op));
                            }
                        }
                        edit_description_in_editor(
                            &cfg,
                            current_desc,
                            prefix,
                            &changed,
                            &conflicts,
                        )?
                    } else {
                        let st_val = exec_ws_cmd(
                            &cfg,
                            config_path.as_deref(),
                            &ctx,
                            WsCmdAction::St,
                            serde_json::json!({}),
                        )
                        .await?;
                        let st: WorkstationStatusReport = serde_json::from_value(st_val).map_err(|e| {
                            CliError::domain(format!("Invalid status payload: {e}"), Vec::new(), "wot st")
                        })?;
                        let changed: Vec<(String, String)> =
                            st.files.iter().map(|f| (f.path.clone(), f.op.clone())).collect();
                        edit_description_in_editor(
                            &cfg,
                            &st.description,
                            &st.current_prefix,
                            &changed,
                            &st.conflicts,
                        )?
                    }
                }
            };
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Desc,
                serde_json::json!({
                    "revset": target_rev,
                    "text": text,
                }),
            )
            .await?;
            print_value_or_msg(&val, json_out, field_opts, |v| {
                format!("Updated description on {}", v["change_id"].as_str().unwrap_or("@"))
            })
        }
        Some(Commands::Split(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let mut paths: Vec<String> = args
                .paths
                .into_iter()
                .map(|p| normalize_cli_repo_path(&p))
                .collect();
            let mut first_file_contents: Option<Vec<(String, String)>> = None;
            if (args.interactive || paths.is_empty()) && !args.dry_run {
                if json_out || !io::stdout().is_terminal() || !io::stdin().is_terminal() {
                    return Err(CliError::syntax(
                        "Interactive split requires a terminal and cannot be combined with '--json'; specify file paths explicitly.",
                        "wot split <paths...>",
                    ));
                }
                let sel = interactive_split_picker(
                    &cfg,
                    config_path.as_deref(),
                    &ctx,
                    args.revset.as_deref(),
                )
                .await?;
                match sel {
                    Some(selection) => {
                        paths = selection
                            .first_files
                            .iter()
                            .map(|(p, _)| p.clone())
                            .collect();
                        first_file_contents = Some(selection.first_files);
                    }
                    None => {
                        if json_out {
                            print_json_value(
                                &serde_json::json!({ "cancelled": true }),
                                field_opts,
                            )?;
                        } else {
                            println!("Split cancelled.");
                        }
                        return Ok(());
                    }
                }
            } else if paths.is_empty() && args.dry_run {
                return Err(CliError::syntax(
                    "Specify at least one path for 'wot split --dry-run <paths...>'.",
                    "wot split --dry-run src/a.rs",
                ));
            }
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Split,
                serde_json::json!({
                    "revset": args.revset,
                    "paths": paths,
                    "first_file_contents": first_file_contents,
                    "first_description": args.first_message,
                    "second_description": args.second_message,
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid dry-run payload: {e}"), Vec::new(), "wot split")
                })?;
                print_dry_run(&rep);
            } else {
                let first_id = val["first"].as_str().unwrap_or("");
                let rest_id = val["rest"].as_str().unwrap_or("");
                let first_p = val["first_prefix"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(first_id);
                let rest_p = val["rest_prefix"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(rest_id);
                println!("Split change into {first_p} (parent, {first_id}) and {rest_p} (remainder, {rest_id})");
                if val["first_description"].as_str().unwrap_or("").is_empty() {
                    println!("Run: wot desc {first_p} -m \"...\"");
                }
            }
            Ok(())
        }
        Some(Commands::Fold(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let from = args.from.unwrap_or_else(|| "@".to_owned());
            let into = args.into.unwrap_or_else(|| "@-".to_owned());
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Fold,
                serde_json::json!({
                    "from": from,
                    "into": into,
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid dry-run payload: {e}"), Vec::new(), "wot fold")
                })?;
                print_dry_run(&rep);
            } else {
                println!("Folded into {}", val["dst"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        Some(Commands::Move(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target = args.revset.or(args.rev).ok_or_else(|| {
                CliError::syntax("Specify a change to move.", "wot move <revset> --onto main")
            })?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Move,
                serde_json::json!({
                    "revset": target,
                    "onto": args.onto,
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid dry-run payload: {e}"), Vec::new(), "wot move")
                })?;
                print_dry_run(&rep);
            } else {
                let conflicts: Vec<String> = serde_json::from_value(val["conflicts"].clone()).unwrap_or_default();
                println!("Moved {}", val["change_id"].as_str().unwrap_or(""));
                if !conflicts.is_empty() {
                    println!("Conflicts produced in: {}", conflicts.join(", "));
                    println!("Run: wot resolve {}", conflicts[0]);
                }
            }
            Ok(())
        }
        Some(Commands::Drop(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target = args.revset.or(args.rev).ok_or_else(|| {
                CliError::syntax("Specify a change to drop.", "wot drop <revset>")
            })?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Drop,
                serde_json::json!({
                    "revset": target,
                    "dry_run": args.dry_run,
                    "force_local": args.force_local,
                }),
            )
            .await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid dry-run payload: {e}"), Vec::new(), "wot drop")
                })?;
                print_dry_run(&rep);
            } else {
                println!("Dropped change {}", val["change_id"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        Some(Commands::Resolve(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_resolve(&cfg, config_path.as_deref(), &ctx, args, json_out, field_opts).await
        }
        Some(Commands::Undo(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Undo,
                serde_json::json!({ "dry_run": args.dry_run }),
            )
            .await?;
            if args.dry_run {
                print_undo_redo_dry_run(&val, json_out, field_opts)
            } else {
                print_restore_outcome(&val, "Undid", json_out, field_opts)
            }
        }
        Some(Commands::Redo(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Redo,
                serde_json::json!({ "dry_run": args.dry_run }),
            )
            .await?;
            if args.dry_run {
                print_undo_redo_dry_run(&val, json_out, field_opts)
            } else {
                print_restore_outcome(&val, "Redid", json_out, field_opts)
            }
        }
        Some(Commands::Recover(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target = args.rev.or(args.rev_flag);
            let list_only = args.list || target.is_none();
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Recover,
                serde_json::json!({
                    "list": list_only,
                    "rev": if list_only { None::<String> } else { target },
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            print_recover_result(&val, list_only, json_out, field_opts)
        }
        Some(Commands::History(args)) => {
            if args.dry_run && args.restore.is_none() {
                return Err(CliError::syntax(
                    "'--dry-run' on 'wot history' requires '--restore <OP_ID>'.",
                    "wot history --restore <op_id> --dry-run",
                ));
            }
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            if let Some(op_id) = args.restore {
                let val = exec_ws_cmd(
                    &cfg,
                    config_path.as_deref(),
                    &ctx,
                    WsCmdAction::History,
                    serde_json::json!({
                        "restore": op_id,
                        "dry_run": args.dry_run,
                    }),
                )
                .await?;
                if args.dry_run {
                    return print_undo_redo_dry_run(&val, json_out, field_opts);
                }
                return print_restore_outcome(&val, "Restored", json_out, field_opts);
            }
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::History, serde_json::json!({})).await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else if let Some(entries) = val.get("entries").and_then(|v| v.as_array()) {
                if entries.is_empty() {
                    println!("No operations recorded in this workspace yet.");
                } else {
                    for e in entries {
                        let seq = e.get("op_seq").and_then(|v| v.as_u64()).unwrap_or(0);
                        let id = e.get("op_id").and_then(|v| v.as_str()).unwrap_or("");
                        let short_id = &id[..id.len().min(10)];
                        let cmd = e.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
                        let is_current = e
                            .get("is_current")
                            .and_then(|v| v.as_bool())
                            .or_else(|| e.get("active").and_then(|v| v.as_bool()))
                            .unwrap_or(false);
                        let mark = if is_current { "*" } else { " " };
                        println!("{mark} {seq:>3}  {short_id}  {cmd}");
                    }
                }
            }
            Ok(())
        }
        Some(Commands::Revert(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_revert(&cfg, config_path.as_deref(), &ctx, args, json_out, field_opts).await
        }
        Some(Commands::Checkpoint(cmd)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_checkpoint(&cfg, config_path.as_deref(), &ctx, cmd, json_out, field_opts).await
        }
        Some(Commands::Sync(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            if ctx.is_plain() {
                return Err(plain_brain_unreachable_err("sync"));
            }
            let rebase_onto_main = if args.no_rebase {
                false
            } else {
                args.rebase || true
            };
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Sync,
                serde_json::json!({
                    "rebase": rebase_onto_main,
                    "rebase_onto_main": rebase_onto_main,
                    "no_rebase": !rebase_onto_main,
                    "dry_run": args.dry_run,
                    "token": ctx.token,
                }),
            )
            .await?;
            validate_fields_if_present(&val, field_opts)?;
            if json_out {
                print_json_value(&val, field_opts)?;
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid sync dry-run payload: {e}"), Vec::new(), "wot sync")
                })?;
                print_dry_run(&rep);
            } else {
                let rep: SyncReport = serde_json::from_value(val).map_err(|e| {
                    CliError::domain(format!("Invalid sync payload: {e}"), Vec::new(), "wot sync")
                })?;
                println!(
                    "Synced up to main@{} (pushed {}, dropped landed {}, conflicts {})",
                    rep.main_tip_seq,
                    rep.synced_changes.len(),
                    rep.dropped_landed.len(),
                    rep.moved_conflicts.len()
                );
            }
            Ok(())
        }
        Some(Commands::Build(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "build")?;
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "build",
                WireOp::Build {
                    repo: ctx.repo_id,
                    rev: args.pos_revset.or(args.rev).unwrap_or_else(|| "@".to_owned()),
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Check(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target = args.revset.or(args.rev);
            if args.dry_run {
                let is_sparse_ws = ctx
                    .marker
                    .as_ref()
                    .is_some_and(|m| m.mode == WorkspaceMarkerMode::Sparse);
                let val = if is_sparse_ws {
                    match require_brain_and_token(&cfg, &ctx, "check") {
                        Ok((addr, pk, tok)) => {
                            if let Ok(cid) = resolve_change_uuid(&cfg, config_path.as_deref(), &ctx, target.as_deref()).await {
                                match call_brain_op(
                                    &addr,
                                    pk,
                                    Some(&tok),
                                    "check",
                                    WireOp::Check {
                                        repo: ctx.repo_id.clone(),
                                        change_id: cid.as_uuid(),
                                        affected: args.affected,
                                        dry_run: Some(true),
                                    },
                                    Vec::new(),
                                )
                                .await
                                {
                                    Ok((data, _)) => data,
                                    Err(_) => {
                                        exec_ws_cmd(
                                            &cfg,
                                            config_path.as_deref(),
                                            &ctx,
                                            WsCmdAction::Check,
                                            serde_json::json!({
                                                "revset": target,
                                                "affected": args.affected,
                                                "dry_run": true,
                                                "token": ctx.token,
                                            }),
                                        )
                                        .await?
                                    }
                                }
                            } else {
                                exec_ws_cmd(
                                    &cfg,
                                    config_path.as_deref(),
                                    &ctx,
                                    WsCmdAction::Check,
                                    serde_json::json!({
                                        "revset": target,
                                        "affected": args.affected,
                                        "dry_run": true,
                                        "token": ctx.token,
                                    }),
                                )
                                .await?
                            }
                        }
                        Err(_) => {
                            exec_ws_cmd(
                                &cfg,
                                config_path.as_deref(),
                                &ctx,
                                WsCmdAction::Check,
                                serde_json::json!({
                                    "revset": target,
                                    "affected": args.affected,
                                    "dry_run": true,
                                    "token": ctx.token,
                                }),
                            )
                            .await?
                        }
                    }
                } else {
                    match exec_ws_cmd(
                        &cfg,
                        config_path.as_deref(),
                        &ctx,
                        WsCmdAction::Check,
                        serde_json::json!({
                            "revset": target,
                            "affected": args.affected,
                            "dry_run": true,
                            "token": ctx.token,
                        }),
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) if !ctx.is_plain() && e.wire_code == Some(WireErrorCode::NotFound) => {
                            if let Ok((addr, pk, tok)) = require_brain_and_token(&cfg, &ctx, "check")
                                && let Ok(cid) = resolve_change_uuid(&cfg, config_path.as_deref(), &ctx, target.as_deref()).await
                            {
                                call_brain_op(
                                    &addr,
                                    pk,
                                    Some(&tok),
                                    "check",
                                    WireOp::Check {
                                        repo: ctx.repo_id.clone(),
                                        change_id: cid.as_uuid(),
                                        affected: args.affected,
                                        dry_run: Some(true),
                                    },
                                    Vec::new(),
                                )
                                .await?
                                .0
                            } else {
                                return Err(e);
                            }
                        }
                        Err(e) => return Err(e),
                    }
                };
                let mut normalized_val = val;
                if let Some(obj) = normalized_val.as_object_mut() {
                    let checks_count = obj
                        .get("checks")
                        .and_then(|v| v.as_array())
                        .map_or(0, Vec::len);
                    let seq = obj
                        .get("ratified_at_main_seq")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    obj.insert("dry_run".to_owned(), serde_json::json!(true));
                    obj.entry("action".to_owned())
                        .or_insert_with(|| serde_json::json!("check"));
                    obj.entry("would_mutate".to_owned())
                        .or_insert_with(|| serde_json::json!(checks_count > 0));
                    obj.entry("summary".to_owned()).or_insert_with(|| {
                        serde_json::json!(format!(
                            "would run {checks_count} ratified check(s) at main@{seq}"
                        ))
                    });
                }
                return print_check_dry_run_report(&normalized_val, json_out, field_opts);
            }
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "check")?;
            let cid = resolve_change_uuid(&cfg, config_path.as_deref(), &ctx, target.as_deref()).await?;
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "check",
                WireOp::Check {
                    repo: ctx.repo_id.clone(),
                    change_id: cid.as_uuid(),
                    affected: args.affected,
                    dry_run: None,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Submit(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "submit")?;
            let target = args.revset.or(args.rev);
            let (cid, tip) = resolve_change_and_tip(&cfg, config_path.as_deref(), &ctx, target.as_deref()).await?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain.submit(&tok, &ctx.repo_id, cid, tip, args.stack).await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Review(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let norm = ReviewArgs {
                revset: args.revset.or(args.rev),
                rev: None,
                summary: args.summary,
            };
            handle_review(&cfg, config_path.as_deref(), &ctx, norm, json_out, field_opts).await
        }
        Some(Commands::Comment(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "comment")?;
            let target = args.revset.or(args.rev).ok_or_else(|| {
                CliError::syntax("Specify a change to comment on.", "wot comment <revset> -m \"...\"")
            })?;
            let (cid, tip) = resolve_change_and_tip(&cfg, config_path.as_deref(), &ctx, Some(&target)).await?;
            let thread_id = args
                .thread
                .as_deref()
                .map(|t| {
                    uuid::Uuid::parse_str(t).map_err(|e| {
                        CliError::syntax(format!("Invalid thread UUID '{t}': {e}"), "wot comment <revset> -m \"...\"")
                    })
                })
                .transpose()?;
            let norm_comment_path = args.path.as_deref().map(normalize_cli_repo_path);
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &args.attach).await?;
            upload_ids.extend(args.upload_ids);
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "comment",
                WireOp::Comment {
                    repo: ctx.repo_id.clone(),
                    change_id: cid.as_uuid(),
                    revision_id: tip,
                    path: norm_comment_path,
                    line: args.line,
                    body: args.message,
                    thread_id,
                    upload_ids,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Issue(cmd)) => {
            let ctx = resolve_workspace_or_repo_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_issue(&cfg, config_path.as_deref(), &ctx, cmd, field_opts, json_out).await
        }
        Some(Commands::Discuss(cmd)) => {
            let ctx = resolve_workspace_or_repo_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_discuss(&ctx, &cfg, cmd, field_opts, json_out).await
        }
        Some(Commands::Attach(cmd)) => {
            let ctx = resolve_workspace_or_repo_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_attach(&ctx, &cfg, cmd, field_opts, json_out).await
        }
        Some(Commands::ExportName(cmd)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "export-name")?;
            let op = match cmd.sub {
                ExportNameSub::Set { name, revset } => {
                    let cid = resolve_change_uuid(&cfg, config_path.as_deref(), &ctx, revset.as_deref()).await?;
                    WireOp::ExportNameSet {
                        repo: ctx.repo_id.clone(),
                        name,
                        change_id: cid.as_uuid(),
                    }
                }
                ExportNameSub::List => WireOp::ExportNameList {
                    repo: ctx.repo_id.clone(),
                },
                ExportNameSub::Delete { name } => WireOp::ExportNameDelete {
                    repo: ctx.repo_id.clone(),
                    name,
                },
            };
            let (data, _) = call_brain_op(&addr, pk, Some(&tok), "export-name", op, Vec::new()).await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Handoff(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "handoff")?;
            let target = args.revset.or(args.rev).ok_or_else(|| {
                CliError::syntax("Specify a change to hand off.", "wot handoff <revset> --to <principal>")
            })?;
            let cid = resolve_change_uuid(&cfg, config_path.as_deref(), &ctx, Some(&target)).await?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain
                .handoff(&tok, &ctx.repo_id, cid, &args.to, args.note.as_deref())
                .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Inspect(mut args)) => {
            normalize_inspect_subcommand(&mut args)?;
            validate_inspect_args(&args)?;
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let target_ws = args.ws_id.clone().unwrap_or_else(|| ctx.ws_id.clone());
            if args.map {
                let norm_paths: Vec<String> = args
                    .paths
                    .iter()
                    .map(|p| normalize_cli_repo_path(p))
                    .collect();
                let detail_str = args
                    .detail
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_else(|| "brief".to_owned());
                let val = exec_ws_cmd(
                    &cfg,
                    config_path.as_deref(),
                    &ctx,
                    WsCmdAction::Map,
                    serde_json::json!({
                        "ws_id": target_ws,
                        "repo": ctx.repo_id,
                        "rev": args.rev,
                        "paths": (!norm_paths.is_empty()).then_some(norm_paths),
                        "depth": args.depth,
                        "detail": detail_str,
                        "budget_tokens": args.budget_tokens,
                        "compare": args.compare,
                        "refresh": args.refresh,
                        "local_sparse": args.local_sparse,
                        "token": ctx.token,
                    }),
                )
                .await?;
                emit_partial_sparse_warning_stderr(&val);
                return print_map_report(&val, &detail_str, json_out, field_opts);
            }
            if args.impact {
                let norm_paths: Vec<String> = args
                    .paths
                    .iter()
                    .map(|p| normalize_cli_repo_path(p))
                    .collect();
                let direction = args.direction.as_deref().map(str::to_ascii_lowercase);
                let val = exec_ws_cmd(
                    &cfg,
                    config_path.as_deref(),
                    &ctx,
                    WsCmdAction::Impact,
                    serde_json::json!({
                        "ws_id": target_ws,
                        "repo": ctx.repo_id,
                        "rev": args.rev,
                        "symbols": (!args.symbols.is_empty()).then_some(args.symbols),
                        "paths": (!norm_paths.is_empty()).then_some(norm_paths),
                        "from": args.from,
                        "to": args.to,
                        "direction": direction,
                        "depth": args.depth,
                        "limit": args.limit,
                        "cursor": args.cursor,
                        "budget_tokens": args.budget_tokens,
                        "include_heuristic": args.include_heuristic,
                        "cold_index": args.cold_index,
                        "local_sparse": args.local_sparse,
                        "token": ctx.token,
                    }),
                )
                .await?;
                emit_partial_sparse_warning_stderr(&val);
                return print_impact_report(&val, json_out, field_opts);
            }
            if ctx.is_plain() {
                let is_known_local = target_ws == ctx.ws_id
                    || load_workspace_registry(&cfg)
                        .iter()
                        .any(|w| w.ws_id == target_ws);
                if !is_known_local {
                    return Err(plain_brain_unreachable_err("inspect"));
                }
            }
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Inspect,
                serde_json::json!({
                    "target_ws_id": target_ws,
                    "token": ctx.token,
                }),
            )
            .await?;
            print_inspect_report(&val, json_out, field_opts)
        }
        Some(Commands::Blame(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_blame(&cfg, config_path.as_deref(), &ctx, args, json_out, field_opts).await
        }
        Some(Commands::Search(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let norm_paths: Vec<String> = args
                .paths
                .iter()
                .map(|p| normalize_cli_repo_path(p))
                .collect();
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Search,
                serde_json::json!({
                    "repo": ctx.repo_id,
                    "regex": args.pattern,
                    "fixed_strings": args.fixed_strings,
                    "paths": (!norm_paths.is_empty()).then_some(norm_paths),
                    "limit": args.limit,
                    "cursor": args.cursor,
                    "rev": args.rev,
                    "local_sparse": args.local_sparse,
                    "token": ctx.token,
                }),
            )
            .await?;
            emit_partial_sparse_warning_stderr(&val);
            print_search_report(&val, &args.pattern, json_out, field_opts)
        }
        Some(Commands::Symbols(mut args)) => {
            normalize_symbols_subcommand(&mut args)?;
            validate_symbols_args(&args)?;
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            if let Some(scip_path) = &args.ingest {
                let bytes = fs::read(scip_path).map_err(|e| {
                    CliError::domain(
                        format!("Failed to read SCIP file '{}': {e}", scip_path.display()),
                        vec![format!("path: {}", scip_path.display())],
                        "wot symbols --ingest <path.scip>",
                    )
                })?;
                let scip_b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
                let val = exec_ws_cmd(
                    &cfg,
                    config_path.as_deref(),
                    &ctx,
                    WsCmdAction::SymbolsIngest,
                    serde_json::json!({
                        "repo": ctx.repo_id,
                        "scip_b64": scip_b64,
                        "rev": args.rev,
                        "local_sparse": args.local_sparse,
                        "token": ctx.token,
                    }),
                )
                .await?;
                return print_symbols_ingest_report(&val, json_out, field_opts);
            }
            let query_str = args.query.clone().unwrap_or_default();
            let norm_paths: Vec<String> = args
                .paths
                .iter()
                .map(|p| normalize_cli_repo_path(p))
                .collect();
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Symbols,
                serde_json::json!({
                    "repo": ctx.repo_id,
                    "name": query_str,
                    "prefix": args.prefix || query_str.is_empty(),
                    "kind": args.kind,
                    "role": args.role.as_deref().map(str::to_ascii_lowercase),
                    "paths": (!norm_paths.is_empty()).then_some(norm_paths),
                    "limit": args.limit,
                    "cursor": args.cursor,
                    "rev": args.rev,
                    "local_sparse": args.local_sparse,
                    "token": ctx.token,
                }),
            )
            .await?;
            emit_partial_sparse_warning_stderr(&val);
            print_symbols_report(&val, &query_str, json_out, field_opts)
        }
        Some(Commands::Bundle(cmd)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (is_import, args) = match cmd.sub {
                BundleSub::Create {
                    revset,
                    rev,
                    shallow,
                    base,
                    out,
                } => {
                    let raw_target = revset.or(rev).unwrap_or_else(|| "@".to_owned());
                    (
                        false,
                        serde_json::json!({
                            "subaction": "create",
                            "revset": raw_target,
                            "shallow": shallow,
                            "base": base,
                            "file": out.to_string_lossy(),
                        }),
                    )
                }
                BundleSub::Import { file, allow_unrelated } => (
                    true,
                    serde_json::json!({
                        "subaction": "import",
                        "file": file.to_string_lossy(),
                        "allow_unrelated": allow_unrelated,
                    }),
                ),
            };
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::Bundle, args).await?;
            print_bundle_report(&val, is_import, json_out, field_opts)
        }
        Some(Commands::Approve(args)) => {
            ensure_not_agent_token("wot approve")?;
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "approve")?;
            let (cid, rev_id) =
                resolve_approve_target(&cfg, config_path.as_deref(), &ctx, &addr, pk, &tok, &args).await?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain
                .approve(&tok, &ctx.repo_id, cid, rev_id, args.verdict.into())
                .await?;
            print_approve_report(&data, &cid, &rev_id, json_out, field_opts)
        }
        Some(Commands::Admin(cmd)) => match cmd.sub {
            AdminSub::Machine(sub) => handle_machine(&cfg, sub, json_out, field_opts).await,
            AdminSub::User(sub) => handle_user(&cfg, sub, json_out, field_opts).await,
            AdminSub::Purge(sub) => handle_purge(&cfg, sub, json_out, field_opts).await,
            AdminSub::Kek(sub) => handle_kek(&cfg, sub, json_out, field_opts).await,
            AdminSub::Flaky(sub) => handle_flaky(&cfg, sub, json_out, field_opts).await,
            AdminSub::Release(sub) => handle_release(&cfg, sub, json_out, field_opts).await,
            AdminSub::Git(sub) => handle_git_bridge(&cfg, sub, json_out, field_opts).await,
        },
        Some(Commands::Flaky(cmd)) => handle_flaky(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::Pin(args)) => {
            if is_plain_invocation(ws_override.as_deref(), plain_flag) {
                return Err(plain_brain_unreachable_err("pin"));
            }
            let (addr, pk, tok) = require_brain_only(&cfg, "pin")?;
            let target_ids: Vec<ObjectId> = args
                .targets
                .iter()
                .map(|s| {
                    s.parse().map_err(|e| {
                        CliError::syntax(format!("Invalid object ID '{s}': {e}"), "wot pin <goal_id> blake3:...")
                    })
                })
                .collect::<Result<_, _>>()?;
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "pin",
                WireOp::Pin {
                    goal_id: args.goal_id,
                    target_ids,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Unpin(args)) => {
            if is_plain_invocation(ws_override.as_deref(), plain_flag) {
                return Err(plain_brain_unreachable_err("unpin"));
            }
            let (addr, pk, tok) = require_brain_only(&cfg, "unpin")?;
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "unpin",
                WireOp::Unpin {
                    goal_id: args.goal_id,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Release(cmd)) => handle_release(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::Git(cmd)) => handle_git_bridge(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::Purge(args)) => handle_purge(&cfg, args, json_out, field_opts).await,
        Some(Commands::Kek(cmd)) => handle_kek(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::Machine(cmd)) => handle_machine(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::User(cmd)) => handle_user(&cfg, cmd, json_out, field_opts).await,
        Some(Commands::Token(cmd)) => {
            ensure_not_agent_token("wot token create")?;
            let (addr, pk, tok) = require_brain_only(&cfg, "token create")?;
            let TokenSub::Create {
                for_user,
                grant,
                ttl_secs,
            } = cmd.sub;
            let grant_bytes = fs::read(&grant)?;
            let grant_b64 = base64::engine::general_purpose::STANDARD.encode(grant_bytes);
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "token create",
                WireOp::SessionDelegate {
                    grant_cbor: format!("{for_user}:{grant_b64}"),
                    ttl_secs,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, field_opts, json_out)
        }
        Some(Commands::Radar(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let st_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
            let st: WorkstationStatusReport = serde_json::from_value(st_val).map_err(|e| {
                CliError::domain(format!("Invalid status payload: {e}"), Vec::new(), "wot st")
            })?;
            let mut warnings = st.radar_warnings;
            if !args.paths.is_empty() {
                let norm_filters: Vec<String> = args
                    .paths
                    .iter()
                    .map(|p| normalize_cli_repo_path(p))
                    .collect();
                warnings.retain(|w| {
                    w.get("paths")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().filter_map(|p| p.as_str()).any(|p| {
                                norm_filters
                                    .iter()
                                    .any(|q| p.starts_with(q.trim_end_matches('/')))
                            })
                        })
                });
            }
            if json_out {
                let val = serde_json::json!({ "warnings": warnings });
                print_json_value(&val, field_opts)?;
            } else {
                let check_val = serde_json::json!({ "warnings": warnings });
                validate_fields_if_present(&check_val, field_opts)?;
                if warnings.is_empty() {
                    println!("No nearby conflicting edits reported by wot_radar.");
                } else {
                    println!("Radar collisions ({}):", warnings.len());
                    for w in &warnings {
                        println!("  {}", format_radar_warning_line(w));
                    }
                }
            }
            Ok(())
        }
        Some(Commands::Watch(args)) => {
            if field_opts.fields.is_some_and(|s| !s.trim().is_empty()) {
                return Err(CliError::syntax(
                    "'--fields' requires structured JSON output and is not supported on 'wot watch'.",
                    "wot --json st --fields current_prefix",
                ));
            }
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            loop {
                let _ = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
                if args.once {
                    println!("Refreshed workspace snapshot and prompt status for {}", ctx.ws_id);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Ok(())
        }
        Some(Commands::Verify(args)) => {
            handle_verify(
                &cfg,
                ws_override.as_deref(),
                repo_override.as_deref(),
                plain_flag,
                args,
                json_out,
                field_opts,
            )
            .await
        }
        Some(
            Commands::Prompt(_)
            | Commands::Completions(_)
            | Commands::Manpages(_)
            | Commands::Schema(_)
            | Commands::Guide(_)
            | Commands::Daemon(_),
        ) => {
            unreachable!("handled before async dispatch")
        }
    }
}

async fn handle_flaky(
    cfg: &WorkstationConfig,
    cmd: FlakyCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    ensure_not_agent_token("wot admin flaky clear")?;
    let (addr, pk, tok) = require_brain_only(cfg, "admin flaky")?;
    let FlakySub::Clear { repo, check_name } = cmd.sub;
    let (data, _) = call_brain_op(
        &addr,
        pk,
        Some(&tok),
        "flaky clear",
        WireOp::FlakyClear { repo, check_name },
        Vec::new(),
    )
    .await?;
    print_json_or_pretty_fields(&data, fields, json_out)
}

async fn handle_release(
    cfg: &WorkstationConfig,
    cmd: ReleaseCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    ensure_not_agent_token("wot admin release cherry-pick")?;
    let (addr, pk, tok) = require_brain_only(cfg, "admin release cherry-pick")?;
    let ReleaseSub::CherryPick {
        repo,
        release,
        main_ref,
    } = cmd.sub;
    let seq_str = main_ref.strip_prefix("main@").unwrap_or(&main_ref);
    let main_seq: u64 = seq_str.parse().map_err(|_| {
        CliError::syntax(
            format!("Expected main@<N> sequence number, got '{main_ref}'."),
            "wot admin release cherry-pick <repo> <release> main@42",
        )
    })?;
    let (data, _) = call_brain_op(
        &addr,
        pk,
        Some(&tok),
        "release cherry-pick",
        WireOp::ReleaseCherryPick {
            repo,
            release_name: release,
            main_seq,
        },
        Vec::new(),
    )
    .await?;
    print_json_or_pretty_fields(&data, fields, json_out)
}

async fn handle_git_bridge(
    cfg: &WorkstationConfig,
    cmd: GitBridgeCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    ensure_not_agent_token("wot admin git")?;
    match cmd.sub {
        GitBridgeSub::Inspect { git_dir } => {
            if let Some(wot_git_bin) = find_sibling_wot_git_binary() {
                let output = std::process::Command::new(wot_git_bin)
                    .arg("--json")
                    .arg("inspect")
                    .arg(&git_dir)
                    .output()?;
                if output.status.success()
                    && let Ok(data) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
                {
                    return print_json_or_pretty_fields(&data, fields, json_out);
                }
            }
            let (addr, pk, tok) = require_brain_only(cfg, "admin git inspect")?;
            let (data, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "git inspect",
                WireOp::ApiCall {
                    method: "git_inspect".to_owned(),
                    caller_principal: String::new(),
                    args: serde_json::json!({
                        "git_dir": git_dir.to_string_lossy(),
                    }),
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&data, fields, json_out)
        }
        GitBridgeSub::Import {
            repo,
            url,
            branch,
            incremental,
            no_incremental,
            until,
            owner,
            owner_name,
            owner_email,
        } => {
            let (addr, pk, tok) = require_brain_only(cfg, "admin git import")?;
            let inc = if no_incremental {
                false
            } else {
                incremental || true
            };
            let mut body = serde_json::json!({
                "op": "git_import",
                "repo": repo,
                "url": url,
                "branch": branch,
                "incremental": inc,
            });
            if let Some(obj) = body.as_object_mut() {
                if let Some(u) = until {
                    obj.insert("until".to_owned(), serde_json::json!(u));
                }
                if let Some(o) = owner {
                    obj.insert("owner_user_id".to_owned(), serde_json::json!(o));
                }
                if let Some(on) = owner_name {
                    obj.insert("owner_name".to_owned(), serde_json::json!(on));
                }
                if let Some(oe) = owner_email {
                    obj.insert("owner_email".to_owned(), serde_json::json!(oe));
                }
            }
            let (data, _) =
                call_brain_json_op(&addr, pk, Some(&tok), "git import", body, Vec::new()).await?;
            print_json_or_pretty_fields(&data, fields, json_out)
        }
        GitBridgeSub::Export {
            repo,
            target,
            git_ref,
            at,
            expect,
            objects_only,
            object_format,
            dry_run,
            wot_rev_trailer,
            force_with_lease,
        } => {
            let (addr, pk, tok) = require_brain_only(cfg, "admin git export")?;
            let mut body = serde_json::json!({
                "op": "git_export",
                "repo": repo,
                "target": target,
                "force_with_lease": force_with_lease,
                "objects_only": objects_only,
                "dry_run": dry_run,
                "wot_rev_trailer": wot_rev_trailer,
            });
            if let Some(obj) = body.as_object_mut() {
                if let Some(r) = git_ref {
                    obj.insert("ref".to_owned(), serde_json::json!(r));
                }
                if let Some(a) = at {
                    obj.insert("at".to_owned(), serde_json::json!(a));
                }
                if let Some(exp) = expect {
                    obj.insert("expected_old".to_owned(), serde_json::json!(exp));
                }
                if let Some(fmt) = object_format {
                    obj.insert("object_format".to_owned(), serde_json::json!(fmt));
                }
            }
            let (data, _) =
                call_brain_json_op(&addr, pk, Some(&tok), "git export", body, Vec::new()).await?;
            print_json_or_pretty_fields(&data, fields, json_out)
        }
        GitBridgeSub::CheckPush {
            repo,
            url,
            branch,
            remote,
            known_good,
        } => {
            let (addr, pk, tok) = require_brain_only(cfg, "admin git check-push")?;
            let mut body = serde_json::json!({
                "op": "git_check_push",
                "repo": repo,
                "url": url,
                "branch": branch,
                "remote": remote,
            });
            if let Some(kg) = known_good
                && let Some(obj) = body.as_object_mut()
            {
                obj.insert("known_good".to_owned(), serde_json::json!(kg));
            }
            let (data, _) =
                call_brain_json_op(&addr, pk, Some(&tok), "git check-push", body, Vec::new())
                    .await?;
            print_json_or_pretty_fields(&data, fields, json_out)
        }
        GitBridgeSub::Map { repo, oid, rev } => {
            let (addr, pk, tok) = require_brain_only(cfg, "admin git map")?;
            let parsed_rev = rev
                .as_deref()
                .map(|r| {
                    r.parse::<ObjectId>().map_err(|e| {
                        CliError::syntax(
                            format!("Invalid Wot revision ObjectId '{r}': {e}"),
                            "wot admin git map <repo> --rev blake3:...",
                        )
                    })
                })
                .transpose()?;
            let mut body = serde_json::json!({
                "op": "git_read_map",
                "repo": repo,
                "git_oid": oid.clone().unwrap_or_default(),
            });
            if let Some(obj) = body.as_object_mut() {
                if let Some(ref o) = oid {
                    obj.insert("oid".to_owned(), serde_json::json!(o));
                }
                if let Some(r) = parsed_rev {
                    obj.insert("wot_rev".to_owned(), serde_json::json!(r));
                    obj.insert("rev".to_owned(), serde_json::json!(r));
                }
            }
            let (data, _) =
                call_brain_json_op(&addr, pk, Some(&tok), "git map", body, Vec::new()).await?;
            print_json_or_pretty_fields(&data, fields, json_out)
        }
    }
}

fn find_sibling_wot_git_binary() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let bin_name = if cfg!(windows) { "wot-git.exe" } else { "wot-git" };
    let sibling = exe.with_file_name(bin_name);
    if sibling.is_file() {
        return Some(sibling);
    }
    None
}

async fn handle_purge(
    cfg: &WorkstationConfig,
    args: PurgeArgs,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    ensure_not_agent_token("wot admin purge")?;
    let (addr, pk, tok) = require_brain_only(cfg, "admin purge")?;
    let blob_id: ObjectId = args.blake3.parse().map_err(|e| {
        CliError::syntax(
            format!("Invalid blake3 ID '{}': {e}", args.blake3),
            "wot admin purge <repo> blake3:...",
        )
    })?;
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1);
    let (data, _) = call_brain_op(
        &addr,
        pk,
        Some(&tok),
        "purge",
        WireOp::PurgeBlob {
            repo: args.repo,
            blob_id,
            epoch: if args.allow_purged_stub { 1 } else { 0 },
            purged_ns: now_ns,
        },
        Vec::new(),
    )
    .await?;
    print_json_or_pretty_fields(&data, fields, json_out)
}

async fn handle_machine(
    cfg: &WorkstationConfig,
    cmd: MachineCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    ensure_not_agent_token("wot admin machine")?;
    let (addr, pk, tok) = require_brain_only(cfg, "admin machine")?;
    let op = match cmd.sub {
        MachineSub::Pair {
            machine_id,
            pubkey,
            caps,
        } => {
            let mut parsed_caps = Vec::new();
            for c in caps {
                match c.trim() {
                    "host" => parsed_caps.push(MachineCapability::Host),
                    "sign_results" => parsed_caps.push(MachineCapability::SignResults),
                    other => {
                        return Err(CliError::syntax(
                            format!("Unknown machine capability '{other}' (expected 'host' or 'sign_results')."),
                            "wot admin machine pair <id> --pubkey <hex> --cap host,sign_results",
                        ));
                    }
                }
            }
            WireOp::MachinePair {
                machine_id,
                device_pubkey: pubkey,
                capabilities: parsed_caps,
            }
        }
        MachineSub::Revoke { machine_id } => WireOp::MachineRevoke { machine_id },
        MachineSub::List => WireOp::MachineList {},
    };
    let (data, _) = call_brain_op(&addr, pk, Some(&tok), "machine", op, Vec::new()).await?;
    print_json_or_pretty_fields(&data, fields, json_out)
}

async fn handle_user(
    cfg: &WorkstationConfig,
    cmd: UserCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    ensure_not_agent_token("wot admin user")?;
    let (addr, pk, tok) = require_brain_only(cfg, "admin user")?;
    let op = match cmd.sub {
        UserSub::Add {
            user_id,
            email,
            login_key,
            name,
        } => {
            let key_str = load_key_material(&login_key)?;
            WireOp::UserAdd {
                display_name: name.unwrap_or_else(|| user_id.clone()),
                user_id,
                email,
                login_key: key_str,
            }
        }
        UserSub::SetKey { user_id, login_key } => {
            let key_str = load_key_material(&login_key)?;
            WireOp::UserSetLoginKey {
                user_id,
                login_key: key_str,
            }
        }
        UserSub::Disable { user_id } => WireOp::UserDisable { user_id },
    };
    let (data, _) = call_brain_op(&addr, pk, Some(&tok), "user", op, Vec::new()).await?;
    print_json_or_pretty_fields(&data, fields, json_out)
}

// ─────────────────────────────── Workspace Context & Helpers ───────────────────────────────

fn is_plain_invocation(ws_override: Option<&str>, plain_flag: bool) -> bool {
    if plain_flag {
        return true;
    }
    let cwd = env::current_dir().ok();
    let found = if let Some(ws) = ws_override {
        let p = Path::new(ws);
        if p.exists() {
            find_workspace_root(p)
        } else {
            cwd.as_deref().and_then(find_workspace_root)
        }
    } else if let Some(env_ws) = env::var_os("WOT_WORKSPACE").filter(|v| !v.is_empty()) {
        find_workspace_root(Path::new(&env_ws)).or_else(|| cwd.as_deref().and_then(find_workspace_root))
    } else {
        cwd.as_deref().and_then(find_workspace_root)
    };
    found.is_some_and(|(_, m)| m.mode == WorkspaceMarkerMode::Plain)
}

struct WorkspaceContext {
    ws_root: PathBuf,
    ws_id: String,
    repo_id: String,
    marker: Option<WorkspaceMarker>,
    plain: bool,
    token: String,
    user_id: String,
}

impl WorkspaceContext {
    fn is_plain(&self) -> bool {
        self.plain
            || self
                .marker
                .as_ref()
                .is_some_and(|m| m.mode == WorkspaceMarkerMode::Plain)
    }
}

fn resolve_workspace_or_repo_context(
    cfg: &WorkstationConfig,
    ws_override: Option<&str>,
    repo_override: Option<&str>,
    plain_flag: bool,
) -> Result<WorkspaceContext, CliError> {
    match resolve_workspace_context(cfg, ws_override, repo_override, plain_flag) {
        Ok(ctx) => Ok(ctx),
        Err(e) => {
            if let Some(repo) = repo_override.filter(|s| !s.trim().is_empty()) {
                let cwd = env::current_dir()?;
                let (token, user_id) = resolve_context_token_and_user(cfg);
                Ok(WorkspaceContext {
                    ws_root: cwd,
                    ws_id: "default".to_owned(),
                    repo_id: repo.to_owned(),
                    marker: None,
                    plain: plain_flag,
                    token,
                    user_id,
                })
            } else {
                Err(e)
            }
        }
    }
}

fn resolve_workspace_context(
    cfg: &WorkstationConfig,
    ws_override: Option<&str>,
    repo_override: Option<&str>,
    plain_flag: bool,
) -> Result<WorkspaceContext, CliError> {
    let cwd = env::current_dir()?;
    let found = if let Some(ws) = ws_override {
        let p = Path::new(ws);
        if p.exists() {
            find_workspace_root(p)
        } else {
            find_workspace_root(&cwd)
        }
    } else if let Some(env_ws) = env::var_os("WOT_WORKSPACE").filter(|v| !v.is_empty()) {
        find_workspace_root(Path::new(&env_ws)).or_else(|| find_workspace_root(&cwd))
    } else {
        find_workspace_root(&cwd)
    };

    let (ws_root, marker) = match found {
        Some((root, m)) => (root, Some(m)),
        None => {
            let ws_id = ws_override
                .map(str::to_owned)
                .or_else(|| env::var("WOT_WS_ID").ok().filter(|s| !s.is_empty()))
                .ok_or_else(|| {
                    let hint = if cfg.workstation.brain_addr.is_none() {
                        "wot open --plain <repo> ."
                    } else {
                        "wot open --local-full <repo> ."
                    };
                    CliError::domain(
                        "Not inside a Wot workspace (no .wot-ws/workspace.toml found).",
                        vec![format!("cwd: {}", cwd.display())],
                        hint,
                    )
                })?;
            let repo_id = repo_override
                .map(str::to_owned)
                .unwrap_or_else(|| "default".to_owned());
            let (token, user_id) = resolve_context_token_and_user(cfg);
            return Ok(WorkspaceContext {
                ws_root: cwd,
                ws_id,
                repo_id,
                marker: None,
                plain: plain_flag,
                token,
                user_id,
            });
        }
    };

    let ws_id = ws_override
        .filter(|s| !Path::new(s).exists())
        .map(str::to_owned)
        .unwrap_or_else(|| marker.as_ref().expect("some").ws_id.clone());
    let repo_id = repo_override
        .map(str::to_owned)
        .unwrap_or_else(|| marker.as_ref().expect("some").repo_id.clone());
    let (token, user_id) = resolve_context_token_and_user(cfg);

    Ok(WorkspaceContext {
        ws_root,
        ws_id,
        repo_id,
        marker,
        plain: plain_flag,
        token,
        user_id,
    })
}

fn resolve_context_token_and_user(cfg: &WorkstationConfig) -> (String, String) {
    let sess = load_stored_session(cfg).ok().flatten();
    let user_id = sess
        .as_ref()
        .map(|s| s.user_id.clone())
        .unwrap_or_else(|| cfg.user.user_id.clone());
    let token = env::var("WOT_AGENT_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sess.as_ref().map(|s| s.session_token.clone()).unwrap_or_default());
    (token, user_id)
}

async fn exec_ws_cmd(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    action: WsCmdAction,
    mut args: serde_json::Value,
) -> Result<serde_json::Value, CliError> {
    if let Some(obj) = args.as_object_mut() {
        obj.entry("ws_id")
            .or_insert_with(|| serde_json::Value::String(ctx.ws_id.clone()));
        obj.entry("ws_root")
            .or_insert_with(|| serde_json::Value::String(ctx.ws_root.to_string_lossy().into_owned()));
        if !ctx.token.is_empty() {
            obj.entry("token")
                .or_insert_with(|| serde_json::Value::String(ctx.token.clone()));
        }
    }
    if ctx.is_plain() {
        let marker = ctx.marker.clone().unwrap_or(WorkspaceMarker {
            ws_id: ctx.ws_id.clone(),
            repo_id: ctx.repo_id.clone(),
            mode: WorkspaceMarkerMode::Plain,
            brain_addr: None,
            local_store_dir: None,
            prompts_dir: None,
            sparse_paths: Vec::new(),
        });
        let plain_cfg = plain_config_for_workspace(cfg, &ctx.ws_root, Some(&marker));
        let no_auto = env::var("WOT_NO_AUTO_DAEMON").is_ok_and(|v| v == "1" || v == "true");
        let direct = DaemonClient::for_config(&plain_cfg);
        if !no_auto || direct.is_reachable(&plain_cfg) {
            let client =
                DaemonClient::connect_or_start_plain(&plain_cfg, config_path, &ctx.ws_root, true)
                    .await?;
            return client.ws_cmd(action, args).await;
        }
        let stored = load_stored_session(cfg).ok().flatten();
        return run_plain_ws_cmd(
            cfg,
            &ctx.ws_root,
            &marker,
            &build_caller_session(cfg, stored.as_ref()),
            action,
            args,
        )
        .await;
    }

    let client = DaemonClient::connect_or_start(cfg, config_path, true).await?;
    client.ws_cmd(action, args).await
}

async fn handle_checkpoint(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    cmd: CheckpointCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    match cmd.sub {
        CheckpointSub::Create { name, desc, force } => {
            let val = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::CheckpointCreate,
                serde_json::json!({
                    "name": name,
                    "description": desc.unwrap_or_default(),
                    "force": force,
                }),
            )
            .await?;
            print_value_or_msg(&val, json_out, fields, |v| {
                format!(
                    "Saved checkpoint '{}' ({} entries)",
                    v["name"].as_str().unwrap_or(""),
                    v["entry_count"].as_u64().unwrap_or(0)
                )
            })?;
        }
        CheckpointSub::List { prefix } => {
            let val = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::CheckpointList,
                serde_json::json!({ "prefix": prefix }),
            )
            .await?;
            if json_out {
                print_json_value(&val, fields)?;
            } else if let Some(items) = val.get("checkpoints").and_then(|v| v.as_array()) {
                if items.is_empty() {
                    println!("No checkpoints recorded.");
                } else {
                    for cp in items {
                        let cname = cp.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let count = cp.get("entry_count").and_then(|v| v.as_u64()).unwrap_or(0);
                        let desc = cp.get("description").and_then(|v| v.as_str()).unwrap_or("");
                        if desc.is_empty() {
                            println!("  {cname}  ({count} entries)");
                        } else {
                            println!("  {cname}  ({count} entries)  {desc}");
                        }
                    }
                }
            }
        }
        CheckpointSub::Show { name, diff } => {
            let val = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::CheckpointShow,
                serde_json::json!({ "name": name, "diff": diff }),
            )
            .await?;
            if json_out {
                print_json_value(&val, fields)?;
            } else {
                let meta = &val["meta"];
                println!(
                    "Checkpoint '{}' (repo={}, ws={}, entries={})",
                    meta["name"].as_str().unwrap_or(""),
                    meta["repo_id"].as_str().unwrap_or(""),
                    meta["ws_id"].as_str().unwrap_or(""),
                    meta["entry_count"].as_u64().unwrap_or(0)
                );
                if let Some(d) = meta["description"].as_str().filter(|s| !s.is_empty()) {
                    println!("  description: {d}");
                }
                if let Some(diffs) = val.get("diff").and_then(|v| v.as_array()) {
                    println!("  diff vs workspace ({} item(s)):", diffs.len());
                    for item in diffs {
                        println!(
                            "    {:<19} {}",
                            item["status"].as_str().unwrap_or(""),
                            item["path"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
        CheckpointSub::Restore { name, dry_run } => {
            let val = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::CheckpointRestore,
                serde_json::json!({ "name": name, "dry_run": dry_run }),
            )
            .await?;
            print_value_or_msg(&val, json_out, fields, |v| {
                let written = v["written"].as_array().map_or(0, Vec::len);
                let deleted = v["deleted"].as_array().map_or(0, Vec::len);
                let preserved = v["ignored_preserved_count"].as_u64().unwrap_or(0);
                let verb = if dry_run { "[dry-run] Would restore" } else { "Restored" };
                format!(
                    "{verb} checkpoint '{}': {written} written, {deleted} deleted, {preserved} ignored preserved",
                    v["name"].as_str().unwrap_or("")
                )
            })?;
        }
        CheckpointSub::Delete { name } => {
            let val = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::CheckpointDelete,
                serde_json::json!({ "name": name }),
            )
            .await?;
            print_value_or_msg(&val, json_out, fields, |v| {
                let deleted = v["deleted"].as_bool().unwrap_or(false);
                if deleted {
                    format!("Deleted checkpoint '{}'", v["name"].as_str().unwrap_or(""))
                } else {
                    format!("Checkpoint '{}' not found", v["name"].as_str().unwrap_or(""))
                }
            })?;
        }
    }
    Ok(())
}

fn require_brain_and_token(
    cfg: &WorkstationConfig,
    ctx: &WorkspaceContext,
    action: &str,
) -> Result<(String, [u8; 32], String), CliError> {
    if ctx.is_plain() {
        return Err(plain_brain_unreachable_err(action));
    }
    let addr = ctx
        .marker
        .as_ref()
        .and_then(|m| m.brain_addr.clone())
        .or_else(|| cfg.workstation.brain_addr.clone())
        .ok_or_else(|| {
            CliError::from_wire(
                WireErrorCode::BrainUnreachable,
                format!("No Wot brain address configured for 'wot {action}'."),
                vec!["Set workstation.brain_addr in ~/.config/wot/workstation.toml.".to_owned()],
                "wot auth status",
            )
        })?;
    let pk = cfg.pinned_brain_pubkey().map_err(|e| {
        CliError::permission(
            WireErrorCode::Unauthenticated,
            format!("Brain Ed25519 key is missing or invalid: {e}"),
            Vec::new(),
            "wot auth login",
        )
    })?;
    let tok = if !ctx.token.is_empty() {
        ctx.token.clone()
    } else {
        return Err(CliError::permission(
            WireErrorCode::Unauthenticated,
            format!("Not signed in: 'wot {action}' requires an active session."),
            Vec::new(),
            "wot auth login",
        ));
    };
    Ok((addr, pk, tok))
}

fn require_brain_only(
    cfg: &WorkstationConfig,
    action: &str,
) -> Result<(String, [u8; 32], String), CliError> {
    let addr = env::var("WOT_BRAIN_ADDR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.workstation.brain_addr.clone())
        .ok_or_else(|| {
        CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("No Wot brain address configured for 'wot {action}'."),
            vec!["Set workstation.brain_addr in ~/.config/wot/workstation.toml.".to_owned()],
            "wot auth status",
        )
    })?;
    let pk = cfg.pinned_brain_pubkey().map_err(|e| {
        CliError::permission(
            WireErrorCode::Unauthenticated,
            format!("Brain Ed25519 key is missing or invalid: {e}"),
            Vec::new(),
            "wot auth login",
        )
    })?;
    let sess = load_stored_session(cfg)?.ok_or_else(|| {
        CliError::permission(
            WireErrorCode::Unauthenticated,
            format!("Not signed in: 'wot {action}' requires a user session."),
            Vec::new(),
            "wot auth login",
        )
    })?;
    Ok((addr, pk, sess.session_token))
}

async fn handle_auth(
    cfg: &WorkstationConfig,
    cmd: AuthCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    match cmd.sub {
        AuthSub::Login {
            ssh_key,
            user,
            brain,
        } => {
            let sess = login(cfg, ssh_key.as_deref(), user.as_deref(), brain.as_deref()).await?;
            let view = build_unified_auth_json(cfg, None, Some(&sess));
            validate_fields_if_present(&view, fields)?;
            if json_out {
                print_json_value(&view, fields)?;
            } else {
                println!(
                    "Signed in as '{}' ({}, hw_flags=0x{:02x}, brain_spki={}).",
                    sess.user_id,
                    sess.key_kind,
                    sess.hw_flags,
                    sess.brain_spki_sha256.get(..16).unwrap_or(&sess.brain_spki_sha256)
                );
            }
            Ok(())
        }
        AuthSub::Status => {
            if let Some(tok) = env::var("WOT_AGENT_TOKEN").ok().filter(|v| !v.is_empty()) {
                let view = build_unified_auth_json(cfg, Some(&tok), None);
                validate_fields_if_present(&view, fields)?;
                if json_out {
                    print_json_value(&view, fields)?;
                } else {
                    println!("Active credential: agent session (WOT_AGENT_TOKEN); owner commands require a user session.");
                }
                return Ok(());
            }
            match load_stored_session(cfg)? {
                Some(sess) => {
                    let view = build_unified_auth_json(cfg, None, Some(&sess));
                    validate_fields_if_present(&view, fields)?;
                    if json_out {
                        print_json_value(&view, fields)?;
                    } else {
                        println!(
                            "Signed in as '{}' ({}, hw_up={}, hw_uv={}, brain_spki={}).",
                            sess.user_id,
                            sess.key_kind,
                            sess.has_user_presence(),
                            sess.has_user_verification(),
                            sess.brain_spki_sha256.get(..16).unwrap_or(&sess.brain_spki_sha256)
                        );
                    }
                }
                None => {
                    let view = build_unified_auth_json(cfg, None, None);
                    validate_fields_if_present(&view, fields)?;
                    if json_out {
                        print_json_value(&view, fields)?;
                    } else {
                        println!("Not signed in. Run: wot auth login");
                    }
                }
            }
            Ok(())
        }
        AuthSub::Logout => {
            ensure_not_agent_token("wot auth logout")?;
            let removed = logout(cfg)?;
            let out = serde_json::json!({ "logged_out": removed });
            validate_fields_if_present(&out, fields)?;
            if json_out {
                print_json_value(&out, fields)?;
            } else if removed {
                println!("Signed out and cleared local session.");
            } else {
                println!("No active local session found.");
            }
            Ok(())
        }
        AuthSub::Web { origin } => {
            ensure_not_agent_token("wot auth web")?;
            let (addr, pk, tok) = require_brain_only(cfg, "auth web")?;
            let (val, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "auth web",
                WireOp::WebLoginMint {},
                Vec::new(),
            )
            .await?;
            let resp: WebLoginMintResp = serde_json::from_value(val).map_err(|e| {
                CliError::domain(
                    format!("Invalid web_login_mint response from brain: {e}"),
                    vec![addr.clone()],
                    "wot auth web",
                )
            })?;
            let normalized_origin = origin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_end_matches('/').to_owned());
            let redeem_url = normalized_origin
                .as_ref()
                .map(|o| format!("{o}/auth/redeem"));
            let out = serde_json::json!({
                "code": resp.code,
                "exp_ns": resp.exp_ns,
                "origin": normalized_origin,
                "redeem_url": redeem_url,
            });
            validate_fields_if_present(&out, fields)?;
            if json_out {
                print_json_value(&out, fields)?;
            } else {
                println!("One-time web login code (valid for 60s; single-use):");
                println!("  {}", resp.code);
                if let Some(url) = &redeem_url {
                    println!("Open {url} and paste the code above to sign in.");
                } else {
                    println!("Open your Wot Web UI `/auth/redeem` page and paste the code above to sign in.");
                }
            }
            Ok(())
        }
    }
}

fn normalize_cli_repo_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    s
}

fn resolve_open_repo_and_dir(
    raw_repo: &str,
    raw_dir: Option<PathBuf>,
) -> Result<(String, PathBuf), CliError> {
    let cwd = env::current_dir()?;
    let looks_like_path = raw_repo == "."
        || raw_repo == ".."
        || raw_repo.starts_with("./")
        || raw_repo.starts_with(".\\")
        || raw_repo.starts_with("../")
        || raw_repo.starts_with("..\\")
        || raw_repo.starts_with('/')
        || raw_repo.ends_with('/')
        || raw_repo.ends_with('\\')
        || Path::new(raw_repo).is_absolute();

    let dir = match raw_dir {
        Some(d) => d,
        None if looks_like_path => PathBuf::from(raw_repo),
        None => PathBuf::from(raw_repo),
    };

    let abs_dir = if dir.is_absolute() {
        dir.clone()
    } else {
        fs::canonicalize(&dir).unwrap_or_else(|_| normalize_open_lexical(&cwd.join(&dir)))
    };

    let repo_id = if looks_like_path || raw_repo == "." {
        abs_dir
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .map(str::to_owned)
            .ok_or_else(|| {
                CliError::syntax(
                    format!("Cannot derive a repository ID from path '{}'.", abs_dir.display()),
                    "wot open --plain <repo> [dir]",
                )
            })?
    } else {
        raw_repo.to_owned()
    };

    Ok((repo_id, dir))
}

fn normalize_open_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

async fn handle_open(
    cfg: &mut WorkstationConfig,
    config_path: Option<&Path>,
    args: OpenArgs,
    repo_override: Option<&str>,
    plain_flag: bool,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if plain_flag && (args.local_full || args.sparse) {
        return Err(CliError::syntax(
            "Cannot combine '--plain' with '--local-full' or '--sparse'.",
            "wot open --plain <repo> [dir]",
        ));
    }

    let raw_repo = args
        .repo
        .as_deref()
        .or(repo_override)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            CliError::syntax(
                "Specify a repository ID or directory for 'wot open'.",
                "wot open --plain <repo> [dir]",
            )
        })?;
    let (repo_id, dir) = resolve_open_repo_and_dir(raw_repo, args.dir)?;
    let existing_marker = dir.join(wot_model::SENTINEL_WOT_WS).join("workspace.toml");
    if existing_marker.exists() {
        return Err(CliError::domain(
            format!("A Wot workspace already exists at '{}'.", dir.display()),
            vec![format!("marker: {}", existing_marker.display())],
            "wot st",
        ));
    }

    let ws_root_hint = if dir.exists() { Some(dir.as_path()) } else { None };
    apply_git_identity_fallback(cfg, config_path, ws_root_hint);

    if (args.local_full || args.sparse) && cfg.workstation.brain_addr.is_none() {
        let mode_flag = if args.sparse { "--sparse" } else { "--local-full" };
        return Err(CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!(
                "Cannot open a '{mode_flag}' workspace for '{repo_id}' because no Wot brain is configured."
            ),
            vec!["brain_addr: not set in ~/.config/wot/workstation.toml".to_owned()],
            format!("wot open --plain {repo_id}"),
        ));
    }

    let ws_id = format!("ws-{}", ChangeId::new_v7().to_k_to_z()[..8].to_owned());
    let stored = load_stored_session(cfg).ok().flatten();
    let caller = build_caller_session(cfg, stored.as_ref());

    let fallback_to_plain = !plain_flag && cfg.workstation.brain_addr.is_none();
    let use_plain = plain_flag || cfg.workstation.brain_addr.is_none();
    if use_plain {
        if fallback_to_plain {
            eprintln!(
                "No Wot brain configured (workstation.brain_addr is unset); falling back to standalone plain mode ('wot sync' and 'wot submit' require a brain)."
            );
        }
        let mut rep = init_plain_workspace(cfg, &dir, &repo_id, &ws_id, &caller).await?;
        rep.fallback_to_plain = fallback_to_plain;
        let rep_val = serde_json::to_value(&rep).unwrap_or_default();
        validate_fields_if_present(&rep_val, fields)?;
        if json_out {
            print_json_value(&rep_val, fields)?;
        } else {
            println!(
                "Opened plain local workspace '{}' for repo '{}' at {} (@ = {}, mode: plain).",
                rep.ws_id,
                rep.repo,
                rep.dir.display(),
                rep.change_prefix
            );
            println!(
                "  files: {} recorded, {} skipped",
                rep.files_written, rep.files_skipped
            );
            if fallback_to_plain {
                println!("  note: 'wot sync' and 'wot submit' require a brain; use 'wot bundle create' offline.");
            }
        }
        return Ok(());
    }

    let addr = cfg
        .workstation
        .brain_addr
        .as_deref()
        .expect("checked above");
    let pk = cfg.pinned_brain_pubkey().map_err(|e| {
        CliError::permission(
            WireErrorCode::Unauthenticated,
            format!("Brain Ed25519 key is missing or invalid: {e}"),
            Vec::new(),
            "wot auth login",
        )
    })?;
    let token = stored
        .as_ref()
        .map(|s| s.session_token.clone())
        .unwrap_or_default();
    let sparse_paths: Vec<String> = args
        .sparse_paths
        .iter()
        .map(|p| normalize_cli_repo_path(p))
        .collect();
    let use_sparse = if args.local_full {
        false
    } else if args.sparse || !sparse_paths.is_empty() {
        true
    } else {
        cfg.workstation.open_mode == wot_workstation::ConfigOpenMode::Sparse
    };
    let mode_str = if use_sparse { "sparse" } else { "local_full" };
    let rep: OpenWorkspaceReport =
        match DaemonClient::connect_or_start(cfg, config_path, true).await {
            Ok(client) => {
                let open_val = client
                    .ws_cmd(
                        WsCmdAction::Open,
                        serde_json::json!({
                            "ws_id": ws_id,
                            "repo": repo_id,
                            "dir": dir.to_string_lossy(),
                            "mode": mode_str,
                            "plain": false,
                            "sparse_paths": sparse_paths,
                            "token": token,
                        }),
                    )
                    .await?;
                serde_json::from_value(open_val).map_err(|e| {
                    CliError::domain(
                        format!("Invalid open payload from daemon: {e}"),
                        Vec::new(),
                        "wot st",
                    )
                })?
            }
            Err(err) => {
                let no_auto = env::var("WOT_NO_AUTO_DAEMON").is_ok_and(|v| v == "1" || v == "true");
                if !no_auto {
                    return Err(err);
                }
                let brain = TlsBrainClient::new(addr, pk)?;
                let daemon = Arc::new(WorkstationDaemon::open(cfg.clone())?);
                let mode = if use_sparse {
                    OpenWorkspaceMode::Sparse(sparse_paths.clone())
                } else {
                    OpenWorkspaceMode::LocalFull
                };
                let req = OpenWorkspaceRequest {
                    ws_id: ws_id.clone(),
                    repo: repo_id.clone(),
                    dir: dir.clone(),
                    mode,
                    acl_deny_prefixes: Vec::new(),
                    scratch_paths: Vec::new(),
                    clone_policy: ClonePolicy::Auto,
                    symlink_mode: SymlinkMode::default(),
                };
                open_workspace(&daemon, &caller, &brain as &dyn RemoteBrain, &token, req).await?
            }
        };

    let marker = WorkspaceMarker {
        ws_id: rep.ws_id.clone(),
        repo_id: rep.repo.clone(),
        mode: if use_sparse {
            WorkspaceMarkerMode::Sparse
        } else {
            WorkspaceMarkerMode::LocalFull
        },
        brain_addr: Some(addr.to_owned()),
        local_store_dir: Some(cfg.resolved_local_store_dir().to_string_lossy().into_owned()),
        prompts_dir: Some(cfg.prompts_dir().to_string_lossy().into_owned()),
        sparse_paths: sparse_paths.clone(),
    };
    write_workspace_marker(&dir, &marker)?;
    upsert_workspace_registry(
        cfg,
        PersistedWorkspaceEntry {
            ws_id: rep.ws_id.clone(),
            repo_id: rep.repo.clone(),
            ws_root: fs::canonicalize(&dir).unwrap_or(dir),
            sparse_paths: use_sparse.then_some(sparse_paths),
            scratch_paths: Vec::new(),
            unmounted_prefixes: rep.opaque_subtrees.clone(),
            acl_deny_prefixes: rep.refused_paths.clone(),
            symlink_fallbacks: rep.symlink_fallbacks.clone(),
            main_seq: rep.main_seq,
        },
    )?;

    let rep_val = serde_json::to_value(&rep).unwrap_or_default();
    validate_fields_if_present(&rep_val, fields)?;
    if json_out {
        print_json_value(&rep_val, fields)?;
    } else {
        let mode_label = if use_sparse { "sparse" } else { "local_full" };
        println!(
            "Opened workspace '{}' for repo '{}' at {} (main@{}, @ = {}, mode: {}).",
            rep.ws_id,
            rep.repo,
            rep.dir.display(),
            rep.main_seq,
            rep.change_prefix,
            mode_label
        );
        println!(
            "  files: {} materialized, {} skipped",
            rep.files_written, rep.files_skipped
        );
    }
    Ok(())
}

async fn handle_resolve(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    args: ResolveArgs,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    let norm_path = args.path.as_deref().map(normalize_cli_repo_path);
    if args.keep_mine
        || args.keep_incoming
        || args.keep_base
        || args.keep_both
        || args.file.is_some()
    {
        let path = norm_path.ok_or_else(|| {
            CliError::syntax(
                "Specify the conflicted file path when using --keep-mine, --keep-incoming, --keep-base, --keep-both, or --file.",
                "wot resolve <path> --keep-mine",
            )
        })?;
        let resolution = if args.keep_mine {
            serde_json::json!({ "choice": "keep_mine" })
        } else if args.keep_incoming {
            serde_json::json!({ "choice": "keep_incoming" })
        } else if args.keep_base {
            serde_json::json!({ "choice": "keep_base" })
        } else if args.keep_both {
            serde_json::json!({ "choice": "keep_both" })
        } else if let Some(ref f) = args.file {
            let bytes = read_resolution_file(f)?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            serde_json::json!({ "choice": "resolved_bytes", "content_b64": b64 })
        } else {
            unreachable!()
        };
        let val = exec_ws_cmd(
            cfg,
            config_path,
            ctx,
            WsCmdAction::Resolve,
            serde_json::json!({ "path": path, "resolution": resolution }),
        )
        .await?;
        print_value_or_msg(&val, json_out, fields, |v| {
            format!("Resolved '{path}' in {}", v["change_id"].as_str().unwrap_or("@"))
        })?;
        return Ok(());
    }

    let list_val = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::Resolve,
        serde_json::json!({ "list_conflicts": true }),
    )
    .await?;
    let mut items: Vec<ConflictFileItem> = list_val
        .get("conflicts")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| {
            CliError::domain(
                format!("Invalid conflict list payload: {e}"),
                Vec::new(),
                "wot resolve",
            )
        })?
        .unwrap_or_default();
    if let Some(ref fp) = norm_path {
        items.retain(|item| &item.path == fp);
    }
    if items.is_empty() {
        let empty_out = serde_json::json!({ "resolved": [], "conflicts": [] });
        validate_fields_if_present(&empty_out, fields)?;
        if json_out {
            print_json_value(&empty_out, fields)?;
        } else {
            println!("No unresolved conflicts in @.");
        }
        return Ok(());
    }

    if json_out || !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(CliError::syntax(
            "Interactive conflict resolution requires a terminal; specify --keep-mine, --keep-incoming, --keep-base, --keep-both, or --file.",
            format!("wot resolve {} --keep-mine", items[0].path),
        ));
    }

    if let Some(tool) = resolve_merge_tool(cfg) {
        let mut resolved_paths = Vec::with_capacity(items.len());
        for item in &items {
            let resolved_bytes = run_external_merge_tool(&tool, item)?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(resolved_bytes);
            let _ = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::Resolve,
                serde_json::json!({
                    "path": item.path,
                    "resolution": { "choice": "resolved_bytes", "content_b64": b64 },
                }),
            )
            .await?;
            resolved_paths.push(item.path.clone());
        }
        let out_val = serde_json::json!({ "resolved": resolved_paths });
        validate_fields_if_present(&out_val, fields)?;
        if json_out {
            print_json_value(&out_val, fields)?;
        } else {
            println!("Resolved {} conflicted path(s) via '{tool}'.", items.len());
        }
        return Ok(());
    }

    let Some(resolutions) = run_resolve_tui(items)? else {
        println!("Conflict resolution cancelled.");
        return Ok(());
    };
    for (path, choice) in resolutions {
        let resolution = match choice {
            ConflictResolution::KeepMine => serde_json::json!({ "choice": "keep_mine" }),
            ConflictResolution::KeepIncoming => serde_json::json!({ "choice": "keep_incoming" }),
            ConflictResolution::KeepBase => serde_json::json!({ "choice": "keep_base" }),
            ConflictResolution::KeepBoth => serde_json::json!({ "choice": "keep_both" }),
            ConflictResolution::Edited(s) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
                serde_json::json!({ "choice": "resolved_bytes", "content_b64": b64 })
            }
        };
        let _ = exec_ws_cmd(
            cfg,
            config_path,
            ctx,
            WsCmdAction::Resolve,
            serde_json::json!({ "path": path, "resolution": resolution }),
        )
        .await?;
    }
    println!("Conflicts resolved.");
    Ok(())
}

fn parse_unified_diff_lines(unified: &str) -> Vec<ReviewDiffLine> {
    let mut lines = Vec::new();
    let mut old_ln: u32 = 0;
    let mut new_ln: u32 = 0;
    for raw in unified.lines() {
        if raw.starts_with("@@") {
            let mut old_start = 1u32;
            let mut new_start = 1u32;
            for part in raw.split_whitespace() {
                if let Some(rest) = part.strip_prefix('-')
                    && let Some(num) = rest.split(',').next().and_then(|s| s.parse::<u32>().ok())
                {
                    old_start = num;
                } else if let Some(rest) = part.strip_prefix('+')
                    && let Some(num) = rest.split(',').next().and_then(|s| s.parse::<u32>().ok())
                {
                    new_start = num;
                }
            }
            old_ln = old_start;
            new_ln = new_start;
            lines.push(ReviewDiffLine {
                old_line: None,
                new_line: None,
                tag: '@',
                text: raw.to_owned(),
            });
        } else if raw.starts_with("--- ") || raw.starts_with("+++ ") {
            continue;
        } else if let Some(rest) = raw.strip_prefix('+') {
            let cur = new_ln;
            new_ln = new_ln.saturating_add(1);
            lines.push(ReviewDiffLine {
                old_line: None,
                new_line: Some(cur),
                tag: '+',
                text: rest.to_owned(),
            });
        } else if let Some(rest) = raw.strip_prefix('-') {
            let cur = old_ln;
            old_ln = old_ln.saturating_add(1);
            lines.push(ReviewDiffLine {
                old_line: Some(cur),
                new_line: None,
                tag: '-',
                text: rest.to_owned(),
            });
        } else {
            let text = raw.strip_prefix(' ').unwrap_or(raw).to_owned();
            let o = old_ln;
            let n = new_ln;
            old_ln = old_ln.saturating_add(1);
            new_ln = new_ln.saturating_add(1);
            lines.push(ReviewDiffLine {
                old_line: Some(o),
                new_line: Some(n),
                tag: ' ',
                text,
            });
        }
    }
    lines
}

fn parse_review_threads_from_value(val: &serde_json::Value) -> Vec<ReviewThread> {
    let arr = val
        .as_array()
        .or_else(|| val.get("threads").and_then(|v| v.as_array()))
        .or_else(|| val.get("comments").and_then(|v| v.as_array()));
    let Some(items) = arr else {
        return Vec::new();
    };
    let mut threads = Vec::new();
    for item in items {
        let Some(tid) = item.get("thread_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let cs = item
            .get("comments")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let path = cs
            .first()
            .and_then(|c| c.get("path"))
            .and_then(|v| v.as_str())
            .or_else(|| item.get("path").and_then(|v| v.as_str()))
            .map(str::to_owned);
        let line = cs
            .first()
            .and_then(|c| c.get("line"))
            .and_then(|v| v.as_u64())
            .or_else(|| item.get("line").and_then(|v| v.as_u64()))
            .and_then(|n| u32::try_from(n).ok());
        let status = cs
            .last()
            .and_then(|c| c.get("status"))
            .and_then(|v| v.as_str())
            .or_else(|| item.get("status").and_then(|v| v.as_str()))
            .unwrap_or("open")
            .to_owned();
        let comments: Vec<ReviewCommentItem> = cs
            .iter()
            .filter_map(|c| {
                let seq = c.get("seq").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok())?;
                let by = c.get("by").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                let body = c.get("body").and_then(|v| v.as_str()).unwrap_or("").to_owned();
                Some(ReviewCommentItem { seq, by, body })
            })
            .collect();
        threads.push(ReviewThread {
            thread_id: tid.to_owned(),
            path,
            line,
            status,
            comments,
        });
    }
    threads
}

async fn handle_review(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    args: ReviewArgs,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    let target = args.revset.or(args.rev);
    let snapshot_first = target.as_deref().is_none_or(|s| s.trim() == "@");
    let ref_val = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::ResolveRef,
        serde_json::json!({
            "revset": target,
            "snapshot": snapshot_first,
        }),
    )
    .await?;
    let cid_str = ref_val.get("change_id").and_then(|v| v.as_str()).unwrap_or("");
    let cid: ChangeId = cid_str.parse().map_err(|e| {
        CliError::domain(format!("Invalid change ID '{cid_str}' from workspace: {e}"), Vec::new(), "wot graph")
    })?;
    let rev_str = ref_val.get("rev_id").and_then(|v| v.as_str()).unwrap_or("");
    let tip: ObjectId = rev_str.parse().map_err(|e| {
        CliError::domain(format!("Invalid revision ID '{rev_str}' from workspace: {e}"), Vec::new(), "wot graph")
    })?;
    let prefix = ref_val
        .get("change_prefix")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| cid.to_k_to_z()[..cfg.ui.short_change_prefix_min.min(32)].to_owned());
    let description = ref_val
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let owner_user_id = ref_val
        .get("owner_user_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let by = if owner_user_id.is_empty() {
        format!("user:{}", ctx.user_id)
    } else if owner_user_id.contains(':') {
        owner_user_id.to_owned()
    } else {
        format!("user:{owner_user_id}")
    };

    let diff_val = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::Diff,
        serde_json::json!({ "revset": tip.to_string() }),
    )
    .await?;
    let diff_arr = diff_val
        .get("changes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let approvals_count = ref_val
        .get("approvals")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);

    let threads = if let Ok((addr, pk, tok)) = require_brain_and_token(cfg, ctx, "review") {
        if let Ok((c_val, _)) = call_brain_op(
            &addr,
            pk,
            Some(&tok),
            "comments",
            WireOp::Comments {
                repo: ctx.repo_id.clone(),
                change_id: cid.as_uuid(),
            },
            Vec::new(),
        )
        .await
        {
            parse_review_threads_from_value(&c_val)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    if args.summary || json_out || !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        let summary = serde_json::json!({
            "change_id": cid.to_string(),
            "prefix": prefix,
            "rev_id": tip.to_string(),
            "description": description,
            "by": by,
            "changed_count": diff_arr.len(),
            "approvals": approvals_count,
            "thread_count": threads.len(),
            "threads": threads,
        });
        print_json_or_pretty_fields(&summary, fields, json_out)?;
        return Ok(());
    }

    let files: Vec<ReviewFileDiff> = diff_arr
        .iter()
        .map(|ch| {
            let path = ch.get("path").and_then(|v| v.as_str()).unwrap_or("").to_owned();
            let op = ch
                .get("op")
                .and_then(|v| v.as_str())
                .unwrap_or("modified")
                .to_owned();
            let lines = ch
                .get("unified")
                .and_then(|v| v.as_str())
                .map(parse_unified_diff_lines)
                .unwrap_or_default();
            ReviewFileDiff { path, op, lines }
        })
        .collect();

    let is_user_session = env::var_os("WOT_AGENT_TOKEN").is_none_or(|v| v.is_empty());
    let state = ReviewState::new(
        cid,
        prefix,
        tip,
        description,
        by,
        is_user_session,
        files,
        threads,
    );
    let actions = run_review_tui(state)?;
    for act in actions {
        match act {
            ReviewAction::Approve(verdict) => {
                ensure_not_agent_token("wot approve")?;
                let (addr, pk, tok) = require_brain_and_token(cfg, ctx, "approve")?;
                let brain = TlsBrainClient::new(&addr, pk)?;
                let _ = brain.approve(&tok, &ctx.repo_id, cid, tip, verdict).await?;
            }
            ReviewAction::CreateComment { path, line, body } => {
                let (addr, pk, tok) = require_brain_and_token(cfg, ctx, "comment")?;
                let brain = TlsBrainClient::new(&addr, pk)?;
                let _ = brain
                    .comment(
                        &tok,
                        &ctx.repo_id,
                        cid,
                        tip,
                        Some(&path),
                        Some(line),
                        &body,
                        None,
                    )
                    .await?;
            }
            ReviewAction::ReplyComment { thread_id, body } => {
                let (addr, pk, tok) = require_brain_and_token(cfg, ctx, "comment")?;
                let brain = TlsBrainClient::new(&addr, pk)?;
                let tid = uuid::Uuid::parse_str(&thread_id).ok().map(|u| *u.as_bytes());
                let _ = brain
                    .comment(&tok, &ctx.repo_id, cid, tip, None, None, &body, tid)
                    .await?;
            }
            ReviewAction::None | ReviewAction::Quit => {}
        }
    }
    Ok(())
}

async fn interactive_split_picker(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    revset: Option<&str>,
) -> Result<Option<SplitSelection>, CliError> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(CliError::syntax(
            "Interactive split requires a terminal; specify file paths explicitly.",
            "wot split <paths...>",
        ));
    }
    let val = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::Split,
        serde_json::json!({
            "list_items": true,
            "revset": revset,
        }),
    )
    .await?;
    let items: Vec<SplitFileItem> = val
        .get("items")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| CliError::domain(format!("Invalid split items payload: {e}"), Vec::new(), "wot st"))?
        .unwrap_or_default();
    if items.is_empty() {
        return Err(CliError::domain(
            "Nothing to split: the target change has no modified files.",
            Vec::new(),
            "wot st",
        ));
    }
    let prefix = val
        .get("prefix")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("@");
    run_split_tui(prefix, items)
}

async fn resolve_change_uuid(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    revset_opt: Option<&str>,
) -> Result<ChangeId, CliError> {
    let val = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::ResolveRef,
        serde_json::json!({
            "revset": revset_opt,
            "snapshot": true,
        }),
    )
    .await?;
    let cid_str = val.get("change_id").and_then(|v| v.as_str()).unwrap_or("");
    cid_str.parse().map_err(|e| {
        CliError::domain(
            format!("Invalid change ID '{cid_str}' returned by workspace: {e}"),
            Vec::new(),
            "wot graph",
        )
    })
}

async fn resolve_change_and_tip(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    revset_opt: Option<&str>,
) -> Result<(ChangeId, ObjectId), CliError> {
    let val = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::ResolveRef,
        serde_json::json!({
            "revset": revset_opt,
            "snapshot": true,
        }),
    )
    .await?;
    let cid_str = val.get("change_id").and_then(|v| v.as_str()).unwrap_or("");
    let cid: ChangeId = cid_str.parse().map_err(|e| {
        CliError::domain(
            format!("Invalid change ID '{cid_str}' returned by workspace: {e}"),
            Vec::new(),
            "wot graph",
        )
    })?;
    let rev_str = val.get("rev_id").and_then(|v| v.as_str()).unwrap_or("");
    let tip: ObjectId = rev_str.parse().map_err(|e| {
        CliError::domain(
            format!("Invalid revision ID '{rev_str}' returned by workspace: {e}"),
            Vec::new(),
            "wot st",
        )
    })?;
    Ok((cid, tip))
}

fn parse_rev_object_id(raw: &str) -> Result<ObjectId, CliError> {
    raw.parse().map_err(|e| {
        CliError::syntax(
            format!("Invalid revision ID '{raw}': {e}"),
            "wot approve <revset> --verdict approve",
        )
    })
}

async fn resolve_change_for_revision(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    addr: &str,
    pk: [u8; 32],
    tok: &str,
    rev_id: &ObjectId,
) -> Result<ChangeId, CliError> {
    if let Ok(val) = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::ResolveRef,
        serde_json::json!({
            "revset": rev_id.to_string(),
            "snapshot": false,
        }),
    )
    .await
        && let Some(cid_s) = val.get("change_id").and_then(|v| v.as_str())
        && let Ok(cid) = cid_s.parse::<ChangeId>()
    {
        return Ok(cid);
    }
    if let Ok((data, _)) = call_brain_op(
        addr,
        pk,
        Some(tok),
        "log",
        WireOp::Log {
            repo: ctx.repo_id.clone(),
            revset_or_path: Some(format!("rev:{rev_id}")),
            range: None,
            cursor: None,
            limit: None,
        },
        Vec::new(),
    )
    .await
        && let Some(arr) = data
            .get("entries")
            .and_then(|v| v.as_array())
            .or_else(|| data.as_array())
    {
        let rev_str = rev_id.to_string();
        for item in arr {
            if item.get("rev").and_then(|v| v.as_str()) == Some(rev_str.as_str())
                && let Some(cid_s) = item.get("change_id").and_then(|v| v.as_str())
                && let Ok(cid) = cid_s.parse::<ChangeId>()
            {
                return Ok(cid);
            }
        }
    }
    Err(CliError::from_wire(
        WireErrorCode::NotFound,
        format!("Revision '{rev_id}' not found in local store or brain."),
        Vec::new(),
        "wot sync",
    ))
}

async fn resolve_approve_target(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    addr: &str,
    pk: [u8; 32],
    tok: &str,
    args: &ApproveArgs,
) -> Result<(ChangeId, ObjectId), CliError> {
    let is_rev_literal = |s: &str| s.starts_with("blake3:");
    match (
        args.revset.as_deref(),
        args.rev.as_deref(),
        args.expected_rev.as_deref(),
    ) {
        (Some(pos), Some(r), None) => {
            if is_rev_literal(r) && !is_rev_literal(pos) {
                let cid = resolve_change_uuid(cfg, config_path, ctx, Some(pos)).await?;
                let rev_id = parse_rev_object_id(r)?;
                Ok((cid, rev_id))
            } else if is_rev_literal(pos) && !is_rev_literal(r) {
                let cid = resolve_change_uuid(cfg, config_path, ctx, Some(r)).await?;
                let rev_id = parse_rev_object_id(pos)?;
                Ok((cid, rev_id))
            } else {
                Err(CliError::syntax(
                    "Specify a single target change or revision for 'wot approve'.",
                    "wot approve <revset> --verdict approve",
                ))
            }
        }
        (pos, r, Some(exp)) => {
            let exp_rev = parse_rev_object_id(exp)?;
            let target = match (pos, r) {
                (Some(_), Some(_)) => {
                    return Err(CliError::syntax(
                        "Specify a single target change or revision with --expected-rev.",
                        "wot approve <revset> --expected-rev blake3:... --verdict approve",
                    ));
                }
                (Some(t), None) | (None, Some(t)) => Some(t),
                (None, None) => None,
            };
            let cid = match target {
                Some(t) if is_rev_literal(t) => {
                    let rev_id = parse_rev_object_id(t)?;
                    resolve_change_for_revision(cfg, config_path, ctx, addr, pk, tok, &rev_id).await?
                }
                Some(t) => resolve_change_uuid(cfg, config_path, ctx, Some(t)).await?,
                None => resolve_change_for_revision(cfg, config_path, ctx, addr, pk, tok, &exp_rev).await?,
            };
            Ok((cid, exp_rev))
        }
        (Some(t), None, None) | (None, Some(t), None) => {
            if is_rev_literal(t) {
                let rev_id = parse_rev_object_id(t)?;
                let cid = resolve_change_for_revision(cfg, config_path, ctx, addr, pk, tok, &rev_id).await?;
                Ok((cid, rev_id))
            } else {
                resolve_change_and_tip(cfg, config_path, ctx, Some(t)).await
            }
        }
        (None, None, None) => resolve_change_and_tip(cfg, config_path, ctx, None).await,
    }
}

fn load_key_material(path_or_key: &str) -> Result<String, CliError> {
    let p = Path::new(path_or_key);
    if p.exists() {
        Ok(fs::read_to_string(p)?.trim().to_owned())
    } else {
        Ok(path_or_key.trim().to_owned())
    }
}

fn build_store_verify_op(opts: &wot_store::VerifyOptions) -> WireOp {
    let mut ov_map = BTreeMap::new();
    for (k, v) in &opts.overrides {
        ov_map.insert(k.to_string(), v.to_string());
    }
    WireOp::StoreVerify {
        strict: opts.strict,
        unreachable: opts.unreachable,
        full: opts.full,
        roots: opts.roots.clone(),
        overrides: ov_map,
    }
}

async fn try_daemon_store_verify(
    target_cfg: &WorkstationConfig,
    opts: &wot_store::VerifyOptions,
) -> Result<Option<wot_store::VerifyReport>, CliError> {
    let client = DaemonClient::for_config(target_cfg);
    if !client.is_reachable(target_cfg) {
        return Ok(None);
    }
    let data = client.store_verify(build_store_verify_op(opts)).await?;
    let report: wot_store::VerifyReport = serde_json::from_value(data).map_err(|e| {
        CliError::domain(
            format!("Invalid store_verify payload from local daemon: {e}"),
            Vec::new(),
            "wot verify --local",
        )
    })?;
    Ok(Some(report))
}

async fn handle_verify(
    cfg: &WorkstationConfig,
    ws_override: Option<&str>,
    repo_override: Option<&str>,
    plain_flag: bool,
    args: VerifyArgs,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if args.brain && (args.local || args.store.is_some()) {
        return Err(CliError::syntax(
            "Cannot combine --brain with --local or --store (pick one verification target).",
            "wot verify --local",
        ));
    }

    let mut opts = wot_store::VerifyOptions {
        strict: args.strict,
        unreachable: args.unreachable,
        full: args.full,
        roots: Vec::new(),
        overrides: BTreeMap::new(),
    };

    // Load optional [verify] check overrides from `<ws_root>/.wot/config.toml` if in a workspace.
    if let Ok(cwd) = env::current_dir()
        && let Some((ws_root, _)) = find_workspace_root(&cwd)
    {
        let repo_cfg = ws_root.join(".wot").join("config.toml");
        if repo_cfg.is_file()
            && let Ok(raw) = fs::read_to_string(&repo_cfg)
            && let Ok(val) = toml::from_str::<toml::Value>(&raw)
            && let Some(tbl) = val.get("verify").and_then(toml::Value::as_table)
        {
            for (k, v) in tbl {
                if let Some(sev) = v.as_str() {
                    opts.apply_override_str(&format!("{k}={sev}")).map_err(|e| {
                        CliError::syntax(
                            format!("Invalid [verify] entry '{k} = {sev}' in {}: {e}", repo_cfg.display()),
                            "wot verify --strict",
                        )
                    })?;
                }
            }
        }
    }

    for spec in &args.checks {
        opts.apply_override_str(spec).map_err(|e| {
            CliError::syntax(
                format!("Invalid --check value '{spec}': {e}"),
                "wot verify --check case_collision=ignore",
            )
        })?;
    }

    let report: wot_store::VerifyReport = if args.brain {
        ensure_not_agent_token("wot verify --brain")?;
        let (addr, pk, tok) = require_brain_only(cfg, "verify")?;
        let (data, _) = call_brain_op(
            &addr,
            pk,
            Some(&tok),
            "verify",
            build_store_verify_op(&opts),
            Vec::new(),
        )
        .await?;
        serde_json::from_value(data).map_err(|e| {
            CliError::domain(
                format!("Invalid store_verify payload from brain: {e}"),
                Vec::new(),
                "wot verify --local",
            )
        })?
    } else {
        let (target_cfg, store_path) = if let Some(p) = args.store {
            let abs = if p.is_relative() {
                env::current_dir()?.join(&p)
            } else {
                p
            };
            let mut store_cfg = cfg.clone();
            store_cfg.workstation.local_store_dir = abs.to_string_lossy().into_owned();
            store_cfg.workstation.brain_addr = None;
            (store_cfg, abs)
        } else {
            let ctx = resolve_workspace_context(cfg, ws_override, repo_override, plain_flag)?;
            let tcfg = if ctx.is_plain() {
                plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref())
            } else {
                cfg.clone()
            };
            let sp = wot_workstation::expand_user_path(&tcfg.workstation.local_store_dir);
            (tcfg, sp)
        };

        if let Some(rep) = try_daemon_store_verify(&target_cfg, &opts).await? {
            rep
        } else {
            match wot_store::verify_store_path(&store_path, &opts) {
                Ok(rep) => rep,
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("Locked") || msg.contains("locked") {
                        if let Some(rep) = try_daemon_store_verify(&target_cfg, &opts).await? {
                            rep
                        } else {
                            return Err(CliError::domain(
                                format!(
                                    "Local object store at {} is currently locked by 'wot _daemon'.",
                                    store_path.display()
                                ),
                                vec![
                                    format!("store: {}", store_path.display()),
                                    "Stop the running daemon or inspect the central brain instead."
                                        .to_owned(),
                                ],
                                "wot verify --brain",
                            ));
                        }
                    } else {
                        return Err(CliError::domain(
                            format!("Store verification failed to open {}: {msg}", store_path.display()),
                            vec![format!("store: {}", store_path.display())],
                            "wot verify --store <PATH>",
                        ));
                    }
                }
            }
        }
    };

    if json_out {
        print_json_serializable(&report, fields)?;
    } else {
        println!(
            "Verified {} store: {} objects, {} pack segments, {} bao records, {} refs ({} ref-log entries), {} purge tombstones",
            report.store_kind,
            report.objects_scanned,
            report.segments_checked,
            report.bao_checked,
            report.refs_checked,
            report.ref_log_entries_checked,
            report.purged_tombstones
        );
        println!(
            "  reachable: {}, unreachable: {}, warnings: {}, errors: {}",
            report.reachable_objects,
            report.unreachable_objects.len(),
            report.warning_count,
            report.error_count
        );
        for f in &report.findings {
            let obj = f
                .object_id
                .as_ref()
                .map_or_else(String::new, |id| format!(" {id}"));
            let loc = f
                .location
                .as_deref()
                .map_or_else(String::new, |l| format!(" ({l})"));
            println!("  [{}] {}{}{}: {}", f.severity, f.check, obj, loc, f.message);
        }
        if !report.unreachable_objects.is_empty() {
            println!("Run: wot recover --list");
        }
    }

    if report.ok {
        Ok(())
    } else {
        let mut context: Vec<String> = report
            .findings
            .iter()
            .filter(|f| f.severity == wot_store::CheckSeverity::Error)
            .take(5)
            .map(|f| format!("{}: {}", f.check, f.message))
            .collect();
        context.push("Inspect '--json' details or re-sync missing objects from a healthy replica.".to_owned());
        Err(CliError::domain(
            format!(
                "Verification failed with {} error(s) and {} warning(s).",
                report.error_count, report.warning_count
            ),
            context,
            "wot verify --local --json",
        ))
    }
}

// ─────────────────────────────── TUI Runners ───────────────────────────────

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn enter_tui() -> Result<(Terminal<CrosstermBackend<io::Stdout>>, TerminalGuard), CliError> {
    enable_raw_mode()?;
    let guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let terminal = Terminal::new(backend)?;
    Ok((terminal, guard))
}

fn graph_entries_to_tui_nodes(entries: &[GraphEntryView], prefix_min: usize) -> Vec<GraphNode> {
    entries
        .iter()
        .map(|e| {
            let change_id = e
                .change_id
                .parse::<ChangeId>()
                .unwrap_or_else(|_| ChangeId::new_v7());
            let rev_id = e
                .rev
                .parse::<ObjectId>()
                .unwrap_or_else(|_| ObjectId::hash_bytes(e.change_id.as_bytes()));
            let prefix = if !e.change_prefix.is_empty() {
                e.change_prefix.clone()
            } else {
                change_id.to_k_to_z()[..prefix_min.clamp(4, 32)].to_owned()
            };
            GraphNode {
                rev_id,
                change_id,
                k_to_z_prefix: prefix,
                description: e.desc.clone(),
                by: e.by.clone(),
                is_working_copy: e.is_current,
                main_seq: e.seq,
                depth: usize::from(e.seq.is_none()),
                has_conflict: e.has_conflicts,
                is_dropped: e.status.eq_ignore_ascii_case("dropped"),
                unsynced: e.unsynced,
                radar_warnings: Vec::new(),
                changed_paths: Vec::new(),
            }
        })
        .collect()
}

async fn build_rich_graph_tui_nodes(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    entries: &[GraphEntryView],
) -> Vec<GraphNode> {
    let mut nodes = graph_entries_to_tui_nodes(entries, cfg.ui.short_change_prefix_min);
    let wc_radar: Vec<String> = match exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::St,
        serde_json::json!({}),
    )
    .await
    {
        Ok(st_val) => st_val
            .get("radar_warnings")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(format_radar_warning_line).collect())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    for (idx, node) in nodes.iter_mut().enumerate() {
        if node.is_working_copy {
            node.radar_warnings = wc_radar.clone();
        }
        if idx < 40
            && let Ok(df) = exec_ws_cmd(
                cfg,
                config_path,
                ctx,
                WsCmdAction::Diff,
                serde_json::json!({ "revset": node.rev_id.to_string() }),
            )
            .await
            && let Some(arr) = df.get("changes").and_then(|v| v.as_array())
        {
            node.changed_paths = arr
                .iter()
                .filter_map(|c| c.get("path").and_then(|v| v.as_str()).map(str::to_owned))
                .collect();
        }
    }
    nodes
}

async fn print_graph_change_inspection(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    cid: ChangeId,
) -> Result<(), CliError> {
    let info = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::ResolveRef,
        serde_json::json!({
            "revset": cid.to_string(),
            "snapshot": false,
        }),
    )
    .await?;
    let df = exec_ws_cmd(
        cfg,
        config_path,
        ctx,
        WsCmdAction::Diff,
        serde_json::json!({ "revset": cid.to_string() }),
    )
    .await?;
    let fallback_k2z = cid.to_k_to_z();
    let prefix = info
        .get("change_prefix")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| &fallback_k2z[..cfg.ui.short_change_prefix_min.clamp(4, 32)]);
    let rev_str = info.get("rev_id").and_then(|v| v.as_str()).unwrap_or("-");
    let by = info.get("by").and_then(|v| v.as_str()).unwrap_or("-");
    let status = info.get("status").and_then(|v| v.as_str()).unwrap_or("open");
    let desc = info
        .get("description")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("(no description)");
    let approvals = info
        .get("approvals")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);
    println!("Change {prefix} ({cid})");
    println!("  rev: {rev_str}");
    println!("  status: {status}  by: {by}  approvals: {approvals}");
    println!("  description: {desc}");
    let changes = df
        .get("changes")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if changes.is_empty() {
        println!("  changed files: (none)");
    } else {
        println!("  diff summary:");
        print_diff_stat(&summarize_diff_stat(changes));
    }
    if let Ok((addr, pk, tok)) = require_brain_and_token(cfg, ctx, "review")
        && let Ok((c_val, _)) = call_brain_op(
            &addr,
            pk,
            Some(&tok),
            "comments",
            WireOp::Comments {
                repo: ctx.repo_id.clone(),
                change_id: cid.as_uuid(),
            },
            Vec::new(),
        )
        .await
    {
        let threads = parse_review_threads_from_value(&c_val);
        if !threads.is_empty() {
            println!("  review threads ({}):", threads.len());
            for t in &threads {
                let loc = match (&t.path, t.line) {
                    (Some(p), Some(l)) => format!("{p}:{l}"),
                    (Some(p), None) => p.clone(),
                    _ => "general".to_owned(),
                };
                println!("    - thread {} ({loc}, {} post(s))", t.thread_id, t.comments.len());
            }
        }
    }
    Ok(())
}

async fn handle_blame(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    args: BlameArgs,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if args.start_line == Some(0) || args.end_line == Some(0) {
        return Err(CliError::syntax(
            "Line numbers for 'wot blame' are 1-based and must be >= 1.",
            "wot blame <path> --start-line 1 --end-line 50",
        ));
    }
    if let (Some(s), Some(e)) = (args.start_line, args.end_line)
        && e < s
    {
        return Err(CliError::syntax(
            format!("'--end-line' ({e}) must be >= '--start-line' ({s})."),
            format!("wot blame {} --start-line {e} --end-line {s}", args.path),
        ));
    }
    let norm_path = normalize_cli_repo_path(&args.path);
    let rev_label = args.rev.as_deref().unwrap_or("@");

    let local_res: Result<serde_json::Value, CliError> = if ctx.is_plain() {
        let marker = ctx.marker.clone().unwrap_or(WorkspaceMarker {
            ws_id: ctx.ws_id.clone(),
            repo_id: ctx.repo_id.clone(),
            mode: WorkspaceMarkerMode::Plain,
            brain_addr: None,
            local_store_dir: None,
            prompts_dir: None,
            sparse_paths: Vec::new(),
        });
        let plain_cfg = plain_config_for_workspace(cfg, &ctx.ws_root, Some(&marker));
        let daemon = WorkstationDaemon::open(plain_cfg)?;
        let stored = load_stored_session(cfg).ok().flatten();
        let base_caller = build_caller_session(cfg, stored.as_ref());
        let effective_caller = match env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty()) {
            Some(tok) => {
                wot_workstation::resolve_agent_session_from_store(daemon.local_store().as_ref(), &tok)?
            }
            None => base_caller,
        };
        register_plain_workspace(&daemon, &ctx.ws_root, &marker)?;
        let lines = wot_workstation::scm_blame_at(
            &daemon,
            &effective_caller,
            &ctx.ws_root,
            &norm_path,
            args.rev.as_deref(),
            args.start_line,
            args.end_line,
        )?;
        let first_ln = args.start_line.or_else(|| lines.first().map(|l| l.line_no));
        let last_ln = args.end_line.or_else(|| lines.last().map(|l| l.line_no));
        Ok(serde_json::json!({
            "path": norm_path,
            "rev": rev_label,
            "start_line": first_ln,
            "end_line": last_ln,
            "lines": lines,
        }))
    } else {
        match DaemonClient::connect_or_start(cfg, config_path, true).await {
            Ok(client) => {
                let frame = client
                    .api_call(
                        "ws_blame",
                        serde_json::json!({
                            "ws_id": ctx.ws_id,
                            "ws_root": ctx.ws_root.to_string_lossy(),
                            "path": norm_path,
                            "rev": args.rev,
                            "start_line": args.start_line,
                            "end_line": args.end_line,
                        }),
                        Vec::new(),
                    )
                    .await?;
                Ok(frame.reply.data.unwrap_or_default())
            }
            Err(err) => {
                let no_auto = env::var("WOT_NO_AUTO_DAEMON").is_ok_and(|v| v == "1" || v == "true");
                if !no_auto {
                    Err(err)
                } else if let Some(ref marker) = ctx.marker {
                    let daemon = WorkstationDaemon::open(cfg.clone())?;
                    let stored = load_stored_session(cfg).ok().flatten();
                    let base_caller = build_caller_session(cfg, stored.as_ref());
                    let effective_caller =
                        match env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty()) {
                            Some(tok) => wot_workstation::resolve_agent_session_from_store(
                                daemon.local_store().as_ref(),
                                &tok,
                            )?,
                            None => base_caller,
                        };
                    daemon.register_workspace_from_marker(&ctx.ws_root, marker)?;
                    let lines = wot_workstation::scm_blame_at(
                        &daemon,
                        &effective_caller,
                        &ctx.ws_root,
                        &norm_path,
                        args.rev.as_deref(),
                        args.start_line,
                        args.end_line,
                    )?;
                    let first_ln = args.start_line.or_else(|| lines.first().map(|l| l.line_no));
                    let last_ln = args.end_line.or_else(|| lines.last().map(|l| l.line_no));
                    Ok(serde_json::json!({
                        "path": norm_path,
                        "rev": rev_label,
                        "start_line": first_ln,
                        "end_line": last_ln,
                        "lines": lines,
                    }))
                } else {
                    Err(err)
                }
            }
        }
    };

    let val = match local_res {
        Ok(v) => v,
        Err(local_err) => {
            if !ctx.is_plain()
                && let Ok((addr, pk, tok)) = require_brain_and_token(cfg, ctx, "blame")
            {
                let at = match args.rev.as_deref() {
                    None | Some("@") => wot_proto::AtSelector::MainTip,
                    Some(raw) => raw.parse::<wot_proto::AtSelector>().unwrap_or_else(|_| {
                        wot_proto::AtSelector::KToZ(raw.to_owned())
                    }),
                };
                match call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "blame",
                    WireOp::Blame {
                        repo: ctx.repo_id.clone(),
                        path: norm_path.clone(),
                        at,
                        start_line: args.start_line,
                        end_line: args.end_line,
                    },
                    Vec::new(),
                )
                .await
                {
                    Ok((remote_val, _)) => remote_val,
                    Err(_) => return Err(local_err),
                }
            } else {
                return Err(local_err);
            }
        }
    };

    validate_fields_if_present(&val, fields)?;
    if json_out {
        return print_json_value(&val, fields);
    }
    let lines = val
        .get("lines")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if lines.is_empty() {
        println!("(empty file)");
        return Ok(());
    }
    for l in lines {
        let ln = l.get("line_no").and_then(|v| v.as_u64()).unwrap_or(0);
        let by = l
            .get("by")
            .and_then(|v| v.as_str())
            .or_else(|| l.pointer("/by_chain/user_id").and_then(|v| v.as_str()))
            .unwrap_or("-");
        let origin = if let Some(seq) = l.get("main_seq").and_then(|v| v.as_u64()).filter(|&n| n > 0)
        {
            format!("main@{seq}")
        } else if let Some(cp) = l
            .get("change_prefix")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            cp.to_owned()
        } else {
            let rev_s = l
                .get("rev")
                .or_else(|| l.get("rev_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let short = rev_s.strip_prefix("blake3:").unwrap_or(rev_s);
            short[..short.len().min(8)].to_owned()
        };
        let text = l.get("text").and_then(|v| v.as_str()).unwrap_or("");
        println!("{origin:<10} ({by}) {ln:>4}: {text}");
    }
    Ok(())
}

async fn handle_revert(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    args: RevertArgs,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    let norm_path = normalize_cli_repo_path(&args.path);
    let revert_all = args.all || args.hunk.is_none();

    let val = if ctx.is_plain() {
        let marker = ctx.marker.clone().unwrap_or(WorkspaceMarker {
            ws_id: ctx.ws_id.clone(),
            repo_id: ctx.repo_id.clone(),
            mode: WorkspaceMarkerMode::Plain,
            brain_addr: None,
            local_store_dir: None,
            prompts_dir: None,
            sparse_paths: Vec::new(),
        });
        let plain_cfg = plain_config_for_workspace(cfg, &ctx.ws_root, Some(&marker));
        let daemon = WorkstationDaemon::open(plain_cfg)?;
        let stored = load_stored_session(cfg).ok().flatten();
        let base_caller = build_caller_session(cfg, stored.as_ref());
        let effective_caller = match env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty()) {
            Some(tok) => {
                wot_workstation::resolve_agent_session_from_store(daemon.local_store().as_ref(), &tok)?
            }
            None => base_caller,
        };
        register_plain_workspace(&daemon, &ctx.ws_root, &marker)?;
        if revert_all {
            let rep = wot_workstation::scm_revert_file(&daemon, &effective_caller, &ctx.ws_root, &norm_path)?;
            serde_json::to_value(rep).unwrap_or_default()
        } else if let Some(idx) = args.hunk {
            let rep = wot_workstation::scm_revert_hunk(&daemon, &effective_caller, &ctx.ws_root, &norm_path, idx)?;
            serde_json::to_value(rep).unwrap_or_default()
        } else {
            unreachable!()
        }
    } else {
        match DaemonClient::connect_or_start(cfg, config_path, true).await {
            Ok(client) => {
                let frame = client
                    .api_call(
                        "ws_revert",
                        serde_json::json!({
                            "ws_id": ctx.ws_id,
                            "ws_root": ctx.ws_root.to_string_lossy(),
                            "path": norm_path,
                            "hunk_idx": args.hunk,
                            "all": revert_all,
                        }),
                        Vec::new(),
                    )
                    .await?;
                frame.reply.data.unwrap_or_default()
            }
            Err(err) => {
                let no_auto = env::var("WOT_NO_AUTO_DAEMON").is_ok_and(|v| v == "1" || v == "true");
                if !no_auto {
                    return Err(err);
                }
                let marker = ctx.marker.as_ref().ok_or(err)?;
                let daemon = WorkstationDaemon::open(cfg.clone())?;
                let stored = load_stored_session(cfg).ok().flatten();
                let base_caller = build_caller_session(cfg, stored.as_ref());
                let effective_caller =
                    match env::var("WOT_AGENT_TOKEN").ok().filter(|s| !s.is_empty()) {
                        Some(tok) => wot_workstation::resolve_agent_session_from_store(
                            daemon.local_store().as_ref(),
                            &tok,
                        )?,
                        None => base_caller,
                    };
                daemon.register_workspace_from_marker(&ctx.ws_root, marker)?;
                if revert_all {
                    let rep = wot_workstation::scm_revert_file(
                        &daemon,
                        &effective_caller,
                        &ctx.ws_root,
                        &norm_path,
                    )?;
                    serde_json::to_value(rep).unwrap_or_default()
                } else if let Some(idx) = args.hunk {
                    let rep = wot_workstation::scm_revert_hunk(
                        &daemon,
                        &effective_caller,
                        &ctx.ws_root,
                        &norm_path,
                        idx,
                    )?;
                    serde_json::to_value(rep).unwrap_or_default()
                } else {
                    unreachable!()
                }
            }
        }
    };

    validate_fields_if_present(&val, fields)?;
    if json_out {
        return print_json_value(&val, fields);
    }
    if let Some(idx) = args.hunk {
        let rem = val.get("remaining_hunks").and_then(|v| v.as_u64()).unwrap_or(0);
        println!("Reverted hunk #{idx} in '{norm_path}' ({rem} hunk(s) remaining).");
    } else {
        println!("Reverted '{norm_path}' in @.");
    }
    Ok(())
}

fn run_graph_tui(repo: &str, nodes: Vec<GraphNode>) -> Result<Option<GraphAction>, CliError> {
    let mut state = LogGraphState::new(repo, nodes);
    let (mut terminal, _guard) = enter_tui()?;
    loop {
        terminal.draw(|f| state.render(f, f.area()))?;
        if let Event::Key(key) = event::read()? {
            match state.handle_key(key) {
                GraphAction::Quit => return Ok(None),
                act @ (GraphAction::Switch(_) | GraphAction::Diff(_) | GraphAction::Inspect(_)) => {
                    return Ok(Some(act));
                }
                GraphAction::None => {}
            }
        }
    }
}

fn run_split_tui(
    prefix: &str,
    items: Vec<SplitFileItem>,
) -> Result<Option<SplitSelection>, CliError> {
    let mut state = SplitState::new(prefix, items);
    let (mut terminal, _guard) = enter_tui()?;
    loop {
        terminal.draw(|f| state.render(f, f.area()))?;
        if let Event::Key(key) = event::read()? {
            match state.handle_key(key) {
                SplitAction::Confirm(sel) => return Ok(Some(sel)),
                SplitAction::Cancel => return Ok(None),
                SplitAction::None => {}
            }
        }
    }
}

fn run_resolve_tui(
    items: Vec<ConflictFileItem>,
) -> Result<Option<Vec<(String, ConflictResolution)>>, CliError> {
    let mut state = ResolveState::new(items);
    let (mut terminal, _guard) = enter_tui()?;
    loop {
        terminal.draw(|f| state.render(f, f.area()))?;
        if let Event::Key(key) = event::read()? {
            match state.handle_key(key) {
                ResolveAction::Confirm(out) => return Ok(Some(out)),
                ResolveAction::Cancel => return Ok(None),
                ResolveAction::None => {}
            }
        }
    }
}

fn run_review_tui(mut state: ReviewState) -> Result<Vec<ReviewAction>, CliError> {
    let (mut terminal, _guard) = enter_tui()?;
    loop {
        terminal.draw(|f| state.render(f, f.area()))?;
        if let Event::Key(key) = event::read()?
            && state.handle_key(key) == ReviewAction::Quit
        {
            return Ok(state.actions);
        }
    }
}

// ─────────────────────────────── Forge & Attachments ─────────────────────────────

const CLI_INLINE_STAGE_MAX_BYTES: usize = 2 * 1024 * 1024;
const CLI_UPLOAD_CHUNK_BYTES: usize = 1024 * 1024;

fn sniff_cli_content_type(bytes: &[u8], filename: &str) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return "image/jpeg";
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return "application/zip";
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return "video/mp4";
    }
    if bytes.starts_with(b"\x1a\x45\xdf\xa3") {
        return "video/webm";
    }
    let ext = filename.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if matches!(ext.as_str(), "txt" | "log" | "md" | "json" | "toml" | "csv")
        && std::str::from_utf8(bytes).is_ok()
    {
        return "text/plain";
    }
    "application/octet-stream"
}

async fn upload_one_cli_attachment(
    addr: &str,
    pk: [u8; 32],
    tok: &str,
    repo: &str,
    file_path: &Path,
    filename_override: Option<&str>,
) -> Result<serde_json::Value, CliError> {
    let bytes = std::fs::read(file_path).map_err(|e| {
        CliError::domain(
            format!("Cannot read attachment '{}': {e}", file_path.display()),
            vec![format!("path: {}", file_path.display())],
            "wot st",
        )
    })?;
    if bytes.is_empty() {
        return Err(CliError::syntax(
            format!("Attachment '{}' is empty (0 bytes).", file_path.display()),
            format!("wot attach upload {}", file_path.display()),
        ));
    }
    let default_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment.bin");
    let filename = filename_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .to_owned();
    let content_type = sniff_cli_content_type(&bytes[..bytes.len().min(4096)], &filename).to_owned();

    if bytes.len() <= CLI_INLINE_STAGE_MAX_BYTES {
        let (val, _) = call_brain_op(
            addr,
            pk,
            Some(tok),
            "attach upload",
            WireOp::AttachmentStage {
                repo: repo.to_owned(),
                filename,
                content_type,
                data_b64: None,
            },
            bytes,
        )
        .await?;
        return Ok(val);
    }

    let total_len = bytes.len() as u64;
    let (init_val, _) = call_brain_op(
        addr,
        pk,
        Some(tok),
        "attach upload init",
        WireOp::AttachmentUploadInit {
            repo: repo.to_owned(),
            filename,
            content_type,
            total_len,
        },
        Vec::new(),
    )
    .await?;
    let stage_id = init_val
        .get("stage_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::domain("Brain omitted stage_id on attachment_upload_init", Vec::new(), "wot attach upload"))?
        .to_owned();

    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = (offset + CLI_UPLOAD_CHUNK_BYTES).min(bytes.len());
        let chunk = bytes[offset..end].to_vec();
        let _ = call_brain_op(
            addr,
            pk,
            Some(tok),
            "attach upload chunk",
            WireOp::AttachmentUploadChunk {
                repo: repo.to_owned(),
                stage_id: stage_id.clone(),
                offset: offset as u64,
                chunk_b64: None,
            },
            chunk,
        )
        .await?;
        offset = end;
    }

    let (finish_val, _) = call_brain_op(
        addr,
        pk,
        Some(tok),
        "attach upload finish",
        WireOp::AttachmentUploadFinish {
            repo: repo.to_owned(),
            stage_id,
        },
        Vec::new(),
    )
    .await?;
    Ok(finish_val)
}

async fn stage_cli_attachments(
    addr: &str,
    pk: [u8; 32],
    tok: &str,
    repo: &str,
    paths: &[PathBuf],
) -> Result<Vec<String>, CliError> {
    let mut ids = Vec::with_capacity(paths.len());
    for p in paths {
        let staged = upload_one_cli_attachment(addr, pk, tok, repo, p, None).await?;
        let uid = staged
            .get("upload_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CliError::domain("Brain omitted upload_id after staging attachment", Vec::new(), "wot attach upload"))?;
        ids.push(uid.to_owned());
    }
    Ok(ids)
}

async fn handle_issue(
    cfg: &WorkstationConfig,
    config_path: Option<&Path>,
    ctx: &WorkspaceContext,
    cmd: IssueCmd,
    fields: JsonFieldsOpts<'_>,
    json_out: bool,
) -> Result<(), CliError> {
    let (addr, pk, tok) = require_brain_and_token(cfg, ctx, "issue")?;
    let data = match cmd.sub {
        IssueSub::List { status, limit } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue list",
                WireOp::ThreadList {
                    repo: ctx.repo_id.clone(),
                    kind: Some("issue".to_owned()),
                    status,
                    limit,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        IssueSub::View { num } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue view",
                WireOp::ThreadGet {
                    repo: ctx.repo_id.clone(),
                    num,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        IssueSub::Create {
            title,
            body,
            labels,
            assignees,
            path_scope,
            attach,
            upload_ids: extra_upload_ids,
        } => {
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &attach).await?;
            upload_ids.extend(extra_upload_ids);
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue create",
                WireOp::ThreadCreate {
                    repo: ctx.repo_id.clone(),
                    kind: "issue".to_owned(),
                    title,
                    body,
                    labels,
                    assignees,
                    category: None,
                    path_scope: path_scope.map(|p| normalize_cli_repo_path(&p)),
                    upload_ids,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        IssueSub::Edit {
            num,
            title,
            body,
            labels,
            assignees,
            attach,
            upload_ids: extra_upload_ids,
        } => {
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &attach).await?;
            upload_ids.extend(extra_upload_ids);
            let mut res = if title.is_some()
                || body.is_some()
                || labels.is_some()
                || assignees.is_some()
                || upload_ids.is_empty()
            {
                call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "issue edit",
                    WireOp::ThreadEdit {
                        repo: ctx.repo_id.clone(),
                        num,
                        title,
                        body,
                        labels,
                        assignees,
                    },
                    Vec::new(),
                )
                .await?
                .0
            } else {
                serde_json::json!({ "num": num })
            };
            if !upload_ids.is_empty() {
                let post = call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "issue edit attach",
                    WireOp::ThreadPostCreate {
                        repo: ctx.repo_id.clone(),
                        num,
                        body: String::new(),
                        reply_to_seq: None,
                        upload_ids,
                    },
                    Vec::new(),
                )
                .await?
                .0;
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("attachment_post".to_owned(), post);
                }
            }
            res
        }
        IssueSub::Comment {
            num,
            body,
            reply_to,
            attach,
            upload_ids: extra_upload_ids,
        } => {
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &attach).await?;
            upload_ids.extend(extra_upload_ids);
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue comment",
                WireOp::ThreadPostCreate {
                    repo: ctx.repo_id.clone(),
                    num,
                    body,
                    reply_to_seq: reply_to,
                    upload_ids,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        IssueSub::Link {
            num,
            change,
            kind,
            unlink,
        } => {
            let cid = resolve_change_uuid(cfg, config_path, ctx, Some(&change)).await?;
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue link",
                WireOp::ThreadLinkChange {
                    repo: ctx.repo_id.clone(),
                    num,
                    change_id: cid.as_uuid().to_string(),
                    kind: Some(kind),
                    active: Some(!unlink),
                },
                Vec::new(),
            )
            .await?
            .0
        }
        IssueSub::Close { num, reason } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue close",
                WireOp::ThreadClose {
                    repo: ctx.repo_id.clone(),
                    num,
                    reason,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        IssueSub::Reopen { num } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "issue reopen",
                WireOp::ThreadReopen {
                    repo: ctx.repo_id.clone(),
                    num,
                },
                Vec::new(),
            )
            .await?
            .0
        }
    };
    print_json_or_pretty_fields(&data, fields, json_out)
}

async fn handle_discuss(
    ctx: &WorkspaceContext,
    cfg: &WorkstationConfig,
    cmd: DiscussCmd,
    fields: JsonFieldsOpts<'_>,
    json_out: bool,
) -> Result<(), CliError> {
    let (addr, pk, tok) = require_brain_and_token(cfg, ctx, "discuss")?;
    let data = match cmd.sub {
        DiscussSub::List { status, limit } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss list",
                WireOp::ThreadList {
                    repo: ctx.repo_id.clone(),
                    kind: Some("discussion".to_owned()),
                    status,
                    limit,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        DiscussSub::View { num } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss view",
                WireOp::ThreadGet {
                    repo: ctx.repo_id.clone(),
                    num,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        DiscussSub::Create {
            title,
            body,
            category,
            path_scope,
            attach,
            upload_ids: extra_upload_ids,
        } => {
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &attach).await?;
            upload_ids.extend(extra_upload_ids);
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss create",
                WireOp::ThreadCreate {
                    repo: ctx.repo_id.clone(),
                    kind: "discussion".to_owned(),
                    title,
                    body,
                    labels: Vec::new(),
                    assignees: Vec::new(),
                    category: Some(category),
                    path_scope: path_scope.map(|p| normalize_cli_repo_path(&p)),
                    upload_ids,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        DiscussSub::Edit {
            num,
            title,
            body,
            attach,
            upload_ids: extra_upload_ids,
        } => {
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &attach).await?;
            upload_ids.extend(extra_upload_ids);
            let mut res = if title.is_some() || body.is_some() || upload_ids.is_empty() {
                call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "discuss edit",
                    WireOp::ThreadEdit {
                        repo: ctx.repo_id.clone(),
                        num,
                        title,
                        body,
                        labels: None,
                        assignees: None,
                    },
                    Vec::new(),
                )
                .await?
                .0
            } else {
                serde_json::json!({ "num": num })
            };
            if !upload_ids.is_empty() {
                let post = call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "discuss edit attach",
                    WireOp::ThreadPostCreate {
                        repo: ctx.repo_id.clone(),
                        num,
                        body: String::new(),
                        reply_to_seq: None,
                        upload_ids,
                    },
                    Vec::new(),
                )
                .await?
                .0;
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("attachment_post".to_owned(), post);
                }
            }
            res
        }
        DiscussSub::Comment {
            num,
            body,
            reply_to,
            attach,
            upload_ids: extra_upload_ids,
        } => {
            let mut upload_ids =
                stage_cli_attachments(&addr, pk, &tok, &ctx.repo_id, &attach).await?;
            upload_ids.extend(extra_upload_ids);
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss comment",
                WireOp::ThreadPostCreate {
                    repo: ctx.repo_id.clone(),
                    num,
                    body,
                    reply_to_seq: reply_to,
                    upload_ids,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        DiscussSub::AcceptAnswer { num, post_seq } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss accept-answer",
                WireOp::ThreadAcceptAnswer {
                    repo: ctx.repo_id.clone(),
                    num,
                    post_seq,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        DiscussSub::Promote { num } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss promote",
                WireOp::ThreadPromote {
                    repo: ctx.repo_id.clone(),
                    num,
                },
                Vec::new(),
            )
            .await?
            .0
        }
        DiscussSub::Lock { num, unlock } => {
            call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "discuss lock",
                WireOp::ThreadLock {
                    repo: ctx.repo_id.clone(),
                    num,
                    locked: !unlock,
                },
                Vec::new(),
            )
            .await?
            .0
        }
    };
    print_json_or_pretty_fields(&data, fields, json_out)
}

async fn handle_attach(
    ctx: &WorkspaceContext,
    cfg: &WorkstationConfig,
    cmd: AttachCmd,
    fields: JsonFieldsOpts<'_>,
    json_out: bool,
) -> Result<(), CliError> {
    let (addr, pk, tok) = require_brain_and_token(cfg, ctx, "attach")?;
    match cmd.sub {
        AttachSub::Upload { file, filename } => {
            let val = upload_one_cli_attachment(&addr, pk, &tok, &ctx.repo_id, &file, filename.as_deref()).await?;
            print_json_or_pretty_fields(&val, fields, json_out)
        }
        AttachSub::Info { attachment_id } => {
            let (val, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "attach info",
                WireOp::AttachmentInfo {
                    repo: ctx.repo_id.clone(),
                    attachment_id,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty_fields(&val, fields, json_out)
        }
        AttachSub::Download { attachment_id, out } => {
            let (info, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "attach info",
                WireOp::AttachmentInfo {
                    repo: ctx.repo_id.clone(),
                    attachment_id: attachment_id.clone(),
                },
                Vec::new(),
            )
            .await?;
            if info.get("purged").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Err(CliError::from_wire(
                    wot_proto::WireErrorCode::Purged,
                    "Attachment has been physically purged (410 Gone).",
                    vec![format!("attachment_id: {attachment_id}")],
                    format!("wot attach info {attachment_id}"),
                ));
            }
            let blob_str = info
                .get("blob_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CliError::domain("Attachment info lacks blob_id", Vec::new(), "wot attach info"))?;
            let blob_id: ObjectId = blob_str.parse().map_err(|_| {
                CliError::from_wire(wot_proto::WireErrorCode::MissingObject, "Invalid blob digest", Vec::new(), "wot verify")
            })?;
            let total_len = info.get("byte_len").and_then(|v| v.as_u64()).unwrap_or(0);
            let default_fname = info
                .get("filename")
                .and_then(|v| v.as_str())
                .and_then(|s| Path::new(s).file_name())
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                .unwrap_or("attachment.bin")
                .to_owned();

            let mut all_bytes = Vec::with_capacity(usize::try_from(total_len).unwrap_or(0).min(16 * 1024 * 1024));
            let mut offset = 0u64;
            while offset < total_len || offset == 0 {
                let (hdr, chunk) = call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "attach download",
                    WireOp::StreamBlob {
                        repo: Some(ctx.repo_id.clone()),
                        id: blob_id,
                        offset: Some(offset),
                        len: Some(CLI_UPLOAD_CHUNK_BYTES as u64),
                        attachment_id: Some(attachment_id.clone()),
                    },
                    Vec::new(),
                )
                .await?;
                let eof = hdr.get("eof").and_then(|v| v.as_bool()).unwrap_or(true);
                if !chunk.is_empty() {
                    offset = offset.saturating_add(chunk.len() as u64);
                    all_bytes.extend_from_slice(&chunk);
                }
                if eof || chunk.is_empty() {
                    break;
                }
            }

            let write_stdout = out.as_ref().is_some_and(|p| p == Path::new("-"));
            if write_stdout {
                io::stdout().write_all(&all_bytes)?;
                io::stdout().flush()?;
            } else {
                let dest = out.unwrap_or_else(|| PathBuf::from(&default_fname));
                std::fs::write(&dest, &all_bytes)?;
                let meta = serde_json::json!({
                    "attachment_id": attachment_id,
                    "path": dest.display().to_string(),
                    "byte_len": all_bytes.len(),
                    "blob_id": blob_str,
                });
                validate_fields_if_present(&meta, fields)?;
                if json_out {
                    print_json_value(&meta, fields)?;
                } else {
                    println!("Downloaded {} ({} bytes) -> {}", attachment_id, all_bytes.len(), dest.display());
                }
            }
            Ok(())
        }
    }
}

async fn handle_kek(
    cfg: &WorkstationConfig,
    cmd: KekCmd,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    use base64::Engine as _;
    use wot_model::kek::SealedKekFile;

    ensure_not_agent_token("wot admin kek")?;

    let map_kek_err = |e: wot_model::kek::KekError| {
        CliError::domain(
            format!("KEK error: {e}"),
            Vec::new(),
            "wot admin kek init --path /etc/wotd/media.kek",
        )
    };

    match cmd.sub {
        KekSub::Init { path, force } => {
            let kek = SealedKekFile::init_new(&path, force).map_err(map_kek_err)?;
            let out = serde_json::json!({
                "path": path.display().to_string(),
                "version": kek.version,
                "active_kek_id": kek.active_kek_id,
                "initialized": true,
            });
            print_json_or_pretty_fields(&out, fields, json_out)
        }
        KekSub::Rotate { path } => {
            let mut kek = SealedKekFile::load_checked(&path).map_err(map_kek_err)?;
            let new_id = kek.rotate().map_err(map_kek_err)?;
            kek.save_atomic(&path).map_err(map_kek_err)?;
            let out = serde_json::json!({
                "path": path.display().to_string(),
                "active_kek_id": new_id,
                "key_count": kek.keys.len(),
                "rotated": true,
            });
            print_json_or_pretty_fields(&out, fields, json_out)
        }
        KekSub::Rewrap { path, old_kek_id } => {
            ensure_not_agent_token("wot kek rewrap")?;
            let kek = SealedKekFile::load_checked(&path).map_err(map_kek_err)?;
            let (addr, pk, tok) = require_brain_only(cfg, "kek rewrap")?;
            let (list_val, _) = call_brain_op(
                &addr,
                pk,
                Some(&tok),
                "kek rewrap list",
                WireOp::AttachmentS3ListDeks { old_kek_id },
                Vec::new(),
            )
            .await?;

            let empty = Vec::new();
            let items = list_val
                .get("items")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            let b64 = base64::engine::general_purpose::STANDARD;
            let mut rewrapped_count = 0usize;
            let mut skipped_count = 0usize;

            for item in items {
                let Some(repo) = item.get("repo").and_then(|v| v.as_str()) else {
                    skipped_count += 1;
                    continue;
                };
                let Some(att_str) = item.get("attachment_id").and_then(|v| v.as_str()) else {
                    skipped_count += 1;
                    continue;
                };
                let Some(meta_b64) = item.get("s3_enc_meta_b64").and_then(|v| v.as_str()) else {
                    skipped_count += 1;
                    continue;
                };
                let cur_kek_id = item.get("kek_id").and_then(|v| v.as_u64()).unwrap_or(0);
                if cur_kek_id == u64::from(kek.active_kek_id) {
                    skipped_count += 1;
                    continue;
                }
                let att_uuid = uuid::Uuid::parse_str(att_str).map_err(|_| {
                    CliError::domain(format!("Invalid attachment UUID `{att_str}`"), Vec::new(), "wot verify --brain")
                })?;
                let old_meta = b64.decode(meta_b64.as_bytes()).map_err(|_| {
                    CliError::domain("Invalid base64 in s3_enc_meta_b64", Vec::new(), "wot verify --brain")
                })?;
                let (_next_meta, next_encoded) = kek
                    .rewrap_meta(repo, att_uuid.as_bytes(), &old_meta)
                    .map_err(map_kek_err)?;
                let next_b64 = b64.encode(next_encoded);
                let _ = call_brain_op(
                    &addr,
                    pk,
                    Some(&tok),
                    "kek rewrap update",
                    WireOp::AttachmentS3Rewrap {
                        repo: repo.to_owned(),
                        attachment_id: att_str.to_owned(),
                        s3_enc_meta_b64: next_b64,
                    },
                    Vec::new(),
                )
                .await?;
                rewrapped_count += 1;
            }

            let out = serde_json::json!({
                "path": path.display().to_string(),
                "active_kek_id": kek.active_kek_id,
                "rewrapped_count": rewrapped_count,
                "skipped_count": skipped_count,
            });
            print_json_or_pretty_fields(&out, fields, json_out)
        }
    }
}

fn validate_inspect_args(args: &InspectArgs) -> Result<(), CliError> {
    let has_code_flag = !args.paths.is_empty()
        || !args.symbols.is_empty()
        || args.from.is_some()
        || args.to.is_some()
        || args.direction.is_some()
        || args.depth.is_some()
        || args.detail.is_some()
        || args.limit.is_some()
        || args.cursor.is_some()
        || args.budget_tokens.is_some()
        || args.compare.is_some()
        || args.refresh
        || args.include_heuristic
        || args.cold_index
        || args.rev.is_some()
        || args.local_sparse;

    if !args.map && !args.impact {
        if has_code_flag {
            return Err(CliError::new(
                wot_proto::ExitCode::CliSyntax,
                "Code graph flags on 'wot inspect' require either --map or --impact.",
                vec![
                    "Use --map for repository architecture or --impact for blast-radius analysis."
                        .to_owned(),
                ],
                "wot inspect --map",
            ));
        }
        return Ok(());
    }

    if args.map {
        if !args.symbols.is_empty()
            || args.from.is_some()
            || args.to.is_some()
            || args.direction.is_some()
            || args.include_heuristic
            || args.cold_index
        {
            return Err(CliError::new(
                wot_proto::ExitCode::CliSyntax,
                "Impact-only flags (--symbol, --from, --to, --direction, --include-heuristic, --cold-index) cannot be combined with --map.",
                Vec::new(),
                "wot inspect --impact",
            ));
        }
        if let Some(d) = args.depth
            && (d == 0 || d > 6)
        {
            return Err(CliError::new(
                wot_proto::ExitCode::CliSyntax,
                format!("Invalid --depth {d}: out of bounds (allowed 1..=6)."),
                vec!["Map depth is capped at 6 levels.".to_owned()],
                "wot inspect --map --depth 6",
            ));
        }
        if let Some(ref detail) = args.detail {
            let lower = detail.trim().to_ascii_lowercase();
            if !matches!(lower.as_str(), "brief" | "standard" | "full") {
                return Err(CliError::new(
                    wot_proto::ExitCode::CliSyntax,
                    format!("Invalid --detail '{detail}': expected 'brief', 'standard', or 'full'."),
                    Vec::new(),
                    "wot inspect --map --detail brief",
                ));
            }
        }
        return Ok(());
    }

    // args.impact == true
    if args.detail.is_some() || args.compare.is_some() || args.refresh {
        return Err(CliError::new(
            wot_proto::ExitCode::CliSyntax,
            "Map-only flags (--detail, --compare, --refresh) cannot be combined with --impact.",
            Vec::new(),
            "wot inspect --map",
        ));
    }
    if args.from.is_some() != args.to.is_some() {
        return Err(CliError::new(
            wot_proto::ExitCode::CliSyntax,
            "Both --from and --to must be specified for shortest-path impact queries.",
            vec!["Provide both start and destination targets.".to_owned()],
            "wot inspect --impact --from <TARGET> --to <TARGET>",
        ));
    }
    if let Some(d) = args.depth
        && (d == 0 || d > 6)
    {
        return Err(CliError::new(
            wot_proto::ExitCode::CliSyntax,
            format!("Invalid --depth {d}: out of bounds (allowed 1..=6)."),
            vec!["Impact traversal depth is capped at 6 hops.".to_owned()],
            "wot inspect --impact --depth 6",
        ));
    }
    if let Some(ref dir) = args.direction {
        let lower = dir.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "callers" | "callees" | "both") {
            return Err(CliError::new(
                wot_proto::ExitCode::CliSyntax,
                format!("Invalid --direction '{dir}': expected 'callers', 'callees', or 'both'."),
                Vec::new(),
                "wot inspect --impact --direction callers",
            ));
        }
    }
    Ok(())
}

fn normalize_inspect_subcommand(args: &mut InspectArgs) -> Result<(), CliError> {
    let Some(sub) = args.sub.take() else {
        return Ok(());
    };
    if args.map || args.impact {
        return Err(CliError::syntax(
            "Do not combine 'wot inspect <ws|map|impact>' subcommands with legacy '--map' or '--impact' flags.",
            "wot inspect map",
        ));
    }
    match *sub {
        InspectSub::Ws { ws_id } => {
            if ws_id.is_some() {
                args.ws_id = ws_id;
            }
        }
        InspectSub::Map {
            paths,
            depth,
            detail,
            budget_tokens,
            compare,
            refresh,
            rev,
            local_sparse,
        } => {
            args.map = true;
            if !paths.is_empty() {
                args.paths = paths;
            }
            if depth.is_some() {
                args.depth = depth;
            }
            if detail.is_some() {
                args.detail = detail;
            }
            if budget_tokens.is_some() {
                args.budget_tokens = budget_tokens;
            }
            if compare.is_some() {
                args.compare = compare;
            }
            if refresh {
                args.refresh = true;
            }
            if rev.is_some() {
                args.rev = rev;
            }
            if local_sparse {
                args.local_sparse = true;
            }
        }
        InspectSub::Impact {
            paths,
            symbols,
            from,
            to,
            direction,
            depth,
            limit,
            cursor,
            budget_tokens,
            include_heuristic,
            cold_index,
            rev,
            local_sparse,
        } => {
            args.impact = true;
            if !paths.is_empty() {
                args.paths = paths;
            }
            if !symbols.is_empty() {
                args.symbols = symbols;
            }
            if from.is_some() {
                args.from = from;
            }
            if to.is_some() {
                args.to = to;
            }
            if direction.is_some() {
                args.direction = direction;
            }
            if depth.is_some() {
                args.depth = depth;
            }
            if limit.is_some() {
                args.limit = limit;
            }
            if cursor.is_some() {
                args.cursor = cursor;
            }
            if budget_tokens.is_some() {
                args.budget_tokens = budget_tokens;
            }
            if include_heuristic {
                args.include_heuristic = true;
            }
            if cold_index {
                args.cold_index = true;
            }
            if rev.is_some() {
                args.rev = rev;
            }
            if local_sparse {
                args.local_sparse = true;
            }
        }
    }
    Ok(())
}

fn normalize_symbols_subcommand(args: &mut SymbolsArgs) -> Result<(), CliError> {
    let Some(sub) = args.sub.take() else {
        return Ok(());
    };
    match sub {
        SymbolsSub::Ingest {
            scip_path,
            rev,
            local_sparse,
        } => {
            if args.ingest.is_some()
                || args.query.is_some()
                || args.prefix
                || args.kind.is_some()
                || args.role.is_some()
                || !args.paths.is_empty()
                || args.limit.is_some()
                || args.cursor.is_some()
            {
                return Err(CliError::syntax(
                    "'wot symbols ingest <SCIP_PATH>' cannot be combined with symbol query flags.",
                    "wot symbols ingest index.scip",
                ));
            }
            args.ingest = Some(scip_path);
            if rev.is_some() {
                args.rev = rev;
            }
            if local_sparse {
                args.local_sparse = true;
            }
        }
    }
    Ok(())
}

fn validate_symbols_args(args: &SymbolsArgs) -> Result<(), CliError> {
    if let Some(ref role) = args.role {
        let lower = role.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "def" | "ref" | "all" | "definition" | "reference") {
            return Err(CliError::new(
                wot_proto::ExitCode::CliSyntax,
                format!("Invalid --role '{role}': expected 'def', 'ref', or 'all'."),
                Vec::new(),
                "wot symbols --prefix --role def",
            ));
        }
    }
    if args.ingest.is_none()
        && args.query.as_deref().is_none_or(|s| s.trim().is_empty())
        && !args.prefix
        && args.kind.is_none()
        && args.paths.is_empty()
        && args.cursor.is_none()
    {
        return Err(CliError::new(
            wot_proto::ExitCode::CliSyntax,
            "Specify a symbol query (or pass --prefix, --kind, --path, or --ingest <SCIP_PATH>).",
            Vec::new(),
            "wot symbols --prefix",
        ));
    }
    Ok(())
}

const PRESERVED_ENVELOPE_KEYS: &[&str] = &[
    "truncated",
    "truncation_reason",
    "next_cursor",
    "coverage",
];

fn is_known_empty_row_field(container: &str, field: &str) -> bool {
    match container {
        "hits" => matches!(field, "path" | "line_no" | "line_text" | "text"),
        "symbols" => matches!(
            field,
            "name"
                | "symbol"
                | "role"
                | "kind"
                | "path"
                | "line"
                | "column"
                | "end_line"
                | "end_column"
                | "language"
                | "signature"
                | "enclosing_start_line"
                | "enclosing_end_line"
                | "doc_byte_len"
        ),
        "nodes" => matches!(
            field,
            "idx"
                | "kind"
                | "path"
                | "pkg_id"
                | "qname"
                | "symbol_kind"
                | "line"
                | "depth"
                | "hub_dampened"
                | "is_test"
        ),
        "edges" => matches!(field, "from" | "to" | "edge_kind" | "confidence" | "line" | "cycle"),
        "paths_found" => matches!(field, "node_indices" | "edge_indices"),
        "packages" => matches!(
            field,
            "id"
                | "name"
                | "adapter"
                | "dir"
                | "manifest_path"
                | "workspace_deps"
                | "reverse_dep_count"
                | "file_count"
                | "exports"
        ),
        "directories" => matches!(field, "dir" | "primary_lang" | "file_count" | "lang_counts"),
        "hubs" => matches!(field, "path" | "name" | "kind" | "line" | "in_degree" | "signature"),
        "owners" => matches!(field, "dir" | "owners" | "inherit"),
        "checks" => matches!(
            field,
            "name"
                | "kind"
                | "cmd"
                | "inputs"
                | "package_adapter"
                | "outputs"
                | "env_allow"
                | "timeout_secs"
                | "passed"
                | "exit_code"
                | "cached"
        ),
        "files" => matches!(
            field,
            "path"
                | "op"
                | "hash"
                | "is_conflict"
                | "symlink_fallback"
                | "insertions"
                | "deletions"
        ),
        "entries" => matches!(
            field,
            "seq"
                | "change_id"
                | "by"
                | "desc"
                | "rev"
                | "change_prefix"
                | "parents"
                | "parent_change_ids"
                | "is_current"
                | "has_conflicts"
                | "unsynced"
                | "by_name"
                | "by_email"
                | "status"
                | "op_seq"
                | "op_id"
                | "cmd"
                | "active"
        ),
        "changes" => matches!(field, "path" | "op" | "unified" | "old_path" | "new_kind"),
        "checkpoints" => matches!(
            field,
            "name"
                | "repo_id"
                | "ws_id"
                | "tree_id"
                | "created_ns"
                | "description"
                | "created_by"
                | "entry_count"
        ),
        "candidates" => matches!(
            field,
            "rev_id"
                | "short_rev"
                | "change_id"
                | "change_prefix"
                | "description"
                | "commit_ns"
                | "changed_files"
                | "has_purged_content"
                | "missing_objects"
        ),
        "conflicts" => matches!(
            field,
            "path"
                | "base_label"
                | "mine_label"
                | "incoming_label"
                | "base_text"
                | "mine_text"
                | "incoming_text"
        ),
        "commands" => matches!(
            field,
            "name"
                | "canonical"
                | "aliases"
                | "category"
                | "audience"
                | "safe_for_agents"
                | "mutates_state"
                | "works_in_plain_mode"
                | "requires_brain"
                | "requires_owner_session"
                | "requires_user_session"
                | "supports_json"
                | "supports_dry_run"
                | "agent_restrictions"
                | "summary"
        ),
        "categories" => matches!(field, "id" | "title" | "command_count"),
        "threads" => matches!(
            field,
            "thread_id" | "id" | "path" | "line" | "resolved" | "comments" | "posts"
        ),
        "warnings" | "radar_warnings" => matches!(
            field,
            "change_id" | "prefix" | "owner" | "by" | "paths" | "start_line" | "end_line"
        ),
        "lines" => matches!(
            field,
            "line_no"
                | "main_seq"
                | "rev"
                | "rev_id"
                | "by"
                | "change_prefix"
                | "summary"
                | "desc"
                | "ts"
                | "text"
        ),
        _ => false,
    }
}

fn single_path_matches(
    val: &serde_json::Value,
    path: &[&str],
    container_hint: Option<&str>,
) -> bool {
    if path.is_empty() {
        return true;
    }
    match val {
        serde_json::Value::Object(map) => {
            if let Some(v) = map.get(path[0]) {
                if path.len() == 1 {
                    return true;
                }
                return single_path_matches(v, &path[1..], Some(path[0]));
            }
            if container_hint.is_none() {
                for (k, v) in map {
                    if let serde_json::Value::Array(arr) = v {
                        if arr.is_empty() {
                            if path.len() == 1 && is_known_empty_row_field(k, path[0]) {
                                return true;
                            }
                        } else if arr.iter().any(|item| {
                            matches!(item, serde_json::Value::Object(_) | serde_json::Value::Array(_))
                                && single_path_matches(item, path, Some(k))
                        }) {
                            return true;
                        }
                    }
                }
            }
            false
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                if let Some(container) = container_hint {
                    return path.len() == 1 && is_known_empty_row_field(container, path[0]);
                }
                return true;
            }
            arr.iter()
                .any(|item| single_path_matches(item, path, container_hint))
        }
        _ => false,
    }
}

fn describe_allowed_fields(val: &serde_json::Value) -> Vec<String> {
    let mut ctx = Vec::new();
    match val {
        serde_json::Value::Object(map) => {
            let mut top: Vec<&str> = map.keys().map(String::as_str).collect();
            top.sort_unstable();
            if !top.is_empty() {
                ctx.push(format!("allowed top-level fields: {}", top.join(", ")));
            }
            for (k, v) in map {
                if let serde_json::Value::Array(arr) = v
                    && let Some(serde_json::Value::Object(first)) = arr.first()
                {
                    let mut row_keys: Vec<&str> = first.keys().map(String::as_str).collect();
                    row_keys.sort_unstable();
                    if !row_keys.is_empty() {
                        ctx.push(format!("allowed {k}.* fields: {}", row_keys.join(", ")));
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            if let Some(serde_json::Value::Object(first)) = arr.first() {
                let mut row_keys: Vec<&str> = first.keys().map(String::as_str).collect();
                row_keys.sort_unstable();
                if !row_keys.is_empty() {
                    ctx.push(format!("allowed item fields: {}", row_keys.join(", ")));
                }
            }
        }
        _ => {}
    }
    ctx
}

fn try_apply_json_fields(
    val: serde_json::Value,
    mask: Option<&str>,
    raw_fields: bool,
) -> Result<serde_json::Value, CliError> {
    let Some(raw_mask) = mask.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(val);
    };
    let paths: Vec<Vec<&str>> = raw_mask
        .split(',')
        .map(|tok| {
            tok.trim()
                .split('.')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|p| !p.is_empty())
        .collect();
    if paths.is_empty() {
        return Ok(val);
    }

    let unknown: Vec<String> = paths
        .iter()
        .filter(|p| !single_path_matches(&val, p, None))
        .map(|p| p.join("."))
        .collect();
    if !unknown.is_empty() {
        return Err(CliError::new(
            wot_proto::ExitCode::CliSyntax,
            format!("Unknown --fields projection key(s): {}", unknown.join(", ")),
            describe_allowed_fields(&val),
            "wot schema --json",
        ));
    }

    let (mut projected, _) = project_value_with_paths(&val, &paths);
    if !raw_fields
        && let (serde_json::Value::Object(src_map), serde_json::Value::Object(out_map)) =
            (&val, &mut projected)
    {
        for &meta_key in PRESERVED_ENVELOPE_KEYS {
            if let Some(meta_val) = src_map.get(meta_key) {
                out_map
                    .entry(meta_key.to_owned())
                    .or_insert_with(|| meta_val.clone());
            }
        }
    }
    Ok(projected)
}

fn project_value_with_paths(val: &serde_json::Value, paths: &[Vec<&str>]) -> (serde_json::Value, bool) {
    match val {
        serde_json::Value::Object(map) => {
            let mut direct = serde_json::Map::new();
            for (k, v) in map {
                let mut whole = false;
                let mut sub_paths: Vec<Vec<&str>> = Vec::new();
                for path in paths {
                    if path[0] == k {
                        if path.len() == 1 {
                            whole = true;
                        } else {
                            sub_paths.push(path[1..].to_vec());
                        }
                    }
                }
                if whole {
                    direct.insert(k.clone(), v.clone());
                } else if !sub_paths.is_empty() {
                    let (projected, _) = project_value_with_paths(v, &sub_paths);
                    direct.insert(k.clone(), projected);
                }
            }
            if !direct.is_empty() {
                return (serde_json::Value::Object(direct), true);
            }

            let mut env_out = serde_json::Map::new();
            for (k, v) in map {
                if let serde_json::Value::Array(arr) = v {
                    if arr.is_empty() {
                        if paths
                            .iter()
                            .any(|p| p.len() == 1 && is_known_empty_row_field(k, p[0]))
                        {
                            env_out.insert(k.clone(), serde_json::Value::Array(Vec::new()));
                        }
                        continue;
                    }
                    let mut proj_items = Vec::with_capacity(arr.len());
                    let mut any_row_matched = false;
                    for item in arr {
                        if matches!(item, serde_json::Value::Object(_) | serde_json::Value::Array(_)) {
                            let (p_item, matched) = project_value_with_paths(item, paths);
                            if matched {
                                any_row_matched = true;
                            }
                            proj_items.push(p_item);
                        }
                    }
                    if any_row_matched {
                        env_out.insert(k.clone(), serde_json::Value::Array(proj_items));
                    }
                }
            }
            if !env_out.is_empty() {
                (serde_json::Value::Object(env_out), true)
            } else {
                (serde_json::Value::Object(serde_json::Map::new()), false)
            }
        }
        serde_json::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            let mut any_matched = false;
            for item in arr {
                let (p_item, matched) = project_value_with_paths(item, paths);
                if matched {
                    any_matched = true;
                }
                out.push(p_item);
            }
            (serde_json::Value::Array(out), any_matched)
        }
        other => (other.clone(), false),
    }
}

// ─────────────────────────────── Output Formatters ───────────────────────────────

fn validate_fields_if_present(
    val: &serde_json::Value,
    opts: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if opts.fields.is_some_and(|s| !s.trim().is_empty()) {
        let _ = try_apply_json_fields(val.clone(), opts.fields, opts.raw_fields)?;
    }
    Ok(())
}

fn print_json_value(val: &serde_json::Value, opts: JsonFieldsOpts<'_>) -> Result<(), CliError> {
    if opts.fields.is_some_and(|s| !s.trim().is_empty()) {
        let filtered = try_apply_json_fields(val.clone(), opts.fields, opts.raw_fields)?;
        println!("{}", serde_json::to_string_pretty(&filtered).unwrap_or_default());
    } else {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
    }
    Ok(())
}

fn print_json_serializable<T: serde::Serialize>(
    val: &T,
    opts: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if opts.fields.is_some_and(|s| !s.trim().is_empty()) {
        let j = serde_json::to_value(val).unwrap_or(serde_json::Value::Null);
        print_json_value(&j, opts)
    } else {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
        Ok(())
    }
}

fn print_json_or_pretty_fields(
    val: &serde_json::Value,
    opts: JsonFieldsOpts<'_>,
    json_out: bool,
) -> Result<(), CliError> {
    if json_out {
        print_json_value(val, opts)
    } else {
        validate_fields_if_present(val, opts)?;
        let mut out = String::new();
        format_pretty_json_value(val, 0, &mut out);
        print!("{out}");
        Ok(())
    }
}

fn print_json_or_pretty(val: &serde_json::Value, json_out: bool) {
    let _ = print_json_or_pretty_fields(val, JsonFieldsOpts::default(), json_out);
}

fn emit_partial_sparse_warning_stderr(val: &serde_json::Value) {
    if val.get("coverage").and_then(serde_json::Value::as_str) == Some("partial_sparse") {
        let unmounted: Vec<&str> = val
            .get("unmounted_prefixes")
            .and_then(serde_json::Value::as_array)
            .map(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        if unmounted.is_empty() {
            eprintln!(
                "Warning: partial sparse coverage (mounted paths only; run `wot sync` when online)"
            );
        } else {
            eprintln!(
                "Warning: partial sparse coverage (unmounted: {}; results reflect mounted paths only)",
                unmounted.join(", ")
            );
        }
    }
}

fn print_search_report(
    val: &serde_json::Value,
    pattern: &str,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let hits = val
        .get("hits")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if hits.is_empty() {
        println!("No matches found for '{pattern}'.");
        return Ok(());
    }
    for hit in hits {
        let path = hit.get("path").and_then(serde_json::Value::as_str).unwrap_or("");
        let line_no = hit.get("line_no").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let text = hit
            .get("line_text")
            .or_else(|| hit.get("text"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        println!("{path}:{line_no}: {text}");
    }
    let total = val
        .get("total_hits")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(hits.len() as u64);
    let coverage = val
        .get("coverage")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("local_full");
    let indexed = val
        .get("indexed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    println!(
        "({} hit(s), total={total}, coverage={coverage}, indexed={indexed})",
        hits.len()
    );
    if val.get("truncated").and_then(serde_json::Value::as_bool) == Some(true) {
        let reason = val
            .get("truncation_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("limit");
        if let Some(next_cmd) = val.get("next_cmd").and_then(serde_json::Value::as_str) {
            println!("Truncated ({reason}). Next: {next_cmd}");
        } else {
            println!("Truncated ({reason}).");
        }
    }
    Ok(())
}

fn print_symbols_report(
    val: &serde_json::Value,
    query: &str,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let syms = val
        .get("symbols")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if syms.is_empty() {
        if query.is_empty() {
            println!("No symbols found.");
        } else {
            println!("No symbols found for '{query}'.");
        }
        return Ok(());
    }
    for s in syms {
        let kind = s.get("kind").and_then(serde_json::Value::as_str).unwrap_or("symbol");
        let role = s.get("role").and_then(serde_json::Value::as_str).unwrap_or("def");
        let name = s.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
        let path = s.get("path").and_then(serde_json::Value::as_str).unwrap_or("");
        let line = s.get("line").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let sig = s
            .get("signature")
            .and_then(serde_json::Value::as_str)
            .filter(|t| !t.trim().is_empty());
        if let Some(sig) = sig {
            println!("{kind:<10} {role:<4} {name}  {path}:{line}  | {sig}");
        } else {
            println!("{kind:<10} {role:<4} {name}  {path}:{line}");
        }
    }
    let tier = val
        .get("index_tier")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("ast");
    let coverage = val
        .get("coverage")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("local_full");
    println!("({} symbol(s), tier={tier}, coverage={coverage})", syms.len());
    if val.get("truncated").and_then(serde_json::Value::as_bool) == Some(true) {
        let reason = val
            .get("truncation_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("limit");
        if let Some(next_cmd) = val.get("next_cmd").and_then(serde_json::Value::as_str) {
            println!("Truncated ({reason}). Next: {next_cmd}");
        } else {
            println!("Truncated ({reason}).");
        }
    }
    Ok(())
}

fn print_symbols_ingest_report(
    val: &serde_json::Value,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let repo = val.get("repo").and_then(serde_json::Value::as_str).unwrap_or("-");
    let recs = val
        .get("records_ingested")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let files = val
        .get("files_indexed")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    println!("Ingested {recs} SCIP symbol record(s) across {files} file(s) in repo '{repo}'.");
    Ok(())
}

fn print_map_report(
    val: &serde_json::Value,
    detail: &str,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let repo = val.get("repo").and_then(serde_json::Value::as_str).unwrap_or("-");
    let coverage = val
        .get("coverage")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("local_full");
    let tier = val
        .get("index_tier")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("pkg_graph");
    let total_files = val
        .get("total_files")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let indexed = val
        .get("graph_indexed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let selector = val
        .pointer("/at/selector")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("@");

    println!(
        "Repo {repo} ({coverage}, tier={tier}, at={selector}, files={total_files}, graph_indexed={indexed})"
    );
    if coverage == "partial_sparse"
        && let Some(unmounted) = val.get("unmounted_prefixes").and_then(serde_json::Value::as_array)
        && !unmounted.is_empty()
    {
        let list: Vec<&str> = unmounted.iter().filter_map(serde_json::Value::as_str).collect();
        println!("  [partial_sparse] unmounted: {}", list.join(", "));
    }

    let pkgs = val
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let dirs = val
        .get("directories")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let show_expanded = detail == "standard" || detail == "full";

    println!("\nLayout & Packages:");
    if pkgs.is_empty() && dirs.is_empty() {
        println!("  (no visible packages or directories)");
    } else {
        for p in pkgs {
            let name = p.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            let adapter = p
                .get("adapter")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("pkg");
            let dir = p.get("dir").and_then(serde_json::Value::as_str).unwrap_or(".");
            let fcount = p
                .get("file_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let rev_deps = p
                .get("reverse_dep_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            println!("  pkg {name} [{adapter}]  {dir}  (files={fcount}, rev_deps={rev_deps})");
            if show_expanded
                && let Some(exports) = p.get("exports").and_then(serde_json::Value::as_array)
                && !exports.is_empty()
            {
                let ex: Vec<&str> = exports.iter().filter_map(serde_json::Value::as_str).collect();
                println!("      exports: {}", ex.join(", "));
            }
        }
        for d in dirs {
            let dir = d.get("dir").and_then(serde_json::Value::as_str).unwrap_or(".");
            let lang = d
                .get("primary_lang")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("text");
            let fcount = d
                .get("file_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            println!("  dir {dir}  [{lang}]  ({fcount} file(s))");
        }
    }

    let hubs = val
        .get("hubs")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    println!("\nArchitecture Hubs:");
    if hubs.is_empty() {
        println!("  (none)");
    } else {
        for h in hubs {
            let name = h.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            let kind = h.get("kind").and_then(serde_json::Value::as_str).unwrap_or("sym");
            let path = h.get("path").and_then(serde_json::Value::as_str).unwrap_or("");
            let line = h.get("line").and_then(serde_json::Value::as_u64).unwrap_or(0);
            let in_deg = h
                .get("in_degree")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            if show_expanded
                && let Some(sig) = h.get("signature").and_then(serde_json::Value::as_str)
                && !sig.is_empty()
            {
                println!("  {name} [{kind}]  {path}:{line} (in={in_deg})  | {sig}");
            } else {
                println!("  {name} [{kind}]  {path}:{line} (in={in_deg})");
            }
        }
    }

    let owners = val
        .get("owners")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let checks = val
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    println!("\nOwnership & Checks:");
    if owners.is_empty() && checks.is_empty() {
        println!("  (no OWNERS or .wot/checks configured)");
    } else {
        for o in owners {
            let dir = o.get("dir").and_then(serde_json::Value::as_str).unwrap_or(".");
            let list: Vec<&str> = o
                .get("owners")
                .and_then(serde_json::Value::as_array)
                .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            println!("  owner {dir} -> {}", list.join(", "));
        }
        for c in checks {
            let name = c.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            let kind = c.get("kind").and_then(serde_json::Value::as_str).unwrap_or("check");
            let adapter = c
                .get("package_adapter")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("none");
            println!("  check {name} [{kind}, {adapter}]");
        }
    }

    if let Some(cmp) = val.get("compare_diff").and_then(serde_json::Value::as_object) {
        println!("\nStructural Diff (--compare):");
        let mut any_diff = false;
        for (label, key) in [
            ("added packages", "added_packages"),
            ("removed packages", "removed_packages"),
            ("changed packages", "changed_packages"),
            ("added dirs", "added_dirs"),
            ("removed dirs", "removed_dirs"),
            ("added owners", "added_owners"),
            ("removed owners", "removed_owners"),
            ("added checks", "added_checks"),
            ("removed checks", "removed_checks"),
            ("added hubs", "added_hubs"),
            ("removed hubs", "removed_hubs"),
        ] {
            if let Some(arr) = cmp.get(key).and_then(serde_json::Value::as_array)
                && !arr.is_empty()
            {
                let items: Vec<&str> = arr.iter().filter_map(serde_json::Value::as_str).collect();
                println!("  {label}: {}", items.join(", "));
                any_diff = true;
            }
        }
        if !any_diff {
            println!("  (no structural changes)");
        }
    }

    if val.get("truncated").and_then(serde_json::Value::as_bool) == Some(true) {
        let reason = val
            .get("truncation_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("budget");
        if let Some(nc) = val.get("next_cmd").and_then(serde_json::Value::as_str) {
            println!("\nTruncated ({reason}). Next: {nc}");
        }
    } else if detail == "brief" {
        println!("\nHint: run 'wot inspect --map --detail standard' or 'wot inspect --impact' to drill down.");
    }
    Ok(())
}

fn short_confidence_tag(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "scip_exact" | "scipexact" => "[scip]".to_owned(),
        "ast_scoped" | "astscoped" => "[ast]".to_owned(),
        "same_pkg" | "samepkg" => "[pkg]".to_owned(),
        "ambiguous" => "[ambig]".to_owned(),
        other => format!("[{other}]"),
    }
}

fn format_impact_node_label(node: &serde_json::Value) -> String {
    let path = node.get("path").and_then(serde_json::Value::as_str).unwrap_or("");
    let qname = node
        .get("qname")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty());
    let line = node.get("line").and_then(serde_json::Value::as_u64);
    let mut base = match (qname, line) {
        (Some(q), Some(l)) if l > 0 => format!("{q} ({path}:{l})"),
        (Some(q), _) => format!("{q} ({path})"),
        (None, Some(l)) if l > 0 => format!("{path}:{l}"),
        (None, _) => path.to_owned(),
    };
    if node.get("hub_dampened").and_then(serde_json::Value::as_bool) == Some(true) {
        base.push_str(" [hub-dampened]");
    }
    if node.get("is_test").and_then(serde_json::Value::as_bool) == Some(true) {
        base.push_str(" [test]");
    }
    base
}

fn print_impact_report(
    val: &serde_json::Value,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let repo = val.get("repo").and_then(serde_json::Value::as_str).unwrap_or("-");
    let coverage = val
        .get("coverage")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("local_full");
    let tier = val
        .get("index_tier")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("ast");
    let radar_status = val
        .get("radar_status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("ok");
    let radar = val
        .get("radar_warnings")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let pkgs = val
        .get("affected_packages")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let checks = val
        .get("affected_checks")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let owners_map = val.get("owners").and_then(serde_json::Value::as_object);
    let nodes = val
        .get("nodes")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let edges = val
        .get("edges")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let paths_found = val
        .get("paths_found")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    // 1. Risk Header (1-line)
    println!(
        "Impact [{repo}] coverage={coverage} tier={tier} radar={} packages={} checks={} owners={} nodes={}",
        radar.len(),
        pkgs.len(),
        checks.len(),
        owners_map.map_or(0, serde_json::Map::len),
        nodes.len()
    );

    // 2. Radar collisions FIRST
    if radar.is_empty() {
        println!("\nRadar: no overlapping active edits ({radar_status})");
    } else {
        println!("\nRadar ({} active collision(s)):", radar.len());
        for w in radar {
            let who = w
                .get("by")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let cid = w
                .get("prefix")
                .or_else(|| w.get("change_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?");
            let wpaths: Vec<&str> = w
                .get("paths")
                .and_then(serde_json::Value::as_array)
                .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            println!("  ! {cid} ({who}): {}", wpaths.join(", "));
        }
    }

    // 3. Governance & Checks
    println!("\nGovernance & Checks:");
    if checks.is_empty() {
        println!("  checks: (none)");
    } else {
        let list: Vec<&str> = checks.iter().filter_map(serde_json::Value::as_str).collect();
        println!("  checks ({}): {}", list.len(), list.join(", "));
    }
    if let Some(om) = owners_map
        && !om.is_empty()
    {
        for (path, owners) in om {
            let list: Vec<&str> = owners
                .as_array()
                .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            println!("  owner {path}: {}", list.join(", "));
        }
    } else {
        println!("  owners: (none)");
    }

    // 4. Affected Packages
    println!("\nAffected Packages:");
    if pkgs.is_empty() {
        println!("  (none)");
    } else {
        let list: Vec<&str> = pkgs.iter().filter_map(serde_json::Value::as_str).collect();
        println!("  {}", list.join(", "));
    }

    // 5. Shortest Paths OR Callers / Callees Tree
    if !paths_found.is_empty() {
        println!("\nShortest Paths ({}):", paths_found.len());
        for (p_idx, p) in paths_found.iter().enumerate() {
            let n_indices: Vec<usize> = p
                .get("node_indices")
                .and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().and_then(|u| usize::try_from(u).ok()))
                        .collect()
                })
                .unwrap_or_default();
            let e_indices: Vec<usize> = p
                .get("edge_indices")
                .and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().and_then(|u| usize::try_from(u).ok()))
                        .collect()
                })
                .unwrap_or_default();
            let mut chain = String::new();
            for (i, &ni) in n_indices.iter().enumerate() {
                if i > 0 {
                    let tag = e_indices
                        .get(i - 1)
                        .and_then(|&ei| edges.get(ei))
                        .and_then(|e| e.get("confidence"))
                        .and_then(serde_json::Value::as_str)
                        .map(short_confidence_tag)
                        .unwrap_or_else(|| "[ast]".to_owned());
                    chain.push_str(&format!(" --{tag}--> "));
                }
                if let Some(node) = nodes.get(ni) {
                    chain.push_str(&format_impact_node_label(node));
                } else {
                    chain.push_str(&format!("#{ni}"));
                }
            }
            println!("  {}. {chain}", p_idx + 1);
        }
    } else {
        println!(
            "\nCallers / Callees ({} node(s), {} edge(s)):",
            nodes.len(),
            edges.len()
        );
        if nodes.is_empty() {
            println!("  (no impacted symbols or files)");
        } else {
            for node in nodes.iter().take(40) {
                let depth = node
                    .get("depth")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let indent = "  ".repeat((depth as usize).min(6) + 1);
                let marker = if depth == 0 { "*" } else { "-" };
                println!("{indent}{marker} {}", format_impact_node_label(node));
            }
            if !edges.is_empty() {
                println!("  Edges:");
                for e in edges.iter().take(40) {
                    let from = e
                        .get("from")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|u| usize::try_from(u).ok())
                        .and_then(|i| nodes.get(i))
                        .map(format_impact_node_label)
                        .unwrap_or_else(|| "?".to_owned());
                    let to = e
                        .get("to")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|u| usize::try_from(u).ok())
                        .and_then(|i| nodes.get(i))
                        .map(format_impact_node_label)
                        .unwrap_or_else(|| "?".to_owned());
                    let conf = e
                        .get("confidence")
                        .and_then(serde_json::Value::as_str)
                        .map(short_confidence_tag)
                        .unwrap_or_else(|| "[ast]".to_owned());
                    let ek = e
                        .get("edge_kind")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("refs");
                    let cyc = if e.get("cycle").and_then(serde_json::Value::as_bool) == Some(true) {
                        " [cycle]"
                    } else {
                        ""
                    };
                    println!("    {conf} {from} -({ek})-> {to}{cyc}");
                }
            }
        }
    }

    let suppressed = val
        .get("suppressed_ambiguous_count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if suppressed > 0 {
        println!(
            "\nNote: {suppressed} ambiguous edge(s) suppressed (pass --include-heuristic to inspect)."
        );
    }
    if val.get("truncated").and_then(serde_json::Value::as_bool) == Some(true) {
        let reason = val
            .get("truncation_reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("limit");
        if let Some(nc) = val.get("next_cmd").and_then(serde_json::Value::as_str) {
            println!("Truncated ({reason}). Next: {nc}");
        } else {
            println!("Truncated ({reason}).");
        }
    } else if let Some(nc) = val
        .get("next_cmd")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        println!("Hint: run '{nc}'");
    }
    Ok(())
}

fn print_check_dry_run_report(
    val: &serde_json::Value,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let cid = val
        .get("change_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("@");
    let seq = val
        .get("ratified_at_main_seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let affected = val
        .get("affected")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    println!("Check dry-run plan (change: {cid}, main@{seq}, affected: {affected})");

    let changed = val
        .get("changed_paths")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if !changed.is_empty() {
        let list: Vec<&str> = changed.iter().filter_map(serde_json::Value::as_str).collect();
        println!("  changed paths ({}): {}", list.len(), list.join(", "));
    }

    let pkgs = val
        .get("affected_packages")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if pkgs.is_empty() {
        println!("  affected packages: (none)");
    } else {
        let list: Vec<&str> = pkgs.iter().filter_map(serde_json::Value::as_str).collect();
        println!("  affected packages ({}): {}", list.len(), list.join(", "));
    }

    let checks = val
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if checks.is_empty() {
        println!("  selected checks: (none)");
    } else {
        println!("  selected checks ({}):", checks.len());
        for c in checks {
            let name = c.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            let kind = c.get("kind").and_then(serde_json::Value::as_str).unwrap_or("check");
            let adapter = c
                .get("package_adapter")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("none");
            let cmd_str: Vec<&str> = c
                .get("cmd")
                .and_then(serde_json::Value::as_array)
                .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            if cmd_str.is_empty() {
                println!("    - {name} [{kind}, {adapter}]");
            } else {
                println!("    - {name} [{kind}, {adapter}]: {}", cmd_str.join(" "));
            }
        }
    }
    Ok(())
}

fn format_pretty_json_value(val: &serde_json::Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match val {
        serde_json::Value::Null => {
            out.push_str(&pad);
            out.push_str("(none)\n");
        }
        serde_json::Value::Bool(b) => {
            out.push_str(&format!("{pad}{b}\n"));
        }
        serde_json::Value::Number(n) => {
            out.push_str(&format!("{pad}{n}\n"));
        }
        serde_json::Value::String(s) => {
            out.push_str(&format!("{pad}{s}\n"));
        }
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str(&format!("{pad}(empty)\n"));
                return;
            }
            for item in arr {
                match item {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        out.push_str(&format!("{pad}-\n"));
                        format_pretty_json_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str(&format!("{pad}- "));
                        format_pretty_json_value(item, 0, out);
                    }
                }
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str(&format!("{pad}(none)\n"));
                return;
            }
            for (k, v) in map {
                match v {
                    serde_json::Value::Object(m) if !m.is_empty() => {
                        out.push_str(&format!("{pad}{k}:\n"));
                        format_pretty_json_value(v, indent + 2, out);
                    }
                    serde_json::Value::Array(a) if !a.is_empty() => {
                        out.push_str(&format!("{pad}{k}:\n"));
                        format_pretty_json_value(v, indent + 2, out);
                    }
                    serde_json::Value::Null => {}
                    serde_json::Value::String(s) => out.push_str(&format!("{pad}{k}: {s}\n")),
                    serde_json::Value::Bool(b) => out.push_str(&format!("{pad}{k}: {b}\n")),
                    serde_json::Value::Number(n) => out.push_str(&format!("{pad}{k}: {n}\n")),
                    _ => out.push_str(&format!("{pad}{k}: (none)\n")),
                }
            }
        }
    }
}

fn print_inspect_report(
    val: &serde_json::Value,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let ws = val.get("ws_id").and_then(|v| v.as_str()).unwrap_or("(unknown)");
    let repo = val.get("repo").and_then(|v| v.as_str()).unwrap_or("-");
    let mode = val.get("mode").and_then(|v| v.as_str()).unwrap_or("remote");
    let local = val.get("local").and_then(|v| v.as_bool()).unwrap_or(false);
    let connected = val.get("connected").and_then(|v| v.as_bool()).unwrap_or(false);
    let main_seq = val.get("main_seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let prefix = val
        .get("current_prefix")
        .and_then(|v| v.as_str())
        .or_else(|| val.get("current_change_id").and_then(|v| v.as_str()))
        .unwrap_or("(none)");
    let desc = val
        .get("description")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("(no description)");
    let base_rev = val.get("base_rev").and_then(|v| v.as_str()).unwrap_or("-");
    let unsynced = val.get("unsynced_count").and_then(|v| v.as_u64()).unwrap_or(0);
    let scope = if local {
        format_mode_badge(mode, connected)
    } else {
        "remote brain"
    };
    println!("Workspace {ws} ({scope})");
    println!("  repo: {repo}  main@{main_seq}  unsynced: {unsynced}");
    println!("  @ {prefix}  {desc}");
    println!("  base_rev: {base_rev}");
    if let Some(files) = val.get("files").and_then(|v| v.as_array())
        && !files.is_empty()
    {
        println!("  modified ({}):", files.len());
        for f in files {
            let op = f.get("op").and_then(|v| v.as_str()).unwrap_or("changed");
            let path = f.get("path").and_then(|v| v.as_str()).unwrap_or("");
            println!("    {:>8}  {path}", op);
        }
    }
    Ok(())
}

fn print_bundle_report(
    val: &serde_json::Value,
    is_import: bool,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    if is_import {
        if let Ok(rep) = serde_json::from_value::<BundleImportReport>(val.clone()) {
            let src = rep.source_brain_id.as_deref().unwrap_or("local");
            println!(
                "Imported {} change(s) from {} (source: {src}, verified: {})",
                rep.imported.len(),
                rep.path.display(),
                rep.verified
            );
            for ch in &rep.imported {
                println!(
                    "  {}  rev {}  (by {})",
                    ch.change_id.to_k_to_z(),
                    ch.rev_id,
                    ch.by.to_principal_string()
                );
            }
            return Ok(());
        }
    } else if let Ok(rep) = serde_json::from_value::<BundleCreateReport>(val.clone()) {
        println!(
            "Created bundle {} ({} byte(s), {} change(s), signed: {})",
            rep.path.display(),
            rep.bytes_written,
            rep.change_ids.len(),
            rep.signed
        );
        if !rep.shallow && rep.bytes_written > 10 * 1024 * 1024 {
            println!(
                "Hint: pass `--shallow` or `--base main` for a smaller delta bundle when the recipient already shares `main`."
            );
        }
        return Ok(());
    }
    print_json_or_pretty(val, false);
    Ok(())
}

fn print_approve_report(
    val: &serde_json::Value,
    cid: &ChangeId,
    rev_id: &ObjectId,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let verdict = val
        .pointer("/approval/verdict")
        .or_else(|| val.get("verdict"))
        .and_then(|v| v.as_str())
        .unwrap_or("recorded");
    let count = val
        .get("approvals")
        .and_then(|v| v.as_array())
        .map(Vec::len);
    match count {
        Some(n) => println!(
            "Recorded {verdict} on {} ({rev_id}, total approvals: {n})",
            &cid.to_k_to_z()[..8]
        ),
        None => println!(
            "Recorded {verdict} on {} ({rev_id})",
            &cid.to_k_to_z()[..8]
        ),
    }
    Ok(())
}

fn print_undo_redo_dry_run(
    val: &serde_json::Value,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let rep: UndoRedoDryRunReport = serde_json::from_value(val.clone()).map_err(|e| {
        CliError::domain(format!("Invalid undo/redo dry-run payload: {e}"), Vec::new(), "wot history")
    })?;
    println!("[dry-run] {}", rep.summary);
    println!("  would_mutate: {}", rep.would_mutate);
    println!(
        "  target: op #{} '{}' (cursor {} -> {})",
        rep.target_op_seq, rep.target_cmd, rep.cursor_before, rep.cursor_after
    );
    if rep.snapshot_op_required {
        println!("  note: unsaved working-copy edits will first be snapshotted before undo");
    }
    if rep.at_will_move {
        println!(
            "  @ move: {} -> {}",
            rep.at_from_prefix.as_deref().unwrap_or("?"),
            rep.at_to_prefix.as_deref().unwrap_or("?")
        );
    }
    if !rep.files_to_write.is_empty() {
        println!("  files to write ({}): {}", rep.files_to_write.len(), rep.files_to_write.join(", "));
    }
    if !rep.files_to_remove.is_empty() {
        println!("  files to remove ({}): {}", rep.files_to_remove.len(), rep.files_to_remove.join(", "));
    }
    Ok(())
}

fn print_recover_result(
    val: &serde_json::Value,
    list_only: bool,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    if list_only {
        let candidates: Vec<RecoverCandidate> = val
            .get("candidates")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if candidates.is_empty() {
            println!("No recoverable superseded or orphaned local revisions found.");
            return Ok(());
        }
        println!("Recoverable local revisions ({}):", candidates.len());
        for c in &candidates {
            let desc = if c.description.trim().is_empty() {
                "(no description)"
            } else {
                c.description.lines().next().unwrap_or("")
            };
            let note = if c.has_purged_content {
                " [purged]"
            } else if c.missing_objects > 0 {
                " [missing-objects]"
            } else {
                ""
            };
            println!(
                "  {}  change: {}  files: {}{}  {}",
                c.short_rev,
                c.change_prefix,
                c.changed_files.len(),
                note,
                desc
            );
        }
        println!("Run: wot recover {}", candidates[0].short_rev);
        return Ok(());
    }
    let rep: RecoverApplyReport = serde_json::from_value(val.clone()).map_err(|e| {
        CliError::domain(format!("Invalid recover payload: {e}"), Vec::new(), "wot recover --list")
    })?;
    if rep.dry_run {
        println!("[dry-run] {}", rep.summary);
        println!("  would_mutate: {}", rep.would_mutate);
    } else {
        println!("{}", rep.summary);
    }
    println!(
        "  target: {} -> change {} ({})",
        rep.recovered_rev, rep.change_prefix, rep.description
    );
    if !rep.applied_files.is_empty() {
        println!("  files ({}): {}", rep.applied_files.len(), rep.applied_files.join(", "));
    }
    if !rep.conflicts.is_empty() {
        println!("  conflicts ({}): {}", rep.conflicts.len(), rep.conflicts.join(", "));
        println!("Run: wot resolve {}", rep.conflicts[0]);
    }
    Ok(())
}

fn print_value_or_msg<F>(
    val: &serde_json::Value,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
    msg_fn: F,
) -> Result<(), CliError>
where
    F: FnOnce(&serde_json::Value) -> String,
{
    if json_out {
        print_json_value(val, fields)
    } else {
        validate_fields_if_present(val, fields)?;
        println!("{}", msg_fn(val));
        Ok(())
    }
}

fn emit_status_warnings_to_stderr(val: &serde_json::Value) {
    if let Some(arr) = val.get("warnings").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(w) = item.as_str()
                && !w.is_empty()
            {
                eprintln!("warning: {w}");
            }
        }
    }
}

fn format_radar_warning_line(w: &serde_json::Value) -> String {
    let prefix = w
        .get("prefix")
        .or_else(|| w.get("change_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let by = w
        .get("by")
        .or_else(|| w.get("owner"))
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let paths = w
        .get("paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let span = match (
        w.get("start_line").and_then(|v| v.as_u64()),
        w.get("end_line").and_then(|v| v.as_u64()),
    ) {
        (Some(s), Some(e)) => format!(" (L{s}-L{e})"),
        (Some(s), None) => format!(" (L{s})"),
        _ => String::new(),
    };
    format!("~ {prefix} ({by}): {paths}{span}")
}

fn print_status_report(st: &WorkstationStatusReport) {
    let mode_badge = format_mode_badge(&st.mode, st.connected);
    println!(
        "@ {}  {}  (repo: {}, main@{}, ws: {}, {})",
        st.current_prefix,
        if st.description.is_empty() {
            "(no description)"
        } else {
            &st.description
        },
        st.repo,
        st.main_seq,
        st.ws_id,
        mode_badge
    );
    if st.unsynced_count > 0 {
        println!(
            "Unsynced local changes: {} (run 'wot sync' when online)",
            st.unsynced_count
        );
    }
    if st.files.is_empty() {
        println!("Working copy is clean.");
    } else {
        for f in &st.files {
            println!("  {:>8}  {}", f.op, f.path);
        }
    }
    if !st.conflicts.is_empty() {
        println!(
            "Unresolved conflicts (between your change: {} and incoming): {}",
            st.current_prefix,
            st.conflicts.join(", ")
        );
        println!("Run: wot resolve {}", st.conflicts[0]);
    }
    if !st.radar_warnings.is_empty() {
        println!("Radar collisions ({}):", st.radar_warnings.len());
        for w in &st.radar_warnings {
            println!("  {}", format_radar_warning_line(w));
        }
    }
}

fn summarize_diff_stat(changes: &[serde_json::Value]) -> serde_json::Value {
    let mut files = Vec::with_capacity(changes.len());
    let mut total_insertions: usize = 0;
    let mut total_deletions: usize = 0;
    for ch in changes {
        let path = ch.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let op = ch.get("op").and_then(|v| v.as_str()).unwrap_or("mod");
        let mut insertions: usize = 0;
        let mut deletions: usize = 0;
        if let Some(unified) = ch.get("unified").and_then(|v| v.as_str()) {
            for line in unified.lines() {
                if line.starts_with('+') && !line.starts_with("+++ ") {
                    insertions = insertions.saturating_add(1);
                } else if line.starts_with('-') && !line.starts_with("--- ") {
                    deletions = deletions.saturating_add(1);
                }
            }
        }
        total_insertions = total_insertions.saturating_add(insertions);
        total_deletions = total_deletions.saturating_add(deletions);
        files.push(serde_json::json!({
            "path": path,
            "op": op,
            "insertions": insertions,
            "deletions": deletions,
        }));
    }
    serde_json::json!({
        "files": files,
        "files_changed": changes.len(),
        "insertions": total_insertions,
        "deletions": total_deletions,
    })
}

fn print_diff_stat(stat: &serde_json::Value) {
    let files = stat
        .get("files")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if files.is_empty() {
        println!("No changes.");
        return;
    }
    let max_path_len = files
        .iter()
        .filter_map(|f| f.get("path").and_then(|v| v.as_str()).map(str::len))
        .max()
        .unwrap_or(0);
    let max_count_width = files
        .iter()
        .map(|f| {
            let ins = f.get("insertions").and_then(|v| v.as_u64()).unwrap_or(0);
            let del = f.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0);
            ins.saturating_add(del).to_string().len()
        })
        .max()
        .unwrap_or(1);

    for f in files {
        let path = f.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let op = f.get("op").and_then(|v| v.as_str()).unwrap_or("mod");
        let ins = f.get("insertions").and_then(|v| v.as_u64()).unwrap_or(0);
        let del = f.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0);
        let total = ins.saturating_add(del);
        if total == 0 {
            println!(" {path:<max_path_len$} | {:>max_count_width$} ({op})", 0);
        } else {
            let bar_width = total.min(30);
            let (plus_len, minus_len) = if ins == 0 {
                (0, bar_width as usize)
            } else if del == 0 {
                (bar_width as usize, 0)
            } else if bar_width == 1 {
                if ins >= del { (1, 0) } else { (0, 1) }
            } else {
                let raw_plus = ((ins * bar_width) / total) as usize;
                let p = raw_plus.clamp(1, (bar_width as usize) - 1);
                (p, (bar_width as usize) - p)
            };
            let bar = format!("{}{}", "+".repeat(plus_len), "-".repeat(minus_len));
            println!(" {path:<max_path_len$} | {total:>max_count_width$} {bar}");
        }
    }

    let files_changed = stat.get("files_changed").and_then(|v| v.as_u64()).unwrap_or(0);
    let total_ins = stat.get("insertions").and_then(|v| v.as_u64()).unwrap_or(0);
    let total_del = stat.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0);
    println!(
        " {} file{} changed, {} insertion{}(+), {} deletion{}(-)",
        files_changed,
        if files_changed == 1 { "" } else { "s" },
        total_ins,
        if total_ins == 1 { "" } else { "s" },
        total_del,
        if total_del == 1 { "" } else { "s" },
    );
}

fn print_diff_changes(changes: &[serde_json::Value]) {
    if changes.is_empty() {
        println!("No changes.");
        return;
    }
    for ch in changes {
        let op = ch.get("op").and_then(|v| v.as_str()).unwrap_or("modified");
        let path = ch.get("path").and_then(|v| v.as_str()).unwrap_or("");
        println!("{op} {path}");
        if let Some(unified) = ch.get("unified").and_then(|v| v.as_str())
            && !unified.is_empty()
        {
            print!("{unified}");
            if !unified.ends_with('\n') {
                println!();
            }
        }
    }
}

fn print_graph_entries(entries: &[GraphEntryView]) {
    if entries.is_empty() {
        println!("(no changes)");
        return;
    }
    print!("{}", format_graph_dag(entries, None, None, ""));
}

fn print_dry_run(rep: &SyncDryRunReport) {
    println!("[dry-run] {}", rep.summary);
    println!("  would_mutate: {}", rep.would_mutate);
    if !rep.changes_to_move_or_push.is_empty() {
        println!("  changes: {}", rep.changes_to_move_or_push.join(", "));
    }
    if !rep.landed_to_drop.is_empty() {
        println!("  drop: {}", rep.landed_to_drop.join(", "));
    }
    if !rep.conflict_paths.is_empty() {
        println!("  potential conflicts: {}", rep.conflict_paths.join(", "));
    }
    if !rep.refs_to_update.is_empty() {
        println!("  refs: {}", rep.refs_to_update.join(", "));
    }
}

fn print_restore_outcome(
    val: &serde_json::Value,
    verb: &str,
    json_out: bool,
    fields: JsonFieldsOpts<'_>,
) -> Result<(), CliError> {
    if json_out {
        return print_json_value(val, fields);
    }
    validate_fields_if_present(val, fields)?;
    let out: LocalRestoreOutcome = serde_json::from_value(val.clone()).map_err(|e| {
        CliError::domain(format!("Invalid restore payload: {e}"), Vec::new(), "wot history")
    })?;
    let op_seq = if out.target_op_seq > 0 {
        out.target_op_seq
    } else {
        out.active_op_seq
    };
    println!(
        "{verb} op #{op_seq} '{}' (op_id={}, cursor #{})",
        out.cmd,
        &out.op_id[..out.op_id.len().min(10)],
        out.active_op_seq,
    );
    if let Some((from_p, to_p)) = &out.moved_at {
        println!("  @ moved: {from_p} -> {to_p}");
    }
    if !out.files_written.is_empty() || !out.files_removed.is_empty() {
        println!(
            "  working copy: {} written, {} removed",
            out.files_written.len(),
            out.files_removed.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_single_target_approve_recover_dry_run_and_consistent_r_flags() {
        assert!(Cli::try_parse_from(["wot", "approve", "kmqw", "--verdict", "approve"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "approve", "-r", "kmqw", "--verdict", "request-changes"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "approve", "blake3:0123", "--verdict", "reject"]).is_ok());
        assert!(Cli::try_parse_from([
            "wot", "approve", "kmqw", "--expected-rev", "blake3:0123", "--verdict", "approve"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "wot", "approve", "kmqw", "--rev", "blake3:0123", "--verdict", "approve"
        ])
        .is_ok());

        assert!(Cli::try_parse_from(["wot", "undo", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "redo", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "recover", "--list"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "recover", "abcd1234", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "recover", "-r", "abcd1234"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "inspect"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "inspect", "ws-1"]).is_ok());

        assert!(Cli::try_parse_from(["wot", "start", "-r", "main@1", "-m", "msg"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "switch", "-r", "kmqw"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "diff", "-r", "kmqw"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "diff", "--stat", "-r", "kmqw"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "graph", "-r", "main"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "graph", "--rev", "main"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "desc", "-r", "kmqw", "-m", "hi"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "split", "a.txt", "-m", "first part"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "move", "-r", "kmqw", "--onto", "main"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "drop", "-r", "kmqw", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "build", "-r", "@"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "build", "@"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "check", "-r", "kmqw"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "submit", "-r", "kmqw"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "review", "-r", "kmqw", "--summary"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "comment", "-r", "kmqw", "-m", "note"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "handoff", "-r", "kmqw", "--to", "bob"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "bundle", "create", "-r", "kmqw", "-o", "b.wotbundle"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "bundle", "create", "-o", "b.wotbundle"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "bundle", "create", "-r", "@", "--shallow", "-o", "b.wotbundle"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "bundle", "create", "--exclude-main", "-o", "b.wotbundle"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "bundle", "create", "-r", "@", "--base", "main", "-o", "b.wotbundle"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "bundle", "import", "b.wotbundle", "--allow-unrelated"]).is_ok());

        // Code exploration, map, impact, check --dry-run, --raw-fields
        assert!(Cli::try_parse_from(["wot", "search", "needle", "-F", "-p", "src/*.rs", "--limit", "10", "--cursor", "0", "-r", "@", "--local-sparse"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "symbols", "foo", "--prefix", "--kind", "function", "--role", "def", "-p", "src/**", "--limit", "20"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "symbols", "--ingest", "index.scip", "-r", "@"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "inspect", "--map", "--detail", "standard", "--compare", "main@1", "--depth", "3", "--refresh"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "inspect", "--impact", "-s", "foo", "-p", "src/lib.rs", "--direction", "callers", "--depth", "4", "--include-heuristic", "--cold-index"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "inspect", "--impact", "--from", "a", "--to", "b", "--depth", "6"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "check", "--affected", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["wot", "--json", "--fields", "hits.path", "--raw-fields", "search", "foo"]).is_ok());

        // Validation guards (exit 2 CliSyntax)
        let bad_depth = Cli::try_parse_from(["wot", "inspect", "--impact", "--depth", "7"]).unwrap();
        let Commands::Inspect(iargs) = bad_depth.command.unwrap() else { panic!() };
        let err = validate_inspect_args(&iargs).expect_err("depth > 6 must fail");
        assert_eq!(err.exit_code, wot_proto::ExitCode::CliSyntax);
        assert!(err.next_cmd.contains("--depth 6"));

        let half_path = Cli::try_parse_from(["wot", "inspect", "--impact", "--from", "a"]).unwrap();
        let Commands::Inspect(iargs) = half_path.command.unwrap() else { panic!() };
        let err = validate_inspect_args(&iargs).expect_err("--from without --to must fail");
        assert_eq!(err.exit_code, wot_proto::ExitCode::CliSyntax);
        assert!(err.next_cmd.contains("--from") && err.next_cmd.contains("--to"));

        let missing_mode = Cli::try_parse_from(["wot", "inspect", "--depth", "2"]).unwrap();
        let Commands::Inspect(iargs) = missing_mode.command.unwrap() else { panic!() };
        let err = validate_inspect_args(&iargs).expect_err("code graph flag without --map/--impact must fail");
        assert_eq!(err.exit_code, wot_proto::ExitCode::CliSyntax);
    }

    #[test]
    fn try_apply_json_fields_projects_preserves_metadata_and_rejects_unknown_keys() {
        let st_payload = serde_json::json!({
            "current_change_id": "kmqw",
            "repo": "nyx",
            "main_seq": 326,
            "files": [
                { "path": "a.rs", "op": "mod", "hash": "blake3:11" },
                { "path": "b.rs", "op": "add", "hash": "blake3:22" }
            ],
            "conflicts": []
        });

        let flat = try_apply_json_fields(st_payload.clone(), Some("current_change_id,files"), false).unwrap();
        assert_eq!(
            flat,
            serde_json::json!({
                "current_change_id": "kmqw",
                "files": [
                    { "path": "a.rs", "op": "mod", "hash": "blake3:11" },
                    { "path": "b.rs", "op": "add", "hash": "blake3:22" }
                ]
            })
        );

        let dotted = try_apply_json_fields(st_payload.clone(), Some("current_change_id,files.path"), false).unwrap();
        assert_eq!(
            dotted,
            serde_json::json!({
                "current_change_id": "kmqw",
                "files": [
                    { "path": "a.rs" },
                    { "path": "b.rs" }
                ]
            })
        );

        let err = try_apply_json_fields(st_payload, Some("nonexistent_key"), false)
            .expect_err("unknown field must fail with CliSyntax");
        assert_eq!(err.exit_code, wot_proto::ExitCode::CliSyntax);
        assert_eq!(err.next_cmd, "wot schema --json");

        let graph_payload = serde_json::json!({
            "entries": [
                { "change_id": "kmqw", "desc": "feat", "rev": "blake3:aa", "seq": 1 },
                { "change_id": "yoxv", "desc": "base", "rev": "blake3:bb", "seq": 2 }
            ]
        });
        let graph_proj = try_apply_json_fields(graph_payload, Some("change_id,desc"), false).unwrap();
        assert_eq!(
            graph_proj,
            serde_json::json!({
                "entries": [
                    { "change_id": "kmqw", "desc": "feat" },
                    { "change_id": "yoxv", "desc": "base" }
                ]
            })
        );

        // Search envelope preserves truncated/truncation_reason/next_cursor/coverage unless --raw-fields
        let search_payload = serde_json::json!({
            "schema_version": 1,
            "repo": "wot",
            "coverage": "local_full",
            "truncated": true,
            "truncation_reason": "limit",
            "next_cursor": "10",
            "hits": [
                { "path": "src/lib.rs", "line_no": 42, "line_text": "pub fn foo()" }
            ]
        });
        let preserved = try_apply_json_fields(search_payload.clone(), Some("hits.path"), false).unwrap();
        assert_eq!(
            preserved,
            serde_json::json!({
                "hits": [{ "path": "src/lib.rs" }],
                "truncated": true,
                "truncation_reason": "limit",
                "next_cursor": "10",
                "coverage": "local_full"
            })
        );

        let raw = try_apply_json_fields(search_payload, Some("hits.path"), true).unwrap();
        assert_eq!(
            raw,
            serde_json::json!({
                "hits": [{ "path": "src/lib.rs" }]
            })
        );

        // Empty array envelope projection succeeds for known row fields and rejects bogus fields
        let empty_search = serde_json::json!({
            "coverage": "local_full",
            "truncated": false,
            "truncation_reason": null,
            "next_cursor": null,
            "hits": []
        });
        let empty_proj = try_apply_json_fields(empty_search.clone(), Some("hits.path"), false).unwrap();
        assert_eq!(empty_proj["hits"], serde_json::json!([]));
        assert_eq!(empty_proj["truncated"], serde_json::json!(false));
        assert_eq!(empty_proj["coverage"], serde_json::json!("local_full"));

        let empty_bad = try_apply_json_fields(empty_search, Some("hits.totally_bogus"), false)
            .expect_err("bogus nested key on empty array must fail");
        assert_eq!(empty_bad.exit_code, wot_proto::ExitCode::CliSyntax);
        assert_eq!(empty_bad.next_cmd, "wot schema --json");
    }

    #[test]
    fn wave2a_cli_parsing_argv_json_auth_redaction_and_empty_row_fields() {
        use clap::Parser;
        use std::collections::BTreeSet;

        // 1. `raw_argv_requests_json` stops at `--` and skips values of value-taking flags.
        assert!(crate::raw_argv_requests_json(["wot", "--json", "st"]));
        assert!(crate::raw_argv_requests_json(["wot", "st", "--json"]));
        assert!(crate::raw_argv_requests_json(["wot", "--json=true", "st"]));
        assert!(!crate::raw_argv_requests_json(["wot", "--json=false", "st"]));
        assert!(!crate::raw_argv_requests_json(["wot", "desc", "-m", "--json"]));
        assert!(!crate::raw_argv_requests_json([
            "wot",
            "desc",
            "--message",
            "--json"
        ]));
        assert!(!crate::raw_argv_requests_json(["wot", "diff", "--", "--json"]));
        assert!(!crate::raw_argv_requests_json(["wot", "search", "-e", "--json"]));
        assert!(!crate::raw_argv_requests_json(["wot", "st", "--fields", "--json"]));

        // 2. Unified auth JSON schema across all 3 states with zero `session_token` leaks.
        let cfg = wot_workstation::WorkstationConfig::default();
        let stored_sample = crate::auth::StoredSession {
            user_id: "alice".to_owned(),
            session_token: "SUPER_SECRET_BEARER_TOKEN_12345".to_owned(),
            expires_ns: 1_900_000_000_000_000_000,
            hw_flags: 1,
            brain_spki_sha256: "aa".repeat(32),
            key_kind: "sk-ssh-ed25519@openssh.com".to_owned(),
            pubkey_openssh: "sk-ssh-ed25519@openssh.com AAAA".to_owned(),
            key_fp_hex: "bb".repeat(32),
            brain_addr: "https://127.0.0.1:9418".to_owned(),
            login_ns: 1_800_000_000_000_000_000,
        };
        let s_none = crate::auth::build_unified_auth_json(&cfg, None, None);
        let s_user = crate::auth::build_unified_auth_json(&cfg, None, Some(&stored_sample));
        let s_agent = crate::auth::build_unified_auth_json(
            &cfg,
            Some("SUPER_SECRET_AGENT_TOKEN_67890"),
            Some(&stored_sample),
        );
        let keys_none: BTreeSet<_> = s_none.as_object().unwrap().keys().cloned().collect();
        let keys_user: BTreeSet<_> = s_user.as_object().unwrap().keys().cloned().collect();
        let keys_agent: BTreeSet<_> = s_agent.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys_none, keys_user);
        assert_eq!(keys_user, keys_agent);
        assert!(!keys_none.contains("session_token"));
        for v in [&s_none, &s_user, &s_agent] {
            let dumped = serde_json::to_string(v).unwrap();
            assert!(!dumped.contains("SUPER_SECRET_BEARER_TOKEN_12345"));
            assert!(!dumped.contains("SUPER_SECRET_AGENT_TOKEN_67890"));
            assert!(!dumped.contains("\"session_token\""));
        }
        assert_eq!(s_none["authenticated"], false);
        assert_eq!(s_user["authenticated"], true);
        assert_eq!(s_user["principal_kind"], "user");
        assert_eq!(s_agent["authenticated"], true);
        assert_eq!(s_agent["principal_kind"], "agent_session");

        // 3. New subcommands, flags, conflict constraints, and hidden legacy top-level aliases.
        for ok_argv in [
            &["wot", "blame", "src/lib.rs", "--rev", "@", "--start-line", "2", "--end-line", "8"][..],
            &["wot", "revert", "src/lib.rs", "--hunk", "0"],
            &["wot", "revert", "src/lib.rs", "--all"],
            &["wot", "inspect", "ws", "ws-demo"],
            &["wot", "inspect", "map", "--path", "src/lib.rs"],
            &["wot", "inspect", "impact", "--path", "src/lib.rs", "--depth", "2"],
            &["wot", "inspect", "unknown-remote-ws"],
            &["wot", "inspect", "--map", "--path", "src/lib.rs"],
            &["wot", "inspect", "--impact", "--path", "src/lib.rs"],
            &["wot", "symbols", "ingest", "index.scip", "--rev", "@"],
            &["wot", "symbols", "--ingest", "index.scip"],
            &["wot", "discuss", "edit", "1", "--title", "New", "--body", "Body", "--upload-id", "u1"],
            &["wot", "discuss", "reply", "1", "-m", "hi", "--upload-id", "u2"],
            &["wot", "issue", "create", "--title", "Bug", "--upload-id", "u3"],
            &["wot", "issue", "edit", "1", "--upload-id", "u4"],
            &["wot", "comment", "@", "-m", "note", "--upload-id", "u5"],
            &["wot", "resolve", "src/lib.rs", "--keep-both"],
            &["wot", "drop", "@", "--force-local", "--dry-run"],
            &["wot", "history", "--restore", "2", "--dry-run"],
            &["wot", "recover", "--revset", "kxyz", "--dry-run"],
            &["wot", "split", "a.rs", "--message", "part 1"],
            &["wot", "open", "demo", "--sparse", "-p", "src/"],
            &["wot", "verify", "--local"],
            &["wot", "verify", "--store", "/tmp/store"],
            &["wot", "sync", "--rebase"],
            &["wot", "sync", "--no-rebase"],
            &["wot", "admin", "git", "import", "demo", "/tmp/g", "--no-incremental", "--until", "HEAD", "--owner", "alice"],
            &["wot", "admin", "git", "export", "demo", "/tmp/g", "--ref", "refs/heads/main", "--at", "main@1", "--expect", "00", "--dry-run", "--wot-rev-trailer", "--force-with-lease"],
            &["wot", "admin", "git", "inspect", "/tmp/g"],
            &["wot", "admin", "git", "check-push", "demo", "/tmp/g", "--branch", "main", "--expect", "00"],
            &["wot", "admin", "git", "map", "demo", "--git-oid", "deadbeef"],
            &["wot", "machine", "list"],
            &["wot", "user", "disable", "bob"],
            &["wot", "purge", "demo", "blake3:0000000000000000000000000000000000000000000000000000000000000000"],
            &["wot", "kek", "rotate"],
            &["wot", "flaky", "clear", "demo", "unit"],
            &["wot", "release", "cherry-pick", "demo", "v1.0", "main@1"],
            &["wot", "git", "inspect", "/tmp/g"],
        ] {
            Cli::try_parse_from(ok_argv)
                .unwrap_or_else(|e| panic!("expected {:?} to parse: {e}", ok_argv));
        }

        for bad_argv in [
            &["wot", "verify", "--local", "--store", "/tmp/store"][..],
            &["wot", "sync", "--rebase", "--no-rebase"],
            &["wot", "revert", "src/lib.rs", "--hunk", "0", "--all"],
            &["wot", "resolve", "src/lib.rs", "--keep-both", "--keep-base"],
            &["wot", "symbols", "--ingest", "index.scip", "--defs", "foo"],
        ] {
            assert!(
                Cli::try_parse_from(bad_argv).is_err(),
                "expected {:?} to fail conflict validation",
                bad_argv
            );
        }

        // Verify hidden top-level admin aliases do not clutter top-level `--help`.
        let mut cmd = cli_command();
        let help = cmd.render_long_help().to_string();
        for hidden_name in ["\n  machine ", "\n  purge ", "\n  kek ", "\n  flaky ", "\n  git "] {
            assert!(
                !help.contains(hidden_name),
                "hidden alias {hidden_name:?} leaked into top-level --help"
            );
        }

        // 4. Known empty-array row projections succeed and reject bogus subfields.
        for (arr_key, row_field) in [
            ("checkpoints", "name"),
            ("candidates", "short_rev"),
            ("conflicts", "path"),
            ("commands", "name"),
            ("categories", "id"),
            ("threads", "thread_id"),
            ("warnings", "change_id"),
            ("lines", "line_no"),
        ] {
            let empty_obj = serde_json::json!({ arr_key: [] });
            let spec = format!("{arr_key}.{row_field}");
            let ok = try_apply_json_fields(empty_obj.clone(), Some(&spec), false).unwrap();
            assert_eq!(ok[arr_key], serde_json::json!([]));
            let bad_spec = format!("{arr_key}.nonexistent_wave2a_field");
            assert!(try_apply_json_fields(empty_obj, Some(&bad_spec), false).is_err());
        }
    }
}
