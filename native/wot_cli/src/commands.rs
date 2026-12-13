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
use wot_merge::{load_conflict, load_revision, load_tree, read_blob_bytes};
use wot_model::{ChangeId, EntryId, EntryKind};
use wot_proto::{
    MachineCapability, ObjectId, WireErrorCode, WireOp, WireVerdict, WsCmdAction,
};
use wot_tui::{
    ConflictFileItem, ConflictResolution, ResolveAction, ResolveState, ReviewAction,
    ReviewFileDiff, ReviewState, ReviewThread, SplitAction, SplitFileItem, SplitSelection,
    SplitState,
};
use wot_vcs::{read_change_meta, scan_change_metas};
use wot_workstation::local_ops::LocalRestoreOutcome;
use wot_workstation::ws_sync::open_workspace;
use wot_workstation::{
    OpenWorkspaceMode, OpenWorkspaceRequest, RemoteBrain, SyncDryRunReport, SyncReport,
    TlsBrainClient, WorkstationConfig, WorkstationDaemon, WorkstationStatusReport,
};
use wot_cache_mount::cow::{ClonePolicy, SymlinkMode};

use crate::auth::{
    call_brain_op, ensure_not_agent_eh_token, load_stored_session, login, logout,
};
use crate::completions::{CompletionShell, write_completions};
use crate::daemon_client::{DaemonClient, run_daemon_server};
use crate::editor::{edit_description_in_editor, read_resolution_file, resolve_merge_tool, run_external_merge_tool};
use crate::local_mode::{
    init_plain_workspace, plain_brain_unreachable_err, plain_config_for_workspace,
    run_plain_ws_cmd,
};
use crate::manpages::generate_manpages;
use crate::overview::{GraphEntryView, format_overview};
use crate::prompt::run_prompt;
use crate::schema::{CommandAudience, GuideTopic, SchemaCategory, build_grouped_help_template, build_schema_json, render_guide};
use crate::{
    CliError, PersistedWorkspaceEntry, WorkspaceMarker, WorkspaceMarkerMode,
    build_caller_session, find_workspace_root, load_workstation_config,
    upsert_workspace_registry, write_workspace_marker,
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

    /// Run in standalone G1 plain local mode without daemon/brain.
    #[arg(long, global = true)]
    pub plain: bool,

    /// Emit structured JSON output.
    #[arg(long, global = true)]
    pub json: bool,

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

    /// Show compact stack and `main@N` graph.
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
    Undo,

    /// Redo the previously undone workspace operation.
    Redo,

    /// Show workspace operation history or restore a past state.
    History(HistoryArgs),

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

    /// Manage exported git-visible names for changes.
    ExportName(ExportNameCmd),

    /// Hand off a change to another user or agent principal.
    Handoff(HandoffArgs),

    /// Inspect a workspace snapshot read-only.
    Inspect(InspectArgs),

    /// Create or import offline `GRVBNDL1` bundles.
    Bundle(BundleCmd),

    /// Record an approval or rejection verdict on a change revision.
    Approve(ApproveArgs),

    /// Brain-owner and administrator operations (`machine`, `user`, `purge`, `flaky`, `release`, `git`).
    Admin(AdminCmd),

    /// Manage quarantined flaky checks (owner action).
    Flaky(FlakyCmd),

    /// Pin objects for a goal so garbage collection retains them.
    Pin(PinArgs),

    /// Unpin objects for a goal.
    Unpin(UnpinArgs),

    /// Manage release branches (owner action).
    Release(ReleaseCmd),

    /// Bridge import/export operations with external git remotes (owner action).
    Git(GitBridgeCmd),

    /// Physically purge a blob across brain and workstations (root owner only).
    Purge(PurgeArgs),

    /// Pair, revoke, or list compute machines (brain owner only).
    Machine(MachineCmd),

    /// Add, update key, or disable users (brain owner only).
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

    /// Generate shell completions (`bash`, `zsh`, `fish`).
    Completions(CompletionsArgs),

    /// Generate roff manpages.
    Manpages(ManpagesArgs),

    /// Emit machine-readable CLI capability schema and workspace discovery (JSON).
    Schema(SchemaArgs),

    /// Print human and AI-agent onboarding guide for Wot.
    Guide(GuideArgs),

    /// Internal workstation daemon (`ws_daemon.sock` + `scm.sock`).
    #[command(name = "_daemon", hide = true)]
    Daemon,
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
}

#[derive(Debug, Args)]
pub struct OpenArgs {
    /// Repository ID to open.
    pub repo: String,
    /// Target directory (defaults to `./<repo>`).
    pub dir: Option<PathBuf>,
    /// Materialize the full tree locally (`--local-full`).
    #[arg(long, conflicts_with = "sparse")]
    pub local_full: bool,
    /// Materialize only selected sparse prefixes (`--sparse`).
    #[arg(long, conflicts_with = "local_full")]
    pub sparse: bool,
    /// Sparse path prefixes when using `--sparse`.
    #[arg(long = "paths", value_name = "PATH")]
    pub sparse_paths: Vec<String>,
}

#[derive(Debug, Args)]
pub struct StartArgs {
    /// Optional base revset (defaults to `@`).
    pub revset: Option<String>,
    /// Initial change description.
    #[arg(short = 'm', long = "message", value_name = "MSG")]
    pub message: Option<String>,
}

#[derive(Debug, Args)]
pub struct SwitchArgs {
    /// Target change (`k..z` prefix, UUID, or revset).
    pub revset: String,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Filter diff to specific paths.
    #[arg(short = 'p', long = "path", value_name = "PATH")]
    pub paths: Vec<String>,
}

#[derive(Debug, Args)]
pub struct GraphArgs {
    /// Revset filter (defaults to `mine() | main`).
    #[arg(short = 'r', long = "revset", value_name = "REVSET")]
    pub revset: Option<String>,
}

#[derive(Debug, Args)]
pub struct DescArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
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
    #[arg(short = 'r', long = "rev", value_name = "REVSET")]
    pub revset: Option<String>,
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
    pub revset: String,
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
    pub revset: String,
    /// Preview dropping without mutating any state.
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
    /// Use the exact bytes from a local file as the resolution.
    #[arg(long, value_name = "PATH", group = "choice")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Restore workspace state at the given operation ID (or prefix).
    #[arg(long, value_name = "OP_ID")]
    pub restore: Option<String>,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Rebase unsynced local changes onto `main@tip`.
    #[arg(long)]
    pub rebase: bool,
    /// Preview sync updates without mutating any state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct BuildArgs {
    /// Target revision or revset (defaults to `@`).
    #[arg(long = "rev", value_name = "REVSET")]
    pub rev: Option<String>,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Run only checks affected by the change's modified inputs.
    #[arg(long)]
    pub affected: bool,
}

#[derive(Debug, Args)]
pub struct SubmitArgs {
    /// Target change or revset (defaults to `@`).
    pub revset: Option<String>,
    /// Submit the entire open ancestor stack together.
    #[arg(long)]
    pub stack: bool,
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// Change or revset to review (defaults to `@`).
    pub revset: Option<String>,
    /// Print non-interactive summary instead of opening the TUI.
    #[arg(long)]
    pub summary: bool,
}

#[derive(Debug, Args)]
pub struct CommentArgs {
    /// Target change or revset.
    pub revset: String,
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
        #[arg(short = 'r', long = "rev", value_name = "REVSET")]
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
    pub revset: String,
    /// Target user or agent principal.
    #[arg(long, value_name = "PRINCIPAL")]
    pub to: String,
    /// Optional handoff note.
    #[arg(short = 'm', long = "message", value_name = "NOTE")]
    pub note: Option<String>,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Workspace ID to inspect read-only.
    pub ws_id: String,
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
        revset: String,
        #[arg(short = 'o', long = "out", value_name = "FILE")]
        out: PathBuf,
    },
    /// Import a `GRVBNDL1` bundle file into the workspace store.
    Import { file: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerdictArg {
    Approve,
    Reject,
    #[value(name = "request_changes")]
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
    /// Target change or revset.
    pub revset: String,
    /// Exact revision ID (`blake3:...`) being approved.
    #[arg(long, value_name = "REV")]
    pub rev: String,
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
    /// Import commits from an external git remote into Wot.
    Import {
        repo: String,
        url: String,
        #[arg(long, value_name = "BRANCH")]
        branch: Option<String>,
        #[arg(long)]
        incremental: bool,
    },
    /// Export Wot changes to an external git remote.
    Export {
        repo: String,
        target: String,
        #[arg(long)]
        force_with_lease: bool,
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
    #[arg(long)]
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
pub struct PromptArgs {
    /// Workspace directory or workspace ID.
    #[arg(long, value_name = "DIR_OR_ID")]
    pub ws: Option<String>,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell (`bash`, `zsh`, `fish`).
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
}

#[derive(Debug, Args)]
pub struct GuideArgs {
    /// Onboarding topic to display.
    #[arg(long, value_enum, default_value_t = GuideTopic::All, value_name = "TOPIC")]
    pub topic: GuideTopic,
}

/// Top-level synchronous dispatch: keeps fast-path commands (`prompt`, `completions`,
/// `manpages`, `schema`, `guide`) free of Tokio runtime startup overhead.
pub fn dispatch(cli: Cli) -> Result<(), CliError> {
    match &cli.command {
        Some(Commands::Prompt(args)) => {
            let line = run_prompt(args.ws.as_deref(), cli.config.as_deref())?;
            if !line.is_empty() {
                println!("{line}");
            }
            return Ok(());
        }
        Some(Commands::Completions(args)) => {
            let mut stdout = io::stdout().lock();
            write_completions(args.shell, &mut stdout)?;
            return Ok(());
        }
        Some(Commands::Manpages(args)) => {
            let files = generate_manpages(args.out.as_deref())?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&files).unwrap_or_else(|_| "[]".to_owned())
                );
            } else if let Some(dir) = &args.out {
                println!("Generated {} manpage(s) in {}", files.len(), dir.display());
            }
            return Ok(());
        }
        Some(Commands::Schema(args)) => {
            let payload = build_schema_json(
                args.category,
                args.audience,
                cli.ws.as_deref(),
                cli.plain,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
            );
            return Ok(());
        }
        Some(Commands::Guide(args)) => {
            let rendered = render_guide(args.topic, cli.json, cli.ws.as_deref(), cli.plain);
            println!("{rendered}");
            return Ok(());
        }
        _ => {}
    }

    let cfg = load_workstation_config(cli.config.as_deref())?;

    if matches!(cli.command, Some(Commands::Daemon)) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| CliError::domain(format!("Tokio runtime error: {e}"), Vec::new(), "wot _daemon"))?;
        return rt.block_on(run_daemon_server(cfg));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::domain(format!("Tokio runtime error: {e}"), Vec::new(), "wot st"))?;
    rt.block_on(dispatch_async(cli, cfg))
}

async fn dispatch_async(cli: Cli, cfg: WorkstationConfig) -> Result<(), CliError> {
    let json_out = cli.json;
    let plain_flag = cli.plain;
    let config_path = cli.config.clone();
    let ws_override = cli.ws.clone();
    let repo_override = cli.repo.clone();

    match cli.command {
        None => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let st_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
            let gr_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::Graph, serde_json::json!({})).await?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": st_val,
                        "graph": gr_val,
                    }))
                    .unwrap_or_default()
                );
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
        Some(Commands::Auth(cmd)) => handle_auth(&cfg, cmd, json_out).await,
        Some(Commands::Open(args)) => {
            handle_open(&cfg, args, plain_flag, json_out).await
        }
        Some(Commands::Start(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Start,
                serde_json::json!({
                    "revset": args.revset,
                    "description": args.message.unwrap_or_default(),
                }),
            )
            .await?;
            print_value_or_msg(&val, json_out, |v| {
                format!("Started change {}", v["change_id"].as_str().unwrap_or(""))
            });
            Ok(())
        }
        Some(Commands::Switch(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Switch,
                serde_json::json!({ "revset": args.revset }),
            )
            .await?;
            print_value_or_msg(&val, json_out, |v| {
                format!("Switched @ to {}", v["change_id"].as_str().unwrap_or(""))
            });
            Ok(())
        }
        Some(Commands::St) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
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
            let paths_opt = (!args.paths.is_empty()).then_some(args.paths);
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Diff,
                serde_json::json!({
                    "revset": args.revset,
                    "paths": paths_opt,
                }),
            )
            .await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else {
                let changes = val
                    .get("changes")
                    .and_then(|v| v.as_array())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                print_diff_changes(changes);
            }
            Ok(())
        }
        Some(Commands::Graph(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Graph,
                serde_json::json!({ "revset": args.revset }),
            )
            .await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else {
                let entries: Vec<GraphEntryView> = val
                    .get("entries")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                print_graph_entries(&entries);
            }
            Ok(())
        }
        Some(Commands::Desc(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let text = match args.message {
                Some(m) => m,
                None => {
                    let st_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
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
            };
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Desc,
                serde_json::json!({
                    "revset": args.revset,
                    "text": text,
                }),
            )
            .await?;
            print_value_or_msg(&val, json_out, |v| {
                format!("Updated description on {}", v["change_id"].as_str().unwrap_or("@"))
            });
            Ok(())
        }
        Some(Commands::Split(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let mut paths = args.paths;
            if (args.interactive || paths.is_empty()) && !args.dry_run {
                let sel = interactive_split_picker(&cfg, &ctx, args.revset.as_deref())?;
                match sel {
                    Some(selection) => {
                        paths = selection.first_files.into_iter().map(|(p, _)| p).collect();
                    }
                    None => {
                        println!("Split cancelled.");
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
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val["dry_run"].clone()).map_err(|e| {
                    CliError::domain(format!("Invalid dry-run payload: {e}"), Vec::new(), "wot split")
                })?;
                print_dry_run(&rep);
            } else {
                println!(
                    "Split change into {} (parent) and {}",
                    val["first"].as_str().unwrap_or(""),
                    val["rest"].as_str().unwrap_or("")
                );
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
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val["dry_run"].clone()).map_err(|e| {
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
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Move,
                serde_json::json!({
                    "revset": args.revset,
                    "onto": args.onto,
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val["dry_run"].clone()).map_err(|e| {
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
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Drop,
                serde_json::json!({
                    "revset": args.revset,
                    "dry_run": args.dry_run,
                }),
            )
            .await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else if args.dry_run {
                let rep: SyncDryRunReport = serde_json::from_value(val["dry_run"].clone()).map_err(|e| {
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
            handle_resolve(&cfg, config_path.as_deref(), &ctx, args, json_out).await
        }
        Some(Commands::Undo) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::Undo, serde_json::json!({})).await?;
            print_restore_outcome(&val, "Undid", json_out)
        }
        Some(Commands::Redo) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::Redo, serde_json::json!({})).await?;
            print_restore_outcome(&val, "Redid", json_out)
        }
        Some(Commands::History(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            if let Some(op_id) = args.restore {
                let val = exec_ws_cmd(
                    &cfg,
                    config_path.as_deref(),
                    &ctx,
                    WsCmdAction::History,
                    serde_json::json!({ "restore": op_id }),
                )
                .await?;
                return print_restore_outcome(&val, "Restored", json_out);
            }
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::History, serde_json::json!({})).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else if let Some(entries) = val.get("entries").and_then(|v| v.as_array()) {
                if entries.is_empty() {
                    println!("No operations recorded in this workspace yet.");
                } else {
                    for e in entries {
                        let seq = e.get("op_seq").and_then(|v| v.as_u64()).unwrap_or(0);
                        let id = e.get("op_id").and_then(|v| v.as_str()).unwrap_or("");
                        let short_id = &id[..id.len().min(10)];
                        let cmd = e.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
                        let active = e.get("is_active").and_then(|v| v.as_bool()).unwrap_or(false);
                        let mark = if active { "*" } else { " " };
                        println!("{mark} {seq:>3}  {short_id}  {cmd}");
                    }
                }
            }
            Ok(())
        }
        Some(Commands::Sync(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            if ctx.is_plain() {
                return Err(plain_brain_unreachable_err("sync"));
            }
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Sync,
                serde_json::json!({
                    "rebase": args.rebase,
                    "dry_run": args.dry_run,
                    "token": ctx.token,
                }),
            )
            .await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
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
            let (addr, _pk, tok) = require_brain_and_token(&cfg, &ctx, "build")?;
            let (data, _) = call_brain_op(
                &addr,
                Some(&tok),
                "build",
                WireOp::ApiCall {
                    method: "build".to_owned(),
                    caller_principal: format!("user:{}", ctx.user_id),
                    args: serde_json::json!({
                        "repo": ctx.repo_id,
                        "rev": args.rev.unwrap_or_else(|| "@".to_owned()),
                    }),
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Check(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, _pk, tok) = require_brain_and_token(&cfg, &ctx, "check")?;
            let cid = resolve_change_uuid(&cfg, &ctx, args.revset.as_deref())?;
            let (data, _) = call_brain_op(
                &addr,
                Some(&tok),
                "check",
                WireOp::Check {
                    repo: ctx.repo_id.clone(),
                    change_id: cid.as_uuid(),
                    affected: args.affected,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Submit(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "submit")?;
            let (cid, tip) = resolve_change_and_tip(&cfg, &ctx, args.revset.as_deref())?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain.submit(&tok, &ctx.repo_id, cid, tip, args.stack).await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Review(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            handle_review(&cfg, &ctx, args, json_out).await
        }
        Some(Commands::Comment(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "comment")?;
            let (cid, tip) = resolve_change_and_tip(&cfg, &ctx, Some(&args.revset))?;
            let thread_id = args
                .thread
                .as_deref()
                .map(|t| {
                    uuid::Uuid::parse_str(t).map_err(|e| {
                        CliError::syntax(format!("Invalid thread UUID '{t}': {e}"), "wot comment <revset> -m \"...\"")
                    })
                })
                .transpose()?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain
                .comment(
                    &tok,
                    &ctx.repo_id,
                    cid,
                    tip,
                    args.path.as_deref(),
                    args.line,
                    &args.message,
                    thread_id.map(|u| *u.as_bytes()),
                )
                .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::ExportName(cmd)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, _pk, tok) = require_brain_and_token(&cfg, &ctx, "export-name")?;
            let op = match cmd.sub {
                ExportNameSub::Set { name, revset } => {
                    let cid = resolve_change_uuid(&cfg, &ctx, revset.as_deref())?;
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
            let (data, _) = call_brain_op(&addr, Some(&tok), "export-name", op, Vec::new()).await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Handoff(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "handoff")?;
            let cid = resolve_change_uuid(&cfg, &ctx, Some(&args.revset))?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain
                .handoff(&tok, &ctx.repo_id, cid, &args.to, args.note.as_deref())
                .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Inspect(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            if ctx.is_plain() {
                return Err(plain_brain_unreachable_err("inspect"));
            }
            let val = exec_ws_cmd(
                &cfg,
                config_path.as_deref(),
                &ctx,
                WsCmdAction::Inspect,
                serde_json::json!({
                    "target_ws_id": args.ws_id,
                    "token": ctx.token,
                }),
            )
            .await?;
            print_json_or_pretty(&val, json_out);
            Ok(())
        }
        Some(Commands::Bundle(cmd)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let args = match cmd.sub {
                BundleSub::Create { revset, out } => {
                    let resolved_revset = if revset.trim() == "@" {
                        resolve_change_uuid(&cfg, &ctx, Some("@"))?.to_k_to_z()
                    } else {
                        revset
                    };
                    serde_json::json!({
                        "subaction": "create",
                        "revset": resolved_revset,
                        "file": out.to_string_lossy(),
                    })
                }
                BundleSub::Import { file } => serde_json::json!({
                    "subaction": "import",
                    "file": file.to_string_lossy(),
                }),
            };
            let val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::Bundle, args).await?;
            print_json_or_pretty(&val, json_out);
            Ok(())
        }
        Some(Commands::Approve(args)) => {
            ensure_not_agent_eh_token("wot approve")?;
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let (addr, pk, tok) = require_brain_and_token(&cfg, &ctx, "approve")?;
            let cid = resolve_change_uuid(&cfg, &ctx, Some(&args.revset))?;
            let rev_id: ObjectId = args.rev.parse().map_err(|e| {
                CliError::syntax(format!("Invalid revision ID '{}': {e}", args.rev), "wot approve <revset> --rev blake3:... --verdict approve")
            })?;
            let brain = TlsBrainClient::new(&addr, pk)?;
            let data = brain
                .approve(&tok, &ctx.repo_id, cid, rev_id, args.verdict.into())
                .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Admin(cmd)) => match cmd.sub {
            AdminSub::Machine(sub) => handle_machine(&cfg, sub, json_out).await,
            AdminSub::User(sub) => handle_user(&cfg, sub, json_out).await,
            AdminSub::Purge(sub) => handle_purge(&cfg, sub, json_out).await,
            AdminSub::Flaky(sub) => handle_flaky(&cfg, sub, json_out).await,
            AdminSub::Release(sub) => handle_release(&cfg, sub, json_out).await,
            AdminSub::Git(sub) => handle_git_bridge(&cfg, sub, json_out).await,
        },
        Some(Commands::Flaky(cmd)) => handle_flaky(&cfg, cmd, json_out).await,
        Some(Commands::Pin(args)) => {
            let (addr, _pk, tok) = require_brain_only(&cfg, "pin")?;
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
                Some(&tok),
                "pin",
                WireOp::Pin {
                    goal_id: args.goal_id,
                    target_ids,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Unpin(args)) => {
            let (addr, _pk, tok) = require_brain_only(&cfg, "unpin")?;
            let (data, _) = call_brain_op(
                &addr,
                Some(&tok),
                "unpin",
                WireOp::Unpin {
                    goal_id: args.goal_id,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Release(cmd)) => handle_release(&cfg, cmd, json_out).await,
        Some(Commands::Git(cmd)) => handle_git_bridge(&cfg, cmd, json_out).await,
        Some(Commands::Purge(args)) => handle_purge(&cfg, args, json_out).await,
        Some(Commands::Machine(cmd)) => handle_machine(&cfg, cmd, json_out).await,
        Some(Commands::User(cmd)) => handle_user(&cfg, cmd, json_out).await,
        Some(Commands::Token(cmd)) => {
            ensure_not_agent_eh_token("wot token create")?;
            let (addr, _pk, tok) = require_brain_only(&cfg, "token create")?;
            let TokenSub::Create {
                for_user,
                grant,
                ttl_secs,
            } = cmd.sub;
            let grant_bytes = fs::read(&grant)?;
            let grant_b64 = base64::engine::general_purpose::STANDARD.encode(grant_bytes);
            let (data, _) = call_brain_op(
                &addr,
                Some(&tok),
                "token create",
                WireOp::SessionDelegate {
                    grant_cbor: format!("{for_user}:{grant_b64}"),
                    ttl_secs,
                },
                Vec::new(),
            )
            .await?;
            print_json_or_pretty(&data, json_out);
            Ok(())
        }
        Some(Commands::Radar(args)) => {
            let ctx = resolve_workspace_context(&cfg, ws_override.as_deref(), repo_override.as_deref(), plain_flag)?;
            let st_val = exec_ws_cmd(&cfg, config_path.as_deref(), &ctx, WsCmdAction::St, serde_json::json!({})).await?;
            let st: WorkstationStatusReport = serde_json::from_value(st_val).map_err(|e| {
                CliError::domain(format!("Invalid status payload: {e}"), Vec::new(), "wot st")
            })?;
            let mut warnings = st.radar_warnings;
            if !args.paths.is_empty() {
                warnings.retain(|w| {
                    w.get("paths")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().filter_map(|p| p.as_str()).any(|p| {
                                args.paths.iter().any(|q| p.starts_with(q.trim_end_matches('/')))
                            })
                        })
                });
            }
            if json_out {
                println!("{}", serde_json::to_string_pretty(&warnings).unwrap_or_default());
            } else if warnings.is_empty() {
                println!("No nearby conflicting edits reported by wot_radar.");
            } else {
                for w in &warnings {
                    println!("{}", serde_json::to_string(w).unwrap_or_default());
                }
            }
            Ok(())
        }
        Some(Commands::Watch(args)) => {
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
            )
            .await
        }
        Some(
            Commands::Prompt(_)
            | Commands::Completions(_)
            | Commands::Manpages(_)
            | Commands::Schema(_)
            | Commands::Guide(_)
            | Commands::Daemon,
        ) => {
            unreachable!("handled before async dispatch")
        }
    }
}

async fn handle_flaky(cfg: &WorkstationConfig, cmd: FlakyCmd, json_out: bool) -> Result<(), CliError> {
    ensure_not_agent_eh_token("wot admin flaky clear")?;
    let (addr, _pk, tok) = require_brain_only(cfg, "admin flaky")?;
    let FlakySub::Clear { repo, check_name } = cmd.sub;
    let (data, _) = call_brain_op(
        &addr,
        Some(&tok),
        "flaky clear",
        WireOp::ApiCall {
            method: "flaky_clear".to_owned(),
            caller_principal: format!("user:{}", cfg.user.user_id),
            args: serde_json::json!({ "repo": repo, "check_name": check_name }),
        },
        Vec::new(),
    )
    .await?;
    print_json_or_pretty(&data, json_out);
    Ok(())
}

async fn handle_release(cfg: &WorkstationConfig, cmd: ReleaseCmd, json_out: bool) -> Result<(), CliError> {
    ensure_not_agent_eh_token("wot admin release cherry-pick")?;
    let (addr, _pk, tok) = require_brain_only(cfg, "admin release cherry-pick")?;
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
    print_json_or_pretty(&data, json_out);
    Ok(())
}

async fn handle_git_bridge(
    cfg: &WorkstationConfig,
    cmd: GitBridgeCmd,
    json_out: bool,
) -> Result<(), CliError> {
    ensure_not_agent_eh_token("wot admin git")?;
    let (addr, _pk, tok) = require_brain_only(cfg, "admin git")?;
    let op = match cmd.sub {
        GitBridgeSub::Import {
            repo,
            url,
            branch,
            incremental,
        } => WireOp::GitImport {
            repo,
            url,
            branch,
            incremental,
        },
        GitBridgeSub::Export {
            repo,
            target,
            force_with_lease,
        } => WireOp::GitExport {
            repo,
            target,
            force_with_lease,
        },
    };
    let (data, _) = call_brain_op(&addr, Some(&tok), "git", op, Vec::new()).await?;
    print_json_or_pretty(&data, json_out);
    Ok(())
}

async fn handle_purge(cfg: &WorkstationConfig, args: PurgeArgs, json_out: bool) -> Result<(), CliError> {
    ensure_not_agent_eh_token("wot admin purge")?;
    let (addr, _pk, tok) = require_brain_only(cfg, "admin purge")?;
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
    print_json_or_pretty(&data, json_out);
    Ok(())
}

async fn handle_machine(
    cfg: &WorkstationConfig,
    cmd: MachineCmd,
    json_out: bool,
) -> Result<(), CliError> {
    ensure_not_agent_eh_token("wot admin machine")?;
    let (addr, _pk, tok) = require_brain_only(cfg, "admin machine")?;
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
    let (data, _) = call_brain_op(&addr, Some(&tok), "machine", op, Vec::new()).await?;
    print_json_or_pretty(&data, json_out);
    Ok(())
}

async fn handle_user(cfg: &WorkstationConfig, cmd: UserCmd, json_out: bool) -> Result<(), CliError> {
    ensure_not_agent_eh_token("wot admin user")?;
    let (addr, _pk, tok) = require_brain_only(cfg, "admin user")?;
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
    let (data, _) = call_brain_op(&addr, Some(&tok), "user", op, Vec::new()).await?;
    print_json_or_pretty(&data, json_out);
    Ok(())
}

// ─────────────────────────────── Workspace Context & Helpers ───────────────────────────────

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
                    CliError::domain(
                        "Not inside a Wot workspace (no .wot-ws/workspace.toml found).",
                        vec![format!("cwd: {}", cwd.display())],
                        "wot open <repo> [dir] --local-full",
                    )
                })?;
            let repo_id = repo_override
                .map(str::to_owned)
                .unwrap_or_else(|| "default".to_owned());
            let sess = load_stored_session(cfg).ok().flatten();
            return Ok(WorkspaceContext {
                ws_root: cwd,
                ws_id,
                repo_id,
                marker: None,
                plain: plain_flag,
                token: sess.as_ref().map(|s| s.session_token.clone()).unwrap_or_default(),
                user_id: sess
                    .as_ref()
                    .map(|s| s.user_id.clone())
                    .unwrap_or_else(|| cfg.user.user_id.clone()),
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
    let sess = load_stored_session(cfg).ok().flatten();

    Ok(WorkspaceContext {
        ws_root,
        ws_id,
        repo_id,
        marker,
        plain: plain_flag,
        token: sess.as_ref().map(|s| s.session_token.clone()).unwrap_or_default(),
        user_id: sess
            .as_ref()
            .map(|s| s.user_id.clone())
            .unwrap_or_else(|| cfg.user.user_id.clone()),
    })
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
        return run_plain_ws_cmd(
            cfg,
            &ctx.ws_root,
            &marker,
            &build_caller_session(cfg, None),
            action,
            args,
        )
        .await;
    }

    let client = DaemonClient::connect_or_start(cfg, config_path, true).await?;
    client.ws_cmd(action, args).await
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
                Vec::new(),
                "Set workstation.brain_addr in ~/.config/wot/workstation.toml and retry.",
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
    let addr = cfg.workstation.brain_addr.clone().ok_or_else(|| {
        CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("No Wot brain address configured for 'wot {action}'."),
            Vec::new(),
            "Set workstation.brain_addr in ~/.config/wot/workstation.toml and retry.",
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

async fn handle_auth(cfg: &WorkstationConfig, cmd: AuthCmd, json_out: bool) -> Result<(), CliError> {
    match cmd.sub {
        AuthSub::Login {
            ssh_key,
            user,
            brain,
        } => {
            let sess = login(cfg, ssh_key.as_deref(), user.as_deref(), brain.as_deref()).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&sess).unwrap_or_default());
            } else {
                println!(
                    "Signed in as '{}' ({}, hw_flags=0x{:02x}, brain_spki={}).",
                    sess.user_id,
                    sess.key_kind,
                    sess.hw_flags,
                    &sess.brain_spki_sha256[..16]
                );
            }
            Ok(())
        }
        AuthSub::Status => {
            if let Some(tok) = env::var_os("EH_TOKEN").filter(|v| !v.is_empty()) {
                let _ = tok;
                if json_out {
                    println!(
                        "{}",
                        serde_json::json!({
                            "authenticated": true,
                            "principal_kind": "agent_session",
                            "eh_token": true,
                        })
                    );
                } else {
                    println!("Active credential: agent session (EH_TOKEN); owner commands require a user session.");
                }
                return Ok(());
            }
            match load_stored_session(cfg)? {
                Some(sess) => {
                    if json_out {
                        println!("{}", serde_json::to_string_pretty(&sess).unwrap_or_default());
                    } else {
                        println!(
                            "Signed in as '{}' ({}, hw_up={}, hw_uv={}, brain_spki={}).",
                            sess.user_id,
                            sess.key_kind,
                            sess.has_user_presence(),
                            sess.has_user_verification(),
                            &sess.brain_spki_sha256[..16]
                        );
                    }
                }
                None => {
                    if json_out {
                        println!("{}", serde_json::json!({ "authenticated": false }));
                    } else {
                        println!("Not signed in. Run: wot auth login");
                    }
                }
            }
            Ok(())
        }
        AuthSub::Logout => {
            let removed = logout(cfg)?;
            if json_out {
                println!("{}", serde_json::json!({ "logged_out": removed }));
            } else if removed {
                println!("Signed out and cleared local session.");
            } else {
                println!("No active local session found.");
            }
            Ok(())
        }
    }
}

async fn handle_open(
    cfg: &WorkstationConfig,
    args: OpenArgs,
    plain_flag: bool,
    json_out: bool,
) -> Result<(), CliError> {
    let dir = args.dir.unwrap_or_else(|| PathBuf::from(&args.repo));
    let ws_id = format!("ws-{}", ChangeId::new_v7().to_k_to_z()[..8].to_owned());
    let stored = load_stored_session(cfg).ok().flatten();
    let caller = build_caller_session(cfg, stored.as_ref());

    let use_plain = plain_flag || cfg.workstation.brain_addr.is_none();
    if use_plain {
        let rep = init_plain_workspace(cfg, &dir, &args.repo, &ws_id, &caller)?;
        if json_out {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        } else {
            println!(
                "Opened plain local workspace '{}' for repo '{}' at {} (@ = {}).",
                rep.ws_id,
                rep.repo,
                rep.dir.display(),
                rep.change_prefix
            );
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
    let brain = TlsBrainClient::new(addr, pk)?;
    let daemon = Arc::new(WorkstationDaemon::open(cfg.clone())?);
    let mode = if args.sparse {
        OpenWorkspaceMode::Sparse(args.sparse_paths.clone())
    } else {
        OpenWorkspaceMode::LocalFull
    };
    let req = OpenWorkspaceRequest {
        ws_id: ws_id.clone(),
        repo: args.repo.clone(),
        dir: dir.clone(),
        mode,
        acl_deny_prefixes: Vec::new(),
        scratch_paths: Vec::new(),
        clone_policy: ClonePolicy::Auto,
        symlink_mode: SymlinkMode::default(),
    };
    let rep = open_workspace(&daemon, &caller, &brain as &dyn RemoteBrain, &token, req).await?;

    let marker = WorkspaceMarker {
        ws_id: rep.ws_id.clone(),
        repo_id: rep.repo.clone(),
        mode: if args.sparse {
            WorkspaceMarkerMode::Sparse
        } else {
            WorkspaceMarkerMode::LocalFull
        },
        brain_addr: Some(addr.to_owned()),
        local_store_dir: Some(cfg.resolved_local_store_dir().to_string_lossy().into_owned()),
        prompts_dir: Some(cfg.prompts_dir().to_string_lossy().into_owned()),
        sparse_paths: args.sparse_paths.clone(),
    };
    write_workspace_marker(&dir, &marker)?;
    upsert_workspace_registry(
        cfg,
        PersistedWorkspaceEntry {
            ws_id: rep.ws_id.clone(),
            repo_id: rep.repo.clone(),
            ws_root: fs::canonicalize(&dir).unwrap_or(dir),
            sparse_paths: args.sparse.then_some(args.sparse_paths),
            scratch_paths: Vec::new(),
            main_seq: rep.main_seq,
        },
    )?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!(
            "Opened workspace '{}' for repo '{}' at {} (main@{}, @ = {}).",
            rep.ws_id,
            rep.repo,
            rep.dir.display(),
            rep.main_seq,
            rep.change_prefix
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
) -> Result<(), CliError> {
    if args.keep_mine || args.keep_incoming || args.keep_base || args.file.is_some() {
        let path = args.path.ok_or_else(|| {
            CliError::syntax(
                "Specify the conflicted file path when using --keep-mine, --keep-incoming, --keep-base, or --file.",
                "wot resolve <path> --keep-mine",
            )
        })?;
        let resolution = if args.keep_mine {
            serde_json::json!({ "choice": "keep_mine" })
        } else if args.keep_incoming {
            serde_json::json!({ "choice": "keep_incoming" })
        } else if args.keep_base {
            serde_json::json!({ "choice": "keep_base" })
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
        print_value_or_msg(&val, json_out, |v| {
            format!("Resolved '{path}' in {}", v["change_id"].as_str().unwrap_or("@"))
        });
        return Ok(());
    }

    let items = collect_conflict_items(cfg, ctx, args.path.as_deref())?;
    if items.is_empty() {
        println!("No unresolved conflicts in @.");
        return Ok(());
    }

    if let Some(tool) = resolve_merge_tool(cfg) {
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
        }
        println!("Resolved {} conflicted path(s) via '{tool}'.", items.len());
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
            ConflictResolution::KeepBoth => {
                let st_file = ctx.ws_root.join(&path);
                let _ = st_file;
                serde_json::json!({ "choice": "keep_mine" })
            }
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

async fn handle_review(
    cfg: &WorkstationConfig,
    ctx: &WorkspaceContext,
    args: ReviewArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let store_cfg = if ctx.is_plain() {
        plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref())
    } else {
        cfg.clone()
    };
    let daemon = WorkstationDaemon::open(store_cfg)?;
    let store = daemon.local_store().as_ref();
    let cid = resolve_change_in_store(store, &ctx.repo_id, &ctx.ws_id, args.revset.as_deref())?;
    let meta = read_change_meta(store, &ctx.repo_id, &cid)?.ok_or_else(|| {
        CliError::from_wire(
            WireErrorCode::NotFound,
            format!("Change {} not found.", cid.to_k_to_z()),
            Vec::new(),
            "wot graph",
        )
    })?;
    let tip = meta.tip().ok_or_else(|| {
        CliError::domain("Change has no revisions.", Vec::new(), "wot st")
    })?;
    let rev = load_revision(store, &tip)?;
    let prefix = cid.to_k_to_z()[..cfg.ui.short_change_prefix_min.min(32)].to_owned();

    if args.summary || json_out || !io::stdout().is_terminal() {
        let summary = serde_json::json!({
            "change_id": cid.to_string(),
            "prefix": prefix,
            "rev_id": tip.to_string(),
            "description": meta.description,
            "by": rev.by.to_principal_string(),
            "changed_count": rev.changed.len(),
            "approvals": meta.approvals.len(),
        });
        print_json_or_pretty(&summary, json_out);
        return Ok(());
    }

    let files: Vec<ReviewFileDiff> = rev
        .changed
        .iter()
        .map(|c| ReviewFileDiff {
            path: String::from_utf8_lossy(&c.path).into_owned(),
            op: wot_vcs::changed_op_str(c.op).to_owned(),
            lines: Vec::new(),
        })
        .collect();
    let is_user_session = env::var_os("EH_TOKEN").is_none_or(|v| v.is_empty());
    let state = ReviewState::new(
        cid,
        prefix,
        tip,
        meta.description,
        rev.by.to_principal_string(),
        is_user_session,
        files,
        Vec::<ReviewThread>::new(),
    );
    let actions = run_review_tui(state)?;
    for act in actions {
        match act {
            ReviewAction::Approve(verdict) => {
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

fn interactive_split_picker(
    cfg: &WorkstationConfig,
    ctx: &WorkspaceContext,
    revset: Option<&str>,
) -> Result<Option<SplitSelection>, CliError> {
    let store_cfg = if ctx.is_plain() {
        plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref())
    } else {
        cfg.clone()
    };
    let daemon = WorkstationDaemon::open(store_cfg)?;
    let store = daemon.local_store().as_ref();
    let cid = resolve_change_in_store(store, &ctx.repo_id, &ctx.ws_id, revset)?;
    let meta = read_change_meta(store, &ctx.repo_id, &cid)?.ok_or_else(|| {
        CliError::from_wire(WireErrorCode::NotFound, "Change not found.", Vec::new(), "wot st")
    })?;
    let tip = meta.tip().ok_or_else(|| {
        CliError::domain("Change has no tip revision.", Vec::new(), "wot st")
    })?;
    let tip_rev = load_revision(store, &tip)?;
    let parent_tree = match tip_rev.parents.first() {
        Some(p) => load_revision(store, p)?.tree,
        None => tip_rev.tree,
    };

    let mut items = Vec::new();
    for ch in &tip_rev.changed {
        let rel = String::from_utf8_lossy(&ch.path).into_owned();
        let old_text = read_path_text_from_tree(store, &parent_tree, &rel).unwrap_or_default();
        let new_text = read_path_text_from_tree(store, &tip_rev.tree, &rel).unwrap_or_default();
        items.push(SplitFileItem::from_texts(
            rel,
            wot_vcs::changed_op_str(ch.op),
            old_text,
            new_text,
        ));
    }
    if items.is_empty() {
        return Err(CliError::domain(
            "Nothing to split: the target change has no modified files.",
            Vec::new(),
            "wot st",
        ));
    }
    let prefix = cid.to_k_to_z()[..cfg.ui.short_change_prefix_min.min(32)].to_owned();
    run_split_tui(&prefix, items)
}

fn collect_conflict_items(
    cfg: &WorkstationConfig,
    ctx: &WorkspaceContext,
    filter_path: Option<&str>,
) -> Result<Vec<ConflictFileItem>, CliError> {
    let store_cfg = if ctx.is_plain() {
        plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref())
    } else {
        cfg.clone()
    };
    let daemon = WorkstationDaemon::open(store_cfg)?;
    let store = daemon.local_store().as_ref();
    let cid = resolve_change_in_store(store, &ctx.repo_id, &ctx.ws_id, None)?;
    let meta = read_change_meta(store, &ctx.repo_id, &cid)?.ok_or_else(|| {
        CliError::from_wire(WireErrorCode::NotFound, "Active @ change not found.", Vec::new(), "wot st")
    })?;
    let tip = meta.tip().ok_or_else(|| {
        CliError::domain("Active @ change has no tip.", Vec::new(), "wot st")
    })?;
    let rev = load_revision(store, &tip)?;
    let short = cid.to_k_to_z()[..cfg.ui.short_change_prefix_min.min(32)].to_owned();
    let mut items = Vec::new();
    for ch in &rev.changed {
        if ch.new_kind != Some(EntryKind::Conflict) {
            continue;
        }
        let path = String::from_utf8_lossy(&ch.path).into_owned();
        if filter_path.is_some_and(|fp| fp != path) {
            continue;
        }
        if let Some(EntryId::Wot(conflict_id)) = lookup_entry_id(store, &rev.tree, &path)
            && let Ok(c) = load_conflict(store, &conflict_id)
        {
            let your_content = c
                .adds
                .first()
                .and_then(|s| match s.id {
                    EntryId::Wot(id) => read_blob_bytes(store, &id).ok(),
                    EntryId::GitOid(_) | EntryId::GitSha256(_) => None,
                })
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let incoming_content = c
                .adds
                .get(1)
                .and_then(|s| match s.id {
                    EntryId::Wot(id) => read_blob_bytes(store, &id).ok(),
                    EntryId::GitOid(_) | EntryId::GitSha256(_) => None,
                })
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let base_content = c
                .removes
                .first()
                .and_then(|s| match s.id {
                    EntryId::Wot(id) => read_blob_bytes(store, &id).ok(),
                    EntryId::GitOid(_) | EntryId::GitSha256(_) => None,
                })
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            items.push(ConflictFileItem {
                path,
                your_label: format!("your change: {short}"),
                base_label: "base".to_owned(),
                incoming_label: "incoming".to_owned(),
                your_content,
                base_content,
                incoming_content,
                is_sidecar: false,
                sidecar_kind: None,
                resolution: None,
            });
        }
    }
    Ok(items)
}

pub fn collect_conflict_items_unused_stub() {}

fn lookup_entry_id(store: &dyn wot_store::StoreBackend, tree_id: &ObjectId, rel: &str) -> Option<EntryId> {
    let mut cur_tree = *tree_id;
    let parts: Vec<&str> = rel.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        let t = load_tree(store, &cur_tree).ok()?;
        let entry = t.entries.into_iter().find(|e| e.name == part.as_bytes())?;
        if i + 1 == parts.len() {
            return Some(entry.id);
        }
        match entry.id {
            EntryId::Wot(sub) => cur_tree = sub,
            EntryId::GitOid(_) | EntryId::GitSha256(_) => return None,
        }
    }
    None
}

fn read_path_text_from_tree(
    store: &dyn wot_store::StoreBackend,
    tree_id: &ObjectId,
    rel: &str,
) -> Option<String> {
    let EntryId::Wot(id) = lookup_entry_id(store, tree_id, rel)? else {
        return None;
    };
    let bytes = read_blob_bytes(store, &id).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn resolve_change_in_store(
    store: &dyn wot_store::StoreBackend,
    repo: &str,
    ws_id: &str,
    revset_opt: Option<&str>,
) -> Result<ChangeId, CliError> {
    let raw = revset_opt.map(str::trim).filter(|s| !s.is_empty());
    if raw.is_none() || raw == Some("@") {
        let key = wot_store::fjall_kv::ws_rec_key(ws_id);
        if let Some(bytes) = store.kv_get(wot_store::KvPartition::WsRec, &key).map_err(|e| {
            CliError::domain(format!("Store error: {e}"), Vec::new(), "wot st")
        })? {
            let val = wot_model::CborValue::decode(&bytes).map_err(|e| {
                CliError::domain(format!("CBOR decode error: {e}"), Vec::new(), "wot st")
            })?;
            let mut r = wot_model::IntMapReader::from_value(&val).map_err(|e| {
                CliError::domain(format!("Invalid ws_rec: {e}"), Vec::new(), "wot st")
            })?;
            if let Some(wot_model::CborValue::Bytes(b)) = r.take_opt(2)
                && let Ok(cid) = ChangeId::from_slice(b)
            {
                return Ok(cid);
            }
        }
        return Err(CliError::from_wire(
            WireErrorCode::NotFound,
            format!("Workspace '{ws_id}' has no active @ change."),
            Vec::new(),
            "wot start",
        ));
    }
    let query = raw.expect("checked");
    if let Ok(cid) = query.parse::<ChangeId>() {
        return Ok(cid);
    }
    let metas = scan_change_metas(store, repo).map_err(|e| {
        CliError::domain(format!("Failed to scan changes: {e}"), Vec::new(), "wot graph")
    })?;
    let matches: Vec<ChangeId> = metas
        .into_iter()
        .filter(|(cid, _)| cid.to_k_to_z().starts_with(query))
        .map(|(cid, _)| cid)
        .collect();
    match matches.as_slice() {
        [only] => Ok(*only),
        [] => Err(CliError::from_wire(
            WireErrorCode::NotFound,
            format!("No change matched '{query}'."),
            Vec::new(),
            "wot graph",
        )),
        _ => Err(CliError::from_wire(
            WireErrorCode::AmbiguousPrefix,
            format!("Prefix '{query}' matches multiple changes."),
            Vec::new(),
            "wot graph",
        )),
    }
}

fn resolve_change_uuid(
    cfg: &WorkstationConfig,
    ctx: &WorkspaceContext,
    revset_opt: Option<&str>,
) -> Result<ChangeId, CliError> {
    let store_cfg = if ctx.is_plain() {
        plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref())
    } else {
        cfg.clone()
    };
    let daemon = WorkstationDaemon::open(store_cfg)?;
    resolve_change_in_store(daemon.local_store().as_ref(), &ctx.repo_id, &ctx.ws_id, revset_opt)
}

fn resolve_change_and_tip(
    cfg: &WorkstationConfig,
    ctx: &WorkspaceContext,
    revset_opt: Option<&str>,
) -> Result<(ChangeId, ObjectId), CliError> {
    let store_cfg = if ctx.is_plain() {
        plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref())
    } else {
        cfg.clone()
    };
    let daemon = WorkstationDaemon::open(store_cfg)?;
    let store = daemon.local_store().as_ref();
    let cid = resolve_change_in_store(store, &ctx.repo_id, &ctx.ws_id, revset_opt)?;
    let meta = read_change_meta(store, &ctx.repo_id, &cid)?.ok_or_else(|| {
        CliError::from_wire(
            WireErrorCode::NotFound,
            format!("Change {} not found.", cid.to_k_to_z()),
            Vec::new(),
            "wot graph",
        )
    })?;
    let tip = meta.tip().ok_or_else(|| {
        CliError::domain("Change has no tip revision.", Vec::new(), "wot st")
    })?;
    Ok((cid, tip))
}

fn load_key_material(path_or_key: &str) -> Result<String, CliError> {
    let p = Path::new(path_or_key);
    if p.exists() {
        Ok(fs::read_to_string(p)?.trim().to_owned())
    } else {
        Ok(path_or_key.trim().to_owned())
    }
}

async fn handle_verify(
    cfg: &WorkstationConfig,
    ws_override: Option<&str>,
    repo_override: Option<&str>,
    plain_flag: bool,
    args: VerifyArgs,
    json_out: bool,
) -> Result<(), CliError> {
    if args.brain && (args.local || args.store.is_some()) {
        return Err(CliError::syntax(
            "Cannot combine --brain with --local or --store.",
            "wot verify --brain  OR  wot verify --local",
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
        ensure_not_agent_eh_token("wot verify --brain")?;
        let (addr, _pk, tok) = require_brain_only(cfg, "verify")?;
        let mut ov_map = BTreeMap::new();
        for (k, v) in &opts.overrides {
            ov_map.insert(k.to_string(), v.to_string());
        }
        let (data, _) = call_brain_op(
            &addr,
            Some(&tok),
            "verify",
            WireOp::StoreVerify {
                strict: opts.strict,
                unreachable: opts.unreachable,
                full: opts.full,
                roots: opts.roots.clone(),
                overrides: ov_map,
            },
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
        let store_path = if let Some(p) = args.store {
            p
        } else {
            let ctx = resolve_workspace_context(cfg, ws_override, repo_override, plain_flag)?;
            if ctx.is_plain() {
                let pcfg = plain_config_for_workspace(cfg, &ctx.ws_root, ctx.marker.as_ref());
                wot_workstation::expand_user_path(&pcfg.workstation.local_store_dir)
            } else {
                wot_workstation::expand_user_path(&cfg.workstation.local_store_dir)
            }
        };
        wot_store::verify_store_path(&store_path, &opts).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("Locked") || msg.contains("locked") {
                CliError::domain(
                    format!("Local object store at {} is currently locked by 'wot _daemon'.", store_path.display()),
                    vec![format!("store: {}", store_path.display())],
                    "Stop the running daemon or inspect the central brain with 'wot verify --brain'.",
                )
            } else {
                CliError::domain(
                    format!("Store verification failed to open {}: {msg}", store_path.display()),
                    vec![format!("store: {}", store_path.display())],
                    "wot verify --store <PATH>",
                )
            }
        })?
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
        );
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
    }

    if report.ok {
        Ok(())
    } else {
        let context: Vec<String> = report
            .findings
            .iter()
            .filter(|f| f.severity == wot_store::CheckSeverity::Error)
            .take(5)
            .map(|f| format!("{}: {}", f.check, f.message))
            .collect();
        Err(CliError::domain(
            format!(
                "Verification failed with {} error(s) and {} warning(s).",
                report.error_count, report.warning_count
            ),
            context,
            "Re-sync or restore corrupted objects from a healthy replica, or inspect '--json' output.",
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
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let guard = TerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let terminal = Terminal::new(backend)?;
    Ok((terminal, guard))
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

// ─────────────────────────────── Output Formatters ───────────────────────────────

fn print_json_or_pretty(val: &serde_json::Value, _json_out: bool) {
    println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
}

fn print_value_or_msg<F>(val: &serde_json::Value, json_out: bool, msg_fn: F)
where
    F: FnOnce(&serde_json::Value) -> String,
{
    if json_out {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
    } else {
        println!("{}", msg_fn(val));
    }
}

fn print_status_report(st: &WorkstationStatusReport) {
    println!(
        "@ {}  {}  (repo: {}, main@{}, ws: {})",
        st.current_prefix,
        if st.description.is_empty() {
            "(no description)"
        } else {
            &st.description
        },
        st.repo,
        st.main_seq,
        st.ws_id
    );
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
    for e in entries {
        let short = e
            .change_id
            .parse::<ChangeId>()
            .map(|c| c.to_k_to_z())
            .unwrap_or_else(|_| e.change_id.clone());
        let short_prefix: String = short.chars().take(6).collect();
        let desc = if e.desc.trim().is_empty() {
            "(no description)"
        } else {
            e.desc.lines().next().unwrap_or("")
        };
        let seq_tag = e.seq.map(|s| format!("main@{s} ")).unwrap_or_default();
        println!("○ {short_prefix}  {seq_tag}{desc}  [{}]", e.by);
    }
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
) -> Result<(), CliError> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
        return Ok(());
    }
    let out: LocalRestoreOutcome = serde_json::from_value(val.clone()).map_err(|e| {
        CliError::domain(format!("Invalid restore payload: {e}"), Vec::new(), "wot history")
    })?;
    println!(
        "{verb} '{}' (op_seq={}, op_id={})",
        out.cmd,
        out.active_op_seq,
        &out.op_id[..out.op_id.len().min(10)]
    );
    Ok(())
}

/// Silence unused import warnings when compiling on targets without every variant path exercised.
#[allow(dead_code)]
fn _unused_types(_: BTreeMap<String, String>) {}
