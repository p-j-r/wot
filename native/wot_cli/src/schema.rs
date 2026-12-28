//! Single source of truth for categorized CLI help, `wot schema`, and `wot guide`.
//!
//! Strictly enforces Wot's HCI invariants: zero Git-inherited mutating CLI verbs
//! (`clone`, `add`, `checkout`, `stash`) and zero `"ours"` / `"theirs"` conflict labels.

use std::fmt::{self, Write as _};
use std::path::Path;

use clap::ValueEnum;
use serde::Serialize;
use wot_proto::ExitCode;

use crate::{WorkspaceMarkerMode, find_workspace_root};

/// CLI help and schema categories in exact display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum CommandCategory {
    WorkspaceEditing,
    StacksGraph,
    CodeExplore,
    ReviewChecksLanding,
    SyncAuthOffline,
    AdminOwner,
    SetupDiagnostics,
}

/// Alias used by `wot schema --category <CAT>`.
pub type SchemaCategory = CommandCategory;

impl CommandCategory {
    /// All seven categories in exact display order.
    pub const ALL: [Self; 7] = [
        Self::WorkspaceEditing,
        Self::StacksGraph,
        Self::CodeExplore,
        Self::ReviewChecksLanding,
        Self::SyncAuthOffline,
        Self::AdminOwner,
        Self::SetupDiagnostics,
    ];

    /// Kebab-case identifier matching `--category`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::WorkspaceEditing => "workspace-editing",
            Self::StacksGraph => "stacks-graph",
            Self::CodeExplore => "code-explore",
            Self::ReviewChecksLanding => "review-checks-landing",
            Self::SyncAuthOffline => "sync-auth-offline",
            Self::AdminOwner => "admin-owner",
            Self::SetupDiagnostics => "setup-diagnostics",
        }
    }

    /// Human-readable category heading.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::WorkspaceEditing => "Workspace & Editing",
            Self::StacksGraph => "Stacks & Graph",
            Self::CodeExplore => "Code Search & Symbols",
            Self::ReviewChecksLanding => "Review, Checks & Landing",
            Self::SyncAuthOffline => "Sync, Auth & Offline",
            Self::AdminOwner => "Admin / Owner Only",
            Self::SetupDiagnostics => "Setup & Diagnostics",
        }
    }
}

impl fmt::Display for CommandCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Audience classification for `wot schema --audience <AUDIENCE>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum CommandAudience {
    Everyone,
    AgentSafe,
    OwnerOnly,
    Setup,
}

/// Machine- and human-readable metadata for a visible top-level `wot` subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CommandMeta {
    pub name: &'static str,
    pub canonical: &'static str,
    pub aliases: &'static [&'static str],
    pub category: CommandCategory,
    pub audience: CommandAudience,
    pub safe_for_agents: bool,
    pub mutates_state: bool,
    pub works_in_plain_mode: bool,
    pub requires_brain: bool,
    pub requires_owner_session: bool,
    pub requires_user_session: bool,
    pub supports_json: bool,
    pub supports_dry_run: bool,
    pub agent_restrictions: &'static str,
    pub summary: &'static str,
}

/// Complete catalog of every visible top-level `wot` subcommand.
pub const COMMAND_CATALOG: &[CommandMeta] = &[
    // ── Workspace & Editing ──────────────────────────────────────────────────
    CommandMeta {
        name: "open",
        canonical: "wot open",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        supports_json: true,
        supports_dry_run: false,
        requires_user_session: false,
        agent_restrictions: "",
        summary: "Open a workspace directory for a repository",
    },
    CommandMeta {
        name: "start",
        canonical: "wot start",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Start a new change stacked on a target revision",
    },
    CommandMeta {
        name: "switch",
        canonical: "wot switch",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Switch the working copy to another change",
    },
    CommandMeta {
        name: "st",
        canonical: "wot st",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Show changed files, conflicts, and radar warnings in @",
    },
    CommandMeta {
        name: "diff",
        canonical: "wot diff",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Show unified diffs for a change",
    },
    CommandMeta {
        name: "desc",
        canonical: "wot desc",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Edit or set the description of a change",
    },
    CommandMeta {
        name: "resolve",
        canonical: "wot resolve",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Resolve conflicted paths using your change:, base:, and incoming: labels",
    },
    CommandMeta {
        name: "undo",
        canonical: "wot undo",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Undo the previous workspace operation",
    },
    CommandMeta {
        name: "redo",
        canonical: "wot redo",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Redo the previously undone workspace operation",
    },
    CommandMeta {
        name: "recover",
        canonical: "wot recover",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "List or restore superseded or orphaned local change revisions",
    },
    CommandMeta {
        name: "history",
        canonical: "wot history",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "Listing op log is read-only; --restore mutates workspace state (preview with --dry-run)",
        summary: "Show workspace operation history or restore a past state",
    },
    CommandMeta {
        name: "revert",
        canonical: "wot revert",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Obeys delegation grants and protected paths",
        summary: "Revert a file or individual diff hunk in @ back to its parent revision",
    },
    CommandMeta {
        name: "checkpoint",
        canonical: "wot checkpoint",
        aliases: &[],
        category: CommandCategory::WorkspaceEditing,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "List/show are read-only; create/restore obey delegation grants and protected paths",
        summary: "Manage non-destructive named working-tree checkpoints",
    },
    // ── Stacks & Graph ───────────────────────────────────────────────────────
    CommandMeta {
        name: "graph",
        canonical: "wot graph",
        aliases: &["log"],
        category: CommandCategory::StacksGraph,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Show compact change-stack and main@N revision graph",
    },
    CommandMeta {
        name: "split",
        canonical: "wot split",
        aliases: &[],
        category: CommandCategory::StacksGraph,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Split a change into two stacked changes",
    },
    CommandMeta {
        name: "fold",
        canonical: "wot fold",
        aliases: &[],
        category: CommandCategory::StacksGraph,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Fold one change into another",
    },
    CommandMeta {
        name: "move",
        canonical: "wot move",
        aliases: &[],
        category: CommandCategory::StacksGraph,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Move a change onto another revision",
    },
    CommandMeta {
        name: "drop",
        canonical: "wot drop",
        aliases: &[],
        category: CommandCategory::StacksGraph,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Drop an unsynced local change",
    },
    CommandMeta {
        name: "radar",
        canonical: "wot radar",
        aliases: &[],
        category: CommandCategory::StacksGraph,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Show overlapping active edits from wot_radar",
    },
    // ── Code Search & Symbols ────────────────────────────────────────────────
    CommandMeta {
        name: "inspect",
        canonical: "wot inspect",
        aliases: &[],
        category: CommandCategory::CodeExplore,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Inspect a workspace snapshot (ws), architecture map (map / --map), or blast radius (impact / --impact)",
    },
    CommandMeta {
        name: "blame",
        canonical: "wot blame",
        aliases: &[],
        category: CommandCategory::CodeExplore,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Show line-by-line revision and author attribution for a file",
    },
    CommandMeta {
        name: "search",
        canonical: "wot search",
        aliases: &[],
        category: CommandCategory::CodeExplore,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Search ACL-visible code with trigram + @ overlay (exits 0 on empty)",
    },
    CommandMeta {
        name: "symbols",
        canonical: "wot symbols",
        aliases: &[],
        category: CommandCategory::CodeExplore,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Read-only for queries; ingest / --ingest attaches .scip data and requires write grants on ingested paths",
        summary: "Query or ingest SCIP/structural symbols across files and @",
    },
    // ── Review, Checks & Landing ─────────────────────────────────────────────
    CommandMeta {
        name: "build",
        canonical: "wot build",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Build a revision on the build cluster",
    },
    CommandMeta {
        name: "check",
        canonical: "wot check",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "--dry-run (--affected) previews affected packages and checks locally/offline; live check execution requires brain",
        summary: "Run ratified checks for a change (or preview locally with --dry-run)",
    },
    CommandMeta {
        name: "submit",
        canonical: "wot submit",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Submit a change or stack to the landing train",
    },
    CommandMeta {
        name: "review",
        canonical: "wot review",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::Everyone,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Use --summary or --json; approval verdicts require a human session",
        summary: "Review a change with inline threads and approval",
    },
    CommandMeta {
        name: "comment",
        canonical: "wot comment",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Post a review comment on a change or specific file line",
    },
    CommandMeta {
        name: "issue",
        canonical: "wot issue",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "issue:read/create/comment/link allowed with grant; triage labels/assignees, close, and reopen require opt-in forge grant",
        summary: "Manage issues linked to changes (list, view, create, edit, comment, link, close, reopen)",
    },
    CommandMeta {
        name: "discuss",
        canonical: "wot discuss",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "discussion:read/comment allowed with grant; accept-answer, promote, and lock require opt-in forge grant",
        summary: "Manage Q&A, RFC, and general discussion threads",
    },
    CommandMeta {
        name: "attach",
        canonical: "wot attach",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "attachment:read and quota-limited upload allowed with grant; purge requires human + hardware step-up",
        summary: "Upload, inspect, or download CAS attachments for threads and review comments",
    },
    CommandMeta {
        name: "approve",
        canonical: "wot approve",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::Everyone,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Human user session required (WOT_AGENT_TOKEN refused)",
        summary: "Record an approval or rejection verdict (human session required)",
    },
    CommandMeta {
        name: "handoff",
        canonical: "wot handoff",
        aliases: &[],
        category: CommandCategory::ReviewChecksLanding,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Hand off a change to another user or agent principal",
    },
    // ── Sync, Auth & Offline ─────────────────────────────────────────────────
    CommandMeta {
        name: "auth",
        canonical: "wot auth",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::Everyone,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "status is read-only and agent-safe; login, logout, and web require a human session",
        summary: "Auth sessions (status is agent-safe; login, logout, and web require human session)",
    },
    CommandMeta {
        name: "sync",
        canonical: "wot sync",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "",
        summary: "Sync local changes with the central brain",
    },
    CommandMeta {
        name: "bundle",
        canonical: "wot bundle",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Create or import offline GRVBNDL1 bundles",
    },
    CommandMeta {
        name: "token",
        canonical: "wot token",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Create a narrowed delegation session token (human owner session)",
    },
    CommandMeta {
        name: "export-name",
        canonical: "wot export-name",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Manage exported git-visible names for changes",
    },
    CommandMeta {
        name: "pin",
        canonical: "wot pin",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Pin objects for a goal so garbage collection retains them",
    },
    CommandMeta {
        name: "unpin",
        canonical: "wot unpin",
        aliases: &[],
        category: CommandCategory::SyncAuthOffline,
        audience: CommandAudience::AgentSafe,
        safe_for_agents: true,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Unpin objects for a goal",
    },
    // ── Admin / Owner Only ───────────────────────────────────────────────────
    CommandMeta {
        name: "admin",
        canonical: "wot admin",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Brain-owner and administrator operations (machine, user, purge, kek, flaky, release, git)",
    },
    // ── Setup & Diagnostics ──────────────────────────────────────────────────
    CommandMeta {
        name: "verify",
        canonical: "wot verify",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "--local and --store are agent-safe; --brain requires a human owner session",
        summary: "Verify local or brain object-store integrity",
    },
    CommandMeta {
        name: "watch",
        canonical: "wot watch",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: false,
        supports_dry_run: false,
        agent_restrictions: "Long-lived event stream; prefer bounded commands or --json in agent loops",
        summary: "Watch workspace changes and update prompt status",
    },
    CommandMeta {
        name: "prompt",
        canonical: "wot prompt",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Print compact shell prompt status (<= 5 ms)",
    },
    CommandMeta {
        name: "completions",
        canonical: "wot completions",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: false,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Generate shell completions (bash, zsh, fish, powershell)",
    },
    CommandMeta {
        name: "manpages",
        canonical: "wot manpages",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Generate roff manpages",
    },
    CommandMeta {
        name: "schema",
        canonical: "wot schema",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Emit machine-readable CLI schema and workspace discovery (JSON)",
    },
    CommandMeta {
        name: "guide",
        canonical: "wot guide",
        aliases: &[],
        category: CommandCategory::SetupDiagnostics,
        audience: CommandAudience::Setup,
        safe_for_agents: true,
        mutates_state: false,
        works_in_plain_mode: true,
        requires_brain: false,
        requires_owner_session: false,
        requires_user_session: false,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "",
        summary: "Show onboarding guide for humans and agents",
    },
];

/// Hidden backwards-compatible top-level aliases for `wot admin <subcommand>`.
pub const LEGACY_ADMIN_ALIASES: &[CommandMeta] = &[
    CommandMeta {
        name: "machine",
        canonical: "wot admin machine",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Pair, revoke, or list compute machines",
    },
    CommandMeta {
        name: "user",
        canonical: "wot admin user",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Create, update login key, or disable users",
    },
    CommandMeta {
        name: "purge",
        canonical: "wot admin purge",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Physically purge a blob across brain and workstations",
    },
    CommandMeta {
        name: "kek",
        canonical: "wot admin kek",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: false,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Initialize, rotate, and rewrap external S3 media encryption keyfiles",
    },
    CommandMeta {
        name: "flaky",
        canonical: "wot admin flaky",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Manage quarantined flaky checks",
    },
    CommandMeta {
        name: "release",
        canonical: "wot admin release",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: false,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Manage release branches",
    },
    CommandMeta {
        name: "git",
        canonical: "wot admin git",
        aliases: &[],
        category: CommandCategory::AdminOwner,
        audience: CommandAudience::OwnerOnly,
        safe_for_agents: false,
        mutates_state: true,
        works_in_plain_mode: false,
        requires_brain: true,
        requires_owner_session: true,
        requires_user_session: true,
        supports_json: true,
        supports_dry_run: true,
        agent_restrictions: "Brain owner human session required (WOT_AGENT_TOKEN refused)",
        summary: "Bridge import/export operations with external git remotes",
    },
];

/// Build the grouped `clap` `help_template` string rendered by both `wot -h` and `wot --help`.
#[must_use]
pub fn build_grouped_help_template() -> String {
    let mut out = String::from("{about-with-newline}\n{usage-heading} {usage}\n\n");
    let width = COMMAND_CATALOG
        .iter()
        .map(|m| m.name.len())
        .max()
        .unwrap_or(11);
    let _ = writeln!(
        out,
        "Default (no subcommand):\n  {:<width$}  Show workspace overview (status, conflicts, radar, and stack graph)\n",
        "wot"
    );

    for (idx, &category) in CommandCategory::ALL.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "{}:", category.label());
        for meta in COMMAND_CATALOG.iter().filter(|m| m.category == category) {
            let direct_canonical = format!("wot {}", meta.name);
            let desc = if meta.canonical != direct_canonical {
                format!("{} (alias for '{}')", meta.summary, meta.canonical)
            } else if !meta.aliases.is_empty() {
                format!("{} [alias: {}]", meta.summary, meta.aliases.join(", "))
            } else {
                meta.summary.to_owned()
            };
            let _ = writeln!(out, "  {:<width$}  {desc}", meta.name);
        }
    }

    out.push_str("\nOptions:\n{options}");
    out
}

/// Best-effort workspace detection returned by `wot schema` and `wot guide`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceDiscovery {
    pub detected: bool,
    pub root: Option<String>,
    pub ws_id: Option<String>,
    pub repo_id: Option<String>,
    pub mode: &'static str,
    pub agent_token_present: bool,
}

/// Detect the active Wot workspace and credential mode without failing outside a workspace.
#[must_use]
pub fn detect_workspace_info(ws_override: Option<&str>, plain_flag: bool) -> WorkspaceDiscovery {
    let agent_token_present =
        std::env::var_os("WOT_AGENT_TOKEN").is_some_and(|v| !v.is_empty());
    let cwd = std::env::current_dir().ok();

    let found = if let Some(ws) = ws_override {
        let p = Path::new(ws);
        if p.exists() {
            find_workspace_root(p)
        } else {
            cwd.as_deref().and_then(find_workspace_root)
        }
    } else if let Some(env_ws) = std::env::var_os("WOT_WORKSPACE").filter(|v| !v.is_empty()) {
        find_workspace_root(Path::new(&env_ws))
            .or_else(|| cwd.as_deref().and_then(find_workspace_root))
    } else {
        cwd.as_deref().and_then(find_workspace_root)
    };

    match found {
        Some((root, marker)) => {
            let mode = if plain_flag || marker.mode == WorkspaceMarkerMode::Plain {
                "plain"
            } else {
                match marker.mode {
                    WorkspaceMarkerMode::LocalFull => "local_full",
                    WorkspaceMarkerMode::Sparse => "sparse",
                    WorkspaceMarkerMode::Plain => "plain",
                }
            };
            WorkspaceDiscovery {
                detected: true,
                root: Some(root.to_string_lossy().into_owned()),
                ws_id: Some(marker.ws_id),
                repo_id: Some(marker.repo_id),
                mode,
                agent_token_present,
            }
        }
        None => WorkspaceDiscovery {
            detected: false,
            root: None,
            ws_id: None,
            repo_id: None,
            mode: "none",
            agent_token_present,
        },
    }
}

const fn matches_audience(cmd: &CommandMeta, filter: CommandAudience) -> bool {
    match filter {
        CommandAudience::Everyone => !matches!(cmd.audience, CommandAudience::OwnerOnly),
        CommandAudience::AgentSafe => cmd.safe_for_agents,
        CommandAudience::OwnerOnly => matches!(cmd.audience, CommandAudience::OwnerOnly),
        CommandAudience::Setup => matches!(cmd.audience, CommandAudience::Setup),
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
struct ExitCodeSchema {
    code: u8,
    name: &'static str,
    description: &'static str,
}

fn exit_code_entries() -> [ExitCodeSchema; 6] {
    [
        ExitCodeSchema {
            code: ExitCode::Ok.as_u8(),
            name: "ok",
            description: "Success",
        },
        ExitCodeSchema {
            code: ExitCode::DomainError.as_u8(),
            name: "domain_error",
            description: "Domain or state error (not found, conflict, failed check, missing approval)",
        },
        ExitCodeSchema {
            code: ExitCode::CliSyntax.as_u8(),
            name: "cli_syntax",
            description: "Command-line syntax error or unrecognized subcommand",
        },
        ExitCodeSchema {
            code: ExitCode::PermissionDenied.as_u8(),
            name: "permission_denied",
            description: "Permission, grant, ACL, or user-session requirement denied (including WOT_AGENT_TOKEN on owner actions)",
        },
        ExitCodeSchema {
            code: ExitCode::BudgetOrQuota.as_u8(),
            name: "budget_or_quota",
            description: "Storage budget, disk space, or quota exceeded (ENOSPC / EIO)",
        },
        ExitCodeSchema {
            code: ExitCode::TimeoutOrTransport.as_u8(),
            name: "timeout_or_transport",
            description: "Timeout, brain unreachable, or wire transport error",
        },
    ]
}

/// Build the structured JSON schema emitted by `wot schema`.
#[must_use]
pub fn build_schema_json(
    category: Option<SchemaCategory>,
    audience: Option<CommandAudience>,
    ws_override: Option<&str>,
    plain_flag: bool,
) -> serde_json::Value {
    let workspace = detect_workspace_info(ws_override, plain_flag);
    let categories: Vec<serde_json::Value> = CommandCategory::ALL
        .iter()
        .map(|&cat| {
            let count = COMMAND_CATALOG.iter().filter(|m| m.category == cat).count();
            serde_json::json!({
                "id": cat.id(),
                "title": cat.label(),
                "command_count": count,
            })
        })
        .collect();

    let commands: Vec<&CommandMeta> = COMMAND_CATALOG
        .iter()
        .filter(|m| {
            category.is_none_or(|c| m.category == c)
                && audience.is_none_or(|a| matches_audience(m, a))
        })
        .collect();

    serde_json::json!({
        "schema_version": 1,
        "tool": "wot",
        "version": env!("CARGO_PKG_VERSION"),
        "workspace": workspace,
        "exit_codes": exit_code_entries(),
        "error_format": {
            "parts": ["reason", "context", "next_cmd"],
            "next_cmd_prefix": "Run: ",
        },
        "hci_invariants": {
            "forbidden_git_verbs": ["clone", "add", "checkout", "stash"],
            "conflict_origin_labels": ["your change:", "base:", "incoming:"],
            "colocated_git_dir": false,
        },
        "recommended_agent_loop": [
            "wot schema",
            "wot --json inspect map",
            "wot --json st",
            "wot desc -m \"<summary>\"",
            "wot start -m \"<next summary>\"",
            "wot --json inspect impact",
            "wot --json diff",
            "wot sync",
            "wot --json check",
            "wot submit",
            "wot undo",
        ],
        "default_bare_command": {
            "invocation": "wot",
            "supports_json": true,
            "works_in_plain_mode": true,
            "safe_for_agents": true,
            "summary": "Show workspace overview (status, conflicts, radar, and stack graph)",
        },
        "categories": categories,
        "commands": commands,
        "legacy_admin_aliases": LEGACY_ADMIN_ALIASES,
    })
}

/// Topic filter for `wot schema --api [TOPIC]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum ApiSchemaTopic {
    All,
    Rpc,
    Batch,
    Events,
    Errors,
    Forge,
    Media,
    Auth,
}

/// Emit sliced API schema JSON for web/CLI/agent consumption (`wot_proto` single IR).
#[must_use]
pub fn build_api_schema_json(topic: ApiSchemaTopic) -> serde_json::Value {
    let ir = wot_proto::schema::build_api_schema_ir();
    match topic {
        ApiSchemaTopic::All => wot_proto::schema::generate_json_schema(),
        ApiSchemaTopic::Rpc => serde_json::json!({
            "topic": "rpc",
            "version": ir.schema_version,
            "wireProtocolVersion": ir.wire_protocol_version,
            "ops": ir.ops,
        }),
        ApiSchemaTopic::Batch => {
            let batch_ops: Vec<_> = ir
                .ops
                .iter()
                .filter(|op| op.batch_cost.is_some())
                .collect();
            serde_json::json!({
                "topic": "batch",
                "version": ir.schema_version,
                "maxBatchItems": ir.max_batch_items,
                "maxBatchCost": ir.max_batch_cost,
                "batchOps": batch_ops,
            })
        }
        ApiSchemaTopic::Events => serde_json::json!({
            "topic": "events",
            "version": ir.schema_version,
            "sseEvents": ir.sse_events,
        }),
        ApiSchemaTopic::Errors => serde_json::json!({
            "topic": "errors",
            "version": ir.schema_version,
            "wireErrors": ir.wire_errors,
            "edgeErrors": ir.edge_errors,
            "exitCodes": exit_code_entries(),
        }),
        ApiSchemaTopic::Forge => {
            let ops: Vec<_> = ir
                .ops
                .iter()
                .filter(|op| op.name.starts_with("thread_") || op.name == "comment" || op.name == "comments")
                .collect();
            let events: Vec<_> = ir
                .sse_events
                .iter()
                .filter(|ev| ev.event.starts_with("issue_") || ev.event.starts_with("discussion_") || ev.event == "review_comment")
                .collect();
            serde_json::json!({
                "topic": "forge",
                "version": ir.schema_version,
                "ops": ops,
                "sseEvents": events,
            })
        }
        ApiSchemaTopic::Media => {
            let ops: Vec<_> = ir
                .ops
                .iter()
                .filter(|op| op.name.starts_with("attachment_") || op.name == "stream_blob")
                .collect();
            let events: Vec<_> = ir
                .sse_events
                .iter()
                .filter(|ev| ev.event == "attachment_purged" || ev.event == "purge_epoch_advanced")
                .collect();
            serde_json::json!({
                "topic": "media",
                "version": ir.schema_version,
                "ops": ops,
                "sseEvents": events,
            })
        }
        ApiSchemaTopic::Auth => {
            let ops: Vec<_> = ir
                .ops
                .iter()
                .filter(|op| op.name.contains("auth") || op.name.contains("login") || op.name.contains("session"))
                .collect();
            serde_json::json!({
                "topic": "auth",
                "version": ir.schema_version,
                "ops": ops,
                "requiresHumanStepupCodes": ["hardware_key_required", "user_session_required"],
            })
        }
    }
}

/// Topic selector for `wot guide --topic <TOPIC>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum GuideTopic {
    All,
    Quickstart,
    FromGit,
    Recipes,
    Agent,
    Code,
    Conflicts,
    Stacks,
    Admin,
}

impl GuideTopic {
    const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Quickstart => "quickstart",
            Self::FromGit => "from-git",
            Self::Recipes => "recipes",
            Self::Agent => "agent",
            Self::Code => "code",
            Self::Conflicts => "conflicts",
            Self::Stacks => "stacks",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct GuideSection {
    id: &'static str,
    title: &'static str,
    lines: Vec<&'static str>,
}

fn guide_sections(topic: GuideTopic) -> Vec<GuideSection> {
    let all = [
        GuideSection {
            id: "quickstart",
            title: "Quickstart (Your First 10 Minutes with Wot)",
            lines: vec![
                "Three core ideas: (1) zero .git folder and zero staging area — your working folder IS the active change `@`; (2) changes carry short `k..z` IDs (like `kmqw`) and stack without branch clutter; (3) every edit/rewrite goes in an undo journal so experimentation is always reversible.",
                "Try locally right now (no server needed): `wot open --plain my-repo && cd my-repo`, edit a file, then run `wot st` and `wot desc -m \"feat: initial logic\"`.",
                "Stack another change on top: `wot start -m \"test: cover initial logic\"`, edit tests, then view everything with `wot` or `wot graph` (`wot log`) and `wot diff --stat`.",
                "Made a mistake? Preview and rewind with `wot undo --dry-run`, `wot undo`, `wot redo`, `wot history --restore <op_id>`, or `wot recover --list`.",
                "When using a team brain (`wotd`): sign in with `wot auth login`, open a repo via `wot open <repo> [--local-full | --sparse --paths <dir>]`, sync via `wot sync`, check via `wot check`, and land via `wot submit --stack`.",
            ],
        },
        GuideSection {
            id: "from-git",
            title: "Coming from Git (Rosetta Stone)",
            lines: vec![
                "`git init` -> `wot open --plain <repo> [dir]` | `git clone` -> `wot open <repo> [dir]` (zero `.git` folder; workspace marker is `.wot-ws/workspace.toml`).",
                "`git add` + `git status` -> no staging index at all; `wot st` snapshots edits directly into `@`, respects `.gitignore` and `.wotignore` (`!negation`), and skips `[workspace].scratch_paths` in `.wot/config.toml`.",
                "`git commit -m` / `--amend` -> edits go automatically into `@`; label it anytime with `wot desc -m \"...\"` and begin the next change with `wot start -m \"...\"`.",
                "`git branch` / `git checkout` -> use anonymous stacked changes (`wot start`) and `wot switch <rev>` instead of naming throwaway branches.",
                "`git stash` -> just run `wot start` for a clean change (switch back later with `wot switch`), or save a named snapshot without moving `@` via `wot checkpoint create <name>`.",
                "`git rebase -i` / `cherry-pick` -> `wot split` (break a change apart), `wot fold` (squash `@` into `@-`), and `wot move <rev> --onto <dst>` (reparent any change or stack).",
                "`git reflog` / `reset` / `fsck` -> `wot undo`, `wot history`, `wot recover <rev>`, and `wot verify --local`; `git grep` -> `wot search <pattern>`.",
                "Moving a Git repo or running `git`-expecting build scripts: import via `wot admin git import <repo> <url>` (or `wot-git import`), export with `wot admin git export`, and put `wot-git-shim` on PATH as `git`.",
            ],
        },
        GuideSection {
            id: "recipes",
            title: "Everyday Recipes (How Do I...?)",
            lines: vec![
                "Mixed two unrelated edits in `@`? Launch `wot split -i` (interactive hunk picker) or move specific paths into a parent change with `wot split path/a.rs -m \"feat: first change\" --second-message \"feat: second change\"` (preview first with `--dry-run`).",
                "Forgot a fix in an earlier change in the stack? Either `wot switch <id>` and edit directly, or edit on `@` and squash upward with `wot fold --from @ --into <id>`.",
                "Want to test a risky refactor safely? Save a snapshot via `wot checkpoint create try-idea`, test freely, and restore files anytime via `wot checkpoint restore try-idea` without rewriting history.",
                "Need to rewind 2 steps or pull back a dropped draft? Run `wot history` then `wot history --restore <op_id>`, or `wot recover --list` then `wot recover <rev> --dry-run`.",
                "Sharing work offline without a central brain? Pack a stack via `wot bundle create \"stack(@)\" -o feature.wotbundle` and unpack elsewhere with `wot bundle import feature.wotbundle` (`--allow-unrelated` across repos).",
            ],
        },
        GuideSection {
            id: "agent",
            title: "AI Agent Workflow, Exit Codes & wot-git-shim",
            lines: vec![
                "Discover safe commands and workspace state: `wot schema --audience agent-safe`.",
                "Recommended loop: `wot schema` -> `wot --json inspect map` -> `wot --json st` -> `wot desc -m \"<summary>\"` (on empty `@`) or `wot start -m \"<summary>\"` -> `wot --json inspect impact` -> `wot --json diff` -> `wot sync` -> `wot --json check` -> `wot submit` -> `wot undo`.",
                "Exit codes: 0=ok, 1=domain_error, 2=cli_syntax, 3=permission_denied, 4=budget_or_quota, 5=timeout_or_transport.",
                "Errors always use 3 parts: plain-English reason, indented context lines, and `Run: <exact next command>`.",
                "Session credentials: `wot auth status` works for agents; `wot auth login`, `wot auth logout`, `wot auth web`, `wot approve`, `wot token`, `wot verify --brain`, and `wot admin ...` (including `wot admin kek`) refuse `WOT_AGENT_TOKEN` (exit 3).",
                "wot-git-shim: inside a Wot workspace, read-only git queries (`rev-parse`, `branch --show-current`, `symbolic-ref HEAD`, `rev-list --count HEAD`, `tag --contains`, `tag --points-at`, `status --porcelain`, `log -n 1`, `describe --always`, `show`, `ls-files`, `diff`) succeed while mutating git commands fail (exit 1); real git only runs under verified `$TMPDIR` paths with `GIT_*` stripped.",
            ],
        },
        GuideSection {
            id: "code",
            title: "Code Search, Symbols, Architecture Map & Impact Analysis",
            lines: vec![
                "Orient quickly on packages, directories, hubs, owners, and checks: `wot inspect map [--detail brief|standard|full] [--compare <revset>] [--depth 1..=6]` (alias: `wot inspect --map`).",
                "Fast ACL-visible code search with live `@` overlay: `wot search <pattern> [-F|--fixed-strings] [-p <glob>] [--limit <N>] [--cursor <C>] [-r <revset>]` (exits 0 when no matches are found).",
                "Query structural or compiler-exact `.scip` symbols: `wot symbols [query] [--prefix] [--kind <kind>] [--role <def|ref|all>] [-p <glob>] [-r <revset>]`, or ingest SCIP data via `wot symbols ingest <file.scip>` (`--ingest <file.scip>`).",
                "Check blast radius or shortest paths before editing: `wot inspect impact [-s <sym>] [-p <path>] [--from <target> --to <target>] [--direction callers|callees|both] [--depth 1..=6]` (alias: `wot inspect --impact`), and inspect line attribution with `wot blame <path>`.",
                "Preview affected packages and ratified checks locally without running builds: `wot check --affected --dry-run` (works in `--plain` and connected modes).",
                "JSON field projection (`--fields hits.path,hits.line_no`) preserves `truncated`, `truncation_reason`, `next_cursor`, and `coverage` unless `--raw-fields` is set; unknown keys fail with exit 2 (`Run: wot schema --json`).",
            ],
        },
        GuideSection {
            id: "conflicts",
            title: "Conflict Resolution (Origin Labels)",
            lines: vec![
                "Conflicts are non-blocking: Wot never aborts mid-rebase or traps you in a detached state; it writes `your change:` / `base:` / `incoming:` markers (plus `.wot-conflict.<name>` sidecars) and keeps working normally.",
                "Interactive resolution: `wot resolve` (opens the 3-pane / unified TUI or configured `[ui].merge_tool`).",
                "Non-interactive resolution: `wot resolve <path> --keep-mine`, `--keep-incoming`, `--keep-base`, or `--file <resolved_path>`.",
                "Recovery: `wot undo` restores the prior workspace state and working-copy tree; `wot recover <rev>` restores superseded or dropped local revisions; `wot checkpoint create/restore` manages named snapshots without altering `@`.",
            ],
        },
        GuideSection {
            id: "stacks",
            title: "Stacks, k..z Change IDs & Offline Bundles",
            lines: vec![
                "Every change has a stable UUID and short `k..z` prefix (shown beside commits); `@` denotes the active change and `@-` denotes its parent.",
                "Inspect and reshape stacks: `wot graph` (`wot log`), `wot start`, `wot switch <rev>`, `wot split`, `wot fold`, `wot move <rev> --onto <dst>`, `wot drop <rev>`.",
                "Revsets work anywhere `-r` / `<revset>` is accepted: `@`, `@-`, `main@tip`, `main@12`, `kmqw`, `x..y`, `mine()`, `stack(@)`, `conflicts()`, or a bare path like `src/lib.rs`.",
                "Preview stack and undo rewrites safely with `--dry-run` on `undo`, `redo`, `recover`, `split`, `fold`, `move`, `drop`, and `sync`.",
                "Share stacks offline without a brain: `wot bundle create <revset> -o stack.wotbundle` and `wot bundle import stack.wotbundle`.",
            ],
        },
        GuideSection {
            id: "admin",
            title: "Admin / Brain-Owner Only Commands (`wot admin`)",
            lines: vec![
                "Canonical namespace: `wot admin <subcommand>` (hidden legacy top-level `machine`, `user`, `purge`, `kek`, `flaky`, `release`, `git` remain callable aliases).",
                "Subcommands: `wot admin machine`, `wot admin user`, `wot admin purge`, `wot admin kek`, `wot admin flaky`, `wot admin release`, `wot admin git`.",
                "Owner commands (plus `wot token create` and `wot verify --brain`) require a human user session without `WOT_AGENT_TOKEN`.",
                "Safe diagnostic alternative for agents and developers: `wot verify --local` (or `--store <PATH>`).",
            ],
        },
    ];

    all.into_iter()
        .filter(|s| match topic {
            GuideTopic::All => true,
            GuideTopic::Quickstart => s.id == "quickstart",
            GuideTopic::FromGit => s.id == "from-git",
            GuideTopic::Recipes => s.id == "recipes",
            GuideTopic::Agent => s.id == "agent",
            GuideTopic::Code => s.id == "code",
            GuideTopic::Conflicts => s.id == "conflicts",
            GuideTopic::Stacks => s.id == "stacks",
            GuideTopic::Admin => s.id == "admin",
        })
        .collect()
}

/// Render the onboarding guide in plain text or structured JSON (`json_out == true`).
#[must_use]
pub fn render_guide(
    topic: GuideTopic,
    json_out: bool,
    ws_override: Option<&str>,
    plain_flag: bool,
) -> String {
    let workspace = detect_workspace_info(ws_override, plain_flag);
    let sections = guide_sections(topic);

    if json_out {
        let safe_commands: Vec<&'static str> = COMMAND_CATALOG
            .iter()
            .filter(|m| m.safe_for_agents)
            .map(|m| m.name)
            .collect();
        let restricted_commands: Vec<&'static str> = COMMAND_CATALOG
            .iter()
            .filter(|m| !m.safe_for_agents)
            .map(|m| m.name)
            .collect();
        let payload = serde_json::json!({
            "tool": "wot",
            "version": env!("CARGO_PKG_VERSION"),
            "topic": topic.as_str(),
            "workspace": workspace,
            "exit_codes": exit_code_entries(),
            "conflict_origin_labels": ["your change:", "base:", "incoming:"],
            "safe_commands": safe_commands,
            "restricted_commands": restricted_commands,
            "git_shim": {
                "read_only_workspace_queries": [
                    "rev-parse",
                    "branch --show-current",
                    "symbolic-ref HEAD",
                    "rev-list --count HEAD",
                    "tag --contains",
                    "tag --points-at",
                    "status --porcelain",
                    "log -n 1",
                    "describe --always",
                    "show",
                    "ls-files",
                    "diff"
                ],
                "scratch_paths_config": "[workspace].scratch_paths in .wot/config.toml",
                "mutating_verbs_refused": true,
                "real_git_tmpdir_only": true
            },
            "sections": sections,
        });
        return serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
    }

    let mut out = String::new();
    let _ = writeln!(out, "Wot Onboarding Guide (topic: {})", topic.as_str());
    if workspace.detected {
        let _ = writeln!(
            out,
            "Workspace: detected (repo={}, ws={}, mode={}, root={}, agent_token={})",
            workspace.repo_id.as_deref().unwrap_or("unknown"),
            workspace.ws_id.as_deref().unwrap_or("unknown"),
            workspace.mode,
            workspace.root.as_deref().unwrap_or(""),
            workspace.agent_token_present
        );
    } else {
        let _ = writeln!(
            out,
            "Workspace: none detected in current directory (mode=none, agent_token={})",
            workspace.agent_token_present
        );
    }

    for sec in sections {
        let _ = writeln!(out, "\n## {}", sec.title);
        for line in sec.lines {
            let _ = writeln!(out, "  - {line}");
        }
    }

    let _ = writeln!(
        out,
        "\nTip: run `wot guide --topic <quickstart|from-git|recipes|stacks|conflicts|code|agent|admin>` for a focused guide, or browse https://p-j-r.github.io/wot/"
    );

    out.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use wot_workstation::WorkstationConfig;

    use super::*;
    use crate::commands::{Cli, cli_command};
    use clap::CommandFactory;

    fn assert_no_forbidden_terms(text: &str, label: &str) {
        let lower = text.to_ascii_lowercase();
        for tok in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            assert!(
                tok != "ours" && tok != "theirs",
                "{label} contains forbidden word '{tok}':\n{text}"
            );
        }
        assert!(
            !lower.contains("ours") && !lower.contains("theirs"),
            "{label} contains forbidden substring 'ours'/'theirs':\n{text}"
        );
    }

    #[test]
    fn command_catalog_matches_visible_clap_subcommands_1_to_1() {
        let cmd = Cli::command();
        let clap_names: BTreeSet<String> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name().to_owned())
            .collect();

        let mut catalog_names = BTreeSet::new();
        for meta in COMMAND_CATALOG {
            assert!(
                catalog_names.insert(meta.name.to_owned()),
                "duplicate COMMAND_CATALOG entry: {}",
                meta.name
            );
        }

        assert_eq!(
            clap_names, catalog_names,
            "COMMAND_CATALOG must match visible Cli::command() subcommands 1-to-1"
        );
        assert_eq!(
            COMMAND_CATALOG.len(),
            48,
            "visible command count must stay tightly bounded (48)"
        );
        assert_eq!(LEGACY_ADMIN_ALIASES.len(), 7);
        assert!(
            LEGACY_ADMIN_ALIASES
                .iter()
                .all(|m| m.canonical.starts_with("wot admin "))
        );
    }

    #[test]
    fn grouped_help_matches_short_and_long_byte_for_byte() {
        let short_err = cli_command()
            .try_get_matches_from(["wot", "-h"])
            .expect_err("-h triggers DisplayHelp");
        let long_err = cli_command()
            .try_get_matches_from(["wot", "--help"])
            .expect_err("--help triggers DisplayHelp");
        assert_eq!(short_err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert_eq!(long_err.kind(), clap::error::ErrorKind::DisplayHelp);

        let short_help = short_err.render().to_string();
        let long_help = long_err.render().to_string();
        assert_eq!(
            short_help, long_help,
            "wot -h and wot --help must produce byte-for-byte identical output"
        );
        for cat in CommandCategory::ALL {
            assert!(
                short_help.contains(cat.label()),
                "grouped help missing category heading '{}'",
                cat.label()
            );
        }
        assert!(short_help.contains("[alias: log]"));
        assert!(short_help.contains("Default (no subcommand):"));
        assert!(!short_help.contains("(alias for 'wot admin machine')"));

        let cmd = Cli::command();
        for sub_cmd in cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
        {
            let sub = sub_cmd.get_name();
            let s_err = cli_command()
                .try_get_matches_from(["wot", sub, "-h"])
                .expect_err("subcommand -h triggers DisplayHelp");
            let l_err = cli_command()
                .try_get_matches_from(["wot", sub, "--help"])
                .expect_err("subcommand --help triggers DisplayHelp");
            assert_eq!(
                s_err.render().to_string(),
                l_err.render().to_string(),
                "wot {sub} -h and wot {sub} --help must be byte-for-byte identical"
            );
            assert_no_forbidden_terms(&s_err.render().to_string(), &format!("wot {sub} --help"));
        }
    }

    #[test]
    fn zero_forbidden_terms_in_help_schema_and_guides() {
        let mut cmd = cli_command();
        let help = cmd.render_help().to_string();
        assert_no_forbidden_terms(&help, "wot --help");

        let help_lower = help.to_ascii_lowercase();
        for verb in ["\n  clone ", "\n  add ", "\n  checkout ", "\n  stash "] {
            assert!(
                !help_lower.contains(verb),
                "forbidden git verb '{verb}' found in grouped help:\n{help}"
            );
        }

        let schema_all = serde_json::to_string_pretty(&build_schema_json(None, None, None, false))
            .expect("serialize schema");
        assert_no_forbidden_terms(&schema_all, "wot schema");

        for cat in CommandCategory::ALL {
            let filtered = serde_json::to_string_pretty(&build_schema_json(
                Some(cat),
                None,
                None,
                false,
            ))
            .expect("serialize category schema");
            assert_no_forbidden_terms(&filtered, "wot schema --category");
        }

        for aud in [
            CommandAudience::Everyone,
            CommandAudience::AgentSafe,
            CommandAudience::OwnerOnly,
            CommandAudience::Setup,
        ] {
            let filtered = serde_json::to_string_pretty(&build_schema_json(
                None,
                Some(aud),
                None,
                false,
            ))
            .expect("serialize audience schema");
            assert_no_forbidden_terms(&filtered, "wot schema --audience");
        }

        for topic in [
            GuideTopic::All,
            GuideTopic::Quickstart,
            GuideTopic::FromGit,
            GuideTopic::Recipes,
            GuideTopic::Agent,
            GuideTopic::Code,
            GuideTopic::Conflicts,
            GuideTopic::Stacks,
            GuideTopic::Admin,
        ] {
            let text = render_guide(topic, false, None, false);
            assert_no_forbidden_terms(&text, "wot guide text");
            let json = render_guide(topic, true, None, false);
            assert_no_forbidden_terms(&json, "wot guide json");
        }
    }

    #[test]
    fn guide_covers_from_git_and_recipes_topics() {
        let from_git_txt = render_guide(GuideTopic::FromGit, false, None, false);
        assert!(from_git_txt.contains("Coming from Git"));
        assert!(from_git_txt.contains("wot open --plain"));
        assert!(from_git_txt.contains("https://p-j-r.github.io/wot/"));

        let from_git_json: serde_json::Value =
            serde_json::from_str(&render_guide(GuideTopic::FromGit, true, None, false))
                .expect("from-git guide json");
        assert_eq!(from_git_json["topic"], "from-git");
        let fg_secs = from_git_json["sections"].as_array().unwrap();
        assert_eq!(fg_secs.len(), 1);
        assert_eq!(fg_secs[0]["id"], "from-git");

        let recipes_txt = render_guide(GuideTopic::Recipes, false, None, false);
        assert!(recipes_txt.contains("Everyday Recipes"));
        assert!(recipes_txt.contains("wot split -i"));

        let recipes_json: serde_json::Value =
            serde_json::from_str(&render_guide(GuideTopic::Recipes, true, None, false))
                .expect("recipes guide json");
        assert_eq!(recipes_json["topic"], "recipes");
        let rec_secs = recipes_json["sections"].as_array().unwrap();
        assert_eq!(rec_secs.len(), 1);
        assert_eq!(rec_secs[0]["id"], "recipes");
    }

    #[test]
    fn workstation_toml_example_parses_via_workstation_config() {
        let raw = include_str!("../../../config/workstation.toml.example");
        let cfg = WorkstationConfig::from_toml_str(raw)
            .expect("config/workstation.toml.example must parse via WorkstationConfig::from_toml_str");
        assert_eq!(cfg.user.user_id, "alice");
        assert_eq!(cfg.user.name, "Alice Author");
        assert_eq!(cfg.user.email, "alice@example.com");
        assert_eq!(cfg.user.login_key_path, "~/.ssh/id_ed25519");
        assert!(cfg.workstation.change_notify_hint);
        assert_eq!(cfg.ui.merge_tool, "builtin_tui");
        assert_eq!(cfg.ui.short_change_prefix_min, 4);
    }
}
