//! Viewpoint-neutral `ConflictObject` origin label formatting, jj-style conflict markers,
//! `.wot-conflict.<name>` sidecars, marker detection, and conflict resolution (§4.2, §8.1, §8.3, §22.2).

use std::collections::BTreeSet;

use wot_model::{
    ChangeId, ConflictObject, ConflictRole, ConflictSide, EntryId, EntryKind,
    MIN_DISPLAY_PREFIX_LEN, OpenChangeIndex, TreeEntry, TreeObject, WotObject,
};
use wot_proto::{ConflictChoice as WireConflictChoice, ObjectId};
use wot_store::StoreBackend;

use crate::three_way::{
    MergeError, MergeHunk, TextMergeOutcome, compute_entry_size, is_binary_bytes, load_conflict,
    load_tree, read_blob_bytes, three_way_merge_text, tree_total_size, write_blob_bytes,
};

/// Sidecar filename prefix for conflicts that cannot be represented inline (`§8.1`).
pub const CONFLICT_SIDECAR_PREFIX: &[u8] = b".wot-conflict.";

/// Principal category viewing a conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViewerKind {
    /// Interactive user workstation or CLI session.
    User,
    /// Delegated agent session.
    Agent,
}

/// Dynamic viewer context used to render viewpoint-neutral `ConflictObject` labels (§4.2, §8.1).
#[derive(Debug, Clone)]
pub struct ViewerContext<'a> {
    /// Change currently checked out or owned by the viewer (if any).
    pub viewer_change_id: Option<ChangeId>,
    /// Whether the viewer is a user or an agent session.
    pub viewer_kind: ViewerKind,
    /// Optional open-change index to compute shortest unique `k..z` prefixes (`>= 4` chars).
    pub open_changes: Option<&'a OpenChangeIndex>,
    /// Optional set of change IDs known to be authored via an agent session.
    pub agent_authored_changes: Option<&'a BTreeSet<ChangeId>>,
}

impl<'a> ViewerContext<'a> {
    /// Convenience constructor for a user viewing `viewer_change_id`.
    #[must_use]
    pub const fn for_user(viewer_change_id: Option<ChangeId>) -> Self {
        Self {
            viewer_change_id,
            viewer_kind: ViewerKind::User,
            open_changes: None,
            agent_authored_changes: None,
        }
    }

    /// Convenience constructor for an agent viewing `viewer_change_id`.
    #[must_use]
    pub const fn for_agent(viewer_change_id: Option<ChangeId>) -> Self {
        Self {
            viewer_change_id,
            viewer_kind: ViewerKind::Agent,
            open_changes: None,
            agent_authored_changes: None,
        }
    }

    /// Attach an `OpenChangeIndex` for shortest-unique `k..z` prefix rendering.
    #[must_use]
    pub const fn with_open_changes(mut self, open_changes: &'a OpenChangeIndex) -> Self {
        self.open_changes = Some(open_changes);
        self
    }

    /// Attach a set of agent-authored `ChangeId`s.
    #[must_use]
    pub const fn with_agent_changes(mut self, agent_changes: &'a BTreeSet<ChangeId>) -> Self {
        self.agent_authored_changes = Some(agent_changes);
        self
    }

    fn format_change_id(&self, cid: ChangeId) -> String {
        match self.open_changes {
            Some(idx) => idx.display_prefix(cid),
            None => {
                let full = cid.to_k_to_z();
                full[..MIN_DISPLAY_PREFIX_LEN].to_owned()
            }
        }
    }
}

fn sanitize_marker_label(label: &str) -> String {
    label
        .chars()
        .map(|c| match c {
            '\r' | '\n' => ' ',
            other => other,
        })
        .collect()
}

fn format_short_entry_id(id: &EntryId) -> String {
    match id {
        EntryId::Wot(oid) => {
            let hex = oid.to_hex();
            format!("rev:{}", &hex[..12])
        }
        EntryId::GitOid(git) => {
            let mut s = String::with_capacity(20);
            for b in &git[..6] {
                use std::fmt::Write as _;
                let _ = write!(&mut s, "{b:02x}");
            }
            format!("gitlink:{s}")
        }
        EntryId::GitSha256(git) => {
            let mut s = String::with_capacity(20);
            for b in &git[..6] {
                use std::fmt::Write as _;
                let _ = write!(&mut s, "{b:02x}");
            }
            format!("gitlink:{s}")
        }
    }
}

/// Format a dynamic origin label for one `ConflictSide` from the viewer's perspective (§4.2, §8.1).
///
/// Produces labels such as:
/// - `"your change: kmqw"` (user viewing their own change)
/// - `"agent: kmqw"` (agent viewer, or user viewing an agent's / another change)
/// - `"base: main@4812"` (or `"base: <k..z>"` / `"base: rev:<hex>"`)
/// - `"incoming: main@4815"` (or `"incoming: <k..z>"` / `"incoming: rev:<hex>"`)
#[must_use]
pub fn format_conflict_side_label(side: &ConflictSide, ctx: &ViewerContext<'_>) -> String {
    let raw = match side.role {
        ConflictRole::Base => {
            if let Some(seq) = side.main_seq {
                format!("base: main@{seq}")
            } else if let Some(cid) = side.change_id {
                format!("base: {}", ctx.format_change_id(cid))
            } else {
                format!("base: {}", format_short_entry_id(&side.id))
            }
        }
        ConflictRole::RebasedChange => {
            if let Some(cid) = side.change_id {
                let kz = ctx.format_change_id(cid);
                let is_agent_change = ctx
                    .agent_authored_changes
                    .is_some_and(|set| set.contains(&cid));
                if is_agent_change || ctx.viewer_kind == ViewerKind::Agent {
                    format!("agent: {kz}")
                } else if ctx.viewer_change_id == Some(cid) {
                    format!("your change: {kz}")
                } else {
                    format!("change: {kz}")
                }
            } else if let Some(seq) = side.main_seq {
                format!("rebased: main@{seq}")
            } else if ctx.viewer_kind == ViewerKind::Agent {
                format!("agent: {}", format_short_entry_id(&side.id))
            } else {
                format!("your change: {}", format_short_entry_id(&side.id))
            }
        }
        ConflictRole::OntoTarget => {
            if let Some(seq) = side.main_seq {
                format!("incoming: main@{seq}")
            } else if let Some(cid) = side.change_id {
                let kz = ctx.format_change_id(cid);
                format!("incoming: {kz}")
            } else {
                format!("incoming: {}", format_short_entry_id(&side.id))
            }
        }
    };
    sanitize_marker_label(&raw)
}

/// Build the `.wot-conflict.<name>` sidecar filename for a conflicted directory entry (§8.1).
#[must_use]
pub fn conflict_sidecar_filename(entry_name: &[u8]) -> Vec<u8> {
    let basename = match entry_name.iter().rposition(|&b| b == b'/') {
        Some(pos) => &entry_name[pos + 1..],
        None => entry_name,
    };
    let mut out = Vec::with_capacity(CONFLICT_SIDECAR_PREFIX.len() + basename.len());
    out.extend_from_slice(CONFLICT_SIDECAR_PREFIX);
    out.extend_from_slice(basename);
    out
}

/// Reason a conflict was emitted as a `.wot-conflict.<name>` sidecar rather than inline markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidecarConflictKind {
    /// One or more sides contain binary bytes (`0x00`).
    Binary,
    /// One or more sides are symlinks (`EntryKind::Symlink`).
    Symlink,
    /// Sides disagree on file executable mode (`File` vs `Exec`) without a common resolution.
    Mode,
    /// One side is a directory (`EntryKind::Tree`) while another is a non-directory entry.
    FileVsDirectory,
    /// One or more sides are git submodule links (`EntryKind::Gitlink`).
    Gitlink,
    /// One side modified the entry while another side deleted it (`adds.len() < 2`).
    ModifyDelete,
}

impl SidecarConflictKind {
    /// Canonical lowercase description for sidecar headers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Symlink => "symlink",
            Self::Mode => "mode",
            Self::FileVsDirectory => "file_vs_directory",
            Self::Gitlink => "gitlink",
            Self::ModifyDelete => "modify_delete",
        }
    }
}

/// Rendered representation of a `ConflictObject` for a workspace checkout (§8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedConflict {
    /// Inline jj-style conflict markers written directly into `<path>`.
    InlineMarkers {
        /// File bytes containing origin-labelled conflict markers.
        content: Vec<u8>,
        /// Whether the materialized file should carry the executable bit.
        executable: bool,
    },
    /// Structural, mode, symlink, modify/delete, or binary conflict rendered into
    /// `.wot-conflict.<name>` beside `<path>`.
    Sidecar {
        /// Why inline text markers were not applicable.
        kind: SidecarConflictKind,
        /// Basename `.wot-conflict.<name>` to place in the parent directory.
        sidecar_name: Vec<u8>,
        /// Human- and agent-readable origin-labelled conflict description.
        sidecar_bytes: Vec<u8>,
    },
}

fn entry_kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Exec => "exec",
        EntryKind::Symlink => "symlink",
        EntryKind::Tree => "directory",
        EntryKind::Gitlink => "gitlink",
        EntryKind::Conflict => "conflict",
    }
}

fn ensure_trailing_newline(buf: &mut Vec<u8>) {
    if !buf.is_empty() && !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
}

fn write_marker_line(buf: &mut Vec<u8>, ch: u8, label: Option<&str>) {
    ensure_trailing_newline(buf);
    buf.extend_from_slice(&[ch; 7]);
    if let Some(lbl) = label {
        buf.push(b' ');
        buf.extend_from_slice(lbl.as_bytes());
    }
    buf.push(b'\n');
}

/// Render a `ConflictObject` dynamically for `ctx`, producing either jj-style inline conflict
/// markers or a `.wot-conflict.<name>` sidecar payload (§4.2, §8.1).
pub fn render_conflict(
    store: &dyn StoreBackend,
    repo_path: &[u8],
    conflict: &ConflictObject,
    ctx: &ViewerContext<'_>,
) -> Result<RenderedConflict, MergeError> {
    if let Some(sidecar_kind) = classify_non_inline_conflict(conflict) {
        return render_sidecar(store, repo_path, conflict, sidecar_kind, ctx);
    }

    // All sides are `File` or `Exec`, `adds.len() >= 2`, and all `adds` share the same mode
    // (or resolve cleanly against `removes[0]`).
    let executable = determine_inline_exec_bit(conflict);
    let Some(exec_flag) = executable else {
        return render_sidecar(store, repo_path, conflict, SidecarConflictKind::Mode, ctx);
    };

    // Load all `removes` and `adds` blobs and check for binary (`0x00`) bytes.
    let mut remove_blobs = Vec::with_capacity(conflict.removes.len());
    for side in &conflict.removes {
        let EntryId::Wot(bid) = side.id else {
            return render_sidecar(
                store,
                repo_path,
                conflict,
                SidecarConflictKind::Gitlink,
                ctx,
            );
        };
        let bytes = read_blob_bytes(store, &bid)?;
        if is_binary_bytes(&bytes) {
            return render_sidecar(store, repo_path, conflict, SidecarConflictKind::Binary, ctx);
        }
        remove_blobs.push((side, bytes));
    }

    let mut add_blobs = Vec::with_capacity(conflict.adds.len());
    for side in &conflict.adds {
        let EntryId::Wot(bid) = side.id else {
            return render_sidecar(
                store,
                repo_path,
                conflict,
                SidecarConflictKind::Gitlink,
                ctx,
            );
        };
        let bytes = read_blob_bytes(store, &bid)?;
        if is_binary_bytes(&bytes) {
            return render_sidecar(store, repo_path, conflict, SidecarConflictKind::Binary, ctx);
        }
        add_blobs.push((side, bytes));
    }

    // Standard 2-way conflict with 0 or 1 base: render minimal hunk-level jj-style markers!
    if add_blobs.len() == 2 && remove_blobs.len() <= 1 {
        // Order `RebasedChange` first and `OntoTarget` second (`ConflictSide` sort order already
        // places `RebasedChange (1)` before `OntoTarget (2)`).
        let (side_first, bytes_first) = &add_blobs[0];
        let (side_second, bytes_second) = &add_blobs[1];
        let label_first = format_conflict_side_label(side_first, ctx);
        let label_second = format_conflict_side_label(side_second, ctx);
        let base_opt = remove_blobs.first();
        let base_slice: &[u8] = base_opt.map_or(&[], |(_, b)| b.as_slice());

        let mut content = Vec::new();
        match three_way_merge_text(base_slice, bytes_first, bytes_second) {
            TextMergeOutcome::Clean(clean) => {
                // Even if lines happened to merge cleanly when re-evaluated, wrap as a single
                // conflict block if the caller explicitly asked to render a stored ConflictObject
                // whose content differed (or emit the hunk conflict if present).
                let _ = clean;
                write_marker_line(&mut content, b'<', Some(&label_first));
                content.extend_from_slice(bytes_first);
                ensure_trailing_newline(&mut content);
                if let Some((base_side, base_bytes)) = base_opt {
                    let label_base = format_conflict_side_label(base_side, ctx);
                    write_marker_line(&mut content, b'|', Some(&label_base));
                    content.extend_from_slice(base_bytes);
                    ensure_trailing_newline(&mut content);
                }
                write_marker_line(&mut content, b'=', None);
                content.extend_from_slice(bytes_second);
                ensure_trailing_newline(&mut content);
                write_marker_line(&mut content, b'>', Some(&label_second));
            }
            TextMergeOutcome::Conflicted { hunks } => {
                for hunk in hunks {
                    match hunk {
                        MergeHunk::Clean(bytes) => content.extend_from_slice(&bytes),
                        MergeHunk::Conflict {
                            base,
                            rebased,
                            onto,
                        } => {
                            write_marker_line(&mut content, b'<', Some(&label_first));
                            content.extend_from_slice(&rebased);
                            ensure_trailing_newline(&mut content);
                            if let Some((base_side, _)) = base_opt {
                                let label_base = format_conflict_side_label(base_side, ctx);
                                write_marker_line(&mut content, b'|', Some(&label_base));
                                content.extend_from_slice(&base);
                                ensure_trailing_newline(&mut content);
                            }
                            write_marker_line(&mut content, b'=', None);
                            content.extend_from_slice(&onto);
                            ensure_trailing_newline(&mut content);
                            write_marker_line(&mut content, b'>', Some(&label_second));
                        }
                    }
                }
            }
        }

        return Ok(RenderedConflict::InlineMarkers {
            content,
            executable: exec_flag,
        });
    }

    // Multi-sided (`> 2` adds or `> 1` removes) text conflict block.
    let mut content = Vec::new();
    let (first_side, first_bytes) = &add_blobs[0];
    write_marker_line(
        &mut content,
        b'<',
        Some(&format_conflict_side_label(first_side, ctx)),
    );
    content.extend_from_slice(first_bytes);
    ensure_trailing_newline(&mut content);

    for (base_side, base_bytes) in &remove_blobs {
        write_marker_line(
            &mut content,
            b'|',
            Some(&format_conflict_side_label(base_side, ctx)),
        );
        content.extend_from_slice(base_bytes);
        ensure_trailing_newline(&mut content);
    }

    for (mid_side, mid_bytes) in &add_blobs[1..add_blobs.len() - 1] {
        write_marker_line(
            &mut content,
            b'+',
            Some(&format_conflict_side_label(mid_side, ctx)),
        );
        content.extend_from_slice(mid_bytes);
        ensure_trailing_newline(&mut content);
    }

    let (last_side, last_bytes) = add_blobs.last().expect("adds.len() >= 2");
    write_marker_line(&mut content, b'=', None);
    content.extend_from_slice(last_bytes);
    ensure_trailing_newline(&mut content);
    write_marker_line(
        &mut content,
        b'>',
        Some(&format_conflict_side_label(last_side, ctx)),
    );

    Ok(RenderedConflict::InlineMarkers {
        content,
        executable: exec_flag,
    })
}

fn classify_non_inline_conflict(conflict: &ConflictObject) -> Option<SidecarConflictKind> {
    let all_sides = conflict.removes.iter().chain(conflict.adds.iter());
    let mut has_tree = false;
    let mut has_symlink = false;
    let mut has_gitlink = false;

    for side in all_sides {
        match side.kind {
            EntryKind::Tree => has_tree = true,
            EntryKind::Symlink => has_symlink = true,
            EntryKind::Gitlink => has_gitlink = true,
            EntryKind::File | EntryKind::Exec | EntryKind::Conflict => {}
        }
    }

    if has_tree {
        return Some(SidecarConflictKind::FileVsDirectory);
    }
    if has_symlink {
        return Some(SidecarConflictKind::Symlink);
    }
    if has_gitlink {
        return Some(SidecarConflictKind::Gitlink);
    }
    if conflict.adds.len() < 2 {
        return Some(SidecarConflictKind::ModifyDelete);
    }
    None
}

fn determine_inline_exec_bit(conflict: &ConflictObject) -> Option<bool> {
    let first_kind = conflict.adds.first()?.kind;
    if conflict.adds.iter().all(|s| s.kind == first_kind) {
        return Some(first_kind == EntryKind::Exec);
    }
    // Check if all adds except one match a single base's kind, and if content is identical
    // it is pure mode conflict; if content ALSO differs, emit sidecar so mode ambiguity isn't lost.
    None
}

fn render_sidecar(
    store: &dyn StoreBackend,
    repo_path: &[u8],
    conflict: &ConflictObject,
    kind: SidecarConflictKind,
    ctx: &ViewerContext<'_>,
) -> Result<RenderedConflict, MergeError> {
    use std::fmt::Write as _;

    let path_disp = String::from_utf8_lossy(repo_path);
    let sidecar_name = conflict_sidecar_filename(repo_path);
    let mut out = String::new();
    let _ = writeln!(&mut out, "wot conflict sidecar");
    let _ = writeln!(&mut out, "path: {path_disp}");
    let _ = writeln!(&mut out, "reason: {}", kind.as_str());

    if !conflict.removes.is_empty() {
        let _ = writeln!(&mut out, "base_sides:");
        for (idx, side) in conflict.removes.iter().enumerate() {
            let label = format_conflict_side_label(side, ctx);
            let detail = describe_side_payload(store, side)?;
            let _ = writeln!(
                &mut out,
                "  - [{idx}] {label} ({}, {detail})",
                entry_kind_label(side.kind)
            );
        }
    }

    let _ = writeln!(&mut out, "active_sides:");
    for (idx, side) in conflict.adds.iter().enumerate() {
        let label = format_conflict_side_label(side, ctx);
        let detail = describe_side_payload(store, side)?;
        let _ = writeln!(
            &mut out,
            "  - [{idx}] {label} ({}, {detail})",
            entry_kind_label(side.kind)
        );
    }

    if conflict.adds.len() <= 2 {
        let _ = writeln!(
            &mut out,
            "hint: Run 'wot resolve {path_disp} --keep-mine' or 'wot resolve {path_disp} --keep-incoming' (or 'wot undo' to revert)."
        );
    } else {
        let _ = writeln!(
            &mut out,
            "hint: Run 'wot resolve {path_disp}' to choose one of the {} active sides (or 'wot undo' to revert).",
            conflict.adds.len()
        );
    }

    Ok(RenderedConflict::Sidecar {
        kind,
        sidecar_name,
        sidecar_bytes: out.into_bytes(),
    })
}

fn describe_side_payload(
    store: &dyn StoreBackend,
    side: &ConflictSide,
) -> Result<String, MergeError> {
    match (side.kind, side.id) {
        (EntryKind::Symlink, EntryId::Wot(bid)) => {
            let target = read_blob_bytes(store, &bid)?;
            Ok(format!("target=\"{}\"", String::from_utf8_lossy(&target)))
        }
        (EntryKind::File | EntryKind::Exec, EntryId::Wot(bid)) => {
            let size = compute_entry_size(store, side.kind, side.id)?;
            Ok(format!("{bid}, {size} bytes"))
        }
        (EntryKind::Tree, EntryId::Wot(tid)) => {
            let size = compute_entry_size(store, side.kind, side.id)?;
            Ok(format!("{tid}, {size} bytes"))
        }
        (EntryKind::Gitlink, EntryId::GitOid(oid)) => {
            let mut hex = String::with_capacity(40);
            for b in oid {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            Ok(format!("git_oid={hex}"))
        }
        (EntryKind::Gitlink, EntryId::GitSha256(oid)) => {
            let mut hex = String::with_capacity(64);
            for b in oid {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            Ok(format!("git_oid={hex}"))
        }
        (_, EntryId::Wot(oid)) => Ok(oid.to_string()),
        (_, EntryId::GitOid(_) | EntryId::GitSha256(_)) => Ok("git_oid".to_owned()),
    }
}

// ── Unresolved Conflict Marker Verification (§22.2 item 1) ──────────────────

/// Return `true` if `bytes` still contains unresolved jj-style conflict marker lines
/// (`<<<<<<<`, `|||||||`, `+++++++`, or `>>>>>>>` at line start, §22.2 item 1).
///
/// Note: bare `=======` lines without outer conflict markers are intentionally NOT flagged
/// on their own so Markdown Setext headings (`Title\n=======`) do not trigger false positives,
/// while any remaining opening, base, multi-side, or closing conflict marker line IS caught.
#[must_use]
pub fn has_unresolved_conflict_markers(bytes: &[u8]) -> bool {
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if is_marker_prefix(line, b'<')
            || is_marker_prefix(line, b'|')
            || is_marker_prefix(line, b'>')
            || (is_marker_prefix(line, b'+') && line.len() > 7)
        {
            return true;
        }
    }
    false
}

fn is_marker_prefix(line: &[u8], marker_char: u8) -> bool {
    if line.len() < 7 || !line[..7].iter().all(|&b| b == marker_char) {
        return false;
    }
    let run_len = line.iter().take_while(|&&b| b == marker_char).count();
    match line.get(run_len) {
        None | Some(b' ' | b'\t') => true,
        Some(_) => false,
    }
}

// ── Conflict Resolution Helpers (§7, §8.3, §21.2) ───────────────────────────

/// Resolution choice supplied to `resolve_conflict` / `resolve_conflict_in_tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveChoice {
    /// Keep the rebased change's side (`--keep-mine`, `ConflictRole::RebasedChange`).
    /// Rejected when `> 2` non-base (`adds`) sides exist.
    KeepMine,
    /// Keep the incoming target's side (`--keep-incoming`, `ConflictRole::OntoTarget`).
    /// Rejected when `> 2` non-base (`adds`) sides exist.
    KeepIncoming,
    /// Keep the common ancestor's side (`--keep-base`, `ConflictRole::Base`).
    /// Rejected when `> 2` non-base (`adds`) sides or `> 1` base (`removes`) sides exist.
    KeepBase,
    /// Explicitly pick an active (`adds`) side by 0-based index (allowed even when `adds.len() > 2`).
    KeepAddIndex(usize),
    /// Explicitly pick a base (`removes`) side by 0-based index (allowed even when `adds.len() > 2`).
    KeepBaseIndex(usize),
    /// Replace the conflict with explicit resolved file bytes.
    ResolvedBytes {
        bytes: Vec<u8>,
        executable: Option<bool>,
    },
}

impl ResolveChoice {
    /// Convert a §21.2 wire `wot_proto::ConflictChoice` (plus optional raw streamed bytes) into
    /// a `ResolveChoice`.
    pub fn from_wire(
        wire: &WireConflictChoice,
        streamed_bytes: Option<&[u8]>,
    ) -> Result<Self, MergeError> {
        match wire {
            WireConflictChoice::KeepMine => Ok(Self::KeepMine),
            WireConflictChoice::KeepIncoming => Ok(Self::KeepIncoming),
            WireConflictChoice::KeepBase => Ok(Self::KeepBase),
            WireConflictChoice::ResolvedBytes { content_b64 } => {
                let bytes = if let Some(raw) = streamed_bytes {
                    raw.to_vec()
                } else if let Some(b64) = content_b64 {
                    decode_standard_base64(b64)?
                } else {
                    Vec::new()
                };
                Ok(Self::ResolvedBytes {
                    bytes,
                    executable: None,
                })
            }
        }
    }
}

/// Resolved tree entry payload returned by `resolve_conflict` (`None` means the resolution
/// deletes the path, e.g. choosing the deleted side of a modify/delete conflict or `--keep-base`
/// on an add/add conflict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedEntry {
    pub kind: EntryKind,
    pub id: EntryId,
    pub size: u64,
}

impl ResolvedEntry {
    /// Convert into a named `TreeEntry`.
    #[must_use]
    pub fn into_tree_entry(self, name: Vec<u8>) -> TreeEntry {
        TreeEntry {
            name,
            kind: self.kind,
            id: self.id,
            size: self.size,
        }
    }
}

/// Resolve a stored `ConflictObject` (`conflict_id`) according to `choice`.
///
/// Rejects `KeepMine`, `KeepIncoming`, and `KeepBase` with `MergeError::TooManyConflictSides`
/// when `conflict.adds.len() > 2` (or `conflict.removes.len() > 1` for `KeepBase`), per §8.3.
pub fn resolve_conflict(
    store: &dyn StoreBackend,
    conflict_id: &ObjectId,
    choice: ResolveChoice,
) -> Result<Option<ResolvedEntry>, MergeError> {
    let conflict = load_conflict(store, conflict_id)?;
    resolve_conflict_object(store, &conflict, choice)
}

/// Resolve an in-memory `ConflictObject` according to `choice`.
pub fn resolve_conflict_object(
    store: &dyn StoreBackend,
    conflict: &ConflictObject,
    choice: ResolveChoice,
) -> Result<Option<ResolvedEntry>, MergeError> {
    let non_base_len = conflict.adds.len();
    let base_len = conflict.removes.len();

    match choice {
        ResolveChoice::KeepMine => {
            if non_base_len > 2 {
                return Err(MergeError::TooManyConflictSides {
                    non_base_sides: non_base_len,
                    base_sides: base_len,
                });
            }
            let mine_sides: Vec<&ConflictSide> = conflict
                .adds
                .iter()
                .filter(|s| s.role == ConflictRole::RebasedChange)
                .collect();
            if mine_sides.len() > 1 {
                return Err(MergeError::TooManyConflictSides {
                    non_base_sides: non_base_len,
                    base_sides: base_len,
                });
            }
            match mine_sides.first().copied() {
                Some(side) => side_to_resolved(store, side).map(Some),
                // Rebased side deleted the entry in a modify/delete conflict -> delete path!
                None => Ok(None),
            }
        }
        ResolveChoice::KeepIncoming => {
            if non_base_len > 2 {
                return Err(MergeError::TooManyConflictSides {
                    non_base_sides: non_base_len,
                    base_sides: base_len,
                });
            }
            let incoming_sides: Vec<&ConflictSide> = conflict
                .adds
                .iter()
                .filter(|s| s.role == ConflictRole::OntoTarget)
                .collect();
            if incoming_sides.len() > 1 {
                return Err(MergeError::TooManyConflictSides {
                    non_base_sides: non_base_len,
                    base_sides: base_len,
                });
            }
            match incoming_sides.first().copied() {
                Some(side) => side_to_resolved(store, side).map(Some),
                // Incoming side deleted the entry in a modify/delete conflict -> delete path!
                None => Ok(None),
            }
        }
        ResolveChoice::KeepBase => {
            if non_base_len > 2 || base_len > 1 {
                return Err(MergeError::TooManyConflictSides {
                    non_base_sides: non_base_len,
                    base_sides: base_len,
                });
            }
            match conflict.removes.first() {
                Some(side) => side_to_resolved(store, side).map(Some),
                // Add/add conflict had no base entry -> keeping base deletes the path!
                None => Ok(None),
            }
        }
        ResolveChoice::KeepAddIndex(index) => {
            let side = conflict.adds.get(index).ok_or(
                MergeError::ConflictSideIndexOutOfBounds {
                    index,
                    len: non_base_len,
                },
            )?;
            side_to_resolved(store, side).map(Some)
        }
        ResolveChoice::KeepBaseIndex(index) => {
            let side = conflict.removes.get(index).ok_or(
                MergeError::ConflictSideIndexOutOfBounds {
                    index,
                    len: base_len,
                },
            )?;
            side_to_resolved(store, side).map(Some)
        }
        ResolveChoice::ResolvedBytes { bytes, executable } => {
            let is_exec = executable.unwrap_or_else(|| {
                conflict
                    .adds
                    .iter()
                    .any(|s| s.kind == EntryKind::Exec)
            });
            let kind = if is_exec {
                EntryKind::Exec
            } else {
                EntryKind::File
            };
            let (blob_id, size) = write_blob_bytes(store, &bytes)?;
            Ok(Some(ResolvedEntry {
                kind,
                id: EntryId::Wot(blob_id),
                size,
            }))
        }
    }
}

fn side_to_resolved(
    store: &dyn StoreBackend,
    side: &ConflictSide,
) -> Result<ResolvedEntry, MergeError> {
    let size = compute_entry_size(store, side.kind, side.id)?;
    Ok(ResolvedEntry {
        kind: side.kind,
        id: side.id,
        size,
    })
}

/// Resolve the `EntryKind::Conflict` at `repo_path` inside `root_tree_id`, writing updated
/// `TreeObject`(s) to `store` and returning the new root `Tree` `ObjectId`.
pub fn resolve_conflict_in_tree(
    store: &dyn StoreBackend,
    root_tree_id: ObjectId,
    repo_path: &str,
    choice: ResolveChoice,
) -> Result<ObjectId, MergeError> {
    let trimmed = repo_path.trim_matches('/');
    if trimmed.is_empty() {
        return Err(MergeError::InvalidPath(repo_path.to_owned()));
    }
    let parts: Vec<&[u8]> = trimmed.as_bytes().split(|&b| b == b'/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == b"." || *p == b"..") {
        return Err(MergeError::InvalidPath(repo_path.to_owned()));
    }
    let (new_root_opt, _) = resolve_in_tree_rec(store, root_tree_id, &parts, repo_path, choice)?;
    match new_root_opt {
        Some(tid) => Ok(tid),
        None => {
            let empty = TreeObject::new(Vec::new(), None)?;
            Ok(store.put_model_object(&WotObject::Tree(empty))?)
        }
    }
}

fn resolve_in_tree_rec(
    store: &dyn StoreBackend,
    tree_id: ObjectId,
    parts: &[&[u8]],
    full_path: &str,
    choice: ResolveChoice,
) -> Result<(Option<ObjectId>, u64), MergeError> {
    let tree = load_tree(store, &tree_id)?;
    let target_name = parts[0];
    let pos = tree
        .entries
        .iter()
        .position(|e| e.name.as_slice() == target_name)
        .ok_or_else(|| MergeError::PathNotFound(full_path.to_owned()))?;

    let mut entries = tree.entries;
    if parts.len() == 1 {
        let existing = &entries[pos];
        if existing.kind != EntryKind::Conflict {
            return Err(MergeError::NotAConflict {
                path: full_path.to_owned(),
                actual_kind: existing.kind,
            });
        }
        let EntryId::Wot(conflict_id) = existing.id else {
            return Err(MergeError::NotAConflict {
                path: full_path.to_owned(),
                actual_kind: existing.kind,
            });
        };
        match resolve_conflict(store, &conflict_id, choice)? {
            Some(resolved) => {
                entries[pos] = resolved.into_tree_entry(target_name.to_vec());
            }
            None => {
                entries.remove(pos);
            }
        }
    } else {
        let existing = &entries[pos];
        if existing.kind != EntryKind::Tree {
            return Err(MergeError::PathNotFound(full_path.to_owned()));
        }
        let EntryId::Wot(sub_tid) = existing.id else {
            return Err(MergeError::PathNotFound(full_path.to_owned()));
        };
        match resolve_in_tree_rec(store, sub_tid, &parts[1..], full_path, choice)? {
            (Some(new_sub_tid), new_sub_size) => {
                entries[pos] = TreeEntry {
                    name: target_name.to_vec(),
                    kind: EntryKind::Tree,
                    id: EntryId::Wot(new_sub_tid),
                    size: new_sub_size,
                };
            }
            (None, _) => {
                entries.remove(pos);
            }
        }
    }

    if entries.is_empty() {
        return Ok((None, 0));
    }
    let updated = TreeObject::new(entries, tree.git_meta_hash)?;
    let size = tree_total_size(&updated);
    let id = store.put_model_object(&WotObject::Tree(updated))?;
    Ok((Some(id), size))
}

fn decode_standard_base64(input: &str) -> Result<Vec<u8>, MergeError> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err(MergeError::InvalidPath("invalid base64 length".to_owned()));
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push(((c & 0x03) << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err(MergeError::InvalidPath("invalid base64 padding".to_owned()));
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, MergeError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(MergeError::InvalidPath(
            "invalid base64 character".to_owned(),
        )),
    }
}
