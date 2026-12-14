//! `$EDITOR` description editor and `$MERGE_TOOL` conflict launcher (`editor.rs`, §8.3).

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use wot_proto::WireErrorCode;
use wot_workstation::WorkstationConfig;

use crate::CliError;

/// Build the prefilled buffer for `wot desc` without `-m` (§8.3 item 2).
#[must_use]
pub fn format_desc_template(
    current_desc: &str,
    k_to_z: &str,
    changed_files: &[(String, String)],
    conflicts: &[String],
) -> String {
    let mut out = String::new();
    out.push_str(current_desc.trim_end_matches('\n'));
    out.push_str("\n\n");
    out.push_str(&format!("# Change: {k_to_z}\n"));
    out.push_str("# Enter the change description above. Lines starting with '#' are ignored.\n");
    if changed_files.is_empty() {
        out.push_str("# Changed files: (none)\n");
    } else {
        out.push_str(&format!("# Changed files ({}):\n", changed_files.len()));
        for (path, op) in changed_files.iter().take(40) {
            out.push_str(&format!("#   {op}: {path}\n"));
        }
        if changed_files.len() > 40 {
            out.push_str(&format!(
                "#   ... and {} more file(s)\n",
                changed_files.len() - 40
            ));
        }
    }
    if !conflicts.is_empty() {
        out.push_str(&format!(
            "# Open conflicts ({} — between your change: {k_to_z} and incoming):\n",
            conflicts.len()
        ));
        for c in conflicts {
            out.push_str(&format!("#   conflict: {c}\n"));
        }
    }
    out
}

/// Strip `#` comment lines and normalize trailing whitespace from an edited description.
#[must_use]
pub fn parse_edited_description(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    lines.join("\n").trim().to_owned()
}

/// Resolve the editor command (`WOT_EDITOR`, `EDITOR`, `VISUAL`, or `ui.editor` from config).
#[must_use]
pub fn resolve_editor_command(cfg: &WorkstationConfig) -> Option<String> {
    if let Ok(v) = env::var("WOT_EDITOR")
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    if let Ok(v) = env::var("EDITOR")
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    if let Ok(v) = env::var("VISUAL")
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    let cfg_ed = cfg.ui.editor.trim();
    if !cfg_ed.is_empty() && cfg_ed != "$EDITOR" {
        return Some(cfg_ed.to_owned());
    }
    None
}

/// Open `$EDITOR` on a temporary file prefilled with diff stats and conflict summary,
/// returning the updated description text.
pub fn edit_description_in_editor(
    cfg: &WorkstationConfig,
    current_desc: &str,
    k_to_z: &str,
    changed_files: &[(String, String)],
    conflicts: &[String],
) -> Result<String, CliError> {
    let editor_cmd = resolve_editor_command(cfg).ok_or_else(|| {
        CliError::domain(
            "No text editor is configured ($EDITOR is unset).",
            vec![format!("change: {k_to_z}")],
            format!("wot desc {k_to_z} -m \"your description\""),
        )
    })?;

    let tmp_dir = env::temp_dir();
    let tmp_file = tmp_dir.join(format!("wot-desc-{}-{}.txt", k_to_z, std::process::id()));
    let template = format_desc_template(current_desc, k_to_z, changed_files, conflicts);
    fs::write(&tmp_file, template)?;

    let status = run_shell_tool(&editor_cmd, &[tmp_file.as_os_str()], &[])?;
    if !status.success() {
        let _ = fs::remove_file(&tmp_file);
        return Err(CliError::domain(
            format!("Editor '{editor_cmd}' exited with status {status}."),
            vec![format!("change: {k_to_z}")],
            format!("wot desc {k_to_z} -m \"your description\""),
        ));
    }

    let edited = fs::read_to_string(&tmp_file)?;
    let _ = fs::remove_file(&tmp_file);
    Ok(parse_edited_description(&edited))
}

/// Resolve an external merge tool (`MERGE_TOOL` or `ui.merge_tool` when not `"builtin_tui"`).
#[must_use]
pub fn resolve_merge_tool(cfg: &WorkstationConfig) -> Option<String> {
    if let Ok(v) = env::var("MERGE_TOOL")
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    let configured = cfg.ui.merge_tool.trim();
    if !configured.is_empty() && configured != "builtin_tui" {
        return Some(configured.to_owned());
    }
    None
}

/// Launch `$MERGE_TOOL` with explicit origin-labelled temp files (`your change`, `base`, `incoming`).
pub fn run_external_merge_tool(
    tool_cmd: &str,
    item: &wot_tui::ConflictFileItem,
) -> Result<Vec<u8>, CliError> {
    let dir = env::temp_dir().join(format!("wot-merge-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let safe_name = item.path.replace(['/', '\\'], "_");
    let mine_path = dir.join(format!("{safe_name}.mine"));
    let base_path = dir.join(format!("{safe_name}.base"));
    let incoming_path = dir.join(format!("{safe_name}.incoming"));
    let merged_path = dir.join(format!("{safe_name}.merged"));

    fs::write(&mine_path, &item.your_content)?;
    fs::write(&base_path, &item.base_content)?;
    fs::write(&incoming_path, &item.incoming_content)?;
    fs::write(&merged_path, &item.your_content)?;

    let envs = [
        ("WOT_MINE", mine_path.as_os_str()),
        ("WOT_BASE", base_path.as_os_str()),
        ("WOT_INCOMING", incoming_path.as_os_str()),
        ("WOT_MERGED", merged_path.as_os_str()),
    ];
    let args = [
        mine_path.as_os_str(),
        base_path.as_os_str(),
        incoming_path.as_os_str(),
        merged_path.as_os_str(),
    ];
    let status = run_shell_tool(tool_cmd, &args, &envs)?;
    if !status.success() {
        let _ = fs::remove_dir_all(&dir);
        return Err(CliError::from_wire(
            WireErrorCode::CasMismatch,
            format!(
                "Merge tool '{tool_cmd}' failed for {} ({} vs {}, {}).",
                item.path, item.your_label, item.incoming_label, item.base_label
            ),
            vec![format!("path: {}", item.path)],
            format!("wot resolve {}", item.path),
        ));
    }

    let resolved = fs::read(&merged_path)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(resolved)
}

pub fn tokenize_shell_command(cmd: &str) -> Result<Vec<String>, CliError> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\'
                    && let Some(&next) = chars.peek()
                    && matches!(next, '"' | '\\' | '$' | '`')
                {
                    cur.push(chars.next().expect("peeked"));
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c.is_whitespace() {
                    if in_token {
                        args.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if c == '\'' || c == '"' {
                    in_token = true;
                    quote = Some(c);
                } else if c == '\\' && !cfg!(windows) {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    in_token = true;
                    cur.push(c);
                }
            }
            Some(_) => unreachable!(),
        }
    }
    if quote.is_some() {
        return Err(CliError::syntax(
            "Unterminated quote in configured editor/merge tool command.",
            "wot desc -m \"message\"",
        ));
    }
    if in_token {
        args.push(cur);
    }
    Ok(args)
}

fn run_shell_tool(
    cmd_str: &str,
    args: &[&std::ffi::OsStr],
    envs: &[(&str, &std::ffi::OsStr)],
) -> Result<std::process::ExitStatus, CliError> {
    let parts = tokenize_shell_command(cmd_str)?;
    let mut it = parts.into_iter();
    let bin = it.next().ok_or_else(|| {
        CliError::syntax("Empty editor/merge tool command.", "wot desc -m \"message\"")
    })?;
    let mut cmd = Command::new(&bin);
    for extra in it {
        cmd.arg(extra);
    }
    for a in args {
        cmd.arg(a);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.status().map_err(|e| {
        CliError::domain(
            format!("Failed to launch '{bin}': {e}"),
            vec![format!("tool: {cmd_str}")],
            "wot desc -m \"message\"",
        )
    })
}

/// Read an explicit resolution file passed via `wot resolve --file <path>`.
pub fn read_resolution_file(path: &Path) -> Result<Vec<u8>, CliError> {
    fs::read(path).map_err(|e| {
        CliError::domain(
            format!("Cannot read resolution file '{}': {e}", path.display()),
            vec![path.display().to_string()],
            "wot resolve",
        )
    })
}
