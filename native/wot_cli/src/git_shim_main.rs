//! `wot-git-shim` — Read-only `git` stand-in for build scripts and agent sandboxes
//! (§8.2, §23 G4a, §24.2).
//!
//! * Inside a Wot workspace (detected via `.wot-ws`, `WOT_WORKSPACE`, or `WOT_REV`):
//!   - Answers read-only git queries (`rev-parse`, `status --porcelain`, `log -n 1`,
//!     `describe --always`, `show -s --format=...`).
//!   - Fails instead of inventing an answer the workspace does not have.
//!   - Refuses all mutating git commands with exit `1` and a plain-English Wot hint.
//! * For real git repositories under `$TMPDIR`:
//!   - Verifies EVERY path component of `cwd`, `-C`, `--git-dir`, and `--work-tree` without
//!     following symlinks (`O_NOFOLLOW` on Unix) and rejects symlink escapes or paths outside
//!     `$TMPDIR`.
//!   - Strips ALL `GIT_*` override environment variables.
//!   - Spawns `real_git_bin` (`/usr/bin/git` or `WOT_REAL_GIT_BIN`) with
//!     `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::SystemTime;

use wot_cache_mount::plain::list_unignored_workspace_files;
use wot_model::SENTINEL_WOT_WS;
use wot_workstation::ShimState;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run_shim(&args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("wot-git-shim: {msg}");
            ExitCode::from(1)
        }
    }
}

#[derive(Debug)]
struct ParsedGitArgs {
    c_dirs: Vec<String>,
    git_dir: Option<String>,
    work_tree: Option<String>,
    global_version: bool,
    subcommand: Option<String>,
    sub_args: Vec<String>,
    sub_arg_positions_in_passthrough: Vec<String>,
}

fn parse_git_args(args: &[String]) -> ParsedGitArgs {
    let mut c_dirs = Vec::new();
    let mut git_dir = None;
    let mut work_tree = None;
    let mut global_version = false;
    let mut passthrough_global = Vec::new();
    let mut subcommand = None;
    let mut sub_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if subcommand.is_some() {
            sub_args.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--version" || a == "-v" {
            global_version = true;
            i += 1;
            continue;
        }
        if a == "-C" {
            if i + 1 < args.len() {
                c_dirs.push(args[i + 1].clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("-C")
            && !rest.is_empty()
        {
            c_dirs.push(rest.to_owned());
            i += 1;
            continue;
        } else if a == "--git-dir" {
            if i + 1 < args.len() {
                git_dir = Some(args[i + 1].clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--git-dir=") {
            git_dir = Some(rest.to_owned());
            i += 1;
            continue;
        } else if a == "--work-tree" {
            if i + 1 < args.len() {
                work_tree = Some(args[i + 1].clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--work-tree=") {
            work_tree = Some(rest.to_owned());
            i += 1;
            continue;
        } else if a == "-c" || a == "--config-env" {
            passthrough_global.push(a.clone());
            if i + 1 < args.len() {
                passthrough_global.push(args[i + 1].clone());
                i += 2;
                continue;
            }
        } else if a.starts_with('-') {
            passthrough_global.push(a.clone());
            i += 1;
            continue;
        } else {
            subcommand = Some(a.clone());
            i += 1;
            continue;
        }
        i += 1;
    }

    ParsedGitArgs {
        c_dirs,
        git_dir,
        work_tree,
        global_version,
        subcommand,
        sub_args,
        sub_arg_positions_in_passthrough: passthrough_global,
    }
}

fn run_shim(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("missing git subcommand; inside a Wot workspace use 'wot' commands instead.".to_owned());
    }

    let parsed = parse_git_args(args);
    if parsed.subcommand.is_none() && parsed.global_version {
        println!("git version 2.45.0 (wot-git-shim)");
        return Ok(0);
    }
    let cwd = env::current_dir().map_err(|e| format!("cannot read current directory: {e}"))?;

    // Compute lexical effective directory for workspace detection.
    let mut effective_dir = cwd.clone();
    for c in &parsed.c_dirs {
        let p = Path::new(c);
        if p.is_absolute() {
            effective_dir = p.to_path_buf();
        } else {
            effective_dir = effective_dir.join(p);
        }
    }

    let has_wot_marker = find_wot_ws_marker(&effective_dir).is_some();
    let has_git_dir = find_git_dir_marker(&effective_dir).is_some()
        || parsed.git_dir.is_some()
        || matches!(parsed.subcommand.as_deref(), Some("init" | "clone"));
    let has_wot_env = env::var_os("WOT_WORKSPACE").is_some_and(|v| !v.is_empty())
        || env::var_os("WOT_REV").is_some_and(|v| !v.is_empty());

    // Route real git repositories under $TMPDIR (when no .wot-ws marker is present and it's
    // targeting a real git repo or init/clone).
    if !has_wot_marker && is_candidate_in_tmpdir(&effective_dir, &parsed) && (has_git_dir || !has_wot_env) {
        return run_tmpdir_real_git(&cwd, &parsed);
    }

    // If inside a Wot workspace (via .wot-ws marker or WOT_WORKSPACE / WOT_REV), handle read-only queries.
    if has_wot_marker || has_wot_env {
        let ws_root = find_wot_ws_marker(&effective_dir)
            .or_else(|| {
                env::var_os("WOT_WORKSPACE")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| effective_dir.clone());
        return handle_wot_workspace_query(&ws_root, &parsed);
    }

    // Reject anything else (neither a Wot workspace nor a verified $TMPDIR real git repo).
    if is_candidate_in_tmpdir(&effective_dir, &parsed) {
        return run_tmpdir_real_git(&cwd, &parsed);
    }

    Err(format!(
        "refusing to run git in '{}' (outside a Wot workspace and outside $TMPDIR).",
        effective_dir.display()
    ))
}

fn find_wot_ws_marker(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join(SENTINEL_WOT_WS).is_dir() {
            return Some(cur);
        }
        if cur.join(".git").exists() {
            return None;
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn find_git_dir_marker(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join(".git").exists()
            || (cur.join("HEAD").is_file() && cur.join("objects").is_dir() && cur.join("refs").is_dir())
        {
            return Some(cur);
        }
        if cur.join(SENTINEL_WOT_WS).exists() {
            return None;
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn is_candidate_in_tmpdir(effective_dir: &Path, parsed: &ParsedGitArgs) -> bool {
    let Some((raw_tmp, canon_tmp)) = get_tmpdir_roots() else {
        return false;
    };
    let check_under = |p: &Path| -> bool {
        let norm = normalize_lexical(p);
        norm.starts_with(&raw_tmp) || norm.starts_with(&canon_tmp)
    };
    if check_under(effective_dir) {
        return true;
    }
    if let Some(ref gd) = parsed.git_dir {
        let p = if Path::new(gd).is_absolute() {
            PathBuf::from(gd)
        } else {
            effective_dir.join(gd)
        };
        if check_under(&p) {
            return true;
        }
    }
    false
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

// ─────────────────────────────── Wot Workspace Read-Only Queries ───────────────────────────────

fn read_shim_state_nofollow(ws_root: &Path) -> Option<ShimState> {
    let sentinel = ws_root.join(SENTINEL_WOT_WS);
    let sm = fs::symlink_metadata(&sentinel).ok()?;
    if sm.file_type().is_symlink() || !sm.is_dir() {
        return None;
    }
    let path = sentinel.join("shim-state.json");
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let mut f = opts.open(&path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    f.read_to_end(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn find_sibling_wot_bin() -> PathBuf {
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cand = dir.join(if cfg!(windows) { "wot.exe" } else { "wot" });
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from("wot")
}

fn is_no_spawn_mode() -> bool {
    env::var("WOT_SHIM_NO_SPAWN").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn entry_mtime(p: &Path) -> Option<SystemTime> {
    fs::symlink_metadata(p).ok()?.modified().ok()
}

fn dir_has_newer_mtime(
    dir: &Path,
    ref_time: SystemTime,
    depth: usize,
    budget: &mut usize,
) -> bool {
    if depth > 4 || *budget == 0 {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            SENTINEL_WOT_WS | ".git" | "target" | "node_modules" | ".venv" | "dist"
        ) {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.modified().is_ok_and(|m| m > ref_time) {
            return true;
        }
        if meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
            && dir_has_newer_mtime(&path, ref_time, depth + 1, budget)
        {
            return true;
        }
    }
    false
}

fn is_shim_state_stale(ws_root: &Path) -> bool {
    if env::var("WOT_SHIM_FORCE_REFRESH")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    let sentinel = ws_root.join(SENTINEL_WOT_WS);
    let Some(shim_mtime) = entry_mtime(&sentinel.join("shim-state.json")) else {
        return true;
    };
    for cand in [
        sentinel.join("workspace.toml"),
        sentinel.join("local_store"),
        ws_root.to_path_buf(),
    ] {
        if entry_mtime(&cand).is_some_and(|m| m > shim_mtime) {
            return true;
        }
    }
    if let Ok(rd) = fs::read_dir(sentinel.join("local_store")) {
        for ent in rd.flatten().take(64) {
            if entry_mtime(&ent.path()).is_some_and(|m| m > shim_mtime) {
                return true;
            }
        }
    }
    let mut budget = 1024usize;
    dir_has_newer_mtime(ws_root, shim_mtime, 0, &mut budget)
}

fn format_cmd_failure(cmd_label: &str, out: &std::process::Output) -> String {
    let code = out
        .status
        .code()
        .map_or_else(|| "signal".to_owned(), |c| c.to_string());
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    if detail.is_empty() {
        format!("'{cmd_label}' failed with exit {code}")
    } else {
        format!("'{cmd_label}' failed with exit {code}: {detail}")
    }
}

fn load_or_refresh_shim_state(ws_root: &Path, no_spawn: bool) -> Result<Option<ShimState>, String> {
    let existing = read_shim_state_nofollow(ws_root);
    let has_ws_marker = ws_root.join(SENTINEL_WOT_WS).join("workspace.toml").is_file();
    if no_spawn || !has_ws_marker {
        return Ok(existing);
    }
    if existing.is_some() && !is_shim_state_stale(ws_root) {
        return Ok(existing);
    }
    if env::var_os("WOT_SHIM_BOOTSTRAP").is_some_and(|v| !v.is_empty()) {
        return Ok(existing);
    }
    let out = Command::new(find_sibling_wot_bin())
        .arg("--ws")
        .arg(ws_root)
        .arg("st")
        .env("WOT_SHIM_BOOTSTRAP", "1")
        .output()
        .map_err(|e| format!("failed to run 'wot st' to refresh workspace state: {e}"))?;
    if !out.status.success() {
        return Err(format_cmd_failure("wot st", &out));
    }
    read_shim_state_nofollow(ws_root).ok_or_else(|| {
        "workspace state refresh via 'wot st' completed without producing .wot-ws/shim-state.json"
            .to_owned()
    })
    .map(Some)
}

fn format_porcelain_from_shim(state: &ShimState) -> String {
    let mut out = String::new();
    for ent in &state.porcelain {
        let code = if ent.is_conflict {
            "UU"
        } else {
            match ent.op.as_str() {
                "add" | "added" => "A ",
                "del" | "delete" | "deleted" => "D ",
                "rename" | "renamed" => "R ",
                _ => "M ",
            }
        };
        if let Some(old_p) = &ent.old_path {
            out.push_str(&format!("{code} {old_p} -> {}\n", ent.path));
        } else {
            out.push_str(&format!("{code} {}\n", ent.path));
        }
    }
    out
}

fn format_unix_secs_utc(commit_ns: i64) -> (i64, u32, u32, u32, u32, u32) {
    let secs = commit_ns.div_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d, hour, min, sec)
}

fn handle_wot_workspace_query(ws_root: &Path, parsed: &ParsedGitArgs) -> Result<u8, String> {
    let no_spawn = is_no_spawn_mode();
    let sub = parsed.subcommand.as_deref().unwrap_or("");
    let read_only_form = is_read_only_form(sub, &parsed.sub_args);
    match sub {
        "branch" | "tag" | "symbolic-ref" | "rev-list" if read_only_form => {}
        // Explicitly refuse mutating git commands with exit 1 & plain-English Wot hint BEFORE
        // touching `wot st` (§8.2).
        "commit" | "push" | "pull" | "fetch" | "merge" | "rebase" | "checkout" | "switch"
        | "reset" | "revert" | "cherry-pick" | "add" | "rm" | "mv" | "stash" | "tag"
        | "init" | "clone" | "am" | "apply" | "clean" | "gc" | "prune" | "remote"
        | "config" | "branch" => {
            return Err(format!(
                "mutating git command '{sub}' is disabled inside a Wot workspace. Use 'wot' commands instead (e.g. 'wot st', 'wot start', 'wot sync', 'wot submit')."
            ));
        }
        "ls-files" => return handle_ls_files(ws_root, &parsed.sub_args),
        "diff" => {
            let mut seen_dashdash = false;
            for arg in &parsed.sub_args {
                if !seen_dashdash && arg == "--" {
                    seen_dashdash = true;
                    continue;
                }
                if !seen_dashdash && arg.starts_with("--output") {
                    return Err(
                        "mutating 'git diff --output' is disabled inside a Wot workspace. Use 'wot diff' instead."
                            .to_owned(),
                    );
                }
            }
        }
        "rev-parse" | "status" | "log" | "describe" | "show" => {}
        other => {
            return Err(format!(
                "git command '{other}' is not supported inside a Wot workspace; use 'wot' commands instead (run 'wot --help')."
            ));
        }
    }

    let env_rev = env::var("WOT_REV").ok().filter(|s| !s.is_empty());
    let live_state = if env_rev.is_some() {
        None
    } else {
        load_or_refresh_shim_state(ws_root, no_spawn)?
    };

    if sub == "rev-list" {
        println!("{}", count_head_ancestors(ws_root, no_spawn)?);
        return Ok(0);
    }

    let require_rev = || -> Result<String, String> {
        env_rev
            .clone()
            .or_else(|| live_state.as_ref().map(|s| s.rev_id_40.clone()))
            .ok_or_else(|| {
                if no_spawn {
                    "WOT_SHIM_NO_SPAWN=1 requires WOT_REV or a populated .wot-ws/shim-state.json for this query."
                        .to_owned()
                } else {
                    "workspace revision state is unavailable (missing WOT_REV and .wot-ws/shim-state.json)."
                        .to_owned()
                }
            })
    };

    let resolved_rev_opt = env_rev
        .clone()
        .or_else(|| live_state.as_ref().map(|s| s.rev_id_40.clone()));
    let short_rev_opt = resolved_rev_opt
        .as_ref()
        .map(|r| r.chars().take(12).collect::<String>());
    let branch_opt = env::var("WOT_BRANCH")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("WOT_CHANGE_PREFIX").ok().filter(|s| !s.is_empty()))
        .or_else(|| {
            live_state
                .as_ref()
                .map(|s| s.change_prefix.clone())
                .filter(|s| !s.is_empty())
        });
    let desc = env::var("WOT_DESC")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            live_state.as_ref().and_then(|s| {
                if !s.description.is_empty() {
                    Some(s.description.clone())
                } else if !s.change_prefix.is_empty() {
                    Some(format!("wot change {}", s.change_prefix))
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| "wot workspace change".to_owned());
    let author_name = env::var("WOT_AUTHOR_NAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            live_state
                .as_ref()
                .map(|s| s.author_name.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "Wot User".to_owned());
    let author_email = env::var("WOT_AUTHOR_EMAIL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            live_state
                .as_ref()
                .map(|s| s.author_email.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "wot@example.com".to_owned());
    // With `WOT_REV` set the state file is only trusted for the time of that same revision.
    let commit_ns = match env::var("WOT_COMMIT_TIME").ok().filter(|s| !s.is_empty()) {
        Some(raw) => Some(parse_commit_time(&raw)?),
        None => live_state
            .as_ref()
            .map(|s| s.commit_ns)
            .or_else(|| {
                let state = read_shim_state_nofollow(ws_root)?;
                (env_rev.as_deref() == Some(state.rev_id_40.as_str())).then_some(state.commit_ns)
            })
            .filter(|ns| *ns > 0),
    };
    let env_porcelain = env::var("WOT_GIT_STATUS_PORCELAIN").ok();
    let porcelain_str = env_porcelain
        .clone()
        .or_else(|| live_state.as_ref().map(format_porcelain_from_shim))
        .unwrap_or_default();

    let require_branch = || -> Result<String, String> {
        branch_opt.clone().ok_or_else(|| {
            "workspace branch/change prefix is unavailable (missing WOT_BRANCH and .wot-ws/shim-state.json)."
                .to_owned()
        })
    };

    match sub {
        "branch" => {
            println!("{}", require_branch()?);
            Ok(0)
        }
        "symbolic-ref" => {
            let branch = require_branch()?;
            if parsed.sub_args.iter().any(|a| a == "--short") {
                println!("{branch}");
            } else {
                println!("refs/heads/{branch}");
            }
            Ok(0)
        }
        "tag" => {
            if let Some(tag) = env::var("WOT_TAG").ok().filter(|t| !t.is_empty()) {
                println!("{tag}");
            }
            Ok(0)
        }
        "rev-parse" => {
            let mut short_len: Option<usize> = None;
            let mut abbrev_ref = false;
            let mut symbolic_full = false;
            let mut handled_any = false;
            for arg in &parsed.sub_args {
                match arg.as_str() {
                    "--show-toplevel" => {
                        println!("{}", ws_root.display());
                        handled_any = true;
                    }
                    "--is-inside-work-tree" => {
                        println!("true");
                        handled_any = true;
                    }
                    "--is-bare-repository" => {
                        println!("false");
                        handled_any = true;
                    }
                    "--git-dir" | "--absolute-git-dir" => {
                        println!("{}", ws_root.join(SENTINEL_WOT_WS).display());
                        handled_any = true;
                    }
                    "--abbrev-ref" => {
                        abbrev_ref = true;
                    }
                    "--symbolic-full-name" => {
                        symbolic_full = true;
                    }
                    "--short" => {
                        short_len = Some(12);
                    }
                    s if s.starts_with("--short=") => {
                        let rev_len = resolved_rev_opt.as_ref().map_or(40, String::len);
                        let n = s
                            .trim_start_matches("--short=")
                            .parse::<usize>()
                            .unwrap_or(12)
                            .clamp(4, rev_len.max(4));
                        short_len = Some(n);
                    }
                    "--verify" | "-q" | "--quiet" => {}
                    "HEAD" | "@" => {
                        if abbrev_ref {
                            println!("{}", require_branch()?);
                        } else if symbolic_full {
                            println!("refs/heads/{}", require_branch()?);
                        } else {
                            let rev = require_rev()?;
                            if let Some(n) = short_len {
                                let s: String = rev.chars().take(n).collect();
                                println!("{s}");
                            } else {
                                println!("{rev}");
                            }
                        }
                        handled_any = true;
                    }
                    other if !other.starts_with('-') => {
                        return Err(format!(
                            "unsupported ref '{other}' in Wot workspace; use 'wot graph' or 'wot st'."
                        ));
                    }
                    other => {
                        return Err(format!(
                            "unsupported 'git rev-parse {other}' flag in Wot workspace; use 'wot st'."
                        ));
                    }
                }
            }
            if !handled_any {
                if abbrev_ref {
                    println!("{}", require_branch()?);
                } else {
                    let rev = require_rev()?;
                    if let Some(n) = short_len {
                        let s: String = rev.chars().take(n).collect();
                        println!("{s}");
                    } else {
                        println!("{rev}");
                    }
                }
            }
            Ok(0)
        }
        "status" => {
            if env_porcelain.is_none() && live_state.is_none() && env_rev.is_none() {
                return Err(if no_spawn {
                    "WOT_SHIM_NO_SPAWN=1 requires WOT_GIT_STATUS_PORCELAIN, WOT_REV, or .wot-ws/shim-state.json for 'git status'."
                        .to_owned()
                } else {
                    "workspace status is unavailable (missing .wot-ws/shim-state.json and WOT_REV)."
                        .to_owned()
                });
            }
            let porcelain = parsed
                .sub_args
                .iter()
                .any(|a| a == "--porcelain" || a == "-s" || a == "--short" || a.starts_with("--porcelain="));
            if porcelain {
                if !porcelain_str.is_empty() {
                    print!("{porcelain_str}");
                    if !porcelain_str.ends_with('\n') {
                        println!();
                    }
                }
            } else {
                let short_rev = short_rev_opt.ok_or_else(|| {
                    "workspace revision state is unavailable for 'git status'.".to_owned()
                })?;
                println!("On Wot workspace {} (rev {short_rev})", ws_root.display());
                println!("Run 'wot st' for detailed Wot change status.");
            }
            Ok(0)
        }
        "log" => {
            let rev = require_rev()?;
            let short_rev: String = rev.chars().take(12).collect();
            let fmt = requested_format(&parsed.sub_args);
            if let Some(f) = fmt {
                let commit = CommitFields {
                    rev: &rev,
                    short_rev: &short_rev,
                    desc: &desc,
                    author_name: &author_name,
                    author_email: &author_email,
                    commit_ns,
                    date_style: requested_date_style(&parsed.sub_args),
                };
                println!("{}", format_git_placeholders(f, &commit)?);
            } else if parsed.sub_args.iter().any(|a| a == "--oneline") {
                println!("{short_rev} {desc}");
            } else {
                println!("commit {rev}");
                println!("Author: {author_name} <{author_email}>");
                println!();
                println!("    {desc}");
            }
            Ok(0)
        }
        "describe" => {
            let args = &parsed.sub_args;
            let dirty_mark = args.iter().rev().find_map(|a| match a.as_str() {
                "--dirty" => Some("-dirty"),
                other => other.strip_prefix("--dirty="),
            });
            // `--abbrev=0` asks for the bare tag, any other length for that much of the hash.
            let abbrev = args
                .iter()
                .rev()
                .find_map(|a| a.strip_prefix("--abbrev="))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| *n > 0);
            let base_desc = if let Some(tag) = env::var("WOT_TAG").ok().filter(|t| !t.is_empty()) {
                tag
            } else if !args.iter().any(|a| a == "--always") {
                // Same outcome as git in a repository without tags, so callers use their fallback
                // instead of treating a change prefix as a version tag.
                return Err(
                    "no tag describes this revision; set WOT_TAG or pass --always for the change prefix."
                        .to_owned(),
                );
            } else if let Some(n) = abbrev {
                let rev = require_rev()?;
                rev.chars().take(n.max(4)).collect()
            } else if let Some(ref st) = live_state
                && !st.change_prefix.is_empty()
            {
                st.change_prefix.clone()
            } else {
                let rev = require_rev()?;
                rev.chars().take(12).collect()
            };
            match dirty_mark {
                Some(mark) if !porcelain_str.trim().is_empty() => println!("{base_desc}{mark}"),
                _ => println!("{base_desc}"),
            }
            Ok(0)
        }
        "show" => {
            let rev = require_rev()?;
            let short_rev: String = rev.chars().take(12).collect();
            let fmt = requested_format(&parsed.sub_args);
            if let Some(f) = fmt {
                let commit = CommitFields {
                    rev: &rev,
                    short_rev: &short_rev,
                    desc: &desc,
                    author_name: &author_name,
                    author_email: &author_email,
                    commit_ns,
                    date_style: requested_date_style(&parsed.sub_args),
                };
                println!("{}", format_git_placeholders(f, &commit)?);
            } else {
                println!("commit {rev}");
                println!("Author: {author_name} <{author_email}>");
                println!();
                println!("    {desc}");
            }
            Ok(0)
        }
        "ls-files" => handle_ls_files(ws_root, &parsed.sub_args),
        "diff" => handle_diff(
            ws_root,
            &parsed.sub_args,
            &porcelain_str,
            live_state.is_some(),
            env_porcelain.is_some(),
            env_rev.is_some(),
            no_spawn,
        ),
        // Explicitly refuse mutating git commands with exit 1 & plain-English Wot hint (§8.2).
        "commit" | "push" | "pull" | "fetch" | "merge" | "rebase" | "checkout" | "switch"
        | "reset" | "revert" | "cherry-pick" | "add" | "rm" | "mv" | "stash"
        | "init" | "clone" | "am" | "apply" | "clean" | "gc" | "prune" | "remote"
        | "config" => Err(format!(
            "mutating git command '{sub}' is disabled inside a Wot workspace. Use 'wot' commands instead (e.g. 'wot st', 'wot start', 'wot sync', 'wot submit')."
        )),
        other => Err(format!(
            "git command '{other}' is not supported inside a Wot workspace; use 'wot' commands instead (run 'wot --help')."
        )),
    }
}

fn handle_ls_files(ws_root: &Path, sub_args: &[String]) -> Result<u8, String> {
    let mut nul_delim = false;
    let mut only_others = false;
    let mut only_deleted_or_modified = false;
    let mut filters: Vec<String> = Vec::new();
    let mut seen_dashdash = false;

    for arg in sub_args {
        if !seen_dashdash && arg == "--" {
            seen_dashdash = true;
            continue;
        }
        if !seen_dashdash && arg.starts_with('-') {
            match arg.as_str() {
                "-z" => nul_delim = true,
                "-c" | "--cached" | "--full-name" | "-s" | "--stage" | "--exclude-standard" => {}
                "-o" | "--others" => only_others = true,
                "-d" | "--deleted" | "-m" | "--modified" => only_deleted_or_modified = true,
                other => {
                    return Err(format!(
                        "unsupported 'git ls-files {other}' flag in Wot workspace; use 'wot st'."
                    ));
                }
            }
        } else {
            filters.push(arg.trim_start_matches("./").trim_end_matches('/').to_owned());
        }
    }

    let mut paths = Vec::new();
    if only_others {
        if let Ok(extra) = env::var("WOT_GIT_LS_OTHERS") {
            paths.extend(
                extra
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned),
            );
        }
    } else if !only_deleted_or_modified {
        let scratch = ["target/", "node_modules/", ".venv/", "dist/"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        match list_unignored_workspace_files(ws_root, &scratch) {
            Ok(files) => paths.extend(files),
            Err(_) => collect_ws_files(ws_root, ws_root, &mut paths),
        }
    }

    paths.sort();
    paths.dedup();
    if !filters.is_empty() {
        paths.retain(|p| {
            filters
                .iter()
                .any(|f| f.is_empty() || p == f || p.starts_with(&format!("{f}/")))
        });
    }

    for p in paths {
        if nul_delim {
            print!("{p}\0");
        } else {
            println!("{p}");
        }
    }
    Ok(0)
}

fn collect_ws_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut ents: Vec<_> = rd.flatten().collect();
    ents.sort_by_key(|e| e.file_name());
    for ent in ents {
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if name_str == SENTINEL_WOT_WS || name_str == ".git" || name_str.starts_with(".wot-conflict.")
        {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            collect_ws_files(root, &path, out);
        } else if let Ok(rel) = path.strip_prefix(root) {
            let mut s = String::new();
            for (idx, comp) in rel.components().enumerate() {
                if idx > 0 {
                    s.push('/');
                }
                s.push_str(&comp.as_os_str().to_string_lossy());
            }
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
}

fn handle_diff(
    ws_root: &Path,
    sub_args: &[String],
    porcelain: &str,
    has_live_state: bool,
    has_env_porcelain: bool,
    has_env_rev: bool,
    no_spawn: bool,
) -> Result<u8, String> {
    let mut name_only = false;
    let mut stat = false;
    let mut quiet = false;
    let mut seen_dashdash = false;
    let mut path_filters: Vec<String> = Vec::new();

    for arg in sub_args {
        if !seen_dashdash && arg == "--" {
            seen_dashdash = true;
            continue;
        }
        if !seen_dashdash && arg.starts_with('-') {
            if arg.starts_with("--output") {
                return Err(
                    "mutating 'git diff --output' is disabled inside a Wot workspace. Use 'wot diff' instead."
                        .to_owned(),
                );
            }
            match arg.as_str() {
                "--name-only" => name_only = true,
                "--stat" | "--numstat" | "--shortstat" => stat = true,
                "--quiet" | "--exit-code" => quiet = true,
                "--cached" | "--staged" | "--no-ext-diff" | "--no-color" | "-p" | "--patch"
                | "-U0" => {}
                s if s.starts_with("-U") || s.starts_with("--unified=") => {}
                _ => {}
            }
        } else if seen_dashdash {
            path_filters.push(arg.trim_start_matches("./").trim_end_matches('/').to_owned());
        }
    }

    let raw_diff = env::var("WOT_GIT_DIFF").unwrap_or_default();
    if !has_live_state && !has_env_porcelain && !has_env_rev && raw_diff.is_empty() {
        return Err(if no_spawn {
            "WOT_SHIM_NO_SPAWN=1 requires WOT_GIT_DIFF, WOT_GIT_STATUS_PORCELAIN, or .wot-ws/shim-state.json for 'git diff'."
                .to_owned()
        } else {
            "workspace diff state is unavailable (missing .wot-ws/shim-state.json and WOT_GIT_DIFF)."
                .to_owned()
        });
    }
    let changed_paths: Vec<String> = porcelain
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_end();
            if trimmed.len() >= 4 {
                Some(trimmed[3..].trim().to_owned())
            } else {
                None
            }
        })
        .filter(|p| {
            path_filters.is_empty()
                || path_filters
                    .iter()
                    .any(|f| f.is_empty() || p == f || p.starts_with(&format!("{f}/")))
        })
        .collect();

    let has_diff = !raw_diff.is_empty() || !changed_paths.is_empty();
    if quiet {
        return Ok(u8::from(has_diff));
    }
    if name_only {
        for p in &changed_paths {
            println!("{p}");
        }
        return Ok(0);
    }
    if stat {
        if !changed_paths.is_empty() {
            for p in &changed_paths {
                println!(" {p} | changed");
            }
            println!(" {} file(s) changed", changed_paths.len());
        }
        return Ok(0);
    }
    if !raw_diff.is_empty() {
        print!("{raw_diff}");
        if !raw_diff.ends_with('\n') {
            println!();
        }
        return Ok(0);
    }
    if has_live_state && !changed_paths.is_empty() {
        if no_spawn {
            return Err(
                "live 'git diff' patch is disabled under WOT_SHIM_NO_SPAWN=1 (set WOT_GIT_DIFF or use --name-only/--stat/--quiet)."
                    .to_owned(),
            );
        }
        if env::var_os("WOT_SHIM_BOOTSTRAP").is_none() {
            let mut cmd = Command::new(find_sibling_wot_bin());
            cmd.arg("--ws")
                .arg(ws_root)
                .arg("diff")
                .env("WOT_SHIM_BOOTSTRAP", "1");
            for p in &path_filters {
                cmd.arg("-p").arg(p);
            }
            let out = cmd
                .output()
                .map_err(|e| format!("failed to run 'wot diff': {e}"))?;
            if !out.status.success() {
                return Err(format_cmd_failure("wot diff", &out));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            print!("{text}");
        }
    }
    Ok(0)
}

/// `true` for the few read-only spellings of `branch`, `tag`, `symbolic-ref` and `rev-list` that
/// build scripts use. Every other spelling is refused.
fn is_read_only_form(sub: &str, args: &[String]) -> bool {
    let is_head = |a: &str| a == "HEAD" || a == "@";
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match sub {
        "branch" => args == ["--show-current"],
        "symbolic-ref" => {
            args.iter().filter(|a| is_head(a)).count() == 1
                && args.iter().all(|a| is_head(a) || matches!(*a, "--short" | "-q" | "--quiet"))
        }
        "rev-list" => matches!(args.as_slice(), ["--count", h] | [h, "--count"] if is_head(h)),
        "tag" => matches!(
            args.as_slice(),
            ["--contains" | "--points-at", h] | ["-l" | "--list", "--contains" | "--points-at", h]
                if is_head(h)
        ),
        _ => false,
    }
}

/// Number of revisions reachable from `@`, for `git rev-list --count HEAD`.
fn count_head_ancestors(ws_root: &Path, no_spawn: bool) -> Result<u64, String> {
    if let Some(raw) = env::var("WOT_COMMIT_COUNT").ok().filter(|s| !s.is_empty()) {
        return raw
            .trim()
            .parse()
            .map_err(|_| format!("WOT_COMMIT_COUNT must be a whole number, got '{raw}'."));
    }
    if no_spawn || env::var_os("WOT_SHIM_BOOTSTRAP").is_some_and(|v| !v.is_empty()) {
        return Err("WOT_SHIM_NO_SPAWN=1 requires WOT_COMMIT_COUNT for 'git rev-list --count'.".to_owned());
    }
    let out = Command::new(find_sibling_wot_bin())
        .arg("--ws")
        .arg(ws_root)
        .args(["--json", "graph", "-r", "ancestors(@)"])
        .env("WOT_SHIM_BOOTSTRAP", "1")
        .output()
        .map_err(|e| format!("failed to run 'wot graph' to count revisions: {e}"))?;
    if !out.status.success() {
        return Err(format_cmd_failure("wot graph", &out));
    }
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .ok()
        .and_then(|v| v.get("entries").and_then(|e| e.as_array()).map(|e| e.len() as u64))
        .ok_or_else(|| "'wot graph' returned no revision list.".to_owned())
}

/// Parse `WOT_COMMIT_TIME` (Unix seconds) into nanoseconds.
fn parse_commit_time(raw: &str) -> Result<i64, String> {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|s| *s > 0)
        .and_then(|s| s.checked_mul(1_000_000_000))
        .ok_or_else(|| format!("WOT_COMMIT_TIME must be Unix seconds, got '{raw}'."))
}

/// The custom format given to `git log` or `git show`, if any.
fn requested_format(args: &[String]) -> Option<&str> {
    args.iter()
        .enumerate()
        .find_map(|(i, a)| {
            a.strip_prefix("--format=")
                .or_else(|| a.strip_prefix("--pretty="))
                .or_else(|| {
                    (a == "--format" || a == "--pretty")
                        .then(|| args.get(i + 1).map(String::as_str))
                        .flatten()
                        .filter(|v| v.contains('%'))
                })
        })
        .filter(|v| {
            !matches!(
                *v,
                "oneline" | "short" | "medium" | "full" | "fuller" | "reference" | "email" | "raw"
            )
        })
        .map(|v| {
            v.strip_prefix("format:")
                .or_else(|| v.strip_prefix("tformat:"))
                .unwrap_or(v)
        })
}

/// Value of `--date=<style>`, used by `%cd` and `%ad`.
fn requested_date_style(args: &[String]) -> &str {
    args.iter()
        .rev()
        .find_map(|a| a.strip_prefix("--date="))
        .unwrap_or("default")
}

/// What `git log` and `git show` can report about `@`.
struct CommitFields<'a> {
    rev: &'a str,
    short_rev: &'a str,
    desc: &'a str,
    author_name: &'a str,
    author_email: &'a str,
    commit_ns: Option<i64>,
    date_style: &'a str,
}

fn format_commit_date(commit_ns: i64, style: &str) -> Result<String, String> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = commit_ns.div_euclid(1_000_000_000);
    let (y, m, d, h, min, sec) = format_unix_secs_utc(commit_ns);
    Ok(match style {
        "short" => format!("{y:04}-{m:02}-{d:02}"),
        "iso" | "iso8601" => format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{sec:02} +0000"),
        "iso-strict" | "iso8601-strict" => {
            format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}+00:00")
        }
        "unix" => secs.to_string(),
        "raw" => format!("{secs} +0000"),
        "default" => {
            // 1970-01-01 was a Thursday.
            let day = DAYS[secs.div_euclid(86_400).rem_euclid(7) as usize];
            let month = MONTHS[(m - 1) as usize];
            format!("{day} {month} {d} {h:02}:{min:02}:{sec:02} {y:04} +0000")
        }
        other => {
            return Err(format!(
                "unsupported 'git --date={other}' style in Wot workspace; use short, iso, iso-strict, unix or raw."
            ));
        }
    })
}

/// Expand git pretty-format placeholders in one pass, so text that came from the commit is never
/// expanded again. Placeholders the workspace cannot answer are errors: printing them literally, or
/// inventing a date, would end up in a build's version string.
fn format_git_placeholders(fmt: &str, c: &CommitFields<'_>) -> Result<String, String> {
    let date = |style: &str| -> Result<String, String> {
        let ns = c.commit_ns.ok_or_else(|| {
            "commit time is unavailable; set WOT_COMMIT_TIME (Unix seconds) or run 'wot st' first."
                .to_owned()
        })?;
        format_commit_date(ns, style)
    };
    let mut lines = c.desc.lines();
    let subject = lines.next().unwrap_or("");
    let body = lines.collect::<Vec<_>>().join("\n");
    let body = body.trim_start_matches('\n');

    let mut out = String::with_capacity(fmt.len() + c.rev.len());
    let mut rest = fmt;
    while let Some(pos) = rest.find('%') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        let two = tail.get(..2).unwrap_or("");
        let used = match two {
            "an" | "cn" | "aN" | "cN" => {
                out.push_str(c.author_name);
                2
            }
            "ae" | "ce" | "aE" | "cE" => {
                out.push_str(c.author_email);
                2
            }
            // Wot stores one time per revision for the shim, so author and commit dates agree.
            "at" | "ct" => {
                out.push_str(&date("unix")?);
                2
            }
            "ai" | "ci" => {
                out.push_str(&date("iso")?);
                2
            }
            "aI" | "cI" => {
                out.push_str(&date("iso-strict")?);
                2
            }
            "as" | "cs" => {
                out.push_str(&date("short")?);
                2
            }
            "ad" | "cd" => {
                out.push_str(&date(c.date_style)?);
                2
            }
            _ => match tail.chars().next() {
                Some('H') => {
                    out.push_str(c.rev);
                    1
                }
                Some('h') => {
                    out.push_str(c.short_rev);
                    1
                }
                Some('s') => {
                    out.push_str(subject);
                    1
                }
                Some('b') => {
                    out.push_str(body);
                    1
                }
                Some('B') => {
                    out.push_str(c.desc);
                    1
                }
                Some('n') => {
                    out.push('\n');
                    1
                }
                Some('%') => {
                    out.push('%');
                    1
                }
                Some(other) => {
                    return Err(format!(
                        "unsupported git format placeholder '%{other}' in Wot workspace; use 'wot --json st' or 'wot --json graph'."
                    ));
                }
                None => {
                    out.push('%');
                    0
                }
            },
        };
        rest = &tail[used..];
    }
    out.push_str(rest);
    Ok(out)
}

// ─────────────────────────────── $TMPDIR Real Git Execution ───────────────────────────────

fn get_tmpdir_roots() -> Option<(PathBuf, PathBuf)> {
    let raw = env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let trimmed = strip_trailing_sep(&raw);
    let meta = fs::symlink_metadata(&trimmed).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let canon = fs::canonicalize(&trimmed).ok()?;
    Some((trimmed, canon))
}

fn strip_trailing_sep(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let trimmed = s.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        PathBuf::from("/")
    } else if trimmed.ends_with(':') {
        PathBuf::from(format!("{trimmed}\\"))
    } else {
        PathBuf::from(trimmed)
    }
}

fn find_default_real_git_bin() -> OsString {
    #[cfg(unix)]
    {
        OsString::from("/usr/bin/git")
    }
    #[cfg(windows)]
    {
        let self_canon = env::current_exe().ok().and_then(|p| fs::canonicalize(p).ok());
        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                let cand = dir.join("git.exe");
                if cand.is_file() {
                    let cand_canon = fs::canonicalize(&cand).ok();
                    if self_canon.as_ref().is_some_and(|s| cand_canon.as_ref() == Some(s)) {
                        continue;
                    }
                    return cand.into_os_string();
                }
            }
        }
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(pf) = env::var_os(env_key).filter(|v| !v.is_empty()) {
                let cand = PathBuf::from(pf).join("Git").join("cmd").join("git.exe");
                if cand.is_file() {
                    return cand.into_os_string();
                }
            }
        }
        OsString::from("git.exe")
    }
}

fn is_dangerous_git_config_key(raw_spec: &str) -> bool {
    let key_part = raw_spec.split_once('=').map_or(raw_spec, |(k, _)| k);
    let key = key_part.trim().to_ascii_lowercase();
    matches!(
        key.as_str(),
        "core.hookspath"
            | "core.fsmonitor"
            | "core.sshcommand"
            | "core.askpass"
            | "credential.helper"
            | "protocol.ext.allow"
            | "uploadpack.packobjectshook"
            | "init.templatedir"
            | "core.pager"
            | "core.editor"
    ) || key.starts_with("alias.")
}

fn validate_caller_global_config_args(passthrough: &[String]) -> Result<(), String> {
    let mut i = 0;
    while i < passthrough.len() {
        let arg = &passthrough[i];
        if arg == "-c" || arg == "--config-env" {
            if let Some(spec) = passthrough.get(i + 1)
                && is_dangerous_git_config_key(spec)
            {
                return Err(format!("refusing dangerous git config override '{spec}'"));
            }
            i += 2;
            continue;
        }
        if let Some(spec) = arg.strip_prefix("-c")
            && !spec.is_empty()
            && is_dangerous_git_config_key(spec)
        {
            return Err(format!("refusing dangerous git config override '{arg}'"));
        }
        if let Some(spec) = arg.strip_prefix("--config-env=")
            && is_dangerous_git_config_key(spec)
        {
            return Err(format!("refusing dangerous git config override '{arg}'"));
        }
        i += 1;
    }
    Ok(())
}

fn is_local_clone_source(src: &str) -> bool {
    if src.contains("://") {
        return false;
    }
    // Distinguish SCP syntax (`user@host:path` or `host:path`) from Windows drive paths (`C:\...`).
    if let Some((before_colon, _)) = src.split_once(':')
        && !before_colon.is_empty()
        && !before_colon.contains('/')
        && !before_colon.contains('\\')
        && before_colon.len() > 1
    {
        return false;
    }
    true
}

fn strip_file_url_path(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("file://")?;
    #[cfg(windows)]
    {
        // `file:///C:/path` -> `C:/path`
        let bytes = rest.as_bytes();
        if bytes.len() >= 3 && bytes[0] == b'/' && bytes[2] == b':' && bytes[1].is_ascii_alphabetic() {
            return Some(&rest[1..]);
        }
    }
    Some(rest)
}

fn run_tmpdir_real_git(cwd: &Path, parsed: &ParsedGitArgs) -> Result<u8, String> {
    validate_caller_global_config_args(&parsed.sub_arg_positions_in_passthrough)?;

    let (raw_tmp, canon_tmp) =
        get_tmpdir_roots().ok_or_else(|| "$TMPDIR is unavailable or is a symlink".to_owned())?;

    // Resolve cwd without following symlinks (unless outside $TMPDIR and -C overrides? Wait:
    // if -C is provided, what if cwd itself is outside $TMPDIR? Wait: verify cwd if no -C, or
    // verify cwd if -C is relative!).
    let mut active_dir = if parsed.c_dirs.is_empty()
        || parsed
            .c_dirs
            .first()
            .is_some_and(|c| !Path::new(c).is_absolute())
    {
        verify_path_under_tmpdir_nofollow(
            &canon_tmp,
            cwd,
            &raw_tmp,
            &canon_tmp,
            false,
            true,
        )?
    } else {
        canon_tmp.clone()
    };

    let mut verified_c_dirs = Vec::new();
    for c in &parsed.c_dirs {
        let verified = verify_path_under_tmpdir_nofollow(
            &active_dir,
            Path::new(c),
            &raw_tmp,
            &canon_tmp,
            false,
            true,
        )?;
        active_dir = verified.clone();
        verified_c_dirs.push(verified);
    }

    let is_init_or_clone = matches!(parsed.subcommand.as_deref(), Some("init" | "clone"));
    let verified_git_dir = match parsed.git_dir.as_deref() {
        Some(gd) => Some(verify_path_under_tmpdir_nofollow(
            &active_dir,
            Path::new(gd),
            &raw_tmp,
            &canon_tmp,
            is_init_or_clone,
            true,
        )?),
        None => None,
    };

    let verified_work_tree = match parsed.work_tree.as_deref() {
        Some(wt) => Some(verify_path_under_tmpdir_nofollow(
            &active_dir,
            Path::new(wt),
            &raw_tmp,
            &canon_tmp,
            is_init_or_clone,
            true,
        )?),
        None => None,
    };

    // For `git init` and `git clone`, enforce `$TMPDIR` + O_NOFOLLOW boundaries on
    // `--separate-git-dir`, `-c` overrides, and positional source/destination paths.
    if is_init_or_clone {
        let is_clone = parsed.subcommand.as_deref() == Some("clone");
        let mut clone_positionals: Vec<&str> = Vec::new();
        let mut after_double_dash = false;
        let mut i = 0;
        while i < parsed.sub_args.len() {
            let arg = &parsed.sub_args[i];
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if !after_double_dash && arg.starts_with('-') {
                if arg == "--separate-git-dir" {
                    let next = parsed
                        .sub_args
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --separate-git-dir".to_owned())?;
                    let _ = verify_path_under_tmpdir_nofollow(
                        &active_dir,
                        Path::new(next),
                        &raw_tmp,
                        &canon_tmp,
                        true,
                        true,
                    )?;
                    i += 2;
                    continue;
                }
                if let Some(sep) = arg.strip_prefix("--separate-git-dir=") {
                    let _ = verify_path_under_tmpdir_nofollow(
                        &active_dir,
                        Path::new(sep),
                        &raw_tmp,
                        &canon_tmp,
                        true,
                        true,
                    )?;
                    i += 1;
                    continue;
                }
                if is_clone && (arg == "-c" || arg == "--config") {
                    let spec = parsed
                        .sub_args
                        .get(i + 1)
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    if is_dangerous_git_config_key(spec) {
                        return Err(format!("refusing dangerous git config override '{spec}'"));
                    }
                    i += 2;
                    continue;
                }
                if is_clone
                    && let Some(spec) = arg
                        .strip_prefix("-c")
                        .filter(|s| !s.is_empty())
                        .or_else(|| arg.strip_prefix("--config="))
                    && is_dangerous_git_config_key(spec)
                {
                    return Err(format!("refusing dangerous git config override '{arg}'"));
                }
                if matches!(
                    arg.as_str(),
                    "-o"
                        | "--origin"
                        | "-b"
                        | "--branch"
                        | "-u"
                        | "--upload-pack"
                        | "--reference"
                        | "--reference-if-able"
                        | "--depth"
                        | "--shallow-since"
                        | "--shallow-exclude"
                        | "-j"
                        | "--jobs"
                        | "--filter"
                        | "--server-option"
                        | "--bundle-uri"
                        | "--template"
                        | "--initial-branch"
                        | "--shared"
                        | "--object-format"
                        | "--ref-format"
                ) {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if is_clone {
                clone_positionals.push(arg.as_str());
            } else {
                let _ = verify_path_under_tmpdir_nofollow(
                    &active_dir,
                    Path::new(arg),
                    &raw_tmp,
                    &canon_tmp,
                    true,
                    true,
                )?;
            }
            i += 1;
        }
        if is_clone {
            if let Some(&src) = clone_positionals.first() {
                if let Some(file_path) = strip_file_url_path(src) {
                    let _ = verify_path_under_tmpdir_nofollow(
                        &active_dir,
                        Path::new(file_path),
                        &raw_tmp,
                        &canon_tmp,
                        false,
                        false,
                    )?;
                } else if is_local_clone_source(src) {
                    let _ = verify_path_under_tmpdir_nofollow(
                        &active_dir,
                        Path::new(src),
                        &raw_tmp,
                        &canon_tmp,
                        false,
                        false,
                    )?;
                }
            }
            if let Some(&dst) = clone_positionals.get(1) {
                let _ = verify_path_under_tmpdir_nofollow(
                    &active_dir,
                    Path::new(dst),
                    &raw_tmp,
                    &canon_tmp,
                    true,
                    true,
                )?;
            }
        }
    }

    let real_git_bin = env::var_os("WOT_REAL_GIT_BIN")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(find_default_real_git_bin);

    let mut cmd = Command::new(&real_git_bin);
    cmd.current_dir(&active_dir);

    // Strip ALL GIT_* override environment variables (§8.2, §24.2).
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }

    for c in &verified_c_dirs {
        cmd.arg("-C").arg(c);
    }
    if let Some(ref gd) = verified_git_dir {
        cmd.arg("--git-dir").arg(gd);
    }
    if let Some(ref wt) = verified_work_tree {
        cmd.arg("--work-tree").arg(wt);
    }
    for g in &parsed.sub_arg_positions_in_passthrough {
        cmd.arg(g);
    }

    // Hardened git configuration flags placed LAST so they override any earlier `-c` (§8.2).
    let hooks_null = if cfg!(windows) {
        "core.hooksPath=NUL"
    } else {
        "core.hooksPath=/dev/null"
    };
    cmd.arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg(hooks_null)
        .arg("-c")
        .arg("protocol.ext.allow=never");

    if let Some(ref sub) = parsed.subcommand {
        cmd.arg(sub);
    }
    for a in &parsed.sub_args {
        cmd.arg(a);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to execute '{}': {e}", real_git_bin.to_string_lossy()))?;
    Ok(u8::try_from(status.code().unwrap_or(1)).unwrap_or(1))
}

#[cfg(windows)]
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    p.to_path_buf()
}

#[cfg(windows)]
fn strip_prefix_ci<'a>(path: &'a Path, prefix: &Path) -> Option<Vec<Component<'a>>> {
    let p_comps: Vec<Component<'a>> = path.components().collect();
    let pre_comps: Vec<Component<'_>> = prefix.components().collect();
    if p_comps.len() < pre_comps.len() {
        return None;
    }
    for (pc, bc) in p_comps.iter().zip(pre_comps.iter()) {
        if !pc
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&bc.as_os_str().to_string_lossy())
        {
            return None;
        }
    }
    Some(p_comps[pre_comps.len()..].to_vec())
}

/// Verify every component of `input` (relative to `base_dir`) lies strictly under `$TMPDIR`
/// without following ANY symlinks (`O_NOFOLLOW` on Unix).
fn verify_path_under_tmpdir_nofollow(
    base_dir: &Path,
    input: &Path,
    raw_tmp: &Path,
    canon_tmp: &Path,
    allow_missing_leaf: bool,
    require_dir: bool,
) -> Result<PathBuf, String> {
    let joined = if input.is_absolute() {
        input.to_path_buf()
    } else {
        base_dir.join(input)
    };

    // Match initial prefix against `canon_tmp` or `raw_tmp` (allowing macOS `/var -> /private/var`
    // and Windows verbatim `\\?\` / 8.3 short paths for $TMPDIR itself, while verifying every
    // component INSIDE $TMPDIR with O_NOFOLLOW / reparse-point checks).
    #[cfg(unix)]
    let rel_after_tmp: Vec<Component<'_>> = if let Ok(rel) = joined.strip_prefix(canon_tmp) {
        rel.components().collect()
    } else if let Ok(rel) = joined.strip_prefix(raw_tmp) {
        rel.components().collect()
    } else {
        return Err(format!(
            "refusing git path '{}' outside $TMPDIR ('{}')",
            joined.display(),
            canon_tmp.display()
        ));
    };

    #[cfg(windows)]
    let joined_clean = strip_verbatim(&joined);
    #[cfg(windows)]
    let canon_clean = strip_verbatim(canon_tmp);
    #[cfg(windows)]
    let raw_clean = strip_verbatim(raw_tmp);
    #[cfg(windows)]
    let rel_after_tmp: Vec<Component<'_>> = strip_prefix_ci(&joined_clean, &canon_clean)
        .or_else(|| strip_prefix_ci(&joined_clean, &raw_clean))
        .ok_or_else(|| {
            format!(
                "refusing git path '{}' outside $TMPDIR ('{}')",
                joined.display(),
                canon_clean.display()
            )
        })?;
    #[cfg(not(any(unix, windows)))]
    let rel_after_tmp: Vec<Component<'_>> = if let Ok(rel) = joined.strip_prefix(canon_tmp) {
        rel.components().collect()
    } else if let Ok(rel) = joined.strip_prefix(raw_tmp) {
        rel.components().collect()
    } else {
        return Err(format!(
            "refusing git path '{}' outside $TMPDIR ('{}')",
            joined.display(),
            canon_tmp.display()
        ));
    };

    #[cfg(unix)]
    {
        use nix::errno::Errno;
        use nix::fcntl::{OFlag, open, openat};
        use nix::sys::stat::{Mode, fstat};
        use std::os::fd::OwnedFd;

        let mut cur_path = canon_tmp.to_path_buf();
        let mut cur_fd: OwnedFd = open(
            canon_tmp,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("cannot open $TMPDIR '{}' with O_NOFOLLOW: {e}", canon_tmp.display()))?;

        let total = rel_after_tmp.len();
        for (idx, comp) in rel_after_tmp.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur_path == canon_tmp {
                        return Err(format!(
                            "refusing path '{}' that escapes $TMPDIR via '..'",
                            joined.display()
                        ));
                    }
                    cur_path.pop();
                    cur_fd = open(
                        &cur_path,
                        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        format!(
                            "cannot reopen parent '{}' with O_NOFOLLOW: {e}",
                            cur_path.display()
                        )
                    })?;
                }
                Component::Normal(name) => {
                    // Do not pass O_DIRECTORY to openat(..., O_NOFOLLOW) so macOS/BSD returns
                    // ELOOP on symlinks to directories rather than masking them as ENOTDIR.
                    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
                    match openat(&cur_fd, name, flags, Mode::empty()) {
                        Ok(child_fd) => {
                            let st = fstat(&child_fd)
                                .map_err(|e| format!("fstat failed for '{}': {e}", name.to_string_lossy()))?;
                            let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                            if (!is_last || require_dir) && !is_dir {
                                return Err(format!(
                                    "refusing non-directory path component '{}' in '{}'",
                                    name.to_string_lossy(),
                                    joined.display()
                                ));
                            }
                            cur_path.push(name);
                            cur_fd = child_fd;
                        }
                        Err(Errno::ELOOP) => {
                            return Err(format!(
                                "refusing symlink path component '{}' in '{}' (O_NOFOLLOW)",
                                name.to_string_lossy(),
                                joined.display()
                            ));
                        }
                        Err(Errno::ENOENT) if allow_missing_leaf && is_last => {
                            cur_path.push(name);
                        }
                        Err(Errno::ENOTDIR) => {
                            return Err(format!(
                                "refusing non-directory component '{}' in '{}'",
                                name.to_string_lossy(),
                                joined.display()
                            ));
                        }
                        Err(e) => {
                            return Err(format!(
                                "cannot access '{}' under $TMPDIR (O_NOFOLLOW): {e}",
                                joined.display()
                            ));
                        }
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("invalid path component in '{}'", joined.display()));
                }
            }
        }
        Ok(cur_path)
    }

    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        let root_base = canon_clean.clone();
        #[cfg(not(windows))]
        let root_base = canon_tmp.to_path_buf();

        let mut cur_path = root_base.clone();
        let total = rel_after_tmp.len();
        for (idx, comp) in rel_after_tmp.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur_path == root_base {
                        return Err("path escapes $TMPDIR".to_owned());
                    }
                    cur_path.pop();
                }
                Component::Normal(name) => {
                    cur_path.push(name);
                    match fs::symlink_metadata(&cur_path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(format!(
                                    "refusing symlink component '{}'",
                                    cur_path.display()
                                ));
                            }
                            #[cfg(windows)]
                            {
                                use std::os::windows::fs::MetadataExt;
                                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                                    return Err(format!(
                                        "refusing symlink component '{}' (reparse point)",
                                        cur_path.display()
                                    ));
                                }
                            }
                            if (!is_last || require_dir) && !meta.is_dir() {
                                return Err(format!(
                                    "expected directory at '{}'",
                                    cur_path.display()
                                ));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_missing_leaf && is_last => {}
                        Err(e) => return Err(format!("cannot access '{}': {e}", cur_path.display())),
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err("invalid path component".to_owned());
                }
            }
        }
        Ok(cur_path)
    }
}
