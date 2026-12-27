//! `wot-git-shim` — Read-only `git` stand-in for build scripts and agent sandboxes
//! (§8.2, §23 G4a, §24.2).
//!
//! * Inside a Wot workspace (detected via `.wot-ws`, `WOT_WORKSPACE`, or `WOT_REV`):
//!   - Answers read-only git queries (`rev-parse`, `status --porcelain`, `log -n 1`,
//!     `describe --always`, `show -s --format=...`).
//!   - Fails instead of inventing an answer the workspace does not have.
//!   - Refuses all mutating git commands with exit `1` and a plain-English Wot hint.
//! * For configured `[workspace].scratch_paths` subtrees inside a Wot workspace and real git
//!   repositories under `$TMPDIR`:
//!   - Verifies EVERY path component of `cwd`, `-C`, `--git-dir`, `--work-tree`, and `init`/`clone`
//!     targets without following symlinks (`O_NOFOLLOW` on Unix) and rejects symlink escapes or
//!     paths outside the verified root (`scratch_root` or `$TMPDIR`).
//!   - Strips ALL `GIT_*` override environment variables.
//!   - Spawns `real_git_bin` (`/usr/bin/git` or `WOT_REAL_GIT_BIN`) with
//!     `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`.

use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use wot_cache_mount::plain::list_unignored_workspace_files;
use wot_derived::RepoConfig;
use wot_model::{SENTINEL_WOT_WS, ScratchPathMatcher, normalize_scratch_pattern};
use wot_workstation::ShimState;

const DEFAULT_SCRATCH_PATHS: &[&str] = &["target/", "node_modules/", ".venv/", "dist/"];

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

    // 1. Route commands targeting a configured `[workspace].scratch_paths` subtree inside an
    // enclosing Wot workspace (walking past nested `.git` directories inside scratch) through
    // verified, root-jailed real git execution. Any symlink/path escape fails closed here.
    if let Some((ws_root, scratch_root)) =
        find_enclosing_wot_ws_with_scratch(&effective_dir, &parsed)
    {
        return run_scratch_real_git(&cwd, &effective_dir, &parsed, &ws_root, &scratch_root);
    }

    let has_wot_marker = find_wot_ws_marker(&effective_dir).is_some();
    let explicit_target_in_wot_ws = if parsed.c_dirs.is_empty() {
        resolve_explicit_clone_or_init_dest(&effective_dir, &parsed)
            .map(|tgt| find_enclosing_wot_ws_ignoring_git(&tgt).is_some())
    } else {
        None
    };
    let has_enclosing_wot_marker = explicit_target_in_wot_ws.unwrap_or_else(|| {
        has_wot_marker || find_enclosing_wot_ws_ignoring_git(&effective_dir).is_some()
    });
    let has_git_dir = find_git_dir_marker(&effective_dir).is_some()
        || parsed.git_dir.is_some()
        || matches!(parsed.subcommand.as_deref(), Some("init" | "clone"));
    let has_wot_env = env::var_os("WOT_WORKSPACE").is_some_and(|v| !v.is_empty())
        || env::var_os("WOT_REV").is_some_and(|v| !v.is_empty());

    // 2. Route real git repositories under $TMPDIR (when no enclosing .wot-ws marker applies
    // and it's targeting a real git repo or init/clone).
    if !has_enclosing_wot_marker
        && is_candidate_in_tmpdir(&effective_dir, &parsed)
        && (has_git_dir || !has_wot_env)
    {
        return run_tmpdir_real_git(&cwd, &effective_dir, &parsed);
    }

    // 3. If inside a Wot workspace (via .wot-ws marker or WOT_WORKSPACE / WOT_REV), handle
    // read-only queries and refuse mutating commands.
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

    // 4. Refuse nested `.git` directories inside an enclosing Wot workspace outside scratch_paths.
    if has_enclosing_wot_marker {
        return Err(format!(
            "refusing to run git in '{}' (inside a Wot workspace outside configured [workspace].scratch_paths).",
            effective_dir.display()
        ));
    }

    // 5. Reject anything else (neither a Wot workspace nor a verified $TMPDIR real git repo).
    if is_candidate_in_tmpdir(&effective_dir, &parsed) {
        return run_tmpdir_real_git(&cwd, &effective_dir, &parsed);
    }

    Err(format!(
        "refusing to run git in '{}' (outside a Wot workspace and outside $TMPDIR).",
        effective_dir.display()
    ))
}

fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_real_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    meta.is_dir()
}

fn find_wot_ws_marker(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if !is_symlink_or_reparse(&cur) && is_real_dir(&cur.join(SENTINEL_WOT_WS)) {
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

/// Walk upward from `start` past nested `.git` directories to find an enclosing Wot workspace root.
fn find_enclosing_wot_ws_ignoring_git(start: &Path) -> Option<PathBuf> {
    let mut cur = normalize_lexical(start);
    loop {
        if !is_symlink_or_reparse(&cur) && is_real_dir(&cur.join(SENTINEL_WOT_WS)) {
            return Some(cur);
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

fn resolve_against(base: &Path, input: &Path) -> PathBuf {
    if input.is_absolute() {
        input.to_path_buf()
    } else {
        base.join(input)
    }
}

fn is_init_clone_option_with_value(arg: &str) -> bool {
    matches!(
        arg,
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
            | "--separate-git-dir"
            | "-c"
            | "--config"
            | "--config-env"
    )
}

fn extract_clone_positionals(sub_args: &[String]) -> (Option<&str>, Option<&str>) {
    let mut pos: Vec<&str> = Vec::new();
    let mut after_double_dash = false;
    let mut i = 0;
    while i < sub_args.len() {
        let arg = &sub_args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if is_init_clone_option_with_value(arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        pos.push(arg.as_str());
        i += 1;
    }
    (pos.first().copied(), pos.get(1).copied())
}

fn extract_init_positional(sub_args: &[String]) -> Option<&str> {
    let mut after_double_dash = false;
    let mut i = 0;
    while i < sub_args.len() {
        let arg = &sub_args[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if is_init_clone_option_with_value(arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        return Some(arg.as_str());
    }
    None
}

fn default_clone_stem(src: &str) -> Option<&str> {
    let trimmed = src.trim_end_matches(['/', '\\']);
    let last = trimmed.rsplit(['/', '\\', ':']).next().unwrap_or(trimmed);
    let stem = last.strip_suffix(".git").unwrap_or(last);
    if stem.is_empty() || stem == "." || stem == ".." {
        None
    } else {
        Some(stem)
    }
}

fn resolve_clone_dest(effective_dir: &Path, parsed: &ParsedGitArgs) -> Option<PathBuf> {
    if parsed.subcommand.as_deref() != Some("clone") {
        return None;
    }
    let (src, dst) = extract_clone_positionals(&parsed.sub_args);
    if let Some(d) = dst {
        return Some(resolve_against(effective_dir, Path::new(d)));
    }
    let stem = default_clone_stem(src?)?;
    Some(effective_dir.join(stem))
}

fn resolve_init_dest(effective_dir: &Path, parsed: &ParsedGitArgs) -> Option<PathBuf> {
    if parsed.subcommand.as_deref() != Some("init") {
        return None;
    }
    let dir = extract_init_positional(&parsed.sub_args)?;
    Some(resolve_against(effective_dir, Path::new(dir)))
}

fn resolve_explicit_clone_or_init_dest(
    effective_dir: &Path,
    parsed: &ParsedGitArgs,
) -> Option<PathBuf> {
    match parsed.subcommand.as_deref() {
        Some("clone") => {
            let (_, dst) = extract_clone_positionals(&parsed.sub_args);
            dst.map(|d| resolve_against(effective_dir, Path::new(d)))
        }
        Some("init") => resolve_init_dest(effective_dir, parsed),
        _ => None,
    }
}

static WARNED_CONFIG_PATHS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

/// Load `[workspace].scratch_paths` from `<ws_root>/.wot/config.toml` merged with defaults,
/// returning `(paths, optional_warning)` when `.wot/config.toml` exists but cannot be read/parsed.
fn load_workspace_scratch_paths_with_warning(ws_root: &Path) -> (Vec<String>, Option<String>) {
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        if let Some(norm) = normalize_scratch_pattern(raw)
            && !out.iter().any(|existing: &String| existing == &norm)
        {
            out.push(norm);
        }
    };
    for def in DEFAULT_SCRATCH_PATHS {
        push_unique(def);
    }
    let dot_wot = ws_root.join(".wot");
    match fs::symlink_metadata(&dot_wot) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (out, None),
        Err(e) => {
            return (
                out,
                Some(format!(
                    "could not inspect .wot directory (falling back to default scratch_paths): {e}"
                )),
            );
        }
        Ok(meta) => {
            if is_symlink_or_reparse(&dot_wot) {
                return (
                    out,
                    Some(
                        "ignoring .wot/config.toml: .wot is a symlink (falling back to default scratch_paths)"
                            .to_owned(),
                    ),
                );
            }
            if !meta.is_dir() {
                return (
                    out,
                    Some(
                        "ignoring .wot/config.toml: .wot is not a directory (falling back to default scratch_paths)"
                            .to_owned(),
                    ),
                );
            }
        }
    }
    let cfg_path = dot_wot.join("config.toml");
    match fs::symlink_metadata(&cfg_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (out, None),
        Err(e) => (
            out,
            Some(format!(
                "could not inspect .wot/config.toml (falling back to default scratch_paths): {e}"
            )),
        ),
        Ok(_) if is_symlink_or_reparse(&cfg_path) => (
            out,
            Some(
                "ignoring .wot/config.toml: file is a symlink (falling back to default scratch_paths)"
                    .to_owned(),
            ),
        ),
        Ok(_) => match read_small_file_nofollow_result(&cfg_path, 1024 * 1024) {
            Err(e) => (
                out,
                Some(format!(
                    "could not read .wot/config.toml (falling back to default scratch_paths): {e}"
                )),
            ),
            Ok(text) => match RepoConfig::from_toml_layers(Some(&text), None) {
                Ok(cfg) => {
                    for sp in &cfg.workspace.scratch_paths {
                        push_unique(sp);
                    }
                    (out, None)
                }
                Err(e) => (
                    out,
                    Some(format!(
                        "invalid .wot/config.toml (falling back to default scratch_paths): {e}"
                    )),
                ),
            },
        },
    }
}

/// Load `[workspace].scratch_paths` from `<ws_root>/.wot/config.toml` merged with defaults,
/// normalized to `/`-separated relative patterns without leading/trailing `/`.
fn load_workspace_scratch_paths(ws_root: &Path) -> Vec<String> {
    let (paths, warning) = load_workspace_scratch_paths_with_warning(ws_root);
    if let Some(msg) = warning {
        let cfg_path = ws_root.join(".wot").join("config.toml");
        let set = WARNED_CONFIG_PATHS.get_or_init(|| Mutex::new(HashSet::new()));
        let first_time = set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cfg_path);
        if first_time {
            eprintln!("wot-git-shim: warning: {msg}");
        }
    }
    paths
}

fn compile_scratch_matcher(patterns: &[String]) -> ScratchPathMatcher {
    #[cfg(windows)]
    {
        ScratchPathMatcher::from_lossy_case_insensitive(patterns)
    }
    #[cfg(not(windows))]
    {
        ScratchPathMatcher::from_lossy(patterns)
    }
}

fn relative_posix_under(root: &Path, target: &Path) -> Option<String> {
    let norm_root = strip_verbatim(&normalize_lexical(root));
    let norm_target = strip_verbatim(&normalize_lexical(target));
    let rel_comps = strip_prefix_platform(&norm_target, &norm_root)?;
    let mut parts = Vec::with_capacity(rel_comps.len());
    for c in rel_comps {
        match c {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn scratch_match_for_path(target: &Path) -> Option<(PathBuf, PathBuf)> {
    let ws_root = find_enclosing_wot_ws_ignoring_git(target)?;
    let rel = relative_posix_under(&ws_root, target)?;
    if rel.is_empty() {
        return None;
    }
    let scratch_paths = load_workspace_scratch_paths(&ws_root);
    let matcher = compile_scratch_matcher(&scratch_paths);
    let matched = matcher.matched_root_prefix(&rel)?;
    let mut scratch_root = ws_root.clone();
    for seg in matched.split('/') {
        scratch_root.push(seg);
    }
    Some((ws_root, scratch_root))
}

/// Detect whether `effective_dir` (or an explicit `clone`/`init`/`--git-dir`+`--work-tree` target)
/// lies under a configured `[workspace].scratch_paths` subtree inside an enclosing Wot workspace.
///
/// Returns `Some((ws_root, scratch_root))`; the caller must then run `run_scratch_real_git`, which
/// enforces strict `O_NOFOLLOW` / reparse-point and root-containment checks (failing closed on any
/// symlink escape or out-of-scratch `--git-dir` / `--work-tree` / `clone` target).
fn find_enclosing_wot_ws_with_scratch(
    effective_dir: &Path,
    parsed: &ParsedGitArgs,
) -> Option<(PathBuf, PathBuf)> {
    if let Some(found) = scratch_match_for_path(effective_dir) {
        return Some(found);
    }
    if let Some(dest) =
        resolve_clone_dest(effective_dir, parsed).or_else(|| resolve_init_dest(effective_dir, parsed))
        && let Some(found) = scratch_match_for_path(&dest)
    {
        return Some(found);
    }
    if let (Some(gd), Some(wt)) = (parsed.git_dir.as_deref(), parsed.work_tree.as_deref()) {
        let gd_path = resolve_against(effective_dir, Path::new(gd));
        let wt_path = resolve_against(effective_dir, Path::new(wt));
        if let (Some((ws1, sr1)), Some((ws2, sr2))) =
            (scratch_match_for_path(&gd_path), scratch_match_for_path(&wt_path))
            && ws1 == ws2
            && sr1 == sr2
        {
            return Some((ws1, sr1));
        }
    }
    None
}

fn resolve_deepest_existing_ancestor(p: &Path) -> Option<PathBuf> {
    let mut cur = p.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    loop {
        if cur.exists() {
            let mut resolved = fs::canonicalize(&cur).ok()?;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return Some(resolved);
        }
        let name = cur.file_name()?.to_os_string();
        tail.push(name);
        if !cur.pop() {
            return None;
        }
    }
}

fn is_path_candidate_under_root(p: &Path, raw_root: &Path, canon_root: &Path) -> bool {
    let norm = normalize_lexical(p);
    let norm_clean = strip_verbatim(&norm);
    let raw_clean = strip_verbatim(raw_root);
    let canon_clean = strip_verbatim(canon_root);
    if path_starts_with_platform(&norm_clean, &raw_clean)
        || path_starts_with_platform(&norm_clean, &canon_clean)
    {
        return true;
    }
    if let Some(resolved) = resolve_deepest_existing_ancestor(&norm) {
        let resolved_clean = strip_verbatim(&resolved);
        if path_starts_with_platform(&resolved_clean, &canon_clean)
            || path_starts_with_platform(&resolved_clean, &raw_clean)
        {
            return true;
        }
    }
    false
}

fn is_candidate_in_tmpdir(effective_dir: &Path, parsed: &ParsedGitArgs) -> bool {
    let Some((raw_tmp, canon_tmp)) = get_tmpdir_roots() else {
        return false;
    };
    if is_path_candidate_under_root(effective_dir, &raw_tmp, &canon_tmp) {
        return true;
    }
    if let Some(ref gd) = parsed.git_dir {
        let p = resolve_against(effective_dir, Path::new(gd));
        if is_path_candidate_under_root(&p, &raw_tmp, &canon_tmp) {
            return true;
        }
    }
    if let Some(dst) = resolve_clone_dest(effective_dir, parsed)
        && is_path_candidate_under_root(&dst, &raw_tmp, &canon_tmp)
    {
        return true;
    }
    if let Some(init_dir) = resolve_init_dest(effective_dir, parsed)
        && is_path_candidate_under_root(&init_dir, &raw_tmp, &canon_tmp)
    {
        return true;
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

fn wot_exe_name() -> &'static str {
    if cfg!(windows) { "wot.exe" } else { "wot" }
}

fn default_user_bin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let push_dir = |dirs: &mut Vec<PathBuf>, cand: PathBuf| {
        if !cand.as_os_str().is_empty() && !dirs.contains(&cand) {
            dirs.push(cand);
        }
    };
    #[cfg(windows)]
    {
        if let Some(up) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(up);
            push_dir(&mut dirs, p.join(".local").join("bin"));
            push_dir(&mut dirs, p.join(".cargo").join("bin"));
        }
        if let Some(la) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            push_dir(&mut dirs, PathBuf::from(la).join("wot").join("bin"));
        }
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(home);
            push_dir(&mut dirs, p.join(".local").join("bin"));
            push_dir(&mut dirs, p.join(".cargo").join("bin"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(home);
            push_dir(&mut dirs, p.join(".local").join("bin"));
            push_dir(&mut dirs, p.join(".cargo").join("bin"));
        }
    }
    dirs
}

fn resolve_wot_bin(
    wot_bin_env: Option<OsString>,
    current_exe: Option<PathBuf>,
    path_env: Option<OsString>,
    user_bin_dirs: &[PathBuf],
) -> PathBuf {
    let bin_name = wot_exe_name();
    if let Some(raw) = wot_bin_env {
        let s = raw.to_string_lossy();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return cand;
            }
        }
        if let Ok(canon) = fs::canonicalize(&exe)
            && let Some(dir) = canon.parent()
        {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    if let Some(pv) = path_env {
        for dir in env::split_paths(&pv) {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    for dir in user_bin_dirs {
        let cand = dir.join(bin_name);
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from(bin_name)
}

fn find_sibling_wot_bin() -> PathBuf {
    resolve_wot_bin(
        env::var_os("WOT_BIN"),
        env::current_exe().ok(),
        env::var_os("PATH"),
        &default_user_bin_dirs(),
    )
}

fn format_wot_spawn_error(prefix: &str, err: &std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::NotFound {
        format!(
            "{prefix}: {err} (set WOT_BIN=/path/to/wot or add wot's directory to PATH)"
        )
    } else {
        format!("{prefix}: {err}")
    }
}

fn is_no_spawn_mode() -> bool {
    env::var("WOT_SHIM_NO_SPAWN").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn entry_mtime(p: &Path) -> Option<SystemTime> {
    fs::symlink_metadata(p).ok()?.modified().ok()
}

fn read_small_file_nofollow_result(path: &Path, max_bytes: u64) -> Result<String, String> {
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
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_owned());
    }
    if meta.len() > max_bytes {
        return Err(format!("exceeds {max_bytes} bytes"));
    }
    let mut buf = String::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    f.read_to_string(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn dir_has_newer_mtime(
    dir: &Path,
    rel_prefix: &str,
    scratch_matcher: &ScratchPathMatcher,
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
        if matches!(name_s.as_ref(), SENTINEL_WOT_WS | ".git") {
            continue;
        }
        let entry_rel = if rel_prefix.is_empty() {
            name_s.into_owned()
        } else {
            format!("{rel_prefix}/{name_s}")
        };
        if scratch_matcher.is_match(&entry_rel) {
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
            && dir_has_newer_mtime(&path, &entry_rel, scratch_matcher, ref_time, depth + 1, budget)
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
    let scratch_paths = load_workspace_scratch_paths(ws_root);
    let scratch_matcher = compile_scratch_matcher(&scratch_paths);
    let mut budget = 1024usize;
    dir_has_newer_mtime(ws_root, "", &scratch_matcher, shim_mtime, 0, &mut budget)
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
        .map_err(|e| {
            format_wot_spawn_error("failed to run 'wot st' to refresh workspace state", &e)
        })?;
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

    let _ = load_workspace_scratch_paths(ws_root);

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
        let scratch_norm = load_workspace_scratch_paths(ws_root);
        let scratch_slash: Vec<String> = scratch_norm.iter().map(|s| format!("{s}/")).collect();
        match list_unignored_workspace_files(ws_root, &scratch_slash) {
            Ok(files) => paths.extend(files),
            Err(_) => collect_ws_files(ws_root, ws_root, &scratch_norm, &mut paths),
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

fn collect_ws_files(root: &Path, dir: &Path, scratch_paths: &[String], out: &mut Vec<String>) {
    let matcher = compile_scratch_matcher(scratch_paths);
    collect_ws_files_inner(root, dir, &matcher, out);
}

fn collect_ws_files_inner(
    root: &Path,
    dir: &Path,
    scratch: &ScratchPathMatcher,
    out: &mut Vec<String>,
) {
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
        if let Ok(rel) = path.strip_prefix(root) {
            let mut s = String::new();
            for (idx, comp) in rel.components().enumerate() {
                if idx > 0 {
                    s.push('/');
                }
                s.push_str(&comp.as_os_str().to_string_lossy());
            }
            if !s.is_empty() && scratch.is_match(&s) {
                continue;
            }
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            collect_ws_files_inner(root, &path, scratch, out);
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
                .map_err(|e| format_wot_spawn_error("failed to run 'wot diff'", &e))?;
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
        .map_err(|e| format_wot_spawn_error("failed to run 'wot graph' to count revisions", &e))?;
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

fn is_same_executable(
    cand: &Path,
    self_exe: Option<&Path>,
    self_canon: Option<&PathBuf>,
) -> bool {
    if self_exe.is_some_and(|s| s == cand) {
        return true;
    }
    self_canon
        .as_ref()
        .is_some_and(|sc| fs::canonicalize(cand).ok().as_ref() == Some(sc))
}

fn resolve_real_git_bin(
    override_bin: Option<OsString>,
    self_exe: Option<&Path>,
    path_var: Option<&std::ffi::OsStr>,
    program_files_dirs: &[PathBuf],
    is_windows: bool,
) -> Result<OsString, String> {
    let self_canon = self_exe.and_then(|p| fs::canonicalize(p).ok());
    if let Some(ov) = override_bin.filter(|v| !v.is_empty()) {
        if is_same_executable(Path::new(&ov), self_exe, self_canon.as_ref()) {
            return Err(
                "WOT_REAL_GIT_BIN points to wot-git-shim itself; set WOT_REAL_GIT_BIN to a real git executable"
                    .to_owned(),
            );
        }
        return Ok(ov);
    }
    let exe_name = if is_windows { "git.exe" } else { "git" };
    if !is_windows {
        let usr_bin = Path::new("/usr/bin/git");
        if usr_bin.is_file() && !is_same_executable(usr_bin, self_exe, self_canon.as_ref()) {
            return Ok(OsString::from("/usr/bin/git"));
        }
    }
    if let Some(pv) = path_var {
        for dir in env::split_paths(pv) {
            let cand = dir.join(exe_name);
            if cand.is_file() && !is_same_executable(&cand, self_exe, self_canon.as_ref()) {
                return Ok(cand.into_os_string());
            }
        }
    }
    if is_windows {
        for pf in program_files_dirs {
            for sub in ["cmd", "bin"] {
                let cand = pf.join("Git").join(sub).join("git.exe");
                if cand.is_file() && !is_same_executable(&cand, self_exe, self_canon.as_ref()) {
                    return Ok(cand.into_os_string());
                }
            }
        }
        return Err(
            "real git.exe executable not found; install Git for Windows or set WOT_REAL_GIT_BIN"
                .to_owned(),
        );
    }
    Err("real git executable not found; install git or set WOT_REAL_GIT_BIN".to_owned())
}

fn find_real_git_bin() -> Result<OsString, String> {
    let override_bin = env::var_os("WOT_REAL_GIT_BIN").filter(|v| !v.is_empty());
    let self_exe = env::current_exe().ok();
    let path_var = env::var_os("PATH");
    let mut program_files_dirs = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(pf) = env::var_os(env_key).filter(|v| !v.is_empty()) {
            program_files_dirs.push(PathBuf::from(pf));
        }
    }
    resolve_real_git_bin(
        override_bin,
        self_exe.as_deref(),
        path_var.as_deref(),
        &program_files_dirs,
        cfg!(windows),
    )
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

struct VerifiedRoot {
    label: String,
    raw_root: PathBuf,
    canon_root: PathBuf,
}

fn run_tmpdir_real_git(
    cwd: &Path,
    effective_dir: &Path,
    parsed: &ParsedGitArgs,
) -> Result<u8, String> {
    let (raw_tmp, canon_tmp) =
        get_tmpdir_roots().ok_or_else(|| "$TMPDIR is unavailable or is a symlink".to_owned())?;
    let root = VerifiedRoot {
        label: "$TMPDIR".to_owned(),
        raw_root: raw_tmp,
        canon_root: canon_tmp,
    };
    run_verified_real_git(cwd, effective_dir, parsed, &root, None)
}

fn run_scratch_real_git(
    cwd: &Path,
    effective_dir: &Path,
    parsed: &ParsedGitArgs,
    ws_root: &Path,
    scratch_root: &Path,
) -> Result<u8, String> {
    if is_symlink_or_reparse(ws_root) || !is_real_dir(&ws_root.join(SENTINEL_WOT_WS)) {
        return Err(format!(
            "refusing scratch git execution for invalid workspace root '{}'",
            ws_root.display()
        ));
    }
    let canon_ws = fs::canonicalize(ws_root)
        .map_err(|e| format!("cannot canonicalize workspace root '{}': {e}", ws_root.display()))?;
    let ws_verified_root = VerifiedRoot {
        label: format!("workspace '{}'", ws_root.display()),
        raw_root: strip_trailing_sep(ws_root),
        canon_root: canon_ws,
    };
    let is_init_or_clone = matches!(parsed.subcommand.as_deref(), Some("init" | "clone"));
    // Verify EVERY component from `ws_root` to `scratch_root` without following symlinks so a
    // symlink at `formal/math/.lake` (or any intermediate directory) can never escape `ws_root`.
    let canon_scratch = verify_path_under_root_nofollow(
        &ws_verified_root.canon_root,
        scratch_root,
        &ws_verified_root,
        is_init_or_clone,
        true,
    )?;
    let scratch_verified = VerifiedRoot {
        label: format!("scratch root '{}'", scratch_root.display()),
        raw_root: strip_trailing_sep(scratch_root),
        canon_root: canon_scratch,
    };
    let tmpdir_extra = get_tmpdir_roots().map(|(raw_tmp, canon_tmp)| VerifiedRoot {
        label: "$TMPDIR".to_owned(),
        raw_root: raw_tmp,
        canon_root: canon_tmp,
    });
    run_verified_real_git(
        cwd,
        effective_dir,
        parsed,
        &scratch_verified,
        tmpdir_extra.as_ref(),
    )
}

fn deepest_existing_dir(p: &Path) -> Option<PathBuf> {
    let mut cur = p.to_path_buf();
    loop {
        if cur.is_dir() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn run_verified_real_git(
    cwd: &Path,
    effective_dir: &Path,
    parsed: &ParsedGitArgs,
    root: &VerifiedRoot,
    extra_clone_src_root: Option<&VerifiedRoot>,
) -> Result<u8, String> {
    validate_caller_global_config_args(&parsed.sub_arg_positions_in_passthrough)?;

    let is_init_or_clone = matches!(parsed.subcommand.as_deref(), Some("init" | "clone"));
    let has_explicit_init_or_clone_dest =
        resolve_explicit_clone_or_init_dest(effective_dir, parsed).is_some();
    let has_both_git_dir_and_work_tree = parsed.git_dir.is_some() && parsed.work_tree.is_some();

    let mut verified_c_dirs = Vec::new();
    let mut cwd_inside_root = true;
    let mut active_dir = if !parsed.c_dirs.is_empty() {
        let first_c = Path::new(&parsed.c_dirs[0]);
        let mut cur = if first_c.is_absolute() {
            verify_path_under_root_nofollow(&root.canon_root, first_c, root, false, true)?
        } else {
            let first_base =
                match verify_path_under_root_nofollow(&root.canon_root, cwd, root, false, true) {
                    Ok(verified_cwd) => verified_cwd,
                    Err(_) => {
                        cwd_inside_root = false;
                        cwd.to_path_buf()
                    }
                };
            verify_path_under_root_nofollow(&first_base, first_c, root, false, true)?
        };
        verified_c_dirs.push(cur.clone());
        for c in &parsed.c_dirs[1..] {
            let verified =
                verify_path_under_root_nofollow(&cur, Path::new(c), root, false, true)?;
            cur = verified.clone();
            verified_c_dirs.push(verified);
        }
        cur
    } else {
        match verify_path_under_root_nofollow(&root.canon_root, cwd, root, false, true) {
            Ok(verified_cwd) => verified_cwd,
            Err(err) => {
                if has_explicit_init_or_clone_dest || has_both_git_dir_and_work_tree {
                    cwd_inside_root = false;
                    deepest_existing_dir(&root.canon_root).unwrap_or_else(env::temp_dir)
                } else {
                    return Err(err);
                }
            }
        }
    };

    let resolve_base: PathBuf = if cwd_inside_root || !verified_c_dirs.is_empty() {
        active_dir.clone()
    } else {
        effective_dir.to_path_buf()
    };
    let resolve_base = resolve_base.as_path();

    let verified_git_dir = match parsed.git_dir.as_deref() {
        Some(gd) => Some(verify_path_under_root_nofollow(
            resolve_base,
            Path::new(gd),
            root,
            is_init_or_clone,
            true,
        )?),
        None => None,
    };

    let verified_work_tree = match parsed.work_tree.as_deref() {
        Some(wt) => Some(verify_path_under_root_nofollow(
            resolve_base,
            Path::new(wt),
            root,
            is_init_or_clone,
            true,
        )?),
        None => None,
    };

    if !cwd_inside_root
        && verified_c_dirs.is_empty()
        && has_both_git_dir_and_work_tree
        && let Some(ref wt) = verified_work_tree
        && wt.is_dir()
    {
        active_dir = wt.clone();
    }

    let mut final_sub_args = parsed.sub_args.clone();
    let rewrite_paths = !cwd_inside_root && verified_c_dirs.is_empty();

    // For `git init` and `git clone`, enforce root + O_NOFOLLOW boundaries on
    // `--separate-git-dir`, `-c` overrides, and positional source/destination paths.
    if is_init_or_clone {
        let is_clone = parsed.subcommand.as_deref() == Some("clone");
        let mut clone_positional_indices: Vec<usize> = Vec::new();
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
                    let verified = verify_path_under_root_nofollow(
                        resolve_base,
                        Path::new(next),
                        root,
                        true,
                        true,
                    )?;
                    if rewrite_paths {
                        final_sub_args[i + 1] = verified.to_string_lossy().into_owned();
                    }
                    i += 2;
                    continue;
                }
                if let Some(sep) = arg.strip_prefix("--separate-git-dir=") {
                    let verified = verify_path_under_root_nofollow(
                        resolve_base,
                        Path::new(sep),
                        root,
                        true,
                        true,
                    )?;
                    if rewrite_paths {
                        final_sub_args[i] = format!("--separate-git-dir={}", verified.display());
                    }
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
                if is_init_clone_option_with_value(arg.as_str()) {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if is_clone {
                clone_positional_indices.push(i);
            } else {
                let verified = verify_path_under_root_nofollow(
                    resolve_base,
                    Path::new(arg),
                    root,
                    true,
                    true,
                )?;
                if rewrite_paths {
                    final_sub_args[i] = verified.to_string_lossy().into_owned();
                }
            }
            i += 1;
        }
        if is_clone {
            if let Some(&src_idx) = clone_positional_indices.first() {
                let src = parsed.sub_args[src_idx].as_str();
                if let Some(file_path) = strip_file_url_path(src) {
                    verify_clone_source_path(
                        resolve_base,
                        Path::new(file_path),
                        root,
                        extra_clone_src_root,
                    )?;
                } else if is_local_clone_source(src) {
                    let verified_src = verify_clone_source_path(
                        resolve_base,
                        Path::new(src),
                        root,
                        extra_clone_src_root,
                    )?;
                    if rewrite_paths {
                        final_sub_args[src_idx] = verified_src.to_string_lossy().into_owned();
                    }
                }
            }
            if let Some(&dst_idx) = clone_positional_indices.get(1) {
                let dst = parsed.sub_args[dst_idx].as_str();
                let verified_dst = verify_path_under_root_nofollow(
                    resolve_base,
                    Path::new(dst),
                    root,
                    true,
                    true,
                )?;
                if rewrite_paths {
                    final_sub_args[dst_idx] = verified_dst.to_string_lossy().into_owned();
                }
            } else if let Some(&src_idx) = clone_positional_indices.first()
                && let Some(stem) = default_clone_stem(parsed.sub_args[src_idx].as_str())
            {
                let _ = verify_path_under_root_nofollow(
                    resolve_base,
                    Path::new(stem),
                    root,
                    true,
                    true,
                )?;
            }
        }
    }

    let real_git_bin = find_real_git_bin()?;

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
    for a in &final_sub_args {
        cmd.arg(a);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to execute '{}': {e}", real_git_bin.to_string_lossy()))?;
    Ok(u8::try_from(status.code().unwrap_or(1)).unwrap_or(1))
}

fn verify_clone_source_path(
    base_dir: &Path,
    input: &Path,
    primary_root: &VerifiedRoot,
    extra_root: Option<&VerifiedRoot>,
) -> Result<PathBuf, String> {
    match verify_path_under_root_nofollow(base_dir, input, primary_root, false, false) {
        Ok(p) => Ok(p),
        Err(primary_err) => {
            if let Some(extra) = extra_root
                && let Ok(p) = verify_path_under_root_nofollow(base_dir, input, extra, false, false)
            {
                return Ok(p);
            }
            Err(primary_err)
        }
    }
}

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

#[cfg_attr(not(windows), allow(dead_code))]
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

#[cfg(test)]
fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    strip_prefix_ci(path, prefix).is_some()
}

fn strip_prefix_platform<'a>(path: &'a Path, prefix: &Path) -> Option<Vec<Component<'a>>> {
    #[cfg(windows)]
    {
        strip_prefix_ci(path, prefix)
    }
    #[cfg(not(windows))]
    {
        path.strip_prefix(prefix)
            .ok()
            .map(|rel| rel.components().collect())
    }
}

fn path_starts_with_platform(path: &Path, prefix: &Path) -> bool {
    strip_prefix_platform(path, prefix).is_some()
}

/// On Windows, match an 8.3 short-path prefix of `joined` (same component count as `canon_clean`)
/// against `canon_clean` while ensuring the prefix itself is not a symlink/reparse point.
#[cfg(windows)]
fn strip_prefix_windows_short_alias<'a>(
    joined: &'a Path,
    canon_clean: &Path,
) -> Option<Vec<Component<'a>>> {
    let j_comps: Vec<Component<'a>> = joined.components().collect();
    let c_len = canon_clean.components().count();
    if j_comps.len() < c_len || c_len == 0 {
        return None;
    }
    let mut prefix_path = PathBuf::new();
    for c in &j_comps[..c_len] {
        prefix_path.push(c.as_os_str());
    }
    if is_symlink_or_reparse(&prefix_path) {
        return None;
    }
    let prefix_canon = strip_verbatim(&fs::canonicalize(&prefix_path).ok()?);
    if strip_prefix_ci(&prefix_canon, canon_clean)
        .is_some_and(|rest| rest.is_empty())
    {
        Some(j_comps[c_len..].to_vec())
    } else {
        None
    }
}

/// Verify every component of `input` (relative to `base_dir`) lies strictly under `root`
/// without following ANY symlinks (`O_NOFOLLOW` on Unix, reparse-point checks on Windows).
fn verify_path_under_root_nofollow(
    base_dir: &Path,
    input: &Path,
    root: &VerifiedRoot,
    allow_missing_tail: bool,
    require_dir: bool,
) -> Result<PathBuf, String> {
    let joined = resolve_against(base_dir, input);
    let raw_root = &root.raw_root;
    let canon_root = &root.canon_root;
    let root_label = &root.label;

    // Match initial prefix against `canon_root` or `raw_root` (allowing macOS `/var -> /private/var`
    // and Windows verbatim `\\?\` / 8.3 short paths for the root itself, while verifying every
    // component INSIDE `root` with O_NOFOLLOW / reparse-point checks).
    #[cfg(unix)]
    let rel_after_root: Vec<Component<'_>> = if let Ok(rel) = joined.strip_prefix(canon_root) {
        rel.components().collect()
    } else if let Ok(rel) = joined.strip_prefix(raw_root) {
        rel.components().collect()
    } else {
        return Err(format!(
            "refusing git path '{}' outside {} ('{}')",
            joined.display(),
            root_label,
            canon_root.display()
        ));
    };

    #[cfg(windows)]
    let joined_clean = strip_verbatim(&joined);
    #[cfg(windows)]
    let canon_clean = strip_verbatim(canon_root);
    #[cfg(windows)]
    let raw_clean = strip_verbatim(raw_root);
    #[cfg(windows)]
    let rel_after_root: Vec<Component<'_>> = strip_prefix_ci(&joined_clean, &canon_clean)
        .or_else(|| strip_prefix_ci(&joined_clean, &raw_clean))
        .or_else(|| strip_prefix_windows_short_alias(&joined_clean, &canon_clean))
        .ok_or_else(|| {
            format!(
                "refusing git path '{}' outside {} ('{}')",
                joined.display(),
                root_label,
                canon_clean.display()
            )
        })?;
    #[cfg(not(any(unix, windows)))]
    let rel_after_root: Vec<Component<'_>> = if let Ok(rel) = joined.strip_prefix(canon_root) {
        rel.components().collect()
    } else if let Ok(rel) = joined.strip_prefix(raw_root) {
        rel.components().collect()
    } else {
        return Err(format!(
            "refusing git path '{}' outside {} ('{}')",
            joined.display(),
            root_label,
            canon_root.display()
        ));
    };

    // If `canon_root` does not exist yet (only permitted for non-existent scratch root during
    // `clone`/`init` after verifying every ancestor from `ws_root`), ensure `canon_root` is not a
    // dangling symlink and that every remaining component is strictly `Normal` / `CurDir`.
    if allow_missing_tail && !canon_root.exists() {
        if is_symlink_or_reparse(canon_root) {
            return Err(format!(
                "refusing symlink root '{}'",
                canon_root.display()
            ));
        }
        #[cfg(windows)]
        let mut cur_path = canon_clean.clone();
        #[cfg(not(windows))]
        let mut cur_path = canon_root.to_path_buf();
        for comp in rel_after_root {
            match comp {
                Component::CurDir => {}
                Component::Normal(name) => cur_path.push(name),
                Component::ParentDir => {
                    return Err(format!(
                        "refusing '..' after missing root component in '{}'",
                        joined.display()
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("invalid path component in '{}'", joined.display()));
                }
            }
        }
        return Ok(cur_path);
    }

    #[cfg(unix)]
    {
        use nix::errno::Errno;
        use nix::fcntl::{OFlag, open, openat};
        use nix::sys::stat::{Mode, fstat};
        use std::os::fd::OwnedFd;

        let mut cur_path = canon_root.to_path_buf();
        let mut cur_fd: OwnedFd = open(
            canon_root,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            format!(
                "cannot open {} '{}' with O_NOFOLLOW: {e}",
                root_label,
                canon_root.display()
            )
        })?;

        let total = rel_after_root.len();
        let mut missing_tail = false;
        for (idx, comp) in rel_after_root.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if missing_tail {
                        return Err(format!(
                            "refusing '..' after missing path component in '{}'",
                            joined.display()
                        ));
                    }
                    if cur_path == *canon_root {
                        return Err(format!(
                            "refusing path '{}' that escapes {} via '..'",
                            joined.display(),
                            root_label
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
                    if missing_tail {
                        cur_path.push(name);
                        continue;
                    }
                    // Do not pass O_DIRECTORY to openat(..., O_NOFOLLOW) so macOS/BSD returns
                    // ELOOP on symlinks to directories rather than masking them as ENOTDIR.
                    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
                    match openat(&cur_fd, name, flags, Mode::empty()) {
                        Ok(child_fd) => {
                            let st = fstat(&child_fd).map_err(|e| {
                                format!("fstat failed for '{}': {e}", name.to_string_lossy())
                            })?;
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
                        Err(Errno::ENOENT) if allow_missing_tail => {
                            missing_tail = true;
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
                                "cannot access '{}' under {} (O_NOFOLLOW): {e}",
                                joined.display(),
                                root_label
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
        let root_base = canon_root.to_path_buf();

        let mut cur_path = root_base.clone();
        let total = rel_after_root.len();
        let mut missing_tail = false;
        for (idx, comp) in rel_after_root.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if missing_tail {
                        return Err(format!(
                            "refusing '..' after missing path component in '{}'",
                            joined.display()
                        ));
                    }
                    if cur_path == root_base {
                        return Err(format!("path escapes {root_label}"));
                    }
                    cur_path.pop();
                }
                Component::Normal(name) => {
                    cur_path.push(name);
                    if missing_tail {
                        continue;
                    }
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
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_missing_tail => {
                            missing_tail = true;
                        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_verbatim_removes_windows_extended_prefixes() {
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\C:\Users\Admin\AppData\Local\Temp")),
            PathBuf::from(r"C:\Users\Admin\AppData\Local\Temp")
        );
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
        assert_eq!(
            strip_verbatim(Path::new("/tmp/wot-test")),
            PathBuf::from("/tmp/wot-test")
        );
    }

    #[test]
    fn strip_prefix_ci_matches_mixed_case_and_enforces_component_boundaries() {
        assert!(path_starts_with_ci(
            Path::new("/Tmp/Wot/Sub/Repo"),
            Path::new("/tmp/wot")
        ));
        let rem = strip_prefix_ci(Path::new("/TMP/WOT/Sub/Repo"), Path::new("/tmp/wot")).unwrap();
        let names: Vec<String> = rem
            .into_iter()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["Sub", "Repo"]);

        // Component boundary check: `/tmp/wot-other` is NOT under `/tmp/wot`.
        assert!(!path_starts_with_ci(
            Path::new("/tmp/wot-other"),
            Path::new("/tmp/wot")
        ));
    }

    #[test]
    fn is_path_candidate_under_root_handles_nonexistent_leaf_and_verbatim_prefix() {
        let td = tempfile::tempdir().unwrap();
        let raw_root = td.path().to_path_buf();
        let canon_root = fs::canonicalize(&raw_root).unwrap();

        let existing = raw_root.join("existing");
        fs::create_dir_all(&existing).unwrap();
        assert!(is_path_candidate_under_root(
            &existing,
            &raw_root,
            &canon_root
        ));

        // Non-existent nested clone destination under root must match via deepest existing ancestor.
        let future_clone = raw_root.join("new_dir").join("sub_repo");
        assert!(is_path_candidate_under_root(
            &future_clone,
            &raw_root,
            &canon_root
        ));

        // Escaping via `..` must NOT match.
        let escaped = raw_root.join("..").join("outside_sibling");
        assert!(!is_path_candidate_under_root(
            &escaped,
            &raw_root,
            &canon_root
        ));

        // Simulated `\\?\`-prefixed root vs plain path (matches after `strip_verbatim`).
        let fake_verbatim = PathBuf::from(format!(r"\\?\{}", canon_root.display()));
        assert!(is_path_candidate_under_root(
            &future_clone,
            &raw_root,
            &fake_verbatim
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_mixed_case_and_verbatim_candidate_check() {
        let td = tempfile::tempdir().unwrap();
        let raw_root = td.path().to_path_buf();
        let canon_root = fs::canonicalize(&raw_root).unwrap();
        let lower_target = PathBuf::from(raw_root.to_string_lossy().to_ascii_lowercase())
            .join("NewClone")
            .join("Repo");
        assert!(is_path_candidate_under_root(
            &lower_target,
            &raw_root,
            &canon_root
        ));
    }

    #[test]
    fn clone_dest_and_scratch_normalization_helpers_work() {
        let parsed = parse_git_args(&[
            "clone".into(),
            "--depth".into(),
            "1".into(),
            "-b".into(),
            "main".into(),
            "https://example.com/leanprover-community/mathlib4.git".into(),
        ]);
        assert_eq!(
            resolve_clone_dest(Path::new("/ws/formal/math/.lake/packages"), &parsed),
            Some(PathBuf::from("/ws/formal/math/.lake/packages/mathlib4"))
        );

        let parsed_explicit = parse_git_args(&[
            "clone".into(),
            "--".into(),
            "/tmp/bare.git".into(),
            "formal/math/.lake/packages/dep".into(),
        ]);
        assert_eq!(
            resolve_clone_dest(Path::new("/ws"), &parsed_explicit),
            Some(PathBuf::from("/ws/formal/math/.lake/packages/dep"))
        );

        assert_eq!(
            normalize_scratch_pattern(r"formal\math\.lake\"),
            Some("formal/math/.lake".to_owned())
        );
        assert_eq!(normalize_scratch_pattern(".wot/"), None);
        assert_eq!(normalize_scratch_pattern(".wot-ws/"), None);
        assert_eq!(normalize_scratch_pattern("../escape"), None);
        assert_eq!(normalize_scratch_pattern("/"), None);
    }

    #[test]
    fn find_enclosing_wot_ws_with_scratch_matches_wildcard_patterns() {
        let td = tempfile::tempdir().unwrap();
        let ws = td.path().join("ws");
        fs::create_dir_all(ws.join(".wot-ws")).unwrap();
        fs::create_dir_all(ws.join(".wot")).unwrap();
        fs::write(
            ws.join(".wot/config.toml"),
            "[workspace]\nscratch_paths = [\"formal/harnesses/*/target/\"]\n",
        )
        .unwrap();
        let target_dir = ws.join("formal/harnesses/nyx-fv-mixed/target/debug");
        fs::create_dir_all(&target_dir).unwrap();
        let src_dir = ws.join("formal/harnesses/nyx-fv-mixed/src");
        fs::create_dir_all(&src_dir).unwrap();

        let status_args = parse_git_args(&["status".into()]);
        assert_eq!(
            find_enclosing_wot_ws_with_scratch(&target_dir, &status_args),
            Some((
                ws.clone(),
                ws.join("formal")
                    .join("harnesses")
                    .join("nyx-fv-mixed")
                    .join("target")
            ))
        );
        assert_eq!(find_enclosing_wot_ws_with_scratch(&src_dir, &status_args), None);
    }

    #[test]
    fn find_enclosing_wot_ws_with_scratch_walks_past_nested_git_dir() {
        let td = tempfile::tempdir().unwrap();
        let ws = td.path().join("ws");
        fs::create_dir_all(ws.join(".wot-ws")).unwrap();
        fs::create_dir_all(ws.join(".wot")).unwrap();
        fs::write(
            ws.join(".wot/config.toml"),
            "[workspace]\nscratch_paths = [\"formal/math/.lake/\"]\n",
        )
        .unwrap();
        let dep = ws.join("formal/math/.lake/packages/dep");
        fs::create_dir_all(dep.join(".git")).unwrap();
        let src = ws.join("formal/math/src");
        fs::create_dir_all(&src).unwrap();

        let status_args = parse_git_args(&["status".into()]);
        let found = find_enclosing_wot_ws_with_scratch(&dep, &status_args);
        assert_eq!(
            found,
            Some((ws.clone(), ws.join("formal").join("math").join(".lake")))
        );

        // Non-scratch path inside the same workspace must NOT match.
        assert_eq!(find_enclosing_wot_ws_with_scratch(&src, &status_args), None);
        assert_eq!(find_enclosing_wot_ws_with_scratch(&ws, &status_args), None);

        // `clone` from workspace root into scratch matches; into `src` does NOT.
        let clone_scratch = parse_git_args(&[
            "clone".into(),
            "/tmp/bare.git".into(),
            "formal/math/.lake/packages/new_dep".into(),
        ]);
        assert_eq!(
            find_enclosing_wot_ws_with_scratch(&ws, &clone_scratch),
            Some((ws.clone(), ws.join("formal").join("math").join(".lake")))
        );
        let clone_src = parse_git_args(&[
            "clone".into(),
            "/tmp/bare.git".into(),
            "formal/math/src/new_dep".into(),
        ]);
        assert_eq!(find_enclosing_wot_ws_with_scratch(&ws, &clone_src), None);
    }

    #[test]
    fn resolve_wot_bin_honors_override_canonical_sibling_path_and_user_fallbacks() {
        let td = tempfile::tempdir().unwrap();
        let bin_name = wot_exe_name();

        let real_dir = td.path().join("real_bin");
        let shim_dir = td.path().join("shim_bin");
        let path_dir = td.path().join("path_bin");
        let user_dir = td.path().join("user_bin");
        let override_bin = td.path().join("override").join(bin_name);
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&shim_dir).unwrap();
        fs::create_dir_all(&path_dir).unwrap();
        fs::create_dir_all(&user_dir).unwrap();
        fs::create_dir_all(override_bin.parent().unwrap()).unwrap();

        let real_wot = real_dir.join(bin_name);
        let real_shim = real_dir.join("wot-git-shim");
        let isolated_shim = shim_dir.join("git");
        let path_wot = path_dir.join(bin_name);
        let user_wot = user_dir.join(bin_name);

        fs::write(&real_wot, b"").unwrap();
        fs::write(&real_shim, b"").unwrap();
        fs::write(&path_wot, b"").unwrap();
        fs::write(&user_wot, b"").unwrap();
        fs::write(&override_bin, b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_shim, &isolated_shim).unwrap();
        #[cfg(not(unix))]
        fs::write(&isolated_shim, b"").unwrap();

        // 1. WOT_BIN override wins over everything.
        assert_eq!(
            resolve_wot_bin(
                Some(override_bin.as_os_str().to_os_string()),
                Some(real_shim.clone()),
                Some(path_dir.as_os_str().to_os_string()),
                std::slice::from_ref(&user_dir),
            ),
            override_bin
        );

        // 2. Sibling of canonicalized symlink target works even with empty PATH.
        #[cfg(unix)]
        assert_eq!(
            resolve_wot_bin(
                None,
                Some(isolated_shim.clone()),
                Some(OsString::new()),
                std::slice::from_ref(&user_dir),
            ),
            fs::canonicalize(&real_dir).unwrap().join(bin_name)
        );

        // 3. Explicit PATH beats standard user bin fallbacks when exe dir lacks wot.
        let unlinked_shim = shim_dir.join("copied-git");
        fs::write(&unlinked_shim, b"").unwrap();
        assert_eq!(
            resolve_wot_bin(
                None,
                Some(unlinked_shim.clone()),
                Some(path_dir.as_os_str().to_os_string()),
                std::slice::from_ref(&user_dir),
            ),
            path_wot
        );

        // 4. User bin fallback is used when exe dir and PATH do not contain wot.
        assert_eq!(
            resolve_wot_bin(
                None,
                Some(unlinked_shim),
                Some(OsString::new()),
                std::slice::from_ref(&user_dir),
            ),
            user_wot
        );
    }

    #[test]
    fn resolve_real_git_bin_fails_closed_when_missing_or_self() {
        let td = tempfile::tempdir().unwrap();
        let shim_dir = td.path().join("shimbin");
        let pf_dir = td.path().join("ProgramFiles");
        let other_dir = td.path().join("other");
        fs::create_dir_all(&shim_dir).unwrap();
        fs::create_dir_all(pf_dir.join("Git").join("cmd")).unwrap();
        fs::create_dir_all(&other_dir).unwrap();

        let self_git = shim_dir.join("git.exe");
        let pf_git = pf_dir.join("Git").join("cmd").join("git.exe");
        let path_git = other_dir.join("git.exe");
        fs::write(&self_git, b"").unwrap();

        // 1. Windows mode with only self on PATH and no Git for Windows installed fails closed (never bare "git.exe").
        let empty_pf = td.path().join("EmptyPF");
        let err = resolve_real_git_bin(
            None,
            Some(&self_git),
            Some(shim_dir.as_os_str()),
            std::slice::from_ref(&empty_pf),
            true,
        )
        .unwrap_err();
        assert!(
            err.contains("install Git for Windows or set WOT_REAL_GIT_BIN"),
            "unexpected error: {err}"
        );

        // 2. WOT_REAL_GIT_BIN pointing at self fails closed rather than recursing infinitely.
        let self_override_err = resolve_real_git_bin(
            Some(self_git.as_os_str().to_os_string()),
            Some(&self_git),
            Some(shim_dir.as_os_str()),
            std::slice::from_ref(&pf_dir),
            true,
        )
        .unwrap_err();
        assert!(
            self_override_err.contains("points to wot-git-shim itself"),
            "unexpected error: {self_override_err}"
        );

        // 3. Falls back to ProgramFiles\Git\cmd\git.exe when present and non-self.
        fs::write(&pf_git, b"").unwrap();
        assert_eq!(
            resolve_real_git_bin(
                None,
                Some(&self_git),
                Some(shim_dir.as_os_str()),
                std::slice::from_ref(&pf_dir),
                true,
            )
            .unwrap(),
            pf_git.as_os_str()
        );

        // 4. Non-self git.exe on PATH takes priority over ProgramFiles.
        fs::write(&path_git, b"").unwrap();
        let joined_path = env::join_paths([&shim_dir, &other_dir]).unwrap();
        assert_eq!(
            resolve_real_git_bin(
                None,
                Some(&self_git),
                Some(joined_path.as_os_str()),
                std::slice::from_ref(&pf_dir),
                true,
            )
            .unwrap(),
            path_git.as_os_str()
        );
    }

    #[test]
    fn load_workspace_scratch_paths_warns_on_invalid_config_and_keeps_defaults() {
        let td = tempfile::tempdir().unwrap();
        let ws = td.path().join("ws");
        fs::create_dir_all(ws.join(".wot")).unwrap();
        fs::write(
            ws.join(".wot/config.toml"),
            "[workspace]\nscratch_paths = [\"formal/[unclosed/target/\"]\n",
        )
        .unwrap();
        let (paths, warn) = load_workspace_scratch_paths_with_warning(&ws);
        assert!(paths.iter().any(|p| p == "target"));
        assert!(
            warn.as_deref()
                .is_some_and(|w| w.contains("invalid .wot/config.toml")),
            "expected warning for invalid glob, got: {warn:?}"
        );

        fs::write(
            ws.join(".wot/config.toml"),
            "[workspace]\nscratch_paths = [\"formal/*/target/\"]\n",
        )
        .unwrap();
        let (ok_paths, ok_warn) = load_workspace_scratch_paths_with_warning(&ws);
        assert!(ok_warn.is_none(), "unexpected warning: {ok_warn:?}");
        assert!(ok_paths.iter().any(|p| p == "formal/*/target"));
    }
}
