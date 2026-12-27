//! §4.3 path validation, DOS `.git~N` / `.wot-ws` rejection, symlink containment,
//! Windows-unsafe path flagging, and protected-path matching.

use std::collections::BTreeSet;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use thiserror::Error;
use wot_proto::WireErrorCode;

use crate::casefold::{CaseCollision, detect_case_collisions, nfc_case_fold};

/// Maximum entries permitted in a repository tree snapshot (§4.3, §22.1).
pub const MAX_TREE_ENTRIES: usize = 250_000;

/// Sentinel directory name reserved for workstation metadata (§4.3).
pub const SENTINEL_WOT_WS: &str = ".wot-ws";

/// Reserved DOS device base names (§4.3).
const RESERVED_DOS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Errors returned by §4.3 path, symlink, or tree-limit validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathValidationError {
    /// Empty path, empty component, `.`, `..`, `/`, or NUL byte inside component.
    #[error("invalid path `{path}`: {reason}")]
    InvalidPath { path: String, reason: String },

    /// Non-UTF-8 path during strict Wot tree write.
    #[error("path is not valid UTF-8")]
    NonUtf8Path,

    /// `.git`, DOS `.git~N` alias, or `.wot-ws` component forbidden in Wot trees.
    #[error("forbidden repository sentinel component `{component}` in path `{path}`")]
    ForbiddenComponent { path: String, component: String },

    /// Symlink target is absolute or traverses above tree root.
    #[error("escaping symlink at `{path}` -> `{target}`")]
    EscapingSymlink { path: String, target: String },

    /// Tree exceeded `max_tree_entries = 250,000`.
    #[error("tree entry count {count} exceeds maximum {MAX_TREE_ENTRIES}")]
    TooManyTreeEntries { count: usize },

    /// Blob exceeded `max_blob_bytes = 256 MiB`.
    #[error("blob size {size} exceeds maximum {}", crate::fastcdc::MAX_BLOB_BYTES)]
    BlobTooLarge { size: usize },

    /// Invalid repository identifier (`^[A-Za-z0-9._-]{1,128}$`, not `.` or `..`).
    #[error("invalid repository identifier `{repo_id}`: {reason}")]
    InvalidRepoId { repo_id: String, reason: String },

    /// Path is unsafe for Windows hosts when strict Windows checking is enabled.
    #[error("path `{path}` is unsafe on Windows: {reason}")]
    WindowsUnsafe { path: String, reason: String },

    /// Invalid glob pattern in configuration.
    #[error("invalid glob `{pattern}`: {err}")]
    InvalidGlob { pattern: String, err: String },
}

impl PathValidationError {
    /// Map to §21.2 `WireErrorCode`.
    #[must_use]
    pub const fn wire_error_code(&self) -> WireErrorCode {
        match self {
            Self::TooManyTreeEntries { .. } | Self::BlobTooLarge { .. } => {
                WireErrorCode::SizeLimitExceeded
            }
            Self::WindowsUnsafe { .. } => WireErrorCode::WindowsUnsafePath,
            _ => WireErrorCode::PathInvalid,
        }
    }
}

/// Non-blocking Windows safety warning for a path (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsUnsafePath {
    /// Full normalized path.
    pub path: String,
    /// Human-readable reason (e.g. reserved DOS name, forbidden char, trailing `.` / space).
    pub reason: String,
}

/// Non-blocking import/tree scan report combining `case_collisions` and `windows_unsafe` (§4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeAuditWarnings {
    pub case_collisions: Vec<CaseCollision>,
    pub windows_unsafe: Vec<WindowsUnsafePath>,
}

fn normalize_sentinel_component(component: &str) -> String {
    let stripped: String = component
        .chars()
        .filter(|ch| {
            !matches!(
                *ch,
                '\u{00AD}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
        })
        .collect();
    let before_ads = stripped.split(':').next().unwrap_or("");
    before_ads.trim_end_matches(['.', ' ']).to_ascii_lowercase()
}

/// Check if a single path component is `.git` (case-insensitively) or a DOS `.git` alias (`.git~1`, `GIT~1`, etc.),
/// accounting for trailing dots/spaces, NTFS alternate data streams, and HFS+ ignorable characters.
#[must_use]
pub fn is_forbidden_git_component(component: &str) -> bool {
    let lower = normalize_sentinel_component(component);
    if lower == ".git" {
        return true;
    }
    // Match `.git~<digits>` or `git~<digits>` (optionally followed by `.ext` in 8.3 SFN).
    if let Some(rest) = lower
        .strip_prefix(".git~")
        .or_else(|| lower.strip_prefix("git~"))
    {
        let digits = rest.split('.').next().unwrap_or("");
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Check if a single path component is `.wot-ws` (or a case/ADS/HFS+/8.3 variant).
#[must_use]
pub fn is_forbidden_wot_ws_component(component: &str) -> bool {
    let lower = normalize_sentinel_component(component);
    if lower == SENTINEL_WOT_WS {
        return true;
    }
    if let Some(rest) = lower
        .strip_prefix(".wot-w~")
        .or_else(|| lower.strip_prefix("wot-w~"))
        .or_else(|| lower.strip_prefix("wotws~"))
    {
        let digits = rest.split('.').next().unwrap_or("");
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Validate a repository identifier (`^[A-Za-z0-9._-]{1,128}$`, rejecting `.` and `..`).
///
/// Rejects `/`, `\`, control characters, and ambiguous path segments so unframed `repo_id || ref_name`
/// genesis hashes remain unambiguous and repo IDs stay safe across filesystem paths and bundles.
pub fn validate_repo_id(repo_id: &str) -> Result<(), PathValidationError> {
    if repo_id.is_empty() || repo_id.len() > 128 {
        return Err(PathValidationError::InvalidRepoId {
            repo_id: repo_id.to_owned(),
            reason: "repository identifier must be 1..=128 ASCII bytes".to_owned(),
        });
    }
    if repo_id == "." || repo_id == ".." {
        return Err(PathValidationError::InvalidRepoId {
            repo_id: repo_id.to_owned(),
            reason: "`.` and `..` are forbidden".to_owned(),
        });
    }
    if !repo_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PathValidationError::InvalidRepoId {
            repo_id: repo_id.to_owned(),
            reason: "allowed characters are A-Za-z0-9._- only".to_owned(),
        });
    }
    Ok(())
}

/// Validate a single Wot path component (name inside a `Tree`).
pub fn validate_component_str(full_path: &str, comp: &str) -> Result<(), PathValidationError> {
    if comp.is_empty() {
        return Err(PathValidationError::InvalidPath {
            path: full_path.to_owned(),
            reason: "empty path component".to_owned(),
        });
    }
    if comp == "." || comp == ".." {
        return Err(PathValidationError::InvalidPath {
            path: full_path.to_owned(),
            reason: format!("dot component `{comp}` is forbidden"),
        });
    }
    if comp.contains('/') || comp.contains('\0') {
        return Err(PathValidationError::InvalidPath {
            path: full_path.to_owned(),
            reason: "component contains `/` or NUL".to_owned(),
        });
    }
    if is_forbidden_git_component(comp) || is_forbidden_wot_ws_component(comp) {
        return Err(PathValidationError::ForbiddenComponent {
            path: full_path.to_owned(),
            component: comp.to_owned(),
        });
    }
    Ok(())
}

/// Validate a full UTF-8 relative repository path on Wot tree writes (§4.3).
///
/// Rejects empty paths, leading/trailing/consecutive `/`, `.`, `..`, NUL, `.git`
/// (case-insensitively and DOS `.git~N` aliases), and `.wot-ws`.
pub fn validate_repo_path(path: &str) -> Result<Vec<&str>, PathValidationError> {
    if path.is_empty() {
        return Err(PathValidationError::InvalidPath {
            path: String::new(),
            reason: "empty path".to_owned(),
        });
    }
    if path.contains('\0') {
        return Err(PathValidationError::InvalidPath {
            path: path.to_owned(),
            reason: "NUL byte in path".to_owned(),
        });
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(PathValidationError::InvalidPath {
            path: path.to_owned(),
            reason: "leading or trailing `/` is forbidden".to_owned(),
        });
    }
    let mut parts = Vec::new();
    for comp in path.split('/') {
        validate_component_str(path, comp)?;
        parts.push(comp);
    }
    Ok(parts)
}

/// Strictly validate an API ingress path (`read`, `stat`, `list`, `commit`, `blame`, etc.).
///
/// Rejects `.`, `..`, empty components (`//`), leading/trailing `/` (except exact `""` or `"/"`
/// when `allow_empty_dir == true`), backslashes `\`, Windows drive prefixes (`C:...`), ASCII control
/// characters (`< 0x20` / `0x7f`), NUL bytes, and `.git` / `.wot-ws` components.
pub fn validate_strict_api_path(
    path: &str,
    allow_empty_dir: bool,
) -> Result<String, PathValidationError> {
    if allow_empty_dir && (path.is_empty() || path == "/") {
        return Ok(String::new());
    }
    if path.is_empty() {
        return Err(PathValidationError::InvalidPath {
            path: String::new(),
            reason: "empty path".to_owned(),
        });
    }
    if path.contains('\\') || has_windows_drive_prefix(path) {
        return Err(PathValidationError::InvalidPath {
            path: path.to_owned(),
            reason: "backslashes and drive prefixes are forbidden in API paths".to_owned(),
        });
    }
    if path.chars().any(|ch| (ch as u32) < 0x20 || ch == '\x7f') {
        return Err(PathValidationError::InvalidPath {
            path: path.to_owned(),
            reason: "control characters are forbidden in API paths".to_owned(),
        });
    }
    Ok(validate_repo_path(path)?.join("/"))
}

/// Validate raw path bytes (allowing non-UTF-8 on git import while still enforcing
/// NUL, `.`, `..`, empty components, `.git*`, and `.wot-ws`).
pub fn validate_raw_repo_path_bytes(raw_path: &[u8]) -> Result<(), PathValidationError> {
    if raw_path.is_empty() {
        return Err(PathValidationError::InvalidPath {
            path: String::new(),
            reason: "empty path".to_owned(),
        });
    }
    if raw_path.contains(&0) {
        return Err(PathValidationError::InvalidPath {
            path: String::from_utf8_lossy(raw_path).into_owned(),
            reason: "NUL byte in path".to_owned(),
        });
    }
    if raw_path.starts_with(b"/") || raw_path.ends_with(b"/") {
        return Err(PathValidationError::InvalidPath {
            path: String::from_utf8_lossy(raw_path).into_owned(),
            reason: "leading or trailing `/` is forbidden".to_owned(),
        });
    }
    for comp in raw_path.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." || comp == b".." {
            return Err(PathValidationError::InvalidPath {
                path: String::from_utf8_lossy(raw_path).into_owned(),
                reason: "empty or `.` / `..` component".to_owned(),
            });
        }
        let lossy = String::from_utf8_lossy(comp);
        if is_forbidden_git_component(&lossy) || is_forbidden_wot_ws_component(&lossy) {
            return Err(PathValidationError::ForbiddenComponent {
                path: String::from_utf8_lossy(raw_path).into_owned(),
                component: lossy.into_owned(),
            });
        }
    }
    Ok(())
}

/// Validate that a symlink at `symlink_path` with `target` bytes does not escape the repository root (§4.3).
pub fn validate_symlink_target(
    symlink_path: &str,
    target_bytes: &[u8],
) -> Result<(), PathValidationError> {
    let parts = validate_repo_path(symlink_path)?;
    let dir_depth = parts.len() - 1;

    if target_bytes.is_empty() || target_bytes.contains(&0) {
        return Err(PathValidationError::EscapingSymlink {
            path: symlink_path.to_owned(),
            target: String::from_utf8_lossy(target_bytes).into_owned(),
        });
    }

    let target = std::str::from_utf8(target_bytes).map_err(|_| PathValidationError::NonUtf8Path)?;

    // Reject absolute POSIX paths, UNC/backslash roots, or Windows drive letters (e.g. `C:`).
    if target.starts_with('/') || target.starts_with('\\') || has_windows_drive_prefix(target) {
        return Err(PathValidationError::EscapingSymlink {
            path: symlink_path.to_owned(),
            target: target.to_owned(),
        });
    }

    let mut depth: isize = dir_depth as isize;
    for comp in target.split(['/', '\\']) {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(PathValidationError::EscapingSymlink {
                        path: symlink_path.to_owned(),
                        target: target.to_owned(),
                    });
                }
            }
            _ => {
                if is_forbidden_git_component(comp) || is_forbidden_wot_ws_component(comp) {
                    return Err(PathValidationError::ForbiddenComponent {
                        path: symlink_path.to_owned(),
                        component: comp.to_owned(),
                    });
                }
                depth += 1;
            }
        }
    }

    Ok(())
}

pub(crate) fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Check if a path is unsafe on Windows hosts (§4.3), returning the reason if unsafe.
#[must_use]
pub fn check_windows_unsafe(path: &str) -> Option<String> {
    for comp in path.split('/') {
        if comp.ends_with('.') || comp.ends_with(' ') {
            return Some(format!("component `{comp}` ends with `.` or space"));
        }
        for ch in comp.chars() {
            if matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\') {
                return Some(format!(
                    "component `{comp}` contains forbidden Windows character `{ch}`"
                ));
            }
            if (ch as u32) < 0x20 || ch == '\x7f' {
                return Some(format!(
                    "component `{comp}` contains Windows-forbidden control character"
                ));
            }
        }
        // Check reserved DOS device names with or without an extension (and ignoring trailing spaces/dots).
        let stem = comp.split('.').next().unwrap_or("");
        if RESERVED_DOS_DEVICES
            .iter()
            .any(|dev| stem.eq_ignore_ascii_case(dev))
        {
            return Some(format!(
                "component `{comp}` uses reserved DOS device name `{stem}`"
            ));
        }
    }
    None
}

/// Validate a tree write (`entries <= 250,000`, valid paths, optional strict Windows refusal)
/// and collect non-blocking `case_collisions` and `windows_unsafe` audit warnings (§4.3).
pub fn audit_tree_paths<'a, I>(
    raw_paths: I,
    enforce_windows_safe: bool,
) -> Result<TreeAuditWarnings, PathValidationError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let collected: Vec<&'a [u8]> = raw_paths.into_iter().collect();
    if collected.len() > MAX_TREE_ENTRIES {
        return Err(PathValidationError::TooManyTreeEntries {
            count: collected.len(),
        });
    }

    let mut windows_unsafe = Vec::new();
    let mut seen_windows_paths = BTreeSet::new();

    for &raw in &collected {
        validate_raw_repo_path_bytes(raw)?;
        if let Ok(path_str) = std::str::from_utf8(raw)
            && let Some(reason) = check_windows_unsafe(path_str)
        {
            if enforce_windows_safe {
                return Err(PathValidationError::WindowsUnsafe {
                    path: path_str.to_owned(),
                    reason,
                });
            }
            if seen_windows_paths.insert(path_str) {
                windows_unsafe.push(WindowsUnsafePath {
                    path: path_str.to_owned(),
                    reason,
                });
            }
        }
    }

    let case_collisions = detect_case_collisions(collected);
    Ok(TreeAuditWarnings {
        case_collisions,
        windows_unsafe,
    })
}

    /// Protected-path matcher (§4.3, §9.2):
/// Matches `(^|.*/)OWNERS$`, `.wot/**`, plus configurable `protected_paths` globs.
#[derive(Debug, Clone)]
pub struct ProtectedPathMatcher {
    extra_globs: GlobSet,
}

impl Default for ProtectedPathMatcher {
    fn default() -> Self {
        Self::new(std::iter::empty::<&str>()).expect("empty globset always builds")
    }
}

impl ProtectedPathMatcher {
    /// Compile a matcher combining the built-in protected paths with custom `protected_paths` globs.
    pub fn new<I, S>(extra_patterns: I) -> Result<Self, PathValidationError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut builder = GlobSetBuilder::new();
        for pat in extra_patterns {
            let pat_str = pat.as_ref();
            let glob = Glob::new(pat_str).map_err(|e| PathValidationError::InvalidGlob {
                pattern: pat_str.to_owned(),
                err: e.to_string(),
            })?;
            builder.add(glob);
        }
        let extra_globs = builder.build().map_err(|e| PathValidationError::InvalidGlob {
            pattern: "<globset>".to_owned(),
            err: e.to_string(),
        })?;
        Ok(Self { extra_globs })
    }

    /// Returns `true` if `path` is protected (agent sessions can only read it;
    /// landing requires an owner's own-session approval).
    #[must_use]
    pub fn is_protected(&self, path: &str) -> bool {
        if is_builtin_protected_path(path) {
            return true;
        }
        self.extra_globs.is_match(path)
    }
}

/// Check built-in protected path rules: `(^|.*/)OWNERS$` and `.wot/**`
/// (case-folded and normalized across `/`, `\`, `.`, and `..` segments).
#[must_use]
pub fn is_builtin_protected_path(path: &str) -> bool {
    let mut stack: Vec<String> = Vec::new();
    for raw_comp in path.split(['/', '\\']) {
        if raw_comp.is_empty() || raw_comp == "." {
            continue;
        }
        if raw_comp == ".." {
            let _ = stack.pop();
            continue;
        }
        stack.push(nfc_case_fold(raw_comp));
    }
    if stack.first().is_some_and(|first| first == ".wot") {
        return true;
    }
    if stack.last().is_some_and(|last| last == "owners") {
        return true;
    }
    false
}

/// Normalize one `[workspace].scratch_paths` entry into a `/`-separated relative pattern
/// without leading `./` or leading/trailing `/`.
///
/// Rejects empty strings, `.` / `..` components, and reserved `.wot`, `.wot-ws`, or `.git` roots.
#[must_use]
pub fn normalize_scratch_pattern(raw: &str) -> Option<String> {
    let cleaned = raw.replace('\\', "/");
    let trimmed = cleaned.trim().trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if let Some(&first) = parts.first()
        && (is_forbidden_git_component(first)
            || is_forbidden_wot_ws_component(first)
            || first.eq_ignore_ascii_case(".wot"))
    {
        return None;
    }
    Some(parts.join("/"))
}

fn has_scratch_glob_meta(pat: &str) -> bool {
    pat.chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
}

/// Normalize and validate one `[workspace].scratch_paths` entry, failing fast on empty,
/// traversal, reserved, or syntactically invalid glob patterns.
pub fn validate_scratch_pattern(raw: &str) -> Result<String, PathValidationError> {
    let norm = normalize_scratch_pattern(raw).ok_or_else(|| PathValidationError::InvalidGlob {
        pattern: raw.to_owned(),
        err: "invalid scratch_paths pattern (empty, traversal, or reserved directory)".to_owned(),
    })?;
    if has_scratch_glob_meta(&norm) {
        GlobBuilder::new(&norm)
            .literal_separator(true)
            .build()
            .map_err(|e| PathValidationError::InvalidGlob {
                pattern: raw.to_owned(),
                err: e.to_string(),
            })?;
    }
    Ok(norm)
}

/// Unified `[workspace].scratch_paths` matcher supporting both literal directory prefixes
/// (e.g. `"target/"`) and `globset` wildcards (e.g. `"formal/harnesses/*/target/"`, `"**/dist/"`).
#[derive(Debug, Clone)]
pub struct ScratchPathMatcher {
    literals: Vec<String>,
    exact_globs: GlobSet,
    subtree_globs: GlobSet,
    case_insensitive: bool,
}

impl Default for ScratchPathMatcher {
    fn default() -> Self {
        Self {
            literals: Vec::new(),
            exact_globs: GlobSet::empty(),
            subtree_globs: GlobSet::empty(),
            case_insensitive: false,
        }
    }
}

impl ScratchPathMatcher {
    fn build<I, S>(
        patterns: I,
        case_insensitive: bool,
        strict: bool,
    ) -> Result<Self, PathValidationError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut literals: Vec<String> = Vec::new();
        let mut exact_builder = GlobSetBuilder::new();
        let mut subtree_builder = GlobSetBuilder::new();
        let mut has_globs = false;

        for raw in patterns {
            let raw_s = raw.as_ref();
            let norm = if strict {
                validate_scratch_pattern(raw_s)?
            } else {
                let Some(n) = normalize_scratch_pattern(raw_s) else {
                    continue;
                };
                n
            };
            if !has_scratch_glob_meta(&norm) {
                if !literals.iter().any(|existing| {
                    if case_insensitive {
                        existing.eq_ignore_ascii_case(&norm)
                    } else {
                        existing == &norm
                    }
                }) {
                    literals.push(norm);
                }
                continue;
            }
            let exact = match GlobBuilder::new(&norm)
                .literal_separator(true)
                .case_insensitive(case_insensitive)
                .build()
            {
                Ok(g) => g,
                Err(e) if strict => {
                    return Err(PathValidationError::InvalidGlob {
                        pattern: raw_s.to_owned(),
                        err: e.to_string(),
                    });
                }
                Err(_) => continue,
            };
            let subtree_pat = if norm == "**" || norm.ends_with("/**") {
                norm.clone()
            } else {
                format!("{norm}/**")
            };
            let subtree = match GlobBuilder::new(&subtree_pat)
                .literal_separator(true)
                .case_insensitive(case_insensitive)
                .build()
            {
                Ok(g) => g,
                Err(e) if strict => {
                    return Err(PathValidationError::InvalidGlob {
                        pattern: raw_s.to_owned(),
                        err: e.to_string(),
                    });
                }
                Err(_) => continue,
            };
            exact_builder.add(exact);
            subtree_builder.add(subtree);
            has_globs = true;
        }

        let (exact_globs, subtree_globs) = if has_globs {
            (
                exact_builder
                    .build()
                    .map_err(|e| PathValidationError::InvalidGlob {
                        pattern: "<scratch_paths>".to_owned(),
                        err: e.to_string(),
                    })?,
                subtree_builder
                    .build()
                    .map_err(|e| PathValidationError::InvalidGlob {
                        pattern: "<scratch_paths>".to_owned(),
                        err: e.to_string(),
                    })?,
            )
        } else {
            (GlobSet::empty(), GlobSet::empty())
        };

        Ok(Self {
            literals,
            exact_globs,
            subtree_globs,
            case_insensitive,
        })
    }

    /// Construct a case-sensitive matcher, rejecting invalid patterns.
    pub fn new<I, S>(patterns: I) -> Result<Self, PathValidationError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(patterns, false, true)
    }

    /// Construct a case-sensitive matcher, skipping invalid patterns.
    #[must_use]
    pub fn from_lossy<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(patterns, false, false).unwrap_or_default()
    }

    /// Construct a case-insensitive matcher (e.g. for Windows scratch paths), skipping invalid patterns.
    #[must_use]
    pub fn from_lossy_case_insensitive<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(patterns, true, false).unwrap_or_default()
    }

    fn matches_exact(&self, clean_rel: &str) -> bool {
        let lit_hit = self.literals.iter().any(|lit| {
            if self.case_insensitive {
                clean_rel.eq_ignore_ascii_case(lit)
            } else {
                clean_rel == lit
            }
        });
        lit_hit || (!self.exact_globs.is_empty() && self.exact_globs.is_match(clean_rel))
    }

    /// Returns `true` if `rel` matches any configured scratch path or lies beneath one.
    #[must_use]
    pub fn is_match(&self, rel: &str) -> bool {
        let clean = rel.trim_matches('/');
        if clean.is_empty() {
            return false;
        }
        let lit_hit = self.literals.iter().any(|lit| {
            if self.case_insensitive {
                clean.eq_ignore_ascii_case(lit)
                    || clean.get(..lit.len()).is_some_and(|head| {
                        head.eq_ignore_ascii_case(lit) && clean.as_bytes().get(lit.len()) == Some(&b'/')
                    })
            } else {
                clean == lit
                    || (clean.starts_with(lit) && clean.as_bytes().get(lit.len()) == Some(&b'/'))
            }
        });
        if lit_hit {
            return true;
        }
        !self.exact_globs.is_empty()
            && (self.exact_globs.is_match(clean) || self.subtree_globs.is_match(clean))
    }

    /// Return the longest concrete path prefix of `rel` (at `/` boundaries) matching a scratch
    /// directory pattern itself (not merely descendants beneath it).
    #[must_use]
    pub fn matched_root_prefix<'a>(&self, rel: &'a str) -> Option<&'a str> {
        let clean = rel.trim_matches('/');
        if clean.is_empty() {
            return None;
        }
        let mut best: Option<&'a str> = None;
        for (idx, b) in clean.bytes().enumerate() {
            if b == b'/' {
                let cand = &clean[..idx];
                if self.matches_exact(cand) {
                    best = Some(cand);
                }
            }
        }
        if self.matches_exact(clean) {
            best = Some(clean);
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_git_and_sentinel_paths() {
        for bad in [
            "",
            "/",
            "a/",
            "/a",
            "a//b",
            ".",
            "..",
            "a/./b",
            "a/../b",
            "a\0b",
            ".git",
            ".GIT",
            ".GiT/config",
            ".git~1",
            ".GIT~12/HEAD",
            "GIT~1",
            "sub/git~2/hooks",
            ".git.",
            ".git ",
            ".wot-ws",
            ".WOT-WS",
            ".Wot-Ws",
            ".wot-ws.",
            ".wot-ws ",
            ".wot-ws::$DATA",
            ".git::$DATA",
            ".\u{200B}git",
            ".\u{FEFF}wot-ws",
            "sub/.wot-ws/meta",
        ] {
            assert!(
                validate_repo_path(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }

        for good in ["src/lib.rs", ".github/workflows/ci.yml", "mygit~1", "docs/OWNERS"] {
            assert!(
                validate_repo_path(good).is_ok(),
                "expected `{good}` to be valid"
            );
        }
    }

    #[test]
    fn validate_repo_id_rejects_traversal_and_delimiters() {
        for ok in ["wot", "repo-alpha", "team_1.dev", "a"] {
            assert!(validate_repo_id(ok).is_ok(), "expected `{ok}` valid");
        }
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a b", "../wot", "repo:1"] {
            assert!(validate_repo_id(bad).is_err(), "expected `{bad}` invalid");
        }
    }

    #[test]
    fn symlink_escape_detection() {
        assert!(validate_symlink_target("a/b/link", b"../c/file").is_ok());
        assert!(validate_symlink_target("a/b/link", b"../../root_file").is_ok());
        assert!(validate_symlink_target("a/b/link", b"../../../escape").is_err());
        assert!(validate_symlink_target("link", b"../escape").is_err());
        assert!(validate_symlink_target("a/link", b"/etc/passwd").is_err());
        assert!(validate_symlink_target("a/link", b"C:\\Windows\\System32").is_err());
        assert!(validate_symlink_target("a/link", b".git/config").is_err());
    }

    #[test]
    fn windows_unsafe_detection_and_enforcement() {
        for bad in [
            "CON",
            "src/nul.txt",
            "COM1",
            "lpt9.rs",
            "foo.",
            "foo ",
            "a<b.txt",
            "a:b",
            "bad|pipe",
            "ctrl\x07char",
        ] {
            assert!(
                check_windows_unsafe(bad).is_some(),
                "expected `{bad}` to be windows_unsafe"
            );
        }
        assert!(check_windows_unsafe("src/console.rs").is_none());
        assert!(check_windows_unsafe("com10.txt").is_none());

        // Non-blocking audit returns warnings without failing; strict mode refuses
        let warnings = audit_tree_paths([b"src/CON.rs".as_slice(), b"src/ok.rs"], false).unwrap();
        assert_eq!(warnings.windows_unsafe.len(), 1);
        assert!(matches!(
            audit_tree_paths([b"src/CON.rs".as_slice()], true),
            Err(PathValidationError::WindowsUnsafe { .. })
        ));
    }

    #[test]
    fn protected_path_matcher_covers_builtin_and_custom_globs() {
        let matcher = ProtectedPathMatcher::new(["infra/**", "*.pem"]).unwrap();
        assert!(matcher.is_protected("OWNERS"));
        assert!(matcher.is_protected("owners"));
        assert!(matcher.is_protected("apps/wot_core/OWNERS"));
        assert!(matcher.is_protected("apps/wot_core/Owners"));
        assert!(matcher.is_protected("foo/../OWNERS"));
        assert!(matcher.is_protected("./OWNERS"));
        assert!(!matcher.is_protected("apps/OWNERS_GUIDE.md"));
        assert!(matcher.is_protected(".wot/config.toml"));
        assert!(matcher.is_protected(".WoT/config.toml"));
        assert!(matcher.is_protected(".wot//config.toml"));
        assert!(matcher.is_protected(".wot/checks/cargo-test.toml"));
        assert!(matcher.is_protected("infra/prod/main.tf"));
        assert!(matcher.is_protected("certs/key.pem"));
        assert!(!matcher.is_protected("src/lib.rs"));
    }

    #[test]
    fn strict_api_path_rejects_traversal_backslash_drive_and_control_chars() {
        assert_eq!(validate_strict_api_path("src/lib.rs", false).unwrap(), "src/lib.rs");
        assert_eq!(validate_strict_api_path("/", true).unwrap(), "");
        assert_eq!(validate_strict_api_path("", true).unwrap(), "");
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "foo/../OWNERS",
            "./OWNERS",
            ".wot//config.toml",
            "a\\b",
            "C:foo.txt",
            "a\nb.txt",
            "a\x7fb.txt",
        ] {
            assert!(
                validate_strict_api_path(bad, false).is_err(),
                "expected strict API path `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn rejects_over_250k_tree_entries() {
        let entries: Vec<&[u8]> = vec![b"a"; MAX_TREE_ENTRIES + 1];
        assert!(matches!(
            audit_tree_paths(entries, false),
            Err(PathValidationError::TooManyTreeEntries { .. })
        ));
    }

    #[test]
    fn scratch_path_matcher_supports_literals_and_globs() {
        assert_eq!(
            normalize_scratch_pattern(r"formal\math\.lake\"),
            Some("formal/math/.lake".to_owned())
        );
        assert_eq!(normalize_scratch_pattern(".wot/"), None);
        assert_eq!(normalize_scratch_pattern(".wot-ws/"), None);
        assert_eq!(normalize_scratch_pattern("../escape"), None);
        assert_eq!(normalize_scratch_pattern("/"), None);
        assert!(validate_scratch_pattern("tools/[unclosed/target/").is_err());

        let m = ScratchPathMatcher::new([
            "target/",
            "tools/*/target/",
            "formal/harnesses/*/target/",
            "**/cache/",
        ])
        .unwrap();

        assert!(m.is_match("target"));
        assert!(m.is_match("target/debug/nyx"));
        assert!(!m.is_match("target_other/file.rs"));

        assert!(m.is_match("formal/harnesses/nyx-fv-mixed/target"));
        assert!(m.is_match("formal/harnesses/nyx-fv-mixed/target/debug/repo"));
        assert!(!m.is_match("formal/harnesses/nyx-fv-mixed/src/lib.rs"));
        assert!(!m.is_match("formal/harnesses/nested/deep/target/debug/repo"));
        assert_eq!(
            m.matched_root_prefix("formal/harnesses/nyx-fv-mixed/target/debug/repo"),
            Some("formal/harnesses/nyx-fv-mixed/target")
        );

        assert!(m.is_match("tools/xtask/target/release/app"));
        assert_eq!(
            m.matched_root_prefix("tools/xtask/target/release/app"),
            Some("tools/xtask/target")
        );

        assert!(m.is_match("cache"));
        assert!(m.is_match("cache/tmp.bin"));
        assert!(m.is_match("apps/sub/cache/item"));
        assert_eq!(
            m.matched_root_prefix("apps/sub/cache/item"),
            Some("apps/sub/cache")
        );

        let ci = ScratchPathMatcher::from_lossy_case_insensitive([
            "Target/",
            "Formal/Harnesses/*/Target/",
        ]);
        assert!(ci.is_match("target/Debug/App.exe"));
        assert!(ci.is_match("formal/harnesses/NYX/target/out.bin"));
        assert_eq!(
            ci.matched_root_prefix("formal/harnesses/NYX/target/out.bin"),
            Some("formal/harnesses/NYX/target")
        );
    }
}
