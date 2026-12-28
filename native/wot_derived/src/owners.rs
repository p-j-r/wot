//! `OWNERS` prefix-tree map (`KvPartition::Derived`, `kind = 5, subkey = "o"`),
//! `.wot/config.toml` configuration parsing (§4.3, §22.1),
//! and `config/acls.toml` longest-prefix evaluator + `acl_domain_hash` (§9.1, §10, §22.1).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wot_model::{
    BlobObject, CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, PrincipalKind,
    ProtectedPathMatcher, SessionContext, WotObject,
};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::{DERIVED_KIND_OWNERS, DerivedError, derived_key};

// ── Approval Policy & `OWNERS` File Schema ──────────────────────────────────

/// Directory or repository `auto_approve_if` policy (§9.1, §9.2, §22.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoApprovePolicy {
    /// Default: an owner must explicitly approve from their own user session.
    #[default]
    None,
    /// A goal's coordinator agent may approve.
    Coordinator,
    /// Passing checks stand in for explicit owner approval (never applies to protected files).
    ChecksPass,
}

impl AutoApprovePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Coordinator => "coordinator",
            Self::ChecksPass => "checks_pass",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, DerivedError> {
        match s {
            "none" => Ok(Self::None),
            "coordinator" => Ok(Self::Coordinator),
            "checks_pass" => Ok(Self::ChecksPass),
            other => Err(DerivedError::ConfigParse(format!(
                "invalid `auto_approve_if` value `{other}`, expected `none`, `coordinator`, or `checks_pass`"
            ))),
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Coordinator => 1,
            Self::ChecksPass => 2,
        }
    }

    fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Coordinator),
            2 => Ok(Self::ChecksPass),
            other => Err(DerivedError::CorruptData(format!(
                "invalid AutoApprovePolicy discriminant {other}"
            ))),
        }
    }
}

/// Parsed single `OWNERS` TOML file (§22.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnersRule {
    /// Whether parent-directory owners remain eligible approvers (`true` by default).
    pub inherit: bool,
    /// Owner user IDs (`"alice"`) or group references (`"group:core"`).
    pub owners: Vec<String>,
    /// Optional per-directory override of `[access].auto_approve_if`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_approve_if: Option<AutoApprovePolicy>,
    /// Optional per-directory override of `[access].self_approve`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_approve: Option<bool>,
}

impl Default for OwnersRule {
    fn default() -> Self {
        Self {
            inherit: true,
            owners: Vec::new(),
            auto_approve_if: None,
            self_approve: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOwnersToml {
    #[serde(default = "default_true")]
    inherit: bool,
    #[serde(default)]
    owners: Vec<String>,
    #[serde(default)]
    auto_approve_if: Option<String>,
    #[serde(default)]
    self_approve: Option<bool>,
}

const fn default_true() -> bool {
    true
}

/// Parse an `OWNERS` TOML document (§22.1).
pub fn parse_owners_toml(toml_str: &str) -> Result<OwnersRule, DerivedError> {
    let raw: RawOwnersToml =
        toml::from_str(toml_str).map_err(|e| DerivedError::ConfigParse(format!("OWNERS: {e}")))?;
    let auto_approve_if = raw
        .auto_approve_if
        .as_deref()
        .map(AutoApprovePolicy::parse_str)
        .transpose()?;
    Ok(OwnersRule {
        inherit: raw.inherit,
        owners: raw.owners,
        auto_approve_if,
        self_approve: raw.self_approve,
    })
}

// ── `.wot/config.toml` Configuration Parsing ──────────────────────────────────

/// Canonical built-in default scratch directories ignored unless listed in `keep_ignored`.
pub const DEFAULT_SCRATCH_PATHS: &[&str] = &["target/", "node_modules/", ".venv/", "dist/"];

/// Return [`DEFAULT_SCRATCH_PATHS`] as an owned `Vec<String>`.
#[must_use]
pub fn default_scratch_paths() -> Vec<String> {
    DEFAULT_SCRATCH_PATHS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Merge built-in [`DEFAULT_SCRATCH_PATHS`] with extra repository/workstation scratch patterns,
/// preserving order and deduplicating entries.
#[must_use]
pub fn effective_scratch_paths<'a>(extra: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out = default_scratch_paths();
    for pat in extra {
        let trimmed = pat.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Validated `[checks].landing_mode` execution policy (§10, §22.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandingMode {
    /// Speculative parallel merge-train batching (default).
    #[default]
    Train,
    /// Land on approval and run checks post-submit on `main`.
    PostSubmit,
    /// Serial single-change pre-submit gating without speculative batching.
    Direct,
    /// Alias for serial single-change pre-submit gating.
    Serial,
}

impl LandingMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Train => "train",
            Self::PostSubmit => "post_submit",
            Self::Direct => "direct",
            Self::Serial => "serial",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, DerivedError> {
        match raw.trim() {
            "train" => Ok(Self::Train),
            "post_submit" => Ok(Self::PostSubmit),
            "direct" => Ok(Self::Direct),
            "serial" => Ok(Self::Serial),
            other => Err(DerivedError::ConfigParse(format!(
                "invalid `checks.landing_mode` value `{other}`, expected `train`, `post_submit`, `direct`, or `serial`"
            ))),
        }
    }
}

/// Parse a human-readable or integer byte budget (`"16GiB"`, `"50GB"`, `"512MiB"`, `"1048576"`)
/// from `[workspace].disk_budget` into exact bytes.
pub fn parse_disk_budget_bytes(raw: &str) -> Result<u64, DerivedError> {
    let cleaned = raw.trim().replace('_', "");
    if cleaned.is_empty() {
        return Err(DerivedError::ConfigParse(
            "`workspace.disk_budget` must not be empty".to_owned(),
        ));
    }
    let split_idx = cleaned
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(cleaned.len());
    if split_idx == 0 {
        return Err(DerivedError::ConfigParse(format!(
            "invalid `workspace.disk_budget` `{raw}`: expected positive integer with optional unit (B, KiB/KB, MiB/MB, GiB/GB, TiB/TB)"
        )));
    }
    let num: u64 = cleaned[..split_idx].parse().map_err(|e| {
        DerivedError::ConfigParse(format!("invalid `workspace.disk_budget` `{raw}`: {e}"))
    })?;
    if num == 0 {
        return Err(DerivedError::ConfigParse(
            "`workspace.disk_budget` must be greater than zero".to_owned(),
        ));
    }
    let unit = cleaned[split_idx..].trim().to_ascii_lowercase();
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "kib" => 1_024,
        "m" | "mb" => 1_000_000,
        "mib" => 1_024 * 1_024,
        "g" | "gb" => 1_000_000_000,
        "gib" => 1_024 * 1_024 * 1_024,
        "t" | "tb" => 1_000_000_000_000,
        "tib" => 1_024_u64.pow(4),
        _ => {
            return Err(DerivedError::ConfigParse(format!(
                "invalid `workspace.disk_budget` unit `{}` in `{raw}`",
                cleaned[split_idx..].trim()
            )));
        }
    };
    num.checked_mul(mult).ok_or_else(|| {
        DerivedError::ConfigParse(format!("`workspace.disk_budget` `{raw}` overflows u64"))
    })
}

/// Validate a `[workspace].warm_seed` command/target hint string.
pub fn validate_warm_seed(raw: &str) -> Result<String, DerivedError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DerivedError::ConfigParse(
            "`workspace.warm_seed` must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DerivedError::ConfigParse(
            "`workspace.warm_seed` must not contain control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validate a `[checks].registry_allowlist` host or `http(s)://` origin entry.
pub fn validate_registry_allowlist_entry(raw: &str) -> Result<String, DerivedError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DerivedError::ConfigParse(
            "`checks.registry_allowlist` entries must not be empty".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(DerivedError::ConfigParse(format!(
            "invalid `checks.registry_allowlist` entry `{raw}`: must not contain whitespace or control characters"
        )));
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.contains("://") {
        return Err(DerivedError::ConfigParse(format!(
            "invalid `checks.registry_allowlist` scheme in `{raw}`: expected hostname or http(s):// URL"
        )));
    } else {
        trimmed
    };
    let authority = host_part.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(DerivedError::ConfigParse(format!(
            "invalid `checks.registry_allowlist` entry `{raw}`: missing registry host"
        )));
    }
    Ok(trimmed.to_owned())
}

/// `[workspace]` settings from `.wot/config.toml` (§22.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSection {
    pub scratch_paths: Vec<String>,
    pub keep_ignored: Vec<String>,
    pub protected_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_budget: Option<String>,
}

impl WorkspaceSection {
    /// Parse `self.disk_budget` (if configured) into bytes.
    pub fn disk_budget_bytes(&self) -> Result<Option<u64>, DerivedError> {
        self.disk_budget
            .as_deref()
            .map(parse_disk_budget_bytes)
            .transpose()
    }

    /// Return built-in [`DEFAULT_SCRATCH_PATHS`] merged with `self.scratch_paths`.
    #[must_use]
    pub fn effective_scratch_paths(&self) -> Vec<String> {
        effective_scratch_paths(self.scratch_paths.iter().map(String::as_str))
    }
}

/// `[access]` settings from `.wot/config.toml` (§9.1, §22.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSection {
    pub auto_approve_if: AutoApprovePolicy,
    pub self_approve: bool,
    pub hardware_key_for_owner_actions: bool,
}

impl Default for AccessSection {
    fn default() -> Self {
        Self {
            auto_approve_if: AutoApprovePolicy::None,
            self_approve: true,
            hardware_key_for_owner_actions: false,
        }
    }
}

/// `[checks]` settings from `.wot/config.toml` (§22.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksSection {
    pub landing_mode: String,
    pub registry_allowlist: Vec<String>,
}

impl ChecksSection {
    /// Return the validated [`LandingMode`] for `self.landing_mode`.
    pub fn parsed_landing_mode(&self) -> Result<LandingMode, DerivedError> {
        LandingMode::parse_str(&self.landing_mode)
    }
}

impl Default for ChecksSection {
    fn default() -> Self {
        Self {
            landing_mode: "train".to_owned(),
            registry_allowlist: Vec::new(),
        }
    }
}

/// Effective repository configuration parsed from `.wot/config.toml` (with optional overlay).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoConfig {
    pub workspace: WorkspaceSection,
    pub access: AccessSection,
    pub checks: ChecksSection,
}

impl RepoConfig {
    /// Parse `.wot/config.toml` (optional) and an optional override TOML layer, applying
    /// **key-by-key** precedence over `.wot/config.toml` (§4.3, §22.1).
    pub fn from_toml_layers(
        wot_config_toml: Option<&str>,
        override_toml: Option<&str>,
    ) -> Result<Self, DerivedError> {
        let mut merged = toml::Table::new();
        if let Some(wot_src) = wot_config_toml {
            let mut wot_tbl: toml::Table = toml::from_str(wot_src)
                .map_err(|e| DerivedError::ConfigParse(format!(".wot/config.toml: {e}")))?;
            promote_top_level_workspace_keys(&mut wot_tbl);
            merge_toml_tables_key_by_key(&mut merged, wot_tbl);
        }
        if let Some(ov_src) = override_toml {
            let mut ov_tbl: toml::Table = toml::from_str(ov_src)
                .map_err(|e| DerivedError::ConfigParse(format!("override config: {e}")))?;
            promote_top_level_workspace_keys(&mut ov_tbl);
            merge_toml_tables_key_by_key(&mut merged, ov_tbl);
        }

        Self::from_merged_table(&merged)
    }

    fn from_merged_table(tbl: &toml::Table) -> Result<Self, DerivedError> {
        let mut cfg = Self::default();

        if let Some(ws_val) = tbl.get("workspace") {
            let ws_tbl = ws_val.as_table().ok_or_else(|| {
                DerivedError::ConfigParse("`[workspace]` must be a TOML table".to_owned())
            })?;
            if let Some(v) = ws_tbl.get("scratch_paths") {
                let entries = extract_string_array(v, "workspace.scratch_paths")?;
                for entry in &entries {
                    wot_model::validate_scratch_pattern(entry).map_err(|e| {
                        DerivedError::ConfigParse(format!("workspace.scratch_paths: {e}"))
                    })?;
                }
                cfg.workspace.scratch_paths = entries;
            }
            if let Some(v) = ws_tbl.get("keep_ignored") {
                cfg.workspace.keep_ignored = extract_string_array(v, "workspace.keep_ignored")?;
            }
            if let Some(v) = ws_tbl.get("protected_paths") {
                cfg.workspace.protected_paths =
                    extract_string_array(v, "workspace.protected_paths")?;
            }
            if let Some(v) = ws_tbl.get("warm_seed") {
                let s = v.as_str().ok_or_else(|| {
                    DerivedError::ConfigParse("`workspace.warm_seed` must be a string".to_owned())
                })?;
                cfg.workspace.warm_seed = Some(validate_warm_seed(s)?);
            }
            if let Some(v) = ws_tbl.get("disk_budget") {
                let raw_budget = match v {
                    toml::Value::String(s) => s.trim().to_owned(),
                    toml::Value::Integer(n) => n.to_string(),
                    other => {
                        return Err(DerivedError::ConfigParse(format!(
                            "`workspace.disk_budget` must be string or integer, got {other}"
                        )));
                    }
                };
                let _ = parse_disk_budget_bytes(&raw_budget)?;
                cfg.workspace.disk_budget = Some(raw_budget);
            }
        }

        if let Some(acc_val) = tbl.get("access") {
            let acc_tbl = acc_val.as_table().ok_or_else(|| {
                DerivedError::ConfigParse("`[access]` must be a TOML table".to_owned())
            })?;
            if let Some(v) = acc_tbl.get("auto_approve_if") {
                let s = v.as_str().ok_or_else(|| {
                    DerivedError::ConfigParse("`access.auto_approve_if` must be a string".to_owned())
                })?;
                cfg.access.auto_approve_if = AutoApprovePolicy::parse_str(s)?;
            }
            if let Some(v) = acc_tbl.get("self_approve") {
                cfg.access.self_approve = v.as_bool().ok_or_else(|| {
                    DerivedError::ConfigParse("`access.self_approve` must be a boolean".to_owned())
                })?;
            }
            if let Some(v) = acc_tbl.get("hardware_key_for_owner_actions") {
                cfg.access.hardware_key_for_owner_actions = v.as_bool().ok_or_else(|| {
                    DerivedError::ConfigParse(
                        "`access.hardware_key_for_owner_actions` must be a boolean".to_owned(),
                    )
                })?;
            }
        }

        if let Some(chk_val) = tbl.get("checks") {
            let chk_tbl = chk_val.as_table().ok_or_else(|| {
                DerivedError::ConfigParse("`[checks]` must be a TOML table".to_owned())
            })?;
            if let Some(v) = chk_tbl.get("landing_mode") {
                let s = v.as_str().ok_or_else(|| {
                    DerivedError::ConfigParse("`checks.landing_mode` must be a string".to_owned())
                })?;
                let mode = LandingMode::parse_str(s)?;
                cfg.checks.landing_mode = mode.as_str().to_owned();
            }
            if let Some(v) = chk_tbl.get("registry_allowlist") {
                let raw_entries = extract_string_array(v, "checks.registry_allowlist")?;
                let mut validated = Vec::with_capacity(raw_entries.len());
                for entry in &raw_entries {
                    validated.push(validate_registry_allowlist_entry(entry)?);
                }
                cfg.checks.registry_allowlist = validated;
            }
        }

        // Validate that `protected_paths` globs compile cleanly.
        let _ = ProtectedPathMatcher::new(&cfg.workspace.protected_paths)
            .map_err(|e| DerivedError::ConfigParse(e.to_string()))?;

        Ok(cfg)
    }

    /// Build a `ProtectedPathMatcher` combining built-in protected paths (`.wot/**`,
    /// `(^|.*/)OWNERS$`) with `self.workspace.protected_paths`.
    pub fn protected_matcher(&self) -> Result<ProtectedPathMatcher, DerivedError> {
        ProtectedPathMatcher::new(&self.workspace.protected_paths)
            .map_err(|e| DerivedError::ConfigParse(e.to_string()))
    }
}

fn merge_toml_tables_key_by_key(base: &mut toml::Table, overlay: toml::Table) {
    for (k, v) in overlay {
        match (base.get_mut(&k), v) {
            (Some(toml::Value::Table(base_sub)), toml::Value::Table(ov_sub)) => {
                merge_toml_tables_key_by_key(base_sub, ov_sub);
            }
            (_, ov_val) => {
                base.insert(k, ov_val);
            }
        }
    }
}

fn promote_top_level_workspace_keys(tbl: &mut toml::Table) {
    const MIRRORED_WS_KEYS: &[&str] = &[
        "protected_paths",
        "warm_seed",
        "disk_budget",
        "scratch_paths",
        "keep_ignored",
    ];
    let mut promoted = Vec::new();
    for &key in MIRRORED_WS_KEYS {
        if let Some(val) = tbl.remove(key) {
            promoted.push((key.to_owned(), val));
        }
    }
    if !promoted.is_empty() {
        let ws_entry = tbl
            .entry("workspace")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let toml::Value::Table(ws_sub) = ws_entry {
            for (k, v) in promoted {
                // Explicit `[workspace].<key>` or top-level keys populate `[workspace]`.
                ws_sub.entry(k).or_insert(v);
            }
        }
    }
}

fn extract_string_array(val: &toml::Value, field: &str) -> Result<Vec<String>, DerivedError> {
    let arr = val
        .as_array()
        .ok_or_else(|| DerivedError::ConfigParse(format!("`{field}` must be an array of strings")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            DerivedError::ConfigParse(format!("`{field}` elements must be strings"))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

// ── Prefix-Tree `OwnersMap` (`kind = 5, subkey = "o"`) ──────────────────────

/// Resolved ownership and approval requirements for a repository path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnersDecision {
    /// Longest directory prefix (`""` = root) that defined an `OWNERS` file along `path`.
    pub matched_dir: String,
    /// Eligible approving user IDs (with `group:<name>` entries expanded if `groups` were supplied).
    pub required_approvers: BTreeSet<String>,
    /// Effective `self_approve` setting for this path.
    pub self_approve: bool,
    /// Effective `auto_approve_if` policy (forced to `AutoApprovePolicy::None` for protected paths!).
    pub auto_approve_if: AutoApprovePolicy,
    /// True if `path` is a protected path (`.wot/**`, `**/OWNERS`, or `protected_paths`).
    pub is_protected: bool,
    /// True if changes to `path` require approval specifically from a repository root owner
    /// (root `OWNERS`, `.wot/**`).
    pub requires_root_owner: bool,
}

/// Persisted repository `OwnersMap` (`KvPartition::Derived`, `kind = 5, subkey = "o"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnersMap {
    /// Effective repository configuration parsed from `.wot/config.toml`.
    pub config: RepoConfig,
    /// Directory prefix (`""` for root `"OWNERS"`, `"apps/wot_core"` for `"apps/wot_core/OWNERS"`) -> `OwnersRule`.
    pub rules_by_dir: BTreeMap<String, OwnersRule>,
}

impl OwnersMap {
    /// Build `OwnersMap` by walking a Wot root `TreeObject` in `store`.
    pub fn build_from_tree(
        store: &dyn StoreBackend,
        root_tree_id: &ObjectId,
    ) -> Result<Self, DerivedError> {
        let mut raw_files: BTreeMap<String, String> = BTreeMap::new();
        collect_owners_and_config_files(store, root_tree_id, "", &mut raw_files)?;
        Self::build_from_file_map(&raw_files)
    }

    /// Build `OwnersMap` from an in-memory map of `(repo_path -> utf8_contents)`.
    pub fn build_from_file_map(files: &BTreeMap<String, String>) -> Result<Self, DerivedError> {
        let wot_cfg = files.get(".wot/config.toml").map(String::as_str);
        let config = RepoConfig::from_toml_layers(wot_cfg, None)?;

        let mut rules_by_dir = BTreeMap::new();
        for (path, content) in files {
            if path == "OWNERS" {
                rules_by_dir.insert(String::new(), parse_owners_toml(content)?);
            } else if let Some(dir) = path.strip_suffix("/OWNERS") {
                rules_by_dir.insert(dir.to_owned(), parse_owners_toml(content)?);
            }
        }

        Ok(Self {
            config,
            rules_by_dir,
        })
    }

    /// Return the expanded set of repository root owners (§9.1: users in root `OWNERS`,
    /// falling back to `brain_owners` when the repository has no root `OWNERS` file).
    #[must_use]
    pub fn root_owners(
        &self,
        groups: Option<&BTreeMap<String, BTreeSet<String>>>,
        brain_owners: &[String],
    ) -> BTreeSet<String> {
        if let Some(root_rule) = self.rules_by_dir.get("") {
            expand_principals(&root_rule.owners, groups)
        } else {
            brain_owners.iter().cloned().collect()
        }
    }

    /// Check whether `user_id` is a root owner of this repository (§9.1).
    #[must_use]
    pub fn is_root_owner(
        &self,
        user_id: &str,
        groups: Option<&BTreeMap<String, BTreeSet<String>>>,
        brain_owners: &[String],
    ) -> bool {
        self.root_owners(groups, brain_owners).contains(user_id)
    }

    /// Resolve effective ownership, `self_approve`, `auto_approve_if`, and protected-file rules
    /// for `path` via prefix-tree traversal from root `""` down to `path`'s directory.
    pub fn resolve(
        &self,
        path: &str,
        groups: Option<&BTreeMap<String, BTreeSet<String>>>,
        brain_owners: &[String],
    ) -> Result<OwnersDecision, DerivedError> {
        let norm = path.trim_matches('/');
        let matcher = self.config.protected_matcher()?;
        let is_protected = matcher.is_protected(norm);
        let folded = wot_model::nfc_case_fold(norm);
        let requires_root_owner = folded == "owners"
            || folded == ".wot"
            || folded.starts_with(".wot/");

        if requires_root_owner {
            return Ok(OwnersDecision {
                matched_dir: String::new(),
                required_approvers: self.root_owners(groups, brain_owners),
                self_approve: self
                    .rules_by_dir
                    .get("")
                    .and_then(|r| r.self_approve)
                    .unwrap_or(self.config.access.self_approve),
                // Protected root files ALWAYS require explicit user-session owner approval (§9.1 / §9.2).
                auto_approve_if: AutoApprovePolicy::None,
                is_protected: true,
                requires_root_owner: true,
            });
        }

        // Determine directory prefixes to walk (`""`, `"d1"`, `"d1/d2"`, ...).
        // For a file `a/b/file.rs` (or `a/b/OWNERS`), walk `""`, `"a"`, `"a/b"`.
        // If `norm` itself matches a directory key in `rules_by_dir`, include `norm` too.
        let mut prefixes = vec![String::new()];
        if !norm.is_empty() {
            let comps: Vec<&str> = norm.split('/').collect();
            let dir_count = if self.rules_by_dir.contains_key(norm) && !norm.ends_with("/OWNERS") {
                comps.len()
            } else {
                comps.len().saturating_sub(1)
            };
            let mut cur = String::new();
            for comp in &comps[..dir_count] {
                if !cur.is_empty() {
                    cur.push('/');
                }
                cur.push_str(comp);
                prefixes.push(cur.clone());
            }
        }

        let mut effective_owners: BTreeSet<String> = brain_owners.iter().cloned().collect();
        let mut saw_any_rule = false;
        let mut matched_dir = String::new();
        let mut self_approve = self.config.access.self_approve;
        let mut auto_approve_if = self.config.access.auto_approve_if;

        for prefix in prefixes {
            if let Some(rule) = self.rules_by_dir.get(&prefix) {
                let expanded = expand_principals(&rule.owners, groups);
                if !saw_any_rule || !rule.inherit {
                    effective_owners = expanded;
                } else {
                    effective_owners.extend(expanded);
                }
                saw_any_rule = true;
                matched_dir = prefix;
                if let Some(sa) = rule.self_approve {
                    self_approve = sa;
                }
                if let Some(aa) = rule.auto_approve_if {
                    auto_approve_if = aa;
                }
            }
        }

        if is_protected {
            auto_approve_if = AutoApprovePolicy::None;
        }

        Ok(OwnersDecision {
            matched_dir,
            required_approvers: effective_owners,
            self_approve,
            auto_approve_if,
            is_protected,
            requires_root_owner: false,
        })
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let mut ws = IntKeyMap::new();
        ws.insert(0, encode_str_vec(&self.config.workspace.scratch_paths));
        ws.insert(1, encode_str_vec(&self.config.workspace.keep_ignored));
        ws.insert(2, encode_str_vec(&self.config.workspace.protected_paths));
        ws.insert_opt(
            3,
            self.config
                .workspace
                .warm_seed
                .as_ref()
                .filter(|s| !s.is_empty()),
            |s| CborValue::text(s.as_str()),
        );
        ws.insert_opt(
            4,
            self.config
                .workspace
                .disk_budget
                .as_ref()
                .filter(|s| !s.is_empty()),
            |s| CborValue::text(s.as_str()),
        );

        let mut acc = IntKeyMap::new();
        acc.insert(
            0,
            CborValue::uint(u64::from(self.config.access.auto_approve_if.to_u8())),
        );
        acc.insert(1, CborValue::Bool(self.config.access.self_approve));
        acc.insert(
            2,
            CborValue::Bool(self.config.access.hardware_key_for_owner_actions),
        );

        let mut chk = IntKeyMap::new();
        chk.insert(0, CborValue::text(self.config.checks.landing_mode.as_str()));
        chk.insert(1, encode_str_vec(&self.config.checks.registry_allowlist));

        let rules_arr = self
            .rules_by_dir
            .iter()
            .map(|(dir, rule)| {
                let mut rm = IntKeyMap::new();
                rm.insert(0, CborValue::text(dir.as_str()));
                rm.insert(1, CborValue::Bool(rule.inherit));
                rm.insert(2, encode_str_vec(&rule.owners));
                rm.insert_opt(3, rule.auto_approve_if, |p| {
                    CborValue::uint(u64::from(p.to_u8()))
                });
                rm.insert_opt(4, rule.self_approve, CborValue::Bool);
                rm.into_value()
            })
            .collect();

        let mut root = IntKeyMap::new();
        root.insert(0, ws.into_value());
        root.insert(1, acc.into_value());
        root.insert(2, chk.into_value());
        root.insert(3, CborValue::Array(rules_arr));
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;

        let mut wsr = IntMapReader::from_value(r.take_req(0).map_err(DerivedError::CorruptData)?)
            .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let scratch_paths =
            decode_str_vec(wsr.take_req(0).map_err(DerivedError::CorruptData)?)?;
        let keep_ignored =
            decode_str_vec(wsr.take_req(1).map_err(DerivedError::CorruptData)?)?;
        let protected_paths =
            decode_str_vec(wsr.take_req(2).map_err(DerivedError::CorruptData)?)?;
        let warm_seed = wsr.take_opt(3).map(decode_text).transpose()?;
        let disk_budget = wsr.take_opt(4).map(decode_text).transpose()?;
        wsr.finish().map_err(DerivedError::CorruptData)?;

        let mut accr = IntMapReader::from_value(r.take_req(1).map_err(DerivedError::CorruptData)?)
            .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let auto_approve_if = AutoApprovePolicy::from_u8(
            accr.take_req(0)
                .map_err(DerivedError::CorruptData)?
                .as_u8()?,
        )?;
        let self_approve = decode_bool(accr.take_req(1).map_err(DerivedError::CorruptData)?)?;
        let hardware_key_for_owner_actions =
            decode_bool(accr.take_req(2).map_err(DerivedError::CorruptData)?)?;
        accr.finish().map_err(DerivedError::CorruptData)?;

        let mut chkr = IntMapReader::from_value(r.take_req(2).map_err(DerivedError::CorruptData)?)
            .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let landing_mode =
            decode_text(chkr.take_req(0).map_err(DerivedError::CorruptData)?)?;
        let registry_allowlist =
            decode_str_vec(chkr.take_req(1).map_err(DerivedError::CorruptData)?)?;
        chkr.finish().map_err(DerivedError::CorruptData)?;

        let CborValue::Array(raw_rules) = r.take_req(3).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "owners rules must be CBOR array".to_owned(),
            ));
        };
        let mut rules_by_dir = BTreeMap::new();
        for item in raw_rules {
            let mut rr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let dir = decode_text(rr.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let inherit = decode_bool(rr.take_req(1).map_err(DerivedError::CorruptData)?)?;
            let owners = decode_str_vec(rr.take_req(2).map_err(DerivedError::CorruptData)?)?;
            let rule_auto = rr
                .take_opt(3)
                .map(|v| AutoApprovePolicy::from_u8(v.as_u8()?))
                .transpose()?;
            let rule_self = rr.take_opt(4).map(decode_bool).transpose()?;
            rr.finish().map_err(DerivedError::CorruptData)?;
            rules_by_dir.insert(
                dir,
                OwnersRule {
                    inherit,
                    owners,
                    auto_approve_if: rule_auto,
                    self_approve: rule_self,
                },
            );
        }
        r.finish().map_err(DerivedError::CorruptData)?;

        Ok(Self {
            config: RepoConfig {
                workspace: WorkspaceSection {
                    scratch_paths,
                    keep_ignored,
                    protected_paths,
                    warm_seed,
                    disk_budget,
                },
                access: AccessSection {
                    auto_approve_if,
                    self_approve,
                    hardware_key_for_owner_actions,
                },
                checks: ChecksSection {
                    landing_mode,
                    registry_allowlist,
                },
            },
            rules_by_dir,
        })
    }
}

/// Build the legacy §20.1 `kind = 5, subkey = "o"` key for `OwnersMap` (retained for legacy
/// on-disk read fallback and purge scrubbing; new snapshots unify onto `kind = 8 / 0x05`).
#[must_use]
pub fn owners_map_key(repo: &str) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_OWNERS, b"o")
}

/// Load persisted `OwnersMap` for `repo` from unified `kind = 8` (`PkgOwnersSnapshot`), falling
/// back to legacy `kind = 5, subkey = "o"` rows if present on disk.
pub fn read_owners_map(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Option<OwnersMap>, DerivedError> {
    if let Some(snap) = crate::code_graph::read_latest_pkg_owners_snapshot(store, repo)? {
        return Ok(Some(snap.owners_map));
    }
    match store.kv_get(KvPartition::Derived, &owners_map_key(repo))? {
        Some(bytes) => Ok(Some(OwnersMap::from_cbor_bytes(&bytes)?)),
        None => Ok(None),
    }
}

/// Recompute and stage `OwnersMap` for `(repo, root_tree_id)` into `batch` via unified
/// `kind = 8` (`PkgOwnersSnapshot`, `0x05` + `0x08`) without writing legacy `kind = 5` rows.
pub fn stage_owners_map(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    root_tree_id: &ObjectId,
) -> Result<OwnersMap, DerivedError> {
    let snap =
        crate::code_graph::stage_pkg_owners_snapshot_strict(store, batch, repo, root_tree_id)?;
    Ok(snap.owners_map)
}

/// True if `path` is an `OWNERS` or `.wot/config.toml` file whose change
/// requires refreshing `OwnersMap`.
#[must_use]
pub fn is_owners_or_config_path(path: &[u8]) -> bool {
    path == b"OWNERS"
        || path.ends_with(b"/OWNERS")
        || path == b".wot/config.toml"
}

fn collect_owners_and_config_files(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, String>,
) -> Result<(), DerivedError> {
    let obj = match store.get_model_object(tree_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(()),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Tree(tree) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Tree at {tree_id}"
        )));
    };
    for e in tree.entries {
        let Ok(name) = std::str::from_utf8(&e.name) else {
            continue;
        };
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match (e.kind, e.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                collect_owners_and_config_files(store, &sub_id, &full, out)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                if is_owners_or_config_path(full.as_bytes())
                    && let Some(text) = read_utf8_blob_opt(store, &blob_id)?
                {
                    out.insert(full, text);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn read_raw_blob_opt(
    store: &dyn StoreBackend,
    blob_id: &ObjectId,
) -> Result<Option<Vec<u8>>, DerivedError> {
    let obj = match store.get_model_object(blob_id) {
        Ok(o) => o,
        Err(StoreError::Purged(_)) => return Ok(None),
        Err(e) => return Err(DerivedError::Store(e)),
    };
    let WotObject::Blob(blob) = obj else {
        return Ok(None);
    };
    let raw = match blob {
        BlobObject::Inline(b) => b,
        BlobObject::Chunked { total_size, chunks } => {
            let mut buf = Vec::with_capacity(total_size as usize);
            for c in chunks {
                match store.get_model_object(&c.chunk_id) {
                    Ok(WotObject::Chunk(ch)) => buf.extend_from_slice(&ch.data),
                    Err(StoreError::Purged(_)) => return Ok(None),
                    Ok(_) => return Ok(None),
                    Err(e) => return Err(DerivedError::Store(e)),
                }
            }
            buf
        }
    };
    Ok(Some(raw))
}

pub(crate) fn read_utf8_blob_opt(
    store: &dyn StoreBackend,
    blob_id: &ObjectId,
) -> Result<Option<String>, DerivedError> {
    Ok(read_raw_blob_opt(store, blob_id)?.and_then(|raw| String::from_utf8(raw).ok()))
}

fn expand_principals(
    entries: &[String],
    groups: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in entries {
        if let Some(group_name) = entry.strip_prefix("group:") {
            if let Some(gmap) = groups {
                if let Some(members) = gmap.get(group_name) {
                    out.extend(members.iter().cloned());
                }
            } else {
                out.insert(entry.clone());
            }
        } else {
            out.insert(entry.clone());
        }
    }
    out
}

fn encode_str_vec(items: &[String]) -> CborValue {
    CborValue::Array(items.iter().map(|s| CborValue::text(s.as_str())).collect())
}

fn decode_str_vec(val: &CborValue) -> Result<Vec<String>, DerivedError> {
    let CborValue::Array(arr) = val else {
        return Err(DerivedError::CorruptData(
            "expected CBOR string array".to_owned(),
        ));
    };
    arr.iter().map(decode_text).collect()
}

fn decode_text(val: &CborValue) -> Result<String, DerivedError> {
    match val {
        CborValue::Text(s) => Ok(s.clone()),
        _ => Err(DerivedError::CorruptData("expected CBOR text".to_owned())),
    }
}

fn decode_bool(val: &CborValue) -> Result<bool, DerivedError> {
    match val {
        CborValue::Bool(b) => Ok(*b),
        _ => Err(DerivedError::CorruptData("expected CBOR bool".to_owned())),
    }
}

// ── `config/acls.toml` Parser, Longest-Prefix Evaluator & `acl_domain_hash` ─

/// Single access-list path rule in `config/acls.toml` (§22.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    /// Normalized path prefix (`""` = repository root, `"secrets"` = `secrets/**`).
    pub path_prefix: String,
    /// Allowed readers (`"alice"`, `"group:core"`, `"*"`).
    pub read: BTreeSet<String>,
    /// Allowed writers (`"alice"`, `"group:core"`, `"*"`).
    pub write: BTreeSet<String>,
}

/// Parsed `config/acls.toml` brain access-control configuration (§9.1, §10, §22.1).
///
/// Rules:
/// - `[groups]` maps group names to lists of user IDs (`group:core` expands to `groups["core"]`).
/// - Longest matching `path_prefix` (on directory/component boundaries) wins.
/// - When rules exist for a repository, any path matching no rule is **denied** (default-deny).
/// - When no rules are configured for a repository, access lists are disabled (default-allow).
/// - Agent sessions inherit their root user's ACL permissions intersected with `SessionContext.grant`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclConfig {
    pub groups: BTreeMap<String, BTreeSet<String>>,
    pub repos: BTreeMap<String, Vec<AclRule>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAclsToml {
    #[serde(default)]
    groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    repos: BTreeMap<String, RawRepoAclSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoAclSection {
    #[serde(default)]
    rules: Vec<RawAclRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAclRule {
    path_prefix: String,
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    write: Vec<String>,
}

impl AclConfig {
    /// Parse `config/acls.toml` TOML text (§22.1).
    pub fn parse_toml(toml_str: &str) -> Result<Self, DerivedError> {
        let raw: RawAclsToml = toml::from_str(toml_str)
            .map_err(|e| DerivedError::ConfigParse(format!("acls.toml: {e}")))?;

        let groups: BTreeMap<String, BTreeSet<String>> = raw
            .groups
            .into_iter()
            .map(|(g, members)| (g, members.into_iter().collect()))
            .collect();

        let mut repos = BTreeMap::new();
        for (repo_id, sec) in raw.repos {
            let mut rules: Vec<AclRule> = Vec::with_capacity(sec.rules.len());
            for r in sec.rules {
                let norm = normalize_prefix(&r.path_prefix);
                let read: BTreeSet<String> = r.read.into_iter().collect();
                let write: BTreeSet<String> = r.write.into_iter().collect();
                if let Some(existing) = rules.iter_mut().find(|x| x.path_prefix == norm) {
                    existing.read = read;
                    existing.write = write;
                } else {
                    rules.push(AclRule {
                        path_prefix: norm,
                        read,
                        write,
                    });
                }
            }
            rules.sort_by(|a, b| a.path_prefix.cmp(&b.path_prefix));
            repos.insert(repo_id, rules);
        }

        Ok(Self { groups, repos })
    }

    /// Find the longest matching `AclRule` for `(repo, path)`.
    #[must_use]
    pub fn matching_rule<'a>(&'a self, repo: &str, path: &str) -> Option<&'a AclRule> {
        let rules = self.repos.get(repo)?;
        let norm_path = normalize_prefix(path);
        rules
            .iter()
            .filter(|r| prefix_covers_path(&r.path_prefix, &norm_path))
            .max_by_key(|r| {
                if r.path_prefix.is_empty() {
                    0usize
                } else {
                    r.path_prefix.len() + 1
                }
            })
    }

    fn user_matches(&self, user_id: &str, principals: &BTreeSet<String>) -> bool {
        if principals.contains("*") || principals.contains(user_id) {
            return true;
        }
        for p in principals {
            if let Some(g) = p.strip_prefix("group:")
                && let Some(members) = self.groups.get(g)
                && members.contains(user_id)
            {
                return true;
            }
        }
        false
    }

    /// Evaluate read permission for `(repo, user_id, path)`.
    #[must_use]
    pub fn can_read(&self, repo: &str, user_id: &str, path: &str) -> bool {
        let Some(rules) = self.repos.get(repo) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        match self.matching_rule(repo, path) {
            Some(rule) => self.user_matches(user_id, &rule.read),
            None => false,
        }
    }

    /// Evaluate write permission for `(repo, user_id, path)`.
    #[must_use]
    pub fn can_write(&self, repo: &str, user_id: &str, path: &str) -> bool {
        let Some(rules) = self.repos.get(repo) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        match self.matching_rule(repo, path) {
            Some(rule) => self.user_matches(user_id, &rule.write),
            None => false,
        }
    }

    /// True if `user_id` has read or write access to at least one path prefix in `repo`
    /// (returns `true` if `repo` has no explicit ACL rules configured).
    #[must_use]
    pub fn has_repo_access(&self, repo: &str, user_id: &str) -> bool {
        let Some(rules) = self.repos.get(repo) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        rules
            .iter()
            .any(|r| self.user_matches(user_id, &r.read) || self.user_matches(user_id, &r.write))
    }

    /// Evaluate read permission for an authenticated `SessionContext` (combining `acls.toml`
    /// for `session.user_id` with `session.grant.allows_read`).
    #[must_use]
    pub fn can_session_read(&self, repo: &str, session: &SessionContext, path: &str) -> bool {
        session.grant.allows_read(repo, path) && self.can_read(repo, &session.user_id, path)
    }

    /// Evaluate write permission for an authenticated `SessionContext` (enforcing `acls.toml`,
    /// `session.grant`, and §4.3/§9.2 read-only protected paths for agent sessions).
    #[must_use]
    pub fn can_session_write(
        &self,
        repo: &str,
        session: &SessionContext,
        path: &str,
        protected: &ProtectedPathMatcher,
    ) -> bool {
        let is_agent = session.principal_kind == PrincipalKind::AgentSession || !session.via.is_empty();
        session.grant.allows_write(repo, path, is_agent, protected)
            && self.can_write(repo, &session.user_id, path)
    }

    /// Compute §10 / §22.1 `acl_domain_hash`:
    /// `blake3` over deterministic CBOR of `(repo_id, acl_epoch_u64, sorted_matching_acl_rules)`
    /// for all rules covering `input_root_prefix` (`""` = repository root).
    ///
    /// Group memberships are expanded into each rule's canonical sorted reader/writer sets so
    /// `[groups]` updates also produce distinct domain hashes.
    #[must_use]
    pub fn acl_domain_hash(
        &self,
        repo_id: &str,
        acl_epoch: u64,
        input_root_prefix: &str,
    ) -> ObjectId {
        let scope = normalize_prefix(input_root_prefix);
        let mut matching: Vec<&AclRule> = Vec::new();

        if let Some(rules) = self.repos.get(repo_id) {
            // 1. Longest ancestor rule covering `scope` itself (baseline rule for `scope`).
            if let Some(base_rule) = self.matching_rule(repo_id, &scope) {
                matching.push(base_rule);
            }
            // 2. Every rule nested strictly inside `scope` (which overrides parts of `input_root`).
            for rule in rules {
                if prefix_covers_path(&scope, &rule.path_prefix)
                    && !matching.iter().any(|r| r.path_prefix == rule.path_prefix)
                {
                    matching.push(rule);
                }
            }
        }

        matching.sort_by(|a, b| a.path_prefix.cmp(&b.path_prefix));
        encode_and_hash_acl_domain(repo_id, acl_epoch, &matching, &self.groups)
    }

    /// Compute `acl_domain_hash` over the exact sorted set of ACL rules matching a collection
    /// of concrete paths inside an `Action`'s `input_root` tree.
    #[must_use]
    pub fn acl_domain_hash_for_paths<'a, I>(
        &self,
        repo_id: &str,
        acl_epoch: u64,
        paths: I,
    ) -> ObjectId
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut by_prefix: BTreeMap<&str, &AclRule> = BTreeMap::new();
        for p in paths {
            if let Some(rule) = self.matching_rule(repo_id, p) {
                by_prefix.insert(rule.path_prefix.as_str(), rule);
            }
        }
        let sorted_rules: Vec<&AclRule> = by_prefix.into_values().collect();
        encode_and_hash_acl_domain(repo_id, acl_epoch, &sorted_rules, &self.groups)
    }
}

fn encode_and_hash_acl_domain(
    repo_id: &str,
    acl_epoch: u64,
    sorted_rules: &[&AclRule],
    groups: &BTreeMap<String, BTreeSet<String>>,
) -> ObjectId {
    let rules_cbor: Vec<CborValue> = sorted_rules
        .iter()
        .map(|r| {
            let exp_read = expand_acl_set(&r.read, groups);
            let exp_write = expand_acl_set(&r.write, groups);
            let mut rm = IntKeyMap::new();
            rm.insert(0, CborValue::text(r.path_prefix.as_str()));
            rm.insert(
                1,
                CborValue::Array(exp_read.into_iter().map(CborValue::text).collect()),
            );
            rm.insert(
                2,
                CborValue::Array(exp_write.into_iter().map(CborValue::text).collect()),
            );
            rm.into_value()
        })
        .collect();

    let tuple = CborValue::Array(vec![
        CborValue::text(repo_id),
        CborValue::uint(acl_epoch),
        CborValue::Array(rules_cbor),
    ]);
    let encoded = tuple.encode().expect("ACL domain tuple is valid CBOR");
    ObjectId::hash_bytes(&encoded)
}

fn expand_acl_set(
    set: &BTreeSet<String>,
    groups: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for item in set {
        if let Some(g) = item.strip_prefix("group:") {
            if let Some(members) = groups.get(g) {
                out.extend(members.iter().cloned());
            }
        } else {
            out.insert(item.clone());
        }
    }
    out
}

fn normalize_prefix(p: &str) -> String {
    p.trim_matches('/').to_owned()
}

fn prefix_covers_path(norm_prefix: &str, norm_path: &str) -> bool {
    if norm_prefix.is_empty() {
        return true;
    }
    norm_path == norm_prefix
        || (norm_path.len() > norm_prefix.len()
            && norm_path.starts_with(norm_prefix)
            && norm_path.as_bytes()[norm_prefix.len()] == b'/')
}
