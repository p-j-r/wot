//! G3 root manifest parsers (`Cargo.toml`, `pnpm-workspace.yaml`, `package.json`, `go.work`,
//! `pyproject.toml`) and G5 full lockfile & workspace dependency graph parsers (`Cargo.lock`,
//! `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock`, `go.mod`, `uv.lock`), powering
//! `--affected` check selection (zero false negatives) and minimal `Action.input_root` subtrees
//! (`KvPartition::Derived`, `kind = 4, subkey = "g"`, §§10, 20.1, 22.1, 22.2 item 8, 24.2).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use wot_model::{
    ActionKind, CborError, CborValue, EntryId, EntryKind, IntKeyMap, IntMapReader, TreeEntry,
    TreeObject, WotObject,
};
use wot_proto::ObjectId;
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::owners::read_utf8_blob_opt;
use crate::{DERIVED_KIND_PKG_GRAPH, DerivedError, derived_key, scan_repo_main_seqs};

// ── Package Adapters & `.wot/checks/*.toml` Schema ──────────────────────────

/// Declared ecosystem adapter for a check or workspace package (§22.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageAdapter {
    #[default]
    None,
    Cargo,
    Pnpm,
    Npm,
    Yarn,
    Go,
    Uv,
}

impl PackageAdapter {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cargo => "cargo",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::Yarn => "yarn",
            Self::Go => "go",
            Self::Uv => "uv",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, DerivedError> {
        match s {
            "none" => Ok(Self::None),
            "cargo" => Ok(Self::Cargo),
            "pnpm" => Ok(Self::Pnpm),
            "npm" => Ok(Self::Npm),
            "yarn" => Ok(Self::Yarn),
            "go" => Ok(Self::Go),
            "uv" => Ok(Self::Uv),
            other => Err(DerivedError::ConfigParse(format!(
                "unknown package_adapter `{other}`"
            ))),
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Cargo => 1,
            Self::Pnpm => 2,
            Self::Npm => 3,
            Self::Yarn => 4,
            Self::Go => 5,
            Self::Uv => 6,
        }
    }

    fn from_u8(v: u8) -> Result<Self, DerivedError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Cargo),
            2 => Ok(Self::Pnpm),
            3 => Ok(Self::Npm),
            4 => Ok(Self::Yarn),
            5 => Ok(Self::Go),
            6 => Ok(Self::Uv),
            other => Err(DerivedError::CorruptData(format!(
                "invalid PackageAdapter discriminant {other}"
            ))),
        }
    }

    /// True if both adapters belong to the same ecosystem family (JS `Pnpm`/`Npm`/`Yarn` share `package.json` workspaces).
    #[must_use]
    pub const fn compatible_ecosystem(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Cargo, Self::Cargo)
                | (Self::Go, Self::Go)
                | (Self::Uv, Self::Uv)
                | (
                    Self::Pnpm | Self::Npm | Self::Yarn,
                    Self::Pnpm | Self::Npm | Self::Yarn
                )
        )
    }
}

/// Ratified check definition from `.wot/checks/<name>.toml` (§10, §22.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSpec {
    pub name: String,
    pub kind: ActionKind,
    pub cmd: Vec<String>,
    pub inputs: Vec<String>,
    pub package_adapter: PackageAdapter,
    pub outputs: Vec<String>,
    pub env_allow: Vec<String>,
    pub timeout_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheckToml {
    name: String,
    kind: String,
    cmd: Vec<String>,
    #[serde(default)]
    inputs: Vec<String>,
    #[serde(default = "default_none_str")]
    package_adapter: String,
    #[serde(default)]
    outputs: Vec<String>,
    #[serde(default)]
    env_allow: Vec<String>,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
}

fn default_none_str() -> String {
    "none".to_owned()
}

const fn default_timeout() -> u64 {
    300
}

/// Parse a `.wot/checks/<name>.toml` check specification (§22.1).
pub fn parse_check_toml(toml_str: &str) -> Result<CheckSpec, DerivedError> {
    let raw: RawCheckToml = toml::from_str(toml_str)
        .map_err(|e| DerivedError::ConfigParse(format!("check toml: {e}")))?;
    if raw.cmd.is_empty() {
        return Err(DerivedError::ConfigParse(
            "check `cmd` cannot be empty".to_owned(),
        ));
    }
    let kind = match raw.kind.as_str() {
        "build" => ActionKind::Build,
        "test" => ActionKind::Test,
        "dep_fetch" => ActionKind::DepFetch,
        "lint" => ActionKind::Lint,
        other => {
            return Err(DerivedError::ConfigParse(format!(
                "invalid check `kind` `{other}`"
            )));
        }
    };
    let package_adapter = PackageAdapter::parse_str(&raw.package_adapter)?;
    let _ = build_globset(&raw.inputs)?;
    Ok(CheckSpec {
        name: raw.name,
        kind,
        cmd: raw.cmd,
        inputs: raw.inputs,
        package_adapter,
        outputs: raw.outputs,
        env_allow: raw.env_allow,
        timeout_secs: raw.timeout_secs,
    })
}

/// Read all ratified `.wot/checks/*.toml` definitions strictly from `main@tip` (§10, §21.2),
/// reusing the warm `kind = 8 / 0x05` `PkgOwnersSnapshot` when cached.
pub fn read_ratified_checks_at_main_tip(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Vec<CheckSpec>, DerivedError> {
    let main_entries = scan_repo_main_seqs(store, repo)?;
    let Some((_, tip_entry)) = main_entries.last_key_value() else {
        return Ok(Vec::new());
    };
    let snap = crate::code_graph::load_or_build_pkg_owners_snapshot_strict(
        store,
        repo,
        Some(&tip_entry.tree_id),
        &BTreeMap::new(),
        true,
    )?;
    Ok(snap.checks)
}

/// Read all `.wot/checks/*.toml` definitions from a given root `TreeObject`.
pub fn read_checks_from_tree(
    store: &dyn StoreBackend,
    root_tree_id: &ObjectId,
) -> Result<Vec<CheckSpec>, DerivedError> {
    let mut files = BTreeMap::new();
    collect_check_files(store, root_tree_id, "", &mut files)?;
    let mut checks = Vec::with_capacity(files.len());
    for (path, content) in files {
        if path.starts_with(".wot/checks/") && path.ends_with(".toml") {
            checks.push(parse_check_toml(&content)?);
        }
    }
    checks.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(checks)
}

// ── Package Graph Data Model (`kind = 4, subkey = "g"`) ─────────────────────

/// Internal workspace package discovered from root & member manifests + lockfiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePackage {
    /// Canonical package ID (`"<family>:<name>@<dir>"`).
    pub id: String,
    /// Ecosystem adapter (`Cargo`, `Pnpm`, `Npm`, `Yarn`, `Go`, `Uv`).
    pub adapter: PackageAdapter,
    /// Package or Go module name.
    pub name: String,
    /// Normalized repository-relative package directory (`""` = repo root).
    pub dir: String,
    /// Repository-relative manifest path (e.g. `"crates/core/Cargo.toml"`).
    pub manifest_path: String,
    /// Direct internal workspace dependencies (`WorkspacePackage.id`).
    pub workspace_deps: BTreeSet<String>,
    /// Transitive external lockfile dependencies (`LockPackage.id`, e.g. `"cargo:serde"`).
    pub external_deps: BTreeSet<String>,
}

/// Resolved external dependency entry extracted from a lockfile (G5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockPackage {
    /// Canonical external lock ID (`"<family>:<normalized_name>"`).
    pub id: String,
    pub adapter: PackageAdapter,
    pub name: String,
    /// Deterministic version + checksum/integrity/source fingerprint across all locked versions of `name`.
    pub fingerprint: String,
    /// Direct external dependencies (`LockPackage.id`) recorded in the lockfile.
    pub deps: BTreeSet<String>,
}

/// Complete multi-ecosystem repository package & lockfile graph (`kind = 4, subkey = "g"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageGraph {
    /// Internal workspace packages keyed by `WorkspacePackage.id`.
    pub packages: BTreeMap<String, WorkspacePackage>,
    /// External lockfile packages keyed by `LockPackage.id`.
    pub lock_packages: BTreeMap<String, LockPackage>,
    /// Repository-relative paths of all root/workspace manifests and lockfiles observed.
    pub root_files: BTreeSet<String>,
}

/// Build the legacy §20.1 `kind = 4, subkey = "g"` key for `PackageGraph` (retained for legacy
/// on-disk read fallback and purge scrubbing; new snapshots unify onto `kind = 8 / 0x05`).
#[must_use]
pub fn pkg_graph_key(repo: &str) -> Vec<u8> {
    derived_key(repo, DERIVED_KIND_PKG_GRAPH, b"g")
}

/// Read persisted `PackageGraph` for `repo` from unified `kind = 8` (`PkgOwnersSnapshot`), falling
/// back to legacy `kind = 4, subkey = "g"` rows if present on disk.
pub fn read_pkg_graph(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<Option<PackageGraph>, DerivedError> {
    if let Some(snap) = crate::code_graph::read_latest_pkg_owners_snapshot(store, repo)? {
        return Ok(Some(snap.pkg_graph));
    }
    match store.kv_get(KvPartition::Derived, &pkg_graph_key(repo))? {
        Some(bytes) => Ok(Some(PackageGraph::from_cbor_bytes(&bytes)?)),
        None => Ok(None),
    }
}

/// Recompute and stage `PackageGraph` for `(repo, root_tree_id)` into `batch` via unified
/// `kind = 8` (`PkgOwnersSnapshot`, `0x05` + `0x08`) without writing legacy `kind = 4` rows.
pub fn stage_pkg_graph(
    store: &dyn StoreBackend,
    batch: &mut WriteBatch,
    repo: &str,
    root_tree_id: &ObjectId,
) -> Result<PackageGraph, DerivedError> {
    let snap =
        crate::code_graph::stage_pkg_owners_snapshot_strict(store, batch, repo, root_tree_id)?;
    Ok(snap.pkg_graph)
}

/// True if `path` is a manifest or lockfile whose modification requires refreshing `PackageGraph`.
#[must_use]
pub fn is_manifest_or_lockfile_path(path: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(path) else {
        return false;
    };
    let file_name = s.rsplit('/').next().unwrap_or(s);
    matches!(
        file_name,
        "Cargo.toml"
            | "Cargo.lock"
            | "pnpm-workspace.yaml"
            | "pnpm-lock.yaml"
            | "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "go.work"
            | "go.work.sum"
            | "go.mod"
            | "go.sum"
            | "pyproject.toml"
            | "uv.lock"
    )
}

impl PackageGraph {
    /// Build a full `PackageGraph` by scanning manifests and lockfiles in `root_tree_id`.
    pub fn build_from_tree(
        store: &dyn StoreBackend,
        root_tree_id: &ObjectId,
    ) -> Result<Self, DerivedError> {
        let mut manifest_files = BTreeMap::new();
        collect_manifest_and_lock_files(store, root_tree_id, "", &mut manifest_files)?;
        Self::build_from_file_map(&manifest_files)
    }

    /// Build a full `PackageGraph` from an in-memory map of `(repo_path -> utf8_contents)`.
    pub fn build_from_file_map(
        files: &BTreeMap<String, String>,
    ) -> Result<Self, DerivedError> {
        let mut graph = Self::default();
        for k in files.keys() {
            if is_manifest_or_lockfile_path(k.as_bytes()) {
                graph.root_files.insert(k.clone());
            }
        }

        parse_cargo_ecosystem(files, &mut graph)?;
        parse_js_ecosystem(files, &mut graph)?;
        parse_go_ecosystem(files, &mut graph)?;
        parse_python_uv_ecosystem(files, &mut graph)?;

        // Expand transitive `external_deps` across `lock_packages` for every `WorkspacePackage`.
        propagate_transitive_external_deps(&mut graph);

        Ok(graph)
    }

    /// Compute reverse workspace dependency map (`dep_pkg_id -> set of dependent pkg_ids`).
    #[must_use]
    pub fn reverse_workspace_deps(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut rev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for pkg in self.packages.values() {
            for dep_id in &pkg.workspace_deps {
                rev.entry(dep_id.clone())
                    .or_default()
                    .insert(pkg.id.clone());
            }
        }
        rev
    }

    /// Return the full forward transitive workspace dependency closure `{pkg_id} ∪ deps*(pkg_id)`.
    #[must_use]
    pub fn transitive_forward_workspace_deps(&self, start_ids: &BTreeSet<String>) -> BTreeSet<String> {
        let mut visited = start_ids.clone();
        let mut queue: VecDeque<String> = start_ids.iter().cloned().collect();
        while let Some(curr) = queue.pop_front() {
            if let Some(pkg) = self.packages.get(&curr) {
                for dep in &pkg.workspace_deps {
                    if visited.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }
        }
        visited
    }

    /// Return the full reverse transitive workspace dependency closure `{pkg_id} ∪ rdeps*(pkg_id)`.
    #[must_use]
    pub fn transitive_reverse_workspace_deps(&self, direct_ids: &BTreeSet<String>) -> BTreeSet<String> {
        let rev = self.reverse_workspace_deps();
        let mut visited = direct_ids.clone();
        let mut queue: VecDeque<String> = direct_ids.iter().cloned().collect();
        while let Some(curr) = queue.pop_front() {
            if let Some(dependents) = rev.get(&curr) {
                for dep_by in dependents {
                    if visited.insert(dep_by.clone()) {
                        queue.push_back(dep_by.clone());
                    }
                }
            }
        }
        visited
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CborError> {
        let pkgs_arr = self
            .packages
            .values()
            .map(|p| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::text(p.id.as_str()));
                m.insert(1, CborValue::uint(u64::from(p.adapter.to_u8())));
                m.insert(2, CborValue::text(p.name.as_str()));
                m.insert(3, CborValue::text(p.dir.as_str()));
                m.insert(4, CborValue::text(p.manifest_path.as_str()));
                m.insert(
                    5,
                    CborValue::Array(
                        p.workspace_deps
                            .iter()
                            .map(|s| CborValue::text(s.as_str()))
                            .collect(),
                    ),
                );
                m.insert(
                    6,
                    CborValue::Array(
                        p.external_deps
                            .iter()
                            .map(|s| CborValue::text(s.as_str()))
                            .collect(),
                    ),
                );
                m.into_value()
            })
            .collect();

        let locks_arr = self
            .lock_packages
            .values()
            .map(|lp| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::text(lp.id.as_str()));
                m.insert(1, CborValue::uint(u64::from(lp.adapter.to_u8())));
                m.insert(2, CborValue::text(lp.name.as_str()));
                m.insert(3, CborValue::text(lp.fingerprint.as_str()));
                m.insert(
                    4,
                    CborValue::Array(
                        lp.deps
                            .iter()
                            .map(|s| CborValue::text(s.as_str()))
                            .collect(),
                    ),
                );
                m.into_value()
            })
            .collect();

        let roots_arr = self
            .root_files
            .iter()
            .map(|s| CborValue::text(s.as_str()))
            .collect();

        let mut root = IntKeyMap::new();
        root.insert(0, CborValue::Array(pkgs_arr));
        root.insert(1, CborValue::Array(locks_arr));
        root.insert(2, CborValue::Array(roots_arr));
        root.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, DerivedError> {
        let val = CborValue::decode(bytes)?;
        let mut r =
            IntMapReader::from_value(&val).map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
        let CborValue::Array(raw_pkgs) = r.take_req(0).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "pkg_graph packages must be array".to_owned(),
            ));
        };
        let mut packages = BTreeMap::new();
        for item in raw_pkgs {
            let mut pr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let id = as_cbor_text(pr.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let adapter = PackageAdapter::from_u8(
                pr.take_req(1)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let name = as_cbor_text(pr.take_req(2).map_err(DerivedError::CorruptData)?)?;
            let dir = as_cbor_text(pr.take_req(3).map_err(DerivedError::CorruptData)?)?;
            let manifest_path = as_cbor_text(pr.take_req(4).map_err(DerivedError::CorruptData)?)?;
            let workspace_deps =
                as_cbor_text_set(pr.take_req(5).map_err(DerivedError::CorruptData)?)?;
            let external_deps =
                as_cbor_text_set(pr.take_req(6).map_err(DerivedError::CorruptData)?)?;
            pr.finish().map_err(DerivedError::CorruptData)?;
            packages.insert(
                id.clone(),
                WorkspacePackage {
                    id,
                    adapter,
                    name,
                    dir,
                    manifest_path,
                    workspace_deps,
                    external_deps,
                },
            );
        }

        let CborValue::Array(raw_locks) = r.take_req(1).map_err(DerivedError::CorruptData)? else {
            return Err(DerivedError::CorruptData(
                "pkg_graph lock_packages must be array".to_owned(),
            ));
        };
        let mut lock_packages = BTreeMap::new();
        for item in raw_locks {
            let mut lr = IntMapReader::from_value(item)
                .map_err(|e| DerivedError::CorruptData(e.to_owned()))?;
            let id = as_cbor_text(lr.take_req(0).map_err(DerivedError::CorruptData)?)?;
            let adapter = PackageAdapter::from_u8(
                lr.take_req(1)
                    .map_err(DerivedError::CorruptData)?
                    .as_u8()?,
            )?;
            let name = as_cbor_text(lr.take_req(2).map_err(DerivedError::CorruptData)?)?;
            let fingerprint = as_cbor_text(lr.take_req(3).map_err(DerivedError::CorruptData)?)?;
            let deps = as_cbor_text_set(lr.take_req(4).map_err(DerivedError::CorruptData)?)?;
            lr.finish().map_err(DerivedError::CorruptData)?;
            lock_packages.insert(
                id.clone(),
                LockPackage {
                    id,
                    adapter,
                    name,
                    fingerprint,
                    deps,
                },
            );
        }

        let root_files = as_cbor_text_set(r.take_req(2).map_err(DerivedError::CorruptData)?)?;
        r.finish().map_err(DerivedError::CorruptData)?;

        Ok(Self {
            packages,
            lock_packages,
            root_files,
        })
    }
}

fn as_cbor_text(v: &CborValue) -> Result<String, DerivedError> {
    match v {
        CborValue::Text(s) => Ok(s.clone()),
        _ => Err(DerivedError::CorruptData("expected CBOR text".to_owned())),
    }
}

fn as_cbor_text_set(v: &CborValue) -> Result<BTreeSet<String>, DerivedError> {
    let CborValue::Array(arr) = v else {
        return Err(DerivedError::CorruptData("expected CBOR array".to_owned()));
    };
    arr.iter().map(as_cbor_text).collect()
}

// ── 1. Cargo (`Cargo.toml` + `Cargo.lock`) ──────────────────────────────────

fn parse_cargo_ecosystem(
    files: &BTreeMap<String, String>,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let mut cargo_tomls: BTreeMap<String, toml::Table> = BTreeMap::new();
    for (path, content) in files {
        if path == "Cargo.toml" || path.ends_with("/Cargo.toml") {
            let tbl: toml::Table = toml::from_str(content)
                .map_err(|e| DerivedError::ConfigParse(format!("{path}: {e}")))?;
            cargo_tomls.insert(path.clone(), tbl);
        }
    }
    if cargo_tomls.is_empty() {
        return Ok(());
    }

    // Collect workspace-level `[workspace.dependencies]` path mappings (`dep_key -> resolved_dir`)
    // and `[workspace].exclude` patterns so excluded `[package]` manifests are never re-added.
    let mut ws_dep_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut ws_dep_pkg_names: BTreeMap<String, String> = BTreeMap::new();
    let mut active_manifest_paths: BTreeSet<String> = BTreeSet::new();
    let mut excluded_manifest_paths: BTreeSet<String> = BTreeSet::new();

    for (manifest_path, tbl) in &cargo_tomls {
        let base_dir = parent_dir(manifest_path);
        if let Some(ws_tbl) = tbl.get("workspace").and_then(toml::Value::as_table) {
            let exc: Vec<String> = ws_tbl
                .get("exclude")
                .and_then(toml::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(toml::Value::as_str)
                        .map(|g| join_rel_path(base_dir, g))
                        .collect()
                })
                .unwrap_or_default();
            let exc_set = build_globset(&exc)?;
            for candidate_manifest in cargo_tomls.keys() {
                let cand_dir = parent_dir(candidate_manifest);
                if matches_exclude_pattern(cand_dir, &exc, &exc_set) {
                    excluded_manifest_paths.insert(candidate_manifest.clone());
                }
            }

            if let Some(members) = ws_tbl.get("members").and_then(toml::Value::as_array) {
                let inc: Vec<String> = members
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .map(|g| join_rel_path(base_dir, g))
                    .collect();
                let inc_set = build_globset(&inc)?;
                for candidate_manifest in cargo_tomls.keys() {
                    let cand_dir = parent_dir(candidate_manifest);
                    if inc_set.is_match(cand_dir)
                        && !excluded_manifest_paths.contains(candidate_manifest)
                    {
                        active_manifest_paths.insert(candidate_manifest.clone());
                    }
                }
            }
            if let Some(wdeps) = ws_tbl.get("dependencies").and_then(toml::Value::as_table) {
                for (dep_key, dep_val) in wdeps {
                    if let Some(dt) = dep_val.as_table() {
                        let actual_name = dt
                            .get("package")
                            .and_then(toml::Value::as_str)
                            .unwrap_or(dep_key.as_str())
                            .to_owned();
                        ws_dep_pkg_names.insert(dep_key.clone(), actual_name);
                        if let Some(rel_p) = dt.get("path").and_then(toml::Value::as_str) {
                            ws_dep_paths.insert(dep_key.clone(), join_rel_path(base_dir, rel_p));
                        }
                    } else {
                        ws_dep_pkg_names.insert(dep_key.clone(), dep_key.clone());
                    }
                }
            }
        }
    }

    for (manifest_path, tbl) in &cargo_tomls {
        if tbl.contains_key("package") && !excluded_manifest_paths.contains(manifest_path) {
            active_manifest_paths.insert(manifest_path.clone());
        }
    }
    active_manifest_paths.retain(|p| !excluded_manifest_paths.contains(p));

    // First pass: register every Cargo `[package]`.
    let mut name_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut dir_to_id: BTreeMap<String, String> = BTreeMap::new();

    for manifest_path in &active_manifest_paths {
        let Some(tbl) = cargo_tomls.get(manifest_path) else {
            continue;
        };
        let Some(pkg_tbl) = tbl.get("package").and_then(toml::Value::as_table) else {
            continue;
        };
        let Some(name) = pkg_tbl.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let dir = parent_dir(manifest_path).to_owned();
        let id = format!("cargo:{name}@{dir}");
        name_to_id.insert(name.to_owned(), id.clone());
        dir_to_id.insert(dir.clone(), id.clone());
        graph.packages.insert(
            id.clone(),
            WorkspacePackage {
                id,
                adapter: PackageAdapter::Cargo,
                name: name.to_owned(),
                dir,
                manifest_path: manifest_path.clone(),
                workspace_deps: BTreeSet::new(),
                external_deps: BTreeSet::new(),
            },
        );
    }

    // Second pass: extract Cargo dependency tables from `Cargo.toml`.
    for manifest_path in &active_manifest_paths {
        let dir = parent_dir(manifest_path);
        let Some(pkg_id) = dir_to_id.get(dir).cloned() else {
            continue;
        };
        let tbl = &cargo_tomls[manifest_path];
        let mut dep_tables: Vec<&toml::Table> = Vec::new();
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(dt) = tbl.get(section).and_then(toml::Value::as_table) {
                dep_tables.push(dt);
            }
        }
        if let Some(targets) = tbl.get("target").and_then(toml::Value::as_table) {
            for t_val in targets.values() {
                if let Some(tt) = t_val.as_table() {
                    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        if let Some(dt) = tt.get(section).and_then(toml::Value::as_table) {
                            dep_tables.push(dt);
                        }
                    }
                }
            }
        }

        let mut ws_deps = BTreeSet::new();
        let mut ext_deps = BTreeSet::new();

        for dt in dep_tables {
            for (dep_key, dep_val) in dt {
                let mut resolved_internal: Option<String> = None;
                let mut actual_crate_name = dep_key.clone();

                if let Some(spec) = dep_val.as_table() {
                    if let Some(pkg_override) = spec.get("package").and_then(toml::Value::as_str) {
                        actual_crate_name = pkg_override.to_owned();
                    }
                    if let Some(rel_path) = spec.get("path").and_then(toml::Value::as_str) {
                        let target_dir = join_rel_path(dir, rel_path);
                        if let Some(target_id) = dir_to_id.get(&target_dir) {
                            resolved_internal = Some(target_id.clone());
                        }
                    } else if spec
                        .get("workspace")
                        .and_then(toml::Value::as_bool)
                        .unwrap_or(false)
                    {
                        if let Some(ws_name) = ws_dep_pkg_names.get(dep_key) {
                            actual_crate_name = ws_name.clone();
                        }
                        if let Some(target_dir) = ws_dep_paths.get(dep_key)
                            && let Some(target_id) = dir_to_id.get(target_dir)
                        {
                            resolved_internal = Some(target_id.clone());
                        }
                    }
                }

                if resolved_internal.is_none()
                    && let Some(target_id) = name_to_id.get(&actual_crate_name)
                {
                    resolved_internal = Some(target_id.clone());
                }

                if let Some(internal_id) = resolved_internal {
                    if internal_id != pkg_id {
                        ws_deps.insert(internal_id);
                    }
                } else {
                    ext_deps.insert(format!("cargo:{actual_crate_name}"));
                }
            }
        }

        if let Some(pkg) = graph.packages.get_mut(&pkg_id) {
            pkg.workspace_deps.extend(ws_deps);
            pkg.external_deps.extend(ext_deps);
        }
    }

    // Third pass (G5): parse all `Cargo.lock` files.
    for (path, content) in files {
        if path == "Cargo.lock" || path.ends_with("/Cargo.lock") {
            parse_cargo_lock(content, path, &name_to_id, graph)?;
        }
    }

    Ok(())
}

fn parse_cargo_lock(
    content: &str,
    lock_path: &str,
    name_to_id: &BTreeMap<String, String>,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let tbl: toml::Table = toml::from_str(content)
        .map_err(|e| DerivedError::ConfigParse(format!("{lock_path}: {e}")))?;
    let Some(pkgs) = tbl.get("package").and_then(toml::Value::as_array) else {
        return Ok(());
    };

    // Accumulate possibly multiple versions of the same crate into one deterministic fingerprint + dep union.
    let mut ext_accum: BTreeMap<String, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();

    for item in pkgs {
        let Some(pt) = item.as_table() else {
            continue;
        };
        let Some(name) = pt.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let version = pt
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("0.0.0");
        let source = pt.get("source").and_then(toml::Value::as_str);
        let checksum = pt
            .get("checksum")
            .and_then(toml::Value::as_str)
            .unwrap_or("");

        let dep_names: Vec<String> = pt
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(toml::Value::as_str)
                    .filter_map(|s| s.split_whitespace().next())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        if source.is_none()
            && let Some(ws_pkg_id) = name_to_id.get(name)
        {
            if let Some(ws_pkg) = graph.packages.get_mut(ws_pkg_id) {
                for dep_name in &dep_names {
                    if let Some(target_ws_id) = name_to_id.get(dep_name) {
                        if target_ws_id != ws_pkg_id {
                            ws_pkg.workspace_deps.insert(target_ws_id.clone());
                        }
                    } else {
                        ws_pkg.external_deps.insert(format!("cargo:{dep_name}"));
                    }
                }
            }
            continue;
        }

        let lock_id = format!("cargo:{name}");
        let entry = ext_accum.entry(name.to_owned()).or_default();
        entry
            .0
            .push(format!("{version}|{}|{checksum}", source.unwrap_or("local")));
        for dep_name in dep_names {
            if !name_to_id.contains_key(&dep_name) {
                entry.1.insert(format!("cargo:{dep_name}"));
            }
        }
        let _ = lock_id;
    }

    for (name, (mut fps, deps)) in ext_accum {
        fps.sort();
        fps.dedup();
        let id = format!("cargo:{name}");
        graph.lock_packages.insert(
            id.clone(),
            LockPackage {
                id,
                adapter: PackageAdapter::Cargo,
                name,
                fingerprint: fps.join(";"),
                deps,
            },
        );
    }
    Ok(())
}

// ── 2. JS / TS (`pnpm-workspace.yaml`, `package.json`, `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock`) ─

fn parse_js_ecosystem(
    files: &BTreeMap<String, String>,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let mut pkg_jsons: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (path, content) in files {
        if (path == "package.json" || path.ends_with("/package.json"))
            && !path.contains("node_modules/")
        {
            let val: serde_json::Value = serde_json::from_str(content)
                .map_err(|e| DerivedError::ConfigParse(format!("{path}: {e}")))?;
            pkg_jsons.insert(path.clone(), val);
        }
    }

    let has_pnpm = files
        .keys()
        .any(|k| k == "pnpm-workspace.yaml" || k == "pnpm-lock.yaml" || k.ends_with("/pnpm-lock.yaml"));
    let has_yarn = files
        .keys()
        .any(|k| k == "yarn.lock" || k.ends_with("/yarn.lock"));

    let js_adapter = if has_pnpm {
        PackageAdapter::Pnpm
    } else if has_yarn {
        PackageAdapter::Yarn
    } else {
        PackageAdapter::Npm
    };

    // Collect workspace member globs from `pnpm-workspace.yaml` and `package.json` `workspaces`.
    let mut include_globs: Vec<String> = Vec::new();
    let mut exclude_globs: Vec<String> = Vec::new();

    for (path, content) in files {
        if path == "pnpm-workspace.yaml" || path.ends_with("/pnpm-workspace.yaml") {
            let base = parent_dir(path);
            let (inc, exc) = parse_pnpm_workspace_yaml(content, base);
            include_globs.extend(inc);
            exclude_globs.extend(exc);
        }
    }

    for (path, json) in &pkg_jsons {
        let base = parent_dir(path);
        if let Some(ws) = json.get("workspaces") {
            let patterns: Vec<&str> = if let Some(arr) = ws.as_array() {
                arr.iter().filter_map(serde_json::Value::as_str).collect()
            } else if let Some(arr) = ws
                .as_object()
                .and_then(|o| o.get("packages"))
                .and_then(serde_json::Value::as_array)
            {
                arr.iter().filter_map(serde_json::Value::as_str).collect()
            } else {
                Vec::new()
            };
            for pat in patterns {
                if let Some(neg) = pat.strip_prefix('!') {
                    exclude_globs.push(join_rel_path(base, neg));
                } else {
                    include_globs.push(join_rel_path(base, pat));
                }
            }
        }
    }

    let inc_set = build_globset(&include_globs)?;
    let exc_set = build_globset(&exclude_globs)?;

    let mut name_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut dir_to_id: BTreeMap<String, String> = BTreeMap::new();

    for (manifest_path, json) in &pkg_jsons {
        let dir = parent_dir(manifest_path);
        // Include root `package.json`, any glob-matched member, or standalone `package.json` when no workspace globs exist.
        let active = dir.is_empty()
            || include_globs.is_empty()
            || (inc_set.is_match(dir) && !exc_set.is_match(dir));
        if !active {
            continue;
        }
        let name = json
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if dir.is_empty() {
                    "root".to_owned()
                } else {
                    dir.to_owned()
                }
            });
        let id = format!("js:{name}@{dir}");
        name_to_id.insert(name.clone(), id.clone());
        dir_to_id.insert(dir.to_owned(), id.clone());
        graph.packages.insert(
            id.clone(),
            WorkspacePackage {
                id,
                adapter: js_adapter,
                name,
                dir: dir.to_owned(),
                manifest_path: manifest_path.clone(),
                workspace_deps: BTreeSet::new(),
                external_deps: BTreeSet::new(),
            },
        );
    }

    // Extract dependencies from `package.json`
    for (manifest_path, json) in &pkg_jsons {
        let dir = parent_dir(manifest_path);
        let Some(pkg_id) = dir_to_id.get(dir).cloned() else {
            continue;
        };
        let mut ws_deps = BTreeSet::new();
        let mut ext_deps = BTreeSet::new();

        for field in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ] {
            let Some(obj) = json.get(field).and_then(serde_json::Value::as_object) else {
                continue;
            };
            for (dep_name, spec_val) in obj {
                let spec_str = spec_val.as_str().unwrap_or("");
                let mut internal_target = None;
                if let Some(rel) = spec_str
                    .strip_prefix("link:")
                    .or_else(|| spec_str.strip_prefix("file:"))
                {
                    let target_dir = join_rel_path(dir, rel);
                    if let Some(tid) = dir_to_id.get(&target_dir) {
                        internal_target = Some(tid.clone());
                    }
                }
                if internal_target.is_none()
                    && let Some(tid) = name_to_id.get(dep_name)
                {
                    internal_target = Some(tid.clone());
                }

                if let Some(tid) = internal_target {
                    if tid != pkg_id {
                        ws_deps.insert(tid);
                    }
                } else {
                    ext_deps.insert(format!("js:{dep_name}"));
                }
            }
        }

        if let Some(pkg) = graph.packages.get_mut(&pkg_id) {
            pkg.workspace_deps.extend(ws_deps);
            pkg.external_deps.extend(ext_deps);
        }
    }

    // Parse G5 JS lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
    for (path, content) in files {
        if path == "package-lock.json" || path.ends_with("/package-lock.json") {
            parse_package_lock_json(content, path, &name_to_id, &dir_to_id, js_adapter, graph)?;
        } else if path == "pnpm-lock.yaml" || path.ends_with("/pnpm-lock.yaml") {
            parse_pnpm_lock_yaml(content, path, &name_to_id, &dir_to_id, js_adapter, graph);
        } else if path == "yarn.lock" || path.ends_with("/yarn.lock") {
            parse_yarn_lock(content, path, &name_to_id, &dir_to_id, js_adapter, graph);
        }
    }

    Ok(())
}

fn parse_pnpm_workspace_yaml(content: &str, base_dir: &str) -> (Vec<String>, Vec<String>) {
    let mut inc = Vec::new();
    let mut exc = Vec::new();
    let mut in_packages = false;

    for raw_line in content.lines() {
        let line = strip_yaml_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            in_packages = trimmed.starts_with("packages:");
            continue;
        }
        if in_packages && let Some(item) = trimmed.strip_prefix('-') {
            let pat = unquote_str(item.trim());
            if pat.is_empty() {
                continue;
            }
            if let Some(neg) = pat.strip_prefix('!') {
                exc.push(join_rel_path(base_dir, neg.trim()));
            } else {
                inc.push(join_rel_path(base_dir, pat));
            }
        }
    }
    (inc, exc)
}

fn parse_package_lock_json(
    content: &str,
    lock_path: &str,
    name_to_id: &BTreeMap<String, String>,
    dir_to_id: &BTreeMap<String, String>,
    adapter: PackageAdapter,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let root: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| DerivedError::ConfigParse(format!("{lock_path}: {e}")))?;
    let base_dir = parent_dir(lock_path);
    let mut ext_accum: BTreeMap<String, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();

    // npm lockfile v2 / v3 `"packages"` map
    if let Some(pkgs_obj) = root.get("packages").and_then(serde_json::Value::as_object) {
        for (pkg_key, entry_val) in pkgs_obj {
            let Some(entry) = entry_val.as_object() else {
                continue;
            };
            if entry
                .get("link")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }

            if let Some(nm_idx) = pkg_key.rfind("node_modules/") {
                let ext_name = &pkg_key[(nm_idx + "node_modules/".len())..];
                if ext_name.is_empty() || name_to_id.contains_key(ext_name) {
                    continue;
                }
                let ver = entry
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let integ = entry
                    .get("integrity")
                    .or_else(|| entry.get("resolved"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let acc = ext_accum.entry(ext_name.to_owned()).or_default();
                acc.0.push(format!("{ver}|{integ}"));
                for df in ["dependencies", "optionalDependencies", "peerDependencies"] {
                    if let Some(dobj) = entry.get(df).and_then(serde_json::Value::as_object) {
                        for dname in dobj.keys() {
                            if !name_to_id.contains_key(dname) {
                                acc.1.insert(format!("js:{dname}"));
                            }
                        }
                    }
                }
            } else {
                // Workspace member entry inside `"packages"`
                let member_dir = join_rel_path(base_dir, pkg_key);
                if let Some(ws_id) = dir_to_id.get(&member_dir)
                    && let Some(ws_pkg) = graph.packages.get_mut(ws_id)
                {
                    for df in [
                        "dependencies",
                        "devDependencies",
                        "optionalDependencies",
                        "peerDependencies",
                    ] {
                        if let Some(dobj) = entry.get(df).and_then(serde_json::Value::as_object) {
                            for dname in dobj.keys() {
                                if let Some(tid) = name_to_id.get(dname) {
                                    if tid != ws_id {
                                        ws_pkg.workspace_deps.insert(tid.clone());
                                    }
                                } else {
                                    ws_pkg.external_deps.insert(format!("js:{dname}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // npm lockfile v1 `"dependencies"` fallback
    if ext_accum.is_empty()
        && let Some(deps_obj) = root
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
    {
        collect_npm_v1_deps(deps_obj, name_to_id, &mut ext_accum);
    }

    insert_js_lock_accum(ext_accum, adapter, graph);
    Ok(())
}

fn collect_npm_v1_deps(
    deps_obj: &serde_json::Map<String, serde_json::Value>,
    name_to_id: &BTreeMap<String, String>,
    ext_accum: &mut BTreeMap<String, (Vec<String>, BTreeSet<String>)>,
) {
    for (name, val) in deps_obj {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if name_to_id.contains_key(name) {
            continue;
        }
        let ver = obj
            .get("version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let integ = obj
            .get("integrity")
            .or_else(|| obj.get("resolved"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let acc = ext_accum.entry(name.clone()).or_default();
        acc.0.push(format!("{ver}|{integ}"));
        if let Some(req) = obj.get("requires").and_then(serde_json::Value::as_object) {
            for rname in req.keys() {
                if !name_to_id.contains_key(rname) {
                    acc.1.insert(format!("js:{rname}"));
                }
            }
        }
        if let Some(sub) = obj
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
        {
            collect_npm_v1_deps(sub, name_to_id, ext_accum);
        }
    }
}

fn parse_pnpm_lock_yaml(
    content: &str,
    lock_path: &str,
    name_to_id: &BTreeMap<String, String>,
    dir_to_id: &BTreeMap<String, String>,
    adapter: PackageAdapter,
    graph: &mut PackageGraph,
) {
    let base_dir = parent_dir(lock_path);
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TopSection {
        Other,
        Importers,
        Packages,
    }
    let mut section = TopSection::Other;
    let mut current_importer_dir: Option<String> = None;
    let mut current_importer_dep: Option<String> = None;
    let mut current_ext_pkg: Option<String> = None;
    let mut in_ext_deps = false;
    let mut ext_accum: BTreeMap<String, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();

    for raw_line in content.lines() {
        let line = strip_yaml_comment(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim();

        if indent == 0 {
            current_importer_dir = None;
            current_importer_dep = None;
            current_ext_pkg = None;
            in_ext_deps = false;
            section = if trimmed.starts_with("importers:") {
                TopSection::Importers
            } else if trimmed.starts_with("packages:") || trimmed.starts_with("snapshots:") {
                TopSection::Packages
            } else {
                TopSection::Other
            };
            continue;
        }

        match section {
            TopSection::Importers => {
                if indent == 2 && let Some(key) = trimmed.strip_suffix(':') {
                    let imp = unquote_str(key);
                    let resolved = if imp == "." {
                        base_dir.to_owned()
                    } else {
                        join_rel_path(base_dir, imp)
                    };
                    current_importer_dir = Some(resolved);
                    current_importer_dep = None;
                } else if indent == 4 {
                    current_importer_dep = None;
                } else if indent == 6
                    && let Some(ref imp_dir) = current_importer_dir
                {
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let dep_name = unquote_str(k.trim()).to_owned();
                        let val_str = unquote_str(v.trim());
                        if val_str.is_empty() {
                            current_importer_dep = Some(dep_name);
                        } else {
                            record_pnpm_importer_edge(
                                imp_dir,
                                &dep_name,
                                val_str,
                                name_to_id,
                                dir_to_id,
                                graph,
                            );
                            current_importer_dep = None;
                        }
                    }
                } else if indent == 8
                    && let (Some(imp_dir), Some(dep_name)) =
                        (&current_importer_dir, &current_importer_dep)
                    && let Some((k, v)) = trimmed.split_once(':')
                    && k.trim() == "version"
                {
                    record_pnpm_importer_edge(
                        imp_dir,
                        dep_name,
                        unquote_str(v.trim()),
                        name_to_id,
                        dir_to_id,
                        graph,
                    );
                }
            }
            TopSection::Packages => {
                if indent == 2 {
                    in_ext_deps = false;
                    let key_part = trimmed
                        .split_once(':')
                        .map_or(trimmed, |(k, _)| k)
                        .trim();
                    let unq = unquote_str(key_part).trim_start_matches('/');
                    if let Some((pkg_name, ver_part)) = split_pnpm_pkg_descriptor(unq) {
                        if !name_to_id.contains_key(&pkg_name) {
                            let acc = ext_accum.entry(pkg_name.clone()).or_default();
                            acc.0.push(ver_part);
                            current_ext_pkg = Some(pkg_name);
                        } else {
                            current_ext_pkg = None;
                        }
                    } else {
                        current_ext_pkg = None;
                    }
                } else if indent == 4 && current_ext_pkg.is_some() {
                    if trimmed.starts_with("dependencies:")
                        || trimmed.starts_with("optionalDependencies:")
                    {
                        in_ext_deps = true;
                    } else {
                        in_ext_deps = false;
                        if let Some((k, v)) = trimmed.split_once(':')
                            && (k.trim() == "resolution" || k.trim() == "integrity")
                            && let Some(ref pkg_name) = current_ext_pkg
                        {
                            ext_accum
                                .entry(pkg_name.clone())
                                .or_default()
                                .0
                                .push(v.trim().to_owned());
                        }
                    }
                } else if indent == 6
                    && in_ext_deps
                    && let Some(ref pkg_name) = current_ext_pkg
                    && let Some((dep_k, _)) = trimmed.split_once(':')
                {
                    let dname = unquote_str(dep_k.trim());
                    if !dname.is_empty() && !name_to_id.contains_key(dname) {
                        ext_accum
                            .entry(pkg_name.clone())
                            .or_default()
                            .1
                            .insert(format!("js:{dname}"));
                    }
                }
            }
            TopSection::Other => {}
        }
    }

    insert_js_lock_accum(ext_accum, adapter, graph);
}

fn record_pnpm_importer_edge(
    imp_dir: &str,
    dep_name: &str,
    ver_val: &str,
    name_to_id: &BTreeMap<String, String>,
    dir_to_id: &BTreeMap<String, String>,
    graph: &mut PackageGraph,
) {
    let Some(ws_id) = dir_to_id.get(imp_dir).cloned() else {
        return;
    };
    let Some(ws_pkg) = graph.packages.get_mut(&ws_id) else {
        return;
    };
    if let Some(rel) = ver_val.strip_prefix("link:") {
        let target_dir = join_rel_path(imp_dir, rel);
        if let Some(tid) = dir_to_id.get(&target_dir) {
            if tid != &ws_id {
                ws_pkg.workspace_deps.insert(tid.clone());
            }
            return;
        }
    }
    if let Some(tid) = name_to_id.get(dep_name) {
        if tid != &ws_id {
            ws_pkg.workspace_deps.insert(tid.clone());
        }
    } else {
        ws_pkg.external_deps.insert(format!("js:{dep_name}"));
    }
}

fn split_pnpm_pkg_descriptor(desc: &str) -> Option<(String, String)> {
    if desc.is_empty() {
        return None;
    }
    // pnpm v9: `@scope/pkg@1.2.3` or `pkg@1.2.3(...)`; pnpm v6: `@scope/pkg/1.2.3` or `pkg/1.2.3`
    let search_from = usize::from(desc.starts_with('@'));
    if let Some(rel_at) = desc[search_from..].find('@') {
        let idx = search_from + rel_at;
        let name = desc[..idx].to_owned();
        let ver = desc[(idx + 1)..].to_owned();
        return Some((name, ver));
    }
    // pnpm v6 slash separator: `@scope/pkg/1.2.3` (2nd slash) or `pkg/1.2.3` (1st slash)
    if desc.starts_with('@') {
        let mut slashes = desc.match_indices('/');
        let _first = slashes.next()?;
        let (second_idx, _) = slashes.next()?;
        Some((
            desc[..second_idx].to_owned(),
            desc[(second_idx + 1)..].to_owned(),
        ))
    } else {
        let (idx, _) = desc.match_indices('/').next()?;
        Some((desc[..idx].to_owned(), desc[(idx + 1)..].to_owned()))
    }
}

fn parse_yarn_lock(
    content: &str,
    lock_path: &str,
    name_to_id: &BTreeMap<String, String>,
    dir_to_id: &BTreeMap<String, String>,
    adapter: PackageAdapter,
    graph: &mut PackageGraph,
) {
    let base_dir = parent_dir(lock_path);
    let mut current_ws_id: Option<String> = None;
    let mut current_ext_name: Option<String> = None;
    let mut in_deps = false;
    let mut ext_accum: BTreeMap<String, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();

        if indent == 0 && trimmed.ends_with(':') {
            in_deps = false;
            current_ws_id = None;
            current_ext_name = None;

            let header = trimmed.trim_end_matches(':');
            let first_spec = header.split(',').next().unwrap_or(header).trim();
            let first_spec = unquote_str(first_spec);
            if first_spec == "__metadata" {
                continue;
            }
            if let Some((pkg_name, range_spec)) = split_npm_spec(first_spec) {
                if let Some(ws_rel) = range_spec.strip_prefix("workspace:") {
                    let target_dir = if ws_rel == "." {
                        base_dir.to_owned()
                    } else {
                        join_rel_path(base_dir, ws_rel)
                    };
                    current_ws_id = dir_to_id
                        .get(&target_dir)
                        .or_else(|| name_to_id.get(&pkg_name))
                        .cloned();
                } else if let Some(ws_id) = name_to_id.get(&pkg_name) {
                    current_ws_id = Some(ws_id.clone());
                } else {
                    current_ext_name = Some(pkg_name);
                }
            }
            continue;
        }

        if indent == 2 {
            in_deps = trimmed.starts_with("dependencies:")
                || trimmed.starts_with("optionalDependencies:");
            if !in_deps
                && let Some(ref ext_name) = current_ext_name
            {
                if let Some(ver) = trimmed.strip_prefix("version") {
                    let v = unquote_str(ver.trim().trim_start_matches(':').trim());
                    ext_accum
                        .entry(ext_name.clone())
                        .or_default()
                        .0
                        .push(format!("v={v}"));
                } else if let Some(chk) = trimmed
                    .strip_prefix("checksum")
                    .or_else(|| trimmed.strip_prefix("integrity"))
                    .or_else(|| trimmed.strip_prefix("resolved"))
                {
                    let c = unquote_str(chk.trim().trim_start_matches(':').trim());
                    ext_accum
                        .entry(ext_name.clone())
                        .or_default()
                        .0
                        .push(c.to_owned());
                }
            }
        } else if indent >= 4 && in_deps {
            // Yarn v1: `dep_name "^1.0.0"` | Yarn Berry: `"dep_name": "npm:^1.0.0"`
            let dep_name = if let Some((k, _)) = trimmed.split_once(':') {
                unquote_str(k.trim())
            } else {
                unquote_str(trimmed.split_whitespace().next().unwrap_or(""))
            };
            if dep_name.is_empty() {
                continue;
            }
            if let Some(ref ws_id) = current_ws_id {
                if let Some(ws_pkg) = graph.packages.get_mut(ws_id) {
                    if let Some(tid) = name_to_id.get(dep_name) {
                        if tid != ws_id {
                            ws_pkg.workspace_deps.insert(tid.clone());
                        }
                    } else {
                        ws_pkg.external_deps.insert(format!("js:{dep_name}"));
                    }
                }
            } else if let Some(ref ext_name) = current_ext_name
                && !name_to_id.contains_key(dep_name)
            {
                ext_accum
                    .entry(ext_name.clone())
                    .or_default()
                    .1
                    .insert(format!("js:{dep_name}"));
            }
        }
    }

    insert_js_lock_accum(ext_accum, adapter, graph);
}

fn split_npm_spec(spec: &str) -> Option<(String, String)> {
    let search_from = usize::from(spec.starts_with('@'));
    let rel_at = spec[search_from..].find('@')?;
    let idx = search_from + rel_at;
    let name = spec[..idx].to_owned();
    let rest = spec[(idx + 1)..].to_owned();
    // Yarn Berry sometimes writes `@scope/pkg@npm:^1.0.0`
    Some((name, rest))
}

fn insert_js_lock_accum(
    ext_accum: BTreeMap<String, (Vec<String>, BTreeSet<String>)>,
    adapter: PackageAdapter,
    graph: &mut PackageGraph,
) {
    for (name, (mut fps, deps)) in ext_accum {
        fps.sort();
        fps.dedup();
        let id = format!("js:{name}");
        graph.lock_packages.insert(
            id.clone(),
            LockPackage {
                id,
                adapter,
                name,
                fingerprint: fps.join(";"),
                deps,
            },
        );
    }
}

// ── 3. Go (`go.work` + `go.mod` + `go.sum`) ─────────────────────────────────

fn parse_go_ecosystem(
    files: &BTreeMap<String, String>,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let mut go_mods: BTreeMap<String, ParsedGoMod> = BTreeMap::new();
    for (path, content) in files {
        if path == "go.mod" || path.ends_with("/go.mod") {
            go_mods.insert(path.clone(), parse_go_mod_text(content, parent_dir(path)));
        }
    }
    if go_mods.is_empty() {
        return Ok(());
    }

    let mut active_dirs: BTreeSet<String> = BTreeSet::new();
    let mut work_replaces: Vec<(String, String)> = Vec::new();
    let mut saw_go_work = false;

    for (path, content) in files {
        if path == "go.work" || path.ends_with("/go.work") {
            saw_go_work = true;
            let base = parent_dir(path);
            let (uses, reps) = parse_go_work_text(content, base);
            active_dirs.extend(uses);
            work_replaces.extend(reps);
        }
    }

    let mut mod_path_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut dir_to_id: BTreeMap<String, String> = BTreeMap::new();

    for (manifest_path, gm) in &go_mods {
        let dir = parent_dir(manifest_path).to_owned();
        if saw_go_work && !active_dirs.contains(&dir) {
            continue;
        }
        let name = if gm.module_path.is_empty() {
            dir.clone()
        } else {
            gm.module_path.clone()
        };
        let id = format!("go:{name}@{dir}");
        mod_path_to_id.insert(name.clone(), id.clone());
        dir_to_id.insert(dir.clone(), id.clone());
        graph.packages.insert(
            id.clone(),
            WorkspacePackage {
                id,
                adapter: PackageAdapter::Go,
                name,
                dir,
                manifest_path: manifest_path.clone(),
                workspace_deps: BTreeSet::new(),
                external_deps: BTreeSet::new(),
            },
        );
    }

    // Collect `go.sum` hashes per external module for precise lockfile change tracking.
    let mut go_sum_hashes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (path, content) in files {
        if path == "go.sum"
            || path.ends_with("/go.sum")
            || path == "go.work.sum"
            || path.ends_with("/go.work.sum")
        {
            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    go_sum_hashes
                        .entry(parts[0].to_owned())
                        .or_default()
                        .insert(format!("{}={}", parts[1], parts[2]));
                }
            }
        }
    }

    let mut ext_versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (manifest_path, gm) in &go_mods {
        let dir = parent_dir(manifest_path);
        let Some(pkg_id) = dir_to_id.get(dir).cloned() else {
            continue;
        };
        let mut local_replaces: BTreeMap<String, String> = work_replaces.iter().cloned().collect();
        for (old_m, new_target) in &gm.replaces {
            local_replaces.insert(old_m.clone(), new_target.clone());
        }

        let mut ws_deps = BTreeSet::new();
        let mut ext_deps = BTreeSet::new();

        for (req_mod, req_ver) in &gm.requires {
            if let Some(rep_target) = local_replaces.get(req_mod)
                && let Some(tid) = dir_to_id
                    .get(rep_target)
                    .or_else(|| mod_path_to_id.get(rep_target))
            {
                if tid != &pkg_id {
                    ws_deps.insert(tid.clone());
                }
                continue;
            }
            if let Some(tid) = mod_path_to_id.get(req_mod) {
                if tid != &pkg_id {
                    ws_deps.insert(tid.clone());
                }
            } else {
                let lock_id = format!("go:{req_mod}");
                ext_deps.insert(lock_id);
                ext_versions
                    .entry(req_mod.clone())
                    .or_default()
                    .insert(req_ver.clone());
            }
        }

        // Also link any local `replace` even if omitted from `require`
        for rep_target in local_replaces.values() {
            if let Some(tid) = dir_to_id.get(rep_target)
                && tid != &pkg_id
            {
                ws_deps.insert(tid.clone());
            }
        }

        if let Some(pkg) = graph.packages.get_mut(&pkg_id) {
            pkg.workspace_deps.extend(ws_deps);
            pkg.external_deps.extend(ext_deps);
        }
    }

    for (mod_name, vers) in ext_versions {
        let mut fp_parts: Vec<String> = vers.into_iter().collect();
        if let Some(sums) = go_sum_hashes.get(&mod_name) {
            fp_parts.extend(sums.iter().cloned());
        }
        let id = format!("go:{mod_name}");
        graph.lock_packages.insert(
            id.clone(),
            LockPackage {
                id,
                adapter: PackageAdapter::Go,
                name: mod_name,
                fingerprint: fp_parts.join(";"),
                deps: BTreeSet::new(),
            },
        );
    }

    Ok(())
}

#[derive(Default)]
struct ParsedGoMod {
    module_path: String,
    requires: Vec<(String, String)>,
    replaces: Vec<(String, String)>,
}

fn parse_go_mod_text(content: &str, base_dir: &str) -> ParsedGoMod {
    let mut out = ParsedGoMod::default();
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Block {
        None,
        Require,
        Replace,
    }
    let mut block = Block::None;

    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            block = Block::None;
            continue;
        }
        match block {
            Block::None => {
                if let Some(rest) = line.strip_prefix("module ") {
                    out.module_path = unquote_str(rest.trim()).to_owned();
                } else if let Some(rest) = line.strip_prefix("require") {
                    let rest = rest.trim();
                    if rest == "(" {
                        block = Block::Require;
                    } else if let Some((m, v)) = parse_go_require_item(rest) {
                        out.requires.push((m, v));
                    }
                } else if let Some(rest) = line.strip_prefix("replace") {
                    let rest = rest.trim();
                    if rest == "(" {
                        block = Block::Replace;
                    } else if let Some(rep) = parse_go_replace_item(rest, base_dir) {
                        out.replaces.push(rep);
                    }
                }
            }
            Block::Require => {
                if let Some((m, v)) = parse_go_require_item(line) {
                    out.requires.push((m, v));
                }
            }
            Block::Replace => {
                if let Some(rep) = parse_go_replace_item(line, base_dir) {
                    out.replaces.push(rep);
                }
            }
        }
    }
    out
}

fn parse_go_work_text(content: &str, base_dir: &str) -> (Vec<String>, Vec<(String, String)>) {
    let mut uses = Vec::new();
    let mut replaces = Vec::new();
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Block {
        None,
        Use,
        Replace,
    }
    let mut block = Block::None;

    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            block = Block::None;
            continue;
        }
        match block {
            Block::None => {
                if let Some(rest) = line.strip_prefix("use") {
                    let rest = rest.trim();
                    if rest == "(" {
                        block = Block::Use;
                    } else if !rest.is_empty() {
                        uses.push(join_rel_path(base_dir, unquote_str(rest)));
                    }
                } else if let Some(rest) = line.strip_prefix("replace") {
                    let rest = rest.trim();
                    if rest == "(" {
                        block = Block::Replace;
                    } else if let Some(rep) = parse_go_replace_item(rest, base_dir) {
                        replaces.push(rep);
                    }
                }
            }
            Block::Use => {
                uses.push(join_rel_path(base_dir, unquote_str(line)));
            }
            Block::Replace => {
                if let Some(rep) = parse_go_replace_item(line, base_dir) {
                    replaces.push(rep);
                }
            }
        }
    }
    (uses, replaces)
}

fn parse_go_require_item(s: &str) -> Option<(String, String)> {
    let mut parts = s.split_whitespace();
    let m = unquote_str(parts.next()?).to_owned();
    let v = unquote_str(parts.next()?).to_owned();
    Some((m, v))
}

fn parse_go_replace_item(s: &str, base_dir: &str) -> Option<(String, String)> {
    let (lhs, rhs) = s.split_once("=>")?;
    let old_mod = unquote_str(lhs.split_whitespace().next()?).to_owned();
    let rhs_first = unquote_str(rhs.split_whitespace().next()?);
    let target = if rhs_first.starts_with('.') || rhs_first.starts_with('/') {
        join_rel_path(base_dir, rhs_first)
    } else {
        rhs_first.to_owned()
    };
    Some((old_mod, target))
}

// ── 4. Python / `uv` (`pyproject.toml` + `uv.lock`) ─────────────────────────

fn parse_python_uv_ecosystem(
    files: &BTreeMap<String, String>,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let mut pyprojects: BTreeMap<String, toml::Table> = BTreeMap::new();
    for (path, content) in files {
        if path == "pyproject.toml" || path.ends_with("/pyproject.toml") {
            let tbl: toml::Table = toml::from_str(content)
                .map_err(|e| DerivedError::ConfigParse(format!("{path}: {e}")))?;
            pyprojects.insert(path.clone(), tbl);
        }
    }
    if pyprojects.is_empty() && !files.keys().any(|k| k == "uv.lock" || k.ends_with("/uv.lock")) {
        return Ok(());
    }

    let mut active_manifests: BTreeSet<String> = BTreeSet::new();
    let mut excluded_manifests: BTreeSet<String> = BTreeSet::new();
    let mut all_uv_exclude_patterns: Vec<String> = Vec::new();

    for (manifest_path, tbl) in &pyprojects {
        let base = parent_dir(manifest_path);
        if let Some(uv_ws) = tbl
            .get("tool")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("uv"))
            .and_then(toml::Value::as_table)
            .and_then(|u| u.get("workspace"))
            .and_then(toml::Value::as_table)
        {
            let inc: Vec<String> = uv_ws
                .get("members")
                .and_then(toml::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(toml::Value::as_str)
                        .map(|g| join_rel_path(base, g))
                        .collect()
                })
                .unwrap_or_default();
            let exc: Vec<String> = uv_ws
                .get("exclude")
                .and_then(toml::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(toml::Value::as_str)
                        .map(|g| join_rel_path(base, g))
                        .collect()
                })
                .unwrap_or_default();
            let inc_set = build_globset(&inc)?;
            let exc_set = build_globset(&exc)?;
            for cand in pyprojects.keys() {
                let cdir = parent_dir(cand);
                if matches_exclude_pattern(cdir, &exc, &exc_set) {
                    excluded_manifests.insert(cand.clone());
                } else if inc_set.is_match(cdir) {
                    active_manifests.insert(cand.clone());
                }
            }
            all_uv_exclude_patterns.extend(exc);
        }
    }

    for (manifest_path, tbl) in &pyprojects {
        if excluded_manifests.contains(manifest_path) {
            continue;
        }
        if tbl.contains_key("project")
            || tbl
                .get("tool")
                .and_then(toml::Value::as_table)
                .and_then(|t| t.get("poetry"))
                .is_some()
        {
            active_manifests.insert(manifest_path.clone());
        }
    }
    active_manifests.retain(|p| !excluded_manifests.contains(p));
    let uv_exc_set = build_globset(&all_uv_exclude_patterns)?;

    let mut norm_name_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut dir_to_id: BTreeMap<String, String> = BTreeMap::new();

    for manifest_path in &active_manifests {
        let tbl = &pyprojects[manifest_path];
        let raw_name = tbl
            .get("project")
            .and_then(toml::Value::as_table)
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .or_else(|| {
                tbl.get("tool")
                    .and_then(toml::Value::as_table)
                    .and_then(|t| t.get("poetry"))
                    .and_then(toml::Value::as_table)
                    .and_then(|p| p.get("name"))
                    .and_then(toml::Value::as_str)
            });
        let Some(name_str) = raw_name else {
            continue;
        };
        let norm_name = normalize_pep503(name_str);
        let dir = parent_dir(manifest_path).to_owned();
        let id = format!("uv:{norm_name}@{dir}");
        norm_name_to_id.insert(norm_name.clone(), id.clone());
        dir_to_id.insert(dir.clone(), id.clone());
        graph.packages.insert(
            id.clone(),
            WorkspacePackage {
                id,
                adapter: PackageAdapter::Uv,
                name: norm_name,
                dir,
                manifest_path: manifest_path.clone(),
                workspace_deps: BTreeSet::new(),
                external_deps: BTreeSet::new(),
            },
        );
    }

    // Extract dependencies from `pyproject.toml` (`[project.dependencies]`, `[project.optional-dependencies]`,
    // `[dependency-groups]`, `[tool.uv.sources]`, `[tool.poetry.dependencies]`).
    for manifest_path in &active_manifests {
        let dir = parent_dir(manifest_path);
        let Some(pkg_id) = dir_to_id.get(dir).cloned() else {
            continue;
        };
        let tbl = &pyprojects[manifest_path];
        let mut ws_deps = BTreeSet::new();
        let mut ext_deps = BTreeSet::new();

        let mut record_pep508 = |spec: &str| {
            if let Some(dep_norm) = extract_pep508_pkg_name(spec) {
                if let Some(tid) = norm_name_to_id.get(&dep_norm) {
                    if tid != &pkg_id {
                        ws_deps.insert(tid.clone());
                    }
                } else {
                    ext_deps.insert(format!("uv:{dep_norm}"));
                }
            }
        };

        if let Some(proj) = tbl.get("project").and_then(toml::Value::as_table) {
            if let Some(deps) = proj.get("dependencies").and_then(toml::Value::as_array) {
                for d in deps.iter().filter_map(toml::Value::as_str) {
                    record_pep508(d);
                }
            }
            if let Some(opt_deps) = proj
                .get("optional-dependencies")
                .and_then(toml::Value::as_table)
            {
                for arr in opt_deps.values().filter_map(toml::Value::as_array) {
                    for d in arr.iter().filter_map(toml::Value::as_str) {
                        record_pep508(d);
                    }
                }
            }
        }

        if let Some(groups) = tbl.get("dependency-groups").and_then(toml::Value::as_table) {
            for arr in groups.values().filter_map(toml::Value::as_array) {
                for d in arr.iter().filter_map(toml::Value::as_str) {
                    record_pep508(d);
                }
            }
        }

        if let Some(uv_sources) = tbl
            .get("tool")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("uv"))
            .and_then(toml::Value::as_table)
            .and_then(|u| u.get("sources"))
            .and_then(toml::Value::as_table)
        {
            for (src_name, src_val) in uv_sources {
                let norm = normalize_pep503(src_name);
                if let Some(st) = src_val.as_table()
                    && let Some(rel_p) = st.get("path").and_then(toml::Value::as_str)
                {
                    let target_dir = join_rel_path(dir, rel_p);
                    if let Some(tid) = dir_to_id.get(&target_dir)
                        && tid != &pkg_id
                    {
                        ws_deps.insert(tid.clone());
                        continue;
                    }
                }
                if let Some(tid) = norm_name_to_id.get(&norm)
                    && tid != &pkg_id
                {
                    ws_deps.insert(tid.clone());
                }
            }
        }

        if let Some(poetry_deps) = tbl
            .get("tool")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("poetry"))
            .and_then(toml::Value::as_table)
            .and_then(|p| p.get("dependencies"))
            .and_then(toml::Value::as_table)
        {
            for (dname, dval) in poetry_deps {
                if dname.eq_ignore_ascii_case("python") {
                    continue;
                }
                let norm = normalize_pep503(dname);
                if let Some(dt) = dval.as_table()
                    && let Some(rel_p) = dt.get("path").and_then(toml::Value::as_str)
                {
                    let target_dir = join_rel_path(dir, rel_p);
                    if let Some(tid) = dir_to_id.get(&target_dir) {
                        if tid != &pkg_id {
                            ws_deps.insert(tid.clone());
                        }
                        continue;
                    }
                }
                if let Some(tid) = norm_name_to_id.get(&norm) {
                    if tid != &pkg_id {
                        ws_deps.insert(tid.clone());
                    }
                } else {
                    ext_deps.insert(format!("uv:{norm}"));
                }
            }
        }

        if let Some(pkg) = graph.packages.get_mut(&pkg_id) {
            pkg.workspace_deps.extend(ws_deps);
            pkg.external_deps.extend(ext_deps);
        }
    }

    // Parse G5 `uv.lock` TOML lockfiles.
    let excluded_norm_names: BTreeSet<String> = excluded_manifests
        .iter()
        .filter_map(|mp| {
            let tbl = pyprojects.get(mp)?;
            let raw = tbl
                .get("project")
                .and_then(toml::Value::as_table)
                .and_then(|p| p.get("name"))
                .and_then(toml::Value::as_str)
                .or_else(|| {
                    tbl.get("tool")
                        .and_then(toml::Value::as_table)
                        .and_then(|t| t.get("poetry"))
                        .and_then(toml::Value::as_table)
                        .and_then(|p| p.get("name"))
                        .and_then(toml::Value::as_str)
                })?;
            Some(normalize_pep503(raw))
        })
        .collect();
    for (path, content) in files {
        if path == "uv.lock" || path.ends_with("/uv.lock") {
            parse_uv_lock(
                content,
                path,
                &mut norm_name_to_id,
                &mut dir_to_id,
                &all_uv_exclude_patterns,
                &uv_exc_set,
                &excluded_norm_names,
                graph,
            )?;
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct UvDepRef {
    norm_name: String,
    workspace_dir: Option<String>,
    is_workspace_flag: bool,
}

#[allow(clippy::too_many_arguments)]
fn parse_uv_lock(
    content: &str,
    lock_path: &str,
    norm_name_to_id: &mut BTreeMap<String, String>,
    dir_to_id: &mut BTreeMap<String, String>,
    exclude_patterns: &[String],
    exclude_globset: &GlobSet,
    excluded_norm_names: &BTreeSet<String>,
    graph: &mut PackageGraph,
) -> Result<(), DerivedError> {
    let base_dir = parent_dir(lock_path);
    let tbl: toml::Table = toml::from_str(content)
        .map_err(|e| DerivedError::ConfigParse(format!("{lock_path}: {e}")))?;
    let Some(pkgs) = tbl.get("package").and_then(toml::Value::as_array) else {
        return Ok(());
    };

    // Pass 1: discover any workspace packages declared via `[package.source]`
    // (`workspace = true | "<dir>"`, `editable = "<dir>"`, `virtual = "<dir>"`, `directory = "<dir>"`, `path = "<dir>"`)
    // so forward/backward workspace edges in `uv.lock` always resolve regardless of `[[package]]` ordering.
    for item in pkgs {
        let Some(pt) = item.as_table() else {
            continue;
        };
        let Some(raw_name) = pt.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let norm_name = normalize_pep503(raw_name);
        if norm_name_to_id.contains_key(&norm_name) || excluded_norm_names.contains(&norm_name) {
            continue;
        }
        let Some(src_tbl) = pt.get("source").and_then(toml::Value::as_table) else {
            continue;
        };
        if src_tbl.contains_key("registry")
            || src_tbl.contains_key("git")
            || src_tbl.contains_key("url")
        {
            continue;
        }
        let (is_ws, opt_dir) = extract_uv_source_workspace_dir(src_tbl, base_dir);
        if !is_ws {
            continue;
        }
        let target_dir = opt_dir.unwrap_or_else(|| base_dir.to_owned());
        if !target_dir.is_empty()
            && matches_exclude_pattern(&target_dir, exclude_patterns, exclude_globset)
        {
            continue;
        }
        if let Some(existing_id) = dir_to_id.get(&target_dir).cloned() {
            norm_name_to_id.insert(norm_name, existing_id);
        } else {
            let manifest_path = join_rel_path(&target_dir, "pyproject.toml");
            let id = format!("uv:{norm_name}@{target_dir}");
            norm_name_to_id.insert(norm_name.clone(), id.clone());
            dir_to_id.insert(target_dir.clone(), id.clone());
            graph.packages.insert(
                id.clone(),
                WorkspacePackage {
                    id,
                    adapter: PackageAdapter::Uv,
                    name: norm_name,
                    dir: target_dir,
                    manifest_path,
                    workspace_deps: BTreeSet::new(),
                    external_deps: BTreeSet::new(),
                },
            );
        }
    }

    let mut ext_accum: BTreeMap<String, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();

    // Pass 2: wire workspace edges & external lockfile entries.
    for item in pkgs {
        let Some(pt) = item.as_table() else {
            continue;
        };
        let Some(raw_name) = pt.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let norm_name = normalize_pep503(raw_name);
        let version = pt
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("0.0.0");

        let mut dep_refs = Vec::new();
        if let Some(darr) = pt.get("dependencies").and_then(toml::Value::as_array) {
            collect_uv_dep_items(darr, base_dir, &mut dep_refs);
        }
        for table_field in ["dev-dependencies", "optional-dependencies"] {
            if let Some(sub_tbl) = pt.get(table_field).and_then(toml::Value::as_table) {
                for arr in sub_tbl.values().filter_map(toml::Value::as_array) {
                    collect_uv_dep_items(arr, base_dir, &mut dep_refs);
                }
            }
        }
        if let Some(req_dist) = pt
            .get("metadata")
            .and_then(toml::Value::as_table)
            .and_then(|m| m.get("requires-dist"))
            .and_then(toml::Value::as_array)
        {
            collect_uv_dep_items(req_dist, base_dir, &mut dep_refs);
        }

        let src_tbl = pt.get("source").and_then(toml::Value::as_table);
        let is_external_source = src_tbl.is_some_and(|s| {
            s.contains_key("registry") || s.contains_key("git") || s.contains_key("url")
        });

        let mut ws_target_id: Option<String> = if is_external_source {
            None
        } else {
            norm_name_to_id.get(&norm_name).cloned()
        };
        if ws_target_id.is_none()
            && !is_external_source
            && let Some(st) = src_tbl
        {
            let (is_ws, opt_dir) = extract_uv_source_workspace_dir(st, base_dir);
            if is_ws
                && let Some(target_dir) = opt_dir
            {
                ws_target_id = dir_to_id.get(&target_dir).cloned();
            }
        }

        if let Some(ws_id) = ws_target_id {
            if let Some(ws_pkg) = graph.packages.get_mut(&ws_id) {
                for dref in dep_refs {
                    let resolved_ws_dep = dref
                        .workspace_dir
                        .as_ref()
                        .and_then(|d| dir_to_id.get(d))
                        .or_else(|| norm_name_to_id.get(&dref.norm_name))
                        .cloned();
                    if let Some(tid) = resolved_ws_dep {
                        if tid != ws_id {
                            ws_pkg.workspace_deps.insert(tid);
                        }
                    } else if !dref.is_workspace_flag
                        && !excluded_norm_names.contains(&dref.norm_name)
                    {
                        ws_pkg.external_deps.insert(format!("uv:{}", dref.norm_name));
                    }
                }
            }
            continue;
        }

        if excluded_norm_names.contains(&norm_name) {
            continue;
        }

        let sdist_hash = pt
            .get("sdist")
            .and_then(toml::Value::as_table)
            .and_then(|s| s.get("hash"))
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        let src_repr = pt.get("source").map_or_else(String::new, ToString::to_string);
        let acc = ext_accum.entry(norm_name).or_default();
        acc.0.push(format!("{version}|{src_repr}|{sdist_hash}"));
        for dref in dep_refs {
            if !norm_name_to_id.contains_key(&dref.norm_name)
                && !excluded_norm_names.contains(&dref.norm_name)
            {
                acc.1.insert(format!("uv:{}", dref.norm_name));
            }
        }
    }

    for (name, (mut fps, deps)) in ext_accum {
        fps.sort();
        fps.dedup();
        let id = format!("uv:{name}");
        graph.lock_packages.insert(
            id.clone(),
            LockPackage {
                id,
                adapter: PackageAdapter::Uv,
                name,
                fingerprint: fps.join(";"),
                deps,
            },
        );
    }
    Ok(())
}

fn extract_uv_source_workspace_dir(
    src_tbl: &toml::Table,
    base_dir: &str,
) -> (bool, Option<String>) {
    if let Some(ws_val) = src_tbl.get("workspace") {
        match ws_val {
            toml::Value::Boolean(true) => return (true, None),
            toml::Value::String(rel) => {
                let dir = if rel == "." || rel.is_empty() {
                    base_dir.to_owned()
                } else {
                    join_rel_path(base_dir, rel)
                };
                return (true, Some(dir));
            }
            _ => {}
        }
    }
    if let Some(rel) = src_tbl
        .get("editable")
        .or_else(|| src_tbl.get("virtual"))
        .or_else(|| src_tbl.get("directory"))
        .or_else(|| src_tbl.get("path"))
        .and_then(toml::Value::as_str)
    {
        let dir = if rel == "." || rel.is_empty() {
            base_dir.to_owned()
        } else {
            join_rel_path(base_dir, rel)
        };
        return (true, Some(dir));
    }
    (false, None)
}

fn collect_uv_dep_items(arr: &[toml::Value], base_dir: &str, out: &mut Vec<UvDepRef>) {
    for d in arr {
        if let Some(dt) = d.as_table() {
            let Some(name) = dt.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let norm_name = normalize_pep503(name);
            let mut workspace_dir = None;
            let mut is_workspace_flag = false;
            if let Some(src_tbl) = dt.get("source").and_then(toml::Value::as_table) {
                let (is_ws, opt_dir) = extract_uv_source_workspace_dir(src_tbl, base_dir);
                is_workspace_flag = is_ws;
                workspace_dir = opt_dir;
            } else if let Some(rel) = dt
                .get("editable")
                .or_else(|| dt.get("directory"))
                .or_else(|| dt.get("path"))
                .and_then(toml::Value::as_str)
            {
                is_workspace_flag = true;
                workspace_dir = Some(if rel == "." || rel.is_empty() {
                    base_dir.to_owned()
                } else {
                    join_rel_path(base_dir, rel)
                });
            }
            out.push(UvDepRef {
                norm_name,
                workspace_dir,
                is_workspace_flag,
            });
        } else if let Some(s) = d.as_str()
            && let Some(n) = extract_pep508_pkg_name(s)
        {
            out.push(UvDepRef {
                norm_name: n,
                workspace_dir: None,
                is_workspace_flag: false,
            });
        }
    }
}

fn normalize_pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep && !out.is_empty() {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

fn extract_pep508_pkg_name(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    let end = trimmed
        .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
        .unwrap_or(trimmed.len());
    let raw = &trimmed[..end];
    (!raw.is_empty()).then(|| normalize_pep503(raw))
}

fn propagate_transitive_external_deps(graph: &mut PackageGraph) {
    // 1. Expand each package's `external_deps` across `lock_packages` (`ext -> transitive_ext`).
    let lock_map = &graph.lock_packages;
    for pkg in graph.packages.values_mut() {
        let mut visited = pkg.external_deps.clone();
        let mut queue: VecDeque<String> = visited.iter().cloned().collect();
        while let Some(curr_ext) = queue.pop_front() {
            if let Some(lp) = lock_map.get(&curr_ext) {
                for next_ext in &lp.deps {
                    if visited.insert(next_ext.clone()) {
                        queue.push_back(next_ext.clone());
                    }
                }
            }
        }
        pkg.external_deps = visited;
    }

    // 2. Propagate `external_deps` across internal `workspace_deps` (`ws_A -> ws_B -> ext_C`).
    let pkg_ids: Vec<String> = graph.packages.keys().cloned().collect();
    for pid in pkg_ids {
        let closure = graph.transitive_forward_workspace_deps(&BTreeSet::from([pid.clone()]));
        let mut union_ext = BTreeSet::new();
        for dep_ws_id in closure {
            if let Some(dep_pkg) = graph.packages.get(&dep_ws_id) {
                union_ext.extend(dep_pkg.external_deps.iter().cloned());
            }
        }
        if let Some(pkg) = graph.packages.get_mut(&pid) {
            pkg.external_deps = union_ext;
        }
    }
}

// ── `--affected` Calculation (Zero False Negatives) & Minimal `input_root` ──

/// Result of `--affected` analysis over `PackageGraph` and `.wot/checks/*.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedPlan {
    /// IDs of all affected `WorkspacePackage`s (direct + lockfile-affected + reverse-dependency closure).
    pub affected_package_ids: BTreeSet<String>,
    /// Ratified `CheckSpec`s that MUST run for the change (`0` false negatives).
    pub affected_checks: Vec<CheckSpec>,
}

/// Compute affected workspace packages and ratified checks for `changed_paths` (§10, §22.2 item 8, §24.2).
///
/// If `base_graph` is supplied alongside `target_graph`, lockfile changes (`Cargo.lock`,
/// `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock`, `go.sum`, `uv.lock`) diff the exact
/// changed external packages and propagate through the lockfile + workspace reverse-dependency
/// graph; without `base_graph`, lockfile changes conservatively mark all packages in that
/// ecosystem affected so there are **NEVER** any false negatives.
pub fn compute_affected_checks(
    base_graph: Option<&PackageGraph>,
    target_graph: &PackageGraph,
    checks: &[CheckSpec],
    changed_paths: &[String],
) -> Result<AffectedPlan, DerivedError> {
    let norm_changed: Vec<String> = changed_paths
        .iter()
        .map(|p| p.trim_matches('/').to_owned())
        .filter(|p| !p.is_empty())
        .collect();

    if norm_changed.is_empty() {
        return Ok(AffectedPlan {
            affected_package_ids: BTreeSet::new(),
            affected_checks: Vec::new(),
        });
    }

    // Repository-wide config changes conservatively run ALL checks (0 false negatives).
    let global_config_changed = norm_changed.iter().any(|p| p == ".wot/config.toml");

    let mut direct_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut narrowed_lockfiles: BTreeSet<String> = BTreeSet::new();

    // 1. Direct package ownership of changed files (most-specific package directory per ecosystem family).
    for path in &norm_changed {
        if is_shared_lockfile(path) {
            if let Some(adapter) = lockfile_adapter(path) {
                if let Some(base) = base_graph {
                    let changed_ext = diff_changed_lock_packages(base, target_graph, adapter);
                    let changed_ws = diff_changed_workspace_packages(base, target_graph, adapter);
                    direct_pkgs.extend(changed_ws);
                    for pkg in target_graph.packages.values() {
                        if pkg.adapter.compatible_ecosystem(adapter)
                            && pkg.external_deps.iter().any(|e| changed_ext.contains(e))
                        {
                            direct_pkgs.insert(pkg.id.clone());
                        }
                    }
                    narrowed_lockfiles.insert(path.clone());
                } else {
                    // No `base_graph`: conservatively mark every package in this ecosystem affected!
                    for pkg in target_graph.packages.values() {
                        if pkg.adapter.compatible_ecosystem(adapter) {
                            direct_pkgs.insert(pkg.id.clone());
                        }
                    }
                }
            }
            continue;
        }

        // Workspace root orchestration files (`pnpm-workspace.yaml`, `go.work`, or virtual root `Cargo.toml`/`pyproject.toml`/`package.json`)
        if is_workspace_root_manifest(path, target_graph)
            && let Some(adapter) = manifest_adapter(path)
        {
            if let Some(base) = base_graph {
                direct_pkgs.extend(diff_changed_workspace_packages(base, target_graph, adapter));
                let changed_ext = diff_changed_lock_packages(base, target_graph, adapter);
                for pkg in target_graph.packages.values() {
                    if pkg.adapter.compatible_ecosystem(adapter)
                        && pkg.external_deps.iter().any(|e| changed_ext.contains(e))
                    {
                        direct_pkgs.insert(pkg.id.clone());
                    }
                }
            } else {
                for pkg in target_graph.packages.values() {
                    if pkg.adapter.compatible_ecosystem(adapter) {
                        direct_pkgs.insert(pkg.id.clone());
                    }
                }
            }
        }

        // Most-specific workspace package per ecosystem containing `path`.
        for family in [
            PackageAdapter::Cargo,
            PackageAdapter::Npm,
            PackageAdapter::Go,
            PackageAdapter::Uv,
        ] {
            if let Some(best_pkg) = target_graph
                .packages
                .values()
                .filter(|pkg| {
                    pkg.adapter.compatible_ecosystem(family) && dir_contains_path(&pkg.dir, path)
                })
                .max_by_key(|pkg| pkg.dir.len())
            {
                direct_pkgs.insert(best_pkg.id.clone());
            }
        }
    }

    // 2. Reverse-dependency transitive closure across `target_graph` (and `base_graph` if edges were removed!).
    let mut affected_package_ids = target_graph.transitive_reverse_workspace_deps(&direct_pkgs);
    if let Some(base) = base_graph {
        let base_closure = base.transitive_reverse_workspace_deps(&direct_pkgs);
        for id in base_closure {
            if target_graph.packages.contains_key(&id) {
                affected_package_ids.insert(id);
            }
        }
    }

    if global_config_changed {
        let all_ids = target_graph.packages.keys().cloned().collect();
        return Ok(AffectedPlan {
            affected_package_ids: all_ids,
            affected_checks: checks.to_vec(),
        });
    }

    // 3. Select affected `CheckSpec`s with zero false negatives.
    let mut affected_checks = Vec::new();
    for check in checks {
        let check_file_path = format!(".wot/checks/{}.toml", check.name);
        if norm_changed.iter().any(|p| p == &check_file_path) {
            affected_checks.push(check.clone());
            continue;
        }

        let target_pkgs = resolve_check_target_packages(target_graph, check)?;

        // (a) Any target package of `check` is affected -> run `check`!
        if target_pkgs
            .iter()
            .any(|pid| affected_package_ids.contains(pid))
        {
            affected_checks.push(check.clone());
            continue;
        }

        // (b) If `check` has an ecosystem adapter, couldn't map to specific packages (e.g. `--workspace`),
        // and any package in that ecosystem is affected -> run `check`!
        if check.package_adapter != PackageAdapter::None
            && target_pkgs.is_empty()
            && affected_package_ids.iter().any(|pid| {
                target_graph
                    .packages
                    .get(pid)
                    .is_some_and(|p| p.adapter.compatible_ecosystem(check.package_adapter))
            })
        {
            affected_checks.push(check.clone());
            continue;
        }

        // (c) Check declared `inputs` globs (when `inputs` is empty and no package mapped, run conservatively!).
        if check.inputs.is_empty() {
            if target_pkgs.is_empty() {
                affected_checks.push(check.clone());
            }
            continue;
        }

        let input_globs = build_globset(&check.inputs)?;
        let non_narrowed_input_hit = norm_changed.iter().any(|p| {
            if !input_globs.is_match(p) {
                return false;
            }
            // Only skip a lockfile glob hit when lockfile diffing succeeded AND `check` mapped to
            // concrete packages, none of which were affected by the lockfile diff.
            if narrowed_lockfiles.contains(p)
                && check.package_adapter != PackageAdapter::None
                && !target_pkgs.is_empty()
            {
                return false;
            }
            true
        });

        if non_narrowed_input_hit {
            affected_checks.push(check.clone());
        }
    }

    Ok(AffectedPlan {
        affected_package_ids,
        affected_checks,
    })
}

/// Map a `CheckSpec` to the `WorkspacePackage.id`s it builds/tests, combining explicit CLI flags
/// (`-p`, `--package`, `--filter`, `-w`, `--workspace`, `go test ./dir/...`) with `check.inputs` overlap.
pub fn resolve_check_target_packages(
    graph: &PackageGraph,
    check: &CheckSpec,
) -> Result<BTreeSet<String>, DerivedError> {
    let mut matched = BTreeSet::new();
    if check.package_adapter == PackageAdapter::None {
        return Ok(matched);
    }

    // 1. CLI package selectors (`-p foo`, `--package=foo`, `--filter foo`, `-w foo`, `yarn workspace foo`)
    let mut i = 0;
    while i < check.cmd.len() {
        let arg = check.cmd[i].as_str();
        let mut candidate_name: Option<&str> = None;
        if matches!(arg, "-p" | "--package" | "--filter" | "-F" | "-w" | "--workspace")
            && i + 1 < check.cmd.len()
        {
            candidate_name = Some(check.cmd[i + 1].as_str());
            i += 2;
        } else if let Some(rest) = arg
            .strip_prefix("--package=")
            .or_else(|| arg.strip_prefix("--filter="))
            .or_else(|| arg.strip_prefix("--workspace="))
        {
            candidate_name = Some(rest);
            i += 1;
        } else if arg == "workspace" && i > 0 && check.cmd[0].contains("yarn") && i + 1 < check.cmd.len() {
            candidate_name = Some(check.cmd[i + 1].as_str());
            i += 2;
        } else if check.package_adapter == PackageAdapter::Go && arg.starts_with("./") {
            let clean_dir = arg
                .trim_start_matches("./")
                .trim_end_matches("/...")
                .trim_matches('/');
            for pkg in graph.packages.values() {
                if pkg.adapter == PackageAdapter::Go
                    && (clean_dir.is_empty() || dir_contains_path(&pkg.dir, clean_dir) || dir_contains_path(clean_dir, &pkg.dir))
                {
                    matched.insert(pkg.id.clone());
                }
            }
            i += 1;
        } else {
            i += 1;
        }

        if let Some(raw_target) = candidate_name {
            let norm_py = normalize_pep503(raw_target);
            for pkg in graph.packages.values() {
                if !pkg.adapter.compatible_ecosystem(check.package_adapter) {
                    continue;
                }
                if pkg.name == raw_target
                    || pkg.dir == raw_target.trim_matches('/')
                    || (pkg.adapter == PackageAdapter::Uv && pkg.name == norm_py)
                {
                    matched.insert(pkg.id.clone());
                }
            }
        }
    }

    // 2. Overlap between `check.inputs` globs and ecosystem-appropriate package probes.
    if !check.inputs.is_empty() {
        let globs = build_globset(&check.inputs)?;
        for pkg in graph.packages.values() {
            if !pkg.adapter.compatible_ecosystem(check.package_adapter) {
                continue;
            }
            if ecosystem_probe_paths(pkg)
                .iter()
                .any(|probe| globs.is_match(probe))
            {
                matched.insert(pkg.id.clone());
            }
        }
    }

    Ok(matched)
}

fn ecosystem_probe_paths(pkg: &WorkspacePackage) -> Vec<String> {
    let join = |rel: &str| {
        if pkg.dir.is_empty() {
            rel.to_owned()
        } else {
            format!("{}/{rel}", pkg.dir)
        }
    };
    let mut probes = Vec::with_capacity(12);
    probes.push(pkg.manifest_path.clone());
    if !pkg.dir.is_empty() {
        probes.push(pkg.dir.clone());
    }
    match pkg.adapter {
        PackageAdapter::Cargo => {
            for rel in [
                "Cargo.toml",
                "src/lib.rs",
                "src/main.rs",
                "src/bin/main.rs",
                "build.rs",
                "tests/integration.rs",
            ] {
                probes.push(join(rel));
            }
        }
        PackageAdapter::Pnpm | PackageAdapter::Npm | PackageAdapter::Yarn => {
            for rel in [
                "package.json",
                "tsconfig.json",
                "src/index.ts",
                "src/index.tsx",
                "src/index.js",
                "src/index.jsx",
                "index.ts",
                "index.tsx",
                "index.js",
            ] {
                probes.push(join(rel));
            }
        }
        PackageAdapter::Uv => {
            let py_mod = pkg
                .name
                .rsplit('/')
                .next()
                .unwrap_or(&pkg.name)
                .replace('-', "_");
            probes.push(join("pyproject.toml"));
            probes.push(join("__init__.py"));
            probes.push(join("main.py"));
            probes.push(join("src/__init__.py"));
            if !py_mod.is_empty() {
                probes.push(join(&format!("{py_mod}/__init__.py")));
                probes.push(join(&format!("src/{py_mod}/__init__.py")));
            }
            probes.push(join("tests/test_init.py"));
        }
        PackageAdapter::Go => {
            for rel in ["go.mod", "main.go", "doc.go", "cmd/main.go", "pkg/pkg.go"] {
                probes.push(join(rel));
            }
        }
        PackageAdapter::None => {}
    }
    probes
}

/// Compute the minimal `Action.input_root` subtree `ObjectId` for `check` (§10, §22.2 item 8),
/// retaining only:
/// 1. All files matching `check.inputs`;
/// 2. The full forward transitive dependency closure `{P} ∪ deps*(P)` of `check`'s target packages;
/// 3. Ecosystem root manifests, lockfiles, and toolchain config files (`.cargo/**`, `rust-toolchain*`, `tsconfig*`).
///
/// Unrelated sibling package subtrees are pruned out so edits to unrelated packages do not
/// perturb `Action.input_root`!
pub fn compute_minimal_input_root(
    store: &dyn StoreBackend,
    full_root_tree_id: &ObjectId,
    graph: &PackageGraph,
    check: &CheckSpec,
) -> Result<ObjectId, DerivedError> {
    if check.package_adapter == PackageAdapter::None && check.inputs.is_empty() {
        return Ok(*full_root_tree_id);
    }

    let target_pkgs = resolve_check_target_packages(graph, check)?;
    if check.package_adapter != PackageAdapter::None && target_pkgs.is_empty() && check.inputs.is_empty() {
        return Ok(*full_root_tree_id);
    }

    let needed_pkg_ids = graph.transitive_forward_workspace_deps(&target_pkgs);
    let mut keep_dirs: Vec<String> = Vec::new();
    for pid in &needed_pkg_ids {
        if let Some(pkg) = graph.packages.get(pid) {
            if pkg.dir.is_empty() {
                // Root package itself is required -> full tree (minus nothing) or root files
                return Ok(*full_root_tree_id);
            }
            keep_dirs.push(pkg.dir.clone());
        }
    }

    let input_globs = build_globset(&check.inputs)?;

    let pruned = prune_tree_recursive(
        store,
        full_root_tree_id,
        "",
        &keep_dirs,
        &input_globs,
        &graph.root_files,
        check.package_adapter,
    )?;

    match pruned {
        Some((id, _size)) => Ok(id),
        None => {
            let empty = TreeObject::new(Vec::new(), None)
                .map_err(|e| DerivedError::CorruptData(e.to_string()))?;
            Ok(store.put_model_object(&WotObject::Tree(empty))?)
        }
    }
}

fn prune_tree_recursive(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
    prefix: &str,
    keep_dirs: &[String],
    input_globs: &GlobSet,
    root_files: &BTreeSet<String>,
    adapter: PackageAdapter,
) -> Result<Option<(ObjectId, u64)>, DerivedError> {
    // Fast path: if `prefix` is already inside one of `keep_dirs`, reuse the entire `TreeObject` verbatim in $O(1)$!
    if !prefix.is_empty() && keep_dirs.iter().any(|d| dir_contains_path(d, prefix)) {
        let size = compute_tree_total_size(store, tree_id)?;
        return Ok(Some((*tree_id, size)));
    }

    let obj = store.get_model_object(tree_id)?;
    let WotObject::Tree(tree) = obj else {
        return Err(DerivedError::CorruptData(format!(
            "expected Tree at {tree_id}"
        )));
    };

    let mut kept_entries: Vec<TreeEntry> = Vec::with_capacity(tree.entries.len());
    let mut unchanged = true;

    for entry in &tree.entries {
        let Ok(name) = std::str::from_utf8(&entry.name) else {
            unchanged = false;
            continue;
        };
        let full_path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };

        match (entry.kind, entry.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                // Keep entire `.cargo` directory for Cargo builds
                if adapter == PackageAdapter::Cargo && (full_path == ".cargo" || full_path.ends_with("/.cargo")) {
                    kept_entries.push(entry.clone());
                    continue;
                }
                match prune_tree_recursive(
                    store,
                    &sub_id,
                    &full_path,
                    keep_dirs,
                    input_globs,
                    root_files,
                    adapter,
                )? {
                    Some((new_sub_id, new_size)) => {
                        if new_sub_id != sub_id {
                            unchanged = false;
                        }
                        kept_entries.push(TreeEntry {
                            name: entry.name.clone(),
                            kind: EntryKind::Tree,
                            id: EntryId::Wot(new_sub_id),
                            size: new_size,
                        });
                    }
                    None => {
                        unchanged = false;
                    }
                }
            }
            _ => {
                let keep_file = input_globs.is_match(&full_path)
                    || keep_dirs.iter().any(|d| dir_contains_path(d, &full_path))
                    || should_keep_shared_manifest(&full_path, root_files, adapter);
                if keep_file {
                    kept_entries.push(entry.clone());
                } else {
                    unchanged = false;
                }
            }
        }
    }

    if kept_entries.is_empty() && !prefix.is_empty() {
        return Ok(None);
    }

    let total_size: u64 = kept_entries.iter().map(|e| e.size).sum();
    if unchanged {
        return Ok(Some((*tree_id, total_size)));
    }

    let new_tree = TreeObject::new(kept_entries, None)
        .map_err(|e| DerivedError::CorruptData(e.to_string()))?;
    let new_id = store.put_model_object(&WotObject::Tree(new_tree))?;
    Ok(Some((new_id, total_size)))
}

fn compute_tree_total_size(
    store: &dyn StoreBackend,
    tree_id: &ObjectId,
) -> Result<u64, DerivedError> {
    let obj = store.get_model_object(tree_id)?;
    let WotObject::Tree(tree) = obj else {
        return Ok(0);
    };
    Ok(tree.entries.iter().map(|e| e.size).sum())
}

fn should_keep_shared_manifest(
    path: &str,
    root_files: &BTreeSet<String>,
    adapter: PackageAdapter,
) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    match adapter {
        PackageAdapter::Cargo => {
            // Keep workspace root Cargo.toml/Cargo.lock and rust-toolchain files (NOT unrelated sibling crate sources!)
            (!path.contains('/') && matches!(file_name, "Cargo.toml" | "Cargo.lock"))
                || (root_files.contains(path) && file_name == "Cargo.lock")
                || file_name.starts_with("rust-toolchain")
        }
        PackageAdapter::Pnpm | PackageAdapter::Npm | PackageAdapter::Yarn => {
            (!path.contains('/')
                && matches!(
                    file_name,
                    "package.json"
                        | "pnpm-workspace.yaml"
                        | "pnpm-lock.yaml"
                        | "package-lock.json"
                        | "yarn.lock"
                ))
                || file_name.starts_with("tsconfig")
        }
        PackageAdapter::Go => {
            !path.contains('/') && matches!(file_name, "go.work" | "go.work.sum" | "go.mod" | "go.sum")
        }
        PackageAdapter::Uv => {
            !path.contains('/') && matches!(file_name, "pyproject.toml" | "uv.lock" | ".python-version")
        }
        PackageAdapter::None => false,
    }
}

// ── Graph Diffing & Path Helpers ────────────────────────────────────────────

fn diff_changed_lock_packages(
    base: &PackageGraph,
    target: &PackageGraph,
    adapter: PackageAdapter,
) -> BTreeSet<String> {
    let mut changed = BTreeSet::new();
    for (id, t_lp) in &target.lock_packages {
        if !t_lp.adapter.compatible_ecosystem(adapter) {
            continue;
        }
        match base.lock_packages.get(id) {
            Some(b_lp) if b_lp.fingerprint == t_lp.fingerprint && b_lp.deps == t_lp.deps => {}
            _ => {
                changed.insert(id.clone());
            }
        }
    }
    for (id, b_lp) in &base.lock_packages {
        if b_lp.adapter.compatible_ecosystem(adapter) && !target.lock_packages.contains_key(id) {
            changed.insert(id.clone());
        }
    }

    // Also propagate reverse dependencies across `target.lock_packages`: if `ext_A` depends on
    // `ext_B` and `ext_B` changed, `ext_A` is also changed!
    let mut rev_ext: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for lp in target.lock_packages.values() {
        if lp.adapter.compatible_ecosystem(adapter) {
            for dep in &lp.deps {
                rev_ext.entry(dep.clone()).or_default().insert(lp.id.clone());
            }
        }
    }
    let mut queue: VecDeque<String> = changed.iter().cloned().collect();
    while let Some(curr) = queue.pop_front() {
        if let Some(parents) = rev_ext.get(&curr) {
            for p in parents {
                if changed.insert(p.clone()) {
                    queue.push_back(p.clone());
                }
            }
        }
    }
    changed
}

fn diff_changed_workspace_packages(
    base: &PackageGraph,
    target: &PackageGraph,
    adapter: PackageAdapter,
) -> BTreeSet<String> {
    let mut changed = BTreeSet::new();
    for (id, t_pkg) in &target.packages {
        if !t_pkg.adapter.compatible_ecosystem(adapter) {
            continue;
        }
        match base.packages.get(id) {
            Some(b_pkg)
                if b_pkg.workspace_deps == t_pkg.workspace_deps
                    && b_pkg.external_deps == t_pkg.external_deps => {}
            _ => {
                changed.insert(id.clone());
            }
        }
    }
    changed
}

fn is_shared_lockfile(path: &str) -> bool {
    let fname = path.rsplit('/').next().unwrap_or(path);
    matches!(
        fname,
        "Cargo.lock" | "pnpm-lock.yaml" | "package-lock.json" | "yarn.lock" | "go.sum" | "go.work.sum" | "uv.lock"
    )
}

fn lockfile_adapter(path: &str) -> Option<PackageAdapter> {
    let fname = path.rsplit('/').next().unwrap_or(path);
    match fname {
        "Cargo.lock" => Some(PackageAdapter::Cargo),
        "pnpm-lock.yaml" => Some(PackageAdapter::Pnpm),
        "package-lock.json" => Some(PackageAdapter::Npm),
        "yarn.lock" => Some(PackageAdapter::Yarn),
        "go.sum" | "go.work.sum" => Some(PackageAdapter::Go),
        "uv.lock" => Some(PackageAdapter::Uv),
        _ => None,
    }
}

fn manifest_adapter(path: &str) -> Option<PackageAdapter> {
    let fname = path.rsplit('/').next().unwrap_or(path);
    match fname {
        "Cargo.toml" => Some(PackageAdapter::Cargo),
        "pnpm-workspace.yaml" => Some(PackageAdapter::Pnpm),
        "package.json" => Some(PackageAdapter::Npm),
        "go.work" | "go.mod" => Some(PackageAdapter::Go),
        "pyproject.toml" => Some(PackageAdapter::Uv),
        _ => None,
    }
}

fn is_workspace_root_manifest(path: &str, graph: &PackageGraph) -> bool {
    let fname = path.rsplit('/').next().unwrap_or(path);
    if matches!(fname, "pnpm-workspace.yaml" | "go.work") {
        return true;
    }
    if matches!(fname, "Cargo.toml" | "pyproject.toml" | "package.json") {
        // Virtual workspace root (no `[package]` registered at `path`, while child packages exist).
        let has_pkg_at_dir = graph.packages.values().any(|p| p.manifest_path == path);
        return !has_pkg_at_dir;
    }
    false
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, DerivedError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let norm = pat.trim_start_matches("./").trim_start_matches('/');
        if norm.is_empty() {
            continue;
        }
        let glob = Glob::new(norm)
            .map_err(|e| DerivedError::ConfigParse(format!("invalid glob `{pat}`: {e}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| DerivedError::ConfigParse(format!("globset build: {e}")))
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn join_rel_path(base: &str, rel: &str) -> String {
    let mut stack: Vec<&str> = if base.is_empty() {
        Vec::new()
    } else {
        base.split('/').filter(|s| !s.is_empty()).collect()
    };
    for comp in rel.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn matches_exclude_pattern(cand_dir: &str, raw_patterns: &[String], globset: &GlobSet) -> bool {
    if globset.is_match(cand_dir) {
        return true;
    }
    raw_patterns.iter().any(|pat| {
        let clean = pat.trim_start_matches("./").trim_matches('/');
        !clean.is_empty()
            && !clean.contains(['*', '?', '[', '{'])
            && dir_contains_path(clean, cand_dir)
    })
}

fn dir_contains_path(dir: &str, path: &str) -> bool {
    let d = dir.trim_matches('/');
    let p = path.trim_matches('/');
    if d.is_empty() {
        return true;
    }
    p == d || (p.len() > d.len() && p.starts_with(d) && p.as_bytes()[d.len()] == b'/')
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn unquote_str(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn collect_manifest_and_lock_files(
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
        if matches!(name, "node_modules" | "target" | ".venv" | "vendor") {
            continue;
        }
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match (e.kind, e.id) {
            (EntryKind::Tree, EntryId::Wot(sub_id)) => {
                collect_manifest_and_lock_files(store, &sub_id, &full, out)?;
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                if is_manifest_or_lockfile_path(full.as_bytes())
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

fn collect_check_files(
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
                if full == ".wot" || full == ".wot/checks" || full.starts_with(".wot/checks/") {
                    collect_check_files(store, &sub_id, &full, out)?;
                }
            }
            (EntryKind::File | EntryKind::Exec, EntryId::Wot(blob_id)) => {
                if full.starts_with(".wot/checks/")
                    && full.ends_with(".toml")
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
