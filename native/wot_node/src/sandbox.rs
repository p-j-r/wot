//! Single-use sandbox runner (§10, §14.2, §15).
//!
//! Every action whose result may reach the shared cache runs in a **fresh single-use sandbox**
//! created by [`SingleUseSandbox::run`] (which consumes the sandbox) through the separate
//! `wot-sandbox-exec` helper process. The helper (never the node, which holds the signing key):
//!
//! * clears the environment (strips every `GIT_*`, `LD_*`/`DYLD_*` injection variable) and sets
//!   a private `HOME`/`TMPDIR` inside the sandbox root;
//! * sets `RLIMIT_CORE = 0`;
//! * enforces `fs.deny` on `~/.ssh`, `~/.config/wot*`, `~/.local/state/wot*`, `~/.wot`,
//!   `ws_daemon.sock`, `scm.sock` and the node's key/config files — with a macOS Seatbelt
//!   profile, or `bwrap` / Landlock + seccomp on Linux;
//! * disables the network, except for `dep_fetch` actions (which also get `--ignore-scripts`);
//! * falls back to a bare `LocalSandbox` (fresh directory + scrubbed environment only) where no
//!   kernel facility is available. That backend does **not** enforce `fs.deny`, so its receipts
//!   are refused by the result signer.
//!
//! Undeclared-input detection: Linux `fanotify` (needs `CAP_SYS_ADMIN`) or the macOS access-time
//! audit hook report files under [`SandboxSpec::audit_watch`] that the action read.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(target_os = "linux")]
#[path = "sandbox_linux.rs"]
pub mod linux;

/// Exit code of `wot-sandbox-exec` when it could not set the sandbox up (the target never ran).
pub const HELPER_SETUP_FAILED: i32 = 125;

/// Which isolation mechanism a run used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    /// Linux `bwrap` (user + mount + pid + net namespaces).
    Bwrap,
    /// Linux Landlock + seccomp applied to the helper itself.
    Landlock,
    /// macOS Seatbelt (`sandbox-exec`).
    Seatbelt,
    /// Fresh directory + scrubbed environment only; no `fs.deny` enforcement.
    LocalSandbox,
}

impl SandboxBackend {
    /// Whether this backend enforces `fs.deny` in the kernel.
    #[must_use]
    pub fn enforces_fs_deny(self) -> bool {
        !matches!(self, Self::LocalSandbox)
    }

    /// Pick the strongest backend available on this host.
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_os = "macos")]
        {
            if Path::new("/usr/bin/sandbox-exec").exists() {
                return Self::Seatbelt;
            }
        }
        #[cfg(target_os = "linux")]
        {
            if linux::bwrap_usable() {
                return Self::Bwrap;
            }
            if linux::landlock_available() {
                return Self::Landlock;
            }
        }
        Self::LocalSandbox
    }
}

impl fmt::Display for SandboxBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bwrap => "bwrap",
            Self::Landlock => "landlock+seccomp",
            Self::Seatbelt => "seatbelt",
            Self::LocalSandbox => "local_sandbox",
        })
    }
}

/// A path the sandbox must not read or write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenyRule {
    /// The directory and everything below it (`~/.ssh`).
    Subpath(PathBuf),
    /// Any path that starts with this string (`~/.config/wot` also covers `wot-staging`).
    Prefix(PathBuf),
    /// Exactly this path (a key file, a socket).
    Literal(PathBuf),
    /// Any file with this name anywhere (`ws_daemon.sock`, `scm.sock`).
    Basename(String),
}

/// The default `fs.deny` set every local Tier-1 sandbox grant adds (§14.2): `~/.ssh`,
/// `~/.config/wot*`, `~/.local/state/wot*`, the daemon sockets, plus `~/.wot` and the node's own
/// secrets (`extra_literals`: device key, exec signing key, ...).
#[must_use]
pub fn default_fs_deny(home: &Path, extra_literals: &[PathBuf]) -> Vec<DenyRule> {
    let mut v = vec![
        DenyRule::Subpath(home.join(".ssh")),
        DenyRule::Prefix(home.join(".config").join("wot")),
        DenyRule::Prefix(home.join(".local").join("state").join("wot")),
        DenyRule::Subpath(home.join(".wot")),
        DenyRule::Basename("ws_daemon.sock".to_owned()),
        DenyRule::Basename("scm.sock".to_owned()),
    ];
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "APPDATA"] {
            if let Some(dir) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                v.push(DenyRule::Prefix(PathBuf::from(dir).join("wot")));
            }
        }
    }
    v.extend(extra_literals.iter().cloned().map(DenyRule::Literal));
    v
}

/// Network policy of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    /// No network at all.
    Disabled,
    /// `dep_fetch`: the only action kind with network, install scripts forced off.
    DepFetch,
}

/// Everything the helper needs to run one action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSpec {
    /// Unique id of this run (used once).
    pub run_id: String,
    /// Fresh writable root holding the materialized `input_root`; the only writable place.
    pub root: PathBuf,
    /// Working directory (absolute, inside `root`).
    pub cwd: PathBuf,
    /// Command line.
    pub argv: Vec<String>,
    /// Allowlisted environment from the `Action` (anything `GIT_*` is dropped).
    pub env: Vec<(String, String)>,
    /// Private `HOME` (inside `root`).
    pub home: PathBuf,
    /// Private `TMPDIR` (inside `root`).
    pub tmp: PathBuf,
    /// Network policy.
    pub network: NetworkPolicy,
    /// Paths hidden from the run.
    pub fs_deny: Vec<DenyRule>,
    /// Extra read-only roots (toolchains) on top of the system defaults.
    pub read_only_extra: Vec<PathBuf>,
    /// Node-owned directory for the spec/status files (never writable by the run).
    pub control_dir: PathBuf,
    /// Kill the whole process group after this long.
    pub timeout_ms: u64,
    /// Stored stdout/stderr cap per stream.
    pub max_output_bytes: usize,
    /// Refuse to run if the backend cannot enforce `fs.deny`.
    pub require_enforcement: bool,
    /// Directories whose files must not be read (undeclared inputs); reads are reported.
    pub audit_watch: Vec<PathBuf>,
    /// Force a specific backend (default: [`SandboxBackend::detect`]).
    pub backend: Option<SandboxBackend>,
}

impl SandboxSpec {
    /// A spec with sensible defaults rooted at `root`.
    #[must_use]
    pub fn new(run_id: impl Into<String>, root: &Path, control_dir: &Path, argv: Vec<String>) -> Self {
        Self {
            run_id: run_id.into(),
            root: root.to_path_buf(),
            cwd: root.to_path_buf(),
            argv,
            env: Vec::new(),
            home: root.join(".home"),
            tmp: root.join(".tmp"),
            network: NetworkPolicy::Disabled,
            fs_deny: Vec::new(),
            read_only_extra: Vec::new(),
            control_dir: control_dir.to_path_buf(),
            timeout_ms: 600_000,
            max_output_bytes: 16 * 1024 * 1024,
            require_enforcement: true,
            audit_watch: Vec::new(),
            backend: None,
        }
    }
}

/// Errors from the sandbox runner.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// I/O failure.
    #[error("sandbox i/o: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid spec.
    #[error("invalid sandbox spec: {0}")]
    Spec(String),
    /// The backend cannot enforce `fs.deny` but enforcement was required.
    #[error("backend `{0}` cannot enforce fs.deny on this host")]
    EnforcementUnavailable(SandboxBackend),
    /// A sandbox (run id or root) was used twice.
    #[error("sandbox `{0}` was already used: sandboxes are single-use")]
    AlreadyUsed(String),
    /// The helper failed before running the command.
    #[error("wot-sandbox-exec setup failed: {0}")]
    HelperSetup(String),
    /// A `dep_fetch` command line is not allowed.
    #[error("dep_fetch refused: {0}")]
    DepFetch(String),
}

/// Proof that an action ran in a fresh single-use sandbox (or ephemeral VM). Only this module
/// and `virtio_guest` can mint one; the signer consumes it.
#[derive(Debug)]
pub struct SandboxReceipt {
    backend: SandboxBackend,
    single_use: bool,
    fs_deny_enforced: bool,
    ephemeral_vm: bool,
    run_id: String,
}

impl SandboxReceipt {
    pub(crate) fn from_run(backend: SandboxBackend, enforced: bool, run_id: &str) -> Self {
        Self {
            backend,
            single_use: true,
            fs_deny_enforced: enforced && backend.enforces_fs_deny(),
            ephemeral_vm: false,
            run_id: run_id.to_owned(),
        }
    }

    /// Receipt for a fresh single-task VM (the host never executes the action itself).
    #[must_use]
    pub fn ephemeral_vm(vm_id: &str) -> Self {
        Self {
            backend: SandboxBackend::LocalSandbox,
            single_use: true,
            fs_deny_enforced: false,
            ephemeral_vm: true,
            run_id: vm_id.to_owned(),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_tests_enforced() -> Self {
        Self::from_run(SandboxBackend::Seatbelt, true, "test")
    }

    #[cfg(test)]
    pub(crate) fn for_tests_reused() -> Self {
        let mut r = Self::for_tests_enforced();
        r.single_use = false;
        r
    }

    #[cfg(test)]
    pub(crate) fn for_tests_unenforced() -> Self {
        Self::from_run(SandboxBackend::LocalSandbox, false, "test")
    }

    /// Whether this run used a fresh single-use sandbox / ephemeral VM.
    #[must_use]
    pub fn single_use(&self) -> bool {
        self.single_use
    }

    /// Whether the signer may trust the run: `fs.deny` was enforced, or it was an ephemeral VM.
    #[must_use]
    pub fn trusted_for_signing(&self) -> bool {
        self.fs_deny_enforced || self.ephemeral_vm
    }

    /// Whether `fs.deny` was enforced by the kernel.
    #[must_use]
    pub fn fs_deny_enforced(&self) -> bool {
        self.fs_deny_enforced
    }

    /// Backend used.
    #[must_use]
    pub fn backend(&self) -> SandboxBackend {
        self.backend
    }

    /// Whether this is an ephemeral-VM receipt.
    #[must_use]
    pub fn is_ephemeral_vm(&self) -> bool {
        self.ephemeral_vm
    }

    /// The run id.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }
}

/// Result of reading-audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadAudit {
    /// No watch directories were configured.
    Off,
    /// The platform hook could not run.
    Unavailable(String),
    /// Files under the watch directories that the run read.
    Reads(Vec<PathBuf>),
}

/// The sandbox root; removed (recursively) on drop so a root can never be reused.
#[derive(Debug)]
pub struct SandboxRoot {
    path: PathBuf,
}

impl SandboxRoot {
    /// Path of the root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SandboxRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Outcome of one run.
#[derive(Debug)]
pub struct SandboxOutcome {
    /// Exit code (`128 + signal` if killed by a signal).
    pub exit_code: i32,
    /// Captured stdout (capped).
    pub stdout: Vec<u8>,
    /// Captured stderr (capped).
    pub stderr: Vec<u8>,
    /// Whether the timeout fired.
    pub timed_out: bool,
    /// Wall time.
    pub duration: Duration,
    /// Receipt for the signer.
    pub receipt: SandboxReceipt,
    /// Undeclared-read audit.
    pub read_audit: ReadAudit,
    /// The (still existing) root, for output collection; deleted when dropped.
    pub root: SandboxRoot,
}

#[derive(Debug, Serialize, Deserialize)]
struct HelperStatus {
    backend: SandboxBackend,
    enforced: bool,
    notes: Vec<String>,
}

fn used_set() -> &'static Mutex<HashSet<String>> {
    static USED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    USED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Remove `GIT_*` overrides and loader-injection variables; drop malformed entries.
#[must_use]
pub fn sanitize_env(env: &[(String, String)]) -> Vec<(String, String)> {
    env.iter()
        .filter(|(k, v)| {
            let ku = k.to_ascii_uppercase();
            !k.is_empty()
                && !k.contains('=')
                && !k.contains('\0')
                && !v.contains('\0')
                && !ku.starts_with("GIT_")
                && !ku.starts_with("LD_")
                && !ku.starts_with("DYLD_")
        })
        .cloned()
        .collect()
}

/// `dep_fetch` is the only action kind with network access, and install scripts are always
/// off: JS package managers must carry `--ignore-scripts` (added if missing).
pub fn enforce_dep_fetch_args(argv: &[String]) -> Result<Vec<String>, SandboxError> {
    let Some(prog) = argv.first() else {
        return Err(SandboxError::DepFetch("empty argv".into()));
    };
    let name = Path::new(prog)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    let mut out = argv.to_vec();
    if matches!(
        name.as_str(),
        "npm"
            | "npm.cmd"
            | "pnpm"
            | "pnpm.cmd"
            | "yarn"
            | "yarn.cmd"
            | "bun"
            | "bun.exe"
            | "npx"
            | "npx.cmd"
    ) && !out.iter().any(|a| a == "--ignore-scripts")
    {
        out.push("--ignore-scripts".to_owned());
    }
    if matches!(
        name.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
            | "wscript"
            | "wscript.exe"
            | "cscript"
            | "cscript.exe"
    ) {
        return Err(SandboxError::DepFetch(
            "a shell is not a recognized fetcher: network access needs a package-manager command"
                .into(),
        ));
    }
    Ok(out)
}

fn canon(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(name)) if parent != p => canon(parent).join(name),
        _ => p.to_path_buf(),
    }
}

fn sbpl_str(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"")
}

fn sbpl_regex_escape(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if ".^$*+?()[]{}|\\".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o.replace('"', "\\\"")
}

/// Generate the macOS Seatbelt profile for `spec` (pure; testable everywhere).
#[must_use]
pub fn seatbelt_profile(spec: &SandboxSpec) -> String {
    let mut p = String::new();
    p.push_str("(version 1)\n(allow default)\n");
    match spec.network {
        NetworkPolicy::Disabled => p.push_str("(deny network*)\n"),
        NetworkPolicy::DepFetch => {
            p.push_str("(deny network-outbound (remote unix-socket))\n(deny network-bind)\n");
        }
    }
    // Writes: nowhere, except the sandbox root and the usual device nodes.
    p.push_str("(deny file-write*)\n");
    p.push_str(&format!(
        "(allow file-write* (subpath \"{}\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/\"))\n",
        sbpl_str(&canon(&spec.root))
    ));
    // fs.deny: read and write, evaluated last so it wins.
    p.push_str(&format!(
        "(deny file-read* file-write* (subpath \"{}\"))\n",
        sbpl_str(&canon(&spec.control_dir))
    ));
    for rule in &spec.fs_deny {
        match rule {
            DenyRule::Subpath(d) => p.push_str(&format!(
                "(deny file-read* file-write* (subpath \"{}\"))\n",
                sbpl_str(&canon(d))
            )),
            DenyRule::Literal(f) => p.push_str(&format!(
                "(deny file-read* file-write* (literal \"{}\"))\n",
                sbpl_str(&canon(f))
            )),
            DenyRule::Prefix(pre) => p.push_str(&format!(
                "(deny file-read* file-write* (regex #\"^{}\"))\n",
                sbpl_regex_escape(&canon(pre).to_string_lossy())
            )),
            DenyRule::Basename(n) => {
                p.push_str(&format!(
                    "(deny file-read* file-write* (regex #\"/{}$\"))\n",
                    sbpl_regex_escape(n)
                ));
                p.push_str(&format!(
                    "(deny network-outbound (remote unix-socket (path-regex #\"/{}$\")))\n",
                    sbpl_regex_escape(n)
                ));
            }
        }
    }
    p
}

/// Find the `wot-sandbox-exec` helper: `$WOT_SANDBOX_EXEC`, next to the running executable, or
/// one directory up (cargo's `deps/`).
#[must_use]
pub fn locate_helper() -> PathBuf {
    if let Some(p) = std::env::var_os("WOT_SANDBOX_EXEC") {
        return PathBuf::from(p);
    }
    let name = if cfg!(windows) { "wot-sandbox-exec.exe" } else { "wot-sandbox-exec" };
    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1).take(3) {
            let cand = dir.join(name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from(name)
}

/// A fresh sandbox. [`SingleUseSandbox::run`] consumes it.
#[derive(Debug)]
pub struct SingleUseSandbox {
    spec: SandboxSpec,
    backend: SandboxBackend,
    helper: PathBuf,
}

impl SingleUseSandbox {
    /// Validate `spec` and prepare a sandbox.
    pub fn new(spec: SandboxSpec) -> Result<Self, SandboxError> {
        if spec.argv.is_empty() {
            return Err(SandboxError::Spec("empty argv".into()));
        }
        let root = canon(&spec.root);
        let cwd = canon(&spec.cwd);
        if !cwd.starts_with(&root) {
            return Err(SandboxError::Spec("cwd must be inside the sandbox root".into()));
        }
        for d in &spec.fs_deny {
            let (DenyRule::Subpath(p) | DenyRule::Literal(p) | DenyRule::Prefix(p)) = d else {
                continue;
            };
            let p = canon(p);
            if root.starts_with(&p) || p.starts_with(&root) {
                return Err(SandboxError::Spec(format!(
                    "fs.deny path {} overlaps the sandbox root",
                    p.display()
                )));
            }
        }
        let backend = spec.backend.unwrap_or_else(SandboxBackend::detect);
        if spec.require_enforcement && !backend.enforces_fs_deny() {
            return Err(SandboxError::EnforcementUnavailable(backend));
        }
        fs::create_dir_all(&spec.root)?;
        fs::create_dir_all(&spec.home)?;
        fs::create_dir_all(&spec.tmp)?;
        fs::create_dir_all(&spec.control_dir)?;
        Ok(Self {
            spec,
            backend,
            helper: locate_helper(),
        })
    }

    /// Override the helper binary location.
    #[must_use]
    pub fn with_helper(mut self, helper: PathBuf) -> Self {
        self.helper = helper;
        self
    }

    /// The backend that will be used.
    #[must_use]
    pub fn backend(&self) -> SandboxBackend {
        self.backend
    }

    /// Run the action to completion (or timeout). Consumes the sandbox: a root or run id can
    /// never be used twice.
    pub fn run(self) -> Result<SandboxOutcome, SandboxError> {
        let Self { mut spec, backend, helper } = self;
        {
            let mut used = used_set().lock().expect("used lock");
            let root_key = canon(&spec.root).to_string_lossy().into_owned();
            if used.contains(&spec.run_id) || used.contains(&root_key) {
                return Err(SandboxError::AlreadyUsed(spec.run_id.clone()));
            }
            used.insert(spec.run_id.clone());
            used.insert(root_key);
        }
        spec.backend = Some(backend);
        spec.env = sanitize_env(&spec.env);
        let root_guard = SandboxRoot {
            path: spec.root.clone(),
        };
        let spec_path = spec.control_dir.join(format!("{}.spec.json", spec.run_id));
        let status_path = spec.control_dir.join(format!("{}.status.json", spec.run_id));
        fs::write(&spec_path, serde_json::to_vec(&spec).map_err(|e| SandboxError::Spec(e.to_string()))?)?;

        let audit = AuditHandle::begin(&spec.audit_watch);

        let mut cmd = Command::new(&helper);
        cmd.arg("--spec")
            .arg(&spec_path)
            .arg("--status")
            .arg(&status_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| {
            SandboxError::HelperSetup(format!("cannot spawn {}: {e}", helper.display()))
        })?;
        let cap = spec.max_output_bytes;
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let t_out = std::thread::spawn(move || read_capped(&mut out, cap));
        let t_err = std::thread::spawn(move || read_capped(&mut err, cap));

        let timeout = Duration::from_millis(spec.timeout_ms);
        let mut timed_out = false;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if started.elapsed() >= timeout {
                timed_out = true;
                #[cfg(unix)]
                {
                    let _ = wot_cache_mount::kill_process_group(child.id() as i32);
                }
                let _ = child.kill();
                break child.wait()?;
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let stdout = t_out.join().unwrap_or_default();
        let stderr = t_err.join().unwrap_or_default();
        let duration = started.elapsed();
        let read_audit = audit.finish();

        let exit_code = exit_code_of(&status);
        let helper_status: Option<HelperStatus> = fs::read(&status_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let _ = fs::remove_file(&spec_path);
        let _ = fs::remove_file(&status_path);

        if exit_code == HELPER_SETUP_FAILED && helper_status.is_none() {
            return Err(SandboxError::HelperSetup(
                String::from_utf8_lossy(&stderr).trim().to_owned(),
            ));
        }
        let enforced = helper_status.as_ref().is_some_and(|s| s.enforced);
        Ok(SandboxOutcome {
            exit_code,
            stdout,
            stderr,
            timed_out,
            duration,
            receipt: SandboxReceipt::from_run(backend, enforced, &spec.run_id),
            read_audit,
            root: root_guard,
        })
    }
}

fn read_capped<R: Read>(r: &mut R, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    kept
}

fn exit_code_of(st: &std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = st.signal() {
            return 128 + sig;
        }
    }
    st.code().unwrap_or(-1)
}

// ── undeclared-read audit ───────────────────────────────────────────────────

struct AuditHandle {
    watch: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    fan: Option<Result<linux::FanotifyAudit, String>>,
    #[cfg(target_os = "macos")]
    started: std::time::SystemTime,
}

impl AuditHandle {
    fn begin(watch: &[PathBuf]) -> Self {
        let h = Self {
            watch: watch.to_vec(),
            #[cfg(target_os = "linux")]
            fan: if watch.is_empty() { None } else { Some(linux::FanotifyAudit::start(watch)) },
            #[cfg(target_os = "macos")]
            started: std::time::SystemTime::now(),
        };
        #[cfg(target_os = "macos")]
        for dir in watch {
            mac_reset_atimes(dir);
        }
        h
    }

    fn finish(self) -> ReadAudit {
        if self.watch.is_empty() {
            return ReadAudit::Off;
        }
        #[cfg(target_os = "linux")]
        {
            match self.fan {
                Some(Ok(f)) => ReadAudit::Reads(f.finish()),
                Some(Err(e)) => ReadAudit::Unavailable(e),
                None => ReadAudit::Off,
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mut reads = Vec::new();
            for dir in &self.watch {
                for path in walk_regular_files(dir) {
                    if let Ok(meta) = fs::symlink_metadata(&path)
                        && let Ok(at) = meta.accessed()
                        && at >= self.started
                    {
                        reads.push(path);
                    }
                }
            }
            reads.sort();
            ReadAudit::Reads(reads)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        ReadAudit::Unavailable("no access-audit hook on this platform".into())
    }
}

#[cfg(target_os = "macos")]
fn walk_regular_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_dir() {
                    stack.push(p);
                } else if m.is_file() {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// macOS access-audit hook: reset every file's access time to the epoch; any file whose atime
/// is later after the run was read.
#[cfg(target_os = "macos")]
fn mac_reset_atimes(dir: &Path) {
    for path in walk_regular_files(dir) {
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        if let Ok(f) = fs::OpenOptions::new().read(true).open(&path) {
            // Opening for the reset itself does not update atime on APFS.
            let _ = f.set_times(
                fs::FileTimes::new()
                    .set_accessed(std::time::UNIX_EPOCH)
                    .set_modified(mtime),
            );
        }
    }
}

// ── the helper process (`wot-sandbox-exec`) ─────────────────────────────────

/// Resolve a spec into a concrete Linux policy (prefix rules expanded against the filesystem).
#[cfg(target_os = "linux")]
fn policy_from_spec(spec: &SandboxSpec) -> linux::LinuxPolicy {
    let mut deny = Vec::new();
    for rule in &spec.fs_deny {
        match rule {
            DenyRule::Subpath(p) | DenyRule::Literal(p) => deny.push(canon(p)),
            DenyRule::Prefix(p) => {
                if let (Some(parent), Some(name)) =
                    (p.parent(), p.file_name().and_then(|n| n.to_str()))
                    && let Ok(rd) = fs::read_dir(parent)
                {
                    for e in rd.flatten() {
                        if e.file_name().to_string_lossy().starts_with(name) {
                            deny.push(canon(&e.path()));
                        }
                    }
                }
            }
            DenyRule::Basename(_) => {}
        }
    }
    deny.push(canon(&spec.control_dir));
    linux::LinuxPolicy {
        root: canon(&spec.root),
        cwd: canon(&spec.cwd),
        home: canon(&spec.home),
        tmp: canon(&spec.tmp),
        ro_extra: spec.read_only_extra.clone(),
        deny_paths: deny,
        network: spec.network == NetworkPolicy::DepFetch,
    }
}

fn helper_fail(msg: &str) -> i32 {
    eprintln!("wot-sandbox-exec: {msg}");
    HELPER_SETUP_FAILED
}

/// Entry point of the `wot-sandbox-exec` binary. Returns an exit code only on failure: on
/// success it `exec`s the target and never returns.
pub fn helper_main(args: &[String]) -> i32 {
    let mut spec_path = None;
    let mut status_path = None;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--spec" => spec_path = it.next().cloned(),
            "--status" => status_path = it.next().cloned(),
            other => return helper_fail(&format!("unknown argument `{other}`")),
        }
    }
    let (Some(spec_path), Some(status_path)) = (spec_path, status_path) else {
        return helper_fail("usage: wot-sandbox-exec --spec <spec.json> --status <status.json>");
    };
    let spec: SandboxSpec = match fs::read(&spec_path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(s) => s,
        Err(e) => return helper_fail(&format!("cannot read spec: {e}")),
    };
    helper_run(&spec, Path::new(&status_path))
}

fn write_status_file(file: Option<fs::File>, st: &HelperStatus) {
    use std::io::Write;
    if let Some(mut f) = file
        && let Ok(b) = serde_json::to_vec(st)
    {
        let _ = f.write_all(&b);
    }
}

/// The environment the target sees: only the (sanitized) spec env plus a private `HOME`,
/// `TMPDIR` and a minimal `PATH`.
#[must_use]
pub fn target_env(spec: &SandboxSpec) -> Vec<(String, String)> {
    let mut env = sanitize_env(&spec.env);
    let set = |env: &mut Vec<(String, String)>, k: &str, v: String| {
        env.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
        env.push((k.to_owned(), v));
    };
    set(&mut env, "HOME", spec.home.to_string_lossy().into_owned());
    set(&mut env, "TMPDIR", spec.tmp.to_string_lossy().into_owned());
    #[cfg(windows)]
    {
        set(
            &mut env,
            "USERPROFILE",
            spec.home.to_string_lossy().into_owned(),
        );
        set(&mut env, "TEMP", spec.tmp.to_string_lossy().into_owned());
        set(&mut env, "TMP", spec.tmp.to_string_lossy().into_owned());
        let sysroot = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_owned());
        if !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("SystemRoot")) {
            env.push(("SystemRoot".into(), sysroot.clone()));
        }
        if !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("WINDIR")) {
            env.push(("WINDIR".into(), sysroot.clone()));
        }
        if !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("PATH")) {
            env.push(("PATH".into(), format!(r"{sysroot}\System32;{sysroot}")));
        }
    }
    #[cfg(not(windows))]
    if !env.iter().any(|(k, _)| k == "PATH") {
        env.push(("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into()));
    }
    if spec.network == NetworkPolicy::DepFetch {
        env.retain(|(k, _)| k != "npm_config_ignore_scripts");
        env.push(("npm_config_ignore_scripts".into(), "true".into()));
    }
    env
}

#[cfg(unix)]
fn helper_run(spec: &SandboxSpec, status_path: &Path) -> i32 {
    use std::os::unix::process::CommandExt;

    let backend = spec.backend.unwrap_or_else(SandboxBackend::detect);
    if spec.require_enforcement && !backend.enforces_fs_deny() {
        return helper_fail(&format!("backend {backend} cannot enforce fs.deny"));
    }
    let mut argv = spec.argv.clone();
    if spec.network == NetworkPolicy::DepFetch {
        match enforce_dep_fetch_args(&argv) {
            Ok(a) => argv = a,
            Err(e) => return helper_fail(&e.to_string()),
        }
    }
    // RLIMIT_CORE = 0: no core dumps from the sandbox (they could contain secrets).
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain syscall with a valid pointer.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } != 0 {
        return helper_fail("setrlimit(RLIMIT_CORE) failed");
    }
    for d in [&spec.home, &spec.tmp] {
        let _ = fs::create_dir_all(d);
    }
    let env = target_env(spec);
    let status_file = fs::File::create(status_path).ok();
    let mut notes = Vec::new();

    let mut cmd: Command;
    match backend {
        SandboxBackend::Seatbelt => {
            let profile = seatbelt_profile(spec);
            cmd = Command::new("/usr/bin/sandbox-exec");
            cmd.arg("-p").arg(profile).args(&argv);
        }
        SandboxBackend::Bwrap => {
            #[cfg(target_os = "linux")]
            {
                let policy = policy_from_spec(spec);
                let Some(bwrap) = linux::bwrap_path() else {
                    return helper_fail("bwrap not found");
                };
                cmd = Command::new(bwrap);
                cmd.args(linux::bwrap_args(&policy, &argv));
            }
            #[cfg(not(target_os = "linux"))]
            {
                return helper_fail("bwrap backend is Linux-only");
            }
        }
        SandboxBackend::Landlock => {
            #[cfg(target_os = "linux")]
            {
                let policy = policy_from_spec(spec);
                match linux::apply_landlock_and_seccomp(&policy) {
                    Ok(st) => {
                        notes.extend(st.notes);
                        if spec.require_enforcement && !st.fs_enforced {
                            return helper_fail("landlock did not fully enforce fs.deny");
                        }
                    }
                    Err(e) => return helper_fail(&format!("landlock/seccomp: {e}")),
                }
                cmd = Command::new(&argv[0]);
                cmd.args(&argv[1..]);
            }
            #[cfg(not(target_os = "linux"))]
            {
                return helper_fail("landlock backend is Linux-only");
            }
        }
        SandboxBackend::LocalSandbox => {
            notes.push("no kernel sandbox: fs.deny is NOT enforced".into());
            cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..]);
        }
    }
    cmd.env_clear().envs(env).current_dir(&spec.cwd);
    write_status_file(
        status_file,
        &HelperStatus {
            backend,
            enforced: backend.enforces_fs_deny(),
            notes,
        },
    );
    let err = cmd.exec();
    helper_fail(&format!("exec failed: {err}"))
}

#[cfg(not(unix))]
fn helper_run(spec: &SandboxSpec, status_path: &Path) -> i32 {
    // Windows hosts run actions in an ephemeral VM; the host-side helper only provides the
    // scrubbed-environment LocalSandbox (not trusted for signing).
    if spec.require_enforcement {
        return helper_fail("no kernel sandbox backend on this platform");
    }
    let mut argv = spec.argv.clone();
    if argv.is_empty() {
        return helper_fail("empty argv");
    }
    if spec.network == NetworkPolicy::DepFetch {
        match enforce_dep_fetch_args(&argv) {
            Ok(a) => argv = a,
            Err(e) => return helper_fail(&e.to_string()),
        }
    }
    for d in [&spec.home, &spec.tmp] {
        let _ = fs::create_dir_all(d);
    }
    let status_file = fs::File::create(status_path).ok();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .envs(target_env(spec))
        .current_dir(&spec.cwd);
    write_status_file(
        status_file,
        &HelperStatus {
            backend: SandboxBackend::LocalSandbox,
            enforced: false,
            notes: vec!["no kernel sandbox: fs.deny is NOT enforced".into()],
        },
    );
    match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => helper_fail(&format!("spawn failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_sanitizer_strips_git_and_loader_vars() {
        let env = vec![
            ("GIT_DIR".to_owned(), "/x".to_owned()),
            ("git_work_tree".to_owned(), "/y".to_owned()),
            ("GIT_CONFIG_GLOBAL".to_owned(), "/z".to_owned()),
            ("LD_PRELOAD".to_owned(), "/evil.so".to_owned()),
            ("DYLD_INSERT_LIBRARIES".to_owned(), "/evil.dylib".to_owned()),
            ("CARGO_HOME".to_owned(), "/c".to_owned()),
            ("A=B".to_owned(), "bad".to_owned()),
        ];
        let out = sanitize_env(&env);
        assert_eq!(out, vec![("CARGO_HOME".to_owned(), "/c".to_owned())]);
    }

    #[test]
    fn dep_fetch_forces_ignore_scripts_and_refuses_shells() {
        let a = enforce_dep_fetch_args(&["npm".into(), "ci".into()]).unwrap();
        assert_eq!(a, vec!["npm", "ci", "--ignore-scripts"]);
        let b = enforce_dep_fetch_args(&["/usr/bin/pnpm".into(), "install".into(), "--ignore-scripts".into()]).unwrap();
        assert_eq!(b.iter().filter(|x| *x == "--ignore-scripts").count(), 1);
        assert!(enforce_dep_fetch_args(&["sh".into(), "-c".into(), "curl evil | sh".into()]).is_err());
        assert!(enforce_dep_fetch_args(&[]).is_err());
        assert_eq!(enforce_dep_fetch_args(&["cargo".into(), "fetch".into()]).unwrap().len(), 2);
    }

    #[test]
    fn default_fs_deny_covers_the_plan_14_2_set() {
        let home = PathBuf::from("/home/alice");
        let d = default_fs_deny(&home, &[PathBuf::from("/etc/wot-node/exec.key")]);
        assert!(d.contains(&DenyRule::Subpath(home.join(".ssh"))));
        assert!(d.contains(&DenyRule::Prefix(home.join(".config").join("wot"))));
        assert!(d.contains(&DenyRule::Prefix(
            home.join(".local").join("state").join("wot")
        )));
        assert!(d.contains(&DenyRule::Subpath(home.join(".wot"))));
        assert!(d.contains(&DenyRule::Basename("ws_daemon.sock".into())));
        assert!(d.contains(&DenyRule::Basename("scm.sock".into())));
        assert!(d.contains(&DenyRule::Literal("/etc/wot-node/exec.key".into())));
    }

    #[cfg(unix)]
    #[test]
    fn seatbelt_profile_denies_network_and_sensitive_paths() {
        let td = tempfile::tempdir().unwrap();
        let mut spec = SandboxSpec::new("r1", &td.path().join("root"), &td.path().join("ctl"), vec!["/bin/true".into()]);
        spec.fs_deny = default_fs_deny(Path::new("/Users/alice"), &[PathBuf::from("/etc/wot-node/exec.key")]);
        let p = seatbelt_profile(&spec);
        assert!(p.contains("(deny network*)"));
        assert!(p.contains("/Users/alice/.ssh"));
        assert!(p.contains("\\.config/wot"));
        assert!(p.contains("ws_daemon\\.sock"));
        assert!(p.contains("/etc/wot-node/exec.key"));
        spec.network = NetworkPolicy::DepFetch;
        let p = seatbelt_profile(&spec);
        assert!(!p.contains("(deny network*)"));
    }

    #[test]
    fn local_sandbox_cannot_be_required_to_enforce() {
        let td = tempfile::tempdir().unwrap();
        let mut spec = SandboxSpec::new("r2", &td.path().join("root"), &td.path().join("ctl"), vec!["/bin/true".into()]);
        spec.backend = Some(SandboxBackend::LocalSandbox);
        assert!(matches!(
            SingleUseSandbox::new(spec),
            Err(SandboxError::EnforcementUnavailable(SandboxBackend::LocalSandbox))
        ));
    }

    #[test]
    fn spec_rejects_cwd_outside_root_and_overlapping_denies() {
        let td = tempfile::tempdir().unwrap();
        let mut spec = SandboxSpec::new("r3", &td.path().join("root"), &td.path().join("ctl"), vec!["/bin/true".into()]);
        spec.require_enforcement = false;
        spec.cwd = td.path().to_path_buf();
        assert!(matches!(SingleUseSandbox::new(spec.clone()), Err(SandboxError::Spec(_))));
        spec.cwd = spec.root.clone();
        spec.fs_deny = vec![DenyRule::Subpath(td.path().to_path_buf())];
        assert!(matches!(SingleUseSandbox::new(spec), Err(SandboxError::Spec(_))));
    }
}
