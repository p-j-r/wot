//! Linux half of the sandbox: `bwrap` argument construction, Landlock + seccomp self-restriction,
//! and the `fanotify` undeclared-read audit. Self-contained (std + `libc` + `landlock` +
//! `seccompiler`) so it can be type-checked in isolation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// Resolved filesystem/network policy for one run.
#[derive(Debug, Clone)]
pub struct LinuxPolicy {
    /// Writable sandbox root.
    pub root: PathBuf,
    /// Working directory.
    pub cwd: PathBuf,
    /// Private HOME.
    pub home: PathBuf,
    /// Private TMPDIR.
    pub tmp: PathBuf,
    /// Extra read-only roots (toolchains).
    pub ro_extra: Vec<PathBuf>,
    /// Concrete paths to hide (prefix rules already expanded).
    pub deny_paths: Vec<PathBuf>,
    /// Whether the network stays available (`dep_fetch`).
    pub network: bool,
}

/// What the Landlock/seccomp setup achieved.
#[derive(Debug, Clone, Default)]
pub struct LinuxStatus {
    /// Filesystem restrictions are active in the kernel.
    pub fs_enforced: bool,
    /// Human-readable notes (degradations).
    pub notes: Vec<String>,
}

const SYSTEM_RO: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt", "/proc", "/sys", "/run/systemd/resolve",
];

/// Find `bwrap` on `PATH` or in standard system binary directories (safe under `env_clear()`).
#[must_use]
pub fn bwrap_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PATH")
        && let Some(found) = std::env::split_paths(&path)
            .map(|d| d.join("bwrap"))
            .find(|p| p.is_file())
    {
        return Some(found);
    }
    for candidate in ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Probe whether `bwrap` can create user/pid/ipc/uts/net namespaces in this environment.
#[must_use]
pub fn bwrap_usable() -> bool {
    static USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *USABLE.get_or_init(|| {
        let Some(bwrap) = bwrap_path() else {
            return false;
        };
        std::process::Command::new(bwrap)
            .args([
                "--die-with-parent",
                "--new-session",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-net",
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--",
                "/bin/true",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|st| st.success())
    })
}

fn under_any_deny(p: &Path, denies: &[PathBuf]) -> bool {
    denies.iter().any(|d| p.starts_with(d))
}

/// Landlock cannot carve exceptions below an allowed hierarchy, so an allowed root that contains
/// a denied path is replaced by its allowed children (recursively).
#[must_use]
pub fn allow_roots_excluding(root: &Path, denies: &[PathBuf]) -> Vec<PathBuf> {
    if !root.exists() || under_any_deny(root, denies) {
        return Vec::new();
    }
    if !denies.iter().any(|d| d.starts_with(root)) {
        return vec![root.to_path_buf()];
    }
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let child = e.path();
            if under_any_deny(&child, denies) {
                continue;
            }
            if denies.iter().any(|d| d.starts_with(&child)) {
                if child.is_dir() {
                    out.extend(allow_roots_excluding(&child, denies));
                }
            } else {
                out.push(child);
            }
        }
    }
    out
}

/// Arguments for `bwrap` (everything before the target command is included, ending with `--`).
#[must_use]
pub fn bwrap_args(p: &LinuxPolicy, argv: &[String]) -> Vec<String> {
    let s = |x: &Path| x.to_string_lossy().into_owned();
    let mut a: Vec<String> = [
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]
    .iter()
    .map(|x| (*x).to_owned())
    .collect();
    if !p.network {
        a.push("--unshare-net".into());
    }
    for r in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/etc",
        "/opt",
        "/sys",
        "/run/systemd/resolve",
    ] {
        if let Ok(meta) = std::fs::symlink_metadata(r) {
            if meta.file_type().is_symlink()
                && let Ok(target) = std::fs::read_link(r)
            {
                a.extend([
                    "--symlink".into(),
                    target.to_string_lossy().into_owned(),
                    r.to_owned(),
                ]);
            } else if meta.is_dir() {
                a.extend(["--ro-bind".into(), r.to_owned(), r.to_owned()]);
            }
        }
    }
    a.extend([
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);
    for extra in &p.ro_extra {
        for allowed in allow_roots_excluding(extra, &p.deny_paths) {
            let p_str = s(&allowed);
            a.extend(["--ro-bind".into(), p_str.clone(), p_str]);
        }
    }
    let root_str = s(&p.root);
    a.extend(["--bind".into(), root_str.clone(), root_str]);
    if !p.home.starts_with(&p.root) {
        let home_str = s(&p.home);
        a.extend(["--bind".into(), home_str.clone(), home_str]);
    }
    if !p.tmp.starts_with(&p.root) {
        let tmp_str = s(&p.tmp);
        a.extend(["--bind".into(), tmp_str.clone(), tmp_str]);
    }
    a.extend(["--chdir".into(), s(&p.cwd), "--".into()]);
    a.extend(argv.iter().cloned());
    a
}

/// Whether the kernel supports Landlock at all.
#[must_use]
pub fn landlock_available() -> bool {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr};
    Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V1))
        .and_then(landlock::Ruleset::create)
        .is_ok()
}

/// Apply Landlock (filesystem allowlist; TCP denied unless `network`) and a seccomp deny-list
/// to the **current process**, then return so the caller can `exec` the target.
pub fn apply_landlock_and_seccomp(p: &LinuxPolicy) -> Result<LinuxStatus, String> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    };

    let abi = ABI::V4;
    let mut status = LinuxStatus::default();

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| e.to_string())?;
    if !p.network {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| e.to_string())?;
    }
    let mut created = ruleset.create().map_err(|e| e.to_string())?;

    let mut ro_roots: Vec<PathBuf> = Vec::new();
    for r in SYSTEM_RO.iter().map(PathBuf::from).chain(p.ro_extra.iter().cloned()) {
        ro_roots.extend(allow_roots_excluding(&r, &p.deny_paths));
    }
    for r in &ro_roots {
        if let Ok(fd) = PathFd::new(r) {
            let access = if r.is_dir() {
                AccessFs::from_read(abi)
            } else {
                AccessFs::Execute | AccessFs::ReadFile
            };
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| e.to_string())?;
        }
    }
    // /dev: read/write (null, tty, urandom).
    if let Ok(fd) = PathFd::new("/dev") {
        created = created
            .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
            .map_err(|e| e.to_string())?;
    }
    for rw in [&p.root, &p.home, &p.tmp] {
        if let Ok(fd) = PathFd::new(rw) {
            created = created
                .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
                .map_err(|e| e.to_string())?;
        }
    }
    let restricted = created.restrict_self().map_err(|e| e.to_string())?;
    match restricted.ruleset {
        RulesetStatus::FullyEnforced => status.fs_enforced = true,
        RulesetStatus::PartiallyEnforced => {
            status.fs_enforced = true;
            status.notes.push("landlock partially enforced (older kernel ABI)".into());
        }
        RulesetStatus::NotEnforced => {
            status.notes.push("landlock not enforced by this kernel".into());
        }
    }
    apply_seccomp(p.network).map_err(|e| format!("seccomp: {e}"))?;
    Ok(status)
}

fn apply_seccomp(network: bool) -> Result<(), String> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, apply_filter,
    };
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for sys in [
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_bpf,
        libc::SYS_kexec_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
    ] {
        rules.insert(sys, vec![]);
    }
    if !network {
        let mut conds = Vec::new();
        for af in [libc::AF_INET, libc::AF_INET6, libc::AF_PACKET] {
            let c = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, af as u64)
                .map_err(|e| e.to_string())?;
            conds.push(SeccompRule::new(vec![c]).map_err(|e| e.to_string())?);
        }
        rules.insert(libc::SYS_socket, conds);
    }
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e: seccompiler::BackendError| e.to_string())?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|e| e.to_string())?;
    let prog: BpfProgram = filter.try_into().map_err(|e: seccompiler::BackendError| e.to_string())?;
    apply_filter(&prog).map_err(|e| e.to_string())
}

/// `fanotify`-based undeclared-read audit: reports files under the watch directories that were
/// opened or read while it ran. Needs `CAP_SYS_ADMIN`.
pub struct FanotifyAudit {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<Vec<PathBuf>>>,
}

impl FanotifyAudit {
    /// Start watching the mounts that contain `watch`.
    pub fn start(watch: &[PathBuf]) -> Result<Self, String> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: plain syscall.
        let fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLOEXEC | libc::FAN_CLASS_NOTIF | libc::FAN_NONBLOCK,
                libc::O_RDONLY as u32 | libc::O_LARGEFILE as u32,
            )
        };
        if fd < 0 {
            return Err(format!("fanotify_init: {} (needs CAP_SYS_ADMIN)", std::io::Error::last_os_error()));
        }
        for w in watch {
            let c = CString::new(w.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
            // SAFETY: `c` is a valid NUL-terminated path for the call.
            let rc = unsafe {
                libc::fanotify_mark(
                    fd,
                    libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                    libc::FAN_OPEN | libc::FAN_ACCESS,
                    libc::AT_FDCWD,
                    c.as_ptr(),
                )
            };
            if rc != 0 {
                let e = std::io::Error::last_os_error();
                // SAFETY: fd is valid and owned here.
                unsafe { libc::close(fd) };
                return Err(format!("fanotify_mark({}): {e}", w.display()));
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let watch = watch.to_vec();
        let join = std::thread::spawn(move || {
            let mut seen: Vec<PathBuf> = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let stopping = stop2.load(Ordering::Relaxed);
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: valid pollfd, count 1.
                let n = unsafe { libc::poll(&mut pfd, 1, 20) };
                if n > 0 {
                    // SAFETY: buffer is valid for `len` bytes.
                    let len = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if len > 0 {
                        parse_events(&buf[..len as usize], &watch, &mut seen);
                    }
                } else if stopping {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            // SAFETY: fd is valid and owned by this thread.
            unsafe { libc::close(fd) };
            seen.sort();
            seen.dedup();
            seen
        });
        Ok(Self {
            stop,
            join: Some(join),
        })
    }

    /// Stop and return the files that were read.
    #[must_use]
    pub fn finish(mut self) -> Vec<PathBuf> {
        self.stop.store(true, Ordering::Relaxed);
        self.join.take().map(|j| j.join().unwrap_or_default()).unwrap_or_default()
    }
}

fn parse_events(buf: &[u8], watch: &[PathBuf], seen: &mut Vec<PathBuf>) {
    let hdr = std::mem::size_of::<libc::fanotify_event_metadata>();
    let mut off = 0usize;
    while off + hdr <= buf.len() {
        // SAFETY: bounds checked above; the kernel writes properly aligned event records and we
        // copy with an unaligned read.
        let ev: libc::fanotify_event_metadata =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
        if (ev.event_len as usize) < hdr {
            break;
        }
        if ev.fd >= 0 {
            if let Ok(p) = std::fs::read_link(format!("/proc/self/fd/{}", ev.fd))
                && watch.iter().any(|w| p.starts_with(w))
                && p.is_file()
            {
                seen.push(p);
            }
            // SAFETY: the kernel handed us this descriptor; we own it.
            unsafe { libc::close(ev.fd) };
        }
        off += ev.event_len as usize;
    }
}
