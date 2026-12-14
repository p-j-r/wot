//! Linux half of the sandbox: `bwrap` argument construction, Landlock + seccomp self-restriction,
//! and the `fanotify` undeclared-read audit. Self-contained (std + `libc` + `landlock` +
//! `seccompiler`) so it can be type-checked in isolation.

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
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

/// Optional host-managed descriptors and empty directory used when invoking `bwrap`.
#[derive(Debug, Clone, Copy, Default)]
pub struct BwrapOptions<'a> {
    /// Empty read-only host directory to bind over denied directories inside mounted roots.
    pub empty_ro_dir: Option<&'a Path>,
    /// Readable file descriptor holding compiled seccomp BPF instructions (`--seccomp <fd>`).
    pub seccomp_fd: Option<RawFd>,
    /// Writable pipe descriptor receiving bwrap's child JSON metadata (`--info-fd <fd>`).
    pub info_fd: Option<RawFd>,
}

/// What the Landlock/seccomp setup achieved.
#[derive(Debug, Clone, Default)]
pub struct LinuxStatus {
    /// Filesystem restrictions are active in the kernel.
    pub fs_enforced: bool,
    /// Seccomp filter was installed cleanly.
    pub seccomp_enforced: bool,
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

fn expand_denies(denies: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(denies.len() * 2);
    for d in denies {
        out.push(d.clone());
        if let Ok(canon) = std::fs::canonicalize(d)
            && canon != *d
        {
            out.push(canon);
        }
    }
    out
}

fn under_any_deny(p: &Path, denies: &[PathBuf]) -> bool {
    if denies.iter().any(|d| p.starts_with(d)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(p) {
        return denies.iter().any(|d| canon.starts_with(d));
    }
    false
}

fn contains_any_deny(p: &Path, denies: &[PathBuf]) -> bool {
    if denies.iter().any(|d| d.starts_with(p)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(p) {
        return denies.iter().any(|d| d.starts_with(&canon));
    }
    false
}

/// Landlock cannot carve exceptions below an allowed hierarchy, so an allowed root that contains
/// a denied path is replaced by its allowed children (recursively), resolving symlinks so neither
/// symlinked system directories (`/bin`, `/lib`, `/etc`) nor symlinks to denied targets bypass
/// exclusions.
#[must_use]
pub fn allow_roots_excluding(root: &Path, denies: &[PathBuf]) -> Vec<PathBuf> {
    let expanded = expand_denies(denies);
    allow_roots_excluding_inner(root, &expanded)
}

fn allow_roots_excluding_inner(root: &Path, denies: &[PathBuf]) -> Vec<PathBuf> {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return Vec::new();
    };
    let resolved = if meta.file_type().is_symlink() {
        let Ok(canon) = std::fs::canonicalize(root) else {
            return Vec::new();
        };
        canon
    } else {
        root.to_path_buf()
    };
    if !resolved.exists() || under_any_deny(&resolved, denies) {
        return Vec::new();
    }
    if !contains_any_deny(&resolved, denies) {
        return vec![resolved];
    }
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&resolved) {
        for e in rd.flatten() {
            let child = e.path();
            if under_any_deny(&child, denies) {
                continue;
            }
            let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            let eff = if child_meta.file_type().is_symlink() {
                let Ok(canon) = std::fs::canonicalize(&child) else {
                    continue;
                };
                if under_any_deny(&canon, denies) {
                    continue;
                }
                canon
            } else {
                child
            };
            if contains_any_deny(&eff, denies) {
                if eff.is_dir() {
                    out.extend(allow_roots_excluding_inner(&eff, denies));
                }
            } else {
                out.push(eff);
            }
        }
    }
    out
}

/// Arguments for `bwrap` (everything before the target command is included, ending with `--`).
#[must_use]
pub fn bwrap_args(p: &LinuxPolicy, argv: &[String]) -> Vec<String> {
    bwrap_args_with_options(p, argv, BwrapOptions::default())
}

/// Arguments for `bwrap` with over-mounted deny targets inside mounted roots, plus optional
/// `--seccomp` and `--info-fd` descriptors.
#[must_use]
pub fn bwrap_args_with_options(
    p: &LinuxPolicy,
    argv: &[String],
    opts: BwrapOptions<'_>,
) -> Vec<String> {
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
    let mut mounted_roots: Vec<PathBuf> = Vec::new();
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
                mounted_roots.push(PathBuf::from(r));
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
            mounted_roots.push(allowed);
        }
    }
    let root_str = s(&p.root);
    a.extend(["--bind".into(), root_str.clone(), root_str]);
    mounted_roots.push(p.root.clone());
    if !p.home.starts_with(&p.root) {
        let home_str = s(&p.home);
        a.extend(["--bind".into(), home_str.clone(), home_str]);
        mounted_roots.push(p.home.clone());
    }
    if !p.tmp.starts_with(&p.root) {
        let tmp_str = s(&p.tmp);
        a.extend(["--bind".into(), tmp_str.clone(), tmp_str]);
        mounted_roots.push(p.tmp.clone());
    }

    // Over-mount every `deny_paths` target that falls inside a mounted root so `/etc/wot-node`,
    // key files, and control sockets cannot leak through mounted `/etc`, `/opt`, or `ro_extra`.
    let mut deny_targets = expand_denies(&p.deny_paths);
    deny_targets.sort_by(|lhs, rhs| {
        lhs.components()
            .count()
            .cmp(&rhs.components().count())
            .then_with(|| lhs.cmp(rhs))
    });
    deny_targets.dedup();
    let mut hidden_dirs: Vec<PathBuf> = Vec::new();
    for target in deny_targets {
        if !mounted_roots.iter().any(|m| target.starts_with(m)) {
            continue;
        }
        if hidden_dirs.iter().any(|d| target.starts_with(d)) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&target) else {
            continue;
        };
        let t_str = s(&target);
        if meta.is_dir() {
            if let Some(empty) = opts.empty_ro_dir {
                a.extend(["--ro-bind".into(), s(empty), t_str]);
            } else {
                a.extend(["--tmpfs".into(), t_str.clone(), "--remount-ro".into(), t_str]);
            }
            hidden_dirs.push(target);
        } else {
            a.extend(["--ro-bind".into(), "/dev/null".into(), t_str]);
        }
    }

    if let Some(fd) = opts.seccomp_fd {
        a.extend(["--seccomp".into(), fd.to_string()]);
    }
    if let Some(fd) = opts.info_fd {
        a.extend(["--info-fd".into(), fd.to_string()]);
    }
    a.extend(["--chdir".into(), s(&p.cwd), "--".into()]);
    a.extend(argv.iter().cloned());
    a
}

/// Whether the kernel supports Landlock at all.
#[must_use]
pub fn landlock_available() -> bool {
    use landlock::{ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr};
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .and_then(landlock::Ruleset::create)
        .is_ok()
}

/// Apply Landlock (filesystem allowlist; network denied unless `network`) and a seccomp deny-list
/// to the **current process**, then return so the caller can `exec` the target.
pub fn apply_landlock_and_seccomp(p: &LinuxPolicy) -> Result<LinuxStatus, String> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    };

    let abi = ABI::V10;
    let mut status = LinuxStatus::default();

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| e.to_string())?;
    if !p.network {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| e.to_string())?
            .scope(Scope::AbstractUnixSocket | Scope::Signal)
            .map_err(|e| e.to_string())?;
    }
    let mut created = ruleset
        .create()
        .map_err(|e| e.to_string())?
        .set_compatibility(CompatLevel::BestEffort);

    let mut ro_roots: Vec<PathBuf> = Vec::new();
    for r in SYSTEM_RO.iter().map(PathBuf::from).chain(p.ro_extra.iter().cloned()) {
        ro_roots.extend(allow_roots_excluding(&r, &p.deny_paths));
    }
    ro_roots.sort();
    ro_roots.dedup();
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
    // Never grant writable `/dev`: only permit directory listing on `/dev`, read/write on
    // inert character devices, and read-only on entropy devices.
    if let Ok(fd) = PathFd::new("/dev") {
        created = created
            .add_rule(PathBeneath::new(fd, AccessFs::ReadDir))
            .map_err(|e| e.to_string())?;
    }
    for rw_dev in ["/dev/null", "/dev/zero", "/dev/full", "/dev/tty"] {
        if let Ok(fd) = PathFd::new(rw_dev) {
            created = created
                .add_rule(PathBeneath::new(
                    fd,
                    AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate,
                ))
                .map_err(|e| e.to_string())?;
        }
    }
    for ro_dev in ["/dev/urandom", "/dev/random"] {
        if let Ok(fd) = PathFd::new(ro_dev) {
            created = created
                .add_rule(PathBeneath::new(fd, AccessFs::ReadFile))
                .map_err(|e| e.to_string())?;
        }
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
    status.seccomp_enforced = true;
    Ok(status)
}

/// Compile the seccomp-BPF filter program shared by Landlock and `bwrap --seccomp`.
pub fn compile_seccomp_bpf(network: bool) -> Result<seccompiler::BpfProgram, String> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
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
    let mut sock_conds = Vec::new();
    // Never allow `AF_VSOCK` inside sandboxes (even during `dep_fetch`).
    let af_vsock = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_VSOCK as u64,
    )
    .map_err(|e| e.to_string())?;
    sock_conds.push(SeccompRule::new(vec![af_vsock]).map_err(|e| e.to_string())?);
    if !network {
        for af in [
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_PACKET,
            libc::AF_UNIX,
        ] {
            let c = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, af as u64)
                .map_err(|e| e.to_string())?;
            sock_conds.push(SeccompRule::new(vec![c]).map_err(|e| e.to_string())?);
        }
    }
    rules.insert(libc::SYS_socket, sock_conds);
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
    let prog: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| e.to_string())?;
    Ok(prog)
}

/// Write compiled seccomp-BPF instructions into an inheritable (non-CLOEXEC) descriptor suitable
/// for `bwrap --seccomp <fd>`.
pub fn open_seccomp_bpf_fd(network: bool) -> Result<OwnedFd, String> {
    let prog = compile_seccomp_bpf(network)?;
    let mut bytes = Vec::with_capacity(prog.len() * std::mem::size_of::<seccompiler::sock_filter>());
    for insn in &prog {
        bytes.extend_from_slice(&insn.code.to_ne_bytes());
        bytes.push(insn.jt);
        bytes.push(insn.jf);
        bytes.extend_from_slice(&insn.k.to_ne_bytes());
    }
    // SAFETY: `memfd_create` takes a static C string and `0` flags (no `MFD_CLOEXEC` so `bwrap`
    // inherits it across `exec`). Fall back to an anonymous pipe for small filters.
    let raw_fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"wot-seccomp".as_ptr(), 0u32) };
    if raw_fd >= 0 {
        // SAFETY: `raw_fd` was just returned as a valid owned file descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };
        let mut written = 0usize;
        while written < bytes.len() {
            // SAFETY: writes within `bytes[written..]`.
            let n = unsafe {
                libc::write(
                    owned.as_raw_fd(),
                    bytes[written..].as_ptr().cast(),
                    bytes.len() - written,
                )
            };
            if n < 0 {
                return Err(format!("seccomp memfd write: {}", std::io::Error::last_os_error()));
            }
            written += n as usize;
        }
        // SAFETY: resets file offset to 0 before `bwrap --seccomp` reads from it.
        if unsafe { libc::lseek(owned.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
            return Err(format!("seccomp memfd lseek: {}", std::io::Error::last_os_error()));
        }
        return Ok(owned);
    }

    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-int array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("seccomp pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: both descriptors come from `pipe`.
    let rfd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: writes within `bytes[written..]`.
        let n = unsafe {
            libc::write(
                wfd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if n < 0 {
            return Err(format!("seccomp pipe write: {}", std::io::Error::last_os_error()));
        }
        written += n as usize;
    }
    drop(wfd);
    // SAFETY: clear FD_CLOEXEC so `bwrap` inherits `rfd`.
    if unsafe { libc::fcntl(rfd.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
        return Err(format!("seccomp fcntl: {}", std::io::Error::last_os_error()));
    }
    Ok(rfd)
}

fn apply_seccomp(network: bool) -> Result<(), String> {
    let prog = compile_seccomp_bpf(network)?;
    seccompiler::apply_filter(&prog).map_err(|e| e.to_string())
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
