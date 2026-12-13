//! Workspace quota monitor (§8.2 "Limits").
//!
//! * `agent_managed` workspaces: `4 GiB` soft limit (warn) and `16 GiB` hard limit, polled
//!   every `1,000 ms`; at the hard limit new writes fail with `ENOSPC` and the workspace's
//!   process groups are killed (`killpg`).
//! * `user_workstation` workspaces: **never** hard-limited — only soft warnings and reports
//!   (a `16 GiB` kill would stop a user's build, §16).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::{CacheMountError, Result, WorkspaceMode};

/// `4 GiB` soft limit.
pub const DEFAULT_SOFT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// `16 GiB` hard limit (agents only).
pub const DEFAULT_HARD_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// `1,000 ms` poll interval (replaces the storage plan's `30 s` sampling, §14.3).
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1000;

/// How bytes are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageMeasure {
    /// Allocated disk blocks (`st_blocks * 512`) on Unix, file length elsewhere.
    #[default]
    Allocated,
    /// Apparent file length (counts sparse holes).
    Apparent,
}

/// Quota thresholds and poll interval (`workspace_soft_bytes`, `workspace_hard_bytes`,
/// `quota_poll_ms` in `config/node.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaConfig {
    /// Soft limit in bytes.
    pub soft_bytes: u64,
    /// Hard limit in bytes (agents only).
    pub hard_bytes: u64,
    /// Poll interval.
    pub poll_interval: Duration,
    /// Byte counting method.
    pub measure: UsageMeasure,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            soft_bytes: DEFAULT_SOFT_BYTES,
            hard_bytes: DEFAULT_HARD_BYTES,
            poll_interval: Duration::from_millis(DEFAULT_POLL_INTERVAL_MS),
            measure: UsageMeasure::Allocated,
        }
    }
}

/// What the host must do when the hard limit is hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaAction {
    /// Fail further writes with `ENOSPC`.
    Enospc,
    /// `killpg` the workspace's process groups.
    KillProcessGroup,
}

/// Result of comparing usage with the limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaVerdict {
    /// Under the soft limit.
    Ok,
    /// Over the soft limit: warn and report only.
    SoftExceeded,
    /// Over the hard limit (agent workspaces only): `ENOSPC` + `killpg`.
    HardExceeded(Vec<QuotaAction>),
}

/// One poll result for a workspace (`workspace_usage` payload, §14.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaReport {
    /// Workspace id.
    pub ws_id: String,
    /// Workspace mode.
    pub mode: WorkspaceMode,
    /// Overlay (upper) bytes.
    pub overlay_bytes: u64,
    /// `scratch/` bytes.
    pub scratch_bytes: u64,
    /// `overlay + scratch`.
    pub used_bytes: u64,
    /// `used >= soft` (the `soft_exceeded` flag).
    pub soft_exceeded: bool,
    /// Verdict.
    pub verdict: QuotaVerdict,
}

/// Total bytes below `dir` without following symlinks.
#[must_use]
pub fn dir_usage_bytes(dir: &Path, measure: UsageMeasure) -> u64 {
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
        if !meta.is_file() {
            continue;
        }
        total = total.saturating_add(match measure {
            UsageMeasure::Apparent => meta.len(),
            UsageMeasure::Allocated => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    meta.blocks().saturating_mul(512)
                }
                #[cfg(not(unix))]
                {
                    meta.len()
                }
            }
        });
    }
    total
}

/// `killpg(pgid, SIGKILL)`.
pub fn kill_process_group(pgid: i32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if pgid <= 1 {
            return Err(std::io::Error::other("refusing to kill pgid <= 1"));
        }
        // SAFETY: plain syscall with integer arguments.
        let rc = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        Err(std::io::Error::other("killpg is not available on this platform"))
    }
}

#[derive(Debug)]
struct Tracked {
    mode: WorkspaceMode,
    overlay_dir: PathBuf,
    scratch_dir: Option<PathBuf>,
    pgids: Vec<i32>,
    hard_tripped: bool,
    last_used: u64,
}

/// Tracks workspaces and enforces the quota policy.
#[derive(Debug)]
pub struct QuotaMonitor {
    cfg: QuotaConfig,
    tracked: Mutex<HashMap<String, Tracked>>,
}

impl QuotaMonitor {
    /// New monitor.
    #[must_use]
    pub fn new(cfg: QuotaConfig) -> Self {
        Self {
            cfg,
            tracked: Mutex::new(HashMap::new()),
        }
    }

    /// The thresholds in force.
    #[must_use]
    pub fn config(&self) -> QuotaConfig {
        self.cfg
    }

    /// Pure policy: what does `used` bytes mean for a workspace of `mode`?
    ///
    /// `UserWorkstation` can reach `SoftExceeded` but **never** `HardExceeded` (§8.2).
    #[must_use]
    pub fn evaluate(&self, mode: WorkspaceMode, used: u64) -> QuotaVerdict {
        match mode {
            WorkspaceMode::AgentManaged if used >= self.cfg.hard_bytes => {
                QuotaVerdict::HardExceeded(vec![QuotaAction::Enospc, QuotaAction::KillProcessGroup])
            }
            _ if used >= self.cfg.soft_bytes => QuotaVerdict::SoftExceeded,
            _ => QuotaVerdict::Ok,
        }
    }

    /// Start tracking a workspace.
    pub fn register(
        &self,
        ws_id: &str,
        mode: WorkspaceMode,
        overlay_dir: impl Into<PathBuf>,
        scratch_dir: Option<PathBuf>,
    ) {
        self.tracked.lock().expect("quota lock").insert(
            ws_id.to_owned(),
            Tracked {
                mode,
                overlay_dir: overlay_dir.into(),
                scratch_dir,
                pgids: Vec::new(),
                hard_tripped: false,
                last_used: 0,
            },
        );
    }

    /// Stop tracking a workspace.
    pub fn unregister(&self, ws_id: &str) {
        self.tracked.lock().expect("quota lock").remove(ws_id);
    }

    /// Associate a running process group with `ws_id` (killed on a hard breach).
    pub fn attach_process_group(&self, ws_id: &str, pgid: i32) {
        if let Some(t) = self.tracked.lock().expect("quota lock").get_mut(ws_id)
            && !t.pgids.contains(&pgid)
        {
            t.pgids.push(pgid);
        }
    }

    /// Record externally measured usage and evaluate it (no disk walk).
    pub fn check_with_usage(
        &self,
        ws_id: &str,
        overlay_bytes: u64,
        scratch_bytes: u64,
    ) -> Result<QuotaReport> {
        let mut g = self.tracked.lock().expect("quota lock");
        let t = g
            .get_mut(ws_id)
            .ok_or_else(|| CacheMountError::State(format!("workspace {ws_id} not tracked")))?;
        let used = overlay_bytes.saturating_add(scratch_bytes);
        let verdict = self.evaluate(t.mode, used);
        t.last_used = used;
        t.hard_tripped = matches!(verdict, QuotaVerdict::HardExceeded(_));
        Ok(QuotaReport {
            ws_id: ws_id.to_owned(),
            mode: t.mode,
            overlay_bytes,
            scratch_bytes,
            used_bytes: used,
            soft_exceeded: used >= self.cfg.soft_bytes,
            verdict,
        })
    }

    /// Measure the workspace's directories and evaluate.
    pub fn poll_once(&self, ws_id: &str) -> Result<QuotaReport> {
        let (overlay, scratch) = {
            let g = self.tracked.lock().expect("quota lock");
            let t = g
                .get(ws_id)
                .ok_or_else(|| CacheMountError::State(format!("workspace {ws_id} not tracked")))?;
            (t.overlay_dir.clone(), t.scratch_dir.clone())
        };
        let o = dir_usage_bytes(&overlay, self.cfg.measure);
        let s = scratch.map_or(0, |d| dir_usage_bytes(&d, self.cfg.measure));
        self.check_with_usage(ws_id, o, s)
    }

    /// Poll every tracked workspace; for hard breaches call `kill(pgid)` for each attached
    /// process group. Returns every report.
    pub fn poll_all(&self, kill: &dyn Fn(i32)) -> Vec<QuotaReport> {
        let ids: Vec<String> = self
            .tracked
            .lock()
            .expect("quota lock")
            .keys()
            .cloned()
            .collect();
        let mut out = Vec::new();
        for id in ids {
            let Ok(report) = self.poll_once(&id) else { continue };
            if matches!(report.verdict, QuotaVerdict::HardExceeded(_)) {
                let pgids = self
                    .tracked
                    .lock()
                    .expect("quota lock")
                    .get(&id)
                    .map(|t| t.pgids.clone())
                    .unwrap_or_default();
                for pg in pgids {
                    kill(pg);
                }
            }
            out.push(report);
        }
        out
    }

    /// Gate a write of `incoming` bytes: agents over the hard limit get `ENOSPC`;
    /// user workstations always pass.
    pub fn enforce_write(&self, ws_id: &str, incoming: u64) -> Result<()> {
        let g = self.tracked.lock().expect("quota lock");
        let t = g
            .get(ws_id)
            .ok_or_else(|| CacheMountError::State(format!("workspace {ws_id} not tracked")))?;
        if t.mode == WorkspaceMode::UserWorkstation {
            return Ok(());
        }
        let projected = t.last_used.saturating_add(incoming);
        if t.hard_tripped || projected >= self.cfg.hard_bytes {
            return Err(CacheMountError::Enospc {
                ws_id: ws_id.to_owned(),
                used: projected,
                hard: self.cfg.hard_bytes,
            });
        }
        Ok(())
    }

    /// Spawn the background poller (`quota_poll_ms`). Hard breaches `killpg` the attached
    /// process groups and invoke `on_report` for every report. Stops when the handle drops.
    #[must_use]
    pub fn spawn_poller(
        self: &Arc<Self>,
        on_report: impl Fn(&QuotaReport) + Send + 'static,
    ) -> PollerHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let me = Arc::clone(self);
        let interval = self.cfg.poll_interval;
        let join = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                for r in me.poll_all(&|pg| {
                    let _ = kill_process_group(pg);
                }) {
                    on_report(&r);
                }
                // Sleep in short slices so `stop` is honoured promptly.
                let mut slept = Duration::ZERO;
                while slept < interval && !stop2.load(Ordering::Relaxed) {
                    let step = Duration::from_millis(10).min(interval - slept);
                    std::thread::sleep(step);
                    slept += step;
                }
            }
        });
        PollerHandle {
            stop,
            join: Some(join),
        }
    }
}

/// Handle to the background poller; dropping it stops the thread.
#[derive(Debug)]
pub struct PollerHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl PollerHandle {
    /// Stop and join the poller.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for PollerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn defaults_match_the_plan() {
        let c = QuotaConfig::default();
        assert_eq!(c.soft_bytes, 4 * GIB);
        assert_eq!(c.hard_bytes, 16 * GIB);
        assert_eq!(c.poll_interval, Duration::from_millis(1000));
    }

    #[test]
    fn hard_limit_applies_to_agents_only() {
        let m = QuotaMonitor::new(QuotaConfig::default());
        assert_eq!(m.evaluate(WorkspaceMode::AgentManaged, GIB), QuotaVerdict::Ok);
        assert_eq!(
            m.evaluate(WorkspaceMode::AgentManaged, 5 * GIB),
            QuotaVerdict::SoftExceeded
        );
        assert_eq!(
            m.evaluate(WorkspaceMode::AgentManaged, 16 * GIB),
            QuotaVerdict::HardExceeded(vec![QuotaAction::Enospc, QuotaAction::KillProcessGroup])
        );
        // user_workstation: no 16 GiB hard kill, however large.
        assert_eq!(
            m.evaluate(WorkspaceMode::UserWorkstation, 5 * GIB),
            QuotaVerdict::SoftExceeded
        );
        for big in [16 * GIB, 64 * GIB, u64::MAX] {
            assert_eq!(
                m.evaluate(WorkspaceMode::UserWorkstation, big),
                QuotaVerdict::SoftExceeded,
                "user workstations never get HardExceeded"
            );
        }
    }

    #[test]
    fn enospc_for_agent_but_not_for_user_workstation() {
        let m = QuotaMonitor::new(QuotaConfig::default());
        m.register("agent", WorkspaceMode::AgentManaged, "/nonexistent-a", None);
        m.register("user", WorkspaceMode::UserWorkstation, "/nonexistent-u", None);
        let a = m.check_with_usage("agent", 17 * GIB, 0).unwrap();
        let u = m.check_with_usage("user", 17 * GIB, 0).unwrap();
        assert!(matches!(a.verdict, QuotaVerdict::HardExceeded(_)));
        assert!(matches!(u.verdict, QuotaVerdict::SoftExceeded));
        assert!(u.soft_exceeded);
        assert!(matches!(
            m.enforce_write("agent", 1),
            Err(CacheMountError::Enospc { .. })
        ));
        assert!(m.enforce_write("user", 1 << 40).is_ok());
        // below the limit an agent can still write
        m.check_with_usage("agent", GIB, 0).unwrap();
        assert!(m.enforce_write("agent", 1024).is_ok());
        assert!(m.enforce_write("agent", 16 * GIB).is_err(), "projected breach");
    }

    #[cfg(unix)]
    #[test]
    fn real_17gib_sparse_workspace_kills_agent_process_group_but_not_user() {
        use std::fs::File;
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        let td = tempfile::tempdir().unwrap();
        let agent_dir = td.path().join("agent_upper");
        let user_dir = td.path().join("user_ws");
        std::fs::create_dir_all(&agent_dir).unwrap();
        std::fs::create_dir_all(&user_dir).unwrap();
        // sparse 17 GiB files (apparent size); no real disk is consumed.
        File::create(agent_dir.join("huge.bin")).unwrap().set_len(17 * GIB).unwrap();
        File::create(user_dir.join("huge.bin")).unwrap().set_len(17 * GIB).unwrap();

        let cfg = QuotaConfig {
            poll_interval: Duration::from_millis(20),
            measure: UsageMeasure::Apparent,
            ..QuotaConfig::default()
        };
        let m = Arc::new(QuotaMonitor::new(cfg));
        m.register("a", WorkspaceMode::AgentManaged, &agent_dir, None);
        m.register("u", WorkspaceMode::UserWorkstation, &user_dir, None);

        let mut agent_proc = Command::new("sleep").arg("60").process_group(0).spawn().unwrap();
        let mut user_proc = Command::new("sleep").arg("60").process_group(0).spawn().unwrap();
        m.attach_process_group("a", agent_proc.id() as i32);
        m.attach_process_group("u", user_proc.id() as i32);

        let reports = Arc::new(Mutex::new(Vec::<QuotaReport>::new()));
        let r2 = Arc::clone(&reports);
        let h = m.spawn_poller(move |r| r2.lock().unwrap().push(r.clone()));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let agent_status = loop {
            if let Some(st) = agent_proc.try_wait().unwrap() {
                break st;
            }
            assert!(std::time::Instant::now() < deadline, "agent was not killed");
            std::thread::sleep(Duration::from_millis(10));
        };
        h.stop();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(agent_status.signal(), Some(libc::SIGKILL), "agent got killpg SIGKILL");
        assert!(
            user_proc.try_wait().unwrap().is_none(),
            "user_workstation process must survive 17 GiB (no 16 GiB hard kill)"
        );
        user_proc.kill().unwrap();
        user_proc.wait().unwrap();
        let reps = reports.lock().unwrap();
        assert!(reps.iter().any(|r| r.ws_id == "u" && r.verdict == QuotaVerdict::SoftExceeded));
        assert!(reps.iter().all(|r| !(r.ws_id == "u" && matches!(r.verdict, QuotaVerdict::HardExceeded(_)))));
        assert!(reps.iter().any(|r| r.ws_id == "a" && matches!(r.verdict, QuotaVerdict::HardExceeded(_))));
    }

    #[test]
    fn usage_counts_overlay_and_scratch_and_skips_symlinks() {
        let td = tempfile::tempdir().unwrap();
        let o = td.path().join("o");
        let s = td.path().join("s");
        std::fs::create_dir_all(&o).unwrap();
        std::fs::create_dir_all(&s).unwrap();
        std::fs::write(o.join("a"), vec![0u8; 1000]).unwrap();
        std::fs::write(s.join("b"), vec![0u8; 500]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&s, o.join("link")).unwrap();
        let cfg = QuotaConfig {
            measure: UsageMeasure::Apparent,
            ..QuotaConfig::default()
        };
        let m = QuotaMonitor::new(cfg);
        m.register("w", WorkspaceMode::AgentManaged, &o, Some(s));
        let r = m.poll_once("w").unwrap();
        assert_eq!(r.overlay_bytes, 1000);
        assert_eq!(r.scratch_bytes, 500);
        assert_eq!(r.used_bytes, 1500);
        assert_eq!(r.verdict, QuotaVerdict::Ok);
    }
}
