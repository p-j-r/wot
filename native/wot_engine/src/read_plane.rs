//! Concurrent `--read-sock` local IPC listener for `wot-engine` (dual read plane).
//!
//! Serves read-only frames (`read`, `list`, `stat`, `show`, `diff`, `log`, `blame`, `merge_base`,
//! `search`, `symbols`, `status`, `findings`, `comments`, `radar`, `resolve_prefix`,
//! `export_name_list`, `get_obj_*`, `batch_read`, and chunked `stream_blob`) over a Unix domain
//! socket (`0600`) or Windows Named Pipe while rejecting all mutating operations fail-closed with
//! `grant_denied`.

use std::collections::VecDeque;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use interprocess::local_socket::traits::ListenerExt as _;
#[cfg(unix)]
use interprocess::local_socket::{GenericFilePath, ListenerOptions, ToFsName};
#[cfg(windows)]
use interprocess::local_socket::{GenericNamespaced, ListenerOptions, ToNsName};

use crate::dispatch::{EngineDispatcher, run_frame_loop_with, write_read_plane_overload};

/// Minimum worker thread count in the `--read-sock` pool.
pub const MIN_READ_PLANE_WORKERS: usize = 4;
/// Maximum worker thread count in the `--read-sock` pool.
pub const MAX_READ_PLANE_WORKERS: usize = 32;
/// Default bounded pending-connection queue depth before overload shedding.
pub const DEFAULT_READ_PLANE_QUEUE_CAP: usize = 128;
/// Default maximum wait on a saturated queue before emitting an overload error frame.
pub const DEFAULT_READ_PLANE_ENQUEUE_TIMEOUT: Duration = Duration::from_millis(50);

/// Concurrency bounds for the `--read-sock` worker pool.
#[derive(Debug, Clone, Copy)]
pub struct ReadPlaneConfig {
    pub worker_threads: usize,
    pub queue_capacity: usize,
    pub enqueue_timeout: Duration,
}

impl Default for ReadPlaneConfig {
    fn default() -> Self {
        let workers = thread::available_parallelism().map_or(MIN_READ_PLANE_WORKERS, |n| {
            n.get()
                .clamp(MIN_READ_PLANE_WORKERS, MAX_READ_PLANE_WORKERS)
        });
        Self {
            worker_threads: workers,
            queue_capacity: DEFAULT_READ_PLANE_QUEUE_CAP,
            enqueue_timeout: DEFAULT_READ_PLANE_ENQUEUE_TIMEOUT,
        }
    }
}

struct BoundedConnQueue {
    state: Mutex<QueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    capacity: usize,
}

struct QueueState {
    conns: VecDeque<interprocess::local_socket::Stream>,
    closed: bool,
}

impl BoundedConnQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                conns: VecDeque::with_capacity(capacity.max(1)),
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    fn enqueue(
        &self,
        stream: interprocess::local_socket::Stream,
        timeout: Duration,
    ) -> Result<(), interprocess::local_socket::Stream> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return Err(stream);
        }
        if guard.conns.len() >= self.capacity {
            if timeout.is_zero() {
                return Err(stream);
            }
            let deadline = Instant::now() + timeout;
            while !guard.closed && guard.conns.len() >= self.capacity {
                let now = Instant::now();
                if now >= deadline {
                    return Err(stream);
                }
                let rem = deadline.saturating_duration_since(now);
                let (next_guard, wait_res) = self
                    .not_full
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next_guard;
                if wait_res.timed_out() && guard.conns.len() >= self.capacity {
                    return Err(stream);
                }
            }
            if guard.closed {
                return Err(stream);
            }
        }
        guard.conns.push_back(stream);
        drop(guard);
        self.not_empty.notify_one();
        Ok(())
    }

    fn dequeue(&self) -> Option<interprocess::local_socket::Stream> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(stream) = guard.conns.pop_front() {
                drop(guard);
                self.not_full.notify_one();
                return Some(stream);
            }
            if guard.closed {
                return None;
            }
            guard = self
                .not_empty
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.closed = true;
        drop(guard);
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

/// Guard handle for the active `--read-sock` listener and fixed worker pool.
pub struct ReadPlaneHandle {
    /// Socket file to unlink on drop. Windows named pipes have no file to clean up.
    #[cfg(unix)]
    sock_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    queue: Arc<BoundedConnQueue>,
}

impl Drop for ReadPlaneHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.queue.close();
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

#[cfg(unix)]
fn bind_listener(path: &Path) -> io::Result<interprocess::local_socket::Listener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(path);
    let name = path.to_fs_name::<GenericFilePath>()?;
    let listener = ListenerOptions::new().name(name).create_sync()?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(windows)]
fn bind_listener(path: &Path) -> io::Result<interprocess::local_socket::Listener> {
    let raw = path.to_string_lossy();
    let pipe_name = raw.strip_prefix(r"\\.\pipe\").unwrap_or(&raw);
    let name = pipe_name.to_ns_name::<GenericNamespaced>()?;
    ListenerOptions::new().name(name).create_sync()
}

/// Bind `--read-sock` and spawn the bounded worker pool + accept loop sharing `disp`.
pub fn spawn_read_plane(
    sock_path: PathBuf,
    disp: Arc<EngineDispatcher>,
) -> io::Result<ReadPlaneHandle> {
    spawn_read_plane_with_config(sock_path, disp, ReadPlaneConfig::default())
}

/// Bind `--read-sock` with explicit [`ReadPlaneConfig`] worker and queue bounds.
pub fn spawn_read_plane_with_config(
    sock_path: PathBuf,
    disp: Arc<EngineDispatcher>,
    config: ReadPlaneConfig,
) -> io::Result<ReadPlaneHandle> {
    let listener = bind_listener(&sock_path)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_count = config.worker_threads.clamp(1, MAX_READ_PLANE_WORKERS);
    let queue = Arc::new(BoundedConnQueue::new(config.queue_capacity.max(1)));
    let enqueue_timeout = config.enqueue_timeout;

    for idx in 0..worker_count {
        let q = Arc::clone(&queue);
        let d = Arc::clone(&disp);
        thread::Builder::new()
            .name(format!("wot-engine-read-worker-{idx}"))
            .spawn(move || {
                while let Some(stream) = q.dequeue() {
                    let mut reader = BufReader::new(&stream);
                    let mut writer = BufWriter::new(&stream);
                    let _ = run_frame_loop_with(&mut reader, &mut writer, false, |f, _payload| {
                        d.handle_read_only_frame(f)
                    });
                }
            })?;
    }

    let shutdown_loop = Arc::clone(&shutdown);
    let accept_queue = Arc::clone(&queue);
    #[cfg(unix)]
    let cleanup_path = sock_path.clone();

    thread::Builder::new()
        .name("wot-engine-read-accept".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_loop.load(Ordering::Acquire) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        if let Err(rejected_stream) =
                            accept_queue.enqueue(stream, enqueue_timeout)
                        {
                            let mut writer = BufWriter::new(&rejected_stream);
                            let _ = write_read_plane_overload(&mut writer);
                            let _ = writer.flush();
                        }
                    }
                    Err(e) => {
                        if shutdown_loop.load(Ordering::Acquire) {
                            break;
                        }
                        tracing::warn!("wot-engine read plane accept error: {e}");
                    }
                }
            }
            accept_queue.close();
            #[cfg(unix)]
            let _ = std::fs::remove_file(&cleanup_path);
        })?;

    Ok(ReadPlaneHandle {
        #[cfg(unix)]
        sock_path,
        shutdown,
        queue,
    })
}
