//! Concurrent `--read-sock` local IPC listener for `wot-engine` (dual read plane).
//!
//! Serves read-only frames (`read`, `list`, `stat`, `show`, `diff`, `log`, `blame`, `merge_base`,
//! `search`, `symbols`, `status`, `findings`, `comments`, `radar`, `resolve_prefix`,
//! `export_name_list`, `get_obj_*`, `batch_read`, and chunked `stream_blob`) over a Unix domain
//! socket (`0600`) or Windows Named Pipe while rejecting all mutating operations fail-closed with
//! `grant_denied`.

use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use interprocess::local_socket::traits::ListenerExt as _;
#[cfg(unix)]
use interprocess::local_socket::{GenericFilePath, ListenerOptions, ToFsName};
#[cfg(windows)]
use interprocess::local_socket::{GenericNamespaced, ListenerOptions, ToNsName};

use crate::dispatch::{EngineDispatcher, run_frame_loop_with};

/// Guard handle for the active `--read-sock` listener thread.
pub struct ReadPlaneHandle {
    /// Socket file to unlink on drop. Windows named pipes have no file to clean up.
    #[cfg(unix)]
    sock_path: PathBuf,
    shutdown: Arc<AtomicBool>,
}

impl Drop for ReadPlaneHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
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

/// Bind `--read-sock` and spawn the concurrent accept loop sharing `disp`.
pub fn spawn_read_plane(
    sock_path: PathBuf,
    disp: Arc<EngineDispatcher>,
) -> io::Result<ReadPlaneHandle> {
    let listener = bind_listener(&sock_path)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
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
                        let d = Arc::clone(&disp);
                        let _ = thread::Builder::new()
                            .name("wot-engine-read-conn".to_owned())
                            .spawn(move || {
                                let mut reader = BufReader::new(&stream);
                                let mut writer = BufWriter::new(&stream);
                                let _ = run_frame_loop_with(&mut reader, &mut writer, |f| {
                                    d.handle_read_only_frame(f)
                                });
                            });
                    }
                    Err(e) => {
                        if shutdown_loop.load(Ordering::Acquire) {
                            break;
                        }
                        tracing::warn!("wot-engine read plane accept error: {e}");
                    }
                }
            }
            #[cfg(unix)]
            let _ = std::fs::remove_file(&cleanup_path);
        })?;

    Ok(ReadPlaneHandle {
        #[cfg(unix)]
        sock_path,
        shutdown,
    })
}
