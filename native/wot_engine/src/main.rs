//! `wot-engine --store <DIR> [--config <WOTD_TOML>] [--acls <ACLS_TOML>]`: the brain's
//! storage/VCS engine, speaking §21.1 frames on stdin/stdout to `wotd` (Erlang port).
//! Logs go to stderr only.

mod dispatch;
mod read_plane;

use std::fs;
use std::io::{self, BufWriter};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use wot_derived::AclConfig;
use wot_store::FjallPackStore;
use wot_vcs::VcsConfig;

const USAGE: &str =
    "usage: wot-engine --store <DIR> [--config <PATH>] [--acls <PATH>] [--read-sock <PATH>]";

fn take_arg_value(flag: &str, val: Option<String>) -> Result<String, ExitCode> {
    match val {
        Some(v) => Ok(v),
        None => {
            eprintln!("wot-engine: `{flag}` requires a value\n{USAGE}");
            Err(ExitCode::from(2))
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut store_dir: Option<String> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut acls_path: Option<PathBuf> = None;
    let mut read_sock: Option<PathBuf> = None;

    while let Some(a) = args.next() {
        match a.as_str() {
            "--store" => match take_arg_value("--store", args.next()) {
                Ok(v) => store_dir = Some(v),
                Err(code) => return code,
            },
            "--config" => match take_arg_value("--config", args.next()) {
                Ok(v) => config_path = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--acls" => match take_arg_value("--acls", args.next()) {
                Ok(v) => acls_path = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--read-sock" => match take_arg_value("--read-sock", args.next()) {
                Ok(v) => read_sock = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                if let Some(d) = other.strip_prefix("--store=") {
                    store_dir = Some(d.to_owned());
                } else if let Some(p) = other.strip_prefix("--config=") {
                    config_path = Some(PathBuf::from(p));
                } else if let Some(p) = other.strip_prefix("--acls=") {
                    acls_path = Some(PathBuf::from(p));
                } else if let Some(p) = other.strip_prefix("--read-sock=") {
                    read_sock = Some(PathBuf::from(p));
                } else {
                    eprintln!("wot-engine: unknown argument `{other}`\n{USAGE}");
                    return ExitCode::from(2);
                }
            }
        }
    }

    let Some(dir) = store_dir else {
        eprintln!("wot-engine: --store <DIR> is required\n{USAGE}");
        return ExitCode::from(2);
    };

    let (mut cfg, configured_audit_dir) = if let Some(ref cfg_path) = config_path {
        let raw = match fs::read_to_string(cfg_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "wot-engine: cannot read config `{}`: {e}",
                    cfg_path.display()
                );
                return ExitCode::from(2);
            }
        };
        match dispatch::load_wotd_config(&raw) {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!(
                    "wot-engine: invalid config `{}`: {e}",
                    cfg_path.display()
                );
                return ExitCode::from(2);
            }
        }
    } else {
        (VcsConfig::default(), None)
    };

    if let Some(ref ap) = acls_path {
        let raw = match fs::read_to_string(ap) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("wot-engine: cannot read acls `{}`: {e}", ap.display());
                return ExitCode::from(2);
            }
        };
        match AclConfig::parse_toml(&raw) {
            Ok(acls) => {
                cfg.acls = acls;
            }
            Err(e) => {
                eprintln!("wot-engine: invalid acls `{}`: {e}", ap.display());
                return ExitCode::from(2);
            }
        }
    }

    let store = match FjallPackStore::open(&dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("wot-engine: cannot open store at {dir}: {e}");
            return ExitCode::from(3);
        }
    };

    let mut disp = dispatch::EngineDispatcher::new(store, cfg);
    if let Some(audit_dir) = configured_audit_dir {
        disp = disp.with_audit_dir(audit_dir);
    }
    if let Some(ap) = acls_path {
        disp = disp.with_acls_path(ap);
    }
    let disp = Arc::new(disp);

    let _read_plane = if let Some(sock_path) = read_sock {
        match read_plane::spawn_read_plane(sock_path.clone(), Arc::clone(&disp)) {
            Ok(handle) => Some(handle),
            Err(e) => {
                eprintln!(
                    "wot-engine: cannot bind --read-sock `{}`: {e}",
                    sock_path.display()
                );
                return ExitCode::from(3);
            }
        }
    } else {
        None
    };

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    match dispatch::run_frame_loop(&disp, &mut reader, &mut writer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wot-engine: aborting the stream: {e}");
            ExitCode::from(1)
        }
    }
}
