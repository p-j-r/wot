//! `wot-engine --store <DIR>`: the brain's storage/VCS engine, speaking §21.1 frames on
//! stdin/stdout to `wotd` (Erlang port). Logs go to stderr only.

mod dispatch;

use std::io::{self, BufWriter};
use std::process::ExitCode;
use std::sync::Arc;

use wot_store::FjallPackStore;
use wot_vcs::VcsConfig;

const USAGE: &str = "usage: wot-engine --store <DIR>";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut store_dir: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--store" => store_dir = args.next(),
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => match other.strip_prefix("--store=") {
                Some(d) => store_dir = Some(d.to_owned()),
                None => {
                    eprintln!("wot-engine: unknown argument `{other}`\n{USAGE}");
                    return ExitCode::from(2);
                }
            },
        }
    }
    let Some(dir) = store_dir else {
        eprintln!("wot-engine: --store <DIR> is required\n{USAGE}");
        return ExitCode::from(2);
    };
    let store = match FjallPackStore::open(&dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("wot-engine: cannot open store at {dir}: {e}");
            return ExitCode::from(3);
        }
    };
    let disp = dispatch::EngineDispatcher::new(store, VcsConfig::default());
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
