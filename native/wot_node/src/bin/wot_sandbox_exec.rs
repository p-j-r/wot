//! `wot-sandbox-exec` — the single-use sandbox helper (§5.1). It never holds a signing key: the
//! node writes a spec file, this program locks itself down (Seatbelt / bwrap / Landlock +
//! seccomp), scrubs the environment (`GIT_*`, loader variables), sets `RLIMIT_CORE=0` and
//! `exec`s the action. It only returns (with exit code `125`) when setup fails.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(wot_node::sandbox::helper_main(&args));
}
