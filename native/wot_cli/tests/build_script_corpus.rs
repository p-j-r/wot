//! Q9 corpus: the git commands that popular build-metadata tools run, checked against
//! `wot-git-shim`.
//!
//! Each command was copied from the tool's source at the commit named beside it. Every command runs
//! three ways: with real git in a real repository, with the shim in a live Wot workspace, and with
//! the shim answering only from environment variables (`WOT_SHIM_NO_SPAWN=1`, as in a sandbox).
//! The same check must accept all three outputs, so a check that is too loose or wrong about git
//! fails on the real-git run.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TAG: &str = "v1.2.3";
const AUTHOR: &str = "Corpus Author";
const EMAIL: &str = "corpus@example.com";
/// Deliberately contains placeholder-like text, which must come through unchanged.
const SUBJECT: &str = "fix 100%an of %H cases";

#[derive(Clone, Copy, Debug)]
enum Want {
    /// Lowercase hex of this length range.
    Hex(usize, usize),
    /// `<hex>` optionally followed by this suffix, or a Wot change prefix with it.
    Revision(&'static str),
    Text(&'static str),
    Branch,
    BranchRef,
    /// `YYYY-MM-DD`
    Day,
    /// `YYYY-MM-DDTHH:MM:SS+00:00`; some git versions print `Z` for UTC.
    Timestamp,
    UnixTime,
    HexColonUnixTime,
    Count,
    True,
    ExistingDir,
    Version,
    Dirty,
    /// Exit status 0 and nothing printed.
    Empty,
    /// A non-zero exit, so the tool uses its fallback.
    Fails,
}

struct Case {
    tool: &'static str,
    args: &'static [&'static str],
    want: Want,
}

const fn case(tool: &'static str, args: &'static [&'static str], want: Want) -> Case {
    Case { tool, args, want }
}

/// Commands run in a repository without tags and with one uncommitted (in Wot: snapshotted) edit.
const UNTAGGED: &[Case] = &[
    // vergen-gitcl/src/gitcl/mod.rs @ c8daaec35487518b8328d1d6c8b439dce553f593
    case("vergen", &["-v"], Want::Version),
    case("vergen", &["rev-parse", "--is-inside-work-tree"], Want::True),
    case("vergen", &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "HEAD"], Want::Branch),
    case("vergen", &["log", "-1", "--pretty=format:%ae"], Want::Text(EMAIL)),
    case("vergen", &["log", "-1", "--pretty=format:%an"], Want::Text(AUTHOR)),
    case("vergen", &["rev-list", "--count", "HEAD"], Want::Count),
    case("vergen", &["log", "-1", "--pretty=format:%cs"], Want::Day),
    case("vergen", &["log", "-1", "--format=%B"], Want::Text(SUBJECT)),
    case("vergen", &["log", "-1", "--pretty=format:%cI"], Want::Timestamp),
    case("vergen", &["describe", "--always"], Want::Revision("")),
    case("vergen", &["describe", "--always", "--tags"], Want::Revision("")),
    case("vergen", &["rev-parse", "HEAD"], Want::Hex(40, 40)),
    case("vergen", &["rev-parse", "--short", "HEAD"], Want::Hex(7, 12)),
    case("vergen", &["status", "--porcelain"], Want::Dirty),
    case("vergen", &["rev-parse", "--git-dir"], Want::ExistingDir),
    case("vergen", &["symbolic-ref", "HEAD"], Want::BranchRef),
    // src/git.rs @ 4174b47e3c1fe779610d539364973e7e398f8e55
    case("shadow-rs", &["show", "--pretty=format:%ct", "--date=raw", "-s"], Want::UnixTime),
    case("shadow-rs", &["tag", "-l", "--contains", "HEAD"], Want::Empty),
    case("shadow-rs", &["describe", "--tags", "--abbrev=0", "HEAD"], Want::Fails),
    case("shadow-rs", &["describe", "--tags", "HEAD"], Want::Fails),
    case("shadow-rs", &["symbolic-ref", "--short", "HEAD"], Want::Branch),
    case("shadow-rs", &["status", "--porcelain", "--untracked-files=all"], Want::Dirty),
    // git-version-macro/src/lib.rs @ c1bf57b5d401e2ad68ee149103d7ac0eb1220dd5
    case("git-version", &["describe", "--always", "--dirty=-modified"], Want::Revision("-modified")),
    case("git-version", &["describe", "--abbrev=40", "--always"], Want::Hex(40, 40)),
    // src/cmd/go/internal/vcs/vcs.go @ e4ef5a2941fbe65c5157153d13fd6fcc334d6ed0
    case(
        "go build",
        &["-c", "log.showsignature=false", "log", "-1", "--format=%H:%ct"],
        Want::HexColonUnixTime,
    ),
    // Common hand-written build scripts and Makefiles.
    case("scripts", &["branch", "--show-current"], Want::Branch),
    case("scripts", &["log", "-1", "--date=short", "--pretty=format:%cd"], Want::Day),
    case("scripts", &["log", "-1", "--format=100%%"], Want::Text("100%")),
    case("scripts", &["describe", "--always", "--dirty"], Want::Revision("-dirty")),
];

/// Commands run when `HEAD` is tagged.
const TAGGED: &[Case] = &[
    case("vergen", &["describe", "--always", "--tags"], Want::Text(TAG)),
    case("shadow-rs", &["tag", "-l", "--contains", "HEAD"], Want::Text(TAG)),
    case("shadow-rs", &["describe", "--tags", "--abbrev=0", "HEAD"], Want::Text(TAG)),
    case("shadow-rs", &["describe", "--tags", "HEAD"], Want::Text(TAG)),
];

fn is_hex(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn matches_pattern(s: &str, pattern: &str) -> bool {
    s.len() == pattern.len()
        && s.bytes()
            .zip(pattern.bytes())
            .all(|(c, p)| if p == b'0' { c.is_ascii_digit() } else { c == p })
}

/// A time after 2020, which rules out made-up epoch dates.
fn is_recent_unix_time(s: &str) -> bool {
    s.parse::<i64>().is_ok_and(|t| t > 1_577_836_800)
}

fn check(want: Want, out: &Output, branch: &str, cwd: &Path) -> Result<(), String> {
    let text = String::from_utf8_lossy(&out.stdout);
    let s = text.strip_suffix('\n').unwrap_or(&text);
    if let Want::Fails = want {
        return if out.status.success() {
            Err(format!("expected a failure, got `{s}`"))
        } else if !s.is_empty() {
            Err(format!("failed but still printed `{s}`"))
        } else {
            Ok(())
        };
    }
    if !out.status.success() {
        return Err(format!("failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let recent_day = |d: &str| matches_pattern(d, "0000-00-00") && d > "2020-01-01";
    let ok = match want {
        Want::Hex(min, max) => is_hex(s, min, max),
        Want::Revision(suffix) => s.strip_suffix(suffix).is_some_and(|base| {
            is_hex(base, 7, 40) || (base == branch && branch != "main")
        }),
        Want::Text(t) => s.trim_end() == t,
        Want::Branch => s == branch,
        Want::BranchRef => s == format!("refs/heads/{branch}"),
        Want::Day => recent_day(s),
        Want::Timestamp => {
            s.get(..10).is_some_and(recent_day)
                && (matches_pattern(s, "0000-00-00T00:00:00+00:00")
                    || matches_pattern(s, "0000-00-00T00:00:00Z"))
        }
        Want::UnixTime => is_recent_unix_time(s),
        Want::HexColonUnixTime => s
            .split_once(':')
            .is_some_and(|(h, t)| is_hex(h, 40, 40) && is_recent_unix_time(t)),
        Want::Count => s.parse::<u64>().is_ok_and(|n| n > 0),
        Want::True => s == "true",
        Want::ExistingDir => !s.is_empty() && cwd.join(s).is_dir(),
        Want::Version => s.starts_with("git version "),
        Want::Dirty => s.lines().any(|l| l.ends_with("src.txt")),
        Want::Empty => s.is_empty(),
        Want::Fails => unreachable!("handled above"),
    };
    if ok { Ok(()) } else { Err(format!("unexpected output `{s}`")) }
}

fn wot_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wot"))
}

fn shim_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wot-git-shim"))
}

/// A command with no `WOT_*` or `GIT_*` setting inherited from the test's own environment.
fn clean(bin: &Path, cwd: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd);
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if k.starts_with("WOT_") || k.starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("TZ", "UTC")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("WOT_STATE_DIR", home.join("state"))
        .env("WOT_NO_AUTO_DAEMON", "1")
        .env("WOT_USER_NAME", AUTHOR)
        .env("WOT_USER_EMAIL", EMAIL);
    cmd
}

fn run(cmd: &mut Command) -> Output {
    let out = cmd.output().unwrap_or_else(|e| panic!("cannot run {cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

struct Fixture {
    _td: tempfile::TempDir,
    home: PathBuf,
    git_repo: PathBuf,
    wot_ws: PathBuf,
    /// A bare `.wot-ws` marker without a store, as mounted into a sandbox.
    sandbox: PathBuf,
}

fn git(fx: &Fixture, args: &[&str]) -> Command {
    let mut cmd = clean(Path::new("git"), &fx.git_repo, &fx.home);
    cmd.args(args);
    cmd
}

fn fixture() -> Fixture {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().to_path_buf();
    let fx = Fixture {
        home: root.join("home"),
        git_repo: root.join("git"),
        wot_ws: root.join("wot"),
        sandbox: root.join("sandbox"),
        _td: td,
    };
    for dir in [&fx.home, &fx.git_repo, &fx.wot_ws, &fx.sandbox.join(".wot-ws")] {
        fs::create_dir_all(dir).unwrap();
    }

    run(&mut git(&fx, &["init", "-q", "-b", "main"]));
    fs::write(fx.git_repo.join("src.txt"), "one\n").unwrap();
    run(&mut git(&fx, &["add", "."]));
    let name = format!("user.name={AUTHOR}");
    let email = format!("user.email={EMAIL}");
    run(&mut git(&fx, &["-c", &name, "-c", &email, "commit", "-q", "-m", SUBJECT]));

    run(clean(&wot_bin(), &fx.wot_ws, &fx.home).args(["open", "--plain", "."]));
    fs::write(fx.wot_ws.join("src.txt"), "one\n").unwrap();
    run(clean(&wot_bin(), &fx.wot_ws, &fx.home).args(["desc", "-m", SUBJECT]));
    fx
}

fn wot_branch(fx: &Fixture) -> String {
    let raw = fs::read(fx.wot_ws.join(".wot-ws/shim-state.json")).unwrap();
    let state: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    state["change_prefix"].as_str().unwrap().to_owned()
}

fn run_cases(fx: &Fixture, cases: &[Case], tag: Option<&str>) {
    let head = stdout(&run(&mut git(fx, &["rev-parse", "HEAD"])));
    let time = stdout(&run(&mut git(fx, &["log", "-1", "--format=%ct"])));
    let porcelain = String::from_utf8(run(&mut git(fx, &["status", "--porcelain"])).stdout).unwrap();
    let branch = wot_branch(fx);

    let mut failures = Vec::new();
    for c in cases {
        let mut report = |who: &str, mut cmd: Command, branch: &str| {
            let out = cmd.args(c.args).output().unwrap();
            let cwd = cmd.get_current_dir().unwrap();
            if let Err(why) = check(c.want, &out, branch, cwd) {
                failures.push(format!("{who}: {} `git {}`: {why}", c.tool, c.args.join(" ")));
            }
        };
        report("real git", git(fx, &[]), "main");

        let mut live = clean(&shim_bin(), &fx.wot_ws, &fx.home);
        let mut sandboxed = clean(&shim_bin(), &fx.sandbox, &fx.home);
        sandboxed
            .env("WOT_SHIM_NO_SPAWN", "1")
            .env("WOT_REV", &head)
            .env("WOT_BRANCH", "main")
            .env("WOT_DESC", SUBJECT)
            .env("WOT_AUTHOR_NAME", AUTHOR)
            .env("WOT_AUTHOR_EMAIL", EMAIL)
            .env("WOT_COMMIT_TIME", &time)
            .env("WOT_COMMIT_COUNT", "1")
            .env("WOT_GIT_STATUS_PORCELAIN", &porcelain);
        if let Some(t) = tag {
            live.env("WOT_TAG", t);
            sandboxed.env("WOT_TAG", t);
        }
        report("live workspace", live, &branch);
        report("sandbox", sandboxed, "main");
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn build_metadata_tools_get_the_same_kind_of_answer_as_from_git() {
    let fx = fixture();
    fs::write(fx.git_repo.join("src.txt"), "two\n").unwrap();
    fs::write(fx.wot_ws.join("src.txt"), "two\n").unwrap();
    run_cases(&fx, UNTAGGED, None);

    fs::write(fx.git_repo.join("src.txt"), "one\n").unwrap();
    run(&mut git(&fx, &["tag", TAG]));
    run_cases(&fx, TAGGED, Some(TAG));
}

#[test]
fn unknown_answers_are_errors_instead_of_invented_values() {
    let fx = fixture();
    let shim = |args: &[&str]| {
        clean(&shim_bin(), &fx.sandbox, &fx.home)
            .env("WOT_SHIM_NO_SPAWN", "1")
            .env("WOT_REV", "1234567890abcdef1234567890abcdef12345678")
            .args(args)
            .output()
            .unwrap()
    };
    for (args, hint) in [
        (&["log", "-1", "--format=%cI"][..], "WOT_COMMIT_TIME"),
        (&["log", "-1", "--format=%ct"], "WOT_COMMIT_TIME"),
        (&["rev-list", "--count", "HEAD"], "WOT_COMMIT_COUNT"),
        (&["log", "-1", "--format=%P"], "%P"),
        (&["branch", "--show-current"], "WOT_BRANCH"),
    ] {
        let out = shim(args);
        assert_eq!(out.status.code(), Some(1), "git {args:?} must fail");
        assert!(out.stdout.is_empty(), "git {args:?} must print nothing on failure");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(hint), "git {args:?}: `{hint}` missing from: {err}");
    }
}

#[test]
fn only_the_listed_read_only_forms_are_answered() {
    let fx = fixture();
    for args in [
        &["branch"][..],
        &["branch", "new"],
        &["branch", "--show-current", "-D", "x"],
        &["tag", "v9"],
        &["tag", "-l"],
        &["tag", "-d", "--contains", "HEAD"],
        &["symbolic-ref", "HEAD", "refs/heads/x"],
        &["symbolic-ref", "-d", "HEAD"],
        &["rev-list", "HEAD"],
    ] {
        let out = clean(&shim_bin(), &fx.wot_ws, &fx.home).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "git {args:?} must be refused");
        assert!(out.stdout.is_empty(), "git {args:?} must print nothing");
    }
}
