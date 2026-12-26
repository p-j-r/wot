//! `wot-git`: runs either as a §2.2 framed worker (`serve`, stdin/stdout) or as a set of
//! inspection / test CLI subcommands.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use wot_git::export::{ExportOptions, RefLease, compute_git_oid_for_options, export};
use wot_git::import::{ImportOptions, import_path, read_map_entry};
use wot_git::meta::ImportIdentity;
use wot_git::sanitize::{QuarantineContext, check_direct_push};
use wot_git::source::GitSource;
use wot_git::worker::{inspect_source, parse_at, serve};
use wot_git::{GitError, GitHashKind, GitOid, parse_oid};
use wot_store::{FjallPackStore, LooseStore, StoreBackend, StoreBackendKind, detect_store_backend};

/// Auto-detect store backend (`FjallPackStore` vs `LooseStore`), defaulting fresh/empty
/// directories to `FjallPackStore` and failing closed on split-brain layouts.
fn open_store(path: &Path) -> Result<Box<dyn StoreBackend>, GitError> {
    match detect_store_backend(path)? {
        Some(StoreBackendKind::Loose) => Ok(Box::new(LooseStore::open(path)?)),
        Some(StoreBackendKind::FjallPack) | None => Ok(Box::new(FjallPackStore::open(path)?)),
    }
}

#[derive(Parser)]
#[command(
    name = "wot-git",
    version,
    about = "Wot ⇄ git bridge (never runs hooks, filters or fsmonitor)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run as a §2.2 framed worker on stdin/stdout.
    Serve {
        /// Wot object store (`LooseStore` or `FjallPackStore`) directory.
        #[arg(long)]
        store: PathBuf,
    },
    /// Import a repository, bare repository or bundle.
    Import {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        branch: Option<String>,
        /// Re-import everything instead of skipping known commits.
        #[arg(long)]
        full: bool,
        /// Import only up to this commit.
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value = "root")]
        owner: String,
        #[arg(long, default_value = "Wot Root")]
        owner_name: String,
        #[arg(long, default_value = "root@wot.local")]
        owner_email: String,
    },
    /// Export `main` (or a revision) into a bare git repository.
    Export {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        target: PathBuf,
        #[arg(long = "ref", default_value = "refs/heads/main")]
        ref_name: String,
        /// `main@N` or `rev:blake3:<hex>`; default `main@tip`.
        #[arg(long)]
        at: Option<String>,
        /// `--force-with-lease` expectation: the ref must currently be this commit.
        #[arg(long)]
        expect: Option<String>,
        /// Only write objects; leave refs alone.
        #[arg(long)]
        objects_only: bool,
        /// Target object format (`sha1` or `sha256`; auto-detected when omitted).
        #[arg(long)]
        object_format: Option<String>,
        /// Print the git OID without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Append a `Wot-Rev: blake3:<hex>` trailer to synthesized native commits.
        #[arg(long)]
        wot_rev_trailer: bool,
    },
    /// Scan a repository/bundle against §4.3 without importing.
    Inspect {
        path: PathBuf,
        #[arg(long)]
        branch: Option<String>,
    },
    /// `allow_direct_push` quarantine check of a host tip.
    CheckPush {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "origin")]
        remote: String,
        #[arg(long)]
        known_good: Option<String>,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long, default_value = "repo")]
        repo: String,
    },
    /// Show the `git_map` row of a git commit.
    Map {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        repo: String,
        git_oid: String,
    },
}

fn run(cli: Cli) -> Result<Value, GitError> {
    match cli.cmd {
        Cmd::Serve { .. } => unreachable!("handled in main"),
        Cmd::Import {
            store,
            repo,
            source,
            branch,
            full,
            until,
            owner,
            owner_name,
            owner_email,
        } => {
            let store = open_store(&store)?;
            let mut o = ImportOptions::new(repo);
            o.branch = branch;
            o.incremental = !full;
            o.until = until;
            o.identity = ImportIdentity {
                owner_user_id: owner,
                owner_name,
                owner_email,
                ..ImportIdentity::default()
            };
            Ok(import_path(store.as_ref(), &source, &o)?.to_json())
        }
        Cmd::Export {
            store,
            repo,
            target,
            ref_name,
            at,
            expect,
            objects_only,
            object_format,
            dry_run,
            wot_rev_trailer,
        } => {
            let store = open_store(&store)?;
            let mut o = ExportOptions::new(repo.clone());
            o.ref_name = ref_name;
            o.include_wot_rev_trailer = wot_rev_trailer;
            if let Some(a) = at {
                o.at = parse_at(&a)?;
            }
            if let Some(fmt) = object_format {
                o.object_format = Some(GitHashKind::parse(&fmt)?);
            }
            if dry_run {
                let (rev, _) = wot_git::export::resolve_at(store.as_ref(), &repo, &o.at)?;
                let oid = compute_git_oid_for_options(store.as_ref(), &o, &rev)?;
                return Ok(
                    json!({"tip_rev": rev.to_prefixed_string(), "tip_git_oid": wot_git::oid_hex(&oid)}),
                );
            }
            o.lease = if objects_only {
                None
            } else {
                Some(match expect {
                    Some(e) => RefLease::Expect(parse_oid(&e)?),
                    None => RefLease::FastForward,
                })
            };
            Ok(export(store.as_ref(), &o, &target)?.to_json())
        }
        Cmd::Inspect { path, branch } => inspect_source(&path, branch.as_deref()),
        Cmd::CheckPush {
            source,
            branch,
            remote,
            known_good,
            store,
            repo,
        } => {
            let src = GitSource::open(&source)?;
            let (name, tip) = src.pick_tip(branch.as_deref())?;
            let branch_ref = if name.starts_with("refs/") {
                name
            } else {
                "refs/heads/main".into()
            };
            let store = store.as_deref().map(open_store).transpose()?;
            let known = |o: &GitOid| {
                store.as_ref().is_some_and(|s| {
                    read_map_entry(s.as_ref(), &repo, o)
                        .ok()
                        .flatten()
                        .is_some()
                })
            };
            let ctx = QuarantineContext {
                remote: &remote,
                branch_ref: &branch_ref,
                known_good_git_oid: known_good.as_deref(),
            };
            Ok(check_direct_push(&src, &tip, &known, &ctx)?.to_json())
        }
        Cmd::Map {
            store,
            repo,
            git_oid,
        } => {
            let store = open_store(&store)?;
            let oid = parse_oid(&git_oid)?;
            Ok(match read_map_entry(store.as_ref(), &repo, &oid)? {
                Some(e) => json!({
                    "found": true,
                    "wot_id": e.wot_id.to_prefixed_string(),
                    "raw_headers_hex": hex::encode(&e.raw_headers),
                    "unusual_modes": e.unusual_modes.iter().map(|u| json!({"path": String::from_utf8_lossy(&u.path), "mode": format!("{:o}", u.mode)})).collect::<Vec<_>>(),
                    "empty_dirs": e.empty_dirs.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect::<Vec<_>>(),
                    "raw_message": e.raw_message.is_some(),
                    "raw_commit_blake3": e.raw_commit_blake3.map(|id| id.to_prefixed_string()),
                }),
                None => json!({"found": false}),
            })
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Cmd::Serve { store } = &cli.cmd {
        let store = match open_store(store) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("wot-git: cannot open store: {e}");
                return ExitCode::from(4);
            }
        };
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut r = stdin.lock();
        let mut w = stdout.lock();
        return match serve(store.as_ref(), &mut r, &mut w) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("wot-git: protocol error: {e}");
                ExitCode::from(5)
            }
        };
    }
    match run(cli) {
        Ok(v) => {
            let mut out = io::stdout().lock();
            let _ = writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&v).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            let code = e.wire_code();
            eprintln!(
                "{}",
                json!({"ok": false, "err": {"code": code.as_str(), "msg": e.to_string()}})
            );
            code.exit_code().into_process_exit_code()
        }
    }
}
