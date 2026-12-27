# Project Wot Performance Suite (`test/perf/`)

Modeled after Git's `t/perf/README`, this suite measures Wot CLI and storage performance across synthetic scaled corpora — comparing **Wot revision A vs revision B** (`--rev-a` / `--rev-b`) or **Wot vs Git** (`--vs-git`).

> **Note:** Performance benchmarks are **not** a pass/fail latency gate in PR CI. In `ci.yml` (`shell-tests`), `--quick --vs-git` runs as a fast (<10s) smoke verification that every benchmark script completes cleanly and produces structured output.

## Quick Start

```bash
# Fast smoke comparison against Git (~5-8s)
./test/perf/run.sh --quick --vs-git --out /tmp/wot-perf-smoke

# Or via top-level Makefile
make perf-quick

# Small/medium/large comparative runs
./test/perf/run.sh --scale small --vs-git --out /tmp/wot-perf-small

# Compare two Wot binary builds (A vs B)
./test/perf/run.sh --scale small --rev-a /path/to/bins-a --rev-b /path/to/bins-b --out /tmp/wot-perf-ab

# Run a single benchmark standalone
./test/perf/p0001-prompt-status.sh --scale quick --vs-git --out /tmp/p0001-out
```

## CLI Flags (`run.sh`)

- `--quick` — Alias for `--scale quick` (fast smoke scale suitable for CI).
- `--scale <quick|small|medium|large>` — Corpus and iteration scale (default: `small`).
- `--rev-a <bin-dir>` / `--rev-b <bin-dir>` — Compare two compiled Wot binary directories and compute A vs B delta %.
- `--vs-git` / `--no-vs-git` — Also benchmark equivalent Git commands on the identical synthetic corpus.
- `--bin-dir <dir>` — Explicit Wot binary directory in single-revision mode (defaults to `WOT_BIN_DIR`, then `apps/wot_core/priv/bin`, `native/target/release`, `native/target/debug`).
- `--out <dir>` — Output directory for `results.json` and `summary.md`.
- `--filter <substr>` — Run only matching benchmark scripts (or pass script names positionally).
- `-v`, `--verbose` — Print per-benchmark progress details.

## Benchmarks

| Script | Scope | `quick` | `small` | `medium` | `large` |
| --- | --- | --- | --- | --- | --- |
| `p0001-prompt-status.sh` | `wot prompt`, `wot st`, bare `wot` vs `git status` | 200 files | 1,000 files | 10,000 files | 50,000 files |
| `p0002-workspaces-cow.sh` | `N` concurrent `wot open --plain` workspaces vs `git clone` / `git worktree` (wall time & bytes) | 2 ws / 15 files | 5 ws / 100 files | 10 ws / 500 files | 15 ws / 500 files |
| `p0003-store-verify-purge.sh` | `wot-git import` + `wot verify --store ... --full --strict` throughput vs `git fsck` | 15 commits | 50 commits | 200 commits | 500 commits |
| `p0004-merge-move.sh` | Creating stacked changes & `wot move --onto` vs `git rebase` | stack 3 | stack 5 | stack 10 | stack 20 |
| `p0005-revset-search.sh` | `wot graph -r ...` revset queries vs `git log` | 8 commits | 50 commits | 150 commits | 300 commits |
| `p0006-git-bridge.sh` | `wot-git import` + `wot verify --strict` + `wot-git export` + `git fsck --strict` round-trip | 15 commits | 50 commits | 200 commits | 500 commits |
| `p0007-code-graph.sh` | `wot search`, `wot symbols --prefix`, `wot inspect --map --detail brief`, `wot inspect --impact` with `@` overlay | 60 files / 5 pkgs | 300 files / 12 pkgs | 1,500 files / 30 pkgs | 5,000 files / 50 pkgs |

## Output Format & Portability

- **Timing & percentiles**: Executed via `python3` using `time.perf_counter_ns()` across warmup + `N` timed iterations, emitting `min_ms`, `p50_ms`, `p95_ms`, `p99_ms`, `max_ms`, and `mean_ms`.
- **Disk footprint**: Measured via Python `os.stat(..., follow_symlinks=False)` summing both `st_size` (`apparent_bytes`) and `st_blocks * 512` (`physical_bytes`).
- **Artifacts**: `<out>/results.json` (machine-readable) and `<out>/summary.md` (Markdown report suitable for `$GITHUB_STEP_SUMMARY`).
- **Shell portability**: Written strictly for Bash 3.2+ (macOS default) and Bash 5+ (Ubuntu Linux), avoiding Bash 4-only features (`declare -A`, `mapfile`) and GNU-only `date`/`stat` extensions.
