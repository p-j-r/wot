#!/usr/bin/env bash
# Shared benchmark harness for Project Wot's performance suite (`test/perf/`).
# Portable across macOS (bash 3.2) and Ubuntu Linux (bash 5+).

set -u

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
WOT_ROOT="$(cd "$PERF_DIR/../.." && pwd -P)"
export PERF_DIR WOT_ROOT

BENCH_NAME="$(basename "$0" .sh)"
export BENCH_NAME

REAL_GIT="${REAL_GIT:-$(command -v git || true)}"
PYTHON3="${PYTHON3:-$(command -v python3 || true)}"
export REAL_GIT PYTHON3

if [ -z "$PYTHON3" ] || [ ! -x "$PYTHON3" ]; then
  echo "Bail out! python3 is required for test/perf timing and reporting." >&2
  exit 1
fi

PERF_SCALE="${PERF_SCALE:-small}"
PERF_VS_GIT="${PERF_VS_GIT:-0}"
PERF_SKIP_GIT="${PERF_SKIP_GIT:-0}"
PERF_SUBJECT="${PERF_SUBJECT:-wot}"
PERF_OUT_DIR="${PERF_OUT_DIR:-}"
PERF_RECORDS_FILE="${PERF_RECORDS_FILE:-}"
PERF_VERBOSE="${PERF_VERBOSE:-0}"
PERF_KEEP="${WOT_PERF_KEEP:-0}"
PERF_STANDALONE=0

perf_resolve_bin_dir() {
  local requested="${1:-${WOT_BIN_DIR:-}}"
  if [ -n "$requested" ]; then
    if [ -x "$requested/wot" ] && [ -x "$requested/wot-git" ]; then
      WOT_BIN_DIR="$(cd "$requested" && pwd -P)"
      export WOT_BIN_DIR
      return 0
    fi
    echo "Error: invalid wot binary directory '$requested' (missing executable wot/wot-git)" >&2
    return 1
  fi

  # Cargo resolves a relative CARGO_TARGET_DIR against `native/`, where the build runs.
  local target="${CARGO_TARGET_DIR:-target}"
  case "$target" in /*) ;; *) target="$WOT_ROOT/native/$target" ;; esac

  local cand
  if [ "${WOT_USE_PRIV_BIN:-0}" = "1" ]; then
    for cand in \
      "$WOT_ROOT/apps/wot_core/priv/bin" \
      "$target/release" \
      "$target/debug"
    do
      if [ -x "$cand/wot" ] && [ -x "$cand/wot-git" ]; then
        WOT_BIN_DIR="$(cd "$cand" && pwd -P)"
        export WOT_BIN_DIR
        return 0
      fi
    done
  else
    for cand in \
      "$target/release" \
      "$WOT_ROOT/apps/wot_core/priv/bin" \
      "$target/debug"
    do
      if [ -x "$cand/wot" ] && [ -x "$cand/wot-git" ]; then
        WOT_BIN_DIR="$(cd "$cand" && pwd -P)"
        export WOT_BIN_DIR
        return 0
      fi
    done
  fi

  echo "Error: cannot locate compiled wot binaries; run 'cargo build --release --bins' or pass --bin-dir." >&2
  return 1
}

perf_parse_bench_args() {
  local cli_bin_dir=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --quick)
        PERF_SCALE="quick"
        shift
        ;;
      --scale)
        if [ $# -lt 2 ]; then
          echo "Error: --scale requires an argument (quick|small|medium|large)" >&2
          exit 2
        fi
        PERF_SCALE="$2"
        shift 2
        ;;
      --scale=*)
        PERF_SCALE="${1#--scale=}"
        shift
        ;;
      --vs-git)
        PERF_VS_GIT=1
        shift
        ;;
      --no-vs-git)
        PERF_VS_GIT=0
        shift
        ;;
      --skip-git)
        PERF_SKIP_GIT=1
        shift
        ;;
      --bin-dir)
        if [ $# -lt 2 ]; then
          echo "Error: --bin-dir requires a path" >&2
          exit 2
        fi
        cli_bin_dir="$2"
        shift 2
        ;;
      --bin-dir=*)
        cli_bin_dir="${1#--bin-dir=}"
        shift
        ;;
      --subject)
        if [ $# -lt 2 ]; then
          echo "Error: --subject requires a label" >&2
          exit 2
        fi
        PERF_SUBJECT="$2"
        shift 2
        ;;
      --subject=*)
        PERF_SUBJECT="${1#--subject=}"
        shift
        ;;
      --out)
        if [ $# -lt 2 ]; then
          echo "Error: --out requires a directory path" >&2
          exit 2
        fi
        PERF_OUT_DIR="$2"
        shift 2
        ;;
      --out=*)
        PERF_OUT_DIR="${1#--out=}"
        shift
        ;;
      --records-file)
        if [ $# -lt 2 ]; then
          echo "Error: --records-file requires a file path" >&2
          exit 2
        fi
        PERF_RECORDS_FILE="$2"
        shift 2
        ;;
      --records-file=*)
        PERF_RECORDS_FILE="${1#--records-file=}"
        shift
        ;;
      -v|--verbose)
        PERF_VERBOSE=1
        shift
        ;;
      *)
        echo "Error: unknown argument '$1'" >&2
        exit 2
        ;;
    esac
  done

  case "$PERF_SCALE" in
    quick|small|medium|large) ;;
    *)
      echo "Error: invalid scale '$PERF_SCALE' (expected quick|small|medium|large)" >&2
      exit 2
      ;;
  esac

  perf_resolve_bin_dir "$cli_bin_dir" || exit 1
  PATH="$WOT_BIN_DIR:$PATH"
  export PATH

  if [ "$PERF_VS_GIT" = "1" ] && [ -z "$REAL_GIT" ]; then
    echo "Error: --vs-git requested but git binary not found in PATH" >&2
    exit 1
  fi

  export PERF_SCALE PERF_VS_GIT PERF_SKIP_GIT PERF_SUBJECT PERF_OUT_DIR PERF_VERBOSE
}

perf_cleanup_tmp() {
  if [ -n "${PERF_TMP:-}" ] && [ -d "$PERF_TMP" ]; then
    if [ "$PERF_KEEP" = "0" ]; then
      rm -rf "$PERF_TMP"
    else
      printf '# preserved perf tmp: %s\n' "$PERF_TMP" >&2
    fi
  fi
}

perf_init_env() {
  local raw_tmp
  raw_tmp="$(mktemp -d "${TMPDIR:-/tmp}/wot-perf-${BENCH_NAME}.XXXXXX")"
  PERF_TMP="$(cd "$raw_tmp" && pwd -P)"
  export PERF_TMP

  trap perf_cleanup_tmp EXIT

  mkdir -p \
    "$PERF_TMP/home/.config/wot" \
    "$PERF_TMP/xdg_config/wot" \
    "$PERF_TMP/xdg_state/wot" \
    "$PERF_TMP/wot_state" \
    "$PERF_TMP/tmp" \
    "$PERF_TMP/work"

  export HOME="$PERF_TMP/home"
  export XDG_CONFIG_HOME="$PERF_TMP/xdg_config"
  export XDG_STATE_HOME="$PERF_TMP/xdg_state"
  export WOT_STATE_DIR="$PERF_TMP/wot_state"
  export TMPDIR="$PERF_TMP/tmp"
  export WOT_NO_AUTO_DAEMON=1
  unset WOT_AGENT_TOKEN WOT_BRAIN_ADDR WOT_BRAIN_SOCK WOT_BRAIN_PUBKEY WOT_CONFIG || true
  unset WOT_WORKSPACE WOT_WS_ID WOT_PROMPTS_DIR WOT_LOCAL_STORE_DIR || true
  unset WOT_REV WOT_BRANCH WOT_DESC WOT_TAG WOT_GIT_STATUS_PORCELAIN WOT_GIT_DIFF || true

  export GIT_CONFIG_GLOBAL=/dev/null
  export GIT_CONFIG_SYSTEM=/dev/null
  export GIT_CONFIG_NOSYSTEM=1
  export GIT_TERMINAL_PROMPT=0
  export GIT_OPTIONAL_LOCKS=0
  export GIT_AUTHOR_NAME="Perf Author"
  export GIT_AUTHOR_EMAIL="perf@example.com"
  export GIT_COMMITTER_NAME="Perf Author"
  export GIT_COMMITTER_EMAIL="perf@example.com"
  export WOT_AUTHOR_NAME="Perf Author"
  export WOT_AUTHOR_EMAIL="perf@example.com"

  cat >"$HOME/.config/wot/workstation.toml" <<EOF
[user]
user_id = "alice"
name = "Perf Author"
email = "perf@example.com"

[workstation]
local_store_dir = "$WOT_STATE_DIR/local_store"
change_notify_hint = false
EOF

  if [ -z "$PERF_RECORDS_FILE" ]; then
    PERF_STANDALONE=1
    PERF_RECORDS_FILE="$PERF_TMP/records.jsonl"
    : >"$PERF_RECORDS_FILE"
  else
    mkdir -p "$(dirname "$PERF_RECORDS_FILE")"
    touch "$PERF_RECORDS_FILE"
  fi
  export PERF_RECORDS_FILE PERF_STANDALONE
}

# Usage: perf_scale_val <quick> <small> <medium> <large>
perf_scale_val() {
  case "$PERF_SCALE" in
    quick)  printf '%s' "$1" ;;
    small)  printf '%s' "$2" ;;
    medium) printf '%s' "$3" ;;
    large)  printf '%s' "$4" ;;
    *)      printf '%s' "$2" ;;
  esac
}

perf_log() {
  if [ "$PERF_VERBOSE" = "1" ]; then
    printf '[%s] %s\n' "$BENCH_NAME" "$*" >&2
  fi
}

# Run Python code with shared helpers injected cleanly via stdin.
# Usage: perf_run_python <<'PY' ... PY
perf_run_python() {
  local user_py
  user_py="$PERF_TMP/.bench_script.py"
  cat >"$user_py"
  "$PYTHON3" - "$user_py" <<'PY'
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import time

def pct(sorted_vals, p):
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    pos = p * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    frac = pos - lo
    return float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac

def compute_stats_ns(samples_ns):
    ms = sorted(x / 1_000_000.0 for x in samples_ns)
    n = len(ms)
    return {
        "iterations": n,
        "min_ms": round(ms[0], 3),
        "p50_ms": round(pct(ms, 0.50), 3),
        "p95_ms": round(pct(ms, 0.95), 3),
        "p99_ms": round(pct(ms, 0.99), 3),
        "max_ms": round(ms[-1], 3),
        "mean_ms": round(sum(ms) / n, 3),
    }

def measure_tree_bytes(root):
    apparent = 0
    physical = 0
    files = 0
    dirs = 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        dirs += 1
                        stack.append(entry.path)
                    else:
                        files += 1
                        apparent += st.st_size
                        physical += st.st_blocks * 512
        except OSError:
            pass
    return {
        "apparent_bytes": apparent,
        "physical_bytes": physical,
        "files": files,
        "dirs": dirs,
    }

def emit_record(
    case_name,
    subject,
    compare_group,
    command_str,
    warmup,
    samples_ns,
    scale_params=None,
    metrics=None,
):
    stats = compute_stats_ns(samples_ns)
    rec = {
        "benchmark": os.environ.get("BENCH_NAME", "unknown"),
        "case": case_name,
        "subject": subject,
        "compare_group": compare_group,
        "command": command_str,
        "scale": os.environ.get("PERF_SCALE", "small"),
        "scale_params": scale_params or {},
        "warmup": warmup,
        **stats,
        "metrics": metrics or {},
    }
    records_file = os.environ["PERF_RECORDS_FILE"]
    with open(records_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    if os.environ.get("PERF_VERBOSE") == "1":
        sys.stderr.write(
            f"[{rec['benchmark']}] {subject}/{case_name}: p50={rec['p50_ms']:.2f}ms mean={rec['mean_ms']:.2f}ms (iters={rec['iterations']})\n"
        )
    return rec

def bench_cmd(
    case_name,
    subject,
    compare_group,
    command_str,
    cmd,
    cwd=None,
    env=None,
    warmup=1,
    iters=3,
    scale_params=None,
    setup_fn=None,
    after_fn=None,
    metrics_fn=None,
):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    for w in range(warmup):
        ctx = setup_fn(w, True) if setup_fn else None
        run_cmd = cmd(ctx) if callable(cmd) else cmd
        run_cwd = cwd(ctx) if callable(cwd) else cwd
        res = subprocess.run(run_cmd, cwd=run_cwd, env=merged_env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Warmup command failed ({res.returncode}): {' '.join(run_cmd)}\nstdout: {res.stdout}\nstderr: {res.stderr}"
            )
        if after_fn:
            after_fn(ctx, res, True)

    samples_ns = []
    last_metrics = {}
    for i in range(iters):
        ctx = setup_fn(i, False) if setup_fn else None
        run_cmd = cmd(ctx) if callable(cmd) else cmd
        run_cwd = cwd(ctx) if callable(cwd) else cwd
        t0 = time.perf_counter_ns()
        res = subprocess.run(run_cmd, cwd=run_cwd, env=merged_env, capture_output=True, text=True)
        t1 = time.perf_counter_ns()
        if res.returncode != 0:
            raise RuntimeError(
                f"Timed command failed ({res.returncode}): {' '.join(run_cmd)}\nstdout: {res.stdout}\nstderr: {res.stderr}"
            )
        samples_ns.append(t1 - t0)
        if after_fn:
            after_fn(ctx, res, False)
        if metrics_fn:
            last_metrics = metrics_fn(ctx, res, i)

    return emit_record(
        case_name=case_name,
        subject=subject,
        compare_group=compare_group,
        command_str=command_str,
        warmup=warmup,
        samples_ns=samples_ns,
        scale_params=scale_params,
        metrics=last_metrics,
    )

def git_cmd(*args):
    git_bin = os.environ.get("REAL_GIT") or "git"
    return [
        git_bin,
        "-c", "core.hooksPath=/dev/null",
        "-c", "commit.gpgsign=false",
        "-c", "init.defaultBranch=main",
        "-c", "core.autocrlf=false",
        "-c", "core.fsmonitor=false",
        *args,
    ]

def wot_cmd(*args):
    return [os.path.join(os.environ["WOT_BIN_DIR"], "wot"), *args]

def wot_git_cmd(*args):
    return [os.path.join(os.environ["WOT_BIN_DIR"], "wot-git"), *args]

ns = {
    "json": json,
    "math": math,
    "os": os,
    "shutil": shutil,
    "stat": stat,
    "subprocess": subprocess,
    "sys": sys,
    "time": time,
    "pct": pct,
    "compute_stats_ns": compute_stats_ns,
    "measure_tree_bytes": measure_tree_bytes,
    "emit_record": emit_record,
    "bench_cmd": bench_cmd,
    "git_cmd": git_cmd,
    "wot_cmd": wot_cmd,
    "wot_git_cmd": wot_git_cmd,
}
with open(sys.argv[1], "r", encoding="utf-8") as f:
    code = f.read()
exec(compile(code, sys.argv[1], "exec"), ns)
PY
}

# Aggregate JSONL records into results.json + summary.md, and print summary to stdout.
# Usage: perf_aggregate_reports <records_jsonl> <out_dir> <mode:single|ab> <scale> <vs_git:0|1> [rev_a] [rev_b]
perf_aggregate_reports() {
  local records_file="$1"
  local out_dir="$2"
  local mode="${3:-single}"
  local scale="${4:-$PERF_SCALE}"
  local vs_git="${5:-$PERF_VS_GIT}"
  local rev_a="${6:-}"
  local rev_b="${7:-}"

  mkdir -p "$out_dir"
  "$PYTHON3" - "$records_file" "$out_dir" "$mode" "$scale" "$vs_git" "$rev_a" "$rev_b" "$REAL_GIT" <<'PY'
import datetime
import json
import os
import platform
import subprocess
import sys

records_file, out_dir, mode, scale, vs_git_s, rev_a, rev_b, real_git = sys.argv[1:9]
vs_git = vs_git_s == "1"

records = []
if os.path.exists(records_file):
    with open(records_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))

git_ver = "unknown"
if real_git:
    try:
        git_ver = subprocess.check_output([real_git, "--version"], text=True).strip()
    except Exception:
        pass

# Build comparisons
ab_comparisons = []
if mode == "ab":
    by_key = {}
    for r in records:
        if r["subject"] in ("rev_a", "rev_b"):
            k = (r["benchmark"], r["case"])
            by_key.setdefault(k, {})[r["subject"]] = r
    for (bench, case), pair in by_key.items():
        if "rev_a" in pair and "rev_b" in pair:
            a = pair["rev_a"]
            b = pair["rev_b"]
            delta_p50 = ((b["p50_ms"] - a["p50_ms"]) / a["p50_ms"] * 100.0) if a["p50_ms"] > 0 else 0.0
            delta_mean = ((b["mean_ms"] - a["mean_ms"]) / a["mean_ms"] * 100.0) if a["mean_ms"] > 0 else 0.0
            ab_comparisons.append({
                "benchmark": bench,
                "case": case,
                "rev_a_p50_ms": a["p50_ms"],
                "rev_b_p50_ms": b["p50_ms"],
                "delta_p50_pct": round(delta_p50, 2),
                "rev_a_mean_ms": a["mean_ms"],
                "rev_b_mean_ms": b["mean_ms"],
                "delta_mean_pct": round(delta_mean, 2),
            })

vs_git_comparisons = []
if vs_git:
    # Pair non-git subjects against all git entries in the same (benchmark, compare_group)
    git_by_group = {}
    for r in records:
        if r["subject"] == "git" and r.get("compare_group"):
            git_by_group.setdefault((r["benchmark"], r["compare_group"]), []).append(r)
    for r in records:
        if r["subject"] != "git" and r.get("compare_group"):
            for g in git_by_group.get((r["benchmark"], r["compare_group"]), []):
                ratio = (r["p50_ms"] / g["p50_ms"]) if g["p50_ms"] > 0 else 0.0
                row = {
                    "benchmark": r["benchmark"],
                    "subject": r["subject"],
                    "wot_case": r["case"],
                    "git_case": g["case"],
                    "compare_group": r["compare_group"],
                    "wot_p50_ms": r["p50_ms"],
                    "git_p50_ms": g["p50_ms"],
                    "wot_vs_git_ratio": round(ratio, 3),
                }
                if "physical_bytes" in r.get("metrics", {}) and "physical_bytes" in g.get("metrics", {}):
                    row["wot_physical_bytes"] = r["metrics"]["physical_bytes"]
                    row["git_physical_bytes"] = g["metrics"]["physical_bytes"]
                    row["wot_apparent_bytes"] = r["metrics"].get("apparent_bytes", 0)
                    row["git_apparent_bytes"] = g["metrics"].get("apparent_bytes", 0)
                vs_git_comparisons.append(row)

payload = {
    "schema_version": 1,
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "platform": {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count() or 1,
        "git_version": git_ver,
    },
    "scale": scale,
    "vs_git": vs_git,
    "mode": mode,
    "rev_a": rev_a or None,
    "rev_b": rev_b or None,
    "results": records,
    "comparisons": {
        "rev_a_vs_rev_b": ab_comparisons,
        "vs_git": vs_git_comparisons,
    },
}

results_path = os.path.join(out_dir, "results.json")
with open(results_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")

def fmt_metrics(m):
    if not m:
        return "-"
    parts = []
    if "physical_bytes" in m:
        parts.append(f"phys={m['physical_bytes']/1024.0:.1f}KiB")
    if "apparent_bytes" in m:
        parts.append(f"app={m['apparent_bytes']/1024.0:.1f}KiB")
    if "objects_per_sec" in m:
        parts.append(f"{m['objects_per_sec']:.0f} obj/s")
    if "commits_per_sec" in m:
        parts.append(f"{m['commits_per_sec']:.1f} commits/s")
    if "commits" in m and "commits_per_sec" not in m:
        parts.append(f"commits={m['commits']}")
    if "workspaces" in m:
        parts.append(f"ws={m['workspaces']}")
    if "files" in m and "physical_bytes" not in m:
        parts.append(f"files={m['files']}")
    return ", ".join(parts) if parts else "-"

lines = []
lines.append("# Wot Performance Benchmark Summary")
lines.append("")
lines.append(
    f"- **Scale:** `{scale}` | **Mode:** `{mode}` | **vs Git:** `{vs_git}`"
)
lines.append(
    f"- **Platform:** `{payload['platform']['os']} {payload['platform']['arch']}` ({payload['platform']['cpu_count']} CPUs) | `{git_ver}`"
)
if mode == "ab":
    lines.append(f"- **Rev A:** `{rev_a}`")
    lines.append(f"- **Rev B:** `{rev_b}`")
lines.append("")

if ab_comparisons:
    lines.append("## Revision A vs B Comparison")
    lines.append("")
    lines.append("| Benchmark | Case | Rev A p50 (ms) | Rev B p50 (ms) | Delta p50 | Rev A mean (ms) | Rev B mean (ms) | Delta mean |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for c in ab_comparisons:
        lines.append(
            f"| {c['benchmark']} | {c['case']} | {c['rev_a_p50_ms']:.3f} | {c['rev_b_p50_ms']:.3f} | {c['delta_p50_pct']:+.2f}% | {c['rev_a_mean_ms']:.3f} | {c['rev_b_mean_ms']:.3f} | {c['delta_mean_pct']:+.2f}% |"
        )
    lines.append("")

if vs_git_comparisons:
    lines.append("## Wot vs Git Comparison")
    lines.append("")
    lines.append("| Benchmark | Subject | Wot Case | Git Case | Wot p50 (ms) | Git p50 (ms) | Ratio (Wot/Git) | Disk / Notes |")
    lines.append("| --- | --- | --- | --- | ---: | ---: | ---: | --- |")
    for c in vs_git_comparisons:
        note = "-"
        if "wot_physical_bytes" in c:
            note = (
                f"wot phys={c['wot_physical_bytes']/1024.0:.1f}KiB "
                f"(app={c['wot_apparent_bytes']/1024.0:.1f}KiB) vs "
                f"git phys={c['git_physical_bytes']/1024.0:.1f}KiB "
                f"(app={c['git_apparent_bytes']/1024.0:.1f}KiB)"
            )
        lines.append(
            f"| {c['benchmark']} | {c['subject']} | {c['wot_case']} | {c['git_case']} | {c['wot_p50_ms']:.3f} | {c['git_p50_ms']:.3f} | {c['wot_vs_git_ratio']:.2f}x | {note} |"
        )
    lines.append("")

lines.append("## Detailed Timings & Percentiles")
lines.append("")
lines.append("| Benchmark | Subject | Case | Iters | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | mean (ms) | Metrics |")
lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
for r in records:
    lines.append(
        f"| {r['benchmark']} | {r['subject']} | {r['case']} | {r['iterations']} | "
        f"{r['min_ms']:.3f} | {r['p50_ms']:.3f} | {r['p95_ms']:.3f} | {r['p99_ms']:.3f} | {r['max_ms']:.3f} | {r['mean_ms']:.3f} | "
        f"{fmt_metrics(r.get('metrics'))} |"
    )
lines.append("")

summary_md = "\n".join(lines)
summary_path = os.path.join(out_dir, "summary.md")
with open(summary_path, "w", encoding="utf-8") as f:
    f.write(summary_md)

sys.stdout.write(summary_md)
PY
}

perf_finish_standalone() {
  if [ "$PERF_STANDALONE" = "1" ]; then
    local target_out="$PERF_OUT_DIR"
    if [ -z "$target_out" ]; then
      target_out="$PERF_TMP/out"
    fi
    perf_aggregate_reports "$PERF_RECORDS_FILE" "$target_out" "single" "$PERF_SCALE" "$PERF_VS_GIT"
  fi
}
