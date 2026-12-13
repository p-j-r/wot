#!/usr/bin/env bash
# Benchmark: `wot graph -r ...` revset queries vs `git log` across scaled history.

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

COMMITS="$(perf_scale_val 8 50 150 300)"
WARMUP="$(perf_scale_val 0 1 1 1)"
ITERS="$(perf_scale_val 3 5 5 5)"

export COMMITS WARMUP ITERS

perf_run_python <<'PY'
commits = int(os.environ["COMMITS"])
warmup = int(os.environ["WARMUP"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
vs_git = os.environ["PERF_VS_GIT"] == "1" and os.environ["PERF_SKIP_GIT"] != "1"
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"commits": commits}
metrics = {"commits": commits}

# 1. Build plain Wot workspace with `commits` stacked changes
wot_ws = os.path.join(work_dir, "wot_ws")
subprocess.run(wot_cmd("open", "perf", wot_ws, "--plain"), check=True, capture_output=True)
for i in range(commits):
    subprocess.run(wot_cmd("start", "-m", f"change {i}"), cwd=wot_ws, check=True, capture_output=True)
    with open(os.path.join(wot_ws, f"c_{i:04d}.txt"), "w", encoding="utf-8") as f:
        f.write(f"revision {i}\n")
    subprocess.run(wot_cmd("st"), cwd=wot_ws, check=True, capture_output=True)

tip_res = subprocess.run(wot_cmd("--json", "st"), cwd=wot_ws, check=True, capture_output=True, text=True)
tip_prefix = json.loads(tip_res.stdout)["current_prefix"]

bench_cmd(
    case_name="wot_graph_mine",
    subject=subject,
    compare_group="revset_author",
    command_str="wot graph -r 'mine()'",
    cmd=wot_cmd("graph", "-r", "mine()"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_graph_ancestors",
    subject=subject,
    compare_group="revset_ancestors",
    command_str=f"wot graph -r 'ancestors({tip_prefix})'",
    cmd=wot_cmd("graph", "-r", f"ancestors({tip_prefix})"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_graph_range",
    subject=subject,
    compare_group="revset_range",
    command_str=f"wot graph -r 'main..{tip_prefix}'",
    cmd=wot_cmd("graph", "-r", f"main..{tip_prefix}"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    metrics_fn=lambda _c, _r, _i: metrics,
)

if vs_git:
    git_ws = os.path.join(work_dir, "git_ws")
    os.makedirs(git_ws, exist_ok=True)
    subprocess.run(git_cmd("init", "-q"), cwd=git_ws, check=True, capture_output=True)

    chunks = []
    ts = 1700000000
    gmsg = "genesis\n"
    gbody = "hi\n"
    chunks.append(
        "commit refs/heads/main\n"
        "mark :1\n"
        f"author Perf Author <perf@example.com> {ts} +0000\n"
        f"committer Perf Author <perf@example.com> {ts} +0000\n"
        f"data {len(gmsg)}\n{gmsg}"
        f"M 100644 inline README.md\n"
        f"data {len(gbody)}\n{gbody}"
    )
    for i in range(commits):
        mark = i + 2
        parent = 1 if i == 0 else mark - 1
        msg = f"change {i}\n"
        body = f"revision {i}\n"
        chunks.append("commit refs/heads/feature\n")
        chunks.append(f"mark :{mark}\n")
        chunks.append(f"author Perf Author <perf@example.com> {ts + (i + 1) * 60} +0000\n")
        chunks.append(f"committer Perf Author <perf@example.com> {ts + (i + 1) * 60} +0000\n")
        chunks.append(f"data {len(msg)}\n{msg}")
        chunks.append(f"from :{parent}\n")
        chunks.append(f"M 100644 inline c_{i:04d}.txt\n")
        chunks.append(f"data {len(body)}\n{body}")

    subprocess.run(
        git_cmd("fast-import", "--quiet"),
        cwd=git_ws,
        input="".join(chunks).encode("utf-8"),
        check=True,
        capture_output=True,
    )
    subprocess.run(git_cmd("checkout", "-q", "feature"), cwd=git_ws, check=True, capture_output=True)

    bench_cmd(
        case_name="git_log_author",
        subject="git",
        compare_group="revset_author",
        command_str="git log --author='Perf Author' --oneline",
        cmd=git_cmd("log", "--author=Perf Author", "--oneline"),
        cwd=git_ws,
        warmup=warmup,
        iters=iters,
        scale_params=scale_params,
        metrics_fn=lambda _c, _r, _i: metrics,
    )

    bench_cmd(
        case_name="git_log_ancestors",
        subject="git",
        compare_group="revset_ancestors",
        command_str="git log --oneline HEAD",
        cmd=git_cmd("log", "--oneline", "HEAD"),
        cwd=git_ws,
        warmup=warmup,
        iters=iters,
        scale_params=scale_params,
        metrics_fn=lambda _c, _r, _i: metrics,
    )

    bench_cmd(
        case_name="git_log_range",
        subject="git",
        compare_group="revset_range",
        command_str="git log --oneline main..HEAD",
        cmd=git_cmd("log", "--oneline", "main..HEAD"),
        cwd=git_ws,
        warmup=warmup,
        iters=iters,
        scale_params=scale_params,
        metrics_fn=lambda _c, _r, _i: metrics,
    )
PY

perf_finish_standalone
