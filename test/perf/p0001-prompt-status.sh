#!/usr/bin/env bash
# Benchmark: `wot prompt`, `wot st`, bare `wot` vs `git status` across scaled synthetic workspaces.

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

FILES="$(perf_scale_val 200 1000 10000 50000)"
WARMUP="$(perf_scale_val 0 1 1 1)"
ITERS="$(perf_scale_val 3 5 3 3)"

export FILES WARMUP ITERS

perf_run_python <<'PY'
files = int(os.environ["FILES"])
warmup = int(os.environ["WARMUP"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
vs_git = os.environ["PERF_VS_GIT"] == "1" and os.environ["PERF_SKIP_GIT"] != "1"
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"files": files}

def populate_tree(root, count):
    dirs = max(1, (count + 99) // 100)
    for d in range(dirs):
        os.makedirs(os.path.join(root, f"pkg_{d:03d}"), exist_ok=True)
    for i in range(count):
        d = i // 100
        p = os.path.join(root, f"pkg_{d:03d}", f"mod_{i:05d}.rs")
        with open(p, "w", encoding="utf-8") as f:
            f.write(f"pub fn item_{i}() -> u32 {{ {i} }}\n")

# 1. Setup plain Wot workspace
wot_ws = os.path.join(work_dir, "wot_ws")
subprocess.run(wot_cmd("open", "perf", wot_ws, "--plain"), check=True, capture_output=True)
populate_tree(wot_ws, files)
subprocess.run(wot_cmd("st"), cwd=wot_ws, check=True, capture_output=True)
# Dirty 1 file and refresh prompt status once
with open(os.path.join(wot_ws, "pkg_000", "mod_00000.rs"), "w", encoding="utf-8") as f:
    f.write("pub fn item_0() -> u32 { 999999 }\n")
subprocess.run(wot_cmd("st"), cwd=wot_ws, check=True, capture_output=True)

metrics = {"files": files}

bench_cmd(
    case_name="wot_prompt",
    subject=subject,
    compare_group="prompt",
    command_str="wot prompt",
    cmd=wot_cmd("prompt"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_st",
    subject=subject,
    compare_group="status",
    command_str="wot st",
    cmd=wot_cmd("st"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_bare",
    subject=subject,
    compare_group="status_overview",
    command_str="wot",
    cmd=wot_cmd(),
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
    populate_tree(git_ws, files)
    subprocess.run(git_cmd("add", "-A"), cwd=git_ws, check=True, capture_output=True)
    subprocess.run(git_cmd("commit", "-q", "-m", "initial corpus"), cwd=git_ws, check=True, capture_output=True)
    with open(os.path.join(git_ws, "pkg_000", "mod_00000.rs"), "w", encoding="utf-8") as f:
        f.write("pub fn item_0() -> u32 { 999999 }\n")

    bench_cmd(
        case_name="git_status_porcelain",
        subject="git",
        compare_group="status",
        command_str="git status --porcelain",
        cmd=git_cmd("status", "--porcelain"),
        cwd=git_ws,
        warmup=warmup,
        iters=iters,
        scale_params=scale_params,
        metrics_fn=lambda _c, _r, _i: metrics,
    )

    bench_cmd(
        case_name="git_status",
        subject="git",
        compare_group="status_overview",
        command_str="git status",
        cmd=git_cmd("status"),
        cwd=git_ws,
        warmup=warmup,
        iters=iters,
        scale_params=scale_params,
        metrics_fn=lambda _c, _r, _i: metrics,
    )
PY

perf_finish_standalone
