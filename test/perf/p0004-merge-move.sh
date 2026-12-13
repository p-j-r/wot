#!/usr/bin/env bash
# Benchmark: creating stacked changes and running `wot move --onto` vs `git rebase`.

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

STACK_DEPTH="$(perf_scale_val 3 5 10 20)"
BASE_FILES="$(perf_scale_val 10 100 300 500)"
WARMUP="$(perf_scale_val 0 1 1 1)"
ITERS="$(perf_scale_val 2 3 3 3)"

export STACK_DEPTH BASE_FILES WARMUP ITERS

perf_run_python <<'PY'
stack_depth = int(os.environ["STACK_DEPTH"])
base_files = int(os.environ["BASE_FILES"])
warmup = int(os.environ["WARMUP"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
vs_git = os.environ["PERF_VS_GIT"] == "1" and os.environ["PERF_SKIP_GIT"] != "1"
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"stack_depth": stack_depth, "base_files": base_files}

def write_base_files(root, count):
    for i in range(count):
        p = os.path.join(root, f"base_{i:04d}.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write(f"base content {i}\n")

def copy_wot_ws(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    wtoml = os.path.join(dst, ".wot-ws", "workspace.toml")
    with open(wtoml, "r", encoding="utf-8") as f:
        txt = f.read()
    txt = txt.replace(src, dst)
    with open(wtoml, "w", encoding="utf-8") as f:
        f.write(txt)

def current_prefix(ws):
    r = subprocess.run(wot_cmd("--json", "st"), cwd=ws, check=True, capture_output=True, text=True)
    return json.loads(r.stdout)["current_prefix"]

# 1. Build base template workspace for `wot_create_stack`
tmpl_base = os.path.join(work_dir, "tmpl_base")
subprocess.run(wot_cmd("open", "perf", tmpl_base, "--plain"), check=True, capture_output=True)
write_base_files(tmpl_base, base_files)
subprocess.run(wot_cmd("st"), cwd=tmpl_base, check=True, capture_output=True)

create_samples = []
for w_or_i in range(warmup + iters):
    ws = os.path.join(work_dir, f"ws_create_{w_or_i}")
    copy_wot_ws(tmpl_base, ws)
    t0 = time.perf_counter_ns()
    for s in range(stack_depth):
        subprocess.run(wot_cmd("start", "-m", f"stack {s}"), cwd=ws, check=True, capture_output=True)
        with open(os.path.join(ws, f"stack_{s:02d}.txt"), "w", encoding="utf-8") as f:
            f.write(f"stack change {s}\n")
        subprocess.run(wot_cmd("st"), cwd=ws, check=True, capture_output=True)
    t1 = time.perf_counter_ns()
    if w_or_i >= warmup:
        create_samples.append(t1 - t0)
    shutil.rmtree(ws)

emit_record(
    case_name="wot_create_stack",
    subject=subject,
    compare_group="create_stack",
    command_str=f"{stack_depth}x (wot start + edit + wot st)",
    warmup=warmup,
    samples_ns=create_samples,
    scale_params=scale_params,
    metrics={"commits": stack_depth, "files": base_files},
)

# 2. Build template workspace with target branch + stacked changes off main@1 for `wot move --onto`
tmpl_move = os.path.join(work_dir, "tmpl_move")
copy_wot_ws(tmpl_base, tmpl_move)
subprocess.run(wot_cmd("start", "main@1", "-m", "target base"), cwd=tmpl_move, check=True, capture_output=True)
with open(os.path.join(tmpl_move, "target_only.txt"), "w", encoding="utf-8") as f:
    f.write("target branch work\n")
target_prefix = current_prefix(tmpl_move)

stack_prefixes = []
for s in range(stack_depth):
    if s == 0:
        subprocess.run(wot_cmd("start", "main@1", "-m", f"stack {s}"), cwd=tmpl_move, check=True, capture_output=True)
    else:
        subprocess.run(wot_cmd("start", "-m", f"stack {s}"), cwd=tmpl_move, check=True, capture_output=True)
    with open(os.path.join(tmpl_move, f"stack_{s:02d}.txt"), "w", encoding="utf-8") as f:
        f.write(f"stack item {s}\n")
    stack_prefixes.append(current_prefix(tmpl_move))

move_samples = []
for w_or_i in range(warmup + iters):
    ws = os.path.join(work_dir, f"ws_move_{w_or_i}")
    copy_wot_ws(tmpl_move, ws)
    t0 = time.perf_counter_ns()
    onto = target_prefix
    for cid_prefix in stack_prefixes:
        subprocess.run(wot_cmd("move", cid_prefix, "--onto", onto), cwd=ws, check=True, capture_output=True)
        onto = cid_prefix
    t1 = time.perf_counter_ns()
    if w_or_i >= warmup:
        move_samples.append(t1 - t0)
    shutil.rmtree(ws)

emit_record(
    case_name="wot_move_onto",
    subject=subject,
    compare_group="move_rebase",
    command_str=f"{stack_depth}x wot move --onto",
    warmup=warmup,
    samples_ns=move_samples,
    scale_params=scale_params,
    metrics={"commits": stack_depth, "files": base_files},
)

if vs_git:
    git_tmpl_base = os.path.join(work_dir, "git_tmpl_base")
    os.makedirs(git_tmpl_base, exist_ok=True)
    subprocess.run(git_cmd("init", "-q"), cwd=git_tmpl_base, check=True, capture_output=True)
    write_base_files(git_tmpl_base, base_files)
    subprocess.run(git_cmd("add", "-A"), cwd=git_tmpl_base, check=True, capture_output=True)
    subprocess.run(git_cmd("commit", "-q", "-m", "base"), cwd=git_tmpl_base, check=True, capture_output=True)

    git_create_samples = []
    for w_or_i in range(warmup + iters):
        repo = os.path.join(work_dir, f"git_create_{w_or_i}")
        shutil.copytree(git_tmpl_base, repo)
        t0 = time.perf_counter_ns()
        subprocess.run(git_cmd("checkout", "-q", "-b", "feature"), cwd=repo, check=True, capture_output=True)
        for s in range(stack_depth):
            with open(os.path.join(repo, f"stack_{s:02d}.txt"), "w", encoding="utf-8") as f:
                f.write(f"stack change {s}\n")
            subprocess.run(git_cmd("add", f"stack_{s:02d}.txt"), cwd=repo, check=True, capture_output=True)
            subprocess.run(git_cmd("commit", "-q", "-m", f"stack {s}"), cwd=repo, check=True, capture_output=True)
        t1 = time.perf_counter_ns()
        if w_or_i >= warmup:
            git_create_samples.append(t1 - t0)
        shutil.rmtree(repo)

    emit_record(
        case_name="git_create_stack",
        subject="git",
        compare_group="create_stack",
        command_str=f"git checkout -b + {stack_depth}x (add + commit)",
        warmup=warmup,
        samples_ns=git_create_samples,
        scale_params=scale_params,
        metrics={"commits": stack_depth, "files": base_files},
    )

    git_tmpl_move = os.path.join(work_dir, "git_tmpl_move")
    shutil.copytree(git_tmpl_base, git_tmpl_move)
    subprocess.run(git_cmd("checkout", "-q", "-b", "target"), cwd=git_tmpl_move, check=True, capture_output=True)
    with open(os.path.join(git_tmpl_move, "target_only.txt"), "w", encoding="utf-8") as f:
        f.write("target branch work\n")
    subprocess.run(git_cmd("add", "target_only.txt"), cwd=git_tmpl_move, check=True, capture_output=True)
    subprocess.run(git_cmd("commit", "-q", "-m", "target base"), cwd=git_tmpl_move, check=True, capture_output=True)

    subprocess.run(git_cmd("checkout", "-q", "-b", "feature", "main"), cwd=git_tmpl_move, check=True, capture_output=True)
    for s in range(stack_depth):
        with open(os.path.join(git_tmpl_move, f"stack_{s:02d}.txt"), "w", encoding="utf-8") as f:
            f.write(f"stack item {s}\n")
        subprocess.run(git_cmd("add", f"stack_{s:02d}.txt"), cwd=git_tmpl_move, check=True, capture_output=True)
        subprocess.run(git_cmd("commit", "-q", "-m", f"stack {s}"), cwd=git_tmpl_move, check=True, capture_output=True)

    git_rebase_samples = []
    for w_or_i in range(warmup + iters):
        repo = os.path.join(work_dir, f"git_rebase_{w_or_i}")
        shutil.copytree(git_tmpl_move, repo)
        t0 = time.perf_counter_ns()
        subprocess.run(git_cmd("rebase", "-q", "--onto", "target", "main", "feature"), cwd=repo, check=True, capture_output=True)
        t1 = time.perf_counter_ns()
        if w_or_i >= warmup:
            git_rebase_samples.append(t1 - t0)
        shutil.rmtree(repo)

    emit_record(
        case_name="git_rebase_onto",
        subject="git",
        compare_group="move_rebase",
        command_str=f"git rebase --onto target main feature ({stack_depth} commits)",
        warmup=warmup,
        samples_ns=git_rebase_samples,
        scale_params=scale_params,
        metrics={"commits": stack_depth, "files": base_files},
    )
PY

perf_finish_standalone
