#!/usr/bin/env bash
# Benchmark: N concurrent workspaces via `wot open --plain` vs `git clone` / `git worktree` (wall time & bytes).

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

WORKSPACES="$(perf_scale_val 2 5 10 15)"
FILES="$(perf_scale_val 15 100 500 500)"
FILE_BYTES="$(perf_scale_val 2048 8192 20972 20972)"
ITERS="$(perf_scale_val 1 2 1 1)"

export WORKSPACES FILES FILE_BYTES ITERS

perf_run_python <<'PY'
import concurrent.futures

num_ws = int(os.environ["WORKSPACES"])
num_files = int(os.environ["FILES"])
file_bytes = int(os.environ["FILE_BYTES"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
vs_git = os.environ["PERF_VS_GIT"] == "1" and os.environ["PERF_SKIP_GIT"] != "1"
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"workspaces": num_ws, "files": num_files, "file_bytes": file_bytes}

def build_corpus(root):
    dirs = max(1, (num_files + 19) // 20)
    for d in range(dirs):
        os.makedirs(os.path.join(root, f"crate_{d:02d}"), exist_ok=True)
    for i in range(num_files):
        d = i // 20
        m = i % 20
        path = os.path.join(root, f"crate_{d:02d}", f"mod_{m:02d}.rs")
        header = f"//! crate_{d:02d}::mod_{m:02d} (#{i})\npub const DATA_{i}: &[u8] = &[\n".encode()
        buf = bytearray(header)
        state = ((i + 1) * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        while len(buf) + 8 < file_bytes:
            state ^= (state >> 12) & 0xFFFFFFFFFFFFFFFF
            state ^= (state << 25) & 0xFFFFFFFFFFFFFFFF
            state ^= (state >> 27) & 0xFFFFFFFFFFFFFFFF
            val = (state * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF
            buf.extend(val.to_bytes(8, "little"))
        if len(buf) < file_bytes:
            buf.extend(b"\n" * (file_bytes - len(buf)))
        with open(path, "wb") as f:
            f.write(buf[:file_bytes])

corpus_dir = os.path.join(work_dir, "corpus")
os.makedirs(corpus_dir, exist_ok=True)
build_corpus(corpus_dir)

# Seed a bundle once so `wot open --plain` + `bundle import` + `switch` materializes the full corpus.
seed_ws = os.path.join(work_dir, "seed_ws")
subprocess.run(wot_cmd("open", "perf", seed_ws, "--plain"), check=True, capture_output=True)
shutil.copytree(corpus_dir, seed_ws, dirs_exist_ok=True)
subprocess.run(wot_cmd("st"), cwd=seed_ws, check=True, capture_output=True)
bundle_path = os.path.join(work_dir, "seed.wotbundle")
b_res = subprocess.run(
    wot_cmd("--json", "bundle", "create", "@", "-o", bundle_path),
    cwd=seed_ws,
    check=True,
    capture_output=True,
    text=True,
)
seed_cid = json.loads(b_res.stdout)["change_ids"][0]

# 1 & 2. N concurrent `wot open --plain` followed by tree materialization + edit + `wot st`
open_samples = []
open_metrics = {}
mat_samples = []
mat_metrics = {}
for it in range(iters):
    batch_dir = os.path.join(work_dir, f"wot_ws_{it}")
    os.makedirs(batch_dir, exist_ok=True)

    def do_open(idx):
        ws = os.path.join(batch_dir, f"ws_{idx:02d}")
        subprocess.run(wot_cmd("open", "perf", ws, "--plain"), check=True, capture_output=True)

    def do_materialize(idx):
        ws = os.path.join(batch_dir, f"ws_{idx:02d}")
        subprocess.run(wot_cmd("bundle", "import", bundle_path), cwd=ws, check=True, capture_output=True)
        subprocess.run(wot_cmd("switch", seed_cid), cwd=ws, check=True, capture_output=True)
        with open(os.path.join(ws, "crate_00", "mod_00.rs"), "a", encoding="utf-8") as f:
            f.write(f"// agent {idx}\n")
        subprocess.run(wot_cmd("st"), cwd=ws, check=True, capture_output=True)

    t0 = time.perf_counter_ns()
    with concurrent.futures.ThreadPoolExecutor(max_workers=num_ws) as ex:
        list(ex.map(do_open, range(num_ws)))
    t1 = time.perf_counter_ns()
    open_metrics = measure_tree_bytes(batch_dir)
    open_metrics["workspaces"] = num_ws

    t2 = time.perf_counter_ns()
    with concurrent.futures.ThreadPoolExecutor(max_workers=num_ws) as ex:
        list(ex.map(do_materialize, range(num_ws)))
    t3 = time.perf_counter_ns()

    open_samples.append(t1 - t0)
    mat_samples.append((t1 - t0) + (t3 - t2))
    mat_metrics = measure_tree_bytes(batch_dir)
    mat_metrics["workspaces"] = num_ws
    shutil.rmtree(batch_dir)

emit_record(
    case_name="wot_open_plain",
    subject=subject,
    compare_group="workspaces_open",
    command_str=f"{num_ws}x wot open --plain",
    warmup=0,
    samples_ns=open_samples,
    scale_params=scale_params,
    metrics=open_metrics,
)

emit_record(
    case_name="wot_open_materialize",
    subject=subject,
    compare_group="workspaces_materialize",
    command_str=f"{num_ws}x wot open --plain + materialize + edit + st",
    warmup=0,
    samples_ns=mat_samples,
    scale_params=scale_params,
    metrics=mat_metrics,
)

if vs_git:
    origin_git = os.path.join(work_dir, "origin_git")
    os.makedirs(origin_git, exist_ok=True)
    shutil.copytree(corpus_dir, origin_git, dirs_exist_ok=True)
    subprocess.run(git_cmd("init", "-q"), cwd=origin_git, check=True, capture_output=True)
    subprocess.run(git_cmd("add", "-A"), cwd=origin_git, check=True, capture_output=True)
    subprocess.run(git_cmd("commit", "-q", "-m", "initial corpus"), cwd=origin_git, check=True, capture_output=True)
    origin_url = f"file://{origin_git}"

    # 3. N concurrent `git clone` + edit 1 file + `git status --porcelain`
    clone_samples = []
    clone_metrics = {}
    for it in range(iters):
        batch_dir = os.path.join(work_dir, f"git_clone_{it}")
        os.makedirs(batch_dir, exist_ok=True)

        def do_clone(idx):
            dst = os.path.join(batch_dir, f"ws_{idx:02d}")
            subprocess.run(git_cmd("clone", "-q", origin_url, dst), check=True, capture_output=True)
            with open(os.path.join(dst, "crate_00", "mod_00.rs"), "a", encoding="utf-8") as f:
                f.write(f"// agent {idx}\n")
            subprocess.run(git_cmd("status", "--porcelain"), cwd=dst, check=True, capture_output=True)

        t0 = time.perf_counter_ns()
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_ws) as ex:
            list(ex.map(do_clone, range(num_ws)))
        t1 = time.perf_counter_ns()
        clone_samples.append(t1 - t0)
        clone_metrics = measure_tree_bytes(batch_dir)
        clone_metrics["workspaces"] = num_ws
        shutil.rmtree(batch_dir)

    emit_record(
        case_name="git_clone_concurrent",
        subject="git",
        compare_group="workspaces_materialize",
        command_str=f"{num_ws}x git clone + edit + status",
        warmup=0,
        samples_ns=clone_samples,
        scale_params=scale_params,
        metrics=clone_metrics,
    )

    # 4. 1 `git clone` + N `git worktree add` + concurrent edit + `git status --porcelain`
    wt_samples = []
    wt_metrics = {}
    for it in range(iters):
        batch_dir = os.path.join(work_dir, f"git_wt_{it}")
        main_wt = os.path.join(batch_dir, "main_wt")
        wts_dir = os.path.join(batch_dir, "worktrees")
        os.makedirs(wts_dir, exist_ok=True)

        def edit_wt(idx):
            dst = os.path.join(wts_dir, f"wt_{idx:02d}")
            with open(os.path.join(dst, "crate_00", "mod_00.rs"), "a", encoding="utf-8") as f:
                f.write(f"// agent {idx}\n")
            subprocess.run(git_cmd("status", "--porcelain"), cwd=dst, check=True, capture_output=True)

        t0 = time.perf_counter_ns()
        subprocess.run(git_cmd("clone", "-q", origin_url, main_wt), check=True, capture_output=True)
        for idx in range(num_ws):
            dst = os.path.join(wts_dir, f"wt_{idx:02d}")
            subprocess.run(
                git_cmd("worktree", "add", "-q", "-b", f"agent-{idx:02d}", dst),
                cwd=main_wt,
                check=True,
                capture_output=True,
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_ws) as ex:
            list(ex.map(edit_wt, range(num_ws)))
        t1 = time.perf_counter_ns()
        wt_samples.append(t1 - t0)
        wt_metrics = measure_tree_bytes(batch_dir)
        wt_metrics["workspaces"] = num_ws
        shutil.rmtree(batch_dir)

    emit_record(
        case_name="git_worktree_add",
        subject="git",
        compare_group="workspaces_materialize",
        command_str=f"git clone + {num_ws}x git worktree add + edit + status",
        warmup=0,
        samples_ns=wt_samples,
        scale_params=scale_params,
        metrics=wt_metrics,
    )
PY

perf_finish_standalone
