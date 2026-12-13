#!/usr/bin/env bash
# Benchmark: `wot-git import` ingest + `wot verify --store ... --full --strict` throughput vs `git fsck --strict --full`.

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

COMMITS="$(perf_scale_val 15 50 200 500)"
FILES="$(perf_scale_val 10 25 50 100)"
BLOB_BYTES="$(perf_scale_val 1024 2048 4096 4096)"
WARMUP="$(perf_scale_val 0 1 1 1)"
ITERS="$(perf_scale_val 2 3 3 3)"

export COMMITS FILES BLOB_BYTES WARMUP ITERS

perf_run_python <<'PY'
commits = int(os.environ["COMMITS"])
files = int(os.environ["FILES"])
blob_bytes = int(os.environ["BLOB_BYTES"])
warmup = int(os.environ["WARMUP"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
vs_git = os.environ["PERF_VS_GIT"] == "1" and os.environ["PERF_SKIP_GIT"] != "1"
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"commits": commits, "files": files, "blob_bytes": blob_bytes}

# Build synthetic bare git repo via git fast-import
src_git = os.path.join(work_dir, "src.git")
os.makedirs(src_git, exist_ok=True)
subprocess.run(git_cmd("--git-dir", src_git, "init", "--bare", "-q"), check=True, capture_output=True)

chunks = []
ts = 1700000000
pad_len = max(64, blob_bytes)
for c in range(1, commits + 1):
    chunks.append("commit refs/heads/main\n")
    chunks.append(f"mark :{c}\n")
    chunks.append(f"author Perf Author <perf@example.com> {ts + c * 60} +0000\n")
    chunks.append(f"committer Perf Author <perf@example.com> {ts + c * 60} +0000\n")
    msg = f"commit {c}\n"
    chunks.append(f"data {len(msg)}\n{msg}")
    if c > 1:
        chunks.append(f"from :{c - 1}\n")
    fidx = (c - 1) % files
    body = (f"// commit {c} file {fidx}\n" + ("x" * pad_len))[:pad_len] + "\n"
    chunks.append(f"M 100644 inline src/file_{fidx:03d}.rs\n")
    chunks.append(f"data {len(body)}\n{body}")

subprocess.run(
    git_cmd("--git-dir", src_git, "fast-import", "--quiet"),
    input="".join(chunks).encode("utf-8"),
    check=True,
    capture_output=True,
)

# 1. `wot-git import` ingest throughput
import_samples = []
last_store = None
import_metrics = {}
for w_or_i in range(warmup + iters):
    is_warmup = w_or_i < warmup
    store_dir = os.path.join(work_dir, f"store_{w_or_i}")
    if os.path.exists(store_dir):
        shutil.rmtree(store_dir)
    t0 = time.perf_counter_ns()
    res = subprocess.run(
        wot_git_cmd("import", "--store", store_dir, "--repo", "perf", "--source", src_git),
        check=True,
        capture_output=True,
        text=True,
    )
    t1 = time.perf_counter_ns()
    if not is_warmup:
        dt = t1 - t0
        import_samples.append(dt)
        rep = json.loads(res.stdout)
        tree_bytes = measure_tree_bytes(store_dir)
        secs = dt / 1_000_000_000.0
        import_metrics = {
            "commits": rep.get("imported", commits),
            "commits_per_sec": round(rep.get("imported", commits) / secs, 2) if secs > 0 else 0.0,
            "apparent_bytes": tree_bytes["apparent_bytes"],
            "physical_bytes": tree_bytes["physical_bytes"],
        }
    if last_store and last_store != store_dir and os.path.exists(last_store):
        shutil.rmtree(last_store)
    last_store = store_dir

emit_record(
    case_name="wot_git_import",
    subject=subject,
    compare_group="store_import",
    command_str="wot-git import --store <dir> --repo perf --source <git>",
    warmup=warmup,
    samples_ns=import_samples,
    scale_params=scale_params,
    metrics=import_metrics,
)

# 2. `wot verify --store ... --full --strict` throughput
def verify_metrics(_ctx, res, _idx):
    rep = json.loads(res.stdout)
    objs = int(rep.get("objects_scanned", 0))
    return {"objects_scanned": objs, "refs_checked": int(rep.get("refs_checked", 0))}

verify_rec = bench_cmd(
    case_name="wot_verify_full_strict",
    subject=subject,
    compare_group="store_verify",
    command_str="wot verify --store <dir> --full --strict --json",
    cmd=wot_cmd("verify", "--store", last_store, "--full", "--strict", "--json"),
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    metrics_fn=verify_metrics,
)

# Attach objects/sec to verify record in records.jsonl (re-read/rewrite last line cleanly)
p50_s = verify_rec["p50_ms"] / 1000.0
objs = verify_rec["metrics"].get("objects_scanned", 0)
if p50_s > 0 and objs > 0:
    with open(os.environ["PERF_RECORDS_FILE"], "r", encoding="utf-8") as f:
        lines = f.readlines()
    last = json.loads(lines[-1])
    last["metrics"]["objects_per_sec"] = round(objs / p50_s, 1)
    lines[-1] = json.dumps(last) + "\n"
    with open(os.environ["PERF_RECORDS_FILE"], "w", encoding="utf-8") as f:
        f.writelines(lines)

if vs_git:
    bench_cmd(
        case_name="git_fsck_strict",
        subject="git",
        compare_group="store_verify",
        command_str="git fsck --strict --full",
        cmd=git_cmd("--git-dir", src_git, "fsck", "--strict", "--full"),
        warmup=warmup,
        iters=iters,
        scale_params=scale_params,
        metrics_fn=lambda _c, _r, _i: {"commits": commits},
    )
PY

perf_finish_standalone
