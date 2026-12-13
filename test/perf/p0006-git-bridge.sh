#!/usr/bin/env bash
# Benchmark: `wot-git import` + `wot verify --strict` + `wot-git export` + `git fsck --strict` round-trip.

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

COMMITS="$(perf_scale_val 15 50 200 500)"
FILES="$(perf_scale_val 10 30 80 150)"
WARMUP="$(perf_scale_val 0 1 1 1)"
ITERS="$(perf_scale_val 2 3 3 3)"

export COMMITS FILES WARMUP ITERS

perf_run_python <<'PY'
commits = int(os.environ["COMMITS"])
files = int(os.environ["FILES"])
warmup = int(os.environ["WARMUP"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
vs_git = os.environ["PERF_VS_GIT"] == "1" and os.environ["PERF_SKIP_GIT"] != "1"
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"commits": commits, "files": files}

# Create source bare git repository with fast-import (including side branch merge and exec script)
src_git = os.path.join(work_dir, "src.git")
os.makedirs(src_git, exist_ok=True)
subprocess.run(git_cmd("--git-dir", src_git, "init", "--bare", "-q"), check=True, capture_output=True)

chunks = []
ts = 1700000000
side_commits = max(1, min(4, commits // 5))
main_commits = max(2, commits - side_commits)

for c in range(1, main_commits):
    chunks.append("commit refs/heads/main\n")
    chunks.append(f"mark :{c}\n")
    chunks.append(f"author Perf Author <perf@example.com> {ts + c * 60} +0000\n")
    chunks.append(f"committer Perf Author <perf@example.com> {ts + c * 60} +0000\n")
    msg = f"main commit {c}\n"
    chunks.append(f"data {len(msg)}\n{msg}")
    if c > 1:
        chunks.append(f"from :{c - 1}\n")
    fidx = (c - 1) % files
    mode = "100755" if fidx == 0 else "100644"
    body = f"#!/bin/sh\n# v{c}\necho {c}\n" if fidx == 0 else f"module {fidx} rev {c}\n"
    chunks.append(f"M {mode} inline src/mod_{fidx:03d}.txt\n")
    chunks.append(f"data {len(body)}\n{body}")

# Side branch off commit 1, merged into main at final commit
mark = main_commits
for s in range(side_commits):
    chunks.append("commit refs/heads/side\n")
    chunks.append(f"mark :{mark}\n")
    chunks.append(f"author Side Dev <side@example.com> {ts + (mark) * 60} +0000\n")
    chunks.append(f"committer Side Dev <side@example.com> {ts + (mark) * 60} +0000\n")
    msg = f"side commit {s + 1}\n"
    chunks.append(f"data {len(msg)}\n{msg}")
    chunks.append(f"from :{1 if s == 0 else mark - 1}\n")
    body = f"side work {s + 1}\n"
    chunks.append(f"M 100644 inline side/feature_{s:02d}.txt\n")
    chunks.append(f"data {len(body)}\n{body}")
    mark += 1

merge_mark = mark
chunks.append("commit refs/heads/main\n")
chunks.append(f"mark :{merge_mark}\n")
chunks.append(f"author Perf Author <perf@example.com> {ts + (merge_mark + 1) * 60} +0000\n")
chunks.append(f"committer Perf Author <perf@example.com> {ts + (merge_mark + 1) * 60} +0000\n")
mmsg = "Merge branch 'side'\n"
chunks.append(f"data {len(mmsg)}\n{mmsg}")
chunks.append(f"from :{main_commits - 1}\n")
chunks.append(f"merge :{mark - 1}\n")
for s in range(side_commits):
    body = f"side work {s + 1}\n"
    chunks.append(f"M 100644 inline side/feature_{s:02d}.txt\n")
    chunks.append(f"data {len(body)}\n{body}")

subprocess.run(
    git_cmd("--git-dir", src_git, "fast-import", "--quiet"),
    input="".join(chunks).encode("utf-8"),
    check=True,
    capture_output=True,
)
src_tip = subprocess.check_output(
    git_cmd("--git-dir", src_git, "rev-parse", "refs/heads/main"),
    text=True,
).strip()

import_samples = []
verify_samples = []
export_samples = []
fsck_samples = []
roundtrip_samples = []
verify_objs = 0

for w_or_i in range(warmup + iters):
    is_warmup = w_or_i < warmup
    store_dir = os.path.join(work_dir, f"store_{w_or_i}")
    out_git = os.path.join(work_dir, f"out_{w_or_i}.git")
    for p in (store_dir, out_git):
        if os.path.exists(p):
            shutil.rmtree(p)

    t0 = time.perf_counter_ns()
    subprocess.run(
        wot_git_cmd("import", "--store", store_dir, "--repo", "bridge", "--source", src_git),
        check=True,
        capture_output=True,
    )
    t1 = time.perf_counter_ns()
    vres = subprocess.run(
        wot_cmd("verify", "--store", store_dir, "--strict", "--json"),
        check=True,
        capture_output=True,
        text=True,
    )
    t2 = time.perf_counter_ns()
    subprocess.run(
        wot_git_cmd("export", "--store", store_dir, "--repo", "bridge", "--target", out_git),
        check=True,
        capture_output=True,
    )
    t3 = time.perf_counter_ns()
    subprocess.run(
        git_cmd("--git-dir", out_git, "fsck", "--strict"),
        check=True,
        capture_output=True,
    )
    t4 = time.perf_counter_ns()

    exp_tip = subprocess.check_output(
        git_cmd("--git-dir", out_git, "rev-parse", "refs/heads/main"),
        text=True,
    ).strip()
    if exp_tip != src_tip:
        raise RuntimeError(f"Round-trip SHA-1 mismatch: expected {src_tip}, got {exp_tip}")

    if not is_warmup:
        import_samples.append(t1 - t0)
        verify_samples.append(t2 - t1)
        export_samples.append(t3 - t2)
        fsck_samples.append(t4 - t3)
        roundtrip_samples.append(t4 - t0)
        verify_objs = int(json.loads(vres.stdout).get("objects_scanned", 0))

    shutil.rmtree(store_dir)
    shutil.rmtree(out_git)

metrics = {"commits": commits, "objects_scanned": verify_objs}

emit_record(
    case_name="wot_git_import",
    subject=subject,
    compare_group="bridge_import",
    command_str="wot-git import --store <dir> --repo bridge --source <git>",
    warmup=warmup,
    samples_ns=import_samples,
    scale_params=scale_params,
    metrics={"commits": commits},
)

emit_record(
    case_name="wot_verify_strict",
    subject=subject,
    compare_group="bridge_verify",
    command_str="wot verify --store <dir> --strict --json",
    warmup=warmup,
    samples_ns=verify_samples,
    scale_params=scale_params,
    metrics=metrics,
)

emit_record(
    case_name="wot_git_export",
    subject=subject,
    compare_group="bridge_export",
    command_str="wot-git export --store <dir> --repo bridge --target <out.git>",
    warmup=warmup,
    samples_ns=export_samples,
    scale_params=scale_params,
    metrics={"commits": commits},
)

emit_record(
    case_name="wot_bridge_roundtrip",
    subject=subject,
    compare_group="bridge_roundtrip",
    command_str="import + verify --strict + export + fsck --strict",
    warmup=warmup,
    samples_ns=roundtrip_samples,
    scale_params=scale_params,
    metrics=metrics,
)

if os.environ.get("PERF_SKIP_GIT") != "1":
    emit_record(
        case_name="git_fsck_strict",
        subject="git",
        compare_group="bridge_verify",
        command_str="git fsck --strict",
        warmup=warmup,
        samples_ns=fsck_samples,
        scale_params=scale_params,
        metrics={"commits": commits},
    )

if vs_git:
    src_url = f"file://{src_git}"
    clone_samples = []
    for w_or_i in range(warmup + iters):
        mirror = os.path.join(work_dir, f"mirror_{w_or_i}.git")
        if os.path.exists(mirror):
            shutil.rmtree(mirror)
        t0 = time.perf_counter_ns()
        subprocess.run(git_cmd("clone", "--bare", "-q", src_url, mirror), check=True, capture_output=True)
        t1 = time.perf_counter_ns()
        if w_or_i >= warmup:
            clone_samples.append(t1 - t0)
        shutil.rmtree(mirror)

    emit_record(
        case_name="git_clone_bare",
        subject="git",
        compare_group="bridge_import",
        command_str="git clone --bare -q <src.git> <mirror.git>",
        warmup=warmup,
        samples_ns=clone_samples,
        scale_params=scale_params,
        metrics={"commits": commits},
    )
PY

perf_finish_standalone
