#!/usr/bin/env bash
# Benchmark: `wot search`, `wot symbols --prefix`, `wot inspect --map --detail brief`,
# and `wot inspect --impact` over a warmed multi-package code graph with a live `@` overlay.

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"

perf_parse_bench_args "$@"
perf_init_env

FILES="$(perf_scale_val 60 300 1500 5000)"
PKGS="$(perf_scale_val 5 12 30 50)"
WARMUP="$(perf_scale_val 0 1 1 1)"
ITERS="$(perf_scale_val 3 5 3 3)"

export FILES PKGS WARMUP ITERS

perf_run_python <<'PY'
import struct

files = int(os.environ["FILES"])
pkgs = int(os.environ["PKGS"])
warmup = int(os.environ["WARMUP"])
iters = int(os.environ["ITERS"])
subject = os.environ["PERF_SUBJECT"]
work_dir = os.path.join(os.environ["PERF_TMP"], "work")
scale_params = {"files": files, "packages": pkgs}

def encode_frame(obj):
    raw = json.dumps(obj).encode("utf-8")
    return struct.pack(">II", 4 + len(raw), len(raw)) + raw

def decode_frames(buf):
    out, pos = [], 0
    while pos + 8 <= len(buf):
        flen, jlen = struct.unpack(">II", buf[pos:pos + 8])
        out.append(json.loads(buf[pos + 8:pos + 8 + jlen].decode("utf-8")))
        pos += 8 + flen - 4
    return out

def populate_code_graph_corpus(root, total_files, total_pkgs):
    rust_pkgs = max(2, (total_pkgs * 3) // 5)
    ts_pkgs = max(1, total_pkgs - rust_pkgs)
    actual_pkgs = rust_pkgs + ts_pkgs

    # Reserve ~10% (at least 3) for non-manifest apps/worker/*.erl files
    erl_files = max(3, total_files // 10)
    pkg_source_budget = max(actual_pkgs, total_files - erl_files)
    rust_files = max(rust_pkgs, (pkg_source_budget * rust_pkgs) // actual_pkgs)
    ts_files = max(ts_pkgs, pkg_source_budget - rust_files)

    os.makedirs(os.path.join(root, ".wot", "checks"), exist_ok=True)
    with open(os.path.join(root, "OWNERS"), "w", encoding="utf-8") as f:
        f.write('owners = ["alice"]\n')
    with open(os.path.join(root, ".wot", "checks", "core.toml"), "w", encoding="utf-8") as f:
        f.write(
            'name = "cargo-core"\n'
            'kind = "test"\n'
            'cmd = ["cargo", "test"]\n'
            'inputs = ["crates/**"]\n'
            'package_adapter = "cargo"\n'
        )

    cargo_members = [f'"crates/pkg_{p:03d}"' for p in range(rust_pkgs)]
    with open(os.path.join(root, "Cargo.toml"), "w", encoding="utf-8") as f:
        f.write("[workspace]\nmembers = [" + ", ".join(cargo_members) + ']\nresolver = "2"\n')

    with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as f:
        json.dump({"name": "perf-monorepo", "private": True, "workspaces": ["packages/*"]}, f)

    # 1. Populate Rust packages with cross-crate dependency chain (pkg_i -> pkg_000)
    per_rust = [rust_files // rust_pkgs + (1 if i < (rust_files % rust_pkgs) else 0) for i in range(rust_pkgs)]
    rs_idx = 0
    for p in range(rust_pkgs):
        pdir = os.path.join(root, "crates", f"pkg_{p:03d}")
        sdir = os.path.join(pdir, "src")
        os.makedirs(sdir, exist_ok=True)
        deps = ""
        if p > 0:
            deps = '[dependencies]\npkg_000 = { path = "../pkg_000" }\n'
        with open(os.path.join(pdir, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write(
                f'[package]\nname = "pkg_{p:03d}"\nversion = "0.1.0"\nedition = "2021"\n\n{deps}'
            )

        mod_names = []
        count_here = max(1, per_rust[p])
        for local_i in range(count_here):
            mname = f"mod_{rs_idx:05d}"
            mod_names.append(mname)
            fn_name = f"compute_step_{rs_idx:05d}"
            body_lines = []
            if p > 0 and local_i == 0:
                body_lines.append("use pkg_000::mod_00000::compute_step_00000;")
                body_lines.append(f"pub fn {fn_name}(seed: u32) -> u32 {{ compute_step_00000(seed) + {rs_idx} }}")
            elif p == 0 and local_i > 0:
                body_lines.append("use crate::mod_00000::compute_step_00000;")
                body_lines.append(f"pub fn {fn_name}(seed: u32) -> u32 {{ compute_step_00000(seed) + {rs_idx} }}")
            else:
                body_lines.append(f"pub fn {fn_name}(seed: u32) -> u32 {{ seed.wrapping_add({rs_idx + 1}) }}")
            with open(os.path.join(sdir, f"{mname}.rs"), "w", encoding="utf-8") as f:
                f.write("\n".join(body_lines) + "\n")
            rs_idx += 1

        with open(os.path.join(sdir, "lib.rs"), "w", encoding="utf-8") as f:
            for m in mod_names:
                f.write(f"pub mod {m};\n")

    # 2. Populate TypeScript packages
    per_ts = [ts_files // ts_pkgs + (1 if i < (ts_files % ts_pkgs) else 0) for i in range(ts_pkgs)]
    ts_idx = 0
    for p in range(ts_pkgs):
        pdir = os.path.join(root, "packages", f"web_{p:03d}")
        sdir = os.path.join(pdir, "src")
        os.makedirs(sdir, exist_ok=True)
        pkg_json = {"name": f"@perf/web_{p:03d}", "version": "0.1.0", "main": "src/index.ts"}
        if p > 0:
            pkg_json["dependencies"] = {"@perf/web_000": "0.1.0"}
        with open(os.path.join(pdir, "package.json"), "w", encoding="utf-8") as f:
            json.dump(pkg_json, f)

        exports = []
        count_here = max(1, per_ts[p])
        for _ in range(count_here):
            fname = f"view_{ts_idx:05d}"
            exports.append(fname)
            with open(os.path.join(sdir, f"{fname}.ts"), "w", encoding="utf-8") as f:
                f.write(f"export function render_widget_{ts_idx:05d}(v: number): number {{ return v + {ts_idx}; }}\n")
            ts_idx += 1
        with open(os.path.join(sdir, "index.ts"), "w", encoding="utf-8") as f:
            for ex in exports[:16]:
                f.write(f'export * from "./{ex}";\n')

    # 3. Non-manifest Erlang apps/ directory for DirLanguageCensus
    adir = os.path.join(root, "apps", "worker")
    os.makedirs(adir, exist_ok=True)
    for e in range(erl_files):
        m = f"worker_{e:04d}"
        with open(os.path.join(adir, f"{m}.erl"), "w", encoding="utf-8") as f:
            f.write(f"-module({m}).\n-export([run/1]).\nrun(X) -> {{ok, X, {e}}}.\n")

# 1. Open plain workspace and populate synthetic multi-language monorepo
wot_ws = os.path.join(work_dir, "wot_ws")
subprocess.run(wot_cmd("open", "perf_graph", wot_ws, "--plain"), check=True, capture_output=True)
populate_code_graph_corpus(wot_ws, files, pkgs)

# 2. Snapshot @, land main@2, and run derive_step via wot-engine to warm kind=3 & kind=8 (0x01, 0x04, 0x05)
subprocess.run(wot_cmd("desc", "-m", "initial code graph corpus"), cwd=wot_ws, check=True, capture_output=True)
st_res = subprocess.run(wot_cmd("--json", "st"), cwd=wot_ws, check=True, capture_output=True, text=True)
cid = json.loads(st_res.stdout)["current_change_id"]

store_dir = os.path.join(wot_ws, ".wot-ws", "local_store")
session_ctx = json.dumps({
    "principal_kind": "User",
    "user_id": "alice",
    "user_name": "Perf Author",
    "user_email": "perf@example.com",
    "via": [],
    "grant": {
        "repos": "All",
        "ro_prefixes": [""],
        "rw_prefixes": [""],
        "deny_prefixes": [],
        "cli_allow": None,
        "allow_owners_approval": True,
    },
    "expires_ns": 4000000000000000000,
    "revoked": False,
    "login_key_fp": [0] * 32,
    "login_ns": 1,
    "hw_flags": 0,
})
engine_bin = os.path.join(os.environ["WOT_BIN_DIR"], "wot-engine")
engine_in = b"".join([
    encode_frame({
        "v": 1,
        "req_id": "land-2",
        "op": "api_call",
        "method": "land",
        "caller_principal": session_ctx,
        "args": {"repo": "perf_graph", "change_id": cid},
    }),
    encode_frame({
        "v": 1,
        "req_id": "derive-2",
        "op": "derive_step",
        "repo": "perf_graph",
        "main_seq": 2,
    }),
])
eng_res = subprocess.run([engine_bin, "--store", store_dir], input=engine_in, capture_output=True, timeout=120)
if eng_res.returncode != 0:
    raise RuntimeError(f"wot-engine land/derive_step failed: {eng_res.stderr.decode()}")
replies = decode_frames(eng_res.stdout)
if len(replies) != 2 or not replies[0].get("ok") or not replies[1].get("ok"):
    raise RuntimeError(f"unexpected wot-engine replies: {replies}")

# 3. Start an active change on main@2 and dirty 1 file for incremental @ overlay benchmarking
subprocess.run(wot_cmd("start", "-m", "incremental overlay edit", "main@2"), cwd=wot_ws, check=True, capture_output=True)
dirty_target = os.path.join(wot_ws, "crates", "pkg_000", "src", "mod_00000.rs")
with open(dirty_target, "w", encoding="utf-8") as f:
    f.write(
        "pub fn compute_step_00000(seed: u32) -> u32 { seed.wrapping_add(999) }\n"
        "pub fn dirty_overlay_probe() -> u32 { compute_step_00000(7) }\n"
    )
subprocess.run(wot_cmd("st"), cwd=wot_ws, check=True, capture_output=True)

metrics = {"files": files, "packages": pkgs}

def verify_nonempty_json(field):
    def _after(_ctx, res, _is_warmup):
        payload = json.loads(res.stdout)
        if not payload.get(field):
            raise RuntimeError(f"Expected non-empty '{field}' in benchmark output: {res.stdout[:400]}")
    return _after

bench_cmd(
    case_name="wot_search_code",
    subject=subject,
    compare_group="code_search",
    command_str="wot --json search compute_step_00000",
    cmd=wot_cmd("--json", "search", "compute_step_00000"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    after_fn=verify_nonempty_json("hits"),
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_symbols_prefix",
    subject=subject,
    compare_group="code_symbols",
    command_str="wot --json symbols compute_step_000 --prefix --limit 50",
    cmd=wot_cmd("--json", "symbols", "compute_step_000", "--prefix", "--limit", "50"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    after_fn=verify_nonempty_json("symbols"),
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_inspect_map_brief",
    subject=subject,
    compare_group="code_map",
    command_str="wot --json inspect --map --detail brief",
    cmd=wot_cmd("--json", "inspect", "--map", "--detail", "brief"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    after_fn=verify_nonempty_json("packages"),
    metrics_fn=lambda _c, _r, _i: metrics,
)

bench_cmd(
    case_name="wot_inspect_impact",
    subject=subject,
    compare_group="code_impact",
    command_str="wot --json inspect --impact -s compute_step_00000 --depth 3",
    cmd=wot_cmd("--json", "inspect", "--impact", "-s", "compute_step_00000", "--depth", "3"),
    cwd=wot_ws,
    warmup=warmup,
    iters=iters,
    scale_params=scale_params,
    after_fn=verify_nonempty_json("nodes"),
    metrics_fn=lambda _c, _r, _i: metrics,
)
PY

perf_finish_standalone
