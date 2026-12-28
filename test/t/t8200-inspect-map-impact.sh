#!/usr/bin/env bash
TEST_DESCRIPTION='Architecture map, blast-radius impact, dry-run affected checks, sparse offline guard, and purge_blob derived erasure (wot inspect --map/--impact, wot check --affected --dry-run)'
. "$(dirname "$0")/test-lib.sh"

start_sparse_ws_daemon() {
  start_ws_daemon "$1" "$2" "crates/core/" "crates/unmounted_billing/"
}

stop_sparse_ws_daemon() {
  stop_ws_daemon
}

test_expect_success PYTHON3 'multi-package workspace: backwards-compatible wot inspect, wot inspect --map, and --compare main@1' '
  wot open --plain arch_repo "$TRASH_DIRECTORY/work/ws_arch" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_arch" &&

    mkdir -p crates/core/src crates/app/src apps/worker .wot/checks &&
    cat >Cargo.toml <<-\EOF &&
	[workspace]
	members = ["crates/core", "crates/app"]
	resolver = "2"
	EOF
    cat >crates/core/Cargo.toml <<-\EOF &&
	[package]
	name = "wot_demo_core"
	version = "0.1.0"
	edition = "2021"
	EOF
    cat >crates/core/src/lib.rs <<-\EOF &&
	pub fn compute_digest(input: &str) -> usize {
	    input.len()
	}

	pub fn format_header(tag: &str) -> String {
	    let n = compute_digest(tag);
	    format!("{tag}:{n}")
	}
	EOF
    cat >crates/app/Cargo.toml <<-\EOF &&
	[package]
	name = "wot_demo_app"
	version = "0.1.0"
	edition = "2021"

	[dependencies]
	wot_demo_core = { path = "../core" }
	EOF
    cat >crates/app/src/lib.rs <<-\EOF &&
	use wot_demo_core::format_header;

	pub fn run_pipeline() -> String {
	    format_header("boot")
	}
	EOF
    cat >apps/worker/srv.erl <<-\EOF &&
	-module(srv).
	-export([handle_job/1]).

	handle_job(Payload) ->
	    {ok, Payload}.
	EOF
    cat >OWNERS <<-\EOF &&
	owners = ["alice"]
	EOF
    cat >crates/core/OWNERS <<-\EOF &&
	owners = ["alice", "bob"]
	EOF
    cat >.wot/checks/core.toml <<-\EOF &&
	name = "core-unit"
	kind = "test"
	cmd = ["cargo", "test", "-p", "wot_demo_core"]
	inputs = ["crates/core/**"]
	package_adapter = "cargo"
	EOF
    cat >.wot/checks/app.toml <<-\EOF &&
	name = "app-unit"
	kind = "test"
	cmd = ["cargo", "test", "-p", "wot_demo_app"]
	inputs = ["crates/app/**"]
	package_adapter = "cargo"
	EOF

    wot desc -m "seed workspace architecture" &&
    c1_uuid="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    # 1. Backwards-compatibility: plain wot inspect (no --map/--impact) inspects workspace snapshot
    wot inspect >"$TRASH_DIRECTORY/inspect_plain.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/inspect_plain.txt" &&
    wot --json inspect >"$TRASH_DIRECTORY/inspect_plain.json" &&
    test_json_check "$TRASH_DIRECTORY/inspect_plain.json" "
      data[\"repo\"] == \"arch_repo\"
      and data[\"mode\"] == \"plain\"
      and data[\"local\"] is True
      and data[\"current_change_id\"] == \"$c1_uuid\"
    " &&

    # 2. wot inspect --map verifies Cargo package graph, Erlang DirLanguageCensus, OWNERS, and checks
    wot inspect --map --detail standard >"$TRASH_DIRECTORY/map_std.txt" &&
    test_grep "wot_demo_core" "$TRASH_DIRECTORY/map_std.txt" &&
    test_grep "wot_demo_app" "$TRASH_DIRECTORY/map_std.txt" &&
    test_grep "erlang" "$TRASH_DIRECTORY/map_std.txt" &&
    test_grep "core-unit" "$TRASH_DIRECTORY/map_std.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/map_std.txt" &&

    wot --json inspect --map --detail standard >"$TRASH_DIRECTORY/map_std.json" &&
    test_json_check "$TRASH_DIRECTORY/map_std.json" "
      data[\"repo\"] == \"arch_repo\"
      and data[\"coverage\"] == \"local_full\"
      and {p[\"name\"] for p in data[\"packages\"]} == {\"wot_demo_core\", \"wot_demo_app\"}
      and any(
        p[\"name\"] == \"wot_demo_app\"
        and any(\"wot_demo_core\" in dep for dep in p[\"workspace_deps\"])
        for p in data[\"packages\"]
      )
      and any(
        p[\"name\"] == \"wot_demo_core\" and p[\"reverse_dep_count\"] == 1
        for p in data[\"packages\"]
      )
      and any(
        d[\"dir\"].startswith(\"apps\") and d[\"primary_lang\"] == \"erlang\"
        for d in data[\"directories\"]
      )
      and any(o[\"dir\"] in (\".\", \"\") and \"alice\" in o[\"owners\"] for o in data[\"owners\"])
      and any(o[\"dir\"] == \"crates/core\" and set(o[\"owners\"]) == {\"alice\", \"bob\"} for o in data[\"owners\"])
      and {c[\"name\"] for c in data[\"checks\"]} == {\"core-unit\", \"app-unit\"}
    " &&

    # 3. Land main@2 + derive_step via wot-engine, then verify wot inspect --map --compare main@1
    test_engine_land_and_derive .wot-ws/local_store arch_repo "$c1_uuid" 2 &&

    wot --json inspect --map -r main@2 --compare main@1 >"$TRASH_DIRECTORY/map_cmp.json" &&
    test_json_check "$TRASH_DIRECTORY/map_cmp.json" "
      \"compare_diff\" in data and data[\"compare_diff\"] is not None
      and len(data[\"compare_diff\"][\"added_packages\"]) == 2
      and any(\"apps\" in d for d in data[\"compare_diff\"][\"added_dirs\"])
      and set(data[\"compare_diff\"][\"added_checks\"]) == {\"app-unit\", \"core-unit\"}
      and len(data[\"compare_diff\"][\"added_owners\"]) >= 2
    "
  )
'

test_expect_success PYTHON3 'wot inspect --impact across crates, risk-first output, --from/--to shortest path, --depth 7 exit 2, and wot check --affected --dry-run' '
  (
    cd "$TRASH_DIRECTORY/work/ws_arch" &&

    # Start a new active change on top of landed main@2 and edit crates/core/src/lib.rs
    wot start -m "update core digest" main@2 &&
    cat >crates/core/src/lib.rs <<-\EOF &&
	pub fn compute_digest(input: &str) -> usize {
	    input.trim().len()
	}

	pub fn format_header(tag: &str) -> String {
	    let n = compute_digest(tag);
	    format!("{tag}:{n}")
	}
	EOF

    # 1. Cross-file & cross-crate caller traversal (crates/app -> crates/core)
    wot --json inspect --impact -s compute_digest --direction callers --depth 4 >"$TRASH_DIRECTORY/impact_callers.json" &&
    test_json_check "$TRASH_DIRECTORY/impact_callers.json" "
      data[\"coverage\"] == \"local_full\"
      and data[\"radar_status\"] == \"offline_plain\"
      and {\"crates/core/src/lib.rs\", \"crates/app/src/lib.rs\"}.issubset({n[\"path\"] for n in data[\"nodes\"]})
      and any(\"run_pipeline\" in (n.get(\"qname\") or \"\") for n in data[\"nodes\"])
      and any(\"format_header\" in (n.get(\"qname\") or \"\") for n in data[\"nodes\"])
      and any(\"wot_demo_core\" in pkg for pkg in data[\"affected_packages\"])
      and any(\"wot_demo_app\" in pkg for pkg in data[\"affected_packages\"])
      and {\"core-unit\", \"app-unit\"}.issubset(set(data[\"affected_checks\"]))
    " &&

    # 2. Risk-first terminal output order: Radar -> Governance & Checks -> Affected Packages
    wot inspect --impact -s compute_digest --direction callers --depth 4 >"$TRASH_DIRECTORY/impact_human.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/impact_human.txt" &&
    python3 - "$TRASH_DIRECTORY/impact_human.txt" <<-\PYEOF &&
	import sys
	txt = open(sys.argv[1], "r", encoding="utf-8").read()
	i_radar = txt.find("Radar")
	i_gov = txt.find("Governance & Checks")
	i_pkg = txt.find("Affected Packages")
	assert i_radar != -1 and i_gov != -1 and i_pkg != -1, f"missing expected headings in:\n{txt}"
	assert i_radar < i_gov < i_pkg, f"headings out of risk-first order ({i_radar}, {i_gov}, {i_pkg}):\n{txt}"
	PYEOF

    # 3. Bidirectional --from ... --to ... shortest path across crates
    wot --json inspect --impact --from run_pipeline --to compute_digest >"$TRASH_DIRECTORY/impact_path.json" &&
    test_json_check "$TRASH_DIRECTORY/impact_path.json" "
      len(data[\"paths_found\"]) >= 1
      and len(data[\"paths_found\"][0][\"node_indices\"]) >= 3
      and {\"crates/app/src/lib.rs\", \"crates/core/src/lib.rs\"}.issubset({n[\"path\"] for n in data[\"nodes\"]})
    " &&
    wot inspect --impact --from run_pipeline --to compute_digest >"$TRASH_DIRECTORY/impact_path.txt" &&
    test_grep "Shortest Paths" "$TRASH_DIRECTORY/impact_path.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/impact_path.txt" &&

    # 4. --depth 7 fails with exit 2 and exact next command hint
    test_expect_code 2 wot inspect --impact --depth 7 2>"$TRASH_DIRECTORY/depth7.err" &&
    test_grep "Run: wot inspect --impact --depth 6" "$TRASH_DIRECTORY/depth7.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/depth7.err" &&

    # 5. wot check --affected --dry-run --json in --plain mode previews affected packages & checks without running cargo
    wot --json check --affected --dry-run >"$TRASH_DIRECTORY/check_core_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/check_core_dry.json" "
      data[\"dry_run\"] is True
      and data[\"ran\"] is False
      and data[\"affected\"] is True
      and data[\"ratified_at_main_seq\"] == 2
      and data[\"changed_paths\"] == [\"crates/core/src/lib.rs\"]
      and len(data[\"affected_packages\"]) == 2
      and {c[\"name\"] for c in data[\"checks\"]} == {\"core-unit\", \"app-unit\"}
    " &&
    wot check --affected --dry-run >"$TRASH_DIRECTORY/check_core_dry.txt" &&
    test_grep "Check dry-run plan" "$TRASH_DIRECTORY/check_core_dry.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/check_core_dry.txt" &&

    # Leaf-only edit in crates/app selects only app-unit (not core-unit)
    wot start -m "leaf app edit" main@2 &&
    cat >crates/app/src/lib.rs <<-\EOF &&
	use wot_demo_core::format_header;

	pub fn run_pipeline() -> String {
	    format_header("leaf-edit")
	}
	EOF
    wot --json check --affected --dry-run >"$TRASH_DIRECTORY/check_app_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/check_app_dry.json" "
      data[\"dry_run\"] is True
      and data[\"ran\"] is False
      and data[\"changed_paths\"] == [\"crates/app/src/lib.rs\"]
      and [c[\"name\"] for c in data[\"checks\"]] == [\"app-unit\"]
    "
  )
'

test_expect_success PYTHON3 'sparse offline guard refuses without --local-sparse (exit 1 + Run: wot sync) and succeeds with --local-sparse' '
  wot open --plain sparse_repo "$TRASH_DIRECTORY/work/ws_sparse" &&
  (
    DAEMON_PID=""
    trap stop_sparse_ws_daemon EXIT
    cd "$TRASH_DIRECTORY/work/ws_sparse" &&
    mkdir -p crates/core/src &&
    cat >crates/core/Cargo.toml <<-\EOF &&
	[package]
	name = "sparse_core"
	version = "0.1.0"
	edition = "2021"
	EOF
    cat >crates/core/src/lib.rs <<-\EOF &&
	pub fn mounted_fn() -> u32 {
	    42
	}
	EOF
    wot st >/dev/null &&

    start_sparse_ws_daemon "$TRASH_DIRECTORY/work/ws_sparse" sparse_repo &&
    export WOT_LOCAL_STORE_DIR="$TRASH_DIRECTORY/work/ws_sparse/.wot-ws/local_store" &&

    # Without --local-sparse: fails closed with exit 1, --local-sparse hint, and Run: wot sync
    test_expect_code 1 wot inspect --map 2>"$TRASH_DIRECTORY/sparse_map.err" &&
    test_grep "[-]-local-sparse" "$TRASH_DIRECTORY/sparse_map.err" &&
    test_grep "^Run: wot sync$" "$TRASH_DIRECTORY/sparse_map.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/sparse_map.err" &&

    test_expect_code 1 wot search "mounted_fn" 2>"$TRASH_DIRECTORY/sparse_search.err" &&
    test_grep "[-]-local-sparse" "$TRASH_DIRECTORY/sparse_search.err" &&
    test_grep "^Run: wot sync$" "$TRASH_DIRECTORY/sparse_search.err" &&

    # With --local-sparse: succeeds with coverage == partial_sparse and populated unmounted_prefixes
    wot --json inspect --map --local-sparse >"$TRASH_DIRECTORY/sparse_map_ok.json" 2>"$TRASH_DIRECTORY/sparse_map_ok.err" &&
    test_json_check "$TRASH_DIRECTORY/sparse_map_ok.json" "
      data[\"coverage\"] == \"partial_sparse\"
      and data[\"unmounted_prefixes\"] == [\"crates/unmounted_billing/\"]
      and data[\"radar_status\"] == \"brain_offline\"
      and any(p[\"name\"] == \"sparse_core\" for p in data[\"packages\"])
    " &&
    test_grep "partial sparse coverage" "$TRASH_DIRECTORY/sparse_map_ok.err" &&

    wot --json search "mounted_fn" --local-sparse >"$TRASH_DIRECTORY/sparse_search_ok.json" 2>"$TRASH_DIRECTORY/sparse_search_ok.err" &&
    test_json_check "$TRASH_DIRECTORY/sparse_search_ok.json" "
      data[\"coverage\"] == \"partial_sparse\"
      and data[\"unmounted_prefixes\"] == [\"crates/unmounted_billing/\"]
      and len(data[\"hits\"]) == 1
    " &&

    stop_sparse_ws_daemon &&
    unset WOT_LOCAL_STORE_DIR
  )
'

test_expect_success PYTHON3 'purge_blob scrubs trigram, SCIP, and code-graph derived indexes leaving zero purged symbols or paths' '
  wot open --plain purge_code_repo "$TRASH_DIRECTORY/work/ws_purge_code" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_purge_code" &&
    mkdir -p secret public &&
    printf "pub fn UltraSecretPurgeToken() -> u32 { 777 }\n" >secret/vault.rs &&
    printf "pub fn PublicKeepToken() -> u32 { 1 }\n" >public/keep.rs &&
    wot desc -m "add secret and public modules" &&
    c_sec="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    # Land main@2 + derive_step to populate derived trigram & code-graph partitions
    test_engine_land_and_derive .wot-ws/local_store purge_code_repo "$c_sec" 2 &&

    # Also warm SCIP symbols at main@2 before purging
    wot --json search "UltraSecretPurgeToken" -r main@2 >"$TRASH_DIRECTORY/pre_search.json" &&
    test_json_check "$TRASH_DIRECTORY/pre_search.json" "len(data[\"hits\"]) == 1 and data[\"hits\"][0][\"path\"] == \"secret/vault.rs\"" &&
    wot --json symbols "UltraSecretPurgeToken" -r main@2 >"$TRASH_DIRECTORY/pre_sym.json" &&
    test_json_check "$TRASH_DIRECTORY/pre_sym.json" "len(data[\"symbols\"]) == 1 and data[\"symbols\"][0][\"path\"] == \"secret/vault.rs\"" &&

    # Switch @ to a clean change stacked on main@1 without the secret file before purging the historical blob
    wot start -m "clean active branch" main@1 &&
    rm -rf secret &&
    mkdir -p public &&
    printf "pub fn ActiveCleanToken() -> u32 { 9 }\n" >public/active.rs &&
    wot st >/dev/null &&

    # Purge secret/vault.rs blob via wot-engine and inspect KvPartition::Derived directly via kv_scan
    python3 - .wot-ws/local_store <<-\PYEOF &&
	import base64, sys
	from wot_engine_helper import DEFAULT_SESSION_CTX, engine_call
	store_dir = sys.argv[1]

	ls_rep = engine_call(store_dir, {
	    "v": 1, "req_id": "ls-sec", "op": "api_call", "method": "list",
	    "caller_principal": DEFAULT_SESSION_CTX,
	    "args": {"repo": "purge_code_repo", "dir": "secret", "at": "main@2"},
	})
	entries = ls_rep["data"]["entries"]
	blob_id = next(e["id"] for e in entries if e["name"] == "vault.rs")
	raw_blob_bytes = bytes.fromhex(blob_id.split(":", 1)[1])

	rs = engine_call(store_dir, [
	    {
	        "v": 1, "req_id": "purge-sec", "op": "purge_blob",
	        "repo": "purge_code_repo", "blob_id": blob_id,
	        "epoch": 1, "purged_ns": 1700000000000000000,
	    },
	    {
	        "v": 1, "req_id": "scan-derived", "op": "kv_scan",
	        "part": "derived", "prefix_b64": "", "limit": 1000,
	    },
	])
	for row in rs[1]["data"]["entries"]:
	    kb = base64.b64decode(row["key_b64"])
	    vb = base64.b64decode(row["val_b64"])
	    assert b"UltraSecretPurgeToken" not in vb, f"purged symbol survived in Derived value: {vb!r}"
	    assert b"secret/vault.rs" not in vb, f"purged path survived in Derived value: {vb!r}"
	    assert raw_blob_bytes not in kb and raw_blob_bytes not in vb, "purged blob_id bytes survived in Derived"
	PYEOF

    # Verify black-box CLI search & symbols at both main@2 and @ return zero purged symbols or paths
    wot --json search "UltraSecretPurgeToken" -r main@2 >"$TRASH_DIRECTORY/post_search_m2.json" &&
    test_json_check "$TRASH_DIRECTORY/post_search_m2.json" "data[\"hits\"] == []" &&

    wot --json search "UltraSecretPurgeToken" >"$TRASH_DIRECTORY/post_search_at.json" &&
    test_json_check "$TRASH_DIRECTORY/post_search_at.json" "data[\"hits\"] == []" &&

    wot --json symbols "UltraSecretPurgeToken" -r main@2 >"$TRASH_DIRECTORY/post_sym_m2.json" &&
    test_json_check "$TRASH_DIRECTORY/post_sym_m2.json" "data[\"symbols\"] == []" &&

    wot --json symbols --prefix -r main@2 >"$TRASH_DIRECTORY/post_sym_all.json" &&
    test_json_check "$TRASH_DIRECTORY/post_sym_all.json" "
      all(\"UltraSecretPurgeToken\" not in s[\"name\"] and s[\"path\"] != \"secret/vault.rs\" for s in data[\"symbols\"])
      and any(s[\"name\"] == \"PublicKeepToken\" and s[\"path\"] == \"public/keep.rs\" for s in data[\"symbols\"])
    " &&

    wot --json symbols --prefix >"$TRASH_DIRECTORY/post_sym_at.json" &&
    test_json_check "$TRASH_DIRECTORY/post_sym_at.json" "
      all(\"UltraSecretPurgeToken\" not in s[\"name\"] and s[\"path\"] != \"secret/vault.rs\" for s in data[\"symbols\"])
      and any(s[\"name\"] == \"ActiveCleanToken\" and s[\"path\"] == \"public/active.rs\" for s in data[\"symbols\"])
    " &&

    wot verify --store .wot-ws/local_store --strict --full --json >"$TRASH_DIRECTORY/verify_purged.json" &&
    test_json_check "$TRASH_DIRECTORY/verify_purged.json" "data[\"ok\"] is True and data[\"purged_tombstones\"] >= 1 and data[\"error_count\"] == 0"
  )
'

test_done
