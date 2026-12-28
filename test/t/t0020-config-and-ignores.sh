#!/usr/bin/env bash
TEST_DESCRIPTION='Configuration loading, .wot/config.toml [verify] overrides, OWNERS derivation, and scratch_paths ignores'
. "$(dirname "$0")/test-lib.sh"

must_fail_nonzero() {
  local rc=0
  "$@" || rc=$?
  [ "$rc" -gt 0 ] && [ "$rc" -lt 128 ]
}

test_expect_success 'missing --config file exits 2 with 3-part fix message' '
  wot open --plain cfgws "$TRASH_DIRECTORY/work/ws_cfg" &&
  (
    cd ws_cfg &&
    test_expect_code 2 wot --config "$TRASH_DIRECTORY/does-not-exist.toml" st >"$TRASH_DIRECTORY/cfg.out" 2>"$TRASH_DIRECTORY/cfg.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/cfg.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/cfg.err"
  )
'

test_expect_success PYTHON3 'workstation.toml short_change_prefix_min and WOT_USER_ID override apply cleanly' '
  cat >"$TRASH_DIRECTORY/custom_ws.toml" <<EOF &&
[user]
user_id = "alice"
name = "Alice Author"
email = "alice@example.com"

[workstation]
local_store_dir = "$WOT_STATE_DIR/local_store"
change_notify_hint = false

[ui]
short_change_prefix_min = 12
EOF
  (
    cd ws_cfg &&
    wot --config "$TRASH_DIRECTORY/custom_ws.toml" --json st >"$TRASH_DIRECTORY/pref.json" &&
    test_json_check "$TRASH_DIRECTORY/pref.json" "len(data[\"current_prefix\"]) >= 12" &&
    WOT_USER_ID=bob_override wot start -m "by bob" &&
    wot --json graph -r "by(bob_override)" >"$TRASH_DIRECTORY/g20.json" &&
    test_json_check "$TRASH_DIRECTORY/g20.json" "any(e.get(\"by\") == \"user:bob_override\" for e in data[\"entries\"])"
  )
'

test_expect_success PYTHON3 'plain mode ignores DEFAULT_SCRATCH_PATHS and .git/.wot-ws while tracking normal config files' '
  wot open --plain ignrepo "$TRASH_DIRECTORY/work/ws_ign" &&
  (
    cd ws_ign &&
    mkdir -p src target node_modules/pkg .venv/bin dist .git &&
    printf "fn main() {}\n" >src/main.rs &&
    printf "compiled\n" >target/artifact.o &&
    printf "module.exports = 1;\n" >node_modules/pkg/index.js &&
    printf "python\n" >.venv/bin/python &&
    printf "bundle\n" >dist/app.js &&
    printf "ref: refs/heads/main\n" >.git/HEAD &&
    printf "*.tmp\n" >.wotignore &&

    wot --json st >"$TRASH_DIRECTORY/ign_st.json" &&
    test_json_check "$TRASH_DIRECTORY/ign_st.json" "any(e[\"path\"] == \"src/main.rs\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/ign_st.json" "any(e[\"path\"] == \".wotignore\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/ign_st.json" "not any(e[\"path\"].startswith(p) for e in data[\"files\"] for p in (\"target/\", \"node_modules/\", \".venv/\", \"dist/\", \".git/\", \".wot-ws/\"))" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/ign_st.json"
  )
'

test_expect_success PYTHON3 'wot verify --unreachable, --strict, --check override, and fatal downgrade refusal' '
  wot open --plain vercfg "$TRASH_DIRECTORY/work/ws_ver" &&
  (
    cd ws_ver &&
    printf "v1\n" >a.txt &&
    wot st >/dev/null &&
    printf "v2\n" >b.txt &&
    wot st >/dev/null &&

    wot verify --unreachable --json >"$TRASH_DIRECTORY/v_warn.json" &&
    test_json_check "$TRASH_DIRECTORY/v_warn.json" "data[\"ok\"] is True and data[\"warning_count\"] >= 1" &&
    test_json_check "$TRASH_DIRECTORY/v_warn.json" "any(f[\"check\"] == \"unreachable_object\" and f[\"severity\"] == \"warn\" for f in data[\"findings\"])" &&

    must_fail_nonzero wot verify --strict --unreachable --json >"$TRASH_DIRECTORY/v_strict.json" &&
    test_json_check "$TRASH_DIRECTORY/v_strict.json" "data[\"ok\"] is False and data[\"error_count\"] >= 1" &&

    wot verify --unreachable --check unreachable_object=ignore --json >"$TRASH_DIRECTORY/v_ignored.json" &&
    test_json_check "$TRASH_DIRECTORY/v_ignored.json" "data[\"ok\"] is True and not any(f[\"check\"] == \"unreachable_object\" for f in data[\"findings\"])" &&

    test_expect_code 2 wot verify --check bad_blake3=warn >"$TRASH_DIRECTORY/bad.out" 2>"$TRASH_DIRECTORY/bad.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/bad.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/bad.err"
  )
'

test_expect_success '.wot/config.toml [verify] overrides apply to wot verify' '
  (
    cd ws_ver &&
    mkdir -p .wot &&
    cat >.wot/config.toml <<\EOF &&
[verify]
unreachable_object = "ignore"
EOF
    wot verify --unreachable --json >"$TRASH_DIRECTORY/v_cfg_ign.json" &&
    test_json_check "$TRASH_DIRECTORY/v_cfg_ign.json" "data[\"ok\"] is True and not any(f[\"check\"] == \"unreachable_object\" for f in data[\"findings\"])"
  )
'

test_expect_success PYTHON3 '.wot/config.toml and OWNERS derive cleanly via wot-engine' '
  wot open --plain ownersrepo "$TRASH_DIRECTORY/work/ws_owners" &&
  (
    cd ws_owners &&
    mkdir -p .wot sub &&
    cat >.wot/config.toml <<\EOF &&
[workspace]
scratch_paths = ["custom_build/"]
protected_paths = [".wot/config.toml"]

[access]
auto_approve_if = "none"
EOF
    cat >OWNERS <<\EOF &&
inherit = true
owners = ["alice"]
EOF
    cat >sub/OWNERS <<\EOF &&
inherit = false
owners = ["bob"]
auto_approve_if = "checks_pass"
EOF
    printf "fn hello() {}\n" >sub/lib.rs &&
    wot --json st >"$TRASH_DIRECTORY/owners_st.json" &&
    test_json_check "$TRASH_DIRECTORY/owners_st.json" "any(e[\"path\"] == \".wot/config.toml\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/owners_st.json" "any(e[\"path\"] == \"OWNERS\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/owners_st.json" "any(e[\"path\"] == \"sub/OWNERS\" for e in data[\"files\"])" &&

    owners_cid="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"current_change_id\"])" "$TRASH_DIRECTORY/owners_st.json")" &&
    test_engine_land_and_derive .wot-ws/local_store ownersrepo "$owners_cid" 2 &&

    wot verify --strict --full --json >"$TRASH_DIRECTORY/ov.json" &&
    test_json_check "$TRASH_DIRECTORY/ov.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_done
