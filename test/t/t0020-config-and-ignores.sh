#!/usr/bin/env bash
TEST_DESCRIPTION='Configuration loading, .wot/config.toml [verify] overrides, .eh/project.toml + OWNERS derivation, and scratch_paths ignores'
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

test_expect_success PYTHON3 '.eh/project.toml precedence over .wot/config.toml and OWNERS derive cleanly via wot-engine' '
  wot open --plain ownersrepo "$TRASH_DIRECTORY/work/ws_owners" &&
  (
    cd ws_owners &&
    mkdir -p .wot .eh sub &&
    cat >.wot/config.toml <<\EOF &&
[workspace]
scratch_paths = ["target/"]

[access]
auto_approve_if = "none"
EOF
    cat >.eh/project.toml <<\EOF &&
[workspace]
scratch_paths = ["custom_build/"]
protected_paths = [".wot/config.toml"]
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
    test_json_check "$TRASH_DIRECTORY/owners_st.json" "any(e[\"path\"] == \".eh/project.toml\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/owners_st.json" "any(e[\"path\"] == \"OWNERS\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/owners_st.json" "any(e[\"path\"] == \"sub/OWNERS\" for e in data[\"files\"])" &&

    python3 - .wot-ws/local_store "$TRASH_DIRECTORY/owners_st.json" <<\PYEOF &&
import json, struct, subprocess, sys

store_dir, st_path = sys.argv[1], sys.argv[2]
st = json.load(open(st_path, "r", encoding="utf-8"))
cid = st["current_change_id"]

def encode_frame(obj):
    jb = json.dumps(obj).encode("utf-8")
    return struct.pack(">II", 4 + len(jb), len(jb)) + jb

def read_all_replies(buf):
    out = []
    pos = 0
    while pos + 8 <= len(buf):
        flen, jlen = struct.unpack(">II", buf[pos:pos + 8])
        pos += 8
        out.append(json.loads(buf[pos:pos + jlen].decode("utf-8")))
        pos += flen - 4
    return out

session_ctx = json.dumps({
    "principal_kind": "User",
    "user_id": "alice",
    "user_name": "Alice Author",
    "user_email": "alice@example.com",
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

frames = b"".join([
    encode_frame({
        "v": 1,
        "req_id": "land-1",
        "op": "api_call",
        "method": "land",
        "caller_principal": session_ctx,
        "args": {"repo": "ownersrepo", "change_id": cid},
    }),
    encode_frame({
        "v": 1,
        "req_id": "derive-1",
        "op": "derive_step",
        "repo": "ownersrepo",
        "main_seq": 2,
    }),
])

proc = subprocess.Popen(
    ["wot-engine", "--store", store_dir],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
stdout, stderr = proc.communicate(frames, timeout=15)
assert proc.returncode == 0, f"wot-engine failed ({proc.returncode}): {stderr.decode()}"
replies = read_all_replies(stdout)
assert len(replies) == 2, f"expected 2 replies, got {replies}"
assert replies[0]["ok"] is True, f"land failed: {replies[0]}"
assert replies[1]["ok"] is True, f"derive_step failed: {replies[1]}"
assert replies[1]["data"]["derived_seq"] == 2
PYEOF

    wot verify --strict --full --json >"$TRASH_DIRECTORY/ov.json" &&
    test_json_check "$TRASH_DIRECTORY/ov.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_done
