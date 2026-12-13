#!/usr/bin/env bash
TEST_DESCRIPTION='Revset queries (wot graph -r): main@N, k..z prefixes, change/rev selectors, parents, ancestors/descendants/stack, range/boolean ops, mine/by/conflicts/delegated, path filter, and @ known bug'
. "$(dirname "$0")/test-lib.sh"

start_ws_daemon() {
  local ws_dir="$1"
  local repo_id="$2"
  local toml="$ws_dir/.wot-ws/workspace.toml"
  python3 - "$toml" "$ws_dir" "$repo_id" <<\PYEOF || return 1
import json, os, sys
toml_path, ws_dir, repo_id = sys.argv[1:4]
txt = open(toml_path, "r", encoding="utf-8").read()
ws_id = [l.split('"')[1] for l in txt.splitlines() if l.startswith("ws_id")][0]
open(toml_path, "w", encoding="utf-8").write(txt.replace('mode = "plain"', 'mode = "local_full"'))
with open(os.path.join(ws_dir, ".wot-ws", "workspaces.json"), "w", encoding="utf-8") as f:
    json.dump([{
        "ws_id": ws_id,
        "repo_id": repo_id,
        "ws_root": ws_dir,
        "sparse_paths": None,
        "scratch_paths": [],
        "main_seq": 1,
    }], f)
PYEOF
  (
    cd "$ws_dir" &&
    WOT_LOCAL_STORE_DIR=".wot-ws/local_store" exec wot _daemon >/dev/null 2>&1 &
    echo $! >"$ws_dir/.wot-ws/daemon.pid"
  ) &&
  DAEMON_PID="$(cat "$ws_dir/.wot-ws/daemon.pid")" &&
  python3 - "$ws_dir/.wot-ws/daemon.cookie" <<\PYEOF
import os, sys, time
cookie = sys.argv[1]
for _ in range(100):
    if os.path.exists(cookie):
        sys.exit(0)
    time.sleep(0.05)
sys.exit(1)
PYEOF
}

stop_ws_daemon() {
  if [ -n "${DAEMON_PID:-}" ]; then
    kill -TERM "$DAEMON_PID" 2>/dev/null || kill "$DAEMON_PID" 2>/dev/null || true
    python3 - "$DAEMON_PID" <<\PYEOF
import os, signal, sys, time
pid = int(sys.argv[1])
for i in range(100):
    try:
        os.kill(pid, 0)
    except OSError:
        sys.exit(0)
    if i == 50:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            sys.exit(0)
    time.sleep(0.05)
PYEOF
    DAEMON_PID=""
  fi
}

test_expect_success PYTHON3 'build multi-branch stack and verify wot graph -r revset queries' '
  wot open --plain rev_repo "$TRASH_DIRECTORY/work/ws" &&
  (
    cd ws &&
    printf "root\n" >root.txt &&
    wot desc -m "c1 base" &&
    c1_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    c1_uuid="$(wot --json graph -r "$c1_pref" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"entries\"][0][\"change_id\"])")" &&

    wot start -m "c2 middle" &&
    printf "mid\n" >hit.txt &&
    wot st >/dev/null &&
    c2_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    c2_uuid="$(wot --json graph -r "$c2_pref" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"entries\"][0][\"change_id\"])")" &&

    wot start -m "c3 tip" &&
    printf "tip\n" >tip.txt &&
    wot st >/dev/null &&
    c3_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    c3_uuid="$(wot --json graph -r "$c3_pref" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"entries\"][0][\"change_id\"])")" &&

    # Side branch authored by another user via WOT_USER_ID
    WOT_USER_ID=carol wot start -m "carol branch" "$c1_pref" &&
    printf "carol\n" >carol.txt &&
    WOT_USER_ID=carol wot st >/dev/null &&
    carol_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    carol_uuid="$(wot --json graph -r "$carol_pref" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"entries\"][0][\"change_id\"])")" &&

    # 1. main, main@1, main@tip
    wot --json graph -r main >"$TRASH_DIRECTORY/g_main.json" &&
    wot --json graph -r main@1 >"$TRASH_DIRECTORY/g_m1.json" &&
    wot --json graph -r main@tip >"$TRASH_DIRECTORY/g_mtip.json" &&
    test_json_check "$TRASH_DIRECTORY/g_main.json" "len(data[\"entries\"]) == 1 and data[\"entries\"][0][\"seq\"] == 1" &&
    test_cmp "$TRASH_DIRECTORY/g_main.json" "$TRASH_DIRECTORY/g_m1.json" &&
    test_cmp "$TRASH_DIRECTORY/g_main.json" "$TRASH_DIRECTORY/g_mtip.json" &&

    # 2. k..z prefix, parent postfix -, --, change:<uuid>, rev:<blake3>
    wot --json graph -r "$c3_pref" >"$TRASH_DIRECTORY/g_c3.json" &&
    test_json_check "$TRASH_DIRECTORY/g_c3.json" "[e[\"change_id\"] for e in data[\"entries\"]] == [\"$c3_uuid\"]" &&
    c3_rev="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/g_c3.json\"))[\"entries\"][0][\"rev\"])")" &&

    wot --json graph -r "${c3_pref}-" >"$TRASH_DIRECTORY/g_p1.json" &&
    test_json_check "$TRASH_DIRECTORY/g_p1.json" "[e[\"change_id\"] for e in data[\"entries\"]] == [\"$c2_uuid\"]" &&

    wot --json graph -r "${c3_pref}--" >"$TRASH_DIRECTORY/g_p2.json" &&
    test_json_check "$TRASH_DIRECTORY/g_p2.json" "[e[\"change_id\"] for e in data[\"entries\"]] == [\"$c1_uuid\"]" &&

    wot --json graph -r "change:$c2_uuid" >"$TRASH_DIRECTORY/g_chg.json" &&
    test_json_check "$TRASH_DIRECTORY/g_chg.json" "[e[\"change_id\"] for e in data[\"entries\"]] == [\"$c2_uuid\"]" &&

    wot --json graph -r "rev:$c3_rev" >"$TRASH_DIRECTORY/g_rev.json" &&
    test_json_check "$TRASH_DIRECTORY/g_rev.json" "[e[\"change_id\"] for e in data[\"entries\"]] == [\"$c3_uuid\"]" &&

    # 3. ancestors, descendants, stack
    wot --json graph -r "ancestors($c3_pref)" >"$TRASH_DIRECTORY/g_anc.json" &&
    test_json_check "$TRASH_DIRECTORY/g_anc.json" "{\"$c1_uuid\", \"$c2_uuid\", \"$c3_uuid\"}.issubset({e[\"change_id\"] for e in data[\"entries\"]}) and \"$carol_uuid\" not in {e[\"change_id\"] for e in data[\"entries\"]}" &&

    wot --json graph -r "descendants($c1_pref)" >"$TRASH_DIRECTORY/g_desc.json" &&
    test_json_check "$TRASH_DIRECTORY/g_desc.json" "{\"$c1_uuid\", \"$c2_uuid\", \"$c3_uuid\", \"$carol_uuid\"}.issubset({e[\"change_id\"] for e in data[\"entries\"]})" &&

    wot --json graph -r "stack($c2_pref)" >"$TRASH_DIRECTORY/g_stk.json" &&
    test_json_check "$TRASH_DIRECTORY/g_stk.json" "{\"$c1_uuid\", \"$c2_uuid\", \"$c3_uuid\"}.issubset({e[\"change_id\"] for e in data[\"entries\"]})" &&

    # 4. Range (from..to) and boolean ops (|, &, ~)
    wot --json graph -r "main@1..$c3_pref" >"$TRASH_DIRECTORY/g_rng.json" &&
    test_json_check "$TRASH_DIRECTORY/g_rng.json" "{e[\"change_id\"] for e in data[\"entries\"]} == {\"$c1_uuid\", \"$c2_uuid\", \"$c3_uuid\"}" &&

    wot --json graph -r "$c2_pref | $carol_pref" >"$TRASH_DIRECTORY/g_union.json" &&
    test_json_check "$TRASH_DIRECTORY/g_union.json" "{e[\"change_id\"] for e in data[\"entries\"]} == {\"$c2_uuid\", \"$carol_uuid\"}" &&

    wot --json graph -r "ancestors($c3_pref) & descendants($c2_pref)" >"$TRASH_DIRECTORY/g_inter.json" &&
    test_json_check "$TRASH_DIRECTORY/g_inter.json" "{e[\"change_id\"] for e in data[\"entries\"]} == {\"$c2_uuid\", \"$c3_uuid\"}" &&

    wot --json graph -r "(ancestors($c3_pref) | $carol_pref) & ~(main@1 | $c1_pref)" >"$TRASH_DIRECTORY/g_neg.json" &&
    test_json_check "$TRASH_DIRECTORY/g_neg.json" "{e[\"change_id\"] for e in data[\"entries\"]} == {\"$c2_uuid\", \"$c3_uuid\", \"$carol_uuid\"}" &&

    # 5. Built-in predicates: mine(), by(<user>), delegated(), path fallback
    wot --json graph -r "mine()" >"$TRASH_DIRECTORY/g_mine.json" &&
    test_json_check "$TRASH_DIRECTORY/g_mine.json" "\"$c1_uuid\" in {e[\"change_id\"] for e in data[\"entries\"]} and \"$carol_uuid\" not in {e[\"change_id\"] for e in data[\"entries\"]}" &&

    wot --json graph -r "by(carol)" >"$TRASH_DIRECTORY/g_carol.json" &&
    test_json_check "$TRASH_DIRECTORY/g_carol.json" "{e[\"change_id\"] for e in data[\"entries\"]} == {\"$carol_uuid\"}" &&

    wot --json graph -r "delegated()" >"$TRASH_DIRECTORY/g_del.json" &&
    test_json_check "$TRASH_DIRECTORY/g_del.json" "data[\"entries\"] == []" &&

    # File-path fallback queries main@N derived path history (empty before landing)
    wot --json graph -r "hit.txt" >"$TRASH_DIRECTORY/g_path.json" &&
    test_json_check "$TRASH_DIRECTORY/g_path.json" "data[\"entries\"] == []" &&

    # Land c2 and derive_step via wot-engine, then verify path fallback finds main@2
    python3 - .wot-ws/local_store "$c2_uuid" <<\PYEOF &&
import json, struct, subprocess, sys
store_dir, c2_uuid = sys.argv[1], sys.argv[2]
session_ctx = json.dumps({
    "principal_kind": "User", "user_id": "alice", "user_name": "Alice Author", "user_email": "alice@example.com",
    "via": [], "grant": {"repos": "All", "ro_prefixes": [""], "rw_prefixes": [""], "deny_prefixes": [], "cli_allow": None, "allow_owners_approval": True},
    "expires_ns": 4000000000000000000, "revoked": False, "login_key_fp": [0]*32, "login_ns": 1, "hw_flags": 0
})
def enc(o):
    b = json.dumps(o).encode("utf-8")
    return struct.pack(">II", 4 + len(b), len(b)) + b
def dec(buf):
    out, p = [], 0
    while p + 8 <= len(buf):
        fl, jl = struct.unpack(">II", buf[p:p+8])
        out.append(json.loads(buf[p+8:p+8+jl].decode("utf-8")))
        p += 8 + fl - 4
    return out
frames = b"".join([
    enc({"v": 1, "req_id": "1", "op": "api_call", "method": "land", "caller_principal": session_ctx, "args": {"repo": "rev_repo", "change_id": c2_uuid}}),
    enc({"v": 1, "req_id": "2", "op": "derive_step", "repo": "rev_repo", "main_seq": 2}),
])
out, err = subprocess.Popen(["wot-engine", "--store", store_dir], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE).communicate(frames, timeout=15)
rs = dec(out)
assert len(rs) == 2 and rs[0]["ok"] and rs[1]["ok"], f"land/derive failed: {rs} {err}"
PYEOF
    wot --json graph -r "hit.txt" >"$TRASH_DIRECTORY/g_path_landed.json" &&
    test_json_check "$TRASH_DIRECTORY/g_path_landed.json" "any(e[\"seq\"] == 2 for e in data[\"entries\"])"
  )
'

test_expect_success PYTHON3 'conflicts() revset matches conflicted change and strict verify stays green' '
  wot open --plain rev_conf "$TRASH_DIRECTORY/work/ws_rc" &&
  (
    DAEMON_PID=""
    trap stop_ws_daemon EXIT
    start_ws_daemon "$TRASH_DIRECTORY/work/ws_rc" rev_conf &&
    export WOT_LOCAL_STORE_DIR=".wot-ws/local_store" &&
    cd ws_rc &&
    printf "base line\n" >f.txt &&
    wot desc -m "base" &&
    base_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&

    wot start -m "onto side" "$base_pref" &&
    printf "onto line\n" >f.txt &&
    wot st >/dev/null &&
    onto_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&

    wot start -m "mine side" "$base_pref" &&
    printf "mine line\n" >f.txt &&
    wot st >/dev/null &&
    mine_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    mine_uuid="$(wot --json graph -r "$mine_pref" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"entries\"][0][\"change_id\"])")" &&

    wot move "$mine_pref" --onto "$onto_pref" >/dev/null &&
    wot --json graph -r "conflicts()" >"$TRASH_DIRECTORY/g_conf.json" &&
    test_json_check "$TRASH_DIRECTORY/g_conf.json" "{e[\"change_id\"] for e in data[\"entries\"]} == {\"$mine_uuid\"}" &&

    wot resolve --keep-mine f.txt &&
    wot --json graph -r "conflicts()" >"$TRASH_DIRECTORY/g_noconf.json" &&
    test_json_check "$TRASH_DIRECTORY/g_noconf.json" "data[\"entries\"] == []" &&

    stop_ws_daemon &&
    unset WOT_LOCAL_STORE_DIR &&
    wot verify --store .wot-ws/local_store --strict --full --json >"$TRASH_DIRECTORY/ver40.json" &&
    test_json_check "$TRASH_DIRECTORY/ver40.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_expect_success 'wot graph -r @ resolves current workspace change' '
  (
    cd ws &&
    cur="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    cur_uuid="$(wot --json graph -r "$cur" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"entries\"][0][\"change_id\"])")" &&
    wot --json graph -r "@" >"$TRASH_DIRECTORY/g_at.json" &&
    test_json_check "$TRASH_DIRECTORY/g_at.json" "[e[\"change_id\"] for e in data[\"entries\"]] == [\"$cur_uuid\"]"
  )
'

test_done
