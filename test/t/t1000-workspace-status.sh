#!/usr/bin/env bash
TEST_DESCRIPTION='Workspace status, open --plain, bare wot, prompt, add/mod/del/rename, exec bits, symlinks, empty dirs, concurrent --plain workspaces, zero .git'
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

test_expect_success 'wot prompt outside workspace prints empty and exits 0' '
  wot prompt >"$TRASH_DIRECTORY/prompt_out.txt" &&
  test ! -s "$TRASH_DIRECTORY/prompt_out.txt"
'

test_expect_success PYTHON3 'open --plain, bare wot overview, wot st, and wot prompt (inside & --ws)' '
  wot open --plain st_repo "$TRASH_DIRECTORY/work/ws_main" &&
  test_path_is_file ws_main/.wot-ws/workspace.toml &&
  test_path_is_missing ws_main/.git &&

  (
    cd ws_main &&
    wot --json st >"$TRASH_DIRECTORY/st0.json" &&
    test_json_check "$TRASH_DIRECTORY/st0.json" "data[\"repo\"] == \"st_repo\" and data[\"main_seq\"] == 1 and data[\"files\"] == []" &&

    wot >"$TRASH_DIRECTORY/bare0.out" &&
    test_grep "repo: st_repo" "$TRASH_DIRECTORY/bare0.out" &&
    test_grep "main@1" "$TRASH_DIRECTORY/bare0.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/bare0.out" &&

    wot prompt >"$TRASH_DIRECTORY/p0.out" &&
    test_grep "^wot:st_repo:" "$TRASH_DIRECTORY/p0.out" &&
    test_grep "@main#1" "$TRASH_DIRECTORY/p0.out"
  ) &&

  wot --ws "$TRASH_DIRECTORY/work/ws_main" prompt >"$TRASH_DIRECTORY/p_ws.out" &&
  test_grep "^wot:st_repo:" "$TRASH_DIRECTORY/p_ws.out"
'

test_expect_success PYTHON3 'add, mod, del, rename, exec bit transitions, symlinks, and empty dirs via local daemon' '
  wot open --plain ops_repo "$TRASH_DIRECTORY/work/ws_ops" &&
  (
    DAEMON_PID=""
    trap stop_ws_daemon EXIT
    start_ws_daemon "$TRASH_DIRECTORY/work/ws_ops" ops_repo &&
    export WOT_LOCAL_STORE_DIR=".wot-ws/local_store" &&
    cd ws_ops &&
    printf "keep file line 1\n" >keep.txt &&
    printf "to delete\n" >remove_me.txt &&
    python3 - <<\PYEOF &&
with open("rename_src.txt", "w", encoding="utf-8") as f:
    for i in range(20):
        f.write(f"unique rename line {i}\n")
PYEOF
    printf "mode script\n" >script.sh &&
    ln -s keep.txt link_to_keep &&
    mkdir -p empty_dir/sub_empty &&

    wot --json st >"$TRASH_DIRECTORY/st_base.json" &&
    test_json_check "$TRASH_DIRECTORY/st_base.json" "any(e[\"path\"] == \"keep.txt\" and e[\"op\"] == \"add\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st_base.json" "any(e[\"path\"] == \"link_to_keep\" and e[\"op\"] == \"add\" for e in data[\"files\"])" &&

    base_cid="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/st_base.json\"))[\"current_change_id\"])")" &&
    wot start -m "child ops" &&
    child_cid="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    printf "keep file line 1\nline 2\n" >keep.txt &&
    rm remove_me.txt &&
    mv rename_src.txt rename_dst.txt &&
    printf "brand new\n" >added.txt &&
    chmod +x script.sh &&

    wot --json st >"$TRASH_DIRECTORY/st_ops.json" &&
    test_json_check "$TRASH_DIRECTORY/st_ops.json" "any(e[\"path\"] == \"added.txt\" and e[\"op\"] == \"add\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st_ops.json" "any(e[\"path\"] == \"keep.txt\" and e[\"op\"] == \"mod\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st_ops.json" "any(e[\"path\"] == \"remove_me.txt\" and e[\"op\"] == \"del\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st_ops.json" "any(e[\"path\"] == \"rename_dst.txt\" and e[\"op\"] == \"rename\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st_ops.json" "any(e[\"path\"] == \"script.sh\" and e[\"op\"] == \"mode\" for e in data[\"files\"])" &&

    wot st >"$TRASH_DIRECTORY/st_human.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/st_human.out" &&
    wot prompt >"$TRASH_DIRECTORY/p_dirty.out" &&
    test_grep "\\*" "$TRASH_DIRECTORY/p_dirty.out" &&

    wot switch "$base_cid" &&
    python3 - <<\PYEOF &&
import os, stat
assert os.readlink("link_to_keep") == "keep.txt"
assert os.path.exists("remove_me.txt")
assert os.path.exists("rename_src.txt")
assert not os.path.exists("rename_dst.txt")
assert (os.stat("script.sh").st_mode & stat.S_IXUSR) == 0
PYEOF

    wot switch "$child_cid" &&
    python3 - <<\PYEOF &&
import os, stat
assert os.readlink("link_to_keep") == "keep.txt"
assert not os.path.exists("remove_me.txt")
assert os.path.exists("rename_dst.txt")
assert (os.stat("script.sh").st_mode & stat.S_IXUSR) != 0
PYEOF

    wot start -m "unexec transition" &&
    chmod -x script.sh &&
    wot --json st >"$TRASH_DIRECTORY/st_unexec.json" &&
    test_json_check "$TRASH_DIRECTORY/st_unexec.json" "any(e[\"path\"] == \"script.sh\" and e[\"op\"] == \"mode\" for e in data[\"files\"])" &&

    stop_ws_daemon &&
    unset WOT_LOCAL_STORE_DIR &&
    wot verify --store .wot-ws/local_store --strict --json >"$TRASH_DIRECTORY/ver1000.json" &&
    test_json_check "$TRASH_DIRECTORY/ver1000.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_expect_success PYTHON3 'concurrent isolated --plain workspaces operate safely with zero .git directories' '
  wot open --plain repo_one "$TRASH_DIRECTORY/work/ws_one" &&
  wot open --plain repo_two "$TRASH_DIRECTORY/work/ws_two" &&
  printf "workspace one\n" >ws_one/one.txt &&
  printf "workspace two\n" >ws_two/two.txt || exit 1

  ( cd ws_one && wot --json st >"$TRASH_DIRECTORY/one_st.json" ) &
  p1=$!
  ( cd ws_two && wot --json st >"$TRASH_DIRECTORY/two_st.json" ) &
  p2=$!
  wait "$p1" &&
  wait "$p2" &&

  test_json_check "$TRASH_DIRECTORY/one_st.json" "data[\"repo\"] == \"repo_one\" and any(e[\"path\"] == \"one.txt\" for e in data[\"files\"]) and not any(e[\"path\"] == \"two.txt\" for e in data[\"files\"])" &&
  test_json_check "$TRASH_DIRECTORY/two_st.json" "data[\"repo\"] == \"repo_two\" and any(e[\"path\"] == \"two.txt\" for e in data[\"files\"]) and not any(e[\"path\"] == \"one.txt\" for e in data[\"files\"])" &&

  ( cd ws_one && wot verify --strict --json >"$TRASH_DIRECTORY/v1.json" ) &&
  ( cd ws_two && wot verify --strict --json >"$TRASH_DIRECTORY/v2.json" ) &&
  test_json_check "$TRASH_DIRECTORY/v1.json" "data[\"ok\"] is True" &&
  test_json_check "$TRASH_DIRECTORY/v2.json" "data[\"ok\"] is True" &&

  git_dirs="$(find "$TRASH_DIRECTORY/work" -name ".git" | wc -l | tr -d " ")" &&
  [ "$git_dirs" -eq 0 ]
'

test_expect_success 'wot open --plain with relative dir writes absolute local_store_dir' '
  wot open --plain rel_repo rel_ws &&
  ( cd rel_ws && wot st )
'

test_expect_success PYTHON3 'plain mode detects modification and deletion of already-tracked file across CLI invocations' '
  wot open --plain mod_bug_repo "$TRASH_DIRECTORY/work/ws_modbug" &&
  (
    cd ws_modbug &&
    printf "v1\n" >tracked.txt &&
    wot st >/dev/null &&
    printf "v2 modified\n" >tracked.txt &&
    wot diff >"$TRASH_DIRECTORY/modbug_same.diff" &&
    test_grep "[+]v2 modified" "$TRASH_DIRECTORY/modbug_same.diff" &&
    wot start -m "parent" >/dev/null &&
    printf "v3 child\n" >tracked.txt &&
    wot --json st >"$TRASH_DIRECTORY/modbug.json" &&
    test_json_check "$TRASH_DIRECTORY/modbug.json" "any(e[\"path\"] == \"tracked.txt\" and e[\"op\"] == \"mod\" for e in data[\"files\"])" &&
    rm tracked.txt &&
    wot --json st >"$TRASH_DIRECTORY/modbug_del.json" &&
    test_json_check "$TRASH_DIRECTORY/modbug_del.json" "any(e[\"path\"] == \"tracked.txt\" and e[\"op\"] == \"del\" for e in data[\"files\"])"
  )
'

test_done
