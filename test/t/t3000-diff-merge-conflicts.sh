#!/usr/bin/env bash
TEST_DESCRIPTION='Diff (text, --path, multi-hunk, binary/mode), clean 3-way rebase via move --onto, origin-labelled conflict markers, .wot-conflict.* sidecars, resolve flags, and delete-vs-modify conflicts'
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

test_expect_success PYTHON3 'wot diff covers text, multi-hunk, --path filter, binary NUL, exec mode, and --json' '
  wot open --plain diff_repo "$TRASH_DIRECTORY/work/ws" &&
  (
    DAEMON_PID=""
    trap stop_ws_daemon EXIT
    start_ws_daemon "$TRASH_DIRECTORY/work/ws" diff_repo &&
    export WOT_LOCAL_STORE_DIR=".wot-ws/local_store" &&
    cd ws &&
    python3 - <<\PYEOF &&
with open("multi.txt", "w", encoding="utf-8") as f:
    for i in range(1, 31):
        f.write(f"line {i}\n")
with open("notes.txt", "w", encoding="utf-8") as f:
    f.write("alpha\nbeta\n")
with open("tool.sh", "w", encoding="utf-8") as f:
    f.write("#!/bin/sh\necho ok\n")
with open("blob.bin", "wb") as f:
    f.write(b"\x00\x01\x02initial\x00")
PYEOF
    wot st >/dev/null &&

    wot start -m "diff target" &&
    python3 - <<\PYEOF &&
lines = [f"line {i}\n" for i in range(1, 31)]
lines[1] = "line 2 EDITED-TOP\n"
lines[27] = "line 28 EDITED-BOT\n"
with open("multi.txt", "w", encoding="utf-8") as f:
    f.writelines(lines)
with open("notes.txt", "w", encoding="utf-8") as f:
    f.write("alpha\nbeta changed\n")
with open("blob.bin", "wb") as f:
    f.write(b"\x00\x01\xffupdated\x00")
PYEOF
    chmod +x tool.sh &&
    wot st >/dev/null &&

    wot diff >"$TRASH_DIRECTORY/diff_all.out" &&
    test_grep "multi.txt" "$TRASH_DIRECTORY/diff_all.out" &&
    test_grep "EDITED-TOP" "$TRASH_DIRECTORY/diff_all.out" &&
    test_grep "EDITED-BOT" "$TRASH_DIRECTORY/diff_all.out" &&
    test_grep "notes.txt" "$TRASH_DIRECTORY/diff_all.out" &&
    test_grep "blob.bin" "$TRASH_DIRECTORY/diff_all.out" &&
    test_grep "tool.sh" "$TRASH_DIRECTORY/diff_all.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/diff_all.out" &&

    wot diff --path multi.txt >"$TRASH_DIRECTORY/diff_multi.out" &&
    hunk_count="$(grep -c "^@@ " "$TRASH_DIRECTORY/diff_multi.out" || true)" &&
    [ "$hunk_count" -ge 2 ] &&
    test_grep_not "notes.txt" "$TRASH_DIRECTORY/diff_multi.out" &&

    wot --json diff >"$TRASH_DIRECTORY/diff.json" &&
    test_json_check "$TRASH_DIRECTORY/diff.json" "any(c[\"path\"] == \"multi.txt\" and c[\"unified\"].count(\"@@ \") >= 2 for c in data[\"changes\"])" &&
    test_json_check "$TRASH_DIRECTORY/diff.json" "any(c[\"path\"] == \"tool.sh\" and c[\"op\"] == \"mode\" for c in data[\"changes\"])" &&
    stop_ws_daemon
  )
'

test_expect_success PYTHON3 'clean 3-way rebase via move --onto merges disjoint edits in the same file' '
  wot open --plain clean3_repo "$TRASH_DIRECTORY/work/ws_clean3" &&
  (
    DAEMON_PID=""
    trap stop_ws_daemon EXIT
    start_ws_daemon "$TRASH_DIRECTORY/work/ws_clean3" clean3_repo &&
    export WOT_LOCAL_STORE_DIR=".wot-ws/local_store" &&
    cd ws_clean3 &&
    python3 - <<\PYEOF &&
with open("shared.txt", "w", encoding="utf-8") as f:
    for i in range(1, 21):
        f.write(f"row {i}\n")
PYEOF
    wot desc -m "common base" &&
    base_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "branch onto" "$base_id" &&
    python3 - <<\PYEOF &&
rows = [f"row {i}\n" for i in range(1, 21)]
rows[1] = "row 2 ONTO-EDIT\n"
open("shared.txt", "w", encoding="utf-8").writelines(rows)
PYEOF
    wot st >/dev/null &&
    onto_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "branch mine" "$base_id" &&
    python3 - <<\PYEOF &&
rows = [f"row {i}\n" for i in range(1, 21)]
rows[18] = "row 19 MINE-EDIT\n"
open("shared.txt", "w", encoding="utf-8").writelines(rows)
PYEOF
    wot st >/dev/null &&
    mine_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot --json move "$mine_id" --onto "$onto_id" >"$TRASH_DIRECTORY/move3.json" &&
    test_json_check "$TRASH_DIRECTORY/move3.json" "data.get(\"conflicts\", []) == []" &&
    test_grep "ONTO-EDIT" shared.txt &&
    test_grep "MINE-EDIT" shared.txt &&
    test_grep_not "<<<<<<" shared.txt &&

    stop_ws_daemon &&
    unset WOT_LOCAL_STORE_DIR &&
    wot verify --store .wot-ws/local_store --strict --full --json >"$TRASH_DIRECTORY/ver3_clean.json" &&
    test_json_check "$TRASH_DIRECTORY/ver3_clean.json" "data[\"ok\"] is True"
  )
'

test_expect_success PYTHON3 'conflicting move --onto emits origin-labelled markers, .wot-conflict.* sidecars, and supports all resolve flags + delete-vs-modify' '
  wot open --plain conf_repo "$TRASH_DIRECTORY/work/ws_conf" &&
  (
    DAEMON_PID=""
    trap stop_ws_daemon EXIT
    start_ws_daemon "$TRASH_DIRECTORY/work/ws_conf" conf_repo &&
    export WOT_LOCAL_STORE_DIR=".wot-ws/local_store" &&
    cd ws_conf &&
    printf "base keep mine\n" >keep_mine.txt &&
    printf "base keep incoming\n" >keep_inc.txt &&
    printf "base original\n" >keep_base.txt &&
    printf "base custom\n" >custom.txt &&
    printf "base del_mod_keep\n" >del_mod_keep.txt &&
    printf "base mod_del\n" >mod_del.txt &&
    python3 - <<\PYEOF &&
with open("bin_conf.bin", "wb") as f:
    f.write(b"\x00\x01base-binary\x00")
PYEOF
    wot desc -m "conflict base" &&
    base_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "incoming changes" "$base_id" &&
    printf "incoming keep mine\n" >keep_mine.txt &&
    printf "incoming winner\n" >keep_inc.txt &&
    printf "incoming base test\n" >keep_base.txt &&
    printf "incoming custom\n" >custom.txt &&
    rm del_mod_keep.txt &&
    printf "incoming edited mod_del\n" >mod_del.txt &&
    python3 - <<\PYEOF &&
with open("bin_conf.bin", "wb") as f:
    f.write(b"\x00\xffincoming-binary\x00")
PYEOF
    wot st >/dev/null &&
    onto_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "my changes" "$base_id" &&
    printf "my winner\n" >keep_mine.txt &&
    printf "my keep incoming\n" >keep_inc.txt &&
    printf "my base test\n" >keep_base.txt &&
    printf "my custom\n" >custom.txt &&
    printf "my edited del_mod_keep\n" >del_mod_keep.txt &&
    rm mod_del.txt &&
    python3 - <<\PYEOF &&
with open("bin_conf.bin", "wb") as f:
    f.write(b"\x00\xaa mine-binary\x00")
PYEOF
    wot st >/dev/null &&
    mine_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot move "$mine_id" --onto "$onto_id" >"$TRASH_DIRECTORY/move_conf.out" 2>"$TRASH_DIRECTORY/move_conf.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/move_conf.out" &&

    wot --json st >"$TRASH_DIRECTORY/st_conf.json" &&
    test_json_check "$TRASH_DIRECTORY/st_conf.json" "len(data[\"conflicts\"]) == 7" &&
    wot st >"$TRASH_DIRECTORY/st_conf.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/st_conf.out" &&

    for f in keep_mine.txt keep_inc.txt keep_base.txt custom.txt; do
      test_grep "<<<<<<< your change:" "$f" &&
      test_grep "\\|\\|\\|\\|\\|\\|\\| base:" "$f" &&
      test_grep ">>>>>>> incoming:" "$f" &&
      test_assert_clean_wot_language "$f" || exit 1
    done &&

    for sc in .wot-conflict.bin_conf.bin .wot-conflict.del_mod_keep.txt .wot-conflict.mod_del.txt; do
      test_path_is_file "$sc" &&
      test_grep "your change:|incoming:" "$sc" &&
      test_assert_clean_wot_language "$sc" || exit 1
    done &&

    wot resolve --keep-mine keep_mine.txt &&
    printf "my winner\n" >"$TRASH_DIRECTORY/want_mine.tmp" &&
    test_cmp keep_mine.txt "$TRASH_DIRECTORY/want_mine.tmp" &&

    wot resolve --keep-incoming keep_inc.txt &&
    printf "incoming winner\n" >"$TRASH_DIRECTORY/want_inc.tmp" &&
    test_cmp keep_inc.txt "$TRASH_DIRECTORY/want_inc.tmp" &&

    wot resolve --keep-base keep_base.txt &&
    printf "base original\n" >"$TRASH_DIRECTORY/want_base.tmp" &&
    test_cmp keep_base.txt "$TRASH_DIRECTORY/want_base.tmp" &&

    printf "manually resolved line\n" >"$TRASH_DIRECTORY/manual_res.txt" &&
    wot resolve --file "$TRASH_DIRECTORY/manual_res.txt" custom.txt &&
    test_cmp custom.txt "$TRASH_DIRECTORY/manual_res.txt" &&

    wot resolve --keep-mine bin_conf.bin &&
    test_path_is_missing .wot-conflict.bin_conf.bin &&
    python3 - <<\PYEOF &&
assert open("bin_conf.bin", "rb").read() == b"\x00\xaa mine-binary\x00"
PYEOF

    wot resolve --keep-mine del_mod_keep.txt &&
    test_path_is_missing .wot-conflict.del_mod_keep.txt &&
    printf "my edited del_mod_keep\n" >"$TRASH_DIRECTORY/want_dmk.tmp" &&
    test_cmp del_mod_keep.txt "$TRASH_DIRECTORY/want_dmk.tmp" &&

    wot resolve --keep-incoming mod_del.txt &&
    test_path_is_missing .wot-conflict.mod_del.txt &&
    printf "incoming edited mod_del\n" >"$TRASH_DIRECTORY/want_md.tmp" &&
    test_cmp mod_del.txt "$TRASH_DIRECTORY/want_md.tmp" &&

    wot --json st >"$TRASH_DIRECTORY/st_resolved.json" &&
    test_json_check "$TRASH_DIRECTORY/st_resolved.json" "data[\"conflicts\"] == []" &&

    stop_ws_daemon &&
    unset WOT_LOCAL_STORE_DIR &&
    wot verify --store .wot-ws/local_store --strict --full --json >"$TRASH_DIRECTORY/ver_conf.json" &&
    test_json_check "$TRASH_DIRECTORY/ver_conf.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_expect_success 'resolving modify-vs-delete conflict to deletion removes working copy file' '
  wot open --plain delres_repo "$TRASH_DIRECTORY/work/ws_delres" &&
  (
    DAEMON_PID=""
    trap stop_ws_daemon EXIT
    start_ws_daemon "$TRASH_DIRECTORY/work/ws_delres" delres_repo &&
    export WOT_LOCAL_STORE_DIR=".wot-ws/local_store" &&
    cd ws_delres &&
    printf "base\n" >victim.txt &&
    wot desc -m "base" &&
    b="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&
    wot start -m "incoming deletes" "$b" &&
    rm victim.txt &&
    wot st >/dev/null &&
    o="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&
    wot start -m "mine modifies" "$b" &&
    printf "mine edit\n" >victim.txt &&
    wot st >/dev/null &&
    m="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&
    wot move "$m" --onto "$o" >/dev/null &&
    wot resolve --keep-incoming victim.txt &&
    test_path_is_missing victim.txt
  )
'

test_done
