#!/usr/bin/env bash
TEST_DESCRIPTION='main@1 refs, multi-step undo and redo, history, history --restore <op_id>, disk/DB consistency, and wot verify --strict'
. "$(dirname "$0")/test-lib.sh"

must_fail_nonzero() {
  local rc=0
  "$@" || rc=$?
  [ "$rc" -gt 0 ] && [ "$rc" -lt 128 ]
}

test_expect_success PYTHON3 'main@1 genesis ref resolves cleanly and anchors branching' '
  wot open --plain refs_repo "$TRASH_DIRECTORY/work/ws" &&
  (
    cd ws &&
    wot --json graph -r main@1 >"$TRASH_DIRECTORY/main1.json" &&
    test_json_check "$TRASH_DIRECTORY/main1.json" "len(data[\"entries\"]) == 1 and data[\"entries\"][0][\"seq\"] == 1" &&

    printf "from change 1\n" >c1.txt &&
    wot desc -m "change one" &&
    c1_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    # Branch directly off main@1 (parallel to c1, not stacked on c1)
    wot start -m "branch from main@1" main@1 &&
    test_path_is_missing c1.txt &&
    printf "from change 2\n" >c2.txt &&
    wot st >/dev/null &&

    wot --json diff >"$TRASH_DIRECTORY/diff_c2.json" &&
    test_json_check "$TRASH_DIRECTORY/diff_c2.json" "len(data[\"changes\"]) == 1 and data[\"changes\"][0][\"path\"] == \"c2.txt\"" &&

    wot switch "$c1_id" &&
    test_path_is_file c1.txt &&
    test_path_is_missing c2.txt
  )
'

test_expect_success PYTHON3 'multi-step undo, redo, bounds errors, and history --restore' '
  wot open --plain undo_repo "$TRASH_DIRECTORY/work/ws_undo" &&
  (
    cd ws_undo &&
    printf "step1\n" >f1.txt &&
    wot desc -m "op1 desc" &&
    c1_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "op2 second" &&
    printf "step2\n" >f2.txt &&
    wot st >/dev/null &&
    c2_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "op3 third" &&
    printf "step3\n" >f3.txt &&
    wot desc -m "op3 final desc" &&
    c3_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot history >"$TRASH_DIRECTORY/hist.out" &&
    test_grep "desc |start " "$TRASH_DIRECTORY/hist.out" &&
    wot --json history >"$TRASH_DIRECTORY/hist.json" &&
    test_json_check "$TRASH_DIRECTORY/hist.json" "len(data[\"entries\"]) >= 4 and any(e[\"is_current\"] for e in data[\"entries\"])" &&

    # Undo step 1 (op3 final desc -> back to "op3 third" with f3.txt intact)
    wot --json undo >"$TRASH_DIRECTORY/u1.json" &&
    test_json_check "$TRASH_DIRECTORY/u1.json" "\"op_id\" in data and \"active_op_seq\" in data" &&
    wot --json st >"$TRASH_DIRECTORY/st_u1.json" &&
    test_json_check "$TRASH_DIRECTORY/st_u1.json" "data[\"current_change_id\"] == \"$c3_id\" and data[\"description\"] == \"op3 third\"" &&
    test_path_is_file f3.txt &&

    # Undo step 2 (start c3 -> back on c2, f3.txt removed from working tree)
    wot undo >"$TRASH_DIRECTORY/u2.out" &&
    wot --json st >"$TRASH_DIRECTORY/st_u2.json" &&
    test_json_check "$TRASH_DIRECTORY/st_u2.json" "data[\"current_change_id\"] == \"$c2_id\" and data[\"description\"] == \"op2 second\"" &&
    test_path_is_file f2.txt &&
    test_path_is_missing f3.txt &&

    # Undo step 3 (start c2 -> back on c1, f2.txt removed from working tree)
    wot undo >"$TRASH_DIRECTORY/u3.out" &&
    wot --json st >"$TRASH_DIRECTORY/st_u3.json" &&
    test_json_check "$TRASH_DIRECTORY/st_u3.json" "data[\"current_change_id\"] == \"$c1_id\"" &&
    test_path_is_file f1.txt &&
    test_path_is_missing f2.txt &&

    # Redo forward across steps (op2=start c2, op3=start c3 with f2.txt, op4=desc c3 with f3.txt)
    wot --json redo >"$TRASH_DIRECTORY/r1.json" &&
    test_json_check "$TRASH_DIRECTORY/r1.json" "\"op_id\" in data" &&
    wot --json st >"$TRASH_DIRECTORY/st_r1.json" &&
    test_json_check "$TRASH_DIRECTORY/st_r1.json" "data[\"current_change_id\"] == \"$c2_id\"" &&

    wot redo >"$TRASH_DIRECTORY/r2.out" &&
    test_path_is_file f2.txt &&
    wot redo >"$TRASH_DIRECTORY/r3.out" &&
    wot --json st >"$TRASH_DIRECTORY/st_r3.json" &&
    test_json_check "$TRASH_DIRECTORY/st_r3.json" "data[\"current_change_id\"] == \"$c3_id\" and data[\"description\"] == \"op3 final desc\"" &&
    test_path_is_file f3.txt &&

    # Redo past tip must fail cleanly with Run: hint
    must_fail_nonzero wot redo >"$TRASH_DIRECTORY/redo_end.out" 2>"$TRASH_DIRECTORY/redo_end.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/redo_end.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/redo_end.err" &&

    # Restore an earlier operation by op_id prefix from history --json
    target_op_prefix="$(python3 - "$TRASH_DIRECTORY/hist.json" <<\PYEOF
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
print(entries[1]["op_id"][:10])
PYEOF
)" &&
    target_seq="$(python3 - "$TRASH_DIRECTORY/hist.json" <<\PYEOF
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
print(entries[1]["op_seq"])
PYEOF
)" &&
    wot history --restore "$target_op_prefix" >"$TRASH_DIRECTORY/rest.out" &&
    wot --json st >"$TRASH_DIRECTORY/st_rest.json" &&
    wot --json history >"$TRASH_DIRECTORY/hist_rest.json" &&
    test_json_check "$TRASH_DIRECTORY/hist_rest.json" "any(e[\"op_seq\"] == $target_seq and e[\"is_current\"] is True for e in data[\"entries\"])" &&
    test_path_is_file f1.txt &&
    test_path_is_missing f3.txt &&

    # Undo remaining entries down to seq 0, then verify empty-undo error
    while wot undo >/dev/null 2>&1; do :; done &&
    must_fail_nonzero wot undo >"$TRASH_DIRECTORY/u_empty.out" 2>"$TRASH_DIRECTORY/u_empty.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/u_empty.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/u_empty.err" &&

    wot verify --strict --full --json >"$TRASH_DIRECTORY/ver14.json" &&
    test_json_check "$TRASH_DIRECTORY/ver14.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_done
