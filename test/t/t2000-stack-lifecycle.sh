#!/usr/bin/env bash
TEST_DESCRIPTION='Stack lifecycle: start, switch, desc (multi-line UTF-8 & WOT_EDITOR), split, fold, move --onto, drop, --dry-run, graph/log alias, inspect'
. "$(dirname "$0")/test-lib.sh"

must_fail_nonzero() {
  local rc=0
  "$@" || rc=$?
  [ "$rc" -gt 0 ] && [ "$rc" -lt 128 ]
}

test_expect_success PYTHON3 'start, switch, and desc (multi-line, UTF-8, and WOT_EDITOR)' '
  wot open --plain stack_repo "$TRASH_DIRECTORY/work/ws" &&
  (
    cd ws &&
    printf "base\n" >base.txt &&
    wot st >/dev/null &&

    wot desc -m "feat: UTF-8 support (日本語)

Second paragraph with αβγ and details." &&
    wot --json st >"$TRASH_DIRECTORY/st_desc.json" &&
    test_json_check "$TRASH_DIRECTORY/st_desc.json" "\"日本語\" in data[\"description\"] and \"Second paragraph\" in data[\"description\"]" &&

    cat >"$TRASH_DIRECTORY/fake_editor.sh" <<\EOF &&
#!/usr/bin/env sh
cat >"$1" <<EOM
# ignored comment line
edited via WOT_EDITOR

line two UTF-8 Ω
EOM
EOF
    chmod +x "$TRASH_DIRECTORY/fake_editor.sh" &&
    WOT_EDITOR="$TRASH_DIRECTORY/fake_editor.sh" wot desc &&
    wot --json st >"$TRASH_DIRECTORY/st_ed.json" &&
    test_json_check "$TRASH_DIRECTORY/st_ed.json" "data[\"description\"].startswith(\"edited via WOT_EDITOR\") and \"Ω\" in data[\"description\"] and \"ignored comment\" not in data[\"description\"]" &&

    c1_id="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/st_ed.json\"))[\"current_change_id\"])")" &&
    wot start -m "child change" &&
    printf "child\n" >child.txt &&
    wot st >/dev/null &&
    c2_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot switch "$c1_id" &&
    test_path_is_file base.txt &&
    test_path_is_missing child.txt &&

    wot switch "$c2_id" &&
    test_path_is_file child.txt
  )
'

test_expect_success PYTHON3 'split (paths and --dry-run) separates stacked changes cleanly' '
  (
    cd ws &&
    wot start -m "combined split candidate" &&
    printf "part A\n" >split_a.txt &&
    printf "part B\n" >split_b.txt &&
    wot st >/dev/null &&

    wot --json graph >"$TRASH_DIRECTORY/before_split.json" &&
    wot --json split --dry-run split_a.txt >"$TRASH_DIRECTORY/split_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/split_dry.json" "data[\"dry_run\"] is True and data[\"would_mutate\"] is True" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/split_dry.json" &&
    wot --json graph >"$TRASH_DIRECTORY/after_split_dry.json" &&
    test_cmp "$TRASH_DIRECTORY/before_split.json" "$TRASH_DIRECTORY/after_split_dry.json" &&

    must_fail_nonzero wot split nonexistent_path.txt >"$TRASH_DIRECTORY/bad_split.out" 2>"$TRASH_DIRECTORY/bad_split.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/bad_split.err" &&

    wot --json split split_a.txt >"$TRASH_DIRECTORY/split.json" &&
    test_json_check "$TRASH_DIRECTORY/split.json" "bool(data[\"first\"]) and bool(data[\"rest\"]) and data[\"first\"] != data[\"rest\"]" &&

    first_id="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/split.json\"))[\"first\"])")" &&
    rest_id="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/split.json\"))[\"rest\"])")" &&

    wot switch "$first_id" &&
    test_path_is_file split_a.txt &&
    test_path_is_missing split_b.txt &&

    wot switch "$rest_id" &&
    test_path_is_file split_a.txt &&
    test_path_is_file split_b.txt
  )
'

test_expect_success PYTHON3 'fold (--dry-run + real), move --onto (--dry-run + real), and drop (--dry-run + real)' '
  (
    cd ws &&
    wot --json graph >"$TRASH_DIRECTORY/before_fold_dry.json" &&
    wot --json fold --dry-run >"$TRASH_DIRECTORY/fold_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_dry.json" "data[\"dry_run\"] is True and data[\"would_mutate\"] is True" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/fold_dry.json" &&
    wot --json graph >"$TRASH_DIRECTORY/after_fold_dry.json" &&
    test_cmp "$TRASH_DIRECTORY/before_fold_dry.json" "$TRASH_DIRECTORY/after_fold_dry.json" &&

    wot --json fold >"$TRASH_DIRECTORY/fold.json" &&
    test_json_check "$TRASH_DIRECTORY/fold.json" "bool(data[\"dst\"])" &&
    test_path_is_file split_a.txt &&
    test_path_is_file split_b.txt &&

    folded_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "onto branch" main@1 &&
    printf "onto base\n" >onto.txt &&
    wot st >/dev/null &&
    onto_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot --json graph >"$TRASH_DIRECTORY/before_move_dry.json" &&
    wot --json move "$folded_id" --onto "$onto_id" --dry-run >"$TRASH_DIRECTORY/move_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/move_dry.json" "data[\"dry_run\"] is True and data[\"would_mutate\"] is True" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/move_dry.json" &&
    wot --json graph >"$TRASH_DIRECTORY/after_move_dry.json" &&
    test_cmp "$TRASH_DIRECTORY/before_move_dry.json" "$TRASH_DIRECTORY/after_move_dry.json" &&

    wot --json move "$folded_id" --onto "$onto_id" >"$TRASH_DIRECTORY/move.json" &&
    test_json_check "$TRASH_DIRECTORY/move.json" "data[\"change_id\"] == \"$folded_id\" and data.get(\"conflicts\", []) == []" &&

    wot switch "$folded_id" &&
    test_path_is_file onto.txt &&
    test_path_is_file split_a.txt &&
    test_path_is_file split_b.txt &&

    wot start -m "disposable change" &&
    printf "temp\n" >temp.txt &&
    wot st >/dev/null &&
    drop_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot --json graph >"$TRASH_DIRECTORY/before_drop_dry.json" &&
    wot --json drop "$drop_id" --dry-run >"$TRASH_DIRECTORY/drop_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/drop_dry.json" "data[\"dry_run\"] is True and data[\"would_mutate\"] is True" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/drop_dry.json" &&
    wot --json graph >"$TRASH_DIRECTORY/after_drop_dry.json" &&
    test_cmp "$TRASH_DIRECTORY/before_drop_dry.json" "$TRASH_DIRECTORY/after_drop_dry.json" &&

    wot --json drop "$drop_id" >"$TRASH_DIRECTORY/drop.json" &&
    test_json_check "$TRASH_DIRECTORY/drop.json" "data[\"change_id\"] == \"$drop_id\"" &&
    wot --json graph >"$TRASH_DIRECTORY/after_drop.json" &&
    test_json_check "$TRASH_DIRECTORY/after_drop.json" "not any(e[\"change_id\"] == \"$drop_id\" for e in data[\"entries\"])"
  )
'

test_expect_success PYTHON3 'wot graph and wot log alias match, inspect offline fails 5, and wot verify --strict passes' '
  (
    cd ws &&
    wot graph >"$TRASH_DIRECTORY/g.out" &&
    wot log >"$TRASH_DIRECTORY/l.out" &&
    test_cmp "$TRASH_DIRECTORY/g.out" "$TRASH_DIRECTORY/l.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/g.out" &&

    wot inspect --help >"$TRASH_DIRECTORY/insp_help.out" &&
    test_grep "Inspect a workspace snapshot" "$TRASH_DIRECTORY/insp_help.out" &&
    test_expect_code 5 wot inspect ws-offline-check >"$TRASH_DIRECTORY/insp.out" 2>"$TRASH_DIRECTORY/insp.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/insp.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/insp.err" &&

    wot verify --strict --full --json >"$TRASH_DIRECTORY/ver20.json" &&
    test_json_check "$TRASH_DIRECTORY/ver20.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_done
