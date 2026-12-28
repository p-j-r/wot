#!/usr/bin/env bash
TEST_DESCRIPTION='Revset queries (wot graph -r): main@N, k..z prefixes, change/rev selectors, parents, ancestors/descendants/stack, range/boolean ops, mine/by/conflicts/delegated, path filter, and @ selector'
. "$(dirname "$0")/test-lib.sh"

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
    test_engine_land_and_derive .wot-ws/local_store rev_repo "$c2_uuid" 2 &&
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
