#!/usr/bin/env bash
TEST_DESCRIPTION='Code exploration CLI (wot search & wot symbols): schema/guide discovery, empty-match exit 0, live @ overlay, -F fixed-strings, -p globs, cursor pagination, --fields/--raw-fields, lazy signatures, and SCIP protobuf ingestion with source_blob_id invalidation'
. "$(dirname "$0")/test-lib.sh"

test_expect_success PYTHON3 'categorized help, wot schema --category code-explore, wot guide --topic code, and -h == --help' '
  wot --help >"$TRASH_DIRECTORY/help.out" &&
  test_grep "Code Search & Symbols" "$TRASH_DIRECTORY/help.out" &&
  test_grep "search" "$TRASH_DIRECTORY/help.out" &&
  test_grep "symbols" "$TRASH_DIRECTORY/help.out" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/help.out" &&

  wot search --help >"$TRASH_DIRECTORY/search_help.out" &&
  wot search -h >"$TRASH_DIRECTORY/search_h.out" &&
  test_cmp "$TRASH_DIRECTORY/search_help.out" "$TRASH_DIRECTORY/search_h.out" &&
  test_grep "[-]-fixed-strings" "$TRASH_DIRECTORY/search_help.out" &&
  test_grep "[-]-cursor" "$TRASH_DIRECTORY/search_help.out" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/search_help.out" &&

  wot symbols --help >"$TRASH_DIRECTORY/symbols_help.out" &&
  wot symbols -h >"$TRASH_DIRECTORY/symbols_h.out" &&
  test_cmp "$TRASH_DIRECTORY/symbols_help.out" "$TRASH_DIRECTORY/symbols_h.out" &&
  test_grep "[-]-ingest" "$TRASH_DIRECTORY/symbols_help.out" &&
  test_grep "[-]-prefix" "$TRASH_DIRECTORY/symbols_help.out" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/symbols_help.out" &&

  wot schema --category code-explore --json >"$TRASH_DIRECTORY/schema_code.json" &&
  test_json_check "$TRASH_DIRECTORY/schema_code.json" "
    data[\"schema_version\"] == 1
    and {c[\"name\"] for c in data[\"commands\"]} == {\"search\", \"symbols\"}
    and all(c[\"category\"] == \"code-explore\" and c[\"safe_for_agents\"] is True and c[\"works_in_plain_mode\"] is True for c in data[\"commands\"])
  " &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/schema_code.json" &&

  wot guide --topic code --json >"$TRASH_DIRECTORY/guide_code.json" &&
  test_json_check "$TRASH_DIRECTORY/guide_code.json" "
    data[\"topic\"] == \"code\"
    and len(data[\"sections\"]) == 1
    and data[\"sections\"][0][\"id\"] == \"code\"
    and any(\"wot search\" in line for line in data[\"sections\"][0][\"lines\"])
    and any(\"wot symbols\" in line for line in data[\"sections\"][0][\"lines\"])
    and any(\"wot inspect --map\" in line for line in data[\"sections\"][0][\"lines\"])
  " &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/guide_code.json"
'

test_expect_success PYTHON3 'wot search in --plain mode: empty exit 0, live @ overlay, -F, -p globs, cursor pagination, and --fields' '
  wot open --plain search_repo "$TRASH_DIRECTORY/work/ws_search" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_search" &&

    # 1. Empty match returns exit 0 with deterministic JSON envelope
    wot search "nonexistent_token_xyz" >"$TRASH_DIRECTORY/empty_human.out" &&
    test_grep "No matches found" "$TRASH_DIRECTORY/empty_human.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/empty_human.out" &&

    wot --json search "nonexistent_token_xyz" >"$TRASH_DIRECTORY/empty.json" &&
    test_json_check "$TRASH_DIRECTORY/empty.json" "
      data[\"hits\"] == []
      and data[\"coverage\"] == \"local_full\"
      and data[\"radar_status\"] == \"offline_plain\"
      and data[\"truncated\"] is False
      and data[\"next_cursor\"] is None
    " &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/empty.json" &&

    # 2. Live uncommitted edits on disk in @ are searched automatically with zero extra commit/add step
    mkdir -p crates/alpha/src crates/beta/src docs &&
    cat >crates/alpha/src/lib.rs <<-\EOF &&
	pub struct AlphaConfig {
	    pub retries: u32,
	}

	pub fn alpha_compute(x: i32, y: i32) -> i32 {
	    // literal metacharacters: foo.bar(baz)
	    // shared_glob_marker
	    // page_item_1
	    // page_item_2
	    x + y
	}

	pub fn alpha_helper() -> bool {
	    // page_item_3
	    true
	}
	EOF
    cat >crates/beta/src/util.rs <<-\EOF &&
	pub fn beta_caller() -> i32 {
	    // regex decoy: fooXbarYbazZ
	    // shared_glob_marker
	    // page_item_4
	    // page_item_5
	    crate::alpha_compute(10, 20)
	}
	EOF
    cat >docs/notes.md <<-\EOF &&
	# Design Notes
	shared_glob_marker appears in markdown docs too.
	EOF

    wot --json search "alpha_compute" >"$TRASH_DIRECTORY/live1.json" &&
    test_json_check "$TRASH_DIRECTORY/live1.json" "
      data[\"coverage\"] == \"local_full\"
      and data[\"radar_status\"] == \"offline_plain\"
      and {h[\"path\"] for h in data[\"hits\"]} == {\"crates/alpha/src/lib.rs\", \"crates/beta/src/util.rs\"}
    " &&

    # Mutate file on disk without running wot st/desc and verify immediate search visibility
    printf "\n// ephemeral_live_edit_42\n" >>crates/alpha/src/lib.rs &&
    wot --json search "ephemeral_live_edit_42" >"$TRASH_DIRECTORY/live2.json" &&
    test_json_check "$TRASH_DIRECTORY/live2.json" "
      len(data[\"hits\"]) == 1
      and data[\"hits\"][0][\"path\"] == \"crates/alpha/src/lib.rs\"
    " &&

    # 3. -F / --fixed-strings treats regex metacharacters literally
    wot --json search -F "foo.bar(baz)" >"$TRASH_DIRECTORY/fixed_short.json" &&
    wot --json search --fixed-strings "foo.bar(baz)" >"$TRASH_DIRECTORY/fixed_long.json" &&
    test_cmp "$TRASH_DIRECTORY/fixed_short.json" "$TRASH_DIRECTORY/fixed_long.json" &&
    test_json_check "$TRASH_DIRECTORY/fixed_short.json" "
      len(data[\"hits\"]) == 1
      and data[\"hits\"][0][\"path\"] == \"crates/alpha/src/lib.rs\"
    " &&

    # 4. -p / --path glob filtering
    wot --json search "shared_glob_marker" -p "crates/*/src/*.rs" >"$TRASH_DIRECTORY/glob.json" &&
    test_json_check "$TRASH_DIRECTORY/glob.json" "
      {h[\"path\"] for h in data[\"hits\"]} == {\"crates/alpha/src/lib.rs\", \"crates/beta/src/util.rs\"}
    " &&

    # 5. --limit + --cursor deterministic pagination
    wot --json search "page_item_" --limit 2 >"$TRASH_DIRECTORY/p1.json" &&
    test_json_check "$TRASH_DIRECTORY/p1.json" "
      len(data[\"hits\"]) == 2
      and data[\"truncated\"] is True
      and isinstance(data[\"next_cursor\"], str) and len(data[\"next_cursor\"]) > 0
    " &&
    cur1="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/p1.json\"))[\"next_cursor\"])")" &&

    wot --json search "page_item_" --limit 2 --cursor "$cur1" >"$TRASH_DIRECTORY/p2.json" &&
    test_json_check "$TRASH_DIRECTORY/p2.json" "
      len(data[\"hits\"]) == 2
      and data[\"truncated\"] is True
      and isinstance(data[\"next_cursor\"], str) and len(data[\"next_cursor\"]) > 0
    " &&
    cur2="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/p2.json\"))[\"next_cursor\"])")" &&

    wot --json search "page_item_" --limit 2 --cursor "$cur2" >"$TRASH_DIRECTORY/p3.json" &&
    test_json_check "$TRASH_DIRECTORY/p3.json" "
      len(data[\"hits\"]) == 1
      and data[\"truncated\"] is False
      and data[\"next_cursor\"] is None
    " &&
    python3 - "$TRASH_DIRECTORY/p1.json" "$TRASH_DIRECTORY/p2.json" "$TRASH_DIRECTORY/p3.json" <<-\PYEOF &&
	import json, sys
	pages = [json.load(open(p))["hits"] for p in sys.argv[1:4]]
	combined = [(h["path"], h["line_no"]) for pg in pages for h in pg]
	assert len(combined) == 5 and len(set(combined)) == 5, f"expected 5 distinct hits, got {combined}"
	PYEOF

    # 6. --fields preserves truncated, next_cursor, and coverage (even on empty hits); --raw-fields omits them; bogus fails exit 2
    wot --json --fields hits.path search "shared_glob_marker" --limit 2 >"$TRASH_DIRECTORY/fields_hit.json" &&
    test_json_check "$TRASH_DIRECTORY/fields_hit.json" "
      \"hits\" in data
      and all(set(h.keys()) == {\"path\"} for h in data[\"hits\"])
      and data[\"truncated\"] is True
      and data[\"next_cursor\"] is not None
      and data[\"coverage\"] == \"local_full\"
    " &&

    wot --json --fields hits.path search "still_no_match_anywhere_000" >"$TRASH_DIRECTORY/fields_empty.json" &&
    test_json_check "$TRASH_DIRECTORY/fields_empty.json" "
      data[\"hits\"] == []
      and data[\"truncated\"] is False
      and \"next_cursor\" in data
      and data[\"coverage\"] == \"local_full\"
    " &&

    wot --json --fields hits.path --raw-fields search "shared_glob_marker" >"$TRASH_DIRECTORY/fields_raw.json" &&
    test_json_check "$TRASH_DIRECTORY/fields_raw.json" "
      set(data.keys()) == {\"hits\"}
      and all(set(h.keys()) == {\"path\"} for h in data[\"hits\"])
    " &&

    test_expect_code 2 wot schema --fields bogus_col >"$TRASH_DIRECTORY/bogus_human.out" 2>"$TRASH_DIRECTORY/bogus.err" &&
    test_must_be_empty "$TRASH_DIRECTORY/bogus_human.out" &&
    test_grep "Run: wot schema --json" "$TRASH_DIRECTORY/bogus.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/bogus.err" &&

    test_expect_code 2 wot --json --fields bogus_col search "shared_glob_marker" >"$TRASH_DIRECTORY/bogus_json.out" 2>"$TRASH_DIRECTORY/bogus_json.err" &&
    test_must_be_empty "$TRASH_DIRECTORY/bogus_json.out" &&
    test_json_check "$TRASH_DIRECTORY/bogus_json.err" "
      data[\"ok\"] is False
      and data[\"exit_code\"] == 2
      and data[\"next_cmd\"] == \"wot schema --json\"
    "
  )
'

test_expect_success PYTHON3 'wot symbols: --prefix, --kind fn, --role def, path globs, and lazy CAS signature hydration' '
  (
    cd "$TRASH_DIRECTORY/work/ws_search" &&

    # 1. Prefix search
    wot --json symbols alpha_ --prefix >"$TRASH_DIRECTORY/sym_pref.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_pref.json" "
      {\"alpha_compute\", \"alpha_helper\"}.issubset({s[\"name\"] for s in data[\"symbols\"]})
      and \"AlphaConfig\" not in {s[\"name\"] for s in data[\"symbols\"]}
    " &&

    # 2. Kind filter (--kind fn excludes AlphaConfig struct)
    wot --json symbols --prefix --kind fn >"$TRASH_DIRECTORY/sym_kind_fn.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_kind_fn.json" "
      len(data[\"symbols\"]) >= 3
      and all(s[\"kind\"] == \"function\" for s in data[\"symbols\"])
      and {\"alpha_compute\", \"alpha_helper\", \"beta_caller\"}.issubset({s[\"name\"] for s in data[\"symbols\"]})
      and \"AlphaConfig\" not in {s[\"name\"] for s in data[\"symbols\"]}
    " &&

    # 3. Role filter (--role def) + lazy CAS signature hydration (JSON & human output)
    wot --json symbols alpha_compute --role def >"$TRASH_DIRECTORY/sym_def.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_def.json" "
      len(data[\"symbols\"]) == 1
      and data[\"symbols\"][0][\"role\"] == \"definition\"
      and data[\"symbols\"][0][\"path\"] == \"crates/alpha/src/lib.rs\"
      and \"fn alpha_compute(x: i32, y: i32) -> i32\" in (data[\"symbols\"][0].get(\"signature\") or \"\")
    " &&

    wot symbols alpha_compute --role def >"$TRASH_DIRECTORY/sym_def.txt" &&
    test_grep "alpha_compute" "$TRASH_DIRECTORY/sym_def.txt" &&
    test_grep "fn alpha_compute\(x: i32, y: i32\) -> i32" "$TRASH_DIRECTORY/sym_def.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/sym_def.txt" &&

    # 4. Path glob filter (-p)
    wot --json symbols --prefix --role def -p "crates/beta/src/*.rs" >"$TRASH_DIRECTORY/sym_glob.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_glob.json" "
      [s[\"name\"] for s in data[\"symbols\"]] == [\"beta_caller\"]
      and all(s[\"path\"] == \"crates/beta/src/util.rs\" for s in data[\"symbols\"])
    "
  )
'

test_expect_success PYTHON3 'wot symbols --ingest ingests canonical .scip protobuf and invalidates stale per-path source_blob_id on edit' '
  (
    cd "$TRASH_DIRECTORY/work/ws_search" &&
    SCIP_FILE="$TRASH_DIRECTORY/index.scip" &&

    # Build a valid canonical scip.proto binary fixture with:
    # - Document (relative_path=1, occurrences=2, symbols=3, language=4)
    # - Occurrence (range=1, symbol=2, symbol_roles=3, enclosing_range=7)
    # - SymbolInformation (symbol=1, documentation=3, relationships=4, kind=5, display_name=6)
    # - Relationship (symbol=1, is_reference=2)
    python3 - "$SCIP_FILE" <<-\PYEOF &&
	import sys

	def varint(v):
	    out = bytearray()
	    while True:
	        b = v & 0x7F
	        v >>= 7
	        if v:
	            out.append(b | 0x80)
	        else:
	            out.append(b)
	            break
	    return bytes(out)

	def f_varint(tag, val):
	    return varint((tag << 3) | 0) + varint(val)

	def f_bytes(tag, payload):
	    if isinstance(payload, str):
	        payload = payload.encode("utf-8")
	    return varint((tag << 3) | 2) + varint(len(payload)) + payload

	def packed_ints(vals):
	    return b"".join(varint(x) for x in vals)

	sym_alpha = "rust-analyzer cargo alpha 0.1.0 scip_enriched_fn()."
	sym_beta = "rust-analyzer cargo beta 0.1.0 scip_kept_beta_fn()."

	# Document 1: crates/alpha/src/lib.rs
	occ1 = (
	    f_bytes(1, packed_ints([4, 7, 4, 23]))     # range = 1 (0-indexed -> 1-indexed line 5)
	    + f_bytes(2, sym_alpha)                    # symbol = 2
	    + f_varint(3, 1)                           # symbol_roles = 3 (Definition = 0x1)
	    + f_bytes(7, packed_ints([4, 0, 11, 1]))   # enclosing_range = 7 (lines 5..12)
	)
	rel1 = (
	    f_bytes(1, sym_beta)                       # Relationship.symbol = 1
	    + f_varint(2, 1)                           # Relationship.is_reference = 2
	)
	syminfo1 = (
	    f_bytes(1, sym_alpha)                      # SymbolInformation.symbol = 1
	    + f_bytes(3, "Compiler-verified SCIP docs for alpha.")  # documentation = 3
	    + f_bytes(4, rel1)                         # relationships = 4
	    + f_varint(5, 17)                          # kind = 5 (Function = 17)
	    + f_bytes(6, "scip_enriched_fn")           # display_name = 6
	)
	doc1 = (
	    f_bytes(1, "crates/alpha/src/lib.rs")
	    + f_bytes(2, occ1)
	    + f_bytes(3, syminfo1)
	    + f_bytes(4, "rust")
	)

	# Document 2: crates/beta/src/util.rs
	occ2 = (
	    f_bytes(1, packed_ints([0, 7, 0, 24]))
	    + f_bytes(2, sym_beta)
	    + f_varint(3, 1)
	    + f_bytes(7, packed_ints([0, 0, 6, 1]))
	)
	syminfo2 = (
	    f_bytes(1, sym_beta)
	    + f_bytes(3, "SCIP docs for beta.")
	    + f_varint(5, 17)
	    + f_bytes(6, "scip_kept_beta_fn")
	)
	doc2 = (
	    f_bytes(1, "crates/beta/src/util.rs")
	    + f_bytes(2, occ2)
	    + f_bytes(3, syminfo2)
	    + f_bytes(4, "rust")
	)

	index_bytes = f_bytes(2, doc1) + f_bytes(2, doc2)
	with open(sys.argv[1], "wb") as fp:
	    fp.write(index_bytes)
	PYEOF

    wot --json symbols --ingest "$SCIP_FILE" >"$TRASH_DIRECTORY/ingest.json" &&
    test_json_check "$TRASH_DIRECTORY/ingest.json" "
      data[\"repo\"] == \"search_repo\"
      and data[\"files_indexed\"] == 2
      and data[\"records_ingested\"] == 2
    " &&
    INGESTED_REV="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/ingest.json\"))[\"rev_id\"])")" &&

    # Verify enriched SCIP symbols appear on @ immediately after ingestion
    wot --json symbols scip_ --prefix >"$TRASH_DIRECTORY/scip_before.json" &&
    test_json_check "$TRASH_DIRECTORY/scip_before.json" "
      data[\"index_tier\"] == \"ast+scip\"
      and {s[\"name\"] for s in data[\"symbols\"]} == {\"scip_enriched_fn\", \"scip_kept_beta_fn\"}
      and any(
        s[\"name\"] == \"scip_enriched_fn\"
        and s[\"enclosing_start_line\"] == 5
        and s[\"enclosing_end_line\"] == 12
        and (s.get(\"doc_byte_len\") or 0) > 0
        for s in data[\"symbols\"]
      )
    " &&

    # Verify per-path overlay/source_blob_id invalidation on INGESTED_REV when ONLY crates/alpha/src/lib.rs changes:
    # alpha SCIP record is invalidated while untouched beta SCIP record stays active (ast+scip)
    python3 - .wot-ws/local_store "$INGESTED_REV" <<-\PYEOF &&
	import json, struct, subprocess, sys
	store_dir, rev_id = sys.argv[1], sys.argv[2]
	session_ctx = json.dumps({
	    "principal_kind": "User", "user_id": "alice", "user_name": "Alice Author", "user_email": "alice@example.com",
	    "via": [], "grant": {"repos": "All", "ro_prefixes": [""], "rw_prefixes": [""], "deny_prefixes": [], "cli_allow": None, "allow_owners_approval": True},
	    "expires_ns": 4000000000000000000, "revoked": False, "login_key_fp": [0]*32, "login_ns": 1, "hw_flags": 0
	})
	req = {
	    "v": 1,
	    "req_id": "scip-ov-1",
	    "op": "api_call",
	    "method": "symbols",
	    "caller_principal": session_ctx,
	    "args": {
	        "repo": "search_repo",
	        "at": f"rev:{rev_id}",
	        "name": "",
	        "prefix": True,
	        "overlay": {
	            "crates/alpha/src/lib.rs": {
	                "content": "pub fn fresh_after_edit() -> u32 { 99 }\n",
	                "executable": False,
	            }
	        },
	    },
	}
	jb = json.dumps(req).encode("utf-8")
	frame = struct.pack(">II", 4 + len(jb), len(jb)) + jb
	p = subprocess.run(["wot-engine", "--store", store_dir], input=frame, capture_output=True, timeout=15)
	assert p.returncode == 0, p.stderr.decode()
	fl, jl = struct.unpack(">II", p.stdout[:8])
	rep = json.loads(p.stdout[8:8+jl].decode("utf-8"))
	assert rep["ok"] is True, rep
	names = {s["name"] for s in rep["data"]["symbols"]}
	assert "scip_enriched_fn" not in names, f"stale SCIP symbol leaked for modified path: {names}"
	assert "fresh_after_edit" in names, f"overlay AST symbol missing: {names}"
	assert "scip_kept_beta_fn" in names, f"untouched path SCIP symbol should remain valid: {names}"
	assert rep["data"]["index_tier"] == "ast+scip", rep["data"]
	PYEOF

    # Modify crates/alpha/src/lib.rs on disk in @ and verify CLI wot symbols invalidates stale SCIP cleanly without failing
    printf "\npub fn disk_modified_symbol() -> u32 { 123 }\n" >>crates/alpha/src/lib.rs &&
    wot --json symbols --prefix >"$TRASH_DIRECTORY/scip_after_disk.json" &&
    test_json_check "$TRASH_DIRECTORY/scip_after_disk.json" "
      \"disk_modified_symbol\" in {s[\"name\"] for s in data[\"symbols\"]}
      and \"scip_enriched_fn\" not in {s[\"name\"] for s in data[\"symbols\"]}
    " &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/scip_after_disk.json"
  )
'

test_done
