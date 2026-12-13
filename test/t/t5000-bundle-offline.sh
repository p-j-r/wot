#!/usr/bin/env bash
# Black-box TAP tests for offline GRVBNDL1 bundles across isolated air-gapped --plain workspaces.

test_description="offline GRVBNDL1 bundle create, import, attribution preservation, and corruption rejection"

. "$(dirname "$0")/test-lib.sh"

ALICE_CFG="$TRASH_DIRECTORY/alice.toml"
BOB_CFG="$TRASH_DIRECTORY/bob.toml"
WS_ALICE="$TRASH_DIRECTORY/ws_alice"
WS_BOB="$TRASH_DIRECTORY/ws_bob"
BUNDLE_FILE="$TRASH_DIRECTORY/transfer.wotbundle"

cat >"$ALICE_CFG" <<EOF
[user]
user_id = "alice"
name = "Alice Author"
email = "alice@example.com"

[workstation]
local_store_dir = "$TRASH_DIRECTORY/store_alice"
change_notify_hint = false
EOF

cat >"$BOB_CFG" <<EOF
[user]
user_id = "bob"
name = "Bob Builder"
email = "bob@example.com"

[workstation]
local_store_dir = "$TRASH_DIRECTORY/store_bob"
change_notify_hint = false
EOF

test_expect_success PYTHON3 'open two isolated air-gapped --plain workspaces' '
  WOT_CONFIG="$ALICE_CFG" wot open proj "$WS_ALICE" --plain &&
  WOT_CONFIG="$BOB_CFG" wot open proj "$WS_BOB" --plain &&
  test_path_is_dir "$WS_ALICE/.wot-ws" &&
  test_path_is_dir "$WS_BOB/.wot-ws" &&
  (cd "$WS_BOB" && WOT_CONFIG="$BOB_CFG" wot --json graph -r main >"$TRASH_DIRECTORY/bob_main_before.json")
'

test_expect_success PYTHON3 'create GRVBNDL1 bundle from stacked changes in plain mode' '
  (
    cd "$WS_ALICE" &&
    mkdir -p src &&
    printf "hello from alice\n" >README.md &&
    printf "pub fn part1() -> i32 { 1 }\n" >src/lib.rs &&
    WOT_CONFIG="$ALICE_CFG" wot desc -m "alice: part one" &&
    WOT_CONFIG="$ALICE_CFG" wot --json st >"$TRASH_DIRECTORY/alice_st1.json" &&
    WOT_CONFIG="$ALICE_CFG" wot start -m "alice: part two" &&
    printf "pub fn part2() -> i32 { 2 }\n" >src/extra.rs &&
    WOT_CONFIG="$ALICE_CFG" wot --json st >"$TRASH_DIRECTORY/alice_st2.json"
  ) &&
  CID1="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"current_change_id\"])" "$TRASH_DIRECTORY/alice_st1.json")" &&
  CID2="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"current_change_id\"])" "$TRASH_DIRECTORY/alice_st2.json")" &&
  printf "%s\n" "$CID1" >"$TRASH_DIRECTORY/cid1" &&
  printf "%s\n" "$CID2" >"$TRASH_DIRECTORY/cid2" &&
  (
    cd "$WS_ALICE" &&
    WOT_CONFIG="$ALICE_CFG" wot --json bundle create "$CID1 | $CID2" -o "$BUNDLE_FILE" >"$TRASH_DIRECTORY/create.json"
  ) &&
  test_path_is_file "$BUNDLE_FILE" &&
  test_json_check "$TRASH_DIRECTORY/create.json" "data[\"bytes_written\"] > 0 and len(data[\"change_ids\"]) == 2" &&
  python3 -c "import sys
with open(sys.argv[1], \"rb\") as f:
    magic = f.read(8)
assert magic == b\"GRVBNDL1\", f\"unexpected magic: {magic!r}\"
" "$BUNDLE_FILE"
'

test_expect_success PYTHON3 'import bundle into bob workspace preserving by attribution without modifying main' '
  CID1="$(cat "$TRASH_DIRECTORY/cid1")" &&
  CID2="$(cat "$TRASH_DIRECTORY/cid2")" &&
  (
    cd "$WS_BOB" &&
    WOT_CONFIG="$BOB_CFG" wot --json bundle import "$BUNDLE_FILE" >"$TRASH_DIRECTORY/import.json"
  ) &&
  test_json_check "$TRASH_DIRECTORY/import.json" "
    len(data[\"imported\"]) == 2 and
    all(item[\"by\"][\"user_id\"] == \"alice\" for item in data[\"imported\"]) and
    all(item[\"by\"][\"name\"] == \"Alice Author\" for item in data[\"imported\"]) and
    all(item[\"by\"][\"email\"] == \"alice@example.com\" for item in data[\"imported\"]) and
    all(item[\"imported_from\"][\"importer_user_id\"] == \"bob\" for item in data[\"imported\"]) and
    data[\"verified\"] is False
  " &&
  (
    cd "$WS_BOB" &&
    WOT_CONFIG="$BOB_CFG" wot --json graph -r main >"$TRASH_DIRECTORY/bob_main_after.json"
  ) &&
  test_cmp "$TRASH_DIRECTORY/bob_main_before.json" "$TRASH_DIRECTORY/bob_main_after.json" &&
  (
    cd "$WS_BOB" &&
    WOT_CONFIG="$BOB_CFG" wot switch "$CID2" &&
    WOT_CONFIG="$BOB_CFG" wot --json graph -r "$CID2" >"$TRASH_DIRECTORY/bob_at.json"
  ) &&
  test_cmp "$WS_ALICE/README.md" "$WS_BOB/README.md" &&
  test_cmp "$WS_ALICE/src/lib.rs" "$WS_BOB/src/lib.rs" &&
  test_cmp "$WS_ALICE/src/extra.rs" "$WS_BOB/src/extra.rs" &&
  test_json_check "$TRASH_DIRECTORY/bob_at.json" "
    len(data[\"entries\"]) == 1 and
    data[\"entries\"][0][\"by\"] == \"user:alice\" and
    data[\"entries\"][0][\"seq\"] is None
  " &&
  (
    cd "$WS_BOB" &&
    WOT_CONFIG="$BOB_CFG" wot verify --strict --full --json >"$TRASH_DIRECTORY/bob_verify.json"
  ) &&
  test_json_check "$TRASH_DIRECTORY/bob_verify.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
'

test_expect_success PYTHON3 'reject bad magic, truncated, empty, and tampered bundles without corrupting destination' '
  python3 -c "import sys
src = open(sys.argv[1], \"rb\").read()
# 1. Wrong magic
open(sys.argv[2] + \"/bad_magic.wotbundle\", \"wb\").write(b\"BADMAGIC\" + src[8:])
# 2. Truncated short header
open(sys.argv[2] + \"/trunc_short.wotbundle\", \"wb\").write(src[:20])
# 3. Truncated trailer
open(sys.argv[2] + \"/trunc_tail.wotbundle\", \"wb\").write(src[:-8])
# 4. Tampered body byte
b_mid = bytearray(src)
b_mid[len(b_mid) // 2] ^= 0x55
open(sys.argv[2] + \"/tamper_mid.wotbundle\", \"wb\").write(b_mid)
# 5. Tampered trailing BLAKE3 root checksum
b_end = bytearray(src)
b_end[-1] ^= 0xff
open(sys.argv[2] + \"/tamper_crc.wotbundle\", \"wb\").write(b_end)
# 6. Empty file
open(sys.argv[2] + \"/empty.wotbundle\", \"wb\").write(b\"\")
" "$BUNDLE_FILE" "$TRASH_DIRECTORY" &&
  for bad in \
    "$TRASH_DIRECTORY/bad_magic.wotbundle" \
    "$TRASH_DIRECTORY/trunc_short.wotbundle" \
    "$TRASH_DIRECTORY/trunc_tail.wotbundle" \
    "$TRASH_DIRECTORY/tamper_mid.wotbundle" \
    "$TRASH_DIRECTORY/tamper_crc.wotbundle" \
    "$TRASH_DIRECTORY/empty.wotbundle" \
    "$TRASH_DIRECTORY/does_not_exist.wotbundle"; do
    (
      cd "$WS_BOB" &&
      test_must_fail env WOT_CONFIG="$BOB_CFG" wot bundle import "$bad"
    )
  done &&
  (
    cd "$WS_BOB" &&
    WOT_CONFIG="$BOB_CFG" wot --json graph -r main >"$TRASH_DIRECTORY/bob_main_post_corrupt.json" &&
    WOT_CONFIG="$BOB_CFG" wot verify --store "$WS_BOB/.wot-ws/local_store" --strict --full --json >"$TRASH_DIRECTORY/bob_verify_store.json"
  ) &&
  test_cmp "$TRASH_DIRECTORY/bob_main_before.json" "$TRASH_DIRECTORY/bob_main_post_corrupt.json" &&
  test_json_check "$TRASH_DIRECTORY/bob_verify_store.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
'

test_expect_success PYTHON3 'source workspace also passes wot verify --strict --full' '
  (
    cd "$WS_ALICE" &&
    WOT_CONFIG="$ALICE_CFG" wot verify --strict --full --json >"$TRASH_DIRECTORY/alice_verify.json"
  ) &&
  test_json_check "$TRASH_DIRECTORY/alice_verify.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
'

test_done
