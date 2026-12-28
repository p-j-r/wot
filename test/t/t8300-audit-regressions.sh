#!/usr/bin/env bash
TEST_DESCRIPTION='Waves 1-4 audit regressions & end-to-end feature preservation: WOT_AGENT_TOKEN parity, auth status redaction, flat --dry-run, parent->child fold, st/radar/recover/blame/revert, inspect/symbols subcommands, hidden admin aliases, search globs, Rust+TS code_graph & kind 6/7/ReapiDigestMap purge, and wot-git/wot-git-shim flows'
. "$(dirname "$0")/test-lib.sh"

test_expect_success PYTHON3 '1. WOT_AGENT_TOKEN parity: open --plain & verify --local succeed (exit 0); kek/auth logout/auth web refuse (exit 3)' '
  KEK_OK="$TRASH_DIRECTORY/owner_ok.kek" &&
  KEK_AGT="$TRASH_DIRECTORY/agent_refused.kek" &&

  # Offline KEK lifecycle works without WOT_AGENT_TOKEN
  wot admin kek init --path "$KEK_OK" >"$TRASH_DIRECTORY/kek_init.out" &&
  test_path_is_file "$KEK_OK" &&
  wot kek rotate --path "$KEK_OK" >"$TRASH_DIRECTORY/kek_rot.out" &&

  # Agent session succeeds on local plain workspace open, status, and local store verification
  WOT_AGENT_TOKEN=agt-parity-tok-01 wot open --plain agt_parity_repo "$TRASH_DIRECTORY/work/ws_agent" >"$TRASH_DIRECTORY/agt_open.out" &&
  test_path_is_file "$TRASH_DIRECTORY/work/ws_agent/.wot-ws/workspace.toml" &&
  test_path_is_missing "$TRASH_DIRECTORY/work/ws_agent/.git" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_agent" &&
    printf "agent payload\n" >agent_note.txt &&
    WOT_AGENT_TOKEN=agt-parity-tok-01 wot --json st >"$TRASH_DIRECTORY/agt_st.json" &&
    test_json_check "$TRASH_DIRECTORY/agt_st.json" "any(f[\"path\"] == \"agent_note.txt\" for f in data[\"files\"])" &&
    WOT_AGENT_TOKEN=agt-parity-tok-01 wot verify --local --json >"$TRASH_DIRECTORY/agt_verify.json" &&
    test_json_check "$TRASH_DIRECTORY/agt_verify.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  ) &&

  # Owner/user-session-only commands refuse WOT_AGENT_TOKEN with exit 3
  test_expect_code 3 env WOT_AGENT_TOKEN=agt-parity-tok-01 wot admin kek init --path "$KEK_AGT" 2>"$TRASH_DIRECTORY/agt_kek_init.err" &&
  test_path_is_missing "$KEK_AGT" &&
  test_grep "WOT_AGENT_TOKEN" "$TRASH_DIRECTORY/agt_kek_init.err" &&
  test_grep "^Run: " "$TRASH_DIRECTORY/agt_kek_init.err" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/agt_kek_init.err" &&

  test_expect_code 3 env WOT_AGENT_TOKEN=agt-parity-tok-01 wot kek rotate --path "$KEK_OK" 2>"$TRASH_DIRECTORY/agt_kek_rot.err" &&
  test_grep "WOT_AGENT_TOKEN" "$TRASH_DIRECTORY/agt_kek_rot.err" &&
  test_grep "^Run: " "$TRASH_DIRECTORY/agt_kek_rot.err" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/agt_kek_rot.err" &&

  test_expect_code 3 env WOT_AGENT_TOKEN=agt-parity-tok-01 wot auth logout 2>"$TRASH_DIRECTORY/agt_logout.err" &&
  test_grep "WOT_AGENT_TOKEN" "$TRASH_DIRECTORY/agt_logout.err" &&
  test_grep "^Run: " "$TRASH_DIRECTORY/agt_logout.err" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/agt_logout.err" &&

  test_expect_code 3 env WOT_AGENT_TOKEN=agt-parity-tok-01 wot auth web 2>"$TRASH_DIRECTORY/agt_web.err" &&
  test_grep "WOT_AGENT_TOKEN" "$TRASH_DIRECTORY/agt_web.err" &&
  test_grep "^Run: " "$TRASH_DIRECTORY/agt_web.err" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/agt_web.err"
'

test_expect_success PYTHON3 '2. wot --json auth status redacts raw bearer tokens and emits a unified schema across all 3 states' '
  USER_SECRET="RAW_USER_SESSION_BEARER_SECRET_994411_DO_NOT_LEAK" &&
  AGENT_SECRET="RAW_AGENT_ENV_BEARER_SECRET_773322_DO_NOT_LEAK" &&

  # State A: logged-out
  wot --json auth status >"$TRASH_DIRECTORY/auth_out.json" &&
  wot auth status >"$TRASH_DIRECTORY/auth_out.txt" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/auth_out.txt" &&

  # State B: stored user session under $WOT_STATE_DIR/sessions/alice.json (0600)
  mkdir -p "$WOT_STATE_DIR/sessions" &&
  cat >"$WOT_STATE_DIR/sessions/alice.json" <<EOF &&
{
  "user_id": "alice",
  "session_token": "$USER_SECRET",
  "expires_ns": 4000000000000000000,
  "hw_flags": 1,
  "brain_spki_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "key_kind": "sk-ssh-ed25519@openssh.com",
  "pubkey_openssh": "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== alice",
  "key_fp_hex": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  "brain_addr": "127.0.0.1:9443",
  "login_ns": 1700000000000000000
}
EOF
  chmod 600 "$WOT_STATE_DIR/sessions/alice.json" &&
  wot --json auth status >"$TRASH_DIRECTORY/auth_user.json" &&
  wot auth status >"$TRASH_DIRECTORY/auth_user.txt" &&
  test_grep_not "$USER_SECRET" "$TRASH_DIRECTORY/auth_user.json" &&
  test_grep_not "$USER_SECRET" "$TRASH_DIRECTORY/auth_user.txt" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/auth_user.txt" &&

  # State C: agent token environment
  WOT_AGENT_TOKEN="$AGENT_SECRET" wot --json auth status >"$TRASH_DIRECTORY/auth_agent.json" &&
  WOT_AGENT_TOKEN="$AGENT_SECRET" wot auth status >"$TRASH_DIRECTORY/auth_agent.txt" &&
  test_grep_not "$AGENT_SECRET" "$TRASH_DIRECTORY/auth_agent.json" &&
  test_grep_not "$AGENT_SECRET" "$TRASH_DIRECTORY/auth_agent.txt" &&
  test_grep_not "$USER_SECRET" "$TRASH_DIRECTORY/auth_agent.json" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/auth_agent.txt" &&

  python3 - "$TRASH_DIRECTORY/auth_out.json" "$TRASH_DIRECTORY/auth_user.json" "$TRASH_DIRECTORY/auth_agent.json" "$USER_SECRET" "$AGENT_SECRET" <<\PYEOF &&
import hashlib, json, sys

out_d = json.load(open(sys.argv[1], encoding="utf-8"))
usr_d = json.load(open(sys.argv[2], encoding="utf-8"))
agt_d = json.load(open(sys.argv[3], encoding="utf-8"))
user_secret, agent_secret = sys.argv[4], sys.argv[5]

expected_keys = {
    "authenticated",
    "principal_kind",
    "user_id",
    "token_source",
    "token_redacted",
    "token_sha256_prefix",
    "brain_addr",
    "brain_spki_sha256",
    "key_kind",
    "key_fp_hex",
    "hw_flags",
    "fido2_hardware",
    "login_ns",
    "expires_ns",
    "session_path",
}
for label, payload in [("logged_out", out_d), ("user", usr_d), ("agent", agt_d)]:
    assert "session_token" not in payload, f"{label} leaked session_token key: {payload}"
    assert set(payload.keys()) == expected_keys, f"{label} schema mismatch: {set(payload.keys())} != {expected_keys}"
    assert payload["token_redacted"] is True, f"{label} missing token_redacted=True: {payload}"

assert out_d["authenticated"] is False and out_d["principal_kind"] is None and out_d["token_source"] is None
assert out_d["token_sha256_prefix"] is None

assert usr_d["authenticated"] is True and usr_d["principal_kind"] == "user"
assert usr_d["token_source"] == "session_file" and usr_d["fido2_hardware"] is True
assert usr_d["token_sha256_prefix"] == hashlib.sha256(user_secret.encode()).hexdigest()[:12]

assert agt_d["authenticated"] is True and agt_d["principal_kind"] == "agent_session"
assert agt_d["token_source"] == "WOT_AGENT_TOKEN"
assert agt_d["token_sha256_prefix"] == hashlib.sha256(agent_secret.encode()).hexdigest()[:12]
PYEOF

  # Clean up stored session via wot auth logout so subsequent tests run logged-out
  wot auth logout >"$TRASH_DIRECTORY/auth_logout_ok.out" &&
  test_path_is_missing "$WOT_STATE_DIR/sessions/alice.json"
'

test_expect_success PYTHON3 '3. Flattened --dry-run envelopes (would_mutate: true) and distinct split --dry-run IDs with zero mutation' '
  wot open --plain dry_repo "$TRASH_DIRECTORY/work/ws_dry" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_dry" &&
    printf "base1\n" >base.txt &&
    wot desc -m "c1 base" &&
    wot --json history >"$TRASH_DIRECTORY/hist_c1.json" &&
    op1_id="$(python3 -c "import json,sys; entries=json.load(open(sys.argv[1]))[\"entries\"]; print(entries[0][\"op_id\"])" "$TRASH_DIRECTORY/hist_c1.json")" &&

    wot start -m "c2 split & fold candidate" &&
    printf "alpha\n" >split_alpha.txt &&
    printf "beta\n" >split_beta.txt &&
    wot st >/dev/null &&

    wot --json graph >"$TRASH_DIRECTORY/dry_graph_before.json" &&
    wot --json history >"$TRASH_DIRECTORY/dry_hist_before.json" &&

    # 3a. split --dry-run: flat dry_run & would_mutate, distinct first != rest IDs & prefixes
    wot --json split --dry-run split_alpha.txt >"$TRASH_DIRECTORY/split_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/split_dry.json" "
      data[\"dry_run\"] is True
      and data[\"would_mutate\"] is True
      and isinstance(data[\"summary\"], str)
      and \"preview\" not in data
      and bool(data[\"first\"]) and bool(data[\"rest\"])
      and data[\"first\"] != data[\"rest\"]
      and data[\"first_prefix\"] != data[\"rest_prefix\"]
    " &&

    # 3b. fold --dry-run: flat dry_run & would_mutate
    wot --json fold --dry-run >"$TRASH_DIRECTORY/fold_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_dry.json" "
      data[\"dry_run\"] is True
      and data[\"would_mutate\"] is True
      and isinstance(data[\"summary\"], str)
      and \"preview\" not in data
      and bool(data[\"dst\"])
    " &&

    # 3c. history --restore <op_id> --dry-run: flat dry_run & would_mutate, syntax error without --restore
    test_expect_code 2 wot history --dry-run 2>"$TRASH_DIRECTORY/hist_dry_bad.err" &&
    wot --json history --restore "$op1_id" --dry-run >"$TRASH_DIRECTORY/hist_dry.json" &&
    test_json_check "$TRASH_DIRECTORY/hist_dry.json" "
      data[\"dry_run\"] is True
      and data[\"would_mutate\"] is True
      and \"preview\" not in data
      and data[\"cursor_before\"] != data[\"cursor_after\"]
    " &&
    wot history --restore "$op1_id" --dry-run >"$TRASH_DIRECTORY/hist_dry.txt" &&
    test_grep "would_mutate: true" "$TRASH_DIRECTORY/hist_dry.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/hist_dry.txt" &&

    # Verify zero mutation across graph, history, and working tree
    wot --json graph >"$TRASH_DIRECTORY/dry_graph_after.json" &&
    wot --json history >"$TRASH_DIRECTORY/dry_hist_after.json" &&
    test_cmp "$TRASH_DIRECTORY/dry_graph_before.json" "$TRASH_DIRECTORY/dry_graph_after.json" &&
    test_cmp "$TRASH_DIRECTORY/dry_hist_before.json" "$TRASH_DIRECTORY/dry_hist_after.json" &&
    test_path_is_file split_alpha.txt &&
    test_path_is_file split_beta.txt
  )
'

test_expect_success PYTHON3 '4. Parent->child wot fold preserves parent-only files and reparents onto grandparent cleanly' '
  wot open --plain fold_repo "$TRASH_DIRECTORY/work/ws_fold" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_fold" &&
    printf "parent-only payload\n" >only_parent.txt &&
    wot desc -m "c1 parent change" &&
    c1_st="$(wot --json st)" &&
    c1_pref="$(printf "%s" "$c1_st" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    c1_uuid="$(printf "%s" "$c1_st" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    wot start -m "c2 stacked child" &&
    printf "child-only payload\n" >child.txt &&
    wot st >/dev/null &&
    c2_st="$(wot --json st)" &&
    c2_pref="$(printf "%s" "$c2_st" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    c2_uuid="$(printf "%s" "$c2_st" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    # Before folding parent -> child, child diff vs c1 only lists child.txt
    wot --json diff -r "$c2_pref" >"$TRASH_DIRECTORY/fold_before_diff.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_before_diff.json" "{c[\"path\"] for c in data[\"changes\"]} == {\"child.txt\"}" &&

    # Fold parent c1 INTO stacked child c2 (parent -> child)
    wot --json fold --from "$c1_pref" --into "$c2_pref" >"$TRASH_DIRECTORY/fold_p2c.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_p2c.json" "data[\"dst\"] == \"$c2_uuid\"" &&

    # Both files must exist on disk AND appear in c2 diff against its new parent main@1
    test_path_is_file only_parent.txt &&
    test_path_is_file child.txt &&
    [ "$(cat only_parent.txt)" = "parent-only payload" ] &&
    [ "$(cat child.txt)" = "child-only payload" ] &&

    wot --json diff -r "$c2_pref" >"$TRASH_DIRECTORY/fold_after_diff.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_after_diff.json" "
      {c[\"path\"] for c in data[\"changes\"]} == {\"only_parent.txt\", \"child.txt\"}
    " &&
    wot diff -r "$c2_pref" >"$TRASH_DIRECTORY/fold_after_diff.txt" &&
    test_grep "only_parent.txt" "$TRASH_DIRECTORY/fold_after_diff.txt" &&
    test_grep "child.txt" "$TRASH_DIRECTORY/fold_after_diff.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/fold_after_diff.txt" &&

    # Graph must drop c1 and attach c2 directly onto main@1
    wot --json graph >"$TRASH_DIRECTORY/fold_graph.json" &&
    python3 - "$TRASH_DIRECTORY/fold_graph.json" "$c1_pref" "$c2_pref" <<\PYEOF &&
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8"))["entries"]
c1_pref, c2_pref = sys.argv[2], sys.argv[3]
prefixes = {e.get("change_prefix") for e in entries}
assert c1_pref not in prefixes, f"dropped parent c1 still visible in graph: {entries}"
main_rev = next(e["rev"] for e in entries if e.get("seq") == 1)
c2_entry = next(e for e in entries if e.get("change_prefix") == c2_pref)
assert c2_entry["parents"] == [main_rev], f"c2 not reparented onto main@1: {c2_entry}"
PYEOF

    # Also verify child -> parent default fold preserves both files and store passes strict verify
    wot start -m "c3 second child" &&
    printf "grandchild payload\n" >grandchild.txt &&
    wot st >/dev/null &&
    wot fold >"$TRASH_DIRECTORY/fold_c2p.out" &&
    test_path_is_file only_parent.txt &&
    test_path_is_file child.txt &&
    test_path_is_file grandchild.txt &&
    wot --json diff -r "$c2_pref" >"$TRASH_DIRECTORY/fold_c2p_diff.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_c2p_diff.json" "
      {c[\"path\"] for c in data[\"changes\"]} == {\"only_parent.txt\", \"child.txt\", \"grandchild.txt\"}
    " &&
    wot verify --strict --full --json >"$TRASH_DIRECTORY/fold_verify.json" &&
    test_json_check "$TRASH_DIRECTORY/fold_verify.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_expect_success PYTHON3 '5. Human wot st unsynced/radar, human wot radar, wot drop -> recover --list, wot blame, and wot revert' '
  wot open --plain ux_repo "$TRASH_DIRECTORY/work/ws_ux" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_ux" &&
    python3 - <<\PYEOF &&
with open("attributed.txt", "w", encoding="utf-8") as f:
    for i in range(1, 31):
        f.write(f"base line {i:02d}\n")
PYEOF
    wot desc -m "seed 30-line attributed file" &&
    seed_cid="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    # Human wot st renders unsynced local changes count; human wot radar renders clean prose (not raw JSON)
    wot st >"$TRASH_DIRECTORY/ux_st.txt" &&
    test_grep "Unsynced local changes: [1-9]" "$TRASH_DIRECTORY/ux_st.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/ux_st.txt" &&

    wot radar >"$TRASH_DIRECTORY/ux_radar_empty.txt" &&
    test_grep "No nearby conflicting edits reported by wot_radar" "$TRASH_DIRECTORY/ux_radar_empty.txt" &&
    test_grep_not "^\\{" "$TRASH_DIRECTORY/ux_radar_empty.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/ux_radar_empty.txt" &&

    # Land seed change as main@2 + derive_step so blame attributes base lines to main@2
    test_engine_land_and_derive .wot-ws/local_store ux_repo "$seed_cid" 2 &&

    # Create a draft change, drop it, and verify wot recover --list IMMEDIATELY includes the dropped change
    wot start -m "ephemeral draft to drop" main@2 &&
    printf "valuable dropped draft\n" >dropped_draft.txt &&
    wot st >/dev/null &&
    drop_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    wot drop "$drop_pref" >"$TRASH_DIRECTORY/ux_drop.out" &&
    test_path_is_missing dropped_draft.txt &&

    wot --json recover --list >"$TRASH_DIRECTORY/ux_rec_list.json" &&
    test_json_check "$TRASH_DIRECTORY/ux_rec_list.json" "
      any(
        any(\"dropped_draft.txt\" in f for f in c[\"changed_files\"])
        and \"ephemeral draft to drop\" in c[\"description\"]
        for c in data[\"candidates\"]
      )
    " &&
    wot recover --list >"$TRASH_DIRECTORY/ux_rec_list.txt" &&
    test_grep "Recoverable local revisions" "$TRASH_DIRECTORY/ux_rec_list.txt" &&
    test_grep "ephemeral draft to drop" "$TRASH_DIRECTORY/ux_rec_list.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/ux_rec_list.txt" &&

    rec_short="$(python3 -c "import json,sys; cs=json.load(open(sys.argv[1]))[\"candidates\"]; print(next(c[\"short_rev\"] for c in cs if any(\"dropped_draft.txt\" in f for f in c[\"changed_files\"])))" "$TRASH_DIRECTORY/ux_rec_list.json")" &&
    wot recover "$rec_short" >"$TRASH_DIRECTORY/ux_rec_apply.out" &&
    test_path_is_file dropped_draft.txt &&

    # Now start a clean change on main@2 and make 2 separated hunks in attributed.txt
    wot start -m "two-hunk edit for blame and revert" main@2 &&
    edit_pref="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_prefix\"])")" &&
    python3 - <<\PYEOF &&
lines = open("attributed.txt", encoding="utf-8").readlines()
lines[1] = "edited hunk zero line 02\n"
lines[27] = "edited hunk one line 28\n"
with open("attributed.txt", "w", encoding="utf-8") as f:
    f.writelines(lines)
PYEOF
    wot st >/dev/null &&

    # Verify wot blame (--json & human, plus --start-line/--end-line)
    wot --json blame attributed.txt >"$TRASH_DIRECTORY/blame.json" &&
    test_json_check "$TRASH_DIRECTORY/blame.json" "
      data[\"path\"] == \"attributed.txt\"
      and len(data[\"lines\"]) == 30
      and \"edited hunk zero\" in data[\"lines\"][1][\"text\"]
      and data[\"lines\"][0].get(\"main_seq\") == 2
      and data[\"lines\"][1].get(\"main_seq\") != 2
      and data[\"lines\"][27].get(\"main_seq\") != 2
    " &&
    wot blame attributed.txt --start-line 1 --end-line 4 >"$TRASH_DIRECTORY/blame.txt" &&
    test_line_count = 4 "$TRASH_DIRECTORY/blame.txt" &&
    test_grep "main@2" "$TRASH_DIRECTORY/blame.txt" &&
    test_grep "edited hunk zero line 02" "$TRASH_DIRECTORY/blame.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/blame.txt" &&

    # Revert hunk #0 only -> line 2 reverts to base while line 28 stays edited
    wot revert attributed.txt --hunk 0 >"$TRASH_DIRECTORY/revert_h0.txt" &&
    test_grep "Reverted hunk #0" "$TRASH_DIRECTORY/revert_h0.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/revert_h0.txt" &&
    python3 - <<\PYEOF &&
lines = open("attributed.txt", encoding="utf-8").readlines()
assert lines[1] == "base line 02\n", f"hunk 0 did not revert: {lines[1]!r}"
assert lines[27] == "edited hunk one line 28\n", f"hunk 1 unexpectedly reverted: {lines[27]!r}"
PYEOF

    # Revert entire file -> attributed.txt matches main@2 cleanly
    wot --json revert attributed.txt >"$TRASH_DIRECTORY/revert_all.json" &&
    python3 - <<\PYEOF &&
lines = open("attributed.txt", encoding="utf-8").readlines()
assert lines[27] == "base line 28\n", f"full file revert failed: {lines[27]!r}"
PYEOF
    wot --json st >"$TRASH_DIRECTORY/after_revert_st.json" &&
    test_json_check "$TRASH_DIRECTORY/after_revert_st.json" "data[\"files\"] == []"
  )
'

test_expect_success PYTHON3,OPENSSL_ED25519 '5b. Live radar collision warnings render human-readably in both wot st and wot radar' '
  RADAR_DIR="$TRASH_DIRECTORY/radar_live" &&
  mkdir -p "$RADAR_DIR" &&
  wot open --plain radar_repo "$RADAR_DIR/ws" &&
  (
    cd "$RADAR_DIR/ws" &&
    printf "shared body\n" >shared.rs &&
    wot st >/dev/null &&

    python3 - "$RADAR_DIR" <<\PYEOF
import hashlib, json, os, signal, socket, ssl, struct, subprocess, sys, threading, time
from wot_engine_helper import decode_frames, encode_frame

radar_dir = sys.argv[1]
ws_dir = os.path.join(radar_dir, "ws")
store_dir = os.path.join(ws_dir, ".wot-ws", "local_store")
state_dir = os.path.join(ws_dir, ".wot-ws")
os.makedirs(os.path.join(state_dir, "sessions"), exist_ok=True)

key_pem = os.path.join(radar_dir, "brain_key.pem")
cert_pem = os.path.join(radar_dir, "brain_cert.pem")
subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key_pem], check=True, capture_output=True)
subprocess.run([
    "openssl", "req", "-x509", "-new", "-key", key_pem, "-out", cert_pem,
    "-days", "1", "-subj", "/CN=wot-brain", "-addext", "subjectAltName=DNS:wot-brain",
], check=True, capture_output=True)
spki_der = subprocess.check_output(["openssl", "pkey", "-in", key_pem, "-pubout", "-outform", "DER"], stderr=subprocess.DEVNULL)
pub_hex = spki_der[-32:].hex()
spki_sha256 = hashlib.sha256(spki_der).hexdigest()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(4)
port = srv.getsockname()[1]

sess_path = os.path.join(state_dir, "sessions", "alice.json")
with open(sess_path, "w", encoding="utf-8") as f:
    json.dump({
        "user_id": "alice",
        "session_token": "tok-radar-live",
        "expires_ns": 4000000000000000000,
        "hw_flags": 0,
        "brain_spki_sha256": spki_sha256,
        "key_kind": "ssh-ed25519",
        "pubkey_openssh": "ssh-ed25519 AAAA",
        "key_fp_hex": "00",
        "brain_addr": f"127.0.0.1:{port}",
        "login_ns": 1,
    }, f)
os.chmod(sess_path, 0o600)

toml_path = os.path.join(ws_dir, ".wot-ws", "workspace.toml")
txt = open(toml_path, encoding="utf-8").read()
ws_id = [l.split("\"")[1] for l in txt.splitlines() if l.startswith("ws_id")][0]
open(toml_path, "w", encoding="utf-8").write(
    txt.replace("mode = \"plain\"", f"mode = \"local_full\"\nbrain_addr = \"127.0.0.1:{port}\"")
)
with open(os.path.join(ws_dir, ".wot-ws", "workspaces.json"), "w", encoding="utf-8") as f:
    json.dump([{
        "ws_id": ws_id,
        "repo_id": "radar_repo",
        "ws_root": ws_dir,
        "sparse_paths": None,
        "scratch_paths": [],
        "main_seq": 1,
    }], f)

cfg_path = os.path.join(radar_dir, "workstation.toml")
with open(cfg_path, "w", encoding="utf-8") as f:
    f.write(
        "[user]\n"
        "user_id = \"alice\"\n"
        "name = \"Alice Author\"\n"
        "email = \"alice@example.com\"\n"
        f"brain_ed25519_pubkey = \"{pub_hex}\"\n\n"
        "[workstation]\n"
        f"brain_addr = \"127.0.0.1:{port}\"\n"
        f"local_store_dir = \"{store_dir}\"\n"
        "change_notify_hint = false\n"
    )

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.set_alpn_protocols(["wot-v1"])
ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

stop_flag = False
def serve_radar():
    srv.settimeout(0.2)
    while not stop_flag:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            with conn, ctx.wrap_socket(conn, server_side=True) as tls:
                while not stop_flag:
                    hdr = b""
                    while len(hdr) < 8:
                        c = tls.recv(8 - len(hdr))
                        if not c:
                            break
                        hdr += c
                    if len(hdr) < 8:
                        break
                    flen, _ = struct.unpack(">II", hdr)
                    body = b""
                    while len(body) < flen - 4:
                        c = tls.recv(flen - 4 - len(body))
                        if not c:
                            break
                        body += c
                    req, _ = decode_frames(hdr + body)[0]
                    rep = {
                        "v": 1,
                        "req_id": req["req_id"],
                        "ok": True,
                        "data": {
                            "active": [
                                {
                                    "prefix": "rzvw",
                                    "by": "bob",
                                    "paths": ["shared.rs"],
                                    "start_line": 10,
                                    "end_line": 25,
                                }
                            ]
                        },
                    }
                    tls.sendall(encode_frame(rep))
        except OSError:
            pass

t = threading.Thread(target=serve_radar, daemon=True)
t.start()

env = os.environ.copy()
env["WOT_CONFIG"] = cfg_path
env["WOT_STATE_DIR"] = state_dir
env["WOT_LOCAL_STORE_DIR"] = store_dir
daemon_proc = subprocess.Popen(
    ["wot", "--config", cfg_path, "_daemon"],
    cwd=ws_dir,
    env=env,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
try:
    cookie_path = os.path.join(ws_dir, ".wot-ws", "daemon.cookie")
    for _ in range(100):
        if os.path.exists(cookie_path):
            break
        time.sleep(0.05)
    assert os.path.exists(cookie_path), f"daemon cookie missing at {cookie_path}"

    st_res = subprocess.run(["wot", "--config", cfg_path, "st"], cwd=ws_dir, env=env, capture_output=True, text=True, check=True)
    assert "Radar collisions (1):" in st_res.stdout, st_res.stdout
    assert "~ rzvw (bob): shared.rs (L10-L25)" in st_res.stdout, st_res.stdout

    rd_res = subprocess.run(["wot", "--config", cfg_path, "radar"], cwd=ws_dir, env=env, capture_output=True, text=True, check=True)
    assert "Radar collisions (1):" in rd_res.stdout, rd_res.stdout
    assert "~ rzvw (bob): shared.rs (L10-L25)" in rd_res.stdout, rd_res.stdout
    assert not rd_res.stdout.lstrip().startswith("{"), rd_res.stdout

    rd_filt = subprocess.run(["wot", "--config", cfg_path, "radar", "other.rs"], cwd=ws_dir, env=env, capture_output=True, text=True, check=True)
    assert "No nearby conflicting edits" in rd_filt.stdout, rd_filt.stdout
finally:
    daemon_proc.terminate()
    try:
        daemon_proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        daemon_proc.kill()
        daemon_proc.wait(timeout=5)
    stop_flag = True
    srv.close()
    t.join(timeout=3)
PYEOF
  )
'

test_expect_success PYTHON3 '6. wot inspect {ws,map,impact} subcommands agree with legacy flags, and wot symbols ingest separates mutation from query' '
  wot open --plain subcmd_repo "$TRASH_DIRECTORY/work/ws_subcmd" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_subcmd" &&
    mkdir -p crates/core/src crates/app/src &&
    cat >Cargo.toml <<\EOF &&
[workspace]
members = ["crates/core", "crates/app"]
resolver = "2"
EOF
    cat >crates/core/Cargo.toml <<\EOF &&
[package]
name = "sub_core"
version = "0.1.0"
edition = "2021"
EOF
    cat >crates/core/src/lib.rs <<\EOF &&
pub fn core_helper(v: u32) -> u32 {
    v + 1
}
EOF
    cat >crates/app/Cargo.toml <<\EOF &&
[package]
name = "sub_app"
version = "0.1.0"
edition = "2021"

[dependencies]
sub_core = { path = "../core" }
EOF
    cat >crates/app/src/lib.rs <<\EOF &&
use sub_core::core_helper;

pub fn app_entry() -> u32 {
    core_helper(41)
}
EOF
    wot desc -m "seed inspect & symbols workspace" &&

    # 6a. inspect ws == inspect, inspect map == inspect --map, inspect impact == inspect --impact
    wot --json inspect ws >"$TRASH_DIRECTORY/insp_sub_ws.json" &&
    wot --json inspect >"$TRASH_DIRECTORY/insp_flag_ws.json" &&
    test_cmp "$TRASH_DIRECTORY/insp_sub_ws.json" "$TRASH_DIRECTORY/insp_flag_ws.json" &&

    wot --json inspect map --detail standard >"$TRASH_DIRECTORY/insp_sub_map.json" &&
    wot --json inspect --map --detail standard >"$TRASH_DIRECTORY/insp_flag_map.json" &&
    test_cmp "$TRASH_DIRECTORY/insp_sub_map.json" "$TRASH_DIRECTORY/insp_flag_map.json" &&

    wot --json inspect impact -s core_helper --direction callers >"$TRASH_DIRECTORY/insp_sub_imp.json" &&
    wot --json inspect --impact -s core_helper --direction callers >"$TRASH_DIRECTORY/insp_flag_imp.json" &&
    test_cmp "$TRASH_DIRECTORY/insp_sub_imp.json" "$TRASH_DIRECTORY/insp_flag_imp.json" &&
    test_json_check "$TRASH_DIRECTORY/insp_sub_imp.json" "
      any(\"app_entry\" in (n.get(\"qname\") or \"\") for n in data[\"nodes\"])
    " &&

    # 6b. wot symbols ingest subcommand works while mixing --ingest with query args fails exit 2
    SCIP_SUB="$TRASH_DIRECTORY/subcmd.scip" &&
    python3 - "$SCIP_SUB" <<\PYEOF &&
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

sym = "rust-analyzer cargo sub_core 0.1.0 scip_subcmd_symbol()."
occ = (
    f_bytes(1, packed_ints([0, 7, 0, 25]))
    + f_bytes(2, sym)
    + f_varint(3, 1)
    + f_bytes(7, packed_ints([0, 0, 2, 1]))
)
syminfo = (
    f_bytes(1, sym)
    + f_bytes(3, "Ingested via wot symbols ingest subcommand.")
    + f_varint(5, 17)
    + f_bytes(6, "scip_subcmd_symbol")
)
doc = (
    f_bytes(1, "crates/core/src/lib.rs")
    + f_bytes(2, occ)
    + f_bytes(3, syminfo)
    + f_bytes(4, "rust")
)
open(sys.argv[1], "wb").write(f_bytes(2, doc))
PYEOF

    test_expect_code 2 wot symbols core_helper --ingest "$SCIP_SUB" 2>"$TRASH_DIRECTORY/sym_conflict1.err" &&
    test_expect_code 2 wot symbols --prefix --ingest "$SCIP_SUB" 2>"$TRASH_DIRECTORY/sym_conflict2.err" &&

    wot --json symbols ingest "$SCIP_SUB" >"$TRASH_DIRECTORY/sym_sub_ingest.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_sub_ingest.json" "
      data[\"repo\"] == \"subcmd_repo\"
      and data[\"records_ingested\"] == 1
      and data[\"files_indexed\"] == 1
    " &&
    wot --json symbols scip_subcmd_symbol >"$TRASH_DIRECTORY/sym_sub_query.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_sub_query.json" "
      data[\"index_tier\"] == \"ast+scip\"
      and [s[\"name\"] for s in data[\"symbols\"]] == [\"scip_subcmd_symbol\"]
    "
  )
'

test_expect_success PYTHON3 '7. Hidden legacy top-level admin aliases are omitted from wot --help yet remain callable, and --help == -h everywhere' '
  wot --help >"$TRASH_DIRECTORY/root_help.out" &&
  wot -h >"$TRASH_DIRECTORY/root_h.out" &&
  test_cmp "$TRASH_DIRECTORY/root_help.out" "$TRASH_DIRECTORY/root_h.out" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/root_help.out" &&

  # None of the 7 hidden legacy admin verbs appear as top-level command rows in wot --help,
  # while all 7 appear under wot admin --help and remain directly callable for backwards compatibility.
  wot admin --help >"$TRASH_DIRECTORY/admin_help.out" &&
  for verb in machine user purge kek flaky release git; do
    test_grep_not "^  ${verb}  " "$TRASH_DIRECTORY/root_help.out" &&
    test_grep "^  ${verb}  " "$TRASH_DIRECTORY/admin_help.out" &&
    wot "$verb" --help >"$TRASH_DIRECTORY/alias_${verb}.out" &&
    wot admin "$verb" --help >"$TRASH_DIRECTORY/canon_${verb}.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/alias_${verb}.out" || exit 1
  done &&

  # Byte-identical --help vs -h across subcommands
  for sub in "admin" "admin kek" "inspect" "inspect ws" "inspect map" "inspect impact" "blame" "revert" "symbols" "symbols ingest"; do
    # shellcheck disable=SC2086
    wot $sub --help >"$TRASH_DIRECTORY/h_long.out" &&
    # shellcheck disable=SC2086
    wot $sub -h >"$TRASH_DIRECTORY/h_short.out" &&
    test_cmp "$TRASH_DIRECTORY/h_long.out" "$TRASH_DIRECTORY/h_short.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/h_long.out" || exit 1
  done
'

test_expect_success PYTHON3 '8. wot search supports [...] character classes and {a,b} brace globs with bounded --limit & --cursor' '
  wot open --plain glob_repo "$TRASH_DIRECTORY/work/ws_glob" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_glob" &&
    mkdir -p crates/a1/src crates/b2/src crates/c3/src crates/a9/src &&
    printf "pub const K: &str = \"SharedGlobNeedle2026\";\n" >crates/a1/src/lib.rs &&
    printf "needle = \"SharedGlobNeedle2026\"\n" >crates/b2/src/lib.toml &&
    printf "Excluded dir SharedGlobNeedle2026\n" >crates/c3/src/mod.txt &&
    printf "Excluded class SharedGlobNeedle2026\n" >crates/a9/src/lib.rs &&
    printf "Excluded ext SharedGlobNeedle2026\n" >crates/a1/src/notes.txt &&
    wot desc -m "seed glob test files" &&
    glob_cid="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&

    # 8a. Test on live @ overlay before landing
    wot --json search SharedGlobNeedle2026 -F -p "crates/[ab][12]/src/*.{rs,toml}" --limit 1 >"$TRASH_DIRECTORY/glob_ov_p1.json" &&
    test_json_check "$TRASH_DIRECTORY/glob_ov_p1.json" "
      len(data[\"hits\"]) == 1
      and data[\"hits\"][0][\"path\"] == \"crates/a1/src/lib.rs\"
      and data[\"total_hits\"] == 2
      and data[\"truncated\"] is True
      and bool(data.get(\"next_cursor\"))
    " &&
    ov_cur="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"next_cursor\"])" "$TRASH_DIRECTORY/glob_ov_p1.json")" &&
    wot --json search SharedGlobNeedle2026 -F -p "crates/[ab][12]/src/*.{rs,toml}" --limit 1 --cursor "$ov_cur" >"$TRASH_DIRECTORY/glob_ov_p2.json" &&
    test_json_check "$TRASH_DIRECTORY/glob_ov_p2.json" "
      len(data[\"hits\"]) == 1
      and data[\"hits\"][0][\"path\"] == \"crates/b2/src/lib.toml\"
    " &&

    # 8b. Land + derive_step and verify derived trigram search preserves identical [...] + {rs,toml} glob pagination
    test_engine_land_and_derive .wot-ws/local_store glob_repo "$glob_cid" 2 &&
    wot --json search SharedGlobNeedle2026 -F -r main@2 -p "crates/[ab][12]/src/*.{rs,toml}" --limit 1 >"$TRASH_DIRECTORY/glob_m2_p1.json" &&
    test_json_check "$TRASH_DIRECTORY/glob_m2_p1.json" "
      data[\"indexed\"] is True
      and len(data[\"hits\"]) == 1
      and data[\"hits\"][0][\"path\"] == \"crates/a1/src/lib.rs\"
      and data[\"total_hits\"] == 2
      and data[\"truncated\"] is True
      and bool(data.get(\"next_cursor\"))
    " &&
    m2_cur="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"next_cursor\"])" "$TRASH_DIRECTORY/glob_m2_p1.json")" &&
    wot --json search SharedGlobNeedle2026 -F -r main@2 -p "crates/[ab][12]/src/*.{rs,toml}" --limit 1 --cursor "$m2_cur" >"$TRASH_DIRECTORY/glob_m2_p2.json" &&
    test_json_check "$TRASH_DIRECTORY/glob_m2_p2.json" "
      len(data[\"hits\"]) == 1
      and data[\"hits\"][0][\"path\"] == \"crates/b2/src/lib.toml\"
    " &&

    wot --json search SharedGlobNeedle2026 -F -r main@2 -p "crates/[ab][12]/src/*.{rs,toml}" >"$TRASH_DIRECTORY/glob_m2_all.json" &&
    test_json_check "$TRASH_DIRECTORY/glob_m2_all.json" "
      [h[\"path\"] for h in data[\"hits\"]] == [\"crates/a1/src/lib.rs\", \"crates/b2/src/lib.toml\"]
      and data[\"truncated\"] is False
    "
  )
'

test_expect_success PYTHON3 '9. Rust & TypeScript symbols + inspect impact (derived kind=8 + @ overlay) and kind=6/7/8 + ReapiDigestMap purge scrubbing' '
  wot open --plain code_repo "$TRASH_DIRECTORY/work/ws_code" &&
  (
    cd "$TRASH_DIRECTORY/work/ws_code" &&
    mkdir -p src web secret &&
    cat >src/calc.rs <<\EOF &&
pub fn compute_metric(x: i32) -> i32 {
    x * 2
}
EOF
    cat >src/service.rs <<\EOF &&
use crate::calc::compute_metric;

pub fn execute_job(seed: i32) -> i32 {
    compute_metric(seed) + 1
}
EOF
    cat >web/format.ts <<\EOF &&
export function renderWidgetBadge(title: string): string {
    return `[${title}]`;
}
EOF
    cat >web/view.ts <<\EOF &&
import { renderWidgetBadge } from "./format";

export function mountDashboard(): string {
    return renderWidgetBadge("ready");
}
EOF
    cat >secret/classified.ts <<\EOF &&
export function ClassifiedPurgeTsFn(): number {
    return 9001;
}
EOF
    wot desc -m "seed Rust, TypeScript, and classified modules" &&
    m2_cid="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&
    test_engine_land_and_derive .wot-ws/local_store code_repo "$m2_cid" 2 &&

    # 9a. Derived code_graph (kind=8) indexes Rust & TypeScript definitions, references, and callers
    wot --json symbols compute_metric --role all -r main@2 >"$TRASH_DIRECTORY/sym_rs_m2.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_rs_m2.json" "
      {\"src/calc.rs\", \"src/service.rs\"}.issubset({s[\"path\"] for s in data[\"symbols\"]})
      and {\"definition\", \"reference\"}.issubset({s[\"role\"] for s in data[\"symbols\"]})
    " &&
    wot --json symbols renderWidgetBadge --role all -r main@2 >"$TRASH_DIRECTORY/sym_ts_m2.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_ts_m2.json" "
      {\"web/format.ts\", \"web/view.ts\"}.issubset({s[\"path\"] for s in data[\"symbols\"]})
      and {\"definition\", \"reference\"}.issubset({s[\"role\"] for s in data[\"symbols\"]})
    " &&
    wot --json inspect impact -s renderWidgetBadge --direction callers -r main@2 >"$TRASH_DIRECTORY/imp_ts_m2.json" &&
    test_json_check "$TRASH_DIRECTORY/imp_ts_m2.json" "
      {\"web/format.ts\", \"web/view.ts\"}.issubset({n[\"path\"] for n in data[\"nodes\"]})
      and any(\"mountDashboard\" in (n.get(\"qname\") or \"\") for n in data[\"nodes\"])
    " &&

    # 9b. Live @ overlay on top of main@2 without landing
    wot start -m "live Rust + TS overlay" main@2 &&
    rm -rf secret &&
    cat >>src/calc.rs <<\EOF &&

pub fn overlay_rust_helper(v: i32) -> i32 {
    v + 7
}
EOF
    cat >>web/format.ts <<\EOF &&

export function overlayTsFormatter(v: string): string {
    return v.trim();
}
EOF
    cat >web/view.ts <<\EOF &&
import { renderWidgetBadge, overlayTsFormatter } from "./format";

export function mountDashboard(): string {
    return renderWidgetBadge(overlayTsFormatter(" live "));
}
EOF
    wot st >/dev/null &&

    wot --json symbols overlay_rust_helper >"$TRASH_DIRECTORY/sym_rs_ov.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_rs_ov.json" "[s[\"path\"] for s in data[\"symbols\"]] == [\"src/calc.rs\"]" &&
    wot --json inspect impact -s overlayTsFormatter --direction callers >"$TRASH_DIRECTORY/imp_ts_ov.json" &&
    test_json_check "$TRASH_DIRECTORY/imp_ts_ov.json" "
      {\"web/format.ts\", \"web/view.ts\"}.issubset({n[\"path\"] for n in data[\"nodes\"]})
      and any(\"mountDashboard\" in (n.get(\"qname\") or \"\") for n in data[\"nodes\"])
    " &&

    # 9c. Seed Derived kind=6 (SCIP), kind=7 (check_runs), and ReapiDigestMap rows, then purge secret/classified.ts blob
    wot --json graph -r main@2 >"$TRASH_DIRECTORY/m2_graph.json" &&
    python3 - .wot-ws/local_store "$TRASH_DIRECTORY/m2_graph.json" <<\PYEOF &&
import base64, json, struct, sys
from wot_engine_helper import DEFAULT_SESSION_CTX, engine_call

store_dir, graph_path = sys.argv[1], sys.argv[2]
m2_rev = json.load(open(graph_path, encoding="utf-8"))["entries"][0]["rev"]
m2_rev_bytes = bytes.fromhex(m2_rev.split(":", 1)[1])

def mk_derived_key(repo: str, kind: int, subkey: bytes) -> bytes:
    rb = repo.encode("utf-8")
    return struct.pack(">H", len(rb)) + rb + bytes([kind]) + subkey

def mk_reapi_key(repo: str, sha256_bytes: bytes) -> bytes:
    rb = repo.encode("utf-8")
    return struct.pack(">H", len(rb)) + rb + sha256_bytes

ls_sec = engine_call(store_dir, {
    "v": 1, "req_id": "ls-sec", "op": "api_call", "method": "list",
    "caller_principal": DEFAULT_SESSION_CTX,
    "args": {"repo": "code_repo", "dir": "secret", "at": "main@2"},
})
secret_blob_id = next(e["id"] for e in ls_sec["data"]["entries"] if e["name"] == "classified.ts")
secret_blob_bytes = bytes.fromhex(secret_blob_id.split(":", 1)[1])

ls_pub = engine_call(store_dir, {
    "v": 1, "req_id": "ls-pub", "op": "api_call", "method": "list",
    "caller_principal": DEFAULT_SESSION_CTX,
    "args": {"repo": "code_repo", "dir": "src", "at": "main@2"},
})
safe_blob_id = next(e["id"] for e in ls_pub["data"]["entries"] if e["name"] == "calc.rs")
safe_blob_bytes = bytes.fromhex(safe_blob_id.split(":", 1)[1])

# Seed legacy kind=6 SCIP rows (32B rev key + 0x03|rev|path_hash8 key)
k6_main = mk_derived_key("code_repo", 6, m2_rev_bytes)
k6_path = mk_derived_key("code_repo", 6, b"\x03" + m2_rev_bytes + b"12345678")

# Seed kind=7 (DERIVED_KIND_CHECK_RUNS) rows: one tainted by secret_blob_id, one clean with safe_blob_id
k7_bad = mk_derived_key("code_repo", 7, b"\x11" * 16 + b"\x22" * 32)
k7_good = mk_derived_key("code_repo", 7, b"\x33" * 16 + b"\x44" * 32)
v7_bad = json.dumps([{"name": "ts-check", "passed": False, "exit_code": 1, "action_result_ids": [secret_blob_id], "cached": False}]).encode("utf-8")
v7_good = json.dumps([{"name": "rs-check", "passed": True, "exit_code": 0, "action_result_ids": [safe_blob_id], "cached": False}]).encode("utf-8")

# Seed ReapiDigestMap rows: one tainted by secret_blob_bytes, one clean with safe_blob_bytes
kr_bad = mk_reapi_key("code_repo", b"\xaa" * 32)
kr_good = mk_reapi_key("code_repo", b"\xbb" * 32)

engine_call(store_dir, [
    {"v": 1, "req_id": "p1", "op": "kv_put", "part": "derived", "key_b64": base64.b64encode(k6_main).decode(), "val_b64": base64.b64encode(b"ClassifiedPurgeTsFn").decode()},
    {"v": 1, "req_id": "p2", "op": "kv_put", "part": "derived", "key_b64": base64.b64encode(k6_path).decode(), "val_b64": base64.b64encode(b"secret/classified.ts").decode()},
    {"v": 1, "req_id": "p3", "op": "kv_put", "part": "derived", "key_b64": base64.b64encode(k7_bad).decode(), "val_b64": base64.b64encode(v7_bad).decode()},
    {"v": 1, "req_id": "p4", "op": "kv_put", "part": "derived", "key_b64": base64.b64encode(k7_good).decode(), "val_b64": base64.b64encode(v7_good).decode()},
    {"v": 1, "req_id": "p5", "op": "kv_put", "part": "reapi_digest_map", "key_b64": base64.b64encode(kr_bad).decode(), "val_b64": base64.b64encode(secret_blob_bytes).decode()},
    {"v": 1, "req_id": "p6", "op": "kv_put", "part": "reapi_digest_map", "key_b64": base64.b64encode(kr_good).decode(), "val_b64": base64.b64encode(safe_blob_bytes).decode()},
])

rs = engine_call(store_dir, [
    {
        "v": 1, "req_id": "purge-ts", "op": "purge_blob",
        "repo": "code_repo", "blob_id": secret_blob_id,
        "epoch": 1, "purged_ns": 1700000000000000000,
    },
    {"v": 1, "req_id": "scan-d", "op": "kv_scan", "part": "derived", "prefix_b64": "", "limit": 2000},
    {"v": 1, "req_id": "scan-r", "op": "kv_scan", "part": "reapi_digest_map", "prefix_b64": "", "limit": 100},
])

purge_data = rs[0]["data"]
assert purge_data["reapi_digest_rows_dropped"] == 1, purge_data
assert purge_data["derived_rows_dropped"] >= 3, purge_data

derived_keys = set()
for row in rs[1]["data"]["entries"]:
    kb = base64.b64decode(row["key_b64"])
    vb = base64.b64decode(row["val_b64"])
    derived_keys.add(kb)
    assert b"ClassifiedPurgeTsFn" not in vb, f"purged symbol survived in Derived: {vb!r}"
    assert b"secret/classified.ts" not in vb, f"purged path survived in Derived: {vb!r}"
    assert secret_blob_bytes not in kb and secret_blob_bytes not in vb, "purged blob bytes survived in Derived"
    assert secret_blob_id.encode("utf-8") not in vb, "purged blob hex survived in Derived check_runs"

assert k6_main not in derived_keys and k6_path not in derived_keys, "kind=6 SCIP rows survived purge"
assert k7_bad not in derived_keys, "tainted kind=7 check_runs row survived purge"
assert k7_good in derived_keys, "unrelated kind=7 check_runs row was over-deleted"

reapi_keys = {base64.b64decode(row["key_b64"]) for row in rs[2]["data"]["entries"]}
assert kr_bad not in reapi_keys, "tainted ReapiDigestMap row survived purge"
assert kr_good in reapi_keys, "unrelated ReapiDigestMap row was over-deleted"
PYEOF

    wot --json symbols ClassifiedPurgeTsFn -r main@2 >"$TRASH_DIRECTORY/post_purge_sym.json" &&
    test_json_check "$TRASH_DIRECTORY/post_purge_sym.json" "data[\"symbols\"] == []" &&
    wot --json search ClassifiedPurgeTsFn -r main@2 >"$TRASH_DIRECTORY/post_purge_search.json" &&
    test_json_check "$TRASH_DIRECTORY/post_purge_search.json" "data[\"hits\"] == []"
  )
'

test_expect_success GIT,PYTHON3 '10. wot-git retired serve (exit 2), import -> open --plain, live shim without WOT_REV, main@tip export, and --force-with-lease' '
  # 10a. Legacy wot-git serve subcommand is retired (clap syntax exit 2), while wot admin git export exposes --force-with-lease
  test_expect_code 2 wot-git serve 2>"$TRASH_DIRECTORY/git_serve_retired.err" &&
  wot admin git export --help >"$TRASH_DIRECTORY/admin_git_exp_help.txt" &&
  test_grep "[-]-force-with-lease" "$TRASH_DIRECTORY/admin_git_exp_help.txt" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/admin_git_exp_help.txt" &&

  # 10b. Build a 2-commit Git repository, import via wot-git, and open via wot open --plain
  SRC_GIT="$TRASH_DIRECTORY/src_git_repo" &&
  WS_FLOW="$TRASH_DIRECTORY/work/ws_gitflow" &&
  EXP_BARE="$TRASH_DIRECTORY/exp_gitflow.git" &&
  mkdir -p "$SRC_GIT" "$WS_FLOW/.wot-ws" &&
  git_clean -C "$SRC_GIT" init -q &&
  printf "hello from git\n" >"$SRC_GIT/hello.txt" &&
  git_clean -C "$SRC_GIT" add hello.txt &&
  git_clean -C "$SRC_GIT" commit -q -m "git commit 1" &&
  printf "second file\n" >"$SRC_GIT/world.txt" &&
  git_clean -C "$SRC_GIT" add world.txt &&
  git_clean -C "$SRC_GIT" commit -q -m "git commit 2" &&
  GIT_C2_OID="$(git_clean -C "$SRC_GIT" rev-parse HEAD)" &&

  wot-git import --store "$WS_FLOW/.wot-ws/local_store" --repo gitflow --source "$SRC_GIT" >"$TRASH_DIRECTORY/gf_import.json" &&
  test_json_check "$TRASH_DIRECTORY/gf_import.json" "
    data[\"imported\"] == 2
    and data[\"main_seq_last\"] == 2
    and data[\"tip_git_oid\"] == \"$GIT_C2_OID\"
  " &&

  wot open --plain gitflow "$WS_FLOW" >"$TRASH_DIRECTORY/gf_open.out" &&
  test_path_is_file "$WS_FLOW/hello.txt" &&
  test_path_is_file "$WS_FLOW/world.txt" &&
  test_path_is_missing "$WS_FLOW/.git" &&
  test_path_is_file "$WS_FLOW/.wot-ws/shim-state.json" &&
  test_path_is_file "$WS_FLOW/.wot-ws/base-rev" &&

  (
    cd "$WS_FLOW" &&
    # 10c. Live wot-git-shim without WOT_REV or WOT_AUTHOR_* env overrides
    [ -z "${WOT_REV:-}" ] &&
    SHIM_REV40="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"rev_id_40\"])" .wot-ws/shim-state.json)" &&
    SHIM_PREF="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"change_prefix\"])" .wot-ws/shim-state.json)" &&
    [ "$(wot-git-shim rev-parse HEAD)" = "$SHIM_REV40" ] &&
    [ "$(wot-git-shim rev-parse --abbrev-ref HEAD)" = "$SHIM_PREF" ] &&
    [ -z "$(wot-git-shim status --porcelain)" ] &&
    wot-git-shim ls-files >"$TRASH_DIRECTORY/gf_ls.txt" &&
    test_grep "^hello\\.txt$" "$TRASH_DIRECTORY/gf_ls.txt" &&
    test_grep "^world\\.txt$" "$TRASH_DIRECTORY/gf_ls.txt" &&

    # Remove shim-state.json, modify hello.txt, and confirm live auto-refresh regenerates shim-state.json
    rm -f .wot-ws/shim-state.json &&
    printf "hello edited in wot\n" >hello.txt &&
    printf "native wot addition\n" >native.txt &&
    LIVE_ST="$(wot-git-shim status --porcelain)" &&
    test_path_is_file .wot-ws/shim-state.json &&
    printf "%s\n" "$LIVE_ST" | grep -q "hello.txt" &&
    printf "%s\n" "$LIVE_ST" | grep -q "native.txt" &&

    # 10d. Land native change as main@3 and export --at main@tip
    wot desc -m "native main@3 commit" &&
    m3_cid="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&
    test_engine_land_and_derive .wot-ws/local_store gitflow "$m3_cid" 3 &&

    wot-git export --store .wot-ws/local_store --repo gitflow --target "$EXP_BARE" --at main@tip >"$TRASH_DIRECTORY/gf_exp_tip.json" &&
    test_json_check "$TRASH_DIRECTORY/gf_exp_tip.json" "data[\"synthesized\"] == 1" &&
    TIP_M3_GIT="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_git_oid\"])" "$TRASH_DIRECTORY/gf_exp_tip.json")" &&
    [ "$(git_clean --git-dir="$EXP_BARE" rev-parse refs/heads/main)" = "$TIP_M3_GIT" ] &&
    [ "$(git_clean --git-dir="$EXP_BARE" rev-list --count refs/heads/main)" = "3" ] &&
    git_clean --git-dir="$EXP_BARE" fsck --strict --full --no-dangling &&

    # 10e. --force-with-lease CAS semantics:
    # Fast-forward-only rewind to main@2 fails; force_with_lease=True succeeds on known commit TIP_M3_GIT;
    # --expect CAS fast-forwards back to main@tip; unseen foreign commit in EXP_BARE is rejected even with force_with_lease=True!
    test_must_fail wot-git export --store .wot-ws/local_store --repo gitflow --target "$EXP_BARE" --at main@2 2>"$TRASH_DIRECTORY/gf_noff.err" &&

    python3 - .wot-ws/local_store "$EXP_BARE" "$GIT_C2_OID" <<\PYEOF &&
import sys
from wot_engine_helper import engine_call

store_dir, exp_bare, git_c2_oid = sys.argv[1:4]
# force_with_lease=False must reject non-fast-forward rewind
r_fail = engine_call(store_dir, {
    "v": 1, "req_id": "fwl-off", "op": "git_export",
    "repo": "gitflow", "target": exp_bare, "at": "main@2", "force_with_lease": False,
}, check_ok=False)
assert r_fail["ok"] is False, f"expected non-ff rejection without force_with_lease: {r_fail}"

# force_with_lease=True succeeds because current ref TIP_M3_GIT belongs to gitflow main@3
r_ok = engine_call(store_dir, {
    "v": 1, "req_id": "fwl-on", "op": "git_export",
    "repo": "gitflow", "target": exp_bare, "at": "main@2", "force_with_lease": True,
})
assert r_ok["data"]["tip_git_oid"] == git_c2_oid, r_ok
PYEOF
    [ "$(git_clean --git-dir="$EXP_BARE" rev-parse refs/heads/main)" = "$GIT_C2_OID" ] &&

    # Export main@tip with explicit --expect lease
    wot-git export --store .wot-ws/local_store --repo gitflow --target "$EXP_BARE" --at main@tip --expect "$GIT_C2_OID" >"$TRASH_DIRECTORY/gf_exp_expect.json" &&
    [ "$(git_clean --git-dir="$EXP_BARE" rev-parse refs/heads/main)" = "$TIP_M3_GIT" ] &&

    # Push an unseen foreign commit directly to EXP_BARE and verify force_with_lease=True refuses to overwrite it
    FOREIGN_WORK="$TRASH_DIRECTORY/foreign_push" &&
    git_clean clone -q "$EXP_BARE" "$FOREIGN_WORK" &&
    printf "unseen upstream push\n" >"$FOREIGN_WORK/unseen.txt" &&
    git_clean -C "$FOREIGN_WORK" add unseen.txt &&
    git_clean -C "$FOREIGN_WORK" commit -q -m "foreign unseen commit" &&
    git_clean -C "$FOREIGN_WORK" push -q origin HEAD:refs/heads/main &&
    UNSEEN_OID="$(git_clean --git-dir="$EXP_BARE" rev-parse refs/heads/main)" &&

    python3 - .wot-ws/local_store "$EXP_BARE" <<\PYEOF &&
import sys
from wot_engine_helper import engine_call

store_dir, exp_bare = sys.argv[1:3]
r_unseen = engine_call(store_dir, {
    "v": 1, "req_id": "fwl-unseen", "op": "git_export",
    "repo": "gitflow", "target": exp_bare, "at": "main@tip", "force_with_lease": True,
}, check_ok=False)
assert r_unseen["ok"] is False, f"force_with_lease unexpectedly overwrote unseen commit: {r_unseen}"
assert "unseen commit" in r_unseen["err"]["msg"], r_unseen
PYEOF
    [ "$(git_clean --git-dir="$EXP_BARE" rev-parse refs/heads/main)" = "$UNSEEN_OID" ]
  )
'

test_done
