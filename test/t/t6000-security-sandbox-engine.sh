#!/usr/bin/env bash
# Black-box TAP tests for wot-sandbox-exec and wot-engine (§2.2 binary frames & store_verify).

test_description="wot-sandbox-exec isolation/scrubbing/RLIMIT_CORE and wot-engine §2.2 binary wire framing"

. "$(dirname "$0")/test-lib.sh"

test_expect_success PYTHON3 'wot-sandbox-exec invalid/missing args and refused specs exit 125 without running target' '
  MARKER="$TRASH_DIRECTORY/should_not_exist" &&
  STATUS_NO="$TRASH_DIRECTORY/no_status.json" &&

  test_expect_code 125 wot-sandbox-exec &&
  test_expect_code 125 wot-sandbox-exec --spec "$TRASH_DIRECTORY/missing.json" &&
  test_expect_code 125 wot-sandbox-exec --bogus flag --spec x --status "$STATUS_NO" &&
  test_expect_code 125 wot-sandbox-exec --spec "$TRASH_DIRECTORY/missing.json" --status "$STATUS_NO" &&
  printf "{not json" >"$TRASH_DIRECTORY/bad.json" &&
  test_expect_code 125 wot-sandbox-exec --spec "$TRASH_DIRECTORY/bad.json" --status "$STATUS_NO" &&
  test_path_is_missing "$STATUS_NO" &&

  mkdir -p "$TRASH_DIRECTORY/refuse_root/.home" "$TRASH_DIRECTORY/refuse_root/.tmp" "$TRASH_DIRECTORY/refuse_ctl" &&
  python3 -c "import json,sys
spec_base = {
  \"run_id\": \"refuse-1\",
  \"root\": sys.argv[1],
  \"cwd\": sys.argv[1],
  \"argv\": [\"/bin/sh\", \"-c\", \"touch \" + sys.argv[3]],
  \"env\": [],
  \"home\": sys.argv[1] + \"/.home\",
  \"tmp\": sys.argv[1] + \"/.tmp\",
  \"network\": \"disabled\",
  \"fs_deny\": [],
  \"read_only_extra\": [],
  \"control_dir\": sys.argv[2],
  \"timeout_ms\": 10000,
  \"max_output_bytes\": 65536,
  \"require_enforcement\": True,
  \"audit_watch\": [],
  \"backend\": \"local_sandbox\"
}
open(sys.argv[4], \"w\").write(json.dumps(spec_base))
spec_df = dict(spec_base)
spec_df[\"run_id\"] = \"refuse-depfetch\"
spec_df[\"network\"] = \"dep_fetch\"
spec_df[\"backend\"] = None
spec_df[\"require_enforcement\"] = False
open(sys.argv[5], \"w\").write(json.dumps(spec_df))
" "$TRASH_DIRECTORY/refuse_root" "$TRASH_DIRECTORY/refuse_ctl" "$MARKER" \
    "$TRASH_DIRECTORY/refuse_local.json" "$TRASH_DIRECTORY/refuse_depfetch.json" &&

  test_expect_code 125 wot-sandbox-exec --spec "$TRASH_DIRECTORY/refuse_local.json" --status "$STATUS_NO" &&
  test_expect_code 125 wot-sandbox-exec --spec "$TRASH_DIRECTORY/refuse_depfetch.json" --status "$STATUS_NO" &&
  test_path_is_missing "$MARKER" &&
  test_path_is_missing "$STATUS_NO"
'

test_expect_success PYTHON3 'wot-sandbox-exec scrubs GIT_*/LD_*/DYLD_*, sets RLIMIT_CORE=0, writes status.json, and enforces fs.deny' '
  FAKE_HOME="$TRASH_DIRECTORY/sbx_fake_home" &&
  SOCK_DIR="$TRASH_DIRECTORY/sbx_socks" &&
  CTL_DIR="$TRASH_DIRECTORY/sbx_ctl" &&
  EXEC_KEY="$TRASH_DIRECTORY/exec.key" &&
  mkdir -p \
    "$FAKE_HOME/.ssh" \
    "$FAKE_HOME/.config/wot" \
    "$FAKE_HOME/.config/wot-staging" \
    "$FAKE_HOME/.local/state/wot" \
    "$FAKE_HOME/.local/state/wot-cache" \
    "$FAKE_HOME/.wot" \
    "$SOCK_DIR" \
    "$CTL_DIR" &&
  printf "PRIVATE_SSH_KEY\n" >"$FAKE_HOME/.ssh/id_ed25519" &&
  printf "WOT_USER_KEY\n" >"$FAKE_HOME/.config/wot/user.key" &&
  printf "WOT_STAGING_KEY\n" >"$FAKE_HOME/.config/wot-staging/stage.key" &&
  printf "WOT_STATE_DB\n" >"$FAKE_HOME/.local/state/wot/state.db" &&
  printf "WOT_STATE_CACHE\n" >"$FAKE_HOME/.local/state/wot-cache/cache.db" &&
  printf "WOT_DOT_SECRET\n" >"$FAKE_HOME/.wot/secret" &&
  printf "sock\n" >"$SOCK_DIR/ws_daemon.sock" &&
  printf "sock\n" >"$SOCK_DIR/scm.sock" &&
  printf "MACHINE_EXEC_KEY\n" >"$EXEC_KEY" &&
  mkdir -p "$TRASH_DIRECTORY/outside_dir" &&
  printf "OUTSIDE_SECRET\n" >"$TRASH_DIRECTORY/outside_dir/outside_ro.txt" &&

  # Probe strongest enforceable backend on this host (strict Seatbelt on macOS; bwrap -> landlock -> local_sandbox fallback on Linux if userns/AppArmor blocks bwrap).
  PROBE_ROOT="$TRASH_DIRECTORY/probe_root" &&
  mkdir -p "$PROBE_ROOT/.home" "$PROBE_ROOT/.tmp" &&
  CHOSEN_BACKEND="$(python3 - "$PROBE_ROOT" "$CTL_DIR" "$FAKE_HOME" <<\PYEOF
import json, platform, subprocess, sys
root, ctl, fake_home = sys.argv[1], sys.argv[2], sys.argv[3]
candidates = [None] if platform.system() == "Darwin" else [None, "landlock", "local_sandbox"]
for idx, bk in enumerate(candidates):
    req = (bk != "local_sandbox")
    sp = f"{ctl}/probe_{idx}.json"
    st = f"{ctl}/probe_{idx}.status.json"
    open(sp, "w").write(json.dumps({
        "run_id": f"probe-{idx}",
        "root": root,
        "cwd": root,
        "argv": ["/bin/sh", "-c", "true"],
        "env": [],
        "home": root + "/.home",
        "tmp": root + "/.tmp",
        "network": "disabled",
        "fs_deny": [{"Subpath": fake_home + "/.ssh"}],
        "read_only_extra": [],
        "control_dir": ctl,
        "timeout_ms": 10000,
        "max_output_bytes": 65536,
        "require_enforcement": req,
        "audit_watch": [],
        "backend": bk,
    }))
    r = subprocess.run(["wot-sandbox-exec", "--spec", sp, "--status", st], capture_output=True)
    if r.returncode == 0:
        print("auto" if bk is None else bk)
        sys.exit(0)
sys.exit(1)
PYEOF
  )" &&

  if [ "$(uname -s)" = "Darwin" ]; then
    [ "$CHOSEN_BACKEND" = "auto" ]
  fi &&

  SBX_ROOT="$TRASH_DIRECTORY/sbx_run1" &&
  mkdir -p "$SBX_ROOT/.home" "$SBX_ROOT/.tmp" &&
  SPEC_PATH="$CTL_DIR/run1.spec.json" &&
  STATUS_PATH="$CTL_DIR/run1.status.json" &&

  python3 - "$FAKE_HOME" "$SOCK_DIR" "$EXEC_KEY" "$SBX_ROOT" "$CTL_DIR" "$SPEC_PATH" "$CHOSEN_BACKEND" "$TRASH_DIRECTORY/outside_dir/outside_ro.txt" <<\PYEOF
import json, sys
fake_home, sock_dir, exec_key, root, ctl, spec_path, chosen, outside_file = sys.argv[1:9]
enforce_fs = "1" if chosen != "local_sandbox" else "0"
inner = f"""set -u
if env | grep -Eq "^(GIT_|LD_|DYLD_)"; then
  echo "LEAKED_ENV"
  env | grep -E "^(GIT_|LD_|DYLD_)" || true
  exit 10
fi
if [ "${{KEEP_VAR:-}}" != "wot_safe_42" ]; then
  echo "MISSING_KEEP_VAR=${{KEEP_VAR:-}}"
  exit 11
fi
case "$HOME" in
  "{root}"*) ;;
  *) echo "BAD_HOME=$HOME"; exit 12 ;;
esac
case "$TMPDIR" in
  "{root}"*) ;;
  *) echo "BAD_TMPDIR=$TMPDIR"; exit 13 ;;
esac
core=$(ulimit -c)
if [ "$core" != "0" ]; then
  echo "BAD_RLIMIT_CORE=$core"
  exit 14
fi
if [ "{enforce_fs}" = "1" ]; then
  for p in \
    "{exec_key}" \
    "{fake_home}/.ssh/id_ed25519" \
    "{fake_home}/.config/wot/user.key" \
    "{fake_home}/.config/wot-staging/stage.key" \
    "{fake_home}/.local/state/wot/state.db" \
    "{fake_home}/.local/state/wot-cache/cache.db" \
    "{fake_home}/.wot/secret" \
    "{sock_dir}/ws_daemon.sock" \
    "{sock_dir}/scm.sock"; do
    if cat "$p" >/dev/null 2>&1; then
      echo "DENIED_READ_SUCCEEDED:$p"
      exit 15
    fi
  done
  if (echo pwn >"{fake_home}/.ssh/id_ed25519") 2>/dev/null; then echo "WRITE_SSH_OK"; exit 16; fi
  if (echo pwn >"{fake_home}/.wot/secret") 2>/dev/null; then echo "WRITE_WOT_OK"; exit 17; fi
  if (echo pwn >"{outside_file}") 2>/dev/null; then echo "WRITE_OUTSIDE_OK"; exit 18; fi
fi
echo "sandbox_ok" >"{root}/out.txt"
"""
backend_val = None if chosen == "auto" else chosen
spec = {
  "run_id": "run-1",
  "root": root,
  "cwd": root,
  "argv": ["/bin/sh", "-c", inner],
  "env": [
    ["GIT_DIR", "/evil/.git"],
    ["GIT_WORK_TREE", "/evil"],
    ["GIT_CONFIG_PARAMETERS", "evil=1"],
    ["LD_PRELOAD", "/evil.so"],
    ["LD_LIBRARY_PATH", "/evil_lib"],
    ["DYLD_INSERT_LIBRARIES", "/evil.dylib"],
    ["DYLD_LIBRARY_PATH", "/evil_dylib"],
    ["KEEP_VAR", "wot_safe_42"],
  ],
  "home": root + "/.home",
  "tmp": root + "/.tmp",
  "network": "disabled",
  "fs_deny": [
    {"Subpath": fake_home + "/.ssh"},
    {"Prefix": fake_home + "/.config/wot"},
    {"Prefix": fake_home + "/.local/state/wot"},
    {"Subpath": fake_home + "/.wot"},
    {"Basename": "ws_daemon.sock"},
    {"Basename": "scm.sock"},
    {"Literal": exec_key},
  ],
  "read_only_extra": [],
  "control_dir": ctl,
  "timeout_ms": 10000,
  "max_output_bytes": 65536,
  "require_enforcement": (chosen != "local_sandbox"),
  "audit_watch": [],
  "backend": backend_val,
}
open(spec_path, "w").write(json.dumps(spec))
PYEOF
  test -f "$SPEC_PATH" &&

  env \
    GIT_DIR=/outer/.git \
    GIT_WORK_TREE=/outer \
    wot-sandbox-exec --spec "$SPEC_PATH" --status "$STATUS_PATH" &&

  test_path_is_file "$SBX_ROOT/out.txt" &&
  test_grep "^sandbox_ok$" "$SBX_ROOT/out.txt" &&
  [ "$(cat "$TRASH_DIRECTORY/outside_dir/outside_ro.txt")" = "OUTSIDE_SECRET" ] &&
  test_path_is_file "$STATUS_PATH" &&
  if [ "$(uname -s)" = "Darwin" ]; then
    test_json_check "$STATUS_PATH" "data[\"backend\"] == \"seatbelt\" and data[\"enforced\"] is True and isinstance(data[\"notes\"], list)"
  elif [ "$CHOSEN_BACKEND" != "local_sandbox" ]; then
    test_json_check "$STATUS_PATH" "data[\"enforced\"] is True and data[\"backend\"] in (\"bwrap\", \"landlock\") and isinstance(data[\"notes\"], list)"
  else
    test_json_check "$STATUS_PATH" "data[\"enforced\"] is False and data[\"backend\"] == \"local_sandbox\" and isinstance(data[\"notes\"], list)"
  fi &&

  # Second isolated single-use root & status.json does not see out.txt from run 1.
  SBX_ROOT2="$TRASH_DIRECTORY/sbx_run2" &&
  mkdir -p "$SBX_ROOT2/.home" "$SBX_ROOT2/.tmp" &&
  SPEC_PATH2="$CTL_DIR/run2.spec.json" &&
  STATUS_PATH2="$CTL_DIR/run2.status.json" &&
  python3 -c "import json, sys
s = json.load(open(sys.argv[1]))
s[\"run_id\"] = \"run-2\"
s[\"root\"] = sys.argv[2]
s[\"cwd\"] = sys.argv[2]
s[\"home\"] = sys.argv[2] + \"/.home\"
s[\"tmp\"] = sys.argv[2] + \"/.tmp\"
s[\"argv\"] = [\"/bin/sh\", \"-c\", \"test ! -e out.txt && echo run2 > run2.txt\"]
open(sys.argv[3], \"w\").write(json.dumps(s))
" "$SPEC_PATH" "$SBX_ROOT2" "$SPEC_PATH2" &&
  wot-sandbox-exec --spec "$SPEC_PATH2" --status "$STATUS_PATH2" &&
  test_path_is_file "$SBX_ROOT2/run2.txt" &&
  test_path_is_file "$STATUS_PATH2"
'

test_expect_success PYTHON3 'wot-engine --store exercises §2.2 frames, store_verify, and rejects ETF 131 & >4 MiB frames' '
  test_expect_code 2 wot-engine &&

  # Seed a real FjallPackStore via `wot open --plain` so store_verify checks real objects & ref_logs.
  ENGINE_WS="$TRASH_DIRECTORY/engine_ws" &&
  wot open engdemo "$ENGINE_WS" --plain &&
  printf "engine payload\n" >"$ENGINE_WS/hello.txt" &&
  (cd "$ENGINE_WS" && wot st) &&
  ENGINE_STORE="$ENGINE_WS/.wot-ws/local_store" &&

  python3 -c "import json, struct, subprocess, sys

store_dir = sys.argv[1]

def encode_frame(hdr_obj, payload=b\"\"):
    hdr = json.dumps(hdr_obj).encode(\"utf-8\")
    return struct.pack(\">II\", 4 + len(hdr) + len(payload), len(hdr)) + hdr + payload

def decode_frames(buf):
    frames = []
    pos = 0
    while pos < len(buf):
        assert pos + 8 <= len(buf), f\"truncated frame header at {pos}\"
        flen, jlen = struct.unpack(\">II\", buf[pos:pos+8])
        assert pos + 4 + flen <= len(buf), f\"truncated frame body at {pos}\"
        hdr = json.loads(buf[pos+8:pos+8+jlen].decode(\"utf-8\"))
        payload = buf[pos+8+jlen:pos+4+flen]
        frames.append((hdr, payload))
        pos += 4 + flen
    return frames

# 1. Valid store_verify frame -> ok=True, objects_scanned > 0, refs_checked > 0
req_verify = encode_frame({
    \"v\": 1,
    \"req_id\": \"sv-1\",
    \"op\": \"store_verify\",
    \"strict\": True,
    \"unreachable\": False,
    \"full\": True
})
p1 = subprocess.run([\"wot-engine\", \"--store\", store_dir], input=req_verify, capture_output=True)
assert p1.returncode == 0, f\"store_verify exited {p1.returncode}: {p1.stderr.decode()}\"
r1 = decode_frames(p1.stdout)
assert len(r1) == 1, r1
h1, _ = r1[0]
assert h1[\"v\"] == 1 and h1[\"req_id\"] == \"sv-1\" and h1[\"ok\"] is True, h1
assert h1[\"data\"][\"ok\"] is True and h1[\"data\"][\"store_kind\"] == \"fjall_pack\", h1
assert h1[\"data\"][\"objects_scanned\"] >= 2 and h1[\"data\"][\"refs_checked\"] >= 2, h1
assert h1[\"data\"][\"error_count\"] == 0, h1

# 2. ETF byte 131 (<<131, ...>>) must abort fail-closed after emitting one error reply; trailing frame must not run.
etf_stream = req_verify + b\"\\x83h\\x02d\\x00\\x02oka\\x01\" + req_verify
p2 = subprocess.run([\"wot-engine\", \"--store\", store_dir], input=etf_stream, capture_output=True)
assert p2.returncode != 0, \"ETF 131 must fail-closed with non-zero exit\"
r2 = decode_frames(p2.stdout)
assert len(r2) == 2, f\"expected 2 replies (ok + abort), got {len(r2)}: {r2}\"
assert r2[0][0][\"ok\"] is True and r2[0][0][\"req_id\"] == \"sv-1\", r2[0]
assert r2[1][0][\"ok\"] is False and r2[1][0][\"req_id\"] == \"\", r2[1]
assert r2[1][0][\"err\"][\"code\"] == \"brain_unreachable\", r2[1]
assert \"131\" in r2[1][0][\"err\"][\"msg\"] or \"Erlang\" in r2[1][0][\"err\"][\"msg\"], r2[1]

# 3. Oversized control frame (>4 MiB) must abort fail-closed before allocation with frame_too_large.
oversized_len = 4 * 1024 * 1024 + 1
oversized_stream = req_verify + struct.pack(\">I\", oversized_len) + b\"\\x00\" * 64 + req_verify
p3 = subprocess.run([\"wot-engine\", \"--store\", store_dir], input=oversized_stream, capture_output=True)
assert p3.returncode != 0, \"oversized frame must fail-closed with non-zero exit\"
r3 = decode_frames(p3.stdout)
assert len(r3) == 2, f\"expected 2 replies (ok + frame_too_large), got {len(r3)}: {r3}\"
assert r3[0][0][\"ok\"] is True, r3[0]
assert r3[1][0][\"ok\"] is False and r3[1][0][\"req_id\"] == \"\", r3[1]
assert r3[1][0][\"err\"][\"code\"] == \"frame_too_large\", r3[1]

# 4. Store remains healthy after protocol aborts.
p4 = subprocess.run([\"wot-engine\", \"--store\", store_dir], input=req_verify, capture_output=True)
assert p4.returncode == 0
r4 = decode_frames(p4.stdout)
assert len(r4) == 1 and r4[0][0][\"ok\"] is True and r4[0][0][\"data\"][\"ok\"] is True
" "$ENGINE_STORE"
'

test_done
