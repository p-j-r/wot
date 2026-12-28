#!/usr/bin/env bash
# Shared TAP test harness for Project Wot's black-box test suite (`test/t/t*.sh`),
# modeled after Git's `t/test-lib.sh` and compatible with `prove -j4`.

set -u

WOT_T_VERBOSE=0
WOT_T_DEBUG=0
WOT_T_IMMEDIATE=0

for _arg in "$@"; do
  case "$_arg" in
    -v|--verbose) WOT_T_VERBOSE=1 ;;
    -d|--debug) WOT_T_DEBUG=1 ;;
    -i|--immediate) WOT_T_IMMEDIATE=1 ;;
    --bin-dir=*) WOT_BIN_DIR="${_arg#--bin-dir=}" ;;
  esac
done

TEST_NAME="$(basename "$0" .sh)"
WOT_T_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WOT_ROOT="$(cd "$WOT_T_DIR/../.." && pwd)"
export WOT_T_DIR WOT_ROOT

REAL_GIT="${REAL_GIT:-$(command -v git || true)}"
export REAL_GIT

# Cargo resolves a relative CARGO_TARGET_DIR against `native/`, where the build runs.
# Prefer CARGO_TARGET_DIR/release (or native/target/release) over potentially stale
# apps/wot_core/priv/bin unless WOT_USE_PRIV_BIN=1 is explicitly set.
_wot_has_all_bins() {
  local _dir="$1"
  local _b
  for _b in wot wot-git wot-git-shim wot-engine wot-node wot-sandbox-exec; do
    [ -x "$_dir/$_b" ] || return 1
  done
  return 0
}

_wot_target="${CARGO_TARGET_DIR:-target}"
case "$_wot_target" in /*) ;; *) _wot_target="$WOT_ROOT/native/$_wot_target" ;; esac
if [ -z "${WOT_BIN_DIR:-}" ]; then
  if [ "${WOT_USE_PRIV_BIN:-0}" = "1" ]; then
    for _cand in \
      "$WOT_ROOT/apps/wot_core/priv/bin" \
      "$_wot_target/release" \
      "$_wot_target/debug"
    do
      if _wot_has_all_bins "$_cand"; then
        WOT_BIN_DIR="$_cand"
        break
      fi
    done
  else
    for _cand in \
      "$_wot_target/release" \
      "$WOT_ROOT/apps/wot_core/priv/bin" \
      "$_wot_target/debug"
    do
      if _wot_has_all_bins "$_cand"; then
        WOT_BIN_DIR="$_cand"
        break
      fi
    done
  fi
  if [ -z "${WOT_BIN_DIR:-}" ]; then
    echo "Bail out! Cannot locate compiled wot binaries; run 'cargo build --release --bins' first."
    exit 1
  fi
fi
export WOT_BIN_DIR
PATH="$WOT_BIN_DIR:$PATH"
export PATH

for _bin in wot wot-git wot-git-shim wot-engine wot-node wot-sandbox-exec; do
  if [ ! -x "$WOT_BIN_DIR/$_bin" ]; then
    echo "Bail out! Missing executable binary $WOT_BIN_DIR/$_bin"
    exit 1
  fi
done

_RAW_TMP="$(mktemp -d "${TMPDIR:-/tmp}/wot-test-${TEST_NAME}.XXXXXX")"
# Canonicalize TRASH_DIRECTORY (e.g. /var -> /private/var on macOS) so $TMPDIR real-git
# no-symlink verification works cleanly.
TRASH_DIRECTORY="$(cd "$_RAW_TMP" && pwd -P)"
export TRASH_DIRECTORY

cleanup_trash() {
  if [ "$WOT_T_DEBUG" = "0" ]; then
    rm -rf "$TRASH_DIRECTORY"
  else
    printf '# preserved failing/debug trash directory: %s\n' "$TRASH_DIRECTORY" >&2
  fi
}
trap cleanup_trash EXIT

mkdir -p \
  "$TRASH_DIRECTORY/home/.config/wot" \
  "$TRASH_DIRECTORY/xdg_state/wot" \
  "$TRASH_DIRECTORY/wot_state" \
  "$TRASH_DIRECTORY/tmp" \
  "$TRASH_DIRECTORY/work" \
  "$TRASH_DIRECTORY/.wot_py"

export HOME="$TRASH_DIRECTORY/home"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_STATE_HOME="$TRASH_DIRECTORY/xdg_state"
export WOT_STATE_DIR="$TRASH_DIRECTORY/wot_state"
export TMPDIR="$TRASH_DIRECTORY/tmp"
export WOT_NO_AUTO_DAEMON=1
unset WOT_AGENT_TOKEN WOT_BRAIN_ADDR WOT_BRAIN_SOCK WOT_BRAIN_PUBKEY WOT_CONFIG || true
unset WOT_LOCAL_STORE_DIR WOT_PROMPTS_DIR || true
unset WOT_USER_ID WOT_USER_NAME WOT_USER_EMAIL WOT_AUTHOR_NAME WOT_AUTHOR_EMAIL || true
unset WOT_WORKSPACE WOT_WS_ID WOT_REV WOT_BRANCH WOT_CHANGE_PREFIX WOT_DESC WOT_TAG || true
unset WOT_COMMIT_TIME WOT_COMMIT_COUNT WOT_GIT_STATUS_PORCELAIN WOT_GIT_DIFF WOT_GIT_LS_OTHERS || true
unset WOT_SHIM_NO_SPAWN WOT_SHIM_FORCE_REFRESH WOT_SHIM_BOOTSTRAP WOT_REAL_GIT_BIN || true

export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_TERMINAL_PROMPT=0
export GIT_OPTIONAL_LOCKS=0
export GIT_AUTHOR_NAME="Alice Author"
export GIT_AUTHOR_EMAIL="alice@example.com"
export GIT_COMMITTER_NAME="Alice Author"
export GIT_COMMITTER_EMAIL="alice@example.com"

# Write a default local workstation config under $XDG_CONFIG_HOME/wot/workstation.toml
# (which is $HOME/.config/wot/workstation.toml).
cat >"$XDG_CONFIG_HOME/wot/workstation.toml" <<EOF
[user]
user_id = "alice"
name = "Alice Author"
email = "alice@example.com"

[workstation]
local_store_dir = "$WOT_STATE_DIR/local_store"
change_notify_hint = false
EOF

WOT_ENGINE_PY_DIR="$TRASH_DIRECTORY/.wot_py"
PYTHONPATH="$WOT_ENGINE_PY_DIR${PYTHONPATH:+:$PYTHONPATH}"
export WOT_ENGINE_PY_DIR PYTHONPATH

cat >"$WOT_ENGINE_PY_DIR/wot_engine_helper.py" <<'PYEOF'
"""Shared §2.2 8-byte binary frame codec and wot-engine helpers for TAP tests."""

import json
import struct
import subprocess

DEFAULT_SESSION_PRINCIPAL = {
    "principal_kind": "User",
    "user_id": "alice",
    "user_name": "Alice Author",
    "user_email": "alice@example.com",
    "via": [],
    "grant": {
        "repos": "All",
        "ro_prefixes": [""],
        "rw_prefixes": [""],
        "deny_prefixes": [],
        "cli_allow": None,
        "allow_owners_approval": True,
    },
    "expires_ns": 4000000000000000000,
    "revoked": False,
    "login_key_fp": [0] * 32,
    "login_ns": 1,
    "hw_flags": 0,
}
DEFAULT_SESSION_CTX = json.dumps(DEFAULT_SESSION_PRINCIPAL)


def encode_frame(hdr_obj, payload=b""):
    hdr = json.dumps(hdr_obj).encode("utf-8")
    return struct.pack(">II", 4 + len(hdr) + len(payload), len(hdr)) + hdr + payload


def decode_frames(buf):
    frames = []
    pos = 0
    while pos < len(buf):
        assert pos + 8 <= len(buf), f"truncated frame header at {pos}"
        flen, jlen = struct.unpack(">II", buf[pos : pos + 8])
        assert pos + 4 + flen <= len(buf), f"truncated frame body at {pos}"
        hdr = json.loads(buf[pos + 8 : pos + 8 + jlen].decode("utf-8"))
        payload = buf[pos + 8 + jlen : pos + 4 + flen]
        frames.append((hdr, payload))
        pos += 4 + flen
    return frames


def decode_replies(buf):
    return [hdr for hdr, _ in decode_frames(buf)]


def engine_run_raw(store_dir, raw_bytes, timeout=15, check=True):
    proc = subprocess.run(
        ["wot-engine", "--store", str(store_dir)],
        input=raw_bytes,
        capture_output=True,
        timeout=timeout,
    )
    if check:
        assert proc.returncode == 0, (
            f"wot-engine failed ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}"
        )
    return proc


def engine_call(store_dir, requests, timeout=15, check_ok=True):
    single = isinstance(requests, dict)
    req_list = [requests] if single else list(requests)
    raw = b"".join(
        encode_frame(r[0], r[1]) if isinstance(r, tuple) else encode_frame(r)
        for r in req_list
    )
    proc = engine_run_raw(store_dir, raw, timeout=timeout, check=True)
    replies = decode_replies(proc.stdout)
    assert len(replies) == len(req_list), f"expected {len(req_list)} replies, got {replies}"
    if check_ok:
        for idx, rep in enumerate(replies):
            assert rep.get("ok") is True, f"wot-engine reply[{idx}] failed: {rep}"
    return replies[0] if single else replies


def engine_land_and_derive(
    store_dir, repo, change_id, main_seq, caller_principal=DEFAULT_SESSION_CTX
):
    replies = engine_call(
        store_dir,
        [
            {
                "v": 1,
                "req_id": f"land-{main_seq}",
                "op": "api_call",
                "method": "land",
                "caller_principal": caller_principal,
                "args": {"repo": repo, "change_id": change_id},
            },
            {
                "v": 1,
                "req_id": f"derive-{main_seq}",
                "op": "derive_step",
                "repo": repo,
                "main_seq": int(main_seq),
            },
        ],
    )
    assert replies[1]["data"]["derived_seq"] == int(main_seq), replies[1]
    return replies
PYEOF

cd "$TRASH_DIRECTORY/work"

test_count=0
test_success=0
test_failure=0
test_fixed=0
test_broken=0

say_tap() {
  printf '%s\n' "$*"
}

say_diag() {
  printf '# %s\n' "$*" >&2
}

run_test_body() {
  local body="$1"
  if [ "$WOT_T_VERBOSE" = "1" ]; then
    (
      set -e
      eval "$body"
    )
  else
    (
      set -e
      eval "$body"
    ) >"$TRASH_DIRECTORY/.test.out" 2>"$TRASH_DIRECTORY/.test.err"
  fi
}

test_expect_success() {
  if [ $# -eq 3 ]; then
    local prereq="$1"
    local desc="$2"
    local body="$3"
    if ! has_prereq "$prereq"; then
      test_count=$((test_count + 1))
      test_success=$((test_success + 1))
      say_tap "ok $test_count - $desc # SKIP missing prereq ($prereq)"
      return 0
    fi
  elif [ $# -eq 2 ]; then
    local desc="$1"
    local body="$2"
  else
    echo "Bail out! test_expect_success takes 2 or 3 arguments"
    exit 1
  fi

  test_count=$((test_count + 1))
  run_test_body "$body"
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    test_success=$((test_success + 1))
    say_tap "ok $test_count - $desc"
  else
    test_failure=$((test_failure + 1))
    say_tap "not ok $test_count - $desc"
    if [ "$WOT_T_VERBOSE" = "0" ] && [ -s "$TRASH_DIRECTORY/.test.err" ]; then
      sed 's/^/#   stderr: /' "$TRASH_DIRECTORY/.test.err" >&2
    fi
    if [ "$WOT_T_VERBOSE" = "0" ] && [ -s "$TRASH_DIRECTORY/.test.out" ]; then
      sed 's/^/#   stdout: /' "$TRASH_DIRECTORY/.test.out" >&2
    fi
    if [ "$WOT_T_IMMEDIATE" = "1" ]; then
      WOT_T_DEBUG=1
      test_done
    fi
  fi
}

test_expect_failure() {
  local desc="$1"
  local body="$2"
  test_count=$((test_count + 1))
  run_test_body "$body"
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    test_fixed=$((test_fixed + 1))
    say_tap "ok $test_count - $desc # TODO known breakage unexpectedly fixed"
  else
    test_broken=$((test_broken + 1))
    say_tap "not ok $test_count - $desc # TODO known breakage"
  fi
}

has_prereq_one() {
  case "$1" in
    MACOS) [ "$(uname -s)" = "Darwin" ] ;;
    LINUX) [ "$(uname -s)" = "Linux" ] ;;
    PYTHON3) command -v python3 >/dev/null 2>&1 ;;
    GIT) [ -n "$REAL_GIT" ] && [ -x "$REAL_GIT" ] ;;
    SANDBOX_ENFORCED)
      case "$(uname -s)" in
        Darwin) [ -x /usr/bin/sandbox-exec ] && /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1 ;;
        Linux) command -v bwrap >/dev/null 2>&1 && bwrap --ro-bind / / /bin/true >/dev/null 2>&1 ;;
        *) false ;;
      esac
      ;;
    OPENSSL_ED25519)
      command -v openssl >/dev/null 2>&1 &&
        openssl genpkey -algorithm ed25519 >/dev/null 2>&1
      ;;
    *) false ;;
  esac
}

has_prereq() {
  local _old_ifs="$IFS"
  local _p
  IFS=,
  for _p in $1; do
    IFS="$_old_ifs"
    if ! has_prereq_one "$_p"; then
      return 1
    fi
    IFS=,
  done
  IFS="$_old_ifs"
  return 0
}

test_must_fail() {
  "$@"
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    say_diag "test_must_fail: command unexpectedly succeeded: $*"
    return 1
  fi
  if [ "$rc" -ge 128 ]; then
    say_diag "test_must_fail: command exited with signal/crash ($rc): $*"
    return 1
  fi
  return 0
}

test_expect_code() {
  local want="$1"
  shift
  local rc=0
  "$@" || rc=$?
  if [ "$rc" -ne "$want" ]; then
    say_diag "test_expect_code: expected exit $want, got $rc for: $*"
    return 1
  fi
  return 0
}

test_cmp() {
  diff -u "$1" "$2"
}

test_grep() {
  grep -Eq "$1" "$2"
}

test_grep_not() {
  if grep -Eq "$1" "$2"; then
    say_diag "test_grep_not: unexpected match '$1' in $2"
    return 1
  fi
  return 0
}

test_path_is_file() {
  [ -f "$1" ] || { say_diag "expected file missing: $1"; return 1; }
}

test_path_is_dir() {
  [ -d "$1" ] || { say_diag "expected directory missing: $1"; return 1; }
}

test_path_is_missing() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    say_diag "expected path to be missing, but exists: $1"
    return 1
  fi
}

test_must_be_empty() {
  if [ ! -f "$1" ]; then
    say_diag "expected empty file to exist, but missing: $1"
    return 1
  fi
  if [ -s "$1" ]; then
    say_diag "expected empty file, but non-empty: $1"
    return 1
  fi
}

test_line_count() {
  local op="$1"
  local want="$2"
  local file="$3"
  local got
  got="$(wc -l <"$file" | tr -d ' ')"
  case "$op" in
    =) [ "$got" -eq "$want" ] || { say_diag "line count expected $want, got $got ($file)"; return 1; } ;;
    *) say_diag "unsupported test_line_count op: $op"; return 1 ;;
  esac
}

test_json_check() {
  local file="$1"
  local expr="$2"
  python3 -c 'import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
ns = {"data": data, "json": json}
exec("import sys\nif not (" + sys.argv[2] + "): sys.exit(1)", ns)
' "$file" "$expr"
}

test_assert_clean_wot_language() {
  local file="$1"
  # Ensure no git conflict labels or leaked git porcelain commands in CLI messages.
  if grep -Eqi '\bours\b|\btheirs\b' "$file"; then
    say_diag "forbidden 'ours'/'theirs' terminology found in $file"
    cat "$file" >&2
    return 1
  fi
}

git_clean() {
  "$REAL_GIT" \
    -c core.hooksPath=/dev/null \
    -c commit.gpgsign=false \
    -c init.defaultBranch=main \
    -c core.autocrlf=false \
    -c core.fsmonitor=false \
    "$@"
}

# Start a local `wot _daemon` against `$ws_dir/.wot-ws/local_store`.
# Usage: start_ws_daemon <ws_dir> <repo_id> [sparse_prefix] [unmounted_prefix]
start_ws_daemon() {
  local ws_dir="$1"
  local repo_id="$2"
  local sparse_prefix="${3:-}"
  local unmounted_prefix="${4:-}"
  local toml="$ws_dir/.wot-ws/workspace.toml"
  python3 - "$toml" "$ws_dir" "$repo_id" "$sparse_prefix" "$unmounted_prefix" <<\PYEOF || return 1
import json, os, sys
toml_path, ws_dir, repo_id, sparse_prefix, unmounted_prefix = sys.argv[1:6]
txt = open(toml_path, "r", encoding="utf-8").read()
ws_id = [l.split('"')[1] for l in txt.splitlines() if l.startswith("ws_id")][0]
if sparse_prefix:
    txt = txt.replace(
        'mode = "plain"',
        f'mode = "sparse"\nsparse_paths = [{json.dumps(sparse_prefix)}]',
    )
    rec = {
        "ws_id": ws_id,
        "repo_id": repo_id,
        "ws_root": ws_dir,
        "sparse_paths": [sparse_prefix],
        "unmounted_prefixes": [unmounted_prefix] if unmounted_prefix else [],
        "scratch_paths": [],
        "main_seq": 1,
    }
else:
    txt = txt.replace('mode = "plain"', 'mode = "local_full"')
    rec = {
        "ws_id": ws_id,
        "repo_id": repo_id,
        "ws_root": ws_dir,
        "sparse_paths": None,
        "scratch_paths": [],
        "main_seq": 1,
    }
open(toml_path, "w", encoding="utf-8").write(txt)
with open(os.path.join(ws_dir, ".wot-ws", "workspaces.json"), "w", encoding="utf-8") as f:
    json.dump([rec], f)
PYEOF
  local store_env=".wot-ws/local_store"
  if [ -n "$sparse_prefix" ]; then
    store_env="$ws_dir/.wot-ws/local_store"
  fi
  (
    cd "$ws_dir" &&
    WOT_LOCAL_STORE_DIR="$store_env" exec wot _daemon </dev/null >/dev/null 2>&1 &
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

# Send one JSON request object (or a JSON array of request objects) over §2.2 8-byte frames
# to `wot-engine --store <store_dir>` and print the decoded JSON reply/replies to stdout.
test_engine_frame_call() {
  local store_dir="$1"
  local req_json="$2"
  python3 -c 'import json, sys
from wot_engine_helper import engine_call
reqs = json.loads(sys.argv[2])
res = engine_call(sys.argv[1], reqs)
print(json.dumps(res))
' "$store_dir" "$req_json"
}

# Land `<change_id>` onto `<repo>` and run `derive_step` at `<main_seq>` via `wot-engine`.
test_engine_land_and_derive() {
  local store_dir="$1"
  local repo="$2"
  local change_id="$3"
  local main_seq="$4"
  python3 -c 'import sys
from wot_engine_helper import engine_land_and_derive
engine_land_and_derive(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]))
' "$store_dir" "$repo" "$change_id" "$main_seq"
}

test_done() {
  say_tap "1..$test_count"
  if [ "$test_failure" -gt 0 ]; then
    say_diag "FAILED $test_failure of $test_count tests in $TEST_NAME"
    return 1
  fi
  return 0
}
