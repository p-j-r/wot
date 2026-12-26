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
_wot_target="${CARGO_TARGET_DIR:-target}"
case "$_wot_target" in /*) ;; *) _wot_target="$WOT_ROOT/native/$_wot_target" ;; esac
if [ -z "${WOT_BIN_DIR:-}" ]; then
  if [ -x "$WOT_ROOT/apps/wot_core/priv/bin/wot" ]; then
    WOT_BIN_DIR="$WOT_ROOT/apps/wot_core/priv/bin"
  elif [ -x "$_wot_target/release/wot" ]; then
    WOT_BIN_DIR="$_wot_target/release"
  elif [ -x "$_wot_target/debug/wot" ]; then
    WOT_BIN_DIR="$_wot_target/debug"
  else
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
  "$TRASH_DIRECTORY/xdg_config/wot" \
  "$TRASH_DIRECTORY/xdg_state/wot" \
  "$TRASH_DIRECTORY/wot_state" \
  "$TRASH_DIRECTORY/tmp" \
  "$TRASH_DIRECTORY/work"

export HOME="$TRASH_DIRECTORY/home"
export XDG_CONFIG_HOME="$TRASH_DIRECTORY/xdg_config"
export XDG_STATE_HOME="$TRASH_DIRECTORY/xdg_state"
export WOT_STATE_DIR="$TRASH_DIRECTORY/wot_state"
export TMPDIR="$TRASH_DIRECTORY/tmp"
export WOT_NO_AUTO_DAEMON=1
unset WOT_AGENT_TOKEN WOT_BRAIN_ADDR WOT_BRAIN_SOCK WOT_BRAIN_PUBKEY WOT_CONFIG || true
unset WOT_WORKSPACE WOT_WS_ID WOT_REV WOT_BRANCH WOT_DESC WOT_TAG WOT_GIT_STATUS_PORCELAIN WOT_GIT_DIFF || true

export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_TERMINAL_PROMPT=0
export GIT_OPTIONAL_LOCKS=0
export GIT_AUTHOR_NAME="Alice Author"
export GIT_AUTHOR_EMAIL="alice@example.com"
export GIT_COMMITTER_NAME="Alice Author"
export GIT_COMMITTER_EMAIL="alice@example.com"
export WOT_AUTHOR_NAME="Alice Author"
export WOT_AUTHOR_EMAIL="alice@example.com"

# Write a default local workstation config under XDG_CONFIG_HOME/wot/workstation.toml
cat >"$HOME/.config/wot/workstation.toml" <<EOF
[user]
user_id = "alice"
name = "Alice Author"
email = "alice@example.com"

[workstation]
local_store_dir = "$WOT_STATE_DIR/local_store"
change_notify_hint = false
EOF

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

test_done() {
  say_tap "1..$test_count"
  if [ "$test_failure" -gt 0 ]; then
    say_diag "FAILED $test_failure of $test_count tests in $TEST_NAME"
    return 1
  fi
  return 0
}
