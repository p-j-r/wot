#!/usr/bin/env bash
# Upstream Git corpus round-trip and interoperability verification harness for Project Wot.
# Supports:
#   --smoke
#   --repo <path> [--ref <ref>]
#   --url <git-url> [--ref <ref>] [--depth <n>]
#   [--strict-check | --allow-format-warnings] [--bin-dir <path>] [--keep]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WOT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REAL_GIT="${REAL_GIT:-$(command -v git || true)}"

MODE=""
REPO_PATH=""
REPO_URL=""
REF_NAME=""
DEPTH=""
ALLOW_FORMAT_WARNINGS=0
STRICT_CHECK=1
KEEP_TMP=0
BIN_DIR="${WOT_BIN_DIR:-}"

usage() {
  cat <<'EOF'
Usage: run-upstream-corpus.sh [OPTIONS]

Modes (choose exactly one):
  --smoke                   Build a rich local multi-branch + octopus + annotated-tag
                            + 160000 submodule + >4 MiB FastCDC blob repo and verify
                            100% strict round-trip and wot-git-shim queries.
  --repo <path>             Verify an existing local Git repository or bundle.
  --url <git-url>           Clone a remote Git repository and verify round-trip.

Options:
  --ref <ref>               Branch, tag, or commit SHA to import (default: HEAD/main).
  --depth <n>               Shallow clone depth (only valid with --url).
  --strict-check            Fail on all strict verify checks (default).
  --allow-format-warnings   Downgrade case_collision & windows_unsafe to warnings
                            (for upstream repos with historical test fixtures), while
                            still strictly failing on corruption, forbidden_path, and
                            escaping_symlink.
  --bin-dir <path>          Directory containing wot, wot-git, wot-git-shim.
  --keep                    Keep temporary workspace directory on exit.
  -h, --help                Show this help.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --smoke)
      MODE="smoke"
      shift
      ;;
    --repo)
      [ $# -ge 2 ] || { echo "error: --repo requires a path" >&2; exit 2; }
      MODE="repo"
      REPO_PATH="$2"
      shift 2
      ;;
    --url)
      [ $# -ge 2 ] || { echo "error: --url requires a URL" >&2; exit 2; }
      MODE="url"
      REPO_URL="$2"
      shift 2
      ;;
    --ref)
      [ $# -ge 2 ] || { echo "error: --ref requires a value" >&2; exit 2; }
      REF_NAME="$2"
      shift 2
      ;;
    --depth)
      [ $# -ge 2 ] || { echo "error: --depth requires a number" >&2; exit 2; }
      DEPTH="$2"
      shift 2
      ;;
    --strict-check)
      STRICT_CHECK=1
      ALLOW_FORMAT_WARNINGS=0
      shift
      ;;
    --allow-format-warnings)
      ALLOW_FORMAT_WARNINGS=1
      STRICT_CHECK=0
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || { echo "error: --bin-dir requires a path" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --keep)
      KEEP_TMP=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$MODE" ]; then
  echo "error: must specify one of --smoke, --repo <path>, or --url <git-url>" >&2
  usage >&2
  exit 2
fi

if [ -z "$REAL_GIT" ] || [ ! -x "$REAL_GIT" ]; then
  echo "error: git binary not found" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required" >&2
  exit 1
fi

# Cargo resolves a relative CARGO_TARGET_DIR against `native/`, where the build runs.
_wot_target="${CARGO_TARGET_DIR:-target}"
case "$_wot_target" in /*) ;; *) _wot_target="$WOT_ROOT/native/$_wot_target" ;; esac
if [ -z "$BIN_DIR" ]; then
  if [ -x "$_wot_target/release/wot" ] && [ -x "$_wot_target/release/wot-git" ] && [ -x "$_wot_target/release/wot-git-shim" ]; then
    BIN_DIR="$_wot_target/release"
  elif [ -x "$WOT_ROOT/apps/wot_core/priv/bin/wot" ] && [ -x "$WOT_ROOT/apps/wot_core/priv/bin/wot-git" ] && [ -x "$WOT_ROOT/apps/wot_core/priv/bin/wot-git-shim" ]; then
    BIN_DIR="$WOT_ROOT/apps/wot_core/priv/bin"
  elif [ -x "$_wot_target/debug/wot" ] && [ -x "$_wot_target/debug/wot-git" ] && [ -x "$_wot_target/debug/wot-git-shim" ]; then
    BIN_DIR="$_wot_target/debug"
  else
    echo "error: cannot find compiled wot binaries; run 'cargo build --release --bins'" >&2
    exit 1
  fi
fi

for b in wot wot-git wot-git-shim; do
  if [ ! -x "$BIN_DIR/$b" ]; then
    echo "error: missing executable $BIN_DIR/$b" >&2
    exit 1
  fi
done
PATH="$BIN_DIR:$PATH"
export PATH

_RAW_WORK="$(mktemp -d "${TMPDIR:-/tmp}/wot-git-compat.XXXXXX")"
WORK_ROOT="$(cd "$_RAW_WORK" && pwd -P)"
cleanup() {
  if [ "$KEEP_TMP" = "0" ]; then
    rm -rf "$WORK_ROOT"
  else
    echo "# preserved work directory: $WORK_ROOT"
  fi
}
trap cleanup EXIT

export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_TERMINAL_PROMPT=0
export GIT_OPTIONAL_LOCKS=0
export HOME="$WORK_ROOT/home"
mkdir -p "$HOME/.config/wot"
cat >"$HOME/.config/wot/workstation.toml" <<EOF
[user]
user_id = "corpus"
name = "Corpus Runner"
email = "corpus@example.com"

[workstation]
local_store_dir = "$WORK_ROOT/local_store"
change_notify_hint = false
EOF

git_safe() {
  "$REAL_GIT" \
    -c core.hooksPath=/dev/null \
    -c commit.gpgsign=false \
    -c init.defaultBranch=main \
    -c core.autocrlf=false \
    -c core.fsmonitor=false \
    -c protocol.ext.allow=never \
    "$@"
}

SOURCE_REPO=""

if [ "$MODE" = "smoke" ]; then
  echo "==> [1/7] Building --smoke multi-branch + octopus + annotated-tag + submodule + >4 MiB corpus"
  SOURCE_REPO="$WORK_ROOT/smoke_src"
  python3 -c '
import os, random, subprocess, sys
repo, git_bin = sys.argv[1], sys.argv[2]
os.makedirs(repo)
env = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Alice Author",
    "GIT_AUTHOR_EMAIL": "alice@example.com",
    "GIT_COMMITTER_NAME": "Alice Author",
    "GIT_COMMITTER_EMAIL": "alice@example.com",
}
def git(args, extra_env=None):
    e = {**env, **(extra_env or {})}
    return subprocess.run(
        [git_bin, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
         "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false", "-c", "core.fsmonitor=false"] + args,
        cwd=repo, env=e, capture_output=True, check=True
    ).stdout

ts = [1700000000]
def tick():
    ts[0] += 60
    return {"GIT_AUTHOR_DATE": f"{ts[0]} +0000", "GIT_COMMITTER_DATE": f"{ts[0]} +0000"}

git(["init", "-q", "."])
os.makedirs(os.path.join(repo, "src"), exist_ok=True)
os.makedirs(os.path.join(repo, "bin"), exist_ok=True)
open(os.path.join(repo, "README.md"), "wb").write(b"# Smoke Corpus\n")
open(os.path.join(repo, "src/main.rs"), "wb").write(b"fn main() { println!(\"hello\"); }\n")
open(os.path.join(repo, "bin/run.sh"), "wb").write(b"#!/bin/sh\necho smoke\n")
os.chmod(os.path.join(repo, "bin/run.sh"), 0o755)
os.symlink("README.md", os.path.join(repo, "README.link"))
open(os.path.join(repo, ".gitmodules"), "wb").write(b"[submodule \"vendor/dep\"]\n\tpath = vendor/dep\n\turl = https://example.com/dep.git\n")
open(os.path.join(repo, "chunked_4_5mib.bin"), "wb").write(random.Random(2026).randbytes(4_500_000))
git(["add", "-A"])
git(["update-index", "--add", "--cacheinfo", "160000", "1111111111111111111111111111111111111111", "vendor/dep"])
git(["commit", "-q", "-m", "initial smoke commit with >4MiB blob and submodule"], extra_env=tick())

git(["commit", "--allow-empty", "-q", "-m", "empty milestone commit"], extra_env=tick())
base = git(["rev-parse", "main"]).decode().strip()

for br in ("feat-a", "feat-b", "feat-c"):
    git(["checkout", "-q", "-b", br, base])
    open(os.path.join(repo, f"src/{br}.txt"), "wb").write(f"feature {br}\n".encode())
    git(["add", f"src/{br}.txt"])
    git(["commit", "-q", "-m", f"add {br}"], extra_env=tick())

git(["checkout", "-q", "main"])
git(["merge", "-q", "--no-ff", "feat-a", "feat-b", "feat-c", "-m", "octopus merge feat-a feat-b feat-c"], extra_env=tick())
git(["tag", "-a", "v1.0.0", "-m", "smoke release v1.0.0"], extra_env=tick())
' "$SOURCE_REPO" "$REAL_GIT"
  if [ -z "$REF_NAME" ]; then
    REF_NAME="v1.0.0"
  fi
elif [ "$MODE" = "repo" ]; then
  SOURCE_REPO="$REPO_PATH"
  echo "==> [1/7] Using local repository/bundle: $SOURCE_REPO"
else
  SOURCE_REPO="$WORK_ROOT/cloned_src"
  echo "==> [1/7] Cloning upstream repository: $REPO_URL"
  CLONE_ARGS=(clone -q --no-tags)
  if [ -n "$DEPTH" ]; then
    CLONE_ARGS+=(--depth "$DEPTH")
  fi
  if [ -n "$REF_NAME" ]; then
    CLONE_ARGS+=(--branch "$REF_NAME" --single-branch)
  fi
  if ! git_safe "${CLONE_ARGS[@]}" "$REPO_URL" "$SOURCE_REPO" 2>"$WORK_ROOT/clone.err"; then
    if [ -n "$REF_NAME" ]; then
      rm -rf "$SOURCE_REPO"
      mkdir -p "$SOURCE_REPO"
      git_safe -C "$SOURCE_REPO" init -q
      git_safe -C "$SOURCE_REPO" remote add origin "$REPO_URL"
      if [ -n "$DEPTH" ]; then
        git_safe -C "$SOURCE_REPO" fetch -q --depth "$DEPTH" origin "$REF_NAME"
      else
        git_safe -C "$SOURCE_REPO" fetch -q origin "$REF_NAME"
      fi
      git_safe -C "$SOURCE_REPO" update-ref refs/heads/corpus FETCH_HEAD
      git_safe -C "$SOURCE_REPO" symbolic-ref HEAD refs/heads/corpus
      REF_NAME="refs/heads/corpus"
    else
      cat "$WORK_ROOT/clone.err" >&2
      exit 1
    fi
  fi
fi

echo "==> [2/7] Inspecting source repository against §4.3 rules (wot-git inspect)"
INSPECT_ARGS=(inspect "$SOURCE_REPO")
IMPORT_ARGS=(import --store "$WORK_ROOT/store" --repo corpus --source "$SOURCE_REPO")
if [ -n "$REF_NAME" ]; then
  INSPECT_ARGS+=(--branch "$REF_NAME")
  IMPORT_ARGS+=(--branch "$REF_NAME")
fi

wot-git "${INSPECT_ARGS[@]}" >"$WORK_ROOT/inspect.json"
python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
w = d["warnings"]
print("    tip_ref=%s tip=%s commits=%s violations=%d case_collisions=%d windows_unsafe=%d" % (
    d["tip_ref"], d["tip"], d["commits"], len(d["violations"]), len(w["case_collisions"]), len(w["windows_unsafe"])
))
if d["violations"]:
    print("ERROR: §4.3 violations found in source repository:", file=sys.stderr)
    for v in d["violations"][:20]:
        print("  - %s at %r (commit %s): %s" % (v["kind"], v["path"], v["commit"], v["detail"]), file=sys.stderr)
    sys.exit(1)
' "$WORK_ROOT/inspect.json"

echo "==> [3/7] Importing into fresh Wot store (wot-git import)"
wot-git "${IMPORT_ARGS[@]}" >"$WORK_ROOT/import.json"
TIP_IMPORTED="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["tip_git_oid"])' "$WORK_ROOT/import.json")"
TIP_WOT_REV_HEX="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["tip_rev"].split(":", 1)[-1])' "$WORK_ROOT/import.json")"
IMPORTED_COUNT="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["imported"])' "$WORK_ROOT/import.json")"
echo "    imported=$IMPORTED_COUNT tip_git_oid=$TIP_IMPORTED tip_wot_rev=${TIP_WOT_REV_HEX:0:12}"

echo "==> [4/7] Verifying Wot store integrity (wot verify)"
VERIFY_ARGS=(verify --store "$WORK_ROOT/store" --strict --full --json)
if [ "$ALLOW_FORMAT_WARNINGS" = "1" ]; then
  VERIFY_ARGS+=(--check case_collision=warn --check windows_unsafe=warn)
fi
VERIFY_RC=0
wot "${VERIFY_ARGS[@]}" >"$WORK_ROOT/verify.json" || VERIFY_RC=$?
python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("    ok=%s objects=%s reachable=%s errors=%s warnings=%s" % (
    d["ok"], d["objects_scanned"], d["reachable_objects"], d["error_count"], d["warning_count"]
))
for f in d["findings"][:20]:
    print("    [%s] %s %s: %s" % (f["severity"], f["check"], f.get("location") or "", f["message"]))
if not d["ok"]:
    sys.exit(1)
' "$WORK_ROOT/verify.json"
if [ "$VERIFY_RC" -ne 0 ]; then
  exit "$VERIFY_RC"
fi

echo "==> [5/7] Exporting from Wot store to bare git repo and running git fsck --strict --full --no-dangling"
EXPORT_GIT="$WORK_ROOT/exported.git"
wot-git export --store "$WORK_ROOT/store" --repo corpus --target "$EXPORT_GIT" --ref refs/heads/main >"$WORK_ROOT/export.json"
git_safe --git-dir="$EXPORT_GIT" fsck --strict --full --no-dangling

echo "==> [6/7] Checking commit SHA-1 equality between source and exported repository"
TIP_EXPORTED="$(git_safe --git-dir="$EXPORT_GIT" rev-parse refs/heads/main)"
if [ "$TIP_IMPORTED" != "$TIP_EXPORTED" ]; then
  echo "ERROR: tip SHA-1 mismatch: imported=$TIP_IMPORTED exported=$TIP_EXPORTED" >&2
  exit 1
fi
if [ -d "$SOURCE_REPO" ]; then
  SRC_QUERY_REF="${REF_NAME:-HEAD}"
  SRC_TIP_PEEL="$(git_safe -C "$SOURCE_REPO" rev-parse "${SRC_QUERY_REF}^{commit}")"
  if [ "$SRC_TIP_PEEL" != "$TIP_EXPORTED" ]; then
    echo "ERROR: source tip mismatch: source=$SRC_TIP_PEEL exported=$TIP_EXPORTED" >&2
    exit 1
  fi
  git_safe -C "$SOURCE_REPO" rev-list --topo-order "$SRC_TIP_PEEL" >"$WORK_ROOT/src_commits.txt"
  git_safe --git-dir="$EXPORT_GIT" rev-list --topo-order refs/heads/main >"$WORK_ROOT/exp_commits.txt"
  diff -u "$WORK_ROOT/src_commits.txt" "$WORK_ROOT/exp_commits.txt"
  COMMIT_COUNT="$(wc -l <"$WORK_ROOT/exp_commits.txt" | tr -d ' ')"
  echo "    matched all $COMMIT_COUNT reachable commit SHA-1s identically (tip=$TIP_EXPORTED)"
fi

echo "==> [7/7] Differential wot-git-shim read-only query checks on checked-out workspace"
WS_GIT="$WORK_ROOT/ws_git"
WS_SHIM="$WORK_ROOT/ws_shim"
mkdir -p "$WS_GIT" "$WS_SHIM/.wot-ws"
cat >"$WS_SHIM/.wot-ws/workspace.toml" <<EOF
ws_id = "ws-corpus"
repo_id = "corpus"
mode = "plain"
EOF

# Materialize both a real git checkout (for reference queries) and a Wot workspace tree (without .git).
cp -R "$EXPORT_GIT" "$WS_GIT/.git"
git_safe -C "$WS_GIT" config --unset core.bare || true
git_safe -C "$WS_GIT" symbolic-ref HEAD refs/heads/main
git_safe -C "$WS_GIT" checkout -q -f main

# Copy non-.git tree entries (including dotfiles, symlinks, and exec bits) into WS_SHIM
(cd "$WS_GIT" && tar -cf - --exclude='.git' --exclude='.wot-ws' .) | (cd "$WS_SHIM" && tar -xf -)

SUBJECT="$(git_safe -C "$WS_GIT" log -n 1 --format=%s)"
AUTHOR_NAME="$(git_safe -C "$WS_GIT" show -s --format=%an)"
AUTHOR_EMAIL="$(git_safe -C "$WS_GIT" show -s --format=%ae)"

export WOT_WORKSPACE="$WS_SHIM"
export WOT_REV="$TIP_EXPORTED"
export WOT_BRANCH="main"
export WOT_DESC="$SUBJECT"
export WOT_AUTHOR_NAME="$AUTHOR_NAME"
export WOT_AUTHOR_EMAIL="$AUTHOR_EMAIL"

diff -u <(cd "$WS_GIT" && git_safe rev-parse HEAD) <(cd "$WS_SHIM" && wot-git-shim rev-parse HEAD)
diff -u <(cd "$WS_GIT" && git_safe -c core.abbrev=12 rev-parse --short HEAD) <(cd "$WS_SHIM" && wot-git-shim rev-parse --short HEAD)
diff -u <(cd "$WS_GIT" && git_safe rev-parse --abbrev-ref HEAD) <(cd "$WS_SHIM" && wot-git-shim rev-parse --abbrev-ref HEAD)
diff -u <(cd "$WS_GIT" && git_safe rev-parse --is-inside-work-tree) <(cd "$WS_SHIM" && wot-git-shim rev-parse --is-inside-work-tree)
diff -u <(cd "$WS_GIT" && git_safe log -n 1 --format="%H %s") <(cd "$WS_SHIM" && wot-git-shim log -n 1 --format="%H %s")
diff -u <(cd "$WS_GIT" && git_safe show -s --format=%an) <(cd "$WS_SHIM" && wot-git-shim show -s --format=%an)
diff -u <(cd "$WS_GIT" && git_safe -c core.abbrev=12 describe --always) <(cd "$WS_SHIM" && wot-git-shim describe --always)
diff -u <(cd "$WS_GIT" && git_safe status --porcelain) <(cd "$WS_SHIM" && wot-git-shim status --porcelain)
diff -u <(cd "$WS_GIT" && git_safe diff --name-only) <(cd "$WS_SHIM" && wot-git-shim diff --name-only)

# Compare ls-files against real git tracked non-gitlink files (gitlinks are empty directories on disk)
(cd "$WS_GIT" && git_safe ls-files -s | awk '$1 != "160000" {print $4}' | LC_ALL=C sort) >"$WORK_ROOT/git_files.txt"
(cd "$WS_SHIM" && wot-git-shim ls-files) >"$WORK_ROOT/shim_files.txt"
diff -u "$WORK_ROOT/git_files.txt" "$WORK_ROOT/shim_files.txt"

# Verify mutating git commands fail with exit 1 inside WS_SHIM
if (cd "$WS_SHIM" && wot-git-shim commit -m "nope" >/dev/null 2>&1); then
  echo "ERROR: wot-git-shim commit unexpectedly succeeded" >&2
  exit 1
fi

echo "==> [7b/7] Live --plain store wot-git-shim checks (.wot-ws/shim-state.json & .wot-ws/base-rev, without WOT_REV)"
WS_LIVE="$WORK_ROOT/ws_live"
mkdir -p "$WS_LIVE/.wot-ws"
cp -R "$WORK_ROOT/store" "$WS_LIVE/.wot-ws/local_store"
(
  unset WOT_WORKSPACE WOT_WS_ID WOT_REV WOT_BRANCH WOT_DESC WOT_AUTHOR_NAME WOT_AUTHOR_EMAIL WOT_TAG WOT_GIT_STATUS_PORCELAIN WOT_GIT_DIFF || true
  wot open --plain corpus "$WS_LIVE" >/dev/null

  python3 - "$WS_LIVE" "$TIP_WOT_REV_HEX" <<'PYEOF'
import json, os, re, sys
ws_live, tip_wot_hex = sys.argv[1], sys.argv[2]
shim_path = os.path.join(ws_live, ".wot-ws", "shim-state.json")
base_path = os.path.join(ws_live, ".wot-ws", "base-rev")
assert os.path.isfile(shim_path), f"missing {shim_path}"
assert os.path.isfile(base_path), f"missing {base_path}"
shim = json.load(open(shim_path, encoding="utf-8"))
base = json.load(open(base_path, encoding="utf-8"))
assert base["v"] == 1
assert base["base_rev"] == tip_wot_hex, f"base_rev {base['base_rev']} != imported tip {tip_wot_hex}"
assert base["short_base_rev"] == tip_wot_hex[:12]
assert base["parent_revs"] == [tip_wot_hex]
assert shim["v"] == 1
assert re.fullmatch(r"[0-9a-f]{40}", shim["rev_id_40"]), f"bad rev_id_40: {shim['rev_id_40']}"
assert shim["short_rev"] == shim["rev_id_40"][:12]
assert re.fullmatch(r"[k-z]{4,}", shim["change_prefix"]), f"bad change_prefix: {shim['change_prefix']}"
PYEOF

  EXPECTED_REV40="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rev_id_40"])' "$WS_LIVE/.wot-ws/shim-state.json")"
  EXPECTED_SHORT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["short_rev"])' "$WS_LIVE/.wot-ws/shim-state.json")"
  EXPECTED_PREFIX="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["change_prefix"])' "$WS_LIVE/.wot-ws/shim-state.json")"

  [ "$(cd "$WS_LIVE" && wot-git-shim rev-parse HEAD)" = "$EXPECTED_REV40" ]
  [ "$(cd "$WS_LIVE" && wot-git-shim rev-parse --short HEAD)" = "$EXPECTED_SHORT" ]
  [ "$(cd "$WS_LIVE" && wot-git-shim rev-parse --abbrev-ref HEAD)" = "$EXPECTED_PREFIX" ]
  [ "$(cd "$WS_LIVE" && wot-git-shim describe --always)" = "$EXPECTED_PREFIX" ]
  [ "$(cd "$WS_LIVE" && wot-git-shim describe --always --abbrev=12)" = "$EXPECTED_SHORT" ]
  [ -z "$(cd "$WS_LIVE" && wot-git-shim status --porcelain)" ]
  (cd "$WS_LIVE" && wot-git-shim diff --quiet)

  (cd "$WS_LIVE" && wot-git-shim ls-files) >"$WORK_ROOT/live_shim_files.txt"
  diff -u "$WORK_ROOT/git_files.txt" "$WORK_ROOT/live_shim_files.txt"

  # Exercise load_or_refresh_shim_state by removing shim-state.json and writing a new file on disk
  cp "$WS_LIVE/.wot-ws/base-rev" "$WORK_ROOT/base_rev_before.json"
  rm -f "$WS_LIVE/.wot-ws/shim-state.json"
  printf "live shim refresh probe\n" >"$WS_LIVE/__wot_live_shim_probe__.txt"

  LIVE_PORCELAIN="$(cd "$WS_LIVE" && wot-git-shim status --porcelain)"
  [ -f "$WS_LIVE/.wot-ws/shim-state.json" ]
  printf "%s\n" "$LIVE_PORCELAIN" | grep -q "__wot_live_shim_probe__\\.txt"
  [ "$(cd "$WS_LIVE" && wot-git-shim describe --always --dirty)" = "${EXPECTED_PREFIX}-dirty" ]
  if (cd "$WS_LIVE" && wot-git-shim diff --quiet); then
    echo "ERROR: dirty live workspace unexpectedly exited 0 on diff --quiet" >&2
    exit 1
  fi
  diff -u "$WORK_ROOT/base_rev_before.json" "$WS_LIVE/.wot-ws/base-rev"
)

echo "PASS: upstream Git corpus verification succeeded (tip=$TIP_EXPORTED)"
