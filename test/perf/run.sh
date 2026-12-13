#!/usr/bin/env bash
# Runner for Project Wot's performance benchmark suite (`test/perf/p*.sh`).
# Portable across macOS (bash 3.2) and Ubuntu Linux (bash 5+).

set -eu

PERF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
WOT_ROOT="$(cd "$PERF_DIR/../.." && pwd -P)"

SCALE="small"
VS_GIT=0
REV_A=""
REV_B=""
BIN_DIR=""
OUT_DIR=""
FILTER=""
VERBOSE=0
SELECTED_SCRIPTS=()

usage() {
  cat <<'EOF'
Usage: test/perf/run.sh [OPTIONS] [BENCHMARK...]

Options:
  --quick                    Alias for --scale quick (<10s CI smoke scale)
  --scale <scale>            Scale: quick | small | medium | large (default: small)
  --vs-git                   Include Git baseline benchmarks on identical synthetic corpora
  --no-vs-git                Disable Git comparison (default)
  --rev-a <bin-dir>          First Wot binary directory for A/B comparison
  --rev-b <bin-dir>          Second Wot binary directory for A/B comparison
  --bin-dir <bin-dir>        Wot binary directory in single-revision mode
  --out <dir>                Write <dir>/results.json and <dir>/summary.md
  --filter <substr>          Only run benchmarks whose filename contains <substr>
  -v, --verbose              Verbose progress diagnostics
  -h, --help                 Show this help text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --quick)
      SCALE="quick"
      shift
      ;;
    --scale)
      [ $# -ge 2 ] || { echo "Error: --scale requires an argument" >&2; exit 2; }
      SCALE="$2"
      shift 2
      ;;
    --scale=*)
      SCALE="${1#--scale=}"
      shift
      ;;
    --vs-git)
      VS_GIT=1
      shift
      ;;
    --no-vs-git)
      VS_GIT=0
      shift
      ;;
    --rev-a)
      [ $# -ge 2 ] || { echo "Error: --rev-a requires a directory path" >&2; exit 2; }
      REV_A="$2"
      shift 2
      ;;
    --rev-a=*)
      REV_A="${1#--rev-a=}"
      shift
      ;;
    --rev-b)
      [ $# -ge 2 ] || { echo "Error: --rev-b requires a directory path" >&2; exit 2; }
      REV_B="$2"
      shift 2
      ;;
    --rev-b=*)
      REV_B="${1#--rev-b=}"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || { echo "Error: --bin-dir requires a directory path" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#--bin-dir=}"
      shift
      ;;
    --out)
      [ $# -ge 2 ] || { echo "Error: --out requires a directory path" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --out=*)
      OUT_DIR="${1#--out=}"
      shift
      ;;
    --filter)
      [ $# -ge 2 ] || { echo "Error: --filter requires a substring" >&2; exit 2; }
      FILTER="$2"
      shift 2
      ;;
    --filter=*)
      FILTER="${1#--filter=}"
      shift
      ;;
    -v|--verbose)
      VERBOSE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
    *)
      SELECTED_SCRIPTS+=("$1")
      shift
      ;;
  esac
done

case "$SCALE" in
  quick|small|medium|large) ;;
  *)
    echo "Error: invalid --scale '$SCALE' (expected quick|small|medium|large)" >&2
    exit 2
    ;;
esac

if { [ -n "$REV_A" ] && [ -z "$REV_B" ]; } || { [ -z "$REV_A" ] && [ -n "$REV_B" ]; }; then
  echo "Error: --rev-a and --rev-b must be provided together" >&2
  exit 2
fi

MODE="single"
if [ -n "$REV_A" ] && [ -n "$REV_B" ]; then
  MODE="ab"
fi

# Collect benchmark scripts (sorted)
BENCH_SCRIPTS=()
for script in "$PERF_DIR"/p[0-9]*.sh; do
  [ -f "$script" ] || continue
  base="$(basename "$script")"
  if [ -n "$FILTER" ]; then
    case "$base" in
      *"$FILTER"*) ;;
      *) continue ;;
    esac
  fi
  if [ ${#SELECTED_SCRIPTS[@]} -gt 0 ]; then
    matched=0
    for want in "${SELECTED_SCRIPTS[@]}"; do
      case "$base" in
        "$want"|"$want"*) matched=1; break ;;
      esac
    done
    [ "$matched" -eq 1 ] || continue
  fi
  BENCH_SCRIPTS+=("$script")
done

if [ ${#BENCH_SCRIPTS[@]} -eq 0 ]; then
  echo "Error: no benchmark scripts matched" >&2
  exit 1
fi

# Load shared library functions (without exporting BENCH_NAME to child scripts)
# shellcheck source=test/perf/perf-lib.sh
source "$PERF_DIR/perf-lib.sh"
export -n BENCH_NAME 2>/dev/null || unset BENCH_NAME

RUN_TMP="$(mktemp -d "${TMPDIR:-/tmp}/wot-perf-run.XXXXXX")"
RUN_TMP="$(cd "$RUN_TMP" && pwd -P)"
cleanup_run_tmp() {
  rm -rf "$RUN_TMP"
}
trap cleanup_run_tmp EXIT

RECORDS_FILE="$RUN_TMP/records.jsonl"
: >"$RECORDS_FILE"

if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$RUN_TMP/out"
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd -P)"

run_suite_pass() {
  local pass_subject="$1"
  local pass_bin_dir="$2"
  local pass_skip_git="$3"
  local args=()

  args+=(--scale "$SCALE")
  args+=(--subject "$pass_subject")
  args+=(--records-file "$RECORDS_FILE")
  if [ -n "$pass_bin_dir" ]; then
    args+=(--bin-dir "$pass_bin_dir")
  fi
  if [ "$VS_GIT" = "1" ]; then
    args+=(--vs-git)
  fi
  if [ "$pass_skip_git" = "1" ]; then
    args+=(--skip-git)
  fi
  if [ "$VERBOSE" = "1" ]; then
    args+=(-v)
  fi

  local script
  for script in "${BENCH_SCRIPTS[@]}"; do
    if [ "$VERBOSE" = "1" ]; then
      printf 'Running %s (%s)...\n' "$(basename "$script")" "$pass_subject" >&2
    fi
    "$script" "${args[@]}"
  done
}

if [ "$MODE" = "ab" ]; then
  perf_resolve_bin_dir "$REV_A"
  REV_A_RESOLVED="$WOT_BIN_DIR"
  perf_resolve_bin_dir "$REV_B"
  REV_B_RESOLVED="$WOT_BIN_DIR"
  run_suite_pass "rev_a" "$REV_A_RESOLVED" "0"
  run_suite_pass "rev_b" "$REV_B_RESOLVED" "1"
  perf_aggregate_reports "$RECORDS_FILE" "$OUT_DIR" "ab" "$SCALE" "$VS_GIT" "$REV_A_RESOLVED" "$REV_B_RESOLVED"
else
  perf_resolve_bin_dir "$BIN_DIR"
  run_suite_pass "wot" "$WOT_BIN_DIR" "0"
  perf_aggregate_reports "$RECORDS_FILE" "$OUT_DIR" "single" "$SCALE" "$VS_GIT"
fi
