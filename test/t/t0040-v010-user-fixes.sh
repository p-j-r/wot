#!/usr/bin/env bash
TEST_DESCRIPTION='v0.1.0 bug fixes (1-10) and feature requests (1-10) including README quickstart'
. "$(dirname "$0")/test-lib.sh"

test_expect_success PYTHON3 'Bugs 3/4/5 and Feature 3: wot open --plain ., mode badge, .wot-ws/.gitignore, .gitignore + .wotignore + OS defaults' '
  WS_DIR="$TRASH_DIRECTORY/quickstart" &&
  LOG_DIR="$TRASH_DIRECTORY/logs1" &&
  mkdir -p "$WS_DIR/src" "$LOG_DIR" &&
  printf "pub fn add(a: i32, b: i32) -> i32 { a + b }\n" >"$WS_DIR/src/lib.rs" &&
  printf "*.log\nbuild/\n" >"$WS_DIR/.gitignore" &&
  printf "!keep.log\n*.secret\n" >"$WS_DIR/.wotignore" &&
  printf "noise\n" >"$WS_DIR/ignored.log" &&
  mkdir -p "$WS_DIR/build" &&
  printf "obj\n" >"$WS_DIR/build/out.o" &&
  printf "kept via wotignore negation\n" >"$WS_DIR/keep.log" &&
  printf "secret\n" >"$WS_DIR/token.secret" &&
  printf "finder\n" >"$WS_DIR/.DS_Store" &&
  printf "vim\n" >"$WS_DIR/notes.swp" &&
  (
    cd "$WS_DIR" &&
    test_expect_code 5 wot open . --local-full 2>"$LOG_DIR/nobrain.err" &&
    test_grep "^Run: " "$LOG_DIR/nobrain.err" &&
    wot open --plain . >"$LOG_DIR/open.out" &&
    test_grep "quickstart" "$LOG_DIR/open.out" &&
    test_grep "plain" "$LOG_DIR/open.out" &&
    test_path_is_file ".wot-ws/.gitignore" &&
    grep -Fx "*" ".wot-ws/.gitignore" &&
    test_must_fail wot open --plain . 2>"$LOG_DIR/reopen.err" &&
    test_grep "already exists" "$LOG_DIR/reopen.err" &&
    printf "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n" >"$WS_DIR/src/lib.rs" &&
    printf "more noise\n" >"$WS_DIR/new_ignored.log" &&
    printf "kept edit\n" >"$WS_DIR/keep.log" &&
    printf "more secret\n" >"$WS_DIR/new.secret" &&
    printf "vim2\n" >"$WS_DIR/extra.swp" &&
    wot st >"$LOG_DIR/st.out" &&
    test_grep "offline/local" "$LOG_DIR/st.out" &&
    test_grep "src/lib.rs" "$LOG_DIR/st.out" &&
    test_grep "keep.log" "$LOG_DIR/st.out" &&
    wot --json st >"$LOG_DIR/st.json" &&
    test_json_check "$LOG_DIR/st.json" "
      data.get(\"mode\") == \"plain\"
      and \"src/lib.rs\" in {f[\"path\"] for f in data[\"files\"]}
      and \"keep.log\" in {f[\"path\"] for f in data[\"files\"]}
      and \"ignored.log\" not in {f[\"path\"] for f in data[\"files\"]}
      and \"new_ignored.log\" not in {f[\"path\"] for f in data[\"files\"]}
      and \"build/out.o\" not in {f[\"path\"] for f in data[\"files\"]}
      and \"token.secret\" not in {f[\"path\"] for f in data[\"files\"]}
      and \"new.secret\" not in {f[\"path\"] for f in data[\"files\"]}
      and \".DS_Store\" not in {f[\"path\"] for f in data[\"files\"]}
      and \"notes.swp\" not in {f[\"path\"] for f in data[\"files\"]}
      and \"extra.swp\" not in {f[\"path\"] for f in data[\"files\"]}
    "
  )
'

test_expect_success PYTHON3 'Bug 1, Bug 2, Features 1/2/4/5/6/7: start->edit->st->undo->redo, --dry-run, recover, graph DAG, inspect, split' '
  WS_DIR="$TRASH_DIRECTORY/quickstart" &&
  LOG_DIR="$TRASH_DIRECTORY/logs2" &&
  mkdir -p "$LOG_DIR" &&
  (
    cd "$WS_DIR" &&
    wot start -m "step2 feature" >"$LOG_DIR/start.out" &&
    printf "new work\n" >b.txt &&
    wot st >"$LOG_DIR/st2.out" &&
    test_grep "b.txt" "$LOG_DIR/st2.out" &&
    wot undo --dry-run >"$LOG_DIR/undo_dry.out" &&
    test_grep "dry-run" "$LOG_DIR/undo_dry.out" &&
    test_grep "would_mutate: false" "$LOG_DIR/undo_dry.out" &&
    test_path_is_file "b.txt" &&
    wot undo >"$LOG_DIR/undo1.out" &&
    test_path_is_missing "b.txt" &&
    wot redo --dry-run >"$LOG_DIR/redo_dry.out" &&
    test_grep "would_mutate: false" "$LOG_DIR/redo_dry.out" &&
    wot redo >"$LOG_DIR/redo1.out" &&
    test_path_is_file "b.txt" &&
    wot history >"$LOG_DIR/hist.out" &&
    test_grep "^\\*" "$LOG_DIR/hist.out" &&
    # Overwrite lost.txt + desc to create a superseded revision recoverable by wot recover
    printf "lost version\n" >lost.txt &&
    wot st >/dev/null &&
    printf "overwritten version\n" >lost.txt &&
    wot desc -m "overwritten lost" >/dev/null &&
    wot verify --local >"$LOG_DIR/verify.out" &&
    test_grep "Run: wot recover --list" "$LOG_DIR/verify.out" &&
    wot recover --list >"$LOG_DIR/rec_list.out" &&
    test_grep "Run: wot recover " "$LOG_DIR/rec_list.out" &&
    REC_REV=$(python3 -c "import sys; print(next(l.split()[0] for l in open(sys.argv[1]) if l.startswith(\"  \")))" "$LOG_DIR/rec_list.out") &&
    wot recover "$REC_REV" --dry-run >"$LOG_DIR/rec_dry.out" &&
    test_grep "would_mutate: false" "$LOG_DIR/rec_dry.out" &&
    wot recover "$REC_REV" >"$LOG_DIR/rec_apply.out" &&
    # Overview & graph DAG + consistent -r/--rev flags
    wot >"$LOG_DIR/overview.out" &&
    python3 -c "import sys; out = open(sys.argv[1]).read(); assert out.count(\"◆ main@\") <= 1, out" "$LOG_DIR/overview.out" &&
    wot graph -r "mine() | main" >"$LOG_DIR/graph_r.out" &&
    wot graph --rev "mine() | main" >"$LOG_DIR/graph_rev.out" &&
    test_cmp "$LOG_DIR/graph_r.out" "$LOG_DIR/graph_rev.out" &&
    python3 -c "import sys; lines = open(sys.argv[1]).read().splitlines(); assert lines and all(len(l) <= 80 for l in lines), lines" "$LOG_DIR/graph_r.out" &&
    # Split without copying description + -m option
    wot start -m "parent desc" >/dev/null &&
    printf "s1\n" >split_a.txt &&
    printf "s2\n" >split_b.txt &&
    wot st >/dev/null &&
    wot split split_a.txt >"$LOG_DIR/split.out" &&
    test_grep "Run: wot desc " "$LOG_DIR/split.out" &&
    # Local offline wot inspect works cleanly with human output by default, while unknown remote ws exits 5
    wot inspect >"$LOG_DIR/insp_local.out" &&
    test_grep "Workspace" "$LOG_DIR/insp_local.out" &&
    ! test_grep "^{" "$LOG_DIR/insp_local.out" &&
    test_expect_code 5 wot inspect unknown-remote-ws 2>"$LOG_DIR/insp_remote.err"
  )
'

test_expect_success PYTHON3 'Bug 6 & Bug 7 & Feature 8: partial user gitconfig fallback, approve single-target syntax & WOT_AGENT_TOKEN exit 3' '
  ISO_HOME="$TRASH_DIRECTORY/home_fb" &&
  ISO_CFG="$ISO_HOME/workstation.toml" &&
  ISO_STATE="$ISO_HOME/state" &&
  ISO_WS="$TRASH_DIRECTORY/ws_identity" &&
  LOG_DIR="$TRASH_DIRECTORY/logs3" &&
  mkdir -p "$ISO_HOME" "$ISO_STATE" "$ISO_WS" "$LOG_DIR" &&
  printf "[user]\n\tname = Git Fallback\n\temail = gitfb@example.com\n" >"$ISO_HOME/.gitconfig" &&
  cat >"$ISO_CFG" <<EOF &&
[user]
name = "Partial User"

[workstation]
local_store_dir = "$ISO_STATE/local_store"
EOF
  (
    cd "$ISO_WS" &&
    env -u GIT_CONFIG_GLOBAL HOME="$ISO_HOME" WOT_CONFIG="$ISO_CFG" WOT_STATE_DIR="$ISO_STATE" wot open --plain ws-id . >/dev/null &&
    printf "hi\n" >f.txt &&
    env -u GIT_CONFIG_GLOBAL HOME="$ISO_HOME" WOT_CONFIG="$ISO_CFG" WOT_STATE_DIR="$ISO_STATE" wot --json graph >"$LOG_DIR/id_graph.json" &&
    test_json_check "$LOG_DIR/id_graph.json" "
      len(data[\"entries\"]) >= 1
      and data[\"entries\"][0][\"by_name\"] == \"Partial User\"
      and data[\"entries\"][0][\"by_email\"] == \"gitfb@example.com\"
    " &&
    # Single-target approve syntax accepted by CLI parser & WOT_AGENT_TOKEN blocked with exit 3 before network call
    test_expect_code 3 env -u GIT_CONFIG_GLOBAL WOT_AGENT_TOKEN=tok HOME="$ISO_HOME" WOT_CONFIG="$ISO_CFG" WOT_STATE_DIR="$ISO_STATE" wot approve @ --verdict approve 2>"$LOG_DIR/app_agt.err" &&
    test_grep "WOT_AGENT_TOKEN" "$LOG_DIR/app_agt.err" &&
    test_grep "^Run: env -u WOT_AGENT_TOKEN " "$LOG_DIR/app_agt.err"
  )
'

test_expect_success 'Feature 9, Feature 7, Bug 10, Feature 10: bundle cross-repo guard, docs/installer, and live wot-git-shim' '
  REPO1_WS="$TRASH_DIRECTORY/repo_one_ws" &&
  REPO2_WS="$TRASH_DIRECTORY/repo_two_ws" &&
  LOG_DIR="$TRASH_DIRECTORY/logs4" &&
  mkdir -p "$REPO1_WS" "$REPO2_WS" "$LOG_DIR" &&
  (
    cd "$REPO1_WS" &&
    wot open --plain repo-one . >/dev/null &&
    printf "hello bundle\n" >hello.txt &&
    wot st >/dev/null &&
    wot bundle create @ -o "$TRASH_DIRECTORY/cross.wotbundle" >"$LOG_DIR/bundle_create.out" &&
    test_grep "Created bundle" "$LOG_DIR/bundle_create.out" &&
    ! test_grep "^{" "$LOG_DIR/bundle_create.out" &&
    # Live wot-git-shim reads .wot-ws/shim-state.json without WOT_REV env
    test_path_is_file ".wot-ws/shim-state.json" &&
    env -u WOT_REV wot-git-shim rev-parse HEAD >"$LOG_DIR/shim_head.out" &&
    test_grep "^[0-9a-f]{40}$" "$LOG_DIR/shim_head.out" &&
    env -u WOT_REV wot-git-shim ls-files >"$LOG_DIR/shim_ls.out" &&
    test_grep "hello.txt" "$LOG_DIR/shim_ls.out"
  ) &&
  (
    cd "$REPO2_WS" &&
    wot open --plain repo-two . >/dev/null &&
    test_must_fail wot bundle import "$TRASH_DIRECTORY/cross.wotbundle" 2>"$LOG_DIR/cross.err" &&
    test_grep "allow-unrelated" "$LOG_DIR/cross.err" &&
    wot bundle import "$TRASH_DIRECTORY/cross.wotbundle" --allow-unrelated >"$LOG_DIR/imp_ok.out" &&
    test_grep "Imported 1 change" "$LOG_DIR/imp_ok.out"
  ) &&
  sh -n "$WOT_ROOT/install.sh" &&
  ! grep -q "brew install --formula ./packaging/homebrew/wot.rb" "$WOT_ROOT/README.md" &&
  ! grep -q "brew install --formula ./packaging/homebrew/wot.rb" "$WOT_ROOT/docs/user-guide.md" &&
  wot --help >"$TRASH_DIRECTORY/help1.out" &&
  wot -h >"$TRASH_DIRECTORY/help2.out" &&
  test_cmp "$TRASH_DIRECTORY/help1.out" "$TRASH_DIRECTORY/help2.out" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/help1.out"
'

test_done
