#!/usr/bin/env bash
# Black-box TAP tests for wot-git-shim differential compatibility, mutating-verb refusal,
# and $TMPDIR real-git passthrough with GIT_* stripping and O_NOFOLLOW symlink checks.

test_description='wot-git-shim read-only differential compatibility, mutating refusals, and $TMPDIR security'

. "$(dirname "$0")/test-lib.sh"

GIT_REF="$TRASH_DIRECTORY/git_ref"
WOT_WS="$TRASH_DIRECTORY/wot_ws"

test_expect_success GIT 'setup matching git reference repository and Wot workspace' '
  mkdir -p "$GIT_REF/src" "$GIT_REF/bin" "$WOT_WS/.wot-ws" "$WOT_WS/src" "$WOT_WS/bin" &&
  cat >"$WOT_WS/.wot-ws/workspace.toml" <<EOF &&
ws_id = "ws-shim-compat"
repo_id = "shimrepo"
mode = "plain"
EOF
  printf "hello shim\n" >"$GIT_REF/README.md" &&
  printf "pub fn f() {}\n" >"$GIT_REF/src/lib.rs" &&
  printf "#!/bin/sh\necho ok\n" >"$GIT_REF/bin/tool.sh" &&
  chmod +x "$GIT_REF/bin/tool.sh" &&
  cp "$GIT_REF/README.md" "$WOT_WS/README.md" &&
  cp "$GIT_REF/src/lib.rs" "$WOT_WS/src/lib.rs" &&
  cp "$GIT_REF/bin/tool.sh" "$WOT_WS/bin/tool.sh" &&

  (
    cd "$GIT_REF" &&
    git_clean init -q . &&
    git_clean add -A &&
    GIT_AUTHOR_DATE="1700000100 +0000" GIT_COMMITTER_DATE="1700000100 +0000" \
      git_clean commit -q -m "initial shim fixture"
  ) &&
  HEAD_SHA="$(git_clean -C "$GIT_REF" rev-parse HEAD)" &&
  printf "%s\n" "$HEAD_SHA" >"$TRASH_DIRECTORY/head_sha"
'

test_expect_success GIT 'differential comparison between wot-git-shim and real git on read-only commands' '
  HEAD_SHA="$(cat "$TRASH_DIRECTORY/head_sha")" &&
  export WOT_WORKSPACE="$WOT_WS" &&
  export WOT_REV="$HEAD_SHA" &&
  export WOT_BRANCH="main" &&
  export WOT_DESC="initial shim fixture" &&
  export WOT_AUTHOR_NAME="Alice Author" &&
  export WOT_AUTHOR_EMAIL="alice@example.com" &&

  # 1. --version matches git version pattern and identifies shim
  wot-git-shim --version >"$TRASH_DIRECTORY/shim_ver.txt" &&
  git_clean --version >"$TRASH_DIRECTORY/git_ver.txt" &&
  test_grep "^git version [0-9]+\\.[0-9]+" "$TRASH_DIRECTORY/shim_ver.txt" &&
  test_grep "^git version [0-9]+\\.[0-9]+" "$TRASH_DIRECTORY/git_ver.txt" &&
  test_grep "wot-git-shim" "$TRASH_DIRECTORY/shim_ver.txt" &&

  # 2. rev-parse HEAD / --short / --abbrev-ref / --is-inside-work-tree / --show-toplevel
  (cd "$GIT_REF" && git_clean rev-parse HEAD) >"$TRASH_DIRECTORY/git_head" &&
  (cd "$WOT_WS" && wot-git-shim rev-parse HEAD) >"$TRASH_DIRECTORY/shim_head" &&
  test_cmp "$TRASH_DIRECTORY/git_head" "$TRASH_DIRECTORY/shim_head" &&

  (cd "$GIT_REF" && git_clean -c core.abbrev=12 rev-parse --short HEAD) >"$TRASH_DIRECTORY/git_short" &&
  (cd "$WOT_WS" && wot-git-shim rev-parse --short HEAD) >"$TRASH_DIRECTORY/shim_short" &&
  test_cmp "$TRASH_DIRECTORY/git_short" "$TRASH_DIRECTORY/shim_short" &&

  (cd "$GIT_REF" && git_clean rev-parse --abbrev-ref HEAD) >"$TRASH_DIRECTORY/git_branch" &&
  (cd "$WOT_WS" && wot-git-shim rev-parse --abbrev-ref HEAD) >"$TRASH_DIRECTORY/shim_branch" &&
  test_cmp "$TRASH_DIRECTORY/git_branch" "$TRASH_DIRECTORY/shim_branch" &&

  (cd "$GIT_REF" && git_clean rev-parse --is-inside-work-tree) >"$TRASH_DIRECTORY/git_inside" &&
  (cd "$WOT_WS" && wot-git-shim rev-parse --is-inside-work-tree) >"$TRASH_DIRECTORY/shim_inside" &&
  test_cmp "$TRASH_DIRECTORY/git_inside" "$TRASH_DIRECTORY/shim_inside" &&

  GIT_TOP="$(cd "$GIT_REF" && git_clean rev-parse --show-toplevel)" &&
  SHIM_TOP="$(cd "$WOT_WS" && wot-git-shim rev-parse --show-toplevel)" &&
  [ "$(cd "$GIT_TOP" && pwd -P)" = "$(cd "$GIT_REF" && pwd -P)" ] &&
  [ "$(cd "$SHIM_TOP" && pwd -P)" = "$(cd "$WOT_WS" && pwd -P)" ] &&

  # 3. Clean status --porcelain, log, show, describe --always, ls-files, ls-files -z, diff --name-only, diff --quiet
  (cd "$GIT_REF" && git_clean status --porcelain) >"$TRASH_DIRECTORY/git_st_clean" &&
  (cd "$WOT_WS" && wot-git-shim status --porcelain) >"$TRASH_DIRECTORY/shim_st_clean" &&
  test_cmp "$TRASH_DIRECTORY/git_st_clean" "$TRASH_DIRECTORY/shim_st_clean" &&

  (cd "$GIT_REF" && git_clean log -n 1 --format="%H %s") >"$TRASH_DIRECTORY/git_log" &&
  (cd "$WOT_WS" && wot-git-shim log -n 1 --format="%H %s") >"$TRASH_DIRECTORY/shim_log" &&
  test_cmp "$TRASH_DIRECTORY/git_log" "$TRASH_DIRECTORY/shim_log" &&

  (cd "$GIT_REF" && git_clean show -s --format=%an) >"$TRASH_DIRECTORY/git_show" &&
  (cd "$WOT_WS" && wot-git-shim show -s --format=%an) >"$TRASH_DIRECTORY/shim_show" &&
  test_cmp "$TRASH_DIRECTORY/git_show" "$TRASH_DIRECTORY/shim_show" &&

  (cd "$GIT_REF" && git_clean -c core.abbrev=12 describe --always) >"$TRASH_DIRECTORY/git_desc" &&
  (cd "$WOT_WS" && wot-git-shim describe --always) >"$TRASH_DIRECTORY/shim_desc" &&
  test_cmp "$TRASH_DIRECTORY/git_desc" "$TRASH_DIRECTORY/shim_desc" &&

  (cd "$GIT_REF" && git_clean ls-files) >"$TRASH_DIRECTORY/git_ls" &&
  (cd "$WOT_WS" && wot-git-shim ls-files) >"$TRASH_DIRECTORY/shim_ls" &&
  test_cmp "$TRASH_DIRECTORY/git_ls" "$TRASH_DIRECTORY/shim_ls" &&

  (cd "$GIT_REF" && git_clean ls-files -z) >"$TRASH_DIRECTORY/git_lsz" &&
  (cd "$WOT_WS" && wot-git-shim ls-files -z) >"$TRASH_DIRECTORY/shim_lsz" &&
  cmp "$TRASH_DIRECTORY/git_lsz" "$TRASH_DIRECTORY/shim_lsz" &&

  (cd "$GIT_REF" && git_clean diff --name-only) >"$TRASH_DIRECTORY/git_diff_clean" &&
  (cd "$WOT_WS" && wot-git-shim diff --name-only) >"$TRASH_DIRECTORY/shim_diff_clean" &&
  test_cmp "$TRASH_DIRECTORY/git_diff_clean" "$TRASH_DIRECTORY/shim_diff_clean" &&
  (cd "$GIT_REF" && git_clean diff --quiet) &&
  (cd "$WOT_WS" && wot-git-shim diff --quiet) &&

  # 4. Dirty state & tagged describe --always
  (
    cd "$GIT_REF" &&
    git_clean tag -a v0.1.0 -m "tag v0.1.0" &&
    printf "dirty edit\n" >>README.md
  ) &&
  PORCELAIN="$(cd "$GIT_REF" && git_clean status --porcelain)" &&
  export WOT_GIT_STATUS_PORCELAIN="$PORCELAIN" &&
  export WOT_TAG="v0.1.0" &&

  (cd "$GIT_REF" && git_clean describe --always) >"$TRASH_DIRECTORY/git_desc_tag" &&
  (cd "$WOT_WS" && wot-git-shim describe --always) >"$TRASH_DIRECTORY/shim_desc_tag" &&
  test_cmp "$TRASH_DIRECTORY/git_desc_tag" "$TRASH_DIRECTORY/shim_desc_tag" &&

  (cd "$GIT_REF" && git_clean status --porcelain) >"$TRASH_DIRECTORY/git_st_dirty" &&
  (cd "$WOT_WS" && wot-git-shim status --porcelain) >"$TRASH_DIRECTORY/shim_st_dirty" &&
  test_cmp "$TRASH_DIRECTORY/git_st_dirty" "$TRASH_DIRECTORY/shim_st_dirty" &&

  (cd "$GIT_REF" && git_clean diff --name-only) >"$TRASH_DIRECTORY/git_diff_dirty" &&
  (cd "$WOT_WS" && wot-git-shim diff --name-only) >"$TRASH_DIRECTORY/shim_diff_dirty" &&
  test_cmp "$TRASH_DIRECTORY/git_diff_dirty" "$TRASH_DIRECTORY/shim_diff_dirty" &&

  (cd "$GIT_REF" && test_expect_code 1 git_clean diff --quiet) &&
  (cd "$WOT_WS" && test_expect_code 1 wot-git-shim diff --quiet) &&
  unset WOT_GIT_STATUS_PORCELAIN WOT_TAG
'

test_expect_success 'all 26 mutating git verbs and diff --output exit 1 with plain-English Wot instructions' '
  for verb in \
    commit push pull fetch merge rebase checkout switch reset revert cherry-pick \
    add rm mv stash tag init clone am apply clean gc prune remote config branch; do
    (
      cd "$WOT_WS" &&
      test_expect_code 1 wot-git-shim "$verb" 2>"$TRASH_DIRECTORY/mut_${verb}.err"
    ) &&
    test_grep "disabled" "$TRASH_DIRECTORY/mut_${verb}.err" &&
    test_grep "wot" "$TRASH_DIRECTORY/mut_${verb}.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/mut_${verb}.err"
  done &&
  (
    cd "$WOT_WS" &&
    test_expect_code 1 wot-git-shim diff --output="$TRASH_DIRECTORY/should_not_write" 2>"$TRASH_DIRECTORY/mut_diff_out.err"
  ) &&
  test_path_is_missing "$TRASH_DIRECTORY/should_not_write" &&
  test_grep "wot diff" "$TRASH_DIRECTORY/mut_diff_out.err"
'

test_expect_success GIT 'TMPDIR real-git passthrough strips GIT_*, injects hardened flags, enforces O_NOFOLLOW, and rejects outside TMPDIR' '
  unset WOT_WORKSPACE WOT_WS_ID WOT_REV WOT_BRANCH WOT_DESC WOT_TAG WOT_GIT_STATUS_PORCELAIN WOT_GIT_DIFF || true &&
  REAL_IN_TMP="$TMPDIR/real_git_repo" &&
  mkdir -p "$REAL_IN_TMP" &&

  # Initialize and query a real git repo in $TMPDIR with poisoned GIT_* env vars.
  (
    cd "$REAL_IN_TMP" &&
    env \
      WOT_REAL_GIT_BIN="$REAL_GIT" \
      GIT_DIR=/nonexistent/evil.git \
      GIT_WORK_TREE=/etc \
      GIT_COMMON_DIR=/nonexistent/common \
      GIT_INDEX_FILE=/nonexistent/index \
      GIT_OBJECT_DIRECTORY=/nonexistent/objects \
      GIT_CONFIG_PARAMETERS="core.fsmonitor=evil" \
      GIT_CONFIG_COUNT=1 \
      GIT_CONFIG_KEY_0=core.hooksPath \
      GIT_CONFIG_VALUE_0=/evil/hooks \
      wot-git-shim init -q
  ) &&
  test_path_is_dir "$REAL_IN_TMP/.git" &&
  printf "hi\n" >"$REAL_IN_TMP/hello.txt" &&

  env \
    WOT_REAL_GIT_BIN="$REAL_GIT" \
    GIT_DIR=/nonexistent/evil.git \
    GIT_WORK_TREE=/etc \
    GIT_CONFIG_PARAMETERS="protocol.ext.allow=always" \
    wot-git-shim -C "$REAL_IN_TMP" status --porcelain >"$TRASH_DIRECTORY/tmp_status.txt" &&
  test_grep "hello\\.txt" "$TRASH_DIRECTORY/tmp_status.txt" &&

  # Probe script verifies every GIT_* var is stripped and hardened -c flags are passed.
  PROBE="$TRASH_DIRECTORY/probe-git.sh" &&
  cat >"$PROBE" <<\EOF &&
#!/bin/sh
echo "ARGS:$*"
if env | grep -q "^GIT_"; then
  echo "LEAKED_GIT_ENV"
  env | grep "^GIT_"
  exit 9
fi
echo "NO_GIT_ENV"
EOF
  chmod +x "$PROBE" &&
  env \
    WOT_REAL_GIT_BIN="$PROBE" \
    GIT_DIR=/evil \
    GIT_WORK_TREE=/evil \
    GIT_CONFIG_PARAMETERS="evil" \
    GIT_INDEX_FILE=/evil \
    wot-git-shim -C "$REAL_IN_TMP" status >"$TRASH_DIRECTORY/probe.out" &&
  test_grep "^NO_GIT_ENV$" "$TRASH_DIRECTORY/probe.out" &&
  test_grep "core\\.fsmonitor=false" "$TRASH_DIRECTORY/probe.out" &&
  test_grep "core\\.hooksPath=/dev/null" "$TRASH_DIRECTORY/probe.out" &&
  test_grep "protocol\\.ext\\.allow=never" "$TRASH_DIRECTORY/probe.out" &&

  # O_NOFOLLOW symlink refusal (-C, --git-dir, --work-tree) & .. escape refusal
  ln -s /etc "$TMPDIR/escape_link" &&
  test_expect_code 1 wot-git-shim -C "$TMPDIR/escape_link" status 2>"$TRASH_DIRECTORY/sym1.err" &&
  test_grep "symlink" "$TRASH_DIRECTORY/sym1.err" &&

  ln -s "$REAL_IN_TMP" "$TMPDIR/inner_link" &&
  test_expect_code 1 wot-git-shim -C "$TMPDIR/inner_link" status 2>"$TRASH_DIRECTORY/sym2.err" &&
  test_grep "symlink" "$TRASH_DIRECTORY/sym2.err" &&

  ln -s "$REAL_IN_TMP/.git" "$TMPDIR/gd_link" &&
  (
    cd "$REAL_IN_TMP" &&
    test_expect_code 1 wot-git-shim --git-dir "$TMPDIR/gd_link" status 2>"$TRASH_DIRECTORY/sym3.err"
  ) &&
  test_grep "symlink" "$TRASH_DIRECTORY/sym3.err" &&

  ln -s "$REAL_IN_TMP" "$TMPDIR/wt_link" &&
  (
    cd "$REAL_IN_TMP" &&
    test_expect_code 1 wot-git-shim --work-tree "$TMPDIR/wt_link" status 2>"$TRASH_DIRECTORY/sym4.err"
  ) &&
  test_grep "symlink" "$TRASH_DIRECTORY/sym4.err" &&

  (
    cd "$REAL_IN_TMP" &&
    test_expect_code 1 wot-git-shim -C "../../../.." status 2>"$TRASH_DIRECTORY/dotdot.err"
  ) &&
  test_grep "outside" "$TRASH_DIRECTORY/dotdot.err" &&

  # Real git repo OUTSIDE $TMPDIR (TRASH_DIRECTORY/outside_git is outside TRASH_DIRECTORY/tmp) must be refused
  OUTSIDE_REPO="$TRASH_DIRECTORY/outside_git" &&
  mkdir -p "$OUTSIDE_REPO" &&
  git_clean -C "$OUTSIDE_REPO" init -q . &&
  test_expect_code 1 wot-git-shim -C "$OUTSIDE_REPO" status 2>"$TRASH_DIRECTORY/outside.err" &&
  test_grep "outside [\\\$]TMPDIR" "$TRASH_DIRECTORY/outside.err"
'

test_done
