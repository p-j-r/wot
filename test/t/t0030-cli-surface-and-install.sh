#!/usr/bin/env bash
TEST_DESCRIPTION='Categorized CLI help, wot schema, wot guide, wot admin namespace, and client-only install.sh'
. "$(dirname "$0")/test-lib.sh"

test_expect_success 'wot --help and -h show all 6 categories, admin/schema/guide, and clean Wot language' '
  wot --help >help.out 2>help.err &&
  wot -h >h.out 2>h.err &&
  test_cmp help.out h.out &&
  test_grep "Workspace & Editing" help.out &&
  test_grep "Stacks & Graph" help.out &&
  test_grep "Review, Checks & Landing" help.out &&
  test_grep "Sync, Auth & Offline" help.out &&
  test_grep "Admin / Owner Only" help.out &&
  test_grep "Setup & Diagnostics" help.out &&
  test_grep "admin" help.out &&
  test_grep "schema" help.out &&
  test_grep "guide" help.out &&
  test_assert_clean_wot_language help.out
'

test_expect_success PYTHON3 'wot schema works outside any workspace and filters by category/audience' '
  mkdir -p "$TRASH_DIRECTORY/outside_schema" &&
  (
    cd "$TRASH_DIRECTORY/outside_schema" &&
    wot schema >"$TRASH_DIRECTORY/schema_out.json" &&
    wot schema --json >"$TRASH_DIRECTORY/schema_out_flag.json" &&
    test_cmp "$TRASH_DIRECTORY/schema_out.json" "$TRASH_DIRECTORY/schema_out_flag.json" &&
    test_json_check "$TRASH_DIRECTORY/schema_out.json" "
      data[\"schema_version\"] == 1
      and data[\"tool\"] == \"wot\"
      and data[\"workspace\"][\"detected\"] is False
      and data[\"workspace\"][\"mode\"] == \"none\"
      and len(data[\"exit_codes\"]) == 6
      and data[\"hci_invariants\"][\"colocated_git_dir\"] is False
      and any(c[\"name\"] == \"st\" and c[\"safe_for_agents\"] is True for c in data[\"commands\"])
      and any(c[\"name\"] == \"admin\" and c[\"safe_for_agents\"] is False for c in data[\"commands\"])
      and any(c[\"name\"] == \"admin\" and c[\"requires_owner_session\"] is True and c[\"canonical\"] == \"wot admin\" for c in data[\"commands\"])
      and any(c[\"name\"] == \"purge\" and c[\"requires_owner_session\"] is True and c[\"canonical\"] == \"wot admin purge\" for c in data[\"legacy_admin_aliases\"])
      and any(c[\"name\"] == \"schema\" for c in data[\"commands\"])
      and any(c[\"name\"] == \"guide\" for c in data[\"commands\"])
    " &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/schema_out.json" &&

    wot schema --category admin-owner >"$TRASH_DIRECTORY/schema_admin.json" &&
    test_json_check "$TRASH_DIRECTORY/schema_admin.json" "
      len(data[\"commands\"]) >= 1
      and len(data[\"legacy_admin_aliases\"]) == 7
      and all(c[\"category\"] == \"admin-owner\" for c in data[\"commands\"])
    " &&

    wot schema --audience agent-safe >"$TRASH_DIRECTORY/schema_agent.json" &&
    test_json_check "$TRASH_DIRECTORY/schema_agent.json" "
      len(data[\"commands\"]) >= 20
      and all(c[\"safe_for_agents\"] is True for c in data[\"commands\"])
      and not any(c[\"name\"] in {\"admin\", \"approve\", \"purge\", \"machine\", \"user\", \"flaky\", \"release\", \"git\", \"token\"} for c in data[\"commands\"])
    "
  )
'

test_expect_success PYTHON3 'wot schema and wot guide inside a --plain workspace report plain mode cleanly' '
  wot open --plain demo-schema "$TRASH_DIRECTORY/work/ws-schema" &&
  (
    cd "$TRASH_DIRECTORY/work/ws-schema" &&
    wot schema >"$TRASH_DIRECTORY/schema_plain.json" &&
    test_json_check "$TRASH_DIRECTORY/schema_plain.json" "
      data[\"workspace\"][\"detected\"] is True
      and data[\"workspace\"][\"mode\"] == \"plain\"
      and data[\"workspace\"][\"repo_id\"] == \"demo-schema\"
    " &&
    wot guide >"$TRASH_DIRECTORY/guide.txt" &&
    test_grep "demo-schema" "$TRASH_DIRECTORY/guide.txt" &&
    test_grep "wot schema" "$TRASH_DIRECTORY/guide.txt" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/guide.txt" &&
    wot guide --topic agent --json >"$TRASH_DIRECTORY/guide_agent.json" &&
    test_json_check "$TRASH_DIRECTORY/guide_agent.json" "
      data[\"topic\"] == \"agent\"
      and data[\"workspace\"][\"mode\"] == \"plain\"
      and isinstance(data[\"safe_commands\"], list)
      and isinstance(data[\"restricted_commands\"], list)
      and \"admin\" in data[\"restricted_commands\"]
    " &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/guide_agent.json" &&
    wot guide --topic from-git --json >"$TRASH_DIRECTORY/guide_from_git.json" &&
    test_json_check "$TRASH_DIRECTORY/guide_from_git.json" "
      data[\"topic\"] == \"from-git\"
      and len(data[\"sections\"]) == 1
      and data[\"sections\"][0][\"id\"] == \"from-git\"
    " &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/guide_from_git.json" &&
    wot guide --topic recipes --json >"$TRASH_DIRECTORY/guide_recipes.json" &&
    test_json_check "$TRASH_DIRECTORY/guide_recipes.json" "
      data[\"topic\"] == \"recipes\"
      and len(data[\"sections\"]) == 1
      and data[\"sections\"][0][\"id\"] == \"recipes\"
    " &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/guide_recipes.json"
  )
'

test_expect_success 'wot admin subcommands expose help and enforce WOT_AGENT_TOKEN exit 3 identically to aliases' '
  wot admin --help >admin_help.out &&
  test_grep "machine" admin_help.out &&
  test_grep "user" admin_help.out &&
  test_grep "purge" admin_help.out &&
  test_grep "flaky" admin_help.out &&
  test_grep "release" admin_help.out &&
  test_grep "git" admin_help.out &&
  wot admin machine --help >machine_help.out &&
  test_grep "pair" machine_help.out &&

  ZERO_OID="blake3:0000000000000000000000000000000000000000000000000000000000000000" &&
  test_expect_code 3 env WOT_AGENT_TOKEN=agent-session-tok wot admin purge demo "$ZERO_OID" 2>admin_agt.err &&
  test_grep "WOT_AGENT_TOKEN" admin_agt.err &&
  test_grep "^Run: " admin_agt.err &&
  test_assert_clean_wot_language admin_agt.err &&

  test_expect_code 3 env WOT_AGENT_TOKEN=agent-session-tok wot purge demo "$ZERO_OID" 2>alias_agt.err &&
  test_grep "WOT_AGENT_TOKEN" alias_agt.err &&
  test_grep "^Run: " alias_agt.err &&

  test_expect_code 3 env WOT_AGENT_TOKEN=agent-session-tok wot auth logout 2>logout_agt.err &&
  test_grep "WOT_AGENT_TOKEN" logout_agt.err &&
  test_grep "^Run: " logout_agt.err &&

  test_expect_code 3 env WOT_AGENT_TOKEN=agent-session-tok wot --json auth logout >logout_agt_json.out 2>logout_agt_json.err &&
  test_must_be_empty logout_agt_json.out &&
  test_json_check logout_agt_json.err "
    data[\"ok\"] is False
    and data[\"exit_code\"] == 3
    and data[\"error_name\"] == \"user_session_required\"
    and \"next_cmd\" in data
  "
'

test_expect_success 'install.sh --from-archive installs client binaries, completions, and manpages with sha256 verification' '
  STAGE_ROOT="$TRASH_DIRECTORY/pkg/wot-client-0.1.0-test" &&
  mkdir -p "$STAGE_ROOT/bin" "$STAGE_ROOT/completions" "$STAGE_ROOT/man/man1" &&
  cp "$WOT_BIN_DIR/wot" "$STAGE_ROOT/bin/wot" &&
  cp "$WOT_BIN_DIR/wot-git-shim" "$STAGE_ROOT/bin/wot-git-shim" &&
  chmod +x "$STAGE_ROOT/bin/wot" "$STAGE_ROOT/bin/wot-git-shim" &&
  "$STAGE_ROOT/bin/wot" completions bash >"$STAGE_ROOT/completions/wot.bash" &&
  "$STAGE_ROOT/bin/wot" completions zsh >"$STAGE_ROOT/completions/_wot" &&
  "$STAGE_ROOT/bin/wot" completions fish >"$STAGE_ROOT/completions/wot.fish" &&
  "$STAGE_ROOT/bin/wot" manpages --out "$STAGE_ROOT/man/man1" &&

  ARCHIVE="$TRASH_DIRECTORY/wot-client-0.1.0-test.tar.gz" &&
  tar -C "$TRASH_DIRECTORY/pkg" -czf "$ARCHIVE" wot-client-0.1.0-test &&
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$TRASH_DIRECTORY" && sha256sum "$(basename "$ARCHIVE")" >"$(basename "$ARCHIVE").sha256")
  else
    (cd "$TRASH_DIRECTORY" && shasum -a 256 "$(basename "$ARCHIVE")" >"$(basename "$ARCHIVE").sha256")
  fi &&

  PREFIX_DIR="$TRASH_DIRECTORY/prefix" &&
  sh "$WOT_ROOT/install.sh" --from-archive "$ARCHIVE" --prefix "$PREFIX_DIR" >install.out &&
  test_grep "Verified SHA-256 checksum" install.out &&
  test_path_is_file "$PREFIX_DIR/bin/wot" &&
  test_path_is_file "$PREFIX_DIR/bin/wot-git-shim" &&
  test_path_is_file "$PREFIX_DIR/share/bash-completion/completions/wot" &&
  test_path_is_file "$PREFIX_DIR/share/zsh/site-functions/_wot" &&
  test_path_is_file "$PREFIX_DIR/share/fish/vendor_completions.d/wot.fish" &&
  test_path_is_file "$PREFIX_DIR/share/man/man1/wot.1" &&
  "$PREFIX_DIR/bin/wot" --version >inst_ver.out &&
  test_grep "^wot " inst_ver.out &&
  "$PREFIX_DIR/bin/wot-git-shim" --version >inst_shim.out &&
  test_grep "wot-git-shim" inst_shim.out
'

test_done
