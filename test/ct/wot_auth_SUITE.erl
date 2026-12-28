%%%-------------------------------------------------------------------
%%% @doc Wave 5 Common Test suite: §24.2 Principals, Delegation,
%%% Hardware SSHSIG (`sk-ssh-ed25519`), Attribution, Bundles, Git Export
%%% SHA-1 Immutability, and Fail-Closed `wot_audit`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_auth_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    suite/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2
]).

-export([
    t_delegation_narrowing_and_transitive_revocation/1,
    t_attribution_mismatch_on_sync_push/1,
    t_owner_actions_refused_for_agent_and_tokens_file/1,
    t_user_set_login_key_revokes_old_and_child_sessions/1,
    t_sk_ed25519_hardware_key_flags_and_freshness/1,
    t_init_brain_one_user_and_non_brain_owner_machine_pair/1,
    t_moved_and_landed_keep_author_by_while_ref_log_records_mover/1,
    t_bundle_imported_from_verified_and_unverified/1,
    t_editing_user_email_preserves_git_export_sha1/1,
    t_fail_closed_audit_dir_refuses_mutations/1,
    t_fail_closed_authz_and_security_guards/1,
    t_phase0_hardening_and_channel_guards/1,
    t_day1_web_auth_and_events_bridge/1,
    t_forge_agent_grants_and_escalation_guards/1,
    t_webauthn_gateway_passkey_stepup_and_revocation/1,
    t_git_mirror_roots_allowlist_and_live_export/1,
    t_sshsig_sha512_multi_dir_approve_and_mtls_web_gateway/1
]).

suite() ->
    [{timetrap, {minutes, 2}}].

all() ->
    [
        t_delegation_narrowing_and_transitive_revocation,
        t_attribution_mismatch_on_sync_push,
        t_owner_actions_refused_for_agent_and_tokens_file,
        t_user_set_login_key_revokes_old_and_child_sessions,
        t_sk_ed25519_hardware_key_flags_and_freshness,
        t_init_brain_one_user_and_non_brain_owner_machine_pair,
        t_moved_and_landed_keep_author_by_while_ref_log_records_mover,
        t_bundle_imported_from_verified_and_unverified,
        t_editing_user_email_preserves_git_export_sha1,
        t_fail_closed_audit_dir_refuses_mutations,
        t_fail_closed_authz_and_security_guards,
        t_phase0_hardening_and_channel_guards,
        t_day1_web_auth_and_events_bridge,
        t_forge_agent_grants_and_escalation_guards,
        t_webauthn_gateway_passkey_stepup_and_revocation,
        t_git_mirror_roots_allowlist_and_live_export,
        t_sshsig_sha512_multi_dir_approve_and_mtls_web_gateway
    ].

init_per_suite(Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    Config.

end_per_suite(_Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    ok.

init_per_testcase(t_git_mirror_roots_allowlist_and_live_export, Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    TcDir = filename:join(PrivDir, "t_git_mirror_roots_allowlist_and_live_export"),
    DataDir = filename:join(TcDir, "data"),
    AuditDir = filename:join(TcDir, "audit"),
    TokensPath = filename:join(TcDir, "tokens"),
    MirrorRoot = filename:join(TcDir, "mirrors"),
    ok = filelib:ensure_dir(filename:join(MirrorRoot, ".keep")),
    WotdToml = iolist_to_binary(io_lib:format(
        "[server]\ndata_dir = '~s'\naudit_dir = '~s'\ntokens_file = '~s'\n\n"
        "[git_bridge]\nmirror_roots = ['~s']\n",
        [DataDir, AuditDir, TokensPath, MirrorRoot]
    )),
    Env = wot_ct_helpers:start_isolated_env(TcDir, #{
        group_commit_window_ms => 0,
        wotd_toml => WotdToml
    }),
    [{env, Env}, {tc_dir, TcDir}, {mirror_root, MirrorRoot} | Config];
init_per_testcase(t_bundle_imported_from_verified_and_unverified, Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    TcDir = filename:join(PrivDir, "t_bundle_imported_from_verified_and_unverified"),
    {ForeignPub32, ForeignPriv32} = wot_ct_helpers:gen_ed25519_keypair(),
    Env = wot_ct_helpers:start_isolated_env(TcDir, #{
        group_commit_window_ms => 0,
        trusted_bundle_brains => [{<<"trusted-brain-1">>, ForeignPub32}]
    }),
    [{env, Env}, {tc_dir, TcDir}, {foreign_key, {ForeignPub32, ForeignPriv32}} | Config];
init_per_testcase(TC, Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    TcDir = filename:join(PrivDir, atom_to_list(TC)),
    Env = wot_ct_helpers:start_isolated_env(TcDir, #{
        group_commit_window_ms => 0
    }),
    [{env, Env}, {tc_dir, TcDir} | Config].

end_per_testcase(_TC, Config) ->
    Env = proplists:get_value(env, Config),
    %% Restore audit_dir permissions before teardown if altered
    AuditDir = maps:get(audit_dir, Env),
    _ = file:change_mode(AuditDir, 8#0755),
    wot_ct_helpers:stop_isolated_env(Env),
    ok.

%%--------------------------------------------------------------------
%% 1. Delegation narrowing + transitive parent revocation
%%--------------------------------------------------------------------

t_delegation_narrowing_and_transitive_revocation(_Config) ->
    {Pub, Priv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(Pub)),
    {ok, ParentTok, _, _} = wot_ct_helpers:login_user_ed25519(<<"alice">>, Pub, Priv),

    %% Parent -> Child restricted to [<<"repo_a">>, <<"repo_b">>], ro => [<<"pub/">>], rw => [<<"pub/work/">>]
    {ok, #{<<"session_token">> := ChildTok}} = wot_auth:session_delegate(ParentTok, #{
        repos => [<<"repo_a">>, <<"repo_b">>],
        ro => [<<"pub/">>],
        rw => [<<"pub/work/">>],
        ops => [<<"read">>, <<"commit">>, <<"search">>]
    }, 600),

    %% Attempt widening from Child: wider repos, wider rw, or allow_owners_approval=true MUST fail
    ?assertEqual({error, grant_denied}, wot_auth:session_delegate(ChildTok, #{
        repos => [<<"repo_a">>, <<"repo_secret">>],
        ro => [<<"pub/">>],
        rw => [<<"pub/work/">>]
    }, 300)),
    ?assertEqual({error, grant_denied}, wot_auth:session_delegate(ChildTok, #{
        repos => [<<"repo_a">>],
        ro => [<<>>],
        rw => [<<>>]
    }, 300)),
    ?assertEqual({error, grant_denied}, wot_auth:session_delegate(ChildTok, #{
        repos => [<<"repo_a">>],
        ro => [<<"pub/">>],
        rw => [<<"pub/work/">>],
        allow_owners_approval => true
    }, 300)),

    %% Valid grandchild narrowing to [<<"repo_a">>] read-only
    {ok, #{<<"session_token">> := GrandChildTok}} = wot_auth:session_delegate(ChildTok, #{
        repos => [<<"repo_a">>],
        profile => read_only,
        ro => [<<"pub/">>],
        rw => []
    }, 300),

    {ok, _} = wot_auth:authenticate_token(ChildTok),
    {ok, _} = wot_auth:authenticate_token(GrandChildTok),

    %% Grandchild denied accessing repo_b
    {error, grant_denied} = wot_api_srv:dispatch(GrandChildTok, <<"list">>, #{
        <<"repo">> => <<"repo_b">>, <<"dir">> => <<>>, <<"at">> => <<"main@tip">>
    }, <<>>),

    %% Revoking ParentTok transitively kills ChildTok and GrandChildTok immediately on next call!
    ok = wot_auth:revoke_session(ParentTok),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(ParentTok)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(ChildTok)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(GrandChildTok)),
    ?assertEqual({error, unauthenticated}, wot_api_srv:dispatch(ChildTok, <<"list">>, #{
        <<"repo">> => <<"repo_a">>, <<"dir">> => <<>>, <<"at">> => <<"main@tip">>
    }, <<>>)),
    ?assertEqual({error, unauthenticated}, wot_api_srv:dispatch(GrandChildTok, <<"list">>, #{
        <<"repo">> => <<"repo_a">>, <<"dir">> => <<>>, <<"at">> => <<"main@tip">>
    }, <<>>)),
    ok.

%%--------------------------------------------------------------------
%% 2. `attribution_mismatch` on `sync_push` when `by` mismatches & no pred
%%--------------------------------------------------------------------

t_attribution_mismatch_on_sync_push(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    Repo = <<"attr_repo">>,
    CidStr = wot_ct_helpers:uuid_v4_str(),
    CidClean = binary:replace(CidStr, <<"-">>, <<>>, [global]),
    CidBytes = binary:decode_hex(CidClean),

    %% Forge a RevisionObject whose `by` claims <<"alice">> with NO trusted predecessor on the brain
    BlobCbor = wot_ct_helpers:encode_blob_inline_cbor(<<"forged content\n">>),
    BlobId = wot_ct_helpers:blake3_id(BlobCbor),
    TreeCbor = wot_ct_helpers:encode_tree_cbor([{<<"f.txt">>, 1, BlobId, 15}]),
    TreeId = wot_ct_helpers:blake3_id(TreeCbor),
    ForgedRevCbor = wot_ct_helpers:encode_revision_cbor(#{
        tree_id => TreeId,
        change_id => CidBytes,
        user_id => <<"alice">>,
        user_name => <<"alice">>,
        user_email => <<"alice@wot.local">>,
        description => <<"forged attribution">>
    }),
    ForgedRevId = wot_ct_helpers:blake3_id(ForgedRevCbor),
    Pack1 = encode_wotsync_pack([BlobCbor, TreeCbor, ForgedRevCbor]),

    {error, #{<<"code">> := <<"attribution_mismatch">>}} = wot_api_srv:dispatch(
        BobCtx,
        <<"sync_push">>,
        #{
            <<"repo">> => Repo,
            <<"changes">> => [#{<<"change_id">> => CidStr, <<"head_rev">> => ForgedRevId}]
        },
        Pack1
    ),

    %% Even if bob embeds a synthetic alice predecessor inside the pack (NOT persisted on brain), still rejected!
    FakePredRevCbor = wot_ct_helpers:encode_revision_cbor(#{
        tree_id => TreeId,
        change_id => CidBytes,
        user_id => <<"alice">>,
        user_name => <<"alice">>,
        user_email => <<"alice@wot.local">>,
        description => <<"unpersisted pred">>
    }),
    FakePredId = wot_ct_helpers:blake3_id(FakePredRevCbor),
    ForgedWithPredCbor = wot_ct_helpers:encode_revision_cbor(#{
        tree_id => TreeId,
        change_id => CidBytes,
        user_id => <<"alice">>,
        user_name => <<"alice">>,
        user_email => <<"alice@wot.local">>,
        predecessors => [FakePredId],
        description => <<"forged with fake pred">>
    }),
    ForgedWithPredId = wot_ct_helpers:blake3_id(ForgedWithPredCbor),
    Pack2 = encode_wotsync_pack([BlobCbor, TreeCbor, FakePredRevCbor, ForgedWithPredCbor]),

    {error, #{<<"code">> := <<"attribution_mismatch">>}} = wot_api_srv:dispatch(
        BobCtx,
        <<"sync_push">>,
        #{
            <<"repo">> => Repo,
            <<"changes">> => [#{<<"change_id">> => CidStr, <<"head_rev">> => ForgedWithPredId}]
        },
        Pack2
    ),
    ok.

%%--------------------------------------------------------------------
%% 3. Owner actions refused from agent session AND `tokens_file` token
%%--------------------------------------------------------------------

t_owner_actions_refused_for_agent_and_tokens_file(Config) ->
    Env = proplists:get_value(env, Config),
    TokensPath = maps:get(tokens_file, Env),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Seed an open change to target `approve` and `release_cherry_pick`
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, <<"own_repo">>, undefined, undefined, <<"a.txt">>, <<"v1\n">>, <<"test">>),

    %% 1. Full delegated agent session from brain owner `alice`
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),

    %% 2. `tokens_file` static token mapped to brain owner `alice` (unix-only, acts as agent session!)
    RawFileTok = <<"wot_tok_static_test_secret_12345">>,
    FileTokShaHex = string:lowercase(binary:encode_hex(crypto:hash(sha256, RawFileTok))),
    ok = file:write_file(TokensPath, <<"ci-tok-1:", FileTokShaHex/binary, ":alice\n">>),
    ok = wot_auth:reload_tokens_file(TokensPath),
    %% Over TLS (`authenticate_token/1`), static `tokens_file` entries MUST be rejected!
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(RawFileTok)),
    %% Over local Unix socket (`authenticate_unix_token/1`), `tokens_file` authenticates as `agent_session`!
    {ok, TokensFileCtx} = wot_auth:authenticate_unix_token(RawFileTok),
    ?assertEqual(agent_session, maps:get(principal_kind, TokensFileCtx)),

    {MachPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    MachOpenSsh = wot_ct_helpers:openssh_ed25519_pubkey(MachPub),
    {BobPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    BobOpenSsh = wot_ct_helpers:openssh_ed25519_pubkey(BobPub),

    OwnerCalls = [
        {<<"approve">>, #{<<"repo">> => <<"own_repo">>, <<"change_id">> => Cid, <<"revision_id">> => Rev, <<"verdict">> => <<"approve">>}},
        {<<"user_add">>, #{<<"user_id">> => <<"bob">>, <<"display_name">> => <<"Bob">>, <<"email">> => <<"bob@wot.local">>, <<"login_key">> => BobOpenSsh}},
        {<<"user_set_login_key">>, #{<<"user_id">> => <<"alice">>, <<"login_key">> => BobOpenSsh}},
        {<<"user_disable">>, #{<<"user_id">> => <<"bob">>}},
        {<<"machine_pair">>, #{<<"machine_id">> => <<"m1">>, <<"device_pubkey">> => MachOpenSsh, <<"capabilities">> => [<<"host">>]}},
        {<<"machine_revoke">>, #{<<"machine_id">> => <<"m1">>}},
        {<<"reload_acls">>, #{}},
        {<<"purge">>, #{<<"repo">> => <<"own_repo">>, <<"blob_id">> => Rev}},
        {<<"gc_sweep">>, #{<<"roots">> => [], <<"lease_ids">> => []}},
        {<<"release_cherry_pick">>, #{<<"repo">> => <<"own_repo">>, <<"release_name">> => <<"v1">>, <<"main_seq">> => 1}}
    ],

    lists:foreach(
        fun({CallerLabel, Caller}) ->
            lists:foreach(
                fun({Method, Args}) ->
                    Res = wot_api_srv:dispatch(Caller, Method, Args, <<>>),
                    IsUsrReq = case Res of
                        {error, user_session_required} -> true;
                        {error, {user_session_required, _}} -> true;
                        _ -> false
                    end,
                    ?assertEqual(true, IsUsrReq,
                        {expected_user_session_required, CallerLabel, Method, Res})
                end,
                OwnerCalls
            )
        end,
        [{agent_session, AgentCtx}, {tokens_file, TokensFileCtx}]
    ),
    ok.

%%--------------------------------------------------------------------
%% 4. `user_set_login_key` revokes old user sessions & child agent sessions
%%--------------------------------------------------------------------

t_user_set_login_key_revokes_old_and_child_sessions(_Config) ->
    {Key1Pub, Key1Priv} = wot_ct_helpers:gen_ed25519_keypair(),
    Key1Ssh = wot_ct_helpers:openssh_ed25519_pubkey(Key1Pub),
    {Key2Pub, Key2Priv} = wot_ct_helpers:gen_ed25519_keypair(),
    Key2Ssh = wot_ct_helpers:openssh_ed25519_pubkey(Key2Pub),

    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, Key1Ssh),
    {ok, UserTok1, _, AliceCtx1} = wot_ct_helpers:login_user_ed25519(<<"alice">>, Key1Pub, Key1Priv),
    {ok, #{<<"session_token">> := ChildTok1}} = wot_auth:session_delegate(UserTok1, #{repos => [<<"r1">>]}, 600),
    {ok, _} = wot_auth:authenticate_token(ChildTok1),

    %% Replace alice's login key with Key2
    {ok, #{<<"revoked_old_sessions">> := true}} = wot_auth:user_set_login_key(AliceCtx1, <<"alice">>, Key2Ssh),

    %% Both old user session AND child agent session MUST fail immediately
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(UserTok1)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(ChildTok1)),

    %% Old key can no longer obtain a login challenge; new Key2 logs in cleanly!
    ?assertEqual({error, unauthenticated}, wot_auth:auth_challenge(<<"alice">>, Key1Ssh)),
    {ok, UserTok2, _, _} = wot_ct_helpers:login_user_ed25519(<<"alice">>, Key2Pub, Key2Priv),
    {ok, _} = wot_auth:authenticate_token(UserTok2),
    ok.

%%--------------------------------------------------------------------
%% 5. `sk-ssh-ed25519` hardware SSHSIG + UP flags & freshness policy
%%--------------------------------------------------------------------

t_sk_ed25519_hardware_key_flags_and_freshness(_Config) ->
    {SkOpenSsh, SkPub32, SkPriv32, <<"ssh:">>} = wot_ct_helpers:gen_sk_ed25519_keypair(<<"ssh:">>),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, SkOpenSsh),

    %% Sign in with `UP = 1`
    {ok, TokUp, LoginResUp, CtxUp} =
        wot_ct_helpers:login_user_sk(<<"alice">>, SkOpenSsh, SkPub32, SkPriv32, <<"ssh:">>, 1, 100),
    ?assertEqual(1, maps:get(<<"hw_flags">>, LoginResUp)),
    ?assertEqual(1, maps:get(hw_flags, CtxUp)),

    %% Sign in with `UP | UV = 5`
    {ok, _TokUv, LoginResUv, CtxUv} =
        wot_ct_helpers:login_user_sk(<<"alice">>, SkOpenSsh, SkPub32, SkPriv32, <<"ssh:">>, 5, 101),
    ?assertEqual(5, maps:get(<<"hw_flags">>, LoginResUv)),
    ?assertEqual(5, maps:get(hw_flags, CtxUv)),

    %% Sign in with `Flags = 0` (missing UP!)
    {ok, _TokNoUp, LoginResNoUp, CtxNoUp} =
        wot_ct_helpers:login_user_sk(<<"alice">>, SkOpenSsh, SkPub32, SkPriv32, <<"ssh:">>, 0, 102),
    ?assertEqual(0, maps:get(<<"hw_flags">>, LoginResNoUp)),
    ?assertEqual(0, maps:get(hw_flags, CtxNoUp)),

    %% Enable `hardware_key_for_owner_actions = true` with 2s freshness window
    ok = wot_auth:set_hardware_key_policy(true, 2),

    %% Missing `UP` (`hw_flags = 0`) gets `hardware_key_required` on owner actions
    {BobPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    BobSsh = wot_ct_helpers:openssh_ed25519_pubkey(BobPub),
    ?assertEqual({error, hardware_key_required},
        wot_auth:user_add(CtxNoUp, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, BobSsh)),

    %% Fresh `UP` (`hw_flags = 1`) succeeds on owner actions!
    {ok, _} = wot_auth:user_add(CtxUp, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, BobSsh),

    %% Wait past `hardware_login_fresh_secs` (1s policy -> sleep 1200ms) -> `TokUp` becomes stale -> `hardware_key_required`
    ok = wot_auth:set_hardware_key_policy(true, 1),
    timer:sleep(1200),
    {ok, StaleCtx} = wot_auth:authenticate_token(TokUp),
    {CarolPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    ?assertEqual({error, hardware_key_required},
        wot_auth:user_add(StaleCtx, <<"carol">>, <<"Carol">>, <<"carol@wot.local">>,
            wot_ct_helpers:openssh_ed25519_pubkey(CarolPub))),
    ok.

%%--------------------------------------------------------------------
%% 6. One-user `init_brain` creates repo + lands own change with NO `OWNERS`;
%%    Non-brain-owner user (even repo root owner) cannot `machine_pair`
%%--------------------------------------------------------------------

t_init_brain_one_user_and_non_brain_owner_machine_pair(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Solo brain owner creates repo and lands own change with NO `OWNERS` file
    Repo = <<"solo_repo">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"README.md">>, <<"hello\n">>, <<"solo init">>),
    {ok, #{<<"state">> := <<"landing">>}} = wot_api_srv:dispatch(AliceCtx, <<"submit">>, #{
        <<"repo">> => Repo, <<"change_id">> => Cid, <<"expected_revision_id">> => Rev
    }, <<>>),
    ok = wot_land:sync_wait(Repo),
    {ok, #{seq := 1}} = wot_ref:head(Repo, <<"main">>),

    %% Add non-brain-owner user `bob` AND make `bob` root owner of `solo_repo`
    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),
    ok = wot_auth:set_repo_policy_for_test(Repo, #{root_owners => [<<"bob">>]}),

    %% `bob` is repo root owner, NOT brain owner -> `machine_pair` refused with `acl_denied`
    {MachPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    MachSsh = wot_ct_helpers:openssh_ed25519_pubkey(MachPub),
    ?assertEqual({error, acl_denied}, wot_auth:machine_pair(BobCtx, <<"workstation-bob">>, MachSsh, [<<"host">>])),
    ?assertEqual({error, acl_denied}, wot_api_srv:dispatch(BobCtx, <<"machine_pair">>, #{
        <<"machine_id">> => <<"workstation-bob">>,
        <<"device_pubkey">> => MachSsh,
        <<"capabilities">> => [<<"host">>]
    }, <<>>)),

    %% Brain owner `alice` pairs machine cleanly
    {ok, #{<<"machine_id">> := <<"workstation-main">>}} =
        wot_auth:machine_pair(AliceCtx, <<"workstation-main">>, MachSsh, [<<"host">>]),
    ok.

%%--------------------------------------------------------------------
%% 7. Moved/landed revision preserves author `by`; ref log names mover
%%--------------------------------------------------------------------

t_moved_and_landed_keep_author_by_while_ref_log_records_mover(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    Repo = <<"preserve_by_repo">>,
    %% 1. Seed main@1
    {ok, #{<<"change_id">> := SeedCid, <<"rev_id">> := SeedRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"base.txt">>, <<"v1\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => SeedCid, <<"expected_change_rev">> => SeedRev
    }, <<>>),

    %% 2. Alice authors change C_feat based on main@1, then hands off to Bob
    {ok, #{<<"change_id">> := FeatCid, <<"rev_id">> := _FeatRev1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"feat.txt">>, <<"alice feat\n">>, <<"alice feature">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"handoff">>, #{
        <<"repo">> => Repo, <<"change_id">> => FeatCid, <<"target">> => <<"bob">>, <<"note">> => <<"please rebase and land">>
    }, <<>>),

    %% 3. Advance main@2 with unrelated change
    {ok, #{<<"change_id">> := AdvCid, <<"rev_id">> := AdvRev}} =
        wot_ct_helpers:commit_file(BobCtx, Repo, undefined, undefined, <<"other.txt">>, <<"v2\n">>, <<"other change">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"approve">>, #{
        <<"repo">> => Repo, <<"change_id">> => AdvCid, <<"revision_id">> => AdvRev, <<"verdict">> => <<"approve">>
    }, <<>>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => AdvCid, <<"expected_change_rev">> => AdvRev
    }, <<>>),

    %% 4. Bob moves `FeatCid` onto `main@tip`
    {ok, MovedMap} = wot_api_srv:dispatch(BobCtx, <<"move_change">>, #{
        <<"repo">> => Repo, <<"change_id">> => FeatCid, <<"onto">> => <<"main@tip">>
    }, <<>>),
    MovedRevId = maps:get(<<"rev_id">>, MovedMap),
    {ok, MovedRevCbor} = wot_ct_helpers:get_raw_object(MovedRevId),
    [3, MovedRevObj] = wot_ref:cbor_decode(MovedRevCbor),
    ByMapMoved = maps:get(5, MovedRevObj),
    ?assertEqual(<<"alice">>, maps:get(0, ByMapMoved)),

    %% Check change/* ref log names mover `user:bob`
    ChangeRef = <<"change/", FeatCid/binary>>,
    {ok, #{seq := ChangeLogSeq}} = wot_ref:head(Repo, ChangeRef),
    {ok, ChangeLogCbor} = wot_ref:engine_kv_get(<<"ref_logs">>, wot_ref:ref_logs_key(Repo, ChangeRef, ChangeLogSeq)),
    ChangeLogRow = wot_ref:cbor_decode(ChangeLogCbor),
    ?assertEqual(<<"user:bob">>, maps:get(1, ChangeLogRow)),

    %% 5. Approve & land via wot_land as alice -> landed main@3 revision STILL keeps author `alice` while ref_log names lander!
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"approve">>, #{
        <<"repo">> => Repo, <<"change_id">> => FeatCid, <<"revision_id">> => MovedRevId, <<"verdict">> => <<"approve">>
    }, <<>>),
    {ok, #{<<"main_seq">> := 3, <<"rev_id">> := LandedRevId}} = wot_api_srv:dispatch(BobCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => FeatCid, <<"expected_change_rev">> => MovedRevId
    }, <<>>),
    {ok, LandedRevCbor} = wot_ct_helpers:get_raw_object(LandedRevId),
    [3, LandedRevObj] = wot_ref:cbor_decode(LandedRevCbor),
    ?assertEqual(<<"alice">>, maps:get(0, maps:get(5, LandedRevObj))),

    {ok, MainLogCbor} = wot_ref:engine_kv_get(<<"ref_logs">>, wot_ref:ref_logs_key(Repo, <<"main">>, 3)),
    MainLogRow = wot_ref:cbor_decode(MainLogCbor),
    ?assertEqual(<<"user:bob">>, maps:get(1, MainLogRow)),
    ok.

%%--------------------------------------------------------------------
%% 8. Bundle `imported_from` marks foreign `by` unverified vs `trusted_bundle_brains`
%%--------------------------------------------------------------------

t_bundle_imported_from_verified_and_unverified(Config) ->
    {ForeignPub32, ForeignPriv32} = proplists:get_value(foreign_key, Config),
    _ = ForeignPub32,
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"bundle_repo">>,

    %% Construct foreign change authored by `carol` on `trusted-brain-1`
    Blob1 = wot_ct_helpers:encode_blob_inline_cbor(<<"foreign blob 1\n">>),
    Blob1Id = wot_ct_helpers:blake3_id(Blob1),
    Tree1 = wot_ct_helpers:encode_tree_cbor([{<<"ext1.txt">>, 1, Blob1Id, 15}]),
    Tree1Id = wot_ct_helpers:blake3_id(Tree1),
    Cid1Bytes = wot_ct_helpers:uuid_v4_bytes(),
    Rev1 = wot_ct_helpers:encode_revision_cbor(#{
        tree_id => Tree1Id,
        change_id => Cid1Bytes,
        user_id => <<"carol">>,
        user_name => <<"Carol Foreign">>,
        user_email => <<"carol@foreign.org">>,
        description => <<"foreign unverified">>
    }),
    Rev1Id = wot_ct_helpers:blake3_id(Rev1),
    {_, UntrustedPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    UntrustedBundle = build_signed_bundle(
        <<"untrusted-brain">>,
        UntrustedPriv,
        Cid1Bytes,
        Rev1Id,
        <<"foreign unverified">>,
        <<"carol">>,
        [Blob1, Tree1, Rev1]
    ),
    {ok, #{<<"changes">> := [Res1]}} = wot_api_srv:dispatch(AliceCtx, <<"bundle_import">>, #{<<"repo">> => Repo}, UntrustedBundle),
    ?assertEqual(<<"carol">>, maps:get(<<"user_id">>, maps:get(<<"by">>, Res1))),
    ?assertEqual(false, maps:get(<<"verified">>, maps:get(<<"imported_from">>, Res1))),

    %% Second bundle signed by configured trusted brain `trusted-brain-1`
    Blob2 = wot_ct_helpers:encode_blob_inline_cbor(<<"foreign blob 2\n">>),
    Blob2Id = wot_ct_helpers:blake3_id(Blob2),
    Tree2 = wot_ct_helpers:encode_tree_cbor([{<<"ext2.txt">>, 1, Blob2Id, 15}]),
    Tree2Id = wot_ct_helpers:blake3_id(Tree2),
    Cid2Bytes = wot_ct_helpers:uuid_v4_bytes(),
    Rev2 = wot_ct_helpers:encode_revision_cbor(#{
        tree_id => Tree2Id,
        change_id => Cid2Bytes,
        user_id => <<"carol">>,
        user_name => <<"Carol Foreign">>,
        user_email => <<"carol@foreign.org">>,
        description => <<"foreign trusted">>
    }),
    Rev2Id = wot_ct_helpers:blake3_id(Rev2),
    TrustedBundle = build_signed_bundle(
        <<"trusted-brain-1">>,
        ForeignPriv32,
        Cid2Bytes,
        Rev2Id,
        <<"foreign trusted">>,
        <<"carol">>,
        [Blob2, Tree2, Rev2]
    ),
    {ok, #{<<"changes">> := [Res2]}} = wot_api_srv:dispatch(AliceCtx, <<"bundle_import">>, #{<<"repo">> => Repo}, TrustedBundle),
    ?assertEqual(<<"carol">>, maps:get(<<"user_id">>, maps:get(<<"by">>, Res2))),
    ?assertEqual(true, maps:get(<<"verified">>, maps:get(<<"imported_from">>, Res2))),
    ?assertEqual(<<"trusted-brain-1">>, maps:get(<<"source_brain_id">>, maps:get(<<"imported_from">>, Res2))),
    ok.

%%--------------------------------------------------------------------
%% 9. Editing user's email in `users` does NOT change SHA-1 of prior git export
%%--------------------------------------------------------------------

t_editing_user_email_preserves_git_export_sha1(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@old.example">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"git_exp_repo">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := RevId}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"main.txt">>, <<"hello git\n">>, <<"commit 1">>),
    {ok, #{<<"main_seq">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => Cid, <<"expected_change_rev">> => RevId
    }, <<>>),

    %% Mirror RevisionObject + its TreeObject + its BlobObject into a LooseStore for `wot-git export`
    LooseStoreDir = filename:join(TcDir, "loose_store"),
    GitTargetDir = filename:join(TcDir, "bare.git"),
    ok = filelib:ensure_dir(filename:join([LooseStoreDir, "objects", ".keep"])),
    ok = filelib:ensure_dir(filename:join([GitTargetDir, ".keep"])),
    {ok, RevCbor} = wot_ct_helpers:get_raw_object(RevId),
    write_loose_object(LooseStoreDir, RevId, RevCbor),
    [3, RevMap] = wot_ref:cbor_decode(RevCbor),
    {bytes, TreeRaw32} = maps:get(0, RevMap),
    TreeId = wot_ref:format_blake3(TreeRaw32),
    {ok, TreeCbor} = wot_ct_helpers:get_raw_object(TreeId),
    write_loose_object(LooseStoreDir, TreeId, TreeCbor),
    [2, #{0 := Entries}] = wot_ref:cbor_decode(TreeCbor),
    lists:foreach(
        fun(#{2 := {bytes, EntryRaw32}}) ->
            EId = wot_ref:format_blake3(EntryRaw32),
            {ok, ECbor} = wot_ct_helpers:get_raw_object(EId),
            write_loose_object(LooseStoreDir, EId, ECbor)
        end,
        Entries
    ),

    %% Export git SHA-1 before updating alice's email in `users`
    GitShaBefore = run_wot_git_export_dry_run(LooseStoreDir, Repo, GitTargetDir, RevId),

    %% Mutate user email in BOTH `users` KV partition AND `wot_auth` ETS table
    UpdatedUserCbor = wot_ref:cbor_encode(#{
        0 => <<"alice">>,
        1 => <<"alice">>,
        2 => <<"alice-new-email@changed.example">>
    }),
    ok = wot_ref:engine_kv_put(<<"users">>, <<"alice">>, UpdatedUserCbor),
    ok = wot_auth:set_user_email_for_test(<<"alice">>, <<"alice-new-email@changed.example">>),

    GitShaAfter = run_wot_git_export_dry_run(LooseStoreDir, Repo, GitTargetDir, RevId),
    ?assertEqual(40, byte_size(GitShaBefore)),
    ?assertEqual(GitShaBefore, GitShaAfter),
    ok.

%%--------------------------------------------------------------------
%% 10. Fail-closed `wot_audit`: unwritable `audit_dir` refuses mutations
%%--------------------------------------------------------------------

t_fail_closed_audit_dir_refuses_mutations(Config) ->
    Env = proplists:get_value(env, Config),
    AuditDir = maps:get(audit_dir, Env),
    AclsPath = maps:get(acls_path, Env),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Seed restricted ACL path to also check sensitive ACL read fail-closed audit
    ok = file:write_file(AclsPath, <<
        "[[repos.audit_repo.rules]]\n"
        "path_prefix = \"\"\n"
        "read = [\"alice\", \"bob\"]\n"
        "write = [\"alice\", \"bob\"]\n\n"
        "[[repos.audit_repo.rules]]\n"
        "path_prefix = \"restricted/\"\n"
        "read = [\"alice\"]\n"
        "write = [\"alice\"]\n"
    >>),
    {ok, _} = wot_auth:reload_acls(AliceCtx, AclsPath),
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := Rev}} =
        wot_ct_helpers:commit_file(AliceCtx, <<"audit_repo">>, undefined, undefined, <<"restricted/secret.txt">>, <<"sec\n">>, <<"audit test">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => <<"audit_repo">>, <<"change_id">> => Cid, <<"expected_change_rev">> => Rev
    }, <<>>),

    %% Remove write permission on `audit_dir` -> `wot_audit` MUST fail closed!
    BlockedPath = filename:join(proplists:get_value(tc_dir, Config), "blocked_audit_file"),
    case os:type() of
        {win32, nt} ->
            ok = file:write_file(BlockedPath, <<"not a dir">>),
            ok = wot_audit:set_audit_dir(BlockedPath);
        _ ->
            ok = file:change_mode(AuditDir, 8#0500)
    end,
    ?assertEqual({error, audit_failed}, wot_audit:check_writable()),

    %% Mutations refused with `audit_failed`
    {BobPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    BobSsh = wot_ct_helpers:openssh_ed25519_pubkey(BobPub),
    ?assertEqual({error, audit_failed},
        wot_ct_helpers:commit_file(AliceCtx, <<"audit_repo">>, undefined, undefined, <<"ok.txt">>, <<"hi\n">>, <<"fail">>)),
    ?assertEqual({error, audit_failed},
        wot_api_srv:dispatch(AliceCtx, <<"user_add">>, #{
            <<"user_id">> => <<"bob">>, <<"email">> => <<"b@wot.local">>, <<"login_key">> => BobSsh
        }, <<>>)),
    ?assertEqual({error, audit_failed},
        wot_api_srv:dispatch(AliceCtx, <<"machine_pair">>, #{
            <<"machine_id">> => <<"m-audit">>, <<"device_pubkey">> => BobSsh, <<"capabilities">> => [<<"host">>]
        }, <<>>)),
    %% Sensitive ACL read ALSO fails closed on unwritable `audit_dir`
    ?assertEqual({error, audit_failed},
        wot_api_srv:dispatch(AliceCtx, <<"read">>, #{
            <<"repo">> => <<"audit_repo">>, <<"path">> => <<"restricted/secret.txt">>, <<"at">> => <<"main@tip">>
        }, <<>>)),

    %% Restoring permissions unblocks mutations cleanly
    case os:type() of
        {win32, nt} -> ok = wot_audit:set_audit_dir(AuditDir);
        _ -> ok = file:change_mode(AuditDir, 8#0755)
    end,
    ok = wot_audit:check_writable(),
    {ok, _} = wot_ct_helpers:commit_file(AliceCtx, <<"audit_repo">>, undefined, undefined, <<"ok.txt">>, <<"recovered\n">>, <<"recover">>),
    ok.

%%--------------------------------------------------------------------
%% 11. Fail-closed authz, machine-only gates, repo validation, no `wot_git_port`
%%--------------------------------------------------------------------

t_fail_closed_authz_and_security_guards(Config) ->
    Env = proplists:get_value(env, Config),
    TlsPort = maps:get(tls_port, Env),

    %% 1. `wot_sup` runs without `wot_git_port` (single engine store via `wot_engine_port`)
    ?assertEqual(undefined, whereis(wot_git_port)),
    SupChildren = [Id || {Id, _, _, _} <- supervisor:which_children(wot_sup)],
    ?assertNot(lists:member(wot_git_port, SupChildren)),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Duplicate `user_add` must fail closed instead of overwriting existing user
    ?assertEqual({error, cas_mismatch},
        wot_auth:user_add(AliceCtx, <<"alice">>, <<"Dup">>, <<"dup@wot.local">>, AliceSsh)),

    %% Synthetic agent session without `login_key_fp` MUST fail closed with `unauthenticated`,
    %% and with valid `login_key_fp` but missing explicit `grant` MUST fail closed with `grant_denied`.
    ?assertEqual({error, unauthenticated},
        wot_api_srv:dispatch(#{principal_kind => agent_session, user_id => <<"alice">>, via => [{agent_session, <<"bad">>}]}, <<"list">>, #{<<"repo">> => <<"r1">>, <<"at">> => <<"main@tip">>}, <<>>)),
    ?assertEqual({error, grant_denied},
        wot_api_srv:dispatch(#{principal_kind => agent_session, user_id => <<"alice">>, via => [{agent_session, <<"bad">>}], login_key_fp => maps:get(login_key_fp, AliceCtx)}, <<"list">>, #{<<"repo">> => <<"r1">>, <<"at">> => <<"main@tip">>}, <<>>)),

    %% Machine-only operations are refused for both `user` AND `agent_session`
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),
    lists:foreach(
        fun(Op) ->
            ?assertEqual({error, capability_missing}, wot_api_srv:dispatch(AliceCtx, Op, #{}, <<>>)),
            ?assertEqual({error, capability_missing}, wot_api_srv:dispatch(AgentCtx, Op, #{}, <<>>))
        end,
        [<<"fetch_obj">>, <<"get_obj_start">>, <<"exec_run">>, <<"ws_open">>, <<"ws_snapshot">>, <<"disk_stat">>, <<"evict_cache">>, <<"action_cache_lookup">>, <<"action_cache_store">>]
    ),

    %% `ws_*` and `wot_place:evict_cache` fail closed with `not_implemented` even for paired machines
    {MachPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    MachSsh = wot_ct_helpers:openssh_ed25519_pubkey(MachPub),
    {ok, _} = wot_auth:machine_pair(AliceCtx, <<"m-sec">>, MachSsh, [<<"host">>, <<"sign_results">>]),
    MachCtx = #{principal_kind => machine, machine_id => <<"m-sec">>, capabilities => [<<"host">>, <<"sign_results">>]},
    ?assertEqual({error, not_implemented}, wot_api_srv:dispatch(MachCtx, <<"ws_open">>, #{}, <<>>)),
    ?assertEqual({error, not_implemented}, wot_api_srv:dispatch(MachCtx, <<"evict_cache">>, #{<<"machine">> => <<"m-sec">>, <<"target_bytes">> => 1024}, <<>>)),
    ?assertEqual({error, not_implemented}, wot_place:evict_cache(<<"m-sec">>, 1024)),

    %% Invalid `repo_id` rejected at API/core boundary; genesis constant preserved
    ?assertEqual({error, path_invalid}, wot_api_srv:dispatch(AliceCtx, <<"list">>, #{<<"repo">> => <<"../evil">>, <<"at">> => <<"main@tip">>}, <<>>)),
    ?assertEqual({error, path_invalid}, wot_ref:validate_repo_id(<<"bad:repo">>)),
    ?assertEqual(ok, wot_ref:validate_repo_id(<<"valid.repo_1-2">>)),

    %% External wire `"op": "api_call"` MUST be rejected
    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    try
        [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"grant_denied">>}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"ext-api-call">>,
                <<"op">> => <<"api_call">>,
                <<"token">> => AliceTok,
                <<"method">> => <<"list">>,
                <<"args">> => #{<<"repo">> => <<"r1">>, <<"at">> => <<"main@tip">>}
            }, <<>>)
    after
        ssl:close(element(2, TlsSock))
    end,
    ok.

%%--------------------------------------------------------------------
%% 12. Phase 0: Protected ETS, kv_scan hydration, pg invalidation,
%%     channel isolation, strict API paths, SSRF & audit group-commit
%%--------------------------------------------------------------------

t_phase0_hardening_and_channel_guards(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    AclsPath = filename:join(TcDir, "acls.toml"),
    AclsToml = <<"[repos.restricted]\nrules = [\n  { path_prefix = \"public\", read = [\"*\"], write = [\"*\"] },\n  { path_prefix = \"secrets\", read = [\"alice\"], write = [\"alice\"] }\n]\n">>,
    ok = file:write_file(AclsPath, AclsToml),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _BobTok, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    %% 1. All auth/workspace ETS tables are `protected` (external writes crash with badarg).
    lists:foreach(
        fun(Tab) ->
            ?assertError(badarg, ets:insert(Tab, {<<"evil">>, <<"entry">>}))
        end,
        [wot_auth_users, wot_auth_sessions, wot_auth_machines, wot_auth_challenges, wot_auth_meta, wot_auth_tokens_file, wot_api_workspaces]
    ),

    %% 2. Reload ACLs & persist; verify hydration via `kv_scan` after `wot_auth` restart (without `wot_auth_index`).
    {ok, #{<<"acl_epoch">> := Epoch1}} = wot_auth:reload_acls(AliceCtx, AclsPath),
    ok = supervisor:terminate_child(wot_api_sup, wot_auth),
    {ok, _} = supervisor:restart_child(wot_api_sup, wot_auth),
    ?assertEqual(Epoch1, wot_auth:get_acl_epoch()),
    {ok, AliceCtxAfterRestart} = wot_auth:authenticate_token(AliceTok),
    ?assertEqual(<<"alice">>, maps:get(user_id, AliceCtxAfterRestart)),

    %% 3. OTP `pg` group receives `auth_invalidation` on `revoke_session`.
    ok = pg:join(wot_auth_events, self()),
    {ok, #{<<"session_token">> := DelTok}} = wot_auth:session_delegate(AliceTok, #{}, 300),
    ok = wot_auth:revoke_session(DelTok),
    receive
        {auth_invalidation, session_revoked, _} -> ok
    after 2000 ->
        ct:fail(missing_pg_auth_invalidation)
    end,
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(DelTok)),

    %% 4. `@brain` refused on `auth_challenge`, and challenge rate-limit triggers `lease_rejected`.
    ?assertEqual({error, unauthenticated}, wot_auth:auth_challenge(<<"@brain">>, AliceSsh)),
    Results21 = [wot_auth:auth_challenge(<<"alice">>, AliceSsh, <<"198.51.100.7">>) || _ <- lists:seq(1, 21)],
    ?assertMatch({error, {lease_rejected, _}}, lists:last(Results21)),

    %% 5. Channel isolation: `wot_web_*` (channel_u8 = 1) vs `cli` / `unix` / `web`.
    WebTok = <<"wot_web_", (string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(16))))/binary>>,
    WebSha = crypto:hash(sha256, WebTok),
    NowNs = erlang:system_time(nanosecond),
    WebSessCbor = wot_ref:cbor_encode(#{
        0 => 0,
        1 => <<"alice">>,
        4 => NowNs + 60000000000,
        5 => false,
        6 => {bytes, maps:get(login_key_fp, AliceCtx)},
        7 => NowNs,
        8 => 0,
        10 => 1
    }),
    ok = wot_ref:engine_kv_put(<<"sessions">>, WebSha, WebSessCbor),
    ?assertMatch({ok, #{user_id := <<"alice">>, channel_u8 := 1}}, wot_auth:authenticate_token(WebTok, web)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(WebTok, cli)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_unix_token(WebTok)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(AliceTok, web)),

    %% 6. API ingress strict paths, case-folded protected paths, `sccache_get`, `reload_acls`, `git_import` SSRF, fail-closed `handoff`.
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 600),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),
    ?assertEqual({error, path_invalid}, wot_api_srv:dispatch(AliceCtx, <<"read">>, #{<<"repo">> => <<"restricted">>, <<"path">> => <<"public/../secrets/k.txt">>, <<"at">> => <<"main@tip">>}, <<>>)),
    ?assertEqual({error, path_invalid}, wot_api_srv:dispatch(AliceCtx, <<"read">>, #{<<"repo">> => <<"restricted">>, <<"path">> => <<"public\\secrets">>, <<"at">> => <<"main@tip">>}, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AgentCtx, <<"commit">>, #{
        <<"repo">> => <<"restricted">>,
        <<"edits">> => [#{<<"kind">> => <<"write_bytes">>, <<"path">> => <<".WoT/config.toml">>}]
    }, <<"x">>)),
    ?assertEqual({error, capability_missing}, wot_api_srv:dispatch(AliceCtx, <<"sccache_get">>, #{}, <<>>)),
    ?assertEqual({error, capability_missing}, wot_api_srv:dispatch(AgentCtx, <<"sccache_get">>, #{}, <<>>)),
    ?assertMatch({error, {grant_denied, _}}, wot_api_srv:dispatch(AliceCtx, <<"reload_acls">>, #{<<"acls_path">> => <<"/etc/passwd">>}, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_import">>, #{<<"repo">> => <<"restricted">>, <<"url">> => <<"http://127.0.0.1/repo.git">>}, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_import">>, #{<<"repo">> => <<"restricted">>, <<"url">> => <<"file:///etc/passwd">>}, <<>>)),
    ?assertEqual({error, acl_denied}, wot_api_srv:dispatch(AliceCtx, <<"handoff">>, #{<<"repo">> => <<"restricted">>, <<"change_id">> => <<"00000000-0000-4000-8000-000000000001">>, <<"target">> => <<"token:bad">>}, <<>>)),

    %% 7. `wot_events`: monotonic `event_seq`, ACL filtering on `affected_paths = undefined`, `purge_epoch_advanced` redaction, and `ResyncRequired`.
    ok = wot_events:clear_events(),
    ok = wot_events:emit(purge_epoch_advanced, #{<<"repo">> => <<"restricted">>, <<"blob_id">> => <<"blake3:deadbeef">>, <<"epoch">> => 42}),
    ok = wot_events:emit(change_landed, #{<<"repo">> => <<"restricted">>, <<"change_id">> => <<"c-no-paths">>}),
    ok = wot_events:emit(change_landed, #{<<"repo">> => <<"restricted">>, <<"change_id">> => <<"c-secret">>, <<"affected_paths">> => [<<"secrets/k.txt">>]}),
    ok = wot_events:emit(change_landed, #{<<"repo">> => <<"restricted">>, <<"change_id">> => <<"c-pub">>, <<"affected_paths">> => [<<"public/a.txt">>]}),
    {ok, BobEvents, HeadSeq, false} = wot_events:events_since(0, #{caller_ctx => BobCtx, repo => <<"restricted">>}),
    ?assertEqual(4, HeadSeq),
    ?assertEqual(2, length(BobEvents)),
    [PurgeEvBob, PubEvBob] = BobEvents,
    ?assertNot(maps:is_key(<<"blob_id">>, PurgeEvBob)),
    ?assertNot(maps:is_key(<<"repo">>, PurgeEvBob)),
    ?assertEqual(<<"c-pub">>, maps:get(<<"change_id">>, PubEvBob)),
    {ok, AliceEvents, 4, false} = wot_events:events_since(0, #{caller_ctx => AliceCtx, repo => <<"restricted">>}),
    ?assertEqual(3, length(AliceEvents)),
    ?assertEqual(<<"blake3:deadbeef">>, maps:get(<<"blob_id">>, hd(AliceEvents))),
    AliceCids = [maps:get(<<"change_id">>, E, undefined) || E <- AliceEvents],
    ?assert(lists:member(<<"c-secret">>, AliceCids)),
    ?assert(lists:member(<<"c-pub">>, AliceCids)),
    ?assertNot(lists:member(<<"c-no-paths">>, AliceCids)),

    %% Flood > 256 events so `AfterSeq = 1` sets `ResyncRequired = true`.
    lists:foreach(
        fun(I) ->
            ok = wot_events:emit(change_landed, #{
                <<"repo">> => <<"restricted">>,
                <<"change_id">> => integer_to_binary(I),
                <<"affected_paths">> => [<<"public/a.txt">>]
            })
        end,
        lists:seq(1, 260)
    ),
    {ok, _Paged, _Head2, true} = wot_events:events_since(1, #{caller_ctx => BobCtx, repo => <<"restricted">>}),
    ok.

%%--------------------------------------------------------------------
%% 13. Phase 1.1: Day-1 `web_login_mint` / `redeem` / `auth_me` / `logout_all`
%%--------------------------------------------------------------------

t_day1_web_auth_and_events_bridge(Config) ->
    Env = proplists:get_value(env, Config),
    TlsPort = maps:get(tls_port, Env),
    UnixPath = maps:get(socket_path, Env),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Agent session CANNOT mint a web login code.
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 300),
    ?assertEqual({error, user_session_required}, wot_auth:mint_web_login_code(AgentTok)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AgentTok, <<"web_login_mint">>, #{}, <<>>)),

    %% User mints a single-use code and redeems it for a `wot_web_*` session.
    {ok, #{<<"code">> := Code1}} = wot_auth:mint_web_login_code(AliceCtx),
    {ok, #{
        <<"session_token">> := WebTok,
        <<"csrf_token">> := Csrf1,
        <<"user">> := #{<<"user_id">> := <<"alice">>}
    }} = wot_auth:redeem_web_login_code(Code1),
    ?assertMatch(<<"wot_web_", _/binary>>, WebTok),
    ?assertEqual(64, byte_size(Csrf1)),

    %% Replay of the same single-use code MUST fail.
    ?assertEqual({error, unauthenticated}, wot_auth:redeem_web_login_code(Code1)),

    %% Direct TLS :9443 MUST reject `WebTok` even if `"channel": "web"` is sent in header!
    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    try
        [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"unauthenticated">>}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"tls-web-reject">>,
                <<"op">> => <<"auth_me">>, <<"token">> => WebTok, <<"channel">> => <<"web">>
            }, <<>>),

        %% Live TLS `auth_me` for an agent token MUST return `login_key_fp` as `[u8; 32]` array!
        [{#{<<"ok">> := true, <<"data">> := AgentMeData}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"tls-agent-me">>,
                <<"op">> => <<"auth_me">>, <<"token">> => AgentTok
            }, <<>>),
        ?assertEqual(<<"agent_session">>, maps:get(<<"principal_kind">>, AgentMeData)),
        AgentSc = maps:get(<<"session_context">>, AgentMeData),
        AgentFp = maps:get(<<"login_key_fp">>, AgentSc),
        ?assert(is_list(AgentFp)),
        ?assertEqual(32, length(AgentFp)),
        ?assert(lists:all(fun(B) -> is_integer(B) andalso B >= 0 andalso B =< 255 end, AgentFp))
    after
        wot_ct_helpers:transport_close(TlsSock)
    end,

    case os:type() of
        {win32, nt} ->
            %% Windows disables Unix domain sockets by default (`wot_api_sup:init/1`);
            %% verify the web-channel `auth_me`, `events_since`, and `web_logout_all` paths directly.
            {ok, WebCtx} = wot_auth:authenticate_token(WebTok, web),
            {ok, MeData} = wot_api_srv:dispatch(WebCtx, <<"auth_me">>, #{}, <<>>),
            ?assertEqual(Csrf1, maps:get(<<"csrf_token">>, MeData)),
            ?assertEqual(1, maps:get(<<"channel_u8">>, MeData)),

            ok = wot_events:clear_events(),
            ok = wot_events:emit(change_landed, #{<<"repo">> => <<"r1">>, <<"change_id">> => <<"c1">>, <<"affected_paths">> => [<<"a.txt">>]}),
            {ok, #{<<"events">> := Evs, <<"head_seq">> := 1}} =
                wot_api_srv:dispatch(WebCtx, <<"events_since">>, #{<<"after_seq">> => 0, <<"repo">> => <<"r1">>}, <<>>),
            ?assertEqual(1, length(Evs)),

            {ok, #{<<"ok">> := true}} = wot_api_srv:dispatch(WebCtx, <<"web_logout_all">>, #{}, <<>>);
        _ ->
            {ok, UnixSock} = wot_ct_helpers:unix_connect(UnixPath),
            try
                %% Local Unix socket with `"channel": "web"` (used by `wot-web`) validates cleanly!
                [{#{<<"ok">> := true, <<"data">> := MeData}, <<>>}] =
                    wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"unix-web-me">>,
                        <<"op">> => <<"auth_me">>, <<"token">> => WebTok, <<"channel">> => <<"web">>
                    }, <<>>),
                ?assertEqual(Csrf1, maps:get(<<"csrf_token">>, MeData)),
                ?assertEqual(1, maps:get(<<"channel_u8">>, MeData)),

                %% `events_since` returns filtered events cleanly.
                ok = wot_events:clear_events(),
                ok = wot_events:emit(change_landed, #{<<"repo">> => <<"r1">>, <<"change_id">> => <<"c1">>, <<"affected_paths">> => [<<"a.txt">>]}),
                [{#{<<"ok">> := true, <<"data">> := #{<<"events">> := Evs, <<"head_seq">> := 1}}, <<>>}] =
                    wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"ev1">>,
                        <<"op">> => <<"events_since">>, <<"token">> => WebTok, <<"channel">> => <<"web">>,
                        <<"args">> => #{<<"after_seq">> => 0, <<"repo">> => <<"r1">>}
                    }, <<>>),
                ?assertEqual(1, length(Evs)),

                %% `web_logout_all` revokes ALL sessions (both CLI & web) for Alice.
                [{#{<<"ok">> := true}, <<>>}] =
                    wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"lo-all">>,
                        <<"op">> => <<"web_logout_all">>, <<"token">> => WebTok, <<"channel">> => <<"web">>
                    }, <<>>)
            after
                wot_ct_helpers:transport_close(UnixSock)
            end
    end,
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(WebTok, web)),
    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(AliceTok, cli)),
    ok.

t_forge_agent_grants_and_escalation_guards(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"forge_auth_repo">>,
    {ok, #{<<"num">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"thread_create">>, #{
        <<"repo">> => Repo,
        <<"kind">> => <<"issue">>,
        <<"title">> => <<"Investigate leak">>,
        <<"body">> => <<"Details">>
    }, <<>>),

    %% Delegate an agent with NO code rw prefixes (`rw = []`), allowed only to read/comment issues.
    {ok, #{<<"session_token">> := CommentAgentTok}} = wot_auth:session_delegate(AliceTok, #{
        <<"repos">> => [Repo],
        <<"ro">> => [<<"">>],
        <<"rw">> => [],
        <<"cli_allow">> => [<<"issue:read">>, <<"issue:comment">>, <<"thread_get">>, <<"thread_post_create">>]
    }, 300),

    %% Commenting succeeds even with rw = [].
    {ok, #{<<"post_seq">> := 1}} = wot_api_srv:dispatch(CommentAgentTok, <<"thread_post_create">>, #{
        <<"repo">> => Repo, <<"num">> => 1, <<"body">> => <<"Reproduced locally.">>
    }, <<>>),

    %% Gated & forbidden agent operations MUST fail with grant_denied or user_session_required.
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(CommentAgentTok, <<"thread_close">>, #{
        <<"repo">> => Repo, <<"num">> => 1, <<"reason">> => <<"not_planned">>
    }, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(CommentAgentTok, <<"thread_edit">>, #{
        <<"repo">> => Repo, <<"num">> => 1, <<"labels">> => [<<"p0">>]
    }, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(CommentAgentTok, <<"thread_promote">>, #{
        <<"repo">> => Repo, <<"num">> => 1
    }, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(CommentAgentTok, <<"forge_on_change_landed">>, #{
        <<"repo">> => Repo, <<"change_id">> => <<"0193a8b2-1111-7222-8333-444455556666">>, <<"main_seq">> => 1
    }, <<>>)),
    ?assertEqual({error, user_session_required}, wot_api_srv:dispatch(CommentAgentTok, <<"purge">>, #{
        <<"repo">> => Repo, <<"blob_id">> => <<"blake3:0000000000000000000000000000000000000000000000000000000000000000">>
    }, <<>>)),
    ?assertEqual({error, user_session_required}, wot_api_srv:dispatch(CommentAgentTok, <<"reload_acls">>, #{}, <<>>)),
    ?assertEqual({error, user_session_required}, wot_api_srv:dispatch(CommentAgentTok, <<"approve">>, #{
        <<"repo">> => Repo, <<"change_id">> => <<"0193a8b2-1111-7222-8333-444455556666">>,
        <<"revision_id">> => <<"blake3:0000000000000000000000000000000000000000000000000000000000000000">>,
        <<"verdict">> => <<"approve">>
    }, <<>>)),

    %% Default-cli_allow agent still cannot close or triage issues.
    {ok, #{<<"session_token">> := DefaultAgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 300),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(DefaultAgentTok, <<"thread_close">>, #{
        <<"repo">> => Repo, <<"num">> => 1
    }, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(DefaultAgentTok, <<"thread_edit">>, #{
        <<"repo">> => Repo, <<"num">> => 1, <<"labels">> => [<<"triage">>]
    }, <<>>)),
    ok.

t_webauthn_gateway_passkey_stepup_and_revocation(Config) ->
    Env = proplists:get_value(env, Config),
    TlsPort = maps:get(tls_port, Env),
    UnixPath = maps:get(socket_path, Env),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    %% Mint a normal browser web session (no hardware flags yet) and require HW key on `hw_repo`.
    {ok, #{<<"code">> := WebCode}} = wot_auth:mint_web_login_code(AliceCtx),
    {ok, #{<<"session_token">> := CliWebTok}} = wot_auth:redeem_web_login_code(WebCode),
    ok = wot_auth:set_repo_policy_for_test(<<"hw_repo">>, #{
        hardware_key_for_owner_actions => true
    }),
    ?assertEqual(
        {error, hardware_key_required},
        begin
            {ok, WebCtx1} = wot_auth:authenticate_token(CliWebTok, web),
            wot_auth:check_owner_action(WebCtx1, <<"hw_repo">>, root, purge)
        end
    ),

    %% Agent token cannot touch WebAuthn operations (blocked by BOTH `wot_grant` and `require_user_ctx`).
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{}, 300),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AgentTok, <<"webauthn_cred_list">>, #{}, <<>>)),
    {ok, AgentCtx} = wot_auth:authenticate_token(AgentTok),
    ?assertEqual({error, user_session_required}, wot_auth:webauthn_cred_list(AgentCtx)),

    %% Register a passkey over local Unix gateway socket (or direct gateway dispatch on Windows) using `CliWebTok`.
    CredId = <<"demo-passkey-id-01">>,
    CredSha = crypto:hash(sha256, CredId),
    CredShaHex = string:lowercase(binary:encode_hex(CredSha)),
    FakeCose = <<16#A4, 1, 1, 3, 39>>,
    PutArgs = #{
        <<"cred_id_sha256">> => CredShaHex,
        <<"cred_id_b64">> => base64:encode(CredId),
        <<"cose_pubkey_b64">> => base64:encode(FakeCose),
        <<"backup_eligible">> => false,
        <<"label">> => <<"YubiKey 5">>
    },
    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    try
        case os:type() of
            {win32, nt} ->
                {ok, WebCtxPut} = wot_auth:authenticate_token(CliWebTok, web),
                {ok, PutData} = wot_api_srv:dispatch(WebCtxPut, <<"webauthn_cred_put">>, PutArgs, <<>>),
                ?assertEqual(CredShaHex, maps:get(<<"cred_id_sha256">>, PutData)),

                %% TLS :9443 MUST reject pre-auth WebAuthn cred_get & session_mint!
                assert_tls_rejects_webauthn_gateway(TlsSock, CredShaHex),

                %% Gateway dispatch can lookup credential and mint an auth_method_u8=1 web session.
                GatewayCtx = #{principal_kind => web_gateway},
                {ok, #{<<"user_id">> := <<"alice">>, <<"sign_count">> := 0}} =
                    wot_api_srv:dispatch(GatewayCtx, <<"webauthn_cred_get">>, #{
                        <<"cred_id_sha256">> => CredShaHex
                    }, <<>>),
                {ok, _} = wot_api_srv:dispatch(GatewayCtx, <<"webauthn_cred_update_sign_count">>, #{
                    <<"cred_id_sha256">> => CredShaHex, <<"sign_count">> => 2, <<"backup_state">> => false
                }, <<>>),

                {ok, MintData} = wot_api_srv:dispatch(GatewayCtx, <<"webauthn_session_mint">>, #{
                    <<"cred_id_sha256">> => CredShaHex, <<"hw_flags">> => 5, <<"action_note">> => <<"passkey">>
                }, <<>>),
                WaTok = maps:get(<<"session_token">>, MintData),
                ?assertMatch(<<"wot_web_", _/binary>>, WaTok),
                %% `verify_live_ctx/1` accepts WebAuthn sessions whose `login_key_fp` is in `webauthn_creds`!
                {ok, WaCtx} = wot_auth:authenticate_token(WaTok, web),
                {ok, #{<<"user">> := #{<<"user_id">> := <<"alice">>}}} =
                    wot_api_srv:dispatch(WaCtx, <<"auth_me">>, #{}, <<>>),

                %% Step-up rejects missing UV (`hw_flags = 1`) or synced passkey (`BE = 1`, `hw_flags = 13`)
                ?assertEqual(
                    {error, hardware_key_required},
                    wot_api_srv:dispatch(WebCtxPut, <<"webauthn_stepup_record">>, #{
                        <<"hw_flags">> => 1, <<"action_digest">> => <<"sha256:test">>
                    }, <<>>)
                ),
                ?assertEqual(
                    {error, hardware_key_required},
                    wot_api_srv:dispatch(WebCtxPut, <<"webauthn_stepup_record">>, #{
                        <<"hw_flags">> => 13, <<"action_digest">> => <<"sha256:test">>
                    }, <<>>)
                ),

                %% Single-use `action_digest`-bound JIT step-up
                {ok, _} = wot_api_srv:dispatch(WebCtxPut, <<"webauthn_stepup_record">>, #{
                    <<"hw_flags">> => 5, <<"action_digest">> => <<"sha256:test">>
                }, <<>>),
                {ok, WebCtx2} = wot_auth:authenticate_token(CliWebTok, web),
                %% Mismatched action_digest is refused without burning the recorded step-up
                ?assertEqual(
                    {error, hardware_key_required},
                    wot_auth:check_owner_action(WebCtx2#{action_digest => <<"sha256:wrong">>}, <<"hw_repo">>, root, purge)
                ),
                %% Matching action_digest succeeds ONCE, then replay is refused!
                ?assertEqual(
                    ok,
                    wot_auth:check_owner_action(WebCtx2#{action_digest => <<"sha256:test">>}, <<"hw_repo">>, root, purge)
                ),
                ?assertEqual(
                    {error, hardware_key_required},
                    wot_auth:check_owner_action(WebCtx2, <<"hw_repo">>, root, purge)
                ),

                %% Monotonic signCount rollback fails, locks/revokes the credential, logs audit, and invalidates `WaTok`!
                ?assertEqual(
                    {error, unauthenticated},
                    wot_api_srv:dispatch(GatewayCtx, <<"webauthn_cred_update_sign_count">>, #{
                        <<"cred_id_sha256">> => CredShaHex, <<"sign_count">> => 2, <<"backup_state">> => false
                    }, <<>>)
                ),
                {ok, #{<<"revoked">> := true}} =
                    wot_api_srv:dispatch(GatewayCtx, <<"webauthn_cred_get">>, #{
                        <<"cred_id_sha256">> => CredShaHex
                    }, <<>>),
                {ok, AuditEvents} = wot_audit:read_events(),
                ?assert(lists:any(
                    fun(E) -> maps:get(<<"kind">>, E, <<>>) =:= <<"webauthn_sign_count_rollback">> end,
                    AuditEvents
                )),
                ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(WaTok, web));
            _ ->
                {ok, UnixSock} = wot_ct_helpers:unix_connect(UnixPath),
                try
                    [{#{<<"ok">> := true, <<"data">> := PutData}, <<>>}] = wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"wa-put">>,
                        <<"op">> => <<"webauthn_cred_put">>, <<"token">> => CliWebTok, <<"channel">> => <<"web">>,
                        <<"args">> => PutArgs
                    }, <<>>),
                    ?assertEqual(CredShaHex, maps:get(<<"cred_id_sha256">>, PutData)),

                    %% TLS :9443 MUST reject pre-auth WebAuthn cred_get & session_mint!
                    assert_tls_rejects_webauthn_gateway(TlsSock, CredShaHex),

                    %% Unix gateway can lookup credential and mint an auth_method_u8=1 web session.
                    [{#{<<"ok">> := true, <<"data">> := #{<<"user_id">> := <<"alice">>, <<"sign_count">> := 0}}, <<>>}] =
                        wot_ct_helpers:wire_call(UnixSock, #{
                            <<"v">> => 1, <<"req_id">> => <<"ux-wa-get">>,
                            <<"op">> => <<"webauthn_cred_get">>,
                            <<"args">> => #{<<"cred_id_sha256">> => CredShaHex}
                        }, <<>>),
                    [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"ux-wa-cnt">>,
                        <<"op">> => <<"webauthn_cred_update_sign_count">>,
                        <<"args">> => #{<<"cred_id_sha256">> => CredShaHex, <<"sign_count">> => 2, <<"backup_state">> => false}
                    }, <<>>),

                    [{#{<<"ok">> := true, <<"data">> := MintData}, <<>>}] = wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"ux-wa-mint">>,
                        <<"op">> => <<"webauthn_session_mint">>,
                        <<"args">> => #{<<"cred_id_sha256">> => CredShaHex, <<"hw_flags">> => 5, <<"action_note">> => <<"passkey">>}
                    }, <<>>),
                    WaTok = maps:get(<<"session_token">>, MintData),
                    ?assertMatch(<<"wot_web_", _/binary>>, WaTok),
                    %% WebAuthn session works over wire (`verify_live_ctx/1` checks `webauthn_creds`, not `user.login_key_fps`)!
                    [{#{<<"ok">> := true, <<"data">> := #{<<"user">> := #{<<"user_id">> := <<"alice">>}}}, <<>>}] =
                        wot_ct_helpers:wire_call(UnixSock, #{
                            <<"v">> => 1, <<"req_id">> => <<"ux-wa-me">>,
                            <<"op">> => <<"auth_me">>, <<"token">> => WaTok, <<"channel">> => <<"web">>
                        }, <<>>),
                    {ok, WaCtx} = wot_auth:authenticate_token(WaTok, web),
                    {ok, #{<<"user">> := #{<<"user_id">> := <<"alice">>}}} =
                        wot_api_srv:dispatch(WaCtx, <<"auth_me">>, #{}, <<>>),

                    %% Step-up rejects UV=0 (`hw_flags = 1`) and BE=1 (`hw_flags = 13`)
                    [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"hardware_key_required">>}}, <<>>}] =
                        wot_ct_helpers:wire_call(UnixSock, #{
                            <<"v">> => 1, <<"req_id">> => <<"ux-wa-step-nouv">>,
                            <<"op">> => <<"webauthn_stepup_record">>, <<"token">> => CliWebTok, <<"channel">> => <<"web">>,
                            <<"args">> => #{<<"hw_flags">> => 1, <<"action_digest">> => <<"sha256:test">>}
                        }, <<>>),
                    [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"hardware_key_required">>}}, <<>>}] =
                        wot_ct_helpers:wire_call(UnixSock, #{
                            <<"v">> => 1, <<"req_id">> => <<"ux-wa-step-be1">>,
                            <<"op">> => <<"webauthn_stepup_record">>, <<"token">> => CliWebTok, <<"channel">> => <<"web">>,
                            <<"args">> => #{<<"hw_flags">> => 13, <<"action_digest">> => <<"sha256:test">>}
                        }, <<>>),

                    %% Single-use `action_digest`-bound JIT step-up!
                    [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(UnixSock, #{
                        <<"v">> => 1, <<"req_id">> => <<"ux-wa-step">>,
                        <<"op">> => <<"webauthn_stepup_record">>, <<"token">> => CliWebTok, <<"channel">> => <<"web">>,
                        <<"args">> => #{<<"hw_flags">> => 5, <<"action_digest">> => <<"sha256:test">>}
                    }, <<>>),
                    {ok, WebCtx2} = wot_auth:authenticate_token(CliWebTok, web),
                    ?assertEqual(
                        {error, hardware_key_required},
                        wot_auth:check_owner_action(WebCtx2#{action_digest => <<"sha256:other">>}, <<"hw_repo">>, root, purge)
                    ),
                    ?assertEqual(
                        ok,
                        wot_auth:check_owner_action(WebCtx2#{action_digest => <<"sha256:test">>}, <<"hw_repo">>, root, purge)
                    ),
                    %% Replay immediately fails (`hardware_key_required`)
                    ?assertEqual(
                        {error, hardware_key_required},
                        wot_auth:check_owner_action(WebCtx2, <<"hw_repo">>, root, purge)
                    ),

                    %% Monotonic signCount rollback fails, revokes credential, writes audit record, and invalidates `WaTok`!
                    [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"unauthenticated">>}}, <<>>}] =
                        wot_ct_helpers:wire_call(UnixSock, #{
                            <<"v">> => 1, <<"req_id">> => <<"ux-wa-rb">>,
                            <<"op">> => <<"webauthn_cred_update_sign_count">>,
                            <<"args">> => #{<<"cred_id_sha256">> => CredShaHex, <<"sign_count">> => 2, <<"backup_state">> => false}
                        }, <<>>),
                    [{#{<<"ok">> := true, <<"data">> := #{<<"revoked">> := true}}, <<>>}] =
                        wot_ct_helpers:wire_call(UnixSock, #{
                            <<"v">> => 1, <<"req_id">> => <<"ux-wa-get-rev">>,
                            <<"op">> => <<"webauthn_cred_get">>,
                            <<"args">> => #{<<"cred_id_sha256">> => CredShaHex}
                        }, <<>>),
                    {ok, AuditEvents} = wot_audit:read_events(),
                    ?assert(lists:any(
                        fun(E) -> maps:get(<<"kind">>, E, <<>>) =:= <<"webauthn_sign_count_rollback">> end,
                        AuditEvents
                    )),
                    ?assertEqual({error, unauthenticated}, wot_auth:authenticate_token(WaTok, web))
                after
                    wot_ct_helpers:transport_close(UnixSock)
                end
        end
    after
        wot_ct_helpers:transport_close(TlsSock)
    end,
    ok.

%%--------------------------------------------------------------------
%% 16. M1: Configured `[git_bridge].mirror_roots` live `:9443` import/export
%%--------------------------------------------------------------------

t_git_mirror_roots_allowlist_and_live_export(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    MirrorRoot = proplists:get_value(mirror_root, Config),
    OutsideRoot = filename:join(TcDir, "outside"),
    SiblingRoot = filename:join(TcDir, "mirrors-evil"),
    ok = filelib:ensure_dir(filename:join(OutsideRoot, ".keep")),
    ok = filelib:ensure_dir(filename:join(SiblingRoot, ".keep")),

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"nyx">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := RevId}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"README.md">>, <<"hello live mirror\n">>, <<"init">>),
    {ok, #{<<"main_seq">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => Cid, <<"expected_change_rev">> => RevId
    }, <<>>),

    %% 1. Paths outside `mirror_roots`, sibling prefixes, `..` traversal, and unlisted HTTPS are denied.
    OutsideTarget = unicode:characters_to_binary(filename:join(OutsideRoot, "evil.git")),
    SiblingTarget = unicode:characters_to_binary(filename:join(SiblingRoot, "evil.git")),
    TravTarget = unicode:characters_to_binary(filename:join([MirrorRoot, "..", "outside", "evil.git"])),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
        <<"repo">> => Repo, <<"target">> => OutsideTarget, <<"force_with_lease">> => false
    }, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
        <<"repo">> => Repo, <<"target">> => SiblingTarget, <<"force_with_lease">> => false
    }, <<>>)),
    ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
        <<"repo">> => Repo, <<"target">> => TravTarget, <<"force_with_lease">> => false
    }, <<>>)),
    ?assertMatch({error, #{<<"code">> := <<"grant_denied">>}}, wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
        <<"repo">> => Repo, <<"target">> => <<"https://github.com/p-j-r/nyx.git">>, <<"force_with_lease">> => false
    }, <<>>)),

    %% Symlink escapes / intra-root symlinks are denied on Unix.
    case os:type() of
        {unix, _} ->
            EscapeLink = filename:join(MirrorRoot, "escape_link"),
            ok = file:make_symlink(OutsideRoot, EscapeLink),
            ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
                <<"repo">> => Repo,
                <<"target">> => unicode:characters_to_binary(filename:join(EscapeLink, "evil.git")),
                <<"force_with_lease">> => false
            }, <<>>)),
            RealSub = filename:join(MirrorRoot, "real_sub"),
            IntraLink = filename:join(MirrorRoot, "intra_link"),
            ok = filelib:ensure_dir(filename:join(RealSub, ".keep")),
            ok = file:make_symlink(RealSub, IntraLink),
            ?assertEqual({error, grant_denied}, wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
                <<"repo">> => Repo,
                <<"target">> => unicode:characters_to_binary(filename:join(IntraLink, "sub.git")),
                <<"force_with_lease">> => false
            }, <<>>));
        _ ->
            ok
    end,

    %% 2. Live `git_export` into a bare mirror under `[git_bridge].mirror_roots` succeeds over `wot_api_srv`.
    MirrorBare = filename:join([MirrorRoot, "nested", "nyx.git"]),
    MirrorBareBin = unicode:characters_to_binary(MirrorBare),
    {ok, ExportRes} = wot_api_srv:dispatch(AliceCtx, <<"git_export">>, #{
        <<"repo">> => Repo, <<"target">> => MirrorBareBin, <<"force_with_lease">> => false
    }, <<>>),
    TipGitOid = maps:get(<<"tip_git_oid">>, ExportRes),
    ?assertEqual(40, byte_size(TipGitOid)),
    ?assert(filelib:is_dir(MirrorBare)),

    %% 3. Live `git_import` from a bare repo inside `[git_bridge].mirror_roots` succeeds too.
    MirrorImpBare = filename:join(MirrorRoot, "incoming.git"),
    GitExe = case os:find_executable("git") of
        false -> ct:fail(git_executable_not_found);
        P -> P
    end,
    _ = run_exec_stdout(GitExe, ["clone", "--bare", MirrorBare, MirrorImpBare]),
    MirrorImpBin = unicode:characters_to_binary(MirrorImpBare),
    {ok, ImportRes} = wot_api_srv:dispatch(AliceCtx, <<"git_import">>, #{
        <<"repo">> => <<"nyx_imp">>, <<"url">> => MirrorImpBin, <<"incremental">> => false
    }, <<>>),
    ?assertEqual(1, maps:get(<<"main_seq_last">>, ImportRes)),
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

assert_tls_rejects_webauthn_gateway(TlsSock, CredShaHex) ->
    [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"unauthenticated">>}}, <<>>}] =
        wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"tls-wa-get">>,
            <<"op">> => <<"webauthn_cred_get">>,
            <<"args">> => #{<<"cred_id_sha256">> => CredShaHex}
        }, <<>>),
    [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"unauthenticated">>}}, <<>>}] =
        wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"tls-wa-mint">>,
            <<"op">> => <<"webauthn_session_mint">>,
            <<"args">> => #{<<"cred_id_sha256">> => CredShaHex, <<"hw_flags">> => 5}
        }, <<>>),
    ok.

encode_wotsync_pack(Objects) ->
    Items = iolist_to_binary([<<(byte_size(O)):32/big, O/binary>> || O <- Objects]),
    Body = <<"WOTSYNC1", (length(Objects)):32/big, Items/binary>>,
    <<Body/binary, (wot_ct_helpers:blake3_hash(Body))/binary>>.

build_signed_bundle(BrainId, Priv32, Cid16, RevId, Desc, OwnerUid, Objects) ->
    Pack = encode_wotsync_pack(Objects),
    Rev32 = wot_ref:parse_blake3(RevId),
    NowNs = erlang:system_time(nanosecond),
    Manifest = wot_ref:cbor_encode(#{
        0 => BrainId,
        1 => NowNs,
        2 => [0, 0],
        3 => [#{
            0 => {bytes, Cid16},
            1 => [{bytes, Rev32}],
            2 => Desc,
            3 => OwnerUid
        }],
        4 => {bytes, wot_ct_helpers:blake3_hash(Pack)}
    }),
    Sig = crypto:sign(eddsa, none, <<"wot-bundle-v1", Manifest/binary>>, [Priv32, ed25519]),
    Body = <<"GRVBNDL1",
        (byte_size(Manifest)):32/big, Manifest/binary,
        (byte_size(Sig)):16/big, Sig/binary,
        (byte_size(Pack)):64/big, Pack/binary>>,
    <<Body/binary, (wot_ct_helpers:blake3_hash(Body))/binary>>.

write_loose_object(StoreDir, ObjId, CborBytes) ->
    <<"blake3:", Hex:64/binary>> = wot_ref:format_blake3(wot_ref:parse_blake3(ObjId)),
    <<Dir2:2/binary, Rest62:62/binary>> = Hex,
    ObjPath = filename:join([StoreDir, "objects", binary_to_list(Dir2), binary_to_list(Rest62)]),
    ok = filelib:ensure_dir(ObjPath),
    ok = file:write_file(ObjPath, CborBytes).

run_wot_git_export_dry_run(LooseStoreDir, Repo, GitTargetDir, RevId) ->
    GitExe = case os:find_executable("git") of
        false -> ct:fail(git_executable_not_found);
        Path -> Path
    end,
    _ = run_exec_stdout(GitExe, ["init", "--bare", to_list(GitTargetDir)]),
    WotGitExe = wot_git_test_bin(),
    Out = run_exec_stdout(WotGitExe, [
        "export",
        "--store", to_list(LooseStoreDir),
        "--repo", to_list(Repo),
        "--target", to_list(GitTargetDir),
        "--at", "rev:" ++ to_list(RevId),
        "--dry-run"
    ]),
    Decoded = json:decode(string:trim(Out)),
    maps:get(<<"tip_git_oid">>, Decoded).

wot_git_test_bin() ->
    Exe = case os:type() of
        {win32, nt} -> "wot-git.exe";
        _ -> "wot-git"
    end,
    case code:priv_dir(wot_core) of
        PrivDir when is_list(PrivDir) ->
            Candidate = filename:join([PrivDir, "bin", Exe]),
            case filelib:is_file(Candidate) of
                true -> filename:absname(Candidate);
                false -> filename:absname(filename:join(["apps", "wot_core", "priv", "bin", Exe]))
            end;
        _ ->
            filename:absname(filename:join(["apps", "wot_core", "priv", "bin", Exe]))
    end.

run_exec_stdout(ExecPath, Args) ->
    Port = open_port(
        {spawn_executable, ExecPath},
        [{args, Args}, binary, stream, exit_status, use_stdio, hide]
    ),
    collect_port_stdout(Port, []).

collect_port_stdout(Port, Acc) ->
    receive
        {Port, {data, Chunk}} ->
            collect_port_stdout(Port, [Chunk | Acc]);
        {Port, {exit_status, 0}} ->
            iolist_to_binary(lists:reverse(Acc));
        {Port, {exit_status, Status}} ->
            ct:fail({exec_failed, Status, iolist_to_binary(lists:reverse(Acc))})
    after 30000 ->
        _ = try port_close(Port) catch _:_ -> ok end,
        ct:fail({exec_timeout, iolist_to_binary(lists:reverse(Acc))})
    end.

to_list(V) when is_list(V) ->
    V;
to_list(V) when is_binary(V) ->
    unicode:characters_to_list(V).

t_sshsig_sha512_multi_dir_approve_and_mtls_web_gateway(Config) ->
    Env = proplists:get_value(env, Config),
    TlsPort = maps:get(tls_port, Env),

    %% 1. OpenSSH default `sha512` SSHSIG login verification (`ssh-ed25519` & `sk-ssh-ed25519@openssh.com`)
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceOpenSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceOpenSsh),

    {ok, #{<<"challenge_id">> := ChalId1}} = wot_auth:auth_challenge(<<"alice">>, AliceOpenSsh),
    {ok, Msg1} = wot_auth:challenge_signing_bytes(ChalId1),
    Sha512Sig1 = sign_ed25519_sshsig_sha512(<<"wot-login-v1">>, Msg1, AlicePub, AlicePriv),
    {ok, #{<<"session_token">> := AliceTok}} = wot_auth:auth_verify(ChalId1, AliceOpenSsh, Sha512Sig1),
    {ok, AliceCtx} = wot_auth:authenticate_token(AliceTok),

    {SkPub, SkPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    SkApp = <<"ssh:wot">>,
    SkOpenSsh = local_openssh_sk_ed25519_pubkey(SkPub, SkApp),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"sk_sha512_user">>, <<"SK">>, <<"sk@wot.local">>, SkOpenSsh),
    {ok, #{<<"challenge_id">> := ChalId2}} = wot_auth:auth_challenge(<<"sk_sha512_user">>, SkOpenSsh),
    {ok, Msg2} = wot_auth:challenge_signing_bytes(ChalId2),
    Sha512SkSig = sign_sk_sshsig_sha512(<<"wot-login-v1">>, Msg2, SkPub, SkPriv, SkApp, 5, 1),
    {ok, #{<<"session_token">> := SkTok}} = wot_auth:auth_verify(ChalId2, SkOpenSsh, Sha512SkSig),
    {ok, #{hw_flags := 5}} = wot_auth:authenticate_token(SkTok),

    %% 2. Multi-directory `approve` requires ownership of ALL touched directories (`lists:all`)
    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    {CarolPub, CarolPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"carol">>, <<"Carol">>, <<"carol@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(CarolPub)),
    {ok, _, _, CarolCtx} = wot_ct_helpers:login_user_ed25519(<<"carol">>, CarolPub, CarolPriv),

    Repo = <<"multi_dir_approve_repo">>,
    RootOwners = <<"owners = [\"alice\"]\n">>,
    DirAOwners = <<"inherit = false\nowners = [\"bob\"]\n">>,
    DirBOwners1 = <<"inherit = false\nowners = [\"carol\"]\n">>,
    {ok, #{<<"change_id">> := SeedCid1, <<"rev_id">> := SeedRev1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"OWNERS">>, RootOwners, <<"root owners">>),
    {ok, #{<<"rev_id">> := SeedRev2}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, SeedCid1, undefined, <<"dir_a/OWNERS">>, DirAOwners, <<"dir_a owners">>),
    {ok, #{<<"rev_id">> := SeedRev3}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, SeedCid1, undefined, <<"dir_b/OWNERS">>, DirBOwners1, <<"dir_b owners">>),
    _ = SeedRev1,
    _ = SeedRev2,
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => SeedCid1, <<"expected_change_rev">> => SeedRev3
    }, <<>>),

    %% Change authored by Carol touching BOTH `dir_a/x.txt` (owned by Bob) and `dir_b/y.txt` (owned by Carol)
    {ok, #{<<"change_id">> := MultiCid, <<"rev_id">> := MultiRev1}} =
        wot_ct_helpers:commit_file(CarolCtx, Repo, undefined, undefined, <<"dir_a/x.txt">>, <<"a\n">>, <<"multi-dir">>),
    {ok, #{<<"rev_id">> := MultiRev2}} =
        wot_ct_helpers:commit_file(CarolCtx, Repo, MultiCid, undefined, <<"dir_b/y.txt">>, <<"b\n">>, <<"multi-dir 2">>),
    _ = MultiRev1,

    %% Bob owns `dir_a` ONLY (not `dir_b`) -> `approve` MUST be refused with `acl_denied`!
    ?assertEqual(
        {error, acl_denied},
        wot_api_srv:dispatch(BobCtx, <<"approve">>, #{
            <<"repo">> => Repo,
            <<"change_id">> => MultiCid,
            <<"revision_id">> => MultiRev2,
            <<"verdict">> => <<"approve">>
        }, <<>>)
    ),

    %% Once Bob owns BOTH `dir_a` and `dir_b`, Bob's `approve` succeeds!
    DirBOwnersBoth = <<"inherit = false\nowners = [\"bob\", \"carol\"]\n">>,
    {ok, #{<<"change_id">> := UpdOwnersCid, <<"rev_id">> := UpdOwnersRev}} =
        wot_ct_helpers:commit_file(CarolCtx, Repo, undefined, undefined, <<"dir_b/OWNERS">>, DirBOwnersBoth, <<"grant bob dir_b">>),
    {ok, _} = wot_api_srv:dispatch(CarolCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => UpdOwnersCid, <<"expected_change_rev">> => UpdOwnersRev
    }, <<>>),
    {ok, #{<<"change_id">> := MultiCid} = ApproveRes} =
        wot_api_srv:dispatch(BobCtx, <<"approve">>, #{
            <<"repo">> => Repo,
            <<"change_id">> => MultiCid,
            <<"revision_id">> => MultiRev2,
            <<"verdict">> => <<"approve">>
        }, <<>>),
    ApprovalSub = maps:get(<<"approval">>, ApproveRes, ApproveRes),
    ?assertEqual([<<"dir_a">>, <<"dir_b">>], lists:sort(maps:get(<<"approved_dirs">>, ApprovalSub, []))),

    %% 3. Remote TLS `:9443` paired `wot-web` mTLS machine client certificate gateway + revocation check
    {WebMacPub, WebMacPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:machine_pair(AliceCtx, <<"wot-web-edge-1">>, WebMacPub, [<<"host">>]),
    WebClientCert = wot_ct_helpers:make_self_signed_cert(WebMacPub, WebMacPriv),
    {ok, MtlsWebSock} = wot_ct_helpers:tls_connect(TlsPort, #{client_cert => WebClientCert}),
    try
        {ok, #{<<"code">> := WebLoginCode}} = wot_auth:mint_web_login_code(AliceCtx),
        [{#{<<"ok">> := true, <<"data">> := #{<<"session_token">> := WebTok}}, <<>>}] =
            wot_ct_helpers:wire_call(MtlsWebSock, #{
                <<"v">> => 1, <<"req_id">> => <<"mtls-redeem">>,
                <<"op">> => <<"web_login_redeem">>,
                <<"args">> => #{<<"code">> => WebLoginCode}
            }, <<>>),
        [{#{<<"ok">> := true, <<"data">> := #{<<"results">> := [#{<<"id">> := <<"b1">>, <<"ok">> := true}]}}, <<>>}] =
            wot_ct_helpers:wire_call(MtlsWebSock, #{
                <<"v">> => 1, <<"req_id">> => <<"mtls-batch">>,
                <<"op">> => <<"batch_read">>,
                <<"token">> => WebTok,
                <<"channel">> => <<"web">>,
                <<"args">> => #{
                    <<"ops">> => [
                        #{<<"id">> => <<"b1">>, <<"method">> => <<"stat">>, <<"args">> => #{<<"repo">> => Repo, <<"path">> => <<"OWNERS">>, <<"at">> => <<"main@tip">>}}
                    ]
                }
            }, <<>>),

        %% Revoking the paired `wot-web` machine immediately blocks `channel => <<"web">>` on the existing TLS socket!
        {ok, _} = wot_auth:machine_revoke(AliceCtx, <<"wot-web-edge-1">>),
        [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"unauthenticated">>}}, <<>>}] =
            wot_ct_helpers:wire_call(MtlsWebSock, #{
                <<"v">> => 1, <<"req_id">> => <<"mtls-revoked">>,
                <<"op">> => <<"auth_me">>,
                <<"token">> => WebTok,
                <<"channel">> => <<"web">>
            }, <<>>)
    after
        wot_ct_helpers:transport_close(MtlsWebSock)
    end,
    ok.

ssh_str(B) ->
    <<(byte_size(B)):32/big, B/binary>>.

local_openssh_sk_ed25519_pubkey(Pub32, App) ->
    Alg = <<"sk-ssh-ed25519@openssh.com">>,
    Blob = <<(ssh_str(Alg))/binary, (ssh_str(Pub32))/binary, (ssh_str(App))/binary>>,
    <<"sk-ssh-ed25519@openssh.com ", (base64:encode(Blob))/binary, " sk@wot.local">>.

wot_auth_armor_sshsig(Raw) ->
    B64 = base64:encode(Raw),
    <<"-----BEGIN SSH SIGNATURE-----\n", B64/binary, "\n-----END SSH SIGNATURE-----\n">>.

sign_ed25519_sshsig_sha512(Ns, Msg, Pub32, Priv32) ->
    Alg = <<"ssh-ed25519">>,
    PubBlob = <<(ssh_str(Alg))/binary, (ssh_str(Pub32))/binary>>,
    MsgHash = crypto:hash(sha512, Msg),
    ToSign = <<
        "SSHSIG",
        (ssh_str(Ns))/binary,
        (ssh_str(<<>>))/binary,
        (ssh_str(<<"sha512">>))/binary,
        (ssh_str(MsgHash))/binary
    >>,
    RawSig = crypto:sign(eddsa, none, ToSign, [Priv32, ed25519]),
    SigBlob = <<(ssh_str(Alg))/binary, (ssh_str(RawSig))/binary>>,
    Wire = <<
        "SSHSIG",
        1:32/big,
        (ssh_str(PubBlob))/binary,
        (ssh_str(Ns))/binary,
        (ssh_str(<<>>))/binary,
        (ssh_str(<<"sha512">>))/binary,
        (ssh_str(SigBlob))/binary
    >>,
    wot_auth_armor_sshsig(Wire).

sign_sk_sshsig_sha512(Ns, Msg, Pub32, Priv32, App, Flags, Counter) ->
    Alg = <<"sk-ssh-ed25519@openssh.com">>,
    PubBlob = <<(ssh_str(Alg))/binary, (ssh_str(Pub32))/binary, (ssh_str(App))/binary>>,
    MsgHash = crypto:hash(sha512, Msg),
    InnerSigned = <<
        "SSHSIG",
        (ssh_str(Ns))/binary,
        (ssh_str(<<>>))/binary,
        (ssh_str(<<"sha512">>))/binary,
        (ssh_str(MsgHash))/binary
    >>,
    AppHash = crypto:hash(sha256, App),
    ChallengeHash = crypto:hash(sha256, InnerSigned),
    SkSigned = <<AppHash:32/binary, Flags:8, Counter:32/big, ChallengeHash:32/binary>>,
    RawSig = crypto:sign(eddsa, none, SkSigned, [Priv32, ed25519]),
    SigBlob = <<(ssh_str(Alg))/binary, (ssh_str(RawSig))/binary, Flags:8, Counter:32/big>>,
    Wire = <<
        "SSHSIG",
        1:32/big,
        (ssh_str(PubBlob))/binary,
        (ssh_str(Ns))/binary,
        (ssh_str(<<>>))/binary,
        (ssh_str(<<"sha512">>))/binary,
        (ssh_str(SigBlob))/binary
    >>,
    wot_auth_armor_sshsig(Wire).
