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
    t_fail_closed_authz_and_security_guards/1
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
        t_fail_closed_authz_and_security_guards
    ].

init_per_suite(Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    Config.

end_per_suite(_Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    ok.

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
    [UserRec] = ets:lookup(wot_auth_users, <<"alice">>),
    true = ets:insert(wot_auth_users, setelement(4, UserRec, <<"alice-new-email@changed.example">>)),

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
%% Helpers
%%--------------------------------------------------------------------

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
    WotGitExe = filename:absname(to_list(wot_port:git_bin())),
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
