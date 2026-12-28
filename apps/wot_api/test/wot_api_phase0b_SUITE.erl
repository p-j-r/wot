%%%-------------------------------------------------------------------
%%% @doc Phase 0B Common Test suite for `wot_api_srv`:
%%% - `maybe_derive_fence/1` resolving `main@tip`, `main`, `@`, and
%%%   `undefined` against `wot_ref` (`main_seq = 0` safe no-op, landed
%%%   `main@N` fenced via `wot_derive:fence/3`)
%%% - Concurrent read-plane routing via `wot_port:read_sock_path/0`
%%%   while `wot_engine_port` is stalled/suspended (including multi-frame
%%%   `read` chunks), plus clean fallback to `wot_engine_port` when
%%%   `read_sock_path` is `undefined` or unreachable
%%% - Phase 1/2 method registration (`map`, `impact`, `symbols_ingest`),
%%%   filter-glob validation, and ACL grant narrowing.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_api_phase0b_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    suite/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2,
    t_maybe_derive_fence_main_tip_and_zero_seq/1,
    t_read_sock_concurrent_while_engine_port_stalled_and_fallback/1,
    t_phase1_methods_routing_globs_and_acl_narrowing/1,
    t_impact_live_radar_fusion_dedup_and_acl_grant_filtering/1,
    t_auth_me_session_context_and_large_stream_port_and_api_srv/1
]).

%% Exported for EUnit wrapper
-export([run_standalone_testcase/1]).

suite() ->
    [{timetrap, {minutes, 2}}].

all() ->
    [
        t_maybe_derive_fence_main_tip_and_zero_seq,
        t_read_sock_concurrent_while_engine_port_stalled_and_fallback,
        t_phase1_methods_routing_globs_and_acl_narrowing,
        t_impact_live_radar_fusion_dedup_and_acl_grant_filtering,
        t_auth_me_session_context_and_large_stream_port_and_api_srv
    ].

init_per_suite(Config) ->
    stop_all_wot_apps(),
    Config.

end_per_suite(_Config) ->
    stop_all_wot_apps(),
    ok.

init_per_testcase(TC, Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    TcDir = filename:join(PrivDir, atom_to_list(TC) ++ "_" ++ unique_suffix()),
    Env = start_test_env(TcDir),
    [{env, Env}, {tc_dir, TcDir} | Config].

end_per_testcase(_TC, Config) ->
    Env = proplists:get_value(env, Config),
    stop_test_env(Env),
    ok.

run_standalone_testcase(FunName) ->
    BaseDir = filename:join("/tmp", "wot_p0b_" ++ atom_to_list(FunName) ++ "_" ++ unique_suffix()),
    Env = start_test_env(BaseDir),
    try
        ?MODULE:FunName([{env, Env}, {tc_dir, BaseDir}])
    after
        stop_test_env(Env),
        _ = file:del_dir_r(BaseDir)
    end.

%%--------------------------------------------------------------------
%% 1. `maybe_derive_fence` with `main@tip`, `main`, `@`, `undefined`
%%--------------------------------------------------------------------

t_maybe_derive_fence_main_tip_and_zero_seq(_Config) ->
    AliceCtx = init_alice_ctx(),

    %% A. Repo with `main_seq = 0` (no landings yet): `maybe_derive_fence` must NOT fail or block
    EmptyRepo = <<"empty_fence_repo">>,
    T0 = erlang:monotonic_time(millisecond),
    _ = wot_api_srv:dispatch(AliceCtx, <<"list">>, #{
        <<"repo">> => EmptyRepo,
        <<"dir">> => <<>>,
        <<"at">> => <<"main@tip">>
    }, <<>>),
    EmptyElapsed = erlang:monotonic_time(millisecond) - T0,
    ?assert(EmptyElapsed < 200),
    ?assertEqual({ok, 0}, wot_derive:current_seq(EmptyRepo)),

    %% B. Land `main@1` directly (without running `derive_step` yet)
    Repo = <<"fence_tip_repo">>,
    {ok, #{<<"change_id">> := Cid1, <<"rev_id">> := Rev1}} = commit_single_file(
        AliceCtx,
        Repo,
        <<"src/lib.rs">>,
        <<"pub fn fenced_tip_fn() -> &'static str { \"FENCE_TIP_OK\" }\n">>,
        <<"seed main@1">>
    ),
    {ok, #{<<"main_seq">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo,
        <<"change_id">> => Cid1,
        <<"expected_change_rev">> => Rev1
    }, <<>>),
    ?assertMatch({ok, #{seq := 1}}, wot_ref:head(Repo, <<"main">>)),

    %% Set a 600ms fence window and verify a `search` at `main@tip` waits on `wot_derive`
    %% and unblocks EARLY (~40ms) as soon as `wot_derive:derive_step(Repo, 1)` completes!
    ok = application:set_env(wot_core, derive_fence_timeout_ms, 600),
    Parent = self(),
    spawn_link(fun() ->
        StartMs = erlang:monotonic_time(millisecond),
        Res = wot_api_srv:dispatch(AliceCtx, <<"search">>, #{
            <<"repo">> => Repo,
            <<"regex">> => <<"FENCE_TIP_OK">>,
            <<"at">> => <<"main@tip">>
        }, <<>>),
        ElapsedMs = erlang:monotonic_time(millisecond) - StartMs,
        Parent ! {tip_search_done, Res, ElapsedMs}
    end),
    timer:sleep(40),
    {ok, 1} = wot_derive:derive_step(Repo, 1),
    receive
        {tip_search_done, {ok, #{<<"hits">> := Hits}}, Elapsed} ->
            ?assert(Elapsed >= 25),
            ?assert(Elapsed < 400),
            ?assert(lists:any(fun(H) -> maps:get(<<"path">>, H) =:= <<"src/lib.rs">> end, Hits))
    after 3000 ->
        ct:fail(fence_main_tip_timeout)
    end,

    %% C. Land `main@2` and verify `at => undefined` (defaulting to `main@tip`) also fences `main@2`!
    {ok, #{<<"change_id">> := Cid2, <<"rev_id">> := Rev2}} = commit_single_file(
        AliceCtx,
        Repo,
        <<"src/second.rs">>,
        <<"pub fn second_fn() -> u32 { 2 }\n">>,
        <<"seed main@2">>
    ),
    {ok, #{<<"main_seq">> := 2}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo,
        <<"change_id">> => Cid2,
        <<"expected_change_rev">> => Rev2
    }, <<>>),
    spawn_link(fun() ->
        StartMs2 = erlang:monotonic_time(millisecond),
        %% `log` with `at` omitted (`undefined`) triggers `maybe_derive_fence` on `main@2`
        Res2 = wot_api_srv:dispatch(AliceCtx, <<"log">>, #{
            <<"repo">> => Repo,
            <<"revset_or_path">> => <<"ancestors(main@tip)">>
        }, <<>>),
        Elapsed2 = erlang:monotonic_time(millisecond) - StartMs2,
        Parent ! {undef_at_done, Res2, Elapsed2}
    end),
    timer:sleep(40),
    {ok, 2} = wot_derive:derive_step(Repo, 2),
    receive
        {undef_at_done, {ok, #{<<"entries">> := Entries}}, Elapsed2} ->
            ?assert(Elapsed2 >= 25),
            ?assert(Elapsed2 < 400),
            ?assert(length(Entries) >= 2)
    after 3000 ->
        ct:fail(fence_undef_at_timeout)
    end,
    ok = application:set_env(wot_core, derive_fence_timeout_ms, 250),
    ok.

%%--------------------------------------------------------------------
%% 2. Concurrent `--read-sock` routing while `wot_engine_port` is stalled
%%    + clean fallback when `read_sock_path` is `undefined` or missing
%%--------------------------------------------------------------------

t_read_sock_concurrent_while_engine_port_stalled_and_fallback(_Config) ->
    AliceCtx = init_alice_ctx(),
    Repo = <<"read_plane_repo">>,

    SrcBytes = <<"pub fn concurrent_read() -> &'static str { \"READ_PLANE_FAST\" }\n">>,
    {ok, #{<<"change_id">> := Cid1, <<"rev_id">> := Rev1}} = commit_single_file(
        AliceCtx,
        Repo,
        <<"src/lib.rs">>,
        SrcBytes,
        <<"add lib.rs">>
    ),
    {ok, #{<<"main_seq">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo,
        <<"change_id">> => Cid1,
        <<"expected_change_rev">> => Rev1
    }, <<>>),

    %% Also commit & land a 200 KiB multi-chunk file (4 Bao chunks of 64 KiB) to verify
    %% multi-frame `read` responses over `--read-sock`!
    MultiBin = iolist_to_binary([<<((I * 31 + 7) band 16#ff)>> || I <- lists:seq(1, 200000)]),
    {ok, #{<<"change_id">> := Cid2, <<"rev_id">> := Rev2}} = commit_single_file(
        AliceCtx,
        Repo,
        <<"assets/multi.bin">>,
        MultiBin,
        <<"add multi.bin">>
    ),
    {ok, #{<<"main_seq">> := 2}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo,
        <<"change_id">> => Cid2,
        <<"expected_change_rev">> => Rev2
    }, <<>>),
    {ok, 2} = wot_derive:derive_step(Repo, 2),
    {ok, #{seq := 2}} = wot_ref:head(Repo, <<"main">>),

    case os:type() of
        {win32, nt} ->
            %% On Windows, Erlang `gen_tcp` local sockets are unavailable so `wot_api_srv`
            %% cleanly falls back to `wot_engine_port`.
            {ok, #{<<"entries">> := WinEntries}} = wot_api_srv:dispatch(AliceCtx, <<"list">>, #{
                <<"repo">> => Repo, <<"dir">> => <<>>, <<"at">> => <<"main@tip">>
            }, <<>>),
            ?assert(length(WinEntries) >= 2);
        _ ->
            OrigSockPath = wot_port:read_sock_path(),
            ?assert(is_list(OrigSockPath) andalso OrigSockPath =/= ""),
            EnginePid = whereis(wot_engine_port),
            ?assert(is_pid(EnginePid)),

            %% Completely suspend `wot_engine_port` so any attempt to route through
            %% `wot_port:call(wot_engine_port, ...)` would hang!
            ok = sys:suspend(EnginePid),
            try
                Parent = self(),
                Workers = lists:seq(1, 12),
                lists:foreach(
                    fun(Idx) ->
                        spawn_link(fun() ->
                            Res = run_concurrent_read_op(Idx rem 4, AliceCtx, Repo),
                            Parent ! {read_worker_done, Idx, Res}
                        end)
                    end,
                    Workers
                ),
                lists:foreach(
                    fun(Idx) ->
                        receive
                            {read_worker_done, Idx, WorkerRes} ->
                                verify_concurrent_read_op(Idx rem 4, WorkerRes, byte_size(MultiBin))
                        after 5000 ->
                            ct:fail({stalled_read_worker, Idx})
                        end
                    end,
                    Workers
                )
            after
                ok = sys:resume(EnginePid)
            end,

            %% Clean fallback 1: `read_sock_path` is `undefined`
            _ = persistent_term:erase({wot_port, read_sock_path, wot_engine_port}),
            try
                ?assertEqual(undefined, wot_port:read_sock_path()),
                {ok, #{<<"hits">> := FallbackHits1}} = wot_api_srv:dispatch(AliceCtx, <<"search">>, #{
                    <<"repo">> => Repo,
                    <<"regex">> => <<"READ_PLANE_FAST">>,
                    <<"at">> => <<"main@tip">>
                }, <<>>),
                ?assertEqual(1, length(FallbackHits1)),
                {ok, ReadHdrFb, ExtraFb} = wot_api_srv:dispatch(AliceCtx, <<"read">>, #{
                    <<"repo">> => Repo,
                    <<"path">> => <<"assets/multi.bin">>,
                    <<"at">> => <<"main@tip">>
                }, <<>>),
                ?assertEqual(4, maps:get(<<"chunks">>, ReadHdrFb)),
                ?assertEqual(4, length(ExtraFb))
            after
                persistent_term:put({wot_port, read_sock_path, wot_engine_port}, OrigSockPath)
            end,

            %% Clean fallback 2: `read_sock_path` points to a missing socket (`enoent`)
            MissingSock = OrigSockPath ++ ".missing",
            persistent_term:put({wot_port, read_sock_path, wot_engine_port}, MissingSock),
            try
                {ok, #{<<"entries">> := FallbackEntries2}} = wot_api_srv:dispatch(AliceCtx, <<"list">>, #{
                    <<"repo">> => Repo,
                    <<"dir">> => <<"src">>,
                    <<"at">> => <<"main@tip">>
                }, <<>>),
                ?assertEqual([<<"lib.rs">>], [maps:get(<<"name">>, E) || E <- FallbackEntries2])
            after
                persistent_term:put({wot_port, read_sock_path, wot_engine_port}, OrigSockPath)
            end
    end,
    ok.

run_concurrent_read_op(0, Ctx, Repo) ->
    wot_api_srv:dispatch(Ctx, <<"search">>, #{
        <<"repo">> => Repo,
        <<"regex">> => <<"READ_PLANE_FAST">>,
        <<"at">> => <<"main@tip">>
    }, <<>>);
run_concurrent_read_op(1, Ctx, Repo) ->
    wot_api_srv:dispatch(Ctx, <<"read">>, #{
        <<"repo">> => Repo,
        <<"path">> => <<"assets/multi.bin">>,
        <<"at">> => <<"main@tip">>
    }, <<>>);
run_concurrent_read_op(2, Ctx, Repo) ->
    wot_api_srv:dispatch(Ctx, <<"list">>, #{
        <<"repo">> => Repo,
        <<"dir">> => <<>>,
        <<"at">> => <<"main@tip">>
    }, <<>>);
run_concurrent_read_op(3, Ctx, Repo) ->
    wot_api_srv:dispatch(Ctx, <<"blame">>, #{
        <<"repo">> => Repo,
        <<"path">> => <<"src/lib.rs">>,
        <<"at">> => <<"main@tip">>
    }, <<>>).

verify_concurrent_read_op(0, {ok, #{<<"hits">> := Hits}}, _ExpectedSize) ->
    ?assertEqual(1, length(Hits)),
    ?assertEqual(<<"src/lib.rs">>, maps:get(<<"path">>, hd(Hits)));
verify_concurrent_read_op(1, {ok, Hdr, ExtraFrames}, ExpectedSize) ->
    ?assertEqual(4, maps:get(<<"chunks">>, Hdr)),
    ?assertEqual(ExpectedSize, maps:get(<<"total_len">>, Hdr, maps:get(<<"size">>, Hdr, ExpectedSize))),
    ?assertEqual(4, length(ExtraFrames));
verify_concurrent_read_op(2, {ok, #{<<"entries">> := Entries}}, _ExpectedSize) ->
    Names = lists:sort([maps:get(<<"name">>, E) || E <- Entries]),
    ?assertEqual([<<"assets">>, <<"src">>], Names);
verify_concurrent_read_op(3, {ok, #{<<"lines">> := Lines}}, _ExpectedSize) ->
    ?assertEqual(1, length(Lines)).

%%--------------------------------------------------------------------
%% 3. Phase 1/2 methods (`map`, `impact`, `symbols_ingest`), filter globs,
%%    and `apply_repo_acls_to_grant` narrowing over `--read-sock`
%%--------------------------------------------------------------------

t_phase1_methods_routing_globs_and_acl_narrowing(Config) ->
    Env = proplists:get_value(env, Config),
    AclsPath = maps:get(acls_path, Env),
    AuditDir = maps:get(audit_dir, Env),
    {AliceTok, AliceCtx} = init_alice_token_and_ctx(),

    {BobPub, BobPriv} = crypto:generate_key(eddsa, ed25519),
    BobSsh = openssh_pubkey(BobPub),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, BobSsh),
    {BobTok, BobCtx} = login_keypair(<<"bob">>, BobPub, BobPriv),

    Repo = <<"graph_acl_repo">>,
    AclToml = <<
        "[repos.graph_acl_repo]\n"
        "rules = [\n"
        "  { path_prefix = \"crates/public\", read = [\"*\"], write = [\"*\"] },\n"
        "  { path_prefix = \"crates/secret\", read = [\"alice\"], write = [\"alice\"] }\n"
        "]\n"
    >>,
    ok = file:write_file(AclsPath, AclToml),
    {ok, _} = wot_auth:reload_acls(AliceCtx, AclsPath),

    %% Delegate a `read_only` agent session for Bob scoped to `crates`
    {ok, #{<<"session_token">> := BobRoAgentTok}} = wot_auth:session_delegate(BobTok, #{
        repos => [Repo],
        profile => read_only,
        ro => [<<"crates">>],
        rw => []
    }, 600),
    {ok, #{<<"session_token">> := AliceRoAgentTok}} = wot_auth:session_delegate(AliceTok, #{
        repos => [Repo],
        profile => read_only,
        ro => [<<>>],
        rw => []
    }, 600),

    %% 1. Ingress path/glob validation & ACL checks BEFORE hitting engine:
    ?assertEqual(
        {error, path_invalid},
        wot_api_srv:dispatch(BobCtx, <<"map">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates/../secret/*.rs">>]
        }, <<>>)
    ),
    ?assertEqual(
        {error, path_invalid},
        wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates\\public\\*.rs">>]
        }, <<>>)
    ),
    ?assertEqual(
        {error, acl_denied},
        wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates/secret/*.rs">>]
        }, <<>>)
    ),
    %% `symbols_ingest` is mutating -> rejected for `read_only` agent session!
    ?assertEqual(
        {error, grant_denied},
        wot_api_srv:dispatch(AliceRoAgentTok, <<"symbols_ingest">>, #{
            <<"repo">> => Repo
        }, <<>>)
    ),

    %% 2. On Unix, spin up a mock `--read-sock` echo server to verify `map` and `impact`
    %%    route over `--read-sock` with ACL-narrowed `caller_principal` grants and filter globs!
    case os:type() of
        {win32, nt} ->
            ok;
        _ ->
            OrigSock = wot_port:read_sock_path(),
            MockSock = short_sock_path("wot_mock_rs"),
            {ok, MockStop} = start_mock_read_sock_server(MockSock),
            persistent_term:put({wot_port, read_sock_path, wot_engine_port}, MockSock),
            try
                %% Bob's `read_only` agent calling `map` with filter glob `crates/*/src/*.rs`
                {ok, MapEcho} = wot_api_srv:dispatch(BobRoAgentTok, <<"map">>, #{
                    <<"repo">> => Repo,
                    <<"paths">> => [<<"crates/*/src/*.rs">>]
                }, <<>>),
                ?assertEqual(<<"map">>, maps:get(<<"echo_method">>, MapEcho)),
                ?assertEqual([<<"crates/*/src/*.rs">>], maps:get(<<"paths">>, maps:get(<<"echo_args">>, MapEcho))),
                PrincipalJson = json:decode(maps:get(<<"echo_principal">>, MapEcho)),
                GrantMap = maps:get(<<"grant">>, PrincipalJson),
                ?assert(lists:member(<<"crates/secret">>, maps:get(<<"deny_prefixes">>, GrantMap))),
                ?assertEqual([<<"crates/public">>], maps:get(<<"ro_prefixes">>, GrantMap)),

                %% Bob calling `impact` with root wildcard `*.rs`
                {ok, ImpactEcho} = wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
                    <<"repo">> => Repo,
                    <<"paths">> => [<<"*.rs">>]
                }, <<>>),
                ?assertEqual(<<"impact">>, maps:get(<<"echo_method">>, ImpactEcho)),
                BobPrincipal = json:decode(maps:get(<<"echo_principal">>, ImpactEcho)),
                BobGrant = maps:get(<<"grant">>, BobPrincipal),
                ?assert(lists:member(<<"crates/secret">>, maps:get(<<"deny_prefixes">>, BobGrant))),
                ?assertEqual([<<"crates/public">>], maps:get(<<"ro_prefixes">>, BobGrant)),

                %% Unwritable `audit_dir` blocks mutating `symbols_ingest` fail-closed (`audit_failed`),
                %% while read-only `map` and `impact` continue to succeed!
                ok = file:change_mode(AuditDir, 8#0500),
                try
                    ?assertEqual(
                        {error, audit_failed},
                        wot_api_srv:dispatch(AliceCtx, <<"symbols_ingest">>, #{<<"repo">> => Repo}, <<>>)
                    ),
                    ?assertMatch(
                        {ok, #{<<"echo_method">> := <<"map">>}},
                        wot_api_srv:dispatch(AliceRoAgentTok, <<"map">>, #{<<"repo">> => Repo}, <<>>)
                    )
                after
                    ok = file:change_mode(AuditDir, 8#0755)
                end
            after
                MockStop(),
                case OrigSock of
                    undefined -> _ = persistent_term:erase({wot_port, read_sock_path, wot_engine_port});
                    _ -> persistent_term:put({wot_port, read_sock_path, wot_engine_port}, OrigSock)
                end
            end
    end,
    ok.

%%--------------------------------------------------------------------
%% 4. Live `wot_radar` fusion on `impact`: expanded blast-radius collision
%%    detection, deduplication, and ACL + `DelegationGrant` zero-leak filtering
%%--------------------------------------------------------------------

t_impact_live_radar_fusion_dedup_and_acl_grant_filtering(Config) ->
    Env = proplists:get_value(env, Config),
    AclsPath = maps:get(acls_path, Env),
    {_AliceTok, AliceCtx} = init_alice_token_and_ctx(),

    {BobPub, BobPriv} = crypto:generate_key(eddsa, ed25519),
    BobSsh = openssh_pubkey(BobPub),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, BobSsh),
    {BobTok, BobCtx} = login_keypair(<<"bob">>, BobPub, BobPriv),

    Repo = <<"impact_radar_repo">>,
    AclToml = <<
        "[repos.impact_radar_repo]\n"
        "rules = [\n"
        "  { path_prefix = \"crates/public\", read = [\"*\"], write = [\"*\"] },\n"
        "  { path_prefix = \"crates/secret\", read = [\"alice\"], write = [\"alice\"] }\n"
        "]\n"
    >>,
    ok = file:write_file(AclsPath, AclToml),
    {ok, _} = wot_auth:reload_acls(AliceCtx, AclsPath),

    %% Delegate a `read_only` agent session for Bob scoped strictly to `crates/public/app`
    %% (so `crates/public/other` is ACL-allowed for Bob, but Grant-denied for this agent!).
    {ok, #{<<"session_token">> := BobAppAgentTok}} = wot_auth:session_delegate(BobTok, #{
        repos => [Repo],
        profile => read_only,
        ro => [<<"crates/public/app">>],
        rw => []
    }, 600),

    %% Populate live `wot_radar` workspace activity (with explicit `radar_mock_enabled = true`):
    ok = application:set_env(wot_api, radar_mock_enabled, true),
    %% 1. `ws_expanded_app` edits `crates/public/app/handler.rs` (NOT the initial requested
    %%    `crates/public/app/core.rs`, but an expanded caller path in `impact` `nodes`!).
    ok = wot_radar:update_workspace(<<"ws_expanded_app">>, Repo, [
        <<"crates/public/app/handler.rs">>
    ]),
    %% 2. `ws_mixed_other_and_secret` edits both a Bob-readable (but agent-grant-denied) path
    %%    and an ACL-denied `crates/secret/vault.rs` path.
    ok = wot_radar:update_workspace(<<"ws_mixed_other_and_secret">>, Repo, [
        <<"crates/public/other/consumer.rs">>,
        <<"crates/secret/vault.rs">>
    ]),
    %% 3. `ws_secret_only` edits ONLY an ACL-denied path `crates/secret/internal_caller.rs`.
    ok = wot_radar:update_workspace(<<"ws_secret_only">>, Repo, [
        <<"crates/secret/internal_caller.rs">>
    ]),

    OpenChangeCid = <<"01900000-0000-7000-8000-000000000001">>,
    HandlerFun = fun(<<"impact">>, Args, _Principal) ->
        case maps:get(<<"paths">>, Args, []) of
            [<<"crates/public/app/only_core.rs">>] ->
                #{
                    <<"schema_version">> => 1,
                    <<"repo">> => Repo,
                    <<"nodes">> => [
                        #{<<"kind">> => <<"file">>, <<"path">> => <<"crates/public/app/only_core.rs">>},
                        #{<<"kind">> => <<"symbol">>, <<"path">> => <<"crates/public/app/handler.rs">>, <<"name">> => <<"handle_req">>}
                    ],
                    <<"radar_warnings">> => []
                };
            [<<"crates/public/app/core.rs">>] ->
                #{
                    <<"schema_version">> => 1,
                    <<"repo">> => Repo,
                    <<"radar_status">> => <<"brain_offline">>,
                    <<"nodes">> => [
                        #{<<"kind">> => <<"package">>, <<"path">> => <<"crates">>},
                        #{<<"kind">> => <<"file">>, <<"path">> => <<"crates/public/app/core.rs">>},
                        #{<<"kind">> => <<"symbol">>, <<"path">> => <<"crates/public/app/handler.rs">>, <<"name">> => <<"handle_req">>},
                        #{<<"kind">> => <<"symbol">>, <<"path">> => <<"crates/public/app/handler.rs">>, <<"name">> => <<"handle_admin">>}
                    ],
                    <<"radar_warnings">> => [
                        #{
                            <<"change_id">> => OpenChangeCid,
                            <<"prefix">> => <<"0190">>,
                            <<"owner">> => <<"carol">>,
                            <<"by">> => <<"user:carol">>,
                            <<"paths">> => [<<"crates/public/app/core.rs">>],
                            <<"last_ns">> => 100
                        },
                        %% Duplicate open-change hit for same `(change_id, path, owner)` -> must deduplicate!
                        #{
                            <<"change_id">> => OpenChangeCid,
                            <<"prefix">> => <<"0190">>,
                            <<"owner">> => <<"carol">>,
                            <<"by">> => <<"user:carol">>,
                            <<"paths">> => [<<"crates/public/app/core.rs">>],
                            <<"last_ns">> => 200
                        },
                        %% Defense-in-depth: ACL-denied engine warning -> must never leak!
                        #{
                            <<"change_id">> => <<"01900000-0000-7000-8000-000000000099">>,
                            <<"owner">> => <<"alice">>,
                            <<"paths">> => [<<"crates/secret/vault.rs">>]
                        }
                    ]
                };
            [<<"crates/public/app/handler.rs">>] ->
                %% Empty `nodes` -> verifies fallback to `Args` `paths`!
                #{
                    <<"schema_version">> => 1,
                    <<"repo">> => Repo,
                    <<"nodes">> => [],
                    <<"radar_warnings">> => []
                };
            [] ->
                %% Empty `nodes` AND empty `Args` `paths` -> must NOT wildcard-match all repo workspaces!
                #{
                    <<"schema_version">> => 1,
                    <<"repo">> => Repo,
                    <<"nodes">> => [],
                    <<"radar_warnings">> => []
                }
        end
    end,

    with_mock_engine_handler(HandlerFun, fun() ->
        %% A0. Expanded blast-radius path (`only_core.rs` -> `nodes` expands to `handler.rs`):
        %%     `ws_expanded_app` (editing `handler.rs`) IS fused, while unrelated readable
        %%     `ws_mixed_other_and_secret` (`consumer.rs`) is NOT matched!
        {ok, ExpandedOnlyImpact} = wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates/public/app/only_core.rs">>]
        }, <<>>),
        ?assertEqual(<<"ok">>, maps:get(<<"radar_status">>, ExpandedOnlyImpact)),
        ExpandedOnlyWarnings = maps:get(<<"radar_warnings">>, ExpandedOnlyImpact),
        ?assertEqual(1, length(ExpandedOnlyWarnings)),
        ?assertEqual(<<"ws_expanded_app">>, maps:get(<<"ws_id">>, hd(ExpandedOnlyWarnings))),
        ?assertEqual([<<"crates/public/app/handler.rs">>], maps:get(<<"paths">>, hd(ExpandedOnlyWarnings))),

        %% A. Bob user session across broader cone (`crates`):
        %%    - Expanded `crates/public/app/handler.rs` collision (`ws_expanded_app`) is fused!
        %%    - `ws_mixed_other_and_secret` has `crates/secret/vault.rs` stripped cleanly!
        %%    - `ws_secret_only` is completely omitted!
        %%    - Duplicate open-change warning is deduplicated to 1 entry in stable order!
        {ok, BobImpact} = wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates/public/app/core.rs">>]
        }, <<>>),
        ?assertEqual(<<"ok">>, maps:get(<<"radar_status">>, BobImpact)),
        BobWarnings = maps:get(<<"radar_warnings">>, BobImpact),
        BobWsHits = [W || W <- BobWarnings, maps:is_key(<<"ws_id">>, W)],
        BobChangeHits = [W || W <- BobWarnings, maps:is_key(<<"change_id">>, W)],

        ?assertEqual(
            [<<"ws_expanded_app">>, <<"ws_mixed_other_and_secret">>],
            lists:sort([maps:get(<<"ws_id">>, W) || W <- BobWsHits])
        ),
        [ExpandedHit] = [W || W <- BobWsHits, maps:get(<<"ws_id">>, W) =:= <<"ws_expanded_app">>],
        ?assertEqual([<<"crates/public/app/handler.rs">>], maps:get(<<"paths">>, ExpandedHit)),

        [MixedHit] = [W || W <- BobWsHits, maps:get(<<"ws_id">>, W) =:= <<"ws_mixed_other_and_secret">>],
        ?assertEqual([<<"crates/public/other/consumer.rs">>], maps:get(<<"paths">>, MixedHit)),

        ?assertEqual(1, length(BobChangeHits)),
        ?assertEqual(OpenChangeCid, maps:get(<<"change_id">>, hd(BobChangeHits))),
        %% Stable ordering: live `wot_radar` hits precede engine open-change warnings
        ?assertEqual(OpenChangeCid, maps:get(<<"change_id">>, lists:last(BobWarnings), undefined)),
        %% Zero secret substring anywhere in serialized JSON response
        BobEncoded = iolist_to_binary(json:encode(BobImpact)),
        ?assertEqual(nomatch, binary:match(BobEncoded, <<"crates/secret">>)),
        ?assertEqual(nomatch, binary:match(BobEncoded, <<"ws_secret_only">>)),

        %% B. Bob's scoped `DelegationGrant` agent (`ro => [<<"crates/public/app">>]`):
        %%    - `crates/public/other/consumer.rs` is ALSO stripped (Grant-denied!), so
        %%      `ws_mixed_other_and_secret` is completely omitted!
        {ok, AgentImpact} = wot_api_srv:dispatch(BobAppAgentTok, <<"impact">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates/public/app/core.rs">>]
        }, <<>>),
        ?assertEqual(<<"ok">>, maps:get(<<"radar_status">>, AgentImpact)),
        AgentWarnings = maps:get(<<"radar_warnings">>, AgentImpact),
        ?assertEqual(2, length(AgentWarnings)),
        ?assertEqual(<<"ws_expanded_app">>, maps:get(<<"ws_id">>, hd(AgentWarnings))),
        ?assertEqual(OpenChangeCid, maps:get(<<"change_id">>, lists:nth(2, AgentWarnings))),
        AgentEncoded = iolist_to_binary(json:encode(AgentImpact)),
        ?assertEqual(nomatch, binary:match(AgentEncoded, <<"crates/public/other">>)),
        ?assertEqual(nomatch, binary:match(AgentEncoded, <<"crates/secret">>)),

        %% C. Fallback `Args` `paths` when `nodes` is empty, plus empty-impact safety:
        {ok, FallbackImpact} = wot_api_srv:dispatch(BobAppAgentTok, <<"impact">>, #{
            <<"repo">> => Repo,
            <<"paths">> => [<<"crates/public/app/handler.rs">>]
        }, <<>>),
        ?assertEqual(<<"ok">>, maps:get(<<"radar_status">>, FallbackImpact)),
        FallbackWarnings = maps:get(<<"radar_warnings">>, FallbackImpact),
        ?assertEqual(1, length(FallbackWarnings)),
        ?assertEqual(<<"ws_expanded_app">>, maps:get(<<"ws_id">>, hd(FallbackWarnings))),

        {ok, EmptyImpact} = wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
            <<"repo">> => Repo
        }, <<>>),
        ?assertEqual(<<"ok">>, maps:get(<<"radar_status">>, EmptyImpact)),
        ?assertEqual([], maps:get(<<"radar_warnings">>, EmptyImpact)),

        %% D. `wot_radar` unavailable (`undefined`): preserves engine `radar_status` or
        %%    falls back to `<<"radar_unavailable">>` cleanly without crashing!
        RadarPid = whereis(wot_radar),
        ?assert(is_pid(RadarPid)),
        true = unregister(wot_radar),
        try
            {ok, NoRadar1} = wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
                <<"repo">> => Repo,
                <<"paths">> => [<<"crates/public/app/core.rs">>]
            }, <<>>),
            ?assertEqual(<<"brain_offline">>, maps:get(<<"radar_status">>, NoRadar1)),
            ?assertEqual(1, length(maps:get(<<"radar_warnings">>, NoRadar1))),

            {ok, NoRadar2} = wot_api_srv:dispatch(BobCtx, <<"impact">>, #{
                <<"repo">> => Repo
            }, <<>>),
            ?assertEqual(<<"radar_unavailable">>, maps:get(<<"radar_status">>, NoRadar2)),
            ?assertEqual([], maps:get(<<"radar_warnings">>, NoRadar2))
        after
            true = register(wot_radar, RadarPid)
        end
    end),
    ok.

%%--------------------------------------------------------------------
%% Mock `--read-sock` Unix domain socket / `wot_engine_port` stub
%%--------------------------------------------------------------------

with_mock_engine_handler(HandlerFun, BodyFun) ->
    case os:type() of
        {win32, nt} ->
            OrigPort = whereis(wot_engine_port),
            case is_pid(OrigPort) of
                true -> true = unregister(wot_engine_port);
                false -> ok
            end,
            StubPid = spawn_link(fun() -> mock_port_stub_loop(HandlerFun) end),
            true = register(wot_engine_port, StubPid),
            try
                BodyFun()
            after
                try unregister(wot_engine_port) catch _:_ -> ok end,
                unlink(StubPid),
                exit(StubPid, kill),
                case is_pid(OrigPort) of
                    true -> true = register(wot_engine_port, OrigPort);
                    false -> ok
                end
            end;
        _ ->
            OrigSock = wot_port:read_sock_path(),
            MockSock = short_sock_path("wot_mock_imp"),
            {ok, MockStop} = start_mock_read_sock_server(MockSock, HandlerFun),
            persistent_term:put({wot_port, read_sock_path, wot_engine_port}, MockSock),
            try
                BodyFun()
            after
                MockStop(),
                case OrigSock of
                    undefined -> _ = persistent_term:erase({wot_port, read_sock_path, wot_engine_port});
                    _ -> persistent_term:put({wot_port, read_sock_path, wot_engine_port}, OrigSock)
                end
            end
    end.

mock_port_stub_loop(HandlerFun) ->
    receive
        {'$gen_call', From, {port_call, ReqId, _Op, _Method, _Dir, [FirstFrame | _], _TimeoutMs}} ->
            {ok, {HdrMap, _Payload}, _Rest} = wot_port:decode_frame_prefix(iolist_to_binary(FirstFrame)),
            Method = maps:get(<<"method">>, HdrMap, <<>>),
            Args = maps:get(<<"args">>, HdrMap, #{}),
            Principal = maps:get(<<"caller_principal">>, HdrMap, #{}),
            ReplyHdr = #{
                <<"v">> => 1,
                <<"req_id">> => ReqId,
                <<"ok">> => true,
                <<"data">> => HandlerFun(Method, Args, Principal)
            },
            gen_server:reply(From, {ok, ReplyHdr, <<>>, []}),
            mock_port_stub_loop(HandlerFun)
    end.

start_mock_read_sock_server(SockPath) ->
    start_mock_read_sock_server(SockPath, fun(Method, Args, Principal) ->
        #{
            <<"echo_method">> => Method,
            <<"echo_args">> => Args,
            <<"echo_principal">> => Principal
        }
    end).

start_mock_read_sock_server(SockPath, HandlerFun) ->
    _ = file:delete(SockPath),
    {ok, LSock} = gen_tcp:listen(0, [{ifaddr, {local, SockPath}}, binary, {active, false}, {packet, raw}]),
    Acceptor = spawn_link(fun() -> mock_accept_loop(LSock, HandlerFun) end),
    StopFun = fun() ->
        _ = gen_tcp:close(LSock),
        unlink(Acceptor),
        exit(Acceptor, kill),
        _ = file:delete(SockPath),
        ok
    end,
    {ok, StopFun}.

mock_accept_loop(LSock, HandlerFun) ->
    case gen_tcp:accept(LSock, 1000) of
        {ok, Sock} ->
            Pid = spawn(fun() -> mock_conn_loop(Sock, <<>>, HandlerFun) end),
            _ = gen_tcp:controlling_process(Sock, Pid),
            mock_accept_loop(LSock, HandlerFun);
        {error, timeout} ->
            mock_accept_loop(LSock, HandlerFun);
        {error, _} ->
            ok
    end.

mock_conn_loop(Sock, Buf, HandlerFun) ->
    case wot_port:decode_frame_prefix(Buf) of
        {ok, {HdrMap, _Payload}, Rest} ->
            ReqId = maps:get(<<"req_id">>, HdrMap, <<>>),
            Method = maps:get(<<"method">>, HdrMap, <<>>),
            Args = maps:get(<<"args">>, HdrMap, #{}),
            Principal = maps:get(<<"caller_principal">>, HdrMap, #{}),
            ReplyHdr = #{
                <<"v">> => 1,
                <<"req_id">> => ReqId,
                <<"ok">> => true,
                <<"data">> => HandlerFun(Method, Args, Principal)
            },
            ok = gen_tcp:send(Sock, wot_port:encode_frame(ReplyHdr, <<>>)),
            mock_conn_loop(Sock, Rest, HandlerFun);
        {more, _} ->
            case gen_tcp:recv(Sock, 0, 10000) of
                {ok, Chunk} ->
                    mock_conn_loop(Sock, <<Buf/binary, Chunk/binary>>, HandlerFun);
                {error, _} ->
                    _ = gen_tcp:close(Sock),
                    ok
            end;
        {error, _} ->
            _ = gen_tcp:close(Sock),
            ok
    end.

%%--------------------------------------------------------------------
%% Self-Contained Isolated Environment Helpers
%%--------------------------------------------------------------------

start_test_env(BaseDir) ->
    stop_all_wot_apps(),
    DataDir = filename:join(BaseDir, "data"),
    AuditDir = filename:join(BaseDir, "audit"),
    AclsPath = filename:join(BaseDir, "acls.toml"),
    TokensPath = filename:join(BaseDir, "tokens"),
    WotdPath = filename:join(BaseDir, "wotd.toml"),
    BrainKeyPath = filename:join(BaseDir, "brain.key"),
    ApiSockPath = short_sock_path("wot_p0b_api"),

    ok = filelib:ensure_dir(filename:join(DataDir, ".keep")),
    ok = filelib:ensure_dir(filename:join(AuditDir, ".keep")),
    ok = filelib:ensure_dir(BrainKeyPath),
    ok = file:write_file(AclsPath, <<"[groups]\n">>),
    ok = file:write_file(TokensPath, <<>>),
    WotdToml = iolist_to_binary(io_lib:format(
        "[server]\ndata_dir = '~s'\naudit_dir = '~s'\ntokens_file = '~s'\n",
        [DataDir, AuditDir, TokensPath]
    )),
    ok = file:write_file(WotdPath, WotdToml),

    _ = application:load(wot_core),
    _ = application:load(wot_cli_bridge),
    _ = application:load(wot_api),

    lists:foreach(
        fun({K, V}) -> application:set_env(wot_core, K, V) end,
        [
            {data_dir, DataDir},
            {acls_path, AclsPath},
            {config_path, WotdPath},
            {start_ports, true},
            {shard_count, 64},
            {group_commit_window_ms, 0},
            {derive_fence_timeout_ms, 250},
            {allow_ephemeral_audit, true}
        ]
    ),
    lists:foreach(
        fun({K, V}) -> application:set_env(wot_api, K, V) end,
        [
            {audit_dir, AuditDir},
            {acls_path, AclsPath},
            {config_path, WotdPath},
            {tokens_file, TokensPath},
            {api_socket_path, ApiSockPath},
            {tls_port, 0},
            {enable_tls, false},
            {enable_unix, false},
            {brain_ed25519_key_path, BrainKeyPath},
            {force_new_cert, true},
            {allow_ephemeral_audit, true}
        ]
    ),

    {ok, _} = application:ensure_all_started(telemetry),
    {ok, _} = application:ensure_all_started(tomerl),
    {ok, _} = application:ensure_all_started(ssl),
    {ok, _} = application:ensure_all_started(wot_core),
    {ok, _} = application:ensure_all_started(wot_cli_bridge),
    {ok, _} = application:ensure_all_started(wot_api),
    #{
        data_dir => DataDir,
        audit_dir => AuditDir,
        acls_path => AclsPath,
        api_socket_path => ApiSockPath
    }.

stop_test_env(Env) ->
    ApiSock = maps:get(api_socket_path, Env, ""),
    AuditDir = maps:get(audit_dir, Env, ""),
    case AuditDir of
        "" -> ok;
        _ -> _ = file:change_mode(AuditDir, 8#0755)
    end,
    stop_all_wot_apps(),
    case ApiSock of
        "" -> ok;
        _ -> _ = file:delete(ApiSock)
    end,
    clear_env(wot_api),
    clear_env(wot_core),
    ok.

stop_all_wot_apps() ->
    _ = application:stop(wot_api),
    _ = application:stop(wot_cli_bridge),
    _ = application:stop(wot_core),
    lists:foreach(
        fun(Mod) ->
            try Mod:stop()
            catch _:_ -> ok
            end
        end,
        [wot_events, wot_api_srv, wot_auth, wot_audit]
    ),
    lists:foreach(
        fun(Name) ->
            case whereis(Name) of
                Pid when is_pid(Pid) ->
                    try gen_server:stop(Pid, normal, 5000)
                    catch _:_ -> ok
                    end;
                undefined ->
                    ok
            end
        end,
        [wot_place, wot_radar, wot_gc, wot_land, wot_derive, wot_engine_port]
    ),
    ok.

clear_env(App) ->
    lists:foreach(
        fun({K, _}) ->
            case K of
                included_applications -> ok;
                _ -> application:unset_env(App, K)
            end
        end,
        application:get_all_env(App)
    ).

init_alice_ctx() ->
    {_Tok, Ctx} = init_alice_token_and_ctx(),
    Ctx.

init_alice_token_and_ctx() ->
    {Pub32, Priv32} = crypto:generate_key(eddsa, ed25519),
    OpenSsh = openssh_pubkey(Pub32),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, OpenSsh),
    login_keypair(<<"alice">>, Pub32, Priv32).

login_keypair(UserId, Pub32, Priv32) ->
    {ok, #{<<"challenge_id">> := Cid}} = wot_auth:auth_challenge(UserId, Pub32),
    {ok, Msg} = wot_auth:challenge_signing_bytes(Cid),
    Sig = crypto:sign(eddsa, none, Msg, [Priv32, ed25519]),
    {ok, #{<<"session_token">> := Tok}} = wot_auth:auth_verify(Cid, Pub32, Sig),
    {ok, Ctx} = wot_auth:authenticate_token(Tok),
    {Tok, Ctx}.

openssh_pubkey(Pub32) ->
    Blob = <<11:32/big, "ssh-ed25519", 32:32/big, Pub32:32/binary>>,
    <<"ssh-ed25519 ", (base64:encode(Blob))/binary, " test@wot.local">>.

commit_single_file(CallerCtx, Repo, Path, Bytes, Desc) ->
    wot_api_srv:dispatch(
        CallerCtx,
        <<"commit">>,
        #{
            <<"repo">> => Repo,
            <<"description">> => Desc,
            <<"edits">> => [#{
                <<"kind">> => <<"write_bytes">>,
                <<"path">> => Path,
                <<"total_bytes">> => byte_size(Bytes)
            }]
        },
        Bytes
    ).

short_sock_path(Prefix) ->
    filename:join("/tmp", Prefix ++ "_" ++ unique_suffix() ++ ".sock").

unique_suffix() ->
    os:getpid() ++ "_" ++ integer_to_list(erlang:unique_integer([positive])).

%%--------------------------------------------------------------------
%% 5. `auth_me` `session_context` & >1.5 MiB inbound chunked port streaming
%%--------------------------------------------------------------------

t_auth_me_session_context_and_large_stream_port_and_api_srv(_Config) ->
    AliceCtx = init_alice_ctx(),
    {ok, UserMe} = wot_api_srv:dispatch(AliceCtx, <<"auth_me">>, #{}, <<>>),
    ?assertMatch(#{<<"session_context">> := #{
        <<"principal_kind">> := <<"User">>,
        <<"user_id">> := <<"alice">>,
        <<"revoked">> := false
    }}, UserMe),

    %% Delegated agent token with narrow `repos`, `read_only` profile, and narrow `cli_allow`
    %% MUST still succeed on `auth_me` over TLS wire requests and expose `session_context`.
    Repo = <<"stream_large_repo">>,
    {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(
        AliceCtx,
        #{
            <<"repos">> => [Repo],
            <<"ro">> => [<<>>],
            <<"rw">> => [],
            <<"deny">> => [<<".wot/">>],
            <<"cli_allow">> => [<<"st">>, <<"search">>, <<"symbols">>],
            <<"profile">> => <<"read_only">>
        },
        3600
    ),
    [{AuthMeReplyHdr, <<>>}] = wot_api_srv:handle_wire_request(
        undefined,
        tls,
        #{
            <<"v">> => 1,
            <<"req_id">> => <<"req-authme-agent">>,
            <<"op">> => <<"auth_me">>,
            <<"token">> => AgentTok
        },
        <<>>,
        []
    ),
    ?assertEqual(true, maps:get(<<"ok">>, AuthMeReplyHdr)),
    AgentData = maps:get(<<"data">>, AuthMeReplyHdr),
    ?assertMatch(#{
        <<"principal_kind">> := <<"agent_session">>,
        <<"session_context">> := #{
            <<"principal_kind">> := <<"AgentSession">>,
            <<"user_id">> := <<"alice">>,
            <<"grant">> := #{
                <<"repos">> := #{<<"Allow">> := [<<"stream_large_repo">>]},
                <<"allow_owners_approval">> := false
            }
        }
    }, AgentData),
    Sc = maps:get(<<"session_context">>, AgentData),
    Fp = maps:get(<<"login_key_fp">>, Sc),
    ?assert(is_list(Fp)),
    ?assertEqual(32, length(Fp)),
    ?assert(lists:all(fun(B) -> is_integer(B) andalso B >= 0 andalso B =< 255 end, Fp)),

    %% Wire JSON frame encode -> decode MUST preserve `login_key_fp` as a 32-integer array
    %% (never coercing integer lists into JSON strings), including all-zero `<<0:256>>` keys.
    EncodedAuthMe = wot_api_sup:encode_frame(AuthMeReplyHdr, <<>>),
    {ok, DecodedAuthMe, <<>>, <<>>} = wot_api_sup:decode_frame(EncodedAuthMe),
    DecodedSc = maps:get(<<"session_context">>, maps:get(<<"data">>, DecodedAuthMe)),
    ?assertEqual(Fp, maps:get(<<"login_key_fp">>, DecodedSc)),

    TokensCtx = #{
        principal_kind => user,
        user_id => <<"alice">>,
        user_name => <<"Alice">>,
        user_email => <<"alice@wot.local">>,
        source => tokens_file,
        login_key_fp => <<0:256>>
    },
    [{ZeroReplyHdr, <<>>}] = wot_api_srv:handle_wire_request(
        TokensCtx,
        unix,
        #{<<"v">> => 1, <<"req_id">> => <<"req-zero-fp">>, <<"op">> => <<"auth_me">>},
        <<>>,
        []
    ),
    {ok, DecodedZero, <<>>, <<>>} = wot_api_sup:decode_frame(wot_api_sup:encode_frame(ZeroReplyHdr, <<>>)),
    ZeroSc = maps:get(<<"session_context">>, maps:get(<<"data">>, DecodedZero)),
    ?assertEqual(lists:duplicate(32, 0), maps:get(<<"login_key_fp">>, ZeroSc)),

    %% Seed & land a revision so `symbols_ingest` >1.5 MiB runs cleanly end-to-end across
    %% `wot_api_srv` -> `wot_port:call/4` (`call_chunked`) -> live `wot-engine`!
    {ok, #{<<"change_id">> := Cid1, <<"rev_id">> := Rev1}} = commit_single_file(
        AliceCtx,
        Repo,
        <<"src/lib.rs">>,
        <<"pub fn big_stream_sym() -> u32 { 1 }\n">>,
        <<"seed">>
    ),
    {ok, #{<<"main_seq">> := 1}} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo,
        <<"change_id">> => Cid1,
        <<"expected_change_rev">> => Rev1
    }, <<>>),

    %% Cross-language round-trip: re-encode decoded `session_context` JSON from `auth_me`
    %% and verify live Rust `wot-engine` deserializes it into `wot_model::SessionContext`.
    {ok, #{<<"ok">> := true, <<"data">> := #{<<"hits">> := [_ | _]}}, <<>>, []} = wot_port:call(
        wot_engine_port,
        #{
            <<"op">> => <<"api_call">>,
            <<"method">> => <<"search">>,
            <<"caller_principal">> => iolist_to_binary(json:encode(DecodedSc)),
            <<"args">> => #{
                <<"repo">> => Repo,
                <<"regex">> => <<"big_stream_sym">>,
                <<"at">> => <<"main@1">>
            }
        },
        <<>>,
        15000
    ),

    BigScip = build_large_scip_protobuf(<<"src/lib.rs">>, 28000),
    ?assert(byte_size(BigScip) > 1500000),
    {ok, IngestData} = wot_api_srv:dispatch_stream(
        AliceCtx,
        <<"symbols_ingest">>,
        #{<<"repo">> => Repo, <<"at">> => <<"main@1">>},
        BigScip,
        []
    ),
    ?assertMatch(#{<<"files_indexed">> := 1}, IngestData),

    %% Multi-frame TLS `sync_push` (`stream_chunks = 2`, ~1.6 MiB) reaches `wot-engine`
    %% without `frame_too_large` / `brain_unreachable` and returns engine's decoded `path_invalid`.
    FakePart1 = binary:copy(<<$A>>, 900000),
    FakePart2 = binary:copy(<<$B>>, 700000),
    [{PushReplyHdr, <<>>}] = wot_api_srv:handle_wire_request(
        AliceCtx,
        tls,
        #{
            <<"v">> => 1,
            <<"req_id">> => <<"req-big-push">>,
            <<"op">> => <<"sync_push">>,
            <<"repo">> => Repo,
            <<"base_heads">> => [],
            <<"changes">> => [],
            <<"stream_chunks">> => 2
        },
        <<>>,
        [
            {#{<<"chunk_idx">> => 0, <<"encoding">> => <<"raw">>}, FakePart1},
            {#{<<"chunk_idx">> => 1, <<"encoding">> => <<"raw">>}, FakePart2}
        ]
    ),
    ?assertEqual(false, maps:get(<<"ok">>, PushReplyHdr)),
    ?assertMatch(#{<<"code">> := <<"path_invalid">>}, maps:get(<<"err">>, PushReplyHdr)),
    ok.

build_large_scip_protobuf(RelPath, OccCount) ->
    PathField = pb_bytes(1, RelPath),
    SymBytes = <<"rust-analyzer cargo demo 0.1.0 big_stream_sym().">>,
    DefOcc = iolist_to_binary([
        pb_bytes(1, <<0, 0, 14>>),
        pb_bytes(2, SymBytes),
        pb_varint_field(3, 1)
    ]),
    RefOcc = iolist_to_binary([
        pb_bytes(1, <<1, 0, 14>>),
        pb_bytes(2, SymBytes),
        pb_varint_field(3, 0)
    ]),
    DocFields = [
        PathField,
        pb_bytes(2, DefOcc),
        lists:duplicate(OccCount, pb_bytes(2, RefOcc)),
        pb_bytes(4, <<"rust">>)
    ],
    DocBytes = iolist_to_binary(DocFields),
    pb_bytes(2, DocBytes).

pb_varint(N) when N < 128 ->
    <<N:8>>;
pb_varint(N) ->
    B = (N band 16#7f) bor 16#80,
    <<B:8, (pb_varint(N bsr 7))/binary>>.

pb_varint_field(FieldNo, Val) ->
    <<(pb_varint(FieldNo bsl 3))/binary, (pb_varint(Val))/binary>>.

pb_bytes(FieldNo, Bin) ->
    Tag = pb_varint((FieldNo bsl 3) bor 2),
    Len = pb_varint(byte_size(Bin)),
    <<Tag/binary, Len/binary, Bin/binary>>.
