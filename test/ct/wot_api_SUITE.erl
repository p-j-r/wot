%%%-------------------------------------------------------------------
%%% @doc Wave 5 Common Test suite: End-to-end Server API over TLS 1.3 `:0`
%%% and short Unix domain socket backed by real `wot-engine`:
%%% streaming `commit`/`read`, `search`, `blame`, `log`, `derived_seq`
%%% 250ms fence, ACL pre-truncation filtering, `wot_grant` mandatory
%%% `fs.deny`, `wot_radar` collision warnings, `handoff` ACL enforcement,
%%% and `comment` threads surviving `move_change`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_api_SUITE).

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
    t_tls13_and_unix_streaming_commit_read_blame_log_search/1,
    t_derived_seq_250ms_fence/1,
    t_cache_lookup_telemetry/1,
    t_acl_pre_truncation_filtering/1,
    t_grant_mandatory_fs_deny/1,
    t_radar_collision_handoff_acl_and_comment_move/1,
    t_radar_acl_filter_and_repo_access_gate/1,
    t_discussion_events_status_pagination_and_schema_fields/1,
    t_radar_mock_ets_guarded_by_default/1
]).

suite() ->
    [{timetrap, {minutes, 2}}].

all() ->
    [
        t_tls13_and_unix_streaming_commit_read_blame_log_search,
        t_derived_seq_250ms_fence,
        t_cache_lookup_telemetry,
        t_acl_pre_truncation_filtering,
        t_grant_mandatory_fs_deny,
        t_radar_collision_handoff_acl_and_comment_move,
        t_radar_acl_filter_and_repo_access_gate,
        t_discussion_events_status_pagination_and_schema_fields,
        t_radar_mock_ets_guarded_by_default
    ].

init_per_suite(Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    Config.

end_per_suite(_Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    ok.

init_per_testcase(TC, Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    TcDir = filename:join(PrivDir, atom_to_list(TC)),
    Env = wot_ct_helpers:start_isolated_env(TcDir, #{
        group_commit_window_ms => 0,
        derive_fence_timeout_ms => 250
    }),
    [{env, Env}, {tc_dir, TcDir} | Config].

end_per_testcase(_TC, Config) ->
    Env = proplists:get_value(env, Config),
    wot_ct_helpers:stop_isolated_env(Env),
    ok.

%%--------------------------------------------------------------------
%% 1. TLS 1.3 `:0` + Unix socket: streaming commit/read, blame, log, search
%%--------------------------------------------------------------------

t_tls13_and_unix_streaming_commit_read_blame_log_search(Config) ->
    Env = proplists:get_value(env, Config),
    TlsPort = maps:get(tls_port, Env),
    SockPath = maps:get(socket_path, Env),
    ?assert(TlsPort > 0),

    %% Init brain with `alice` and add user `bob`
    {AlicePub32, AlicePriv32} = wot_ct_helpers:gen_ed25519_keypair(),
    AliceOpenSsh = wot_ct_helpers:openssh_ed25519_pubkey(AlicePub32),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, AliceOpenSsh),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub32, AlicePriv32),

    {BobPub32, BobPriv32} = wot_ct_helpers:gen_ed25519_keypair(),
    BobOpenSsh = wot_ct_helpers:openssh_ed25519_pubkey(BobPub32),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, BobOpenSsh),

    Repo = <<"api_main_repo">>,
    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    {ok, UnixSock} = case os:type() of
        {win32, nt} -> wot_ct_helpers:tls_connect(TlsPort);
        _ -> wot_ct_helpers:unix_connect(SockPath)
    end,
    try
        %% Over Unix socket: authenticate `bob` via §7 `auth_challenge` + `auth_verify` wire ops!
        [{#{<<"ok">> := true, <<"data">> := #{<<"challenge_id">> := Cid}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"u-chal">>,
                <<"op">> => <<"auth_challenge">>,
                <<"args">> => #{<<"user_id">> => <<"bob">>, <<"pubkey">> => BobOpenSsh}
            }, <<>>),
        {ok, SignMsg} = wot_auth:challenge_signing_bytes(Cid),
        BobSig = wot_ct_helpers:sign_ed25519_sshsig(<<"wot-login-v1">>, SignMsg, BobPub32, BobPriv32),
        [{#{<<"ok">> := true, <<"data">> := #{<<"session_token">> := BobTok}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"u-ver">>,
                <<"op">> => <<"auth_verify">>,
                <<"args">> => #{<<"challenge_id">> => Cid, <<"pubkey">> => BobOpenSsh, <<"sig">> => BobSig}
            }, <<>>),

        %% Over TLS 1.3: alice commits initial line in `src/lib.rs`
        Line1 = <<"pub fn alpha() -> u32 { 1 }\n">>,
        [{#{<<"ok">> := true, <<"data">> := Commit1}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"c1">>,
                <<"op">> => <<"commit">>,
                <<"token">> => AliceTok,
                <<"args">> => #{
                    <<"repo">> => Repo,
                    <<"description">> => <<"initial lib.rs">>,
                    <<"edits">> => [#{
                        <<"kind">> => <<"write_bytes">>,
                        <<"path">> => <<"src/lib.rs">>,
                        <<"total_bytes">> => byte_size(Line1)
                    }]
                }
            }, Line1),
        Rev1 = maps:get(<<"rev_id">>, Commit1),
        Cid1 = maps:get(<<"change_id">>, Commit1),
        [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"l1">>, <<"op">> => <<"land">>, <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => Cid1, <<"expected_change_rev">> => Rev1}
        }, <<>>),

        %% Over Unix socket: bob commits line 2 in `src/lib.rs` + multi-chunk `bao_chunk` streamed `assets/big.bin` (200 KiB)
        Line2 = <<"pub fn alpha() -> u32 { 1 }\npub fn beta() -> &'static str { \"API_NEEDLE\" }\n">>,
        BigBin = iolist_to_binary([<<((I * 17 + 5) band 16#ff)>> || I <- lists:seq(1, 200000)]),
        {BigRoot32, BigStreamId, BigPkts} = wot_ct_helpers:bao_encode_chunks(BigBin),
        ?assertEqual(4, length(BigPkts)),

        [{#{<<"ok">> := true, <<"data">> := Commit2}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"c2">>,
                <<"op">> => <<"commit">>,
                <<"token">> => BobTok,
                <<"args">> => #{
                    <<"repo">> => Repo,
                    <<"base_rev">> => Rev1,
                    <<"description">> => <<"bob adds beta">>,
                    <<"edits">> => [#{
                        <<"kind">> => <<"write_bytes">>,
                        <<"path">> => <<"src/lib.rs">>,
                        <<"total_bytes">> => byte_size(Line2)
                    }]
                }
            }, Line2),
        Rev2 = maps:get(<<"rev_id">>, Commit2),
        Cid2 = maps:get(<<"change_id">>, Commit2),
        [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"ap2">>, <<"op">> => <<"approve">>, <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => Cid2, <<"revision_id">> => Rev2, <<"verdict">> => <<"approve">>}
        }, <<>>),
        [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"l2">>, <<"op">> => <<"land">>, <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => Cid2, <<"expected_change_rev">> => Rev2}
        }, <<>>),

        %% Multi-frame streaming commit of `assets/big.bin` over Unix socket
        FollowUpFrames = [
            {#{<<"chunk_idx">> => Idx, <<"id">> => BigStreamId, <<"total_len">> => byte_size(BigBin)}, Pkt}
            || {Idx, Pkt} <- lists:zip(lists:seq(0, length(BigPkts) - 1), BigPkts)
        ],
        [{#{<<"ok">> := true, <<"data">> := CommitBig}, <<>>}] =
            wot_ct_helpers:wire_call_stream(UnixSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"cbig">>,
                <<"op">> => <<"commit">>,
                <<"token">> => BobTok,
                <<"stream_chunks">> => length(BigPkts),
                <<"args">> => #{
                    <<"repo">> => Repo,
                    <<"base_rev">> => Rev2,
                    <<"description">> => <<"streamed 200k asset">>,
                    <<"edits">> => [#{
                        <<"kind">> => <<"write_bytes">>,
                        <<"path">> => <<"assets/big.bin">>,
                        <<"stream_id">> => BigStreamId,
                        <<"total_bytes">> => byte_size(BigBin)
                    }]
                }
            }, FollowUpFrames),
        Rev3 = maps:get(<<"rev_id">>, CommitBig),
        Cid3 = maps:get(<<"change_id">>, CommitBig),
        [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"ap3">>, <<"op">> => <<"approve">>, <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => Cid3, <<"revision_id">> => Rev3, <<"verdict">> => <<"approve">>}
        }, <<>>),
        [{#{<<"ok">> := true}, <<>>}] = wot_ct_helpers:wire_call(TlsSock, #{
            <<"v">> => 1, <<"req_id">> => <<"l3">>, <<"op">> => <<"land">>, <<"token">> => AliceTok,
            <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => Cid3, <<"expected_change_rev">> => Rev3}
        }, <<>>),

        %% Streamed `read` over TLS 1.3 as user `alice` -> returns exact Bao packets verified against `BigRoot32`
        [{#{<<"ok">> := true, <<"data">> := ReadHdr}, <<>>} | ReadChunkFrames] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"r-big">>,
                <<"op">> => <<"read">>,
                <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"path">> => <<"assets/big.bin">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        ?assertEqual(4, maps:get(<<"chunks">>, ReadHdr)),
        ?assert(maps:is_key(<<"root">>, ReadHdr)),
        ReadPkts = [P || {_, P} <- ReadChunkFrames],
        ?assertEqual({ok, BigBin}, wot_ct_helpers:bao_verify_chunks(BigRoot32, byte_size(BigBin), ReadPkts)),

        %% Agent-session `read` omits `root`/`id` from header (`§7` hash-free agent reads)
        {ok, #{<<"session_token">> := AgentTok}} = wot_auth:session_delegate(AliceTok, #{
            repos => [Repo],
            ops => [<<"read">>, <<"search">>, <<"blame">>, <<"log">>]
        }, 600),
        [{#{<<"ok">> := true, <<"data">> := AgentReadHdr}, <<>>} | AgentReadChunks] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1,
                <<"req_id">> => <<"r-ag">>,
                <<"op">> => <<"read">>,
                <<"token">> => AgentTok,
                <<"args">> => #{<<"repo">> => Repo, <<"path">> => <<"src/lib.rs">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        ?assertEqual(false, maps:is_key(<<"root">>, AgentReadHdr)),
        ?assertEqual(false, maps:is_key(<<"id">>, AgentReadHdr)),
        [{_, OnePkt}] = AgentReadChunks,
        {0, 0, <<>>, Line2} = wot_ct_helpers:decode_bao_packet(OnePkt),

        %% `blame` over TLS 1.3 shows line 1 -> alice, line 2 -> bob
        [{#{<<"ok">> := true, <<"data">> := #{<<"lines">> := BlameLines}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"bl">>, <<"op">> => <<"blame">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"path">> => <<"src/lib.rs">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        ?assertEqual(2, length(BlameLines)),
        [BLine1, BLine2] = BlameLines,
        ?assertEqual(<<"alice">>, maps:get(<<"user_id">>, maps:get(<<"by_chain">>, BLine1))),
        ?assertEqual(<<"bob">>, maps:get(<<"user_id">>, maps:get(<<"by_chain">>, BLine2))),

        %% `log` over Unix socket returns landed commits in `ancestors(main@tip)`
        [{#{<<"ok">> := true, <<"data">> := #{<<"entries">> := LogEntries}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1, <<"req_id">> => <<"lg">>, <<"op">> => <<"log">>, <<"token">> => BobTok,
                <<"args">> => #{<<"repo">> => Repo, <<"revset_or_path">> => <<"ancestors(main@tip)">>}
            }, <<>>),
        ?assert(length(LogEntries) >= 3),

        %% `search` over TLS 1.3 finds `"API_NEEDLE"` inside `src/lib.rs`
        [{#{<<"ok">> := true, <<"data">> := #{<<"hits">> := Hits}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"srch">>, <<"op">> => <<"search">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"regex">> => <<"API_NEEDLE">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        ?assert(lists:any(fun(H) -> maps:get(<<"path">>, H) =:= <<"src/lib.rs">> end, Hits))
    after
        wot_ct_helpers:transport_close(TlsSock),
        wot_ct_helpers:transport_close(UnixSock)
    end,
    ok.

%%--------------------------------------------------------------------
%% 2. `derived_seq` `250 ms` fence semantics
%%--------------------------------------------------------------------

%% Q8: every shared cache lookup emits one `[wot, cache, lookup]` event with its result.
t_cache_lookup_telemetry(_Config) ->
    Self = self(),
    ok = telemetry:attach(?FUNCTION_NAME, [wot, cache, lookup],
        fun(_Event, Measurements, Meta, _) -> Self ! {lookup, Measurements, Meta} end, undefined),
    {Pub32, Priv32} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(Pub32)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, Pub32, Priv32),
    {MachPub, _} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:machine_pair(AliceCtx, <<"m1">>, wot_ct_helpers:openssh_ed25519_pubkey(MachPub), [<<"host">>]),
    MachCtx = #{principal_kind => machine, machine_id => <<"m1">>, capabilities => [<<"host">>]},
    Zero = <<"blake3:", (binary:copy(<<"0">>, 64))/binary>>,
    ActionArgs = #{<<"action_id">> => Zero, <<"acl_domain_hash">> => Zero},
    Lookup = fun(Method, Args) ->
        Reply = wot_api_srv:dispatch(MachCtx, Method, Args, <<>>),
        receive
            {lookup, #{count := 1}, Meta} -> {Meta, Reply}
        after 5000 ->
            ct:fail({no_event_for, Method, Reply})
        end
    end,
    try
        ?assertMatch({#{level := action_cache, result := miss}, {ok, _}},
            Lookup(<<"action_cache_lookup">>, ActionArgs)),
        ?assertMatch({#{level := sccache, result := miss}, _},
            Lookup(<<"sccache_get">>, #{<<"key_hex">> => <<"deadbeef">>})),
        ?assertMatch({#{level := sccache, result := error}, {error, _}},
            Lookup(<<"sccache_get">>, #{<<"key_hex">> => <<"not hex">>})),
        %% Only `sign_results` machines can store a result, so the engine's hit replies are simulated.
        ok = meck:new(wot_port, [passthrough, no_link]),
        ok = meck:expect(wot_port, call, fun
            (_, #{<<"op">> := <<"sccache_get">>}, _, _) ->
                {ok, #{<<"ok">> => true, <<"data">> => #{<<"hit">> => true}}, <<"cached-obj">>, []};
            (_, _, _, _) ->
                {ok, #{<<"ok">> => true, <<"data">> => #{<<"hit">> => true}}, <<>>, []}
        end),
        try
            ?assertMatch({#{level := action_cache, result := hit}, {ok, #{<<"hit">> := true}}},
                Lookup(<<"action_cache_lookup">>, ActionArgs)),
            ?assertMatch(
                {#{level := sccache, result := hit}, {ok, #{<<"hit">> := true}, <<"cached-obj">>}},
                Lookup(<<"sccache_get">>, #{<<"key_hex">> => <<"deadbeef">>})
            )
        after
            meck:unload(wot_port)
        end,
        receive {lookup, _, _} = Extra -> ct:fail({unexpected_event, Extra}) after 0 -> ok end
    after
        telemetry:detach(?FUNCTION_NAME)
    end.

t_derived_seq_250ms_fence(_Config) ->
    {Pub32, Priv32} = wot_ct_helpers:gen_ed25519_keypair(),
    OpenSsh = wot_ct_helpers:openssh_ed25519_pubkey(Pub32),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, OpenSsh),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, Pub32, Priv32),

    Repo = <<"fence_repo">>,
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := RevId}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"a.txt">>, <<"hello fence\n">>, <<"init">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => Cid, <<"expected_change_rev">> => RevId
    }, <<>>),

    %% Fence on TargetSeq=1 unblocks EARLY as soon as `derive_step` advances derived_seq to 1
    Self = self(),
    spawn_link(fun() ->
        T0 = erlang:monotonic_time(millisecond),
        Res = wot_derive:fence(Repo, 1, 250),
        Dt = erlang:monotonic_time(millisecond) - T0,
        Self ! {fence_early, Res, Dt}
    end),
    timer:sleep(20),
    {ok, 1} = wot_derive:derive_step(Repo, 1),
    {ok, 1} = receive
        {fence_early, R, ElapsedEarly} ->
            ?assert(ElapsedEarly < 200),
            R
    after 2000 ->
        ct:fail(fence_early_timeout)
    end,

    %% Fence on future TargetSeq=999 bounds cleanly around 250ms timeout without hanging
    T1 = erlang:monotonic_time(millisecond),
    FenceTimeoutRes = wot_derive:fence(Repo, 999, 250),
    ElapsedBounded = erlang:monotonic_time(millisecond) - T1,
    ct:pal("Unreachable fence elapsed ~p ms res=~p", [ElapsedBounded, FenceTimeoutRes]),
    ?assert(ElapsedBounded >= 200 andalso ElapsedBounded < 800),

    %% Read at `main@1` exercises `maybe_derive_fence` smoothly
    {ok, _ReadData, _Frames} = wot_api_srv:dispatch(AliceCtx, <<"read">>, #{
        <<"repo">> => Repo, <<"path">> => <<"a.txt">>, <<"at">> => <<"main@1">>
    }, <<>>),
    ok.

%%--------------------------------------------------------------------
%% 3. ACL pre-truncation filtering (hidden paths never inflate / consume top-K)
%%--------------------------------------------------------------------

t_acl_pre_truncation_filtering(Config) ->
    Env = proplists:get_value(env, Config),
    AclsPath = maps:get(acls_path, Env),
    TlsPort = maps:get(tls_port, Env),
    UnixPath = maps:get(socket_path, Env),
    Repo = <<"acl_repo">>,

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, BobTok, _, _BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    %% Root rule permits alice & bob; `aaa_secret/` (sorts lexicographically BEFORE `pub/`) restricts to alice only!
    AclToml = <<
        "[groups]\n"
        "admins = [\"alice\"]\n\n"
        "[[repos.acl_repo.rules]]\n"
        "path_prefix = \"\"\n"
        "read = [\"alice\", \"bob\"]\n"
        "write = [\"alice\", \"bob\"]\n\n"
        "[[repos.acl_repo.rules]]\n"
        "path_prefix = \"aaa_secret/\"\n"
        "read = [\"alice\"]\n"
        "write = [\"alice\"]\n"
    >>,
    ok = file:write_file(AclsPath, AclToml),
    {ok, #{<<"acl_epoch">> := _}} = wot_auth:reload_acls(AliceCtx, AclsPath),

    %% Commit 4 hidden secret files + 2 visible files matching "NEEDLE_TOP_K"
    Needle = <<"line contains NEEDLE_TOP_K\n">>,
    Edits = [
        #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"aaa_secret/s1.txt">>, <<"total_bytes">> => byte_size(Needle)},
        #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"aaa_secret/s2.txt">>, <<"total_bytes">> => byte_size(Needle)},
        #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"aaa_secret/s3.txt">>, <<"total_bytes">> => byte_size(Needle)},
        #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"aaa_secret/s4.txt">>, <<"total_bytes">> => byte_size(Needle)},
        #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"pub/p1.txt">>, <<"total_bytes">> => byte_size(Needle)},
        #{<<"kind">> => <<"write_bytes">>, <<"path">> => <<"pub/p2.txt">>, <<"total_bytes">> => byte_size(Needle)}
    ],
    Payload6 = iolist_to_binary(lists:duplicate(6, Needle)),
    {ok, #{<<"change_id">> := Cid, <<"rev_id">> := Rev}} =
        wot_api_srv:dispatch(AliceCtx, <<"commit">>, #{
            <<"repo">> => Repo, <<"description">> => <<"acl fixture">>, <<"edits">> => Edits
        }, Payload6),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => Cid, <<"expected_change_rev">> => Rev
    }, <<>>),

    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    {ok, UnixSock} = case os:type() of
        {win32, nt} -> wot_ct_helpers:tls_connect(TlsPort);
        _ -> wot_ct_helpers:unix_connect(UnixPath)
    end,
    try
        %% Alice sees all 6 hits
        [{#{<<"ok">> := true, <<"data">> := #{<<"hits">> := AliceHits}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"sa">>, <<"op">> => <<"search">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"regex">> => <<"NEEDLE_TOP_K">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        ?assertEqual(6, length(AliceHits)),

        %% Bob calling `read` on hidden `aaa_secret/s1.txt` gets `acl_denied`
        [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"acl_denied">>}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1, <<"req_id">> => <<"rb">>, <<"op">> => <<"read">>, <<"token">> => BobTok,
                <<"args">> => #{<<"repo">> => Repo, <<"path">> => <<"aaa_secret/s1.txt">>, <<"at">> => <<"main@tip">>}
            }, <<>>),

        %% Bob calling `list` on root sees ONLY `pub`, NEVER `aaa_secret`
        [{#{<<"ok">> := true, <<"data">> := #{<<"entries">> := BobRootEntries}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1, <<"req_id">> => <<"lb">>, <<"op">> => <<"list">>, <<"token">> => BobTok,
                <<"args">> => #{<<"repo">> => Repo, <<"dir">> => <<>>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        BobEntryNames = [maps:get(<<"name">>, E) || E <- BobRootEntries],
        ?assertEqual(false, lists:member(<<"aaa_secret">>, BobEntryNames)),
        ?assertEqual(true, lists:member(<<"pub">>, BobEntryNames)),

        %% Bob calling `search`: hidden `aaa_secret/*` paths are filtered BEFORE return/totals (only 2 visible hits!)
        [{#{<<"ok">> := true, <<"data">> := #{<<"hits">> := BobHits}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1, <<"req_id">> => <<"sb">>, <<"op">> => <<"search">>, <<"token">> => BobTok,
                <<"args">> => #{<<"repo">> => Repo, <<"regex">> => <<"NEEDLE_TOP_K">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        BobHitPaths = lists:sort([maps:get(<<"path">>, H) || H <- BobHits]),
        ?assertEqual([<<"pub/p1.txt">>, <<"pub/p2.txt">>], BobHitPaths),

        %% Also check delegated agent session narrowed to `ro => [<<"pub">>], deny => [<<"aaa_secret">>]`
        {ok, #{<<"session_token">> := AgentPubTok}} = wot_auth:session_delegate(AliceTok, #{
            repos => [Repo],
            ops => [<<"search">>, <<"list">>, <<"read">>],
            ro => [<<"pub">>],
            deny => [<<"aaa_secret">>]
        }, 600),
        [{#{<<"ok">> := true, <<"data">> := #{<<"hits">> := AgentHits}}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1, <<"req_id">> => <<"sag">>, <<"op">> => <<"search">>, <<"token">> => AgentPubTok,
                <<"args">> => #{<<"repo">> => Repo, <<"regex">> => <<"NEEDLE_TOP_K">>, <<"at">> => <<"main@tip">>}
            }, <<>>),
        ?assertEqual([<<"pub/p1.txt">>, <<"pub/p2.txt">>],
            lists:sort([maps:get(<<"path">>, H) || H <- AgentHits]))
    after
        wot_ct_helpers:transport_close(TlsSock),
        wot_ct_helpers:transport_close(UnixSock)
    end,
    ok.

%%--------------------------------------------------------------------
%% 4. `wot_grant` `fs.deny` mandatory paths
%%--------------------------------------------------------------------

t_grant_mandatory_fs_deny(_Config) ->
    Mandatory = wot_grant:mandatory_local_fs_deny(),
    lists:foreach(
        fun(Required) ->
            ?assert(lists:any(fun(M) -> wot_ref:to_bin(M) =:= Required end, Mandatory))
        end,
        [<<"~/.config/wot*">>, <<"~/.local/state/wot*">>, <<"~/.ssh">>, <<"ws_daemon.sock">>, <<"scm.sock">>]
    ),

    %% `validate_and_clamp` & `ensure_local_fs_deny` enforce all mandatory paths even if omitted
    {ok, Parsed} = wot_grant:parse(#{
        <<"repos">> => [<<"r1">>],
        <<"ops">> => [<<"read">>, <<"search">>],
        <<"fs">> => #{<<"deny">> => [<<"/tmp/extra">>]}
    }),
    Parent = wot_grant:ensure_local_fs_deny(Parsed),
    {ok, Clamped} = wot_grant:validate_and_clamp(Parent, #{
        <<"repos">> => [<<"r1">>],
        <<"ops">> => [<<"read">>],
        <<"fs">> => #{<<"deny">> => []}
    }),
    ClampedFsDeny = maps:get(deny, maps:get(fs, Clamped, #{}), []),
    lists:foreach(
        fun(Required) ->
            ?assert(lists:member(Required, ClampedFsDeny))
        end,
        [<<"~/.config/wot*">>, <<"~/.local/state/wot*">>, <<"~/.ssh">>, <<"ws_daemon.sock">>, <<"scm.sock">>]
    ),

    %% Child omitting/narrowing mandatory local fs.deny STILL gets mandatory paths forced on `ensure_local_fs_deny`
    Ensured = wot_grant:ensure_local_fs_deny(#{fs => #{deny => []}}),
    EnsuredDeny = maps:get(deny, maps:get(fs, Ensured, #{}), []),
    lists:foreach(
        fun(Required) ->
            ?assert(lists:member(Required, EnsuredDeny))
        end,
        [<<"~/.config/wot*">>, <<"~/.local/state/wot*">>, <<"~/.ssh">>, <<"ws_daemon.sock">>, <<"scm.sock">>]
    ),

    %% Direct child subset check rejects widening `ro`, `repos`, or `allow_owners_approval`
    BadChild = Parent#{ro => [<<>>], repos => [<<"r1">>, <<"other_repo">>], allow_owners_approval => true},
    ?assertEqual({error, grant_denied}, wot_grant:verify_subset(Parent, BadChild)),
    ok.

%%--------------------------------------------------------------------
%% 5. `wot_radar` collision warnings, `handoff` ACLs, `comment` across `move_change`
%%--------------------------------------------------------------------

t_radar_collision_handoff_acl_and_comment_move(Config) ->
    Env = proplists:get_value(env, Config),
    AclsPath = maps:get(acls_path, Env),
    TlsPort = maps:get(tls_port, Env),
    UnixPath = maps:get(socket_path, Env),
    Repo = <<"collab_repo">>,

    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, AliceTok, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, BobTok, _, _BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    %% Root rule permits alice & bob; restrict `private/` to alice only
    AclToml = <<
        "[[repos.collab_repo.rules]]\n"
        "path_prefix = \"\"\n"
        "read = [\"alice\", \"bob\"]\n"
        "write = [\"alice\", \"bob\"]\n\n"
        "[[repos.collab_repo.rules]]\n"
        "path_prefix = \"private/\"\n"
        "read = [\"alice\"]\n"
        "write = [\"alice\"]\n"
    >>,
    ok = file:write_file(AclsPath, AclToml),
    {ok, #{<<"acl_epoch">> := _}} = wot_auth:reload_acls(AliceCtx, AclsPath),

    %% Seed main@1
    {ok, #{<<"change_id">> := InitCid, <<"rev_id">> := InitRev}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"base.txt">>, <<"v1\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => InitCid, <<"expected_change_rev">> => InitRev
    }, <<>>),

    %% Update `wot_radar` workspace paths (with explicit `radar_mock_enabled = true`)
    ok = application:set_env(wot_api, radar_mock_enabled, true),
    ok = wot_radar:update_workspace(<<"ws-alice">>, Repo, [<<"src/engine.rs">>, <<"docs/design.md">>]),
    ok = wot_radar:update_workspace(<<"ws-bob">>, Repo, [<<"other/util.rs">>]),

    {ok, TlsSock} = wot_ct_helpers:tls_connect(TlsPort),
    {ok, UnixSock} = case os:type() of
        {win32, nt} -> wot_ct_helpers:tls_connect(TlsPort);
        _ -> wot_ct_helpers:unix_connect(UnixPath)
    end,
    try
        %% 1. Radar collision warning on `src/engine.rs` hits ONLY `ws-alice`
        [{#{<<"ok">> := true, <<"data">> := #{<<"active">> := ActiveHits}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"rad1">>, <<"op">> => <<"radar">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"paths">> => [<<"src/engine.rs">>]}
            }, <<>>),
        HitWsIds = [maps:get(<<"ws_id">>, H) || H <- ActiveHits],
        ?assert(lists:member(<<"ws-alice">>, HitWsIds)),
        ?assertEqual(false, lists:member(<<"ws-bob">>, HitWsIds)),

        %% 2. Handoff ACL enforcement: change touching `private/secret.txt` cannot be handed off to `bob`
        {ok, #{<<"change_id">> := SecCid, <<"rev_id">> := _SecRev}} =
            wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"private/secret.txt">>, <<"secret\n">>, <<"sec change">>),
        [{#{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"acl_denied">>}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"ho-deny">>, <<"op">> => <<"handoff">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => SecCid, <<"target">> => <<"bob">>, <<"note">> => <<"take over">>}
            }, <<>>),

        %% Public change handoff to `bob` succeeds and emits `handoff_requested`
        {ok, SubRef} = wot_events:subscribe(),
        {ok, #{<<"change_id">> := PubCid, <<"rev_id">> := PubRev1}} =
            wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"pub/feat.txt">>, <<"feat v1\n">>, <<"public feat">>),
        [{#{<<"ok">> := true}, <<>>}] =
            wot_ct_helpers:wire_call(UnixSock, #{
                <<"v">> => 1, <<"req_id">> => <<"ho-ok">>, <<"op">> => <<"handoff">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => PubCid, <<"target">> => <<"bob">>, <<"note">> => <<"please review">>}
            }, <<>>),
        receive
            {wot_event, handoff_requested, #{change_id := PubCid}} -> ok
        after 2000 ->
            ct:fail(missing_handoff_event)
        end,
        ok = wot_events:unsubscribe(SubRef),

        %% 3. Comment thread & reply survive `move_change` onto newer `main@tip`
        [{#{<<"ok">> := true, <<"data">> := Cmt1}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"cm1">>, <<"op">> => <<"comment">>, <<"token">> => AliceTok,
                <<"args">> => #{
                    <<"repo">> => Repo,
                    <<"change_id">> => PubCid,
                    <<"revision_id">> => PubRev1,
                    <<"path">> => <<"pub/feat.txt">>,
                    <<"line">> => 1,
                    <<"body">> => <<"First comment before move">>
                }
            }, <<>>),
        ThreadId = maps:get(<<"thread_id">>, Cmt1),
        [{#{<<"ok">> := true}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"cm2">>, <<"op">> => <<"comment">>, <<"token">> => AliceTok,
                <<"args">> => #{
                    <<"repo">> => Repo,
                    <<"change_id">> => PubCid,
                    <<"revision_id">> => PubRev1,
                    <<"thread_id">> => ThreadId,
                    <<"body">> => <<"Reply inside thread">>
                }
            }, <<>>),

        %% Advance `main` on unrelated file `unrelated.txt`
        {ok, #{<<"change_id">> := OtherCid, <<"rev_id">> := OtherRev}} =
            wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"unrelated.txt">>, <<"other\n">>, <<"advance main">>),
        {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
            <<"repo">> => Repo, <<"change_id">> => OtherCid, <<"expected_change_rev">> => OtherRev
        }, <<>>),

        %% Move `PubCid` onto `main@tip` as `bob` (new owner after handoff!)
        [{#{<<"ok">> := true, <<"data">> := MovedData}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"mv1">>, <<"op">> => <<"move_change">>, <<"token">> => BobTok,
                <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => PubCid, <<"onto">> => <<"main@tip">>}
            }, <<>>),
        NewRev = maps:get(<<"rev_id">>, MovedData, maps:get(<<"new_rev">>, MovedData, undefined)),
        ?assert(NewRev =/= PubRev1),

        %% Comments and ThreadId survive `move_change`
        [{#{<<"ok">> := true, <<"data">> := #{<<"threads">> := Threads}}, <<>>}] =
            wot_ct_helpers:wire_call(TlsSock, #{
                <<"v">> => 1, <<"req_id">> => <<"cmts">>, <<"op">> => <<"comments">>, <<"token">> => AliceTok,
                <<"args">> => #{<<"repo">> => Repo, <<"change_id">> => PubCid}
            }, <<>>),
        FoundThread = [T || T <- Threads, maps:get(<<"thread_id">>, T) =:= ThreadId],
        ?assertEqual(1, length(FoundThread)),
        Bodies = [maps:get(<<"body">>, M) || M <- maps:get(<<"messages">>, hd(FoundThread), maps:get(<<"comments">>, hd(FoundThread), []))],
        ?assert(lists:member(<<"First comment before move">>, Bodies)),
        ?assert(lists:member(<<"Reply inside thread">>, Bodies))
    after
        wot_ct_helpers:transport_close(TlsSock),
        wot_ct_helpers:transport_close(UnixSock)
    end,
    ok.

%%--------------------------------------------------------------------
%% 6. Phase 0: `wot_radar` ACL path filtering & repo-level ACL gate
%%--------------------------------------------------------------------

t_radar_acl_filter_and_repo_access_gate(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    {BobPub, BobPriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:user_add(AliceCtx, <<"bob">>, <<"Bob">>, <<"bob@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(BobPub)),
    {ok, _, _, BobCtx} = wot_ct_helpers:login_user_ed25519(<<"bob">>, BobPub, BobPriv),

    AclsPath = filename:join(TcDir, "acls_radar.toml"),
    AclsToml = <<"[repos.radar_repo]\nrules = [\n  { path_prefix = \"public\", read = [\"*\"], write = [\"*\"] },\n  { path_prefix = \"secrets\", read = [\"alice\"], write = [\"alice\"] }\n]\n\n[repos.alice_only]\nrules = [\n  { path_prefix = \"\", read = [\"alice\"], write = [\"alice\"] }\n]\n">>,
    ok = file:write_file(AclsPath, AclsToml),
    {ok, _} = wot_auth:reload_acls(AliceCtx, AclsPath),

    ok = application:set_env(wot_api, radar_mock_enabled, true),
    ok = wot_radar:update_workspace(<<"ws-alice">>, <<"radar_repo">>, [<<"public/ok.rs">>, <<"secrets/hidden.rs">>]),
    {ok, #{<<"active">> := BobHits}} = wot_api_srv:dispatch(BobCtx, <<"radar">>, #{<<"repo">> => <<"radar_repo">>}, <<>>),
    BobRadarPaths = lists:flatmap(fun(H) -> maps:get(<<"paths">>, H, []) end, BobHits),
    ?assert(lists:member(<<"public/ok.rs">>, BobRadarPaths)),
    ?assertNot(lists:member(<<"secrets/hidden.rs">>, BobRadarPaths)),

    %% Unauthorized user is blocked at repo level even on pathless ops like `log` / `export_name_list`.
    ?assertEqual({error, acl_denied}, wot_api_srv:dispatch(BobCtx, <<"log">>, #{<<"repo">> => <<"alice_only">>}, <<>>)),
    ?assertEqual({error, acl_denied}, wot_api_srv:dispatch(BobCtx, <<"export_name_list">>, #{<<"repo">> => <<"alice_only">>}, <<>>)),
    ok.

t_discussion_events_status_pagination_and_schema_fields(Config) ->
    TcDir = proplists:get_value(tc_dir, Config),
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"wave1b_schema_repo">>,
    {ok, #{<<"change_id">> := C1, <<"rev_id">> := R1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"src/a.txt">>, <<"a\n">>, <<"c1">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => C1, <<"expected_change_rev">> => R1
    }, <<>>),

    %% 1. `stat`, `show`, `reload_acls`, `radar`, and `session_delegate` expose Wave 1A canonical fields
    AclsPath = filename:join(TcDir, "acls_schema.toml"),
    ok = file:write_file(AclsPath, <<"[repos.wave1b_schema_repo]\nrules = [\n  { path_prefix = \"\", read = [\"*\"], write = [\"*\"] },\n  { path_prefix = \"src\", read = [\"*\"], write = [\"*\"] }\n]\n">>),
    {ok, ReloadData} = wot_auth:reload_acls(AliceCtx, AclsPath),
    ?assertEqual(true, maps:get(<<"reloaded">>, ReloadData)),
    ?assert(is_integer(maps:get(<<"acl_epoch">>, ReloadData))),
    ?assertMatch(<<"blake3:", _/binary>>, maps:get(<<"acl_domain_hash">>, ReloadData)),

    {ok, StatData} = wot_api_srv:dispatch(AliceCtx, <<"stat">>, #{
        <<"repo">> => Repo, <<"path">> => <<"src/a.txt">>, <<"at">> => <<"main@tip">>
    }, <<>>),
    lists:foreach(
        fun(K) -> ?assert(maps:is_key(K, StatData)) end,
        [<<"acl_epoch">>, <<"purge_epoch">>, <<"acl_domain_hash">>, <<"purged">>, <<"executable">>, <<"mode">>]
    ),

    {ok, ShowData} = wot_api_srv:dispatch(AliceCtx, <<"show">>, #{
        <<"repo">> => Repo, <<"rev">> => R1
    }, <<>>),
    ?assertEqual([<<"src/a.txt">>], maps:get(<<"changed_paths">>, ShowData)),
    ?assert(is_list(maps:get(<<"changed">>, ShowData))),

    {ok, RadarData} = wot_api_srv:dispatch(AliceCtx, <<"radar">>, #{<<"repo">> => Repo}, <<>>),
    lists:foreach(
        fun(K) -> ?assert(maps:is_key(K, RadarData)) end,
        [<<"active">>, <<"overlaps">>, <<"open_changes">>, <<"local_active">>]
    ),

    {ok, DelData} = wot_api_srv:dispatch(AliceCtx, <<"session_delegate">>, #{
        <<"grant">> => #{<<"repos">> => [Repo], <<"ro">> => [<<>>], <<"rw">> => []},
        <<"ttl_secs">> => 300
    }, <<>>),
    lists:foreach(
        fun(K) -> ?assert(maps:is_key(K, DelData)) end,
        [<<"session_id">>, <<"session_token">>, <<"expires_ns">>]
    ),

    %% 2. `status` supports `limit` / `cursor` pagination when `wot_land` is active
    {ok, _} = wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"src/b.txt">>, <<"b\n">>, <<"open-1">>),
    {ok, _} = wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"src/c.txt">>, <<"c\n">>, <<"open-2">>),
    {ok, StatusPage1} = wot_api_srv:dispatch(AliceCtx, <<"status">>, #{
        <<"repo">> => Repo, <<"limit">> => 1
    }, <<>>),
    Page1Changes = maps:get(<<"changes">>, StatusPage1, maps:get(<<"open_changes">>, StatusPage1, [])),
    ?assertEqual(1, length(Page1Changes)),
    ?assert(is_binary(maps:get(<<"landing_mode">>, StatusPage1))),
    NextCur = maps:get(<<"next_cursor">>, StatusPage1),
    ?assert(is_binary(NextCur) andalso NextCur =/= <<>>),
    {ok, StatusPage2} = wot_api_srv:dispatch(AliceCtx, <<"status">>, #{
        <<"repo">> => Repo, <<"limit">> => 1, <<"cursor">> => NextCur
    }, <<>>),
    Page2Changes = maps:get(<<"changes">>, StatusPage2, maps:get(<<"open_changes">>, StatusPage2, [])),
    ?assertEqual(1, length(Page2Changes)),
    ?assertNotEqual(maps:get(<<"change_id">>, hd(Page1Changes)), maps:get(<<"change_id">>, hd(Page2Changes))),

    %% 3. Discussion thread lifecycle emits `discussion_created` and `discussion_updated` (not `issue_updated`)!
    {ok, _, EvSeq0, _} = wot_events:events_since(0, #{caller_ctx => AliceCtx, repo => Repo}),
    {ok, #{<<"num">> := DiscNum}} = wot_api_srv:dispatch(AliceCtx, <<"thread_create">>, #{
        <<"repo">> => Repo,
        <<"kind">> => <<"discussion">>,
        <<"title">> => <<"Design Q&A">>,
        <<"body">> => <<"Let us discuss">>
    }, <<>>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"thread_edit">>, #{
        <<"repo">> => Repo,
        <<"num">> => DiscNum,
        <<"title">> => <<"Design Q&A (revised)">>
    }, <<>>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"thread_lock">>, #{
        <<"repo">> => Repo,
        <<"num">> => DiscNum,
        <<"locked">> => true
    }, <<>>),
    {ok, DiscEvents, _, false} = wot_events:events_since(EvSeq0, #{caller_ctx => AliceCtx, repo => Repo}),
    DiscEventNames = [maps:get(<<"event">>, E, <<>>) || E <- DiscEvents],
    ?assert(lists:member(<<"discussion_created">>, DiscEventNames)),
    ?assert(lists:member(<<"discussion_updated">>, DiscEventNames)),
    ?assertNot(lists:member(<<"issue_updated">>, DiscEventNames)),
    ok.

%%--------------------------------------------------------------------
%% 8. Wave 4B: `wot_radar` ETS mock data is guarded off by default
%%    (`radar_mock_enabled = false`, `ws_mock_enabled = false`)
%%--------------------------------------------------------------------

t_radar_mock_ets_guarded_by_default(_Config) ->
    {AlicePub, AlicePriv} = wot_ct_helpers:gen_ed25519_keypair(),
    {ok, _} = wot_auth:init_brain(<<"alice">>, <<"alice@wot.local">>, wot_ct_helpers:openssh_ed25519_pubkey(AlicePub)),
    {ok, _, _, AliceCtx} = wot_ct_helpers:login_user_ed25519(<<"alice">>, AlicePub, AlicePriv),

    Repo = <<"radar_guard_repo">>,
    {ok, #{<<"change_id">> := C1, <<"rev_id">> := R1}} =
        wot_ct_helpers:commit_file(AliceCtx, Repo, undefined, undefined, <<"src/lib.rs">>, <<"pub fn f() {}\n">>, <<"seed">>),
    {ok, _} = wot_api_srv:dispatch(AliceCtx, <<"land">>, #{
        <<"repo">> => Repo, <<"change_id">> => C1, <<"expected_change_rev">> => R1
    }, <<>>),

    %% Seed mock workspace activity into `wot_radar` ETS while mock flags are at default `false`
    ?assertEqual(false, application:get_env(wot_api, radar_mock_enabled, false)),
    ?assertEqual(false, application:get_env(wot_api, ws_mock_enabled, false)),
    ok = wot_radar:update_workspace(<<"ws-mock-ghost">>, Repo, [<<"src/lib.rs">>]),

    %% Default (`false`): `radar` must NOT concatenate unguarded `wot_radar` ETS mock records!
    {ok, DefaultRadar} = wot_api_srv:dispatch(AliceCtx, <<"radar">>, #{
        <<"repo">> => Repo, <<"paths">> => [<<"src/lib.rs">>]
    }, <<>>),
    ?assertEqual([], maps:get(<<"local_active">>, DefaultRadar)),
    ?assertEqual([], [H || H <- maps:get(<<"active">>, DefaultRadar), maps:get(<<"ws_id">>, H, undefined) =:= <<"ws-mock-ghost">>]),

    %% Enabling `ws_mock_enabled = true` (or `radar_mock_enabled = true`) includes `wot_radar` hits
    ok = application:set_env(wot_api, ws_mock_enabled, true),
    try
        {ok, MockRadar} = wot_api_srv:dispatch(AliceCtx, <<"radar">>, #{
            <<"repo">> => Repo, <<"paths">> => [<<"src/lib.rs">>]
        }, <<>>),
        MockWsIds = [maps:get(<<"ws_id">>, H, <<>>) || H <- maps:get(<<"local_active">>, MockRadar)],
        ?assert(lists:member(<<"ws-mock-ghost">>, MockWsIds))
    after
        application:unset_env(wot_api, ws_mock_enabled)
    end,
    ok.
