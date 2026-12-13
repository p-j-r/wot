%%%-------------------------------------------------------------------
%%% @doc Common Test suite for Project Wot §18 / §24.2 G9 `ra` cluster:
%%% - 3-member `ra` cluster across all 64 shards (`wot_shard_00..63`)
%%%   plus `shard_global` using `wot_ra_machine`
%%% - Synchronous quorum replication & CAS across shards + global KV
%%% - Surviving `ra:stop_server/2` leader kill/failover with 0 lost
%%%   landings and full catch-up upon `ra:restart_server/2`
%%% - Minority partition (quorum unavailable -> no stale/dangling reads)
%%%   and single-member network partition simulation (`sys:suspend` /
%%%   `sys:resume`) catching back up cleanly with intact `sha256:` chains
%%% @end
%%%-------------------------------------------------------------------
-module(wot_cluster_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").

-export([
    all/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2,
    t_3member_64shard_plus_global_quorum_replication/1,
    t_leader_stop_failover_zero_lost_landings/1,
    t_simulated_network_partition_and_catchup/1
]).

all() ->
    [
        t_3member_64shard_plus_global_quorum_replication,
        t_leader_stop_failover_zero_lost_landings,
        t_simulated_network_partition_and_catchup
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
    Env = wot_ct_helpers:start_isolated_env(TcDir, #{start_api => false}),
    Sys = list_to_atom("ct_ra_" ++ atom_to_list(TC)),
    RaDir = filename:join(TcDir, "ra"),
    {ok, Cluster} = wot_ra_machine:start_cluster(
        [node(), node(), node()],
        #{
            shards => lists:seq(0, 63),
            include_global => true,
            system => Sys,
            ra_data_dir => RaDir,
            engine_port => wot_engine_port,
            timeout => 20000
        }
    ),
    [{env, Env}, {tc_dir, TcDir}, {ra_sys, Sys}, {ra_cluster, Cluster} | Config].

end_per_testcase(_TC, Config) ->
    Cluster = proplists:get_value(ra_cluster, Config),
    Sys = proplists:get_value(ra_sys, Config),
    Env = proplists:get_value(env, Config),
    %% Resume/restart any members left paused or stopped by a failed assertion before teardown
    case Cluster of
        #{groups := Groups} ->
            maps:foreach(
                fun(_GroupKey, Members) ->
                    lists:foreach(
                        fun({Name, _Node} = ServerId) ->
                            case whereis(Name) of
                                undefined ->
                                    try ra:restart_server(Sys, ServerId) catch _:_ -> ok end;
                                Pid when is_pid(Pid) ->
                                    try sys:resume(Pid) catch _:_ -> ok end
                            end
                        end,
                        Members
                    )
                end,
                Groups
            );
        _ ->
            ok
    end,
    try wot_ra_machine:stop_cluster(Cluster) catch _:_ -> ok end,
    wot_ct_helpers:stop_isolated_env(Env),
    ok.

%%--------------------------------------------------------------------
%% 1. 3-member 64-shard + shard_global quorum replication
%%--------------------------------------------------------------------

t_3member_64shard_plus_global_quorum_replication(_Config) ->
    ?assert(wot_ra_machine:is_active()),
    ?assertEqual(3, length(wot_ra_machine:cluster_members(global))),
    lists:foreach(
        fun(S) ->
            ?assertEqual(3, length(wot_ra_machine:cluster_members({shard, S}))),
            CName = wot_ra_machine:shard_cluster_name(S),
            ExpectedPrefix = lists:flatten(io_lib:format("wot_shard_~2..0B", [S])),
            ?assertEqual(ExpectedPrefix, atom_to_list(CName))
        end,
        lists:seq(0, 63)
    ),

    %% Pick refs across distinct shards + global KV partition
    Repo = <<"cluster_quorum_repo">>,
    MainShard = wot_ref_reg:shard_for_ref(Repo, <<"main">>),
    AltRef = find_ref_on_other_shard(Repo, MainShard),
    AltShard = wot_ref_reg:shard_for_ref(Repo, AltRef),
    ?assertNotEqual(MainShard, AltShard),

    %% Synchronously append 3 `main` landings via Ra quorum
    Items = [
        #{
            <<"revision_id">> => dummy_blake3(I),
            <<"tree_id">> => dummy_blake3(100 + I),
            <<"who">> => <<"user:alice">>,
            <<"reason">> => <<"quorum land">>
        }
        || I <- [1, 2, 3]
    ],
    {ok, #{from_seq := 1, to_seq := 3}} = wot_ra_machine:ra_append_batch(Repo, Items),

    %% CAS on AltRef in another shard, including CAS mismatch rejection
    {ok, _} = wot_ra_machine:ra_cas(Repo, AltRef, #{
        <<"expected_seq">> => 0,
        <<"new_rev">> => dummy_blake3(201),
        <<"who">> => <<"user:alice">>,
        <<"reason">> => <<"init alt">>
    }),
    {error, {cas_mismatch, _}} = wot_ra_machine:ra_cas(Repo, AltRef, #{
        <<"expected_seq">> => 0,
        <<"new_rev">> => dummy_blake3(202),
        <<"who">> => <<"user:alice">>,
        <<"reason">> => <<"stale cas">>
    }),

    %% Global metadata replication (`shard_global`) with CAS guard
    ok = wot_ra_machine:ra_global_put(<<"repos">>, Repo, <<"cfg_v1">>),
    {ok, <<"cfg_v1">>} = wot_ra_machine:ra_global_get(<<"repos">>, Repo),
    {error, {cas_mismatch, _}} = wot_ra_machine:ra_global_cas(<<"repos">>, Repo, <<"wrong">>, <<"cfg_v2">>),
    ok = wot_ra_machine:ra_global_cas(<<"repos">>, Repo, <<"cfg_v1">>, <<"cfg_v2">>),
    {ok, <<"cfg_v2">>} = wot_ra_machine:ra_global_get(<<"repos">>, Repo),

    %% Verify ALL 3 members of each shard + shard_global individually have identical committed state
    {ok, MainHead} = wot_ra_machine:ra_head(Repo, <<"main">>),
    ?assertEqual(3, maps:get(seq, MainHead)),
    ?assertEqual(dummy_blake3(3), maps:get(head, MainHead)),
    ?assertMatch(<<"sha256:", _/binary>>, maps:get(log_tip, MainHead)),

    MainMembers = wot_ra_machine:cluster_members({shard, MainShard}),
    lists:foreach(
        fun(MId) ->
            {ok, {_, LocalHead}, _} = ra:local_query(MId, {wot_ra_machine, query_head, [Repo, <<"main">>]}),
            ?assertEqual(MainHead, LocalHead),
            lists:foreach(
                fun(Seq) ->
                    {ok, {_, Entry}, _} = ra:local_query(MId, {wot_ra_machine, query_main_seq, [Repo, Seq]}),
                    ?assertMatch(#{revision := _, tree := _}, Entry),
                    ?assertEqual(wot_ref:parse_blake3(dummy_blake3(Seq)), maps:get(revision, Entry))
                end,
                [1, 2, 3]
            )
        end,
        MainMembers
    ),

    AltMembers = wot_ra_machine:cluster_members({shard, AltShard}),
    lists:foreach(
        fun(MId) ->
            {ok, {_, LocalAlt}, _} = ra:local_query(MId, {wot_ra_machine, query_head, [Repo, AltRef]}),
            ?assertEqual(1, maps:get(seq, LocalAlt)),
            ?assertEqual(dummy_blake3(201), maps:get(head, LocalAlt))
        end,
        AltMembers
    ),

    GlobalMembers = wot_ra_machine:cluster_members(global),
    lists:foreach(
        fun(MId) ->
            {ok, {_, LocalVal}, _} = ra:local_query(MId, {wot_ra_machine, query_kv, [<<"repos">>, Repo]}),
            ?assertEqual(<<"cfg_v2">>, LocalVal)
        end,
        GlobalMembers
    ),

    %% Confirm synchronous `persist_to_engine` also persisted `ref_heads` / `main_seq` to `wot-engine`
    true = wot_ct_helpers:wait_until(
        fun() ->
            case wot_ref:engine_kv_get(wot_engine_port, <<"ref_heads">>, wot_ref:ref_heads_key(Repo, <<"main">>)) of
                {ok, V} when is_binary(V) -> true;
                _ -> false
            end
        end,
        5000
    ),
    ok.

%%--------------------------------------------------------------------
%% 2. Leader kill (`ra:stop_server`), election, landings & restart catchup
%%--------------------------------------------------------------------

t_leader_stop_failover_zero_lost_landings(Config) ->
    Sys = proplists:get_value(ra_sys, Config),
    Repo = <<"failover_repo">>,
    MainShard = wot_ref_reg:shard_for_ref(Repo, <<"main">>),

    %% Pre-failover landings (seq 1..2) + global state
    {ok, #{from_seq := 1, to_seq := 2}} = wot_ra_machine:ra_append_batch(Repo, [
        #{<<"revision_id">> => dummy_blake3(1), <<"tree_id">> => dummy_blake3(101)},
        #{<<"revision_id">> => dummy_blake3(2), <<"tree_id">> => dummy_blake3(102)}
    ]),
    ok = wot_ra_machine:ra_global_put(<<"leases">>, <<"lock_a">>, <<"v1">>),

    %% Locate current Raft leaders for `{shard, MainShard}` and `global`
    MainMembers = wot_ra_machine:cluster_members({shard, MainShard}),
    {ok, _, OldMainLeader} = wait_for_leader(MainMembers),
    GlobalMembers = wot_ra_machine:cluster_members(global),
    {ok, _, OldGlobalLeader} = wait_for_leader(GlobalMembers),

    %% Kill both leaders with `ra:stop_server/2` (2/3 majority remains)
    ok = ra:stop_server(Sys, OldMainLeader),
    ok = ra:stop_server(Sys, OldGlobalLeader),

    %% Wait for new leaders different from killed leaders
    AliveMain = lists:delete(OldMainLeader, MainMembers),
    AliveGlobal = lists:delete(OldGlobalLeader, GlobalMembers),
    {ok, _, NewMainLeader} = wait_for_leader(AliveMain),
    {ok, _, NewGlobalLeader} = wait_for_leader(AliveGlobal),
    ?assertNotEqual(OldMainLeader, NewMainLeader),
    ?assertNotEqual(OldGlobalLeader, NewGlobalLeader),

    %% Land batches 3..4 + CAS update + global CAS while old leaders remain stopped
    {ok, #{from_seq := 3, to_seq := 4}} = ra_append_retry(Repo, [
        #{<<"revision_id">> => dummy_blake3(3), <<"tree_id">> => dummy_blake3(103)},
        #{<<"revision_id">> => dummy_blake3(4), <<"tree_id">> => dummy_blake3(104)}
    ]),
    {ok, _} = ra_cas_retry(Repo, <<"change/failover1">>, #{
        <<"expected_seq">> => 0,
        <<"new_rev">> => dummy_blake3(301),
        <<"who">> => <<"user:alice">>,
        <<"reason">> => <<"during failover">>
    }),
    ok = ra_global_cas_retry(<<"leases">>, <<"lock_a">>, <<"v1">>, <<"v2">>),

    {ok, HeadMid} = wot_ra_machine:ra_head(Repo, <<"main">>),
    ?assertEqual(4, maps:get(seq, HeadMid)),
    ?assertEqual(dummy_blake3(4), maps:get(head, HeadMid)),
    ?assertEqual({ok, <<"v2">>}, wot_ra_machine:ra_global_get(<<"leases">>, <<"lock_a">>)),

    %% Restart the stopped leaders (`ra:restart_server/2`) and commit seq 5
    ok = ra:restart_server(Sys, OldMainLeader),
    ok = ra:restart_server(Sys, OldGlobalLeader),
    {ok, #{from_seq := 5, to_seq := 5}} = ra_append_retry(Repo, [
        #{<<"revision_id">> => dummy_blake3(5), <<"tree_id">> => dummy_blake3(105)}
    ]),

    {ok, HeadFinal} = wot_ra_machine:ra_head(Repo, <<"main">>),
    ?assertEqual(5, maps:get(seq, HeadFinal)),
    ?assertEqual(dummy_blake3(5), maps:get(head, HeadFinal)),

    %% Verify the restarted leaders caught up completely (0 lost landings, identical state on all 3 nodes)
    true = wot_ct_helpers:wait_until(
        fun() ->
            lists:all(
                fun(MId) ->
                    case ra:local_query(MId, {wot_ra_machine, query_head, [Repo, <<"main">>]}) of
                        {ok, {_, #{seq := 5, head := H, log_tip := L}}, _} ->
                            H =:= maps:get(head, HeadFinal) andalso L =:= maps:get(log_tip, HeadFinal);
                        _ ->
                            false
                    end
                end,
                MainMembers
            )
        end,
        5000
    ),
    lists:foreach(
        fun(Seq) ->
            {ok, #{revision := R}} = wot_ra_machine:ra_main_seq(Repo, Seq),
            ?assertEqual(wot_ref:parse_blake3(dummy_blake3(Seq)), R),
            {ok, {_, LocalEntry}, _} = ra:local_query(OldMainLeader, {wot_ra_machine, query_main_seq, [Repo, Seq]}),
            ?assertEqual(R, maps:get(revision, LocalEntry))
        end,
        [1, 2, 3, 4, 5]
    ),
    true = wot_ct_helpers:wait_until(
        fun() ->
            case ra:local_query(OldGlobalLeader, {wot_ra_machine, query_kv, [<<"leases">>, <<"lock_a">>]}) of
                {ok, {_, <<"v2">>}, _} -> true;
                _ -> false
            end
        end,
        5000
    ),
    ok.

%%--------------------------------------------------------------------
%% 3. Network partition simulation (minority no-stale-read + 1-node catchup)
%%--------------------------------------------------------------------

t_simulated_network_partition_and_catchup(_Config) ->
    Repo = <<"partition_repo">>,
    MainShard = wot_ref_reg:shard_for_ref(Repo, <<"main">>),
    MainMembers = wot_ra_machine:cluster_members({shard, MainShard}),
    GlobalMembers = wot_ra_machine:cluster_members(global),

    %% Seed initial state across all 3 members
    {ok, #{from_seq := 1, to_seq := 1}} = wot_ra_machine:ra_append_batch(Repo, [
        #{<<"revision_id">> => dummy_blake3(1), <<"tree_id">> => dummy_blake3(101)}
    ]),
    ok = wot_ra_machine:ra_global_put(<<"users">>, <<"alice">>, <<"k_v1">>),

    %% Part A: Isolate minority nodes -> cannot serve stale consistent reads or commit split-brain writes!
    {ok, _, LeaderA} = wait_for_leader(MainMembers),
    [FollowerA1, FollowerA2] = lists:delete(LeaderA, MainMembers),

    %% A1: Old leader isolated in 1/3 minority (both followers partitioned) -> `consistent_query` and writes time out,
    %% and local state does NOT apply uncommitted writes (no stale/dangling reads).
    lists:foreach(fun({N, _}) -> ok = sys:suspend(whereis(N)) end, [FollowerA1, FollowerA2]),
    try
        ?assert(is_pid(whereis(element(1, LeaderA)))),
        ReadResLdr = try ra:consistent_query(LeaderA, {wot_ra_machine, query_head, [Repo, <<"main">>]}, 400)
                     catch C1:R1 -> {C1, R1}
                     end,
        ?assert(is_minority_failure(ReadResLdr), {expected_no_quorum_leader_read, ReadResLdr}),
        WriteResLdr = try ra:process_command(LeaderA, {cas, Repo, <<"change/minority_probe">>, #{
                          <<"expected_seq">> => 0, <<"new_rev">> => dummy_blake3(99)
                      }}, 400)
                      catch C2:R2 -> {C2, R2}
                      end,
        ?assert(is_minority_failure(WriteResLdr), {expected_no_quorum_leader_write, WriteResLdr}),
        {ok, {_, LocalProbe}, _} = ra:local_query(LeaderA, {wot_ra_machine, query_head, [Repo, <<"change/minority_probe">>]}),
        ?assertEqual(0, maps:get(seq, LocalProbe))
    after
        lists:foreach(fun({N, _}) -> ok = sys:resume(whereis(N)) end, [FollowerA1, FollowerA2])
    end,

    %% A2: Isolated follower in 1/3 minority -> `consistent_query` fails cleanly
    lists:foreach(fun({N, _}) -> ok = sys:suspend(whereis(N)) end, [LeaderA, FollowerA1]),
    try
        ReadResFol = try ra:consistent_query(FollowerA2, {wot_ra_machine, query_head, [Repo, <<"main">>]}, 400)
                     catch C3:R3 -> {C3, R3}
                     end,
        ?assert(is_minority_failure(ReadResFol), {expected_no_quorum_follower_read, ReadResFol})
    after
        lists:foreach(fun({N, _}) -> ok = sys:resume(whereis(N)) end, [LeaderA, FollowerA1])
    end,

    %% Confirm `main` remains strictly at seq = 1 (no dangling main entries)
    {ok, HeadAfterMinority} = wait_consistent_head(MainMembers, Repo, <<"main">>),
    ?assertEqual(1, maps:get(seq, HeadAfterMinority)),
    ?assertEqual({ok, undefined}, wot_ra_machine:ra_main_seq(Repo, 2)),

    %% Part B: Partition 1 member (`IsolatedMain`, `IsolatedGlobal`) while 2/3 majority commits seq 2..4 & k_v2
    {ok, _, LeaderB} = wait_for_leader(MainMembers),
    [IsoMain | _] = lists:delete(LeaderB, MainMembers),
    {IsoMainName, _} = IsoMain,
    {ok, _, GLeaderB} = wait_for_leader(GlobalMembers),
    [IsoGlobal | _] = lists:delete(GLeaderB, GlobalMembers),
    {IsoGlobalName, _} = IsoGlobal,

    ok = sys:suspend(whereis(IsoMainName)),
    ok = sys:suspend(whereis(IsoGlobalName)),
    try
        {ok, #{from_seq := 2, to_seq := 4}} = ra_append_retry(Repo, [
            #{<<"revision_id">> => dummy_blake3(2), <<"tree_id">> => dummy_blake3(102)},
            #{<<"revision_id">> => dummy_blake3(3), <<"tree_id">> => dummy_blake3(103)},
            #{<<"revision_id">> => dummy_blake3(4), <<"tree_id">> => dummy_blake3(104)}
        ]),
        ok = ra_global_cas_retry(<<"users">>, <<"alice">>, <<"k_v1">>, <<"k_v2">>),

        %% Majority quorum immediately sees seq = 4 and k_v2; seq 5 is strictly undefined (no dangling reads)
        {ok, #{seq := 4} = MajHead} = wot_ra_machine:ra_head(Repo, <<"main">>),
        ?assertEqual(dummy_blake3(4), maps:get(head, MajHead)),
        ?assertEqual({ok, undefined}, wot_ra_machine:ra_main_seq(Repo, 5)),
        ?assertEqual({ok, <<"k_v2">>}, wot_ra_machine:ra_global_get(<<"users">>, <<"alice">>))
    after
        ok = sys:resume(whereis(IsoMainName)),
        ok = sys:resume(whereis(IsoGlobalName))
    end,

    %% Verify isolated members catch up completely via Raft replication to exact head, log_tip, main_seq, and global KV
    {ok, ExpectedHead} = wot_ra_machine:ra_head(Repo, <<"main">>),
    true = wot_ct_helpers:wait_until(
        fun() ->
            case ra:local_query(IsoMain, {wot_ra_machine, query_head, [Repo, <<"main">>]}) of
                {ok, {_, ExpectedHead}, _} -> true;
                _ -> false
            end
        end,
        5000
    ),
    lists:foreach(
        fun(Seq) ->
            {ok, {_, Entry}, _} = ra:local_query(IsoMain, {wot_ra_machine, query_main_seq, [Repo, Seq]}),
            ?assertEqual(wot_ref:parse_blake3(dummy_blake3(Seq)), maps:get(revision, Entry))
        end,
        [1, 2, 3, 4]
    ),
    true = wot_ct_helpers:wait_until(
        fun() ->
            case ra:local_query(IsoGlobal, {wot_ra_machine, query_kv, [<<"users">>, <<"alice">>]}) of
                {ok, {_, <<"k_v2">>}, _} -> true;
                _ -> false
            end
        end,
        5000
    ),

    %% Advance one more commit (seq 5) after healing and confirm all 3 members agree cleanly
    {ok, #{from_seq := 5, to_seq := 5}} = wot_ra_machine:ra_append_batch(Repo, [
        #{<<"revision_id">> => dummy_blake3(5), <<"tree_id">> => dummy_blake3(105)}
    ]),
    {ok, FinalHead} = wot_ra_machine:ra_head(Repo, <<"main">>),
    ?assertEqual(5, maps:get(seq, FinalHead)),
    true = wot_ct_helpers:wait_until(
        fun() ->
            lists:all(
                fun(MId) ->
                    case ra:local_query(MId, {wot_ra_machine, query_head, [Repo, <<"main">>]}) of
                        {ok, {_, FinalHead}, _} -> true;
                        _ -> false
                    end
                end,
                MainMembers
            )
        end,
        5000
    ),
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

dummy_blake3(N) ->
    wot_ref:format_blake3(crypto:hash(sha256, <<"cluster_rev_", (integer_to_binary(N))/binary>>)).

find_ref_on_other_shard(Repo, AvoidShard) ->
    find_ref_loop(Repo, AvoidShard, 0).

find_ref_loop(Repo, AvoidShard, N) ->
    Candidate = <<"change/c_", (integer_to_binary(N))/binary>>,
    case wot_ref_reg:shard_for_ref(Repo, Candidate) of
        AvoidShard -> find_ref_loop(Repo, AvoidShard, N + 1);
        _ -> Candidate
    end.

wait_for_leader(Members) ->
    wait_for_leader(Members, 5000).

wait_for_leader(Members, TimeoutMs) when TimeoutMs =< 0 ->
    try_members_once(Members);
wait_for_leader(Members, TimeoutMs) ->
    case try_members_once(Members) of
        {ok, _, Ldr} = Ok when Ldr =/= undefined ->
            Ok;
        _ ->
            timer:sleep(30),
            wait_for_leader(Members, TimeoutMs - 30)
    end.

try_members_once([]) ->
    {error, no_leader};
try_members_once([M | Rest]) ->
    try ra:members(M, 1000) of
        {ok, Mem, Ldr} when Ldr =/= undefined -> {ok, Mem, Ldr};
        _ -> try_members_once(Rest)
    catch
        _:_ -> try_members_once(Rest)
    end.

ra_append_retry(Repo, Items) ->
    retry_op(fun() -> wot_ra_machine:ra_append_batch(Repo, Items) end, 5000).

ra_cas_retry(Repo, Ref, Update) ->
    retry_op(fun() -> wot_ra_machine:ra_cas(Repo, Ref, Update) end, 5000).

ra_global_cas_retry(Part, Key, Exp, New) ->
    retry_op(fun() -> wot_ra_machine:ra_global_cas(Part, Key, Exp, New) end, 5000).

retry_op(Fun, TimeoutMs) when TimeoutMs =< 0 ->
    Fun();
retry_op(Fun, TimeoutMs) ->
    case Fun() of
        {error, no_leader_available} ->
            timer:sleep(50),
            retry_op(Fun, TimeoutMs - 50);
        {error, noproc} ->
            timer:sleep(50),
            retry_op(Fun, TimeoutMs - 50);
        Other ->
            Other
    end.

wait_consistent_head(Members, Repo, RefName) ->
    retry_op(
        fun() ->
            case try_members_once(Members) of
                {ok, _, Ldr} ->
                    case ra:consistent_query(Ldr, {wot_ra_machine, query_head, [Repo, RefName]}, 2000) of
                        {ok, Res, _} -> {ok, Res};
                        _ -> {error, no_leader_available}
                    end;
                _ ->
                    {error, no_leader_available}
            end
        end,
        5000
    ).

is_minority_failure({timeout, _}) -> true;
is_minority_failure({error, _}) -> true;
is_minority_failure({exit, _}) -> true;
is_minority_failure({'EXIT', _}) -> true;
is_minority_failure(_) -> false.
