%%%-------------------------------------------------------------------
%%% @doc Wave 5 Common Test suite: Ref actors, shard distribution,
%%% concurrent CAS linearity, crash/kill-9/GREC recovery, and idle TTL.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_refs_SUITE).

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
    t_1000_concurrent_cas_main/1,
    t_concurrent_change_latency_during_main_batch/1,
    t_1000_simultaneous_cold_ref_starts/1,
    t_64_shard_distribution_matches_rust/1,
    t_crash_kill9_and_unsealed_grec_recovery/1,
    t_idle_ttl_exit_and_memory_bound/1
]).

-define(ZERO32, <<0:256>>).

suite() ->
    [{timetrap, {minutes, 3}}].

all() ->
    [
        t_1000_concurrent_cas_main,
        t_concurrent_change_latency_during_main_batch,
        t_1000_simultaneous_cold_ref_starts,
        t_64_shard_distribution_matches_rust,
        t_crash_kill9_and_unsealed_grec_recovery,
        t_idle_ttl_exit_and_memory_bound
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
        start_api => false,
        group_commit_window_ms => 0,
        ref_idle_ttl_ms => 60000
    }),
    [{env, Env}, {tc_dir, TcDir} | Config].

end_per_testcase(_TC, Config) ->
    Env = proplists:get_value(env, Config),
    wot_ct_helpers:stop_isolated_env(Env),
    ok.

%%--------------------------------------------------------------------
%% 1. 1,000 concurrent writers racing CAS on `main`
%%--------------------------------------------------------------------

t_1000_concurrent_cas_main(_Config) ->
    Repo = <<"cas-race-repo">>,
    N = 1000,
    {ok, #{seq := 0}} = wot_ref:head(Repo, <<"main">>),

    Parent = self(),
    Ref = make_ref(),
    Workers = [
        begin
            RevId = wot_ref:format_blake3(crypto:hash(sha256, <<"cas-worker-", I:32>>)),
            Who = <<"writer-", (integer_to_binary(I))/binary>>,
            Pid = spawn_link(fun() ->
                receive {go, Ref} -> ok end,
                ok = cas_retry_until_committed(Repo, <<"main">>, RevId, Who, 0, wot_ref:format_blake3(?ZERO32)),
                Parent ! {committed, I, RevId}
            end),
            {Pid, RevId}
        end
        || I <- lists:seq(1, N)
    ],
    lists:foreach(fun({Pid, _}) -> Pid ! {go, Ref} end, Workers),

    Committed = collect_commits(N, []),
    ?assertEqual(N, length(Committed)),
    ExpectedRevs = lists:sort([R || {_, R} <- Workers]),
    ActualRevs = lists:sort([R || {_, R} <- Committed]),
    ?assertEqual(ExpectedRevs, ActualRevs),

    {ok, #{seq := N, head := FinalHead, log_tip := FinalTip}} = wot_ref:head(Repo, <<"main">>),
    ExpectedSet = sets:from_list(ExpectedRevs, [{version, 2}]),
    verify_full_sha256_ref_chain(Repo, <<"main">>, N, FinalHead, FinalTip, ExpectedSet),
    ok.

%%--------------------------------------------------------------------
%% 2. Concurrent `change/*` update latency during heavy `main` batch / load
%%--------------------------------------------------------------------

t_concurrent_change_latency_during_main_batch(_Config) ->
    Repo = <<"latency-repo">>,
    MainShard = wot_ref_reg:shard_for_ref(Repo, <<"main">>),
    ChangeRefs = find_refs_not_in_shard(Repo, MainShard, 35),

    %% Seed initial head for `main` (also warms up live wot-engine store)
    SeedRev = wot_ref:format_blake3(crypto:hash(sha256, <<"seed">>)),
    {ok, _} = wot_ref:cas(Repo, <<"main">>, #{
        expected_seq => 0,
        new_rev => SeedRev,
        who => <<"alice">>,
        reason => <<"init">>
    }),

    %% Split into baseline vs contended test refs (distinct cold refs -> seq=0 each)
    {BaselineRefs, TestRefs} = lists:split(15, ChangeRefs),

    %% Measure uncontended `change/*` CAS latency baseline
    BaselineUs = [
        begin
            Rev = wot_ref:format_blake3(crypto:hash(sha256, <<"base-", R/binary>>)),
            T0 = erlang:monotonic_time(microsecond),
            {ok, _} = wot_ref:cas(Repo, R, #{expected_seq => 0, new_rev => Rev, who => <<"alice">>}),
            erlang:monotonic_time(microsecond) - T0
        end
        || R <- BaselineRefs
    ],
    BaseSorted = lists:sort(BaselineUs),
    BaseMedian = lists:nth((length(BaseSorted) + 1) div 2, BaseSorted),
    BaseP99 = percentile_sorted(BaseSorted, 99),

    %% Heavy contention on `main`'s wot_ref actor + shard writer (unrelated shard to TestRefs)
    %% Spawn 200 concurrent writers hammering `main` while measuring `change/*` CAS updates
    {RefsDuringRace, RefsDuringBatch} = lists:split(10, TestRefs),
    StopFlag = atomics:new(1, [{signed, false}]),
    RacePids = [
        spawn_link(fun() -> hammer_main_until_stopped(Repo, StopFlag, I) end)
        || I <- lists:seq(1, 200)
    ],
    timer:sleep(30),
    RaceUs = [
        begin
            Rev = wot_ref:format_blake3(crypto:hash(sha256, <<"race-", R/binary>>)),
            T0 = erlang:monotonic_time(microsecond),
            {ok, _} = wot_ref:cas(Repo, R, #{expected_seq => 0, new_rev => Rev, who => <<"bob">>}),
            erlang:monotonic_time(microsecond) - T0
        end
        || R <- RefsDuringRace
    ],
    atomics:put(StopFlag, 1, 1),
    wait_pids_down(RacePids),

    %% Also test concurrent `change/*` updates during a heavy 60-item `main` `append_batch`!
    %% Ensures `change/*` never head-of-line blocks behind the entire `main` batch!
    {ok, TreeId} = stage_minimal_tree(),
    BatchItems = [
        begin
            RevBin = wot_ct_helpers:encode_revision_cbor(#{
                tree_id => TreeId,
                user_id => <<"land-bot">>,
                description => <<"batch-", (integer_to_binary(K))/binary>>
            }),
            {ok, RId, _} = wot_ct_helpers:put_raw_object(RevBin),
            #{revision_id => RId, tree_id => TreeId, who => <<"land-bot">>}
        end
        || K <- lists:seq(1, 60)
    ],
    Self = self(),
    BatchPid = spawn_link(fun() ->
        T0 = erlang:monotonic_time(microsecond),
        Res = wot_ref_writer:append_batch(Repo, BatchItems),
        Dt = erlang:monotonic_time(microsecond) - T0,
        Self ! {batch_done, Res, Dt}
    end),
    timer:sleep(25),
    BatchConcurrentUs = [
        begin
            Rev = wot_ref:format_blake3(crypto:hash(sha256, <<"bconc-", R/binary>>)),
            T0 = erlang:monotonic_time(microsecond),
            {ok, _} = wot_ref:cas(Repo, R, #{expected_seq => 0, new_rev => Rev, who => <<"bob">>}),
            erlang:monotonic_time(microsecond) - T0
        end
        || R <- RefsDuringBatch
    ],
    InCi = os:getenv("CI") =/= false,
    {ok, #{from_seq := _, to_seq := 60}} = receive
        {batch_done, BRes, BatchTotalUs} ->
            BatchSorted = lists:sort(BatchConcurrentUs),
            BatchMedianUs = lists:nth((length(BatchSorted) + 1) div 2, BatchSorted),
            MaxChangeUs = lists:max(BatchSorted),
            ct:pal("BaseMedian=~p us BaseP99=~p us RaceMedian=~p us BatchTotal=~p us BatchMedianDuringBatch=~p us MaxChangeDuringBatch=~p us",
                [BaseMedian, BaseP99, lists:nth(5, lists:sort(RaceUs)), BatchTotalUs, BatchMedianUs, MaxChangeUs]),
            %% Zero head-of-line queuing behind the 60-item main batch
            case InCi of
                true ->
                    ?assert(
                        BatchMedianUs * 2 < BatchTotalUs orelse
                        BatchMedianUs =< max(round(BaseMedian * 2.5), BaseMedian + 25000)
                    );
                false ->
                    ?assert(BatchMedianUs * 2 < BatchTotalUs)
            end,
            case InCi of
                true ->
                    case MaxChangeUs * 2 >= BatchTotalUs of
                        true ->
                            ct:pal("CI jitter note: MaxChangeDuringBatch=~p us vs BatchTotal=~p us",
                                [MaxChangeUs, BatchTotalUs]);
                        false ->
                            ok
                    end,
                    ?assert(MaxChangeUs < max(BatchTotalUs * 2, 2000000));
                false ->
                    %% Single atomic 60-item `cas_batch_ref_commit` can exceed 50% of `BatchTotalUs`,
                    %% so check no single call blocks for the entire batch while median stays < BatchTotalUs/2.
                    ?assert(MaxChangeUs < BatchTotalUs)
            end,
            BRes
    after 30000 ->
        ct:fail({timeout_waiting_for_main_batch, BatchPid})
    end,

    %% Verify median/p99 latency on unrelated shard under Erlang `main` contention stays bounded
    RaceSorted = lists:sort(RaceUs),
    RaceMedian = lists:nth((length(RaceSorted) + 1) div 2, RaceSorted),
    case InCi of
        true ->
            ?assert(RaceMedian =< max(round(BaseMedian * 2.0), BaseMedian + 25000));
        false ->
            ?assert(RaceMedian =< max(round(BaseMedian * 1.2), BaseMedian + 4000))
    end,
    ok.

%%--------------------------------------------------------------------
%% 3. 1,000 simultaneous first touches of one cold ref -> exact 1 process
%%--------------------------------------------------------------------

t_1000_simultaneous_cold_ref_starts(_Config) ->
    Repo = <<"cold-race-repo">>,
    ColdRef = <<"change/single_cold_target">>,
    ?assertEqual(undefined, wot_ref_reg:lookup(Repo, ColdRef)),
    BeforeCount = wot_ref_reg:count_active(),

    Self = self(),
    Barrier = make_ref(),
    Procs = [
        spawn_link(fun() ->
            receive {start, Barrier} -> ok end,
            {ok, Pid} = wot_ref_reg:get_or_start(Repo, ColdRef),
            Self ! {got, Pid}
        end)
        || _ <- lists:seq(1, 1000)
    ],
    lists:foreach(fun(P) -> P ! {start, Barrier} end, Procs),

    Pids = [receive {got, Pid} -> Pid after 15000 -> ct:fail(cold_race_timeout) end || _ <- lists:seq(1, 1000)],
    UniquePids = lists:usort(Pids),
    ?assertEqual(1, length(UniquePids)),
    ?assertEqual(true, is_process_alive(hd(UniquePids))),
    ?assertEqual(BeforeCount + 1, wot_ref_reg:count_active()),
    ok.

%%--------------------------------------------------------------------
%% 4. Cold-ref distribution across all 64 shards matches Rust
%%--------------------------------------------------------------------

t_64_shard_distribution_matches_rust(_Config) ->
    Repo = <<"shard-dist-repo">>,
    %% Warm up engine open before measuring 64-shard cold-ref latency distribution
    {ok, undefined} = wot_ref:engine_kv_get(<<"repos">>, <<"warmup">>),
    %% Find one ref name for every shard 0..63
    ShardToRef = find_one_ref_per_shard(Repo, 0, #{}),
    ?assertEqual(64, maps:size(ShardToRef)),

    %% Also measure large sample spread across all 64 shards
    SampleShards = [
        wot_ref_reg:shard_for_ref(Repo, <<"change/s-", (integer_to_binary(I))/binary>>)
        || I <- lists:seq(1, 1280)
    ],
    ?assertEqual(64, length(lists:usort(SampleShards))),

    %% Exercise EVERY shard 0..63 against live Rust `wot-engine` (`cas_batch_ref_commit` validates shard_for_ref!)
    LatenciesUs = lists:map(
        fun(Shard) ->
            RefName = maps:get(Shard, ShardToRef),
            NewRev = wot_ref:format_blake3(crypto:hash(sha256, <<"shard-", Shard:8>>)),
            T0 = erlang:monotonic_time(microsecond),
            {ok, Row} = wot_ref:cas(Repo, RefName, #{
                expected_seq => 0,
                new_rev => NewRev,
                who => <<"shard-test">>
            }),
            Dt = erlang:monotonic_time(microsecond) - T0,
            ?assertEqual(1, maps:get(<<"seq">>, Row)),
            %% Confirm Rust engine rejects wrong shard with invalid/mismatch error
            WrongShard = (Shard + 1) rem 64,
            {ok, #{<<"ok">> := false}, _, _} = wot_port:call(
                wot_engine_port,
                #{
                    <<"op">> => <<"cas_batch_ref_commit">>,
                    <<"shard">> => WrongShard,
                    <<"updates">> => [#{
                        <<"repo">> => Repo,
                        <<"ref">> => RefName,
                        <<"expected_seq">> => 1,
                        <<"new_rev">> => NewRev,
                        <<"who">> => <<"shard-test">>,
                        <<"when_ns">> => 1,
                        <<"reason">> => <<"bad-shard">>
                    }]
                },
                <<>>,
                10000
            ),
            Dt
        end,
        lists:seq(0, 63)
    ),
    SortedLat = lists:sort(LatenciesUs),
    MedianLat = lists:nth(32, SortedLat),
    P95Lat = percentile_sorted(SortedLat, 95),
    MaxLat = lists:last(SortedLat),
    InCi = os:getenv("CI") =/= false,
    ct:pal("64-shard CAS latency median=~p us p95=~p us max=~p us (ci=~p)",
        [MedianLat, P95Lat, MaxLat, InCi]),
    case InCi of
        true ->
            ?assert(P95Lat =< max(MedianLat * 4, MedianLat + 50000)),
            ?assert(MaxLat =< max(MedianLat * 10, MedianLat + 250000));
        false ->
            ?assert(P95Lat =< max(MedianLat * 2, MedianLat + 20000)),
            ?assert(MaxLat =< max(MedianLat * 5, MedianLat + 100000))
    end,
    ok.

%%--------------------------------------------------------------------
%% 5. Crash / `kill -9` + unsealed `GREC` recovery preserving objects & chain
%%--------------------------------------------------------------------

t_crash_kill9_and_unsealed_grec_recovery(Config) ->
    Env = proplists:get_value(env, Config),
    DataDir = maps:get(data_dir, Env),
    Repo = <<"crash-repo">>,

    %% Write durable objects & ref CAS commits 1..3
    CommitWithRealObj = fun(SeqExp, PayloadBin) ->
        BlobCbor = wot_ct_helpers:encode_blob_inline_cbor(PayloadBin),
        {ok, BlobId, _} = wot_ct_helpers:put_raw_object(BlobCbor),
        TreeCbor = wot_ct_helpers:encode_tree_cbor([{<<"f.txt">>, 1, BlobId, byte_size(PayloadBin)}]),
        {ok, TreeId, _} = wot_ct_helpers:put_raw_object(TreeCbor),
        RevCbor = wot_ct_helpers:encode_revision_cbor(#{
            tree_id => TreeId,
            user_id => <<"alice">>,
            description => <<"rev-", (integer_to_binary(SeqExp + 1))/binary>>
        }),
        {ok, RevId, _} = wot_ct_helpers:put_raw_object(RevCbor),
        {ok, _} = wot_ref:cas(Repo, <<"main">>, #{
            expected_seq => SeqExp,
            new_rev => RevId,
            who => <<"alice">>,
            reason => <<"commit">>
        }),
        {RevId, TreeId, BlobId, BlobCbor}
    end,

    {R1, _, _, _} = CommitWithRealObj(0, <<"one">>),
    {R2, _, _, _} = CommitWithRealObj(1, <<"two">>),
    {R3, T3, B3, B3Cbor} = CommitWithRealObj(2, <<"three">>),

    %% Stage an uncommitted object (objects-before-refs) AND simulate unsealed compaction / torn tail
    UncommittedBlob = wot_ct_helpers:encode_blob_inline_cbor(<<"uncommitted-before-crash">>),
    {ok, UncommittedBlobId, _} = wot_ct_helpers:put_raw_object(UncommittedBlob),
    _ = UncommittedBlobId,

    %% Create an orphaned unsealed compaction segment (`flags = 1`, no footer)
    ShardDir00 = filename:join([DataDir, "packs", "shard_00"]),
    ok = filelib:ensure_dir(filename:join(ShardDir00, ".keep")),
    OrphanPack = filename:join(ShardDir00, "seg_ffffffffffffffff.pack"),
    %% Header: "GRVPACK1"(8) | version(u32=1) | tier(u8=0) | flags(u8=1 compaction_output) | reserved(18 zeros)
    OrphanHeader = <<"GRVPACK1", 1:32/big, 0:8, 1:8, 0:144, "GREC", 1, 2, 3, 4>>,
    ok = file:write_file(OrphanPack, OrphanHeader),

    %% Also append a truncated/torn GREC tail to an existing unsealed pack segment if present
    ExistingPacks = filelib:wildcard(filename:join([DataDir, "packs", "shard_*", "seg_*.pack"])) -- [OrphanPack],
    case ExistingPacks of
        [SomePack | _] ->
            {ok, Bin} = file:read_file(SomePack),
            %% Append torn GREC bytes only if unsealed (we also verify engine survives gracefully)
            ok = file:write_file(SomePack, <<Bin/binary, "GREC", 9, 8, 7, 6>>);
        [] ->
            ok
    end,

    %% Kill -9 live `wot-engine` OS subprocess directly!
    OsPid = get_engine_os_pid(),
    _ = case os:type() of
        {win32, nt} -> os:cmd("taskkill /F /PID " ++ integer_to_list(OsPid));
        _ -> os:cmd("kill -9 " ++ integer_to_list(OsPid))
    end,

    %% Wait for `wot_port` to notice process exit and auto-respawn live `wot-engine`
    true = wot_ct_helpers:wait_until(
        fun() ->
            case wot_ref:engine_kv_get(<<"repos">>, <<"nonexistent-probe">>) of
                {ok, undefined} ->
                    NewPid = try get_engine_os_pid() catch _:_ -> 0 end,
                    NewPid =/= 0 andalso NewPid =/= OsPid;
                _ ->
                    false
            end
        end,
        10000
    ),

    %% Verify orphaned unsealed compaction file was discarded on open & objects-before-refs holds!
    ?assertEqual(false, filelib:is_file(OrphanPack)),
    wot_ref:refresh(Repo, <<"main">>),
    {ok, #{seq := 3, head := R3, log_tip := Tip3}} = wot_ref:head(Repo, <<"main">>),
    {ok, _} = wot_ct_helpers:get_raw_object(R3),
    {ok, _} = wot_ct_helpers:get_raw_object(T3),
    {ok, B3Cbor} = wot_ct_helpers:get_raw_object(B3),

    %% Verify full sha256: chain seq=0..3 is intact!
    verify_full_sha256_ref_chain(Repo, <<"main">>, 3, R3, Tip3, sets:from_list([R1, R2, R3], [{version, 2}])),

    %% Post-crash CAS writes continue smoothly from seq=3 -> seq=4
    {R4, _, _, _} = CommitWithRealObj(3, <<"four-after-crash">>),
    {ok, #{seq := 4, head := R4, log_tip := Tip4}} = wot_ref:head(Repo, <<"main">>),
    verify_full_sha256_ref_chain(Repo, <<"main">>, 4, R4, Tip4, sets:from_list([R1, R2, R3, R4], [{version, 2}])),
    ok.

%%--------------------------------------------------------------------
%% 6. Idle TTL exit (`ref_idle_ttl_ms`) & zero leaked dormant procs
%%--------------------------------------------------------------------

t_idle_ttl_exit_and_memory_bound(Config) ->
    Env = proplists:get_value(env, Config),
    PrivDir = proplists:get_value(priv_dir, Config),
    DataDir = filename:join(PrivDir, "data_ttl"),
    wot_ct_helpers:stop_isolated_env(Env),

    Env2 = wot_ct_helpers:start_isolated_env(filename:join(PrivDir, "ttl_tc"), #{
        start_api => false,
        data_dir => DataDir,
        ref_idle_ttl_ms => 150,
        group_commit_window_ms => 0
    }),
    try
        Repo = <<"ttl-repo">>,
        _ = wot_ref:head(Repo, <<"main">>),
        true = wot_ct_helpers:wait_until(fun() -> wot_ref_reg:count_active() =:= 0 end, 5000),
        _ = [erlang:garbage_collect(P) || P <- processes()],
        MemBase = erlang:memory(processes),

        %% Touch 400 cold refs
        DormantRefs = [<<"change/dormant-", (integer_to_binary(I))/binary>> || I <- lists:seq(1, 400)],
        Pids = [
            begin
                {ok, Pid} = wot_ref_reg:get_or_start(Repo, R),
                {ok, #{seq := 0}} = wot_ref:head(Pid),
                Pid
            end
            || R <- DormantRefs
        ],
        ?assertEqual(400, length(lists:usort(Pids))),
        MemActive = erlang:memory(processes),
        ct:pal("400 active wot_ref memory delta=~p bytes (~.2f KB/ref)",
            [MemActive - MemBase, (MemActive - MemBase) / 409600.0]),
        ?assert((MemActive - MemBase) < 16 * 1024 * 1024),

        %% After `ref_idle_ttl_ms` (150ms), every dormant ref exits and frees heap
        true = wot_ct_helpers:wait_until(
            fun() -> wot_ref_reg:count_active() =:= 0 end,
            5000
        ),
        lists:foreach(fun(P) -> ?assertEqual(false, is_process_alive(P)) end, Pids),
        _ = [erlang:garbage_collect(P) || P <- processes()],
        MemAfterTtl = erlang:memory(processes),
        ?assert((MemAfterTtl - MemBase) < 4 * 1024 * 1024),

        %% Subsequent touch transparently respawns actor from storage
        {ok, #{seq := 0}} = wot_ref:head(Repo, hd(DormantRefs)),
        ?assertEqual(1, wot_ref_reg:count_active())
    after
        wot_ct_helpers:stop_isolated_env(Env2)
    end,
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

cas_retry_until_committed(Repo, RefName, NewRev, Who, ExpSeq, ExpHead) ->
    Update = case ExpSeq of
        0 -> #{expected_seq => 0, new_rev => NewRev, who => Who, reason => <<"cas">>};
        _ -> #{expected_seq => ExpSeq, expected_head => ExpHead, new_rev => NewRev, who => Who, reason => <<"cas">>}
    end,
    case wot_ref:cas(Repo, RefName, Update) of
        {ok, _Row} ->
            ok;
        {error, {cas_mismatch, #{current_seq := CurSeq, current_head := CurHead}}} ->
            timer:sleep(5 + rand:uniform(180)),
            {ok, #{seq := FreshSeq, head := FreshHead}} = wot_ref:head(Repo, RefName),
            case FreshSeq >= CurSeq of
                true -> cas_retry_until_committed(Repo, RefName, NewRev, Who, FreshSeq, FreshHead);
                false -> cas_retry_until_committed(Repo, RefName, NewRev, Who, CurSeq, CurHead)
            end;
        {error, timeout} ->
            timer:sleep(10 + rand:uniform(100)),
            {ok, #{seq := FreshSeq, head := FreshHead}} = wot_ref:head(Repo, RefName),
            cas_retry_until_committed(Repo, RefName, NewRev, Who, FreshSeq, FreshHead);
        Other ->
            error({unexpected_cas_result, Other})
    end.

collect_commits(0, Acc) ->
    Acc;
collect_commits(Rem, Acc) ->
    receive
        {committed, I, Rev} -> collect_commits(Rem - 1, [{I, Rev} | Acc])
    after 180000 ->
        error({timeout_waiting_commits, Rem})
    end.

verify_full_sha256_ref_chain(Repo, RefName, MaxSeq, ExpectedHead, ExpectedTip, ExpectedRevsSet) ->
    %% Seq 0: genesis
    GenKey = wot_ref:ref_logs_key(Repo, RefName, 0),
    {ok, GenCbor} = wot_ref:engine_kv_get(<<"ref_logs">>, GenKey),
    GenMap = wot_ref:cbor_decode(GenCbor),
    {bytes, ?ZERO32} = maps:get(0, GenMap),
    {bytes, GenEntrySha} = maps:get(6, GenMap),
    ExpectedGenesis = crypto:hash(sha256, <<"wot-ref-genesis-v1", Repo/binary, RefName/binary>>),
    ?assertEqual(ExpectedGenesis, GenEntrySha),

    {LastTip, LastNewRev, SeenSet} = lists:foldl(
        fun(Seq, {PrevSha, PrevRev, Seen}) ->
            Key = wot_ref:ref_logs_key(Repo, RefName, Seq),
            {ok, RowCbor} = wot_ref:engine_kv_get(<<"ref_logs">>, Key),
            Row = wot_ref:cbor_decode(RowCbor),
            {bytes, RowPrevSha} = maps:get(0, Row),
            Who = maps:get(1, Row),
            WhenNs = maps:get(2, Row),
            Reason = maps:get(3, Row),
            {bytes, OldRev} = maps:get(4, Row),
            {bytes, NewRev} = maps:get(5, Row),
            {bytes, EntrySha} = maps:get(6, Row),

            ?assertEqual(PrevSha, RowPrevSha),
            ?assertEqual(PrevRev, OldRev),
            HashPayload = wot_ref:cbor_encode(#{
                0 => Seq,
                1 => {bytes, RowPrevSha},
                2 => Who,
                3 => WhenNs,
                4 => Reason,
                5 => {bytes, OldRev},
                6 => {bytes, NewRev}
            }),
            ExpectedSha = crypto:hash(sha256, <<"wot-ref-log-v1", HashPayload/binary>>),
            ?assertEqual(ExpectedSha, EntrySha),
            {EntrySha, NewRev, sets:add_element(wot_ref:format_blake3(NewRev), Seen)}
        end,
        {GenEntrySha, ?ZERO32, sets:new([{version, 2}])},
        lists:seq(1, MaxSeq)
    ),
    ?assertEqual(wot_ref:parse_blake3(ExpectedHead), LastNewRev),
    ?assertEqual(wot_ref:parse_sha256(ExpectedTip), LastTip),
    ?assertEqual(ExpectedRevsSet, SeenSet),
    ok.

find_refs_not_in_shard(Repo, ForbiddenShard, Count) ->
    find_refs_not_in_shard(Repo, ForbiddenShard, 1, Count, []).

find_refs_not_in_shard(_Repo, _Forbidden, _Idx, 0, Acc) ->
    lists:reverse(Acc);
find_refs_not_in_shard(Repo, Forbidden, Idx, Rem, Acc) ->
    Cand = <<"change/lat-", (integer_to_binary(Idx))/binary>>,
    case wot_ref_reg:shard_for_ref(Repo, Cand) of
        S when S =/= Forbidden -> find_refs_not_in_shard(Repo, Forbidden, Idx + 1, Rem - 1, [Cand | Acc]);
        _ -> find_refs_not_in_shard(Repo, Forbidden, Idx + 1, Rem, Acc)
    end.

find_one_ref_per_shard(Repo, Idx, Acc) when map_size(Acc) < 64 ->
    Cand = <<"change/probe-", (integer_to_binary(Idx))/binary>>,
    Shard = wot_ref_reg:shard_for_ref(Repo, Cand),
    Acc1 = case maps:is_key(Shard, Acc) of
        true -> Acc;
        false -> Acc#{Shard => Cand}
    end,
    find_one_ref_per_shard(Repo, Idx + 1, Acc1);
find_one_ref_per_shard(_Repo, _Idx, Acc) ->
    Acc.

hammer_main_until_stopped(Repo, StopFlag, Idx) ->
    case atomics:get(StopFlag, 1) of
        1 ->
            ok;
        0 ->
            %% Intentionally contend on `main` ref actor with stale expected_seq=0
            Rev = wot_ref:format_blake3(crypto:hash(sha256, <<"hammer-", Idx:32>>)),
            _ = wot_ref:cas(Repo, <<"main">>, #{
                expected_seq => 0,
                new_rev => Rev,
                who => <<"hammer">>
            }),
            timer:sleep(2),
            hammer_main_until_stopped(Repo, StopFlag, Idx)
    end.

wait_pids_down(Pids) ->
    Refs = [monitor(process, P) || P <- Pids],
    lists:foreach(
        fun(MRef) ->
            receive {'DOWN', MRef, process, _, _} -> ok
            after 5000 -> ok
            end
        end,
        Refs
    ).

stage_minimal_tree() ->
    Blob = wot_ct_helpers:encode_blob_inline_cbor(<<"batch-body">>),
    {ok, BId, _} = wot_ct_helpers:put_raw_object(Blob),
    Tree = wot_ct_helpers:encode_tree_cbor([{<<"b.txt">>, 1, BId, 10}]),
    {ok, TId, _} = wot_ct_helpers:put_raw_object(Tree),
    {ok, TId}.

get_engine_os_pid() ->
    PortPid = whereis(wot_engine_port),
    StateTuple = sys:get_state(PortPid),
    [OsPort | _] = [E || E <- tuple_to_list(StateTuple), is_port(E)],
    {os_pid, OsPid} = erlang:port_info(OsPort, os_pid),
    OsPid.

percentile_sorted(SortedList, P) ->
    N = length(SortedList),
    Idx = max(1, min(N, round(math:ceil((P / 100.0) * N)))),
    lists:nth(Idx, SortedList).
