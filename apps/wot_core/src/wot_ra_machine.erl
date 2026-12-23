%%%-------------------------------------------------------------------
%%% @doc G9 `ra_machine` behaviour replicating all 64 shards (`wot_shard_00..63`)
%%% and `shard_global` (`users`, `sessions`, `machines`, `repos`, `change_ids`,
%%% `export_names`, `review_comments`, `leases`, `purge_epochs`, etc.).
%%%
%%% Supports deterministic state machine replication + linearizable
%%% `ra:consistent_query/3` reads + idempotent persistence into `wot-engine`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ra_machine).
-behaviour(ra_machine).
-compile({no_auto_import, [apply/3]}).

-export([
    %% ra_machine callbacks
    init/1,
    apply/3,
    overview/1,
    state_enter/2,
    %% Query & effect helpers (exported for MFA/ra:consistent_query)
    query_kv/3,
    query_head/3,
    query_main_seq/3,
    persist_to_engine/2,
    sync_leader_to_engine/1,
    %% Cluster lifecycle & G9 client APIs
    start_cluster/2,
    stop_cluster/1,
    is_active/0,
    shard_cluster_name/1,
    cluster_members/1,
    ra_cas/3,
    ra_commit_batch/3,
    ra_append_batch/2,
    ra_append_batch/3,
    ra_head/2,
    ra_main_seq/2,
    ra_global_put/3,
    ra_global_get/2,
    ra_global_cas/4,
    ra_global_delete/2
]).

-define(ZERO32, <<0:256>>).
-define(CLUSTER_PT_KEY, {wot_ra_machine, clusters}).
-define(LEADER_PT_KEY(GroupKey), {wot_ra_machine, leader, GroupKey}).
-define(SNAPSHOT_INTERVAL, 100).

-define(GLOBAL_PARTITIONS, [
    <<"users">>, <<"sessions">>, <<"machines">>, <<"webauthn_creds">>, <<"repos">>, <<"change_ids">>,
    <<"export_names">>, <<"review_comments">>, <<"forge_items">>, <<"forge_posts">>,
    <<"external_media">>, <<"leases">>, <<"purge_epochs">>,
    <<"pins">>, <<"ws_rec">>, <<"derived">>, <<"git_map">>, <<"action_cache">>,
    <<"action_cache_lru">>, <<"sccache_cache">>, <<"sccache_lru">>,
    <<"flaky_checks">>, <<"reapi_digest_map">>
]).

-record(wot_ra_state, {
    group :: shard | global,
    shard :: 0..63 | undefined,
    engine_port :: atom() | pid() | undefined,
    refs = #{} :: #{{binary(), binary()} => #{head := binary(), seq := non_neg_integer(), log_tip := binary()}},
    ref_logs = #{} :: #{{binary(), binary(), non_neg_integer()} => map()},
    main_seq = #{} :: #{{binary(), pos_integer()} => map()},
    main_tips = #{} :: #{binary() => non_neg_integer()},
    kv = #{} :: #{{binary(), binary()} => binary()},
    applied_index = 0 :: non_neg_integer()
}).

%%--------------------------------------------------------------------
%% ra_machine callbacks
%%--------------------------------------------------------------------

-spec init(map()) -> #wot_ra_state{}.
init(Conf) when is_map(Conf) ->
    Group = maps:get(group, Conf, shard),
    Shard = maps:get(shard, Conf, undefined),
    EnginePort = maps:get(engine_port, Conf, undefined),
    #wot_ra_state{
        group = Group,
        shard = Shard,
        engine_port = EnginePort
    }.

-spec apply(map(), term(), #wot_ra_state{}) ->
    {#wot_ra_state{}, term(), [ra_machine:effect()]} | {#wot_ra_state{}, term()}.
apply(Meta, {cas, Repo, RefName, UpdateMap}, State) ->
    apply(Meta, {cas_batch, [UpdateMap#{<<"repo">> => Repo, <<"ref">> => RefName}], undefined}, State);
apply(Meta, {cas_batch, Updates, MainAppend}, State) ->
    Index = maps:get(index, Meta, State#wot_ra_state.applied_index + 1),
    SysTimeNs = maps:get(system_time, Meta, 0) * 1000000,
    case apply_cas_batch(Updates, MainAppend, SysTimeNs, State) of
        {ok, Result, State1, PersistOps} ->
            State2 = State1#wot_ra_state{applied_index = Index},
            Effects0 = build_persist_effects(State2#wot_ra_state.engine_port, PersistOps),
            Effects = maybe_release_cursor(Index, State2, Effects0),
            {State2, {ok, Result}, Effects};
        {error, _} = Err ->
            {State#wot_ra_state{applied_index = Index}, Err, []}
    end;
apply(Meta, {append_batch, Repo, Items}, State) ->
    Index = maps:get(index, Meta, State#wot_ra_state.applied_index + 1),
    SysTimeNs = maps:get(system_time, Meta, 0) * 1000000,
    RepoBin = wot_ref:to_bin(Repo),
    case apply_append_batch(RepoBin, Items, SysTimeNs, State) of
        {ok, Result, State1, PersistOps} ->
            State2 = State1#wot_ra_state{applied_index = Index},
            Effects0 = build_persist_effects(State2#wot_ra_state.engine_port, PersistOps),
            Effects = maybe_release_cursor(Index, State2, Effects0),
            {State2, {ok, Result}, Effects};
        {error, _} = Err ->
            {State#wot_ra_state{applied_index = Index}, Err, []}
    end;
apply(Meta, {global_put, Part, Key, Val}, State) ->
    Index = maps:get(index, Meta, State#wot_ra_state.applied_index + 1),
    PartBin = wot_ref:to_bin(Part),
    KeyBin = wot_ref:to_bin(Key),
    ValBin = wot_ref:to_bin(Val),
    Kv1 = maps:put({PartBin, KeyBin}, ValBin, State#wot_ra_state.kv),
    State1 = State#wot_ra_state{kv = Kv1, applied_index = Index},
    Effects0 = build_persist_effects(State1#wot_ra_state.engine_port, [{kv_put, PartBin, KeyBin, ValBin}]),
    Effects = maybe_release_cursor(Index, State1, Effects0),
    {State1, ok, Effects};
apply(Meta, {global_cas, Part, Key, Expected, NewVal}, State) ->
    Index = maps:get(index, Meta, State#wot_ra_state.applied_index + 1),
    PartBin = wot_ref:to_bin(Part),
    KeyBin = wot_ref:to_bin(Key),
    Cur = maps:get({PartBin, KeyBin}, State#wot_ra_state.kv, undefined),
    Matches = case {Cur, Expected} of
        {undefined, undefined} -> true;
        {undefined, none} -> true;
        {C, E} when is_binary(C), is_binary(E) -> C =:= E;
        _ -> false
    end,
    case Matches of
        false ->
            {State#wot_ra_state{applied_index = Index}, {error, {cas_mismatch, #{current => Cur}}}, []};
        true ->
            {Kv1, PersistOp} = case NewVal of
                undefined ->
                    {maps:remove({PartBin, KeyBin}, State#wot_ra_state.kv), {kv_delete, PartBin, KeyBin}};
                none ->
                    {maps:remove({PartBin, KeyBin}, State#wot_ra_state.kv), {kv_delete, PartBin, KeyBin}};
                NewBin when is_binary(NewBin) ->
                    {maps:put({PartBin, KeyBin}, NewBin, State#wot_ra_state.kv),
                     {kv_cas, PartBin, KeyBin, Expected, NewBin}}
            end,
            State1 = State#wot_ra_state{kv = Kv1, applied_index = Index},
            Effects0 = build_persist_effects(State1#wot_ra_state.engine_port, [PersistOp]),
            Effects = maybe_release_cursor(Index, State1, Effects0),
            {State1, ok, Effects}
    end;
apply(Meta, {global_delete, Part, Key}, State) ->
    Index = maps:get(index, Meta, State#wot_ra_state.applied_index + 1),
    PartBin = wot_ref:to_bin(Part),
    KeyBin = wot_ref:to_bin(Key),
    Existed = maps:is_key({PartBin, KeyBin}, State#wot_ra_state.kv),
    Kv1 = maps:remove({PartBin, KeyBin}, State#wot_ra_state.kv),
    State1 = State#wot_ra_state{kv = Kv1, applied_index = Index},
    Effects0 = build_persist_effects(State1#wot_ra_state.engine_port, [{kv_delete, PartBin, KeyBin}]),
    Effects = maybe_release_cursor(Index, State1, Effects0),
    {State1, {ok, Existed}, Effects};
apply(Meta, {get, Part, Key}, State) ->
    Index = maps:get(index, Meta, State#wot_ra_state.applied_index),
    Val = query_kv(wot_ref:to_bin(Part), wot_ref:to_bin(Key), State),
    {State#wot_ra_state{applied_index = Index}, {ok, Val}, []};
apply(_Meta, _BuiltinOrUnknown, State) ->
    {State, ok, []}.

-spec overview(#wot_ra_state{}) -> map().
overview(#wot_ra_state{group = Group, shard = Shard, refs = Refs, main_tips = Tips, kv = Kv, applied_index = Idx}) ->
    #{
        group => Group,
        shard => Shard,
        ref_count => maps:size(Refs),
        repo_count => maps:size(Tips),
        kv_count => maps:size(Kv),
        applied_index => Idx
    }.

-spec state_enter(atom(), #wot_ra_state{}) -> [ra_machine:effect()].
state_enter(leader, #wot_ra_state{engine_port = Port} = State) when Port =/= undefined ->
    [{mod_call, ?MODULE, sync_leader_to_engine, [State]}];
state_enter(_RaState, _State) ->
    [].

%%--------------------------------------------------------------------
%% Query callbacks (used by ra:consistent_query / local_query)
%%--------------------------------------------------------------------

-spec query_kv(binary(), binary(), #wot_ra_state{}) -> binary() | undefined.
query_kv(Part, Key, #wot_ra_state{kv = Kv}) ->
    maps:get({Part, Key}, Kv, undefined).

-spec query_head(binary(), binary(), #wot_ra_state{}) -> map().
query_head(Repo, RefName, #wot_ra_state{refs = Refs}) ->
    case maps:get({Repo, RefName}, Refs, undefined) of
        undefined ->
            #{
                head => wot_ref:format_blake3(?ZERO32),
                seq => 0,
                log_tip => wot_ref:format_sha256(?ZERO32)
            };
        #{head := H, seq := S, log_tip := L} ->
            #{
                head => wot_ref:format_blake3(H),
                seq => S,
                log_tip => wot_ref:format_sha256(L)
            }
    end.

-spec query_main_seq(binary(), pos_integer(), #wot_ra_state{}) -> map() | undefined.
query_main_seq(Repo, Seq, #wot_ra_state{main_seq = MainSeqs}) ->
    maps:get({Repo, Seq}, MainSeqs, undefined).

%%--------------------------------------------------------------------
%% Cluster Management & Client APIs
%%--------------------------------------------------------------------

-spec shard_cluster_name(0..63) -> atom().
shard_cluster_name(Shard) when is_integer(Shard), Shard >= 0, Shard < 64 ->
    list_to_atom(lists:flatten(io_lib:format("wot_shard_~2..0B", [Shard]))).

-spec start_cluster([node()], map()) -> {ok, map()} | {error, term()}.
start_cluster(Nodes, Opts) when is_list(Nodes), is_map(Opts), Nodes =/= [] ->
    System = maps:get(system, Opts, default),
    Timeout = maps:get(timeout, Opts, 15000),
    Shards = maps:get(shards, Opts, lists:seq(0, 63)),
    IncludeGlobal = maps:get(include_global, Opts, true),
    EnginePort = maps:get(engine_port, Opts, undefined),
    ok = ensure_ra_started(Nodes, System, Opts),
    ShardResults = lists:foldl(
        fun(Shard, Acc) ->
            CName = shard_cluster_name(Shard),
            ServerIds = make_server_ids(CName, Nodes),
            Machine = {module, ?MODULE, #{group => shard, shard => Shard, engine_port => EnginePort}},
            case start_one_group(System, CName, Machine, ServerIds, Timeout) of
                {ok, StartedIds} ->
                    Acc#{{shard, Shard} => StartedIds};
                {error, Reason} ->
                    erlang:error({ra_cluster_start_failed, CName, Reason})
            end
        end,
        #{},
        Shards
    ),
    AllGroups = case IncludeGlobal of
        true ->
            GName = shard_global,
            GIds = make_server_ids(GName, Nodes),
            GMachine = {module, ?MODULE, #{group => global, engine_port => EnginePort}},
            case start_one_group(System, GName, GMachine, GIds, Timeout) of
                {ok, GStarted} ->
                    ShardResults#{global => GStarted};
                {error, GReason} ->
                    erlang:error({ra_cluster_start_failed, GName, GReason})
            end;
        false ->
            ShardResults
    end,
    persistent_term:put(?CLUSTER_PT_KEY, #{
        system => System,
        groups => AllGroups,
        nodes => Nodes
    }),
    {ok, #{
        system => System,
        shards => length(Shards),
        global => IncludeGlobal,
        groups => AllGroups
    }}.

-spec stop_cluster(map() | atom()) -> ok.
stop_cluster(_ClusterOrOpts) ->
    case persistent_term:get(?CLUSTER_PT_KEY, undefined) of
        undefined ->
            ok;
        #{groups := Groups} ->
            maps:foreach(
                fun(GroupKey, ServerIds) ->
                    _ = try ra:delete_cluster(ServerIds, 5000) catch _:_ -> ok end,
                    _ = try persistent_term:erase(?LEADER_PT_KEY(GroupKey)) catch _:_ -> ok end,
                    ok
                end,
                Groups
            ),
            _ = try persistent_term:erase(?CLUSTER_PT_KEY) catch _:_ -> ok end,
            ok
    end.

-spec is_active() -> boolean().
is_active() ->
    case persistent_term:get(?CLUSTER_PT_KEY, undefined) of
        undefined -> false;
        #{groups := Groups} when map_size(Groups) > 0 -> true;
        _ -> false
    end.

-spec cluster_members(shard | {shard, 0..63} | global) -> [ra:server_id()] | undefined.
cluster_members(GroupKey) ->
    case persistent_term:get(?CLUSTER_PT_KEY, undefined) of
        #{groups := Groups} -> maps:get(GroupKey, Groups, undefined);
        _ -> undefined
    end.

-spec ra_cas(binary() | string(), binary() | string(), map()) -> {ok, map()} | {error, term()}.
ra_cas(Repo, RefName, UpdateMap) when is_map(UpdateMap) ->
    RepoBin = wot_ref:to_bin(Repo),
    RefBin = wot_ref:to_bin(RefName),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, RefBin),
    Cmd = {cas, RepoBin, RefBin, UpdateMap},
    ra_call_group({shard, Shard}, Cmd, 15000).

-spec ra_commit_batch(0..63, [map()], map() | undefined) -> {ok, map()} | {error, term()}.
ra_commit_batch(Shard, Updates, MainAppend) when is_integer(Shard), is_list(Updates) ->
    ra_call_group({shard, Shard}, {cas_batch, Updates, MainAppend}, 30000).

-spec ra_append_batch(binary() | string(), [map()]) -> {ok, map()} | {error, term()}.
ra_append_batch(Repo, Items) ->
    RepoBin = wot_ref:to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    ra_append_batch(Shard, RepoBin, Items).

-spec ra_append_batch(0..63 | binary() | string(), binary() | string() | [map()], [map()] | map() | timeout()) ->
    {ok, map()} | {error, term()}.
ra_append_batch(Shard, Repo, Items) when is_integer(Shard), Shard >= 0, Shard < 64, is_list(Items) ->
    RepoBin = wot_ref:to_bin(Repo),
    ra_call_group({shard, Shard}, {append_batch, RepoBin, Items}, 30000);
ra_append_batch(Repo, Items, Opts) when is_list(Items), is_map(Opts) ->
    RepoBin = wot_ref:to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    Timeout = maps:get(timeout, Opts, 30000),
    ra_call_group({shard, Shard}, {append_batch, RepoBin, Items}, Timeout);
ra_append_batch(Repo, Items, Timeout) when is_list(Items), (is_integer(Timeout) orelse Timeout =:= infinity) ->
    RepoBin = wot_ref:to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    ra_call_group({shard, Shard}, {append_batch, RepoBin, Items}, Timeout).

-spec ra_head(binary() | string(), binary() | string()) -> {ok, map()} | {error, term()}.
ra_head(Repo, RefName) ->
    RepoBin = wot_ref:to_bin(Repo),
    RefBin = wot_ref:to_bin(RefName),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, RefBin),
    ra_query_group({shard, Shard}, {?MODULE, query_head, [RepoBin, RefBin]}, 15000).

-spec ra_main_seq(binary() | string(), pos_integer()) -> {ok, map() | undefined} | {error, term()}.
ra_main_seq(Repo, MainSeq) ->
    RepoBin = wot_ref:to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    ra_query_group({shard, Shard}, {?MODULE, query_main_seq, [RepoBin, MainSeq]}, 15000).

-spec ra_global_put(binary() | string(), binary() | string(), binary()) -> ok | {error, term()}.
ra_global_put(Part, Key, Val) when is_binary(Val) ->
    ra_call_group(global, {global_put, wot_ref:to_bin(Part), wot_ref:to_bin(Key), Val}, 15000).

-spec ra_global_get(binary() | string(), binary() | string()) -> {ok, binary() | undefined} | {error, term()}.
ra_global_get(Part, Key) ->
    PartBin = wot_ref:to_bin(Part),
    KeyBin = wot_ref:to_bin(Key),
    ra_query_group(global, {?MODULE, query_kv, [PartBin, KeyBin]}, 15000).

-spec ra_global_cas(binary() | string(), binary() | string(), binary() | undefined, binary() | undefined) ->
    ok | {error, term()}.
ra_global_cas(Part, Key, Expected, NewVal) ->
    ra_call_group(global, {global_cas, wot_ref:to_bin(Part), wot_ref:to_bin(Key), Expected, NewVal}, 15000).

-spec ra_global_delete(binary() | string(), binary() | string()) -> {ok, boolean()} | {error, term()}.
ra_global_delete(Part, Key) ->
    ra_call_group(global, {global_delete, wot_ref:to_bin(Part), wot_ref:to_bin(Key)}, 15000).

%%--------------------------------------------------------------------
%% State machine core logic (deterministic)
%%--------------------------------------------------------------------

apply_cas_batch(Updates, MainAppend, SysTimeNs, State) ->
    apply_cas_loop(Updates, MainAppend, SysTimeNs, State, [], []).

apply_cas_loop([], MainAppend, _SysTimeNs, State, RowsAccRev, OpsAccRev) ->
    Rows = lists:reverse(RowsAccRev),
    case MainAppend of
        undefined ->
            {ok, #{<<"shard">> => State#wot_ra_state.shard, <<"rows">> => Rows},
             State, lists:reverse(OpsAccRev)};
        Spec when is_map(Spec) ->
            Repo = wot_ref:to_bin(get_u(Spec, <<"repo">>, repo, <<>>)),
            Seq = get_u(Spec, <<"main_seq">>, main_seq, 1),
            CurTip = maps:get(Repo, State#wot_ra_state.main_tips, 0),
            case Seq =:= CurTip + 1 of
                false ->
                    {error, {cas_mismatch, #{current_main_seq => CurTip, expected => Seq}}};
                true ->
                    RevId = wot_ref:parse_blake3(get_u(Spec, <<"revision_id">>, revision_id, ?ZERO32)),
                    TreeId = wot_ref:parse_blake3(get_u(Spec, <<"tree_id">>, tree_id, RevId)),
                    LandedNs = get_u(Spec, <<"landed_ns">>, landed_ns, 0),
                    Entry = #{revision => RevId, tree => TreeId, landed_ns => LandedNs},
                    MainSeqs1 = maps:put({Repo, Seq}, Entry, State#wot_ra_state.main_seq),
                    Tips1 = maps:put(Repo, Seq, State#wot_ra_state.main_tips),
                    State1 = State#wot_ra_state{main_seq = MainSeqs1, main_tips = Tips1},
                    Ops1 = [{cas_batch, Rows, Spec} | OpsAccRev],
                    {ok, #{<<"shard">> => State1#wot_ra_state.shard, <<"rows">> => Rows, <<"main_seq">> => Seq},
                     State1, lists:reverse(Ops1)}
            end
    end;
apply_cas_loop([U | Rest], MainAppend, SysTimeNs, State, RowsAccRev, OpsAccRev) ->
    Repo = wot_ref:to_bin(get_u(U, <<"repo">>, repo, <<>>)),
    RefName = wot_ref:to_bin(get_u(U, <<"ref">>, ref, <<>>)),
    ExpSeq = get_u(U, <<"expected_seq">>, expected_seq, 0),
    ExpHeadOpt = get_u(U, <<"expected_head">>, expected_head, undefined),
    NewRevRaw = wot_ref:parse_blake3(get_u(U, <<"new_rev">>, new_rev, ?ZERO32)),
    Who = wot_ref:to_bin(get_u(U, <<"who">>, who, <<"system">>)),
    WhenNs = get_u(U, <<"when_ns">>, when_ns, SysTimeNs),
    Reason = wot_ref:to_bin(get_u(U, <<"reason">>, reason, <<"cas">>)),
    case apply_single_ref_cas(Repo, RefName, ExpSeq, ExpHeadOpt, NewRevRaw, Who, WhenNs, Reason, State) of
        {ok, NewRows, State1} ->
            NewRowsRev = lists:reverse(NewRows),
            Ops1 = [{ref_cas, U} | OpsAccRev],
            apply_cas_loop(Rest, MainAppend, SysTimeNs, State1, NewRowsRev ++ RowsAccRev, Ops1);
        {error, _} = Err ->
            Err
    end.

apply_single_ref_cas(Repo, RefName, ExpSeq, ExpHeadOpt, NewRevRaw, Who, WhenNs, Reason, State) ->
    Cur = maps:get({Repo, RefName}, State#wot_ra_state.refs, undefined),
    case Cur of
        undefined ->
            ExpHeadOk = (ExpHeadOpt =:= undefined) orelse (ExpHeadOpt =:= null)
                orelse (wot_ref:parse_blake3(ExpHeadOpt) =:= ?ZERO32),
            if
                ExpSeq =/= 0 orelse not ExpHeadOk ->
                    {error, {cas_mismatch, #{current_seq => 0, current_head => wot_ref:format_blake3(?ZERO32)}}};
                true ->
                    GenSha = ref_genesis_sha256(Repo, RefName),
                    GenRow = #{
                        <<"repo">> => Repo,
                        <<"ref">> => RefName,
                        <<"seq">> => 0,
                        <<"old_rev">> => wot_ref:format_blake3(?ZERO32),
                        <<"new_rev">> => wot_ref:format_blake3(?ZERO32),
                        <<"prev_sha256">> => wot_ref:format_sha256(?ZERO32),
                        <<"entry_sha256">> => wot_ref:format_sha256(GenSha),
                        <<"who">> => <<"system">>,
                        <<"when_ns">> => WhenNs,
                        <<"reason">> => <<"genesis">>
                    },
                    EntrySha = ref_log_entry_sha256(1, GenSha, Who, WhenNs, Reason, ?ZERO32, NewRevRaw),
                    UpdRow = #{
                        <<"repo">> => Repo,
                        <<"ref">> => RefName,
                        <<"seq">> => 1,
                        <<"old_rev">> => wot_ref:format_blake3(?ZERO32),
                        <<"new_rev">> => wot_ref:format_blake3(NewRevRaw),
                        <<"prev_sha256">> => wot_ref:format_sha256(GenSha),
                        <<"entry_sha256">> => wot_ref:format_sha256(EntrySha),
                        <<"who">> => Who,
                        <<"when_ns">> => WhenNs,
                        <<"reason">> => Reason
                    },
                    Refs1 = maps:put({Repo, RefName}, #{head => NewRevRaw, seq => 1, log_tip => EntrySha}, State#wot_ra_state.refs),
                    Logs1 = maps:put({Repo, RefName, 0}, GenRow,
                        maps:put({Repo, RefName, 1}, UpdRow, State#wot_ra_state.ref_logs)),
                    {ok, [GenRow, UpdRow], State#wot_ra_state{refs = Refs1, ref_logs = Logs1}}
            end;
        #{head := CurHead, seq := CurSeq, log_tip := LogTip} ->
            ExpHeadOk = case ExpHeadOpt of
                undefined -> true;
                null -> true;
                EH -> wot_ref:parse_blake3(EH) =:= CurHead
            end,
            if
                ExpSeq =/= CurSeq orelse not ExpHeadOk ->
                    {error, {cas_mismatch, #{current_seq => CurSeq, current_head => wot_ref:format_blake3(CurHead)}}};
                true ->
                    NextSeq = CurSeq + 1,
                    EntrySha = ref_log_entry_sha256(NextSeq, LogTip, Who, WhenNs, Reason, CurHead, NewRevRaw),
                    UpdRow = #{
                        <<"repo">> => Repo,
                        <<"ref">> => RefName,
                        <<"seq">> => NextSeq,
                        <<"old_rev">> => wot_ref:format_blake3(CurHead),
                        <<"new_rev">> => wot_ref:format_blake3(NewRevRaw),
                        <<"prev_sha256">> => wot_ref:format_sha256(LogTip),
                        <<"entry_sha256">> => wot_ref:format_sha256(EntrySha),
                        <<"who">> => Who,
                        <<"when_ns">> => WhenNs,
                        <<"reason">> => Reason
                    },
                    Refs1 = maps:put({Repo, RefName}, #{head => NewRevRaw, seq => NextSeq, log_tip => EntrySha}, State#wot_ra_state.refs),
                    Logs1 = maps:put({Repo, RefName, NextSeq}, UpdRow, State#wot_ra_state.ref_logs),
                    {ok, [UpdRow], State#wot_ra_state{refs = Refs1, ref_logs = Logs1}}
            end
    end.

apply_append_batch(_RepoBin, [], _SysTimeNs, _State) ->
    {error, empty_batch};
apply_append_batch(RepoBin, Items, SysTimeNs, State0) ->
    CurMainSeq = maps:get(RepoBin, State0#wot_ra_state.main_tips, 0),
    apply_append_items(RepoBin, Items, SysTimeNs, CurMainSeq, State0, [], []).

apply_append_items(_RepoBin, [], _SysTimeNs, CurMainSeq, State, RowsAccRev, OpsAccRev) ->
    Rows = lists:append(lists:reverse(RowsAccRev)),
    Count = length([R || R <- Rows, maps:get(<<"seq">>, R, 0) =/= 0]),
    FromSeq = CurMainSeq - Count + 1,
    {ok, #{
        from_seq => FromSeq,
        to_seq => CurMainSeq,
        rows => Rows
    }, State, lists:reverse(OpsAccRev)};
apply_append_items(RepoBin, [Item | Rest], SysTimeNs, CurMainSeq, State, RowsAccRev, OpsAccRev) ->
    NextMainSeq = CurMainSeq + 1,
    CurRefSeq = case maps:get({RepoBin, <<"main">>}, State#wot_ra_state.refs, undefined) of
        undefined -> 0;
        #{seq := S} -> S
    end,
    RevRaw = wot_ref:parse_blake3(
        get_u(Item, <<"revision_id">>, revision_id,
            get_u(Item, <<"rev_id">>, rev_id, ?ZERO32))
    ),
    TreeRaw = wot_ref:parse_blake3(
        get_u(Item, <<"tree_id">>, tree_id, RevRaw)
    ),
    Who = wot_ref:to_bin(get_u(Item, <<"who">>, who, <<"@brain">>)),
    WhenNs = get_u(Item, <<"landed_ns">>, landed_ns,
        get_u(Item, <<"when_ns">>, when_ns, SysTimeNs)),
    Reason = wot_ref:to_bin(get_u(Item, <<"reason">>, reason,
        iolist_to_binary(io_lib:format("land main@~b", [NextMainSeq])))),
    case apply_single_ref_cas(RepoBin, <<"main">>, CurRefSeq, undefined, RevRaw, Who, WhenNs, Reason, State) of
        {ok, NewRows, State1} ->
            Entry = #{revision => RevRaw, tree => TreeRaw, landed_ns => WhenNs},
            MainSeqs1 = maps:put({RepoBin, NextMainSeq}, Entry, State1#wot_ra_state.main_seq),
            Tips1 = maps:put(RepoBin, NextMainSeq, State1#wot_ra_state.main_tips),
            State2 = State1#wot_ra_state{main_seq = MainSeqs1, main_tips = Tips1},
            Op = {append_one, RepoBin, NextMainSeq, CurRefSeq, RevRaw, TreeRaw, Who, WhenNs, Reason, Item},
            apply_append_items(RepoBin, Rest, SysTimeNs, NextMainSeq, State2, [NewRows | RowsAccRev], [Op | OpsAccRev]);
        {error, _} = Err ->
            Err
    end.

ref_genesis_sha256(Repo, RefName) ->
    crypto:hash(sha256, <<"wot-ref-genesis-v1", Repo/binary, RefName/binary>>).

ref_log_entry_sha256(Seq, PrevSha, Who, WhenNs, Reason, OldRev, NewRev) ->
    Map = #{
        0 => Seq,
        1 => {bytes, PrevSha},
        2 => Who,
        3 => WhenNs,
        4 => Reason,
        5 => {bytes, OldRev},
        6 => {bytes, NewRev}
    },
    Encoded = wot_ref:cbor_encode(Map),
    crypto:hash(sha256, <<"wot-ref-log-v1", Encoded/binary>>).

%%--------------------------------------------------------------------
%% Effects & wot-engine backup
%%--------------------------------------------------------------------

build_persist_effects(undefined, _Ops) ->
    [];
build_persist_effects(EnginePort, Ops) ->
    [{mod_call, ?MODULE, persist_to_engine, [EnginePort, Ops]}].

maybe_release_cursor(Index, State, Effects) when Index > 0, (Index rem ?SNAPSHOT_INTERVAL) =:= 0 ->
    [{release_cursor, Index, State} | Effects];
maybe_release_cursor(_Index, _State, Effects) ->
    Effects.

-spec persist_to_engine(atom() | pid(), [term()]) -> ok.
persist_to_engine(EnginePort, Ops) ->
    case is_port_alive(EnginePort) of
        false ->
            ok;
        true ->
            lists:foreach(
                fun(Op) ->
                    try
                        persist_one_op(EnginePort, Op)
                    catch
                        _:_ -> ok
                    end
                end,
                Ops
            )
    end.

-spec sync_leader_to_engine(#wot_ra_state{}) -> ok.
sync_leader_to_engine(#wot_ra_state{engine_port = undefined}) ->
    ok;
sync_leader_to_engine(#wot_ra_state{
    engine_port = Port,
    refs = Refs,
    ref_logs = RefLogs,
    main_seq = MainSeqs,
    kv = Kv
}) ->
    case is_port_alive(Port) of
        false ->
            ok;
        true ->
            maps:foreach(
                fun({Part, Key}, Val) ->
                    try wot_ref:engine_kv_put(Port, Part, Key, Val) catch _:_ -> ok end
                end,
                Kv
            ),
            maps:foreach(
                fun({Repo, RefName}, #{head := HeadRaw, seq := Seq, log_tip := LogTipRaw}) ->
                    try
                        Val = wot_ref:cbor_encode(#{
                            0 => {bytes, HeadRaw},
                            1 => Seq,
                            2 => {bytes, LogTipRaw}
                        }),
                        wot_ref:engine_kv_put(Port, <<"ref_heads">>, wot_ref:ref_heads_key(Repo, RefName), Val)
                    catch
                        _:_ -> ok
                    end
                end,
                Refs
            ),
            maps:foreach(
                fun({Repo, RefName, Seq}, RowMap) ->
                    try
                        PrevSha = wot_ref:parse_sha256(maps:get(<<"prev_sha256">>, RowMap, ?ZERO32)),
                        EntrySha = wot_ref:parse_sha256(maps:get(<<"entry_sha256">>, RowMap, ?ZERO32)),
                        OldRev = wot_ref:parse_blake3(maps:get(<<"old_rev">>, RowMap, ?ZERO32)),
                        NewRev = wot_ref:parse_blake3(maps:get(<<"new_rev">>, RowMap, ?ZERO32)),
                        Who = wot_ref:to_bin(maps:get(<<"who">>, RowMap, <<"system">>)),
                        WhenNs = maps:get(<<"when_ns">>, RowMap, 0),
                        Reason = wot_ref:to_bin(maps:get(<<"reason">>, RowMap, <<>>)),
                        Val = wot_ref:cbor_encode(#{
                            0 => {bytes, PrevSha},
                            1 => Who,
                            2 => WhenNs,
                            3 => Reason,
                            4 => {bytes, OldRev},
                            5 => {bytes, NewRev},
                            6 => {bytes, EntrySha}
                        }),
                        wot_ref:engine_kv_put(Port, <<"ref_logs">>, wot_ref:ref_logs_key(Repo, RefName, Seq), Val)
                    catch
                        _:_ -> ok
                    end
                end,
                RefLogs
            ),
            maps:foreach(
                fun({Repo, Seq}, #{revision := RevRaw, tree := TreeRaw, landed_ns := LandedNs}) ->
                    try
                        Val = <<RevRaw:32/binary, TreeRaw:32/binary, LandedNs:64/signed-big>>,
                        wot_ref:engine_kv_put(Port, <<"main_seq">>, wot_ref:main_seq_key(Repo, Seq), Val)
                    catch
                        _:_ -> ok
                    end
                end,
                MainSeqs
            ),
            ok
    end.

persist_one_op(EnginePort, {kv_put, Part, Key, Val}) ->
    _ = wot_ref:engine_kv_put(EnginePort, Part, Key, Val),
    ok;
persist_one_op(EnginePort, {kv_cas, Part, Key, Expected, Val}) ->
    _ = wot_ref:engine_kv_cas(EnginePort, Part, Key, Expected, Val),
    ok;
persist_one_op(EnginePort, {kv_delete, Part, Key}) ->
    _ = wot_ref:engine_kv_delete(EnginePort, Part, Key),
    ok;
persist_one_op(EnginePort, {ref_cas, U}) ->
    Repo = wot_ref:to_bin(get_u(U, <<"repo">>, repo, <<>>)),
    Ref = wot_ref:to_bin(get_u(U, <<"ref">>, ref, <<>>)),
    Shard = wot_ref_reg:shard_for_ref(Repo, Ref),
    Req = #{
        <<"op">> => <<"cas_batch_ref_commit">>,
        <<"shard">> => Shard,
        <<"updates">> => [U]
    },
    _ = wot_port:call(EnginePort, Req, <<>>, 10000),
    ok;
persist_one_op(EnginePort, {cas_batch, Rows, Spec}) when is_map(Spec) ->
    Repo = wot_ref:to_bin(get_u(Spec, <<"repo">>, repo, <<>>)),
    Shard = wot_ref_reg:shard_for_ref(Repo, <<"main">>),
    Req = #{
        <<"op">> => <<"cas_batch_ref_commit">>,
        <<"shard">> => Shard,
        <<"updates">> => [],
        <<"main_append">> => Spec
    },
    _ = Rows,
    _ = wot_port:call(EnginePort, Req, <<>>, 10000),
    ok;
persist_one_op(EnginePort, {append_one, RepoBin, NextMainSeq, CurRefSeq, RevRaw, TreeRaw, Who, WhenNs, Reason, _Item}) ->
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    RevStr = wot_ref:format_blake3(RevRaw),
    TreeStr = wot_ref:format_blake3(TreeRaw),
    Req = #{
        <<"op">> => <<"cas_batch_ref_commit">>,
        <<"shard">> => Shard,
        <<"updates">> => [#{
            <<"repo">> => RepoBin,
            <<"ref">> => <<"main">>,
            <<"expected_seq">> => CurRefSeq,
            <<"new_rev">> => RevStr,
            <<"who">> => Who,
            <<"when_ns">> => WhenNs,
            <<"reason">> => Reason
        }],
        <<"main_append">> => #{
            <<"repo">> => RepoBin,
            <<"main_seq">> => NextMainSeq,
            <<"revision_id">> => RevStr,
            <<"tree_id">> => TreeStr,
            <<"landed_ns">> => WhenNs
        }
    },
    _ = wot_port:call(EnginePort, Req, <<>>, 10000),
    ok;
persist_one_op(_EnginePort, _Other) ->
    ok.

is_port_alive(Pid) when is_pid(Pid) ->
    erlang:is_process_alive(Pid);
is_port_alive(Name) when is_atom(Name) ->
    case whereis(Name) of
        undefined -> false;
        Pid -> erlang:is_process_alive(Pid)
    end;
is_port_alive(_) ->
    false.

%%--------------------------------------------------------------------
%% Ra cluster & failover routing helpers
%%--------------------------------------------------------------------

ensure_ra_started(Nodes, System, Opts) ->
    RaDataDir = maps:get(ra_data_dir, Opts, maps:get(data_dir, Opts, undefined)),
    NodesUnique = lists:usort(Nodes),
    lists:foreach(
        fun(Node) ->
            case Node =:= node() of
                true ->
                    ensure_ra_local(System, RaDataDir);
                false ->
                    erpc:call(Node, fun() -> ensure_ra_local(System, RaDataDir) end)
            end
        end,
        NodesUnique
    ),
    ok.

ensure_ra_local(System, RaDataDir) ->
    _ = application:load(ra),
    case RaDataDir of
        undefined -> ok;
        Dir ->
            ok = filelib:ensure_dir(filename:join(Dir, ".keep")),
            ok = application:set_env(ra, data_dir, Dir)
    end,
    {ok, _} = application:ensure_all_started(ra),
    case ra_system:fetch(System) of
        undefined when System =:= default ->
            case ra_system:start_default() of
                {ok, _} -> ok;
                {error, {already_started, _}} -> ok;
                Other -> erlang:error({ra_system_start_failed, System, Other})
            end;
        undefined ->
            Base = ra_system:default_config(),
            Dir1 = case RaDataDir of
                undefined -> maps:get(data_dir, Base);
                D -> D
            end,
            Cfg = Base#{
                name => System,
                data_dir => Dir1,
                wal_data_dir => Dir1,
                names => ra_system:derive_names(System)
            },
            case ra_system:start(Cfg) of
                {ok, _} -> ok;
                {error, {already_started, _}} -> ok;
                Other -> erlang:error({ra_system_start_failed, System, Other})
            end;
        _Cfg ->
            ok
    end.

make_server_ids(ClusterName, Nodes) ->
    AllUnique = length(lists:usort(Nodes)) =:= length(Nodes),
    case AllUnique of
        true ->
            [{ClusterName, N} || N <- Nodes];
        false ->
            Indexed = lists:zip(lists:seq(1, length(Nodes)), Nodes),
            [
                {list_to_atom(atom_to_list(ClusterName) ++ "_" ++ integer_to_list(I)), N}
                || {I, N} <- Indexed
            ]
    end.

start_one_group(System, ClusterName, Machine, ServerIds, Timeout) ->
    Configs = [
        begin
            UId = ra:new_uid(ra_lib:to_binary(ClusterName)),
            #{
                id => Id,
                uid => UId,
                cluster_name => ClusterName,
                log_init_args => #{
                    uid => UId,
                    min_snapshot_interval => 0
                },
                initial_members => ServerIds,
                machine => Machine
            }
        end
        || Id <- ServerIds
    ],
    case ra:start_cluster(System, Configs, Timeout) of
        {ok, Started, _NotStarted} -> {ok, Started};
        {error, _} = Err -> Err
    end.

ra_call_group(GroupKey, Cmd, Timeout) ->
    case cluster_members(GroupKey) of
        undefined ->
            {error, ra_cluster_not_started};
        Members ->
            Ordered = order_with_leader(GroupKey, Members),
            ra_call_try(GroupKey, Ordered, Cmd, Timeout)
    end.

ra_call_try(_GroupKey, [], _Cmd, _Timeout) ->
    {error, no_leader_available};
ra_call_try(GroupKey, [Id | Rest], Cmd, Timeout) ->
    try ra:process_command(Id, Cmd, Timeout) of
        {ok, Reply, Leader} ->
            persistent_term:put(?LEADER_PT_KEY(GroupKey), Leader),
            Reply;
        {timeout, _} ->
            ra_call_try(GroupKey, Rest, Cmd, Timeout);
        {error, _Reason} ->
            ra_call_try(GroupKey, Rest, Cmd, Timeout)
    catch
        exit:_ ->
            ra_call_try(GroupKey, Rest, Cmd, Timeout)
    end.

ra_query_group(GroupKey, QueryFun, Timeout) ->
    case cluster_members(GroupKey) of
        undefined ->
            {error, ra_cluster_not_started};
        Members ->
            Ordered = order_with_leader(GroupKey, Members),
            ra_query_try(GroupKey, Ordered, QueryFun, Timeout)
    end.

ra_query_try(_GroupKey, [], _QueryMFA, _Timeout) ->
    {error, no_quorum};
ra_query_try(GroupKey, [Id | Rest], QueryMFA, Timeout) ->
    try ra:consistent_query(Id, QueryMFA, Timeout) of
        {ok, Result, Leader} ->
            persistent_term:put(?LEADER_PT_KEY(GroupKey), Leader),
            {ok, Result};
        {timeout, _} ->
            ra_query_try(GroupKey, Rest, QueryMFA, Timeout);
        {error, _Reason} ->
            ra_query_try(GroupKey, Rest, QueryMFA, Timeout)
    catch
        exit:_ ->
            ra_query_try(GroupKey, Rest, QueryMFA, Timeout)
    end.

order_with_leader(GroupKey, Members) ->
    case persistent_term:get(?LEADER_PT_KEY(GroupKey), undefined) of
        undefined ->
            Members;
        Leader ->
            case lists:member(Leader, Members) of
                true -> [Leader | lists:delete(Leader, Members)];
                false -> Members
            end
    end.

get_u(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.
