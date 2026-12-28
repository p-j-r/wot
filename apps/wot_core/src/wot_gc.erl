%%%-------------------------------------------------------------------
%%% @doc Garbage collection root collector and owner-gated physical `wot purge`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_gc).
-behaviour(gen_server).

-export([
    start_link/0,
    start_link/1,
    run_sweep/1,
    verify_store/1,
    purge/3,
    advance_purge_epoch/2,
    purge_epoch/0,
    tombs_since/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(PURGE_STATE_KEY, <<0:8, "wot_gc_state">>).

-record(state, {
    engine_port :: atom() | pid(),
    purge_epoch = 0 :: non_neg_integer(),
    min_gc_age_secs :: non_neg_integer(),
    tombs = [] :: [map()]
}).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    start_link(#{}).

-spec start_link(map()) -> {ok, pid()} | {error, term()}.
start_link(Opts) when is_map(Opts) ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, Opts, []).

-spec run_sweep(map()) -> {ok, map()} | {error, term()}.
run_sweep(Opts) when is_map(Opts) ->
    try
        gen_server:call(?MODULE, {run_sweep, Opts}, 60000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec verify_store(map()) -> {ok, map()} | {error, term()}.
verify_store(Opts) when is_map(Opts) ->
    try
        gen_server:call(?MODULE, {verify_store, Opts}, 120000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec purge(binary() | string(), binary() | string(), term()) -> {ok, map()} | {error, term()}.
purge(Repo, BlobId, Caller) ->
    RepoBin = wot_ref:to_bin(Repo),
    case verify_purge_owner(RepoBin, Caller) of
        ok ->
            BlobStr = wot_ref:format_blake3(wot_ref:parse_blake3(BlobId)),
            try
                gen_server:call(?MODULE, {purge, RepoBin, BlobStr}, 60000)
            catch
                exit:Reason -> {error, Reason}
            end;
        Err ->
            Err
    end.

-spec purge_epoch() -> non_neg_integer().
purge_epoch() ->
    try
        gen_server:call(?MODULE, purge_epoch, 5000)
    catch
        exit:_ -> 0
    end.

-spec advance_purge_epoch(binary() | string(), binary() | string()) ->
    {ok, pos_integer()} | {error, term()}.
advance_purge_epoch(Repo, TargetId) ->
    try
        gen_server:call(?MODULE, {advance_purge_epoch, wot_ref:to_bin(Repo), wot_ref:to_bin(TargetId)}, 15000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec tombs_since(non_neg_integer()) -> [map()].
tombs_since(SinceEpoch) when is_integer(SinceEpoch), SinceEpoch >= 0 ->
    try
        gen_server:call(?MODULE, {tombs_since, SinceEpoch}, 5000)
    catch
        exit:_ -> []
    end.

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    Port = maps:get(engine_port, Opts,
        application:get_env(wot_core, engine_port, wot_engine_port)),
    MinAge = maps:get(min_gc_age_secs, Opts,
        application:get_env(wot_core, min_gc_age_secs, 900)),
    {PurgeEpoch, Tombs} = load_purge_state(Port),
    {ok, #state{engine_port = Port, min_gc_age_secs = MinAge, purge_epoch = PurgeEpoch, tombs = Tombs}}.

handle_call({run_sweep, Opts}, _From, State) ->
    Port = get_u(Opts, <<"engine_port">>, engine_port, State#state.engine_port),
    MinAge = get_u(Opts, <<"min_gc_age_secs">>, min_gc_age_secs, State#state.min_gc_age_secs),
    RawRoots = to_list_opt(get_u(Opts, <<"roots">>, roots, [])),
    RawLeases = to_list_opt(get_u(Opts, <<"lease_ids">>, lease_ids, [])),
    ReposOpt = [wot_ref:to_bin(R) || R <- to_list_opt(get_u(Opts, <<"repos">>, repos, []))],
    Roots0 = [wot_ref:format_blake3(wot_ref:parse_blake3(R)) || R <- RawRoots],
    LeaseIds = [wot_ref:format_blake3(wot_ref:parse_blake3(L)) || L <- RawLeases],
    Reply = case collect_all_engine_roots(Port, ReposOpt) of
        {error, _} = RootErr ->
            RootErr;
        {ok, EngineRoots} ->
            Roots = lists:usort(Roots0 ++ EngineRoots),
            Req = #{
                <<"op">> => <<"gc_sweep">>,
                <<"roots">> => Roots,
                <<"lease_ids">> => LeaseIds,
                <<"min_gc_age_secs">> => MinAge
            },
            case wot_port:call(Port, Req, <<>>, 60000) of
                {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
                    {ok, Data};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, map_err(Err)};
                Err ->
                    Err
            end
    end,
    {reply, Reply, State};
handle_call({verify_store, Opts}, _From, State) ->
    Port = maps:get(engine_port, Opts, State#state.engine_port),
    RawRoots = to_list_opt(get_u(Opts, <<"roots">>, roots, [])),
    Roots = [wot_ref:format_blake3(wot_ref:parse_blake3(R)) || R <- RawRoots],
    Strict = get_u(Opts, <<"strict">>, strict, false),
    Unreachable = get_u(Opts, <<"unreachable">>, unreachable, false),
    Full = get_u(Opts, <<"full">>, full, false),
    Overrides0 = get_u(Opts, <<"overrides">>, overrides, #{}),
    Overrides = maps:fold(
        fun(K, V, Acc) -> Acc#{wot_ref:to_bin(K) => wot_ref:to_bin(V)} end,
        #{},
        Overrides0
    ),
    Req = #{
        <<"op">> => <<"store_verify">>,
        <<"strict">> => Strict =:= true,
        <<"unreachable">> => Unreachable =:= true,
        <<"full">> => Full =:= true,
        <<"roots">> => Roots,
        <<"overrides">> => Overrides
    },
    Reply = case wot_port:call(Port, Req, <<>>, 120000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
            {ok, Data};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, map_err(Err)};
        Err ->
            Err
    end,
    {reply, Reply, State};
handle_call({purge, RepoBin, BlobStr}, _From, State) ->
    NextEpoch = State#state.purge_epoch + 1,
    PurgedNs = erlang:system_time(nanosecond),
    Req = #{
        <<"op">> => <<"purge_blob">>,
        <<"repo">> => RepoBin,
        <<"blob_id">> => BlobStr,
        <<"epoch">> => NextEpoch,
        <<"purged_ns">> => PurgedNs
    },
    case wot_port:call(State#state.engine_port, Req, <<>>, 60000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
            ActualEpoch = max(NextEpoch, maps:get(<<"epoch">>, Data, NextEpoch)),
            maybe_replicate_purge_epoch(RepoBin, BlobStr, ActualEpoch, PurgedNs),
            ActualBlobId = maps:get(<<"blob_id">>, Data, BlobStr),
            Tomb = #{
                <<"epoch">> => ActualEpoch,
                <<"blob_id">> => ActualBlobId,
                <<"scrubbed_chunks">> => maps:get(<<"scrubbed_chunks">>, Data, []),
                <<"purged_ns">> => PurgedNs
            },
            Tombs1 = State#state.tombs ++ [Tomb],
            _ = persist_purge_state(State#state.engine_port, ActualEpoch, Tombs1),
            emit_gc_event(purge_epoch_advanced, #{
                repo => RepoBin,
                <<"repo">> => RepoBin,
                blob_id => ActualBlobId,
                <<"blob_id">> => ActualBlobId,
                epoch => ActualEpoch,
                <<"epoch">> => ActualEpoch,
                affected_paths => []
            }),
            {reply, {ok, Data#{<<"epoch">> => ActualEpoch}}, State#state{purge_epoch = ActualEpoch, tombs = Tombs1}};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {reply, {error, map_err(Err)}, State};
        Err ->
            {reply, Err, State}
    end;
handle_call({advance_purge_epoch, RepoBin, TargetId}, _From, State) ->
    NextEpoch = State#state.purge_epoch + 1,
    PurgedNs = erlang:system_time(nanosecond),
    maybe_replicate_purge_epoch(RepoBin, TargetId, NextEpoch, PurgedNs),
    _ = persist_purge_state(State#state.engine_port, NextEpoch, State#state.tombs),
    emit_gc_event(purge_epoch_advanced, #{
        repo => RepoBin,
        <<"repo">> => RepoBin,
        attachment_id => TargetId,
        <<"attachment_id">> => TargetId,
        epoch => NextEpoch,
        <<"epoch">> => NextEpoch,
        affected_paths => []
    }),
    {reply, {ok, NextEpoch}, State#state{purge_epoch = NextEpoch}};
handle_call(purge_epoch, _From, State) ->
    {reply, State#state.purge_epoch, State};
handle_call({tombs_since, SinceEpoch}, _From, State) ->
    Matched = [T || #{<<"epoch">> := E} = T <- State#state.tombs, E > SinceEpoch],
    {reply, Matched, State};
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

verify_purge_owner(RepoBin, Caller) ->
    case wot_auth:is_user_own_session(Caller) of
        false ->
            {error, user_session_required};
        true ->
            case wot_auth:is_root_owner(RepoBin, Caller) of
                false ->
                    {error, acl_denied};
                true ->
                    check_hw_freshness(RepoBin, Caller)
            end
    end.

check_hw_freshness(RepoBin, Caller) when is_map(Caller) ->
    case maps:get(hw_verified, Caller, maps:get(<<"hw_verified">>, Caller, false)) of
        true -> ok;
        _ -> wot_auth:check_hw_for_repo(Caller, RepoBin)
    end;
check_hw_freshness(_RepoBin, _) ->
    ok.

emit_gc_event(EventName, Payload) ->
    _ = code:ensure_loaded(wot_events),
    case erlang:function_exported(wot_events, emit, 2) of
        true ->
            try
                _ = wot_events:emit(EventName, Payload),
                ok
            catch
                _:_ -> ok
            end;
        false ->
            ok
    end.

collect_all_engine_roots(Port, ReposOpt) ->
    Req = #{<<"op">> => <<"collect_gc_roots">>},
    case wot_port:call(Port, Req, <<>>, 60000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} when is_map(Data) ->
            RawRoots = to_list_opt(maps:get(<<"roots">>, Data, [])),
            EngineRoots = [wot_ref:format_blake3(wot_ref:parse_blake3(R)) || R <- RawRoots],
            HasRepos = (ReposOpt =/= [])
                orelse has_committed_writer_heads()
                orelse (maps:get(<<"repos_count">>, Data, 0) > 0)
                orelse (maps:get(<<"has_repos">>, Data, false) =:= true)
                orelse (maps:get(<<"repos">>, Data, []) =/= []),
            case HasRepos andalso EngineRoots =:= [] of
                true ->
                    {error, gc_roots_empty};
                false ->
                    {ok, EngineRoots}
            end;
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, map_err(Err)};
        {error, _} = Err ->
            Err;
        Other ->
            {error, {invalid_gc_roots_reply, Other}}
    end.

has_committed_writer_heads() ->
    case ets:whereis(wot_ref_writer_heads) of
        undefined ->
            false;
        Tab ->
            ets:foldl(
                fun
                    ({_, {Seq, _}}, false) when is_integer(Seq), Seq > 0 -> true;
                    (_, Acc) -> Acc
                end,
                false,
                Tab
            )
    end.

load_purge_state(Port) ->
    case is_port_alive(Port) of
        false ->
            load_purge_state_ra();
        true ->
            case wot_ref:engine_kv_get(Port, <<"purge_epochs">>, ?PURGE_STATE_KEY) of
                {ok, Bin} when is_binary(Bin) ->
                    decode_purge_state_cbor(Bin);
                _ ->
                    load_purge_state_ra()
            end
    end.

load_purge_state_ra() ->
    case wot_ra_machine:is_active() of
        true ->
            case wot_ra_machine:ra_global_get(<<"purge_epochs">>, ?PURGE_STATE_KEY) of
                {ok, Bin} when is_binary(Bin) -> decode_purge_state_cbor(Bin);
                _ -> {0, []}
            end;
        false ->
            {0, []}
    end.

persist_purge_state(Port, Epoch, Tombs) ->
    Encoded = encode_purge_state_cbor(Epoch, Tombs),
    case wot_ra_machine:is_active() of
        true ->
            _ = wot_ra_machine:ra_global_put(<<"purge_epochs">>, ?PURGE_STATE_KEY, Encoded);
        false ->
            ok
    end,
    case is_port_alive(Port) of
        true ->
            _ = wot_ref:engine_kv_put(Port, <<"purge_epochs">>, ?PURGE_STATE_KEY, Encoded),
            ok;
        false ->
            ok
    end.

encode_purge_state_cbor(Epoch, Tombs) ->
    EncodedTombs = [
        #{
            0 => maps:get(<<"epoch">>, T, 0),
            1 => wot_ref:to_bin(maps:get(<<"blob_id">>, T, <<>>)),
            2 => [wot_ref:to_bin(C) || C <- maps:get(<<"scrubbed_chunks">>, T, [])],
            3 => maps:get(<<"purged_ns">>, T, 0)
        }
        || T <- Tombs
    ],
    wot_ref:cbor_encode(#{0 => Epoch, 1 => EncodedTombs}).

decode_purge_state_cbor(Bin) ->
    try wot_ref:cbor_decode(Bin) of
        #{0 := Epoch, 1 := RawTombs} when is_integer(Epoch), is_list(RawTombs) ->
            Tombs = lists:filtermap(
                fun(#{0 := E, 1 := BlobId, 2 := Chunks, 3 := Ns}) ->
                        {true, #{
                            <<"epoch">> => E,
                            <<"blob_id">> => BlobId,
                            <<"scrubbed_chunks">> => Chunks,
                            <<"purged_ns">> => Ns
                        }};
                   (_) -> false
                end,
                RawTombs
            ),
            {Epoch, Tombs};
        _ ->
            {0, []}
    catch
        _:_ -> {0, []}
    end.

is_port_alive(Pid) when is_pid(Pid) ->
    erlang:is_process_alive(Pid);
is_port_alive(Name) when is_atom(Name) ->
    case whereis(Name) of
        undefined -> false;
        Pid -> erlang:is_process_alive(Pid)
    end;
is_port_alive(_) ->
    false.

get_u(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.

to_list_opt(L) when is_list(L) -> L;
to_list_opt(undefined) -> [];
to_list_opt(Other) -> [Other].

maybe_replicate_purge_epoch(RepoBin, BlobStr, Epoch, PurgedNs) ->
    case wot_ra_machine:is_active() of
        true ->
            BlobRaw = wot_ref:parse_blake3(BlobStr),
            Key = <<2:8, BlobRaw:32/binary>>,
            _ = wot_ra_machine:ra_global_put(<<"purge_epochs">>, Key, <<Epoch:64/big>>),
            _ = {RepoBin, PurgedNs},
            ok;
        false ->
            ok
    end.

map_err(Err) ->
    wot_frame:map_engine_error(Err).
