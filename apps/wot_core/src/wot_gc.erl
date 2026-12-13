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
    {ok, #state{engine_port = Port, min_gc_age_secs = MinAge}}.

handle_call({run_sweep, Opts}, _From, State) ->
    Port = maps:get(engine_port, Opts, State#state.engine_port),
    MinAge = maps:get(min_gc_age_secs, Opts, State#state.min_gc_age_secs),
    Roots0 = [wot_ref:format_blake3(wot_ref:parse_blake3(R)) || R <- maps:get(roots, Opts, [])],
    LeaseIds = [wot_ref:format_blake3(wot_ref:parse_blake3(L)) || L <- maps:get(lease_ids, Opts, [])],
    ExtraRoots = collect_configured_roots(Port, Opts),
    Roots = lists:usort(Roots0 ++ ExtraRoots),
    Req = #{
        <<"op">> => <<"gc_sweep">>,
        <<"roots">> => Roots,
        <<"lease_ids">> => LeaseIds,
        <<"min_gc_age_secs">> => MinAge
    },
    Reply = case wot_port:call(Port, Req, <<>>, 60000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
            {ok, Data};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, map_err(Err)};
        Err ->
            Err
    end,
    {reply, Reply, State};
handle_call({verify_store, Opts}, _From, State) ->
    Port = maps:get(engine_port, Opts, State#state.engine_port),
    RawRoots = maps:get(roots, Opts, maps:get(<<"roots">>, Opts, [])),
    Roots = [wot_ref:format_blake3(wot_ref:parse_blake3(R)) || R <- RawRoots],
    Strict = maps:get(strict, Opts, maps:get(<<"strict">>, Opts, false)),
    Unreachable = maps:get(unreachable, Opts, maps:get(<<"unreachable">>, Opts, false)),
    Full = maps:get(full, Opts, maps:get(<<"full">>, Opts, false)),
    Overrides0 = maps:get(overrides, Opts, maps:get(<<"overrides">>, Opts, #{})),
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
            Tomb = #{
                <<"epoch">> => ActualEpoch,
                <<"blob_id">> => maps:get(<<"blob_id">>, Data, BlobStr),
                <<"scrubbed_chunks">> => maps:get(<<"scrubbed_chunks">>, Data, []),
                <<"purged_ns">> => PurgedNs
            },
            Tombs1 = State#state.tombs ++ [Tomb],
            {reply, {ok, Data}, State#state{purge_epoch = ActualEpoch, tombs = Tombs1}};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {reply, {error, map_err(Err)}, State};
        Err ->
            {reply, Err, State}
    end;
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
    case wot_change:is_user_own_session(Caller) of
        false ->
            {error, user_session_required};
        true ->
            case wot_change:is_root_owner(RepoBin, Caller) of
                false ->
                    {error, acl_denied};
                true ->
                    check_hw_freshness(Caller)
            end
    end.

check_hw_freshness(Caller) when is_map(Caller) ->
    HwRequired = application:get_env(wot_core, hardware_key_for_owner_actions, false),
    case HwRequired of
        false ->
            ok;
        true ->
            HwFlags = maps:get(<<"hw_flags">>, Caller, maps:get(hw_flags, Caller, 0)),
            LoginNs = maps:get(<<"login_ns">>, Caller, maps:get(login_ns, Caller, 0)),
            FreshSecs = application:get_env(wot_core, hardware_login_fresh_secs, 900),
            NowNs = erlang:system_time(nanosecond),
            UpOk = (HwFlags band 1) =/= 0,
            FreshOk = (NowNs >= LoginNs) andalso ((NowNs - LoginNs) =< FreshSecs * 1000000000),
            case UpOk andalso FreshOk of
                true -> ok;
                false -> {error, hardware_key_required}
            end
    end;
check_hw_freshness(_) ->
    ok.

collect_configured_roots(Port, Opts) ->
    Repos = [wot_ref:to_bin(R) || R <- maps:get(repos, Opts, [])],
    lists:flatmap(
        fun(RepoBin) ->
            Key = wot_ref:ref_heads_key(RepoBin, <<"main">>),
            case wot_ref:engine_kv_get(Port, <<"ref_heads">>, Key) of
                {ok, ValBin} when is_binary(ValBin) ->
                    try wot_ref:cbor_decode(ValBin) of
                        #{0 := {bytes, HeadRaw}} when HeadRaw =/= <<0:256>> ->
                            [wot_ref:format_blake3(HeadRaw)];
                        _ -> []
                    catch
                        _:_ -> []
                    end;
                _ -> []
            end
        end,
        Repos
    ).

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

map_err(#{<<"code">> := Code} = Err) ->
    {binary_to_atom(Code, utf8), Err};
map_err(Other) ->
    Other.
