%%%-------------------------------------------------------------------
%%% @doc Machine scheduler and cache/disk coordinator prior to `eh_exec_pool` integration.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_place).
-behaviour(gen_server).

-export([
    start_link/0,
    start_link/1,
    register_machine/1,
    revoke_machine/1,
    select_machine/1,
    disk_stat/1,
    evict_cache/2,
    list_machines/0
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-record(state, {
    machines = #{} :: #{binary() => map()}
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

-spec register_machine(map()) -> ok | {error, term()}.
register_machine(MachineMap) when is_map(MachineMap) ->
    try
        gen_server:call(?MODULE, {register_machine, normalize_machine(MachineMap)}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec revoke_machine(binary() | string()) -> ok | {error, term()}.
revoke_machine(MachineId) ->
    try
        gen_server:call(?MODULE, {revoke_machine, wot_ref:to_bin(MachineId)}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec select_machine(map()) -> {ok, map()} | {error, term()}.
select_machine(ActionMeta) when is_map(ActionMeta) ->
    try
        gen_server:call(?MODULE, {select_machine, ActionMeta}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec disk_stat(binary() | string()) -> {ok, map()} | {error, term()}.
disk_stat(MachineId) ->
    try
        gen_server:call(?MODULE, {disk_stat, wot_ref:to_bin(MachineId)}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec evict_cache(binary() | string(), non_neg_integer()) -> {ok, map()} | {error, term()}.
evict_cache(MachineId, TargetBytes) when is_integer(TargetBytes), TargetBytes >= 0 ->
    try
        gen_server:call(?MODULE, {evict_cache, wot_ref:to_bin(MachineId), TargetBytes}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec list_machines() -> {ok, [map()]}.
list_machines() ->
    try
        gen_server:call(?MODULE, list_machines, 5000)
    catch
        exit:_ -> {ok, []}
    end.

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init(_Opts) ->
    {ok, #state{}}.

handle_call({register_machine, #{machine_id := <<>>}}, _From, State) ->
    {reply, {error, invalid_machine_id}, State};
handle_call({register_machine, #{machine_id := Id} = M}, _From, State) ->
    Machines1 = maps:put(Id, M, State#state.machines),
    {reply, ok, State#state{machines = Machines1}};
handle_call({revoke_machine, Id}, _From, State) ->
    case maps:get(Id, State#state.machines, undefined) of
        undefined ->
            {reply, {error, not_found}, State};
        M ->
            Machines1 = maps:put(Id, M#{revoked => true}, State#state.machines),
            {reply, ok, State#state{machines = Machines1}}
    end;
handle_call({select_machine, ActionMeta}, _From, State) ->
    Eligible = lists:filter(
        fun(M) -> machine_matches(M, ActionMeta) end,
        maps:values(State#state.machines)
    ),
    case Eligible of
        [] ->
            {reply, {error, no_machine_available}, State};
        _ ->
            Sorted = lists:sort(
                fun(A, B) ->
                    LoadA = maps:get(active_tasks, A, 0),
                    LoadB = maps:get(active_tasks, B, 0),
                    FreeA = maps:get(bytes_free, A, 0),
                    FreeB = maps:get(bytes_free, B, 0),
                    {LoadA, -FreeA} =< {LoadB, -FreeB}
                end,
                Eligible
            ),
            {reply, {ok, hd(Sorted)}, State}
    end;
handle_call({disk_stat, Id}, _From, State) ->
    case maps:get(Id, State#state.machines, undefined) of
        undefined ->
            {reply, {error, not_found}, State};
        M ->
            {reply, {ok, #{
                machine_id => Id,
                bytes_free => maps:get(bytes_free, M, 0),
                cache_bytes => maps:get(cache_bytes, M, 0)
            }}, State}
    end;
handle_call({evict_cache, Id, TargetBytes}, _From, State) ->
    case maps:get(Id, State#state.machines, undefined) of
        undefined ->
            {reply, {error, not_found}, State};
        M ->
            CacheBytes = maps:get(cache_bytes, M, 0),
            FreeBytes = maps:get(bytes_free, M, 0),
            Freed = min(CacheBytes, TargetBytes),
            M1 = M#{
                cache_bytes => CacheBytes - Freed,
                bytes_free => FreeBytes + Freed
            },
            Machines1 = maps:put(Id, M1, State#state.machines),
            {reply, {ok, #{
                machine_id => Id,
                freed_bytes => Freed,
                cache_bytes => CacheBytes - Freed,
                bytes_free => FreeBytes + Freed
            }}, State#state{machines = Machines1}}
    end;
handle_call(list_machines, _From, State) ->
    {reply, {ok, maps:values(State#state.machines)}, State};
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

normalize_machine(Map) ->
    Id = wot_ref:to_bin(get_u(Map, <<"machine_id">>, machine_id,
        get_u(Map, <<"id">>, id, <<>>))),
    Caps = [wot_ref:to_bin(C) || C <- get_u(Map, <<"capabilities">>, capabilities, [<<"host">>])],
    Platform = case get_u(Map, <<"platform">>, platform, undefined) of
        undefined -> undefined;
        P -> wot_ref:to_bin(P)
    end,
    #{
        machine_id => Id,
        device_pubkey => get_u(Map, <<"device_pubkey">>, device_pubkey, <<>>),
        capabilities => Caps,
        platform => Platform,
        revoked => get_u(Map, <<"revoked">>, revoked, false),
        online => get_u(Map, <<"online">>, online, true),
        bytes_free => get_u(Map, <<"bytes_free">>, bytes_free,
            get_u(Map, <<"cache_free_bytes">>, cache_free_bytes, 10737418240)),
        cache_bytes => get_u(Map, <<"cache_bytes">>, cache_bytes, 0),
        active_tasks => get_u(Map, <<"active_tasks">>, active_tasks, 0)
    }.

machine_matches(#{revoked := true}, _Meta) ->
    false;
machine_matches(#{online := false}, _Meta) ->
    false;
machine_matches(M, Meta) ->
    Caps = maps:get(capabilities, M, []),
    ReqCaps0 = [wot_ref:to_bin(C) || C <- get_u(Meta, <<"capabilities">>, capabilities, [])],
    ReqCaps1 = case get_u(Meta, <<"sign_results">>, sign_results,
            get_u(Meta, <<"requires_sign_results">>, requires_sign_results, false)) of
        true -> lists:usort([<<"sign_results">> | ReqCaps0]);
        false -> ReqCaps0
    end,
    ReqCaps = case get_u(Meta, <<"capability">>, capability, undefined) of
        undefined -> ReqCaps1;
        OneCap -> lists:usort([wot_ref:to_bin(OneCap) | ReqCaps1])
    end,
    CapsOk = lists:all(fun(C) -> lists:member(C, Caps) end, ReqCaps),
    ReqPlat = get_u(Meta, <<"platform">>, platform, undefined),
    MacPlat = maps:get(platform, M, undefined),
    PlatOk = (ReqPlat =:= undefined) orelse (MacPlat =:= undefined)
        orelse (wot_ref:to_bin(ReqPlat) =:= MacPlat),
    MinFree = get_u(Meta, <<"min_free_bytes">>, min_free_bytes, 0),
    FreeOk = maps:get(bytes_free, M, 0) >= MinFree,
    CapsOk andalso PlatOk andalso FreeOk.

get_u(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.
