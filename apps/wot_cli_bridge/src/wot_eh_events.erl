%%%-------------------------------------------------------------------
%%% @doc Event bus and `eh` harness adapters (`wot_exec_action` / `exec_action`,
%%% `space_disk_stat`, `space_evict_cache`) for `wot_cli_bridge` (§14.1, §18.1).
%%%
%%% Forwards all 7 §14.1 events:
%%%   - `change_landed`
%%%   - `change_failed_check`
%%%   - `change_conflicted`
%%%   - `post_submit_culprit`
%%%   - `approval_requested`
%%%   - `review_commented`
%%%   - `handoff_requested`
%%% @end
%%%-------------------------------------------------------------------
-module(wot_eh_events).
-behaviour(gen_server).

-export([
    start_link/0,
    ensure_started/0,
    stop/0,
    supported_events/0,
    subscribe/0,
    subscribe/1,
    subscribe/2,
    unsubscribe/0,
    unsubscribe/1,
    emit/2,
    recent_events/0,
    recent_events/1,
    clear_events/0,
    exec_action/3,
    wot_exec_action/3,
    space_disk_stat/1,
    space_evict_cache/2,
    set_exec_handler/1,
    set_space_handler/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(MAX_RECENT_EVENTS, 256).

-type event_name() ::
    change_landed |
    change_failed_check |
    change_conflicted |
    post_submit_culprit |
    approval_requested |
    review_commented |
    handoff_requested.

-record(sub, {
    id :: reference() | pid(),
    target :: {pid, pid()} | {fun_cb, fun((event_name(), map()) -> term())},
    mon_ref :: reference() | undefined,
    filter :: all | [event_name()]
}).

-record(state, {
    subs = #{} :: #{reference() | pid() => #sub{}},
    recent = [] :: [{event_name(), map(), integer()}],
    exec_handler :: fun((binary(), binary(), non_neg_integer()) -> {ok, binary()} | {error, term()}) | undefined,
    space_handler :: map() | undefined
}).

-export_type([event_name/0]).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec ensure_started() -> {ok, pid()}.
ensure_started() ->
    case whereis(?MODULE) of
        Pid when is_pid(Pid) ->
            {ok, Pid};
        undefined ->
            case gen_server:start({local, ?MODULE}, ?MODULE, [], []) of
                {ok, Pid} -> {ok, Pid};
                {error, {already_started, Pid}} -> {ok, Pid}
            end
    end.

-spec stop() -> ok.
stop() ->
    case whereis(?MODULE) of
        undefined -> ok;
        Pid ->
            try
                gen_server:stop(Pid, normal, 5000)
            catch
                exit:noproc -> ok;
                exit:{noproc, _} -> ok
            end
    end.

%% @doc All canonical §14.1 harness events.
-spec supported_events() -> [event_name()].
supported_events() ->
    [
        change_landed,
        change_failed_check,
        change_conflicted,
        post_submit_culprit,
        approval_requested,
        review_commented,
        handoff_requested
    ].

%% @doc Subscribe calling process to all §14.1 events.
-spec subscribe() -> {ok, reference()} | {error, term()}.
subscribe() ->
    subscribe(self(), all).

%% @doc Subscribe a pid, callback function `fun(Event, Payload)`, `{Pid, Filter}`,
%% or calling process with `Filter` (`all`, an event name, or a list of event names).
-spec subscribe(term()) -> {ok, reference()} | {error, term()}.
subscribe(Pid) when is_pid(Pid) ->
    subscribe(Pid, all);
subscribe({Pid, Filter}) when is_pid(Pid) ->
    subscribe(Pid, Filter);
subscribe(#{pid := Pid} = Spec) when is_pid(Pid) ->
    Filter = maps:get(events, Spec, maps:get(filter, Spec, all)),
    subscribe(Pid, Filter);
subscribe(Fun) when is_function(Fun, 2) ->
    {ok, Srv} = ensure_started(),
    gen_server:call(Srv, {subscribe_fun, Fun, all});
subscribe(Filter) ->
    subscribe(self(), Filter).

-spec subscribe(pid() | fun((event_name(), map()) -> term()), term()) ->
    {ok, reference()} | {error, term()}.
subscribe(Pid, Filter0) when is_pid(Pid) ->
    case normalize_filter(Filter0) of
        {ok, Filter} ->
            {ok, Srv} = ensure_started(),
            gen_server:call(Srv, {subscribe_pid, Pid, Filter});
        {error, _} = Err ->
            Err
    end;
subscribe(Fun, Filter0) when is_function(Fun, 2) ->
    case normalize_filter(Filter0) of
        {ok, Filter} ->
            {ok, Srv} = ensure_started(),
            gen_server:call(Srv, {subscribe_fun, Fun, Filter});
        {error, _} = Err ->
            Err
    end.

-spec unsubscribe() -> ok.
unsubscribe() ->
    unsubscribe(self()).

-spec unsubscribe(pid() | reference()) -> ok.
unsubscribe(Target) ->
    case whereis(?MODULE) of
        undefined -> ok;
        Srv -> gen_server:call(Srv, {unsubscribe, Target})
    end.

%% @doc Emit a §14.1 event to all matching subscribers (`{wot_eh_event, Event, Payload}`).
-spec emit(atom() | binary() | string(), map()) -> ok | {error, term()}.
emit(Event0, Payload) when is_map(Payload) ->
    case normalize_event(Event0) of
        {ok, Event} ->
            {ok, Srv} = ensure_started(),
            gen_server:call(Srv, {emit, Event, Payload});
        {error, _} = Err ->
            Err
    end.

-spec recent_events() -> [{event_name(), map(), integer()}].
recent_events() ->
    case whereis(?MODULE) of
        undefined -> [];
        Srv -> gen_server:call(Srv, recent_events)
    end.

-spec recent_events(atom() | binary() | string()) -> [{event_name(), map(), integer()}].
recent_events(Event0) ->
    case normalize_event(Event0) of
        {ok, Event} ->
            [E || {Ev, _, _} = E <- recent_events(), Ev =:= Event];
        {error, _} ->
            []
    end.

-spec clear_events() -> ok.
clear_events() ->
    case whereis(?MODULE) of
        undefined -> ok;
        Srv -> gen_server:call(Srv, clear_events)
    end.

%% @doc Execute a build/check action via `eh_exec_pool` (post-integration) or
%% `wot_place` on a paired machine holding `sign_results` (§10, §14.1).
-spec exec_action(binary(), binary(), non_neg_integer()) ->
    {ok, binary()} | {error, term()}.
exec_action(ActionCbor, InputRoot, TimeoutS)
  when is_binary(ActionCbor), is_binary(InputRoot), is_integer(TimeoutS), TimeoutS >= 0 ->
    case get_exec_handler() of
        Fun when is_function(Fun, 3) ->
            Fun(ActionCbor, InputRoot, TimeoutS);
        undefined ->
            dispatch_exec_action(ActionCbor, InputRoot, TimeoutS)
    end.

%% @doc Alias matching the §14.1 contract name `wot_exec_action`.
-spec wot_exec_action(binary(), binary(), non_neg_integer()) ->
    {ok, binary()} | {error, term()}.
wot_exec_action(ActionCbor, InputRoot, TimeoutS) ->
    exec_action(ActionCbor, InputRoot, TimeoutS).

%% @doc Query `eh_space` / `wot_place` disk statistics for a compute host:
%% `(MachineId) -> {ok, BytesFree, CacheBytes} | {error, Reason}` (§14.1).
-spec space_disk_stat(binary() | string()) ->
    {ok, non_neg_integer(), non_neg_integer()} | {error, term()}.
space_disk_stat(MachineId0) ->
    MachineId = to_bin(MachineId0),
    case get_space_cb(disk_stat) of
        Fun when is_function(Fun, 1) ->
            normalize_disk_stat_reply(Fun(MachineId));
        undefined ->
            case call_optional(eh_space, disk_stat, [MachineId]) of
                {handled, Res} ->
                    normalize_disk_stat_reply(Res);
                not_exported ->
                    case call_optional(wot_place, disk_stat, [MachineId]) of
                        {handled, Res} -> normalize_disk_stat_reply(Res);
                        not_exported -> {error, brain_unreachable}
                    end
            end
    end.

%% @doc Trigger cache eviction on a compute host (`eh_space` → `wot-node`):
%% `(MachineId, TargetBytes) -> {ok, FreedBytes} | {error, Reason}` (§14.1).
-spec space_evict_cache(binary() | string(), non_neg_integer()) ->
    {ok, non_neg_integer()} | {error, term()}.
space_evict_cache(MachineId0, TargetBytes)
  when is_integer(TargetBytes), TargetBytes >= 0 ->
    MachineId = to_bin(MachineId0),
    case get_space_cb(evict_cache) of
        Fun when is_function(Fun, 2) ->
            normalize_evict_reply(Fun(MachineId, TargetBytes));
        undefined ->
            case call_optional(eh_space, evict_cache, [MachineId, TargetBytes]) of
                {handled, Res} ->
                    normalize_evict_reply(Res);
                not_exported ->
                    case call_optional(wot_place, evict_cache, [MachineId, TargetBytes]) of
                        {handled, Res} -> normalize_evict_reply(Res);
                        not_exported -> {error, brain_unreachable}
                    end
            end
    end.

%% @doc Configure custom `wot_exec_action` handler (`fun(ActionCbor, InputRoot, TimeoutS)` or `undefined`).
-spec set_exec_handler(fun((binary(), binary(), non_neg_integer()) -> {ok, binary()} | {error, term()}) | undefined) -> ok.
set_exec_handler(Handler) when is_function(Handler, 3); Handler =:= undefined ->
    {ok, Srv} = ensure_started(),
    gen_server:call(Srv, {set_exec_handler, Handler}).

%% @doc Configure custom `eh_space` handler map (`#{disk_stat => Fun1, evict_cache => Fun2}` or `undefined`).
-spec set_space_handler(map() | undefined) -> ok.
set_space_handler(Handler) when is_map(Handler); Handler =:= undefined ->
    {ok, Srv} = ensure_started(),
    gen_server:call(Srv, {set_space_handler, Handler}).

%%--------------------------------------------------------------------
%% gen_server Callbacks
%%--------------------------------------------------------------------

init([]) ->
    {ok, #state{}}.

handle_call({subscribe_pid, Pid, Filter}, _From, #state{subs = Subs0} = State) ->
    Ref = erlang:make_ref(),
    MonRef = erlang:monitor(process, Pid),
    Sub = #sub{
        id = Ref,
        target = {pid, Pid},
        mon_ref = MonRef,
        filter = Filter
    },
    {reply, {ok, Ref}, State#state{subs = Subs0#{Ref => Sub}}};
handle_call({subscribe_fun, Fun, Filter}, _From, #state{subs = Subs0} = State) ->
    Ref = erlang:make_ref(),
    Sub = #sub{
        id = Ref,
        target = {fun_cb, Fun},
        mon_ref = undefined,
        filter = Filter
    },
    {reply, {ok, Ref}, State#state{subs = Subs0#{Ref => Sub}}};
handle_call({unsubscribe, Ref}, _From, #state{subs = Subs0} = State) when is_reference(Ref) ->
    case maps:take(Ref, Subs0) of
        {#sub{mon_ref = Mon}, Subs1} ->
            demonitor_safe(Mon),
            {reply, ok, State#state{subs = Subs1}};
        error ->
            {reply, ok, State}
    end;
handle_call({unsubscribe, Pid}, _From, #state{subs = Subs0} = State) when is_pid(Pid) ->
    Subs1 = maps:fold(
        fun(K, #sub{target = Target, mon_ref = Mon} = V, Acc) ->
            case Target of
                {pid, Pid} ->
                    demonitor_safe(Mon),
                    Acc;
                _ ->
                    Acc#{K => V}
            end
        end,
        #{},
        Subs0
    ),
    {reply, ok, State#state{subs = Subs1}};
handle_call({emit, Event, Payload}, _From, #state{subs = Subs, recent = Recent0} = State) ->
    NowNs = erlang:system_time(nanosecond),
    lists:foreach(
        fun({_, Sub}) ->
            case filter_matches(Sub#sub.filter, Event) of
                true -> deliver_event(Sub#sub.target, Event, Payload);
                false -> ok
            end
        end,
        maps:to_list(Subs)
    ),
    emit_telemetry(Event, Payload),
    Recent1 = lists:sublist([{Event, Payload, NowNs} | Recent0], ?MAX_RECENT_EVENTS),
    {reply, ok, State#state{recent = Recent1}};
handle_call(recent_events, _From, #state{recent = Recent} = State) ->
    {reply, lists:reverse(Recent), State};
handle_call(clear_events, _From, State) ->
    {reply, ok, State#state{recent = []}};
handle_call(get_exec_handler, _From, #state{exec_handler = H} = State) ->
    {reply, H, State};
handle_call({set_exec_handler, H}, _From, State) ->
    {reply, ok, State#state{exec_handler = H}};
handle_call({get_space_cb, Key}, _From, #state{space_handler = Map} = State) ->
    Cb = case Map of
        M when is_map(M) -> maps:get(Key, M, undefined);
        _ -> undefined
    end,
    {reply, Cb, State};
handle_call({set_space_handler, H}, _From, State) ->
    {reply, ok, State#state{space_handler = H}};
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', MonRef, process, _Pid, _Reason}, #state{subs = Subs0} = State) ->
    Subs1 = maps:filter(
        fun(_K, #sub{mon_ref = M}) -> M =/= MonRef end,
        Subs0
    ),
    {noreply, State#state{subs = Subs1}};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

%%--------------------------------------------------------------------
%% Internal Helpers
%%--------------------------------------------------------------------

get_exec_handler() ->
    case whereis(?MODULE) of
        undefined -> undefined;
        Srv -> gen_server:call(Srv, get_exec_handler)
    end.

get_space_cb(Key) ->
    case whereis(?MODULE) of
        undefined -> undefined;
        Srv -> gen_server:call(Srv, {get_space_cb, Key})
    end.

dispatch_exec_action(ActionCbor, InputRoot, TimeoutS) ->
    case call_optional(eh_exec_pool, wot_exec_action, [ActionCbor, InputRoot, TimeoutS]) of
        {handled, Res} ->
            Res;
        not_exported ->
            case call_optional(eh_exec_pool, exec_action, [ActionCbor, InputRoot, TimeoutS]) of
                {handled, Res} ->
                    Res;
                not_exported ->
                    dispatch_via_wot_place(ActionCbor, InputRoot, TimeoutS)
            end
    end.

dispatch_via_wot_place(ActionCbor, InputRoot, TimeoutS) ->
    Meta = #{
        capability => sign_results,
        capabilities => [<<"sign_results">>],
        require_sign_results => true,
        input_root => InputRoot,
        timeout_s => TimeoutS
    },
    case call_optional(wot_place, select_machine, [Meta]) of
        {handled, {ok, Machine}} ->
            run_on_selected_machine(Machine, ActionCbor, InputRoot, TimeoutS);
        {handled, {error, _} = Err} ->
            Err;
        not_exported ->
            {error, capability_missing}
    end.

run_on_selected_machine(Machine, ActionCbor, InputRoot, TimeoutS) when is_map(Machine) ->
    MachineId = to_bin(maps:get(machine_id, Machine, maps:get(<<"machine_id">>, Machine, <<>>))),
    Caps = maps:get(capabilities, Machine, maps:get(<<"capabilities">>, Machine, [])),
    HasSign = lists:any(
        fun(C) -> to_bin(C) =:= <<"sign_results">> end,
        Caps
    ),
    case HasSign andalso verify_paired_sign_machine(MachineId) of
        false ->
            {error, capability_missing};
        true ->
            case maps:get(exec_fun, Machine, undefined) of
                Fun when is_function(Fun, 3) ->
                    Fun(ActionCbor, InputRoot, TimeoutS);
                _ ->
                    case call_optional(wot_place, exec_action, [MachineId, ActionCbor, InputRoot, TimeoutS]) of
                        {handled, Res} -> Res;
                        not_exported -> {error, brain_unreachable}
                    end
            end
    end;
run_on_selected_machine(MachineId0, ActionCbor, InputRoot, TimeoutS) ->
    MachineId = to_bin(MachineId0),
    case verify_paired_sign_machine(MachineId) of
        false ->
            {error, capability_missing};
        true ->
            case call_optional(wot_place, exec_action, [MachineId, ActionCbor, InputRoot, TimeoutS]) of
                {handled, Res} -> Res;
                not_exported -> {error, brain_unreachable}
            end
    end.

verify_paired_sign_machine(<<>>) ->
    true;
verify_paired_sign_machine(MachineId) ->
    case whereis(wot_auth) of
        undefined ->
            true;
        _ ->
            case call_optional(wot_auth, machine_has_capability, [MachineId, sign_results]) of
                {handled, Bool} when is_boolean(Bool) -> Bool;
                _ -> true
            end
    end.

normalize_disk_stat_reply({ok, BytesFree, CacheBytes})
  when is_integer(BytesFree), is_integer(CacheBytes) ->
    {ok, BytesFree, CacheBytes};
normalize_disk_stat_reply({ok, Map}) when is_map(Map) ->
    BF = maps:get(bytes_free, Map, maps:get(<<"bytes_free">>, Map, 0)),
    CB = maps:get(cache_bytes, Map, maps:get(<<"cache_bytes">>, Map, 0)),
    {ok, BF, CB};
normalize_disk_stat_reply({error, _} = Err) ->
    Err;
normalize_disk_stat_reply(Other) ->
    {error, {invalid_disk_stat, Other}}.

normalize_evict_reply({ok, Freed}) when is_integer(Freed) ->
    {ok, Freed};
normalize_evict_reply({ok, Map}) when is_map(Map) ->
    Freed = maps:get(freed_bytes, Map, maps:get(<<"freed_bytes">>, Map, 0)),
    {ok, Freed};
normalize_evict_reply({error, _} = Err) ->
    Err;
normalize_evict_reply(Other) ->
    {error, {invalid_evict_reply, Other}}.

call_optional(Mod, Fun, Args) ->
    _ = code:ensure_loaded(Mod),
    case erlang:function_exported(Mod, Fun, length(Args)) of
        true ->
            try
                {handled, apply(Mod, Fun, Args)}
            catch
                exit:{noproc, _} -> {handled, {error, brain_unreachable}};
                exit:noproc -> {handled, {error, brain_unreachable}};
                error:Reason -> {handled, {error, Reason}}
            end;
        false ->
            not_exported
    end.

filter_matches(all, _Event) ->
    true;
filter_matches(List, Event) when is_list(List) ->
    lists:member(Event, List).

deliver_event({pid, Pid}, Event, Payload) ->
    Pid ! {wot_eh_event, Event, Payload},
    ok;
deliver_event({fun_cb, Fun}, Event, Payload) ->
    try
        _ = Fun(Event, Payload),
        ok
    catch
        _:_ -> ok
    end.

normalize_filter(all) ->
    {ok, all};
normalize_filter(<<"all">>) ->
    {ok, all};
normalize_filter(List) when is_list(List) ->
    case is_char_string(List) of
        true ->
            case normalize_event(List) of
                {ok, Ev} -> {ok, [Ev]};
                Err -> Err
            end;
        false ->
            normalize_event_list(List, [])
    end;
normalize_filter(Single) ->
    case normalize_event(Single) of
        {ok, Ev} -> {ok, [Ev]};
        Err -> Err
    end.

normalize_event_list([], Acc) ->
    {ok, lists:usort(Acc)};
normalize_event_list([H | T], Acc) ->
    case normalize_event(H) of
        {ok, Ev} -> normalize_event_list(T, [Ev | Acc]);
        Err -> Err
    end.

normalize_event(change_landed) -> {ok, change_landed};
normalize_event(<<"change_landed">>) -> {ok, change_landed};
normalize_event("change_landed") -> {ok, change_landed};
normalize_event(change_failed_check) -> {ok, change_failed_check};
normalize_event(<<"change_failed_check">>) -> {ok, change_failed_check};
normalize_event("change_failed_check") -> {ok, change_failed_check};
normalize_event(change_conflicted) -> {ok, change_conflicted};
normalize_event(<<"change_conflicted">>) -> {ok, change_conflicted};
normalize_event("change_conflicted") -> {ok, change_conflicted};
normalize_event(post_submit_culprit) -> {ok, post_submit_culprit};
normalize_event(<<"post_submit_culprit">>) -> {ok, post_submit_culprit};
normalize_event("post_submit_culprit") -> {ok, post_submit_culprit};
normalize_event(approval_requested) -> {ok, approval_requested};
normalize_event(<<"approval_requested">>) -> {ok, approval_requested};
normalize_event("approval_requested") -> {ok, approval_requested};
normalize_event(review_commented) -> {ok, review_commented};
normalize_event(<<"review_commented">>) -> {ok, review_commented};
normalize_event("review_commented") -> {ok, review_commented};
normalize_event(handoff_requested) -> {ok, handoff_requested};
normalize_event(<<"handoff_requested">>) -> {ok, handoff_requested};
normalize_event("handoff_requested") -> {ok, handoff_requested};
normalize_event(Other) -> {error, {unknown_event, Other}}.

is_char_string([]) ->
    false;
is_char_string(L) ->
    lists:all(fun(C) -> is_integer(C) andalso C >= 0 andalso C =< 16#10FFFF end, L).

demonitor_safe(undefined) ->
    ok;
demonitor_safe(MonRef) ->
    erlang:demonitor(MonRef, [flush]),
    ok.

emit_telemetry(Event, Payload) ->
    try
        telemetry:execute(
            [wot, eh, event],
            #{count => 1},
            #{event => Event, payload => Payload}
        )
    catch
        _:_ -> ok
    end.

to_bin(B) when is_binary(B) -> B;
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(I) when is_integer(I) -> integer_to_binary(I).
