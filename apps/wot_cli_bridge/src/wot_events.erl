%%%-------------------------------------------------------------------
%%% @doc Event bus and execution/storage adapters (`wot_exec_action`,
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
-module(wot_events).
-behaviour(gen_server).

-export([
    start_link/0,
    ensure_started/0,
    stop/0,
    supported_events/0,
    subscribe/0,
    subscribe/1,
    subscribe/2,
    subscribe/3,
    unsubscribe/0,
    unsubscribe/1,
    emit/2,
    events_since/2,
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
    handoff_requested |
    issue_created |
    issue_updated |
    issue_commented |
    discussion_created |
    discussion_commented |
    attachment_purged |
    radar_updated |
    check_completed |
    landing_queue_updated |
    approval_recorded |
    purge_epoch_advanced |
    main_advanced |
    change_updated |
    check_finished |
    workspace_conflict |
    review_comment |
    handoff |
    issue_created |
    issue_updated |
    issue_commented |
    discussion_created |
    discussion_commented |
    attachment_purged.

-record(sub, {
    id :: reference() | pid(),
    target :: {pid, pid()} | {fun_cb, fun((event_name(), map()) -> term())},
    mon_ref :: reference() | undefined,
    filter :: all | [event_name()],
    caller_ctx = undefined :: map() | undefined,
    repo = undefined :: binary() | undefined
}).

-record(state, {
    subs = #{} :: #{reference() | pid() => #sub{}},
    recent = [] :: [{pos_integer(), event_name(), map(), integer()}],
    next_seq = 1 :: pos_integer(),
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

%% @doc All canonical §14.1 workflow events.
-spec supported_events() -> [event_name()].
supported_events() ->
    [
        change_landed,
        change_failed_check,
        change_conflicted,
        post_submit_culprit,
        approval_requested,
        review_commented,
        handoff_requested,
        issue_created,
        issue_updated,
        issue_commented,
        discussion_created,
        discussion_commented,
        attachment_purged,
        radar_updated,
        check_completed,
        landing_queue_updated,
        approval_recorded,
        purge_epoch_advanced,
        main_advanced,
        change_updated,
        check_finished,
        workspace_conflict,
        review_comment,
        handoff,
        issue_created,
        issue_updated,
        issue_commented,
        discussion_created,
        discussion_commented,
        attachment_purged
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
subscribe(Target, Filter0) ->
    subscribe(Target, Filter0, #{}).

-spec subscribe(pid() | fun((event_name(), map()) -> term()), term(), map()) ->
    {ok, reference()} | {error, term()}.
subscribe(Pid, Filter0, Opts) when is_pid(Pid), is_map(Opts) ->
    case normalize_filter(Filter0) of
        {ok, Filter} ->
            {ok, Srv} = ensure_started(),
            gen_server:call(Srv, {subscribe_pid, Pid, Filter, Opts});
        {error, _} = Err ->
            Err
    end;
subscribe(Fun, Filter0, Opts) when is_function(Fun, 2), is_map(Opts) ->
    case normalize_filter(Filter0) of
        {ok, Filter} ->
            {ok, Srv} = ensure_started(),
            gen_server:call(Srv, {subscribe_fun, Fun, Filter, Opts});
        {error, _} = Err ->
            Err
    end.

%% @doc Replay ACL-filtered events strictly after `AfterSeq` (`0` = all retained).
%% Returns `{ok, Events, HeadSeq, ResyncRequired}`.
-spec events_since(non_neg_integer(), map()) ->
    {ok, [map()], non_neg_integer(), boolean()}.
events_since(AfterSeq, Opts) when is_integer(AfterSeq), AfterSeq >= 0, is_map(Opts) ->
    {ok, Srv} = ensure_started(),
    gen_server:call(Srv, {events_since, AfterSeq, Opts}).

-spec unsubscribe() -> ok.
unsubscribe() ->
    unsubscribe(self()).

-spec unsubscribe(pid() | reference()) -> ok.
unsubscribe(Target) ->
    case whereis(?MODULE) of
        undefined -> ok;
        Srv -> gen_server:call(Srv, {unsubscribe, Target})
    end.

%% @doc Emit a §14.1 event to all matching subscribers (`{wot_event, Event, Payload}`).
-spec emit(atom() | binary() | string(), map()) -> ok | {error, term()}.
emit(Event0, Payload) when is_map(Payload) ->
    case normalize_event(Event0) of
        {ok, Event} ->
            {ok, Srv} = ensure_started(),
            gen_server:cast(Srv, {emit, Event, Payload}),
            ok;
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

%% @doc Execute a build/check action via `wot_place` on a paired machine holding
%% `sign_results` (§10, §14.1).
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

%% @doc Query `wot_place` disk statistics for a compute host:
%% `(MachineId) -> {ok, BytesFree, CacheBytes} | {error, Reason}` (§14.1).
-spec space_disk_stat(binary() | string()) ->
    {ok, non_neg_integer(), non_neg_integer()} | {error, term()}.
space_disk_stat(MachineId0) ->
    MachineId = to_bin(MachineId0),
    case get_space_cb(disk_stat) of
        Fun when is_function(Fun, 1) ->
            normalize_disk_stat_reply(Fun(MachineId));
        undefined ->
            case call_optional(wot_place, disk_stat, [MachineId]) of
                {handled, Res} -> normalize_disk_stat_reply(Res);
                not_exported -> {error, brain_unreachable}
            end
    end.

%% @doc Trigger cache eviction on a compute host (`wot_place` → `wot-node`):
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
            case call_optional(wot_place, evict_cache, [MachineId, TargetBytes]) of
                {handled, Res} -> normalize_evict_reply(Res);
                not_exported -> {error, brain_unreachable}
            end
    end.

%% @doc Configure custom `wot_exec_action` handler (`fun(ActionCbor, InputRoot, TimeoutS)` or `undefined`).
-spec set_exec_handler(fun((binary(), binary(), non_neg_integer()) -> {ok, binary()} | {error, term()}) | undefined) -> ok.
set_exec_handler(Handler) when is_function(Handler, 3); Handler =:= undefined ->
    {ok, Srv} = ensure_started(),
    gen_server:call(Srv, {set_exec_handler, Handler}).

%% @doc Configure custom space handler map (`#{disk_stat => Fun1, evict_cache => Fun2}` or `undefined`).
-spec set_space_handler(map() | undefined) -> ok.
set_space_handler(Handler) when is_map(Handler); Handler =:= undefined ->
    {ok, Srv} = ensure_started(),
    gen_server:call(Srv, {set_space_handler, Handler}).

%%--------------------------------------------------------------------
%% gen_server Callbacks
%%--------------------------------------------------------------------

init([]) ->
    ok = ensure_pg_started(),
    _ = try pg:join(wot_auth_events, self()) catch _:_ -> ok end,
    {ok, #state{}}.

handle_call({subscribe_pid, Pid, Filter, Opts}, _From, #state{subs = Subs0} = State) ->
    Ref = erlang:make_ref(),
    MonRef = erlang:monitor(process, Pid),
    CallerCtx = maps:get(caller_ctx, Opts, undefined),
    RepoOpt = normalize_repo_opt(maps:get(repo, Opts, undefined)),
    Sub = #sub{
        id = Ref,
        target = {pid, Pid},
        mon_ref = MonRef,
        filter = Filter,
        caller_ctx = CallerCtx,
        repo = RepoOpt
    },
    {reply, {ok, Ref}, State#state{subs = Subs0#{Ref => Sub}}};
handle_call({subscribe_fun, Fun, Filter, Opts}, _From, #state{subs = Subs0} = State) ->
    Ref = erlang:make_ref(),
    CallerCtx = maps:get(caller_ctx, Opts, undefined),
    RepoOpt = normalize_repo_opt(maps:get(repo, Opts, undefined)),
    Sub = #sub{
        id = Ref,
        target = {fun_cb, Fun},
        mon_ref = undefined,
        filter = Filter,
        caller_ctx = CallerCtx,
        repo = RepoOpt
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
handle_call({emit, Event, Payload}, _From, State) ->
    State1 = do_emit(Event, Payload, State),
    {reply, ok, State1};
handle_call({events_since, AfterSeq, Opts}, _From, #state{recent = Recent, next_seq = NextSeq} = State) ->
    HeadSeq = NextSeq - 1,
    Ordered = lists:reverse(Recent),
    OldestSeq = case Ordered of
        [] -> NextSeq;
        [{S0, _, _, _} | _] -> S0
    end,
    ResyncReq = (AfterSeq > 0) andalso (Ordered =/= []) andalso (AfterSeq + 1 < OldestSeq),
    CallerCtx = maps:get(caller_ctx, Opts, undefined),
    RepoFilter = normalize_repo_opt(maps:get(repo, Opts, undefined)),
    Limit = min(max(maps:get(limit, Opts, ?MAX_RECENT_EVENTS), 1), ?MAX_RECENT_EVENTS),
    Events0 = lists:filtermap(
        fun({Seq, Ev, Payload, _Ts}) when Seq > AfterSeq ->
            case authorize_event(Ev, Payload, CallerCtx, RepoFilter) of
                {true, FilteredPayload} ->
                    {true, FilteredPayload#{
                        <<"event">> => atom_to_binary(Ev, utf8),
                        <<"event_seq">> => Seq
                    }};
                false ->
                    false
            end;
           (_) ->
            false
        end,
        Ordered
    ),
    Events = lists:sublist(Events0, Limit),
    {reply, {ok, Events, HeadSeq, ResyncReq}, State};
handle_call(recent_events, _From, #state{recent = Recent} = State) ->
    {reply, [{Ev, Payload, Ts} || {_Seq, Ev, Payload, Ts} <- lists:reverse(Recent)], State};
handle_call(clear_events, _From, State) ->
    {reply, ok, State#state{recent = [], next_seq = 1}};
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

handle_cast({emit, Event, Payload}, State) ->
    {noreply, do_emit(Event, Payload, State)};
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', MonRef, process, _Pid, _Reason}, #state{subs = Subs0} = State) ->
    Subs1 = maps:filter(
        fun(_K, #sub{mon_ref = M}) -> M =/= MonRef end,
        Subs0
    ),
    {noreply, State#state{subs = Subs1}};
handle_info({auth_invalidation, Kind, Info}, #state{subs = Subs} = State) ->
    lists:foreach(
        fun
            ({_, #sub{target = {pid, Pid}, caller_ctx = Ctx}}) when Ctx =/= undefined ->
                Pid ! {wot_auth_invalidated, Kind, Info};
            (_) ->
                ok
        end,
        maps:to_list(Subs)
    ),
    {noreply, State};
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
    dispatch_via_wot_place(ActionCbor, InputRoot, TimeoutS).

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
    whereis(wot_auth) =:= undefined;
verify_paired_sign_machine(MachineId) ->
    case whereis(wot_auth) of
        undefined ->
            true;
        _ ->
            case call_optional(wot_auth, machine_has_capability, [MachineId, sign_results]) of
                {handled, Bool} when is_boolean(Bool) -> Bool;
                _ -> false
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

do_emit(Event, Payload0, #state{subs = Subs, recent = Recent0, next_seq = Seq} = State) ->
    NowNs = erlang:system_time(nanosecond),
    Payload = Payload0#{<<"event_seq">> => Seq},
    lists:foreach(
        fun({_, Sub}) ->
            case filter_matches(Sub#sub.filter, Event) of
                true ->
                    case authorize_event(Event, Payload, Sub#sub.caller_ctx, Sub#sub.repo) of
                        {true, OutPayload} ->
                            deliver_event(Sub#sub.target, Event, OutPayload);
                        false ->
                            ok
                    end;
                false -> ok
            end
        end,
        maps:to_list(Subs)
    ),
    emit_telemetry(Event, Payload),
    Recent1 = lists:sublist([{Seq, Event, Payload, NowNs} | Recent0], ?MAX_RECENT_EVENTS),
    State#state{recent = Recent1, next_seq = Seq + 1}.

ensure_pg_started() ->
    case whereis(pg) of
        undefined ->
            case pg:start(pg) of
                {ok, _} -> ok;
                {error, {already_started, _}} -> ok;
                _ -> ok
            end;
        _ ->
            ok
    end.

normalize_repo_opt(undefined) -> undefined;
normalize_repo_opt(<<>>) -> undefined;
normalize_repo_opt(R) -> to_bin(R).

authorize_event(attachment_purged, Payload, undefined, _RepoFilter) ->
    {true, Payload};
authorize_event(attachment_purged, Payload, CallerCtx, RepoFilter) when is_map(CallerCtx) ->
    case authorize_repo_and_paths(Payload, CallerCtx, RepoFilter) of
        false ->
            false;
        {true, Pay1} ->
            case is_brain_owner_caller(CallerCtx) of
                true ->
                    {true, Pay1};
                false ->
                    {true, maps:without([<<"filename">>, filename, <<"blob_id">>, blob_id], Pay1)}
            end
    end;
authorize_event(purge_epoch_advanced, Payload, undefined, _RepoFilter) ->
    {true, Payload};
authorize_event(purge_epoch_advanced, Payload, CallerCtx, _RepoFilter) when is_map(CallerCtx) ->
    case is_brain_owner_caller(CallerCtx) of
        true ->
            {true, Payload};
        false ->
            {true, maps:without([<<"blob_id">>, blob_id, <<"repo">>, repo], Payload)}
    end;
authorize_event(_Event, Payload, undefined, undefined) ->
    {true, Payload};
authorize_event(_Event, Payload, undefined, RepoFilter) ->
    case maps:get(<<"repo">>, Payload, maps:get(repo, Payload, undefined)) of
        undefined -> false;
        R -> case to_bin(R) =:= RepoFilter of true -> {true, Payload}; false -> false end
    end;
authorize_event(_Event, Payload, CallerCtx, RepoFilter) when is_map(CallerCtx) ->
    authorize_repo_and_paths(Payload, CallerCtx, RepoFilter).

authorize_repo_and_paths(Payload, CallerCtx, RepoFilter) ->
    RepoVal = maps:get(<<"repo">>, Payload, maps:get(repo, Payload, undefined)),
    RepoMatches = case {RepoFilter, RepoVal} of
        {_, undefined} -> false;
        {_, <<>>} -> false;
        {undefined, _} -> true;
        {RF, R} -> to_bin(R) =:= RF
    end,
    case RepoMatches of
        false ->
            false;
        true ->
            RepoBin = to_bin(RepoVal),
            Uid = maps:get(user_id, CallerCtx, undefined),
            case caller_can_access_repo(CallerCtx, RepoBin, Uid) of
                false ->
                    false;
                true ->
                    PathsVal = maps:get(
                        <<"affected_paths">>,
                        Payload,
                        maps:get(affected_paths, Payload, maps:get(<<"paths">>, Payload, maps:get(paths, Payload, undefined)))
                    ),
                    check_event_paths_acl(CallerCtx, RepoBin, Uid, PathsVal, Payload)
            end
    end.

check_event_paths_acl(CallerCtx, RepoBin, Uid, undefined, Payload) ->
    %% When paths are absent on a repo event and the repo has ACL rules, fail closed
    %% so metadata about unreadable subpaths cannot leak; otherwise verify root read.
    IsRestricted = case erlang:function_exported(wot_auth, is_repo_restricted, 1) of
        true -> wot_auth:is_repo_restricted(RepoBin);
        false -> true
    end,
    case IsRestricted of
        true ->
            false;
        false ->
            case safe_check_acl_read(CallerCtx, RepoBin, Uid, <<>>) of
                {ok, true} -> {true, Payload};
                _ -> false
            end
    end;
check_event_paths_acl(CallerCtx, RepoBin, Uid, [], Payload) ->
    case safe_check_acl_read(CallerCtx, RepoBin, Uid, <<>>) of
        {ok, true} -> {true, Payload};
        _ -> false
    end;
check_event_paths_acl(CallerCtx, RepoBin, Uid, Paths, Payload) when is_list(Paths) ->
    AllOk = lists:all(
        fun(P) ->
            PBin = to_bin(P),
            case safe_check_acl_read(CallerCtx, RepoBin, Uid, PBin) of
                {ok, true} -> true;
                _ -> false
            end
        end,
        Paths
    ),
    case AllOk of
        true -> {true, Payload};
        false -> false
    end;
check_event_paths_acl(_CallerCtx, _RepoBin, _Uid, _Other, _Payload) ->
    false.

caller_can_access_repo(_CallerCtx, _RepoBin, undefined) ->
    false;
caller_can_access_repo(CallerCtx, RepoBin, Uid) ->
    GrantOk = case wot_grant:check_call(maps:get(grant, CallerCtx, wot_grant:full_user_grant()), RepoBin, <<"read">>, []) of
        ok -> true;
        _ -> false
    end,
    AclOk = case erlang:function_exported(wot_auth, has_repo_access, 2) of
        true -> wot_auth:has_repo_access(RepoBin, Uid);
        false ->
            case erlang:function_exported(wot_auth, check_acl_read, 3) of
                true -> wot_auth:check_acl_read(RepoBin, Uid, <<>>);
                false -> false
            end
    end,
    GrantOk andalso AclOk.

safe_check_acl_read(_CallerCtx, _RepoBin, undefined, _PathBin) ->
    {ok, false};
safe_check_acl_read(CallerCtx, RepoBin, Uid, PathBin) ->
    GrantOk = case PathBin of
        <<>> ->
            case wot_grant:check_call(maps:get(grant, CallerCtx, wot_grant:full_user_grant()), RepoBin, <<"read">>, []) of
                ok -> true;
                _ -> false
            end;
        _ ->
            case wot_grant:check_call(maps:get(grant, CallerCtx, wot_grant:full_user_grant()), RepoBin, <<"read">>, [PathBin]) of
                ok -> true;
                _ -> false
            end
    end,
    case GrantOk of
        false ->
            {ok, false};
        true ->
            case erlang:function_exported(wot_auth, check_acl_read, 3) of
                true -> {ok, wot_auth:check_acl_read(RepoBin, Uid, PathBin)};
                false -> {ok, false}
            end
    end.

is_brain_owner_caller(#{brain_owner := true}) -> true;
is_brain_owner_caller(#{<<"brain_owner">> := true}) -> true;
is_brain_owner_caller(#{user_id := Uid}) ->
    case erlang:function_exported(wot_auth, get_user, 1) of
        true ->
            case wot_auth:get_user(Uid) of
                {ok, #{<<"brain_owner">> := true}} -> true;
                _ -> false
            end;
        false ->
            false
    end;
is_brain_owner_caller(_) -> false.

deliver_event({pid, Pid}, Event, Payload) ->
    Pid ! {wot_event, Event, Payload},
    ok;
deliver_event({fun_cb, Fun}, Event, Payload) ->
    _ = spawn(fun() ->
        try
            _ = Fun(Event, Payload),
            ok
        catch
            _:_ -> ok
        end
    end),
    ok.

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
normalize_event(Atom) when is_atom(Atom) ->
    case lists:member(Atom, supported_events()) of
        true -> {ok, Atom};
        false -> {error, {unknown_event, Atom}}
    end;
normalize_event(Bin) when is_binary(Bin) ->
    try binary_to_existing_atom(Bin, utf8) of
        Atom ->
            case lists:member(Atom, supported_events()) of
                true -> {ok, Atom};
                false -> {error, {unknown_event, Bin}}
            end
    catch
        error:badarg -> {error, {unknown_event, Bin}}
    end;
normalize_event(Str) when is_list(Str) ->
    normalize_event(unicode:characters_to_binary(Str));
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
            [wot, event],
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
