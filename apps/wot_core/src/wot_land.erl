%%%-------------------------------------------------------------------
%%% @doc Landing service (`wot_land`): Mode A speculative train with parallel
%%% batches and recursive cumulative bisection, Mode B post-submit testing with
%%% flaky quarantine and `@brain` auto-revert, `land_intent` crash recovery,
%%% `release/*` cherry-picks, and `allow_direct_push` forward merges.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_land).
-behaviour(gen_server).

-export([
    start_link/0,
    start_link/1,
    submit/5,
    status/2,
    status/3,
    set_mode/2,
    get_mode/1,
    flaky_clear/2,
    flaky_clear/3,
    is_flaky_quarantined/2,
    release_cherry_pick/4,
    notify_direct_push/3,
    notify_direct_push/4,
    set_push_policy/3,
    get_push_policy/1,
    check_direct_land_policy/3,
    recover_intents/0,
    sync_wait/1
]).

-export([
    init/1,
    handle_continue/2,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(ACTIVE_INTENTS_KEY, <<0:8, 0:16, "__active_intents__">>).
-define(NEXT_BATCH_ID_KEY, <<0:8, 0:16, "__next_batch_id__">>).
-define(ZERO32, <<0:256>>).

-record(sub_item, {
    change_id :: binary(),
    expected_rev :: binary(),
    stack = false :: boolean(),
    parent_cid :: binary() | undefined,
    caller :: term(),
    tree_id :: binary() | undefined,
    submitted_ns :: integer(),
    batch_id :: pos_integer() | undefined
}).

-record(batch_job, {
    batch_id :: pos_integer(),
    source_batch_ids = [] :: [pos_integer()],
    repo :: binary(),
    items :: [#sub_item{}],
    spec_base_rev :: binary(),
    spec_end_rev :: binary() | undefined,
    worker_pid :: pid() | undefined,
    mon_ref :: reference() | undefined,
    done = false :: boolean(),
    result :: term()
}).

-record(repo_state, {
    mode = train :: train | post_submit,
    push_policy = protected_main :: protected_main | allow_direct_push,
    queue = [] :: [#sub_item{}],
    collect_timer :: reference() | undefined,
    in_flight = [] :: [#batch_job{}],
    last_green_main = 0 :: non_neg_integer(),
    consecutive_red_batches = 0 :: non_neg_integer(),
    flaky_checks = #{} :: #{binary() => map()},
    exports_paused = false :: boolean(),
    quarantine_alert :: map() | undefined,
    recent_outcomes = #{} :: #{binary() => map()}
}).

-record(state, {
    engine_port :: atom() | pid(),
    next_batch_id = 1 :: pos_integer(),
    repos = #{} :: #{binary() => #repo_state{}},
    opts = #{} :: map()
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

-spec submit(binary() | string(), binary() | string(), binary() | string(), boolean() | map(), term()) ->
    {ok, map()} | {error, term()}.
submit(Repo, ChangeId, ExpectedRev, Stack, Caller) when is_boolean(Stack); is_map(Stack) ->
    RepoBin = wot_ref:to_bin(Repo),
    CidBin = wot_ref:to_bin(ChangeId),
    ExpRevStr = wot_ref:format_blake3(wot_ref:parse_blake3(ExpectedRev)),
    try
        gen_server:call(?MODULE, {submit, RepoBin, CidBin, ExpRevStr, Stack, Caller}, 30000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec status(binary() | string(), binary() | string()) -> {ok, map()} | {error, term()}.
status(Repo, ChangeId) ->
    status(Repo, ChangeId, undefined).

-spec status(binary() | string(), binary() | string(), term()) -> {ok, map()} | {error, term()}.
status(Repo, ChangeId, Caller) ->
    RepoBin = wot_ref:to_bin(Repo),
    CidBin = wot_ref:to_bin(ChangeId),
    try
        gen_server:call(?MODULE, {status, RepoBin, CidBin, Caller}, 15000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec set_mode(binary() | string(), train | post_submit | binary() | string()) ->
    ok | {error, term()}.
set_mode(Repo, Mode) ->
    RepoBin = wot_ref:to_bin(Repo),
    NormMode = normalize_mode(Mode),
    try
        gen_server:call(?MODULE, {set_mode, RepoBin, NormMode}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec get_mode(binary() | string()) -> train | post_submit.
get_mode(Repo) ->
    RepoBin = wot_ref:to_bin(Repo),
    try
        gen_server:call(?MODULE, {get_mode, RepoBin}, 5000)
    catch
        exit:_ -> train
    end.

-spec flaky_clear(binary() | string(), binary() | string()) -> {ok, map()} | {error, term()}.
flaky_clear(Repo, CheckName) ->
    flaky_clear(Repo, CheckName, undefined).

-spec flaky_clear(binary() | string(), binary() | string(), term()) -> {ok, map()} | {error, term()}.
flaky_clear(Repo, CheckName, Caller) ->
    RepoBin = wot_ref:to_bin(Repo),
    CheckBin = wot_ref:to_bin(CheckName),
    case Caller of
        undefined ->
            do_flaky_clear(RepoBin, CheckBin);
        _ ->
            case wot_auth:is_user_own_session(Caller) of
                false -> {error, user_session_required};
                true -> do_flaky_clear(RepoBin, CheckBin)
            end
    end.

do_flaky_clear(RepoBin, CheckBin) ->
    try
        gen_server:call(?MODULE, {flaky_clear, RepoBin, CheckBin}, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec is_flaky_quarantined(binary() | string(), binary() | string()) -> boolean().
is_flaky_quarantined(Repo, CheckName) ->
    RepoBin = wot_ref:to_bin(Repo),
    CheckBin = wot_ref:to_bin(CheckName),
    try
        gen_server:call(?MODULE, {is_flaky_quarantined, RepoBin, CheckBin}, 5000)
    catch
        exit:_ -> false
    end.

-spec set_push_policy(
    binary() | string(),
    protected_main | allow_direct_push | boolean() | binary(),
    term()
) -> {ok, map()} | {error, term()}.
set_push_policy(Repo, Policy, Caller) ->
    RepoBin = wot_ref:to_bin(Repo),
    case wot_auth:is_user_own_session(Caller) of
        false ->
            {error, user_session_required};
        true ->
            case wot_auth:is_root_owner(RepoBin, Caller) of
                false ->
                    {error, acl_denied};
                true ->
                    Norm = case Policy of
                        true -> allow_direct_push;
                        false -> protected_main;
                        _ ->
                            case wot_ref:to_bin(Policy) of
                                <<"allow_direct_push">> -> allow_direct_push;
                                <<"true">> -> allow_direct_push;
                                <<"protected_main">> -> protected_main;
                                _ -> protected_main
                            end
                    end,
                    gen_server:call(?MODULE, {set_push_policy, RepoBin, Norm}, 5000)
            end
    end.

-spec get_push_policy(binary() | string()) -> protected_main | allow_direct_push.
get_push_policy(Repo) ->
    RepoBin = wot_ref:to_bin(Repo),
    try
        gen_server:call(?MODULE, {get_push_policy, RepoBin}, 5000)
    catch
        exit:_ -> protected_main
    end.

%% @doc Enforce `push_policy` (`protected_main` vs `allow_direct_push`), active
%% train queue ordering, and ratified check gates when callers invoke direct `land`.
-spec check_direct_land_policy(binary() | string(), [map()], term()) ->
    ok | {error, term()}.
check_direct_land_policy(Repo, ChecksOnRev, Caller) when is_list(ChecksOnRev) ->
    RepoBin = wot_ref:to_bin(Repo),
    try
        gen_server:call(?MODULE, {check_direct_land_policy, RepoBin, ChecksOnRev, Caller}, 15000)
    catch
        exit:_ -> ok
    end.

-spec release_cherry_pick(binary() | string(), binary() | string(), integer(), term()) ->
    {ok, map()} | {error, term()}.
release_cherry_pick(Repo, ReleaseName, MainSeq, Caller)
  when is_integer(MainSeq), MainSeq > 0 ->
    RepoBin = wot_ref:to_bin(Repo),
    RelBin = wot_ref:to_bin(ReleaseName),
    case wot_auth:is_user_own_session(Caller) of
        false ->
            {error, user_session_required};
        true ->
            Port = application:get_env(wot_core, engine_port, wot_engine_port),
            Req = #{
                <<"op">> => <<"api_call">>,
                <<"method">> => <<"release_cherry_pick">>,
                <<"caller_principal">> => wot_auth:caller_to_principal(Caller),
                <<"args">> => #{
                    <<"repo">> => RepoBin,
                    <<"release_name">> => RelBin,
                    <<"main_seq">> => MainSeq
                }
            },
            case wot_port:call(Port, Req, <<>>, 30000) of
                {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
                    wot_ref:refresh(RepoBin, <<"release/", RelBin/binary>>),
                    {ok, Data};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, map_err(Err)};
                Err ->
                    Err
            end
    end;
release_cherry_pick(_Repo, _ReleaseName, _MainSeq, _Caller) ->
    {error, {path_invalid, <<"main_seq must be a positive integer">>}}.

-spec notify_direct_push(binary() | string(), binary() | string() | map(), [binary() | string()]) ->
    {ok, map()} | {error, term()}.
notify_direct_push(Repo, HostTip, OverTakenChanges) ->
    notify_direct_push(Repo, HostTip, OverTakenChanges, #{}).

-spec notify_direct_push(binary() | string(), binary() | string() | map(), [binary() | string()], map()) ->
    {ok, map()} | {error, term()}.
notify_direct_push(Repo, HostTip, OverTakenChanges, Opts) when is_list(OverTakenChanges), is_map(Opts) ->
    RepoBin = wot_ref:to_bin(Repo),
    try
        gen_server:call(?MODULE, {notify_direct_push, RepoBin, HostTip, OverTakenChanges, Opts}, 30000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec recover_intents() -> ok.
recover_intents() ->
    try
        gen_server:call(?MODULE, recover_intents, 15000)
    catch
        exit:_ -> ok
    end.

-spec sync_wait(binary() | string()) -> ok.
sync_wait(Repo) ->
    RepoBin = wot_ref:to_bin(Repo),
    sync_wait_loop(RepoBin, 50).

sync_wait_loop(RepoBin, Attempts) when Attempts > 0 ->
    case gen_server:call(?MODULE, {is_idle, RepoBin}, 5000) of
        true -> ok;
        false ->
            timer:sleep(20),
            sync_wait_loop(RepoBin, Attempts - 1)
    end;
sync_wait_loop(_RepoBin, 0) ->
    ok.

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    EnginePort = maps:get(engine_port, Opts,
        application:get_env(wot_core, engine_port, wot_engine_port)),
    State = #state{
        engine_port = EnginePort,
        opts = Opts
    },
    {ok, State, {continue, recover_intents}}.

handle_continue(recover_intents, State) ->
    State1 = do_recover_intents(State),
    {noreply, State1}.

handle_call({submit, RepoBin, CidBin, ExpRevStr, Stack, Caller}, _From, State) ->
    case lock_change_for_landing(State#state.engine_port, RepoBin, CidBin, ExpRevStr, Stack, Caller, State#state.opts) of
        {ok, ItemsToQueue0} ->
            BatchId = State#state.next_batch_id,
            ItemsToQueue = [I#sub_item{batch_id = BatchId} || I <- ItemsToQueue0],
            ok = write_land_intent(State#state.engine_port, RepoBin, BatchId, 0, ItemsToQueue),
            NextId = BatchId + 1,
            ok = persist_next_batch_id(State#state.engine_port, NextId),
            RS0 = get_repo_state(RepoBin, State),
            Queue1 = RS0#repo_state.queue ++ ItemsToQueue,
            RS1 = RS0#repo_state{queue = Queue1},
            State1 = put_repo_state(RepoBin, RS1, State#state{next_batch_id = NextId}),
            State2 = maybe_dispatch_repo(RepoBin, State1),
            RS2 = get_repo_state(RepoBin, State2),
            SubmitReply = build_submit_reply(
                State2#state.engine_port,
                RepoBin,
                CidBin,
                ExpRevStr,
                RS1#repo_state.mode,
                ItemsToQueue,
                RS2#repo_state.recent_outcomes
            ),
            {reply, {ok, SubmitReply}, State2};
        {error, _} = Err ->
            {reply, Err, State}
    end;
handle_call({status, RepoBin, CidBin, Caller}, _From, State) ->
    RS = get_repo_state(RepoBin, State),
    LocalOutcome = maps:get(CidBin, RS#repo_state.recent_outcomes, undefined),
    EngineStatus = fetch_engine_change_status(State#state.engine_port, RepoBin, CidBin, Caller),
    Reply = case {EngineStatus, LocalOutcome} of
        {{ok, Map}, undefined} ->
            {ok, Map#{<<"landing_mode">> => atom_to_binary(RS#repo_state.mode, utf8)}};
        {{ok, Map}, Out} ->
            {ok, maps:merge(Map, Out#{<<"landing_mode">> => atom_to_binary(RS#repo_state.mode, utf8)})};
        {{error, acl_denied} = Err, _} ->
            Err;
        {{error, grant_denied} = Err, _} ->
            Err;
        {{error, unauthenticated} = Err, _} ->
            Err;
        {{error, _}, Out} when Out =/= undefined ->
            {ok, Out#{<<"landing_mode">> => atom_to_binary(RS#repo_state.mode, utf8)}};
        {Err, undefined} ->
            Err
    end,
    {reply, Reply, State};
handle_call({set_mode, RepoBin, Mode}, _From, State) ->
    RS0 = get_repo_state(RepoBin, State),
    RS1 = RS0#repo_state{mode = Mode, consecutive_red_batches = 0},
    State1 = put_repo_state(RepoBin, RS1, State),
    State2 = maybe_dispatch_repo(RepoBin, State1),
    {reply, ok, State2};
handle_call({get_mode, RepoBin}, _From, State) ->
    RS = get_repo_state(RepoBin, State),
    {reply, RS#repo_state.mode, State};
handle_call({flaky_clear, RepoBin, CheckBin}, _From, State) ->
    RS0 = get_repo_state(RepoBin, State),
    Flaky1 = maps:remove(CheckBin, RS0#repo_state.flaky_checks),
    _ = clear_flaky_kv(State#state.engine_port, RepoBin, CheckBin),
    RS1 = RS0#repo_state{flaky_checks = Flaky1},
    Reply = {ok, #{
        <<"repo">> => RepoBin,
        <<"check_name">> => CheckBin,
        <<"cleared">> => true
    }},
    {reply, Reply, put_repo_state(RepoBin, RS1, State)};
handle_call({is_flaky_quarantined, RepoBin, CheckBin}, _From, State) ->
    RS = get_repo_state(RepoBin, State),
    Quarantined = case maps:get(CheckBin, RS#repo_state.flaky_checks, undefined) of
        #{quarantined := true} -> true;
        _ -> check_flaky_kv_quarantined(State#state.engine_port, RepoBin, CheckBin)
    end,
    {reply, Quarantined, State};
handle_call({set_push_policy, RepoBin, Policy}, _From, State) ->
    RS0 = get_repo_state(RepoBin, State),
    RS1 = RS0#repo_state{push_policy = Policy},
    Reply = {ok, #{
        <<"repo">> => RepoBin,
        <<"allow_direct_push">> => (Policy =:= allow_direct_push),
        <<"push_policy">> => atom_to_binary(Policy, utf8)
    }},
    {reply, Reply, put_repo_state(RepoBin, RS1, State)};
handle_call({get_push_policy, RepoBin}, _From, State) ->
    RS = get_repo_state(RepoBin, State),
    {reply, RS#repo_state.push_policy, State};
handle_call({check_direct_land_policy, RepoBin, ChecksOnRev, Caller}, _From, State) ->
    RS = get_repo_state(RepoBin, State),
    Reply = evaluate_direct_land_policy(RepoBin, RS, ChecksOnRev, Caller, State),
    {reply, Reply, State};
handle_call({notify_direct_push, RepoBin, HostTip, OverTakenChanges, Opts}, _From, State) ->
    RS0 = get_repo_state(RepoBin, State),
    {Reply, RS1} = handle_direct_push(RepoBin, HostTip, OverTakenChanges, Opts, RS0, State),
    {reply, Reply, put_repo_state(RepoBin, RS1, State)};
handle_call(recover_intents, _From, State) ->
    {reply, ok, do_recover_intents(State)};
handle_call({is_idle, RepoBin}, _From, State) ->
    RS = get_repo_state(RepoBin, State),
    Idle = (RS#repo_state.queue =:= []) andalso (RS#repo_state.in_flight =:= []),
    {reply, Idle, State};
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({collect_timeout, RepoBin}, State) ->
    RS0 = get_repo_state(RepoBin, State),
    RS1 = RS0#repo_state{collect_timer = undefined},
    State1 = put_repo_state(RepoBin, RS1, State),
    State2 = dispatch_batch_now(RepoBin, State1),
    {noreply, State2};
handle_info({batch_worker_done, RepoBin, BatchId, WorkerResult}, State) ->
    State1 = on_batch_worker_done(RepoBin, BatchId, WorkerResult, State),
    {noreply, State1};
handle_info({mode_b_check_done, RepoBin, FromSeq, ToSeq, CheckResult}, State) ->
    State1 = on_mode_b_check_done(RepoBin, FromSeq, ToSeq, CheckResult, State),
    {noreply, State1};
handle_info({'DOWN', MonRef, process, Pid, Reason}, State) ->
    State1 = handle_worker_down(MonRef, Pid, Reason, State),
    {noreply, State1};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    maps:foreach(
        fun(_Repo, RS) ->
            cancel_timer_safe(RS#repo_state.collect_timer),
            lists:foreach(
                fun(#batch_job{worker_pid = Pid}) when is_pid(Pid) ->
                    exit(Pid, shutdown);
                   (_) -> ok
                end,
                RS#repo_state.in_flight
            )
        end,
        State#state.repos
    ),
    ok.

%%--------------------------------------------------------------------
%% Submission & Locking
%%--------------------------------------------------------------------

lock_change_for_landing(EnginePort, RepoBin, CidBin, ExpRevStr, Stack, Caller, Opts) ->
    {StackBool, ExplicitParent} = case Stack of
        true -> {true, undefined};
        false -> {false, undefined};
        #{stack := SBool} = SMap ->
            PCid = maps:get(parent_change_id, SMap, maps:get(<<"parent_change_id">>, SMap, undefined)),
            {SBool =:= true, case PCid of undefined -> undefined; P -> wot_ref:to_bin(P) end};
        _ -> {false, undefined}
    end,
    case maps:get(submit_hook, Opts, undefined) of
        Fun when is_function(Fun, 5) ->
            case Fun(RepoBin, CidBin, ExpRevStr, Stack, Caller) of
                ok ->
                    {ok, [#sub_item{
                        change_id = CidBin,
                        expected_rev = ExpRevStr,
                        stack = StackBool,
                        parent_cid = ExplicitParent,
                        caller = Caller,
                        submitted_ns = erlang:system_time(nanosecond)
                    }]};
                {ok, RawItems} when is_list(RawItems) ->
                    {ok, [coerce_sub_item(Item, CidBin, ExpRevStr, StackBool, ExplicitParent, Caller) || Item <- RawItems]};
                Other ->
                    Other
            end;
        undefined ->
            Req = #{
                <<"op">> => <<"api_call">>,
                <<"method">> => <<"submit">>,
                <<"caller_principal">> => wot_auth:caller_to_principal(Caller),
                <<"args">> => #{
                    <<"repo">> => RepoBin,
                    <<"change_id">> => CidBin,
                    <<"expected_revision_id">> => ExpRevStr,
                    <<"stack">> => StackBool
                }
            },
            case wot_port:call(EnginePort, Req, <<>>, 15000) of
                {ok, #{<<"ok">> := true}, _, _} ->
                    Items = case StackBool of
                        true when ExplicitParent =:= undefined ->
                            collect_stack_items(EnginePort, RepoBin, CidBin, ExpRevStr, Caller);
                        _ ->
                            [#sub_item{
                                change_id = CidBin,
                                expected_rev = ExpRevStr,
                                stack = StackBool,
                                parent_cid = ExplicitParent,
                                caller = Caller,
                                submitted_ns = erlang:system_time(nanosecond)
                            }]
                    end,
                    {ok, Items};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, map_err(Err)};
                Err ->
                    Err
            end
    end.

collect_stack_items(EnginePort, RepoBin, CidBin, ExpRevStr, Caller) ->
    %% Discover unlanded ancestor changes via `show` if parent belongs to an open change.
    Chain = walk_stack_chain(EnginePort, RepoBin, CidBin, ExpRevStr, Caller, []),
    link_stack_parents(Chain, undefined).

walk_stack_chain(EnginePort, RepoBin, CidBin, RevStr, Caller, Acc) ->
    Item = #sub_item{
        change_id = CidBin,
        expected_rev = RevStr,
        stack = true,
        caller = Caller,
        submitted_ns = erlang:system_time(nanosecond)
    },
    case show_rev(EnginePort, RepoBin, RevStr, Caller) of
        {ok, #{<<"parents">> := [ParentRev | _]}} ->
            case show_rev(EnginePort, RepoBin, ParentRev, Caller) of
                {ok, #{<<"change_id">> := ParentCid}} when ParentCid =/= CidBin ->
                    case is_change_open_or_landing(EnginePort, RepoBin, ParentCid, Caller) of
                        true ->
                            %% Avoid cycles
                            case lists:keymember(ParentCid, #sub_item.change_id, [Item | Acc]) of
                                true -> [Item | Acc];
                                false ->
                                    %% Lock parent as landing if still open
                                    _ = try_lock_parent(EnginePort, RepoBin, ParentCid, ParentRev, Caller),
                                    walk_stack_chain(EnginePort, RepoBin, ParentCid, ParentRev, Caller, [Item | Acc])
                            end;
                        false ->
                            [Item | Acc]
                    end;
                _ ->
                    [Item | Acc]
            end;
        _ ->
            [Item | Acc]
    end.

link_stack_parents([], _PrevCid) ->
    [];
link_stack_parents([Item | Rest], PrevCid) ->
    [Item#sub_item{parent_cid = PrevCid} | link_stack_parents(Rest, Item#sub_item.change_id)].

try_lock_parent(EnginePort, RepoBin, ParentCid, ParentRev, Caller) ->
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"submit">>,
        <<"caller_principal">> => wot_change:caller_to_principal(Caller),
        <<"args">> => #{
            <<"repo">> => RepoBin,
            <<"change_id">> => ParentCid,
            <<"expected_revision_id">> => ParentRev,
            <<"stack">> => false
        }
    },
    _ = wot_port:call(EnginePort, Req, <<>>, 10000),
    ok.

show_rev(EnginePort, RepoBin, RevStr, Caller) ->
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"show">>,
        <<"caller_principal">> => wot_change:caller_to_principal(Caller),
        <<"args">> => #{<<"repo">> => RepoBin, <<"rev">> => RevStr}
    },
    case wot_port:call(EnginePort, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} -> {ok, Data};
        _ -> error
    end.

is_change_open_or_landing(EnginePort, RepoBin, CidBin, Caller) ->
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"status">>,
        <<"caller_principal">> => wot_change:caller_to_principal(Caller),
        <<"args">> => #{<<"repo">> => RepoBin, <<"change_id">> => CidBin}
    },
    case wot_port:call(EnginePort, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"status">> := St}}, _, _} ->
            (St =:= <<"open">>) orelse (St =:= <<"landing">>) orelse (St =:= <<"waiting_on_parent">>);
        _ ->
            false
    end.

%%--------------------------------------------------------------------
%% Mode A Train Collection, Speculative Batches & Recursive Bisection
%%--------------------------------------------------------------------

maybe_dispatch_repo(RepoBin, State) ->
    RS = get_repo_state(RepoBin, State),
    MaxBatchSize = get_cfg(max_batch_size, 16, State),
    CollectMs = get_cfg(train_collect_ms, 500, State),
    case {RS#repo_state.mode, RS#repo_state.queue} of
        {_, []} ->
            State;
        {post_submit, _} ->
            dispatch_mode_b_now(RepoBin, State);
        {train, Q} when length(Q) >= MaxBatchSize ->
            cancel_timer_safe(RS#repo_state.collect_timer),
            RS1 = RS#repo_state{collect_timer = undefined},
            dispatch_batch_now(RepoBin, put_repo_state(RepoBin, RS1, State));
        {train, _Q} ->
            case RS#repo_state.collect_timer of
                undefined ->
                    TRef = erlang:send_after(CollectMs, self(), {collect_timeout, RepoBin}),
                    put_repo_state(RepoBin, RS#repo_state{collect_timer = TRef}, State);
                _Existing ->
                    State
            end
    end.

dispatch_batch_now(RepoBin, State) ->
    RS = get_repo_state(RepoBin, State),
    case RS#repo_state.mode of
        post_submit ->
            dispatch_mode_b_now(RepoBin, State);
        train ->
            MaxParallel = get_cfg(max_parallel_batches, 4, State),
            MaxBatch = get_cfg(max_batch_size, 16, State),
            case {RS#repo_state.queue, length(RS#repo_state.in_flight) < MaxParallel} of
                {[], _} ->
                    State;
                {_, false} ->
                    State;
                {Q, true} ->
                    {BatchItems, RestQ} = take_up_to(MaxBatch, Q),
                    {BatchId, ExtraSourceIds, StateAllocated} = resolve_batch_id(BatchItems, State),
                    SpecBase = speculative_base_rev(RepoBin, RS, StateAllocated),
                    Job = spawn_batch_worker(BatchId, ExtraSourceIds, RepoBin, BatchItems, SpecBase, StateAllocated),
                    RS1 = RS#repo_state{
                        queue = RestQ,
                        in_flight = RS#repo_state.in_flight ++ [Job]
                    },
                    State1 = put_repo_state(RepoBin, RS1, StateAllocated),
                    %% If more items remain and parallel slots remain, dispatch immediately!
                    case {RestQ, length(RS1#repo_state.in_flight) < MaxParallel} of
                        {[_ | _], true} -> dispatch_batch_now(RepoBin, State1);
                        {[_ | _], false} -> maybe_dispatch_repo(RepoBin, State1);
                        {[], _} -> State1
                    end
            end
    end.

resolve_batch_id(Items, State) ->
    RawIds = lists:usort([B || #sub_item{batch_id = B} <- Items, is_integer(B)]),
    case RawIds of
        [FirstId | RestIds] ->
            {FirstId, RestIds, State};
        [] ->
            Bid = State#state.next_batch_id,
            NextId = Bid + 1,
            ok = persist_next_batch_id(State#state.engine_port, NextId),
            {Bid, [], State#state{next_batch_id = NextId}}
    end.

spawn_batch_worker(BatchId, SourceBatchIds, RepoBin, Items, SpecBase, State) ->
    Self = self(),
    EnginePort = State#state.engine_port,
    Opts = State#state.opts,
    {Pid, MonRef} = spawn_monitor(fun() ->
        Result = run_mode_a_worker(EnginePort, RepoBin, BatchId, Items, SpecBase, Opts),
        Self ! {batch_worker_done, RepoBin, BatchId, Result}
    end),
    #batch_job{
        batch_id = BatchId,
        source_batch_ids = SourceBatchIds,
        repo = RepoBin,
        items = Items,
        spec_base_rev = SpecBase,
        spec_end_rev = predict_spec_end(Items, SpecBase),
        worker_pid = Pid,
        mon_ref = MonRef
    }.

predict_spec_end([], Base) -> Base;
predict_spec_end(Items, _Base) -> (lists:last(Items))#sub_item.expected_rev.

on_batch_worker_done(RepoBin, BatchId, Result, State) ->
    RS0 = get_repo_state(RepoBin, State),
    InFlight1 = lists:map(
        fun(#batch_job{batch_id = Bid, mon_ref = MRef} = J) when Bid =:= BatchId ->
                _ = demonitor_safe(MRef),
                SpecEnd = case Result of
                    {ok, [], _, BaseRev} -> BaseRev;
                    {ok, Survivors, _, EndRev} when Survivors =/= [] -> EndRev;
                    _ -> J#batch_job.spec_base_rev
                end,
                J#batch_job{done = true, result = Result, spec_end_rev = SpecEnd, worker_pid = undefined};
           (J) ->
                J
        end,
        RS0#repo_state.in_flight
    ),
    RS1 = RS0#repo_state{in_flight = InFlight1},
    State1 = put_repo_state(RepoBin, RS1, State),
    State2 = drain_completed_head_batches(RepoBin, State1),
    maybe_dispatch_repo(RepoBin, State2).

drain_completed_head_batches(RepoBin, State) ->
    RS = get_repo_state(RepoBin, State),
    case RS#repo_state.in_flight of
        [#batch_job{done = true, batch_id = Bid, result = Res} = Head | Rest] ->
            {State1, NeedRebuild} = commit_head_batch(RepoBin, Head, Res, Rest, State),
            case NeedRebuild of
                true ->
                    %% Rebuild ONLY batches after the failed batch on the new main@tip!
                    rebuild_later_batches(RepoBin, Rest, State1);
                false ->
                    RS1 = get_repo_state(RepoBin, State1),
                    RS2 = RS1#repo_state{in_flight = Rest},
                    State2 = put_repo_state(RepoBin, RS2, State1),
                    _ = Bid,
                    drain_completed_head_batches(RepoBin, State2)
            end;
        _ ->
            State
    end.

commit_head_batch(RepoBin, #batch_job{batch_id = BatchId, source_batch_ids = ExtraIds} = Head, {ok, Survivors, Dropped, EndRev}, LaterJobs, State) ->
    RS0 = get_repo_state(RepoBin, State),
    Outcomes1 = lists:foldl(
        fun({#sub_item{change_id = Cid, caller = Caller}, Reason}, Acc) ->
            _ = unlock_dropped_change(State#state.engine_port, RepoBin, Cid, Reason, Caller),
            emit_land_event(Reason, #{repo => RepoBin, change_id => Cid, reason => Reason}),
            Acc#{Cid => #{<<"status">> => <<"dropped">>, <<"reason">> => Reason}}
        end,
        RS0#repo_state.recent_outcomes,
        Dropped
    ),
    {Outcomes2, StateAfterCommit} = case Survivors of
        [] ->
            _ = write_land_intent(State#state.engine_port, RepoBin, BatchId, 2, []),
            finalize_coalesced_intents(State#state.engine_port, RepoBin, ExtraIds),
            {Outcomes1, State};
        _ ->
            _ = write_land_intent(State#state.engine_port, RepoBin, BatchId, 1, Survivors),
            finalize_coalesced_intents(State#state.engine_port, RepoBin, ExtraIds),
            LandItems = [
                #{
                    revision_id => maps:get(rev_id, S),
                    tree_id => maps:get(tree_id, S),
                    change_id => maps:get(change_id, S),
                    who => caller_who_str(maps:get(caller, S)),
                    landed_ns => erlang:system_time(nanosecond)
                }
                || S <- Survivors
            ],
            case wot_ref_writer:append_batch(RepoBin, LandItems) of
                {ok, #{from_seq := FromSeq, to_seq := ToSeq}} ->
                    _ = write_land_intent(State#state.engine_port, RepoBin, BatchId, 2, Survivors),
                    safe_derive_step(RepoBin, ToSeq),
                    OutAcc = lists:foldl(
                        fun({S, Seq}, Acc) ->
                            Cid = maps:get(change_id, S),
                            Rev = maps:get(rev_id, S),
                            AffectedPaths = revision_affected_paths(
                                State#state.engine_port, RepoBin, Rev, maps:get(caller, S, undefined)
                            ),
                            emit_land_event(change_landed, #{
                                repo => RepoBin,
                                change_id => Cid,
                                revision_id => Rev,
                                main_seq => Seq,
                                affected_paths => AffectedPaths
                            }),
                            auto_close_resolved_issues(State#state.engine_port, RepoBin, Cid, Seq),
                            Acc#{Cid => #{
                                <<"status">> => <<"landed">>,
                                <<"main_seq">> => Seq,
                                <<"rev_id">> => Rev
                            }}
                        end,
                        Outcomes1,
                        lists:zip(Survivors, lists:seq(FromSeq, ToSeq))
                    ),
                    {OutAcc, State};
                {error, _Err} ->
                    {Outcomes1, State}
            end
    end,
    RS1 = get_repo_state(RepoBin, StateAfterCommit),
    RS2 = RS1#repo_state{recent_outcomes = Outcomes2},
    State1 = put_repo_state(RepoBin, RS2, StateAfterCommit),
    NeedRebuild = (LaterJobs =/= []) andalso (Dropped =/= [] orelse
        (hd(LaterJobs))#batch_job.spec_base_rev =/= EndRev),
    _ = Head,
    {State1, NeedRebuild};
commit_head_batch(RepoBin, #batch_job{batch_id = BatchId, source_batch_ids = ExtraIds, items = Items}, {error, Reason}, LaterJobs, State) ->
    Dropped = [{I, Reason} || I <- Items],
    commit_head_batch(RepoBin, #batch_job{batch_id = BatchId, source_batch_ids = ExtraIds, repo = RepoBin, items = Items, spec_base_rev = ?ZERO32},
                      {ok, [], Dropped, ?ZERO32}, LaterJobs, State).

finalize_coalesced_intents(_EnginePort, _RepoBin, []) ->
    ok;
finalize_coalesced_intents(EnginePort, RepoBin, ExtraIds) ->
    lists:foreach(
        fun(ExtraBid) ->
            _ = write_land_intent(EnginePort, RepoBin, ExtraBid, 2, [])
        end,
        ExtraIds
    ),
    ok.

rebuild_later_batches(RepoBin, LaterJobs, State) ->
    %% Cancel only later speculative workers and rebuild them on the new main@tip!
    lists:foreach(
        fun(#batch_job{worker_pid = Pid, mon_ref = MRef}) ->
            _ = demonitor_safe(MRef),
            case is_pid(Pid) of
                true -> exit(Pid, kill);
                false -> ok
            end
        end,
        LaterJobs
    ),
    RS0 = get_repo_state(RepoBin, State),
    Requeued = lists:flatmap(fun(#batch_job{items = Is}) -> Is end, LaterJobs),
    RS1 = RS0#repo_state{
        in_flight = [],
        queue = Requeued ++ RS0#repo_state.queue
    },
    State1 = put_repo_state(RepoBin, RS1, State),
    dispatch_batch_now(RepoBin, State1).

handle_worker_down(MonRef, Pid, Reason, State) ->
    Found = maps:fold(
        fun(RepoBin, RS, Acc) ->
            case lists:keyfind(MonRef, #batch_job.mon_ref, RS#repo_state.in_flight) of
                #batch_job{batch_id = Bid, done = false, worker_pid = Pid} ->
                    {RepoBin, Bid};
                _ ->
                    Acc
            end
        end,
        undefined,
        State#state.repos
    ),
    case Found of
        undefined ->
            State;
        {RepoBin, BatchId} when Reason =/= normal ->
            on_batch_worker_done(RepoBin, BatchId, {error, {worker_crashed, Reason}}, State);
        _ ->
            State
    end.

%%--------------------------------------------------------------------
%% Worker: Speculative Move + Ratified Check + Cumulative Bisection
%%--------------------------------------------------------------------

run_mode_a_worker(EnginePort, RepoBin, _BatchId, Items, SpecBase, Opts) ->
    %% Step 1: Verify OWNERS & initial speculative move onto SpecBase
    {Ready, InitialDrops} = prepare_items(EnginePort, RepoBin, Items, SpecBase, [], [], Opts),
    case Ready of
        [] ->
            {ok, [], InitialDrops, SpecBase};
        _ ->
            %% Step 2: Load ratified checks ONLY from main@tip (§10, §11, §22.2)
            RatifiedChecks = fetch_ratified_checks(EnginePort, RepoBin, Opts),
            %% Step 3: Cumulative bisection on Ready items
            {Survivors, BisectDrops, _EndRev} = bisect_cumulative(
                EnginePort, RepoBin, Ready, SpecBase, RatifiedChecks, Opts
            ),
            %% Step 4: Re-move & re-verify survivors together (§22.2 item 2)
            case Survivors of
                [] ->
                    {ok, [], InitialDrops ++ BisectDrops, SpecBase};
                _ ->
                    {FinalSurv, FinalDrops, FinalTip} = verify_survivors_together(
                        EnginePort, RepoBin, Survivors, SpecBase, RatifiedChecks, Opts
                    ),
                    {ok, FinalSurv, InitialDrops ++ BisectDrops ++ FinalDrops, FinalTip}
            end
    end.

prepare_items(_EnginePort, _RepoBin, [], _Tip, ReadyAcc, DropAcc, _Opts) ->
    {lists:reverse(ReadyAcc), lists:reverse(DropAcc)};
prepare_items(EnginePort, RepoBin, [#sub_item{parent_cid = ParentCid} = Item | Rest],
              Tip, ReadyAcc, DropAcc, Opts) ->
    ParentFailed = (ParentCid =/= undefined) andalso
        lists:any(fun({#sub_item{change_id = DCid}, _}) -> DCid =:= ParentCid end, DropAcc),
    case ParentFailed of
        true ->
            prepare_items(EnginePort, RepoBin, Rest, Tip, ReadyAcc, [{Item, <<"parent_failed">>} | DropAcc], Opts);
        false ->
            case check_item_owners(EnginePort, RepoBin, Item, Opts) of
                ok ->
                    case move_item_onto(EnginePort, RepoBin, Item, Tip, Opts) of
                        {ok, MovedMap} ->
                            NextTip = maps:get(rev_id, MovedMap),
                            prepare_items(EnginePort, RepoBin, Rest, NextTip,
                                          [{Item, MovedMap} | ReadyAcc], DropAcc, Opts);
                        {error, Reason} ->
                            prepare_items(EnginePort, RepoBin, Rest, Tip,
                                          ReadyAcc, [{Item, Reason} | DropAcc], Opts)
                    end;
                {error, Reason} ->
                    prepare_items(EnginePort, RepoBin, Rest, Tip,
                                  ReadyAcc, [{Item, Reason} | DropAcc], Opts)
            end
    end.

bisect_cumulative(_EnginePort, _RepoBin, [], BaseTip, _Checks, _Opts) ->
    {[], [], BaseTip};
bisect_cumulative(EnginePort, RepoBin, [{Item, Moved}] = Single, BaseTip, Checks, Opts) ->
    case run_checks_on_items(EnginePort, RepoBin, Single, Checks, Opts) of
        ok ->
            {Single, [], maps:get(rev_id, Moved)};
        {fail, _CheckName} ->
            {[], [{Item, <<"check_failed">>}], BaseTip}
    end;
bisect_cumulative(EnginePort, RepoBin, ReadyList, BaseTip, Checks, Opts) ->
    case run_checks_on_items(EnginePort, RepoBin, ReadyList, Checks, Opts) of
        ok ->
            {_LastItem, LastMoved} = lists:last(ReadyList),
            {ReadyList, [], maps:get(rev_id, LastMoved)};
        {fail, _CheckName} ->
            Mid = length(ReadyList) div 2,
            {Left, Right} = lists:split(Mid, ReadyList),
            case run_checks_on_items(EnginePort, RepoBin, Left, Checks, Opts) of
                ok ->
                    %% [1..mid] passed; stack [mid+1..k] on LeftTip and bisect [mid+1..k]!
                    {_LItem, LMoved} = lists:last(Left),
                    LeftTip = maps:get(rev_id, LMoved),
                    {RightSurv, RightDrops, EndTip} = bisect_cumulative(
                        EnginePort, RepoBin, Right, LeftTip, Checks, Opts
                    ),
                    {Left ++ RightSurv, RightDrops, EndTip};
                {fail, _} ->
                    %% [1..mid] failed; bisect Left, drop parent_failed in Right, then check Right on surviving LeftTip!
                    {LeftSurv, LeftDrops, LeftTip} = bisect_cumulative(
                        EnginePort, RepoBin, Left, BaseTip, Checks, Opts
                    ),
                    {RightActive, ParentDrops} = filter_parent_failed(Right, LeftDrops),
                    %% Rebase RightActive onto LeftTip cleanly before testing RightActive
                    {RightReady, RebaseDrops} = prepare_items(
                        EnginePort, RepoBin, [I || {I, _} <- RightActive], LeftTip, [], lists:reverse(LeftDrops ++ ParentDrops), Opts
                    ),
                    NewRebaseDrops = lists:nthtail(length(LeftDrops) + length(ParentDrops), RebaseDrops),
                    {RightSurv, RightDrops, FinalTip} = bisect_cumulative(
                        EnginePort, RepoBin, RightReady, LeftTip, Checks, Opts
                    ),
                    {LeftSurv ++ RightSurv, LeftDrops ++ ParentDrops ++ NewRebaseDrops ++ RightDrops, FinalTip}
            end
    end.

filter_parent_failed(RightList, DroppedList) ->
    DroppedCids = [Item#sub_item.change_id || {Item, _} <- DroppedList],
    filter_parent_failed_loop(RightList, DroppedCids, [], []).

filter_parent_failed_loop([], _DroppedCids, ActiveAcc, ParentDropAcc) ->
    {lists:reverse(ActiveAcc), lists:reverse(ParentDropAcc)};
filter_parent_failed_loop([{Item, _Moved} = Pair | Rest], DroppedCids, ActiveAcc, ParentDropAcc) ->
    case Item#sub_item.parent_cid =/= undefined andalso
         lists:member(Item#sub_item.parent_cid, DroppedCids) of
        true ->
            Cids1 = [Item#sub_item.change_id | DroppedCids],
            filter_parent_failed_loop(Rest, Cids1, ActiveAcc, [{Item, <<"parent_failed">>} | ParentDropAcc]);
        false ->
            filter_parent_failed_loop(Rest, DroppedCids, [Pair | ActiveAcc], ParentDropAcc)
    end.

verify_survivors_together(EnginePort, RepoBin, Survivors, BaseTip, Checks, Opts) ->
    {Ready, RebaseDrops} = prepare_items(EnginePort, RepoBin, [I || {I, _} <- Survivors], BaseTip, [], [], Opts),
    case Ready of
        [] ->
            {[], RebaseDrops, BaseTip};
        _ ->
            case run_checks_on_items(EnginePort, RepoBin, Ready, Checks, Opts) of
                ok ->
                    {_LastI, LastM} = lists:last(Ready),
                    {[M || {_, M} <- Ready], RebaseDrops, maps:get(rev_id, LastM)};
                {fail, _} ->
                    {Surv2, BisDrops, Tip2} = bisect_cumulative(EnginePort, RepoBin, Ready, BaseTip, Checks, Opts),
                    {[M || {_, M} <- Surv2], RebaseDrops ++ BisDrops, Tip2}
            end
    end.

check_item_owners(EnginePort, RepoBin, #sub_item{change_id = Cid, expected_rev = RevStr, caller = Caller}, Opts) ->
    case maps:get(owners_checker, Opts, undefined) of
        Fun when is_function(Fun, 3) ->
            Fun(RepoBin, Cid, Caller);
        undefined ->
            case fetch_engine_change_status(EnginePort, RepoBin, Cid, Caller) of
                {ok, StatusMap} ->
                    Missing = maps:get(<<"missing_approvals">>, StatusMap, []),
                    case check_owners_with_submitter(EnginePort, RepoBin, RevStr, StatusMap, Missing, Caller) of
                        ok -> ok;
                        Err -> Err
                    end;
                {error, _} = Err ->
                    Err
            end
    end.

check_owners_with_submitter(EnginePort, RepoBin, RevStr, StatusMap, Missing, Caller) ->
    TipRev = maps:get(<<"rev_id">>, StatusMap, RevStr),
    Paths = case show_rev(EnginePort, RepoBin, TipRev, Caller) of
        {ok, #{<<"changed">> := ChangedList}} ->
            [maps:get(<<"path">>, C) || C <- ChangedList, is_map_key(<<"path">>, C)];
        _ ->
            [maps:get(<<"path">>, M) || M <- Missing, is_map_key(<<"path">>, M)]
    end,
    RevBy = case fetch_revision_object(EnginePort, TipRev) of
        {ok, #{5 := ByMap}} -> decode_by_chain_for_check(ByMap);
        _ ->
            case show_rev(EnginePort, RepoBin, TipRev, Caller) of
                {ok, #{<<"by">> := ByStr}} -> ByStr;
                _ -> undefined
            end
    end,
    Approvals = maps:get(<<"approvals">>, StatusMap, []),
    Checks = maps:get(<<"checks">>, StatusMap, []),
    DiffRev = #{
        <<"approvals">> => Approvals,
        <<"checks">> => Checks,
        <<"by">> => RevBy
    },
    case wot_auth:evaluate_change_owners(RepoBin, Paths, DiffRev, Caller) of
        {ok, #{<<"satisfied">> := true}} ->
            ok;
        {ok, #{<<"missing">> := Missing2}} when Missing2 =/= [] ->
            {error, {<<"owners_approval_missing">>, Missing2}};
        _ ->
            {error, {<<"owners_approval_missing">>, Missing}}
    end.

move_item_onto(EnginePort, RepoBin, #sub_item{change_id = Cid, expected_rev = RevStr, caller = Caller}, OntoRev, Opts) ->
    case maps:get(merge_runner, Opts, undefined) of
        Fun when is_function(Fun, 4) ->
            Fun(RepoBin, Cid, RevStr, OntoRev);
        undefined ->
            RevObjOpt = fetch_revision_object(EnginePort, RevStr),
            CurParent = case RevObjOpt of
                {ok, #{1 := [{bytes, P0} | _]}} -> wot_ref:format_blake3(P0);
                {ok, #{1 := []}} -> wot_ref:format_blake3(?ZERO32);
                _ ->
                    case show_rev(EnginePort, RepoBin, RevStr, Caller) of
                        {ok, #{<<"parents">> := [P0 | _]}} -> P0;
                        _ -> wot_ref:format_blake3(?ZERO32)
                    end
            end,
            IsZeroOnto = (OntoRev =:= undefined) orelse (OntoRev =:= wot_ref:format_blake3(?ZERO32)),
            AlreadyOnOnto = IsZeroOnto orelse (CurParent =:= OntoRev),
            case AlreadyOnOnto of
                true ->
                    TreeId = case RevObjOpt of
                        {ok, #{0 := {bytes, TBytes}}} -> wot_ref:format_blake3(TBytes);
                        _ ->
                            case show_rev_tree(EnginePort, RepoBin, RevStr, Caller) of
                                {ok, Tid} -> Tid;
                                _ -> RevStr
                            end
                    end,
                    {ok, #{change_id => Cid, rev_id => RevStr, tree_id => TreeId, caller => Caller}};
                false ->
                    case RevObjOpt of
                        {ok, RevMap} ->
                            run_merge_rebase(EnginePort, RepoBin, Cid, RevStr, CurParent, OntoRev, RevMap, Caller);
                        error ->
                            {error, <<"missing_object">>}
                    end
            end
    end.

run_merge_rebase(EnginePort, RepoBin, Cid, RevStr, BaseRev, OntoRev, RevMap, Caller) ->
    ByMap = maps:get(5, RevMap, #{}),
    TsMap = maps:get(7, RevMap, #{}),
    Desc = maps:get(4, RevMap, <<>>),
    Req0 = #{
        <<"op">> => <<"merge_rebase">>,
        <<"repo">> => RepoBin,
        <<"base_rev">> => BaseRev,
        <<"head_rev">> => RevStr,
        <<"onto_rev">> => OntoRev,
        <<"change_id">> => Cid,
        <<"by">> => cbor_by_to_json(ByMap),
        <<"description">> => Desc,
        <<"timestamps">> => #{
            <<"author_ns">> => maps:get(0, TsMap, 0),
            <<"author_tz_min">> => maps:get(1, TsMap, 0),
            <<"commit_ns">> => erlang:system_time(nanosecond),
            <<"commit_tz_min">> => maps:get(3, TsMap, 0)
        },
        <<"provenance">> => cbor_prov_to_json(maps:get(6, RevMap, #{})),
        <<"predecessors">> => [RevStr]
    },
    Req = case maps:find(9, RevMap) of
        {ok, CoList} when is_list(CoList), CoList =/= [] ->
            Req0#{<<"co_authors">> => [cbor_coauthor_to_json(CA) || CA <- CoList]};
        _ -> Req0
    end,
    case wot_port:call(EnginePort, Req, <<>>, 15000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"clean">> := true, <<"rev_id">> := NewRev, <<"tree_id">> := NewTree}}, _, _} ->
            {ok, #{change_id => Cid, rev_id => NewRev, tree_id => NewTree, caller => Caller}};
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"clean">> := false}}, _, _} ->
            {error, <<"conflict">>};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, maps:get(<<"code">>, Err, <<"merge_failed">>)};
        {error, Reason} ->
            {error, Reason}
    end.

fetch_revision_object(EnginePort, RevId) ->
    RevStr = wot_ref:format_blake3(wot_ref:parse_blake3(RevId)),
    case wot_port:call(EnginePort, #{<<"op">> => <<"get_obj_start">>, <<"id">> => RevStr}, <<>>, 5000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"chunks">> := Chunks}}, _, _} when Chunks > 0 ->
            Res = fetch_obj_chunks_loop(EnginePort, RevStr, 0, Chunks, []),
            _ = wot_port:call(EnginePort, #{<<"op">> => <<"get_obj_end">>, <<"id">> => RevStr}, <<>>, 5000),
            case Res of
                {ok, RawCbor} ->
                    try wot_ref:cbor_decode(RawCbor) of
                        [3, Map] when is_map(Map) -> {ok, Map};
                        _ -> error
                    catch
                        _:_ -> error
                    end;
                error ->
                    error
            end;
        _ ->
            error
    end.

fetch_obj_chunks_loop(_EnginePort, _ObjId, Idx, Total, Acc) when Idx >= Total ->
    {ok, iolist_to_binary(lists:reverse(Acc))};
fetch_obj_chunks_loop(EnginePort, ObjId, Idx, Total, Acc) ->
    Req = #{<<"op">> => <<"get_obj_chunk">>, <<"id">> => ObjId, <<"chunk_idx">> => Idx},
    case wot_port:call(EnginePort, Req, <<>>, 5000) of
        {ok, #{<<"ok">> := true}, Packet, _} ->
            Data = extract_bao_data(Packet),
            fetch_obj_chunks_loop(EnginePort, ObjId, Idx + 1, Total, [Data | Acc]);
        _ ->
            error
    end.

extract_bao_data(<<Flag:8, _Idx:64/big, ProofLen:32/big, _Proof:ProofLen/binary, Data/binary>>)
  when Flag =:= 0 orelse Flag =:= 1 ->
    Data;
extract_bao_data(Bin) when is_binary(Bin) ->
    Bin.

decode_by_chain_for_check(ByMap) ->
    Uid = maps:get(0, ByMap, <<>>),
    ViaRaw = maps:get(1, ByMap, []),
    Via = [
        #{
            <<"kind">> => principal_kind_name(maps:get(0, V, 1)),
            <<"id">> => maps:get(1, V, <<>>)
        }
        || V <- ViaRaw
    ],
    #{<<"user_id">> => Uid, <<"via">> => Via}.

cbor_by_to_json(ByMap) ->
    ViaRaw = maps:get(1, ByMap, []),
    Via = [
        #{
            <<"kind">> => principal_kind_name(maps:get(0, V, 1)),
            <<"id">> => maps:get(1, V, <<>>)
        }
        || V <- ViaRaw
    ],
    #{
        <<"user_id">> => maps:get(0, ByMap, <<>>),
        <<"via">> => Via,
        <<"name">> => maps:get(2, ByMap, <<>>),
        <<"email">> => maps:get(3, ByMap, <<>>)
    }.

cbor_prov_to_json(ProvMap) ->
    M0 = #{},
    M1 = case maps:find(0, ProvMap) of
        {ok, G} -> M0#{<<"goal_id">> => G};
        error -> M0
    end,
    M2 = case maps:find(1, ProvMap) of
        {ok, S} -> M1#{<<"session_id">> => S};
        error -> M1
    end,
    case maps:find(2, ProvMap) of
        {ok, T} -> M2#{<<"turn">> => T};
        error -> M2
    end.

cbor_coauthor_to_json(CA) ->
    M0 = #{
        <<"kind">> => principal_kind_name(maps:get(0, CA, 0)),
        <<"id">> => maps:get(1, CA, <<>>)
    },
    case maps:find(2, CA) of
        {ok, Role} -> M0#{<<"role">> => Role};
        error -> M0
    end.

principal_kind_name(0) -> <<"User">>;
principal_kind_name(1) -> <<"AgentSession">>;
principal_kind_name(2) -> <<"Machine">>;
principal_kind_name(_) -> <<"User">>.

caller_who_str(undefined) ->
    <<"@brain">>;
caller_who_str(Caller) when is_map(Caller) ->
    case wot_auth:caller_user_id(Caller) of
        undefined -> <<"@brain">>;
        <<>> -> <<"@brain">>;
        _ -> wot_auth:principal_string(Caller)
    end;
caller_who_str(Caller) ->
    wot_auth:principal_string(Caller).

show_rev_tree(EnginePort, _RepoBin, RevStr, _Caller) ->
    case fetch_revision_object(EnginePort, RevStr) of
        {ok, #{0 := {bytes, TreeRaw}}} -> {ok, wot_ref:format_blake3(TreeRaw)};
        _ -> error
    end.

fetch_ratified_checks(EnginePort, RepoBin, Opts) ->
    case maps:get(checks_loader, Opts, undefined) of
        Fun when is_function(Fun, 1) ->
            Fun(RepoBin);
        undefined ->
            Req = #{
                <<"op">> => <<"check_get_ratified">>,
                <<"repo">> => RepoBin,
                <<"main_seq">> => 0
            },
            case wot_port:call(EnginePort, Req, <<>>, 10000) of
                {ok, #{<<"ok">> := true, <<"data">> := #{<<"checks">> := Checks}}, _, _} ->
                    Checks;
                _ ->
                    []
            end
    end.

run_checks_on_items(EnginePort, RepoBin, ReadyPairs, Checks, Opts) ->
    case maps:get(check_runner, Opts, undefined) of
        Fun when is_function(Fun, 3) ->
            Fun(RepoBin, ReadyPairs, Checks);
        undefined ->
            case Checks of
                [] ->
                    ok;
                _ ->
                    %% Run api_call `check` on the last item in cumulative batch
                    {#sub_item{change_id = Cid, caller = Caller}, _} = lists:last(ReadyPairs),
                    Req = #{
                        <<"op">> => <<"api_call">>,
                        <<"method">> => <<"check">>,
                        <<"caller_principal">> => wot_auth:caller_to_principal(Caller),
                        <<"args">> => #{
                            <<"repo">> => RepoBin,
                            <<"change_id">> => Cid,
                            <<"affected">> => true
                        }
                    },
                    case wot_port:call(EnginePort, Req, <<>>, 30000) of
                        {ok, #{<<"ok">> := true, <<"data">> := #{<<"ran">> := false}}, _, _} ->
                            ok;
                        {ok, #{<<"ok">> := true, <<"data">> := #{<<"passed">> := true}}, _, _} ->
                            ok;
                        {ok, #{<<"ok">> := true, <<"data">> := #{<<"passed">> := false}}, _, _} ->
                            {fail, <<"ratified_check">>};
                        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                            {fail, maps:get(<<"msg">>, Err, <<"check_error">>)};
                        _ ->
                            {fail, <<"check_error">>}
                    end
            end
    end.

%%--------------------------------------------------------------------
%% Mode B: Post-submit landing, flaky quarantine, bisection, @brain revert
%%--------------------------------------------------------------------

dispatch_mode_b_now(RepoBin, State) ->
    RS0 = get_repo_state(RepoBin, State),
    case RS0#repo_state.queue of
        [] ->
            State;
        Items ->
            BaseTip = current_main_head_rev(State#state.engine_port, RepoBin),
            {Ready, Drops} = prepare_items(State#state.engine_port, RepoBin, Items, BaseTip, [], [], State#state.opts),
            Outcomes1 = lists:foldl(
                fun({#sub_item{change_id = Cid, caller = Caller}, Reason}, Acc) ->
                    _ = unlock_dropped_change(State#state.engine_port, RepoBin, Cid, Reason, Caller),
                    Acc#{Cid => #{<<"status">> => <<"dropped">>, <<"reason">> => Reason}}
                end,
                RS0#repo_state.recent_outcomes,
                Drops
            ),
            case Ready of
                [] ->
                    lists:foreach(
                        fun(#sub_item{batch_id = Bid}) when is_integer(Bid) ->
                                _ = write_land_intent(State#state.engine_port, RepoBin, Bid, 2, []);
                           (_) -> ok
                        end,
                        Items
                    ),
                    RS1 = RS0#repo_state{queue = [], recent_outcomes = Outcomes1},
                    put_repo_state(RepoBin, RS1, State);
                _ ->
                    {BatchId, ExtraIds, State0} = resolve_batch_id([I || {I, _} <- Ready], State),
                    LandItems = [
                        #{
                            revision_id => maps:get(rev_id, M),
                            tree_id => maps:get(tree_id, M),
                            change_id => maps:get(change_id, M),
                            who => caller_who_str(maps:get(caller, M)),
                            landed_ns => erlang:system_time(nanosecond)
                        }
                        || {_, M} <- Ready
                    ],
                    _ = write_land_intent(State0#state.engine_port, RepoBin, BatchId, 1, [I || {I, _} <- Ready]),
                    finalize_coalesced_intents(State0#state.engine_port, RepoBin, ExtraIds),
                    case wot_ref_writer:append_batch(RepoBin, LandItems) of
                        {ok, #{from_seq := FromSeq, to_seq := ToSeq}} ->
                            _ = write_land_intent(State0#state.engine_port, RepoBin, BatchId, 2, [I || {I, _} <- Ready]),
                            safe_derive_step(RepoBin, ToSeq),
                            Outcomes2 = lists:foldl(
                                fun({{_, M}, Seq}, Acc) ->
                                    Cid = maps:get(change_id, M),
                                    Rev = maps:get(rev_id, M),
                                    AffectedPaths = revision_affected_paths(
                                        State0#state.engine_port, RepoBin, Rev, maps:get(caller, M, undefined)
                                    ),
                                    emit_land_event(change_landed, #{
                                        repo => RepoBin,
                                        change_id => Cid,
                                        revision_id => Rev,
                                        main_seq => Seq,
                                        affected_paths => AffectedPaths
                                    }),
                                    auto_close_resolved_issues(State0#state.engine_port, RepoBin, Cid, Seq),
                                    Acc#{Cid => #{
                                        <<"status">> => <<"landed">>,
                                        <<"main_seq">> => Seq,
                                        <<"rev_id">> => Rev
                                    }}
                                end,
                                Outcomes1,
                                lists:zip(Ready, lists:seq(FromSeq, ToSeq))
                            ),
                            RS1 = RS0#repo_state{
                                queue = [],
                                recent_outcomes = Outcomes2
                            },
                            State1 = put_repo_state(RepoBin, RS1, State0),
                            spawn_mode_b_checker(RepoBin, FromSeq, ToSeq, Ready, State1),
                            State1;
                        {error, _} ->
                            RS1 = RS0#repo_state{queue = [], recent_outcomes = Outcomes1},
                            put_repo_state(RepoBin, RS1, State0)
                    end
            end
    end.

spawn_mode_b_checker(RepoBin, FromSeq, ToSeq, Ready, State) ->
    Self = self(),
    EnginePort = State#state.engine_port,
    Opts = State#state.opts,
    RS = get_repo_state(RepoBin, State),
    FlakyMap = RS#repo_state.flaky_checks,
    _ = spawn(fun() ->
        Checks = fetch_ratified_checks(EnginePort, RepoBin, Opts),
        Res = case maps:get(mode_b_check_runner, Opts, undefined) of
            Fun when is_function(Fun, 4) ->
                Fun(RepoBin, FromSeq, ToSeq, FlakyMap);
            undefined ->
                case run_checks_on_items(EnginePort, RepoBin, Ready, Checks, Opts) of
                    ok -> {ok, []};
                    {fail, CheckName} ->
                        case is_quarantined_in_map(CheckName, FlakyMap) of
                            true -> {ok, [CheckName]};
                            false -> {fail, CheckName, ToSeq}
                        end
                end
        end,
        Self ! {mode_b_check_done, RepoBin, FromSeq, ToSeq, Res}
    end),
    ok.

on_mode_b_check_done(RepoBin, _FromSeq, ToSeq, {ok, _IgnoredFlaky}, State) ->
    RS0 = get_repo_state(RepoBin, State),
    RS1 = RS0#repo_state{
        last_green_main = max(RS0#repo_state.last_green_main, ToSeq),
        consecutive_red_batches = 0
    },
    put_repo_state(RepoBin, RS1, State);
on_mode_b_check_done(RepoBin, _FromSeq, _ToSeq, {flaky, CheckName, KeyHash}, State) ->
    RS0 = get_repo_state(RepoBin, State),
    Flaky1 = record_flaky(State#state.engine_port, RepoBin, CheckName, KeyHash, RS0#repo_state.flaky_checks),
    RS1 = RS0#repo_state{flaky_checks = Flaky1},
    put_repo_state(RepoBin, RS1, State);
on_mode_b_check_done(RepoBin, FromSeq, ToSeq, {fail, CheckName, CulpritHint}, State) ->
    RS0 = get_repo_state(RepoBin, State),
    case is_quarantined_in_map(CheckName, RS0#repo_state.flaky_checks) of
        true ->
            State;
        false ->
            MaxRed = get_cfg(max_consecutive_red_batches, 3, State),
            RedCount = RS0#repo_state.consecutive_red_batches + 1,
            CulpritSeq = bisect_mode_b_range(
                RS0#repo_state.last_green_main + 1, ToSeq, CulpritHint, RepoBin, CheckName, State#state.opts
            ),
            RevertRes = open_brain_revert_for_culprit(State#state.engine_port, RepoBin, CulpritSeq, State#state.opts),
            CulpritPayload0 = #{
                repo => RepoBin,
                culprit_seq => CulpritSeq,
                check_name => CheckName,
                affected_paths => []
            },
            CulpritPayload = case RevertRes of
                {ok, #{<<"change_id">> := RevertCid}} ->
                    CulpritPayload0#{revert_change_id => RevertCid};
                _ ->
                    CulpritPayload0
            end,
            emit_land_event(post_submit_culprit, CulpritPayload),
            NewMode = case RedCount >= MaxRed of
                true -> train;
                false -> RS0#repo_state.mode
            end,
            _ = FromSeq,
            RS1 = RS0#repo_state{
                consecutive_red_batches = RedCount,
                mode = NewMode
            },
            put_repo_state(RepoBin, RS1, State)
    end.

bisect_mode_b_range(Low, High, Hint, RepoBin, CheckName, Opts) when Low =< High ->
    case maps:get(mode_b_bisector, Opts, undefined) of
        Fun when is_function(Fun, 4) ->
            Fun(RepoBin, Low, High, CheckName);
        undefined when is_integer(Hint), Hint >= Low, Hint =< High ->
            Hint;
        undefined ->
            Low
    end;
bisect_mode_b_range(_Low, High, _Hint, _RepoBin, _CheckName, _Opts) ->
    High.

open_brain_revert_for_culprit(EnginePort, RepoBin, CulpritSeq, Opts) ->
    case maps:get(revert_hook, Opts, undefined) of
        Fun when is_function(Fun, 2) ->
            Fun(RepoBin, CulpritSeq);
        undefined ->
            BrainCaller = #{
                principal_kind => user,
                user_id => <<"@brain">>,
                user_name => <<"Wot Brain">>,
                user_email => <<"brain@wot.local">>
            },
            BrainPrincipal = wot_auth:caller_to_principal(BrainCaller),
            PrevSeq = max(0, CulpritSeq - 1),
            Desc = iolist_to_binary(
                io_lib:format("Revert main@~b (auto-opened by @brain post-submit bisection)", [CulpritSeq])
            ),
            {Edits, PayloadBytes} = build_culprit_revert_edits(
                EnginePort, RepoBin, CulpritSeq, PrevSeq, BrainPrincipal
            ),
            case Edits =/= [] andalso byte_size(PayloadBytes) =< 900000 of
                true ->
                    CommitReq = #{
                        <<"op">> => <<"api_call">>,
                        <<"method">> => <<"commit">>,
                        <<"caller_principal">> => BrainPrincipal,
                        <<"args">> => #{
                            <<"repo">> => RepoBin,
                            <<"edits">> => Edits,
                            <<"description">> => Desc
                        }
                    },
                    case wot_port:call(EnginePort, CommitReq, PayloadBytes, 15000) of
                        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} when is_map(Data) ->
                            {ok, Data#{<<"culprit_seq">> => CulpritSeq}};
                        _ ->
                            create_empty_brain_revert_change(EnginePort, RepoBin, CulpritSeq, Desc, BrainPrincipal)
                    end;
                false ->
                    create_empty_brain_revert_change(EnginePort, RepoBin, CulpritSeq, Desc, BrainPrincipal)
            end
    end.

create_empty_brain_revert_change(EnginePort, RepoBin, CulpritSeq, Desc, BrainPrincipal) ->
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"change_create">>,
        <<"caller_principal">> => BrainPrincipal,
        <<"args">> => #{
            <<"repo">> => RepoBin,
            <<"description">> => Desc
        }
    },
    case wot_port:call(EnginePort, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} when is_map(Data) ->
            {ok, Data#{<<"culprit_seq">> => CulpritSeq}};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, map_err(Err)};
        {error, _} = Err ->
            Err;
        Other ->
            {error, Other}
    end.

build_culprit_revert_edits(EnginePort, RepoBin, CulpritSeq, PrevSeq, BrainPrincipal) ->
    Paths = culprit_touched_paths(EnginePort, RepoBin, CulpritSeq, PrevSeq, BrainPrincipal),
    lists:foldl(
        fun(Path, {EditsAcc, BytesAcc}) ->
            case PrevSeq of
                0 ->
                    Edit = #{<<"kind">> => <<"delete">>, <<"path">> => Path},
                    {EditsAcc ++ [Edit], BytesAcc};
                _ ->
                    ReadReq = #{
                        <<"op">> => <<"api_call">>,
                        <<"method">> => <<"read">>,
                        <<"caller_principal">> => BrainPrincipal,
                        <<"args">> => #{
                            <<"repo">> => RepoBin,
                            <<"path">> => Path,
                            <<"at">> => iolist_to_binary(io_lib:format("main@~b", [PrevSeq]))
                        }
                    },
                    case wot_port:call(EnginePort, ReadReq, <<>>, 10000) of
                        {ok, #{<<"ok">> := true, <<"data">> := RData}, RawPayload, ExtraFrames} ->
                            FileBytes = extract_engine_read_bytes(RData, RawPayload, ExtraFrames),
                            Edit = #{
                                <<"kind">> => <<"write_bytes">>,
                                <<"path">> => Path,
                                <<"total_bytes">> => byte_size(FileBytes)
                            },
                            {EditsAcc ++ [Edit], <<BytesAcc/binary, FileBytes/binary>>};
                        _ ->
                            Edit = #{<<"kind">> => <<"delete">>, <<"path">> => Path},
                            {EditsAcc ++ [Edit], BytesAcc}
                    end
            end
        end,
        {[], <<>>},
        Paths
    ).

extract_engine_read_bytes(RData, RawPayload, ExtraFrames) ->
    ExtraBytes = iolist_to_binary([extract_bao_data(P) || {_H, P} <- ExtraFrames]),
    Combined = <<(extract_bao_data(RawPayload))/binary, ExtraBytes/binary>>,
    case Combined of
        <<>> ->
            case maps:get(<<"content_b64">>, RData, undefined) of
                B64 when is_binary(B64), B64 =/= <<>> ->
                    try base64:decode(B64)
                    catch _:_ -> <<>>
                    end;
                _ ->
                    <<>>
            end;
        _ ->
            Combined
    end.

culprit_touched_paths(EnginePort, RepoBin, CulpritSeq, PrevSeq, BrainPrincipal) ->
    DiffReq = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"diff">>,
        <<"caller_principal">> => BrainPrincipal,
        <<"args">> => #{
            <<"repo">> => RepoBin,
            <<"a">> => iolist_to_binary(io_lib:format("main@~b", [PrevSeq])),
            <<"b">> => iolist_to_binary(io_lib:format("main@~b", [CulpritSeq]))
        }
    },
    case wot_port:call(EnginePort, DiffReq, <<>>, 10000) of
        {ok, #{<<"ok">> := true, <<"data">> := DiffData}, _, _} when is_map(DiffData) ->
            Entries = maps:get(<<"files">>, DiffData, maps:get(<<"changes">>, DiffData, [])),
            lists:usort([
                wot_ref:to_bin(P)
                || E <- Entries,
                   is_map(E),
                   P <- [maps:get(<<"path">>, E, maps:get(<<"new_path">>, E, undefined))],
                   is_binary(P),
                   P =/= <<>>
            ]);
        _ ->
            []
    end.

build_submit_reply(EnginePort, RepoBin, CidBin, ExpRevStr, ModeAtom, ItemsToQueue, Outcomes) ->
    ModeBin = atom_to_binary(ModeAtom, utf8),
    Base = #{
        <<"repo">> => RepoBin,
        <<"change_id">> => CidBin,
        <<"rev">> => ExpRevStr,
        <<"mode">> => ModeBin,
        <<"queued">> => length(ItemsToQueue)
    },
    case maps:get(CidBin, Outcomes, undefined) of
        #{<<"status">> := <<"landed">>, <<"main_seq">> := LSeq} = OutMap ->
            LandedRev = maps:get(<<"rev_id">>, OutMap, ExpRevStr),
            StackList = [
                begin
                    ICid = I#sub_item.change_id,
                    case maps:get(ICid, Outcomes, undefined) of
                        #{<<"main_seq">> := ISeq} = IOut ->
                            #{
                                <<"change_id">> => ICid,
                                <<"main_seq">> => ISeq,
                                <<"rev">> => maps:get(<<"rev_id">>, IOut, I#sub_item.expected_rev)
                            };
                        _ ->
                            #{
                                <<"change_id">> => ICid,
                                <<"main_seq">> => LSeq,
                                <<"rev">> => I#sub_item.expected_rev
                            }
                    end
                end
                || I <- ItemsToQueue
            ],
            Base#{
                <<"state">> => <<"landed">>,
                <<"main_seq">> => LSeq,
                <<"landed_rev">> => LandedRev,
                <<"landed_stack">> => StackList
            };
        _ ->
            CurSeq = current_main_seq_num(EnginePort, RepoBin),
            Base#{
                <<"state">> => <<"landing">>,
                <<"main_seq">> => CurSeq,
                <<"landed_rev">> => null,
                <<"landed_stack">> => []
            }
    end.

current_main_seq_num(EnginePort, RepoBin) ->
    case wot_ref:engine_kv_get(EnginePort, <<"ref_heads">>, wot_ref:ref_heads_key(RepoBin, <<"main">>)) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                #{1 := Seq} when is_integer(Seq), Seq >= 0 -> Seq;
                _ -> 0
            catch
                _:_ -> 0
            end;
        _ ->
            0
    end.

revision_affected_paths(EnginePort, RepoBin, RevStr, CallerOpt) ->
    CborPaths = case fetch_revision_object(EnginePort, RevStr) of
        {ok, #{8 := ChangedCbor}} when is_list(ChangedCbor) ->
            extract_cbor_changed_paths(ChangedCbor);
        _ ->
            []
    end,
    case CborPaths of
        [_ | _] ->
            CborPaths;
        [] ->
            EffCaller = case CallerOpt of
                undefined -> #{principal_kind => user, user_id => <<"@brain">>};
                C -> C
            end,
            case show_rev(EnginePort, RepoBin, RevStr, EffCaller) of
                {ok, ShowMap} when is_map(ShowMap) ->
                    case maps:get(<<"changed_paths">>, ShowMap, undefined) of
                        Paths when is_list(Paths), Paths =/= [] ->
                            lists:usort([wot_ref:to_bin(P) || P <- Paths, P =/= undefined, P =/= null]);
                        _ ->
                            Changed = maps:get(<<"changed">>, ShowMap, []),
                            lists:usort([
                                wot_ref:to_bin(maps:get(<<"path">>, C))
                                || C <- Changed,
                                   is_map(C),
                                   is_map_key(<<"path">>, C)
                            ])
                    end;
                _ ->
                    []
            end
    end.

extract_cbor_changed_paths(ChangedCbor) ->
    lists:usort(lists:filtermap(
        fun
            (P) when is_binary(P), P =/= <<>> ->
                {true, P};
            ([P | _]) when is_binary(P), P =/= <<>> ->
                {true, P};
            (#{0 := P}) when is_binary(P), P =/= <<>> ->
                {true, P};
            (_) ->
                false
        end,
        ChangedCbor
    )).

is_quarantined_in_map(CheckName, FlakyMap) ->
    case maps:get(wot_ref:to_bin(CheckName), FlakyMap, undefined) of
        #{quarantined := true} -> true;
        _ -> false
    end.

record_flaky(EnginePort, RepoBin, CheckName, KeyHash, FlakyMap) ->
    CheckBin = wot_ref:to_bin(CheckName),
    Entry = #{quarantined => true, key => KeyHash, updated_ns => erlang:system_time(nanosecond)},
    Val = wot_ref:cbor_encode(#{
        0 => [{bytes, KeyHash}],
        1 => [{bytes, KeyHash}],
        2 => true,
        3 => erlang:system_time(nanosecond)
    }),
    _ = wot_ref:engine_kv_put(EnginePort, <<"flaky_checks">>, wot_ref:flaky_checks_key(RepoBin, CheckBin), Val),
    FlakyMap#{CheckBin => Entry}.

clear_flaky_kv(EnginePort, RepoBin, CheckBin) ->
    Val = wot_ref:cbor_encode(#{
        0 => [],
        1 => [],
        2 => false,
        3 => erlang:system_time(nanosecond)
    }),
    _ = wot_ref:engine_kv_put(EnginePort, <<"flaky_checks">>, wot_ref:flaky_checks_key(RepoBin, CheckBin), Val),
    ok.

check_flaky_kv_quarantined(EnginePort, RepoBin, CheckBin) ->
    case wot_ref:engine_kv_get(EnginePort, <<"flaky_checks">>, wot_ref:flaky_checks_key(RepoBin, CheckBin)) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                #{2 := true} -> true;
                _ -> false
            catch
                _:_ -> false
            end;
        _ ->
            false
    end.

%%--------------------------------------------------------------------
%% Direct Push Reconciliation & Quarantine (§12)
%%--------------------------------------------------------------------

handle_direct_push(RepoBin, HostTip, OverTakenChanges, Opts, RS0, State) ->
    Policy = maps:get(push_policy, Opts, RS0#repo_state.push_policy),
    GitCheck = case maps:get(quarantined, Opts, undefined) of
        true ->
            {quarantined, maps:get(remediation, Opts, default_remediation(HostTip))};
        false ->
            clean;
        undefined ->
            run_git_check_push(State#state.engine_port, RepoBin, HostTip, Opts)
    end,
    case {Policy, GitCheck} of
        {_, {quarantined, Remediation}} ->
            Alert = #{
                <<"status">> => <<"quarantined">>,
                <<"repo">> => RepoBin,
                <<"host_tip">> => format_host_tip(HostTip),
                <<"remediation">> => Remediation
            },
            RS1 = RS0#repo_state{exports_paused = true, quarantine_alert = Alert},
            {{ok, Alert}, RS1};
        {protected_main, clean} ->
            Remediation = default_remediation(HostTip),
            Alert = #{
                <<"status">> => <<"quarantined">>,
                <<"reason">> => <<"protected_main">>,
                <<"repo">> => RepoBin,
                <<"host_tip">> => format_host_tip(HostTip),
                <<"remediation">> => Remediation
            },
            RS1 = RS0#repo_state{exports_paused = true, quarantine_alert = Alert},
            {{ok, Alert}, RS1};
        {allow_direct_push, clean} ->
            HostRev = extract_host_rev(HostTip),
            OldMainRev = current_main_head_rev(State#state.engine_port, RepoBin),
            ZeroMain = wot_ref:format_blake3(?ZERO32),
            Parents = case OldMainRev of
                <<>> -> [HostRev];
                ZeroMain -> [HostRev];
                _ -> [HostRev, OldMainRev] %% Host tip H MUST be parent 1 (§12)
            end,
            MergeRev = case maps:get(merge_rev, Opts, undefined) of
                undefined -> HostRev;
                MR -> wot_ref:format_blake3(wot_ref:parse_blake3(MR))
            end,
            TreeId = maps:get(tree_id, Opts, MergeRev),
            _ = case wot_ref_writer:append_batch(RepoBin, [#{
                revision_id => MergeRev,
                tree_id => TreeId,
                parents => Parents,
                who => <<"@brain">>,
                reason => <<"direct_push_forward_merge">>
            }]) of
                {ok, #{to_seq := NewSeq}} ->
                    safe_derive_step(RepoBin, NewSeq),
                    ok;
                _ ->
                    ok
            end,
            Reopened = reopen_overtaken_changes(State#state.engine_port, RepoBin, OverTakenChanges),
            Reply = #{
                <<"status">> => <<"reconciled">>,
                <<"repo">> => RepoBin,
                <<"parents">> => Parents,
                <<"merge_rev">> => MergeRev,
                <<"reopened_changes">> => Reopened
            },
            {ReplyOk, RS1} = {{ok, Reply}, RS0#repo_state{exports_paused = false}},
            {ReplyOk, RS1}
    end.

run_git_check_push(_EnginePort, _RepoBin, HostTip, _Opts) when is_map(HostTip) ->
    case maps:get(violations, HostTip, []) of
        [] -> clean;
        [_ | _] -> {quarantined, maps:get(remediation, HostTip, default_remediation(HostTip))}
    end;
run_git_check_push(EnginePort, RepoBin, HostTip, Opts) ->
    case maps:get(url, Opts, undefined) of
        undefined ->
            clean;
        Url ->
            Req = #{
                <<"op">> => <<"git_check_push">>,
                <<"repo">> => RepoBin,
                <<"url">> => wot_ref:to_bin(Url),
                <<"known_good">> => format_host_tip(HostTip)
            },
            case wot_port:call(EnginePort, Req, <<>>, 15000) of
                {ok, #{<<"ok">> := true, <<"data">> := #{<<"quarantined">> := true} = Data}, _, _} ->
                    {quarantined, maps:get(<<"remediation">>, Data, default_remediation(HostTip))};
                _ ->
                    clean
            end
    end.

reopen_overtaken_changes(EnginePort, RepoBin, OverTakenChanges) ->
    lists:map(
        fun(Cid0) ->
            Cid = wot_ref:to_bin(Cid0),
            case parse_cid16_safe(Cid) of
                {ok, Cid16} ->
                    Key = wot_ref:change_meta_key(RepoBin, Cid16),
                    case wot_ref:engine_kv_get(EnginePort, <<"change_meta">>, Key) of
                        {ok, ValBin} when is_binary(ValBin) ->
                            try wot_ref:cbor_decode(ValBin) of
                                Meta when is_map(Meta) ->
                                    %% status = 0 (open)
                                    Meta1 = Meta#{5 => 0},
                                    _ = wot_ref:engine_kv_put(EnginePort, <<"change_meta">>, Key, wot_ref:cbor_encode(Meta1)),
                                    Cid;
                                _ -> Cid
                            catch
                                _:_ -> Cid
                            end;
                        _ -> Cid
                    end;
                error -> Cid
            end
        end,
        OverTakenChanges
    ).

default_remediation(HostTip) ->
    Tip = format_host_tip(HostTip),
    <<"git push --force-with-lease=refs/heads/main:", Tip/binary, " origin main@tip:refs/heads/main">>.

format_host_tip(M) when is_map(M) ->
    wot_ref:to_bin(maps:get(git_oid, M, maps:get(rev_id, M, maps:get(tip, M, <<"HEAD">>))));
format_host_tip(V) ->
    wot_ref:to_bin(V).

extract_host_rev(M) when is_map(M) ->
    wot_ref:format_blake3(wot_ref:parse_blake3(maps:get(rev_id, M, maps:get(head, M, ?ZERO32))));
extract_host_rev(V) ->
    wot_ref:format_blake3(wot_ref:parse_blake3(V)).

%%--------------------------------------------------------------------
%% Durability: land_intent log & startup crash recovery
%%--------------------------------------------------------------------

write_land_intent(EnginePort, RepoBin, BatchId, IntentState, Items) ->
    Key = wot_ref:land_intent_key(RepoBin, BatchId),
    ChangeRevs = lists:filtermap(
        fun(Item) ->
            CidVal = case Item of
                #sub_item{change_id = C} -> C;
                M when is_map(M) -> maps:get(change_id, M, maps:get(<<"change_id">>, M, <<>>))
            end,
            RevVal = case Item of
                #sub_item{expected_rev = R} -> R;
                M2 when is_map(M2) -> maps:get(rev_id, M2, maps:get(<<"rev_id">>, M2, ?ZERO32))
            end,
            case parse_cid16_safe(CidVal) of
                {ok, Cid16} ->
                    RevRaw = wot_ref:parse_blake3(RevVal),
                    {true, #{0 => {bytes, Cid16}, 1 => {bytes, RevRaw}, 2 => {bytes, RevRaw}}};
                error ->
                    false
            end
        end,
        Items
    ),
    Val = wot_ref:cbor_encode(#{0 => IntentState, 1 => ChangeRevs}),
    _ = wot_ref:engine_kv_put(EnginePort, <<"land_intent">>, Key, Val),
    update_active_intents_index(EnginePort, RepoBin, BatchId, IntentState),
    ok.

update_active_intents_index(EnginePort, RepoBin, BatchId, IntentState) ->
    Cur = case wot_ref:engine_kv_get(EnginePort, <<"land_intent">>, ?ACTIVE_INTENTS_KEY) of
        {ok, Bin} when is_binary(Bin) ->
            try wot_ref:cbor_decode(Bin) of
                L when is_list(L) -> L;
                _ -> []
            catch
                _:_ -> []
            end;
        _ ->
            []
    end,
    Filtered = [E || E <- Cur, not (maps:get(0, E, undefined) =:= RepoBin andalso maps:get(1, E, undefined) =:= BatchId)],
    Next = case IntentState of
        2 -> Filtered;
        _ -> [#{0 => RepoBin, 1 => BatchId} | Filtered]
    end,
    _ = wot_ref:engine_kv_put(EnginePort, <<"land_intent">>, ?ACTIVE_INTENTS_KEY, wot_ref:cbor_encode(Next)),
    ok.

do_recover_intents(#state{engine_port = EnginePort} = State) ->
    case is_port_registered_alive(EnginePort) of
        false ->
            State;
        true ->
            StoredNext = load_next_batch_id(EnginePort),
            State0 = State#state{next_batch_id = max(State#state.next_batch_id, StoredNext)},
            case wot_ref:engine_kv_get(EnginePort, <<"land_intent">>, ?ACTIVE_INTENTS_KEY) of
                {ok, Bin} when is_binary(Bin) ->
                    try wot_ref:cbor_decode(Bin) of
                        List when is_list(List) ->
                            MaxActive = lists:foldl(
                                fun(#{1 := Bid}, Acc) when is_integer(Bid) -> max(Acc, Bid);
                                   (_, Acc) -> Acc
                                end,
                                0,
                                List
                            ),
                            State1 = lists:foldl(
                                fun(#{0 := RepoBin, 1 := BatchId}, AccState) ->
                                    recover_one_intent(RepoBin, BatchId, AccState);
                                   (_, AccState) ->
                                    AccState
                                end,
                                State0,
                                List
                            ),
                            NextFinal = max(State1#state.next_batch_id, MaxActive + 1),
                            _ = persist_next_batch_id(EnginePort, NextFinal),
                            State1#state{next_batch_id = NextFinal};
                        _ ->
                            State0
                    catch
                        _:_ -> State0
                    end;
                _ ->
                    State0
            end
    end.

load_next_batch_id(EnginePort) ->
    case wot_ref:engine_kv_get(EnginePort, <<"land_intent">>, ?NEXT_BATCH_ID_KEY) of
        {ok, Bin} when is_binary(Bin) ->
            try wot_ref:cbor_decode(Bin) of
                N when is_integer(N), N >= 1 -> N;
                _ -> 1
            catch
                _:_ -> 1
            end;
        _ ->
            1
    end.

persist_next_batch_id(EnginePort, NextId) ->
    case is_port_registered_alive(EnginePort) of
        false -> ok;
        true ->
            _ = wot_ref:engine_kv_put(EnginePort, <<"land_intent">>, ?NEXT_BATCH_ID_KEY, wot_ref:cbor_encode(NextId)),
            ok
    end.

recover_one_intent(RepoBin, BatchId, #state{engine_port = EnginePort} = State) ->
    Key = wot_ref:land_intent_key(RepoBin, BatchId),
    case wot_ref:engine_kv_get(EnginePort, <<"land_intent">>, Key) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                #{0 := 0, 1 := ChangeRevs} ->
                    %% Queued before crash: only unlock items not yet landed!
                    RecentRevs = collect_recent_main_revs(EnginePort, RepoBin, length(ChangeRevs) + 16),
                    lists:foreach(
                        fun(Entry) ->
                            Cid16 = case Entry of
                                #{0 := {bytes, C}} -> C;
                                _ -> undefined
                            end,
                            RevRawOpt = case Entry of
                                #{2 := {bytes, R2}} -> R2;
                                #{1 := {bytes, R1}} -> R1;
                                _ -> undefined
                            end,
                            AlreadyLanded = (Cid16 =/= undefined andalso is_change_landed(EnginePort, RepoBin, Cid16))
                                orelse (RevRawOpt =/= undefined andalso sets:is_element(RevRawOpt, RecentRevs)),
                            case {Cid16 =/= undefined, AlreadyLanded} of
                                {true, false} ->
                                    _ = unlock_change_by_cid16(EnginePort, RepoBin, Cid16);
                                _ ->
                                    ok
                            end
                        end,
                        ChangeRevs
                    ),
                    _ = update_active_intents_index(EnginePort, RepoBin, BatchId, 2),
                    State;
                #{0 := 1, 1 := ChangeRevs} ->
                    %% Tested (`state = 1`): idempotent per item! Skip any item already landed in
                    %% `change_meta` or `main_seq` / `ref_heads["main"]` so partial multi-item crashes
                    %% never re-append earlier items.
                    RecentRevs = collect_recent_main_revs(EnginePort, RepoBin, length(ChangeRevs) + 16),
                    {Items, AllAppendOk} = lists:foldl(
                        fun(#{0 := {bytes, Cid16}, 2 := {bytes, NewRev}}, {AccItems, AccLandedOk}) ->
                            AlreadyLanded = is_change_landed(EnginePort, RepoBin, Cid16)
                                orelse sets:is_element(NewRev, RecentRevs),
                            case AlreadyLanded of
                                true ->
                                    _ = mark_change_landed_by_cid16(EnginePort, RepoBin, Cid16),
                                    {AccItems, AccLandedOk};
                                false ->
                                    RevStr = wot_ref:format_blake3(NewRev),
                                    TreeStr = case fetch_revision_object(EnginePort, RevStr) of
                                        {ok, #{0 := {bytes, TBytes}}} -> wot_ref:format_blake3(TBytes);
                                        _ -> RevStr
                                    end,
                                    Item = #{
                                        revision_id => RevStr,
                                        tree_id => TreeStr,
                                        change_id => Cid16,
                                        who => <<"@brain">>,
                                        reason => <<"land_intent_recovery">>
                                    },
                                    {[Item | AccItems], AccLandedOk}
                            end;
                           (_, Acc) ->
                            Acc
                        end,
                        {[], true},
                        ChangeRevs
                    ),
                    RevItems = lists:reverse(Items),
                    CommittedOk = case RevItems of
                        [] ->
                            AllAppendOk;
                        _ ->
                            case wot_ref_writer:append_batch(RepoBin, RevItems) of
                                {ok, #{to_seq := ToSeq}} ->
                                    safe_derive_step(RepoBin, ToSeq),
                                    true;
                                _ ->
                                    false
                            end
                    end,
                    case CommittedOk of
                        true ->
                            Val2 = wot_ref:cbor_encode(#{0 => 2, 1 => ChangeRevs}),
                            _ = wot_ref:engine_kv_put(EnginePort, <<"land_intent">>, Key, Val2),
                            _ = update_active_intents_index(EnginePort, RepoBin, BatchId, 2);
                        false ->
                            ok
                    end,
                    State;
                _ ->
                    _ = update_active_intents_index(EnginePort, RepoBin, BatchId, 2),
                    State
            catch
                _:_ -> State
            end;
        _ ->
            State
    end.

auto_close_resolved_issues(EnginePort, RepoBin, Cid, Seq) ->
    NowNs = erlang:system_time(nanosecond),
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"forge_on_change_landed">>,
        <<"caller_principal">> => wot_auth:caller_to_principal(#{principal_kind => user, user_id => <<"@brain">>}),
        <<"args">> => #{
            <<"repo">> => RepoBin,
            <<"change_id">> => Cid,
            <<"main_seq">> => Seq,
            <<"landed_ns">> => NowNs
        }
    },
    case wot_port:call(EnginePort, Req, <<>>, 15000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"closed_issues">> := Nums}}, _, _} when is_list(Nums) ->
            lists:foreach(
                fun(Num) ->
                    emit_land_event(issue_updated, #{
                        repo => RepoBin,
                        num => Num,
                        status => <<"closed">>,
                        reason => <<"landed">>,
                        main_seq => Seq,
                        change_id => Cid,
                        affected_paths => []
                    })
                end,
                Nums
            ),
            ok;
        _ ->
            ok
    end.

is_change_landed(EnginePort, RepoBin, Cid16) ->
    Key = wot_ref:change_meta_key(RepoBin, Cid16),
    case wot_ref:engine_kv_get(EnginePort, <<"change_meta">>, Key) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                #{5 := 2} -> true;
                _ -> false
            catch
                _:_ -> false
            end;
        _ ->
            false
    end.

mark_change_landed_by_cid16(EnginePort, RepoBin, Cid16) ->
    Key = wot_ref:change_meta_key(RepoBin, Cid16),
    case wot_ref:engine_kv_get(EnginePort, <<"change_meta">>, Key) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                Meta when is_map(Meta) ->
                    case maps:get(5, Meta, 0) of
                        2 -> ok;
                        _ ->
                            _ = wot_ref:engine_kv_put(EnginePort, <<"change_meta">>, Key, wot_ref:cbor_encode(Meta#{5 => 2})),
                            ok
                    end;
                _ -> ok
            catch
                _:_ -> ok
            end;
        _ -> ok
    end.

collect_recent_main_revs(EnginePort, RepoBin, Window) ->
    {RefSeq, HeadRawOpt} = case wot_ref:engine_kv_get(EnginePort, <<"ref_heads">>, wot_ref:ref_heads_key(RepoBin, <<"main">>)) of
        {ok, RefVal} when is_binary(RefVal) ->
            try wot_ref:cbor_decode(RefVal) of
                #{0 := {bytes, HR}, 1 := RS} when byte_size(HR) =:= 32 -> {RS, HR};
                _ -> {0, undefined}
            catch
                _:_ -> {0, undefined}
            end;
        _ ->
            {0, undefined}
    end,
    BaseSet = case HeadRawOpt of
        H when is_binary(H), H =/= ?ZERO32 -> sets:from_list([H]);
        _ -> sets:new()
    end,
    TipSeq = current_main_tip_seq(EnginePort, RepoBin, RefSeq),
    MinSeq = max(1, TipSeq - Window + 1),
    lists:foldl(
        fun(Seq, Acc) ->
            case wot_ref:engine_kv_get(EnginePort, <<"main_seq">>, wot_ref:main_seq_key(RepoBin, Seq)) of
                {ok, <<RevRaw:32/binary, _Rest/binary>>} ->
                    sets:add_element(RevRaw, Acc);
                _ ->
                    Acc
            end
        end,
        BaseSet,
        case TipSeq >= MinSeq of true -> lists:seq(MinSeq, TipSeq); false -> [] end
    ).

current_main_tip_seq(EnginePort, RepoBin, Guess) ->
    Req = #{<<"op">> => <<"check_get_ratified">>, <<"repo">> => RepoBin, <<"main_seq">> => 0},
    case wot_port:call(EnginePort, Req, <<>>, 5000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"main_seq">> := MainTipSeq}}, _, _} ->
            MainTipSeq;
        _ ->
            probe_land_main_tip(EnginePort, RepoBin, Guess)
    end.

probe_land_main_tip(EnginePort, RepoBin, Guess) when Guess > 0 ->
    case wot_ref:engine_kv_get(EnginePort, <<"main_seq">>, wot_ref:main_seq_key(RepoBin, Guess)) of
        {ok, Val} when is_binary(Val) ->
            probe_land_up(EnginePort, RepoBin, Guess);
        _ ->
            probe_land_down(EnginePort, RepoBin, Guess - 1)
    end;
probe_land_main_tip(EnginePort, RepoBin, _) ->
    probe_land_up(EnginePort, RepoBin, 0).

probe_land_up(EnginePort, RepoBin, Cur) ->
    case wot_ref:engine_kv_get(EnginePort, <<"main_seq">>, wot_ref:main_seq_key(RepoBin, Cur + 1)) of
        {ok, Val} when is_binary(Val) -> probe_land_up(EnginePort, RepoBin, Cur + 1);
        _ -> Cur
    end.

probe_land_down(_EnginePort, _RepoBin, 0) ->
    0;
probe_land_down(EnginePort, RepoBin, Cur) ->
    case wot_ref:engine_kv_get(EnginePort, <<"main_seq">>, wot_ref:main_seq_key(RepoBin, Cur)) of
        {ok, Val} when is_binary(Val) -> Cur;
        _ -> probe_land_down(EnginePort, RepoBin, Cur - 1)
    end.

unlock_dropped_change(EnginePort, RepoBin, CidBin, _Reason, _Caller) ->
    case parse_cid16_safe(CidBin) of
        {ok, Cid16} -> unlock_change_by_cid16(EnginePort, RepoBin, Cid16);
        error -> ok
    end.

unlock_change_by_cid16(EnginePort, RepoBin, Cid16) ->
    Key = wot_ref:change_meta_key(RepoBin, Cid16),
    case wot_ref:engine_kv_get(EnginePort, <<"change_meta">>, Key) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                Meta when is_map(Meta) ->
                    Meta1 = Meta#{5 => 0},
                    _ = wot_ref:engine_kv_put(EnginePort, <<"change_meta">>, Key, wot_ref:cbor_encode(Meta1)),
                    ok;
                _ -> ok
            catch
                _:_ -> ok
            end;
        _ -> ok
    end.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

fetch_engine_change_status(EnginePort, RepoBin, CidBin, Caller) ->
    EffectiveCaller = case Caller of
        undefined -> #{principal_kind => user, user_id => <<"@brain">>};
        _ -> Caller
    end,
    Req = #{
        <<"op">> => <<"api_call">>,
        <<"method">> => <<"status">>,
        <<"caller_principal">> => wot_auth:caller_to_principal(EffectiveCaller),
        <<"args">> => #{<<"repo">> => RepoBin, <<"change_id">> => CidBin}
    },
    case wot_port:call(EnginePort, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} -> {ok, Data};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} -> {error, map_err(Err)};
        Err -> Err
    end.

current_main_head_rev(EnginePort, RepoBin) ->
    case wot_ref:engine_kv_get(EnginePort, <<"ref_heads">>, wot_ref:ref_heads_key(RepoBin, <<"main">>)) of
        {ok, ValBin} when is_binary(ValBin) ->
            try wot_ref:cbor_decode(ValBin) of
                #{0 := {bytes, HeadRaw}} when byte_size(HeadRaw) =:= 32 ->
                    wot_ref:format_blake3(HeadRaw);
                _ -> wot_ref:format_blake3(?ZERO32)
            catch
                _:_ -> wot_ref:format_blake3(?ZERO32)
            end;
        _ ->
            wot_ref:format_blake3(?ZERO32)
    end.

speculative_base_rev(RepoBin, RS, State) ->
    case RS#repo_state.in_flight of
        [] -> current_main_head_rev(State#state.engine_port, RepoBin);
        Jobs -> (lists:last(Jobs))#batch_job.spec_end_rev
    end.

get_repo_state(RepoBin, #state{repos = Repos}) ->
    case maps:get(RepoBin, Repos, undefined) of
        undefined ->
            DefMode = normalize_mode(application:get_env(wot_core, default_mode, train)),
            DefPush = normalize_push_policy(application:get_env(wot_core, default_push_policy, protected_main)),
            #repo_state{mode = DefMode, push_policy = DefPush};
        RS ->
            RS
    end.

put_repo_state(RepoBin, RS, #state{repos = Repos} = State) ->
    State#state{repos = maps:put(RepoBin, RS, Repos)}.

normalize_mode(train) -> train;
normalize_mode(<<"train">>) -> train;
normalize_mode("train") -> train;
normalize_mode(mode_a) -> train;
normalize_mode(<<"mode_a">>) -> train;
normalize_mode("mode_a") -> train;
normalize_mode(post_submit) -> post_submit;
normalize_mode(<<"post_submit">>) -> post_submit;
normalize_mode("post_submit") -> post_submit;
normalize_mode(mode_b) -> post_submit;
normalize_mode(<<"mode_b">>) -> post_submit;
normalize_mode("mode_b") -> post_submit.

coerce_sub_item(#sub_item{} = S, _, _, _, _, _) ->
    S;
coerce_sub_item(M, DefCid, DefRev, DefStack, DefParent, DefCaller) when is_map(M) ->
    #sub_item{
        change_id = wot_ref:to_bin(maps:get(change_id, M, DefCid)),
        expected_rev = maps:get(expected_rev, M, DefRev),
        stack = maps:get(stack, M, DefStack),
        parent_cid = maps:get(parent_cid, M, maps:get(parent_change_id, M, DefParent)),
        caller = maps:get(caller, M, DefCaller),
        submitted_ns = erlang:system_time(nanosecond)
    }.

normalize_push_policy(allow_direct_push) -> allow_direct_push;
normalize_push_policy(<<"allow_direct_push">>) -> allow_direct_push;
normalize_push_policy("allow_direct_push") -> allow_direct_push;
normalize_push_policy(_) -> protected_main.

get_cfg(Key, Default, #state{opts = Opts}) ->
    maps:get(Key, Opts, application:get_env(wot_core, Key, Default)).

take_up_to(N, List) when length(List) =< N ->
    {List, []};
take_up_to(N, List) ->
    lists:split(N, List).

parse_cid16_safe(Bin) when is_binary(Bin), byte_size(Bin) =:= 16 ->
    {ok, Bin};
parse_cid16_safe(Str) ->
    try
        Clean = binary:replace(wot_ref:to_bin(Str), <<"-">>, <<>>, [global]),
        Decoded = binary:decode_hex(Clean),
        case byte_size(Decoded) =:= 16 of
            true -> {ok, Decoded};
            false -> error
        end
    catch
        _:_ -> error
    end.

is_port_registered_alive(Pid) when is_pid(Pid) ->
    erlang:is_process_alive(Pid);
is_port_registered_alive(Name) when is_atom(Name) ->
    case whereis(Name) of
        undefined -> false;
        Pid -> erlang:is_process_alive(Pid)
    end.

emit_land_event(EventName, Payload) ->
    try
        case whereis(wot_events) of
            undefined -> ok;
            _Pid -> wot_events:emit(EventName, Payload)
        end
    catch
        _:_ -> ok
    end.

cancel_timer_safe(undefined) -> ok;
cancel_timer_safe(Ref) -> _ = erlang:cancel_timer(Ref), ok.

demonitor_safe(undefined) -> ok;
demonitor_safe(Ref) -> _ = erlang:demonitor(Ref, [flush]), ok.

evaluate_direct_land_policy(_RepoBin, #repo_state{push_policy = allow_direct_push}, _ChecksOnRev, _Caller, _State) ->
    ok;
evaluate_direct_land_policy(RepoBin, #repo_state{push_policy = protected_main} = RS, ChecksOnRev, Caller, State) ->
    case wot_auth:is_user_own_session(Caller) of
        false ->
            {error, user_session_required};
        true ->
            case (RS#repo_state.queue =/= []) orelse (RS#repo_state.in_flight =/= []) of
                true ->
                    {error, {lease_rejected, <<"landing train is active on protected_main; use submit">>}};
                false ->
                    Ratified = case is_port_registered_alive(State#state.engine_port) of
                        true -> fetch_ratified_checks(State#state.engine_port, RepoBin, State#state.opts);
                        false -> []
                    end,
                    case ratified_checks_satisfied(Ratified, ChecksOnRev) of
                        true ->
                            ok;
                        false ->
                            {error, {check_failed, <<"protected_main requires ratified checks via submit">>}}
                    end
            end
    end.

ratified_checks_satisfied([], _ChecksOnRev) ->
    true;
ratified_checks_satisfied(Ratified, ChecksOnRev) when is_list(ChecksOnRev) ->
    PassedNames = [
        wot_ref:to_bin(maps:get(<<"name">>, R, maps:get(<<"check_name">>, R, <<>>)))
        || R <- ChecksOnRev,
           is_map(R),
           maps:get(<<"passed">>, R, false) =:= true
    ],
    lists:all(
        fun
            (#{<<"name">> := N}) -> lists:member(wot_ref:to_bin(N), PassedNames);
            (#{name := N}) -> lists:member(wot_ref:to_bin(N), PassedNames);
            (N) when is_binary(N); is_list(N); is_atom(N) ->
                lists:member(wot_ref:to_bin(N), PassedNames);
            (_) ->
                PassedNames =/= []
        end,
        Ratified
    );
ratified_checks_satisfied(_, _) ->
    false.

map_err(Err) ->
    wot_frame:map_engine_error(Err).

safe_derive_step(RepoBin, Seq) ->
    try
        _ = wot_derive:derive_step(RepoBin, Seq),
        ok
    catch
        _:_ -> ok
    end.
