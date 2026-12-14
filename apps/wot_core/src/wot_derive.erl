%%%-------------------------------------------------------------------
%%% @doc Incremental derived-data scheduler and `derived_seq` consistency fence (§6).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_derive).
-behaviour(gen_server).

-export([
    start_link/0,
    start_link/1,
    derive_step/2,
    fence/2,
    fence/3,
    current_seq/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(TAB, wot_derive_seq_tab).

-record(waiter, {
    ref :: reference(),
    repo :: binary(),
    target_seq :: non_neg_integer(),
    from :: gen_server:from(),
    timer_ref :: reference()
}).

-record(state, {
    engine_port :: atom() | pid(),
    default_fence_ms :: non_neg_integer(),
    waiters = [] :: [#waiter{}]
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

-spec derive_step(binary() | string(), non_neg_integer()) ->
    {ok, non_neg_integer()} | {error, term()}.
derive_step(Repo, MainSeq) when is_integer(MainSeq), MainSeq >= 0 ->
    RepoBin = wot_ref:to_bin(Repo),
    try
        gen_server:call(?MODULE, {derive_step, RepoBin, MainSeq}, 30000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec fence(binary() | string(), non_neg_integer()) ->
    {ok, non_neg_integer()} | {error, term()}.
fence(Repo, TargetSeq) ->
    TimeoutMs = application:get_env(wot_core, derive_fence_timeout_ms, 250),
    fence(Repo, TargetSeq, TimeoutMs).

-spec fence(binary() | string(), non_neg_integer(), non_neg_integer()) ->
    {ok, non_neg_integer()} | {error, term()}.
fence(_Repo, 0, _TimeoutMs) ->
    {ok, 0};
fence(Repo, TargetSeq, TimeoutMs) when is_integer(TargetSeq), TargetSeq > 0, is_integer(TimeoutMs), TimeoutMs >= 0 ->
    RepoBin = wot_ref:to_bin(Repo),
    case ets_seq(RepoBin) of
        Cur when Cur >= TargetSeq ->
            {ok, Cur};
        _ ->
            try
                gen_server:call(?MODULE, {fence, RepoBin, TargetSeq, TimeoutMs}, TimeoutMs + 5000)
            catch
                exit:Reason -> {error, Reason}
            end
    end.

-spec current_seq(binary() | string()) -> {ok, non_neg_integer()} | {error, term()}.
current_seq(Repo) ->
    RepoBin = wot_ref:to_bin(Repo),
    case ets_seq(RepoBin) of
        Seq when Seq > 0 ->
            {ok, Seq};
        0 ->
            Port = application:get_env(wot_core, engine_port, wot_engine_port),
            read_derived_seq_from_engine(Port, RepoBin)
    end.

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    _ = ets:new(?TAB, [named_table, set, protected, {read_concurrency, true}]),
    Port = maps:get(engine_port, Opts,
        application:get_env(wot_core, engine_port, wot_engine_port)),
    FenceMs = maps:get(derive_fence_timeout_ms, Opts,
        application:get_env(wot_core, derive_fence_timeout_ms, 250)),
    {ok, #state{engine_port = Port, default_fence_ms = FenceMs}}.

handle_call({derive_step, RepoBin, MainSeq}, _From, State) ->
    case run_derive_step(State#state.engine_port, RepoBin, MainSeq) of
        {ok, DerivedSeq} ->
            true = ets:insert(?TAB, {RepoBin, DerivedSeq}),
            Waiters1 = notify_waiters(RepoBin, DerivedSeq, State#state.waiters),
            {reply, {ok, DerivedSeq}, State#state{waiters = Waiters1}};
        Err ->
            {reply, Err, State}
    end;
handle_call({fence, RepoBin, TargetSeq, TimeoutMs}, From, State) ->
    {Cur, Waiters1} = case read_derived_seq_from_engine(State#state.engine_port, RepoBin) of
        {ok, S} ->
            true = ets:insert(?TAB, {RepoBin, S}),
            {S, notify_waiters(RepoBin, S, State#state.waiters)};
        _ ->
            {ets_seq(RepoBin), State#state.waiters}
    end,
    State1 = State#state{waiters = Waiters1},
    if
        Cur >= TargetSeq ->
            {reply, {ok, Cur}, State1};
        TimeoutMs =:= 0 ->
            case catchup_or_timeout(State1#state.engine_port, RepoBin, TargetSeq) of
                {ok, NewSeq} ->
                    true = ets:insert(?TAB, {RepoBin, NewSeq}),
                    Waiters2 = notify_waiters(RepoBin, NewSeq, State1#state.waiters),
                    {reply, {ok, NewSeq}, State1#state{waiters = Waiters2}};
                Err ->
                    {reply, Err, State1}
            end;
        true ->
            WRef = erlang:make_ref(),
            TRef = erlang:send_after(TimeoutMs, self(), {fence_timeout, WRef}),
            W = #waiter{ref = WRef, repo = RepoBin, target_seq = TargetSeq, from = From, timer_ref = TRef},
            {noreply, State1#state{waiters = [W | State1#state.waiters]}}
    end;
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({fence_timeout, WRef}, State) ->
    case lists:keytake(WRef, #waiter.ref, State#state.waiters) of
        {value, #waiter{repo = RepoBin, target_seq = TargetSeq, from = From}, Rest} ->
            Reply = catchup_or_timeout(State#state.engine_port, RepoBin, TargetSeq),
            Rest1 = case Reply of
                {ok, NewSeq} ->
                    true = ets:insert(?TAB, {RepoBin, NewSeq}),
                    notify_waiters(RepoBin, NewSeq, Rest);
                _ ->
                    Rest
            end,
            gen_server:reply(From, Reply),
            {noreply, State#state{waiters = Rest1}};
        false ->
            {noreply, State}
    end;
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    lists:foreach(
        fun(#waiter{from = From, timer_ref = TRef}) ->
            _ = erlang:cancel_timer(TRef),
            gen_server:reply(From, {error, terminated})
        end,
        State#state.waiters
    ),
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

ets_seq(RepoBin) ->
    try ets:lookup(?TAB, RepoBin) of
        [{RepoBin, Seq}] -> Seq;
        [] -> 0
    catch
        error:badarg -> 0
    end.

run_derive_step(Port, RepoBin, MainSeq) ->
    Req = #{
        <<"op">> => <<"derive_step">>,
        <<"repo">> => RepoBin,
        <<"main_seq">> => MainSeq
    },
    case wot_port:call(Port, Req, <<>>, 30000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"derived_seq">> := Seq}}, _, _} ->
            {ok, Seq};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, Err};
        Err ->
            Err
    end.

read_derived_seq_from_engine(Port, RepoBin) ->
    RepoLen = byte_size(RepoBin),
    Key = <<RepoLen:16/big, RepoBin/binary, 255:8, "seq">>,
    case wot_ref:engine_kv_get(Port, <<"derived">>, Key) of
        {ok, undefined} ->
            {ok, 0};
        {ok, <<Seq:64/big>>} ->
            {ok, Seq};
        {ok, CborBin} ->
            try wot_ref:cbor_decode(CborBin) of
                Seq when is_integer(Seq) -> {ok, Seq};
                _ -> {ok, 0}
            catch
                _:_ -> {ok, 0}
            end;
        Err ->
            Err
    end.

catchup_or_timeout(Port, RepoBin, TargetSeq) ->
    case run_derive_step(Port, RepoBin, TargetSeq) of
        {ok, Seq} when Seq >= TargetSeq ->
            {ok, Seq};
        {ok, _Less} ->
            {error, timeout};
        {error, _} ->
            {error, timeout}
    end.

notify_waiters(RepoBin, DerivedSeq, Waiters) ->
    lists:filter(
        fun(#waiter{repo = R, target_seq = T, from = From, timer_ref = TRef})
          when R =:= RepoBin, DerivedSeq >= T ->
            _ = erlang:cancel_timer(TRef),
            gen_server:reply(From, {ok, DerivedSeq}),
            false;
           (_) ->
            true
        end,
        Waiters
    ).
