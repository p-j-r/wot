%%%-------------------------------------------------------------------
%%% @doc Race-free ETS + serialized registry for `{Repo, RefName} -> pid()`.
%%%
%%% Canonical shard calculation matches Rust `wot_store::shard_for_ref`:
%%% `<<First:8, _/binary>> = crypto:hash(sha256, <<(byte_size(Repo)):16/big, Repo/binary, RefName/binary>>), First band 63`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ref_reg).
-behaviour(gen_server).

-export([
    start_link/0,
    shard_for_ref/2,
    lookup/2,
    get_or_start/2,
    get_or_start/3,
    count_active/0
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(TAB, wot_ref_reg_tab).

-record(state, {
    monitors = #{} :: #{reference() => {{binary(), binary()}, pid()}}
}).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec shard_for_ref(binary() | string(), binary() | string()) -> 0..63.
shard_for_ref(Repo, RefName) ->
    RepoBin = to_bin(Repo),
    RefBin = to_bin(RefName),
    RepoLen = byte_size(RepoBin),
    <<First:8, _/binary>> = crypto:hash(sha256, <<RepoLen:16/big, RepoBin/binary, RefBin/binary>>),
    First band 63.

-spec lookup(binary() | string(), binary() | string()) -> {ok, pid()} | undefined.
lookup(Repo, RefName) ->
    Key = {to_bin(Repo), to_bin(RefName)},
    try ets:lookup(?TAB, Key) of
        [{Key, Pid}] when is_pid(Pid) ->
            case erlang:is_process_alive(Pid) of
                true -> {ok, Pid};
                false -> undefined
            end;
        [] ->
            undefined
    catch
        error:badarg ->
            undefined
    end.

-spec get_or_start(binary() | string(), binary() | string()) -> {ok, pid()} | {error, term()}.
get_or_start(Repo, RefName) ->
    get_or_start(Repo, RefName, #{}).

-spec get_or_start(binary() | string(), binary() | string(), map()) -> {ok, pid()} | {error, term()}.
get_or_start(Repo, RefName, Opts) when is_map(Opts) ->
    RepoBin = to_bin(Repo),
    RefBin = to_bin(RefName),
    case lookup(RepoBin, RefBin) of
        {ok, Pid} ->
            {ok, Pid};
        undefined ->
            try
                gen_server:call(?MODULE, {get_or_start, RepoBin, RefBin, Opts}, 15000)
            catch
                exit:Reason -> {error, Reason}
            end
    end.

-spec count_active() -> non_neg_integer().
count_active() ->
    try ets:info(?TAB, size) of
        N when is_integer(N) -> N;
        undefined -> 0
    catch
        error:badarg -> 0
    end.

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init([]) ->
    _ = ets:new(?TAB, [
        named_table,
        set,
        protected,
        {read_concurrency, true}
    ]),
    {ok, #state{}}.

handle_call({get_or_start, RepoBin, RefBin, Opts}, _From, State) ->
    Key = {RepoBin, RefBin},
    case ets:lookup(?TAB, Key) of
        [{Key, ExistingPid}] when is_pid(ExistingPid) ->
            case erlang:is_process_alive(ExistingPid) of
                true ->
                    {reply, {ok, ExistingPid}, State};
                false ->
                    ets:delete_object(?TAB, {Key, ExistingPid}),
                    do_start_ref(Key, Opts, State)
            end;
        [] ->
            do_start_ref(Key, Opts, State)
    end;
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({'DOWN', MonRef, process, Pid, _Reason}, State) ->
    case maps:take(MonRef, State#state.monitors) of
        {{Key, Pid}, Mons1} ->
            ets:delete_object(?TAB, {Key, Pid}),
            {noreply, State#state{monitors = Mons1}};
        error ->
            {noreply, State}
    end;
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

do_start_ref({RepoBin, RefBin} = Key, Opts, State) ->
    case wot_ref_sup:start_ref(RepoBin, RefBin, Opts) of
        {ok, Pid} ->
            MonRef = erlang:monitor(process, Pid),
            true = ets:insert(?TAB, {Key, Pid}),
            Mons1 = maps:put(MonRef, {Key, Pid}, State#state.monitors),
            {reply, {ok, Pid}, State#state{monitors = Mons1}};
        {error, _} = Err ->
            {reply, Err, State}
    end.

to_bin(B) when is_binary(B) -> B;
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8).
