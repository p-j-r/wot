%%%-------------------------------------------------------------------
%%% @doc Debounced workspace path activity collision radar (§11, §22.1).
%%% @end
%%%-------------------------------------------------------------------
-module(wot_radar).
-behaviour(gen_server).

-export([
    start_link/0,
    start_link/1,
    update_workspace/3,
    query/2
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(TAB, wot_radar_tab).

-record(state, {
    window_secs :: non_neg_integer()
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

-spec update_workspace(binary() | string(), binary() | string(), [binary() | string()]) -> ok.
update_workspace(WsId, Repo, Paths) when is_list(Paths) ->
    WsBin = wot_ref:to_bin(WsId),
    RepoBin = wot_ref:to_bin(Repo),
    NormPaths = lists:usort([trim_path(wot_ref:to_bin(P)) || P <- Paths]),
    try
        gen_server:call(?MODULE, {update_workspace, WsBin, RepoBin, NormPaths}, 5000)
    catch
        exit:_ -> ok
    end.

-spec query(binary() | string(), [binary() | string()]) -> {ok, [map()]}.
query(Repo, Paths) when is_list(Paths) ->
    RepoBin = wot_ref:to_bin(Repo),
    Wanted = [trim_path(wot_ref:to_bin(P)) || P <- Paths],
    WindowSecs = current_window_secs(),
    NowS = erlang:system_time(second),
    Cutoff = NowS - WindowSecs,
    Matches = try ets:match_object(?TAB, {{RepoBin, '_'}, '_'}) of
        Entries ->
            lists:filtermap(
                fun({{_, WsId}, #{paths := WsPaths, updated_s := Ts}}) when Ts >= Cutoff ->
                    Hits = [P || P <- WsPaths, overlaps_any(P, Wanted)],
                    case Hits of
                        [] -> false;
                        _ ->
                            {true, #{
                                ws_id => WsId,
                                repo => RepoBin,
                                paths => Hits,
                                updated_at => Ts
                            }}
                    end;
                   (_) ->
                    false
                end,
                Entries
            )
    catch
        error:badarg -> []
    end,
    {ok, Matches}.

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    _ = ets:new(?TAB, [named_table, set, protected, {read_concurrency, true}]),
    WindowSecs = maps:get(window_secs, Opts,
        maps:get(radar_window_secs, Opts,
            application:get_env(wot_core, radar_window_secs, 3600))),
    true = ets:insert(?TAB, {meta_window_secs, WindowSecs}),
    {ok, #state{window_secs = WindowSecs}}.

handle_call({update_workspace, WsBin, RepoBin, []}, _From, State) ->
    true = ets:delete(?TAB, {RepoBin, WsBin}),
    {reply, ok, State};
handle_call({update_workspace, WsBin, RepoBin, NormPaths}, _From, State) ->
    NowS = erlang:system_time(second),
    true = ets:insert(?TAB, {{RepoBin, WsBin}, #{paths => NormPaths, updated_s => NowS}}),
    prune_expired(NowS - State#state.window_secs),
    {reply, ok, State};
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

current_window_secs() ->
    try ets:lookup(?TAB, meta_window_secs) of
        [{meta_window_secs, W}] when is_integer(W), W >= 0 -> W;
        _ -> application:get_env(wot_core, radar_window_secs, 3600)
    catch
        error:badarg -> application:get_env(wot_core, radar_window_secs, 3600)
    end.

prune_expired(Cutoff) ->
    ets:foldl(
        fun({Key, #{updated_s := Ts}}, Acc) when Ts < Cutoff ->
            ets:delete(?TAB, Key),
            Acc;
           (_, Acc) ->
            Acc
        end,
        ok,
        ?TAB
    ).

overlaps_any(_Path, []) ->
    true;
overlaps_any(Path, Wanted) ->
    lists:any(fun(W) -> paths_overlap(Path, W) end, Wanted).

paths_overlap(<<>>, _B) -> true;
paths_overlap(_A, <<>>) -> true;
paths_overlap(A, A) -> true;
paths_overlap(A, B) ->
    is_prefix(A, B) orelse is_prefix(B, A).

is_prefix(Prefix, Full) ->
    Len = byte_size(Prefix),
    case Full of
        <<Prefix:Len/binary, "/", _/binary>> -> true;
        _ -> false
    end.

trim_path(<<"/", Rest/binary>>) -> trim_path(Rest);
trim_path(Bin) ->
    case binary:part(Bin, 0, byte_size(Bin)) of
        <<>> -> <<>>;
        _ ->
            S = byte_size(Bin),
            case binary:at(Bin, S - 1) of
                $/ -> trim_path(binary:part(Bin, 0, S - 1));
                _ -> Bin
            end
    end.
