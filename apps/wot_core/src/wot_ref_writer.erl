%%%-------------------------------------------------------------------
%%% @doc Per-shard (`0..63`) group-commit flush writer (`gen_server`).
%%%
%%% Collects ref CAS updates for `group_commit_window_ms = 2` ms, then
%%% issues ONE batched `cas_batch_ref_commit` call to `wot-engine`
%%% (sync_shard_packs + obj_idx flush + atomic fjall batch + Rust CBOR
%%% sha256 log chain), or replicates via `wot_ra_machine` when G9 is active.
%%% Also provides atomic `append_batch(Repo, Items)` for `wot_land`.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ref_writer).
-behaviour(gen_server).

-export([
    start_link/1,
    start_link/2,
    writer_for_shard/1,
    submit_cas/2,
    append_batch/2
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-record(state, {
    shard :: 0..63,
    window_ms :: non_neg_integer(),
    engine_port :: atom() | pid(),
    pending_rev = [] :: [{gen_server:from(), map()}],
    timer_ref :: reference() | undefined
}).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec writer_for_shard(0..63) -> atom().
writer_for_shard(Shard) when is_integer(Shard), Shard >= 0, Shard < 64 ->
    list_to_atom(lists:flatten(io_lib:format("wot_ref_writer_~2..0B", [Shard]))).

-spec start_link(0..63) -> {ok, pid()} | {error, term()}.
start_link(Shard) ->
    start_link(Shard, #{}).

-spec start_link(0..63, map()) -> {ok, pid()} | {error, term()}.
start_link(Shard, Opts) when is_integer(Shard), Shard >= 0, Shard < 64, is_map(Opts) ->
    Name = writer_for_shard(Shard),
    gen_server:start_link({local, Name}, ?MODULE, {Shard, Opts}, []).

-spec submit_cas(0..63, map()) -> {ok, map()} | {error, term()}.
submit_cas(Shard, CommitItem) when is_integer(Shard), Shard >= 0, Shard < 64, is_map(CommitItem) ->
    try
        gen_server:call(writer_for_shard(Shard), {submit_cas, CommitItem}, 30000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec append_batch(binary() | string(), [map()]) ->
    {ok, #{from_seq := pos_integer(), to_seq := pos_integer(), rows := [map()]}} | {error, term()}.
append_batch(Repo, Items) when is_list(Items) ->
    RepoBin = wot_ref:to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    try
        gen_server:call(writer_for_shard(Shard), {append_batch, RepoBin, Items}, 60000)
    catch
        exit:Reason -> {error, Reason}
    end.

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init({Shard, Opts}) ->
    WindowMs = maps:get(group_commit_window_ms, Opts,
        application:get_env(wot_core, group_commit_window_ms, 2)),
    EnginePort = maps:get(engine_port, Opts,
        application:get_env(wot_core, engine_port, wot_engine_port)),
    {ok, #state{
        shard = Shard,
        window_ms = WindowMs,
        engine_port = EnginePort
    }}.

handle_call({submit_cas, CommitItem}, From, State) ->
    Pending1 = [{From, CommitItem} | State#state.pending_rev],
    Timer1 = case State#state.timer_ref of
        undefined ->
            erlang:send_after(State#state.window_ms, self(), flush);
        Ref ->
            Ref
    end,
    {noreply, State#state{pending_rev = Pending1, timer_ref = Timer1}};
handle_call({append_batch, _RepoBin, []}, _From, State) ->
    {reply, {error, empty_batch}, State};
handle_call({append_batch, RepoBin, Items}, _From, State) ->
    %% Flush any pending CAS updates on this shard first to preserve strict order.
    State1 = do_flush(State),
    Reply = do_append_batch(State1#state.shard, State1#state.engine_port, RepoBin, Items),
    wot_ref:refresh(RepoBin, <<"main">>),
    {reply, Reply, State1};
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(flush, State) ->
    State1 = do_flush(State#state{timer_ref = undefined}),
    {noreply, State1};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    _ = do_flush(State),
    ok.

%%--------------------------------------------------------------------
%% Flush & batch execution
%%--------------------------------------------------------------------

do_flush(#state{pending_rev = []} = State) ->
    cancel_timer_safe(State#state.timer_ref),
    State#state{timer_ref = undefined};
do_flush(#state{pending_rev = PendingRev, timer_ref = Timer} = State) ->
    cancel_timer_safe(Timer),
    Batch = lists:reverse(PendingRev),
    flush_batch(Batch, State#state{pending_rev = [], timer_ref = undefined}),
    State#state{pending_rev = [], timer_ref = undefined}.

flush_batch(Batch, #state{shard = Shard, engine_port = EnginePort}) ->
    Updates = [normalize_update(Item) || {_From, Item} <- Batch],
    case commit_updates(Shard, EnginePort, Updates, undefined) of
        {ok, #{<<"rows">> := Rows}} ->
            deliver_batch_replies(Batch, Rows);
        {error, _} when length(Batch) > 1 ->
            %% Isolate failing CAS items (e.g. stale expected_seq) so valid peers succeed.
            lists:foreach(
                fun({From, Item}) ->
                    SingleUpd = [normalize_update(Item)],
                    case commit_updates(Shard, EnginePort, SingleUpd, undefined) of
                        {ok, #{<<"rows">> := Rows}} ->
                            deliver_batch_replies([{From, Item}], Rows);
                        Err ->
                            gen_server:reply(From, Err)
                    end
                end,
                Batch
            );
        Err ->
            lists:foreach(fun({From, _Item}) -> gen_server:reply(From, Err) end, Batch)
    end.

deliver_batch_replies(Batch, Rows) ->
    %% Filter out genesis rows (`seq == 0`), matching each CommitItem to its update row.
    NonGenesis = [R || R <- Rows, maps:get(<<"seq">>, R, 0) =/= 0],
    deliver_paired(Batch, NonGenesis, Rows).

deliver_paired([], _NonGenesis, _AllRows) ->
    ok;
deliver_paired([{From, Item} | Rest], NonGenesis, AllRows) ->
    Repo = maps:get(<<"repo">>, Item, maps:get(repo, Item, <<>>)),
    Ref = maps:get(<<"ref">>, Item, maps:get(ref, Item, <<>>)),
    case find_matching_row(Repo, Ref, NonGenesis) of
        {ok, Row, RemRows} ->
            gen_server:reply(From, {ok, Row}),
            deliver_paired(Rest, RemRows, AllRows);
        not_found ->
            case find_matching_row(Repo, Ref, AllRows) of
                {ok, Row, _} -> gen_server:reply(From, {ok, Row});
                not_found -> gen_server:reply(From, {ok, #{<<"repo">> => Repo, <<"ref">> => Ref}})
            end,
            deliver_paired(Rest, NonGenesis, AllRows)
    end.

find_matching_row(Repo, Ref, Rows) ->
    find_matching_row(Repo, Ref, Rows, []).

find_matching_row(_Repo, _Ref, [], _Acc) ->
    not_found;
find_matching_row(Repo, Ref, [#{<<"repo">> := Repo, <<"ref">> := Ref} = Row | Rest], Acc) ->
    {ok, Row, lists:reverse(Acc, Rest)};
find_matching_row(Repo, Ref, [Other | Rest], Acc) ->
    find_matching_row(Repo, Ref, Rest, [Other | Acc]).

commit_updates(Shard, EnginePort, Updates, MainAppend) ->
    case wot_ra_machine:is_active() of
        true ->
            wot_ra_machine:ra_commit_batch(Shard, Updates, MainAppend);
        false ->
            Req0 = #{
                <<"op">> => <<"cas_batch_ref_commit">>,
                <<"shard">> => Shard,
                <<"updates">> => Updates
            },
            Req = case MainAppend of
                undefined -> Req0;
                Spec -> Req0#{<<"main_append">> => Spec}
            end,
            case wot_port:call(EnginePort, Req, <<>>, 30000) of
                {ok, #{<<"ok">> := true, <<"data">> := Data}, _, _} ->
                    {ok, Data};
                {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
                    {error, map_engine_error(Err)};
                {error, _} = Err ->
                    Err
            end
    end.

do_append_batch(Shard, EnginePort, RepoBin, Items) ->
    case wot_ra_machine:is_active() of
        true ->
            wot_ra_machine:ra_append_batch(Shard, RepoBin, Items);
        false ->
            do_append_batch_engine(Shard, EnginePort, RepoBin, Items)
    end.

do_append_batch_engine(Shard, EnginePort, RepoBin, Items) ->
    case read_main_tip_and_ref(EnginePort, RepoBin) of
        {ok, CurMainSeq, CurRefSeq, CurHeadOpt} ->
            do_append_loop(Shard, EnginePort, RepoBin, Items, CurMainSeq, CurRefSeq, CurHeadOpt, []);
        Err ->
            Err
    end.

do_append_loop(_Shard, _EnginePort, _RepoBin, [], CurMainSeq, _CurRefSeq, _CurHead, AccRowsRev) ->
    Rows = lists:append(lists:reverse(AccRowsRev)),
    Count = length([R || R <- Rows, maps:get(<<"seq">>, R, 0) =/= 0]),
    FromSeq = case Count > 0 of
        true -> CurMainSeq - Count + 1;
        false -> CurMainSeq + 1
    end,
    {ok, #{
        from_seq => FromSeq,
        to_seq => CurMainSeq,
        rows => Rows
    }};
do_append_loop(Shard, EnginePort, RepoBin, [Item | Rest], CurMainSeq, CurRefSeq, CurHeadOpt, AccRowsRev) ->
    NextMainSeq = CurMainSeq + 1,
    RevId = wot_ref:format_blake3(wot_ref:parse_blake3(
        get_u(Item, <<"revision_id">>, revision_id,
            get_u(Item, <<"rev_id">>, rev_id, undefined))
    )),
    TreeId = wot_ref:format_blake3(wot_ref:parse_blake3(
        get_u(Item, <<"tree_id">>, tree_id, RevId)
    )),
    Who = wot_ref:to_bin(get_u(Item, <<"who">>, who, <<"@brain">>)),
    LandedNs = get_u(Item, <<"landed_ns">>, landed_ns,
        get_u(Item, <<"when_ns">>, when_ns, erlang:system_time(nanosecond))),
    Reason = wot_ref:to_bin(get_u(Item, <<"reason">>, reason,
        iolist_to_binary(io_lib:format("land main@~b", [NextMainSeq])))),
    Upd0 = #{
        <<"repo">> => RepoBin,
        <<"ref">> => <<"main">>,
        <<"expected_seq">> => CurRefSeq,
        <<"new_rev">> => RevId,
        <<"who">> => Who,
        <<"when_ns">> => LandedNs,
        <<"reason">> => Reason
    },
    Upd = case {CurRefSeq > 0, CurHeadOpt} of
        {true, HeadBin} when is_binary(HeadBin) ->
            Upd0#{<<"expected_head">> => HeadBin};
        _ ->
            Upd0
    end,
    MainSpec = #{
        <<"repo">> => RepoBin,
        <<"main_seq">> => NextMainSeq,
        <<"revision_id">> => RevId,
        <<"tree_id">> => TreeId,
        <<"landed_ns">> => LandedNs
    },
    case commit_updates(Shard, EnginePort, [Upd], MainSpec) of
        {ok, #{<<"rows">> := Rows}} ->
            _ = maybe_mark_change_landed(EnginePort, RepoBin, Item),
            LastRow = lists:last(Rows),
            NewRefSeq = maps:get(<<"seq">>, LastRow, CurRefSeq + 1),
            do_append_loop(Shard, EnginePort, RepoBin, Rest, NextMainSeq, NewRefSeq, RevId, [Rows | AccRowsRev]);
        Err ->
            Err
    end.

read_main_tip_and_ref(EnginePort, RepoBin) ->
    Key = wot_ref:ref_heads_key(RepoBin, <<"main">>),
    case wot_ref:engine_kv_get(EnginePort, <<"ref_heads">>, Key) of
        {ok, RefVal} ->
            {RefSeq, HeadOpt} = case RefVal of
                undefined ->
                    {0, undefined};
                ValBin when is_binary(ValBin) ->
                    #{0 := {bytes, HeadRaw}, 1 := RS} = wot_ref:cbor_decode(ValBin),
                    {RS, wot_ref:format_blake3(HeadRaw)}
            end,
            ReqRat = #{
                <<"op">> => <<"check_get_ratified">>,
                <<"repo">> => RepoBin,
                <<"main_seq">> => 0
            },
            case wot_port:call(EnginePort, ReqRat, <<>>, 10000) of
                {ok, #{<<"ok">> := true, <<"data">> := #{<<"main_seq">> := MainTipSeq}}, _, _} ->
                    {ok, MainTipSeq, RefSeq, HeadOpt};
                {ok, #{<<"ok">> := false}, _, _} ->
                    {ok, probe_main_tip(EnginePort, RepoBin, RefSeq), RefSeq, HeadOpt};
                Err ->
                    Err
            end;
        Err ->
            Err
    end.

probe_main_tip(EnginePort, RepoBin, 0) ->
    case has_main_seq(EnginePort, RepoBin, 1) of
        false -> 0;
        true -> probe_up(EnginePort, RepoBin, 1, 2)
    end;
probe_main_tip(EnginePort, RepoBin, Guess) when Guess > 0 ->
    case has_main_seq(EnginePort, RepoBin, Guess) of
        true ->
            case has_main_seq(EnginePort, RepoBin, Guess + 1) of
                false -> Guess;
                true -> probe_up(EnginePort, RepoBin, Guess + 1, Guess * 2)
            end;
        false ->
            case has_main_seq(EnginePort, RepoBin, 1) of
                false -> 0;
                true -> bsearch_main_tip(EnginePort, RepoBin, 1, Guess)
            end
    end.

probe_up(EnginePort, RepoBin, Lo, Hi) ->
    case has_main_seq(EnginePort, RepoBin, Hi) of
        true -> probe_up(EnginePort, RepoBin, Hi, Hi * 2);
        false -> bsearch_main_tip(EnginePort, RepoBin, Lo, Hi)
    end.

bsearch_main_tip(_EnginePort, _RepoBin, Lo, Hi) when Lo + 1 >= Hi ->
    Lo;
bsearch_main_tip(EnginePort, RepoBin, Lo, Hi) ->
    Mid = (Lo + Hi) div 2,
    case has_main_seq(EnginePort, RepoBin, Mid) of
        true -> bsearch_main_tip(EnginePort, RepoBin, Mid, Hi);
        false -> bsearch_main_tip(EnginePort, RepoBin, Lo, Mid)
    end.

has_main_seq(EnginePort, RepoBin, Seq) when Seq > 0 ->
    case wot_ref:engine_kv_get(EnginePort, <<"main_seq">>, wot_ref:main_seq_key(RepoBin, Seq)) of
        {ok, Val} when is_binary(Val) -> true;
        _ -> false
    end.

maybe_mark_change_landed(EnginePort, RepoBin, Item) ->
    case get_u(Item, <<"change_id">>, change_id, undefined) of
        undefined ->
            ok;
        CidVal ->
            case parse_change_id_16_safe(CidVal) of
                {ok, Cid16} ->
                    Key = wot_ref:change_meta_key(RepoBin, Cid16),
                    case wot_ref:engine_kv_get(EnginePort, <<"change_meta">>, Key) of
                        {ok, ValBin} when is_binary(ValBin) ->
                            Meta = wot_ref:cbor_decode(ValBin),
                            %% change_status_u8: 2 = landed
                            Meta1 = Meta#{5 => 2},
                            _ = wot_ref:engine_kv_put(EnginePort, <<"change_meta">>, Key, wot_ref:cbor_encode(Meta1)),
                            ok;
                        _ ->
                            ok
                    end;
                error ->
                    ok
            end
    end.

parse_change_id_16_safe(Bin) when is_binary(Bin), byte_size(Bin) =:= 16 ->
    {ok, Bin};
parse_change_id_16_safe(Str) ->
    try
        Clean = binary:replace(wot_ref:to_bin(Str), <<"-">>, <<>>, [global]),
        case byte_size(Clean) =:= 32 of
            true -> {ok, binary:decode_hex(Clean)};
            false -> error
        end
    catch
        _:_ -> error
    end.

normalize_update(Item) ->
    Repo = wot_ref:to_bin(get_u(Item, <<"repo">>, repo, <<>>)),
    Ref = wot_ref:to_bin(get_u(Item, <<"ref">>, ref, <<>>)),
    ExpSeq = get_u(Item, <<"expected_seq">>, expected_seq, 0),
    NewRev = wot_ref:format_blake3(wot_ref:parse_blake3(get_u(Item, <<"new_rev">>, new_rev, undefined))),
    Who = wot_ref:to_bin(get_u(Item, <<"who">>, who, <<"system">>)),
    WhenNs = get_u(Item, <<"when_ns">>, when_ns, erlang:system_time(nanosecond)),
    Reason = wot_ref:to_bin(get_u(Item, <<"reason">>, reason, <<"cas">>)),
    Base = #{
        <<"repo">> => Repo,
        <<"ref">> => Ref,
        <<"expected_seq">> => ExpSeq,
        <<"new_rev">> => NewRev,
        <<"who">> => Who,
        <<"when_ns">> => WhenNs,
        <<"reason">> => Reason
    },
    case get_u(Item, <<"expected_head">>, expected_head, undefined) of
        undefined -> Base;
        null -> Base;
        none -> Base;
        EH -> Base#{<<"expected_head">> => wot_ref:format_blake3(wot_ref:parse_blake3(EH))}
    end.

map_engine_error(#{<<"code">> := <<"cas_mismatch">>} = Err) ->
    {cas_mismatch, Err};
map_engine_error(#{<<"code">> := Code} = Err) ->
    {binary_to_atom(Code, utf8), Err};
map_engine_error(Other) ->
    Other.

cancel_timer_safe(undefined) -> ok;
cancel_timer_safe(Ref) -> _ = erlang:cancel_timer(Ref), ok.

get_u(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.
