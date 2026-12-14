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
    Reply = case wot_ref:validate_repo_id(RepoBin) of
        ok ->
            do_append_batch(State1#state.shard, State1#state.engine_port, RepoBin, Items);
        {error, _} = Err ->
            Err
    end,
    maybe_notify_append_batch(RepoBin, Reply),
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

maybe_notify_append_batch(RepoBin, {ok, #{rows := Rows}}) when is_list(Rows), Rows =/= [] ->
    case lists:last(Rows) of
        #{<<"seq">> := Seq, <<"new_rev">> := RevId} = LastRow ->
            TipOrTree = maps:get(<<"entry_sha256">>, LastRow, undefined),
            wot_ref:notify_committed(RepoBin, <<"main">>, Seq, RevId, TipOrTree);
        _ ->
            ok
    end;
maybe_notify_append_batch(_, _) ->
    ok.

do_append_batch_engine(Shard, EnginePort, RepoBin, Items) ->
    case prepare_append_items(Items, []) of
        {error, _} = Err ->
            Err;
        {ok, Prepared} ->
            case read_main_tip_and_ref(EnginePort, RepoBin) of
                {ok, CurMainSeq, CurRefSeq, CurHeadOpt} ->
                    do_append_atomic(Shard, EnginePort, RepoBin, Prepared, CurMainSeq, CurRefSeq, CurHeadOpt);
                Err ->
                    Err
            end
    end.

prepare_append_items([], AccRev) ->
    {ok, lists:reverse(AccRev)};
prepare_append_items([Item | Rest], AccRev) ->
    try
        RevRaw = wot_ref:parse_blake3(
            get_u(Item, <<"revision_id">>, revision_id,
                get_u(Item, <<"rev_id">>, rev_id, undefined))
        ),
        TreeRaw = wot_ref:parse_blake3(
            get_u(Item, <<"tree_id">>, tree_id, RevRaw)
        ),
        RevStr = wot_ref:format_blake3(RevRaw),
        TreeStr = wot_ref:format_blake3(TreeRaw),
        Who = wot_ref:to_bin(get_u(Item, <<"who">>, who, <<"@brain">>)),
        WhenNs = get_u(Item, <<"landed_ns">>, landed_ns,
            get_u(Item, <<"when_ns">>, when_ns, erlang:system_time(nanosecond))),
        ReasonOpt = get_u(Item, <<"reason">>, reason, undefined),
        Prepared = #{
            rev_raw => RevRaw,
            tree_raw => TreeRaw,
            rev_str => RevStr,
            tree_str => TreeStr,
            who => Who,
            when_ns => WhenNs,
            reason_opt => ReasonOpt,
            raw_item => Item
        },
        prepare_append_items(Rest, [Prepared | AccRev])
    catch
        _:Reason -> {error, {invalid_batch_item, Reason}}
    end.

do_append_atomic(Shard, EnginePort, RepoBin, [Single], CurMainSeq, CurRefSeq, CurHeadOpt) ->
    NextMainSeq = CurMainSeq + 1,
    Upd = build_main_update(RepoBin, Single, NextMainSeq, CurRefSeq, CurHeadOpt),
    MainSpec = build_main_spec(RepoBin, Single, NextMainSeq),
    case commit_updates(Shard, EnginePort, [Upd], MainSpec) of
        {ok, #{<<"rows">> := Rows}} ->
            _ = maybe_mark_change_landed(EnginePort, RepoBin, maps:get(raw_item, Single)),
            {ok, #{
                from_seq => NextMainSeq,
                to_seq => NextMainSeq,
                rows => Rows
            }};
        Err ->
            Err
    end;
do_append_atomic(Shard, EnginePort, RepoBin, Prepared, CurMainSeq, CurRefSeq, CurHeadOpt) ->
    %% Commit ALL `main` ref CAS updates in ONE atomic `cas_batch_ref_commit` call
    %% so a failure on any item leaves `main` and `ref_logs` completely untouched.
    {Updates, MainSpecs, LastMainSeq} = build_batch_updates(RepoBin, Prepared, CurMainSeq, CurRefSeq, CurHeadOpt, [], []),
    Req = #{
        <<"op">> => <<"cas_batch_ref_commit">>,
        <<"shard">> => Shard,
        <<"updates">> => Updates
    },
    case wot_port:call(EnginePort, Req, <<>>, 30000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"rows">> := Rows}}, _, _} ->
            case persist_main_seq_entries(EnginePort, RepoBin, MainSpecs) of
                ok ->
                    lists:foreach(
                        fun(P) -> _ = maybe_mark_change_landed(EnginePort, RepoBin, maps:get(raw_item, P)) end,
                        Prepared
                    ),
                    FromSeq = CurMainSeq + 1,
                    {ok, #{
                        from_seq => FromSeq,
                        to_seq => LastMainSeq,
                        rows => Rows
                    }};
                Err ->
                    Err
            end;
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, map_engine_error(Err)};
        {error, _} = Err ->
            Err
    end.

build_batch_updates(_RepoBin, [], CurMainSeq, _CurRefSeq, _CurHeadOpt, UpdsRev, SpecsRev) ->
    {lists:reverse(UpdsRev), lists:reverse(SpecsRev), CurMainSeq};
build_batch_updates(RepoBin, [P | Rest], CurMainSeq, CurRefSeq, CurHeadOpt, UpdsRev, SpecsRev) ->
    NextMainSeq = CurMainSeq + 1,
    Upd = build_main_update(RepoBin, P, NextMainSeq, CurRefSeq, CurHeadOpt),
    MainSpec = build_main_spec(RepoBin, P, NextMainSeq),
    NextRefSeq = CurRefSeq + 1,
    NextHead = maps:get(rev_str, P),
    build_batch_updates(RepoBin, Rest, NextMainSeq, NextRefSeq, NextHead, [Upd | UpdsRev], [{NextMainSeq, P, MainSpec} | SpecsRev]).

build_main_update(RepoBin, P, NextMainSeq, CurRefSeq, CurHeadOpt) ->
    Reason = case maps:get(reason_opt, P) of
        undefined -> iolist_to_binary(io_lib:format("land main@~b", [NextMainSeq]));
        R -> wot_ref:to_bin(R)
    end,
    Upd0 = #{
        <<"repo">> => RepoBin,
        <<"ref">> => <<"main">>,
        <<"expected_seq">> => CurRefSeq,
        <<"new_rev">> => maps:get(rev_str, P),
        <<"who">> => maps:get(who, P),
        <<"when_ns">> => maps:get(when_ns, P),
        <<"reason">> => Reason
    },
    case {CurRefSeq > 0, CurHeadOpt} of
        {true, HeadBin} when is_binary(HeadBin) ->
            Upd0#{<<"expected_head">> => HeadBin};
        _ ->
            Upd0
    end.

build_main_spec(RepoBin, P, NextMainSeq) ->
    #{
        <<"repo">> => RepoBin,
        <<"main_seq">> => NextMainSeq,
        <<"revision_id">> => maps:get(rev_str, P),
        <<"tree_id">> => maps:get(tree_str, P),
        <<"landed_ns">> => maps:get(when_ns, P)
    }.

persist_main_seq_entries(_EnginePort, _RepoBin, []) ->
    ok;
persist_main_seq_entries(EnginePort, RepoBin, [{Seq, P, _Spec} | Rest]) ->
    Key = wot_ref:main_seq_key(RepoBin, Seq),
    RevRaw = maps:get(rev_raw, P),
    TreeRaw = maps:get(tree_raw, P),
    LandedNs = maps:get(when_ns, P),
    Val = <<RevRaw:32/binary, TreeRaw:32/binary, LandedNs:64/signed-big>>,
    case wot_ref:engine_kv_put(EnginePort, <<"main_seq">>, Key, Val) of
        ok -> persist_main_seq_entries(EnginePort, RepoBin, Rest);
        Err -> Err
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
    {safe_error_code(Code), Err};
map_engine_error(Other) ->
    Other.

safe_error_code(<<"not_found">>) -> not_found;
safe_error_code(<<"cas_mismatch">>) -> cas_mismatch;
safe_error_code(<<"missing_object">>) -> missing_object;
safe_error_code(<<"grant_denied">>) -> grant_denied;
safe_error_code(<<"acl_denied">>) -> acl_denied;
safe_error_code(<<"unauthenticated">>) -> unauthenticated;
safe_error_code(<<"purged">>) -> purged;
safe_error_code(<<"lease_rejected">>) -> lease_rejected;
safe_error_code(<<"purged_content_present">>) -> purged_content_present;
safe_error_code(<<"path_invalid">>) -> path_invalid;
safe_error_code(<<"case_collision">>) -> case_collision;
safe_error_code(<<"size_limit_exceeded">>) -> size_limit_exceeded;
safe_error_code(<<"exact_match_ambiguous">>) -> exact_match_ambiguous;
safe_error_code(<<"exact_match_missing">>) -> exact_match_missing;
safe_error_code(<<"ambiguous_prefix">>) -> ambiguous_prefix;
safe_error_code(<<"waiting_on_parent">>) -> waiting_on_parent;
safe_error_code(<<"check_failed">>) -> check_failed;
safe_error_code(<<"owners_approval_missing">>) -> owners_approval_missing;
safe_error_code(<<"enospc">>) -> enospc;
safe_error_code(<<"frame_too_large">>) -> frame_too_large;
safe_error_code(<<"brain_unreachable">>) -> brain_unreachable;
safe_error_code(<<"windows_unsafe_path">>) -> windows_unsafe_path;
safe_error_code(<<"user_session_required">>) -> user_session_required;
safe_error_code(<<"hardware_key_required">>) -> hardware_key_required;
safe_error_code(<<"capability_missing">>) -> capability_missing;
safe_error_code(<<"attribution_mismatch">>) -> attribution_mismatch;
safe_error_code(<<"not_implemented">>) -> not_implemented;
safe_error_code(Other) when is_binary(Other) -> Other.

cancel_timer_safe(undefined) -> ok;
cancel_timer_safe(Ref) -> _ = erlang:cancel_timer(Ref), ok.

get_u(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.
