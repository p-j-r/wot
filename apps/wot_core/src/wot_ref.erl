%%%-------------------------------------------------------------------
%%% @doc On-demand per-ref `gen_statem` actor + shared §19.1/§20.1 CBOR & KV helpers.
%%%
%%% Loads ref head + log tip lazily from `fjall` (or `ra`), executes that ref's
%%% CAS and head lookups without blocking unrelated refs, and exits normally
%%% after `ref_idle_ttl_ms` (default 60,000 ms) so dormant refs consume 0 heap.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ref).
-behaviour(gen_statem).

-export([
    start_link/2,
    start_link/3,
    head/1,
    head/2,
    cas/2,
    cas/3,
    refresh/2,
    %% Shared §19.1/§20.1 CBOR & KV helpers used across wot_core
    cbor_encode/1,
    cbor_decode/1,
    format_blake3/1,
    parse_blake3/1,
    format_sha256/1,
    parse_sha256/1,
    ref_heads_key/2,
    ref_logs_key/3,
    main_seq_key/2,
    change_meta_key/2,
    land_intent_key/2,
    flaky_checks_key/2,
    export_names_key/2,
    review_comments_key/4,
    engine_kv_get/2,
    engine_kv_get/3,
    engine_kv_put/3,
    engine_kv_put/4,
    engine_kv_cas/4,
    engine_kv_cas/5,
    to_bin/1
]).

-export([
    callback_mode/0,
    init/1,
    cold/3,
    ready/3,
    terminate/3
]).

-define(ZERO32, <<0:256>>).

-record(data, {
    repo :: binary(),
    ref_name :: binary(),
    shard :: 0..63,
    idle_ttl_ms :: pos_integer(),
    engine_port :: atom() | pid(),
    head_raw = ?ZERO32 :: binary(),
    seq = 0 :: non_neg_integer(),
    log_tip_raw = ?ZERO32 :: binary()
}).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec start_link(binary(), binary()) -> {ok, pid()} | {error, term()}.
start_link(Repo, RefName) ->
    start_link(Repo, RefName, #{}).

-spec start_link(binary(), binary(), map()) -> {ok, pid()} | {error, term()}.
start_link(Repo, RefName, Opts) when is_map(Opts) ->
    gen_statem:start_link(?MODULE, [to_bin(Repo), to_bin(RefName), Opts], []).

-spec head(pid()) -> {ok, map()} | {error, term()}.
head(Pid) when is_pid(Pid) ->
    try
        gen_statem:call(Pid, head, 15000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec head(binary() | string(), binary() | string()) -> {ok, map()} | {error, term()}.
head(Repo, RefName) ->
    call_ref(Repo, RefName, head).

-spec cas(pid(), map()) -> {ok, map()} | {error, term()}.
cas(Pid, UpdateMap) when is_pid(Pid), is_map(UpdateMap) ->
    try
        gen_statem:call(Pid, {cas, UpdateMap}, 30000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec cas(binary() | string(), binary() | string(), map()) -> {ok, map()} | {error, term()}.
cas(Repo, RefName, UpdateMap) when is_map(UpdateMap) ->
    call_ref(Repo, RefName, {cas, UpdateMap}).

-spec refresh(binary() | string(), binary() | string()) -> ok.
refresh(Repo, RefName) ->
    case wot_ref_reg:lookup(Repo, RefName) of
        {ok, Pid} ->
            try
                _ = gen_statem:call(Pid, refresh, 5000),
                ok
            catch
                exit:_ -> ok
            end;
        undefined ->
            ok
    end.

call_ref(Repo, RefName, Msg) ->
    RepoBin = to_bin(Repo),
    RefBin = to_bin(RefName),
    call_ref_retry(RepoBin, RefBin, Msg, 1).

call_ref_retry(RepoBin, RefBin, Msg, RetriesLeft) ->
    case wot_ref_reg:get_or_start(RepoBin, RefBin) of
        {ok, Pid} ->
            try gen_statem:call(Pid, Msg, 30000) of
                Res -> Res
            catch
                exit:{normal, _} when RetriesLeft > 0 ->
                    call_ref_retry(RepoBin, RefBin, Msg, RetriesLeft - 1);
                exit:{noproc, _} when RetriesLeft > 0 ->
                    call_ref_retry(RepoBin, RefBin, Msg, RetriesLeft - 1);
                exit:Reason ->
                    {error, Reason}
            end;
        {error, _} = Err ->
            Err
    end.

%%--------------------------------------------------------------------
%% gen_statem callbacks
%%--------------------------------------------------------------------

callback_mode() ->
    state_functions.

init([Repo, RefName, Opts]) ->
    IdleTtl = maps:get(ref_idle_ttl_ms, Opts,
        application:get_env(wot_core, ref_idle_ttl_ms, 60000)),
    EnginePort = maps:get(engine_port, Opts,
        application:get_env(wot_core, engine_port, wot_engine_port)),
    Shard = wot_ref_reg:shard_for_ref(Repo, RefName),
    Data = #data{
        repo = Repo,
        ref_name = RefName,
        shard = Shard,
        idle_ttl_ms = IdleTtl,
        engine_port = EnginePort
    },
    {ok, cold, Data}.

cold({call, From}, Msg, Data) ->
    case load_head(Data) of
        {ok, Data1} ->
            handle_ready(From, Msg, Data1);
        {error, _} = Err ->
            {keep_state, Data, [{reply, From, Err}]}
    end;
cold(_EventType, _EventContent, Data) ->
    {keep_state, Data}.

ready({call, From}, Msg, Data) ->
    handle_ready(From, Msg, Data);
ready(state_timeout, idle_timeout, Data) ->
    {stop, normal, Data};
ready(_EventType, _EventContent, Data) ->
    {keep_state, Data, [{state_timeout, Data#data.idle_ttl_ms, idle_timeout}]}.

terminate(_Reason, _State, _Data) ->
    ok.

%%--------------------------------------------------------------------
%% Ref operations
%%--------------------------------------------------------------------

handle_ready(From, head, Data) ->
    Reply = {ok, format_head_map(Data)},
    {next_state, ready, Data, [
        {reply, From, Reply},
        {state_timeout, Data#data.idle_ttl_ms, idle_timeout}
    ]};
handle_ready(From, refresh, Data) ->
    case load_head(Data) of
        {ok, Data1} ->
            {next_state, ready, Data1, [
                {reply, From, ok},
                {state_timeout, Data1#data.idle_ttl_ms, idle_timeout}
            ]};
        {error, _} = Err ->
            {next_state, ready, Data, [
                {reply, From, Err},
                {state_timeout, Data#data.idle_ttl_ms, idle_timeout}
            ]}
    end;
handle_ready(From, {cas, UpdateMap}, Data) ->
    case execute_cas(UpdateMap, Data) of
        {ok, RowMap, Data1} ->
            {next_state, ready, Data1, [
                {reply, From, {ok, RowMap}},
                {state_timeout, Data1#data.idle_ttl_ms, idle_timeout}
            ]};
        {{error, {cas_mismatch, _}} = Err, _} ->
            Data1 = case load_head(Data) of
                {ok, Reloaded} -> Reloaded;
                {error, _} -> Data
            end,
            {next_state, ready, Data1, [
                {reply, From, Err},
                {state_timeout, Data1#data.idle_ttl_ms, idle_timeout}
            ]};
        {Err, Data1} ->
            {next_state, ready, Data1, [
                {reply, From, Err},
                {state_timeout, Data1#data.idle_ttl_ms, idle_timeout}
            ]}
    end;
handle_ready(From, _Other, Data) ->
    {next_state, ready, Data, [
        {reply, From, {error, unsupported}},
        {state_timeout, Data#data.idle_ttl_ms, idle_timeout}
    ]}.

load_head(#data{repo = Repo, ref_name = RefName, engine_port = EnginePort} = Data) ->
    case wot_ra_machine:is_active() of
        true ->
            case wot_ra_machine:ra_head(Repo, RefName) of
                {ok, #{<<"head">> := H, <<"seq">> := S, <<"log_tip">> := L}} ->
                    {ok, Data#data{
                        head_raw = parse_blake3_or_zero(H),
                        seq = S,
                        log_tip_raw = parse_sha256_or_zero(L)
                    }};
                {ok, #{head := H, seq := S, log_tip := L}} ->
                    {ok, Data#data{
                        head_raw = parse_blake3_or_zero(H),
                        seq = S,
                        log_tip_raw = parse_sha256_or_zero(L)
                    }};
                {error, ra_cluster_not_started} ->
                    load_head_from_engine(Repo, RefName, EnginePort, Data);
                Err ->
                    Err
            end;
        false ->
            load_head_from_engine(Repo, RefName, EnginePort, Data)
    end.

load_head_from_engine(Repo, RefName, EnginePort, Data) ->
    Key = ref_heads_key(Repo, RefName),
    case engine_kv_get(EnginePort, <<"ref_heads">>, Key) of
        {ok, undefined} ->
            {ok, Data#data{head_raw = ?ZERO32, seq = 0, log_tip_raw = ?ZERO32}};
        {ok, ValBin} ->
            try cbor_decode(ValBin) of
                #{0 := {bytes, HeadRaw}, 1 := Seq, 2 := {bytes, LogTipRaw}} ->
                    {ok, Data#data{head_raw = HeadRaw, seq = Seq, log_tip_raw = LogTipRaw}};
                _ ->
                    {error, corrupt_ref_head}
            catch
                _:Reason -> {error, {corrupt_ref_head, Reason}}
            end;
        {error, _} = Err ->
            Err
    end.

execute_cas(UpdateMap, #data{repo = Repo, ref_name = RefName, shard = Shard, head_raw = HeadRaw, seq = Seq} = Data) ->
    ExpSeq = get_u(UpdateMap, <<"expected_seq">>, expected_seq, Seq),
    ExpHeadOpt = get_u(UpdateMap, <<"expected_head">>, expected_head, undefined),
    ExpHeadCheck = case ExpHeadOpt of
        undefined -> true;
        null -> true;
        none -> true;
        EH ->
            try parse_blake3(EH) of
                EHBin -> EHBin =:= HeadRaw
            catch
                _:_ -> false
            end
    end,
    if
        ExpSeq =/= Seq ->
            {{error, {cas_mismatch, #{
                current_seq => Seq,
                current_head => format_blake3(HeadRaw)
            }}}, Data};
        not ExpHeadCheck ->
            {{error, {cas_mismatch, #{
                current_seq => Seq,
                current_head => format_blake3(HeadRaw)
            }}}, Data};
        true ->
            case get_u(UpdateMap, <<"new_rev">>, new_rev, undefined) of
                undefined ->
                    {{error, missing_new_rev}, Data};
                NewRevInput ->
                    try parse_blake3(NewRevInput) of
                        NewRevRaw ->
                            Who = to_bin(get_u(UpdateMap, <<"who">>, who, <<"system">>)),
                            WhenNs = get_u(UpdateMap, <<"when_ns">>, when_ns, erlang:system_time(nanosecond)),
                            Reason = to_bin(get_u(UpdateMap, <<"reason">>, reason, <<"cas">>)),
                            Commit0 = #{
                                <<"repo">> => Repo,
                                <<"ref">> => RefName,
                                <<"expected_seq">> => Seq,
                                <<"new_rev">> => format_blake3(NewRevRaw),
                                <<"who">> => Who,
                                <<"when_ns">> => WhenNs,
                                <<"reason">> => Reason
                            },
                            Commit = case Seq > 0 of
                                true -> Commit0#{<<"expected_head">> => format_blake3(HeadRaw)};
                                false -> Commit0
                            end,
                            case wot_ref_writer:submit_cas(Shard, Commit) of
                                {ok, RowMap} ->
                                    NewSeq = maps:get(<<"seq">>, RowMap, Seq + 1),
                                    NewLogTip = parse_sha256_or_zero(
                                        maps:get(<<"entry_sha256">>, RowMap, ?ZERO32)
                                    ),
                                    Data1 = Data#data{
                                        head_raw = NewRevRaw,
                                        seq = NewSeq,
                                        log_tip_raw = NewLogTip
                                    },
                                    {ok, RowMap, Data1};
                                {error, _} = Err ->
                                    {Err, Data}
                            end
                    catch
                        _:BadRev -> {{error, {invalid_new_rev, BadRev}}, Data}
                    end
            end
    end.

format_head_map(#data{repo = Repo, ref_name = Ref, shard = Shard, head_raw = HeadRaw, seq = Seq, log_tip_raw = LogTipRaw}) ->
    #{
        repo => Repo,
        ref => Ref,
        shard => Shard,
        head => format_blake3(HeadRaw),
        seq => Seq,
        log_tip => format_sha256(LogTipRaw)
    }.

%%--------------------------------------------------------------------
%% Shared KV helpers over wot-engine
%%--------------------------------------------------------------------

-spec engine_kv_get(binary() | string(), binary()) -> {ok, binary() | undefined} | {error, term()}.
engine_kv_get(Part, Key) ->
    engine_kv_get(wot_engine_port, Part, Key).

-spec engine_kv_get(atom() | pid(), binary() | string(), binary()) -> {ok, binary() | undefined} | {error, term()}.
engine_kv_get(Port, Part, Key) when is_binary(Key) ->
    Req = #{
        <<"op">> => <<"kv_get">>,
        <<"part">> => to_bin(Part),
        <<"key_b64">> => base64:encode(Key)
    },
    case wot_port:call(Port, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"found">> := true, <<"val_b64">> := ValB64}}, _, _} ->
            {ok, base64:decode(ValB64)};
        {ok, #{<<"ok">> := true, <<"data">> := #{<<"found">> := false}}, _, _} ->
            {ok, undefined};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, Err};
        {error, _} = Err ->
            Err
    end.

-spec engine_kv_put(binary() | string(), binary(), binary()) -> ok | {error, term()}.
engine_kv_put(Part, Key, Val) ->
    engine_kv_put(wot_engine_port, Part, Key, Val).

-spec engine_kv_put(atom() | pid(), binary() | string(), binary(), binary()) -> ok | {error, term()}.
engine_kv_put(Port, Part, Key, Val) when is_binary(Key), is_binary(Val) ->
    Req = #{
        <<"op">> => <<"kv_put">>,
        <<"part">> => to_bin(Part),
        <<"key_b64">> => base64:encode(Key),
        <<"val_b64">> => base64:encode(Val)
    },
    case wot_port:call(Port, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true}, _, _} -> ok;
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} -> {error, Err};
        {error, _} = Err -> Err
    end.

-spec engine_kv_cas(binary() | string(), binary(), binary() | undefined, binary()) -> ok | {error, term()}.
engine_kv_cas(Part, Key, Expected, NewVal) ->
    engine_kv_cas(wot_engine_port, Part, Key, Expected, NewVal).

-spec engine_kv_cas(atom() | pid(), binary() | string(), binary(), binary() | undefined, binary()) ->
    ok | {error, term()}.
engine_kv_cas(Port, Part, Key, Expected, NewVal) when is_binary(Key), is_binary(NewVal) ->
    Req0 = #{
        <<"op">> => <<"kv_cas">>,
        <<"part">> => to_bin(Part),
        <<"key_b64">> => base64:encode(Key),
        <<"new_b64">> => base64:encode(NewVal)
    },
    Req = case Expected of
        undefined -> Req0;
        none -> Req0;
        ExpBin when is_binary(ExpBin) -> Req0#{<<"expected_b64">> => base64:encode(ExpBin)}
    end,
    case wot_port:call(Port, Req, <<>>, 10000) of
        {ok, #{<<"ok">> := true}, _, _} -> ok;
        {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"cas_mismatch">>} = Err}, _, _} ->
            {error, {cas_mismatch, Err}};
        {ok, #{<<"ok">> := false, <<"err">> := Err}, _, _} ->
            {error, Err};
        {error, _} = Err ->
            Err
    end.

%%--------------------------------------------------------------------
%% Shared §20.1 key builders & digest formatters
%%--------------------------------------------------------------------

-spec ref_heads_key(binary() | string(), binary() | string()) -> binary().
ref_heads_key(Repo, RefName) ->
    RepoBin = to_bin(Repo),
    RefBin = to_bin(RefName),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, RefBin),
    RepoLen = byte_size(RepoBin),
    <<Shard:8, RepoLen:16/big, RepoBin/binary, RefBin/binary>>.

-spec ref_logs_key(binary() | string(), binary() | string(), non_neg_integer()) -> binary().
ref_logs_key(Repo, RefName, Seq) ->
    RepoBin = to_bin(Repo),
    RefBin = to_bin(RefName),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, RefBin),
    RepoLen = byte_size(RepoBin),
    RefLen = byte_size(RefBin),
    <<Shard:8, RepoLen:16/big, RepoBin/binary, RefLen:16/big, RefBin/binary, Seq:64/big>>.

-spec main_seq_key(binary() | string(), non_neg_integer()) -> binary().
main_seq_key(Repo, MainSeq) ->
    RepoBin = to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    RepoLen = byte_size(RepoBin),
    <<Shard:8, RepoLen:16/big, RepoBin/binary, MainSeq:64/big>>.

-spec change_meta_key(binary() | string(), binary()) -> binary().
change_meta_key(Repo, ChangeId16) when byte_size(ChangeId16) =:= 16 ->
    RepoBin = to_bin(Repo),
    ChangeUuidBin = uuid16_to_hyphenated(ChangeId16),
    RefBin = <<"change/", ChangeUuidBin/binary>>,
    Shard = wot_ref_reg:shard_for_ref(RepoBin, RefBin),
    RepoLen = byte_size(RepoBin),
    <<Shard:8, RepoLen:16/big, RepoBin/binary, ChangeId16:16/binary>>.

-spec land_intent_key(binary() | string(), non_neg_integer()) -> binary().
land_intent_key(Repo, BatchId) ->
    RepoBin = to_bin(Repo),
    Shard = wot_ref_reg:shard_for_ref(RepoBin, <<"main">>),
    RepoLen = byte_size(RepoBin),
    <<Shard:8, RepoLen:16/big, RepoBin/binary, BatchId:64/big>>.

-spec flaky_checks_key(binary() | string(), binary() | string()) -> binary().
flaky_checks_key(Repo, CheckName) ->
    RepoBin = to_bin(Repo),
    CheckBin = to_bin(CheckName),
    RepoLen = byte_size(RepoBin),
    <<RepoLen:16/big, RepoBin/binary, CheckBin/binary>>.

-spec export_names_key(binary() | string(), binary() | string()) -> binary().
export_names_key(Repo, Name) ->
    RepoBin = to_bin(Repo),
    NameBin = to_bin(Name),
    RepoLen = byte_size(RepoBin),
    <<RepoLen:16/big, RepoBin/binary, NameBin/binary>>.

-spec review_comments_key(binary() | string(), binary(), binary(), non_neg_integer()) -> binary().
review_comments_key(Repo, ChangeId16, ThreadId16, Seq) ->
    RepoBin = to_bin(Repo),
    RepoLen = byte_size(RepoBin),
    <<RepoLen:16/big, RepoBin/binary, ChangeId16:16/binary, ThreadId16:16/binary, Seq:32/big>>.

uuid16_to_hyphenated(<<A:32, B:16, C:16, D:16, E:48>>) ->
    iolist_to_binary(io_lib:format(
        "~8.16.0b-~4.16.0b-~4.16.0b-~4.16.0b-~12.16.0b",
        [A, B, C, D, E]
    )).

-spec format_blake3(binary()) -> binary().
format_blake3(Raw) when byte_size(Raw) =:= 32 ->
    Hex = string:lowercase(binary:encode_hex(Raw)),
    <<"blake3:", Hex/binary>>;
format_blake3(<<"blake3:", _/binary>> = Prefixed) ->
    Prefixed.

-spec parse_blake3(binary() | string()) -> binary().
parse_blake3(Raw) when is_binary(Raw), byte_size(Raw) =:= 32 ->
    Raw;
parse_blake3(<<"blake3:", Hex:64/binary>>) ->
    binary:decode_hex(Hex);
parse_blake3(Hex) when is_binary(Hex), byte_size(Hex) =:= 64 ->
    binary:decode_hex(Hex);
parse_blake3(List) when is_list(List) ->
    parse_blake3(list_to_binary(List)).

parse_blake3_or_zero(Val) ->
    try parse_blake3(Val)
    catch _:_ -> ?ZERO32
    end.

-spec format_sha256(binary()) -> binary().
format_sha256(Raw) when byte_size(Raw) =:= 32 ->
    Hex = string:lowercase(binary:encode_hex(Raw)),
    <<"sha256:", Hex/binary>>;
format_sha256(<<"sha256:", _/binary>> = Prefixed) ->
    Prefixed.

-spec parse_sha256(binary() | string()) -> binary().
parse_sha256(Raw) when is_binary(Raw), byte_size(Raw) =:= 32 ->
    Raw;
parse_sha256(<<"sha256:", Hex:64/binary>>) ->
    binary:decode_hex(Hex);
parse_sha256(Hex) when is_binary(Hex), byte_size(Hex) =:= 64 ->
    binary:decode_hex(Hex);
parse_sha256(List) when is_list(List) ->
    parse_sha256(list_to_binary(List)).

parse_sha256_or_zero(Val) ->
    try parse_sha256(Val)
    catch _:_ -> ?ZERO32
    end.

%%--------------------------------------------------------------------
%% RFC 8949 §4.2.1 Core Deterministic CBOR codec
%%--------------------------------------------------------------------

-spec cbor_encode(term()) -> binary().
cbor_encode(Term) ->
    iolist_to_binary(cbor_encode_io(Term)).

cbor_encode_io(N) when is_integer(N), N >= 0, N =< 16#ffffffffffffffff ->
    cbor_head(0, N);
cbor_encode_io(N) when is_integer(N), N < 0, N >= -18446744073709551616 ->
    cbor_head(1, -1 - N);
cbor_encode_io({bytes, B}) when is_binary(B) ->
    [cbor_head(2, byte_size(B)), B];
cbor_encode_io(S) when is_binary(S) ->
    [cbor_head(3, byte_size(S)), S];
cbor_encode_io(false) ->
    <<16#f4>>;
cbor_encode_io(true) ->
    <<16#f5>>;
cbor_encode_io(List) when is_list(List) ->
    [cbor_head(4, length(List)) | [cbor_encode_io(Item) || Item <- List]];
cbor_encode_io(Map) when is_map(Map) ->
    Encoded = lists:map(
        fun({K, V}) ->
            {cbor_encode(K), cbor_encode(V)}
        end,
        maps:to_list(Map)
    ),
    Sorted = lists:sort(fun({KA, _}, {KB, _}) -> KA =< KB end, Encoded),
    check_no_dup_keys(Sorted),
    [cbor_head(5, length(Sorted)) | [[K, V] || {K, V} <- Sorted]];
cbor_encode_io(Other) ->
    erlang:error({unsupported_cbor_term, Other}).

check_no_dup_keys([]) -> ok;
check_no_dup_keys([_]) -> ok;
check_no_dup_keys([{K, _}, {K, _} | _]) -> erlang:error(duplicate_cbor_map_key);
check_no_dup_keys([_ | Rest]) -> check_no_dup_keys(Rest).

cbor_head(Major, Val) when Val =< 23 ->
    <<(Major bsl 5 bor Val):8>>;
cbor_head(Major, Val) when Val =< 16#ff ->
    <<(Major bsl 5 bor 24):8, Val:8>>;
cbor_head(Major, Val) when Val =< 16#ffff ->
    <<(Major bsl 5 bor 25):8, Val:16/big>>;
cbor_head(Major, Val) when Val =< 16#ffffffff ->
    <<(Major bsl 5 bor 26):8, Val:32/big>>;
cbor_head(Major, Val) ->
    <<(Major bsl 5 bor 27):8, Val:64/big>>.

-spec cbor_decode(binary()) -> term().
cbor_decode(Bin) when is_binary(Bin) ->
    {Val, Rest} = cbor_dec(Bin),
    case Rest of
        <<>> -> Val;
        _ -> erlang:error(cbor_trailing_bytes)
    end.

cbor_dec(<<Header:8, Rest/binary>>) ->
    Major = Header bsr 5,
    Ai = Header band 31,
    case Major of
        0 ->
            {Arg, Rest1} = cbor_dec_uint(Ai, Rest),
            {Arg, Rest1};
        1 ->
            {Arg, Rest1} = cbor_dec_uint(Ai, Rest),
            {-1 - Arg, Rest1};
        2 ->
            {Len, Rest1} = cbor_dec_uint(Ai, Rest),
            <<Bytes:Len/binary, Rest2/binary>> = Rest1,
            {{bytes, Bytes}, Rest2};
        3 ->
            {Len, Rest1} = cbor_dec_uint(Ai, Rest),
            <<Str:Len/binary, Rest2/binary>> = Rest1,
            {Str, Rest2};
        4 ->
            {Len, Rest1} = cbor_dec_uint(Ai, Rest),
            cbor_dec_array(Len, Rest1, []);
        5 ->
            {Len, Rest1} = cbor_dec_uint(Ai, Rest),
            cbor_dec_map(Len, Rest1, undefined, #{});
        7 when Ai =:= 20 ->
            {false, Rest};
        7 when Ai =:= 21 ->
            {true, Rest};
        _ ->
            erlang:error({unsupported_cbor_header, Major, Ai})
    end;
cbor_dec(<<>>) ->
    erlang:error(cbor_unexpected_eof).

cbor_dec_uint(Ai, Rest) when Ai =< 23 ->
    {Ai, Rest};
cbor_dec_uint(24, <<V:8, Rest/binary>>) when V >= 24 ->
    {V, Rest};
cbor_dec_uint(25, <<V:16/big, Rest/binary>>) when V > 16#ff ->
    {V, Rest};
cbor_dec_uint(26, <<V:32/big, Rest/binary>>) when V > 16#ffff ->
    {V, Rest};
cbor_dec_uint(27, <<V:64/big, Rest/binary>>) when V > 16#ffffffff ->
    {V, Rest};
cbor_dec_uint(Ai, _Rest) ->
    erlang:error({cbor_invalid_uint, Ai}).

cbor_dec_array(0, Rest, Acc) ->
    {lists:reverse(Acc), Rest};
cbor_dec_array(N, Bin, Acc) ->
    {Elem, Rest} = cbor_dec(Bin),
    cbor_dec_array(N - 1, Rest, [Elem | Acc]).

cbor_dec_map(0, Rest, _PrevKeyBytes, Acc) ->
    {Acc, Rest};
cbor_dec_map(N, Bin, PrevKeyBytes, Acc) ->
    {K, Rest1} = cbor_dec(Bin),
    KeyBytesLen = byte_size(Bin) - byte_size(Rest1),
    <<KeyBytes:KeyBytesLen/binary, _/binary>> = Bin,
    case PrevKeyBytes of
        undefined -> ok;
        Prev when Prev < KeyBytes -> ok;
        _ -> erlang:error(cbor_unsorted_or_duplicate_key)
    end,
    {V, Rest2} = cbor_dec(Rest1),
    cbor_dec_map(N - 1, Rest2, KeyBytes, Acc#{K => V}).

%%--------------------------------------------------------------------
%% Misc helpers
%%--------------------------------------------------------------------

get_u(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.

-spec to_bin(binary() | string() | atom()) -> binary().
to_bin(B) when is_binary(B) -> B;
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8).
