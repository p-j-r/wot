%%%-------------------------------------------------------------------
%%% @doc Wave 5 Common Test suite: `eh` §2.2 IPC framing, PropEr
%%% adversarial resilience against `wot_port` & live `wot-engine`,
%%% and multi-chunk `bao_chunk` streaming + corruption detection.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_ipc_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").
-include_lib("proper/include/proper.hrl").

-export([
    all/0,
    init_per_suite/1,
    end_per_suite/1,
    init_per_testcase/2,
    end_per_testcase/2
]).

-export([
    t_proper_frame_splits_and_malformed/1,
    t_proper_live_port_reset_and_reuse/1,
    t_bao_multichunk_streaming_and_corruption/1
]).

-define(MAX_CONTROL, 4194304). %% 4 MiB

all() ->
    [
        t_proper_frame_splits_and_malformed,
        t_proper_live_port_reset_and_reuse,
        t_bao_multichunk_streaming_and_corruption
    ].

init_per_suite(Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    Config.

end_per_suite(_Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    ok.

init_per_testcase(_TC, Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    Config.

end_per_testcase(_TC, _Config) ->
    wot_ct_helpers:stop_lingering_apps(),
    ok.

%%--------------------------------------------------------------------
%% 1. PropEr pure framing: splits, truncations, >4MiB, <<131,80,...>> ETF
%%--------------------------------------------------------------------

t_proper_frame_splits_and_malformed(_Config) ->
    Prop = ?FORALL(
        {FrameSpecs, SplitSeeds},
        {non_empty(list(gen_frame_spec())), non_empty(list(choose(1, 97)))},
        begin
            EncodedFrames = [
                {Hdr, Pay, wot_port:encode_frame(Hdr, Pay)}
                || {Hdr, Pay} <- FrameSpecs
            ],
            Stream = iolist_to_binary([Bin || {_, _, Bin} <- EncodedFrames]),
            Chunks = split_by_sizes(Stream, SplitSeeds),
            Expected = [{Hdr, Pay} || {Hdr, Pay, _} <- EncodedFrames],
            DecodedPort = feed_chunks_port(Chunks, <<>>, []),
            DecodedWire = feed_chunks_wire(Chunks, <<>>, []),

            %% Truncation check on the first frame
            {_, _, FirstBin} = hd(EncodedFrames),
            TruncOk = case byte_size(FirstBin) > 1 of
                true ->
                    Cut = (hd(SplitSeeds) rem (byte_size(FirstBin) - 1)) + 1,
                    <<Prefix:Cut/binary, _/binary>> = FirstBin,
                    case wot_port:decode_frame_prefix(Prefix) of
                        {more, Need} when Need > 0 -> true;
                        _ -> false
                    end;
                false ->
                    true
            end,

            (DecodedPort =:= Expected) andalso (DecodedWire =:= Expected) andalso TruncOk
        end
    ),
    ?assertEqual(true, proper:quickcheck(Prop, [{numtests, 120}, quiet])),

    %% Malicious >4 MiB and compressed ETF <<131, 80, ...>> property
    BadProp = ?FORALL(
        {BadLen, EtfTerm, JsonTail},
        {choose(?MAX_CONTROL + 1, ?MAX_CONTROL + 2000000), gen_etf_term(), binary(16)},
        begin
            %% 1. Oversized length prefix (> 4 MiB)
            OversizedBin = <<BadLen:32/big, 2:32/big, "{}", 0:64>>,
            ResOverPort = wot_port:decode_frame_prefix(OversizedBin),
            ResOverWire = wot_api_sup:decode_frame(OversizedBin),

            %% 2. Compressed ETF <<131, 80, ...>> directly on wire
            EtfBin = term_to_binary(EtfTerm, [compressed]),
            <<131, 80, _/binary>> = EtfBin,
            ResEtfDirect = wot_port:decode_frame_prefix(EtfBin),
            ResEtfWireDirect = wot_api_sup:decode_frame(EtfBin),

            %% 3. ETF right after 4-byte length prefix
            ResEtfAfterLen = wot_port:decode_frame_prefix(<<64:32/big, EtfBin/binary>>),

            %% 4. ETF inside body after 8-byte header
            EtfLen = byte_size(EtfBin) + byte_size(JsonTail),
            FrameLen = 4 + EtfLen,
            ResEtfBody = wot_port:decode_frame_prefix(
                <<FrameLen:32/big, EtfLen:32/big, EtfBin/binary, JsonTail/binary>>
            ),

            (ResOverPort =:= {error, frame_too_large}) andalso
            (ResOverWire =:= {error, frame_too_large}) andalso
            (ResEtfDirect =:= {error, erlang_etf}) andalso
            (ResEtfWireDirect =:= {error, erlang_etf}) andalso
            (ResEtfAfterLen =:= {error, erlang_etf}) andalso
            (ResEtfBody =:= {error, erlang_etf})
        end
    ),
    ?assertEqual(true, proper:quickcheck(BadProp, [{numtests, 120}, quiet])),
    ok.

%%--------------------------------------------------------------------
%% 2. PropEr live `wot_port` & live `wot-engine` subprocess reset + reuse
%%--------------------------------------------------------------------

t_proper_live_port_reset_and_reuse(Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    DataDir = filename:join(PrivDir, "engine_ipc_live"),
    PortName = wot_ipc_live_port,
    {ok, Pid} = wot_port:start_engine(#{name => PortName, data_dir => DataDir}),
    CounterRef = atomics:new(1, [{signed, false}]),
    try
        ok = verify_engine_kv_roundtrip(Pid, <<"init_0">>),

        Prop = ?FORALL(
            {FaultKind, SplitStep, OversizeExtra, Term},
            {elements([oversized_inbound, etf_inbound, truncated_reset, arbitrary_split_raw]),
             choose(1, 23),
             choose(1, 100000),
             gen_etf_term()},
            begin
                Idx = atomics:add_get(CounterRef, 1, 1),
                Tag = <<"k-", (integer_to_binary(Idx))/binary>>,
                case FaultKind of
                    oversized_inbound ->
                        OverLen = ?MAX_CONTROL + OversizeExtra,
                        BadFrame = <<OverLen:32/big, 2:32/big, "{}", 0:64>>,
                        ok = inject_bad_port_bytes(Pid, BadFrame),
                        ok =:= verify_engine_kv_roundtrip(Pid, Tag);
                    etf_inbound ->
                        Etf = term_to_binary(Term, [compressed]),
                        <<131, 80, _/binary>> = Etf,
                        ok = inject_bad_port_bytes(Pid, Etf),
                        ok =:= verify_engine_kv_roundtrip(Pid, Tag);
                    truncated_reset ->
                        Valid = wot_port:encode_frame(#{<<"ok">> => true, <<"data">> => #{}}, <<>>),
                        Cut = max(1, byte_size(Valid) div 2),
                        <<Partial:Cut/binary, _/binary>> = Valid,
                        OsPort = extract_os_port(Pid),
                        Pid ! {OsPort, {data, Partial}},
                        ok = wot_port:reset(Pid),
                        ok =:= verify_engine_kv_roundtrip(Pid, Tag);
                    arbitrary_split_raw ->
                        verify_raw_engine_split_and_bad_frames(DataDir, SplitStep, OversizeExtra, Term, Tag)
                end
            end
        ),
        ?assertEqual(true, proper:quickcheck(Prop, [{numtests, 36}, quiet])),

        %% Also check client-side >4 MiB refusal leaves port completely clean
        TooBig = binary:copy(<<$x>>, ?MAX_CONTROL + 17),
        {error, {frame_too_large, stream_chunk, _}} =
            wot_port:call(Pid, #{<<"op">> => <<"kv_put">>, <<"part">> => <<"repos">>}, TooBig, 5000),
        ok = verify_engine_kv_roundtrip(Pid, <<"after_too_big">>)
    after
        wot_port:stop(Pid)
    end,
    ok.

%%--------------------------------------------------------------------
%% 3. Multi-chunk `bao_chunk` streaming (>=64 KiB & multi-MiB) + corrupt ChunkIdx
%%--------------------------------------------------------------------

t_bao_multichunk_streaming_and_corruption(Config) ->
    PrivDir = proplists:get_value(priv_dir, Config),
    DataDir = filename:join(PrivDir, "engine_bao"),
    {ok, Pid} = wot_port:start_engine(#{name => wot_ipc_bao_port, data_dir => DataDir}),
    try
        %% Case A: >= 64 KiB (200 KiB raw payload wrapped as BlobInline CBOR -> 4 Bao chunks)
        SmallRaw = deterministic_bytes(200000, 11),
        SmallCbor = wot_ct_helpers:encode_blob_inline_cbor(SmallRaw),
        {_RootSmall, SmallObjId, SmallPkts} = wot_ct_helpers:bao_encode_chunks(SmallCbor),
        ?assert(length(SmallPkts) >= 4),
        ok = upload_via_chunks(Pid, SmallObjId, byte_size(SmallCbor), SmallPkts),
        {ok, DownloadedSmall} = download_via_chunks(Pid, SmallObjId),
        ?assertEqual(SmallCbor, DownloadedSmall),

        %% Corrupt chunk index 2 when streaming from engine -> verify detector identifies ChunkIdx=2
        TamperedDownloaded = flip_packet_byte(SmallPkts, 2, 100),
        {RootSmall32, _, _} = wot_ct_helpers:bao_encode_chunks(SmallCbor),
        ?assertEqual(
            {error, {corrupt_chunk, 2}},
            wot_ct_helpers:bao_verify_chunks(RootSmall32, byte_size(SmallCbor), TamperedDownloaded)
        ),

        %% Case B: Large multi-megabyte stream (2.6 MiB -> 42 Bao chunks of 64 KiB)
        BigRaw = deterministic_bytes(2600000, 37),
        BigCbor = wot_ct_helpers:encode_blob_inline_cbor(BigRaw),
        {RootBig32, BigObjId, BigPkts} = wot_ct_helpers:bao_encode_chunks(BigCbor),
        ?assert(length(BigPkts) >= 40),
        ok = upload_via_chunks(Pid, BigObjId, byte_size(BigCbor), BigPkts),
        {ok, DownloadedBig} = download_via_chunks(Pid, BigObjId),
        ?assertEqual(BigCbor, DownloadedBig),
        ?assertEqual({ok, BigCbor}, wot_ct_helpers:bao_verify_chunks(RootBig32, byte_size(BigCbor), BigPkts)),

        %% Case C: Corrupt ChunkIdx=20 during upload to live `wot-engine` -> exact ChunkIdx error & abort
        BadRaw = deterministic_bytes(1600000, 73),
        BadCbor = wot_ct_helpers:encode_blob_inline_cbor(BadRaw),
        {_, BadObjId, BadPkts} = wot_ct_helpers:bao_encode_chunks(BadCbor),
        ?assert(length(BadPkts) > 22),
        {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
            Pid,
            #{<<"op">> => <<"put_obj_start">>, <<"id">> => BadObjId, <<"total_len">> => byte_size(BadCbor)},
            <<>>,
            15000
        ),
        lists:foreach(
            fun(Idx) ->
                Pkt = lists:nth(Idx + 1, BadPkts),
                {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
                    Pid,
                    #{<<"op">> => <<"put_obj_chunk">>, <<"id">> => BadObjId, <<"chunk_idx">> => Idx},
                    Pkt,
                    15000
                )
            end,
            lists:seq(0, 19)
        ),
        CorruptChunk20 = tamper_bao_packet_data(lists:nth(21, BadPkts), 120),
        {ok, #{<<"ok">> := false, <<"err">> := Err20}, _, _} = wot_port:call(
            Pid,
            #{<<"op">> => <<"put_obj_chunk">>, <<"id">> => BadObjId, <<"chunk_idx">> => 20},
            CorruptChunk20,
            15000
        ),
        Details20 = maps:get(<<"details">>, Err20, #{}),
        ?assertEqual(20, maps:get(<<"chunk_idx">>, Details20)),

        %% Subsequent chunk / end must fail because engine discarded the corrupted upload
        {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"not_found">>}}, _, _} =
            wot_port:call(
                Pid,
                #{<<"op">> => <<"put_obj_chunk">>, <<"id">> => BadObjId, <<"chunk_idx">> => 21},
                lists:nth(22, BadPkts),
                15000
            ),
        {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"not_found">>}}, _, _} =
            wot_port:call(Pid, #{<<"op">> => <<"put_obj_end">>, <<"id">> => BadObjId}, <<>>, 15000),
        {ok, #{<<"ok">> := false, <<"err">> := #{<<"code">> := <<"missing_object">>}}, _, _} =
            wot_port:call(Pid, #{<<"op">> => <<"get_obj_start">>, <<"id">> => BadObjId}, <<>>, 15000)
    after
        wot_port:stop(Pid)
    end,
    ok.

%%--------------------------------------------------------------------
%% Helpers
%%--------------------------------------------------------------------

gen_frame_spec() ->
    ?LET(
        {K, V, Pay},
        {elements([<<"op">>, <<"req_id">>, <<"key">>]),
         non_empty(binary(8)),
         resize(512, binary())},
        {#{<<"v">> => 1, K => safe_utf8(V)}, Pay}
    ).

safe_utf8(Bin) ->
    iolist_to_binary([[$a + (B rem 26)] || <<B>> <= Bin]).

gen_etf_term() ->
    ?LET(
        N,
        choose(20, 80),
        {malicious_etf, list_to_atom("atom_" ++ integer_to_list(N)), lists:duplicate(N, 42)}
    ).

split_by_sizes(<<>>, _Seeds) ->
    [];
split_by_sizes(Bin, []) ->
    split_by_sizes(Bin, [7, 13, 3]);
split_by_sizes(Bin, [S | Rest]) ->
    Take = min(byte_size(Bin), max(1, S)),
    <<Chunk:Take/binary, Tail/binary>> = Bin,
    [Chunk | split_by_sizes(Tail, Rest ++ [S])].

feed_chunks_port([], <<>>, Acc) ->
    lists:reverse(Acc);
feed_chunks_port([], Buf, Acc) ->
    {incomplete, Buf, Acc};
feed_chunks_port([C | Rest], Buf, Acc) ->
    {Acc1, Buf1} = drain_all_port(<<Buf/binary, C/binary>>, Acc),
    feed_chunks_port(Rest, Buf1, Acc1).

drain_all_port(Buf, Acc) ->
    case wot_port:decode_frame_prefix(Buf) of
        {ok, Frame, Tail} -> drain_all_port(Tail, [Frame | Acc]);
        {more, _} -> {Acc, Buf};
        {error, Reason} -> {error, Reason, Buf}
    end.

feed_chunks_wire([], <<>>, Acc) ->
    lists:reverse(Acc);
feed_chunks_wire([], Buf, Acc) ->
    {incomplete, Buf, Acc};
feed_chunks_wire([C | Rest], Buf, Acc) ->
    {Acc1, Buf1} = drain_all_wire(<<Buf/binary, C/binary>>, Acc),
    feed_chunks_wire(Rest, Buf1, Acc1).

drain_all_wire(Buf, Acc) ->
    case wot_api_sup:decode_frame(Buf) of
        {ok, HdrMap, Pay, Tail} -> drain_all_wire(Tail, [{HdrMap, Pay} | Acc]);
        more -> {Acc, Buf};
        {error, Reason} -> {error, Reason, Buf}
    end.

extract_os_port(Pid) ->
    StateTuple = sys:get_state(Pid),
    [P | _] = [E || E <- tuple_to_list(StateTuple), is_port(E)],
    P.

inject_bad_port_bytes(Pid, BadBytes) ->
    %% Launch a short concurrent reader or trigger via idle decode:
    %% `wot_port` decodes inbound `{Port, {data, Bytes}}` synchronously in `drain_frames`.
    OsPort = extract_os_port(Pid),
    Pid ! {OsPort, {data, BadBytes}},
    %% Synchronize with `sys:get_state(Pid)` so `drain_frames` has processed BadBytes and respawned
    _ = sys:get_state(Pid),
    ok.

verify_engine_kv_roundtrip(Pid, Key) ->
    FullKey = <<"ipc/", Key/binary>>,
    case wot_ref:engine_kv_put(Pid, <<"repos">>, FullKey, Key) of
        ok ->
            case wot_ref:engine_kv_get(Pid, <<"repos">>, FullKey) of
                {ok, Key} -> ok;
                Other -> {unexpected_get, Other}
            end;
        Other ->
            {unexpected_put, Other}
    end.

verify_raw_engine_split_and_bad_frames(DataDir, SplitStep, OversizeExtra, Term, Tag) ->
    EngineBin = wot_port:engine_bin(),
    Unique = "run_" ++ integer_to_list(erlang:unique_integer([positive, monotonic])),
    RawDir = filename:join([filename:dirname(DataDir), "engine_raw_probe", Unique]),
    ok = filelib:ensure_dir(filename:join(RawDir, ".keep")),
    Args = ["--store", RawDir],
    P = open_port({spawn_executable, EngineBin}, [{args, Args}, binary, stream, exit_status, use_stdio, hide]),
    try
        %% Split a real kv_put frame arbitrarily across stdin writes to live wot-engine
        Key = <<"rawsplit/", Tag/binary>>,
        PutFrame = wot_port:encode_frame(#{
            <<"v">> => 1,
            <<"req_id">> => <<"r1">>,
            <<"op">> => <<"kv_put">>,
            <<"part">> => <<"repos">>,
            <<"key_b64">> => base64:encode(Key),
            <<"val_b64">> => base64:encode(Tag)
        }, <<>>),
        lists:foreach(
            fun(Slice) -> true = port_command(P, Slice) end,
            split_by_sizes(PutFrame, [SplitStep, SplitStep + 3, 5])
        ),
        {ok, #{<<"ok">> := true}} = recv_raw_frame(P, <<>>),

        %% Now send malicious compressed ETF <<131, 80, ...>> (or oversized >4MiB) directly to live wot-engine
        Etf = term_to_binary(Term, [compressed]),
        <<131, 80, _/binary>> = Etf,
        BadHeader = case (SplitStep rem 2) =:= 0 of
            true -> <<(?MAX_CONTROL + OversizeExtra):32/big, 2:32/big, "{}">>;
            false -> Etf
        end,
        true = port_command(P, BadHeader),
        ClosedCleanly = wait_raw_port_reject_or_exit(P, 3000),
        ClosedCleanly
    after
        try port_close(P) catch _:_ -> ok end
    end.

recv_raw_frame(Port, Buf) ->
    receive
        {Port, {data, Chunk}} ->
            Buf1 = <<Buf/binary, Chunk/binary>>,
            case wot_port:decode_frame_prefix(Buf1) of
                {ok, {Map, _Pay}, _Tail} -> {ok, Map};
                {more, _} -> recv_raw_frame(Port, Buf1);
                {error, Reason} -> {error, Reason}
            end;
        {Port, {exit_status, Status}} ->
            {exit_status, Status}
    after 5000 ->
        {error, timeout}
    end.

wait_raw_port_reject_or_exit(Port, TimeoutMs) ->
    receive
        {Port, {data, _Chunk}} ->
            %% Engine either writes structured error JSON or closes on fatal framing error
            true;
        {Port, {exit_status, _Status}} ->
            true
    after TimeoutMs ->
        false
    end.

upload_via_chunks(Pid, ObjId, TotalLen, Pkts) ->
    {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
        Pid,
        #{<<"op">> => <<"put_obj_start">>, <<"id">> => ObjId, <<"total_len">> => TotalLen},
        <<>>,
        15000
    ),
    lists:foreach(
        fun({Idx, Pkt}) ->
            {ok, #{<<"ok">> := true}, _, _} = wot_port:call(
                Pid,
                #{<<"op">> => <<"put_obj_chunk">>, <<"id">> => ObjId, <<"chunk_idx">> => Idx},
                Pkt,
                15000
            )
        end,
        lists:zip(lists:seq(0, length(Pkts) - 1), Pkts)
    ),
    {ok, #{<<"ok">> := true, <<"data">> := #{<<"id">> := ObjId}}, _, _} =
        wot_port:call(Pid, #{<<"op">> => <<"put_obj_end">>, <<"id">> => ObjId}, <<>>, 15000),
    ok.

download_via_chunks(Pid, ObjId) ->
    {ok, #{<<"ok">> := true, <<"data">> := #{<<"total_len">> := TotalLen, <<"chunks">> := Count}}, _, _} =
        wot_port:call(Pid, #{<<"op">> => <<"get_obj_start">>, <<"id">> => ObjId}, <<>>, 15000),
    Packets = [
        begin
            {ok, #{<<"ok">> := true}, Pkt, _} =
                wot_port:call(Pid, #{<<"op">> => <<"get_obj_chunk">>, <<"id">> => ObjId, <<"chunk_idx">> => Idx}, <<>>, 15000),
            Pkt
        end
        || Idx <- lists:seq(0, Count - 1)
    ],
    {ok, #{<<"ok">> := true}, _, _} =
        wot_port:call(Pid, #{<<"op">> => <<"get_obj_end">>, <<"id">> => ObjId}, <<>>, 15000),
    Root32 = wot_ref:parse_blake3(ObjId),
    wot_ct_helpers:bao_verify_chunks(Root32, TotalLen, Packets).

flip_packet_byte(Pkts, Idx, DataOffset) ->
    lists:map(
        fun({I, P}) ->
            case I =:= Idx of
                true -> tamper_bao_packet_data(P, DataOffset);
                false -> P
            end
        end,
        lists:zip(lists:seq(0, length(Pkts) - 1), Pkts)
    ).

tamper_bao_packet_data(<<Flag:8, ChunkIdx:64/big, ProofLen:32/big, Proof:ProofLen/binary, Data/binary>>, Offset) ->
    Pos = min(Offset, byte_size(Data) - 1),
    <<Before:Pos/binary, Byte:8, After/binary>> = Data,
    BadByte = Byte bxor 16#ff,
    <<Flag:8, ChunkIdx:64/big, ProofLen:32/big, Proof/binary, Before/binary, BadByte:8, After/binary>>.

deterministic_bytes(Size, Seed) ->
    Block = iolist_to_binary([((I * 31 + Seed) band 16#ff) || I <- lists:seq(0, 4095)]),
    Full = Size div 4096,
    Rem = Size rem 4096,
    <<RemPart:Rem/binary, _/binary>> = Block,
    iolist_to_binary([binary:copy(Block, Full), RemPart]).
