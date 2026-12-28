%%%-------------------------------------------------------------------
%%% @doc Unit tests for shared strict canonical CBOR (`wot_cbor`),
%%% shared §2.2 wire frame codec + `safe_error_code/1` (`wot_frame`),
%%% delegation parity (`wot_ref`, `wot_grant`, `wot_port`, `wot_api_sup`),
%%% and retired `wot_port:git_bin/0` removal.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_cbor_frame_tests).

-include_lib("eunit/include/eunit.hrl").

%%--------------------------------------------------------------------
%% 1. Canonical RFC 8949 §4.2.1 CBOR Round-Trips & Key Sorting
%%--------------------------------------------------------------------

cbor_canonical_roundtrip_and_sorting_test() ->
    IntBoundaries = [
        0, 1, 23, 24, 255, 256, 65535, 65536,
        16#ffffffff, 16#100000000, 16#ffffffffffffffff,
        -1, -24, -25, -256, -257, -65536, -65537,
        -16#100000000, -16#100000001, -18446744073709551616
    ],
    lists:foreach(
        fun(N) ->
            Bin = wot_cbor:encode(N),
            ?assertEqual(N, wot_cbor:decode(Bin)),
            ?assertEqual(Bin, wot_ref:cbor_encode(N)),
            ?assertEqual(N, wot_ref:cbor_decode(Bin))
        end,
        IntBoundaries
    ),

    Complex = #{
        0 => true,
        1 => false,
        2 => {bytes, <<0, 1, 2, 255>>},
        10 => <<"hello">>,
        100 => <<"unicode: λ🚀"/utf8>>,
        -1 => [0, -24, {bytes, <<>>}, <<>>, #{<<"b">> => 1, <<"aa">> => 2}]
    },
    Encoded = wot_cbor:encode(Complex),
    ?assertEqual(Complex, wot_cbor:decode(Encoded)),
    ?assertEqual(Encoded, wot_ref:cbor_encode(Complex)),

    %% RFC 8949 §4.2.1 bytewise lexicographic order of encoded keys:
    %% `10` (<<10>>) < `100` (<<24,100>>) < `-1` (<<16#20>>) < `"b"` (<<16#61,$b>>) < `"aa"` (<<16#62,$a,$a>>)
    OrderMap = #{<<"aa">> => 5, <<"b">> => 4, -1 => 3, 100 => 2, 10 => 1},
    ExpectedBytes = <<
        16#a5,
        10, 1,
        24, 100, 2,
        16#20, 3,
        16#61, "b", 4,
        16#62, "aa", 5
    >>,
    ?assertEqual(ExpectedBytes, wot_cbor:encode(OrderMap)),
    ?assertEqual(OrderMap, wot_cbor:decode(ExpectedBytes)).

%%--------------------------------------------------------------------
%% 2. Strict Rejection of Non-Canonical CBOR Encodings
%%--------------------------------------------------------------------

cbor_rejects_non_minimal_integers_and_lengths_test() ->
    NonMinimalPayloads = [
        %% Non-minimal Major 0 unsigned ints
        <<24, 0>>,
        <<24, 23>>,
        <<25, 0, 23>>,
        <<25, 0, 255>>,
        <<26, 0, 0, 255, 255>>,
        <<27, 0, 0, 0, 0, 255, 255, 255, 255>>,
        %% Non-minimal Major 1 negative ints
        <<16#38, 0>>,
        <<16#38, 23>>,
        <<16#39, 0, 255>>,
        <<16#3a, 0, 0, 255, 255>>,
        <<16#3b, 0, 0, 0, 0, 255, 255, 255, 255>>,
        %% Non-minimal lengths on bstr, tstr, array, map
        <<16#58, 1, $x>>,
        <<16#78, 1, $x>>,
        <<16#98, 0>>,
        <<16#b8, 0>>
    ],
    lists:foreach(
        fun(Bad) ->
            ?assertError({cbor_invalid_uint, _}, wot_cbor:decode(Bad)),
            ?assertError({cbor_invalid_uint, _}, wot_ref:cbor_decode(Bad))
        end,
        NonMinimalPayloads
    ).

cbor_rejects_unsorted_and_duplicate_map_keys_test() ->
    %% Unsorted integer keys: 1 before 0
    ?assertError(cbor_unsorted_or_duplicate_key, wot_cbor:decode(<<16#a2, 1, 10, 0, 20>>)),
    %% Unsorted text keys: "aa" (0x626161) before "b" (0x6162)
    ?assertError(
        cbor_unsorted_or_duplicate_key,
        wot_cbor:decode(<<16#a2, 16#62, "aa", 1, 16#61, "b", 2>>)
    ),
    %% Duplicate integer keys: 1 and 1
    ?assertError(cbor_unsorted_or_duplicate_key, wot_cbor:decode(<<16#a2, 1, 10, 1, 20>>)),
    %% Duplicate text keys: "k" and "k"
    ?assertError(
        cbor_unsorted_or_duplicate_key,
        wot_cbor:decode(<<16#a2, 16#61, "k", 1, 16#61, "k", 2>>)
    ).

cbor_rejects_indefinite_trailing_invalid_utf8_and_truncated_test() ->
    %% Indefinite-length bstr / tstr / array / map (Ai = 31)
    ?assertError({cbor_indefinite_length, 2}, wot_cbor:decode(<<16#5f, 16#ff>>)),
    ?assertError({cbor_indefinite_length, 3}, wot_cbor:decode(<<16#7f, 16#ff>>)),
    ?assertError({cbor_indefinite_length, 4}, wot_cbor:decode(<<16#9f, 16#ff>>)),
    ?assertError({cbor_indefinite_length, 5}, wot_cbor:decode(<<16#bf, 16#ff>>)),

    %% Trailing bytes
    Valid = wot_cbor:encode(#{0 => <<"ok">>, 1 => [1, 2]}),
    ?assertError(cbor_trailing_bytes, wot_cbor:decode(<<Valid/binary, 0>>)),
    ?assertError(cbor_trailing_bytes, wot_cbor:decode(<<Valid/binary, 16#f5>>)),

    %% Invalid UTF-8 in Major 3 (both encode and decode)
    ?assertError(cbor_invalid_utf8, wot_cbor:encode(<<16#ff, 16#fe>>)),
    ?assertError(cbor_invalid_utf8, wot_cbor:decode(<<16#62, 16#ff, 16#fe>>)),

    %% Empty and truncated payloads
    ?assertError(cbor_unexpected_eof, wot_cbor:decode(<<>>)),
    ?assertError(cbor_unexpected_eof, wot_cbor:decode(<<24>>)),
    ?assertError(cbor_unexpected_eof, wot_cbor:decode(<<25, 1>>)),
    ?assertError(cbor_unexpected_eof, wot_cbor:decode(<<16#44, 1, 2>>)),
    ?assertError(cbor_unexpected_eof, wot_cbor:decode(<<16#64, "ab">>)),
    ?assertError(cbor_unexpected_eof, wot_cbor:decode(<<16#82, 1>>)),

    %% Unsupported tags / floats / reserved Ai
    ?assertError({unsupported_cbor_header, 6, 0}, wot_cbor:decode(<<16#c0, 0>>)),
    ?assertError({unsupported_cbor_header, 7, 27}, wot_cbor:decode(<<16#fb, 0:64>>)),
    ?assertError({cbor_invalid_uint, 28}, wot_cbor:decode(<<28>>)).

grant_cbor_uses_strict_canonical_cbor_test() ->
    GrantIn = #{
        repos => [<<"repo_b">>, <<"repo_a">>],
        ro => [<<"src">>],
        rw => [<<"src/app">>],
        deny => [<<"src/secret">>],
        cli_allow => [<<"st">>, <<"diff">>],
        allow_owners_approval => false
    },
    Encoded = wot_grant:encode_cbor(GrantIn),
    {ok, Decoded} = wot_grant:decode_cbor(Encoded),
    ?assertEqual([<<"repo_a">>, <<"repo_b">>], maps:get(repos, Decoded)),
    %% Trailing byte on grant_cbor is rejected
    ?assertEqual({error, invalid_grant}, wot_grant:decode_cbor(<<Encoded/binary, 0>>)),
    %% Non-minimal map header on grant_cbor is rejected
    <<16#a6, Body/binary>> = Encoded,
    NonMinimalGrant = <<16#b8, 6, Body/binary>>,
    ?assertEqual({error, invalid_grant}, wot_grant:decode_cbor(NonMinimalGrant)).

%%--------------------------------------------------------------------
%% 3. Shared §2.2 Wire Frame Codec (`wot_frame`) & `safe_error_code/1`
%%--------------------------------------------------------------------

frame_roundtrip_incremental_and_delegation_test() ->
    Hdr1 = #{<<"v">> => 1, <<"req_id">> => <<"r1">>, <<"op">> => <<"ping">>},
    Pay1 = <<"raw-binary-payload">>,
    Hdr2 = #{<<"v">> => 1, <<"req_id">> => <<"r2">>, <<"ok">> => true},
    Pay2 = <<>>,

    F1 = wot_frame:encode(Hdr1, Pay1),
    F2 = wot_frame:encode(Hdr2, Pay2),
    ?assertEqual(F1, wot_port:encode_frame(Hdr1, Pay1)),
    ?assertEqual(F1, wot_api_sup:encode_frame(Hdr1, Pay1)),

    Combined = <<F1/binary, F2/binary>>,
    ?assertEqual({ok, {Hdr1, Pay1}, F2}, wot_frame:decode_prefix(Combined)),
    ?assertEqual({ok, Hdr1, Pay1, F2}, wot_frame:decode(Combined)),
    ?assertEqual({ok, {Hdr2, Pay2}, <<>>}, wot_port:decode_frame_prefix(F2)),
    ?assertEqual({ok, Hdr2, Pay2, <<>>}, wot_api_sup:decode_frame(F2)),

    %% Incremental / partial prefix behavior
    ?assertEqual({more, 4}, wot_frame:decode_prefix(<<>>)),
    ?assertEqual(more, wot_frame:decode(<<>>)),
    <<P3:3/binary, _/binary>> = F1,
    ?assertEqual({more, 1}, wot_frame:decode_prefix(P3)),
    ?assertEqual(more, wot_frame:decode(P3)),
    <<P6:6/binary, _/binary>> = F1,
    ?assertEqual({more, 2}, wot_frame:decode_prefix(P6)),
    <<P10:10/binary, _/binary>> = F1,
    ?assertMatch({more, Need} when Need > 0, wot_frame:decode_prefix(P10)),
    ?assertEqual(more, wot_frame:decode(P10)).

frame_bounds_malformed_and_etf_rejection_test() ->
    MaxControl = wot_frame:max_control_bytes(),
    MaxChunk = wot_frame:max_stream_chunk_bytes(),
    ?assertEqual(4194304, MaxControl),
    ?assertEqual(1048576, MaxChunk),

    %% Exact 1 MiB raw payload succeeds; 1 MiB + 1 fails
    Exact1M = binary:copy(<<$a>>, MaxChunk),
    Encoded1M = wot_frame:encode(#{<<"v">> => 1}, Exact1M),
    ?assertMatch({ok, #{<<"v">> := 1}, Exact1M, <<>>}, wot_frame:decode(Encoded1M)),

    Over1M = binary:copy(<<$a>>, MaxChunk + 1),
    ?assertError({frame_too_large, stream_chunk, 1048577}, wot_frame:encode(#{<<"v">> => 1}, Over1M)),

    %% Control frame > 4 MiB on encode & decode
    HugeJsonStr = binary:copy(<<$x>>, MaxControl),
    ?assertError(
        {frame_too_large, control_frame, _},
        wot_frame:encode(#{<<"big">> => HugeJsonStr}, <<>>)
    ),
    OverControlHdr = <<(MaxControl + 1):32/big, 2:32/big, "{}">>,
    ?assertEqual({error, frame_too_large}, wot_frame:decode_prefix(OverControlHdr)),
    ?assertEqual({error, frame_too_large}, wot_frame:decode(OverControlHdr)),

    %% RawLen > 1 MiB inside valid FrameLen <= 4 MiB rejected before reading body
    OverRawHdr = <<(4 + 2 + MaxChunk + 1):32/big, 2:32/big>>,
    ?assertEqual({error, frame_too_large}, wot_frame:decode_prefix(OverRawHdr)),
    ?assertEqual({error, frame_too_large}, wot_frame:decode(OverRawHdr)),

    %% Invalid lengths and non-map JSON headers
    ?assertEqual({error, invalid_frame}, wot_frame:decode(<<3:32/big>>)),
    ?assertEqual({error, invalid_frame}, wot_frame:decode(<<4:32/big, 0:32/big>>)),
    ?assertEqual({error, invalid_frame}, wot_frame:decode(<<8:32/big, 5:32/big, "12345">>)),
    ?assertEqual({error, invalid_frame}, wot_frame:decode(<<6:32/big, 2:32/big, "[]">>)),
    ?assertEqual({error, invalid_frame}, wot_frame:decode(<<6:32/big, 2:32/big, "{x">>)),

    %% Erlang External Term Format <<131, ...>> rejected at byte 0, byte 4, and byte 8
    Etf = term_to_binary({evil, atom}),
    ?assertEqual({error, erlang_etf}, wot_frame:decode(Etf)),
    ?assertEqual({error, erlang_etf}, wot_frame:decode(<<32:32/big, Etf/binary>>)),
    ?assertEqual(
        {error, erlang_etf},
        wot_frame:decode(<<(4 + byte_size(Etf)):32/big, (byte_size(Etf)):32/big, Etf/binary>>)
    ).

safe_error_code_and_retired_git_bin_test() ->
    Known = [
        {<<"not_found">>, not_found},
        {<<"cas_mismatch">>, cas_mismatch},
        {<<"missing_object">>, missing_object},
        {<<"grant_denied">>, grant_denied},
        {<<"acl_denied">>, acl_denied},
        {<<"unauthenticated">>, unauthenticated},
        {<<"purged">>, purged},
        {<<"lease_rejected">>, lease_rejected},
        {<<"purged_content_present">>, purged_content_present},
        {<<"path_invalid">>, path_invalid},
        {<<"case_collision">>, case_collision},
        {<<"size_limit_exceeded">>, size_limit_exceeded},
        {<<"exact_match_ambiguous">>, exact_match_ambiguous},
        {<<"exact_match_missing">>, exact_match_missing},
        {<<"ambiguous_prefix">>, ambiguous_prefix},
        {<<"waiting_on_parent">>, waiting_on_parent},
        {<<"check_failed">>, check_failed},
        {<<"owners_approval_missing">>, owners_approval_missing},
        {<<"enospc">>, enospc},
        {<<"frame_too_large">>, frame_too_large},
        {<<"brain_unreachable">>, brain_unreachable},
        {<<"windows_unsafe_path">>, windows_unsafe_path},
        {<<"user_session_required">>, user_session_required},
        {<<"hardware_key_required">>, hardware_key_required},
        {<<"capability_missing">>, capability_missing},
        {<<"attribution_mismatch">>, attribution_mismatch},
        {<<"not_implemented">>, not_implemented}
    ],
    lists:foreach(
        fun({Bin, Atom}) ->
            ?assertEqual(Atom, wot_frame:safe_error_code(Bin)),
            ?assertEqual(Atom, wot_frame:safe_error_code(Atom)),
            ?assertEqual({Atom, #{<<"code">> => Bin}}, wot_frame:map_engine_error(#{<<"code">> => Bin}))
        end,
        Known
    ),
    UnknownBin = <<"future_custom_wire_error_code">>,
    ?assertEqual(UnknownBin, wot_frame:safe_error_code(UnknownBin)),

    %% Verify retired `wot_port:git_bin/0` is no longer exported
    _ = code:ensure_loaded(wot_port),
    ?assertEqual(false, erlang:function_exported(wot_port, git_bin, 0)).
