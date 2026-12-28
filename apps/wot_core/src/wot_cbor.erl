%%%-------------------------------------------------------------------
%%% @doc Shared strict RFC 8949 §4.2.1 Core Deterministic CBOR codec.
%%%
%%% Canonical term mapping:
%%%   - `0 .. 16#ffffffffffffffff`               <-> Major 0 (unsigned int)
%%%   - `-18446744073709551616 .. -1`            <-> Major 1 (negative int)
%%%   - `{bytes, Bin}` (`is_binary(Bin)`)        <-> Major 2 (byte string)
%%%   - `TextBin` (`is_binary(TextBin)`, UTF-8)  <-> Major 3 (UTF-8 text string)
%%%   - `[Item, ...]`                            <-> Major 4 (array)
%%%   - `#{Key => Val, ...}`                     <-> Major 5 (deterministically sorted map)
%%%   - `false` | `true`                         <-> Major 7 (`16#f4` | `16#f5`)
%%%
%%% Strictly rejects on decode:
%%%   - Non-minimal integer / length encodings (RFC 8949 §4.2.1)
%%%   - Unsorted or duplicate encoded map keys (bytewise lexicographic order)
%%%   - Indefinite-length items (`Ai = 31`) and reserved `Ai` (`28..30`)
%%%   - Invalid UTF-8 in Major 3 text strings
%%%   - Unsupported major types / tags / floats / simple values
%%%   - Empty / truncated payloads, excessive nesting (> 64), and trailing bytes
%%% @end
%%%-------------------------------------------------------------------
-module(wot_cbor).

-export([
    encode/1,
    encode_io/1,
    decode/1
]).

-define(MAX_DEPTH, 64).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec encode(term()) -> binary().
encode(Term) ->
    iolist_to_binary(encode_io(Term)).

-spec encode_io(term()) -> iodata().
encode_io(Term) ->
    cbor_encode_io(Term, 0).

-spec decode(binary()) -> term().
decode(Bin) when is_binary(Bin) ->
    {Val, Rest} = cbor_dec(Bin, 0),
    case Rest of
        <<>> -> Val;
        _ -> erlang:error(cbor_trailing_bytes)
    end.

%%--------------------------------------------------------------------
%% Deterministic Encoder (RFC 8949 §4.2.1)
%%--------------------------------------------------------------------

cbor_encode_io(_Term, Depth) when Depth > ?MAX_DEPTH ->
    erlang:error(cbor_max_depth_exceeded);
cbor_encode_io(N, _Depth) when is_integer(N), N >= 0, N =< 16#ffffffffffffffff ->
    cbor_head(0, N);
cbor_encode_io(N, _Depth) when is_integer(N), N < 0, N >= -18446744073709551616 ->
    cbor_head(1, -1 - N);
cbor_encode_io({bytes, B}, _Depth) when is_binary(B) ->
    [cbor_head(2, byte_size(B)), B];
cbor_encode_io(S, _Depth) when is_binary(S) ->
    case unicode:characters_to_binary(S, utf8, utf8) of
        S -> [cbor_head(3, byte_size(S)), S];
        _ -> erlang:error(cbor_invalid_utf8)
    end;
cbor_encode_io(false, _Depth) ->
    <<16#f4>>;
cbor_encode_io(true, _Depth) ->
    <<16#f5>>;
cbor_encode_io(List, Depth) when is_list(List) ->
    NextDepth = Depth + 1,
    [cbor_head(4, length(List)) | [cbor_encode_io(Item, NextDepth) || Item <- List]];
cbor_encode_io(Map, Depth) when is_map(Map) ->
    NextDepth = Depth + 1,
    Encoded = lists:map(
        fun({K, V}) ->
            {iolist_to_binary(cbor_encode_io(K, NextDepth)), cbor_encode_io(V, NextDepth)}
        end,
        maps:to_list(Map)
    ),
    Sorted = lists:sort(fun({KA, _}, {KB, _}) -> KA =< KB end, Encoded),
    check_no_dup_keys(Sorted),
    [cbor_head(5, length(Sorted)) | [[K, V] || {K, V} <- Sorted]];
cbor_encode_io(Other, _Depth) ->
    erlang:error({unsupported_cbor_term, Other}).

check_no_dup_keys([]) ->
    ok;
check_no_dup_keys([_]) ->
    ok;
check_no_dup_keys([{K, _}, {K, _} | _]) ->
    erlang:error(duplicate_cbor_map_key);
check_no_dup_keys([_ | Rest]) ->
    check_no_dup_keys(Rest).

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

%%--------------------------------------------------------------------
%% Strict Deterministic Decoder (RFC 8949 §4.2.1)
%%--------------------------------------------------------------------

cbor_dec(_Bin, Depth) when Depth > ?MAX_DEPTH ->
    erlang:error(cbor_max_depth_exceeded);
cbor_dec(<<Header:8, Rest/binary>>, Depth) ->
    Major = Header bsr 5,
    Ai = Header band 31,
    case Ai of
        31 ->
            erlang:error({cbor_indefinite_length, Major});
        _ ->
            cbor_dec_major(Major, Ai, Rest, Depth)
    end;
cbor_dec(<<>>, _Depth) ->
    erlang:error(cbor_unexpected_eof).

cbor_dec_major(0, Ai, Rest, _Depth) ->
    cbor_dec_uint(Ai, Rest);
cbor_dec_major(1, Ai, Rest, _Depth) ->
    {Arg, Rest1} = cbor_dec_uint(Ai, Rest),
    {-1 - Arg, Rest1};
cbor_dec_major(2, Ai, Rest, _Depth) ->
    {Len, Rest1} = cbor_dec_uint(Ai, Rest),
    case byte_size(Rest1) >= Len of
        true ->
            <<Bytes:Len/binary, Rest2/binary>> = Rest1,
            {{bytes, Bytes}, Rest2};
        false ->
            erlang:error(cbor_unexpected_eof)
    end;
cbor_dec_major(3, Ai, Rest, _Depth) ->
    {Len, Rest1} = cbor_dec_uint(Ai, Rest),
    case byte_size(Rest1) >= Len of
        true ->
            <<Str:Len/binary, Rest2/binary>> = Rest1,
            case unicode:characters_to_binary(Str, utf8, utf8) of
                Str -> {Str, Rest2};
                _ -> erlang:error(cbor_invalid_utf8)
            end;
        false ->
            erlang:error(cbor_unexpected_eof)
    end;
cbor_dec_major(4, Ai, Rest, Depth) ->
    {Len, Rest1} = cbor_dec_uint(Ai, Rest),
    cbor_dec_array(Len, Rest1, Depth + 1, []);
cbor_dec_major(5, Ai, Rest, Depth) ->
    {Len, Rest1} = cbor_dec_uint(Ai, Rest),
    cbor_dec_map(Len, Rest1, Depth + 1, undefined, #{});
cbor_dec_major(7, 20, Rest, _Depth) ->
    {false, Rest};
cbor_dec_major(7, 21, Rest, _Depth) ->
    {true, Rest};
cbor_dec_major(Major, Ai, _Rest, _Depth) ->
    erlang:error({unsupported_cbor_header, Major, Ai}).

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
cbor_dec_uint(Ai, Rest) when (Ai =:= 24 andalso byte_size(Rest) < 1)
                      orelse (Ai =:= 25 andalso byte_size(Rest) < 2)
                      orelse (Ai =:= 26 andalso byte_size(Rest) < 4)
                      orelse (Ai =:= 27 andalso byte_size(Rest) < 8) ->
    erlang:error(cbor_unexpected_eof);
cbor_dec_uint(Ai, _Rest) ->
    erlang:error({cbor_invalid_uint, Ai}).

cbor_dec_array(0, Rest, _Depth, Acc) ->
    {lists:reverse(Acc), Rest};
cbor_dec_array(N, Bin, Depth, Acc) ->
    {Elem, Rest} = cbor_dec(Bin, Depth),
    cbor_dec_array(N - 1, Rest, Depth, [Elem | Acc]).

cbor_dec_map(0, Rest, _Depth, _PrevKeyBytes, Acc) ->
    {Acc, Rest};
cbor_dec_map(N, Bin, Depth, PrevKeyBytes, Acc) ->
    {K, Rest1} = cbor_dec(Bin, Depth),
    KeyBytesLen = byte_size(Bin) - byte_size(Rest1),
    <<KeyBytes:KeyBytesLen/binary, _/binary>> = Bin,
    case PrevKeyBytes of
        undefined -> ok;
        Prev when Prev < KeyBytes -> ok;
        _ -> erlang:error(cbor_unsorted_or_duplicate_key)
    end,
    {V, Rest2} = cbor_dec(Rest1, Depth),
    cbor_dec_map(N - 1, Rest2, Depth, KeyBytes, Acc#{K => V}).
