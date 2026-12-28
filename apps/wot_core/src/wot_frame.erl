%%%-------------------------------------------------------------------
%%% @doc Shared §2.2 binary-framed JSON+payload wire codec and canonical
%%% `WireErrorCode` mapper (`safe_error_code/1`) used across `wot_port`,
%%% `wot_api_sup`, `wot_api_srv`, `wot_ref_writer`, `wot_land`,
%%% `wot_change`, and `wot_gc`.
%%%
%%% Wire layout:
%%%   `<<FrameLen:32/big, JsonLen:32/big, JsonHeader:JsonLen/binary, RawPayload/binary>>`
%%% where `FrameLen = 4 + JsonLen + byte_size(RawPayload)`.
%%%
%%% Enforces `MAX_CONTROL = 4 MiB` and `MAX_STREAM_CHUNK = 1 MiB`, and
%%% immediately rejects Erlang External Term Format (`<<131, ...>>`) and
%%% oversized length prefixes prior to allocating or copying body bytes.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_frame).

-export([
    max_control_bytes/0,
    max_stream_chunk_bytes/0,
    encode/2,
    decode_prefix/1,
    decode/1,
    safe_error_code/1,
    map_engine_error/1
]).

-define(MAX_CONTROL, 4194304).       %% 4 MiB (§2.2 / §21.1)
-define(MAX_STREAM_CHUNK, 1048576).  %% 1 MiB (§2.2 / §21.1)
-define(ETF_VERSION, 131).           %% Erlang External Term Format magic byte

%%--------------------------------------------------------------------
%% Limits
%%--------------------------------------------------------------------

-spec max_control_bytes() -> pos_integer().
max_control_bytes() ->
    ?MAX_CONTROL.

-spec max_stream_chunk_bytes() -> pos_integer().
max_stream_chunk_bytes() ->
    ?MAX_STREAM_CHUNK.

%%--------------------------------------------------------------------
%% §2.2 Frame Encoder & Zero-Alloc-Before-Validation Incremental Decoders
%%--------------------------------------------------------------------

-spec encode(map(), binary()) -> binary().
encode(HeaderMap, RawPayload) when is_map(HeaderMap), is_binary(RawPayload) ->
    RawLen = byte_size(RawPayload),
    if
        RawLen > ?MAX_STREAM_CHUNK ->
            erlang:error({frame_too_large, stream_chunk, RawLen});
        true ->
            JsonBin = iolist_to_binary(json:encode(HeaderMap)),
            JsonLen = byte_size(JsonBin),
            FrameLen = 4 + JsonLen + RawLen,
            if
                JsonLen =:= 0 ->
                    erlang:error({invalid_frame, empty_json});
                FrameLen > ?MAX_CONTROL ->
                    erlang:error({frame_too_large, control_frame, FrameLen});
                true ->
                    <<FrameLen:32/big, JsonLen:32/big, JsonBin/binary, RawPayload/binary>>
            end
    end.

-spec decode_prefix(binary()) ->
    {ok, {map(), binary()}, binary()} |
    {more, pos_integer()} |
    {error, frame_too_large | erlang_etf | invalid_frame}.
decode_prefix(<<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_prefix(Bin) when byte_size(Bin) < 4 ->
    {more, 4 - byte_size(Bin)};
decode_prefix(<<FrameLen:32/big, Rest4/binary>>) ->
    if
        FrameLen > ?MAX_CONTROL ->
            {error, frame_too_large};
        FrameLen < 4 ->
            {error, invalid_frame};
        true ->
            decode_after_frame_len(FrameLen, Rest4)
    end.

-spec decode(binary()) ->
    {ok, map(), binary(), binary()} |
    more |
    {error, erlang_etf | frame_too_large | invalid_frame}.
decode(Bin) when is_binary(Bin) ->
    case decode_prefix(Bin) of
        {ok, {Map, RawPayload}, Tail} ->
            {ok, Map, RawPayload, Tail};
        {more, _Need} ->
            more;
        {error, _} = Err ->
            Err
    end.

decode_after_frame_len(_FrameLen, <<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_after_frame_len(_FrameLen, Rest4) when byte_size(Rest4) < 4 ->
    {more, 4 - byte_size(Rest4)};
decode_after_frame_len(FrameLen, <<JsonLen:32/big, Rest8/binary>>) ->
    if
        JsonLen =:= 0 orelse (4 + JsonLen) > FrameLen ->
            {error, invalid_frame};
        true ->
            RawLen = FrameLen - 4 - JsonLen,
            if
                RawLen > ?MAX_STREAM_CHUNK ->
                    {error, frame_too_large};
                true ->
                    decode_payload_body(JsonLen, RawLen, FrameLen - 4, Rest8)
            end
    end.

decode_payload_body(_JsonLen, _RawLen, _BodyNeed, <<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_payload_body(_JsonLen, _RawLen, BodyNeed, Rest8) when byte_size(Rest8) < BodyNeed ->
    {more, BodyNeed - byte_size(Rest8)};
decode_payload_body(JsonLen, RawLen, _BodyNeed, Rest8) ->
    <<JsonBin:JsonLen/binary, RawPayload:RawLen/binary, Tail/binary>> = Rest8,
    try json:decode(JsonBin) of
        JsonMap when is_map(JsonMap) ->
            {ok, {JsonMap, RawPayload}, Tail};
        _ ->
            {error, invalid_frame}
    catch
        _:_ ->
            {error, invalid_frame}
    end.

%%--------------------------------------------------------------------
%% Canonical `WireErrorCode` Mapper (atom-table safe)
%%--------------------------------------------------------------------

-spec map_engine_error(term()) -> term().
map_engine_error(#{<<"code">> := Code} = Err) ->
    {safe_error_code(Code), Err};
map_engine_error(Other) ->
    Other.

-spec safe_error_code(binary() | atom()) -> atom() | binary().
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
safe_error_code(Atom) when is_atom(Atom) -> Atom;
safe_error_code(Other) when is_binary(Other) -> Other.
