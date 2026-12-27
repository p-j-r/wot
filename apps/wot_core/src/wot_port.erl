%%%-------------------------------------------------------------------
%%% @doc Port manager speaking §2.2 binary-framed JSON+payload protocol
%%% to the single authoritative `wot-engine` store/Git worker.
%%%
%%% Wire layout:
%%% `<<FrameLen:32/big, JsonLen:32/big, JsonHeader:JsonLen/binary, RawPayload/binary>>`
%%% where `FrameLen = 4 + JsonLen + byte_size(RawPayload)`.
%%%
%%% Enforces `MAX_CONTROL = 4 MiB` and `MAX_STREAM_CHUNK = 1 MiB`,
%%% immediately rejects Erlang External Term Format (`<<131, ...>>`) and
%%% oversized length prefixes prior to copying, and safely closes and
%%% respawns (`port_reset`) on malformed/truncated/ETF output.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_port).
-behaviour(gen_server).

-export([
    start_link/3,
    start_link/4,
    start_engine/0,
    start_engine/1,
    start_engine/2,
    stop/1,
    reset/1,
    call/4,
    call_chunked/4,
    call_stream/5,
    encode_frame/2,
    decode_frame_prefix/1,
    engine_bin/0,
    git_bin/0,
    resolve_data_dir/0,
    resolve_config_path/0,
    resolve_acls_path/0,
    read_wotd_config/0,
    read_sock_path/0,
    read_sock_path/1
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(MAX_CONTROL, 4194304).       %% 4 MiB
-define(MAX_STREAM_CHUNK, 1048576).  %% 1 MiB
-define(MAX_STREAM_FOLLOWUP_CHUNKS, 256).
-define(WIRE_VERSION, 1).
-define(ETF_VERSION, 131).
-define(FAST_CRASH_WINDOW_MS, 200).
-define(MAX_FAST_RESPAWNS, 2).

-record(active_req, {
    req_id :: binary(),
    from :: gen_server:from(),
    op :: binary(),
    method :: binary() | undefined,
    direction :: binary() | undefined,
    start_mono :: integer(),
    timer_ref :: reference(),
    first_reply :: {map(), binary()} | undefined,
    expected_extra = 0 :: non_neg_integer(),
    extra_rev = [] :: [{map(), binary()}]
}).

-record(queued_req, {
    req_id :: binary(),
    from :: gen_server:from(),
    op :: binary(),
    method :: binary() | undefined,
    direction :: binary() | undefined,
    encoded :: iodata(),
    timeout_ms :: non_neg_integer(),
    start_mono :: integer(),
    timer_ref :: reference()
}).

-record(state, {
    name :: atom(),
    cmd :: string(),
    args :: [string()],
    port :: port() | undefined,
    buf = <<>> :: binary(),
    active :: #active_req{} | undefined,
    queue = queue:new() :: queue:queue(#queued_req{}),
    last_spawn_mono = 0 :: integer(),
    fast_crashes = 0 :: non_neg_integer(),
    read_sock_path :: string() | undefined
}).

%%--------------------------------------------------------------------
%% Public API
%%--------------------------------------------------------------------

-spec start_link(atom(), string(), [string()]) -> {ok, pid()} | {error, term()}.
start_link(Name, Cmd, Args) ->
    start_link(Name, Cmd, Args, #{}).

-spec start_link(atom(), string(), [string()], map()) -> {ok, pid()} | {error, term()}.
start_link(Name, Cmd, Args, Opts) when is_atom(Name), is_list(Cmd), is_list(Args), is_map(Opts) ->
    gen_server:start_link({local, Name}, ?MODULE, {Name, Cmd, Args, Opts}, []).

-spec start_engine() -> {ok, pid()} | {error, term()}.
start_engine() ->
    start_engine(#{}).

-spec start_engine(atom() | string() | binary() | list() | map()) -> {ok, pid()} | {error, term()}.
start_engine(Arg) when is_map(Arg) ->
    Name = maps:get(name, Arg, wot_engine_port),
    DataDir = to_string(maps:get(data_dir, Arg, maps:get(store_dir, Arg, resolve_data_dir()))),
    ConfigPath = to_string(maps:get(config_path, Arg, resolve_config_path())),
    AclsPath = to_string(maps:get(acls_path, Arg, resolve_acls_path())),
    Bin = to_string(maps:get(engine_bin, Arg, maps:get(bin, Arg, engine_bin()))),
    case ensure_writable_dir(DataDir) of
        ok ->
            CliArgs0 = ["--store", DataDir],
            CliArgs1 = case ConfigPath =/= "" andalso (maps:is_key(config_path, Arg) orelse filelib:is_file(ConfigPath)) of
                true -> CliArgs0 ++ ["--config", ConfigPath];
                false -> CliArgs0
            end,
            CliArgs2 = case AclsPath =/= "" andalso (maps:is_key(acls_path, Arg) orelse filelib:is_file(AclsPath)) of
                true -> CliArgs1 ++ ["--acls", AclsPath];
                false -> CliArgs1
            end,
            ReadSockOpt = resolve_read_sock_opt(DataDir, Arg),
            CliArgs3 = case ReadSockOpt of
                undefined -> CliArgs2;
                RS -> CliArgs2 ++ ["--read-sock", RS]
            end,
            LinkOpts = case ReadSockOpt of
                undefined -> #{};
                RS2 -> #{read_sock_path => RS2}
            end,
            start_link(Name, Bin, CliArgs3, LinkOpts);
        {error, Reason} ->
            {error, {data_dir_unwritable, DataDir, Reason}}
    end;
start_engine(Name) when is_atom(Name) ->
    start_engine(#{name => Name});
start_engine(DataDir) when is_binary(DataDir) ->
    start_engine(#{data_dir => DataDir});
start_engine(Arg) when is_list(Arg) ->
    case io_lib:printable_unicode_list(Arg) of
        true -> start_engine(#{data_dir => Arg});
        false -> start_engine(maps:from_list(Arg))
    end.

-spec start_engine(atom(), string() | binary()) -> {ok, pid()} | {error, term()}.
start_engine(Name, DataDir) when is_atom(Name) ->
    start_engine(#{name => Name, data_dir => DataDir}).

-spec stop(atom() | pid()) -> ok.
stop(PortRef) ->
    try
        gen_server:stop(PortRef, normal, 5000)
    catch
        exit:noproc -> ok;
        exit:{noproc, _} -> ok
    end.

-spec reset(atom() | pid()) -> ok | {error, term()}.
reset(PortRef) ->
    try
        gen_server:call(PortRef, reset, 5000)
    catch
        exit:Reason -> {error, Reason}
    end.

-spec call(atom() | pid(), map(), binary(), non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {error, term()}.
call(PortNameOrPid, ReqMap, RawPayload, TimeoutMs)
  when is_map(ReqMap), is_binary(RawPayload), is_integer(TimeoutMs), TimeoutMs >= 0 ->
    call_stream(PortNameOrPid, ReqMap, RawPayload, [], TimeoutMs).

-spec call_stream(atom() | pid(), map(), binary(), [{map(), binary()}], non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {error, term()}.
call_stream(PortNameOrPid, ReqMap, RawPayload, OutFrames, TimeoutMs)
  when is_map(ReqMap), is_binary(RawPayload), is_list(OutFrames),
       is_integer(TimeoutMs), TimeoutMs >= 0 ->
    submit_port_call(PortNameOrPid, ReqMap, RawPayload, OutFrames, TimeoutMs).

-spec call_chunked(atom() | pid(), map(), binary(), non_neg_integer()) ->
    {ok, map(), binary(), [{map(), binary()}]} | {error, term()}.
call_chunked(PortNameOrPid, ReqMap, RawPayload, TimeoutMs)
  when is_map(ReqMap), is_binary(RawPayload), is_integer(TimeoutMs), TimeoutMs >= 0 ->
    case byte_size(RawPayload) > ?MAX_STREAM_CHUNK of
        false ->
            call_stream(PortNameOrPid, ReqMap, RawPayload, [], TimeoutMs);
        true ->
            Chunks = split_payload_chunks(RawPayload, ?MAX_STREAM_CHUNK),
            ChunkCount = length(Chunks),
            if
                ChunkCount > ?MAX_STREAM_FOLLOWUP_CHUNKS ->
                    {error, {frame_too_large, stream_chunks, ChunkCount}};
                true ->
                    {NormReq0, ReqId, _Op, _Method, _Direction} = normalize_request(ReqMap),
                    NormReq = NormReq0#{<<"stream_chunks">> => ChunkCount},
                    ExtraFrames = [
                        {#{
                            <<"v">> => ?WIRE_VERSION,
                            <<"req_id">> => ReqId,
                            <<"chunk_idx">> => Idx,
                            <<"encoding">> => <<"raw">>
                        }, Chunk}
                        || {Idx, Chunk} <- lists:zip(lists:seq(0, ChunkCount - 1), Chunks)
                    ],
                    submit_port_call(PortNameOrPid, NormReq, <<>>, ExtraFrames, TimeoutMs)
            end
    end.

submit_port_call(PortNameOrPid, ReqMap, RawPayload, OutFrames, TimeoutMs) ->
    try
        {NormReq, ReqId, Op, Method, Direction} = normalize_request(ReqMap),
        FirstFrame = encode_frame(NormReq, RawPayload),
        ExtraEncoded = [encode_frame(H, P) || {H, P} <- OutFrames],
        AllEncoded = [FirstFrame | ExtraEncoded],
        CallTimeout = TimeoutMs + 5000,
        gen_server:call(
            PortNameOrPid,
            {port_call, ReqId, Op, Method, Direction, AllEncoded, TimeoutMs},
            CallTimeout
        )
    catch
        error:Reason -> {error, Reason};
        exit:Reason -> {error, Reason}
    end.

split_payload_chunks(<<>>, _Max) ->
    [];
split_payload_chunks(Bin, Max) when byte_size(Bin) =< Max ->
    [Bin];
split_payload_chunks(Bin, Max) ->
    <<Chunk:Max/binary, Rest/binary>> = Bin,
    [Chunk | split_payload_chunks(Rest, Max)].

-spec encode_frame(map(), binary()) -> binary().
encode_frame(JsonMap, RawPayload) when is_map(JsonMap), is_binary(RawPayload) ->
    RawLen = byte_size(RawPayload),
    if
        RawLen > ?MAX_STREAM_CHUNK ->
            erlang:error({frame_too_large, stream_chunk, RawLen});
        true ->
            JsonBin = iolist_to_binary(json:encode(JsonMap)),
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

-spec decode_frame_prefix(binary()) ->
    {ok, {map(), binary()}, binary()} |
    {more, non_neg_integer()} |
    {error, frame_too_large | erlang_etf | invalid_frame}.
decode_frame_prefix(<<?ETF_VERSION, _/binary>>) ->
    {error, erlang_etf};
decode_frame_prefix(Bin) when byte_size(Bin) < 4 ->
    {more, 4 - byte_size(Bin)};
decode_frame_prefix(<<FrameLen:32/big, Rest4/binary>>) ->
    if
        FrameLen > ?MAX_CONTROL ->
            {error, frame_too_large};
        FrameLen < 4 ->
            {error, invalid_frame};
        true ->
            decode_after_frame_len(FrameLen, Rest4)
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

-spec engine_bin() -> string().
engine_bin() ->
    find_priv_bin(engine_bin, "wot-engine").

-spec git_bin() -> string().
git_bin() ->
    find_priv_bin(git_bin, "wot-git").

-spec resolve_data_dir() -> string().
resolve_data_dir() ->
    case application:get_env(wot_core, data_dir) of
        {ok, Dir} when Dir =/= undefined ->
            to_string(Dir);
        _ ->
            Cfg = read_wotd_config(),
            case maps:get(<<"server">>, Cfg, #{}) of
                #{<<"data_dir">> := Dir} -> to_string(Dir);
                _ -> "/var/lib/wotd"
            end
    end.

-spec resolve_config_path() -> string().
resolve_config_path() ->
    case application:get_env(wot_core, config_path) of
        {ok, P} when P =/= undefined -> to_string(P);
        _ -> "config/wotd.toml"
    end.

-spec resolve_acls_path() -> string().
resolve_acls_path() ->
    case application:get_env(wot_core, acls_path) of
        {ok, P} when P =/= undefined -> to_string(P);
        _ -> "config/acls.toml"
    end.

-spec read_wotd_config() -> map().
read_wotd_config() ->
    Path = resolve_config_path(),
    case tomerl:read_file(Path) of
        {ok, Map} when is_map(Map) -> Map;
        _ -> #{}
    end.

-spec read_sock_path() -> string() | undefined.
read_sock_path() ->
    read_sock_path(wot_engine_port).

-spec read_sock_path(atom()) -> string() | undefined.
read_sock_path(Name) when is_atom(Name) ->
    persistent_term:get({wot_port, read_sock_path, Name}, undefined).

resolve_read_sock_opt(DataDir, Opts) ->
    case maps:get(read_sock_path, Opts, application:get_env(wot_core, read_sock_path, undefined)) of
        disabled -> undefined;
        <<"disabled">> -> undefined;
        "disabled" -> undefined;
        V when is_binary(V), V =/= <<>> -> to_string(V);
        V when is_list(V), V =/= "" -> V;
        _ -> default_read_sock_path(DataDir)
    end.

default_read_sock_path(DataDir) ->
    case os:type() of
        {win32, nt} ->
            Hex = binary_to_list(binary:part(bin_to_hex(crypto:hash(sha256, to_binary(DataDir))), 0, 16)),
            "\\\\.\\pipe\\wot-engine-read-" ++ Hex;
        _ ->
            Candidate = filename:join(DataDir, "wot-engine-read.sock"),
            case length(Candidate) =< 92 of
                true ->
                    Candidate;
                false ->
                    Hex = binary_to_list(binary:part(bin_to_hex(crypto:hash(sha256, to_binary(DataDir))), 0, 16)),
                    filename:join("/tmp", "wot-rs-" ++ Hex ++ ".sock")
            end
    end.

bin_to_hex(Bin) ->
    iolist_to_binary([io_lib:format("~2.16.0b", [B]) || <<B:8>> <= Bin]).

%%--------------------------------------------------------------------
%% gen_server callbacks
%%--------------------------------------------------------------------

init({Name, Cmd, Args, Opts}) ->
    process_flag(trap_exit, true),
    ReadSock = maps:get(read_sock_path, Opts, undefined),
    case ReadSock of
        undefined -> persistent_term:erase({wot_port, read_sock_path, Name});
        RS -> persistent_term:put({wot_port, read_sock_path, Name}, RS)
    end,
    case open_child_port(Cmd, Args) of
        {ok, Port} ->
            {ok, #state{
                name = Name,
                cmd = Cmd,
                args = Args,
                port = Port,
                last_spawn_mono = erlang:monotonic_time(millisecond),
                read_sock_path = ReadSock
            }};
        {error, Reason} ->
            {stop, Reason}
    end.

handle_call({port_call, ReqId, Op, Method, Direction, Encoded, TimeoutMs}, From, State0) ->
    State = ensure_port_open(State0),
    StartMono = erlang:monotonic_time(microsecond),
    TimerRef = erlang:send_after(TimeoutMs, self(), {call_timeout, ReqId}),
    case State#state.port of
        undefined ->
            _ = erlang:cancel_timer(TimerRef),
            emit_telemetry(State#state.name, Op, 0, {error, port_unavailable}),
            {reply, {error, port_unavailable}, State};
        Port when State#state.active =:= undefined ->
            case send_to_port(Port, Encoded) of
                ok ->
                    Active = #active_req{
                        req_id = ReqId,
                        from = From,
                        op = Op,
                        method = Method,
                        direction = Direction,
                        start_mono = StartMono,
                        timer_ref = TimerRef
                    },
                    {noreply, State#state{active = Active}};
                {error, Reason} ->
                    _ = erlang:cancel_timer(TimerRef),
                    emit_telemetry(State#state.name, Op, 0, {error, Reason}),
                    State1 = respawn_port(Reason, State),
                    {reply, {error, Reason}, State1}
            end;
        _Port ->
            QItem = #queued_req{
                req_id = ReqId,
                from = From,
                op = Op,
                method = Method,
                direction = Direction,
                encoded = Encoded,
                timeout_ms = TimeoutMs,
                start_mono = StartMono,
                timer_ref = TimerRef
            },
            Q1 = queue:in(QItem, State#state.queue),
            {noreply, State#state{queue = Q1}}
    end;
handle_call(reset, _From, State) ->
    State1 = fail_active({port_reset, manual}, State),
    State2 = respawn_port(manual_reset, State1),
    {reply, ok, State2};
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({Port, {data, Chunk}}, #state{port = Port} = State) ->
    Buf1 = case State#state.buf of
        <<>> -> Chunk;
        Prev -> <<Prev/binary, Chunk/binary>>
    end,
    drain_frames(State#state{buf = Buf1});
handle_info({Port, {exit_status, Status}}, #state{port = Port} = State) ->
    State1 = fail_active({port_exit, Status}, State#state{port = undefined, buf = <<>>}),
    State2 = maybe_respawn_after_exit(Status, State1),
    {noreply, dispatch_next(State2)};
handle_info({'EXIT', Port, Reason}, #state{port = Port} = State) ->
    State1 = fail_active({port_exit, Reason}, State#state{port = undefined, buf = <<>>}),
    State2 = maybe_respawn_after_exit(Reason, State1),
    {noreply, dispatch_next(State2)};
handle_info({call_timeout, ReqId}, #state{active = #active_req{req_id = ReqId} = Act} = State) ->
    DurUs = erlang:monotonic_time(microsecond) - Act#active_req.start_mono,
    emit_telemetry(State#state.name, Act#active_req.op, DurUs, {error, timeout}),
    gen_server:reply(Act#active_req.from, {error, timeout}),
    State1 = respawn_port(timeout, State#state{active = undefined}),
    {noreply, dispatch_next(State1)};
handle_info({call_timeout, ReqId}, State) ->
    {Found, Q1} = remove_queued(ReqId, State#state.queue),
    case Found of
        {ok, #queued_req{from = From, op = Op, start_mono = StartMono}} ->
            DurUs = erlang:monotonic_time(microsecond) - StartMono,
            emit_telemetry(State#state.name, Op, DurUs, {error, timeout}),
            gen_server:reply(From, {error, timeout});
        not_found ->
            ok
    end,
    {noreply, State#state{queue = Q1}};
handle_info(_Msg, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    State1 = fail_active(port_closed, State),
    drain_queue_error(port_closed, State1),
    close_port_safe(State#state.port),
    _ = persistent_term:erase({wot_port, read_sock_path, State#state.name}),
    case {os:type(), State#state.read_sock_path} of
        {{unix, _}, P} when is_list(P), P =/= "" ->
            _ = file:delete(P);
        _ ->
            ok
    end,
    ok.

%%--------------------------------------------------------------------
%% Internal Helpers
%%--------------------------------------------------------------------

drain_frames(#state{buf = Buf} = State) ->
    case decode_frame_prefix(Buf) of
        {ok, {HdrMap, Payload}, Rest} ->
            State1 = handle_decoded_frame(HdrMap, Payload, State#state{buf = Rest}),
            drain_frames(State1);
        {more, _Needed} ->
            {noreply, State};
        {error, Reason} ->
            emit_telemetry(State#state.name, <<"frame_error">>, 0, {error, {port_reset, Reason}}),
            State1 = fail_active({port_reset, Reason}, State),
            State2 = respawn_port(Reason, State1),
            {noreply, dispatch_next(State2)}
    end.

handle_decoded_frame(HdrMap, Payload, #state{active = undefined} = State) ->
    %% Unsolicited frame from child (e.g. unexpected data when idle)
    _ = {HdrMap, Payload},
    State;
handle_decoded_frame(HdrMap, Payload, #state{active = Act} = State) ->
    GotReqId = maps:get(<<"req_id">>, HdrMap, undefined),
    case GotReqId =:= Act#active_req.req_id of
        false ->
            emit_telemetry(State#state.name, Act#active_req.op, 0, {error, {req_id_mismatch, GotReqId}}),
            State1 = fail_active({port_reset, {req_id_mismatch, GotReqId}}, State),
            State2 = respawn_port({req_id_mismatch, GotReqId}, State1),
            dispatch_next(State2);
        true ->
            case Act#active_req.first_reply of
                undefined ->
                    ExtraCount = expected_extra_frames(Act, HdrMap),
                    case ExtraCount of
                        0 ->
                            finish_active(Act, HdrMap, Payload, [], State);
                        N when N > 0 ->
                            Act1 = Act#active_req{
                                first_reply = {HdrMap, Payload},
                                expected_extra = N,
                                extra_rev = []
                            },
                            State#state{active = Act1}
                    end;
                {FirstHdr, FirstPayload} ->
                    NewRev = [{HdrMap, Payload} | Act#active_req.extra_rev],
                    case length(NewRev) >= Act#active_req.expected_extra of
                        true ->
                            finish_active(Act, FirstHdr, FirstPayload, lists:reverse(NewRev), State);
                        false ->
                            Act1 = Act#active_req{extra_rev = NewRev},
                            State#state{active = Act1}
                    end
            end
    end.

finish_active(Act, FirstHdr, FirstPayload, ExtraFrames, State) ->
    _ = erlang:cancel_timer(Act#active_req.timer_ref),
    DurUs = erlang:monotonic_time(microsecond) - Act#active_req.start_mono,
    OkFlag = maps:get(<<"ok">>, FirstHdr, false),
    emit_telemetry(State#state.name, Act#active_req.op, DurUs, {ok, OkFlag}),
    gen_server:reply(Act#active_req.from, {ok, FirstHdr, FirstPayload, ExtraFrames}),
    dispatch_next(State#state{active = undefined, fast_crashes = 0}).

expected_extra_frames(#active_req{op = Op, method = Method}, #{<<"ok">> := true, <<"data">> := Data})
  when is_map(Data) andalso
       ((Op =:= <<"api_call">> andalso Method =:= <<"read">>) orelse Op =:= <<"read">>) ->
    case maps:get(<<"chunks">>, Data, 0) of
        N when is_integer(N), N > 0 -> N;
        _ -> 0
    end;
expected_extra_frames(#active_req{op = Op, method = Method}, #{<<"ok">> := true, <<"data">> := Data})
  when is_map(Data) andalso
       ((Op =:= <<"api_call">> andalso Method =:= <<"sync_pull">>) orelse Op =:= <<"sync_pull">>) ->
    case maps:get(<<"stream_chunks">>, Data, undefined) of
        N when is_integer(N), N > 0 ->
            N;
        _ ->
            case maps:get(<<"chunks">>, Data, 0) of
                N when is_integer(N), N > 0 -> N;
                _ -> 0
            end
    end;
expected_extra_frames(#active_req{op = <<"git_obj_stream">>, direction = <<"from_git">>}, #{<<"ok">> := true, <<"data">> := Data})
  when is_map(Data) ->
    case maps:get(<<"chunks">>, Data, 0) of
        N when is_integer(N), N > 0 -> N;
        _ -> 0
    end;
expected_extra_frames(_Act, _HdrMap) ->
    0.

fail_active(_Reason, #state{active = undefined} = State) ->
    State;
fail_active(Reason, #state{active = Act} = State) ->
    _ = erlang:cancel_timer(Act#active_req.timer_ref),
    DurUs = erlang:monotonic_time(microsecond) - Act#active_req.start_mono,
    emit_telemetry(State#state.name, Act#active_req.op, DurUs, {error, Reason}),
    gen_server:reply(Act#active_req.from, {error, Reason}),
    State#state{active = undefined}.

drain_queue_error(Reason, #state{queue = Q} = State) ->
    case queue:out(Q) of
        {empty, _} ->
            State#state{queue = queue:new()};
        {{value, Item}, Q1} ->
            _ = erlang:cancel_timer(Item#queued_req.timer_ref),
            gen_server:reply(Item#queued_req.from, {error, Reason}),
            drain_queue_error(Reason, State#state{queue = Q1})
    end.

dispatch_next(#state{active = undefined, port = Port, queue = Q} = State) when Port =/= undefined ->
    case queue:out(Q) of
        {empty, _} ->
            State;
        {{value, Item}, Q1} ->
            case send_to_port(Port, Item#queued_req.encoded) of
                ok ->
                    Act = #active_req{
                        req_id = Item#queued_req.req_id,
                        from = Item#queued_req.from,
                        op = Item#queued_req.op,
                        method = Item#queued_req.method,
                        direction = Item#queued_req.direction,
                        start_mono = Item#queued_req.start_mono,
                        timer_ref = Item#queued_req.timer_ref
                    },
                    State#state{active = Act, queue = Q1};
                {error, Reason} ->
                    _ = erlang:cancel_timer(Item#queued_req.timer_ref),
                    gen_server:reply(Item#queued_req.from, {error, Reason}),
                    State1 = respawn_port(Reason, State#state{queue = Q1}),
                    dispatch_next(State1)
            end
    end;
dispatch_next(State) ->
    State.

ensure_port_open(#state{port = Port} = State) when Port =/= undefined ->
    State;
ensure_port_open(#state{cmd = Cmd, args = Args} = State) ->
    case open_child_port(Cmd, Args) of
        {ok, Port} ->
            State#state{
                port = Port,
                buf = <<>>,
                last_spawn_mono = erlang:monotonic_time(millisecond),
                fast_crashes = 0
            };
        {error, _} ->
            State
    end.

respawn_port(_Reason, #state{port = OldPort, cmd = Cmd, args = Args} = State) ->
    close_port_safe(OldPort),
    Now = erlang:monotonic_time(millisecond),
    FastCrashes = case Now - State#state.last_spawn_mono < ?FAST_CRASH_WINDOW_MS of
        true -> State#state.fast_crashes + 1;
        false -> 0
    end,
    if
        FastCrashes > ?MAX_FAST_RESPAWNS ->
            drain_queue_error({port_crashed, FastCrashes},
                State#state{port = undefined, buf = <<>>, fast_crashes = FastCrashes});
        true ->
            case open_child_port(Cmd, Args) of
                {ok, NewPort} ->
                    State#state{
                        port = NewPort,
                        buf = <<>>,
                        last_spawn_mono = Now,
                        fast_crashes = FastCrashes
                    };
                {error, Reason} ->
                    drain_queue_error({port_spawn_failed, Reason},
                        State#state{port = undefined, buf = <<>>, fast_crashes = FastCrashes})
            end
    end.

maybe_respawn_after_exit(_Status, #state{cmd = Cmd, args = Args} = State) ->
    Now = erlang:monotonic_time(millisecond),
    FastCrashes = case Now - State#state.last_spawn_mono < ?FAST_CRASH_WINDOW_MS of
        true -> State#state.fast_crashes + 1;
        false -> 0
    end,
    if
        FastCrashes > ?MAX_FAST_RESPAWNS ->
            drain_queue_error({port_crashed, FastCrashes},
                State#state{port = undefined, buf = <<>>, fast_crashes = FastCrashes});
        true ->
            case open_child_port(Cmd, Args) of
                {ok, NewPort} ->
                    State#state{
                        port = NewPort,
                        buf = <<>>,
                        last_spawn_mono = Now,
                        fast_crashes = FastCrashes
                    };
                {error, Reason} ->
                    drain_queue_error({port_spawn_failed, Reason},
                        State#state{port = undefined, buf = <<>>, fast_crashes = FastCrashes})
            end
    end.

open_child_port(Cmd, Args) ->
    case resolve_executable(Cmd) of
        {ok, ExecPath} ->
            try
                Port = open_port(
                    {spawn_executable, ExecPath},
                    [{args, Args}, binary, stream, exit_status, use_stdio, hide]
                ),
                {ok, Port}
            catch
                error:Reason -> {error, {spawn_failed, Reason}}
            end;
        Error ->
            Error
    end.

resolve_executable(Cmd) ->
    Cand = case os:type() of
        {win32, nt} ->
            case filelib:is_file(Cmd) of
                true -> Cmd;
                false ->
                    CmdExe = platform_bin_name(Cmd),
                    case filelib:is_file(CmdExe) of
                        true -> CmdExe;
                        false -> Cmd
                    end
            end;
        _ ->
            Cmd
    end,
    case filelib:is_file(Cand) of
        true ->
            {ok, filename:absname(Cand)};
        false ->
            case os:find_executable(Cand) of
                false -> {error, {enoent, Cmd}};
                Path -> {ok, Path}
            end
    end.

send_to_port(Port, EncodedList) ->
    try
        lists:foreach(
            fun(Bytes) ->
                true = port_command(Port, Bytes)
            end,
            EncodedList
        ),
        ok
    catch
        error:Reason -> {error, Reason}
    end.

close_port_safe(undefined) ->
    ok;
close_port_safe(Port) ->
    try
        port_close(Port)
    catch
        _:_ -> ok
    end,
    ok.

remove_queued(ReqId, Q) ->
    Items = queue:to_list(Q),
    case lists:keytake(ReqId, #queued_req.req_id, Items) of
        {value, Found, Rest} ->
            {{ok, Found}, queue:from_list(Rest)};
        false ->
            {not_found, Q}
    end.

normalize_request(ReqMap) ->
    ReqId = case get_key(ReqMap, <<"req_id">>, req_id) of
        undefined -> new_req_id();
        V when is_binary(V) -> V;
        V when is_list(V) -> list_to_binary(V);
        V when is_integer(V) -> integer_to_binary(V);
        V when is_atom(V) -> atom_to_binary(V, utf8)
    end,
    Op = to_binary(get_key(ReqMap, <<"op">>, op, <<"">>)),
    Args = get_key(ReqMap, <<"args">>, args, #{}),
    MethodFromReq = get_key(ReqMap, <<"method">>, method, undefined),
    Method = case {MethodFromReq, is_map(Args)} of
        {undefined, true} ->
            maybe_to_binary(get_key(Args, <<"method">>, method, undefined));
        {M, _} ->
            maybe_to_binary(M)
    end,
    Direction = maybe_to_binary(get_key(ReqMap, <<"direction">>, direction, undefined)),
    Base = case maps:is_key(<<"v">>, ReqMap) orelse maps:is_key(v, ReqMap) of
        true -> ReqMap;
        false -> ReqMap#{<<"v">> => 1}
    end,
    NormReq = case maps:is_key(<<"req_id">>, Base) orelse maps:is_key(req_id, Base) of
        true -> Base;
        false -> Base#{<<"req_id">> => ReqId}
    end,
    {NormReq, ReqId, Op, Method, Direction}.

new_req_id() ->
    U = erlang:unique_integer([positive, monotonic]),
    T = erlang:system_time(microsecond),
    iolist_to_binary(io_lib:format("req-~b-~b", [T, U])).

get_key(Map, BinKey, AtomKey) ->
    get_key(Map, BinKey, AtomKey, undefined).

get_key(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, Val} -> Val;
        error -> maps:get(AtomKey, Map, Default)
    end.

maybe_to_binary(undefined) -> undefined;
maybe_to_binary(V) -> to_binary(V).

to_binary(V) when is_binary(V) -> V;
to_binary(V) when is_list(V) -> unicode:characters_to_binary(V);
to_binary(V) when is_atom(V) -> atom_to_binary(V, utf8);
to_binary(V) when is_integer(V) -> integer_to_binary(V).

to_string(V) when is_list(V) -> V;
to_string(V) when is_binary(V) -> unicode:characters_to_list(V);
to_string(V) when is_atom(V) -> atom_to_list(V).

platform_bin_name(BinName) ->
    case os:type() of
        {win32, nt} ->
            case lists:suffix(".exe", BinName) of
                true -> BinName;
                false -> BinName ++ ".exe"
            end;
        _ ->
            BinName
    end.

find_priv_bin(EnvKey, BinName0) ->
    BinName = platform_bin_name(BinName0),
    case application:get_env(wot_core, EnvKey) of
        {ok, Path} when Path =/= undefined ->
            to_string(Path);
        _ ->
            PrivCandidate = case code:priv_dir(wot_core) of
                {error, bad_name} -> undefined;
                PrivDir -> filename:join([PrivDir, "bin", BinName])
            end,
            case PrivCandidate of
                P when is_list(P) ->
                    case filelib:is_file(P) of
                        true -> P;
                        false -> fallback_bin(BinName, P)
                    end;
                undefined ->
                    fallback_bin(BinName, filename:join(["apps", "wot_core", "priv", "bin", BinName]))
            end
    end.

fallback_bin(BinName, Default) ->
    RepoLocal = filename:join(["apps", "wot_core", "priv", "bin", BinName]),
    case filelib:is_file(RepoLocal) of
        true -> RepoLocal;
        false -> Default
    end.

ensure_writable_dir(Dir) ->
    case ensure_dir_recursive(Dir) of
        ok ->
            Probe = filename:join(Dir, ".wot_dir_probe_" ++ integer_to_list(erlang:unique_integer([positive]))),
            case file:open(Probe, [write, raw, binary]) of
                {ok, Fd} ->
                    _ = file:close(Fd),
                    _ = file:delete(Probe),
                    ok;
                {error, Reason} ->
                    {error, Reason}
            end;
        {error, _} = Err ->
            Err
    end.

ensure_dir_recursive(Dir) ->
    case filelib:is_dir(Dir) of
        true ->
            ok;
        false ->
            case filelib:is_regular(Dir) of
                true ->
                    {error, eexist};
                false ->
                    case filelib:ensure_dir(filename:join(Dir, ".keep")) of
                        ok ->
                            case file:make_dir(Dir) of
                                ok -> ok;
                                {error, eexist} ->
                                    case filelib:is_dir(Dir) of
                                        true -> ok;
                                        false -> {error, eexist}
                                    end;
                                {error, _} = Err ->
                                    Err
                            end;
                        {error, _} = Err ->
                            Err
                    end
            end
    end.

emit_telemetry(Name, Op, DurUs, Status) ->
    try
        telemetry:execute(
            [wot, port, call],
            #{duration_us => DurUs},
            #{port => Name, op => Op, status => Status}
        )
    catch
        _:_ -> ok
    end.
