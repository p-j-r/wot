%%%-------------------------------------------------------------------
%%% @doc Fail-closed structured JSON-lines audit logger (`wot_audit`,
%%% §9.1, §13, §15, §22.1, §24.2).
%%%
%%% Appends fsynced JSON lines for sensitive reads, owner actions,
%%% user/machine operations, `acl_reload`, and `purge` to
%%% `<audit_dir>/audit.log`.
%%%
%%% Fail-closed invariant (§15 / storage plan §7.3):
%%% `check_writable/0` verifies `<audit_dir>` and `<audit_dir>/audit.log`
%%% are creatable and writable before any mutating session or mutating
%%% API call proceeds. If `<audit_dir>` cannot be created or written,
%%% `check_writable/0` and `log_event/*` return `{error, audit_failed}`
%%% and mutating sessions/operations are refused.
%%% @end
%%%-------------------------------------------------------------------
-module(wot_audit).
-behaviour(gen_server).

-include_lib("kernel/include/file.hrl").

-export([
    start_link/0,
    start_link/1,
    stop/0,
    set_audit_dir/1,
    get_audit_dir/0,
    audit_log_path/0,
    check_writable/0,
    log_event/1,
    log_event/2,
    log_event/4,
    read_events/0
]).

-export([
    init/1,
    handle_call/3,
    handle_cast/2,
    handle_info/2,
    terminate/2
]).

-define(AUDIT_GROUP_COMMIT_MS, 5).

-record(state, {
    audit_dir :: string() | undefined,
    allow_ephemeral_audit :: boolean(),
    fd :: file:io_device() | undefined,
    fd_path :: string() | undefined,
    pending = [] :: [{gen_server:from(), binary()}],
    flush_ref :: reference() | undefined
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

-spec stop() -> ok.
stop() ->
    case whereis(?MODULE) of
        undefined ->
            ok;
        Pid ->
            try
                gen_server:stop(Pid, normal, 5000)
            catch
                exit:noproc -> ok;
                exit:{noproc, _} -> ok
            end
    end.

%% @doc Override `audit_dir` at runtime (used by standalone suites and reconfiguration).
-spec set_audit_dir(binary() | string() | undefined) -> ok.
set_audit_dir(Dir0) ->
    Dir = case Dir0 of
        undefined -> undefined;
        _ -> to_string(Dir0)
    end,
    application:set_env(wot_api, audit_dir, Dir),
    case whereis(?MODULE) of
        undefined -> ok;
        Pid -> gen_server:call(Pid, {set_audit_dir, Dir})
    end.

%% @doc Resolve the currently configured `audit_dir`.
-spec get_audit_dir() -> string().
get_audit_dir() ->
    case whereis(?MODULE) of
        undefined ->
            resolve_audit_dir(#{});
        Pid ->
            case gen_server:call(Pid, get_audit_dir) of
                undefined -> resolve_audit_dir(#{});
                Dir -> Dir
            end
    end.

%% @doc Path to `<audit_dir>/audit.log`.
-spec audit_log_path() -> string().
audit_log_path() ->
    filename:join(get_audit_dir(), "audit.log").

%% @doc Verify that `audit_dir` and `audit_dir/audit.log` can be created and
%% written synchronously. Fails closed with `{error, audit_failed}` otherwise.
-spec check_writable() -> ok | {error, audit_failed}.
check_writable() ->
    case whereis(?MODULE) of
        undefined ->
            do_check_writable(resolve_audit_dir(#{}));
        Pid ->
            gen_server:call(Pid, check_writable)
    end.

%% @doc Append a structured audit event map synchronously (`fsync`) to `audit.log`.
-spec log_event(map()) -> ok | {error, audit_failed}.
log_event(EventMap) when is_map(EventMap) ->
    Kind = to_bin(get_opt(EventMap, <<"kind">>, kind, <<"audit_event">>)),
    Principal = to_bin(get_opt(EventMap, <<"principal">>, principal, <<"anonymous">>)),
    RepoOpt = get_opt(EventMap, <<"repo">>, repo, undefined),
    Detail = case get_opt(EventMap, <<"detail">>, detail, undefined) of
        undefined ->
            maps:without([<<"kind">>, kind, <<"principal">>, principal, <<"repo">>, repo, <<"ts_ns">>, ts_ns], EventMap);
        D ->
            D
    end,
    log_event(Kind, Principal, RepoOpt, Detail).

-spec log_event(atom() | binary() | string(), map()) -> ok | {error, audit_failed}.
log_event(Kind, DetailMap) when is_map(DetailMap) ->
    Principal = to_bin(get_opt(DetailMap, <<"principal">>, principal, <<"system">>)),
    RepoOpt = get_opt(DetailMap, <<"repo">>, repo, undefined),
    CleanDetail = maps:without([<<"principal">>, principal, <<"repo">>, repo], DetailMap),
    log_event(Kind, Principal, RepoOpt, CleanDetail).

-spec log_event(
    atom() | binary() | string(),
    atom() | binary() | string(),
    binary() | string() | undefined | null,
    term()
) -> ok | {error, audit_failed}.
log_event(Kind0, Principal0, RepoOpt, Detail0) ->
    NowNs = erlang:system_time(nanosecond),
    Record0 = #{
        <<"ts_ns">> => NowNs,
        <<"kind">> => to_bin(Kind0),
        <<"principal">> => to_bin(Principal0),
        <<"detail">> => sanitize_json_term(Detail0)
    },
    Record = case RepoOpt of
        undefined -> Record0;
        null -> Record0;
        <<>> -> Record0;
        R -> Record0#{<<"repo">> => to_bin(R)}
    end,
    case whereis(?MODULE) of
        undefined ->
            do_write_event(resolve_audit_dir(#{}), Record);
        Pid ->
            gen_server:call(Pid, {write_event, Record})
    end.

%% @doc Read and decode all JSON lines from `<audit_dir>/audit.log`.
-spec read_events() -> {ok, [map()]} | {error, term()}.
read_events() ->
    Path = audit_log_path(),
    case file:read_file(Path) of
        {ok, Bin} ->
            Lines = [L || L <- binary:split(Bin, <<"\n">>, [global]), byte_size(string:trim(L)) > 0],
            try
                Decoded = [json:decode(L) || L <- Lines],
                {ok, Decoded}
            catch
                _:Reason -> {error, {corrupt_audit_log, Reason}}
            end;
        {error, enoent} ->
            {ok, []};
        {error, Reason} ->
            {error, Reason}
    end.

%%--------------------------------------------------------------------
%% gen_server Callbacks
%%--------------------------------------------------------------------

init(Opts) ->
    Dir = case maps:get(audit_dir, Opts, undefined) of
        undefined -> undefined;
        D -> to_string(D)
    end,
    AllowEph = allow_ephemeral_audit(Opts),
    {ok, #state{audit_dir = Dir, allow_ephemeral_audit = AllowEph}}.

handle_call({set_audit_dir, Dir}, _From, State0) ->
    State1 = flush_pending_state(State0),
    State2 = close_fd_state(State1),
    {reply, ok, State2#state{audit_dir = Dir}};
handle_call(get_audit_dir, _From, #state{audit_dir = Dir, allow_ephemeral_audit = AllowEph} = State) ->
    Effective = case Dir of
        undefined -> resolve_audit_dir(#{allow_ephemeral_audit => AllowEph});
        D -> D
    end,
    {reply, Effective, State};
handle_call(check_writable, _From, State0) ->
    State1 = flush_pending_state(State0),
    Effective = effective_dir(State1),
    {Res, State2} = do_check_writable_state(Effective, State1),
    {reply, Res, State2};
handle_call({write_event, Record}, From, State0) ->
    Effective = effective_dir(State0),
    case enqueue_write_event(Effective, Record, From, State0) of
        {noreply, State1} ->
            {noreply, State1};
        {error, Err, State1} ->
            emit_telemetry(maps:get(<<"kind">>, Record, <<"unknown">>), error),
            {reply, Err, State1}
    end;
handle_call(_Req, _From, State) ->
    {reply, {error, unsupported}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(flush_audit, State) ->
    {noreply, flush_pending_state(State#state{flush_ref = undefined})};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State0) ->
    State1 = flush_pending_state(State0),
    _ = close_fd_state(State1),
    ok.

effective_dir(#state{audit_dir = Dir, allow_ephemeral_audit = AllowEph}) ->
    case Dir of
        undefined -> resolve_audit_dir(#{allow_ephemeral_audit => AllowEph});
        D -> D
    end.

close_fd_state(#state{fd = undefined} = State) ->
    State#state{fd_path = undefined};
close_fd_state(#state{fd = Fd} = State) ->
    _ = file:close(Fd),
    State#state{fd = undefined, fd_path = undefined}.

ensure_open_fd(Dir, #state{fd = Fd, fd_path = CurPath} = State) when is_list(Dir), Dir =/= "" ->
    LogPath = filename:join(Dir, "audit.log"),
    case dir_writable_stat(Dir) of
        ok when Fd =/= undefined, CurPath =:= LogPath ->
            case filelib:is_regular(LogPath) of
                true -> {ok, Fd, LogPath, State};
                false -> reopen_fd(LogPath, State)
            end;
        ok ->
            reopen_fd(LogPath, State);
        error ->
            {error, close_fd_state(State)}
    end;
ensure_open_fd(_Dir, State) ->
    {error, close_fd_state(State)}.

reopen_fd(LogPath, State0) ->
    State1 = close_fd_state(State0),
    case file:open(LogPath, [append, raw, binary]) of
        {ok, NewFd} ->
            {ok, NewFd, LogPath, State1#state{fd = NewFd, fd_path = LogPath}};
        {error, _} ->
            {error, State1}
    end.

dir_writable_stat(Dir) ->
    case make_dir_recursive(Dir) of
        ok ->
            case file:read_file_info(Dir) of
                {ok, #file_info{type = directory, access = Access}}
                  when Access =:= read_write; Access =:= write ->
                    ok;
                _ ->
                    error
            end;
        error ->
            error
    end.

enqueue_write_event(Dir, Record, From, State0) ->
    case encode_audit_line(Record) of
        {ok, Line, Kind} ->
            case ensure_open_fd(Dir, State0) of
                {ok, Fd, _LogPath, State1} ->
                    case file:write(Fd, Line) of
                        ok ->
                            Ref = case State1#state.flush_ref of
                                undefined -> erlang:send_after(?AUDIT_GROUP_COMMIT_MS, self(), flush_audit);
                                ExistingRef -> ExistingRef
                            end,
                            Pending1 = [{From, Kind} | State1#state.pending],
                            {noreply, State1#state{pending = Pending1, flush_ref = Ref}};
                        {error, _} ->
                            {error, {error, audit_failed}, close_fd_state(State1)}
                    end;
                {error, State1} ->
                    {error, {error, audit_failed}, State1}
            end;
        error ->
            {error, {error, audit_failed}, State0}
    end.

encode_audit_line(Record) ->
    try iolist_to_binary([json:encode(Record), <<"\n">>]) of
        Line -> {ok, Line, maps:get(<<"kind">>, Record, <<"unknown">>)}
    catch
        _:_ -> error
    end.

flush_pending_state(#state{pending = []} = State) ->
    cancel_flush_timer(State);
flush_pending_state(#state{fd = undefined, pending = Pending} = State) ->
    lists:foreach(
        fun({From, Kind}) ->
            emit_telemetry(Kind, error),
            gen_server:reply(From, {error, audit_failed})
        end,
        lists:reverse(Pending)
    ),
    cancel_flush_timer(State#state{pending = []});
flush_pending_state(#state{fd = Fd, pending = Pending} = State) ->
    SyncRes = file:sync(Fd),
    State1 = cancel_flush_timer(State),
    Ordered = lists:reverse(Pending),
    case SyncRes of
        ok ->
            lists:foreach(
                fun({From, Kind}) ->
                    emit_telemetry(Kind, ok),
                    gen_server:reply(From, ok)
                end,
                Ordered
            ),
            State1#state{pending = []};
        {error, _} ->
            lists:foreach(
                fun({From, Kind}) ->
                    emit_telemetry(Kind, error),
                    gen_server:reply(From, {error, audit_failed})
                end,
                Ordered
            ),
            close_fd_state(State1#state{pending = []})
    end.

cancel_flush_timer(#state{flush_ref = undefined} = State) ->
    State;
cancel_flush_timer(#state{flush_ref = Ref} = State) ->
    _ = erlang:cancel_timer(Ref),
    State#state{flush_ref = undefined}.

do_check_writable_state(Dir, State0) ->
    case ensure_open_fd(Dir, State0) of
        {ok, Fd, _LogPath, State1} ->
            case file:sync(Fd) of
                ok -> {ok, State1};
                {error, _} -> {{error, audit_failed}, close_fd_state(State1)}
            end;
        {error, State1} ->
            {{error, audit_failed}, State1}
    end.

%%--------------------------------------------------------------------
%% Internal Fail-Closed Filesystem Operations
%%--------------------------------------------------------------------

do_check_writable(Dir) when not is_list(Dir); Dir =:= "" ->
    {error, audit_failed};
do_check_writable(Dir) ->
    case ensure_writable_dir(Dir) of
        ok ->
            LogPath = filename:join(Dir, "audit.log"),
            case open_and_sync(LogPath, <<>>) of
                ok -> ok;
                error -> {error, audit_failed}
            end;
        error ->
            {error, audit_failed}
    end.

do_write_event(Dir, Record) when not is_list(Dir); Dir =:= "" ->
    _ = Record,
    {error, audit_failed};
do_write_event(Dir, Record) ->
    case ensure_writable_dir(Dir) of
        ok ->
            try iolist_to_binary([json:encode(Record), <<"\n">>]) of
                Line ->
                    LogPath = filename:join(Dir, "audit.log"),
                    case open_and_sync(LogPath, Line) of
                        ok ->
                            emit_telemetry(maps:get(<<"kind">>, Record, <<"unknown">>), ok),
                            ok;
                        error ->
                            emit_telemetry(maps:get(<<"kind">>, Record, <<"unknown">>), error),
                            {error, audit_failed}
                    end
            catch
                _:_ ->
                    {error, audit_failed}
            end;
        error ->
            {error, audit_failed}
    end.

ensure_writable_dir(Dir) ->
    case make_dir_recursive(Dir) of
        ok ->
            case file:read_file_info(Dir) of
                {ok, #file_info{type = directory, access = Access}}
                  when Access =:= read_write; Access =:= write ->
                    probe_dir_write(Dir);
                _ ->
                    error
            end;
        error ->
            error
    end.

make_dir_recursive(Dir) ->
    case filelib:is_dir(Dir) of
        true ->
            ok;
        false ->
            case filelib:is_regular(Dir) of
                true ->
                    error;
                false ->
                    ProbeChild = filename:join(Dir, ".keep"),
                    case filelib:ensure_dir(ProbeChild) of
                        ok ->
                            case file:make_dir(Dir) of
                                ok -> ok;
                                {error, eexist} ->
                                    case filelib:is_dir(Dir) of
                                        true -> ok;
                                        false -> error
                                    end;
                                {error, _} ->
                                    error
                            end;
                        {error, _} ->
                            error
                    end
            end
    end.

probe_dir_write(Dir) ->
    Probe = filename:join(
        Dir,
        ".wot_audit_probe_" ++ integer_to_list(erlang:unique_integer([positive, monotonic]))
    ),
    case file:open(Probe, [write, exclusive, raw, binary]) of
        {ok, Fd} ->
            _ = file:close(Fd),
            _ = file:delete(Probe),
            ok;
        {error, _} ->
            error
    end.

open_and_sync(LogPath, Bytes) ->
    case file:open(LogPath, [append, raw, binary]) of
        {ok, Fd} ->
            WriteRes = case byte_size(Bytes) of
                0 -> ok;
                _ -> file:write(Fd, Bytes)
            end,
            SyncRes = case WriteRes of
                ok -> file:sync(Fd);
                _ -> WriteRes
            end,
            CloseRes = file:close(Fd),
            case {WriteRes, SyncRes, CloseRes} of
                {ok, ok, ok} -> ok;
                _ -> error
            end;
        {error, _} ->
            error
    end.

resolve_audit_dir(Opts) ->
    case maps:get(audit_dir, Opts, undefined) of
        D when D =/= undefined ->
            to_string(D);
        undefined ->
            case application:get_env(wot_api, audit_dir) of
                {ok, ApiDir} when ApiDir =/= undefined ->
                    to_string(ApiDir);
                _ ->
                    case application:get_env(wot_core, audit_dir) of
                        {ok, CoreDir} when CoreDir =/= undefined ->
                            to_string(CoreDir);
                        _ ->
                            resolve_audit_dir_from_config(allow_ephemeral_audit(Opts))
                    end
            end
    end.

allow_ephemeral_audit(Opts) ->
    case maps:get(allow_ephemeral_audit, Opts, undefined) of
        true ->
            true;
        false ->
            false;
        undefined ->
            case application:get_env(wot_api, allow_ephemeral_audit) of
                {ok, V} -> V =:= true;
                undefined -> application:get_env(wot_core, allow_ephemeral_audit, false) =:= true
            end
    end.

resolve_audit_dir_from_config(AllowEphemeral) ->
    {CfgPath, IsExplicitCfg} = resolve_config_path(),
    Cfg = case tomerl:read_file(CfgPath) of
        {ok, Map} when is_map(Map) -> Map;
        _ -> #{}
    end,
    Server = maps:get(<<"server">>, Cfg, #{}),
    TomlAudit = maps:get(<<"audit_dir">>, Server, undefined),
    case IsExplicitCfg andalso TomlAudit =/= undefined of
        true ->
            to_string(TomlAudit);
        false ->
            case application:get_env(wot_core, data_dir) of
                {ok, DataDir} when DataDir =/= undefined ->
                    filename:join(to_string(DataDir), "audit");
                _ ->
                    DefaultDir = case TomlAudit of
                        undefined -> "/var/lib/wotd/audit";
                        TD -> to_string(TD)
                    end,
                    case AllowEphemeral of
                        true ->
                            case ensure_writable_dir(DefaultDir) of
                                ok -> DefaultDir;
                                error -> ephemeral_tmp_audit_dir()
                            end;
                        false ->
                            DefaultDir
                    end
            end
    end.

ephemeral_tmp_audit_dir() ->
    TmpBase = lists:foldl(
        fun(Var, Acc) ->
            case Acc of
                undefined ->
                    case os:getenv(Var) of
                        false -> undefined;
                        "" -> undefined;
                        T -> T
                    end;
                _ ->
                    Acc
            end
        end,
        undefined,
        ["TMPDIR", "TEMP", "TMP"]
    ),
    EffTmp = case TmpBase of
        undefined -> "/tmp";
        V -> V
    end,
    filename:join(EffTmp, "wotd_audit_" ++ os:getpid()).

resolve_config_path() ->
    case application:get_env(wot_api, config_path) of
        {ok, P1} when P1 =/= undefined ->
            S1 = to_string(P1),
            {S1, S1 =/= "config/wotd.toml"};
        _ ->
            case application:get_env(wot_core, config_path) of
                {ok, P2} when P2 =/= undefined ->
                    S2 = to_string(P2),
                    {S2, S2 =/= "config/wotd.toml"};
                _ ->
                    {"config/wotd.toml", false}
            end
    end.

sanitize_json_term(M) when is_map(M) ->
    maps:fold(
        fun(K, V, Acc) ->
            Acc#{to_bin(K) => sanitize_json_term(V)}
        end,
        #{},
        M
    );
sanitize_json_term(B) when is_binary(B) ->
    case unicode:characters_to_binary(B, utf8, utf8) of
        B -> B;
        _ -> base64:encode(B)
    end;
sanitize_json_term(true) -> true;
sanitize_json_term(false) -> false;
sanitize_json_term(null) -> null;
sanitize_json_term(undefined) -> null;
sanitize_json_term(A) when is_atom(A) -> atom_to_binary(A, utf8);
sanitize_json_term(I) when is_integer(I) -> I;
sanitize_json_term(F) when is_float(F) -> F;
sanitize_json_term(L) when is_list(L) ->
    case is_printable_str(L) of
        true -> unicode:characters_to_binary(L);
        false -> [sanitize_json_term(X) || X <- L]
    end;
sanitize_json_term(Tuple) when is_tuple(Tuple) ->
    [sanitize_json_term(X) || X <- tuple_to_list(Tuple)];
sanitize_json_term(Other) ->
    iolist_to_binary(io_lib:format("~0p", [Other])).

is_printable_str([]) ->
    false;
is_printable_str(L) ->
    io_lib:printable_unicode_list(L).

get_opt(Map, BinKey, AtomKey, Default) ->
    case maps:find(BinKey, Map) of
        {ok, V} -> V;
        error -> maps:get(AtomKey, Map, Default)
    end.

emit_telemetry(Kind, Status) ->
    try
        telemetry:execute(
            [wot, audit, write],
            #{count => 1},
            #{kind => Kind, status => Status}
        )
    catch
        _:_ -> ok
    end.

to_bin(B) when is_binary(B) -> B;
to_bin(A) when is_atom(A) -> atom_to_binary(A, utf8);
to_bin(L) when is_list(L) -> unicode:characters_to_binary(L);
to_bin(I) when is_integer(I) -> integer_to_binary(I).

to_string(S) when is_list(S) -> S;
to_string(B) when is_binary(B) -> unicode:characters_to_list(B);
to_string(A) when is_atom(A) -> atom_to_list(A).
